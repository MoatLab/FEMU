/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include <math.h>
#ifdef CONFIG_LINUX
#include <sys/prctl.h>
#endif
#ifdef CONFIG_NUMA
#include <numa.h>
#endif
#include "qemu/bitmap.h"
#include "qemu/cutils.h"
#include "qemu/error-report.h"
#include "system/qtest.h"
#include "system/system.h"
#include "system/hostmem.h"
#include "hw/core/qdev-properties.h"
#include "hw/pci/pcie_aer.h"
#include "hw/pci/pcie_sriov.h"
#include "qom/qom-qobject.h"
#include "qapi/visitor.h"
#include "qobject/qobject.h"
#include "qobject/qstring.h"

#include "./nvme.h"
#include "./dsa-copy.h"
#include "trace.h"
#include "./kvssd/kvssd.h"
#include "./bbssd/ftl-qemu.h"
#include "./nand/onfi.h"
#include "./nand/nand-profile.h"
#include "./femu-props.h"
#include "./femu-sriov.h"
#include "./femu-fsched.h"
#include "./femu-query.h"
#include "./femu-plugin-loader.h"
#include "./nvme-opal.h"
#include "femu-internal.h"

/*
 * The ring from the FTL thread to poller @i was full. The size of the ring
 * excludes that (nvme_ring_slots()), so the count stays 0 on a correct
 * device unless x-ring-slots makes the ring small; x-ftl-ring-full reads
 * it. The first event is logged.
 */
static void femu_ftl_ring_full(FemuCtrl *n, int i)
{
    uint32_t seen = qatomic_read(&n->ftl_ring_full);

    if (!seen) {
        femu_err("FEMU: to_poller[%d] is full, the FTL thread waits\n", i);
    }
    if (seen != UINT32_MAX) {
        qatomic_set(&n->ftl_ring_full, seen + 1);
    }
}

/*
 * Room on the ring from the FTL thread to poller @i. Only the poller moves
 * the consumer tail, so a count taken between two equal reads of it is
 * exact for that moment; other producers only make it larger, and the
 * enqueue below copes with that. A tail that moves means the poller is
 * draining: report no room and count nothing, the next pass tries again.
 */
static uint32_t femu_ftl_ring_room(FemuCtrl *n, int i, uint32_t need)
{
    struct rte_ring *r = n->to_poller[i];
    uint32_t cons = r->cons.tail;
    uint32_t prod;

    smp_rmb();  /* read the producer tail after the first consumer tail */
    prod = r->prod.tail;
    smp_rmb();  /* and the second consumer tail after the producer tail */
    if (r->cons.tail != cons) {
        return 0;
    }
    if (need <= r->capacity && prod - cons <= r->capacity - need) {
        return r->capacity - (prod - cons);
    }
    femu_ftl_ring_full(n, i);
    return 0;
}

/*
 * Give a batch back to poller @i. The ring had room, and a CSD worker may take
 * a slot since. Each request on the ring is a request object of its
 * queues, this one too, and the ring holds all of them (nvme_ring_slots()).
 * So the enqueue cannot fail on a correct device. If it does, wait while
 * the poller drains the ring; a pause stops the poller, so stop the device
 * there instead of losing the command or the pause.
 */
static void femu_ftl_return(FemuCtrl *n, int i, void **batch, unsigned count)
{
    unsigned rc = femu_ring_enqueue(n->to_poller[i], batch, count);

    while (unlikely(rc != count) && !n->ftl_stopping) {
        femu_ftl_ring_full(n, i);
        if (!n->dataplane_started) {
            NvmeRequest *req = batch[0];

            error_report("femu: to_poller[%d] refused command %u "
                         "of queue %u during a pause; the request "
                         "ring size is wrong", i,
                         (unsigned)le16_to_cpu(req->cqe.cid),
                         (unsigned)req->sq->sqid);
            abort();
        }
        usleep(100);
        rc = femu_ring_enqueue(n->to_poller[i], batch, count);
    }
    if (likely(rc == count)) {
        nvme_wake_poller(n, i);
    }
}

static uint64_t femu_req_plane_ops(const NvmeRequest *req, int op)
{
    NvmeNamespace *ns = req->ns;

    if (unlikely(ns->nr_ssd_shards > 1)) {
        if (!req->ftl_multi_shard && req->ftl_shard < ns->nr_ssd_shards) {
            return ssd_plane_ops(ns->ssd_shards[req->ftl_shard], op);
        }
        uint64_t total = 0;

        for (uint32_t sh = 0; sh < ns->nr_ssd_shards; sh++) {
            total += ssd_plane_ops(ns->ssd_shards[sh], op);
        }
        return total;
    }
    return ssd_plane_ops(ns->ssd, op);
}

static NvmeRequest *femu_ftl_execute(FemuCtrl *n, int i, NvmeRequest *req,
                                     bool post)
{
    NvmeRequest *pair;
    FemuCtrl *sriov_pf = n->sriov_is_vf ? n->sriov_pf :
                         (n->sriov_max_vfs ? n : NULL);
    uint64_t lat;
    uint64_t ops0[3] = { 0, 0, 0 };
    bool charge_pwr = unlikely(n->device_mw != 0) && req->ns && req->ns->ssd &&
                      (NS_BBSSD(req->ns) || NS_CSD(req->ns) ||
                       NS_KVSSD(req->ns));

    if (charge_pwr) {
        for (int op = 0; op < 3; op++) {
            ops0[op] = femu_req_plane_ops(req, op);
        }
    }
    if (nvme_ns_shared(n)) {
        qemu_mutex_lock(&n->subsys->ns_lock);
        n->subsys->storage->features.volatile_wc =
            n->features.volatile_wc;
    }
    if (sriov_pf && sriov_pf->sriov_ftl_lock_init) {
        qemu_mutex_lock(&sriov_pf->sriov_ftl_lock);
    }
    pair = NULL;
    if (unlikely(req->fused)) {
        pair = req->fused;
        lat = femu_fused_run(n, req, true);
    } else {
        lat = femu_ftl_process_req(n, req);
    }
    if (n->sriov_is_vf && n->sriov_vf_bw_mbps && req->nlb && req->ns &&
        (req->cmd.opcode == NVME_CMD_READ ||
         req->cmd.opcode == NVME_CMD_WRITE)) {
        uint64_t bytes = (uint64_t)req->nlb << NVME_ID_NS_LBADS(req->ns);
        uint64_t tx_ns = (bytes * 1000ULL) / n->sriov_vf_bw_mbps;
        int64_t start = MAX(req->stime + (int64_t)lat, n->sriov_bw_next_ns);

        n->sriov_bw_next_ns = start + (int64_t)tx_ns;
        lat = (uint64_t)(n->sriov_bw_next_ns - req->stime);
    }
    if (sriov_pf && sriov_pf->sriov_ftl_lock_init) {
        qemu_mutex_unlock(&sriov_pf->sriov_ftl_lock);
    }
    if (charge_pwr) {
        const uint32_t price[3] = {
            n->energy_read_nj, n->energy_prog_nj, n->energy_erase_nj,
        };
        uint64_t op_nj = 0;

        for (int op = 0; op < 3; op++) {
            uint64_t now_ops = femu_req_plane_ops(req, op);

            if (now_ops > ops0[op]) {
                op_nj += (now_ops - ops0[op]) * price[op];
            }
        }
        lat += femu_power_broker_charge(n, req->stime + (int64_t)lat, op_nj);
    }
    /* log 0Ah's FTL state, and the DTWIN limits (MVEAT) */
    if (unlikely(n->plm)) {
        femu_plm_step(n);
    }
    /*
     * A lie marks the pages it left volatile, wb-fail records its
     * marks, and a draining command reports a failed write-back.
     * A fused pair reports none: it stays for the next drain.
     */
    if (unlikely(post)) {
        femu_fsched_post(n, req, !pair);
    }
    /* idle collection counts quiet time from here (gc_idle_ms) */
    if (unlikely(n->gc_idle)) {
        ssd_gc_idle_note(n->ssd, req->stime + lat);
    }
    /* the write has programmed what it will: its credits go back */
    nvme_eol_release(req);
    g_clear_pointer(&req->write_data, g_free);
    if (n->power_loss) {
        nvme_account_host_io(n, i, req);
    }
    if (nvme_ns_shared(n)) {
        qemu_mutex_unlock(&n->subsys->ns_lock);
    }
    /* the modelled time the host sees includes a wake from PS3 */
    req->reqlat = lat + req->wake_ns;
    req->expire_time += lat;
    if (unlikely(n->power_states)) {
        femu_power_busy(n, req->expire_time);
    }
    if (unlikely(pair && n->power_states)) {
        femu_power_busy(n, pair->expire_time);
    }
    return pair;
}

/*
 * The parent owns both rings and keeps ftl_in_sweep published until the
 * worker returns. Only disjoint, static BBSSD media run concurrently.
 */
typedef struct FemuReadWorker {
    QemuThread thread;
    QemuSemaphore start;
    QemuSemaphore done;
    FemuCtrl *n;
    NvmeRequest *req[FEMU_FTL_BURST];
    unsigned count;
    int poller;
} FemuReadWorker;

static void *femu_read_worker(void *opaque)
{
    FemuReadWorker *w = opaque;

    rcu_register_thread();
    femu_place_worker(w->n, w->n->nr_pollers + 1);
    for (;;) {
        qemu_sem_wait(&w->start);
        if (!w->count) {
            break;
        }
        for (unsigned i = 0; i < w->count; i++) {
            femu_ftl_execute(w->n, w->poller, w->req[i], false);
        }
        qemu_sem_post(&w->done);
    }
    rcu_unregister_thread();
    return NULL;
}

static bool femu_parallel_read(NvmeRequest *r, uint64_t min_bytes)
{
    return r->ns && NS_BBSSD(r->ns) && r->ns->ssd &&
           r->cmd.opcode == NVME_CMD_READ && !r->fused &&
           r->status == NVME_SUCCESS && !r->opal_synth &&
           ((uint64_t)r->nlb << NVME_ID_NS_LBADS(r->ns)) >= min_bytes;
}

/* Keep each SSD on one worker and balance bytes across the two workers. */
static unsigned femu_read_burst(FemuReadWorker *w, int poller,
                                void **batch, unsigned count)
{
    uint64_t min_bytes = (uint64_t)w->n->parallel_read_kib * KiB;
    NvmeRequest *local[FEMU_FTL_BURST];
    struct ssd *ssds[FEMU_FTL_BURST];
    bool ssd_remote[FEMU_FTL_BURST];
    uint64_t local_bytes = 0, remote_bytes = 0;
    unsigned nssds = 0, nr = 0, remote = 0, i;

    for (i = 0; i < count; i++) {
        NvmeRequest *r = batch[i];
        uint64_t bytes;
        unsigned k;
        bool use_remote;

        if (!femu_parallel_read(r, min_bytes)) {
            break;
        }
        bytes = (uint64_t)r->nlb << NVME_ID_NS_LBADS(r->ns);
        for (k = 0; k < nssds; k++) {
            if (ssds[k] == r->ns->ssd) {
                break;
            }
        }
        if (k == nssds) {
            ssds[nssds] = r->ns->ssd;
            use_remote = (nssds > 0) && (remote_bytes < local_bytes);
            ssd_remote[nssds] = use_remote;
            nssds++;
        } else {
            use_remote = ssd_remote[k];
        }
        if (use_remote) {
            w->req[remote++] = r;
            remote_bytes += bytes;
        } else {
            local[nr++] = r;
            local_bytes += bytes;
        }
    }
    if (remote) {
        for (unsigned j = 0; j < MIN(nr, remote); j++) {
            trace_femu_ftl_read_pair(local[j]->ns->id, w->req[j]->ns->id);
        }
        w->count = remote;
        w->poller = poller;
        qemu_sem_post(&w->start);
    }
    for (unsigned j = 0; j < nr; j++) {
        femu_ftl_execute(w->n, poller, local[j], false);
    }
    if (remote) {
        qemu_sem_wait(&w->done);
    }
    return i;
}

/*
 * Phase 5A multi-domain worker: owns a fixed disjoint subset of namespace
 * struct ssd instances ((nsid - 1) % n_workers == slot). Each worker owns
 * its own lock-free to_ftl_w[slot] MP_SC ring and returns completions directly
 * into each poller's MP_SC to_poller[p] ring, eliminating fork-join barrier
 * overhead on the hot path.
 */
typedef struct FemuDomainWorker {
    QemuThread thread;
    FemuCtrl *n;
    unsigned slot;
} QEMU_ALIGNED(64) FemuDomainWorker;

void femu_domain_pause_others(FemuCtrl *n)
{
    unsigned spins = 0;

    if (!n->ftl_w_in_sweep || n->n_ftl_workers <= 1) {
        return;
    }
    qatomic_store_release(&n->ftl_copy_pause, true);
    smp_mb(); /* publish pause before checking worker sweep flags */
    for (;;) {
        bool active = false;

        for (uint32_t s = 1; s < n->n_ftl_workers; s++) {
            if (qatomic_read(&n->ftl_w_in_sweep[s].active)) {
                active = true;
                break;
            }
        }
        if (!active) {
            break;
        }
        /* A normal worker only has the rest of its current burst to run. */
        if (spins < 512) {
            spins++;
            cpu_relax();
        } else {
            g_usleep(50);
        }
    }
    /* and wait out each inline step a poller is running */
    if (n->ns_ftl_spin) {
        for (uint32_t i = 0; i < n->num_namespaces; i++) {
            qemu_spin_lock(&n->ns_ftl_spin[i].lock);
        }
    }
}

void femu_domain_resume_others(FemuCtrl *n)
{
    if (!n->ftl_w_in_sweep || n->n_ftl_workers <= 1) {
        return;
    }
    if (n->ns_ftl_spin) {
        for (uint32_t i = 0; i < n->num_namespaces; i++) {
            qemu_spin_unlock(&n->ns_ftl_spin[i].lock);
        }
    }
    qatomic_store_release(&n->ftl_copy_pause, false);
    femu_wake_ftl(n, false);
}

/* Wake the publisher once per dirty interval, including worker-only I/O. */
static void femu_domain_dirty(FemuCtrl *n)
{
    if (!qatomic_read(&n->stats_dirty)) {
        qatomic_set(&n->stats_dirty, true);
        femu_wake_ftl_slot(n, 0, false);
    }
}

/* the lock of the namespace @req names, or NULL outside ftl_workers */
static inline QemuSpin *femu_ns_spin(FemuCtrl *n, NvmeRequest *req)
{
    if (!n->ns_ftl_spin || !req->ns || !req->ns->id ||
        req->ns->id > n->num_namespaces) {
        return NULL;
    }
    return &n->ns_ftl_spin[req->ns->id - 1].lock;
}

/*
 * A poller publishes its reader flag before checking the worker's sweep.
 * The worker publishes the sweep before scanning readers, so either the
 * poller backs off or the worker waits before removing anything from the
 * input rings. A queued write on this poller must precede its next read.
 */
static void femu_wait_inline_reads(FemuCtrl *n)
{
    if (n->lun_inline_cfg) {
        for (int i = 1; i <= n->nr_pollers; i++) {
            while (qatomic_load_acquire(&n->poller_in_sweep[i].inline_read)) {
                cpu_relax();
            }
        }
    }
}

static bool femu_inline_lun(FemuCtrl *n, int poller, NvmeRequest *req)
{
    FemuSweep *s = &n->poller_in_sweep[poller];
    uint64_t lpn = 0;
    bool done;

    if (req->cmd_opcode != NVME_CMD_READ || req->cmd.opcode != NVME_CMD_READ ||
        !req->ns || req->status != NVME_SUCCESS || req->fused ||
        req->opal_synth || req->write_data || req->wake_ns ||
        (ZNSSD(n) && !zns_inline_candidate(req, &lpn))) {
        return false;
    }
    /*
     * A short worker burst should not divert every poller's next read
     * to the worker, keeping its queue busy indefinitely. Drop the
     * reader flag before waiting and bound the wait for mixed loads.
     */
    for (unsigned retry = 0; ; retry++) {
        if (!qatomic_read(&n->ftl_in_sweep) &&
            !femu_ring_count(n->to_ftl[poller])) {
            qatomic_set(&s->inline_read, true);
            smp_mb(); /* publish the reader before sampling the worker */
            if (!qatomic_load_acquire(&n->ftl_in_sweep)) {
                done = !qatomic_read(&n->test_ftl_hold) &&
                       n->dataplane_started &&
                       (ZNSSD(n) ? zns_try_inline_read(req, lpn) :
                                   fdp_try_inline_read(req, poller));
                qatomic_store_release(&s->inline_read, false);
                break;
            }
            qatomic_store_release(&s->inline_read, false);
        }
        if (retry == 256 || !qatomic_read(&n->dataplane_started) ||
            qatomic_read(&n->test_ftl_hold)) {
            return false;
        }
        cpu_relax();
    }
    if (done && unlikely(qtest_enabled())) {
        qatomic_inc(&n->ftl_inline_steps);
    }
    return done;
}

/**
 * femu_ftl_try_inline - time @req on the calling poller
 * @n: the controller
 * @poller: the calling poller
 * @req: a request of a domain namespace, ready for its FTL step
 *
 * Each namespace of an ftl_workers controller has its own FTL. A poller
 * that finds no worker inside it runs the step itself, so the request
 * and the FTL state stay in this core's cache instead of crossing to a
 * worker and back. A busy namespace, a Copy pause or a test hold leaves
 * the request to the ring. Returns true when the step ran.
 */
bool femu_ftl_try_inline(FemuCtrl *n, int poller, NvmeRequest *req)
{
    QemuSpin *l;

    if (n->lun_inline_cfg) {
        return femu_inline_lun(n, poller, req);
    }
    l = femu_ns_spin(n, req);
    if (!l || qemu_spin_trylock(l)) {
        return false;
    }
    /* a Copy that set the pause takes this lock before it runs */
    if (unlikely(qatomic_load_acquire(&n->ftl_copy_pause) ||
                 qatomic_read(&n->test_ftl_hold))) {
        qemu_spin_unlock(l);
        return false;
    }
    femu_ftl_execute(n, poller, req, false);
    femu_domain_dirty(n);
    qemu_spin_unlock(l);
    /* qtest only: count the steps, off the hot path of a real run */
    if (unlikely(qtest_enabled())) {
        qatomic_inc(&n->ftl_inline_steps);
    }
    return true;
}

/*
 * Execute a batch of domain-partitioned requests and bucket returns per poller
 * so each destination poller ring takes at most one MP enqueue per batch.
 */
#define FEMU_FTL_RET_POLLERS_MAX 32

static void femu_ftl_run_domain_batch(FemuCtrl *n, void **batch,
                                      unsigned count)
{
    void *p_reqs[FEMU_FTL_RET_POLLERS_MAX + 1][FEMU_FTL_DOMAIN_BURST];
    uint8_t p_cnt[FEMU_FTL_RET_POLLERS_MAX + 1] = { 0 };
    uint8_t active_p[FEMU_FTL_RET_POLLERS_MAX];
    unsigned n_active = 0;

    for (unsigned j = 0; j < count; j++) {
        NvmeRequest *req = batch[j];
        QemuSpin *l;
        int p;

        if (j + 3 < count) {
            const char *pf = (const char *)batch[j + 3];

            __builtin_prefetch(pf, 1, 3);
            __builtin_prefetch(pf + 128, 0, 3);
        }
        p = req->poller_idx;
        l = femu_ns_spin(n, req);
        if (l) {
            qemu_spin_lock(l);
        }
        femu_ftl_execute(n, p, req, false);
        if (l) {
            qemu_spin_unlock(l);
        }
        if (likely(p > 0 && p <= FEMU_FTL_RET_POLLERS_MAX)) {
            if (!p_cnt[p]) {
                active_p[n_active++] = (uint8_t)p;
            }
            p_reqs[p][p_cnt[p]++] = req;
        } else {
            femu_ftl_return(n, p, (void **)&req, 1);
        }
    }
    for (unsigned k = 0; k < n_active; k++) {
        int p = active_p[k];

        femu_ftl_return(n, p, p_reqs[p], p_cnt[p]);
    }
}

static void *femu_domain_worker_fn(void *opaque)
{
    FemuDomainWorker *w = opaque;
    FemuCtrl *n = w->n;
    unsigned s = w->slot;
    unsigned pause_spins = 0;
    FemuPollSleep *ps = (n->poll_adaptive && n->ftl_w_sleep) ?
                        &n->ftl_w_sleep[s] : NULL;
    void *batch[FEMU_FTL_DOMAIN_BURST];
    bool in_sweep = false;
    bool amortize = !ps && !n->idle_backoff;
    unsigned idle_spins = 0;
    int64_t idle_since = 0;

    rcu_register_thread();
    femu_place_worker(n, n->nr_pollers + (int)s);
#ifdef CONFIG_LINUX
    if (ps) {
        prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0);
    }
#endif
    while (!qatomic_read(&n->ftl_stopping)) {
        struct rte_ring *ring;
        unsigned count;

        if (!qatomic_read(&n->dataplane_started) ||
            qatomic_load_acquire(&n->ftl_copy_pause) ||
            qatomic_read(&n->test_ftl_hold)) {
            if (in_sweep) {
                smp_mb(); /* publish work before clearing active */
                qatomic_set(&n->ftl_w_in_sweep[s].active, false);
                in_sweep = false;
            }
            /* Short snapshots should not cost an entire scheduler tick. */
            if (amortize && pause_spins < 512 &&
                qatomic_load_acquire(&n->ftl_copy_pause)) {
                pause_spins++;
                cpu_relax();
                continue;
            }
            if (ps && !qatomic_read(&n->test_ftl_hold) &&
                !qatomic_load_acquire(&n->ftl_copy_pause)) {
                uint32_t gen = qatomic_load_acquire(&ps->wake_gen);

                qatomic_store_release(&ps->state, FEMU_POLL_QUIESCED);
                smp_mb(); /* publish QUIESCED before rechecking state */
                if (!qatomic_read(&n->dataplane_started) &&
                    !qatomic_read(&n->ftl_stopping)) {
                    femu_poll_wait(ps, gen, 0);
                }
                qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
                idle_since = 0;
            } else {
                usleep(100);
            }
            continue;
        }

        pause_spins = 0;
        ring = n->to_ftl_w ? n->to_ftl_w[s] : NULL;
        if (!ring || !femu_ring_count(ring)) {
            if (!amortize && in_sweep) {
                smp_mb(); /* publish work before clearing active */
                qatomic_set(&n->ftl_w_in_sweep[s].active, false);
                in_sweep = false;
            }
            if (n->idle_backoff) {
                if (++idle_spins >= 256) {
                    idle_spins = MIN(idle_spins, 261u);
                    g_usleep(1u << (idle_spins - 256));
                }
            } else if (ps) {
                int64_t now = femu_io_now(n);

                if (!idle_since) {
                    idle_since = now;
                } else if (now - idle_since >= 50 * SCALE_US) {
                    uint32_t gen = qatomic_load_acquire(&ps->wake_gen);

                    qatomic_store_release(&ps->state, FEMU_POLL_ARMING);
                    smp_mb(); /* publish ARMING before rechecking ring */
                    if (qatomic_load_acquire(&ps->wake_gen) == gen &&
                        !qatomic_read(&n->ftl_stopping) &&
                        qatomic_read(&n->dataplane_started) &&
                        !qatomic_load_acquire(&n->ftl_copy_pause) &&
                        !qatomic_read(&n->test_ftl_hold) &&
                        (!ring || !femu_ring_count(ring))) {
                        qatomic_store_release(&ps->state, FEMU_POLL_PARKED);
                        femu_poll_wait(ps, gen, 0);
                    }
                    qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
                    idle_since = 0;
                }
            }
            continue;
        }

        idle_spins = 0;
        idle_since = 0;
        if (!in_sweep) {
            qatomic_set(&n->ftl_w_in_sweep[s].active, true);
            smp_mb(); /* publish active before rechecking pause state */
            if (!qatomic_read(&n->dataplane_started) ||
                qatomic_load_acquire(&n->ftl_copy_pause) ||
                qatomic_read(&n->test_ftl_hold)) {
                qatomic_set(&n->ftl_w_in_sweep[s].active, false);
                continue;
            }
            in_sweep = true;
        }

        count = femu_ring_dequeue(ring, batch, FEMU_FTL_DOMAIN_BURST);
        femu_ftl_run_domain_batch(n, batch, count);
        if (count > 0) {
            femu_domain_dirty(n);
        }
        if (!amortize) {
            smp_mb(); /* publish work before clearing active */
            qatomic_set(&n->ftl_w_in_sweep[s].active, false);
            in_sweep = false;
        }
    }
    if (in_sweep) {
        smp_mb(); /* publish final work before exit */
        qatomic_set(&n->ftl_w_in_sweep[s].active, false);
    }
    rcu_unregister_thread();
    return NULL;
}

/*
 * The controller's FTL thread. It drains the rings the pollers feed and routes
 * each request to its namespace's backend. There is one of these per controller
 * rather than one per mode, so that a controller whose namespaces do not share a
 * mode still has a single reader per ring.
 */
static bool femu_ftl_rings_nonempty(FemuCtrl *n)
{
    if (n->to_ftl_w && n->to_ftl_w[0] && femu_ring_count(n->to_ftl_w[0])) {
        return true;
    }
    if (!n->to_ftl) {
        return false;
    }
    for (int i = 1; i <= n->nr_pollers; i++) {
        if (n->to_ftl[i] && femu_ring_count(n->to_ftl[i])) {
            return true;
        }
    }
    return false;
}

static bool femu_ftl_try_park(FemuCtrl *n, FemuPollSleep *ps,
                              uint32_t hold_req, bool has_bg)
{
    uint32_t gen = qatomic_load_acquire(&ps->wake_gen);
    uint32_t topo = qatomic_load_acquire(&ps->topo_gen);
    int64_t timeout_ns = has_bg ? SCALE_MS : 0;

    qatomic_store_release(&ps->state, FEMU_POLL_ARMING);
    if (unlikely(qatomic_read(&n->test_poll_arm_hold))) {
        while (qatomic_read(&n->test_poll_arm_hold) && !n->ftl_stopping &&
               n->dataplane_started) {
            g_usleep(100);
        }
    }
    smp_mb(); /* publish ARMING before rechecking rings and queries */
    if (qatomic_load_acquire(&ps->wake_gen) != gen ||
        qatomic_load_acquire(&ps->topo_gen) != topo ||
        n->ftl_stopping || !n->dataplane_started ||
        qatomic_read(&n->query_req) ||
        (n->zns_params.zns_refresh_media &&
         qatomic_read(&n->zns_refresh_pending)) ||
        qatomic_read(&n->stats_epoch) != n->stats_epoch_seen ||
        qatomic_read(&n->test_ftl_hold_req) != hold_req ||
        femu_ftl_rings_nonempty(n)) {
        qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
        qatomic_inc(&ps->aborted_arms);
        return false;
    }

    if (n->n_ftl_workers > 1 && qatomic_read(&n->stats_dirty)) {
        timeout_ns = SCALE_MS;
    }
    qatomic_store_release(&ps->state, FEMU_POLL_PARKED);
    femu_poll_wait(ps, gen, timeout_ns);
    qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
    return true;
}

void *femu_ftl_thread(void *arg)
{
    FemuCtrl *n = (FemuCtrl *)arg;
    FemuPollSleep *ps = n->poll_adaptive ? n->ftl_sleep : NULL;
    /*
     * The FTL of an SR-IOV PF is shared with its VFs; every FTL thread of
     * the family serializes on the PF's lock (femu_ftl_execute()).
     */
    FemuCtrl *ftl_owner = n->sriov_is_vf ? n->sriov_pf : n;
    QemuMutex *ftl_lock = ftl_owner && ftl_owner->sriov_ftl_lock_init ?
                          &ftl_owner->sriov_ftl_lock : NULL;
    FemuReadWorker worker = { .n = n };
    FemuDomainWorker *dworkers = NULL;
    unsigned n_dworkers = 1;
    void *batch[FEMU_FTL_DOMAIN_BURST];
    bool busy;
    bool idle;
    uint32_t hold_req;
    uint32_t hold;
    bool stalled;
    uint32_t idle_spins = 0;
    int64_t idle_since = 0;
    int i;

    femu_place_worker(n, 0);
#ifdef CONFIG_LINUX
    if (ps) {
        prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0);
    }
#endif
    /* First enable or shutdown wakes us, even if it preceded this wait. */
    qemu_event_wait(&n->ftl_start);
    if (n->parallel_read_kib) {
        qemu_sem_init(&worker.start, 0);
        qemu_sem_init(&worker.done, 0);
        qemu_thread_create(&worker.thread, "femu-read", femu_read_worker,
                           &worker, QEMU_THREAD_JOINABLE);
    }
    n_dworkers = n->n_ftl_workers > 1 ? n->n_ftl_workers : 1;
    if (n_dworkers > 1) {
        dworkers = qemu_memalign(64, sizeof(FemuDomainWorker) *
                                     (n_dworkers - 1));
        memset(dworkers, 0, sizeof(FemuDomainWorker) * (n_dworkers - 1));
        for (unsigned s = 1; s < n_dworkers; s++) {
            FemuDomainWorker *dw = &dworkers[s - 1];
            g_autofree char *tname = g_strdup_printf("femu-ftl-w%u", s);

            dw->n = n;
            dw->slot = s;
            qemu_thread_create(&dw->thread, tname, femu_domain_worker_fn,
                               dw, QEMU_THREAD_JOINABLE);
        }
    }

    /* the log trace backend reads its file under RCU */
    rcu_register_thread();
    while (!n->ftl_stopping) {
        /*
         * Pair with nvme_pause_pollers(): publish that this pass is running,
         * then re-read the flag, so a caller that cleared it either sees this
         * pass and waits for it, or is seen here and the pass is skipped. An
         * admin command that frees queue state relies on that to know nothing
         * holds a request.
         */
        if (!n->dataplane_started) {
            qatomic_store_release(&n->ftl_in_sweep, false);
            if (ps) {
                uint32_t gen = qatomic_load_acquire(&ps->wake_gen);

                qatomic_store_release(&ps->state, FEMU_POLL_QUIESCED);
                smp_mb(); /* publish QUIESCED before rechecking dataplane */
                if (!n->dataplane_started && !n->ftl_stopping) {
                    femu_poll_wait(ps, gen, 0);
                }
                qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
                idle_since = 0;
            } else {
                usleep(100);
            }
            continue;
        }

        /* Service a state query between bursts. */
        if (unlikely(qatomic_read(&n->query_req))) {
            qatomic_set(&n->ftl_in_sweep, true);
            smp_mb();   /* publish the flag before re-reading the pause state */
            if (n->dataplane_started) {
                FemuQueryReq *q = qatomic_xchg(&n->query_req, NULL);

                if (q) {
                    femu_wait_inline_reads(n);
                    if (n_dworkers > 1) {
                        femu_domain_pause_others(n);
                    }
                    if (ftl_owner->sriov_ftl_lock_init) {
                        qemu_mutex_lock(&ftl_owner->sriov_ftl_lock);
                    }
                    femu_query_service(n, q);
                    if (ftl_owner->sriov_ftl_lock_init) {
                        qemu_mutex_unlock(&ftl_owner->sriov_ftl_lock);
                    }
                    if (n_dworkers > 1) {
                        femu_domain_resume_others(n);
                    }
                }
            }
            qatomic_store_release(&n->ftl_in_sweep, false);
        }

        /*
         * A test holds the requests where they are; queries still run. The
         * request number goes back to the setter before the pass decides
         * with the hold read after it, so a hold is in place when the Set
         * returns.
         */
        hold_req = qatomic_load_acquire(&n->test_ftl_hold_req);
        hold = qatomic_read(&n->test_ftl_hold);
        if (unlikely(hold_req != qatomic_read(&n->test_ftl_hold_seen))) {
            smp_mb(); /* observe the hold before checking readers */
            femu_wait_inline_reads(n);
            qatomic_store_release(&n->test_ftl_hold_seen, hold_req);
        }
        if (unlikely(hold)) {
            usleep(100);
            continue;
        }

        busy = false;
        stalled = false;
        for (i = 1; i <= n->nr_pollers &&
             (n_dworkers <= 1 ||
              unlikely(qatomic_load_acquire(&n->ftl_copy_pending))); i++) {
            unsigned room, limit, count;
            bool post = false;

            if (!n->to_ftl[i] || !femu_ring_count(n->to_ftl[i])) {
                continue;
            }
            busy = true;

            /*
             * Publish the flag only around a nonempty burst.
             * Doing it once per pass would put a barrier in the idle spin,
             * which changes how this thread and the pollers interleave.
             */
            qatomic_set(&n->ftl_in_sweep, true);
            smp_mb();   /* publish the flag before re-reading the pause state */
            if (!n->dataplane_started) {
                qatomic_store_release(&n->ftl_in_sweep, false);
                break;
            }
            /*
             * x-ftl-hold changed since this pass read it: take no more
             * requests, so none admitted after a restored hold runs.
             */
            if (unlikely(qatomic_read(&n->test_ftl_hold_req) != hold_req)) {
                qatomic_store_release(&n->ftl_in_sweep, false);
                break;
            }

            /*
             * events_file cfs or power-loss: a parked command ends the
             * FTL work, so no later command changes the media after it.
             */
            if (unlikely(n->fsched) && qatomic_load_acquire(&n->fs_parked)) {
                qatomic_store_release(&n->ftl_in_sweep, false);
                break;
            }

            /*
             * Take a request only when the ring to the poller has room,
             * so this thread never holds one across a pause. A ring that
             * is full leaves the request on to_ftl[i], where the queue
             * drain, Cancel and a pause find it.
             */
            /* a fused pair returns two requests (nvme-fused.c) */
            femu_wait_inline_reads(n);
            room = femu_ftl_ring_room(n, i, n->fused_cw ? 2 : 1);
            if (unlikely(!room)) {
                stalled = true;
                qatomic_store_release(&n->ftl_in_sweep, false);
                continue;
            }

            /*
             * A park or power cut must never strand a prefetched command.
             * A fused command needs the next slot for its second completion.
             */
            limit = n->fsched || n->power_loss || n->fused_cw ? 1 :
                    MIN(room, n_dworkers > 1 ?
                              (unsigned)FEMU_FTL_DOMAIN_BURST :
                              (unsigned)FEMU_FTL_BURST);
            count = femu_ring_dequeue(n->to_ftl[i], batch, limit);
            trace_femu_ftl_burst(i, count);
            /*
             * Fetch the next requests from the submitting core while the
             * first command runs. Keep the single-command path unchanged.
             */
            for (unsigned j = 1; j < count; j++) {
                NvmeRequest *next = batch[j];

                __builtin_prefetch(&next->expire_time, 1, 3);
                __builtin_prefetch(&next->nlb, 0, 3);
                __builtin_prefetch(&next->cmd, 0, 3);
                __builtin_prefetch(&next->write_data, 1, 3);
                __builtin_prefetch(&next->wake_ns, 0, 3);
            }
            if (unlikely(!count)) {
                qatomic_store_release(&n->ftl_in_sweep, false);
                continue;
            }

            /*
             * Command lines of events_file see each command once. A fused
             * pair never matches: its Compare is outside the matchable set,
             * and its Write (req->fused) never comes here, so no action
             * splits the atomic unit the host asked for.
             */
            if (unlikely(n->fsched)) {
                int st = femu_fsched_step(n, batch[0]);

                /* a cfs or power-loss holds it, unrun, until a reclaim */
                if (unlikely(st == FEMU_FS_STEP_PARK)) {
                    qatomic_store_release(&n->ftl_in_sweep, false);
                    break;
                }
                post = st == FEMU_FS_STEP_POST;
            }
            for (unsigned j = 0; j < count; j++) {
                NvmeRequest *req = batch[j];
                NvmeRequest *pair;

                if (unlikely(n->parallel_read_kib) && j + 1 < count) {
                    unsigned taken = femu_read_burst(&worker, i, batch + j,
                                                     count - j);

                    if (taken) {
                        j += taken - 1;
                        continue;
                    }
                }
                if (unlikely(n_dworkers > 1 &&
                             (req->cmd.opcode == NVME_CMD_COPY ||
                              req->ftl_multi_shard))) {
                    femu_domain_pause_others(n);
                    pair = femu_ftl_execute(n, i, req, post);
                    femu_domain_resume_others(n);
                } else {
                    pair = femu_ftl_execute(n, i, req, post);
                }
                if (unlikely(n_dworkers > 1)) {
                    qatomic_dec(&n->ftl_copy_pending);
                }

                if (unlikely(pair)) {
                    assert(count == 1);
                    batch[count++] = pair;
                    break;
                }
            }
            femu_ftl_return(n, i, batch, count);
            qatomic_store_release(&n->ftl_in_sweep, false);
        }
        /* Drain domain worker 0's lock-free ring when ftl_workers > 1. */
        if (n_dworkers > 1 && n->to_ftl_w && n->to_ftl_w[0] &&
            femu_ring_count(n->to_ftl_w[0])) {
            unsigned count;

            busy = true;
            qatomic_set(&n->ftl_in_sweep, true);
            smp_mb(); /* publish the flag before re-reading the pause state */
            if (n->dataplane_started &&
                qatomic_read(&n->test_ftl_hold_req) == hold_req) {
                count = femu_ring_dequeue(n->to_ftl_w[0], batch,
                                          FEMU_FTL_DOMAIN_BURST);
                femu_ftl_run_domain_batch(n, batch, count);
            }
            qatomic_store_release(&n->ftl_in_sweep, false);
        }
        /* A timer can request a refresh even without guest I/O. */
        if (unlikely(n->zns_params.zns_refresh_media &&
                     qatomic_read(&n->zns_refresh_pending))) {
            qatomic_set(&n->ftl_in_sweep, true);
            smp_mb(); /* publish the sweep before checking for a pause */
            if (n->dataplane_started) {
                if (ftl_owner->sriov_ftl_lock_init) {
                    qemu_mutex_lock(&ftl_owner->sriov_ftl_lock);
                }
                zns_refresh_service(n);
                if (ftl_owner->sriov_ftl_lock_init) {
                    qemu_mutex_unlock(&ftl_owner->sriov_ftl_lock);
                }
                busy = true;
            }
            qatomic_store_release(&n->ftl_in_sweep, false);
        }
        /* a full ring waits for the poller: do not spin on it */
        if (unlikely(stalled)) {
            usleep(100);
        }

        /*
         * No request this pass: the pSLC tier may fold, and idle
         * collection and the plm preparation may run, in the idle time.
         */
        idle = unlikely(n->tier_idle || n->gc_idle || n->buffer_bg ||
                        n->oneshot_idle || n->tier_upkeep ||
                        n->durable_at_done || n->plm) &&
               !busy;
        /* a parked cfs or power-loss command freezes the media too */
        if (unlikely(idle && n->fsched) &&
            qatomic_load_acquire(&n->fs_parked)) {
            idle = false;
        }
        if (idle) {
            if (ftl_lock) {
                qemu_mutex_lock(ftl_lock);
            }
            if (n->tier_upkeep) {
                bb_tier_upkeep(n);
            }
            if (n->bb_params.coordinated_idle && n->gc_idle) {
                bb_coordinated_idle(n);
            } else {
                if (n->tier_idle) {
                    bb_tier_idle(n);
                }
                if (n->gc_idle) {
                    bb_gc_idle(n);
                }
            }
            /* after idle collection: the two share gc_idle_fence */
            if (n->plm) {
                bb_plm_idle(n);
            }
            if ((n->buffer_bg || n->durable_at_done || n->oneshot_idle) &&
                !(n->bb_params.coordinated_idle && n->gc_idle)) {
                if (unlikely(n_dworkers > 1)) {
                    femu_domain_pause_others(n);
                    bb_buffer_idle(n);
                    femu_domain_resume_others(n);
                } else {
                    bb_buffer_idle(n);
                }
            }
            if (ftl_lock) {
                qemu_mutex_unlock(ftl_lock);
            }
        }

        /* the query-stats copies of the counters this pass changed */
        if (busy || idle || qatomic_read(&n->stats_dirty) ||
            qatomic_read(&n->stats_epoch) != n->stats_epoch_seen) {
            if (ftl_lock) {
                qemu_mutex_lock(ftl_lock);
            }
            femu_stats_tick(n, busy, idle);
            if (ftl_lock) {
                qemu_mutex_unlock(ftl_lock);
            }
        }
        if (n->idle_backoff) {
            if (busy || stalled || n->fsched || !n->dataplane_started) {
                idle_spins = 0;
            } else if (++idle_spins >= 256) {
                idle_spins = MIN(idle_spins, 261u);
                g_usleep(1u << (idle_spins - 256));
            }
        }
        if (ps) {
            if (busy || stalled || !n->dataplane_started) {
                idle_since = 0;
            } else {
                int64_t now = femu_io_now(n);

                if (!idle_since) {
                    idle_since = now;
                } else if (now - idle_since >= 50 * SCALE_US) {
                    bool has_bg = n->tier_idle || n->gc_idle ||
                                  n->buffer_bg || n->oneshot_idle ||
                                  n->tier_upkeep ||
                                  n->durable_at_done || n->plm;

                    if (femu_ftl_try_park(n, ps, hold_req, has_bg)) {
                        idle_since = 0;
                    }
                }
            }
        }
    }

    if (dworkers) {
        femu_wake_ftl(n, true);
        for (unsigned s = 1; s < n_dworkers; s++) {
            qemu_thread_join(&dworkers[s - 1].thread);
        }
        qemu_vfree(dworkers);
    }
    if (n->parallel_read_kib) {
        worker.count = 0;
        qemu_sem_post(&worker.start);
        qemu_thread_join(&worker.thread);
        qemu_sem_destroy(&worker.done);
        qemu_sem_destroy(&worker.start);
    }
    rcu_unregister_thread();
    return NULL;
}

/* true when some namespace needs the controller's FTL thread running */
bool femu_needs_ftl_thread(FemuCtrl *n)
{
    int i;

    /*
     * A VF is realized inside its PF's realize, before the PF's namespaces
     * are allocated, so the namespace walk below finds none. The VF runs on
     * the PF's medium; decide from the mode it took from the PF. Without an
     * FTL thread its pollers drain the FTL ring themselves, and every VF
     * command completes with no media time at all.
     */
    if (n->sriov_is_vf) {
        return n->femu_mode == FEMU_BBSSD_MODE ||
               n->femu_mode == FEMU_ZNSSD_MODE ||
               n->femu_mode == FEMU_CSD_MODE;
    }
    if (nvme_ns_shared(n) && BBSSD(n)) {
        return true;
    }
    for (i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (ns->allocated && (NS_BBSSD(ns) || NS_ZNSSD(ns) || NS_CSD(ns))) {
            return true;
        }
    }

    return false;
}

/*
 * The handler table of a mode. Open-Channel 1.2 and 2.0 share femu_mode and
 * differ by lver. A mode with no table gets none, and its copies stay empty.
 */
const FemuExtCtrlOps *femu_ext_ops_table(uint8_t mode, uint8_t lver)
{
    switch (mode) {
    case FEMU_OCSSD_MODE:
        return lver == OCSSD12 ? &femu_ocssd12_ext_ops :
               lver == OCSSD20 ? &femu_ocssd20_ext_ops : NULL;
    case FEMU_NOSSD_MODE:
        return &femu_nossd_ext_ops;
    case FEMU_BBSSD_MODE:
        return &femu_bbssd_ext_ops;
    case FEMU_ZNSSD_MODE:
        return &femu_zns_ext_ops;
    case FEMU_CSD_MODE:
        return &femu_csd_ext_ops;
    case FEMU_KVSSD_MODE:
        return &femu_kvssd_ext_ops;
    default:
        return NULL;
    }
}
