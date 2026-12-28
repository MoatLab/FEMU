/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Poller lifetime, request rings and the RAM view used by fast I/O. */
#include "qemu/osdep.h"
#include "system/tcg.h"
#include "qemu/host-utils.h"
#include "nvme.h"
#include "dsa-copy.h"
#include "femu-fsched.h"
#include "femu-internal.h"

static uint64_t femu_compute_slow_path_mask(FemuCtrl *n)
{
    uint64_t m = 0;

    if (n->stage_sets) {
        m |= FEMU_SLOW_STAGE_SETS;
    }
    if (n->io_trace) {
        m |= FEMU_SLOW_IO_TRACE;
    }
    if (n->rate) {
        m |= FEMU_SLOW_RATE;
    }
    if (n->pcie_enabled) {
        m |= FEMU_SLOW_PCIE;
    }
    if (n->fw_enabled) {
        m |= FEMU_SLOW_FW;
    }
    if (n->dram_mbps || n->dram_banks) {
        m |= FEMU_SLOW_DRAM;
    }
    if (n->crypto_mbps) {
        m |= FEMU_SLOW_CRYPTO;
    }
    if (n->power_loss) {
        m |= FEMU_SLOW_POWER_LOSS;
    }
    if (n->fused_cw) {
        m |= FEMU_SLOW_FUSED_CW;
    }
    /* NoSSD has no wear limit. The default read-only policy is inert. */
    if (n->eol_admit || (!NOSSD(n) && n->eol_read_only)) {
        m |= FEMU_SLOW_EOL;
    }
    if (n->ana) {
        m |= FEMU_SLOW_ANA;
    }
    if (n->reservations) {
        m |= FEMU_SLOW_RESERVATIONS;
    }
    if (n->opal || n->kpio) {
        m |= FEMU_SLOW_OPAL_KPIO;
    }
    if (n->cancel) {
        m |= FEMU_SLOW_CANCEL;
    }
    if (n->ns_wp) {
        m |= FEMU_SLOW_NS_WP;
    }
    if (n->power_states) {
        m |= FEMU_SLOW_POWER_STATES;
    }
    if (n->subsys) {
        m |= FEMU_SLOW_SUBSYS;
    }
    if (n->cxl_dev) {
        m |= FEMU_SLOW_CXL_DEV;
    }
    if (n->meta) {
        m |= FEMU_SLOW_META;
    }
    if (n->persist_file) {
        m |= FEMU_SLOW_PERSIST;
    }
    if (n->sriov_max_vfs || n->sriov_is_vf) {
        m |= FEMU_SLOW_SRIOV;
    }
    if (n->ocp) {
        m |= FEMU_SLOW_OCP;
    }
    if (n->fsched) {
        m |= FEMU_SLOW_FSCHED;
    }
    if (n->sdc) {
        m |= FEMU_SLOW_SDC;
    }
    if (n->err_read_unc_ppm || n->err_write_fail_ppm) {
        m |= FEMU_SLOW_ERR_INJECT;
    }
    if (n->nvme_live_mig) {
        m |= FEMU_SLOW_NVME_MIG;
    }
    if (n->hiops_dsa) {
        m |= FEMU_SLOW_HIOPS_DSA;
    }
    if (n->io_causes) {
        m |= FEMU_SLOW_IO_CAUSES;
    }
    if (n->streams) {
        m |= FEMU_SLOW_STREAMS;
    }
    if (n->plp) {
        m |= FEMU_SLOW_PLP;
    }
    if (nvme_ns_shared(n)) {
        m |= FEMU_SLOW_NS_SHARED;
    }
    return m;
}

static bool hiops_cacheable_ram(const MemoryRegionSection *sec)
{
    MemoryRegion *mr = sec->mr;

    /* PCI BARs, including peer CMBs, require live DMA translation. */
    return memory_region_is_ram(mr) && !memory_region_is_ram_device(mr) &&
           !sec->readonly && !memory_region_is_rom(mr) && !mr->rom_device &&
           !memory_region_has_ram_discard_manager(mr) &&
           !object_dynamic_cast(memory_region_owner(mr), TYPE_PCI_DEVICE);
}

/*
 * Scan guest-RAM GPA->HVA sections and refresh fast-path predicates from
 * slow_path_mask. Must run under BQL while pollers are stopped or paused.
 */
static void hiops_rammap_scan(FemuCtrl *n)
{
    AddressSpace *as = pci_get_address_space(&n->parent_obj);
    unsigned mdts_shift = 12 + NVME_CAP_MPSMIN(n->bar.cap) + n->mdts;
    uint64_t gpa = 0;
    const uint64_t gpa_max = 1ULL << 46;
    uint64_t slow, allowed;
    bool bb_inline;
    bool has_mbe = n->mbe && n->mbe->logical_space;

    n->hiops_nram = 0;
    if (n->hiops_rawmap && !n->migratable && !n->test_fuzz && !tcg_enabled() &&
        has_mbe && n->mbe->mode != FEMU_STORE_HOST_SYNC &&
        pci_device_iommu_address_space(&n->parent_obj) ==
        &address_space_memory) {
        RCU_READ_LOCK_GUARD();
        while (gpa < gpa_max &&
               n->hiops_nram < (int)ARRAY_SIZE(n->hiops_ram)) {
            /* A translation miss can span the next RAM section. */
            MemoryRegionSection sec = memory_region_find(as->root, gpa,
                                                         gpa_max - gpa);
            MemoryRegion *mr = sec.mr;
            uint64_t len;

            if (!mr) {
                break;
            }
            gpa = sec.offset_within_address_space;
            len = int128_get64(sec.size);
            if (hiops_cacheable_ram(&sec)) {
                n->hiops_ram[n->hiops_nram].gpa_base = gpa;
                n->hiops_ram[n->hiops_nram].size = len;
                n->hiops_ram[n->hiops_nram].hva_base =
                    memory_region_get_ram_ptr(mr) + sec.offset_within_region;
                n->hiops_nram++;
            }
            memory_region_unref(mr);
            gpa += len;
        }
        /* Put the largest guest-RAM section first for a 1st-iteration hit. */
        for (int i = 1; i < n->hiops_nram; i++) {
            struct HiopsRamEnt tmp = n->hiops_ram[i];
            int j = i - 1;

            while (j >= 0 && n->hiops_ram[j].size < tmp.size) {
                n->hiops_ram[j + 1] = n->hiops_ram[j];
                j--;
            }
            n->hiops_ram[j + 1] = tmp;
        }
    }

    slow = femu_compute_slow_path_mask(n);
    n->slow_path_mask = slow;
    n->mdts_max_bytes = (n->mdts && mdts_shift < 64) ?
                        (UINT64_C(1) << mdts_shift) : UINT64_MAX;
    n->fast_skip_clock_cfg = NOSSD(n) && n->hiops_inline &&
                             !(slow & (FEMU_SLOW_OBS_MASK |
                                       FEMU_SLOW_TIMING_MASK));
    n->fast_batch_clock_cfg = !(slow & FEMU_SLOW_OBS_MASK);
    n->fast_nossd_cfg = n->fast_skip_clock_cfg && n->hiops_nram > 0 &&
                        has_mbe && !(slow & FEMU_SLOW_COMMON_MASK);
    n->fast_ssd_cfg = BBSSD(n) && n->fast_batch_clock_cfg &&
                        n->hiops_nram > 0 && has_mbe &&
                        !(slow & (FEMU_SLOW_COMMON_MASK |
                                  FEMU_SLOW_TIMING_MASK |
                                  FEMU_SLOW_BBSSD_ONLY_MASK));
    n->fast_cpl_cfg = !(slow & (FEMU_SLOW_STAGE_SETS | FEMU_SLOW_FUSED_CW |
                                FEMU_SLOW_TIMING_MASK | FEMU_SLOW_CANCEL |
                                FEMU_SLOW_CXL_DEV | FEMU_SLOW_HIOPS_DSA |
                                FEMU_SLOW_RESERVATIONS | FEMU_SLOW_OCP)) &&
                      n->cqe_size == sizeof(NvmeCqe);
    /*
     * Inline FTL steps need the same isolation the domain workers have,
     * and no controller-wide state that only the FTL thread may touch:
     * the power broker, power states, end-of-life credits, SR-IOV, and
     * the idle work the FTL thread runs over every namespace.
     */
    bb_inline = n->ftl_inline && BBSSD(n) && !n->shared_ftl &&
                (!n->subsys || n->subsys->params.fdp.enabled) &&
                !n->tier_idle && !n->gc_idle && !n->buffer_bg &&
                !n->oneshot_idle && !n->tier_upkeep && !n->cxl_media &&
                ssd_inline_enabled(n->ssd);
    allowed = FEMU_SLOW_EOL | (bb_inline ? FEMU_SLOW_SUBSYS : 0);
    n->lun_inline_cfg = n->ftl_inline && (ZNSSD(n) || bb_inline) &&
                        n->use_ftl_thread &&
                        n->n_ftl_workers <= 1 && n->num_namespaces == 1 &&
                        !n->namespace_modes && !(slow & ~allowed) &&
                        !n->eol_admit && !n->device_mw && !n->plm &&
                        !n->policy_plugin_inst && !n->shared_nand_bus &&
                        !n->zns_params.zns_refresh_media && !n->test_fuzz &&
                        !n->ns_mgmt && !n->durable_at_done &&
                        !n->replay_clock && !n->replay_queued;
    /*
     * End-of-life write protection and FDP placement do not affect
     * ordinary reads on a private inline namespace. The burst stops
     * before writes so they still go through admission and placement.
     * Zoned reads must also pass the usual zone state and boundary
     * checks. All zone changes use the general path.
     */
    if (n->lun_inline_cfg && n->hiops_nram > 0 && has_mbe) {
        n->fast_ssd_cfg = true;
    }
    n->ftl_inline_cfg = n->ftl_inline && n->n_ftl_workers > 1 &&
                        n->ns_ftl_spin && !n->device_mw &&
                        !n->power_states && !n->eol_admit &&
                        !n->sriov_max_vfs && !n->sriov_is_vf &&
                        !n->tier_idle && !n->gc_idle && !n->buffer_bg &&
                        !n->oneshot_idle && !n->tier_upkeep &&
                        !n->durable_at_done && !n->plm;
}

static void hiops_mem_region_add(MemoryListener *listener,
                                 MemoryRegionSection *section)
{
    FemuCtrl *n = container_of(listener, FemuCtrl, hiops_mem_listener);

    if (!n->hiops_listener_registered) {
        return;
    }
    if (hiops_cacheable_ram(section)) {
        n->hiops_ram_dirty = true;
    }
}

static void hiops_mem_region_del(MemoryListener *listener,
                                 MemoryRegionSection *section)
{
    FemuCtrl *n = container_of(listener, FemuCtrl, hiops_mem_listener);

    if (!n->hiops_listener_registered || !n->hiops_nram) {
        return;
    }
    if (memory_region_is_ram(section->mr)) {
        bool resume = nvme_pause_pollers(n);

        n->hiops_nram = 0;
        n->fast_nossd_cfg = false;
        n->fast_ssd_cfg = false;
        n->hiops_ram_dirty = true;
        nvme_resume_pollers(n, resume);
    }
}

static void hiops_mem_commit(MemoryListener *listener)
{
    FemuCtrl *n = container_of(listener, FemuCtrl, hiops_mem_listener);
    bool resume;

    if (!n->hiops_listener_registered || !n->hiops_ram_dirty) {
        return;
    }
    /*
     * A region deletion resumes pollers while the old view is still
     * visible. Only rebuild here, after the new view has been installed.
     * Already paused controllers stay paused across the scan.
     */
    resume = n->dataplane_started && nvme_pause_pollers(n);
    n->hiops_ram_dirty = false;
    hiops_rammap_scan(n);
    nvme_resume_pollers(n, resume);
}

void hiops_rammap_build(FemuCtrl *n)
{
    hiops_rammap_scan(n);
    if (n->hiops_nram > 0 && !n->hiops_listener_registered) {
        n->hiops_mem_listener = (MemoryListener) {
            .name = "femu-hiops-ram",
            .region_add = hiops_mem_region_add,
            .region_del = hiops_mem_region_del,
            .commit = hiops_mem_commit,
        };
        memory_listener_register(&n->hiops_mem_listener,
                                 pci_get_address_space(&n->parent_obj));
        n->hiops_ram_dirty = false;
        n->hiops_listener_registered = true;
    }
}

void hiops_rammap_teardown(FemuCtrl *n)
{
    if (n->hiops_listener_registered) {
        n->hiops_listener_registered = false;
        n->hiops_ram_dirty = false;
        memory_listener_unregister(&n->hiops_mem_listener);
    }
    n->hiops_nram = 0;
    n->fast_nossd_cfg = false;
    n->fast_ssd_cfg = false;
}

/*
 * The slots of each request ring of a poller. A request is one of the
 * objects of a submission queue, and it is in one place at a time, so a
 * ring that holds the objects of all queues of a poller is never full:
 *
 *   queues of a poller  <=  ceil(queues / pollers)
 *   objects of a queue  <=  entries + 1           (QSIZE <= MQES)
 *   slots  =  pow2ceil(product + 1), a ring keeps one slot empty
 *
 * FEMU_MAX_INF_REQS is the least, so a default device keeps its rings.
 */
static uint32_t nvme_ring_slots(FemuCtrl *n)
{
    uint64_t sqs = 1 + (n->nr_io_queues - 1) / n->nr_pollers;
    uint64_t reqs = sqs * ((uint64_t)n->max_q_ents + 1);

    /* qtest only: a small ring that the queues can fill, 4 to 65536 */
    if (n->test_ring_slots) {
        return pow2ceil(MIN(MAX(n->test_ring_slots, 4), FEMU_MAX_INF_REQS));
    }
    return MAX((uint64_t)FEMU_MAX_INF_REQS, pow2ceil(reqs + 1));
}

static void nvme_init_poller(FemuCtrl *n)
{
    uint32_t slots;
    int i;

    n->nr_pollers = femu_poller_count(n);

    nvme_irq_bind_pollers(n);

    n->cpl_backlog = g_new0(NvmeCplBacklog, n->nr_pollers + 1);
    for (i = 1; i <= n->nr_pollers; i++) {
        QTAILQ_INIT(&n->cpl_backlog[i]);
    }
    /* events_file hang: per poller, the requests it holds with no CQE */
    if (n->fsched) {
        size_t fbytes = sizeof(FemuPollerAck) * (n->nr_pollers + 1);

        n->fs_hung = g_new0(union cq_req_list, n->nr_pollers + 1);
        n->fs_fence_ack = qemu_memalign(64, fbytes);
        memset(n->fs_fence_ack, 0, fbytes);
        for (i = 1; i <= n->nr_pollers; i++) {
            QTAILQ_INIT(&n->fs_hung[i]);
        }
    }

    /* poller quiesce flags (1-based poller indices); see poller_in_sweep */
    if (!n->poller_in_sweep) {
        size_t bytes = sizeof(FemuSweep) * (n->nr_pollers + 1);

        n->poller_in_sweep = qemu_memalign(64, bytes);
        memset(n->poller_in_sweep, 0, bytes);
    }
    if (n->poll_adaptive && !n->poller_sleep) {
        size_t bytes = sizeof(FemuPollSleep) * (n->nr_pollers + 1);

        n->poller_sleep = qemu_memalign(64, bytes);
        for (i = 0; i <= n->nr_pollers; i++) {
            femu_poll_sleep_init(&n->poller_sleep[i]);
        }
    }
    if (!n->adm_freeze_ack) {
        size_t abytes = sizeof(FemuPollerAck) * (n->nr_pollers + 1);

        n->adm_freeze_ack = qemu_memalign(64, abytes);
        memset(n->adm_freeze_ack, 0, abytes);
    }

    /*
     * per-poller I/O counters, cacheline-isolated (1-based); see FemuPollerCtr.
     * qemu_memalign(64) so each slot's QEMU_ALIGNED(64) padding actually lands
     * on its own cacheline (g_malloc0 would not guarantee 64-byte alignment).
     */
    if (!n->poller_ctr) {
        size_t ctr_sz = sizeof(FemuPollerCtr) * (n->nr_pollers + 1);
        n->poller_ctr = qemu_memalign(64, ctr_sz);
        memset(n->poller_ctr, 0, ctr_sz);
        /* Asynchronous DMA cannot hold a range lock across pollers. */
        if (n->hiops_dsa && n->nr_pollers == 1 && !n->dsa_ctx) {
            n->dsa_ctx = g_new0(struct DsaCopyCtx *, n->nr_pollers + 1);
        }
    }
    if (n->io_stages && !n->stage_sets) {
        n->stage_sets = g_new0(FemuStageSet, n->nr_pollers + 1);
    }
    if (n->stage_ns && !n->stage_ns_sets) {
        n->stage_ns_sets = g_new0(FemuStageSet, (n->nr_pollers + 1) *
                                  FEMU_STAGE_NS * FEMU_STAGE_CLASSES);
    }
    if (n->io_causes_detail && !n->dep_ring.entries) {
        qemu_spin_init(&n->dep_ring_lock);
        if (!femu_dep_ring_init(&n->dep_ring, 4096)) {
            femu_err("Failed to allocate causal dependency ring\n");
            abort();
        }
    }

    /* Coperd: we put NvmeRequest into these rings */
    slots = nvme_ring_slots(n);
    n->to_ftl = g_malloc0(sizeof(struct rte_ring *) * (n->nr_pollers + 1));
    for (i = 1; i <= n->nr_pollers; i++) {
        n->to_ftl[i] = femu_ring_create(FEMU_RING_TYPE_MP_SC, slots);
        if (!n->to_ftl[i]) {
            femu_err("Failed to create ring (n->to_ftl) ...\n");
            abort();
        }
        assert(rte_ring_empty(n->to_ftl[i]));
    }
    if (n->n_ftl_workers > 1) {
        uint64_t total_reqs = (uint64_t)n->nr_io_queues *
                              ((uint64_t)n->max_q_ents + 1);
        uint32_t wslots = MAX(slots, (uint32_t)pow2ceil(total_reqs + 1));

        n->to_ftl_w = g_malloc0(sizeof(struct rte_ring *) * n->n_ftl_workers);
        for (uint32_t s = 0; s < n->n_ftl_workers; s++) {
            n->to_ftl_w[s] = femu_ring_create(FEMU_RING_TYPE_MP_SC, wslots);
            if (!n->to_ftl_w[s]) {
                femu_err("Failed to create ring (n->to_ftl_w) ...\n");
                abort();
            }
            assert(rte_ring_empty(n->to_ftl_w[s]));
        }
    }

    n->to_poller = g_malloc0(sizeof(struct rte_ring *) * (n->nr_pollers + 1));
    for (i = 1; i <= n->nr_pollers; i++) {
        n->to_poller[i] = femu_ring_create(FEMU_RING_TYPE_MP_SC, slots);
        if (!n->to_poller[i]) {
            femu_err("Failed to create ring (n->to_poller) ...\n");
            abort();
        }
        assert(rte_ring_empty(n->to_poller[i]));
    }

    n->pq = g_malloc0(sizeof(FemuCplQueue *) * (n->nr_pollers + 1));
    for (i = 1; i <= n->nr_pollers; i++) {
        n->pq[i] = femu_cplq_init(slots);
        if (!n->pq[i]) {
            femu_err("Failed to create completion queue (n->pq) ...\n");
            abort();
        }
    }

    /*
     * x-fuzz: the rings and queues above exist, but no thread serves them,
     * so every path the generic fuzzer reaches runs on its own thread.
     */
    if (n->test_fuzz) {
        return;
    }

    n->poller = g_malloc0(sizeof(QemuThread) * (n->nr_pollers + 1));
    /*
     * The threads read this for as long as they run, so it is released with
     * them rather than here; it used to be released nowhere.
     */
    NvmePollerThreadArgument *args = g_malloc0(
        sizeof(NvmePollerThreadArgument) * (n->nr_pollers + 1));
    uint32_t base = 0;

    n->poller_args = args;
    for (i = 1; i <= n->nr_pollers; i++) {
        args[i].n = n;
        args[i].index = i;
        /* Pack each stride contiguously, one bit per configured SQ. */
        args[i].sq_base = base;
        base += 1 + (n->nr_io_queues - i) / n->nr_pollers;
        /*
         * Thread name must fit the kernel's 15-char TASK_COMM_LEN limit
         * (incl. NUL), or pthread_setname_np() silently fails and the poller
         * inherits its creator's comm (e.g. "CPU N/KVM"). That misnames the
         * pollers, breaking per-thread identification and CPU pinning. Keep
         * "femu-poller" (11 chars) rather than the 16-char "femu-nvme-poller".
         */
        qemu_thread_create(&n->poller[i], "femu-poller", nvme_poller,
                &args[i], QEMU_THREAD_JOINABLE);
        femu_debug("femu-poller [%d] created ...\n", i - 1);
    }
}

/*
 * Allocate poller resources without admitting commands. Migration installs
 * queues while the workers remain paused. On a normal controller enable,
 * the shadow doorbell buffer is an optional host optimisation, and a host that
 * never configures one drives the doorbell registers instead. The poller
 * threads are created once and survive a reset, which only clears
 * dataplane_started until the next enable.
 */
void nvme_prepare_dataplane(FemuCtrl *n)
{
    if (!n->poller_on) {
        nvme_init_poller(n);
        n->poller_on = true;
    }
    hiops_rammap_build(n);
}

void nvme_start_dataplane(FemuCtrl *n)
{
    nvme_prepare_dataplane(n);
    /* the FTL thread publishes the query-stats copies again */
    qatomic_inc(&n->stats_epoch);
    smp_mb();   /* the epoch lands before the flag */
    /* x-fuzz: no poller runs, so the I/O path stays stopped */
    if (!n->test_fuzz) {
        if (n->ftl_thread_running) {
            qemu_event_set(&n->ftl_start);
        }
        if (nvme_defer_start(n)) {
            return;
        }
        n->dataplane_started = true;
        nvme_wake_all_workers(n, true);
    }
}

/*
 * Stop and join the poller threads. Everything they reach -- the queues, the
 * rings, and each namespace's mode state -- is freed during teardown, so they
 * must be gone before any of it is released.
 */
void femu_stop_pollers(FemuCtrl *n)
{
    int i;

    if (!n->poller) {
        return;   /* the host never enabled the controller */
    }

    qatomic_store_release(&n->poller_stopping, true);
    smp_mb();   /* publish the flag before waiting on the threads to see it */
    nvme_wake_all_pollers(n, true);
    for (i = 1; i <= n->nr_pollers; i++) {
        qemu_thread_join(&n->poller[i]);
    }
    g_free(n->poller);
    n->poller = NULL;
}

void nvme_destroy_poller(FemuCtrl *n)
{
    int i;
    femu_debug("Destroying NVMe poller !!\n");

    for (i = 1; i <= n->nr_pollers; i++) {
        femu_cplq_free(n->pq[i]);
        femu_ring_free(n->to_poller[i]);
        femu_ring_free(n->to_ftl[i]);
    }
    if (n->to_ftl_w) {
        for (uint32_t s = 0; s < n->n_ftl_workers; s++) {
            femu_ring_free(n->to_ftl_w[s]);
        }
        g_free(n->to_ftl_w);
        n->to_ftl_w = NULL;
    }

    g_free(n->pq);
    n->pq = NULL;
    g_free(n->to_poller);
    n->to_poller = NULL;
    g_free(n->to_ftl);
    n->to_ftl = NULL;
    /* the threads are joined by now, so what they were reading can go */
    g_free(n->poller_args);
    n->poller_args = NULL;
    g_free(n->cpl_backlog);
    /* unplug gave back every hung request in femu_events_free() */
    g_clear_pointer(&n->fs_hung, g_free);
    qemu_vfree(n->fs_fence_ack);
    n->fs_fence_ack = NULL;
    qemu_vfree(n->poller_in_sweep);
    n->poller_in_sweep = NULL;
    if (n->poller_sleep) {
        for (i = 0; i <= n->nr_pollers; i++) {
            femu_poll_sleep_destroy(&n->poller_sleep[i]);
        }
        qemu_vfree(n->poller_sleep);
        n->poller_sleep = NULL;
    }
    qemu_vfree(n->adm_freeze_ack);
    n->adm_freeze_ack = NULL;
    if (n->dsa_ctx) {
        for (i = 1; i <= n->nr_pollers; i++) {
            if (n->dsa_ctx[i]) {
                dsa_copy_close(n->dsa_ctx[i]);
                n->dsa_ctx[i] = NULL;
            }
        }
        g_free(n->dsa_ctx);
        n->dsa_ctx = NULL;
    }
    qemu_vfree(n->poller_ctr);   /* allocated with qemu_memalign */
    n->poller_ctr = NULL;
    g_free(n->stage_sets);
    n->stage_sets = NULL;
    g_clear_pointer(&n->stage_ns_sets, g_free);
    g_clear_pointer(&n->stage_cleared, g_free);
    femu_dep_ring_free(&n->dep_ring);
}
