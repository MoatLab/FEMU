/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * QEMU VMState live migration for FEMU NVMe controllers.
 *
 * Opt-in via migratable=on (default off installs a migration blocker to
 * preserve existing unmigratable behavior). Backing-store DRAM is allocated
 * as a dirty-tracked QEMU RAMBlock (memory_region_init_ram), so arbitrary
 * device capacities migrate iteratively via QEMU RAM migration. Controller
 * registers, MSI-X tables, NVMe features, shadow doorbell GPAs, Admin and
 * I/O queue descriptors, and BBSSD FTL state (with timestamp rebase) travel
 * via VMState, with VM-stop quiesce/drain and transactional post_load.
 */
#include "qemu/osdep.h"
#include "hw/pci/msix.h"
#include "migration/blocker.h"
#include "migration/vmstate.h"
#include "qapi/error.h"
#include "system/runstate.h"
#include "nvme.h"
#include "femu-fsched.h"
#include "femu-migrate.h"
#include "femu-stream.h"
#include "bbssd/ftl.h"

#define FEMU_MIG_Q_ACTIVE    (1u << 0)
#define FEMU_MIG_Q_IRQ       (1u << 1)
#define FEMU_MIG_Q_DISCONTIG (1u << 2)

static uint64_t fnv1a_u64(uint64_t h, uint64_t v)
{
    for (int i = 0; i < 8; i++) {
        h ^= (v >> (i * 8)) & 0xff;
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t femu_migrate_config_digest(const FemuCtrl *n)
{
    uint64_t h = 14695981039346656037ULL;

    h = fnv1a_u64(h, (uint64_t)n->femu_mode);
    h = fnv1a_u64(h, (uint64_t)n->memsz);
    h = fnv1a_u64(h, (uint64_t)n->num_namespaces);
    h = fnv1a_u64(h, (uint64_t)n->nr_io_queues);
    h = fnv1a_u64(h, (uint64_t)n->cmbsz);
    h = fnv1a_u64(h, (uint64_t)n->lba_index);
    h = fnv1a_u64(h, (uint64_t)n->meta);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.secsz);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.secs_per_pg);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.pgs_per_blk);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.blks_per_pl);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.pls_per_lun);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.luns_per_ch);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.nchs);
    h = fnv1a_u64(h, (uint64_t)n->op_pcent);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.iu_pages);
    if (n->bb_params.mapping_scheme) {
        for (const char *p = n->bb_params.mapping_scheme; *p; p++) {
            h = fnv1a_u64(h, (uint64_t)(unsigned char)*p);
        }
    }
    return h;
}

static bool femu_mig_rings_empty(FemuCtrl *n)
{
    for (int p = 1; p <= n->nr_pollers; p++) {
        if (n->to_ftl && n->to_ftl[p] && femu_ring_count(n->to_ftl[p])) {
            return false;
        }
        if (n->to_poller && n->to_poller[p] &&
            femu_ring_count(n->to_poller[p])) {
            return false;
        }
        if (n->pq && n->pq[p] && femu_cplq_size(n->pq[p])) {
            return false;
        }
    }
    if (n->to_ftl_w) {
        for (uint32_t w = 0; w < n->n_ftl_workers; w++) {
            if (n->to_ftl_w[w] && femu_ring_count(n->to_ftl_w[w])) {
                return false;
            }
        }
    }
    return true;
}

static void femu_mig_dirty_hva(uint64_t hva, uint64_t len)
{
    MemoryRegion *mr;
    ram_addr_t off;

    if (!hva || !len) {
        return;
    }
    RCU_READ_LOCK_GUARD();
    mr = memory_region_from_host((void *)hva, &off);
    if (mr) {
        memory_region_set_dirty(mr, off, len);
    }
}

/*
 * The pollers store CQ entries, EventIdx hints and seeded shadow doorbells
 * through persistent host mappings of guest RAM, which carry no dirty mark.
 * Once the device is quiesced, mark those pages so the final RAM pass sends
 * them; the guest stopped first, so nothing changes them afterwards.
 */
static void femu_mig_dirty_queues(FemuCtrl *n)
{
    for (uint32_t i = 0; n->cq && i <= n->nr_io_queues; i++) {
        NvmeCQueue *cq = n->cq[i];

        if (cq && cq->dma_addr_hva) {
            femu_mig_dirty_hva(cq->dma_addr_hva, cq->dma_map_len);
        }
    }
    femu_mig_dirty_hva(n->dbs_addr_hva, n->dbbuf_map_len);
    femu_mig_dirty_hva(n->eis_addr_hva, n->dbbuf_map_len);
}

/* Completions parked because their CQ is full; only the guest frees them. */
static bool femu_mig_backlog_empty(FemuCtrl *n)
{
    for (int p = 1; n->cpl_backlog && p <= n->nr_pollers; p++) {
        if (!QTAILQ_EMPTY(&n->cpl_backlog[p])) {
            return false;
        }
    }
    return true;
}

/*
 * Freeze SQ admission, drain all in-flight FTL and poller queues to zero,
 * and pause pollers cleanly. Called when the VM stops (migration downtime,
 * pause, or savevm).
 */
static bool femu_mig_quiesce(FemuCtrl *n)
{
    int64_t deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
    uint32_t seq;
    bool resume;

    if (n->mig_vm_stopped) {
        return true;
    }
    if (!n->dataplane_started) {
        n->mig_resume_pollers = false;
        n->mig_vm_stopped = true;
        return true;
    }

    /* 1. Freeze SQ admission so pollers stop pulling new SQEs. */
    if (n->poller_on && n->adm_freeze_ack) {
        seq = ++n->adm_freeze_seq;
        if (!seq) {
            seq = ++n->adm_freeze_seq;
        }
        qatomic_store_release(&n->adm_freeze, seq);
        nvme_wake_all_workers(n, true);

        for (int p = 1; p <= n->nr_pollers; p++) {
            uint32_t spins = 0;

            while (qatomic_load_acquire(&n->adm_freeze_ack[p].val) != seq) {
                if (g_get_monotonic_time() > deadline) {
                    nvme_thaw(n);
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
    }

    /* 2. Drain to_ftl, to_poller, and pq[] while pollers post completions. */
    {
        uint32_t spins = 0;

        while (!femu_mig_rings_empty(n)) {
            if (g_get_monotonic_time() > deadline) {
                nvme_thaw(n);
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

    /* 3. Pause pollers and FTL thread cleanly. */
    resume = nvme_pause_pollers(n);

    /*
     * A completion waiting for CQ space can only move once the guest frees
     * a slot, and the guest is stopped. Neither side may keep it, so refuse
     * the stop for migration purposes rather than lose the command.
     */
    if (!femu_mig_backlog_empty(n)) {
        nvme_resume_pollers(n, resume);
        nvme_thaw(n);
        return false;
    }

    /* 4. Deliver interrupts held below the coalescing threshold. */
    n->mig_resume_pollers = resume;
    nvme_ic_flush(n);
    femu_mig_dirty_queues(n);
    n->mig_vm_stopped = true;
    return true;
}

static void femu_mig_vm_state_change(void *opaque, bool running,
                                     RunState state)
{
    FemuCtrl *n = opaque;

    if (!running) {
        femu_mig_quiesce(n);
        return;
    }
    if (n->mig_vm_stopped) {
        bool resume = n->mig_resume_pollers;

        n->mig_vm_stopped = false;
        n->mig_resume_pollers = false;
        nvme_thaw(n);
        nvme_resume_pollers(n, resume);
    }
}

bool femu_migrate_init(FemuCtrl *n, Error **errp)
{
    if (n->migratable) {
        if (n->sriov_is_vf || n->sriov_max_vfs > 0 || n->shared_storage ||
            n->cxl_dev || n->subsys) {
            error_setg(errp, "femu: migratable=on is not supported with "
                       "SR-IOV, shared storage, femu-subsys, or cxl_ssd");
            return false;
        }
        if (!BBSSD(n)) {
            error_setg(errp, "femu: migratable=on requires bbssd mode");
            return false;
        }
        if (n->nr_io_queues >= FEMU_MIG_MAX_Q) {
            error_setg(errp, "femu: migratable=on supports at most %u I/O "
                       "queues", FEMU_MIG_MAX_Q - 1);
            return false;
        }
        if (n->vwc || n->power_loss) {
            error_setg(errp, "femu: migratable=on is not supported with "
                       "volatile write cache or power_loss");
            return false;
        }
        if (n->num_namespaces > 1 || n->meta > 0 || n->cmbsz > 0 ||
            n->events_file) {
            error_setg(errp, "femu: migratable=on currently requires a single "
                       "namespace without metadata/PI, CMB, or events_file");
            return false;
        }
        n->mig_vmstate_cb =
            qemu_add_vm_change_state_handler(femu_mig_vm_state_change, n);
        return true;
    }
    error_setg(&n->migration_blocker,
               "femu: live migration requires migratable=on");
    if (migrate_add_blocker(&n->migration_blocker, errp) < 0) {
        return false;
    }
    return true;
}

void femu_migrate_exit(FemuCtrl *n)
{
    if (n->mig_vmstate_cb) {
        qemu_del_vm_change_state_handler(n->mig_vmstate_cb);
        n->mig_vmstate_cb = NULL;
    }
    migrate_del_blocker(&n->migration_blocker);
    g_clear_pointer(&n->mig_ftl_buf, g_free);
    g_clear_pointer(&n->mig_data_buf, g_free);
    n->mig_ftl_len = 0;
    n->mig_data_len = 0;
}

static int femu_vmstate_pre_save(void *opaque)
{
    FemuCtrl *n = opaque;
    uint32_t qmax = MIN((uint32_t)(n->nr_io_queues + 1),
                        (uint32_t)FEMU_MIG_MAX_Q);

    if (!femu_mig_quiesce(n)) {
        return -EBUSY;
    }
    if (!femu_mig_rings_empty(n)) {
        return -EBUSY;
    }
    n->mig_was_enabled = NVME_CC_EN(n->bar.cc) != 0;

    n->mig_hdr.magic = FEMU_MIG_MAGIC;
    n->mig_hdr.version = FEMU_MIG_VERSION;
    n->mig_hdr.config_digest = femu_migrate_config_digest(n);
    n->mig_hdr.feature_mask = (n->cmbsz ? 1ULL : 0ULL) |
                              (BBSSD(n) ? 2ULL : 0ULL) |
                              ((n->dbs_addr && n->eis_addr) ? 4ULL : 0ULL);
    n->mig_hdr.epoch++;
    n->mig_hdr.model_now_ns = femu_dev_now(n);

    memset(n->mig_sq, 0, sizeof(n->mig_sq));
    memset(n->mig_cq, 0, sizeof(n->mig_cq));
    n->mig_n_sq = qmax;
    n->mig_n_cq = qmax;

    for (uint32_t i = 0; i < qmax; i++) {
        if (n->cq && n->cq[i]) {
            NvmeCQueue *cq = n->cq[i];

            n->mig_cq[i].qid = cq->cqid;
            n->mig_cq[i].size = (uint16_t)cq->size;
            n->mig_cq[i].head = (uint16_t)cq->head;
            n->mig_cq[i].tail = (uint16_t)cq->tail;
            n->mig_cq[i].peer_or_vec = (uint16_t)cq->vector;
            n->mig_cq[i].phase_or_prio = cq->phase;
            n->mig_cq[i].flags = FEMU_MIG_Q_ACTIVE |
                                 (cq->irq_enabled ? FEMU_MIG_Q_IRQ : 0) |
                                 (cq->phys_contig ? 0 : FEMU_MIG_Q_DISCONTIG);
            n->mig_cq[i].dma_addr = cq->dma_addr;
        }
        if (n->sq && n->sq[i]) {
            NvmeSQueue *sq = n->sq[i];

            n->mig_sq[i].qid = sq->sqid;
            n->mig_sq[i].size = (uint16_t)sq->size;
            n->mig_sq[i].head = (uint16_t)sq->head;
            n->mig_sq[i].tail = (uint16_t)sq->tail;
            n->mig_sq[i].peer_or_vec = sq->cqid;
            n->mig_sq[i].phase_or_prio = sq->qprio;
            n->mig_sq[i].flags = FEMU_MIG_Q_ACTIVE |
                                 (sq->phys_contig ? 0 : FEMU_MIG_Q_DISCONTIG);
            n->mig_sq[i].dma_addr = sq->dma_addr;
        }
    }

    /* Serialize BBSSD FTL state (single or sharded via FemuStateStream v2). */
    g_clear_pointer(&n->mig_ftl_buf, g_free);
    n->mig_ftl_len = 0;
    if (BBSSD(n) && n->ssd) {
        NvmeNamespace *ns0 = &n->namespaces[0];

        if (ns0->nr_ssd_shards > 1) {
            FemuStreamWriter sw;
            size_t slen = 0;

            femu_stream_writer_init(&sw);
            for (uint32_t sh = 0; sh < ns0->nr_ssd_shards; sh++) {
                GByteArray *arr = ssd_persist_save(ns0->ssd_shards[sh],
                                                   n->mig_hdr.config_digest,
                                                   2, false);
                bool ok;

                if (!arr) {
                    femu_stream_writer_destroy(&sw);
                    return -EIO;
                }
                ok = femu_stream_write_chunk(&sw, FEMU_CHUNK_FTL_SHARD,
                                             (uint16_t)sh, arr->data, arr->len);
                g_byte_array_free(arr, true);
                if (!ok) {
                    femu_stream_writer_destroy(&sw);
                    return -EIO;
                }
            }
            n->mig_ftl_buf = femu_stream_writer_finish(&sw, &slen);
            if (!n->mig_ftl_buf || slen > FEMU_STREAM_MAX_BYTES) {
                g_clear_pointer(&n->mig_ftl_buf, g_free);
                return -EIO;
            }
            n->mig_ftl_len = (uint32_t)slen;
        } else {
            GByteArray *arr = ssd_persist_save(n->ssd,
                                               n->mig_hdr.config_digest,
                                               2, false);

            if (!arr) {
                return -EIO;
            }
            if (arr->len > FEMU_STREAM_MAX_BYTES) {
                g_byte_array_free(arr, true);
                return -EIO;
            }
            n->mig_ftl_len = arr->len;
            n->mig_ftl_buf = g_byte_array_free(arr, false);
        }
    }

    /*
     * Backing-store DRAM is migrated natively via QEMU's dirty-tracked RAM
     * migration stream (b->mig_mr or private hostmem). Keep mig_data_len=0
     * on the wire and record the logical capacity in mig_last_data_bytes.
     */
    g_clear_pointer(&n->mig_data_buf, g_free);
    n->mig_data_len = 0;
    n->mig_last_ftl_bytes = n->mig_ftl_len;
    n->mig_last_data_bytes = (n->mbe && n->mbe->size > 0) ?
        (uint32_t)MIN((uint64_t)n->mbe->size, (uint64_t)UINT32_MAX) : 0;
    n->mig_saves++;
    return 0;
}

static void femu_vmstate_post_save(void *opaque)
{
    FemuCtrl *n = opaque;

    g_clear_pointer(&n->mig_ftl_buf, g_free);
    g_clear_pointer(&n->mig_data_buf, g_free);
    n->mig_ftl_len = 0;
    n->mig_data_len = 0;
    /*
     * Leave pollers quiesced here: if migration completes the source stays
     * stopped; if migration is cancelled or fails, QEMU's VM state change
     * handler resumes the source cleanly.
     */
}

static int femu_vmstate_pre_load(void *opaque)
{
    FemuCtrl *n = opaque;

    /*
     * Clear any previously active queues/dataplane (e.g. loadvm onto a live
     * VM) before VMState overwrites BAR/queue fields, preventing leaks and
     * dangling queue state.
     */
    if (n->dataplane_started || (n->sq && n->sq[0]) || (n->cq && n->cq[0])) {
        nvme_clear_ctrl(n, false, FEMU_FS_WHY_RESET);
    }
    g_clear_pointer(&n->mig_ftl_buf, g_free);
    g_clear_pointer(&n->mig_data_buf, g_free);
    n->mig_ftl_len = 0;
    n->mig_data_len = 0;
    return 0;
}

static bool femu_mig_remap_dbbuf(FemuCtrl *n)
{
    AddressSpace *as = pci_get_address_space(&n->parent_obj);
    uint64_t dbs_addr = n->dbs_addr;
    uint64_t eis_addr = n->eis_addr;
    dma_addr_t dbs_tlen = n->page_size;
    dma_addr_t eis_tlen = n->page_size;
    void *dbs_hva, *eis_hva;
    uint32_t dbbuf_entry_sz = 1u << (2 + n->db_stride);

    if (n->dbs_addr_hva) {
        dma_memory_unmap(as, (void *)n->dbs_addr_hva, n->dbbuf_map_len,
                         DMA_DIRECTION_FROM_DEVICE, 0);
        n->dbs_addr_hva = 0;
    }
    if (n->eis_addr_hva) {
        dma_memory_unmap(as, (void *)n->eis_addr_hva, n->dbbuf_map_len,
                         DMA_DIRECTION_FROM_DEVICE, 0);
        n->eis_addr_hva = 0;
    }
    if (!dbs_addr || !eis_addr) {
        return true;
    }
    dbs_hva = dma_memory_map(as, dbs_addr, &dbs_tlen,
                             DMA_DIRECTION_FROM_DEVICE,
                             MEMTXATTRS_UNSPECIFIED);
    eis_hva = dma_memory_map(as, eis_addr, &eis_tlen,
                             DMA_DIRECTION_FROM_DEVICE,
                             MEMTXATTRS_UNSPECIFIED);
    if (!dbs_hva || !eis_hva || dbs_tlen < n->page_size ||
        eis_tlen < n->page_size) {
        if (dbs_hva) {
            dma_memory_unmap(as, dbs_hva, dbs_tlen,
                             DMA_DIRECTION_FROM_DEVICE, 0);
        }
        if (eis_hva) {
            dma_memory_unmap(as, eis_hva, eis_tlen,
                             DMA_DIRECTION_FROM_DEVICE, 0);
        }
        return false;
    }

    n->dbs_addr_hva = (uint64_t)dbs_hva;
    n->eis_addr_hva = (uint64_t)eis_hva;
    n->dbbuf_map_len = n->page_size;

    if (n->sq && n->sq[0]) {
        n->sq[0]->eventidx_addr_hva = n->eis_addr_hva;
    }
    if (n->cq && n->cq[0]) {
        n->cq[0]->eventidx_addr_hva = n->eis_addr_hva + dbbuf_entry_sz;
    }
    for (uint32_t i = 1; i <= n->nr_io_queues; i++) {
        uint64_t sq_off = (uint64_t)(2 * i) * dbbuf_entry_sz;
        uint64_t cq_off = (uint64_t)(2 * i + 1) * dbbuf_entry_sz;

        if (n->sq && n->sq[i]) {
            n->sq[i]->db_addr = dbs_addr + sq_off;
            n->sq[i]->db_addr_hva = n->dbs_addr_hva + sq_off;
            n->sq[i]->eventidx_addr = eis_addr + sq_off;
            n->sq[i]->eventidx_addr_hva = n->eis_addr_hva + sq_off;
            n->sq[i]->last_eventidx = UINT32_MAX;
        }
        if (n->cq && n->cq[i]) {
            n->cq[i]->db_addr = dbs_addr + cq_off;
            n->cq[i]->db_addr_hva = n->dbs_addr_hva + cq_off;
            n->cq[i]->eventidx_addr = eis_addr + cq_off;
            n->cq[i]->eventidx_addr_hva = n->eis_addr_hva + cq_off;
            n->cq[i]->last_eventidx = UINT32_MAX;
        }
    }
    return true;
}

static int femu_vmstate_post_load(void *opaque, int version_id)
{
    FemuCtrl *n = opaque;
    uint64_t expected_digest = femu_migrate_config_digest(n);
    uint32_t qmax = MIN((uint32_t)(n->nr_io_queues + 1),
                        (uint32_t)FEMU_MIG_MAX_Q);
    SsdPersistKey key = {
        .digest = expected_digest,
        .digest1 = expected_digest,
        .aging = false,
    };
    bool mutated = false;
    int ret = 0;

    /* 1. Validate header and FTL payload BEFORE mutating live state. */
    if (n->mig_hdr.magic != FEMU_MIG_MAGIC ||
        n->mig_hdr.version != FEMU_MIG_VERSION ||
        n->mig_hdr.config_digest != expected_digest) {
        ret = -EINVAL;
        goto out;
    }
    if (BBSSD(n) && n->ssd) {
        NvmeNamespace *ns0 = &n->namespaces[0];
        Error *err = NULL;

        if (!n->mig_ftl_buf || !n->mig_ftl_len ||
            n->mig_ftl_len > FEMU_STREAM_MAX_BYTES) {
            ret = -EINVAL;
            goto out;
        }
        if (ns0->nr_ssd_shards > 1) {
            FemuStreamReader sr;
            uint32_t seen_shards = 0;

            if (!femu_stream_reader_init(&sr, n->mig_ftl_buf, n->mig_ftl_len) ||
                sr.nr_chunks != ns0->nr_ssd_shards) {
                ret = -EINVAL;
                goto out;
            }
            while (seen_shards < ns0->nr_ssd_shards) {
                uint16_t ctype = 0, inst = 0;
                const uint8_t *cdata = NULL;
                size_t clen = 0;

                if (!femu_stream_read_next(&sr, &ctype, &inst, &cdata, &clen) ||
                    ctype != FEMU_CHUNK_FTL_SHARD || inst != seen_shards ||
                    !ssd_persist_load(ns0->ssd_shards[inst], cdata, clen,
                                      &key, false, &err)) {
                    error_free(err);
                    ret = -EINVAL;
                    goto out;
                }
                seen_shards++;
            }
        } else if (!ssd_persist_load(n->ssd, n->mig_ftl_buf, n->mig_ftl_len,
                                     &key, false, &err)) {
            error_free(err);
            ret = -EINVAL;
            goto out;
        }
    }

    /* 2. Commit validated FTL state and rebase media timestamps. */
    mutated = true;
    if (BBSSD(n) && n->ssd && n->mig_ftl_buf && n->mig_ftl_len) {
        NvmeNamespace *ns0 = &n->namespaces[0];
        Error *err = NULL;
        int64_t delta = femu_dev_now(n) - n->mig_hdr.model_now_ns;

        if (ns0->nr_ssd_shards > 1) {
            FemuStreamReader sr;

            if (!femu_stream_reader_init(&sr, n->mig_ftl_buf, n->mig_ftl_len)) {
                ret = -EINVAL;
                goto fail_unwind;
            }
            for (uint32_t sh = 0; sh < ns0->nr_ssd_shards; sh++) {
                uint16_t ctype = 0, inst = 0;
                const uint8_t *cdata = NULL;
                size_t clen = 0;

                if (!femu_stream_read_next(&sr, &ctype, &inst, &cdata, &clen) ||
                    ctype != FEMU_CHUNK_FTL_SHARD || inst != sh ||
                    !ssd_persist_load(ns0->ssd_shards[sh], cdata, clen,
                                      &key, true, &err)) {
                    error_free(err);
                    ret = -EINVAL;
                    goto fail_unwind;
                }
                ssd_rebase_timestamps(ns0->ssd_shards[sh], delta);
            }
        } else {
            if (!ssd_persist_load(n->ssd, n->mig_ftl_buf, n->mig_ftl_len,
                                  &key, true, &err)) {
                error_free(err);
                ret = -EINVAL;
                goto fail_unwind;
            }
            ssd_rebase_timestamps(n->ssd, delta);
        }
    }

    /* 3. Restore derived page/queue entry sizes when CC.EN is active. */
    if (NVME_CC_EN(n->bar.cc)) {
        n->page_bits = NVME_CC_MPS(n->bar.cc) + 12;
        n->page_size = 1u << n->page_bits;
        n->max_prp_ents = n->page_size / sizeof(uint64_t);
        n->cqe_size = 1u << NVME_MIN_CQUEUE_ES;
        n->sqe_size = 1u << NVME_MIN_SQUEUE_ES;
    }

    /*
     * 4. Reconstruct Admin CQ/SQ first, then start dataplane (so nr_pollers
     * is initialized before I/O SQs attach), then pause pollers and restore
     * I/O queues + shadow doorbell mappings. Validate every untrusted field
     * (head/tail, vector/cqid bounds, duplicate qid) before calling init.
     */
    if (n->mig_n_cq > 0 && (n->mig_cq[0].flags & FEMU_MIG_Q_ACTIVE) &&
        n->mig_cq[0].size) {
        FemuMigQueue *mq = &n->mig_cq[0];
        uint32_t msix_nr = n->parent_obj.msix_entries_nr;

        if (mq->head >= mq->size || mq->tail >= mq->size ||
            (msix_nr && mq->peer_or_vec >= msix_nr)) {
            ret = -EINVAL;
            goto fail_unwind;
        }
        if (nvme_init_cq(&n->admin_cq, n, mq->dma_addr, 0, mq->peer_or_vec,
                         mq->size, (mq->flags & FEMU_MIG_Q_IRQ) != 0,
                         !(mq->flags & FEMU_MIG_Q_DISCONTIG))) {
            ret = -EINVAL;
            goto fail_unwind;
        }
        n->admin_cq.head = mq->head;
        n->admin_cq.tail = mq->tail;
        n->admin_cq.phase = mq->phase_or_prio;
        n->admin_cq.is_active = 1;
    }
    if (n->mig_n_sq > 0 && (n->mig_sq[0].flags & FEMU_MIG_Q_ACTIVE) &&
        n->mig_sq[0].size) {
        FemuMigQueue *mq = &n->mig_sq[0];

        if (mq->head >= mq->size || mq->tail >= mq->size ||
            mq->peer_or_vec != 0 || !n->cq[0]) {
            ret = -EINVAL;
            goto fail_unwind;
        }
        if (nvme_init_sq(&n->admin_sq, n, mq->dma_addr, 0, 0,
                         mq->size, mq->phase_or_prio,
                         !(mq->flags & FEMU_MIG_Q_DISCONTIG))) {
            ret = -EINVAL;
            goto fail_unwind;
        }
        n->admin_sq.head = mq->head;
        n->admin_sq.tail = mq->tail;
    }

    if (n->mig_was_enabled && NVME_CC_EN(n->bar.cc) && !n->dataplane_started) {
        nvme_start_dataplane(n);
    }

    if (n->dataplane_started) {
        bool resume = nvme_pause_pollers(n);
        uint32_t msix_nr = n->parent_obj.msix_entries_nr;

        if (n->mig_ftl_len > FEMU_STREAM_MAX_BYTES) {
            ret = -EINVAL;
            goto fail_unwind;
        }
        for (uint32_t i = 1; i < qmax && i < n->mig_n_cq; i++) {
            FemuMigQueue *mq = &n->mig_cq[i];
            NvmeCQueue *cq;

            if (!(mq->flags & FEMU_MIG_Q_ACTIVE) || !mq->size) {
                continue;
            }
            if (!mq->qid || mq->qid >= qmax || n->cq[mq->qid] ||
                mq->head >= mq->size || mq->tail >= mq->size ||
                mq->peer_or_vec > n->nr_io_queues ||
                (msix_nr && mq->peer_or_vec >= msix_nr)) {
                ret = -EINVAL;
                goto fail_unwind;
            }
            cq = qemu_memalign(64, sizeof(*cq));
            memset(cq, 0, sizeof(*cq));
            if (nvme_init_cq(cq, n, mq->dma_addr, mq->qid, mq->peer_or_vec,
                             mq->size, (mq->flags & FEMU_MIG_Q_IRQ) != 0,
                             !(mq->flags & FEMU_MIG_Q_DISCONTIG))) {
                qemu_vfree(cq);
                ret = -EINVAL;
                goto fail_unwind;
            }
            nvme_setup_virq(n, cq);
            cq->head = mq->head;
            cq->tail = mq->tail;
            cq->phase = mq->phase_or_prio;
            cq->is_active = 1;
        }

        for (uint32_t i = 1; i < qmax && i < n->mig_n_sq; i++) {
            FemuMigQueue *mq = &n->mig_sq[i];
            NvmeSQueue *sq;

            if (!(mq->flags & FEMU_MIG_Q_ACTIVE) || !mq->size) {
                continue;
            }
            if (!mq->qid || mq->qid >= qmax || n->sq[mq->qid] ||
                mq->head >= mq->size || mq->tail >= mq->size ||
                !mq->peer_or_vec || mq->peer_or_vec >= qmax ||
                !n->cq[mq->peer_or_vec]) {
                ret = -EINVAL;
                goto fail_unwind;
            }
            sq = qemu_memalign(64, sizeof(*sq));
            memset(sq, 0, sizeof(*sq));
            if (nvme_init_sq(sq, n, mq->dma_addr, mq->qid, mq->peer_or_vec,
                             mq->size, mq->phase_or_prio,
                             !(mq->flags & FEMU_MIG_Q_DISCONTIG))) {
                qemu_vfree(sq);
                ret = -EINVAL;
                goto fail_unwind;
            }
            sq->head = mq->head;
            sq->tail = mq->tail;
        }

        if (!femu_mig_remap_dbbuf(n)) {
            ret = -EINVAL;
            goto fail_unwind;
        }

        if (runstate_is_running()) {
            nvme_resume_pollers(n, resume);
        } else {
            n->mig_vm_stopped = true;
            n->mig_resume_pollers = resume;
        }
    }

    n->mig_last_ftl_bytes = n->mig_ftl_len;
    n->mig_last_data_bytes = (n->mbe && n->mbe->size > 0) ?
        (uint32_t)MIN((uint64_t)n->mbe->size, (uint64_t)UINT32_MAX) : 0;
    n->mig_loads++;
    goto out;

fail_unwind:
    if (mutated) {
        nvme_clear_ctrl(n, false, FEMU_FS_WHY_RESET);
    }

out:
    g_clear_pointer(&n->mig_ftl_buf, g_free);
    g_clear_pointer(&n->mig_data_buf, g_free);
    n->mig_ftl_len = 0;
    n->mig_data_len = 0;
    return ret;
}

static const VMStateDescription vmstate_femu_hdr = {
    .name = "femu/header",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT32(magic, FemuStateHeader),
        VMSTATE_UINT32(version, FemuStateHeader),
        VMSTATE_UINT64(config_digest, FemuStateHeader),
        VMSTATE_UINT64(feature_mask, FemuStateHeader),
        VMSTATE_UINT64(epoch, FemuStateHeader),
        VMSTATE_INT64(model_now_ns, FemuStateHeader),
        VMSTATE_END_OF_LIST()
    }
};

static const VMStateDescription vmstate_femu_queue = {
    .name = "femu/queue",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT16(qid, FemuMigQueue),
        VMSTATE_UINT16(size, FemuMigQueue),
        VMSTATE_UINT16(head, FemuMigQueue),
        VMSTATE_UINT16(tail, FemuMigQueue),
        VMSTATE_UINT16(peer_or_vec, FemuMigQueue),
        VMSTATE_UINT8(phase_or_prio, FemuMigQueue),
        VMSTATE_UINT8(flags, FemuMigQueue),
        VMSTATE_UINT64(dma_addr, FemuMigQueue),
        VMSTATE_END_OF_LIST()
    }
};

const VMStateDescription femu_vmstate = {
    .name = "femu",
    .version_id = 2,
    .minimum_version_id = 2,
    .pre_save = femu_vmstate_pre_save,
    .post_save = femu_vmstate_post_save,
    .pre_load = femu_vmstate_pre_load,
    .post_load = femu_vmstate_post_load,
    .fields = (const VMStateField[]) {
        VMSTATE_PCI_DEVICE(parent_obj, FemuCtrl),
        VMSTATE_MSIX(parent_obj, FemuCtrl),
        VMSTATE_STRUCT(mig_hdr, FemuCtrl, 1, vmstate_femu_hdr, FemuStateHeader),
        VMSTATE_UINT64(bar.cap, FemuCtrl),
        VMSTATE_UINT32(bar.vs, FemuCtrl),
        VMSTATE_UINT32(bar.intms, FemuCtrl),
        VMSTATE_UINT32(bar.intmc, FemuCtrl),
        VMSTATE_UINT32(bar.cc, FemuCtrl),
        VMSTATE_UINT32(bar.csts, FemuCtrl),
        VMSTATE_UINT32(bar.nssrc, FemuCtrl),
        VMSTATE_UINT32(bar.aqa, FemuCtrl),
        VMSTATE_UINT64(bar.asq, FemuCtrl),
        VMSTATE_UINT64(bar.acq, FemuCtrl),
        VMSTATE_UINT32(bar.cmbloc, FemuCtrl),
        VMSTATE_UINT32(bar.cmbsz, FemuCtrl),
        VMSTATE_UINT64(dbs_addr, FemuCtrl),
        VMSTATE_UINT64(eis_addr, FemuCtrl),
        VMSTATE_UINT32(features.arbitration, FemuCtrl),
        VMSTATE_UINT32(features.power_mgmt, FemuCtrl),
        VMSTATE_UINT32(features.temp_thresh, FemuCtrl),
        VMSTATE_UINT32(features.temp_thresh_under, FemuCtrl),
        VMSTATE_UINT32(features.volatile_wc, FemuCtrl),
        VMSTATE_UINT32(features.nr_io_queues, FemuCtrl),
        VMSTATE_UINT32(features.int_coalescing, FemuCtrl),
        VMSTATE_UINT32(features.write_atomicity, FemuCtrl),
        VMSTATE_UINT32(features.async_config, FemuCtrl),
        VMSTATE_UINT32(features.sw_prog_marker, FemuCtrl),
        VMSTATE_BOOL(mig_was_enabled, FemuCtrl),
        VMSTATE_UINT32(mig_n_sq, FemuCtrl),
        VMSTATE_UINT32(mig_n_cq, FemuCtrl),
        VMSTATE_STRUCT_ARRAY(mig_sq, FemuCtrl, FEMU_MIG_MAX_Q, 1,
                             vmstate_femu_queue, FemuMigQueue),
        VMSTATE_STRUCT_ARRAY(mig_cq, FemuCtrl, FEMU_MIG_MAX_Q, 1,
                             vmstate_femu_queue, FemuMigQueue),
        VMSTATE_UINT32(mig_ftl_len, FemuCtrl),
        VMSTATE_VBUFFER_ALLOC_UINT32(mig_ftl_buf, FemuCtrl, 0, NULL,
                                     mig_ftl_len),
        VMSTATE_UINT32(mig_data_len, FemuCtrl),
        VMSTATE_VBUFFER_ALLOC_UINT32(mig_data_buf, FemuCtrl, 0, NULL,
                                     mig_data_len),
        VMSTATE_END_OF_LIST()
    }
};
