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
#include "migration/misc.h"
#include "migration/qemu-file-types.h"
#include "qemu/crc32c.h"
#include "qemu/madvise.h"
#include "migration/vmstate.h"
#include "qapi/error.h"
#include "qapi/clone-visitor.h"
#include "qapi/qapi-visit-femu.h"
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

uint64_t femu_migrate_config_digest(FemuCtrl *n)
{
    g_autoptr(GPtrArray) ftls = g_ptr_array_new();
    uint64_t layout;
    uint64_t h = 14695981039346656037ULL;

    if (!femu_mig_layout(n, ftls, &layout)) {
        return 0;
    }
    h = fnv1a_u64(h, layout);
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
    /* Distinguish full-state peers from legacy FTL-only images. */
    h = fnv1a_u64(h, FEMU_MIG_MEDIA);
    h = fnv1a_u64(h, FEMU_MIG_MEDIA_VERSION);
    /* A peer must support the same sanitize commands and duration. */
    if (n->sanitize_ops || n->sanitize_ms) {
        h = fnv1a_u64(h, n->sanitize_ops);
        h = fnv1a_u64(h, n->sanitize_ns);
        h = fnv1a_u64(h, n->sanitize_ms);
    }
    h = fnv1a_u64(h, n->oncs);
    h = fnv1a_u64(h, n->ftl_shards);
    if (n->ftl_shards > 1) {
        h = fnv1a_u64(h, n->ftl_shard_stripe_kb);
    }
    h = fnv1a_u64(h, n->nvme_live_mig);
    h = fnv1a_u64(h, n->aerl);
    h = fnv1a_u64(h, n->db_stride);
    h = fnv1a_u64(h, n->cqr);
    h = fnv1a_u64(h, n->max_q_ents);
    h = fnv1a_u64(h, n->mpsmin);
    return fnv1a_u64(h, n->mpsmax);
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

static void mig_release_admission(FemuCtrl *n)
{
    if (n->mig_freeze_seq &&
        qatomic_read(&n->adm_freeze) == n->mig_freeze_seq) {
        nvme_thaw(n);
    }
    n->mig_freeze_seq = 0;
}

/*
 * A poller's empty observation may precede the last FTL return. Inspect
 * the actual queues only after all owners have left their sweeps. Retry
 * with admission still frozen and the original deadline.
 */
static const char *mig_drain_workers(FemuCtrl *n)
{
    int64_t deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
    bool resume;

    if (!n->poller_on || !n->adm_freeze_ack ||
        qatomic_read(&n->adm_freeze)) {
        return "cannot acquire submission freeze";
    }
    do {
        n->mig_freeze_seq = nvme_freeze_begin(n);
        if (!nvme_freeze_wait(n, n->mig_freeze_seq, true, deadline)) {
            mig_release_admission(n);
            return "pollers did not drain before the migration deadline";
        }
        if (!nvme_pause_by(n, deadline, &resume)) {
            mig_release_admission(n);
            return "worker sweeps did not finish before the migration deadline";
        }
        if (!femu_mig_backlog_empty(n) || femu_mig_rings_empty(n)) {
            n->mig_resume_pollers = resume;
            return NULL;
        }
        nvme_resume_pollers(n, resume);
    } while (g_get_monotonic_time() < deadline);

    mig_release_admission(n);
    return "FTL returns did not drain before the migration deadline";
}

/*
 * A VM stop callback cannot propagate an error. Remember the first
 * failure so pre_save and pre_load do not each wait another ten seconds.
 * A full CQ stays paused until the guest is able to run again.
 */
static bool femu_mig_quiesce(FemuCtrl *n, Error **errp)
{
    if (!n->mig_vm_stopped && !n->mig_stop_error) {
        n->mig_resume_pollers = false;
        if (n->dataplane_started) {
            n->mig_stop_error = mig_drain_workers(n);
        }
        if (!n->mig_stop_error) {
            n->mig_vm_stopped = true;
            if (!femu_mig_backlog_empty(n)) {
                n->mig_stop_error =
                    "completion queue full with parked requests";
            } else if (!femu_mig_rings_empty(n)) {
                n->mig_stop_error = "paused controller has pending I/O";
            } else {
                nvme_ic_flush(n);
                femu_mig_dirty_queues(n);
            }
        }
    }
    if (n->mig_stop_error) {
        error_setg(errp, "femu: %s", n->mig_stop_error);
        return false;
    }
    return true;
}

static void femu_mig_vm_state_change(void *opaque, bool running,
                                     RunState state)
{
    FemuCtrl *n = opaque;

    if (!running) {
        femu_mig_quiesce(n, NULL);
        return;
    }
    n->mig_stop_error = NULL;
    if (n->mig_vm_stopped) {
        bool resume = n->mig_resume_pollers;

        n->mig_vm_stopped = false;
        n->mig_resume_pollers = false;
        mig_release_admission(n);
        nvme_resume_pollers(n, resume);
        if (qatomic_read(&n->health_pending) || n->outstanding_aers) {
            qemu_bh_schedule(n->aer_bh);
        }
    }
}

bool femu_migrate_init(FemuCtrl *n, Error **errp)
{
    if (n->mig_async_events && !n->migratable) {
        error_setg(errp, "femu: mig_async_events requires migratable=on");
        return false;
    }
    if (n->mig_stream_v3 && !n->mig_file_staging) {
        error_setg(errp, "femu: mig_stream_v3 requires mig_file_staging=on");
        return false;
    }
    if (n->mig_file_staging && !n->migratable) {
        error_setg(errp, "femu: mig_file_staging requires migratable=on");
        return false;
    }
#ifndef CONFIG_LINUX
    if (n->mig_file_staging) {
        error_setg(errp, "femu: mig_file_staging requires Linux");
        return false;
    }
#endif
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
        if (n->meta || n->cmbsz || n->events_file ||
            n->ns_mgmt || n->namespace_modes || n->namespace_sizes ||
            n->shared_ftl || n->shared_nand_bus || n->ns_channel_groups ||
            n->ftl_workers > 1 || n->sdc || n->bb_params.rain_loss ||
            n->kpio) {
            error_setg(errp, "femu: migratable=on requires fixed, equal "
                       "independent bbssd namespaces with a single worker "
                       "and no metadata/PI, CMB, events_file, SDC, rain_loss or KPIO");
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

static void mig_clear_transfer(FemuCtrl *n)
{
    femu_mig_drop_media(n);
    femu_mig_discard_tracking(n);
    g_clear_pointer(&n->mig_events, g_free);
    for (unsigned i = 0; i < FEMU_MIG_MAX_Q; i++) {
        g_clear_pointer(&n->mig_sq[i].pages, g_free);
        g_clear_pointer(&n->mig_cq[i].pages, g_free);
    }
    if (n->mig_ftl_file) {
        g_clear_pointer(&n->mig_ftl_file, g_mapped_file_unref);
        n->mig_ftl_buf = NULL;
    } else {
        g_clear_pointer(&n->mig_ftl_buf, g_free);
    }
    g_clear_pointer(&n->mig_ftl_offsets, g_free);
    n->mig_ftl_len = 0;
}

void femu_mig_release_pages(void *opaque)
{
    GMappedFile *image = opaque;

    /* Only discard read-only pages backed by a completed scratch file. */
    qemu_madvise(g_mapped_file_get_contents(image),
                 g_mapped_file_get_length(image), QEMU_MADV_DONTNEED);
}

void femu_migrate_exit(FemuCtrl *n)
{
    if (n->mig_vmstate_cb) {
        qemu_del_vm_change_state_handler(n->mig_vmstate_cb);
        n->mig_vmstate_cb = NULL;
    }
    g_clear_pointer(&n->mig_peer, qapi_free_FemuMigrationCaps);
    migrate_del_blocker(&n->migration_blocker);
    mig_clear_transfer(n);
}

/* Shards and independent namespaces are mutually exclusive at realize. */
static uint32_t femu_mig_ftl_count(FemuCtrl *n)
{
    return MAX(n->num_namespaces, n->namespaces[0].nr_ssd_shards);
}

static struct ssd *femu_mig_ftl_at(FemuCtrl *n, uint32_t i)
{
    NvmeNamespace *ns = n->namespaces;

    return ns->nr_ssd_shards > 1 ? ns->ssd_shards[i] : ns[i].ssd;
}

/*
 * Keep v2 sparse sections compatible with existing staged receivers.
 * Only the opt-in, file-backed batch stream has larger sparse sections.
 */
static uint64_t mig_section_limit(FemuCtrl *n, struct ssd *ssd, bool batches)
{
    bool sparse = ssd_persist_sparse(ssd);

    if (!n->mig_file_staging || (sparse && !batches)) {
        return FEMU_STREAM_MAX_BYTES;
    }
    return sparse ? ssd_persist_sparse_max_len(ssd) : ssd_persist_max_len(ssd);
}

static uint64_t mig_total_limit(FemuCtrl *n, bool batches)
{
    uint32_t count = femu_mig_ftl_count(n);
    bool framed = count > 1 && !batches;
    uint64_t limit = framed ? sizeof(FemuStreamHdr) : 0;
    uint64_t cap = batches ? MIN(SIZE_MAX, (uint64_t)INT64_MAX) : UINT32_MAX;

    if (!n->mig_file_staging) {
        return FEMU_STREAM_MAX_BYTES;
    }
    for (uint32_t i = 0; i < count; i++) {
        struct ssd *ssd = femu_mig_ftl_at(n, i);

        if (!ssd) {
            return 0;
        }
        uint64_t bytes = mig_section_limit(n, ssd, batches);

        if (framed) {
            bytes += sizeof(FemuStreamChunkHdr);
        }
        if (bytes >= cap - limit) {
            return cap;
        }
        limit += bytes;
    }
    return limit;
}

/*
 * Management exchanges receive capabilities before the VMState stream
 * opens. Both paths use the same controller layout digest.
 */
static char *mig_config_id(FemuCtrl *n)
{
    uint64_t id = femu_migrate_config_digest(n);

    return g_strdup_printf("%016" PRIx64 "-%016" PRIx64,
                           id, femu_persist_digest(n, true));
}

static bool mig_send_events(FemuCtrl *n, const FemuMigrationCaps *peer)
{
    QEMU_LOCK_GUARD(&n->aer_lock);

    return n->mig_async_events || (peer && peer->async_events) ||
           n->outstanding_aers || n->aer_queued || n->changed_ns_count ||
           n->aer_mask || n->ns_notice_pending || n->ns_notice_masked ||
           n->temp_warn_issued || qatomic_read(&n->health_pending);
}

static bool mig_send_sanitize(FemuCtrl *n)
{
    return n->sanitize_ops || n->sanitize_ms || n->sanitize.cdw10;
}

static bool mig_check_event_peer(FemuCtrl *n, const FemuMigrationCaps *peer,
                                 Error **errp)
{
    if (peer && mig_send_events(n, peer) && !peer->async_events) {
        error_setg(errp, "femu: peer cannot receive asynchronous events");
        return false;
    }
    if (peer && mig_send_sanitize(n) &&
        !(peer->has_sanitize_state && peer->sanitize_state)) {
        error_setg(errp, "femu: peer cannot retain sanitize state");
        return false;
    }
    if (peer && n->temp_warn_issued &&
        !(peer->has_temperature_latch && peer->temperature_latch)) {
        error_setg(errp, "femu: peer cannot retain temperature alert state");
        return false;
    }
    return true;
}

static bool mig_select_output(FemuCtrl *n, const FemuMigrationCaps *peer,
                              uint32_t *version, uint64_t *limit, Error **errp)
{
    bool batches = n->mig_stream_v3;

    if (peer) {
        g_autofree char *id = mig_config_id(n);

        if (strcmp(id, peer->config_id) ||
            peer->sections != femu_mig_ftl_count(n) ||
            peer->sparse != ssd_persist_sparse(n->ssd)) {
            error_setg(errp, "femu: incompatible migration peer configuration");
            return false;
        }
        if (peer->v2_limit > UINT32_MAX || peer->v3_limit > INT64_MAX) {
            error_setg(errp, "femu: invalid peer migration size limit");
            return false;
        }
        batches = batches && peer->v3_limit;
        if (!batches && !peer->v2_limit) {
            error_setg(errp, "femu: no common migration stream version");
            return false;
        }
    }
    *version = batches ? FEMU_MIG_BATCH_VERSION : FEMU_MIG_VERSION;
    *limit = mig_total_limit(n, batches);
    if (peer) {
        *limit = MIN(*limit, batches ? peer->v3_limit : peer->v2_limit);
    }
    if (!*limit) {
        error_setg(errp, "femu: no transferable FTL state");
        return false;
    }
    return true;
}

static FemuMigrationInfo *mig_describe(FemuCtrl *n,
                                       const FemuMigrationCaps *peer,
                                       Error **errp)
{
    g_autoptr(FemuMigrationInfo) info = g_new0(FemuMigrationInfo, 1);

    if (!n->migratable || !n->namespaces || !n->ssd) {
        error_setg(errp, "femu: negotiation requires a migratable controller");
        return NULL;
    }
    if (!mig_select_output(n, peer, &info->send_version, &info->send_limit,
                           errp)) {
        return NULL;
    }
    info->receive = g_new0(FemuMigrationCaps, 1);
    info->receive->config_id = mig_config_id(n);
    info->receive->sections = femu_mig_ftl_count(n);
    info->receive->sparse = ssd_persist_sparse(n->ssd);
    info->receive->async_events = true;
    info->receive->has_temperature_latch = true;
    info->receive->temperature_latch = true;
    info->receive->has_sanitize_state = true;
    info->receive->sanitize_state = true;
    info->send_events = mig_send_events(n, peer);
    info->receive->v2_limit = mig_total_limit(n, false);
    info->receive->v3_limit = n->mig_stream_v3 ? mig_total_limit(n, true) : 0;
    info->peer = QAPI_CLONE(FemuMigrationCaps, peer);
    return g_steal_pointer(&info);
}

FemuMigrationInfo *femu_migrate_info(FemuCtrl *n, Error **errp)
{
    return mig_describe(n, n->mig_peer, errp);
}

FemuMigrationInfo *femu_migrate_set_peer(FemuCtrl *n,
                                         const FemuMigrationCaps *peer,
                                         Error **errp)
{
    FemuMigrationInfo *info;

    if (migration_is_running()) {
        error_setg(errp, "femu: cannot change peer during migration");
        return NULL;
    }
    /* Queries must still work if new events invalidate a selected peer. */
    if (!mig_check_event_peer(n, peer, errp)) {
        return NULL;
    }
    info = mig_describe(n, peer, errp);
    if (info) {
        g_clear_pointer(&n->mig_peer, qapi_free_FemuMigrationCaps);
        n->mig_peer = QAPI_CLONE(FemuMigrationCaps, info->peer);
    }
    return info;
}

bool femu_mig_emit_section(struct ssd *ssd, uint32_t index, bool framed,
                           uint64_t digest, const SsdPersistPlan *plan,
                           SsdPersistEmit emit, void *opaque)
{
    if (framed) {
        /*
         * Every section ends in its little-endian CRC-32C, so the outer
         * CRC is the fixed residue of an empty message and its zero CRC.
         */
        const uint8_t zero[4] = { 0 };
        FemuStreamChunkHdr ch = {
            .type = cpu_to_le16(FEMU_CHUNK_FTL_SHARD),
            .instance = cpu_to_le16(index),
            .len = cpu_to_le32(plan->bytes),
            .crc32c = cpu_to_le32(crc32c(UINT32_MAX, zero, 4)),
        };

        if (index > UINT16_MAX || plan->bytes > UINT32_MAX ||
            !emit(opaque, (const uint8_t *)&ch, sizeof(ch))) {
            return false;
        }
    }
    return ssd_persist_emit(ssd, digest, plan, emit, opaque);
}

#define FEMU_MIG_BATCH 65536U
#define FEMU_MIG_END 0x46454e44U /* FEND */

typedef struct FemuMigBatch {
    QEMUFile *file;
    uint32_t index;
    uint64_t offset;
} FemuMigBatch;

static bool mig_emit_batch(void *opaque, const uint8_t *data, size_t len)
{
    FemuMigBatch *batch = opaque;
    QEMUFile *f = batch->file;

    if (!len || len > FEMU_MIG_BATCH) {
        return false;
    }
    qemu_put_be32(f, batch->index);
    qemu_put_be64(f, batch->offset);
    qemu_put_be32(f, len);
    qemu_put_be32(f, crc32c(UINT32_MAX, data, len));
    qemu_put_buffer(f, data, len);
    batch->offset += len;
    return !qemu_file_get_error(f);
}

static bool mig_save_v3(QEMUFile *f, FemuCtrl *n, SsdPersistPlan *plans,
                        uint64_t len, Error **errp)
{
    uint32_t count = femu_mig_ftl_count(n);

    qemu_put_be64(f, len);
    qemu_put_be32(f, count);
    for (uint32_t i = 0; i < count; i++) {
        FemuMigBatch batch = { .file = f, .index = i };

        qemu_put_be64(f, plans[i].bytes);
        if (!femu_mig_emit_section(femu_mig_ftl_at(n, i), i, false,
                                   n->mig_hdr.config_digest, &plans[i],
                                   mig_emit_batch, &batch) ||
            batch.offset != plans[i].bytes) {
            error_setg(errp, "femu: failed streaming FTL section %u", i);
            return false;
        }
    }
    qemu_put_be32(f, FEMU_MIG_END);
    return true;
}

static bool mig_emit(void *opaque, const uint8_t *data, size_t len)
{
    QEMUFile *f = opaque;

    qemu_put_buffer(f, data, len);
    return !qemu_file_get_error(f);
}

/*
 * Keep VMState v2 byte-compatible. Plan the lengths under quiesce so the
 * sender never needs a contiguous image, even for the nested TLV format.
 */
static bool mig_save_ftls(QEMUFile *f, void *opaque, size_t size,
                          const VMStateField *field, JSONWriter *vmdesc,
                          Error **errp)
{
    FemuCtrl *n = opaque;
    uint32_t count = femu_mig_ftl_count(n);
    g_autofree SsdPersistPlan *plans = g_new0(SsdPersistPlan, count);
    bool batches = n->mig_hdr.version == FEMU_MIG_BATCH_VERSION;
    bool framed = count > 1 && !batches;
    uint64_t len = framed ? sizeof(FemuStreamHdr) : 0;
    uint64_t limit = n->mig_send_limit;

    for (uint32_t i = 0; i < count; i++) {
        struct ssd *ssd = femu_mig_ftl_at(n, i);

        if (!ssd ||
            !ssd_persist_plan(ssd, ssd_persist_sparse(ssd), &plans[i])) {
            error_setg(errp, "femu: cannot size FTL section %u", i);
            return false;
        }
        if (framed) {
            len += sizeof(FemuStreamChunkHdr);
        }
        if (len > limit || plans[i].bytes > limit - len ||
            plans[i].bytes > mig_section_limit(n, ssd, batches)) {
            error_setg(errp, "femu: FTL exceeds VMState size limit "
                       "(version %u, section %u, %" PRIu64 " bytes, "
                       "aggregate limit %" PRIu64 ")", n->mig_hdr.version,
                       i, plans[i].bytes, limit);
            return false;
        }
        len += plans[i].bytes;
    }

    if (batches) {
        if (!mig_save_v3(f, n, plans, len, errp)) {
            return false;
        }
    } else {
        qemu_put_be32(f, len);
        if (framed) {
            FemuStreamHdr hdr = {
                .magic = cpu_to_le32(FEMU_STREAM_MAGIC),
                .version = cpu_to_le16(FEMU_STREAM_VERSION),
                .nr_chunks = cpu_to_le32(count),
            };

            qemu_put_buffer(f, (const uint8_t *)&hdr, sizeof(hdr));
        }
        for (uint32_t i = 0; i < count; i++) {
            if (!femu_mig_emit_section(femu_mig_ftl_at(n, i), i, framed,
                                       n->mig_hdr.config_digest,
                                       &plans[i], mig_emit, f)) {
                error_setg(errp, "femu: failed writing FTL section %u", i);
                return false;
            }
        }
    }
    /* Legacy data length. Backing bytes travel only via the RAMBlock. */
    qemu_put_be32(f, 0);
    if (qemu_file_get_error(f)) {
        error_setg(errp, "femu: failed writing FTL trailer");
        return false;
    }
    n->mig_last_ftl_bytes = len;
    n->mig_saves++;
    return true;
}

static bool mig_receive_v3(QEMUFile *f, FemuCtrl *n, int fd, uint8_t *buf,
                           uint64_t total, Error **errp)
{
    uint32_t count = femu_mig_ftl_count(n);
    g_autofree uint64_t *offsets = g_new0(uint64_t, count + 1);

    if (qemu_get_be32(f) != count || qemu_file_get_error(f)) {
        error_setg(errp, "femu: wrong FTL section count");
        return false;
    }
    for (uint32_t i = 0; i < count; i++) {
        struct ssd *ssd = femu_mig_ftl_at(n, i);
        uint64_t bytes = qemu_get_be64(f);

        if (!ssd || !bytes || bytes > total - offsets[i] ||
            bytes > mig_section_limit(n, ssd, true) || qemu_file_get_error(f)) {
            error_setg(errp, "femu: invalid FTL section %u length", i);
            return false;
        }
        for (uint64_t off = 0; off < bytes; ) {
            uint32_t index = qemu_get_be32(f);
            uint64_t pos = qemu_get_be64(f);
            uint32_t len = qemu_get_be32(f);
            uint32_t crc = qemu_get_be32(f);

            if (index != i || pos != off || !len || len > FEMU_MIG_BATCH ||
                len > bytes - off || qemu_file_get_error(f) ||
                qemu_get_buffer(f, buf, len) != len ||
                crc32c(UINT32_MAX, buf, len) != crc) {
                error_setg(errp, "femu: invalid FTL batch %u at %" PRIu64,
                           i, off);
                return false;
            }
            if (qemu_write_full(fd, buf, len) != len) {
                error_setg_errno(errp, errno, "femu: cannot stage FTL batch");
                return false;
            }
            off += len;
        }
        offsets[i + 1] = offsets[i] + bytes;
    }
    if (offsets[count] != total || qemu_get_be32(f) != FEMU_MIG_END ||
        qemu_file_get_error(f)) {
        error_setg(errp, "femu: incomplete FTL stream");
        return false;
    }
    n->mig_ftl_offsets = g_steal_pointer(&offsets);
    return true;
}

/* The format-specific writer owns framing. Publish only complete images. */
GMappedFile *femu_mig_stage_image(FemuMigWriteImage *write_image, void *opaque,
                                  uint64_t len, Error **errp)
{
    g_autoptr(GError) err = NULL;
    GMappedFile *image;
    FILE *file = tmpfile();

    if (!file) {
        error_setg_errno(errp, errno, "femu: cannot stage FTL image");
        return NULL;
    }
    if (!write_image(fileno(file), opaque, len, errp)) {
        fclose(file);
        return NULL;
    }
    image = g_mapped_file_new_from_fd(fileno(file), false, &err);
    fclose(file);
    if (!image) {
        error_setg(errp, "femu: cannot map staged FTL: %s", err->message);
        return NULL;
    }
    if (g_mapped_file_get_length(image) != len) {
        g_mapped_file_unref(image);
        error_setg(errp, "femu: incomplete staged FTL file");
        return NULL;
    }
    return image;
}

typedef struct MigIncoming {
    QEMUFile *file;
    FemuCtrl *ctrl;
} MigIncoming;

static bool mig_write_incoming_data(int fd, void *opaque, uint64_t len,
                                    Error **errp)
{
    MigIncoming *in = opaque;
    g_autofree uint8_t *batch = g_malloc(FEMU_MIG_BATCH);

    if (in->ctrl->mig_hdr.version == FEMU_MIG_BATCH_VERSION) {
        return mig_receive_v3(in->file, in->ctrl, fd, batch, len, errp);
    }
    while (len) {
        size_t bytes = MIN(len, FEMU_MIG_BATCH);

        if (qemu_get_buffer(in->file, batch, bytes) != bytes) {
            error_setg(errp, "femu: short staged FTL stream");
            return false;
        }
        if (qemu_write_full(fd, batch, bytes) != bytes) {
            error_setg_errno(errp, errno, "femu: cannot write staged FTL");
            return false;
        }
        len -= bytes;
    }
    return true;
}

static bool mig_write_incoming(int fd, void *opaque, uint64_t len, Error **errp)
{
    if (!mig_write_incoming_data(fd, opaque, len, errp)) {
        return false;
    }
#ifdef CONFIG_LINUX
    MigIncoming *in = opaque;
    struct stat st;

    /* tmpfile() has no name, and the descriptor closes after mapping. */
    if (qatomic_read(&in->ctrl->test_mig_measure) && fstat(fd, &st) == 0) {
        in->ctrl->test_mig_allocated = (int64_t)st.st_blocks * 512;
    }
#endif
    return true;
}

/* A cache snapshot in host pages, including a partial last page. */
static int64_t mig_cached_bytes(FemuCtrl *n)
{
#ifdef CONFIG_LINUX
    size_t page = qemu_real_host_page_size();
    uint8_t *base = n->mig_ftl_buf;
    size_t left = n->mig_ftl_len;
    unsigned char vec[1024];
    int64_t cached = 0;

    while (left) {
        size_t bytes = MIN(left, sizeof(vec) * page);
        size_t pages = DIV_ROUND_UP(bytes, page);

        if (mincore(base, bytes, vec)) {
            return -1;
        }
        for (size_t i = 0; i < pages; i++) {
            cached += vec[i] & 1;
        }
        base += bytes;
        left -= bytes;
    }
    return cached * page;
#else
    return -1;
#endif
}

static bool mig_stage_ftls(QEMUFile *f, FemuCtrl *n, uint64_t len,
                           Error **errp)
{
    MigIncoming in = { .file = f, .ctrl = n };

    n->mig_ftl_file = femu_mig_stage_image(mig_write_incoming, &in, len, errp);
    if (!n->mig_ftl_file) {
        return false;
    }
    n->mig_ftl_buf = (uint8_t *)g_mapped_file_get_contents(n->mig_ftl_file);
    n->mig_ftl_len = len;
    if (qatomic_read(&n->test_mig_measure)) {
        n->test_mig_cached = mig_cached_bytes(n);
    }
    return true;
}

/* The sender records one slot per queue, indexed by the queue ID. */
static bool mig_slot_valid(const FemuCtrl *n, const FemuMigQueue *mq,
                           uint32_t i, bool sq, uint32_t page_size)
{
    uint8_t allowed = FEMU_MIG_Q_ACTIVE | FEMU_MIG_Q_DISCONTIG |
                      (sq ? 0 : FEMU_MIG_Q_IRQ);
    bool split = mq->flags & FEMU_MIG_Q_DISCONTIG;

    if (!(mq->flags & FEMU_MIG_Q_ACTIVE)) {
        return !mq->flags && (i || !n->mig_was_enabled);
    }
    if (!n->mig_was_enabled || (mq->flags & ~allowed) || mq->qid != i ||
        mq->size < 2 || mq->head >= mq->size || mq->tail >= mq->size ||
        mq->phase_or_prio > (sq ? 3 : 1) ||
        (split ? (!i || n->cqr) :
         (!mq->dma_addr || (mq->dma_addr & (page_size - 1))))) {
        return false;
    }
    if (!i) {
        return !mq->peer_or_vec && mq->size <= 4096;
    }
    if (mq->size - 1U > n->max_q_ents) {
        return false;
    }
    if (sq) {
        return mq->peer_or_vec && mq->peer_or_vec <= n->nr_io_queues &&
               (n->mig_cq[mq->peer_or_vec].flags & FEMU_MIG_Q_ACTIVE);
    }
    return mq->peer_or_vec <= n->nr_io_queues &&
           (!n->parent_obj.msix_entries_nr ||
            mq->peer_or_vec < n->parent_obj.msix_entries_nr);
}

static bool mig_queues_match(const FemuCtrl *n, uint32_t qmax)
{
    uint32_t mps = NVME_CC_MPS(n->mig_bar.cc);
    uint32_t page_size = 1u << (12 + mps);

    if (!n->migratable || n->nr_io_queues >= FEMU_MIG_MAX_Q ||
        !!n->mig_dbs_addr != !!n->mig_eis_addr ||
        (n->mig_dbs_addr && !n->mig_was_enabled) ||
        (n->mig_was_enabled && (mps < n->mpsmin || mps > n->mpsmax)) ||
        n->mig_n_sq != qmax || n->mig_n_cq != qmax ||
        n->mig_was_enabled != !!NVME_CC_EN(n->mig_bar.cc)) {
        return false;
    }
    for (uint32_t i = 0; i < qmax; i++) {
        if (!mig_slot_valid(n, &n->mig_sq[i], i, true, page_size) ||
            !mig_slot_valid(n, &n->mig_cq[i], i, false, page_size)) {
            return false;
        }
    }
    return true;
}

static bool mig_receive_ftls(QEMUFile *f, void *opaque, size_t size,
                             const VMStateField *field, Error **errp)
{
    FemuCtrl *n = opaque;
    bool batches = n->mig_hdr.version == FEMU_MIG_BATCH_VERSION;
    uint64_t len;

    if (!mig_queues_match(n, n->nr_io_queues + 1)) {
        error_setg(errp, "femu: invalid migration queue layout");
        return false;
    }
    if (n->mig_hdr.magic != FEMU_MIG_MAGIC ||
        (n->mig_hdr.version != FEMU_MIG_VERSION &&
         !(n->mig_stream_v3 && batches)) ||
        n->mig_hdr.config_digest != femu_migrate_config_digest(n)) {
        error_setg(errp, "femu: incompatible migration header");
        return false;
    }
    len = batches ? qemu_get_be64(f) : qemu_get_be32(f);
    if (!len || qemu_file_get_error(f) ||
        len > mig_total_limit(n, batches)) {
        error_setg(errp, "femu: invalid VMState FTL length");
        return false;
    }
    if (n->mig_file_staging) {
        if (!mig_stage_ftls(f, n, len, errp)) {
            mig_clear_transfer(n);
            return false;
        }
    } else {
        n->mig_ftl_buf = g_try_malloc(len);
        if (!n->mig_ftl_buf ||
            qemu_get_buffer(f, n->mig_ftl_buf, len) != len) {
            mig_clear_transfer(n);
            error_setg(errp, "femu: cannot receive %" PRIu64 " FTL bytes", len);
            return false;
        }
        n->mig_ftl_len = len;
    }
    if (qemu_get_be32(f) != 0 || qemu_file_get_error(f)) {
        mig_clear_transfer(n);
        error_setg(errp, "femu: invalid FTL trailer");
        return false;
    }
    return true;
}

static const VMStateInfo mig_ftl_info = {
    .name = "femu-ftl",
    .save = mig_save_ftls,
    .load = mig_receive_ftls,
};

/* A staged v3 stream has already had its framing checked and removed. */
bool femu_mig_prepare_sections(FemuCtrl *n, const GPtrArray *layout,
                               SsdRestore *restore,
                               FemuStreamReader *reader, Error **errp)
{
    uint32_t count = layout ? layout->len : femu_mig_ftl_count(n);

    for (uint32_t i = 0; i < count; i++) {
        struct ssd *ssd = layout ? layout->pdata[i] : femu_mig_ftl_at(n, i);
        const uint8_t *data = NULL;
        size_t len = 0;
        uint16_t type, instance;
        Error *err = NULL;

        if (!reader && n->mig_ftl_offsets) {
            uint64_t off = n->mig_ftl_offsets[i];

            data = n->mig_ftl_buf + off;
            len = n->mig_ftl_offsets[i + 1] - off;
        } else if (!reader) {
            data = n->mig_ftl_buf;
            len = n->mig_ftl_len;
        } else if (!femu_stream_read_next(reader, &type, &instance,
                                           &data, &len) ||
                   type != FEMU_CHUNK_FTL_SHARD || instance != i) {
            error_setg(errp, "femu: invalid framing for FTL section %u", i);
            return false;
        }
        if (!ssd ||
            len > mig_section_limit(n, ssd, !reader && n->mig_ftl_offsets) ||
            !ssd_persist_matches(data, len, ssd_persist_sparse(ssd))) {
            error_setg(errp, "femu: incompatible FTL section %u (%zu bytes)",
                       i, len);
            return false;
        }
        if (!ssd_restore_add(restore, ssd, data, len, &err)) {
            if (err) {
                error_propagate_prepend(errp, err, "femu: FTL section %u: ", i);
            } else {
                error_setg(errp, "femu: cannot prepare FTL section %u", i);
            }
            return false;
        }
    }
    return true;
}

static bool mig_prepare_ftls(FemuCtrl *n, const SsdPersistKey *key,
                             SsdRestore *restore, Error **errp)
{
    uint32_t count = femu_mig_ftl_count(n);
    FemuStreamReader sr;

    if (n->mig_hdr.model_now_ns < 0) {
        error_setg(errp, "femu: invalid source model time");
        return false;
    }
    if (n->mig_ftl_offsets) {
        return femu_mig_prepare_sections(n, NULL, restore, NULL, errp);
    }
    if (count > 1 &&
        (!femu_stream_reader_init_staged(&sr, n->mig_ftl_buf, n->mig_ftl_len,
                                         key->release, key->opaque) ||
         sr.nr_chunks != count)) {
        error_setg(errp, "femu: expected %u framed FTL sections", count);
        return false;
    }
    return femu_mig_prepare_sections(n, NULL, restore,
                                     count > 1 ? &sr : NULL, errp);
}

static bool femu_vmstate_pre_save(void *opaque, Error **errp)
{
    FemuCtrl *n = opaque;
    uint32_t qmax = MIN((uint32_t)(n->nr_io_queues + 1),
                        (uint32_t)FEMU_MIG_MAX_Q);

    if (n->lsi_s) {
        error_setg(errp, "femu: finish the retained LBA Status Information "
                   "log read with RAE=0 before migration");
        return false;
    }
    if (n->starting || n->plm_st.held || n->vwc_held) {
        error_setg(errp, "femu: controller transition or held admin command "
                   "must finish before VMState save");
        return false;
    }
    if (!mig_check_event_peer(n, n->mig_peer, errp) ||
        !mig_select_output(n, n->mig_peer, &n->mig_hdr.version,
                           &n->mig_send_limit, errp) ||
        !femu_mig_quiesce(n, errp)) {
        return false;
    }
    if (bbssd_flush_all(n)) {
        error_setg(errp, "femu: cannot drain buffered media for migration");
        return false;
    }
    n->mig_bar = n->bar;
    n->mig_dbs_addr = n->dbs_addr;
    n->mig_eis_addr = n->eis_addr;
#define SAVE_FEATURE(name) n->mig_features.name = n->features.name
    FEMU_MIG_FEATURES(SAVE_FEATURE, ;);
#undef SAVE_FEATURE
    n->mig_was_enabled = NVME_CC_EN(n->bar.cc) != 0;

    n->mig_hdr.magic = FEMU_MIG_MAGIC;
    n->mig_hdr.config_digest = femu_migrate_config_digest(n);
    if (!n->mig_hdr.config_digest) {
        error_setg(errp, "femu: incomplete namespace layout");
        return false;
    }
    n->mig_hdr.feature_mask = FEMU_MIG_MEDIA | (n->cmbsz ? 1ULL : 0ULL) |
                              (BBSSD(n) ? 2ULL : 0ULL) |
                              ((n->dbs_addr && n->eis_addr) ? 4ULL : 0ULL);
    /*
     * Without optional commands or a prior operation the entire log is
     * the Global Data Erased bit. Older images cannot establish GDE.
     */
    if (mig_send_sanitize(n)) {
        n->mig_hdr.feature_mask |= FEMU_MIG_SANITIZE;
    } else if (qatomic_read(&n->sanitize.sstat) & NVME_SSTAT_GDE) {
        n->mig_hdr.feature_mask |= FEMU_MIG_ERASED;
    }
    n->mig_hdr.epoch++;
    n->mig_hdr.model_now_ns = femu_dev_now(n);

    mig_clear_transfer(n);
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

    if (!mig_queues_match(n, qmax) ||
        (n->mig_was_enabled &&
         n->page_size != (1u << (12 + NVME_CC_MPS(n->bar.cc))))) {
        error_setg(errp, "femu: inconsistent source queue layout");
        return false;
    }

    if (mig_send_events(n, n->mig_peer)) {
        if (!mig_check_event_peer(n, n->mig_peer, errp)) {
            return false;
        }
        if (!femu_mig_snapshot_events(n)) {
            error_setg(errp, "femu: cannot capture asynchronous event state");
            return false;
        }
        n->mig_hdr.feature_mask |= FEMU_MIG_ASYNC_EVENTS;
    }

    if (n->nvme_live_mig && n->mig_was_enabled) {
        femu_mig_capture_tracking(n);
        n->mig_hdr.feature_mask |= FEMU_MIG_TRACKING;
    }

    /*
     * Backing-store DRAM is migrated natively via QEMU's dirty-tracked RAM
     * migration stream (b->mig_mr or private hostmem). Keep mig_data_len=0
     * on the wire and record the logical capacity in mig_last_data_bytes.
     */
    n->mig_last_data_bytes = (n->mbe && n->mbe->size > 0) ?
        (uint64_t)n->mbe->size : 0;
    return true;
}

static void femu_vmstate_post_save(void *opaque)
{
    FemuCtrl *n = opaque;

    mig_clear_transfer(n);
    /*
     * Leave pollers quiesced here: if migration completes the source stays
     * stopped; if migration is cancelled or fails, QEMU's VM state change
     * handler resumes the source cleanly.
     */
}

static bool femu_vmstate_pre_load(void *opaque, Error **errp)
{
    FemuCtrl *n = opaque;

    /*
     * The PCI core loads its own state. Leave FEMU queues, features and
     * mappings untouched until the entire device payload is accepted.
     */
    if (!n->migratable) {
        error_setg(errp, "femu: destination requires migratable=on");
        return false;
    }
    if (!femu_mig_quiesce(n, errp)) {
        return false;
    }
    mig_clear_transfer(n);
    n->test_mig_allocated = -1;
    n->test_mig_cached = -1;
    n->test_mig_restored_cached = -1;
    return true;
}

static bool mig_pages_needed(void *opaque)
{
    FemuCtrl *n = opaque;

    for (uint32_t i = 1; i < FEMU_MIG_MAX_Q; i++) {
        if ((n->mig_sq[i].flags | n->mig_cq[i].flags) & FEMU_MIG_Q_DISCONTIG) {
            return true;
        }
    }
    return false;
}

/*
 * The guest may have reused its Create Queue PRP list. Transfer the
 * decoded addresses in slot order, SQ then CQ, without chasing guest RAM.
 * The validated queue depth and entry size bound every allocation.
 */
static bool mig_queue_pages(QEMUFile *f, FemuCtrl *n, bool load, Error **errp)
{
    uint32_t page_size = 1u << (12 + NVME_CC_MPS(n->mig_bar.cc));

    if (!mig_queues_match(n, n->nr_io_queues + 1) || !mig_pages_needed(n)) {
        error_setg(errp, "femu: invalid queue page subsection");
        return false;
    }
    for (uint32_t i = 1; i <= n->nr_io_queues; i++) {
        for (unsigned kind = 0; kind < 2; kind++) {
            FemuMigQueue *mq = kind ? &n->mig_cq[i] : &n->mig_sq[i];
            unsigned shift = kind ? NVME_MIN_CQUEUE_ES : NVME_MIN_SQUEUE_ES;
            uint32_t count = DIV_ROUND_UP((uint64_t)mq->size << shift,
                                          page_size);
            uint64_t *pages;

            if (!(mq->flags & FEMU_MIG_Q_DISCONTIG)) {
                continue;
            }
            if (load) {
                if (mq->pages || qemu_get_be32(f) != count) {
                    error_setg(errp, "femu: invalid queue page count");
                    return false;
                }
                pages = mq->pages = g_new(uint64_t, count);
            } else {
                pages = kind ? n->cq[i]->prp_list : n->sq[i]->prp_list;
                if (!pages) {
                    error_setg(errp, "femu: missing queue page list");
                    return false;
                }
                qemu_put_be32(f, count);
            }
            for (uint32_t j = 0; j < count; j++) {
                if (load) {
                    pages[j] = qemu_get_be64(f);
                }
                if (!pages[j] || (pages[j] & (page_size - 1))) {
                    error_setg(errp, "femu: invalid page %u of queue %u", j, i);
                    return false;
                }
                if (!load) {
                    qemu_put_be64(f, pages[j]);
                }
            }
        }
    }
    if (qemu_file_get_error(f)) {
        error_setg(errp, "femu: incomplete queue page subsection");
        return false;
    }
    return true;
}

static bool mig_save_pages(QEMUFile *f, void *pv, size_t size,
                           const VMStateField *field, JSONWriter *vmdesc,
                           Error **errp)
{
    return mig_queue_pages(f, pv, false, errp);
}

static bool mig_load_pages(QEMUFile *f, void *pv, size_t size,
                           const VMStateField *field, Error **errp)
{
    if (!mig_queue_pages(f, pv, true, errp)) {
        mig_clear_transfer(pv);
        return false;
    }
    return true;
}

static const VMStateInfo mig_pages_info = {
    .name = "femu-queue-pages",
    .save = mig_save_pages,
    .load = mig_load_pages,
};

static const VMStateDescription vmstate_femu_pages = {
    .name = "femu/queue-pages",
    .version_id = 1,
    .minimum_version_id = 1,
    .needed = mig_pages_needed,
    .fields = (const VMStateField[]) {
        {
            .name = "pages",
            .info = &mig_pages_info,
            .flags = VMS_SINGLE,
        },
        VMSTATE_END_OF_LIST()
    }
};

typedef struct MigQueueSet {
    NvmeQueueMemory sq[FEMU_MIG_MAX_Q];
    NvmeQueueMemory cq[FEMU_MIG_MAX_Q];
    NvmeDoorbellMemory db;
} MigQueueSet;

static void mig_drop_queues(FemuCtrl *n, MigQueueSet *set)
{
    for (uint32_t i = 0; i <= n->nr_io_queues; i++) {
        nvme_drop_queue_memory(n, &set->sq[i]);
        nvme_drop_queue_memory(n, &set->cq[i]);
    }
    nvme_drop_queue_memory(n, &set->db.shadow);
    nvme_drop_queue_memory(n, &set->db.event);
}

static bool mig_prepare_ring(FemuCtrl *n, FemuMigQueue *mq,
                             NvmeQueueMemory *mem, bool sq, Error **errp)
{
    const char *kind = sq ? "SQ" : "CQ";
    unsigned shift = sq ? NVME_MIN_SQUEUE_ES : NVME_MIN_CQUEUE_ES;

    if (!(mq->flags & FEMU_MIG_Q_ACTIVE)) {
        return true;
    }
    if (mq->flags & FEMU_MIG_Q_DISCONTIG) {
        if (!mq->pages) {
            error_setg(errp, "femu: missing page list for %s %u", kind,
                       mq->qid);
            return false;
        }
        mem->pages = g_steal_pointer(&mq->pages);
    } else if (!nvme_map_queue_memory(n, mem, mq->dma_addr,
                                      (dma_addr_t)mq->size << shift,
                                      sq ? DMA_DIRECTION_TO_DEVICE :
                                           DMA_DIRECTION_FROM_DEVICE)) {
        error_setg(errp, "femu: cannot map %s %u (%u entries)",
                   kind, mq->qid, mq->size);
        return false;
    }
    return true;
}

static bool mig_prepare_queues(FemuCtrl *n, MigQueueSet *set, Error **errp)
{
    uint32_t page_size = 1u << (12 + NVME_CC_MPS(n->mig_bar.cc));

    for (uint32_t i = 0; i <= n->nr_io_queues; i++) {
        if (!mig_prepare_ring(n, &n->mig_cq[i], &set->cq[i], false, errp) ||
            !mig_prepare_ring(n, &n->mig_sq[i], &set->sq[i], true, errp)) {
            return false;
        }
    }
    if (n->mig_dbs_addr &&
        !nvme_prepare_dbbuf(n, &set->db, n->mig_dbs_addr,
                            n->mig_eis_addr, page_size)) {
        error_setg(errp, "femu: cannot map shadow doorbells and EventIdx "
                   "(page size %u, stride %u)", page_size, n->db_stride);
        return false;
    }
    return true;
}

/*
 * No guest memory lookup or parsing remains. Install completion queues
 * before linking submission queues, with pollers stopped throughout.
 */
static void mig_install_queues(FemuCtrl *n, MigQueueSet *set)
{
    n->page_bits = NVME_CC_MPS(n->bar.cc) + 12;
    n->page_size = 1u << n->page_bits;
    n->max_prp_ents = n->page_size / sizeof(uint64_t);
    n->cqe_size = 1u << NVME_MIN_CQUEUE_ES;
    n->sqe_size = 1u << NVME_MIN_SQUEUE_ES;
    nvme_prepare_dataplane(n);

    for (uint32_t i = 0; i <= n->nr_io_queues; i++) {
        FemuMigQueue *mq = &n->mig_cq[i];
        NvmeCQueue *cq;

        if (!(mq->flags & FEMU_MIG_Q_ACTIVE)) {
            continue;
        }
        cq = i ? qemu_memalign(64, sizeof(*cq)) : &n->admin_cq;
        if (i) {
            memset(cq, 0, sizeof(*cq));
        }
        nvme_install_cq(cq, n, &set->cq[i], i, mq->peer_or_vec, mq->size,
                        !!(mq->flags & FEMU_MIG_Q_IRQ));
        if (i) {
            nvme_setup_virq(n, cq);
        }
        cq->head = mq->head;
        cq->tail = mq->tail;
        cq->phase = mq->phase_or_prio;
        cq->is_active = 1;
    }
    for (uint32_t i = 0; i <= n->nr_io_queues; i++) {
        FemuMigQueue *mq = &n->mig_sq[i];
        NvmeSQueue *sq;

        if (!(mq->flags & FEMU_MIG_Q_ACTIVE)) {
            continue;
        }
        sq = i ? qemu_memalign(64, sizeof(*sq)) : &n->admin_sq;
        if (i) {
            memset(sq, 0, sizeof(*sq));
        }
        nvme_install_sq(sq, n, &set->sq[i], i, mq->peer_or_vec, mq->size,
                        mq->phase_or_prio);
        sq->head = mq->head;
        sq->tail = mq->tail;
    }
    if (set->db.shadow.hva) {
        nvme_install_dbbuf(n, &set->db, false);
    }
}

static bool femu_vmstate_post_load(void *opaque, int version_id, Error **errp)
{
    FemuCtrl *n = opaque;
    uint64_t expected_digest = femu_migrate_config_digest(n);
    SsdPersistKey key = {
        .release = n->mig_ftl_file ? femu_mig_release_pages : NULL,
        .opaque = n->mig_ftl_file,
        .digest = expected_digest,
        .digest1 = expected_digest,
        .aging = false,
    };
    g_autoptr(SsdRestore) restore = ssd_restore_new(&key);
    g_autofree MigQueueSet *set = g_new0(MigQueueSet, 1);
    bool ok = false;

    if (!!(n->mig_hdr.feature_mask & FEMU_MIG_ASYNC_EVENTS) !=
        !!n->mig_events) {
        error_setg(errp, "femu: missing asynchronous event subsection");
        goto out;
    }
    if (!!(n->mig_hdr.feature_mask & FEMU_MIG_TRACKING) !=
        !!n->mig_tracking) {
        error_setg(errp, "femu: missing guest migration queue subsection");
        goto out;
    }
    if (!n->ssd) {
        error_setg(errp, "femu: destination has no initialized FTL");
        goto out;
    }
    if (!mig_prepare_ftls(n, &key, restore, errp) ||
        !mig_prepare_queues(n, set, errp) ||
        !femu_mig_prepare_media(n, errp)) {
        goto out;
    }

    /* Commit only after acquiring all replacement DMA mappings. */
    if (n->dataplane_started || n->sq[0] || n->cq[0] || n->dbbuf_map_len) {
        nvme_clear_ctrl(n, false, FEMU_FS_WHY_RESET);
    }
    femu_mig_install_media(n);
    n->bar = n->mig_bar;
#define LOAD_FEATURE(name) n->features.name = n->mig_features.name
    FEMU_MIG_FEATURES(LOAD_FEATURE, ;);
#undef LOAD_FEATURE
    if (n->mig_was_enabled) {
        mig_install_queues(n, set);
    }
    ssd_restore_commit(restore);
    if (n->mig_events) {
        femu_mig_install_events(n);
    }
    if (n->mig_tracking) {
        femu_mig_install_tracking(n);
    }
    /* Recompute the virtual deadline after restoring AEC and pending AERs. */
    femu_lsi_eval(n);
    /*
     * VM resume releases only its own stop. A guest-issued Suspend is
     * held until the guest submits Migration Send Resume.
     */
    n->mig_resume_pollers = n->mig_was_enabled && !n->test_fuzz &&
                            !n->nvme_mig.suspended;
    if (n->mig_was_enabled && !n->test_fuzz) {
        femu_rate_start(n);
        if (n->ftl_thread_running) {
            qemu_event_set(&n->ftl_start);
        }
    }
    if (runstate_is_running()) {
        femu_mig_vm_state_change(n, true, runstate_get());
    }
    if (qatomic_read(&n->test_mig_measure) && n->mig_ftl_file) {
        n->test_mig_restored_cached = mig_cached_bytes(n);
    }
    n->mig_last_ftl_bytes = n->mig_ftl_len;
    n->mig_last_data_bytes = (n->mbe && n->mbe->size > 0) ?
        (uint64_t)n->mbe->size : 0;
    n->mig_loads++;
    ok = true;

out:
    mig_drop_queues(n, set);
    g_clear_pointer(&restore, ssd_restore_free);
    mig_clear_transfer(n);
    return ok;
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
    .pre_save_errp = femu_vmstate_pre_save,
    .post_save = femu_vmstate_post_save,
    .pre_load_errp = femu_vmstate_pre_load,
    .post_load_errp = femu_vmstate_post_load,
    .fields = (const VMStateField[]) {
        VMSTATE_PCI_DEVICE(parent_obj, FemuCtrl),
        VMSTATE_MSIX(parent_obj, FemuCtrl),
        VMSTATE_STRUCT(mig_hdr, FemuCtrl, 1, vmstate_femu_hdr, FemuStateHeader),
        VMSTATE_UINT64(mig_bar.cap, FemuCtrl),
        VMSTATE_UINT32(mig_bar.vs, FemuCtrl),
        VMSTATE_UINT32(mig_bar.intms, FemuCtrl),
        VMSTATE_UINT32(mig_bar.intmc, FemuCtrl),
        VMSTATE_UINT32(mig_bar.cc, FemuCtrl),
        VMSTATE_UINT32(mig_bar.csts, FemuCtrl),
        VMSTATE_UINT32(mig_bar.nssrc, FemuCtrl),
        VMSTATE_UINT32(mig_bar.aqa, FemuCtrl),
        VMSTATE_UINT64(mig_bar.asq, FemuCtrl),
        VMSTATE_UINT64(mig_bar.acq, FemuCtrl),
        VMSTATE_UINT32(mig_bar.cmbloc, FemuCtrl),
        VMSTATE_UINT32(mig_bar.cmbsz, FemuCtrl),
        VMSTATE_UINT64(mig_dbs_addr, FemuCtrl),
        VMSTATE_UINT64(mig_eis_addr, FemuCtrl),
#define MIG_FEATURE_STATE(member) VMSTATE_UINT32(mig_features.member, FemuCtrl)
        FEMU_MIG_FEATURES(MIG_FEATURE_STATE, , /* separator */),
#undef MIG_FEATURE_STATE
        VMSTATE_BOOL(mig_was_enabled, FemuCtrl),
        VMSTATE_UINT32(mig_n_sq, FemuCtrl),
        VMSTATE_UINT32(mig_n_cq, FemuCtrl),
        VMSTATE_STRUCT_ARRAY(mig_sq, FemuCtrl, FEMU_MIG_MAX_Q, 1,
                             vmstate_femu_queue, FemuMigQueue),
        VMSTATE_STRUCT_ARRAY(mig_cq, FemuCtrl, FEMU_MIG_MAX_Q, 1,
                             vmstate_femu_queue, FemuMigQueue),
        {
            .name = "mig_ftl_buf",
            .info = &mig_ftl_info,
            .flags = VMS_SINGLE,
        },
        VMSTATE_END_OF_LIST()
    },
    .subsections = (const VMStateDescription * const []) {
        &femu_vmstate_media,
        &femu_vmstate_sanitize,
        &vmstate_femu_pages,
        &femu_vmstate_events,
        &femu_vmstate_tracking,
        NULL,
    },
};
