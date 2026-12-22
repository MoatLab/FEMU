/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * QEMU VMState live migration (M0-M2) for FEMU NVMe controllers.
 *
 * Opt-in via migratable=on (default off installs a migration blocker to
 * preserve existing unmigratable behavior). Transfers FemuStateHeader with
 * geometry/config digest validation, PCIe + NVMe BAR0 state, Admin and I/O
 * SQ/CQ descriptors, backing DRAM payload, and BBSSD FTL state via
 * ssd_persist_save()/ssd_persist_load(), with clean source rollback on
 * cancelled or failed migrations.
 */
#include "qemu/osdep.h"
#include "migration/blocker.h"
#include "migration/vmstate.h"
#include "qapi/error.h"
#include "nvme.h"
#include "femu-migrate.h"

#define FEMU_MIG_Q_ACTIVE   (1u << 0)
#define FEMU_MIG_Q_IRQ      (1u << 1)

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
    h = fnv1a_u64(h, (uint64_t)n->bb_params.secsz);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.secs_per_pg);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.pgs_per_blk);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.blks_per_pl);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.pls_per_lun);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.luns_per_ch);
    h = fnv1a_u64(h, (uint64_t)n->bb_params.nchs);
    return h;
}

bool femu_migrate_init(FemuCtrl *n, Error **errp)
{
    if (n->migratable) {
        if (n->sriov_is_vf || n->shared_storage || n->cxl_dev) {
            error_setg(errp, "femu: migratable=on is not supported with "
                       "SR-IOV VFs, shared storage, or cxl_ssd");
            return false;
        }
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

    n->mig_resume_pollers = nvme_pause_pollers(n);
    n->mig_was_enabled = NVME_CC_EN(n->bar.cc) != 0;

    n->mig_hdr.magic = FEMU_MIG_MAGIC;
    n->mig_hdr.version = FEMU_MIG_VERSION;
    n->mig_hdr.config_digest = femu_migrate_config_digest(n);
    n->mig_hdr.feature_mask = (n->cmbsz ? 1ULL : 0ULL) |
                              (BBSSD(n) ? 2ULL : 0ULL);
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
                                 (cq->irq_enabled ? FEMU_MIG_Q_IRQ : 0);
            n->mig_cq[i].dma_addr = cq->dma_addr;
        }
        if (n->sq && n->sq[i]) {
            NvmeSQueue *sq = n->sq[i];

            n->mig_sq[i].qid = sq->sqid;
            n->mig_sq[i].size = (uint16_t)sq->size;
            n->mig_sq[i].head = (uint16_t)sq->head;
            n->mig_sq[i].tail = (uint16_t)sq->tail;
            n->mig_sq[i].peer_or_vec = sq->cqid;
            n->mig_sq[i].phase_or_prio = NVME_Q_PRIO_HIGH;
            n->mig_sq[i].flags = FEMU_MIG_Q_ACTIVE;
            n->mig_sq[i].dma_addr = sq->dma_addr;
        }
    }

    /* Serialize BBSSD FTL state into an in-memory buffer. */
    g_clear_pointer(&n->mig_ftl_buf, g_free);
    n->mig_ftl_len = 0;
    if (BBSSD(n) && n->ssd) {
        GByteArray *arr = ssd_persist_save(n->ssd, n->mig_hdr.config_digest,
                                           2, false);

        if (arr) {
            n->mig_ftl_len = arr->len;
            n->mig_ftl_buf = g_byte_array_free(arr, false);
        }
    }

    /* Snapshot backing store bytes for self-contained live transfer. */
    g_clear_pointer(&n->mig_data_buf, g_free);
    n->mig_data_len = 0;
    if (n->mbe && n->mbe->logical_space &&
        n->mbe->size <= 64ULL * 1024 * 1024) {
        n->mig_data_len = (uint32_t)n->mbe->size;
        n->mig_data_buf = g_memdup2(n->mbe->logical_space, n->mig_data_len);
    }

    n->mig_last_ftl_bytes = n->mig_ftl_len;
    n->mig_last_data_bytes = n->mig_data_len;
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
     * Resume pollers on source so cancelled or failed migrations roll back
     * cleanly with zero lost state.
     */
    nvme_resume_pollers(n, n->mig_resume_pollers);
    n->mig_resume_pollers = false;
}

static int femu_vmstate_pre_load(void *opaque)
{
    FemuCtrl *n = opaque;

    g_clear_pointer(&n->mig_ftl_buf, g_free);
    g_clear_pointer(&n->mig_data_buf, g_free);
    n->mig_ftl_len = 0;
    n->mig_data_len = 0;
    return 0;
}

static int femu_vmstate_post_load(void *opaque, int version_id)
{
    FemuCtrl *n = opaque;
    uint64_t expected_digest = femu_migrate_config_digest(n);
    uint32_t qmax = MIN((uint32_t)(n->nr_io_queues + 1),
                        (uint32_t)FEMU_MIG_MAX_Q);
    int ret = 0;

    if (n->mig_hdr.magic != FEMU_MIG_MAGIC ||
        n->mig_hdr.version != FEMU_MIG_VERSION ||
        n->mig_hdr.config_digest != expected_digest) {
        ret = -EINVAL;
        goto out;
    }

    if (n->mig_data_buf && n->mig_data_len && n->mbe &&
        n->mbe->logical_space) {
        if (n->mig_data_len != n->mbe->size) {
            ret = -EINVAL;
            goto out;
        }
        memcpy(n->mbe->logical_space, n->mig_data_buf, n->mig_data_len);
    }

    if (n->mig_ftl_buf && n->mig_ftl_len && BBSSD(n) && n->ssd) {
        SsdPersistKey key = {
            .digest = expected_digest,
            .digest1 = expected_digest,
            .aging = false,
        };
        Error *err = NULL;

        if (!ssd_persist_load(n->ssd, n->mig_ftl_buf, n->mig_ftl_len,
                              &key, true, &err)) {
            error_free(err);
            ret = -EINVAL;
            goto out;
        }
    }

    /* Restore derived page/queue entry sizes when CC.EN is active. */
    if (NVME_CC_EN(n->bar.cc)) {
        n->page_bits = NVME_CC_MPS(n->bar.cc) + 12;
        n->page_size = 1u << n->page_bits;
        n->max_prp_ents = n->page_size / sizeof(uint64_t);
        n->cqe_size = 1u << NVME_MIN_CQUEUE_ES;
        n->sqe_size = 1u << NVME_MIN_SQUEUE_ES;
    }

    /*
     * Reconstruct Admin CQ/SQ first, then start dataplane (so nr_pollers is
     * initialized before I/O SQs attach to pollers), then restore I/O queues
     * with pollers paused.
     */
    if (n->mig_n_cq > 0 && (n->mig_cq[0].flags & FEMU_MIG_Q_ACTIVE) &&
        n->mig_cq[0].size) {
        FemuMigQueue *mq = &n->mig_cq[0];

        if (nvme_init_cq(&n->admin_cq, n, mq->dma_addr, 0, mq->peer_or_vec,
                         mq->size, (mq->flags & FEMU_MIG_Q_IRQ) != 0, 1)) {
            ret = -EINVAL;
            goto out;
        }
        n->admin_cq.head = mq->head;
        n->admin_cq.tail = mq->tail;
        n->admin_cq.phase = mq->phase_or_prio;
        n->admin_cq.is_active = 1;
    }
    if (n->mig_n_sq > 0 && (n->mig_sq[0].flags & FEMU_MIG_Q_ACTIVE) &&
        n->mig_sq[0].size) {
        FemuMigQueue *mq = &n->mig_sq[0];

        if (nvme_init_sq(&n->admin_sq, n, mq->dma_addr, 0, mq->peer_or_vec,
                         mq->size, mq->phase_or_prio, 1)) {
            ret = -EINVAL;
            goto out;
        }
        n->admin_sq.head = mq->head;
        n->admin_sq.tail = mq->tail;
    }

    if (n->mig_was_enabled && NVME_CC_EN(n->bar.cc) && !n->dataplane_started) {
        nvme_start_dataplane(n);
    }

    if (n->dataplane_started) {
        bool resume = nvme_pause_pollers(n);

        for (uint32_t i = 1; i < qmax && i < n->mig_n_cq; i++) {
            FemuMigQueue *mq = &n->mig_cq[i];
            NvmeCQueue *cq;

            if (!(mq->flags & FEMU_MIG_Q_ACTIVE) || !mq->size) {
                continue;
            }
            cq = g_malloc0(sizeof(*cq));
            if (nvme_init_cq(cq, n, mq->dma_addr, mq->qid, mq->peer_or_vec,
                             mq->size, (mq->flags & FEMU_MIG_Q_IRQ) != 0, 1)) {
                g_free(cq);
                nvme_resume_pollers(n, resume);
                ret = -EINVAL;
                goto out;
            }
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
            sq = g_malloc0(sizeof(*sq));
            if (nvme_init_sq(sq, n, mq->dma_addr, mq->qid, mq->peer_or_vec,
                             mq->size, mq->phase_or_prio, 1)) {
                g_free(sq);
                nvme_resume_pollers(n, resume);
                ret = -EINVAL;
                goto out;
            }
            sq->head = mq->head;
            sq->tail = mq->tail;
        }
        nvme_resume_pollers(n, resume);
    }

    n->mig_last_ftl_bytes = n->mig_ftl_len;
    n->mig_last_data_bytes = n->mig_data_len;
    n->mig_loads++;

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
    .version_id = 1,
    .minimum_version_id = 1,
    .pre_save = femu_vmstate_pre_save,
    .post_save = femu_vmstate_post_save,
    .pre_load = femu_vmstate_pre_load,
    .post_load = femu_vmstate_post_load,
    .fields = (const VMStateField[]) {
        VMSTATE_PCI_DEVICE(parent_obj, FemuCtrl),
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
