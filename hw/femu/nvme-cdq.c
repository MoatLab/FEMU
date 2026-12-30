/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Guest controller data queues and dirty LBA tracking. */
#include "qemu/osdep.h"
#include "hw/pci/pci.h"
#include "nvme.h"

static FemuCdq *mig_find_cdq(FemuNvmeMigState *ms, uint16_t cdqid)
{
    if (!cdqid) {
        return NULL;
    }
    for (int i = 0; i < FEMU_NVME_MAX_CDQ; i++) {
        if (ms->cdqs[i].active && ms->cdqs[i].cdqid == cdqid) {
            return &ms->cdqs[i];
        }
    }
    return NULL;
}

static uint32_t mig_count_cdqs(const FemuNvmeMigState *ms)
{
    uint32_t cnt = 0;

    for (int i = 0; i < FEMU_NVME_MAX_CDQ; i++) {
        if (ms->cdqs[i].active) {
            cnt++;
        }
    }
    return cnt;
}

static void cdq_free_pages(FemuCdq *q)
{
    g_clear_pointer(&q->pages, g_free);
    q->nr_pages = 0;
}

static bool cdq_parse_prps(FemuCtrl *n, uint64_t prp1, uint64_t prp2,
                           uint32_t size_bytes, uint64_t **pages_out,
                           uint32_t *nr_out)
{
    uint32_t pgsz = n->page_size ? n->page_size : 4096U;
    uint64_t pmask = (uint64_t)pgsz - 1ULL;
    uint32_t nr_pages;
    uint64_t *pages;

    if (!prp1 || (prp1 & pmask) != 0 || !size_bytes) {
        return false;
    }
    nr_pages = (size_bytes + pgsz - 1U) / pgsz;
    if (nr_pages == 0 || nr_pages > 1024U) {
        return false;
    }
    pages = g_new0(uint64_t, nr_pages);
    pages[0] = prp1;
    if (nr_pages == 2U) {
        if (!prp2 || (prp2 & pmask) != 0) {
            g_free(pages);
            return false;
        }
        pages[1] = prp2;
    } else if (nr_pages > 2U) {
        uint64_t list_addr = prp2;
        uint32_t filled = 1U;
        uint32_t hops = 0;

        if (!list_addr || (list_addr & 7ULL) != 0) {
            g_free(pages);
            return false;
        }
        while (filled < nr_pages) {
            uint32_t ents_in_pg =
                (pgsz - (uint32_t)(list_addr & pmask)) / 8U;
            uint32_t idx = 0;

            if (!ents_in_pg || ++hops > nr_pages + 2U) {
                g_free(pages);
                return false;
            }
            while (filled < nr_pages && idx < ents_in_pg) {
                uint64_t ent = 0;

                if (idx == ents_in_pg - 1U && filled + 1U < nr_pages) {
                    if (pci_dma_read(&n->parent_obj, list_addr + idx * 8ULL,
                                     &ent, sizeof(ent)) != MEMTX_OK) {
                        g_free(pages);
                        return false;
                    }
                    list_addr = le64_to_cpu(ent);
                    if (!list_addr || (list_addr & pmask) != 0) {
                        g_free(pages);
                        return false;
                    }
                    break;
                }
                if (pci_dma_read(&n->parent_obj, list_addr + idx * 8ULL,
                                 &ent, sizeof(ent)) != MEMTX_OK) {
                    g_free(pages);
                    return false;
                }
                ent = le64_to_cpu(ent);
                if (!ent || (ent & pmask) != 0) {
                    g_free(pages);
                    return false;
                }
                pages[filled++] = ent;
                idx++;
            }
        }
    }
    *pages_out = pages;
    *nr_out = nr_pages;
    return true;
}

static bool cdq_dma_write(FemuCtrl *n, const FemuCdq *q, uint32_t off,
                          const void *src, uint32_t len)
{
    const uint8_t *p = src;
    uint32_t pgsz = q->page_size ? q->page_size : 4096U;
    uint32_t done = 0;

    if (!q->pages || !q->nr_pages || off + len > q->size_bytes) {
        return false;
    }
    while (done < len) {
        uint32_t cur = off + done;
        uint32_t pg_idx = cur / pgsz;
        uint32_t pg_off = cur % pgsz;
        uint32_t chunk = MIN(len - done, pgsz - pg_off);

        if (pg_idx >= q->nr_pages) {
            return false;
        }
        if (pci_dma_write(&n->parent_obj, q->pages[pg_idx] + pg_off,
                          p + done, chunk) != MEMTX_OK) {
            return false;
        }
        done += chunk;
    }
    return true;
}

void femu_nvme_mig_reset(FemuCtrl *n)
{
    FemuNvmeMigState *ms = &n->nvme_mig;

    qatomic_set(&ms->udmq_active, false);
    qemu_mutex_lock(&n->nvme_mig_lock);
    for (int i = 0; i < FEMU_NVME_MAX_CDQ; i++) {
        cdq_free_pages(&ms->cdqs[i]);
    }
    memset(ms, 0, sizeof(*ms));
    ms->next_cdq_id = 1;
    qemu_mutex_unlock(&n->nvme_mig_lock);
}

void femu_nvme_mig_record_write(FemuCtrl *n, uint32_t nsid, uint64_t slba,
                                uint32_t nlb)
{
    FemuNvmeMigState *ms = &n->nvme_mig;
    FemuCdq *q;
    FemuUdmqEntry ent;
    uint32_t slot;
    uint32_t next_tail;
    uint32_t off;

    if (!n->nvme_live_mig || !qatomic_read(&ms->udmq_active)) {
        return;
    }
    qemu_mutex_lock(&n->nvme_mig_lock);
    q = mig_find_cdq(ms, ms->active_udmq_id);
    if (!ms->udmq_active || !q || !q->cap_entries || !q->pages) {
        qemu_mutex_unlock(&n->nvme_mig_lock);
        return;
    }
    slot = q->tail % q->cap_entries;
    next_tail = (slot + 1U) % q->cap_entries;
    if (next_tail == q->head) {
        q->dropped++;
        qemu_mutex_unlock(&n->nvme_mig_lock);
        return;
    }
    ent.nsid = cpu_to_le32(nsid);
    ent.nlb = cpu_to_le32(nlb);
    ent.slba = cpu_to_le64(slba);
    ent.seq = cpu_to_le64(++ms->udmq_seq);
    off = slot * (uint32_t)sizeof(ent);
    if (cdq_dma_write(n, q, off, &ent, (uint32_t)sizeof(ent))) {
        q->tail = next_tail;
        q->posted++;
    } else {
        q->dropped++;
    }
    qemu_mutex_unlock(&n->nvme_mig_lock);
}

/* Both head update commands acknowledge a prefix of the pending records. */
static bool cdq_acknowledge(FemuCdq *q, uint32_t head)
{
    if (!q || head >= q->cap_entries ||
        (head + q->cap_entries - q->head) % q->cap_entries >
        femu_cdq_pending(q)) {
        return false;
    }
    q->head = head;
    return true;
}

uint16_t femu_nvme_cmd_cdq(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    FemuNvmeMigState *ms = &n->nvme_mig;
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint8_t sel = dw10 & 0xffU;

    if (!n->nvme_live_mig) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    if (sel == NVME_CDQ_SEL_CREATE) {
        uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
        uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
        uint32_t size_dw = dw11;
        uint32_t size_bytes;
        uint8_t cdq_type = (dw10 >> 8) & 0xffU;
        uint64_t *pages = NULL;
        uint32_t nr_pages = 0;
        FemuCdq *free_q = NULL;

        if (!prp1 || size_dw < 2 * sizeof(FemuUdmqEntry) / 4U ||
            size_dw > FEMU_CDQ_MAX_BYTES / 4U) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        size_bytes = size_dw * 4U;
        if (!cdq_parse_prps(n, prp1, prp2, size_bytes, &pages, &nr_pages)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        qemu_mutex_lock(&n->nvme_mig_lock);
        for (int i = 0; i < FEMU_NVME_MAX_CDQ; i++) {
            if (!ms->cdqs[i].active) {
                free_q = &ms->cdqs[i];
                break;
            }
        }
        if (!free_q) {
            qemu_mutex_unlock(&n->nvme_mig_lock);
            g_free(pages);
            return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        }
        /* A long-lived queue can survive a full cycle of the 16-bit
         * allocator. Skip its ID and the reserved zero on wrap. */
        while (!ms->next_cdq_id || mig_find_cdq(ms, ms->next_cdq_id)) {
            ms->next_cdq_id++;
        }
        cdq_free_pages(free_q);
        memset(free_q, 0, sizeof(*free_q));
        free_q->active = true;
        free_q->cdqid = ms->next_cdq_id++;
        free_q->cdq_type = cdq_type;
        free_q->dma_addr = prp1;
        free_q->pages = pages;
        free_q->nr_pages = nr_pages;
        free_q->page_size = n->page_size ? n->page_size : 4096U;
        free_q->size_bytes = size_bytes;
        free_q->cap_entries = size_bytes / (uint32_t)sizeof(FemuUdmqEntry);
        cqe->n.result = cpu_to_le32(free_q->cdqid);
        qemu_mutex_unlock(&n->nvme_mig_lock);
        return NVME_SUCCESS;
    }
    if (sel == NVME_CDQ_SEL_DELETE) {
        uint16_t cdqid = dw11 & 0xffffU;
        FemuCdq *q;

        qemu_mutex_lock(&n->nvme_mig_lock);
        q = mig_find_cdq(ms, cdqid);
        if (!q) {
            qemu_mutex_unlock(&n->nvme_mig_lock);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (ms->udmq_active && ms->active_udmq_id == cdqid) {
            qatomic_set(&ms->udmq_active, false);
            ms->active_udmq_id = 0;
        }
        q->active = false;
        cdq_free_pages(q);
        qemu_mutex_unlock(&n->nvme_mig_lock);
        return NVME_SUCCESS;
    }
    if (sel == NVME_CDQ_SEL_SET_HEAD) {
        uint16_t cdqid = dw11 & 0xffffU;
        uint32_t new_head = le32_to_cpu(cmd->cdw12);
        FemuCdq *q;

        qemu_mutex_lock(&n->nvme_mig_lock);
        q = mig_find_cdq(ms, cdqid);
        if (!cdq_acknowledge(q, new_head)) {
            qemu_mutex_unlock(&n->nvme_mig_lock);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        cqe->n.result = cpu_to_le32(q->tail);
        qemu_mutex_unlock(&n->nvme_mig_lock);
        return NVME_SUCCESS;
    }
    return NVME_INVALID_FIELD | NVME_DNR;
}

/* Caller holds nvme_mig_lock while taking the controller summary. */
uint64_t femu_cdq_summary(FemuNvmeMigState *ms, uint32_t *count)
{
    FemuCdq *q = mig_find_cdq(ms, ms->active_udmq_id);

    *count = mig_count_cdqs(ms);
    return q ? q->posted : 0;
}

uint16_t femu_cdq_track(FemuCtrl *n, uint16_t cdqid, bool enable, NvmeCqe *cqe)
{
    FemuNvmeMigState *ms = &n->nvme_mig;
    FemuCdq *q;

    QEMU_LOCK_GUARD(&n->nvme_mig_lock);
    q = enable ? mig_find_cdq(ms, cdqid) : NULL;
    if (enable && !q) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    ms->active_udmq_id = enable ? cdqid : 0;
    qatomic_set(&ms->udmq_active, enable);
    if (cqe) {
        cqe->n.result = q ? cpu_to_le32(q->tail) : 0;
    }
    return NVME_SUCCESS;
}

uint16_t femu_nvme_cmd_track_send(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    FemuNvmeMigState *ms = &n->nvme_mig;
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint8_t sel = dw10 & 0xffU;
    uint16_t cdqid = dw11 & 0xffffU;

    if (!n->nvme_live_mig) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    if (sel == NVME_TRACK_SEND_START || sel == NVME_TRACK_SEND_STOP) {
        return femu_cdq_track(n, cdqid, sel == NVME_TRACK_SEND_START, cqe);
    }
    qemu_mutex_lock(&n->nvme_mig_lock);
    if (sel == NVME_TRACK_SEND_HEAD) {
        FemuCdq *q = mig_find_cdq(ms, cdqid);
        uint32_t new_head = le32_to_cpu(cmd->cdw12);

        if (!cdq_acknowledge(q, new_head)) {
            qemu_mutex_unlock(&n->nvme_mig_lock);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        cqe->n.result = cpu_to_le32(q->tail);
    } else {
        qemu_mutex_unlock(&n->nvme_mig_lock);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    qemu_mutex_unlock(&n->nvme_mig_lock);
    return NVME_SUCCESS;
}

uint16_t femu_cdq_report(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe,
                         bool include_io_queues)
{
    FemuNvmeMigState *ms = &n->nvme_mig;
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    FemuNvmeMigQueueState qs;
    FemuCdq *q;

    if (!n->nvme_live_mig) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    if (!prp1 || (dw11 && ((uint64_t)dw11 + 1ULL) * 4ULL < sizeof(qs))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    memset(&qs, 0, sizeof(qs));
    if (include_io_queues) {
        uint32_t nsq = 0, ncq = 0;

        for (uint32_t i = 0; i <= n->nr_io_queues; i++) {
            nsq += n->sq && n->sq[i];
            ncq += n->cq && n->cq[i];
        }
        qs.nr_sqs = cpu_to_le32(nsq);
        qs.nr_cqs = cpu_to_le32(ncq);
    }
    qemu_mutex_lock(&n->nvme_mig_lock);
    q = mig_find_cdq(ms, ms->active_udmq_id);
    qs.active_udmq_id = cpu_to_le16(ms->active_udmq_id);
    qs.suspended = cpu_to_le16(ms->suspended ? 1U : 0U);
    if (q) {
        qs.udmq_head = cpu_to_le32(q->head);
        qs.udmq_tail = cpu_to_le32(q->tail);
        qs.udmq_posted = cpu_to_le64(q->posted);
        qs.udmq_dropped = cpu_to_le64(q->dropped);
    }
    qemu_mutex_unlock(&n->nvme_mig_lock);

    if (dma_read_prp(n, (uint8_t *)&qs, sizeof(qs), prp1, prp2) !=
        NVME_SUCCESS) {
        return NVME_DATA_TRAS_ERROR | NVME_DNR;
    }
    cqe->n.result = cpu_to_le32((uint32_t)sizeof(qs));
    return NVME_SUCCESS;
}

uint16_t femu_nvme_cmd_track_recv(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    return femu_cdq_report(n, cmd, cqe, false);
}
