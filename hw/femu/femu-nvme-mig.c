/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * NVMe 2.4 TP4159 / TP4188 Hardware Live Migration (CDQ / UDMQ /
 * Migration Send / Migration Receive) implementation.
 */

#include "qemu/osdep.h"
#include "hw/pci/pci.h"
#include "nvme.h"
#include "bbssd/ftl.h"
#include "femu-nvme-mig.h"

static uint32_t mig_crc32(const void *data, size_t len)
{
    const uint8_t *p = data;
    uint32_t crc = 0xffffffffU;

    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xedb88320U & (uint32_t)(-(int32_t)(crc & 1U)));
        }
    }
    return ~crc;
}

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
        uint32_t ents_per_pg = pgsz / 8U;
        uint32_t filled = 1U;

        if (!list_addr || (list_addr & 7ULL) != 0) {
            g_free(pages);
            return false;
        }
        while (filled < nr_pages) {
            uint32_t idx = 0;

            while (filled < nr_pages && idx < ents_per_pg) {
                uint64_t ent = 0;

                if (idx == ents_per_pg - 1U && filled + 1U < nr_pages) {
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

    for (int i = 0; i < FEMU_NVME_MAX_CDQ; i++) {
        cdq_free_pages(&ms->cdqs[i]);
    }
    memset(ms, 0, sizeof(*ms));
    ms->next_cdq_id = 1;
}

void femu_nvme_mig_record_write(FemuCtrl *n, uint32_t nsid, uint64_t slba,
                                uint32_t nlb)
{
    FemuNvmeMigState *ms = &n->nvme_mig;
    FemuCdq *q;
    FemuUdmqEntry ent;
    uint32_t slot;
    uint32_t off;

    if (!n->nvme_live_mig || !qatomic_read(&ms->udmq_active)) {
        return;
    }
    qemu_mutex_lock(&n->nvme_mig_lock);
    q = mig_find_cdq(ms, ms->active_udmq_id);
    if (!q || !q->cap_entries || !q->pages) {
        qemu_mutex_unlock(&n->nvme_mig_lock);
        return;
    }
    slot = q->tail % q->cap_entries;
    ent.nsid = cpu_to_le32(nsid);
    ent.nlb = cpu_to_le32(nlb);
    ent.slba = cpu_to_le64(slba);
    ent.seq = cpu_to_le64(++ms->udmq_seq);
    off = slot * (uint32_t)sizeof(ent);
    if (cdq_dma_write(n, q, off, &ent, (uint32_t)sizeof(ent))) {
        q->tail = (slot + 1U) % q->cap_entries;
        q->posted++;
    } else {
        q->dropped++;
    }
    qemu_mutex_unlock(&n->nvme_mig_lock);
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

        if (!prp1 || size_dw < (sizeof(FemuUdmqEntry) / 4U) ||
            size_dw > (1U << 20)) {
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
        if (!ms->next_cdq_id) {
            ms->next_cdq_id = 1;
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
    return NVME_INVALID_FIELD | NVME_DNR;
}

uint16_t femu_nvme_cmd_mig_send(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    FemuNvmeMigState *ms = &n->nvme_mig;
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint8_t sel = dw10 & 0xffU;

    (void)cqe;
    if (!n->nvme_live_mig) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    switch (sel) {
    case NVME_MIG_SEND_SUSPEND:
        qemu_mutex_lock(&n->nvme_mig_lock);
        ms->suspended = true;
        ms->suspend_cnt++;
        qemu_mutex_unlock(&n->nvme_mig_lock);
        return NVME_SUCCESS;

    case NVME_MIG_SEND_RESUME:
        qemu_mutex_lock(&n->nvme_mig_lock);
        ms->suspended = false;
        ms->resume_cnt++;
        qemu_mutex_unlock(&n->nvme_mig_lock);
        return NVME_SUCCESS;

    case NVME_MIG_SEND_SET_STATE: {
        uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
        FemuNvmeMigBlob blob;
        uint32_t want_crc;

        if (!prp1 ||
            (prp1 & (n->page_size - 1)) + sizeof(blob) > n->page_size ||
            pci_dma_read(&n->parent_obj, prp1, &blob,
                         sizeof(blob)) != MEMTX_OK) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (le32_to_cpu(blob.magic) != FEMU_NVME_MIG_MAGIC ||
            le32_to_cpu(blob.version) != FEMU_NVME_MIG_VERSION) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        want_crc = le32_to_cpu(blob.crc32);
        blob.crc32 = 0;
        if (mig_crc32(&blob, sizeof(blob)) != want_crc) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        qemu_mutex_lock(&n->nvme_mig_lock);
        ms->suspended = (le32_to_cpu(blob.flags) & 1U) != 0;
        ms->state_loads++;
        qemu_mutex_unlock(&n->nvme_mig_lock);
        return NVME_SUCCESS;
    }

    case NVME_MIG_SEND_TRACK_UDMQ: {
        bool enable = ((dw10 >> 8) & 1U) != 0;
        uint16_t cdqid = dw11 & 0xffffU;

        qemu_mutex_lock(&n->nvme_mig_lock);
        if (enable) {
            FemuCdq *q = mig_find_cdq(ms, cdqid);

            if (!q) {
                qemu_mutex_unlock(&n->nvme_mig_lock);
                return NVME_INVALID_FIELD | NVME_DNR;
            }
            ms->active_udmq_id = cdqid;
            qatomic_set(&ms->udmq_active, true);
        } else {
            qatomic_set(&ms->udmq_active, false);
            ms->active_udmq_id = 0;
        }
        qemu_mutex_unlock(&n->nvme_mig_lock);
        return NVME_SUCCESS;
    }

    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

uint16_t femu_nvme_cmd_mig_recv(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    FemuNvmeMigState *ms = &n->nvme_mig;
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint8_t sel = dw10 & 0xffU;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);

    if (!n->nvme_live_mig) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    if (!prp1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (sel == NVME_MIG_RECV_GET_STATE) {
        FemuNvmeMigBlob blob;
        uint64_t hwp = 0;
        uint64_t nwp = 0;
        uint64_t uposted = 0;
        FemuCdq *q;

        memset(&blob, 0, sizeof(blob));
        if (n->ssd) {
            hwp = n->ssd->host_write_pages;
            nwp = n->ssd->nand_write_pages;
        }
        qemu_mutex_lock(&n->nvme_mig_lock);
        q = mig_find_cdq(ms, ms->active_udmq_id);
        if (q) {
            uposted = q->posted;
        }
        blob.magic = cpu_to_le32(FEMU_NVME_MIG_MAGIC);
        blob.version = cpu_to_le32(FEMU_NVME_MIG_VERSION);
        blob.cntlid = cpu_to_le32(n->cntlid);
        blob.flags = cpu_to_le32(ms->suspended ? 1U : 0U);
        blob.host_write_pages = cpu_to_le64(hwp);
        blob.nand_write_pages = cpu_to_le64(nwp);
        blob.udmq_posted = cpu_to_le64(uposted);
        blob.state_digest = cpu_to_le64(hwp ^ (nwp << 1) ^ (uposted << 7));
        blob.active_cdqs = cpu_to_le32(mig_count_cdqs(ms));
        blob.crc32 = 0;
        blob.crc32 = cpu_to_le32(mig_crc32(&blob, sizeof(blob)));
        ms->state_saves++;
        qemu_mutex_unlock(&n->nvme_mig_lock);

        if ((prp1 & (n->page_size - 1)) + sizeof(blob) > n->page_size ||
            pci_dma_write(&n->parent_obj, prp1, &blob,
                          sizeof(blob)) != MEMTX_OK) {
            return NVME_DATA_TRAS_ERROR | NVME_DNR;
        }
        cqe->n.result = cpu_to_le32((uint32_t)sizeof(blob));
        return NVME_SUCCESS;
    }
    if (sel == NVME_MIG_RECV_GET_QUEUES) {
        FemuNvmeMigQueueState qs;
        FemuCdq *q;
        uint32_t nsq = 0;
        uint32_t ncq = 0;

        for (uint32_t i = 0; i < n->nr_io_queues + 1; i++) {
            if (n->sq && n->sq[i]) {
                nsq++;
            }
            if (n->cq && n->cq[i]) {
                ncq++;
            }
        }
        memset(&qs, 0, sizeof(qs));
        qemu_mutex_lock(&n->nvme_mig_lock);
        q = mig_find_cdq(ms, ms->active_udmq_id);
        qs.nr_sqs = cpu_to_le32(nsq);
        qs.nr_cqs = cpu_to_le32(ncq);
        qs.active_udmq_id = cpu_to_le16(ms->active_udmq_id);
        qs.suspended = cpu_to_le16(ms->suspended ? 1U : 0U);
        if (q) {
            qs.udmq_head = cpu_to_le32(q->head);
            qs.udmq_tail = cpu_to_le32(q->tail);
            qs.udmq_posted = cpu_to_le64(q->posted);
            qs.udmq_dropped = cpu_to_le64(q->dropped);
        }
        qemu_mutex_unlock(&n->nvme_mig_lock);

        if ((prp1 & (n->page_size - 1)) + sizeof(qs) > n->page_size ||
            pci_dma_write(&n->parent_obj, prp1, &qs, sizeof(qs)) != MEMTX_OK) {
            return NVME_DATA_TRAS_ERROR | NVME_DNR;
        }
        cqe->n.result = cpu_to_le32((uint32_t)sizeof(qs));
        return NVME_SUCCESS;
    }
    return NVME_INVALID_FIELD | NVME_DNR;
}
