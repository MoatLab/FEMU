/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * NVMe 2.1/2.2 TP4159 / TP4188 Hardware Live Migration (CDQ / UDMQ /
 * Track Send / Track Receive / Migration Send / Migration Receive)
 * backed by real poller quiesce and FemuStateStream v2 FTL serialization.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/crc32c.h"
#include "hw/pci/pci.h"
#include "nvme.h"
#include "bbssd/ftl.h"
#include "femu-stream.h"
#include "femu-nvme-mig.h"

#define FEMU_NVME_MIG_STREAM_FLAG (1U << 1)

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

static uint64_t nvme_mig_digest(const FemuCtrl *n)
{
    uint64_t d = 0xcbf29ce484222325ULL;

    d ^= (uint64_t)n->femu_mode;
    d *= 0x100000001b3ULL;
    d ^= (uint64_t)n->memsz;
    d *= 0x100000001b3ULL;
    d ^= (uint64_t)n->num_namespaces;
    d *= 0x100000001b3ULL;
    return d;
}

typedef struct NvmeMigSink {
    uint8_t *next;
    size_t left;
} NvmeMigSink;

static bool nvme_mig_append(void *opaque, const uint8_t *data, size_t len)
{
    NvmeMigSink *sink = opaque;

    if (len > sink->left) {
        return false;
    }
    memcpy(sink->next, data, len);
    sink->next += len;
    sink->left -= len;
    return true;
}

/* Reserve the controller blob and the entire stream in one DMA buffer. */
static uint8_t *nvme_mig_pack_ftl_stream(FemuCtrl *n, uint64_t budget,
                                         size_t *out_len)
{
    g_autofree SsdPersistPlan *plans = NULL;
    g_autofree uint8_t *buf = NULL;
    uint64_t digest = nvme_mig_digest(n);
    uint64_t now = cpu_to_le64(femu_dev_now(n));
    uint64_t len = sizeof(FemuNvmeMigBlob) + sizeof(FemuStreamHdr) +
                   sizeof(FemuStreamChunkHdr) + sizeof(now);
    FemuStreamHdr hdr = {
        .magic = cpu_to_le32(FEMU_STREAM_MAGIC),
        .version = cpu_to_le16(FEMU_STREAM_VERSION),
    };
    FemuStreamChunkHdr clock = {
        .type = cpu_to_le16(FEMU_CHUNK_CTRL_STATE),
        .len = cpu_to_le32(sizeof(now)),
        .crc32c = cpu_to_le32(crc32c(UINT32_MAX, (uint8_t *)&now,
                                    sizeof(now))),
    };
    NvmeMigSink sink;
    uint32_t count;

    *out_len = 0;
    budget = MIN(budget, FEMU_STREAM_MAX_BYTES);
    if (!BBSSD(n) || !n->namespaces || !n->ssd || len > budget) {
        return NULL;
    }
    count = femu_mig_ftl_count(n);
    hdr.nr_chunks = cpu_to_le32(count + 1);
    plans = g_new0(SsdPersistPlan, count);
    for (uint32_t i = 0; i < count; i++) {
        struct ssd *ssd = femu_mig_ftl_at(n, i);

        len += sizeof(FemuStreamChunkHdr);
        if (len > budget || !ssd ||
            !ssd_persist_plan(ssd, n->sparse_maps, &plans[i]) ||
            plans[i].bytes > budget - len) {
            return NULL;
        }
        len += plans[i].bytes;
    }
    /* NUMD describes complete dwords. Never advertise a partial stream. */
    if (len % 4) {
        return NULL;
    }
    buf = g_try_malloc(len);
    if (!buf) {
        return NULL;
    }
    sink.next = buf + sizeof(FemuNvmeMigBlob);
    sink.left = len - sizeof(FemuNvmeMigBlob);
    if (!nvme_mig_append(&sink, (uint8_t *)&hdr, sizeof(hdr)) ||
        !nvme_mig_append(&sink, (uint8_t *)&clock, sizeof(clock)) ||
        !nvme_mig_append(&sink, (uint8_t *)&now, sizeof(now))) {
        return NULL;
    }
    for (uint32_t i = 0; i < count; i++) {
        if (!femu_mig_emit_section(n, i, true, digest, &plans[i],
                                   nvme_mig_append, &sink)) {
            return NULL;
        }
    }
    if (sink.left) {
        return NULL;
    }
    *out_len = len;
    return g_steal_pointer(&buf);
}

static bool nvme_mig_unpack_ftl_stream(FemuCtrl *n, const uint8_t *buf,
                                       size_t len)
{
    FemuStreamReader sr;
    uint32_t nsh;
    SsdPersistKey key = {
        .digest = nvme_mig_digest(n),
        .digest1 = nvme_mig_digest(n),
        .aging = false,
    };

    if (!BBSSD(n) || !n->namespaces || !n->ssd) {
        return false;
    }
    nsh = femu_mig_ftl_count(n);

    /* Validate every shard and CRC before changing the live FTLs. */
    if (!femu_stream_reader_init(&sr, buf, len) ||
        (sr.nr_chunks != nsh && sr.nr_chunks != nsh + 1U)) {
        return false;
    }
    bool has_time = (sr.nr_chunks == nsh + 1U);
    int64_t src_now_ns = 0;

    if (has_time) {
        uint16_t ctype = 0, inst = 0;
        const uint8_t *cdata = NULL;
        size_t clen = 0;

        if (!femu_stream_read_next(&sr, &ctype, &inst, &cdata, &clen) ||
            ctype != FEMU_CHUNK_CTRL_STATE || inst ||
            clen != sizeof(uint64_t) || ldq_le_p(cdata) > INT64_MAX) {
            return false;
        }
        src_now_ns = (int64_t)ldq_le_p(cdata);
    }
    g_autoptr(SsdRestore) restore = ssd_restore_new(&key);

    if (!femu_mig_prepare_sections(n, restore, &sr, NULL)) {
        return false;
    }
    ssd_restore_commit(restore, has_time ? femu_dev_now(n) - src_now_ns : 0);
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
    qemu_mutex_lock(&n->nvme_mig_lock);
    if (sel == NVME_TRACK_SEND_START) {
        FemuCdq *q = mig_find_cdq(ms, cdqid);

        if (!q) {
            qemu_mutex_unlock(&n->nvme_mig_lock);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        ms->active_udmq_id = cdqid;
        qatomic_set(&ms->udmq_active, true);
        cqe->n.result = cpu_to_le32(q->tail);
    } else if (sel == NVME_TRACK_SEND_STOP) {
        qatomic_set(&ms->udmq_active, false);
        ms->active_udmq_id = 0;
        cqe->n.result = 0;
    } else if (sel == NVME_TRACK_SEND_HEAD) {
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

uint16_t femu_nvme_cmd_track_recv(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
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
    if (sel == NVME_MIG_SEND_SUSPEND) {
        if (!ms->suspended) {
            bool resume = false;
            Error *err = NULL;
            int64_t deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;

            if (!nvme_freeze_drain(n, deadline, &resume, &err)) {
                error_free(err);
                return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
            }
            nvme_thaw(n);
            ms->suspended_resume_pollers = resume;
            qemu_mutex_lock(&n->nvme_mig_lock);
            ms->suspended = true;
            ms->suspend_cnt++;
            qemu_mutex_unlock(&n->nvme_mig_lock);
        }
        return NVME_SUCCESS;
    }
    switch (sel) {
    case NVME_MIG_SEND_RESUME:
        if (ms->suspended) {
            bool resume = ms->suspended_resume_pollers;

            qemu_mutex_lock(&n->nvme_mig_lock);
            ms->suspended = false;
            ms->suspended_resume_pollers = false;
            ms->resume_cnt++;
            qemu_mutex_unlock(&n->nvme_mig_lock);
            nvme_resume_pollers(n, resume);
        }
        return NVME_SUCCESS;

    case NVME_MIG_SEND_SET_STATE: {
        uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
        uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
        uint32_t numd = dw11;
        uint64_t total_len = numd ? ((uint64_t)numd + 1ULL) * 4ULL
                                  : (uint64_t)sizeof(FemuNvmeMigBlob);
        g_autofree uint8_t *buf = NULL;
        FemuNvmeMigBlob blob;
        uint32_t want_crc;
        uint32_t flags;
        bool was_paused = false;

        if (!prp1 || total_len < sizeof(blob) ||
            total_len > FEMU_STREAM_MAX_BYTES) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        buf = g_try_malloc((size_t)total_len);
        if (!buf) {
            return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        }
        if (dma_write_prp(n, buf, (size_t)total_len, prp1, prp2) !=
            NVME_SUCCESS) {
            return NVME_DATA_TRAS_ERROR | NVME_DNR;
        }
        memcpy(&blob, buf, sizeof(blob));
        if (le32_to_cpu(blob.magic) != FEMU_NVME_MIG_MAGIC ||
            le32_to_cpu(blob.version) != FEMU_NVME_MIG_VERSION) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        want_crc = le32_to_cpu(blob.crc32);
        blob.crc32 = 0;
        if (mig_crc32(&blob, sizeof(blob)) != want_crc) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        flags = le32_to_cpu(blob.flags);
        if ((flags & ~(FEMU_NVME_MIG_STREAM_FLAG | 1U)) ||
            !!(flags & FEMU_NVME_MIG_STREAM_FLAG) !=
            (total_len > sizeof(blob))) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (flags & FEMU_NVME_MIG_STREAM_FLAG) {
            if (!ms->suspended) {
                Error *err = NULL;
                int64_t deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;

                if (!nvme_freeze_drain(n, deadline, &was_paused, &err)) {
                    error_free(err);
                    return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
                }
                nvme_thaw(n);
            }
            if (!nvme_mig_unpack_ftl_stream(n, buf + sizeof(blob),
                                            (size_t)(total_len -
                                                     sizeof(blob)))) {
                if (!ms->suspended) {
                    nvme_resume_pollers(n, was_paused);
                }
                return NVME_INVALID_FIELD | NVME_DNR;
            }
            if (!ms->suspended) {
                nvme_resume_pollers(n, was_paused);
            }
        }
        qemu_mutex_lock(&n->nvme_mig_lock);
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
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint8_t sel = dw10 & 0xffU;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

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
        g_autofree uint8_t *ftl_stream = NULL;
        size_t ftl_len = 0;
        uint64_t max_bytes = dw11 ? ((uint64_t)dw11 + 1ULL) * 4ULL : 0ULL;
        bool include_stream = false;

        if (dw11 && max_bytes < sizeof(blob)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (n->ssd) {
            hwp = n->ssd->host_write_pages;
            nwp = n->ssd->nand_write_pages;
        }
        if (max_bytes > sizeof(blob)) {
            bool was_paused = false;

            if (!ms->suspended) {
                Error *err = NULL;
                int64_t deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;

                if (!nvme_freeze_drain(n, deadline, &was_paused, &err)) {
                    error_free(err);
                    return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
                }
                nvme_thaw(n);
            }
            ftl_stream = nvme_mig_pack_ftl_stream(n, max_bytes, &ftl_len);
            if (!ms->suspended) {
                nvme_resume_pollers(n, was_paused);
            }
            include_stream = ftl_stream != NULL;
        }
        memset(&blob, 0, sizeof(blob));
        qemu_mutex_lock(&n->nvme_mig_lock);
        q = mig_find_cdq(ms, ms->active_udmq_id);
        if (q) {
            uposted = q->posted;
        }
        blob.magic = cpu_to_le32(FEMU_NVME_MIG_MAGIC);
        blob.version = cpu_to_le32(FEMU_NVME_MIG_VERSION);
        blob.cntlid = cpu_to_le32(n->cntlid);
        blob.flags = cpu_to_le32((ms->suspended ? 1U : 0U) |
                                 (include_stream ? FEMU_NVME_MIG_STREAM_FLAG
                                                 : 0U));
        blob.host_write_pages = cpu_to_le64(hwp);
        blob.nand_write_pages = cpu_to_le64(nwp);
        blob.udmq_posted = cpu_to_le64(uposted);
        blob.state_digest = cpu_to_le64(hwp ^ (nwp << 1) ^ (uposted << 7));
        blob.active_cdqs = cpu_to_le32(mig_count_cdqs(ms));
        blob.crc32 = 0;
        blob.crc32 = cpu_to_le32(mig_crc32(&blob, sizeof(blob)));
        ms->state_saves++;
        qemu_mutex_unlock(&n->nvme_mig_lock);

        if (include_stream) {
            memcpy(ftl_stream, &blob, sizeof(blob));
            if (dma_read_prp(n, ftl_stream, ftl_len, prp1, prp2) !=
                NVME_SUCCESS) {
                return NVME_DATA_TRAS_ERROR | NVME_DNR;
            }
            cqe->n.result = cpu_to_le32((uint32_t)ftl_len);
        } else {
            if (dma_read_prp(n, (uint8_t *)&blob, sizeof(blob),
                             prp1, prp2) != NVME_SUCCESS) {
                return NVME_DATA_TRAS_ERROR | NVME_DNR;
            }
            cqe->n.result = cpu_to_le32((uint32_t)sizeof(blob));
        }
        return NVME_SUCCESS;
    }
    if (sel == NVME_MIG_RECV_GET_QUEUES) {
        FemuNvmeMigQueueState qs;
        FemuCdq *q;
        uint32_t nsq = 0;
        uint32_t ncq = 0;

        if (dw11 && ((uint64_t)dw11 + 1ULL) * 4ULL < sizeof(qs)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }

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

        if (dma_read_prp(n, (uint8_t *)&qs, sizeof(qs), prp1, prp2) !=
            NVME_SUCCESS) {
            return NVME_DATA_TRAS_ERROR | NVME_DNR;
        }
        cqe->n.result = cpu_to_le32((uint32_t)sizeof(qs));
        return NVME_SUCCESS;
    }
    return NVME_INVALID_FIELD | NVME_DNR;
}
