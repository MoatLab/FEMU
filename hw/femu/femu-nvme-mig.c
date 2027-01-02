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
#include "femu-writes.h"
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

static uint64_t mig_mix(uint64_t digest, uint64_t value)
{
    return (digest ^ value) * 0x100000001b3ULL;
}

/*
 * Enumerate in NSID then shard order. Pointers are local lookup keys only.
 * Hash the ordinal of each alias so peers agree on which slices share an
 * FTL. All transfer paths bind the same logical layout.
 */
bool femu_mig_layout(FemuCtrl *n, GPtrArray *ftls, uint64_t *digest)
{
    g_autoptr(GHashTable) ids = g_hash_table_new(g_direct_hash, g_direct_equal);
    uint64_t d = mig_mix(0xcbf29ce484222325ULL, n->femu_mode);
    bool complete = BBSSD(n) && n->namespaces;

    d = mig_mix(mig_mix(d, n->memsz), n->num_namespaces);
    d = mig_mix(d, 1); /* layout schema */
    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = nvme_ns_allocated(n, i + 1);
        uint32_t shards;

        if (!ns) {
            continue;
        }
        if (!ns->ssd || ns->ssd_borrowed || !NS_BBSSD(ns)) {
            complete = false;
            continue;
        }
        shards = MAX(1U, ns->nr_ssd_shards);
        d = mig_mix(d, ns->id);
        d = mig_mix(d, ns->backend_offset);
        d = mig_mix(d, ns->size);
        d = mig_mix(d, ns->lbaf.lbads);
        d = mig_mix(d, shards);
        d = mig_mix(d, ns->shard_stripe_pgs);
        for (uint32_t j = 0; j < shards; j++) {
            struct ssd *ssd = shards > 1 ? ns->ssd_shards[j] : ns->ssd;
            guint id = GPOINTER_TO_UINT(g_hash_table_lookup(ids, ssd));

            if (!ssd) {
                complete = false;
                continue;
            }
            if (!id) {
                g_ptr_array_add(ftls, ssd);
                id = ftls->len;
                g_hash_table_insert(ids, ssd, GUINT_TO_POINTER(id));
            }
            /*
             * The write cursor and partially filled blocks depend on
             * traversal order. Keep the existing die-first layout ID,
             * including single-plane devices where the flag is inert.
             */
            d = mig_mix(d, ssd->sp.plane_first ? BIT_ULL(63) | id : id);
            if (shards > 1) {
                /* Reject older layouts that replicated the whole array. */
                d = mig_mix(d, ssd->sp.nchs);
                d = mig_mix(d, ssd->sp.luns_per_ch);
            }
        }
    }
    *digest = d;
    return complete && ftls->len && ftls->len <= UINT16_MAX + 1U;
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
static uint8_t *nvme_mig_pack_ftl_stream(FemuCtrl *n, const GPtrArray *ftls,
                                         uint64_t digest, uint64_t budget,
                                         size_t *out_len)
{
    g_autofree SsdPersistPlan *plans = NULL;
    g_autofree uint8_t *buf = NULL;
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
    if (len > budget) {
        return NULL;
    }
    count = ftls->len;
    hdr.nr_chunks = cpu_to_le32(count + 1);
    plans = g_new0(SsdPersistPlan, count);
    for (uint32_t i = 0; i < count; i++) {
        struct ssd *ssd = ftls->pdata[i];

        len += sizeof(FemuStreamChunkHdr);
        if (len > budget || !ssd ||
            !ssd_persist_plan(ssd, ssd_persist_sparse(ssd), &plans[i]) ||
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
        if (!femu_mig_emit_section(ftls->pdata[i], i, true, digest,
                                   &plans[i], nvme_mig_append, &sink)) {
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
    g_autoptr(GPtrArray) ftls = g_ptr_array_new();
    FemuStreamReader sr;
    uint32_t nsh;
    SsdPersistKey key = { 0 };

    if (!femu_mig_layout(n, ftls, &key.digest)) {
        return false;
    }
    key.digest1 = key.digest;
    nsh = ftls->len;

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

    if (!femu_mig_prepare_sections(n, ftls, restore, &sr, NULL)) {
        return false;
    }
    ssd_restore_commit(restore, has_time ? femu_dev_now(n) - src_now_ns : 0);
    return true;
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
            femu_cdq_drain_locked(n);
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

        return femu_cdq_track(n, cdqid, enable, NULL);
    }

    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

/*
 * Pollers and FTL workers stay stopped until both the stream and the
 * counters describe the same snapshot. Count shared FTLs only once.
 */
static void nvme_mig_summary(FemuCtrl *n, const GPtrArray *ftls,
                             FemuNvmeMigBlob *blob, bool stream)
{
    FemuNvmeMigState *ms = &n->nvme_mig;
    __uint128_t host = 0, nand = 0;
    uint64_t hwp, nwp, posted;
    uint32_t active;

    for (guint i = 0; i < ftls->len; i++) {
        host += ssd_host_write_pages(ftls->pdata[i]);
        nand += ssd_nand_write_pages(ftls->pdata[i]);
    }
    hwp = femu_count64(host);
    nwp = femu_count64(nand);
    qemu_mutex_lock(&n->nvme_mig_lock);
    posted = femu_cdq_summary(ms, &active);
    qemu_mutex_unlock(&n->nvme_mig_lock);

    memset(blob, 0, sizeof(*blob));
    blob->magic = cpu_to_le32(FEMU_NVME_MIG_MAGIC);
    blob->version = cpu_to_le32(FEMU_NVME_MIG_VERSION);
    blob->cntlid = cpu_to_le32(n->cntlid);
    blob->flags = cpu_to_le32((ms->suspended ? 1U : 0U) |
                              (stream ? FEMU_NVME_MIG_STREAM_FLAG : 0U));
    blob->host_write_pages = cpu_to_le64(hwp);
    blob->nand_write_pages = cpu_to_le64(nwp);
    blob->udmq_posted = cpu_to_le64(posted);
    blob->state_digest = cpu_to_le64(hwp ^ (nwp << 1) ^ (posted << 7));
    blob->active_cdqs = cpu_to_le32(active);
    blob->crc32 = cpu_to_le32(mig_crc32(blob, sizeof(*blob)));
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
        g_autoptr(GPtrArray) ftls = g_ptr_array_new();
        g_autofree uint8_t *stream = NULL;
        uint64_t digest;
        uint64_t max_bytes = dw11 ? ((uint64_t)dw11 + 1) * 4 : sizeof(blob);
        size_t len = 0;
        bool resume = false;
        uint8_t *data;

        if (max_bytes < sizeof(blob)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (!ms->suspended) {
            int64_t deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;

            if (max_bytes > sizeof(blob)) {
                if (!nvme_freeze_drain(n, deadline, &resume, NULL)) {
                    return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
                }
                nvme_thaw(n);
            } else if (!nvme_pause_by(n, deadline, &resume)) {
                return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
            }
        }
        if (femu_mig_layout(n, ftls, &digest) && max_bytes > sizeof(blob)) {
            if (bbssd_flush_all(n)) {
                nvme_resume_pollers(n, resume);
                return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
            }
            stream = nvme_mig_pack_ftl_stream(n, ftls, digest, max_bytes, &len);
        }
        nvme_mig_summary(n, ftls, &blob, stream != NULL);
        nvme_resume_pollers(n, resume);

        if (stream) {
            memcpy(stream, &blob, sizeof(blob));
            data = stream;
        } else {
            data = (uint8_t *)&blob;
            len = sizeof(blob);
        }
        if (dma_read_prp(n, data, len, prp1, prp2) != NVME_SUCCESS) {
            return NVME_DATA_TRAS_ERROR | NVME_DNR;
        }
        qemu_mutex_lock(&n->nvme_mig_lock);
        ms->state_saves++;
        qemu_mutex_unlock(&n->nvme_mig_lock);
        cqe->n.result = cpu_to_le32((uint32_t)len);
        return NVME_SUCCESS;
    }
    if (sel == NVME_MIG_RECV_GET_QUEUES) {
        return femu_cdq_report(n, cmd, cqe, true);
    }
    return NVME_INVALID_FIELD | NVME_DNR;
}
