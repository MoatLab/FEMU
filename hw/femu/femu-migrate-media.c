/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Namespace logical state is independent of physical page ownership. */
#include "qemu/osdep.h"
#include "qemu/units.h"
#include "qapi/error.h"
#include "qemu/bitmap.h"
#include "qemu/crc32c.h"
#include "migration/qemu-file-types.h"
#include "nvme.h"
#include "backend/dram.h"

typedef struct MigNamespace {
    uint64_t blocks;
    unsigned long *util, *unc, *pop;
    uint64_t nr_unc;
    uint32_t err_rec;
} MigNamespace;

struct FemuMigMedia {
    uint32_t vector[FEMU_MIG_MAX_Q];
    uint8_t *lsi;
    size_t lsi_len;
    uint32_t irq_status;
    uint16_t lsiri;
    uint64_t last_clear;
    uint8_t alert, pending, unacked;
    MigNamespace ns[];
};

void femu_mig_drop_media(FemuCtrl *n)
{
    FemuMigMedia *m = n->mig_media;

    if (!m) {
        return;
    }
    for (unsigned i = 0; i < n->num_namespaces; i++) {
        nvme_bitmap_free(m->ns[i].util, m->ns[i].blocks);
        nvme_bitmap_free(m->ns[i].unc, m->ns[i].blocks);
        nvme_bitmap_free(m->ns[i].pop, n->namespaces[i].util_pop_leaves);
    }
    g_free(m->lsi);
    g_clear_pointer(&n->mig_media, g_free);
}

static bool media_needed(void *opaque)
{
    FemuCtrl *n = opaque;

    return n->mig_hdr.feature_mask & FEMU_MIG_MEDIA;
}

/*
 * One presence byte per 64 KiB. Absent chunks stay lazy on the receiver.
 * The last byte has zero padding regardless of host word size.
 */
static bool media_map(QEMUFile *f, NvmeNamespace *ns, MigNamespace *stage,
                      bool util, unsigned long *scratch)
{
    unsigned long *map = stage ? (util ? stage->util : stage->unc) :
                                 (util ? ns->util : ns->uncorrectable);
    uint64_t blocks = ns->bitmap_blks;

    QEMU_BUILD_BUG_ON(NVME_BM_LEAF_BYTES != 64 * KiB);
    for (uint64_t off = 0; off < blocks; ) {
        unsigned bits = MIN(blocks - off, 64 * KiB * 8);
        unsigned bytes = DIV_ROUND_UP(bits, 8);
        unsigned long *p = map + BIT_WORD(off);
        uint8_t *buf = (uint8_t *)scratch;

        if (stage) {
            unsigned present = qemu_get_byte(f);

            if (present > 1 || qemu_file_get_error(f)) {
                return false;
            }
            if (present) {
                scratch[BITS_TO_LONGS(bits) - 1] = 0;
                if (qemu_get_buffer(f, buf, bytes) != bytes ||
                    ((bits & 7) && (buf[bytes - 1] >> (bits & 7))) ||
                    qemu_get_be32(f) != crc32c(UINT32_MAX, buf, bytes)) {
                    return false;
                }
                bitmap_from_le(p, scratch, bits);
                if (util) {
                    set_bit(off >> NVME_BM_LEAF_SHIFT, stage->pop);
                } else if (off < ns->ns_blks) {
                    stage->nr_unc += bitmap_count_one(p,
                        MIN(bits, ns->ns_blks - off));
                }
            }
        } else if ((util && ns->util_pop &&
                    !test_bit(off >> NVME_BM_LEAF_SHIFT, ns->util_pop)) ||
                   (!util && !ns->lsi_nr_unc) || bitmap_empty(p, bits)) {
            qemu_put_byte(f, 0);
        } else {
            bitmap_to_le(scratch, p, bits);
            if (bits & 7) {
                buf[bytes - 1] &= (1u << (bits & 7)) - 1;
            }
            qemu_put_byte(f, 1);
            qemu_put_buffer(f, buf, bytes);
            qemu_put_be32(f, crc32c(UINT32_MAX, buf, bytes));
        }
        off += bits;
    }
    return !qemu_file_get_error(f);
}

static bool media_save(QEMUFile *f, void *pv, size_t size,
                       const VMStateField *field, JSONWriter *vmdesc,
                       Error **errp)
{
    FemuCtrl *n = pv;
    g_autofree unsigned long *scratch = g_malloc(64 * KiB);
    g_autoptr(GByteArray) lsi = femu_lsi_save(n);

    qemu_put_be32(f, n->num_namespaces);
    for (unsigned i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        qemu_put_be32(f, ns->id);
        qemu_put_be64(f, ns->bitmap_blks);
        qemu_put_byte(f, ns->id_ns.flbas);
        qemu_put_be32(f, ns->err_rec);
        if (!media_map(f, ns, NULL, true, scratch) ||
            !media_map(f, ns, NULL, false, scratch)) {
            error_setg(errp, "femu: cannot send logical maps for NSID %u",
                       ns->id);
            return false;
        }
    }
    for (unsigned i = 0; i <= n->nr_io_queues; i++) {
        qemu_put_be32(f, n->features.int_vector_config[i]);
    }
    qemu_put_be32(f, n->irq_status);
    qemu_put_be16(f, n->features.lsiri);
    qemu_put_be64(f, n->lsi_last_clear);
    qemu_put_byte(f, n->lsi_alert);
    qemu_put_byte(f, n->lsi_comp_pending);
    qemu_put_byte(f, n->lsi_comp_unacked);
    qemu_put_be32(f, lsi->len);
    qemu_put_buffer(f, lsi->data, lsi->len);
    if (qemu_file_get_error(f)) {
        error_setg(errp, "femu: cannot send namespace state");
        return false;
    }
    return true;
}

static bool media_load(QEMUFile *f, void *pv, size_t size,
                       const VMStateField *field, Error **errp)
{
    FemuCtrl *n = pv;
    g_autofree unsigned long *scratch = g_malloc(64 * KiB);
    FemuMigMedia *m;

    if (!media_needed(n) || n->mig_media ||
        qemu_get_be32(f) != n->num_namespaces) {
        goto bad;
    }
    n->mig_media = m = g_malloc0(sizeof(*m) +
                                n->num_namespaces * sizeof(MigNamespace));
    for (unsigned i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        MigNamespace *s = &m->ns[i];

        if (qemu_get_be32(f) != ns->id ||
            qemu_get_be64(f) != ns->bitmap_blks ||
            qemu_get_byte(f) != ns->id_ns.flbas) {
            goto bad;
        }
        s->blocks = ns->bitmap_blks;
        s->err_rec = qemu_get_be32(f);
        s->util = nvme_bitmap_try_new(s->blocks);
        s->unc = nvme_bitmap_try_new(s->blocks);
        s->pop = nvme_bitmap_try_new(ns->util_pop_leaves);
        if ((s->blocks && (!s->util || !s->unc)) ||
            (ns->util_pop_leaves && !s->pop) ||
            !media_map(f, ns, s, true, scratch) ||
            !media_map(f, ns, s, false, scratch)) {
            goto bad;
        }
    }
    for (unsigned i = 0; i <= n->nr_io_queues; i++) {
        m->vector[i] = qemu_get_be32(f);
        if ((m->vector[i] & ~0x10000U) != i) {
            goto bad;
        }
    }
    m->irq_status = qemu_get_be32(f);
    m->lsiri = qemu_get_be16(f);
    m->last_clear = qemu_get_be64(f);
    if (m->lsiri < NVME_LSIPI ||
        m->last_clear > INT64_MAX - (int64_t)m->lsiri * 100 * SCALE_MS) {
        goto bad;
    }
    m->alert = qemu_get_byte(f);
    m->pending = qemu_get_byte(f);
    m->unacked = qemu_get_byte(f);
    if (m->alert > 2 || m->pending > 1 || m->unacked > 1) {
        goto bad;
    }
    m->lsi_len = qemu_get_be32(f);
    if (!m->lsi_len || m->lsi_len > femu_lsi_save_max(n)) {
        goto bad;
    }
    m->lsi = g_try_malloc(m->lsi_len);
    if (!m->lsi ||
        qemu_get_buffer(f, m->lsi, m->lsi_len) != m->lsi_len ||
        qemu_file_get_error(f)) {
        goto bad;
    }
    return true;

bad:
    femu_mig_drop_media(n);
    error_setg(errp, "femu: incompatible or truncated namespace state");
    return false;
}

/* Last fallible step. LSI validates its entire input before publishing. */
bool femu_mig_prepare_media(FemuCtrl *n, Error **errp)
{
    FemuMigMedia *m = n->mig_media;

    if (!m) {
        error_setg(errp, "femu: missing logical namespace state");
        return false;
    }
    return femu_lsi_load(n, m->lsi, m->lsi_len, errp);
}

void femu_mig_install_media(FemuCtrl *n)
{
    FemuMigMedia *m = n->mig_media;

    for (unsigned i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        MigNamespace *s = &m->ns[i];

        nvme_bitmap_free(ns->util, s->blocks);
        nvme_bitmap_free(ns->uncorrectable, s->blocks);
        ns->util = g_steal_pointer(&s->util);
        ns->uncorrectable = g_steal_pointer(&s->unc);
        ns->err_rec = s->err_rec;
        ns->lsi_nr_unc = s->nr_unc;
        qatomic_inc(&ns->lsi_media_ver);
        nvme_bitmap_free(ns->util_pop, ns->util_pop_leaves);
        ns->util_pop = g_steal_pointer(&s->pop);
    }
    /*
     * Cold restore re-arms alerts. A live guest retains the corresponding
     * request, so keep its acknowledgment and generation instead.
     */
    n->irq_status = m->irq_status;
    n->features.lsiri = m->lsiri;
    n->lsi_last_clear = m->last_clear;
    n->lsi_alert = m->alert;
    n->lsi_alert_gen = ldq_le_p(m->lsi + 20);
    n->lsi_comp_pending = m->pending;
    n->lsi_comp_unacked = m->unacked;
    n->lsi_cache_ok = false;
    memcpy(n->features.int_vector_config, n->mig_media->vector,
           (n->nr_io_queues + 1) * sizeof(uint32_t));
}

static const VMStateInfo media_info = {
    .name = "femu-logical-media",
    .save = media_save,
    .load = media_load,
};

const VMStateDescription femu_vmstate_media = {
    .name = "femu/logical-media",
    .version_id = FEMU_MIG_MEDIA_VERSION,
    .minimum_version_id = FEMU_MIG_MEDIA_VERSION,
    .needed = media_needed,
    .fields = (const VMStateField[]) {
        { .name = "media", .info = &media_info, .flags = VMS_SINGLE },
        VMSTATE_END_OF_LIST()
    },
};
