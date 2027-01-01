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
    unsigned long *util, *unc;
    uint32_t err_rec;
} MigNamespace;

struct FemuMigMedia {
    uint32_t vector[FEMU_MIG_MAX_Q];
    uint8_t *lsi;
    size_t lsi_len;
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
    }
    g_free(m->lsi);
    g_clear_pointer(&n->mig_media, g_free);
}

static bool media_needed(void *opaque)
{
    FemuCtrl *n = opaque;

    return n->mig_hdr.feature_mask & FEMU_MIG_MEDIA;
}

/* One presence byte per 64 KiB. Absent chunks stay lazy on the receiver.
 * The last byte has zero padding regardless of host word size. */
static bool media_map(QEMUFile *f, unsigned long *map, uint64_t blocks,
                      bool load, unsigned long *scratch)
{
    for (uint64_t off = 0; off < blocks; ) {
        unsigned bits = MIN(blocks - off, 64 * KiB * 8);
        unsigned bytes = DIV_ROUND_UP(bits, 8);
        unsigned long *p = map + BIT_WORD(off);
        uint8_t *buf = (uint8_t *)scratch;

        if (load) {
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
            }
        } else if (bitmap_empty(p, bits)) {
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
        if (!media_map(f, ns->util, ns->bitmap_blks, false, scratch) ||
            !media_map(f, ns->uncorrectable, ns->bitmap_blks, false, scratch)) {
            error_setg(errp, "femu: cannot send logical maps for NSID %u", ns->id);
            return false;
        }
    }
    for (unsigned i = 0; i <= n->nr_io_queues; i++) {
        qemu_put_be32(f, n->features.int_vector_config[i]);
    }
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
        if ((s->blocks && (!s->util || !s->unc)) ||
            !media_map(f, s->util, s->blocks, true, scratch) ||
            !media_map(f, s->unc, s->blocks, true, scratch)) {
            goto bad;
        }
    }
    for (unsigned i = 0; i <= n->nr_io_queues; i++) {
        m->vector[i] = qemu_get_be32(f);
        if ((m->vector[i] & ~0x10000U) != i) {
            goto bad;
        }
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
        ns->lsi_nr_unc = bitmap_count_one(ns->uncorrectable, ns->ns_blks);
        qatomic_inc(&ns->lsi_media_ver);
        nvme_bitmap_zero(ns->util_pop, ns->util_pop_leaves);
        for (uint64_t j = 0; j < ns->util_pop_leaves; j++) {
            uint64_t start = j * NVME_BM_LEAF_BITS;

            if (!bitmap_empty(ns->util + BIT_WORD(start),
                              MIN(s->blocks - start, NVME_BM_LEAF_BITS))) {
                set_bit(j, ns->util_pop);
            }
        }
    }
    /* Cold restore re-arms alerts. A live guest retains the corresponding
     * request, so keep its acknowledgment and generation instead. */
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
    .version_id = 1,
    .minimum_version_id = 1,
    .needed = media_needed,
    .fields = (const VMStateField[]) {
        { .name = "media", .info = &media_info, .flags = VMS_SINGLE },
        VMSTATE_END_OF_LIST()
    },
};
