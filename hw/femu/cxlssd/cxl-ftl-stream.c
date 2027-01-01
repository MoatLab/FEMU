/* SPDX-License-Identifier: GPL-2.0-or-later */
/* CXL FTL baseline, switchover delta and incoming image ownership. */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/units.h"
#include "migration/qemu-file-types.h"
#include "cxl-ftl-stream.h"
#include "../femu-migrate.h"
#include "../trace.h"

#define CXL_FTL_STEP 4096

void cxl_ftl_image_clear(CxlFtlImage *image)
{
    g_clear_pointer(&image->encoded, g_byte_array_unref);
    g_clear_pointer(&image->staged, g_mapped_file_unref);
    g_clear_pointer(&image->received, g_free);
    image->data = NULL;
    image->len = 0;
}

typedef struct CxlBaseline {
    uint8_t *data;
    size_t capacity;
    size_t used;
} CxlBaseline;

static bool cxl_seed_write(void *opaque, const uint8_t *data, size_t len)
{
    CxlBaseline *base = opaque;

    if (len > base->capacity - base->used) {
        return false;
    }
    memcpy(base->data + base->used, data, len);
    base->used += len;
    return true;
}

static bool cxl_stage_required(struct ssd *ssd, bool stage)
{
    return stage || ssd_persist_max_len(ssd) > G_MAXUINT;
}

/*
 * Reuse encoded map chunks when the incremental cache is available.
 * On allocation failure, seed directly from the quiescent model.
 */
static bool cxl_seed_cached(struct ssd *ssd, MemoryRegion *ram)
{
    g_autoptr(GByteArray) hdr = NULL;
    g_autoptr(GByteArray) tail = NULL;
    const uint8_t *maps, *dirty;
    size_t maps_len, unit;
    uint8_t *data = memory_region_get_ram_ptr(ram);

    if (!ssd_persist_save_parts(ssd, 0, 2, &hdr, &maps, &maps_len,
                                &dirty, &unit, &tail)) {
        return false;
    }
    memcpy(data, hdr->data, hdr->len);
    memory_region_set_dirty(ram, 0, hdr->len);
    for (size_t off = 0; off < maps_len; off += unit) {
        size_t len = MIN(unit, maps_len - off);

        if (!dirty || dirty[off / unit]) {
            memcpy(data + hdr->len + off, maps + off, len);
            memory_region_set_dirty(ram, hdr->len + off, len);
        }
    }
    memcpy(data + hdr->len + maps_len, tail->data, tail->len);
    memory_region_set_dirty(ram, hdr->len + maps_len, tail->len);
    ssd_persist_finish_dirty(ssd, true);
    return true;
}

bool cxl_ftl_seed(struct ssd *ssd, MemoryRegion *ram, bool stage,
                  Error **errp)
{
    CxlBaseline base = {
        .data = memory_region_get_ram_ptr(ram),
        .capacity = memory_region_size(ram),
    };
    SsdPersistPlan plan;
    bool ok;

    if (!cxl_stage_required(ssd, stage) && cxl_seed_cached(ssd, ram)) {
        return true;
    }
    ok = ssd_persist_plan(ssd, false, &plan) &&
         ssd_persist_emit(ssd, 0, &plan, cxl_seed_write, &base);

    /* A failed setup can be retried with this RAM block as its baseline. */
    if (base.used) {
        memory_region_set_dirty(ram, 0, base.used);
    }
    if (!ok) {
        error_setg(errp, "cannot seed CXL FTL baseline");
    }
    return ok;
}

typedef struct CxlCapture {
    struct ssd *ssd;
    SsdPersistPlan plan;
} CxlCapture;

static bool cxl_capture_write(void *opaque, const uint8_t *data, size_t len)
{
    int fd = *(int *)opaque;

    return qemu_write_full(fd, data, len) == len;
}

static bool cxl_capture_file(int fd, void *opaque, uint64_t len, Error **errp)
{
    CxlCapture *capture = opaque;

    if (!ssd_persist_emit(capture->ssd, 0, &capture->plan,
                          cxl_capture_write, &fd)) {
        error_setg(errp, "cannot stage CXL FTL snapshot");
        return false;
    }
    return true;
}

bool cxl_ftl_capture(struct ssd *ssd, bool stage, CxlFtlImage *image,
                     Error **errp)
{
    CxlCapture capture = { .ssd = ssd };

    if (!cxl_stage_required(ssd, stage)) {
        image->encoded = ssd_persist_save(ssd, 0, 2, true);
        image->data = image->encoded->data;
        image->len = image->encoded->len;
        return true;
    }
    /* Compare and transmit the same snapshot, including time-based fields. */
    if (!ssd_persist_plan(ssd, false, &capture.plan)) {
        error_setg(errp, "cannot size CXL FTL snapshot");
        return false;
    }
    image->len = capture.plan.bytes;
    image->staged = femu_mig_stage_image(cxl_capture_file, &capture,
                                         image->len, errp);
    if (!image->staged) {
        return false;
    }
    image->data = (const uint8_t *)g_mapped_file_get_contents(image->staged);
    return true;
}

bool cxl_ftl_send_delta(QEMUFile *f, const uint8_t *base,
                        const CxlFtlImage *image, Error **errp)
{
    size_t count = DIV_ROUND_UP((uint64_t)image->len, CXL_FTL_STEP);
    size_t bytes = DIV_ROUND_UP(count, 8);
    uint64_t sent = bytes;
    g_autofree uint8_t *bits = g_try_malloc0(bytes);

    if (!bits) {
        error_setg(errp, "cannot allocate CXL FTL delta bitmap");
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        size_t off = i * CXL_FTL_STEP;
        size_t len = MIN(CXL_FTL_STEP, image->len - off);

        if (memcmp(base + off, image->data + off, len)) {
            sent += len;
            bits[i / 8] |= 1u << (i % 8);
        }
    }
    if (image->staged) {
        femu_mig_release_pages(image->staged);
    }
    qemu_put_buffer(f, bits, bytes);
    for (size_t i = 0; i < count && !qemu_file_get_error(f); i++) {
        size_t off = i * CXL_FTL_STEP;

        if (bits[i / 8] & (1u << (i % 8))) {
            qemu_put_buffer(f, image->data + off,
                            MIN(CXL_FTL_STEP, image->len - off));
        }
    }
    if (qemu_file_get_error(f)) {
        error_setg(errp, "cannot send CXL FTL delta");
        return false;
    }
    trace_femu_cxl_ftl_delta(image->len, sent);
    return true;
}

typedef struct CxlIncoming {
    QEMUFile *file;
    const uint8_t *base;
    const uint8_t *bits;
    uint8_t *memory;
} CxlIncoming;

/*
 * Reconstruct in order without modifying the migrated baseline. Only
 * changed chunks consume input bytes. Both sinks handle the same tail.
 */
static bool cxl_receive_image(int fd, void *opaque, uint64_t len, Error **errp)
{
    CxlIncoming *in = opaque;
    g_autofree uint8_t *scratch = in->memory ? NULL : g_malloc(64 * KiB);

    for (size_t off = 0; off < len; ) {
        size_t part = MIN(len - off, 64 * KiB);
        uint8_t *buf = in->memory ? in->memory + off : scratch;

        for (size_t pos = 0; pos < part; ) {
            size_t i = (off + pos) / CXL_FTL_STEP;
            size_t take = in->base ? MIN(part - pos, CXL_FTL_STEP) : part;

            if (in->base && !(in->bits[i / 8] & (1u << (i % 8)))) {
                memcpy(buf + pos, in->base + off + pos, take);
            } else if (qemu_get_buffer(in->file, buf + pos, take) != take) {
                error_setg(errp, "short CXL migration section");
                return false;
            }
            pos += take;
        }
        if (!in->memory && qemu_write_full(fd, buf, part) != part) {
            error_setg_errno(errp, errno, "cannot stage incoming CXL section");
            return false;
        }
        off += part;
    }
    return true;
}

bool cxl_receive_section(QEMUFile *f, const uint8_t *base, size_t len,
                     bool stage, CxlFtlImage *image, Error **errp)
{
    CxlIncoming in = { .file = f, .base = base };
    g_autofree uint8_t *bits = NULL;

    if (base) {
        size_t count = DIV_ROUND_UP((uint64_t)len, CXL_FTL_STEP);
        size_t bytes = DIV_ROUND_UP(count, 8);

        bits = g_try_malloc(bytes);
        if (!bits || qemu_get_buffer(f, bits, bytes) != bytes ||
            (count % 8 && bits[bytes - 1] >> (count % 8))) {
            error_setg(errp, "missing or invalid CXL FTL delta bitmap");
            return false;
        }
        in.bits = bits;
    }
    image->len = len;
    if (stage || len > G_MAXUINT) {
        image->staged = femu_mig_stage_image(cxl_receive_image, &in, len, errp);
        if (!image->staged) {
            return false;
        }
        image->data =
            (const uint8_t *)g_mapped_file_get_contents(image->staged);
        return true;
    }
    image->received = g_try_malloc(len);
    if (!image->received) {
        error_setg(errp, "cannot allocate incoming CXL section");
        return false;
    }
    in.memory = image->received;
    image->data = image->received;
    return cxl_receive_image(-1, &in, len, errp);
}
