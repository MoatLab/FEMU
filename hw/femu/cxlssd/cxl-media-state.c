/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Cold images and live migration share the media geometry and cache codec. */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/madvise.h"
#include "qemu/main-loop.h"
#include "hw/cxl/cxl_device.h"
#include "hw/cxl/cxl.h"
#include "hw/cxl/cxl_host.h"
#include "system/hostmem.h"
#include "system/kvm.h"
#include "system/runstate.h"
#include "migration/vmstate.h"
#include "migration/qemu-file-types.h"
#include "qemu-adapter.h"
#include "../femu-migrate.h"
#include "cxl-ftl-stream.h"
#include "cxl-adapter-internal.h"
#include "cxl-type3-state.h"

/*
 * Cold checkpoint, version 1. Little-endian header, payload, optional LSA,
 * little-endian written-sector map, schema-2 FTL section, SHA-256 trailer.
 * A new device starts with cold caches and new clocks and counters.
 */
#define CXL_IMG_MAGIC_V1 UINT64_C(0x014c5843554d4546)
#define CXL_IMG_MAGIC_V2 UINT64_C(0x024c5843554d4546)

typedef struct CxlImageHeader {
    uint64_t magic, size, labels, bitmap, ftl_len;
    uint64_t channels, luns, blocks, pages, gc, high;
    uint64_t read_ns, program_ns, erase_ns, channel_ns;
} CxlImageHeader;

typedef struct CxlCacheSectionHdr {
    uint32_t policy;
    uint32_t ways;
    uint32_t upper_share;
    uint32_t count;
    uint64_t split;
    uint64_t cold_hits;
    uint64_t stream_last_plus_one;
    uint32_t stream_step;
    uint32_t stream_depth;
} CxlCacheSectionHdr;

static CxlImageHeader cxl_header_v(FemuCxlMedia *s, uint64_t size,
                                   uint64_t len, uint64_t magic)
{
    return (CxlImageHeader) {
        .magic = cpu_to_le64(magic),
        .size = cpu_to_le64(size),
        .labels = cpu_to_le64(s->lsa_control ? FEMU_CXL_LSA_SIZE : 0),
        .bitmap = cpu_to_le64(s->ftl ? size / 4096 : 0),
        .ftl_len = cpu_to_le64(len),
        .channels = cpu_to_le64(s->channels),
        .luns = cpu_to_le64(s->luns_per_channel),
        .blocks = cpu_to_le64(s->blocks_per_plane),
        .pages = cpu_to_le64(s->pages_per_block),
        .gc = cpu_to_le64(s->gc_threshold),
        .high = cpu_to_le64(s->gc_threshold_high),
        .read_ns = cpu_to_le64(s->read_ns),
        .program_ns = cpu_to_le64(s->program_ns),
        .erase_ns = cpu_to_le64(s->erase_ns),
        .channel_ns = cpu_to_le64(s->channel_ns),
    };
}

static CxlImageHeader cxl_header(FemuCxlMedia *s, uint64_t size, uint64_t len)
{
    return cxl_header_v(s, size, len, CXL_IMG_MAGIC_V1);
}

static bool cxl_image_write(int fd, GChecksum *sum, const void *buf,
                            uint64_t size)
{
    const uint8_t *p = buf;

    while (size) {
        size_t part = MIN(size, 4 * MiB);

        g_checksum_update(sum, p, part);
        if (qemu_write_full(fd, p, part) != part) {
            return false;
        }
        p += part;
        size -= part;
    }
    return true;
}

typedef struct CxlImageSink {
    int fd;
    GChecksum *sum;
} CxlImageSink;

static bool cxl_image_emit(void *opaque, const uint8_t *data, size_t len)
{
    CxlImageSink *sink = opaque;

    return cxl_image_write(sink->fd, sink->sum, data, len);
}

/* The caller holds the media and FTL locks during bitmap conversion. */
static bool cxl_emit_written(FemuCxlMedia *s, FemuCxlCacheSink emit,
                             void *opaque)
{
    uint64_t bytes = s->backend.size / 4096;
    g_autofree unsigned long *map = g_malloc(64 * KiB);

    for (uint64_t off = 0; off < bytes; ) {
        size_t part = MIN(bytes - off, 64 * KiB);

        bitmap_to_le(map, s->unlinked_written + off / sizeof(*map), part * 8);
        if (!emit(opaque, (const uint8_t *)map, part)) {
            return false;
        }
        off += part;
    }
    return true;
}

/*
 * The VM is stopped, the device is detached and the media guard excludes
 * new accesses. Preserve the on-disk bitmap and schema-2 section layout.
 */
static bool cxl_image_write_ftl(FemuCxlMedia *s, int fd, GChecksum *sum,
                                const SsdPersistPlan *plan)
{
    CxlImageSink sink = { .fd = fd, .sum = sum };
    QEMU_LOCK_GUARD(&s->lock);

    if (!cxl_emit_written(s, cxl_image_emit, &sink)) {
        return false;
    }
    return ssd_persist_emit(s->ns.ssd, 0, plan, cxl_image_emit, &sink);
}

void cxl_checkpoint_save(Object *obj, const char *path, Error **errp)
{
    FemuCxlSsd *dev = FEMU_CXL_SSD(obj);
    FemuCxlMedia *s = &dev->media;
    g_autoptr(GChecksum) sum = g_checksum_new(G_CHECKSUM_SHA256);
    SsdPersistPlan plan = { 0 };
    uint32_t cache_count = 0;
    CxlImageHeader h;
    CxlCacheSectionHdr ch = { 0 };
    uint8_t digest[32];
    gsize len = sizeof(digest);
    uint64_t size;
#ifndef _WIN32
    g_autofree char *tmp = NULL;
    int dirfd = -1;
#endif
    int fd;
    bool ok;
    bool save_cache = s->checkpoint_cache;
    FEMU_CXL_LOCK_GUARD();

    size = s->backend.size;
    if (runstate_is_running() || !s->started || s->closing || s->busy ||
        s->accesses || s->waiters || s->exclusive_waiters || s->nvme ||
        s->cca_enabled || s->cache.pinned || dev->lsa_running || s->fast_load ||
        s->direct.ratio || g_hash_table_size(s->pages) ||
        (!save_cache && g_hash_table_size(s->cache.entries))) {
        error_setg(errp, "CXL checkpoint requires a stopped VM, detached "
                   "peer, empty cache, idle device and no CCA, direct "
                   "ratio or fast load");
        return;
    }
    if (s->ftl) {
        QEMU_LOCK_GUARD(&s->lock);

        if (s->posted_done != qatomic_read(&s->posted) ||
            !QSIMPLEQ_EMPTY(&s->work) ||
            !ssd_persist_plan(s->ns.ssd, false, &plan)) {
            error_setg(errp, "CXL FTL busy or cannot plan its checkpoint");
            return;
        }
    }
    if (save_cache) {
        cache_count = femu_cxl_cache_records(&s->cache);
        ch = (CxlCacheSectionHdr) {
            .policy = cpu_to_le32(s->cache.policy),
            .ways = cpu_to_le32(s->cache_ways),
            .upper_share = cpu_to_le32(s->cache.upper_share),
            .count = cpu_to_le32(cache_count),
            .split = cpu_to_le64(s->cache.split),
            .cold_hits = cpu_to_le64(s->cache.cold_hits),
            .stream_last_plus_one = cpu_to_le64(s->stream.last_plus_one),
            .stream_step = cpu_to_le32(s->stream.step),
            .stream_depth = cpu_to_le32(s->stream.depth),
        };
    }
    h = cxl_header_v(s, size, plan.bytes,
                     save_cache ? CXL_IMG_MAGIC_V2 : CXL_IMG_MAGIC_V1);
#ifndef _WIN32
    if (!g_str_has_prefix(path, "/dev/fdset/")) {
        g_autofree char *dir = g_path_get_dirname(path);
        struct stat st;

        /*
         * Fail fast for an existing image. The final link also enforces
         * exclusion if another writer wins during the transfer.
         */
        if (lstat(path, &st) == 0) {
            error_setg_errno(errp, EEXIST, "cannot create '%s'", path);
            return;
        }
        if (errno != ENOENT) {
            error_setg_errno(errp, errno, "cannot inspect '%s'", path);
            return;
        }
        dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd < 0) {
            error_setg_errno(errp, errno, "cannot open '%s'", dir);
            return;
        }
        tmp = g_build_filename(dir, ".femu-cxl-XXXXXX", NULL);
        fd = g_mkstemp_full(tmp, O_RDWR | O_CLOEXEC, 0600);
        if (fd < 0) {
            error_setg_errno(errp, errno, "cannot stage CXL checkpoint");
            close(dirfd);
            return;
        }
    } else
#endif
    {
        fd = qemu_create(path, O_WRONLY | O_EXCL | O_BINARY, 0600, errp);
        if (fd < 0) {
            return;
        }
    }
    ok = cxl_image_write(fd, sum, &h, sizeof(h)) &&
         cxl_image_write(fd, sum, s->backend.logical_space, size) &&
         cxl_image_write(fd, sum, s->labels, le64_to_cpu(h.labels)) &&
         (!s->ftl || cxl_image_write_ftl(s, fd, sum, &plan));
    if (ok && save_cache) {
        CxlImageSink sink = { .fd = fd, .sum = sum };

        ok = cxl_image_write(fd, sum, &ch, sizeof(ch)) &&
             femu_cxl_cache_emit(&s->cache, cache_count, true,
                                 cxl_image_emit, &sink);
    }
    g_checksum_get_digest(sum, digest, &len);
    if (!ok || qemu_write_full(fd, digest, len) != len || fsync(fd) < 0) {
        error_setg_errno(errp, errno ? errno : EIO,
                         "cannot write CXL checkpoint");
        ok = false;
    }
    if (qemu_close(fd) < 0 && ok) {
        error_setg_errno(errp, errno, "cannot close CXL checkpoint");
        ok = false;
    }
#ifndef _WIN32
    if (tmp) {
        if (ok && link(tmp, path) < 0) {
            error_setg_errno(errp, errno, "cannot publish CXL checkpoint '%s'",
                             path);
            ok = false;
        }
        if (unlink(tmp) < 0) {
            warn_report("cannot remove CXL staging file '%s': %s",
                        tmp, strerror(errno));
        }
        if (ok && fsync(dirfd) < 0) {
            error_setg_errno(errp, errno, "CXL checkpoint published but "
                             "directory sync failed");
        }
        close(dirfd);
    }
#endif
}

static bool cxl_stream_valid(const FemuCxlReadStream *stream, uint64_t pages,
                             uint32_t degree)
{
    return stream->last_plus_one <= pages && stream->step < pages &&
           stream->depth <= degree && (!stream->depth || stream->step) &&
           (!stream->step || stream->step < stream->last_plus_one);
}

/*
 * Decode into a private cache. Set placement depends on split and ways,
 * so establish those before attaching any resident or ghost record.
 */
static bool cxl_checkpoint_cache(FemuCxlMedia *s, uint64_t pages,
                                 const uint8_t *data, FemuCxlCache *cache,
                                 FemuCxlReadStream *stream, Error **errp)
{
    CxlCacheSectionHdr ch;
    uint32_t count;

    memcpy(&ch, data, sizeof(ch));
    if (le32_to_cpu(ch.policy) != (uint32_t)cache->policy ||
        le32_to_cpu(ch.ways) != cache->ways ||
        le64_to_cpu(ch.split) != cache->split) {
        error_setg(errp, "CXL checkpoint cache policy, ways or split mismatch");
        return false;
    }
    stream->last_plus_one = le64_to_cpu(ch.stream_last_plus_one);
    stream->step = le32_to_cpu(ch.stream_step);
    stream->depth = le32_to_cpu(ch.stream_depth);
    if (!cxl_stream_valid(stream, pages, s->prefetch_degree) ||
        (stream->last_plus_one && !s->adaptive_prefetch)) {
        error_setg(errp, "invalid CXL checkpoint read stream");
        return false;
    }
    cache->upper_share = le32_to_cpu(ch.upper_share);
    cache->cold_hits = le64_to_cpu(ch.cold_hits);
    count = le32_to_cpu(ch.count);
    for (uint32_t i = 0; i < count; i++) {
        uint64_t word = ldq_le_p(data + sizeof(ch) + (size_t)i * 8);

        if (!femu_cxl_cache_restore(cache, pages, word)) {
            error_setg(errp, "invalid CXL checkpoint cache record %u", i);
            return false;
        }
    }
    return true;
}

/*
 * Only advise complete windows of immutable file mappings. The payload
 * begins just past the header, so release from the mapping base, not the
 * unaligned payload address. A short suffix goes away with the mapping.
 */
#define CXL_IMAGE_WINDOW (4 * MiB)

static void cxl_copy_image(uint8_t *dst, GMappedFile *image, size_t skip,
                           size_t bytes)
{
    char *base = g_mapped_file_get_contents(image);

    for (size_t off = 0; off < bytes; ) {
        size_t part = MIN(bytes - off, CXL_IMAGE_WINDOW);

        memcpy(dst + off, base + skip + off, part);
        if (part == CXL_IMAGE_WINDOW) {
            qemu_madvise(base + off, part, QEMU_MADV_DONTNEED);
        }
        off += part;
    }
}

/* Validate the complete image before publishing any bytes to the backend. */
GMappedFile *cxl_checkpoint_open(FemuCxlMedia *s, uint64_t size,
                                 FemuCxlCache *cache,
                                 FemuCxlReadStream *stream,
                                 Error **errp)
{
    g_autoptr(GError) err = NULL;
    g_autoptr(GMappedFile) file = NULL;
    g_autoptr(GChecksum) sum = g_checksum_new(G_CHECKSUM_SHA256);
    SsdPersistKey key = { .aging = true };
    CxlImageHeader h, disk_h;
    const uint8_t *data;
    uint8_t digest[32];
    gsize len = sizeof(digest);
    uint64_t total, base, ftl_len, magic, tail_off;

    file = g_mapped_file_new(s->checkpoint_in, false, &err);
    if (!file) {
        error_setg(errp, "cannot open CXL checkpoint: %s", err->message);
        return NULL;
    }
    total = g_mapped_file_get_length(file);
    data = (const uint8_t *)g_mapped_file_get_contents(file);
    base = sizeof(h) + size + (s->lsa_control ? FEMU_CXL_LSA_SIZE : 0);
    if (total < base + (s->ftl ? size / 4096 : 0) + len ||
        total > G_MAXSSIZE) {
        error_setg(errp, "invalid CXL checkpoint length");
        return NULL;
    }
    memcpy(&disk_h, data, sizeof(disk_h));
    magic = le64_to_cpu(disk_h.magic);
    if (magic != CXL_IMG_MAGIC_V1 && magic != CXL_IMG_MAGIC_V2) {
        error_setg(errp, "CXL checkpoint geometry, format or size mismatch");
        return NULL;
    }
    ftl_len = le64_to_cpu(disk_h.ftl_len);
    h = cxl_header_v(s, size, ftl_len, magic);
    if (ftl_len > total - base - (s->ftl ? size / 4096 : 0) - len ||
        memcmp(data, &h, sizeof(h)) ||
        (s->ftl ? (!ftl_len || ftl_len > ssd_persist_max_len(s->ns.ssd)) :
                  ftl_len != 0)) {
        error_setg(errp, "CXL checkpoint geometry, format or size mismatch");
        return NULL;
    }
    tail_off = base + (s->ftl ? size / 4096 : 0) + ftl_len;
    if (magic == CXL_IMG_MAGIC_V1) {
        if (tail_off + len != total) {
            error_setg(errp, "invalid CXL checkpoint length");
            return NULL;
        }
    } else {
        CxlCacheSectionHdr ch;
        uint64_t cache_bytes;

        if (tail_off + sizeof(ch) + len > total) {
            error_setg(errp, "invalid CXL checkpoint length");
            return NULL;
        }
        memcpy(&ch, data + tail_off, sizeof(ch));
        cache_bytes = sizeof(ch) + (uint64_t)le32_to_cpu(ch.count) * 8;
        if (tail_off + cache_bytes + len != total ||
            le32_to_cpu(ch.count) > 2 * s->cache_pages ||
            le32_to_cpu(ch.upper_share) > 65536) {
            error_setg(errp, "invalid CXL cache checkpoint section");
            return NULL;
        }
    }
    for (size_t off = 0; off < total - len; ) {
        size_t part = MIN(total - len - off, CXL_IMAGE_WINDOW);

        g_checksum_update(sum, data + off, part);
        if (part == CXL_IMAGE_WINDOW) {
            qemu_madvise(g_mapped_file_get_contents(file) + off, part,
                         QEMU_MADV_DONTNEED);
        }
        off += part;
    }
    g_checksum_get_digest(sum, digest, &len);
    if (memcmp(data + total - len, digest, len)) {
        error_setg(errp, "CXL checkpoint digest mismatch");
        return NULL;
    }
    if (magic == CXL_IMG_MAGIC_V2 &&
        !cxl_checkpoint_cache(s, size / 4096, data + tail_off, cache,
                              stream, errp)) {
        return NULL;
    }
    if (s->ftl) {
        key.release = femu_mig_release_pages;
        key.opaque = file;
        if (!ssd_persist_load(s->ns.ssd, data + base + size / 4096,
                              ftl_len, &key, true, errp)) {
            return NULL;
        }
        bitmap_from_le(s->unlinked_written,
                       (const unsigned long *)(data + base),
                       size >> BDRV_SECTOR_BITS);
    }
    return g_steal_pointer(&file);
}

/* The parent has realized and both destination regions are available. */
void cxl_checkpoint_install(FemuCxlMedia *s, GMappedFile *image,
                            uint8_t *payload, uint64_t size)
{
    const char *data =
        g_mapped_file_get_contents(image) + sizeof(CxlImageHeader);

    cxl_copy_image(payload, image, sizeof(CxlImageHeader), size);
    if (s->labels) {
        memcpy(s->labels, data + size, FEMU_CXL_LSA_SIZE);
    }
}

/* The RAM section carries the payload, including dirty cache lines. */
static bool cxl_migration_ready(void *opaque, Error **errp)
{
    FemuCxlSsd *dev = opaque;
    FemuCxlMedia *s = &dev->media;
    CXLType3Dev *ct = &dev->parent_obj;
    FEMU_CXL_LOCK_GUARD();

    if (!s->migration_ram || !s->started || s->closing || s->nvme ||
        s->busy || s->accesses || s->waiters || s->exclusive_waiters ||
        g_hash_table_size(s->pages) || s->cache.pinned || dev->lsa_running ||
        s->fast_load || s->io_log || s->tracing) {
        error_setg(errp, "CXL migration requires an idle, unlinked device "
                   "without tracing or fast load");
        return false;
    }
    if (ct->cci.bg.runtime || ct->cci.fw.transferring ||
        !qemu_uuid_is_null(&ct->set_feat_info.uuid) ||
        ct->doe_cdat.read_mbox_len || ct->doe_cdat.write_mbox_len ||
        ct->doe_cdat.status.busy || !QTAILQ_EMPTY(&ct->error_list) ||
        !QLIST_EMPTY(&ct->maint_list) || !QLIST_EMPTY(&ct->poison_list) ||
        !QLIST_EMPTY(&ct->poison_list_bkp) || ct->poison_list_overflowed ||
        !QLIST_EMPTY(&ct->scan_media_results)) {
        error_setg(errp, "CXL management operation or error state pending");
        return false;
    }
    if (!femu_cxl_drain_for_migration(s)) {
        error_setg(errp, "timed out draining CXL worker or NAND backlog");
        return false;
    }
    return true;
}

/* The parent's optional label backend is separate from volatile media. */
static uint8_t *cxl_live_labels(FemuCxlMedia *s, uint64_t *length)
{
    CXLType3Dev *ct = CXL_TYPE3(s->owner);

    *length = s->lsa_control ? 0 : cxl_lsa_size(ct);
    if (!*length) {
        return NULL;
    }
    return memory_region_get_ram_ptr(host_memory_backend_get_memory(ct->lsa));
}

static uint32_t cxl_live_flags(FemuCxlMedia *s)
{
    return s->first_touch_program | (s->free_writeback << 1) |
           ((s->migration_map != NULL) << 2) | (s->adaptive_prefetch << 3) |
           ((s->media_mbps != 0) << 4) | (s->media_borrow << 5) |
           (s->ftl_precopy << 6);
}

static const uint8_t *cxl_ftl_baseline(FemuCxlMedia *s)
{
    FemuCxlSsd *dev = FEMU_CXL_SSD(s->owner);

    return s->ftl_precopy ? memory_region_get_ram_ptr(&dev->ftl_ram) : NULL;
}

static bool cxl_live_emit(void *opaque, const uint8_t *data, size_t len)
{
    QEMUFile *f = opaque;

    qemu_put_buffer(f, data, len);
    return !qemu_file_get_error(f);
}

static bool cxl_media_save(QEMUFile *f, void *pv, size_t size,
                           const VMStateField *field, JSONWriter *vmdesc,
                           Error **errp)
{
    FemuCxlMedia *s = pv;
    SsdPersistPlan plan = { 0 };
    g_auto(CxlFtlImage) ftl = { 0 };
    uint32_t cache_count = 0;
    uint64_t bytes = s->backend.size;
    uint64_t label_size;
    uint8_t *labels = cxl_live_labels(s, &label_size);
    CxlImageHeader h;

    /* No access can start while the VM is stopped and the BQL held. */
    WITH_FEMU_CXL_LOCK() {
        if (s->ftl) {
            QEMU_LOCK_GUARD(&s->lock);

            if (!QSIMPLEQ_EMPTY(&s->work) ||
                s->posted_done != qatomic_read(&s->posted)) {
                error_setg(errp, "CXL migration needs an idle FTL");
                return false;
            }
            if (s->ftl_precopy) {
                if (!cxl_ftl_capture(s->ns.ssd, s->ftl_file_staging,
                                     &ftl, errp)) {
                    return false;
                }
            } else if (!ssd_persist_plan(s->ns.ssd, false, &plan) ||
                       plan.bytes > MIN(SIZE_MAX, (uint64_t)INT64_MAX)) {
                error_setg(errp, "cannot size CXL migration FTL");
                return false;
            }
        }
        cache_count = femu_cxl_cache_records(&s->cache);
    }
    h = cxl_header(s, bytes, s->ftl_precopy ? ftl.len : plan.bytes);
    qemu_put_buffer(f, (uint8_t *)&h, sizeof(h));
    qemu_put_be64(f, label_size);
    qemu_put_be32(f, cxl_live_flags(s));
    qemu_put_be32(f, s->cache.policy);
    qemu_put_be32(f, s->cache_ways);
    if (s->cache.policy == FEMU_CXL_ADAPTIVE) {
        qemu_put_be64(f, s->cache.split);
        qemu_put_be32(f, s->cold_hit_ns);
        qemu_put_be32(f, s->cache.upper_share);
        qemu_put_be64(f, s->cache.cold_hits);
    }
    if (s->adaptive_prefetch) {
        qemu_put_be64(f, s->stream.last_plus_one);
        qemu_put_be32(f, s->stream.step);
        qemu_put_be32(f, s->stream.depth);
    }
    if (s->media_mbps) {
        uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);

        qemu_put_be32(f, s->media_mbps);
        qemu_put_be32(f, s->media_nvme_pct);
        for (int i = 0; i < 2; i++) {
            qemu_put_be64(f, s->qos_ns[i]);
            qemu_put_be64(f, s->qos_bytes[i]);
            qemu_put_be64(f, MAX(now, s->media_ready[i]) - now);
        }
    }
    qemu_put_be32(f, cache_count);
    WITH_FEMU_CXL_LOCK() {
        if (!femu_cxl_cache_emit(&s->cache, cache_count, false,
                                 cxl_live_emit, f)) {
            error_setg(errp, "cannot stream CXL cache records");
            return false;
        }
    }
    for (uint64_t off = 0; off < label_size; ) {
        size_t part = MIN(label_size - off, 64 * KiB);

        if (!cxl_live_emit(f, labels + off, part)) {
            error_setg(errp, "cannot send CXL labels");
            return false;
        }
        off += part;
    }
    if (s->ftl) {
        if (!s->migration_map) {
            FEMU_CXL_LOCK_GUARD();
            QEMU_LOCK_GUARD(&s->lock);

            if (!cxl_emit_written(s, cxl_live_emit, f)) {
                error_setg(errp, "cannot send CXL written sectors");
                return false;
            }
        }
        if (s->ftl_precopy) {
            if (!cxl_ftl_send_delta(f, cxl_ftl_baseline(s), &ftl, errp)) {
                return false;
            }
        } else {
            /* The VM remains stopped under the BQL since planning. */
            FEMU_CXL_LOCK_GUARD();
            QEMU_LOCK_GUARD(&s->lock);

            if (!ssd_persist_emit(s->ns.ssd, 0, &plan, cxl_live_emit, f)) {
                error_setg(errp, "cannot stream CXL migration FTL");
                return false;
            }
        }
    }
    return true;
}

static bool cxl_media_load(QEMUFile *f, void *pv, size_t size,
                           const VMStateField *field, Error **errp)
{
    FemuCxlMedia *s = pv;
    SsdPersistKey key = { .aging = true };
    uint64_t bytes = s->backend.size;
    uint64_t pages = bytes / 4096;
    uint64_t label_size;
    uint8_t *labels = cxl_live_labels(s, &label_size);
    g_auto(CxlFtlImage) new_labels = { 0 };
    CxlImageHeader h, expected;
    uint64_t len;
    uint32_t ways, count, share = 32768;
    uint64_t cold_hits = 0;
    uint64_t qos_ns[2], qos_bytes[2], backlog[2];
    FemuCxlReadStream stream = { 0 };
    FemuCxlCache cache;

    if (!s->migration_ram || qemu_get_buffer(f, (uint8_t *)&h, sizeof(h)) !=
        sizeof(h)) {
        error_setg(errp, "CXL migration disabled or missing header");
        return false;
    }
    len = le64_to_cpu(h.ftl_len);
    expected = cxl_header(s, bytes, len);
    if (memcmp(&h, &expected, sizeof(h)) ||
        len > MIN(SIZE_MAX, (uint64_t)INT64_MAX) ||
        (s->ftl ? (!len || len > ssd_persist_max_len(s->ns.ssd)) : len) ||
        qemu_get_be64(f) != label_size ||
        qemu_get_be32(f) != cxl_live_flags(s) ||
        qemu_get_be32(f) != s->cache.policy) {
        error_setg(errp, "CXL migration configuration mismatch");
        return false;
    }
    ways = qemu_get_be32(f);
    if (s->cache.policy == FEMU_CXL_ADAPTIVE) {
        uint64_t split = qemu_get_be64(f);
        uint32_t cold_ns = qemu_get_be32(f);

        share = qemu_get_be32(f);
        if (split != s->cache.split || cold_ns != s->cold_hit_ns ||
            share > 65536) {
            error_setg(errp, "invalid adaptive cache configuration or demand");
            return false;
        }
        cold_hits = qemu_get_be64(f);
    }
    if (s->adaptive_prefetch) {
        stream.last_plus_one = qemu_get_be64(f);
        stream.step = qemu_get_be32(f);
        stream.depth = qemu_get_be32(f);
        if (!cxl_stream_valid(&stream, pages, s->prefetch_degree)) {
            error_setg(errp, "invalid CXL read stream");
            return false;
        }
    }
    if (s->media_mbps) {
        if (qemu_get_be32(f) != s->media_mbps ||
            qemu_get_be32(f) != s->media_nvme_pct) {
            error_setg(errp, "CXL media bandwidth configuration mismatch");
            return false;
        }
        for (int i = 0; i < 2; i++) {
            qos_ns[i] = qemu_get_be64(f);
            qos_bytes[i] = qemu_get_be64(f);
            backlog[i] = qemu_get_be64(f);
            if (backlog[i] > INT64_MAX / 2) {
                error_setg(errp, "invalid CXL media backlog");
                return false;
            }
        }
    }
    count = qemu_get_be32(f);
    if (!ways || ways > pages || s->cache_pages % ways ||
        count > 2 * s->cache_pages || s->prefetch_degree > pages ||
        s->prefetch_stride > pages || qemu_file_get_error(f)) {
        error_setg(errp, "invalid CXL cache configuration");
        return false;
    }
    femu_cxl_cache_init(&cache, s->cache_pages, ways, s->cache.policy);
    cache.split = s->cache.split;
    cache.upper_share = share;
    cache.cold_hits = cold_hits;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t word = qemu_get_be64(f);

        if (qemu_file_get_error(f) ||
            !femu_cxl_cache_restore(&cache, pages, word)) {
            error_setg(errp, "invalid CXL cache record %u", i);
            goto fail;
        }
    }
    if (label_size > G_MAXSSIZE) {
        error_setg(errp, "CXL label section exceeds host address space");
        goto fail;
    }
    if (label_size && !cxl_receive_section(f, NULL, label_size,
                                           s->ftl_file_staging, &new_labels,
                                           errp)) {
        goto fail;
    }
    if (s->ftl) {
        g_auto(CxlFtlImage) map = { 0 };
        g_auto(CxlFtlImage) image = { 0 };

        if (!s->migration_map &&
            !cxl_receive_section(f, NULL, pages, s->ftl_file_staging, &map,
                                 errp)) {
            goto fail;
        }
        if (!cxl_receive_section(f, cxl_ftl_baseline(s), len,
                                 s->ftl_file_staging, &image, errp)) {
            goto fail;
        }
        if (image.staged) {
            key.release = femu_mig_release_pages;
            key.opaque = image.staged;
        }
        QEMU_LOCK_GUARD(&s->lock);
        if (!ssd_persist_load(s->ns.ssd, image.data, image.len,
                              &key, true, errp)) {
            goto fail;
        }
        if (map.data) {
            bitmap_from_le(s->unlinked_written,
                           (const unsigned long *)map.data,
                           bytes >> BDRV_SECTOR_BITS);
        }
        if (s->media_mbps) {
            uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);

            for (int i = 0; i < 2; i++) {
                s->media_ready[i] = now + backlog[i];
                qatomic_set(&s->qos_ns[i], qos_ns[i]);
                qatomic_set(&s->qos_bytes[i], qos_bytes[i]);
            }
        }
        s->ftl_gc_stalls = s->gc_stalls;
        s->ftl_gc_stall_ns = s->gc_stall_ns;
        s->ftl_gc_stall_max_ns = s->gc_stall_max_ns;
    }
    if (new_labels.staged) {
        cxl_copy_image(labels, new_labels.staged, 0, new_labels.len);
    } else if (new_labels.data) {
        memcpy(labels, new_labels.data, new_labels.len);
    }
    femu_cxl_cache_destroy(&s->cache);
    s->cache = cache;
    s->stream = stream;
    s->cache_ways = ways;
    s->cache_entries = g_hash_table_size(cache.entries);
    return true;
fail:
    femu_cxl_cache_destroy(&cache);
    return false;
}

static const VMStateInfo cxl_media_info = {
    .name = "femu-cxl-media",
    .save = cxl_media_save,
    .load = cxl_media_load,
};

const VMStateDescription femu_cxl_media_vmstate = {
    .name = TYPE_FEMU_CXL_SSD,
    .version_id = 2,
    .minimum_version_id = 2,
    .pre_save_errp = cxl_migration_ready,
    .fields = (const VMStateField[]) {
        VMSTATE_STRUCT(parent_obj, FemuCxlSsd, 1,
                       femu_cxl_type3_state, CXLType3Dev),
        VMSTATE_UINT32_EQUAL(media.cache_pages, FemuCxlSsd),
        VMSTATE_UINT32(media.prefetch_degree, FemuCxlSsd),
        VMSTATE_UINT32(media.prefetch_stride, FemuCxlSsd),
        VMSTATE_UINT64(media.read_hits, FemuCxlSsd),
        VMSTATE_UINT64(media.read_misses, FemuCxlSsd),
        VMSTATE_UINT64(media.write_hits, FemuCxlSsd),
        VMSTATE_UINT64(media.write_misses, FemuCxlSsd),
        VMSTATE_UINT64(media.prefetch_inserts, FemuCxlSsd),
        VMSTATE_UINT64(media.media_reads, FemuCxlSsd),
        VMSTATE_UINT64(media.media_writes, FemuCxlSsd),
        VMSTATE_UINT64(media.media_full, FemuCxlSsd),
        VMSTATE_UINT64(media.media_ns, FemuCxlSsd),
        VMSTATE_UINT64(media.gc_stalls, FemuCxlSsd),
        VMSTATE_UINT64(media.gc_stall_ns, FemuCxlSsd),
        VMSTATE_UINT64(media.gc_stall_max_ns, FemuCxlSsd),
        VMSTATE_UINT64(media.dma_accesses, FemuCxlSsd),
        VMSTATE_UINT64(media.dma_media_ops, FemuCxlSsd),
        VMSTATE_UINT64(media.dma_media_ns, FemuCxlSsd),
        VMSTATE_UINT64(media.control_command, FemuCxlSsd),
        VMSTATE_UINT64(media.control_argument, FemuCxlSsd),
        VMSTATE_UINT64(media.control_status, FemuCxlSsd),
        VMSTATE_UINT64_ARRAY(media.snapshot, FemuCxlSsd, 8),
        VMSTATE_SINGLE(media, FemuCxlSsd, 1, cxl_media_info, FemuCxlMedia),
        VMSTATE_UINT64(media.cache.hits, FemuCxlSsd),
        VMSTATE_UINT64(media.cache.misses, FemuCxlSsd),
        VMSTATE_UINT64(media.cache.inserts, FemuCxlSsd),
        VMSTATE_UINT64(media.cache.evictions, FemuCxlSsd),
        VMSTATE_END_OF_LIST()
    }
};
