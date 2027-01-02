/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Incremental checkpoints of the FEMU persistence stream.
 *
 * Two root slots in separate 4 KiB regions point to complete indexes.
 * Data and indexes are immutable until the next compaction by rename.
 * After a crash the highest intact root wins. Never silently roll back
 * a committed generation because of a bad index or data checksum.
 */
#include "qemu/osdep.h"
#include <zlib.h>
#include "qapi/error.h"
#include "qemu/bswap.h"
#include "qemu/cutils.h"
#include "femu-checkpoint.h"

#define CP_MAGIC "FEMUINC1"
#define CP_SLOT 4096
#define CP_START (2 * CP_SLOT)
#define CP_ROOT 40
#define CP_CHUNK 65536
#define CP_ENTRY 16

static uint64_t map_size(uint64_t len)
{
    return DIV_ROUND_UP(len, CP_CHUNK) * CP_ENTRY;
}

static bool read_at(int fd, void *buf, size_t len, off_t off)
{
    while (len) {
        ssize_t got = pread(fd, buf, len, off);

        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (!got) {
            /* An exact read at EOF must not propagate a stale errno. */
            errno = EIO;
            return false;
        }
        if (got < 0) {
            return false;
        }
        buf = (uint8_t *)buf + got;
        len -= got;
        off += got;
    }
    return true;
}

/* A zero offset represents an all-zero chunk without physical storage. */
static bool read_chunk(FemuCheckpoint *cp, uint64_t i, uint8_t *buf,
                       size_t len)
{
    const uint8_t *entry = cp->map + i * CP_ENTRY;
    uint64_t pos = ldq_le_p(entry);

    if (!pos) {
        memset(buf, 0, len);
        return true;
    }
    return read_at(cp->fd, buf, len, pos) &&
           crc32(0, buf, len) == (uint32_t)ldl_le_p(entry + 8);
}

bool femu_checkpoint_read(FemuCheckpoint *cp, void *buf, size_t len, off_t off)
{
    g_autofree uint8_t *scratch = NULL;
    uint8_t *out = buf;

    if (off < 0 || off > cp->size || len > (uint64_t)(cp->size - off)) {
        return false;
    }
    if (!cp->map) {
        return read_at(cp->fd, buf, len, off);
    }
    while (len) {
        uint64_t i = off / CP_CHUNK;
        size_t skip = off % CP_CHUNK;
        size_t chunk = MIN(CP_CHUNK, cp->size - i * CP_CHUNK);
        size_t take = MIN(chunk - skip, len);

        if (take == chunk) {
            if (!read_chunk(cp, i, out, chunk)) {
                return false;
            }
        } else {
            if (!scratch) {
                scratch = g_malloc(CP_CHUNK);
            }
            if (!read_chunk(cp, i, scratch, chunk)) {
                return false;
            }
            memcpy(out, scratch + skip, take);
        }
        out += take;
        off += take;
        len -= take;
    }
    return true;
}

bool femu_checkpoint_copy(int fd, FILE *staged, size_t len)
{
    g_autofree uint8_t *buf = g_malloc(CP_CHUNK);

    for (size_t pos = 0; pos < len; ) {
        size_t bytes = MIN(len - pos, CP_CHUNK);

        if (!read_at(fileno(staged), buf, bytes, pos) ||
            qemu_write_full(fd, buf, bytes) != bytes) {
            return false;
        }
        pos += bytes;
    }
    return true;
}

/*
 * Reconstruct an immutable section from either checkpoint layout. Align
 * reads to logical chunk boundaries so an indexed chunk is read once.
 */
GMappedFile *femu_checkpoint_stage(FemuCheckpoint *cp, off_t off, size_t len,
                                   Error **errp)
{
    g_autofree uint8_t *buf = g_malloc(CP_CHUNK);
    g_autoptr(GError) err = NULL;
    GMappedFile *view;
    FILE *file = tmpfile();

    if (!file) {
        error_setg_errno(errp, errno, "persist_file: cannot stage section");
        return NULL;
    }
    for (size_t pos = 0; pos < len; ) {
        size_t bytes = MIN(len - pos, CP_CHUNK - (size_t)(off % CP_CHUNK));

        if (!femu_checkpoint_read(cp, buf, bytes, off)) {
            error_setg(errp, "persist_file: cannot read section at %" PRId64,
                       (int64_t)off);
            fclose(file);
            return NULL;
        }
        if (qemu_write_full(fileno(file), buf, bytes) != bytes) {
            error_setg_errno(errp, errno,
                             "persist_file: cannot stage section bytes");
            fclose(file);
            return NULL;
        }
        pos += bytes;
        off += bytes;
    }
    view = g_mapped_file_new_from_fd(fileno(file), false, &err);
    fclose(file);
    if (!view) {
        error_setg(errp, "persist_file: cannot map section: %s", err->message);
    } else if (g_mapped_file_get_length(view) != len) {
        error_setg(errp, "persist_file: incomplete staged section");
        g_clear_pointer(&view, g_mapped_file_unref);
    }
    return view;
}

/* Validate offsets and lengths before exposing the logical stream. */
bool femu_checkpoint_open(FemuCheckpoint *cp, int fd, uint64_t limit,
                          Error **errp)
{
    struct stat st;
    uint8_t root[CP_ROOT];
    uint32_t checksum = 0;
    uint64_t bytes;

    if (fstat(fd, &st) < 0) {
        error_setg_errno(errp, errno, "persist_file: cannot stat checkpoint");
        return false;
    }
    *cp = (FemuCheckpoint) { .fd = fd, .size = st.st_size };
    for (int slot = 0; slot < 2; slot++) {
        uint64_t gen;

        if (st.st_size < slot * CP_SLOT + CP_ROOT) {
            continue;
        }
        if (!read_at(fd, root, sizeof(root), slot * CP_SLOT)) {
            error_setg(errp, "persist_file: cannot read checkpoint root");
            return false;
        }
        /* Never interpret a legacy image's guest bytes as a root. */
        if (!slot && !memcmp(root, "FEMUDATA", 8)) {
            return true;
        }
        if (memcmp(root, CP_MAGIC, 8) ||
            crc32(0, root, 36) != (uint32_t)ldl_le_p(root + 36)) {
            continue;
        }
        gen = ldq_le_p(root + 8);
        if (gen > cp->generation && (gen & 1) == (1 - slot)) {
            cp->generation = gen;
            cp->size = ldq_le_p(root + 16);
            cp->index = ldq_le_p(root + 24);
            checksum = ldl_le_p(root + 32);
        }
    }
    if (!limit) {
        if (cp->generation) {
            error_setg(errp, "persist_file: indexed checkpoint requires "
                       "persist_incremental=on");
            return false;
        }
        return true;
    }
    if (!cp->generation) {
        error_setg(errp, "persist_file: no valid incremental checkpoint root");
        return false;
    }
    if (cp->size <= 0 || cp->size > limit || cp->index < CP_START ||
        cp->index > st.st_size) {
        goto invalid;
    }
    bytes = map_size(cp->size);
    if (bytes > UINT_MAX || bytes > st.st_size - cp->index) {
        goto invalid;
    }
    cp->map = g_try_malloc(bytes);
    if (!cp->map || !read_at(fd, cp->map, bytes, cp->index) ||
        crc32(0, cp->map, bytes) != checksum) {
        goto invalid;
    }
    for (uint64_t i = 0; i < bytes; i += CP_ENTRY) {
        uint8_t *entry = cp->map + i;
        uint64_t pos = ldq_le_p(entry);
        uint64_t len = MIN(CP_CHUNK, cp->size - i / CP_ENTRY * CP_CHUNK);

        if (ldl_le_p(entry + 12) != len ||
            (pos && (pos < CP_START || pos > cp->index ||
                     len > cp->index - pos))) {
            goto invalid;
        }
    }
    return true;

invalid:
    g_clear_pointer(&cp->map, g_free);
    error_setg(errp, "persist_file: invalid incremental checkpoint index");
    return false;
}

static uint64_t stream_size(GArray *segs)
{
    uint64_t size = 0;

    for (guint i = 0; i < segs->len; i++) {
        size += g_array_index(segs, PersistSeg, i).len;
    }
    return size;
}

/* Compare actual bytes. A checksum collision must never drop an update. */
/* A changed or replaced file needs a full comparison. */
static bool same_checkpoint(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_size == b->st_size &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec;
}

static bool write_generation(int fd, GArray *segs, FemuCheckpoint *old,
                             off_t original_size, Error **errp)
{
    uint64_t size = stream_size(segs);
    uint64_t bytes = map_size(size);
    uint64_t gen = old ? old->generation + 1 : 1;
    /* Keep new writes off the last sector of the committed index. */
    uint64_t pos = old ? ROUND_UP(old->index + map_size(old->size), CP_SLOT)
                       : CP_START;
    g_autofree uint8_t *map = NULL;
    g_autofree uint8_t *scratch = g_malloc(CP_CHUNK);
    g_autofree uint8_t *prior = g_malloc(CP_CHUNK);
    uint8_t root[CP_ROOT];
    guint seg = 0;
    size_t used = 0;

    if (gen && bytes <= UINT_MAX) {
        map = g_try_malloc0(bytes);
    }
    if (!map) {
        error_setg(errp, "persist_file: incremental checkpoint too large");
        return false;
    }
    if (lseek(fd, pos, SEEK_SET) < 0) {
        goto failed;
    }
    for (uint64_t i = 0; i < bytes; i += CP_ENTRY) {
        uint64_t off = i / CP_ENTRY * CP_CHUNK;
        size_t len = MIN(CP_CHUNK, size - off);
        uint8_t *entry = map + i;
        const uint8_t *data = scratch;
        size_t done = 0;
        bool clean = false;

        while (done < len) {
            PersistSeg *part = &g_array_index(segs, PersistSeg, seg);
            size_t take = MIN(part->len - used, len - done);

            if (part->staged) {
                if (!read_at(fileno(part->staged), scratch + done, take,
                             used)) {
                    error_setg(errp,
                               "persist_file: cannot read staged section");
                    goto discard;
                }
            } else if (take == len) {
                /*
                 * Check every dirty unit overlapped by this chunk. A segment
                 * may use a finer unit (e.g. 4 KiB FTL map chunks) than
                 * CP_CHUNK (64 KiB).
                 */
                if (old && part->dirty && off + len <= old->size &&
                    ldl_le_p(old->map + i + 12) == len) {
                    size_t unit = part->dirty_unit ? part->dirty_unit :
                                  CP_CHUNK;
                    size_t d0 = used / unit;
                    size_t d1 = (used + len - 1) / unit;

                    clean = true;
                    for (size_t d = d0; d <= d1; d++) {
                        if (part->dirty[d]) {
                            clean = false;
                            break;
                        }
                    }
                }
                data = (const uint8_t *)part->p + used;
            } else if (take) {
                memcpy(scratch + done, (const uint8_t *)part->p + used, take);
            }
            done += take;
            used += take;
            if (used == part->len) {
                used = 0;
                seg++;
            }
        }
        if (clean) {
            memcpy(entry, old->map + i, CP_ENTRY);
            continue;
        }
        stl_le_p(entry + 12, len);
        if (buffer_is_zero(data, len)) {
            continue;
        }
        {
            uint32_t c = crc32(0, data, len);

            if (old && off < old->size && ldq_le_p(old->map + i) &&
                ldl_le_p(old->map + i + 12) == len &&
                (uint32_t)ldl_le_p(old->map + i + 8) == c) {
                if (!read_at(fd, prior, len, ldq_le_p(old->map + i))) {
                    error_setg(errp, "persist_file: cannot compare old chunk");
                    goto discard;
                }
                if (!memcmp(prior, data, len)) {
                    memcpy(entry, old->map + i, CP_ENTRY);
                    continue;
                }
            }
            if (qemu_write_full(fd, data, len) != len) {
                goto failed;
            }
            stq_le_p(entry, pos);
            stl_le_p(entry + 8, c);
            pos += len;
        }
    }
    if (old && old->size == size && !memcmp(map, old->map, bytes)) {
        return true;
    }
    if (qemu_write_full(fd, map, bytes) != bytes || fsync(fd) < 0) {
        goto failed;
    }
    memcpy(root, CP_MAGIC, 8);
    stq_le_p(root + 8, gen);
    stq_le_p(root + 16, size);
    stq_le_p(root + 24, pos);
    stl_le_p(root + 32, crc32(0, map, bytes));
    stl_le_p(root + 36, crc32(0, root, 36));
    if (lseek(fd, (gen & 1) ? 0 : CP_SLOT, SEEK_SET) < 0) {
        goto failed;
    }
    /*
     * Once publication starts the new root might be readable even if
     * fsync fails. Its chunks and index must remain intact in that case.
     */
    if (qemu_write_full(fd, root, sizeof(root)) != sizeof(root) ||
        fsync(fd) < 0) {
        error_setg_errno(errp, errno,
                         "persist_file: cannot publish checkpoint");
        return false;
    }
    return true;

failed:
    error_setg_errno(errp, errno, "persist_file: cannot commit checkpoint");
discard:
    if (old) {
        struct stat st;

        /*
         * An in-place update may have run out of space partway through
         * a chunk. Release only our unpublished extension. Preserve the
         * original error if cleanup fails or the file changed underneath us.
         */
        if (fstat(fd, &st) == 0 && st.st_size > original_size &&
            lseek(fd, 0, SEEK_CUR) == st.st_size) {
            int rc;

            do {
                rc = ftruncate(fd, original_size);
            } while (rc < 0 && errno == EINTR);
        }
    }
    return false;
}

bool femu_checkpoint_create(int fd, GArray *segs, Error **errp)
{
    return write_generation(fd, segs, NULL, 0, errp);
}

/* The caller holds the persistence lock throughout update or replacement. */
bool femu_checkpoint_update(const char *path, GArray *segs, bool *replace,
                            Error **errp)
{
    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    FemuCheckpoint old = { 0 };
    struct stat st;
    bool ok = true;

    *replace = false;
    if (fd < 0) {
        if (errno == ENOENT || errno == EACCES) {
            *replace = true;
            return true;
        }
        error_setg_errno(errp, errno, "persist_file: cannot update '%s'", path);
        return false;
    }
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        error_setg(errp, "persist_file: expected a regular checkpoint");
        ok = false;
    } else if (st.st_nlink != 1 ||
               st.st_size > CP_START + 2 * stream_size(segs)) {
        *replace = true;
    } else if (!femu_checkpoint_open(&old, fd, INT64_MAX, errp)) {
        ok = false;
    } else if (!old.map) {
        *replace = true;
    } else {
        for (guint i = 0; i < segs->len; i++) {
            PersistSeg *part = &g_array_index(segs, PersistSeg, i);

            if (part->dirty && !same_checkpoint(part->baseline, &st)) {
                part->dirty = NULL;
            }
        }
        ok = write_generation(fd, segs, &old, st.st_size, errp);
    }
    g_free(old.map);
    if (close(fd) < 0 && ok) {
        error_setg_errno(errp, errno, "persist_file: cannot close checkpoint");
        return false;
    }
    return ok;
}
