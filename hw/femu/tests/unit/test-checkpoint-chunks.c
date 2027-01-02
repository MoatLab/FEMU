/*
 * Unit tests for incremental checkpoint chunks (hw/femu/femu-checkpoint.c):
 * creation, readback, 4 KiB dirty_unit tracking across 64 KiB chunks,
 * zero-chunk sparsity, CRC-first deduplication, and corruption detection.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef FEMU_UNIT_STANDALONE
#define ERROR_H
#define QEMU_CUTILS_H
#ifndef DIV_ROUND_UP
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#endif
#include <stdarg.h>
#include <string.h>
#include <errno.h>

typedef struct Error {
    char *msg;
} Error;

static void error_setg(Error **errp, const char *fmt, ...)
{
    va_list ap;

    if (!errp || *errp) {
        return;
    }
    *errp = g_new0(Error, 1);
    va_start(ap, fmt);
    (*errp)->msg = g_strdup_vprintf(fmt, ap);
    va_end(ap);
}

static void error_setg_errno(Error **errp, int os_errno,
                             const char *fmt, ...)
{
    va_list ap;

    if (!errp || *errp) {
        return;
    }
    *errp = g_new0(Error, 1);
    va_start(ap, fmt);
    (*errp)->msg = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    (void)os_errno;
}

static void error_free(Error *err)
{
    g_free(err->msg);
    g_free(err);
}

static const char *error_get_pretty(Error *err)
{
    return err->msg;
}

static bool buffer_is_zero(const void *buf, size_t len)
{
    const uint8_t *p = buf;

    for (size_t i = 0; i < len; i++) {
        if (p[i]) {
            return false;
        }
    }
    return true;
}

static size_t qemu_write_full(int fd, const void *buf, size_t count)
{
    const uint8_t *p = buf;
    size_t total = 0;

    while (total < count) {
        ssize_t n = write(fd, p + total, count - total);

        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    return total;
}

#include "femu-checkpoint.h"
#include "../femu-checkpoint.c"
#else
#include "qapi/error.h"
#include "femu-checkpoint.h"
#endif

static char *make_temp_path(void)
{
    char *path = NULL;
    int fd = g_file_open_tmp("femu-ckpt-XXXXXX", &path, NULL);

    g_assert_cmpint(fd, >=, 0);
    close(fd);
    return path;
}

static GArray *make_segs(const void *hdr, size_t hlen,
                         const void *body, size_t blen,
                         const uint8_t *dirty, size_t dirty_unit,
                         const struct stat *base)
{
    GArray *segs = g_array_new(false, false, sizeof(PersistSeg));
    PersistSeg s0 = { .p = hdr, .len = hlen };
    PersistSeg s1 = {
        .p = body,
        .len = blen,
        .dirty = dirty,
        .dirty_unit = dirty_unit,
        .baseline = base,
    };

    g_array_append_val(segs, s0);
    g_array_append_val(segs, s1);
    return segs;
}

static void test_dirty_unit_and_sparsity(void)
{
    g_autofree char *path = make_temp_path();
    const size_t hlen = 56;
    const size_t blen = 256 * 1024;
    const size_t dunit = 4096;
    const size_t dcnt = blen / dunit;
    g_autofree uint8_t *hdr = g_malloc0(hlen);
    g_autofree uint8_t *body = g_malloc0(blen);
    g_autofree uint8_t *dirty = g_malloc0(dcnt);
    g_autofree uint8_t *got = g_malloc0(hlen + blen);
    struct stat st0, st1, st2;
    FemuCheckpoint cp = { 0 };
    Error *err = NULL;
    GArray *segs;
    bool replace = false;
    int fd;

    memset(hdr, 0x42, hlen);
    /* Populate chunk 0 and chunk 3; leave chunks 1 and 2 all-zero. */
    memset(body, 0x11, 32 * 1024);
    memset(body + 192 * 1024, 0x33, 32 * 1024);

    segs = make_segs(hdr, hlen, body, blen, NULL, 0, NULL);
    fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    g_assert_cmpint(fd, >=, 0);
    g_assert_true(femu_checkpoint_create(fd, segs, &err));
    g_assert_null(err);
    g_assert_cmpint(fstat(fd, &st0), ==, 0);
    close(fd);
    g_array_free(segs, true);

    /* Two all-zero 64 KiB chunks consume no data space. */
    g_assert_cmpint(st0.st_size, <, (off_t)(160 * 1024));

    /* Clean no-op update must not grow the checkpoint or bump generation. */
    segs = make_segs(hdr, hlen, body, blen, dirty, dunit, &st0);
    g_assert_true(femu_checkpoint_update(path, segs, &replace, &err));
    g_assert_null(err);
    g_assert_false(replace);
    g_assert_cmpint(stat(path, &st1), ==, 0);
    g_assert_cmpint(st1.st_size, ==, st0.st_size);
    g_array_free(segs, true);

    /* Dirty one 4 KiB map unit inside chunk 3 and update in place. */
    body[200 * 1024] = 0x99;
    dirty[(200 * 1024) / dunit] = 1;
    segs = make_segs(hdr, hlen, body, blen, dirty, dunit, &st1);
    g_assert_true(femu_checkpoint_update(path, segs, &replace, &err));
    g_assert_null(err);
    g_assert_false(replace);
    g_assert_cmpint(stat(path, &st2), ==, 0);
    /* Only one 64 KiB chunk + index appended, far less than full 256 KiB. */
    g_assert_cmpint(st2.st_size - st1.st_size, >, 64 * 1024);
    g_assert_cmpint(st2.st_size - st1.st_size, <, 80 * 1024);
    g_array_free(segs, true);

    /* Read back and verify every byte matches hdr || body. */
    fd = open(path, O_RDONLY);
    g_assert_cmpint(fd, >=, 0);
    g_assert_true(femu_checkpoint_open(&cp, fd, INT64_MAX, &err));
    g_assert_null(err);
    g_assert_cmpuint(cp.generation, ==, 2);
    g_assert_cmpint(cp.size, ==, (off_t)(hlen + blen));
    g_assert_true(femu_checkpoint_read(&cp, got, hlen + blen, 0));
    g_assert_cmpmem(got, hlen, hdr, hlen);
    g_assert_cmpmem(got + hlen, blen, body, blen);
    g_free(cp.map);
    close(fd);
    unlink(path);
}

static void test_corrupt_chunk_rejected(void)
{
    g_autofree char *path = make_temp_path();
    const size_t len = 128 * 1024;
    g_autofree uint8_t *buf = g_malloc(len);
    g_autofree uint8_t *got = g_malloc0(len);
    FemuCheckpoint cp = { 0 };
    Error *err = NULL;
    GArray *segs;
    uint8_t flip = 0;
    int fd;

    memset(buf, 0x5a, len);
    segs = g_array_new(false, false, sizeof(PersistSeg));
    {
        PersistSeg s = { .p = buf, .len = len };
        g_array_append_val(segs, s);
    }
    fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    g_assert_cmpint(fd, >=, 0);
    g_assert_true(femu_checkpoint_create(fd, segs, &err));
    g_assert_null(err);
    g_array_free(segs, true);

    /* Flip one byte in the first data chunk (starts at offset 8192). */
    g_assert_cmpint(pread(fd, &flip, 1, 8192 + 123), ==, 1);
    flip ^= 0xff;
    g_assert_cmpint(pwrite(fd, &flip, 1, 8192 + 123), ==, 1);

    g_assert_true(femu_checkpoint_open(&cp, fd, INT64_MAX, &err));
    g_assert_null(err);
    g_assert_false(femu_checkpoint_read(&cp, got, len, 0));
    g_free(cp.map);
    close(fd);
    unlink(path);
}

static void test_staged_retry(void)
{
    const size_t len = 160 * 1024 + 17;
    g_autofree char *path = make_temp_path();
    g_autofree uint8_t *buf = g_malloc(len);
    g_autofree uint8_t *got = g_malloc(len);
    g_autoptr(GArray) segs = g_array_new(false, false, sizeof(PersistSeg));
    FILE *stage = tmpfile();
    FILE *flat = tmpfile();
    PersistSeg seg = { .staged = stage, .len = len };
    FemuCheckpoint cp;
    struct stat before, after;
    Error *err = NULL;
    bool replace = false;
    int fd = open(path, O_RDWR);

    g_assert_nonnull(stage);
    g_assert_nonnull(flat);
    g_assert_cmpint(fd, >=, 0);
    g_array_append_val(segs, seg);
    memset(buf, 0x51, len);
    g_assert_cmpint(qemu_write_full(fileno(stage), buf, len), ==, len);
    g_assert_true(femu_checkpoint_create(fd, segs, &err));
    g_assert_null(err);
    g_assert_cmpint(fstat(fd, &before), ==, 0);
    g_assert_false(femu_checkpoint_open(&cp, fd, 0, &err));
    g_assert_nonnull(strstr(error_get_pretty(err), "persist_incremental=on"));
    g_clear_pointer(&err, error_free);

    /* Fail at the tail, after the first changed chunk has been appended. */
    memset(buf, 0x82, len);
    g_assert_cmpint(ftruncate(fileno(stage), 0), ==, 0);
    g_assert_cmpint(lseek(fileno(stage), 0, SEEK_SET), ==, 0);
    g_assert_cmpint(qemu_write_full(fileno(stage), buf, len - 1), ==, len - 1);
    errno = 0;
    g_assert_false(femu_checkpoint_copy(fileno(flat), stage, len));
    g_assert_cmpint(errno, ==, EIO);
    g_assert_false(femu_checkpoint_update(path, segs, &replace, &err));
    g_assert_nonnull(strstr(error_get_pretty(err), "staged section"));
    g_assert_cmpint(fstat(fd, &after), ==, 0);
    g_assert_cmpint(after.st_size, ==, before.st_size);
    g_clear_pointer(&err, error_free);
    g_assert_true(femu_checkpoint_open(&cp, fd, INT64_MAX, &err));
    g_assert_cmpuint(cp.generation, ==, 1);
    g_assert_true(femu_checkpoint_read(&cp, got, len, 0));
    memset(buf, 0x51, len);
    g_assert_cmpmem(got, len, buf, len);
    g_free(cp.map);

    /* Completing the staged tail permits retry on the original file. */
    memset(buf, 0x82, len);
    g_assert_cmpint(qemu_write_full(fileno(stage), buf, 1), ==, 1);
    g_assert_true(femu_checkpoint_update(path, segs, &replace, &err));
    g_assert_false(replace);
    g_assert_true(femu_checkpoint_open(&cp, fd, INT64_MAX, &err));
    g_assert_cmpuint(cp.generation, ==, 2);
    g_assert_true(femu_checkpoint_read(&cp, got, len, 0));
    g_assert_cmpmem(got, len, buf, len);
    g_free(cp.map);
    fclose(flat);
    fclose(stage);
    close(fd);
    unlink(path);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/femu/checkpoint/dirty-unit-and-sparsity",
                    test_dirty_unit_and_sparsity);
    g_test_add_func("/femu/checkpoint/corrupt-chunk-rejected",
                    test_corrupt_chunk_rejected);
    g_test_add_func("/femu/checkpoint/staged-retry", test_staged_retry);
    return g_test_run();
}
