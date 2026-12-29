/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Unit tests for FemuStateStream v2 (hw/femu/femu-stream.c):
 * multi-chunk roundtrip, zero-length chunks, header validation,
 * truncation detection, and CRC-32C corruption rejection.
 */

#include "qemu/osdep.h"
#include "femu-stream.h"

static void test_stream_roundtrip(void)
{
    static const uint8_t p0[] = "shard-0-payload-0123456789abcdef";
    static const uint8_t p1[] = { 0xde, 0xad, 0xbe, 0xef, 0x42 };
    FemuStreamWriter w;
    FemuStreamReader r;
    uint8_t *buf;
    size_t len = 0;
    uint16_t type = 0, inst = 0;
    const uint8_t *data = NULL;
    size_t clen = 0;

    femu_stream_writer_init(&w);
    g_assert_true(femu_stream_write_chunk(&w, FEMU_CHUNK_FTL_SHARD, 0,
                                          p0, sizeof(p0)));
    g_assert_true(femu_stream_write_chunk(&w, FEMU_CHUNK_CTRL_STATE, 7,
                                          NULL, 0));
    g_assert_true(femu_stream_write_chunk(&w, FEMU_CHUNK_FTL_SHARD, 1,
                                          p1, sizeof(p1)));

    buf = femu_stream_writer_finish(&w, &len);
    g_assert_nonnull(buf);
    g_assert_cmpuint(len, >, sizeof(FemuStreamHdr));

    g_assert_true(femu_stream_reader_init(&r, buf, len));
    g_assert_cmpuint(r.nr_chunks, ==, 3);

    g_assert_true(femu_stream_read_next(&r, &type, &inst, &data, &clen));
    g_assert_cmpuint(type, ==, FEMU_CHUNK_FTL_SHARD);
    g_assert_cmpuint(inst, ==, 0);
    g_assert_cmpuint(clen, ==, sizeof(p0));
    g_assert_cmpmem(data, clen, p0, sizeof(p0));

    g_assert_true(femu_stream_read_next(&r, &type, &inst, &data, &clen));
    g_assert_cmpuint(type, ==, FEMU_CHUNK_CTRL_STATE);
    g_assert_cmpuint(inst, ==, 7);
    g_assert_cmpuint(clen, ==, 0);

    g_assert_true(femu_stream_read_next(&r, &type, &inst, &data, &clen));
    g_assert_cmpuint(type, ==, FEMU_CHUNK_FTL_SHARD);
    g_assert_cmpuint(inst, ==, 1);
    g_assert_cmpuint(clen, ==, sizeof(p1));
    g_assert_cmpmem(data, clen, p1, sizeof(p1));

    /* No further chunks remain. */
    g_assert_false(femu_stream_read_next(&r, &type, &inst, &data, &clen));
    g_free(buf);
}

static void test_stream_corruption_and_truncation(void)
{
    static const uint8_t payload[64] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
    };
    FemuStreamWriter w;
    FemuStreamReader r;
    uint8_t *buf;
    size_t len = 0;

    femu_stream_writer_init(&w);
    g_assert_true(femu_stream_write_chunk(&w, FEMU_CHUNK_FTL_SHARD, 3,
                                          payload, sizeof(payload)));
    buf = femu_stream_writer_finish(&w, &len);
    g_assert_nonnull(buf);

    /* Reject truncated header and truncated payload. */
    g_assert_false(femu_stream_reader_init(&r, buf, sizeof(FemuStreamHdr) - 1));
    g_assert_true(femu_stream_reader_init(&r, buf, len - 1));
    g_assert_false(femu_stream_read_next(&r, NULL, NULL, NULL, NULL));

    /* No unframed bytes may follow the final declared chunk. */
    buf = g_realloc(buf, len + 1);
    buf[len] = 0;
    g_assert_true(femu_stream_reader_init(&r, buf, len + 1));
    g_assert_false(femu_stream_read_next(&r, NULL, NULL, NULL, NULL));

    /* Reject bad magic and bad version. */
    buf[0] ^= 0xff;
    g_assert_false(femu_stream_reader_init(&r, buf, len));
    buf[0] ^= 0xff;
    buf[4] ^= 0x01;
    g_assert_false(femu_stream_reader_init(&r, buf, len));
    buf[4] ^= 0x01;

    /* Reject single-bit payload corruption via CRC-32C. */
    buf[len - 1] ^= 0x01;
    g_assert_true(femu_stream_reader_init(&r, buf, len));
    g_assert_false(femu_stream_read_next(&r, NULL, NULL, NULL, NULL));
    buf[len - 1] ^= 0x01;

    /* Restoring the bit passes again. */
    g_assert_true(femu_stream_reader_init(&r, buf, len));
    g_assert_true(femu_stream_read_next(&r, NULL, NULL, NULL, NULL));
    g_free(buf);
}

static void count_releases(void *opaque)
{
    unsigned *calls = opaque;

    (*calls)++;
}

static void test_stream_staged(void)
{
    const size_t bytes = 2 * 1024 * 1024 + 17;
    g_autofree uint8_t *payload = g_malloc(bytes);
    g_autofree uint8_t *buf = NULL;
    FemuStreamWriter w;
    FemuStreamReader r;
    unsigned calls = 0;
    size_t len;

    for (size_t i = 0; i < bytes; i++) {
        payload[i] = i * 37;
    }
    femu_stream_writer_init(&w);
    g_assert_true(femu_stream_write_chunk(&w, FEMU_CHUNK_FTL_SHARD, 0,
                                          payload, bytes));
    buf = femu_stream_writer_finish(&w, &len);
    g_assert_nonnull(buf);
    g_assert_true(femu_stream_reader_init_staged(&r, buf, len,
                                                 count_releases, &calls));
    g_assert_true(femu_stream_read_next(&r, NULL, NULL, NULL, NULL));
    g_assert_cmpuint(calls, ==, 3);
    buf[len - 1] ^= 1;
    g_assert_true(femu_stream_reader_init_staged(&r, buf, len,
                                                 count_releases, &calls));
    g_assert_false(femu_stream_read_next(&r, NULL, NULL, NULL, NULL));
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/femu/stream/roundtrip", test_stream_roundtrip);
    g_test_add_func("/femu/stream/corruption-and-truncation",
                    test_stream_corruption_and_truncation);
    g_test_add_func("/femu/stream/staged", test_stream_staged);
    return g_test_run();
}
