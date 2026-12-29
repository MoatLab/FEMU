/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * FemuStateStream v2: unified TLV chunked + CRC-32C state stream codec.
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/crc32c.h"
#include "femu-stream.h"

static bool femu_stream_reserve(FemuStreamWriter *w, size_t extra)
{
    size_t need;
    size_t ncap;

    if (extra > FEMU_STREAM_MAX_BYTES ||
        w->len > FEMU_STREAM_MAX_BYTES - extra) {
        return false;
    }
    need = w->len + extra;
    if (need <= w->cap) {
        return true;
    }
    ncap = w->cap ? w->cap : 4096;
    while (ncap < need) {
        ncap = ncap > FEMU_STREAM_MAX_BYTES / 2 ? FEMU_STREAM_MAX_BYTES
                                                : ncap * 2;
    }
    w->buf = g_realloc(w->buf, ncap);
    w->cap = ncap;
    return true;
}

void femu_stream_writer_init(FemuStreamWriter *w)
{
    FemuStreamHdr hdr = {
        .magic = cpu_to_le32(FEMU_STREAM_MAGIC),
        .version = cpu_to_le16(FEMU_STREAM_VERSION),
    };

    memset(w, 0, sizeof(*w));
    if (femu_stream_reserve(w, sizeof(hdr))) {
        memcpy(w->buf, &hdr, sizeof(hdr));
        w->len = sizeof(hdr);
    }
}

void femu_stream_writer_destroy(FemuStreamWriter *w)
{
    g_free(w->buf);
    memset(w, 0, sizeof(*w));
}

bool femu_stream_write_chunk(FemuStreamWriter *w, uint16_t type,
                             uint16_t instance, const void *data,
                             size_t len)
{
    FemuStreamChunkHdr ch;
    uint32_t crc;

    if (!w->buf || len > FEMU_STREAM_MAX_BYTES - sizeof(ch) ||
        (len > 0 && !data)) {
        return false;
    }
    if (!femu_stream_reserve(w, sizeof(ch) + len)) {
        return false;
    }
    crc = len ? crc32c(0xffffffffU, data, len) : 0xffffffffU;
    ch.type = cpu_to_le16(type);
    ch.instance = cpu_to_le16(instance);
    ch.len = cpu_to_le32((uint32_t)len);
    ch.crc32c = cpu_to_le32(crc);
    ch.flags = 0;

    memcpy(w->buf + w->len, &ch, sizeof(ch));
    w->len += sizeof(ch);
    if (len > 0) {
        memcpy(w->buf + w->len, data, len);
        w->len += len;
    }
    w->nr_chunks++;
    return true;
}

uint8_t *femu_stream_writer_finish(FemuStreamWriter *w, size_t *out_len)
{
    FemuStreamHdr hdr;
    uint8_t *ret;

    if (!w->buf || w->len < sizeof(hdr)) {
        return NULL;
    }
    memcpy(&hdr, w->buf, sizeof(hdr));
    hdr.nr_chunks = cpu_to_le32(w->nr_chunks);
    memcpy(w->buf, &hdr, sizeof(hdr));

    ret = w->buf;
    if (out_len) {
        *out_len = w->len;
    }
    memset(w, 0, sizeof(*w));
    return ret;
}

bool femu_stream_reader_init(FemuStreamReader *r, const uint8_t *buf,
                             size_t len)
{
    return femu_stream_reader_init_staged(r, buf, len, NULL, NULL);
}

bool femu_stream_reader_init_staged(FemuStreamReader *r, const uint8_t *buf,
                                    size_t len, FemuStreamRelease release,
                                    void *opaque)
{
    FemuStreamHdr hdr;

    memset(r, 0, sizeof(*r));
    if (!buf || len < sizeof(hdr) ||
        len > (release ? UINT32_MAX : FEMU_STREAM_MAX_BYTES)) {
        return false;
    }
    memcpy(&hdr, buf, sizeof(hdr));
    if (le32_to_cpu(hdr.magic) != FEMU_STREAM_MAGIC ||
        le16_to_cpu(hdr.version) != FEMU_STREAM_VERSION) {
        return false;
    }
    r->release = release;
    r->opaque = opaque;
    r->buf = buf;
    r->len = len;
    r->pos = sizeof(hdr);
    r->nr_chunks = le32_to_cpu(hdr.nr_chunks);
    r->read_chunks = 0;
    return true;
}

bool femu_stream_read_next(FemuStreamReader *r, uint16_t *type,
                           uint16_t *instance, const uint8_t **data,
                           size_t *len)
{
    FemuStreamChunkHdr ch;
    uint32_t clen;
    uint32_t expected_crc;
    uint32_t actual_crc;

    if (!r->buf || r->read_chunks >= r->nr_chunks) {
        return false;
    }
    if (r->len - r->pos < sizeof(ch)) {
        return false;
    }
    memcpy(&ch, r->buf + r->pos, sizeof(ch));
    r->pos += sizeof(ch);

    clen = le32_to_cpu(ch.len);
    if (r->len - r->pos < clen ||
        (r->read_chunks + 1 == r->nr_chunks && r->len - r->pos != clen)) {
        return false;
    }
    expected_crc = le32_to_cpu(ch.crc32c);
    actual_crc = UINT32_MAX;
    for (size_t off = 0; off < clen; ) {
        size_t n = r->release ? MIN(clen - off, 1024 * 1024) : clen;

        actual_crc = crc32c(off ? ~actual_crc : UINT32_MAX,
                            r->buf + r->pos + off, n);
        off += n;
        if (r->release) {
            r->release(r->opaque);
        }
    }
    if (actual_crc != expected_crc) {
        return false;
    }

    if (type) {
        *type = le16_to_cpu(ch.type);
    }
    if (instance) {
        *instance = le16_to_cpu(ch.instance);
    }
    if (data) {
        *data = r->buf + r->pos;
    }
    if (len) {
        *len = clen;
    }
    r->pos += clen;
    r->read_chunks++;
    return true;
}
