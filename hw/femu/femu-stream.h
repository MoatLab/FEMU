/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * FemuStateStream v2: unified TLV chunked + CRC-32C state stream format
 * shared across live VMState migration, NVMe TP4159 migration, and FTL
 * snapshot serialization.
 */

#ifndef FEMU_STREAM_H
#define FEMU_STREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FEMU_STREAM_MAGIC      0x46535432U /* "FST2" */
#define FEMU_STREAM_VERSION    2U
#define FEMU_STREAM_MAX_BYTES  (64U * 1024U * 1024U)

typedef enum FemuStreamChunkType {
    FEMU_CHUNK_CTRL_STATE  = 0x0001,
    FEMU_CHUNK_QUEUES      = 0x0002,
    FEMU_CHUNK_FTL_SHARD   = 0x0003,
    FEMU_CHUNK_CXL_STATE   = 0x0004,
    FEMU_CHUNK_END         = 0xFFFF,
} FemuStreamChunkType;

typedef struct FemuStreamHdr {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint32_t nr_chunks;
    uint32_t reserved;
} FemuStreamHdr;

typedef struct FemuStreamChunkHdr {
    uint16_t type;
    uint16_t instance; /* e.g., shard index or namespace ID */
    uint32_t len;
    uint32_t crc32c;
    uint32_t flags;
} FemuStreamChunkHdr;

typedef struct FemuStreamWriter {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
    uint32_t nr_chunks;
} FemuStreamWriter;

/* A caller that owns an immutable file mapping may evict read pages. */
typedef void (*FemuStreamRelease)(void *opaque);

typedef struct FemuStreamReader {
    FemuStreamRelease release;
    void *opaque;
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
    uint32_t       nr_chunks;
    uint32_t       read_chunks;
} FemuStreamReader;

void femu_stream_writer_init(FemuStreamWriter *w);
void femu_stream_writer_destroy(FemuStreamWriter *w);
bool femu_stream_write_chunk(FemuStreamWriter *w, uint16_t type,
                             uint16_t instance, const void *data,
                             size_t len);
uint8_t *femu_stream_writer_finish(FemuStreamWriter *w, size_t *out_len);

bool femu_stream_reader_init_staged(FemuStreamReader *r, const uint8_t *buf,
                                    size_t len, FemuStreamRelease release,
                                    void *opaque);
bool femu_stream_reader_init(FemuStreamReader *r, const uint8_t *buf,
                             size_t len);
bool femu_stream_read_next(FemuStreamReader *r, uint16_t *type,
                           uint16_t *instance, const uint8_t **data,
                           size_t *len);

#endif /* FEMU_STREAM_H */
