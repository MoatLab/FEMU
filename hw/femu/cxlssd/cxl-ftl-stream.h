/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef FEMU_CXL_FTL_STREAM_H
#define FEMU_CXL_FTL_STREAM_H

#include "../nvme.h"

/* Exactly one backing owner survives until the transfer or restore ends. */
typedef struct CxlFtlImage {
    GByteArray *encoded;
    GMappedFile *staged;
    uint8_t *received;
    const uint8_t *data;
    size_t len;
} CxlFtlImage;

void cxl_ftl_image_clear(CxlFtlImage *image);
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC(CxlFtlImage, cxl_ftl_image_clear)

bool cxl_ftl_seed(struct ssd *ssd, MemoryRegion *ram, bool stage,
                  Error **errp);
bool cxl_ftl_capture(struct ssd *ssd, bool stage, CxlFtlImage *image,
                     Error **errp);
bool cxl_ftl_send_delta(QEMUFile *f, const uint8_t *base,
                        const CxlFtlImage *image, Error **errp);
/* A NULL baseline selects a raw section, including labels and bitmaps. */
bool cxl_receive_section(QEMUFile *f, const uint8_t *base, size_t len,
                     bool stage, CxlFtlImage *image, Error **errp);

#endif
