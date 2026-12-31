/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef FEMU_CHECKPOINT_H
#define FEMU_CHECKPOINT_H

/* The existing persistence stream, in file order. */
typedef struct PersistSeg {
    const void *p;
    size_t len;
    void *own;
    GByteArray *ba;
    FILE *staged;              /* private, complete FTL bytes instead of p */
    struct ssd *map_ssd;       /* only for in-place dense mapping segments */
    const uint8_t *dirty;
    size_t dirty_unit;
    const struct stat *baseline;
} PersistSeg;

typedef struct FemuCheckpoint {
    int fd;
    off_t size;                 /* logical length, including FTL sections */
    uint64_t generation;
    uint64_t index;
    uint8_t *map;               /* NULL for a flat file */
} FemuCheckpoint;

bool femu_checkpoint_open(FemuCheckpoint *cp, int fd, uint64_t limit,
                          Error **errp);
bool femu_checkpoint_read(FemuCheckpoint *cp, void *buf, size_t len, off_t off);
bool femu_checkpoint_copy(int fd, FILE *staged, size_t len);
GMappedFile *femu_checkpoint_stage(FemuCheckpoint *cp, off_t off, size_t len,
                                   Error **errp);
bool femu_checkpoint_update(const char *path, GArray *segs, bool *replace,
                            Error **errp);
bool femu_checkpoint_create(int fd, GArray *segs, Error **errp);

#endif
