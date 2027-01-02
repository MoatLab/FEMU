/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * QEMU VMState live migration (M0-M2) for FEMU controllers.
 */
#ifndef FEMU_MIGRATE_H
#define FEMU_MIGRATE_H

#include <stdbool.h>
#include <stdint.h>
#include "migration/vmstate.h"

#define FEMU_MIG_MAGIC      0x46454d55U /* "FEMU" */
#define FEMU_MIG_VERSION    2U
#define FEMU_MIG_BATCH_VERSION 3U
#define FEMU_MIG_MAX_Q      65          /* Admin queue (0) + up to 64 I/O Qs */

typedef struct FemuStateHeader {
    uint32_t magic;
    uint32_t version;
    uint64_t config_digest;
    uint64_t feature_mask;
    uint64_t epoch;
    int64_t  model_now_ns;
} FemuStateHeader;

/* Fixed wire order. Never copy the runtime vector pointers. */
#define FEMU_MIG_FEATURES(F, ...) \
    F(arbitration) __VA_ARGS__ \
    F(power_mgmt) __VA_ARGS__ \
    F(temp_thresh) __VA_ARGS__ \
    F(temp_thresh_under) __VA_ARGS__ \
    F(volatile_wc) __VA_ARGS__ \
    F(nr_io_queues) __VA_ARGS__ \
    F(int_coalescing) __VA_ARGS__ \
    F(write_atomicity) __VA_ARGS__ \
    F(async_config) __VA_ARGS__ \
    F(sw_prog_marker)

typedef struct FemuMigFeatures {
#define MIG_FEATURE_FIELD(name) uint32_t name
    FEMU_MIG_FEATURES(MIG_FEATURE_FIELD, ;);
#undef MIG_FEATURE_FIELD
} FemuMigFeatures;

typedef struct FemuMigQueue {
    uint16_t qid;
    uint16_t size;
    uint16_t head;
    uint16_t tail;
    uint16_t peer_or_vec;   /* cqid for SQ, vector for CQ */
    uint8_t  phase_or_prio; /* phase for CQ, arb_prio for SQ */
    uint8_t  flags;         /* bit 0: active, bit 1: irq_enabled */
    uint64_t dma_addr;
    /* Load-only ownership, transferred to the live queue during init. */
    uint64_t *pages;
} FemuMigQueue;

typedef struct FemuCtrl FemuCtrl;

#define FEMU_MIG_ASYNC_EVENTS (1ULL << 3)
#define FEMU_MIG_TRACKING     (1ULL << 4)
extern const VMStateDescription femu_vmstate_tracking;
void femu_mig_capture_tracking(FemuCtrl *n);
void femu_mig_install_tracking(FemuCtrl *n);
void femu_mig_discard_tracking(FemuCtrl *n);

#define FEMU_MIG_MEDIA (1ULL << 5)
#define FEMU_MIG_MEDIA_VERSION 2
#define FEMU_MIG_SANITIZE (1ULL << 6)
#define FEMU_MIG_ERASED   (1ULL << 7)
extern const VMStateDescription femu_vmstate_sanitize;
typedef struct FemuMigMedia FemuMigMedia;
extern const VMStateDescription femu_vmstate_media;
void femu_mig_drop_media(FemuCtrl *n);
bool femu_mig_prepare_media(FemuCtrl *n, Error **errp);
void femu_mig_install_media(FemuCtrl *n);

typedef struct FemuMigEvents FemuMigEvents;
extern const VMStateDescription femu_vmstate;
extern const VMStateDescription femu_vmstate_events;
bool femu_mig_snapshot_events(FemuCtrl *n);
void femu_mig_install_events(FemuCtrl *n);

/* Caller validates the image length against device and host limits. */
void femu_mig_release_pages(void *opaque);
typedef bool FemuMigWriteImage(int fd, void *opaque, uint64_t len,
                               Error **errp);
GMappedFile *femu_mig_stage_image(FemuMigWriteImage *write_image, void *opaque,
                                  uint64_t len, Error **errp);

struct FemuMigrationInfo;
struct FemuMigrationCaps;
struct FemuMigrationInfo *femu_migrate_info(FemuCtrl *n, Error **errp);
struct FemuMigrationInfo *femu_migrate_set_peer(
    FemuCtrl *n, const struct FemuMigrationCaps *peer, Error **errp);
bool femu_mig_layout(FemuCtrl *n, GPtrArray *ftls, uint64_t *digest);
uint64_t femu_migrate_config_digest(FemuCtrl *n);
bool femu_migrate_init(FemuCtrl *n, Error **errp);
void femu_migrate_exit(FemuCtrl *n);

#endif
