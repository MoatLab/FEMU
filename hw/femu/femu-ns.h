/* SPDX-License-Identifier: GPL-2.0-or-later */
/* FEMU NVMe namespace, reservation, and zone descriptors. */

#ifndef FEMU_NS_H
#define FEMU_NS_H

typedef struct Oc12Bbt Oc12Bbt;
typedef struct Oc12Ctrl Oc12Ctrl;

typedef struct NvmeIdNsZoned NvmeIdNsZoned;
typedef struct NvmeZone NvmeZone;

/*
 * A registrant of a namespace (Base 2.3, 8.1.24): a host and its key. With
 * Host Identifier 0 the host is @ctrl until its reset changes @epoch.
 */
typedef struct NvmeRegistrant {
    bool            used;
    bool            ext;            /* 128-bit Host Identifier */
    uint8_t         hostid[16];
    struct FemuCtrl *ctrl;
    uint32_t        epoch;
    uint64_t        key;
} NvmeRegistrant;

typedef struct NvmeResv {
    QemuMutex       lock;
    uint32_t        gen;
    uint32_t        preempt_gen;    /* bumped on Preempt and Abort (racqa=2) */
    uint8_t         rtype;          /* 0: no reservation */
    int             holder;         /* registrant index, -1 for none */
    bool            ptpl;
    uint8_t         mask;           /* feature 82h, a namespace setting */
    int             nr;             /* grows: registrations outlive hosts */
    NvmeRegistrant  *reg;
} NvmeResv;

typedef struct NvmeResvNote {
    uint64_t        lpc;
    uint8_t         type;
    uint32_t        nsid;
} NvmeResvNote;

#define NVME_RESV_NOTES 32
/* RESCAP: PTPL, the six types, and IEKEY as in Base 1.3 and later */
#define NVME_RESCAP_ALL 0xff

typedef struct NvmeNamespace {
    struct FemuCtrl *ctrl;
    NvmeIdNs        id_ns;
    NvmeLBAF        lbaf;
    NvmeRangeType   lba_range[64];
    /*
     * Error Recovery is a namespace-scoped feature, so each namespace keeps
     * its own. Holding one copy on the controller meant a setting made on one
     * namespace was read back on every other.
     */
    uint32_t        err_rec;
    /*
     * Namespace Write Protection (feature 84h, ns_wp=on): set under the
     * BQL, read by the pollers and the FTL thread. Resets and power cuts
     * keep it.
     */
    bool            wp;
    /*
     * Sanitize Namespace (sanitize_ns=on, femu-sanitize-ns.c). nde is the
     * Namespace Data Erased bit: set at creation and by a sanitize, cleared
     * when user data is written. san_busy refuses the namespace's commands
     * while its sanitize runs. Under the BQL, read by the I/O threads.
     */
    bool            nde;
    bool            san_busy;
    uint16_t        san_sstat;      /* SOS of its last operation */
    uint32_t        san_cdw10;
#define NVME_BM_LEAF_SHIFT 19
#define NVME_BM_LEAF_BITS  (1ULL << NVME_BM_LEAF_SHIFT)
#define NVME_BM_LEAF_BYTES (NVME_BM_LEAF_BITS / 8)

    unsigned long   *util;
    unsigned long   *uncorrectable;
    unsigned long   *util_pop;      /* 1 bit per 64 KiB leaf of util */
    uint64_t        util_pop_leaves;
    uint64_t        bitmap_blks;
    /*
     * kpio: the key id of each LBA's data, 0 when deallocated. It changes
     * with the bytes, under the same backend range lock.
     */
    uint64_t        *kpio_kid;
    /* rain_loss: the tracked blocks a media loss marked, a subset */
    unsigned long   *lost;
    uint64_t        lost_errs;      /* reads that failed on a lost block */
    uint64_t        lsi_inc;        /* identity across delete and create */
    uint64_t        lsi_add_ver;    /* steps when a tracked block is added */
    uint64_t        lsi_media_ver;  /* steps on each tracked-block change */
    uint64_t        lsi_nr_unc;     /* tracked blocks; exact when paused */
    /* sdc=on: blocks whose stored data a media fault spoiled */
    unsigned long   *sdc;
    /*
     * Separate LBA metadata, ms bytes per block of the current format, kept
     * apart from the data backend so the data slice and the FTL are unchanged.
     * NULL when the format has none.
     */
    uint8_t         *mdata;
    NvmeResv        *resv;          /* with reservations=on */
    uint64_t        mdata_len;
    /*
     * Held while a block's data and metadata change or are read together, so
     * pollers serving different queues cannot pair one command's data with
     * another's metadata. Set up whenever the controller offers metadata.
     */
    QemuMutex       mdata_lock;
    bool            mdata_lock_init;
    /* host memory this namespace owns; mem_maps: its share of OTHER */
    FemuMemAcct     mem;
    uint64_t        mem_maps;
    /* the charge of the mode state of a zoned or open-channel namespace */
    uint64_t        mem_mode[FEMU_MEM__MAX];
    uint32_t        id;
    bool            attached;
    bool            allocated;
    uint64_t        creation_generation;
    uint64_t        size; /* logical data capacity in bytes */
    uint64_t        extent_size; /* owned backend bytes, including padding */
    uint64_t        ns_blks;
    /*
     * Byte offset of this namespace's slice within the shared backend. Zero for
     * the first namespace, so a single-namespace device addresses the backend
     * exactly as before. Namespaces are packed in order, so slice i starts where
     * slice i-1 ended and no two namespaces alias.
     */
    uint64_t        backend_offset;
    uint64_t        meta_start_offset;
    uint64_t        tbl_dsk_start_offset;
    uint64_t        tbl_entries;
    uint64_t        *tbl;
    Oc12Bbt   **bbtbl;

    bool streams_enabled;
    uint16_t streams_allocated;
    /* Data Placement Directive enabled; it persists across a reset */
    bool dp_enabled;

    void *state;

    NvmeSubsystem *subsys;
    NvmeEnduranceGroup *endgrp;

    struct {
        uint16_t nphs;
        /* reclaim unit handle identifiers indexed by placement handle */
        uint16_t *phs;
        uint16_t phs_cap;       /* entries allocated in @phs */
    } fdp;

    /*
     * Zoned state. A zoned namespace owns its zones, so this lives here rather
     * than on the controller: the zone array, the state lists and the counters
     * all describe one namespace's zones. Unused by a namespace that is not
     * zoned.
     */
    /*
     * Per-namespace emulation mode and its handler table. A controller may run
     * namespaces of different modes, so the command handlers are selected by the
     * namespace the request names rather than by the controller.
     */
    uint8_t         femu_mode;
    uint8_t         csi;
    FemuExtCtrlOps  ext_ops;
    struct ssd      *ssd; /* bbssd FTL for this namespace */
    struct ssd     **ssd_shards; /* sharded FTL instances (ftl_shards > 1) */
    uint32_t         nr_ssd_shards;
    uint32_t         shard_stripe_pgs;
    uint8_t          shard_stripe_shift;
    uint8_t          shard_shift;
    bool            ssd_borrowed; /* @ssd belongs to a linked CXL medium */
    /* @ssd belongs to the first namespace: FDP namespaces share one FTL */
    bool            ssd_shared;

    NvmeIdNsZoned   *id_ns_zoned;
    NvmeZone        *zone_array;
    QTAILQ_HEAD(, NvmeZone) exp_open_zones;
    QTAILQ_HEAD(, NvmeZone) imp_open_zones;
    QTAILQ_HEAD(, NvmeZone) closed_zones;
    QTAILQ_HEAD(, NvmeZone) full_zones;
    uint32_t        num_zones;
    uint64_t        zone_size;
    uint64_t        zone_capacity;
    uint32_t        zone_size_log2;
    uint8_t         *zd_extensions;
    int32_t         nr_open_zones;
    int32_t         nr_active_zones;
    uint32_t        max_active_zones;
    uint32_t        max_open_zones;
    uint32_t        zd_extension_size;
    uint32_t        num_conv_zones; /* leading conventional zones (0 = none) */
    uint32_t        zns_chnls_per_zone; /* channels a zone spans (0 = full width) */
    uint32_t        zns_luns_per_zone;  /* LUNs a zone spans per channel (0 = all) */
    bool            zns_zone_order_lun; /* a zone steps LUNs before channels */
    uint64_t        zrwa_size;   /* ZRWA window in LBAs (0 = ZRWA off) */
    uint64_t        zrwafg_size; /* ZRWA flush granularity in LBAs */
    uint32_t        zrwa_num;    /* zones that may hold a ZRWA at once */
    uint32_t        zrwa_avail;  /* ZRWA resources still free */
    bool            cross_zone_read;
    uint64_t        zone_size_bs;
    uint64_t        zone_cap_bs; /* zone capacity in bytes; 0 = the whole zone */
    struct zns_ssd  *zns;
} NvmeNamespace;

#define TYPE_NVME "femu"
#define FEMU(obj) OBJECT_CHECK(FemuCtrl, (obj), TYPE_NVME)

/* Coperd: OC2.0 */

#endif /* FEMU_NS_H */
