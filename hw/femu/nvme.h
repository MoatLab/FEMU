#ifndef __FEMU_NVME_H
#define __FEMU_NVME_H

#include "qemu/osdep.h"
#include "qemu/uuid.h"
#include "qemu/units.h"
#include "qemu/cutils.h"
#include "qemu/memalign.h"
#include "qemu/seqlock.h"
#include "qemu/notify.h"
#include "hw/pci/msix.h"
#include "hw/pci/msi.h"
#include "hw/virtio/vhost.h"
#include "qapi/error.h"
#include "hw/core/qdev-properties.h"
#include "system/spdm-socket.h"
#include "femu-freeze.h"
#include "femu-mem.h"
#include "system/kvm.h"
#include "system/memory.h"
#include "hw/block/block.h"

#include "hw/core/registerfields.h"

#include "backend/dram.h"
#include "inc/rte_ring.h"
#include "inc/pqueue.h"
#include "inc/cpl-queue.h"
#include "inc/femu-model.h"
#include "inc/femu-dram.h"
#include "nand/nand.h"
#include "femu-ext-ops.h"
#include "femu-migrate.h"
#include "femu-nvme-mig.h"

typedef struct FemuCtrl FemuCtrl;
typedef struct FemuSaveJob FemuSaveJob;
typedef struct NvmeNamespace NvmeNamespace;

/* ========== FDP (Flexible Data Placement) Constants ========== */

#define TYPE_NVME_BUS "nvme-bus"
OBJECT_DECLARE_SIMPLE_TYPE(NvmeBus, NVME_BUS)

typedef struct NvmeBus {
    BusState parent_bus;
} NvmeBus;

#define TYPE_NVME_SUBSYS "femu-subsys"
#define NVME_SUBSYS(obj) \
    OBJECT_CHECK(NvmeSubsystem, (obj), TYPE_NVME_SUBSYS)
#define SUBSYS_SLOT_RSVD    (void *)0xFFFF
#define NVME_MAX_CONTROLLERS 256
#define NVME_MAX_NAMESPACES  256

/*
 * x-fuzz-control: an admin command with this CDW15 writes one byte past a
 * buffer of FEMU_FUZZ_CONTROL_LEN bytes, for the generic fuzzer control.
 */
#define FEMU_FUZZ_CONTROL_KEY 0x3cc3a55a
/* the key as CDW15 holds it in memory, little endian */
#define FEMU_FUZZ_CONTROL_KEY_BYTES { 0x5a, 0xa5, 0xc3, 0x3c }
#define FEMU_FUZZ_CONTROL_LEN 16

#define NVME_FDP_MAX_EVENTS 63
#define NVME_FDP_MAXPIDS    128
/* entries in one placement handle list (NVM Command Set 1.2, Figure 125) */
#define NVME_FDP_MAX_PHS    128
#define FDP_EVT_MAX         0xff
#define NVME_FDP_MAX_NS_RUHS 32u
/* reclaim groups: at most the dies of a device, and 7 bits of a PID */
#define NVME_FDP_MAX_NRG    128u
/* handles whose descriptors fit the 16-bit size of a log 20h descriptor */
#define NVME_FDP_MAX_NRUH   16366u
#define FDPVSS              0
#define NVME_DEFAULT_RU_SIZE (96 * MiB)

/* ========== FDP Directive Types ========== */

enum NvmeDirectiveTypes {
    NVME_DIRECTIVE_IDENTIFY       = 0x0,
    NVME_DIRECTIVE_DATA_PLACEMENT = 0x2,
};

/* ========== FDP Wire-Format Structs (NVMe Spec) ========== */

typedef struct QEMU_PACKED NvmeFdpConfsHdr {
    uint16_t num_confs;
    uint8_t  version;
    uint8_t  rsvd3;
    uint32_t size;
    uint8_t  rsvd8[8];
} NvmeFdpConfsHdr;

REG8(FDPA, 0x0)
    FIELD(FDPA, RGIF, 0, 4)
    FIELD(FDPA, VWC, 4, 1)
    FIELD(FDPA, VALID, 7, 1);

typedef struct QEMU_PACKED NvmeFdpDescrHdr {
    uint16_t descr_size;
    uint8_t  fdpa;
    uint8_t  vss;
    uint32_t nrg;
    uint16_t nruh;
    uint16_t maxpids;
    uint32_t nnss;
    uint64_t runs;
    uint32_t erutl;
    uint8_t  rsvd28[36];
} NvmeFdpDescrHdr;

enum NvmeRuhType {
    NVME_RUHT_INITIALLY_ISOLATED = 1,
    NVME_RUHT_PERSISTENTLY_ISOLATED = 2,
};

typedef struct QEMU_PACKED NvmeRuhDescr {
    uint8_t ruht;
    uint8_t rsvd1[3];
} NvmeRuhDescr;

typedef struct QEMU_PACKED NvmeRuhuLog {
    uint16_t nruh;
    uint8_t  rsvd2[6];
} NvmeRuhuLog;

enum NvmeRuhAttributes {
    NVME_RUHA_UNUSED = 0,
    NVME_RUHA_HOST = 1,
    NVME_RUHA_CTRL = 2,
};

/*
 * One per handle in the Reclaim Unit Handle Usage log: the attributes byte
 * and nothing else. The per-handle byte counters stay in NvmeRuHandle.
 */
typedef struct QEMU_PACKED NvmeRuhuDescr {
    uint8_t ruha;
    uint8_t rsvd1[7];
} NvmeRuhuDescr;

typedef struct QEMU_PACKED NvmeFdpStatsLog {
    uint64_t hbmw[2];
    uint64_t mbmw[2];
    uint64_t mbe[2];
    uint8_t  rsvd48[16];
} NvmeFdpStatsLog;

typedef struct QEMU_PACKED NvmeFdpEventsLog {
    uint32_t num_events;
    uint8_t  rsvd4[60];
} NvmeFdpEventsLog;

enum NvmeFdpEventType {
    FDP_EVT_RU_NOT_FULLY_WRITTEN   = 0x0,
    FDP_EVT_RU_ATL_EXCEEDED        = 0x1,
    FDP_EVT_CTRL_RESET_RUH         = 0x2,
    FDP_EVT_INVALID_PID            = 0x3,
    FDP_EVT_MEDIA_REALLOC          = 0x80,
    FDP_EVT_RUH_IMPLICIT_RU_CHANGE = 0x81,
};

enum NvmeFdpEventFlags {
    FDPEF_PIV   = 1 << 0,
    FDPEF_NSIDV = 1 << 1,
    FDPEF_LV    = 1 << 2,
};

enum NvmeIdCtrlCtratt {
    NVME_CTRATT_NSETS   = 1 <<  2,
    NVME_CTRATT_ENDGRPS = 1 <<  4,
    NVME_CTRATT_PLM     = 1 <<  5,   /* Predictable Latency Mode */
    NVME_CTRATT_UUIDL   = 1 <<  9,
    NVME_CTRATT_ELBAS   = 1 << 15,
    NVME_CTRATT_FDPS    = 1 << 19,
    NVME_CTRATT_PLS     = 1 << 20,   /* Power Limit Support */
    NVME_CTRATT_PMS     = 1 << 21,   /* Power Measurement Support */
};

typedef struct QEMU_PACKED NvmeFdpEvent {
    uint8_t  type;
    uint8_t  flags;
    uint16_t pid;
    uint64_t timestamp;
    uint32_t nsid;
    uint64_t type_specific[2];
    uint16_t rgid;
    uint16_t ruhid;     /* one byte, 34, until Base 2.3 widened it */
    uint8_t  rsvd36[4];
    uint64_t vendor[3];
} NvmeFdpEvent;

/* Event Type Specific field of Media Reallocated (NVM Command Set 1.2) */
typedef struct QEMU_PACKED NvmeFdpEventRealloc {
    uint8_t  sef;
    uint8_t  rsvd1;
    uint16_t nlbam;
    uint64_t lba;
    uint8_t  rsvd12[4];
} NvmeFdpEventRealloc;

enum {
    FDP_REALLOC_LBAV = 1 << 0,
};

typedef struct QEMU_PACKED NvmeFdpEventDescr {
    uint8_t evt;
    uint8_t evta;
} NvmeFdpEventDescr;

REG32(FEAT_FDP, 0x0)
    FIELD(FEAT_FDP, FDPE, 0, 1)
    FIELD(FEAT_FDP, CONF_NDX, 8, 8);

REG32(NVME_IOMS, 0x0)
    FIELD(NVME_IOMS, MO, 0, 8)
    FIELD(NVME_IOMS, MOS, 16, 16);

enum NvmeIomsMo {
    NVME_IOMS_MO_NOP        = 0x0,
    NVME_IOMS_MO_RUH_UPDATE = 0x1,
};

REG32(NVME_IOMR, 0x0)
    FIELD(NVME_IOMR, MO, 0, 8)
    FIELD(NVME_IOMR, MOS, 16, 16);

enum NvmeIomrMo {
    NVME_IOMR_MO_NOP        = 0x0,
    NVME_IOMR_MO_RUH_STATUS = 0x1,
};

/* ========== FDP Runtime State Structs ========== */

typedef struct NvmeFdpEventBuffer {
    NvmeFdpEvent     events[NVME_FDP_MAX_EVENTS];
    unsigned int     nelems;
    unsigned int     start;
    unsigned int     next;
} NvmeFdpEventBuffer;

#ifndef FEMU_NVME_RECLAIM_UNIT_DEFINED
#define FEMU_NVME_RECLAIM_UNIT_DEFINED
typedef struct NvmeReclaimUnit {
    uint64_t ruamw;
} NvmeReclaimUnit;
#endif

typedef struct NvmeRuHandle {
    uint8_t  ruht;
    uint8_t  ruha;
    uint64_t event_filter;
    uint8_t  lbafi;
    /*
     * Block size of the namespaces that use the handle, which RUAMW counts
     * in. Namespaces that share a handle share the format (NVM 1.2, 5.2.21).
     */
    uint8_t  lbads;
    uint64_t ruamw;
    /* reclaim units indexed by reclaim group */
    NvmeReclaimUnit **rus;
    uint64_t hbmw;
    uint64_t mbmw;
    uint64_t mbe;
} NvmeRuHandle;

typedef struct NvmeEnduranceGroup {
    uint8_t event_conf;

    struct {
        NvmeFdpEventBuffer host_events, ctrl_events;
        /*
         * Held across every append to either ring and across the log read: a
         * poller, the FTL thread and the admin path all reach them.
         */
        QemuMutex events_lock;
        /*
         * Held while the byte counters below change and while they are
         * read: the FTL thread, the pollers of NoSSD namespaces and the
         * admin path reach them. NoSSD also keeps the RUAMW of its units
         * under it.
         */
        QemuMutex stats_lock;
        /* the group a NoSSD write without placement takes next */
        uint16_t rg_next;

        uint16_t nruh;
        uint16_t nrg;
        uint8_t  rgif;
        uint64_t runs;
        uint64_t nru;

        /* 128-bit, low half first, as log 22h reports them (Figure 293) */
        uint64_t hbmw[2];
        uint64_t mbmw[2];
        uint64_t mbe[2];

        bool enabled;

        NvmeRuHandle *ruhs;
        NvmeReclaimUnit **rus;
    } fdp;
} NvmeEnduranceGroup;

typedef struct QEMU_PACKED NvmeEndGrpLog {
    uint8_t  critical_warning;
    uint8_t  egfeat;            /* bit 0: rotational media (EGRMEDIA) */
    uint8_t  rsvd;
    uint8_t  avail_spare;
    uint8_t  avail_spare_thres;
    uint8_t  percet_used;
    uint8_t  rsvd1[26];
    uint64_t end_estimate[2];
    uint64_t data_units_read[2];
    uint64_t data_units_written[2];
    uint64_t media_units_written[2];
    uint64_t host_read_commands[2];
    uint64_t host_write_commands[2];
    uint64_t media_integrity_errors[2];
    uint64_t no_err_info_log_entries[2];
    uint8_t rsvd2[352];
} NvmeEndGrpLog;

typedef struct NvmeSanitizeState {
    uint16_t sstat;
    uint32_t cdw10;
    uint32_t cdw11;                 /* OVRPAT of the running operation */
    bool     active;                /* in progress (sanitize_ms > 0) */
    int64_t  start_ms;              /* realtime clock */
} NvmeSanitizeState;

typedef struct NvmeSubsystem {
    DeviceState parent_obj;
    NvmeBus     bus;
    uint8_t     subnqn[256];
    char        *serial;

    FemuCtrl           *ctrls[NVME_MAX_CONTROLLERS];
    NvmeNamespace      *namespaces[NVME_MAX_NAMESPACES + 1];
    NvmeEnduranceGroup endgrp;
    FemuMemAcct        mem;     /* the FDP reclaim units and handles */
    uint64_t           fdp_mem; /* the part of @mem setup_fdp charged */
    uint64_t           mem_limit;   /* startup limit in bytes; 0 is off */
    uint64_t           mem_taken;   /* bytes realize took */
    bool ns_mgmt;
    FemuCtrl *storage;
    NvmeSanitizeState sanitize;
    QemuMutex ns_lock;
    bool ns_lock_init;
    bool ns_release_pending;
    bool ns_paused;
    bool ns_resume[NVME_MAX_CONTROLLERS];

    struct {
        char *nqn;
        bool rotational;    /* endurance group 1 is rotational media */

        struct {
            bool     enabled;
            uint64_t runs;
            uint16_t nruh;
            uint32_t nrg;
            uint64_t nru;
            uint32_t isolation_mode;
        } fdp;
    } params;
} NvmeSubsystem;

/*
 * The temperature thresholds Identify reports. OCP 2.7 fixes them at 77 C
 * and 85 C (TTHROTTLE-9, TTHROTTLE-10).
 */
#define NVME_OCP_WCTEMP     0x15e
#define NVME_OCP_CCTEMP     0x166
/*
 * C9h after a Controller Level Reset: Error Reporting AENs on (GDAEC-2),
 * Media Ready AENs off (GDAEC-3).
 */
#define NVME_OCP_AEN_DEFAULT    0x1
/*
 * OCP 2.7 section 13: one A or B choice for each of DP-CFG-1 to DP-CFG-13.
 * The default picks what FEMU meets: B for the 512-byte factory sector
 * size (1), no Basic Management (4), C2h disabled (6), no in-band
 * Lockdown (11) and no CBh (13); A elsewhere.
 */
#define NVME_OCP_PROFILE_LEN        13
#define NVME_OCP_PROFILE_DEFAULT    "BAABABAAAABAB"

/* the A or B choice of DP-CFG-@cfg (1 to 13) */
static inline char nvme_ocp_choice(const char *profile, int cfg)
{
    return (profile ? profile : NVME_OCP_PROFILE_DEFAULT)[cfg - 1];
}

static inline bool nvme_subsys_rotational(NvmeSubsystem *subsys)
{
    return subsys && subsys->params.rotational;
}

typedef struct QEMU_PACKED NvmeRuhStatus {
    uint8_t  rsvd0[14];
    uint16_t nruhsd;
} NvmeRuhStatus;

typedef struct QEMU_PACKED NvmeRuhStatusDescr {
    uint16_t pid;
    uint16_t ruhid;
    uint32_t earutr;
    uint64_t ruamw;
    uint8_t  rsvd16[16];
} NvmeRuhStatusDescr;

/*
 * The most reclaim units a subsystem may be configured with. A device cannot
 * have more than it has lines, and a block index in an address is sixteen bits.
 */
#define NVME_FDP_MAX_NRU (1u << 16)

/* FDP event filter shift table */
static const uint8_t nvme_fdp_evf_shifts[FDP_EVT_MAX] = {
    /* Host events */
    [FDP_EVT_RU_NOT_FULLY_WRITTEN]   = 0,
    [FDP_EVT_RU_ATL_EXCEEDED]        = 1,
    [FDP_EVT_CTRL_RESET_RUH]         = 2,
    [FDP_EVT_INVALID_PID]            = 3,
    /* CTRL events */
    [FDP_EVT_MEDIA_REALLOC]          = 32,
    [FDP_EVT_RUH_IMPLICIT_RU_CHANGE] = 33,
};

/*
 * The event types this controller has. The shift table above is indexed by the
 * type and is sparse -- the types are not consecutive -- so every index it does
 * not name reads as the shift of event zero. Walking the whole range therefore
 * reported types that do not exist and let a host turn off event zero by
 * naming one of them, so both directions walk this list instead.
 */
static const uint8_t nvme_fdp_events_supported[] = {
    FDP_EVT_RU_NOT_FULLY_WRITTEN,
    FDP_EVT_RU_ATL_EXCEEDED,
    FDP_EVT_CTRL_RESET_RUH,
    FDP_EVT_INVALID_PID,
    FDP_EVT_MEDIA_REALLOC,
    FDP_EVT_RUH_IMPLICIT_RU_CHANGE,
};

static inline bool nvme_fdp_event_supported(uint8_t evt)
{
    int i;

    for (i = 0; i < (int)ARRAY_SIZE(nvme_fdp_events_supported); i++) {
        if (nvme_fdp_events_supported[i] == evt) {
            return true;
        }
    }

    return false;
}

static inline void nvme_fdp_stat_inc(uint64_t *a, uint64_t b)
{
    uint64_t ret = *a + b;
    *a = ret < *a ? UINT64_MAX : ret;
}

/* add @b to the 128-bit count @a; it stays at the 128-bit maximum (Fig 293) */
static inline void nvme_fdp_stat_add128(uint64_t a[2], uint64_t b)
{
    uint64_t lo = a[0] + b;

    if (lo < a[0]) {
        if (a[1] == UINT64_MAX) {
            a[0] = UINT64_MAX;
            return;
        }
        a[1]++;
    }
    a[0] = lo;
}

/*
 * Add @b to counter @a of endurance group @eg. The two halves change
 * together under the lock that the readers take.
 */
static inline void nvme_fdp_eg_add(NvmeEnduranceGroup *eg, uint64_t a[2],
                                   uint64_t b)
{
    qemu_mutex_lock(&eg->fdp.stats_lock);
    nvme_fdp_stat_add128(a, b);
    qemu_mutex_unlock(&eg->fdp.stats_lock);
}

/* ========== Subsystem helpers ========== */

int femu_subsys_register_ctrl(FemuCtrl *n);
void femu_subsys_unregister_ctrl(NvmeSubsystem *subsys, FemuCtrl *n);

static inline FemuCtrl *nvme_subsys_ctrl(NvmeSubsystem *subsys,
                                         uint32_t cntlid)
{
    if (!subsys || cntlid >= NVME_MAX_CONTROLLERS) {
        return NULL;
    }

    if (subsys->ctrls[cntlid] == SUBSYS_SLOT_RSVD) {
        return NULL;
    }

    return subsys->ctrls[cntlid];
}

static inline NvmeNamespace *nvme_subsys_ns(NvmeSubsystem *subsys,
                                            uint32_t nsid)
{
    if (!subsys || !nsid || nsid > NVME_MAX_NAMESPACES) {
        return NULL;
    }

    return subsys->namespaces[nsid];
}

/* ========== End FDP definitions ========== */

#define NVME_ID_NS_LBADS(ns)                                                  \
    ((ns)->id_ns.lbaf[NVME_ID_NS_FLBAS_INDEX((ns)->id_ns.flbas)].lbads)

#define NVME_ID_NS_LBADS_BYTES(ns) (1 << NVME_ID_NS_LBADS(ns))

#define NVME_ID_NS_MS(ns)                                                     \
    le16_to_cpu(                                                              \
        ((ns)->id_ns.lbaf[NVME_ID_NS_FLBAS_INDEX((ns)->id_ns.flbas)].ms)      \
    )

#define NVME_ID_NS_LBAF_DS(ns, lba_index) (ns->id_ns.lbaf[lba_index].lbads)
#define NVME_ID_NS_LBAF_MS(ns, lba_index) (ns->id_ns.lbaf[lba_index].ms)

#include "inc/nvme-spec.h"

static inline void nvme_check_size(void)
{
    nvme_spec_check_size();
    QEMU_BUILD_BUG_ON(sizeof(NvmeFdpConfsHdr) != 16);
    QEMU_BUILD_BUG_ON(sizeof(NvmeFdpDescrHdr) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeRuhDescr) != 4);
    QEMU_BUILD_BUG_ON(sizeof(NvmeRuhuLog) != 8);
    QEMU_BUILD_BUG_ON(sizeof(NvmeRuhuDescr) != 8);
    QEMU_BUILD_BUG_ON(sizeof(NvmeFdpStatsLog) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeFdpEventsLog) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeFdpEvent) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeFdpEventRealloc) != 16);
    QEMU_BUILD_BUG_ON(sizeof(NvmeFdpEventDescr) != 2);
    QEMU_BUILD_BUG_ON(sizeof(NvmeRuhStatus) != 16);
    QEMU_BUILD_BUG_ON(sizeof(NvmeRuhStatusDescr) != 32);
}

#include "femu-req.h"
#include "femu-ns.h"
#include "femu-ctrl.h"

#define TYPE_FEMU_CXL_SSD "femu-cxl-ssd"

/*
 * Set by the CXL SSD when it is built in, so the NVMe side needs no link-time
 * dependency on it. Only a controller with a cxl_ssd link calls these.
 */
typedef struct FemuCxlNvmeOps {
    /* Validate the medium and lend its backend and FTL to @n. */
    bool (*prepare)(FemuCtrl *n, Error **errp);
    /* Start serving @ns; cannot fail. */
    void (*attach)(FemuCtrl *n, NvmeNamespace *ns);
    /* Undo prepare and attach once the controller's threads are stopped. */
    void (*detach)(FemuCtrl *n);
    uint64_t (*ftl)(FemuCtrl *n, NvmeNamespace *ns, NvmeRequest *req);
    void (*flip)(FemuCtrl *n, int64_t cdw10);
} FemuCxlNvmeOps;

extern const FemuCxlNvmeOps *femu_cxl_nvme_ops;

typedef struct FemuHostTotals {
    __uint128_t rd_bytes, wr_bytes, rd_cmds, wr_cmds;
} FemuHostTotals;

/* Sum the poller shards before rounding to the reporting interface's units. */
static inline FemuHostTotals femu_host_totals(FemuCtrl *n)
{
    FemuHostTotals t = { 0 };

    for (uint32_t p = 1; n->poller_ctr && p <= n->nr_pollers; p++) {
        FemuPollerCtr *c = &n->poller_ctr[p];

        t.rd_cmds += qatomic_read(&c->nr_host_rd_cmds);
        t.wr_cmds += qatomic_read(&c->nr_host_wr_cmds);
        t.rd_bytes += qatomic_read(&c->nr_host_rd_bytes);
        t.wr_bytes += qatomic_read(&c->nr_host_wr_bytes);
    }
    return t;
}

static inline uint64_t femu_cq_full_total(FemuCtrl *n)
{
    uint64_t total = 0;

    for (uint32_t p = 1; n->poller_ctr && p <= n->nr_pollers; p++) {
        total += qatomic_read(&n->poller_ctr[p].nr_cq_full);
    }
    return total;
}

typedef struct NvmePollerThreadArgument {
    FemuCtrl        *n;
    int             index;
    uint32_t        sq_base; /* first bit of this shard in sq_live */
    uint32_t        sq_ids; /* lowest and highest live SQIDs, zero if empty */
} NvmePollerThreadArgument;

typedef struct NvmeDifTuple {
    uint16_t guard_tag;
    uint16_t app_tag;
    uint32_t ref_tag;
} NvmeDifTuple;

#define SQ_POLLING_PERIOD_NS	(5000)
#define CQ_POLLING_PERIOD_NS	(5000)
/* Caller must stop processing and retire references before removal. */
bool nvme_ns_mgmt_supported(FemuCtrl *n);
bool nvme_ns_mgmt_cmds(FemuCtrl *n);
bool nvme_can_sanitize(FemuCtrl *n);
bool nvme_fid_supported(FemuCtrl *n, uint8_t fid);
uint64_t nvme_ns_nuse(FemuCtrl *n, NvmeNamespace *ns);
void femu_ocp_lat_init(FemuCtrl *n);
void femu_fw_init(FemuCtrl *n);
void femu_fw_exit(FemuCtrl *n);
bool femu_fw_reset(FemuCtrl *n);
uint16_t femu_fw_download(FemuCtrl *n, NvmeCmd *cmd);
uint16_t femu_fw_commit(FemuCtrl *n, NvmeCmd *cmd);
void femu_fw_log_commit(FemuCtrl *n, NvmeCmd *cmd, uint16_t status);
uint8_t femu_fw_afi(FemuCtrl *n);
void femu_fw_frs(FemuCtrl *n, uint8_t slot, char *frs);
bool femu_fw_pending(FemuCtrl *n);
void femu_ocp_lat_power_cycle(FemuCtrl *n);
void femu_ocp_lat_host_ts(FemuCtrl *n, uint64_t value);
int64_t nvme_timestamp_now_ms(FemuCtrl *n);
void femu_ocp_lat_note(FemuCtrl *n, NvmeRequest *req, int64_t post);
uint16_t femu_ocp_lat_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                          uint64_t off);
uint16_t femu_ocp_lat_set(FemuCtrl *n, NvmeCmd *cmd);
uint16_t femu_ocp_inj_set(FemuCtrl *n, NvmeCmd *cmd);
uint16_t femu_ocp_inj_get(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe,
                          bool current);
void nvme_ocp_val_init(FemuCtrl *n);
void nvme_ocp_val_reset(FemuCtrl *n);

/*
 * The capability registry (nvme-caps.c). Each returns the Commands Supported
 * and Effects or LID Supported and Effects entry for one identifier, zero
 * when it is not handled.
 */
bool nvme_vf_admin_allowed(uint8_t opc);
uint32_t nvme_admin_effects(FemuCtrl *n, uint8_t opc);
uint32_t nvme_io_effects(FemuCtrl *n, uint8_t csi, uint8_t opc);
uint32_t nvme_ns_io_effects(FemuCtrl *n, NvmeNamespace *ns, uint8_t opc);
uint32_t nvme_log_support(FemuCtrl *n, uint8_t csi, uint8_t lid);
uint8_t nvme_log_csi(FemuCtrl *n, uint8_t csi);
void nvme_caps_id_ctrl(FemuCtrl *n, NvmeIdCtrl *id);
void nvme_ns_common_identify(FemuCtrl *n, NvmeIdNs *id);
void nvme_ns_destroy(FemuCtrl *n, NvmeNamespace *ns);
int nvme_ns_create(FemuCtrl *n, uint32_t nsid, uint64_t nsze, uint8_t flbas,
                   uint8_t mode, bool attached, Error **errp);

static inline bool nvme_nsid_valid(FemuCtrl *n, uint32_t nsid)
{
    return nsid && (nsid == NVME_NSID_BROADCAST || nsid <= n->namespace_limit);
}

static inline NvmeNamespace *nvme_ns_allocated(FemuCtrl *n, uint32_t nsid)
{
    if (unlikely(n->sriov_vf_nsid && n->sriov_vf_nsid != nsid)) {
        return NULL;
    }
    if (!n->namespaces || !nsid || nsid > n->namespace_limit ||
        !n->namespaces[nsid - 1].allocated) {
        return NULL;
    }
    return &n->namespaces[nsid - 1];
}

static inline bool nvme_ns_shared(FemuCtrl *n)
{
    return n->subsys && n->subsys->ns_mgmt;
}

static inline bool nvme_ns_attached(FemuCtrl *n, NvmeNamespace *ns)
{
    return nvme_ns_shared(n) ? test_bit(ns->id - 1, n->attached_ns) :
                               ns->attached;
}

static inline NvmeNamespace *nvme_ns(FemuCtrl *n, uint32_t nsid)
{
    NvmeNamespace *ns = nvme_ns_allocated(n, nsid);

    return ns && nvme_ns_attached(n, ns) ? ns : NULL;
}

/* Translate a contiguous guest range and optionally cache its RAM slot. */
static inline uint8_t *hiops_gpa_hva(const FemuCtrl *n, uint64_t gpa,
                                     uint64_t len, uint8_t *hint)
{
    for (int i = 0; i < n->hiops_nram; i++) {
        const struct HiopsRamEnt *e = &n->hiops_ram[i];

        if (gpa >= e->gpa_base && len <= e->size &&
            gpa - e->gpa_base <= e->size - len) {
            if (hint) {
                *hint = i;
            }
            return e->hva_base + (gpa - e->gpa_base);
        }
    }
    return NULL;
}

/* Return the poller that owns this I/O SQ in the strided sweep. */
static inline int nvme_sq_poller(FemuCtrl *n, const NvmeSQueue *sq)
{
    return 1 + (sq->sqid - 1) % n->nr_pollers;
}

#define FEMU_MAX_INF_REQS       (65536)

/* stage_ns: namespaces with their own stage sets, and the classes */
#define FEMU_STAGE_NS           8

/* the stage set of poller @p for namespace @nsid (1-based) and @cls */
static inline FemuStageSet *nvme_stage_ns_set(FemuCtrl *n, int p,
                                              uint32_t nsid, int cls)
{
    return &n->stage_ns_sets[((size_t)p * FEMU_STAGE_NS + nsid - 1) *
                             FEMU_STAGE_CLASSES + cls];
}

enum {
    FEMU_OCSSD_MODE = 0,
    FEMU_BBSSD_MODE = 1,
    FEMU_NOSSD_MODE = 2,
    FEMU_ZNSSD_MODE = 3,
    FEMU_CSD_MODE = 4,
    FEMU_KVSSD_MODE = 5,
    FEMU_SMARTSSD_MODE,
    FEMU_NR_MODES,
};

enum {
    OCSSD12 = 0x1,
    OCSSD20 = 0x2,
};

enum OC20AdminCommands {
    OC20_ADM_CMD_IDENTIFY       = 0xe2,
    OC20_ADM_CMD_SET_LOG_PAGE   = 0xc1,
};

static inline bool OCSSD(FemuCtrl *n)
{
    return (n->femu_mode == FEMU_OCSSD_MODE);
}

/* Metadata bytes per block in the namespace's current format. */
static inline uint16_t nvme_ns_ms(NvmeNamespace *ns)
{
    return le16_to_cpu(
        ns->id_ns.lbaf[NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas)].ms);
}

static inline bool NS_OCSSD(NvmeNamespace *ns)
{
    return (ns->femu_mode == FEMU_OCSSD_MODE);
}

/*
 * Turn the Host Memory Buffer off. The epoch rises first, so an FTL thread
 * that sees the buffer off also sees the new epoch and takes the mapping
 * changes made under it back before its next translation page lookup.
 */
static inline void femu_hmb_off(FemuCtrl *n)
{
    if (qatomic_read(&n->hmb_active)) {
        qatomic_inc(&n->hmb_epoch);
        qatomic_set(&n->hmb_active, false);
    }
}

static inline bool NS_BBSSD(NvmeNamespace *ns)
{
    return (ns->femu_mode == FEMU_BBSSD_MODE);
}

static inline bool NS_NOSSD(NvmeNamespace *ns)
{
    return (ns->femu_mode == FEMU_NOSSD_MODE);
}

static inline bool NS_ZNSSD(NvmeNamespace *ns)
{
    return (ns->femu_mode == FEMU_ZNSSD_MODE);
}

static inline bool NS_KVSSD(NvmeNamespace *ns)
{
    return (ns->femu_mode == FEMU_KVSSD_MODE);
}

/*
 * The block namespace of a CSD controller. Its memory and compute namespaces
 * run the CSD handlers too, but they have no FTL and no backend slice.
 */
static inline bool NS_CSD(NvmeNamespace *ns)
{
    return ns->femu_mode == FEMU_CSD_MODE && ns->csi == NVME_CSI_NVM;
}

static inline bool NS_SLM(NvmeNamespace *ns)
{
    return ns->csi == NVME_CSI_SLM;
}

static inline bool NS_CP(NvmeNamespace *ns)
{
    return ns->csi == NVME_CSI_CP;
}

static inline bool BBSSD(FemuCtrl *n)
{
    return (n->femu_mode == FEMU_BBSSD_MODE);
}

static inline bool NOSSD(FemuCtrl *n)
{
    return (n->femu_mode == FEMU_NOSSD_MODE);
}

static inline bool ZNSSD(FemuCtrl *n)
{
    return (n->femu_mode == FEMU_ZNSSD_MODE);
}

static inline bool KVSSD(FemuCtrl *n)
{
    return (n->femu_mode == FEMU_KVSSD_MODE);
}

static inline bool CSD(FemuCtrl *n)
{
    return (n->femu_mode == FEMU_CSD_MODE);
}

/* a CSD controller with a memory namespace (SLM 1.2) */
static inline bool CSD_SLM(FemuCtrl *n)
{
    return CSD(n) && n->csd_params.slm_size_mb;
}

/* a CSD controller with a compute namespace (CP 1.2) */
static inline bool CSD_CP(FemuCtrl *n)
{
    return CSD(n) && n->csd_params.cp;
}

/*
 * Now, in ns, on the clock that times the device. With csd_pause the guest
 * stops while a program runs, and this clock stops with it; without it, the
 * host clock. femu_io_now() is the clock of the I/O path, which a test may
 * move to the virtual clock with test_oc12_clock.
 */
static inline int64_t femu_dev_now(FemuCtrl *n)
{
    if (unlikely(n->replay_clock)) {
        int64_t done = qatomic_read(&n->replay_done);

        return MAX(done, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    }
    if (n->csd_params.pause) {
        return femu_freeze_now();
    }
    return qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
}

static inline bool femu_io_exact_clock(const FemuCtrl *n)
{
    return unlikely(n->replay_clock || n->test_oc12_clock ||
                    n->csd_params.pause);
}

static inline int64_t femu_io_now(FemuCtrl *n)
{
    if (unlikely(n->replay_clock)) {
        return femu_dev_now(n);
    }
    if (n->csd_params.pause) {
        return femu_freeze_now();
    }
    return qemu_clock_get_ns(n->test_oc12_clock ? QEMU_CLOCK_VIRTUAL :
                                                QEMU_CLOCK_REALTIME);
}

/*
 * The time a CQE was written, for io_trace, the OCP latency monitor and
 * io_stages: read once, right after the write, and only when one is on.
 */
static inline void femu_note_cqe_time(FemuCtrl *n, NvmeRequest *req)
{
    if (unlikely(qatomic_read(&n->iotrace_on) || n->ocp || n->stage_sets)) {
        /* Serial replay may have advanced the next arrival after CQ DMA. */
        req->t_cqe = unlikely(n->replay_clock) ? req->expire_time :
                     femu_io_now(n);
    }
}

/* Tracking may DMA to a guest queue. Release media locks first. */
static inline void nvme_track_dirty(FemuCtrl *n, NvmeNamespace *ns,
                                    uint64_t slba, uint32_t nlb)
{
    /*
     * A VF borrows PF namespace IDs and media. Only the PF owns the
     * guest migration interface, including the queue's PCI DMA context.
     */
    FemuCtrl *owner = n->sriov_pf ? n->sriov_pf : n;

    if (unlikely(qatomic_read(&owner->nvme_mig.udmq_active)) && nlb) {
        femu_nvme_mig_record_write(owner, ns->id, slba, nlb);
    }
}

/* Deallocation-state tracking (TRIM / Write Zeroes / DULBE) from nvme-util.c */
void nvme_store_with_metadata(NvmeNamespace *ns, uint64_t slba, uint32_t nlb,
                              const uint8_t *data, const uint8_t *meta);
void nvme_mark_written(NvmeNamespace *ns, uint64_t slba, uint32_t nlb);
#define FEMU_ZERO_WRITTEN   (1u << 0)
#define FEMU_ZERO_CLEAR_LSI (1u << 1)
void nvme_zero_range(FemuCtrl *n, NvmeNamespace *ns, uint64_t slba,
                     uint32_t nlb, unsigned flags);
void nvme_zero_range_kid(FemuCtrl *n, NvmeNamespace *ns, uint64_t slba,
                         uint32_t nlb, unsigned flags, uint64_t kid);
void nvme_mark_uncorrectable(NvmeNamespace *ns, uint64_t slba, uint32_t nlb);
void nvme_deallocate_range(FemuCtrl *n, NvmeNamespace *ns, uint64_t slba,
                           uint32_t nlb);
uint16_t nvme_check_dulbe(FemuCtrl *n, NvmeNamespace *ns, uint64_t slba,
                          uint64_t elba);

/* Basic NVMe Queue Pair operation APIs from nvme-util.c */
int nvme_check_sqid(FemuCtrl *n, uint16_t sqid);
int nvme_check_cqid(FemuCtrl *n, uint16_t cqid);
void nvme_inc_cq_tail(NvmeCQueue *cq);
void nvme_write_cqe(FemuCtrl *n, NvmeCQueue *cq, const NvmeCqe *cqe);
uint64_t nvme_timestamp(FemuCtrl *n);
void nvme_smart_fill(FemuCtrl *n, NvmeSmartLog *smart);

/*
 * Time powered on, in ms, on the monotonic clock: every power-on count and
 * the 24-hour snapshot use it, so a change to the host's wall clock moves
 * none of them.
 */
static inline int64_t nvme_power_on_ms(FemuCtrl *n)
{
    return qemu_clock_get_ms(QEMU_CLOCK_REALTIME) - n->power_on_ms;
}

typedef struct FemuPel FemuPel;
bool femu_pel_init(FemuCtrl *n, Error **errp);
uint64_t femu_persist_digest(FemuCtrl *n, bool aging);
bool femu_persist_init(FemuCtrl *n, Error **errp);
void femu_persist_quiesce(FemuCtrl *n);
bool femu_iotrace_init(FemuCtrl *n, Error **errp);
char *femu_persist_resolve(const char *file, const char *owner, Error **errp);
char *femu_path_resolve(const char *file);
int femu_persist_open_read(const char *path);
int femu_persist_lock_output(const char *path, const char *owner, Error **errp);
bool femu_persist_write_blob(const char *path, const void *data, size_t size,
                             Error **errp);
bool femu_path_in_use(FemuCtrl *self, const char *path, bool traces_only);
bool femu_save_path_busy(const char *path);
void femu_save_job_exit(FemuCtrl *n);
void femu_save_hold_set(FemuCtrl *n, bool hold);
bool femu_inode_in_use(FemuCtrl *self, const struct stat *st,
                       bool traces_only);
void femu_iotrace_note(FemuCtrl *n, NvmeRequest *req, int64_t now);
void femu_iotrace_exit(FemuCtrl *n);
bool femu_events_init(FemuCtrl *n, Error **errp);
void femu_events_start(FemuCtrl *n);
void femu_events_qmp_start(FemuCtrl *n, Error **errp);
void femu_events_qmp_stop(FemuCtrl *n, Error **errp);
void femu_events_cancel(FemuCtrl *n);
void femu_events_free(FemuCtrl *n);
/* what the FTL thread does with a command after femu_fsched_step() */
enum {
    FEMU_FS_STEP_RUN,       /* run it */
    FEMU_FS_STEP_POST,      /* run it, then call femu_fsched_post() */
    FEMU_FS_STEP_PARK,      /* cfs or power-loss holds it: run nothing more */
};
int femu_fsched_step(FemuCtrl *n, NvmeRequest *req);
void femu_fsched_post(FemuCtrl *n, NvmeRequest *req, bool report);
void femu_fsched_hang(FemuCtrl *n, int poller, NvmeRequest *req);
void femu_fsched_reclaim(FemuCtrl *n, NvmeSQueue *sq, uint8_t why);
struct FemuFsCut;
struct FemuFsCut *femu_fsched_cut_begin(FemuCtrl *n, bool at_cmd);
void femu_fsched_cut_end(FemuCtrl *n, struct FemuFsCut *cut);
void femu_wbf_mark(FemuCtrl *n, uint16_t fslot, bool marked);
uint8_t femu_wbf_mode(FemuCtrl *n, uint16_t fslot);
void femu_wbf_unmark(FemuCtrl *n, uint16_t fslot, NvmeRequest *req,
                     uint32_t nsid, uint64_t page_slba);
void femu_wbf_fail(FemuCtrl *n, uint16_t fslot, NvmeNamespace *ns,
                   uint64_t page_slba, uint32_t lbas, uint64_t mask,
                   uint32_t lost, uint64_t first_lost);
bool femu_wbf_pending(FemuCtrl *n, uint32_t nsid);
void femu_wbf_posted(FemuCtrl *n, NvmeRequest *req);
void femu_wbf_dropped(FemuCtrl *n, NvmeRequest *req);
void femu_wbf_admin_begin(FemuCtrl *n);
uint16_t femu_wbf_admin_end(FemuCtrl *n, const NvmeCmd *cmd, uint16_t status);
void femu_wbf_reset(FemuCtrl *n);
void femu_wbf_cut(FemuCtrl *n, bool start);
void femu_events_add_test_props(Object *obj);
bool femu_events_installed(FemuCtrl *n);
struct FemuEventSched;
struct FemuFsched;
void femu_iotrace_abort(FemuCtrl *n);
void femu_iotrace_add_props(Object *obj);
void femu_persist_exit(FemuCtrl *n);
void femu_persist_abort(FemuCtrl *n);
bool femu_persist_checkpoint(FemuCtrl *n, const char *file, bool background,
                             Error **errp);
void femu_pel_exit(FemuCtrl *n);
void femu_pel_reset(FemuCtrl *n);
void femu_pel_power_loss(FemuCtrl *n);
void femu_pel_set_feature(FemuCtrl *n, const NvmeCmd *cmd,
                          const void *buffer, uint16_t len);
void femu_pel_log(FemuCtrl *n, uint8_t et, uint8_t etr, const void *data,
                  uint16_t len);
void femu_pel_warning(FemuCtrl *n, uint8_t warning);
void femu_pel_temp_warning(FemuCtrl *n, bool on);
void femu_pel_wear_warning(FemuCtrl *n, uint8_t bits);
void femu_pel_plp_warning(FemuCtrl *n, uint8_t bits);
struct NandMedia;
void femu_reload_nand(FemuCtrl *n, const char *file, Error **errp);
void zns_refresh_profile(NvmeNamespace *ns);
void femu_nand_environment(FemuCtrl *n, struct NandMedia *media);
bool femu_thermal_check(FemuCtrl *n, Error **errp);
double femu_retention_factor(FemuCtrl *n, uint64_t now, uint64_t span);
void femu_thermal_start(FemuCtrl *n);
void femu_throttle_eval(FemuCtrl *n);
/* controller-initiated telemetry reasons; the SMART bits keep their values */
#define FEMU_TEL_SPARE          (1u << 0)
#define FEMU_TEL_TEMPERATURE    (1u << 1)
#define FEMU_TEL_RELIABILITY    (1u << 2)
#define FEMU_TEL_READ_ONLY      (1u << 3)
#define FEMU_TEL_PROTECTION     (1u << 8)
#define FEMU_TEL_TEST           (1u << 9)
void femu_tel_capture(FemuCtrl *n, uint32_t reasons);
void femu_tel_temp_edge(FemuCtrl *n);
/* femu-power.c */
bool femu_power_check(FemuCtrl *n, Error **errp);
void femu_power_id(FemuCtrl *n, NvmeIdCtrl *id);
void femu_actuator_set(FemuCtrl *n);
void femu_power_busy(FemuCtrl *n, int64_t end);
void femu_power_broker_init(FemuCtrl *n);
uint64_t femu_power_broker_charge(FemuCtrl *n, int64_t finish_ns,
                                  uint64_t op_nj);
int64_t femu_power_io(FemuCtrl *n, int64_t now);
void femu_power_set(FemuCtrl *n, uint8_t ps);
uint16_t femu_pl_set(FemuCtrl *n, uint32_t dw13, bool save);
uint32_t femu_pl_get(FemuCtrl *n, uint8_t sel);
uint32_t femu_power_get(FemuCtrl *n);
uint16_t femu_apst_set(FemuCtrl *n, NvmeCmd *cmd);
uint16_t femu_apst_get(FemuCtrl *n, NvmeCmd *cmd, bool dflt, uint32_t *res);
void femu_power_reset(FemuCtrl *n);
/* nvme-ana.c */
bool nvme_ana_check_props(FemuCtrl *n, Error **errp);

/* one namespace's coverage in a log 0Eh page (nvme-lsi.c) */
typedef struct FemuLsiRun {
    uint64_t slba;
    uint64_t nlb;
} FemuLsiRun;

typedef struct FemuLsiCov {
    uint64_t    inc;        /* namespace incarnation; 0: not listed */
    uint64_t    add_ver;    /* add_ver at the capture */
    uint32_t    nsid;
    uint32_t    nruns;
    uint32_t    boff;       /* in a page: where its descriptors start */
    uint8_t     lbads;
    bool        sentinel;   /* listed with FFFFFFFFh descriptors */
    FemuLsiRun  *runs;
} FemuLsiCov;

typedef struct FemuLsiPage {
    uint8_t     *buf;
    uint32_t    len;
    uint32_t    ncov;
    uint64_t    gen;
    FemuLsiCov  *cov;
} FemuLsiPage;

uint64_t femu_lsi_incarnation(void);
void femu_lsi_changed(NvmeNamespace *ns, uint64_t added, uint64_t gone);
void femu_lsi_mark(NvmeNamespace *ns, uint64_t slba, uint64_t nlb);
void femu_lsi_clear(NvmeNamespace *ns, uint64_t slba, uint64_t nlb);
void femu_lost_clear(NvmeNamespace *ns, uint64_t slba, uint64_t nlb);
void femu_lsi_zeroed(NvmeNamespace *ns);
void femu_lsi_loaded(NvmeNamespace *ns);
void femu_lsi_restore(NvmeNamespace *ns, uint64_t lba, bool on,
                      uint64_t *added, uint64_t *gone);
void femu_lsi_ns_gone(FemuCtrl *n, NvmeNamespace *ns);
void femu_lsi_wu_stop(NvmeNamespace *ns);
void femu_lsi_eval(FemuCtrl *n);
bool femu_lsi_is_alert(NvmeAsyncEvent *e);
bool femu_lsi_post(FemuCtrl *n);
void femu_lsi_room(FemuCtrl *n);
void femu_lsi_start(FemuCtrl *n);
GByteArray *femu_lsi_save(FemuCtrl *n);
uint64_t femu_lsi_save_max(FemuCtrl *n);
bool femu_lsi_load(FemuCtrl *n, const uint8_t *p, size_t len, Error **errp);
void femu_lsi_config(FemuCtrl *n, uint32_t old);
void femu_lsi_component(FemuCtrl *n, NvmeNamespace *ns);
void femu_lsi_topology(void);
void femu_lsi_add_props(Object *obj);
void femu_lsi_free_cov(FemuCtrl *n, FemuLsiCov *r);
uint16_t femu_lsi_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                      uint64_t off, bool rae);
void femu_lsi_init(FemuCtrl *n);
void femu_lsi_reset(FemuCtrl *n);
void femu_lsi_exit(FemuCtrl *n);
void nvme_ana_id(FemuCtrl *n, NvmeIdCtrl *id);
void nvme_ana_ns(FemuCtrl *n, NvmeNamespace *ns);
uint16_t nvme_ana_io_check(FemuCtrl *n, NvmeNamespace *ns);
uint16_t nvme_ana_admin_check(FemuCtrl *n, uint8_t opcode, uint32_t nsid);
void nvme_ana_ns_change(FemuCtrl *n, uint32_t nsid);
uint16_t nvme_ana_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len, uint64_t off,
                      bool rae);
void nvme_ana_reset(FemuCtrl *n);
void nvme_ana_add_props(Object *obj);
/* nvme-resv.c */
bool nvme_resv_opcode(uint8_t opc);
bool nvme_resv_ns(FemuCtrl *n, NvmeNamespace *ns);
bool nvme_resv_fid(uint8_t fid);
uint16_t nvme_resv_io(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd);
uint16_t nvme_resv_check(FemuCtrl *n, NvmeNamespace *ns, bool write);
uint16_t nvme_resv_cmd_check(FemuCtrl *n, NvmeNamespace *ns, uint8_t opc);
uint16_t nvme_resv_admin_check(FemuCtrl *n, NvmeCmd *cmd);
uint16_t nvme_resv_get_feature(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
uint16_t nvme_resv_set_feature(FemuCtrl *n, NvmeCmd *cmd);
uint16_t nvme_resv_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len, uint64_t off,
                       bool rae);
void nvme_resv_ns_clear(NvmeNamespace *ns);
void nvme_resv_ctrl_reset(FemuCtrl *n);
void nvme_resv_power_loss(FemuCtrl *n);
bool nvme_resv_check_props(FemuCtrl *n, Error **errp);
bool nvme_sanitize_busy(FemuCtrl *n);
void nvme_sanitize_timer_cb(void *opaque);
void nvme_resv_realize(FemuCtrl *n);
void nvme_resv_exit(FemuCtrl *n);
uint64_t nvme_resv_max_len(FemuCtrl *n);
bool nvme_resv_save(FemuCtrl *n, GByteArray **section, Error **errp);
bool nvme_resv_load(FemuCtrl *n, const uint8_t *buf, size_t len, Error **errp);
uint64_t zns_persist_max_len(FemuCtrl *n);
bool zns_persist_save(FemuCtrl *n,
                      bool (*emit)(void *, const uint8_t *, size_t),
                      void *opaque);
bool zns_persist_load(FemuCtrl *n, const uint8_t *buf, size_t len,
                      Error **errp);
bool femu_hctm_supported(FemuCtrl *n);
void femu_thermal_stop(FemuCtrl *n);
bool femu_pmeas_check(FemuCtrl *n, Error **errp);
bool femu_wp_check(FemuCtrl *n, Error **errp);
/* the one NVM Set of plm=on, and the defaults of its window limits */
#define FEMU_PLM_NVMSETID   1
#define FEMU_PLM_DTWIN_MS       1000
#define FEMU_PLM_DTWIN_READS    1048576
#define FEMU_PLM_NDWIN_MS       1000
/* the GC horizon of an NDWIN, and the longest hold of a Set 14h DTWIN */
#define FEMU_PLM_NDWIN_GC_US    1000
#define FEMU_PLM_NDWIN_GC_MAX   1000000
#define FEMU_PLM_HOLD_CAP_MS    30000
bool femu_plm_check(FemuCtrl *n, Error **errp);
bool femu_plm_init(FemuCtrl *n, Error **errp);
uint16_t femu_plm_nvmset_list(FemuCtrl *n, NvmeCmd *cmd);
uint16_t femu_plm_get_feature(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
uint16_t femu_plm_set_feature(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
uint16_t femu_plm_set_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                          uint64_t off, bool rae);
uint16_t femu_plm_event_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                            uint64_t off, bool rae);
void femu_plm_event(FemuCtrl *n, uint32_t etyp);
void femu_plm_publish(FemuCtrl *n);
void femu_plm_stats(FemuCtrl *n, FemuStatsLog *log);
void femu_plm_count(FemuCtrl *n, NvmeRequest *req);
void femu_plm_step(FemuCtrl *n);
void femu_plm_excursion(FemuCtrl *n);
bool femu_plm_idle_due(FemuCtrl *n);
void femu_plm_reset(FemuCtrl *n);
void femu_plm_format(FemuCtrl *n);
void femu_plm_drop(FemuCtrl *n);
bool femu_plm_abort(FemuCtrl *n, uint16_t cid);
void femu_plm_timer_cb(void *opaque);
void femu_plm_add_props(Object *obj);
bool femu_sanns_check(FemuCtrl *n, Error **errp);
bool femu_sanns_busy(FemuCtrl *n);
uint16_t femu_sanns_cmd(FemuCtrl *n, NvmeCmd *cmd);
bool femu_cancel_check(FemuCtrl *n, Error **errp);
#define FEMU_FUSE_FIRST     1
#define FEMU_FUSE_SECOND    2
#define FEMU_FUSED_MAX      16
bool femu_fused_check(FemuCtrl *n, Error **errp);
uint16_t femu_fused_check_cmd(FemuCtrl *n, NvmeCmd *cmd, NvmeNamespace **nsp);
uint16_t femu_fused_stage(FemuCtrl *n, NvmeRequest *c, NvmeRequest *w);
int64_t femu_fused_run(FemuCtrl *n, NvmeRequest *c, bool ftl);
NvmeRequest *femu_fused_drop(FemuCtrl *n, NvmeRequest *c);
int femu_fused_retire(FemuCtrl *n, NvmeNamespace *ns, uint16_t status);
void nvme_stages_note(FemuCtrl *n, int index_poller, NvmeRequest *req,
                      int64_t post);
uint64_t nvme_media_payload(const NvmeRequest *req);
void nvme_book_write_ingress(FemuCtrl *n, NvmeRequest *req);
void nvme_submit_resources_book(FemuCtrl *n, NvmeRequest *req,
                                const NvmeCmd *cmd);
void nvme_complete_resources_book(FemuCtrl *n, int index_poller,
                                  NvmeRequest *req);
void nvme_account_host_io(FemuCtrl *n, int index, const NvmeRequest *req);
void femu_fused_account(FemuCtrl *n, int index_poller, NvmeRequest *w);
void femu_fused_log(FemuCtrl *n, NvmeRequest *req);
bool femu_spdm_check(FemuCtrl *n, Error **errp);
bool femu_spdm_init(FemuCtrl *n, uint16_t offset, Error **errp);
void femu_spdm_exit(FemuCtrl *n);
void femu_spdm_reset(FemuCtrl *n);
void femu_spdm_ctrl_reset(FemuCtrl *n);

/* NVMe-MI over the in-band tunnel (nvme-mi.c) */
typedef enum FemuMiEvent {
    FEMU_MI_NAC,
    FEMU_MI_FA,
    FEMU_MI_TCIDA,
} FemuMiEvent;
bool femu_mi_check(FemuCtrl *n, Error **errp);
void femu_mi_init(FemuCtrl *n);
void femu_mi_exit(FemuCtrl *n);
void femu_mi_note(FemuCtrl *t);
void femu_mi_latch_all(FemuCtrl *n, FemuMiEvent what);
void femu_mi_latch(FemuCtrl *t, FemuMiEvent what);
void femu_mi_ctrl_reset(FemuCtrl *r, bool fw_new);
uint16_t femu_mi_admin(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
uint32_t femu_mi_effects(FemuCtrl *n, uint8_t opc);
bool femu_spdm_nvme(const FemuCtrl *n);
uint16_t femu_spdm_nvme_send(FemuCtrl *n, uint16_t spsp, const uint8_t *data,
                             uint32_t len);
uint16_t femu_spdm_nvme_recv(FemuCtrl *n, uint16_t spsp, uint32_t al,
                             const uint8_t **data, uint32_t *len);
bool femu_spdm_read_config(FemuCtrl *n, uint32_t addr, int len,
                           uint32_t *val);
void femu_spdm_write_config(FemuCtrl *n, uint32_t addr, uint32_t val,
                            int len);
void femu_cancel_init(FemuCtrl *n);
void femu_cancel_exit(FemuCtrl *n);
uint16_t femu_cancel_cmd(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req);
int64_t femu_durable_deadline(FemuCtrl *n);
/*
 * durable_at_done: a change of LBAs with no program is durable at once;
 * every pending before-image of the pages takes it (ftl-durable.c).
 */
enum {
    FEMU_DURABLE_DEALLOC,       /* DSM: zero, unallocated, keep uncorrectable */
    FEMU_DURABLE_ZEROES_DEAC,   /* Write Zeroes with DEAC: zero, unallocated */
    FEMU_DURABLE_UNCOR,         /* Write Uncorrectable: allocated, bad */
};
void bbssd_durable_patch(NvmeNamespace *ns, uint64_t slba, uint32_t nlb,
                         int how);
void femu_vwc_timer_cb(void *opaque);
void femu_vwc_drop(FemuCtrl *n);
/* femu-plp.c: power-loss protection (plp) */
bool femu_plp_ok(FemuCtrl *n);
bool femu_plp_init(FemuCtrl *n, Error **errp);
void femu_plp_add_props(Object *obj);
/* femu-sdc.c: silent data corruption faults (sdc) and e2e_check */
enum {
    FEMU_SDC_FLIP       = 1,
    FEMU_SDC_LOST       = 2,
    FEMU_SDC_MISDIRECT  = 3,
};
bool femu_sdc_init(FemuCtrl *n, Error **errp);
bool femu_sdc_ns_alloc(NvmeNamespace *ns, uint64_t blks);
void nvme_ns_mem_maps(NvmeNamespace *ns, uint64_t blks);
void nvme_ns_mem_mode(NvmeNamespace *ns, const uint64_t now[FEMU_MEM__MAX]);
void femu_sdc_clear(NvmeNamespace *ns, uint64_t slba, uint64_t nlb);
void femu_lost_read(NvmeNamespace *ns, uint64_t slba, uint64_t elba);
bool femu_lba_bad(NvmeNamespace *ns, uint64_t slba, uint64_t elba,
                  uint64_t *bad);
int femu_sdc_fault(NvmeNamespace *ns, const NvmeRequest *req, uint64_t slba,
                   uint64_t elba, uint64_t *flip_lba);
void femu_sdc_add_props(Object *obj);
void femu_plp_enable(FemuCtrl *n);
void femu_plp_restart(FemuCtrl *n);
void femu_plp_cut(FemuCtrl *n);
void femu_power_cut(FemuCtrl *n, bool at_cmd);
void femu_cancel_fetched(FemuCtrl *n, NvmeRequest *req);
void femu_cancel_drop_sq(FemuCtrl *n, NvmeSQueue *sq);
void femu_cancel_retire_ns(FemuCtrl *n, NvmeNamespace *ns, uint16_t status);
uint32_t femu_cancel_cpl_count(FemuCtrl *n);
void femu_sanns_finish(FemuCtrl *n);
void femu_sanns_log(FemuCtrl *n, NvmeNamespace *ns, uint8_t *log);
void femu_sanns_subsys_done(FemuCtrl *n, uint32_t cdw10, uint16_t sos);
bool femu_wp(NvmeNamespace *ns);
uint16_t femu_wp_io(NvmeNamespace *ns, NvmeCmd *cmd, bool *noop);
uint16_t femu_wp_set(FemuCtrl *n, uint32_t nsid, uint32_t dw11);
uint32_t femu_wp_get(FemuCtrl *n, uint32_t nsid);
uint16_t femu_wp_scope(FemuCtrl *n, uint32_t nsid);
void femu_pmeas_start(FemuCtrl *n);
void femu_pmeas_stop(FemuCtrl *n);
uint16_t femu_pmeas_set(FemuCtrl *n, uint32_t dw11, uint32_t *result);
uint32_t femu_pmeas_get(FemuCtrl *n);
uint16_t femu_pmeas_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                        uint64_t off);
bool femu_temp_condition(FemuCtrl *n);
void femu_temp_eval(FemuCtrl *n);
void femu_pel_media_error(FemuCtrl *n, const NvmeCqe *cqe);
uint16_t femu_pel_get_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                          uint64_t off);
void nvme_timestamp_set(FemuCtrl *n, uint64_t value, uint8_t origin);
uint32_t nvme_cq_read_head(NvmeCQueue *cq);
bool nvme_cq_may_be_full(NvmeCQueue *cq);
void nvme_update_cq_eventidx(NvmeCQueue *cq);
void nvme_arm_cq_eventidx(NvmeCQueue *cq);
uint8_t nvme_cq_full(NvmeCQueue *cq);

typedef enum FemuPollSleepState {
    FEMU_POLL_ACTIVE = 0,
    FEMU_POLL_ARMING = 1,
    FEMU_POLL_PARKED = 2,
    FEMU_POLL_QUIESCED = 3,
} FemuPollSleepState;

typedef struct FemuPollSleep {
    QemuMutex lock;
    QemuCond  cond;
    uint32_t  state;
    uint32_t  wake_gen;
    uint32_t  topo_gen;
    uint64_t  parks;
    uint64_t  wakes;
    uint64_t  aborted_arms;
} QEMU_ALIGNED(64) FemuPollSleep;

void femu_poll_sleep_init(FemuPollSleep *ps);
void femu_poll_sleep_destroy(FemuPollSleep *ps);
void femu_poll_wake(FemuPollSleep *ps, bool bump_topo);
void femu_poll_wait(FemuPollSleep *ps, uint32_t seen_gen, int64_t timeout_ns);
void nvme_wake_poller(FemuCtrl *n, int index);
void nvme_wake_poller_for_sq(FemuCtrl *n, uint32_t qid);
void nvme_wake_all_pollers(FemuCtrl *n, bool bump_topo);
void femu_wake_ftl(FemuCtrl *n, bool bump_topo);
bool femu_ftl_try_inline(FemuCtrl *n, int poller, NvmeRequest *req);
void femu_domain_pause_others(FemuCtrl *n);
void femu_domain_resume_others(FemuCtrl *n);
void femu_wake_ftl_slot(FemuCtrl *n, unsigned slot, bool bump_topo);
void nvme_wake_all_workers(FemuCtrl *n, bool bump_topo);
/*
 * A PF reserves array slots for flexible resources at realize. Keep its
 * thread count tied to the configured queues across allocation and FLR.
 * Extra queues use the same round-robin ownership as private queues.
 */
static inline uint32_t femu_poller_count(const FemuCtrl *n)
{
    uint32_t queues = n->sriov_private_io ?
                      n->sriov_private_io : n->nr_io_queues;

    if (!n->multipoller_enabled || !queues) {
        return 1;
    }
    return 1 + (queues - 1) / MAX(1u, n->poller_ratio);
}

void nvme_prepare_dataplane(FemuCtrl *n);
void nvme_start_dataplane(FemuCtrl *n);
void hiops_rammap_build(FemuCtrl *n);
void hiops_rammap_teardown(FemuCtrl *n);
void nvme_wrr_reset(FemuCtrl *n);
bool nvme_defer_start(FemuCtrl *n);
bool nvme_pause_pollers(FemuCtrl *n);
bool nvme_pause_by(FemuCtrl *n, int64_t deadline, bool *resume);
uint32_t nvme_freeze_begin(FemuCtrl *n);
bool nvme_freeze_wait(FemuCtrl *n, uint32_t seq, bool completions,
                      int64_t deadline);
bool nvme_freeze_drain(FemuCtrl *n, int64_t deadline, bool *resume,
                       Error **errp);
uint32_t femu_ftl_hold_put(FemuCtrl *n, uint32_t hold);
void nvme_thaw(FemuCtrl *n);
void nvme_ns_refresh_fdp(NvmeNamespace *ns);
void nvme_ns_refresh_hints(FemuCtrl *n, NvmeNamespace *ns);
int nvme_streams_open(NvmeNamespace *ns, NvmeCmd *cmd);
char *nvme_streams_test(Object *obj, Error **errp);
void nvme_streams_release(NvmeNamespace *ns, bool resources);
uint16_t nvme_directive(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);

/* FDP on: the controller supports the Data Placement Directive */
static inline bool nvme_fdp_directive(FemuCtrl *n)
{
    return n->subsys && n->subsys->endgrp.fdp.enabled;
}

/*
 * With Data Placement enabled, an I/O command may name no directive or Data
 * Placement; any other type is unsupported or disabled (Base 2.3 8.1.9.1).
 */
static inline bool nvme_dp_dtype_invalid(NvmeNamespace *ns, uint8_t dtype)
{
    return ns->dp_enabled && dtype && dtype != NVME_DIRECTIVE_DATA_PLACEMENT;
}
void nvme_resume_pollers(FemuCtrl *n, bool was_started);
void nvme_clear_ctrl(FemuCtrl *n, bool shutdown, uint8_t why);
bool nvme_take_abort(NvmeSQueue *sq, uint16_t cid);
uint32_t nvme_take_mark(NvmeSQueue *sq, uint16_t cid);
void nvme_mark_ns_queued(FemuCtrl *n, uint32_t nsid);
/* A prepared mapping belongs to the caller until installed. */
typedef struct NvmeQueueMemory {
    uint64_t addr;
    void *hva;
    dma_addr_t len;
    uint64_t *pages;
    DMADirection direction;
} NvmeQueueMemory;

typedef struct NvmeDoorbellMemory {
    NvmeQueueMemory shadow;
    NvmeQueueMemory event;
} NvmeDoorbellMemory;

bool nvme_map_queue_memory(FemuCtrl *n, NvmeQueueMemory *mem, uint64_t addr,
                           dma_addr_t len, DMADirection direction);
void nvme_drop_queue_memory(FemuCtrl *n, NvmeQueueMemory *mem);
void nvme_install_sq(NvmeSQueue *sq, FemuCtrl *n, NvmeQueueMemory *mem,
                     uint16_t sqid, uint16_t cqid, uint16_t size,
                     enum NvmeQueueFlags prio);
void nvme_install_cq(NvmeCQueue *cq, FemuCtrl *n, NvmeQueueMemory *mem,
                     uint16_t cqid, uint16_t vector, uint16_t size,
                     uint16_t irq_enabled);
bool nvme_prepare_dbbuf(FemuCtrl *n, NvmeDoorbellMemory *mem,
                         uint64_t dbs_addr, uint64_t eis_addr,
                         uint32_t page_size);
void nvme_install_dbbuf(FemuCtrl *n, NvmeDoorbellMemory *mem, bool seed);
void nvme_bind_sq_dbbuf(FemuCtrl *n, NvmeSQueue *sq, bool seed);
void nvme_bind_cq_dbbuf(FemuCtrl *n, NvmeCQueue *cq, bool seed);
void nvme_unmap_dbbuf(FemuCtrl *n);
uint16_t nvme_init_sq(NvmeSQueue *sq, FemuCtrl *n, uint64_t dma_addr, uint16_t
                      sqid, uint16_t cqid, uint16_t size, enum NvmeQueueFlags
                      prio, int contig);
void femu_rate_start(FemuCtrl *n);
void femu_rate_stop(FemuCtrl *n);
void femu_rate_withdraw(FemuCtrl *n, uint16_t sqid);
void femu_rate_forget_ns(FemuCtrl *n, NvmeNamespace *ns);
bool femu_rate_waiting(FemuCtrl *n, NvmeSQueue *sq);
bool femu_rate_admit(FemuCtrl *n, NvmeSQueue *sq, NvmeCmd *cmd, uint64_t now);
void nvme_drain_sq(FemuCtrl *n, NvmeSQueue *sq);
void nvme_retire_ns_requests(FemuCtrl *n, NvmeNamespace *ns);
void nvme_retire_ns_requests_status(FemuCtrl *n, NvmeNamespace *ns,
                                    uint16_t status);
void nvme_free_sq(NvmeSQueue *sq, FemuCtrl *n);
void nvme_free_cq(NvmeCQueue *cq, FemuCtrl *n);
uint16_t nvme_init_cq(NvmeCQueue *cq, FemuCtrl *n, uint64_t dma_addr, uint16_t
                      cqid, uint16_t vector, uint16_t size, uint16_t
                      irq_enabled, int contig);
void nvme_set_ctrl_name(FemuCtrl *n, NvmeNamespace *ns, const char *mn,
                        const char *sn, int *dev_id);

/* Public APIs from intr.c for interrupt operations */
void nvme_isr_notify_admin(void *opaque);
void nvme_irq_vectors_init(FemuCtrl *n);
void nvme_irq_vectors_cleanup(FemuCtrl *n);
void nvme_irq_bind_pollers(FemuCtrl *n);
void nvme_cq_notify(FemuCtrl *n, NvmeCQueue *cq);
void nvme_ic_poll(FemuCtrl *n, unsigned index);
bool nvme_ic_has_held(FemuCtrl *n, unsigned index);
int64_t nvme_ic_earliest_deadline(FemuCtrl *n, unsigned index);
void nvme_cq_notify_now(FemuCtrl *n, NvmeCQueue *cq);
void nvme_ic_flush(FemuCtrl *n);
void nvme_irq_update(FemuCtrl *n);
void nvme_irq_mask_changed(FemuCtrl *n, uint32_t unmasked);
void nvme_cq_irq_init(NvmeCQueue *cq);
void nvme_cq_irq_cleanup(NvmeCQueue *cq);
int nvme_setup_virq(FemuCtrl *n, NvmeCQueue *cq);
void nvme_irqfd_config_written(FemuCtrl *n, uint32_t addr, int len);
int nvme_clear_virq(FemuCtrl *n);

/* Controller DMA reaches memory only; see femu_dma_rw(). */
#define FEMU_DMA_ATTRS ((MemTxAttrs) { .memory = 1 })

void femu_fuzz_touch(FemuCtrl *n, uint64_t addr, uint64_t len);
void femu_fuzz_clear(FemuCtrl *n);
MemTxResult femu_dma_rw(FemuCtrl *n, dma_addr_t addr, void *buf,
                        dma_addr_t len, bool to_host);
uint16_t femu_dma_compare(FemuCtrl *n, dma_addr_t addr, const void *expected,
                          dma_addr_t len);

static inline MemTxResult femu_dma_read(FemuCtrl *n, dma_addr_t addr,
                                        void *buf, dma_addr_t len)
{
    return femu_dma_rw(n, addr, buf, len, false);
}

static inline MemTxResult femu_dma_write(FemuCtrl *n, dma_addr_t addr,
                                         const void *buf, dma_addr_t len)
{
    return femu_dma_rw(n, addr, (void *)buf, len, true);
}

/* Public DMA APIs from dma.c */
bool     nvme_addr_is_cmb(FemuCtrl *n, uint64_t addr, uint64_t len);
MemTxResult nvme_addr_read(FemuCtrl *n, hwaddr addr, void *buf, int size);
void     nvme_addr_write(FemuCtrl *n, hwaddr addr, void *buf, int size);

/* Keep the last valid position if the shadow is outside the ring. */
static inline void nvme_update_sq_tail(NvmeSQueue *sq)
{
    uint32_t pos;

    if (sq->db_addr_hva) {
        pos = qatomic_read((uint32_t *)sq->db_addr_hva);
    } else if (sq->db_addr) {
        if (nvme_addr_read(sq->ctrl, sq->db_addr, &pos, sizeof(pos))) {
            return;
        }
    } else {
        return;
    }

    if (pos < sq->size && pos != qatomic_read(&sq->tail)) {
        qatomic_set(&sq->tail, pos);
    }
}

static inline void nvme_clear_zone_changes(NvmeZoneChanges *changes)
{
    if (unlikely(changes->nr)) {
        if (changes->nr > 1) {
            g_free(changes->many);
        }
        changes->nr = 0;
    }
}

static inline void nvme_req_release_dsm(NvmeRequest *req)
{
    if (unlikely(req->dsm_ranges)) {
        g_free(req->dsm_ranges);
        req->dsm_ranges = NULL;
        req->dsm_nr_ranges = 0;
    }
}

/* Avoid allocator calls and writes for ordinary reads and writes. */
static inline void nvme_req_release_ranges(NvmeRequest *req)
{
    nvme_req_release_dsm(req);
    nvme_clear_zone_changes(&req->zone_resets);
    nvme_clear_zone_changes(&req->zone_finishes);
    if (unlikely(req->fdp_pids)) {
        g_free(req->fdp_pids);
        req->fdp_pids = NULL;
        req->nr_fdp_pids = 0;
    }
}

uint16_t nvme_map_prp(QEMUSGList *qsg, QEMUIOVector *iov, uint64_t prp1,
                      uint64_t prp2, uint32_t len, FemuCtrl *n);
uint16_t nvme_map_sgl(QEMUSGList *qsg, QEMUIOVector *iov,
                      NvmeSglDescriptor sgl, uint32_t len, bool exact,
                      FemuCtrl *n);
uint16_t femu_map_oc_vector(FemuCtrl *n, NvmeRequest *req, uint64_t prp1,
                            uint64_t prp2, uint32_t count, uint8_t lbads);
uint16_t dma_write_prp(FemuCtrl *n, uint8_t *ptr, uint32_t len, uint64_t
                            prp1, uint64_t prp2);
uint16_t dma_read_prp(FemuCtrl *n, uint8_t *ptr, uint32_t len, uint64_t
                           prp1, uint64_t prp2);
/* Synchronous block transfers borrow the device for the poller call. */
typedef struct FemuBlockMap {
    QEMUSGList sg;
    ScatterGatherEntry local[2];
} FemuBlockMap;

static inline void femu_unmap_blocks(FemuBlockMap *map)
{
    if (map->sg.sg != map->local) {
        qemu_sglist_destroy(&map->sg);
    }
}

uint16_t femu_map_blocks(FemuCtrl *n, NvmeCmd *cmd, FemuBlockMap *map,
                         uint32_t len);
int backend_rw(FemuCtrl *n, NvmeRequest *req, FemuBlockMap *map, uint64_t off);
uint16_t femu_map_dptr(FemuCtrl *n, NvmeCmd *cmd, QEMUSGList *qsg,
                       QEMUIOVector *iov, uint32_t len);
uint16_t dma_write_cmd(FemuCtrl *n, NvmeCmd *cmd, uint8_t *ptr, uint32_t len);
uint16_t dma_write_cmd_exact(FemuCtrl *n, NvmeCmd *cmd, uint8_t *ptr,
                             uint32_t len);
uint16_t dma_read_cmd_exact(FemuCtrl *n, NvmeCmd *cmd, uint8_t *ptr,
                            uint32_t len);
uint16_t dma_read_cmd(FemuCtrl *n, NvmeCmd *cmd, uint8_t *ptr, uint32_t len);
uint16_t dma_read_cmd_buf(FemuCtrl *n, NvmeCmd *cmd, uint8_t *ptr,
                          uint32_t len, uint64_t buf_len);

/*
 * NUMD is zero based. Keep the full length until the admin dispatcher
 * checks MDTS and the 32-bit DMA limit, even for short log pages.
 */
static inline uint64_t nvme_log_length(const NvmeCmd *cmd)
{
    uint64_t hi = le32_to_cpu(cmd->cdw11) & 0xffff;
    uint64_t lo = le32_to_cpu(cmd->cdw10) >> 16;

    return (((hi << 16) | lo) + 1) * 4;
}

/* A short page still uses the PRP layout of the full host buffer. */
static inline uint16_t nvme_log_transfer(FemuCtrl *n, NvmeCmd *cmd,
                                         uint8_t *data, uint32_t len)
{
    return dma_read_cmd_buf(n, cmd, data, len, nvme_log_length(cmd));
}

uint16_t dma_read_prp_fill(FemuCtrl *n, const uint8_t *ptr, uint32_t len,
                           uint32_t xfer, uint64_t prp1, uint64_t prp2);
/* Cursor into a caller-owned PRP mapping. A NULL source emits zeroes. */
typedef struct FemuReportCursor {
    int segment;
    size_t offset;
} FemuReportCursor;

uint16_t femu_report_append(FemuCtrl *n, QEMUSGList *qsg, QEMUIOVector *iov,
                            FemuReportCursor *cursor, const uint8_t *src,
                            uint32_t len);
uint16_t dma_fill_mapped(FemuCtrl *n, QEMUSGList *qsg, QEMUIOVector *iov,
                         const uint8_t *ptr, uint32_t len, uint32_t xfer);
void dma_unmap(QEMUSGList *qsg, QEMUIOVector *iov);
uint16_t dma_read_cmd_fill(FemuCtrl *n, NvmeCmd *cmd, const uint8_t *ptr,
                           uint32_t len, uint32_t xfer);


/* Caller has already checked the namespace bounds. */
uint16_t zns_check_zone_read(NvmeNamespace *ns, uint64_t slba, uint32_t nlb);
uint16_t zns_check_compare(NvmeNamespace *ns, NvmeCmd *cmd);

/* Sanitize Status SSTAT: Global Data Erased, cleared by any write after it */
#define NVME_SSTAT_GDE          (1 << 8)
/* Namespace Data Erased, for a namespace target (Figure 302) */
#define NVME_SSTAT_NDE          (1 << 10)

/* Shared storage keeps its sanitize history across controller removal. */
static inline NvmeSanitizeState *nvme_sanitize_state(FemuCtrl *n)
{
    return nvme_ns_shared(n) ? &n->subsys->sanitize : &n->sanitize;
}

/*
 * User data of @ns is about to change: the namespace no longer reads as
 * erased (NDE). Called before the data moves, so a write that fails part
 * way still clears it.
 */
static inline void nvme_note_ns_write(NvmeNamespace *ns)
{
    /* one writer takes NDE from 1 to 0, and counts the list change */
    if (unlikely(qatomic_read(&ns->nde)) &&
        qatomic_cmpxchg(&ns->nde, true, false)) {
        /* it leaves the list of erased namespaces (log 7Fh) */
        if (ns->ctrl) {
            qatomic_inc(&ns->ctrl->sanns_genctr);
        }
    }
}

static inline void nvme_note_user_write(FemuCtrl *n)
{
    NvmeSanitizeState *sanitize = nvme_sanitize_state(n);

    if (unlikely(qatomic_read(&sanitize->sstat) & NVME_SSTAT_GDE)) {
        qatomic_and(&sanitize->sstat, (uint16_t)~NVME_SSTAT_GDE);
    }
}
void bbssd_deallocate_all(NvmeNamespace *ns);
void bbssd_deallocate_lbas(NvmeNamespace *ns, uint64_t slba, uint64_t nlb);
bool bbssd_power_loss(NvmeNamespace *ns, struct FemuFsCut *cut);
bool bbssd_flush_lie(NvmeNamespace *ns);
bool bbssd_wbf_facts(NvmeNamespace *ns, NvmeRequest *req, uint64_t slba,
                     uint32_t nlb, bool *atomic);
uint8_t bbssd_lie_apply(NvmeNamespace *ns, NvmeRequest *req, uint8_t act,
                        uint64_t slba, uint32_t nlb, uint32_t *pages);
void bbssd_fs_fail(NvmeNamespace *ns, NvmeRequest *req, bool read,
                   uint64_t slba);
uint16_t bbssd_flush_all(FemuCtrl *n);
uint16_t bbssd_drain_namespace(NvmeNamespace *ns, uint64_t stime, int64_t *lat);
uint16_t nvme_io_cmd(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req);
uint16_t nvme_power_io(FemuCtrl *n, NvmeRequest *req);

/* Misc */
uint64_t *nvme_setup_discontig(FemuCtrl *n, uint64_t prp_addr, uint16_t
                               queue_depth, uint16_t entry_size);
void nvme_set_error_info(FemuCtrl *n, uint16_t sqid, uint16_t cid,
                         uint16_t status, uint16_t location, uint64_t lba,
                         uint32_t nsid, uint64_t info, uint8_t opc,
                         uint8_t csi);
void nvme_set_error_page(FemuCtrl *n, uint16_t sqid, uint16_t cid, uint16_t
                         status, uint16_t location, uint64_t lba, uint32_t
                         nsid, uint8_t opc, uint8_t csi);
uint16_t femu_nvme_rw_check_req(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                NvmeRequest *req, uint64_t slba, uint64_t elba,
                                uint32_t nlb, uint16_t ctrl, uint64_t data_size,
                                uint64_t meta_size);

void nvme_process_sq_admin(void *opaque);
void nvme_post_held_cqe(FemuCtrl *n, const NvmeAerHold *hold,
                        const NvmeAerResult *result, uint32_t nsid,
                        uint16_t status);
void nvme_process_aers(FemuCtrl *n);
bool nvme_enqueue_event(FemuCtrl *n, uint8_t event_type, uint8_t event_info,
                        uint8_t log_page);
void nvme_clear_events(FemuCtrl *n, uint8_t event_type);
bool nvme_enqueue_ns_event(FemuCtrl *n, uint8_t event_type, uint8_t event_info,
                           uint8_t log_page, uint32_t nsid);
void nvme_clear_ns_events(FemuCtrl *n, uint8_t event_type, uint8_t log_page,
                          uint32_t nsid, bool drop);
void nvme_post_cqes_io(void *opaque);
void femu_place_worker(FemuCtrl *n, unsigned worker);
void *nvme_poller(void *arg);

/* NVMe I/O */
uint16_t nvme_rw(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd, NvmeRequest *req);
void femu_test_copy_hold(FemuCtrl *n);

/* FDP helpers */
uint16_t nvme_io_mgmt_recv(FemuCtrl *n, NvmeRequest *req);
uint16_t nvme_io_mgmt_send(FemuCtrl *n, NvmeRequest *req);
uint16_t nvme_pid2ph(NvmeNamespace *ns, uint16_t pid);
uint16_t nvme_pid2rg(NvmeNamespace *ns, uint16_t pid);
int nvme_ns_ruh_ph(NvmeNamespace *ns, uint16_t ruhid);
bool nvme_parse_pid(NvmeNamespace *ns, uint16_t pid,
                    uint16_t *ph, uint16_t *rg);
bool nvme_update_ruh(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid);
void nvme_fdp_note_ru_left(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid,
                           const NvmeReclaimUnit *ru);
void nvme_fdp_note_invalid_pid(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid,
                               uint16_t rg);
void nvme_fdp_host_write(FemuCtrl *n, NvmeNamespace *ns, uint8_t dtype,
                         uint16_t dspec, uint64_t nlb, bool media);
bool nvme_fdp_event_enabled(NvmeEnduranceGroup *eg, NvmeRuHandle *ruh,
                            uint8_t type);
void nvme_fdp_event_filter_set(NvmeEnduranceGroup *eg, NvmeRuHandle *ruh,
                               uint64_t mask, bool on);
void nvme_fdp_note_media_realloc(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                 uint16_t ruhid, uint64_t nlb, bool lbav,
                                 uint64_t lba);
void nvme_fdp_note_ruh_modified(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                uint16_t ruhid);
void nvme_fdp_note_ru_time_limit(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                 uint16_t ruhid);
void nvme_fdp_record_event(FemuCtrl *n, NvmeEnduranceGroup *eg, bool host,
                           const NvmeFdpEvent *ev);

void *oc20_ctrl_state_new(void);
void femu_csd_drain_sq(FemuCtrl *n, struct NvmeSQueue *sq);
void femu_csd_req_done(FemuCtrl *n, NvmeRequest *req);
void femu_csd_post_cqe(FemuCtrl *n, struct NvmeCQueue *cq, NvmeRequest *req);
int femu_csd_check_namespaces(FemuCtrl *n, int n_csd, Error **errp);
void femu_csd_add_namespaces(FemuCtrl *n);
void femu_csd_slm_clear(FemuCtrl *n);
uint16_t femu_csd_identify_ns(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd);
uint16_t femu_csd_identify_ctrl(FemuCtrl *n, NvmeCmd *cmd);
uint16_t femu_csd_slm_read(FemuCtrl *n, uint32_t nsid, uint64_t off,
                           uint64_t len, uint8_t *dst);
uint64_t bb_ftl_read_ranges(FemuCtrl *n, NvmeRequest *req);

/* per-namespace FTL entry points, dispatched by the controller's FTL thread */
uint64_t bb_ftl_process_req(FemuCtrl *n, NvmeNamespace *ns, NvmeRequest *req);
uint64_t femu_ctrl_dram_access(FemuCtrl *n, uint64_t addr, uint64_t bytes,
                               uint64_t stime);
bool femu_precon_check(FemuCtrl *n, Error **errp);
bool femu_precon_run(FemuCtrl *n, Error **errp);
void zns_refresh_service(FemuCtrl *n);
void zns_prefetch_inline_map(NvmeNamespace *ns, uint64_t offset);
bool zns_inline_candidate(NvmeRequest *req, uint64_t *lpn);
bool zns_try_inline_read(NvmeRequest *req, uint64_t lpn);
uint64_t zns_ftl_process_req(NvmeNamespace *ns, NvmeRequest *req);

#define NVME_NSATTR_CWP 0x01

/* bbssd SMART available-spare (100% healthy, reduced by the factory bad-block fraction) */
uint8_t ssd_available_spare(struct ssd *ssd);
uint8_t ssd_percentage_used(struct ssd *ssd);
uint64_t ssd_media_errors(struct ssd *ssd);
uint32_t ssd_page_size(struct ssd *ssd);
/* copy the counters for query-stats; the FTL's writer only (ftl-query.c) */
void ssd_stats_publish(struct ssd *ssd);
uint64_t zns_media_errors(NvmeNamespace *ns);
uint8_t zns_percentage_used(NvmeNamespace *ns);

/* write amplification: factor scaled by 1000, plus the raw page counters */
uint32_t ssd_waf_x1000(struct ssd *ssd);
uint64_t ssd_host_write_pages(struct ssd *ssd);
uint64_t ssd_gc_write_pages(struct ssd *ssd);
uint64_t ssd_nand_write_pages(struct ssd *ssd);
uint64_t ssd_map_write_pages(struct ssd *ssd);
uint64_t ssd_map_read_pages(struct ssd *ssd);
uint64_t ssd_media_read_pages(struct ssd *ssd);
uint64_t ssd_recovered_reads(struct ssd *ssd);
uint64_t ssd_read_errors(struct ssd *ssd);
uint64_t ssd_degraded_reads(struct ssd *ssd);
/* Read Recovery Levels FEMU supports: 4 (default), 9 and 15 (Fast Fail) */
#define NVME_RRL_DEFAULT        4
#define NVME_RRL_NO_SOFT        9
#define NVME_RRL_FAST_FAIL      15
#define NVME_RRLS               ((1u << NVME_RRL_DEFAULT) | \
                                 (1u << NVME_RRL_NO_SOFT) | \
                                 (1u << NVME_RRL_FAST_FAIL))
/* what an FTL section must match to load */
typedef struct SsdPersistKey {
    void (*release)(void *opaque);
    void *opaque;
    uint64_t digest;        /* schema 2: FTL and aging properties */
    uint64_t digest1;       /* schema 1: the FTL properties of that schema */
    bool aging;             /* an aging model is on: schema 1 cannot load */
} SsdPersistKey;

uint64_t ssd_persist_max_len(struct ssd *ssd);
uint64_t ssd_persist_sparse_max_len(struct ssd *ssd);
/* Stable while the controller and all of its workers are quiescent. */
typedef struct SsdPersistPlan {
    uint64_t bytes;
    uint64_t implicit_runs;
    uint64_t records;
    uint64_t blocks;
    bool sparse;
} SsdPersistPlan;

typedef bool (*SsdPersistEmit)(void *opaque, const uint8_t *data, size_t len);
struct FemuStreamReader;
/*
 * Keep the FTLs quiescent and section bytes immutable until commit or
 * discard. Preparation owns decoded metadata and borrows the input bytes.
 */
typedef struct SsdRestore SsdRestore;
SsdRestore *ssd_restore_new(const SsdPersistKey *key);
bool ssd_restore_add(SsdRestore *restore, struct ssd *ssd,
                     const uint8_t *data, size_t len, Error **errp);
/* Retains a reference to a private, read-only staging file. */
bool ssd_restore_add_file(SsdRestore *restore, struct ssd *ssd,
                          GMappedFile *file, Error **errp);
void ssd_restore_commit(SsdRestore *restore);
void ssd_restore_free(SsdRestore *restore);
G_DEFINE_AUTOPTR_CLEANUP_FUNC(SsdRestore, ssd_restore_free)

bool femu_mig_prepare_sections(FemuCtrl *n, const GPtrArray *layout,
                               SsdRestore *restore,
                               struct FemuStreamReader *reader, Error **errp);
bool femu_mig_emit_section(struct ssd *ssd, uint32_t index, bool framed,
                           uint64_t digest, const SsdPersistPlan *plan,
                           SsdPersistEmit emit, void *opaque);
bool ssd_persist_matches(const uint8_t *buf, size_t len, bool sparse);
bool ssd_persist_sparse(const struct ssd *ssd);
bool ssd_persist_plan(struct ssd *ssd, bool sparse, SsdPersistPlan *plan);
bool ssd_persist_emit(struct ssd *ssd, uint64_t digest,
                      const SsdPersistPlan *plan, SsdPersistEmit emit,
                      void *opaque);
/* A failed encoder with no write error leaves *write_errno zero. */
bool ssd_persist_emit_fd(struct ssd *ssd, uint64_t digest,
                         const SsdPersistPlan *plan, int fd, int *write_errno);
GByteArray *ssd_persist_save(struct ssd *ssd, uint64_t digest, int schema,
                             bool incremental);
bool ssd_persist_save_parts(struct ssd *ssd, uint64_t digest, int schema,
                            GByteArray **hdr_out, const uint8_t **maps_out,
                            size_t *maps_len_out, const uint8_t **dirty_out,
                            size_t *dirty_unit_out, GByteArray **tail_out);
void ssd_persist_finish_dirty(struct ssd *ssd, bool ok);
bool ssd_persist_load(struct ssd *ssd, const uint8_t *buf, size_t len,
                      const SsdPersistKey *key, bool commit, Error **errp);
void ssd_set_offline_die(struct ssd *ssd, int die);
bool ssd_rain_inject_ok(struct ssd *ssd, int die);
void nvme_ocp_inj_read_done(FemuCtrl *n);
void nvme_ocp_inj_clear(FemuCtrl *n);
typedef struct FemuOcpBlocks {
    uint64_t bad;           /* retired blocks: worn out and sacrificed */
    uint32_t max_pe;        /* highest erase count of any block */
    uint32_t min_pe;        /* lowest erase count of a block in service */
    uint64_t erase_sum;     /* erases of all blocks */
    uint64_t blocks;        /* all blocks */
    uint64_t dies;          /* LUNs */
    uint64_t free_lines;
    uint64_t empty_lines;   /* no valid page, waiting for an erase */
    uint64_t blocks_per_line;
} FemuOcpBlocks;
void ssd_ocp_blocks(struct ssd *ssd, FemuOcpBlocks *b);
/* the four counters of the raw bit error model, in C0h order */
#ifndef FEMU_SSD_RBER_COUNTERS_DECLARED
#define FEMU_SSD_RBER_COUNTERS_DECLARED
void ssd_rber_counters(struct ssd *ssd, uint64_t out[4]);
#endif
uint64_t ssd_tp_moves(struct ssd *ssd);
uint64_t ssd_tp_pending_count(struct ssd *ssd);
char *ssd_probe_lpn(struct ssd *ssd, uint64_t lpn);
void ssd_check_mapping(struct ssd *ssd, uint64_t *mapped, uint64_t *lost,
                       uint64_t *orphans, uint64_t *tp_pages, uint64_t *tp_bad);
/* reclaim units not held by exactly one list, heap or frontier; 0 is right */
uint64_t ssd_fdp_check_units(struct ssd *ssd);
uint64_t ssd_fdp_ns_mapped(struct ssd *ssd, NvmeNamespace *ns);
#ifndef FEMU_SSD_HYBRID_STATS_DECL
#define FEMU_SSD_HYBRID_STATS_DECL
void ssd_hybrid_stats(struct ssd *ssd, uint64_t *switches,
                      uint64_t *full, uint64_t *erases);
#endif
uint64_t ssd_max_block_reads(struct ssd *ssd);
uint64_t ssd_read_reclaims(struct ssd *ssd);
uint64_t ssd_overworn_blocks(struct ssd *ssd);
uint64_t ssd_grown_bad_blocks(struct ssd *ssd);
uint64_t ssd_retired_lines(struct ssd *ssd);

/* the wear state SMART reports, read under one lock so its fields agree */
typedef struct FemuWearHealth {
    uint8_t     spare;          /* Available Spare */
    bool        media_ro;       /* read-only end of life */
    uint64_t    overworn;       /* blocks in service past their limit */
    uint64_t    grown_bad;      /* worn-out blocks out of service */
    uint64_t    erase_fails;    /* blocks an erase failure killed */
    uint64_t    retired;        /* lines out of service */
    bool        die_failed;     /* rain_parity: a die has failed */
} FemuWearHealth;
void ssd_wear_health(struct ssd *ssd, FemuWearHealth *h, bool need_spare);

/* end-of-life admission and the read-only state; see ssd_eol_admit() */
enum {
    FEMU_EOL_ADMITTED,
    FEMU_EOL_WAIT,
    FEMU_EOL_READ_ONLY,
};
int ssd_eol_admit(struct ssd *ssd, uint32_t pages);
void ssd_eol_release(struct ssd *ssd, uint32_t pages);
uint32_t ssd_eol_cost(struct ssd *ssd, uint64_t bytes);
uint32_t ssd_eol_requests(struct ssd *ssd);
bool ssd_media_read_only(struct ssd *ssd);
void ssd_enter_read_only(struct ssd *ssd);
uint64_t femu_eol_max_bytes(FemuCtrl *n);
uint32_t femu_copy_mcl(FemuCtrl *n);
uint16_t femu_copy_mssrl(FemuCtrl *n);

/*
 * Give back what an admitted request holds, once. At device teardown the
 * namespace's FTL is freed before the queues, and its credits go with it.
 */
static inline void nvme_eol_release(NvmeRequest *req)
{
    if (req->eol_held) {
        if (req->ns && req->ns->ssd) {
            ssd_eol_release(req->ns->ssd, req->eol_pages);
        }
        req->eol_held = false;
        req->eol_pages = 0;
    }
}
uint64_t ssd_wl_relocations(struct ssd *ssd);
uint64_t ssd_wl_pages(struct ssd *ssd);
uint64_t ssd_gc_copyback_pages(struct ssd *ssd);
void ssd_gc_fw_stats(struct ssd *ssd, uint64_t *pages, uint64_t *ns);
void ssd_pace_stats(struct ssd *ssd, uint64_t *copies, uint64_t *lines,
                    uint64_t *takeovers);
uint64_t ssd_partial_page_writes(struct ssd *ssd);
uint64_t ssd_unaligned_writes(struct ssd *ssd);
void ssd_prefetch_inline_map(const struct ssd *ssd, uint64_t offset);
void ssd_prefetch_inline_lun(NvmeRequest *req);
bool ssd_inline_enabled(const struct ssd *ssd);
uint64_t ssd_inline_reads(struct ssd *ssd);
uint64_t ssd_plane_ops(struct ssd *ssd, int op);
void ssd_stall_stats(struct ssd *ssd, uint64_t *writes, uint64_t *passes,
                     uint64_t *destages);
uint64_t ssd_retention_refreshes(struct ssd *ssd);
void ssd_pd_stats(struct ssd *ssd, uint64_t *reclaims, uint64_t *pads,
                  uint64_t *closes);

/* write buffer: host pages seen and the pages it answered without the media */
uint64_t ssd_buffer_reads(struct ssd *ssd);
uint64_t ssd_buffer_read_hits(struct ssd *ssd);
uint64_t ssd_buffer_writes(struct ssd *ssd);
uint64_t ssd_buffer_write_hits(struct ssd *ssd);

static inline uint64_t ns_blks(NvmeNamespace *ns, uint8_t lba_idx)
{
    FemuCtrl *n = ns->ctrl;
    NvmeIdNs *id_ns = &ns->id_ns;
    /* per-namespace slice size; equals the whole backend for a single namespace */
    uint64_t ns_size = ns->size;

    uint32_t lba_ds = (1 << id_ns->lbaf[lba_idx].lbads);
    uint32_t lba_sz = lba_ds + n->meta;

    return ns_size / lba_sz;
}

/* Pages reach 2^27 bytes (CC.MPS 15), so sizes are not narrowed here */
static inline hwaddr nvme_discontig(uint64_t *dma_addr, uint32_t queue_idx,
                                    uint32_t page_size, uint32_t entry_size)
{
    uint32_t entries_per_page = page_size / entry_size;
    uint32_t prp_index = queue_idx / entries_per_page;
    uint32_t index_in_prp = queue_idx % entries_per_page;

    return dma_addr[prp_index] + (hwaddr)index_in_prp * entry_size;
}

/*
 * Status for a failed backend_rw(): guest memory the transfer could not reach,
 * or an address the mode's own translation put outside the backing store.
 */
static inline uint16_t nvme_backend_status(int ret)
{
    return (ret == -EIO ? NVME_DATA_TRAS_ERROR : NVME_INTERNAL_DEV_ERROR) |
           NVME_DNR;
}

static inline uint16_t nvme_check_mdts(FemuCtrl *n, uint64_t len)
{
    /* MDTS counts in the minimum memory page size, not the one CC chose */
    unsigned shift = 12 + NVME_CAP_MPSMIN(n->bar.cap) + n->mdts;

    /* A limit at or past 2^64 bytes is no limit at all */
    if (n->mdts && shift < 64 && len > UINT64_C(1) << shift) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    return NVME_SUCCESS;
}

uint64_t nvme_fw_gc_slot(FemuCtrl *n, uint64_t ready, uint64_t now,
                         uint64_t cost);
void nvme_fw_gc_take(FemuCtrl *n, uint64_t slot_end, uint64_t cost);

#define MN_MAX_LEN (64)

#ifdef FEMU_DEBUG_NVME
#define femu_debug(fmt, ...) \
    do { printf("[FEMU] Dbg: " fmt, ## __VA_ARGS__); } while (0)
#else
#define femu_debug(fmt, ...) \
    do { } while (0)
#endif

#define femu_err(fmt, ...) \
    do { fprintf(stderr, "[FEMU] Err: " fmt, ## __VA_ARGS__); } while (0)

#define femu_log(fmt, ...) \
    do { printf("[FEMU] Log: " fmt, ## __VA_ARGS__); } while (0)


#endif /* __FEMU_NVME_H */
