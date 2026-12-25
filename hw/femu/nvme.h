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

typedef struct NvmeBar {
    uint64_t    cap;
    uint32_t    vs;
    uint32_t    intms;
    uint32_t    intmc;
    uint32_t    cc;
    uint32_t    rsvd1;
    uint32_t    csts;
    uint32_t    nssrc;
    uint32_t    aqa;
    uint64_t    asq;
    uint64_t    acq;
    uint32_t    cmbloc;
    uint32_t    cmbsz;
} NvmeBar;

enum NvmeCapShift {
    CAP_MQES_SHIFT      = 0,
    CAP_CQR_SHIFT       = 16,
    CAP_AMS_SHIFT       = 17,
    CAP_TO_SHIFT        = 24,
    CAP_DSTRD_SHIFT     = 32,
    CAP_NSSRS_SHIFT     = 36,
    CAP_CSS_SHIFT       = 37,
    CAP_OC_SHIFT        = 44,
    CAP_MPSMIN_SHIFT    = 48,
    CAP_MPSMAX_SHIFT    = 52,
    CAP_CRMS_SHIFT      = 59,
};

enum NvmeCapMask {
    CAP_MQES_MASK      = 0xffff,
    CAP_CQR_MASK       = 0x1,
    CAP_AMS_MASK       = 0x3,
    CAP_TO_MASK        = 0xff,
    CAP_DSTRD_MASK     = 0xf,
    CAP_NSSRS_MASK     = 0x1,
    CAP_CSS_MASK       = 0xff,
    CAP_OC_MASK        = 0x1,
    CAP_MPSMIN_MASK    = 0xf,
    CAP_MPSMAX_MASK    = 0xf,
    CAP_CRMS_MASK      = 0x3,
};

#define NVME_MAX_QS PCI_MSIX_FLAGS_QSIZE
#define NVME_MAX_QUEUE_ENTRIES  0xffff
#define NVME_MAX_STRIDE         12
#define NVME_MAX_NUM_NAMESPACES 256
#define NVME_MAX_QUEUE_ES       0xf
#define NVME_MIN_CQUEUE_ES      0x4
#define NVME_MIN_SQUEUE_ES      0x6
#define NVME_SPARE_THRESHOLD    20
#define NVME_TEMPERATURE        0x143
#define NVME_TEMPERATURE_WARNING  0x157     /* 70 C */
#define NVME_TEMPERATURE_CRITICAL 0x175     /* 100 C */
/* Temperature Threshold feature, CDW11: sensor and over (0) or under (1) */
#define NVME_TEMP_TMPSEL(dw11)  (((dw11) >> 16) & 0xf)
#define NVME_TEMP_THSEL(dw11)   (((dw11) >> 20) & 0x3)
#define NVME_ABORT_MARKED       (1u << 16)
/* queued when a Sanitize Namespace of its namespace started */
#define NVME_SANNS_MARKED       (1u << 17)

#define NVME_CAP_MQES(cap)  (((cap) >> CAP_MQES_SHIFT)   & CAP_MQES_MASK)
#define NVME_CAP_CQR(cap)   (((cap) >> CAP_CQR_SHIFT)    & CAP_CQR_MASK)
#define NVME_CAP_AMS(cap)   (((cap) >> CAP_AMS_SHIFT)    & CAP_AMS_MASK)
#define NVME_CAP_TO(cap)    (((cap) >> CAP_TO_SHIFT)     & CAP_TO_MASK)
#define NVME_CAP_DSTRD(cap) (((cap) >> CAP_DSTRD_SHIFT)  & CAP_DSTRD_MASK)
#define NVME_CAP_NSSRS(cap) (((cap) >> CAP_NSSRS_SHIFT)  & CAP_NSSRS_MASK)
#define NVME_CAP_CSS(cap)   (((cap) >> CAP_CSS_SHIFT)    & CAP_CSS_MASK)
#define NVME_CAP_OC12(cap)  (((cap) >> CAP_Oc12SHIFT) & CAP_Oc12MASK)
#define NVME_CAP_MPSMIN(cap)(((cap) >> CAP_MPSMIN_SHIFT) & CAP_MPSMIN_MASK)
#define NVME_CAP_MPSMAX(cap)(((cap) >> CAP_MPSMAX_SHIFT) & CAP_MPSMAX_MASK)
#define NVME_CAP_CRMS(cap)  (((cap) >> CAP_CRMS_SHIFT)   & CAP_CRMS_MASK)

#define NVME_CAP_SET_MQES(cap, val)   (cap |= (uint64_t)(val & CAP_MQES_MASK)  \
                                                           << CAP_MQES_SHIFT)
#define NVME_CAP_SET_CQR(cap, val)    (cap |= (uint64_t)(val & CAP_CQR_MASK)   \
                                                           << CAP_CQR_SHIFT)
#define NVME_CAP_SET_AMS(cap, val)    (cap |= (uint64_t)(val & CAP_AMS_MASK)   \
                                                           << CAP_AMS_SHIFT)
#define NVME_CAP_SET_TO(cap, val)     (cap |= (uint64_t)(val & CAP_TO_MASK)    \
                                                           << CAP_TO_SHIFT)
#define NVME_CAP_SET_DSTRD(cap, val)  (cap |= (uint64_t)(val & CAP_DSTRD_MASK) \
                                                           << CAP_DSTRD_SHIFT)
#define NVME_CAP_SET_NSSRS(cap, val)  (cap |= (uint64_t)(val & CAP_NSSRS_MASK) \
                                                           << CAP_NSSRS_SHIFT)
#define NVME_CAP_SET_CSS(cap, val)    (cap |= (uint64_t)(val & CAP_CSS_MASK)   \
                                                           << CAP_CSS_SHIFT)
#define NVME_CAP_SET_OC(cap, val)   (cap |= (uint64_t)(val & CAP_OC_MASK)\
                                                            << CAP_OC_SHIFT)
#define NVME_CAP_SET_MPSMIN(cap, val) (cap |= (uint64_t)(val & CAP_MPSMIN_MASK)\
                                                           << CAP_MPSMIN_SHIFT)
#define NVME_CAP_SET_MPSMAX(cap, val) (cap |= (uint64_t)(val & CAP_MPSMAX_MASK)\
                                                            << CAP_MPSMAX_SHIFT)
#define NVME_CAP_SET_CRMS(cap, val)   (cap |= (uint64_t)(val & CAP_CRMS_MASK) \
                                                            << CAP_CRMS_SHIFT)

/* CAP.CRMS: Controller Ready With Media Support */
#define NVME_CAP_CRMS_CRWMS     0x1

/* Controller Ready Timeouts register */
#define NVME_REG_CRTO           0x68
enum NvmeCsi {
    NVME_CSI_NVM                = 0x00,
    NVME_CSI_KV                 = 0x01,
    NVME_CSI_ZONED              = 0x02,
    NVME_CSI_SLM                = 0x03,     /* Subsystem Local Memory */
    NVME_CSI_CP                 = 0x04,     /* Computational Programs */
    /* not a CSI: CC.CSS enables no I/O command set (nvme_log_csi()) */
    NVME_CSI_NONE               = 0xff,
};

enum NvmeCapCss {
    NVME_CAP_CSS_NVM        = 1 << 0,
    NVME_CAP_CSS_CSI_SUPP   = 1 << 6,
    NVME_CAP_CSS_ADMIN_ONLY = 1 << 7,
};

enum NvmeCcShift {
    CC_EN_SHIFT     = 0,
    CC_CSS_SHIFT    = 4,
    CC_MPS_SHIFT    = 7,
    CC_AMS_SHIFT    = 11,
    CC_SHN_SHIFT    = 14,
    CC_IOSQES_SHIFT = 16,
    CC_IOCQES_SHIFT = 20,
};

enum NvmeCcMask {
    CC_EN_MASK      = 0x1,
    CC_CSS_MASK     = 0x7,
    CC_MPS_MASK     = 0xf,
    CC_AMS_MASK     = 0x7,
    CC_SHN_MASK     = 0x3,
    CC_IOSQES_MASK  = 0xf,
    CC_IOCQES_MASK  = 0xf,
};

#define NVME_CC_EN(cc)     ((cc >> CC_EN_SHIFT)     & CC_EN_MASK)
#define NVME_CC_CSS(cc)    ((cc >> CC_CSS_SHIFT)    & CC_CSS_MASK)
#define NVME_CC_MPS(cc)    ((cc >> CC_MPS_SHIFT)    & CC_MPS_MASK)
#define NVME_CC_AMS(cc)    ((cc >> CC_AMS_SHIFT)    & CC_AMS_MASK)
#define NVME_CC_SHN(cc)    ((cc >> CC_SHN_SHIFT)    & CC_SHN_MASK)
#define NVME_CC_IOSQES(cc) ((cc >> CC_IOSQES_SHIFT) & CC_IOSQES_MASK)
#define NVME_CC_IOCQES(cc) ((cc >> CC_IOCQES_SHIFT) & CC_IOCQES_MASK)

enum NvmeCcCss {
    NVME_CC_CSS_NVM        = 0x0,
    NVME_CC_CSS_CSI        = 0x6,
    NVME_CC_CSS_ADMIN_ONLY = 0x7,
};

enum NvmeCstsShift {
    CSTS_RDY_SHIFT      = 0,
    CSTS_CFS_SHIFT      = 1,
    CSTS_SHST_SHIFT     = 2,
    CSTS_NSSRO_SHIFT    = 4,
};

enum NvmeCstsMask {
    CSTS_RDY_MASK   = 0x1,
    CSTS_CFS_MASK   = 0x1,
    CSTS_SHST_MASK  = 0x3,
    CSTS_NSSRO_MASK = 0x1,
};

enum NvmeCsts {
    NVME_CSTS_READY         = 1 << CSTS_RDY_SHIFT,
    NVME_CSTS_FAILED        = 1 << CSTS_CFS_SHIFT,
    NVME_CSTS_SHST_NORMAL   = 0 << CSTS_SHST_SHIFT,
    NVME_CSTS_SHST_PROGRESS = 1 << CSTS_SHST_SHIFT,
    NVME_CSTS_SHST_COMPLETE = 2 << CSTS_SHST_SHIFT,
    NVME_CSTS_NSSRO         = 1 << CSTS_NSSRO_SHIFT,
};

#define NVME_CSTS_RDY(csts)     ((csts >> CSTS_RDY_SHIFT)   & CSTS_RDY_MASK)
#define NVME_CSTS_CFS(csts)     ((csts >> CSTS_CFS_SHIFT)   & CSTS_CFS_MASK)
#define NVME_CSTS_SHST(csts)    ((csts >> CSTS_SHST_SHIFT)  & CSTS_SHST_MASK)
#define NVME_CSTS_NSSRO(csts)   ((csts >> CSTS_NSSRO_SHIFT) & CSTS_NSSRO_MASK)

enum NvmeAqaShift {
    AQA_ASQS_SHIFT  = 0,
    AQA_ACQS_SHIFT  = 16,
};

enum NvmeAqaMask {
    AQA_ASQS_MASK   = 0xfff,
    AQA_ACQS_MASK   = 0xfff,
};

#define NVME_AQA_ASQS(aqa) ((aqa >> AQA_ASQS_SHIFT) & AQA_ASQS_MASK)
#define NVME_AQA_ACQS(aqa) ((aqa >> AQA_ACQS_SHIFT) & AQA_ACQS_MASK)

enum NvmeCmblocShift {
    CMBLOC_BIR_SHIFT  = 0,
    CMBLOC_OFST_SHIFT = 12,
};

enum NvmeCmblocMask {
    CMBLOC_BIR_MASK  = 0x7,
    CMBLOC_OFST_MASK = 0xfffff,
};

#define NVME_CMBLOC_BIR(cmbloc) ((cmbloc >> CMBLOC_BIR_SHIFT)  & CMBLOC_BIR_MASK)
#define NVME_CMBLOC_OFST(cmbloc)((cmbloc >> CMBLOC_OFST_SHIFT) & CMBLOC_OFST_MASK)

#define NVME_CMBLOC_SET_BIR(cmbloc, val)   (cmbloc |= (uint64_t)(val & CMBLOC_BIR_MASK)  \
                                                                   << CMBLOC_BIR_SHIFT)
#define NVME_CMBLOC_SET_OFST(cmbloc, val)  (cmbloc |= (uint64_t)(val & CMBLOC_OFST_MASK)  \
                                                                   << CMBLOC_OFST_SHIFT)
enum NvmeCmbszShift {
    CMBSZ_SQS_SHIFT   = 0,
    CMBSZ_CQS_SHIFT   = 1,
    CMBSZ_LISTS_SHIFT = 2,
    CMBSZ_RDS_SHIFT   = 3,
    CMBSZ_WDS_SHIFT   = 4,
    CMBSZ_SZU_SHIFT   = 8,
    CMBSZ_SZ_SHIFT    = 12,
};

enum NvmeCmbszMask {
    CMBSZ_SQS_MASK   = 0x1,
    CMBSZ_CQS_MASK   = 0x1,
    CMBSZ_LISTS_MASK = 0x1,
    CMBSZ_RDS_MASK   = 0x1,
    CMBSZ_WDS_MASK   = 0x1,
    CMBSZ_SZU_MASK   = 0xf,
    CMBSZ_SZ_MASK    = 0xfffff,
};

#define NVME_CMBSZ_SQS(cmbsz)  ((cmbsz >> CMBSZ_SQS_SHIFT)   & CMBSZ_SQS_MASK)
#define NVME_CMBSZ_CQS(cmbsz)  ((cmbsz >> CMBSZ_CQS_SHIFT)   & CMBSZ_CQS_MASK)
#define NVME_CMBSZ_LISTS(cmbsz)((cmbsz >> CMBSZ_LISTS_SHIFT) & CMBSZ_LISTS_MASK)
#define NVME_CMBSZ_RDS(cmbsz)  ((cmbsz >> CMBSZ_RDS_SHIFT)   & CMBSZ_RDS_MASK)
#define NVME_CMBSZ_WDS(cmbsz)  ((cmbsz >> CMBSZ_WDS_SHIFT)   & CMBSZ_WDS_MASK)
#define NVME_CMBSZ_SZU(cmbsz)  ((cmbsz >> CMBSZ_SZU_SHIFT)   & CMBSZ_SZU_MASK)
#define NVME_CMBSZ_SZ(cmbsz)   ((cmbsz >> CMBSZ_SZ_SHIFT)    & CMBSZ_SZ_MASK)

#define NVME_CMBSZ_SET_SQS(cmbsz, val)   (cmbsz |= (uint64_t)(val & CMBSZ_SQS_MASK)  \
                                                                << CMBSZ_SQS_SHIFT)
#define NVME_CMBSZ_SET_CQS(cmbsz, val)   (cmbsz |= (uint64_t)(val & CMBSZ_CQS_MASK)  \
                                                                 << CMBSZ_CQS_SHIFT)
#define NVME_CMBSZ_SET_LISTS(cmbsz, val) (cmbsz |= (uint64_t)(val & CMBSZ_LISTS_MASK)  \
                                                                << CMBSZ_LISTS_SHIFT)
#define NVME_CMBSZ_SET_RDS(cmbsz, val)   (cmbsz |= (uint64_t)(val & CMBSZ_RDS_MASK)  \
                                                                << CMBSZ_RDS_SHIFT)
#define NVME_CMBSZ_SET_WDS(cmbsz, val)   (cmbsz |= (uint64_t)(val & CMBSZ_WDS_MASK)  \
                                                                << CMBSZ_WDS_SHIFT)
#define NVME_CMBSZ_SET_SZU(cmbsz, val)   (cmbsz |= (uint64_t)(val & CMBSZ_SZU_MASK)  \
                                                                << CMBSZ_SZU_SHIFT)
#define NVME_CMBSZ_SET_SZ(cmbsz, val)    (cmbsz |= (uint64_t)(val & CMBSZ_SZ_MASK)  \
                                                                << CMBSZ_SZ_SHIFT)

#define NVME_CMBSZ_GETSIZE(cmbsz) (NVME_CMBSZ_SZ(cmbsz) * (1<<(12+4*NVME_CMBSZ_SZU(cmbsz))))

typedef struct QEMU_PACKED NvmeSglDescriptor {
    uint64_t addr;
    uint32_t len;
    uint8_t  rsvd[3];
    uint8_t  type;
} NvmeSglDescriptor;

#define NVME_SGL_TYPE(type)     ((type >> 4) & 0xf)
#define NVME_SGL_SUBTYPE(type)  (type & 0xf)

enum NvmeSglDescriptorType {
    NVME_SGL_DESCR_TYPE_DATA_BLOCK       = 0x0,
    NVME_SGL_DESCR_TYPE_BIT_BUCKET       = 0x1,
    NVME_SGL_DESCR_TYPE_SEGMENT          = 0x2,
    NVME_SGL_DESCR_TYPE_LAST_SEGMENT     = 0x3,
    NVME_SGL_DESCR_TYPE_KEYED_DATA_BLOCK = 0x4,
    NVME_SGL_DESCR_TYPE_VENDOR_SPECIFIC  = 0xf,
};

typedef union NvmeCmdDptr {
    struct {
        uint64_t    prp1;
        uint64_t    prp2;
    };

    NvmeSglDescriptor sgl;
} NvmeCmdDptr;

enum NvmePsdt {
    NVME_PSDT_PRP                 = 0x0,
    NVME_PSDT_SGL_MPTR_CONTIGUOUS = 0x1,
    NVME_PSDT_SGL_MPTR_SGL        = 0x2,
};

typedef struct NvmeCmd {
    uint16_t    opcode : 8;
    uint16_t    fuse   : 2;
    uint16_t    res1   : 4;
    uint16_t    psdt   : 2;
    uint16_t    cid;
    uint32_t    nsid;
    uint64_t    res2;
    uint64_t    mptr;
    NvmeCmdDptr dptr;
    uint32_t    cdw10;
    uint32_t    cdw11;
    uint32_t    cdw12;
    uint32_t    cdw13;
    uint32_t    cdw14;
    uint32_t    cdw15;
} NvmeCmd;

#define NVME_CMD_FLAGS_FUSE(flags) (flags & 0x3)
#define NVME_CMD_FLAGS_PSDT(flags) ((flags >> 6) & 0x3)

enum NvmeAdminCommands {
    NVME_ADM_CMD_DELETE_SQ      = 0x00,
    NVME_ADM_CMD_CREATE_SQ      = 0x01,
    NVME_ADM_CMD_GET_LOG_PAGE   = 0x02,
    NVME_ADM_CMD_DELETE_CQ      = 0x04,
    NVME_ADM_CMD_CREATE_CQ      = 0x05,
    NVME_ADM_CMD_NS_MGMT        = 0x0d,
    NVME_ADM_CMD_NS_ATTACHMENT  = 0x15,
    NVME_ADM_CMD_DIRECTIVE_SEND = 0x19,
    NVME_ADM_CMD_DIRECTIVE_RECV = 0x1a,
    NVME_ADM_CMD_VIRT_MGMT      = 0x1c,
    NVME_ADM_CMD_MI_SEND        = 0x1d,
    NVME_ADM_CMD_MI_RECV        = 0x1e,
    NVME_ADM_CMD_IDENTIFY       = 0x06,
    NVME_ADM_CMD_ABORT          = 0x08,
    NVME_ADM_CMD_SET_FEATURES   = 0x09,
    NVME_ADM_CMD_GET_FEATURES   = 0x0a,
    NVME_ADM_CMD_ASYNC_EV_REQ   = 0x0c,
    NVME_ADM_CMD_ACTIVATE_FW    = 0x10,
    NVME_ADM_CMD_DOWNLOAD_FW    = 0x11,
    NVME_ADM_CMD_DEV_SELF_TEST  = 0x14,
    NVME_ADM_CMD_LOCKDOWN       = 0x24,
    NVME_ADM_CMD_SANITIZE       = 0x84,
    NVME_ADM_CMD_SANITIZE_NS    = 0x8c,   /* sanitize_ns=on */
    NVME_ADM_CMD_GET_LBA_STATUS = 0x86,
    NVME_ADM_CMD_FORMAT_NVM     = 0x80,
    NVME_ADM_CMD_SECURITY_SEND  = 0x81,
    NVME_ADM_CMD_SECURITY_RECV  = 0x82,
    NVME_ADM_CMD_SET_DB_MEMORY  = 0x7c,
    NVME_ADM_CMD_FEMU_DEBUG     = 0xee,
    NVME_ADM_CMD_FEMU_FLIP      = 0xef,
};

enum NvmeIoCommands {
    NVME_CMD_FLUSH              = 0x00,
    NVME_CMD_WRITE              = 0x01,
    NVME_CMD_READ               = 0x02,
    NVME_CMD_WRITE_UNCOR        = 0x04,
    NVME_CMD_COMPARE            = 0x05,
    NVME_CMD_WRITE_ZEROES       = 0x08,
    NVME_CMD_DSM                = 0x09,
    NVME_CMD_VERIFY             = 0x0c,
    NVME_CMD_IO_MGMT_RECV       = 0x12,
    NVME_CMD_CANCEL             = 0x18,
    NVME_CMD_COPY               = 0x19,
    NVME_CMD_IO_MGMT_SEND       = 0x1d,
    NVME_CMD_RESV_REGISTER      = 0x0d,
    NVME_CMD_RESV_REPORT        = 0x0e,
    NVME_CMD_RESV_ACQUIRE       = 0x11,
    NVME_CMD_RESV_RELEASE       = 0x15,
    NVME_CMD_ZONE_MGMT_SEND     = 0x79,
    NVME_CMD_ZONE_MGMT_RECV     = 0x7a,
    NVME_CMD_ZONE_APPEND        = 0x7d,
};

/* NVMe-KV 1.3 Figure 5: opcodes for the Key Value Command Set */
enum NvmeKvOpcode {
    NVME_KV_CMD_STORE           = 0x01,
    NVME_KV_CMD_RETRIEVE        = 0x02,
    NVME_KV_CMD_LIST            = 0x06,
    NVME_KV_CMD_DELETE          = 0x10,
    NVME_KV_CMD_EXIST           = 0x14,
    NVME_CMD_OC_ERASE           = 0x90,
    NVME_CMD_OC_WRITE           = 0x91,
    NVME_CMD_OC_READ            = 0x92,
};

typedef struct NvmeDeleteQ {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    rsvd1[9];
    uint16_t    qid;
    uint16_t    rsvd10;
    uint32_t    rsvd11[5];
} NvmeDeleteQ;

typedef struct NvmeCreateCq {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    rsvd1[5];
    uint64_t    prp1;
    uint64_t    rsvd8;
    uint16_t    cqid;
    uint16_t    qsize;
    uint16_t    cq_flags;
    uint16_t    irq_vector;
    uint32_t    rsvd12[4];
} NvmeCreateCq;

#define NVME_CQ_FLAGS_PC(cq_flags)  (cq_flags & 0x1)
#define NVME_CQ_FLAGS_IEN(cq_flags) ((cq_flags >> 1) & 0x1)

typedef struct NvmeCreateSq {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    rsvd1[5];
    uint64_t    prp1;
    uint64_t    rsvd8;
    uint16_t    sqid;
    uint16_t    qsize;
    uint16_t    sq_flags;
    uint16_t    cqid;
    uint32_t    rsvd12[4];
} NvmeCreateSq;

#define NVME_SQ_FLAGS_PC(sq_flags)      (sq_flags & 0x1)
#define NVME_SQ_FLAGS_QPRIO(sq_flags)   ((sq_flags >> 1) & 0x3)

enum NvmeQueueFlags {
    NVME_Q_PC           = 1,
    NVME_Q_PRIO_URGENT  = 0,
    NVME_Q_PRIO_HIGH    = 1,
    NVME_Q_PRIO_NORMAL  = 2,
    NVME_Q_PRIO_LOW     = 3,
};

typedef struct NvmeIdentity {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    nsid;
    uint64_t    rsvd2[2];
    uint64_t    prp1;
    uint64_t    prp2;
    uint32_t    cns;
    uint16_t    nvmsetid;
    uint8_t     rsvd11;
    uint8_t     csi;
    uint32_t    rsvd12[4];
} NvmeIdentify;

typedef struct QEMU_PACKED NvmeRwCmd {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    nsid;
    uint32_t    cdw2;
    uint32_t    cdw3;
    uint64_t    mptr;
    uint64_t    prp1;
    uint64_t    prp2;
    uint64_t    slba;
    uint16_t    nlb;
    uint16_t    control;
    uint8_t     dsmgmt;
    uint8_t     rsvd;
    uint16_t    dspec;
    uint32_t    reftag;
    uint16_t    apptag;
    uint16_t    appmask;
} NvmeRwCmd;

enum {
    NVME_RW_LR                  = 1 << 15,
    NVME_RW_FUA                 = 1 << 14,
    NVME_WZ_DEAC                = 1 << 9,
    NVME_RW_DSM_FREQ_UNSPEC     = 0,
    NVME_RW_DSM_FREQ_TYPICAL    = 1,
    NVME_RW_DSM_FREQ_RARE       = 2,
    NVME_RW_DSM_FREQ_READS      = 3,
    NVME_RW_DSM_FREQ_WRITES     = 4,
    NVME_RW_DSM_FREQ_RW         = 5,
    NVME_RW_DSM_FREQ_ONCE       = 6,
    NVME_RW_DSM_FREQ_PREFETCH   = 7,
    NVME_RW_DSM_FREQ_TEMP       = 8,
    NVME_RW_DSM_LATENCY_NONE    = 0 << 4,
    NVME_RW_DSM_LATENCY_IDLE    = 1 << 4,
    NVME_RW_DSM_LATENCY_NORM    = 2 << 4,
    NVME_RW_DSM_LATENCY_LOW     = 3 << 4,
    NVME_RW_DSM_SEQ_REQ         = 1 << 6,
    NVME_RW_DSM_COMPRESSED      = 1 << 7,
    NVME_RW_PRINFO_PRACT        = 1 << 13,
    NVME_RW_PRINFO_PRCHK_GUARD  = 1 << 12,
    NVME_RW_PRINFO_PRCHK_APP    = 1 << 11,
    NVME_RW_PRINFO_PRCHK_REF    = 1 << 10,
};

typedef struct NvmeDsmCmd {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    nsid;
    uint64_t    rsvd2[2];
    uint64_t    prp1;
    uint64_t    prp2;
    uint32_t    nr;
    uint32_t    attributes;
    uint32_t    rsvd12[4];
} NvmeDsmCmd;

enum {
    NVME_DSMGMT_IDR = 1 << 0,
    NVME_DSMGMT_IDW = 1 << 1,
    NVME_DSMGMT_AD  = 1 << 2,
};

/* Copy source range, descriptor format 0 (NVM 1.2, Figure 39) */
typedef struct QEMU_PACKED NvmeCopyRange {
    uint32_t    snsid;          /* format 2; reserved in format 0 */
    uint8_t     rsvd4[4];
    uint64_t    slba;
    uint16_t    nlb;            /* 0's based */
    uint8_t     rsvd18[6];
    uint32_t    eilbrt;
    uint16_t    elbat;
    uint16_t    elbatm;
} NvmeCopyRange;

/* a Copy source range of descriptor format 4h (SLM 1.2, Figure 11) */
typedef struct QEMU_PACKED NvmeSlmCopyRange {
    uint32_t    snsid;
    uint8_t     rsvd4[4];
    uint64_t    saddr;
    uint32_t    nbyte;
    uint8_t     rsvd20[2];
    uint16_t    sopt;           /* bit 15: Fast Copy Only */
    uint8_t     rsvd24[8];
} NvmeSlmCopyRange;

/* the Copy limits every block namespace reports */
#define FEMU_COPY_MSSRL     128
#define FEMU_COPY_MCL       1024
#define FEMU_COPY_MSRC      127

typedef struct NvmeDsmRange {
    uint32_t    cattr;
    uint32_t    nlb;
    uint64_t    slba;
} NvmeDsmRange;

bool nvme_dsm_next(const NvmeDsmRange *ranges, int count, int *index,
                   uint64_t *slba, uint64_t *nlb);

enum NvmeAsyncEventRequest {
    NVME_AER_TYPE_ERROR                     = 0,
    NVME_AER_TYPE_SMART                     = 1,
    NVME_AER_TYPE_NOTICE                    = 2,
    NVME_AER_TYPE_IO_SPECIFIC               = 6,
    NVME_AER_TYPE_VENDOR_SPECIFIC           = 7,
    NVME_AER_INFO_ERR_INVALID_SQ            = 0,
    NVME_AER_INFO_ERR_INVALID_DB            = 1,
    NVME_AER_INFO_ERR_DIAG_FAIL             = 2,
    NVME_AER_INFO_ERR_PERS_INTERNAL_ERR     = 3,
    NVME_AER_INFO_ERR_TRANS_INTERNAL_ERR    = 4,
    NVME_AER_INFO_ERR_FW_IMG_LOAD_ERR       = 5,
    NVME_AER_INFO_SMART_RELIABILITY         = 0,
    NVME_AER_INFO_SMART_TEMP_THRESH         = 1,
    /* ZNS: a zone descriptor changed for a reason the host did not cause */
    NVME_AER_INFO_NOTICE_ZONE_DESCR_CHANGED = 0xef,
    NVME_AER_INFO_SMART_SPARE_THRESH        = 2,
};

typedef struct NvmeAerResult {
    uint8_t event_type;
    uint8_t event_info;
    uint8_t log_page;
    uint8_t resv;
} NvmeAerResult;

typedef struct NvmeCqe {
    union {
        struct {
            uint32_t    result;
            uint32_t    rsvd;
        } n;
        uint64_t res64;
    };
    uint16_t    sq_head;
    uint16_t    sq_id;
    uint16_t    cid;
    uint16_t    status;
} NvmeCqe;

enum NvmeStatusCodes {
    NVME_SUCCESS                = 0x0000,
    NVME_INVALID_OPCODE         = 0x0001,
    NVME_INVALID_FIELD          = 0x0002,
    NVME_CID_CONFLICT           = 0x0003,
    NVME_DATA_TRAS_ERROR        = 0x0004,
    NVME_POWER_LOSS_ABORT       = 0x0005,
    NVME_INTERNAL_DEV_ERROR     = 0x0006,
    NVME_CMD_ABORT_REQ          = 0x0007,
    NVME_CMD_ABORT_SQ_DEL       = 0x0008,
    NVME_CMD_ABORT_FAILED_FUSE  = 0x0009,
    NVME_CMD_ABORT_MISSING_FUSE = 0x000a,
    NVME_INVALID_NSID           = 0x000b,
    NVME_CMD_SEQ_ERROR          = 0x000c,
    NVME_SANITIZE_IN_PROGRESS   = 0x001d,
    NVME_NS_WRITE_PROTECTED     = 0x0020,
    NVME_CMD_INTERRUPTED        = 0x0021,
    NVME_SANITIZE_NS_IN_PROGRESS = 0x002c,
    NVME_HOSTID_INCONSISTENT    = 0x0018,   /* 64 and 128 bit at once */
    NVME_INVALID_SGL_SEG_DESCR  = 0x000d,
    NVME_INVALID_NUM_SGL_DESCRS = 0x000e,
    NVME_DATA_SGL_LEN_INVALID   = 0x000f,
    NVME_SGL_DESCR_TYPE_INVALID = 0x0011,
    NVME_INVALID_PRP_OFFSET     = 0x0013,
    NVME_ATOMIC_WRITE_UNIT_EXCEEDED = 0x0014,
    NVME_OPERATION_DENIED       = 0x0015,
    NVME_CMD_PROHIBITED         = 0x0023,   /* by Lockdown */
    NVME_INVALID_KEY_TAG        = 0x0025,   /* Key Per I/O */
    NVME_FDP_DISABLED           = 0x0029,
    NVME_INVALID_PHID_LIST      = 0x002a,
    NVME_IOCS_COMBINATION_REJECTED = 0x012b,
    NVME_INVALID_CMD_SET        = 0x012c,
    NVME_LBA_RANGE              = 0x0080,
    NVME_CAP_EXCEEDED           = 0x0081,
    NVME_NS_NOT_READY           = 0x0082,
    NVME_NS_RESV_CONFLICT       = 0x0083,
    NVME_CMD_SIZE_LIMIT         = 0x0183,
    NVME_NS_INCOMPATIBLE        = 0x0185,
    NVME_CMD_OVERLAP_IO_RANGE   = 0x0187,
    NVME_INVALID_CQID           = 0x0100,
    NVME_INVALID_QID            = 0x0101,
    NVME_MAX_QSIZE_EXCEEDED     = 0x0102,
    NVME_ACL_EXCEEDED           = 0x0103,
    NVME_RESERVED               = 0x0104,
    NVME_AER_LIMIT_EXCEEDED     = 0x0105,
    NVME_INVALID_FW_SLOT        = 0x0106,
    NVME_INVALID_FW_IMAGE       = 0x0107,
    NVME_INVALID_IRQ_VECTOR     = 0x0108,
    NVME_INVALID_LOG_ID         = 0x0109,
    NVME_NS_INSUFFICIENT_CAP    = 0x0115,
    NVME_NS_ID_UNAVAILABLE      = 0x0116,
    NVME_NS_ALREADY_ATTACHED    = 0x0118,
    NVME_NS_PRIVATE             = 0x0119,
    NVME_NS_NOT_ATTACHED        = 0x011a,
    NVME_NS_THIN_PROVISION      = 0x011b,
    NVME_CTRL_LIST_INVALID      = 0x011c,
    NVME_ANA_GROUP_INVALID      = 0x0124,
    NVME_ANA_PERSISTENT_LOSS    = 0x0301,   /* path related */
    NVME_ANA_INACCESSIBLE       = 0x0302,
    NVME_ANA_CHANGE             = 0x0303,
    NVME_PROHIBIT_NOT_SUPPORTED = 0x0128,   /* Lockdown: not prohibitable */
    NVME_IOCS_NOT_SUPPORTED     = 0x0129,
    NVME_INVALID_FORMAT         = 0x010a,
    NVME_FW_REQ_RESET           = 0x010b,
    NVME_INVALID_QUEUE_DEL      = 0x010c,
    NVME_FID_NOT_SAVEABLE       = 0x010d,
    NVME_INVALID_POWER_LIMIT    = 0x013e,
    /* Figure 392; Figure 103 lists 3Ch for the same status */
    NVME_SANITIZE_NS_LIMIT      = 0x0112,
    /* Cancel: the CID names this Cancel (Figure 592) */
    NVME_CANCEL_INVALID_CID     = 0x0184,
    NVME_FEAT_NOT_CHANGEABLE    = 0x010e,
    NVME_FID_NOT_NSID_SPEC      = 0x010f,
    NVME_FW_REQ_SUSYSTEM_RESET  = 0x0110,
    NVME_FW_REQ_CLR             = 0x0111,
    NVME_FW_ACT_PROHIBITED      = 0x0113,
    NVME_FW_OVERLAP             = 0x0114,
    NVME_STREAM_RESOURCE_ALLOC_FAILED = 0x017f,
    NVME_CONFLICTING_ATTRS      = 0x0180,
    NVME_INVALID_PROT_INFO      = 0x0181,
    NVME_WRITE_TO_RO            = 0x0182,
    NVME_ZONE_BOUNDARY_ERROR    = 0x01b8,
    NVME_ZONE_FULL              = 0x01b9,
    NVME_ZONE_READ_ONLY         = 0x01ba,
    NVME_ZONE_OFFLINE           = 0x01bb,
    NVME_ZONE_INVALID_WRITE     = 0x01bc,
    NVME_ZONE_TOO_MANY_ACTIVE   = 0x01bd,
    NVME_ZONE_TOO_MANY_OPEN     = 0x01be,
    NVME_ZONE_INVAL_TRANSITION  = 0x01bf,
    NVME_INVALID_ZONE_OP        = 0x01b6,
    NVME_NOZRWA                 = 0x01b7,

    /* key-value command set */
    NVME_KV_FORMAT_IN_PROGRESS  = 0x0084,
    NVME_FORMAT_IN_PROGRESS     = 0x0084,
    NVME_KV_INVALID_VALUE_SIZE  = 0x0085,
    NVME_KV_INVALID_KEY_SIZE    = 0x0086,
    NVME_KV_KEY_NOT_EXIST       = 0x0087,
    NVME_KV_UNRECOVERED_ERROR   = 0x0088,
    NVME_KV_KEY_EXISTS          = 0x0089,
    NVME_INVALID_MEMORY_ADDRESS = 0x01C0,
    NVME_WRITE_FAULT            = 0x0280,
    NVME_UNRECOVERED_READ       = 0x0281,
    NVME_E2E_GUARD_ERROR        = 0x0282,
    NVME_E2E_APP_ERROR          = 0x0283,
    NVME_E2E_REF_ERROR          = 0x0284,
    NVME_CMP_FAILURE            = 0x0285,
    NVME_ACCESS_DENIED          = 0x0286,
    NVME_DULB                   = 0x0287,
    NVME_MORE                   = 0x2000,
    NVME_DNR                    = 0x4000,
    NVME_NO_COMPLETE            = 0xffff,
};

#define NVME_SET_CSI(vec, csi) (vec |= (uint8_t)(1 << (csi)))

typedef struct NvmeFwSlotInfoLog {
    uint8_t     afi;
    uint8_t     reserved1[7];
    uint8_t     frs1[8];
    uint8_t     frs2[8];
    uint8_t     frs3[8];
    uint8_t     frs4[8];
    uint8_t     frs5[8];
    uint8_t     frs6[8];
    uint8_t     frs7[8];
    uint8_t     reserved2[448];
} NvmeFwSlotInfoLog;

/* one Self-test Result data structure (Base 2.3, Figure 216) */
typedef struct QEMU_PACKED NvmeDstResult {
    uint8_t     status;         /* code in 7:4, result in 3:0 */
    uint8_t     segn;
    uint8_t     vdinfo;
    uint8_t     rsvd3;
    uint64_t    poh;
    uint32_t    nsid;
    uint64_t    flba;
    uint8_t     sct;
    uint8_t     sc;
    uint8_t     vs[2];
} NvmeDstResult;

#define NVME_DST_RESULTS    20

typedef struct NvmeErrorLog {
    uint64_t    error_count;
    uint16_t    sqid;
    uint16_t    cid;
    uint16_t    status_field;
    uint16_t    param_error_location;
    uint64_t    lba;
    uint32_t    nsid;
    uint8_t     vs;
    uint8_t     trtype;     /* byte 29: transport type, 0 for PCIe */
    uint8_t     csi;        /* byte 30: command set of the command */
    uint8_t     opc;        /* byte 31: opcode of the command */
    uint64_t    csinfo;
    uint16_t    ttsi;       /* bytes 41:40: transport type information */
    uint8_t     resv42[21];
    uint8_t     lpver;      /* byte 63: log page version, 1 in Base 2.1 */
} NvmeErrorLog;

typedef struct NvmeSmartLog {
    uint8_t     critical_warning;
    uint8_t     temperature[2];
    uint8_t     available_spare;
    uint8_t     available_spare_threshold;
    uint8_t     percentage_used;
    uint8_t     egcws;      /* Endurance Group Critical Warning Summary */
    uint8_t     reserved1[25];
    uint64_t    data_units_read[2];
    uint64_t    data_units_written[2];
    uint64_t    host_read_commands[2];
    uint64_t    host_write_commands[2];
    uint64_t    controller_busy_time[2];
    uint64_t    power_cycles[2];
    uint64_t    power_on_hours[2];
    uint64_t    unsafe_shutdowns[2];
    uint64_t    media_errors[2];
    uint64_t    number_of_error_log_entries[2];
    uint8_t     reserved2[320];
} NvmeSmartLog;

enum NvmeSmartWarn {
    NVME_SMART_SPARE                  = 1 << 0,
    NVME_SMART_TEMPERATURE            = 1 << 1,
    NVME_SMART_RELIABILITY            = 1 << 2,
    NVME_SMART_MEDIA_READ_ONLY        = 1 << 3,
    NVME_SMART_FAILED_VOLATILE_MEDIA  = 1 << 4,
};

typedef struct NvmeEffectsLog {
    uint32_t    acs[256];
    uint32_t    iocs[256];
    uint8_t     resv[2048];
} NvmeEffectsLog;

enum {
    NVME_CMD_EFF_CSUPP      = 1 << 0,
    NVME_CMD_EFF_LBCC       = 1 << 1,
    NVME_CMD_EFF_NCC        = 1 << 2,
    NVME_CMD_EFF_NIC        = 1 << 3,
    NVME_CMD_EFF_CCC        = 1 << 4,
    NVME_CMD_EFF_CSE_MASK   = 3 << 16,
    NVME_CMD_EFF_UUID_SEL   = 1 << 19,
};

enum NvmeLogIdentifier {
    NVME_LOG_SUPPORTED      = 0x00,
    NVME_LOG_ERROR_INFO     = 0x01,
    NVME_LOG_SMART_INFO     = 0x02,
    NVME_LOG_FW_SLOT_INFO   = 0x03,
    NVME_LOG_CHANGED_NS_LIST = 0x04,
    NVME_LOG_CMD_EFFECTS    = 0x05,
    NVME_LOG_DEV_SELF_TEST  = 0x06,
    NVME_LOG_TELEMETRY_HOST = 0x07,
    NVME_LOG_TELEMETRY_CTRL = 0x08,
    NVME_LOG_PLM_SET        = 0x0a,    /* Predictable Latency, plm=on */
    NVME_LOG_PLM_EVENTS     = 0x0b,    /* PL Event Aggregate, plm=on */
    NVME_LOG_ANA            = 0x0c,
    NVME_LOG_PERSISTENT_EVENT = 0x0d,
    NVME_LOG_LBA_STATUS     = 0x0e,
    NVME_LOG_FID_EFFECTS    = 0x12,
    NVME_LOG_MI_EFFECTS     = 0x13,
    NVME_LOG_LOCKDOWN       = 0x14,
    NVME_LOG_ENDGRP         = 0x09,
    NVME_LOG_ROTATIONAL     = 0x16,
    NVME_LOG_REACH_GROUPS   = 0x1a,
    NVME_LOG_REACH_ASSOCS   = 0x1b,
    NVME_LOG_FDP_CONFS      = 0x20,
    NVME_LOG_FDP_RUH_USAGE  = 0x21,
    NVME_LOG_FDP_STATS      = 0x22,
    NVME_LOG_FDP_EVENTS     = 0x23,
    NVME_LOG_POWER_MEAS     = 0x25,
    NVME_LOG_SANITIZE_NS_LIST = 0x7f,  /* sanitize_ns=on */
    NVME_LOG_CHANGED_ZONE_LIST  = 0xbf,
    NVME_LOG_RESV_NOTIFY        = 0x80,
    NVME_LOG_SANITIZE           = 0x81,
    NVME_LOG_CP_PROGRAM_LIST    = 0x82,     /* CP 1.2, 4.1.4 */
    NVME_LOG_CP_PROGRAM_TYPES   = 0x83,
    NVME_LOG_CP_MRS_LIST        = 0x84,
    NVME_LOG_FEMU_STATS         = 0xc0,    /* OCP SMART Extended with ocp=on */
    NVME_LOG_OCP_EREC           = 0xc1,    /* OCP Error Recovery, ocp=on */
    NVME_LOG_OCP_FWACT          = 0xc2,    /* OCP FW Activation History */
    NVME_LOG_OCP_LATENCY        = 0xc3,    /* OCP Latency Monitor, ocp=on */
    NVME_LOG_OCP_DEVCAP         = 0xc4,    /* OCP Device Capabilities, ocp=on */
    NVME_LOG_OCP_UNSUPP         = 0xc5,    /* OCP Unsupported Requirements */
    NVME_LOG_OCP_HWCOMP         = 0xc6,    /* OCP Hardware Component, ocp=on */
    NVME_LOG_OCP_TCG            = 0xc7,    /* OCP TCG Configuration, ocp=on */
    NVME_LOG_OCP_TSTR           = 0xc9,    /* OCP Telemetry String, ocp=on */
};

/* LID Supported and Effects data structure, one per log page identifier */
enum NvmeLidSupport {
    NVME_LIDS_LSUPP = 1 << 0,   /* the controller answers this identifier */
};

/*
 * Vendor-specific log page C0h: the emulator's own media counters. These used
 * to be written into the reserved area of the SMART log, which since NVMe Base
 * 2.0 is not reserved -- bytes 192 to 231 carry the composite temperature
 * times, the eight temperature sensors and the thermal transition counts, so
 * `nvme smart-log` reported page counters as temperatures.
 *
 * The field offsets within the page are the ones the counters had within that
 * reserved area, so a reader changes the log it asks for and the base it
 * counts from, and nothing else.
 */
typedef struct FemuStatsLog {
    uint32_t    waf_x1000;        /* write amplification, scaled by 1000 */
    uint8_t     rsvd4[4];
    uint64_t    host_write_pages; /* pages the host asked to program */
    uint64_t    gc_write_pages;   /* pages relocated by garbage collection */
    uint64_t    nand_write_pages; /* pages actually programmed */
    uint64_t    max_block_reads;  /* reads of the most-read block since erase */
    uint64_t    read_reclaims;    /* lines rewritten because of read stress */
    uint64_t    retention_refreshes; /* lines rewritten because of age */
    uint64_t    buffer_reads;     /* host read pages the buffer saw */
    uint64_t    buffer_read_hits; /* of those, the pages it held */
    uint64_t    buffer_writes;    /* host write pages */
    uint64_t    buffer_write_hits; /* of those, the pages it already held */
    uint64_t    hybrid_switch_merges;
    uint64_t    hybrid_full_merges;
    uint64_t    hybrid_merge_erases;
    uint64_t    overworn_blocks;  /* in service past their erase limit */
    uint64_t    grown_bad_blocks; /* worn-out blocks taken out of service */
    uint64_t    retired_lines;    /* lines taken out of service */
    uint64_t    wl_relocations;   /* lines moved by wear levelling */
    uint64_t    wl_pages;         /* pages they copied, also at offset 16 */
    uint64_t    partial_page_writes; /* pages written only in part */
    uint64_t    plane_reads;      /* plane operations charged to NAND */
    uint64_t    plane_programs;
    uint64_t    plane_erases;
    uint64_t    energy_uj;        /* those times energy_*_nj, in uJ */
    uint64_t    gc_stalled_writes; /* host writes that collected first */
    uint64_t    gc_stall_passes;  /* collection passes they ran */
    uint64_t    buffer_full_destages; /* writes that emptied a full buffer */
    uint64_t    cq_full_completions; /* completions held for a full CQ */
    uint64_t    pace_copies;      /* pages paced steps copied, also at 16 */
    uint64_t    pace_lines;       /* lines paced collection finished */
    uint64_t    pace_takeovers;   /* paced lines a forced pass finished */
    uint64_t    gc_copyback_pages; /* pages moved on their die, also at 16 */
    uint64_t    pd_open_reclaims; /* lines rewritten for open-block reads */
    uint64_t    pd_pad_pages;     /* pages programmed to close open lines */
    uint64_t    pd_pad_closes;    /* lines or units those pads closed */
    uint64_t    map_write_pages;  /* translation pages programmed (dftl) */
    uint64_t    map_read_pages;   /* translation pages read (dftl) */
    uint64_t    rber_retry_reads; /* host page reads with a read retry */
    uint64_t    rber_retry_passes; /* read-retry page reads */
    uint64_t    rber_soft_reads;  /* host page reads with a soft decode */
    uint64_t    rber_limit_reads; /* host page reads past the decode limit */
    uint64_t    erase_failures;   /* blocks an erase failure killed */
    uint64_t    gc_fw_pages;      /* GC moves with a firmware slot */
    uint64_t    gc_fw_ns;         /* firmware time of those slots, ns */
    /*
     * plm=on: the GC of the last NDWIN that ended, from its entry to its
     * exit, Set 14h hold included (femu_plm_stats()). Zero with plm=off.
     */
    uint64_t    plm_ndwins;       /* NDWIN entries since realize */
    uint64_t    plm_nd_seq;       /* the entry the fields below cover */
    uint64_t    plm_nd_ms;        /* its length */
    uint64_t    plm_nd_target;    /* free line target (plm_ndwin_lines) */
    uint64_t    plm_nd_free0;     /* free lines at its start */
    uint64_t    plm_nd_free1;     /* free lines at its end */
    uint64_t    plm_nd_victims0;  /* lines in the victim queue at its start */
    uint64_t    plm_nd_ahead0_ns; /* media work booked ahead at its start */
    uint64_t    plm_nd_ahead_max_ns; /* most of it after a GC pass */
    uint64_t    plm_nd_copies;    /* pages GC moved */
    uint64_t    plm_nd_erases;    /* blocks erased */
    uint64_t    plm_nd_gc_lun_ns; /* LUN time GC booked, all LUNs */
    uint64_t    plm_nd_bg_victims; /* victims of background passes */
    uint64_t    plm_nd_prep_victims; /* of preparation steps */
    uint64_t    plm_nd_forced_victims; /* of other forced passes */
    uint64_t    plm_nd_gc_wall_ns; /* FTL thread time in GC passes */
    uint64_t    plm_gc_lun_ns;    /* LUN time GC booked since realize */
    uint64_t    plm_luns;         /* LUNs of NVM Set 1 */
    uint8_t     rsvd496[16];
} FemuStatsLog;

/*
 * The header of the Telemetry Host-Initiated and Controller-Initiated log
 * pages (Base 2.3, Figures 218 and 220), followed in the log by 512-byte data
 * blocks.
 */
typedef struct QEMU_PACKED NvmeTelemetryLog {
    uint8_t     lid;
    uint8_t     rsvd1[4];
    uint8_t     ieee[3];
    uint16_t    da1lb;              /* last block of each data area */
    uint16_t    da2lb;
    uint16_t    da3lb;
    uint8_t     rsvd14[2];
    uint32_t    da4lb;
    uint8_t     rsvd20[360];
    uint8_t     scope;              /* 01h: the controller */
    uint8_t     dgn;                /* data generation number */
    uint8_t     tcda;               /* controller-initiated data available */
    uint8_t     tcdgn;
    uint8_t     rid[128];           /* reason identifier */
} NvmeTelemetryLog;

typedef struct NvmePSD {
    uint16_t    mp;
    uint16_t    reserved;
    uint32_t    enlat;
    uint32_t    exlat;
    uint8_t     rrt;
    uint8_t     rrl;
    uint8_t     rwt;
    uint8_t     rwl;
    uint8_t     resv[16];
} NvmePSD;

#define NVME_IDENTIFY_DATA_SIZE 4096

/*
 * Command set versions in the VER field of the I/O Command Set specific
 * Identify Controller structure (CNS 06h): MJR in bits 31:16, MNR in 15:8,
 * TER in 7:0. NVM 1.1 and ZNS 1.2 belong to Base 2.1, which FEMU reports.
 */
#define NVME_NVM_SPEC_VER       (0x00010100)
#define NVME_ZNS_SPEC_VER       (0x00010200)

enum NvmeIdCns {
    NVME_ID_CNS_NS                    = 0x00,
    NVME_ID_CNS_CTRL                  = 0x01,
    NVME_ID_CNS_NS_ACTIVE_LIST        = 0x02,
    NVME_ID_CNS_NS_DESCR_LIST         = 0x03,
    NVME_ID_CNS_NVMSET_LIST           = 0x04,
    NVME_ID_CNS_CS_NS                 = 0x05,
    NVME_ID_CNS_CS_CTRL               = 0x06,
    NVME_ID_CNS_NS_CS_INDEP           = 0x08,
    NVME_ID_CNS_NS_FMT                = 0x09,  /* NVM NS for a format index */
    NVME_ID_CNS_CS_NS_FMT             = 0x0a,  /* CSI-specific NS for a format index */
    NVME_ID_CNS_CS_NS_ACTIVE_LIST     = 0x07,
    NVME_ID_CNS_NS_PRESENT_LIST       = 0x10,
    NVME_ID_CNS_NS_PRESENT            = 0x11,
    NVME_ID_CNS_NS_CTRL_LIST          = 0x12,
    NVME_ID_CNS_CTRL_LIST             = 0x13,
    NVME_ID_CNS_PRIMARY_CTRL_CAP      = 0x14,
    NVME_ID_CNS_SECONDARY_CTRL_LIST   = 0x15,
    NVME_ID_CNS_UUID_LIST             = 0x17,
    NVME_ID_CNS_ENDGRP_LIST           = 0x19,
    NVME_ID_CNS_CS_NS_PRESENT_LIST    = 0x1a,
    NVME_ID_CNS_CS_NS_PRESENT         = 0x1b,
    NVME_ID_CNS_IO_COMMAND_SET        = 0x1c,
    NVME_ID_CNS_NS_CS_INDEP_PRESENT   = 0x1f,
};

typedef struct QEMU_PACKED NvmeIdCtrl {
    uint16_t    vid;
    uint16_t    ssvid;
    uint8_t     sn[20];
    uint8_t     mn[40];
    uint8_t     fr[8];
    uint8_t     rab;
    uint8_t     ieee[3];
    uint8_t     cmic;
    uint8_t     mdts;
    uint16_t    cntlid;
    uint32_t    ver;
    uint32_t    rtd3r;
    uint32_t    rtd3e;
    uint32_t    oaes;
    uint32_t    ctratt;
    uint16_t    rrls;
    uint8_t     bpcap;
    uint8_t     rsvd103[8];
    uint8_t     cntrltype;
    uint8_t     fguid[16];
    uint8_t     rsvd128[6];
    uint8_t     crcap;          /* Controller Reachability Capabilities */
    uint8_t     rsvd135[118];
    uint8_t     nvmsr;          /* NVM Subsystem Report */
    uint8_t     vwci;           /* VPD Write Cycle Information */
    uint8_t     mec;            /* Management Endpoint Capabilities */
    uint16_t    oacs;
    uint8_t     acl;
    uint8_t     aerl;
    uint8_t     frmw;
    uint8_t     lpa;
    uint8_t     elpe;
    uint8_t     npss;
    uint8_t     avscc;
    uint8_t     apsta;
    uint16_t    wctemp;
    uint16_t    cctemp;
    uint16_t    mtfa;
    uint32_t    hmpre;
    uint32_t    hmmin;
    uint8_t     tnvmcap[16];
    uint8_t     unvmcap[16];
    uint32_t    rpmbs;
    uint16_t    edstt;
    uint8_t     dsto;
    uint8_t     fwug;
    uint16_t    kas;
    uint16_t    hctma;
    uint16_t    mntmt;
    uint16_t    mxtmt;
    uint32_t    sanicap;
    uint32_t    hmminds;
    uint16_t    hmmaxd;
    uint16_t    nsetidmax;
    uint16_t    endgidmax;
    uint8_t     anatt;          /* ANA Transition Time, s */
    uint8_t     anacap;
    uint32_t    anagrpmax;
    uint32_t    nanagrpid;
    uint32_t    pels;           /* Persistent Event log size, 64 KiB units */
    uint8_t     rsvd356[2];
    uint8_t     kpioc;          /* Key Per I/O: KPIOS bit 0, KPIOSC bit 1 */
    uint8_t     rsvd359;
    uint16_t    mptfawr;        /* Max Processing Time for FW Activation w/o Reset */
    uint8_t     rsvd362[23];
    uint8_t     mups;           /* Maximum Unlimited Power Scale */
    uint8_t     rsvd386[4];
    uint16_t    mup;            /* Maximum Unlimited Power */
    uint16_t    ipmsr;          /* Interval Power Measurement Sample Rate */
    uint16_t    msmt;           /* Maximum Stop Measurement Time, min */
    uint8_t     rsvd396[116];
    uint8_t     sqes;
    uint8_t     cqes;
    uint16_t    maxcmd;
    uint32_t    nn;
    uint16_t    oncs;
    uint16_t    fuses;
    uint8_t     fna;
    uint8_t     vwc;
    uint16_t    awun;
    uint16_t    awupf;
    uint8_t     nvscc;
    uint8_t     nwpc;           /* Namespace Write Protection Capabilities */
    uint16_t    acwu;
    uint16_t    ocfs;           /* Copy descriptor formats offered */
    uint32_t    sgls;
    uint8_t     rsvd540[228];
    uint8_t     subnqn[256];
    uint8_t     rsvd1024[1024];
    NvmePSD     psd[32];
    uint8_t     vs[1024];
} NvmeIdCtrl;

enum NvmeIdCtrlOacs {
    NVME_OACS_SECURITY      = 1 << 0,
    NVME_OACS_FORMAT        = 1 << 1,
    NVME_OACS_FW            = 1 << 2,
    NVME_OACS_NS_MGMT       = 1 << 3,
    NVME_OACS_DST           = 1 << 4,
    NVME_OACS_DIRECTIVES    = 1 << 5,
    NVME_OACS_MI            = 1 << 6,
    NVME_OACS_VIRT_MGMT     = 1 << 7,
    NVME_OACS_DBBUF         = 1 << 8,
    NVME_OACS_GLSS          = 1 << 9,
    NVME_OACS_CFLS          = 1 << 10,
};

/* Format NVM Attributes: bit 2 is Cryptographic Erase Supported */
enum NvmeIdCtrlFna {
    NVME_FNA_CRYES          = 1 << 2,
};

enum NvmeIdCtrlOncs {
    NVME_ONCS_COMPARE       = 1 << 0,
    NVME_ONCS_WRITE_UNCORR  = 1 << 1,
    NVME_ONCS_DSM           = 1 << 2,
    NVME_ONCS_WRITE_ZEROS   = 1 << 3,
    NVME_ONCS_FEATURES      = 1 << 4,
    NVME_ONCS_RESRVATIONS   = 1 << 5,
    NVME_ONCS_TIMESTAMP     = 1 << 6,
    NVME_ONCS_VERIFY        = 1 << 7,
    NVME_ONCS_COPY          = 1 << 8,
    NVME_ONCS_NVMCSA        = 1 << 9,
};

enum NvmeIdCtrlFrmw {
    NVME_FRMW_SLOT1_RO = 1 << 0,
};

enum NvmeIdCtrlLpa {
    NVME_LPA_NS_SMART = 1 << 0,
    NVME_LPA_CSE      = 1 << 1,
    NVME_LPA_EXTENDED = 1 << 2,
    NVME_LPA_TELEMETRY = 1 << 3,
    NVME_LPA_PERSISTENT_EVENT = 1 << 4,
    NVME_LPA_DA4      = 1 << 6,
};

/* Persistent Event log event types (Base 2.3, Figure 233) */
enum NvmePelEventType {
    NVME_PEL_SMART_SNAPSHOT     = 0x01,
    NVME_PEL_FW_COMMIT          = 0x02,
    NVME_PEL_TIMESTAMP_CHANGE   = 0x03,
    NVME_PEL_POWER_ON_RESET     = 0x04,
    NVME_PEL_HW_ERROR           = 0x05,
    NVME_PEL_CHANGE_NS          = 0x06,
    NVME_PEL_FORMAT_START       = 0x07,
    NVME_PEL_FORMAT_COMPLETION  = 0x08,
    NVME_PEL_SANITIZE_START     = 0x09,
    NVME_PEL_SANITIZE_COMPLETION = 0x0a,
    NVME_PEL_SET_FEATURE        = 0x0b,
    NVME_PEL_TELEMETRY_CREATED  = 0x0c,
};

#define NVME_CTRL_SQES_MIN(sqes) ((sqes) & 0xf)
#define NVME_CTRL_SQES_MAX(sqes) (((sqes) >> 4) & 0xf)
#define NVME_CTRL_CQES_MIN(cqes) ((cqes) & 0xf)
#define NVME_CTRL_CQES_MAX(cqes) (((cqes) >> 4) & 0xf)

typedef struct NvmeIcVector NvmeIcVector;

typedef struct NvmeFeatureVal {
    uint32_t    arbitration;
    uint32_t    power_mgmt;
    uint32_t    temp_thresh;        /* over-temperature threshold, K */
    uint32_t    temp_thresh_under;  /* under-temperature threshold, K */
    uint32_t    volatile_wc;
    uint32_t    nr_io_queues;
    uint32_t    int_coalescing;
    uint32_t    *int_vector_config;
    NvmeIcVector *ic_vec;       /* nr_io_queues + 1 vectors */
    uint32_t    write_atomicity;
    uint32_t    async_config;
    uint32_t    sw_prog_marker;
    uint16_t    lsiri;      /* LBA Status Information Report Interval */
    uint8_t     host_behavior[512]; /* Host Behavior Support (16h) */
} NvmeFeatureVal;

#define NVME_ARB_AB(arb)        (arb & 0x7)
#define NVME_ARB_LPW(arb)       ((arb >> 8) & 0xff)
#define NVME_ARB_MPW(arb)       ((arb >> 16) & 0xff)
#define NVME_ARB_HPW(arb)       ((arb >> 24) & 0xff)
/* the reset value: AB 7 (no burst limit), HPW 31, MPW 15, LPW 7 */
#define NVME_ARB_DEFAULT        0x1f0f0707

#define NVME_INTC_THR(intc)     (intc & 0xff)
#define NVME_INTC_TIME(intc)    ((intc >> 8) & 0xff)

#define NVME_ERR_REC_DULBE(err_rec) (err_rec & 0x10000)

enum NvmeFeatureIds {
    NVME_ARBITRATION                = 0x1,
    NVME_KV_FEAT_CONFIG             = 0x20, /* Key Value Configuration */
    NVME_POWER_MANAGEMENT           = 0x2,
    NVME_LBA_RANGE_TYPE             = 0x3,
    NVME_TEMPERATURE_THRESHOLD      = 0x4,
    NVME_ERROR_RECOVERY             = 0x5,
    NVME_VOLATILE_WRITE_CACHE       = 0x6,
    NVME_NUMBER_OF_QUEUES           = 0x7,
    NVME_INTERRUPT_COALESCING       = 0x8,
    NVME_INTERRUPT_VECTOR_CONF      = 0x9,
    NVME_WRITE_ATOMICITY            = 0xa,
    NVME_ASYNCHRONOUS_EVENT_CONF    = 0xb,
    NVME_AUTO_PST                   = 0xc,
    NVME_HOST_MEM_BUFFER            = 0xd,
    NVME_TIMESTAMP                  = 0xe,
    NVME_HCTM                       = 0x10, /* Host Controlled Thermal Mgmt */
    NVME_READ_RECOVERY              = 0x12, /* Read Recovery Level, rrl=on */
    NVME_PLM_CONFIG                 = 0x13, /* PLM Config, plm=on */
    NVME_PLM_WINDOW                 = 0x14, /* PLM Window, plm=on */
    NVME_LBA_STATUS_ATTR            = 0x15, /* NVM 1.2, 4.1.3.5 */
    NVME_HOST_BEHAVIOR_SUPPORT      = 0x16,
    NVME_COMMAND_SET_PROFILE        = 0x19,
    NVME_SPINUP_CONTROL             = 0x1a,
    NVME_FDP_MODE                   = 0x1d,
    NVME_FDP_EVENTS                 = 0x1e,
    NVME_POWER_LIMIT                = 0x23, /* power_limit=on */
    NVME_NS_WRITE_PROTECT           = 0x84, /* ns_wp=on */
    NVME_POWER_MEAS                 = 0x25, /* power_meas=on */
    NVME_SOFTWARE_PROGRESS_MARKER   = 0x80,
    NVME_HOST_IDENTIFIER            = 0x81,
    NVME_RESV_NOTIFY_MASK           = 0x82,
    NVME_RESV_PERSISTENCE           = 0x83,
    NVME_OCP_EVENT_INJECTION        = 0xc0,  /* OCP 2.7, ocp=on */
    NVME_OCP_PLP_FAIL_MODE          = 0xc2,  /* OCP 2.7, DP-CFG-6 A */
    NVME_OCP_CLEAR_PCIE_ERRORS      = 0xc3,  /* OCP 2.7, ocp=on */
    NVME_OCP_LATENCY_MONITOR        = 0xc5,  /* OCP 2.7, ocp=on */
    NVME_OCP_PLP_HEALTH_INTERVAL    = 0xc6,  /* OCP 2.7, ocp=on */
    NVME_OCP_DSSD_POWER_STATE       = 0xc7,  /* OCP 2.7, ocp=on */
    NVME_OCP_TELEMETRY_PROFILE      = 0xc8,  /* OCP 2.7, ocp=on */
    NVME_OCP_DSSD_AEN_CONFIG        = 0xc9,  /* OCP 2.7, ocp=on */
    NVME_OCP_IDLE_WAKE_UP           = 0xca,  /* OCP 2.7, ocp=on */
    NVME_FID_MAX                    = 0x100
};

typedef enum NvmeFeatureCap {
    NVME_FEAT_CAP_SAVE      = 1 << 0,
    NVME_FEAT_CAP_NS        = 1 << 1,
    NVME_FEAT_CAP_CHANGE    = 1 << 2,
} NvmeFeatureCap;

typedef enum NvmeGetFeatureSelect {
    NVME_GETFEAT_SELECT_CURRENT = 0x0,
    NVME_GETFEAT_SELECT_DEFAULT = 0x1,
    NVME_GETFEAT_SELECT_SAVED   = 0x2,
    NVME_GETFEAT_SELECT_CAP     = 0x3,
} NvmeGetFeatureSelect;

/* CDW10 of Get/Set Features: the identifier, the selector, the save bit */
#define NVME_GETSETFEAT_FID(dw10)   ((dw10) & 0xff)
#define NVME_GETFEAT_SELECT(dw10)   (((dw10) >> 8) & 0x7)
#define NVME_SETFEAT_SAVE(dw10)     (((dw10) >> 31) & 0x1)

typedef struct NvmeRangeType {
    uint8_t     type;
    uint8_t     attributes;
    uint8_t     rsvd2[14];
    uint64_t    slba;
    uint64_t    nlb;
    uint8_t     guid[16];
    uint8_t     rsvd48[16];
} NvmeRangeType;

typedef struct NvmeLBAF {
    uint16_t    ms;
    uint8_t     lbads;
    uint8_t     rp;
} NvmeLBAF;

#define NVME_NSID_BROADCAST 0xffffffff

/*
 * The NVM Command Set Identify Namespace data (CNS 05h, CSI 00h; NVM 1.2):
 * an extended LBA format per format, whose bits 8:7 (PIF) select the
 * protection information guard.
 */
typedef struct QEMU_PACKED FemuIdNsNvm {
    uint64_t    lbstm;
    uint8_t     pic;
    uint8_t     rsvd9[3];
    uint32_t    elbaf[64];
    uint32_t    npdgl;
    uint32_t    nprg;
    uint32_t    npra;
    uint32_t    nors;
    uint32_t    npdal;
    uint8_t     rsvd288[3808];
} FemuIdNsNvm;

typedef struct NvmeIdNs {
    uint64_t    nsze;
    uint64_t    ncap;
    uint64_t    nuse;
    uint8_t     nsfeat;
    uint8_t     nlbaf;
    uint8_t     flbas;
    uint8_t     mc;
    uint8_t     dpc;
    uint8_t     dps;
    uint8_t     nmic;
    uint8_t     rescap;
    uint8_t     fpi;
    uint8_t     dlfeat;
    uint16_t    nawun;
    uint16_t    nawupf;
    uint16_t    nacwu;
    uint16_t    nabsn;
    uint16_t    nabo;
    uint16_t    nabspf;
    uint16_t    noiob;
    uint8_t     nvmcap[16];
    uint16_t    npwg;
    uint16_t    npwa;
    uint16_t    npdg;
    uint16_t    npda;
    uint16_t    nows;
    uint16_t    mssrl;          /* Copy: blocks in one source range */
    uint32_t    mcl;            /* Copy: blocks in one command */
    uint8_t     msrc;           /* Copy: source ranges, 0's based */
    uint8_t     kpios;          /* KPIOENS bit 0, KPIOSNS bit 1 */
    uint8_t     rsvd82[10];     /* KPIODAAG (87:84) is 0: one LBA */
    uint32_t    anagrpid;       /* bytes 95:92 */
    uint8_t     rsvd96[3];
    uint8_t     nsattr;         /* bit 0: Currently Write Protected */
    uint16_t    nvmsetid;
    uint16_t    endgid;
    uint8_t     nguid[16];
    uint64_t    eui64;
    NvmeLBAF    lbaf[16];
    uint8_t     rsvd192[192];
    uint8_t     vs[3712];
} NvmeIdNs;

typedef struct QEMU_PACKED NvmeIdNsDescr {
    uint8_t nidt;
    uint8_t nidl;
    uint8_t rsvd2[2];
} NvmeIdNsDescr;

enum NvmeNsIdentifierLength {
    NVME_NIDL_EUI64             = 8,
    NVME_NIDL_NGUID             = 16,
    NVME_NIDL_UUID              = 16,
    NVME_NIDL_CSI               = 1,
};

enum NvmeNsIdentifierType {
    NVME_NIDT_EUI64             = 0x01,
    NVME_NIDT_NGUID             = 0x02,
    NVME_NIDT_UUID              = 0x03,
    NVME_NIDT_CSI               = 0x04,
};

#define NVME_ID_NS_NSFEAT_THIN(nsfeat)      ((nsfeat & 0x1))
#define NVME_ID_NS_FLBAS_EXTENDED(flbas)    ((flbas >> 4) & 0x1)
#define NVME_ID_NS_FLBAS_INDEX(flbas)       ((flbas & 0xf))
#define NVME_ID_NS_MC_SEPARATE(mc)          ((mc >> 1) & 0x1)
#define NVME_ID_NS_MC_EXTENDED(mc)          ((mc & 0x1))
#define NVME_ID_NS_DPC_LAST_EIGHT(dpc)      ((dpc >> 4) & 0x1)
#define NVME_ID_NS_DPC_FIRST_EIGHT(dpc)     ((dpc >> 3) & 0x1)
#define NVME_ID_NS_DPC_TYPE_3(dpc)          ((dpc >> 2) & 0x1)
#define NVME_ID_NS_DPC_TYPE_2(dpc)          ((dpc >> 1) & 0x1)
#define NVME_ID_NS_DPC_TYPE_1(dpc)          ((dpc & 0x1))
#define NVME_ID_NS_DPC_TYPE_MASK            0x7

enum NvmeIdNsDps {
    DPS_TYPE_NONE   = 0,
    DPS_TYPE_1      = 1,
    DPS_TYPE_2      = 2,
    DPS_TYPE_3      = 3,
    DPS_TYPE_MASK   = 0x7,
    DPS_FIRST_EIGHT = 8,
};

static inline void nvme_check_size(void)
{
    QEMU_BUILD_BUG_ON(sizeof(NvmeAerResult) != 4);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCqe) != 16);
    QEMU_BUILD_BUG_ON(sizeof(NvmeDsmRange) != 16);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeDeleteQ) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCreateCq) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCreateSq) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeIdentify) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeRwCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeDsmCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeRangeType) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeErrorLog) != 64);
    /* Base 2.1 Figure 205 */
    QEMU_BUILD_BUG_ON(offsetof(NvmeErrorLog, csi) != 30);
    QEMU_BUILD_BUG_ON(offsetof(NvmeErrorLog, opc) != 31);
    QEMU_BUILD_BUG_ON(offsetof(NvmeErrorLog, ttsi) != 40);
    QEMU_BUILD_BUG_ON(offsetof(NvmeErrorLog, lpver) != 63);
    QEMU_BUILD_BUG_ON(sizeof(NvmeFwSlotInfoLog) != 512);
    QEMU_BUILD_BUG_ON(sizeof(NvmeSmartLog) != 512);
    QEMU_BUILD_BUG_ON(sizeof(FemuStatsLog) != 512);
    QEMU_BUILD_BUG_ON(offsetof(FemuStatsLog, rber_retry_reads) != 296);
    QEMU_BUILD_BUG_ON(offsetof(FemuStatsLog, rber_limit_reads) != 320);
    QEMU_BUILD_BUG_ON(offsetof(FemuStatsLog, erase_failures) != 328);
    QEMU_BUILD_BUG_ON(offsetof(FemuStatsLog, plm_ndwins) != 352);
    QEMU_BUILD_BUG_ON(offsetof(FemuStatsLog, plm_luns) != 488);
    QEMU_BUILD_BUG_ON(sizeof(NvmeTelemetryLog) != 512);
    QEMU_BUILD_BUG_ON(sizeof(NvmeIdCtrl) != 4096);
    QEMU_BUILD_BUG_ON(sizeof(NvmeIdNs) != 4096);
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

/* Async Event Configuration, bits 7:0: which SMART warnings raise an event */
#define NVME_AEC_SMART(aec) ((aec) & 0xff)
#define NVME_AEC_NS_ATTR    (1u << 8)
#define NVME_AEC_FW_ACTIVATION (1u << 9)
#define NVME_AEC_TELEMETRY  (1u << 10)  /* Telemetry Log Notices */
#define NVME_AEC_ANA_CHANGE (1u << 11)  /* ANA Change Notices */
#define NVME_AEC_PLEA       (1u << 12)  /* PL Event Aggregate Log Change */
/* LBA Status Information Poll Interval, 100 ms units; the LSIRI floor */
#define NVME_LSIPI          10
#define NVME_AER_INFO_ANA_CHANGE 0x03   /* notice: ANA Change */
#define NVME_AER_INFO_PLEA      0x04    /* notice: PL Event Aggregate Log */
#define NVME_AER_INFO_TELEMETRY 0x02    /* notice: Telemetry Log Changed */
#define NVME_AER_INFO_RESV_LOG  0x00    /* I/O specific: log 80h has pages */
#define NVME_AER_INFO_SANITIZED 0x01    /* I/O specific: sanitize done */
#define NVME_AER_INFO_SANITIZED_DEALLOC 0x02 /* ... with unexpected dealloc */
#define NVME_AER_INFO_FW_ACT    0x01    /* notice: Firmware Activation Starting */
#define NVME_AEC_ZDCN       (1u << 27)  /* Zone Descriptor Changed Notices */
#define NVME_AEC_RGCNS      (1u << 17)  /* Reachability Group Change Notices */

/*
 * An Async Event Request the controller is holding. The admin path builds its
 * completion on the stack rather than from a request object, so what has to be
 * kept is the identity of the entry to post once an event arrives.
 */
typedef struct NvmeAerHold {
    uint16_t cid;
    uint16_t sqid;
    uint16_t cqid;
    uint16_t sq_head;
} NvmeAerHold;

typedef struct NvmeAsyncEvent {
    QSIMPLEQ_ENTRY(NvmeAsyncEvent) entry;
    NvmeAerResult result;
    uint32_t nsid;      /* completion dword 1, for an event about a namespace */
} NvmeAsyncEvent;

/*
 * io_stages: one histogram per stage of an I/O command, in log2 buckets of
 * nanoseconds; bucket i holds [2^i, 2^(i+1)) ns and bucket 0 also holds 0.
 */
#define FEMU_STAGE_BUCKETS 40

enum {
    FEMU_STAGE_SUBMIT,          /* fetch to handoff to the FTL ring */
    FEMU_STAGE_FTL,             /* handoff to return from the FTL */
    FEMU_STAGE_HOLD,            /* return to ready: the later of due and return */
    FEMU_STAGE_POST_DELAY,      /* ready to the posted entry */
    FEMU_STAGE_TOTAL,           /* fetch to the posted entry */
    FEMU_STAGE_PAST_DUE,        /* due time to the posted entry; not in total */
    FEMU_STAGE_NR,
};

typedef struct FemuStageHist {
    uint64_t count;
    uint64_t sum_ns;
    uint64_t max_ns;
    uint64_t buckets[FEMU_STAGE_BUCKETS];
} FemuStageHist;

/* the commands whose total time fell in one bucket */
typedef struct FemuStageBand {
    uint64_t count;
    uint64_t total_ns;
    uint64_t past_due_ns;               /* sum of their past-due times */
} FemuStageBand;

/*
 * io_causes: FEMU_WAIT_* categories and FemuWaitParts live in
 * inc/femu-model.h so core storage models share them without nvme.h.
 */

enum { FEMU_STAGE_READ, FEMU_STAGE_WRITE, FEMU_STAGE_CLASSES };
/* io_causes also has a Flush class; the stage_ns sets do not */
#define FEMU_CAUSE_FLUSH    FEMU_STAGE_CLASSES
#define FEMU_CAUSE_CLASSES  (FEMU_STAGE_CLASSES + 1)

/*
 * io_causes: the Read or Write commands of a set by total-time bucket.
 * win counts each covered command once, under its largest cause, or
 * under FEMU_WAIT_NCAT (none); ns sums every critical-path cause of
 * every covered command; overlap_ns sums non-critical parallel branch
 * waits; residual_ns and model_ns track intrinsic service conservation.
 * uncovered counts the commands the FTL gave no causes.
 */
typedef struct FemuCauseTab {
    uint64_t win[FEMU_WAIT_NCAT + 1][FEMU_STAGE_BUCKETS];
    uint64_t ns[FEMU_WAIT_NCAT][FEMU_STAGE_BUCKETS];
    uint64_t overlap_ns[FEMU_WAIT_NCAT][FEMU_STAGE_BUCKETS];
    uint64_t residual_ns[FEMU_STAGE_BUCKETS];
    uint64_t model_ns[FEMU_STAGE_BUCKETS];
    uint64_t uncovered[FEMU_STAGE_BUCKETS];
} FemuCauseTab;

/* one per poller, written only by that poller */
typedef struct FemuStageSet {
    FemuStageHist st[FEMU_STAGE_NR];
    uint64_t returned_after_due;    /* back from the FTL after its due time */
    QemuSeqLock seq;                /* odd while the poller adds a command */
    FemuStageBand bands[FEMU_STAGE_BUCKETS];
    FemuCauseTab causes[FEMU_CAUSE_CLASSES];    /* io_causes, by class */
} FemuStageSet;

/* a firmware image FEMU holds in a slot (nvme-fw.c) */
typedef struct FemuFwImage {
    bool valid;
    char fr[8];
    uint32_t svn;               /* security version */
} FemuFwImage;

/* firmware slots, the running image and the staged download */
typedef struct FemuFw {
    FemuFwImage slot[8];        /* 1 to fw_slots; slot 1 is host read only */
    FemuFwImage running;
    uint8_t running_slot;
    uint8_t pending;            /* slot to run at the next reset, or 0 */
    uint32_t floor;             /* lowest security version allowed to run */
    char floor_fr[8];           /* revision that set it; zeros: no floor */
    uint8_t *stage;
    unsigned long *held;        /* 4 KiB units of stage the host sent */
    bool fresh;                 /* a Download since the last Commit or reset */
    /* the PEL event of the Commit in progress */
    bool reached;
    char old_fr[8];
    char req_fr[8];
} FemuFw;

/* one bucket set of the OCP latency monitor: 4 buckets x Read, Write, DSM */
typedef struct FemuOcpLatSet {
    uint32_t count[4][3];
    uint64_t stamp[4][3];       /* NVMe Timestamp at completion, or all ones */
    uint16_t lat_ms[4][3];      /* measured latency in ms; 0 is invalid */
    uint16_t units;             /* bit per pair: 1 = host Timestamp basis */
    /* not in the log: full-resolution latency, completion time, window end */
    int64_t lat_ns[4][3];
    int64_t done_ns[4][3];
    int64_t win_end[4][3];
} FemuOcpLatSet;

/* the host Timestamp baseline of the latency stamps (OCP 2.7 22.2.3.4) */
typedef struct FemuOcpLatBase {
    bool set;                   /* a host Timestamp arrived */
    uint64_t ms;                /* the value the host set */
    int64_t anchor_ms;          /* power-on milliseconds at that set */
    int64_t t;                  /* monitor clock at that set */
} FemuOcpLatBase;

/* the state a log read copies */
typedef struct FemuOcpLatState {
    bool enabled;
    uint16_t timer_threshold;   /* 5-minute steps; 0 = never move to static */
    uint8_t thr[4];             /* A to D: (v + 1) x 5 ms */
    uint16_t config;            /* bit per pair: 0 first event, 1 largest */
    uint8_t min_window;         /* 100 ms steps, mode 1 only */
    uint16_t debug_enable;
    int64_t epoch_ns;           /* start of the active interval */
    int64_t cfg_t;              /* the last C5h; older completions drop */
    int64_t pon_ms;             /* power-on time, for stamps without a host base */
    FemuOcpLatBase base, prev;  /* the latest host baseline, the one before */
    FemuOcpLatSet act, st;
} FemuOcpLatState;

/*
 * The OCP 2.7 latency monitor of one controller (feature C5h, log C3h).
 * Writers take @lock, then write under @seq; a log read only reads @seq.
 */
typedef struct FemuOcpLat {
    QemuMutex lock;
    QemuSeqLock seq;
    FemuOcpLatState s;
} FemuOcpLat;

typedef struct NvmeZoneChange {
    uint32_t zone;
    uint32_t gen;
} NvmeZoneChange;

/* A single-zone command keeps its only record in the request. */
typedef struct NvmeZoneChanges {
    union {
        NvmeZoneChange one;
        NvmeZoneChange *many;
    };
    uint32_t nr;
    uint32_t capacity;
} NvmeZoneChanges;

typedef struct NvmeRequest {
    /*
     * Cache line 0 (64 B): hot submission, FTL timing, and CQE fields
     * shared between the poller and FTL worker threads on every I/O.
     */
    struct NvmeSQueue       *sq;
    struct NvmeNamespace    *ns;
    uint64_t                slba;
    int64_t                 stime;
    int64_t                 expire_time;
    int64_t                 reqlat;
    NvmeCqe                 cqe;
    /*
     * Cache line 1 (64 B): hot command flags, poller free-list / pqueue
     * linkage, and timestamps.
     */
    uint32_t                nlb;
    uint16_t                status;
    uint16_t                is_write;
    uint16_t                ctrl;
    uint16_t                poller_idx; /* poller that submitted this request */
    uint16_t                ftl_shard;  /* owning shard when ftl_shards > 1 */
    bool                    ftl_multi_shard; /* spans stripes or flush/dsm */
    uint8_t                 cmd_opcode;
    /* a Write Zeroes that only deallocates programs no data */
    bool                    wz_deac;
    /* a Cancel found it before its FTL step (cancel=on, femu-cancel.c) */
    bool                    cancel;
    bool                    dsa_pending; /* async Intel DSA copy in flight */
    QTAILQ_ENTRY(NvmeRequest) entry;
    /* position in the priority queue for delay emulation */
    size_t                  pos;
    /* the submit time; stime moves past it when a write books the link */
    int64_t                 t_submit;
    /* when the CQE was written: one sample for every latency it feeds */
    int64_t                 t_cqe;
    /*
     * Bytes this command really moved, for the modes whose transfer size is not
     * a block count. Zero everywhere else; the block arithmetic applies there.
     */
    uint64_t                xfer_bytes;
    /* Cache line 2 (64 B): 64-byte NVMe command copy. */
    NvmeCmd                 cmd;

    struct NvmeCQueue       *cq;
    uint8_t                 *write_data; /* power-loss model, FTL owned */
    /*
     * fused_cw: a Compare carries the Write of its pair here until the pair
     * runs, with the staged bytes of each (nvme-fused.c)
     */
    struct NvmeRequest      *fused;
    uint8_t                 *fused_cmp;
    uint8_t                 *fused_wr;
    /* the pair ran: a later retirement keeps its status */
    bool                    fused_ran;
    /* the Write's error entry waits for its final status */
    bool                    fused_log;
    /* where a staging fault is in the command, 0 if none */
    uint16_t                fused_eloc;
    /* the bytes of the pair, fixed at staging */
    uint32_t                fused_bytes;
    uint64_t                meta_size;
    uint64_t                mptr;
    void                    *meta_buf;
    uint64_t                oc12_slba;
    uint64_t                *oc12_ppa_list;
    QEMUSGList              qsg;
    QEMUIOVector            iov;
    int64_t                 wake_ns;    /* PS3 exit latency first */
    /* the write paid its host-link transfer before the media */
    bool                    link_early;
    /* x-opal: served from the MBR shadow or as zeros, not the media */
    bool                    opal_synth;
    /* kpio: the key id of a tagged Write Zeroes, from its admission */
    uint64_t                kpio_kid;
    /* io_stages: when the poller handed it to the FTL ring, and got it back */
    int64_t                 t_handoff;
    int64_t                 t_return;
    /*
     * io_causes: the waits on the path that set the latency, and whether
     * the FTL filled them for this command
     */
    FemuIssue               issue;
    FemuWaitParts           wait;
    bool                    wait_covered;
    int64_t                 gcrt;

    /* ZNS */
    void                    *opaque;

    /*
     * The invalidation batch a linked CXL medium must apply before this
     * command completes, so its cache no longer holds what it replaced.
     */
    uint64_t                cxl_seq;

    /* DSM (Dataset Management) related fields */
    NvmeDsmRange    *dsm_ranges;
    int             dsm_nr_ranges;
    uint32_t        dsm_attributes;

    /*
     * Zones whose media reset the poller deferred to the FTL thread. See
     * zns_zone_reset_state().
     */
    NvmeZoneChanges zone_resets;

    /*
     * Zones a Finish moved to Full. The FTL thread programs what their
     * write caches still hold, and the command ends after that.
     */
    NvmeZoneChanges zone_finishes;
    /* a zoned write: the generation of its zone when it was placed */
    uint32_t        zone_gen;
    /* reservation preempt-and-abort generation observed at submission */
    uint32_t        resv_gen;

    /*
     * Placement identifiers a Reclaim Unit Handle Update named, in host order,
     * for the FTL thread, which owns the units behind them.
     */
    uint16_t        *fdp_pids;
    uint32_t        nr_fdp_pids;

    /* FDP (Flexible Data Placement) */
    uint16_t        fdp_dspec;
    uint8_t         fdp_dtype;

    /*
     * Set by a mode that finishes the command on a thread of its own. The
     * poller hands the request to it instead of the FTL ring, and the mode
     * puts it on that poller's completion ring when it is done.
     */
    void            (*defer)(FemuCtrl *n, struct NvmeRequest *req, int poller);

    /*
     * The program and Memory Range Set an Execute on a compute namespace
     * holds until its completion is posted or the command is dropped; zero
     * when it holds none. See femu_csd_req_done().
     */
    uint64_t        csd_use;

    /*
     * End-of-life admission (FemuCtrl.eol_admit): the pages this write holds
     * in its namespace's reserve until the FTL is done with it, whether it
     * holds any, and whether the media was read-only when it came in.
     */
    uint32_t        eol_pages;
    bool            eol_held;
    bool            eol_ro;
    /*
     * events_file: the lie a command line selected for this command, a
     * FEMU_FS_ACT_*, or 0. Set and cleared in one FTL step.
     */
    uint8_t         fs_lie;
    /*
     * events_file hang: set in the FTL step of a command that a hang line
     * selected. Its poller then keeps it on n->fs_hung with no CQE.
     */
    uint8_t         fs_hang;
    /*
     * events_file wb-fail: the fault slot (from 1) whose mark this Write
     * puts on the pages it buffers, or 0. Set and cleared in one FTL step.
     */
    uint16_t        fs_wbf;
    /*
     * events_file delay: the ms a delay line adds to this completion, or
     * 0. The FTL step sets it; the poller adds it after the shared link,
     * engine and firmware bookings, so it moves no other command.
     */
    uint32_t        fs_delay_ms;
    /*
     * The wb-fail report=once failures this completion holds: they are
     * consumed when its CQE posts, and pending again if it never does.
     */
    uint64_t        wbf_tok;
    /*
     * events_file hang: the line (from 1), its match count and the id of
     * the select record, for the records of a hung command.
     */
    uint16_t        fs_line;
    uint64_t        fs_match;
    uint64_t        fs_cause;
} NvmeRequest;

/*
 * A check that failed only after it read the stored data still read the
 * media, so the FTL charges that read: a miscompare, or a protection error
 * of a Verify, which checks stored data only. A Compare checks the host
 * buffer's protection first, so its protection errors may not have read
 * anything. The I/O layer sets req->slba and req->nlb before either check.
 */
static inline bool nvme_req_media_checked(const NvmeRequest *req)
{
    uint16_t sc = req->status & 0x7ff;

    switch (req->cmd.opcode) {
    case NVME_CMD_COMPARE:
        return sc == NVME_CMP_FAILURE;
    case NVME_CMD_VERIFY:
        return sc == NVME_E2E_GUARD_ERROR || sc == NVME_E2E_APP_ERROR ||
               sc == NVME_E2E_REF_ERROR;
    default:
        return false;
    }
}

typedef struct DMAOff {
    QEMUSGList *qsg;
    int ndx;
    dma_addr_t ptr;
    dma_addr_t len;
} DMAOff;

enum {
    FEMU_SHUT_NONE,
    FEMU_SHUT_DONE,
    FEMU_SHUT_FAILED,   /* a flush failed: no shutdown until a reset */
    FEMU_SHUT_PROGRESS, /* shutdown_ms: SHST 01b until the timer */
};

enum {
    FEMU_TIM_BOOKED_CMD_IN      = 1u << 0,
    FEMU_TIM_BOOKED_FW_SUBMIT   = 1u << 1,
    FEMU_TIM_BOOKED_DPU         = 1u << 2,
    FEMU_TIM_BOOKED_PAYLOAD_IN  = 1u << 3,
    FEMU_TIM_BOOKED_PAYLOAD_OUT = 1u << 4,
    FEMU_TIM_BOOKED_DRAM_CRYPTO = 1u << 5,
    FEMU_TIM_BOOKED_FW_COMPLETE = 1u << 6,
    FEMU_TIM_BOOKED_CMD_OUT     = 1u << 7,
};

enum {
    FEMU_FW_STAGE_COMPLETE = 0,
    FEMU_FW_STAGE_SUBMIT   = 1,
    FEMU_FW_STAGE_SPLIT    = 2,
};

typedef struct FemuReqTiming {
    int64_t  arrival_ns;
    int64_t  submit_fw_done_ns;
    int64_t  ingress_done_ns;
    int64_t  media_ready_ns;
    int64_t  media_done_ns;
    int64_t  egress_done_ns;
    int64_t  complete_fw_done_ns;
    uint32_t booked_mask;
} FemuReqTiming;

typedef struct NvmeSQueue {
    struct FemuCtrl *ctrl;
    uint8_t     phys_contig;
    uint8_t     qprio;          /* QPRIO of Create I/O SQ: 0 urgent to 3 low */
    uint16_t    sqid;
    uint16_t    cqid;
    uint8_t     hiops_ram_hint;
    uint32_t    head;
    uint32_t    tail;
    uint32_t    size;
    uint64_t    dma_addr;
    uint64_t    dma_addr_hva;
    uint64_t    dma_map_len;    /* bytes mapped at dma_addr_hva */
    uint64_t    *prp_list;
    NvmeRequest *io_req;
    FemuReqTiming *req_timing;  /* sidecar when timing models are on */
    struct NvmeCplGroup *backlog;
    QTAILQ_HEAD(sq_req_list, NvmeRequest) req_list;
    QTAILQ_HEAD(out_req_list, NvmeRequest) out_req_list;
    QTAILQ_ENTRY(NvmeSQueue) entry;

    uint64_t    db_addr;
    uint64_t    db_addr_hva;
    uint64_t    eventidx_addr;
    uint64_t    eventidx_addr_hva;
    uint32_t    last_eventidx;
    /*
     * Commands an Abort found still queued, by slot: the CID as it appears
     * in the entry, with NVME_ABORT_MARKED set. Kept here because only the
     * host writes the queue itself.
     */
    uint32_t    *abort_cid;
    uint32_t    nr_aborts;
} NvmeSQueue;

static inline FemuReqTiming *nvme_req_timing(const NvmeRequest *req)
{
    NvmeSQueue *sq = req->sq;

    return (sq && sq->req_timing) ? &sq->req_timing[req - sq->io_req] : NULL;
}

/* Queue depths need not be powers of two. Positions are already in range. */
static inline uint32_t nvme_ring_next(uint32_t pos, uint32_t size)
{
    return pos + 1 == size ? 0 : pos + 1;
}

static inline uint32_t nvme_ring_prev(uint32_t pos, uint32_t size)
{
    return pos ? pos - 1 : size - 1;
}

static inline void nvme_inc_sq_head(NvmeSQueue *sq)
{
    sq->head = nvme_ring_next(sq->head, sq->size);
}

static inline bool nvme_sq_empty(const NvmeSQueue *sq)
{
    return sq->head == qatomic_read(&sq->tail);
}

typedef struct NvmeCQueue {
    struct FemuCtrl *ctrl;
    uint8_t     phys_contig;
    uint8_t     phase;
    uint16_t    cqid;
    uint16_t    irq_enabled;
    uint32_t    head;
    uint32_t    tail;
    uint32_t    vector;
    uint32_t    size;
    uint64_t    dma_addr;
    uint64_t    dma_addr_hva;
    uint64_t    dma_map_len;    /* bytes mapped at dma_addr_hva */
    uint64_t    *prp_list;
    EventNotifier guest_notifier;
    QEMUTimer   *timer;
    QEMUBH      *irq_bh;        /* notifies when there is no irqfd route */
    QTAILQ_HEAD(sq_list, NvmeSQueue) sq_list;
    QTAILQ_HEAD(cq_req_list, NvmeRequest) req_list;
    int32_t     virq;
    bool        irqfd_on;       /* pollers may signal guest_notifier */
    bool        irqfd_attached; /* guest_notifier is attached to virq (BQL) */
    uint32_t    irqfd_users;    /* pollers that may signal guest_notifier */
    MSIMessage  msg;
    uint64_t    db_addr;
    uint64_t    db_addr_hva;
    uint64_t    eventidx_addr;
    uint64_t    eventidx_addr_hva;
    uint32_t    last_eventidx;
    QemuSpin    post_lock;      /* held to post when pollers share the queue */
    bool        is_active;
} NvmeCQueue;

/*
 * One FIFO per (poller, CQ) pair with at least one attached SQ. Only
 * nonempty FIFOs are linked into the poller's retry list. The poller
 * owns the links and requests unless the dataplane is paused.
 */
typedef QTAILQ_HEAD(, NvmeCplGroup) NvmeCplBacklog;

typedef struct NvmeCplGroup {
    QTAILQ_ENTRY(NvmeCplGroup) entry;
    union cq_req_list pending;
    NvmeCplBacklog *owner;
    NvmeCQueue *cq;
    unsigned users; /* SQ references, changed under the BQL */
    bool full; /* FIFO head is waiting for CQ space */
} NvmeCplGroup;

static inline void nvme_backlog_push(NvmeRequest *req)
{
    NvmeCplGroup *group = req->sq->backlog;

    if (QTAILQ_EMPTY(&group->pending)) {
        group->full = false;
        QTAILQ_INSERT_TAIL(group->owner, group, entry);
    }
    QTAILQ_INSERT_TAIL(&group->pending, req, entry);
}


/*
 * Interrupt coalescing (Feature 08h) of one interrupt vector: entries posted
 * since its last interrupt, when the first of them was posted, whether one
 * carries an error, and the queue to notify through. The aggregation
 * threshold counts per vector, so queues that share a vector share this.
 */
struct NvmeIcVector {
    QemuSpin    lock;
    uint16_t    held_word;
    uint8_t     held_bit;
    bool        held;
    uint16_t    io_users; /* interrupt-enabled I/O CQs, managed under BQL */
    uint32_t    pending;
    int64_t     first_ns;
    bool        urgent;
    NvmeCQueue  *cq;
};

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
typedef struct Oc20Params {
    /* qemu configurable device characteristics */
    uint32_t mccap;
    uint32_t ws_min;
    uint32_t ws_opt;
    uint32_t mw_cunits;

    uint8_t debug;
    uint8_t early_reset;
    uint8_t	sgl_lbal;

    char *chunkstate_fname;
    char *resetfail_fname;
    char *writefail_fname;
} Oc20Params;

typedef struct NvmeParams {
    char     *serial;
    uint32_t num_namespaces;
    uint32_t num_queues;
    uint32_t max_q_ents;
    uint8_t  max_sqes;
    uint8_t  max_cqes;
    uint8_t  db_stride;
    uint8_t  aerl;
    uint8_t  acl;
    uint8_t  elpe;
    uint8_t  mdts;
    uint8_t  cqr;
    uint8_t  vwc;
    uint8_t  dpc;
    uint8_t  dps;
    uint8_t  intc;
    uint8_t  intc_thresh;
    uint8_t  intc_time;
    uint8_t  extended;
    uint8_t  mpsmin;
    uint8_t  mpsmax;
    uint8_t  ms;
    uint8_t  ms_max;
    uint8_t  mc;
    uint16_t vid;
    uint16_t did;
    uint8_t  dlfeat;
    uint32_t cmb_size_mb;
    uint8_t  dialect;
    uint16_t oacs;
    uint16_t oncs;

    /* dialects */
    Oc20Params oc20;
} NvmeParams;

/* do NOT go beyound 256 (uint8_t) */
#define FEMU_MAX_NUM_CHNLS (256)
#define FEMU_MAX_NUM_CHIPS (4096)

typedef struct OcTimelineSlot {
    uint64_t avail;
} QEMU_ALIGNED(64) OcTimelineSlot;

typedef struct OcChLock {
    pthread_spinlock_t lock;
} QEMU_ALIGNED(64) OcChLock;

/*
 * qtest only: the opcode and modelled time of each OC 1.2 command, in the
 * order its time was computed. Kept while the test clock is on.
 */
#define FEMU_OC12_TRACE_MAX 512

typedef struct FemuOc12Trace {
    uint64_t count;
    uint8_t opcode[FEMU_OC12_TRACE_MAX];
    int64_t ns[FEMU_OC12_TRACE_MAX];
} FemuOc12Trace;

typedef struct BbCtrlParams {
    int secsz;
    int secs_per_pg;
    int pgs_per_blk;
    int blks_per_pl;
    int pls_per_lun;
    int luns_per_ch;
    int nchs;

    int pg_rd_lat;
    int pg_wr_lat;
    int blk_er_lat;
    int ch_xfer_lat;

    int gc_thres_pcent;
    int gc_thres_pcent_high;

    uint32_t hot_window_lines;
    bool hot_cold_sep;        /* separate overwrites from write-once pages */
    bool gc_frontier;         /* GC copies get a write pointer of their own */
    int read_reclaim_limit;   /* reads before a line is rewritten; 0 = never */
    int retention_limit_sec;  /* age before programmed data is refreshed; 0 = never */
    int age_scale;            /* data age per wall-time unit; 1 = real time */
    int wl_spread;            /* wear gap that starts wear levelling; 0 = off */
    bool gc_adaptive;         /* vary idle and paced work with free space */
    bool gc_pace;             /* collect a line a few pages per host write */
    bool gc_copyback;         /* collection moves pages on their die */
    bool gc_erase_order;      /* a victim erase waits for its copies */
    int pd_edge_wls;          /* bottom wordlines with program disturb tiers */
    int pd_edge_tiers;        /* ECC tiers for a read of those wordlines */
    int pd_open_tiers;        /* ECC tiers, read of a part-programmed block */
    bool pd_open_age;         /* data age counts from a line's first program */
    int pd_open_read_limit;   /* reads of an open block before a refresh */
    int pd_open_close_sec;    /* seconds a frontier stays open before a pad */
    int buffer_size;          /* pages held in the write buffer */
    int buffer_thres_pcent;   /* fill level at which eviction starts */
    bool buffer_reuse;
    bool shared_data_cache;
    bool buffer_adaptive;
    int buffer_low_pcent;     /* idle write-back stops here; 0 = none */
    int iu_pages;             /* mapping unit in pages; 0 or 1 = a page */
    int l2p_dram_ns;          /* controller DRAM time of a mapping lookup */
    int dram_hit_ns;          /* DRAM time of a buffer or cache page hit */
    int fw_gc_page_ns;        /* firmware time of one GC page move */
    int gc_strategy; /* FDP GC strategy: 0=greedy, 1=cost-benefit, 2=random */
    int fdp_trim_erase_all; /* FDP DSM: 1 = reset whole device (test only); 0 = range */
    char *gc_policy; /* base-path GC victim policy name (NULL/"" => greedy) */
    char *cache_evict; /* read-cache eviction: clock (default) | random | lru | arc */
    char *mapping_scheme; /* L2P mapping: page (default) | dftl (demand cache) */
    /* optional richer NAND timing model (all 0 = off, flat per-page latency) */
    int cell_pages;   /* pages per wordline = bits/cell: 1 SLC..5 PLC; 0 = off */
    int pgtype_lat;   /* model per-page-type program latency; 0 = off */
    int ecc_step_ns;  /* per-tier ECC read-latency adder vs P/E wear; 0 = off */
    int ecc_retention_sec; /* retention age per ECC tier (s); 0 = age adds none */
    /* raw bit error model of host reads (rber_ppb); 0 = off */
    uint32_t rber_ppb;        /* fresh raw bit error rate, parts per 10^9 */
    bool rber_timing_only;    /* an uncorrectable codeword costs time only */
    uint32_t rber_pe_double;  /* erases per doubling; 0 = no wear term */
    uint32_t rr_depth_ns;
    uint32_t rber_age_temp_k;
    uint32_t rber_age_pe;
    uint32_t rber_age_double_sec; /* data age per doubling; 0 = no term */
    uint32_t rber_read_double; /* block reads per doubling; 0 = no term */
    uint32_t rber_write_temp_c; /* cross-temp write temperature C; 0 = off */
    uint32_t rber_read_temp_c;  /* cross-temp read temperature C; 0 = off */
    uint32_t ldpc_soft_steps;   /* extra soft-decision RVC steps; 0 = off */
    uint32_t ldpc_soft_step_ns; /* ns per soft-decision RVC step; 0 = off */
    uint32_t ecc_cw_bytes;    /* data bytes per ECC codeword */
    uint32_t ecc_hard_bits;   /* bits hard decode corrects per codeword */
    uint32_t ecc_soft_bits;   /* bits soft decode corrects; 0 = no soft */
    uint32_t rr_steps;        /* read-retry steps before soft decode */
    uint32_t rr_gain;         /* error mean divisor per retry step */
    uint8_t rr_floor_pct;     /* part of the error mean no retry removes */
    uint32_t rr_soft_senses;  /* page reads of one soft decode */
    uint32_t rr_set_ns;
    uint32_t ecc_hard_cw_ns;
    uint32_t ecc_soft_cw_ns;
    uint32_t rr_soft_ns;      /* controller time of one soft decode */
    uint32_t rber_seed;       /* seed of the decode outcome generator */
    int cmd_addr_lat; /* command+address bus phase (ns); 0 = off */
    int pg_xfer_lat;  /* page data-in/data-out bus phase (ns); 0 = off */
    int status_lat;   /* status/ready-poll bus phase (ns); 0 = off */
    int tplpbsy;      /* multi-plane program inter-plane busy (ns); 0 = off */
    int tplrbsy;      /* multi-plane read inter-plane busy (ns); 0 = off */
    int tplebsy;      /* multi-plane erase inter-plane busy (ns); 0 = off */
    int trcbsy;       /* tRCBSY (ns) of onfi_cache_read; 0 = typical */
    int onfi_mode;    /* ONFI 6.0 timing mode 0 to 26; -1 = off */
    int onfi_mts;     /* payload rate (MT/s) instead of the mode's; 0 = mode */
    int onfi_spare_bytes; /* spare bytes moved with each page */
    int onfi_tccs_ns; /* tCCS from a datasheet (ns); 0 charges nothing */
    char *onfi_param_page; /* parameter page image file; NULL = none */
    int onfi_sca;           /* SCA protocol: CA bus for commands; 0 = off */
    int onfi_cache_read;    /* read cache sequences per command; 0 = off */
    bool onfi_bus_guards;   /* target selection & decoupled SCA guards */
    /* from a good onfi_param_page, set at realize; unused unless loaded */
    bool onfi_page_loaded;
    int onfi_page_mode;     /* the highest mode the page lists */
    int onfi_page_spare;    /* spare bytes per page */
    int onfi_page_col;      /* column address cycles */
    int onfi_page_row;      /* row address cycles */
    uint8_t onfi_page_luns; /* LUNs per target */
    bool onfi_page_parity;  /* copyback keeps the page parity */
    int trim_lat_ns;  /* modeled cost per processed DSM/TRIM range, ns; 0 = off */
    int pe_suspend;   /* reads preempt an in-flight program/erase on the LUN; 0 = off */
    int tsusp_ns;     /* suspend overhead per preempting read (ns) */
    uint32_t pe_suspend_max;  /* suspensions one program/erase allows */
    uint64_t suspend_max_shift_ns; /* cumulative shift cap per P/E; 0 = inf */
    int tresume_ns;   /* resume cost of a suspended program/erase (ns) */
    int read_prio;    /* reads go ahead of queued programs/erases; 0 = off */
    uint32_t read_bypass_max; /* consecutive queued bypass cap; 0 = inf */
    char *nand_preempt_policy; /* legacy | host | sq-priority */
    char *prog_mode;          /* page | two-pass | oneshot-* */
    uint64_t oneshot_prog_ns; /* one-shot group array tPROG (ns); 0 = table */
    uint64_t oneshot_latch_ns; /* per-component latch transfer overhead (ns) */
    uint32_t oneshot_flush_ms; /* idle wordline seal deadline (ms); 0 = off */
    int prog_pass2_ns;        /* fine program pass of a wordline; 0 = off */
    int die_parity;           /* a parity program per full die stripe */
    int rain_parity;          /* in-line parity pages per stripe (RAIN) */
    bool rain_rebuild;        /* move old lines off failed dies (RAIN) */
    bool rain_read_only;      /* a failure past the spare: read-only (RAIN) */
    bool rain_loss;           /* a second failure in a stripe loses data */
    int parity_xor_ns;        /* controller time per parity page */
    int failed_die;           /* die read through its stripe; -1 = none */
    int inject_die;           /* die that OCP event 0016h takes offline */
    uint32_t prog_pass2_lag;  /* wordlines between coarse and fine; 0 = 1 */
    uint32_t pass2_stage_pages; /* finite foggy-fine staging buffer; 0 = inf */
    char *vth_tracker;        /* RBER Vth tracker: off | online | oracle */
    uint32_t ldpc_decoders;   /* shared finite LDPC decoder pool; 0 = inf */
    int mp_program;   /* charge same-page programs on several planes as one; 0 = off */
    int mp_read;      /* charge same-page reads on several planes as one; 0 = off */
    int plane_first;  /* write pointers step the plane before the channel; 0 = off */
    /* pSLC tier in front of the dense lines (bbssd/ftl-tier.c) */
    char *nand_tiers;
    uint32_t tier_lines[MAX_FLASH_TYPE]; /* physical lines per cell type */
    char *tier_mode;          /* off (unset), static or dynamic */
    char *tier_full_policy;   /* direct (unset) or through */
    uint32_t tier_static_mb;  /* host MiB the static pool holds */
    uint64_t tier_pslc_read_ns;     /* pSLC page read time */
    uint64_t tier_pslc_prog_ns;     /* pSLC page program time */
    uint64_t tier_pslc_erase_ns;    /* pSLC block erase time */
    uint32_t tier_pslc_pe_cycles;   /* pSLC erase rating; 0: 30 x dense */
    uint32_t tier_max_mb;     /* dynamic: cap of borrowed lines; 0: none */
    bool tier_adaptive;
    uint32_t tier_shrink_pct; /* dynamic: fill where the allowance falls */
    uint32_t tier_idle_ms;    /* quiet time before an idle fold; 0: off */
    uint32_t gc_idle_ms;      /* quiet time before idle collection; 0: off */
    uint8_t gc_idle_pcent;    /* idle collection target; 0: gc_thres_pcent */
    uint8_t gc_bg_invalid_pcent; /* background victim floor; 0: 1/8 */
    char *gc_thres_base;      /* auto (unset), raw or spare */
    bool coordinated_idle;
    bool maint_idle;          /* idle steps also reclaim and refresh */
    uint32_t tier_lazy_pct;   /* idle folds: 0 eager; else pool use to keep */
} BbCtrlParams;

typedef struct ZNSCtrlParams {
    uint8_t  zns_num_ch;
    uint8_t  zns_num_lun;
    uint8_t  zns_num_plane;
    uint8_t  zns_num_blk;
    int zns_flash_type;
    /*
     * Optional ZNS resource limits, all 0 = unlimited (spec MAR/MOR "no limit",
     * no zone-descriptor extension). Non-zero activates the already-present
     * active/open-zone accounting and the zone-descriptor extension area.
     */
    /* NAND timing overrides for the configured cell type; 0 = built-in value */
    int64_t zns_pg_rd_lat;
    int64_t zns_pg_wr_lat;
    int64_t zns_blk_er_lat;
    /* channel bus phases (ns); any non-zero value turns the shared bus on */
    int64_t zns_cmd_addr_lat;
    int64_t zns_pg_xfer_lat;
    int64_t zns_status_lat;
    /* program/erase suspend: reads preempt a busy plane (0 = off), overhead ns */
    int32_t zns_pe_suspend;
    int64_t zns_tsusp_ns;
    /* planes of one LUN share the die: serialize them (0 = off) */
    int32_t zns_lun_contention;
    /* zone reset erases only programmed blocks (0 = off: every block) */
    int32_t zns_reset_by_fill;
    /* seconds a written zone may stay unfinished before FZR (0 = off) */
    uint32_t zns_fzr_sec;
    /* FRL: seconds from FZR to a Zone Active Excursion (0 = none) */
    uint32_t zns_frl_sec;
    /* seconds a Full zone may stay before RZR (0 = off) */
    uint32_t zns_rzr_sec;
    /* RRL: seconds from RZR to the controller's own refresh (0 = none) */
    uint32_t zns_rrl_sec;
    bool zns_refresh_media;
    bool zns_rotate_planes;
    /* reads take the latency of their page type (0 = off: one latency) */
    int32_t zns_page_types;
    /* ECC read time per wear step, ns (0 = off) */
    int64_t zns_ecc_step_ns;
    int32_t zns_ecc_retention_sec;
    uint32_t zns_ecc_disturb_reads;
    uint32_t zns_max_active;  /* max active zones (0 = unlimited) */
    bool zns_open_lru;        /* keep recently written zones open */
    uint32_t zns_max_open;    /* max open zones (0 = unlimited) */
    uint32_t zns_num_wc;      /* write caches (0 = zns_max_open, or 3 when unlimited) */
    uint32_t zns_slc_zones;   /* first sequential zones that run in SLC mode */
    uint32_t zns_zd_ext_size; /* per-zone descriptor extension bytes (0 = none) */
    uint32_t zns_num_conv_zones; /* leading conventional zones (0 = all sequential) */
    uint64_t zns_zone_cap;       /* usable bytes per zone; 0 = the whole zone */
    uint32_t zns_chnls_per_zone; /* channels a zone spans (0 = full width) */
    uint32_t zns_luns_per_zone;  /* LUNs a zone spans per channel (0 = all) */
    char *zns_zone_order;        /* "ch" (default) or "lun": what a zone steps first */
    uint64_t zns_zrwa_size;      /* ZRWA window, LBAs (0 = ZRWA off) */
    uint64_t zns_zrwafg_size;    /* ZRWA flush granularity, LBAs */
    uint32_t zns_zrwa_num;       /* how many zones may hold a ZRWA at once */
    bool zns_cross_zone_read;    /* allow a read to span zone boundaries */
    uint32_t zns_zasl_bs;        /* max Zone Append bytes; 0 = follow MDTS */
    bool zns_wl_align;           /* pad partial write-cache flushes to WL */
    bool zns_async_reset;        /* complete Zone Reset asynchronously */
    uint64_t zns_reset_cmd_ns;   /* command latency of async Zone Reset */
    bool zns_wear_level;         /* per-group dual-heap dynamic block pool */
} ZNSCtrlParams;

typedef struct CsdCtrlParams {
    uint64_t fdm_size_mb;
    uint8_t  nr_cu;
    uint8_t  nr_thread;
    uint64_t time_slice;
    uint64_t context_switch_time;
    uint16_t csf_runtime_scale;
    uint32_t stage_mbps;
    char     *program_dir;       /* where a loadable program may come from */
    uint32_t slm_size_mb;        /* memory namespace size; 0 adds none */
    bool     cp;                 /* add a compute namespace */
    bool     legacy_opcodes;     /* the CEMU opcodes before Base 2.3 */
    bool     preempt;            /* time-sliced CU preemption */
    bool     pause;              /* stop the guest while a program runs */
    uint32_t pause_max_ms;       /* the longest such stop */
} CsdCtrlParams;

typedef struct OcCtrlParams {
    uint16_t sec_size;
    uint8_t  secs_per_pg;
    uint16_t pgs_per_blk;
    uint8_t  max_sec_per_rq;
    uint8_t  num_ch;
    uint8_t  num_lun;
    uint8_t  num_pln;
    uint16_t sos;
    bool channel_timing;
    bool oc12_write_once;
    bool oc20_channel_timing;
    bool page_types;        /* OC 2.0: reads and programs by page type */
} OcCtrlParams;

struct FemuCtrl;

/* Each poller publishes its sweep twice per iteration. */
typedef struct FemuNsSpin {
    QemuSpin lock;
} QEMU_ALIGNED(64) FemuNsSpin;

typedef struct FemuSweep {
    bool active;
} QEMU_ALIGNED(64) FemuSweep;

typedef struct FemuFabric {
    QLIST_ENTRY(FemuFabric) entry;
    uint32_t id;
    uint32_t mbps;
    uint32_t mtu_bytes;
    uint32_t hdr_bytes;
    uint32_t dpu_cores;
    uint64_t dpu_page_ns;
    uint64_t *dpu_avail;
    unsigned users;
    QemuSpin lock;
    uint64_t next[2];
} FemuFabric;

/*
 * Per-poller I/O accounting, cacheline-isolated. The old single
 * FemuCtrl.nr_tt_ios was bumped by every poller on every I/O; that one shared
 * cacheline ping-ponged across all poller threads (and across sockets) and was
 * the dominant serialization capping a single multi-queue device. Sharding it
 * into 64-byte-aligned per-poller slots (1-based, indexed by poller) removes
 * the false sharing; readers sum across the slots. Pure statistics, no
 * correctness state.
 */
typedef struct FemuPollerCtr {
    int64_t nr_tt_ios;
    int64_t nr_tt_late_ios;
    /*
     * Host I/O totals behind the SMART health log. Bytes rather than logical
     * blocks so namespaces with different block sizes add up, and sharded per
     * poller for the same reason the counters above are: this runs on every
     * command, and a shared line would bounce between pollers.
     */
    uint64_t nr_host_rd_cmds;
    uint64_t nr_host_wr_cmds;
    uint64_t nr_host_rd_bytes;
    uint64_t nr_host_wr_bytes;
    /* modelled latency of the completed commands, for the qtest trace */
    int64_t nr_model_ns;
    /* completions held back because the host's completion queue was full */
    int64_t nr_cq_full;
    /* events_file command lines: I/O CQEs posted, for a cut record */
    int64_t nr_fs_cqes;
} QEMU_ALIGNED(64) FemuPollerCtr;

/* defaults and ranges of the kv_index=lsm knobs; KV_LSM_MAX_LEVELS is 24 */
#define FEMU_KV_LSM_MEMTABLE_DEF    1024
#define FEMU_KV_LSM_MEMTABLE_MIN    16
#define FEMU_KV_LSM_MEMTABLE_MAX    65536
#define FEMU_KV_LSM_RATIO_DEF       10
#define FEMU_KV_LSM_RATIO_MIN       2
#define FEMU_KV_LSM_RATIO_MAX       64
#define FEMU_KV_LSM_PINNED_DEF      1
#define FEMU_KV_LSM_PINNED_MAX      24
/*
 * kv_max_keys: the largest key limit whose index of K + K/3 + 1 slots
 * still fits a slot number in an int
 */
#define FEMU_KV_MAX_KEYS_MAX        1610612735u

/*
 * Predictable Latency Mode of the one NVM Set (femu-plm.c). The main loop
 * writes the config and the window under a pause. The FTL thread writes
 * the snapshot under @seq, so a log read never pauses the data plane.
 */
typedef struct FemuPlmSnap {
    uint64_t        free_lines;     /* free lines of the FTL */
    uint64_t        open_free;      /* free pages of the open data line */
    uint64_t        buf_pages;      /* pages held in the write buffer */
    uint64_t        dtwwe_min;      /* DTWWE low point since DTWIN entry */
} FemuPlmSnap;

/*
 * What GC did in one NDWIN (log C0h). At entry the counters are the base;
 * at exit the fields are the differences.
 */
typedef struct FemuPlmNd {
    uint64_t        seq;            /* NDWIN entry number, from 1 */
    int64_t         start_ms;
    uint64_t        ms;
    uint64_t        target;
    uint64_t        free0;
    uint64_t        free1;
    uint64_t        victims0;
    uint64_t        ahead0_ns;
    uint64_t        ahead_max_ns;
    uint64_t        copies;
    uint64_t        erases;
    uint64_t        gc_lun_ns;
    uint64_t        bg;
    uint64_t        prep;
    uint64_t        forced;
    uint64_t        wall_ns;
} FemuPlmNd;

typedef struct FemuPlm {
    /* properties, and what realize derives from them */
    uint32_t        dtwin_ms;       /* DTWTM */
    uint64_t        dtwin_reads;    /* DTWRT, 4 KiB reads */
    uint32_t        ndwin_ms;       /* NTWTMH */
    uint32_t        ndwin_min_ms;   /* NTWTML */
    uint32_t        ndwin_lines;    /* NDWIN free line target; 0: derived */
    uint32_t        ndwin_gc_us;    /* paced GC horizon; 0: burst GC */
    uint64_t        dtwin_writes;   /* DTWWT as set; 0: derived */
    uint64_t        dtwwt;          /* DTWWT, in @unit */
    uint64_t        unit;           /* OWS bytes, or one flash page */
    uint64_t        page_bytes;
    uint64_t        line_pages;
    uint64_t        high_lines;     /* gc_thres_lines_high */
    /* Feature 13h: LPE and the Figure 423 structure */
    bool            lpe;
    uint8_t         cfg[512];
    /* PLMW, and the time the window began (ms of femu_dev_now) */
    uint8_t         window;
    int64_t         start_ms;
    /* DTWTE in NDWIN: DTWTM, or the time a DEAT cut short */
    uint64_t        ndwin_dtwte;
    /* DTWIN amounts, 4 KiB reads and @unit writes */
    uint64_t        reads;
    uint64_t        writes;
    /* their bytes: units round up once over the window (FTL thread) */
    uint64_t        rd_bytes;
    uint64_t        wr_bytes;
    /* qtest only: ETYP bits to record after the next log 0Bh copy */
    uint32_t        after_copy;
    /* ETYP in bits 15:0; bit 16: the set is in log 0Bh */
    uint32_t        events;
    /* the warnings this DTWIN gave, ETYP bits 2:0 (FTL thread) */
    uint32_t        warned;
    /*
     * A Set 14h DTWIN held to @hold_end (main loop, BQL). It completes
     * with @hold_sc; success enters DTWIN then.
     */
    bool            held;
    uint16_t        hold_sc;
    NvmeAerHold     hold;
    int64_t         hold_end;
    /*
     * With paced GC, @hold_end is only the NTWTML floor. The hold ends
     * once the GC is done or stalled, or at @hold_cap; @hold_latched
     * keeps that end.
     */
    int64_t         hold_cap;
    bool            hold_latched;
    uint32_t        hold_cap_ms;    /* FEMU_PLM_HOLD_CAP_MS; qtest sets it */
    QEMUTimer       *hold_timer;
    QemuSeqLock     seq;
    FemuPlmSnap     snap;
    /* the open NDWIN (base) and the last one that ended, under @seq */
    uint64_t        ndwins;
    FemuPlmNd       nd_open;
    FemuPlmNd       nd;
} FemuPlm;

typedef struct FemuCtrl {
    PCIDevice       parent_obj;
    MemoryRegion    iomem;
    MemoryRegion    bar0;
    uint16_t        sriov_max_vfs;
    uint16_t        sriov_vq_flexible;
    uint16_t        sriov_vi_flexible;
    uint32_t        sriov_vf_bw_mbps;
    uint32_t        sriov_vq_total;
    uint32_t        sriov_vq_avail;
    uint32_t        sriov_vi_total;
    uint32_t        sriov_vi_avail;
    uint16_t        sriov_vq_max_per_vf;
    uint16_t        sriov_vi_max_per_vf;
    bool            sriov_is_vf;
    struct FemuCtrl *sriov_pf;
    struct FemuSriovSecState *sriov_sec;
    uint64_t        sriov_vf_flr_resets;
    QemuMutex       sriov_ftl_lock;
    bool            sriov_ftl_lock_init;
    bool            sriov_vf_paused;
    bool            sriov_pf_resume;
    bool            sriov_vf_resume[64];
    int64_t         sriov_bw_next_ns;
    bool            migratable;
    bool            nvme_live_mig;
    FemuNvmeMigState nvme_mig;
    QemuMutex       nvme_mig_lock;
    Error           *migration_blocker;
    VMChangeStateEntry *mig_vmstate_cb;
    bool            mig_vm_stopped;
    FemuStateHeader mig_hdr;
    bool            mig_resume_pollers;
    bool            mig_was_enabled;
    uint32_t        mig_n_sq;
    uint32_t        mig_n_cq;
    FemuMigQueue    mig_sq[FEMU_MIG_MAX_Q];
    FemuMigQueue    mig_cq[FEMU_MIG_MAX_Q];
    uint32_t        mig_ftl_len;
    uint8_t         *mig_ftl_buf;
    uint32_t        mig_data_len;
    uint8_t         *mig_data_buf;
    uint64_t        mig_saves;
    uint64_t        mig_loads;
    uint32_t        mig_last_ftl_bytes;
    uint32_t        mig_last_data_bytes;
    MemoryRegion    ctrl_mem;
    NvmeBar         bar;

    /* ZNS controller state */
    QemuUUID        uuid;
    uint32_t        zasl_bs;
    uint8_t         zasl;
    bool            zoned;

    const uint32_t  *iocs;
    uint8_t         csi;
    ZNSCtrlParams zns_params;
    int zns_refresh_pending;
    QemuThread      ftl_thread; /* one FTL thread serving every namespace */
    QemuEvent       ftl_start;
    bool            ftl_thread_running;
    bool            ftl_stopping;   /* asks the FTL thread to leave its loop */
    /* Opt-in adaptive polling (poll_mode=adaptive; busy is default). */
    char            *poll_mode;
    bool            poll_adaptive;
    struct FemuPollSleep *poller_sleep; /* 1..nr_pollers */
    struct FemuPollSleep *ftl_sleep;
    bool            test_poll_arm_hold; /* qtest: hold sleeper in ARMING */
    /* Phase 5A: multi-domain parallel FTL workers (1 = default bit-exact). */
    uint32_t        ftl_workers;
    uint32_t        n_ftl_workers;
    uint32_t        ftl_shards;
    uint32_t        ftl_shard_stripe_kb;
    char            *backend_mode;
    char            *backend_file;
    struct rte_ring **to_ftl_w;
    FemuSweep       *ftl_w_in_sweep;
    struct FemuPollSleep *ftl_w_sleep;
    bool            ftl_copy_pause;
    uint32_t        ftl_copy_pending;
    /*
     * ftl_inline: a poller times a request of a domain namespace itself
     * when no worker holds that namespace, instead of handing it across
     * cores. One lock per namespace (by nsid - 1), each on its own cache
     * line, only with ftl_inline on and ftl_workers > 1.
     */
    bool            ftl_inline;
    bool            ftl_inline_cfg;
    struct FemuNsSpin *ns_ftl_spin;
    uint32_t        ftl_inline_steps;   /* qtest: x-ftl-inline-steps */
    /* Controller-wide power budget broker in mW (0 = off). */
    uint32_t        device_mw;
    QemuSpin        power_broker_lock;
    int64_t         power_window_end_ns;
    uint64_t        power_window_nj_used;
    uint64_t        power_broker_ops;
    uint64_t        power_broker_throttled;
    uint64_t        power_broker_delay_ns;
    uint64_t        power_broker_total_nj;
    /* times the ring to a poller had no room; 0 on a correct device */
    uint32_t        ftl_ring_full;
    /*
     * Fixed at realize from the namespace modes, not the controller mode,
     * since namespaces may run different modes: completions then arrive
     * through to_poller rather than straight off to_ftl.
     */
    bool            use_ftl_thread;

    /* Open-Channel 2.0 parameters */
    NvmeParams  params;
    FemuExtCtrlOps ext_ops;
    /*
     * Controller-wide CSD state. Kept out of ext_ops.state because that slot is
     * shared with whatever other mode a namespace runs: CSD claimed it
     * unconditionally at init and overwrote a KV namespace's, after which a KV
     * admin command naming no namespace read the CSD state as its own type.
     */
    void           *csd_ctrl_state;

    int64_t     power_on_ms;    /* QEMU_CLOCK_REALTIME at power on */
    uint16_t    temperature;
    uint32_t    page_size;
    uint16_t    page_bits;
    uint32_t    max_prp_ents;
    uint16_t    cqe_size;
    uint16_t    sqe_size;
    uint16_t    oacs;
    uint16_t    oncs;
    bool        sgl;        /* advertise + accept NVMe SGL data transfers */
    uint32_t    reg_size;
    uint32_t    num_namespaces;
    bool        ns_mgmt;
    bool        shared_storage;
    bool        opal_borrowed;  /* opal_tper and views belong to the storage */
    bool        created_storage; /* took the shared namespaces; realize runs */
    FemuMemAcct mem;            /* host memory the controller owns */
    uint64_t    mem_limit;      /* startup limit in bytes; 0 is off */
    FemuMemBudget budget;       /* takes of the running realize */
    DECLARE_BITMAP(attached_ns, NVME_MAX_NAMESPACES);
    bool        streams;
    bool        streams_lru;
    uint16_t    fdp_wear_scan;
    uint16_t    streams_max;
    QemuMutex   streams_lock;
    uint64_t    stream_access;
    uint64_t    stream_generation;
    struct {
        uint32_t nsid;
        uint16_t sid;
        uint64_t tag;
        uint64_t last_use;
    } stream_slots[32];
    uint32_t    bbssd_ns_limit;
    bool        test_ns_seed;
    bool        test_oc12_clock;
    bool        replay_clock;
    bool        replay_queued;
    uint64_t    replay_booked;
    int64_t     replay_deadline;
    int64_t     replay_done;
    FemuOc12Trace *oc12_trace;
    bool        test_ns_fail;
    /* x-fuzz: no poller thread, and a system reset is a CLR */
    bool        test_fuzz;
    /* x-fuzz: the guest ranges the controller touched since the reset */
    GArray      *fuzz_touched;
    /* x-fuzz-control: the buffer the plant writes past */
    uint8_t     *fuzz_control_buf;
    /* x-fuzz-control: enable the controller when bus mastering is set */
    bool        fuzz_control_pending;
    /* qtest: FTL allocation number x-ftl-fail-at fails; 0 is off */
    uint32_t    test_ftl_fail_at;
    uint32_t    test_ftl_allocs;    /* FTL allocations so far */
    /* the FDP subsystem state before this controller; see femu_fdp_snap */
    struct FemuFdpSnap *fdp_snap;
    uint32_t    changed_nsids[1024];
    uint16_t    changed_ns_count;
    bool        ns_notice_pending;
    bool        ns_notice_masked;
    uint32_t    namespace_limit;
    uint64_t    ns_creation_generation;
    uint64_t    namespace_pool_size;
    uint32_t    nr_io_queues;
    uint32_t    max_q_ents;
    uint64_t    ns_size;
    uint64_t    ns_capacity;    /* bytes the boot namespaces may take */
    uint8_t     db_stride;
    uint8_t     aerl;
    uint8_t     acl;
    uint8_t     elpe;
    uint8_t     elp_index;
    uint64_t    error_count;    /* the last Error Count reported, from 1 */
    QemuSpin    elp_lock;       /* pollers record errors too */
    uint8_t     mdts;
    uint8_t     cqr;
    uint8_t     max_sqes;
    uint8_t     max_cqes;
    uint8_t     meta;
    bool        pi;
    bool        power_loss;
    /* with power_loss: a written page is durable when its program ends */
    bool        durable_at_done;
    int64_t     durable_cut;    /* the time of the cut being recovered */
    /*
     * plp: the write buffer has hold-up energy, so a cut keeps what it
     * holds. plp_health is that energy in percent (C0h Capacitor Health),
     * which the check reads at enable and every C6h minutes. Below 1 the
     * protection has failed for good; the C2h mode in force then picks
     * read-only (plp_ro), write-through (plp_wt) or neither.
     */
    bool        plp;
    char        *plp_fail_mode;
    uint8_t     plp_mode_def;   /* C2h factory value from plp_fail_mode */
    uint32_t    plp_health;
    bool        plp_failed;
    bool        plp_ro;
    bool        plp_wt;
    uint64_t    plp_starts;     /* cuts the protection handled (SMART-24) */
    /*
     * sdc: media faults that leave wrong data (flip, lost, misdirect),
     * drawn per page install on the FTL thread, and the device's internal
     * LBA and version check (e2e_check) that turns them into 81h.
     */
    bool        sdc;
    uint32_t    sdc_ppm;
    char        *sdc_kind;
    uint64_t    sdc_seed;
    bool        e2e_check;
    uint8_t     sdc_kind_v;     /* FEMU_SDC_*, 0 for mix */
    uint64_t    sdc_rng;
    uint32_t    e2e_detected;   /* C0h end-to-end Detected Errors */
    uint64_t    e2e_detected_all; /* the same, unclamped, for SMART */
    uint32_t    sdc_one_nsid;   /* qtest x-sdc: one fault, next install */
    uint8_t     sdc_one_kind;
    uint64_t    sdc_one_lba;
    /*
     * events_file sdc: the override of the Write in this FTL step, or
     * NULL. Only the FTL thread sets, reads and clears it.
     */
    struct FemuFsSdc *fs_sdc;
    QEMUTimer   *plp_timer;
    /*
     * die_slow: a table of array time in percent of nominal for each LUN,
     * nchs x luns_per_ch, read atomically by the media; NULL when off.
     */
    bool        die_slow;
    uint32_t    *die_slow_pct;
    uint32_t    die_thermal_tau_ms;
    uint32_t    die_thermal_r;
    uint32_t    channel_mw;
    uint16_t    channel_hot_k;
    bool        die_stats;      /* per-LUN wait counters (query-femu dies) */
    uint64_t    unsafe_shutdowns[2];
    uint8_t     vwc;
    uint8_t     mc;
    uint8_t     dpc;
    uint8_t     dps;
    uint8_t     nlbaf;
    uint8_t     extended;
    uint8_t     lba_index;
    uint32_t    atomic_write_lbas; /* namespace atomic write unit; 0 = one */
    /* power_loss: a write of at most this many blocks never tears; 0 = one */
    uint32_t    awupf_lbas;
    bool        perf_hints;     /* NPWG, NPDG, NOWS from the bbssd geometry */
    bool        ocp;            /* OCP 2.7 feature set (optional) */
    char        *ocp_profile;   /* section 13: A or B for DP-CFG-1 to 13 */
    uint32_t    ocp_incomplete_shutdowns; /* cuts that dropped buffered pages */
    uint16_t    ocp_max_temp_k; /* highest composite temperature seen, K */
    uint32_t    ocp_aen_config; /* OCP C9h: bit 0 error, bit 1 media ready */
    uint8_t     fw_slots;       /* 0 auto: 1, or 3 with ocp */
    uint8_t     ps_max_watts;   /* Maximum Power of power state 0, in watts */
    /*
     * OCP features that only hold a value (C2h, C6h, C8h, CAh),
     * indexed by FID - C0h, in their Get Features layout.
     */
    uint32_t    ocp_val[12];
    uint32_t    ocp_val_saved[12];
    uint8_t     ocp_dssd_ps;    /* OCP C7h current DSSD power state */
    uint8_t     ocp_dssd_ps_saved;
    uint8_t     power_mgmt_saved;   /* feature 02h saved value (ocp=on) */
    FemuFw      fw;
    bool        ocp_media_ready_sent;   /* since the last Controller Level Reset */
    FemuOcpLat  ocp_lat;        /* OCP latency monitor (C5h, C3h) */
    uint32_t    test_ocp_lat_skew_ms; /* qtest: moves the monitor clock on */
    uint8_t     mpsmin;
    uint8_t     mpsmax;
    uint8_t     ms;
    uint8_t     ms_max;
    uint8_t     intc;
    uint8_t     intc_thresh;
    uint8_t     intc_time;
    uint16_t    outstanding_aers;   /* up to aerl + 1, which can be 256 */
    uint8_t     temp_warn_issued;
    uint64_t    num_errors;
    uint8_t     cqes_pending;
    uint16_t    vid;
    uint16_t    did;
    uint8_t     dlfeat;
    uint32_t    cmbsz;
    uint32_t    cmbloc;
    uint8_t     *cmbuf;

    QemuThread  *poller;
    bool        dataplane_started;
    bool        vector_poll_started;

    char            *serial;
    char            *logfile;
    NvmeErrorLog    *elpes;
    NvmeDstResult   dst_results[NVME_DST_RESULTS];  /* newest first */
    /* the last host-initiated telemetry capture, held until the next one */
    FemuStatsLog    telemetry_data;
    bool            telemetry_captured;
    uint8_t         telemetry_dgn;
    /*
     * Controller-initiated telemetry (log 08h). Workers set tel_req bits and
     * schedule aer_bh; the capture runs there, under the BQL. A Controller
     * Level Reset keeps all of it.
     */
    uint32_t        tel_req;        /* FEMU_TEL_* reasons not yet captured */
    FemuStatsLog    tel_ctrl_data;
    bool            tel_tcda;       /* data available, until a read clears it */
    uint8_t         tel_tcdgn;
    char            tel_rid[128];
    /*
     * telemetry_da4: Data Area 4 of each capture, one FemuStatsLog per
     * namespace slot, and its last block (0: the capture has none).
     */
    bool            telemetry_da4;
    uint8_t         *tel_host_da4;
    uint32_t        tel_host_da4lb;
    uint8_t         *tel_ctrl_da4;
    uint32_t        tel_ctrl_da4lb;
    bool            tel_temp_prev;  /* temperature condition, for its edge */
    /*
     * Command and Feature Lockdown: admin opcodes and Set Features FIDs that
     * the Admin Submission Queue refuses. A reset keeps them; only a new
     * QEMU (the power cycle) clears them.
     */
    bool            lockdown;
    DECLARE_BITMAP(lock_opc, 256);
    DECLARE_BITMAP(lock_fid, 256);
    /* TCG Opal TPer behind Security Send and Receive (x-opal) */
    bool            opal;
    bool            opal_mpa;           /* MEK Multiparty Authorization */
    struct FemuOpal *opal_tper;
    struct FemuOpalView *opal_view;     /* the pollers' copy */
    /* TCG Key Per I/O on the same engine (kpio) */
    bool            kpio;
    uint16_t        kpio_tags;
    struct FemuKpioView *kpio_view;     /* the pollers' copy */
    /* SPDM over DOE to a responder at a loopback port (femu-spdm.c) */
    uint16_t        spdm_port;
    SpdmTransportType spdm_trans;
    uint32_t        spdm_timeout_ms;
    struct FemuSpdm *spdm;
    /* Reservations: the host, its notices (log 80h) and their masks */
    bool            reservations;
    uint8_t         pif;            /* PI guard: 0 16-bit, 2 64-bit */
    bool            pci_pm;         /* PCI power management capability */
    char            born_on[9];     /* MMDDYYYY of realize, OCP log C6h */
    uint8_t         hostid[16];
    bool            hostid_ext;
    uint32_t        host_epoch;
    QemuMutex       rn_lock;
    NvmeResvNote    rn_queue[NVME_RESV_NOTES];
    int             rn_head;
    int             rn_len;
    uint64_t        rn_lpc;
    bool            rn_gone;        /* leaving: no more notices */
    /* NVMe-MI in-band tunnel (nvme-mi.c); mi is NULL with nvme_mi off */
    bool            nvme_mi;
    struct FemuMi   *mi;
    /* ANA (nvme-ana.c): one group per namespace, states through this path */
    bool            ana;
    uint8_t         ana_state[NVME_MAX_NAMESPACES];
    uint64_t        ana_chgc;
    bool            ana_pending;    /* a change the host has not read */
    /* LBA Status Information (nvme-lsi.c) */
    struct FemuLsiCov *lsi_r;       /* what the last host read listed */
    struct FemuLsiPage *lsi_s;      /* the page a RAE=1 read holds */
    uint64_t        lsi_g_r;        /* generation of the last host read */
    uint64_t        lsi_g_pub;      /* highest generation given out */
    uint64_t        lsi_r_ver;      /* steps on each successful read */
    uint64_t        lsi_alert_gen;  /* generation of the last alert */
    int64_t         lsi_last_clear; /* virtual ns of the last RAE=0 clear */
    int64_t         lsi_last_scan;
    QEMUTimer       *lsi_timer;     /* deadline and deferred evaluation */
    uint8_t         lsi_alert;      /* idle, queued or reported */
    bool            lsi_comp_pending;
    bool            lsi_comp_unacked;
    bool            lsi_listed;
    bool            lsi_cache_ok;
    bool            lsi_cache_tracked;
    uint64_t        lsi_cache_gen;
    uint64_t        lsi_cache_rver;
    uint64_t        lsi_cache_topo;
    uint64_t        *lsi_cache_mver;    /* media_ver per namespace slot */
    uint64_t        lsi_rejects;    /* alerts the full queue refused */
    uint32_t        lsi_wu_stop;    /* test: stop the next WU here */
    bool            lsi_gls_race;   /* test: clear the next GLS start bit */
    QLIST_ENTRY(FemuCtrl) lsi_link;
    uint64_t        ana_gchgc[NVME_MAX_NAMESPACES];
    NvmeSanitizeState sanitize;
    /*
     * Timestamp feature: the value at ts_anchor, in ms, and its origin. Set
     * under the BQL, read from the pollers too, hence the sequence lock.
     */
    QemuSeqLock     ts_seq;
    uint64_t        ts_base;
    int64_t         ts_anchor;
    uint8_t         ts_origin;
    int64_t         clr_ms;             /* realtime of the last reset */
    char            *pel_file;
    /* persist_file: the data backend kept across QEMU runs */
    char            *persist_file;
    Notifier        persist_notifier;
    FemuSaveJob     *save_job;       /* femu-save-data background; BQL */
    bool            save_hold;       /* x-save-hold */
    bool            persist_active;  /* loaded; saves at unplug or exit */
    bool            persist_incremental;
    bool            persist_ftl;     /* the file holds the bbssd FTL too */
    /* persist_file is a checkpoint: load it under a shared lock, never save */
    bool            persist_load_only;
    char            *mode_name;      /* mode=NAME, resolved into femu_mode */
    /* io_trace: one CSV line per posted I/O completion (femu-iotrace.c) */
    char            *io_trace;
    /* a timed list of actions on the controller (femu-events.c) */
    char            *events_file;
    char            *events_start;      /* "enable" (unset) or "qmp" */
    struct FemuEventSched *events;
    /* the command lines of events_file; NULL when it has none */
    struct FemuFsched *fsched;
    uint64_t        test_fs_rng;    /* qtest x-fault-draw: the draw state */
    uint32_t        test_fs_hold_ms;    /* qtest x-fault-hold */
    uint32_t        test_fs_held;       /* qtest x-fault-held */
    uint32_t        test_fs_log_hold;   /* qtest x-fault-log-hold */
    uint64_t        fault_lie_lost;     /* lie pages cuts rolled back */
    uint64_t        fault_wbf_aer;      /* AERs that wb-fail queued */
    /*
     * events_file wb-fail (femu-events.c): fault slots and failures, NULL
     * with no wb-fail line. wbf_drained: a write-back ran in this FTL step.
     */
    struct FemuWbf  *wbf;
    bool            wbf_drained;
    /*
     * events_file hang, cfs and power-loss (femu-events.c). fs_hung: per
     * poller, the requests a hang holds with no CQE; NULL with no command
     * line.
     * fs_parked: the command a cfs or power-loss holds before it runs.
     * fs_cfs: a cfs stopped the controller, until a reset. The main loop
     * changes them with the dataplane paused. fs_fence: the gen of the
     * park, 0 for none; while it is set a poller posts no I/O CQE, and
     * fs_fence_ack[p] tells that poller p saw it.
     */
    union cq_req_list *fs_hung;
    NvmeRequest     *fs_parked;
    bool            fs_cfs;
    uint32_t        fs_fence;
    uint32_t        *fs_fence_ack;
    uint64_t        fault_hung;         /* requests a hang holds now */
    uint32_t        test_fs_bh_hold;    /* qtest x-fault-bh-hold */
    char            *events_log;        /* fault records, one JSON line each */
    char            *evlog_path;        /* events_log, resolved while open */
    uint32_t        events_max_faults;  /* slots of the fault record ring */
    char            *iotrace_path;   /* io_trace as an absolute path */
    FILE            *iotrace_f;
    char            *iotrace_buf;    /* the stdio buffer, freed after close */
    QemuMutex       iotrace_lock;    /* orders lines, final flush, close */
    Notifier        iotrace_notifier;
    bool            iotrace_on;      /* read by the pollers without the lock */
    bool            iotrace_closed;
    bool            iotrace_failed;
    uint64_t        iotrace_dropped;
    /*
     * Read Recovery Level (rrl, Feature 12h): the level the FTL thread
     * applies to host reads through the retry model; 4 is the default.
     */
    bool            rrl;
    uint8_t         rrl_level;
    /* a fetched request left without the FTL: no FTL save this run */
    bool            persist_torn;
    char            *persist_path;   /* persist_file, absolute and resolved */
    /*
     * Host Memory Buffer (hmb_mb): the host's last Set Features 0Dh, and
     * whether the mapping table lives there now. The FTL thread reads
     * hmb_active.
     */
    uint32_t        hmb_mb;
    int32_t         hmb_ns;
    bool            hmb_active;
    uint32_t        hmb_epoch;  /* times the HMB went off: FTLs reconcile */
    uint32_t        hmb_hsize;
    uint64_t        hmb_dla;
    uint32_t        hmb_dlec;
    /*
     * OCP Event Injection (FID C0h): the host's entry, whether one is set,
     * and the Read completions still to come before the event (0: none
     * pending). The pollers count under ocp_inj_lock, as Set Features does.
     */
    QemuMutex       ocp_inj_lock;
    uint8_t         ocp_inj_entry[32];
    bool            ocp_inj_set;
    uint32_t        ocp_inj_reads;
    int             persist_lock_fd; /* holds persist_path.lock */
    bool            persist_lock_on_file; /* the fd is persist_path */
    uint64_t        pel_power_cycles;
    struct FemuPel  *pel;               /* Persistent Event log */
    NvmeAerHold     *aer_held;     /* outstanding AERs, aerl + 1 entries */
    uint32_t        aer_queued;    /* events waiting for an outstanding AER */

    /* FDP: Endurance group and subsystem */
    NvmeEnduranceGroup *endgrp;
    NvmeSubsystem   *subsys;
    uint16_t        cntlid;

    NvmeNamespace   *namespaces;
    NvmeSQueue      **sq;
    NvmeCQueue      **cq;
    NvmeSQueue      admin_sq;
    NvmeCQueue      admin_cq;
    NvmeFeatureVal  features;
    NvmeIdCtrl      id_ctrl;

    QSIMPLEQ_HEAD(aer_queue, NvmeAsyncEvent) aer_queue;
    /*
     * An asynchronous event can be raised from a poller thread, which must not
     * write the admin completion queue: that queue is served by the vCPU
     * thread, and two writers corrupt its tail and phase. A poller appends
     * under aer_lock and wakes aer_bh; the bottom half runs in the main loop
     * and is the only place events are posted from.
     */
    QemuMutex       aer_lock;
    QEMUBH          *aer_bh;
    /*
     * cancel=on: the pollers append each Cancel that passed its checks
     * under cancel_lock; cancel_bh runs them with the dataplane paused.
     */
    /* Fused Compare and Write: ACWU, and the pairs staged now */
    bool            fused_cw;
    uint16_t        fused_acwu;
    uint32_t        fused_inflight;
    bool            cancel;
    QemuMutex       cancel_lock;
    QTAILQ_HEAD(, NvmeRequest) cancel_list;
    QEMUBH          *cancel_bh;
    QEMUTimer       *aer_timer;
    uint8_t         aer_mask;
    /*
     * The event reported last of each type, which only a read of its own
     * log acknowledges. Under the BQL, as aer_mask.
     */
    struct {
        uint8_t     log_page;
        uint32_t    nsid;
    } aer_shown[8];

	uint64_t		dbs_addr;
	uint64_t		eis_addr;
    uint64_t        dbs_addr_hva;
    uint64_t        eis_addr_hva;
    uint64_t        dbbuf_map_len;  /* bytes mapped for each of the two above */
    struct NvmePollerThreadArgument *poller_args;
    uint32_t        sq_live[DIV_ROUND_UP(NVME_MAX_QS, 32)];

    uint8_t         femu_mode;
    uint8_t         lver; /* Coperd: OCSSD version, 0x1 -> OC1.2, 0x2 -> OC2.0 */
    uint32_t        memsz;
    uint32_t        read_cache_mb; /* bbssd DRAM read cache size (0 = off) */
    uint32_t        mapping_cache_mb; /* bbssd DFTL translation cache size (0 = off) */
    uint8_t         nand_cell_type; /* bbssd NAND cell type: 0=off(flat), 1 SLC..4 QLC */
    /* program/erase cycles the media is rated for; 0 takes the cell type's */
    uint32_t        pe_cycles_rated;
    char            *nand_profile;      /* profile file; NULL = none */
    char            *nvme_spec_profile; /* "2.3" (default) or "2.4" */
    char            *nand_profile_name; /* its name, once loaded */
    /* the parsed profile realize used, for query-femu; NULL = none */
    struct NandProfile *nand_profile_data;
    uint32_t        nand_bad_blocks; /* bbssd factory bad blocks reported via SMART; 0 = none */
    uint32_t        blk_pe_limit;   /* mean erases a block survives; 0 = off */
    uint32_t        blk_pe_spread;  /* spread of blk_pe_limit, percent */
    uint64_t        blk_pe_seed;    /* seed of the per-block limits */
    uint32_t        blk_early_ppm;  /* blocks in the early-life cohort */
    uint32_t        blk_early_pe;   /* erase limit bound of that cohort */
    uint32_t        erase_fail_ppm; /* erases that kill a block */
    /* energy of one plane read, program and erase, nJ; 0 = no figure */
    uint32_t        energy_read_nj;
    uint32_t        energy_prog_nj;
    uint32_t        energy_erase_nj;
    /* thermal model (femu-thermal.c); off while thermal_tau_ms is 0 */
    uint32_t        nand_temp_ppm_per_k;
    uint32_t        nand_block_ppm;
    uint32_t        suspend_floor_ns;
    uint32_t        nand_jitter_ppm;
    uint32_t        nand_tail_ppm;
    uint32_t        nand_tail_pct;
    uint32_t        nand_timing_seed;
    uint32_t        nand_wear_ppm_per_pe;
    uint32_t        thermal_tau_ms; /* package time constant */
    uint32_t        thermal_r;      /* mK per mW, package to ambient */
    uint32_t        idle_mw;        /* power with no NAND operations */
    uint32_t        thermal_step_ms; /* update period */
    QEMUTimer       *thermal_timer;
    double          thermal_t;      /* temperature in K, not rounded */
    uint16_t        thermal_ambient; /* the temperature property at realize */
    QemuSpin retention_lock;
    struct {
        uint64_t end;
        double factor;
    } retention_epochs[64];
    unsigned retention_head;
    unsigned retention_count;
    int64_t         thermal_last_ns;
    int64_t         thermal_deadline;
    uint64_t        *thermal_ops;   /* plane ops priced, 3 per namespace */
    /*
     * Power Measurement log 25h and feature 25h (femu-pmeas.c), under the
     * BQL. The state stays across resets and power cuts.
     */
    bool            power_meas;
    QEMUTimer       *pm_timer;
    uint64_t        *pm_ops;        /* plane ops at the interval start */
    int64_t         pm_last_ns;     /* the interval start */
    bool            pm_on;          /* PME */
    uint8_t         pm_gen;         /* PMGN */
    uint16_t        pm_smt;         /* SMT of the last start, minutes */
    uint32_t        pm_count;       /* PMC */
    uint64_t        pm_samples;     /* the samples in pm_sum_uw */
    uint64_t        pm_sum_uw;
    uint64_t        pm_max_uw;
    uint64_t        pm_max_ts;      /* MIPWRT */
    uint64_t        pm_stop_ts;     /* SMTS */
    /*
     * Thermal throttle (femu-thermal.c). The policy runs under the BQL;
     * the media layer reads only throttle_pct_now, atomically.
     */
    bool            plane_reads;    /* bbssd, CSD: independent plane reads */
    uint32_t        impr_max_planes; /* IMPR max concurrent read planes */
    bool            impr_same_pgtype; /* IMPR same-page-type constraint */
    uint32_t        die_icc_max_ma; /* per-die peak current limit (mA) */
    uint32_t        plane_read_ma;  /* current draw per plane read (mA) */
    char           *inline_compress; /* inline compression: off|fixed|lz4 */
    uint32_t        compress_ratio_pct; /* fixed ratio percent (10..100) */
    bool            inline_dedup;   /* inline content-hash deduplication */
    bool            throttle;
    uint32_t        throttle_light_pct;
    uint32_t        throttle_heavy_pct;
    uint16_t        hot_k;          /* autonomous protection; 0 = off */
    uint32_t        throttle_pct_now; /* max of the two below */
    uint32_t        thermal_pct;
    uint32_t        ps_pct;         /* the power state's cap */
    /* power states (femu-power.c) */
    bool            power_states;
    /* sanitize in the background, and its extra actions */
    uint32_t        sanitize_ms;
    bool            sanitize_ops;
    QEMUTimer       *san_timer;
    /*
     * ready_ms and recovery_ms: CSTS.RDY comes this long after CC.EN, the
     * longer recovery time on the first start after a power cut. While
     * starting is set the admin queue holds its doorbells and runs nothing.
     */
    uint32_t        ready_ms;
    uint32_t        recovery_ms;
    QEMUTimer       *ready_timer;
    bool            starting;
    bool            recovery_pending;
    /*
     * The shutdown the host asked for, apart from CC.SHN: the host may
     * clear SHN, and SHST still reports the shutdown until a reset or the
     * next enable.
     */
    uint8_t         shut;           /* FEMU_SHUT_* */
    uint32_t        shutdown_ms;    /* SHST 01b this long, then 10b */
    QEMUTimer       *shut_timer;
    /*
     * durable_at_done: SHST 10b also waits for the last pending program,
     * on the host clock (durable_timer); shut_wait holds the timers that
     * have not fired: bit 0 shut_timer, bit 1 durable_timer.
     */
    QEMUTimer       *durable_timer;
    uint8_t         shut_wait;
    /*
     * durable_at_done: a cache disable (Set Features 06h, WCE 0) completes
     * at vwc_end, when the programs it wrote back have ended. Until then
     * its identity is held and the admin queue fetches nothing more.
     */
    bool            vwc_held;
    NvmeAerHold     vwc_hold;
    int64_t         vwc_end;
    QEMUTimer       *vwc_timer;
    QemuMutex       ps_lock;
    uint8_t         ps_cur;
    uint8_t         ps_op;          /* the last operational state */
    int64_t         ps_entered;     /* when ps_cur began */
    int64_t         ps_ready_at;    /* a wake from PS3 ends */
    int64_t         ps_last_io;     /* fetch of the last I/O command */
    int64_t         ps_busy_until;  /* end of the work booked so far */
    bool            apste;
    uint64_t        apst[32];       /* by physical state */
    /*
     * Power Limit (feature 23h): the prohibited states are always the
     * first pl_drop ones. Written under the BQL and ps_lock.
     */
    bool            power_limit;
    bool            ns_wp;          /* Namespace Write Protection */
    /* plm=on: one NVM Set, NVMSETID 1, in Endurance Group 1 */
    bool            plm;
    FemuPlm         plm_st;
    bool            sanitize_ns;    /* Sanitize Namespace (8Ch) */
    /* shared_ftl=on: the bbssd namespaces share the FTL of namespace 1 */
    bool            shared_ftl;
    bool            shared_nand_bus;
    struct NandMedia *nand_bus;
    uint32_t        ns_channel_groups;
    int32_t         configured_nchs;
    int32_t         configured_luns;
    uint32_t        san_ns_target;  /* NSID being sanitized; 0 = none */
    uint64_t        sanns_genctr;   /* GENCTR of log 7Fh */
    int64_t         san_ns_start_ms;
    uint8_t         pl_drop;
    uint32_t        pl_cur;         /* CDW13 as set: PLS, PLV */
    uint32_t        pl_saved;
    uint64_t        apst_base[32];  /* the table when the limit came */
    uint16_t        hctm_tmt1;      /* feature 10h, 0 = that level off */
    uint16_t        hctm_tmt2;
    uint8_t         hctm_level;     /* 0 none, 1 light, 2 heavy (HCTM) */
    bool            auto_hot;       /* autonomous protection active */
    uint8_t         throttle_level; /* the level the actuator runs */
    int64_t         hctm_since_ns;  /* virtual clock: start of hctm_level */
    uint32_t        hctm_count[2];  /* SMART 216, 220 */
    uint64_t        hctm_ms[2];     /* SMART 224, 228, in milliseconds */
    uint64_t        hctm_rem_ns[2]; /* time below one millisecond */
    uint8_t         ocp_throttle_events;    /* OCP C0h byte 96 */
    bool            temp_cond_prev; /* condition seen with events enabled */
    uint32_t        spare_lines;    /* lines held back as spare blocks */
    /*
     * With blk_pe_limit: go read-only when a worn-out block has no
     * replacement, as a real drive does; off keeps it in service.
     */
    bool            eol_read_only;
    /* writes take page credits before they change anything (eol_read_only) */
    bool            eol_admit;
    /*
     * SMART critical warning bits whose condition the FTL thread saw begin
     * and the main loop has not yet raised as an event; set atomically.
     */
    uint32_t        health_pending;
    uint64_t        gc_seed; /* seed for the GC policies that sample victims */
    /* preconditioning at realize; precon_fill_pct 0 is off */
    uint8_t         precon_fill_pct;
    uint32_t        precon_overwrite_pct;
    char           *precon_fill_pattern;
    char           *precon_pattern;
    uint32_t        precon_hot_pct;
    uint32_t        precon_hot_write_pct;
    uint64_t        precon_seed;
    uint64_t        config_generation; /* provenance epoch; 1 at realize */
    bool            persist_ftl_loaded; /* realize loaded a saved FTL */
    bool            persist_file_loaded; /* realize loaded a persist_file */
    uint32_t        op_pcent; /* bbssd over-provisioning percent (0 = use devsz_mb) */
    bool            debug_ftl; /* check bbssd FTL invariants on the GC path */
    uint32_t        err_read_unc_ppm;  /* uncorrectable reads per million; 0 = off */
    uint32_t        err_write_fail_ppm; /* write faults per million; 0 = off */

    /* Host-configured block I/O admission, shared by all pollers. */
    struct FemuRate *rate;
    uint32_t        rw_mbps_limit;
    uint32_t        controller_iops_limit;
    uint32_t        controller_mbps_limit;
    bool            rate_per_ns;
    uint32_t        rw_iops_limit;
    uint32_t        write_mbps_limit;
    uint32_t        write_iops_limit;

    /*
     * Optional host-link and controller-CPU models, both off by default. The
     * link is one physical resource, so transfers serialize through a
     * next-available time per direction; the firmware core does the same for a
     * fixed per-command cost.
     */
    bool            pcie_enabled;
    uint32_t        pcie_bandwidth_mbps;
    uint32_t        pcie_fabric;
    uint32_t        pcie_fabric_mbps;
    uint32_t        fabric_mtu_bytes;
    uint32_t        fabric_hdr_bytes;
    bool            fabric_cmd_framing;
    uint32_t        fabric_dpu_cores;
    uint64_t        fabric_dpu_page_ns;
    FemuFabric      *fabric;
    uint32_t        pcie_prop_delay_ns;
    bool            pcie_write_first;   /* a write books the link before media */
    uint64_t        pcie_tx_next_avail_time;
    uint64_t        pcie_rx_next_avail_time;
    pthread_spinlock_t pcie_lock;
    uint64_t        fw_cpu_ns;
    /* per-opcode firmware time; 0 takes fw_cpu_ns */
    uint64_t        fw_read_ns;
    uint64_t        fw_write_ns;
    uint64_t        fw_other_ns;
    char            *fw_stage;
    uint8_t         fw_stage_mode;
    uint64_t        fw_submit_ns;
    uint64_t        fw_complete_ns;
    uint64_t        fw_page_ns;
    uint64_t        fw_desc_ns;
    uint64_t        fw_range_ns;
    char            *fw_gc_mode;
    bool            fw_gc_shared;
    uint32_t        fw_cores;       /* firmware cores, each serial */
    bool            fw_enabled;     /* any firmware time is charged */
    uint64_t        *fw_core_avail; /* min-heap above four cores */
    pthread_spinlock_t fw_cpu_lock;
    /* Shared controller buffer port, independent of host DRAM speed. */
    uint32_t        dram_mbps;
    uint32_t        dram_banks;
    uint32_t        dram_row_bytes;
    uint32_t        dram_trp_ns;
    uint32_t        dram_trcd_ns;
    uint32_t        dram_tcl_ns;
    FemuDramModel   dram_model;
    uint64_t        dram_next_avail_time;
    pthread_spinlock_t dram_lock;
    char            *policy_plugin;
    char            *policy_plugin_arg;
    struct FemuPluginInstance *policy_plugin_inst;
    /* inline encryption engine (crypto_mbps): one, shared by all queues */
    uint32_t        crypto_mbps;
    uint64_t        crypto_next_avail_time;
    pthread_spinlock_t crypto_lock;
    char            *namespace_sizes; /* per-NS sizes "8G,4G"; NULL = equal split */
    char            *namespace_modes; /* per-NS modes "znssd,bbssd"; NULL = all femu_mode */
    /* per-NS FDP placement handle lists "0:1,2"; NULL = every handle */
    char            *namespace_phls;
    OcCtrlParams    oc_params;
    CsdCtrlParams   csd_params;
    char            *kv_timing;       /* KV: "media" (NULL) or "model" */
    char            *kv_model_coeffs; /* KV: model coefficients; NULL = default */
    char            *kv_index;        /* KV: "hash" (NULL) or "lsm" */
    /* kv_index=lsm: memtable keys, level size ratio, levels pinned in DRAM */
    uint32_t        kv_lsm_memtable_keys;
    uint32_t        kv_lsm_size_ratio;
    bool            kv_lsm_paced;
    bool            kv_lsm_cache;
    bool            kv_lsm_bloom;
    bool            kv_lsm_admit;
    uint32_t        kv_lsm_pinned_levels;
    uint32_t        kv_gc_idle_ms;
    bool            kv_pack;          /* KV: values below a page share pages */
    uint32_t        kv_max_keys;      /* KV: key limit (MNK), 0 = automatic */

    Oc12Ctrl  *oc12_ctrl;
    OcChLock *chnl_locks;

    /*
     * Open-Channel NAND times, indexed by page type, copied from the
     * flash_type table at init. Vendor admin command 0xEE rewrites them.
     */
    int64_t oc_pg_rd_lat[MAX_FLASH_TYPE];
    int64_t oc_pg_wr_lat[MAX_FLASH_TYPE];
    int64_t oc_blk_er_lat;
    int64_t oc_chnl_pg_xfer_lat;

    BbCtrlParams bb_params;

    struct ssd      *ssd;
    SsdDramBackend  *mbe;
    int             completed;

    char            devname[64];
    struct rte_ring **to_ftl;
    struct rte_ring **to_poller;
    FemuCplQueue    **pq;
    /* pin level in bit 0, or MSI vectors held back by INTMS */
    uint32_t        irq_status;
    /* per poller: completions waiting for space in their completion queue */
    NvmeCplBacklog *cpl_backlog;
    unsigned long   *ic_held;     /* held vectors grouped by owner poller */
    uint32_t        ic_words;     /* bitmap words per poller */
    bool            poller_on;

    FemuPollerCtr   *poller_ctr;   /* per-poller I/O accounting (1-based) */
    bool            cq_teardown;   /* a reset frees every CQ: no interrupts */
    bool            io_stages;     /* time each I/O command by stage */
    bool            io_causes;     /* name what slow commands waited for */
    bool            io_causes_detail; /* record per-op FemuDependency ring */
    FemuDepRing     dep_ring;
    QemuSpin        dep_ring_lock;
    uint64_t        next_issue_seq;
    FemuStageSet    *stage_sets;   /* per-poller stage times (1-based) */
    /*
     * stage_ns=on: for each poller, a set per namespace (NSID 1 to
     * FEMU_STAGE_NS) and class (read, write); see nvme_stage_ns_set()
     */
    bool            stage_ns;
    FemuStageSet    *stage_ns_sets;
    /* what query-femu-stages reset=true cleared, for query-stats */
    FemuStageSet    *stage_cleared;
    /*
     * query-stats: each resume adds one to stats_epoch, as the FTL may
     * have changed while paused. The rest is the FTL thread's own: when
     * it last published, and the epoch that publish covered.
     */
    uint32_t        stats_epoch;
    uint32_t        stats_epoch_seen;
    bool            stats_dirty;
    uint32_t        stats_passes;
    int64_t         stats_pub_ns;
    uint64_t        stats_pub_count;
    bool            print_log;

    uint8_t         multipoller_enabled;
    uint32_t        parallel_read_kib;
    uint32_t        grant_bytes; /* QOM, sampled once per SQ grant */
    bool            adaptive_batch;
    bool            idle_backoff;
    bool            sparse_maps;
    bool            backend_reserve;
    struct HostMemoryBackend *hostmem;
    bool            numa_local_memory;
    int32_t         io_numa_node;
    unsigned        *io_cpus;
    unsigned        nr_io_cpus;
    uint32_t        poller_ratio;  /* queues per poller; nr_pollers = ceil(N/ratio) */
    uint32_t        nr_pollers;
    bool            hiops_inline;  /* NoSSD: complete I/O inline in the SQ sweep */
    bool            hiops_rawmap;  /* cache guest-RAM GPA->HVA for copy */
    bool            hiops_dsa;     /* async Intel DSA read-copy offload */
    uint32_t        dsa_min_copy;  /* min read bytes for DSA offload (0=all) */
    struct DsaCopyCtx **dsa_ctx;   /* [1..nr_pollers] per-poller DSA contexts */
    bool            fast_skip_clock_cfg;
    bool            fast_batch_clock_cfg;
    bool            fast_nossd_cfg;
    bool            fast_bbssd_cfg;
    bool            fast_cpl_cfg;
    int             hiops_nram;
    uint64_t        mdts_max_bytes;
    struct HiopsRamEnt {
        uint64_t gpa_base;
        uint64_t size;
        uint8_t *hva_base;
    } hiops_ram[32];               /* guest-RAM sections cached at start */

    /*
     * Poller quiesce handshake. A poller sets poller_in_sweep[idx].active (with
     * a barrier) before touching queue / dbbuf shadow memory and false after.
     * nvme_clear_ctrl() clears dataplane_started, then waits until every
     * in_sweep flag is false before freeing queues / unmapping the dbbuf
     * regions, so a poller can never write a freed eventidx_addr_hva
     * (use-after-free segfault on guest reboot / controller reset). 1-based
     * poller indices; NULL until pollers init.
     */
    FemuSweep       *poller_in_sweep;
    /*
     * The same handshake for the FTL thread: it publishes this while it holds
     * a request, so a caller that has cleared dataplane_started can wait until
     * the thread is between requests and touching nothing.
     */
    volatile bool   ftl_in_sweep;
    /*
     * A query-femu request waiting for the FTL thread, which takes it between
     * two requests. Posted and taken back with atomic exchanges.
     */
    struct FemuQueryReq *query_req;
    /* qtest only: ms query-femu waits after the copy before it replies */
    uint32_t        test_query_delay_ms;
    /* qtest only (x-ftl-hold): the FTL thread takes no request while set */
    uint32_t        test_ftl_hold;
    uint32_t        test_fetch_hold;    /* pollers take no SQE */
    /*
     * Admission freeze: pollers take no SQE while adm_freeze is nonzero,
     * and each stores the value it saw in adm_freeze_ack[poller] at the end
     * of a sweep. A drain waits on the acks, then on the to_ftl rings.
     */
    uint32_t        adm_freeze;
    uint32_t        adm_freeze_seq;
    uint32_t        *adm_freeze_ack;
    /*
     * x-ftl-hold handshake: each change of test_ftl_hold takes a new
     * test_ftl_hold_req, and the FTL stores the last one it took in
     * test_ftl_hold_seen, before it decides with the hold it read after it.
     */
    uint32_t        test_ftl_hold_req;
    uint32_t        test_ftl_hold_seen;
    uint64_t        test_probe_lpn;     /* x-ftl-probe: the LPN to read */
    /*
     * qtest only (x-cpl-hold): 1, the pollers leave the requests the FTL
     * returned in their ring; 2, they leave them in pq. Backlogs post.
     * 3: the last poller skips the fence check at the start of its pass,
     * as if the fence came just after it; it never acks the fence.
     */
    uint32_t        test_cpl_hold;
    /* qtest only: slots of each request ring before the first enable */
    uint32_t        test_ring_slots;
    /*
     * wrr=on: weighted round robin with an urgent class (CC.AMS 001b).
     * The one poller owns the credits (high, medium, low) and the last-winner
     * cursor of each class; admin_busy holds off I/O grants while the
     * admin queue runs.
     */
    bool            wrr;
    uint16_t        wrr_credit[4];
    uint32_t        wrr_cursor[4];
    int             admin_busy;
    /* qtest only (x-stage-hold-ms): ms a poller waits inside a stage update */
    uint32_t        test_stage_hold_ms;
    uint32_t        test_cmt_slots; /* qtest: CMT slots instead of the MiB size */
    uint32_t        test_precon_break; /* qtest: plan skips background GC */
    bool            test_tp_hold;   /* qtest: publish no pending TP */
    uint32_t        test_gc_hold_us; /* qtest: host stall before a GC read */
    uint32_t        test_gc_pass_off; /* qtest: open no GC pass (control) */
    bool            tier_idle;      /* the FTL thread runs idle folds */
    bool            tier_upkeep;    /* the FTL thread runs owed pool folds */
    bool            gc_idle;        /* the FTL thread collects when idle */
    bool            buffer_bg;      /* the FTL thread writes back when idle */
    bool            oneshot_idle;   /* the FTL thread seals aged wordlines */
    /* qtest only: the next pSLC fold stops after this many pages, once */
    uint32_t        test_tier_fold_stop;
    uint32_t        test_place_fail;    /* qtest: the next N placements fail */
    uint32_t        test_place_skip;    /* qtest: placements before those */
    uint32_t        test_persist_schema; /* qtest: 1 saves FTL schema 1 */
    /* qtest only: ms Report Zones holds the zone lock before it reports */
    uint32_t        test_zone_lock_hold_ms;
    /* qtest only: ms a ZNS write waits between admission and its copy */
    uint32_t        test_zone_write_hold_ms;
    /* qtest only: Zone Management Send commands waiting for writes */
    uint32_t        test_zone_draining;
    /*
     * qtest only: a Changed Zone List read releases a held write after its
     * snapshot, then waits up to this many ms for a new change
     */
    uint32_t        test_zone_log_hold_ms;
    /* qtest only: such reads that saw the change */
    uint32_t        test_zone_log_changes;
    /* qtest only: ms a zone report waits before its transfer */
    uint32_t        test_zone_report_hold_ms;
    /* qtest only: threads asleep in a zone hold, for a test to wait on */
    uint32_t        test_zone_held;
    /*
     * qtest only: while test_copy_hold is set, a write stops between the two
     * halves of its data copy, with test_copy_held set while it waits
     */
    uint32_t        test_copy_hold;
    uint32_t        test_copy_held;
    /*
     * Asks the poller threads to leave their loop. They run until the device
     * goes away, so without this the join in teardown never returns.
     */
    volatile bool   poller_stopping;

    /* Nand Flash Type: SLC/MLC/TLC/QLC/PLC */
    uint8_t         flash_type;

    /*
     * A femu-cxl-ssd whose backend and FTL namespace 1 shares. @cxl_media is
     * set while the medium serves requests; @cxl_done then points at the
     * last invalidation batch it applied, which completions wait for. Both
     * are cleared if the medium goes away first.
     */
    DeviceState     *cxl_dev;
    struct FemuCxlMedia *cxl_media;
    const uint64_t  *cxl_done;
    struct ssd      *cxl_ssd;
} FemuCtrl;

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
bool femu_persist_init(FemuCtrl *n, Error **errp);
void femu_persist_quiesce(FemuCtrl *n);
bool femu_iotrace_init(FemuCtrl *n, Error **errp);
char *femu_path_resolve(const char *file);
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
GByteArray *nvme_resv_save(FemuCtrl *n);
bool nvme_resv_load(FemuCtrl *n, const uint8_t *buf, size_t len, Error **errp);
GByteArray *zns_persist_save(FemuCtrl *n);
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
void femu_wake_ftl_slot(FemuCtrl *n, unsigned slot, bool bump_topo);
void nvme_wake_all_workers(FemuCtrl *n, bool bump_topo);
void nvme_start_dataplane(FemuCtrl *n);
void hiops_rammap_build(FemuCtrl *n);
void nvme_wrr_reset(FemuCtrl *n);
bool nvme_pause_pollers(FemuCtrl *n);
bool nvme_pause_by(FemuCtrl *n, int64_t deadline, bool *resume);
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
void nvme_cq_notify_now(FemuCtrl *n, NvmeCQueue *cq);
void nvme_isr_notify_now(NvmeCQueue *cq);
/* Hold the vector lock or pause the pollers before dropping a deadline. */
static inline void nvme_ic_clear(FemuCtrl *n, NvmeIcVector *v)
{
    if (v->held) {
        qatomic_and(&n->ic_held[v->held_word], ~BIT_MASK(v->held_bit));
        v->held = false;
    }
    v->pending = 0;
    v->urgent = false;
}

void nvme_ic_flush(FemuCtrl *n);
void nvme_resume_pollers(FemuCtrl *n, bool was_started);
void nvme_clear_ctrl(FemuCtrl *n, bool shutdown, uint8_t why);
bool nvme_take_abort(NvmeSQueue *sq, uint16_t cid);
uint32_t nvme_take_mark(NvmeSQueue *sq, uint16_t cid);
void nvme_mark_ns_queued(FemuCtrl *n, uint32_t nsid);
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
void nvme_isr_notify_io(void *opaque);
void nvme_irq_update(FemuCtrl *n);
void nvme_irq_mask_changed(FemuCtrl *n, uint32_t unmasked);
void nvme_cq_irq_init(NvmeCQueue *cq);
void nvme_cq_irq_cleanup(NvmeCQueue *cq);
int nvme_setup_virq(FemuCtrl *n, NvmeCQueue *cq);
void nvme_remove_kvm_msi_virq(NvmeCQueue *cq);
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
uint16_t dma_read_prp_fill(FemuCtrl *n, const uint8_t *ptr, uint32_t len,
                           uint32_t xfer, uint64_t prp1, uint64_t prp2);
uint16_t dma_fill_mapped(FemuCtrl *n, QEMUSGList *qsg, QEMUIOVector *iov,
                         const uint8_t *ptr, uint32_t len, uint32_t xfer);
void dma_unmap(QEMUSGList *qsg, QEMUIOVector *iov);
uint16_t dma_read_cmd_fill(FemuCtrl *n, NvmeCmd *cmd, const uint8_t *ptr,
                           uint32_t len, uint32_t xfer);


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
    uint64_t digest;        /* schema 2: FTL and aging properties */
    uint64_t digest1;       /* schema 1: the FTL properties of that schema */
    bool aging;             /* an aging model is on: schema 1 cannot load */
} SsdPersistKey;

uint64_t ssd_persist_max_len(struct ssd *ssd);
uint64_t ssd_persist_sparse_max_len(struct ssd *ssd);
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
