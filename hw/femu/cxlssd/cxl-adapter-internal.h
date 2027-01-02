/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CXL_ADAPTER_INTERNAL_H
#define CXL_ADAPTER_INTERNAL_H

#include "qemu/units.h"
#include "spt.h"

OBJECT_DECLARE_SIMPLE_TYPE(FemuCxlSsd, FEMU_CXL_SSD)

struct FemuCxlSsd {
    CXLType3Dev parent_obj;
    FemuCxlMedia media;
    MemoryRegion component_overlay;
    MemoryRegion label_ram;
    MemoryRegion written_ram;
    MemoryRegion ftl_ram;
    NotifierWithReturn ftl_setup;
    QEMUTimerCB *bg_cb;
    /* The bridge above the device, set while it is in adapter_live. */
    PCIDevice *port;
    /* The thread that realized the device: the main loop's. */
    QemuThread main_loop;
    Notifier machine_done;
    /* Refuses a new KVM VM on reset while a DER mode holds memslots. */
    NotifierWithReturn vmfd_change;
    bool attached;
    bool test_change_dpa;
    bool test_media_disabled;
    /* How often the next test-fault or test-fault-decode exit repeats. */
    uint64_t test_fault_repeats;
    size_t lsa_limit;
    /* Get LSA control commands left to a bottom half, oldest first. */
    GQueue lsa_queue;
    bool lsa_running;
};

/*
 * Each alias and the MMIO gap beside it are separate sections, and a
 * dispatch map holds fewer than 4096 sections for the whole address space.
 */
#define FEMU_CXL_DER_ALIASES 1024
/*
 * An alias add or removal rebuilds the flat view, about a millisecond with
 * a full budget, and a KVM slot deletion kicks every vCPU. A page must have
 * spent that much in MMIO exits before it may displace a mapping.
 */
#define FEMU_CXL_DER_HOT 256
/*
 * A displaced page coming back means churn and doubles the interval, up to
 * 256 times; it halves again only after a run of new hot pages.
 */
#define FEMU_CXL_DER_BACKOFF 8
#define FEMU_CXL_DER_CLEAN 8

/* Default cylon-fault-stop: repeated exits at one RIP that stop the VM. */
#define CYLON_FAULT_STOP 100000

typedef struct FemuCxlWindow {
    struct rcu_head rcu;
    CXLFixedWindow *fw;
    MemoryRegion io;
    /*
     * The root port below the window's one passthrough host bridge, once a
     * route under the BQL found it, else NULL. Root ports on a pxb-cxl bus
     * take no hotplug, and a host bridge becomes passthrough at its first
     * reset and stays so.
     */
    PCIDevice *port;
    QLIST_ENTRY(FemuCxlWindow) next;
} FemuCxlWindow;

typedef struct FemuCxlMap {
    /* g_free_rcu() needs the head at a small offset. */
    struct rcu_head rcu;
    uint64_t lpn;
    uint64_t pages;
    MemoryRegion mr;
    MemoryRegion *container;
    /* Node in FemuCxlDer.installed; data is NULL for ratio runs. */
    GList link;
} FemuCxlMap;

typedef struct CylonLinearSpt {
    uint64_t *spt;
    int npages;
    int offset;
} CylonLinearSpt;

typedef struct CylonGetLinearSpt {
    CylonLinearSpt spt_list[CYLON_SPT_CHUNKS];
    void *backend_ptr;
    uint64_t gfn;
    int n;
} CylonGetLinearSpt;

/*
 * The pagemap descriptor. The slot holds one reference, and a fill that
 * checks a frame without the locks holds another, so unplug cannot close
 * it, and its number cannot be reused, under that read.
 */
typedef struct CylonPagemap {
    int fd;
    unsigned refs;
} CylonPagemap;

struct FemuCylon {
    struct rcu_head rcu;
    FemuCxlDer *der;
    CXLFixedWindow *pending_window;
    bool detached;
    int pagemap;
    /* @pagemap, shared with fills that read it without the locks. */
    struct CylonPagemap *pm;
    KVMSlotReservation *reservation;
    MemoryListener listener;
    bool installing;
    bool rearm;
    CXLFixedWindow *window;
    CylonGetLinearSpt spt;
    void *areas[CYLON_SPT_CHUNKS];
    uint64_t area_sizes[CYLON_SPT_CHUNKS];
    uint64_t size;
    uint64_t huge_size;
    uint64_t *huge;
    void *ram;
    bool installed;
    bool locked;
    bool failed;
    bool logging;
    bool batch;
    /* During a batch, the last huge page whose frame was found current. */
    uint64_t checked_huge;
    /* The flush ioctl invalidates every translation of the VM. */
    bool flush_vm;
};

#define FEMU_CXL_LSA_SIZE (128 * MiB)
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC(FemuCxlCache, femu_cxl_cache_destroy)

uint64_t cxl_lsa_size(CXLType3Dev *dev);
extern const VMStateDescription femu_cxl_media_vmstate;
void cxl_checkpoint_save(Object *obj, const char *path, Error **errp);
GMappedFile *cxl_checkpoint_open(FemuCxlMedia *s, uint64_t size,
                                 FemuCxlCache *cache,
                                 FemuCxlReadStream *stream, Error **errp);
void cxl_checkpoint_install(FemuCxlMedia *s, GMappedFile *image,
                            uint8_t *payload, uint64_t size);

extern bool cylon_v2;
PCIDevice *adapter_target(CXLFixedWindow *fw);
bool adapter_translate(CXLType3Dev *dev, uint64_t hpa, unsigned size,
                       uint64_t *dpa);
bool adapter_linear(CXLType3Dev *dev, uint64_t base, uint64_t size);
void cxl_unref(FemuCxlSsd *dev);
typedef QLIST_HEAD(FemuCxlWindowList, FemuCxlWindow) FemuCxlWindowList;
extern FemuCxlWindowList adapter_windows;
void adapter_lock_bql_free(void);
bool cylon_fault_version(const FemuCxlMedia *m, int version);
PCIDevice *adapter_route_locked(FemuCxlWindow *w, hwaddr addr);
MemTxResult adapter_access(FemuCxlWindow *w, hwaddr offset, uint64_t *data,
                           unsigned size, bool write, MemTxAttrs attrs,
                           bool *mapped, unsigned flags);
bool der_windows_stale(FemuCxlDer *der);
void cxl_ratio_restore(FemuCxlSsd *dev, Error **errp);
void cxl_ratio(FemuCxlSsd *dev, uint64_t ratio, Error **errp);
FemuCylon *femu_cylon_prepare(FemuCxlDer *der, const char **reason);
bool cylon_test_fault_fill(uint64_t gpa, Error **errp);
bool cylon_test_fault(FemuCxlSsd *dev, uint64_t gpa, const char *kind,
                      Error **errp);
void cylon_storm_start(FemuCxlSsd *dev, const char *spec, Error **errp);
void cylon_storm_wait(void);
uint64_t cylon_storm_result(const char *name);
const char *cylon_storm_check(FemuCxlSsd *dev);
bool femu_cylon_map(FemuCxlDer *der, CXLFixedWindow *fw, uint64_t hpa,
                    uint64_t dpa);
void cylon_ratio_apply(FemuCxlDer *der, CXLFixedWindow *fw);
void cylon_ratio_revoke(FemuCxlDer *der);
void femu_cylon_clear(FemuCxlDer *der);
void femu_cylon_revoke_all(FemuCxlDer *der);
void femu_cylon_settle(FemuCxlDer *der);
void femu_cylon_remove(FemuCxlDer *der, uint64_t lpn);
void femu_cylon_unmark(FemuCxlDer *der);
unsigned femu_cylon_batch(FemuCxlDer *der, uint64_t lpn);
void femu_cylon_remove_batch(FemuCxlDer *der, uint64_t lpn,
                             const uint64_t *ahead, unsigned n);
bool femu_cylon_sample(FemuCxlDer *der, uint64_t lpn);
void femu_cylon_reset(FemuCxlDer *der);
void femu_cylon_destroy(FemuCxlDer *der);
void cxl_dump_spt(FemuCxlDer *der, FILE *file, uint64_t limit);

#endif /* CXL_ADAPTER_INTERNAL_H */
