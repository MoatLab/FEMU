/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include <math.h>
#ifdef CONFIG_LINUX
#include <sys/prctl.h>
#endif
#ifdef CONFIG_NUMA
#include <numa.h>
#endif
#include "qemu/bitmap.h"
#include "qemu/cutils.h"
#include "qemu/error-report.h"
#include "system/qtest.h"
#include "system/system.h"
#include "system/hostmem.h"
#include "hw/core/qdev-properties.h"
#include "hw/pci/pcie_aer.h"
#include "hw/pci/pcie_sriov.h"
#include "qom/qom-qobject.h"
#include "qapi/visitor.h"
#include "qobject/qobject.h"
#include "qobject/qstring.h"

#include "./nvme.h"
#include "./dsa-copy.h"
#include "trace.h"
#include "./kvssd/kvssd.h"
#include "./bbssd/ftl-qemu.h"
#include "./nand/onfi.h"
#include "./nand/nand-profile.h"
#include "./femu-props.h"
#include "./femu-sriov.h"
#include "./femu-fsched.h"
#include "./femu-query.h"
#include "./femu-plugin-loader.h"
#include "./nvme-opal.h"
#include "femu-internal.h"
static void nvme_subsys_drop_storage(NvmeSubsystem *subsys);

int femu_subsys_register_ctrl(FemuCtrl *n)
{
    NvmeSubsystem *subsys = n->subsys;
    int cntlid;

    for (cntlid = 0; cntlid < ARRAY_SIZE(subsys->ctrls); cntlid++) {
        if (!subsys->ctrls[cntlid]) {
            break;
        }
    }

    if (cntlid == ARRAY_SIZE(subsys->ctrls)) {
        return -1;
    }

    if (!subsys->serial) {
        subsys->serial = g_strdup(n->serial);
    }

    subsys->ctrls[cntlid] = n;

    return cntlid;
}

/*
 * The FDP state a controller writes into its subsystem: the unit size, the
 * handles and every unit's writable space. The subsystem outlives a refused
 * controller, so a refusal puts these back, and the next device_add sees
 * the subsystem as the last working controller left it.
 *
 *   admission check --> snapshot --> realize --> commit BH frees it
 *                                       |
 *                                       +--> refused --> restore, free
 *
 * An FDP subsystem takes one controller, so no other controller writes
 * this state between the snapshot and the restore.
 */
typedef struct FemuFdpHandleSnap {
    uint8_t ruha;
    uint8_t lbafi;
    uint8_t lbads;
    uint64_t ruamw;
    NvmeReclaimUnit **rus;      /* the handle's unit of each group */
} FemuFdpHandleSnap;

typedef struct FemuFdpSnap {
    uint64_t runs;
    bool had_serial;
    uint16_t nruh;              /* entries of @ruhs with a @rus array */
    FemuFdpHandleSnap *ruhs;
    uint64_t *ruamw;            /* nrg x nru unit counters */
} FemuFdpSnap;

static void femu_fdp_snap_free(FemuFdpSnap *s)
{
    if (!s) {
        return;
    }
    for (uint16_t i = 0; i < s->nruh; i++) {
        g_free(s->ruhs[i].rus);
    }
    g_free(s->ruhs);
    g_free(s->ruamw);
    g_free(s);
}

/* save the FDP state of @n's subsystem before @n writes any of it */
static bool femu_fdp_snap_take(FemuCtrl *n, Error **errp)
{
    NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
    uint16_t nrg = endgrp->fdp.nrg;
    uint64_t nru = endgrp->fdp.nru;
    FemuFdpSnap *s;

    if (!endgrp->fdp.enabled) {
        return true;
    }
    s = g_try_new0(FemuFdpSnap, 1);
    if (s) {
        s->ruhs = g_try_new0(FemuFdpHandleSnap, endgrp->fdp.nruh);
        s->ruamw = g_try_new(uint64_t, (size_t)nrg * nru);
    }
    for (uint16_t i = 0; s && s->ruhs && i < endgrp->fdp.nruh; i++) {
        NvmeRuHandle *ruh = &endgrp->fdp.ruhs[i];

        s->ruhs[i].rus = g_try_new(NvmeReclaimUnit *, nrg);
        if (!s->ruhs[i].rus) {
            break;
        }
        s->nruh = i + 1;
        s->ruhs[i].ruha = ruh->ruha;
        s->ruhs[i].lbafi = ruh->lbafi;
        s->ruhs[i].lbads = ruh->lbads;
        s->ruhs[i].ruamw = ruh->ruamw;
        memcpy(s->ruhs[i].rus, ruh->rus, nrg * sizeof(*ruh->rus));
    }
    if (!s || !s->ruamw || s->nruh != endgrp->fdp.nruh) {
        femu_fdp_snap_free(s);
        error_setg(errp, "no memory to save the FDP state of subsystem %s",
                   n->subsys->parent_obj.id);
        return false;
    }
    for (uint16_t rg = 0; rg < nrg; rg++) {
        for (uint64_t j = 0; j < nru; j++) {
            s->ruamw[rg * nru + j] = endgrp->fdp.rus[rg][j].ruamw;
        }
    }
    s->runs = endgrp->fdp.runs;
    s->had_serial = n->subsys->serial != NULL;
    n->fdp_snap = s;
    return true;
}

/*
 * A refused controller puts the subsystem back. Runs once the FTL and the
 * namespaces are gone, since their teardown writes the same fields.
 */
void femu_fdp_snap_restore(FemuCtrl *n)
{
    FemuFdpSnap *s = n->fdp_snap;
    NvmeEnduranceGroup *endgrp;
    uint64_t nru;

    if (!s) {
        return;
    }
    endgrp = &n->subsys->endgrp;
    nru = endgrp->fdp.nru;
    for (uint16_t i = 0; i < s->nruh; i++) {
        NvmeRuHandle *ruh = &endgrp->fdp.ruhs[i];

        ruh->ruha = s->ruhs[i].ruha;
        ruh->lbafi = s->ruhs[i].lbafi;
        ruh->lbads = s->ruhs[i].lbads;
        ruh->ruamw = s->ruhs[i].ruamw;
        memcpy(ruh->rus, s->ruhs[i].rus,
               endgrp->fdp.nrg * sizeof(*ruh->rus));
    }
    for (uint16_t rg = 0; rg < endgrp->fdp.nrg; rg++) {
        for (uint64_t j = 0; j < nru; j++) {
            endgrp->fdp.rus[rg][j].ruamw = s->ruamw[rg * nru + j];
        }
    }
    endgrp->fdp.runs = s->runs;
    if (!s->had_serial) {
        g_clear_pointer(&n->subsys->serial, g_free);
    }
    femu_fdp_snap_free(s);
    n->fdp_snap = NULL;
}

/*
 * PCI realize, femu_realize() included, accepted the device. PCI can refuse
 * a device after femu_realize(), for example over its romfile, and then
 * femu_exit() restores; a device that reaches this is attached.
 */
void femu_fdp_snap_commit(FemuCtrl *n)
{

    femu_fdp_snap_free(n->fdp_snap);
    n->fdp_snap = NULL;
}

void femu_subsys_unregister_ctrl(NvmeSubsystem *subsys, FemuCtrl *n)
{

    /*
     * Clear only the slot this controller actually holds. cntlid is unsigned,
     * so the -1 this used to leave behind reads back as 65535, and a second
     * call -- a controller that never registered, or one torn down twice --
     * indexed past the array.
     */
    if (n->cntlid < NVME_MAX_CONTROLLERS && subsys->ctrls[n->cntlid] == n) {
        subsys->ctrls[n->cntlid] = NULL;
    }
    if (subsys->ns_release_pending) {
        nvme_subsys_release_storage(subsys);
    } else if (n->created_storage) {
        /* PCI refused the first controller: its namespaces go with it */
        n->created_storage = false;
        nvme_subsys_drop_storage(subsys);
    }
}

/*
 * The bits of a placement identifier that name the reclaim group: the fewest
 * that hold nrg - 1, and none for one group (Base 2.3, Figures 287 and 290).
 * The rest name the placement handle, and must hold every handle a
 * namespace may list. Returns false when they cannot.
 */
static bool nvme_calc_rgif(uint16_t nruh, uint32_t nrg, uint8_t *rgif)
{
    unsigned int bits = femu_fdp_rgif(nrg);

    *rgif = bits;
    return bits < 16 &&
           (1u << (16 - bits)) >= MIN((unsigned int)nruh, NVME_FDP_MAX_PHS);
}

static bool nvme_subsys_setup_fdp(NvmeSubsystem *subsys, Error **errp)
{
    NvmeEnduranceGroup *endgrp = &subsys->endgrp;
    uint64_t tt_nru = subsys->params.fdp.nru;
    uint16_t ruhid;

    /* zero lets the controller say; a bbssd controller uses its superblock */
    endgrp->fdp.runs = subsys->params.fdp.runs ?: NVME_DEFAULT_RU_SIZE;
    endgrp->fdp.nru = subsys->params.fdp.nru;

    if (!subsys->params.fdp.nrg) {
        error_setg(errp, "fdp.nrg must be non-zero");
        return false;
    }
    if (subsys->params.fdp.nrg > NVME_FDP_MAX_NRG) {
        error_setg(errp, "fdp.nrg (%u) must not exceed %u",
                   subsys->params.fdp.nrg, NVME_FDP_MAX_NRG);
        return false;
    }
    endgrp->fdp.nrg = subsys->params.fdp.nrg;

    if (!subsys->params.fdp.nruh) {
        error_setg(errp, "fdp.nruh must be non-zero");
        return false;
    }
    /* the FDP configuration descriptor size in log 20h is 16 bits */
    if (subsys->params.fdp.nruh > NVME_FDP_MAX_NRUH) {
        error_setg(errp, "fdp.nruh (%u) must not exceed %u: the size of an "
                   "FDP configuration descriptor is 16 bits",
                   subsys->params.fdp.nruh, NVME_FDP_MAX_NRUH);
        return false;
    }
    if (subsys->params.fdp.nruh > tt_nru) {
        error_setg(errp, "fdp.nruh (%u) must not exceed fdp.nru (%"PRIu64")",
                   subsys->params.fdp.nruh, tt_nru);
        return false;
    }
    /*
     * The count sizes an array per reclaim group straight away, and the device
     * cannot have more reclaim units than it has lines -- a block index in an
     * address is sixteen bits. Unbounded, a mistyped property was an allocation
     * failure at realize rather than a refusal.
     */
    if (tt_nru > NVME_FDP_MAX_NRU) {
        error_setg(errp, "fdp.nru (%"PRIu64") must not exceed %u", tt_nru,
                   NVME_FDP_MAX_NRU);
        return false;
    }
    endgrp->fdp.nruh = subsys->params.fdp.nruh;

    if (!nvme_calc_rgif(endgrp->fdp.nruh, endgrp->fdp.nrg,
                        &endgrp->fdp.rgif)) {
        error_setg(errp, "fdp.nrg (%u) leaves the placement handle %u bits, "
                   "too few for fdp.nruh (%u) handles", endgrp->fdp.nrg,
                   16 - endgrp->fdp.rgif, endgrp->fdp.nruh);
        return false;
    }

    /*
     * The whole sum first: the build below aborts on no memory, so
     * mem_limit must refuse before its first allocation.
     */
    subsys->fdp_mem = endgrp->fdp.nrg * sizeof(NvmeReclaimUnit *) +
                      endgrp->fdp.nrg * tt_nru * sizeof(NvmeReclaimUnit) +
                      endgrp->fdp.nruh * (sizeof(NvmeRuHandle) +
                                          endgrp->fdp.nrg *
                                          sizeof(NvmeReclaimUnit *));
    if (subsys->mem_limit && subsys->fdp_mem > subsys->mem_limit) {
        error_setg(errp, "femu-subsys: memory limit: the FDP reclaim units "
                   "and handles need %" PRIu64 " bytes; the mem_limit is %"
                   PRIu64, subsys->fdp_mem, subsys->mem_limit);
        subsys->fdp_mem = 0;
        return false;
    }
    subsys->mem_taken = subsys->fdp_mem;

    endgrp->fdp.rus = g_new(NvmeReclaimUnit *, endgrp->fdp.nrg);
    for (int i = 0; i < endgrp->fdp.nrg; i++) {
        endgrp->fdp.rus[i] = g_new0(NvmeReclaimUnit, tt_nru);
    }

    endgrp->fdp.ruhs = g_new0(NvmeRuHandle, endgrp->fdp.nruh);

    for (ruhid = 0; ruhid < endgrp->fdp.nruh; ruhid++) {
        /*
         * isolation_mode=0 (default): all RUHs are Persistently Isolated (PI).
         * isolation_mode=1: last RUH is Initially Isolated (II), rest are PI.
         * This matches the fdp.isolation_mode QOM property.
         */
        uint8_t ruht = NVME_RUHT_PERSISTENTLY_ISOLATED;
        if (subsys->params.fdp.isolation_mode &&
            ruhid == endgrp->fdp.nruh - 1) {
            ruht = NVME_RUHT_INITIALLY_ISOLATED;
        }
        endgrp->fdp.ruhs[ruhid] = (NvmeRuHandle) {
            .ruht = ruht,
            .ruha = NVME_RUHA_UNUSED,
            .lbads = BDRV_SECTOR_BITS,
            /* enable all FDP event types by default */
            .event_filter = UINT64_MAX,
        };
        endgrp->fdp.ruhs[ruhid].rus =
            g_new(NvmeReclaimUnit *, endgrp->fdp.nrg);
        for (int rg = 0; rg < endgrp->fdp.nrg; rg++) {
            endgrp->fdp.ruhs[ruhid].rus[rg] =
                &endgrp->fdp.rus[rg][ruhid];
        }
    }

    femu_mem_charge(&subsys->mem, FEMU_MEM_MEDIA, subsys->fdp_mem);
    qemu_mutex_init(&endgrp->fdp.events_lock);
    qemu_mutex_init(&endgrp->fdp.stats_lock);
    endgrp->fdp.enabled = true;
    femu_log("FDP enabled: nruh=%u, nrg=%u, runs=%lu, nru=%lu\n",
             endgrp->fdp.nruh, endgrp->fdp.nrg,
             endgrp->fdp.runs, endgrp->fdp.nru);

    return true;
}

static bool nvme_subsys_setup(NvmeSubsystem *subsys, Error **errp)
{
    const char *nqn = subsys->params.nqn ?
        subsys->params.nqn : subsys->parent_obj.id;

    snprintf((char *)subsys->subnqn, sizeof(subsys->subnqn),
             "nqn.2019-08.org.qemu:%s", nqn);

    if (subsys->params.fdp.enabled &&
        !nvme_subsys_setup_fdp(subsys, errp)) {
        return false;
    }

    return true;
}

static void nvme_subsys_realize(DeviceState *dev, Error **errp)
{
    NvmeSubsystem *subsys = NVME_SUBSYS(dev);

    if (subsys->ns_mgmt && subsys->params.fdp.enabled) {
        error_setg(errp, "namespace management does not support FDP");
        return;
    }
    if (subsys->ns_lock_init) {
        error_setg(errp, "controllers still reference the subsystem");
        return;
    }
    qemu_mutex_init(&subsys->ns_lock);
    subsys->ns_lock_init = true;
    subsys->ns_release_pending = false;
    qbus_init(&subsys->bus, sizeof(NvmeBus), TYPE_NVME_BUS, dev, dev->id);
    /* qdev runs no unrealize after a refused realize */
    if (!nvme_subsys_setup(subsys, errp)) {
        qemu_mutex_destroy(&subsys->ns_lock);
        subsys->ns_lock_init = false;
    }
}

/*
 * The reclaim units and handles outlive every FTL that points into them, so
 * free them only once no controller is left.
 */
static void nvme_subsys_free_fdp(NvmeSubsystem *subsys)
{
    NvmeEnduranceGroup *endgrp = &subsys->endgrp;

    if (!endgrp->fdp.enabled) {
        return;
    }
    for (uint16_t ruhid = 0; ruhid < endgrp->fdp.nruh; ruhid++) {
        g_free(endgrp->fdp.ruhs[ruhid].rus);
    }
    g_clear_pointer(&endgrp->fdp.ruhs, g_free);
    for (uint32_t rg = 0; rg < endgrp->fdp.nrg; rg++) {
        g_free(endgrp->fdp.rus[rg]);
    }
    g_clear_pointer(&endgrp->fdp.rus, g_free);
    qemu_mutex_destroy(&endgrp->fdp.events_lock);
    qemu_mutex_destroy(&endgrp->fdp.stats_lock);
    endgrp->fdp.enabled = false;
    femu_mem_release(&subsys->mem, FEMU_MEM_MEDIA, subsys->fdp_mem);
    subsys->fdp_mem = 0;
    femu_mem_check_empty(&subsys->mem, "a subsystem");
}

/*
 * Give the subsystem an independent controller configuration before
 * redirecting the namespace and FTL back pointers.
 */
FemuCtrl *nvme_subsys_take_storage(FemuCtrl *n)
{
    FemuCtrl *storage = femu_config_clone(n);

    storage->namespaces = n->namespaces;
    storage->namespace_limit = n->namespace_limit;
    storage->namespace_pool_size = n->namespace_pool_size;
    storage->mbe = n->mbe;
    storage->id_ctrl = n->id_ctrl;
    storage->ext_ops = n->ext_ops;
    memcpy(storage->devname, n->devname, sizeof(storage->devname));
    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (!ns->allocated) {
            continue;
        }
        ns->ctrl = storage;
        if (ns->ssd) {
            ssd_set_ctrl(ns->ssd, storage);
            ns->ssd->ssdname = storage->devname;
            ns->ssd->dataplane_started_ptr = &storage->dataplane_started;
        }
    }
    n->ssd = NULL;
    return storage;
}

/*
 * Free the shared namespaces, their backend and the kpio engine they keep.
 * The subsystem itself stays usable: the next controller takes new ones.
 */
static void nvme_subsys_drop_storage(NvmeSubsystem *subsys)
{
    FemuCtrl *storage = subsys->storage;

    if (!storage) {
        return;
    }
    /* the engine of shared kpio namespaces, before its namespaces */
    femu_opal_stop(storage);
    for (uint32_t i = 0; i < storage->namespace_limit; i++) {
        nvme_ns_release(storage, &storage->namespaces[i]);
    }
    g_free(storage->namespaces);
    storage->namespaces = NULL;
    free_dram_backend(storage->mbe);
    storage->mbe = NULL;
    subsys->storage = NULL;
    object_unref(OBJECT(storage));
}

void nvme_subsys_release_storage(NvmeSubsystem *subsys)
{
    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        if (nvme_subsys_ctrl(subsys, i)) {
            return;
        }
    }
    nvme_subsys_drop_storage(subsys);
    if (subsys->ns_lock_init) {
        qemu_mutex_destroy(&subsys->ns_lock);
        subsys->ns_lock_init = false;
    }
    nvme_subsys_free_fdp(subsys);
}

static void nvme_subsys_unrealize(DeviceState *dev)
{
    NvmeSubsystem *subsys = NVME_SUBSYS(dev);

    /* PCI transports may be torn down after their subsystem. */
    subsys->ns_release_pending = true;
    nvme_subsys_release_storage(subsys);
}

static const Property nvme_subsystem_props[] = {
    DEFINE_PROP_BOOL("ns_mgmt", NvmeSubsystem, ns_mgmt, false),
    DEFINE_PROP_STRING("nqn", NvmeSubsystem, params.nqn),
    DEFINE_PROP_BOOL("rotational", NvmeSubsystem, params.rotational, false),
    DEFINE_PROP_BOOL("fdp", NvmeSubsystem, params.fdp.enabled, false),
    DEFINE_PROP_SIZE("fdp.runs", NvmeSubsystem, params.fdp.runs, 0),
    DEFINE_PROP_SIZE("mem_limit", NvmeSubsystem, mem_limit, 0),
    DEFINE_PROP_UINT32("fdp.nrg", NvmeSubsystem, params.fdp.nrg, 1),
    DEFINE_PROP_UINT16("fdp.nruh", NvmeSubsystem, params.fdp.nruh, 0),
    DEFINE_PROP_UINT64("fdp.nru", NvmeSubsystem, params.fdp.nru, 128),
    DEFINE_PROP_UINT32("fdp.isolation_mode", NvmeSubsystem,
                       params.fdp.isolation_mode, 0),
};

/*
 * qtest only: the FDP state a controller writes into the subsystem, as
 * text. A refused controller must leave it as it was, and no guest command
 * can read all of it.
 */
static char *nvme_subsys_test_fdp_state(Object *obj, Error **errp)
{
    NvmeSubsystem *subsys = NVME_SUBSYS(obj);
    NvmeEnduranceGroup *endgrp = &subsys->endgrp;
    GString *s = g_string_new(NULL);
    uint64_t sum = 0;
    int nctrl = 0;

    for (int i = 0; i < ARRAY_SIZE(subsys->ctrls); i++) {
        nctrl += subsys->ctrls[i] != NULL;
    }
    g_string_append_printf(s, "ctrls=%d serial=%d", nctrl,
                           subsys->serial != NULL);
    if (!endgrp->fdp.enabled) {
        return g_string_free(s, false);
    }
    g_string_append_printf(s, " runs=%" PRIu64, endgrp->fdp.runs);
    for (uint16_t i = 0; i < endgrp->fdp.nruh; i++) {
        NvmeRuHandle *ruh = &endgrp->fdp.ruhs[i];

        g_string_append_printf(s, " ruh%u=%u/%u/%u/%" PRIu64, i, ruh->ruha,
                               ruh->lbafi, ruh->lbads, ruh->ruamw);
        for (uint16_t g = 0; g < endgrp->fdp.nrg; g++) {
            /* the FTL may point a handle at a unit of its own: "x" */
            uintptr_t at = (uintptr_t)ruh->rus[g];
            uintptr_t base = (uintptr_t)endgrp->fdp.rus[g];
            uintptr_t sz = sizeof(NvmeReclaimUnit);

            if (at >= base && at < base + endgrp->fdp.nru * sz &&
                !((at - base) % sz)) {
                g_string_append_printf(s, ",%" PRIuPTR, (at - base) / sz);
            } else {
                g_string_append(s, ",x");
            }
        }
    }
    /* the unit counters, folded so the text stays short */
    for (uint16_t g = 0; g < endgrp->fdp.nrg; g++) {
        for (uint64_t j = 0; j < endgrp->fdp.nru; j++) {
            sum = sum * 1000003 + endgrp->fdp.rus[g][j].ruamw;
        }
    }
    g_string_append_printf(s, " ruamw=%016" PRIx64, sum);
    return g_string_free(s, false);
}

static void nvme_subsys_instance_init(Object *obj)
{
    if (qtest_enabled()) {
        object_property_add_str(obj, "x-fdp-state",
                                nvme_subsys_test_fdp_state, NULL);
        object_property_add_uint64_ptr(obj, "x-mem-taken",
                                       &NVME_SUBSYS(obj)->mem_taken,
                                       OBJ_PROP_FLAG_READ);
    }
}

static void nvme_subsys_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);

    set_bit(DEVICE_CATEGORY_STORAGE, dc->categories);
    dc->realize = nvme_subsys_realize;
    dc->unrealize = nvme_subsys_unrealize;
    dc->desc = "FEMU NVMe Subsystem (FDP)";
    device_class_set_props(dc, nvme_subsystem_props);
    femu_subsys_describe_props(oc);
}

const TypeInfo nvme_subsys_info = {
    .name          = TYPE_NVME_SUBSYS,
    .parent        = TYPE_DEVICE,
    .instance_size = sizeof(NvmeSubsystem),
    .instance_init = nvme_subsys_instance_init,
    .class_init    = nvme_subsys_class_init,
};

/* ========== FDP Namespace Init ========== */

/*
 * Reclaim units are measured in logical blocks, so a format that changes the
 * block size changes how many of them a unit holds. Recompute the sizes the
 * placement handles were given at init; leaving them makes a unit look eight
 * times smaller than it is after a 4 KiB namespace is reformatted to 512
 * bytes, and the write that crosses it rotates a unit early ever after.
 *
 * A format ends the life of the data, so the remaining-write counters go back
 * to a full unit along with the sizes.
 */
void nvme_ns_refresh_fdp(NvmeNamespace *ns)
{
    NvmeEnduranceGroup *endgrp = ns->endgrp;
    uint8_t lbafi = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    NvmeRuHandle *ruh;

    if (!endgrp || !endgrp->fdp.enabled || !ns->fdp.phs) {
        return;
    }

    /* the handles of this namespace's list, not the first nphs handles */
    qemu_mutex_lock(&endgrp->fdp.stats_lock);
    for (uint16_t i = 0; i < ns->fdp.nphs; i++) {
        ruh = &endgrp->fdp.ruhs[ns->fdp.phs[i]];
        if (ruh->ruha != NVME_RUHA_HOST) {
            continue;
        }

        ruh->lbafi = lbafi;
        ruh->lbads = ns->lbaf.lbads;
        ruh->ruamw = endgrp->fdp.runs >> ns->lbaf.lbads;

        /*
         * Only the units the handle references: another namespace's handles
         * keep theirs. An FTL sets each unit from its pages again after this,
         * and its stand-in for a handle with no unit stays at no room.
         */
        for (uint16_t rg = 0; rg < endgrp->fdp.nrg; rg++) {
            NvmeReclaimUnit *ru = ruh->rus[rg];

            if (ru >= endgrp->fdp.rus[rg] &&
                ru < endgrp->fdp.rus[rg] + endgrp->fdp.nru) {
                ru->ruamw = ruh->ruamw;
            }
        }
    }
    qemu_mutex_unlock(&endgrp->fdp.stats_lock);
}

/*
 * The placement handle list of namespace @nsid from namespace_phls: entry
 * nsid - 1 of the comma-separated entries, each a ':'-separated list of
 * reclaim unit handle IDs. Unset gives every handle in order. Returns the
 * count, or 0 with @errp set when the entry breaks a rule of NVM Command
 * Set 1.2, 5.2.21 (Invalid Placement Handle List).
 */
static uint16_t nvme_ns_phl(FemuCtrl *n, uint32_t nsid, uint16_t *phs,
                            Error **errp)
{
    uint16_t nruh = n->subsys->endgrp.fdp.nruh;
    uint16_t max = MIN(nruh, NVME_FDP_MAX_PHS);
    g_auto(GStrv) entries = NULL;
    g_auto(GStrv) ids = NULL;
    uint16_t count = 0;

    /* a list holds at most 128 handles (NVM 1.2, Figure 125) */
    if (!n->namespace_phls || !n->namespace_phls[0]) {
        for (count = 0; count < max; count++) {
            phs[count] = count;
        }
        return count;
    }

    entries = g_strsplit(n->namespace_phls, ",", -1);
    if (g_strv_length(entries) < nsid) {
        error_setg(errp, "namespace_phls has no entry for namespace %u", nsid);
        return 0;
    }
    ids = g_strsplit(entries[nsid - 1], ":", -1);
    for (int i = 0; ids[i]; i++) {
        uint64_t id;

        if (count == max) {
            error_setg(errp, "namespace_phls: namespace %u lists more than "
                       "%u handles", nsid, max);
            return 0;
        }
        if (qemu_strtou64(ids[i], NULL, 10, &id) < 0 || id >= nruh) {
            error_setg(errp, "namespace_phls: namespace %u names handle "
                       "'%s'; handles are 0 to %u", nsid, ids[i], nruh - 1);
            return 0;
        }
        for (uint16_t j = 0; j < count; j++) {
            if (phs[j] == id) {
                error_setg(errp, "namespace_phls: namespace %u lists handle "
                           "%" PRIu64 " twice", nsid, id);
                return 0;
            }
        }
        phs[count++] = id;
    }
    if (!count) {
        error_setg(errp, "namespace_phls: namespace %u lists no handle", nsid);
    }
    return count;
}

/* namespace_phls needs FDP and one entry per namespace; each entry is valid */
bool nvme_check_phls(FemuCtrl *n, Error **errp)
{
    g_auto(GStrv) entries = NULL;
    g_autofree uint16_t *phs = NULL;

    if (!n->namespace_phls || !n->namespace_phls[0]) {
        return true;
    }
    if (!n->subsys || !n->subsys->endgrp.fdp.enabled) {
        error_setg(errp, "namespace_phls needs fdp=on on the subsystem");
        return false;
    }
    entries = g_strsplit(n->namespace_phls, ",", -1);
    if (g_strv_length(entries) != n->num_namespaces) {
        error_setg(errp, "namespace_phls count must equal namespaces=%u",
                   n->num_namespaces);
        return false;
    }
    phs = g_new(uint16_t, n->subsys->endgrp.fdp.nruh);
    for (uint32_t i = 1; i <= n->num_namespaces; i++) {
        if (!nvme_ns_phl(n, i, phs, errp)) {
            return false;
        }
    }
    return true;
}

/*
 * The unit size this controller gives the endurance group. A bbssd or CSD
 * FTL sets it from its geometry in bb_init_fdp(), after the namespaces, so
 * the value a previous controller left there is not this one's.
 */
static uint64_t nvme_fdp_runs(NvmeNamespace *ns)
{
    FemuCtrl *n = ns->ctrl;
    NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
    const BbCtrlParams *p = &n->bb_params;
    uint64_t runs;

    /* namespace_modes may mix modes; only these two run bb_init_fdp() */
    if (ns->femu_mode != FEMU_BBSSD_MODE && ns->femu_mode != FEMU_CSD_MODE) {
        return endgrp->fdp.runs;
    }
    runs = (uint64_t)p->nchs * p->luns_per_ch * p->pls_per_lun *
           p->pgs_per_blk * p->secs_per_pg * p->secsz / endgrp->fdp.nrg;
    /* a geometry the mode refuses later keeps its own error message */
    return n->subsys->params.fdp.runs ?: (runs ? runs : endgrp->fdp.runs);
}

bool nvme_ns_init_fdp(NvmeNamespace *ns, Error **errp)
{
    NvmeEnduranceGroup *endgrp = ns->endgrp;
    NvmeRuHandle *ruh;
    uint8_t lbafi = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    uint64_t runs;

    if (!endgrp || !endgrp->fdp.enabled) {
        return true;
    }

    ns->id_ns.endgid = cpu_to_le16(1);
    runs = nvme_fdp_runs(ns);
    /* RUAMW counts blocks, so a unit must hold one */
    if (!(runs >> ns->lbaf.lbads)) {
        error_setg(errp, "fdp.runs (%" PRIu64 ") is smaller than a logical "
                   "block of namespace %u (%u bytes)", runs,
                   ns->id, 1u << ns->lbaf.lbads);
        return false;
    }
    if (!femu_mem_take(&ns->ctrl->budget,
                       sizeof(uint16_t) * endgrp->fdp.nruh,
                       "FDP placement handles")) {
        femu_mem_budget_error(&ns->ctrl->budget, errp);
        return false;
    }
    ns->fdp.phs = g_new(uint16_t, endgrp->fdp.nruh);
    ns->fdp.phs_cap = endgrp->fdp.nruh;
    femu_mem_charge(&ns->mem, FEMU_MEM_MEDIA,
                    sizeof(uint16_t) * ns->fdp.phs_cap);
    ns->fdp.nphs = nvme_ns_phl(ns->ctrl, ns->id, ns->fdp.phs, errp);
    if (!ns->fdp.nphs) {
        return false;
    }

    for (uint16_t i = 0; i < ns->fdp.nphs; i++) {
        ruh = &endgrp->fdp.ruhs[ns->fdp.phs[i]];

        /* the byte counters stay across a controller replacement */
        if (ruh->ruha == NVME_RUHA_UNUSED) {
            ruh->ruha = NVME_RUHA_HOST;
            ruh->lbafi = lbafi;
            ruh->lbads = ns->lbaf.lbads;
            ruh->ruamw = runs >> ns->lbaf.lbads;

            for (uint16_t rg = 0; rg < endgrp->fdp.nrg; rg++) {
                for (uint64_t j = 0; j < endgrp->fdp.nru; j++) {
                    endgrp->fdp.rus[rg][j].ruamw = ruh->ruamw;
                }
            }
        } else if (ruh->lbafi != lbafi) {
            /* namespaces that share a handle share the format (NVM 5.2.21) */
            error_setg(errp, "namespace %u shares handle %u with a namespace "
                       "of another LBA format", ns->id, ns->fdp.phs[i]);
            return false;
        }
    }

    femu_log("FDP ns init: nphs=%u, ruamw=%lu\n",
             ns->fdp.nphs,
             endgrp->fdp.ruhs[ns->fdp.phs[0]].ruamw);
    return true;
}

/* ========== FDP Subsystem Registration ========== */

int nvme_init_subsys(FemuCtrl *n, Error **errp)
{
    int cntlid;

    if (!n->subsys) {
        return 0;
    }

    /*
     * The reclaim units and handles hold one controller's FTL state, reclaim
     * unit size included; a second controller would rebuild them over the
     * first one's.
     */
    if (n->subsys->endgrp.fdp.enabled) {
        for (cntlid = 0; cntlid < ARRAY_SIZE(n->subsys->ctrls); cntlid++) {
            if (n->subsys->ctrls[cntlid]) {
                error_setg(errp, "femu-subsys with fdp=on takes a single "
                           "controller");
                return -1;
            }
        }
    }

    /*
     * When one controller of a subsystem reports reachability, every one
     * must (Base 2.3 8.1.21). Only a CSD controller with a memory namespace
     * does, so it takes the subsystem alone.
     */
    for (cntlid = 0; cntlid < ARRAY_SIZE(n->subsys->ctrls); cntlid++) {
        FemuCtrl *other = n->subsys->ctrls[cntlid];

        if (other && (CSD_SLM(n) || CSD_SLM(other))) {
            error_setg(errp, "a subsystem with csd_slm_size takes a single "
                       "controller");
            return -1;
        }
    }

    /* Streams resources and frontiers belong to one controller. */
    for (cntlid = 0; cntlid < ARRAY_SIZE(n->subsys->ctrls); cntlid++) {
        FemuCtrl *other = n->subsys->ctrls[cntlid];

        if (other && (n->streams || other->streams)) {
            error_setg(errp, "a Streams subsystem takes a single controller");
            return -1;
        }
        /* log 25h is global to the subsystem; FEMU keeps it per controller */
        if (other && (n->power_meas || other->power_meas)) {
            error_setg(errp, "a power_meas subsystem takes a single "
                       "controller");
            return -1;
        }
        /* the level has subsystem scope; FEMU keeps it in the controller */
        if (other && (n->rrl || other->rrl)) {
            error_setg(errp, "a subsystem with rrl takes a single controller");
            return -1;
        }
    }

    /* past every admission check: from here this controller writes S */
    if (!femu_fdp_snap_take(n, errp)) {
        return -1;
    }
    cntlid = femu_subsys_register_ctrl(n);
    if (cntlid < 0) {
        femu_fdp_snap_restore(n);
        error_setg(errp, "failed to register controller with subsystem");
        return -1;
    }

    n->cntlid = cntlid;

    return 0;
}

/* ========== End FDP Subsystem ========== */

/*
 * Feature values a Controller Level Reset returns to their defaults (Base 2.3,
 * 4.4). None of these is saveable. The Software Progress Marker is left alone:
 * it exists to be read back after a reset.
 */
void nvme_reset_features(FemuCtrl *n)
{
    int i;

    n->features.arbitration     = NVME_ARB_DEFAULT;
    if (n->wrr) {
        nvme_wrr_reset(n);
    }
    n->ocp_aen_config           = NVME_OCP_AEN_DEFAULT;
    n->ocp_media_ready_sent     = false;
    /* with ocp, 02h and C7h come back to their saved values (OCP PWR-5) */
    n->features.power_mgmt      = n->ocp ? n->power_mgmt_saved : 0;
    femu_power_reset(n);
    nvme_ana_reset(n);
    femu_lsi_reset(n);
    n->ocp_dssd_ps              = n->ocp_dssd_ps_saved;
    nvme_ocp_val_reset(n);
    /* the next PLP check follows the C6h value the reset restored */
    femu_plp_restart(n);
    /* a reset disables the HMB; the FTL takes the table back */
    femu_hmb_off(n);
    n->features.temp_thresh     = n->ocp ? NVME_OCP_WCTEMP :
                                           NVME_TEMPERATURE_WARNING;
    n->features.temp_thresh_under = 0;
    /* HCTM is not saveable: a reset turns both levels off */
    n->hctm_tmt1 = 0;
    n->hctm_tmt2 = 0;
    femu_throttle_eval(n);
    /* the next telemetry edge counts from the restored thresholds */
    n->tel_temp_prev = femu_temp_condition(n);
    nvme_resv_ctrl_reset(n);
    n->features.volatile_wc     = n->vwc;
    n->features.nr_io_queues    = (n->nr_io_queues - 1) |
                                  ((n->nr_io_queues - 1) << 16);
    n->features.int_coalescing  = n->intc_thresh | (n->intc_time << 8);
    n->features.write_atomicity = 0;
    n->features.async_config    = 0x0;
    n->features.lsiri           = NVME_LSIPI;
    memset(n->features.host_behavior, 0, sizeof(n->features.host_behavior));
    femu_plm_reset(n);

    for (i = 0; i <= n->nr_io_queues; i++) {
        n->features.int_vector_config[i] = i | (n->intc << 16);
    }
    for (i = 0; i < n->namespace_limit; i++) {
        if (!nvme_ns_shared(n) && n->namespaces[i].allocated) {
            n->namespaces[i].err_rec = 0;
        }
    }
}
