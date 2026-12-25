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

/*
 * Base 2.1: FEMU already reports fields 2.0 reserves (ONCS bit 9, Copy format
 * 2h, FDP). OCSSD has no NVM Read or Write, so it cannot claim the NVM
 * Command Set of a 2.x controller and stays at 1.4.
 */
#define NVME_SPEC_VER           (0x00020100)
#define NVME_SPEC_VER_OCSSD     (0x00010400)

static uint32_t nvme_spec_ver(FemuCtrl *n)
{
    if (OCSSD(n)) {
        return NVME_SPEC_VER_OCSSD;
    }
    if (n->nvme_spec_profile && !strcmp(n->nvme_spec_profile, "2.4")) {
        return 0x00020400;
    }
    return NVME_SPEC_VER;
}

/* ========== NVMe Subsystem (femu-subsys) QOM Device ========== */

static void nvme_subsys_release_storage(NvmeSubsystem *subsys);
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
static void femu_fdp_snap_restore(FemuCtrl *n)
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
static void femu_fdp_snap_commit(FemuCtrl *n)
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
    unsigned int bits = nrg > 1 ? 32 - clz32(nrg - 1) : 0;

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

static void nvme_ns_release(FemuCtrl *n, NvmeNamespace *ns);
static FemuCtrl *nvme_subsys_take_storage(FemuCtrl *n);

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

static void nvme_subsys_release_storage(NvmeSubsystem *subsys)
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

static const TypeInfo nvme_subsys_info = {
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
static bool nvme_check_phls(FemuCtrl *n, Error **errp)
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

static bool nvme_ns_init_fdp(NvmeNamespace *ns, Error **errp)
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

static int nvme_init_subsys(FemuCtrl *n, Error **errp)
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
static void nvme_reset_features(FemuCtrl *n)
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

/*
 * @why names the path for the records of the commands that an
 * events_file hang, cfs or power-loss holds: a FEMU_FS_WHY_* reason.
 */
void nvme_clear_ctrl(FemuCtrl *n, bool shutdown, uint8_t why)
{
    NvmeAsyncEvent *event;
    int i;
    bool resume;

    /*
     * Stop the dataplane before anything below runs. Waiting for the pollers
     * alone is not enough: the FTL thread holds a request for the whole of its
     * media-latency calculation, and requests sit in each poller's pending
     * list, so the request arrays freed further down stay reachable from both.
     *
     * nvme_pause_pollers() clears dataplane_started itself and then waits for
     * both to go quiet. Clearing the flag here first made it return at its own
     * first line without waiting for anything, which is what this call was
     * added to do.
     */
    resume = nvme_pause_pollers(n);
    n->hiops_nram = 0;
    femu_rate_stop(n);
    /* the queues go below: a held cache disable cannot complete now */
    femu_vwc_drop(n);
    /* nor a held Set 14h */
    femu_plm_drop(n);
    /* a start still under way ends here; a cut keeps recovery_pending */
    if (n->ready_timer) {
        timer_del(n->ready_timer);
    }
    n->starting = false;

    /*
     * Drop every Async Event Request the controller was holding, along with any
     * event queued for one. A reset ends the commands the host had outstanding,
     * so completing one afterwards would post to an entry the host has already
     * reclaimed -- which the driver takes as a completion for a request it no
     * longer owns.
     */
    qemu_mutex_lock(&n->aer_lock);
    while ((event = QSIMPLEQ_FIRST(&n->aer_queue)) != NULL) {
        QSIMPLEQ_REMOVE_HEAD(&n->aer_queue, entry);
        g_free(event);
    }
    n->aer_queued = 0;
    qemu_mutex_unlock(&n->aer_lock);
    n->aer_mask = 0;
    n->ns_notice_pending = false;
    n->ns_notice_masked = false;
    n->outstanding_aers = 0;
    n->temp_warn_issued = 0;
    n->temp_cond_prev = false;
    qatomic_set(&n->health_pending, 0);
    /* A discarded request must not delay either direction after reset. */
    pthread_spin_lock(&n->pcie_lock);
    n->pcie_tx_next_avail_time = 0;
    n->pcie_rx_next_avail_time = 0;
    pthread_spin_unlock(&n->pcie_lock);
    /* commands the reset dropped no longer hold a firmware core */
    if (n->fw_core_avail) {
        pthread_spin_lock(&n->fw_cpu_lock);
        memset(n->fw_core_avail, 0, n->fw_cores * sizeof(*n->fw_core_avail));
        pthread_spin_unlock(&n->fw_cpu_lock);
    }
    /* Discard outstanding controller buffer transfers. */
    pthread_spin_lock(&n->dram_lock);
    n->dram_next_avail_time = 0;
    femu_dram_reset(&n->dram_model);
    pthread_spin_unlock(&n->dram_lock);
    /* nor the encryption engine */
    pthread_spin_lock(&n->crypto_lock);
    n->crypto_next_avail_time = 0;
    pthread_spin_unlock(&n->crypto_lock);

    if (shutdown) {
        femu_debug("shutting down NVMe Controller ...\n");
    } else {
        femu_debug("disabling NVMe Controller ...\n");
    }

    if (shutdown) {
        femu_debug("%s,clear_guest_notifier\n", __func__);
        nvme_clear_virq(n);
    }

    /* before the queues go: a hung or parked command is in none of them */
    if (unlikely(n->fsched)) {
        femu_fsched_reclaim(n, NULL, why);
    }
    nvme_drain_sq(n, NULL);
    for (i = 0; i <= n->nr_io_queues; i++) {
        if (n->sq[i] != NULL) {
            nvme_free_sq(n->sq[i], n);
        }
    }
    n->cq_teardown = true;
    for (i = 0; i <= n->nr_io_queues; i++) {
        if (n->cq[i] != NULL) {
            nvme_free_cq(n->cq[i], n);
        }
    }
    n->cq_teardown = false;
    n->irq_status = 0;
    if (n->parent_obj.config[PCI_INTERRUPT_PIN]) {
        pci_irq_deassert(&n->parent_obj);
    }

    if (n->streams) {
        for (i = 0; i < n->namespace_limit; i++) {
            nvme_streams_release(&n->namespaces[i], true);
            n->namespaces[i].streams_enabled = false;
        }
    }
    n->bar.cc = 0;
    nvme_reset_features(n);
    n->temp_warn_issued = 0;
    n->temp_cond_prev = false;
    /*
     * Release the doorbell buffers as well as forgetting them: each enable and
     * configure took a mapping reference that only the device going away gave
     * back, so a guest that resets repeatedly kept one reference per cycle.
     */
    if (n->dbs_addr_hva) {
        AddressSpace *as = pci_get_address_space(&n->parent_obj);

        dma_memory_unmap(as, (void *)n->dbs_addr_hva, n->dbbuf_map_len,
                         DMA_DIRECTION_FROM_DEVICE, 0);
        dma_memory_unmap(as, (void *)n->eis_addr_hva, n->dbbuf_map_len,
                         DMA_DIRECTION_FROM_DEVICE, 0);
    }
    n->dbs_addr = 0;
    n->dbs_addr_hva = 0;
    n->eis_addr = 0;
    n->eis_addr_hva = 0;
    n->dbbuf_map_len = 0;
    if (nvme_ns_shared(n)) {
        n->subsys->ns_resume[n->cntlid] = false;
        nvme_resume_pollers(n, resume);
    }
}

/*
 * The table of each distinct mode on the controller, once: the controller's
 * copy first, then the copies of the allocated namespaces in order. No two
 * modes share a start_ctrl or an exit function, so one entry per mode name
 * calls each of those hooks once.
 */
static size_t femu_ext_ops_modes(FemuCtrl *n, const FemuExtCtrlOps **out,
                                 size_t max)
{
    g_autofree const FemuExtCtrlOps **list =
        g_new(const FemuExtCtrlOps *, n->namespace_limit + 1);
    size_t nr = 0;

    list[nr++] = &n->ext_ops;
    for (uint32_t i = 0; n->namespaces && i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated) {
            list[nr++] = &n->namespaces[i].ext_ops;
        }
    }

    return femu_ext_ops_distinct(list, nr, out, max);
}

/*
 * Every distinct mode the controller serves gets a say in whether it can run
 * with the settings the host has chosen, and derives from them what it needs.
 * Only the controller's own hook was called, so a namespace whose mode differs
 * from the controller's never ran: a zoned namespace on a controller in any
 * other mode came ready with a zero append limit, which rejects every append
 * larger than one host page while Identify reports no limit at all, and without
 * the memory-page size it refuses.
 */
static int femu_start_ctrl_extensions(FemuCtrl *n)
{
    const FemuExtCtrlOps *modes[FEMU_NR_MODES];
    size_t nr = femu_ext_ops_modes(n, modes, ARRAY_SIZE(modes));

    for (size_t i = 0; i < nr; i++) {
        if (modes[i]->start_ctrl && modes[i]->start_ctrl(n)) {
            return -1;
        }
    }

    return 0;
}

static int nvme_start_ctrl(FemuCtrl *n)
{
    uint32_t page_bits = NVME_CC_MPS(n->bar.cc) + 12;
    uint32_t page_size = 1 << page_bits;

    if (n->sriov_is_vf) {
        FemuSriovSecState *sec = femu_sriov_vf_sec(n);

        if (!sec || !sec->online || !n->sriov_pf) {
            return -1;
        }
        n->mbe = n->sriov_pf->mbe;
        n->ssd = n->sriov_pf->ssd;
        n->namespaces = n->sriov_pf->namespaces;
        /*
         * Controllers of one NVM subsystem report its serial and model
         * number; the PF named them after the VF was realized.
         */
        memcpy(n->id_ctrl.sn, n->sriov_pf->id_ctrl.sn, sizeof(n->id_ctrl.sn));
        memcpy(n->id_ctrl.mn, n->sriov_pf->id_ctrl.mn, sizeof(n->id_ctrl.mn));
        memcpy(n->id_ctrl.fr, n->sriov_pf->id_ctrl.fr, sizeof(n->id_ctrl.fr));
        memcpy(n->id_ctrl.subnqn, n->sriov_pf->id_ctrl.subnqn,
               sizeof(n->id_ctrl.subnqn));
    }

    if (n->cq[0] || n->sq[0] || !n->bar.asq || !n->bar.acq ||
        n->bar.asq & (page_size - 1) || n->bar.acq & (page_size - 1) ||
        NVME_CC_MPS(n->bar.cc) < NVME_CAP_MPSMIN(n->bar.cap) ||
        NVME_CC_MPS(n->bar.cc) > NVME_CAP_MPSMAX(n->bar.cap) ||
        (NVME_CC_IOCQES(n->bar.cc) &&
         (NVME_CC_IOCQES(n->bar.cc) < NVME_CTRL_CQES_MIN(n->id_ctrl.cqes) ||
          NVME_CC_IOCQES(n->bar.cc) > NVME_CTRL_CQES_MAX(n->id_ctrl.cqes))) ||
        (NVME_CC_IOSQES(n->bar.cc) &&
         (NVME_CC_IOSQES(n->bar.cc) < NVME_CTRL_SQES_MIN(n->id_ctrl.sqes) ||
          NVME_CC_IOSQES(n->bar.cc) > NVME_CTRL_SQES_MAX(n->id_ctrl.sqes))) ||
        !NVME_AQA_ASQS(n->bar.aqa) || NVME_AQA_ASQS(n->bar.aqa) > 4095 ||
        !NVME_AQA_ACQS(n->bar.aqa) || NVME_AQA_ACQS(n->bar.aqa) > 4095) {
        return -1;
    }
    /* a command set selection CAP.CSS does not offer is reserved */
    if (!(NVME_CAP_CSS(n->bar.cap) & (1 << NVME_CC_CSS(n->bar.cc)))) {
        return -1;
    }
    /* round robin, or weighted round robin when CAP.AMS offers it */
    if (NVME_CC_AMS(n->bar.cc) > (n->wrr ? 1 : 0)) {
        return -1;
    }

    n->page_bits = page_bits;
    n->page_size = 1 << n->page_bits;
    n->max_prp_ents = n->page_size / sizeof(uint64_t);
    /*
     * The host may leave the I/O entry sizes at 0 until it creates an I/O
     * queue, and the admin queue's entries have a fixed size anyway. Realize
     * allows no other size, so every queue uses these.
     */
    n->cqe_size = 1 << NVME_MIN_CQUEUE_ES;
    n->sqe_size = 1 << NVME_MIN_SQUEUE_ES;

    /*
     * Either admin queue can fail to come up: the host chooses both addresses
     * and both sizes, and a ring that cannot be mapped whole is refused. The
     * results were discarded, so a completion queue that failed left the
     * submission queue asserting on it, and a submission queue that failed let
     * the controller report itself ready with no queue to take commands.
     */
    if (nvme_init_cq(&n->admin_cq, n, n->bar.acq, 0, 0,
                     NVME_AQA_ACQS(n->bar.aqa) + 1, 1, 1)) {
        return -1;
    }
    if (nvme_init_sq(&n->admin_sq, n, n->bar.asq, 0, 0,
                     NVME_AQA_ASQS(n->bar.aqa) + 1, NVME_Q_PRIO_HIGH, 1)) {
        nvme_free_cq(&n->admin_cq, n);
        return -1;
    }

    /*
     * A mode that cannot serve the settings the host has chosen says so here,
     * and the controller must then not come ready. The result used to be
     * discarded, so it started anyway.
     */
    if (femu_start_ctrl_extensions(n)) {
        nvme_free_sq(&n->admin_sq, n);
        nvme_free_cq(&n->admin_cq, n);
        return -1;
    }

    return 0;
}

/* The controller comes ready: the I/O path starts and admin commands run. */
static void femu_ctrl_ready(FemuCtrl *n)
{
    n->starting = false;
    n->recovery_pending = false;
    femu_rate_start(n);
    nvme_start_dataplane(n);
    n->bar.csts = NVME_CSTS_READY;
    femu_mi_note(n);
    femu_lsi_eval(n);
    /* the first ready controller starts the events_file times */
    femu_events_start(n);
    /* commands the host queued while the controller started */
    if (n->sq[0]) {
        nvme_process_sq_admin(n->sq[0]);
    }
}

static void femu_ready_timer_cb(void *opaque)
{
    FemuCtrl *n = opaque;

    if (n->starting && NVME_CC_EN(n->bar.cc) &&
        !(n->bar.csts & NVME_CSTS_FAILED)) {
        femu_ctrl_ready(n);
    }
}

/* the time from CC.EN to CSTS.RDY: recovery_ms (else ready_ms) after a cut */
static uint32_t femu_ready_delay_ms(FemuCtrl *n)
{
    if (n->recovery_pending && n->recovery_ms) {
        return n->recovery_ms;
    }
    return n->ready_ms;
}

/* no shutdown: a reset, a power cut or the next enable ends one */
static void femu_shut_clear(FemuCtrl *n)
{
    if (n->shut_timer) {
        timer_del(n->shut_timer);
    }
    if (n->durable_timer) {
        timer_del(n->durable_timer);
    }
    n->shut_wait = 0;
    n->shut = FEMU_SHUT_NONE;
    n->bar.csts &= ~(CSTS_SHST_MASK << CSTS_SHST_SHIFT);
    /* a held cache disable ends with the queues it would post to */
    femu_vwc_drop(n);
    femu_plm_drop(n);
}

/* the SHST field alone, never ORed: 01b then 10b must not read 11b */
static void femu_shst_set(FemuCtrl *n, uint32_t shst)
{
    n->bar.csts = (n->bar.csts & ~(CSTS_SHST_MASK << CSTS_SHST_SHIFT)) | shst;
    femu_mi_note(n);
}

/* one wait of a shutdown ended; SHST 10b when no other is left */
static void femu_shut_wait_done(FemuCtrl *n, uint8_t bit)
{
    n->shut_wait &= ~bit;
    if (!n->shut_wait && n->shut == FEMU_SHUT_PROGRESS &&
        !(n->bar.csts & NVME_CSTS_FAILED)) {
        n->shut = FEMU_SHUT_DONE;
        femu_shst_set(n, NVME_CSTS_SHST_COMPLETE);
    }
}

/* shutdown_ms has passed: the shutdown work was done before it began */
static void femu_shut_timer_cb(void *opaque)
{
    femu_shut_wait_done(opaque, 1);
}

/* durable_at_done: the last program pending at the shutdown has ended */
static void femu_durable_timer_cb(void *opaque)
{
    femu_shut_wait_done(opaque, 2);
}

/* durable_at_done: the latest end of a pending host program, or 0 */
int64_t femu_durable_deadline(FemuCtrl *n)
{
    int64_t end = 0;

    for (uint32_t i = 0; n->durable_at_done && i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (ns->allocated && ns->ssd && !ns->ssd_shared && NS_BBSSD(ns)) {
            end = MAX(end, ssd_durable_deadline(ns->ssd));
        }
    }
    return end;
}

static void nvme_write_bar(FemuCtrl *n, hwaddr offset, uint64_t data, unsigned size)
{
    switch (offset) {
    case 0xc:
        n->bar.intms |= data & 0xffffffff;
        n->bar.intmc = n->bar.intms;
        nvme_irq_mask_changed(n, 0);
        break;
    case 0x10:
        n->bar.intms &= ~(data & 0xffffffff);
        n->bar.intmc = n->bar.intms;
        nvme_irq_mask_changed(n, data & 0xffffffff);
        break;
    case 0x14: {
        /*
         * Compare against the value before this write. Each branch used to
         * update n->bar.cc before the next one looked at it, so a write that
         * cleared EN and set SHN at once never reported the shutdown.
         */
        uint32_t cc = n->bar.cc;
        bool reset = !NVME_CC_EN(data) && NVME_CC_EN(cc);
        bool start = NVME_CC_EN(data) && !NVME_CC_EN(cc);
        /*
         * One shutdown per notification, until a reset or the next enable;
         * an enable in the same write ends the old one first.
         */
        bool shutdown = NVME_CC_SHN(data) && !NVME_CC_SHN(cc) &&
                        (start || n->shut == FEMU_SHUT_NONE);
        uint16_t fail = 0;
        bool fw_new = false;

        /*
         * A controller that an events_file cfs stopped does no shutdown
         * work: SHST stays 00b until a reset, and a host that waits for
         * it times out. A FEMU policy for a fatal condition.
         */
        if (unlikely(n->fs_cfs) && !reset) {
            shutdown = false;
        }

        /*
         * A completed shutdown, normal or abrupt, leaves nothing the host
         * acknowledged in the write buffer (NVM Command Set 2.1.4.3.2).
         */
        /*
         * The pollers stay paused from the flush to the teardown below, so
         * no write is acknowledged between them.
         */
        if (n->power_loss && shutdown) {
            nvme_pause_pollers(n);
            fail = bbssd_flush_all(n);
        }

        /* reserved bits, and CRIME, which CAP.CRMS does not offer */
        data &= 0x00fffff1;

        if (NVME_CC_EN(data) && !NVME_CC_EN(cc)) {
            /*
             * A new start ends a finished shutdown (Base 2.3, Figure 42),
             * and the fatal status a failed one left.
             */
            if (n->shut == FEMU_SHUT_FAILED) {
                n->bar.csts &= ~NVME_CSTS_FAILED;
            }
            femu_shut_clear(n);
            n->bar.cc = data;
            /* the power-on protection check comes before any write */
            if (!shutdown) {
                femu_plp_enable(n);
                femu_lsi_start(n);
            }
            if (shutdown) {
                /* shut down in the same write: the controller never starts */
            } else if (nvme_start_ctrl(n)) {
                n->bar.csts = NVME_CSTS_FAILED;
            } else if (femu_ready_delay_ms(n)) {
                n->starting = true;
                timer_mod(n->ready_timer,
                          qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                          (int64_t)femu_ready_delay_ms(n) * SCALE_MS);
            } else {
                femu_ctrl_ready(n);
            }
        } else if (reset) {
            /*
             * A reset clears the fatal and shutdown status as well as ready;
             * left set, a controller that failed to start could never be
             * recovered. A shutdown asked for in the same write still
             * completes below.
             */
            nvme_clear_ctrl(n, shutdown, FEMU_FS_WHY_RESET);
            /* wb-fail: a reset ends every report, sticky too */
            if (unlikely(n->wbf)) {
                femu_wbf_reset(n);
            }
            n->bar.csts &= ~(NVME_CSTS_READY | NVME_CSTS_FAILED);
            femu_shut_clear(n);
            /*
             * The Timestamp is not kept across a Controller Level Reset,
             * except with ocp (OCP 2.7 NVMe-OPT-4).
             */
            if (!n->ocp) {
                nvme_timestamp_set(n, 0, 0);
            }
            n->clr_ms = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
            fw_new = femu_fw_reset(n);
            femu_pel_reset(n);
            /* the E8h SPDM sessions end; the DOE ones live on */
            femu_spdm_ctrl_reset(n);
            n->bar.cc = data;
            /* after CC.EN goes to 0: the reset state is the new base */
            femu_mi_ctrl_reset(n, fw_new);
        } else if (!NVME_CC_EN(data)) {
            /* the other fields are the host's to set while disabled */
            n->bar.cc = data;
        } else {
            /* enabled: SHN is the field the host may still change */
            n->bar.cc = (cc & ~(CC_SHN_MASK << CC_SHN_SHIFT)) |
                        (data & (CC_SHN_MASK << CC_SHN_SHIFT));
        }

        if (shutdown) {
            if (!reset) {
                /* the teardown zeroes CC; the host's value stays readable */
                uint32_t keep = n->bar.cc;

                nvme_clear_ctrl(n, true, FEMU_FS_WHY_SHUTDOWN);
                n->bar.cc = keep;
            }
            /* the queues are idle: KV programs its open pages of values */
            if (!fail) {
                fail = kvssd_flush_all(n);
            }
            if (fail) {
                /* no completion until a reset: SHST 00b, and CFS says why */
                n->shut = FEMU_SHUT_FAILED;
                n->bar.csts |= NVME_CSTS_FAILED;
            } else if (n->shutdown_ms ||
                       femu_durable_deadline(n) > femu_dev_now(n)) {
                /*
                 * The work is done; the status takes shutdown_ms, and with
                 * durable_at_done the end of the last pending program.
                 */
                int64_t end = femu_durable_deadline(n);

                n->shut = FEMU_SHUT_PROGRESS;
                femu_shst_set(n, NVME_CSTS_SHST_PROGRESS);
                n->shut_wait = 0;
                if (n->shutdown_ms) {
                    n->shut_wait |= 1;
                    timer_mod(n->shut_timer,
                              qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                              (int64_t)n->shutdown_ms * SCALE_MS);
                }
                if (end > femu_dev_now(n)) {
                    n->shut_wait |= 2;
                    timer_mod(n->durable_timer, end);
                }
                /* the program ended between the two looks: done now */
                if (!n->shut_wait) {
                    n->shut = FEMU_SHUT_DONE;
                    femu_shst_set(n, NVME_CSTS_SHST_COMPLETE);
                }
            } else {
                n->shut = FEMU_SHUT_DONE;
                femu_shst_set(n, NVME_CSTS_SHST_COMPLETE);
            }
        }
        /* SHN back to 00b has no shutdown effect: SHST stays */
        femu_mi_note(n);
        break;
    }
    case 0x24:
        n->bar.aqa = data & 0x0fff0fff;
        break;
    /*
     * ASQ and ACQ may be written as two dwords in either order, so each half
     * keeps the other. The low 12 bits are reserved.
     */
    case 0x28:
        n->bar.asq = size == 8 ? data :
                     (n->bar.asq & ~0xffffffffULL) | (uint32_t)data;
        n->bar.asq &= ~0xfffULL;
        break;
    case 0x2c:
        n->bar.asq = (n->bar.asq & 0xffffffffULL) | (data << 32);
        break;
    case 0x30:
        n->bar.acq = size == 8 ? data :
                     (n->bar.acq & ~0xffffffffULL) | (uint32_t)data;
        n->bar.acq &= ~0xfffULL;
        break;
    case 0x34:
        n->bar.acq = (n->bar.acq & 0xffffffffULL) | (data << 32);
        break;
    default:
        break;
    }
}

static uint64_t nvme_mmio_read(void *opaque, hwaddr addr, unsigned size)
{
    FemuCtrl *n = (FemuCtrl *)opaque;
    uint8_t *ptr = (uint8_t *)&n->bar;
    uint64_t val = 0;

    /*
     * The core widens a one-byte access to this region's two-byte minimum, so
     * a read of the last register byte asks for one byte past the block. Copy
     * only the bytes that exist; the caller keeps just the one it asked for.
     */
    if (addr < sizeof(n->bar)) {
        memcpy(&val, ptr + addr, MIN(size, sizeof(n->bar) - addr));
    } else if (addr >= NVME_REG_CRTO && addr < NVME_REG_CRTO + 4 &&
               NVME_CAP_CRMS(n->bar.cap)) {
        /* CRWMT, in CAP.TO's 500 ms units; CRIMT is 0, as CRIMS is clear */
        uint32_t crto = NVME_CAP_TO(n->bar.cap);

        memcpy(&val, (uint8_t *)&crto + (addr - NVME_REG_CRTO),
               MIN(size, NVME_REG_CRTO + 4 - addr));
    }

    return val;
}

static void femu_aer_bh(void *opaque);
static void femu_exit_extensions(FemuCtrl *n);

/* BQL protects membership. Pollers only touch the two link timelines. */
static QLIST_HEAD(, FemuFabric) femu_fabrics =
    QLIST_HEAD_INITIALIZER(femu_fabrics);

static bool femu_fabric_join(FemuCtrl *n, Error **errp)
{
    FemuFabric *f;
    uint32_t rate = n->pcie_fabric_mbps ?: n->pcie_bandwidth_mbps;

    if (n->fabric_mtu_bytes && n->fabric_mtu_bytes < 64) {
        error_setg(errp, "fabric_mtu_bytes must be 0 (off) or at least 64");
        return false;
    }
    if (n->fabric_hdr_bytes && !n->fabric_mtu_bytes) {
        error_setg(errp, "fabric_hdr_bytes needs a nonzero fabric_mtu_bytes");
        return false;
    }
    if (n->fabric_hdr_bytes > 256) {
        error_setg(errp, "fabric_hdr_bytes must be at most 256");
        return false;
    }
    if (n->fabric_cmd_framing &&
        !n->pcie_bandwidth_mbps && !n->pcie_prop_delay_ns) {
        error_setg(errp, "fabric_cmd_framing needs pcie_bandwidth_mbps or "
                   "pcie_prop_delay_ns");
        return false;
    }
    if (n->fabric_dpu_cores > 64) {
        error_setg(errp, "fabric_dpu_cores must be 0 (off) to 64");
        return false;
    }
    if (n->fabric_dpu_page_ns && !n->fabric_dpu_cores) {
        error_setg(errp, "fabric_dpu_page_ns needs a nonzero "
                   "fabric_dpu_cores");
        return false;
    }
    if (!n->pcie_fabric && n->pcie_fabric_mbps) {
        error_setg(errp, "pcie_fabric_mbps needs a nonzero pcie_fabric");
        return false;
    }
    if (!n->pcie_fabric && n->fabric_dpu_cores) {
        error_setg(errp, "fabric_dpu_cores needs a nonzero pcie_fabric");
        return false;
    }
    if (!n->pcie_fabric) {
        return true;
    }
    if (!n->pcie_bandwidth_mbps || n->replay_clock || n->csd_params.pause) {
        error_setg(errp, "pcie_fabric needs pcie_bandwidth_mbps and a "
                   "real-time clock");
        return false;
    }
    QLIST_FOREACH(f, &femu_fabrics, entry) {
        if (f->id == n->pcie_fabric) {
            if (f->mbps != rate) {
                error_setg(errp, "pcie_fabric %u already runs at %u MB/s",
                           f->id, f->mbps);
                return false;
            }
            if (f->mtu_bytes != n->fabric_mtu_bytes ||
                f->hdr_bytes != n->fabric_hdr_bytes ||
                f->dpu_cores != n->fabric_dpu_cores ||
                f->dpu_page_ns != n->fabric_dpu_page_ns) {
                error_setg(errp, "pcie_fabric %u framing or DPU settings do "
                           "not match existing attached controllers", f->id);
                return false;
            }
            f->users++;
            n->fabric = f;
            return true;
        }
    }
    f = g_new0(FemuFabric, 1);
    f->id = n->pcie_fabric;
    f->mbps = rate;
    f->mtu_bytes = n->fabric_mtu_bytes;
    f->hdr_bytes = n->fabric_hdr_bytes;
    f->dpu_cores = n->fabric_dpu_cores;
    f->dpu_page_ns = n->fabric_dpu_page_ns;
    if (f->dpu_cores) {
        f->dpu_avail = g_new0(uint64_t, f->dpu_cores);
    }
    f->users = 1;
    qemu_spin_init(&f->lock);
    QLIST_INSERT_HEAD(&femu_fabrics, f, entry);
    n->fabric = f;
    return true;
}

static void femu_fabric_leave(FemuCtrl *n)
{
    FemuFabric *f = n->fabric;

    if (f && !--f->users) {
        QLIST_REMOVE(f, entry);
        qemu_spin_destroy(&f->lock);
        g_free(f->dpu_avail);
        g_free(f);
    }
    n->fabric = NULL;
}
static void femu_free_namespace_bitmaps(FemuCtrl *n);

/*
 * A write to a doorbell that does not exist, or of a value past the end of the
 * queue, is reported as an Error event (Base 2.3, Figure 152). It used to be
 * dropped without a word.
 */
static void nvme_bad_doorbell(FemuCtrl *n, uint8_t info)
{
    if (n->bar.csts & NVME_CSTS_READY) {
        nvme_enqueue_event(n, NVME_AER_TYPE_ERROR, info, NVME_LOG_ERROR_INFO);
    }
}

/*
 * The admin queue is driven through its doorbell registers even with a shadow
 * doorbell buffer, so keep its EventIdx at the value just written: a host
 * following Annex B.5 then always rings the register.
 */
static void nvme_publish_admin_eventidx(uint64_t hva, uint32_t val)
{
    if (hva) {
        stl_le_p((void *)hva, val);
    }
}

static void nvme_process_db_admin(FemuCtrl *n, hwaddr addr, int val)
{
    uint32_t qid;
    uint16_t new_val = val & 0xffff;
    NvmeSQueue *sq;

    if (((addr - 0x1000) >> (2 + n->db_stride)) & 1) {
        NvmeCQueue *cq;

        qid = ((addr - (0x1000 + (1 << (2 + n->db_stride)))) >> (3 +
                                                                 n->db_stride));
        if (nvme_check_cqid(n, qid)) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_SQ);
            return;
        }

        cq = n->cq[qid];
        if (new_val >= cq->size) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_DB);
            return;
        }

        cq->head = new_val;
        /* before CSTS.RDY a doorbell only keeps its value */
        if (n->starting) {
            return;
        }

        if (cq->tail != cq->head) {
            nvme_isr_notify_admin(cq);
        }
        nvme_irq_update(n);

        nvme_publish_admin_eventidx(cq->eventidx_addr_hva, cq->head);

        /* the host made room: resume what waited for it */
        if (n->sq[0]) {
            nvme_process_sq_admin(n->sq[0]);
        }
        nvme_process_aers(n);
    } else {
        qid = (addr - 0x1000) >> (3 + n->db_stride);
        if (nvme_check_sqid(n, qid)) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_SQ);
            return;
        }
        sq = n->sq[qid];
        if (new_val >= sq->size) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_DB);
            return;
        }

        sq->tail = new_val;
        nvme_process_sq_admin(sq);
        nvme_publish_admin_eventidx(sq->eventidx_addr_hva, sq->tail);
    }
}

static void nvme_process_db_io(FemuCtrl *n, hwaddr addr, int val)
{
    uint32_t qid;
    uint16_t new_val = val & 0xffff;
    NvmeSQueue *sq;

    if (addr & ((1 << (2 + n->db_stride)) - 1)) {
        return;
    }

    if (((addr - 0x1000) >> (2 + n->db_stride)) & 1) {
        NvmeCQueue *cq;

        qid = ((addr - (0x1000 + (1 << (2 + n->db_stride)))) >> (3 +
                                                                 n->db_stride));
        if (nvme_check_cqid(n, qid)) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_SQ);
            return;
        }

        cq = n->cq[qid];
        /*
         * A queue with a shadow doorbell is driven from the shadow instead.
         * The host still rings the register when EventIdx asks it to, and on
         * the pin that is the moment to drop the level: left asserted after
         * the host has caught up, the line storms and the host disables it.
         */
        if (cq->db_addr) {
            nvme_irq_update(n);
            nvme_wake_all_pollers(n, false);
            return;
        }
        if (new_val >= cq->size) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_DB);
            return;
        }

        qatomic_set(&cq->head, new_val);

        if (qatomic_read(&cq->tail) != new_val) {
            nvme_cq_notify_now(n, cq);
        }
        nvme_irq_update(n);
        nvme_wake_all_pollers(n, false);
    } else {
        qid = (addr - 0x1000) >> (3 + n->db_stride);
        if (nvme_check_sqid(n, qid)) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_SQ);
            return;
        }
        sq = n->sq[qid];
        if (sq->db_addr) {
            nvme_wake_poller_for_sq(n, qid);
            return;
        }
        if (new_val >= sq->size) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_DB);
            return;
        }

        qatomic_set(&sq->tail, new_val);
        nvme_wake_poller_for_sq(n, qid);
    }
}

static void nvme_mmio_write(void *opaque, hwaddr addr, uint64_t data, unsigned size)
{
    FemuCtrl *n = (FemuCtrl *)opaque;
    if (addr < sizeof(n->bar)) {
        nvme_write_bar(n, addr, data, size);
    } else if (addr >= 0x1000 && addr < 0x1000 + 2 * (4 << n->db_stride)) {
        nvme_process_db_admin(n, addr, data);
    } else {
        nvme_process_db_io(n, addr, data);
    }
}

static const MemoryRegionOps nvme_mmio_ops = {
    .read = nvme_mmio_read,
    .write = nvme_mmio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .impl = {
        .min_access_size = 2,
        .max_access_size = 8,
    },
};

static bool nvme_check_constraints(FemuCtrl *n, Error **errp)
{
    /*
     * A mode no extension registers for realized a controller with no command
     * handlers. FEMU_SMARTSSD_MODE has none either, so the bound is the last
     * mode that does, not FEMU_NR_MODES.
     */
    if (n->femu_mode > FEMU_KVSSD_MODE) {
        error_setg(errp, "femu_mode must be 0 (OpenChannel), 1 (black-box), "
                   "2 (no-SSD), 3 (zoned), 4 (computational storage) or "
                   "5 (key-value)");
        return false;
    }
    /* the planted bug is for the fuzzer control, which runs with x-fuzz */
    if (n->fuzz_control_buf && !n->test_fuzz) {
        error_setg(errp, "x-fuzz-control needs x-fuzz");
        return false;
    }
    if ((n->controller_iops_limit || n->controller_mbps_limit) &&
        !n->rate_per_ns) {
        error_setg(errp, "controller_iops_limit and controller_mbps_limit "
                   "require rate_per_ns=on");
        return false;
    }
    /* each core keeps its own busy-until time */
    if (n->fw_cores < 1 || n->fw_cores > 64) {
        error_setg(errp, "fw_cores must be 1 to 64, got %u", n->fw_cores);
        return false;
    }
    if (!n->fw_stage || !*n->fw_stage || !strcmp(n->fw_stage, "complete")) {
        n->fw_stage_mode = FEMU_FW_STAGE_COMPLETE;
    } else if (!strcmp(n->fw_stage, "submit")) {
        n->fw_stage_mode = FEMU_FW_STAGE_SUBMIT;
    } else if (!strcmp(n->fw_stage, "split")) {
        n->fw_stage_mode = FEMU_FW_STAGE_SPLIT;
    } else {
        error_setg(errp, "fw_stage must be complete, submit or split");
        return false;
    }
    if (n->fw_stage_mode == FEMU_FW_STAGE_COMPLETE && n->fw_submit_ns) {
        error_setg(errp, "fw_submit_ns needs fw_stage=submit or split");
        return false;
    }
    if (!n->fw_gc_mode || !*n->fw_gc_mode ||
        !strcmp(n->fw_gc_mode, "dedicated")) {
        n->fw_gc_shared = false;
    } else if (!strcmp(n->fw_gc_mode, "shared")) {
        if (!n->bb_params.fw_gc_page_ns) {
            error_setg(errp, "fw_gc_mode=shared needs a nonzero "
                       "fw_gc_page_ns");
            return false;
        }
        n->fw_gc_shared = true;
    } else {
        error_setg(errp, "fw_gc_mode must be dedicated or shared");
        return false;
    }
    if (n->zns_params.zns_reset_cmd_ns && !n->zns_params.zns_async_reset) {
        error_setg(errp, "zns_reset_cmd_ns needs zns_async_reset=on");
        return false;
    }
    if ((n->zns_params.zns_wl_align || n->zns_params.zns_async_reset ||
         n->zns_params.zns_wear_level) &&
        n->femu_mode != FEMU_ZNSSD_MODE && !n->namespace_modes) {
        error_setg(errp, "zns_wl_align, zns_async_reset and zns_wear_level "
                   "need a ZNS namespace");
        return false;
    }
    /* any other version registered no Open-Channel handlers */
    if (n->femu_mode == FEMU_OCSSD_MODE && n->lver != OCSSD12 &&
        n->lver != OCSSD20) {
        error_setg(errp, "lver must be 1 (Open-Channel 1.2) or "
                   "2 (Open-Channel 2.0)");
        return false;
    }
    /*
     * The timing code indexes its per-cell-type tables with this value, and
     * only SLC to QLC have entries in them.
     */
    if (n->femu_mode == FEMU_OCSSD_MODE &&
        (n->flash_type < SLC || n->flash_type > QLC)) {
        error_setg(errp, "flash_type must be 1 (SLC), 2 (MLC), 3 (TLC) or "
                   "4 (QLC)");
        return false;
    }
    if (n->num_namespaces == 0 ||
        n->num_namespaces > NVME_MAX_NUM_NAMESPACES) {
        error_setg(errp, "namespaces must be in [1, %d]",
                   NVME_MAX_NUM_NAMESPACES);
        return false;
    }
    if (n->nr_io_queues < 1 || n->nr_io_queues > NVME_MAX_QS) {
        error_setg(errp, "queues must be in [1, %d]", NVME_MAX_QS);
        return false;
    }
    if (n->db_stride > NVME_MAX_STRIDE) {
        error_setg(errp, "stride must not exceed %d", NVME_MAX_STRIDE);
        return false;
    }
    /*
     * A poller fetches commands without a lock, so every queue needs a single
     * owner. Values above 1 started one poller per shard but had each sweep
     * every queue, and two pollers then ran and completed the same command.
     */
    if (n->multipoller_enabled > 1) {
        error_setg(errp, "multipoller_enabled must be 0 (one poller for all "
                   "queues) or 1 (each poller owns poller_ratio queues)");
        return false;
    }
    /* one poller arbitrates all queues: the count dataplane start uses */
    if (n->wrr && n->multipoller_enabled && n->nr_io_queues &&
        1 + (n->nr_io_queues - 1) / MAX(n->poller_ratio, 1) != 1) {
        error_setg(errp, "wrr needs one poller: multipoller_enabled=0, or "
                   "poller_ratio of at least queues");
        return false;
    }
    /*
     * CAP.MQES is 0's based and a queue's size is kept in 16 bits, so a queue
     * of MQES + 1 entries has to fit in them.
     */
    if (n->max_q_ents < 1 || n->max_q_ents > 0xfffe) {
        error_setg(errp, "entries must be in [1, 65534]");
        return false;
    }
    /*
     * The controller memory buffer becomes a PCI base address register, which
     * has to be a non-zero power of two, and the register field the size comes
     * from is a count of units rather than a size. A cmbsz whose count field
     * is zero or is not a power of two tripped an assertion inside
     * pci_register_bar() and killed the process at realize.
     */
    if (n->cmbsz) {
        uint64_t cmb_size = NVME_CMBSZ_GETSIZE(n->cmbsz);
        uint8_t bir = NVME_CMBLOC_BIR(n->cmbloc);

        if (!cmb_size || !is_power_of_2(cmb_size)) {
            error_setg(errp, "cmbsz describes a %" PRIu64 " byte buffer; the "
                       "size field (bits 31:12) times the unit (bits 11:8) "
                       "must come to a non-zero power of two", cmb_size);
            return false;
        }
        /* the CMB address checks in dma.c take the buffer at its start */
        if (NVME_CMBLOC_OFST(n->cmbloc)) {
            error_setg(errp, "cmbloc sets an offset of %u units; the buffer "
                       "must start at the base of its register",
                       (unsigned)NVME_CMBLOC_OFST(n->cmbloc));
            return false;
        }
        /*
         * The buffer is a 64-bit BAR, so it takes two slots. The registers
         * hold 0 and 1 and the MSI-X table 4 and 5, which leaves 2: BAR 4
         * tripped an assertion in pci_register_bar(), and 3 and 5 overlap the
         * MSI-X BAR's halves.
         */
        if (bir != 2) {
            error_setg(errp, "cmbloc selects base address register %u; the "
                       "controller registers use 0 and 1 and the MSI-X "
                       "table 4 and 5, so it must be 2", bir);
            return false;
        }
    }
    /*
     * Queues are indexed as 64- and 16-byte entries throughout, and admin
     * queues were addressed with the I/O sizes, so larger entries misplaced
     * completions.
     */
    if (n->max_sqes != NVME_MIN_SQUEUE_ES ||
        n->max_cqes != NVME_MIN_CQUEUE_ES) {
        error_setg(errp, "max_sqes must be %d and max_cqes %d, the entry sizes "
                   "of the NVM command set", NVME_MIN_SQUEUE_ES,
                   NVME_MIN_CQUEUE_ES);
        return false;
    }
    if (n->power_loss && (n->femu_mode != FEMU_BBSSD_MODE ||
        n->namespace_modes || n->ns_mgmt || n->subsys || n->meta || n->pi ||
        n->bb_params.buffer_size <= 0)) {
        error_setg(errp, "power_loss requires bbssd, buffer_size > 0, "
                   "and no metadata, namespace management or subsystem");
        return false;
    }
    /*
     * Each namespace has its own FTL and dies, and "<ch>:<lun>" names no
     * namespace, so the table serves one namespace only.
     */
    if (n->die_slow && ((n->femu_mode != FEMU_BBSSD_MODE &&
                         n->femu_mode != FEMU_CSD_MODE) ||
                        n->num_namespaces != 1 || n->ns_mgmt ||
                        n->namespace_modes || n->subsys || n->cxl_dev)) {
        error_setg(errp, "die_slow requires bbssd or CSD with one namespace, "
                   "and no ns_mgmt, namespace_modes, subsystem or cxl_ssd");
        return false;
    }
    /*
     * The idle maintenance rides on idle collection, whose own checks then
     * name what it does not support.
     */
    if (n->bb_params.gc_adaptive && !n->bb_params.gc_idle_ms &&
        !n->bb_params.gc_pace) {
        error_setg(errp, "gc_adaptive needs gc_idle_ms or gc_pace");
        return false;
    }
    if (n->bb_params.buffer_reuse || n->bb_params.shared_data_cache) {
        const BbCtrlParams *p = &n->bb_params;
        uint64_t bytes = (uint64_t)p->secs_per_pg * p->secsz;

        if (n->femu_mode != FEMU_BBSSD_MODE || n->namespace_modes ||
            p->buffer_size <= 0 || n->subsys || n->cxl_dev) {
            error_setg(errp, "buffer_reuse and shared_data_cache require "
                       "standalone BBSSD with buffer_size");
            return false;
        }
        if (p->shared_data_cache &&
            (!p->cache_evict || (strcmp(p->cache_evict, "lru") &&
             strcmp(p->cache_evict, "arc")) || !bytes ||
             (uint64_t)n->read_cache_mb * MiB / bytes < p->buffer_size)) {
            error_setg(errp, "shared_data_cache needs cache_evict=lru or "
                       "arc and read_cache_mb covering buffer_size");
            return false;
        }
    }
    if (n->streams_lru && !n->streams) {
        error_setg(errp, "streams_lru needs streams");
        return false;
    }
    if (n->fdp_wear_scan &&
        (n->fdp_wear_scan > 64 || !n->subsys ||
         !n->subsys->params.fdp.enabled)) {
        error_setg(errp, "fdp_wear_scan needs FDP and at most 64 units");
        return false;
    }
    if (n->bb_params.coordinated_idle &&
        (!n->bb_params.gc_idle_ms || n->bb_params.maint_idle || n->plm)) {
        error_setg(errp, "coordinated_idle needs gc_idle_ms without "
                   "maint_idle or plm");
        return false;
    }
    if (n->bb_params.maint_idle && !n->bb_params.gc_idle_ms) {
        error_setg(errp, "maint_idle needs gc_idle_ms");
        return false;
    }
    /* a share of the pages of a victim, in percent */
    if (n->bb_params.gc_bg_invalid_pcent > 100) {
        error_setg(errp, "gc_bg_invalid_pcent must be 0 to 100, got %d",
                   n->bb_params.gc_bg_invalid_pcent);
        return false;
    }
    if (!bb_gc_base_valid(n->bb_params.gc_thres_base)) {
        error_setg(errp, "gc_thres_base must be auto, raw or spare, got %s",
                   n->bb_params.gc_thres_base);
        return false;
    }
    /* bb_init() refuses the media timing settings it cannot count yet */
    if (n->die_stats && (n->femu_mode != FEMU_BBSSD_MODE ||
                         n->namespace_modes || n->subsys || n->cxl_dev)) {
        error_setg(errp, "die_stats requires bbssd, with no namespace_modes, "
                   "subsystem or cxl_ssd");
        return false;
    }
    /* CAP.TO and CRTO.CRWMT give the host 7500 ms */
    if (n->ready_ms >= 7500 || n->recovery_ms >= 7500) {
        error_setg(errp, "ready_ms and recovery_ms must be below 7500, "
                   "the CAP.TO the host reads");
        return false;
    }
    if (n->recovery_ms && n->recovery_ms < n->ready_ms) {
        error_setg(errp, "recovery_ms must be 0 or at least ready_ms");
        return false;
    }
    /* Linux waits 5 s for SHST by default, and FEMU sets no RTD3E */
    if (n->shutdown_ms >= 5000) {
        error_setg(errp, "shutdown_ms must be below 5000, the time a Linux "
                   "host waits for a shutdown by default");
        return false;
    }
    /* the table is sized before the FTL checks its geometry */
    if (n->die_slow &&
        (n->bb_params.nchs <= 0 || n->bb_params.nchs > (1 << CH_BITS) ||
         n->bb_params.luns_per_ch <= 0 ||
         n->bb_params.luns_per_ch > (1 << LUN_BITS))) {
        error_setg(errp, "die_slow: nchs must be 1 to %d and luns_per_ch "
                   "1 to %d", 1 << CH_BITS, 1 << LUN_BITS);
        return false;
    }
    if (n->vwc > 1 || n->intc > 1 || n->cqr > 1 || n->extended > 1) {
        error_setg(errp, "vwc, intc, cqr and extended are single bits");
        return false;
    }
    if (n->nlbaf > 16 || n->lba_index >= n->nlbaf) {
        error_setg(errp, "nlbaf must be in [1, 16] and lba_index below it");
        return false;
    }
    /*
     * With blocks of 64 KiB (nlbaf 8 or more), one Read or Write can move
     * 4 GiB, and the data path refuses that. Cap MDTS at 2 GiB, so that
     * Identify agrees with the refusal. The limit is 2^(12 + mpsmin + mdts).
     */
    if (n->nlbaf >= 8 && n->mpsmin <= 15 &&
        (!n->mdts || 12 + n->mpsmin + n->mdts >= 32)) {
        uint8_t cap = 19 - n->mpsmin;

        warn_report("femu: mdts %u allows 4 GiB or more with nlbaf %u; "
                    "using mdts %u (2 GiB)", n->mdts, n->nlbaf, cap);
        n->mdts = cap;
    }
    /*
     * Metadata is kept in a store of its own and moved either through MPTR
     * or interleaved with the data, as mc allows (checked below). Each block
     * size is offered with and without it; metadata formats take the second
     * half of the list.
     */
    if (n->meta && (n->dpc || n->dps)) {
        error_setg(errp, "meta: protection information (dpc, dps) is not "
                   "supported");
        return false;
    }
    if (n->meta && n->nlbaf > 8) {
        error_setg(errp, "meta: at most 8 block sizes (nlbaf), each is also "
                   "offered with metadata");
        return false;
    }
    if ((n->meta && !n->mc) ||
        (n->extended && !NVME_ID_NS_MC_EXTENDED(n->mc)) ||
        (!n->extended && n->meta && !NVME_ID_NS_MC_SEPARATE(n->mc))) {
        error_setg(errp, "meta/extended need a matching metadata capability (mc)");
        return false;
    }
    /*
     * The namespace atomic write unit holds because one range lock covers
     * each whole command. A power loss can still tear a buffered write, so
     * the power-fail unit stays one block and power_loss is refused.
     */
    if (n->atomic_write_lbas) {
        uint32_t na = n->atomic_write_lbas;
        uint32_t max_lbads = BDRV_SECTOR_BITS + MAX(n->nlbaf, 1) - 1;
        const char *why = NULL;

        if (na < 2 || na > 65536 || (na & (na - 1))) {
            why = "it must be 0, or a power of two from 2 to 65536";
        } else if (n->femu_mode != FEMU_BBSSD_MODE &&
                   n->femu_mode != FEMU_NOSSD_MODE) {
            why = "it needs femu_mode 1 (bbssd) or 2 (nossd)";
        } else if ((n->namespace_modes && n->namespace_modes[0]) ||
                   n->ns_mgmt || n->subsys) {
            why = "it is not supported with namespace_modes, ns_mgmt or a "
                  "subsystem";
        } else if (n->power_loss) {
            why = "it is not supported with power_loss";
        } else if (n->mdts && 12 + n->mpsmin + n->mdts < 48 &&
                   ((uint64_t)na << max_lbads) >
                   (1ULL << (12 + n->mpsmin + n->mdts))) {
            why = "N blocks of the largest block size exceed MDTS";
        }
        if (why) {
            error_setg(errp, "atomic_write_lbas: %s", why);
            return false;
        }
    }
    /*
     * awupf_lbas: a Write, Write Zeroes or Copy of at most N blocks over
     * more than one page runs as one transaction in the FTL, so a cut finds
     * it all old or all new. Its pages each take a program before the end.
     */
    if (n->awupf_lbas) {
        uint32_t na = n->awupf_lbas;
        uint32_t max_lbads = BDRV_SECTOR_BITS + MAX(n->nlbaf, 1) - 1;
        const char *why = NULL;

        if (na < 2 || na > 65536 || (na & (na - 1))) {
            why = "it must be 0, or a power of two from 2 to 65536";
        } else if (!n->power_loss) {
            why = "it needs power_loss=on";
        } else if (n->durable_at_done) {
            why = "it is not supported with durable_at_done";
        } else if (n->err_write_fail_ppm) {
            why = "it is not supported with err_write_fail_ppm";
        } else if (n->mdts && 12 + n->mpsmin + n->mdts < 48 &&
                   ((uint64_t)na << max_lbads) >
                   (1ULL << (12 + n->mpsmin + n->mdts))) {
            why = "N blocks of the largest block size exceed MDTS";
        }
        if (why) {
            error_setg(errp, "awupf_lbas: %s", why);
            return false;
        }
    }
    /* the hints come from the bbssd geometry, for the format in use */
    if (n->perf_hints) {
        const char *why = NULL;

        if (n->femu_mode != FEMU_BBSSD_MODE && n->femu_mode != FEMU_CSD_MODE) {
            why = "it needs femu_mode 1 (bbssd) or 4 (CSD)";
        } else if (n->ns_mgmt) {
            why = "it is not supported with ns_mgmt";
        } else if (n->subsys && n->subsys->params.fdp.enabled) {
            why = "it is not supported with FDP: a write covers one reclaim "
                  "group";
        }
        if (why) {
            error_setg(errp, "perf_hints: %s", why);
            return false;
        }
    }
    if (!OCSSD(n) && NVME_ID_NS_DPC_FIRST_EIGHT(n->dpc)) {
        error_setg(errp, "dpc: bit 3 (protection information in the first "
                   "eight bytes of metadata) is not allowed by NVM 1.1");
        return false;
    }
    if ((n->dps && n->meta < 8) ||
        (n->dps && (n->dps & DPS_FIRST_EIGHT) &&
         !NVME_ID_NS_DPC_FIRST_EIGHT(n->dpc)) ||
        (n->dps && !(n->dps & DPS_FIRST_EIGHT) &&
         !NVME_ID_NS_DPC_LAST_EIGHT(n->dpc)) ||
        ((n->dps & DPS_TYPE_MASK) &&
         !((n->dpc & NVME_ID_NS_DPC_TYPE_MASK) &
           (1 << ((n->dps & DPS_TYPE_MASK) - 1))))) {
        error_setg(errp, "dps needs 8 bytes of metadata and a matching dpc");
        return false;
    }
    /* the 32-bit and 64-bit guard tuples are 16 bytes (NVM 1.2, PIF 01b/10b) */
    if (n->pif > 2 || (n->pif && (!n->pi || n->meta < 16))) {
        error_setg(errp, "pif is 0, 1 or 2; 1 and 2 need pi=on and meta of "
                   "16 or more");
        return false;
    }
    if (n->nvme_spec_profile && *n->nvme_spec_profile &&
        strcmp(n->nvme_spec_profile, "2.3") &&
        strcmp(n->nvme_spec_profile, "2.4")) {
        error_setg(errp, "nvme_spec_profile must be '2.3' or '2.4', got '%s'",
                   n->nvme_spec_profile);
        return false;
    }
    if (n->nvme_spec_profile && !strcmp(n->nvme_spec_profile, "2.4") &&
        OCSSD(n)) {
        error_setg(errp, "nvme_spec_profile '2.4' is not supported with OCSSD");
        return false;
    }
    if (n->mpsmax > 0xf || n->mpsmax < n->mpsmin) {
        error_setg(errp, "mpsmax must be in [mpsmin, 15]");
        return false;
    }
    if (n->streams && (!n->streams_max || n->streams_max > 32)) {
        error_setg(errp, "streams.max must be between 1 and 32");
        return false;
    }
    if (n->streams && ((!BBSSD(n) && !NOSSD(n)) ||
        (n->subsys && n->subsys->params.fdp.enabled))) {
        error_setg(errp, "streams requires bbssd or NoSSD with FDP disabled");
        return false;
    }
    if (n->oacs & ~NVME_OACS_FORMAT) {
        error_setg(errp, "oacs may only set Format NVM (0x%x)", NVME_OACS_FORMAT);
        return false;
    }
    if (n->oncs & ~(NVME_ONCS_COMPARE | NVME_ONCS_WRITE_UNCORR |
                    NVME_ONCS_DSM | NVME_ONCS_WRITE_ZEROS |
                    NVME_ONCS_FEATURES | NVME_ONCS_VERIFY | NVME_ONCS_COPY)) {
        error_setg(errp, "oncs may only set Compare, Write Uncorrectable, "
                   "DSM, Write Zeroes, Save/Select Feature Support, "
                   "Verify and Copy");
        return false;
    }

    return true;
}

/*
 * The optimal write and deallocate hints (NPWG, NPWA, NPDG, NPDA) of a
 * bbssd or CSD namespace are one flash page, and NOWS is the largest
 * multiple of that within one stripe, MDTS and 65536 blocks. They need a
 * page that holds whole blocks and a namespace that starts on a page;
 * otherwise, or with perf_hints off, every hint is 0 (one block).
 */
void nvme_ns_refresh_hints(FemuCtrl *n, NvmeNamespace *ns)
{
    NvmeIdNs *id = &ns->id_ns;
    const BbCtrlParams *p = &n->bb_params;
    uint64_t page_b = (uint64_t)p->secs_per_pg * p->secsz;
    uint64_t iu = p->iu_pages > 1 ? (uint64_t)p->iu_pages : 1;
    uint64_t unit_b = page_b * iu;
    uint8_t lbads = id->lbaf[NVME_ID_NS_FLBAS_INDEX(id->flbas)].lbads;
    uint64_t lba_b = 1ULL << lbads;
    uint64_t pg;
    uint64_t cap;

    id->npwg = id->npwa = id->npdg = id->npda = id->nows = 0;
    if (!n->perf_hints || !(NS_BBSSD(ns) || NS_CSD(ns)) || !unit_b ||
        lba_b > unit_b || unit_b % lba_b || ns->backend_offset % unit_b) {
        return;
    }
    pg = unit_b / lba_b;
    cap = unit_b * p->nchs * p->luns_per_ch * p->pls_per_lun / lba_b;
    if (n->mdts && 12 + n->mpsmin + n->mdts < 48) {
        cap = MIN(cap, (1ULL << (12 + n->mpsmin + n->mdts)) / lba_b);
    }
    cap = MIN(cap, 65536);
    if (cap < pg) {
        return;
    }
    id->npwg = id->npwa = id->npdg = id->npda = cpu_to_le16(pg - 1);
    id->nows = cpu_to_le16(cap / pg * pg - 1);
}

static void nvme_ns_init_identify(FemuCtrl *n, NvmeIdNs *id_ns)
{
    int npdg;
    int i;

    /* NSFEAT Bit 3: Support the Deallocated or Unwritten Logical Block error */
    id_ns->nsfeat        |= (0x4 | 0x10);
    /* OCP 2.7 NVMe-AD-28: no Deallocated or Unwritten Logical Block error */
    if (n->ocp) {
        id_ns->nsfeat &= ~0x4;
    }
    /*
     * atomic_write_lbas: the normal atomic unit, in boundaries of the same
     * size from block 0. NAWUPF 0 keeps the controller's one-block power-fail
     * unit, and NABSPF 0 sets no power-fail boundary.
     */
    if (n->atomic_write_lbas) {
        id_ns->nsfeat    |= 0x2;
        id_ns->nawun     = cpu_to_le16(n->atomic_write_lbas - 1);
        id_ns->nawupf    = cpu_to_le16(n->awupf_lbas ? n->awupf_lbas - 1 : 0);
        id_ns->nacwu     = cpu_to_le16(n->fused_acwu ? n->fused_acwu - 1 : 0);
        id_ns->nabsn     = cpu_to_le16(n->atomic_write_lbas - 1);
        id_ns->nabo      = 0;
        id_ns->nabspf    = 0;
    }
    id_ns->nlbaf         = (n->meta ? 2 * n->nlbaf : n->nlbaf) - 1;
    if (n->oncs & NVME_ONCS_COPY) {
        id_ns->mssrl     = cpu_to_le16(femu_copy_mssrl(n));
        id_ns->mcl       = cpu_to_le32(femu_copy_mcl(n));
        id_ns->msrc      = FEMU_COPY_MSRC;
    }
    id_ns->flbas         = (n->meta ? n->nlbaf + n->lba_index : n->lba_index) |
                           (n->extended << 4);
    /*
     * Namespaces an SR-IOV PF shares with its VFs are reached through more
     * than one controller of the subsystem (NVMe Base 2.0, Figure 280).
     */
    id_ns->nmic          = (nvme_ns_shared(n) || n->sriov_max_vfs ||
                            n->sriov_is_vf) ? 1 : 0;
    /* a subsystem has one endurance group, which holds every namespace */
    id_ns->endgid        = cpu_to_le16(n->subsys ? 1 : 0);
    id_ns->nvmsetid      = cpu_to_le16(n->plm ? FEMU_PLM_NVMSETID : 0);
    id_ns->mc            = n->mc;
    /*
     * Types 1 to 3 with the protection information in the last eight bytes
     * of the metadata. NVM 1.1 Figure 114 requires DPC bit 3 (first eight
     * bytes) to be clear, so that placement is never offered.
     */
    id_ns->dpc           = n->pi ? (n->meta >= 8 ? 0x17 : 0) : n->dpc;
    id_ns->dps           = n->dps;
    id_ns->dlfeat        = 0x9;
    id_ns->lbaf[0].lbads = 9;
    id_ns->lbaf[0].ms    = 0;

    npdg = 1;
    id_ns->npda = id_ns->npdg = npdg - 1;

    for (i = 0; i < n->nlbaf; i++) {
        id_ns->lbaf[i].lbads = BDRV_SECTOR_BITS + i;
        id_ns->lbaf[i].ms    = 0;
        if (n->meta) {
            id_ns->lbaf[n->nlbaf + i].lbads = BDRV_SECTOR_BITS + i;
            id_ns->lbaf[n->nlbaf + i].ms    = cpu_to_le16(n->meta);
        }
    }
}

void nvme_ns_common_identify(FemuCtrl *n, NvmeIdNs *id)
{
    NvmeIdNs caps = { 0 };

    nvme_ns_init_identify(n, &caps);
    memset(id, 0, sizeof(*id));
    /* the fields NVM 1.2 Figure 114 marks Reported */
    id->nlbaf = caps.nlbaf;
    id->mc = caps.mc;
    id->dpc = caps.dpc;
    id->nmic = caps.nmic;
    memcpy(id->lbaf, caps.lbaf, sizeof(id->lbaf));
}

/*
 * A handle no namespace lists any more is unused again (log 21h), so a
 * controller that replaces this one on the subsystem may list it with a
 * format of its own. Its byte counters stay: they live as long as the FDP
 * Statistics log.
 */
static void nvme_ns_detach_fdp(FemuCtrl *n, NvmeNamespace *ns)
{
    NvmeEnduranceGroup *endgrp = ns->endgrp;

    if (!endgrp || !endgrp->fdp.enabled || !ns->fdp.phs) {
        return;
    }
    for (uint16_t i = 0; i < ns->fdp.nphs; i++) {
        bool used = false;

        for (int j = 0; n->namespaces && j < n->namespace_limit; j++) {
            NvmeNamespace *o = &n->namespaces[j];

            used |= o != ns && o->allocated && o->endgrp == endgrp &&
                    nvme_ns_ruh_ph(o, ns->fdp.phs[i]) >= 0;
        }
        if (!used) {
            endgrp->fdp.ruhs[ns->fdp.phs[i]].ruha = NVME_RUHA_UNUSED;
        }
    }
}

static void nvme_ns_release(FemuCtrl *n, NvmeNamespace *ns)
{
    /* the slot keeps its reservation state, empty, for the next namespace */
    NvmeResv *resv = ns->resv;

    nvme_resv_ns_clear(ns);
    nvme_streams_release(ns, true);
    if (ns->ext_ops.ns_exit) {
        ns->ext_ops.ns_exit(n, ns);
    }
    nvme_bitmap_free(ns->util, ns->bitmap_blks);
    nvme_bitmap_free(ns->uncorrectable, ns->bitmap_blks);
    nvme_bitmap_free(ns->util_pop, ns->util_pop_leaves);
    nvme_bitmap_free(ns->lost, ns->bitmap_blks);
    nvme_bitmap_free(ns->sdc, ns->bitmap_blks);
    ns->sdc = NULL;
    ns->util_pop = NULL;
    ns->util_pop_leaves = 0;
    ns->bitmap_blks = 0;
    g_clear_pointer(&ns->kpio_kid, g_free);
    g_free(ns->mdata);
    ns->util = ns->uncorrectable = ns->lost = NULL;
    ns->mdata = NULL;
    nvme_ns_mem_maps(ns, 0);
    nvme_ns_detach_fdp(n, ns);
    if (ns->fdp.phs) {
        femu_mem_release(&ns->mem, FEMU_MEM_MEDIA,
                         sizeof(uint16_t) * ns->fdp.phs_cap);
    }
    g_free(ns->fdp.phs);
    if (ns->mdata_lock_init) {
        qemu_mutex_destroy(&ns->mdata_lock);
    }
    femu_mem_check_empty(&ns->mem, "a namespace");
    memset(ns, 0, sizeof(*ns));
    ns->resv = resv;
}

uint32_t femu_mem_next_id(void)
{
    static uint32_t next;

    return qatomic_fetch_inc(&next) + 1;
}

/*
 * Charge @ns for the state its mode allocated, @now bytes per category.
 * The charge replaces the last one; all zero releases it.
 */
void nvme_ns_mem_mode(NvmeNamespace *ns, const uint64_t now[FEMU_MEM__MAX])
{
    for (int c = 0; c < FEMU_MEM__MAX; c++) {
        femu_mem_resize(&ns->mem, c, ns->mem_mode[c], now[c]);
        ns->mem_mode[c] = now[c];
    }
}

/*
 * Charge @ns for its per-block bitmaps, sized for @blks blocks, and its
 * metadata store, after any of them changed. The charge replaces the last
 * one, so a release frees exactly what was charged.
 */
void nvme_ns_mem_maps(NvmeNamespace *ns, uint64_t blks)
{
    uint64_t one = BITS_TO_LONGS(blks) * sizeof(unsigned long);
    uint64_t now = one * (!!ns->util + !!ns->uncorrectable + !!ns->lost +
                          !!ns->sdc) +
                   (ns->mdata ? ns->mdata_len : 0) +
                   (ns->kpio_kid ? blks * sizeof(uint64_t) : 0);

    femu_mem_resize(&ns->mem, FEMU_MEM_OTHER, ns->mem_maps, now);
    ns->mem_maps = now;
}

static int nvme_init_namespace(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{
    NvmeIdNs *id_ns = &ns->id_ns;
    uint64_t num_blks;
    int lba_index;

    lba_index = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    /* size this namespace from its own backend slice, not the whole backend */
    num_blks = ns->size / ((1 << id_ns->lbaf[lba_index].lbads));
    id_ns->nuse = id_ns->ncap = id_ns->nsze = cpu_to_le64(num_blks);

    ns->ctrl = n;
    ns->ns_blks = ns_blks(ns, lba_index);
    /*
     * KV capacity is measured in bytes, independent of the block format. A
     * slice smaller than one block leaves an empty namespace, as it always
     * has; Namespace Management refuses a zero size on its own.
     */
    if (!NS_KVSSD(ns) &&
        (num_blks > LONG_MAX ||
         num_blks > SIZE_MAX /
             MAX(1, le16_to_cpu(id_ns->lbaf[lba_index].ms)) ||
         (n->kpio && num_blks > SIZE_MAX / sizeof(uint64_t)))) {
        error_setg(errp, "namespace allocation size is not representable");
        return -1;
    }
    /* the same sum that nvme_ns_mem_maps() charges */
    if (!femu_mem_take(&n->budget,
                       BITS_TO_LONGS(num_blks) * sizeof(unsigned long) *
                       (2 + !!n->bb_params.rain_loss + !!n->sdc) +
                       num_blks * le16_to_cpu(id_ns->lbaf[lba_index].ms) +
                       (n->kpio ? num_blks * sizeof(uint64_t) : 0),
                       "namespace bitmaps and metadata")) {
        femu_mem_budget_error(&n->budget, errp);
        return -1;
    }
    ns->bitmap_blks = num_blks;
    ns->util_pop_leaves = DIV_ROUND_UP(num_blks, NVME_BM_LEAF_BITS);
    ns->util = nvme_bitmap_try_new(num_blks);
    ns->uncorrectable = nvme_bitmap_try_new(num_blks);
    ns->util_pop = nvme_bitmap_try_new(ns->util_pop_leaves);
    if (n->bb_params.rain_loss) {
        ns->lost = nvme_bitmap_try_new(num_blks);
    }
    if (n->kpio) {
        ns->kpio_kid = g_try_new0(uint64_t, num_blks);
    }
    {
        bool bm_bad = num_blks &&
                      (!ns->util || !ns->uncorrectable || !ns->util_pop ||
                       (n->bb_params.rain_loss && !ns->lost) ||
                       (n->kpio && !ns->kpio_kid));

        if (bm_bad || !femu_sdc_ns_alloc(ns, num_blks)) {
            error_setg(errp, "cannot allocate namespace bitmaps");
            return -1;
        }
    }
    if (n->meta) {
        qemu_mutex_init(&ns->mdata_lock);
        ns->mdata_lock_init = true;
    }
    ns->mdata_len = num_blks * le16_to_cpu(id_ns->lbaf[lba_index].ms);
    if (ns->mdata_len) {
        ns->mdata = g_try_malloc0(ns->mdata_len);
        if (!ns->mdata) {
            error_setg(errp, "cannot allocate %" PRIu64 " bytes of metadata",
                       ns->mdata_len);
            return -1;
        }
    }
    nvme_ns_mem_maps(ns, num_blks);

    /* the block format the FTL and Flexible Data Placement size units by */
    ns->lbaf = id_ns->lbaf[lba_index];

    /* FDP: connect subsystem and endurance group, then init FDP state */
    if (n->subsys) {
        ns->subsys = n->subsys;
        ns->endgrp = &n->subsys->endgrp;
        if (!nvme_ns_init_fdp(ns, errp)) {
            return -1;
        }
    }

    return 0;
}

/* map a namespace_modes token to a femu_mode; returns -1 on an unknown token */
static int nvme_mode_from_token(const char *tok)
{
    static const struct {
        const char *name;
        int mode;
    } names[] = {
        { "nossd", FEMU_NOSSD_MODE }, { "bbssd", FEMU_BBSSD_MODE },
        { "znssd", FEMU_ZNSSD_MODE }, { "zns", FEMU_ZNSSD_MODE },
        { "ocssd", FEMU_OCSSD_MODE }, { "csd", FEMU_CSD_MODE },
        { "kvssd", FEMU_KVSSD_MODE }, { "kv", FEMU_KVSSD_MODE },
    };

    /* any letter case, as the ssd-config.sh mode= key takes it */
    for (size_t i = 0; i < ARRAY_SIZE(names); i++) {
        if (!g_ascii_strcasecmp(tok, names[i].name)) {
            return names[i].mode;
        }
    }
    return -1;
}

/*
 * mode=NAME sets femu_mode by name. femu_mode stays a number, which QMP
 * device_add sends as one. A femu_mode other than its default must name the
 * same mode; FEMU cannot tell an explicit femu_mode=2 from the default.
 */
static bool femu_mode_resolve(FemuCtrl *n, Error **errp)
{
    int m;

    if (!n->mode_name) {
        return true;
    }
    m = nvme_mode_from_token(n->mode_name);
    if (m < 0) {
        error_setg(errp, "mode '%s' is not one of ocssd, bbssd, nossd, zns, "
                   "csd or kv", n->mode_name);
        return false;
    }
    if (n->femu_mode != FEMU_NOSSD_MODE && n->femu_mode != m) {
        error_setg(errp, "mode=%s and femu_mode=%u name different modes",
                   n->mode_name, n->femu_mode);
        return false;
    }
    n->femu_mode = m;
    return true;
}

/*
 * Resolve each namespace's mode. With namespace_modes unset every namespace runs
 * the controller's femu_mode, which is the homogeneous behavior. When set, it is
 * a comma-separated per-namespace list (e.g. "znssd,bbssd") whose count must
 * equal namespaces.
 */
/* a KV timing knob other than the default is set */
static bool femu_kv_timing_set(FemuCtrl *n)
{
    return (n->kv_timing && strcmp(n->kv_timing, "media")) ||
           n->kv_model_coeffs;
}

/* the LSM index, or one of its knobs other than the default, is set */
static bool femu_kv_index_set(FemuCtrl *n)
{
    return (n->kv_index && strcmp(n->kv_index, "hash")) ||
           n->kv_lsm_memtable_keys != FEMU_KV_LSM_MEMTABLE_DEF ||
           n->kv_lsm_size_ratio != FEMU_KV_LSM_RATIO_DEF ||
           n->kv_lsm_paced || n->kv_lsm_admit ||
           n->kv_lsm_bloom || n->kv_lsm_cache ||
           n->kv_lsm_pinned_levels != FEMU_KV_LSM_PINNED_DEF;
}

/* kv_pack=off, the one KV knob that is set by turning it off */
static bool femu_kv_pack_set(FemuCtrl *n)
{
    return !n->kv_pack;
}

/* kv_index and its knobs, checked in every mode */
static int femu_kv_index_check(FemuCtrl *n, Error **errp)
{
    bool lsm = n->kv_index && !strcmp(n->kv_index, "lsm");

    if (n->kv_index && !lsm && strcmp(n->kv_index, "hash")) {
        error_setg(errp, "kv_index=%s is not hash or lsm", n->kv_index);
        return -1;
    }
    if (n->kv_lsm_admit && !n->kv_lsm_paced) {
        error_setg(errp, "kv_lsm_admit needs kv_lsm_paced");
        return -1;
    }
    if (!lsm && femu_kv_index_set(n)) {
        error_setg(errp, "kv_lsm_memtable_keys, kv_lsm_size_ratio, "
                   "kv_lsm_paced, kv_lsm_admit, kv_lsm_bloom, kv_lsm_cache "
                   "and kv_lsm_pinned_levels need kv_index=lsm");
        return -1;
    }
    if (n->kv_lsm_memtable_keys < FEMU_KV_LSM_MEMTABLE_MIN ||
        n->kv_lsm_memtable_keys > FEMU_KV_LSM_MEMTABLE_MAX) {
        error_setg(errp, "kv_lsm_memtable_keys=%u is not %d to %d",
                   n->kv_lsm_memtable_keys, FEMU_KV_LSM_MEMTABLE_MIN,
                   FEMU_KV_LSM_MEMTABLE_MAX);
        return -1;
    }
    if (n->kv_lsm_size_ratio < FEMU_KV_LSM_RATIO_MIN ||
        n->kv_lsm_size_ratio > FEMU_KV_LSM_RATIO_MAX) {
        error_setg(errp, "kv_lsm_size_ratio=%u is not %d to %d",
                   n->kv_lsm_size_ratio, FEMU_KV_LSM_RATIO_MIN,
                   FEMU_KV_LSM_RATIO_MAX);
        return -1;
    }
    if (n->kv_lsm_pinned_levels > FEMU_KV_LSM_PINNED_MAX) {
        error_setg(errp, "kv_lsm_pinned_levels=%u is not 0 to %d",
                   n->kv_lsm_pinned_levels, FEMU_KV_LSM_PINNED_MAX);
        return -1;
    }
    if (n->kv_max_keys > FEMU_KV_MAX_KEYS_MAX) {
        error_setg(errp, "kv_max_keys=%u is not 0 to %u", n->kv_max_keys,
                   FEMU_KV_MAX_KEYS_MAX);
        return -1;
    }
    return 0;
}

static int nvme_resolve_ns_modes(FemuCtrl *n, uint8_t *out_modes, Error **errp)
{
    char *dup, *saveptr = NULL, *tok;
    int i;

    if (!n->namespace_modes || !n->namespace_modes[0]) {
        for (i = 0; i < n->num_namespaces; i++) {
            out_modes[i] = n->femu_mode;
        }
        return 0;
    }

    dup = g_strdup(n->namespace_modes);
    tok = strtok_r(dup, ",", &saveptr);
    i = 0;
    while (tok && i < n->num_namespaces) {
        int m = nvme_mode_from_token(tok);

        if (m < 0) {
            error_setg(errp, "namespace_modes: unknown mode '%s'", tok);
            g_free(dup);
            return -1;
        }
        out_modes[i++] = (uint8_t)m;
        tok = strtok_r(NULL, ",", &saveptr);
    }
    if (i != n->num_namespaces || tok) {
        error_setg(errp, "namespace_modes count must equal namespaces=%u",
                   n->num_namespaces);
        g_free(dup);
        return -1;
    }
    g_free(dup);

    return 0;
}

/*
 * Resolve each namespace's byte size. With namespace_sizes unset the exposed
 * capacity is split equally, which for a single namespace hands it the whole
 * of it. When set, it is a comma-separated per-namespace list (e.g. "8G,4G")
 * whose count must equal namespaces, each entry at least one sector, and whose
 * sum must fit the exposed capacity. Each size is then rounded down to whole
 * logical blocks, so no slice ends in part of a block the host cannot address
 * and every slice starts on a block boundary. A key-value namespace is sized
 * in bytes, so it is rounded to a sector only. A size below one block leaves
 * an empty namespace. Capacity no namespace takes stays unused.
 */
static uint64_t nvme_ns_size_align(FemuCtrl *n, uint8_t mode)
{
    if (mode == FEMU_KVSSD_MODE) {
        return 1ULL << BDRV_SECTOR_BITS;
    }
    return 1ULL << (BDRV_SECTOR_BITS + n->lba_index);
}

static int nvme_resolve_ns_sizes(FemuCtrl *n, uint64_t total,
                                 const uint8_t *modes, uint64_t *out_sizes,
                                 Error **errp)
{
    char *dup, *saveptr = NULL, *tok;
    uint64_t sum = 0;
    int i;

    if (!n->namespace_sizes || !n->namespace_sizes[0]) {
        uint64_t each = total / n->num_namespaces;

        each &= ~((uint64_t)(1 << BDRV_SECTOR_BITS) - 1);
        if (each == 0) {
            error_setg(errp, "backend capacity %" PRIu64 " B is too small for %u "
                       "namespaces", total, n->num_namespaces);
            return -1;
        }
        for (i = 0; i < n->num_namespaces; i++) {
            out_sizes[i] = QEMU_ALIGN_DOWN(each,
                                           nvme_ns_size_align(n, modes[i]));
        }
        return 0;
    }

    dup = g_strdup(n->namespace_sizes);
    tok = strtok_r(dup, ",", &saveptr);
    i = 0;
    while (tok && i < n->num_namespaces) {
        uint64_t sz;

        if (qemu_strtosz(tok, NULL, &sz) < 0 || sz == 0) {
            error_setg(errp, "namespace_sizes: invalid size '%s'", tok);
            g_free(dup);
            return -1;
        }
        if (sz < (1ULL << BDRV_SECTOR_BITS)) {
            error_setg(errp, "namespace_sizes: '%s' is smaller than a sector", tok);
            g_free(dup);
            return -1;
        }
        sz = QEMU_ALIGN_DOWN(sz, nvme_ns_size_align(n, modes[i]));
        out_sizes[i++] = sz;
        sum = sz > UINT64_MAX - sum ? UINT64_MAX : sum + sz;
        tok = strtok_r(NULL, ",", &saveptr);
    }
    if (i != n->num_namespaces || tok) {
        error_setg(errp, "namespace_sizes count must equal namespaces=%u",
                   n->num_namespaces);
        g_free(dup);
        return -1;
    }
    g_free(dup);

    if (sum > total) {
        error_setg(errp, "namespace_sizes sum (%" PRIu64 " B) exceeds the backend "
                   "capacity (%" PRIu64 " B)", sum, total);
        return -1;
    }

    return 0;
}

/*
 * Report the total and unallocated NVM capacity, in bytes, as Identify
 * Controller asks for them: 128-bit little-endian. Called once the namespaces
 * are sized, since nvme_init_ctrl() runs before that and would only ever see
 * zero -- which is what `nvme id-ctrl` used to print.
 *
 * The exposed boot pool stays fixed as extents are returned and reused.
 */
static void nvme_set_ctrl_capacity(FemuCtrl *n)
{
    uint64_t total = 0;
    int i;

    for (i = 0; i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated) {
            total += n->namespaces[i].extent_size;
        }
    }

    memset(n->id_ctrl.tnvmcap, 0, sizeof(n->id_ctrl.tnvmcap));
    memset(n->id_ctrl.unvmcap, 0, sizeof(n->id_ctrl.unvmcap));
    stq_le_p(n->id_ctrl.tnvmcap, n->namespace_pool_size);
    stq_le_p(n->id_ctrl.unvmcap, n->namespace_pool_size - total);
    if (nvme_ns_shared(n)) {
        for (i = 0; i < NVME_MAX_CONTROLLERS; i++) {
            FemuCtrl *ctrl = nvme_subsys_ctrl(n->subsys, i);

            if (ctrl) {
                memcpy(ctrl->id_ctrl.tnvmcap, n->id_ctrl.tnvmcap, 16);
                memcpy(ctrl->id_ctrl.unvmcap, n->id_ctrl.unvmcap, 16);
            }
        }
    }
}

/*
 * Namespace Management and Attachment as commands. kpio keeps its KPIO
 * rows fixed, so a kpio controller of shared namespaces has neither; it
 * sees every namespace from the start.
 */
bool nvme_ns_mgmt_cmds(FemuCtrl *n)
{
    return !n->kpio && nvme_ns_mgmt_supported(n);
}

bool nvme_ns_mgmt_supported(FemuCtrl *n)
{
    uint32_t i;

    if (!n->ns_mgmt || (!NOSSD(n) && !BBSSD(n)) || n->dps ||
        (n->subsys && !n->subsys->ns_mgmt)) {
        return false;
    }
    for (i = 0; i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated &&
            n->namespaces[i].femu_mode != n->femu_mode) {
            return false;
        }
    }
    return true;
}

/*
 * The ONFI profile asked for, a bad mode included. onfi_mode -1 with no
 * parameter page is off.
 */
static bool femu_onfi_on(FemuCtrl *n)
{
    const char *page = n->bb_params.onfi_param_page;

    return n->bb_params.onfi_mode != -1 || (page && *page);
}

/* a program disturb read term set, a negative one included */
static bool femu_pd_terms_on(FemuCtrl *n)
{
    const BbCtrlParams *bp = &n->bb_params;

    return bp->pd_edge_wls || bp->pd_edge_tiers || bp->pd_open_tiers ||
           bp->pd_open_age;
}

/* a program disturb action set: the open-block read limit or the pad */
static bool femu_pd_actions_on(FemuCtrl *n)
{
    const BbCtrlParams *bp = &n->bb_params;

    return bp->pd_open_read_limit || bp->pd_open_close_sec;
}

/* any program disturb property set, a negative one included */
static bool femu_pd_on(FemuCtrl *n)
{
    return femu_pd_terms_on(n) || femu_pd_actions_on(n);
}

/*
 * FDP with more than one namespace. The endurance group owns the reclaim
 * units and handles, so every bbssd namespace places into one FTL, each in
 * its own slice of the logical pages. A NAND page must then hold blocks of
 * one namespace only, or a trim of one would drop blocks of the next. Only
 * the NVM command set may live in an FDP endurance group (Base 2.3, 8.1.11),
 * and only bbssd and NoSSD carry its placement; mixing the two would let a
 * namespace with no media reset the units the FTL counts.
 */
static int nvme_check_fdp_namespaces(FemuCtrl *n, const uint8_t *modes,
                                     const uint64_t *sizes, Error **errp)
{
    uint64_t page = (uint64_t)n->bb_params.secsz * n->bb_params.secs_per_pg;

    if (!n->subsys || !n->subsys->params.fdp.enabled) {
        return 0;
    }
    /*
     * Base 2.3, 8.1.11: every namespace of an FDP endurance group uses the
     * NVM command set. Zoned and open-channel namespaces do not. The memory
     * and compute namespaces of a CSD controller are in no endurance group
     * (SLM 1.2, 2.1.2; CP 1.2, 2.1.1), so FDP does not see them.
     */
    if (n->num_namespaces < 2 && (modes[0] == FEMU_ZNSSD_MODE ||
                                  modes[0] == FEMU_OCSSD_MODE)) {
        error_setg(errp, "FDP needs namespaces of the NVM command set; "
                   "namespace 1 is %s", modes[0] == FEMU_ZNSSD_MODE ?
                   "zoned (znssd)" : "open-channel (ocssd)");
        return -1;
    }
    if (n->num_namespaces < 2) {
        return 0;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] != modes[0] || (modes[i] != FEMU_BBSSD_MODE &&
                                     modes[i] != FEMU_NOSSD_MODE)) {
            error_setg(errp, "FDP with more than one namespace needs every "
                       "namespace in bbssd mode or every one in nossd mode");
            return -1;
        }
        if (modes[i] == FEMU_BBSSD_MODE && (!page || sizes[i] % page)) {
            error_setg(errp, "FDP with more than one namespace needs "
                       "namespace sizes in whole NAND pages (%" PRIu64
                       " bytes); namespace %d has %" PRIu64 " bytes", page,
                       i + 1, sizes[i]);
            return -1;
        }
    }
    if (n->bb_params.fdp_trim_erase_all) {
        error_setg(errp, "fdp_trim_erase_all erases every namespace; it needs "
                   "a single namespace");
        return -1;
    }
    return 0;
}

/*
 * Base 2.1, 8.1.23: a rotational namespace is in a rotational endurance
 * group. Zoned, key-value and open-channel namespaces are not offered as
 * rotational, and Linux reads RMEDIA only from CNS 08h, which an OC 2.0
 * controller (NVMe 1.4) does not get asked for.
 */
static int nvme_check_rotational_namespaces(FemuCtrl *n,
                                            const uint8_t *modes,
                                            Error **errp)
{
    if (!n->subsys || !n->subsys->params.rotational) {
        return 0;
    }
    if (n->subsys->params.fdp.enabled) {
        error_setg(errp, "a rotational subsystem does not offer FDP");
        return -1;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] == FEMU_ZNSSD_MODE || modes[i] == FEMU_KVSSD_MODE ||
            modes[i] == FEMU_OCSSD_MODE) {
            error_setg(errp, "a rotational subsystem needs NVM namespaces; "
                       "namespace %d is %s", i + 1,
                       modes[i] == FEMU_ZNSSD_MODE ? "zoned (znssd)" :
                       modes[i] == FEMU_KVSSD_MODE ? "key-value (kvssd)" :
                       "open-channel (ocssd)");
            return -1;
        }
    }
    return 0;
}

/*
 * ocp=on reports media counters of an FTL, so every namespace is bbssd or the
 * NVM namespace of a CSD controller. C1h has NVM subsystem scope, so a
 * controller in a femu-subsys, which shares it, does not take the property.
 */
/*
 * telemetry_da4 reports each namespace's media counters. FDP namespaces
 * share one FTL, whose counters belong to no single namespace.
 */
/* hmb_mb stands in for a DFTL cache, which only a bbssd or CSD FTL has */
static int nvme_check_hmb_namespaces(FemuCtrl *n, const uint8_t *modes,
                                     Error **errp)
{
    if (!n->hmb_mb) {
        return 0;
    }
    if (n->cxl_dev) {
        error_setg(errp, "hmb_mb is not supported with cxl_ssd");
        return -1;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] != FEMU_BBSSD_MODE && modes[i] != FEMU_CSD_MODE) {
            error_setg(errp, "hmb_mb needs bbssd or CSD namespaces; "
                       "namespace %d is not", i + 1);
            return -1;
        }
    }
    return 0;
}

/*
 * durable_at_done keeps the end time of each booked host program. The
 * refused options book a program later (mp_program), move its end after
 * it is booked (pe_suspend, read_prio), split it in two passes
 * (prog_pass2_ns) or program parity beside it (die_parity). ns_wp and
 * sanitize_ns change pages the history holds.
 */
static bool femu_durable_check(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *why = NULL;

    if (!n->durable_at_done) {
        return true;
    }
    if (!n->power_loss) {
        error_setg(errp, "durable_at_done needs power_loss=on");
        return false;
    }
    if (bp->mp_program > 0) {
        why = "mp_program";
    } else if (bp->pe_suspend > 0) {
        why = "pe_suspend";
    } else if (bp->read_prio > 0) {
        why = "read_prio";
    } else if (bp->prog_pass2_ns > 0) {
        why = "prog_pass2_ns";
    } else if (bp->prog_mode && *bp->prog_mode &&
               strcmp(bp->prog_mode, "page")) {
        why = "prog_mode";
    } else if (bp->die_parity > 0) {
        why = "die_parity";
    } else if (bp->rain_parity > 0) {
        why = "rain_parity";
    } else if (n->ns_wp) {
        why = "ns_wp";
    } else if (n->sanitize_ns) {
        why = "sanitize_ns";
    }
    if (why) {
        error_setg(errp, "durable_at_done is not supported with %s", why);
        return false;
    }
    return true;
}

/*
 * shared_ftl at realize, also for a controller that joins a subsystem and
 * skips the namespace checks below.
 */
static bool femu_shared_ftl_check(FemuCtrl *n, Error **errp)
{
    if (n->shared_ftl && n->subsys) {
        error_setg(errp, "shared_ftl is not supported with a femu-subsys "
                   "(FDP shares its FTL already)");
        return false;
    }
    /*
     * stage_ns keeps the histograms of an NSID for the controller's life,
     * so a namespace that management deletes could pass its counts on.
     */
    if (n->stage_ns && !n->io_stages) {
        error_setg(errp, "stage_ns needs io_stages=on");
        return false;
    }
    if (n->io_causes && !n->io_stages) {
        error_setg(errp, "io_causes needs io_stages=on");
        return false;
    }
    if (n->io_causes_detail && !n->io_causes) {
        error_setg(errp, "io_causes_detail needs io_causes=on");
        return false;
    }
    /* the FTL that follows the causes is bbssd's; ZNS and NoSSD have none */
    if (n->io_causes &&
        (n->femu_mode != FEMU_BBSSD_MODE || n->namespace_modes)) {
        error_setg(errp, "io_causes needs femu_mode=1 and no namespace_modes");
        return false;
    }
    /* the media of a subsystem, CXL or shared FTL may track no owners */
    if (n->io_causes && (n->subsys || n->cxl_dev || n->shared_ftl)) {
        error_setg(errp, "io_causes is not supported with a femu-subsys "
                   "(FDP), a CXL link or shared_ftl");
        return false;
    }
    if (n->stage_ns && n->ns_mgmt) {
        error_setg(errp, "stage_ns is not supported with ns_mgmt");
        return false;
    }
    return true;
}

/*
 * shared_ftl: the bbssd namespaces place into the FTL of namespace 1, each
 * in its own slice of the logical pages, so they share the NAND array, the
 * write buffer and GC. A NAND page must hold blocks of one namespace only.
 * The refused options keep state for one namespace per FTL: the power cut
 * recovery and the FTL file walk one namespace, the write protection and
 * namespace sanitize act on a whole FTL, and DFTL sizes its translation
 * pages by namespace 1. FDP shares its FTL already.
 */
static int nvme_check_shared_ftl(FemuCtrl *n, const uint8_t *modes,
                                 const uint64_t *sizes, Error **errp)
{
    uint64_t page = (uint64_t)n->bb_params.secsz * n->bb_params.secs_per_pg;
    const char *map = n->bb_params.mapping_scheme;
    const char *why = NULL;

    if (!n->shared_ftl) {
        return 0;
    }
    if (n->subsys) {
        why = "a femu-subsys (FDP shares its FTL already)";
    } else if (n->ns_mgmt) {
        why = "ns_mgmt";
    } else if (n->power_loss) {
        why = "power_loss";
    } else if (n->persist_ftl) {
        why = "persist_ftl";
    } else if (map && *map && strcmp(map, "page")) {
        why = "a mapping other than page";
    } else if (n->ns_wp) {
        why = "ns_wp";
    } else if (n->sanitize_ns) {
        why = "sanitize_ns";
    } else if (n->telemetry_da4) {
        why = "telemetry_da4";
    }
    if (why) {
        error_setg(errp, "shared_ftl is not supported with %s", why);
        return -1;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] != FEMU_BBSSD_MODE) {
            error_setg(errp, "shared_ftl needs every namespace in bbssd "
                       "mode; namespace %d is not", i + 1);
            return -1;
        }
        if (!page || sizes[i] % page) {
            error_setg(errp, "shared_ftl needs namespace sizes in whole NAND "
                       "pages (%" PRIu64 " bytes); namespace %d has %" PRIu64
                       " bytes", page, i + 1, sizes[i]);
            return -1;
        }
    }
    return 0;
}

static int nvme_check_da4_namespaces(FemuCtrl *n, Error **errp)
{
    if (n->telemetry_da4 && n->subsys && n->subsys->params.fdp.enabled) {
        error_setg(errp, "telemetry_da4 is not supported with FDP");
        return -1;
    }
    return 0;
}

static int nvme_check_ocp_namespaces(FemuCtrl *n, const uint8_t *modes,
                                     Error **errp)
{
    if (!n->ocp) {
        return 0;
    }
    if (n->subsys) {
        error_setg(errp, "ocp is not supported with a femu-subsys");
        return -1;
    }
    /* CAP.CSS has the NVM command set only, so no CSI-selected namespace */
    if (CSD_SLM(n) || CSD_CP(n)) {
        error_setg(errp, "ocp is not supported with the CSD memory or "
                   "program namespaces (csd_slm_size, csd_cp)");
        return -1;
    }
    /* a deleted namespace would take its media history out of C0h */
    if (n->ns_mgmt) {
        error_setg(errp, "ocp is not supported with ns_mgmt");
        return -1;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] != FEMU_BBSSD_MODE && modes[i] != FEMU_CSD_MODE) {
            error_setg(errp, "ocp needs bbssd or CSD namespaces; namespace %d "
                       "is mode %u", i + 1, modes[i]);
            return -1;
        }
    }
    return 0;
}

/* a NAND profile times the media of an FTL or of ZNS: not NoSSD or OCSSD */
static int nvme_check_profile_namespaces(FemuCtrl *n, const uint8_t *modes,
                                         Error **errp)
{
    if (!n->nand_profile) {
        return 0;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] == FEMU_NOSSD_MODE || modes[i] == FEMU_OCSSD_MODE) {
            error_setg(errp, "nand_profile needs bbssd, CSD, KV or ZNS "
                       "namespaces; namespace %d is %s", i + 1,
                       modes[i] == FEMU_NOSSD_MODE ? "nossd" : "ocssd");
            return -1;
        }
    }
    return 0;
}

/*
 * Namespace devices may be rebuilt on Format. The controller owns the
 * channels until the last mode (including the KV idle worker) has exited.
 */
typedef struct FemuBusChannel {
    QemuMutex lock;
    uint64_t available;
} QEMU_ALIGNED(64) FemuBusChannel;

typedef struct FemuNandBus {
    NandMedia media;
    FemuCtrl *ctrl;
    FemuBusChannel ch[];
} FemuNandBus;

static uint64_t *femu_bus_available(void *opaque, uint32_t ch)
{
    FemuNandBus *bus = opaque;

    return &bus->ch[ch].available;
}

static void femu_bus_lock(void *opaque, uint32_t ch)
{
    FemuNandBus *bus = opaque;

    qemu_mutex_lock(&bus->ch[ch].lock);
}

static void femu_bus_unlock(void *opaque, uint32_t ch)
{
    FemuNandBus *bus = opaque;

    qemu_mutex_unlock(&bus->ch[ch].lock);
}

static void femu_bus_grow(void *opaque, uint64_t bytes)
{
    FemuNandBus *bus = opaque;

    femu_mem_charge(&bus->ctrl->mem, FEMU_MEM_MEDIA, bytes);
}

static const NandTimelineOps femu_bus_ops = {
    .ch_avail = femu_bus_available,
    .lock_channel = femu_bus_lock,
    .unlock_channel = femu_bus_unlock,
    .bus_grow = femu_bus_grow,
};

static void femu_bus_free(FemuCtrl *n)
{
    if (n->nand_bus) {
        FemuNandBus *bus = n->nand_bus->cfg.timeline_opaque;
        uint32_t count = n->nand_bus->cfg.nchs;

        for (uint32_t i = 0; i < count; i++) {
            qemu_mutex_destroy(&bus->ch[i].lock);
        }
        femu_mem_release(&n->mem, FEMU_MEM_MEDIA,
                         sizeof(*bus) + count * sizeof(*bus->ch) +
                         nand_media_bytes(n->nand_bus));
        nand_media_destroy(n->nand_bus);
        n->nand_bus = NULL;
        qemu_vfree(bus);
    }
}

static bool femu_bus_init(FemuCtrl *n, const uint8_t *modes, Error **errp)
{
    BbCtrlParams *p = &n->bb_params;
    NandMediaConfig cfg = { 0 };
    FemuNandBus *bus;
    unsigned users = 0;
    size_t size;

    if (!n->shared_nand_bus) {
        return true;
    }
    for (unsigned i = 0; i < n->num_namespaces; i++) {
        int channels;

        switch (modes[i]) {
        case FEMU_BBSSD_MODE:
        case FEMU_CSD_MODE:
        case FEMU_KVSSD_MODE:
            channels = p->nchs;
            if (!femu_onfi_on(n) && !p->pg_xfer_lat && !p->ch_xfer_lat &&
                !p->cmd_addr_lat && !p->status_lat) {
                error_setg(errp, "shared_nand_bus needs NAND bus timing "
                           "such as pg_xfer_lat");
                return false;
            }
            break;
        case FEMU_ZNSSD_MODE:
            channels = n->zns_params.zns_num_ch;
            if (!n->zns_params.zns_pg_xfer_lat &&
                !n->zns_params.zns_cmd_addr_lat &&
                !n->zns_params.zns_status_lat) {
                error_setg(errp, "shared_nand_bus needs ZNS bus timing "
                           "such as zns_pg_xfer_lat");
                return false;
            }
            break;
        default:
            continue;
        }
        if (channels <= 0 || channels > (1 << CH_BITS)) {
            error_setg(errp, "shared_nand_bus has invalid channel count");
            return false;
        }
        cfg.nchs = MAX(cfg.nchs, (uint32_t)channels);
        users++;
    }
    if (users < 2) {
        error_setg(errp, "shared_nand_bus needs two NAND namespaces");
        return false;
    }
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.policy.bus_res_unbounded = femu_onfi_on(n);
    cfg.policy.ca_separate = p->onfi_sca;
    cfg.timeline = &femu_bus_ops;
    size = sizeof(*bus) + cfg.nchs * sizeof(*bus->ch);
    if (!femu_mem_take(&n->budget, size + nand_media_cfg_bytes(&cfg),
                       "shared NAND channels")) {
        femu_mem_budget_error(&n->budget, errp);
        return false;
    }
    /* Independent channel timelines must not share a lock cache line. */
    bus = qemu_try_memalign(64, size);
    if (bus) {
        memset(bus, 0, size);
    }
    cfg.timeline_opaque = bus;
    if (!bus || nand_media_try_init(&bus->media, &cfg)) {
        qemu_vfree(bus);
        error_setg(errp, "cannot allocate shared NAND channels");
        return false;
    }
    bus->ctrl = n;
    for (uint32_t i = 0; i < cfg.nchs; i++) {
        qemu_mutex_init(&bus->ch[i].lock);
    }
    n->nand_bus = &bus->media;
    femu_mem_charge(&n->mem, FEMU_MEM_MEDIA,
                    size + nand_media_bytes(n->nand_bus));
    return true;
}

static int nvme_init_namespaces(FemuCtrl *n, Error **errp)
{
    uint64_t *ns_sizes;
    uint8_t *ns_modes;
    uint64_t running_offset = 0;
    int i;

    if (!nvme_check_phls(n, errp)) {
        return 1;
    }

    ns_sizes = g_new0(uint64_t, n->num_namespaces);
    ns_modes = g_new0(uint8_t, n->num_namespaces);
    if (nvme_resolve_ns_modes(n, ns_modes, errp) ||
        nvme_resolve_ns_sizes(n, n->ns_capacity, ns_modes, ns_sizes, errp) ||
        nvme_check_fdp_namespaces(n, ns_modes, ns_sizes, errp) ||
        nvme_check_rotational_namespaces(n, ns_modes, errp) ||
        nvme_check_ocp_namespaces(n, ns_modes, errp) ||
        nvme_check_da4_namespaces(n, errp) ||
        nvme_check_shared_ftl(n, ns_modes, ns_sizes, errp) ||
        nvme_check_hmb_namespaces(n, ns_modes, errp) ||
        nvme_check_profile_namespaces(n, ns_modes, errp) ||
        !femu_bus_init(n, ns_modes, errp)) {
        g_free(ns_sizes);
        g_free(ns_modes);
        return 1;
    }

    if (n->ns_mgmt && BBSSD(n)) {
        for (i = 0; i < n->num_namespaces; i++) {
            if (ns_modes[i] != FEMU_BBSSD_MODE) {
                break;
            }
        }
        if (i == n->num_namespaces &&
            (!n->bbssd_ns_limit ||
             n->bbssd_ns_limit > NVME_MAX_NUM_NAMESPACES ||
             n->num_namespaces > n->bbssd_ns_limit)) {
            error_setg(errp, "bbssd_ns_limit must be between 1 and %u and "
                       "cover the boot namespaces", NVME_MAX_NUM_NAMESPACES);
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
    }

    for (i = 0; i < n->num_namespaces; i++) {
        /*
         * Only the line FTL of bbssd, CSD and KV reads the program disturb
         * terms; the other modes build their media locations themselves.
         */
        if (femu_pd_on(n) && ns_modes[i] != FEMU_BBSSD_MODE &&
            ns_modes[i] != FEMU_CSD_MODE && ns_modes[i] != FEMU_KVSSD_MODE) {
            error_setg(errp, "femu: the pd_* program disturb properties need "
                       "bbssd, CSD or KV namespaces; namespace %u is not one",
                       i + 1);
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        /* KV has no read reclaim and advances its write pointer itself */
        if (femu_pd_actions_on(n) && ns_modes[i] == FEMU_KVSSD_MODE) {
            error_setg(errp, "femu: pd_open_read_limit and pd_open_close_sec "
                       "need bbssd or CSD namespaces; namespace %u is KV",
                       i + 1);
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        /* the other modes build their own media timing */
        if (femu_onfi_on(n) && ns_modes[i] != FEMU_BBSSD_MODE &&
            ns_modes[i] != FEMU_CSD_MODE && ns_modes[i] != FEMU_KVSSD_MODE) {
            error_setg(errp, "femu: onfi_mode needs bbssd, CSD or KV "
                       "namespaces; namespace %u is not one", i + 1);
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        if (femu_onfi_on(n) && n->bb_params.onfi_cache_read &&
            ns_modes[i] == FEMU_KVSSD_MODE) {
            warn_report("femu: onfi_cache_read has no effect on namespace "
                        "%u; only bbssd and CSD namespaces use it", i + 1);
        }
        if (n->bb_params.plane_first && (BBSSD(n) || CSD(n)) &&
            ns_modes[i] != FEMU_BBSSD_MODE && ns_modes[i] != FEMU_CSD_MODE) {
            warn_report("femu: plane_first has no effect on namespace %u; "
                        "only bbssd and CSD namespaces use it", i + 1);
        }
        if (n->streams && ns_modes[i] != FEMU_BBSSD_MODE &&
            ns_modes[i] != FEMU_NOSSD_MODE) {
            error_setg(errp, "streams requires NVM namespaces");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        /*
         * Open-Channel keeps its tables on the controller and cannot be one mode
         * among several, so it stays a single-namespace controller.
         */
        if (n->num_namespaces > 1 && ns_modes[i] == FEMU_OCSSD_MODE) {
            error_setg(errp, "ocssd supports a single namespace");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        /*
         * The same tables are reached through the controller's handler table,
         * which namespace_modes does not change. Naming ocssd for a namespace
         * of a controller in another mode therefore looks up another mode's
         * state and dereferences it as its own, and naming another mode for
         * every namespace of an ocssd controller leaves those tables
         * uninitialized under the admin commands that still read them.
         */
        if ((ns_modes[i] == FEMU_OCSSD_MODE) != OCSSD(n)) {
            error_setg(errp, "ocssd is a controller mode: femu_mode and "
                       "namespace_modes must both select it, or neither");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        /*
         * Placement takes every line for its reclaim units and leaves the
         * single write pointer the key-value store uses without one, so every
         * store of a value fails for want of capacity on an empty namespace
         * while Identify reports the whole of it free. Refuse the pair rather
         * than present a namespace that cannot be written.
         */
        if (ns_modes[i] == FEMU_KVSSD_MODE && n->subsys &&
            n->subsys->params.fdp.enabled) {
            error_setg(errp, "the key-value command set and FDP cannot share a "
                       "controller: placement owns every reclaim unit and the "
                       "key-value store is left with no write pointer");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
    }

    /*
     * CSD keeps its FDM pool and its AFDM/group/program tables in one
     * controller-wide state object (n->ext_ops.state). ext_ops.init runs once
     * per namespace of a given mode, so a second CSD namespace would overwrite
     * that pointer with a fresh object, leaking the first and aliasing both
     * namespaces onto the second's tables. Unlike OCSSD, CSD can coexist with
     * other modes on the same controller -- only a second CSD namespace is the
     * problem -- so count CSD namespaces rather than rejecting the mode outright.
     */
    /* metadata is carried by the plain block data path only */
    if (n->meta) {
        for (i = 0; i < n->num_namespaces; i++) {
            if (ns_modes[i] != FEMU_BBSSD_MODE &&
                ns_modes[i] != FEMU_NOSSD_MODE) {
                error_setg(errp, "meta: namespace %d runs a mode without "
                           "metadata support (block or no-SSD only)", i + 1);
                g_free(ns_sizes);
                g_free(ns_modes);
                return 1;
            }
        }
        if (n->subsys && n->subsys->endgrp.fdp.enabled) {
            error_setg(errp, "meta: not supported with placement (fdp)");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
    }

    {
        int n_csd = 0;

        for (i = 0; i < n->num_namespaces; i++) {
            n_csd += (ns_modes[i] == FEMU_CSD_MODE);
        }
        if (n_csd > 1) {
            error_setg(errp, "csd supports at most one namespace per controller");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        if (femu_csd_check_namespaces(n, n_csd, errp)) {
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        /*
         * csd_pause moves the I/O clock of the whole controller, and only
         * the black-box FTL that CSD runs reads that clock. A mode with a
         * clock of its own would not stop with it.
         */
        for (i = 0; n->csd_params.pause && i < n->num_namespaces; i++) {
            if (ns_modes[i] != FEMU_CSD_MODE &&
                ns_modes[i] != FEMU_BBSSD_MODE) {
                error_setg(errp, "csd_pause: namespace %d runs a mode other "
                           "than bbssd or CSD", i + 1);
                g_free(ns_sizes);
                g_free(ns_modes);
                return 1;
            }
        }
        if (n->csd_params.preempt && !n->csd_params.time_slice) {
            error_setg(errp, "csd_preempt requires time_slice > 0");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        if (n->csd_params.pause && !n_csd) {
            error_setg(errp, "csd_pause needs a CSD namespace");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        if (n->csd_params.pause &&
            (n->csd_params.pause_max_ms == 0 ||
             n->csd_params.pause_max_ms > 60000)) {
            error_setg(errp, "CSD csd_pause_max_ms must be in range "
                       "[1, 60000]");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        if (n->csd_params.pause && !femu_freeze_init(errp)) {
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
        /* the Timestamp now runs on the device clock; start it from there */
        if (n->csd_params.pause) {
            nvme_timestamp_set(n, 0, 0);
        }
    }

    if (femu_kv_index_check(n, errp)) {
        g_free(ns_sizes);
        g_free(ns_modes);
        return 1;
    }
    /* the LSM index serves KV namespaces only; elsewhere it does nothing */
    if (femu_kv_index_set(n)) {
        bool any_kv = false;

        for (i = 0; i < n->num_namespaces; i++) {
            any_kv |= ns_modes[i] == FEMU_KVSSD_MODE;
        }
        if (!any_kv) {
            error_setg(errp, "kv_index=lsm and the kv_lsm_* knobs need a "
                       "key-value namespace (femu_mode=5 or kvssd in "
                       "namespace_modes)");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
    }

    /* SLC zones exist only in a zoned namespace; elsewhere it does nothing */
    if (n->zns_params.zns_slc_zones) {
        bool any_zns = false;

        for (i = 0; i < n->num_namespaces; i++) {
            any_zns |= ns_modes[i] == FEMU_ZNSSD_MODE;
        }
        if (!any_zns) {
            error_setg(errp, "zns_slc_zones needs a zoned namespace "
                       "(femu_mode=3 or znssd in namespace_modes)");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
    }

    /* the key limit sizes a KV index only; elsewhere it does nothing */
    if (n->kv_max_keys) {
        bool any_kv = false;

        for (i = 0; i < n->num_namespaces; i++) {
            any_kv |= ns_modes[i] == FEMU_KVSSD_MODE;
        }
        if (!any_kv) {
            error_setg(errp, "kv_max_keys needs a key-value namespace "
                       "(femu_mode=5 or kvssd in namespace_modes)");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
    }

    /* value packing places KV values only; elsewhere it does nothing */
    if (femu_kv_pack_set(n) || n->kv_gc_idle_ms) {
        bool any_kv = false;

        for (i = 0; i < n->num_namespaces; i++) {
            any_kv |= ns_modes[i] == FEMU_KVSSD_MODE;
        }
        if (!any_kv) {
            error_setg(errp, "%s needs a key-value namespace "
                       "(femu_mode=5 or kvssd in namespace_modes)",
                       n->kv_gc_idle_ms ? "kv_gc_idle_ms" : "kv_pack=off");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
    }

    /* the KV timing model times KV commands only; elsewhere it does nothing */
    if (femu_kv_timing_set(n)) {
        bool any_kv = false;

        for (i = 0; i < n->num_namespaces; i++) {
            any_kv |= ns_modes[i] == FEMU_KVSSD_MODE;
        }
        if (!any_kv) {
            error_setg(errp, "kv_timing=model and kv_model_coeffs need a "
                       "key-value namespace (femu_mode=5 or kvssd in "
                       "namespace_modes)");
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
    }

    for (i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        /*
         * Pack the slices in order: each namespace starts where the previous one
         * ended, so variable sizes leave no gap and no overlap. With one namespace
         * the offset is 0 and the size is the whole backend, exactly as before.
         */
        ns->size = ns_sizes[i];
        ns->extent_size = ns_sizes[i];
        ns->backend_offset = running_offset;
        running_offset += ns_sizes[i];
        ns->id = i + 1;
        ns->attached = true;
        ns->allocated = true;
        ns->lsi_inc = femu_lsi_incarnation();
        ns->nde = true;     /* never written */

        /* mode and command set for this namespace */
        ns->femu_mode = ns_modes[i];
        ns->csi = (ns_modes[i] == FEMU_ZNSSD_MODE) ? NVME_CSI_ZONED :
                                                     NVME_CSI_NVM;

        /* the zone geometry properties are shared; each zoned namespace keeps
         * its own copy of the limits it enforces */
        ns->max_active_zones = n->zns_params.zns_max_active;
        ns->max_open_zones = n->zns_params.zns_max_open;
        ns->zd_extension_size = n->zns_params.zns_zd_ext_size;
        ns->num_conv_zones = n->zns_params.zns_num_conv_zones;
        ns->zone_cap_bs = n->zns_params.zns_zone_cap;
        ns->zns_chnls_per_zone = n->zns_params.zns_chnls_per_zone;
        ns->zns_luns_per_zone = n->zns_params.zns_luns_per_zone;
        ns->zns_zone_order_lun = n->zns_params.zns_zone_order &&
                                 !strcmp(n->zns_params.zns_zone_order, "lun");
        ns->zrwa_size = n->zns_params.zns_zrwa_size;
        ns->zrwafg_size = n->zns_params.zns_zrwafg_size;
        ns->zrwa_num = n->zns_params.zns_zrwa_num;
        ns->zrwa_avail = n->zns_params.zns_zrwa_num;
        ns->cross_zone_read = n->zns_params.zns_cross_zone_read;

        nvme_ns_init_identify(n, &ns->id_ns);
        /* a zoned namespace refuses Copy, so it reports no Copy limits */
        if (!nvme_ns_io_effects(n, ns, NVME_CMD_COPY)) {
            ns->id_ns.mssrl = 0;
            ns->id_ns.mcl = 0;
            ns->id_ns.msrc = 0;
        }
        nvme_ns_refresh_hints(n, ns);
        if (nvme_init_namespace(n, ns, errp)) {
            g_free(ns_sizes);
            g_free(ns_modes);
            return 1;
        }
    }
    g_free(ns_sizes);
    g_free(ns_modes);
    femu_csd_add_namespaces(n);

    for (i = 0; i < n->num_namespaces; i++) {
        n->namespace_pool_size += n->namespaces[i].extent_size;
    }
    /* kpio: fixed namespaces, so no room for more and no notices */
    if (nvme_ns_mgmt_cmds(n)) {
        n->namespace_limit = NVME_MAX_NUM_NAMESPACES;
        n->id_ctrl.nn = cpu_to_le32(n->namespace_limit);
        n->id_ctrl.oaes |= cpu_to_le32(NVME_AEC_NS_ATTR);
    }
    if (nvme_ns_mgmt_supported(n)) {
        for (i = 0; i < n->num_namespaces; i++) {
            stq_le_p(n->namespaces[i].id_ns.nvmcap,
                     n->namespaces[i].extent_size);
        }
    }
    nvme_set_ctrl_capacity(n);

    return 0;
}

static void nvme_init_ctrl(FemuCtrl *n)
{
    NvmeIdCtrl *id = &n->id_ctrl;
    uint8_t *pci_conf = n->parent_obj.config;
    char *subnqn;

    id->vid = cpu_to_le16(pci_get_word(pci_conf + PCI_VENDOR_ID));
    id->ssvid = cpu_to_le16(pci_get_word(pci_conf + PCI_SUBSYSTEM_VENDOR_ID));

    id->rab          = 6;
    id->cntrltype    = 0x1;     /* an I/O controller */
    id->wctemp       = cpu_to_le16(n->ocp ? NVME_OCP_WCTEMP :
                                            NVME_TEMPERATURE_WARNING);
    id->cctemp       = cpu_to_le16(n->ocp ? NVME_OCP_CCTEMP :
                                            NVME_TEMPERATURE_CRITICAL);
    /* HCTM: the host may set TMT1 and TMT2 from 0 C to the critical level */
    if (n->throttle) {
        id->hctma    = cpu_to_le16(1);
        id->mntmt    = cpu_to_le16(273);
        id->mxtmt    = id->cctemp;
    }
    id->ieee[0]      = 0x00;
    id->ieee[1]      = 0x02;
    id->ieee[2]      = 0xb3;
    /*
     * CMIC bit 1: the subsystem may hold more than one controller, as one
     * with SR-IOV does; bit 2: this controller is an SR-IOV VF.
     */
    id->cmic         = (nvme_ns_shared(n) || n->sriov_max_vfs ||
                        n->sriov_is_vf) ? 2 : 0;
    if (n->sriov_is_vf) {
        id->cmic    |= 1 << 2;
    }
    id->mdts         = n->mdts;
    id->ver          = cpu_to_le32(nvme_spec_ver(n));
    if (n->sriov_is_vf) {
        id->cntlid = cpu_to_le16(pcie_sriov_vf_number(&n->parent_obj) + 1);
    }
    /* RPMB Boot Partition Write Protection: 00b is only for 2.0 and earlier */
    id->bpcap        = nvme_spec_ver(n) >= 0x00020100 ? 0x1 : 0;
    /* OACS, ONCS, OCFS, LPA and SANICAP: nvme_caps_id_ctrl() at realize */

    /*
     * The subsystem's one endurance group, which every namespace is in and
     * log 09h reports; FDP is a property of that group.
     */
    if (n->subsys) {
        id->ctratt = cpu_to_le32(NVME_CTRATT_ENDGRPS |
                                 (n->subsys->endgrp.fdp.enabled ?
                                  NVME_CTRATT_FDPS : 0));
        id->endgidmax = cpu_to_le16(1);
    }
    if (n->ocp) {
        id->ctratt |= cpu_to_le32(NVME_CTRATT_UUIDL);
    }
    /* ELBAS: CNS 05h reports the extended formats (the 64-bit guard) */
    if (n->pif == 1 || n->pif == 2) {
        id->ctratt |= cpu_to_le32(NVME_CTRATT_ELBAS);
    }
    /* HIDS: a 128-bit Host Identifier, for reservations */
    if (n->reservations) {
        id->ctratt |= cpu_to_le32(1 << 0);
    }
    /* RRLVLS and the levels Feature 12h takes */
    if (n->rrl) {
        id->ctratt |= cpu_to_le32(1 << 3);
        id->rrls = cpu_to_le16(NVME_RRLS);
    }
    /* the one NVM Set of plm=on */
    if (n->plm) {
        id->ctratt |= cpu_to_le32(NVME_CTRATT_NSETS | NVME_CTRATT_PLM);
        id->oaes |= cpu_to_le32(NVME_AEC_PLEA);
        id->nsetidmax = cpu_to_le16(FEMU_PLM_NVMSETID);
    }
    /*
     * PMS, and the sample interval: one sample a second, SRS 5h (10 ms)
     * times SRV 100. MSMT 0: any SMT.
     */
    /* NWPWPS: No Write Protect and Write Protect only (no RPMB) */
    if (n->ns_wp) {
        id->nwpc = 1;
    }
    if (n->power_meas) {
        id->ctratt |= cpu_to_le32(NVME_CTRATT_PMS);
        id->ipmsr = cpu_to_le16(5 << 8 | 100);
    }

    /* an extended self-test takes a minute at most; both complete at once */
    id->edstt        = cpu_to_le16(1);
    id->acl          = n->acl;
    id->aerl         = n->aerl;
    /*
     * Slot 1 is read only. With fw_slots above 1 the host can download and
     * commit, and activation without a reset works (bit 4), in 100 ms.
     */
    if (n->fw_slots > 1) {
        id->frmw     = 1 << 4 | n->fw_slots << 1 | 1;
        id->fwug     = 1;                       /* 4 KiB */
        id->mtfa     = cpu_to_le16(1);
        id->mptfawr  = cpu_to_le16(1);
        id->oaes    |= cpu_to_le32(NVME_AEC_FW_ACTIVATION);
    } else {
        id->frmw     = 1 << 1 | 1;
    }
    /* 64 KiB units: one, or 5 MiB with ocp (OCP 2.7 STD-LOG-22) */
    id->pels         = cpu_to_le32(n->ocp ? 80 : 1);
    id->elpe         = n->elpe;
    id->npss         = 0;
    id->sqes         = (n->max_sqes << 4) | 0x6;
    id->cqes         = (n->max_cqes << 4) | 0x4;
    id->nn           = cpu_to_le32(n->num_namespaces);
    /* HMB: the whole mapping table or nothing, in 4 KiB units */
    id->hmpre        = cpu_to_le32(n->hmb_mb * 256);
    id->hmmin        = cpu_to_le32(n->hmb_mb * 256);
    id->hmmaxd       = cpu_to_le16(n->hmb_mb ? 4096 : 0);
    /* the Open-Channel commands take PRPs only, so they get no SGLs */
    if (n->sgl && !OCSSD(n)) {
        id->sgls     = cpu_to_le32(0x1);   /* advertise address-SGL support */
    }
    subnqn           = g_strdup_printf("nqn.2019-08.org.qemu:%s", n->serial);
    strpadcpy((char *)id->subnqn, sizeof(id->subnqn), subnqn, '\0');
    g_free(subnqn);
    /* FUSES bit 0: Compare and Write (fused_cw); ACWU is 0's based */
    id->fuses        = cpu_to_le16(n->fused_cw ? 1 : 0);
    id->acwu         = cpu_to_le16(n->fused_acwu);
    /* CRYES: x-opal keys and the crypto_mbps engine model encryption */
    id->fna          = n->opal || n->crypto_mbps ? NVME_FNA_CRYES : 0;
    /*
     * Flush Behavior 10b: a Flush to every namespace at once (NSID FFFFFFFFh)
     * is refused, which is what the I/O path does.
     */
    id->vwc          = n->vwc | (0x2 << 1);
    /* one FTL request runs each such write whole: never torn (awupf_lbas) */
    id->awun         = cpu_to_le16(n->awupf_lbas ? n->awupf_lbas - 1 : 0);
    id->awupf        = cpu_to_le16(n->awupf_lbas ? n->awupf_lbas - 1 : 0);
    /* MXPS is 0: Maximum Power counts in 0.01 W */
    id->psd[0].mp    = cpu_to_le16(n->ps_max_watts * 100);
    id->psd[0].enlat = cpu_to_le32(0x10);
    id->psd[0].exlat = cpu_to_le32(0x4);
    femu_power_id(n, id);

    n->features.sw_prog_marker  = 0;
    nvme_reset_features(n);

    n->bar.cap = 0;
    NVME_CAP_SET_MQES(n->bar.cap, n->max_q_ents);
    NVME_CAP_SET_CQR(n->bar.cap, n->cqr);
    /* weighted round robin with an urgent class only with wrr=on */
    NVME_CAP_SET_AMS(n->bar.cap, n->wrr ? 1 : 0);
    NVME_CAP_SET_TO(n->bar.cap, 0xf);
    NVME_CAP_SET_DSTRD(n->bar.cap, n->db_stride);
    NVME_CAP_SET_NSSRS(n->bar.cap, 0);
    /* NVM plus sets chosen by CSI; NOIOCSS would claim no I/O set at all */
    NVME_CAP_SET_CSS(n->bar.cap, 1);
    /* OCP 2.7 NVMe-CFG-13: the NVM command set only, no CSI selection */
    if (!n->ocp) {
        NVME_CAP_SET_CSS(n->bar.cap, NVME_CAP_CSS_CSI_SUPP);
    }

    /* OCP 2.7 NVMe-CFG-12: CPS 11b, NVM subsystem power scope */
    if (n->ocp) {
        n->bar.cap |= 3ULL << 46;
    }
    NVME_CAP_SET_MPSMIN(n->bar.cap, n->mpsmin);
    NVME_CAP_SET_MPSMAX(n->bar.cap, n->mpsmax);
    /* 2.x: CC.EN=1 waits for the media; CRTO below gives how long */
    if (nvme_spec_ver(n) >= 0x00020000) {
        NVME_CAP_SET_CRMS(n->bar.cap, NVME_CAP_CRMS_CRWMS);
    }

    n->bar.vs = nvme_spec_ver(n);
    n->bar.intmc = n->bar.intms = 0;
    /* n->temperature comes from the device property; do not overwrite it */
}

/*
 * The CMB is a RAM region, so a peer device's thread can copy data into it
 * without the BQL, as it does for guest memory (peer-to-peer DMA). The
 * region owns the buffer, and it is not migrated because FEMU never is.
 */
static bool nvme_init_cmb(FemuCtrl *n, Error **errp)
{
    n->bar.cmbloc = n->cmbloc;
    n->bar.cmbsz  = n->cmbsz;

    if (!memory_region_init_ram_flags_nomigrate(&n->ctrl_mem, OBJECT(n),
                                                "nvme-cmb",
                                                NVME_CMBSZ_GETSIZE(n->cmbsz),
                                                0, errp)) {
        return false;
    }
    n->cmbuf = memory_region_get_ram_ptr(&n->ctrl_mem);
    pci_register_bar(&n->parent_obj, NVME_CMBLOC_BIR(n->bar.cmbloc),
                     PCI_BASE_ADDRESS_SPACE_MEMORY |
                     PCI_BASE_ADDRESS_MEM_TYPE_64, &n->ctrl_mem);
    return true;
}

/*
 * The Device Serial Number: a 64-bit FNV-1a hash of the Identify serial
 * number, which differs per device, and the PCI function. The serial is
 * set after nvme_init_pci(), so realize writes the capability again then.
 */
static uint64_t femu_dsn(FemuCtrl *n)
{
    uint64_t h = 0xcbf29ce484222325ULL;

    for (size_t i = 0; i < sizeof(n->id_ctrl.sn); i++) {
        h = (h ^ n->id_ctrl.sn[i]) * 0x100000001b3ULL;
    }
    return (h ^ n->parent_obj.devfn) * 0x100000001b3ULL;
}

static void femu_dsn_update(FemuCtrl *n)
{
    if (n->ocp) {
        pci_set_quad(n->parent_obj.config + 0x100 + PCI_ERR_SIZEOF + 4,
                     femu_dsn(n));
    }
}

static bool nvme_init_pci(FemuCtrl *n, Error **errp)
{
    uint8_t *pci_conf = n->parent_obj.config;

    pci_conf[PCI_INTERRUPT_PIN] = n->sriov_is_vf ? 0 : 1;
    /* Coperd: QEMU-OCSSD(0x1d1d,0x1f1f), QEMU-NVMe(0x8086,0x5845) */
    pci_config_set_prog_interface(pci_conf, 0x2);
    pci_config_set_vendor_id(pci_conf, n->vid);
    pci_config_set_device_id(pci_conf, n->did);
    pci_config_set_class(pci_conf, PCI_CLASS_STORAGE_EXPRESS);
    pcie_endpoint_cap_init(&n->parent_obj, 0x80);
    if (n->sriov_is_vf) {
        uint32_t tbl_off = 0, pba_off = 0;
        uint64_t bar_sz = femu_sriov_vf_bar_size(n->sriov_pf, &tbl_off,
                                                 &pba_off);
        uint16_t nr_v = n->sriov_pf->sriov_vi_max_per_vf ?
                        n->sriov_pf->sriov_vi_max_per_vf : 4;

        pcie_cap_flr_init(&n->parent_obj);
        pcie_ari_init(&n->parent_obj, PCI_CONFIG_SPACE_SIZE);
        memory_region_init(&n->bar0, OBJECT(n), "nvme-vf-bar0", bar_sz);
        memory_region_init_io(&n->iomem, OBJECT(n), &nvme_mmio_ops, n, "nvme",
                              tbl_off);
        memory_region_add_subregion(&n->bar0, 0, &n->iomem);
        pci_register_bar(&n->parent_obj, 0, PCI_BASE_ADDRESS_SPACE_MEMORY |
                         PCI_BASE_ADDRESS_MEM_TYPE_64, &n->bar0);
        if (msix_init(&n->parent_obj, nr_v, &n->bar0, 0, tbl_off,
                      &n->bar0, 0, pba_off, 0, errp) < 0) {
            return false;
        }
        return true;
    }
    /*
     * OCP 2.7 PCI-6, PCI-25 and PCI-26: Function Level Reset, the Device
     * Serial Number and Advanced Error Reporting capabilities.
     *
     *   0x100  AER (PCI_ERR_SIZEOF)    0x148  Device Serial Number
     */
    if (n->ocp) {
        pcie_cap_flr_init(&n->parent_obj);
        pcie_cap_deverr_init(&n->parent_obj);
        pcie_aer_init(&n->parent_obj, PCI_ERR_VER, 0x100, PCI_ERR_SIZEOF,
                      &error_abort);
        pcie_dev_ser_num_init(&n->parent_obj, 0x100 + PCI_ERR_SIZEOF,
                              femu_dsn(n));
    }
    /* SPDM over DOE: the DOE capability goes after AER and DSN */
    if (!femu_spdm_init(n, n->ocp ? 0x100 + PCI_ERR_SIZEOF +
                                    PCI_EXT_CAP_DSN_SIZEOF :
                                    PCI_CONFIG_SPACE_SIZE, errp)) {
        return false;
    }
    /*
     * PCI power management (pci_pm=on): D0 and D3hot. The PCI core turns
     * the BARs off outside D0; No_Soft_Reset keeps the controller state
     * across D3hot to D0, as QEMU's NVMe controller does.
     */
    if (n->pci_pm) {
        pci_pm_init(&n->parent_obj, 0x60, &error_abort);
        pci_set_word(pci_conf + 0x60 + PCI_PM_PMC, PCI_PM_CAP_VER_1_2);
        pci_set_word(pci_conf + 0x60 + PCI_PM_CTRL, PCI_PM_CTRL_NO_SOFT_RESET);
        pci_set_word(n->parent_obj.wmask + 0x60 + PCI_PM_CTRL,
                     PCI_PM_CTRL_STATE_MASK);
    }

    memory_region_init_io(&n->iomem, OBJECT(n), &nvme_mmio_ops, n, "nvme",
                          n->reg_size);
    pci_register_bar(&n->parent_obj, 0, PCI_BASE_ADDRESS_SPACE_MEMORY |
                     PCI_BASE_ADDRESS_MEM_TYPE_64, &n->iomem);
    /* without MSI-X (a machine with no MSI), the device runs on INTx */
    if (!msix_init_exclusive_bar(&n->parent_obj, n->nr_io_queues + 1, 4,
                                 NULL)) {
        msi_init(&n->parent_obj, 0x50, 32, true, false, NULL);
    }
    if (n->sriov_max_vfs && !femu_sriov_init_pf_cap(n, errp)) {
        return false;
    }

    return !n->cmbsz || nvme_init_cmb(n, errp);
}

/*
 * Hand one request to the backend that serves its namespace. Namespaces may run
 * different modes, so the backend is chosen per request rather than per
 * controller.
 */
static uint64_t femu_ftl_process_req(FemuCtrl *n, NvmeRequest *req)
{
    NvmeNamespace *ns = req->ns;
    uint64_t lat = 0;

    if (!ns) {
        return 0;
    }
    if (unlikely(req->cmd_opcode >= 0xc0 && n->policy_plugin_inst &&
                 req->reqlat)) {
        return req->reqlat;
    }
    /* x-opal: the data came from the MBR shadow or was zeros */
    if (unlikely(req->opal_synth)) {
        return femu_opal_synth_lat(req);
    }

    /* The medium's own worker uses the same FTL; it serializes both. */
    if (n->cxl_media && ns->ssd_borrowed) {
        return femu_cxl_nvme_ops->ftl(n, ns, req);
    }

    if (n->power_loss) {
        if (req->status != NVME_SUCCESS) {
            return 0;
        }
        req->reqlat = 0;
        req->status = nvme_power_io(n, req);
        lat = req->reqlat;
    }

    /* a Memory Copy from block namespaces charges their reads */
    if (NS_SLM(ns)) {
        return req->status == NVME_SUCCESS && req->dsm_ranges ?
               bb_ftl_read_ranges(n, req) : 0;
    }
    if (NS_ZNSSD(ns)) {
        return zns_ftl_process_req(ns, req);
    }
    if (NS_BBSSD(ns) || NS_CSD(ns)) {
        return MAX(lat, bb_ftl_process_req(n, ns, req));
    }

    return 0;
}

/*
 * The ring from the FTL thread to poller @i was full. The size of the ring
 * excludes that (nvme_ring_slots()), so the count stays 0 on a correct
 * device unless x-ring-slots makes the ring small; x-ftl-ring-full reads
 * it. The first event is logged.
 */
static void femu_ftl_ring_full(FemuCtrl *n, int i)
{
    uint32_t seen = qatomic_read(&n->ftl_ring_full);

    if (!seen) {
        femu_err("FEMU: to_poller[%d] is full, the FTL thread waits\n", i);
    }
    if (seen != UINT32_MAX) {
        qatomic_set(&n->ftl_ring_full, seen + 1);
    }
}

/*
 * Room on the ring from the FTL thread to poller @i. Only the poller moves
 * the consumer tail, so a count taken between two equal reads of it is
 * exact for that moment; other producers only make it larger, and the
 * enqueue below copes with that. A tail that moves means the poller is
 * draining: report no room and count nothing, the next pass tries again.
 */
static uint32_t femu_ftl_ring_room(FemuCtrl *n, int i, uint32_t need)
{
    struct rte_ring *r = n->to_poller[i];
    uint32_t cons = r->cons.tail;
    uint32_t prod;

    smp_rmb();  /* read the producer tail after the first consumer tail */
    prod = r->prod.tail;
    smp_rmb();  /* and the second consumer tail after the producer tail */
    if (r->cons.tail != cons) {
        return 0;
    }
    if (need <= r->capacity && prod - cons <= r->capacity - need) {
        return r->capacity - (prod - cons);
    }
    femu_ftl_ring_full(n, i);
    return 0;
}

/*
 * Give a batch back to poller @i. The ring had room, and a CSD worker may take
 * a slot since. Each request on the ring is a request object of its
 * queues, this one too, and the ring holds all of them (nvme_ring_slots()).
 * So the enqueue cannot fail on a correct device. If it does, wait while
 * the poller drains the ring; a pause stops the poller, so stop the device
 * there instead of losing the command or the pause.
 */
static void femu_ftl_return(FemuCtrl *n, int i, void **batch, unsigned count)
{
    unsigned rc = femu_ring_enqueue(n->to_poller[i], batch, count);

    while (unlikely(rc != count) && !n->ftl_stopping) {
        femu_ftl_ring_full(n, i);
        if (!n->dataplane_started) {
            NvmeRequest *req = batch[0];

            error_report("femu: to_poller[%d] refused command %u "
                         "of queue %u during a pause; the request "
                         "ring size is wrong", i,
                         (unsigned)le16_to_cpu(req->cqe.cid),
                         (unsigned)req->sq->sqid);
            abort();
        }
        usleep(100);
        rc = femu_ring_enqueue(n->to_poller[i], batch, count);
    }
    if (likely(rc == count)) {
        nvme_wake_poller(n, i);
    }
}

/* A bounded burst keeps the next poller and admin pause from starving. */
enum {
    FEMU_FTL_BURST = 8,
    FEMU_FTL_DOMAIN_BURST = 64,
    FEMU_FTL_WORKERS_MAX = 16,
};

static NvmeRequest *femu_ftl_execute(FemuCtrl *n, int i, NvmeRequest *req,
                                     bool post)
{
    NvmeRequest *pair;
    FemuCtrl *sriov_pf = n->sriov_is_vf ? n->sriov_pf :
                         (n->sriov_max_vfs ? n : NULL);
    uint64_t lat;
    uint64_t ops0[3] = { 0, 0, 0 };
    bool charge_pwr = unlikely(n->device_mw != 0) && req->ns && req->ns->ssd &&
                      (NS_BBSSD(req->ns) || NS_CSD(req->ns) ||
                       NS_KVSSD(req->ns));

    if (charge_pwr) {
        for (int op = 0; op < 3; op++) {
            ops0[op] = ssd_plane_ops(req->ns->ssd, op);
        }
    }
    if (nvme_ns_shared(n)) {
        qemu_mutex_lock(&n->subsys->ns_lock);
        n->subsys->storage->features.volatile_wc =
            n->features.volatile_wc;
    }
    if (sriov_pf && sriov_pf->sriov_ftl_lock_init) {
        qemu_mutex_lock(&sriov_pf->sriov_ftl_lock);
    }
    pair = NULL;
    if (unlikely(req->fused)) {
        pair = req->fused;
        lat = femu_fused_run(n, req, true);
    } else {
        lat = femu_ftl_process_req(n, req);
    }
    if (n->sriov_is_vf && n->sriov_vf_bw_mbps && req->nlb && req->ns &&
        (req->cmd.opcode == NVME_CMD_READ ||
         req->cmd.opcode == NVME_CMD_WRITE)) {
        uint64_t bytes = (uint64_t)req->nlb << NVME_ID_NS_LBADS(req->ns);
        uint64_t tx_ns = (bytes * 1000ULL) / n->sriov_vf_bw_mbps;
        int64_t start = MAX(req->stime + (int64_t)lat, n->sriov_bw_next_ns);

        n->sriov_bw_next_ns = start + (int64_t)tx_ns;
        lat = (uint64_t)(n->sriov_bw_next_ns - req->stime);
    }
    if (sriov_pf && sriov_pf->sriov_ftl_lock_init) {
        qemu_mutex_unlock(&sriov_pf->sriov_ftl_lock);
    }
    if (charge_pwr) {
        const uint32_t price[3] = {
            n->energy_read_nj, n->energy_prog_nj, n->energy_erase_nj,
        };
        uint64_t op_nj = 0;

        for (int op = 0; op < 3; op++) {
            uint64_t now_ops = ssd_plane_ops(req->ns->ssd, op);

            if (now_ops > ops0[op]) {
                op_nj += (now_ops - ops0[op]) * price[op];
            }
        }
        lat += femu_power_broker_charge(n, req->stime + (int64_t)lat, op_nj);
    }
    /* log 0Ah's FTL state, and the DTWIN limits (MVEAT) */
    if (unlikely(n->plm)) {
        femu_plm_step(n);
    }
    /*
     * A lie marks the pages it left volatile, wb-fail records its
     * marks, and a draining command reports a failed write-back.
     * A fused pair reports none: it stays for the next drain.
     */
    if (unlikely(post)) {
        femu_fsched_post(n, req, !pair);
    }
    /* idle collection counts quiet time from here (gc_idle_ms) */
    if (unlikely(n->gc_idle)) {
        ssd_gc_idle_note(n->ssd, req->stime + lat);
    }
    /* the write has programmed what it will: its credits go back */
    nvme_eol_release(req);
    g_clear_pointer(&req->write_data, g_free);
    if (n->power_loss) {
        nvme_account_host_io(n, i, req);
    }
    if (nvme_ns_shared(n)) {
        qemu_mutex_unlock(&n->subsys->ns_lock);
    }
    /* the modelled time the host sees includes a wake from PS3 */
    req->reqlat = lat + req->wake_ns;
    req->expire_time += lat;
    if (unlikely(n->power_states)) {
        femu_power_busy(n, req->expire_time);
    }
    if (unlikely(pair && n->power_states)) {
        femu_power_busy(n, pair->expire_time);
    }
    return pair;
}

/*
 * The parent owns both rings and keeps ftl_in_sweep published until the
 * worker returns. Only disjoint, static BBSSD media run concurrently.
 */
typedef struct FemuReadWorker {
    QemuThread thread;
    QemuSemaphore start;
    QemuSemaphore done;
    FemuCtrl *n;
    NvmeRequest *req[FEMU_FTL_BURST];
    unsigned count;
    int poller;
} FemuReadWorker;

static void *femu_read_worker(void *opaque)
{
    FemuReadWorker *w = opaque;

    rcu_register_thread();
    femu_place_worker(w->n, w->n->nr_pollers + 1);
    for (;;) {
        qemu_sem_wait(&w->start);
        if (!w->count) {
            break;
        }
        for (unsigned i = 0; i < w->count; i++) {
            femu_ftl_execute(w->n, w->poller, w->req[i], false);
        }
        qemu_sem_post(&w->done);
    }
    rcu_unregister_thread();
    return NULL;
}

static bool femu_parallel_read(NvmeRequest *r, uint64_t min_bytes)
{
    return r->ns && NS_BBSSD(r->ns) && r->ns->ssd &&
           r->cmd.opcode == NVME_CMD_READ && !r->fused &&
           r->status == NVME_SUCCESS && !r->opal_synth &&
           ((uint64_t)r->nlb << NVME_ID_NS_LBADS(r->ns)) >= min_bytes;
}

/* Keep each SSD on one worker and balance bytes across the two workers. */
static unsigned femu_read_burst(FemuReadWorker *w, int poller,
                                void **batch, unsigned count)
{
    uint64_t min_bytes = (uint64_t)w->n->parallel_read_kib * KiB;
    NvmeRequest *local[FEMU_FTL_BURST];
    struct ssd *ssds[FEMU_FTL_BURST];
    bool ssd_remote[FEMU_FTL_BURST];
    uint64_t local_bytes = 0, remote_bytes = 0;
    unsigned nssds = 0, nr = 0, remote = 0, i;

    for (i = 0; i < count; i++) {
        NvmeRequest *r = batch[i];
        uint64_t bytes;
        unsigned k;
        bool use_remote;

        if (!femu_parallel_read(r, min_bytes)) {
            break;
        }
        bytes = (uint64_t)r->nlb << NVME_ID_NS_LBADS(r->ns);
        for (k = 0; k < nssds; k++) {
            if (ssds[k] == r->ns->ssd) {
                break;
            }
        }
        if (k == nssds) {
            ssds[nssds] = r->ns->ssd;
            use_remote = (nssds > 0) && (remote_bytes < local_bytes);
            ssd_remote[nssds] = use_remote;
            nssds++;
        } else {
            use_remote = ssd_remote[k];
        }
        if (use_remote) {
            w->req[remote++] = r;
            remote_bytes += bytes;
        } else {
            local[nr++] = r;
            local_bytes += bytes;
        }
    }
    if (remote) {
        for (unsigned j = 0; j < MIN(nr, remote); j++) {
            trace_femu_ftl_read_pair(local[j]->ns->id, w->req[j]->ns->id);
        }
        w->count = remote;
        w->poller = poller;
        qemu_sem_post(&w->start);
    }
    for (unsigned j = 0; j < nr; j++) {
        femu_ftl_execute(w->n, poller, local[j], false);
    }
    if (remote) {
        qemu_sem_wait(&w->done);
    }
    return i;
}

/*
 * Phase 5A multi-domain worker: owns a fixed disjoint subset of namespace
 * struct ssd instances ((nsid - 1) % n_workers == slot). Each worker owns
 * its own lock-free to_ftl_w[slot] MP_SC ring and returns completions directly
 * into each poller's MP_SC to_poller[p] ring, eliminating fork-join barrier
 * overhead on the hot path.
 */
typedef struct FemuDomainWorker {
    QemuThread thread;
    FemuCtrl *n;
    unsigned slot;
} QEMU_ALIGNED(64) FemuDomainWorker;

static void femu_domain_pause_others(FemuCtrl *n)
{
    if (!n->ftl_w_in_sweep || n->n_ftl_workers <= 1) {
        return;
    }
    qatomic_store_release(&n->ftl_copy_pause, true);
    smp_mb(); /* publish pause before checking worker sweep flags */
    for (;;) {
        bool active = false;

        for (uint32_t s = 1; s < n->n_ftl_workers; s++) {
            if (qatomic_read(&n->ftl_w_in_sweep[s].active)) {
                active = true;
                break;
            }
        }
        if (!active) {
            break;
        }
        g_usleep(50);
    }
    /* and wait out each inline step a poller is running */
    if (n->ns_ftl_spin) {
        for (uint32_t i = 0; i < n->num_namespaces; i++) {
            qemu_spin_lock(&n->ns_ftl_spin[i].lock);
        }
    }
}

static void femu_domain_resume_others(FemuCtrl *n)
{
    if (!n->ftl_w_in_sweep || n->n_ftl_workers <= 1) {
        return;
    }
    if (n->ns_ftl_spin) {
        for (uint32_t i = 0; i < n->num_namespaces; i++) {
            qemu_spin_unlock(&n->ns_ftl_spin[i].lock);
        }
    }
    qatomic_store_release(&n->ftl_copy_pause, false);
    femu_wake_ftl(n, false);
}

/* the lock of the namespace @req names, or NULL outside ftl_workers */
static inline QemuSpin *femu_ns_spin(FemuCtrl *n, NvmeRequest *req)
{
    if (!n->ns_ftl_spin || !req->ns || !req->ns->id ||
        req->ns->id > n->num_namespaces) {
        return NULL;
    }
    return &n->ns_ftl_spin[req->ns->id - 1].lock;
}

/**
 * femu_ftl_try_inline - time @req on the calling poller
 * @n: the controller
 * @poller: the calling poller
 * @req: a request of a domain namespace, ready for its FTL step
 *
 * Each namespace of an ftl_workers controller has its own FTL. A poller
 * that finds no worker inside it runs the step itself, so the request
 * and the FTL state stay in this core's cache instead of crossing to a
 * worker and back. A busy namespace, a Copy pause or a test hold leaves
 * the request to the ring. Returns true when the step ran.
 */
bool femu_ftl_try_inline(FemuCtrl *n, int poller, NvmeRequest *req)
{
    QemuSpin *l = femu_ns_spin(n, req);

    if (!l || qemu_spin_trylock(l)) {
        return false;
    }
    /* a Copy that set the pause takes this lock before it runs */
    if (unlikely(qatomic_load_acquire(&n->ftl_copy_pause) ||
                 qatomic_read(&n->test_ftl_hold))) {
        qemu_spin_unlock(l);
        return false;
    }
    femu_ftl_execute(n, poller, req, false);
    qemu_spin_unlock(l);
    /* qtest only: count the steps, off the hot path of a real run */
    if (unlikely(qtest_enabled())) {
        qatomic_inc(&n->ftl_inline_steps);
    }
    return true;
}

/*
 * Execute a batch of domain-partitioned requests and bucket returns per poller
 * so each destination poller ring takes at most one MP enqueue per batch.
 */
#define FEMU_FTL_RET_POLLERS_MAX 32

static void femu_ftl_run_domain_batch(FemuCtrl *n, void **batch,
                                      unsigned count)
{
    void *p_reqs[FEMU_FTL_RET_POLLERS_MAX + 1][FEMU_FTL_DOMAIN_BURST];
    uint8_t p_cnt[FEMU_FTL_RET_POLLERS_MAX + 1] = { 0 };
    uint8_t active_p[FEMU_FTL_RET_POLLERS_MAX];
    unsigned n_active = 0;

    for (unsigned j = 0; j < count; j++) {
        NvmeRequest *req = batch[j];
        QemuSpin *l;
        int p;

        if (j + 3 < count) {
            const char *pf = (const char *)batch[j + 3];

            __builtin_prefetch(pf, 1, 3);
            __builtin_prefetch(pf + 128, 0, 3);
        }
        p = req->poller_idx;
        l = femu_ns_spin(n, req);
        if (l) {
            qemu_spin_lock(l);
        }
        femu_ftl_execute(n, p, req, false);
        if (l) {
            qemu_spin_unlock(l);
        }
        if (likely(p > 0 && p <= FEMU_FTL_RET_POLLERS_MAX)) {
            if (!p_cnt[p]) {
                active_p[n_active++] = (uint8_t)p;
            }
            p_reqs[p][p_cnt[p]++] = req;
        } else {
            femu_ftl_return(n, p, (void **)&req, 1);
        }
    }
    for (unsigned k = 0; k < n_active; k++) {
        int p = active_p[k];

        femu_ftl_return(n, p, p_reqs[p], p_cnt[p]);
    }
}

static void *femu_domain_worker_fn(void *opaque)
{
    FemuDomainWorker *w = opaque;
    FemuCtrl *n = w->n;
    unsigned s = w->slot;
    FemuPollSleep *ps = (n->poll_adaptive && n->ftl_w_sleep) ?
                        &n->ftl_w_sleep[s] : NULL;
    void *batch[FEMU_FTL_DOMAIN_BURST];
    bool in_sweep = false;
    bool amortize = !ps && !n->idle_backoff;
    unsigned idle_spins = 0;
    int64_t idle_since = 0;

    rcu_register_thread();
    femu_place_worker(n, n->nr_pollers + (int)s);
#ifdef CONFIG_LINUX
    if (ps) {
        prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0);
    }
#endif
    while (!qatomic_read(&n->ftl_stopping)) {
        struct rte_ring *ring;
        unsigned count;

        if (!qatomic_read(&n->dataplane_started) ||
            qatomic_load_acquire(&n->ftl_copy_pause) ||
            qatomic_read(&n->test_ftl_hold)) {
            if (in_sweep) {
                smp_mb(); /* publish work before clearing active */
                qatomic_set(&n->ftl_w_in_sweep[s].active, false);
                in_sweep = false;
            }
            if (ps && !qatomic_read(&n->test_ftl_hold) &&
                !qatomic_load_acquire(&n->ftl_copy_pause)) {
                uint32_t gen = qatomic_load_acquire(&ps->wake_gen);

                qatomic_store_release(&ps->state, FEMU_POLL_QUIESCED);
                smp_mb(); /* publish QUIESCED before rechecking state */
                if (!qatomic_read(&n->dataplane_started) &&
                    !qatomic_read(&n->ftl_stopping)) {
                    femu_poll_wait(ps, gen, 0);
                }
                qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
                idle_since = 0;
            } else {
                usleep(100);
            }
            continue;
        }

        ring = n->to_ftl_w ? n->to_ftl_w[s] : NULL;
        if (!ring || !femu_ring_count(ring)) {
            if (!amortize && in_sweep) {
                smp_mb(); /* publish work before clearing active */
                qatomic_set(&n->ftl_w_in_sweep[s].active, false);
                in_sweep = false;
            }
            if (n->idle_backoff) {
                if (++idle_spins >= 256) {
                    idle_spins = MIN(idle_spins, 261u);
                    g_usleep(1u << (idle_spins - 256));
                }
            } else if (ps) {
                int64_t now = femu_io_now(n);

                if (!idle_since) {
                    idle_since = now;
                } else if (now - idle_since >= 50 * SCALE_US) {
                    uint32_t gen = qatomic_load_acquire(&ps->wake_gen);

                    qatomic_store_release(&ps->state, FEMU_POLL_ARMING);
                    smp_mb(); /* publish ARMING before rechecking ring */
                    if (qatomic_load_acquire(&ps->wake_gen) == gen &&
                        !qatomic_read(&n->ftl_stopping) &&
                        qatomic_read(&n->dataplane_started) &&
                        !qatomic_load_acquire(&n->ftl_copy_pause) &&
                        !qatomic_read(&n->test_ftl_hold) &&
                        (!ring || !femu_ring_count(ring))) {
                        qatomic_store_release(&ps->state, FEMU_POLL_PARKED);
                        femu_poll_wait(ps, gen, 0);
                    }
                    qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
                    idle_since = 0;
                }
            }
            continue;
        }

        idle_spins = 0;
        idle_since = 0;
        if (!in_sweep) {
            qatomic_set(&n->ftl_w_in_sweep[s].active, true);
            smp_mb(); /* publish active before rechecking pause state */
            if (!qatomic_read(&n->dataplane_started) ||
                qatomic_load_acquire(&n->ftl_copy_pause) ||
                qatomic_read(&n->test_ftl_hold)) {
                qatomic_set(&n->ftl_w_in_sweep[s].active, false);
                continue;
            }
            in_sweep = true;
        }

        count = femu_ring_dequeue(ring, batch, FEMU_FTL_DOMAIN_BURST);
        femu_ftl_run_domain_batch(n, batch, count);
        if (!amortize) {
            smp_mb(); /* publish work before clearing active */
            qatomic_set(&n->ftl_w_in_sweep[s].active, false);
            in_sweep = false;
        }
    }
    if (in_sweep) {
        smp_mb(); /* publish final work before exit */
        qatomic_set(&n->ftl_w_in_sweep[s].active, false);
    }
    rcu_unregister_thread();
    return NULL;
}

/*
 * The controller's FTL thread. It drains the rings the pollers feed and routes
 * each request to its namespace's backend. There is one of these per controller
 * rather than one per mode, so that a controller whose namespaces do not share a
 * mode still has a single reader per ring.
 */
static bool femu_ftl_rings_nonempty(FemuCtrl *n)
{
    if (n->to_ftl_w && n->to_ftl_w[0] && femu_ring_count(n->to_ftl_w[0])) {
        return true;
    }
    if (!n->to_ftl) {
        return false;
    }
    for (int i = 1; i <= n->nr_pollers; i++) {
        if (n->to_ftl[i] && femu_ring_count(n->to_ftl[i])) {
            return true;
        }
    }
    return false;
}

static bool femu_ftl_try_park(FemuCtrl *n, FemuPollSleep *ps,
                              uint32_t hold_req, bool has_bg)
{
    uint32_t gen = qatomic_load_acquire(&ps->wake_gen);
    uint32_t topo = qatomic_load_acquire(&ps->topo_gen);
    int64_t timeout_ns = has_bg ? SCALE_MS : 0;

    qatomic_store_release(&ps->state, FEMU_POLL_ARMING);
    if (unlikely(qatomic_read(&n->test_poll_arm_hold))) {
        while (qatomic_read(&n->test_poll_arm_hold) && !n->ftl_stopping &&
               n->dataplane_started) {
            g_usleep(100);
        }
    }
    smp_mb(); /* publish ARMING before rechecking rings and queries */
    if (qatomic_load_acquire(&ps->wake_gen) != gen ||
        qatomic_load_acquire(&ps->topo_gen) != topo ||
        n->ftl_stopping || !n->dataplane_started ||
        qatomic_read(&n->query_req) ||
        (n->zns_params.zns_refresh_media &&
         qatomic_read(&n->zns_refresh_pending)) ||
        qatomic_read(&n->stats_epoch) != n->stats_epoch_seen ||
        qatomic_read(&n->test_ftl_hold_req) != hold_req ||
        femu_ftl_rings_nonempty(n)) {
        qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
        qatomic_inc(&ps->aborted_arms);
        return false;
    }

    qatomic_store_release(&ps->state, FEMU_POLL_PARKED);
    femu_poll_wait(ps, gen, timeout_ns);
    qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
    return true;
}

static void *femu_ftl_thread(void *arg)
{
    FemuCtrl *n = (FemuCtrl *)arg;
    FemuPollSleep *ps = n->poll_adaptive ? n->ftl_sleep : NULL;
    /*
     * The FTL of an SR-IOV PF is shared with its VFs; every FTL thread of
     * the family serializes on the PF's lock (femu_ftl_execute()).
     */
    FemuCtrl *ftl_owner = n->sriov_is_vf ? n->sriov_pf : n;
    QemuMutex *ftl_lock = ftl_owner && ftl_owner->sriov_ftl_lock_init ?
                          &ftl_owner->sriov_ftl_lock : NULL;
    FemuReadWorker worker = { .n = n };
    FemuDomainWorker *dworkers = NULL;
    unsigned n_dworkers = 1;
    void *batch[FEMU_FTL_DOMAIN_BURST];
    bool busy;
    bool idle;
    uint32_t hold_req;
    uint32_t hold;
    bool stalled;
    uint32_t idle_spins = 0;
    int64_t idle_since = 0;
    int i;

    femu_place_worker(n, 0);
#ifdef CONFIG_LINUX
    if (ps) {
        prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0);
    }
#endif
    /* First enable or shutdown wakes us, even if it preceded this wait. */
    qemu_event_wait(&n->ftl_start);
    if (n->parallel_read_kib) {
        qemu_sem_init(&worker.start, 0);
        qemu_sem_init(&worker.done, 0);
        qemu_thread_create(&worker.thread, "femu-read", femu_read_worker,
                           &worker, QEMU_THREAD_JOINABLE);
    }
    n_dworkers = n->n_ftl_workers > 1 ? n->n_ftl_workers : 1;
    if (n_dworkers > 1) {
        dworkers = qemu_memalign(64, sizeof(FemuDomainWorker) *
                                     (n_dworkers - 1));
        memset(dworkers, 0, sizeof(FemuDomainWorker) * (n_dworkers - 1));
        for (unsigned s = 1; s < n_dworkers; s++) {
            FemuDomainWorker *dw = &dworkers[s - 1];
            g_autofree char *tname = g_strdup_printf("femu-ftl-w%u", s);

            dw->n = n;
            dw->slot = s;
            qemu_thread_create(&dw->thread, tname, femu_domain_worker_fn,
                               dw, QEMU_THREAD_JOINABLE);
        }
    }

    /* the log trace backend reads its file under RCU */
    rcu_register_thread();
    while (!n->ftl_stopping) {
        /*
         * Pair with nvme_pause_pollers(): publish that this pass is running,
         * then re-read the flag, so a caller that cleared it either sees this
         * pass and waits for it, or is seen here and the pass is skipped. An
         * admin command that frees queue state relies on that to know nothing
         * holds a request.
         */
        if (!n->dataplane_started) {
            n->ftl_in_sweep = false;
            if (ps) {
                uint32_t gen = qatomic_load_acquire(&ps->wake_gen);

                qatomic_store_release(&ps->state, FEMU_POLL_QUIESCED);
                smp_mb(); /* publish QUIESCED before rechecking dataplane */
                if (!n->dataplane_started && !n->ftl_stopping) {
                    femu_poll_wait(ps, gen, 0);
                }
                qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
                idle_since = 0;
            } else {
                usleep(100);
            }
            continue;
        }

        /* Service a state query between bursts. */
        if (unlikely(qatomic_read(&n->query_req))) {
            n->ftl_in_sweep = true;
            smp_mb();   /* publish the flag before re-reading the pause state */
            if (n->dataplane_started) {
                FemuQueryReq *q = qatomic_xchg(&n->query_req, NULL);

                if (q) {
                    if (n_dworkers > 1) {
                        femu_domain_pause_others(n);
                    }
                    if (ftl_owner->sriov_ftl_lock_init) {
                        qemu_mutex_lock(&ftl_owner->sriov_ftl_lock);
                    }
                    femu_query_service(n, q);
                    if (ftl_owner->sriov_ftl_lock_init) {
                        qemu_mutex_unlock(&ftl_owner->sriov_ftl_lock);
                    }
                    if (n_dworkers > 1) {
                        femu_domain_resume_others(n);
                    }
                }
            }
            n->ftl_in_sweep = false;
        }

        /*
         * A test holds the requests where they are; queries still run. The
         * request number goes back to the setter before the pass decides
         * with the hold read after it, so a hold is in place when the Set
         * returns.
         */
        hold_req = qatomic_load_acquire(&n->test_ftl_hold_req);
        hold = qatomic_read(&n->test_ftl_hold);
        if (unlikely(hold_req != qatomic_read(&n->test_ftl_hold_seen))) {
            qatomic_store_release(&n->test_ftl_hold_seen, hold_req);
        }
        if (unlikely(hold)) {
            usleep(100);
            continue;
        }

        busy = false;
        stalled = false;
        for (i = 1; i <= n->nr_pollers &&
             (n_dworkers <= 1 ||
              unlikely(qatomic_load_acquire(&n->ftl_copy_pending))); i++) {
            unsigned room, limit, count;
            bool post = false;

            if (!n->to_ftl[i] || !femu_ring_count(n->to_ftl[i])) {
                continue;
            }
            busy = true;

            /*
             * Publish the flag only around a nonempty burst.
             * Doing it once per pass would put a barrier in the idle spin,
             * which changes how this thread and the pollers interleave.
             */
            n->ftl_in_sweep = true;
            smp_mb();   /* publish the flag before re-reading the pause state */
            if (!n->dataplane_started) {
                n->ftl_in_sweep = false;
                break;
            }
            /*
             * x-ftl-hold changed since this pass read it: take no more
             * requests, so none admitted after a restored hold runs.
             */
            if (unlikely(qatomic_read(&n->test_ftl_hold_req) != hold_req)) {
                n->ftl_in_sweep = false;
                break;
            }

            /*
             * events_file cfs or power-loss: a parked command ends the
             * FTL work, so no later command changes the media after it.
             */
            if (unlikely(n->fsched) && qatomic_load_acquire(&n->fs_parked)) {
                n->ftl_in_sweep = false;
                break;
            }

            /*
             * Take a request only when the ring to the poller has room,
             * so this thread never holds one across a pause. A ring that
             * is full leaves the request on to_ftl[i], where the queue
             * drain, Cancel and a pause find it.
             */
            /* a fused pair returns two requests (nvme-fused.c) */
            room = femu_ftl_ring_room(n, i, n->fused_cw ? 2 : 1);
            if (unlikely(!room)) {
                stalled = true;
                n->ftl_in_sweep = false;
                continue;
            }

            /*
             * A park or power cut must never strand a prefetched command.
             * A fused command needs the next slot for its second completion.
             */
            limit = n->fsched || n->power_loss || n->fused_cw ? 1 :
                    MIN(room, n_dworkers > 1 ?
                              (unsigned)FEMU_FTL_DOMAIN_BURST :
                              (unsigned)FEMU_FTL_BURST);
            count = femu_ring_dequeue(n->to_ftl[i], batch, limit);
            trace_femu_ftl_burst(i, count);
            if (unlikely(!count)) {
                n->ftl_in_sweep = false;
                continue;
            }

            /*
             * Command lines of events_file see each command once. A fused
             * pair never matches: its Compare is outside the matchable set,
             * and its Write (req->fused) never comes here, so no action
             * splits the atomic unit the host asked for.
             */
            if (unlikely(n->fsched)) {
                int st = femu_fsched_step(n, batch[0]);

                /* a cfs or power-loss holds it, unrun, until a reclaim */
                if (unlikely(st == FEMU_FS_STEP_PARK)) {
                    n->ftl_in_sweep = false;
                    break;
                }
                post = st == FEMU_FS_STEP_POST;
            }
            for (unsigned j = 0; j < count; j++) {
                NvmeRequest *req = batch[j];
                NvmeRequest *pair;

                if (unlikely(n->parallel_read_kib) && j + 1 < count) {
                    unsigned taken = femu_read_burst(&worker, i, batch + j,
                                                     count - j);

                    if (taken) {
                        j += taken - 1;
                        continue;
                    }
                }
                if (unlikely(n_dworkers > 1 &&
                             (req->cmd.opcode == NVME_CMD_COPY ||
                              req->ftl_multi_shard))) {
                    femu_domain_pause_others(n);
                    pair = femu_ftl_execute(n, i, req, post);
                    femu_domain_resume_others(n);
                } else {
                    pair = femu_ftl_execute(n, i, req, post);
                }
                if (unlikely(n_dworkers > 1)) {
                    qatomic_dec(&n->ftl_copy_pending);
                }

                if (unlikely(pair)) {
                    assert(count == 1);
                    batch[count++] = pair;
                    break;
                }
            }
            femu_ftl_return(n, i, batch, count);
            n->ftl_in_sweep = false;
        }
        /* Drain domain worker 0's lock-free ring when ftl_workers > 1. */
        if (n_dworkers > 1 && n->to_ftl_w && n->to_ftl_w[0] &&
            femu_ring_count(n->to_ftl_w[0])) {
            unsigned count;

            busy = true;
            n->ftl_in_sweep = true;
            smp_mb(); /* publish the flag before re-reading the pause state */
            if (n->dataplane_started &&
                qatomic_read(&n->test_ftl_hold_req) == hold_req) {
                count = femu_ring_dequeue(n->to_ftl_w[0], batch,
                                          FEMU_FTL_DOMAIN_BURST);
                femu_ftl_run_domain_batch(n, batch, count);
            }
            n->ftl_in_sweep = false;
        }
        /* A timer can request a refresh even without guest I/O. */
        if (unlikely(n->zns_params.zns_refresh_media &&
                     qatomic_read(&n->zns_refresh_pending))) {
            n->ftl_in_sweep = true;
            smp_mb(); /* publish the sweep before checking for a pause */
            if (n->dataplane_started) {
                if (ftl_owner->sriov_ftl_lock_init) {
                    qemu_mutex_lock(&ftl_owner->sriov_ftl_lock);
                }
                zns_refresh_service(n);
                if (ftl_owner->sriov_ftl_lock_init) {
                    qemu_mutex_unlock(&ftl_owner->sriov_ftl_lock);
                }
                busy = true;
            }
            n->ftl_in_sweep = false;
        }
        /* a full ring waits for the poller: do not spin on it */
        if (unlikely(stalled)) {
            usleep(100);
        }

        /*
         * No request this pass: the pSLC tier may fold, and idle
         * collection and the plm preparation may run, in the idle time.
         */
        idle = unlikely(n->tier_idle || n->gc_idle || n->buffer_bg ||
                        n->oneshot_idle || n->tier_upkeep ||
                        n->durable_at_done || n->plm) &&
               !busy;
        /* a parked cfs or power-loss command freezes the media too */
        if (unlikely(idle && n->fsched) &&
            qatomic_load_acquire(&n->fs_parked)) {
            idle = false;
        }
        if (idle) {
            if (ftl_lock) {
                qemu_mutex_lock(ftl_lock);
            }
            if (n->tier_upkeep) {
                bb_tier_upkeep(n);
            }
            if (n->bb_params.coordinated_idle && n->gc_idle) {
                bb_coordinated_idle(n);
            } else {
                if (n->tier_idle) {
                    bb_tier_idle(n);
                }
                if (n->gc_idle) {
                    bb_gc_idle(n);
                }
            }
            /* after idle collection: the two share gc_idle_fence */
            if (n->plm) {
                bb_plm_idle(n);
            }
            if ((n->buffer_bg || n->durable_at_done || n->oneshot_idle) &&
                !(n->bb_params.coordinated_idle && n->gc_idle)) {
                bb_buffer_idle(n);
            }
            if (ftl_lock) {
                qemu_mutex_unlock(ftl_lock);
            }
        }

        /* the query-stats copies of the counters this pass changed */
        if (busy || idle || n->stats_dirty ||
            qatomic_read(&n->stats_epoch) != n->stats_epoch_seen) {
            if (ftl_lock) {
                qemu_mutex_lock(ftl_lock);
            }
            femu_stats_tick(n, busy, idle);
            if (ftl_lock) {
                qemu_mutex_unlock(ftl_lock);
            }
        }
        if (n->idle_backoff) {
            if (busy || stalled || n->fsched || !n->dataplane_started) {
                idle_spins = 0;
            } else if (++idle_spins >= 256) {
                idle_spins = MIN(idle_spins, 261u);
                g_usleep(1u << (idle_spins - 256));
            }
        }
        if (ps) {
            if (busy || stalled || !n->dataplane_started) {
                idle_since = 0;
            } else {
                int64_t now = femu_io_now(n);

                if (!idle_since) {
                    idle_since = now;
                } else if (now - idle_since >= 50 * SCALE_US) {
                    bool has_bg = n->tier_idle || n->gc_idle ||
                                  n->buffer_bg || n->oneshot_idle ||
                                  n->tier_upkeep ||
                                  n->durable_at_done || n->plm;

                    if (femu_ftl_try_park(n, ps, hold_req, has_bg)) {
                        idle_since = 0;
                    }
                }
            }
        }
    }

    if (dworkers) {
        femu_wake_ftl(n, true);
        for (unsigned s = 1; s < n_dworkers; s++) {
            qemu_thread_join(&dworkers[s - 1].thread);
        }
        qemu_vfree(dworkers);
    }
    if (n->parallel_read_kib) {
        worker.count = 0;
        qemu_sem_post(&worker.start);
        qemu_thread_join(&worker.thread);
        qemu_sem_destroy(&worker.done);
        qemu_sem_destroy(&worker.start);
    }
    rcu_unregister_thread();
    return NULL;
}

/* true when some namespace needs the controller's FTL thread running */
static bool femu_needs_ftl_thread(FemuCtrl *n)
{
    int i;

    /*
     * A VF is realized inside its PF's realize, before the PF's namespaces
     * are allocated, so the namespace walk below finds none. The VF runs on
     * the PF's medium; decide from the mode it took from the PF. Without an
     * FTL thread its pollers drain the FTL ring themselves, and every VF
     * command completes with no media time at all.
     */
    if (n->sriov_is_vf) {
        return n->femu_mode == FEMU_BBSSD_MODE ||
               n->femu_mode == FEMU_ZNSSD_MODE ||
               n->femu_mode == FEMU_CSD_MODE;
    }
    if (nvme_ns_shared(n) && BBSSD(n)) {
        return true;
    }
    for (i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (ns->allocated && (NS_BBSSD(ns) || NS_ZNSSD(ns) || NS_CSD(ns))) {
            return true;
        }
    }

    return false;
}

/*
 * The handler table of a mode. Open-Channel 1.2 and 2.0 share femu_mode and
 * differ by lver. A mode with no table gets none, and its copies stay empty.
 */
static const FemuExtCtrlOps *femu_ext_ops_table(uint8_t mode, uint8_t lver)
{
    switch (mode) {
    case FEMU_OCSSD_MODE:
        return lver == OCSSD12 ? &femu_ocssd12_ext_ops :
               lver == OCSSD20 ? &femu_ocssd20_ext_ops : NULL;
    case FEMU_NOSSD_MODE:
        return &femu_nossd_ext_ops;
    case FEMU_BBSSD_MODE:
        return &femu_bbssd_ext_ops;
    case FEMU_ZNSSD_MODE:
        return &femu_zns_ext_ops;
    case FEMU_CSD_MODE:
        return &femu_csd_ext_ops;
    case FEMU_KVSSD_MODE:
        return &femu_kvssd_ext_ops;
    default:
        return NULL;
    }
}

/*
 * A table that breaks the rules of femu-ext-ops.h is a bug in its mode, so
 * each lookup checks the tables and stops QEMU on a broken one.
 */
static const FemuExtCtrlOps *femu_ext_ops_lookup(uint8_t mode, uint8_t lver)
{
    static const FemuExtCtrlOps *const all[] = {
        &femu_ocssd12_ext_ops, &femu_ocssd20_ext_ops, &femu_nossd_ext_ops,
        &femu_bbssd_ext_ops, &femu_zns_ext_ops, &femu_csd_ext_ops,
        &femu_kvssd_ext_ops,
    };
    const FemuExtCtrlOps *ops = femu_ext_ops_table(mode, lver);
    const char *why = NULL;

    for (size_t i = 0; i < ARRAY_SIZE(all); i++) {
        if (!femu_ext_ops_check(all[i], &why)) {
            error_report("femu: mode table %s: %s",
                         all[i]->name ? all[i]->name : "?", why);
            abort();
        }
    }
    if (!femu_ext_ops_check_set(all, ARRAY_SIZE(all), &why)) {
        error_report("femu: mode tables: %s", why);
        abort();
    }
    return ops;
}

static FemuExtCtrlOps femu_ext_ops_copy(uint8_t mode, uint8_t lver)
{
    const FemuExtCtrlOps *ops = femu_ext_ops_lookup(mode, lver);

    return ops ? *ops : (FemuExtCtrlOps) { 0 };
}

/* The controller's copy, for the admin and start-up paths. */
static void nvme_register_extensions(FemuCtrl *n)
{
    n->ext_ops = femu_ext_ops_copy(n->femu_mode, n->lver);
    if (OCSSD(n) && n->lver == OCSSD20) {
        n->ext_ops.state = oc20_ctrl_state_new();
    }
}

/*
 * Select the handler table for one namespace: a copy of its own mode's
 * table, so I/O dispatches on the namespace, not the controller.
 *
 * The state slot holds a per-namespace object and is left empty for the
 * namespace's own init to fill. Copying it gave the second namespace of a mode
 * the first one's before its init ran, and an init that reads a filled slot as
 * already done then left the two sharing one object -- for the key-value mode
 * one key space and one value store behind two namespaces, so a key stored on
 * either overwrote the other's.
 */
static void nvme_register_extensions_ns(FemuCtrl *n, NvmeNamespace *ns)
{
    ns->ext_ops = femu_ext_ops_copy(ns->femu_mode, n->lver);
}

/* NULL selects every allocated slot. Publish capacity once per command. */
void nvme_ns_destroy(FemuCtrl *n, NvmeNamespace *ns)
{
    FemuCtrl *storage = nvme_ns_shared(n) ? n->subsys->storage : n;
    uint32_t first = ns ? ns->id : 1;
    uint32_t last = ns ? ns->id : n->namespace_limit;

    for (uint32_t id = first; id <= last; id++) {
        NvmeNamespace *slot = nvme_ns_allocated(n, id);

        if (slot) {
            femu_lsi_ns_gone(n, slot);
            nvme_ns_release(storage, slot);
        }
    }
    femu_lsi_topology();
    nvme_set_ctrl_capacity(storage);
}

static int nvme_extent_cmp(const void *a, const void *b)
{
    const NvmeNamespace *left = *(NvmeNamespace *const *)a;
    const NvmeNamespace *right = *(NvmeNamespace *const *)b;

    return (left->backend_offset > right->backend_offset) -
           (left->backend_offset < right->backend_offset);
}

/*
 * First fit in backend order. NSID reuse can put a later extent in an
 * earlier slot, so sort the live pointers only when that order changed.
 */
static bool nvme_ns_find_extent(FemuCtrl *n, uint64_t length, uint64_t *offset)
{
    NvmeNamespace *live[NVME_MAX_NUM_NAMESPACES];
    uint64_t start = 0;
    uint32_t count = 0;
    bool ordered = true;

    assert(n->namespace_limit <= ARRAY_SIZE(live));
    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (!ns->allocated) {
            continue;
        }
        if (count && live[count - 1]->backend_offset > ns->backend_offset) {
            ordered = false;
        }
        live[count++] = ns;
    }
    if (!ordered) {
        qsort(live, count, sizeof(*live), nvme_extent_cmp);
    }
    for (uint32_t i = 0; i < count; i++) {
        NvmeNamespace *ns = live[i];

        if (ns->backend_offset - start >= length) {
            break;
        }
        start = ns->backend_offset + ns->extent_size;
    }
    if (length > n->namespace_pool_size - start) {
        return false;
    }
    *offset = start;
    return true;
}

int nvme_ns_create(FemuCtrl *n, uint32_t nsid, uint64_t nsze, uint8_t flbas,
                   uint8_t mode, bool attached, Error **errp)
{
    NvmeNamespace *ns;
    NvmeIdNs id_ns = { 0 };
    uint64_t bytes;
    uint64_t unit = 4096;
    uint64_t length;
    uint64_t offset;
    uint8_t ds;
    uint32_t i;

    if (nvme_ns_shared(n) && n->subsys->storage) {
        n = n->subsys->storage;
    }
    if (!nsid || nsid > n->namespace_limit || nvme_ns_allocated(n, nsid)) {
        error_setg(errp, "namespace slot is unavailable");
        return -1;
    }
    if ((mode != FEMU_NOSSD_MODE && mode != FEMU_BBSSD_MODE) ||
        (n->subsys && n->subsys->endgrp.fdp.enabled) || n->dps ||
        (mode == FEMU_BBSSD_MODE && !nvme_ns_shared(n) &&
         !n->ftl_thread_running)) {
        error_setg(errp, "namespace lifecycle is unsupported for this mode");
        return -1;
    }
    for (i = 0; i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated && n->namespaces[i].femu_mode != mode) {
            error_setg(errp, "namespace lifecycle requires a homogeneous mode");
            return -1;
        }
    }
    nvme_ns_init_identify(n, &id_ns);
    if ((flbas & 0xe0) || NVME_ID_NS_FLBAS_INDEX(flbas) > id_ns.nlbaf ||
        !nsze) {
        error_setg(errp, "invalid namespace format or size");
        return -1;
    }
    ds = id_ns.lbaf[NVME_ID_NS_FLBAS_INDEX(flbas)].lbads;
    if (ds >= 64 || nsze > (UINT64_MAX >> ds)) {
        error_setg(errp, "namespace size overflows");
        return -1;
    }
    bytes = nsze << ds;
    if (mode == FEMU_BBSSD_MODE) {
        unit = (uint64_t)n->bb_params.secs_per_pg * n->bb_params.secsz;
    }
    if (!unit || bytes > UINT64_MAX - (unit - 1)) {
        error_setg(errp, "namespace extent overflows");
        return -1;
    }
    length = DIV_ROUND_UP(bytes, unit) * unit;
    if (!nvme_ns_find_extent(n, length, &offset)) {
        error_setg(errp, "insufficient namespace capacity");
        return -ENOSPC;
    }
    ns = &n->namespaces[nsid - 1];
    ns->ctrl = n;
    ns->id = nsid;
    ns->size = bytes;
    ns->extent_size = length;
    ns->backend_offset = offset;
    ns->femu_mode = mode;
    ns->csi = NVME_CSI_NVM;
    ns->id_ns = id_ns;
    ns->id_ns.flbas = flbas;
    if (nvme_init_namespace(n, ns, errp)) {
        goto fail;
    }
    nvme_register_extensions_ns(n, ns);
    if (ns->ext_ops.init) {
        Error *local_err = NULL;

        ns->ext_ops.init(n, ns, &local_err);
        if (local_err) {
            error_propagate(errp, local_err);
            goto fail;
        }
    }
    if (qtest_enabled() && n->test_ns_fail) {
        n->test_ns_fail = false;
        error_setg(errp, "injected namespace initialization failure");
        goto fail;
    }
    backend_mark_ckpt_dirty(n->mbe, offset, length);
    backend_zero_range(n->mbe, offset, length, true);
    if (nvme_ns_mgmt_supported(n)) {
        stq_le_p(ns->id_ns.nvmcap, length);
    }
    ns->creation_generation = ++n->ns_creation_generation;
    ns->attached = attached;
    if (attached && nvme_ns_shared(n)) {
        set_bit(nsid - 1, n->attached_ns);
    }
    if (n->reservations) {
        ns->id_ns.rescap = NVME_RESCAP_ALL;
    }
    nvme_ana_ns(n, ns);
    ns->nde = true;
    ns->allocated = true;
    ns->lsi_inc = femu_lsi_incarnation();
    nvme_set_ctrl_capacity(n);
    return 0;

fail:
    nvme_ns_release(n, ns);
    return -1;
}

const FemuCxlNvmeOps *femu_cxl_nvme_ops;

/*
 * The linked medium supplies the FTL and its geometry, so only a plain
 * single-namespace bbssd controller can front it.
 */
static bool femu_cxl_link_check(FemuCtrl *n, Error **errp)
{
    const char *why = NULL;

    if (!femu_cxl_nvme_ops) {
        why = "a build with the CXL SSD";
    } else if (!BBSSD(n)) {
        why = "femu_mode=1";
    } else if (n->num_namespaces != 1 || n->namespace_modes ||
               n->namespace_sizes) {
        why = "a single bbssd namespace";
    } else if (n->ns_mgmt || n->subsys) {
        why = "no namespace management or subsystem";
    } else if (n->streams || n->power_loss || n->bb_params.buffer_size ||
               n->op_pcent) {
        why = "no streams, power_loss, buffer_size or op_pcent";
    } else if (n->meta || n->pi || n->dps) {
        why = "no metadata or protection information";
    }
    if (why) {
        error_setg(errp, "cxl_ssd requires %s", why);
        return false;
    }
    return true;
}

/*
 * Give back what realize has taken. QEMU does not call the exit callback for a
 * device that never realized, and a device_add that fails validation is an
 * ordinary outcome -- the monitor reports it and the user tries again -- so a
 * rejected configuration otherwise kept its whole memory backend, pinned.
 */
static void femu_realize_undo(FemuCtrl *n)
{
    femu_migrate_exit(n);
    femu_sriov_exit_pf(n);
    if (n->sriov_is_vf) {
        femu_sriov_detach_vf(n);
    }
    femu_fabric_leave(n);
    /* a device that never came up keeps the file it was given */
    femu_persist_abort(n);
    femu_iotrace_abort(n);
    femu_events_cancel(n);
    femu_events_free(n);
    femu_lsi_exit(n);
    g_clear_pointer(&n->die_slow_pct, g_free);
    g_clear_pointer(&n->fw_core_avail, g_free);
    /* the AER log, if nvme_init_pci() got that far; exit frees it again */
    pcie_aer_exit(&n->parent_obj);
    n->parent_obj.exp.aer_log.log = NULL;
    /*
     * Namespaces that did come up own an FTL and its channel tree, which is
     * the largest allocation here. Every mode's exit tests the state it frees
     * before touching it, so running them over a controller that got part way
     * is safe, and it has to happen before the namespace array goes.
     */
    if (n->cxl_dev && femu_cxl_nvme_ops) {
        femu_cxl_nvme_ops->detach(n);
    }
    nvme_resv_exit(n);
    g_clear_pointer(&n->san_timer, timer_free);
    g_clear_pointer(&n->ready_timer, timer_free);
    g_clear_pointer(&n->shut_timer, timer_free);
    g_clear_pointer(&n->durable_timer, timer_free);
    g_clear_pointer(&n->vwc_timer, timer_free);
    g_clear_pointer(&n->plm_st.hold_timer, timer_free);
    g_clear_pointer(&n->plp_timer, timer_free);
    femu_opal_stop(n);
    femu_spdm_exit(n);
    femu_mi_exit(n);
    if (!n->shared_storage) {
        femu_exit_extensions(n);
    }
    femu_plugin_unload(n->policy_plugin_inst);
    n->policy_plugin_inst = NULL;

    femu_cancel_exit(n);
    if (n->aer_bh) {
        qemu_bh_delete(n->aer_bh);
        n->aer_bh = NULL;
        qemu_mutex_destroy(&n->aer_lock);
        qemu_mutex_destroy(&n->streams_lock);
        qemu_mutex_destroy(&n->nvme_mig_lock);
    }
    g_free(n->features.int_vector_config);
    n->features.int_vector_config = NULL;
    g_free(n->features.ic_vec);
    n->features.ic_vec = NULL;
    /* the CMB region owns the buffer and goes with the device */
    n->cmbuf = NULL;
    if (!n->shared_storage) {
        femu_free_namespace_bitmaps(n);
    }
    /* after the FTL and the namespaces, which write the same fields */
    if (n->subsys) {
        femu_fdp_snap_restore(n);
        femu_subsys_unregister_ctrl(n->subsys, n);
    }
    g_free(n->aer_held);
    n->aer_held = NULL;
    g_free(n->elpes);
    n->elpes = NULL;
    g_free(n->tel_host_da4);
    n->tel_host_da4 = NULL;
    g_free(n->tel_ctrl_da4);
    n->tel_ctrl_da4 = NULL;
    if (!n->shared_storage) {
        g_free(n->namespaces);
    }
    n->namespaces = NULL;
    g_free(n->cq);
    n->cq = NULL;
    g_free(n->sq);
    n->sq = NULL;
    if (!n->shared_storage && !n->cxl_dev) {
        free_dram_backend(n->mbe);
    } else if (n->cxl_dev) {
        backend_free_range_locks(n->mbe);
    }
    n->mbe = NULL;

    /*
     * QEMU frees only the config space of a device whose realize failed, and
     * the interrupt table regions MSI-X adds under its exclusive bar each hold
     * a reference on the controller they belong to. Left in place, a refused
     * device_add never reached finalize at all, so the whole object leaked,
     * not only the tables.
     */
    if (msix_present(&n->parent_obj)) {
        if (n->sriov_is_vf) {
            msix_uninit(&n->parent_obj, &n->bar0, &n->bar0);
        } else {
            msix_uninit_exclusive_bar(&n->parent_obj);
        }
    }
}

/*
 * Properties that nothing reads. They stay accepted so old command lines
 * still start, but a value other than the default changes nothing, and the
 * user should hear that once rather than trust it.
 */
static const struct {
    const char *name;
    const char *instead;
} femu_ignored_props[] = {
    { "ms", "meta sets the metadata size" },
    { "ms_max", NULL },
    { "dlfeat", NULL },
    { "nr_thread", NULL },
    { "time_slice", NULL },
    { "context_switch_time", NULL },
};

static void femu_warn_ignored_props(FemuCtrl *n)
{
    Object *obj = OBJECT(n);

    for (int i = 0; i < ARRAY_SIZE(femu_ignored_props); i++) {
        const char *name = femu_ignored_props[i].name;
        const char *instead = femu_ignored_props[i].instead;
        if (n->csd_params.preempt &&
            (!strcmp(name, "time_slice") ||
             !strcmp(name, "context_switch_time"))) {
            continue;
        }
        ObjectProperty *op = object_property_find(obj, name);
        QObject *val = object_property_get_qobject(obj, name, &error_abort);
        QString *str = qobject_to(QString, val);
        bool set;

        /* A string property has no default; unset reads back as "". */
        if (op->defval) {
            set = !qobject_is_equal(val, op->defval);
        } else {
            set = str && *qstring_get_str(str);
        }
        qobject_unref(val);
        if (set) {
            warn_report("femu: %s has no effect and is accepted only for "
                        "compatibility%s%s", name,
                        instead ? "; " : "", instead ? instead : "");
        }
    }
}

/*
 * Multi-plane program and read run only in the bbssd datapath (bbssd and CSD,
 * not FDP) with more than one plane per LUN, and the busy times only inside
 * such a command. Refuse a negative busy time, and say when a setting
 * changes nothing rather than let it look as if it changed the timing.
 */
static bool femu_check_multiplane_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    bool fdp = n->subsys && n->subsys->params.fdp.enabled;
    bool supported = (BBSSD(n) || CSD(n)) && !fdp && bp->pls_per_lun > 1;
    const struct {
        const char *name;
        int value;
    } set[] = {
        { "mp_program", bp->mp_program },
        { "mp_read", bp->mp_read },
        { "plane_first", bp->plane_first },
        { "tplpbsy", bp->tplpbsy },
        { "tplrbsy", bp->tplrbsy },
    };
    int i;

    if (bp->tplpbsy < 0 || bp->tplrbsy < 0) {
        error_setg(errp, "femu: %s must not be negative",
                   bp->tplpbsy < 0 ? "tplpbsy" : "tplrbsy");
        return false;
    }
    if (!supported) {
        for (i = 0; i < ARRAY_SIZE(set); i++) {
            if (set[i].value) {
                warn_report("femu: %s has no effect; multi-plane program and "
                            "read need bbssd or CSD without FDP and "
                            "pls_per_lun > 1", set[i].name);
            }
        }
        return true;
    }
    if (bp->tplpbsy && !bp->mp_program) {
        warn_report("femu: tplpbsy has no effect unless mp_program is set");
    }
    if (bp->tplrbsy && !bp->mp_read) {
        warn_report("femu: tplrbsy has no effect unless mp_read is set");
    }
    return true;
}

/* bytes the largest LBA format holds; formats run from 512 bytes up */
static unsigned femu_max_lbads(FemuCtrl *n)
{
    return BDRV_SECTOR_BITS + MAX(n->nlbaf, 1) - 1;
}

/*
 * Copy limits. With end-of-life admission a Copy may write no more than one
 * Write may, at any LBA format, since its cost is charged before its source
 * ranges are read.
 */
uint32_t femu_copy_mcl(FemuCtrl *n)
{
    uint64_t mdts;

    if (!n->eol_admit) {
        return FEMU_COPY_MCL;
    }
    /* realize bounded the exponent before it set eol_admit */
    mdts = 1ULL << (12 + n->mpsmin + n->mdts);
    return MAX(MIN(mdts >> femu_max_lbads(n), FEMU_COPY_MCL), 1);
}

uint16_t femu_copy_mssrl(FemuCtrl *n)
{
    return MIN(FEMU_COPY_MSSRL, femu_copy_mcl(n));
}

/*
 * The most bytes one write-class command may program under end-of-life
 * admission: MDTS bounds Write, WZSL (set to MDTS) bounds Write Zeroes, and
 * MCL in the largest LBA format bounds Copy.
 */
uint64_t femu_eol_max_bytes(FemuCtrl *n)
{
    uint64_t mdts = 1ULL << (12 + n->mpsmin + n->mdts);

    return MAX(mdts, (uint64_t)femu_copy_mcl(n) << femu_max_lbads(n));
}

/*
 * Read-only end of life holds back erased space for every write in flight,
 * so one write needs a bound. The rings take every request of the queues
 * (nvme_ring_slots()), and the admission word counts up to 2^31 requests,
 * so the queue count and size need no bound. @who names the property that
 * asks for the end of life.
 */
static bool femu_check_eol_bounds(FemuCtrl *n, const char *who, Error **errp)
{
    if (!n->mdts || 12 + n->mpsmin + n->mdts >= 48) {
        error_setg(errp, "femu: %s needs mdts 1 to %d", who,
                   47 - 12 - n->mpsmin);
        return false;
    }
    n->eol_admit = true;
    return true;
}

/*
 * Block wear-out and wear levelling run only in the plain line FTL of one
 * bbssd or CSD namespace, and block wear-out also in the reclaim units of
 * FDP. Each refused setting has its own write path or allocator that the
 * wear model does not cover yet.
 */
static bool femu_check_wear_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *map = bp->mapping_scheme;
    const char *why = NULL;
    bool fdp = n->subsys && n->subsys->params.fdp.enabled;

    if (!n->blk_pe_limit) {
        if (n->spare_lines) {
            error_setg(errp, "femu: spare_lines needs blk_pe_limit");
            return false;
        }
        if (n->blk_early_ppm || n->erase_fail_ppm) {
            error_setg(errp, "femu: %s needs blk_pe_limit",
                       n->blk_early_ppm ? "blk_early_ppm" : "erase_fail_ppm");
            return false;
        }
        if (n->blk_pe_spread || n->blk_pe_seed) {
            warn_report("femu: blk_pe_spread and blk_pe_seed have no effect "
                        "unless blk_pe_limit is set");
        }
        if (!bp->wl_spread && !bp->gc_pace) {
            return true;
        }
    } else if (n->spare_lines >= (uint32_t)MAX(bp->blks_per_pl, 0)) {
        error_setg(errp, "femu: spare_lines (%u) must be below blks_per_pl "
                   "(%d)", n->spare_lines, bp->blks_per_pl);
        return false;
    }
    if (n->blk_pe_spread > 90) {
        error_setg(errp, "femu: blk_pe_spread must be 0 to 90, got %u",
                   n->blk_pe_spread);
        return false;
    }
    if (n->blk_early_ppm > 1000000 || n->erase_fail_ppm > 1000000) {
        error_setg(errp, "femu: blk_early_ppm and erase_fail_ppm must be at "
                   "most 1000000");
        return false;
    }
    if (n->blk_early_ppm && !n->blk_early_pe) {
        error_setg(errp, "femu: blk_early_ppm needs blk_early_pe of 1 or more");
        return false;
    }
    if (n->blk_early_pe && !n->blk_early_ppm) {
        warn_report("femu: blk_early_pe has no effect unless blk_early_ppm "
                    "is set");
    }
    /*
     * A failed block must leave service: with no spare left, only the
     * read-only end of life retires it whatever room is left. FDP retires
     * reclaim units on a path this model does not cover yet.
     */
    if (n->erase_fail_ppm && !n->eol_read_only) {
        error_setg(errp, "femu: erase_fail_ppm needs eol_read_only=on");
        return false;
    }
    if (n->erase_fail_ppm && fdp) {
        error_setg(errp, "femu: erase_fail_ppm is not supported with FDP");
        return false;
    }
    if (!BBSSD(n) && !CSD(n)) {
        why = "a mode other than bbssd or CSD";
    } else if (fdp && (bp->wl_spread || bp->gc_pace)) {
        /* levelling and pacing move lines, and FDP has no line pointer */
        error_setg(errp, "femu: %s is not supported with FDP",
                   bp->wl_spread ? "wl_spread" : "gc_pace");
        return false;
    } else if (n->cxl_dev) {
        why = "cxl_ssd";
    } else if (bp->buffer_size > 0) {
        /* power_loss needs a buffer, so this refuses it too */
        why = "buffer_size";
    } else if (n->streams) {
        why = "Streams";
    } else if (bp->hot_cold_sep) {
        why = "hot_cold_sep";
    } else if (map && *map && strcmp(map, "page") && strcmp(map, "dftl")) {
        why = "a mapping other than page or dftl";
    } else if (bp->pls_per_lun > 1 && !fdp) {
        /* a spare swap moves one plane's block; FDP has no spare lines */
        why = "pls_per_lun > 1";
    } else if ((n->num_namespaces > 1 && !fdp) || n->namespace_modes) {
        /* FDP namespaces share one FTL, which counts them all */
        why = "more than one namespace";
    } else if (nvme_ns_shared(n) || n->ns_mgmt) {
        why = "namespace management or shared namespaces";
    } else if (n->nand_bad_blocks) {
        why = "nand_bad_blocks";
    }
    if (why) {
        error_setg(errp, "femu: %s is not supported with %s",
                   n->blk_pe_limit ? "blk_pe_limit" :
                   bp->wl_spread ? "wl_spread" : "gc_pace", why);
        return false;
    }
    /*
     * Under FDP a worn-out block retires its reclaim unit. A spare block
     * would change a unit's blocks, and the whole-device trim erases every
     * block outside the wear check.
     */
    if (fdp && n->blk_pe_limit) {
        if (n->spare_lines) {
            why = "spare_lines";
        } else if (bp->fdp_trim_erase_all) {
            why = "fdp_trim_erase_all";
        }
        if (why) {
            error_setg(errp, "femu: %s is not supported with FDP and "
                       "blk_pe_limit", why);
            return false;
        }
    }
    if (!n->blk_pe_limit || !n->eol_read_only) {
        return true;
    }
    return femu_check_eol_bounds(n, "eol_read_only", errp);
}

/*
 * rain_read_only: a die failure past the spare ends the life of the media.
 * It takes the end-of-life admission, so it refuses what that refuses
 * outside the wear model: the buffer and IU writes program pages the
 * admission does not count.
 */
static bool femu_check_rain_ro_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *why = NULL;

    if (bp->rain_loss && (!bp->rain_read_only || !BBSSD(n))) {
        error_setg(errp, "femu: rain_loss needs rain_read_only and bbssd");
        return false;
    }
    if (bp->rain_loss && n->persist_file) {
        /* the file keeps no lost map, so a loss would read as a WU */
        error_setg(errp, "femu: rain_loss is not supported with persist_file");
        return false;
    }
    if (!bp->rain_read_only) {
        return true;
    }
    if (bp->rain_parity != 1 || !n->eol_read_only) {
        error_setg(errp, "femu: rain_read_only needs rain_parity=1 and "
                   "eol_read_only=on");
        return false;
    }
    if (!BBSSD(n) && !CSD(n)) {
        why = "a mode other than bbssd or CSD";
    } else if (n->cxl_dev) {
        /* the linked device made the FTL, without the reserve */
        why = "cxl_ssd";
    } else if (bp->buffer_size > 0) {
        /* power_loss needs a buffer, so this refuses it too */
        why = "buffer_size";
    } else if (bp->iu_pages > 1) {
        why = "iu_pages above 1";
    } else if (n->nand_bad_blocks) {
        why = "nand_bad_blocks";
    } else if (n->num_namespaces > 1 || n->namespace_modes ||
               nvme_ns_shared(n) || n->ns_mgmt) {
        why = "more than one namespace";
    }
    if (why) {
        error_setg(errp, "femu: rain_read_only is not supported with %s", why);
        return false;
    }
    return femu_check_eol_bounds(n, "rain_read_only", errp);
}

/*
 * Program disturb adds ECC tiers to reads in the FTL this controller builds.
 * A term needs the ECC step to cost anything, and the age term needs the age
 * step. A cxl_ssd link or a shared namespace uses an FTL another device made,
 * with that device's settings, so the terms are refused there. The namespace
 * modes are checked in nvme_init_namespaces().
 */
static bool femu_check_pd_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    int wls;

    if (!femu_pd_on(n)) {
        return true;
    }
    if (bp->pd_edge_wls < 0 || bp->pd_edge_tiers < 0 || bp->pd_open_tiers < 0) {
        error_setg(errp, "femu: pd_edge_wls, pd_edge_tiers and pd_open_tiers "
                   "must not be negative");
        return false;
    }
    if (bp->pd_open_read_limit < 0 || bp->pd_open_close_sec < 0) {
        error_setg(errp, "femu: pd_open_read_limit and pd_open_close_sec "
                   "must not be negative");
        return false;
    }
    if (bp->read_reclaim_limit > 0 &&
        bp->pd_open_read_limit > bp->read_reclaim_limit) {
        error_setg(errp, "femu: pd_open_read_limit must not be above "
                   "read_reclaim_limit");
        return false;
    }
    /* a log-block scheme keeps state of its own on the LOG pointer's line */
    if (femu_pd_actions_on(n) && bp->mapping_scheme &&
        femu_mapping_name_uses_log_class(bp->mapping_scheme)) {
        error_setg(errp, "femu: pd_open_read_limit and pd_open_close_sec "
                   "are not supported with mapping=%s", bp->mapping_scheme);
        return false;
    }
    if (bp->pd_edge_tiers > FEMU_ECC_MAX_TIERS ||
        bp->pd_open_tiers > FEMU_ECC_MAX_TIERS) {
        error_setg(errp, "femu: pd_edge_tiers and pd_open_tiers must be at "
                   "most %d, the ECC tier cap", FEMU_ECC_MAX_TIERS);
        return false;
    }
    if (!bp->pd_edge_wls != !bp->pd_edge_tiers) {
        error_setg(errp, "femu: pd_edge_wls and pd_edge_tiers must be set "
                   "together");
        return false;
    }
    /* the raw bit error model reads pd_open_age without ECC tiers */
    if (femu_pd_terms_on(n) && bp->ecc_step_ns <= 0 &&
        !(bp->rber_ppb && bp->pd_open_age && !bp->pd_edge_wls &&
          !bp->pd_edge_tiers && !bp->pd_open_tiers)) {
        error_setg(errp, "femu: the pd_* program disturb read terms need "
                   "ecc_step_ns above 0");
        return false;
    }
    if (bp->pd_open_age && bp->ecc_retention_sec <= 0 && !bp->rber_ppb) {
        error_setg(errp, "femu: pd_open_age needs ecc_retention_sec above 0");
        return false;
    }
    if (bp->pd_edge_wls && bp->pgs_per_blk > 0) {
        wls = DIV_ROUND_UP(bp->pgs_per_blk, bb_pd_wl_pages(n));
        if (bp->pd_edge_wls >= wls) {
            error_setg(errp, "femu: pd_edge_wls must be below %d, the "
                       "wordlines of a block", wls);
            return false;
        }
    }
    if (n->cxl_dev) {
        error_setg(errp, "femu: the pd_* properties are not supported with "
                   "cxl_ssd");
        return false;
    }
    if (nvme_ns_shared(n) || n->ns_mgmt) {
        error_setg(errp, "femu: the pd_* properties are not supported with "
                   "ns_mgmt or shared namespaces");
        return false;
    }
    return true;
}

/*
 * The ONFI profile derives the channel bus phases of the FTL this controller
 * builds from a timing mode, so the hand-set phase knobs cannot join it. A
 * cxl_ssd link or a shared namespace uses an FTL another device made. The
 * namespace modes are checked in nvme_init_namespaces().
 */
/*
 * Read the parameter page image named by onfi_param_page, find a good copy
 * and check it against the device settings. On success the page's mode,
 * spare bytes and address cycles are kept for the FTL.
 */
static bool femu_load_onfi_page(FemuCtrl *n, Error **errp)
{
    BbCtrlParams *bp = &n->bb_params;
    g_autofree gchar *buf = NULL;
    g_autoptr(GError) gerr = NULL;
    OnfiParamPage page;
    OnfiGeometry geo = {
        .data_bytes = (uint64_t)bp->secsz * bp->secs_per_pg,
        .spare_bytes = bp->onfi_spare_bytes,
        .pages_per_block = bp->pgs_per_blk,
        .blocks_per_lun = (uint32_t)bp->blks_per_pl * bp->pls_per_lun,
        .luns_per_ch = bp->luns_per_ch,
        .planes_per_lun = bp->pls_per_lun,
        .bits_per_entry = n->nand_cell_type,
        .mode = bp->onfi_mode,
        .mp_program = bp->mp_program && bp->pls_per_lun > 1,
        .mp_read = bp->mp_read && bp->pls_per_lun > 1,
        .copyback = bp->gc_copyback,
        .sca = bp->onfi_sca != 0,
        .cache_read = bp->onfi_cache_read != 0,
    };
    const char *why;
    char msg[256];
    gsize len;

    if (!g_file_get_contents(bp->onfi_param_page, &buf, &len, &gerr)) {
        error_setg(errp, "femu: onfi_param_page: %s", gerr->message);
        return false;
    }
    if (onfi_param_parse((const uint8_t *)buf, len, &page, &why)) {
        error_setg(errp, "femu: onfi_param_page %s: %s",
                   bp->onfi_param_page, why);
        return false;
    }
    if (onfi_param_check(&page, &geo, msg, sizeof(msg))) {
        error_setg(errp, "femu: onfi_param_page %s: %s",
                   bp->onfi_param_page, msg);
        return false;
    }
    bp->onfi_page_mode = onfi_param_max_mode(&page);
    bp->onfi_page_spare = page.spare_bytes;
    bp->onfi_page_col = page.col_cycles;
    bp->onfi_page_row = page.row_cycles;
    bp->onfi_page_luns = page.luns;
    bp->onfi_page_parity = !(page.features & ONFI_FEAT_ODD_EVEN_CB);
    bp->onfi_page_loaded = true;
    return true;
}

/*
 * A read cache sequence starts every page at the command's start time.
 * Each refused setting can make a page ready later than that, or serves a
 * page the media is still reading: a DFTL mapping miss, a DRAM read cache
 * hit, or a multi-plane read, whose cache form FEMU does not model.
 */
static bool femu_check_cache_read(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *map = bp->mapping_scheme;
    const char *why = NULL;

    if (bp->trcbsy < 0) {
        error_setg(errp, "femu: trcbsy must not be negative");
        return false;
    }
    if (bp->mp_read && bp->pls_per_lun > 1) {
        why = "mp_read";
    } else if (map && !strcmp(map, "dftl")) {
        why = "mapping=dftl";
    } else if (n->read_cache_mb) {
        why = "read_cache_mb";
    }
    if (why) {
        error_setg(errp, "femu: onfi_cache_read is refused with %s", why);
        return false;
    }
    return true;
}

static bool femu_check_onfi_props(FemuCtrl *n, Error **errp)
{
    BbCtrlParams *bp = &n->bb_params;
    const char *page = bp->onfi_param_page;
    const char *knob = NULL;

    bp->onfi_page_loaded = false;
    /* tRCBSY is read only inside a read cache sequence */
    if (bp->trcbsy && (!femu_onfi_on(n) || !bp->onfi_cache_read)) {
        warn_report("femu: trcbsy has no effect unless onfi_cache_read is "
                    "set with the ONFI profile");
    }
    if (!femu_onfi_on(n)) {
        if (bp->onfi_bus_guards) {
            error_setg(errp, "femu: onfi_bus_guards needs onfi_mode or "
                       "onfi_param_page");
            return false;
        }
        if (bp->onfi_mts || bp->onfi_spare_bytes || bp->onfi_tccs_ns ||
            bp->onfi_sca || bp->onfi_cache_read) {
            warn_report("femu: onfi_mts, onfi_spare_bytes, onfi_tccs_ns, "
                        "onfi_sca and onfi_cache_read have no effect without "
                        "onfi_mode");
        }
        return true;
    }
    if (bp->onfi_mode < -1 || bp->onfi_mode >= ONFI_NUM_MODES) {
        error_setg(errp, "femu: onfi_mode must be -1 (off) or 0 to %d",
                   ONFI_NUM_MODES - 1);
        return false;
    }
    if (bp->onfi_mts < 0 || bp->onfi_mts > ONFI_MAX_MTS) {
        error_setg(errp, "femu: onfi_mts must be 0 to %d", ONFI_MAX_MTS);
        return false;
    }
    if (bp->onfi_spare_bytes < 0 || bp->onfi_tccs_ns < 0) {
        error_setg(errp, "femu: onfi_spare_bytes and onfi_tccs_ns must not "
                   "be negative");
        return false;
    }
    /* the page checks the even size with its own spare bytes */
    if (page && *page && !femu_load_onfi_page(n, errp)) {
        return false;
    }
    /* a DDR burst moves bytes in pairs */
    if (!bp->onfi_page_loaded &&
        ((uint64_t)bp->secsz * bp->secs_per_pg + bp->onfi_spare_bytes) % 2) {
        error_setg(errp, "femu: onfi_mode needs an even page size on the bus "
                   "(secsz * secs_per_pg + onfi_spare_bytes)");
        return false;
    }
    if (bp->cmd_addr_lat) {
        knob = "cmd_addr_lat";
    } else if (bp->pg_xfer_lat) {
        knob = "pg_xfer_lat";
    } else if (bp->ch_xfer_lat) {
        knob = "ch_xfer_lat";
    } else if (bp->status_lat) {
        knob = "status_lat";
    }
    if (knob) {
        error_setg(errp, "femu: %s is refused with onfi_mode, which sets the "
                   "channel bus phases", knob);
        return false;
    }
    /* ONFI 6.0 has no suspend, and a held page register has no suspend rule */
    if (bp->pe_suspend) {
        error_setg(errp, "femu: pe_suspend is refused with onfi_mode");
        return false;
    }
    if (bp->read_prio) {
        error_setg(errp, "femu: read_prio is refused with onfi_mode");
        return false;
    }
    if (bp->onfi_cache_read && !femu_check_cache_read(n, errp)) {
        return false;
    }
    if (n->cxl_dev) {
        error_setg(errp, "femu: onfi_mode is not supported with cxl_ssd");
        return false;
    }
    if (nvme_ns_shared(n) || n->ns_mgmt) {
        error_setg(errp, "femu: onfi_mode is not supported with ns_mgmt or "
                   "shared namespaces");
        return false;
    }
    return true;
}

/*
 * Copyback runs in line and reclaim unit collection of the bbssd and CSD FTL
 * this controller builds. Each refused setting moves pages some other way, or
 * runs an FTL built from other settings: paced steps keep a cursor in reclaim
 * order, the other mappings merge, and a cxl_ssd link or a shared namespace
 * uses an FTL another device made.
 */
static bool femu_check_copyback_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *map = bp->mapping_scheme;
    const char *why = NULL;

    if (!bp->gc_copyback) {
        return true;
    }
    if (!BBSSD(n) && !CSD(n)) {
        why = "a mode other than bbssd or CSD";
    } else if (n->namespace_modes) {
        why = "namespace_modes";
    } else if (nvme_ns_shared(n) || n->ns_mgmt) {
        why = "ns_mgmt or shared namespaces";
    } else if (n->cxl_dev) {
        /* a linked controller borrows the medium's FTL and its settings */
        why = "cxl_ssd";
    } else if (bp->gc_pace) {
        why = "gc_pace";
    } else if (bp->pe_suspend) {
        /* a suspend would move the array, not the booked program command */
        why = "pe_suspend";
    } else if (bp->read_prio) {
        why = "read_prio";
    } else if (map && *map && strcmp(map, "page") && strcmp(map, "dftl")) {
        why = "a mapping other than page or dftl";
    }
    if (why) {
        error_setg(errp, "femu: gc_copyback is not supported with %s", why);
        return false;
    }
    return true;
}

/*
 * fw_gc_page_ns runs where line and reclaim unit collection, the merges of
 * the hybrid and FAST mappings, the pSLC tier folds and key-value
 * collection move pages, in the FTL this controller builds. The refused
 * settings use an FTL another device made, or let a read suspend or pass
 * a program whose firmware slot has not ended. Key-value collection does
 * not seal the LUN of a copy, so read_prio is refused there.
 */
static bool femu_check_gc_fw_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *why = NULL;

    if (bp->fw_gc_page_ns < 0) {
        error_setg(errp, "femu: fw_gc_page_ns must not be negative");
        return false;
    }
    if (!bp->fw_gc_page_ns) {
        return true;
    }
    if (!BBSSD(n) && !CSD(n) && !KVSSD(n)) {
        why = "a mode other than bbssd, CSD or key-value";
    } else if (KVSSD(n) && bp->read_prio) {
        why = "read_prio in key-value mode";
    } else if (!bp->gc_erase_order) {
        /* a delayed copy program must end before its victim erases */
        why = "gc_erase_order=off";
    } else if (n->namespace_modes && n->namespace_modes[0]) {
        why = "namespace_modes";
    } else if (nvme_ns_shared(n) || n->ns_mgmt) {
        why = "ns_mgmt or shared namespaces";
    } else if (n->cxl_dev) {
        /* a linked controller borrows the medium's FTL and its settings */
        why = "cxl_ssd";
    } else if (bp->pe_suspend) {
        why = "pe_suspend";
    }
    if (why) {
        error_setg(errp, "femu: fw_gc_page_ns is not supported with %s", why);
        return false;
    }
    return true;
}

static bool femu_read_profile(const char *file, NandProfile *p, Error **errp)
{
    g_autofree char *buf = NULL;
    g_autofree char *err = NULL;
    g_autoptr(GError) gerr = NULL;
    gsize len;

    if (!g_file_get_contents(file, &buf, &len, &gerr)) {
        error_setg(errp, "nand_profile: %s", gerr->message);
        return false;
    }
    /* a NUL byte would hide the rest of the file from the key checks */
    if (strlen(buf) != len) {
        error_setg(errp, "nand_profile: %s holds a NUL byte",
                   file);
        return false;
    }
    if (!nand_profile_parse(file, buf, p, &err)) {
        error_setg(errp, "nand_profile: %s", err);
        return false;
    }

    return true;
}

/* Future namespace creation and Format use the same values as live FTLs. */
static void femu_install_profile(FemuCtrl *n, const NandProfile *p)
{
    int64_t wordline;

    n->bb_params.pg_rd_lat = p->read_ns;
    n->bb_params.pg_wr_lat = p->program_ns;
    n->bb_params.blk_er_lat = p->erase_ns;
    n->bb_params.cmd_addr_lat = p->cmd_addr_ns;
    n->bb_params.pg_xfer_lat = p->xfer_ns;
    n->bb_params.status_lat = p->status_ns;
    /* a ZNS program covers a wordline: one page per bit each NAND site holds */
    wordline = MAX(n->zns_params.zns_flash_type, 1);
    n->zns_params.zns_pg_rd_lat = p->read_ns;
    n->zns_params.zns_pg_wr_lat = p->program_ns * wordline;
    n->zns_params.zns_blk_er_lat = p->erase_ns;
    n->zns_params.zns_cmd_addr_lat = p->cmd_addr_ns;
    n->zns_params.zns_pg_xfer_lat = p->xfer_ns;
    n->zns_params.zns_status_lat = p->status_ns;
    n->pe_cycles_rated = p->pe_cycles_rated ? p->pe_cycles_rated :
                         (p->nand_type ? get_rated_pe_cycles(p->nand_type) : 0);
    if (p->onfi_mode >= 0 && n->bb_params.onfi_mode < 0) {
        n->bb_params.onfi_mode = p->onfi_mode;
    }
    g_free(n->nand_profile_name);
    n->nand_profile_name = g_strdup(p->name);
    g_free(n->nand_profile_data);
    n->nand_profile_data = g_memdup2(p, sizeof(*p));
}

static bool femu_profile_staged(const NandProfile *p)
{
    return p->cmd_addr_ns || p->xfer_ns || p->status_ns;
}

/* Preserve every outstanding reservation and the active array geometry. */
static void femu_refresh_profile(struct ssd *ssd, const NandProfile *p)
{
    struct ssdparams *sp = &ssd->sp;
    NandMediaTiming *t = &ssd->media.cfg.timing;

    sp->pg_rd_lat = p->read_ns;
    sp->pg_wr_lat = p->program_ns;
    sp->blk_er_lat = p->erase_ns;
    bb_nand_media_refresh_timing(ssd);
    if (!sp->dram_hit_ns) {
        ssd->rcache.hit_lat = MAX(1, sp->pg_rd_lat / 16);
    }
    if (sp->onfi_mode < 0) {
        sp->cmd_addr_lat = t->cmd_addr_ns = p->cmd_addr_ns;
        sp->pg_xfer_lat = t->page_xfer_ns = p->xfer_ns;
        sp->status_lat = t->status_ns = p->status_ns;
    }
}

void femu_reload_nand(FemuCtrl *n, const char *file, Error **errp)
{
    const NandProfile *old = n->nand_profile_data;
    NandProfile p;
    bool resume;

    if (!old) {
        error_setg(errp, "femu-reload-nand needs nand_profile at startup");
        return;
    }
    if (!femu_read_profile(file ? file : n->nand_profile, &p, errp)) {
        return;
    }
    if (p.nand_type != old->nand_type ||
        femu_profile_staged(&p) != femu_profile_staged(old)) {
        error_setg(errp, "keep the NAND type and staged bus setting "
                   "when reloading a profile");
        return;
    }

    /*
     * No file I/O or fallible validation in the pause. A KV worker can
     * finish an idle collection outside the poller and FTL sweeps.
     */
    resume = nvme_pause_pollers(n);
    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (ns->allocated && NS_KVSSD(ns) && ns->ext_ops.state) {
            FemuKvssdState *kv = ns->ext_ops.state;

            qemu_mutex_lock(&kv->lock);
        }
    }
    if (file) {
        g_free(n->nand_profile);
        n->nand_profile = g_strdup(file);
    }
    femu_install_profile(n, &p);
    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (!ns->allocated) {
            continue;
        }
        if (NS_ZNSSD(ns) && ns->zns) {
            zns_refresh_profile(ns);
        } else if (ns->ssd && !ns->ssd_shared) {
            femu_refresh_profile(ns->ssd, &p);
        }
    }
    for (uint32_t i = n->namespace_limit; i > 0; i--) {
        NvmeNamespace *ns = &n->namespaces[i - 1];

        if (ns->allocated && NS_KVSSD(ns) && ns->ext_ops.state) {
            FemuKvssdState *kv = ns->ext_ops.state;

            qemu_mutex_unlock(&kv->lock);
        }
    }
    qatomic_set(&n->config_generation,
                qatomic_read(&n->config_generation) + 1);
    nvme_resume_pollers(n, resume);
}

/*
 * nand_profile: read the file and write its base timing into the timing
 * properties of each mode, before any check reads them. Every property a
 * profile sets, or that would change the same times another way, must hold
 * its default, so a profile never silently overrides a property.
 */
static bool femu_apply_nand_profile(FemuCtrl *n, Error **errp)
{
    const struct {
        const char *name;
        bool is_default;
    } native[] = {
        { "pg_rd_lat", n->bb_params.pg_rd_lat == 40000 },
        { "pg_wr_lat", n->bb_params.pg_wr_lat == 200000 },
        { "blk_er_lat", n->bb_params.blk_er_lat == 2000000 },
        { "ch_xfer_lat", !n->bb_params.ch_xfer_lat },
        { "cmd_addr_lat", !n->bb_params.cmd_addr_lat },
        { "pg_xfer_lat", !n->bb_params.pg_xfer_lat },
        { "status_lat", !n->bb_params.status_lat },
        { "nand_cell_type", !n->nand_cell_type },
        { "cell_pages", !n->bb_params.cell_pages },
        { "pgtype_lat", !n->bb_params.pgtype_lat },
        { "onfi_param_page", !n->bb_params.onfi_param_page },
        { "pe_cycles_rated", !n->pe_cycles_rated },
        { "zns_pg_rd_lat", !n->zns_params.zns_pg_rd_lat },
        { "zns_pg_wr_lat", !n->zns_params.zns_pg_wr_lat },
        { "zns_blk_er_lat", !n->zns_params.zns_blk_er_lat },
        { "zns_cmd_addr_lat", !n->zns_params.zns_cmd_addr_lat },
        { "zns_pg_xfer_lat", !n->zns_params.zns_pg_xfer_lat },
        { "zns_status_lat", !n->zns_params.zns_status_lat },
        { "zns_page_types", !n->zns_params.zns_page_types },
    };
    NandProfile p;

    if (!n->nand_profile) {
        return true;
    }
    if (nvme_ns_shared(n) || n->cxl_dev) {
        error_setg(errp, "nand_profile needs a controller that owns its "
                   "media; a shared or CXL linked FTL takes its timing "
                   "elsewhere");
        return false;
    }
    for (int i = 0; i < ARRAY_SIZE(native); i++) {
        if (!native[i].is_default) {
            error_setg(errp, "nand_profile sets the base timing, so %s must "
                       "keep its default", native[i].name);
            return false;
        }
    }
    if (!femu_read_profile(n->nand_profile, &p, errp)) {
        return false;
    }
    femu_install_profile(n, &p);
    return true;
}

/*
 * OCP phase 1: the effective OCP configuration, before any check or
 * allocation reads it. Section 13 of OCP 2.7 lets a buyer pick A or B per
 * setting; the profile holds those picks.
 */
/*
 * fw_slots 0 means 1, or 3 with ocp: OCP asks for two writable slots and
 * a read-only slot 1 (FWUP-6, FWUP-20). Firmware shared by several
 * controllers, or by a CXL device, is not modelled yet.
 */
/*
 * plane_reads: reads on different planes of one die overlap. The first
 * release covers the plain channel model of bbssd and CSD: the bus phases,
 * ONFI ordering and read suspend keep state per LUN, so they are refused.
 */
static bool femu_plane_reads_check(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;

    g_autofree uint8_t *modes = NULL;

    if (n->impr_max_planes > 8) {
        error_setg(errp, "impr_max_planes must be 0 to 8");
        return false;
    }
    if ((n->die_icc_max_ma != 0) != (n->plane_read_ma != 0)) {
        error_setg(errp, "die_icc_max_ma and plane_read_ma must be set "
                   "together");
        return false;
    }
    if ((n->impr_max_planes || n->impr_same_pgtype ||
         n->die_icc_max_ma || n->plane_read_ma) && !n->plane_reads) {
        error_setg(errp, "impr_max_planes, impr_same_pgtype, die_icc_max_ma "
                   "and plane_read_ma require plane_reads=on");
        return false;
    }
    if (bp->rber_write_temp_c > 125 || bp->rber_read_temp_c > 125) {
        error_setg(errp, "rber_write_temp_c and rber_read_temp_c must be "
                   "0 to 125");
        return false;
    }
    if (bp->ldpc_soft_steps > 8) {
        error_setg(errp, "ldpc_soft_steps must be 0 to 8");
        return false;
    }
    if (bp->ldpc_soft_step_ns > 10000000) {
        error_setg(errp, "ldpc_soft_step_ns must be 0 to 10000000");
        return false;
    }
    if (n->inline_compress && *n->inline_compress &&
        strcmp(n->inline_compress, "off") &&
        strcmp(n->inline_compress, "fixed") &&
        strcmp(n->inline_compress, "lz4")) {
        error_setg(errp, "inline_compress must be off, fixed or lz4");
        return false;
    }
    if (n->compress_ratio_pct < 10 || n->compress_ratio_pct > 100) {
        error_setg(errp, "compress_ratio_pct must be 10 to 100");
        return false;
    }
    if (!n->plane_reads) {
        return true;
    }
    /*
     * The policy is per media owner: bbssd and CSD namespaces take it, a KV
     * namespace keeps the LUN rule; other modes have no such media.
     */
    modes = g_new0(uint8_t, MAX(n->num_namespaces, 1));
    if (nvme_resolve_ns_modes(n, modes, errp)) {
        return false;
    }
    for (int i = 0; i < MAX(n->num_namespaces, 1); i++) {
        if (modes[i] != FEMU_BBSSD_MODE && modes[i] != FEMU_CSD_MODE &&
            modes[i] != FEMU_KVSSD_MODE) {
            error_setg(errp, "plane_reads works with bbssd, CSD or KV "
                       "namespaces only (KV keeps the LUN rule)");
            return false;
        }
    }
    if (femu_onfi_on(n) || bp->onfi_cache_read || bp->cmd_addr_lat ||
        bp->pg_xfer_lat || bp->ch_xfer_lat || bp->status_lat ||
        bp->pe_suspend || bp->read_prio) {
        error_setg(errp, "plane_reads needs the plain channel model: no ONFI "
                   "profile, onfi_cache_read, bus phases, pe_suspend or "
                   "read_prio");
        return false;
    }
    return true;
}

static bool femu_fw_resolve(FemuCtrl *n, Error **errp)
{
    /*
     * Power state 0 and the OCP DSSD power states (C7h) start here: DSSD
     * states 1 to 127 exist, so a valid one needs a whole watt from 1 up.
     */
    if (n->ps_max_watts < 1 || n->ps_max_watts > 127) {
        error_setg(errp, "ps_max_watts must be 1 to 127");
        return false;
    }
    n->ocp_dssd_ps_saved = n->ps_max_watts;
    n->power_mgmt_saved = 0;
    if (!femu_plp_init(n, errp) || !femu_sdc_init(n, errp)) {
        return false;
    }
    nvme_ocp_val_init(n);
    if (n->fw_slots > 7) {
        error_setg(errp, "fw_slots must be 0 (auto) to 7");
        return false;
    }
    if (!n->fw_slots) {
        n->fw_slots = n->ocp ? 3 : 1;
    }
    if (n->ocp && n->fw_slots < 3) {
        error_setg(errp, "ocp needs fw_slots of 3 or more (FWUP-6)");
        return false;
    }
    /* the background timer lives on the controller that starts it */
    if (n->sanitize_ms && n->subsys) {
        error_setg(errp, "sanitize_ms does not work with a femu-subsys yet");
        return false;
    }
    /* power_loss admits I/O apart from the checks, and keeps undo copies */
    if ((n->sanitize_ms || n->sanitize_ops) && n->power_loss) {
        error_setg(errp, "sanitize_ms and sanitize_ops do not work with "
                   "power_loss yet");
        return false;
    }
    if (n->sanitize_ms > 3600000) {
        error_setg(errp, "sanitize_ms is at most 3600000 (one hour)");
        return false;
    }
    /* the lockdown state is per controller, so not across a subsystem */
    if (n->lockdown && n->subsys) {
        error_setg(errp, "lockdown does not work with a femu-subsys yet");
        return false;
    }
    /* one TPer per controller; a subsystem would need one per subsystem */
    if (n->opal && (n->subsys || n->cxl_dev)) {
        error_setg(errp, "x-opal does not work with a femu-subsys or a CXL "
                   "device yet");
        return false;
    }
    if (n->opal_mpa && !n->opal) {
        error_setg(errp, "x-opal-mpa needs x-opal");
        return false;
    }
    /* one TCG SP family per device */
    if (n->kpio && n->opal) {
        error_setg(errp, "kpio does not work with x-opal");
        return false;
    }
    /*
     * kpio keeps plaintext and a key ID per block, and CXL.mem reaches the
     * same bytes with no key tag. A kpio controller beside an unlinked
     * femu-cxl-ssd has a backend of its own and works.
     */
    if (n->kpio && n->cxl_dev) {
        error_setg(errp, "kpio does not work with cxl_ssd: CXL.mem loads "
                   "and stores skip the key checks");
        return false;
    }
    if (n->kpio && n->subsys && n->subsys->params.fdp.enabled) {
        error_setg(errp, "kpio does not work with FDP");
        return false;
    }
    if (n->kpio && (!n->kpio_tags || n->kpio_tags > FEMU_OPAL_KPIO_TAGS)) {
        error_setg(errp, "kpio_tags must be between 1 and %d",
                   FEMU_OPAL_KPIO_TAGS);
        return false;
    }
    if (n->fw_slots > 1 && (n->subsys || n->cxl_dev)) {
        error_setg(errp, "fw_slots above 1%s does not work with a femu-subsys "
                   "or a CXL device yet", n->ocp ? " (ocp needs 3)" : "");
        return false;
    }
    return true;
}

static bool femu_ocp_resolve(FemuCtrl *n, Error **errp)
{
    if (!n->ocp) {
        if (n->ocp_profile) {
            error_setg(errp, "ocp_profile needs ocp=on");
            return false;
        }
        return true;
    }
    if (n->ocp_profile) {
        if (strlen(n->ocp_profile) != NVME_OCP_PROFILE_LEN ||
            strspn(n->ocp_profile, "AB") != NVME_OCP_PROFILE_LEN) {
            error_setg(errp, "ocp_profile must be %d letters, each A or B "
                       "(DP-CFG-1 to DP-CFG-%d)", NVME_OCP_PROFILE_LEN,
                       NVME_OCP_PROFILE_LEN);
            return false;
        }
    }
    /*
     * DP-CFG-1 B: the factory sector size is 512 bytes, and NSM-3 puts it
     * in LBA format 0, so namespaces boot in format 0. FEMU lists 512 bytes
     * first, so A (4096 bytes in format 0) is not possible yet.
     */
    if (n->lba_index != 0) {
        error_setg(errp, "ocp needs lba_index 0: the factory sector size is "
                   "LBA format 0 (DP-CFG-1 B, NSM-3)");
        return false;
    }
    /* the A choices that need a function FEMU does not have yet */
    static const struct {
        int cfg;
        const char *what;
    } missing[] = {
        { 1, "a 4096-byte LBA format 0" },
        { 4, "NVMe Basic Management" },
        { 11, "in-band Lockdown" },
        { 13, "Max PCIe Interface Configuration (CBh)" },
    };
    for (int i = 0; i < ARRAY_SIZE(missing); i++) {
        if (nvme_ocp_choice(n->ocp_profile, missing[i].cfg) == 'A') {
            error_setg(errp, "ocp_profile DP-CFG-%d A needs %s, which FEMU "
                       "does not support; use B", missing[i].cfg,
                       missing[i].what);
            return false;
        }
    }
    /* DP-CFG-7: B requires Write Uncorrectable, A leaves it optional */
    if (nvme_ocp_choice(n->ocp_profile, 7) == 'B') {
        n->oncs |= NVME_ONCS_WRITE_UNCORR;
    }
    return true;
}

/*
 * The configurations Opal supports: one NoSSD or page-mapped bbssd
 * namespace with no metadata, and no feature with its own path to the
 * media or its own copy of the map. Checked on the resolved namespaces,
 * after namespace_modes; plp, sdc and awupf_lbas need power_loss.
 */
/* C_PIN_MSID and C_PIN_PSID derive from the serial, as a label would */
static void femu_opal_pin(FemuOpalPin *pin, const char *tag,
                          const char *serial)
{
    g_autofree char *s = g_strdup_printf("FEMU-%s-%s", tag,
                                         serial ? serial : "");

    pin->len = MIN(strlen(s), FEMU_OPAL_PIN_MAX);
    memcpy(pin->v, s, pin->len);
}

/*
 * Key Per I/O: one KPIO row per namespace (KPIO 4.3.5.2), so 1 to
 * FEMU_OPAL_KPIO_ROWS namespaces, each NoSSD, with no metadata.
 */
static const char *femu_kpio_ns_why(FemuCtrl *n)
{
    if (n->num_namespaces < 1 || n->num_namespaces > FEMU_OPAL_KPIO_ROWS) {
        return "more than 4 namespaces";
    }
    for (uint32_t i = 1; i <= n->num_namespaces; i++) {
        NvmeNamespace *ns = nvme_ns_allocated(n, i);

        if (!ns) {
            return "a namespace that is not allocated";
        }
        if (CSD(n) || ns->femu_mode != FEMU_NOSSD_MODE) {
            return "a mode other than NoSSD";
        }
        if (NVME_ID_NS_MS(ns)) {
            return "metadata or protection information";
        }
    }
    return NULL;
}

static bool femu_opal_config_check(FemuCtrl *n, Error **errp)
{
    const char *map = n->bb_params.mapping_scheme;
    NvmeNamespace *ns = nvme_ns_allocated(n, 1);
    const char *why = NULL;

    if (n->kpio && !n->shared_storage) {
        why = femu_kpio_ns_why(n);
    } else if (n->kpio) {
        /* the first controller checked the shared namespaces */
    } else if (n->num_namespaces != 1 || !ns) {
        why = "more than one namespace";
    } else if (n->namespace_modes) {
        why = "namespace_modes";
    }
    if (why) {
        /* the namespace checks above give the reason */
    } else if (CSD(n) || (ns->femu_mode != FEMU_NOSSD_MODE &&
                          ns->femu_mode != FEMU_BBSSD_MODE)) {
        why = "a mode other than NoSSD or bbssd";
    } else if (ns->femu_mode == FEMU_BBSSD_MODE && map &&
               strcmp(map, "page")) {
        why = "a bbssd mapping other than page";
    } else if ((!n->kpio && NVME_ID_NS_MS(ns)) || n->pi) {
        /* kpio checks the metadata of every namespace above */
        why = "metadata or protection information";
    } else if (n->ns_mgmt && !(n->kpio && nvme_ns_shared(n))) {
        /* kpio shares fixed namespaces; it takes no Namespace Management */
        why = "ns_mgmt";
    } else if (n->power_loss || n->durable_at_done) {
        why = "power_loss";
    } else if (!n->kpio && n->sanitize_ns) {
        why = "sanitize_ns";
    } else if (n->ns_wp) {
        why = "ns_wp";
    } else if (n->kpio && n->fused_cw) {
        why = "fused_cw";
    } else if (n->kpio && n->streams) {
        why = "streams";
    }
    if (why) {
        error_setg(errp, "%s does not work with %s yet",
                   n->kpio ? "kpio" : "x-opal", why);
        return false;
    }
    return true;
}

/*
 * A key-value namespace keeps its values in its own arena, so a controller
 * whose namespaces are all key-value needs no data backend. One block
 * namespace among them still needs it.
 */
static int femu_all_ns_kv(FemuCtrl *n, bool *all_kv, Error **errp)
{
    g_autofree uint8_t *modes = g_new0(uint8_t, MAX(1, n->num_namespaces));

    if (nvme_resolve_ns_modes(n, modes, errp)) {
        return -1;
    }
    *all_kv = n->num_namespaces > 0;
    for (int i = 0; i < n->num_namespaces; i++) {
        *all_kv &= modes[i] == FEMU_KVSSD_MODE;
    }
    return 0;
}

/*
 * mem_limit covers the modes whose build can refuse an allocation. ZNS
 * and open-channel still abort on one, so a limit refuses them at once.
 */
static bool femu_mem_limit_check(FemuCtrl *n, Error **errp)
{
    g_autofree uint8_t *modes = NULL;

    if (!n->mem_limit) {
        return true;
    }
    if (n->cxl_dev) {
        error_setg(errp, "mem_limit is not available with cxl_ssd");
        return false;
    }
    modes = g_new0(uint8_t, MAX(1, n->num_namespaces));
    if (nvme_resolve_ns_modes(n, modes, errp)) {
        return false;
    }
    /* namespaces at boot, or the mode Namespace Management creates */
    for (uint32_t i = 0; i < MAX(1, n->num_namespaces); i++) {
        uint8_t m = n->num_namespaces ? modes[i] : n->femu_mode;

        if (m == FEMU_ZNSSD_MODE || m == FEMU_OCSSD_MODE) {
            error_setg(errp, "mem_limit is not available in %s mode",
                       m == FEMU_ZNSSD_MODE ? "ZNS" : "open-channel");
            return false;
        }
    }
    return true;
}

/*
 * Snapshot the allowed CPUs before the first worker starts. A later CC.EN
 * may create pollers from a vCPU thread with a different affinity.
 */
static bool femu_io_cpus_init(FemuCtrl *n, Error **errp)
{
    int node = n->io_numa_node;
#ifdef CONFIG_NUMA
    g_autofree unsigned long *allowed = NULL;
    struct bitmask *cpus;
    unsigned long nbits;
    QemuThread self;
    int ret;
#endif

    g_clear_pointer(&n->io_cpus, g_free);
    n->nr_io_cpus = 0;
    if (node == -1 && n->numa_local_memory) {
        error_setg(errp, "numa_local_memory requires io_numa_node");
        return false;
    }
    if (node == -1) {
        return true;
    }
    if (node < 0) {
        error_setg(errp, "io_numa_node must be -1 or a host NUMA node");
        return false;
    }
#ifdef CONFIG_NUMA
    if (numa_available() < 0 || node > numa_max_node() ||
        !numa_bitmask_isbitset(numa_all_nodes_ptr, node)) {
        error_setg(errp, "io_numa_node=%d is unavailable", node);
        return false;
    }
    qemu_thread_get_self(&self);
    ret = qemu_thread_get_affinity(&self, &allowed, &nbits);
    if (ret) {
        error_setg_errno(errp, ABS(ret),
                         "io_numa_node cannot read CPU affinity");
        return false;
    }
    cpus = numa_allocate_cpumask();
    if (!cpus || numa_node_to_cpus(node, cpus)) {
        if (cpus) {
            numa_free_cpumask(cpus);
        }
        error_setg(errp, "io_numa_node=%d cannot enumerate CPUs", node);
        return false;
    }
    n->io_cpus = g_new(unsigned, MIN(nbits, cpus->size));
    for (unsigned i = 0; i < MIN(nbits, cpus->size); i++) {
        if (test_bit(i, allowed) && numa_bitmask_isbitset(cpus, i)) {
            n->io_cpus[n->nr_io_cpus++] = i;
        }
    }
    numa_free_cpumask(cpus);
    if (!n->nr_io_cpus) {
        error_setg(errp, "io_numa_node=%d has no allowed CPUs", node);
        return false;
    }
    return true;
#else
    error_setg(errp, "io_numa_node requires a NUMA-enabled build");
    return false;
#endif
}

void femu_place_worker(FemuCtrl *n, unsigned worker)
{
    g_autofree unsigned long *mask = NULL;
    QemuThread self;
    unsigned cpu;
    int ret;

    if (!n->nr_io_cpus) {
        return;
    }
    cpu = n->io_cpus[worker % n->nr_io_cpus];
    mask = bitmap_new(cpu + 1);
    set_bit(cpu, mask);
    qemu_thread_get_self(&self);
    ret = qemu_thread_set_affinity(&self, mask, cpu + 1);
    if (ret) {
        warn_report("femu: cannot place worker %u on CPU %u: %s",
                    worker, cpu, strerror(ABS(ret)));
    }
}

static bool femu_nand_tiers(FemuCtrl *n, Error **errp)
{
    static const char *const names[] = {
        [SLC] = "slc", [MLC] = "mlc", [TLC] = "tlc", [QLC] = "qlc",
    };
    BbCtrlParams *p = &n->bb_params;
    g_auto(GStrv) parts = NULL;
    uint64_t total = 0;
    int last = 0;

    memset(p->tier_lines, 0, sizeof(p->tier_lines));
    if (!p->nand_tiers) {
        return true;
    }
    if (!BBSSD(n) || n->namespace_modes || n->cxl_ssd ||
        nvme_ns_shared(n) || (n->subsys && n->subsys->params.fdp.enabled) ||
        n->nand_cell_type || n->nand_profile || p->tier_mode ||
        p->wl_spread || n->spare_lines ||
        p->pgs_per_blk > MAX_SUPPORTED_PAGES_PER_BLOCK) {
        error_setg(errp, "nand_tiers needs independent bbssd with at most "
                   "%d pages per block and no namespace_modes, FDP, "
                   "nand_cell_type, nand_profile, tier_mode, wl_spread "
                   "or spare_lines", MAX_SUPPORTED_PAGES_PER_BLOCK);
        return false;
    }
    parts = g_strsplit(p->nand_tiers, "+", -1);
    for (int i = 0; parts[i]; i++) {
        g_auto(GStrv) pair = g_strsplit(parts[i], ":", 2);
        uint64_t count;
        int ft;

        for (ft = last + 1; ft <= QLC; ft++) {
            if (pair[0] && !strcmp(pair[0], names[ft])) {
                break;
            }
        }
        if (ft > QLC || !pair[1] || !g_ascii_isdigit(pair[1][0]) ||
            qemu_strtou64(pair[1], NULL, 10, &count) || !count ||
            count > INT_MAX) {
            error_setg(errp, "nand_tiers expects increasing cell types and "
                       "positive counts, for example slc:16+tlc:240");
            return false;
        }
        p->tier_lines[ft] = count;
        total += count;
        last = ft;
    }
    if (!parts[0] || !parts[1] || total != p->blks_per_pl) {
        error_setg(errp, "nand_tiers needs at least two types totaling "
                   "blks_per_pl (%d)", p->blks_per_pl);
        return false;
    }
    return true;
}

/*
 * Keep the QOM dimensions controller-wide. The capacity checks, FTL,
 * timing tables and queries all use the same namespace-local geometry.
 */
static bool femu_partition_nand(FemuCtrl *n, Error **errp)
{
    unsigned groups = n->ns_channel_groups;
    unsigned count = n->num_namespaces;
    BbCtrlParams *p = &n->bb_params;

    if (n->parallel_read_kib &&
        (count < 2 || groups != count || n->plm || n->power_loss ||
         n->events_file || n->streams || n->fused_cw || n->power_states ||
         p->gc_idle_ms)) {
        error_setg(errp, "parallel_read_kib needs at least two private "
                   "channel groups, one per namespace, without plm, "
                   "power_loss, events_file, streams, fused_cw, "
                   "power_states or idle GC");
        return false;
    }
    p->nchs = n->configured_nchs;
    p->luns_per_ch = n->configured_luns;
    if (n->shared_nand_bus && (groups || n->shared_ftl || n->ns_mgmt ||
        nvme_ns_shared(n) || n->csd_params.pause || n->precon_fill_pct)) {
        error_setg(errp, "shared_nand_bus needs static independent FTLs "
                   "without ns_channel_groups, csd_pause or precon_fill_pct");
        return false;
    }
    if (!groups) {
        return true;
    }
    if (!BBSSD(n) || n->ns_mgmt || n->subsys || n->shared_ftl ||
        n->cxl_dev || (n->namespace_modes && *n->namespace_modes)) {
        error_setg(errp, "ns_channel_groups needs static bbssd namespaces "
                   "without namespace_modes, shared_ftl, cxl_ssd or a subsystem");
        return false;
    }
    if (p->nchs > (1 << CH_BITS) || p->luns_per_ch > (1 << LUN_BITS)) {
        error_setg(errp, "ns_channel_groups needs nchs <= %d and "
                   "luns_per_ch <= %d", 1 << CH_BITS, 1 << LUN_BITS);
        return false;
    }
    if (!count || count % groups || p->nchs <= 0 || p->nchs % groups ||
        p->luns_per_ch <= 0 || p->luns_per_ch % (count / groups)) {
        error_setg(errp, "ns_channel_groups must divide namespaces and nchs, "
                   "and namespaces per group must divide luns_per_ch");
        return false;
    }
    p->nchs /= groups;
    p->luns_per_ch /= count / groups;
    return true;
}

static void femu_realize_steps(PCIDevice *pci_dev, Error **errp);

/*
 * The takes of mem_limit count only while realize runs. A namespace that
 * Namespace Management creates later takes nothing.
 */
static void femu_realize(PCIDevice *pci_dev, Error **errp)
{
    FemuCtrl *n = FEMU(pci_dev);

    n->budget = (FemuMemBudget) { .limit = n->mem_limit, .active = true };
    femu_realize_steps(pci_dev, errp);
    n->budget.active = false;
}

static void femu_realize_steps(PCIDevice *pci_dev, Error **errp)
{
    FemuCtrl *n = FEMU(pci_dev);
    int64_t bs_size;
    uint64_t nand_cap = 0;

    if (pci_is_vf(pci_dev)) {
        PCIDevice *pf_dev = pcie_sriov_get_pf(pci_dev);

        if (!pf_dev) {
            error_setg(errp, "femu: SR-IOV VF missing owning PF");
            return;
        }
        femu_sriov_inherit_vf(n, FEMU(pf_dev));
    } else if (!femu_sriov_init_pf_state(n, errp)) {
        return;
    }

    if (!femu_io_cpus_init(n, errp) || !femu_mode_resolve(n, errp) ||
        !femu_partition_nand(n, errp) || !femu_nand_tiers(n, errp) ||
        !femu_mem_limit_check(n, errp)) {
        return;
    }
    if (n->ftl_workers < 1 || n->ftl_workers > FEMU_FTL_WORKERS_MAX) {
        error_setg(errp, "ftl_workers must be between 1 and %d",
                   FEMU_FTL_WORKERS_MAX);
        return;
    }
    if (n->ftl_workers > 1 &&
        (n->femu_mode != FEMU_BBSSD_MODE || n->namespace_modes ||
         n->num_namespaces < 2 || n->shared_ftl || n->shared_nand_bus ||
         n->ns_mgmt || nvme_ns_shared(n) || n->subsys || n->events_file ||
         n->power_loss || n->fused_cw || n->parallel_read_kib ||
         n->replay_clock || n->csd_params.pause ||
         n->bb_params.gc_idle_ms || n->plm || n->opal || n->kpio)) {
        error_setg(errp, "ftl_workers > 1 requires static multi-namespace "
                   "bbssd with independent FTL domains (no shared_ftl, "
                   "shared_nand_bus, ns_mgmt, subsys/FDP, events_file, "
                   "power_loss, fused_cw, parallel_read_kib, x-replay-clock, "
                   "csd_pause, gc_idle, plm, opal or kpio)");
        return;
    }
    if (!n->ftl_shards || n->ftl_shards > FEMU_FTL_WORKERS_MAX ||
        (n->ftl_shards & (n->ftl_shards - 1))) {
        error_setg(errp, "ftl_shards must be a power of two from 1 to %d",
                   FEMU_FTL_WORKERS_MAX);
        return;
    }
    if (n->ftl_shard_stripe_kb < 4 || n->ftl_shard_stripe_kb > 4096 ||
        (n->ftl_shard_stripe_kb & (n->ftl_shard_stripe_kb - 1))) {
        error_setg(errp, "ftl_shard_stripe_kb must be a power of two from "
                   "4 to 4096");
        return;
    }
    if (n->ftl_shards > 1) {
        uint64_t pg_bytes = (uint64_t)n->bb_params.secsz *
                            (uint64_t)n->bb_params.secs_per_pg;
        uint64_t stripe_bytes = (uint64_t)n->ftl_shard_stripe_kb * 1024ULL;
        bool ch_ok = n->configured_nchs >= (int)n->ftl_shards &&
                     (n->configured_nchs % (int)n->ftl_shards) == 0;
        bool lun_ok = n->configured_luns >= (int)n->ftl_shards &&
                      (n->configured_luns % (int)n->ftl_shards) == 0;

        if (n->femu_mode != FEMU_BBSSD_MODE || n->namespace_modes ||
            n->num_namespaces != 1 || n->ftl_workers > 1 || n->ftl_inline ||
            n->shared_ftl ||
            n->shared_nand_bus || n->ns_mgmt || nvme_ns_shared(n) ||
            n->subsys || n->cxl_dev || n->events_file || n->power_loss ||
            n->durable_at_done || n->fused_cw || n->parallel_read_kib ||
            n->replay_clock || n->bb_params.gc_idle_ms || n->plm ||
            n->streams || n->persist_ftl || n->die_slow || n->die_stats ||
            n->precon_fill_pct || n->bb_params.die_parity ||
            n->bb_params.rain_parity || n->bb_params.tier_mode ||
            (n->bb_params.mapping_scheme && *n->bb_params.mapping_scheme &&
             strcmp(n->bb_params.mapping_scheme, "page"))) {
            error_setg(errp, "ftl_shards > 1 requires a single plain bbssd "
                       "namespace with mapping=page and ftl_workers=1");
            return;
        }
        if (!ch_ok && !lun_ok) {
            error_setg(errp, "ftl_shards=%u must divide nchs (%d) or "
                       "luns_per_ch (%d)", n->ftl_shards,
                       n->configured_nchs, n->configured_luns);
            return;
        }
        if (!pg_bytes || stripe_bytes < pg_bytes ||
            (stripe_bytes % pg_bytes) != 0) {
            error_setg(errp, "ftl_shard_stripe_kb (%u KiB) must be a "
                       "multiple of NAND page size", n->ftl_shard_stripe_kb);
            return;
        }
    }
    if (n->backend_mode && *n->backend_mode &&
        strcmp(n->backend_mode, "dram") &&
        strcmp(n->backend_mode, "sparse-file") &&
        strcmp(n->backend_mode, "metaonly")) {
        error_setg(errp, "femu: backend_mode must be dram, sparse-file or "
                   "metaonly");
        return;
    }
    if (n->backend_file && *n->backend_file &&
        (!n->backend_mode || strcmp(n->backend_mode, "sparse-file"))) {
        error_setg(errp, "femu: backend_file requires "
                   "backend_mode=sparse-file");
        return;
    }
    if (n->backend_mode && !strcmp(n->backend_mode, "sparse-file")) {
        if (!n->backend_file || !*n->backend_file) {
            error_setg(errp, "femu: backend_mode=sparse-file requires "
                       "backend_file");
            return;
        }
        if (n->hostmem || n->migratable || n->cxl_dev || n->persist_file ||
            nvme_ns_shared(n)) {
            error_setg(errp, "femu: backend_mode=sparse-file is not supported "
                       "with memdev, migratable, cxl_ssd, persist_file or "
                       "shared namespaces");
            return;
        }
    } else if (n->backend_mode && !strcmp(n->backend_mode, "metaonly")) {
        if (n->hostmem || n->migratable || n->cxl_dev || n->persist_file ||
            nvme_ns_shared(n) || n->power_loss || n->durable_at_done ||
            n->pi || n->opal || n->kpio || n->sdc) {
            error_setg(errp, "femu: backend_mode=metaonly is not supported "
                       "with memdev, migratable, cxl_ssd, persist_file, "
                       "shared namespaces, power_loss, durable_at_done, pi, "
                       "x-opal, kpio or sdc");
            return;
        }
    }
    if (n->poll_mode && *n->poll_mode) {
        if (!strcmp(n->poll_mode, "adaptive")) {
            n->poll_adaptive = true;
        } else if (strcmp(n->poll_mode, "busy")) {
            error_setg(errp, "poll_mode must be 'busy' or 'adaptive'");
            return;
        }
    }
    if (n->poll_adaptive) {
        if (n->events_file) {
            error_setg(errp, "poll_mode=adaptive is not supported with "
                       "events_file");
            return;
        }
        if (n->replay_clock) {
            error_setg(errp, "poll_mode=adaptive is not supported with "
                       "x-replay-clock");
            return;
        }
        if (n->idle_backoff) {
            error_setg(errp, "poll_mode=adaptive cannot be combined with "
                       "idle_backoff");
            return;
        }
        if (n->femu_mode == FEMU_BBSSD_MODE &&
            n->bb_params.pg_rd_lat > 0 && n->bb_params.pg_rd_lat < 5000) {
            error_setg(errp, "poll_mode=adaptive requires pg_rd_lat == 0 or "
                       ">= 5000 ns to avoid wakeup jitter dominating media "
                       "latency");
            return;
        }
    }
    if (n->replay_queued && !n->replay_clock) {
        error_setg(errp, "x-replay-queued needs x-replay-clock");
        return;
    }
    if (n->replay_clock &&
        (n->multipoller_enabled || n->csd_params.pause || n->events_file ||
         n->cxl_dev || nvme_ns_shared(n) || n->namespace_modes ||
         (n->femu_mode != FEMU_BBSSD_MODE &&
          n->femu_mode != FEMU_NOSSD_MODE &&
          n->femu_mode != FEMU_ZNSSD_MODE))) {
        error_setg(errp, "x-replay-clock needs unshared single-poller "
                   "BBSSD, FDP, ZNS or NoSSD without events");
        return;
    }
    /*
     * csd_pause times the controller on a clock of its own, and a shared
     * namespace takes the FTL of another controller. Refuse it before the
     * shared path, which skips the namespace checks.
     */
    if (n->csd_params.pause && nvme_ns_shared(n)) {
        error_setg(errp, "csd_pause cannot be used with shared namespaces: "
                   "two clocks would time one FTL");
        return;
    }
    if (!femu_apply_nand_profile(n, errp) || !femu_ocp_resolve(n, errp) ||
        !femu_fw_resolve(n, errp) || !femu_plane_reads_check(n, errp) ||
        !femu_spdm_check(n, errp) || !femu_mi_check(n, errp) ||
        !nvme_resv_check_props(n, errp) || !nvme_ana_check_props(n, errp)) {
        return;
    }

    if (nvme_ns_shared(n)) {
        FemuCtrl *storage = n->subsys->storage;

        if (!DEVICE(n->subsys)->realized) {
            error_setg(errp, "realize the subsystem before its controllers");
            return;
        }
        n->ns_mgmt = true;
        if ((!NOSSD(n) && !BBSSD(n)) || n->streams || n->dps ||
            n->namespace_modes) {
            error_setg(errp, "shared namespaces require homogeneous NoSSD or "
                       "bbssd without Streams or default protection");
            return;
        }
        /* shared namespaces are never KV, so the KV index knobs do nothing */
        if (femu_kv_index_check(n, errp)) {
            return;
        }
        if (femu_kv_index_set(n)) {
            error_setg(errp, "kv_index=lsm and the kv_lsm_* knobs need a "
                       "key-value namespace; shared namespaces are NoSSD or "
                       "bbssd");
            return;
        }
        if (femu_kv_pack_set(n)) {
            error_setg(errp, "kv_pack=off needs a key-value namespace; "
                       "shared namespaces are NoSSD or bbssd");
            return;
        }
        if (n->kv_max_keys) {
            error_setg(errp, "kv_max_keys needs a key-value namespace; "
                       "shared namespaces are NoSSD or bbssd");
            return;
        }
        /* shared namespaces are never KV, so the KV timing knobs do nothing */
        if (femu_kv_timing_set(n)) {
            error_setg(errp, "kv_timing=model and kv_model_coeffs need a "
                       "key-value namespace; shared namespaces are NoSSD or "
                       "bbssd");
            return;
        }
        /* kpio takes Copy and Write Uncorrectable away before the match */
        if (n->kpio) {
            n->oncs &= ~(NVME_ONCS_WRITE_UNCORR | NVME_ONCS_COPY);
        }
        /* one TPer serves shared namespaces: every controller agrees */
        if (storage && (n->kpio != storage->kpio ||
                        (n->kpio && n->kpio_tags != storage->kpio_tags))) {
            error_setg(errp, "kpio and kpio_tags must match the other "
                       "controllers of the shared namespaces");
            return;
        }
        if (storage && (n->femu_mode != storage->femu_mode ||
                        n->meta != storage->meta || n->pi != storage->pi ||
                        n->pif != storage->pif ||
                        n->mc != storage->mc || n->dpc != storage->dpc ||
                        n->nlbaf != storage->nlbaf ||
                        n->vwc != storage->vwc || n->oncs != storage->oncs)) {
            error_setg(errp, "shared namespace mode and capabilities "
                       "must match");
            return;
        }
        /* a joining controller runs the owner's FTL, as the owner set it */
        if (storage && n->bb_params.gc_frontier !=
                       storage->bb_params.gc_frontier) {
            error_setg(errp, "gc_frontier must match the controller that "
                       "owns the shared namespaces");
            return;
        }
        if (storage && n->bb_params.gc_erase_order !=
                       storage->bb_params.gc_erase_order) {
            error_setg(errp, "gc_erase_order must match the controller that "
                       "owns the shared namespaces");
            return;
        }
        /* a joining controller skips mode init, so refuse it here too */
        if (n->bb_params.gc_idle_ms) {
            error_setg(errp, "FEMU: gc_idle_ms is not supported with shared "
                       "namespaces");
            return;
        }
    }
    /* before the rber_ppb and rrl checks, so a refusal names plm */
    if (!femu_plm_check(n, errp)) {
        return;
    }
    /* the raw bit error model runs on one bbssd FTL; bb_init() checks more */
    if (n->bb_params.rber_ppb) {
        const char *why = NULL;

        if (n->femu_mode != FEMU_BBSSD_MODE) {
            why = "a femu_mode other than 1";
        } else if (n->namespace_modes && n->namespace_modes[0]) {
            why = "namespace_modes";
        } else if (n->ns_mgmt || nvme_ns_shared(n)) {
            why = "managed or shared namespaces";
        }
        if (why) {
            error_setg(errp, "FEMU: rber_ppb is not supported with %s", why);
            return;
        }
    }
    /*
     * Without rber_ppb the level changes no read, but it still lives in one
     * bbssd FTL; with rber_ppb the block above checked this.
     */
    if (n->rrl && !n->bb_params.rber_ppb) {
        const char *why = NULL;

        if (n->femu_mode != FEMU_BBSSD_MODE) {
            why = "a femu_mode other than 1";
        } else if (n->namespace_modes && n->namespace_modes[0]) {
            why = "namespace_modes";
        } else if (n->ns_mgmt || nvme_ns_shared(n)) {
            why = "managed or shared namespaces";
        }
        if (why) {
            error_setg(errp, "FEMU: rrl is not supported with %s", why);
            return;
        }
    }
    /* the level must persist across power cycles; the file does not keep it */
    if (n->rrl && n->persist_file) {
        error_setg(errp, "FEMU: rrl is not supported with persist_file");
        return;
    }
    /* level 4 until a Set Features 12h; resets keep the level */
    n->rrl_level = NVME_RRL_DEFAULT;
    /*
     * The first version of idle collection runs one bbssd namespace built
     * at realize. bb_init() checks the rest.
     */
    if (n->bb_params.gc_idle_ms) {
        g_autofree char *why = NULL;

        if (n->femu_mode != FEMU_BBSSD_MODE) {
            why = g_strdup_printf("femu_mode %u", n->femu_mode);
        } else if (n->namespace_modes && n->namespace_modes[0]) {
            why = g_strdup("namespace_modes");
        } else if (n->ns_mgmt) {
            why = g_strdup("ns_mgmt");
        }
        if (why) {
            error_setg(errp, "FEMU: gc_idle_ms is not supported with %s", why);
            return;
        }
    }
    if (n->ns_mgmt && n->subsys && !n->subsys->ns_mgmt) {
        error_setg(errp, "ns_mgmt=on does not support subsys; "
                   "use a standalone controller");
        return;
    }

    nvme_check_size();

    if (!nvme_check_constraints(n, errp)) {
        return;
    }
    femu_warn_ignored_props(n);
    if (!femu_check_multiplane_props(n, errp)) {
        return;
    }
    /* every mode: rber_timing_only changes the RBER model, so it needs it */
    if (n->bb_params.rber_timing_only && !n->bb_params.rber_ppb) {
        error_setg(errp, "femu: rber_timing_only needs rber_ppb");
        return;
    }
    if (!femu_thermal_check(n, errp) || !femu_power_check(n, errp) ||
        !femu_pmeas_check(n, errp) || !femu_wp_check(n, errp) ||
        !femu_sanns_check(n, errp) || !femu_cancel_check(n, errp) ||
        !femu_fused_check(n, errp) ||
        !femu_shared_ftl_check(n, errp) || !femu_durable_check(n, errp)) {
        return;
    }
    if (!femu_check_wear_props(n, errp) ||
        !femu_check_rain_ro_props(n, errp)) {
        return;
    }
    if (!femu_check_copyback_props(n, errp) || !femu_precon_check(n, errp)) {
        return;
    }
    if (!femu_check_gc_fw_props(n, errp)) {
        return;
    }
    if (!bb_tier_check_props(n, errp)) {
        return;
    }
    if (!femu_check_pd_props(n, errp)) {
        return;
    }
    if (!femu_check_onfi_props(n, errp)) {
        return;
    }
    {
        const BbCtrlParams *bp = &n->bb_params;
        const char *pm = (bp->prog_mode && *bp->prog_mode) ?
                         bp->prog_mode : NULL;
        const char *pp = (bp->nand_preempt_policy &&
                          *bp->nand_preempt_policy) ?
                         bp->nand_preempt_policy : NULL;
        bool is_bb_csd = BBSSD(n) || CSD(n);
        bool is_bb_csd_kv = is_bb_csd || KVSSD(n);
        bool is_oneshot = false;
        bool is_latched = false;

        if (pm) {
            if (!is_bb_csd || n->cxl_dev) {
                error_setg(errp, "femu: prog_mode is supported on bbssd and "
                           "CSD namespaces only");
                return;
            }
            if (strcmp(pm, "page") && strcmp(pm, "two-pass") &&
                strcmp(pm, "oneshot-buffered") &&
                strcmp(pm, "oneshot-latched")) {
                error_setg(errp, "femu: prog_mode must be page, two-pass, "
                           "oneshot-buffered or oneshot-latched");
                return;
            }
            if (!strcmp(pm, "two-pass") && bp->prog_pass2_ns <= 0) {
                error_setg(errp, "femu: prog_mode=two-pass requires "
                           "prog_pass2_ns > 0");
                return;
            }
            is_latched = !strcmp(pm, "oneshot-latched");
            is_oneshot = !strcmp(pm, "oneshot-buffered") || is_latched;
        }
        if (!is_oneshot && (bp->oneshot_prog_ns || bp->oneshot_flush_ms)) {
            error_setg(errp, "femu: oneshot_prog_ns and oneshot_flush_ms "
                       "require prog_mode=oneshot-buffered or "
                       "oneshot-latched");
            return;
        }
        if (!is_latched && bp->oneshot_latch_ns) {
            error_setg(errp, "femu: oneshot_latch_ns requires "
                       "prog_mode=oneshot-latched");
            return;
        }
        if (is_oneshot) {
            const char *map = bp->mapping_scheme;
            const char *why = NULL;

            if (bp->prog_pass2_ns) {
                why = "prog_pass2_ns";
            } else if (bp->gc_copyback) {
                why = "gc_copyback";
            } else if (bp->die_parity || bp->rain_parity) {
                why = "die_parity or rain_parity";
            } else if (map && *map && strcmp(map, "page") &&
                       strcmp(map, "dftl")) {
                why = "a mapping other than page or dftl";
            }
            if (why) {
                error_setg(errp, "femu: prog_mode=%s is not supported with %s",
                           pm, why);
                return;
            }
        }
        if (pp) {
            if (!is_bb_csd_kv || n->cxl_dev) {
                error_setg(errp, "femu: nand_preempt_policy requires bbssd, "
                           "CSD or KV mode");
                return;
            }
            if (strcmp(pp, "legacy") && strcmp(pp, "host") &&
                strcmp(pp, "sq-priority")) {
                error_setg(errp, "femu: nand_preempt_policy must be legacy, "
                           "host or sq-priority");
                return;
            }
            if (strcmp(pp, "legacy") && !bp->pe_suspend && !bp->read_prio) {
                error_setg(errp, "femu: nand_preempt_policy=%s requires "
                           "pe_suspend or read_prio", pp);
                return;
            }
        }
        if (bp->suspend_max_shift_ns && (!is_bb_csd_kv || !bp->pe_suspend)) {
            error_setg(errp, "femu: suspend_max_shift_ns requires "
                       "pe_suspend");
            return;
        }
        if (bp->read_bypass_max && (!is_bb_csd_kv || !bp->read_prio)) {
            error_setg(errp, "femu: read_bypass_max requires read_prio");
            return;
        }
    }

    if (n->numa_local_memory && (nvme_ns_shared(n) || n->cxl_dev)) {
        error_setg(errp, "numa_local_memory requires a private backend");
        return;
    }

    /* Format and Sanitize would rewrite the whole medium under its cache. */
    if (n->cxl_dev) {
        if (!femu_cxl_link_check(n, errp) ||
            !femu_cxl_nvme_ops->prepare(n, errp)) {
            return;
        }
        n->oacs &= ~NVME_OACS_FORMAT;
    }

    bs_size = ((int64_t)n->memsz) * 1024 * 1024;

    /*
     * Explicit over-provisioning (bbssd only). Without it, the spare area is just
     * the incidental gap between the NAND capacity implied by the geometry and the
     * devsz_mb-derived namespace. With op_pcent set, back the device with the full
     * NAND capacity and expose a namespace op_pcent smaller, so the over-provision
     * ratio is a known fraction. op_pcent == 0 keeps the devsz_mb-based sizing.
     */
    if (BBSSD(n) && n->op_pcent) {
        BbCtrlParams *bb = &n->bb_params;

        /* the checks keep the NAND bytes, and 100 times them, in 64 bits */
        if (bb_check_geometry(n, errp)) {
            return;
        }
        nand_cap = (uint64_t)bb->nchs * bb->luns_per_ch * bb->pls_per_lun *
                   bb->blks_per_pl * bb->pgs_per_blk * bb->secs_per_pg * bb->secsz;
        if (n->ns_channel_groups) {
            if (nand_cap > FEMU_MAX_NAND_BYTES / n->num_namespaces) {
                error_setg(errp, "ns_channel_groups exceeds total NAND limit");
                return;
            }
            nand_cap *= n->num_namespaces;
        }
        bs_size = nand_cap;
    }

    if (n->hostmem) {
        if (!n->backend_reserve) {
            error_setg(errp, "femu: memdev and backend_reserve=off cannot be "
                       "combined; set reserve=off on the memory-backend");
            return;
        }
        if (n->numa_local_memory) {
            error_setg(errp, "femu: memdev manages its own NUMA policy; do "
                       "not combine with numa_local_memory");
            return;
        }
        if (n->cxl_dev) {
            error_setg(errp, "femu: memdev is not supported with cxl_ssd");
            return;
        }
        if (nvme_ns_shared(n) && n->subsys->storage) {
            error_setg(errp, "femu: secondary controller on shared namespaces "
                       "cannot attach its own memdev");
            return;
        }
    }

    if (n->sriov_is_vf) {
        /* VF borrows PF-owned DRAM backend and namespaces via shared_storage */
    } else if (nvme_ns_shared(n) && n->subsys->storage) {
        n->mbe = n->subsys->storage->mbe;
        n->shared_storage = true;
    } else if (n->cxl_dev) {
        if (!n->backend_reserve) {
            error_setg(errp, "femu: backend_reserve=off is not supported with "
                       "cxl_ssd");
            return;
        }
        /* prepare() lent the medium's backend; the pollers bring its locks */
        backend_init_range_locks(n->mbe);
    } else {
        bool all_kv;

        if (femu_all_ns_kv(n, &all_kv, errp)) {
            return;
        }
        if (all_kv) {
            if (n->hostmem) {
                error_setg(errp, "femu: memdev is not used by pure KV "
                           "namespaces");
                return;
            }
            n->mbe = NULL;
        } else if (n->backend_mode && !strcmp(n->backend_mode, "metaonly")) {
            if (init_dram_backend_metaonly(&n->mbe, bs_size, errp)) {
                return;
            }
        } else if (n->backend_mode &&
                   !strcmp(n->backend_mode, "sparse-file")) {
            if (init_dram_backend_sparse_file(&n->mbe, n->backend_file,
                                              bs_size, errp)) {
                return;
            }
        } else if (!femu_mem_take(&n->budget, bs_size, "memory backend")) {
            femu_mem_budget_error(&n->budget, errp);
            return;
        } else if (n->hostmem) {
            if (init_dram_backend_memdev(&n->mbe, n->hostmem, bs_size, errp)) {
                return;
            }
            if (n->mbe->mode == FEMU_STORE_HOST_SYNC &&
                (n->power_loss || n->durable_at_done || n->persist_file)) {
                error_setg(errp, "femu: shared memdev (share=on) is not "
                           "supported with power_loss, durable_at_done or "
                           "persist_file");
                free_dram_backend(n->mbe);
                n->mbe = NULL;
                return;
            }
        } else if (n->migratable) {
            if (init_dram_backend_migratable(&n->mbe, OBJECT(n), bs_size,
                                             errp)) {
                return;
            }
        } else if (init_dram_backend(&n->mbe, bs_size,
                                     n->numa_local_memory ? n->io_numa_node :
                                     -1, n->backend_reserve, errp)) {
            return;
        }
    }

    /* the host-link model is armed only when a knob asks for it */
    n->pcie_enabled = (n->pcie_bandwidth_mbps || n->pcie_prop_delay_ns ||
                       n->fabric_dpu_cores);
    n->pcie_tx_next_avail_time = 0;
    n->pcie_rx_next_avail_time = 0;
    n->fw_enabled = n->fw_cpu_ns || n->fw_read_ns || n->fw_write_ns ||
                    n->fw_other_ns || n->fw_submit_ns || n->fw_complete_ns ||
                    n->fw_page_ns || n->fw_desc_ns || n->fw_range_ns ||
                    n->fw_gc_shared;
    if (n->fw_enabled) {
        n->fw_core_avail = g_new0(uint64_t, n->fw_cores);
    }
    if (!n->dram_banks &&
        (n->dram_row_bytes != 4096 || n->dram_trp_ns != 15 ||
         n->dram_trcd_ns != 15 || n->dram_tcl_ns != 15)) {
        error_setg(errp, "femu: dram_row_bytes, dram_trp_ns, dram_trcd_ns and "
                   "dram_tcl_ns require dram_banks > 0");
        return;
    }
    if (!femu_dram_init(&n->dram_model, n->dram_banks, n->dram_row_bytes,
                        n->dram_trp_ns, n->dram_trcd_ns, n->dram_tcl_ns,
                        n->dram_mbps)) {
        error_setg(errp, "femu: dram_banks must be 0 or a power of two up to "
                   "%u, and dram_row_bytes a power of two from 512 to 65536",
                   FEMU_DRAM_MAX_BANKS);
        return;
    }
    if (n->policy_plugin_arg && *n->policy_plugin_arg &&
        (!n->policy_plugin || !*n->policy_plugin)) {
        error_setg(errp, "femu: policy_plugin_arg requires policy_plugin");
        return;
    }
    if (n->policy_plugin && *n->policy_plugin) {
        FemuPluginDeviceInfo pinfo = {
            .abi_version = FEMU_PLUGIN_ABI_VERSION,
            .page_bytes = (uint32_t)n->bb_params.secsz *
                          (uint32_t)n->bb_params.secs_per_pg,
            .devsz_mb = n->memsz,
            .nchs = n->configured_nchs,
            .luns_per_ch = n->configured_luns,
            .pls_per_lun = n->bb_params.pls_per_lun,
            .pgs_per_blk = n->bb_params.pgs_per_blk,
            .blks_per_pl = n->bb_params.blks_per_pl,
            .tt_lines = n->bb_params.blks_per_pl,
            .fdp_enabled = n->subsys && n->subsys->params.fdp.enabled,
            .arg = n->policy_plugin_arg,
        };
        g_autofree char *perr = NULL;

        n->policy_plugin_inst = femu_plugin_load(n->policy_plugin, &pinfo,
                                                 &perr);
        if (!n->policy_plugin_inst) {
            error_setg(errp, "femu: %s", perr ? perr : "plugin load failed");
            return;
        }
    }
    pthread_spin_init(&n->pcie_lock, PTHREAD_PROCESS_PRIVATE);
    pthread_spin_init(&n->dram_lock, PTHREAD_PROCESS_PRIVATE);
    n->dram_next_avail_time = 0;
    pthread_spin_init(&n->crypto_lock, PTHREAD_PROCESS_PRIVATE);
    n->crypto_next_avail_time = 0;
    pthread_spin_init(&n->fw_cpu_lock, PTHREAD_PROCESS_PRIVATE);

    n->completed = 0;
    n->power_on_ms = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
    /* doorbells start at 0x1000, two per queue, each 4 << stride bytes apart */
    /*
     * The transport makes BAR0 bits 13:4 read only, so the registers take at
     * least 16 KiB whatever the doorbells need (PCIe Transport 1.3, 3.8.1.10).
     */
    n->reg_size = MAX(16 * KiB, pow2ceil(0x1000 + 2 * (n->nr_io_queues + 1) *
                                         (4 << n->db_stride)));
    /* ns_size is the per-namespace share of the exposed capacity */
    n->ns_capacity = bs_size;
    if (BBSSD(n) && n->op_pcent) {
        n->ns_capacity = nand_cap * 100 / (100ULL + n->op_pcent);
    }
    n->ns_size = n->ns_capacity / (uint64_t)n->num_namespaces;
    if (BBSSD(n) && n->op_pcent) {
        n->ns_size &= ~((1ULL << BDRV_SECTOR_BITS) - 1);
    }

    /* Coperd: [1..nr_io_queues] are used as IO queues */
    n->sq = g_malloc0(sizeof(*n->sq) * (n->nr_io_queues + 1));
    n->cq = g_malloc0(sizeof(*n->cq) * (n->nr_io_queues + 1));
    n->namespace_limit = n->num_namespaces;
    n->namespaces = n->shared_storage ?
                    (n->sriov_pf ? n->sriov_pf->namespaces :
                     n->subsys->storage->namespaces) :
                    g_new0(NvmeNamespace, NVME_MAX_NUM_NAMESPACES);
    n->elpes = g_malloc0(sizeof(*n->elpes) * (n->elpe + 1));
    qemu_spin_init(&n->elp_lock);
    qemu_spin_init(&n->retention_lock);
    for (int d = 0; d < NVME_DST_RESULTS; d++) {
        n->dst_results[d].status = 0xf;     /* entry is empty */
    }
    /* the backing store starts empty, as if never written */
    if (!n->shared_storage) {
        nvme_sanitize_state(n)->sstat = NVME_SSTAT_GDE;
        if (nvme_ns_shared(n)) {
            nvme_sanitize_state(n)->cdw10 = 0;
        }
    }
    seqlock_init(&n->ts_seq);
    nvme_timestamp_set(n, 0, 0);
    n->clr_ms = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
    n->aer_held = g_malloc0(sizeof(*n->aer_held) * (n->aerl + 1));
    QSIMPLEQ_INIT(&n->aer_queue);
    qemu_mutex_init(&n->aer_lock);
    qemu_mutex_init(&n->streams_lock);
    qemu_mutex_init(&n->nvme_mig_lock);
    femu_nvme_mig_reset(n);
    n->aer_bh = qemu_bh_new_guarded(femu_aer_bh, n,
                                    &DEVICE(n)->mem_reentrancy_guard);
    femu_cancel_init(n);
    n->features.int_vector_config = g_malloc0(sizeof(*n->features.int_vector_config) * (n->nr_io_queues + 1));
    n->features.ic_vec = g_new0(NvmeIcVector, n->nr_io_queues + 1);
    for (int v = 0; v <= n->nr_io_queues; v++) {
        qemu_spin_init(&n->features.ic_vec[v].lock);
    }

    if (!nvme_init_pci(n, errp) || !femu_fabric_join(n, errp) ||
        !femu_migrate_init(n, errp)) {
        femu_realize_undo(n);
        return;
    }

    /* FDP: register controller with subsystem if linked */
    if (nvme_init_subsys(n, errp)) {
        femu_realize_undo(n);
        return;
    }

    nvme_init_ctrl(n);
    /*
     * Stop here if the namespaces did not come up. The mode init below builds on
     * initialized namespace state and would otherwise run against half-built
     * namespaces, and it takes the same Error argument, which must not already
     * carry an error.
     */
    if (n->shared_storage && !n->sriov_is_vf && n->ocp) {
        error_setg(errp, "ocp is not supported with a femu-subsys");
        femu_realize_undo(n);
        return;
    }
    /* before any FTL builds its media, which keeps a pointer to it */
    if (n->die_slow) {
        size_t nr = (size_t)n->bb_params.nchs * n->bb_params.luns_per_ch;

        n->die_slow_pct = g_new(uint32_t, nr);
        for (size_t i = 0; i < nr; i++) {
            n->die_slow_pct[i] = 100;
        }
    }
    if (n->shared_storage) {
        FemuCtrl *owner = n->sriov_pf ? n->sriov_pf : n->subsys->storage;

        /* kpio or SR-IOV VF: fixed namespaces of the storage owner */
        n->namespace_limit = (n->kpio || n->sriov_is_vf) ?
                             owner->namespace_limit : NVME_MAX_NUM_NAMESPACES;
        n->namespace_pool_size = owner->namespace_pool_size;
        n->id_ctrl.nn = cpu_to_le32(n->namespace_limit);
        if (!n->kpio && !n->sriov_is_vf) {
            n->id_ctrl.oaes |= cpu_to_le32(NVME_AEC_NS_ATTR);
        }
        nvme_set_ctrl_capacity(n);
    } else if (nvme_init_namespaces(n, errp)) {
        femu_realize_undo(n);
        return;
    }
    /*
     * Fill the capabilities once the namespaces exist, before any FTL runs:
     * a managed bbssd namespace reads OACS to pick its addressing, and the
     * shared storage object copies these fields.
     */
    /*
     * kpio: Copy and Write Uncorrectable write data with no key id, so
     * they are off (dispatch, effects and Identify all read n->oncs).
     */
    if (n->kpio) {
        n->oncs &= ~(NVME_ONCS_WRITE_UNCORR | NVME_ONCS_COPY);
    }
    nvme_caps_id_ctrl(n, &n->id_ctrl);
    if (n->opal || n->kpio) {
        NvmeNamespace *ns = nvme_ns_allocated(n, 1);
        FemuOpalCfg cfg = {
            .lba_size = ns ? NVME_ID_NS_LBADS_BYTES(ns) : 512,
            .admins = 4,
            .users = 8,
            .mpa = n->opal_mpa,
            .kpio = n->kpio,
            .kpio_tags = n->kpio_tags,
            .kpio_rows = n->kpio ? n->num_namespaces : 1,
            .kpio_total = (n->kpio ? n->num_namespaces : 1) * n->kpio_tags,
        };

        if (!femu_opal_config_check(n, errp)) {
            femu_realize_undo(n);
            return;
        }
        femu_opal_pin(&cfg.msid, "MSID", n->serial);
        femu_opal_pin(&cfg.psid, "PSID", n->serial);
        g_strlcpy(cfg.serial, n->serial ? n->serial : "", sizeof(cfg.serial));
        if (n->shared_storage) {
            femu_opal_borrow(n);
        } else {
            femu_opal_start(n, &cfg);
        }
    }
    /* reservations and ANA work on the namespaces that now exist */
    nvme_resv_realize(n);
    nvme_ana_id(n, &n->id_ctrl);
    femu_lsi_init(n);
    /* OCP C6h: the device is "born" when it is realized */
    {
        g_autoptr(GDateTime) now = g_date_time_new_now_local();
        g_autofree char *day = g_date_time_format(now, "%m%d%Y");

        pstrcpy(n->born_on, sizeof(n->born_on), day);
    }
    if (n->sanitize_ms) {
        /* guest-visible state: it runs on the virtual clock */
        n->san_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL,
                                    nvme_sanitize_timer_cb, n);
    }
    if (n->shutdown_ms) {
        /* the host polls CSTS.SHST in guest time */
        n->shut_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, femu_shut_timer_cb,
                                     n);
    }
    if (n->durable_at_done) {
        /* programs end on the host clock of the device */
        n->durable_timer = timer_new_ns(QEMU_CLOCK_REALTIME,
                                        femu_durable_timer_cb, n);
        n->vwc_timer = timer_new_ns(QEMU_CLOCK_REALTIME, femu_vwc_timer_cb,
                                    n);
    }
    if (n->ready_ms || n->recovery_ms) {
        /* the host polls CSTS.RDY in guest time */
        n->ready_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                      femu_ready_timer_cb, n);
    }
    for (uint32_t i = 1; n->ana && i <= n->namespace_limit; i++) {
        if (nvme_ns_allocated(n, i)) {
            nvme_ana_ns(n, nvme_ns_allocated(n, i));
        }
    }

    nvme_register_extensions(n);

    /*
     * Bring up each namespace under its own mode. The controller keeps the table
     * for its own femu_mode for the admin paths, while each namespace gets the
     * one matching the mode it runs.
     */
    for (int i = 0; !n->shared_storage && i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        uint8_t idx = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
        uint64_t page_size = (uint64_t)n->bb_params.secsz *
                            n->bb_params.secs_per_pg;

        if (n->power_loss && (!page_size ||
            page_size % (1ULL << ns->id_ns.lbaf[idx].lbads) ||
            ns->backend_offset % page_size || ns->size % page_size)) {
            error_setg(errp, "power_loss requires page-aligned namespaces "
                       "and whole LBAs per NAND page");
            femu_realize_undo(n);
            return;
        }
        nvme_register_extensions_ns(n, ns);
        if (ns->ext_ops.init) {
            Error *local_err = NULL;

            ns->ext_ops.init(n, ns, &local_err);
            if (local_err) {
                error_propagate(errp, local_err);
                femu_realize_undo(n);
                return;
            }
        }
    }

    /* the DTWIN write limit comes from the FTL of namespace 1 */
    if (!femu_plm_init(n, errp)) {
        femu_realize_undo(n);
        return;
    }

    /* Managed devices name boot namespaces once, never during Create. */
    for (int i = 0; !n->shared_storage && i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (n->ns_mgmt && ns->ext_ops.init_ctrl_name) {
            ns->ext_ops.init_ctrl_name(n, ns);
        }
    }

    /* No namespace runs the controller's own mode: name it from that mode. */
    if (!n->shared_storage && n->num_namespaces && !n->devname[0] &&
        n->ext_ops.init_ctrl_name) {
        n->ext_ops.init_ctrl_name(n, NULL);
    }

    /* the serial number is final now */
    femu_dsn_update(n);

    /* hmb_mb holds the whole mapping table: 8 bytes per page */
    if (n->hmb_mb && n->mbe &&
        (uint64_t)n->hmb_mb * MiB <
        (uint64_t)n->mbe->size / ((uint64_t)n->bb_params.secsz *
                                  n->bb_params.secs_per_pg) * 8) {
        error_setg(errp, "hmb_mb %u MiB is smaller than the mapping table "
                   "of this device (8 bytes per page)", n->hmb_mb);
        femu_realize_undo(n);
        return;
    }

    /* Validate retention before starting threads that would need unwinding. */
    /* the trace first: its failure leaves nothing of the others to undo */
    /* events before the PEL: a refused file leaves no PEL timer behind */
    /*
     * The plan runs after persist_file, whose saved FTL wins, and before
     * the PEL, whose timer femu_realize_undo() does not stop, and before
     * the FTL thread, so it runs alone on the FTL.
     */
    if (!femu_iotrace_init(n, errp) || !femu_persist_init(n, errp) ||
        !femu_precon_run(n, errp) ||
        !femu_events_init(n, errp) || !femu_pel_init(n, errp)) {
        femu_realize_undo(n);
        return;
    }
    n->config_generation = 1;

    if (nvme_ns_shared(n)) {
        if (!n->subsys->storage) {
            n->subsys->storage = nvme_subsys_take_storage(n);
            for (uint32_t i = 0; i < n->num_namespaces; i++) {
                set_bit(i, n->attached_ns);
            }
            n->shared_storage = true;
            /* until the PCI realize ends (femu_qdev_realize()) */
            n->created_storage = true;
            if (n->opal_tper) {
                femu_opal_adopt(n->subsys->storage, n);
            }
        } else if (n->kpio) {
            /* kpio has no Namespace Attachment: every namespace is seen */
            FemuCtrl *storage = n->subsys->storage;

            for (uint32_t i = 0; i < storage->namespace_limit; i++) {
                if (storage->namespaces[i].allocated) {
                    set_bit(i, n->attached_ns);
                }
            }
        }
        memcpy(n->id_ctrl.sn, n->subsys->storage->id_ctrl.sn,
               sizeof(n->id_ctrl.sn));
        memcpy(n->id_ctrl.mn, n->subsys->storage->id_ctrl.mn,
               sizeof(n->id_ctrl.mn));
        memcpy(n->id_ctrl.fr, n->subsys->storage->id_ctrl.fr,
               sizeof(n->id_ctrl.fr));
        memcpy(n->id_ctrl.subnqn, n->subsys->subnqn,
               sizeof(n->id_ctrl.subnqn));
    }

    /*
     * One FTL thread serves every namespace that needs one. It is started after
     * all namespaces are built, so it never runs against half-initialized state,
     * and only once every geometry check has passed.
     */
    if (n->cxl_dev) {
        femu_cxl_nvme_ops->attach(n, &n->namespaces[0]);
    }

    /* after the namespaces, so the epoch reads the clock pollers will read */
    if (n->ocp) {
        femu_ocp_lat_init(n);
    }
    /* slot 1 holds the revision Identify reports, also from shared storage */
    femu_fw_init(n);

    n->use_ftl_thread = femu_needs_ftl_thread(n);
    n->n_ftl_workers = 1;
    if (n->use_ftl_thread && n->ftl_shards > 1 && !n->test_fuzz &&
        n->namespaces && n->namespaces[0].nr_ssd_shards > 1) {
        n->n_ftl_workers = n->namespaces[0].nr_ssd_shards;
    } else if (n->use_ftl_thread && n->ftl_workers > 1 && !n->test_fuzz) {
        bool disjoint = true;

        for (uint32_t a = 0; a < n->num_namespaces && disjoint; a++) {
            struct ssd *sa = n->namespaces ? n->namespaces[a].ssd : NULL;

            if (!sa) {
                disjoint = false;
                break;
            }
            for (uint32_t b = a + 1; b < n->num_namespaces; b++) {
                if (n->namespaces[b].ssd == sa) {
                    disjoint = false;
                    break;
                }
            }
        }
        if (disjoint) {
            n->n_ftl_workers = MIN(n->ftl_workers, n->num_namespaces);
        }
    }
    /* x-fuzz: no FEMU thread runs beside the fuzzer's own */
    if (n->use_ftl_thread && !n->test_fuzz) {
        if (n->poll_adaptive) {
            n->ftl_sleep = qemu_memalign(64, sizeof(FemuPollSleep));
            femu_poll_sleep_init(n->ftl_sleep);
        }
        if (n->n_ftl_workers > 1) {
            size_t sbytes = sizeof(FemuSweep) * n->n_ftl_workers;

            n->ftl_w_in_sweep = qemu_memalign(64, sbytes);
            memset(n->ftl_w_in_sweep, 0, sbytes);
            if (n->ftl_inline) {
                size_t lbytes = sizeof(FemuNsSpin) * n->num_namespaces;

                n->ns_ftl_spin = qemu_memalign(64, lbytes);
                for (uint32_t i = 0; i < n->num_namespaces; i++) {
                    qemu_spin_init(&n->ns_ftl_spin[i].lock);
                }
            }
            if (n->poll_adaptive) {
                n->ftl_w_sleep = qemu_memalign(64, sizeof(FemuPollSleep) *
                                               n->n_ftl_workers);
                for (uint32_t s = 0; s < n->n_ftl_workers; s++) {
                    femu_poll_sleep_init(&n->ftl_w_sleep[s]);
                }
            }
        }
        qemu_event_init(&n->ftl_start, false);
        qemu_thread_create(&n->ftl_thread, "FEMU-FTL-Thread", femu_ftl_thread,
                           n, QEMU_THREAD_JOINABLE);
        n->ftl_thread_running = true;
    }
    femu_thermal_start(n);
    femu_pmeas_start(n);
    femu_mi_init(n);
}

static DeviceRealize femu_parent_realize;

/*
 * Wraps the PCI realize, which calls femu_realize() and then loads the
 * option ROM. On a refusal it has already run femu_exit(), which restored
 * the subsystem; on success the snapshot goes.
 */
static void femu_qdev_realize(DeviceState *dev, Error **errp)
{
    Error *err = NULL;

    femu_parent_realize(dev, &err);
    if (err) {
        error_propagate(errp, err);
        return;
    }
    femu_fdp_snap_commit(FEMU(dev));
    FEMU(dev)->created_storage = false;
}

/*
 * Stop and join the FTL thread. The rings, namespaces, FTL state and backend it
 * works on are all freed right after this, so it must no longer be running.
 */
static void femu_stop_ftl_thread(FemuCtrl *n)
{
    FemuQueryReq *q;

    if (!n->ftl_thread_running) {
        return;
    }

    n->ftl_stopping = true;
    smp_mb();   /* publish the flag before waiting on the thread to see it */
    qemu_event_set(&n->ftl_start);
    femu_wake_ftl(n, true);
    qemu_thread_join(&n->ftl_thread);
    qemu_event_destroy(&n->ftl_start);
    if (n->ftl_sleep) {
        femu_poll_sleep_destroy(n->ftl_sleep);
        qemu_vfree(n->ftl_sleep);
        n->ftl_sleep = NULL;
    }
    if (n->ftl_w_sleep) {
        for (uint32_t s = 0; s < n->n_ftl_workers; s++) {
            femu_poll_sleep_destroy(&n->ftl_w_sleep[s]);
        }
        qemu_vfree(n->ftl_w_sleep);
        n->ftl_w_sleep = NULL;
    }
    if (n->ftl_w_in_sweep) {
        qemu_vfree(n->ftl_w_in_sweep);
        n->ftl_w_in_sweep = NULL;
    }
    qemu_vfree(n->ns_ftl_spin);
    n->ns_ftl_spin = NULL;
    n->ftl_thread_running = false;
    /* nothing serves a query posted after the thread's last pass */
    q = qatomic_xchg(&n->query_req, NULL);
    if (q) {
        femu_query_cancel(q);
    }
}

/*
 * Stop and join the poller threads. Everything they reach -- the queues, the
 * rings, and each namespace's mode state -- is freed during teardown, so they
 * must be gone before any of it is released.
 */
static void femu_stop_pollers(FemuCtrl *n)
{
    int i;

    if (!n->poller) {
        return;   /* the host never enabled the controller */
    }

    n->poller_stopping = true;
    smp_mb();   /* publish the flag before waiting on the threads to see it */
    nvme_wake_all_pollers(n, true);
    for (i = 1; i <= n->nr_pollers; i++) {
        qemu_thread_join(&n->poller[i]);
    }
    g_free(n->poller);
    n->poller = NULL;
}

static void nvme_destroy_poller(FemuCtrl *n)
{
    int i;
    femu_debug("Destroying NVMe poller !!\n");

    for (i = 1; i <= n->nr_pollers; i++) {
        femu_cplq_free(n->pq[i]);
        femu_ring_free(n->to_poller[i]);
        femu_ring_free(n->to_ftl[i]);
    }
    if (n->to_ftl_w) {
        for (uint32_t s = 0; s < n->n_ftl_workers; s++) {
            femu_ring_free(n->to_ftl_w[s]);
        }
        g_free(n->to_ftl_w);
        n->to_ftl_w = NULL;
    }

    g_free(n->pq);
    n->pq = NULL;
    g_free(n->to_poller);
    n->to_poller = NULL;
    g_free(n->to_ftl);
    n->to_ftl = NULL;
    /* the threads are joined by now, so what they were reading can go */
    g_free(n->poller_args);
    n->poller_args = NULL;
    g_free(n->cpl_backlog);
    g_clear_pointer(&n->ic_held, g_free);
    /* unplug gave back every hung request in femu_events_free() */
    g_clear_pointer(&n->fs_hung, g_free);
    g_clear_pointer(&n->fs_fence_ack, g_free);
    qemu_vfree(n->poller_in_sweep);
    n->poller_in_sweep = NULL;
    if (n->poller_sleep) {
        for (i = 0; i <= n->nr_pollers; i++) {
            femu_poll_sleep_destroy(&n->poller_sleep[i]);
        }
        qemu_vfree(n->poller_sleep);
        n->poller_sleep = NULL;
    }
    g_clear_pointer(&n->adm_freeze_ack, g_free);
    if (n->dsa_ctx) {
        for (i = 1; i <= n->nr_pollers; i++) {
            if (n->dsa_ctx[i]) {
                dsa_copy_close(n->dsa_ctx[i]);
                n->dsa_ctx[i] = NULL;
            }
        }
        g_free(n->dsa_ctx);
        n->dsa_ctx = NULL;
    }
    qemu_vfree(n->poller_ctr);   /* allocated with qemu_memalign */
    n->poller_ctr = NULL;
    g_free(n->stage_sets);
    n->stage_sets = NULL;
    g_clear_pointer(&n->stage_ns_sets, g_free);
    g_clear_pointer(&n->stage_cleared, g_free);
    femu_dep_ring_free(&n->dep_ring);
    g_free(n->nand_profile_name);
    n->nand_profile_name = NULL;
    g_clear_pointer(&n->nand_profile_data, g_free);
}

/*
 * The allocation map and the uncorrectable-block map of every namespace. They
 * are sized from the block count, so a large device leaks tens of megabytes per
 * add and remove without this.
 */
static void femu_free_namespace_bitmaps(FemuCtrl *n)
{
    int i;

    for (i = 0; n->namespaces && i < n->namespace_limit; i++) {
        nvme_ns_release(n, &n->namespaces[i]);
    }
}

/*
 * Run each mode's exit once. A namespace may run a mode other than the
 * controller's, and every mode's exit walks the namespaces itself, so dispatch
 * over the distinct handlers rather than once per namespace.
 */
/*
 * Post whatever events are queued, from the main loop rather than a poller.
 * Health warnings the FTL thread saw begin are raised here first, for the
 * kinds the host enabled in Asynchronous Event Configuration.
 */
static void femu_aer_bh(void *opaque)
{
    FemuCtrl *n = opaque;
    uint32_t bits = qatomic_xchg(&n->health_pending, 0);
    uint32_t aec = NVME_AEC_SMART(n->features.async_config);

    /* a warning that began is a controller-initiated telemetry trigger too */
    femu_tel_capture(n, qatomic_xchg(&n->tel_req, 0));
    /* a health warning moved: NVMe-MI flags see it now, not at the tick */
    femu_mi_note(n);

    if (bits & aec & NVME_SMART_SPARE) {
        nvme_enqueue_event(n, NVME_AER_TYPE_SMART,
                           NVME_AER_INFO_SMART_SPARE_THRESH,
                           NVME_LOG_SMART_INFO);
    }
    if (bits & aec & NVME_SMART_RELIABILITY) {
        nvme_enqueue_event(n, NVME_AER_TYPE_SMART,
                           NVME_AER_INFO_SMART_RELIABILITY,
                           NVME_LOG_SMART_INFO);
    }
    /*
     * Media placed in read only mode is a reliability event too (Fig. 153),
     * and so is a failed volatile memory backup (OCP INCS-1).
     */
    if (bits & aec & (NVME_SMART_MEDIA_READ_ONLY |
                      NVME_SMART_FAILED_VOLATILE_MEDIA)) {
        nvme_enqueue_event(n, NVME_AER_TYPE_SMART,
                           NVME_AER_INFO_SMART_RELIABILITY,
                           NVME_LOG_SMART_INFO);
    }
    nvme_process_aers(n);
}

static void femu_exit_extensions(FemuCtrl *n)
{
    const FemuExtCtrlOps *modes[FEMU_NR_MODES];
    size_t nr = femu_ext_ops_modes(n, modes, ARRAY_SIZE(modes));

    for (size_t i = 0; i < nr; i++) {
        if (modes[i]->exit) {
            modes[i]->exit(n);
        }
    }
    femu_bus_free(n);
}

static void femu_exit(PCIDevice *pci_dev)
{
    FemuCtrl *n = FEMU(pci_dev);

    femu_sriov_exit_pf(n);
    if (n->sriov_is_vf) {
        femu_sriov_detach_vf(n);
    }
    femu_migrate_exit(n);
    pcie_aer_exit(pci_dev);
    pci_dev->exp.aer_log.log = NULL;

    femu_debug("femu_exit starting!\n");
    femu_thermal_stop(n);
    femu_pmeas_stop(n);
    /* no scheduled action may reach a device that is going */
    femu_events_cancel(n);

    /*
     * Stop every thread first. femu_exit_extensions() releases each mode's FTL
     * and namespace state, which the pollers read on the I/O path, and
     * nvme_destroy_poller() then frees the rings and joins nothing.
     *
     * Pollers before the FTL thread: they are what feeds it, so stopping the
     * consumer first leaves them enqueueing into a ring nothing drains, which
     * fills and then complains once per request.
     */
    femu_save_job_exit(n);
    femu_persist_quiesce(n);
    femu_stop_pollers(n);
    femu_stop_ftl_thread(n);
    /* no thread reads the schedule now */
    femu_events_free(n);
    /* no poller posts a completion now */
    femu_iotrace_exit(n);
    femu_persist_exit(n);
    femu_pel_exit(n);
    femu_lsi_exit(n);
    /* no media op runs now; the FTLs that read the table are stopped */
    g_clear_pointer(&n->die_slow_pct, g_free);
    femu_fw_exit(n);
    nvme_resv_exit(n);
    g_clear_pointer(&n->san_timer, timer_free);
    g_clear_pointer(&n->ready_timer, timer_free);
    g_clear_pointer(&n->shut_timer, timer_free);
    g_clear_pointer(&n->durable_timer, timer_free);
    g_clear_pointer(&n->vwc_timer, timer_free);
    g_clear_pointer(&n->plm_st.hold_timer, timer_free);
    g_clear_pointer(&n->plp_timer, timer_free);
    if (n->cxl_dev) {
        femu_cxl_nvme_ops->detach(n);
    }
    if (!n->shared_storage) {
        femu_exit_extensions(n);
    }
    femu_plugin_unload(n->policy_plugin_inst);
    n->policy_plugin_inst = NULL;
    femu_spdm_exit(n);
    femu_mi_exit(n);
    femu_mem_check_empty(&n->mem, "a controller");

    nvme_clear_ctrl(n, true, FEMU_FS_WHY_UNPLUG);
    nvme_destroy_poller(n);
    /* the pollers are gone: no grant can read it any more */
    femu_opal_stop(n);
    /* the pollers are gone, so nothing can wake the bottom half any more */
    qemu_bh_delete(n->aer_bh);
    n->aer_bh = NULL;
    qemu_mutex_destroy(&n->aer_lock);
    qemu_mutex_destroy(&n->streams_lock);
    qemu_mutex_destroy(&n->nvme_mig_lock);
    femu_cancel_exit(n);
    if (!n->shared_storage && !n->cxl_dev) {
        free_dram_backend(n->mbe);
    } else if (n->cxl_dev) {
        backend_free_range_locks(n->mbe);
    }

    if (!n->shared_storage) {
        femu_free_namespace_bitmaps(n);
    }
    femu_fabric_leave(n);
    pthread_spin_destroy(&n->pcie_lock);
    pthread_spin_destroy(&n->dram_lock);
    pthread_spin_destroy(&n->crypto_lock);
    pthread_spin_destroy(&n->fw_cpu_lock);
    g_free(n->fw_core_avail);
    n->fw_core_avail = NULL;

    /* FDP: unregister controller from subsystem */
    if (n->subsys) {
        /* PCI refused the device after femu_realize() */
        femu_fdp_snap_restore(n);
        femu_subsys_unregister_ctrl(n->subsys, n);
    }

    if (!n->shared_storage) {
        g_free(n->namespaces);
    }
    g_free(n->features.int_vector_config);
    g_free(n->features.ic_vec);
    {
        NvmeAsyncEvent *event;

        while ((event = QSIMPLEQ_FIRST(&n->aer_queue)) != NULL) {
            QSIMPLEQ_REMOVE_HEAD(&n->aer_queue, entry);
            g_free(event);
        }
    }
    g_free(n->aer_held);
    g_free(n->elpes);
    g_free(n->tel_host_da4);
    g_free(n->tel_ctrl_da4);
    g_free(n->cq);
    g_free(n->sq);
    /*
     * The BAR regions are owned by this device and were never referenced by
     * it, so there is nothing here to release: a memory region holds a
     * reference on its owner, not the other way round. Dropping one per BAR
     * took the controller's reference count below what the address space
     * still held, and the flatview that outlives the eject then finalized the
     * device from inside its own teardown loop, freeing this object while it
     * was still walking regions embedded in it.
     */
    if (n->sriov_is_vf) {
        msix_uninit(pci_dev, &n->bar0, &n->bar0);
    } else {
        msix_uninit_exclusive_bar(pci_dev);
    }
}

static const Property femu_props[] = {
    DEFINE_PROP_STRING("serial", FemuCtrl, serial),
    DEFINE_PROP_STRING("pel_file", FemuCtrl, pel_file),
    DEFINE_PROP_STRING("persist_file", FemuCtrl, persist_file),
    DEFINE_PROP_BOOL("persist_incremental", FemuCtrl, persist_incremental,
                     false),
    DEFINE_PROP_BOOL("persist_ftl", FemuCtrl, persist_ftl, false),
    DEFINE_PROP_BOOL("persist_load_only", FemuCtrl, persist_load_only, false),
    DEFINE_PROP_BOOL("rrl", FemuCtrl, rrl, false),
    DEFINE_PROP_UINT32("devsz_mb", FemuCtrl, memsz, 1024), /* in MB */
    DEFINE_PROP_SIZE("mem_limit", FemuCtrl, mem_limit, 0),
    DEFINE_PROP_UINT32("namespaces", FemuCtrl, num_namespaces, 1),
    DEFINE_PROP_UINT32("queues", FemuCtrl, nr_io_queues, 8),
    DEFINE_PROP_UINT32("entries", FemuCtrl, max_q_ents, 0x7ff),
    DEFINE_PROP_BOOL("adaptive_batch", FemuCtrl, adaptive_batch, false),
    DEFINE_PROP_BOOL("idle_backoff", FemuCtrl, idle_backoff, false),
    DEFINE_PROP_STRING("poll_mode", FemuCtrl, poll_mode),
    DEFINE_PROP_UINT32("ftl_workers", FemuCtrl, ftl_workers, 1),
    DEFINE_PROP_UINT32("ftl_shards", FemuCtrl, ftl_shards, 1),
    DEFINE_PROP_UINT32("ftl_shard_stripe_kb", FemuCtrl,
                       ftl_shard_stripe_kb, 64),
    DEFINE_PROP_BOOL("ftl_inline", FemuCtrl, ftl_inline, false),
    DEFINE_PROP_BOOL("numa_local_memory", FemuCtrl, numa_local_memory, false),
    DEFINE_PROP_INT32("io_numa_node", FemuCtrl, io_numa_node, -1),
    DEFINE_PROP_UINT8("multipoller_enabled", FemuCtrl, multipoller_enabled, 0),
    DEFINE_PROP_UINT32("poller_ratio", FemuCtrl, poller_ratio, 1),
    DEFINE_PROP_BOOL("wrr", FemuCtrl, wrr, false),
    DEFINE_PROP_BOOL("hiops_inline", FemuCtrl, hiops_inline, true),
    DEFINE_PROP_BOOL("hiops_rawmap", FemuCtrl, hiops_rawmap, true),
    DEFINE_PROP_BOOL("hiops_dsa", FemuCtrl, hiops_dsa, false),
    DEFINE_PROP_UINT32("dsa_min_copy", FemuCtrl, dsa_min_copy, 4096),
    DEFINE_PROP_BOOL("io_stages", FemuCtrl, io_stages, false),
    DEFINE_PROP_BOOL("io_causes", FemuCtrl, io_causes, false),
    DEFINE_PROP_BOOL("io_causes_detail", FemuCtrl, io_causes_detail, false),
    DEFINE_PROP_UINT8("max_cqes", FemuCtrl, max_cqes, 0x4),
    DEFINE_PROP_UINT8("max_sqes", FemuCtrl, max_sqes, 0x6),
    DEFINE_PROP_UINT8("stride", FemuCtrl, db_stride, 0),
    DEFINE_PROP_UINT8("aerl", FemuCtrl, aerl, 3),
    DEFINE_PROP_UINT8("acl", FemuCtrl, acl, 3),
    DEFINE_PROP_UINT8("elpe", FemuCtrl, elpe, 3),
    DEFINE_PROP_UINT8("mdts", FemuCtrl, mdts, 10),
    DEFINE_PROP_UINT8("cqr", FemuCtrl, cqr, 1),
    DEFINE_PROP_UINT8("vwc", FemuCtrl, vwc, 0),
    DEFINE_PROP_BOOL("power_loss", FemuCtrl, power_loss, false),
    DEFINE_PROP_BOOL("plp", FemuCtrl, plp, false),
    DEFINE_PROP_BOOL("sdc", FemuCtrl, sdc, false),
    DEFINE_PROP_UINT32("sdc_ppm", FemuCtrl, sdc_ppm, 0),
    DEFINE_PROP_STRING("sdc_kind", FemuCtrl, sdc_kind),
    DEFINE_PROP_UINT64("sdc_seed", FemuCtrl, sdc_seed, 1),
    DEFINE_PROP_BOOL("e2e_check", FemuCtrl, e2e_check, true),
    DEFINE_PROP_UINT32("plp_health", FemuCtrl, plp_health, 120),
    DEFINE_PROP_STRING("plp_fail_mode", FemuCtrl, plp_fail_mode),
    DEFINE_PROP_BOOL("durable_at_done", FemuCtrl, durable_at_done, false),
    DEFINE_PROP_UINT32("ready_ms", FemuCtrl, ready_ms, 0),
    DEFINE_PROP_UINT32("recovery_ms", FemuCtrl, recovery_ms, 0),
    DEFINE_PROP_UINT32("shutdown_ms", FemuCtrl, shutdown_ms, 0),
    DEFINE_PROP_UINT8("intc", FemuCtrl, intc, 0),
    DEFINE_PROP_UINT8("intc_thresh", FemuCtrl, intc_thresh, 0),
    DEFINE_PROP_UINT8("intc_time", FemuCtrl, intc_time, 0),
    DEFINE_PROP_UINT8("ms", FemuCtrl, ms, 16),
    DEFINE_PROP_UINT8("ms_max", FemuCtrl, ms_max, 64),
    DEFINE_PROP_UINT8("dlfeat", FemuCtrl, dlfeat, 1),
    /* reported temperature in Kelvin; 0x143 (50 C) is the NVMe default */
    DEFINE_PROP_UINT16("temperature", FemuCtrl, temperature,
                       NVME_TEMPERATURE),
    DEFINE_PROP_UINT8("mpsmin", FemuCtrl, mpsmin, 0),
    DEFINE_PROP_UINT8("mpsmax", FemuCtrl, mpsmax, 0),
    DEFINE_PROP_UINT8("nlbaf", FemuCtrl, nlbaf, 5),
    DEFINE_PROP_UINT32("atomic_write_lbas", FemuCtrl, atomic_write_lbas, 0),
    DEFINE_PROP_UINT32("awupf_lbas", FemuCtrl, awupf_lbas, 0),
    DEFINE_PROP_BOOL("perf_hints", FemuCtrl, perf_hints, false),
    DEFINE_PROP_BOOL("ocp", FemuCtrl, ocp, false),
    DEFINE_PROP_BOOL("telemetry_da4", FemuCtrl, telemetry_da4, false),
    DEFINE_PROP_UINT32("crypto_mbps", FemuCtrl, crypto_mbps, 0),
    DEFINE_PROP_UINT32("hmb_mb", FemuCtrl, hmb_mb, 0),
    DEFINE_PROP_INT32("hmb_ns", FemuCtrl, hmb_ns, 1000),
    DEFINE_PROP_UINT8("fw_slots", FemuCtrl, fw_slots, 0),
    DEFINE_PROP_BOOL("lockdown", FemuCtrl, lockdown, false),
    DEFINE_PROP_BOOL("x-opal", FemuCtrl, opal, false),
    DEFINE_PROP_BOOL("x-opal-mpa", FemuCtrl, opal_mpa, false),
    DEFINE_PROP_BOOL("kpio", FemuCtrl, kpio, false),
    DEFINE_PROP_UINT16("kpio_tags", FemuCtrl, kpio_tags, 16),
    DEFINE_PROP_UINT16("spdm_port", FemuCtrl, spdm_port, 0),
    DEFINE_PROP_SPDM_TRANS("spdm_trans", FemuCtrl, spdm_trans,
                           SPDM_SOCKET_TRANSPORT_TYPE_PCI_DOE),
    DEFINE_PROP_UINT32("x-spdm-timeout-ms", FemuCtrl, spdm_timeout_ms, 1000),
    DEFINE_PROP_BOOL("reservations", FemuCtrl, reservations, false),
    DEFINE_PROP_BOOL("power_states", FemuCtrl, power_states, false),
    DEFINE_PROP_BOOL("ana", FemuCtrl, ana, false),
    DEFINE_PROP_BOOL("nvme_mi", FemuCtrl, nvme_mi, false),
    DEFINE_PROP_UINT32("sanitize_ms", FemuCtrl, sanitize_ms, 0),
    DEFINE_PROP_BOOL("sanitize_ops", FemuCtrl, sanitize_ops, false),
    DEFINE_PROP_UINT8("ps_max_watts", FemuCtrl, ps_max_watts, 25),
    DEFINE_PROP_STRING("ocp_profile", FemuCtrl, ocp_profile),
    DEFINE_PROP_UINT8("lba_index", FemuCtrl, lba_index, 0),
    DEFINE_PROP_UINT8("extended", FemuCtrl, extended, 0),
    DEFINE_PROP_BOOL("pi", FemuCtrl, pi, false),
    DEFINE_PROP_UINT8("pif", FemuCtrl, pif, 0),
    DEFINE_PROP_BOOL("pci_pm", FemuCtrl, pci_pm, false),
    DEFINE_PROP_UINT16("sriov_max_vfs", FemuCtrl, sriov_max_vfs, 0),
    DEFINE_PROP_UINT16("sriov_vq_flexible", FemuCtrl, sriov_vq_flexible, 0),
    DEFINE_PROP_UINT16("sriov_vi_flexible", FemuCtrl, sriov_vi_flexible, 0),
    DEFINE_PROP_UINT32("sriov_vf_bw_mbps", FemuCtrl, sriov_vf_bw_mbps, 0),
    DEFINE_PROP_BOOL("migratable", FemuCtrl, migratable, false),
    DEFINE_PROP_BOOL("nvme_live_mig", FemuCtrl, nvme_live_mig, false),
    DEFINE_PROP_UINT8("dpc", FemuCtrl, dpc, 0),
    DEFINE_PROP_UINT8("dps", FemuCtrl, dps, 0),
    DEFINE_PROP_UINT8("mc", FemuCtrl, mc, 0),
    DEFINE_PROP_UINT8("meta", FemuCtrl, meta, 0),
    DEFINE_PROP_UINT32("cmbsz", FemuCtrl, cmbsz, 0),
    DEFINE_PROP_UINT32("cmbloc", FemuCtrl, cmbloc, 0),
    DEFINE_PROP_BOOL("ns_mgmt", FemuCtrl, ns_mgmt, false),
    /*
     * With ns_mgmt, each bbssd namespace owns a full-geometry FTL: 20 bytes
     * per NAND page for maps and page state (80 MiB at default geometry),
     * plus block/line state and optional caches, apart from the shared backend.
     * Bound allocated namespaces, including detached ones, before FTL setup.
     */
    DEFINE_PROP_UINT32("bbssd_ns_limit", FemuCtrl, bbssd_ns_limit, 4),
    DEFINE_PROP_UINT16("fdp_wear_scan", FemuCtrl, fdp_wear_scan, 0),
    DEFINE_PROP_BOOL("streams_lru", FemuCtrl, streams_lru, false),
    DEFINE_PROP_BOOL("streams", FemuCtrl, streams, false),
    DEFINE_PROP_UINT16("streams.max", FemuCtrl, streams_max, 8),
    DEFINE_PROP_UINT16("oacs", FemuCtrl, oacs, NVME_OACS_FORMAT),
    /*
     * Save/Select Feature Support is how a host learns it may use the Select
     * field and the Save bit of Get/Set Features, which the controller serves.
     * Compare, Dataset Management, Write Zeroes, Verify and Copy are on as on
     * a real drive. Write Uncorrectable stays opt-in: it makes reads fail.
     */
    DEFINE_PROP_UINT16("oncs", FemuCtrl, oncs,
                       NVME_ONCS_COMPARE | NVME_ONCS_DSM |
                       NVME_ONCS_WRITE_ZEROS | NVME_ONCS_FEATURES |
                       NVME_ONCS_VERIFY | NVME_ONCS_COPY),
    DEFINE_PROP_BOOL("sgl", FemuCtrl, sgl, false),
    DEFINE_PROP_UINT16("vid", FemuCtrl, vid, 0x1d1d),
    DEFINE_PROP_UINT16("did", FemuCtrl, did, 0x1f1f),
    DEFINE_PROP_UINT8("femu_mode", FemuCtrl, femu_mode, FEMU_NOSSD_MODE),
    DEFINE_PROP_STRING("mode", FemuCtrl, mode_name),
    DEFINE_PROP_STRING("io_trace", FemuCtrl, io_trace),
    DEFINE_PROP_STRING("events_file", FemuCtrl, events_file),
    DEFINE_PROP_STRING("events_start", FemuCtrl, events_start),
    DEFINE_PROP_STRING("events_log", FemuCtrl, events_log),
    DEFINE_PROP_UINT32("events_max_faults", FemuCtrl, events_max_faults,
                       4096),
    DEFINE_PROP_BOOL("die_slow", FemuCtrl, die_slow, false),
    DEFINE_PROP_UINT32("die_thermal_tau_ms", FemuCtrl, die_thermal_tau_ms, 0),
    DEFINE_PROP_UINT32("channel_mw", FemuCtrl, channel_mw, 0),
    DEFINE_PROP_UINT32("device_mw", FemuCtrl, device_mw, 0),
    DEFINE_PROP_UINT16("channel_hot_k", FemuCtrl, channel_hot_k, 0),
    DEFINE_PROP_UINT32("die_thermal_r", FemuCtrl, die_thermal_r, 0),
    DEFINE_PROP_BOOL("die_stats", FemuCtrl, die_stats, false),
    DEFINE_PROP_UINT8("flash_type", FemuCtrl, flash_type, MLC),
    DEFINE_PROP_UINT8("lver", FemuCtrl, lver, 0x2),
    DEFINE_PROP_BOOL("oc12_write_once", FemuCtrl,
                     oc_params.oc12_write_once, false),
    DEFINE_PROP_BOOL("oc12_channel_timing", FemuCtrl,
                     oc_params.channel_timing, false),
    DEFINE_PROP_BOOL("oc20_channel_timing", FemuCtrl,
                     oc_params.oc20_channel_timing, false),
    DEFINE_PROP_BOOL("oc20_page_types", FemuCtrl, oc_params.page_types, false),
    DEFINE_PROP_UINT16("lsec_size", FemuCtrl, oc_params.sec_size, 4096),
    DEFINE_PROP_UINT8("lsecs_per_pg", FemuCtrl, oc_params.secs_per_pg, 4),
    DEFINE_PROP_UINT16("lpgs_per_blk", FemuCtrl, oc_params.pgs_per_blk, 512),
    DEFINE_PROP_UINT8("lmax_sec_per_rq", FemuCtrl, oc_params.max_sec_per_rq, 64),
    DEFINE_PROP_UINT8("lnum_ch", FemuCtrl, oc_params.num_ch, 2),
    DEFINE_PROP_UINT8("lnum_lun", FemuCtrl, oc_params.num_lun, 8),
    DEFINE_PROP_UINT8("lnum_pln", FemuCtrl, oc_params.num_pln, 2),
    DEFINE_PROP_UINT16("lmetasize", FemuCtrl, oc_params.sos, 16),
    /*
     * Open-Channel 2.0 lets a host reset a chunk it has not filled only when
     * the controller says it can. The capability was built but nothing could
     * turn it on, so every such reset was refused.
     */
    DEFINE_PROP_UINT8("learly_reset", FemuCtrl, params.oc20.early_reset, 0),
    DEFINE_PROP_UINT64("fdm_size", FemuCtrl, csd_params.fdm_size_mb, 0),
    DEFINE_PROP_UINT8("nr_cu", FemuCtrl, csd_params.nr_cu, 4),
    DEFINE_PROP_UINT8("nr_thread", FemuCtrl, csd_params.nr_thread, 4),
    DEFINE_PROP_UINT64("time_slice", FemuCtrl, csd_params.time_slice, 200000),
    DEFINE_PROP_UINT64("context_switch_time", FemuCtrl,
                       csd_params.context_switch_time, 200),
    DEFINE_PROP_UINT16("csf_runtime_scale", FemuCtrl,
                       csd_params.csf_runtime_scale, 3),
    DEFINE_PROP_STRING("csd_program_dir", FemuCtrl, csd_params.program_dir),
    DEFINE_PROP_UINT32("csd_slm_size", FemuCtrl, csd_params.slm_size_mb, 0),
    DEFINE_PROP_BOOL("csd_cp", FemuCtrl, csd_params.cp, false),
    DEFINE_PROP_BOOL("csd_legacy_opcodes", FemuCtrl,
                     csd_params.legacy_opcodes, false),
    DEFINE_PROP_BOOL("csd_preempt", FemuCtrl, csd_params.preempt, false),
    DEFINE_PROP_UINT32("csd_stage_mbps", FemuCtrl, csd_params.stage_mbps, 0),
    DEFINE_PROP_BOOL("csd_pause", FemuCtrl, csd_params.pause, false),
    DEFINE_PROP_UINT32("csd_pause_max_ms", FemuCtrl, csd_params.pause_max_ms,
                       1000),
    DEFINE_PROP_STRING("kv_timing", FemuCtrl, kv_timing),
    DEFINE_PROP_STRING("kv_model_coeffs", FemuCtrl, kv_model_coeffs),
    DEFINE_PROP_STRING("kv_index", FemuCtrl, kv_index),
    DEFINE_PROP_UINT32("kv_lsm_memtable_keys", FemuCtrl, kv_lsm_memtable_keys,
                       FEMU_KV_LSM_MEMTABLE_DEF),
    DEFINE_PROP_UINT32("kv_lsm_size_ratio", FemuCtrl, kv_lsm_size_ratio,
                       FEMU_KV_LSM_RATIO_DEF),
    DEFINE_PROP_BOOL("kv_lsm_paced", FemuCtrl, kv_lsm_paced, false),
    DEFINE_PROP_BOOL("kv_lsm_cache", FemuCtrl, kv_lsm_cache, false),
    DEFINE_PROP_BOOL("kv_lsm_bloom", FemuCtrl, kv_lsm_bloom, false),
    DEFINE_PROP_BOOL("kv_lsm_admit", FemuCtrl, kv_lsm_admit, false),
    DEFINE_PROP_UINT32("kv_lsm_pinned_levels", FemuCtrl, kv_lsm_pinned_levels,
                       FEMU_KV_LSM_PINNED_DEF),
    DEFINE_PROP_UINT32("kv_gc_idle_ms", FemuCtrl, kv_gc_idle_ms, 0),
    DEFINE_PROP_BOOL("kv_pack", FemuCtrl, kv_pack, true),
    DEFINE_PROP_UINT32("kv_max_keys", FemuCtrl, kv_max_keys, 0),
    DEFINE_PROP_UINT8("zns_num_ch", FemuCtrl, zns_params.zns_num_ch, 2),
    DEFINE_PROP_UINT8("zns_num_lun", FemuCtrl, zns_params.zns_num_lun, 4),
    DEFINE_PROP_UINT8("zns_num_plane", FemuCtrl, zns_params.zns_num_plane, 2),
    DEFINE_PROP_UINT8("zns_num_blk", FemuCtrl, zns_params.zns_num_blk, 32),
    DEFINE_PROP_INT32("zns_flash_type", FemuCtrl, zns_params.zns_flash_type, QLC),
    DEFINE_PROP_INT64("zns_pg_rd_lat", FemuCtrl, zns_params.zns_pg_rd_lat, 0),
    DEFINE_PROP_INT64("zns_pg_wr_lat", FemuCtrl, zns_params.zns_pg_wr_lat, 0),
    DEFINE_PROP_INT64("zns_blk_er_lat", FemuCtrl, zns_params.zns_blk_er_lat, 0),
    DEFINE_PROP_INT64("zns_cmd_addr_lat", FemuCtrl, zns_params.zns_cmd_addr_lat, 0),
    DEFINE_PROP_INT64("zns_pg_xfer_lat", FemuCtrl, zns_params.zns_pg_xfer_lat, 0),
    DEFINE_PROP_INT64("zns_status_lat", FemuCtrl, zns_params.zns_status_lat, 0),
    DEFINE_PROP_INT32("zns_pe_suspend", FemuCtrl, zns_params.zns_pe_suspend, 0),
    DEFINE_PROP_INT32("zns_lun_contention", FemuCtrl, zns_params.zns_lun_contention, 0),
    DEFINE_PROP_INT32("zns_reset_by_fill", FemuCtrl, zns_params.zns_reset_by_fill, 0),
    DEFINE_PROP_UINT32("zns_fzr_sec", FemuCtrl, zns_params.zns_fzr_sec, 0),
    DEFINE_PROP_UINT32("zns_frl_sec", FemuCtrl, zns_params.zns_frl_sec, 0),
    DEFINE_PROP_UINT32("zns_rzr_sec", FemuCtrl, zns_params.zns_rzr_sec, 0),
    DEFINE_PROP_BOOL("zns_rotate_planes", FemuCtrl,
                     zns_params.zns_rotate_planes, false),
    DEFINE_PROP_BOOL("zns_refresh_media", FemuCtrl,
                     zns_params.zns_refresh_media, false),
    DEFINE_PROP_UINT32("zns_rrl_sec", FemuCtrl, zns_params.zns_rrl_sec, 0),
    DEFINE_PROP_INT32("zns_page_types", FemuCtrl, zns_params.zns_page_types, 0),
    DEFINE_PROP_INT32("zns_ecc_retention_sec", FemuCtrl,
                      zns_params.zns_ecc_retention_sec, 0),
    DEFINE_PROP_UINT32("zns_ecc_disturb_reads", FemuCtrl,
                       zns_params.zns_ecc_disturb_reads, 0),
    DEFINE_PROP_INT64("zns_ecc_step_ns", FemuCtrl, zns_params.zns_ecc_step_ns, 0),
    DEFINE_PROP_INT64("zns_tsusp_ns", FemuCtrl, zns_params.zns_tsusp_ns, 0),
    DEFINE_PROP_UINT32("zns_max_active", FemuCtrl, zns_params.zns_max_active, 0),
    DEFINE_PROP_BOOL("zns_open_lru", FemuCtrl, zns_params.zns_open_lru, false),
    DEFINE_PROP_UINT32("zns_max_open", FemuCtrl, zns_params.zns_max_open, 0),
    DEFINE_PROP_UINT32("zns_num_wc", FemuCtrl, zns_params.zns_num_wc, 0),
    DEFINE_PROP_UINT32("zns_slc_zones", FemuCtrl, zns_params.zns_slc_zones, 0),
    DEFINE_PROP_UINT32("zns_zd_ext_size", FemuCtrl, zns_params.zns_zd_ext_size, 0),
    DEFINE_PROP_UINT32("zns_num_conv_zones", FemuCtrl,
                       zns_params.zns_num_conv_zones, 0),
    DEFINE_PROP_SIZE("zns_zone_cap", FemuCtrl, zns_params.zns_zone_cap, 0),
    DEFINE_PROP_UINT32("zns_chnls_per_zone", FemuCtrl,
                       zns_params.zns_chnls_per_zone, 0),
    DEFINE_PROP_UINT32("zns_luns_per_zone", FemuCtrl,
                       zns_params.zns_luns_per_zone, 0),
    DEFINE_PROP_STRING("zns_zone_order", FemuCtrl, zns_params.zns_zone_order),
    DEFINE_PROP_UINT64("zns_zrwa_size", FemuCtrl, zns_params.zns_zrwa_size, 0),
    DEFINE_PROP_UINT64("zns_zrwafg_size", FemuCtrl,
                       zns_params.zns_zrwafg_size, 0),
    DEFINE_PROP_UINT32("zns_zrwa_num", FemuCtrl, zns_params.zns_zrwa_num, 0),
    DEFINE_PROP_BOOL("zns_cross_zone_read", FemuCtrl,
                     zns_params.zns_cross_zone_read, false),
    /* max Zone Append transfer; 0 follows MDTS. 128 KiB was the fixed value */
    DEFINE_PROP_UINT32("zns_zasl_bs", FemuCtrl, zns_params.zns_zasl_bs,
                       128 * 1024),
    DEFINE_PROP_BOOL("zns_wl_align", FemuCtrl, zns_params.zns_wl_align,
                     false),
    DEFINE_PROP_BOOL("zns_async_reset", FemuCtrl, zns_params.zns_async_reset,
                     false),
    DEFINE_PROP_UINT64("zns_reset_cmd_ns", FemuCtrl,
                       zns_params.zns_reset_cmd_ns, 0),
    DEFINE_PROP_BOOL("zns_wear_level", FemuCtrl, zns_params.zns_wear_level,
                     false),
    DEFINE_PROP_INT32("secsz", FemuCtrl, bb_params.secsz, 512),
    DEFINE_PROP_INT32("secs_per_pg", FemuCtrl, bb_params.secs_per_pg, 8),
    DEFINE_PROP_INT32("pgs_per_blk", FemuCtrl, bb_params.pgs_per_blk, 256),
    DEFINE_PROP_INT32("blks_per_pl", FemuCtrl, bb_params.blks_per_pl, 256),
    DEFINE_PROP_INT32("pls_per_lun", FemuCtrl, bb_params.pls_per_lun, 1),
    DEFINE_PROP_INT32("luns_per_ch", FemuCtrl, configured_luns, 8),
    DEFINE_PROP_INT32("nchs", FemuCtrl, configured_nchs, 8),
    DEFINE_PROP_INT32("pg_rd_lat", FemuCtrl, bb_params.pg_rd_lat, 40000),
    DEFINE_PROP_INT32("pg_wr_lat", FemuCtrl, bb_params.pg_wr_lat, 200000),
    DEFINE_PROP_INT32("blk_er_lat", FemuCtrl, bb_params.blk_er_lat, 2000000),
    DEFINE_PROP_INT32("ch_xfer_lat", FemuCtrl, bb_params.ch_xfer_lat, 0),
    DEFINE_PROP_INT32("gc_thres_pcent", FemuCtrl, bb_params.gc_thres_pcent, 75),
    DEFINE_PROP_INT32("gc_thres_pcent_high", FemuCtrl, bb_params.gc_thres_pcent_high, 95),
    DEFINE_PROP_STRING("gc_thres_base", FemuCtrl, bb_params.gc_thres_base),
    DEFINE_PROP_INT32("gc_strategy", FemuCtrl, bb_params.gc_strategy, 0),
    DEFINE_PROP_STRING("gc_policy", FemuCtrl, bb_params.gc_policy),
    DEFINE_PROP_STRING("policy_plugin", FemuCtrl, policy_plugin),
    DEFINE_PROP_STRING("policy_plugin_arg", FemuCtrl, policy_plugin_arg),
    DEFINE_PROP_UINT64("gc_seed", FemuCtrl, gc_seed, 0),
    DEFINE_PROP_UINT8("precon_fill_pct", FemuCtrl, precon_fill_pct, 0),
    DEFINE_PROP_STRING("precon_fill_pattern", FemuCtrl, precon_fill_pattern),
    DEFINE_PROP_UINT32("precon_overwrite_pct", FemuCtrl, precon_overwrite_pct,
                       0),
    DEFINE_PROP_STRING("precon_pattern", FemuCtrl, precon_pattern),
    DEFINE_PROP_UINT32("precon_hot_pct", FemuCtrl, precon_hot_pct, 0),
    DEFINE_PROP_UINT32("precon_hot_write_pct", FemuCtrl,
                       precon_hot_write_pct, 0),
    DEFINE_PROP_UINT64("precon_seed", FemuCtrl, precon_seed, 0),
    DEFINE_PROP_UINT32("read_cache_mb", FemuCtrl, read_cache_mb, 0),
    DEFINE_PROP_STRING("cache_evict", FemuCtrl, bb_params.cache_evict),
    DEFINE_PROP_BOOL("sparse_maps", FemuCtrl, sparse_maps, false),
    DEFINE_PROP_BOOL("backend_reserve", FemuCtrl, backend_reserve, true),
    DEFINE_PROP_STRING("backend_mode", FemuCtrl, backend_mode),
    DEFINE_PROP_STRING("backend_file", FemuCtrl, backend_file),
    DEFINE_PROP_STRING("mapping", FemuCtrl, bb_params.mapping_scheme),
    DEFINE_PROP_UINT32("mapping_cache_mb", FemuCtrl, mapping_cache_mb, 0),
    DEFINE_PROP_STRING("nand_tiers", FemuCtrl, bb_params.nand_tiers),
    DEFINE_PROP_UINT8("nand_cell_type", FemuCtrl, nand_cell_type, 0),
    DEFINE_PROP_UINT32("pe_cycles_rated", FemuCtrl, pe_cycles_rated, 0),
    DEFINE_PROP_STRING("nand_profile", FemuCtrl, nand_profile),
    DEFINE_PROP_STRING("nvme_spec_profile", FemuCtrl, nvme_spec_profile),
    DEFINE_PROP_INT32("cell_pages", FemuCtrl, bb_params.cell_pages, 0),
    DEFINE_PROP_INT32("pgtype_lat", FemuCtrl, bb_params.pgtype_lat, 0),
    DEFINE_PROP_INT32("ecc_step_ns", FemuCtrl, bb_params.ecc_step_ns, 0),
    DEFINE_PROP_INT32("ecc_retention_sec", FemuCtrl,
                      bb_params.ecc_retention_sec, 0),
    DEFINE_PROP_UINT32("rber_ppb", FemuCtrl, bb_params.rber_ppb, 0),
    DEFINE_PROP_BOOL("rber_timing_only", FemuCtrl, bb_params.rber_timing_only,
                     false),
    DEFINE_PROP_UINT32("rber_pe_double", FemuCtrl, bb_params.rber_pe_double, 0),
    DEFINE_PROP_UINT32("rr_depth_ns", FemuCtrl, bb_params.rr_depth_ns, 0),
    DEFINE_PROP_UINT32("rber_age_temp_k", FemuCtrl,
                       bb_params.rber_age_temp_k, 0),
    DEFINE_PROP_UINT32("rber_age_pe", FemuCtrl, bb_params.rber_age_pe, 0),
    DEFINE_PROP_UINT32("rber_age_double_sec", FemuCtrl,
                       bb_params.rber_age_double_sec, 0),
    DEFINE_PROP_UINT32("rber_read_double", FemuCtrl,
                       bb_params.rber_read_double, 0),
    DEFINE_PROP_UINT32("rber_write_temp_c", FemuCtrl,
                       bb_params.rber_write_temp_c, 0),
    DEFINE_PROP_UINT32("rber_read_temp_c", FemuCtrl,
                       bb_params.rber_read_temp_c, 0),
    DEFINE_PROP_UINT32("ldpc_soft_steps", FemuCtrl,
                       bb_params.ldpc_soft_steps, 0),
    DEFINE_PROP_UINT32("ldpc_soft_step_ns", FemuCtrl,
                       bb_params.ldpc_soft_step_ns, 0),
    DEFINE_PROP_UINT32("ecc_cw_bytes", FemuCtrl, bb_params.ecc_cw_bytes, 1024),
    DEFINE_PROP_UINT32("ecc_hard_bits", FemuCtrl, bb_params.ecc_hard_bits, 40),
    DEFINE_PROP_UINT32("ecc_soft_bits", FemuCtrl, bb_params.ecc_soft_bits, 72),
    DEFINE_PROP_UINT32("rr_steps", FemuCtrl, bb_params.rr_steps, 4),
    DEFINE_PROP_UINT32("rr_gain", FemuCtrl, bb_params.rr_gain, 2),
    DEFINE_PROP_UINT8("rr_floor_pct", FemuCtrl, bb_params.rr_floor_pct, 10),
    DEFINE_PROP_UINT32("rr_soft_senses", FemuCtrl, bb_params.rr_soft_senses, 3),
    DEFINE_PROP_UINT32("rr_set_ns", FemuCtrl, bb_params.rr_set_ns, 0),
    DEFINE_PROP_UINT32("ecc_hard_cw_ns", FemuCtrl, bb_params.ecc_hard_cw_ns, 0),
    DEFINE_PROP_UINT32("ecc_soft_cw_ns", FemuCtrl, bb_params.ecc_soft_cw_ns, 0),
    DEFINE_PROP_UINT32("rr_soft_ns", FemuCtrl, bb_params.rr_soft_ns, 20000),
    DEFINE_PROP_UINT32("rber_seed", FemuCtrl, bb_params.rber_seed, 1),
    DEFINE_PROP_STRING("vth_tracker", FemuCtrl, bb_params.vth_tracker),
    DEFINE_PROP_UINT32("ldpc_decoders", FemuCtrl, bb_params.ldpc_decoders, 0),
    DEFINE_PROP_INT32("cmd_addr_lat", FemuCtrl, bb_params.cmd_addr_lat, 0),
    DEFINE_PROP_INT32("pg_xfer_lat", FemuCtrl, bb_params.pg_xfer_lat, 0),
    DEFINE_PROP_INT32("status_lat", FemuCtrl, bb_params.status_lat, 0),
    DEFINE_PROP_INT32("tplpbsy", FemuCtrl, bb_params.tplpbsy, 0),
    DEFINE_PROP_INT32("tplrbsy", FemuCtrl, bb_params.tplrbsy, 0),
    DEFINE_PROP_INT32("tplebsy", FemuCtrl, bb_params.tplebsy, 0),
    DEFINE_PROP_INT32("trcbsy", FemuCtrl, bb_params.trcbsy, 0),
    DEFINE_PROP_INT32("onfi_mode", FemuCtrl, bb_params.onfi_mode, -1),
    DEFINE_PROP_INT32("onfi_mts", FemuCtrl, bb_params.onfi_mts, 0),
    DEFINE_PROP_INT32("onfi_spare_bytes", FemuCtrl, bb_params.onfi_spare_bytes,
                      0),
    DEFINE_PROP_INT32("onfi_tccs_ns", FemuCtrl, bb_params.onfi_tccs_ns, 0),
    DEFINE_PROP_STRING("onfi_param_page", FemuCtrl, bb_params.onfi_param_page),
    DEFINE_PROP_INT32("onfi_sca", FemuCtrl, bb_params.onfi_sca, 0),
    DEFINE_PROP_INT32("onfi_cache_read", FemuCtrl, bb_params.onfi_cache_read,
                      0),
    DEFINE_PROP_BOOL("onfi_bus_guards", FemuCtrl, bb_params.onfi_bus_guards,
                     false),
    DEFINE_PROP_INT32("mp_program", FemuCtrl, bb_params.mp_program, 0),
    DEFINE_PROP_INT32("plane_first", FemuCtrl, bb_params.plane_first, 0),
    DEFINE_PROP_INT32("mp_read", FemuCtrl, bb_params.mp_read, 0),
    DEFINE_PROP_INT32("trim_lat_ns", FemuCtrl, bb_params.trim_lat_ns, 0),
    DEFINE_PROP_INT32("pe_suspend", FemuCtrl, bb_params.pe_suspend, 0),
    DEFINE_PROP_INT32("tsusp_ns", FemuCtrl, bb_params.tsusp_ns, 0),
    DEFINE_PROP_UINT32("pe_suspend_max", FemuCtrl, bb_params.pe_suspend_max,
                       0),
    DEFINE_PROP_UINT64("suspend_max_shift_ns", FemuCtrl,
                       bb_params.suspend_max_shift_ns, 0),
    DEFINE_PROP_INT32("tresume_ns", FemuCtrl, bb_params.tresume_ns, 0),
    DEFINE_PROP_INT32("read_prio", FemuCtrl, bb_params.read_prio, 0),
    DEFINE_PROP_UINT32("read_bypass_max", FemuCtrl,
                       bb_params.read_bypass_max, 0),
    DEFINE_PROP_STRING("nand_preempt_policy", FemuCtrl,
                       bb_params.nand_preempt_policy),
    DEFINE_PROP_STRING("prog_mode", FemuCtrl, bb_params.prog_mode),
    DEFINE_PROP_UINT64("oneshot_prog_ns", FemuCtrl,
                       bb_params.oneshot_prog_ns, 0),
    DEFINE_PROP_UINT64("oneshot_latch_ns", FemuCtrl,
                       bb_params.oneshot_latch_ns, 0),
    DEFINE_PROP_UINT32("oneshot_flush_ms", FemuCtrl,
                       bb_params.oneshot_flush_ms, 0),
    DEFINE_PROP_INT32("prog_pass2_ns", FemuCtrl, bb_params.prog_pass2_ns, 0),
    DEFINE_PROP_INT32("die_parity", FemuCtrl, bb_params.die_parity, 0),
    DEFINE_PROP_INT32("rain_parity", FemuCtrl, bb_params.rain_parity, 0),
    DEFINE_PROP_BOOL("rain_rebuild", FemuCtrl, bb_params.rain_rebuild, false),
    DEFINE_PROP_BOOL("rain_read_only", FemuCtrl, bb_params.rain_read_only,
                     false),
    DEFINE_PROP_BOOL("rain_loss", FemuCtrl, bb_params.rain_loss, false),
    DEFINE_PROP_INT32("parity_xor_ns", FemuCtrl, bb_params.parity_xor_ns, 0),
    DEFINE_PROP_INT32("failed_die", FemuCtrl, bb_params.failed_die, -1),
    DEFINE_PROP_INT32("inject_die", FemuCtrl, bb_params.inject_die, 0),
    DEFINE_PROP_UINT32("prog_pass2_lag", FemuCtrl, bb_params.prog_pass2_lag,
                       0),
    DEFINE_PROP_UINT32("pass2_stage_pages", FemuCtrl,
                       bb_params.pass2_stage_pages, 0),
    DEFINE_PROP_UINT32("nand_bad_blocks", FemuCtrl, nand_bad_blocks, 0),
    DEFINE_PROP_UINT32("blk_pe_limit", FemuCtrl, blk_pe_limit, 0),
    DEFINE_PROP_UINT32("blk_pe_spread", FemuCtrl, blk_pe_spread, 0),
    DEFINE_PROP_UINT64("blk_pe_seed", FemuCtrl, blk_pe_seed, 0),
    DEFINE_PROP_UINT32("blk_early_ppm", FemuCtrl, blk_early_ppm, 0),
    DEFINE_PROP_UINT32("blk_early_pe", FemuCtrl, blk_early_pe, 0),
    DEFINE_PROP_UINT32("erase_fail_ppm", FemuCtrl, erase_fail_ppm, 0),
    DEFINE_PROP_UINT32("spare_lines", FemuCtrl, spare_lines, 0),
    DEFINE_PROP_BOOL("eol_read_only", FemuCtrl, eol_read_only, true),
    DEFINE_PROP_UINT32("energy_read_nj", FemuCtrl, energy_read_nj, 0),
    DEFINE_PROP_UINT32("energy_prog_nj", FemuCtrl, energy_prog_nj, 0),
    DEFINE_PROP_UINT32("energy_erase_nj", FemuCtrl, energy_erase_nj, 0),
    DEFINE_PROP_UINT32("nand_temp_ppm_per_k", FemuCtrl, nand_temp_ppm_per_k, 0),
    DEFINE_PROP_UINT32("nand_block_ppm", FemuCtrl, nand_block_ppm, 0),
    DEFINE_PROP_UINT32("suspend_floor_ns", FemuCtrl, suspend_floor_ns, 0),
    DEFINE_PROP_UINT32("nand_jitter_ppm", FemuCtrl, nand_jitter_ppm, 0),
    DEFINE_PROP_UINT32("nand_tail_ppm", FemuCtrl, nand_tail_ppm, 0),
    DEFINE_PROP_UINT32("nand_tail_pct", FemuCtrl, nand_tail_pct, 0),
    DEFINE_PROP_UINT32("nand_timing_seed", FemuCtrl, nand_timing_seed, 0),
    DEFINE_PROP_UINT32("nand_wear_ppm_per_pe", FemuCtrl,
                       nand_wear_ppm_per_pe, 0),
    DEFINE_PROP_UINT32("thermal_tau_ms", FemuCtrl, thermal_tau_ms, 0),
    DEFINE_PROP_UINT32("thermal_r", FemuCtrl, thermal_r, 0),
    DEFINE_PROP_UINT32("idle_mw", FemuCtrl, idle_mw, 0),
    DEFINE_PROP_BOOL("power_meas", FemuCtrl, power_meas, false),
    DEFINE_PROP_BOOL("power_limit", FemuCtrl, power_limit, false),
    DEFINE_PROP_BOOL("ns_wp", FemuCtrl, ns_wp, false),
    DEFINE_PROP_BOOL("plm", FemuCtrl, plm, false),
    DEFINE_PROP_UINT32("plm_dtwin_ms", FemuCtrl, plm_st.dtwin_ms,
                       FEMU_PLM_DTWIN_MS),
    DEFINE_PROP_UINT64("plm_dtwin_reads", FemuCtrl, plm_st.dtwin_reads,
                       FEMU_PLM_DTWIN_READS),
    DEFINE_PROP_UINT32("plm_ndwin_ms", FemuCtrl, plm_st.ndwin_ms,
                       FEMU_PLM_NDWIN_MS),
    DEFINE_PROP_UINT32("plm_ndwin_min_ms", FemuCtrl, plm_st.ndwin_min_ms, 0),
    DEFINE_PROP_UINT32("plm_ndwin_lines", FemuCtrl, plm_st.ndwin_lines, 0),
    DEFINE_PROP_UINT64("plm_dtwin_writes", FemuCtrl, plm_st.dtwin_writes, 0),
    DEFINE_PROP_UINT32("plm_ndwin_gc_us", FemuCtrl, plm_st.ndwin_gc_us,
                       FEMU_PLM_NDWIN_GC_US),
    DEFINE_PROP_BOOL("sanitize_ns", FemuCtrl, sanitize_ns, false),
    DEFINE_PROP_BOOL("cancel", FemuCtrl, cancel, false),
    DEFINE_PROP_BOOL("fused_cw", FemuCtrl, fused_cw, false),
    DEFINE_PROP_BOOL("shared_nand_bus", FemuCtrl, shared_nand_bus, false),
    DEFINE_PROP_UINT32("parallel_read_kib", FemuCtrl, parallel_read_kib, 0),
    DEFINE_PROP_UINT32("ns_channel_groups", FemuCtrl, ns_channel_groups, 0),
    DEFINE_PROP_BOOL("shared_ftl", FemuCtrl, shared_ftl, false),
    DEFINE_PROP_BOOL("stage_ns", FemuCtrl, stage_ns, false),
    DEFINE_PROP_BOOL("throttle", FemuCtrl, throttle, false),
    DEFINE_PROP_BOOL("plane_reads", FemuCtrl, plane_reads, false),
    DEFINE_PROP_UINT32("impr_max_planes", FemuCtrl, impr_max_planes, 0),
    DEFINE_PROP_BOOL("impr_same_pgtype", FemuCtrl, impr_same_pgtype, false),
    DEFINE_PROP_UINT32("die_icc_max_ma", FemuCtrl, die_icc_max_ma, 0),
    DEFINE_PROP_UINT32("plane_read_ma", FemuCtrl, plane_read_ma, 0),
    DEFINE_PROP_STRING("inline_compress", FemuCtrl, inline_compress),
    DEFINE_PROP_UINT32("compress_ratio_pct", FemuCtrl, compress_ratio_pct, 100),
    DEFINE_PROP_BOOL("inline_dedup", FemuCtrl, inline_dedup, false),
    DEFINE_PROP_UINT32("throttle_light_pct", FemuCtrl, throttle_light_pct, 150),
    DEFINE_PROP_UINT32("throttle_heavy_pct", FemuCtrl, throttle_heavy_pct, 300),
    DEFINE_PROP_UINT16("hot_k", FemuCtrl, hot_k, 0),
    DEFINE_PROP_UINT32("thermal_step_ms", FemuCtrl, thermal_step_ms, 100),
    DEFINE_PROP_UINT32("op_pcent", FemuCtrl, op_pcent, 0),
    DEFINE_PROP_BOOL("debug_ftl", FemuCtrl, debug_ftl, false),
    DEFINE_PROP_UINT32("err_read_unc_ppm", FemuCtrl, err_read_unc_ppm, 0),
    DEFINE_PROP_UINT32("err_write_fail_ppm", FemuCtrl, err_write_fail_ppm, 0),
    DEFINE_PROP_UINT32("dram_mbps", FemuCtrl, dram_mbps, 0),
    DEFINE_PROP_UINT32("dram_banks", FemuCtrl, dram_banks, 0),
    DEFINE_PROP_UINT32("dram_row_bytes", FemuCtrl, dram_row_bytes, 4096),
    DEFINE_PROP_UINT32("dram_trp_ns", FemuCtrl, dram_trp_ns, 15),
    DEFINE_PROP_UINT32("dram_trcd_ns", FemuCtrl, dram_trcd_ns, 15),
    DEFINE_PROP_UINT32("dram_tcl_ns", FemuCtrl, dram_tcl_ns, 15),
    DEFINE_PROP_UINT32("pcie_fabric_mbps", FemuCtrl, pcie_fabric_mbps, 0),
    DEFINE_PROP_UINT32("pcie_fabric", FemuCtrl, pcie_fabric, 0),
    DEFINE_PROP_UINT32("pcie_bandwidth_mbps", FemuCtrl, pcie_bandwidth_mbps, 0),
    DEFINE_PROP_UINT32("pcie_prop_delay_ns", FemuCtrl, pcie_prop_delay_ns, 0),
    DEFINE_PROP_BOOL("pcie_write_first", FemuCtrl, pcie_write_first, true),
    DEFINE_PROP_UINT64("fw_cpu_ns", FemuCtrl, fw_cpu_ns, 0),
    DEFINE_PROP_UINT64("fw_read_ns", FemuCtrl, fw_read_ns, 0),
    DEFINE_PROP_UINT64("fw_write_ns", FemuCtrl, fw_write_ns, 0),
    DEFINE_PROP_UINT64("fw_other_ns", FemuCtrl, fw_other_ns, 0),
    DEFINE_PROP_UINT32("rw_mbps_limit", FemuCtrl, rw_mbps_limit, 0),
    DEFINE_PROP_UINT32("controller_iops_limit", FemuCtrl,
                       controller_iops_limit, 0),
    DEFINE_PROP_UINT32("controller_mbps_limit", FemuCtrl,
                       controller_mbps_limit, 0),
    DEFINE_PROP_BOOL("rate_per_ns", FemuCtrl, rate_per_ns, false),
    DEFINE_PROP_UINT32("rw_iops_limit", FemuCtrl, rw_iops_limit, 0),
    DEFINE_PROP_UINT32("write_mbps_limit", FemuCtrl, write_mbps_limit, 0),
    DEFINE_PROP_UINT32("write_iops_limit", FemuCtrl, write_iops_limit, 0),
    DEFINE_PROP_UINT32("fw_cores", FemuCtrl, fw_cores, 1),
    DEFINE_PROP_STRING("fw_stage", FemuCtrl, fw_stage),
    DEFINE_PROP_UINT64("fw_submit_ns", FemuCtrl, fw_submit_ns, 0),
    DEFINE_PROP_UINT64("fw_complete_ns", FemuCtrl, fw_complete_ns, 0),
    DEFINE_PROP_UINT64("fw_page_ns", FemuCtrl, fw_page_ns, 0),
    DEFINE_PROP_UINT64("fw_desc_ns", FemuCtrl, fw_desc_ns, 0),
    DEFINE_PROP_UINT64("fw_range_ns", FemuCtrl, fw_range_ns, 0),
    DEFINE_PROP_STRING("fw_gc_mode", FemuCtrl, fw_gc_mode),
    DEFINE_PROP_UINT32("fabric_mtu_bytes", FemuCtrl, fabric_mtu_bytes, 0),
    DEFINE_PROP_UINT32("fabric_hdr_bytes", FemuCtrl, fabric_hdr_bytes, 0),
    DEFINE_PROP_BOOL("fabric_cmd_framing", FemuCtrl, fabric_cmd_framing,
                     false),
    DEFINE_PROP_UINT32("fabric_dpu_cores", FemuCtrl, fabric_dpu_cores, 0),
    DEFINE_PROP_UINT64("fabric_dpu_page_ns", FemuCtrl, fabric_dpu_page_ns, 0),
    DEFINE_PROP_STRING("namespace_sizes", FemuCtrl, namespace_sizes),
    DEFINE_PROP_STRING("namespace_modes", FemuCtrl, namespace_modes),
    DEFINE_PROP_STRING("namespace_phls", FemuCtrl, namespace_phls),
    DEFINE_PROP_INT32("fdp_trim_erase_all", FemuCtrl,
                      bb_params.fdp_trim_erase_all, 0),
    DEFINE_PROP_LINK("cxl_ssd", FemuCtrl, cxl_dev, TYPE_FEMU_CXL_SSD,
                     DeviceState *),
    DEFINE_PROP_LINK("memdev", FemuCtrl, hostmem, TYPE_MEMORY_BACKEND,
                     HostMemoryBackend *),
    DEFINE_PROP_LINK("subsys", FemuCtrl, subsys, TYPE_NVME_SUBSYS,
                     NvmeSubsystem *),
    DEFINE_PROP_UINT32("hot_window_lines", FemuCtrl,
                       bb_params.hot_window_lines, 0),
    DEFINE_PROP_BOOL("hot_cold_sep", FemuCtrl, bb_params.hot_cold_sep, false),
    DEFINE_PROP_BOOL("gc_frontier", FemuCtrl, bb_params.gc_frontier, false),
    DEFINE_PROP_INT32("read_reclaim_limit", FemuCtrl,
                      bb_params.read_reclaim_limit, 0),
    DEFINE_PROP_INT32("retention_limit_sec", FemuCtrl,
                      bb_params.retention_limit_sec, 0),
    DEFINE_PROP_INT32("age_scale", FemuCtrl, bb_params.age_scale, 1),
    DEFINE_PROP_INT32("wl_spread", FemuCtrl, bb_params.wl_spread, 0),
    DEFINE_PROP_BOOL("gc_adaptive", FemuCtrl, bb_params.gc_adaptive, false),
    DEFINE_PROP_BOOL("gc_pace", FemuCtrl, bb_params.gc_pace, false),
    DEFINE_PROP_BOOL("gc_copyback", FemuCtrl, bb_params.gc_copyback, false),
    DEFINE_PROP_BOOL("gc_erase_order", FemuCtrl, bb_params.gc_erase_order,
                     true),
    DEFINE_PROP_INT32("pd_edge_wls", FemuCtrl, bb_params.pd_edge_wls, 0),
    DEFINE_PROP_INT32("pd_edge_tiers", FemuCtrl, bb_params.pd_edge_tiers, 0),
    DEFINE_PROP_INT32("pd_open_tiers", FemuCtrl, bb_params.pd_open_tiers, 0),
    DEFINE_PROP_BOOL("pd_open_age", FemuCtrl, bb_params.pd_open_age, false),
    DEFINE_PROP_INT32("pd_open_read_limit", FemuCtrl,
                      bb_params.pd_open_read_limit, 0),
    DEFINE_PROP_INT32("pd_open_close_sec", FemuCtrl,
                      bb_params.pd_open_close_sec, 0),
    /* pages held in the DRAM write buffer; 0 programs every write directly */
    DEFINE_PROP_INT32("buffer_size", FemuCtrl, bb_params.buffer_size, 0),
    DEFINE_PROP_INT32("buffer_thres_pcent", FemuCtrl,
                      bb_params.buffer_thres_pcent, 90),
    DEFINE_PROP_BOOL("buffer_reuse", FemuCtrl, bb_params.buffer_reuse, false),
    DEFINE_PROP_BOOL("shared_data_cache", FemuCtrl,
                     bb_params.shared_data_cache, false),
    DEFINE_PROP_BOOL("buffer_adaptive", FemuCtrl,
                     bb_params.buffer_adaptive, false),
    DEFINE_PROP_INT32("buffer_low_pcent", FemuCtrl,
                      bb_params.buffer_low_pcent, 0),
    DEFINE_PROP_INT32("iu_pages", FemuCtrl, bb_params.iu_pages, 0),
    DEFINE_PROP_INT32("l2p_dram_ns", FemuCtrl, bb_params.l2p_dram_ns, 0),
    DEFINE_PROP_INT32("dram_hit_ns", FemuCtrl, bb_params.dram_hit_ns, 0),
    DEFINE_PROP_INT32("fw_gc_page_ns", FemuCtrl, bb_params.fw_gc_page_ns, 0),
    /* the pSLC tier in front of the dense lines; off unless tier_mode is set */
    DEFINE_PROP_STRING("tier_mode", FemuCtrl, bb_params.tier_mode),
    DEFINE_PROP_STRING("tier_full_policy", FemuCtrl,
                       bb_params.tier_full_policy),
    DEFINE_PROP_UINT32("tier_static_mb", FemuCtrl, bb_params.tier_static_mb, 0),
    DEFINE_PROP_UINT64("tier_pslc_read_ns", FemuCtrl,
                       bb_params.tier_pslc_read_ns, FTL_TIER_READ_NS),
    DEFINE_PROP_UINT64("tier_pslc_prog_ns", FemuCtrl,
                       bb_params.tier_pslc_prog_ns, FTL_TIER_PROG_NS),
    DEFINE_PROP_UINT64("tier_pslc_erase_ns", FemuCtrl,
                       bb_params.tier_pslc_erase_ns, FTL_TIER_ERASE_NS),
    DEFINE_PROP_UINT32("tier_pslc_pe_cycles", FemuCtrl,
                       bb_params.tier_pslc_pe_cycles, 0),
    DEFINE_PROP_UINT32("tier_max_mb", FemuCtrl, bb_params.tier_max_mb, 0),
    DEFINE_PROP_UINT32("tier_idle_ms", FemuCtrl, bb_params.tier_idle_ms, 0),
    DEFINE_PROP_UINT32("gc_idle_ms", FemuCtrl, bb_params.gc_idle_ms, 0),
    DEFINE_PROP_BOOL("coordinated_idle", FemuCtrl,
                     bb_params.coordinated_idle, false),
    DEFINE_PROP_BOOL("maint_idle", FemuCtrl, bb_params.maint_idle, false),
    DEFINE_PROP_UINT8("gc_idle_pcent", FemuCtrl, bb_params.gc_idle_pcent, 0),
    DEFINE_PROP_UINT8("gc_bg_invalid_pcent", FemuCtrl,
                      bb_params.gc_bg_invalid_pcent, 0),
    DEFINE_PROP_UINT32("tier_lazy_pct", FemuCtrl, bb_params.tier_lazy_pct, 0),
    DEFINE_PROP_BOOL("tier_adaptive", FemuCtrl, bb_params.tier_adaptive,
                     false),
    DEFINE_PROP_UINT32("tier_shrink_pct", FemuCtrl, bb_params.tier_shrink_pct,
                       FTL_TIER_SHRINK_PCT),
};

/* A configuration object has no PCI transport, queues or worker threads. */
static FemuCtrl *nvme_subsys_take_storage(FemuCtrl *n)
{
    FemuCtrl *storage = FEMU(object_new(TYPE_NVME));

    for (size_t i = 0; i < ARRAY_SIZE(femu_props); i++) {
        const char *name = femu_props[i].name;
        QObject *value = object_property_get_qobject(OBJECT(n), name,
                                                     &error_abort);

        object_property_set_qobject(OBJECT(storage), name, value, &error_abort);
        qobject_unref(value);
    }
    storage->bb_params.secsz = n->bb_params.secsz;
    storage->bb_params.secs_per_pg = n->bb_params.secs_per_pg;
    storage->bb_params.pgs_per_blk = n->bb_params.pgs_per_blk;
    storage->bb_params.blks_per_pl = n->bb_params.blks_per_pl;
    storage->bb_params.pls_per_lun = n->bb_params.pls_per_lun;
    storage->bb_params.luns_per_ch = n->bb_params.luns_per_ch;
    storage->bb_params.nchs = n->bb_params.nchs;
    storage->bb_params.onfi_page_loaded = n->bb_params.onfi_page_loaded;
    storage->bb_params.onfi_page_mode = n->bb_params.onfi_page_mode;
    storage->bb_params.onfi_page_spare = n->bb_params.onfi_page_spare;
    storage->bb_params.onfi_page_col = n->bb_params.onfi_page_col;
    storage->bb_params.onfi_page_row = n->bb_params.onfi_page_row;
    storage->bb_params.onfi_page_parity = n->bb_params.onfi_page_parity;
    memcpy(storage->bb_params.tier_lines, n->bb_params.tier_lines,
           sizeof(storage->bb_params.tier_lines));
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

/* femu_vmstate is defined in femu-migrate.c */

/* Faults and transient queue states cannot be requested by an NVMe host. */
static void femu_test_namespace(Object *obj, const char *value, Error **errp)
{
    FemuCtrl *n = FEMU(obj);

    if (!n->sq[0] && !strcmp(value, "check-large-namespace")) {
        NvmeNamespace ns = { 0 };
        uint64_t blocks = (1ULL << 31) + 8;

        /* Exercise construction without allocating a terabyte of backend. */
        ns.size = blocks << BDRV_SECTOR_BITS;
        nvme_ns_init_identify(n, &ns.id_ns);
        if (!nvme_init_namespace(n, &ns, errp)) {
            bitmap_set(ns.util, blocks - 1, 1);
            bitmap_set(ns.uncorrectable, blocks - 1, 1);
            if (le64_to_cpu(ns.id_ns.nsze) != blocks ||
                !test_bit(blocks - 1, ns.util) || test_bit(7, ns.util) ||
                !test_bit(blocks - 1, ns.uncorrectable)) {
                error_setg(errp, "large namespace block count was truncated");
            }
        }
        nvme_ns_release(n, &ns);
        return;
    }
    if (!n->mbe && (!strcmp(value, "seed-sanitize") ||
                    !strcmp(value, "check-sanitize"))) {
        error_setg(errp, "the device has no data backend");
        return;
    }
    if (!n->sq[0] && !strcmp(value, "seed-sanitize")) {
        backend_mark_dirty(n->mbe, 0, n->mbe->size);
        memset(n->mbe->logical_space, 0x5a, n->mbe->size);
        return;
    }
    if (!n->sq[0] && !strcmp(value, "check-sanitize")) {
        const uint8_t *bytes = n->mbe->logical_space;

        for (uint64_t i = 0; i < n->mbe->size; i++) {
            uint8_t expected = i < n->namespace_pool_size ? 0 : 0x5a;

            if (bytes[i] != expected) {
                error_setg(errp, "sanitize byte at %" PRIu64
                           " is %u, expected %u", i, bytes[i], expected);
                return;
            }
        }
        return;
    }
    if (!nvme_ns_mgmt_supported(n)) {
        error_setg(errp, "namespace fixture requires namespace management");
        return;
    }
    if (!strcmp(value, "retire")) {
        n->test_ns_seed = true;
    } else if (!strcmp(value, "changed-list-full")) {
        /* The controller's slot limit cannot fill a 1,024-entry log. */
        n->changed_ns_count = ARRAY_SIZE(n->changed_nsids);
        for (uint32_t i = 0; i < n->changed_ns_count; i++) {
            n->changed_nsids[i] = i + 2;
        }
    } else if (!strcmp(value, "fail-create")) {
        n->test_ns_fail = true;
    } else if (!strcmp(value, "check-erased") && !n->sq[0]) {
        const uint8_t *bytes = n->mbe->logical_space;

        /* A create would erase this extent and conceal a failed sanitize. */
        for (uint64_t i = 0; i < n->mbe->size; i++) {
            if (bytes[i]) {
                error_setg(errp, "backend still contains data at %" PRIu64, i);
                return;
            }
        }
    } else {
        error_setg(errp, "unknown namespace fixture");
    }
}

/* rain_parity of namespace 1: failures, old lines with data, moved pages */
static char *femu_test_rain_check(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    uint64_t nfail;
    uint64_t left;
    uint64_t pages;
    bool resume;

    if (!ns || !NS_BBSSD(ns) || !ns->ssd) {
        error_setg(errp, "the RAIN check needs a bbssd namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    ssd_rain_check(ns->ssd, &nfail, &left, &pages);
    nvme_resume_pollers(n, resume);
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64, nfail, left,
                           pages);
}

static void femu_test_ftl_hold_get(Object *obj, Visitor *v, const char *name,
                                   void *opaque, Error **errp)
{
    uint32_t hold = qatomic_read(&FEMU(obj)->test_ftl_hold);

    visit_type_uint32(v, name, &hold, errp);
}

/*
 * x-ftl-hold: 1 holds the FTL; 2 holds it until an admission-freeze drain
 * ends it. The Set returns once the running FTL thread has taken the new
 * request number, so no request slips past a new hold. After 5 s the Set
 * fails and the value stays for the FTL to take later.
 */
static void femu_test_ftl_hold_set(Object *obj, Visitor *v, const char *name,
                                   void *opaque, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    int64_t deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;
    uint32_t hold;
    uint32_t req;

    if (!visit_type_uint32(v, name, &hold, errp)) {
        return;
    }
    if (hold > 2) {
        error_setg(errp, "x-ftl-hold takes 0, 1 or 2");
        return;
    }
    req = femu_ftl_hold_put(n, hold);
    while (n->ftl_thread_running && n->dataplane_started &&
           qatomic_load_acquire(&n->test_ftl_hold_seen) != req) {
        if (g_get_monotonic_time() > deadline) {
            error_setg(errp, "the FTL thread did not take x-ftl-hold in 5 s");
            return;
        }
        usleep(100);
    }
}

/*
 * rain_parity: die @value (ch * luns_per_ch + lun) of namespace 1 fails
 * now. The FTL is paused, so the failure is in place when this returns
 * and no request sees half of it. With rain_loss, a failure that loses
 * data first freezes admission and drains the FTL queues, so every write
 * the frontend took has its new mapping before the loss scan. All of it
 * runs under one 10 s deadline, and a refused failure keeps a mode-2
 * x-ftl-hold.
 *
 *   pause --> due? --no--> fail --> resume
 *               | yes: refusals --> resume --> drain --> fail --> resume
 */
static void femu_test_rain_fail(Object *obj, const char *value, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    int64_t deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
    int64_t die;
    bool resume;
    bool held;
    bool due;

    if (!ns || !NS_BBSSD(ns) || !ns->ssd) {
        error_setg(errp, "the RAIN failure needs a bbssd namespace 1");
        return;
    }
    if (qemu_strtoi64(value, NULL, 0, &die) || die < 0 || die > INT_MAX) {
        error_setg(errp, "x-rain-fail takes a die number");
        return;
    }
    if (!nvme_pause_by(n, deadline, &resume)) {
        error_setg(errp, "the FTL did not pause in 10 s");
        return;
    }
    due = ssd_rain_loss_due(ns->ssd, (int)die);
    if (!due) {
        ssd_rain_fail(ns->ssd, (int)die, errp);
        nvme_resume_pollers(n, resume);
        return;
    }
    if (!ssd_rain_fail_ok(ns->ssd, (int)die, errp)) {
        nvme_resume_pollers(n, resume);
        return;
    }
    nvme_resume_pollers(n, resume);
    if (nvme_ns_shared(n)) {
        error_setg(errp, "the loss scan needs a controller whose "
                   "namespaces are its own");
        return;
    }
    if (qatomic_read(&n->test_ftl_hold) == 1) {
        error_setg(errp, "x-ftl-hold holds the FTL: the loss scan needs "
                   "its queues drained");
        return;
    }
    held = qatomic_read(&n->test_ftl_hold) == 2;
    if (!nvme_freeze_drain(n, deadline, &resume, errp)) {
        return;
    }
    if (!ssd_rain_fail(ns->ssd, (int)die, errp) && held) {
        femu_ftl_hold_put(n, 2);
    }
    nvme_resume_pollers(n, resume);
    nvme_thaw(n);
}

/*
 * durable_at_done of namespace 1: LPNs with pending generations, the
 * generations, and those whose program has already ended.
 */
static char *femu_test_durable_check(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    uint64_t lpns;
    uint64_t gens;
    uint64_t ended;
    uint64_t waits;
    bool resume;

    if (!ns || !NS_BBSSD(ns) || !ns->ssd) {
        error_setg(errp, "the durable check requires a bbssd namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    ssd_durable_counts(ns->ssd, &lpns, &gens, &ended);
    waits = ns->ssd->durable_waits;
    nvme_resume_pollers(n, resume);
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64,
                           lpns, gens, ended, waits);
}

/*
 * pe_suspend and the Flush of namespace 1, in model time: the Flushes that
 * sealed the LUNs, when the newest Flush completes, when the newest program
 * or erase ends, and the reads a seal made wait. See ssd_flush_report.
 */
static char *femu_test_flush_check(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    char *report;
    bool resume;

    if (!ns || !(NS_BBSSD(ns) || NS_CSD(ns)) || !ns->ssd) {
        error_setg(errp, "the flush check requires a bbssd or CSD "
                   "namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    report = ssd_flush_report(ns->ssd);
    nvme_resume_pollers(n, resume);
    return report;
}

/* qtest only: the GC order counts of namespace 1 (ssd_gc_order_report()) */
static char *femu_test_gc_order(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    char *report;
    bool resume;

    if (!ns || !(NS_BBSSD(ns) || NS_CSD(ns)) || !ns->ssd) {
        error_setg(errp, "the GC order check requires a bbssd or CSD "
                   "namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    report = ssd_gc_order_report(ns->ssd);
    nvme_resume_pollers(n, resume);
    return report;
}

/*
 * qtest only: the fw_gc_page_ns checks of namespace 1 (ssd_gc_fw_report()).
 * Key-value commands change them on the pollers under the lock of their
 * namespace; the other modes change them on the FTL thread.
 */
static char *femu_test_gc_fw(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    FemuKvssdState *kv = ns ? kvssd_ns_state(n, ns) : NULL;
    char *report;
    bool resume;

    if (kv && ns->ssd) {
        qemu_mutex_lock(&kv->lock);
        report = ssd_gc_fw_report(ns->ssd);
        qemu_mutex_unlock(&kv->lock);
        return report;
    }
    if (!ns || !(NS_BBSSD(ns) || NS_CSD(ns)) || !ns->ssd) {
        error_setg(errp, "the GC firmware check requires a bbssd, CSD or "
                   "key-value namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    report = ssd_gc_fw_report(ns->ssd);
    nvme_resume_pollers(n, resume);
    return report;
}

/* qtest only: the GC levels of namespace 1 (ssd_gc_levels_report()) */
static char *femu_test_gc_lines(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    char *report;
    bool resume;

    if (!ns || !(NS_BBSSD(ns) || NS_CSD(ns)) || !ns->ssd) {
        error_setg(errp, "the GC levels require a bbssd or CSD namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    report = ssd_gc_levels_report(ns->ssd);
    nvme_resume_pollers(n, resume);
    return report;
}

/* qtest only: the GC clock check of namespace 1 (ssd_gc_clock_report()) */
static char *femu_test_gc_clock(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    char *report;
    bool resume;

    if (!ns || !NS_BBSSD(ns) || !ns->ssd) {
        error_setg(errp, "the GC clock check requires a bbssd namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    report = ssd_gc_clock_report(ns->ssd);
    nvme_resume_pollers(n, resume);
    return report;
}

/* x-ftl-probe: Set an LPN of namespace 1, then Get its mapping */
static void femu_test_ftl_probe_set(Object *obj, const char *value,
                                    Error **errp)
{
    uint64_t lpn;

    if (qemu_strtou64(value, NULL, 0, &lpn)) {
        error_setg(errp, "x-ftl-probe takes an LPN");
        return;
    }
    FEMU(obj)->test_probe_lpn = lpn;
}

static char *femu_test_ftl_probe_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    char *s;
    bool resume;

    if (!ns || !NS_BBSSD(ns) || !ns->ssd) {
        error_setg(errp, "the FTL probe needs a bbssd namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    s = ssd_probe_lpn(ns->ssd, n->test_probe_lpn);
    nvme_resume_pollers(n, resume);
    return s;
}

/*
 * The FTL's mapping of namespace 1 against its media: mapped, lost and
 * orphan pages, then valid translation pages, broken TP rules, TP moves by
 * collection and pending TPs. See ssd_check_mapping.
 */
static char *femu_test_ftl_check(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    uint64_t mapped;
    uint64_t lost;
    uint64_t orphans;
    uint64_t tp_pages;
    uint64_t tp_bad;
    uint64_t moves;
    uint64_t pending;
    bool resume;

    if (!ns || !(NS_BBSSD(ns) || NS_CSD(ns)) || !ns->ssd) {
        error_setg(errp, "FTL check requires a bbssd or CSD namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    if (ns->nr_ssd_shards > 1) {
        mapped = lost = orphans = tp_pages = tp_bad = moves = pending = 0;
        for (uint32_t s = 0; s < ns->nr_ssd_shards; s++) {
            uint64_t sm, sl, so, stp, stb;

            ssd_check_mapping(ns->ssd_shards[s], &sm, &sl, &so, &stp, &stb);
            mapped += sm;
            lost += sl;
            orphans += so;
            tp_pages += stp;
            tp_bad += stb;
            moves += ssd_tp_moves(ns->ssd_shards[s]);
            pending += ssd_tp_pending_count(ns->ssd_shards[s]);
        }
    } else {
        ssd_check_mapping(ns->ssd, &mapped, &lost, &orphans, &tp_pages,
                          &tp_bad);
        moves = ssd_tp_moves(ns->ssd);
        pending = ssd_tp_pending_count(ns->ssd);
    }
    nvme_resume_pollers(n, resume);
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                           " %" PRIu64 " %" PRIu64 " %" PRIu64, mapped, lost,
                           orphans, tp_pages, tp_bad, moves, pending);
}

/*
 * The pSLC tier of namespace 1: its pool, counters and broken tier rules
 * (see ssd_tier_report). Empty with the tier off.
 */
static char *femu_test_tier_check(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    char *report;
    bool resume;

    if (!ns || !NS_BBSSD(ns) || !ns->ssd) {
        error_setg(errp, "tier check requires a bbssd namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    report = ssd_tier_report(ns->ssd);
    nvme_resume_pollers(n, resume);
    return report ? report : g_strdup("");
}

/* FDP reclaim units of namespace 1 that sit in no place or in two */
static char *femu_test_fdp_check(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    uint64_t bad;
    bool resume;

    if (!ns || !ns->ssd || !ns->ssd->fdp_enabled) {
        error_setg(errp, "FDP check requires an FDP namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    bad = ssd_fdp_check_units(ns->ssd);
    nvme_resume_pollers(n, resume);
    return g_strdup_printf("%" PRIu64, bad);
}

/*
 * The static pSLC units of FDP reclaim group 0: total, free, closed, the
 * folds so far, then 1 or 0 for each handle whose group-0 write unit is
 * pSLC, in handle order. Empty without them.
 */
static char *femu_test_fdp_slc(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    struct ssd *ssd = ns ? ns->ssd : NULL;
    GString *out;
    bool resume;

    if (!ssd || !ssd->fdp_enabled) {
        error_setg(errp, "FDP pSLC report requires an FDP namespace 1");
        return NULL;
    }
    out = g_string_new(NULL);
    resume = nvme_pause_pollers(n);
    if (ssd->slc_blk_pgs) {
        struct ru_mgmt *rm = ssd->rg[0].ru_mgmt;

        g_string_append_printf(out, "%" PRIu64 " %" PRIu64 " %" PRIu64
                               " %" PRIu64, rm->slc_tt, rm->slc_free_cnt,
                               rm->slc_closed_cnt, ssd->slc_folds);
        for (uint64_t h = 0; h < ssd->nruhs; h++) {
            FemuReclaimUnit *ru = ssd->ruhs[h].rus[0];

            g_string_append_printf(out, " %d", ru && ru->slc);
        }
    }
    nvme_resume_pollers(n, resume);
    return g_string_free(out, false);
}

/*
 * The mapped pages in each namespace's slice of the FTL, namespace 1 first:
 * what a test needs to tell the namespaces of an FDP controller apart.
 */
static char *femu_test_fdp_ns_mapped(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    GString *out = g_string_new(NULL);
    bool resume;

    resume = nvme_pause_pollers(n);
    for (uint32_t i = 1; i <= n->namespace_limit; i++) {
        NvmeNamespace *ns = nvme_ns(n, i);

        if (ns && ns->ssd && ns->ssd->fdp_enabled) {
            g_string_append_printf(out, "%s%" PRIu64, out->len ? " " : "",
                                   ssd_fdp_ns_mapped(ns->ssd, ns));
        }
    }
    nvme_resume_pollers(n, resume);
    if (!out->len) {
        g_string_free(out, true);
        error_setg(errp, "the check requires an FDP namespace");
        return NULL;
    }
    return g_string_free(out, false);
}

/*
 * Completed commands, their summed modelled latency, namespace 1's host,
 * NAND and relocated pages and erases, the read, program and erase
 * commands it charged to the media layer, and a digest of the order in
 * which it collected lines or reclaim units: a trace that pins what the
 * FTL charged for a fixed workload.
 */
static char *femu_test_ftl_trace(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    struct ssd *ssd = ns ? ns->ssd : NULL;
    int64_t ios = 0;
    int64_t model_ns = 0;
    char *out;
    bool resume;

    if (!ssd || !n->poller_ctr) {
        error_setg(errp, "FTL trace requires an FTL namespace 1 and pollers");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    for (int i = 1; i <= n->nr_pollers; i++) {
        ios += n->poller_ctr[i].nr_tt_ios;
        model_ns += n->poller_ctr[i].nr_model_ns;
    }
    out = g_strdup_printf("%" PRId64 " %" PRId64 " %" PRIu64 " %" PRIu64
                          " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                          " %" PRIu64 " %" PRIu64, ios, model_ns,
                          ssd->host_write_pages, ssd->nand_write_pages,
                          ssd->gc_write_pages, ssd->total_erases,
                          ssd->media_ops[NAND_MEDIA_READ],
                          ssd->media_ops[NAND_MEDIA_PROGRAM],
                          ssd->media_ops[NAND_MEDIA_ERASE],
                          ssd->victim_digest);
    nvme_resume_pollers(n, resume);
    return out;
}

/*
 * qtest only: the open line of the data pointer and of the collection
 * pointer (gc_frontier), each as "line valid", -1 for no line, then an LPN
 * the collection line holds (-1 for none), so a test can see where
 * collection copies land and read them.
 */
/* qtest only: the FTL state hashes of namespace 1 (ssd_state_digest) */
static char *femu_test_ftl_state(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    char *out;
    bool resume;

    if (!ns || !NS_BBSSD(ns) || !ns->ssd) {
        error_setg(errp, "FTL state requires a bbssd namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    out = ssd_state_digest(ns->ssd);
    nvme_resume_pollers(n, resume);
    return out;
}

static char *femu_test_gc_frontier(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    struct ssd *ssd = ns ? ns->ssd : NULL;
    struct line *wl;
    struct line *gl;
    char *out;
    bool resume;

    if (!ssd || !n->poller_ctr) {
        error_setg(errp, "gc frontier check requires an FTL namespace 1 and "
                   "pollers");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    wl = ssd->wp.curline;
    gl = ssd->gc_wp.curline;
    out = g_strdup_printf("%d %d %d %d %" PRId64, wl ? wl->id : -1,
                          wl ? wl->vpc : -1, gl ? gl->id : -1,
                          gl ? gl->vpc : -1, ssd_gc_frontier_lpn(ssd));
    nvme_resume_pollers(n, resume);
    return out;
}

/* qtest only: steps, victims, free, target and optional adaptive wait. */
static char *femu_test_gc_idle(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    struct ssd *ssd = n->gc_idle ? n->ssd : NULL;
    char *out;
    bool resume;

    if (!ssd) {
        error_setg(errp, "gc idle check requires gc_idle_ms");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    out = g_strdup_printf("%" PRIu64 " %" PRIu64 " %d %d", ssd->gc_idle_steps,
                          ssd->gc_idle_done, ssd->lm.free_line_cnt,
                          ssd->sp.gc_idle_lines);
    if (ssd->sp.gc_adaptive) {
        char *counts = out;

        out = g_strdup_printf("%s %" PRIu64, counts, ssd->gc_idle_wait);
        g_free(counts);
    }
    nvme_resume_pollers(n, resume);
    return out;
}

/*
 * qtest only: idle maintenance counters, "idle-reclaims idle-refreshes
 * read-reclaims retention-refreshes gc-copies erases"
 */
static char *femu_test_maint_idle(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    struct ssd *ssd = n->gc_idle ? n->ssd : NULL;
    char *out;
    bool resume;

    if (!ssd) {
        error_setg(errp, "maintenance check requires gc_idle_ms");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    out = g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                          " %" PRIu64 " %" PRIu64, ssd->idle_reclaims,
                          ssd->idle_refreshes, ssd->read_reclaims,
                          ssd->retention_refreshes, ssd->gc_write_pages,
                          ssd->total_erases);
    nvme_resume_pollers(n, resume);
    return out;
}

static bool femu_test_gc_idle_hold_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);

    return n->gc_idle && n->ssd && n->ssd->gc_idle_hold;
}

/* qtest only: true stops idle steps on the FTL thread; kicks still run */
static void femu_test_gc_idle_hold_set(Object *obj, bool on, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    bool resume;

    if (!n->gc_idle || !n->ssd) {
        error_setg(errp, "gc idle hold requires gc_idle_ms");
        return;
    }
    resume = nvme_pause_pollers(n);
    n->ssd->gc_idle_hold = on;
    nvme_resume_pollers(n, resume);
}

/*
 * qtest only: the decode draws of the raw bit error model. Reading gives
 * "used length short c0 c1 c2 c3 rng extra": script use, the C0h counters,
 * the generator state and the time the last host read added. It works with
 * the model off. Writing "off" goes back to the generator; writing values
 * in [0, 1] loads them as the next draws.
 */
static char *femu_test_rber_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    struct ssd *ssd = BBSSD(n) ? n->ssd : NULL;
    char *out;
    bool resume;

    if (!ssd) {
        error_setg(errp, "x-rber-u requires a bbssd FTL");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    out = g_strdup_printf("%d %d %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                          " %" PRIu64 " %" PRIu64 " %" PRIu64,
                          ssd->rber_script_pos, ssd->rber_script_len,
                          ssd->rber_script_short, ssd->rber_ctr[0],
                          ssd->rber_ctr[1], ssd->rber_ctr[2], ssd->rber_ctr[3],
                          ssd->rber_rng, ssd->rber_last_extra_ns);
    nvme_resume_pollers(n, resume);
    return out;
}

static void femu_test_rber_set(Object *obj, const char *value, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    struct ssd *ssd = n->bb_params.rber_ppb ? n->ssd : NULL;
    g_auto(GStrv) f = NULL;
    double v[FTL_RBER_SCRIPT_MAX];
    int len = 0;
    bool resume;

    if (!ssd) {
        error_setg(errp, "x-rber-u requires rber_ppb");
        return;
    }
    if (strcmp(value, "off")) {
        f = g_strsplit(value, " ", 0);
        for (int i = 0; f[i]; i++) {
            char *end;

            if (!*f[i]) {
                continue;
            }
            if (len == FTL_RBER_SCRIPT_MAX) {
                error_setg(errp, "x-rber-u takes at most %d values",
                           FTL_RBER_SCRIPT_MAX);
                return;
            }
            v[len] = g_ascii_strtod(f[i], &end);
            if (end == f[i] || *end || !isfinite(v[len]) || v[len] < 0 ||
                v[len] > 1) {
                error_setg(errp, "x-rber-u: '%s' is not in [0, 1]", f[i]);
                return;
            }
            len++;
        }
    }
    resume = nvme_pause_pollers(n);
    memcpy(ssd->rber_script, v, len * sizeof(v[0]));
    ssd->rber_script_len = len;
    ssd->rber_script_pos = 0;
    ssd->rber_script_short = 0;
    ssd->rber_scripted = strcmp(value, "off") != 0;
    nvme_resume_pollers(n, resume);
}

/* qtest only: each later idle step sleeps this many ms inside the sweep */
static void femu_test_gc_idle_latch(Object *obj, Visitor *v, const char *name,
                                    void *opaque, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    uint32_t ms;
    bool resume;

    if (!visit_type_uint32(v, name, &ms, errp)) {
        return;
    }
    if (!n->gc_idle || !n->ssd) {
        error_setg(errp, "gc idle latch requires gc_idle_ms");
        return;
    }
    resume = nvme_pause_pollers(n);
    n->ssd->gc_idle_latch_ms = ms;
    nvme_resume_pollers(n, resume);
}

/*
 * qtest only: pause the controller, then report "running steps". The pause
 * waits for a step inside the sweep, so running must read 0.
 */
static char *femu_test_gc_idle_order(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    struct ssd *ssd = n->gc_idle ? n->ssd : NULL;
    char *out;
    bool resume;

    if (!ssd) {
        error_setg(errp, "gc idle order requires gc_idle_ms");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    out = g_strdup_printf("%d %" PRIu64, qatomic_read(&ssd->gc_idle_running),
                          qatomic_read(&ssd->gc_idle_steps));
    nvme_resume_pollers(n, resume);
    return out;
}

/*
 * qtest only: run one idle step now, with the controller paused, and name
 * what it did: "not-due" when the quiet time or the last step's fence has
 * not passed, else the step's outcome.
 */
static char *femu_test_gc_idle_kick(Object *obj, Error **errp)
{
    static const char *const names[] = {
        [SSD_GC_IDLE_AT_TARGET] = "at-target",
        [SSD_GC_IDLE_NONE] = "none",
        [SSD_GC_IDLE_PARTIAL] = "partial",
        [SSD_GC_IDLE_RECLAIMED] = "reclaimed",
        [SSD_GC_IDLE_GAIN] = "gain",
    };
    FemuCtrl *n = FEMU(obj);
    struct ssd *ssd = n->gc_idle ? n->ssd : NULL;
    const char *what;
    uint64_t now;
    bool resume;

    if (!ssd) {
        error_setg(errp, "gc idle kick requires gc_idle_ms");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    now = ssd_now(ssd);
    what = ssd_gc_idle_due(ssd, now) ? names[ssd_gc_idle_step(ssd, now)] :
                                       "not-due";
    nvme_resume_pollers(n, resume);
    return g_strdup(what);
}

/* qtest only: the counts of the freeze service behind csd_pause */
static char *femu_test_pause_stats(Object *obj, Error **errp)
{
    FemuFreezeStats st;

    femu_freeze_stats(&st);
    return g_strdup_printf("freezes=%" PRIu64 " thaws=%" PRIu64
                           " skipped=%" PRIu64 " lost=%" PRIu64
                           " expired=%" PRIu64 " users=%" PRIu64,
                           st.freezes, st.thaws, st.skipped, st.lost,
                           st.expired, st.users);
}

/* die-slow: "<ch>:<lun>:<pct>" sets the array time of one LUN */
static void femu_die_slow_set(Object *obj, const char *value, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    const char *p = value;
    uint64_t v[3];
    char *e;

    if (!n->die_slow_pct) {
        error_setg(errp, "die-slow needs a realized controller with "
                   "die_slow=on");
        return;
    }
    for (int i = 0; i < 3; i++) {
        if (!g_ascii_isdigit(*p)) {
            goto bad;
        }
        errno = 0;
        v[i] = g_ascii_strtoull(p, &e, 10);
        if (errno || *e != (i < 2 ? ':' : '\0')) {
            goto bad;
        }
        p = e + 1;
    }
    if (v[0] >= (uint64_t)n->bb_params.nchs ||
        v[1] >= (uint64_t)n->bb_params.luns_per_ch ||
        v[2] < 100 || v[2] > 10000) {
        goto bad;
    }
    /* the FTL thread reads it on each op it books; ops booked keep theirs */
    qatomic_set(&n->die_slow_pct[v[0] * n->bb_params.luns_per_ch + v[1]],
                (uint32_t)v[2]);
    return;
bad:
    error_setg(errp, "die-slow takes \"<ch>:<lun>:<pct>\": a channel below "
               "%d, a LUN below %d and a percent 100 to 10000",
               n->bb_params.nchs, n->bb_params.luns_per_ch);
}

/* the LUNs that are not at 100, as "<ch>:<lun>:<pct>" separated by spaces */
static char *femu_die_slow_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    GString *out = g_string_new("");

    for (int ch = 0; n->die_slow_pct && ch < n->bb_params.nchs; ch++) {
        for (int lun = 0; lun < n->bb_params.luns_per_ch; lun++) {
            uint32_t pct = qatomic_read(&n->die_slow_pct[ch *
                                        n->bb_params.luns_per_ch + lun]);

            if (pct != 100) {
                g_string_append_printf(out, "%s%d:%d:%u", out->len ? " " : "",
                                       ch, lun, pct);
            }
        }
    }
    return g_string_free(out, false);
}

/*
 * The pollers fetch nothing while set, so a test can fill several queues.
 * A sweep reads the value once, so the change waits for the sweeps under
 * way to end before it returns.
 */
static void femu_test_fetch_hold_set(Object *obj, bool value, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    bool resume = nvme_pause_pollers(n);

    qatomic_set(&n->test_fetch_hold, value);
    nvme_resume_pollers(n, resume);
}

static bool femu_test_fetch_hold_get(Object *obj, Error **errp)
{
    return qatomic_read(&FEMU(obj)->test_fetch_hold);
}

/* the requests that wait for their CQE (femu_cancel_cpl_count()) */
static void femu_test_cpl_count_get(Object *obj, Visitor *v, const char *name,
                                    void *opaque, Error **errp)
{
    uint32_t value = femu_cancel_cpl_count(FEMU(obj));

    visit_type_uint32(v, name, &value, errp);
}

static char *femu_test_mig_stats_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);

    return g_strdup_printf("%u %" PRIu64 " %" PRIu64 " %" PRIu64 " %u %u",
                           n->migratable ? 1u : 0u, n->mig_hdr.epoch,
                           n->mig_saves, n->mig_loads,
                           n->mig_last_ftl_bytes, n->mig_last_data_bytes);
}

static char *femu_test_sriov_stats_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    uint32_t online = 0;

    if (n->sriov_sec) {
        for (uint16_t i = 0; i < n->sriov_max_vfs; i++) {
            if (n->sriov_sec[i].online) {
                online++;
            }
        }
    }
    return g_strdup_printf("%u %u %u %u %u %" PRIu64,
                           n->sriov_max_vfs,
                           pcie_sriov_num_vfs(&n->parent_obj), online,
                           n->sriov_vq_avail, n->sriov_vi_avail,
                           n->sriov_vf_flr_resets);
}

static char *femu_test_fdp_interference_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    struct ssd *ssd = n->ssd;

    if (!ssd) {
        return g_strdup("0 0 0");
    }
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64,
                           ssd->fdp_same_ruh_overwrites,
                           ssd->fdp_cross_ruh_overwrites,
                           ssd->fdp_mixed_reclaims);
}

static char *femu_test_pass2_stats_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    struct ssd *ssd = n->ssd;

    if (!ssd) {
        return g_strdup("0 0 0 0 0 0");
    }
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                           " %" PRIu64 " %" PRIu64,
                           ssd->pass2_staged_live, ssd->pass2_stage_stalls,
                           ssd->pass2_stage_stall_ns, ssd->pass2_cut_corrupted,
                           ssd->pass2_programs, ssd->pass2_staged_reads);
}

static char *femu_test_rber_research_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    struct ssd *ssd = n->ssd;

    if (!ssd) {
        return g_strdup("0 0 0 0 0");
    }
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                           " %" PRIu64,
                           ssd->vth_steps_saved, ssd->ldpc_contended,
                           ssd->ldpc_wait_ns, ssd->rber_ctr[0],
                           ssd->rber_ctr[1]);
}

static char *femu_test_comp_stats_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    struct ssd *ssd = n->ssd;

    if (!ssd) {
        return g_strdup("0 0 0 0 0 0");
    }
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                           " %" PRIu64 " %" PRIu64,
                           ssd->comp_host_pages, ssd->comp_phys_pages,
                           ssd->comp_pages_saved, ssd->dedup_hits,
                           ssd->media.impr_staggers,
                           ssd->rber_soft_steps_total);
}

static char *femu_test_power_broker_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    uint64_t ops, throttled, delay_ns, total_nj;

    qemu_spin_lock(&n->power_broker_lock);
    ops = n->power_broker_ops;
    throttled = n->power_broker_throttled;
    delay_ns = n->power_broker_delay_ns;
    total_nj = n->power_broker_total_nj;
    qemu_spin_unlock(&n->power_broker_lock);
    return g_strdup_printf("%u %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64,
                           n->device_mw, ops, throttled, delay_ns, total_nj);
}

static char *femu_test_poll_stats_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    uint64_t p_parks = 0, p_wakes = 0, p_aborts = 0;
    uint64_t f_parks = 0, f_wakes = 0, f_aborts = 0;
    uint32_t p1_state = 0, f_state = 0;

    if (n->poller_sleep) {
        for (uint32_t i = 1; i <= n->nr_pollers; i++) {
            p_parks += qatomic_read(&n->poller_sleep[i].parks);
            p_wakes += qatomic_read(&n->poller_sleep[i].wakes);
            p_aborts += qatomic_read(&n->poller_sleep[i].aborted_arms);
        }
        if (n->nr_pollers >= 1) {
            p1_state = qatomic_read(&n->poller_sleep[1].state);
        }
    }
    if (n->ftl_sleep) {
        f_parks = qatomic_read(&n->ftl_sleep->parks);
        f_wakes = qatomic_read(&n->ftl_sleep->wakes);
        f_aborts = qatomic_read(&n->ftl_sleep->aborted_arms);
        f_state = qatomic_read(&n->ftl_sleep->state);
    }
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                           " %" PRIu64 " %" PRIu64 " %u %u",
                           p_parks, p_wakes, p_aborts,
                           f_parks, f_wakes, f_aborts, p1_state, f_state);
}

static bool femu_test_poll_arm_hold_get(Object *obj, Error **errp)
{
    return qatomic_read(&FEMU(obj)->test_poll_arm_hold);
}

static void femu_test_poll_arm_hold_set(Object *obj, bool val, Error **errp)
{
    qatomic_set(&FEMU(obj)->test_poll_arm_hold, val);
}

static void femu_replay_clock_set(Object *obj, bool value, Error **errp)
{
    if (DEVICE(obj)->realized) {
        error_setg(errp, "set x-replay-clock before realize");
        return;
    }
    FEMU(obj)->replay_clock = value;
}

static void femu_replay_queued_set(Object *obj, bool value, Error **errp)
{
    if (DEVICE(obj)->realized) {
        error_setg(errp, "set x-replay-queued before realize");
        return;
    }
    FEMU(obj)->replay_queued = value;
}

/* The driver waits for each booking before ringing another doorbell. */
static char *femu_replay_booking(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    uint64_t seq = qatomic_load_acquire(&n->replay_booked);

    return g_strdup_printf("%" PRIu64 " %" PRId64, seq,
                           qatomic_read(&n->replay_deadline));
}

static void femu_test_oc12_clock(Object *obj, bool value, Error **errp)
{
    FemuCtrl *n = FEMU(obj);

    if (n->femu_mode != FEMU_OCSSD_MODE || n->lver != 1 || n->sq[0]) {
        error_setg(errp, "test clock requires a disabled OC 1.2 controller");
        return;
    }
    /* the events_file timer reads the real-time clock */
    if (femu_events_installed(n)) {
        error_setg(errp, "test clock does not work with events_file");
        return;
    }
    n->test_oc12_clock = value;
    if (!value) {
        g_clear_pointer(&n->oc12_trace, g_free);
    } else if (!n->oc12_trace) {
        n->oc12_trace = g_new0(FemuOc12Trace, 1);
    }
}

/*
 * The number of OC 1.2 commands timed while the test clock was on, then the
 * opcode and modelled time in ns of the first FEMU_OC12_TRACE_MAX of them.
 */
static char *femu_test_oc12_trace(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    FemuOc12Trace *t = n->oc12_trace;
    GString *out;
    uint64_t nr;
    bool resume;

    if (!t) {
        error_setg(errp, "OC 1.2 trace requires x-oc12-clock");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    nr = MIN(t->count, FEMU_OC12_TRACE_MAX);
    out = g_string_new(NULL);
    g_string_append_printf(out, "%" PRIu64, t->count);
    for (uint64_t i = 0; i < nr; i++) {
        g_string_append_printf(out, " %u %" PRId64, t->opcode[i], t->ns[i]);
    }
    nvme_resume_pollers(n, resume);
    return g_string_free(out, false);
}

/**
 * femu_power_cut - cut the power of a power_loss controller
 * @n: the controller, realized, with power_loss on
 * @at_cmd: the cut of a parked power-loss command line
 *
 * Everything the media has not programmed is lost. With @at_cmd, the
 * line's keep= writes back part of the buffer first. With command lines,
 * every cut writes a summary record and its evidence.
 */
void femu_power_cut(FemuCtrl *n, bool at_cmd)
{
    g_autofree struct FemuFsCut *cut = femu_fsched_cut_begin(n, at_cmd);
    bool lost = false;
    bool clean;

    clean = n->shut == FEMU_SHUT_DONE;
    nvme_clear_ctrl(n, false, FEMU_FS_WHY_POWER_CUT);
    /* the responder of a device that lost power keeps no session */
    femu_spdm_reset(n);
    /*
     * After a completed shutdown the cut is expected: no recovery, and no
     * unsafe shutdown. Otherwise the next start rebuilds state.
     */
    if (!clean) {
        n->recovery_pending = true;
    }
    /* one cut time for every namespace, taken before any restore */
    n->durable_cut = femu_dev_now(n);
    /* wb-fail: the PLP write-back below meets marks with no AER */
    if (unlikely(n->wbf)) {
        femu_wbf_cut(n, true);
    }
    femu_plp_cut(n);
    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated) {
            lost |= bbssd_power_loss(&n->namespaces[i], cut);
        }
    }
    /* no host is left to report to: free every slot and report */
    if (unlikely(n->wbf)) {
        femu_wbf_cut(n, false);
    }
    /* OCP C0h: a shutdown that did not complete lost buffered data */
    if (lost && n->ocp_incomplete_shutdowns != UINT32_MAX) {
        n->ocp_incomplete_shutdowns++;
    }
    n->bar.csts = 0;
    femu_shut_clear(n);
    if (!clean && (n->unsafe_shutdowns[0] != UINT64_MAX ||
                   n->unsafe_shutdowns[1] != UINT64_MAX)) {
        if (++n->unsafe_shutdowns[0] == 0) {
            n->unsafe_shutdowns[1]++;
        }
    }
    nvme_timestamp_set(n, 0, 0);
    n->clr_ms = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
    femu_mi_ctrl_reset(n, femu_fw_reset(n));
    femu_pel_reset(n);
    femu_pel_power_loss(n);
    /* a power cycle ends a lockdown (Base 2.3, 8.1.5) */
    bitmap_zero(n->lock_opc, 256);
    bitmap_zero(n->lock_fid, 256);
    nvme_resv_power_loss(n);
    if (n->ocp) {
        femu_ocp_lat_power_cycle(n);
        /* ERRI-8: a power cycle ends an injected event */
        nvme_ocp_inj_clear(n);
    }
    femu_fsched_cut_end(n, cut);
}

/* A cut resets command state; the caller must enable the controller again. */
static void femu_simulate_power_loss(Object *obj, bool value, Error **errp)
{
    FemuCtrl *n = FEMU(obj);

    if (!n->power_loss || !DEVICE(obj)->realized) {
        error_setg(errp, "simulated power loss requires a realized "
                   "power_loss device");
        return;
    }
    if (value) {
        femu_power_cut(n, false);
    }
}

/*
 * qtest only. A poller reads and writes these flags without the BQL, so the
 * accessors use atomics, not the plain loads and stores of a pointer property.
 */
static void femu_test_copy_hold_get(Object *obj, Visitor *v, const char *name,
                                    void *opaque, Error **errp)
{
    uint32_t value = qatomic_load_acquire(&FEMU(obj)->test_copy_hold);

    visit_type_uint32(v, name, &value, errp);
}

static void femu_test_copy_hold_set(Object *obj, Visitor *v, const char *name,
                                    void *opaque, Error **errp)
{
    uint32_t value;

    if (visit_type_uint32(v, name, &value, errp)) {
        qatomic_store_release(&FEMU(obj)->test_copy_hold, value);
    }
}

static void femu_test_copy_held_get(Object *obj, Visitor *v, const char *name,
                                    void *opaque, Error **errp)
{
    uint32_t value = qatomic_load_acquire(&FEMU(obj)->test_copy_held);

    visit_type_uint32(v, name, &value, errp);
}

/*
 * A qtest hook a poller reads or updates while QMP reads or sets it: both
 * sides use atomics, which the plain uint32 pointer property does not.
 */
static void femu_test_u32_get(Object *obj, Visitor *v, const char *name,
                              void *opaque, Error **errp)
{
    uint32_t value = qatomic_read((uint32_t *)opaque);

    visit_type_uint32(v, name, &value, errp);
}

static void femu_test_u32_set(Object *obj, Visitor *v, const char *name,
                              void *opaque, Error **errp)
{
    uint32_t value;

    if (visit_type_uint32(v, name, &value, errp)) {
        qatomic_set((uint32_t *)opaque, value);
    }
}

static void femu_test_add_u32(Object *obj, const char *name, uint32_t *field,
                              bool writable)
{
    object_property_add(obj, name, "uint32", femu_test_u32_get,
                        writable ? femu_test_u32_set : NULL, NULL, field);
}

/* bytes of the data backend; 0 when the device has none */
static void femu_test_backend_size_get(Object *obj, Visitor *v,
                                       const char *name, void *opaque,
                                       Error **errp)
{
    SsdDramBackend *b = FEMU(obj)->mbe;
    uint64_t value = b ? b->size : 0;

    visit_type_uint64(v, name, &value, errp);
}

/* lock takes in the memory backend that had to wait for another access */
static void femu_test_range_waits_get(Object *obj, Visitor *v,
                                      const char *name, void *opaque,
                                      Error **errp)
{
    SsdDramBackend *b = FEMU(obj)->mbe;
    uint64_t value = b ? qatomic_read(&b->range_waits) : 0;

    visit_type_uint64(v, name, &value, errp);
}

/* the fused pairs staged and not yet run or dropped */
static void femu_test_fused_inflight_get(Object *obj, Visitor *v,
                                         const char *name, void *opaque,
                                         Error **errp)
{
    uint32_t value = qatomic_read(&FEMU(obj)->fused_inflight);

    visit_type_uint32(v, name, &value, errp);
}

/* the committed key number of the Global range; 0 without x-opal */
static void femu_test_opal_gkey_get(Object *obj, Visitor *v,
                                    const char *name, void *opaque,
                                    Error **errp)
{
    FemuOpal *o = FEMU(obj)->opal_tper;
    uint64_t value = o ? femu_opal_key(o, 0) : 0;

    visit_type_uint64(v, name, &value, errp);
}

/* x-opal-power-cycle: writing true runs a TCG power cycle of the TPer */
static void femu_test_opal_power_cycle_set(Object *obj, bool value,
                                           Error **errp)
{
    if (value && !femu_opal_test_power_cycle(FEMU(obj))) {
        error_setg(errp, "x-opal-power-cycle: no x-opal, or I/O in flight");
    }
}

/*
 * x-fuzz: the mode for QEMU's generic fuzzer. CC.EN starts no poller thread,
 * so the fuzzer's thread runs every path it reaches, and a system reset is a
 * Controller Level Reset, so each input starts from a disabled controller.
 */
static bool femu_test_fuzz_get(Object *obj, Error **errp)
{
    return FEMU(obj)->test_fuzz;
}

static void femu_test_fuzz_set(Object *obj, bool value, Error **errp)
{
    if (DEVICE(obj)->realized) {
        error_setg(errp, "x-fuzz can only be set before realize");
        return;
    }
    FEMU(obj)->test_fuzz = value;
}

/* x-fuzz-control: plant the heap overflow that the fuzzer control finds */
static bool femu_test_fuzz_control_get(Object *obj, Error **errp)
{
    return FEMU(obj)->fuzz_control_buf != NULL;
}

static void femu_test_fuzz_control_set(Object *obj, bool value, Error **errp)
{
    FemuCtrl *n = FEMU(obj);

    if (DEVICE(obj)->realized) {
        error_setg(errp, "x-fuzz-control can only be set before realize");
        return;
    }
    g_clear_pointer(&n->fuzz_control_buf, g_free);
    if (value) {
        n->fuzz_control_buf = g_malloc0(FEMU_FUZZ_CONTROL_LEN);
    }
}

/* x-tp-hold: keep pending translation pages pending, as at the reserve */
static bool femu_test_tp_hold_get(Object *obj, Error **errp)
{
    return FEMU(obj)->test_tp_hold;
}

static void femu_test_tp_hold_set(Object *obj, bool value, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    bool resume = nvme_pause_pollers(n);

    n->test_tp_hold = value;
    nvme_resume_pollers(n, resume);
}

/*
 * x-eol-enter: end the life of namespace 1 now, as a worn-out block with
 * no replacement does, so a test can choose the request it comes before
 */
static void femu_test_eol_enter(Object *obj, bool value, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    bool resume;

    if (!ns || !(NS_BBSSD(ns) || NS_CSD(ns)) || !ns->ssd ||
        !ns->ssd->eol_ro_mode) {
        error_setg(errp, "x-eol-enter requires eol_read_only on namespace 1");
        return;
    }
    if (!value) {
        return;
    }
    resume = nvme_pause_pollers(n);
    ssd_enter_read_only(ns->ssd);
    nvme_resume_pollers(n, resume);
}

/* qtest only: a telemetry trigger, through the request path a worker uses */
static void femu_test_telemetry_trigger(Object *obj, bool value, Error **errp)
{
    if (value) {
        qatomic_or(&FEMU(obj)->tel_req, FEMU_TEL_TEST);
        qemu_bh_schedule(FEMU(obj)->aer_bh);
    }
}

/* what realize allocates outside the device's own teardown */
static void femu_instance_finalize(Object *obj)
{
    FemuCtrl *n = FEMU(obj);

    g_free(n->nand_profile_name);
    n->nand_profile_name = NULL;
    g_clear_pointer(&n->nand_profile_data, g_free);
    g_clear_pointer(&n->io_cpus, g_free);
    g_clear_pointer(&n->fuzz_control_buf, g_free);
    if (n->fuzz_touched) {
        g_array_free(n->fuzz_touched, true);
        n->fuzz_touched = NULL;
    }
    qemu_mutex_destroy(&n->ocp_lat.lock);
    qemu_mutex_destroy(&n->ocp_inj_lock);
    qemu_mutex_destroy(&n->iotrace_lock);
    qemu_mutex_destroy(&n->rn_lock);
    qemu_mutex_destroy(&n->ps_lock);
}

static bool femu_test_save_hold_get(Object *obj, Error **errp)
{
    return FEMU(obj)->save_hold;
}

static void femu_test_save_hold_set(Object *obj, bool v, Error **errp)
{
    femu_save_hold_set(FEMU(obj), v);
}

static void femu_grant_get(Object *obj, Visitor *v, const char *name,
                           void *opaque, Error **errp)
{
    uint32_t value = qatomic_read(&FEMU(obj)->grant_bytes);

    visit_type_uint32(v, name, &value, errp);
}

static void femu_grant_set(Object *obj, Visitor *v, const char *name,
                           void *opaque, Error **errp)
{
    uint32_t value;

    if (visit_type_uint32(v, name, &value, errp)) {
        qatomic_set(&FEMU(obj)->grant_bytes, value);
    }
}

static void femu_instance_init(Object *obj)
{
    qemu_mutex_init(&FEMU(obj)->ocp_lat.lock);
    qemu_mutex_init(&FEMU(obj)->ocp_inj_lock);
    qemu_mutex_init(&FEMU(obj)->iotrace_lock);
    qemu_mutex_init(&FEMU(obj)->rn_lock);
    qemu_mutex_init(&FEMU(obj)->ps_lock);
    seqlock_init(&FEMU(obj)->ocp_lat.seq);
    seqlock_init(&FEMU(obj)->plm_st.seq);
    object_property_add_bool(obj, "simulate-power-loss", NULL,
                             femu_simulate_power_loss);
    femu_plp_add_props(obj);
    femu_iotrace_add_props(obj);
    object_property_add_str(obj, "die-slow", femu_die_slow_get,
                            femu_die_slow_set);
    nvme_ana_add_props(obj);
    object_property_add(obj, "grant-bytes", "uint32", femu_grant_get,
                        femu_grant_set, NULL, NULL);
    femu_ctrl_describe_runtime(obj);
    if (qtest_enabled()) {
        object_property_add_bool(obj, "x-replay-queued", NULL,
                                 femu_replay_queued_set);
        object_property_add_str(obj, "x-replay-booking", femu_replay_booking,
                                NULL);
        object_property_add_bool(obj, "x-replay-clock", NULL,
                                 femu_replay_clock_set);
        object_property_add_bool(obj, "x-oc12-clock", NULL,
                                 femu_test_oc12_clock);
        object_property_add_str(obj, "x-csd-pause-stats",
                                femu_test_pause_stats, NULL);
        object_property_add_str(obj, "x-stream-test", nvme_streams_test, NULL);
        object_property_add_str(obj, "x-ns-test", NULL, femu_test_namespace);
        femu_sdc_add_props(obj);
        femu_lsi_add_props(obj);
        femu_plm_add_props(obj);
        object_property_add_str(obj, "x-ftl-check", femu_test_ftl_check, NULL);
        object_property_add_uint64_ptr(obj, "x-mem-taken",
                                       &FEMU(obj)->budget.taken,
                                       OBJ_PROP_FLAG_READ);
        object_property_add_uint32_ptr(obj, "x-ftl-fail-at",
                                       &FEMU(obj)->test_ftl_fail_at,
                                       OBJ_PROP_FLAG_READWRITE);
        object_property_add_str(obj, "x-ftl-probe", femu_test_ftl_probe_get,
                                femu_test_ftl_probe_set);
        object_property_add_str(obj, "x-durable-check",
                                femu_test_durable_check, NULL);
        object_property_add_str(obj, "x-flush-check", femu_test_flush_check,
                                NULL);
        object_property_add_str(obj, "x-gc-order", femu_test_gc_order, NULL);
        object_property_add_str(obj, "x-gc-fw", femu_test_gc_fw, NULL);
        object_property_add_str(obj, "x-gc-clock", femu_test_gc_clock, NULL);
        object_property_add_str(obj, "x-gc-lines", femu_test_gc_lines, NULL);
        femu_test_add_u32(obj, "x-gc-hold-us",
                          &FEMU(obj)->test_gc_hold_us, true);
        femu_test_add_u32(obj, "x-gc-pass-off",
                          &FEMU(obj)->test_gc_pass_off, true);
        object_property_add_str(obj, "x-rain-fail", NULL,
                                femu_test_rain_fail);
        object_property_add_str(obj, "x-rain-check", femu_test_rain_check,
                                NULL);
        object_property_add_str(obj, "x-tier-check", femu_test_tier_check,
                                NULL);
        object_property_add_str(obj, "x-fdp-check", femu_test_fdp_check, NULL);
        object_property_add_str(obj, "x-fdp-slc", femu_test_fdp_slc, NULL);
        object_property_add_str(obj, "x-fdp-ns-mapped", femu_test_fdp_ns_mapped,
                                NULL);
        object_property_add_str(obj, "x-ftl-trace", femu_test_ftl_trace, NULL);
        object_property_add_str(obj, "x-ftl-state", femu_test_ftl_state, NULL);
        object_property_add_uint32_ptr(obj, "x-precon-break",
                                       &FEMU(obj)->test_precon_break,
                                       OBJ_PROP_FLAG_READWRITE);
        object_property_add_str(obj, "x-gc-frontier", femu_test_gc_frontier,
                                NULL);
        object_property_add_str(obj, "x-gc-idle", femu_test_gc_idle, NULL);
        object_property_add_str(obj, "x-maint-idle", femu_test_maint_idle,
                                NULL);
        object_property_add_bool(obj, "x-gc-idle-hold",
                                 femu_test_gc_idle_hold_get,
                                 femu_test_gc_idle_hold_set);
        object_property_add_str(obj, "x-gc-idle-kick", femu_test_gc_idle_kick,
                                NULL);
        object_property_add_str(obj, "x-rber-u", femu_test_rber_get,
                                femu_test_rber_set);
        object_property_add(obj, "x-gc-idle-latch", "uint32", NULL,
                            femu_test_gc_idle_latch, NULL, NULL);
        object_property_add_str(obj, "x-gc-idle-order", femu_test_gc_idle_order,
                                NULL);
        object_property_add_bool(obj, "x-save-hold", femu_test_save_hold_get,
                                 femu_test_save_hold_set);
        object_property_add_bool(obj, "x-tp-hold", femu_test_tp_hold_get,
                                 femu_test_tp_hold_set);
        object_property_add_bool(obj, "x-eol-enter", NULL,
                                 femu_test_eol_enter);
        object_property_add_uint32_ptr(obj, "x-cmt-slots",
                                       &FEMU(obj)->test_cmt_slots,
                                       OBJ_PROP_FLAG_READWRITE);
        object_property_add_uint32_ptr(obj, "x-query-delay-ms",
                                       &FEMU(obj)->test_query_delay_ms,
                                       OBJ_PROP_FLAG_READWRITE);
        object_property_add(obj, "x-ftl-hold", "uint32",
                            femu_test_ftl_hold_get, femu_test_ftl_hold_set,
                            NULL, NULL);
        object_property_add_bool(obj, "x-fetch-hold",
                                 femu_test_fetch_hold_get,
                                 femu_test_fetch_hold_set);
        object_property_add_uint32_ptr(obj, "x-cpl-hold",
                                       &FEMU(obj)->test_cpl_hold,
                                       OBJ_PROP_FLAG_READWRITE);
        object_property_add(obj, "x-cpl-count", "uint32",
                            femu_test_cpl_count_get, NULL, NULL, NULL);
        femu_test_add_u32(obj, "x-ftl-ring-full",
                          &FEMU(obj)->ftl_ring_full, false);
        femu_test_add_u32(obj, "x-ftl-inline-steps",
                          &FEMU(obj)->ftl_inline_steps, false);
        femu_test_add_u32(obj, "x-ring-slots",
                          &FEMU(obj)->test_ring_slots, true);
        femu_test_add_u32(obj, "x-ocp-lat-skew-ms",
                          &FEMU(obj)->test_ocp_lat_skew_ms, true);
        object_property_add_bool(obj, "x-telemetry-trigger", NULL,
                                 femu_test_telemetry_trigger);
        /* heats or cools the thermal model without I/O */
        femu_test_add_u32(obj, "x-idle-mw", &FEMU(obj)->idle_mw, true);
        object_property_add_uint32_ptr(obj, "x-stage-hold-ms",
                                       &FEMU(obj)->test_stage_hold_ms,
                                       OBJ_PROP_FLAG_READWRITE);
        femu_events_add_test_props(obj);
        femu_test_add_u32(obj, "x-tier-fold-stop",
                          &FEMU(obj)->test_tier_fold_stop, true);
        femu_test_add_u32(obj, "x-place-fail",
                          &FEMU(obj)->test_place_fail, true);
        femu_test_add_u32(obj, "x-place-skip",
                          &FEMU(obj)->test_place_skip, true);
        femu_test_add_u32(obj, "x-persist-schema",
                          &FEMU(obj)->test_persist_schema, true);
        object_property_add_str(obj, "x-poll-stats",
                                femu_test_poll_stats_get, NULL);
        object_property_add_str(obj, "x-power-broker",
                                femu_test_power_broker_get, NULL);
        object_property_add_str(obj, "x-fdp-interference",
                                femu_test_fdp_interference_get, NULL);
        object_property_add_str(obj, "x-pass2-stats",
                                femu_test_pass2_stats_get, NULL);
        object_property_add_str(obj, "x-rber-research",
                                femu_test_rber_research_get, NULL);
        object_property_add_str(obj, "x-comp-stats",
                                femu_test_comp_stats_get, NULL);
        object_property_add_str(obj, "x-sriov-stats",
                                femu_test_sriov_stats_get, NULL);
        object_property_add_str(obj, "x-mig-stats",
                                femu_test_mig_stats_get, NULL);
        object_property_add_bool(obj, "x-poll-arm-hold",
                                 femu_test_poll_arm_hold_get,
                                 femu_test_poll_arm_hold_set);
        femu_test_add_u32(obj, "x-zone-lock-hold-ms",
                          &FEMU(obj)->test_zone_lock_hold_ms, true);
        femu_test_add_u32(obj, "x-zone-draining",
                          &FEMU(obj)->test_zone_draining, false);
        femu_test_add_u32(obj, "x-zone-write-hold-ms",
                          &FEMU(obj)->test_zone_write_hold_ms, true);
        femu_test_add_u32(obj, "x-zone-log-hold-ms",
                          &FEMU(obj)->test_zone_log_hold_ms, true);
        femu_test_add_u32(obj, "x-zone-log-changes",
                          &FEMU(obj)->test_zone_log_changes, false);
        femu_test_add_u32(obj, "x-zone-report-hold-ms",
                          &FEMU(obj)->test_zone_report_hold_ms, true);
        femu_test_add_u32(obj, "x-zone-held", &FEMU(obj)->test_zone_held,
                          false);
        object_property_add(obj, "x-copy-hold", "uint32",
                            femu_test_copy_hold_get, femu_test_copy_hold_set,
                            NULL, NULL);
        object_property_add(obj, "x-copy-held", "uint32",
                            femu_test_copy_held_get, NULL, NULL, NULL);
        object_property_add(obj, "x-range-waits", "uint64",
                            femu_test_range_waits_get, NULL, NULL, NULL);
        object_property_add(obj, "x-fused-inflight", "uint32",
                            femu_test_fused_inflight_get, NULL, NULL, NULL);
        object_property_add(obj, "x-backend-size", "uint64",
                            femu_test_backend_size_get, NULL, NULL, NULL);
        object_property_add(obj, "x-opal-gkey", "uint64",
                            femu_test_opal_gkey_get, NULL, NULL, NULL);
        object_property_add_bool(obj, "x-opal-power-cycle", NULL,
                                 femu_test_opal_power_cycle_set);
        object_property_add_str(obj, "x-oc12-trace", femu_test_oc12_trace,
                                NULL);
        object_property_add_bool(obj, "x-fuzz", femu_test_fuzz_get,
                                 femu_test_fuzz_set);
        object_property_add_bool(obj, "x-fuzz-control",
                                 femu_test_fuzz_control_get,
                                 femu_test_fuzz_control_set);
    }
}

/*
 * x-fuzz-control: each input starts with an enabled controller and an
 * 8-entry admin queue pair, so an input needs only a submission queue
 * entry and a doorbell write to reach the plant in nvme_admin_cmd().
 * Without this, most inputs that the fuzzer kept had lost the enable
 * writes. gen-generic-seeds.py uses the same addresses.
 *
 * A reset only marks the enable as pending. It runs when the fuzzer sets
 * bus mastering at the start of the next input. The queues then map
 * guest RAM, not a bounce buffer, and the fuzzer has removed the DMA
 * patterns of the last input, so the map fills nothing in.
 */
static void femu_fuzz_control_enable(FemuCtrl *n)
{
    nvme_write_bar(n, 0x24, 0x00070007, 4);
    nvme_write_bar(n, 0x28, 0x200000, 8);
    nvme_write_bar(n, 0x30, 0x201000, 8);
    nvme_write_bar(n, 0x14, 0x00460001, 4);
}

static uint32_t femu_pci_read_config(PCIDevice *dev, uint32_t addr, int len)
{
    uint32_t val;

    if (femu_spdm_read_config(FEMU(dev), addr, len, &val)) {
        return val;
    }
    return pci_default_read_config(dev, addr, len);
}

static void femu_pci_write_config(PCIDevice *dev, uint32_t addr,
                                  uint32_t val, int len)
{
    FemuCtrl *n = FEMU(dev);

    femu_spdm_write_config(n, addr, val, len);
    pci_default_write_config(dev, addr, val, len);
    nvme_irqfd_config_written(FEMU(dev), addr, len);
    /* AER keeps its first-error pointer and header log with the status */
    if (pcie_find_capability(dev, PCI_EXT_CAP_ID_ERR)) {
        pcie_aer_write_config(dev, addr, val, len);
    }
    /* a no-op unless pcie_cap_flr_init() made the FLR bit writable */
    pcie_cap_flr_write_config(dev, addr, val, len);
    if (unlikely(n->fuzz_control_pending) &&
        (pci_get_word(dev->config + PCI_COMMAND) & PCI_COMMAND_MASTER)) {
        n->fuzz_control_pending = false;
        femu_fuzz_control_enable(n);
    }
}

/*
 * A Function Level Reset (OCP 2.7 PCI-6) or a system reset, with ocp,
 * power_limit or x-fuzz: a Controller Level Reset, then the registers the
 * host programs back to their reset values. A saveable feature such as
 * Power Limit (23h) takes its saved value then. Otherwise the controller
 * keeps its state, as it always has. x-fuzz also clears the CMB and the
 * guest memory the controller touched, so each input of the generic fuzzer
 * starts from the same controller and queue memory.
 */
static void femu_pci_reset(DeviceState *dev)
{
    FemuCtrl *n = FEMU(dev);
    bool enabled = NVME_CC_EN(n->bar.cc);

    /* a PCI function reset ends the SPDM sessions, whatever ocp is */
    femu_spdm_reset(n);
    if (!n->sriov_is_vf && n->sriov_max_vfs) {
        pcie_sriov_pf_reset(&n->parent_obj);
    }
    if (n->sriov_is_vf && n->sriov_pf) {
        n->sriov_pf->sriov_vf_flr_resets++;
    }
    if (!n->ocp && !n->power_limit && !n->test_fuzz && !n->sriov_is_vf) {
        /*
         * The controller keeps its state, but a start under way ends: its
         * queued admin commands would post into memory the host took back.
         */
        if (n->starting) {
            nvme_write_bar(n, 0x14, n->bar.cc & ~1u, 4);
            femu_hmb_off(n);
            femu_shut_clear(n);
            femu_mi_note(n);
        } else {
            bool resume = nvme_pause_pollers(n);

            /* the host's memory is its own again after any reset */
            femu_hmb_off(n);
            /* a device reset ends a shutdown, whatever EN and ocp are */
            femu_shut_clear(n);
            nvme_resume_pollers(n, resume);
            femu_mi_note(n);
            /* the NVMe-MI responder resets with the function (Figure 97) */
            femu_mi_ctrl_reset(n, false);
        }
        return;
    }
    if (enabled) {
        /* the CC write pauses pollers, clears CC and resets NVMe-MI */
        nvme_write_bar(n, 0x14, 0, 4);
    }
    n->bar.cc = 0;
    /* the host's memory is its own again after any reset */
    femu_hmb_off(n);
    /* a device reset ends a shutdown, whatever EN and ocp are */
    femu_shut_clear(n);
    n->bar.csts = 0;
    if (!enabled) {
        /* A failed shutdown can leave CFS set with EN clear. */
        femu_mi_note(n);
        femu_mi_ctrl_reset(n, false);
    }
    n->bar.aqa = 0;
    n->bar.asq = 0;
    n->bar.acq = 0;
    n->bar.intms = 0;
    n->bar.intmc = 0;
    if (n->test_fuzz) {
        if (n->cmbuf) {
            memset(n->cmbuf, 0, NVME_CMBSZ_GETSIZE(n->bar.cmbsz));
        }
        femu_fuzz_clear(n);
        n->fuzz_control_pending = n->fuzz_control_buf != NULL;
    }
}

static void femu_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);
    PCIDeviceClass *pc = PCI_DEVICE_CLASS(oc);

    pc->realize = femu_realize;
    pc->exit = femu_exit;
    device_class_set_parent_realize(dc, femu_qdev_realize,
                                    &femu_parent_realize);
    pc->config_read = femu_pci_read_config;
    pc->config_write = femu_pci_write_config;
    pc->class_id = PCI_CLASS_STORAGE_EXPRESS;
    pc->vendor_id = PCI_VENDOR_ID_INTEL;
    pc->device_id = 0x5845;
    pc->revision = 2;

    set_bit(DEVICE_CATEGORY_STORAGE, dc->categories);
    dc->desc = "FEMU Non-Volatile Memory Express";
    device_class_set_props(dc, femu_props);
    femu_ctrl_describe_props(oc);
    dc->vmsd = &femu_vmstate;
    device_class_set_legacy_reset(dc, femu_pci_reset);
}

static const TypeInfo femu_info = {
    .name          = "femu",
    .parent        = TYPE_PCI_DEVICE,
    .instance_size = sizeof(FemuCtrl),
    .class_init    = femu_class_init,
    .instance_init = femu_instance_init,
    .instance_finalize = femu_instance_finalize,
    .interfaces = (InterfaceInfo[]) {
        { INTERFACE_PCIE_DEVICE },
        { }
    },
};

static void femu_register_types(void)
{
    type_register_static(&nvme_subsys_info);
    type_register_static(&femu_info);
}

type_init(femu_register_types)
