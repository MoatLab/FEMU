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

/* femu_vmstate is defined in femu-migrate.c */

/* Faults and transient queue states cannot be requested by an NVMe host. */
void femu_test_namespace(Object *obj, const char *value, Error **errp)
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
char *femu_test_rain_check(Object *obj, Error **errp)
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

void femu_test_ftl_hold_get(Object *obj, Visitor *v, const char *name,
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
void femu_test_ftl_hold_set(Object *obj, Visitor *v, const char *name,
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
void femu_test_rain_fail(Object *obj, const char *value, Error **errp)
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
char *femu_test_durable_check(Object *obj, Error **errp)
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
char *femu_test_flush_check(Object *obj, Error **errp)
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
char *femu_test_gc_order(Object *obj, Error **errp)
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
char *femu_test_gc_fw(Object *obj, Error **errp)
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
char *femu_test_gc_lines(Object *obj, Error **errp)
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
char *femu_test_gc_clock(Object *obj, Error **errp)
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
void femu_test_ftl_probe_set(Object *obj, const char *value,
                                    Error **errp)
{
    uint64_t lpn;

    if (qemu_strtou64(value, NULL, 0, &lpn)) {
        error_setg(errp, "x-ftl-probe takes an LPN");
        return;
    }
    FEMU(obj)->test_probe_lpn = lpn;
}

char *femu_test_ftl_probe_get(Object *obj, Error **errp)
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
 * The FTL's mapping of one namespace against its media: mapped, lost and
 * orphan pages, then valid translation pages, broken TP rules, TP moves by
 * collection and pending TPs. See ssd_check_mapping.
 */
static char *ftl_check_ns(NvmeNamespace *ns)
{
    uint64_t mapped;
    uint64_t lost;
    uint64_t orphans;
    uint64_t tp_pages;
    uint64_t tp_bad;
    uint64_t moves;
    uint64_t pending;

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
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                           " %" PRIu64 " %" PRIu64 " %" PRIu64, mapped, lost,
                           orphans, tp_pages, tp_bad, moves, pending);
}

char *femu_test_ftl_check(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    NvmeNamespace *ns = nvme_ns(n, 1);
    char *report;
    bool resume;

    if (!ns || !(NS_BBSSD(ns) || NS_CSD(ns)) || !ns->ssd) {
        error_setg(errp, "FTL check requires a bbssd or CSD namespace 1");
        return NULL;
    }
    resume = nvme_pause_pollers(n);
    report = ftl_check_ns(ns);
    nvme_resume_pollers(n, resume);
    return report;
}

/* Prefix each report with its NSID, sampling all FTLs under one pause. */
char *femu_test_ftl_check_all(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    GString *rows = g_string_new(NULL);
    bool resume = nvme_pause_pollers(n);

    for (uint32_t id = 1; id <= n->namespace_limit; id++) {
        NvmeNamespace *ns = nvme_ns(n, id);

        if (ns && (NS_BBSSD(ns) || NS_CSD(ns)) && ns->ssd) {
            g_autofree char *report = ftl_check_ns(ns);

            g_string_append_printf(rows, "%u %s\n", id, report);
        }
    }
    nvme_resume_pollers(n, resume);
    return g_string_free(rows, false);
}

/*
 * The pSLC tier of namespace 1: its pool, counters and broken tier rules
 * (see ssd_tier_report). Empty with the tier off.
 */
char *femu_test_tier_check(Object *obj, Error **errp)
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
char *femu_test_fdp_check(Object *obj, Error **errp)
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
char *femu_test_fdp_slc(Object *obj, Error **errp)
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
char *femu_test_fdp_ns_mapped(Object *obj, Error **errp)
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
char *femu_test_ftl_trace(Object *obj, Error **errp)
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
                          ssd->media_ops[NAND_MEDIA_READ] +
                          ssd_inline_reads(ssd),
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
char *femu_test_ftl_state(Object *obj, Error **errp)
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

char *femu_test_gc_frontier(Object *obj, Error **errp)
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
char *femu_test_gc_idle(Object *obj, Error **errp)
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
char *femu_test_maint_idle(Object *obj, Error **errp)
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

bool femu_test_gc_idle_hold_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);

    return n->gc_idle && n->ssd && n->ssd->gc_idle_hold;
}

/* qtest only: true stops idle steps on the FTL thread; kicks still run */
void femu_test_gc_idle_hold_set(Object *obj, bool on, Error **errp)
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
char *femu_test_rber_get(Object *obj, Error **errp)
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

void femu_test_rber_set(Object *obj, const char *value, Error **errp)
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
void femu_test_gc_idle_latch(Object *obj, Visitor *v, const char *name,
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
char *femu_test_gc_idle_order(Object *obj, Error **errp)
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
char *femu_test_gc_idle_kick(Object *obj, Error **errp)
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
char *femu_test_pause_stats(Object *obj, Error **errp)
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
void femu_die_slow_set(Object *obj, const char *value, Error **errp)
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
char *femu_die_slow_get(Object *obj, Error **errp)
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
void femu_test_fetch_hold_set(Object *obj, bool value, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    bool resume = nvme_pause_pollers(n);

    qatomic_set(&n->test_fetch_hold, value);
    nvme_resume_pollers(n, resume);
}

bool femu_test_fetch_hold_get(Object *obj, Error **errp)
{
    return qatomic_read(&FEMU(obj)->test_fetch_hold);
}

/* the requests that wait for their CQE (femu_cancel_cpl_count()) */
void femu_test_cpl_count_get(Object *obj, Visitor *v, const char *name,
                                    void *opaque, Error **errp)
{
    uint32_t value = femu_cancel_cpl_count(FEMU(obj));

    visit_type_uint32(v, name, &value, errp);
}

char *femu_test_mig_stage_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);

    if (!n->mig_loads) {
        return g_strdup("-1 -1 -1");
    }
    return g_strdup_printf("%" PRId64 " %" PRId64 " %" PRId64,
                           n->test_mig_allocated, n->test_mig_cached,
                           n->test_mig_restored_cached);
}

char *femu_test_mig_stats_get(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);

    return g_strdup_printf("%u %" PRIu64 " %" PRIu64 " %" PRIu64
                           " %" PRIu64 " %" PRIu64,
                           n->migratable ? 1u : 0u, n->mig_hdr.epoch,
                           n->mig_saves, n->mig_loads,
                           n->mig_last_ftl_bytes, n->mig_last_data_bytes);
}

char *femu_test_sriov_stats_get(Object *obj, Error **errp)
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

char *femu_test_fdp_interference_get(Object *obj, Error **errp)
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

char *femu_test_pass2_stats_get(Object *obj, Error **errp)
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

char *femu_test_rber_research_get(Object *obj, Error **errp)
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

char *femu_test_comp_stats_get(Object *obj, Error **errp)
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

char *femu_test_power_broker_get(Object *obj, Error **errp)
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

char *femu_test_poll_stats_get(Object *obj, Error **errp)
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

bool femu_test_poll_arm_hold_get(Object *obj, Error **errp)
{
    return qatomic_read(&FEMU(obj)->test_poll_arm_hold);
}

void femu_test_poll_arm_hold_set(Object *obj, bool val, Error **errp)
{
    FemuCtrl *n = FEMU(obj);

    qatomic_set(&n->test_poll_arm_hold, val);
    if (val) {
        /* A parked poller cannot observe the hook until it wakes. */
        nvme_wake_all_pollers(n, false);
    }
}

void femu_replay_clock_set(Object *obj, bool value, Error **errp)
{
    if (DEVICE(obj)->realized) {
        error_setg(errp, "set x-replay-clock before realize");
        return;
    }
    FEMU(obj)->replay_clock = value;
}

void femu_replay_queued_set(Object *obj, bool value, Error **errp)
{
    if (DEVICE(obj)->realized) {
        error_setg(errp, "set x-replay-queued before realize");
        return;
    }
    FEMU(obj)->replay_queued = value;
}

/* The driver waits for each booking before ringing another doorbell. */
char *femu_replay_booking(Object *obj, Error **errp)
{
    FemuCtrl *n = FEMU(obj);
    uint64_t seq = qatomic_load_acquire(&n->replay_booked);

    return g_strdup_printf("%" PRIu64 " %" PRId64, seq,
                           qatomic_read(&n->replay_deadline));
}

void femu_test_oc12_clock(Object *obj, bool value, Error **errp)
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
char *femu_test_oc12_trace(Object *obj, Error **errp)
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
void femu_simulate_power_loss(Object *obj, bool value, Error **errp)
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
void femu_test_copy_hold_get(Object *obj, Visitor *v, const char *name,
                                    void *opaque, Error **errp)
{
    uint32_t value = qatomic_load_acquire(&FEMU(obj)->test_copy_hold);

    visit_type_uint32(v, name, &value, errp);
}

void femu_test_copy_hold_set(Object *obj, Visitor *v, const char *name,
                                    void *opaque, Error **errp)
{
    uint32_t value;

    if (visit_type_uint32(v, name, &value, errp)) {
        qatomic_store_release(&FEMU(obj)->test_copy_hold, value);
    }
}

void femu_test_copy_held_get(Object *obj, Visitor *v, const char *name,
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

void femu_test_add_u32(Object *obj, const char *name, uint32_t *field,
                              bool writable)
{
    object_property_add(obj, name, "uint32", femu_test_u32_get,
                        writable ? femu_test_u32_set : NULL, NULL, field);
}

/* bytes of the data backend; 0 when the device has none */
void femu_test_backend_size_get(Object *obj, Visitor *v,
                                       const char *name, void *opaque,
                                       Error **errp)
{
    SsdDramBackend *b = FEMU(obj)->mbe;
    uint64_t value = b ? b->size : 0;

    visit_type_uint64(v, name, &value, errp);
}

/* lock takes in the memory backend that had to wait for another access */
void femu_test_range_waits_get(Object *obj, Visitor *v,
                                      const char *name, void *opaque,
                                      Error **errp)
{
    SsdDramBackend *b = FEMU(obj)->mbe;
    uint64_t value = b ? qatomic_read(&b->range_waits) : 0;

    visit_type_uint64(v, name, &value, errp);
}

/* the fused pairs staged and not yet run or dropped */
void femu_test_fused_inflight_get(Object *obj, Visitor *v,
                                         const char *name, void *opaque,
                                         Error **errp)
{
    uint32_t value = qatomic_read(&FEMU(obj)->fused_inflight);

    visit_type_uint32(v, name, &value, errp);
}

/* the committed key number of the Global range; 0 without x-opal */
void femu_test_opal_gkey_get(Object *obj, Visitor *v,
                                    const char *name, void *opaque,
                                    Error **errp)
{
    FemuOpal *o = FEMU(obj)->opal_tper;
    uint64_t value = o ? femu_opal_key(o, 0) : 0;

    visit_type_uint64(v, name, &value, errp);
}

/* x-opal-power-cycle: writing true runs a TCG power cycle of the TPer */
void femu_test_opal_power_cycle_set(Object *obj, bool value,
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
bool femu_test_fuzz_get(Object *obj, Error **errp)
{
    return FEMU(obj)->test_fuzz;
}

void femu_test_fuzz_set(Object *obj, bool value, Error **errp)
{
    if (DEVICE(obj)->realized) {
        error_setg(errp, "x-fuzz can only be set before realize");
        return;
    }
    FEMU(obj)->test_fuzz = value;
}

/* x-fuzz-control: plant the heap overflow that the fuzzer control finds */
bool femu_test_fuzz_control_get(Object *obj, Error **errp)
{
    return FEMU(obj)->fuzz_control_buf != NULL;
}

void femu_test_fuzz_control_set(Object *obj, bool value, Error **errp)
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
bool femu_test_tp_hold_get(Object *obj, Error **errp)
{
    return FEMU(obj)->test_tp_hold;
}

void femu_test_tp_hold_set(Object *obj, bool value, Error **errp)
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
void femu_test_eol_enter(Object *obj, bool value, Error **errp)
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
void femu_test_telemetry_trigger(Object *obj, bool value, Error **errp)
{
    if (value) {
        qatomic_or(&FEMU(obj)->tel_req, FEMU_TEL_TEST);
        qemu_bh_schedule(FEMU(obj)->aer_bh);
    }
}

/* what realize allocates outside the device's own teardown */
void femu_instance_finalize(Object *obj)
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

bool femu_test_save_hold_get(Object *obj, Error **errp)
{
    return FEMU(obj)->save_hold;
}

void femu_test_save_hold_set(Object *obj, bool v, Error **errp)
{
    femu_save_hold_set(FEMU(obj), v);
}

void femu_grant_get(Object *obj, Visitor *v, const char *name,
                           void *opaque, Error **errp)
{
    uint32_t value = qatomic_read(&FEMU(obj)->grant_bytes);

    visit_type_uint32(v, name, &value, errp);
}

void femu_grant_set(Object *obj, Visitor *v, const char *name,
                           void *opaque, Error **errp)
{
    uint32_t value;

    if (visit_type_uint32(v, name, &value, errp)) {
        qatomic_set(&FEMU(obj)->grant_bytes, value);
    }
}
