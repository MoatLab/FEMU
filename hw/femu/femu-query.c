/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * query-femu: report a controller's FTL state over QMP.
 *
 * The FTL thread owns the bbssd state and holds no lock over it, so the
 * command does not read it from the main thread. It posts a request to the
 * controller, and the FTL thread copies the state into buffers the command
 * sized beforehand, between two requests. The command waits in a coroutine,
 * so the main loop keeps running, and builds the reply from the copy.
 *
 * Zone state belongs to no single thread: the pollers change it under the
 * namespace's zone lock. The command copies it on the main loop under that
 * lock instead.
 */
#include "qemu/osdep.h"
#include "qemu/atomic.h"
#include "qemu/coroutine.h"
#include "qemu/timer.h"
#include "qapi/error.h"
#include "qapi/qapi-commands-femu.h"
#include "qom/object.h"
#include "nvme.h"
#include "nand/nand-profile.h"
#include "bbssd/ftl-qemu.h"
#include "kvssd/kvssd.h"
#include "femu-query.h"
#include "femu-writes.h"
#include "femu-plugin-loader.h"

/* How long the FTL thread may take to pick a request up. */
#define FEMU_QUERY_TIMEOUT_NS   (5 * NANOSECONDS_PER_SECOND)

/* Realize refuses a femu_mode past FEMU_KVSSD_MODE. */
static FemuMode femu_query_mode(uint8_t mode)
{
    switch (mode) {
    case FEMU_OCSSD_MODE:
        return FEMU_MODE_OCSSD;
    case FEMU_BBSSD_MODE:
        return FEMU_MODE_BBSSD;
    case FEMU_NOSSD_MODE:
        return FEMU_MODE_NOSSD;
    case FEMU_ZNSSD_MODE:
        return FEMU_MODE_ZNSSD;
    case FEMU_CSD_MODE:
        return FEMU_MODE_CSD;
    case FEMU_KVSSD_MODE:
        return FEMU_MODE_KVSSD;
    default:
        g_assert_not_reached();
    }
}

/* A namespace the FTL thread copies. */
static bool femu_query_supported(NvmeNamespace *ns)
{
    return NS_BBSSD(ns) && ns->ssd && !ns->ssd_borrowed;
}

/* A namespace the main loop copies under its zone lock. */
static bool femu_query_zoned(NvmeNamespace *ns)
{
    return NS_ZNSSD(ns) && ns->zns && ns->zone_array;
}

void femu_query_service(FemuCtrl *n, FemuQueryReq *req)
{
    bool shared = nvme_ns_shared(n);

    if (shared) {
        qemu_mutex_lock(&n->subsys->ns_lock);
    }
    for (uint32_t i = 0; i < req->nr_ns; i++) {
        FemuQueryNs *q = &req->ns[i];
        NvmeNamespace *ns = nvme_ns(n, q->nsid);

        /* The namespace may have been replaced since the request was made. */
        if (!ns || ns->creation_generation != q->generation ||
            !femu_query_supported(ns)) {
            q->status = -ENOENT;
            continue;
        }
        ssd_query_collect(ns->ssd, q);
        if (ns->nr_ssd_shards > 1) {
            for (uint32_t sh = 1; sh < ns->nr_ssd_shards; sh++) {
                FemuQueryNs sq = { .nsid = q->nsid,
                                   .generation = q->generation };

                if (!ns->ssd_shards[sh]) {
                    q->status = -ENOENT;
                    break;
                }
                ssd_query_collect(ns->ssd_shards[sh], &sq);
                q->cap_raw_bytes += sq.cap_raw_bytes;
                q->cap_meta_bytes += sq.cap_meta_bytes;
                q->cap_retired_bytes += sq.cap_retired_bytes;
                q->cap_pslc_bytes += sq.cap_pslc_bytes;
                q->cap_parity_bytes += sq.cap_parity_bytes;
                q->reserve_lines += sq.reserve_lines;
                q->tt_lines += sq.tt_lines;
                q->tt_secs += sq.tt_secs;
                q->tt_pgs += sq.tt_pgs;
                q->tt_blks += sq.tt_blks;
                q->host_pages += sq.host_pages;
                q->nand_pages += sq.nand_pages;
                q->gc_pages += sq.gc_pages;
                q->pad_pages += sq.pad_pages;
                q->bus_pages += sq.bus_pages;
                q->parity_pages += sq.parity_pages;
                q->degraded_reads += sq.degraded_reads;
                q->map_pages += sq.map_pages;
                q->map_reads += sq.map_reads;
                q->erases += sq.erases;
                q->idle_reclaims += sq.idle_reclaims;
                q->idle_refreshes += sq.idle_refreshes;
                q->gc_fw_pages += sq.gc_fw_pages;
                q->gc_fw_ns += sq.gc_fw_ns;
                q->buffer_bg_pages += sq.buffer_bg_pages;
                q->free_lines += sq.free_lines;
                q->victim_lines += sq.victim_lines;
                q->full_lines += sq.full_lines;
                q->retired_lines += sq.retired_lines;
                q->spare_lines += sq.spare_lines;
            }
            /* Report the complete array, but each GC line spans one shard. */
            q->nchs = n->bb_params.nchs;
            q->luns_per_ch = n->bb_params.luns_per_ch;
        }
        if (q->has_cap) {
            /* Host bytes already cover the whole namespace. */
            uint64_t used = q->cap_host_bytes + q->cap_parity_bytes +
                            q->cap_meta_bytes + q->cap_retired_bytes;

            q->cap_reserved_bytes = q->cap_raw_bytes > used ?
                                    q->cap_raw_bytes - used : 0;
        }
        if (!q->status && (q->lines || q->blocks)) {
            ssd_query_windows(ns, q);
        }
    }
    if (shared) {
        qemu_mutex_unlock(&n->subsys->ns_lock);
    }
    qatomic_store_release(&req->done, true);
}

void femu_query_cancel(FemuQueryReq *req)
{
    req->status = -ENODEV;
    qatomic_store_release(&req->done, true);
}

static FemuCtrl *femu_query_find(const char *path, Error **errp)
{
    bool ambiguous = false;
    Object *obj;

    if (path) {
        obj = object_resolve_path_type(path, TYPE_NVME, NULL);
        if (!obj) {
            error_setg(errp, "'%s' is not a femu device", path);
            return NULL;
        }
    } else {
        obj = object_resolve_path_type("", TYPE_NVME, &ambiguous);
        if (ambiguous) {
            error_setg(errp, "more than one femu device; give a path");
            return NULL;
        }
        if (!obj) {
            error_setg(errp, "no femu device");
            return NULL;
        }
    }
    if (!DEVICE(obj)->realized) {
        error_setg(errp, "femu device is not realized");
        return NULL;
    }

    return FEMU(obj);
}

/*
 * One selected namespace: which copy holds it, its mode, and its media
 * timing. A csd, kvssd or ocssd namespace has the media timing only.
 */
typedef struct FemuQuerySel {
    FemuMode mode;
    bool zoned;
    bool media_only;
    uint32_t nsid;
    uint32_t idx;               /* into req->ns, or into the zoned copies */
    int onfi_mode;              /* -1 without the ONFI profile */
    int onfi_col;               /* address cycles of the profile */
    int onfi_row;
    NandMediaPhases media;
    /* the controller's NAND profile, or NULL; copies, as for slow_luns */
    char *profile_name;
    char *profile_file;
    NandProfile *profile;       /* a copy of the parsed profile, or NULL */
    /* die_slow: the slow LUNs, copied while the controller is held */
    FemuSlowLunList *slow_luns;
    bool has_lsm;               /* a kvssd namespace with kv_index=lsm */
    FemuKvLsmSnap lsm;
    bool has_pack;              /* a kvssd namespace with kv_pack=on */
    FemuKvPackSnap pack;
} FemuQuerySel;

/*
 * The media layer of a namespace, or NULL. Realize builds it. Later only
 * admin commands change it (delay emulation, OCSSD timing). They run
 * under the BQL, as this command does, so the copy here needs no request
 * to the FTL thread.
 */
static const NandMedia *femu_query_media(FemuCtrl *n, NvmeNamespace *ns,
                                         FemuQuerySel *sel)
{
    sel->onfi_mode = -1;
    sel->onfi_col = 0;
    sel->onfi_row = 0;
    if ((NS_BBSSD(ns) || NS_CSD(ns) || NS_KVSSD(ns)) && ns->ssd &&
        !ns->ssd_borrowed) {
        sel->onfi_mode = ns->ssd->sp.onfi_mode;
        if (sel->onfi_mode >= 0) {
            sel->onfi_col = ns->ssd->sp.onfi_col_cycles;
            sel->onfi_row = ns->ssd->sp.onfi_row_cycles;
        }
        return &ns->ssd->media;
    }
    if (femu_query_zoned(ns)) {
        return zns_query_media(ns);
    }
    if (NS_OCSSD(ns)) {
        return oc_query_media(n);
    }
    return NULL;
}

/* The LUNs whose die_slow factor is not 100, in channel then LUN order. */
static void femu_query_slow_luns(const NandMedia *media, FemuQuerySel *sel)
{
    FemuSlowLunList **tail = &sel->slow_luns;

    for (uint32_t ch = 0; media->lun_pct && ch < media->cfg.nchs; ch++) {
        for (uint32_t lun = 0; lun < media->cfg.luns_per_ch; lun++) {
            uint32_t pct = qatomic_read(&media->lun_pct[ch *
                                        media->cfg.luns_per_ch + lun]);
            FemuSlowLun *sl;

            if (pct == 100) {
                continue;
            }
            sl = g_new0(FemuSlowLun, 1);
            sl->channel = ch;
            sl->lun = lun;
            sl->percent = pct;
            QAPI_LIST_APPEND(tail, sl);
        }
    }
}

/* Check one namespace and size the buffers of its copy. */
static bool femu_query_prepare(FemuCtrl *n, NvmeNamespace *ns,
                               FemuQueryKind kind, uint32_t offset,
                               uint32_t limit, FemuQueryReq *req,
                               FemuQueryZoned *zoned, uint32_t *nr_zoned,
                               FemuQuerySel *sel, Error **errp)
{
    const NandMedia *media = femu_query_media(n, ns, sel);

    sel->mode = femu_query_mode(ns->femu_mode);
    sel->nsid = ns->id;
    if (media) {
        nand_media_phases(media, &sel->media);
        sel->profile_name = g_strdup(n->nand_profile_name);
        sel->profile_file = g_strdup(n->nand_profile);
        if (n->nand_profile_data) {
            sel->profile = g_memdup2(n->nand_profile_data,
                                     sizeof(*n->nand_profile_data));
        }
        femu_query_slow_luns(media, sel);
    }

    if (media && (NS_CSD(ns) || NS_KVSSD(ns) || NS_OCSSD(ns))) {
        if (kind != FEMU_QUERY_KIND_SUMMARY) {
            error_setg(errp, "namespace %u: kind '%s' does not apply to %s "
                       "namespaces", ns->id, FemuQueryKind_str(kind),
                       FemuMode_str(sel->mode));
            return false;
        }
        sel->media_only = true;
        if (NS_KVSSD(ns) && ns->ext_ops.state) {
            sel->has_lsm = kvssd_ftl_lsm_snap(ns->ext_ops.state, &sel->lsm);
            sel->has_pack = kvssd_ftl_pack_snap(ns->ext_ops.state,
                                                &sel->pack);
        }
        return true;
    }

    if (femu_query_zoned(ns)) {
        FemuQueryZoned *q = &zoned[*nr_zoned];

        if (kind == FEMU_QUERY_KIND_LINES ||
            kind == FEMU_QUERY_KIND_RECLAIM_UNITS ||
            kind == FEMU_QUERY_KIND_BLOCKS ||
            kind == FEMU_QUERY_KIND_DIES) {
            error_setg(errp, "namespace %u: kind '%s' applies only to "
                       "bbssd namespaces", ns->id, FemuQueryKind_str(kind));
            return false;
        }
        q->nsid = ns->id;
        q->generation = ns->creation_generation;
        if (kind == FEMU_QUERY_KIND_ZONES) {
            if (offset >= ns->num_zones) {
                error_setg(errp, "namespace %u: offset %u is past its last "
                           "zone (%u zones)", ns->id, offset, ns->num_zones);
                return false;
            }
            q->offset = offset;
            q->max_zones = limit;
            q->zones = g_new0(FemuQueryZone, limit);
        }
        sel->zoned = true;
        sel->idx = (*nr_zoned)++;
        return true;
    }

    if (!femu_query_supported(ns)) {
        const char *what = FemuMode_str(sel->mode);

        if (NS_BBSSD(ns) && ns->ssd_borrowed) {
            what = "CXL-backed";
        }
        error_setg(errp, "namespace %u: query-femu does not support %s "
                   "namespaces yet", ns->id, what);
        return false;
    }
    if (kind == FEMU_QUERY_KIND_ZONES) {
        error_setg(errp, "namespace %u: kind 'zones' applies only to "
                   "znssd namespaces", ns->id);
        return false;
    }

    if (kind == FEMU_QUERY_KIND_LINES && ns->ssd->fdp_enabled) {
        error_setg(errp, "namespace %u: kind 'lines' does not apply with "
                   "flexible data placement; use 'reclaim-units'", ns->id);
        return false;
    }
    if (kind == FEMU_QUERY_KIND_RECLAIM_UNITS && !ns->ssd->fdp_enabled) {
        error_setg(errp, "namespace %u: kind 'reclaim-units' applies only "
                   "with flexible data placement", ns->id);
        return false;
    }

    {
        FemuQueryNs *q = &req->ns[req->nr_ns];

        q->nsid = ns->id;
        q->generation = ns->creation_generation;
        for (uint32_t k = 1; k <= n->namespace_limit; k++) {
            NvmeNamespace *peer = nvme_ns(n, k);

            if (peer && peer->ssd == ns->ssd) {
                q->cap_host_bytes += peer->size;
            }
        }
        if (kind == FEMU_QUERY_KIND_BLOCKS) {
            struct ssdparams *spp = &ns->ssd->sp;
            uint32_t total = spp->nchs * spp->luns_per_ch * spp->pls_per_lun *
                             spp->blks_per_pl * MAX(1U, ns->nr_ssd_shards);

            if (offset >= total) {
                error_setg(errp, "namespace %u: offset %u is past its last "
                           "block (%u blocks)", ns->id, offset, total);
                return false;
            }
            q->offset = offset;
            q->max_blocks = limit;
            q->blocks = g_new0(FemuQueryBlock, limit);
        }
        if (kind == FEMU_QUERY_KIND_DIES) {
            struct ssdparams *spp = &ns->ssd->sp;
            uint32_t total = spp->nchs * spp->luns_per_ch;

            if (!ns->ssd->media.die_stat) {
                error_setg(errp, "namespace %u: kind 'dies' needs "
                           "die_stats=on", ns->id);
                return false;
            }
            if (offset >= total) {
                error_setg(errp, "namespace %u: offset %u is past its last "
                           "LUN (%u LUNs)", ns->id, offset, total);
                return false;
            }
            q->offset = offset;
            q->max_dies = limit;
            q->dies = g_new0(NandDieStat, limit);
        }
        if (ns->ctrl && ns->ctrl->shared_ftl) {
            q->shared_nsid = ssd_owner_nsid(ns->ssd);
        }
        if (ns->ssd->fdp_enabled) {
            struct ssd *ssd = ns->ssd;
            uint32_t total = ssd->rg ? ssd->nrg * ssd->rg[0].tt_nru : 0;

            q->nr_ruhs = ssd->nruhs;
            q->ruhs = g_new0(FemuQueryRuh, MAX(q->nr_ruhs, 1));
            q->nrg = ssd->nrg;
            q->rgs = g_new0(FemuQueryRg, MAX(q->nrg, 1));
            /* fixed at realize: FDP refuses namespace management */
            q->nr_phs = ns->fdp.nphs;
            q->phs = g_memdup2(ns->fdp.phs, ns->fdp.nphs * sizeof(uint16_t));
            q->ftl_nsid = ssd_owner_nsid(ssd);
            q->ru_state_cap = total;
            q->ru_state = g_malloc0(MAX(total, 1));
            if (kind == FEMU_QUERY_KIND_RECLAIM_UNITS) {
                if (offset >= total) {
                    error_setg(errp, "namespace %u: offset %u is past its "
                               "last reclaim unit (%u units)", ns->id, offset,
                               total);
                    goto fail;
                }
                q->offset = offset;
                q->max_rus = limit;
                q->rus = g_new0(FemuQueryRu, limit);
            }
        } else if (kind == FEMU_QUERY_KIND_LINES) {
            uint32_t total = ns->ssd->lm.tt_lines * MAX(1U, ns->nr_ssd_shards);

            if (offset >= total) {
                error_setg(errp, "namespace %u: offset %u is past its last "
                           "line (%u lines)", ns->id, offset, total);
                return false;
            }
            q->offset = offset;
            q->max_lines = limit;
            q->lines = g_new0(FemuQueryLine, limit);
            q->state_cap = ns->ssd->lm.tt_lines;
            q->state = g_malloc0(q->state_cap);
        }
    }
    sel->zoned = false;
    sel->idx = req->nr_ns++;
    return true;

fail:
    /* req->nr_ns does not count this entry yet; free its buffers here */
    g_clear_pointer(&req->ns[req->nr_ns].ruhs, g_free);
    g_clear_pointer(&req->ns[req->nr_ns].rgs, g_free);
    g_clear_pointer(&req->ns[req->nr_ns].ru_state, g_free);
    g_clear_pointer(&req->ns[req->nr_ns].phs, g_free);
    return false;
}

static void femu_query_free(FemuQueryReq *req)
{
    for (uint32_t i = 0; i < req->nr_ns; i++) {
        g_free(req->ns[i].lines);
        g_free(req->ns[i].blocks);
        g_free(req->ns[i].dies);
        g_free(req->ns[i].state);
        g_free(req->ns[i].ruhs);
        g_free(req->ns[i].rgs);
        g_free(req->ns[i].rus);
        g_free(req->ns[i].ru_state);
        g_free(req->ns[i].phs);
    }
    g_free(req->ns);
    g_free(req);
}

static void femu_query_zoned_free(FemuQueryZoned *zoned, uint32_t cap)
{
    for (uint32_t i = 0; i < cap; i++) {
        g_free(zoned[i].zones);
    }
    g_free(zoned);
}

/*
 * Post @req to the FTL thread and wait until it has been served. The thread
 * picks requests up only while the data plane runs; one that is not picked
 * up in time is taken back. Once the thread has taken it, the copy is short
 * and bounded, so the wait continues until it finishes.
 */
static void coroutine_fn femu_query_run(FemuCtrl *n, FemuQueryReq *req,
                                        Error **errp)
{
    int64_t deadline;
    int64_t pause_ns = 20 * SCALE_US;
    int64_t test_delay_ns = n->test_query_delay_ms * SCALE_MS;

    if (qatomic_cmpxchg(&n->query_req, NULL, req) != NULL) {
        error_setg(errp, "another query-femu is running on this device");
        return;
    }
    femu_wake_ftl(n, false);

    deadline = qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + FEMU_QUERY_TIMEOUT_NS;
    while (!qatomic_load_acquire(&req->done)) {
        if (qemu_clock_get_ns(QEMU_CLOCK_REALTIME) > deadline &&
            qatomic_cmpxchg(&n->query_req, req, NULL) == req) {
            error_setg(errp, "the FTL thread did not take the query; the "
                       "controller may be paused or disabled");
            return;
        }
        qemu_co_sleep_ns(QEMU_CLOCK_REALTIME, pause_ns);
        pause_ns = MIN(pause_ns * 2, SCALE_MS);
    }
    if (req->status == -ENODEV) {
        error_setg(errp, "the femu device was removed during the query");
    }
    /* qtest: widen the window between the copy and the reply */
    if (test_delay_ns) {
        qemu_co_sleep_ns(QEMU_CLOCK_REALTIME, test_delay_ns);
    }
}

/*
 * Copy each zoned namespace under its zone lock. A poller can hold the lock
 * for a whole Report Zones transfer, so the main loop only tries it, and
 * sleeps between tries. The device or a namespace may go away during a
 * sleep; look both up again after each one.
 */
static void coroutine_fn femu_query_zoned_run(FemuCtrl *n,
                                              FemuQueryZoned *zoned,
                                              uint32_t nr_zoned, Error **errp)
{
    int64_t deadline = qemu_clock_get_ns(QEMU_CLOCK_REALTIME) +
                       FEMU_QUERY_TIMEOUT_NS;

    for (uint32_t i = 0; i < nr_zoned; i++) {
        FemuQueryZoned *q = &zoned[i];
        int64_t pause_ns = 20 * SCALE_US;
        bool slept = false;

        for (;;) {
            NvmeNamespace *ns;

            if (slept && qemu_clock_get_ns(QEMU_CLOCK_REALTIME) > deadline) {
                error_setg(errp, "namespace %u: the zone lock stayed busy",
                           q->nsid);
                return;
            }
            if (!DEVICE(n)->realized) {
                error_setg(errp, "the femu device was removed during the "
                           "query");
                return;
            }
            ns = nvme_ns(n, q->nsid);
            if (!ns || ns->creation_generation != q->generation ||
                !femu_query_zoned(ns)) {
                error_setg(errp, "namespace %u changed during the query",
                           q->nsid);
                return;
            }
            if (zns_query_collect(ns, q)) {
                break;
            }
            qemu_co_sleep_ns(QEMU_CLOCK_REALTIME, pause_ns);
            pause_ns = MIN(pause_ns * 2, SCALE_MS);
            slept = true;
        }
    }
}

static FemuFdpInfo *femu_query_fdp_info(FemuQueryNs *q)
{
    FemuFdpInfo *fdp = g_new0(FemuFdpInfo, 1);
    FemuReclaimUnitCounts *cnt = g_new0(FemuReclaimUnitCounts, 1);
    FemuRuHandleInfoList **htail = &fdp->handles;
    FemuReclaimGroupInfoList **gtail = &fdp->groups;
    uint16List **ptail = &fdp->placement_handles;

    fdp->reclaim_groups = q->nrg;
    for (uint32_t g = 0; g < q->nrg; g++) {
        FemuReclaimGroupInfo *gi = g_new0(FemuReclaimGroupInfo, 1);

        gi->id = g;
        gi->first_channel = q->rgs[g].ch0;
        gi->channels = q->rgs[g].nch;
        gi->first_lun = q->rgs[g].lun0;
        gi->luns = q->rgs[g].nlun;
        gi->free_units = q->rgs[g].free_units;
        QAPI_LIST_APPEND(gtail, gi);
    }
    fdp->units_per_group = q->rus_per_rg;
    fdp->pages_per_unit = q->pgs_per_ru;
    for (uint32_t h = 0; h < q->nr_ruhs; h++) {
        FemuRuHandleInfo *hi = g_new0(FemuRuHandleInfo, 1);

        hi->id = q->ruhs[h].id;
        hi->type = q->ruhs[h].type;
        hi->host_bytes = q->ruhs[h].host_bytes;
        hi->media_bytes = q->ruhs[h].media_bytes;
        QAPI_LIST_APPEND(htail, hi);
    }

    for (uint16_t i = 0; i < q->nr_phs; i++) {
        QAPI_LIST_APPEND(ptail, q->phs[i]);
    }
    fdp->ftl_nsid = q->ftl_nsid;

    cnt->free = q->ru_counts[FEMU_RECLAIM_UNIT_STATE_FREE];
    cnt->open = q->ru_counts[FEMU_RECLAIM_UNIT_STATE_OPEN];
    cnt->full = q->ru_counts[FEMU_RECLAIM_UNIT_STATE_FULL];
    cnt->victim = q->ru_counts[FEMU_RECLAIM_UNIT_STATE_VICTIM];
    cnt->retired = q->ru_counts[FEMU_RECLAIM_UNIT_STATE_RETIRED];
    cnt->has_reserve = q->eol_mode;
    cnt->reserve = q->ru_counts[FEMU_RECLAIM_UNIT_STATE_RESERVE];
    cnt->total = q->nrg * q->rus_per_rg;
    fdp->unit_counts = cnt;

    if (q->rus) {
        FemuReclaimUnitInfoList **tail = &fdp->reclaim_units;

        fdp->has_reclaim_units = true;
        for (uint32_t i = 0; i < q->nr_rus; i++) {
            FemuReclaimUnitInfo *ri = g_new0(FemuReclaimUnitInfo, 1);

            ri->group = q->rus[i].group;
            ri->unit = q->rus[i].unit;
            ri->has_handle = q->rus[i].has_handle;
            ri->handle = q->rus[i].handle;
            ri->state = q->rus[i].state;
            ri->vpc = q->rus[i].vpc;
            ri->ipc = q->rus[i].ipc;
            ri->erase_min = q->rus[i].erase_min;
            ri->erase_max = q->rus[i].erase_max;
            QAPI_LIST_APPEND(tail, ri);
        }
    }

    return fdp;
}

/* the record of LUN @idx (ch * luns_per_ch + lun) from its counters */
static FemuDieInfo *femu_query_die(const FemuQueryNs *q, uint32_t idx,
                                   const NandDieStat *d)
{
    FemuDieInfo *di = g_new0(FemuDieInfo, 1);

    di->channel = idx / q->luns_per_ch;
    di->lun = idx % q->luns_per_ch;
    di->ops = d->ops;
    di->waits = d->waits;
    di->wait_ns = d->wait_ns;
    di->array_ns = d->array_ns;
    if (q->die_tau_ns) {
        uint64_t base = (uint64_t)q->die_ambient_k * 1000;
        uint64_t rise = nand_die_rise_uk(d, q->die_now_ns, q->die_tau_ns);
        __uint128_t power = d->array_ns ?
            (__uint128_t)d->energy_nj * 1000000 / d->array_ns : 0;

        di->has_energy_nj = true;
        di->energy_nj = d->energy_nj;
        di->has_active_power_uw = true;
        di->active_power_uw = MIN(power, UINT64_MAX);
        di->has_temperature_mk = true;
        di->temperature_mk = base + rise / 1000;
        di->has_peak_mk = true;
        di->peak_mk = base + d->peak_uk / 1000;
    }
    return di;
}

/* the values of a profile, in the order of their lines in the file */
static FemuNandProfileValueList *
femu_query_profile_values(const NandProfile *p)
{
    FemuNandProfileValueList *list = NULL;
    FemuNandProfileValueList **tail = &list;
    int order[NAND_PROFILE_VALUES];

    for (int i = 0; i < NAND_PROFILE_VALUES; i++) {
        int j = i;

        while (j > 0 && p->val[order[j - 1]].line > p->val[i].line) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = i;
    }
    for (int i = 0; i < NAND_PROFILE_VALUES; i++) {
        const NandProfileValue *v = &p->val[order[i]];
        FemuNandProfileValue *e = g_new0(FemuNandProfileValue, 1);

        e->key = g_strdup(nand_profile_value_key(order[i]));
        e->value = nand_profile_value_text(p, order[i]);
        e->line = v->line;
        if (v->source_line) {
            e->has_source_line = true;
            e->source_line = v->source_line;
            e->source = g_strdup(v->source);
        }
        QAPI_LIST_APPEND(tail, e);
    }
    return list;
}

static FemuMediaTiming *femu_query_media_info(FemuQuerySel *sel)
{
    FemuMediaTiming *mt = g_new0(FemuMediaTiming, 1);
    const NandMediaPhases *ph = &sel->media;

    mt->staged_bus = ph->staged;
    mt->array_timing = ph->flat_timing ? FEMU_ARRAY_TIMING_FLAT :
                       ph->pgtype_timing ? FEMU_ARRAY_TIMING_PAGE_TYPE :
                                           FEMU_ARRAY_TIMING_TABLE;
    mt->read_ns = ph->rd_base_ns;
    mt->program_ns = ph->wr_base_ns;
    mt->erase_ns = ph->er_base_ns;
    if (sel->profile_name) {
        mt->nand_profile = g_strdup(sel->profile_name);
        mt->nand_profile_file = g_strdup(sel->profile_file);
    }
    if (sel->profile) {
        mt->has_nand_profile_values = true;
        mt->nand_profile_values = femu_query_profile_values(sel->profile);
    }
    /* the reply takes the list; this QAPI keeps has_ for optional lists */
    mt->slow_luns = g_steal_pointer(&sel->slow_luns);
    mt->has_slow_luns = mt->slow_luns != NULL;
    mt->onfi_profile = sel->onfi_mode >= 0;
    mt->has_onfi_mode = mt->onfi_profile;
    mt->onfi_mode = mt->onfi_profile ? sel->onfi_mode : 0;
    mt->column_cycles = sel->onfi_col;
    mt->row_cycles = sel->onfi_row;
    mt->page_transfer_ns = ph->page_xfer_ns;
    mt->read_command_ns = ph->rd_cmd_ns;
    mt->program_command_ns = ph->wr_cmd_ns;
    mt->erase_command_ns = ph->er_cmd_ns;
    mt->copyback_read_command_ns = ph->cb_rd_cmd_ns;
    mt->copyback_program_command_ns = ph->cb_wr_cmd_ns;
    mt->status_ns = ph->status_ns;
    mt->data_out_lead_ns = ph->dout_pre_ns;
    mt->data_out_tail_ns = ph->dout_post_ns;
    mt->plane_select_ns = ph->dout_mp_pre_ns;
    mt->data_in_edges_ns = ph->din_burst_ns;
    mt->program_confirm_ns = ph->wr_post_ns;
    mt->plane_read_busy_ns = ph->tplrbsy_ns;
    mt->plane_program_busy_ns = ph->tplpbsy_ns;
    mt->plane_erase_busy_ns = ph->tplebsy_ns;
    mt->data_in_gap_ns = ph->din_gap_ns;
    mt->data_out_edges_ns = ph->dout_edge_ns;
    mt->sca = ph->sca;
    mt->cache_read = ph->cache_read;
    mt->read_cache_busy_ns = ph->trcbsy_ns;
    mt->cache_step_ns = ph->rc_step_ns;
    mt->cache_select_ns = ph->rc_sel_ns;
    mt->onfi_order = ph->onfi_order;
    mt->page_register_hold = ph->page_reg_hold;
    mt->status_per_plane = ph->mp_status_per_plane;
    return mt;
}

static FemuKvLsmInfo *femu_query_lsm_info(const FemuKvLsmSnap *l)
{
    FemuKvLsmInfo *info = g_new0(FemuKvLsmInfo, 1);
    FemuKvLsmLevelList **tail = &info->levels;

    info->memtable_keys = l->memtable_keys;
    info->memtable_capacity = l->memtable_cap;
    info->size_ratio = l->ratio;
    info->pinned_levels = l->pinned;
    info->records_per_page = l->per_page;
    info->device_dram_bytes = l->dram_bytes;
    info->meta_flash_bytes = l->meta_flash_bytes;
    for (int i = 1; i <= l->depth; i++) {
        FemuKvLsmLevel *lv = g_new0(FemuKvLsmLevel, 1);

        lv->level = i;
        lv->records = l->records[i - 1];
        lv->capacity = l->capacity[i - 1];
        lv->pages = l->pages[i - 1];
        lv->pinned = (uint32_t)i <= l->pinned;
        QAPI_LIST_APPEND(tail, lv);
    }
    info->flushes = l->flushes;
    info->compactions = l->compactions;
    info->dropped_records = l->dropped;
    info->reinserted_keys = l->reinserted;
    info->probe_read_pages = l->io[KV_LSM_IO_PROBE];
    info->scan_read_pages = l->io[KV_LSM_IO_SCAN];
    info->compaction_read_pages = l->io[KV_LSM_IO_COMPACT_READ];
    info->compaction_program_pages = l->io[KV_LSM_IO_COMPACT_PROGRAM];
    info->gc_read_pages = l->io[KV_LSM_IO_GC_READ];
    info->gc_meta_pages = l->gc_meta_pages;
    info->gc_stale_value_pages = l->gc_stale_pages;
    info->valid_value_pages = l->valid_value_pages;
    info->versions = l->versions;
    return info;
}

static FemuKvPackInfo *femu_query_pack_info(const FemuKvPackSnap *p)
{
    FemuKvPackInfo *info = g_new0(FemuKvPackInfo, 1);

    info->record_header_bytes = p->header_bytes;
    info->open_bytes = p->open_bytes;
    info->open_values = p->open_values;
    info->packed_pages = p->pages;
    info->packed_values = p->values;
    info->flash_pages = p->flash_pages;
    info->flash_live_bytes = p->flash_live_bytes;
    info->pad_bytes = p->pad_bytes;
    info->early_programs = p->early;
    info->dropped_pages = p->dropped;
    info->buffer_reads = p->buf_reads;
    info->gc_moved_values = p->gc_moved;
    info->gc_stale_values = p->gc_stale;
    info->host_bytes = p->host_bytes;
    return info;
}

static FemuNamespaceInfo *femu_query_media_ns_info(FemuQuerySel *sel)
{
    FemuNamespaceInfo *ns_info = g_new0(FemuNamespaceInfo, 1);
    FemuMediaTiming *mt = femu_query_media_info(sel);

    ns_info->nsid = sel->nsid;
    ns_info->mode = sel->mode;
    switch (sel->mode) {
    case FEMU_MODE_CSD:
        ns_info->u.csd.media = mt;
        break;
    case FEMU_MODE_KVSSD:
        ns_info->u.kvssd.media = mt;
        if (sel->has_lsm) {
            ns_info->u.kvssd.lsm = femu_query_lsm_info(&sel->lsm);
        }
        if (sel->has_pack) {
            ns_info->u.kvssd.pack = femu_query_pack_info(&sel->pack);
        }
        break;
    case FEMU_MODE_OCSSD:
        ns_info->u.ocssd.media = mt;
        break;
    default:
        g_assert_not_reached();
    }
    return ns_info;
}

static FemuNamespaceInfo *femu_query_ns_info(FemuQueryNs *q, bool lines)
{
    FemuNamespaceInfo *ns_info = g_new0(FemuNamespaceInfo, 1);
    FemuBbssdInfo *info = &ns_info->u.bbssd;
    FemuGeometry *geo = g_new0(FemuGeometry, 1);
    FemuWriteCounters *ctr = g_new0(FemuWriteCounters, 1);
    FemuLineCounts *cnt = g_new0(FemuLineCounts, 1);

    ns_info->nsid = q->nsid;
    ns_info->mode = FEMU_MODE_BBSSD;

    geo->channels = q->nchs;
    geo->luns_per_channel = q->luns_per_ch;
    geo->planes_per_lun = q->pls_per_lun;
    geo->blocks_per_plane = q->blks_per_pl;
    geo->pages_per_block = q->pgs_per_blk;
    geo->page_size = q->page_size;
    geo->pages_per_line = q->pgs_per_line;
    geo->total_sectors = q->tt_secs;
    geo->total_pages = q->tt_pgs;
    geo->total_blocks = q->tt_blks;
    info->geometry = geo;
    if (q->precon_on) {
        FemuPreconInfo *pc = g_new0(FemuPreconInfo, 1);

        pc->fill_pages = q->precon_fill;
        pc->overwrite_pages = q->precon_overwrite;
        pc->nand_write_pages = q->precon_nand;
        pc->gc_write_pages = q->precon_gc;
        pc->map_write_pages = q->precon_map;
        pc->pad_write_pages = q->precon_pad;
        pc->parity_write_pages = q->precon_parity;
        pc->block_erases = q->precon_erases;
        /* the same ratio as counters.waf, from the saved components */
        pc->waf = q->precon_host ?
            (double)femu_media_pages(q->precon_nand, q->precon_gc,
                                     q->precon_map, q->precon_pad,
                                     q->precon_parity) / q->precon_host : 0;
        pc->elapsed_ms = q->precon_ms;
        if (q->precon_state_digest[0]) {
            pc->state_digest = g_strdup(q->precon_state_digest);
        }
        info->precondition = pc;
    }
    if (q->has_cap) {
        FemuCapacityProvenance *cap = g_new0(FemuCapacityProvenance, 1);

        cap->raw_native_bytes = q->cap_raw_bytes;
        cap->host_addressable_bytes = q->cap_host_bytes;
        cap->reserved_native_bytes = q->cap_reserved_bytes;
        cap->pslc_native_equivalent_bytes = q->cap_pslc_bytes;
        cap->parity_native_bytes = q->cap_parity_bytes;
        cap->metadata_native_bytes = q->cap_meta_bytes;
        cap->retired_native_bytes = q->cap_retired_bytes;
        info->capacity = cap;
    }

    ctr->host_write_pages = q->host_pages;
    ctr->nand_write_pages = q->nand_pages;
    ctr->gc_write_pages = q->gc_pages;
    ctr->block_erases = q->erases;
    if (q->maint_on) {
        ctr->has_idle_reclaims = true;
        ctr->idle_reclaims = q->idle_reclaims;
        ctr->has_idle_refreshes = true;
        ctr->idle_refreshes = q->idle_refreshes;
    }
    if (q->gc_fw_on) {
        ctr->has_gc_fw_pages = true;
        ctr->gc_fw_pages = q->gc_fw_pages;
        ctr->has_gc_fw_ns = true;
        ctr->gc_fw_ns = q->gc_fw_ns;
    }
    if (q->buffer_on) {
        ctr->has_idle_write_back_pages = true;
        ctr->idle_write_back_pages = q->buffer_bg_pages;
    }
    if (q->pad_pages) {
        ctr->has_pad_write_pages = true;
        ctr->pad_write_pages = q->pad_pages;
    }
    if (q->tp_on) {
        ctr->has_map_write_pages = true;
        ctr->map_write_pages = q->map_pages;
        ctr->has_map_read_pages = true;
        ctr->map_read_pages = q->map_reads;
    }
    if (q->parity_on) {
        ctr->has_parity_write_pages = true;
        ctr->parity_write_pages = q->parity_pages;
        ctr->has_degraded_reads = true;
        ctr->degraded_reads = q->degraded_reads;
    }
    if (q->rain_on) {
        ctr->has_failed_dies = true;
        ctr->failed_dies = q->rain_failed;
        ctr->has_rebuild_lines_left = true;
        ctr->rebuild_lines_left = q->rain_left;
        ctr->has_rebuild_pages = true;
        ctr->rebuild_pages = q->rain_pages;
        ctr->has_lost_pages = true;
        ctr->lost_pages = q->rain_lost_pages;
        ctr->has_lost_blocks = true;
        ctr->lost_blocks = q->rain_lost_blocks;
    }
    if (q->host_pages || q->bus_pages) {
        ctr->has_bus_write_pages = true;
        ctr->bus_write_pages = q->bus_pages;
    }
    if (q->oneshot_cut_lost) {
        ctr->has_oneshot_cut_lost_pages = true;
        ctr->oneshot_cut_lost_pages = q->oneshot_cut_lost;
    }
    if (q->host_pages) {
        ctr->has_waf = true;
        ctr->waf = (double)femu_media_pages(q->nand_pages, q->gc_pages,
                                            q->map_pages, q->pad_pages,
                                            q->parity_pages) / q->host_pages;
        ctr->has_waf_data = true;
        ctr->waf_data = (double)(q->nand_pages + q->gc_pages) / q->host_pages;
        ctr->has_waf_capacity = true;
        ctr->waf_capacity = ctr->waf;
        ctr->has_waf_bus = true;
        ctr->waf_bus = (double)q->bus_pages / q->host_pages;
    }
    info->counters = ctr;
    if (q->shared_nsid) {
        info->has_shared_ftl_nsid = true;
        info->shared_ftl_nsid = q->shared_nsid;
    }
    if (q->ns_ctr_on) {
        FemuNamespaceWriteCounters *nc = g_new0(FemuNamespaceWriteCounters, 1);

        nc->host_write_pages = q->ns_host_pages;
        nc->nand_write_pages = q->ns_nand_pages;
        nc->gc_write_pages = q->ns_gc_pages;
        if (q->ns_host_pages) {
            nc->has_waf = true;
            nc->waf = (double)femu_media_pages(q->ns_nand_pages,
                                               q->ns_gc_pages, 0, 0, 0) /
                      q->ns_host_pages;
        }
        info->namespace_counters = nc;
    }

    if (q->eol_mode) {
        FemuEolInfo *eol = g_new0(FemuEolInfo, 1);

        eol->read_only = q->media_ro;
        eol->credit_pages = q->eol_cap;
        eol->held_pages = q->eol_pages;
        eol->held_requests = q->eol_reqs;
        info->end_of_life = eol;
    }
    /* kind blocks: the window of flash blocks and where it continues */
    if (q->blocks) {
        FemuBlockInfoList **tail = &info->blocks;

        info->has_blocks = true;
        for (uint32_t i = 0; i < q->nr_blocks; i++) {
            FemuBlockInfo *bi = g_new0(FemuBlockInfo, 1);

            bi->channel = q->blocks[i].ch;
            bi->lun = q->blocks[i].lun;
            bi->plane = q->blocks[i].pl;
            bi->block = q->blocks[i].blk;
            bi->erase_count = q->blocks[i].erase_cnt;
            bi->pe_limit = q->blocks[i].pe_limit;
            bi->overworn = q->blocks[i].overworn;
            bi->failed = q->blocks[i].failed;
            QAPI_LIST_APPEND(tail, bi);
        }
        info->has_offset = true;
        info->offset = q->offset;
        if (q->offset + q->nr_blocks < q->tt_blks) {
            info->has_next_offset = true;
            info->next_offset = q->offset + q->nr_blocks;
        }
    }
    /* kind dies: the window of LUNs, and the most waited of all of them */
    if (q->dies) {
        FemuDieInfoList **tail = &info->dies;

        info->has_dies = true;
        for (uint32_t i = 0; i < q->nr_dies; i++) {
            QAPI_LIST_APPEND(tail, femu_query_die(q, q->offset + i,
                                                  &q->dies[i]));
        }
        if (q->has_most) {
            info->most_waited = femu_query_die(q, q->most, &q->most_stat);
        }
        info->has_offset = true;
        info->offset = q->offset;
        if (q->offset + q->nr_dies < q->tt_dies) {
            info->has_next_offset = true;
            info->next_offset = q->offset + q->nr_dies;
        }
    }
    if (q->fdp) {
        g_free(cnt);
        info->fdp = femu_query_fdp_info(q);
        if (q->rus) {
            uint32_t total = q->nrg * q->rus_per_rg;

            info->has_offset = true;
            info->offset = q->offset;
            if (q->offset + q->nr_rus < total) {
                info->has_next_offset = true;
                info->next_offset = q->offset + q->nr_rus;
            }
        }
        return ns_info;
    }
    cnt->free = q->free_lines;
    cnt->victim = q->victim_lines;
    cnt->full = q->full_lines;
    cnt->retired = q->retired_lines;
    cnt->spare = q->spare_lines;
    cnt->has_reserve = q->eol_mode;
    cnt->reserve = q->reserve_lines;
    cnt->total = q->tt_lines;
    info->line_counts = cnt;

    if (lines) {
        FemuLineInfoList **tail = &info->lines;

        info->has_lines = true;
        for (uint32_t i = 0; i < q->nr_lines; i++) {
            FemuLineInfo *li = g_new0(FemuLineInfo, 1);

            li->id = q->lines[i].id;
            li->has_cell_bits = q->lines[i].cell_bits != 0;
            li->cell_bits = q->lines[i].cell_bits;
            li->state = q->lines[i].state;
            li->vpc = q->lines[i].vpc;
            li->ipc = q->lines[i].ipc;
            li->erase_min = q->lines[i].erase_min;
            li->erase_max = q->lines[i].erase_max;
            QAPI_LIST_APPEND(tail, li);
        }
        info->has_offset = true;
        info->offset = q->offset;
        if (q->offset + q->nr_lines < q->tt_lines) {
            info->has_next_offset = true;
            info->next_offset = q->offset + q->nr_lines;
        }
    }

    return ns_info;
}

static FemuNamespaceInfo *femu_query_zoned_info(FemuQueryZoned *q)
{
    FemuNamespaceInfo *ns_info = g_new0(FemuNamespaceInfo, 1);
    FemuZonedInfo *info = &ns_info->u.znssd;
    FemuZoneCounts *cnt = g_new0(FemuZoneCounts, 1);

    ns_info->nsid = q->nsid;
    ns_info->mode = FEMU_MODE_ZNSSD;
    info->lba_size = q->lba_size;
    info->zone_size = q->zone_size;
    info->zone_capacity = q->zone_cap;
    info->max_open = q->max_open;
    info->max_active = q->max_active;
    info->padding_bytes = q->padding_bytes;
    info->page_overruns = q->page_overruns;
    if (q->total_erases || q->wear_level) {
        info->has_total_erases = true;
        info->total_erases = q->total_erases;
    }
    if (q->wear_level) {
        info->has_erase_min = true;
        info->erase_min = q->erase_min;
        info->has_erase_max = true;
        info->erase_max = q->erase_max;
        info->has_wear_pools_consistent = true;
        info->wear_pools_consistent = q->wear_pools_ok;
    }

    cnt->empty = q->counts[FEMU_ZONE_STATE_EMPTY];
    cnt->implicitly_open = q->counts[FEMU_ZONE_STATE_IMPLICITLY_OPEN];
    cnt->explicitly_open = q->counts[FEMU_ZONE_STATE_EXPLICITLY_OPEN];
    cnt->closed = q->counts[FEMU_ZONE_STATE_CLOSED];
    cnt->read_only = q->counts[FEMU_ZONE_STATE_READ_ONLY];
    cnt->full = q->counts[FEMU_ZONE_STATE_FULL];
    cnt->offline = q->counts[FEMU_ZONE_STATE_OFFLINE];
    cnt->total = q->num_zones;
    info->zone_counts = cnt;
    {
        FemuCapacityProvenance *cap = g_new0(FemuCapacityProvenance, 1);

        cap->raw_native_bytes = q->cap_raw_bytes;
        cap->host_addressable_bytes = q->cap_host_bytes;
        cap->reserved_native_bytes = q->cap_reserved_bytes;
        cap->pslc_native_equivalent_bytes = q->cap_pslc_bytes;
        cap->parity_native_bytes = 0;
        cap->metadata_native_bytes = 0;
        cap->retired_native_bytes = q->cap_retired_bytes;
        info->capacity = cap;
    }

    if (q->zones) {
        FemuZoneInfoList **tail = &info->zones;

        info->has_zones = true;
        for (uint32_t i = 0; i < q->nr_zones; i++) {
            FemuZoneInfo *zi = g_new0(FemuZoneInfo, 1);

            zi->index = q->zones[i].index;
            zi->type = q->zones[i].type;
            zi->state = q->zones[i].state;
            zi->start_lba = q->zones[i].slba;
            zi->capacity = q->zones[i].cap;
            zi->has_write_pointer = q->zones[i].wp_valid;
            zi->write_pointer = q->zones[i].wp;
            zi->zrwa = q->zones[i].zrwa;
            zi->slc = q->zones[i].slc;
            QAPI_LIST_APPEND(tail, zi);
        }
        info->has_offset = true;
        info->offset = q->offset;
        if (q->offset + q->nr_zones < q->num_zones) {
            info->has_next_offset = true;
            info->next_offset = q->offset + q->nr_zones;
        }
    }

    return ns_info;
}

static void femu_prov_add(GString *s, const char *fmt, ...)
    G_GNUC_PRINTF(2, 3);

static void femu_prov_add(GString *s, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    g_string_append_vprintf(s, fmt, ap);
    va_end(ap);
    g_string_append_c(s, '\n');
}

static char *femu_sha256_prefixed(const GString *s)
{
    g_autofree char *hex = g_compute_checksum_for_data(
        G_CHECKSUM_SHA256, (const guchar *)s->str, s->len);

    return g_strdup_printf("sha256:%s", hex);
}

static const char *femu_array_timing_source(FemuCtrl *n)
{
    if (n->nand_cell_type) {
        return "cell-table";
    }
    if (n->nand_profile_data) {
        return "nand-profile";
    }
    if (BBSSD(n) || CSD(n) || KVSSD(n)) {
        if (n->bb_params.pg_rd_lat != NAND_READ_LATENCY ||
            n->bb_params.pg_wr_lat != NAND_PROG_LATENCY ||
            n->bb_params.blk_er_lat != NAND_ERASE_LATENCY) {
            return "user-override";
        }
    }
    if (ZNSSD(n) && (n->zns_params.zns_pg_rd_lat ||
                     n->zns_params.zns_pg_wr_lat ||
                     n->zns_params.zns_blk_er_lat)) {
        return "user-override";
    }
    return "default";
}

static const char *femu_bus_timing_source(FemuCtrl *n)
{
    if ((BBSSD(n) || CSD(n) || KVSSD(n)) && n->bb_params.onfi_page_loaded) {
        return "onfi-param-page";
    }
    if ((BBSSD(n) || CSD(n) || KVSSD(n)) && n->bb_params.onfi_mode >= 0) {
        return "onfi6-spec";
    }
    if (n->nand_profile_data &&
        (n->nand_profile_data->cmd_addr_ns ||
         n->nand_profile_data->xfer_ns ||
         n->nand_profile_data->status_ns)) {
        return "nand-profile";
    }
    for (uint32_t i = 1; i <= n->namespace_limit; i++) {
        NvmeNamespace *ns = nvme_ns(n, i);
        FemuQuerySel tmp = { 0 };
        const NandMedia *m = ns ? femu_query_media(n, ns, &tmp) : NULL;

        if (m && m->cfg.policy.channel_mode == NAND_CH_STAGED) {
            return "user-override";
        }
    }
    return "off";
}

static FemuProvenance *femu_query_provenance(FemuCtrl *n)
{
    g_autoptr(GString) phys = g_string_sized_new(1024);
    g_autoptr(GString) inp = g_string_sized_new(1024);
    FemuProvenance *p = g_new0(FemuProvenance, 1);
    uint64_t gen = qatomic_read(&n->config_generation);

    femu_prov_add(phys, "schema=1 mode=%u ns=%u shared_ftl=%d ch_groups=%u",
                  n->femu_mode, n->num_namespaces, n->shared_ftl ? 1 : 0,
                  n->ns_channel_groups);
    femu_prov_add(phys, "link_mbps=%u link_delay=%u wr_first=%d fab_mbps=%u "
                  "mtu=%u hdr=%u cmd_frm=%d dpu=%u:%" PRIu64
                  " dram_mbps=%u dram_banks=%u:%u:%u:%u:%u",
                  n->pcie_bandwidth_mbps, n->pcie_prop_delay_ns,
                  n->pcie_write_first ? 1 : 0,
                  n->fabric ? n->pcie_fabric_mbps : 0,
                  n->fabric_mtu_bytes, n->fabric_hdr_bytes,
                  n->fabric_cmd_framing ? 1 : 0,
                  n->fabric_dpu_cores, n->fabric_dpu_page_ns, n->dram_mbps,
                  n->dram_banks, n->dram_banks ? n->dram_row_bytes : 0,
                  n->dram_banks ? n->dram_trp_ns : 0,
                  n->dram_banks ? n->dram_trcd_ns : 0,
                  n->dram_banks ? n->dram_tcl_ns : 0);
    femu_prov_add(phys, "fw_en=%d fw_cores=%u fw_stage=%u fw_gc=%d "
                  "fw_cpu=%" PRIu64 " fw_rd=%" PRIu64 " fw_wr=%" PRIu64
                  " fw_oth=%" PRIu64 " fw_sub=%" PRIu64 " fw_cpl=%" PRIu64
                  " fw_pg=%" PRIu64 " fw_dsc=%" PRIu64 " fw_rng=%" PRIu64,
                  n->fw_enabled ? 1 : 0, n->fw_cores, n->fw_stage_mode,
                  n->fw_gc_shared ? 1 : 0, n->fw_cpu_ns,
                  n->fw_read_ns, n->fw_write_ns, n->fw_other_ns,
                  n->fw_submit_ns, n->fw_complete_ns, n->fw_page_ns,
                  n->fw_desc_ns, n->fw_range_ns);
    femu_prov_add(phys, "cell=%u susp_floor=%u susp_shift=%" PRIu64
                  " bypass_max=%u preempt=%s bus_guards=%d "
                  "prog=%s:%" PRIu64 ":%" PRIu64 ":%u jit=%u tail_ppm=%u "
                  "tail_pct=%u tseed=%u gc_seed=%" PRIu64 " rber=%u:%u",
                  n->nand_cell_type, n->suspend_floor_ns,
                  n->bb_params.suspend_max_shift_ns,
                  n->bb_params.read_bypass_max,
                  (n->bb_params.nand_preempt_policy &&
                   *n->bb_params.nand_preempt_policy) ?
                  n->bb_params.nand_preempt_policy : "legacy",
                  n->bb_params.onfi_bus_guards ? 1 : 0,
                  (n->bb_params.prog_mode && *n->bb_params.prog_mode) ?
                  n->bb_params.prog_mode :
                  (n->bb_params.prog_pass2_ns ? "two-pass" : "page"),
                  n->bb_params.oneshot_prog_ns,
                  n->bb_params.oneshot_latch_ns,
                  n->bb_params.oneshot_flush_ms,
                  n->nand_jitter_ppm,
                  n->nand_tail_ppm, n->nand_tail_pct, n->nand_timing_seed,
                  n->gc_seed, n->bb_params.rber_ppb,
                  (n->bb_params.rber_ppb || n->blk_pe_limit) ?
                  n->pe_cycles_rated : 0);
    femu_prov_add(phys, "precon=%u:%s:%u:%s:%u:%u:%" PRIu64,
                  n->precon_fill_pct,
                  (n->precon_fill_pattern && *n->precon_fill_pattern) ?
                  n->precon_fill_pattern : "seq",
                  n->precon_overwrite_pct,
                  (n->precon_pattern && *n->precon_pattern) ?
                  n->precon_pattern : "rand",
                  n->precon_hot_pct, n->precon_hot_write_pct,
                  n->precon_seed);
    if (n->ftl_shards > 1) {
        femu_prov_add(phys, "ftl_shards=%u:%u", n->ftl_shards,
                      n->ftl_shard_stripe_kb);
    }
    if (n->backend_mode && *n->backend_mode &&
        strcmp(n->backend_mode, "dram")) {
        femu_prov_add(phys, "backend_mode=%s", n->backend_mode);
    }
    if (n->policy_plugin_inst) {
        femu_prov_add(phys, "plugin=%s:%s:%s",
                      femu_plugin_name(n->policy_plugin_inst),
                      femu_plugin_version(n->policy_plugin_inst),
                      (n->policy_plugin_arg && *n->policy_plugin_arg) ?
                      n->policy_plugin_arg : "");
    }

    for (uint32_t i = 1; i <= n->namespace_limit; i++) {
        NvmeNamespace *ns = nvme_ns(n, i);
        FemuQuerySel tmp = { 0 };
        const NandMedia *m;

        if (!ns) {
            continue;
        }
        femu_prov_add(phys, "ns=%u mode=%u size=%" PRIu64 " lbads=%u ms=%u",
                      ns->id, ns->femu_mode, ns->size, ns->lbaf.lbads,
                      ns->lbaf.ms);
        m = femu_query_media(n, ns, &tmp);
        if (m) {
            NandMediaPhases ph;

            nand_media_phases(m, &ph);
            femu_prov_add(phys, "media=%d:%d:%d:%d:%d:%d:%d:%d:"
                          "%" PRIu64 ":%" PRIu64 ":%" PRIu64 ":%" PRIu64
                          ":%" PRIu64 ":%" PRIu64 ":%" PRIu64 ":%" PRIu64
                          ":%" PRIu64 ":%" PRIu64 ":%" PRIu64 ":%" PRIu64,
                          ph.staged, ph.onfi_order, ph.page_reg_hold,
                          ph.mp_status_per_plane, ph.sca, ph.cache_read,
                          ph.flat_timing, ph.pgtype_timing,
                          ph.rd_base_ns, ph.wr_base_ns, ph.er_base_ns,
                          ph.page_xfer_ns, ph.rd_cmd_ns, ph.wr_cmd_ns,
                          ph.er_cmd_ns, ph.status_ns, ph.dout_pre_ns,
                          ph.dout_post_ns, ph.din_burst_ns, ph.wr_post_ns);
        }
        if (ns->ssd && !ns->ssd_borrowed) {
            const struct ssdparams *sp = &ns->ssd->sp;

            femu_prov_add(phys, "bb=%d:%d:%d:%d:%d:%d:%d:%d:%d:%d:%d:%d:"
                          "%d:%d:%d:%d:%s:%s",
                          sp->nchs, sp->luns_per_ch, sp->pls_per_lun,
                          sp->blks_per_pl, sp->pgs_per_blk, sp->secsz,
                          sp->secs_per_pg, n->bb_params.gc_thres_pcent,
                          n->bb_params.gc_thres_pcent_high, sp->buffer_size,
                          sp->mp_program ? 1 : 0, sp->mp_read ? 1 : 0,
                          sp->plane_first ? 1 : 0, sp->pe_suspend,
                          sp->read_prio, sp->enable_gc_delay ? 1 : 0,
                          ns->ssd->policy ? ns->ssd->policy->name : "greedy",
                          ns->ssd->mapping ? ns->ssd->mapping->name : "page");
        } else if (NS_ZNSSD(ns)) {
            const ZNSCtrlParams *zp = &n->zns_params;

            femu_prov_add(phys, "zns=%u:%u:%u:%u:%d:%u:%" PRIu64 ":%" PRIu64
                          ":%d:%d:%" PRIu64 ":%d",
                          zp->zns_num_ch, zp->zns_num_lun, zp->zns_num_plane,
                          zp->zns_num_blk, zp->zns_flash_type, ns->num_zones,
                          ns->zone_size, ns->zone_capacity,
                          zp->zns_wl_align ? 1 : 0,
                          zp->zns_async_reset ? 1 : 0,
                          zp->zns_reset_cmd_ns,
                          zp->zns_wear_level ? 1 : 0);
        }
    }

    g_string_append_len(inp, phys->str, (gssize)phys->len);
    femu_prov_add(inp, "op_pcent=%u pe_rated=%u fabric_id=%u",
                  n->op_pcent, n->pe_cycles_rated, n->pcie_fabric);
    if (n->nand_profile_data) {
        const NandProfile *np = n->nand_profile_data;

        femu_prov_add(inp, "profile=v%d:%s:%d:%d:%" PRId64 ":%" PRId64 ":%"
                      PRId64 ":%" PRId64 ":%" PRId64 ":%" PRId64 ":%d:%"
                      PRId64,
                      np->version, np->name, np->nand_type, np->profile_class,
                      np->read_ns, np->program_ns, np->erase_ns,
                      np->cmd_addr_ns, np->xfer_ns, np->status_ns,
                      np->onfi_mode, np->pe_cycles_rated);
    } else {
        femu_prov_add(inp, "profile=none");
    }
    femu_prov_add(inp, "param_page=%d:%d:%d:%d:%d onfi_mode=%d",
                  n->bb_params.onfi_page_loaded ? 1 : 0,
                  n->bb_params.onfi_page_mode,
                  n->bb_params.onfi_page_spare,
                  n->bb_params.onfi_page_col,
                  n->bb_params.onfi_page_row,
                  n->bb_params.onfi_mode);

    p->schema_version = 1;
    p->config_generation = gen ? gen : 1;
    p->physical_digest = femu_sha256_prefixed(phys);
    p->input_digest = femu_sha256_prefixed(inp);
    p->array_timing_source = g_strdup(femu_array_timing_source(n));
    p->bus_timing_source = g_strdup(femu_bus_timing_source(n));
    return p;
}

FemuInfo *coroutine_fn qmp_query_femu(const char *path, bool has_nsid,
                                      uint32_t nsid, bool has_kind,
                                      FemuQueryKind kind, bool has_offset,
                                      uint32_t offset, bool has_limit,
                                      uint32_t limit, Error **errp)
{
    bool window;
    FemuQueryReq *req = NULL;
    FemuQueryZoned *zoned = NULL;
    FemuQuerySel *sel = NULL;
    FemuInfo *info = NULL;
    FemuProvenance *prov = NULL;
    FemuMode ctrl_mode;
    Error *local_err = NULL;
    g_autofree char *qom_path = NULL;
    uint32_t nr_sel = 0;
    uint32_t nr_zoned = 0;
    uint32_t cap;
    FemuCtrl *n;
    uint32_t i;

    n = femu_query_find(path, errp);
    if (!n) {
        return NULL;
    }
    if (!has_kind) {
        kind = FEMU_QUERY_KIND_SUMMARY;
    }
    window = kind != FEMU_QUERY_KIND_SUMMARY;
    if (!window && (has_offset || has_limit)) {
        error_setg(errp, "offset and limit apply only to kind 'lines', "
                   "'zones' or 'reclaim-units'");
        return NULL;
    }
    if (!has_limit) {
        limit = FEMU_QUERY_DEFAULT_LINES;
    }
    if (limit < 1 || limit > FEMU_QUERY_MAX_LINES) {
        error_setg(errp, "limit must be 1 to %d", FEMU_QUERY_MAX_LINES);
        return NULL;
    }
    if (!has_offset) {
        offset = 0;
    }

    /*
     * Namespace support is checked first: a controller in a mode with no
     * FTL thread is never "enabled" in the sense below.
     */
    cap = n->namespace_limit;
    req = g_new0(FemuQueryReq, 1);
    req->ns = g_new0(FemuQueryNs, cap);
    zoned = g_new0(FemuQueryZoned, cap);
    sel = g_new0(FemuQuerySel, cap);
    if (has_nsid) {
        NvmeNamespace *ns = nvme_ns(n, nsid);

        if (!ns) {
            error_setg(errp, "namespace %u is not attached", nsid);
            goto out;
        }
        if (!femu_query_prepare(n, ns, kind, offset, limit, req, zoned,
                                &nr_zoned, &sel[0], errp)) {
            goto out;
        }
        nr_sel = 1;
    } else {
        for (i = 1; i <= n->namespace_limit; i++) {
            NvmeNamespace *ns = nvme_ns(n, i);

            if (!ns) {
                continue;
            }
            if (window && nr_sel) {
                error_setg(errp, "kind '%s' needs an nsid when the "
                           "controller has more than one namespace",
                           FemuQueryKind_str(kind));
                goto out;
            }
            if (!femu_query_prepare(n, ns, kind, offset, limit, req,
                                    zoned, &nr_zoned, &sel[nr_sel], errp)) {
                goto out;
            }
            nr_sel++;
        }
        if (!nr_sel) {
            error_setg(errp, "the controller has no attached namespace");
            goto out;
        }
    }

    /* only the FTL thread's copy needs the controller enabled */
    if (req->nr_ns && (!n->ftl_thread_running || !n->dataplane_started)) {
        error_setg(errp, "the femu controller is not enabled");
        goto out;
    }

    /*
     * The device may be unplugged during the waits. Take what the reply
     * needs from it now, and hold a reference until the waits are over.
     */
    qom_path = object_get_canonical_path(OBJECT(n));
    ctrl_mode = femu_query_mode(n->femu_mode);
    prov = femu_query_provenance(n);
    object_ref(OBJECT(n));
    femu_query_zoned_run(n, zoned, nr_zoned, &local_err);
    if (!local_err && req->nr_ns) {
        femu_query_run(n, req, &local_err);
    } else if (!local_err && n->test_query_delay_ms) {
        /* qtest: widen the window between the copy and the reply */
        qemu_co_sleep_ns(QEMU_CLOCK_REALTIME,
                         n->test_query_delay_ms * SCALE_MS);
    }
    object_unref(OBJECT(n));
    n = NULL;   /* may be freed now */
    if (local_err) {
        error_propagate(errp, local_err);
        goto out;
    }

    for (i = 0; i < req->nr_ns; i++) {
        if (req->ns[i].status) {
            error_setg(errp, "namespace %u changed during the query",
                       req->ns[i].nsid);
            goto out;
        }
    }
    info = g_new0(FemuInfo, 1);
    info->path = g_steal_pointer(&qom_path);
    info->mode = ctrl_mode;
    info->provenance = g_steal_pointer(&prov);
    {
        FemuNamespaceInfoList **tail = &info->namespaces;

        for (i = 0; i < nr_sel; i++) {
            FemuNamespaceInfo *ns_info;

            if (sel[i].media_only) {
                ns_info = femu_query_media_ns_info(&sel[i]);
            } else if (sel[i].zoned) {
                ns_info = femu_query_zoned_info(&zoned[sel[i].idx]);
                ns_info->u.znssd.media = femu_query_media_info(&sel[i]);
            } else {
                ns_info = femu_query_ns_info(&req->ns[sel[i].idx],
                                             kind == FEMU_QUERY_KIND_LINES);
                ns_info->u.bbssd.media = femu_query_media_info(&sel[i]);
            }
            QAPI_LIST_APPEND(tail, ns_info);
        }
    }

out:
    qapi_free_FemuProvenance(prov);
    for (i = 0; sel && i < cap; i++) {
        qapi_free_FemuSlowLunList(sel[i].slow_luns);
        g_free(sel[i].profile_name);
        g_free(sel[i].profile_file);
        g_free(sel[i].profile);
    }
    g_free(sel);
    femu_query_zoned_free(zoned, cap);
    femu_query_free(req);
    return info;
}

/* one pass over the words of @set; the caller checks the sequence */
static void femu_query_stage_load(FemuStageSet *set, FemuStageSet *out)
{
    for (int st = 0; st < FEMU_STAGE_NR; st++) {
        const FemuStageHist *h = &set->st[st];

        out->st[st].count = qatomic_read(&h->count);
        out->st[st].sum_ns = qatomic_read(&h->sum_ns);
        out->st[st].max_ns = qatomic_read(&h->max_ns);
        for (int b = 0; b < FEMU_STAGE_BUCKETS; b++) {
            out->st[st].buckets[b] = qatomic_read(&h->buckets[b]);
        }
    }
    out->returned_after_due = qatomic_read(&set->returned_after_due);
    for (int b = 0; b < FEMU_STAGE_BUCKETS; b++) {
        const FemuStageBand *bd = &set->bands[b];

        out->bands[b].count = qatomic_read(&bd->count);
        out->bands[b].total_ns = qatomic_read(&bd->total_ns);
        out->bands[b].past_due_ns = qatomic_read(&bd->past_due_ns);
    }
    for (int cls = 0; cls < FEMU_CAUSE_CLASSES; cls++) {
        const FemuCauseTab *t = &set->causes[cls];
        FemuCauseTab *o = &out->causes[cls];

        for (int b = 0; b < FEMU_STAGE_BUCKETS; b++) {
            for (int c = 0; c <= FEMU_WAIT_NCAT; c++) {
                o->win[c][b] = qatomic_read(&t->win[c][b]);
            }
            for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
                o->ns[c][b] = qatomic_read(&t->ns[c][b]);
                o->overlap_ns[c][b] = qatomic_read(&t->overlap_ns[c][b]);
            }
            o->residual_ns[b] = qatomic_read(&t->residual_ns[b]);
            o->model_ns[b] = qatomic_read(&t->model_ns[b]);
            o->uncovered[b] = qatomic_read(&t->uncovered[b]);
        }
    }
}

/*
 * Copy the set of one poller between two of its commands. The poller adds
 * a command inside its sequence, so the copy never holds a command in one
 * stage or band and not yet in another. Each word is read atomically, also
 * in a copy that is then dropped.
 */
static void femu_query_stage_copy(FemuStageSet *set, FemuStageSet *out)
{
    unsigned seq;

    do {
        seq = seqlock_read_begin(&set->seq);
        femu_query_stage_load(set, out);
    } while (seqlock_read_retry(&set->seq, seq));
}

void qmp_femu_reload_nand(const char *path, const char *file, Error **errp)
{
    FemuCtrl *n = femu_query_find(path, errp);

    if (n) {
        femu_reload_nand(n, file, errp);
    }
}

FemuMigrationInfo *qmp_query_femu_migration(const char *path, Error **errp)
{
    FemuCtrl *n = femu_query_find(path, errp);

    return n ? femu_migrate_info(n, errp) : NULL;
}

FemuMigrationInfo *qmp_femu_set_migration_peer(const char *path,
                                                FemuMigrationCaps *peer,
                                                Error **errp)
{
    FemuCtrl *n = femu_query_find(path, errp);

    return n ? femu_migrate_set_peer(n, peer, errp) : NULL;
}

void qmp_femu_save_data(const char *path, const char *file,
                        bool has_background, bool background, Error **errp)
{
    FemuCtrl *n = femu_query_find(path, errp);

    if (n) {
        femu_persist_checkpoint(n, file, has_background && background, errp);
    }
}

FemuEvents *qmp_query_femu_events(const char *path, Error **errp)
{
    FemuCtrl *n = femu_query_find(path, errp);

    return n ? femu_events_info(n, errp) : NULL;
}

void qmp_femu_events_start(const char *path, Error **errp)
{
    FemuCtrl *n = femu_query_find(path, errp);

    if (n) {
        femu_events_qmp_start(n, errp);
    }
}

void qmp_femu_events_stop(const char *path, Error **errp)
{
    FemuCtrl *n = femu_query_find(path, errp);

    if (n) {
        femu_events_qmp_stop(n, errp);
    }
}

/* add the stages, returned-after-due and bands of @from into @to */
static void femu_query_stage_add(FemuStageSet *to, const FemuStageSet *from)
{
    for (int st = 0; st < FEMU_STAGE_NR; st++) {
        FemuStageHist *d = &to->st[st];
        const FemuStageHist *h = &from->st[st];

        d->count += h->count;
        d->sum_ns += h->sum_ns;
        d->max_ns = MAX(d->max_ns, h->max_ns);
        for (int b = 0; b < FEMU_STAGE_BUCKETS; b++) {
            d->buckets[b] += h->buckets[b];
        }
    }
    to->returned_after_due += from->returned_after_due;
    for (int b = 0; b < FEMU_STAGE_BUCKETS; b++) {
        to->bands[b].count += from->bands[b].count;
        to->bands[b].total_ns += from->bands[b].total_ns;
        to->bands[b].past_due_ns += from->bands[b].past_due_ns;
    }
    for (int cls = 0; cls < FEMU_CAUSE_CLASSES; cls++) {
        FemuCauseTab *t = &to->causes[cls];
        const FemuCauseTab *f = &from->causes[cls];

        for (int b = 0; b < FEMU_STAGE_BUCKETS; b++) {
            for (int c = 0; c <= FEMU_WAIT_NCAT; c++) {
                t->win[c][b] += f->win[c][b];
            }
            for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
                t->ns[c][b] += f->ns[c][b];
                t->overlap_ns[c][b] += f->overlap_ns[c][b];
            }
            t->residual_ns[b] += f->residual_ns[b];
            t->model_ns[b] += f->model_ns[b];
            t->uncovered[b] += f->uncovered[b];
        }
    }
}

/*
 * io_causes: one entry per bucket that has a command, in bucket order.
 * A cause is listed when it won a command or has a wait in the bucket.
 */
/* the QAPI cause order is the FEMU_WAIT_* order, with none last */
QEMU_BUILD_BUG_ON((int)FEMU_IO_CAUSE_NONE != (int)FEMU_WAIT_NCAT);

static FemuIoCauseBandList *femu_query_cause_bands(const FemuCauseTab *t)
{
    FemuIoCauseBandList *list = NULL;
    FemuIoCauseBandList **tail = &list;

    for (int b = 0; b < FEMU_STAGE_BUCKETS; b++) {
        FemuIoCauseCountList **ctail;
        FemuIoCauseBand *bd;
        bool any = t->uncovered[b] != 0;

        for (int c = 0; c <= FEMU_WAIT_NCAT; c++) {
            any |= t->win[c][b] ||
                   (c < FEMU_WAIT_NCAT &&
                    (t->ns[c][b] || t->overlap_ns[c][b]));
        }
        if (!any) {
            continue;
        }
        bd = g_new0(FemuIoCauseBand, 1);
        bd->bucket = b;
        bd->uncovered = t->uncovered[b];
        bd->residual_ns = t->residual_ns[b];
        bd->model_ns = t->model_ns[b];
        ctail = &bd->causes;
        for (int c = 0; c <= FEMU_WAIT_NCAT; c++) {
            uint64_t ns = c < FEMU_WAIT_NCAT ? t->ns[c][b] : 0;
            uint64_t ov = c < FEMU_WAIT_NCAT ? t->overlap_ns[c][b] : 0;
            FemuIoCauseCount *cc;

            if (!t->win[c][b] && !ns && !ov) {
                continue;
            }
            cc = g_new0(FemuIoCauseCount, 1);
            cc->cause = c;
            cc->count = t->win[c][b];
            cc->sum_ns = ns;
            cc->overlap_ns = ov;
            QAPI_LIST_APPEND(ctail, cc);
        }
        QAPI_LIST_APPEND(tail, bd);
    }
    return list;
}

typedef FemuStageSet *(*FemuStageSetFn)(FemuCtrl *n, int p, void *opaque);

/* add the set that @set gives for each poller into @sum */
static void femu_query_stage_sum(FemuCtrl *n, FemuStageSetFn set,
                                 void *opaque, FemuStageSet *sum)
{
    g_autofree FemuStageSet *copy = g_new0(FemuStageSet, 1);

    for (int p = 1; p <= n->nr_pollers; p++) {
        FemuStageSet *s = set(n, p, opaque);

        if (!s) {
            continue;
        }
        femu_query_stage_copy(s, copy);
        femu_query_stage_add(sum, copy);
    }
}

static FemuStageSet *femu_query_stage_all(FemuCtrl *n, int p, void *opaque)
{
    return n->stage_sets ? &n->stage_sets[p] : NULL;
}


/* @opaque: the class in the low bit, the NSID above it */
static FemuStageSet *femu_query_stage_ns(FemuCtrl *n, int p, void *opaque)
{
    uintptr_t key = (uintptr_t)opaque;

    return n->stage_ns_sets ?
           nvme_stage_ns_set(n, p, key >> 1, key & 1) : NULL;
}

/* the stages, returned-after-due and bands of @sum, in QAPI form */
static void femu_query_stage_lists(const FemuStageSet *sum,
                                   FemuIoStageInfoList **stages,
                                   uint64_t *returned_after_due,
                                   FemuIoStageBandList **bands)
{
    FemuIoStageInfoList **tail = stages;
    FemuIoStageBandList **btail = bands;

    for (int st = 0; st < FEMU_STAGE_NR; st++) {
        FemuIoStageInfo *si = g_new0(FemuIoStageInfo, 1);
        uint64List **ltail = &si->buckets;

        si->stage = st;
        si->count = sum->st[st].count;
        si->sum_ns = sum->st[st].sum_ns;
        si->max_ns = sum->st[st].max_ns;
        for (int b = 0; b < FEMU_STAGE_BUCKETS; b++) {
            QAPI_LIST_APPEND(ltail, sum->st[st].buckets[b]);
        }
        QAPI_LIST_APPEND(tail, si);
    }
    *returned_after_due = sum->returned_after_due;
    for (int b = 0; b < FEMU_STAGE_BUCKETS; b++) {
        FemuIoStageBand *bd;

        if (!sum->bands[b].count) {
            continue;
        }
        bd = g_new0(FemuIoStageBand, 1);
        bd->bucket = b;
        bd->count = sum->bands[b].count;
        bd->total_sum_ns = sum->bands[b].total_ns;
        bd->past_due_sum_ns = sum->bands[b].past_due_ns;
        QAPI_LIST_APPEND(btail, bd);
    }
}

static FemuIoStageClass *femu_query_stage_class(FemuCtrl *n,
                                                const FemuStageSet *sum,
                                                int cls)
{
    FemuIoStageClass *c = g_new0(FemuIoStageClass, 1);

    femu_query_stage_lists(sum, &c->stages, &c->returned_after_due,
                           &c->bands);
    if (n->io_causes) {
        c->has_causes = true;
        c->causes = femu_query_cause_bands(&sum->causes[cls]);
    }
    return c;
}

/*
 * The controller's stages for query-stats: what reset=true cleared, plus
 * each poller's set. A poller can stop inside its sequence (a preempted
 * thread, or x-stage-hold-ms), and this runs under the BQL, so each copy
 * gives up at @deadline instead of waiting for it.
 */
bool femu_query_stage_total(FemuCtrl *n, FemuStageSet *sum, int64_t deadline)
{
    g_autofree FemuStageSet *copy = g_new0(FemuStageSet, 1);

    memset(sum, 0, sizeof(*sum));
    if (n->stage_cleared) {
        femu_query_stage_add(sum, n->stage_cleared);
    }
    for (int p = 1; n->stage_sets && p <= n->nr_pollers; p++) {
        FemuStageSet *set = &n->stage_sets[p];
        unsigned seq;

        for (;;) {
            seq = seqlock_read_begin(&set->seq);
            femu_query_stage_load(set, copy);
            if (!seqlock_read_retry(&set->seq, seq)) {
                break;
            }
            if (qemu_clock_get_ns(QEMU_CLOCK_REALTIME) > deadline) {
                return false;
            }
        }
        femu_query_stage_add(sum, copy);
    }
    return true;
}

FemuIoStages *qmp_query_femu_stages(const char *path, bool has_nsid,
                                    uint32_t nsid, bool has_reset,
                                    bool reset, Error **errp)
{
    FemuCtrl *n = femu_query_find(path, errp);
    g_autofree FemuStageSet *sum = NULL;
    g_autofree FemuStageSet *ns_sum = NULL;
    FemuIoStages *info;
    bool clear = has_reset && reset;
    bool resume = false;

    if (!n) {
        return NULL;
    }
    if (!n->io_stages) {
        error_setg(errp, "the femu device does not time I/O stages; set "
                   "io_stages=on");
        return NULL;
    }
    /* every argument is checked before a reset can clear anything */
    if (has_nsid) {
        if (!n->stage_ns) {
            error_setg(errp, "nsid needs stage_ns=on");
            return NULL;
        }
        if (nsid < 1 || nsid > FEMU_STAGE_NS) {
            error_setg(errp, "nsid %u: stage_ns times NSID 1 to %d", nsid,
                       FEMU_STAGE_NS);
            return NULL;
        }
        if (!nvme_ns(n, nsid)) {
            error_setg(errp, "nsid %u is not an attached namespace", nsid);
            return NULL;
        }
    }

    /* a reset reads and clears with the pollers stopped, so it loses none */
    if (clear) {
        resume = nvme_pause_pollers(n);
    }
    sum = g_new0(FemuStageSet, 1);
    femu_query_stage_sum(n, femu_query_stage_all, NULL, sum);
    info = g_new0(FemuIoStages, 1);
    info->path = object_get_canonical_path(OBJECT(n));
    femu_query_stage_lists(sum, &info->stages, &info->returned_after_due,
                           &info->bands);
    if (n->io_causes) {
        info->causes = g_new0(FemuIoCauses, 1);
        info->causes->read =
            femu_query_cause_bands(&sum->causes[FEMU_STAGE_READ]);
        info->causes->write =
            femu_query_cause_bands(&sum->causes[FEMU_STAGE_WRITE]);
        info->causes->flush =
            femu_query_cause_bands(&sum->causes[FEMU_CAUSE_FLUSH]);
    }
    if (n->io_causes_detail && n->dep_ring.entries) {
        FemuIoDependencyList **dtail = &info->dependencies;
        g_autofree FemuDependency *snap =
            g_new0(FemuDependency, n->dep_ring.capacity);
        size_t ndep;

        qemu_spin_lock(&n->dep_ring_lock);
        ndep = femu_dep_ring_snapshot(&n->dep_ring, snap,
                                      n->dep_ring.capacity);
        if (clear && !has_nsid) {
            femu_dep_ring_reset(&n->dep_ring);
        }
        qemu_spin_unlock(&n->dep_ring_lock);

        info->has_dependencies = true;
        for (size_t i = 0; i < ndep; i++) {
            FemuIoDependency *d = g_new0(FemuIoDependency, 1);

            d->event_id = snap[i].event_id;
            d->operation_id = snap[i].operation_id;
            d->predecessor_id = snap[i].predecessor_id;
            d->begin_ns = snap[i].begin_ns;
            d->end_ns = snap[i].end_ns;
            d->resource_id = snap[i].resource_id;
            d->cause = snap[i].reason < FEMU_WAIT_NCAT ?
                       (FemuIoCause)snap[i].reason : FEMU_IO_CAUSE_NONE;
            d->critical = (snap[i].flags & FEMU_DEP_F_CRITICAL) != 0;
            QAPI_LIST_APPEND(dtail, d);
        }
    }
    if (has_nsid) {
        info->has_nsid = true;
        info->nsid = nsid;
        for (int cls = 0; cls < FEMU_STAGE_CLASSES; cls++) {
            ns_sum = g_new0(FemuStageSet, 1);
            femu_query_stage_sum(n, femu_query_stage_ns,
                                 (void *)(uintptr_t)(nsid << 1 | cls), ns_sum);
            if (cls == FEMU_STAGE_READ) {
                info->read = femu_query_stage_class(n, ns_sum, cls);
            } else {
                info->write = femu_query_stage_class(n, ns_sum, cls);
            }
            g_clear_pointer(&ns_sum, g_free);
        }
    }

    /* with nsid, only that namespace's sets; without, only the aggregate */
    if (clear && has_nsid && n->stage_ns_sets) {
        for (int p = 1; p <= n->nr_pollers; p++) {
            memset(nvme_stage_ns_set(n, p, nsid, 0), 0,
                   sizeof(FemuStageSet) * FEMU_STAGE_CLASSES);
        }
    } else if (clear && n->stage_sets) {
        /*
         * query-stats reports lifetime values, so keep what is cleared. The
         * pollers are stopped, and query-stats also runs under the BQL.
         */
        if (!n->stage_cleared) {
            n->stage_cleared = g_new0(FemuStageSet, 1);
        }
        femu_query_stage_add(n->stage_cleared, sum);
        memset(n->stage_sets, 0, sizeof(FemuStageSet) * (n->nr_pollers + 1));
    }
    if (clear) {
        nvme_resume_pollers(n, resume);
    }
    return info;
}

static void femu_mem_put(FemuMemOwnerList ***tail, GHashTable *seen,
                         const char *id, FemuMemOwnerKind kind,
                         const FemuMemAcct *a, uint64_t backend)
{
    FemuMemOwner *o;

    if (g_hash_table_contains(seen, id)) {
        return;
    }
    g_hash_table_add(seen, g_strdup(id));
    o = g_new0(FemuMemOwner, 1);
    o->id = g_strdup(id);
    o->kind = kind;
    o->backend = backend;
    if (a) {
        o->backend += femu_mem_get(a, FEMU_MEM_BACKEND);
        o->mapping = femu_mem_get(a, FEMU_MEM_MAPPING);
        o->media = femu_mem_get(a, FEMU_MEM_MEDIA);
        o->values = femu_mem_get(a, FEMU_MEM_VALUES);
        o->index = femu_mem_get(a, FEMU_MEM_INDEX);
        o->other = femu_mem_get(a, FEMU_MEM_OTHER);
    }
    QAPI_LIST_APPEND(*tail, o);
}

/*
 * Main loop, BQL held, no yield: Namespace Create and Delete and Format
 * change the namespaces only with the BQL held and the workers paused, and
 * the counters are atomic.
 */
FemuMemory *qmp_query_femu_memory(const char *path, Error **errp)
{
    FemuCtrl *n = femu_query_find(path, errp);
    g_autoptr(GHashTable) seen = NULL;
    g_autofree char *dev = NULL;
    g_autofree char *store = NULL;
    FemuMemOwnerList **otail;
    FemuMemNsList **ntail;
    FemuMemory *m;
    uint64_t backend;

    if (!n) {
        return NULL;
    }
    seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    dev = object_get_canonical_path(OBJECT(n));
    /* shared storage lives in the subsystem, whichever controller made it */
    store = n->shared_storage ?
            object_get_canonical_path(OBJECT(n->subsys)) : g_strdup(dev);
    backend = n->mbe && !n->cxl_dev ? n->mbe->size : 0;

    m = g_new0(FemuMemory, 1);
    m->path = g_strdup(dev);
    m->mode = femu_query_mode(n->femu_mode);
    m->backend_pinned = n->mbe && n->mbe->pinned;
    otail = &m->owners;
    ntail = &m->namespaces;

    femu_mem_put(&otail, seen, dev, FEMU_MEM_OWNER_KIND_CONTROLLER, &n->mem,
                 n->shared_storage ? 0 : backend);
    if (n->subsys) {
        g_autofree char *sub = object_get_canonical_path(OBJECT(n->subsys));

        femu_mem_put(&otail, seen, sub, FEMU_MEM_OWNER_KIND_SUBSYSTEM,
                     &n->subsys->mem, n->shared_storage ? backend : 0);
    }
    for (uint32_t nsid = 1; nsid <= n->namespace_limit; nsid++) {
        NvmeNamespace *ns = nvme_ns_allocated(n, nsid);
        g_autofree char *id = NULL;
        FemuMemNs *e;

        if (!ns) {
            continue;
        }
        id = g_strdup_printf("%s/ns%" PRIu32, store, nsid);
        femu_mem_put(&otail, seen, id, FEMU_MEM_OWNER_KIND_NAMESPACE,
                     &ns->mem, 0);
        e = g_new0(FemuMemNs, 1);
        e->nsid = nsid;
        e->mode = femu_query_mode(ns->femu_mode);
        e->attached = nvme_ns_attached(n, ns);
        QAPI_LIST_PREPEND(e->owners, g_strdup(id));
        /* an FTL that several namespaces share appears once in owners */
        if (ns->ssd && !ns->ssd_borrowed) {
            uint32_t nsh = ns->nr_ssd_shards > 1 ? ns->nr_ssd_shards : 1;

            for (uint32_t sh = 0; sh < nsh; sh++) {
                struct ssd *ssd = ns->nr_ssd_shards > 1 ? ns->ssd_shards[sh]
                                                        : ns->ssd;
                if (!ssd) {
                    continue;
                }
                g_autofree char *fid = g_strdup_printf("%s/ftl%" PRIu32, store,
                                                       ssd->mem_id);

                femu_mem_put(&otail, seen, fid, FEMU_MEM_OWNER_KIND_FTL,
                             &ssd->mem, 0);
                QAPI_LIST_PREPEND(e->owners, g_strdup(fid));
            }
        }
        /*
         * The owner of the backend slice, for a namespace that uses one.
         * The CSD memory namespace is the SLM arena of the controller.
         */
        /* only a namespace in the FDP endurance group uses its units */
        if (ns->endgrp && ns->endgrp->fdp.enabled && ns->fdp.phs) {
            QAPI_LIST_PREPEND(e->owners, object_get_canonical_path(
                                  OBJECT(n->subsys)));
        }
        if (NS_SLM(ns)) {
            QAPI_LIST_PREPEND(e->owners, g_strdup(dev));
        } else if (backend && !NS_KVSSD(ns) && !NS_CP(ns)) {
            QAPI_LIST_PREPEND(e->owners, g_strdup(store));
        }
        QAPI_LIST_APPEND(ntail, e);
    }

    return m;
}
