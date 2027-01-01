/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Namespace lifecycle, attachment and format */
#include "qemu/osdep.h"
#include "nvme.h"
#include "femu-sriov.h"
#include "femu-writes.h"
#include "femu-fsched.h"
#include "bbssd/ftl-qemu.h"
#include "kvssd/kvssd.h"
#include "ocssd/oc-timing.h"
#include "nvme-opal.h"
#include "system/qtest.h"
#include "system/tcg.h"
#include "qemu/host-utils.h"
#include "trace.h"
#include "admin-internal.h"

static void nvme_ns_format_changed(FemuCtrl *n, NvmeNamespace *ns)
{
    /* an allocated namespace changed for every controller (MI NAC) */
    femu_mi_latch_all(n, FEMU_MI_NAC);
    if (!nvme_ns_shared(n)) {
        nvme_ns_changed(n, ns->id, true);
        return;
    }
    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *ctrl = nvme_subsys_ctrl(n->subsys, i);

        if (ctrl && nvme_ns_attached(ctrl, ns)) {
            nvme_ns_changed(ctrl, ns->id, true);
        }
    }
}

/*
 * A format changes how many logical blocks the namespace has, so everything
 * sized in blocks has to be rebuilt: the per-block bitmaps are indexed by LBA
 * on every read and write, and a format from a large block size to a small one
 * used to leave them sized for the smaller count, which the next write walked
 * past.
 */
/*
 * Give @ns bitmaps for @blks blocks: @prep, taken before any namespace
 * changed, or new ones.
 */
/* the per-block maps of a namespace: util, uncorrectable, lost */
#define NVME_FMT_MAPS   3

static uint16_t nvme_format_resize(NvmeNamespace *ns, uint64_t blks,
                                   unsigned long **prep)
{
    bool loss = ns->ctrl->bb_params.rain_loss;
    unsigned long *util, *uncorrectable, *lost;
    unsigned long *sdc = NULL;
    unsigned long *util_pop = NULL;
    uint64_t pop_leaves = DIV_ROUND_UP(blks, NVME_BM_LEAF_BITS);
    uint64_t *kid = NULL;

    /* fallible, so Format and Create refuse rather than abort on no memory */
    util = prep ? prep[0] : nvme_bitmap_try_new(blks);
    uncorrectable = prep ? prep[1] : nvme_bitmap_try_new(blks);
    lost = prep ? prep[2] : (loss ? nvme_bitmap_try_new(blks) : NULL);
    util_pop = nvme_bitmap_try_new(pop_leaves);
    if (prep) {
        prep[0] = prep[1] = prep[2] = NULL;
    }
    /* a new format holds no spoiled block (sdc) */
    if (ns->ctrl->sdc) {
        sdc = nvme_bitmap_try_new(blks);
    }
    /* a format leaves every LBA deallocated: key id 0 */
    if (ns->kpio_kid) {
        kid = g_try_new0(uint64_t, blks);
    }
    if (!util || !uncorrectable || (pop_leaves && !util_pop) ||
        (loss && blks && !lost) ||
        (ns->ctrl->sdc && blks && !sdc) || (ns->kpio_kid && blks && !kid)) {
        nvme_bitmap_free(util, blks);
        nvme_bitmap_free(uncorrectable, blks);
        nvme_bitmap_free(util_pop, pop_leaves);
        nvme_bitmap_free(lost, blks);
        nvme_bitmap_free(sdc, blks);
        g_free(kid);
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    g_free(ns->kpio_kid);
    ns->kpio_kid = kid;

    nvme_bitmap_free(ns->util, ns->bitmap_blks);
    nvme_bitmap_free(ns->uncorrectable, ns->bitmap_blks);
    nvme_bitmap_free(ns->util_pop, ns->util_pop_leaves);
    nvme_bitmap_free(ns->lost, ns->bitmap_blks);
    nvme_bitmap_free(ns->sdc, ns->bitmap_blks);
    ns->util = util;
    ns->uncorrectable = uncorrectable;
    ns->util_pop = util_pop;
    ns->util_pop_leaves = pop_leaves;
    ns->lost = lost;
    ns->sdc = sdc;
    ns->bitmap_blks = blks;
    femu_lsi_zeroed(ns);

    return NVME_SUCCESS;
}

/*
 * Whether this namespace can be formatted as asked, decided without changing
 * anything. Every namespace a command names is put through this before any of
 * them is touched, so a refusal cannot leave some already reformatted.
 */
static uint16_t nvme_format_check(FemuCtrl *n, const NvmeIdNs *id_ns,
                                  uint8_t mode, uint8_t lba_idx,
                                  uint8_t meta_loc, uint8_t pil, uint8_t pi)
{
    uint16_t ms;

    /*
     * A format redefines the namespace in terms of logical blocks, which only
     * a plain block namespace is described by. Every other mode derives its
     * capacity from a geometry of its own -- zones, key space, or the physical
     * addresses an open-channel host manages itself -- and reformatting it
     * would leave the two disagreeing, or hand the host a size its own address
     * space does not have.
     */
    if (mode != FEMU_BBSSD_MODE && mode != FEMU_NOSSD_MODE) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }

    if (lba_idx > id_ns->nlbaf) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }

    ms = le16_to_cpu(id_ns->lbaf[lba_idx].ms);
    if (n->power_loss && (ms || pi ||
        ((uint64_t)n->bb_params.secsz * n->bb_params.secs_per_pg) %
        (1ULL << id_ns->lbaf[lba_idx].lbads))) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    if (pi) {
        /* the protection information is eight bytes of the metadata */
        if (!n->pi || pi > DPS_TYPE_3 || ms < 8) {
            return NVME_INVALID_FORMAT | NVME_DNR;
        }
        /* PIL set puts it in the first eight bytes, clear in the last */
        if (pil && !NVME_ID_NS_DPC_FIRST_EIGHT(id_ns->dpc)) {
            return NVME_INVALID_FORMAT | NVME_DNR;
        }
        if (!pil && !NVME_ID_NS_DPC_LAST_EIGHT(id_ns->dpc)) {
            return NVME_INVALID_FORMAT | NVME_DNR;
        }
        if (!((id_ns->dpc & 0x7) & (1 << (pi - 1)))) {
            return NVME_INVALID_FORMAT | NVME_DNR;
        }
    }
    if (meta_loc && ms && !NVME_ID_NS_MC_EXTENDED(id_ns->mc)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    if (!meta_loc && ms && !NVME_ID_NS_MC_SEPARATE(id_ns->mc)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }

    return NVME_SUCCESS;
}

/*
 * Namespaces that share a reclaim unit handle share the format, which RUAMW
 * counts in (NVM Command Set 1.2, 5.2.5): a Format of @ns to another index
 * while it shares a handle with a namespace that keeps its own is refused.
 */
static bool nvme_fdp_format_conflict(FemuCtrl *n, NvmeNamespace *ns,
                                     uint8_t lba_idx)
{
    if (!n->subsys || !n->subsys->endgrp.fdp.enabled || !ns->fdp.phs) {
        return false;
    }
    for (uint32_t i = 1; i <= n->namespace_limit; i++) {
        NvmeNamespace *o = nvme_ns_allocated(n, i);

        if (!o || o == ns || !o->fdp.phs ||
            NVME_ID_NS_FLBAS_INDEX(o->id_ns.flbas) == lba_idx) {
            continue;
        }
        for (uint16_t a = 0; a < ns->fdp.nphs; a++) {
            for (uint16_t b = 0; b < o->fdp.nphs; b++) {
                if (ns->fdp.phs[a] == o->fdp.phs[b]) {
                    return true;
                }
            }
        }
    }
    return false;
}

/*
 * A compute namespace has no format: a Format naming it is refused, and a
 * broadcast one passes it by (CP 4.1.2). A memory namespace has one format,
 * index 0, with no metadata or protection information (SLM 4.1.3).
 */
/*
 * Under FDP, the blocks of LBA format @lba_idx that @ns cannot take: a
 * reclaim unit holds at least one block, so RUAMW is never 0. With more
 * than one reclaim group, a block of an FTL namespace is whole NAND pages,
 * or a write of part of a page would move the rest of it into another
 * group (see bb_check_fdp_block()). The namespace's own mode decides, not
 * the controller's.
 */
static bool nvme_fdp_format_block_bad(FemuCtrl *n, NvmeNamespace *ns,
                                      uint8_t lba_idx)
{
    NvmeEnduranceGroup *eg = n->subsys ? &n->subsys->endgrp : NULL;
    uint64_t bs;

    if (!eg || !eg->fdp.enabled || lba_idx >= ARRAY_SIZE(ns->id_ns.lbaf)) {
        return false;
    }
    bs = 1ULL << ns->id_ns.lbaf[lba_idx].lbads;
    if (bs > eg->fdp.runs) {
        return true;
    }
    /* a pSLC unit (tier_mode=static) must hold a block too */
    if (bb_fdp_slc_blk_pgs(n) &&
        bs > eg->fdp.runs / n->bb_params.pgs_per_blk * bb_fdp_slc_blk_pgs(n)) {
        return true;
    }
    return eg->fdp.nrg > 1 && (NS_BBSSD(ns) || NS_CSD(ns)) &&
           bs % ((uint64_t)n->bb_params.secs_per_pg * n->bb_params.secsz);
}

static uint16_t nvme_format_check_ns(FemuCtrl *n, NvmeNamespace *ns,
                                     bool broadcast, uint8_t lba_idx,
                                     uint8_t meta_loc, uint8_t pil, uint8_t pi)
{
    uint16_t status;

    if (NS_CP(ns)) {
        return broadcast ? NVME_SUCCESS : NVME_INVALID_NSID | NVME_DNR;
    }
    if (NS_SLM(ns)) {
        return lba_idx || meta_loc || pil || pi ?
               NVME_INVALID_FORMAT | NVME_DNR : NVME_SUCCESS;
    }
    /* Both restore paths require the configured LBA format. */
    if ((n->persist_file || n->migratable) &&
        lba_idx != NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    status = nvme_format_check(n, &ns->id_ns, ns->femu_mode, lba_idx,
                               meta_loc, pil, pi);
    if (status == NVME_SUCCESS && nvme_fdp_format_block_bad(n, ns, lba_idx)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    return status;
}

static uint16_t nvme_format_namespace(NvmeNamespace *ns, uint8_t lba_idx,
                                      uint8_t meta_loc, uint8_t pil, uint8_t pi,
                                      uint8_t sec_erase, unsigned long **prep)
{
    NvmeIdNs *id_ns = &ns->id_ns;
    FemuCtrl *n = ns->ctrl;
    uint64_t blks;
    uint64_t mlen;
    uint8_t *mdata = NULL;
    uint16_t status;

    /* the memory of a memory namespace is cleared to zero (SLM 4.1.3) */
    if (NS_SLM(ns)) {
        femu_csd_slm_clear(n);
        return NVME_SUCCESS;
    }

    blks = ns->size / (1 << id_ns->lbaf[lba_idx].lbads);
    /*
     * The metadata store is sized to the new format and taken before anything
     * changes, so a format that cannot have it leaves the namespace as it was.
     */
    mlen = blks * le16_to_cpu(id_ns->lbaf[lba_idx].ms);
    if (mlen) {
        mdata = g_try_malloc0(mlen);
        if (!mdata) {
            return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        }
    }
    status = bbssd_drain_namespace(ns, femu_dev_now(n), NULL);
    if (status) {
        g_free(mdata);
        return status;
    }
    status = nvme_format_resize(ns, blks, prep);
    if (status != NVME_SUCCESS) {
        g_free(mdata);
        return status;
    }
    g_free(ns->mdata);
    ns->mdata = mdata;
    ns->mdata_len = mlen;
    nvme_ns_mem_maps(ns, blks);

    /*
     * The block count and the state sized to it are changed together. Nothing
     * observes them half-updated because the caller holds the pollers off for
     * the whole of this; without that, a shrinking format would expose a window
     * where the host still reads the old count against the new bitmaps.
     */
    id_ns->nuse = id_ns->ncap = id_ns->nsze = cpu_to_le64(blks);
    ns->id_ns.flbas = lba_idx | meta_loc;
    /*
     * PIL is never stored: with PI on, a set PIL was refused above (DPC bit
     * 3 is clear), and with PI off NVM 1.1 Figure 114 requires DPS 00h.
     */
    ns->id_ns.dps = pi;
    /* the copy the FTL and Flexible Data Placement size units by */
    ns->lbaf = id_ns->lbaf[lba_idx];
    ns->ns_blks = ns_blks(ns, lba_idx);
    nvme_ns_refresh_fdp(ns);
    nvme_ns_refresh_hints(ns->ctrl, ns);

    /*
     * A format ends the life of the data whatever the erase settings say, so
     * a read of any block must not return what was written before it. The
     * bitmaps above are already clear, which makes every block deallocated;
     * clear the backing store with them so a controller with the
     * deallocated-block error disabled reads zeros rather than stale data.
     */
    if (backend_has_payload(n->mbe)) {
        backend_mark_ckpt_dirty(n->mbe, ns->backend_offset, ns->size);
        backend_zero_range(n->mbe, ns->backend_offset, ns->size, true);
    }
    nvme_streams_release(ns, false);

    /* and the FTL must stop treating the old pages as live */
    if (NS_BBSSD(ns)) {
        bbssd_deallocate_all(ns);
    }

    return NVME_SUCCESS;
}

/*
 * The bitmaps a Format of every namespace gives each one, taken before any
 * namespace changes, or NULL when one cannot be had. Namespaces that share a
 * reclaim unit handle must not part with their common format (NVM Command
 * Set 1.2, 5.2.5), so under FDP a broadcast Format either changes them all
 * or none.
 */
static void nvme_format_prep_free(FemuCtrl *n, uint8_t lba_idx,
                                  unsigned long **prep)
{
    if (!prep) {
        return;
    }
    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = nvme_ns(n, i + 1);
        uint64_t blks = ns ? (ns->size >> ns->id_ns.lbaf[lba_idx].lbads) : 0;

        for (uint32_t m = 0; m < NVME_FMT_MAPS; m++) {
            nvme_bitmap_free(prep[NVME_FMT_MAPS * i + m], blks);
        }
    }
    g_free(prep);
}

static unsigned long **nvme_format_prepare(FemuCtrl *n, uint8_t lba_idx)
{
    unsigned long **prep = g_new0(unsigned long *,
                                  NVME_FMT_MAPS * n->namespace_limit);

    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = nvme_ns(n, i + 1);
        uint64_t blks;

        if (!ns) {
            continue;
        }
        blks = ns->size >> ns->id_ns.lbaf[lba_idx].lbads;
        unsigned long **p = prep + NVME_FMT_MAPS * i;

        p[0] = nvme_bitmap_try_new(blks);
        p[1] = nvme_bitmap_try_new(blks);
        if (n->bb_params.rain_loss) {
            p[2] = nvme_bitmap_try_new(blks);
        }
        if (!p[0] || !p[1] || (n->bb_params.rain_loss && blks && !p[2])) {
            nvme_format_prep_free(n, lba_idx, prep);
            return NULL;
        }
    }
    return prep;
}

/* an end-of-life admitted write the FTL has not finished, on any namespace */
static bool nvme_eol_busy(FemuCtrl *n)
{
    for (int i = 0; n->eol_admit && i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (ns->allocated && ns->ssd && (NS_BBSSD(ns) || NS_CSD(ns)) &&
            ssd_eol_requests(ns->ssd)) {
            return true;
        }
    }
    return false;
}

uint16_t nvme_format(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeNamespace *ns;
    unsigned long **prep = NULL;
    uint16_t status = NVME_SUCCESS;
    bool resume;
    bool modified = false;
    uint8_t ev[12] = { 0 };
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint32_t nsid = le32_to_cpu(cmd->nsid);

    uint8_t lba_idx = dw10 & 0xf;
    uint8_t meta_loc = dw10 & 0x10;
    uint8_t pil = (dw10 >> 5) & 0x8;
    uint8_t pi = (dw10 >> 5) & 0x7;
    /* SES is bits 11:9; bit 8 is PIL, which used to be read as an erase */
    uint8_t sec_erase = (dw10 >> 9) & 0x7;

    if (nsid != NVME_NSID_BROADCAST) {
        if (!nvme_nsid_valid(n, nsid)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        if (!nvme_ns_allocated(n, nsid)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }
    /* Only legacy LBA formats with 16-bit guards; no ELBAF or 64-bit PI. */
    if (n->pi && (dw10 & (3 << 12))) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    /*
     * No erase, a user data erase, or a cryptographic erase when FNA has
     * CRYES; 011b and above are reserved (Base 2.3, Figure 193).
     */
    if (sec_erase > 2 ||
        (sec_erase == 2 && !(n->id_ctrl.fna & NVME_FNA_CRYES))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* FNA 0: a Format changes only the namespaces it names */
    status = femu_wp_scope(n, nsid);
    if (status) {
        return status;
    }
    /* Figure 145: not the namespace being sanitized, nor all of them */
    if (femu_sanns_busy(n) &&
        (nsid == NVME_NSID_BROADCAST || nsid == n->san_ns_target)) {
        return NVME_SANITIZE_NS_IN_PROGRESS;
    }

    /*
     * Decide on every namespace before touching any of them. This used to
     * format each in turn and return on the first refusal, so a controller
     * mixing command sets could lose the data of the namespaces already done
     * and still report that the command failed.
     */
    if (nsid == 0xffffffff) {
        for (uint32_t i = 0; i < n->namespace_limit; ++i) {
            if (!nvme_ns(n, i + 1)) {
                continue;
            }
            status = nvme_format_check_ns(n, &n->namespaces[i], true,
                                          lba_idx, meta_loc, pil, pi);
            if (status != NVME_SUCCESS) {
                return status;
            }
        }
    } else {
        status = nvme_format_check_ns(n, &n->namespaces[nsid - 1], false,
                                      lba_idx, meta_loc, pil, pi);
        if (status != NVME_SUCCESS) {
            return status;
        }
        if (nvme_fdp_format_conflict(n, &n->namespaces[nsid - 1], lba_idx)) {
            return NVME_INVALID_FORMAT | NVME_DNR;
        }
    }

    /* x-opal: no write-locked LBA is formatted (SIIS 6.7.3) */
    if (n->opal_tper && !femu_opal_format_ok(n)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    /*
     * kpio: no cryptographic erase of a managed namespace (KPIO SSC 5.8);
     * a broadcast checks every namespace before any changes.
     */
    if (sec_erase == 2 && !femu_kpio_format_ok(n, nsid)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }

    if (nsid == NVME_NSID_BROADCAST && n->subsys &&
        n->subsys->endgrp.fdp.enabled) {
        prep = nvme_format_prepare(n, lba_idx);
        if (!prep) {
            return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        }
    }

    /*
     * The bitmaps about to be replaced are indexed by every read and write, so
     * no poller may be inside a sweep while they are swapped and the backing
     * store is cleared. x-opal also drains the I/O taken, so none runs in
     * the new format, and publishes the new geometry before I/O resumes.
     */
    if (n->opal_tper) {
        if (!femu_opal_quiet(n, &resume)) {
            nvme_format_prep_free(n, lba_idx, prep);
            return NVME_CMD_SEQ_ERROR | NVME_DNR;
        }
    } else {
        resume = nvme_pause_pollers(n);
    }

    /*
     * A staged fused Write must not land in the new format. NULL names all
     * namespaces, so a detached one is passed as allocated.
     */
    femu_fused_retire(n, nsid == 0xffffffff ? NULL :
                      &n->namespaces[nsid - 1], NVME_FORMAT_IN_PROGRESS);

    /*
     * A write admitted against the end-of-life reserve was costed in the LBA
     * format it came in, and a Write Zeroes or deallocation still queued for
     * the FTL would run in the new one. Base 2.3 lets a Format abort with
     * Command Sequence Error while I/O is processed for the namespace.
     */
    if (nvme_eol_busy(n)) {
        if (n->opal_tper) {
            femu_opal_loud(n, resume);
        } else {
            nvme_resume_pollers(n, resume);
        }
        nvme_format_prep_free(n, lba_idx, prep);
        return NVME_CMD_SEQ_ERROR | NVME_DNR;
    }

    /*
     * plm: NDWIN before the drain, with no event (design D2). A Format
     * that fails after this point stays in NDWIN, by design: the window
     * moved before any media work, and a failed Format may have done
     * some. The host selects DTWIN again.
     */
    femu_plm_format(n);

    /* validated, and nothing changed yet: Format NVM Start (Figure 245) */
    stl_le_p(ev, nsid);
    ev[4] = n->id_ctrl.fna;
    stl_le_p(ev + 8, dw10);
    femu_pel_log(n, NVME_PEL_FORMAT_START, 1, ev, 12);

    if (nsid == 0xffffffff) {
        for (uint32_t i = 0; i < n->namespace_limit; ++i) {
            ns = nvme_ns(n, i + 1);
            /* a format has no effect on a compute namespace (CP 4.1.2) */
            if (!ns || NS_CP(ns)) {
                continue;
            }
            status = nvme_format_namespace(ns, lba_idx, meta_loc, pil, pi,
                                           sec_erase, prep ?
                                           prep + NVME_FMT_MAPS * i : NULL);
            if (status != NVME_SUCCESS) {
                break;
            }
            nvme_ns_format_changed(n, ns);
            modified = true;
        }
    } else {
        ns = &n->namespaces[nsid - 1];
        status = nvme_format_namespace(ns, lba_idx, meta_loc, pil, pi,
                                       sec_erase, NULL);
        modified = status == NVME_SUCCESS;
        if (modified) {
            nvme_ns_format_changed(n, ns);
        }
    }

    /*
     * Format NVM Completion (Figure 246), only if something changed. A
     * namespace that refuses changes nothing, so a failure after one did is
     * an incomplete format. The status is the completion's, without phase.
     */
    if (modified) {
        memset(ev, 0, sizeof(ev));
        stl_le_p(ev, nsid);
        ev[5] = status == NVME_SUCCESS ? 0 : 0x3;
        stw_le_p(ev + 8, status << 1);
        femu_pel_log(n, NVME_PEL_FORMAT_COMPLETION, 2, ev, 12);
    }

    if (n->opal_tper) {
        /* the data is gone, so the keys go too (x-opal has one namespace) */
        if (modified && sec_erase == 2) {
            femu_opal_rekey(n->opal_tper);
        }
        femu_opal_publish(n);
        femu_opal_loud(n, resume);
    } else {
        nvme_resume_pollers(n, resume);
    }

    /* what a namespace that failed first did not take */
    nvme_format_prep_free(n, lba_idx, prep);

    return status;
}

/*
 * Only qtest can seed otherwise transient queue states. Use SQ-owned requests
 * so completion, CQ pressure and recycling follow the normal dataplane paths.
 */
static void nvme_qtest_seed_ns_requests(FemuCtrl *n)
{
    NvmeRequest *held[9];
    NvmeRequest *req;
    NvmeSQueue *sq;
    int i;
    int p;

    assert(!n->dataplane_started);
    assert(n->sq[1] && n->sq[2] && n->cpl_backlog);
    for (i = 0; i < ARRAY_SIZE(held); i++) {
        sq = n->sq[1 + (i + 1) % 2];
        req = QTAILQ_FIRST(&sq->req_list);
        assert(req);
        QTAILQ_REMOVE(&sq->req_list, req, entry);
        memset(req, 0, sizeof(*req));
        req->sq = sq;
        req->ns = &n->namespaces[i < 5 ? 0 : 1];
        req->cmd_opcode = NVME_CMD_FLUSH;
        req->cqe.cid = cpu_to_le16(0x8000 + i);
        req->expire_time = i < 5 ? INT64_MAX : 0;
        req->status = i == 3 ? NVME_LBA_RANGE : NVME_SUCCESS;
        req->cqe.n.result = cpu_to_le32(0x100 + i);
        /* Completed survivor backlogs have already released their payloads. */
        if (i < 8) {
            req->dsm_ranges = g_new0(NvmeDsmRange, 1);
            req->dsm_nr_ranges = 1;
        }
        p = nvme_sq_poller(n, sq);
        switch (i < 5 ? i : i - 5) {
        case 0:
            femu_ring_enqueue(n->to_ftl[p], (void **)&req, 1);
            break;
        case 1:
            femu_ring_enqueue(n->use_ftl_thread || i < 5 ?
                              n->to_poller[p] : n->to_ftl[p],
                              (void **)&req, 1);
            break;
        case 2:
            femu_cplq_insert_mode(n->pq[p], req, req->expire_time,
                                  femu_io_exact_clock(n));
            break;
        case 3:
            nvme_backlog_push(req);
            break;
        case 4:
            QTAILQ_INSERT_TAIL(&n->cq[sq->cqid]->req_list, req, entry);
            break;
        }
    }
}

static uint16_t nvme_ns_cmd_error(FemuCtrl *n, NvmeCmd *cmd, uint16_t status,
                                  uint64_t info)
{
    status |= NVME_DNR;
    nvme_set_error_info(n, 0, cmd->cid, status, 0xffff, 0,
                        le32_to_cpu(cmd->nsid), info,
                        cmd->opcode, NVME_CSI_NVM);
    return status;
}

/* Figure 244: reserved fields stay zero, including delete-all attributes. */
static void nvme_pel_ns_change(FemuCtrl *n, NvmeCmd *cmd, const NvmeIdNs *id,
                                uint32_t nsid)
{
    uint8_t ev[48] = { 0 };

    stl_le_p(ev, le32_to_cpu(cmd->cdw10));
    if (id) {
        memcpy(ev + 8, &id->nsze, 8);
        memcpy(ev + 24, &id->ncap, 8);
        ev[32] = id->flbas;
        ev[33] = id->dps;
        ev[34] = id->nmic;
        memcpy(ev + 40, &id->nvmsetid, 2);
        memcpy(ev + 42, &id->endgid, 2);
    }
    stl_le_p(ev + 44, nsid);
    femu_pel_log(n, NVME_PEL_CHANGE_NS, 2, ev, sizeof(ev));
}

uint16_t nvme_ns_mgmt(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    FemuCtrl *storage = nvme_ns_shared(n) ? n->subsys->storage : n;
    uint32_t sel = le32_to_cpu(cmd->cdw10) & 0xf;
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    uint32_t allocated = 0;
    NvmeIdNs id;
    NvmeIdNs caps;
    uint8_t idx;
    uint64_t bytes;
    uint64_t unit = 4096;
    NvmeNamespace *ns;
    Error *err = NULL;
    uint64_t nsze;
    uint16_t status;
    bool resume;
    int ret;

    if (!nvme_ns_mgmt_cmds(n)) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    if (sel == 1) {
        bool all = nsid == NVME_NSID_BROADCAST;
        uint32_t first = all ? 1 : nsid;
        uint32_t last = all ? n->namespace_limit : nsid;
        uint32_t ctrls = nvme_ns_shared(n) ? NVME_MAX_CONTROLLERS : 1;

        if (!nvme_nsid_valid(n, nsid)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        ns = all ? NULL : nvme_ns_allocated(n, nsid);
        if (!all) {
            if (!ns) {
                return NVME_INVALID_FIELD | NVME_DNR;
            }
            id = ns->id_ns;
        } else {
            while (first <= last && !nvme_ns_allocated(n, first)) {
                first++;
            }
        }
        resume = nvme_pause_pollers(n);
        /*
         * Detach requests while all namespace objects are still live.
         * A broadcast visits each controller's pending work just once.
         */
        for (uint32_t c = 0; first <= last && c < ctrls; c++) {
            FemuCtrl *ctrl = nvme_ns_shared(n) ?
                             nvme_subsys_ctrl(n->subsys, c) : n;

            if (!ctrl) {
                continue;
            }
            if (qtest_enabled() && ctrl->test_ns_seed) {
                ctrl->test_ns_seed = false;
                nvme_qtest_seed_ns_requests(ctrl);
            }
            nvme_retire_ns_requests(ctrl, ns);
            for (uint32_t i = first; i <= last; i++) {
                NvmeNamespace *slot = nvme_ns_allocated(n, i);

                if (!slot) {
                    continue;
                }
                if (nvme_ns_attached(ctrl, slot)) {
                    /* No notice to the controller issuing Delete. */
                    nvme_ns_changed(ctrl, i, ctrl != n);
                    nvme_ana_ns_change(ctrl, i);
                }
                if (nvme_ns_shared(n)) {
                    clear_bit(i - 1, ctrl->attached_ns);
                }
            }
        }
        /* A successful broadcast can leave an empty list unchanged. */
        if (first <= last) {
            nvme_ns_destroy(n, ns);
            femu_mi_latch_all(n, FEMU_MI_NAC);
        }
        nvme_pel_ns_change(n, cmd, all ? NULL : &id, nsid);
        nvme_resume_pollers(n, resume);
        return NVME_SUCCESS;
    }
    if (sel || nsid) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (le32_to_cpu(cmd->cdw11) >> 24 != NVME_CSI_NVM) {
        return NVME_IOCS_NOT_SUPPORTED | NVME_DNR;
    }
    status = dma_write_prp(n, (uint8_t *)&id, sizeof(id),
                           le64_to_cpu(cmd->dptr.prp1),
                           le64_to_cpu(cmd->dptr.prp2));
    if (status) {
        return status;
    }
    nsze = le64_to_cpu(id.nsze);
    if (!nsze || !id.ncap || le64_to_cpu(id.ncap) > nsze) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (le64_to_cpu(id.ncap) != nsze) {
        return NVME_NS_THIN_PROVISION | NVME_DNR;
    }
    nvme_ns_common_identify(n, &caps);
    idx = NVME_ID_NS_FLBAS_INDEX(id.flbas);
    if ((id.flbas & 0xe0) || (id.dps & ~0xf) || (!n->pi && id.dps)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    status = nvme_format_check(n, &caps, n->femu_mode, idx, id.flbas & 0x10,
                               id.dps & DPS_FIRST_EIGHT,
                               id.dps & DPS_TYPE_MASK);
    if (status) {
        /* Base 2.3 Figure 386 uses Format's Invalid Format status (10Ah). */
        return status;
    }
    if ((id.nmic & ~(nvme_ns_shared(n) ? 1 : 0)) ||
        id.nvmsetid || id.endgid) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (ldl_le_p((uint8_t *)&id + 92)) {
        return NVME_ANA_GROUP_INVALID | NVME_DNR;
    }
    if (nsze > (UINT64_MAX >> caps.lbaf[idx].lbads)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    bytes = nsze << caps.lbaf[idx].lbads;
    if (BBSSD(n)) {
        unit = (uint64_t)storage->bb_params.secs_per_pg *
               storage->bb_params.secsz;
    }
    if (bytes > UINT64_MAX - (unit - 1)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    bytes = DIV_ROUND_UP(bytes, unit) * unit;
    for (nsid = 1; nsid <= n->namespace_limit; nsid++) {
        if (!nvme_ns_allocated(n, nsid)) {
            break;
        }
    }
    if (nsid > n->namespace_limit) {
        return NVME_NS_ID_UNAVAILABLE | NVME_DNR;
    }
    if (BBSSD(n)) {
        NvmeNamespace candidate = { .id = nsid, .size = bytes };

        for (uint32_t i = 0; i < n->namespace_limit; i++) {
            allocated += n->namespaces[i].allocated;
        }
        if (allocated >= storage->bbssd_ns_limit) {
            return NVME_NS_ID_UNAVAILABLE | NVME_DNR;
        }
        /* A free backend extent may still exceed one FTL's usable capacity. */
        if (bb_check_capacity(storage, &candidate, &err)) {
            error_free(err);
            return nvme_ns_cmd_error(n, cmd, NVME_NS_INSUFFICIENT_CAP, bytes);
        }
    }
    resume = nvme_pause_pollers(n);
    ret = nvme_ns_create(n, nsid, nsze, id.flbas, n->femu_mode, false,
                         &err);
    if (!ret && nvme_ns_shared(n)) {
        nvme_ns_allocated(n, nsid)->id_ns.nmic = id.nmic;
    }
    if (!ret && n->pi) {
        ns = nvme_ns_allocated(n, nsid);
        status = nvme_format_namespace(ns, idx, id.flbas & 0x10,
                                       id.dps & DPS_FIRST_EIGHT,
                                       id.dps & DPS_TYPE_MASK, 0, NULL);
        if (status) {
            nvme_ns_destroy(n, ns);
        }
    }
    nvme_resume_pollers(n, resume);
    error_free(err);
    if (ret == -ENOSPC) {
        return nvme_ns_cmd_error(n, cmd, NVME_NS_INSUFFICIENT_CAP, bytes);
    }
    if (ret) {
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    if (status) {
        return status;
    }
    femu_mi_latch_all(n, FEMU_MI_NAC);
    nvme_pel_ns_change(n, cmd, &id, nsid);
    cqe->n.result = cpu_to_le32(nsid);
    return NVME_SUCCESS;
}

uint16_t nvme_ns_attachment(FemuCtrl *n, NvmeCmd *cmd)
{
    uint16_t list[2048];
    uint32_t sel = le32_to_cpu(cmd->cdw10) & 0xf;
    NvmeNamespace *ns;
    uint16_t status;
    uint16_t count;
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    bool resume;

    if (!nvme_ns_mgmt_cmds(n)) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    if (sel > 1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!nvme_nsid_valid(n, nsid) || nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    ns = nvme_ns_allocated(n, nsid);
    if (!ns) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    status = dma_write_prp(n, (uint8_t *)list, sizeof(list),
                           le64_to_cpu(cmd->dptr.prp1),
                           le64_to_cpu(cmd->dptr.prp2));
    if (status) {
        return status;
    }
    count = le16_to_cpu(list[0]);
    if (!count || count >= ARRAY_SIZE(list)) {
        return nvme_ns_cmd_error(n, cmd, NVME_CTRL_LIST_INVALID, 0);
    }
    /* Validate every target before mutating the attachment set. */
    for (uint16_t i = 1; i <= count; i++) {
        uint16_t id = le16_to_cpu(list[i]);
        FemuCtrl *ctrl = nvme_ns_shared(n) ? nvme_subsys_ctrl(n->subsys, id) :
                         id == n->cntlid ? n : NULL;

        if (!ctrl || (i > 1 && id <= le16_to_cpu(list[i - 1]))) {
            return nvme_ns_cmd_error(n, cmd, NVME_CTRL_LIST_INVALID, 2 * i);
        }
        if (nvme_ns_attached(ctrl, ns) == !sel) {
            return nvme_ns_cmd_error(n, cmd,
                                    sel ? NVME_NS_NOT_ATTACHED :
                                    NVME_NS_ALREADY_ATTACHED, 2 * i);
        }
    }
    if (!sel && nvme_ns_shared(n) && !(ns->id_ns.nmic & 1)) {
        if (count > 1) {
            return nvme_ns_cmd_error(n, cmd, NVME_NS_PRIVATE, 2);
        }
        for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
            FemuCtrl *ctrl = nvme_subsys_ctrl(n->subsys, i);

            if (ctrl && nvme_ns_attached(ctrl, ns)) {
                return nvme_ns_cmd_error(n, cmd, NVME_NS_PRIVATE, 2);
            }
        }
    }
    resume = nvme_pause_pollers(n);
    for (uint16_t i = 1; i <= count; i++) {
        FemuCtrl *ctrl = nvme_ns_shared(n) ?
                        nvme_subsys_ctrl(n->subsys, le16_to_cpu(list[i])) : n;

        if (sel) {
            nvme_retire_ns_requests(ctrl, ns);
        }
        if (nvme_ns_shared(n)) {
            if (sel) {
                clear_bit(nsid - 1, ctrl->attached_ns);
            } else {
                set_bit(nsid - 1, ctrl->attached_ns);
            }
        } else {
            ns->attached = !sel;
        }
        nvme_ns_changed(ctrl, ns->id, true);
        nvme_ana_ns_change(ctrl, ns->id);
    }
    nvme_resume_pollers(n, resume);
    femu_lsi_topology();
    return NVME_SUCCESS;
}

/*
 * Get LBA Status (NVM 1.2, 4.2.1). The blocks a read would fail on here are
 * the ones a Write Uncorrectable marked, and a write clears them, so the
 * tracked list and a scan are the same thing: action types 10h and 11h both
 * report runs of the uncorrectable map (LBARS 011b), and 02h reports runs of
 * allocated blocks (010b). Runs are as long as possible; CMPC says whether
 * more remained than MNDW had room for.
 */
uint16_t nvme_get_lba_status(FemuCtrl *n, NvmeCmd *cmd)
{
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    uint64_t slba = (uint64_t)le32_to_cpu(cmd->cdw11) << 32 |
                    le32_to_cpu(cmd->cdw10);
    uint64_t len = ((uint64_t)le32_to_cpu(cmd->cdw12) + 1) * 4;
    uint32_t dw13 = le32_to_cpu(cmd->cdw13);
    uint8_t atype = dw13 >> 24;
    uint32_t rl = dw13 & 0xffff;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint8_t header[8] = { 0 };
    uint8_t batch[4096];
    FemuReportCursor body = { .offset = sizeof(header) };
    FemuReportCursor head = { 0 };
    QEMUSGList qsg;
    QEMUIOVector iov;
    uint16_t status;
    uint32_t used = 0;
    NvmeNamespace *ns;
    unsigned long *map;
    uint64_t nsze, end, lba;
    uint32_t room, nlsd = 0;
    uint8_t lbars;

    if (!nvme_nsid_valid(n, nsid) || nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    ns = nvme_ns(n, nsid);
    if (!ns) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /* not in Figure 671 */
    if (femu_wp(ns)) {
        return NVME_NS_WRITE_PROTECTED | NVME_DNR;
    }
    /* Figure 145 */
    if (qatomic_read(&ns->san_busy)) {
        return NVME_SANITIZE_NS_IN_PROGRESS;
    }
    switch (atype) {
    case 0x10:
    case 0x11:
        map = ns->uncorrectable;
        lbars = 0x3;
        break;
    case 0x02:
        map = ns->util;
        lbars = 0x2;
        break;
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    nsze = le64_to_cpu(ns->id_ns.nsze);
    if (slba >= nsze) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    if (!map) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (nvme_check_mdts(n, len) || len > UINT32_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* Resolve the entire PRP list before emitting any descriptor. */
    status = nvme_map_prp(&qsg, &iov, prp1, prp2, len, n);
    if (status) {
        return status;
    }
    end = rl ? slba + MIN(nsze - slba, rl) : nsze;
    room = len < sizeof(header) ? 0 : (len - sizeof(header)) / 16;
    header[4] = 0x2;                    /* COMPLETE unless a run is left out */
    for (lba = slba; lba < end; ) {
        uint64_t first = find_next_bit(map, end, lba);
        uint64_t last;
        uint8_t *d;

        if (first >= end) {
            break;
        }
        /* test: a write clears the start bit between the two searches */
        if (n->lsi_gls_race && map == ns->uncorrectable) {
            n->lsi_gls_race = false;
            femu_lsi_clear(ns, first, 1);
        }
        last = find_next_zero_bit(map, end, first);
        if (last == first) {
            /* a write cleared the bit after the first search */
            lba = first + 1;
            continue;
        }
        if (nlsd == room) {
            header[4] = 0x1;               /* INCOMPLETE */
            break;
        }
        /* the block count is 32 bits and 0's based */
        last = first + MIN(last - first, (uint64_t)UINT32_MAX + 1);
        if (used == sizeof(batch)) {
            status = femu_report_append(n, &qsg, &iov, &body, batch, used);
            if (status) {
                goto out;
            }
            used = 0;
        }
        d = batch + used;
        memset(d, 0, 16);
        used += 16;
        stq_le_p(d, first);
        stl_le_p(d + 8, last - first - 1);
        /* 011b only when Write Uncorrectable was the last write of each */
        d[13] = map == ns->uncorrectable && ns->lost &&
                find_next_bit(ns->lost, last, first) < last ? 0x1 : lbars;
        nlsd++;
        lba = last;
    }
    status = femu_report_append(n, &qsg, &iov, &body, batch, used);
    if (!status && len > sizeof(header)) {
        uint32_t pad = len - sizeof(header) - 16 * nlsd;

        status = femu_report_append(n, &qsg, &iov, &body, NULL, pad);
    }
    if (!status) {
        stl_le_p(header, nlsd);
        status = femu_report_append(n, &qsg, &iov, &head, header,
                                    MIN(len, sizeof(header)));
    }
out:
    dma_unmap(&qsg, &iov);
    return status;
}
