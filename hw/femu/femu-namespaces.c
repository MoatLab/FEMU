/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Namespace storage lifecycle. Boot and Namespace Management share format,
 * metadata and release paths. The admin layer owns attachment and notices.
 */
#include "qemu/osdep.h"
#include "qemu/bitmap.h"
#include "qemu/error-report.h"
#include "system/qtest.h"
#include "nvme.h"
#include "femu-internal.h"
#include "femu-freeze.h"
#include "nvme-opal.h"

void nvme_ns_init_identify(FemuCtrl *n, NvmeIdNs *id_ns)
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

void nvme_ns_release(FemuCtrl *n, NvmeNamespace *ns)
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

int nvme_init_namespace(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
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

/* a KV timing knob other than the default is set */
bool femu_kv_timing_set(FemuCtrl *n)
{
    return (n->kv_timing && strcmp(n->kv_timing, "media")) ||
           n->kv_model_coeffs;
}

int nvme_init_namespaces(FemuCtrl *n, Error **errp)
{
    g_autofree uint64_t *ns_sizes = NULL;
    g_autofree uint8_t *ns_modes = NULL;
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
            return 1;
        }
        /* KV has no read reclaim and advances its write pointer itself */
        if (femu_pd_actions_on(n) && ns_modes[i] == FEMU_KVSSD_MODE) {
            error_setg(errp, "femu: pd_open_read_limit and pd_open_close_sec "
                       "need bbssd or CSD namespaces; namespace %u is KV",
                       i + 1);
            return 1;
        }
        /* the other modes build their own media timing */
        if (femu_onfi_on(n) && ns_modes[i] != FEMU_BBSSD_MODE &&
            ns_modes[i] != FEMU_CSD_MODE && ns_modes[i] != FEMU_KVSSD_MODE) {
            error_setg(errp, "femu: onfi_mode needs bbssd, CSD or KV "
                       "namespaces; namespace %u is not one", i + 1);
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
            return 1;
        }
        /*
         * Open-Channel keeps its tables on the controller and cannot be one mode
         * among several, so it stays a single-namespace controller.
         */
        if (n->num_namespaces > 1 && ns_modes[i] == FEMU_OCSSD_MODE) {
            error_setg(errp, "ocssd supports a single namespace");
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
                return 1;
            }
        }
        if (n->subsys && n->subsys->endgrp.fdp.enabled) {
            error_setg(errp, "meta: not supported with placement (fdp)");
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
            return 1;
        }
        if (femu_csd_check_namespaces(n, n_csd, errp)) {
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
                return 1;
            }
        }
        if (n->csd_params.preempt && !n->csd_params.time_slice) {
            error_setg(errp, "csd_preempt requires time_slice > 0");
            return 1;
        }
        if (n->csd_params.pause && !n_csd) {
            error_setg(errp, "csd_pause needs a CSD namespace");
            return 1;
        }
        if (n->csd_params.pause &&
            (n->csd_params.pause_max_ms == 0 ||
             n->csd_params.pause_max_ms > 60000)) {
            error_setg(errp, "CSD csd_pause_max_ms must be in range "
                       "[1, 60000]");
            return 1;
        }
        if (n->csd_params.pause && !femu_freeze_init(errp)) {
            return 1;
        }
        /* the Timestamp now runs on the device clock; start it from there */
        if (n->csd_params.pause) {
            nvme_timestamp_set(n, 0, 0);
        }
    }

    if (femu_kv_index_check(n, errp)) {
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

        /*
         * the zone geometry properties are shared; each zoned namespace keeps
         * its own copy of the limits it enforces
         */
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
            return 1;
        }
    }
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

/*
 * The allocation map and the uncorrectable-block map of every namespace. They
 * are sized from the block count, so a large device leaks tens of megabytes per
 * add and remove without this.
 */
void nvme_release_namespaces(FemuCtrl *n)
{
    int i;

    for (i = 0; n->namespaces && i < n->namespace_limit; i++) {
        nvme_ns_release(n, &n->namespaces[i]);
    }
}
