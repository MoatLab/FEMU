/*
 * bbssd FTL <-> uniform NAND media-layer bridge.
 *
 * Decodes the bbssd ppa into the media's normalized NandLoc, builds the media
 * config from ssdparams, and provides the ssd_advance_status wrapper the datapath
 * and GC call. The timing math lives in hw/femu/nand/nand-media.c; this file only
 * adapts bbssd's geometry and per-resource state to that API.
 */
#include "qemu/osdep.h"
#include "ftl.h"
#include "../nand/onfi.h"
#include "ftl-internal.h"
#include "../femu-plugin-loader.h"
#include "ftl-tier.h"
#include "ftl-qemu.h"

/*
 * Program disturb ECC tiers for a read of @ppa: an opt-in sensitivity model,
 * with tier counts the user picks rather than ones fitted to measured error
 * rates. The bottom wordlines of a block take pd_edge_tiers, and a block that
 * is only part programmed takes pd_open_tiers.
 */
static uint8_t bb_pd_tiers(struct ssd *ssd, struct ppa *ppa, int cell)
{
    struct ssdparams *spp = &ssd->sp;
    struct nand_block *blk;
    int tiers = 0;

    if (spp->pd_edge_wls &&
        ppa->g.pg / (cell ? cell : spp->pd_wl_pages) < spp->pd_edge_wls) {
        tiers += spp->pd_edge_tiers;
    }
    if (spp->pd_open_tiers) {
        blk = get_blk(ssd, ppa);
        if (blk->wp > 0 && blk->wp < spp->pgs_per_blk) {
            tiers += spp->pd_open_tiers;
        }
    }
    return (uint8_t)tiers;
}

/*
 * Decode a bbssd ppa into the media's normalized NandLoc. @data is false for a
 * translation page access, which addresses a placeholder block: it keeps the
 * wear and close-time age and takes no program disturb term.
 */
static NandLoc bb_decode_loc(struct ssd *ssd, struct ppa *ppa, uint64_t stime,
                             bool data)
{
    int ct = ssd_ctrl(ssd) ? ssd_ctrl(ssd)->nand_cell_type : 0;

    if (unlikely(ssd->mixed_nand)) {
        ct = get_line(ssd, ppa)->cell;
    }
    NandLoc loc = {
        .ch = ppa->g.ch, .lun = ppa->g.lun, .pl = ppa->g.pl,
        .blk = ppa->g.blk, .pg = ppa->g.pg,
        /*
         * With a cell type set, the media layer uses table timing, so report the
         * real flash type and the paired page type. Otherwise flash_type is 0
         * (flat timing) and page_type is the pg-modulo-bits-per-cell value, which
         * only the optional pgtype_lat program-latency model consumes.
         */
        .flash_type = (uint8_t)ct,
        .page_type = ct ? get_page_type(ct, ppa->g.pg) :
                     (uint8_t)(ppa->g.pg % (ssd->sp.cell_pages ?
                                            ssd->sp.cell_pages : 3)),
        /* Avoid a block lookup when timing is independent of wear. */
        .pe_cycles = (ssd->sp.ecc_step_ns || ssd->media.cfg.wear_ppm_per_pe ||
                      ssd->media.cfg.jitter_ppm || ssd->media.cfg.tail_ppm) ?
                     (uint32_t)get_blk(ssd, ppa)->erase_cnt : 0,
        .age_sec = 0,
    };

    /* a page of a pSLC tier line takes the pSLC timing row */
    if (unlikely(ssd->tier)) {
        ftl_tier_decode(ssd, ppa, &loc);
    } else if (unlikely(ssd->slc_blk_pgs) && ssd->fdp_enabled && data) {
        FemuReclaimUnit *ru = get_line(ssd, ppa)->my_ru;

        /*
         * And a data page of an FDP pSLC unit. A dftl translation access
         * under FDP names a placeholder page that no unit holds.
         */
        if (ru && ru->slc) {
            loc.flash_type = SLC;
            loc.page_type = SLC_PAGE;
        }
    }

    /*
     * Charge leaks with time as well as with wear, so how long the data has sat
     * programmed feeds the same correction model. close_time is when the line
     * filled; a line still being written has none yet.
     */
    if (ssd->sp.ecc_step_ns && ssd->sp.ecc_retention_sec) {
        struct line *line = get_line(ssd, ppa);
        /*
         * With pd_open_age the age starts at the line's first program, so data
         * in a line still being written ages too, and a close does not start
         * it again. One time per line makes later pages look older than they
         * are.
         */
        uint64_t from = data && ssd->sp.pd_open_age ? line->open_time :
                        line->close_time;
        uint64_t age = ssd_data_age_ns(ssd, from, stime) /
                       NANOSECONDS_PER_SECOND;

        loc.age_sec = (uint32_t)MIN(age, UINT32_MAX);
    }
    if (data && ssd->sp.ecc_step_ns) {
        loc.extra_tiers = bb_pd_tiers(ssd, ppa, ct);
    }
    return loc;
}

/*
 * Translation-page traffic at a placeholder address (FDP, KV) takes no
 * media effects: no read stress, no program disturb term, age from the
 * close time only. A TP at its real address (TP_IO) takes them as data.
 */
static inline bool bb_io_meta(int type)
{
    return type == MAP_IO;
}

/*
 * The worker has exclusive access here. Publish stress to the admin
 * log reader and return the previous count for the read error model.
 */
static inline uint64_t bb_note_block_read(struct nand_block *blk)
{
    uint64_t reads = qatomic_read(&blk->read_cnt);

    qatomic_set(&blk->read_cnt, reads + 1);
    return reads;
}

/* These settings are fixed for the lifetime of the FTL. */
bool bb_inline_supported(struct ssd *ssd)
{
    struct ssdparams *sp = &ssd->sp;
    NandMedia *m = &ssd->media;

    return !sp->gc_pace && !sp->mp_read && ssd->nr_shards <= 1 &&
           m->cfg.policy.array_contend == NAND_CONTEND_LUN_ONLY &&
           m->cfg.policy.channel_mode == NAND_CH_OFF && !m->susp &&
           !m->cfg.channel_mw && !m->die_stat && !m->cfg.jitter_ppm &&
           !m->cfg.tail_ppm && !sp->ecc_step_ns && !sp->pd_open_close_sec &&
           !sp->pd_open_read_limit && !sp->read_reclaim_limit &&
           !sp->retention_limit_sec && !sp->prog_oneshot &&
           !sp->prog_pass2_ns && !sp->onfi_cache_read && !sp->rain_parity &&
           !sp->die_parity && !sp->rber_ppb && !ssd->err_read_unc_period &&
           !ssd->rcache.capacity && !ssd->cmt.capacity && !ssd->tp_on &&
           !ssd->tier && !ssd->slc_blk_pgs && !ssd->wc_on &&
           !ssd->inline_compress_mode && !ssd->inline_dedup &&
           !strcmp(ssd->mapping->name, "page");
}

/*
 * The allocation is stable while pollers are live. Only issue a hint here.
 * Read the mapping itself inside the worker exclusion protocol below.
 */
void ssd_prefetch_inline_map(const struct ssd *ssd, uint64_t offset)
{
    if (ssd && ssd->inline_blocks && ssd->sp.pg_shift) {
        uint64_t lpn = offset >> ssd->sp.pg_shift;

        if (lpn < ssd->sp.tt_pgs && ssd->maptbl) {
            __builtin_prefetch(&ssd->maptbl[lpn], 0, 3);
        }
    }
}

static inline struct nand_block *bb_prefetch_read_state(struct ssd *ssd,
                                                        struct ppa ppa)
{
    struct ssdparams *sp = &ssd->sp;
    unsigned die = ppa.g.ch * sp->luns_per_ch + ppa.g.lun;
    unsigned plane = die * sp->pls_per_lun + ppa.g.pl;
    struct nand_block *blk = &ssd->inline_blocks[plane][ppa.g.blk];

    __builtin_prefetch(
        &ssd->ch[ppa.g.ch].lun[ppa.g.lun].next_lun_avail_time, 1, 3);
    __builtin_prefetch(&blk->read_cnt, 1, 3);
    return blk;
}

/*
 * Called with the worker excluded. The mapping may change during the
 * payload copy, so use it only for cache hints and resolve it again
 * when actually booking the read.
 */
void ssd_prefetch_inline_lun(NvmeRequest *req)
{
    struct ssd *ssd = req->ns->ssd;
    uint64_t first, last;
    struct ppa ppa;

    if (!ssd || !ssd->inline_blocks || !ssd->maptbl) {
        return;
    }
    ssd_lpn_range(ssd, req, req->slba, req->nlb, &first, &last);
    if (first != last || first >= ssd->sp.tt_pgs) {
        return;
    }
    ppa = get_maptbl_ent(ssd, first);
    if (mapped_ppa(&ppa) && valid_ppa(ssd, &ppa)) {
        bb_prefetch_read_state(ssd, ppa);
    }
}

/*
 * The worker keeps the map stable. The LUN-only rule in nand_media_op
 * atomically books the same interval as a serialized read. Leave any
 * read requiring a background collection pass with the worker.
 */
bool bb_try_inline_read(NvmeRequest *req, int poller)
{
    struct ssd *ssd = req->ns->ssd;
    struct ssdparams *sp;
    struct nand_block *blk;
    struct ppa ppa;
    uint64_t first, last, *pages, start;
    NandLoc loc;

    if (!ssd || poller < 1 || poller > ssd->inline_slots || !req->stime ||
        !req->nlb || ssd->media.owner || ssd->media.cfg.shared_bus ||
        ssd_offline_die(ssd) >= 0 || ssd->write_buffer_cnt ||
        ssd->precon_fast || exp_dump_lpn_set) {
        return false;
    }
    sp = &ssd->sp;
    if (ssd->fdp_enabled) {
        for (uint64_t g = 0; g < ssd->nrg; g++) {
            struct ru_mgmt *rm = ssd->rg[g].ru_mgmt;

            /* Even a refused nonempty unit can reorder the heap. */
            if (rm->free_ru_cnt <= rm->gc_thres_rus &&
                (rm->mgmt_type != GC_GLOBAL_GREEDY ||
                 pqueue_size(rm->victim_ru_pq))) {
                return false;
            }
        }
    } else if (should_gc(ssd)) {
        /*
         * Sequential fill can cross the threshold with no invalid pages.
         * Greedy selection then only peeks at an empty heap. Other
         * policies can consume a random draw even on an empty heap.
         */
        if (strcmp(ssd->policy->name, "greedy") ||
            pqueue_size(ssd->lm.victim_line_pq)) {
            return false;
        }
    }
    ssd_lpn_range(ssd, req, req->slba, req->nlb, &first, &last);
    if (first != last || first >= sp->tt_pgs) {
        return false;
    }
    ppa = get_maptbl_ent(ssd, first);
    if (!mapped_ppa(&ppa) || !valid_ppa(ssd, &ppa)) {
        return false;
    }
    /*
     * Overlap the counter fetch with LUN scheduling on dedicated
     * pollers. With several queues sharing a poller, retire the
     * counter first to avoid delaying the next queue in the sweep.
     */
    if (ssd->inline_blocks) {
        blk = bb_prefetch_read_state(ssd, ppa);
    } else {
        qatomic_inc(&get_blk(ssd, &ppa)->read_cnt);
        blk = NULL;
    }
    start = req->stime + sp->l2p_dram_ns;
    loc = bb_decode_loc(ssd, &ppa, start, true);
    loc.origin = NAND_ORIGIN_HOST;
    loc.prio = NVME_CC_AMS(req->ns->ctrl->bar.cc) == 1 && req->sq ?
               4 - MIN(req->sq->qprio, 3) : 2;
    req->reqlat = sp->l2p_dram_ns +
        nand_media_op(&ssd->media, &loc, NAND_MEDIA_READ, start).latency_ns;
    if (blk) {
        qatomic_inc(&blk->read_cnt);
    }
    req->expire_time += req->reqlat;
    pages = &ssd->inline_reads[poller - 1].pages;
    qatomic_set(pages, qatomic_read(pages) + 1);
    return true;
}

/* timeline-vtable thunks: return pointers into bbssd's own per-resource state */
static uint64_t *bb_ch_avail(void *opaque, uint32_t ch)
{
    struct ssd *ssd = opaque;
    return &ssd_bus_owner(ssd)->ch[ch].next_ch_avail_time;
}
static uint64_t *bb_lun_avail(void *opaque, const NandLoc *loc)
{
    struct ssd *ssd = opaque;
    return &ssd->ch[loc->ch].lun[loc->lun].next_lun_avail_time;
}
static uint64_t *bb_plane_avail(void *opaque, const NandLoc *loc)
{
    struct ssd *ssd = opaque;
    return &ssd->ch[loc->ch].lun[loc->lun].pl[loc->pl].next_pl_avail_time;
}

static void bb_bus_grow(void *opaque, uint64_t bytes)
{
    struct ssd *ssd = ssd_bus_owner(opaque);

    ssd_mem_hold(ssd, &ssd->mem_held.media, FEMU_MEM_MEDIA,
                 ssd->mem_held.media + bytes);
}

/*
 * lock_lun / unlock_lun are left unset: bbssd runs under a single FTL
 * thread. plane_avail serves plane_reads only.
 */
static const NandTimelineOps bb_timeline_ops = {
    .ch_avail = bb_ch_avail,
    .lun_avail = bb_lun_avail,
    .plane_avail = bb_plane_avail,
    .bus_grow = bb_bus_grow,
};

/*
 * Build the media config from bbssd ssdparams: flat per-LUN read/program/erase
 * timing bound by the LUN only, with no channel-bus accounting. This reproduces
 * the historical ssd_advance_status latency exactly.
 */
static int bb_plugin_preempt_cb(void *opaque, uint32_t ch, uint32_t lun,
                                uint8_t cur_op, uint8_t incoming_op,
                                uint32_t suspends_done, uint64_t remaining_ns,
                                uint64_t now_ns)
{
    struct ssd *ssd = opaque;

    if (!ssd || !ssd->policy_plugin ||
        !ssd->policy_plugin->desc->decide_preempt) {
        return FEMU_PLUGIN_PREEMPT_DEFAULT;
    }
    FemuPreemptCand pc = {
        .ch = ch,
        .lun = lun,
        .cur_op = cur_op,
        .incoming_op = incoming_op,
        .suspends_done = suspends_done,
        .remaining_ns = remaining_ns,
        .now_ns = now_ns,
    };

    return femu_plugin_decide_preempt(ssd->policy_plugin, &pc);
}

bool bb_nand_media_init(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    NandMediaConfig cfg = {0};

    if (ssd_ctrl(ssd) &&
        (ssd_ctrl(ssd)->die_thermal_tau_ms || ssd_ctrl(ssd)->channel_mw)) {
        FemuCtrl *n = ssd_ctrl(ssd);

        cfg.die_tau_ns = (uint64_t)n->die_thermal_tau_ms * SCALE_MS;
        cfg.die_r = n->die_thermal_r;
        cfg.channel_mw = n->channel_mw;
        cfg.channel_hot_k = n->channel_hot_k;
        cfg.die_ambient_k = n->temperature;
        cfg.die_energy_nj[NAND_MEDIA_READ] = n->energy_read_nj;
        cfg.die_energy_nj[NAND_MEDIA_PROGRAM] = n->energy_prog_nj;
        cfg.die_energy_nj[NAND_MEDIA_ERASE] = n->energy_erase_nj;
    }
    cfg.nchs = spp->nchs;
    cfg.luns_per_ch = spp->luns_per_ch;
    cfg.planes_per_lun = spp->pls_per_lun;
    cfg.secs_per_page = spp->secs_per_pg;
    cfg.timing.rd_ns = spp->pg_rd_lat;
    cfg.timing.wr_ns = spp->pg_wr_lat;
    cfg.timing.er_ns = spp->blk_er_lat;
    cfg.timing.oneshot_wr_ns = (int64_t)spp->oneshot_prog_ns;

    /* optional finer NAND timing; every knob defaults to 0, leaving these zero
     * and the behavior bit-identical to the flat model. */
    cfg.timing.cmd_addr_ns = spp->cmd_addr_lat;
    /* ch_xfer_lat is the older name for the data transfer phase */
    cfg.timing.page_xfer_ns = spp->pg_xfer_lat ? spp->pg_xfer_lat :
                                                 spp->ch_xfer_lat;
    cfg.timing.status_ns = spp->status_lat;
    cfg.timing.tplpbsy_ns = spp->tplpbsy;
    cfg.timing.tplrbsy_ns = spp->tplrbsy;
    cfg.timing.tplebsy_ns = spp->tplebsy;
    cfg.policy.pe_suspend = (spp->pe_suspend != 0);
    cfg.timing.tsusp_ns = spp->tsusp_ns;
    cfg.timing.tresume_ns = spp->tresume_ns;
    cfg.policy.max_suspends = spp->pe_suspend_max;
    cfg.suspend_max_shift_ns = spp->suspend_max_shift_ns;
    cfg.policy.read_prio = (spp->read_prio != 0);
    cfg.policy.read_bypass_max = spp->read_bypass_max;
    cfg.policy.preempt_policy = (NandPreemptPolicy)spp->preempt_policy;
    cfg.policy.page_deps = (spp->prog_pass2_ns != 0 || spp->prog_oneshot ||
                            spp->pe_suspend != 0 || spp->read_prio != 0);
    cfg.timing.ecc_step_ns = spp->ecc_step_ns;
    cfg.timing.ecc_pe_per_tier = FEMU_ECC_PE_PER_TIER;
    cfg.timing.ecc_max_tiers = FEMU_ECC_MAX_TIERS;
    cfg.timing.ecc_retention_per_tier_sec = spp->ecc_retention_sec;
    /*
     * The media layer ties the ECC read adder to this as well as on
     * ecc_step_ns. Nothing ever set it, so ecc_step_ns has been inert; the
     * adder itself is still off unless ecc_step_ns is given a value.
     */
    cfg.policy.ecc_on_read = true;
    cfg.timing.pgtype_lat = (spp->pgtype_lat != 0);
    /* page-type program multipliers (x1000): SLC..PLC rows, picked by cell_pages.
     * Only consulted when pgtype_lat is set, so this is inert by default. */
    {
        static const int32_t mult[5][NAND_MEDIA_MAX_PGTYPE] = {
            {1000,    0,    0,    0,    0, 0},
            { 600, 1400,    0,    0,    0, 0},
            { 600, 1000, 1400,    0,    0, 0},
            { 500,  850, 1150, 1500,    0, 0},
            { 400,  750, 1000, 1250, 1600, 0},
        };
        int cp = spp->cell_pages < 1 ? 1 : (spp->cell_pages > 5 ? 5 : spp->cell_pages);
        for (int i = 0; i < NAND_MEDIA_MAX_PGTYPE; i++) {
            cfg.timing.pgtype_mult[i] = mult[cp - 1][i];
        }
    }

    cfg.policy.use_flat_timing = true;
    /*
     * Cell type: when nand_cell_type is set (1 SLC .. 4 QLC), drive true per-type
     * NAND timing from the shared flash-type table (per-type read/program/erase
     * plus page pairing) instead of the flat latencies. Default (0) keeps the flat
     * path bit-identical.
     */
    if (ssd_ctrl(ssd) && (ssd_ctrl(ssd)->nand_cell_type || ssd->mixed_nand)) {
        init_nand_flash(ssd_ctrl(ssd));
        for (int ft = SLC; ft <= QLC; ft++) {
            if (ssd_ctrl(ssd)->nand_cell_type != ft &&
                !ssd_ctrl(ssd)->bb_params.tier_lines[ft]) {
                continue;
            }
            for (int p = 0; p < NAND_MEDIA_MAX_PGTYPE; p++) {
                cfg.timing.rd_table_ns[ft][p] = get_page_read_latency(ft, p);
                cfg.timing.wr_table_ns[ft][p] = get_page_write_latency(ft, p);
            }
            cfg.timing.er_table_ns[ft] = get_blk_erase_latency(ft);
            cfg.flash_row = ft;
        }
        cfg.policy.use_flat_timing = false;
        cfg.timing.pgtype_lat = false;
    }
    if (unlikely(ssd->tier)) {
        ftl_tier_media_cfg(ssd, &cfg);
    } else if (ssd_ctrl(ssd) && bb_fdp_slc_blk_pgs(ssd_ctrl(ssd))) {
        /* FDP pSLC units: the same free SLC row, from the tier times */
        const BbCtrlParams *p = &ssd_ctrl(ssd)->bb_params;

        cfg.timing.rd_table_ns[SLC][SLC_PAGE] = (int64_t)p->tier_pslc_read_ns;
        cfg.timing.wr_table_ns[SLC][SLC_PAGE] = (int64_t)p->tier_pslc_prog_ns;
        cfg.timing.er_table_ns[SLC] = (int64_t)p->tier_pslc_erase_ns;
    }

    /*
     * ONFI 6.0 profile: the timing mode gives every bus phase, and the array
     * times stay as set above. Realize refuses the hand-set phase knobs with
     * it, so none of them is overwritten here. A tPL*BSY left at 0 takes the
     * Table 4-30 typical value.
     */
    if (spp->onfi_mode >= 0) {
        OnfiInput in = {
            .mode = spp->onfi_mode,
            .mts = spp->onfi_mts,
            .page_bytes = (uint64_t)spp->secsz * spp->secs_per_pg +
                          spp->onfi_spare_bytes,
            .col_cycles = spp->onfi_col_cycles,
            .row_cycles = spp->onfi_row_cycles,
            .multi_lun = spp->luns_per_ch > 1,
            .tccs_ns = spp->onfi_tccs_ns,
            .sca = spp->onfi_sca,
        };
        OnfiTiming ot;

        if (onfi_derive(&in, &ot) == 0) {
            cfg.timing.page_xfer_ns = ot.page_xfer_ns;
            cfg.timing.status_ns = ot.status_ns;
            cfg.timing.rd_cmd_ns = ot.rd_cmd_ns;
            cfg.timing.wr_cmd_ns = ot.wr_cmd_ns;
            cfg.timing.er_cmd_ns = ot.er_cmd_ns;
            cfg.timing.cb_rd_cmd_ns = ot.cb_rd_cmd_ns;
            cfg.timing.cb_wr_cmd_ns = ot.cb_wr_cmd_ns;
            cfg.timing.din_burst_ns = ot.din_burst_ns;
            cfg.timing.wr_post_ns = ot.wr_post_ns;
            cfg.timing.dout_pre_ns = ot.dout_pre_ns;
            cfg.timing.dout_post_ns = ot.dout_post_ns;
            cfg.timing.dout_mp_pre_ns = ot.dout_mp_pre_ns;
            cfg.timing.din_gap_ns = ot.din_gap_ns;
            cfg.timing.dout_edge_ns = ot.dout_edge_ns;
            cfg.timing.ccs_ns = ot.ccs_ns;
            cfg.timing.sca_packet_ns = ot.sca_packet_ns;
            cfg.timing.sca_tail_ns = ot.sca_tail_ns;
            cfg.timing.trcbsy_ns = spp->trcbsy ? spp->trcbsy : ot.trcbsy_ns;
            cfg.timing.rc_step_ns = ot.rc_step_ns;
            cfg.timing.rc_sel_ns = ot.rc_sel_ns;
            cfg.timing.tcs_ns = ot.tcs_ns;
            cfg.timing.ca_turn_ns = ot.ca_turn_ns;
            cfg.timing.sca_tcdl_ns = ot.sca_tcdl_ns;
            cfg.timing.sca_tscd_min_ns = ot.sca_tscd_min_ns;
            cfg.timing.sca_tscd_max_ns = ot.sca_tscd_max_ns;
            cfg.timing.sca_twpre2_ns = ot.sca_twpre2_ns;
            cfg.policy.cache_read = spp->onfi_cache_read;
            cfg.policy.bus_guards = spp->onfi_bus_guards;
            cfg.policy.luns_per_target = spp->onfi_luns_per_target;
            if (!cfg.timing.tplpbsy_ns) {
                cfg.timing.tplpbsy_ns = ot.plbusy_ns;
            }
            if (!cfg.timing.tplrbsy_ns) {
                cfg.timing.tplrbsy_ns = ot.plbusy_ns;
            }
            if (!cfg.timing.tplebsy_ns) {
                cfg.timing.tplebsy_ns = ot.plbusy_ns;
            }
            /*
             * A full bounded window list books the bus from now instead,
             * which would close the gaps the profile's later phases leave.
             */
            cfg.policy.bus_res_unbounded = true;
            /*
             * ONFI order: status before a read's data out and after a
             * program. A page register holds its LUN to the end of the op,
             * and with several LUNs a multi-plane program or erase reads one
             * 78h status per plane.
             */
            cfg.policy.onfi_order = true;
            cfg.policy.page_reg_hold = true;
            cfg.policy.mp_status_per_plane = in.multi_lun;
            /* SCA: commands, addresses and status on a CA bus */
            cfg.policy.ca_separate = in.sca;
        }
    }

    cfg.policy.array_contend = NAND_CONTEND_LUN_ONLY;
    /*
     * The channel bus phases only exist in the staged model. Select it when
     * a phase has a duration, so the unset default keeps the plain array rule
     * and its exact timing.
     */
    cfg.policy.channel_mode = (cfg.timing.cmd_addr_ns || cfg.timing.page_xfer_ns ||
                               cfg.timing.status_ns) ? NAND_CH_STAGED : NAND_CH_OFF;
    /*
     * plane_reads: reads on different planes of a die overlap, P/E keeps
     * the die. bbssd and CSD media only, the plain channel model, no
     * suspend; one plane per LUN keeps the LUN rule (realize refuses the
     * other combinations).
     */
    if (ssd_ctrl(ssd) && ssd_ctrl(ssd)->plane_reads && cfg.planes_per_lun > 1 &&
        cfg.policy.channel_mode != NAND_CH_STAGED && !cfg.policy.pe_suspend &&
        !cfg.policy.read_prio &&
        ssd_ns(ssd) && (NS_BBSSD(ssd_ns(ssd)) || NS_CSD(ssd_ns(ssd)))) {
        cfg.policy.array_contend = NAND_CONTEND_LUN_PE_PLANE_READ;
        cfg.policy.impr_max_planes = ssd_ctrl(ssd)->impr_max_planes;
        cfg.policy.impr_same_pgtype = ssd_ctrl(ssd)->impr_same_pgtype;
        cfg.policy.die_icc_max_ma = ssd_ctrl(ssd)->die_icc_max_ma;
        cfg.policy.plane_read_ma = ssd_ctrl(ssd)->plane_read_ma;
    }
    cfg.timeline = &bb_timeline_ops;
    cfg.timeline_opaque = ssd;
    cfg.shared_bus = ssd_ctrl(ssd) ? ssd_ctrl(ssd)->nand_bus : NULL;
    if (ssd_ctrl(ssd) && ssd_ctrl(ssd)->ns_channel_groups) {
        /* NSIDs in a group are consecutive and initialize in order. */
        unsigned width = ssd_ctrl(ssd)->num_namespaces /
                         ssd_ctrl(ssd)->ns_channel_groups;
        unsigned index = ssd_ns(ssd)->id - 1;
        unsigned first = index - index % width;

        if (first != index) {
            cfg.shared_bus = &ssd_ctrl(ssd)->namespaces[first].ssd->media;
        }
    }
    /* the media layer allocates with malloc(), so ask the hook here */
    if (nand_media_needs_memory(&cfg) &&
        ssd_alloc_refused(ssd, "NAND media lists", 0)) {
        return false;
    }
    if (!ssd_take(ssd, nand_media_cfg_bytes(&cfg), "NAND media lists")) {
        return false;
    }
    if (nand_media_try_init(&ssd->media, &cfg)) {
        ssd_give(ssd, nand_media_cfg_bytes(&cfg));
        ssd->alloc_fail = "NAND media lists";
        ssd->alloc_fail_bytes = 0;
        return false;
    }
    if (ssd_ctrl(ssd)) {
        femu_nand_environment(ssd_ctrl(ssd), &ssd->media);
    }
    /* bb_bus_grow accounts for later changes to the initial allocation. */
    ssd_mem_hold(ssd, &ssd->mem_held.media, FEMU_MEM_MEDIA,
                 nand_media_bytes(&ssd->media));
    /*
     * The controller's thermal throttle and power state cap stretch this
     * media's array time.
     */
    if (ssd_ctrl(ssd) &&
        (ssd_ctrl(ssd)->throttle || ssd_ctrl(ssd)->power_states)) {
        ssd->media.throttle_pct = &ssd_ctrl(ssd)->throttle_pct_now;
    }
    /* die_slow: the controller's per-LUN factors, for as long as it lives */
    if (ssd_ctrl(ssd) && ssd_ctrl(ssd)->die_slow_pct) {
        ssd->media.lun_pct = ssd_ctrl(ssd)->die_slow_pct;
    }
    /*
     * die_stats counts the plain LUN bookings. Plane reads, suspend, read
     * priority, cache reads and the bus phases choose their starts another
     * way; bb_init() refuses them while the table stays NULL.
     */
    if (ssd_ctrl(ssd) && ssd_ctrl(ssd)->die_stats &&
        cfg.policy.channel_mode != NAND_CH_STAGED &&
        cfg.policy.array_contend != NAND_CONTEND_LUN_PE_PLANE_READ &&
        !cfg.policy.pe_suspend && !cfg.policy.read_prio &&
        !cfg.policy.cache_read) {
        ssd->media.die_stat = ssd_try_alloc(ssd,
                                            (uint64_t)spp->nchs *
                                            spp->luns_per_ch,
                                            sizeof(NandDieStat),
                                            "die statistics");
        if (!ssd->media.die_stat) {
            return false;
        }
        ssd_mem_hold(ssd, &ssd->mem_held.die_stat, FEMU_MEM_MEDIA,
                     sizeof(NandDieStat) * spp->nchs * spp->luns_per_ch);
    }
    if (ssd->policy_plugin && ssd->policy_plugin->desc->decide_preempt) {
        nand_media_set_preempt_cb(&ssd->media, bb_plugin_preempt_cb, ssd);
    }
    return true;
}

/*
 * Refresh only the flat per-op latencies after a runtime change to the device
 * parameters (the delay-emulation toggle rewrites pg_rd_lat/pg_wr_lat/blk_er_lat).
 * Three aligned scalar stores, matching the concurrency profile of the previous
 * inline code, which read those same ssd->sp scalars live per op. This avoids
 * rewriting the whole media config under the FTL thread, which would be a wide
 * non-atomic copy racing the datapath's per-op config reads.
 */
void bb_nand_media_refresh_timing(struct ssd *ssd)
{
    ssd->media.cfg.timing.rd_ns = ssd->sp.pg_rd_lat;
    ssd->media.cfg.timing.wr_ns = ssd->sp.pg_wr_lat;
    ssd->media.cfg.timing.er_ns = ssd->sp.blk_er_lat;
}

/*
 * NAND op timing lives in the uniform media layer (hw/femu/nand/nand-media.c).
 * This wrapper maps a bbssd read/program/erase onto nand_media_op; the timing math
 * and per-LUN accumulator update are identical to the historical
 * ssd_advance_status (same max() ordering). The signature is unchanged so every
 * caller (read, write, GC) is untouched.
 */
/*
 * Two-pass program (prog_pass2_ns). A program charges the coarse pass;
 * the fine pass of a wordline runs once prog_pass2_lag later wordlines of
 * the block are programmed, or when the block fills. Pages count in the
 * order they are programmed, which the block write pointer gives.
 *
 *   wl:    0     1     2     3        lag 1
 *   prog: [c0]  [c1 f0] [c2 f1] [c3 f2 f3]   (block full at wl 3)
 *   read wl 2 before c3: from the buffer, no array time
 */
bool ssd_pass2_staged(struct ssd *ssd, struct ppa *ppa)
{
    struct nand_block *blk = get_blk(ssd, ppa);
    int wlp = ssd->mixed_nand ? get_line(ssd, ppa)->cell : ssd->sp.wl_pages;
    uint64_t wl = ppa->g.pg / wlp;

    return blk->wp < ssd->sp.pgs_per_blk &&
           (wl + ssd->sp.prog_pass2_lag + 1) * wlp >
           (uint64_t)blk->wp;
}

/* book the fine passes the program that ended at @done makes due */
static void ssd_pass2_book(struct ssd *ssd, struct ppa *ppa,
                           const NandLoc *loc, uint64_t done)
{
    struct nand_block *blk = get_blk(ssd, ppa);
    int wlp = ssd->mixed_nand ? loc->flash_type : ssd->sp.wl_pages;
    int lag = ssd->sp.prog_pass2_lag;
    bool full = blk->wp >= ssd->sp.pgs_per_blk;
    int last, first, w;

    if (blk->wp <= 0 || (!full && blk->wp % wlp)) {
        return;                         /* the wordline is not complete */
    }
    /* a full block may end in a part of a wordline */
    last = (blk->wp + wlp - 1) / wlp - 1;
    first = last - lag;
    /* a full block runs the fine passes still due */
    if (!full) {
        last = first;
    }
    for (w = MAX(first, 0); w <= last; w++) {
        done = nand_media_hold(&ssd->media, loc, w * wlp, wlp, done,
                               ssd->sp.prog_pass2_ns);
        ssd->pass2_programs++;
        if (ssd->sp.pass2_stage_pages) {
            uint64_t rel = MIN(ssd->pass2_staged_live, (uint64_t)wlp);

            ssd->pass2_staged_live -= rel;
            if (!ssd->pass2_staged_live) {
                ssd->pass2_earliest_done_ns = 0;
            } else if (!ssd->pass2_earliest_done_ns ||
                       done < ssd->pass2_earliest_done_ns) {
                ssd->pass2_earliest_done_ns = done;
            }
        }
    }
}

/*
 * Die parity (die_parity). A stripe is one page per die at a plane and
 * page index of a line. The write pointer steps the channel, then the LUN,
 * so a program on the last die completes its stripe; the parity program
 * then runs on die (pg + pl) % dies, after the XOR time. It takes die
 * time and counts in WAF, not a page.
 *
 *   ch0/lun0 ch1/lun0 ... chN/lunM   <- a program here completes (pl, pg)
 *                                    --> parity on die (pg + pl) % dies
 */
static void ssd_parity_book(struct ssd *ssd, struct ppa *ppa, uint64_t done)
{
    struct ssdparams *spp = &ssd->sp;
    int dies = spp->nchs * spp->luns_per_ch;
    int die = (ppa->g.pg + ppa->g.pl) % dies;
    struct ppa p = *ppa;
    NandLoc loc;

    if (ppa->g.ch != spp->nchs - 1 || ppa->g.lun != spp->luns_per_ch - 1) {
        return;
    }
    p.g.ch = die / spp->luns_per_ch;
    p.g.lun = die % spp->luns_per_ch;
    loc = bb_decode_loc(ssd, &p, done, false);
    ssd->media_ops[NAND_MEDIA_PROGRAM]++;
    qatomic_set(&ssd->media_plane_ops[NAND_MEDIA_PROGRAM],
                qatomic_read(&ssd->media_plane_ops[NAND_MEDIA_PROGRAM]) + 1);
    ssd->bus_write_pages++;
    nand_media_op(&ssd->media, &loc, NAND_MEDIA_PROGRAM,
                  done + spp->parity_xor_ns);
    ssd->parity_pages++;
}

/*
 * rain_parity: the parity program of row (@pl, @pg) of line @blk, opened
 * at @epoch, on its parity member, @xor_ns after @t. The page stays free:
 * it maps no data; the block counts it as programmed.
 */
static void ssd_rain_book(struct ssd *ssd, int blk, int epoch, int pl,
                          int pg, uint64_t t)
{
    struct ssdparams *spp = &ssd->sp;
    int tp = ssd_rain_parity_t(spp, epoch, pl, pg);
    struct ppa p = { .ppa = 0 };
    NandLoc loc;

    p.g.blk = blk;
    p.g.ch = tp % spp->nchs;
    p.g.lun = tp / spp->nchs;
    p.g.pl = pl;
    p.g.pg = pg;
    get_blk(ssd, &p)->wp++;
    loc = bb_decode_loc(ssd, &p, t, false);
    ssd->media_ops[NAND_MEDIA_PROGRAM]++;
    qatomic_set(&ssd->media_plane_ops[NAND_MEDIA_PROGRAM],
                qatomic_read(&ssd->media_plane_ops[NAND_MEDIA_PROGRAM]) + 1);
    ssd->bus_write_pages++;
    nand_media_op(&ssd->media, &loc, NAND_MEDIA_PROGRAM,
                  t + spp->parity_xor_ns);
    ssd->parity_pages++;
}

/*
 * A pointer closes its line before the end: each row of its current page
 * that holds some data but is not full gets its parity now. A full row
 * got it when its last data page was booked. The order index of a page
 * follows the pointer: plane before die with plane_first, else after.
 *
 *   row (pl, pg): data pages the pointer passed = n, S members
 *   n == 0: nothing to protect     0 < n < S - 1: book parity now
 */
void ssd_rain_close(struct ssd *ssd, struct write_pointer *wp)
{
    struct ssdparams *spp = &ssd->sp;
    int epoch = ssd_wp_epoch(wp);
    int s = ssd_rain_members(spp, epoch);
    int dies = spp->tt_luns;
    int pls = spp->pls_per_lun;
    int tw = wp->lun * spp->nchs + wp->ch;
    int at = spp->plane_first ? tw * pls + wp->pl : wp->pl * dies + tw;

    for (int pl = 0; pl < pls; pl++) {
        int n = 0;

        for (int t = 0; t < dies; t++) {
            int idx = spp->plane_first ? t * pls + pl : pl * dies + t;

            n += idx < at &&
                 !ssd_rain_skip(spp, epoch, t % spp->nchs, t / spp->nchs,
                                pl, wp->pg);
        }
        if (n > 0 && n < s - 1) {
            ssd_rain_book(ssd, wp->blk, epoch, pl, wp->pg, gc_clock(ssd));
        }
    }
}

/*
 * rain_parity: a read of a page on the failed die reads, at once, every
 * other member of its row that holds data or parity (pg below the
 * block's program count), and their XOR gives the page. In an open stripe
 * the parity is not programmed yet: the controller holds it in RAM, so
 * only the programmed members cost a NAND read. The offline die (OCP
 * 0016h) is never a source: the injection rule keeps it the only lost
 * member of a live stripe.
 */
static uint64_t ssd_rain_read(struct ssd *ssd, struct ppa *ppa,
                              uint64_t stime)
{
    struct ssdparams *spp = &ssd->sp;
    int self = ppa->g.lun * spp->nchs + ppa->g.ch;
    uint64_t done = stime;

    for (int t = 0; t < spp->tt_luns; t++) {
        struct ppa p = *ppa;
        NandLoc loc;

        /* out of the line, or failed since: neither can be read */
        if (t == self || spp->rain_fidx[t] < spp->rain_nfail) {
            continue;
        }
        p.g.ch = t % spp->nchs;
        p.g.lun = t / spp->nchs;
        if (p.g.pg >= get_blk(ssd, &p)->wp) {
            continue;
        }
        loc = bb_decode_loc(ssd, &p, stime, true);
        ssd->media_ops[NAND_MEDIA_READ]++;
        qatomic_set(&ssd->media_plane_ops[NAND_MEDIA_READ],
                    qatomic_read(&ssd->media_plane_ops[NAND_MEDIA_READ]) + 1);
        done = MAX(done, nand_media_op(&ssd->media, &loc, NAND_MEDIA_READ,
                                       stime).done_ns);
    }
    qatomic_set(&ssd->degraded_reads, ssd->degraded_reads + 1);
    return done + spp->parity_xor_ns;
}

/*
 * A read of the failed die (failed_die): the other dies of its stripe are
 * read at once, in parallel, and their XOR gives the page. Returns when
 * the page is ready. The survivors' blocks take no read count.
 */
static uint64_t ssd_parity_read(struct ssd *ssd, struct ppa *ppa,
                                int failed, uint64_t stime)
{
    struct ssdparams *spp = &ssd->sp;
    int dies = spp->nchs * spp->luns_per_ch;
    uint64_t done = stime;

    for (int d = 0; d < dies; d++) {
        struct ppa p = *ppa;
        NandLoc loc;

        if (d == failed) {
            continue;
        }
        p.g.ch = d / spp->luns_per_ch;
        p.g.lun = d % spp->luns_per_ch;
        loc = bb_decode_loc(ssd, &p, stime, true);
        ssd->media_ops[NAND_MEDIA_READ]++;
        qatomic_set(&ssd->media_plane_ops[NAND_MEDIA_READ],
                    qatomic_read(&ssd->media_plane_ops[NAND_MEDIA_READ]) + 1);
        done = MAX(done, nand_media_op(&ssd->media, &loc, NAND_MEDIA_READ,
                                       stime).done_ns);
    }
    qatomic_set(&ssd->degraded_reads, ssd->degraded_reads + 1);
    return done + spp->parity_xor_ns;
}

/*
 * io_causes: add the waits of one booking to @p. The wait goes to the
 * cause of the booking in front: an erase first, then GC, then the host
 * op; ECC tier time is its own cause.
 */
void ssd_wait_note(FemuWaitParts *p, const NandOpCause *w)
{
    int c;

    if (w->wait_ns) {
        if (NAND_BY_OP(w->by) == NAND_MEDIA_ERASE) {
            c = FEMU_WAIT_ERASE;
        } else if (NAND_BY_ORIGIN(w->by) == NAND_ORIGIN_GC) {
            c = FEMU_WAIT_GC;
        } else if (NAND_BY_ORIGIN(w->by) == NAND_ORIGIN_TP ||
                   NAND_BY_ORIGIN(w->by) == NAND_ORIGIN_MAP) {
            c = FEMU_WAIT_MAP;
        } else if (NAND_BY_ORIGIN(w->by) == NAND_ORIGIN_HOST) {
            c = NAND_BY_OP(w->by) == NAND_MEDIA_PROGRAM ?
                FEMU_WAIT_HOST_PROG : FEMU_WAIT_HOST_READ;
        } else {
            c = FEMU_WAIT_OTHER;
        }
        p->ns[c] += w->wait_ns;
    }
    p->ns[FEMU_WAIT_ECC] += w->ecc_ns;
}

static inline uint8_t bb_cmd_prio(struct ssd *ssd, const struct nand_cmd *ncmd)
{
    if (ncmd->prio) {
        return ncmd->prio;
    }
    if (ncmd->type == USER_IO) {
        return ssd->cur_host_prio ? ssd->cur_host_prio : 2;
    }
    return 0;
}

static inline int ssd_oneshot_wl_pages(struct ssd *ssd, const struct ppa *ppa)
{
    struct line *line = get_line(ssd, (struct ppa *)ppa);
    int ct = ssd_ctrl(ssd) ? ssd_ctrl(ssd)->nand_cell_type : 0;

    if (unlikely(ssd->tier) && ftl_tier_owns(ssd, line)) {
        return 1;
    }
    if (unlikely(ssd->fdp_enabled) && line->my_ru && line->my_ru->slc) {
        return 1;
    }
    if (unlikely(ssd->mixed_nand)) {
        ct = line->cell;
    }
    if (!ct) {
        ct = ssd->sp.cell_pages > 0 ? ssd->sp.cell_pages : 3;
    }
    return MAX(ct, 1);
}

static inline uint32_t ssd_pl_linear(const struct ssdparams *spp, uint32_t ch,
                                     uint32_t lun, uint32_t pl)
{
    return (ch * (uint32_t)spp->luns_per_ch + lun) *
           (uint32_t)spp->pls_per_lun + pl;
}

static inline void ssd_pl_unlinear(const struct ssdparams *spp, uint32_t idx,
                                   uint32_t *ch, uint32_t *lun, uint32_t *pl)
{
    *pl = idx % (uint32_t)spp->pls_per_lun;
    idx /= (uint32_t)spp->pls_per_lun;
    *lun = idx % (uint32_t)spp->luns_per_ch;
    *ch = idx / (uint32_t)spp->luns_per_ch;
}

bool ssd_oneshot_init(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    FemuCtrl *n = ssd_ctrl(ssd);
    uint64_t nfront, max_lines, npls, bytes;
    bool latched = spp->prog_mode == FEMU_PROG_ONESHOT_LATCH;

    ssd->cur_gc_src_line = -1;
    if (!spp->prog_oneshot) {
        return true;
    }
    nfront = 8 + (n && n->streams ? 34 : 0);
    max_lines = (uint64_t)MAX(spp->tt_lines, 1);
    if (n && n->subsys && n->subsys->params.fdp.enabled) {
        uint64_t nrg = MAX(n->subsys->endgrp.fdp.nrg, 1);
        uint64_t nruh = MAX(n->subsys->params.fdp.nruh, 1);

        nfront += 2ULL * nruh * nrg + 4;
        max_lines *= nrg;
    }
    if (nfront > max_lines) {
        nfront = max_lines;
    }
    npls = (uint64_t)spp->tt_pls;
    bytes = nfront * sizeof(FemuProgFrontier) +
            nfront * npls * sizeof(FemuProgSlot) +
            nfront * sizeof(int16_t) +
            (latched ? npls * sizeof(uint64_t) : 0);
    ssd->prog_frontiers = ssd_try_alloc(ssd, nfront, sizeof(FemuProgFrontier),
                                        "one-shot frontiers");
    ssd->prog_slots_mem = ssd->prog_frontiers ?
        ssd_try_alloc(ssd, nfront * npls, sizeof(FemuProgSlot),
                      "one-shot slots") : NULL;
    ssd->prog_free_fids = ssd->prog_slots_mem ?
        ssd_try_alloc(ssd, nfront, sizeof(int16_t),
                      "one-shot frontier ids") : NULL;
    if (latched && ssd->prog_free_fids) {
        ssd->latch_reg_ready = ssd_try_alloc(ssd, npls, sizeof(uint64_t),
                                             "one-shot latch registers");
    }
    if (!ssd->prog_free_fids || (latched && !ssd->latch_reg_ready)) {
        g_clear_pointer(&ssd->prog_frontiers, g_free);
        g_clear_pointer(&ssd->prog_slots_mem, g_free);
        g_clear_pointer(&ssd->prog_free_fids, g_free);
        g_clear_pointer(&ssd->latch_reg_ready, g_free);
        return false;
    }
    ssd_mem_hold(ssd, &ssd->mem_held.oneshot, FEMU_MEM_MEDIA, bytes);
    ssd->prog_nfrontiers = (int)nfront;
    ssd->prog_nfree_fids = (int)nfront;
    ssd->prog_open_slots = 0;
    ssd->prog_gen = 0;
    for (int f = 0; f < (int)nfront; f++) {
        ssd->prog_frontiers[f].line = NULL;
        ssd->prog_frontiers[f].line_id = -1;
        ssd->prog_frontiers[f].open_slots = 0;
        ssd->prog_frontiers[f].touch_gen = 0;
        ssd->prog_frontiers[f].slots = &ssd->prog_slots_mem[(size_t)f * npls];
        ssd->prog_free_fids[f] = (int16_t)(nfront - 1 - f);
    }
    return true;
}

void ssd_oneshot_free(struct ssd *ssd)
{
    ssd_mem_hold(ssd, &ssd->mem_held.oneshot, FEMU_MEM_MEDIA, 0);
    g_clear_pointer(&ssd->prog_frontiers, g_free);
    g_clear_pointer(&ssd->prog_slots_mem, g_free);
    g_clear_pointer(&ssd->prog_free_fids, g_free);
    g_clear_pointer(&ssd->latch_reg_ready, g_free);
    ssd->prog_nfrontiers = 0;
    ssd->prog_nfree_fids = 0;
    ssd->prog_open_slots = 0;
}

void ssd_oneshot_drop_all(struct ssd *ssd)
{
    if (!ssd->sp.prog_oneshot || !ssd->prog_frontiers) {
        return;
    }
    for (int f = 0; f < ssd->prog_nfrontiers; f++) {
        FemuProgFrontier *fr = &ssd->prog_frontiers[f];

        if (fr->line) {
            fr->line->prog_fid = -1;
            fr->line = NULL;
        }
        fr->line_id = -1;
        if (fr->open_slots) {
            for (uint32_t i = 0; i < (uint32_t)ssd->sp.tt_pls; i++) {
                fr->slots[i].present_mask = 0;
            }
            fr->open_slots = 0;
        }
        ssd->prog_free_fids[f] = (int16_t)(ssd->prog_nfrontiers - 1 - f);
    }
    ssd->prog_nfree_fids = ssd->prog_nfrontiers;
    ssd->prog_open_slots = 0;
    if (ssd->latch_reg_ready) {
        memset(ssd->latch_reg_ready, 0,
               (size_t)ssd->sp.tt_pls * sizeof(uint64_t));
    }
}

bool ssd_oneshot_staged(struct ssd *ssd, const struct ppa *ppa)
{
    struct line *line;
    FemuProgSlot *s;

    if (!ssd->sp.prog_oneshot || !ssd->prog_frontiers) {
        return false;
    }
    line = get_line(ssd, (struct ppa *)ppa);
    if (line->prog_fid < 0) {
        return false;
    }
    s = &ssd->prog_frontiers[line->prog_fid].slots[
        ssd_pl_linear(&ssd->sp, ppa->g.ch, ppa->g.lun, ppa->g.pl)];
    return s->present_mask != 0 &&
           s->blk == (int32_t)ppa->g.blk &&
           ppa->g.pg >= s->wl_start &&
           ppa->g.pg < s->wl_start + s->wl_slots &&
           (s->present_mask & (1u << (ppa->g.pg - s->wl_start)));
}

static void ssd_oneshot_gc_fences(struct ssd *ssd, const FemuProgSlot *s,
                                  uint32_t ch, uint32_t lun, uint32_t pl,
                                  uint64_t done_ns)
{
    struct ppa dst = { .ppa = 0 };

    dst.g.ch = ch;
    dst.g.lun = lun;
    dst.g.pl = pl;
    dst.g.blk = s->blk;
    dst.g.pg = s->wl_start;
    for (int c = 0; c < s->wl_slots; c++) {
        if (s->gc_src_line[c] >= 0) {
            struct ppa src = { .ppa = 0 };

            src.g.ch = ch;
            src.g.lun = lun;
            src.g.blk = s->gc_src_line[c];
            ssd_gc_fence(ssd, &src, &dst, done_ns);
        }
    }
}

static NandLoc ssd_oneshot_build_loc(struct ssd *ssd, const FemuProgSlot *s,
                                     uint32_t ch, uint32_t lun, uint32_t pl,
                                     uint64_t stime, uint32_t *nxfer_out)
{
    uint32_t nxfer = (uint32_t)ctpop32(s->present_mask);
    struct ppa p = { .ppa = 0 };
    NandLoc loc;

    p.g.ch = ch;
    p.g.lun = lun;
    p.g.pl = pl;
    p.g.blk = s->blk;
    p.g.pg = s->wl_start;
    loc = bb_decode_loc(ssd, &p, stime, true);
    loc.origin = s->origin;
    loc.prio = s->prio;
    loc.prog_npg = s->wl_slots;
    loc.oneshot = s->wl_slots > 1 ? 1 : 0;
    loc.latch_confirm = ssd->sp.prog_mode == FEMU_PROG_ONESHOT_LATCH ? 1 : 0;
    loc.xfer_secs = nxfer * (uint32_t)ssd->sp.secs_per_pg;
    *nxfer_out = nxfer;
    return loc;
}

static uint64_t ssd_oneshot_commit_slot(struct ssd *ssd, int16_t fid,
                                        uint32_t pl_idx, uint64_t stime,
                                        bool pad_missing, NandOpCause *cause)
{
    FemuProgFrontier *fr = &ssd->prog_frontiers[fid];
    FemuProgSlot *s = &fr->slots[pl_idx];
    struct ppa lp = { .ppa = 0 };
    struct line *line;
    uint32_t ch, lun, pl, nxfer = 0;
    uint64_t book_ns, done_ns;
    NandOpCompletion c;
    NandLoc loc;

    if (!s->present_mask) {
        return stime;
    }
    ssd_pl_unlinear(&ssd->sp, pl_idx, &ch, &lun, &pl);
    lp.g.ch = ch;
    lp.g.lun = lun;
    lp.g.pl = pl;
    lp.g.blk = s->blk;
    line = get_line(ssd, &lp);
    if (pad_missing) {
        uint64_t pads = 0;

        for (uint8_t comp = 0; comp < s->wl_slots; comp++) {
            struct ppa p = { .ppa = 0 };

            if (s->present_mask & (1u << comp)) {
                continue;
            }
            p.g.ch = ch;
            p.g.lun = lun;
            p.g.pl = pl;
            p.g.blk = s->blk;
            p.g.pg = s->wl_start + comp;
            if (get_pg(ssd, &p)->status == PG_FREE) {
                get_pg(ssd, &p)->status = PG_INVALID;
                get_blk(ssd, &p)->ipc++;
                get_blk(ssd, &p)->wp++;
                line->ipc++;
                pads++;
            }
        }
        if (pads) {
            ssd->pd_pad_pages += pads;
            ssd->oneshot_pad_pages += pads;
        }
        ssd->oneshot_seals++;
        if (pads && ssd->fdp_enabled) {
            ssd_fdp_note_pad_pages(ssd, line, pads);
        }
    }

    book_ns = MAX(stime, s->ready_ns);
    loc = ssd_oneshot_build_loc(ssd, s, ch, lun, pl, book_ns, &nxfer);
    ssd->media_ops[NAND_MEDIA_PROGRAM]++;
    qatomic_set(&ssd->media_plane_ops[NAND_MEDIA_PROGRAM],
                qatomic_read(&ssd->media_plane_ops[NAND_MEDIA_PROGRAM]) + 1);
    if (!loc.latch_confirm) {
        ssd->bus_write_pages += nxfer;
    }
    ssd->oneshot_groups++;

    if (unlikely(ssd->precon_fast)) {
        c = (NandOpCompletion) { .done_ns = book_ns, .latency_ns = 0 };
    } else if (cause) {
        c = nand_media_op_cause(&ssd->media, &loc, NAND_MEDIA_PROGRAM,
                                book_ns, cause);
    } else {
        c = nand_media_op(&ssd->media, &loc, NAND_MEDIA_PROGRAM, book_ns);
    }
    done_ns = c.done_ns;
    if (ssd->latch_reg_ready) {
        ssd->latch_reg_ready[pl_idx] = MAX(ssd->latch_reg_ready[pl_idx],
                                           done_ns);
    }
    if (s->origin == NAND_ORIGIN_HOST) {
        ssd->last_prog_done = MAX(ssd->last_prog_done, (int64_t)done_ns);
    }
    ssd->buffer_unsealed = true;
    ssd_oneshot_gc_fences(ssd, s, ch, lun, pl, done_ns);

    s->present_mask = 0;
    if (fr->open_slots > 0) {
        fr->open_slots--;
    }
    if (ssd->prog_open_slots > 0) {
        ssd->prog_open_slots--;
    }
    if (pad_missing && !ssd->fdp_enabled) {
        ssd_wp_skip_nonfree(ssd, line);
    }
    return done_ns;
}

static int16_t ssd_oneshot_get_fid(struct ssd *ssd, struct line *line,
                                   uint64_t stime)
{
    int16_t fid = line->prog_fid;

    if (fid >= 0) {
        ssd->prog_frontiers[fid].touch_gen = ++ssd->prog_gen;
        return fid;
    }
    if (ssd->prog_nfree_fids <= 0) {
        int victim_f = 0;
        uint64_t best_gen = UINT64_MAX;

        for (int f = 0; f < ssd->prog_nfrontiers; f++) {
            if (ssd->prog_frontiers[f].touch_gen < best_gen) {
                best_gen = ssd->prog_frontiers[f].touch_gen;
                victim_f = f;
            }
        }
        if (ssd->prog_frontiers[victim_f].line) {
            ssd_oneshot_seal_line(ssd, ssd->prog_frontiers[victim_f].line,
                                  stime);
        }
    }
    ftl_assert(ssd->prog_nfree_fids > 0);
    fid = ssd->prog_free_fids[--ssd->prog_nfree_fids];
    line->prog_fid = fid;
    ssd->prog_frontiers[fid].line = line;
    ssd->prog_frontiers[fid].line_id = line->id;
    ssd->prog_frontiers[fid].open_slots = 0;
    ssd->prog_frontiers[fid].touch_gen = ++ssd->prog_gen;
    return fid;
}

/*
 * Stage @ppa into its frontier's wordline slot. If @auto_commit is true,
 * commits immediately when all @wl_slots components arrive; otherwise leaves
 * the full slot for multi-plane group batching to commit across planes.
 */
static bool ssd_oneshot_stage(struct ssd *ssd, const struct ppa *ppa,
                              uint64_t stime, uint8_t origin, uint8_t prio,
                              bool auto_commit, uint64_t *done_out,
                              NandOpCause *cause)
{
    int k = ssd_oneshot_wl_pages(ssd, ppa);
    struct line *line;
    int16_t fid;
    uint32_t pl_idx, wl_start, blk_lim;
    uint8_t wl_slots, comp;
    uint64_t comp_ready = stime;
    FemuProgFrontier *fr;
    FemuProgSlot *s;

    if (k <= 1) {
        return false;
    }
    line = get_line(ssd, (struct ppa *)ppa);
    fid = ssd_oneshot_get_fid(ssd, line, stime);
    pl_idx = ssd_pl_linear(&ssd->sp, ppa->g.ch, ppa->g.lun, ppa->g.pl);
    fr = &ssd->prog_frontiers[fid];
    s = &fr->slots[pl_idx];

    blk_lim = (uint32_t)ssd->sp.pgs_per_blk;
    wl_start = ((uint32_t)ppa->g.pg / (uint32_t)k) * (uint32_t)k;
    wl_slots = (uint8_t)MIN((uint32_t)k, blk_lim - wl_start);
    comp = (uint8_t)(ppa->g.pg - wl_start);

    if (s->present_mask &&
        (s->blk != (int32_t)ppa->g.blk || s->wl_start != wl_start)) {
        ssd_oneshot_commit_slot(ssd, fid, pl_idx, stime, true, NULL);
    }
    if (ssd->sp.prog_mode == FEMU_PROG_ONESHOT_LATCH && ssd->latch_reg_ready) {
        uint64_t t_in = MAX(stime, ssd->latch_reg_ready[pl_idx]);
        NandLoc lloc = bb_decode_loc(ssd, (struct ppa *)ppa, t_in, true);
        uint64_t din_end;

        lloc.origin = origin;
        lloc.prio = prio;
        din_end = unlikely(ssd->precon_fast) ? t_in :
                  nand_media_latch_din(&ssd->media, &lloc, t_in);
        comp_ready = din_end + ssd->sp.oneshot_latch_ns;
        ssd->latch_reg_ready[pl_idx] = MAX(ssd->latch_reg_ready[pl_idx],
                                           comp_ready);
        ssd->bus_write_pages++;
    }
    if (!s->present_mask) {
        s->blk = ppa->g.blk;
        s->wl_start = wl_start;
        s->wl_slots = wl_slots;
        s->origin = origin;
        s->prio = prio;
        s->open_ns = stime;
        s->ready_ns = comp_ready;
        s->gen = ++ssd->prog_gen;
        for (int c = 0; c < NAND_MEDIA_MAX_PGTYPE; c++) {
            s->gc_src_line[c] = -1;
        }
        fr->open_slots++;
        ssd->prog_open_slots++;
    } else {
        s->ready_ns = MAX(s->ready_ns, comp_ready);
        if (prio > s->prio) {
            s->prio = prio;
        }
        if (origin == NAND_ORIGIN_HOST) {
            s->origin = NAND_ORIGIN_HOST;
        }
    }
    s->present_mask |= (uint8_t)(1u << comp);
    s->gc_src_line[comp] = ssd->cur_gc_src_line;

    if (s->present_mask == (uint8_t)((1u << wl_slots) - 1u)) {
        if (auto_commit) {
            *done_out = ssd_oneshot_commit_slot(ssd, fid, pl_idx, comp_ready,
                                                false, cause);
        } else {
            *done_out = comp_ready;
        }
        return true;
    }
    *done_out = comp_ready;
    return true;
}

uint64_t ssd_oneshot_seal_line(struct ssd *ssd, struct line *line,
                               uint64_t stime)
{
    int16_t fid;
    FemuProgFrontier *fr;
    uint64_t max_done = stime;

    if (!ssd->sp.prog_oneshot || !line || line->prog_fid < 0) {
        return 0;
    }
    fid = line->prog_fid;
    fr = &ssd->prog_frontiers[fid];
    line->prog_fid = -1;
    fr->line = NULL;
    fr->line_id = -1;
    for (uint32_t i = 0; fr->open_slots && i < (uint32_t)ssd->sp.tt_pls; i++) {
        if (fr->slots[i].present_mask) {
            uint64_t d = ssd_oneshot_commit_slot(ssd, fid, i, stime, true,
                                                 NULL);

            max_done = MAX(max_done, d);
        }
    }
    ssd->prog_free_fids[ssd->prog_nfree_fids++] = fid;
    return max_done > stime ? max_done - stime : 0;
}

uint64_t ssd_oneshot_seal_range(struct ssd *ssd, uint64_t start_lpn,
                                uint64_t end_lpn, uint64_t stime)
{
    uint64_t max_done = stime;

    if (!ssd->sp.prog_oneshot || !ssd->prog_open_slots) {
        return 0;
    }
    for (uint64_t lpn = start_lpn; lpn <= end_lpn && ssd->prog_open_slots;
         lpn++) {
        struct ppa ppa = ssd->mapping->translate(ssd, lpn);
        struct line *line;
        uint32_t pl_idx;

        if (!mapped_ppa(&ppa) || !valid_ppa(ssd, &ppa)) {
            continue;
        }
        line = get_line(ssd, &ppa);
        if (line->prog_fid < 0) {
            continue;
        }
        pl_idx = ssd_pl_linear(&ssd->sp, ppa.g.ch, ppa.g.lun, ppa.g.pl);
        if (ssd->prog_frontiers[line->prog_fid].slots[pl_idx].present_mask) {
            uint64_t d = ssd_oneshot_commit_slot(ssd, line->prog_fid, pl_idx,
                                                 stime, true, NULL);

            max_done = MAX(max_done, d);
        }
    }
    return max_done > stime ? max_done - stime : 0;
}

uint64_t ssd_oneshot_seal_all(struct ssd *ssd, uint64_t stime)
{
    uint64_t max_done = stime;

    if (!ssd->sp.prog_oneshot || !ssd->prog_open_slots) {
        return 0;
    }
    for (int f = 0; f < ssd->prog_nfrontiers && ssd->prog_open_slots; f++) {
        FemuProgFrontier *fr = &ssd->prog_frontiers[f];

        if (!fr->open_slots) {
            continue;
        }
        for (uint32_t i = 0; fr->open_slots && i < (uint32_t)ssd->sp.tt_pls;
             i++) {
            if (fr->slots[i].present_mask) {
                uint64_t d = ssd_oneshot_commit_slot(ssd, (int16_t)f, i,
                                                     stime, true, NULL);

                max_done = MAX(max_done, d);
            }
        }
    }
    return max_done > stime ? max_done - stime : 0;
}

uint64_t ssd_oneshot_seal_for_victim(struct ssd *ssd, int victim_line_id,
                                     uint64_t stime)
{
    uint64_t max_done = stime;

    if (!ssd->sp.prog_oneshot || !ssd->prog_open_slots ||
        victim_line_id < 0) {
        return 0;
    }
    for (int f = 0; f < ssd->prog_nfrontiers && ssd->prog_open_slots; f++) {
        FemuProgFrontier *fr = &ssd->prog_frontiers[f];

        if (!fr->open_slots) {
            continue;
        }
        for (uint32_t i = 0; fr->open_slots && i < (uint32_t)ssd->sp.tt_pls;
             i++) {
            FemuProgSlot *s = &fr->slots[i];
            bool hit = false;

            if (!s->present_mask) {
                continue;
            }
            for (int c = 0; c < s->wl_slots; c++) {
                if (s->gc_src_line[c] == victim_line_id) {
                    hit = true;
                    break;
                }
            }
            if (hit) {
                uint64_t d = ssd_oneshot_commit_slot(ssd, (int16_t)f, i,
                                                     stime, true, NULL);

                max_done = MAX(max_done, d);
            }
        }
    }
    return max_done > stime ? max_done - stime : 0;
}

uint64_t ssd_oneshot_flush_idle(struct ssd *ssd, uint64_t now)
{
    uint64_t limit_ns;
    uint64_t max_done = now;

    if (!ssd->sp.prog_oneshot || !ssd->sp.oneshot_flush_ms ||
        !ssd->prog_open_slots || ssd->media_ro) {
        return 0;
    }
    limit_ns = (uint64_t)ssd->sp.oneshot_flush_ms * SCALE_MS;
    for (int f = 0; f < ssd->prog_nfrontiers && ssd->prog_open_slots; f++) {
        FemuProgFrontier *fr = &ssd->prog_frontiers[f];

        if (!fr->open_slots) {
            continue;
        }
        for (uint32_t i = 0; fr->open_slots && i < (uint32_t)ssd->sp.tt_pls;
             i++) {
            FemuProgSlot *s = &fr->slots[i];
            uint64_t seen_gen = s->gen;

            if (s->present_mask && now >= s->open_ns + limit_ns &&
                s->gen == seen_gen) {
                uint64_t d = ssd_oneshot_commit_slot(ssd, (int16_t)f, i,
                                                     now, true, NULL);

                max_done = MAX(max_done, d);
            }
        }
    }
    if (max_done > now) {
        ssd->buffer_bg_fence = MAX(ssd->buffer_bg_fence, max_done);
    }
    return max_done > now ? max_done - now : 0;
}

/*
 * Unprotected power cut: unconfirmed components sitting in controller SRAM
 * (oneshot-buffered) or volatile die page latches (oneshot-latched) never ran
 * their wordline confirm + tPROG, so their mappings and logical LBAs are lost
 * and the torn open wordlines are sealed past PG_FREE.
 */
bool ssd_oneshot_power_loss(struct ssd *ssd)
{
    FemuCtrl *n = ssd_ctrl(ssd);
    uint32_t page_size = ssd_page_size(ssd);
    bool lost = false;

    if (!ssd->sp.prog_oneshot || !ssd->prog_frontiers ||
        !ssd->prog_open_slots) {
        return false;
    }
    for (int f = 0; f < ssd->prog_nfrontiers && ssd->prog_open_slots; f++) {
        FemuProgFrontier *fr = &ssd->prog_frontiers[f];

        if (!fr->open_slots) {
            continue;
        }
        for (uint32_t i = 0; fr->open_slots && i < (uint32_t)ssd->sp.tt_pls;
             i++) {
            FemuProgSlot *s = &fr->slots[i];
            struct ppa p = { .ppa = 0 };
            struct line *line;
            uint32_t ch, lun, pl;
            uint64_t pads = 0;

            if (!s->present_mask) {
                continue;
            }
            ssd_pl_unlinear(&ssd->sp, i, &ch, &lun, &pl);
            p.g.ch = ch;
            p.g.lun = lun;
            p.g.pl = pl;
            p.g.blk = s->blk;
            line = get_line(ssd, &p);

            for (uint8_t comp = 0; comp < s->wl_slots; comp++) {
                p.g.pg = s->wl_start + comp;
                if (s->present_mask & (1u << comp)) {
                    uint64_t lpn = get_rmap_ent(ssd, &p);

                    if (lpn != INVALID_LPN && !rmap_is_tp(lpn) &&
                        valid_lpn(ssd, lpn)) {
                        struct ppa cur = get_maptbl_ent(ssd, lpn);

                        if (cur.ppa == p.ppa) {
                            NvmeNamespace *ns = ssd_lpn_ns(ssd, lpn);
                            struct ppa unm = { .ppa = UNMAPPED_PPA };

                            set_maptbl_ent(ssd, lpn, &unm);
                            rcache_invalidate(ssd, lpn);
                            if (ssd->fdp_written) {
                                uint64_t per = page_size >> 9;
                                uint64_t b0 = lpn * per;

                                if (b0 < ssd->fdp_written_bits) {
                                    bitmap_clear(ssd->fdp_written, b0,
                                                 MIN(per,
                                                     ssd->fdp_written_bits -
                                                     b0));
                                }
                            }
                            if (n && n->mbe && ns) {
                                uint8_t idx = NVME_ID_NS_FLBAS_INDEX(
                                    ns->id_ns.flbas);
                                uint8_t shift = ns->id_ns.lbaf[idx].lbads;
                                uint64_t off = lpn * page_size -
                                               ssd_ns_byte_base(ssd, ns);
                                uint64_t slba = off >> shift;
                                uint32_t lbas = page_size >> shift;
                                uint8_t *base =
                                    (uint8_t *)n->mbe->logical_space +
                                    ns->backend_offset;

                                backend_lock_range(n->mbe,
                                                   ns->backend_offset + off,
                                                   page_size);
                                backend_mark_dirty(n->mbe,
                                                   ns->backend_offset + off,
                                                   page_size);
                                memset(base + off, 0, page_size);
                                bitmap_clear(ns->util, slba, lbas);
                                femu_lsi_clear(ns, slba, lbas);
                                if (ns->sdc) {
                                    bitmap_clear(ns->sdc, slba, lbas);
                                }
                                backend_unlock_range(n->mbe,
                                                     ns->backend_offset + off,
                                                     page_size);
                            }
                        }
                    }
                    set_rmap_ent(ssd, INVALID_LPN, &p);
                    if (get_pg(ssd, &p)->status == PG_VALID) {
                        if (ssd->fdp_enabled) {
                            ssd_fdp_invalidate_page(ssd, &p);
                        } else {
                            mark_page_invalid(ssd, &p);
                        }
                    }
                    ssd->oneshot_cut_lost++;
                    lost = true;
                } else if (get_pg(ssd, &p)->status == PG_FREE) {
                    get_pg(ssd, &p)->status = PG_INVALID;
                    get_blk(ssd, &p)->ipc++;
                    get_blk(ssd, &p)->wp++;
                    line->ipc++;
                    pads++;
                }
            }
            if (pads) {
                ssd->pd_pad_pages += pads;
                ssd->oneshot_pad_pages += pads;
                if (ssd->fdp_enabled) {
                    ssd_fdp_note_pad_pages(ssd, line, pads);
                }
            }
            s->present_mask = 0;
            if (fr->open_slots > 0) {
                fr->open_slots--;
            }
            if (ssd->prog_open_slots > 0) {
                ssd->prog_open_slots--;
            }
            if (!ssd->fdp_enabled) {
                ssd_wp_skip_nonfree(ssd, line);
            }
        }
    }
    if (ssd->latch_reg_ready) {
        memset(ssd->latch_reg_ready, 0,
               (size_t)ssd->sp.tt_pls * sizeof(uint64_t));
    }
    return lost;
}

static uint64_t ssd_advance_one(struct ssd *ssd, struct ppa *ppa,
                                struct nand_cmd *ncmd)
{
    uint64_t stime = (ncmd->stime == 0) ?
        ssd_now(ssd) : ncmd->stime;
    NandOpCompletion c;
    uint64_t reads = 0;
    NandLoc loc;
    NandMediaOp op;

    ncmd->at = stime;
    if (ssd->wc_on) {
        memset(&ssd->wc_last, 0, sizeof(ssd->wc_last));
    }
    switch (ncmd->cmd) {
    case NAND_READ:  op = NAND_MEDIA_READ;    break;
    case NAND_WRITE: op = NAND_MEDIA_PROGRAM; break;
    case NAND_ERASE: op = NAND_MEDIA_ERASE;   break;
    default:
        ftl_err("Unsupported NAND command: 0x%x\n", ncmd->cmd);
        return 0;
    }
    /*
     * Count the read against its block. Every bbssd NAND read passes through
     * here, host or collection, and a read stresses the other pages in the
     * block -- so this is the pressure a device watches to decide when data
     * must be rewritten. Reads answered from the write buffer or the read cache
     * never reach the media and correctly do not count, and a translation-page
     * read is only charged for time: it addresses a placeholder block, whose
     * data pages it does not disturb.
     */
    /* two-pass program: a wordline before its fine pass is in the buffer */
    if (unlikely(ssd->sp.prog_pass2_ns) && op == NAND_MEDIA_READ &&
        !bb_io_meta(ncmd->type) && ssd_pass2_staged(ssd, ppa)) {
        ssd->pass2_staged_reads++;
        return 0;
    }
    /* one-shot program: a staged wordline before group commit is in SRAM */
    if (unlikely(ssd->sp.prog_oneshot) && op == NAND_MEDIA_READ &&
        !bb_io_meta(ncmd->type) && ssd_oneshot_staged(ssd, ppa)) {
        ssd->oneshot_staged_reads++;
        return 0;
    }
    if (unlikely(ssd->sp.prog_oneshot) && op == NAND_MEDIA_PROGRAM &&
        !bb_io_meta(ncmd->type)) {
        uint8_t origin = ncmd->type == USER_IO ? NAND_ORIGIN_HOST :
                         ncmd->type == GC_IO   ? NAND_ORIGIN_GC :
                         ncmd->type == TP_IO   ? NAND_ORIGIN_TP :
                         ncmd->type == MAP_IO  ? NAND_ORIGIN_MAP :
                                                 NAND_ORIGIN_OTHER;
        uint8_t prio = bb_cmd_prio(ssd, ncmd);
        uint64_t done_ns = stime;
        NandOpCause w = { 0 };

        if (ssd_oneshot_stage(ssd, ppa, stime, origin, prio, true, &done_ns,
                              ssd->wc_on ? &w : NULL)) {
            if (ssd->wc_on && w.wait_ns + w.ecc_ns > 0) {
                ssd_wait_note(&ssd->wc_last, &w);
            }
            return done_ns > stime ? done_ns - stime : 0;
        }
    }
    if (unlikely(ssd->sp.rain_parity) && op == NAND_MEDIA_READ &&
        !bb_io_meta(ncmd->type)) {
        int off = ssd_offline_die(ssd);

        /*
         * A page on a failed die (a member that failed after its line
         * opened), or on the die OCP event 0016h holds offline.
         */
        if (ssd->sp.rain_fidx[ppa->g.lun * ssd->sp.nchs + ppa->g.ch] <
            ssd->sp.rain_nfail ||
            ppa->g.ch * ssd->sp.luns_per_ch + ppa->g.lun == off) {
            return ssd_rain_read(ssd, ppa, stime) - stime;
        }
    } else if (unlikely(ssd->sp.die_parity) && op == NAND_MEDIA_READ &&
               !bb_io_meta(ncmd->type)) {
        int failed = ssd_offline_die(ssd);

        if (failed >= 0 &&
            ppa->g.ch * ssd->sp.luns_per_ch + ppa->g.lun == failed) {
            return ssd_parity_read(ssd, ppa, failed, stime) - stime;
        }
    }
    if (op == NAND_MEDIA_READ && !bb_io_meta(ncmd->type)) {
        reads = bb_note_block_read(get_blk(ssd, ppa));
    }

    ssd->media_ops[op]++;
    /* the thermal model reads these from the main loop */
    qatomic_set(&ssd->media_plane_ops[op],
                qatomic_read(&ssd->media_plane_ops[op]) + 1);
    if (op == NAND_MEDIA_PROGRAM) {
        ssd->bus_write_pages++;
    }
    loc = bb_decode_loc(ssd, ppa, stime, !bb_io_meta(ncmd->type));
    loc.origin = ncmd->type == USER_IO ? NAND_ORIGIN_HOST :
                 ncmd->type == GC_IO   ? NAND_ORIGIN_GC :
                 ncmd->type == TP_IO   ? NAND_ORIGIN_TP :
                 ncmd->type == MAP_IO  ? NAND_ORIGIN_MAP : NAND_ORIGIN_OTHER;
    loc.prio = bb_cmd_prio(ssd, ncmd);
    /*
     * Bounded two-pass staging buffer (pass2_stage_pages): when coarse-pass
     * pages held pending fine-pass completion reach capacity, stall the next
     * host/GC program until a fine pass completes and frees staging slots.
     */
    if (unlikely(ssd->sp.prog_pass2_ns && ssd->sp.pass2_stage_pages) &&
        op == NAND_MEDIA_PROGRAM && !bb_io_meta(ncmd->type)) {
        if (ssd->pass2_staged_live >= ssd->sp.pass2_stage_pages) {
            uint64_t target = ssd->pass2_earliest_done_ns > stime ?
                              ssd->pass2_earliest_done_ns :
                              stime + ssd->sp.prog_pass2_ns;

            ssd->pass2_stage_stalls++;
            ssd->pass2_stage_stall_ns += target - stime;
            stime = target;
        }
        ssd->pass2_staged_live++;
    }
    if (unlikely(ssd->precon_fast)) {
        c = (NandOpCompletion) { .done_ns = stime, .latency_ns = 0 };
    } else if (ssd->wc_on) {
        NandOpCause w;

        c = nand_media_op_cause(&ssd->media, &loc, op, stime, &w);
        ssd_wait_note(&ssd->wc_last, &w);
    } else {
        c = nand_media_op(&ssd->media, &loc, op, stime);
    }
    /*
     * durable_at_done: the end of the host program just booked. A merge
     * or collection program after it (GC_IO) must not take its place.
     */
    if (op == NAND_MEDIA_PROGRAM && ncmd->type == USER_IO) {
        ssd->last_prog_done = c.done_ns;
    }
    if (unlikely(ssd->sp.prog_pass2_ns) && op == NAND_MEDIA_PROGRAM &&
        !bb_io_meta(ncmd->type)) {
        ssd_pass2_book(ssd, ppa, &loc, c.done_ns);
    }
    if (unlikely(ssd->sp.die_parity) && op == NAND_MEDIA_PROGRAM &&
        !bb_io_meta(ncmd->type)) {
        ssd_parity_book(ssd, ppa, c.done_ns);
    }
    /* rain_parity: the last data page of a row books the row's parity */
    if (unlikely(ssd->sp.rain_parity) && op == NAND_MEDIA_PROGRAM &&
        !bb_io_meta(ncmd->type)) {
        struct ssdparams *spp = &ssd->sp;
        int epoch = get_line(ssd, ppa)->rain_epoch;
        int s = ssd_rain_members(spp, epoch);
        int kp = s - 1 - (ppa->g.pg * spp->pls_per_lun + ppa->g.pl) % s;
        int last = ssd_rain_unrank(spp, epoch, kp == s - 1 ? s - 2 : s - 1);

        if (ppa->g.lun * spp->nchs + ppa->g.ch == last) {
            ssd_rain_book(ssd, ppa->g.blk, epoch, ppa->g.pl, ppa->g.pg,
                          c.done_ns);
        }
    }
    /* retries and soft decode of a host read (rber_ppb) */
    if (unlikely(ssd->sp.rber_ppb) && op == NAND_MEDIA_READ &&
        ncmd->type == USER_IO) {
        uint64_t done = ssd_rber_read(ssd, ppa, &loc, c.done_ns, reads);

        return done - stime;
    }
    return c.latency_ns;
}

/*
 * plm: the LUN time one GC booking added, as the move of the LUN's
 * busy-until time past the later of @before (its end before the
 * booking) and @stime. A booking behind queued work adds its own time
 * only, so the sum over an NDWIN is the GC time the LUNs carry.
 */
static void ssd_plm_gc_time(struct ssd *ssd, struct nand_lun *lun,
                            uint64_t before, uint64_t stime)
{
    uint64_t end = nand_lun_end(lun);
    uint64_t from = MAX(before, stime);

    if (end > from) {
        ssd->plm_gc_lun_ns += end - from;
    }
    /*
     * The hold of a Set 14h waits for this end. Host bookings never set
     * it, but this end includes host work queued ahead on the LUN.
     */
    if (end > ssd->plm_gc_end) {
        qatomic_set(&ssd->plm_gc_end, end);
    }
}

uint64_t ssd_advance_status(struct ssd *ssd, struct ppa *ppa,
                            struct nand_cmd *ncmd)
{
    struct nand_lun *lun;
    uint64_t before;
    uint64_t lat;

    if (likely(!ssd->plm) || ncmd->type != GC_IO) {
        return ssd_advance_one(ssd, ppa, ncmd);
    }
    lun = get_lun(ssd, ppa);
    before = nand_lun_end(lun);
    lat = ssd_advance_one(ssd, ppa, ncmd);
    ssd_plm_gc_time(ssd, lun, before, ncmd->at);
    return lat;
}

/**
 * ssd_media_seal - keep the work booked on the LUN of @ppa where it is
 * @ssd: the device
 * @ppa: a page of the LUN
 *
 * With pe_suspend, a read suspends a program or erase on its LUN, and all
 * work queued on the LUN then ends that much after its booked end. After
 * this call no read moves the work booked so far: a read that arrives
 * before that work ends starts when it ends, and may suspend only work
 * booked after the call.
 *
 *   LUN  [booked work ........]|[booked after the call]
 *                              ^ seal: reads start here or after
 *
 * Returns the seal time, the end of the booked work. With pe_suspend off
 * it does nothing and returns 0.
 */
uint64_t ssd_media_seal(struct ssd *ssd, struct ppa *ppa)
{
    NandLoc loc = {
        .ch = ppa->g.ch, .lun = ppa->g.lun, .pl = ppa->g.pl,
    };

    if (!ssd->sp.pe_suspend) {
        return 0;
    }
    return nand_media_seal(&ssd->media, &loc,
                           nand_lun_end(get_lun(ssd, ppa)));
}

/*
 * ssd_media_seal_any - ssd_media_seal(), under pe_suspend or read_prio
 *
 * GC uses it for its copies. With read_prio a read can go ahead of a
 * queued program, so it also moves a booked copy. After this call it does
 * not. Returns the seal time, or 0 with neither policy.
 */
uint64_t ssd_media_seal_any(struct ssd *ssd, struct ppa *ppa)
{
    NandLoc loc = {
        .ch = ppa->g.ch, .lun = ppa->g.lun, .pl = ppa->g.pl,
    };

    if (!ssd->sp.pe_suspend && !ssd->sp.read_prio) {
        return 0;
    }
    return nand_media_seal_any(&ssd->media, &loc,
                           nand_lun_end(get_lun(ssd, ppa)));
}

/* whether a read of @ppa reads the other dies of its stripe instead */
static bool ssd_read_degraded(struct ssd *ssd, struct ppa *ppa)
{
    struct ssdparams *spp = &ssd->sp;
    int die = ppa->g.ch * spp->luns_per_ch + ppa->g.lun;

    if (spp->rain_parity) {
        return spp->rain_fidx[ppa->g.lun * spp->nchs + ppa->g.ch] <
               spp->rain_nfail || die == ssd_offline_die(ssd);
    }
    return spp->die_parity && die == ssd_offline_die(ssd);
}

/*
 * ssd_media_seal_read - ssd_media_seal_any() for the LUNs a read of @ppa uses
 *
 * A read of a failed or offline die reads the other dies of its stripe
 * (ssd_rain_read(), ssd_parity_read()), so all dies are sealed then. A
 * sealed die needs no read of its own, so sealing it too does no harm.
 * Returns the latest seal time, or 0 with neither policy.
 */
uint64_t ssd_media_seal_read(struct ssd *ssd, struct ppa *ppa)
{
    uint64_t end = 0;

    if (!ssd_read_degraded(ssd, ppa)) {
        return ssd_media_seal_any(ssd, ppa);
    }
    for (int ch = 0; ch < ssd->sp.nchs; ch++) {
        for (int lun = 0; lun < ssd->sp.luns_per_ch; lun++) {
            struct ppa p = *ppa;

            p.g.ch = ch;
            p.g.lun = lun;
            end = MAX(end, ssd_media_seal_any(ssd, &p));
        }
    }
    return end;
}

/*
 * One more page read of a decode retry or a soft decode, booked on the LUN
 * and channel from @t. It stresses the block and counts as a media read,
 * as the first read did. Returns when it ends.
 */
uint64_t ssd_media_read_pass(struct ssd *ssd, struct ppa *ppa,
                             const NandLoc *loc, uint64_t t)
{
    bb_note_block_read(get_blk(ssd, ppa));
    ssd->media_ops[NAND_MEDIA_READ]++;
    qatomic_set(&ssd->media_plane_ops[NAND_MEDIA_READ],
                qatomic_read(&ssd->media_plane_ops[NAND_MEDIA_READ]) + 1);
    return nand_media_op(&ssd->media, loc, NAND_MEDIA_READ, t).done_ns;
}

/*
 * Multi-plane variant: one command sequence addressing the same block on every
 * plane of a LUN, which real NAND runs as a single array operation rather than
 * one erase after another. GC erase reclaims the same block index on every
 * plane, exactly the shape the die can batch; with mp_program and mp_read the
 * host datapath sends programs and reads of one page on several planes here.
 *
 * With one plane there is nothing to batch, so this is the ordinary single-op
 * path and the default configuration is untouched.
 */
uint64_t ssd_advance_status_multiplane(struct ssd *ssd, struct ppa *ppas,
                                       int nppas, struct nand_cmd *ncmd)
{
    NandLoc locs[1 << PL_BITS];
    struct nand_lun *lun = NULL;
    uint64_t before = 0;
    uint64_t stime;
    uint64_t lat;
    NandMediaOp op;
    int i;

    if (nppas <= 1) {
        return ssd_advance_status(ssd, &ppas[0], ncmd);
    }
    ftl_assert(nppas <= (1 << PL_BITS));

    switch (ncmd->cmd) {
    case NAND_READ:  op = NAND_MEDIA_READ;    break;
    case NAND_WRITE: op = NAND_MEDIA_PROGRAM; break;
    case NAND_ERASE: op = NAND_MEDIA_ERASE;   break;
    default:
        ftl_err("Unsupported NAND command: 0x%x\n", ncmd->cmd);
        return 0;
    }

    stime = (ncmd->stime == 0) ?
        ssd_now(ssd) : ncmd->stime;
    if (unlikely(ssd->plm) && ncmd->type == GC_IO) {
        lun = get_lun(ssd, &ppas[0]);
        before = nand_lun_end(lun);
    }

    if (unlikely(ssd->sp.prog_oneshot) && op == NAND_MEDIA_PROGRAM &&
        !bb_io_meta(ncmd->type)) {
        uint8_t origin = ncmd->type == USER_IO ? NAND_ORIGIN_HOST :
                         ncmd->type == GC_IO   ? NAND_ORIGIN_GC :
                         ncmd->type == TP_IO   ? NAND_ORIGIN_TP :
                         ncmd->type == MAP_IO  ? NAND_ORIGIN_MAP :
                                                 NAND_ORIGIN_OTHER;
        uint8_t prio = bb_cmd_prio(ssd, ncmd);
        int16_t ready_fids[1 << PL_BITS];
        uint32_t ready_pls[1 << PL_BITS];
        NandLoc glocs[1 << PL_BITS];
        int nready = 0;
        uint64_t book_ns = stime;
        uint64_t done_ns;
        bool handled = true;

        for (i = 0; i < nppas; i++) {
            uint64_t d_unused = stime;

            if (!ssd_oneshot_stage(ssd, &ppas[i], stime, origin, prio, false,
                                   &d_unused, NULL)) {
                handled = false;
                break;
            }
            {
                struct line *ln = get_line(ssd, &ppas[i]);
                uint32_t pl_idx = ssd_pl_linear(&ssd->sp, ppas[i].g.ch,
                                                ppas[i].g.lun, ppas[i].g.pl);
                FemuProgSlot *s =
                    &ssd->prog_frontiers[ln->prog_fid].slots[pl_idx];

                if (s->present_mask == (uint8_t)((1u << s->wl_slots) - 1u)) {
                    uint32_t nxfer = 0;

                    ready_fids[nready] = ln->prog_fid;
                    ready_pls[nready] = pl_idx;
                    book_ns = MAX(book_ns, s->ready_ns);
                    glocs[nready] = ssd_oneshot_build_loc(
                        ssd, s, ppas[i].g.ch, ppas[i].g.lun, ppas[i].g.pl,
                        book_ns, &nxfer);
                    if (!glocs[nready].latch_confirm) {
                        ssd->bus_write_pages += nxfer;
                    }
                    ssd->oneshot_groups++;
                    nready++;
                }
            }
        }
        if (handled) {
            if (!nready) {
                return 0;
            }
            ssd->media_ops[NAND_MEDIA_PROGRAM]++;
            qatomic_set(&ssd->media_plane_ops[NAND_MEDIA_PROGRAM],
                        qatomic_read(&ssd->media_plane_ops[NAND_MEDIA_PROGRAM])
                        + nready);
            if (unlikely(ssd->precon_fast)) {
                done_ns = book_ns;
            } else if (nready == 1) {
                done_ns = nand_media_op(&ssd->media, &glocs[0],
                                        NAND_MEDIA_PROGRAM, book_ns).done_ns;
            } else {
                done_ns = nand_media_multiplane(&ssd->media, glocs, nready,
                                                NAND_MEDIA_PROGRAM,
                                                book_ns).done_ns;
            }
            if (lun) {
                ssd_plm_gc_time(ssd, lun, before, stime);
            }
            ssd->buffer_unsealed = true;
            for (i = 0; i < nready; i++) {
                FemuProgFrontier *fr = &ssd->prog_frontiers[ready_fids[i]];
                FemuProgSlot *s = &fr->slots[ready_pls[i]];
                uint32_t ch, lun_id, pl;

                ssd_pl_unlinear(&ssd->sp, ready_pls[i], &ch, &lun_id, &pl);
                if (ssd->latch_reg_ready) {
                    ssd->latch_reg_ready[ready_pls[i]] =
                        MAX(ssd->latch_reg_ready[ready_pls[i]], done_ns);
                }
                if (s->origin == NAND_ORIGIN_HOST) {
                    ssd->last_prog_done = MAX(ssd->last_prog_done,
                                              (int64_t)done_ns);
                }
                ssd_oneshot_gc_fences(ssd, s, ch, lun_id, pl, done_ns);
                s->present_mask = 0;
                if (fr->open_slots > 0) {
                    fr->open_slots--;
                }
                if (ssd->prog_open_slots > 0) {
                    ssd->prog_open_slots--;
                }
            }
            return done_ns > stime ? done_ns - stime : 0;
        }
    }

    for (i = 0; i < nppas; i++) {
        if (op == NAND_MEDIA_READ && !bb_io_meta(ncmd->type)) {
            bb_note_block_read(get_blk(ssd, &ppas[i]));
        }
        locs[i] = bb_decode_loc(ssd, &ppas[i], stime,
                               !bb_io_meta(ncmd->type));
        locs[i].origin = ncmd->type == USER_IO ? NAND_ORIGIN_HOST :
                         ncmd->type == GC_IO   ? NAND_ORIGIN_GC :
                         ncmd->type == TP_IO   ? NAND_ORIGIN_TP :
                         ncmd->type == MAP_IO  ? NAND_ORIGIN_MAP :
                                                 NAND_ORIGIN_OTHER;
        locs[i].prio = bb_cmd_prio(ssd, ncmd);
    }

    ssd->media_ops[op]++;
    qatomic_set(&ssd->media_plane_ops[op],
                qatomic_read(&ssd->media_plane_ops[op]) + nppas);
    if (op == NAND_MEDIA_PROGRAM) {
        ssd->bus_write_pages += nppas;
    }
    if (unlikely(ssd->precon_fast)) {
        return 0;
    }
    lat = nand_media_multiplane(&ssd->media, locs, nppas, op,
                                stime).latency_ns;
    /* the planes of one multi-plane command share one LUN */
    if (lun) {
        ssd_plm_gc_time(ssd, lun, before, stime);
    }
    return lat;
}

/**
 * ssd_copyback_ok - may collection move @src to @dst on the die?
 * @ssd: the device
 * @src: the valid page collection moves
 * @dst: the destination page collection chose
 *
 * Copyback keeps the page in the die's page register, so source and
 * destination must share a channel, a LUN and a plane. The controller never
 * sees the data and cannot correct it, so a page whose read needs correction
 * goes off-chip instead.
 */
bool ssd_copyback_ok(struct ssd *ssd, struct ppa *src, struct ppa *dst)
{
    NandLoc loc;

    if (!ssd->sp.gc_copyback || src->g.ch != dst->g.ch ||
        src->g.lun != dst->g.lun || src->g.pl != dst->g.pl) {
        return false;
    }
    if (ssd->mixed_nand &&
        get_line(ssd, src)->cell != get_line(ssd, dst)->cell) {
        return false;
    }
    /* a parameter page without odd to even copyback (bytes 6-7 bit 4) */
    if (ssd->sp.onfi_cb_parity && ((src->g.pg ^ dst->g.pg) & 1)) {
        return false;
    }
    loc = bb_decode_loc(ssd, src, gc_clock(ssd), true);
    return nand_media_read_ecc_ns(&ssd->media, &loc) == 0;
}

/**
 * ssd_read_hold - count and decode a host read held for a sequence
 * @ssd: the device
 * @ppa: the page
 * @stime: start time of the command
 *
 * Does for one page what ssd_advance_status() does before it charges the
 * media, at the same point in LPN order, so read counts and the wear and
 * disturb tiers each page sees stay as without the sequence.
 */
NandLoc ssd_read_hold(struct ssd *ssd, struct ppa *ppa, uint64_t stime)
{
    NandLoc loc;

    bb_note_block_read(get_blk(ssd, ppa));
    ssd->media_ops[NAND_MEDIA_READ]++;
    qatomic_set(&ssd->media_plane_ops[NAND_MEDIA_READ],
                qatomic_read(&ssd->media_plane_ops[NAND_MEDIA_READ]) + 1);
    loc = bb_decode_loc(ssd, ppa, stime, true);
    loc.origin = NAND_ORIGIN_HOST;
    loc.prio = ssd->cur_host_prio ? ssd->cur_host_prio : 2;
    return loc;
}

/**
 * ssd_advance_status_seq - time held reads of one LUN as one sequence
 * @ssd: the device
 * @locs: @n pages of one LUN from ssd_read_hold(), in LPN order
 * @n: number of pages
 * @stime: start time of the command
 *
 * Returns the longest latency.
 */
uint64_t ssd_advance_status_seq(struct ssd *ssd, const NandLoc *locs, int n,
                                uint64_t stime)
{
    g_autofree NandOpCompletion *out = g_new(NandOpCompletion, n);
    uint64_t lat = 0;
    int i;

    nand_media_read_seq(&ssd->media, locs, n, stime, out);
    for (i = 0; i < n; i++) {
        lat = MAX(lat, out[i].latency_ns);
    }
    return lat;
}

/**
 * ssd_advance_copyback - time a collection move done on the die
 * @ssd: the device
 * @src: the page read into the page register
 * @dst: the page programmed from it
 * @start: when the move may start, 0 for now
 *
 * Counts as one read of the source block and one program, like the off-chip
 * move it replaces, and returns when the program ends.
 */
uint64_t ssd_advance_copyback(struct ssd *ssd, struct ppa *src,
                              struct ppa *dst, uint64_t start)
{
    uint64_t stime = start ? start : ssd_now(ssd);
    NandLoc sloc;
    NandLoc dloc;

    bb_note_block_read(get_blk(ssd, src));
    ssd->media_ops[NAND_MEDIA_READ]++;
    ssd->media_ops[NAND_MEDIA_PROGRAM]++;
    qatomic_set(&ssd->media_plane_ops[NAND_MEDIA_READ],
                qatomic_read(&ssd->media_plane_ops[NAND_MEDIA_READ]) + 1);
    qatomic_set(&ssd->media_plane_ops[NAND_MEDIA_PROGRAM],
                qatomic_read(&ssd->media_plane_ops[NAND_MEDIA_PROGRAM]) + 1);
    sloc = bb_decode_loc(ssd, src, stime, true);
    dloc = bb_decode_loc(ssd, dst, stime, true);
    return nand_media_copyback(&ssd->media, &sloc, &dloc, stime).done_ns;
}
