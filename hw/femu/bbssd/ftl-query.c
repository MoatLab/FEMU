/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * bbssd state for query-femu. Runs on the controller's FTL thread between
 * two requests, so the lists, counters and pages it reads all describe the
 * same point in time. ssd_stats_read() is the exception: query-stats calls
 * it from the main loop, and it reads only the copy ssd_stats_publish()
 * made.
 */
#include "qemu/osdep.h"
#include "qemu/atomic.h"
#include "qemu/seqlock.h"
#include "qemu/timer.h"
#include "ftl.h"
#include "ftl-internal.h"
#include "ftl-tier.h"
#include "ftl-qemu.h"
#include "../femu-query.h"

static void ssd_query_mark_wp(uint8_t *state, struct write_pointer *wp)
{
    if (wp->curline) {
        state[wp->curline->id] = FEMU_LINE_STATE_OPEN;
    }
}

/*
 * The FTL keeps no state field per line: a line's state is the list that
 * holds it. Mark every line from the lists and the write pointers.
 */
static void ssd_query_line_states(struct ssd *ssd, uint8_t *state)
{
    struct line_mgmt *lm = &ssd->lm;
    pqueue_t *pq = lm->victim_line_pq;
    struct line *line;
    size_t i;

    memset(state, FEMU_LINE_STATE_UNLISTED, lm->tt_lines);
    for (i = 0; i < (size_t)lm->tt_lines; i++) {
        if (lm->lines[i].retired) {
            state[i] = FEMU_LINE_STATE_RETIRED;
        } else if (lm->lines[i].spare) {
            state[i] = FEMU_LINE_STATE_SPARE;
        } else if (lm->lines[i].reserve) {
            state[i] = FEMU_LINE_STATE_RESERVE;
        }
    }
    QTAILQ_FOREACH(line, &lm->free_line_list, entry) {
        state[line->id] = FEMU_LINE_STATE_FREE;
    }
    QTAILQ_FOREACH(line, &lm->full_line_list, entry) {
        state[line->id] = FEMU_LINE_STATE_FULL;
    }
    for (i = 1; i < pq->size; i++) {
        state[((struct line *)pq->d[i])->id] = FEMU_LINE_STATE_VICTIM;
    }
    ssd_query_mark_wp(state, &ssd->wp);
    ssd_query_mark_wp(state, &ssd->hot_wp);
    ssd_query_mark_wp(state, &ssd->gc_wp);
    ssd_query_mark_wp(state, &ssd->log_wp);
    ssd_query_mark_wp(state, &ssd->stream_gc_wp);
    ssd_query_mark_wp(state, &ssd->tp_wp);
    for (i = 0; i < ARRAY_SIZE(ssd->stream_wp); i++) {
        ssd_query_mark_wp(state, &ssd->stream_wp[i]);
    }
    for (i = 0; i < (size_t)lm->tt_lines; i++) {
        if (lm->lines[i].reclaiming) {
            state[i] = FEMU_LINE_STATE_RECLAIMING;
        }
    }
}

/*
 * A line takes its block index in every plane of every LUN it spans: the
 * whole device, or the dies of its reclaim group.
 */
static void ssd_query_block_wear(struct ssd *ssd, struct line *line,
                                 uint32_t *lo, uint32_t *hi)
{
    struct ssdparams *spp = &ssd->sp;
    int id = line->id;
    int ch0, ch1, lun0, lun1;

    ssd_line_dies(ssd, line, &ch0, &ch1, &lun0, &lun1);
    for (int ch = ch0; ch < ch1; ch++) {
        for (int lun = lun0; lun < lun1; lun++) {
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                uint32_t e = ssd->ch[ch].lun[lun].pl[pl].blk[id].erase_cnt;

                *lo = MIN(*lo, e);
                *hi = MAX(*hi, e);
            }
        }
    }
}

static void ssd_query_line_wear(struct ssd *ssd, int id, FemuQueryLine *out)
{
    uint32_t lo = UINT32_MAX;
    uint32_t hi = 0;

    ssd_query_block_wear(ssd, &ssd->lm.lines[id], &lo, &hi);
    out->erase_min = lo;
    out->erase_max = hi;
}

/* Unit @u of group @g, at index g * units-per-group + u in @state. */
static uint32_t ssd_query_ru_index(struct ssd *ssd, FemuReclaimUnit *ru)
{
    return ru->rgidx * ssd->rg[0].tt_nru + ru->ruidx;
}

/*
 * Like lines, a reclaim unit's state is the list or heap that holds it, or
 * the handle that writes to it. Free comes first: a free unit keeps the
 * handle that last wrote it.
 */
static void ssd_query_ru_states(struct ssd *ssd, uint8_t *state)
{
    FemuReclaimUnit *ru;

    memset(state, FEMU_RECLAIM_UNIT_STATE_UNLISTED,
           ssd->nrg * ssd->rg[0].tt_nru);
    for (uint64_t g = 0; g < ssd->nrg; g++) {
        struct ru_mgmt *rm = ssd->rg[g].ru_mgmt;

        QTAILQ_FOREACH(ru, &rm->full_ru_list, entry) {
            state[ssd_query_ru_index(ssd, ru)] = FEMU_RECLAIM_UNIT_STATE_FULL;
        }
        /* a closed pSLC unit waits for its fold as a full unit would */
        QTAILQ_FOREACH(ru, &rm->slc_closed_list, entry) {
            state[ssd_query_ru_index(ssd, ru)] = FEMU_RECLAIM_UNIT_STATE_FULL;
        }
        for (int i = 0; i < ssd->rg[g].tt_nru; i++) {
            if (ssd->rg[g].rus[i].pos) {
                state[ssd_query_ru_index(ssd, &ssd->rg[g].rus[i])] =
                    FEMU_RECLAIM_UNIT_STATE_VICTIM;
            }
        }
    }
    for (uint64_t h = 0; h < ssd->nruhs; h++) {
        FemuRuHandle *ruh = &ssd->ruhs[h];

        for (uint64_t g = 0; g < ssd->nrg; g++) {
            if (ruh->rus[g]) {
                state[ssd_query_ru_index(ssd, ruh->rus[g])] =
                    FEMU_RECLAIM_UNIT_STATE_OPEN;
            }
            if (ruh->gc_rus[g]) {
                state[ssd_query_ru_index(ssd, ruh->gc_rus[g])] =
                    FEMU_RECLAIM_UNIT_STATE_OPEN;
            }
        }
    }
    for (uint64_t g = 0; g < ssd->nrg; g++) {
        QTAILQ_FOREACH(ru, &ssd->rg[g].ru_mgmt->free_ru_list, entry) {
            state[ssd_query_ru_index(ssd, ru)] = FEMU_RECLAIM_UNIT_STATE_FREE;
        }
        QTAILQ_FOREACH(ru, &ssd->rg[g].ru_mgmt->slc_free_list, entry) {
            state[ssd_query_ru_index(ssd, ru)] = FEMU_RECLAIM_UNIT_STATE_FREE;
        }
        for (int i = 0; i < ssd->rg[g].tt_nru; i++) {
            if (ssd->rg[g].rus[i].retired) {
                state[ssd_query_ru_index(ssd, &ssd->rg[g].rus[i])] =
                    FEMU_RECLAIM_UNIT_STATE_RETIRED;
            } else if (ssd->rg[g].rus[i].reserve) {
                state[ssd_query_ru_index(ssd, &ssd->rg[g].rus[i])] =
                    FEMU_RECLAIM_UNIT_STATE_RESERVE;
            }
        }
    }
}

static void ssd_query_fdp(struct ssd *ssd, FemuQueryNs *q)
{
    uint32_t total = ssd->nrg * ssd->rg[0].tt_nru;
    uint32_t end;

    if (ssd->nrg != q->nrg || ssd->nruhs != q->nr_ruhs ||
        total > q->ru_state_cap) {
        q->status = -ENOENT;    /* rebuilt since the caller sized the buffers */
        return;
    }
    q->rus_per_rg = ssd->rg[0].tt_nru;
    /* the nominal dense unit; a pSLC unit holds blk_pgs of each block */
    q->pgs_per_ru = ssd->rg[0].rus[0].npages / ssd->rg[0].rus[0].blk_pgs *
                    ssd->sp.pgs_per_blk;
    for (uint32_t g = 0; g < q->nrg; g++) {
        FemuReclaimGroup *rg = &ssd->rg[g];

        q->rgs[g].ch0 = rg->ch0;
        q->rgs[g].nch = rg->nch;
        q->rgs[g].lun0 = rg->lun0;
        q->rgs[g].nlun = rg->nlun;
        q->rgs[g].free_units = rg->ru_mgmt->free_ru_cnt +
                               rg->ru_mgmt->slc_free_cnt;
    }
    for (uint32_t h = 0; h < q->nr_ruhs; h++) {
        FemuRuHandle *ruh = &ssd->ruhs[h];

        q->ruhs[h].id = ruh->ruhid;
        q->ruhs[h].type = ruh->ruh_type == NVME_RUHT_PERSISTENTLY_ISOLATED ?
                          FEMU_RU_HANDLE_TYPE_PERSISTENTLY_ISOLATED :
                          FEMU_RU_HANDLE_TYPE_INITIALLY_ISOLATED;
        /*
         * The subsystem's handle lives as long as the FDP Statistics log; the
         * controller's copy starts again at zero when a controller replaces
         * another on the same subsystem.
         */
        q->ruhs[h].host_bytes = ruh->ruh ? ruh->ruh->hbmw : ruh->hbmw;
        q->ruhs[h].media_bytes = ruh->ruh ? ruh->ruh->mbmw : ruh->mbmw;
    }

    ssd_query_ru_states(ssd, q->ru_state);
    memset(q->ru_counts, 0, sizeof(q->ru_counts));
    for (uint32_t i = 0; i < total; i++) {
        q->ru_counts[q->ru_state[i]]++;
    }

    q->nr_rus = 0;
    if (!q->rus || q->offset >= total) {
        return;
    }
    end = MIN(total, q->offset + q->max_rus);
    for (uint32_t i = q->offset; i < end; i++) {
        FemuReclaimUnit *ru = &ssd->rg[i / q->rus_per_rg].rus[i % q->rus_per_rg];
        FemuQueryRu *out = &q->rus[q->nr_rus++];
        uint32_t lo = UINT32_MAX;
        uint32_t hi = 0;

        out->group = ru->rgidx;
        out->unit = ru->ruidx;
        out->state = q->ru_state[i];
        out->has_handle = out->state != FEMU_RECLAIM_UNIT_STATE_FREE &&
                          out->state != FEMU_RECLAIM_UNIT_STATE_RETIRED &&
                          out->state != FEMU_RECLAIM_UNIT_STATE_RESERVE &&
                          ru->ruh;
        out->handle = out->has_handle ? ru->ruh->ruhid : 0;
        out->vpc = ru->vpc;
        out->ipc = ru->ipc;
        for (int l = 0; l < ru->n_lines; l++) {
            ssd_query_block_wear(ssd, ru->lines[l], &lo, &hi);
        }
        out->erase_min = lo;
        out->erase_max = hi;
    }
}

/* the namespace that built @ssd; FDP namespaces of a controller share it */
uint32_t ssd_owner_nsid(struct ssd *ssd)
{
    return ssd_ns(ssd) ? ssd_ns(ssd)->id : 0;
}

/* the window of blocks from q->offset, in channel, LUN, plane order */
static void ssd_query_blocks(NvmeNamespace *ns, FemuQueryNs *q)
{
    struct ssdparams *spp = &ns->ssd->sp;
    uint32_t per_lun = q->pls_per_lun * q->blks_per_pl;
    uint32_t per_ch = q->luns_per_ch * per_lun;
    uint32_t count = MIN(q->tt_blks - q->offset, q->max_blocks);

    for (uint32_t j = 0; j < count; j++) {
        uint32_t i = q->offset + j;
        FemuQueryBlock *out = &q->blocks[q->nr_blocks++];
        struct ssd *ssd = ns->ssd;
        struct nand_block *blk;
        uint32_t ch, lun;

        out->ch = ch = i / per_ch;
        out->lun = lun = i % per_ch / per_lun;
        out->pl = i % per_lun / q->blks_per_pl;
        out->blk = i % q->blks_per_pl;
        if (ns->nr_ssd_shards > 1) {
            /* Only one dimension is partitioned, so one quotient is zero. */
            uint32_t sh = ch / spp->nchs + lun / spp->luns_per_ch;

            ssd = ns->ssd_shards[sh];
            ch %= spp->nchs;
            lun %= spp->luns_per_ch;
        }
        blk = &ssd->ch[ch].lun[lun].pl[out->pl].blk[out->blk];
        out->erase_cnt = blk->erase_cnt;
        out->pe_limit = blk->pe_limit;
        out->overworn = blk->overworn;
        out->failed = blk->failed;
    }
}

/*
 * The window of LUN counters from q->offset, and the LUN of the whole
 * media with the most wait. This runs on the FTL thread, the only writer,
 * so the copy is one consistent state.
 */
static void ssd_query_dies(struct ssd *ssd, FemuQueryNs *q)
{
    const NandDieStat *st = ssd->media.die_stat;
    uint32_t end;

    q->die_tau_ns = ssd->media.cfg.die_tau_ns;
    q->die_ambient_k = ssd->media.cfg.die_ambient_k;
    q->die_now_ns = q->die_tau_ns ? ssd_now(ssd) : 0;
    q->tt_dies = ssd->sp.nchs * ssd->sp.luns_per_ch;
    q->nr_dies = 0;
    q->has_most = false;
    if (!q->dies || !st || q->offset >= q->tt_dies) {
        return;
    }
    end = MIN(q->tt_dies, q->offset + q->max_dies);
    for (uint32_t i = q->offset; i < end; i++) {
        q->dies[q->nr_dies++] = st[i];
    }
    for (uint32_t i = 0; i < q->tt_dies; i++) {
        if (st[i].wait_ns && (!q->has_most ||
                              st[i].wait_ns > q->most_stat.wait_ns)) {
            q->has_most = true;
            q->most = i;
            q->most_stat = st[i];
        }
    }
}

void ssd_query_collect(struct ssd *ssd, FemuQueryNs *q)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;

    q->nchs = spp->nchs;
    q->luns_per_ch = spp->luns_per_ch;
    q->pls_per_lun = spp->pls_per_lun;
    q->blks_per_pl = spp->blks_per_pl;
    q->pgs_per_blk = spp->pgs_per_blk;
    q->page_size = ssd_page_size(ssd);
    q->pgs_per_line = spp->pgs_per_line;
    q->tt_lines = lm->tt_lines;
    q->tt_secs = spp->tt_secs;
    q->tt_pgs = spp->tt_pgs;
    q->tt_blks = spp->tt_blks;

    q->host_pages = ssd->host_write_pages;
    q->nand_pages = ssd->nand_write_pages;
    q->gc_pages = ssd->gc_write_pages;
    if (ssd->nr_ns_slices && q->nsid && q->nsid <= ssd->nr_ns_slices) {
        const struct ssd_ns_ctr *c = &ssd->ns_ctr[q->nsid - 1];

        q->ns_ctr_on = true;
        q->ns_host_pages = c->host_write_pages;
        q->ns_nand_pages = c->nand_write_pages;
        q->ns_gc_pages = c->gc_write_pages;
    }
    q->pad_pages = ssd->pd_pad_pages;
    q->bus_pages = ssd->bus_write_pages;
    q->oneshot_cut_lost = ssd->oneshot_cut_lost;
    q->parity_on = ssd_parity_on(&ssd->sp);
    q->parity_pages = ssd->parity_pages;
    q->degraded_reads = ssd->degraded_reads;
    q->rain_on = ssd->sp.rain_parity != 0;
    if (q->rain_on) {
        ssd_rain_check(ssd, &q->rain_failed, &q->rain_left, &q->rain_pages);
        q->rain_lost_pages = ssd->rain_lost_pages;
        q->rain_lost_blocks = ssd->rain_lost_blocks;
    }
    q->map_pages = ssd->map_write_pages;
    q->map_reads = ssd->map_read_pages;
    q->tp_on = ssd->tp_on;
    q->erases = ssd->total_erases;
    q->maint_on = ssd->maint_idle;
    q->idle_reclaims = ssd->idle_reclaims;
    q->idle_refreshes = ssd->idle_refreshes;
    q->gc_fw_on = ssd->sp.fw_gc_page_ns != 0;
    q->gc_fw_pages = ssd->gc_fw_pages;
    q->gc_fw_ns = ssd->gc_fw_ns;
    q->buffer_on = spp->buffer_size > 0;
    q->buffer_bg_pages = ssd->buffer_bg_pages;

    q->eol_mode = ssd->eol_ro_mode;
    q->media_ro = ssd->media_ro;
    q->eol_cap = ssd->eol_cap;
    {
        /* one load, so the two counts belong to the same admissions */
        uint64_t w = qatomic_read(&ssd->eol_word);

        q->eol_pages = w & 0xffffffffULL;
        q->eol_reqs = (w & ~(1ULL << 63)) >> 32;
    }

    ssd_query_precon(ssd, q);
    ssd_query_dies(ssd, q);
    q->fdp = ssd->fdp_enabled;
    if ((!q->shared_nsid || q->shared_nsid == q->nsid) &&
        (!q->ftl_nsid || q->ftl_nsid == q->nsid)) {
        uint64_t pg_bytes = q->page_size;
        uint64_t line_bytes = (uint64_t)q->pgs_per_line * pg_bytes;

        q->has_cap = true;
        q->cap_raw_bytes = q->tt_pgs * pg_bytes;
        q->cap_meta_bytes = (uint64_t)ssd->n_tps * pg_bytes;
        if (!q->fdp) {
            q->cap_retired_bytes = (uint64_t)lm->retired_line_cnt * line_bytes;
        } else if (ssd->rg) {
            uint64_t unit_bytes = (uint64_t)ssd->rg[0].rus[0].npages *
                                  pg_bytes;

            for (int g = 0; g < ssd->nrg; g++) {
                const struct ru_mgmt *rm = ssd->rg[g].ru_mgmt;

                q->cap_pslc_bytes += rm->slc_tt * unit_bytes;
                for (int u = 0; u < ssd->rg[g].tt_nru; u++) {
                    if (ssd->rg[g].rus[u].retired) {
                        q->cap_retired_bytes += unit_bytes;
                    }
                }
            }
        }
        if (ssd->tier) {
            q->cap_pslc_bytes = ((uint64_t)ssd->tier->nlines +
                                 ssd->tier->dyn_cnt) * line_bytes;
        }
        if (ssd->sp.die_parity || ssd->sp.rain_parity) {
            uint32_t dies = MAX(spp->nchs * spp->luns_per_ch, 1);

            q->cap_parity_bytes = (q->tt_pgs / dies) * pg_bytes;
        }
    }
    if (q->fdp) {
        ssd_query_fdp(ssd, q);
        return;
    }

    q->free_lines = lm->free_line_cnt;
    q->victim_lines = pqueue_size(lm->victim_line_pq);
    q->full_lines = lm->full_line_cnt;
    q->retired_lines = lm->retired_line_cnt;
    q->spare_lines = ssd->spare_lines;
    q->reserve_lines = 0;
    for (int i = 0; q->eol_mode && i < lm->tt_lines; i++) {
        q->reserve_lines += lm->lines[i].reserve;
    }
}

/* Resolve global offsets after collecting the full namespace geometry. */
void ssd_query_windows(NvmeNamespace *ns, FemuQueryNs *q)
{
    uint32_t per_shard = ns->ssd->lm.tt_lines;
    uint32_t count;

    if (q->blocks) {
        if (q->offset < q->tt_blks) {
            ssd_query_blocks(ns, q);
        }
        return;
    }
    if (q->offset >= q->tt_lines || per_shard > q->state_cap) {
        q->status = -ENOENT;    /* rebuilt since the caller sized the buffer */
        return;
    }
    count = MIN(q->tt_lines - q->offset, q->max_lines);
    while (q->nr_lines < count) {
        uint32_t i = q->offset + q->nr_lines;
        uint32_t sh = i / per_shard;
        uint32_t local = i % per_shard;
        struct ssd *ssd = sh ? ns->ssd_shards[sh] : ns->ssd;

        ssd_query_line_states(ssd, q->state);
        for (; local < per_shard && q->nr_lines < count; local++) {
            struct line *line = &ssd->lm.lines[local];
            FemuQueryLine *out = &q->lines[q->nr_lines++];

            out->id = sh * per_shard + line->id;
            out->vpc = line->vpc;
            out->ipc = line->ipc;
            out->cell_bits = line->cell;
            out->state = q->state[local];
            ssd_query_line_wear(ssd, local, out);
        }
    }
}

/*
 * Copy the counters that query-stats reports into ssd->stats_pub. Only the
 * thread that runs this FTL calls it, between two requests, so the copy is
 * one point in time and a request's own steps (a host page credited, then
 * given back when it finds no place) never show. Several controllers that
 * share an FTL call it under the subsystem's namespace lock. Realize also
 * calls it, before any FTL thread runs.
 */
void ssd_stats_publish(struct ssd *ssd)
{
    struct ssd_stats_pub *p = &ssd->stats_pub;
    struct line_mgmt *lm = &ssd->lm;

    seqlock_write_begin(&ssd->stats_seq);
    qatomic_set(&p->host_pages, ssd->host_write_pages);
    qatomic_set(&p->nand_pages, ssd->nand_write_pages);
    qatomic_set(&p->gc_pages, ssd->gc_write_pages);
    qatomic_set(&p->erases, ssd->total_erases);
    qatomic_set(&p->pad_pages, ssd->pd_pad_pages);
    qatomic_set(&p->map_pages, ssd->map_write_pages);
    qatomic_set(&p->map_reads, ssd->map_read_pages);
    qatomic_set(&p->parity_pages, ssd->parity_pages);
    qatomic_set(&p->degraded_reads, qatomic_read(&ssd->degraded_reads));
    qatomic_set(&p->lost_pages, ssd->rain_lost_pages);
    qatomic_set(&p->lost_blocks, ssd->rain_lost_blocks);
    qatomic_set(&p->idle_reclaims, ssd->idle_reclaims);
    qatomic_set(&p->idle_refreshes, ssd->idle_refreshes);
    if (!ssd->fdp_enabled && lm->victim_line_pq) {
        qatomic_set(&p->free_lines, lm->free_line_cnt);
        qatomic_set(&p->victim_lines, pqueue_size(lm->victim_line_pq));
        qatomic_set(&p->full_lines, lm->full_line_cnt);
        qatomic_set(&p->retired_lines, lm->retired_line_cnt);
        qatomic_set(&p->spare_lines, ssd->spare_lines);
    }
    for (uint32_t i = 0; i < ssd->nr_ns_slices; i++) {
        const struct ssd_ns_ctr *c = &ssd->ns_ctr[i];
        uint64_t *out = &ssd->stats_ns_pub[3 * i];

        qatomic_set(&out[0], c->host_write_pages);
        qatomic_set(&out[1], c->nand_write_pages);
        qatomic_set(&out[2], c->gc_write_pages);
    }
    seqlock_write_end(&ssd->stats_seq);
}

/*
 * Read the copy ssd_stats_publish() made, from the main loop. The caller
 * holds the BQL, so @ssd stays. The writer never waits for this reader;
 * the reader tries again while the writer is inside the copy, until
 * @deadline. The fields read outside the sequence are set at realize.
 */
bool ssd_stats_read(struct ssd *ssd, uint32_t nsid, FemuStatsNs *s,
                    int64_t deadline)
{
    const struct ssd_stats_pub *p = &ssd->stats_pub;
    bool slice = ssd->nr_ns_slices && nsid && nsid <= ssd->nr_ns_slices;
    unsigned seq;

    memset(s, 0, sizeof(*s));
    s->page_size = ssd_page_size(ssd);
    s->tp_on = ssd->tp_on;
    s->parity_on = ssd_parity_on(&ssd->sp);
    s->rain_on = ssd->sp.rain_parity != 0;
    s->maint_on = ssd->maint_idle;
    s->ns_ctr_on = slice;
    s->fdp = ssd->fdp_enabled;
    s->total_lines = s->fdp ? 0 : ssd->lm.tt_lines;
    for (;;) {
        seq = seqlock_read_begin(&ssd->stats_seq);
        s->host_pages = qatomic_read(&p->host_pages);
        s->nand_pages = qatomic_read(&p->nand_pages);
        s->gc_pages = qatomic_read(&p->gc_pages);
        s->erases = qatomic_read(&p->erases);
        s->pad_pages = qatomic_read(&p->pad_pages);
        s->map_pages = qatomic_read(&p->map_pages);
        s->map_reads = qatomic_read(&p->map_reads);
        s->parity_pages = qatomic_read(&p->parity_pages);
        s->degraded_reads = qatomic_read(&p->degraded_reads);
        s->lost_pages = qatomic_read(&p->lost_pages);
        s->lost_blocks = qatomic_read(&p->lost_blocks);
        s->idle_reclaims = qatomic_read(&p->idle_reclaims);
        s->idle_refreshes = qatomic_read(&p->idle_refreshes);
        s->free_lines = qatomic_read(&p->free_lines);
        s->victim_lines = qatomic_read(&p->victim_lines);
        s->full_lines = qatomic_read(&p->full_lines);
        s->retired_lines = qatomic_read(&p->retired_lines);
        s->spare_lines = qatomic_read(&p->spare_lines);
        if (slice) {
            const uint64_t *c = &ssd->stats_ns_pub[3 * (nsid - 1)];

            s->ns_host_pages = qatomic_read(&c[0]);
            s->ns_nand_pages = qatomic_read(&c[1]);
            s->ns_gc_pages = qatomic_read(&c[2]);
        }
        if (!seqlock_read_retry(&ssd->stats_seq, seq)) {
            return true;
        }
        if (qemu_clock_get_ns(QEMU_CLOCK_REALTIME) > deadline) {
            return false;
        }
    }
}
