/*
 * bbssd FTL line management and garbage collection.
 *
 * Owns the free/victim/full line lists, the write pointer, page/block/line
 * valid-invalid bookkeeping, and the greedy GC (victim selection, valid-page
 * copyback, block erase). Split out of the ftl.c monolith; the FDP-specific
 * reclaim-unit machinery lives separately.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include "ftl.h"
#include "ftl-internal.h"
#include "ftl-qemu.h"
#include "ftl-gc-fw-math.h"
#include "../trace.h"
#include "../femu-plugin-loader.h"

/* victim-line priority-queue callbacks */
static inline int victim_line_cmp_pri(pqueue_pri_t next, pqueue_pri_t curr)
{
    return (next > curr);
}

static inline pqueue_pri_t victim_line_get_pri(void *a)
{
    return ((struct line *)a)->vpc;
}

static inline void victim_line_set_pri(void *a, pqueue_pri_t pri)
{
    ((struct line *)a)->vpc = pri;
}

static inline pqueue_pri_t victim_line_get_close_seq(void *a)
{
    return ((struct line *)a)->close_seq;
}

static inline void victim_line_set_close_seq(void *a, pqueue_pri_t pri)
{
    ((struct line *)a)->close_seq = pri;
}

static inline size_t victim_line_get_pos(void *a)
{
    return ((struct line *)a)->pos;
}

static inline void victim_line_set_pos(void *a, size_t pos)
{
    ((struct line *)a)->pos = pos;
}

/*
 * Keep one contiguous FIFO per type on the existing list. This preserves
 * one inventory for GC and checkpoints. Refilling an empty type costs at
 * most four comparisons, independent of the number of free lines.
 */
void ssd_free_line_append(struct line_mgmt *lm, struct line *line)
{
    int ft = line->cell;

    if (likely(!ft)) {
        QTAILQ_INSERT_TAIL(&lm->free_line_list, line, entry);
        return;
    }
    if (lm->last[ft]) {
        QTAILQ_INSERT_AFTER(&lm->free_line_list, lm->last[ft], line, entry);
    } else {
        int prev = ft - 1;

        while (prev && !lm->last[prev]) {
            prev--;
        }
        if (prev) {
            QTAILQ_INSERT_AFTER(&lm->free_line_list, lm->last[prev],
                                line, entry);
        } else {
            QTAILQ_INSERT_HEAD(&lm->free_line_list, line, entry);
        }
        lm->first[ft] = line;
    }
    lm->last[ft] = line;
}

static void ssd_free_line_prepend(struct line_mgmt *lm, struct line *line)
{
    int ft = line->cell;

    if (likely(!ft)) {
        QTAILQ_INSERT_HEAD(&lm->free_line_list, line, entry);
        lm->free_line_cnt++;
        return;
    }
    if (lm->first[ft]) {
        QTAILQ_INSERT_BEFORE(lm->first[ft], line, entry);
    } else {
        int prev = ft - 1;

        while (prev && !lm->last[prev]) {
            prev--;
        }
        if (prev) {
            QTAILQ_INSERT_AFTER(&lm->free_line_list, lm->last[prev],
                                line, entry);
        } else {
            QTAILQ_INSERT_HEAD(&lm->free_line_list, line, entry);
        }
        lm->last[ft] = line;
    }
    lm->first[ft] = line;
    lm->free_line_cnt++;
}

static void ssd_free_line_remove(struct line_mgmt *lm, struct line *line)
{
    int ft = line->cell;

    if (unlikely(ft)) {
        struct line *prev = QTAILQ_PREV(line, entry);
        struct line *next = QTAILQ_NEXT(line, entry);

        if (lm->first[ft] == line) {
            lm->first[ft] = (next && next->cell == ft) ? next : NULL;
        }
        if (lm->last[ft] == line) {
            lm->last[ft] = (prev && prev->cell == ft) ? prev : NULL;
        }
    }
    QTAILQ_REMOVE(&lm->free_line_list, line, entry);
    lm->free_line_cnt--;
}

static struct line *ssd_take_line(struct ssd *ssd, struct write_pointer *wp);

bool ssd_init_lines(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;
    struct line *line;

    int ft = SLC, end = 0;

    memset(lm->first, 0, sizeof(lm->first));
    memset(lm->last, 0, sizeof(lm->last));
    lm->tt_lines = spp->blks_per_pl;
    ftl_assert(lm->tt_lines == spp->tt_lines);
    QTAILQ_INIT(&lm->free_line_list);
    QTAILQ_INIT(&lm->full_line_list);
    lm->lines = ssd_alloc(ssd, FEMU_MEM_MEDIA, lm->tt_lines,
                          sizeof(struct line), "lines");
    if (!lm->lines) {
        return false;
    }

    if (ssd->policy->by_close_order) {
        lm->victim_line_pq = ssd_pqueue_new(ssd, spp->tt_lines,
                victim_line_cmp_pri,
                victim_line_get_close_seq, victim_line_set_close_seq,
                victim_line_get_pos, victim_line_set_pos, "victim line heap");
    } else {
        lm->victim_line_pq = ssd_pqueue_new(ssd, spp->tt_lines,
                victim_line_cmp_pri,
                victim_line_get_pri, victim_line_set_pri,
                victim_line_get_pos, victim_line_set_pos, "victim line heap");
    }
    if (!lm->victim_line_pq) {
        return false;
    }
    femu_mem_charge(&ssd->mem, FEMU_MEM_MEDIA,
                    pqueue_bytes(lm->victim_line_pq));
    lm->next_close_seq = 0;

    lm->free_line_cnt = 0;
    lm->retired_line_cnt = 0;
    for (int i = 0; i < lm->tt_lines; i++) {
        line = &lm->lines[i];
        line->id = i;
        line->prog_fid = -1;
        if (ssd->mixed_nand) {
            while (i >= end) {
                assert(ft <= QLC);
                end += ssd_ctrl(ssd)->bb_params.tier_lines[ft++];
            }
            line->cell = ft - 1;
        }
        line->retired = false;
        line->spare = i >= lm->tt_lines - ssd->spare_lines;
        line->reserve = !line->spare &&
                        i >= lm->tt_lines - ssd->spare_lines -
                             ssd->eol_reserve_lines;
        if (line->spare || line->reserve) {
            continue;
        }
        line->ipc = 0;
        line->vpc = 0;
        line->pos = 0;
        line->close_time = 0;
        line->open_time = 0;
        line->close_seq = 0;
        /* initialize all the lines as free lines */
        ssd_free_line_append(lm, line);
        lm->free_line_cnt++;
    }

    ftl_assert(lm->free_line_cnt ==
               lm->tt_lines - ssd->spare_lines - ssd->eol_reserve_lines);
    lm->full_line_cnt = 0;
    return true;
}

void ssd_init_write_pointer(struct ssd *ssd)
{
    struct write_pointer *wpp = &ssd->wp;
    struct line *curline = ssd_take_line(ssd, wpp);

    /* wpp->curline is always our next-to-write super-block */
    ssd_wp_reset(wpp, curline);
    ssd_wp_first(&ssd->sp, wpp);
    ssd_init_write_buffer(ssd);
}

/* DRAM write buffer: LRU queue plus a hash index by page number */
void ssd_init_write_buffer(struct ssd *ssd)
{
    QTAILQ_INIT(&ssd->write_buffer);
    ssd->write_buffer_cnt = 0;
    ssd_buffer_index_init(ssd);
}


static struct line *ssd_take_line(struct ssd *ssd, struct write_pointer *wp)
{
    struct line_mgmt *lm = &ssd->lm;
    struct line *curline = QTAILQ_FIRST(&lm->free_line_list);

    if (unlikely(curline && curline->cell)) {
        bool dense = wp == &ssd->gc_wp || wp == &ssd->stream_gc_wp ||
                     (wp == &ssd->wp && ssd->sp.hot_cold_sep);
        int ft = curline->cell;

        if (dense) {
            for (int i = QLC; i > ft; i--) {
                if (lm->first[i]) {
                    ft = i;
                    break;
                }
            }
        }
        curline = lm->first[ft];
        if (curline == lm->last[ft]) {
            lm->first[ft] = lm->last[ft] = NULL;
        } else {
            lm->first[ft] = QTAILQ_NEXT(curline, entry);
        }
    }
    if (!curline) {
        ftl_err("No free lines left in [%s] !!!!\n", ssd->ssdname);
        return NULL;
    }

    QTAILQ_REMOVE(&lm->free_line_list, curline, entry);
    lm->free_line_cnt--;
    /* rain_parity: the line leaves out the die that failed before it */
    curline->rain_epoch = ssd->sp.rain_nfail;
    return curline;
}

struct line *get_next_free_line(struct ssd *ssd)
{
    return ssd_take_line(ssd, NULL);
}

/* a write pointer has filled @line: queue it as full or as a victim */
static void ssd_line_filled(struct ssd *ssd, struct line *line)
{
    struct line_mgmt *lm = &ssd->lm;

    /* record when the line filled, for age-based GC policies */
    line->close_time = ssd_age_now(ssd);
    line->close_seq = lm->next_close_seq++;
    /* move current line to {victim,full} line list */
    if (line->vpc == ssd_line_data_pgs(ssd, line)) {
        /* all pgs are still valid, move to full line list */
        ftl_assert(line->ipc == 0);
        QTAILQ_INSERT_TAIL(&lm->full_line_list, line, entry);
        lm->full_line_cnt++;
    } else {
        ftl_assert(line->vpc >= 0 &&
                   line->vpc < ssd_line_data_pgs(ssd, line));
        /* there must be some invalid pages in this line */
        ftl_assert(line->ipc > 0);
        pqueue_insert(lm->victim_line_pq, line);
    }
}

static bool ssd_wp_slot_free(struct ssd *ssd, const struct write_pointer *wpp)
{
    struct ppa p = { .ppa = 0 };

    p.g.ch = wpp->ch;
    p.g.lun = wpp->lun;
    p.g.pl = wpp->pl;
    p.g.blk = wpp->blk;
    p.g.pg = wpp->pg;
    return get_pg(ssd, &p)->status == PG_FREE;
}

/*
 * Step the TP pointer. A full TP line closes and the pointer takes no new
 * line until the next TP program asks for one (see tp_wp_ready()).
 */
void ssd_advance_tp_pointer(struct ssd *ssd)
{
    struct write_pointer *wpp = &ssd->tp_wp;
    struct line *closing;

    do {
        if (ssd_wp_step(&ssd->sp, wpp)) {
            closing = wpp->curline;
            wpp->curline = NULL;
            if (unlikely(ssd->sp.prog_oneshot) && closing->prog_fid >= 0) {
                ssd_oneshot_seal_line(ssd, closing, ssd_now(ssd));
            }
            ssd_line_filled(ssd, closing);
            return;
        }
    } while (unlikely(ssd->sp.prog_oneshot) && !ssd_wp_slot_free(ssd, wpp));
}

static void ssd_advance_write_pointer_common(struct ssd *ssd,
                                             struct write_pointer *wpp)
{
    struct ssdparams *spp = &ssd->sp;
    struct line *closing;

    do {
        if (ssd_wp_step(spp, wpp)) {
            closing = wpp->curline;
            wpp->curline = NULL;
            if (unlikely(spp->prog_oneshot) && closing->prog_fid >= 0) {
                ssd_oneshot_seal_line(ssd, closing, ssd_now(ssd));
            }
            ssd_line_filled(ssd, closing);
            /* current line is used up, pick another empty line */
            check_addr(wpp->blk, spp->blks_per_pl);
            wpp->curline = ssd_take_line(ssd, wpp);
            if (!wpp->curline) {
                return;
            }
            wpp->blk = wpp->curline->id;
            check_addr(wpp->blk, spp->blks_per_pl);
            ftl_assert(wpp->pg == 0 && wpp->lun == 0 &&
                       wpp->ch == 0 && wpp->pl == 0);
            ssd_wp_first(spp, wpp);
            return;
        }
    } while (unlikely(spp->prog_oneshot) && !ssd_wp_slot_free(ssd, wpp));
}

static struct ppa ssd_stream_pointer_page(struct ssd *ssd,
                                          struct write_pointer *wp,
                                          uint64_t tag)
{
    struct ppa ppa = { .ppa = INVALID_PPA };

    if (!wp->curline) {
        wp->curline = ssd_take_line(ssd, wp);
        if (!wp->curline) {
            return ppa;
        }
        wp->ch = wp->lun = wp->pl = wp->pg = 0;
        wp->blk = wp->curline->id;
        ssd_wp_first(&ssd->sp, wp);
    }
    wp->curline->stream_tag = tag;
    ppa.ppa = 0;
    ppa.g.ch = wp->ch;
    ppa.g.lun = wp->lun;
    ppa.g.pl = wp->pl;
    ppa.g.pg = wp->pg;
    ppa.g.blk = wp->blk;
    return ppa;
}

bool ssd_out_of_lines(struct ssd *ssd)
{
    /* Format, trim or GC may have freed space since the frontier filled. */
    if (!ssd->wp.curline && ssd->lm.free_line_cnt) {
        ssd_stream_pointer_page(ssd, &ssd->wp, 0);
    }
    return ssd->wp.curline == NULL;
}

static void ssd_stream_close_pointer(struct ssd *ssd, struct write_pointer *wp)
{
    struct line *line = wp->curline;
    struct ssdparams *sp = &ssd->sp;
    struct ppa ppa = { .ppa = 0 };
    int ch;
    int lun;
    int pl;
    int pg;

    if (!line) {
        return;
    }
    if (unlikely(sp->prog_oneshot) && line->prog_fid >= 0) {
        wp->curline = NULL;
        ssd_oneshot_seal_line(ssd, line, ssd_now(ssd));
    }
    if (!line->vpc && !line->ipc) {
        line->stream_tag = 0;
        line->kind = LINE_DATA;
        ssd_free_line_append(&ssd->lm, line);
        ssd->lm.free_line_cnt++;
    } else {
        /* the rows the line ends inside get their parity now */
        if (sp->rain_parity) {
            ssd_rain_close(ssd, wp);
        }
        /* Seal unused pages so GC can reclaim a partially written line. */
        ppa.g.blk = line->id;
        for (ch = 0; ch < sp->nchs; ch++) {
            ppa.g.ch = ch;
            for (lun = 0; lun < sp->luns_per_ch; lun++) {
                ppa.g.lun = lun;
                for (pl = 0; pl < sp->pls_per_lun; pl++) {
                    ppa.g.pl = pl;
                    for (pg = 0; pg < sp->pgs_per_blk; pg++) {
                        ppa.g.pg = pg;
                        if (ssd_rain_skip(sp, line->rain_epoch, ch, lun,
                                          pl, pg)) {
                            continue;
                        }
                        if (get_pg(ssd, &ppa)->status == PG_FREE) {
                            get_pg(ssd, &ppa)->status = PG_INVALID;
                            get_blk(ssd, &ppa)->ipc++;
                            line->ipc++;
                        }
                    }
                }
            }
        }
        line->close_time = ssd_age_now(ssd);
        line->close_seq = ssd->lm.next_close_seq++;
        pqueue_insert(ssd->lm.victim_line_pq, line);
    }
    memset(wp, 0, sizeof(*wp));
}

/* close the line @wp fills, as a stream release does */
void ssd_close_pointer(struct ssd *ssd, struct write_pointer *wp)
{
    ssd_stream_close_pointer(ssd, wp);
}

/*
 * Program every free page of @line with pad data and no mapping, so its
 * blocks leave the part-programmed state. Each pad is one program on its
 * LUN from @stime; the pages count as invalid. Returns the pages padded.
 */
uint64_t ssd_pad_line(struct ssd *ssd, struct line *line, uint64_t stime)
{
    struct ssdparams *sp = &ssd->sp;
    struct nand_cmd pad = {
        .type = GC_IO,
        .cmd = NAND_WRITE,
        .stime = stime,
    };
    struct ppa ppa = { .ppa = 0 };
    uint64_t pads = 0;
    int pg_lim = line->my_ru ? line->my_ru->blk_pgs : sp->pgs_per_blk;
    int ch0, ch1, lun0, lun1;

    /* a reclaim group's line pads only the dies of its group */
    if (unlikely(sp->prog_oneshot) && line->prog_fid >= 0) {
        ssd_oneshot_seal_line(ssd, line, stime);
    }
    ssd_line_dies(ssd, line, &ch0, &ch1, &lun0, &lun1);
    ppa.g.blk = line->id;
    for (int ch = ch0; ch < ch1; ch++) {
        ppa.g.ch = ch;
        for (int lun = lun0; lun < lun1; lun++) {
            ppa.g.lun = lun;
            for (int pl = 0; pl < sp->pls_per_lun; pl++) {
                ppa.g.pl = pl;
                struct nand_block *blk = get_blk(ssd, &ppa);

                for (int pg = 0; pg < pg_lim; pg++) {
                    ppa.g.pg = pg;
                    if (get_pg(ssd, &ppa)->status != PG_FREE) {
                        continue;
                    }
                    get_pg(ssd, &ppa)->status = PG_INVALID;
                    blk->ipc++;
                    blk->wp++;
                    line->ipc++;
                    ssd_advance_status(ssd, &ppa, &pad);
                    pads++;
                }
            }
        }
    }
    ssd->pd_pad_pages += pads;
    if (pads) {
        ssd->pd_pad_closes++;
    }
    return pads;
}

/* the write pointer that fills @line, or NULL */
static struct write_pointer *ssd_line_pointer(struct ssd *ssd,
                                              struct line *line)
{
    if (ssd->wp.curline == line) {
        return &ssd->wp;
    }
    if (ssd->hot_wp.curline == line) {
        return &ssd->hot_wp;
    }
    if (ssd->gc_wp.curline == line) {
        return &ssd->gc_wp;
    }
    if (ssd->log_wp.curline == line) {
        return &ssd->log_wp;
    }
    if (ssd->stream_gc_wp.curline == line) {
        return &ssd->stream_gc_wp;
    }
    if (ssd->tp_wp.curline == line) {
        return &ssd->tp_wp;
    }
    for (int i = 0; i < (int)ARRAY_SIZE(ssd->stream_wp); i++) {
        if (ssd->stream_wp[i].curline == line) {
            return &ssd->stream_wp[i];
        }
    }
    return NULL;
}

void ssd_wp_skip_nonfree(struct ssd *ssd, struct line *line)
{
    struct write_pointer *wpp = ssd_line_pointer(ssd, line);

    if (!wpp || ssd_wp_slot_free(ssd, wpp)) {
        return;
    }
    if (wpp == &ssd->tp_wp) {
        ssd_advance_tp_pointer(ssd);
    } else {
        ssd_advance_write_pointer_common(ssd, wpp);
    }
}

/*
 * Close the line @wpp fills: with @pad its free pages are programmed first,
 * otherwise they are sealed with no program. The line goes to the victim
 * queue. The data pointer takes a new line at once, as after a fill; the
 * others take one at their next write.
 */
static void ssd_pd_close_pointer(struct ssd *ssd, struct write_pointer *wpp,
                                 bool pad, uint64_t stime)
{
    if (pad) {
        ssd_pad_line(ssd, wpp->curline, stime);
    }
    ssd_stream_close_pointer(ssd, wpp);
    if (wpp == &ssd->wp) {
        ssd_out_of_lines(ssd);
    }
}

static bool reclaim_line(struct ssd *ssd, struct line *victim_line,
                         bool copyback);

/* rain_parity: die @t (pointer order) is the next failure */
static void ssd_rain_append(struct ssdparams *spp, int t)
{
    int dies = spp->tt_luns;
    int e = spp->rain_nfail + 1;
    int k = 0;

    spp->rain_fidx[t] = spp->rain_nfail;
    for (int d = 0; d < dies; d++) {
        if (spp->rain_fidx[d] >= e) {
            spp->rain_rank[(size_t)e * dies + k++] = d;
        }
    }
    spp->rain_nfail = e;
}

/*
 * rain_parity: the failure list. Epoch e can go up to dies - 2, which
 * leaves two members (one data, one parity page per row).
 */
bool ssd_rain_init(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    int dies = spp->tt_luns;
    int die = ssd_ctrl(ssd) ? ssd_ctrl(ssd)->bb_params.failed_die : -1;

    ssd_rain_free(ssd);
    if (!spp->rain_parity) {
        return true;
    }
    spp->rain_fidx = ssd_try_alloc(ssd, dies, sizeof(int),
                                   "RAIN failure list");
    spp->rain_rank = spp->rain_fidx ?
                     ssd_try_alloc(ssd, (uint64_t)dies * MAX(dies - 1, 1),
                                   sizeof(int), "RAIN ranks") : NULL;
    if (!spp->rain_rank) {
        return false;
    }
    for (int d = 0; d < dies; d++) {
        spp->rain_fidx[d] = INT_MAX;
        spp->rain_rank[d] = d;
    }
    ssd_mem_hold(ssd, &ssd->mem_held.rain, FEMU_MEM_MEDIA,
                 sizeof(int) * (dies + (size_t)dies * MAX(dies - 1, 1)));
    if (die >= 0 && die < dies) {
        ssd_rain_append(spp, (die % spp->luns_per_ch) * spp->nchs +
                             die / spp->luns_per_ch);
    }
    return true;
}

void ssd_rain_free(struct ssd *ssd)
{
    ssd_mem_hold(ssd, &ssd->mem_held.rain, FEMU_MEM_MEDIA, 0);
    g_clear_pointer(&ssd->sp.rain_fidx, g_free);
    g_clear_pointer(&ssd->sp.rain_rank, g_free);
    ssd->sp.rain_nfail = 0;
}

/* a live page on a line opened before the last failure */
static bool ssd_rain_old_data(struct ssd *ssd)
{
    for (int i = 0; i < ssd->sp.tt_lines; i++) {
        struct line *l = &ssd->lm.lines[i];

        if (l->vpc > 0 && l->rain_epoch < ssd->sp.rain_nfail) {
            return true;
        }
    }
    return false;
}

/*
 * rain_loss: the data page at @lpn is lost. Its allocated blocks become
 * tracked (Unrecovered Read Error until a write) and lost; a block the
 * host deallocated holds no data, so it loses nothing. The blocks are the
 * byte range of the page in the current LBA format, so an LBA larger than
 * a page counts once.
 */
static void ssd_rain_loss_mark(struct ssd *ssd, uint64_t lpn)
{
    NvmeNamespace *ns = ssd_ns(ssd);
    uint64_t page = (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg;
    uint8_t shift = ns->id_ns.lbaf[NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas)]
                        .lbads;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint64_t off;
    uint64_t end;

    if (!ns->lost || lpn * page < ssd_ns_byte_base(ssd, ns)) {
        return;
    }
    off = lpn * page - ssd_ns_byte_base(ssd, ns);
    end = MIN(((off + page - 1) >> shift) + 1, nsze);
    for (uint64_t b = off >> shift; b < end; ) {
        uint64_t s = find_next_bit(ns->util, end, b);
        uint64_t z;

        if (s >= end) {
            break;
        }
        z = find_next_zero_bit(ns->util, end, s);
        /* tracked first, then lost: lost stays a subset */
        femu_lsi_mark(ns, s, z - s);
        for (uint64_t x = s; x < z; x++) {
            ssd->rain_lost_blocks += !test_and_set_bit(x, ns->lost);
        }
        b = z;
    }
}

/*
 * rain_loss: after die failure F, remove the data pages that no longer
 * read. A row of a line keeps its data while at most one member that it
 * programmed has failed; a programmed page counts even when invalid now,
 * as its old data is still in the parity. With two or more, each valid
 * data page on a failed die is lost: it leaves the map, so GC, the
 * rebuild and read reclaim never read it. The caller has drained and
 * paused the FTL.
 *
 *   member(t)  = rain_fidx[t] >= epoch(L)    failed(t) = rain_fidx[t] < F
 *   missing(r) = members failed with page r programmed (pg < blk->wp)
 *   missing(r) >= 2 --> valid data pages of row r on failed dies: lost
 */
static void ssd_rain_loss_scan(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    int nf = spp->rain_nfail;
    int dies = spp->tt_luns;

    for (int i = 0; i < spp->tt_lines; i++) {
        struct line *l = &ssd->lm.lines[i];
        int failed = 0;

        for (int t = 0; t < dies; t++) {
            failed += spp->rain_fidx[t] >= l->rain_epoch &&
                      spp->rain_fidx[t] < nf;
        }
        if (failed < 2) {
            continue;
        }
        for (int pg = 0; pg < spp->pgs_per_blk; pg++) {
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                struct ppa ppa = { .ppa = 0 };
                int missing = 0;

                ppa.g.blk = i;
                ppa.g.pl = pl;
                ppa.g.pg = pg;
                for (int t = 0; t < dies; t++) {
                    if (spp->rain_fidx[t] < l->rain_epoch ||
                        spp->rain_fidx[t] >= nf) {
                        continue;
                    }
                    ppa.g.ch = t % spp->nchs;
                    ppa.g.lun = t / spp->nchs;
                    missing += pg < get_blk(ssd, &ppa)->wp;
                }
                if (missing < 2) {
                    continue;
                }
                for (int t = 0; t < dies; t++) {
                    struct ppa unmapped = { .ppa = UNMAPPED_PPA };
                    struct ppa cur;
                    uint64_t lpn;

                    if (spp->rain_fidx[t] < l->rain_epoch ||
                        spp->rain_fidx[t] >= nf) {
                        continue;
                    }
                    ppa.g.ch = t % spp->nchs;
                    ppa.g.lun = t / spp->nchs;
                    if (get_pg(ssd, &ppa)->status != PG_VALID) {
                        continue;
                    }
                    lpn = get_rmap_ent(ssd, &ppa);
                    if (lpn >= spp->tt_pgs) {
                        continue;
                    }
                    cur = get_maptbl_ent(ssd, lpn);
                    if (cur.ppa != ppa.ppa) {
                        continue;
                    }
                    mark_page_invalid(ssd, &ppa);
                    set_rmap_ent(ssd, INVALID_LPN, &ppa);
                    set_maptbl_ent(ssd, lpn, &unmapped);
                    rcache_invalidate(ssd, lpn);
                    ssd->rain_lost_pages++;
                    ssd_rain_loss_mark(ssd, lpn);
                }
            }
        }
    }
}

/*
 * rain_loss: a failure of die @die (ch * luns_per_ch + lun) would run
 * the loss scan, as lines from before the last failure hold data. The
 * caller has paused the FTL.
 */
bool ssd_rain_loss_due(struct ssd *ssd, int die)
{
    struct ssdparams *spp = &ssd->sp;
    int t;

    if (!ssd_ctrl(ssd)->bb_params.rain_loss || !spp->rain_parity || die < 0 ||
        die >= spp->tt_luns) {
        return false;
    }
    t = (die % spp->luns_per_ch) * spp->nchs + die / spp->luns_per_ch;
    return spp->rain_fidx[t] == INT_MAX && ssd_rain_old_data(ssd);
}

/*
 * rain_parity: whether OCP event 0016h may take die @die (ch * luns_per_ch +
 * lun) offline. Every live stripe must keep one lost member at most, so the
 * offline die is never needed as a source: a die that already failed can
 * go offline at any time, another one only when no line opened before the
 * last failure holds a live page. The caller has paused the FTL.
 *
 *   live line, epoch == failures: members exclude every failed die
 *     --> lost members = {offline die} at most --> XOR of the others
 */
bool ssd_rain_inject_ok(struct ssd *ssd, int die)
{
    struct ssdparams *spp = &ssd->sp;
    int t;

    if (!spp->rain_parity) {
        return true;
    }
    if (die < 0 || die >= spp->tt_luns) {
        return false;
    }
    t = (die % spp->luns_per_ch) * spp->nchs + die / spp->luns_per_ch;
    return spp->rain_fidx[t] != INT_MAX || !ssd_rain_old_data(ssd);
}

/*
 * rain_parity: the refusals of ssd_rain_fail() that do not read the
 * data, so a caller can check them before it drains the FTL queues. A
 * die that already failed is no refusal. The caller has paused the FTL.
 */
bool ssd_rain_fail_ok(struct ssd *ssd, int die, Error **errp)
{
    struct ssdparams *spp = &ssd->sp;
    int t;

    if (!spp->rain_parity || die < 0 || die >= spp->tt_luns) {
        error_setg(errp, "rain_parity is off or die %d is out of range",
                   die);
        return false;
    }
    t = (die % spp->luns_per_ch) * spp->nchs + die / spp->luns_per_ch;
    if (spp->rain_fidx[t] != INT_MAX) {
        return true;
    }
    /*
     * rain_read_only: the open pointers and the epoch stay as they are once
     * the media is read-only, so the reserve the admitted writes hold stays
     * open for them.
     */
    if (ssd->media_ro) {
        error_setg(errp, "the media is read-only: no other die can fail");
        return false;
    }
    /*
     * OCP 0016h set, pending or active: another die would make a second
     * lost member in the stripes the offline die is in.
     */
    if (ssd_ctrl(ssd)->ocp_inj_set &&
        ssd_ctrl(ssd)->bb_params.inject_die != die) {
        error_setg(errp, "die %d is offline (OCP event 0016h): a failure "
                   "of another die could lose data",
                   ssd_ctrl(ssd)->bb_params.inject_die);
        return false;
    }
    if (ssd_rain_members(spp, spp->rain_nfail) - 1 < 2) {
        error_setg(errp, "rain_parity keeps two members at least");
        return false;
    }
    return true;
}

/*
 * rain_parity with blk_pe_limit: die @ch/@lun failed. Retirement keeps the
 * lines of the new epoch, and the die's worn-out blocks leave the count of
 * blocks in service. Erase counts and the bad block totals stay as they
 * are. The caller has paused the FTL.
 */
static void ssd_rain_wear_commit(struct ssd *ssd, int ch, int lun)
{
    struct ssdparams *spp = &ssd->sp;

    qemu_mutex_lock(&ssd->wear_lock);
    ssd->wear_floor_lines = ssd_wear_floor(ssd, spp->rain_nfail);
    for (int pl = 0; pl < spp->pls_per_lun; pl++) {
        struct nand_plane *plane = &ssd->ch[ch].lun[lun].pl[pl];

        for (int b = 0; b < spp->blks_per_pl; b++) {
            if (plane->blk[b].overworn) {
                plane->blk[b].overworn = false;
                ssd->overworn_blocks--;
            }
        }
    }
    qemu_mutex_unlock(&ssd->wear_lock);
}

/*
 * rain_parity: die @die (ch * luns_per_ch + lun) fails. One parity page
 * per stripe takes one failure in a row, so a new failure needs every
 * live page on lines opened since the last one (the rebuild, rain_rebuild,
 * moves the old ones). The open lines close with their own layout, and
 * the next ones leave the die out. The caller has paused the FTL.
 *
 *   epoch 0: t0 t1 t2 t3 --fail t1--> epoch 1: t0 x t2 t3
 *   rebuild moves the epoch 0 data --fail t0--> epoch 2: x x t2 t3
 */
bool ssd_rain_fail(struct ssd *ssd, int die, Error **errp)
{
    struct ssdparams *spp = &ssd->sp;
    struct write_pointer *ptrs[] = { &ssd->wp, &ssd->hot_wp, &ssd->gc_wp };
    uint64_t page = (uint64_t)spp->secsz * spp->secs_per_pg;
    uint64_t need;
    uint32_t bits;
    uint8_t spare;
    bool loss;
    bool ro;
    int victim;
    int lines;
    int rows;
    int open;
    int s;
    int t;

    if (!ssd_rain_fail_ok(ssd, die, errp)) {
        return false;
    }
    t = (die % spp->luns_per_ch) * spp->nchs + die / spp->luns_per_ch;
    if (spp->rain_fidx[t] != INT_MAX) {
        return true;
    }
    /* the spare before any change, for the spare event at the end */
    spare = ssd_available_spare(ssd);
    s = ssd_rain_members(spp, spp->rain_nfail);
    loss = ssd_rain_old_data(ssd);
    if (loss && !ssd_ctrl(ssd)->bb_params.rain_loss) {
        error_setg(errp, "lines from before the last failure still hold "
                   "data: a second failure there could lose it");
        return false;
    }
    /*
     * GC must still make progress. A full line holds up to rows * (S - 1)
     * live pages and a new one takes rows * (S - 2), so one victim can need
     * two new lines before it frees its own: the forced GC reserve and the
     * free lines must hold them. The lines left after the reserve and the
     * open pointers must hold the namespace.
     */
    rows = spp->pls_per_lun * spp->pgs_per_blk;
    victim = DIV_ROUND_UP(s - 1, s - 2);
    open = 1 + (spp->hot_cold_sep ? 1 : 0) + (spp->gc_frontier ? 1 : 0);
    lines = ssd_rain_usable_lines(ssd);
    need = DIV_ROUND_UP(bb_ftl_bytes(ssd_ctrl(ssd), ssd_ns(ssd)), page);
    ro = spp->gc_thres_lines_high < victim ||
         ssd->lm.free_line_cnt < victim + open || lines < 1 ||
         (uint64_t)lines * rows * (s - 2) < need;
    if (ro && !ssd_ctrl(ssd)->bb_params.rain_read_only) {
        error_setg(errp, "without die %d the lines cannot hold the "
                   "namespace and keep room for GC", die);
        return false;
    }
    ssd_rain_append(spp, t);
    ssd->rain_cursor = 0;
    if (ssd->wear_on) {
        ssd_rain_wear_commit(ssd, die / spp->luns_per_ch,
                             die % spp->luns_per_ch);
    }
    /*
     * EOL admission (rain_read_only, or the wear end of life): a failure
     * that leaves the spare, RAIN or wear, at 0 ends the life of the media
     * (OCP 2.7 EOL-5), so a writable device keeps 1% at least.
     */
    if (ssd->eol_ro_mode && !ssd_available_spare(ssd)) {
        ro = true;
    }
    for (int i = 0; i < ARRAY_SIZE(ptrs); i++) {
        if (ptrs[i]->curline) {
            ssd_pd_close_pointer(ssd, ptrs[i], false, ssd_now(ssd));
        }
    }
    /* rain_loss: the caller drained the FTL queues for this */
    if (loss) {
        ssd_rain_loss_scan(ssd);
        femu_lsi_component(ssd_ctrl(ssd), ssd_ns(ssd));
    }
    /* the reserve takes the admitted writes; it raises bits 3 and 0 */
    if (ro) {
        ssd_enter_read_only(ssd);
    }
    /*
     * SMART bit 2 from now on: an event, a telemetry trigger, the PEL. The
     * spare falls too; below its threshold it raises bit 0 as well.
     */
    bits = NVME_SMART_RELIABILITY;
    if (spare >= NVME_SPARE_THRESHOLD &&
        ssd_available_spare(ssd) < NVME_SPARE_THRESHOLD) {
        bits |= NVME_SMART_SPARE;
    }
    ssd_pel_wear(ssd);
    qatomic_or(&ssd_ctrl(ssd)->health_pending, bits);
    qatomic_or(&ssd_ctrl(ssd)->tel_req, bits);
    qemu_bh_schedule(ssd_ctrl(ssd)->aer_bh);
    /*
     * plm: the failure closed the open lines and starts a rebuild, which
     * DTWIN cannot keep deterministic: a Deterministic Excursion. The
     * caller has paused the FTL thread. Read-only media alone is no
     * excursion: no GC can run there, and reads stay deterministic.
     */
    if (unlikely(ssd->plm)) {
        femu_plm_excursion(ssd_ctrl(ssd));
    }
    return true;
}

/*
 * rain_rebuild: move one line opened before the last failure, with lines
 * to spare, as read reclaim does. A cursor walks the line ids and looks at
 * a few lines a call, so a host write pays O(1).
 */
void ssd_rain_rebuild_step(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;

    /* plm: a DTWIN holds the rebuild, and NDWIN runs it */
    if (!spp->rain_rebuild || !spp->rain_nfail || ssd->media_ro ||
        unlikely(ssd->plm_hold) ||
        should_gc_high(ssd) || lm->free_line_cnt < 2) {
        return;
    }
    for (int n = 0; n < 8; n++) {
        struct line *l = &lm->lines[ssd->rain_cursor];
        int vpc = l->vpc;

        ssd->rain_cursor = (ssd->rain_cursor + 1) % spp->tt_lines;
        if (!vpc || l->rain_epoch >= spp->rain_nfail || l->reclaiming) {
            continue;
        }
        if (vpc == ssd_line_data_pgs(ssd, l)) {
            QTAILQ_REMOVE(&lm->full_line_list, l, entry);
            lm->full_line_cnt--;
        } else if (l->pos) {
            pqueue_remove(lm->victim_line_pq, l);
        } else {
            /* open: the failure closed the old ones, so this is new */
            continue;
        }
        l->reclaiming = true;
        reclaim_line(ssd, l, false);
        l->reclaiming = false;
        ssd->rain_rebuild_pages += vpc - l->vpc;
        return;
    }
}

/* qtest: failures, old lines with live pages, pages the rebuild moved */
void ssd_rain_check(struct ssd *ssd, uint64_t *nfail, uint64_t *left,
                    uint64_t *pages)
{
    *nfail = ssd->sp.rain_nfail;
    *left = 0;
    for (int i = 0; i < ssd->sp.tt_lines; i++) {
        struct line *l = &ssd->lm.lines[i];

        *left += l->vpc > 0 && l->rain_epoch < ssd->sp.rain_nfail;
    }
    *pages = ssd->rain_rebuild_pages;
}

/*
 * Pad and close each line that has stayed open pd_open_close_sec since its
 * first program. Firmware does this on a timer; here it runs when the FTL
 * takes a request, so a device that gets none pads nothing.
 */
void ssd_pd_close_aged(struct ssd *ssd, uint64_t stime)
{
    uint64_t limit = (uint64_t)ssd->sp.pd_open_close_sec *
                     NANOSECONDS_PER_SECOND;
    struct write_pointer *wps[6 + ARRAY_SIZE(ssd->stream_wp)];
    int n = 0;

    /*
     * Read-only media keeps its erased pages for the writes in flight. A
     * plm DTWIN holds the pad, and the line closes in the next NDWIN.
     */
    if (ssd->media_ro || unlikely(ssd->plm_hold)) {
        return;
    }
    wps[n++] = &ssd->wp;
    wps[n++] = &ssd->hot_wp;
    wps[n++] = &ssd->gc_wp;
    wps[n++] = &ssd->stream_gc_wp;
    wps[n++] = &ssd->tp_wp;
    for (int i = 0; i < (int)ARRAY_SIZE(ssd->stream_wp); i++) {
        wps[n++] = &ssd->stream_wp[i];
    }
    for (int i = 0; i < n; i++) {
        struct line *line = wps[i]->curline;

        if (!line || ssd_data_age_ns(ssd, line->open_time, stime) < limit) {
            continue;
        }
        /* the new line the data pointer takes must not starve collection */
        if (should_gc_high(ssd) || ssd->lm.free_line_cnt < 2) {
            return;
        }
        ssd_pd_close_pointer(ssd, wps[i], true, stime);
    }
}

void ssd_release_stream(struct ssd *ssd, unsigned slot)
{
    ssd_stream_close_pointer(ssd, &ssd->stream_wp[slot]);
    ssd->stream_tags[slot] = 0;
}

struct ppa ssd_stream_page(struct ssd *ssd, unsigned slot, uint64_t tag)
{
    ssd->stream_tags[slot] = tag;
    return ssd_stream_pointer_page(ssd, &ssd->stream_wp[slot], tag);
}

void ssd_stream_advance(struct ssd *ssd, unsigned slot)
{
    ssd_advance_write_pointer_common(ssd, &ssd->stream_wp[slot]);
    if (ssd->stream_wp[slot].curline) {
        ssd->stream_wp[slot].curline->stream_tag = ssd->stream_tags[slot];
    }
}

static struct write_pointer *ssd_stream_gc_pointer(struct ssd *ssd,
                                                   uint64_t tag)
{
    unsigned i;

    for (i = 0; i < ssd_ctrl(ssd)->streams_max; i++) {
        if (ssd->stream_tags[i] == tag) {
            return &ssd->stream_wp[i];
        }
    }
    /* Released streams retain their identity while their data remains live. */
    if (ssd->stream_gc_tag != tag) {
        ssd_stream_close_pointer(ssd, &ssd->stream_gc_wp);
        ssd->stream_gc_tag = tag;
    }
    return &ssd->stream_gc_wp;
}

/* take a line for a class that allocates one lazily (LOG, HOT) */
static void ssd_init_class_write_pointer(struct ssd *ssd,
                                         struct write_pointer *wpp,
                                         const char *what)
{
    struct line *curline = ssd_take_line(ssd, wpp);

    if (!curline) {
        ftl_err("no free line for the %s class in [%s]\n", what, ssd->ssdname);
        return;
    }

    ssd_wp_reset(wpp, curline);
    ssd_wp_first(&ssd->sp, wpp);
}

/* pick the write pointer an allocation class writes through */
static struct write_pointer *ssd_write_pointer_for_class(struct ssd *ssd,
                                                         int klass)
{
    struct write_pointer *wpp = NULL;
    const char *what = NULL;

    if (klass == FEMU_MAP_CLASS_LOG) {
        wpp = &ssd->log_wp;
        what = "log";
    } else if (klass == FEMU_MAP_CLASS_HOT) {
        wpp = &ssd->hot_wp;
        what = "hot";
    } else if (klass == FEMU_MAP_CLASS_GC) {
        wpp = &ssd->gc_wp;
        what = "collection";
    }

    if (wpp) {
        if (!wpp->curline) {
            ssd_init_class_write_pointer(ssd, wpp, what);
        }
        if (wpp->curline) {
            return wpp;
        }
    }

    /* no line to be had for the class; fall back to the data pointer */
    return &ssd->wp;
}

/*
 * For the qtest property x-gc-frontier: the LPN on the first page of the
 * open collection line, or -1. The pointer fills a line from channel 0,
 * LUN 0, plane 0, page 0.
 */
int64_t ssd_gc_frontier_lpn(struct ssd *ssd)
{
    struct line *line = ssd->gc_wp.curline;
    struct ppa ppa = { .ppa = 0 };
    uint64_t lpn;

    if (!line || !line->vpc) {
        return -1;
    }
    ppa.g.blk = line->id;
    if (ssd_is_coarse_iu(ssd)) {
        uint64_t liu = ssd_coarse_rmap_get(ssd,
                           ssd_coarse_ppa_to_piu(ssd, &ppa));
        uint64_t mask;

        if (liu == INVALID_LPN) {
            return -1;
        }
        mask = ssd_coarse_sub_valid(ssd, liu);
        if (!mask) {
            return -1;
        }
        lpn = liu * (uint64_t)ssd->sp.iu_pages + (uint64_t)ctz64(mask);
        return valid_lpn(ssd, lpn) ? (int64_t)lpn : -1;
    }
    lpn = get_rmap_ent(ssd, &ppa);
    return valid_lpn(ssd, lpn) ? (int64_t)lpn : -1;
}

void ssd_advance_write_pointer(struct ssd *ssd)
{
    ssd_advance_write_pointer_common(ssd, &ssd->wp);
}

void ssd_advance_write_pointer_class(struct ssd *ssd, int klass)
{
    ssd_advance_write_pointer_common(ssd, ssd_write_pointer_for_class(ssd, klass));
}

struct ppa get_new_page_class(struct ssd *ssd, int klass)
{
    struct write_pointer *wpp = ssd_write_pointer_for_class(ssd, klass);
    struct ppa ppa;

    /* no line on this pointer, no page -- see get_new_page() */
    if (!wpp->curline) {
        ppa.ppa = INVALID_PPA;
        return ppa;
    }

    ppa.ppa = 0;
    ppa.g.ch = wpp->ch;
    ppa.g.lun = wpp->lun;
    ppa.g.pg = wpp->pg;
    ppa.g.blk = wpp->blk;
    ppa.g.pl = wpp->pl;

    return ppa;
}

struct ppa get_new_page(struct ssd *ssd)
{
    struct write_pointer *wpp = &ssd->wp;
    struct ppa ppa;

    /*
     * The pointer is left without a line when nothing is free, and its block
     * field still names the line that has just closed -- so building an
     * address from it here hands back page zero of a line that is already
     * fully programmed. Say there is no page instead, and let the caller
     * decide; every allocation goes through here, so no path can miss it.
     */
    if (!wpp->curline) {
        ppa.ppa = INVALID_PPA;
        return ppa;
    }

    ppa.ppa = 0;
    ppa.g.ch = wpp->ch;
    ppa.g.lun = wpp->lun;
    ppa.g.pg = wpp->pg;
    ppa.g.blk = wpp->blk;
    ppa.g.pl = wpp->pl;

    return ppa;
}

/* update SSD status about one page from PG_VALID -> PG_INVALID */
void mark_page_invalid(struct ssd *ssd, struct ppa *ppa)
{
    struct line_mgmt *lm = &ssd->lm;
    struct nand_block *blk = NULL;
    struct nand_page *pg = NULL;
    bool was_full_line = false;
    struct line *line;

    /* update corresponding page status */
    pg = get_pg(ssd, ppa);
    if (unlikely(ssd->debug_ftl) && pg->status != PG_VALID) {
        ftl_err("invalidating a page that is not valid: status=%d " PPA_FMT "\n",
                pg->status, PPA_ARG(ppa));
    }
    ftl_assert(pg->status == PG_VALID);
    pg->status = PG_INVALID;

    /* update corresponding block status */
    blk = get_blk(ssd, ppa);
    ftl_assert(blk->ipc >= 0 && blk->ipc < ssd->sp.pgs_per_blk);
    blk->ipc++;
    ftl_assert(blk->vpc > 0 && blk->vpc <= ssd->sp.pgs_per_blk);
    blk->vpc--;

    /* update corresponding line status */
    line = get_line(ssd, ppa);
    /* a pSLC tier line keeps only its counts: the tier owns its place */
    if (unlikely(ssd->tier) && ftl_tier_invalidate(ssd, line)) {
        return;
    }
    ftl_assert(line->ipc >= 0 && line->ipc < ssd_line_data_pgs(ssd, line));
    if (line->vpc == ssd_line_data_pgs(ssd, line)) {
        ftl_assert(line->ipc == 0);
        was_full_line = true;
    }
    line->ipc++;
    ftl_assert(line->vpc > 0 && line->vpc <= ssd_line_data_pgs(ssd, line));
    line->vpc--;
    /* FIFO ranks by close order. Other policies rank fewer live pages first. */
    if (line->pos && !ssd->policy->by_close_order) {
        pqueue_key_decreased(lm->victim_line_pq, line->pos, line->vpc);
    }

    if (was_full_line && !line->reclaiming) {
        /* move line: "full" -> "victim" */
        QTAILQ_REMOVE(&lm->full_line_list, line, entry);
        lm->full_line_cnt--;
        pqueue_insert(lm->victim_line_pq, line);
    }
}

void mark_page_valid(struct ssd *ssd, struct ppa *ppa)
{
    struct nand_block *blk = NULL;
    struct nand_page *pg = NULL;
    struct line *line;

    /* update page status */
    pg = get_pg(ssd, ppa);
    if (unlikely(ssd->debug_ftl) && pg->status != PG_FREE) {
        ftl_err("programming a page that is not free: status=%d " PPA_FMT "\n",
                pg->status, PPA_ARG(ppa));
    }
    ftl_assert(pg->status == PG_FREE);
    pg->status = PG_VALID;

    /* update corresponding block status */
    blk = get_blk(ssd, ppa);
    ftl_assert(blk->vpc >= 0 && blk->vpc < ssd->sp.pgs_per_blk);
    blk->vpc++;
    blk->wp++; /* a program; invalidation never takes it back */

    /* update corresponding line status */
    line = get_line(ssd, ppa);
    if (unlikely(ssd->tier)) {
        ftl_tier_validate(ssd, line);
    }
    ftl_assert(line->vpc >= 0 && line->vpc < ssd_line_data_pgs(ssd, line));
    line->vpc++;
    if ((ssd->sp.pd_open_age || ssd->sp.pd_open_close_sec) &&
        !line->open_time) {
        line->open_time = ssd_age_now(ssd);
    }
}

/*
 * Free block @blk on every plane of LUN @ch/@lun and, with @charge, time them
 * as one multi-plane erase starting at @stime (0: now): a line holds the same
 * block index on every plane, so the die erases them together. The LUN's GC end
 * then follows its busy-until time. Returns the erase latency, 0 if untimed.
 */
uint64_t ssd_erase_lun_block(struct ssd *ssd, int ch, int lun, int blk,
                             bool charge, int64_t stime)
{
    struct ssdparams *spp = &ssd->sp;
    struct ppa ppas[1 << PL_BITS];
    struct ppa ppa = { .ppa = 0 };
    struct nand_lun *lunp;
    uint64_t lat = 0;

    ppa.g.ch = ch;
    ppa.g.lun = lun;
    ppa.g.blk = blk;
    lunp = get_lun(ssd, &ppa);
    for (int pl = 0; pl < spp->pls_per_lun; pl++) {
        ppa.g.pl = pl;
        mark_block_free(ssd, &ppa);
        ppas[pl] = ppa;
    }
    if (charge) {
        struct nand_cmd gce = {
            .type = GC_IO,
            .cmd = NAND_ERASE,
            .stime = stime,
        };

        /*
         * x-gc-order: the array starts at the later of the start given to
         * the media and the end of the work on the LUN. Check that against
         * the fence of the line the caller erases (ssd->gc_erase_fence).
         */
        if (ssd->gc_erase_fence) {
            uint64_t at = MAX(stime ? (uint64_t)stime : ssd_now(ssd),
                              nand_lun_end(lunp));

            ssd->gc_order_lun_early += at < ssd->gc_erase_fence;
            /* x-gc-clock: an erase on the host clock starts after the stall */
            if (ssd->gc_check_ns && at > ssd->gc_check_ns) {
                ssd->gc_check_span = MAX(ssd->gc_check_span,
                                         at - ssd->gc_check_ns);
            }
        }
        lat = ssd_advance_status_multiplane(ssd, ppas, spp->pls_per_lun, &gce);
    }
    lunp->gc_endtime = nand_lun_end(lunp);
    return lat;
}

void mark_block_free(struct ssd *ssd, struct ppa *ppa)
{
    struct ssdparams *spp = &ssd->sp;
    struct nand_block *blk = get_blk(ssd, ppa);
    struct nand_page *pg = NULL;

    for (int i = 0; i < spp->pgs_per_blk; i++) {
        /* reset page status */
        pg = &blk->pg[i];
        pg->status = PG_FREE;
    }

    /* reset block status */
    ftl_assert(blk->npgs == spp->pgs_per_blk);
    blk->ipc = 0;
    blk->vpc = 0;
    if (blk->erase_cnt < UINT32_MAX) {
        blk->erase_cnt++;
    }
    ssd->total_erases++;
    trace_femu_erase(ppa->g.ch, ppa->g.lun, ppa->g.pl, ppa->g.blk,
                     blk->erase_cnt);
    qatomic_set(&blk->read_cnt, 0);
    blk->wp = 0;
    if (ssd->vth_blk_step) {
        uint64_t bidx = (((uint64_t)ppa->g.ch * spp->luns_per_ch +
                          ppa->g.lun) * spp->pls_per_lun + ppa->g.pl) *
                        spp->blks_per_pl + ppa->g.blk;

        if (bidx < (uint64_t)spp->tt_blks) {
            ssd->vth_blk_step[bidx] = 0;
        }
    }
    if (exp_watch_blk[ppa->g.blk])
        EXP_LOG("[ERASE] " PPA_FMT " erase_cnt=%u (vpc/ipc reset)\n",
                PPA_ARG(ppa), blk->erase_cnt);
}

/**
 * ssd_gc_pass_begin - open a collection pass on one device time
 * @ssd: the device
 *
 * With gc_erase_order, a pass reads the device clock here, once, and its
 * bookings take that time (gc_clock()). Each LUN's busy-until time still
 * puts them in order, so the NAND work of the pass follows from its start
 * and the media state alone: host CPU time the pass takes adds nothing.
 * Passes nest, and the outermost one sets the time. Without
 * gc_erase_order no pass opens, so each booking reads the clock as before.
 *
 *   host thread  |-pass start--[page 1]--[page 2]--...--[page n]--|
 *   LUN s           [rd 1][rd 2] ...           all from the pass start
 *   LUN d                 [prog 1][prog 2] ... [erase after the fence]
 *
 * Returns true when this call opened the pass; hand it to ssd_gc_pass_end().
 */
bool ssd_gc_pass_begin(struct ssd *ssd)
{
    if (!ssd->sp.gc_erase_order) {
        return false;
    }
    /* x-gc-clock: the outermost pass, or each pass in the control */
    if (!ssd->gc_pass_ns) {
        ssd->gc_check_ns = ssd_now(ssd);
    }
    if (ssd->gc_pass_ns ||
        (ssd_ctrl(ssd) && qatomic_read(&ssd_ctrl(ssd)->test_gc_pass_off))) {
        return false;
    }
    ssd->gc_pass_ns = ssd->gc_check_ns;
    return ssd->gc_pass_ns != 0;
}

/**
 * ssd_gc_pass_end - close the pass ssd_gc_pass_begin() opened
 * @ssd: the device
 * @opened: what ssd_gc_pass_begin() returned
 */
void ssd_gc_pass_end(struct ssd *ssd, bool opened)
{
    if (opened) {
        ssd->gc_pass_ns = 0;
    }
}

/*
 * Book one collection operation on @ppa. With gc_erase_order it starts at
 * @stime; without it the wrapper samples the clock, as before, so the off
 * timing is the old one. Sets *@lat to the latency the wrapper returns.
 * Returns when the operation ends, from the start the wrapper used.
 */
static uint64_t gc_book(struct ssd *ssd, struct ppa *ppa, int cmd,
                        uint64_t stime, uint64_t *lat)
{
    struct nand_cmd c = { .type = GC_IO, .cmd = cmd };

    if (ssd->sp.gc_erase_order) {
        c.stime = stime;
    }
    *lat = ssd_advance_status(ssd, ppa, &c);
    return c.at + *lat;
}

/**
 * ssd_gc_test_hold - stall the host after a collection read (x-gc-hold-us)
 * @ssd: the device
 *
 * A qtest stands for a slow host with it. A booking on model time does
 * not move.
 */
void ssd_gc_test_hold(struct ssd *ssd)
{
    FemuCtrl *n = ssd_ctrl(ssd);

    if (unlikely(n && qatomic_read(&n->test_gc_hold_us))) {
        g_usleep(qatomic_read(&n->test_gc_hold_us));
    }
}

/*
 * Read a valid page for collection, from now. Returns when its data is in
 * controller DRAM, or 0 when collection is not timed.
 *
 * With gc_erase_order, a read that suspends the program of its own page,
 * or goes ahead of it, would read data the array does not hold yet. So
 * the LUN of the page is sealed at its booked end first, as the tier fold
 * does, and the read starts after that work.
 */
uint64_t gc_read_page(struct ssd *ssd, struct ppa *ppa)
{
    if (ssd->sp.enable_gc_delay) {
        uint64_t lat;

        ssd_gc_test_hold(ssd);
        if (ssd->sp.gc_erase_order && ssd_media_seal_read(ssd, ppa)) {
            ssd->gc_order_src_seals++;
        }
        return gc_book(ssd, ppa, NAND_READ, gc_clock(ssd), &lat);
    }
    /* the page is still read from the media, only not timed */
    qatomic_set(&ssd->gc_untimed_reads, ssd->gc_untimed_reads + 1);
    return 0;
}

/**
 * ssd_gc_fw_slot - when the firmware slot of one collection move ends
 * @ssd: the device
 * @ready: when the move can start: its read end, or 0 for now
 *
 * fw_gc_page_ns: the FTL has one GC firmware line, and each move takes
 * one slot on it after its data is in DRAM. This only computes the end;
 * ssd_gc_fw_take() takes the slot once the move is booked, so a move
 * that fails pays nothing.
 */
uint64_t ssd_gc_fw_slot(struct ssd *ssd, uint64_t ready)
{
    FemuCtrl *n = ssd_ctrl(ssd);
    uint64_t now = gc_clock(ssd);

    if (unlikely(n && n->fw_gc_shared)) {
        return nvme_fw_gc_slot(n, ready, now, ssd->sp.fw_gc_page_ns);
    }
    return gc_fw_slot_end(ready, now, ssd->gc_fw_free,
                          ssd->sp.fw_gc_page_ns);
}

/**
 * ssd_gc_fw_slot_after - the firmware slot of a move on the caller's clock
 * @ssd: the device
 * @ready: when the read data of the move is in DRAM
 *
 * For moves outside a collection pass (tier folds, key-value collection),
 * which book from their own model time. The read never ends before that
 * time, so @ready stands for "now" too, and host time does not move the
 * slot.
 */
uint64_t ssd_gc_fw_slot_after(struct ssd *ssd, uint64_t ready)
{
    FemuCtrl *n = ssd_ctrl(ssd);

    if (unlikely(n && n->fw_gc_shared)) {
        return nvme_fw_gc_slot(n, ready, ready, ssd->sp.fw_gc_page_ns);
    }
    return gc_fw_slot_end(ready, ready, ssd->gc_fw_free,
                          ssd->sp.fw_gc_page_ns);
}

/**
 * ssd_gc_fw_take - take a firmware slot once its move is booked
 * @ssd: the device
 * @end: the slot end, from ssd_gc_fw_slot() or ssd_gc_fw_slot_after()
 *
 * Key-value commands take slots on the pollers, and the C0h log reads the
 * counts with no lock, so the counts are written atomically.
 */
void ssd_gc_fw_take(struct ssd *ssd, uint64_t end)
{
    FemuCtrl *n = ssd_ctrl(ssd);

    if (unlikely(n && n->fw_gc_shared)) {
        nvme_fw_gc_take(n, end, ssd->sp.fw_gc_page_ns);
    }
    ssd->gc_fw_free = end;
    qatomic_set(&ssd->gc_fw_pages, ssd->gc_fw_pages + 1);
    qatomic_set(&ssd->gc_fw_ns, ssd->gc_fw_ns + ssd->sp.fw_gc_page_ns);
}

/**
 * ssd_gc_fw_check - check one move with a firmware slot (x-gc-fw)
 * @ssd: the device
 * @ready: when its read ends, from the read booking
 * @end: when its slot ends
 * @at: the start its program asked for (struct nand_cmd at)
 * @done: when its program ends, from the program booking
 *
 * A program asked to start before its slot or read end counts in
 * gc_fw_short. The gap of the move, @done - @ready, sets the least and the
 * most gap: on one quiet LUN it is the slot plus the program time.
 */
void ssd_gc_fw_check(struct ssd *ssd, uint64_t ready, uint64_t end,
                     uint64_t at, uint64_t done)
{
    uint64_t gap = done > ready ? done - ready : 0;

    if (at < end || at < ready) {
        ssd->gc_fw_short++;
    }
    if (!ssd->gc_fw_gaps || gap < ssd->gc_fw_gap_min) {
        ssd->gc_fw_gap_min = gap;
    }
    ssd->gc_fw_gap_max = MAX(ssd->gc_fw_gap_max, gap);
    ssd->gc_fw_gaps++;
}

/**
 * ssd_gc_copy_seen - note a copy program for the erase check
 * @ssd: the device
 * @line: the line the page moved out of
 * @dst: the page the copy programmed, booked just now
 *
 * Copies book at once, so the LUN end of @dst is the end of that program.
 * A later erase of @line must not start before it (ssd_gc_erase_check()).
 */
void ssd_gc_copy_seen(struct ssd *ssd, struct line *line, struct ppa *dst)
{
    line->copy_seen = MAX(line->copy_seen, nand_lun_end(get_lun(ssd, dst)));
}

/**
 * ssd_gc_erase_check - count an erase that starts before a copy ends
 * @ssd: the device
 * @line: the line to erase
 * @start: the start the erase asks for, 0 for now
 *
 * Adds one to gc_copy_unsafe when @start is before the copy end that
 * ssd_gc_copy_seen() noted, then clears the note. It changes no booking.
 */
void ssd_gc_erase_check(struct ssd *ssd, struct line *line, uint64_t start)
{
    if (line->copy_seen) {
        if ((start ? start : ssd_now(ssd)) < line->copy_seen) {
            ssd->gc_copy_unsafe++;
        }
        line->copy_seen = 0;
    }
}

/**
 * ssd_gc_fw_report - the fw_gc_page_ns checks, for x-gc-fw
 * @ssd: the device
 *
 * Returns "pages ns short gap_min gap_max unsafe", the counts named in
 * struct ssd. The caller frees it.
 */
char *ssd_gc_fw_report(struct ssd *ssd)
{
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                           " %" PRIu64 " %" PRIu64,
                           qatomic_read(&ssd->gc_fw_pages),
                           qatomic_read(&ssd->gc_fw_ns), ssd->gc_fw_short,
                           ssd->gc_fw_gap_min, ssd->gc_fw_gap_max,
                           ssd->gc_copy_unsafe);
}

/**
 * ssd_gc_fence - note the end of a copy for the erase of its source line
 * @ssd: the device
 * @src: the page collection copied
 * @dst: the page it programmed
 * @end: when that program ends
 *
 * The erase of the line of @src waits for the latest such end
 * (gc_erase_order). With pe_suspend or read_prio a read could move the
 * program and its end past that erase, so the LUN of @dst is sealed at its
 * end first: a later read starts after the program. The seal covers all
 * work booked on that LUN, a parity program too, so it can only be later.
 *
 *   LUN d  [copy program]|seal       reads on LUN d start here or later
 *   LUN s                [erase ...] the erase starts at the fence
 */
void ssd_gc_fence(struct ssd *ssd, struct ppa *src, struct ppa *dst,
                  uint64_t end)
{
    struct line *line = get_line(ssd, src);

    if (ssd->sp.gc_erase_order) {
        uint64_t held = ssd_media_seal_any(ssd, dst);

        ssd->gc_order_seals += held != 0;
        end = MAX(end, held);
    }
    line->gc_fence = MAX(line->gc_fence, end);
}

/**
 * ssd_gc_erase_start - the start time for the erases of a collected line
 * @ssd: the device
 * @victim: the emptied line
 * @fence: set to the end of its latest copy program, 0 for none
 *
 * With gc_erase_order, the erases start when the latest copy of the line
 * ends, as on a real SSD: the old block holds the only durable copy until
 * then. Without it they start now, as before. Returns the start to book
 * (0: now) and clears the fence of the line. In an open pass, "now" is the
 * pass start (gc_clock()).
 */
uint64_t ssd_gc_erase_start(struct ssd *ssd, struct line *victim,
                            uint64_t *fence)
{
    uint64_t now;

    if (unlikely(ssd->sp.prog_oneshot && ssd->prog_open_slots)) {
        ssd_oneshot_seal_for_victim(ssd, victim->id, gc_clock(ssd));
    }
    *fence = victim->gc_fence;
    victim->gc_fence = 0;
    if (!*fence) {
        ssd_gc_erase_check(ssd, victim, ssd->gc_pass_ns);
        return ssd->gc_pass_ns;
    }
    if (ssd->gc_check_ns) {
        ssd->gc_check_victims++;
        if (*fence > ssd->gc_check_ns) {
            ssd->gc_check_span = MAX(ssd->gc_check_span,
                                     *fence - ssd->gc_check_ns);
        }
    }
    now = gc_clock(ssd);
    ssd->gc_order_victims++;
    if (*fence <= now) {
        ssd_gc_erase_check(ssd, victim, ssd->gc_pass_ns);
        return ssd->gc_pass_ns;
    }
    if (ssd->sp.gc_erase_order) {
        ssd_gc_erase_check(ssd, victim, *fence);
        return *fence;
    }
    ssd->gc_order_early++;
    ssd_gc_erase_check(ssd, victim, 0);
    return 0;
}

/*
 * x-gc-order: "victims early lun_early seals src_seals", the counts named
 * in struct ssd.
 */
char *ssd_gc_order_report(struct ssd *ssd)
{
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                           " %" PRIu64,
                           ssd->gc_order_victims, ssd->gc_order_early,
                           ssd->gc_order_lun_early, ssd->gc_order_seals,
                           ssd->gc_order_src_seals);
}

/*
 * x-gc-clock: "victims span_ns". span_ns is the most that a copy fence or an
 * erase start passed the start of the outermost open pass. On the pass clock
 * it is NAND time alone; a booking on the host clock adds x-gc-hold-us.
 */
char *ssd_gc_clock_report(struct ssd *ssd)
{
    return g_strdup_printf("%" PRIu64 " %" PRIu64, ssd->gc_check_victims,
                           ssd->gc_check_span);
}

/**
 * ssd_gc_move_page - record that collection copied one valid page
 * @ssd: the device
 * @lpn: the logical page the copy holds
 * @old_ppa: the copy being collected
 * @new_ppa: the destination, already chosen by the caller
 * @ops: how this mode marks a page valid or invalid
 * @dest: handed to @ops->mark_valid
 *
 * Call before advancing the write frontier, which reads the destination's
 * valid count to decide whether it is full. The old copy is retired now, not
 * at the erase: a victim that cannot be emptied goes back to the queue, and a
 * copy still counted valid would be moved again over newer data.
 */
void ssd_gc_move_page(struct ssd *ssd, uint64_t lpn, struct ppa *old_ppa,
                      struct ppa *new_ppa, const struct ssd_gc_move_ops *ops,
                      void *dest)
{
    ssd->mapping->gc_relocate_commit(ssd, lpn, old_ppa, new_ppa);
    ops->mark_invalid(ssd, old_ppa);
    set_rmap_ent(ssd, INVALID_LPN, old_ppa);
    ops->mark_valid(ssd, new_ppa, dest);
    ssd->gc_write_pages++; /* write amplification */
    if (unlikely(ssd->nr_ns_slices)) {
        ssd_ns_ctr_of(ssd, lpn)->gc_write_pages++;
    }
}

/**
 * ssd_gc_charge_move - time the program of a relocated page
 * @ssd: the device
 * @old_ppa: the page collection read
 * @new_ppa: the page collection wrote
 * @ready: when the read of @old_ppa ends (gc_read_page())
 *
 * Charges the program when collection is timed and moves the LUN's collection
 * end to its busy-until time. With gc_erase_order the program starts when
 * its data is in DRAM; without it, now. With fw_gc_page_ns (which needs
 * gc_erase_order) it starts when the firmware slot of the move ends.
 */
void ssd_gc_charge_move(struct ssd *ssd, struct ppa *old_ppa,
                        struct ppa *new_ppa, uint64_t ready)
{
    struct nand_lun *lun = get_lun(ssd, new_ppa);

    if (ssd->sp.enable_gc_delay) {
        uint64_t start = MAX(ready, gc_clock(ssd));
        uint64_t lat;
        uint64_t done;

        if (ssd->sp.fw_gc_page_ns) {
            start = ssd_gc_fw_slot(ssd, ready);
            ssd_gc_fw_take(ssd, start);
        }
        ssd->cur_gc_src_line = get_line(ssd, old_ppa)->id;
        done = gc_book(ssd, new_ppa, NAND_WRITE, start, &lat);
        ssd->cur_gc_src_line = -1;
        if (!ssd->sp.prog_oneshot || !ssd_oneshot_staged(ssd, new_ppa)) {
            ssd_gc_fence(ssd, old_ppa, new_ppa, done);
        }
    }
    lun->gc_endtime = nand_lun_end(lun);
}

/**
 * ssd_merge_copy - time one page copy of a hybrid or FAST merge
 * @ssd: the device
 * @old_ppa: the page the merge reads
 * @new_ppa: the page it programs
 *
 * A merge copies pages as collection does, so it keeps the same order: the
 * program starts when the read ends, and the erase of the line of @old_ppa
 * waits for the program (ssd_gc_fence()). Without gc_erase_order both
 * start now, as before. Returns the read latency plus the program latency,
 * the cost the merge adds to its request.
 *
 * With fw_gc_page_ns the program starts when the firmware slot of the copy
 * ends. The copy then returns 0 and raises merge_end to its program end:
 * the pass returns its latest end (ssd_map_reclaim()), as the slots of
 * its copies overlap the NAND work.
 */
uint64_t ssd_merge_copy(struct ssd *ssd, struct ppa *old_ppa,
                        struct ppa *new_ppa)
{
    uint64_t fw = ssd->sp.fw_gc_page_ns;
    uint64_t rlat;
    uint64_t plat;
    uint64_t ready;
    uint64_t start;
    uint64_t done;

    if (ssd->sp.gc_erase_order && ssd_media_seal_read(ssd, old_ppa)) {
        ssd->gc_order_src_seals++;
    }
    ready = gc_book(ssd, old_ppa, NAND_READ, gc_clock(ssd), &rlat);
    start = MAX(ready, gc_clock(ssd));
    if (fw) {
        start = ssd_gc_fw_slot(ssd, ready);
    }
    ssd->cur_gc_src_line = get_line(ssd, old_ppa)->id;
    done = gc_book(ssd, new_ppa, NAND_WRITE, start, &plat);
    ssd->cur_gc_src_line = -1;
    if (fw) {
        ssd_gc_fw_take(ssd, start);
        ssd_gc_fw_check(ssd, ready, start, done - plat, done);
    }
    ssd_gc_copy_seen(ssd, get_line(ssd, old_ppa), new_ppa);
    if (!ssd->sp.prog_oneshot || !ssd_oneshot_staged(ssd, new_ppa)) {
        ssd_gc_fence(ssd, old_ppa, new_ppa, done);
    }
    if (fw) {
        ssd->merge_end = MAX(ssd->merge_end, done);
        return 0;
    }
    return rlat + plat;
}

/*
 * ssd_gc_charge_copyback - time a relocation done on the die
 * @ssd: the device
 * @old_ppa: the page read into the die's page register
 * @new_ppa: the page programmed from it
 *
 * The copyback counterpart of gc_read_page() plus ssd_gc_charge_move(): the
 * read and the program run on one die and the data never crosses the
 * channel. With fw_gc_page_ns the firmware slot comes first: the data stays
 * on the die, so the slot does not wait for a read.
 */
void ssd_gc_charge_copyback(struct ssd *ssd, struct ppa *old_ppa,
                            struct ppa *new_ppa)
{
    struct nand_lun *lun = get_lun(ssd, new_ppa);

    if (ssd->sp.enable_gc_delay) {
        uint64_t stime = ssd->gc_pass_ns;

        if (ssd->sp.fw_gc_page_ns) {
            stime = ssd_gc_fw_slot(ssd, 0);
            ssd_gc_fw_take(ssd, stime);
        }
        ssd_gc_fence(ssd, old_ppa, new_ppa,
                     ssd_advance_copyback(ssd, old_ppa, new_ppa, stime));
    }
    lun->gc_endtime = nand_lun_end(lun);
    ssd->gc_copyback_pages++;
}

static void gc_mark_valid(struct ssd *ssd, struct ppa *ppa, void *dest)
{
    (void)dest;
    mark_page_valid(ssd, ppa);
}

static const struct ssd_gc_move_ops gc_line_move_ops = {
    .mark_valid   = gc_mark_valid,
    .mark_invalid = mark_page_invalid,
};

/*
 * The page collection writes next for a line with stream @tag, and the
 * stream pointer that holds it (NULL for the data pointer). It takes a line
 * for a pointer that has none, as the write that follows would.
 */
static struct ppa gc_dest_page(struct ssd *ssd, uint64_t tag,
                               struct write_pointer **stream_wp)
{
    *stream_wp = NULL;
    if (tag) {
        *stream_wp = ssd_stream_gc_pointer(ssd, tag);
        return ssd_stream_pointer_page(ssd, *stream_wp, tag);
    }
    /*
     * gc_frontier: copies go to a line of their own. Wear levelling keeps
     * them on the data pointer, which holds the worn line it chose. With no
     * free line for the collection pointer, they fall back to the data
     * pointer, as without the property.
     */
    if (ssd->sp.gc_frontier && !ssd->wl_active) {
        struct write_pointer *w =
            ssd_write_pointer_for_class(ssd, FEMU_MAP_CLASS_GC);

        if (w != &ssd->wp) {
            *stream_wp = w;
            return get_new_page_class(ssd, FEMU_MAP_CLASS_GC);
        }
    }
    if (!ssd->wp.curline) {
        return ssd_stream_pointer_page(ssd, &ssd->wp, 0);
    }
    return get_new_page(ssd);
}

/*
 * Relocate @old_ppa to @new_ppa, which gc_dest_page() chose. @ready is when
 * the read of @old_ppa ends; a copyback has no read of its own.
 */
static void gc_move_to(struct ssd *ssd, struct ppa *old_ppa,
                       struct ppa *new_ppa, struct write_pointer *stream_wp,
                       uint64_t tag, bool copyback, uint64_t ready)
{
    uint64_t lpn = get_rmap_ent(ssd, old_ppa);

    ftl_assert(valid_lpn(ssd, lpn));
    ssd_gc_move_page(ssd, lpn, old_ppa, new_ppa, &gc_line_move_ops, NULL);
    if (exp_lpn_watched(lpn)) {
        exp_watch_blk[new_ppa->g.blk] = 1; /* track the new block too */
        EXP_LOG("[GC_MOVE] lpn=%lu " PPA_FMT " -> " PPA_FMT "\n",
                lpn, PPA_ARG(old_ppa), PPA_ARG(new_ppa));
    }

    /* need to advance the write pointer here */
    if (stream_wp) {
        ssd_advance_write_pointer_common(ssd, stream_wp);
        if (stream_wp->curline) {
            stream_wp->curline->stream_tag = tag;
        }
    } else {
        ssd_advance_write_pointer(ssd);
    }

    if (copyback) {
        ssd_gc_charge_copyback(ssd, old_ppa, new_ppa);
    } else {
        ssd_gc_charge_move(ssd, old_ppa, new_ppa, ready);
    }
}

/*
 * Move valid page data from the victim line to a new page; it is in DRAM at
 * @ready. True when the page was relocated; false when there is nowhere to
 * put it.
 */
static bool gc_write_page(struct ssd *ssd, struct ppa *old_ppa,
                          uint64_t ready)
{
    uint64_t tag = get_line(ssd, old_ppa)->stream_tag;
    struct write_pointer *stream_wp;
    struct ppa new_ppa;

    new_ppa = gc_dest_page(ssd, tag, &stream_wp);
    if (!mapped_ppa(&new_ppa)) {
        /*
         * Relocating with nowhere to relocate to used to mark a page valid a
         * second time, which carried the line's valid count past its capacity
         * -- and the test that returns a line to collection is an equality,
         * so that line was never collected again. Leave the page where it is.
         */
        return false;
    }
    gc_move_to(ssd, old_ppa, &new_ppa, stream_wp, tag, false, ready);
    if (unlikely(ssd->inline_compress_mode && ssd->comp_ext)) {
        if (ssd->comp_last_ppa.ppa == old_ppa->ppa) {
            ssd->comp_last_ppa = new_ppa;
        }
        for (uint64_t clpn = 0; clpn < (uint64_t)ssd->sp.tt_pgs; clpn++) {
            if (ssd->comp_ext[clpn].packed &&
                ssd->comp_ext[clpn].ppa.ppa == old_ppa->ppa) {
                ssd->comp_ext[clpn].ppa = new_ppa;
            }
        }
    }
    return true;
}

static int ssd_rain_cur_data_pgs(const struct ssdparams *spp)
{
    return spp->pls_per_lun * spp->pgs_per_blk *
           (ssd_rain_members(spp, spp->rain_nfail) - 1);
}

/*
 * Whether a background pass may collect @line: ssd_bg_line_ok(), an eighth
 * of its data pages invalid or the share gc_bg_invalid_pcent sets, and fewer
 * valid pages than a current RAIN epoch line holds. A forced pass takes any
 * line. Every victim policy applies this test to the line it chose.
 */
static bool gc_line_worth(struct ssd *ssd, struct line *line, bool force)
{
    const struct ssdparams *spp = &ssd->sp;

    if (force) {
        return true;
    }
    if (spp->rain_parity && spp->rain_nfail > 0 &&
        line->vpc >= ssd_rain_cur_data_pgs(spp)) {
        return false;
    }
    return ssd_bg_line_ok(ssd, line);
}

static struct line *select_victim_line(struct ssd *ssd, bool force)
{
    struct line_mgmt *lm = &ssd->lm;
    struct line *victim_line = NULL;

    victim_line = pqueue_peek(lm->victim_line_pq);
    if (!victim_line) {
        return NULL;
    }

    if (!gc_line_worth(ssd, victim_line, force)) {
        return NULL;
    }

    pqueue_pop(lm->victim_line_pq);

    /* victim_line is a danggling node now */
    return victim_line;
}

/* Alternative victim policy: pick a random victim (selectable via
 * gc_policy=random). Demonstrates the policy vtable; greedy stays the default. */
static struct line *select_victim_line_random(struct ssd *ssd, bool force)
{
    struct line_mgmt *lm = &ssd->lm;
    struct line *victim_line = pqueue_randpop(lm->victim_line_pq,
                                              ftl_gc_rand(ssd));

    if (!victim_line) {
        return NULL;
    }
    if (!gc_line_worth(ssd, victim_line, force)) {
        pqueue_insert(lm->victim_line_pq, victim_line);
        return NULL;
    }
    return victim_line;
}

/*
 * Cost-benefit victim policy: pick the line maximizing age * (1 - u) / (2u),
 * where u = vpc/pgs_per_line. P cancels, so the rank is age * ipc / (2 * vpc);
 * lines are compared by the cross-multiplied integer form to avoid division and
 * float on the GC path. A line with vpc == 0 is the ideal victim. The victim
 * pqueue is keyed by vpc (greedy), so CB scans its bounded backing heap.
 */
static struct line *select_victim_line_cb(struct ssd *ssd, bool force)
{
    struct line_mgmt *lm = &ssd->lm;
    pqueue_t *pq = lm->victim_line_pq;
    struct line *root = pqueue_peek(pq);
    struct line *best = NULL;
    __uint128_t best_score = 0;
    uint64_t now;

    if (!root) {
        return NULL;
    }
    /*
     * The fewest live pages bound the invalid count from above. RAIN
     * epochs can have different data capacities, so check them individually.
     */
    if (!force && !ssd->sp.rain_parity &&
        !ssd_bg_share_ok(ssd, ssd->sp.pgs_per_line - root->vpc,
                         ssd->sp.pgs_per_line)) {
        return NULL;
    }
    now = ssd_age_now(ssd);
    for (size_t i = 1; i < pq->size; i++) {
        struct line *ln = pq->d[i];
        uint64_t age = now - MIN(now, ln->close_time);
        __uint128_t score = (__uint128_t)age * ln->ipc;

        /* Keep the existing last-empty and first-nonempty tie rules. */
        if (ln->vpc && best &&
            score * best->vpc <= best_score * ln->vpc) {
            continue;
        }
        /* An old line below the threshold must not hide an eligible one. */
        if (gc_line_worth(ssd, ln, force)) {
            best = ln;
            best_score = score;
        }
    }
    if (!best) {
        return NULL;
    }
    pqueue_remove(pq, best);
    return best;
}

/*
 * FIFO victim selection: reclaim the line that was closed earliest, regardless
 * of validity -- the simplest age-based policy. Under this policy the victim
 * queue is ordered by close_seq, which never changes while a line is queued,
 * so the oldest line is at the top.
 */
static struct line *select_victim_line_fifo(struct ssd *ssd, bool force)
{
    struct line_mgmt *lm = &ssd->lm;
    struct line *best = pqueue_peek(lm->victim_line_pq);

    if (!best) {
        return NULL;
    }
    if (!gc_line_worth(ssd, best, force)) {
        return NULL;
    }
    pqueue_pop(lm->victim_line_pq);
    return best;
}

/*
 * D-Choice victim selection (random d-sample then greedy): sample DCHOICE_D
 * random candidates from the victim heap and pick the one with the fewest valid
 * pages. A cheap O(d) approximation of greedy that avoids full-heap scans; d=4 is
 * the common choice in the literature.
 */
#define FEMU_DCHOICE_D 4
static struct line *select_victim_line_dchoice(struct ssd *ssd, bool force)
{
    struct line_mgmt *lm = &ssd->lm;
    pqueue_t *pq = lm->victim_line_pq;
    struct line *best = NULL;
    size_t n = (pq->size > 1) ? pq->size - 1 : 0; /* heap slots [1, size) */
    int d = FEMU_DCHOICE_D;

    if (n == 0) {
        return NULL;
    }
    for (int s = 0; s < d; s++) {
        size_t idx = 1 + ftl_gc_rand(ssd) % n;
        struct line *ln = pq->d[idx];
        if (!best || ln->vpc < best->vpc) {
            best = ln;
        }
    }
    if (!best) {
        return NULL;
    }
    if (!gc_line_worth(ssd, best, force)) {
        return NULL;
    }
    pqueue_remove(pq, best);
    return best;
}

/*
 * fdp_strategy is the reclaim unit strategy each name picks under FDP. Greedy
 * leaves that choice to gc_strategy, as an unset gc_policy does.
 */
static const struct femu_ftl_policy_ops femu_ftl_policies[] = {
    { .name = "greedy", .select_victim_line = select_victim_line,
      .fdp_strategy = FEMU_FDP_FROM_GC_STRATEGY },
    { .name = "random", .select_victim_line = select_victim_line_random,
      .fdp_strategy = GC_GLOBAL_RAND },
    { .name = "cost-benefit", .select_victim_line = select_victim_line_cb,
      .fdp_strategy = GC_GLOBAL_CB },
    { .name = "fifo", .select_victim_line = select_victim_line_fifo,
      .by_close_order = true, .fdp_strategy = GC_GLOBAL_FIFO },
    { .name = "d-choice", .select_victim_line = select_victim_line_dchoice,
      .fdp_strategy = GC_GLOBAL_DCHOICE },
};

/*
 * Next number for the policies that sample victims (splitmix64). It is seeded
 * from gc_seed, not the clock, so the same workload picks the same victims.
 */
uint64_t ftl_gc_rand(struct ssd *ssd)
{
    uint64_t z = (ssd->gc_rng += 0x9e3779b97f4a7c15ULL);

    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static const struct femu_ftl_policy_ops *femu_ftl_policy_find(const char *name)
{
    for (size_t i = 0; name && i < ARRAY_SIZE(femu_ftl_policies); i++) {
        if (!strcmp(name, femu_ftl_policies[i].name)) {
            return &femu_ftl_policies[i];
        }
    }
    return NULL;
}

/*
 * Resolve a gc_policy name to its ops; default to greedy for NULL/empty/unknown.
 * A table that breaks the rules of ftl-ops.h is a bug, so it stops QEMU.
 */
const struct femu_ftl_policy_ops *femu_ftl_policy_lookup(const char *name)
{
    const struct femu_ftl_policy_ops *ops = femu_ftl_policy_find(name);
    const char *why = NULL;

    for (size_t i = 0; i < ARRAY_SIZE(femu_ftl_policies); i++) {
        if (!femu_ftl_policy_ops_check(&femu_ftl_policies[i], &why)) {
            error_report("femu: gc_policy %s: %s",
                         femu_ftl_policies[i].name ?
                         femu_ftl_policies[i].name : "?", why);
            abort();
        }
    }
    return ops ? ops : &femu_ftl_policies[0];
}

/* Is this a collection policy the device has? See femu_mapping_scheme_known. */
bool femu_ftl_policy_known(const char *name)
{
    if (!name || !name[0]) {
        return true;
    }
    return femu_ftl_policy_find(name);
}

/* move a block's valid pages out; false when one had nowhere to go */
/*
 * After a line's erase, deal with each block of it that has reached its erase
 * limit. The erase that reaches the limit succeeds and the line holds no data
 * now, so taking it out of service loses nothing. Retire the line only while
 * that leaves the namespace its lines, collection its reserve, and space to
 * write into right now: an open data line and one free line. Counting usable
 * lines alone is not enough, since collection relocates into the open line
 * before it frees anything, and retiring victim after victim would use it up.
 * Otherwise the worn-out blocks stay in service, overworn, each counted once.
 *
 * An erase can also fail (erase_fail_ppm): a stateless draw per block, keyed
 * by the block and its erase count, kills it. The erase that reaches the
 * limit draws too, so the failure count is per erase. A failed block is dead as a
 * worn-out one is, but never stays in service: erase_fail_ppm needs
 * eol_read_only, so with no spare the line retires.
 *
 * Before any of that, a worn-out block is replaced by a spare block of its
 * plane when every plane with one has a spare left. The swap moves the whole
 * block, pages and counts, so addresses do not change: the line keeps its id
 * and the worn-out block sits in the spare line, which never holds data. When
 * one plane has no spare left, no spare is spent on the others.
 * Returns true when the line was retired, and sets *read_only when the
 * media must go read-only (eol_read_only).
 */
static bool ssd_wear_out_line(struct ssd *ssd, struct line *line,
                              bool *read_only)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;
    int usable = lm->tt_lines - ssd->spare_lines - ssd->eol_reserve_lines -
                 lm->retired_line_cnt;
    bool spares = ssd->spare_lines > 0;
    bool retire;
    int dead = 0;

    for (int ch = 0; ch < spp->nchs; ch++) {
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            /* a failed die took no erase: nothing to sample or replace */
            if (ssd_rain_lun_failed(ssd, ch, lun)) {
                continue;
            }
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                struct nand_plane *plane = &ssd->ch[ch].lun[lun].pl[pl];
                struct nand_block *blk = &plane->blk[line->id];

                /* sample each block that was alive before this erase */
                if (ssd->erase_fail_ppm && !blk->failed &&
                    blk->erase_cnt <= blk->pe_limit &&
                    ftl_ppm_hit(ftl_mix64(ftl_mix64(ssd_ctrl(ssd)->blk_pe_seed ^
                                                    0x6572617365666c74ULL ^
                                                    blk->uid) ^
                                          blk->erase_cnt),
                                ssd->erase_fail_ppm)) {
                    blk->failed = true;
                    ssd->erase_fails++;
                }
                if (ssd_blk_dead(blk)) {
                    dead++;
                    spares &= plane->spares_used < ssd->spare_lines;
                }
            }
        }
    }
    if (!dead) {
        return false;
    }
    if (spares) {
        for (int ch = 0; ch < spp->nchs; ch++) {
            for (int lun = 0; lun < spp->luns_per_ch; lun++) {
                if (ssd_rain_lun_failed(ssd, ch, lun)) {
                    continue;
                }
                for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                    struct nand_plane *plane = &ssd->ch[ch].lun[lun].pl[pl];
                    struct nand_block *blk = &plane->blk[line->id];
                    int slot;
                    struct nand_block worn;

                    if (!ssd_blk_dead(blk)) {
                        continue;
                    }
                    slot = lm->tt_lines - ssd->spare_lines +
                           plane->spares_used++;
                    worn = *blk;
                    *blk = plane->blk[slot];
                    if (worn.overworn) {
                        worn.overworn = false;
                        ssd->overworn_blocks--;
                    }
                    plane->blk[slot] = worn;
                    ssd->grown_bad_blocks++;
                }
            }
        }
        return false;
    }
    if (ssd->eol_ro_mode) {
        /*
         * Read-only end of life: a block past its limit is never written
         * again. With spare pools, a pool that cannot replace it means the
         * spare is used up; without them, the over-provisioned lines are
         * the spare, and a retirement that would cut into the namespace's
         * lines means the same. Either way the media goes read-only and the
         * line retires: it holds no data. Retiring with no free line at hand
         * is safe here, since a write that then finds no line also ends the
         * life of the media and finishes from the reserve.
         */
        *read_only = ssd->spare_lines || usable - 1 < ssd->wear_floor_lines;
        retire = true;
    } else {
        retire = usable - 1 >= ssd->wear_floor_lines && ssd->wp.curline &&
                 lm->free_line_cnt >= 1;
        /* with gc_frontier, collection needs its own line, or one to take */
        if (spp->gc_frontier && !ssd->gc_wp.curline &&
            lm->free_line_cnt < 2) {
            retire = false;
        }
        /* TP traffic stops at the forced reserve; retirement must too */
        if (ssd->tp_on && lm->free_line_cnt < ssd->sp.gc_thres_lines_high) {
            retire = false;
        }
    }

    for (int ch = 0; ch < spp->nchs; ch++) {
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            /* a failed die counts as neither grown bad nor sacrificed */
            if (ssd_rain_lun_failed(ssd, ch, lun)) {
                continue;
            }
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                struct nand_block *blk =
                    &ssd->ch[ch].lun[lun].pl[pl].blk[line->id];
                bool worn = ssd_blk_dead(blk);

                if (!retire) {
                    assert(!blk->failed);
                    if (worn && !blk->overworn) {
                        blk->overworn = true;
                        ssd->overworn_blocks++;
                    }
                    continue;
                }
                if (blk->overworn) {
                    blk->overworn = false;
                    ssd->overworn_blocks--;
                }
                if (worn) {
                    ssd->grown_bad_blocks++;
                } else {
                    ssd->sacrificed_blocks++;
                }
            }
        }
    }
    if (!retire) {
        return false;
    }

    /* what mark_line_free() resets, without putting the line back */
    if (ssd->read_reclaim_line == line) {
        ssd->read_reclaim_line = NULL;
        ssd->reclaim_why = RECLAIM_READS;
    }
    line->ipc = 0;
    line->vpc = 0;
    line->close_time = 0;
    line->open_time = 0;
    line->stream_tag = 0;
    line->kind = LINE_DATA;
    line->retired = true;
    lm->retired_line_cnt++;
    return true;
}

/*
 * The wear warnings as they stand, to the Persistent Event Log, from the
 * thread that changes them: the event then carries the state at the change,
 * and a controller reset before the main loop runs cannot lose it.
 */
void ssd_pel_wear(struct ssd *ssd)
{
    uint8_t bits = 0;

    if (ssd_available_spare(ssd) < NVME_SPARE_THRESHOLD) {
        bits |= NVME_SMART_SPARE;
    }
    if (ssd->overworn_blocks ||
        (ssd->sp.rain_parity && ssd->sp.rain_nfail > 0)) {
        bits |= NVME_SMART_RELIABILITY;
    }
    if (ssd->media_ro) {
        bits |= NVME_SMART_MEDIA_READ_ONLY;
    }
    femu_pel_wear_warning(ssd_ctrl(ssd), bits);
}

/*
 * The end of life (eol_read_only): set the read-only bit in the admission
 * word, after which no write is admitted, and give the reserve lines to the
 * allocator. The writes admitted before hold no more pages than the reserve
 * has, and collection, refresh, levelling, pacing and padding all stop, so
 * they finish without another erase. Reads go on as before.
 */
static void ssd_read_only_locked(struct ssd *ssd)
{
    struct line_mgmt *lm = &ssd->lm;

    qatomic_or(&ssd->eol_word, 1ULL << 63);
    ssd->media_ro = true;
    for (int i = 0; i < lm->tt_lines; i++) {
        struct line *line = &lm->lines[i];

        if (line->reserve) {
            line->reserve = false;
            ssd_free_line_append(lm, line);
            lm->free_line_cnt++;
        }
    }
    /* under FDP each reclaim group gives its reserve units to its pool */
    if (ssd->fdp_enabled) {
        ssd_fdp_release_eol_reserve(ssd);
    }
}

/* after ssd_read_only_locked(): @spare is the spare just before it */
static void ssd_read_only_done(struct ssd *ssd, uint8_t spare)
{
    uint32_t bits = NVME_SMART_MEDIA_READ_ONLY;

    /* the frontier may have run dry: take a reserve line */
    if (!ssd->fdp_enabled) {
        ssd_out_of_lines(ssd);
    }

    /* read-only media reports no spare left */
    if (spare >= NVME_SPARE_THRESHOLD) {
        bits |= NVME_SMART_SPARE;
    }
    ssd_pel_wear(ssd);
    qatomic_or(&ssd_ctrl(ssd)->health_pending, bits);
    qatomic_or(&ssd_ctrl(ssd)->tel_req, bits);
    qemu_bh_schedule(ssd_ctrl(ssd)->aer_bh);
}

void ssd_enter_read_only(struct ssd *ssd)
{
    uint8_t spare;

    if (!ssd->eol_ro_mode || ssd->media_ro) {
        return;
    }
    spare = ssd_available_spare(ssd);
    /* under the lock, so SMART sees read-only and no spare together */
    qemu_mutex_lock(&ssd->wear_lock);
    ssd_read_only_locked(ssd);
    qemu_mutex_unlock(&ssd->wear_lock);
    ssd_read_only_done(ssd, spare);
}

/*
 * The host write paths' test for a page to program. When collection cannot
 * free a line for a write that has already changed data, the media cannot
 * take more writes: with eol_read_only that is the end of life too, and the
 * write finishes from the reserve rather than failing.
 */
bool ssd_host_out_of_lines(struct ssd *ssd)
{
    if (ssd_out_of_lines(ssd) && ssd->eol_ro_mode && !ssd->media_ro) {
        ssd_enter_read_only(ssd);
    }
    return ssd_out_of_lines(ssd);
}

/*
 * Tell the main loop when wear has just crossed into a SMART warning: the
 * spare below its threshold, or a block kept in service past its limit
 * while none was. The spare only falls. The reliability warning clears
 * when the last overworn block retires with its line or unit, and is
 * raised again when another block stays in service. The FTL thread may
 * not post a completion itself; the controller's event bottom half does.
 */
void ssd_wear_events(struct ssd *ssd, uint8_t spare, uint64_t overworn)
{
    uint32_t bits = 0;

    ssd_pel_wear(ssd);
    if (spare >= NVME_SPARE_THRESHOLD &&
        ssd_available_spare(ssd) < NVME_SPARE_THRESHOLD) {
        bits |= NVME_SMART_SPARE;
    }
    if (!overworn && ssd->overworn_blocks) {
        bits |= NVME_SMART_RELIABILITY;
    }
    if (bits) {
        qatomic_or(&ssd_ctrl(ssd)->health_pending, bits);
        qatomic_or(&ssd_ctrl(ssd)->tel_req, bits);
        qemu_bh_schedule(ssd_ctrl(ssd)->aer_bh);
    }
}

/*
 * Relocate one valid page by its owner: a translation page goes through the
 * TP pointer and updates the GTD, a data page through the data path and the
 * mapping. A valid page with no owner means the counts are wrong, so the
 * line keeps it.
 */
static bool gc_relocate(struct ssd *ssd, struct ppa *ppa)
{
    uint64_t owner = get_rmap_ent(ssd, ppa);

    if (owner == INVALID_LPN) {
        ftl_err("valid page " PPA_FMT " has no owner\n", PPA_ARG(ppa));
        return false;
    }
    if (rmap_is_tp(owner)) {
        return tp_move(ssd, ppa);
    }
    return gc_write_page(ssd, ppa, gc_read_page(ssd, ppa));
}

static bool clean_one_block(struct ssd *ssd, struct ppa *ppa)
{
    struct ssdparams *spp = &ssd->sp;
    struct nand_block *blk = get_blk(ssd, ppa);
    int limit = spp->pgs_per_blk;
    int pg = 0;

    if (ssd_is_coarse_iu(ssd)) {
        return ssd_coarse_clean_one_block(ssd, ppa);
    }

#if defined(FEMU_DEBUG_FTL) || defined(FEMU_FTL_ASSERT)
    /* Closed blocks are fully written except for parity and failed dies. */
    for (int i = 0; i < limit; i++) {
        ppa->g.pg = i;
        if (ssd_rain_skip(spp, get_line(ssd, ppa)->rain_epoch, ppa->g.ch,
                          ppa->g.lun, ppa->g.pl, i)) {
            ftl_assert(blk->pg[i].status == PG_FREE);
            ftl_assert(get_rmap_ent(ssd, ppa) == INVALID_LPN);
        } else {
            ftl_assert(blk->pg[i].status != PG_FREE);
        }
    }
#endif

    while ((pg = next_valid_page(blk, pg, limit)) < limit) {
        ppa->g.pg = pg++;
        if (!gc_relocate(ssd, ppa)) {
            return false;
        }
    }
    ftl_assert(!blk->vpc);
    return !blk->vpc;
}

void mark_line_free(struct ssd *ssd, struct ppa *ppa)
{
    struct line_mgmt *lm = &ssd->lm;
    struct line *line = get_line(ssd, ppa);
    /*
     * If the read path had queued this line for a refresh, that request dies
     * with the line: it is about to be erased and recycled, which is exactly
     * what the refresh would have achieved.
     */
    if (ssd->read_reclaim_line == line) {
        ssd->read_reclaim_line = NULL;
        ssd->reclaim_why = RECLAIM_READS;
    }

    line->ipc = 0;
    line->vpc = 0;
    line->close_time = 0;
    line->open_time = 0;
    line->stream_tag = 0;
    line->kind = LINE_DATA;
    line->gc_fence = 0;
    line->copy_seen = 0;
    /* move this line to free line list */
    ssd_free_line_append(lm, line);
    lm->free_line_cnt++;
}

/* return a line that could not be emptied to the list its counts call for */
static void requeue_line(struct ssd *ssd, struct line *line)
{
    struct line_mgmt *lm = &ssd->lm;

    if (line->vpc == ssd_line_data_pgs(ssd, line)) {
        QTAILQ_INSERT_TAIL(&lm->full_line_list, line, entry);
        lm->full_line_cnt++;
    } else {
        pqueue_insert(lm->victim_line_pq, line);
    }
}

/*
 * Relocate a line's valid pages, erase it, and return it to the free list.
 * Every page is moved before any block is erased: with nowhere left to put
 * one, the line is requeued as it stands and false returned. Erasing then
 * would destroy the pages still in it while their mappings point there.
 */
static void reclaim_line_tail(struct ssd *ssd, struct line *victim_line);

static void pace_ppa(struct ssd *ssd, struct line *line, int i,
                     struct ppa *ppa);

/*
 * Empty @victim for copyback. Copyback needs the source and the destination
 * on one die and plane, and the destination pointer moves to the next die
 * after every page. So before each move, look where the pointer writes next
 * and take a valid page of the victim on that die and plane; when that die
 * has none left, take the next valid page in reclaim order and move it
 * off-chip. A cursor per die and one in reclaim order only ever move
 * forward, because collection is the only thing changing pages meanwhile.
 * Returns false, with the copies made so far kept, when there is no room.
 */
static bool reclaim_line_copyback(struct ssd *ssd, struct line *victim)
{
    struct ssdparams *spp = &ssd->sp;
    int *next = ssd->copyback_next;
    g_autofree int *pnext = NULL;
    uint64_t tag = victim->stream_tag;
    int seq = 0;

    ftl_assert(ssd->copyback_slots == spp->blks_per_line);
    if (spp->onfi_cb_parity) {
        pnext = g_new(int, spp->blks_per_line * 2);
        for (int i = 0; i < spp->blks_per_line; i++) {
            pnext[i * 2] = 0;
            pnext[i * 2 + 1] = 1;
        }
    } else {
        memset(next, 0, ssd->copyback_slots * sizeof(*next));
    }
    while (victim->vpc) {
        struct write_pointer *stream_wp;
        struct ppa dst = gc_dest_page(ssd, tag, &stream_wp);
        struct ppa src;
        bool found = false;
        uint64_t ready = 0;
        bool copyback;
        int pos;

        if (!mapped_ppa(&dst)) {
            return false;
        }
        pos = (dst.g.ch * spp->luns_per_ch + dst.g.lun) * spp->pls_per_lun +
              dst.g.pl;
        src.ppa = 0;
        src.g.blk = victim->id;
        src.g.ch = dst.g.ch;
        src.g.lun = dst.g.lun;
        src.g.pl = dst.g.pl;
        if (pnext) {
            int *cur = &pnext[pos * 2 + (dst.g.pg & 1)];

            while (*cur < spp->pgs_per_blk) {
                src.g.pg = *cur;
                *cur += 2;
                if (get_pg(ssd, &src)->status == PG_VALID) {
                    found = true;
                    break;
                }
            }
        } else if (next[pos] < spp->pgs_per_blk) {
            src.g.pg = next[pos];
            found = gc_seek_valid(ssd, &src, spp->pgs_per_blk, &next[pos]);
            next[pos] += found;
        }
        while (!found && seq < spp->pgs_per_line) {
            pace_ppa(ssd, victim, seq, &src);
            found = gc_seek_valid(ssd, &src, spp->pgs_per_blk, &seq);
            seq += found;
        }
        if (!found) {
            /* a valid count with no valid page: never erase such a line */
            ftl_err("line %d counts %d valid pages it does not hold\n",
                    victim->id, victim->vpc);
            return false;
        }
        copyback = ssd_copyback_ok(ssd, &src, &dst);
        if (!copyback) {
            ready = gc_read_page(ssd, &src);
        }
        gc_move_to(ssd, &src, &dst, stream_wp, tag, copyback, ready);
    }
    return true;
}

/*
 * Empty @victim_line, then erase and free it. @copyback lets the moves run
 * on the die; a refresh passes false, because it rewrites data so that the
 * controller corrects it, and a copyback never shows the data to the
 * controller.
 */
static bool reclaim_line_moves(struct ssd *ssd, struct line *victim_line,
                               bool copyback);

/*
 * Empty @victim_line, then erase and free it, and publish the changes its
 * data moves made to translation pages not in the CMT: one write per TP
 * for the whole victim.
 */
static bool reclaim_line(struct ssd *ssd, struct line *victim_line,
                         bool copyback)
{
    bool opened = ssd_gc_pass_begin(ssd);
    bool ok = reclaim_line_moves(ssd, victim_line, copyback);

    if (ssd->tp_on) {
        tp_publish(ssd, ssd->gc_pass_ns, ssd->sp.enable_gc_delay);
    }
    ssd_gc_pass_end(ssd, opened);
    return ok;
}

static bool reclaim_line_moves(struct ssd *ssd, struct line *victim_line,
                               bool copyback)
{
    /*
     * A line queued for refresh may be taken by collection first. The
     * controller must see a translation page it moves, so a TP line never
     * moves on the die.
     */
    copyback = copyback && victim_line != ssd->read_reclaim_line &&
               victim_line->kind != LINE_TP;
    struct ssdparams *spp = &ssd->sp;
    struct ppa ppa;
    int ch, lun, pl;

    /*
     * Only some fields are filled in below, so start from zero rather than
     * from the stack: the sector and reserved fields are copied into the
     * batch this builds and passed on to mark_line_free(). Nothing reads
     * them today, but valid_ppa() does check the sector, so the day anything
     * calls it on one of these the answer would come from whatever the stack
     * happened to hold.
     */
    ppa.ppa = 0;
    ppa.g.blk = victim_line->id;
    ftl_note_victim(ssd, victim_line->id);

    if (copyback && victim_line->vpc) {
        if (!reclaim_line_copyback(ssd, victim_line)) {
            requeue_line(ssd, victim_line);
            return false;
        }
        reclaim_line_tail(ssd, victim_line);
        return true;
    }

    for (ch = 0; ch < spp->nchs && victim_line->vpc; ch++) {
        for (lun = 0; lun < spp->luns_per_ch; lun++) {
            ppa.g.ch = ch;
            ppa.g.lun = lun;
            for (pl = 0; pl < spp->pls_per_lun; pl++) {
                ppa.g.pl = pl;
                if (!clean_one_block(ssd, &ppa)) {
                    requeue_line(ssd, victim_line);
                    return false;
                }
            }
        }
    }

    reclaim_line_tail(ssd, victim_line);
    return true;
}

/*
 * rain_parity: the block of a die that failed for good, in an emptied
 * line. A dead die takes no erase, so no erase count and no time; its
 * pages only go back to free, so the reused line holds no stale state.
 */
static void ssd_reset_lun_block(struct ssd *ssd, int ch, int lun, int blk)
{
    struct ssdparams *spp = &ssd->sp;

    for (int pl = 0; pl < spp->pls_per_lun; pl++) {
        struct nand_block *b = &ssd->ch[ch].lun[lun].pl[pl].blk[blk];

        for (int i = 0; i < spp->pgs_per_blk; i++) {
            b->pg[i].status = PG_FREE;
        }
        b->ipc = 0;
        b->vpc = 0;
        b->wp = 0;
        qatomic_set(&b->read_cnt, 0);
    }
}

/*
 * Erase an emptied line on every live LUN, then free it, or retire it if a
 * block wore out. Each LUN erases its own block, so the LUNs erase in
 * parallel. With gc_erase_order they start after the latest copy program of
 * the line (ssd_gc_erase_start()).
 */
static void reclaim_line_tail(struct ssd *ssd, struct line *victim_line)
{
    struct ssdparams *spp = &ssd->sp;
    struct ppa ppa;
    uint64_t fence;
    uint64_t start = ssd_gc_erase_start(ssd, victim_line, &fence);
    int ch, lun;

    ftl_assert(victim_line->vpc == 0);
    ssd->gc_erase_fence = fence;
    ppa.ppa = 0;
    ppa.g.blk = victim_line->id;
    for (ch = 0; ch < spp->nchs; ch++) {
        for (lun = 0; lun < spp->luns_per_ch; lun++) {
            if (ssd_rain_lun_failed(ssd, ch, lun)) {
                ssd_reset_lun_block(ssd, ch, lun, ppa.g.blk);
                continue;
            }
            ssd_erase_lun_block(ssd, ch, lun, ppa.g.blk, spp->enable_gc_delay,
                                start);
        }
    }
    ssd->gc_erase_fence = 0;
    if (ssd->wear_on) {
        uint8_t spare = ssd_available_spare(ssd);
        uint64_t overworn = ssd->overworn_blocks;
        bool read_only = false;
        bool published = false;
        uint8_t now = 0;
        bool retired;

        qemu_mutex_lock(&ssd->wear_lock);
        retired = ssd_wear_out_line(ssd, victim_line, &read_only);
        /*
         * rain_parity with EOL admission: a spare swap or a retirement that
         * leaves the spare at 0 ends the life of the media (OCP 2.7 EOL-5).
         * Read-only goes out in the same lock, so SMART never reads a zero
         * spare on writable media.
         */
        if (ssd->eol_ro_mode && !ssd->media_ro) {
            now = ssd_spare_locked(ssd);
            if (read_only || (spp->rain_parity && !now)) {
                ssd_read_only_locked(ssd);
                published = true;
            }
        }
        qemu_mutex_unlock(&ssd->wear_lock);

        ssd_wear_events(ssd, spare, overworn);
        if (published) {
            ssd_read_only_done(ssd, now);
        }
        if (retired) {
            return;
        }
    }

    /* update line status */
    mark_line_free(ssd, &ppa);
}

/* the erase is the last command forced collection gives each LUN */
static void note_forced_end(struct ssd *ssd)
{
    int ch;
    int lun;

    ssd->forced_gc_timed++;
    for (ch = 0; ch < ssd->sp.nchs; ch++) {
        for (lun = 0; lun < ssd->sp.luns_per_ch; lun++) {
            struct nand_lun *l = &ssd->ch[ch].lun[lun];

            ssd->forced_gc_end = MAX(ssd->forced_gc_end, nand_lun_end(l));
        }
    }
}

static int pace_finish(struct ssd *ssd);

/*
 * rain_parity after a die failure: lines have two sizes. An old line can
 * hold more live pages than the free lines and the open destination can
 * take, and a policy that keeps it first (FIFO) would then stall GC for
 * good. Such a victim goes back to the queue, and the line with the
 * fewest live pages goes instead.
 *
 *   room = free lines * new line size + room left in the destination
 *   victim live pages > room --> take the line with the fewest live pages
 */
static struct line *ssd_rain_fit_victim(struct ssd *ssd, struct line *victim)
{
    struct ssdparams *spp = &ssd->sp;
    pqueue_t *pq = ssd->lm.victim_line_pq;
    struct write_pointer *dst = spp->gc_frontier ? &ssd->gc_wp : &ssd->wp;
    struct line *best = NULL;
    uint64_t room;

    if (!spp->rain_parity || !spp->rain_nfail) {
        return victim;
    }
    room = (uint64_t)ssd->lm.free_line_cnt * spp->pls_per_lun *
           spp->pgs_per_blk * (ssd_rain_members(spp, spp->rain_nfail) - 1);
    if (dst->curline) {
        room += ssd_line_data_pgs(ssd, dst->curline) - dst->curline->vpc -
                dst->curline->ipc;
    }
    if ((uint64_t)victim->vpc <= room) {
        return victim;
    }
    /* the heap is 1-indexed and size is count + 1 */
    for (size_t i = 1; i < pq->size; i++) {
        struct line *ln = pq->d[i];

        if (!best || ln->vpc < best->vpc) {
            best = ln;
        }
    }
    if (!best || best->vpc >= victim->vpc) {
        return victim;
    }
    pqueue_insert(pq, victim);
    pqueue_remove(pq, best);
    return best;
}

static int do_gc_pass(struct ssd *ssd, bool force)
{
    int free_lines = ssd->lm.free_line_cnt;
    struct line *victim_line;

    /* read-only media erases nothing more: no progress, callers stop */
    if (ssd->media_ro) {
        return -1;
    }

    /* a forced pass first finishes the line paced collection holds */
    if (ssd->pace_line) {
        if (!force) {
            return -1;
        }
        /* plm: a paced victim open in DTWIN makes this an excursion too */
        if (unlikely(ssd->plm_hold)) {
            femu_plm_excursion(ssd_ctrl(ssd));
        }
        if (pace_finish(ssd)) {
            return -1;
        }
        if (unlikely(ssd->plm)) {
            ssd->plm_forced_victims++;
        }
        if (ssd->sp.enable_gc_delay) {
            note_forced_end(ssd);
        }
        return 0;
    }

    if (unlikely(ssd->policy_plugin != NULL) &&
        ssd->policy_plugin->desc->select_victim &&
        ssd->lm.victim_line_pq && pqueue_size(ssd->lm.victim_line_pq) > 0) {
        pqueue_t *pq = ssd->lm.victim_line_pq;
        size_t n = pq->size - 1;
        FemuVictimCand *cands;
        struct line **ptrs;
        size_t cnt = 0;
        int pick = -1;

        if (n > ssd->plugin_vcap) {
            FemuVictimCand *nc = realloc(ssd->plugin_vcands,
                                         n * sizeof(*nc));
            struct line **np = nc ? realloc(ssd->plugin_vptrs,
                                            n * sizeof(*np)) : NULL;

            if (nc) {
                ssd->plugin_vcands = nc;
            }
            if (np) {
                ssd->plugin_vptrs = np;
            }
            if (nc && np) {
                ssd->plugin_vcap = n;
            }
        }
        cands = ssd->plugin_vcands;
        ptrs = ssd->plugin_vptrs;
        if (cands && ptrs && ssd->plugin_vcap >= n) {
            for (size_t i = 1; i < pq->size; i++) {
                struct line *ln = pq->d[i];

                if (!force && !ssd_bg_line_ok(ssd, ln)) {
                    continue;
                }
                cands[cnt] = (FemuVictimCand) {
                    .line_id = ln->id,
                    .vpc = ln->vpc,
                    .ipc = ln->ipc,
                    .pgs_per_line = ssd_line_data_pgs(ssd, ln),
                    .erase_cnt = ssd->ch[0].lun[0].pl[0]
                                     .blk[ln->id].erase_cnt,
                    .close_time_ns = ln->close_time,
                    .open_time_ns = ln->open_time,
                    .close_seq = ln->close_seq,
                    .stream_tag = ln->stream_tag,
                };
                ptrs[cnt] = ln;
                cnt++;
            }
            pick = femu_plugin_select_victim(ssd->policy_plugin, cands, cnt,
                                             ssd_now(ssd), force);
        }
        if (pick >= 0 && (size_t)pick < cnt) {
            victim_line = ptrs[pick];
            pqueue_remove(pq, victim_line);
        } else {
            victim_line = ssd->policy->select_victim_line(ssd, force);
        }
    } else {
        victim_line = ssd->policy->select_victim_line(ssd, force);
    }
    if (!victim_line) {
        return -1;
    }
    victim_line = ssd_rain_fit_victim(ssd, victim_line);
    trace_femu_gc_victim(victim_line->id, victim_line->vpc, victim_line->ipc);

    if (ssd_ctrl(ssd)->streams && victim_line->vpc && !ssd->lm.free_line_cnt) {
        pqueue_insert(ssd->lm.victim_line_pq, victim_line);
        return -1;
    }

    /*
     * plm: a forced pass with a victim in DTWIN is a Deterministic
     * Excursion. The set leaves DTWIN first, and the pass then runs, so
     * no write waits. A pass with no victim does no work, so no exit.
     */
    if (force && unlikely(ssd->plm_hold)) {
        femu_plm_excursion(ssd_ctrl(ssd));
    }

    ftl_debug("GC-ing line:%d,ipc=%d,victim=%zu,full=%d,free=%d\n",
              victim_line->id, victim_line->ipc,
              pqueue_size(ssd->lm.victim_line_pq),
              ssd->lm.full_line_cnt, ssd->lm.free_line_cnt);

    if (!reclaim_line(ssd, victim_line, ssd->sp.gc_copyback)) {
        return -1;
    }
    if (unlikely(ssd->plm)) {
        if (!force) {
            ssd->plm_bg_victims++;
        } else if (ssd->plm_in_prep) {
            ssd->plm_prep_victims++;
        } else {
            ssd->plm_forced_victims++;
        }
    }
    if (force && ssd->sp.enable_gc_delay) {
        note_forced_end(ssd);
    }

    /* Distinct retired streams may occupy lines that cannot be combined. */
    if (ssd_ctrl(ssd)->streams && ssd->lm.free_line_cnt <= free_lines) {
        return -1;
    }
    return 0;
}

/*
 * plm: after a GC pass, the FTL thread time it took, and the media work
 * booked ahead of now. A large lead after a pass is the block a host
 * read waits for.
 */
static void ssd_plm_gc_note(struct ssd *ssd, int64_t t0)
{
    uint64_t now = ssd_now(ssd);
    uint64_t end = ssd_media_last_end(ssd);

    ssd->plm_gc_wall_ns += MAX(get_clock() - t0, 0);
    if (end > now) {
        ssd->plm_ahead_max = MAX(ssd->plm_ahead_max, end - now);
    }
}

/* one pass, which may finish the paced line first, on the pass clock */
int do_gc(struct ssd *ssd, bool force)
{
    int64_t t0 = unlikely(ssd->plm) ? get_clock() : 0;
    bool opened = ssd_gc_pass_begin(ssd);
    int ret = do_gc_pass(ssd, force);

    ssd_gc_pass_end(ssd, opened);
    if (unlikely(ssd->plm)) {
        ssd_plm_gc_note(ssd, t0);
    }
    return ret;
}

/*
 * Rewrite a line whose data has become worth refreshing, for either reason.
 *
 * Reading a page stresses the others in its block, so a block read many times
 * without being rewritten drifts towards errors. Charge also leaks out of a
 * cell on its own, so data that has simply sat programmed long enough drifts
 * the same way whether or not anything reads it. Real devices watch for both
 * and rewrite the data before it decays; the cost is relocation, which is why
 * this shows up as write amplification rather than as anything the host sees
 * directly. The two are counted apart -- read_reclaims and retention_refreshes
 * -- so a workload can tell which pressure it is paying for.
 *
 * A line nothing ever reads is never refreshed here: both triggers sit on the
 * read path. Modelling the background media scan a real device runs would need
 * a timer of its own, which this deliberately does not add.
 *
 * The line is chosen by the read path and rewritten here, on a write, because
 * this is where collection already happens and where the cost belongs. Doing it
 * inside the read would stall a read behind a whole line of relocation.
 *
 * Relocation goes through the ordinary data write pointer. An earlier attempt
 * at static wear levelling gave itself a dedicated pointer, which pinned a line
 * out of circulation and drove the device into a collection death spiral; there
 * is no reason to repeat that here.
 */
int do_read_reclaim(struct ssd *ssd)
{
    struct line *line = ssd->read_reclaim_line;
    enum ssd_reclaim_why why;
    struct write_pointer *wpp;

    /* plm: the line stays queued through a DTWIN */
    if (!line || ssd->media_ro || unlikely(ssd->plm_hold)) {
        return -1;
    }

    /*
     * Only with lines to spare. The test is the high watermark, not
     * should_gc(): a busy device sits below should_gc() permanently, so testing
     * that would disable this outright.
     */
    if (should_gc_high(ssd) || ssd->lm.free_line_cnt < 2) {
        return -1;
    }

    ssd->read_reclaim_line = NULL;
    why = ssd->reclaim_why;
    ssd->reclaim_why = RECLAIM_READS;

    /*
     * Reads of an open block usually hit the line a write pointer still
     * fills. Seal its free pages, as a stream release does, so the line can
     * be rewritten now: they would only take new data into a stressed block.
     * A TP line is sealed for any reason: few TPs can leave it open for
     * good, and the refresh would wait on it for ever.
     */
    if ((why == RECLAIM_OPEN || line->kind == LINE_TP ||
         (ssd->gc_wp.curline == line && !ssd->wl_active)) && !line->pos &&
        (wpp = ssd_line_pointer(ssd, line))) {
        ssd_pd_close_pointer(ssd, wpp, false, 0);
    }

    /*
     * A heavily read line is usually full, and invalidating the first page of a
     * full line moves it from full_line_list into the victim queue half way
     * through the rewrite. Take it out and mark it so that does not happen;
     * a line from select_victim_line() already arrives in no list.
     */
    if (line->vpc == ssd_line_data_pgs(ssd, line)) {
        QTAILQ_REMOVE(&ssd->lm.full_line_list, line, entry);
        ssd->lm.full_line_cnt--;
    } else if (line->pos) {
        pqueue_remove(ssd->lm.victim_line_pq, line);
    } else {
        /* being written to right now: leave it alone */
        return -1;
    }

    line->reclaiming = true;
    if (!reclaim_line(ssd, line, false)) {
        line->reclaiming = false;
        return -1;
    }
    line->reclaiming = false;
    if (why == RECLAIM_AGE) {
        ssd->retention_refreshes++;
    } else if (why == RECLAIM_OPEN) {
        ssd->pd_open_reclaims++;
    } else {
        ssd->read_reclaims++;
    }

    return 0;
}

/* the most erases of a block now in @line: what the line will take next */
static uint32_t line_wear(struct ssd *ssd, struct line *line)
{
    struct ssdparams *spp = &ssd->sp;
    uint32_t most = 0;

    for (int ch = 0; ch < spp->nchs; ch++) {
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                most = MAX(most,
                           ssd->ch[ch].lun[lun].pl[pl].blk[line->id].erase_cnt);
            }
        }
    }
    return most;
}

/* the data write pointer sits on a line nothing has been written to yet */
static bool ssd_frontier_fresh(struct ssd *ssd)
{
    struct write_pointer *wp = &ssd->wp;

    return wp->curline && !wp->curline->vpc && !wp->curline->ipc &&
           !wp->ch && !wp->lun && !wp->pl && !wp->pg;
}

/*
 * Static wear levelling: move the coldest full line into the most worn free
 * line, so the worn line holds data that stays put and the young one goes
 * back to the rotation. Two earlier attempts failed. Relocating through the
 * data pointer as it stood put cold data in a young line, because the pointer
 * fills its current line before it takes another; a pointer of its own pinned
 * a line and drove collection into a spiral. So this runs only when the data
 * pointer has just taken a fresh line, and swaps that line for the worn one
 * before the first copy: the full source fills the worn line exactly, and the
 * rollover after its last page takes the young line back from the head of
 * the free list. No pointer is added.
 *
 * A translation page (TP) line moves the same way through the TP pointer,
 * which takes no line after a rollover until it writes: with no line or a
 * fresh one, the worn line becomes its line. Each kind of source needs its
 * own pointer fresh, so a cold TP line moves even while the data pointer
 * is part way through a line.
 *
 * It spends host pages: one credit per page the host programs, capped at four
 * lines, and a move costs four lines of credit, so it copies at most a
 * quarter of what the host writes. It starts when the wear gap between lines
 * in service exceeds wl_spread and stops once it is down to half of that.
 * Returns 0 when a line moved.
 */
int do_wear_level(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;
    uint64_t cost = 4ull * spp->pgs_per_line;
    struct line *src = NULL, *worn = NULL, *young, *line;
    uint32_t lo = UINT32_MAX, hi = 0, src_wear = 0, worn_wear = 0;
    struct write_pointer *tw = &ssd->tp_wp;
    bool data_ok = ssd_frontier_fresh(ssd);
    bool tp_ok = ssd->tp_on &&
                 (!tw->curline || (!tw->curline->vpc && !tw->curline->ipc));
    uint64_t copied;

    /* plm: a DTWIN holds the move; the credit keeps its cap */
    if (!spp->wl_spread || ssd->wl_credit < cost || !(data_ok || tp_ok) ||
        should_gc_high(ssd) || lm->free_line_cnt < 2 || ssd->media_ro ||
        unlikely(ssd->plm_hold)) {
        return -1;
    }

    for (int i = 0; i < lm->tt_lines; i++) {
        uint32_t w;

        line = &lm->lines[i];
        if (line->retired || line->spare || line->reserve) {
            continue;
        }
        w = line_wear(ssd, line);
        lo = MIN(lo, w);
        hi = MAX(hi, w);
    }
    if (hi - lo > (uint32_t)spp->wl_spread) {
        ssd->wl_on = true;
    } else if (hi - lo <= (uint32_t)spp->wl_spread / 2) {
        ssd->wl_on = false;
    }
    if (!ssd->wl_on) {
        return -1;
    }

    QTAILQ_FOREACH(line, &lm->full_line_list, entry) {
        uint32_t w = line_wear(ssd, line);

        /* a line moves only when the pointer of its kind is fresh */
        if (line->kind == LINE_TP ? !tp_ok : !data_ok) {
            continue;
        }
        if (!src || w < src_wear ||
            (w == src_wear && line->close_seq < src->close_seq)) {
            src = line;
            src_wear = w;
        }
    }
    QTAILQ_FOREACH(line, &lm->free_line_list, entry) {
        uint32_t w = line_wear(ssd, line);

        if (!worn || w > worn_wear) {
            worn = line;
            worn_wear = w;
        }
    }
    if (!src || !worn || src->vpc != spp->pgs_per_line || src->ipc ||
        src->reclaiming || worn_wear < src_wear + (uint32_t)spp->wl_spread) {
        return -1;
    }

    ssd->wl_credit -= cost;
    ssd_free_line_remove(lm, worn);
    if (src->kind == LINE_TP) {
        /* the pointer may hold no line: then nothing goes back for it */
        young = tw->curline;
        if (young) {
            young->kind = LINE_DATA;
            ssd_free_line_prepend(lm, young);
        }
        worn->kind = LINE_TP;
        ssd_wp_reset(tw, worn);
    } else {
        young = ssd->wp.curline;
        ssd_free_line_prepend(lm, young);
        ssd_wp_reset(&ssd->wp, worn);
    }

    QTAILQ_REMOVE(&lm->full_line_list, src, entry);
    lm->full_line_cnt--;
    copied = ssd->gc_write_pages + ssd->tp_moves;
    src->reclaiming = true;
    /* the worn line now on the data pointer must take the cold copies */
    ssd->wl_active = true;
    if (!reclaim_line(ssd, src, ssd->sp.gc_copyback)) {
        ssd->wl_active = false;
        src->reclaiming = false;
        return -1;
    }
    ssd->wl_active = false;
    src->reclaiming = false;
    ssd->wl_pages += ssd->gc_write_pages + ssd->tp_moves - copied;
    ssd->wl_relocations++;
    return 0;
}

/*
 * The latest end of all media work booked so far: every LUN and channel
 * timeline, and the data-out and command windows the media layer books
 * apart from them.
 */
uint64_t ssd_media_last_end(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    struct ssd *bus = ssd_bus_owner(ssd);
    uint64_t end = nand_media_last_end(&ssd->media);
    bool planes = ssd->media.cfg.policy.array_contend != NAND_CONTEND_LUN_ONLY;

    for (int ch = 0; ch < spp->nchs; ch++) {
        struct ssd_channel *channel = &ssd->ch[ch];

        end = MAX(end, bus->ch[ch].next_ch_avail_time);
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            struct nand_lun *l = &channel->lun[lun];
            uint64_t done = planes ? nand_lun_end(l) : l->next_lun_avail_time;

            end = MAX(end, done);
        }
    }
    return end;
}

/*
 * Fraction of the reserve consumed between target and forced collection.
 * Include the active line so even a one-line reserve gives a smooth ramp.
 * Return 0 at the target with an empty frontier and 1024 at exhaustion.
 */
static uint32_t gc_pressure(struct ssd *ssd, int target)
{
    int free_lines = ssd->lm.free_line_cnt;
    int forced = ssd->sp.gc_thres_lines_high;
    struct line *cur = ssd->wp.curline;
    uint64_t used;

    if (free_lines > target || target <= forced) {
        return 0;
    }
    if (free_lines <= forced) {
        return 1024;
    }
    used = (uint64_t)(target - free_lines) * 1024;
    if (cur) {
        uint64_t pages = ssd_line_data_pgs(ssd, cur);

        if (pages) {
            used += MIN(pages, (uint64_t)cur->vpc + cur->ipc) * 1024 / pages;
        }
    }
    return used / (target - forced);
}

/*
 * ssd_gc_idle_due - whether an idle collection step may start at @now
 *
 * The host and the media were quiet for gc_idle_wait, and the work of the
 * last step ended. It reads only timestamps this thread alone writes, so it
 * runs outside ftl_in_sweep. ssd_gc_idle_step() checks the line rule. A
 * plm DTWIN holds every step, maint_idle work too. In a paced plm NDWIN
 * only the maint_idle work runs: paced GC replaces idle collection.
 */
bool ssd_gc_idle_due(struct ssd *ssd, uint64_t now)
{
    return ssd->gc_idle_ns && now >= ssd->gc_idle_busy &&
           now - ssd->gc_idle_busy >= ssd->gc_idle_wait &&
           now >= ssd->gc_idle_fence && !qatomic_read(&ssd->plm_hold) &&
           (ssd->maint_idle || !ssd_plm_paced(ssd));
}

/*
 * ssd_gc_idle_step - one step of idle collection, inside ftl_in_sweep
 *
 * Collects one victim through do_gc(), with every rule the write path has,
 * while fewer lines are free than the idle target. The next step waits for
 * the media work of this one; a step that frees nothing also waits
 * gc_idle_ns. Returns what the step did.
 */
/* lines the retention scan reads in one idle step */
#define MAINT_SCAN_LINES 16

/*
 * The next closed data line, of MAINT_SCAN_LINES ids from the cursor, whose
 * data is older than retention_limit_sec. Every id read counts, so a step
 * costs the same however few lines are closed.
 */
static struct line *maint_scan(struct ssd *ssd, uint64_t now)
{
    uint64_t limit = (uint64_t)ssd->sp.retention_limit_sec *
                     NANOSECONDS_PER_SECOND;

    if (!limit || !ssd->lm.tt_lines) {
        return NULL;
    }
    for (int k = 0; k < MAINT_SCAN_LINES; k++) {
        struct line *l = &ssd->lm.lines[ssd->maint_cursor];

        ssd->maint_cursor = (ssd->maint_cursor + 1) % ssd->lm.tt_lines;
        /* closed: on the full list or in the victim queue, with data */
        if (l->close_time && l->vpc > 0 && l->kind == LINE_DATA &&
            !l->reclaiming && !l->retired && !l->spare && !l->reserve &&
            (l->pos || l->vpc == ssd_line_data_pgs(ssd, l)) &&
            ssd_data_age_ns(ssd, l->close_time, now) >= limit) {
            return l;
        }
    }
    return NULL;
}

/*
 * One maintenance step (maint_idle). A queued reclaim that waits for free
 * lines lets one collection run first, or the space it waits for would
 * never come. Otherwise the queued reclaim, the retention scan and idle
 * collection take turns, one line of work per step.
 */
static bool maint_idle_work(struct ssd *ssd, uint64_t now)
{
    struct line *aged;

    /*
     * Forced, as the write path collects before its reclaim: a victim
     * with few invalid pages still frees a line here.
     */
    if (ssd->read_reclaim_line &&
        (should_gc_high(ssd) || ssd->lm.free_line_cnt < 2)) {
        do_gc(ssd, true);
        ssd->gc_idle_steps++;
        return true;
    }
    for (int k = 0; k < 3; k++) {
        uint8_t turn = ssd->maint_turn;

        ssd->maint_turn = (turn + 1) % 3;
        if (turn == 0 && ssd->read_reclaim_line) {
            do_read_reclaim(ssd);
            return false;
        }
        aged = turn == 1 ? maint_scan(ssd, now) : NULL;
        if (aged) {
            /*
             * The scan rewrites its own line; a read reclaim already
             * queued keeps its place for its own turn.
             */
            struct line *queued = ssd->read_reclaim_line;
            enum ssd_reclaim_why why = ssd->reclaim_why;

            ssd->read_reclaim_line = aged;
            ssd->reclaim_why = RECLAIM_AGE;
            do_read_reclaim(ssd);
            if (queued && queued != aged) {
                ssd->read_reclaim_line = queued;
                ssd->reclaim_why = why;
            }
            return false;
        }
        /* whole victims would break the read bound of paced GC */
        if (turn == 2 && ssd->lm.free_line_cnt < ssd->sp.gc_idle_lines &&
            !ssd_plm_paced(ssd)) {
            do_gc(ssd, false);
            ssd->gc_idle_steps++;
            return true;
        }
    }
    return false;
}

SsdGcIdleOutcome ssd_gc_idle_step(struct ssd *ssd, uint64_t now)
{
    uint64_t erases = ssd->total_erases;
    uint64_t copies = ssd->gc_write_pages;
    uint64_t reads = ssd->read_reclaims;
    uint64_t ages = ssd->retention_refreshes;
    int free0 = ssd->lm.free_line_cnt;
    SsdGcIdleOutcome out;
    uint64_t fence;
    bool gc = true;

    if (ssd->maint_idle) {
        /* work still booked, the write-back's too, goes first */
        uint64_t busy = MAX(ssd_media_last_end(ssd), ssd->buffer_bg_fence);

        if (busy > now) {
            ssd->gc_idle_fence = MAX(ssd->gc_idle_fence, busy);
            return SSD_GC_IDLE_NONE;
        }
        gc = maint_idle_work(ssd, now);
        ssd->idle_reclaims += ssd->read_reclaims - reads;
        ssd->idle_refreshes += ssd->retention_refreshes - ages;
    } else if (ssd->lm.free_line_cnt >= ssd->sp.gc_idle_lines) {
        return SSD_GC_IDLE_AT_TARGET;
    } else {
        do_gc(ssd, false);
        ssd->gc_idle_steps++;
    }
    if (ssd->total_erases != erases) {
        /* victims of collection only; reclaims count apart */
        if (gc) {
            ssd->gc_idle_done++;
        }
        out = ssd->lm.free_line_cnt > free0 ? SSD_GC_IDLE_GAIN :
                                              SSD_GC_IDLE_RECLAIMED;
    } else {
        out = ssd->gc_write_pages != copies ? SSD_GC_IDLE_PARTIAL :
                                              SSD_GC_IDLE_NONE;
    }
    fence = MAX(now, ssd_media_last_end(ssd));
    if (ssd->maint_idle) {
        fence = MAX(fence, ssd->buffer_bg_fence);
    }
    /*
     * A step that freed no line waits the quiet time before the next try;
     * with maint_idle, a step that neither copied nor erased waits it too.
     */
    if (ssd->maint_idle ? ssd->total_erases == erases &&
                          ssd->gc_write_pages == copies :
                          ssd->lm.free_line_cnt <= free0) {
        fence = MAX(fence, now + ssd->gc_idle_ns);
    }
    ssd->gc_idle_fence = MAX(ssd->gc_idle_fence, fence);
    return out;
}

/*
 * The end of a host request on the FTL thread: idle collection counts its
 * quiet time from the end of the request and of all media work so far.
 */
void ssd_gc_idle_note(struct ssd *ssd, uint64_t req_end)
{
    ssd->gc_idle_busy = MAX(ssd->gc_idle_busy,
                            MAX(req_end, ssd_media_last_end(ssd)));
    if (ssd->sp.gc_adaptive) {
        uint32_t pressure = gc_pressure(ssd, ssd->sp.gc_idle_lines);

        /* Cache the delay here so the idle loop only reads timestamps. */
        ssd->gc_idle_wait = ssd->gc_idle_ns -
                            (ssd->gc_idle_ns / 8) * 7 * pressure / 1024;
    }
}

/**
 * ssd_plm_prep_due - whether a plm preparation step may start at @now
 * @ssd: the FTL of NVM Set 1
 * @now: ssd_now()
 *
 * With plm_ndwin_gc_us 0 only: ssd_plm_pace_step() replaces it else.
 * In NDWIN, while fewer lines than plm_ndwin_lines are free, the last
 * step did not stall, and the media work of the last step (and of idle
 * collection, which shares the fence) has ended. The cheap tests go
 * first: the FTL thread asks on each idle pass.
 *
 * bb_plm_idle() asks once outside ftl_in_sweep, where a main-loop
 * Format may clear plm_stalled, so those flags use qatomic. Only the FTL
 * thread changes free_line_cnt. The check inside the sweep decides.
 */
bool ssd_plm_prep_due(struct ssd *ssd, uint64_t now)
{
    /* precon_break: the background GC of the request path skips too */
    return !ssd->plm_pace_ns && qatomic_read(&ssd->plm_prep) &&
           !qatomic_read(&ssd->plm_stalled) &&
           ssd->lm.free_line_cnt < ssd->plm_lines && !ssd->media_ro &&
           !ssd->precon_break &&
           now >= ssd->gc_idle_fence && now >= ssd_media_last_end(ssd);
}

/**
 * ssd_plm_prep_step - one plm preparation step, inside ftl_in_sweep
 * @ssd: the FTL of NVM Set 1
 *
 * Forced passes until one more line is free. A background pass skips a
 * victim with few invalid pages, so in a steady state of 90 % valid
 * victims it would never gain. A forced pass often fills a new line
 * with its copies; with one invalid page per victim, pgs_per_line
 * passes still free a line. A pass that copies as many pages as the
 * newest line holds and frees none cannot gain on a later pass, so the
 * step ends there. A fully valid line never enters the victim queue,
 * so this needs a newest line shorter than the victim, for example one
 * with a grown bad block. A step that frees none stalls the preparation
 * until the host writes or deallocates a line of pages, or a Format
 * runs, so the FTL thread never spins on it.
 *
 *   f0 = free --> forced pass --> free > f0? --yes--> done
 *                    ^               |no
 *                    |          copied a whole line? --yes--> stalled
 *                    |               |no
 *                    +-- passes < pgs_per_line, victim found
 *                                    |else
 *                                    v
 *                                 stalled
 */
void ssd_plm_prep_step(struct ssd *ssd)
{
    struct line *open = ssd->wp.curline;
    /* the data pages of the newest line, the fewest any line holds */
    uint64_t whole = open ? ssd_line_data_pgs(ssd, open) :
                            ssd->sp.line_data_pgs;
    int f0 = ssd->lm.free_line_cnt;
    /* one clock for the step: host time between victims adds nothing */
    bool opened = ssd_gc_pass_begin(ssd);

    ssd->plm_in_prep = true;
    for (int i = 0; i < ssd->sp.pgs_per_line &&
                    ssd->lm.free_line_cnt <= f0; i++) {
        uint64_t c0 = ssd->gc_write_pages;

        if (do_gc(ssd, true) == -1) {
            break;
        }
        if (ssd->lm.free_line_cnt <= f0 &&
            ssd->gc_write_pages - c0 >= whole) {
            break;
        }
    }
    ssd->plm_in_prep = false;
    ssd_gc_pass_end(ssd, opened);
    ssd->plm_steps++;
    if (ssd->lm.free_line_cnt <= f0) {
        qatomic_set(&ssd->plm_stalled, true);
        ssd->plm_stall_mark = ssd->plm_wr_total + ssd->plm_trim_pages;
    }
    /* the next step, and idle collection, wait for this media work */
    ssd->gc_idle_fence = MAX(ssd->gc_idle_fence, ssd_media_last_end(ssd));
}

/* release what ssd_init_lines() took */
/*
 * Paced collection (gc_pace): one victim at a time is copied a few pages per
 * host page programmed, in proportion to its valid pages, so its cost spreads
 * over many writes instead of one forced pass. With V0 valid pages when it is
 * chosen and R = P - V0 pages it frees, each host page earns V0 credit and each
 * copy costs R, so the line is empty after about R host pages. A budget check
 * copies more when the free lines above the forced threshold would run out
 * first. The forced pass stays as the last resort and finishes the victim.
 */

/* page @i of @line, in the order reclaim_line() visits them */
static void pace_ppa(struct ssd *ssd, struct line *line, int i,
                     struct ppa *ppa)
{
    struct ssdparams *spp = &ssd->sp;

    ppa->ppa = 0;
    ppa->g.blk = line->id;
    ppa->g.pg = i % spp->pgs_per_blk;
    i /= spp->pgs_per_blk;
    ppa->g.pl = i % spp->pls_per_lun;
    i /= spp->pls_per_lun;
    ppa->g.lun = i % spp->luns_per_ch;
    ppa->g.ch = i / spp->luns_per_ch;
}

/* copy the next valid page of the paced line; false when there is no room */
static bool pace_copy_one(struct ssd *ssd)
{
    struct line *line = ssd->pace_line;
    struct ppa ppa;

    while (ssd->pace_cursor < ssd->sp.pgs_per_line) {
        pace_ppa(ssd, line, ssd->pace_cursor, &ppa);
        if (gc_seek_valid(ssd, &ppa, ssd->sp.pgs_per_blk, &ssd->pace_cursor)) {
            if (!gc_relocate(ssd, &ppa)) {
                return false;
            }
            ssd->pace_cursor++;
            return true;
        }
    }
    return true;
}

/* give up the paced line: every pacing exit goes through here */
static struct line *pace_release(struct ssd *ssd)
{
    struct line *line = ssd->pace_line;

    if (line) {
        line->reclaiming = false;
        ssd->pace_line = NULL;
        ssd->pace_acc = 0;
    }
    return line;
}

/*
 * The paced line is empty: erase it and free or retire it. Its changes to
 * translation pages are published now, once for the whole victim.
 */
static void pace_done(struct ssd *ssd)
{
    reclaim_line_tail(ssd, pace_release(ssd));
    if (ssd->tp_on) {
        tp_publish(ssd, ssd->gc_pass_ns, ssd->sp.enable_gc_delay);
    }
}

/* a copy found no room: no more pacing until the next request */
static void pace_fail(struct ssd *ssd)
{
    ssd->pace_fail_gen = ssd->pace_gen;
    ssd->pace_failed = true;
}

static bool pace_blocked(struct ssd *ssd)
{
    return ssd->pace_failed && ssd->pace_fail_gen == ssd->pace_gen;
}

/*
 * Copy the rest of the paced line and finish it, for the forced pass or when
 * the budget cannot be met. On failure the line goes back to the list its
 * counts call for, with the copies already made kept.
 */
static int pace_finish(struct ssd *ssd)
{
    while (ssd->pace_line->vpc) {
        if (!pace_copy_one(ssd) ||
            (ssd->pace_line->vpc && ssd->pace_cursor >= ssd->sp.pgs_per_line)) {
            /* the tick of this request must not take the line straight back */
            pace_fail(ssd);
            requeue_line(ssd, pace_release(ssd));
            return -1;
        }
    }
    ssd->pace_takeovers++;
    pace_done(ssd);
    return 0;
}

/*
 * Host programs the nominal rate still needs for the pages left, and the
 * budget: allocations left before a rollover takes the free lines down to the
 * forced threshold. Copy more now when the two do not fit.
 */
static void pace_budget(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    struct line *cur = ssd->wp.curline;
    uint64_t P = ssd_line_data_pgs(ssd, ssd->pace_line);
    uint64_t v0 = ssd->pace_v0;
    uint64_t r = P - v0;
    uint64_t v = ssd->pace_line->vpc;
    uint64_t f = ssd->lm.free_line_cnt;
    uint64_t hi = spp->gc_thres_lines_high;
    uint64_t a, t, h, need, d, k;

    /* at or below the threshold the forced pass takes over */
    if (f <= hi) {
        return;
    }
    a = cur ? P - (uint64_t)cur->vpc - (uint64_t)cur->ipc : 0;
    t = a + (f - hi - 1) * P;
    /*
     * The victim publishes its TP changes when it is done: at most one
     * program for each TP its pages name, on top of what is pending now.
     * Evictions between the steps are not counted; the forced pass is the
     * guard for them.
     */
    if (ssd->tp_on) {
        uint64_t tps = ssd->tp_fifo_cnt + MIN(v, ssd->tp_live_max);

        t = t > tps ? t - tps : 0;
    }
    if (t <= v) {
        pace_finish(ssd);
        return;
    }
    need = v * r;
    h = ssd->pace_acc >= need ? 0 :
        (need - ssd->pace_acc + v0 - 1) / v0;
    if (h + v <= t) {
        return;
    }
    d = h + v - t;
    k = MIN((d * v0 + r - 1) / r, v);
    while (k-- && ssd->pace_line->vpc) {
        if (!pace_copy_one(ssd)) {
            pace_fail(ssd);
            return;
        }
        ssd->pace_copies++;
    }
}

/* finish the line when it is empty, otherwise check the budget */
static void pace_settle(struct ssd *ssd)
{
    if (!ssd->pace_line) {
        return;
    }
    if (!ssd->pace_line->vpc) {
        ssd->pace_lines++;
        pace_done(ssd);
        return;
    }
    if (!pace_blocked(ssd)) {
        pace_budget(ssd);
        if (ssd->pace_line && !ssd->pace_line->vpc) {
            ssd->pace_lines++;
            pace_done(ssd);
        }
    }
}

/**
 * ssd_pace_program - pay for one host page just programmed
 * @ssd: the device
 *
 * Earns V0 credit and copies one victim page for each R of it. Only host
 * programs call this, so collection copies never earn credit.
 */
void ssd_pace_program(struct ssd *ssd)
{
    bool opened;
    uint64_t r;

    if (!ssd->pace_line || pace_blocked(ssd) || ssd->media_ro) {
        return;
    }
    opened = ssd_gc_pass_begin(ssd);
    r = ssd_line_data_pgs(ssd, ssd->pace_line) - ssd->pace_v0;
    ssd->pace_acc += ssd->pace_v0;
    if (ssd->sp.gc_adaptive) {
        uint32_t pressure = gc_pressure(ssd, ssd->sp.gc_thres_lines);

        /* The original minimum rate still protects pace_budget(). */
        ssd->pace_acc += (uint64_t)ssd->pace_v0 * pressure / 1024;
    }
    while (ssd->pace_line->vpc && ssd->pace_acc >= r) {
        if (!pace_copy_one(ssd)) {
            pace_fail(ssd);
            ssd_gc_pass_end(ssd, opened);
            return;
        }
        ssd->pace_acc -= r;
        ssd->pace_copies++;
    }
    pace_settle(ssd);
    ssd_gc_pass_end(ssd, opened);
}

/**
 * ssd_pace_tick - paced collection's turn at the end of a request
 * @ssd: the device
 *
 * Takes the place of the background pass: chooses a victim when the free lines
 * reach the background threshold, finishes one that has no valid pages left,
 * and keeps to the budget. It earns no credit.
 */
void ssd_pace_tick(struct ssd *ssd)
{
    struct line *victim;
    bool opened;

    /* a paced line stays as it is: its valid pages keep their mappings */
    if (ssd->media_ro) {
        return;
    }

    if (!ssd->pace_line && should_gc(ssd) && !pace_blocked(ssd)) {
        victim = ssd->policy->select_victim_line(ssd, false);
        if (!victim) {
            return;
        }
        if (victim->vpc >= ssd_line_data_pgs(ssd, victim)) {
            /* a full line frees nothing; the queue does not hold one */
            requeue_line(ssd, victim);
            return;
        }
        ftl_note_victim(ssd, victim->id);
        victim->reclaiming = true;
        ssd->pace_line = victim;
        ssd->pace_cursor = 0;
        ssd->pace_v0 = victim->vpc;
        ssd->pace_acc = 0;
    }
    opened = ssd_gc_pass_begin(ssd);
    pace_settle(ssd);
    ssd_gc_pass_end(ssd, opened);
}

/*
 * plm paced GC (plm_ndwin_gc_us, H below). In NDWIN and in the hold of a
 * Set 14h DTWIN it takes the place of background GC and the preparation.
 * A copy is booked only while its source LUN and the LUN that the GC
 * write pointer programs next both end within H of now. So a host read
 * waits for at most H of GC, one copy, and the erase of the victim:
 *
 *   LUN 0  [rd][prog][rd]|         end > now + H: LUN 0 gives its turn
 *   LUN 1  [prog]|                 room: the visit copies from LUN 1
 *   read   waits <= H + tR + tPROG + tBERS (behind an erase), then tR
 *
 * Each source LUN has a cursor into the victim and the visits go to the
 * LUNs in turn, so every LUN with room gets work. A full destination
 * LUN ends the pass. A forced GC at gc_thres_lines_high stays unpaced
 * and finishes the open victim (do_gc_pass()).
 */
#define PLM_PACE_COPIES 64

/* page @i of LUN @l of @line: the planes of the LUN, page by page */
static void plm_pace_ppa(struct ssd *ssd, struct line *line, int l, int i,
                         struct ppa *ppa)
{
    struct ssdparams *spp = &ssd->sp;

    ppa->ppa = 0;
    ppa->g.blk = line->id;
    ppa->g.ch = l / spp->luns_per_ch;
    ppa->g.lun = l % spp->luns_per_ch;
    ppa->g.pl = i / spp->pgs_per_blk;
    ppa->g.pg = i % spp->pgs_per_blk;
}

/* the next valid page of the paced line on LUN @l; false: none is left */
static bool plm_pace_next(struct ssd *ssd, int l, struct ppa *ppa)
{
    int rows = ssd->sp.pls_per_lun * ssd->sp.pgs_per_blk;

    while (ssd->plm_pace_cur[l] < rows) {
        plm_pace_ppa(ssd, ssd->pace_line, l, ssd->plm_pace_cur[l], ppa);
        if (gc_seek_valid(ssd, ppa, ssd->sp.pgs_per_blk,
                          &ssd->plm_pace_cur[l])) {
            return true;
        }
    }
    return false;
}

/* every cursor passed the end of the paced line */
static bool plm_pace_empty(struct ssd *ssd)
{
    int nl = ssd->sp.nchs * ssd->sp.luns_per_ch;
    int rows = ssd->sp.pls_per_lun * ssd->sp.pgs_per_blk;

    for (int l = 0; l < nl; l++) {
        if (ssd->plm_pace_cur[l] < rows) {
            return false;
        }
    }
    return true;
}

/*
 * Paced GC takes the place of background GC, so it also runs where
 * background GC would: below the NDWIN target, or at gc_thres_lines and
 * under when the target is lower. Else no GC would run in that band
 * until forced GC. In the band it takes victims as background GC does,
 * and after a band with no such victim it waits for a host write or a
 * deallocate, which alone can make one.
 *
 *   free < plm_ndwin_lines --------------> forced victim (target work)
 *   else should_gc(), past plm_band_mark --> background victim or none
 *   else ---------------------------------> no step
 */
static bool plm_pace_short(struct ssd *ssd)
{
    if (ssd->lm.free_line_cnt < ssd->plm_lines) {
        return true;
    }
    return should_gc(ssd) &&
           ssd->plm_wr_total + ssd->plm_trim_pages >= ssd->plm_band_mark;
}

/*
 * No paced step can gain a line now. The hold of a Set 14h ends, and the
 * pacing waits as a stalled preparation does (ssd_plm_after_req()).
 */
static void plm_pace_stall(struct ssd *ssd)
{
    qatomic_set(&ssd->plm_stalled, true);
    ssd->plm_stall_mark = ssd->plm_wr_total + ssd->plm_trim_pages;
    ssd->plm_pace_marked = false;
}

/* the point that later victims must gain a line from */
static void plm_pace_mark(struct ssd *ssd)
{
    ssd->plm_pace_marked = true;
    ssd->plm_pace_f0 = ssd->lm.free_line_cnt;
    ssd->plm_pace_w0 = ssd->plm_wr_total;
    ssd->plm_pace_v0 = ssd->plm_pace_victims;
}

/*
 * Open a victim: below the target as a forced pass takes one, in the
 * band as background GC takes one. False when there is none.
 */
static bool plm_pace_open(struct ssd *ssd)
{
    int nl = ssd->sp.nchs * ssd->sp.luns_per_ch;
    bool force = ssd->lm.free_line_cnt < ssd->plm_lines;
    struct line *victim = ssd->policy->select_victim_line(ssd, force);

    if (!victim) {
        if (!force) {
            ssd->plm_band_mark = ssd->plm_wr_total + ssd->plm_trim_pages + 1;
        }
        return false;
    }
    ssd->plm_pace_band = !force;
    victim = ssd_rain_fit_victim(ssd, victim);
    trace_femu_gc_victim(victim->id, victim->vpc, victim->ipc);
    ftl_note_victim(ssd, victim->id);
    victim->reclaiming = true;
    ssd->pace_line = victim;
    /* a forced pass that takes the victim over scans it from the start */
    ssd->pace_cursor = 0;
    ssd->pace_v0 = victim->vpc;
    ssd->pace_acc = 0;
    memset(ssd->plm_pace_cur, 0, sizeof(*ssd->plm_pace_cur) * nl);
    ssd->plm_pace_c0 = ssd->gc_write_pages;
    if (!ssd->plm_pace_marked) {
        plm_pace_mark(ssd);
    }
    return true;
}

/*
 * The paced victim is empty: erase it. The progress rule is the one of
 * ssd_plm_prep_step(): no line gained after pgs_per_line victims, or
 * after a victim that copied a whole line, is a stall. Lines the host
 * took since the mark count as gained.
 */
static void plm_pace_done(struct ssd *ssd)
{
    struct line *open = ssd->wp.curline;
    uint64_t whole = open ? ssd_line_data_pgs(ssd, open) :
                            ssd->sp.line_data_pgs;
    uint64_t host = (ssd->plm_wr_total - ssd->plm_pace_w0) /
                    MAX(ssd->sp.line_data_pgs, 1);

    pace_done(ssd);
    ssd->plm_prep_victims++;
    ssd->plm_pace_victims++;
    if (ssd->lm.free_line_cnt + (int64_t)host > ssd->plm_pace_f0) {
        plm_pace_mark(ssd);
    } else if (ssd->plm_pace_victims - ssd->plm_pace_v0 >=
               (uint64_t)ssd->sp.pgs_per_line ||
               ssd->gc_write_pages - ssd->plm_pace_c0 >= whole) {
        plm_pace_stall(ssd);
    }
    if (!plm_pace_short(ssd)) {
        ssd->plm_pace_marked = false;
    }
}

/**
 * ssd_plm_pace_due - whether a paced GC step has work
 * @ssd: the FTL of NVM Set 1
 *
 * In NDWIN or the hold, with plm_ndwin_gc_us set and no stall: a victim
 * is open and some LUN may have room now, or plm_pace_short() is true.
 * bb_plm_idle() asks outside the sweep too; the step inside it decides.
 */
bool ssd_plm_pace_due(struct ssd *ssd)
{
    if (!ssd_plm_paced(ssd) || qatomic_read(&ssd->plm_stalled)) {
        return false;
    }
    if (ssd->pace_line) {
        /* no LUN comes within the horizon before plm_pace_wake */
        return ssd_now(ssd) >= ssd->plm_pace_wake;
    }
    return plm_pace_short(ssd);
}

/**
 * ssd_plm_pace_step - one pass of paced GC, inside ftl_in_sweep
 * @ssd: the FTL of NVM Set 1
 *
 * Opens a victim when none is open, then books up to PLM_PACE_COPIES
 * copies under the horizon rule, and erases the victim once it is empty.
 * Read-only media, no victim, a copy with no room, or no progress sets
 * plm_stalled.
 *
 *   visit LUN l (the turn moves on at each visit):
 *     no valid page of the victim on l, or l ends past now + H --> next
 *     destination LUN ends past now + H --------------------------> end
 *     else copy one page --> next
 *   a full turn with no copy, or 64 copies ---------------------> end
 *   no copy, victim open --> no step before the first LUN it waited
 *                            for ends within H (plm_pace_wake)
 */
void ssd_plm_pace_step(struct ssd *ssd)
{
    int nl = ssd->sp.nchs * ssd->sp.luns_per_ch;
    bool failed = false;
    uint64_t wake = UINT64_MAX;
    int booked = 0;
    int idle = 0;
    uint64_t end;
    uint64_t lim;
    int64_t t0;
    bool opened;

    if (ssd->media_ro || ssd->precon_break) {
        plm_pace_stall(ssd);
        return;
    }
    if (!ssd->pace_line) {
        if (!plm_pace_short(ssd)) {
            return;
        }
        if (!plm_pace_open(ssd)) {
            /* only a target with no victim is a stall */
            if (ssd->lm.free_line_cnt < ssd->plm_lines) {
                plm_pace_stall(ssd);
            }
            return;
        }
    }
    t0 = get_clock();
    lim = ssd_now(ssd) + ssd->plm_pace_ns;
    opened = ssd_gc_pass_begin(ssd);
    while (ssd->pace_line->vpc && booked < PLM_PACE_COPIES && idle < nl) {
        int l = ssd->plm_pace_turn;
        struct write_pointer *wp;
        struct ppa src;
        struct ppa dst;

        ssd->plm_pace_turn = (l + 1) % nl;
        if (!plm_pace_next(ssd, l, &src)) {
            idle++;
            continue;
        }
        end = nand_lun_end(get_lun(ssd, &src));
        if (end > lim) {
            wake = MIN(wake, end);
            idle++;
            continue;
        }
        dst = gc_dest_page(ssd, ssd->pace_line->stream_tag, &wp);
        if (!mapped_ppa(&dst)) {
            failed = true;
            break;
        }
        end = nand_lun_end(get_lun(ssd, &dst));
        if (end > lim) {
            wake = MIN(wake, end);
            break;
        }
        if (!gc_relocate(ssd, &src)) {
            failed = true;
            break;
        }
        ssd->plm_pace_cur[l]++;
        booked++;
        idle = 0;
    }
    if (!failed && ssd->pace_line->vpc && plm_pace_empty(ssd)) {
        ftl_err("line %d counts %d valid pages it does not hold\n",
                ssd->pace_line->id, ssd->pace_line->vpc);
        failed = true;
    }
    if (failed) {
        /* the copies made stay; the line goes back as its counts say */
        requeue_line(ssd, pace_release(ssd));
        plm_pace_stall(ssd);
    } else if (!ssd->pace_line->vpc) {
        plm_pace_done(ssd);
        booked++;
    }
    /* the idle FTL thread would else call a step with no copy each pass */
    ssd->plm_pace_wake = 0;
    if (!booked && ssd->pace_line && wake != UINT64_MAX) {
        ssd->plm_pace_wake = wake - ssd->plm_pace_ns;
        ssd->plm_pace_waits++;
    }
    ssd_gc_pass_end(ssd, opened);
    if (booked) {
        ssd->plm_pace_now = lim - ssd->plm_pace_ns;
        ssd_plm_gc_note(ssd, t0);
    }
}

/**
 * ssd_plm_pace_release - give the open paced victim back to the queue
 * @ssd: the FTL, or NULL
 *
 * Its moved pages stay where they went and its valid pages stay mapped,
 * so no page is lost; a later GC takes the line again. Format, a reset,
 * LPE=0 and a change of plm_ndwin_gc_us call it, with the FTL paused.
 */
void ssd_plm_pace_release(struct ssd *ssd)
{
    if (!ssd || !ssd->plm) {
        return;
    }
    if (ssd->pace_line) {
        requeue_line(ssd, pace_release(ssd));
    }
    ssd->plm_pace_marked = false;
    ssd->plm_pace_wake = 0;
}

void ssd_free_lines(struct ssd *ssd)
{
    struct line_mgmt *lm = &ssd->lm;

    ssd->pace_line = NULL;

    femu_mem_release(&ssd->mem, FEMU_MEM_MEDIA,
                     pqueue_bytes(lm->victim_line_pq));
    pqueue_free(lm->victim_line_pq);
    lm->victim_line_pq = NULL;
    if (lm->lines) {
        femu_mem_release(&ssd->mem, FEMU_MEM_MEDIA,
                         sizeof(struct line) * lm->tt_lines);
    }
    g_free(lm->lines);
    lm->lines = NULL;
    lm->tt_lines = 0;
    lm->free_line_cnt = 0;
    lm->full_line_cnt = 0;
}
