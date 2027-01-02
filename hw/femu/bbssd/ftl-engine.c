/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Pure Tier-2 BBSSD and FDP storage model engine (ftl_engine_* / ftl_submit).
 * Executes the deterministic FTL and NAND media timing model with explicit
 * FemuIssue timestamps and zero QEMU frontend or BQL dependencies.
 */

#include "qemu/osdep.h"
#include <glib/gstdio.h>
#ifdef __linux__
#include "../femu-file-lock.h"
#endif
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif
#if defined(CONFIG_LINUX) || defined(FEMU_UNIT_STANDALONE)
#include <sys/mman.h>
#endif
#include "ftl.h"
#include "ftl-internal.h"
#include "ftl-geometry.h"
#include "../femu-plugin-loader.h"
#include "../femu-writes.h"

#define FTL_ENG_CKPT_MAGIC 0x46454d5542424350ULL /* "FEMUBBCP" */
#define FTL_ENG_CKPT_VER   1U
#define FTL_ENG_CKPT_CHECKED 2U

static void *eng_alloc_lazy(uint64_t nmemb, size_t size)
{
    uint64_t bytes;

    if (size && nmemb > SIZE_MAX / size) {
        return NULL;
    }
    bytes = nmemb * size;
    if (bytes < SSD_LAZY_MIN) {
        return calloc((size_t)(bytes ? nmemb : 1), size ? size : 1);
    }
#if defined(CONFIG_LINUX) || defined(FEMU_UNIT_STANDALONE)
    {
        int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
        void *p = mmap(NULL, (size_t)bytes, PROT_READ | PROT_WRITE, flags,
                       -1, 0);

#if UINTPTR_MAX == UINT64_MAX
        if (p == MAP_FAILED && bytes >= (1ULL << 40)) {
            p = mmap((void *)(1ULL << 48), (size_t)bytes,
                     PROT_READ | PROT_WRITE, flags, -1, 0);
        }
#endif
        return p == MAP_FAILED ? NULL : p;
    }
#else
    return calloc((size_t)nmemb, size);
#endif
}

static void eng_free_lazy(void *p, uint64_t nmemb, size_t size)
{
    uint64_t bytes = nmemb * size;

    if (!p) {
        return;
    }
#if defined(CONFIG_LINUX) || defined(FEMU_UNIT_STANDALONE)
    if (bytes >= SSD_LAZY_MIN) {
        munmap(p, (size_t)bytes);
        return;
    }
#endif
    free(p);
}

static uint64_t *eng_ch_avail(void *opaque, uint32_t ch)
{
    struct ssd *ssd = opaque;

    return &ssd->ch[ch].next_ch_avail_time;
}

static uint64_t *eng_lun_avail(void *opaque, const NandLoc *loc)
{
    struct ssd *ssd = opaque;

    return &ssd->ch[loc->ch].lun[loc->lun].next_lun_avail_time;
}

static uint64_t *eng_plane_avail(void *opaque, const NandLoc *loc)
{
    struct ssd *ssd = opaque;

    return &ssd->ch[loc->ch].lun[loc->lun].pl[loc->pl].next_pl_avail_time;
}

static const NandTimelineOps eng_timeline_ops = {
    .ch_avail = eng_ch_avail,
    .lun_avail = eng_lun_avail,
    .plane_avail = eng_plane_avail,
};

static int eng_cmp_pri(pqueue_pri_t next, pqueue_pri_t curr)
{
    return next > curr;
}

static pqueue_pri_t eng_line_get_pri(void *a)
{
    return ((struct line *)a)->vpc;
}

static void eng_line_set_pri(void *a, pqueue_pri_t pri)
{
    ((struct line *)a)->vpc = (int)pri;
}

static pqueue_pri_t eng_line_get_seq(void *a)
{
    return ((struct line *)a)->close_seq;
}

static void eng_line_set_seq(void *a, pqueue_pri_t pri)
{
    ((struct line *)a)->close_seq = pri;
}

static size_t eng_line_get_pos(void *a)
{
    return ((struct line *)a)->pos;
}

static void eng_line_set_pos(void *a, size_t pos)
{
    ((struct line *)a)->pos = pos;
}

static pqueue_pri_t eng_ru_get_pri(void *a)
{
    return ((FemuReclaimUnit *)a)->vpc;
}

static void eng_ru_set_pri(void *a, pqueue_pri_t pri)
{
    ((FemuReclaimUnit *)a)->vpc = (int)pri;
}

static size_t eng_ru_get_pos(void *a)
{
    return (size_t)((FemuReclaimUnit *)a)->pos;
}

static void eng_ru_set_pos(void *a, size_t pos)
{
    ((FemuReclaimUnit *)a)->pos = (int)pos;
}

static uint64_t eng_gc_rand(struct ssd *ssd)
{
    uint64_t x = ssd->gc_rng ? ssd->gc_rng : 0x9e3779b97f4a7c15ULL;

    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    ssd->gc_rng = x;
    return x * 0x2545f4914f6cdd1dULL;
}

void femu_block_config_default(FemuBlockConfig *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->devsz_mb = 64;
    cfg->lba_bytes = 512;
    cfg->secsz = 512;
    cfg->secs_per_pg = 8;
    cfg->pgs_per_blk = 256;
    cfg->blks_per_pl = 256;
    cfg->pls_per_lun = 1;
    cfg->luns_per_ch = 8;
    cfg->nchs = 8;
    cfg->pg_rd_lat = 40000;
    cfg->pg_wr_lat = 200000;
    cfg->blk_er_lat = 2000000;
    cfg->gc_thres_pcent = 75;
    cfg->gc_thres_pcent_high = 95;
    cfg->buffer_size = 0;
    cfg->buffer_thres_pcent = 90;
    cfg->iu_pages = 1;
    cfg->enable_gc_delay = true;
    cfg->gc_erase_order = true;
    cfg->fdp_nrg = 1;
    cfg->fdp_nruhs = 4;
    cfg->fdp_lines_per_ru = 1;
    snprintf(cfg->gc_policy, sizeof(cfg->gc_policy), "greedy");
    snprintf(cfg->mapping_scheme, sizeof(cfg->mapping_scheme), "page");
    cfg->payload_mode = FEMU_PAYLOAD_METADATA_ONLY;
    cfg->dep_mode = FEMU_DEP_OFF;
}

bool femu_block_config_cxl_geometry(FemuBlockConfig *cfg, char **err_out)
{
    char error[256];
    uint32_t blocks;

    if (!cfg || !cfg->devsz_mb || cfg->devsz_mb > (UINT64_MAX >> 20) ||
        cfg->secsz != 512 || cfg->secs_per_pg != 8 ||
        cfg->pls_per_lun != 1 || cfg->lba_bytes != 512) {
        if (err_out) {
            *err_out = strdup("CXL requires 512-byte LBAs, 4 KiB pages "
                              "and one plane per LUN");
        }
        return false;
    }
    blocks = cfg->blks_per_pl;
    if (!ftl_cxl_geometry(cfg->devsz_mb << 20, cfg->nchs, cfg->luns_per_ch,
                          cfg->pgs_per_blk, &blocks, cfg->gc_thres_pcent,
                          cfg->gc_thres_pcent_high, cfg->ch_xfer_lat,
                          true, error, sizeof(error))) {
        if (err_out) {
            *err_out = strdup(error);
        }
        return false;
    }
    cfg->blks_per_pl = blocks;
    return true;
}

static uint64_t eng_media_op(struct ssd *ssd, const struct ppa *ppa,
                             NandMediaOp op, int io_type, uint64_t stime,
                             uint64_t *done_out)
{
    NandLoc loc;
    NandOpCompletion c;

    memset(&loc, 0, sizeof(loc));
    loc.ch = ppa->g.ch;
    loc.lun = ppa->g.lun;
    loc.pl = ppa->g.pl;
    loc.blk = ppa->g.blk;
    loc.pg = ppa->g.pg;
    loc.origin = io_type == USER_IO ? NAND_ORIGIN_HOST :
                 io_type == GC_IO   ? NAND_ORIGIN_GC : NAND_ORIGIN_OTHER;

    ssd->media_ops[op]++;
    ssd->media_plane_ops[op]++;
    if (ssd->wc_on) {
        NandOpCause w;
        int cat;

        memset(&ssd->wc_last, 0, sizeof(ssd->wc_last));
        c = nand_media_op_cause(&ssd->media, &loc, op, stime, &w);
        if (w.wait_ns) {
            if (NAND_BY_OP(w.by) == NAND_MEDIA_ERASE) {
                cat = FEMU_WAIT_ERASE;
            } else if (NAND_BY_ORIGIN(w.by) == NAND_ORIGIN_GC) {
                cat = FEMU_WAIT_GC;
            } else if (NAND_BY_ORIGIN(w.by) == NAND_ORIGIN_HOST) {
                cat = NAND_BY_OP(w.by) == NAND_MEDIA_PROGRAM ?
                      FEMU_WAIT_HOST_PROG : FEMU_WAIT_HOST_READ;
            } else {
                cat = FEMU_WAIT_OTHER;
            }
            ssd->wc_last.ns[cat] += w.wait_ns;
        }
        ssd->wc_last.ns[FEMU_WAIT_ECC] += w.ecc_ns;
    } else {
        c = nand_media_op(&ssd->media, &loc, op, stime);
    }
    if (done_out) {
        *done_out = c.done_ns;
    }
    return c.latency_ns;
}

static struct ppa eng_map_get(struct ssd *ssd, uint64_t lpn)
{
    return (struct ppa) { .ppa = ~ssd->maptbl[lpn].ppa };
}

static void eng_map_set(struct ssd *ssd, uint64_t lpn, struct ppa ppa)
{
    ssd->maptbl[lpn].ppa = ~ppa.ppa;
}

static uint64_t eng_rmap_get(struct ssd *ssd, uint64_t pgidx)
{
    return ~ssd->rmap[pgidx];
}

static void eng_rmap_set(struct ssd *ssd, uint64_t pgidx, uint64_t lpn)
{
    ssd->rmap[pgidx] = ~lpn;
}

static struct line *eng_line_of(struct ssd *ssd, const struct ppa *ppa)
{
    if (ssd->fdp_enabled && ssd->nrg > 1) {
        int die = ppa->g.ch * ssd->sp.luns_per_ch + ppa->g.lun;
        int g = die / ssd->rg_dies;

        return &ssd->rg_lines[g * ssd->sp.blks_per_pl + ppa->g.blk];
    }
    return &ssd->lm.lines[ppa->g.blk];
}

static void eng_mark_page_valid(struct ssd *ssd, const struct ppa *ppa)
{
    struct nand_block *blk = &ssd->ch[ppa->g.ch].lun[ppa->g.lun]
                                 .pl[ppa->g.pl].blk[ppa->g.blk];
    struct line *line = eng_line_of(ssd, ppa);

    blk->pg[ppa->g.pg].status = PG_VALID;
    blk->vpc++;
    if (blk->wp <= (int)ppa->g.pg) {
        blk->wp = (int)ppa->g.pg + 1;
    }
    line->vpc++;
    if (line->my_ru) {
        line->my_ru->vpc++;
    }
}

static void eng_mark_page_invalid(struct ssd *ssd, const struct ppa *ppa)
{
    struct ssdparams *spp = &ssd->sp;
    struct nand_block *blk = &ssd->ch[ppa->g.ch].lun[ppa->g.lun]
                                 .pl[ppa->g.pl].blk[ppa->g.blk];
    struct line *line = eng_line_of(ssd, ppa);
    bool was_full_line = (line != ssd->wp.curline &&
                          line->vpc == spp->pgs_per_line);

    if (blk->pg[ppa->g.pg].status != PG_VALID) {
        return;
    }
    blk->pg[ppa->g.pg].status = PG_INVALID;
    blk->ipc++;
    blk->vpc--;
    line->ipc++;

    if (ssd->fdp_enabled && line->my_ru) {
        FemuReclaimUnit *ru = line->my_ru;
        FemuRuHandle *ruh = ru->ruh;
        struct ru_mgmt *rm = ssd->rg[ru->rgidx].ru_mgmt;
        bool open_ru = ruh && (ruh->rus[ru->rgidx] == ru ||
                               ruh->gc_rus[ru->rgidx] == ru);
        bool was_full_ru = (!open_ru && ru->vpc == ru->npages);

        line->vpc--;
        ru->ipc++;
        ru->vpc--;
        if (ru->pos > 0) {
            pqueue_key_decreased(rm->victim_ru_pq, ru->pos, ru->vpc);
        } else if (was_full_ru) {
            QTAILQ_REMOVE(&rm->full_ru_list, ru, entry);
            pqueue_insert(rm->victim_ru_pq, ru);
        }
        return;
    }

    line->vpc--;
    if (line->pos > 0 && !(ssd->policy && ssd->policy->by_close_order)) {
        pqueue_key_decreased(ssd->lm.victim_line_pq, line->pos, line->vpc);
    }
    if (was_full_line) {
        QTAILQ_REMOVE(&ssd->lm.full_line_list, line, entry);
        ssd->lm.full_line_cnt--;
        pqueue_insert(ssd->lm.victim_line_pq, line);
    }
}

static void eng_erase_block_state(struct ssd *ssd, int ch, int lun, int blk_id)
{
    struct ssdparams *spp = &ssd->sp;

    for (int pl = 0; pl < spp->pls_per_lun; pl++) {
        struct nand_block *blk = &ssd->ch[ch].lun[lun].pl[pl].blk[blk_id];

        for (int pg = 0; pg < spp->pgs_per_blk; pg++) {
            blk->pg[pg].status = PG_FREE;
        }
        blk->ipc = 0;
        blk->vpc = 0;
        blk->wp = 0;
        blk->erase_cnt++;
        ssd->total_erases++;
    }
}

static struct line *eng_take_free_line(struct ssd *ssd)
{
    struct line_mgmt *lm = &ssd->lm;
    struct line *line = QTAILQ_FIRST(&lm->free_line_list);

    if (!line) {
        return NULL;
    }
    QTAILQ_REMOVE(&lm->free_line_list, line, entry);
    lm->free_line_cnt--;
    return line;
}

static struct ppa eng_cur_ppa(const struct write_pointer *wpp)
{
    struct ppa ppa;

    ppa.ppa = 0;
    ppa.g.ch = wpp->ch;
    ppa.g.lun = wpp->lun;
    ppa.g.pl = wpp->pl;
    ppa.g.blk = wpp->blk;
    ppa.g.pg = wpp->pg;
    return ppa;
}

static void eng_advance_wp(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    struct write_pointer *wpp = &ssd->wp;
    struct line_mgmt *lm = &ssd->lm;

    if (!ssd_wp_step_raw(spp, wpp, spp->pgs_per_blk)) {
        return;
    }
    wpp->curline->close_time = ssd->model_now_ns;
    wpp->curline->close_seq = lm->next_close_seq++;
    if (wpp->curline->vpc == spp->pgs_per_line) {
        QTAILQ_INSERT_TAIL(&lm->full_line_list, wpp->curline, entry);
        lm->full_line_cnt++;
    } else {
        pqueue_insert(lm->victim_line_pq, wpp->curline);
    }
    wpp->curline = eng_take_free_line(ssd);
    if (wpp->curline) {
        ssd_wp_reset(wpp, wpp->curline);
    }
}

static uint64_t eng_fw_book(struct ssd *ssd, uint64_t stime, uint32_t cost_ns)
{
    uint32_t ncores = ssd->eng_fw_cores;
    uint32_t best = 0;
    uint64_t avail;

    if (!ncores || !cost_ns) {
        return stime;
    }
    avail = ssd->eng_fw_avail_ns[0];
    for (uint32_t c = 1; c < ncores; c++) {
        if (ssd->eng_fw_avail_ns[c] < avail) {
            avail = ssd->eng_fw_avail_ns[c];
            best = c;
        }
    }
    if (avail > stime) {
        stime = avail;
    }
    ssd->eng_fw_avail_ns[best] = stime + cost_ns;
    return ssd->eng_fw_avail_ns[best];
}

static uint64_t eng_dram_book(struct ssd *ssd, uint64_t addr, uint64_t bytes,
                              uint64_t stime)
{
    if (!ssd->eng_dram.nbanks && !ssd->eng_dram.mbps) {
        return stime;
    }
    return femu_dram_access(&ssd->eng_dram, addr, bytes, stime);
}

static void eng_compute_physical_digest(struct ssd *ssd,
                                        const FemuBlockConfig *c)
{
    g_autoptr(GChecksum) sum = g_checksum_new(G_CHECKSUM_SHA256);
    uint64_t extra[] = {
        GUINT64_TO_LE(c->fdp_runs), GUINT64_TO_LE(c->fdp_nru)
    };

    g_checksum_update(sum, ssd->engine_config_sha256,
                      sizeof(ssd->engine_config_sha256));
    g_checksum_update(sum, (const guchar *)extra, sizeof(extra));
    g_strlcpy(ssd->eng_physical_digest, g_checksum_get_string(sum),
              sizeof(ssd->eng_physical_digest));
}

static struct line *eng_select_victim_line(struct ssd *ssd, bool force)
{
    pqueue_t *pq = ssd->lm.victim_line_pq;
    struct line *best = NULL;

    if (!pq || pqueue_size(pq) == 0) {
        return NULL;
    }
    if (unlikely(ssd->policy_plugin != NULL) &&
        ssd->policy_plugin->desc->select_victim) {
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
                    .pgs_per_line = ssd->sp.pgs_per_line,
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
                                             ssd->model_now_ns, force);
        }
        if (pick >= 0 && (size_t)pick < cnt) {
            best = ptrs[pick];
            pqueue_remove(pq, best);
            return best;
        }
    }
    if (!strcmp(ssd->policy->name, "random")) {
        best = pqueue_randpop(pq, eng_gc_rand(ssd));
        if (best && !force && !ssd_bg_line_ok(ssd, best)) {
            pqueue_insert(pq, best);
            return NULL;
        }
        return best;
    }
    if (!strcmp(ssd->policy->name, "cost-benefit")) {
        uint64_t now = ssd->model_now_ns;
        __uint128_t best_score = 0;

        for (size_t i = 1; i < pq->size; i++) {
            struct line *ln = pq->d[i];
            uint64_t age = now > ln->close_time ? now - ln->close_time : 0;
            __uint128_t score = (__uint128_t)age * ln->ipc;

            if (!force && !ssd_bg_line_ok(ssd, ln)) {
                continue;
            }
            if (ln->vpc && best &&
                score * best->vpc <= best_score * ln->vpc) {
                continue;
            }
            best = ln;
            best_score = score;
        }
        if (best) {
            pqueue_remove(pq, best);
        }
        return best;
    }
    if (!strcmp(ssd->policy->name, "d-choice")) {
        size_t n = pq->size > 1 ? pq->size - 1 : 0;

        for (int s = 0; s < 4 && n > 0; s++) {
            struct line *ln = pq->d[1 + eng_gc_rand(ssd) % n];

            if (!best || ln->vpc < best->vpc) {
                best = ln;
            }
        }
        if (!best || (!force && !ssd_bg_line_ok(ssd, best))) {
            return NULL;
        }
        pqueue_remove(pq, best);
        return best;
    }
    best = pqueue_peek(pq);
    if (!best || (!force && !ssd_bg_line_ok(ssd, best))) {
        return NULL;
    }
    pqueue_pop(pq);
    return best;
}

static int eng_do_gc_line(struct ssd *ssd, bool force)
{
    struct ssdparams *spp = &ssd->sp;
    struct line *victim = eng_select_victim_line(ssd, force);
    uint64_t pass_ns = ssd->gc_pass_ns ? ssd->gc_pass_ns : ssd->model_now_ns;
    uint64_t copy_end = pass_ns;

    if (!victim) {
        return -1;
    }
    /*
     * A single free line can hold any victim. With no reserve, only
     * unused pages in the active line can accept relocations.
     */
    if (victim->vpc && (!ssd->wp.curline ||
        (!ssd->lm.free_line_cnt &&
         victim->vpc > spp->pgs_per_line - ssd->wp.curline->vpc -
                       ssd->wp.curline->ipc))) {
        pqueue_insert(ssd->lm.victim_line_pq, victim);
        return -1;
    }
    ftl_note_victim(ssd, (uint64_t)victim->id);

    for (int ch = 0; ch < spp->nchs && victim->vpc > 0; ch++) {
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                struct nand_block *blk =
                    &ssd->ch[ch].lun[lun].pl[pl].blk[victim->id];

                for (int pg = 0; pg < spp->pgs_per_blk; pg++) {
                    struct ppa old_ppa;
                    struct ppa new_ppa;
                    uint64_t pgidx;
                    uint64_t lpn;
                    uint64_t rd_done = pass_ns;
                    uint64_t wr_done = pass_ns;

                    if (blk->pg[pg].status != PG_VALID) {
                        continue;
                    }
                    old_ppa.ppa = 0;
                    old_ppa.g.ch = ch;
                    old_ppa.g.lun = lun;
                    old_ppa.g.pl = pl;
                    old_ppa.g.blk = victim->id;
                    old_ppa.g.pg = pg;
                    pgidx = ppa2pgidx(ssd, &old_ppa);
                    lpn = eng_rmap_get(ssd, pgidx);

                    if (spp->enable_gc_delay) {
                        eng_media_op(ssd, &old_ppa, NAND_MEDIA_READ, GC_IO,
                                     pass_ns, &rd_done);
                    }
                    if (!ssd->wp.curline) {
                        pqueue_insert(ssd->lm.victim_line_pq, victim);
                        return -1;
                    }
                    new_ppa = eng_cur_ppa(&ssd->wp);
                    eng_mark_page_invalid(ssd, &old_ppa);
                    eng_rmap_set(ssd, pgidx, INVALID_LPN);
                    eng_map_set(ssd, lpn, new_ppa);
                    eng_rmap_set(ssd, ppa2pgidx(ssd, &new_ppa), lpn);
                    eng_mark_page_valid(ssd, &new_ppa);
                    eng_advance_wp(ssd);

                    if (spp->enable_gc_delay) {
                        uint64_t pstart = spp->gc_erase_order ? rd_done :
                                                                pass_ns;

                        eng_media_op(ssd, &new_ppa, NAND_MEDIA_PROGRAM, GC_IO,
                                     pstart, &wr_done);
                        if (wr_done > copy_end) {
                            copy_end = wr_done;
                        }
                    }
                    ssd->gc_write_pages++;
                }
            }
        }
    }

    for (int ch = 0; ch < spp->nchs; ch++) {
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            struct ppa eppa;

            eppa.ppa = 0;
            eppa.g.ch = ch;
            eppa.g.lun = lun;
            eppa.g.blk = victim->id;
            eng_erase_block_state(ssd, ch, lun, victim->id);
            if (spp->enable_gc_delay) {
                uint64_t estart = spp->gc_erase_order ? copy_end : pass_ns;

                eng_media_op(ssd, &eppa, NAND_MEDIA_ERASE, GC_IO, estart,
                             NULL);
            }
        }
    }
    victim->ipc = 0;
    victim->vpc = 0;
    victim->pos = 0;
    if (!ssd->wp.curline) {
        /* A relocation may have consumed the final writable page. */
        ssd_wp_reset(&ssd->wp, victim);
    } else {
        QTAILQ_INSERT_TAIL(&ssd->lm.free_line_list, victim, entry);
        ssd->lm.free_line_cnt++;
    }
    return 0;
}

static FemuReclaimUnit *eng_fdp_take_ru(struct ssd *ssd, uint16_t rgid,
                                        FemuRuHandle *ruh)
{
    struct ru_mgmt *rm = ssd->rg[rgid].ru_mgmt;
    FemuReclaimUnit *ru = QTAILQ_FIRST(&rm->free_ru_list);

    if (!ru) {
        return NULL;
    }
    QTAILQ_REMOVE(&rm->free_ru_list, ru, entry);
    rm->free_ru_cnt--;
    ru->ruh = ruh;
    ru->write_line = 0;
    ru->prog_bytes = 0;
    ssd_wp_reset(ru->ssd_wptr, ru->lines[0]);
    return ru;
}

static struct ppa eng_fdp_cur_ppa(struct ssd *ssd, uint16_t rgid,
                                  uint16_t ruhid, bool for_gc)
{
    FemuRuHandle *ruh = &ssd->ruhs[ruhid];
    FemuReclaimUnit **slot = for_gc ? &ruh->gc_rus[rgid] : &ruh->rus[rgid];
    FemuReclaimUnit *ru = *slot;
    struct ppa ppa;

    if (!ru) {
        ru = eng_fdp_take_ru(ssd, rgid, ruh);
        *slot = ru;
        if (!ru) {
            ppa.ppa = INVALID_PPA;
            return ppa;
        }
    }
    return eng_cur_ppa(ru->ssd_wptr);
}

static void eng_fdp_advance_wp(struct ssd *ssd, uint16_t rgid,
                               uint16_t ruhid, bool for_gc)
{
    struct ssdparams *spp = &ssd->sp;
    FemuRuHandle *ruh = &ssd->ruhs[ruhid];
    FemuReclaimUnit **slot = for_gc ? &ruh->gc_rus[rgid] : &ruh->rus[rgid];
    FemuReclaimUnit *ru = *slot;

    if (!ru) {
        return;
    }
    if (ssd_wp_step_raw(spp, ru->ssd_wptr, spp->pgs_per_blk)) {
        ru->write_line++;
        if (ru->write_line < ru->n_lines) {
            ssd_wp_reset(ru->ssd_wptr, ru->lines[ru->write_line]);
        } else {
            struct ru_mgmt *rm = ssd->rg[rgid].ru_mgmt;

            ru->close_seq = ++ssd->ru_close_seq;
            if (ru->vpc == ru->npages) {
                QTAILQ_INSERT_TAIL(&rm->full_ru_list, ru, entry);
            } else {
                pqueue_insert(rm->victim_ru_pq, ru);
            }
            *slot = eng_fdp_take_ru(ssd, rgid, ruh);
        }
    }
}

static int eng_do_gc_fdp(struct ssd *ssd, uint16_t rgid, bool force)
{
    struct ssdparams *spp = &ssd->sp;
    FemuReclaimGroup *rg = &ssd->rg[rgid];
    struct ru_mgmt *rm = rg->ru_mgmt;
    FemuReclaimUnit *victim = pqueue_peek(rm->victim_ru_pq);
    uint64_t pass_ns = ssd->gc_pass_ns ? ssd->gc_pass_ns : ssd->model_now_ns;
    uint64_t copy_end = pass_ns;
    uint16_t dst_ruhid;

    if (!victim) {
        return -1;
    }
    if (!force && !ssd_bg_share_ok(ssd, victim->ipc, victim->npages)) {
        return -1;
    }
    dst_ruhid = victim->ruh ? victim->ruh->ruhid : (uint16_t)(ssd->nruhs - 1);
    if (victim->vpc && !rm->free_ru_cnt) {
        FemuReclaimUnit *dst = ssd->ruhs[dst_ruhid].gc_rus[rgid];

        if (!dst || victim->vpc > dst->npages - dst->vpc - dst->ipc) {
            return -1;
        }
    }
    pqueue_pop(rm->victim_ru_pq);
    ftl_note_victim(ssd, (uint64_t)victim->rgidx << 16 | victim->ruidx);

    for (int li = 0; li < victim->n_lines && victim->vpc > 0; li++) {
        int blk_id = victim->lines[li]->id;

        for (int ch = rg->ch0; ch < rg->ch0 + rg->nch; ch++) {
            for (int lun = rg->lun0; lun < rg->lun0 + rg->nlun; lun++) {
                for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                    struct nand_block *blk =
                        &ssd->ch[ch].lun[lun].pl[pl].blk[blk_id];

                    for (int pg = 0; pg < spp->pgs_per_blk; pg++) {
                        struct ppa old_ppa;
                        struct ppa new_ppa;
                        uint64_t pgidx;
                        uint64_t lpn;
                        uint64_t rd_done = pass_ns;
                        uint64_t wr_done = pass_ns;

                        if (blk->pg[pg].status != PG_VALID) {
                            continue;
                        }
                        old_ppa.ppa = 0;
                        old_ppa.g.ch = ch;
                        old_ppa.g.lun = lun;
                        old_ppa.g.pl = pl;
                        old_ppa.g.blk = blk_id;
                        old_ppa.g.pg = pg;
                        pgidx = ppa2pgidx(ssd, &old_ppa);
                        lpn = eng_rmap_get(ssd, pgidx);

                        if (spp->enable_gc_delay) {
                            eng_media_op(ssd, &old_ppa, NAND_MEDIA_READ,
                                         GC_IO, pass_ns, &rd_done);
                        }
                        new_ppa = eng_fdp_cur_ppa(ssd, rgid, dst_ruhid, true);
                        if (!mapped_ppa(&new_ppa)) {
                            pqueue_insert(rm->victim_ru_pq, victim);
                            return -1;
                        }
                        eng_mark_page_invalid(ssd, &old_ppa);
                        eng_rmap_set(ssd, pgidx, INVALID_LPN);
                        eng_map_set(ssd, lpn, new_ppa);
                        eng_rmap_set(ssd, ppa2pgidx(ssd, &new_ppa), lpn);
                        eng_mark_page_valid(ssd, &new_ppa);
                        eng_fdp_advance_wp(ssd, rgid, dst_ruhid, true);

                        if (spp->enable_gc_delay) {
                            uint64_t ps = spp->gc_erase_order ? rd_done :
                                                                pass_ns;

                            eng_media_op(ssd, &new_ppa, NAND_MEDIA_PROGRAM,
                                         GC_IO, ps, &wr_done);
                            if (wr_done > copy_end) {
                                copy_end = wr_done;
                            }
                        }
                        ssd->gc_write_pages++;
                    }
                }
            }
        }
    }

    for (int li = 0; li < victim->n_lines; li++) {
        int blk_id = victim->lines[li]->id;

        for (int ch = rg->ch0; ch < rg->ch0 + rg->nch; ch++) {
            for (int lun = rg->lun0; lun < rg->lun0 + rg->nlun; lun++) {
                struct ppa eppa;

                eppa.ppa = 0;
                eppa.g.ch = ch;
                eppa.g.lun = lun;
                eppa.g.blk = blk_id;
                eng_erase_block_state(ssd, ch, lun, blk_id);
                if (spp->enable_gc_delay) {
                    uint64_t es = spp->gc_erase_order ? copy_end : pass_ns;

                    eng_media_op(ssd, &eppa, NAND_MEDIA_ERASE, GC_IO, es,
                                 NULL);
                }
            }
        }
        victim->lines[li]->ipc = 0;
        victim->lines[li]->vpc = 0;
    }
    victim->ipc = 0;
    victim->vpc = 0;
    victim->pos = 0;
    QTAILQ_INSERT_TAIL(&rm->free_ru_list, victim, entry);
    rm->free_ru_cnt++;
    return 0;
}

static void eng_fdp_collect(struct ssd *ssd, uint16_t rgid, uint64_t stime)
{
    uint64_t limit = (uint64_t)ssd->nrg *
                     (ssd->rg[rgid].ru_mgmt->tt_rus + 1);

    while (limit-- && fdp_rg_short(ssd, rgid)) {
        ssd->gc_pass_ns = stime;
        if (eng_do_gc_fdp(ssd, rgid, true) != 0) {
            break;
        }
    }
    ssd->gc_pass_ns = 0;
}

static uint64_t eng_program_one_lpn(struct ssd *ssd, uint64_t lpn,
                                    uint16_t rgid, uint16_t ruhid,
                                    uint64_t stime, bool *ok)
{
    struct ppa old_ppa;
    struct ppa new_ppa;
    uint64_t map_lat = (uint64_t)ssd->sp.l2p_dram_ns;
    uint64_t prog_lat;

    if (ssd->fdp_enabled) {
        eng_fdp_collect(ssd, rgid, stime);
    } else {
        int guard = 0;

        while (should_gc_high(ssd)) {
            ssd->gc_pass_ns = stime;
            if (eng_do_gc_line(ssd, true) != 0) {
                ssd->gc_pass_ns = 0;
                break;
            }
            ssd->gc_pass_ns = 0;
            if (++guard > ssd->lm.tt_lines + 2) {
                break;
            }
        }
    }

    if (ssd->fdp_enabled) {
        new_ppa = eng_fdp_cur_ppa(ssd, rgid, ruhid, false);
    } else {
        if (!ssd->wp.curline) {
            *ok = false;
            return 0;
        }
        new_ppa = eng_cur_ppa(&ssd->wp);
    }
    if (!mapped_ppa(&new_ppa)) {
        *ok = false;
        return 0;
    }

    /*
     * Forced GC may have moved this LPN or reused its old block.
     * Retire only the current mapping, after securing a destination.
     */
    old_ppa = eng_map_get(ssd, lpn);
    if (mapped_ppa(&old_ppa)) {
        eng_mark_page_invalid(ssd, &old_ppa);
        eng_rmap_set(ssd, ppa2pgidx(ssd, &old_ppa), INVALID_LPN);
    }

    eng_map_set(ssd, lpn, new_ppa);
    eng_rmap_set(ssd, ppa2pgidx(ssd, &new_ppa), lpn);
    eng_mark_page_valid(ssd, &new_ppa);
    if (ssd->fdp_enabled) {
        eng_fdp_advance_wp(ssd, rgid, ruhid, false);
    } else {
        eng_advance_wp(ssd);
    }
    ssd->nand_write_pages++;
    ssd->bus_write_pages++;
    if (unlikely(ssd->sp.prog_oneshot)) {
        uint64_t ldone = stime;
        uint32_t wl = ssd->eng_oneshot_wl_pages ?
                      ssd->eng_oneshot_wl_pages : 3U;

        if (ssd->sp.prog_mode == FEMU_PROG_ONESHOT_LATCH) {
            uint64_t latch_ns = ssd->sp.oneshot_latch_ns ?
                                ssd->sp.oneshot_latch_ns : 15000ULL;

            if (ssd->eng_oneshot_last_latch_ns > ldone) {
                ldone = ssd->eng_oneshot_last_latch_ns;
            }
            ldone += latch_ns;
        } else {
            ldone = eng_dram_book(ssd, FEMU_DRAM_TAG_STAGE |
                                  (lpn * ssd->sp.pg_bytes),
                                  ssd->sp.pg_bytes, stime);
        }
        /*
         * Buffered DRAM accesses to different banks can finish out of
         * order. The program must wait for every page in this group.
         */
        ldone = MAX(ldone, ssd->eng_oneshot_last_latch_ns);
        ssd->eng_oneshot_last_latch_ns = ldone;
        ssd->eng_oneshot_last_ppa = new_ppa;
        ssd->eng_oneshot_lpns[ssd->eng_oneshot_pending++] = lpn;
        if (ssd->eng_oneshot_pending >= wl) {
            uint64_t pdone = ldone;

            ssd->eng_oneshot_pending = 0;
            ssd->oneshot_groups++;
            eng_media_op(ssd, &new_ppa, NAND_MEDIA_PROGRAM, USER_IO,
                         ldone, &pdone);
            prog_lat = pdone > stime ? pdone - stime : 0;
        } else {
            prog_lat = ldone > stime ? ldone - stime : 0;
        }
    } else {
        prog_lat = eng_media_op(ssd, &new_ppa, NAND_MEDIA_PROGRAM, USER_IO,
                                stime, NULL);
    }
    prog_lat = MAX(prog_lat, map_lat);
    ssd->eng_write_done_ns = MAX(ssd->eng_write_done_ns, stime + prog_lat);
    *ok = true;
    return prog_lat;
}

/*
 * Seal a partial group on the last staged page's media resource. The
 * write pointer may already name a different die, line or reclaim unit.
 */
static uint64_t eng_seal_oneshot(struct ssd *ssd, uint64_t earliest)
{
    uint64_t start, done;

    if (!ssd->eng_oneshot_pending) {
        return earliest;
    }
    start = MAX(earliest, ssd->eng_oneshot_last_latch_ns);
    done = start;
    eng_media_op(ssd, &ssd->eng_oneshot_last_ppa, NAND_MEDIA_PROGRAM,
                 USER_IO, start, &done);
    ssd->eng_oneshot_pending = 0;
    ssd->oneshot_seals++;
    done = MAX(done, start);
    ssd->eng_write_done_ns = MAX(ssd->eng_write_done_ns, done);
    return done;
}

static struct buffer_entry *eng_wb_find(struct ssd *ssd, uint64_t lpn)
{
    return ssd->write_buffer_cnt ?
           g_hash_table_lookup(ssd->eng_wb_index, &lpn) : NULL;
}

static uint64_t eng_wb_destage(struct ssd *ssd, int budget, uint64_t stime)
{
    uint64_t maxlat = 0;
    int moved = 0;

    while (!QTAILQ_EMPTY(&ssd->write_buffer) &&
           (budget <= 0 || moved < budget)) {
        struct buffer_entry *e = QTAILQ_FIRST(&ssd->write_buffer);
        uint64_t eff_stime = MAX(stime, e->data_ready_ns);
        bool ok = false;
        uint64_t lat;

        lat = eng_program_one_lpn(ssd, e->lpn, e->rgid, e->ruhid, eff_stime,
                                  &ok);
        if (!ok) {
            break;
        }
        if (eff_stime + lat > stime + maxlat) {
            maxlat = (eff_stime + lat) - stime;
        }
        g_hash_table_remove(ssd->eng_wb_index, &e->lpn);
        QTAILQ_REMOVE(&ssd->write_buffer, e, b_entry);
        ssd->write_buffer_cnt--;
        free(e->undo);
        free(e);
        moved++;
    }
    if (moved) {
        /*
         * The batch releases its slots together. A new arrival may still
         * precede the end of a drain booked by a previous command.
         */
        ssd->eng_wb_release_ns = MAX(ssd->eng_wb_release_ns, stime + maxlat);
    }
    return maxlat;
}

static void eng_run_bg_gc(struct ssd *ssd)
{
    if (ssd->fdp_enabled) {
        for (uint16_t g = 0; g < (uint16_t)ssd->nrg; g++) {
            if (ssd->rg[g].ru_mgmt->free_ru_cnt <=
                ssd->rg[g].ru_mgmt->gc_thres_rus) {
                ssd->gc_pass_ns = ssd->model_now_ns;
                eng_do_gc_fdp(ssd, g, false);
                ssd->gc_pass_ns = 0;
            }
        }
    } else if (should_gc(ssd)) {
        ssd->gc_pass_ns = ssd->model_now_ns;
        eng_do_gc_line(ssd, false);
        ssd->gc_pass_ns = 0;
    }
}

static bool eng_init_fdp(struct ssd *ssd, const FemuBlockConfig *cfg)
{
    struct ssdparams *spp = &ssd->sp;
    uint16_t nrg = cfg->fdp_nrg ? cfg->fdp_nrg : 1;
    uint16_t nruhs = cfg->fdp_nruhs ? cfg->fdp_nruhs : 4;
    int lpr = cfg->fdp_lines_per_ru > 0 ? cfg->fdp_lines_per_ru : 1;
    int dies = spp->nchs * spp->luns_per_ch;
    unsigned rgif = femu_fdp_rgif(nrg);
    int tt_nru;

    if (cfg->fdp_runs) {
        lpr = femu_fdp_unit_lines(cfg->fdp_runs, nrg, spp->blks_per_pl,
                                  spp->nchs, spp->luns_per_ch,
                                  spp->pls_per_lun, spp->pgs_per_blk,
                                  spp->secs_per_pg, spp->secsz);
    }
    tt_nru = spp->blks_per_pl / lpr;
    if (cfg->fdp_nru && cfg->fdp_nru < (uint32_t)tt_nru) {
        tt_nru = cfg->fdp_nru;
    }
    if (cfg->fdp_nru > 65536 || tt_nru > 65536 ||
        (cfg->fdp_runs && cfg->fdp_runs < cfg->lba_bytes) ||
        rgif >= 16 || nruhs > (1U << (16 - rgif)) ||
        !femu_fdp_groups_fit(spp->nchs, spp->luns_per_ch, nrg) ||
        cfg->fdp_lines_per_ru < 0 || tt_nru < nruhs ||
        (uint64_t)lpr * (dies / nrg) * spp->pls_per_lun *
        spp->pgs_per_blk > INT_MAX) {
        return false;
    }
    ssd->fdp_enabled = true;
    ssd->nrg = nrg;
    ssd->eng_rgif = rgif;
    ssd->nruhs = nruhs;
    ssd->rg_dies = dies / nrg;
    spp->lines_per_ru = lpr;

    if (nrg > 1) {
        ssd->rg_lines = calloc((size_t)nrg * spp->blks_per_pl,
                               sizeof(struct line));
        if (!ssd->rg_lines) {
            return false;
        }
    }
    ssd->rg = calloc(nrg, sizeof(FemuReclaimGroup));
    ssd->ruhs = calloc(nruhs, sizeof(FemuRuHandle));
    if (!ssd->rg || !ssd->ruhs) {
        return false;
    }

    for (uint16_t g = 0; g < nrg; g++) {
        FemuReclaimGroup *rg = &ssd->rg[g];
        struct ru_mgmt *rm = calloc(1, sizeof(*rm));

        if (!rm) {
            return false;
        }
        rg->rgidx = g;
        rg->ru_mgmt = rm;
        rg->tt_nru = tt_nru;
        femu_fdp_rg_window(spp, nrg, g, rg);
        QTAILQ_INIT(&rm->free_ru_list);
        QTAILQ_INIT(&rm->full_ru_list);
        rm->tt_rus = (uint64_t)tt_nru;
        rm->free_ru_cnt = 0;
        rm->gc_thres_pcent = spp->gc_thres_pcent;
        rm->gc_thres_pcent_high = spp->gc_thres_pcent_high;
        rm->gc_thres_rus = (uint64_t)((1.0 - spp->gc_thres_pcent) * tt_nru);
        /* Small pools can round both thresholds to the same count. */
        rm->gc_thres_rus_high =
            femu_fdp_forced_units(cfg->gc_thres_pcent_high, tt_nru);
        rm->victim_ru_pq = pqueue_init((size_t)tt_nru + 1, eng_cmp_pri,
                                       eng_ru_get_pri, eng_ru_set_pri,
                                       eng_ru_get_pos, eng_ru_set_pos);
        rg->rus = calloc((size_t)tt_nru, sizeof(FemuReclaimUnit));
        if (!rm->victim_ru_pq || !rg->rus) {
            return false;
        }
        for (int r = 0; r < tt_nru; r++) {
            FemuReclaimUnit *ru = &rg->rus[r];

            ru->ruidx = r;
            ru->rgidx = g;
            ru->n_lines = lpr;
            ru->blk_pgs = spp->pgs_per_blk;
            ru->npages = lpr * ssd->rg_dies * spp->pls_per_lun *
                         spp->pgs_per_blk;
            ru->lines = calloc((size_t)lpr, sizeof(struct line *));
            ru->ssd_wptr = calloc(1, sizeof(struct write_pointer));
            if (!ru->lines || !ru->ssd_wptr) {
                return false;
            }
            ru->ssd_wptr->ch0 = rg->ch0;
            ru->ssd_wptr->nch = rg->nch;
            ru->ssd_wptr->lun0 = rg->lun0;
            ru->ssd_wptr->nlun = rg->nlun;
            for (int li = 0; li < lpr; li++) {
                int bid = r * lpr + li;
                struct line *ln = nrg > 1 ?
                    &ssd->rg_lines[g * spp->blks_per_pl + bid] :
                    &ssd->lm.lines[bid];

                ln->id = bid;
                ln->rg = g;
                ln->my_ru = ru;
                ru->lines[li] = ln;
            }
            QTAILQ_INSERT_TAIL(&rm->free_ru_list, ru, entry);
            rm->free_ru_cnt++;
        }
    }

    for (uint16_t h = 0; h < nruhs; h++) {
        ssd->ruhs[h].ruhid = h;
        ssd->ruhs[h].ruh_type = 2; /* NVME_RUHT_PERSISTENTLY_ISOLATED */
        ssd->ruhs[h].rus = calloc(nrg, sizeof(FemuReclaimUnit *));
        ssd->ruhs[h].gc_rus = calloc(nrg, sizeof(FemuReclaimUnit *));
        if (!ssd->ruhs[h].rus || !ssd->ruhs[h].gc_rus) {
            return false;
        }
        for (uint16_t g = 0; g < nrg; g++) {
            ssd->ruhs[h].rus[g] = eng_fdp_take_ru(ssd, g, &ssd->ruhs[h]);
            if (!ssd->ruhs[h].rus[g]) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Hash explicit configuration values, never struct padding or addresses.
 * String lengths distinguish missing plugin options from empty strings.
 */
static void eng_hash_value(GChecksum *sum, uint64_t value)
{
    uint64_t le = GUINT64_TO_LE(value);

    g_checksum_update(sum, (const guchar *)&le, sizeof(le));
}

static void eng_hash_text(GChecksum *sum, const char *text, size_t len)
{
    eng_hash_value(sum, text ? len : UINT64_MAX);
    if (text) {
        g_checksum_update(sum, (const guchar *)text, len);
    }
}

static void eng_config_digest(struct ssd *ssd, const FemuBlockConfig *c)
{
    g_autoptr(GChecksum) sum = g_checksum_new(G_CHECKSUM_SHA256);
    gsize len = sizeof(ssd->engine_config_sha256);
    const uint64_t fields[] = {
        c->devsz_mb, c->lba_bytes, c->secsz, c->secs_per_pg, c->pgs_per_blk,
        c->blks_per_pl, c->pls_per_lun, c->luns_per_ch, c->nchs,
        c->pg_rd_lat, c->pg_wr_lat, c->blk_er_lat, c->ch_xfer_lat,
        c->cmd_addr_lat, c->pg_xfer_lat, c->status_lat, c->gc_thres_pcent,
        c->gc_thres_pcent_high, c->buffer_size, c->buffer_thres_pcent,
        c->iu_pages, c->l2p_dram_ns, c->dram_hit_ns, c->fw_gc_page_ns,
        c->trim_lat_ns, c->mapping_cache_mb, c->read_cache_mb, c->op_pcent,
        c->gc_seed, c->enable_gc_delay, c->gc_erase_order, c->sparse_maps,
        c->shared_data_cache, c->fdp_enabled, c->fdp_nrg, c->fdp_nruhs,
        c->fdp_lines_per_ru, c->prog_mode, c->preempt_policy,
        c->onfi_bus_guards, c->cell_pages, c->oneshot_prog_ns,
        c->oneshot_latch_ns, c->dram_banks, c->dram_row_bytes,
        c->dram_trp_ns, c->dram_trcd_ns, c->dram_tcl_ns, c->dram_mbps,
        c->fw_cores, c->fw_submit_ns, c->fw_complete_ns,
        c->payload_mode, c->dep_mode,
    };

    for (size_t i = 0; i < G_N_ELEMENTS(fields); i++) {
        eng_hash_value(sum, fields[i]);
    }
    eng_hash_text(sum, c->gc_policy,
                  strnlen(c->gc_policy, sizeof(c->gc_policy)));
    eng_hash_text(sum, c->mapping_scheme,
                  strnlen(c->mapping_scheme, sizeof(c->mapping_scheme)));
    eng_hash_text(sum, c->policy_plugin,
                  c->policy_plugin ? strlen(c->policy_plugin) : 0);
    eng_hash_text(sum, c->policy_plugin_arg,
                  c->policy_plugin_arg ? strlen(c->policy_plugin_arg) : 0);
    g_checksum_get_digest(sum, ssd->engine_config_sha256, &len);
}

FemuBlockEngine *ftl_engine_create(const FemuBlockConfig *cfg, char **err_out)
{
    static const struct femu_ftl_policy_ops builtin_policies[] = {
        { .name = "greedy" },
        { .name = "random" },
        { .name = "cost-benefit" },
        { .name = "fifo", .by_close_order = true },
        { .name = "d-choice" },
    };
    FemuBlockConfig def;
    const FemuBlockConfig *c = cfg;
    struct ssd *ssd;
    struct ssdparams *spp;
    NandMediaConfig mcfg;
    uint64_t page_bytes;

    if (!c) {
        femu_block_config_default(&def);
        c = &def;
    }
    if (c->lba_bytes != 512 && c->lba_bytes != 4096) {
        if (err_out) {
            *err_out = strdup("lba_bytes must be 512 or 4096");
        }
        return NULL;
    }
    FtlGeometry geometry = {
        .secsz = c->secsz ? c->secsz : 512,
        .secs_per_pg = c->secs_per_pg ? c->secs_per_pg : 8,
        .pgs_per_blk = c->pgs_per_blk,
        .blks_per_pl = c->blks_per_pl,
        .pls_per_lun = c->pls_per_lun,
        .luns_per_ch = c->luns_per_ch,
        .nchs = c->nchs,
    };
    char error[256];

    if (!ftl_geometry_check(&geometry, error, sizeof(error)) ||
        !ftl_gc_check_thresholds(c->gc_thres_pcent, c->gc_thres_pcent_high,
                                 error, sizeof(error))) {
        if (err_out) {
            *err_out = strdup(error);
        }
        return NULL;
    }
    if (!c->devsz_mb || c->devsz_mb > (FEMU_MAX_NAND_BYTES >> 20)) {
        if (err_out) {
            *err_out = strdup("devsz_mb outside supported NAND range");
        }
        return NULL;
    }

    const struct femu_ftl_policy_ops *policy = NULL;
    uint64_t page_size = (uint64_t)geometry.secsz * geometry.secs_per_pg;

    if (page_size % c->lba_bytes || page_size > (c->devsz_mb << 20)) {
        if (err_out) {
            *err_out = strdup("NAND page must hold whole LBAs "
                              "and fit the namespace");
        }
        return NULL;
    }
    if (c->pg_rd_lat < 0 || c->pg_wr_lat < 0 || c->blk_er_lat < 0 ||
        c->ch_xfer_lat < 0 || c->cmd_addr_lat < 0 || c->pg_xfer_lat < 0 ||
        c->status_lat < 0 || c->trim_lat_ns < 0 || c->l2p_dram_ns < 0 ||
        c->dram_hit_ns < 0 || c->fw_gc_page_ns < 0 ||
        c->oneshot_prog_ns > INT64_MAX || c->oneshot_latch_ns > INT64_MAX) {
        if (err_out) {
            *err_out = strdup("latencies must be nonnegative "
                              "signed nanoseconds");
        }
        return NULL;
    }
    if (c->fw_cores > G_N_ELEMENTS(ssd->eng_fw_avail_ns) ||
        c->buffer_size < 0 || c->buffer_thres_pcent < 0 ||
        c->buffer_thres_pcent > 100 || c->cell_pages < 0 ||
        (uint32_t)c->cell_pages > G_N_ELEMENTS(ssd->eng_oneshot_lpns) ||
        c->preempt_policy > NAND_PREEMPT_SQ_PRIO ||
        (c->prog_mode != FEMU_PROG_PAGE &&
         c->prog_mode != FEMU_PROG_ONESHOT_BUF &&
         c->prog_mode != FEMU_PROG_ONESHOT_LATCH) ||
        (unsigned)c->dep_mode > FEMU_DEP_DETAILED ||
        (unsigned)c->payload_mode > FEMU_PAYLOAD_METADATA_ONLY) {
        if (err_out) {
            *err_out = strdup("invalid buffer, firmware, media "
                              "or dependency settings");
        }
        return NULL;
    }
    for (size_t i = 0; i < G_N_ELEMENTS(builtin_policies); i++) {
        if (!c->gc_policy[0] ||
            !strncmp(c->gc_policy, builtin_policies[i].name,
                     sizeof(c->gc_policy))) {
            policy = &builtin_policies[i];
            break;
        }
    }
    if (!policy) {
        if (err_out) {
            *err_out = strdup("unknown standalone GC policy");
        }
        return NULL;
    }

    ssd = calloc(1, sizeof(*ssd));
    if (!ssd) {
        return NULL;
    }
    eng_config_digest(ssd, c);
    ssd->ssdname = strdup("femu-model-bbssd");
    ssd->explicit_clock = true;
    ssd->model_now_ns = 0;
    ssd->sparse_maps = c->sparse_maps;
    ssd->shared_data_cache = c->shared_data_cache;
    ssd->lba_shift = c->lba_bytes == 4096 ? 12 : 9;
    ssd->ns_size_bytes = c->devsz_mb << 20;
    ssd->payload_mode = c->payload_mode;
    ssd->dep_mode = c->dep_mode;
    ssd->wc_on = (c->dep_mode != FEMU_DEP_OFF);
    ssd->gc_rng = c->gc_seed;
    if (c->dep_mode == FEMU_DEP_DETAILED &&
        !femu_dep_ring_init(&ssd->model_dep_ring, 4096)) {
        ftl_engine_destroy(ssd);
        return NULL;
    }

    spp = &ssd->sp;
    ftl_geometry_apply(spp, &geometry);
    spp->pg_rd_lat = c->pg_rd_lat;
    spp->pg_wr_lat = c->pg_wr_lat;
    spp->blk_er_lat = c->blk_er_lat;
    spp->ch_xfer_lat = c->ch_xfer_lat;
    spp->cmd_addr_lat = c->cmd_addr_lat;
    spp->pg_xfer_lat = c->pg_xfer_lat;
    spp->status_lat = c->status_lat;
    spp->trim_lat_ns = c->trim_lat_ns;
    spp->onfi_mode = -1;
    spp->buffer_size = c->buffer_size;
    spp->buffer_thres_pcent = c->buffer_thres_pcent / 100.0;
    spp->iu_pages = c->iu_pages > 1 ? c->iu_pages : 1;
    spp->l2p_dram_ns = c->l2p_dram_ns;
    spp->dram_hit_ns = c->dram_hit_ns;
    spp->fw_gc_page_ns = c->fw_gc_page_ns;
    spp->enable_gc_delay = c->enable_gc_delay;
    spp->gc_erase_order = c->gc_erase_order;
    spp->prog_mode = c->prog_mode;
    spp->prog_oneshot = (c->prog_mode == FEMU_PROG_ONESHOT_BUF ||
                         c->prog_mode == FEMU_PROG_ONESHOT_LATCH);
    spp->cell_pages = c->cell_pages > 0 ? c->cell_pages : 3;
    spp->oneshot_prog_ns = c->oneshot_prog_ns ? c->oneshot_prog_ns :
                           (uint64_t)spp->pg_wr_lat *
                           (uint64_t)spp->cell_pages;
    spp->oneshot_latch_ns = c->oneshot_latch_ns;
    spp->preempt_policy = c->preempt_policy;
    spp->onfi_bus_guards = c->onfi_bus_guards;
    ssd->eng_oneshot_wl_pages = (uint32_t)spp->cell_pages;
    ssd->eng_fw_cores = c->fw_cores;
    ssd->eng_fw_submit_ns = c->fw_submit_ns;
    ssd->eng_fw_complete_ns = c->fw_complete_ns;
    if (c->dram_banks || c->dram_mbps) {
        uint32_t rb = c->dram_row_bytes ? c->dram_row_bytes : 4096U;
        uint32_t trp = c->dram_trp_ns ? c->dram_trp_ns : 15U;
        uint32_t trcd = c->dram_trcd_ns ? c->dram_trcd_ns : 15U;
        uint32_t tcl = c->dram_tcl_ns ? c->dram_tcl_ns : 15U;

        if (!femu_dram_init(&ssd->eng_dram, c->dram_banks, rb,
                            trp, trcd, tcl, c->dram_mbps)) {
            if (err_out) {
                *err_out = strdup("invalid DRAM bank configuration");
            }
            ftl_engine_destroy(ssd);
            return NULL;
        }
    }

    ftl_geometry_derive(spp);
    ftl_gc_apply_thresholds(spp, c->gc_thres_pcent, c->gc_thres_pcent_high);

    page_bytes = spp->pg_bytes;
    if (ssd->ns_size_bytes > (uint64_t)spp->tt_pgs * page_bytes) {
        if (err_out) {
            *err_out = strdup("devsz_mb exceeds physical NAND capacity");
        }
        ftl_engine_destroy(ssd);
        return NULL;
    }

    ssd->policy = policy;

    ssd->ch = calloc((size_t)spp->nchs, sizeof(struct ssd_channel));
    ssd->pg_states = eng_alloc_lazy((uint64_t)spp->tt_pgs,
                                    sizeof(struct nand_page));
    ssd->maptbl = eng_alloc_lazy((uint64_t)spp->tt_pgs, sizeof(struct ppa));
    ssd->rmap = eng_alloc_lazy((uint64_t)spp->tt_pgs, sizeof(uint64_t));
    if (!ssd->ch || !ssd->pg_states || !ssd->maptbl || !ssd->rmap) {
        if (err_out) {
            *err_out = strdup("out of memory allocating FTL tables");
        }
        ftl_engine_destroy(ssd);
        return NULL;
    }

    uint64_t pg_cur = 0;
    for (int ch = 0; ch < spp->nchs; ch++) {
        ssd->ch[ch].nluns = spp->luns_per_ch;
        ssd->ch[ch].lun = calloc((size_t)spp->luns_per_ch,
                                 sizeof(struct nand_lun));
        if (!ssd->ch[ch].lun) {
            ftl_engine_destroy(ssd);
            return NULL;
        }
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            struct nand_lun *l = &ssd->ch[ch].lun[lun];

            l->npls = spp->pls_per_lun;
            l->pl = calloc((size_t)spp->pls_per_lun,
                           sizeof(struct nand_plane));
            if (!l->pl) {
                ftl_engine_destroy(ssd);
                return NULL;
            }
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                l->pl[pl].nblks = spp->blks_per_pl;
                l->pl[pl].blk = calloc((size_t)spp->blks_per_pl,
                                       sizeof(struct nand_block));
                if (!l->pl[pl].blk) {
                    ftl_engine_destroy(ssd);
                    return NULL;
                }
                for (int b = 0; b < spp->blks_per_pl; b++) {
                    l->pl[pl].blk[b].npgs = spp->pgs_per_blk;
                    l->pl[pl].blk[b].pg = &ssd->pg_states[pg_cur];
                    pg_cur += (uint64_t)spp->pgs_per_blk;
                }
            }
        }
    }

    memset(&mcfg, 0, sizeof(mcfg));
    mcfg.nchs = (uint32_t)spp->nchs;
    mcfg.luns_per_ch = (uint32_t)spp->luns_per_ch;
    mcfg.planes_per_lun = (uint32_t)spp->pls_per_lun;
    mcfg.secs_per_page = (uint32_t)spp->secs_per_pg;
    mcfg.timing.rd_ns = spp->pg_rd_lat;
    mcfg.timing.wr_ns = spp->pg_wr_lat;
    mcfg.timing.er_ns = spp->blk_er_lat;
    mcfg.timing.oneshot_wr_ns = (int64_t)spp->oneshot_prog_ns;
    mcfg.timing.cmd_addr_ns = spp->cmd_addr_lat;
    mcfg.timing.page_xfer_ns = spp->pg_xfer_lat ? spp->pg_xfer_lat :
                                                  spp->ch_xfer_lat;
    mcfg.timing.status_ns = spp->status_lat;
    mcfg.policy.use_flat_timing = true;
    mcfg.policy.array_contend = NAND_CONTEND_LUN_ONLY;
    mcfg.policy.preempt_policy = (NandPreemptPolicy)spp->preempt_policy;
    mcfg.policy.bus_guards = spp->onfi_bus_guards;
    mcfg.policy.channel_mode = (mcfg.timing.cmd_addr_ns ||
                                mcfg.timing.page_xfer_ns ||
                                mcfg.timing.status_ns) ?
                               NAND_CH_STAGED : NAND_CH_OFF;
    mcfg.timeline = &eng_timeline_ops;
    mcfg.timeline_opaque = ssd;
    if (nand_media_try_init(&ssd->media, &mcfg) != 0 ||
        (ssd->wc_on && nand_media_track(&ssd->media) != 0)) {
        if (err_out) {
            *err_out = strdup("failed to initialize NAND media model");
        }
        ftl_engine_destroy(ssd);
        return NULL;
    }

    ssd->lm.tt_lines = spp->tt_lines;
    QTAILQ_INIT(&ssd->lm.free_line_list);
    QTAILQ_INIT(&ssd->lm.full_line_list);
    ssd->lm.lines = calloc((size_t)spp->tt_lines, sizeof(struct line));
    ssd->lm.victim_line_pq = pqueue_init(
        (size_t)spp->tt_lines + 1, eng_cmp_pri,
        ssd->policy->by_close_order ? eng_line_get_seq : eng_line_get_pri,
        ssd->policy->by_close_order ? eng_line_set_seq : eng_line_set_pri,
        eng_line_get_pos, eng_line_set_pos);
    if (!ssd->lm.lines || !ssd->lm.victim_line_pq) {
        ftl_engine_destroy(ssd);
        return NULL;
    }
    for (int i = 0; i < spp->tt_lines; i++) {
        ssd->lm.lines[i].id = i;
        QTAILQ_INSERT_TAIL(&ssd->lm.free_line_list, &ssd->lm.lines[i], entry);
        ssd->lm.free_line_cnt++;
    }

    QTAILQ_INIT(&ssd->write_buffer);
    if (ssd->sp.buffer_size) {
        ssd->eng_wb_index = g_hash_table_new(g_int64_hash, g_int64_equal);
    }
    if (c->fdp_enabled) {
        if (!eng_init_fdp(ssd, c)) {
            if (err_out) {
                *err_out = strdup("invalid FDP reclaim group geometry");
            }
            ftl_engine_destroy(ssd);
            return NULL;
        }
    } else {
        ssd->wp.curline = eng_take_free_line(ssd);
        ssd_wp_reset(&ssd->wp, ssd->wp.curline);
    }

    if (c->payload_mode == FEMU_PAYLOAD_BYTES) {
        ssd->payload_space = eng_alloc_lazy(ssd->ns_size_bytes, 1);
        if (!ssd->payload_space) {
            if (err_out) {
                *err_out = strdup("cannot allocate payload byte store");
            }
            ftl_engine_destroy(ssd);
            return NULL;
        }
        ssd->payload_owned = true;
    }
    ssd->mbe_base = ssd->payload_space;
    ssd->mbe_size = ssd->payload_space ? ssd->ns_size_bytes : 0;

    if (c->policy_plugin && *c->policy_plugin) {
        FemuPluginDeviceInfo pinfo = {
            .abi_version = FEMU_PLUGIN_ABI_VERSION,
            .page_bytes = (uint32_t)page_bytes,
            .devsz_mb = c->devsz_mb,
            .nchs = spp->nchs,
            .luns_per_ch = spp->luns_per_ch,
            .pls_per_lun = spp->pls_per_lun,
            .pgs_per_blk = spp->pgs_per_blk,
            .blks_per_pl = spp->blks_per_pl,
            .tt_lines = spp->tt_lines,
            .fdp_enabled = c->fdp_enabled,
            .arg = c->policy_plugin_arg,
        };

        ssd->policy_plugin = femu_plugin_load(c->policy_plugin, &pinfo,
                                              err_out);
        if (!ssd->policy_plugin) {
            ftl_engine_destroy(ssd);
            return NULL;
        }
    }
    eng_compute_physical_digest(ssd, c);
    return ssd;
}

void ftl_engine_destroy(FemuBlockEngine *eng)
{
    struct ssd *ssd = eng;

    if (!ssd) {
        return;
    }
    free(ssd->plugin_vcands);
    free(ssd->plugin_vptrs);
    ssd->plugin_vcands = NULL;
    ssd->plugin_vptrs = NULL;
    ssd->plugin_vcap = 0;
    while (!QTAILQ_EMPTY(&ssd->write_buffer)) {
        struct buffer_entry *e = QTAILQ_FIRST(&ssd->write_buffer);

        g_hash_table_remove(ssd->eng_wb_index, &e->lpn);
        QTAILQ_REMOVE(&ssd->write_buffer, e, b_entry);
        free(e->undo);
        free(e);
    }
    g_clear_pointer(&ssd->eng_wb_index, g_hash_table_destroy);
    if (ssd->fdp_enabled) {
        for (uint64_t g = 0; ssd->rg && g < ssd->nrg; g++) {
            FemuReclaimGroup *rg = &ssd->rg[g];

            for (int r = 0; rg->rus && r < rg->tt_nru; r++) {
                free(rg->rus[r].lines);
                free(rg->rus[r].ssd_wptr);
            }
            free(rg->rus);
            if (rg->ru_mgmt) {
                pqueue_free(rg->ru_mgmt->victim_ru_pq);
                free(rg->ru_mgmt);
            }
        }
        for (uint64_t h = 0; ssd->ruhs && h < ssd->nruhs; h++) {
            free(ssd->ruhs[h].rus);
            free(ssd->ruhs[h].gc_rus);
        }
        free(ssd->rg);
        free(ssd->ruhs);
        free(ssd->rg_lines);
    }
    nand_media_destroy(&ssd->media);
    pqueue_free(ssd->lm.victim_line_pq);
    free(ssd->lm.lines);
    if (ssd->ch) {
        for (int ch = 0; ch < ssd->sp.nchs; ch++) {
            if (ssd->ch[ch].lun) {
                for (int lun = 0; lun < ssd->sp.luns_per_ch; lun++) {
                    if (ssd->ch[ch].lun[lun].pl) {
                        for (int pl = 0; pl < ssd->sp.pls_per_lun; pl++) {
                            free(ssd->ch[ch].lun[lun].pl[pl].blk);
                        }
                        free(ssd->ch[ch].lun[lun].pl);
                    }
                }
                free(ssd->ch[ch].lun);
            }
        }
        free(ssd->ch);
    }
    eng_free_lazy(ssd->pg_states, (uint64_t)ssd->sp.tt_pgs,
                  sizeof(struct nand_page));
    eng_free_lazy(ssd->maptbl, (uint64_t)ssd->sp.tt_pgs, sizeof(struct ppa));
    eng_free_lazy(ssd->rmap, (uint64_t)ssd->sp.tt_pgs, sizeof(uint64_t));
    if (ssd->payload_owned) {
        eng_free_lazy(ssd->payload_space, ssd->ns_size_bytes, 1);
    }
    femu_plugin_unload(ssd->policy_plugin);
    ssd->policy_plugin = NULL;
    femu_dep_ring_free(&ssd->model_dep_ring);
    free(ssd->ssdname);
    free(ssd);
}

static size_t eng_payload_span(const struct ssd *ssd, uint64_t lpn)
{
    uint64_t bytes = ssd->sp.pg_bytes;

    return MIN(bytes, ssd->ns_size_bytes - lpn * bytes);
}

static void eng_drop_buffer_entry(struct ssd *ssd, struct buffer_entry *be)
{
    if (be) {
        g_hash_table_remove(ssd->eng_wb_index, &be->lpn);
        QTAILQ_REMOVE(&ssd->write_buffer, be, b_entry);
        ssd->write_buffer_cnt--;
        free(be->undo);
        free(be);
    }
}

/*
 * Zero only the requested bytes. A partial discard must survive rollback
 * of an unrelated buffered write to the same logical NAND page.
 */
static void eng_zero_range(struct ssd *ssd, uint64_t off, uint64_t len)
{
    uint64_t bytes = ssd->sp.pg_bytes;
    uint64_t end = off + len;

    for (uint64_t lpn = off / bytes; lpn <= (end - 1) / bytes; lpn++) {
        struct buffer_entry *be = eng_wb_find(ssd, lpn);
        uint64_t base = lpn * bytes;
        uint64_t limit = base + eng_payload_span(ssd, lpn);
        struct ppa ppa;

        if (off > base || end < limit) {
            if (be && be->undo) {
                uint64_t start = MAX(base, off);

                memset((uint8_t *)be->undo + (start - base), 0,
                       MIN(limit, end) - start);
            }
            continue;
        }
        eng_drop_buffer_entry(ssd, be);
        ppa = eng_map_get(ssd, lpn);
        if (mapped_ppa(&ppa)) {
            eng_mark_page_invalid(ssd, &ppa);
            eng_map_set(ssd, lpn, (struct ppa) { .ppa = UNMAPPED_PPA });
            eng_rmap_set(ssd, ppa2pgidx(ssd, &ppa), INVALID_LPN);
        }
    }
    if (ssd->payload_space) {
        memset(ssd->payload_space + off, 0, len);
    }
}

/*
 * Standalone handles map directly to RUHs. Match the controller fallback
 * for absent or invalid PIDs, rotating ties among the least full groups.
 */
static void eng_place_write(struct ssd *ssd, const FtlIo *io,
                            uint16_t *group, uint16_t *handle)
{
    uint16_t rg = femu_fdp_pid_group(io->placement_id, ssd->eng_rgif);
    uint16_t ph = femu_fdp_pid_handle(io->placement_id, ssd->eng_rgif);

    if (!(io->flags & FTL_IO_F_NO_PLACEMENT) &&
        rg < ssd->nrg && ph < ssd->nruhs) {
        *group = rg;
        *handle = ph;
        return;
    }
    rg = ssd->rg_next;
    for (uint32_t i = 1; i < ssd->nrg; i++) {
        uint16_t g = (ssd->rg_next + i) % ssd->nrg;

        if (ssd->rg[g].ru_mgmt->free_ru_cnt >
            ssd->rg[rg].ru_mgmt->free_ru_cnt) {
            rg = g;
        }
    }
    ssd->rg_next = (rg + 1) % ssd->nrg;
    *group = rg;
    *handle = 0;
}

static uint16_t eng_classify_page(struct ssd *ssd, const FtlIo *io,
                                  uint64_t lpn, uint16_t handle,
                                  uint64_t now_ns, bool buffered)
{
    if (unlikely(ssd->policy_plugin != NULL) &&
        ssd->policy_plugin->desc->classify_write) {
        struct ppa old = eng_map_get(ssd, lpn);
        FemuWriteHint hint = {
            .lpn = lpn,
            .slba = io->slba,
            .nlb = io->nlb,
            .nsid = io->nsid,
            .placement_id = io->placement_id,
            .io_type = USER_IO,
            .now_ns = now_ns,
            .is_overwrite = buffered || mapped_ppa(&old),
        };
        int cls = femu_plugin_classify_write(ssd->policy_plugin, &hint);

        if (cls >= 0 && ssd->fdp_enabled && ssd->nruhs) {
            return (uint32_t)cls % ssd->nruhs;
        }
    }
    return handle;
}

/* Publish the accepted prefix even if a subsequent page runs out of space. */
static void eng_commit_page(struct ssd *ssd, const FtlIo *io, uint64_t lpn,
                            uint64_t page, uint64_t off, uint64_t len)
{
    uint64_t base = lpn * page;
    uint64_t start = MAX(base, off);
    size_t span = MIN(page - (start - base), len - (start - off));

    ssd->host_write_pages++;
    if (!ssd->payload_space) {
        return;
    }
    if (io->op == FTL_OP_WRITE_ZEROES) {
        memset(ssd->payload_space + start, 0, span);
    } else if (io->write_buf) {
        memcpy(ssd->payload_space + start,
               (const uint8_t *)io->write_buf + (start - off), span);
    } else {
        ssd->eng_payload_incomplete = true;
    }
}

FtlResult ftl_submit(FemuBlockEngine *eng, const FemuIssue *issue,
                     const FtlIo *io)
{
    struct ssd *ssd = eng;
    struct ssdparams *spp;
    FtlResult res;
    FemuWaitParts best;
    uint64_t page_bytes;
    uint64_t byte_off;
    uint64_t byte_len;
    uint64_t start_lpn;
    uint64_t end_lpn;
    uint64_t maxlat = 0;

    memset(&res, 0, sizeof(res));
    memset(&best, 0, sizeof(best));
    if (!ssd || !issue || !io || io->nlb == 0) {
        res.status = FEMU_MODEL_ERR_INVALID;
        return res;
    }
    ssd->model_now_ns = issue->arrival_ns;
    spp = &ssd->sp;
    page_bytes = (uint64_t)spp->secsz * spp->secs_per_pg;
    byte_off = io->slba << ssd->lba_shift;
    byte_len = (uint64_t)io->nlb << ssd->lba_shift;
    if (io->slba >= (ssd->ns_size_bytes >> ssd->lba_shift) ||
        byte_len > ssd->ns_size_bytes - byte_off) {
        res.status = FEMU_MODEL_ERR_LBA_RANGE;
        res.visible_ns = issue->arrival_ns;
        res.completion_ns = issue->arrival_ns;
        res.durable_ns = issue->arrival_ns;
        return res;
    }
    if ((unsigned)io->op > FTL_OP_COMPARE ||
        (io->op == FTL_OP_COMPARE && (!io->write_buf || !ssd->payload_space ||
                                      ssd->eng_payload_incomplete)) ||
        (io->op == FTL_OP_READ && io->read_buf &&
         (!ssd->payload_space || ssd->eng_payload_incomplete)) ||
        (io->op == FTL_OP_WRITE && ssd->payload_space && !io->write_buf &&
         !(io->flags & FTL_IO_F_TIMING_ONLY))) {
        res.status = FEMU_MODEL_ERR_UNSUPPORTED;
        res.visible_ns = issue->arrival_ns;
        res.completion_ns = issue->arrival_ns;
        res.durable_ns = issue->arrival_ns;
        return res;
    }

    start_lpn = byte_off / page_bytes;
    end_lpn = (byte_off + byte_len - 1) / page_bytes;
    uint64_t eff_arrival = eng_fw_book(ssd, issue->arrival_ns,
                                       ssd->eng_fw_submit_ns);
    uint64_t fw_sub_lat = eff_arrival - issue->arrival_ns;

    maxlat = fw_sub_lat;
    if (io->op == FTL_OP_READ || io->op == FTL_OP_COMPARE) {
        for (uint64_t lpn = start_lpn; lpn <= end_lpn; lpn++) {
            struct ppa ppa;
            uint64_t sublat;
            uint64_t l2p_done = eng_dram_book(ssd, FEMU_DRAM_TAG_CMT |
                                              (lpn * 8ULL), 8ULL,
                                              eff_arrival);
            uint64_t l2p_lat = (l2p_done - eff_arrival) +
                               (uint64_t)spp->l2p_dram_ns;

            struct buffer_entry *be = eng_wb_find(ssd, lpn);

            if (be) {
                uint64_t ready = MAX(eff_arrival, be->data_ready_ns);
                uint64_t wb_done = eng_dram_book(ssd, FEMU_DRAM_TAG_WB |
                                                 (lpn * page_bytes),
                                                 page_bytes, ready);

                sublat = fw_sub_lat + (wb_done - eff_arrival) +
                         (spp->dram_hit_ns ? (uint64_t)spp->dram_hit_ns :
                                             (uint64_t)spp->pg_rd_lat / 16);
                femu_wait_parts_branch(&maxlat, &best, sublat, NULL);
                continue;
            }
            ppa = eng_map_get(ssd, lpn);
            if (!mapped_ppa(&ppa)) {
                if (l2p_lat || fw_sub_lat) {
                    femu_wait_parts_branch(&maxlat, &best,
                                           fw_sub_lat + l2p_lat, NULL);
                }
                continue;
            }
            sublat = fw_sub_lat + l2p_lat +
                     eng_media_op(ssd, &ppa, NAND_MEDIA_READ, USER_IO,
                                  eff_arrival + l2p_lat, NULL);
            femu_wait_parts_branch(&maxlat, &best, sublat, &ssd->wc_last);
        }
        if (ssd->payload_space) {
            if (io->op == FTL_OP_READ && io->read_buf) {
                memcpy(io->read_buf, ssd->payload_space + byte_off,
                       (size_t)byte_len);
            } else if (io->op == FTL_OP_COMPARE && io->write_buf) {
                if (memcmp(ssd->payload_space + byte_off, io->write_buf,
                           (size_t)byte_len) != 0) {
                    res.status = FEMU_MODEL_ERR_COMPARE_MISCOMPARE;
                }
            }
        }
    } else if (io->op == FTL_OP_WRITE || io->op == FTL_OP_WRITE_ZEROES) {
        bool fua = (io->flags & FTL_IO_F_FUA) != 0;
        uint16_t rgid = 0, ruhid = 0;

        if (ssd->fdp_enabled) {
            eng_place_write(ssd, io, &rgid, &ruhid);
        }
        if (spp->buffer_size > 0 && !fua) {
            int watermark = (int)(spp->buffer_size * spp->buffer_thres_pcent);
            int batch = spp->buffer_size - watermark;
            uint64_t hit_lat = spp->dram_hit_ns ?
                               (uint64_t)spp->dram_hit_ns :
                               (uint64_t)spp->pg_rd_lat / 16;

            if (watermark < 1) {
                watermark = 1;
            }
            if (batch < 1) {
                batch = 1;
            }
            if (ssd->fdp_enabled) {
                /* Admission can trigger collection even before eviction. */
                eng_fdp_collect(ssd, rgid, eff_arrival);
            }
            for (uint64_t lpn = start_lpn; lpn <= end_lpn; lpn++) {
                struct buffer_entry *be = eng_wb_find(ssd, lpn);
                bool buffered = be != NULL;
                uint64_t ready, release;
                FemuWaitParts bp = { 0 };

                if (!be && ssd->write_buffer_cnt >= watermark) {
                    eng_wb_destage(ssd, batch, eff_arrival);
                    if (ssd->write_buffer_cnt >= watermark) {
                        res.status = FEMU_MODEL_ERR_CAP_EXCEEDED;
                        break;
                    }
                }
                ready = be ? MAX(eff_arrival, be->data_ready_ns) : eff_arrival;
                release = be ? ready : MAX(ready, ssd->eng_wb_release_ns);
                if (!be) {
                    be = calloc(1, sizeof(*be));
                    if (!be) {
                        res.status = FEMU_MODEL_ERR_CAP_EXCEEDED;
                        break;
                    }
                    be->lpn = lpn;
                    if (ssd->payload_space) {
                        size_t span = eng_payload_span(ssd, lpn);

                        be->undo = malloc(span);
                        if (!be->undo) {
                            free(be);
                            res.status = FEMU_MODEL_ERR_CAP_EXCEEDED;
                            break;
                        }
                        memcpy(be->undo, ssd->payload_space + lpn * page_bytes,
                               span);
                    }
                    g_hash_table_insert(ssd->eng_wb_index, &be->lpn, be);
                    QTAILQ_INSERT_TAIL(&ssd->write_buffer, be, b_entry);
                    ssd->write_buffer_cnt++;
                }
                /*
                 * Like the controller, overlap incoming DRAM service with
                 * eviction. Neither reads nor eviction of the new page may
                 * start until the payload and the slot are both ready.
                 */
                bp.ns[FEMU_WAIT_BUFFER] = release - eff_arrival;
                be->data_ready_ns = eng_dram_book(ssd, FEMU_DRAM_TAG_WB |
                                                  (lpn * page_bytes),
                                                  page_bytes, ready) + hit_lat;
                be->data_ready_ns = MAX(be->data_ready_ns, release);
                femu_wait_parts_branch(&maxlat, &best,
                                       be->data_ready_ns - issue->arrival_ns,
                                       &bp);
                /* A coalesced overwrite carries the newest placement. */
                be->rgid = rgid;
                be->ruhid = eng_classify_page(ssd, io, lpn, ruhid,
                                              eff_arrival, buffered);
                eng_commit_page(ssd, io, lpn, page_bytes, byte_off, byte_len);
            }
        } else {
            for (uint64_t lpn = start_lpn; lpn <= end_lpn; lpn++) {
                struct buffer_entry *be = eng_wb_find(ssd, lpn);
                bool ok = false;
                uint64_t sublat;
                uint64_t ready = be ? MAX(eff_arrival, be->data_ready_ns) :
                                      eff_arrival;
                uint16_t handle = eng_classify_page(ssd, io, lpn, ruhid,
                                                     eff_arrival, be != NULL);

                sublat = ready - issue->arrival_ns +
                         eng_program_one_lpn(ssd, lpn, rgid, handle, ready,
                                             &ok);
                if (!ok) {
                    res.status = FEMU_MODEL_ERR_CAP_EXCEEDED;
                    break;
                }
                eng_drop_buffer_entry(ssd, be);
                femu_wait_parts_branch(&maxlat, &best, sublat, &ssd->wc_last);
                eng_commit_page(ssd, io, lpn, page_bytes, byte_off, byte_len);
            }
        }
    }

    if (res.status == FEMU_MODEL_OK &&
        (io->op == FTL_OP_WRITE || io->op == FTL_OP_WRITE_ZEROES) &&
        (io->flags & FTL_IO_F_FUA) && ssd->eng_oneshot_pending) {
        uint64_t done = eng_seal_oneshot(ssd, issue->arrival_ns + maxlat);

        maxlat = done - issue->arrival_ns;
    }
    if (res.status == FEMU_MODEL_OK) {
        eng_run_bg_gc(ssd);
        if (ssd->eng_fw_cores && ssd->eng_fw_complete_ns) {
            uint64_t done = eng_fw_book(ssd, issue->arrival_ns + maxlat,
                                        ssd->eng_fw_complete_ns);

            maxlat = done - issue->arrival_ns;
        }
    }

    res.latency_ns = maxlat;
    res.visible_ns = issue->arrival_ns + maxlat;
    res.completion_ns = issue->arrival_ns + maxlat;
    res.durable_ns =
        ((io->op == FTL_OP_WRITE || io->op == FTL_OP_WRITE_ZEROES) &&
         (res.status != FEMU_MODEL_OK ||
          (spp->buffer_size > 0 && !(io->flags & FTL_IO_F_FUA)) ||
          ssd->eng_oneshot_pending)) ?
        UINT64_MAX : issue->arrival_ns + maxlat;
    if (ssd->wc_on && res.status == FEMU_MODEL_OK) {
        femu_wait_parts_finalize(&best, maxlat, issue, ssd->dep_mode,
                                 ssd->dep_mode == FEMU_DEP_DETAILED ?
                                 &ssd->model_dep_ring : NULL);
        res.causes = best;
        res.causes_valid = true;
    }
    return res;
}

FtlResult ftl_discard(FemuBlockEngine *eng, const FemuIssue *issue,
                      uint32_t nsid, const FtlDiscardRange *ranges,
                      uint32_t nr_ranges)
{
    struct ssd *ssd = eng;
    FtlResult res;
    uint64_t lat = 0;

    (void)nsid;
    memset(&res, 0, sizeof(res));
    if (!ssd || !issue || (nr_ranges && !ranges)) {
        res.status = FEMU_MODEL_ERR_INVALID;
        return res;
    }
    uint64_t capacity = ssd->ns_size_bytes >> ssd->lba_shift;
    bool nonempty = false;

    res.visible_ns = res.completion_ns = res.durable_ns = issue->arrival_ns;
    /* Validate the complete DSM list before touching data or write buffers. */
    for (uint32_t i = 0; i < nr_ranges; i++) {
        if (ranges[i].slba >= capacity ||
            ranges[i].nlb > capacity - ranges[i].slba) {
            res.status = FEMU_MODEL_ERR_LBA_RANGE;
            return res;
        }
        nonempty |= ranges[i].nlb != 0;
    }
    if (!nonempty) {
        return res;
    }
    ssd->model_now_ns = issue->arrival_ns;
    for (uint32_t i = 0; i < nr_ranges; i++) {
        uint64_t off, len;

        if (!ranges[i].nlb) {
            continue;
        }
        off = ranges[i].slba << ssd->lba_shift;
        len = (uint64_t)ranges[i].nlb << ssd->lba_shift;
        eng_zero_range(ssd, off, len);
        lat += (uint64_t)ssd->sp.trim_lat_ns;
    }

    eng_run_bg_gc(ssd);
    ssd->eng_write_done_ns = MAX(ssd->eng_write_done_ns,
                                 issue->arrival_ns + lat);

    res.latency_ns = lat;
    res.visible_ns = issue->arrival_ns + lat;
    res.completion_ns = issue->arrival_ns + lat;
    res.durable_ns = issue->arrival_ns + lat;
    return res;
}

FtlResult ftl_flush(FemuBlockEngine *eng, const FemuIssue *issue,
                    uint32_t nsid)
{
    struct ssd *ssd = eng;
    FtlResult res;
    uint64_t lat;

    (void)nsid;
    memset(&res, 0, sizeof(res));
    if (!ssd || !issue) {
        res.status = FEMU_MODEL_ERR_INVALID;
        return res;
    }
    ssd->model_now_ns = issue->arrival_ns;
    lat = eng_wb_destage(ssd, 0, issue->arrival_ns);
    eng_seal_oneshot(ssd, issue->arrival_ns + lat);
    /*
     * A direct write or a previously evicted entry can still be busy on
     * another die even when there is no volatile state left to drain.
     */
    lat = MAX(issue->arrival_ns, ssd->eng_write_done_ns) - issue->arrival_ns;
    if (ssd->write_buffer_cnt > 0) {
        res.status = FEMU_MODEL_ERR_CAP_EXCEEDED;
    }
    eng_run_bg_gc(ssd);

    res.latency_ns = lat;
    res.visible_ns = issue->arrival_ns + lat;
    res.completion_ns = issue->arrival_ns + lat;
    res.durable_ns = res.status == FEMU_MODEL_OK ?
                     issue->arrival_ns + lat : UINT64_MAX;
    if (ssd->wc_on && res.status == FEMU_MODEL_OK) {
        res.causes.ns[FEMU_WAIT_BUFFER] = lat;
        femu_wait_parts_finalize(&res.causes, lat, issue, ssd->dep_mode,
                                 ssd->dep_mode == FEMU_DEP_DETAILED ?
                                 &ssd->model_dep_ring : NULL);
        res.causes_valid = true;
    }
    return res;
}

void ftl_advance(FemuBlockEngine *eng, uint64_t model_ns)
{
    struct ssd *ssd = eng;

    if (!ssd || model_ns < ssd->model_now_ns) {
        return;
    }
    ssd->model_now_ns = model_ns;
    eng_run_bg_gc(ssd);
}

/*
 * Cold media restart. No outstanding booking belongs to the new timeline.
 * Keep cumulative accounting separate so a power cut retains past work.
 */
static void eng_idle_resources(struct ssd *ssd)
{
    const struct ssdparams *sp = &ssd->sp;

    ssd->eng_write_done_ns = 0;
    ssd->eng_wb_release_ns = 0;
    ssd->eng_oneshot_pending = 0;
    ssd->eng_oneshot_last_latch_ns = 0;
    memset(ssd->eng_fw_avail_ns, 0, sizeof(ssd->eng_fw_avail_ns));
    femu_dram_idle(&ssd->eng_dram);
    nand_media_idle(&ssd->media);
    memset(&ssd->wc_last, 0, sizeof(ssd->wc_last));
    for (int ch = 0; ch < sp->nchs; ch++) {
        ssd->ch[ch].next_ch_avail_time = 0;
        for (int lun = 0; lun < sp->luns_per_ch; lun++) {
            struct nand_lun *l = &ssd->ch[ch].lun[lun];

            l->next_lun_avail_time = 0;
            for (int pl = 0; pl < sp->pls_per_lun; pl++) {
                l->pl[pl].next_pl_avail_time = 0;
            }
        }
    }
}

bool ftl_power_cut(FemuBlockEngine *eng, uint64_t cut_ns)
{
    struct ssd *ssd = eng;
    uint64_t page_bytes;

    if (!ssd) {
        return false;
    }
    if (cut_ns > ssd->model_now_ns) {
        ssd->model_now_ns = cut_ns;
    }
    page_bytes = (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg;
    while (!QTAILQ_EMPTY(&ssd->write_buffer)) {
        struct buffer_entry *e = QTAILQ_LAST(&ssd->write_buffer);

        g_hash_table_remove(ssd->eng_wb_index, &e->lpn);
        QTAILQ_REMOVE(&ssd->write_buffer, e, b_entry);
        ssd->write_buffer_cnt--;
        if (ssd->payload_space && e->undo) {
            memcpy(ssd->payload_space + e->lpn * page_bytes, e->undo,
                   eng_payload_span(ssd, e->lpn));
        }
        free(e->undo);
        free(e);
    }
    /*
     * Undo the volatile cache first. A restored cache preimage can itself
     * belong to a group that never received program confirm. Track LPNs
     * across GC moves and count a repeated or trimmed LPN at most once.
     */
    for (uint32_t i = 0; i < ssd->eng_oneshot_pending; i++) {
        uint64_t lpn = ssd->eng_oneshot_lpns[i];
        struct ppa ppa = eng_map_get(ssd, lpn);

        if (mapped_ppa(&ppa)) {
            eng_zero_range(ssd, lpn * page_bytes, eng_payload_span(ssd, lpn));
            ssd->oneshot_cut_lost++;
        }
    }
    eng_idle_resources(ssd);
    return true;
}

/* Single-shard standalone engine. Include every logical slot in order. */
void ftl_engine_mapping_digest(FemuBlockEngine *eng, uint32_t nsid,
                               char out[65])
{
    struct ssd *ssd = eng;
    g_autoptr(GChecksum) sum = g_checksum_new(G_CHECKSUM_SHA256);
    uint64_t page = (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg;
    uint64_t count = 1 + (ssd->ns_size_bytes - 1) / page;

    eng_hash_value(sum, 1); /* schema */
    eng_hash_value(sum, nsid);
    eng_hash_value(sum, 0); /* shard */
    eng_hash_value(sum, count);
    for (uint64_t i = 0; i < count; i++) {
        struct ppa p = eng_map_get(ssd, i);

        eng_hash_value(sum, p.ppa == UNMAPPED_PPA ? UINT64_MAX :
                       ppa2pgidx(ssd, &p));
    }
    g_strlcpy(out, g_checksum_get_string(sum), 65);
}

void ftl_engine_stats(FemuBlockEngine *eng, FtlEngineStats *out)
{
    struct ssd *ssd = eng;
    uint32_t emin = UINT32_MAX;
    uint32_t emax = 0;

    if (!ssd || !out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->host_write_pages = ssd->host_write_pages;
    out->nand_write_pages = ssd->nand_write_pages;
    out->gc_write_pages = ssd->gc_write_pages;
    out->bus_write_pages = ssd->bus_write_pages;
    out->total_erases = ssd->total_erases;
    out->victim_digest = ssd->victim_digest;
    out->oneshot_groups = ssd->oneshot_groups;
    out->oneshot_seals = ssd->oneshot_seals;
    out->oneshot_cut_lost = ssd->oneshot_cut_lost;
    out->oneshot_pending = ssd->eng_oneshot_pending;
    out->dram_row_hits = ssd->eng_dram.row_hits;
    out->dram_row_conflicts = ssd->eng_dram.row_conflicts;
    if (ssd->policy_plugin) {
        FemuPluginStats ps;

        femu_plugin_get_stats(ssd->policy_plugin, &ps);
        out->plugin_victim_calls = ps.victim_calls;
        out->plugin_classify_calls = ps.classify_calls;
        out->plugin_vendor_calls = ps.vendor_calls;
    }
    if (ssd->ch) {
        for (int ch = 0; ch < ssd->sp.nchs; ch++) {
            for (int lun = 0; lun < ssd->sp.luns_per_ch; lun++) {
                for (int pl = 0; pl < ssd->sp.pls_per_lun; pl++) {
                    for (int b = 0; b < ssd->sp.blks_per_pl; b++) {
                        uint32_t ec = ssd->ch[ch].lun[lun].pl[pl]
                                          .blk[b].erase_cnt;

                        if (ec < emin) {
                            emin = ec;
                        }
                        if (ec > emax) {
                            emax = ec;
                        }
                    }
                }
            }
        }
    }
    out->erase_min = (emin == UINT32_MAX) ? 0 : emin;
    out->erase_max = emax;
    out->waf_x1000 = ssd->host_write_pages ?
        femu_waf_milli32((__uint128_t)ssd->nand_write_pages +
                         ssd->gc_write_pages, ssd->host_write_pages) : 1000U;
    out->waf_bus_x1000 = ssd->host_write_pages ?
        femu_waf_milli32(ssd->bus_write_pages, ssd->host_write_pages) : 1000U;
    out->free_lines = (uint32_t)ssd->lm.free_line_cnt;
    out->full_lines = (uint32_t)ssd->lm.full_line_cnt;
    out->victim_lines = ssd->lm.victim_line_pq ?
                        (uint32_t)pqueue_size(ssd->lm.victim_line_pq) : 0;
    snprintf(out->physical_digest, sizeof(out->physical_digest), "%s",
             ssd->eng_physical_digest);
}

bool ftl_engine_vendor_cmd(FemuBlockEngine *eng, const FemuIssue *issue,
                           uint8_t opcode, uint32_t nsid, uint32_t cdw10,
                           uint32_t cdw11, void *data, uint32_t data_len,
                           uint16_t *status_out, uint32_t *dw0_out,
                           uint64_t *lat_ns_out)
{
    struct ssd *ssd = eng;
    FemuVendorCmd cmd;

    if (!ssd || !ssd->policy_plugin) {
        return false;
    }
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = opcode;
    cmd.nsid = nsid;
    cmd.cdw10 = cdw10;
    cmd.cdw11 = cdw11;
    cmd.now_ns = issue ? issue->arrival_ns : ssd->model_now_ns;
    cmd.data = data;
    cmd.data_len = data_len;
    if (!femu_plugin_handle_vendor_cmd(ssd->policy_plugin, &cmd)) {
        return false;
    }
    if (status_out) {
        *status_out = cmd.status;
    }
    if (dw0_out) {
        *dw0_out = cmd.cqe_dw0;
    }
    if (lat_ns_out) {
        *lat_ns_out = cmd.modeled_lat_ns;
    }
    return true;
}

typedef struct FtlEngCkptHdr {
    uint64_t magic;
    uint32_t version;
    uint32_t fdp_enabled;
    uint64_t tt_pgs;
    uint64_t tt_lines;
    uint64_t model_now_ns;
    uint64_t host_write_pages;
    uint64_t nand_write_pages;
    uint64_t gc_write_pages;
    uint64_t total_erases;
    uint64_t victim_digest;
    uint64_t gc_rng;
    uint64_t next_close_seq;
    int32_t  wp_line_id;
    int32_t  wp_ch;
    int32_t  wp_lun;
    int32_t  wp_pl;
    int32_t  wp_blk;
    int32_t  wp_pg;
} FtlEngCkptHdr;

/*
 * v2 keeps the native body and appends the configuration identity, then
 * SHA-256 of the body and identity. Keep update lengths within gssize.
 */
static void eng_checksum_bytes(GChecksum *sum, const uint8_t *data, size_t len)
{
    while (len) {
        size_t chunk = MIN(len, 1024U * 1024U);

        g_checksum_update(sum, data, chunk);
        data += chunk;
        len -= chunk;
    }
}

static bool write_exact(FILE *fp, GChecksum *sum, const void *buf, size_t len)
{
    if (len && fwrite(buf, 1, len, fp) != len) {
        return false;
    }
    if (sum) {
        eng_checksum_bytes(sum, buf, len);
    }
    return true;
}

/*
 * Optional checked body extension, followed by a native uint32_t erase
 * count per block in channel, LUN, plane, block order.
 */
#define ENG_WEAR_MAGIC UINT64_C(0x46454d5557454152)
typedef struct EngWearRecord {
    uint64_t magic;
    uint64_t blocks;
    uint64_t bus_write_pages;
    uint64_t oneshot_groups;
    uint64_t oneshot_seals;
    uint64_t oneshot_cut_lost;
    uint64_t row_hits;
    uint64_t row_empty;
    uint64_t row_conflicts;
} EngWearRecord;

static bool eng_write_wear(struct ssd *ssd, FILE *fp, GChecksum *sum)
{
    const struct ssdparams *sp = &ssd->sp;
    EngWearRecord record = {
        .magic = ENG_WEAR_MAGIC,
        .blocks = sp->tt_pgs / sp->pgs_per_blk,
        .bus_write_pages = ssd->bus_write_pages,
        .oneshot_groups = ssd->oneshot_groups,
        .oneshot_seals = ssd->oneshot_seals,
        .oneshot_cut_lost = ssd->oneshot_cut_lost,
        .row_hits = ssd->eng_dram.row_hits,
        .row_empty = ssd->eng_dram.row_empty,
        .row_conflicts = ssd->eng_dram.row_conflicts,
    };
    uint32_t batch[1024];
    size_t used = 0;

    if (!write_exact(fp, sum, &record, sizeof(record))) {
        return false;
    }
    for (int ch = 0; ch < sp->nchs; ch++) {
        for (int lun = 0; lun < sp->luns_per_ch; lun++) {
            struct nand_lun *l = &ssd->ch[ch].lun[lun];

            for (int pl = 0; pl < sp->pls_per_lun; pl++) {
                for (int b = 0; b < sp->blks_per_pl; b++) {
                    batch[used++] = l->pl[pl].blk[b].erase_cnt;
                    if (used == G_N_ELEMENTS(batch)) {
                        if (!write_exact(fp, sum, batch, sizeof(batch))) {
                            return false;
                        }
                        used = 0;
                    }
                }
            }
        }
    }
    return write_exact(fp, sum, batch, used * sizeof(batch[0]));
}

static bool eng_write_checkpoint(struct ssd *ssd, FILE *fp, bool checked)
{
    g_autoptr(GChecksum) sum =
        checked ? g_checksum_new(G_CHECKSUM_SHA256) : NULL;
    FtlEngCkptHdr hdr;

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = FTL_ENG_CKPT_MAGIC;
    hdr.version = checked ? FTL_ENG_CKPT_CHECKED : FTL_ENG_CKPT_VER;
    hdr.tt_pgs = (uint64_t)ssd->sp.tt_pgs;
    hdr.tt_lines = (uint64_t)ssd->sp.tt_lines;
    hdr.model_now_ns = ssd->model_now_ns;
    hdr.host_write_pages = ssd->host_write_pages;
    hdr.nand_write_pages = ssd->nand_write_pages;
    hdr.gc_write_pages = ssd->gc_write_pages;
    hdr.total_erases = ssd->total_erases;
    hdr.victim_digest = ssd->victim_digest;
    hdr.gc_rng = ssd->gc_rng;
    hdr.next_close_seq = ssd->lm.next_close_seq;
    hdr.wp_line_id = ssd->wp.curline ? ssd->wp.curline->id : -1;
    hdr.wp_ch = ssd->wp.ch;
    hdr.wp_lun = ssd->wp.lun;
    hdr.wp_pl = ssd->wp.pl;
    hdr.wp_blk = ssd->wp.blk;
    hdr.wp_pg = ssd->wp.pg;

    if (!write_exact(fp, sum, &hdr, sizeof(hdr)) ||
        !write_exact(fp, sum, ssd->maptbl,
                     (size_t)ssd->sp.tt_pgs * sizeof(struct ppa)) ||
        !write_exact(fp, sum, ssd->rmap,
                     (size_t)ssd->sp.tt_pgs * sizeof(uint64_t)) ||
        !write_exact(fp, sum, ssd->pg_states,
                     (size_t)ssd->sp.tt_pgs * sizeof(struct nand_page))) {
        return false;
    }
    for (int i = 0; i < ssd->sp.tt_lines; i++) {
        const struct line *ln = &ssd->lm.lines[i];
        int32_t pair[2] = { ln->ipc, ln->vpc };
        uint64_t times[2] = { ln->close_time, ln->close_seq };

        if (!write_exact(fp, sum, pair, sizeof(pair)) ||
            !write_exact(fp, sum, times, sizeof(times))) {
            return false;
        }
    }
    {
        uint32_t counts[3] = {
            (uint32_t)ssd->lm.free_line_cnt,
            (uint32_t)ssd->lm.full_line_cnt,
            (uint32_t)pqueue_size(ssd->lm.victim_line_pq),
        };
        struct line *ln;

        if (!write_exact(fp, sum, counts, sizeof(counts))) {
            return false;
        }
        QTAILQ_FOREACH(ln, &ssd->lm.free_line_list, entry) {
            int32_t id = ln->id;

            if (!write_exact(fp, sum, &id, sizeof(id))) {
                return false;
            }
        }
        QTAILQ_FOREACH(ln, &ssd->lm.full_line_list, entry) {
            int32_t id = ln->id;

            if (!write_exact(fp, sum, &id, sizeof(id))) {
                return false;
            }
        }
        for (size_t k = 1; k < ssd->lm.victim_line_pq->size; k++) {
            const struct line *v = ssd->lm.victim_line_pq->d[k];
            int32_t id = v->id;

            if (!write_exact(fp, sum, &id, sizeof(id))) {
                return false;
            }
        }
    }
    if (ssd->payload_space &&
        !write_exact(fp, sum, ssd->payload_space, (size_t)ssd->ns_size_bytes)) {
        return false;
    }
    if (checked) {
        uint8_t digest[32];
        gsize len = sizeof(digest);

        if (!eng_write_wear(ssd, fp, sum) ||
            !write_exact(fp, sum, ssd->engine_config_sha256,
                         sizeof(ssd->engine_config_sha256))) {
            return false;
        }
        g_checksum_get_digest(sum, digest, &len);
        return write_exact(fp, NULL, digest, len);
    }
    return true;
}

/*
 * Standalone publication renames over the caller's directory entry.
 * Refuse to replace a link or a non-file with the staged image.
 */
static bool eng_checkpoint_destination(const char *path)
{
    GStatBuf st;

    if (g_lstat(path, &st) < 0) {
        return errno == ENOENT;
    }
    return S_ISREG(st.st_mode);
}

static bool eng_save(FemuBlockEngine *eng, const char *path, bool checked,
                     char **err_out)
{
    struct ssd *ssd = eng;
    g_autofree char *tmp = NULL;
    FILE *fp;
    int fd;
    bool ok = false;

    if (!ssd || !path || !*path || ssd->fdp_enabled ||
        ssd->eng_payload_incomplete) {
        if (err_out) {
            *err_out = strdup("invalid engine, incomplete payload or "
                              "unsupported save mode");
        }
        return false;
    }
    if (g_str_has_suffix(path, ".lock")) {
        if (err_out) {
            *err_out = strdup("checkpoint name ends in reserved .lock suffix");
        }
        return false;
    }
    if (!eng_checkpoint_destination(path)) {
        if (err_out) {
            *err_out = strdup("expected a regular checkpoint destination");
        }
        return false;
    }
#ifndef _WIN32
    g_autofree char *dir = g_path_get_dirname(path);
    int dirfd = g_open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);

    if (dirfd < 0) {
        if (err_out) {
            *err_out = strdup("cannot open standalone checkpoint directory");
        }
        return false;
    }
#ifdef __linux__
    /* Acquire before destage. A refused save must leave buffered I/O alone. */
    g_autofree char *lock = g_strconcat(path, ".lock", NULL);
    bool absent;
    int mode_error;
    int lock_fd = persist_open_sidecar(lock, O_RDWR, &absent, &mode_error);
    int held = lock_fd < 0 ? -errno : persist_try_writer(lock_fd, path);

    if (mode_error) {
        g_printerr("cannot set the mode of '%s': %s\n", lock,
                   g_strerror(mode_error));
    }
    if (held) {
        if (lock_fd >= 0) {
            close(lock_fd);
        }
        close(dirfd);
        if (err_out) {
            *err_out = strdup(held > 0 || held == -EWOULDBLOCK ?
                              "standalone checkpoint is in use" :
                              "cannot lock standalone checkpoint");
        }
        return false;
    }
#endif
#endif
    tmp = g_strdup_printf("%s.XXXXXX", path);
    fd = g_mkstemp(tmp);
    if (fd >= 0) {
        fp = fdopen(fd, "wb");
        if (fp) {
            uint64_t lat = eng_wb_destage(ssd, 0, ssd->model_now_ns);

            eng_seal_oneshot(ssd, ssd->model_now_ns + lat);
            ok = QTAILQ_EMPTY(&ssd->write_buffer) &&
                 eng_write_checkpoint(ssd, fp, checked) && fflush(fp) == 0;
#ifndef _WIN32
            if (ok && fsync(fd) < 0) {
                ok = false;
            }
#endif
            if (fclose(fp) != 0) {
                ok = false;
            }
            ok = ok && eng_checkpoint_destination(path) &&
                 g_rename(tmp, path) == 0;
        } else {
            close(fd);
        }
        if (!ok) {
            g_unlink(tmp);
        }
    }
#ifndef _WIN32
    /*
     * After rename, the new file is visible even if directory sync fails.
     * Never remove the newly published image in that case.
     */
    bool sync_failed = ok && fsync(dirfd) < 0;

    close(dirfd);
#ifdef __linux__
    close(lock_fd);
#endif
    if (sync_failed) {
        if (err_out) {
            *err_out = strdup("checkpoint published but directory sync failed");
        }
        return false;
    }
#endif
    if (ok) {
        return true;
    }
    if (err_out) {
        *err_out = strdup("could not publish standalone checkpoint");
    }
    return false;
}

bool ftl_engine_save(FemuBlockEngine *eng, const char *path, char **err_out)
{
    return eng_save(eng, path, false, err_out);
}

bool ftl_engine_save_checked(FemuBlockEngine *eng, const char *path,
                             char **err_out)
{
    return eng_save(eng, path, true, err_out);
}

/*
 * Both versions use native layout. Line records can be unaligned after
 * the single-byte page states, so copy them before accessing their fields.
 */
typedef struct EngLineRecord {
    int32_t ipc, vpc;
    uint64_t close_time, close_seq;
} EngLineRecord;

G_STATIC_ASSERT(sizeof(EngLineRecord) == 24);

typedef struct EngCheckpoint {
    FtlEngCkptHdr hdr;
    EngWearRecord wear;
    const uint8_t *erases;
    const uint8_t *map, *reverse, *pages, *lines, *ids, *payload;
    uint32_t counts[3];
} EngCheckpoint;

static const uint8_t *eng_take(const uint8_t **next, size_t *left,
                               uint64_t count, size_t width)
{
    const uint8_t *start = *next;

    if (count > *left / width) {
        return NULL;
    }
    *left -= count * width;
    *next += count * width;
    return start;
}

static int32_t eng_line_id(const EngCheckpoint *cp, size_t index)
{
    int32_t id;

    memcpy(&id, cp->ids + index * sizeof(id), sizeof(id));
    return id;
}

typedef struct EngLineUsage {
    uint64_t valid, invalid;
    bool listed;
} EngLineUsage;

static uint64_t eng_decode_entry(const uint8_t *table, uint64_t index)
{
    uint64_t value;

    memcpy(&value, table + index * sizeof(value), sizeof(value));
    return ~value;
}

/*
 * Matching every forward entry to a unique reverse entry and counting all
 * valid pages establishes the inverse without allocating a per-page bitmap.
 */
static bool eng_check_checkpoint_maps(struct ssd *ssd, const EngCheckpoint *cp,
                                      EngLineUsage *usage)
{
    const struct ssdparams *sp = &ssd->sp;
    uint64_t mapped = 0, valid = 0;

    for (uint64_t i = 0; i < cp->hdr.tt_pgs; i++) {
        struct ppa ppa = { .ppa = eng_decode_entry(cp->map, i) };
        size_t line = (i / sp->pgs_per_blk) % sp->blks_per_pl;
        uint64_t index;

        if (cp->pages[i] == PG_VALID) {
            usage[line].valid++;
            valid++;
        } else {
            if (eng_decode_entry(cp->reverse, i) != INVALID_LPN) {
                return false;
            }
            if (cp->pages[i] == PG_INVALID) {
                usage[line].invalid++;
            } else if (cp->pages[i] != PG_FREE) {
                return false;
            }
        }
        if (!mapped_ppa(&ppa)) {
            continue;
        }
        if (ppa.g.rsv || ppa.g.sec || ppa.g.ch >= (unsigned)sp->nchs ||
            ppa.g.lun >= (unsigned)sp->luns_per_ch ||
            ppa.g.pl >= (unsigned)sp->pls_per_lun ||
            ppa.g.blk >= (unsigned)sp->blks_per_pl ||
            ppa.g.pg >= (unsigned)sp->pgs_per_blk) {
            return false;
        }
        index = ppa2pgidx(ssd, &ppa);
        if (cp->pages[index] != PG_VALID ||
            eng_decode_entry(cp->reverse, index) != i) {
            return false;
        }
        mapped++;
    }
    return mapped == valid;
}

static bool eng_decode_checkpoint(struct ssd *ssd, GMappedFile *file,
                                  EngCheckpoint *cp, bool require_checked)
{
    const uint8_t *next = (const uint8_t *)g_mapped_file_get_contents(file);
    size_t left = g_mapped_file_get_length(file);
    const struct ssdparams *sp = &ssd->sp;
    FtlEngCkptHdr *h = &cp->hdr;
    const uint8_t *part;
    uint64_t total;
    g_autofree EngLineUsage *usage = NULL;

    part = eng_take(&next, &left, 1, sizeof(*h));
    if (!part) {
        return false;
    }
    memcpy(h, part, sizeof(*h));
    if (h->magic != FTL_ENG_CKPT_MAGIC ||
        (h->version != FTL_ENG_CKPT_CHECKED &&
         (require_checked || h->version != FTL_ENG_CKPT_VER)) ||
        h->fdp_enabled || h->tt_pgs != (uint64_t)sp->tt_pgs ||
        h->tt_lines != (uint64_t)sp->tt_lines ||
        h->wp_line_id < -1 || h->wp_line_id >= sp->tt_lines ||
        h->wp_ch < 0 || h->wp_ch >= sp->nchs ||
        h->wp_lun < 0 || h->wp_lun >= sp->luns_per_ch ||
        h->wp_pl < 0 || h->wp_pl >= sp->pls_per_lun ||
        h->wp_pg < 0 || h->wp_pg >= sp->pgs_per_blk ||
        h->wp_blk < 0 || h->wp_blk >= sp->blks_per_pl ||
        (h->wp_line_id >= 0 && h->wp_line_id != h->wp_blk)) {
        return false;
    }
    cp->map = eng_take(&next, &left, h->tt_pgs, sizeof(struct ppa));
    cp->reverse = eng_take(&next, &left, h->tt_pgs, sizeof(uint64_t));
    cp->pages = eng_take(&next, &left, h->tt_pgs, sizeof(struct nand_page));
    cp->lines = eng_take(&next, &left, h->tt_lines, sizeof(EngLineRecord));
    part = eng_take(&next, &left, 1, sizeof(cp->counts));
    if (!cp->map || !cp->reverse || !cp->pages || !cp->lines || !part) {
        return false;
    }
    memcpy(cp->counts, part, sizeof(cp->counts));
    total = (uint64_t)cp->counts[0] + cp->counts[1] + cp->counts[2];
    if (total + (h->wp_line_id >= 0) != h->tt_lines) {
        return false;
    }
    cp->ids = eng_take(&next, &left, total, sizeof(int32_t));
    cp->payload = eng_take(&next, &left,
                           ssd->payload_space ? ssd->ns_size_bytes : 0, 1);
    if (!cp->ids || !cp->payload) {
        return false;
    }
    if (h->version == FTL_ENG_CKPT_CHECKED) {
        g_autoptr(GChecksum) sum = g_checksum_new(G_CHECKSUM_SHA256);
        uint8_t digest[32];
        gsize len = sizeof(digest);
        size_t identity = sizeof(ssd->engine_config_sha256);

        if (left > identity + len) {
            part = eng_take(&next, &left, 1, sizeof(cp->wear));
            if (!part) {
                return false;
            }
            memcpy(&cp->wear, part, sizeof(cp->wear));
            if (cp->wear.magic != ENG_WEAR_MAGIC ||
                cp->wear.blocks != h->tt_pgs / sp->pgs_per_blk) {
                return false;
            }
            cp->erases = eng_take(&next, &left, cp->wear.blocks,
                                  sizeof(uint32_t));
            if (!cp->erases) {
                return false;
            }
        }
        if (left != identity + len ||
            memcmp(next, ssd->engine_config_sha256, identity)) {
            return false;
        }
        eng_checksum_bytes(sum,
                           (const uint8_t *)g_mapped_file_get_contents(file),
                           g_mapped_file_get_length(file) - len);
        g_checksum_get_digest(sum, digest, &len);
        if (memcmp(next + identity, digest, len)) {
            return false;
        }
    } else if (left) {
        return false;
    }

    usage = g_try_new0(EngLineUsage, h->tt_lines);
    if (!usage || !eng_check_checkpoint_maps(ssd, cp, usage)) {
        return false;
    }
    for (size_t i = 0; i < h->tt_lines; i++) {
        EngLineRecord record;

        memcpy(&record, cp->lines + i * sizeof(record), sizeof(record));
        if (record.ipc < 0 || record.vpc < 0 ||
            (uint64_t)record.ipc != usage[i].invalid ||
            (uint64_t)record.vpc != usage[i].valid) {
            return false;
        }
    }
    for (size_t i = 0; i < total; i++) {
        int32_t id = eng_line_id(cp, i);
        uint64_t used;

        if (id < 0 || id >= sp->tt_lines || usage[id].listed ||
            id == h->wp_line_id) {
            return false;
        }
        usage[id].listed = true;
        used = usage[id].valid + usage[id].invalid;
        if (i < cp->counts[0]) {
            if (used) {
                return false;
            }
        } else if (used != (uint64_t)sp->pgs_per_line ||
                   (i < cp->counts[0] + cp->counts[1]) !=
                   (usage[id].invalid == 0)) {
            return false;
        }
    }
    if (h->wp_line_id >= 0) {
        struct write_pointer wp = { 0 };
        uint64_t used = usage[h->wp_line_id].valid +
                        usage[h->wp_line_id].invalid;

        ssd_wp_reset(&wp, &ssd->lm.lines[h->wp_line_id]);
        for (uint64_t i = 0; i < used; i++) {
            struct ppa ppa = eng_cur_ppa(&wp);

            if (cp->pages[ppa2pgidx(ssd, &ppa)] == PG_FREE ||
                ssd_wp_step_raw(&ssd->sp, &wp, sp->pgs_per_blk)) {
                return false;
            }
        }
        if (wp.ch != h->wp_ch || wp.lun != h->wp_lun ||
            wp.pl != h->wp_pl || wp.pg != h->wp_pg) {
            return false;
        }
    }
    return true;
}

static void eng_install_checkpoint(struct ssd *ssd, const EngCheckpoint *cp)
{
    struct ssdparams *spp = &ssd->sp;
    FtlEngCkptHdr hdr = cp->hdr;
    size_t index = 0;
    const uint8_t *erases = cp->erases;

    /* Discard old buffered writes only once the full input is accepted. */
    while (!QTAILQ_EMPTY(&ssd->write_buffer)) {
        eng_drop_buffer_entry(ssd, QTAILQ_FIRST(&ssd->write_buffer));
    }
    eng_idle_resources(ssd);
    femu_dep_ring_reset(&ssd->model_dep_ring);
    memset(ssd->media_ops, 0, sizeof(ssd->media_ops));
    memset(ssd->media_plane_ops, 0, sizeof(ssd->media_plane_ops));
    ssd_checkpoint_maps_drop(ssd);
    memcpy(ssd->maptbl, cp->map, hdr.tt_pgs * sizeof(struct ppa));
    memcpy(ssd->rmap, cp->reverse, hdr.tt_pgs * sizeof(uint64_t));
    memcpy(ssd->pg_states, cp->pages, hdr.tt_pgs * sizeof(struct nand_page));
    if (ssd->payload_space) {
        ssd->eng_payload_incomplete = false;
        memcpy(ssd->payload_space, cp->payload, ssd->ns_size_bytes);
    }
    QTAILQ_INIT(&ssd->lm.free_line_list);
    QTAILQ_INIT(&ssd->lm.full_line_list);
    ssd->lm.free_line_cnt = cp->counts[0];
    ssd->lm.full_line_cnt = cp->counts[1];
    for (int i = 0; i < spp->tt_lines; i++) {
        struct line *ln = &ssd->lm.lines[i];
        EngLineRecord record;

        memcpy(&record, cp->lines + i * sizeof(record), sizeof(record));
        ln->ipc = record.ipc;
        ln->vpc = record.vpc;
        ln->close_time = record.close_time;
        ln->close_seq = record.close_seq;
        ln->pos = 0;
    }
    for (uint32_t i = 0; i < cp->counts[0]; i++) {
        struct line *ln = &ssd->lm.lines[eng_line_id(cp, index++)];

        QTAILQ_INSERT_TAIL(&ssd->lm.free_line_list, ln, entry);
    }
    for (uint32_t i = 0; i < cp->counts[1]; i++) {
        struct line *ln = &ssd->lm.lines[eng_line_id(cp, index++)];

        QTAILQ_INSERT_TAIL(&ssd->lm.full_line_list, ln, entry);
    }
    ssd->lm.victim_line_pq->size = 1 + (size_t)cp->counts[2];
    for (size_t k = 1; k <= cp->counts[2]; k++) {
        struct line *ln = &ssd->lm.lines[eng_line_id(cp, index++)];

        ssd->lm.victim_line_pq->d[k] = ln;
        ssd->lm.victim_line_pq->pri[k] = ssd->lm.victim_line_pq->getpri(ln);
        ln->pos = k;
    }

    /* Rebuild per-block ipc/vpc/wp. */
    for (int ch = 0; ch < spp->nchs; ch++) {
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                for (int b = 0; b < spp->blks_per_pl; b++) {
                    struct nand_block *blk =
                        &ssd->ch[ch].lun[lun].pl[pl].blk[b];

                    if (erases) {
                        memcpy(&blk->erase_cnt, erases, sizeof(blk->erase_cnt));
                        erases += sizeof(blk->erase_cnt);
                    } else {
                        blk->erase_cnt = 0;
                    }
                    blk->ipc = 0;
                    blk->vpc = 0;
                    blk->wp = 0;
                    for (int pg = 0; pg < spp->pgs_per_blk; pg++) {
                        if (blk->pg[pg].status == PG_VALID) {
                            blk->vpc++;
                            blk->wp = pg + 1;
                        } else if (blk->pg[pg].status == PG_INVALID) {
                            blk->ipc++;
                            blk->wp = pg + 1;
                        }
                    }
                }
            }
        }
    }

    /*
     * Older bodies lack wear history. The engine counts one bus write
     * per user page program, so this counter is recoverable from v1.
     */
    ssd->bus_write_pages = cp->erases ? cp->wear.bus_write_pages :
                                       hdr.nand_write_pages;
    ssd->oneshot_groups = cp->wear.oneshot_groups;
    ssd->oneshot_seals = cp->wear.oneshot_seals;
    ssd->oneshot_cut_lost = cp->wear.oneshot_cut_lost;
    ssd->eng_dram.row_hits = cp->wear.row_hits;
    ssd->eng_dram.row_empty = cp->wear.row_empty;
    ssd->eng_dram.row_conflicts = cp->wear.row_conflicts;
    ssd->model_now_ns = hdr.model_now_ns;
    ssd->host_write_pages = hdr.host_write_pages;
    ssd->nand_write_pages = hdr.nand_write_pages;
    ssd->gc_write_pages = hdr.gc_write_pages;
    ssd->total_erases = hdr.total_erases;
    ssd->victim_digest = hdr.victim_digest;
    ssd->gc_rng = hdr.gc_rng;
    ssd->lm.next_close_seq = hdr.next_close_seq;
    ssd->wp.curline = hdr.wp_line_id >= 0 ?
                      &ssd->lm.lines[hdr.wp_line_id] : NULL;
    ssd->wp.ch = hdr.wp_ch;
    ssd->wp.lun = hdr.wp_lun;
    ssd->wp.pl = hdr.wp_pl;
    ssd->wp.blk = hdr.wp_blk;
    ssd->wp.pg = hdr.wp_pg;
}

static bool eng_load(FemuBlockEngine *eng, const char *path, bool checked,
                     char **err_out)
{
    struct ssd *ssd = eng;
    EngCheckpoint cp = { 0 };
    g_autoptr(GMappedFile) file = NULL;

    if (ssd && path && *path && !ssd->fdp_enabled) {
#ifdef _WIN32
        file = g_mapped_file_new(path, false, NULL);
#else
        /*
         * Inspect and map the same descriptor. Opening a named pipe for
         * validation must not wait for a writer.
         */
        int fd = g_open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK, 0);

        if (fd >= 0) {
            struct stat st;

            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
                file = g_mapped_file_new_from_fd(fd, false, NULL);
            }
            close(fd);
        }
#endif
    }
    if (!file || !eng_decode_checkpoint(ssd, file, &cp, checked)) {
        if (err_out) {
            *err_out = strdup("unreadable or incompatible "
                              "standalone checkpoint");
        }
        return false;
    }
    eng_install_checkpoint(ssd, &cp);
    return true;
}

bool ftl_engine_load(FemuBlockEngine *eng, const char *path, char **err_out)
{
    return eng_load(eng, path, false, err_out);
}

bool ftl_engine_load_checked(FemuBlockEngine *eng, const char *path,
                             char **err_out)
{
    return eng_load(eng, path, true, err_out);
}

static bool eng_inv_fail(char **err_out, const char *fmt, ...)
    G_GNUC_PRINTF(2, 3);

static bool eng_inv_fail(char **err_out, const char *fmt, ...)
{
    if (err_out) {
        va_list ap;
        char *msg = NULL;

        va_start(ap, fmt);
        msg = g_strdup_vprintf(fmt, ap);
        va_end(ap);
        *err_out = msg;
    }
    return false;
}

static bool eng_has_page_bijection(const struct ssd *ssd)
{
    return ssd->sp.iu_pages <= 1 &&
           (!ssd->mapping || !strcmp(ssd->mapping->name, "page")) &&
           !ssd_parity_on(&ssd->sp) && !ssd->tp_on;
}

static bool eng_check_active_block(struct ssd *ssd, int ch, int lun, int pl,
                                   int blk_id, uint64_t *valid_out,
                                   uint64_t *invalid_out, char **err_out)
{
    const struct ssdparams *spp = &ssd->sp;
    const struct nand_block *blk = &ssd->ch[ch].lun[lun].pl[pl].blk[blk_id];
    int vpc = 0;
    int ipc = 0;
    int max_used = 0;

    for (int pg = 0; pg < spp->pgs_per_blk; pg++) {
        int st = blk->pg[pg].status;

        if (st == PG_VALID) {
            if (eng_has_page_bijection(ssd)) {
                struct ppa ppa = { .ppa = 0 };
                struct ppa mppa;
                uint64_t lpn;

                ppa.g.ch = ch;
                ppa.g.lun = lun;
                ppa.g.pl = pl;
                ppa.g.blk = blk_id;
                ppa.g.pg = pg;
                lpn = get_rmap_ent(ssd, &ppa);
                if (lpn >= (uint64_t)spp->tt_pgs) {
                    return eng_inv_fail(err_out,
                                        "valid page (%d,%d,%d,%d,%d) has bad "
                                        "rmap %" PRIu64,
                                        ch, lun, pl, blk_id, pg, lpn);
                }
                mppa = get_maptbl_ent(ssd, lpn);
                if (mppa.ppa != ppa.ppa) {
                    return eng_inv_fail(err_out,
                                        "rmap/map mismatch at LPN %" PRIu64,
                                        lpn);
                }
            }
            vpc++;
            max_used = pg + 1;
        } else if (st == PG_INVALID) {
            if (eng_has_page_bijection(ssd)) {
                struct ppa ppa = { .ppa = 0 };
                uint64_t lpn;

                ppa.g.ch = ch;
                ppa.g.lun = lun;
                ppa.g.pl = pl;
                ppa.g.blk = blk_id;
                ppa.g.pg = pg;
                lpn = get_rmap_ent(ssd, &ppa);
                if (lpn != INVALID_LPN) {
                    return eng_inv_fail(err_out,
                                        "invalid page (%d,%d,%d,%d,%d) "
                                        "retains rmap %" PRIu64,
                                        ch, lun, pl, blk_id, pg, lpn);
                }
            }
            ipc++;
            max_used = pg + 1;
        } else if (st != PG_FREE) {
            return eng_inv_fail(err_out, "unknown page status %d", st);
        }
    }
    if (vpc != blk->vpc || ipc != blk->ipc) {
        return eng_inv_fail(err_out,
                            "block (%d,%d,%d,%d) counts vpc=%d/%d ipc=%d/%d",
                            ch, lun, pl, blk_id, vpc, blk->vpc, ipc,
                            blk->ipc);
    }
    if (blk->wp < max_used || blk->wp > spp->pgs_per_blk) {
        return eng_inv_fail(err_out,
                            "block (%d,%d,%d,%d) wp=%d outside [%d,%d]",
                            ch, lun, pl, blk_id, blk->wp, max_used,
                            spp->pgs_per_blk);
    }
    *valid_out += (uint64_t)vpc;
    *invalid_out += (uint64_t)ipc;
    return true;
}

bool ftl_engine_check_invariants(FemuBlockEngine *eng, char **err_out)
{
    struct ssd *ssd = eng;
    const struct ssdparams *spp;
    uint64_t total_valid_phys = 0;

    if (err_out) {
        *err_out = NULL;
    }
    if (!ssd) {
        return eng_inv_fail(err_out, "NULL engine");
    }
    spp = &ssd->sp;

    if (!ssd->fdp_enabled) {
        g_autofree uint8_t *seen = g_new0(uint8_t, MAX(spp->tt_lines, 1));
        struct line *ln;
        uint32_t free_cnt = 0;
        uint32_t full_cnt = 0;

        QTAILQ_FOREACH(ln, &ssd->lm.free_line_list, entry) {
            if (ln->id < 0 || ln->id >= spp->tt_lines || seen[ln->id]++) {
                return eng_inv_fail(err_out, "duplicate/bad free line %d",
                                    ln->id);
            }
            if (ln->vpc != 0 || ln->ipc != 0) {
                return eng_inv_fail(err_out,
                                    "free line %d non-empty vpc=%d ipc=%d",
                                    ln->id, ln->vpc, ln->ipc);
            }
            free_cnt++;
        }
        QTAILQ_FOREACH(ln, &ssd->lm.full_line_list, entry) {
            if (ln->id < 0 || ln->id >= spp->tt_lines || seen[ln->id]++) {
                return eng_inv_fail(err_out, "duplicate/bad full line %d",
                                    ln->id);
            }
            full_cnt++;
        }
        for (size_t i = 1; i < ssd->lm.victim_line_pq->size; i++) {
            ln = ssd->lm.victim_line_pq->d[i];
            if (!ln || ln->id < 0 || ln->id >= spp->tt_lines ||
                seen[ln->id]++) {
                return eng_inv_fail(err_out, "duplicate/bad victim line");
            }
        }
        {
            const struct write_pointer *wps[] = {
                &ssd->wp, &ssd->hot_wp, &ssd->gc_wp, &ssd->log_wp,
                &ssd->tp_wp,
            };

            for (size_t w = 0; w < ARRAY_SIZE(wps); w++) {
                if (wps[w]->curline) {
                    int id = wps[w]->curline->id;

                    if (id < 0 || id >= spp->tt_lines || seen[id]++) {
                        return eng_inv_fail(err_out,
                                            "open wp line %d double-owned",
                                            id);
                    }
                }
            }
        }
        if (ssd->pace_line) {
            int id = ssd->pace_line->id;

            if (id < 0 || id >= spp->tt_lines || seen[id]++) {
                return eng_inv_fail(err_out, "pace_line %d double-owned", id);
            }
        }
        for (int b = 0; b < spp->tt_lines; b++) {
            ln = &ssd->lm.lines[b];
            if (ln->retired || ln->spare || ln->reserve) {
                if (seen[b]++) {
                    return eng_inv_fail(err_out,
                                        "special line %d also on active list",
                                        b);
                }
            }
        }
        if ((int)free_cnt != ssd->lm.free_line_cnt ||
            (int)full_cnt != ssd->lm.full_line_cnt) {
            return eng_inv_fail(err_out, "line list count mismatch");
        }
        for (int b = 0; b < spp->tt_lines; b++) {
            uint64_t lv = 0;
            uint64_t li = 0;

            if (seen[b] != 1) {
                return eng_inv_fail(err_out,
                                    "line %d ownership count %u != 1",
                                    b, seen[b]);
            }
            ln = &ssd->lm.lines[b];
            if (ln->retired || ln->spare || ln->reserve) {
                continue;
            }
            /* Skip faulting in untouched sparse pages of clean free lines. */
            if (ssd->sparse_maps && ln->vpc == 0 && ln->ipc == 0 &&
                ssd->wp.curline != ln && ssd->hot_wp.curline != ln &&
                ssd->gc_wp.curline != ln) {
                continue;
            }
            for (int ch = 0; ch < spp->nchs; ch++) {
                for (int lun = 0; lun < spp->luns_per_ch; lun++) {
                    for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                        if (!eng_check_active_block(ssd, ch, lun, pl, b, &lv,
                                                    &li, err_out)) {
                            return false;
                        }
                    }
                }
            }
            if ((int)lv != ln->vpc || (int)li != ln->ipc) {
                return eng_inv_fail(err_out,
                                    "line %d sum vpc=%" PRIu64 "/%d ipc=%"
                                    PRIu64 "/%d", b, lv, ln->vpc, li,
                                    ln->ipc);
            }
            total_valid_phys += lv;
        }
    } else {
        for (uint16_t g = 0; g < ssd->nrg; g++) {
            FemuReclaimGroup *rg = &ssd->rg[g];
            struct ru_mgmt *rm = rg->ru_mgmt;
            g_autofree uint8_t *seen = g_new0(uint8_t, MAX(rg->tt_nru, 1));
            FemuReclaimUnit *ru;
            uint64_t free_cnt = 0;

            QTAILQ_FOREACH(ru, &rm->free_ru_list, entry) {
                if ((int)ru->ruidx >= rg->tt_nru || seen[ru->ruidx]++) {
                    return eng_inv_fail(err_out, "bad free RU %u", ru->ruidx);
                }
                free_cnt++;
            }
            QTAILQ_FOREACH(ru, &rm->full_ru_list, entry) {
                if ((int)ru->ruidx >= rg->tt_nru || seen[ru->ruidx]++) {
                    return eng_inv_fail(err_out, "bad full RU %u", ru->ruidx);
                }
            }
            for (size_t i = 1; i < rm->victim_ru_pq->size; i++) {
                ru = rm->victim_ru_pq->d[i];
                if (!ru || (int)ru->ruidx >= rg->tt_nru ||
                    seen[ru->ruidx]++) {
                    return eng_inv_fail(err_out, "bad victim RU");
                }
            }
            for (uint16_t h = 0; h < ssd->nruhs; h++) {
                FemuRuHandle *ruh = &ssd->ruhs[h];

                FemuReclaimUnit *open[] = {
                    ruh->rus ? ruh->rus[g] : NULL,
                    ruh->gc_rus ? ruh->gc_rus[g] : NULL,
                };

                for (size_t j = 0; j < G_N_ELEMENTS(open); j++) {
                    ru = open[j];
                    if (ru && (ru->rgidx != g || ru->ruidx >= rg->tt_nru ||
                               ru != &rg->rus[ru->ruidx] || ru->ruh != ruh ||
                               seen[ru->ruidx]++)) {
                        return eng_inv_fail(err_out,
                                            "RG %u handle %u invalid open RU",
                                            g, h);
                    }
                }
            }
            if (free_cnt != rm->free_ru_cnt) {
                return eng_inv_fail(err_out, "RU free count mismatch");
            }
            for (int u = 0; u < rg->tt_nru; u++) {
                uint64_t uv = 0;
                uint64_t ui = 0;

                if (seen[u] != 1) {
                    return eng_inv_fail(err_out,
                                        "RG %u RU %d ownership %u != 1",
                                        g, u, seen[u]);
                }
                ru = &rg->rus[u];
                if (ssd->sparse_maps && ru->vpc == 0 && ru->ipc == 0) {
                    continue;
                }
                for (int li = 0; li < ru->n_lines; li++) {
                    int b = ru->lines[li]->id;
                    uint64_t lv = 0;
                    uint64_t l_i = 0;

                    for (int ch = rg->ch0; ch < rg->ch0 + rg->nch; ch++) {
                        for (int lun = rg->lun0; lun < rg->lun0 + rg->nlun;
                             lun++) {
                            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                                if (!eng_check_active_block(ssd, ch, lun, pl,
                                                            b, &lv, &l_i,
                                                            err_out)) {
                                    return false;
                                }
                            }
                        }
                    }
                    uv += lv;
                    ui += l_i;
                }
                if ((int)uv != ru->vpc || (int)ui != ru->ipc) {
                    return eng_inv_fail(err_out, "RG %u RU %d vpc/ipc drift",
                                        g, u);
                }
                total_valid_phys += uv;
            }
        }
    }

    if (!ssd->sparse_maps && eng_has_page_bijection(ssd)) {
        uint64_t mapped_lpns = 0;

        for (uint64_t lpn = 0; lpn < (uint64_t)spp->tt_pgs; lpn++) {
            struct ppa ppa = get_maptbl_ent(ssd, lpn);

            if (!mapped_ppa(&ppa)) {
                continue;
            }
            if ((int)ppa.g.ch >= spp->nchs ||
                (int)ppa.g.lun >= spp->luns_per_ch ||
                (int)ppa.g.pl >= spp->pls_per_lun ||
                (int)ppa.g.blk >= spp->blks_per_pl ||
                (int)ppa.g.pg >= spp->pgs_per_blk) {
                return eng_inv_fail(err_out,
                                    "LPN %" PRIu64 " maps out of bounds",
                                    lpn);
            }
            if (ssd->ch[ppa.g.ch].lun[ppa.g.lun].pl[ppa.g.pl]
                    .blk[ppa.g.blk].pg[ppa.g.pg].status != PG_VALID) {
                return eng_inv_fail(err_out,
                                    "LPN %" PRIu64 " maps non-valid page",
                                    lpn);
            }
            if (get_rmap_ent(ssd, &ppa) != lpn) {
                return eng_inv_fail(err_out,
                                    "LPN %" PRIu64 " forward/reverse mismatch",
                                    lpn);
            }
            mapped_lpns++;
        }
        if (mapped_lpns != total_valid_phys) {
            return eng_inv_fail(err_out,
                                "mapped LPNs %" PRIu64 " != valid pages %"
                                PRIu64, mapped_lpns, total_valid_phys);
        }
    }
    return true;
}
