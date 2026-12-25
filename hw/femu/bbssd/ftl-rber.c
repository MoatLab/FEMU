/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Raw bit error model of host reads (rber_ppb).
 *
 * A synthetic, uncalibrated model of the read tail that retries and soft
 * decode cause. Each codeword of a page passes or fails each decode attempt
 * with a chance from a Poisson CDF of its expected bit errors. A failed
 * attempt costs one more page read on the same LUN and channel. A codeword
 * that no decode corrects fails the read; the model never changes data.
 *
 *   lambda   = min(rber * 2^(PE/pe_d + age/age_d + reads/rd_d) * bits, cap)
 *   lambda_k = lambda * (f + (1 - f) * gain^-k)       k = 0 .. rr_steps
 *   codeword passes attempt k when u < F(hard_bits; lambda_k)
 *   soft decode passes when u < F(soft_bits; lambda_rr_steps)
 */

#include "qemu/osdep.h"
#include <math.h>
#include "ftl.h"
#include "ftl-internal.h"
#include "ftl-rber-math.h"

/*
 * The next decode draw in [0, 1): the top 53 bits of the generator, or the
 * next value of a qtest script. A script that runs short gives 1.0, which
 * fails every attempt, and is counted.
 */
static double rber_draw(struct ssd *ssd)
{
    if (unlikely(ssd->rber_scripted)) {
        if (ssd->rber_script_pos < ssd->rber_script_len) {
            return ssd->rber_script[ssd->rber_script_pos++];
        }
        ssd->rber_script_short++;
        return 1.0;
    }
    return rber_unit(rber_splitmix(&ssd->rber_rng));
}

/* ln(j) for j up to the largest threshold, filled once at realize */
static double rber_logj[FTL_RBER_BITS_MAX + 1];

void ftl_rber_init_tables(void)
{
    static gsize done;

    /* once per process: a running FTL may read the table meanwhile */
    if (g_once_init_enter(&done)) {
        rber_fill_logj(rber_logj, FTL_RBER_BITS_MAX);
        g_once_init_leave(&done, 1);
    }
}

/* Precompute SSD-constant RBER log2 / reciprocal terms once per ssd. */
static void rber_prepare_consts(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t bits = (uint64_t)spp->ecc_cw_bytes * 8;
    double cap = fmin(4.0 * MAX(spp->ecc_hard_bits, spp->ecc_soft_bits),
                      (double)bits);

    ssd->rber_base_lg = (bits > 0 && spp->rber_ppb > 0) ?
        log2((double)spp->rber_ppb / 1e9) + log2((double)bits) : -INFINITY;
    ssd->rber_cap = cap;
    ssd->rber_cap_lg = cap > 0.0 ? log2(cap) : -INFINITY;
    ssd->rber_inv_pe_double = spp->rber_pe_double ?
                              1.0 / (double)spp->rber_pe_double : 0.0;
    ssd->rber_inv_age_double = spp->rber_age_double_sec ?
                               1.0 / (double)spp->rber_age_double_sec : 0.0;
    ssd->rber_inv_read_double = spp->rber_read_double ?
                                1.0 / (double)spp->rber_read_double : 0.0;
    /* Cross-temp Vth shift: every 15 C |T_write - T_read| doubles RBER. */
    ssd->rber_temp_lg = (spp->rber_write_temp_c && spp->rber_read_temp_c &&
                         spp->rber_write_temp_c != spp->rber_read_temp_c) ?
        fabs((double)spp->rber_write_temp_c -
             (double)spp->rber_read_temp_c) / 15.0 : 0.0;
    ssd->rber_const_ready = true;
}

/* the expected bit errors of one codeword of the page at @ppa */
static double rber_lambda(struct ssd *ssd, struct ppa *ppa, uint64_t now,
                          uint64_t reads)
{
    struct ssdparams *spp = &ssd->sp;
    struct line *line = get_line(ssd, ppa);
    double lg;

    if (unlikely(!ssd->rber_const_ready)) {
        rber_prepare_consts(ssd);
    }
    lg = ssd->rber_base_lg + ssd->rber_temp_lg;

    if (spp->rber_pe_double) {
        lg += (double)get_blk(ssd, ppa)->erase_cnt * ssd->rber_inv_pe_double;
    }
    if (spp->rber_age_double_sec) {
        uint64_t from = spp->pd_open_age ? line->open_time : line->close_time;
        double age = (double)ssd_data_age_ns(ssd, from, now) / 1e9;

        if (ssd->rber_age_temp_k && ssd->retention_factor) {
            uint64_t end = now + ssd->age_off;

            if (from && end > from) {
                age *= ssd->retention_factor(ssd->ctrl_opaque, now, end - from);
            }
        }
        if (ssd->rber_age_pe) {
            age *= 1.0 + (double)get_blk(ssd, ppa)->erase_cnt /
                         ssd->rber_age_pe;
        }
        lg += age * ssd->rber_inv_age_double;
    }
    if (spp->rber_read_double) {
        lg += (double)reads * ssd->rber_inv_read_double;
    }
    /* compare in log2 so a large exponent never overflows exp2() */
    return lg >= ssd->rber_cap_lg ? ssd->rber_cap : exp2(lg);
}

/*
 * ssd_rber_read - extra decode work of one host page read
 * @done: when the first read of the page ends
 * @reads: block reads before this one
 *
 * Draws the decode outcome of each codeword, then books each retry and soft
 * pass as a page read after the one before. Returns the time the page data
 * is ready.
 *
 * With rrl, the Read Recovery Level bounds the recovery: level 9 has no
 * soft decode, level 15 (Fast Fail) one hard decode. A codeword that no
 * decode corrects fails the read, at every level: ssd_read() sees
 * rber_failed. rber_timing_only keeps the old rule, which charges the
 * time and lets the read pass.
 */
/* Book one LDPC decode pass onto the earliest-available decoder lane. */
static void rber_book_ldpc(struct ssd *ssd, uint64_t *done,
                           uint64_t *decode_ns, uint64_t cost)
{
    struct ssdparams *spp = &ssd->sp;
    uint32_t best_d = 0;
    uint64_t start = *done;
    uint64_t avail;

    if (!cost) {
        return;
    }
    if (!spp->ldpc_decoders) {
        *done += cost;
        *decode_ns += cost;
        return;
    }
    avail = ssd->ldpc_avail_ns[0];
    for (uint32_t d = 1; d < spp->ldpc_decoders; d++) {
        if (ssd->ldpc_avail_ns[d] < avail) {
            avail = ssd->ldpc_avail_ns[d];
            best_d = d;
        }
    }
    if (avail > start) {
        uint64_t qwait = avail - start;

        start = avail;
        *decode_ns += qwait;
        ssd->ldpc_contended++;
        ssd->ldpc_wait_ns += qwait;
    }
    *done = start + cost;
    *decode_ns += cost;
    ssd->ldpc_avail_ns[best_d] = *done;
}

uint64_t ssd_rber_read(struct ssd *ssd, struct ppa *ppa, const NandLoc *loc,
                       uint64_t done, uint64_t reads)
{
    struct ssdparams *spp = &ssd->sp;
    uint32_t cws = (uint64_t)spp->secs_per_pg * spp->secsz / spp->ecc_cw_bytes;
    double lam = rber_lambda(ssd, ppa, done, reads);
    double f = spp->rr_floor_pct / 100.0;
    double hard[FTL_RBER_STEPS_MAX + 1];
    double soft = 0;
    double soft_prob[9];
    bool soft_prob_ready = false;
    uint32_t max_soft_step = 0;
    uint64_t first = done;
    uint32_t retries = 0;
    uint8_t finished[FTL_RBER_STEPS_MAX + 1] = { 0 };
    uint32_t computed = 0;
    uint32_t soft_cws = 0;
    uint64_t decode_ns = 0;
    bool limit = false;
    double att = 1.0;
    int level = (ssd->rrl_enabled && ssd->rrl_read && ssd->rrl_level_ptr) ?
                qatomic_read(ssd->rrl_level_ptr) : FTL_RRL_DEFAULT;
    uint32_t steps = level >= FTL_RRL_FAST_FAIL ? 0 : spp->rr_steps;
    bool soft_ok = level <= FTL_RRL_DEFAULT && spp->ecc_soft_bits;
    uint64_t bidx = (((uint64_t)ppa->g.ch * spp->luns_per_ch + ppa->g.lun) *
                     spp->pls_per_lun + ppa->g.pl) * spp->blks_per_pl +
                    ppa->g.blk;
    uint32_t start_k = 0;

    if (spp->vth_tracker_mode == 1 && ssd->vth_blk_step &&
        bidx < (uint64_t)spp->tt_blks) {
        start_k = MIN((uint32_t)ssd->vth_blk_step[bidx], steps);
    }

    for (uint32_t i = 0; i < cws; i++) {
        uint32_t depth = steps;
        bool hard_ok = false;

        for (uint32_t k = 0; k <= steps; k++) {
            /* Compute each probability once, only if a codeword needs it. */
            if (k == computed) {
                double mean = lam * (f + (1 - f) * att);

                hard[k] = rber_cdf(spp->ecc_hard_bits, mean, rber_logj);
                att /= spp->rr_gain;
                computed++;
            }
            if (k < start_k) {
                continue;
            }
            if (rber_pass(rber_draw(ssd), hard[k])) {
                depth = k;
                hard_ok = true;
                break;
            }
        }
        finished[depth]++;
        retries = MAX(retries, depth);
        if (hard_ok) {
            continue;
        }
        /*
         * Nothing corrected the codeword: the read fails, as on a drive
         * (Unrecovered Read Error), unless rber_timing_only keeps the old
         * rule that charges time only.
         */
        if (soft_ok) {
            double last = att * spp->rr_gain;
            double eff_lam = lam * (f + (1 - f) * last);
            bool cw_ok = false;

            if (spp->ldpc_soft_steps > 0) {
                uint32_t nsteps = MIN(spp->ldpc_soft_steps, 8U);
                double u = rber_draw(ssd);
                uint32_t cw_step = nsteps;

                if (!soft_prob_ready) {
                    uint32_t span = spp->ecc_soft_bits > spp->ecc_hard_bits ?
                        spp->ecc_soft_bits - spp->ecc_hard_bits : 0;

                    for (uint32_t st = 1; st <= nsteps; st++) {
                        uint32_t sbits = spp->ecc_hard_bits +
                                         (span * st) / nsteps;

                        soft_prob[st] = rber_cdf(sbits, eff_lam, rber_logj);
                    }
                    soft_prob_ready = true;
                }
                for (uint32_t st = 1; st <= nsteps; st++) {
                    if (rber_pass(u, soft_prob[st])) {
                        cw_ok = true;
                        cw_step = st;
                        break;
                    }
                }
                max_soft_step = MAX(max_soft_step, cw_step);
            } else {
                if (!soft_cws) {
                    soft = rber_cdf(spp->ecc_soft_bits, eff_lam, rber_logj);
                }
                cw_ok = rber_pass(rber_draw(ssd), soft);
            }
            soft_cws++;
            if (!cw_ok) {
                limit = true;
                ssd->rber_failed |= !ssd->sp.rber_timing_only;
            }
        } else if (level > FTL_RRL_DEFAULT) {
            /* the level stops here: the read fails */
            ssd->rber_failed = true;
            limit = true;
        } else {
            limit = true;
            ssd->rber_failed |= !ssd->sp.rber_timing_only;
        }
    }

    {
        uint32_t actual_retries = retries > start_k ? retries - start_k : 0;

        if (actual_retries) {
            qatomic_set(&ssd->rber_ctr[0], ssd->rber_ctr[0] + 1);
            qatomic_set(&ssd->rber_ctr[1], ssd->rber_ctr[1] + actual_retries);
        }
    }
    if (soft_cws) {
        qatomic_set(&ssd->rber_ctr[2], ssd->rber_ctr[2] + 1);
    }
    if (!limit && (retries || soft_cws) && ssd->rber_recovered != UINT64_MAX) {
        qatomic_set(&ssd->rber_recovered, ssd->rber_recovered + 1);
    }
    if (limit) {
        qatomic_set(&ssd->rber_ctr[3], ssd->rber_ctr[3] + 1);
    }
    /*
     * Proactive ECC-triggered read reclaim: when read_reclaim_limit is
     * enabled and a read hits soft-decode or maximum read-retry depth, queue
     * the line for background refresh before hard-read errors accumulate.
     */
    if (spp->read_reclaim_limit && !ssd->read_reclaim_line &&
        (soft_cws > 0 || (spp->rr_steps > 0 && retries >= spp->rr_steps))) {
        ssd->read_reclaim_line = get_line(ssd, ppa);
        ssd->reclaim_why = RECLAIM_READS;
    }
    /* Update online Vth step estimate and account saved retry senses. */
    if (spp->vth_tracker_mode == 1 && ssd->vth_blk_step &&
        bidx < (uint64_t)spp->tt_blks) {
        if (start_k > 0) {
            ssd->vth_steps_saved += start_k;
        }
        if (retries > start_k) {
            ssd->vth_blk_step[bidx] = (uint8_t)MIN(retries, steps);
        }
    } else if (spp->vth_tracker_mode == 2 && retries > 0) {
        /* Oracle upper bound jumps directly to the passing step in 1 sense. */
        ssd->vth_steps_saved += retries;
        start_k = retries;
    }
    /* Charge Vth register setup once when starting at a non-default step. */
    if (start_k > 0) {
        done += spp->rr_set_ns;
    }
    /* Corrected codewords leave the decoder before the next retry. */
    for (uint32_t k = start_k; k <= retries; k++) {
        uint64_t extra = (uint64_t)k * ssd->rr_depth_ns;
        uint64_t cost = (uint64_t)cws * (spp->ecc_hard_cw_ns + extra);

        if (k > start_k) {
            done = ssd_media_read_pass(ssd, ppa, loc, done + spp->rr_set_ns);
        }
        rber_book_ldpc(ssd, &done, &decode_ns, cost);
        cws -= finished[k];
    }
    if (soft_cws) {
        uint64_t cost = (uint64_t)soft_cws * spp->ecc_soft_cw_ns;

        if (spp->ldpc_soft_steps > 0) {
            uint32_t soft_steps = MAX(1U, max_soft_step);

            for (uint32_t st = 0; st < soft_steps; st++) {
                done = ssd_media_read_pass(ssd, ppa, loc, done);
                rber_book_ldpc(ssd, &done, &decode_ns, spp->ldpc_soft_step_ns);
            }
            ssd->rber_soft_steps_total += soft_steps;
        } else {
            for (uint32_t s = 0; s < spp->rr_soft_senses; s++) {
                done = ssd_media_read_pass(ssd, ppa, loc, done);
            }
        }
        done += spp->rr_soft_ns;
        rber_book_ldpc(ssd, &done, &decode_ns, cost);
    }
    if (ssd->wc_on) {
        ssd->wc_last.ns[FEMU_WAIT_ECC] += decode_ns;
        ssd->wc_last.ns[FEMU_WAIT_RETRY] += done - first - decode_ns;
    }
    qatomic_set(&ssd->rber_last_extra_ns, done - first);
    return done;
}

/* the C0h counters; the FTL thread writes them, the main loop reads them */
void ssd_rber_counters(struct ssd *ssd, uint64_t out[4])
{
    for (int i = 0; i < 4; i++) {
        out[i] = ssd ? qatomic_read(&ssd->rber_ctr[i]) : 0;
    }
}
