/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef FEMU_ZNS_TIMING_H
#define FEMU_ZNS_TIMING_H

#include "../nand/nand.h"
#include "../nand/nand-media.h"

/*
 * loc->pg is the first page of the program, including for partial
 * wordlines. The suspend scheduler needs the entire dependency range.
 */
static inline void zns_program_span(NandLoc *loc, uint32_t pages,
                                    uint32_t secs_per_page)
{
    loc->prog_npg = pages;
    loc->xfer_secs = pages > 1 ? pages * secs_per_page : 0;
}

/*
 * A ZNS program writes one page of every type of a wordline at once, so its
 * single program time stays. (A flush after a partial eviction may start
 * mid-wordline and still pays one program time.) A read takes one page.
 * Its type sets its time: page pg has type pg % flash_type, where flash_type
 * counts pages per wordline. The shared table gives the spread between types,
 * scaled so that their mean is the read latency of the flash type, which
 * zns_pg_rd_lat may set.
 */
static inline void zns_read_page_types(NandMediaConfig *cfg, int ft,
                                       int64_t mean_ns)
{
    int64_t sum = 0;
    int p;

    init_nand_flash(NULL);
    for (p = 0; p < ft; p++) {
        sum += get_page_read_latency(ft, p);
    }
    if (sum <= 0) {
        return;     /* no table: realize refuses this type */
    }
    for (p = 0; p < ft; p++) {
        double ns = (double)mean_ns * get_page_read_latency(ft, p) *
                    ft / sum + 0.5;

        cfg->timing.rd_table_ns[ft][p] = ns >= 0x1p63 ? INT64_MAX :
                                        (int64_t)ns;
    }
}

#endif
