/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Standalone unit test for FemuDramModel (hw/femu/inc/femu-dram.h).
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include "../inc/femu-dram.h"

static int ntests;
static int failures;

static void check(const char *what, uint64_t got, uint64_t want)
{
    ntests++;
    if (got == want) {
        printf("ok %d - %s (%" PRIu64 ")\n", ntests, what, got);
    } else {
        printf("not ok %d - %s: got %" PRIu64 " want %" PRIu64 "\n",
               ntests, what, got, want);
        failures++;
    }
}

int main(void)
{
    FemuDramModel d;
    uint64_t t;

    setvbuf(stdout, NULL, _IOLBF, 0);

    /* Validation of bank counts and row sizes */
    check("reject non-pow2 banks",
          femu_dram_init(&d, 6, 8192, 14, 14, 14, 0), 0);
    check("reject >64 banks",
          femu_dram_init(&d, 128, 8192, 14, 14, 14, 0), 0);
    check("reject small row_bytes",
          femu_dram_init(&d, 8, 256, 14, 14, 14, 0), 0);
    check("accept 4 banks, 4096 B row",
          femu_dram_init(&d, 4, 4096, 15, 15, 12, 0), 1);

    /*
     * Bank 0 closed row: tRCD (15) + tCL (12) = 27 ns.
     * Same row in bank 0: row hit tCL (12) after 27 = 39 ns.
     * Different row in bank 0 (addr = 4 * 4096 = 16384 -> row_idx=4, bank=0,
     * row=1): row conflict tRP (15) + tRCD (15) + tCL (12) = 42 after 39 = 81.
     * Bank 1 (addr = 4096 -> row_idx=1, bank=1, row=0) at stime=0 runs in
     * parallel on bank 1: closed row = 27 ns!
     */
    t = femu_dram_access(&d, 0, 2048, 0);
    check("bank 0 closed-row activate + CAS", t, 27);
    check("row_empty == 1", d.row_empty, 1);

    t = femu_dram_access(&d, 2048, 2048, 0);
    check("bank 0 open-row hit pays tCL only", t, 39);
    check("row_hits == 1", d.row_hits, 1);

    t = femu_dram_access(&d, 4 * 4096, 4096, 0);
    check("bank 0 row conflict pays tRP + tRCD + tCL", t, 81);
    check("row_conflicts == 1", d.row_conflicts, 1);

    t = femu_dram_access(&d, 4096, 4096, 0);
    check("bank 1 runs in parallel with busy bank 0", t, 27);
    check("row_empty == 2", d.row_empty, 2);

    /*
     * Shared data bus contention (mbps = 10000 -> 10 GB/s -> 4096 B = 410 ns).
     * Two parallel banks (bank 0 at 0, bank 1 at 8192) issued at t=0:
     *   bank 0: cmd [0, 28), bus [28, 438)
     *   bank 1: cmd [0, 28), waits for shared bus -> bus [438, 848)
     */
    check("init 4 banks, 8192 B row, 10000 MB/s bus",
          femu_dram_init(&d, 4, 8192, 14, 14, 14, 10000), 1);
    t = femu_dram_access(&d, 0, 4096, 0);
    check("bank 0 + shared bus", t, 28 + 410);
    t = femu_dram_access(&d, 8192, 4096, 0);
    check("bank 1 serializes data burst on shared bus", t, 28 + 410 + 410);

    /* Multi-row spanning access [6144, 6144 + 4096) crosses bank 0 -> bank 1 */
    femu_dram_reset(&d);
    t = femu_dram_access(&d, 6144, 4096, 100);
    /*
     * chunk 1: 2048 B on bank 0 -> 100 + 28 + 205 = 333;
     * chunk 2: 2048 B on bank 1 -> cmd 128, bus waits for 333 + 205 = 538
     */
    check("cross-row access spans bank 0 and bank 1", t, 538);

    printf("1..%d\n", ntests);
    return failures ? 1 : 0;
}
