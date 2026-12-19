/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Pure zone geometry, striping, and block-capacity arithmetic for ZNS
 * (hw/femu/zns/zns-math.h).
 */

#include "qemu/osdep.h"
#include "hw/femu/zns/zns-math.h"

static void test_zone_span(void)
{
    uint32_t ch_lo, lun_lo, blk;

    /* 8 ch x 4 lun, 2 ch x 2 lun per zone -> 4 ch groups x 2 lun groups = 8 */
    zns_math_zone_span(0, 8, 4, 2, 2, &ch_lo, &lun_lo, &blk);
    g_assert_cmpuint(ch_lo, ==, 0);
    g_assert_cmpuint(lun_lo, ==, 0);
    g_assert_cmpuint(blk, ==, 0);

    zns_math_zone_span(3, 8, 4, 2, 2, &ch_lo, &lun_lo, &blk);
    g_assert_cmpuint(ch_lo, ==, 6);
    g_assert_cmpuint(lun_lo, ==, 0);
    g_assert_cmpuint(blk, ==, 0);

    zns_math_zone_span(4, 8, 4, 2, 2, &ch_lo, &lun_lo, &blk);
    g_assert_cmpuint(ch_lo, ==, 0);
    g_assert_cmpuint(lun_lo, ==, 2);
    g_assert_cmpuint(blk, ==, 0);

    zns_math_zone_span(7, 8, 4, 2, 2, &ch_lo, &lun_lo, &blk);
    g_assert_cmpuint(ch_lo, ==, 6);
    g_assert_cmpuint(lun_lo, ==, 2);
    g_assert_cmpuint(blk, ==, 0);

    /* Zone 8 wraps onto block 1, group 0 */
    zns_math_zone_span(8, 8, 4, 2, 2, &ch_lo, &lun_lo, &blk);
    g_assert_cmpuint(ch_lo, ==, 0);
    g_assert_cmpuint(lun_lo, ==, 0);
    g_assert_cmpuint(blk, ==, 1);

    /* Full-device zone (1 group): every zone increments blk */
    zns_math_zone_span(5, 4, 2, 4, 2, &ch_lo, &lun_lo, &blk);
    g_assert_cmpuint(ch_lo, ==, 0);
    g_assert_cmpuint(lun_lo, ==, 0);
    g_assert_cmpuint(blk, ==, 5);

    /* Degenerate zero inputs must not divide by zero */
    zns_math_zone_span(1, 8, 4, 0, 2, &ch_lo, &lun_lo, &blk);
    g_assert_cmpuint(ch_lo, ==, 0);
    g_assert_cmpuint(lun_lo, ==, 0);
    g_assert_cmpuint(blk, ==, 0);
}

static void test_zone_die_order(void)
{
    uint32_t ch, lun, blk;

    /*
     * Zone 5 on 8 ch x 4 lun, 2 ch x 2 lun per zone:
     * ch_lo = 2, lun_lo = 2, blk = 0.
     * Channel-first order: (2,2), (3,2), (2,3), (3,3), then wraps to (2,2).
     */
    zns_math_zone_die(5, 0, 8, 4, 2, 2, false, &ch, &lun, &blk);
    g_assert_cmpuint(ch, ==, 2);
    g_assert_cmpuint(lun, ==, 2);
    g_assert_cmpuint(blk, ==, 0);

    zns_math_zone_die(5, 1, 8, 4, 2, 2, false, &ch, &lun, &blk);
    g_assert_cmpuint(ch, ==, 3);
    g_assert_cmpuint(lun, ==, 2);

    zns_math_zone_die(5, 2, 8, 4, 2, 2, false, &ch, &lun, &blk);
    g_assert_cmpuint(ch, ==, 2);
    g_assert_cmpuint(lun, ==, 3);

    zns_math_zone_die(5, 3, 8, 4, 2, 2, false, &ch, &lun, &blk);
    g_assert_cmpuint(ch, ==, 3);
    g_assert_cmpuint(lun, ==, 3);

    zns_math_zone_die(5, 4, 8, 4, 2, 2, false, &ch, &lun, &blk);
    g_assert_cmpuint(ch, ==, 2);
    g_assert_cmpuint(lun, ==, 2);

    /*
     * LUN-first order: (2,2), (2,3), (3,2), (3,3), then wraps to (2,2).
     */
    zns_math_zone_die(5, 0, 8, 4, 2, 2, true, &ch, &lun, &blk);
    g_assert_cmpuint(ch, ==, 2);
    g_assert_cmpuint(lun, ==, 2);

    zns_math_zone_die(5, 1, 8, 4, 2, 2, true, &ch, &lun, &blk);
    g_assert_cmpuint(ch, ==, 2);
    g_assert_cmpuint(lun, ==, 3);

    zns_math_zone_die(5, 2, 8, 4, 2, 2, true, &ch, &lun, &blk);
    g_assert_cmpuint(ch, ==, 3);
    g_assert_cmpuint(lun, ==, 2);

    zns_math_zone_die(5, 3, 8, 4, 2, 2, true, &ch, &lun, &blk);
    g_assert_cmpuint(ch, ==, 3);
    g_assert_cmpuint(lun, ==, 3);
}

static void test_blk_pages_and_capacity(void)
{
    /* Native TLC/QLC keeps exact num_page */
    g_assert_cmpuint(zns_math_blk_pages(256, 3, 3), ==, 256);
    g_assert_cmpuint(zns_math_blk_pages(512, 4, 4), ==, 512);

    /* SLC mode keeps wordline count: floor(256 / 3) = 85 */
    g_assert_cmpuint(zns_math_blk_pages(256, 3, 1), ==, 85);
    /* QLC block in SLC mode: 512 / 4 = 128; in MLC mode: 128 * 2 = 256 */
    g_assert_cmpuint(zns_math_blk_pages(512, 4, 1), ==, 128);
    g_assert_cmpuint(zns_math_blk_pages(512, 4, 2), ==, 256);
    /* Invalid flash types return 0 */
    g_assert_cmpuint(zns_math_blk_pages(256, 0, 1), ==, 0);
    g_assert_cmpuint(zns_math_blk_pages(256, 3, 0), ==, 0);

    /*
     * Zone capacity in SLC mode on TLC media:
     * 85 pages/blk * 2 planes * 2 ch * 2 lun * 16 KiB = 11,141,120 bytes.
     */
    g_assert_cmpuint(zns_math_zone_bytes(256, 3, 1, 2, 2, 2, 16384), ==,
                     85ULL * 8 * 16384);
}

static void test_wc_cap_plane_and_padding(void)
{
    /*
     * 16 KiB NAND page, 4 KiB logical page (4 subpages), TLC (width=3),
     * 2 planes, 2 ch, 2 lun -> 4 * 3 * 2 * 2 * 2 = 96 logical pages.
     */
    g_assert_cmpuint(zns_math_zone_wc_cap(16384, 4096, 3, 2, 2, 2), ==, 96);
    /* SLC zone on the same geometry -> 4 * 1 * 2 * 2 * 2 = 32 logical pages */
    g_assert_cmpuint(zns_math_zone_wc_cap(16384, 4096, 1, 2, 2, 2), ==, 32);
    g_assert_cmpuint(zns_math_zone_wc_cap(16384, 0, 3, 2, 2, 2), ==, 0);

    /* Plane rotation wraps around num_plane */
    g_assert_cmpuint(zns_math_plane_phys(0, 0, 4), ==, 0);
    g_assert_cmpuint(zns_math_plane_phys(3, 2, 4), ==, 1);
    g_assert_cmpuint(zns_math_plane_phys(1, 3, 4), ==, 0);
    g_assert_cmpuint(zns_math_plane_phys(1, 3, 0), ==, 0);

    /* Partial physical page padding bytes (4 subpages of 4 KiB) */
    g_assert_cmpuint(zns_math_subpage_pad_bytes(4, 4, 4096), ==, 0);
    g_assert_cmpuint(zns_math_subpage_pad_bytes(3, 4, 4096), ==, 4096);
    g_assert_cmpuint(zns_math_subpage_pad_bytes(1, 4, 4096), ==, 12288);
    g_assert_cmpuint(zns_math_subpage_pad_bytes(5, 4, 4096), ==, 0);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/femu/zns-math/zone-span", test_zone_span);
    g_test_add_func("/femu/zns-math/zone-die-order", test_zone_die_order);
    g_test_add_func("/femu/zns-math/blk-pages-capacity",
                    test_blk_pages_and_capacity);
    g_test_add_func("/femu/zns-math/wc-cap-plane-padding",
                    test_wc_cap_plane_and_padding);
    return g_test_run();
}
