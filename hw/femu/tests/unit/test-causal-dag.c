/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Unit tests for critical-path causal attribution (femu-causal.c).
 */

#include "qemu/osdep.h"
#include "hw/femu/inc/femu-model.h"

static int ntests;
static int failures;

#define CHECK(cond) do {                                                \
    ntests++;                                                           \
    if (cond) {                                                         \
        printf("ok %d - line %d\n", ntests, __LINE__);                  \
    } else {                                                            \
        printf("not ok %d - line %d: %s\n", ntests, __LINE__, #cond);   \
        failures++;                                                     \
    }                                                                   \
} while (0)

static uint64_t sum_array(const uint64_t *a, size_t n)
{
    uint64_t s = 0;

    for (size_t i = 0; i < n; i++) {
        s += a[i];
    }
    return s;
}

static void test_serial_chain(void)
{
    FemuIssue issue = {
        .id = 101,
        .arrival_ns = 1000,
        .sequence = 1,
        .domain_id = 1,
    };
    /*
     * [1000, 16000): MAP lookup wait (15 us)
     * [16000, 46000): GC foreground wait (30 us)
     * [46000, 86000): intrinsic array service (40 us, reason = NCAT)
     */
    const FemuCausalSpan spans[] = {
        { -1, FEMU_WAIT_MAP, 0, 1, 10, 1000, 16000 },
        {  0, FEMU_WAIT_GC,  0, 2, 11, 16000, 46000 },
        {  1, FEMU_WAIT_NCAT, 0, 2, 0, 46000, 86000 },
    };
    FemuCausalSummary sum;

    CHECK(femu_causal_solve(&issue, 86000, spans, 3, 1000,
                            FEMU_DEP_AGGREGATE, NULL, &sum));
    CHECK(sum.total_ns == 85000);
    CHECK(sum.critical_ns[FEMU_WAIT_MAP] == 15000);
    CHECK(sum.critical_ns[FEMU_WAIT_GC] == 30000);
    CHECK(sum.residual_ns == 40000);
    CHECK(sum_array(sum.critical_ns, FEMU_WAIT_NCAT) + sum.residual_ns ==
          sum.total_ns);
    CHECK(sum_array(sum.overlap_ns, FEMU_WAIT_NCAT) == 0);
    CHECK(sum.primary_reason == FEMU_WAIT_GC);
}

static void test_parallel_fork_join(void)
{
    FemuIssue issue = {
        .id = 202,
        .arrival_ns = 10000,
        .sequence = 2,
        .domain_id = 1,
    };
    /*
     * Branch A (non-critical, ends at 90000 = +80 us):
     *   [10000, 70000): ERASE wait (60 us)
     *   [70000, 90000): intrinsic read (20 us)
     * Branch B (critical, ends at 105000 = +95 us):
     *   [10000, 50000): GC wait (40 us)
     *   [50000, 95000): intrinsic read (45 us)
     *   [95000, 105000): HOST_READ bus wait (10 us)
     */
    const FemuCausalSpan spans[] = {
        { -1, FEMU_WAIT_ERASE,     0, 0, 50, 10000, 70000 },
        {  0, FEMU_WAIT_NCAT,      0, 0,  0, 70000, 90000 },
        { -1, FEMU_WAIT_GC,        0, 1, 51, 10000, 50000 },
        {  2, FEMU_WAIT_NCAT,      0, 1,  0, 50000, 95000 },
        {  3, FEMU_WAIT_HOST_READ, 0, 1, 52, 95000, 105000 },
    };
    FemuDepRing ring;
    FemuDependency deps[8];
    FemuCausalSummary sum;
    size_t n;

    CHECK(femu_dep_ring_init(&ring, 8));
    CHECK(femu_causal_solve(&issue, 105000, spans, 5, 1000,
                            FEMU_DEP_DETAILED, &ring, &sum));
    CHECK(sum.total_ns == 95000);
    /* Branch A's 60 us ERASE wait must NOT double-count as critical. */
    CHECK(sum.critical_ns[FEMU_WAIT_ERASE] == 0);
    CHECK(sum.overlap_ns[FEMU_WAIT_ERASE] == 60000);
    CHECK(sum.critical_ns[FEMU_WAIT_GC] == 40000);
    CHECK(sum.critical_ns[FEMU_WAIT_HOST_READ] == 10000);
    CHECK(sum.residual_ns == 45000);
    CHECK(sum_array(sum.critical_ns, FEMU_WAIT_NCAT) + sum.residual_ns ==
          sum.total_ns);
    CHECK(sum.primary_reason == FEMU_WAIT_GC);

    n = femu_dep_ring_snapshot(&ring, deps, 8);
    CHECK(n == 3);
    CHECK(deps[0].reason == FEMU_WAIT_ERASE &&
          deps[0].flags == FEMU_DEP_F_OVERLAP);
    CHECK(deps[1].reason == FEMU_WAIT_GC &&
          deps[1].flags == FEMU_DEP_F_CRITICAL);
    CHECK(deps[2].reason == FEMU_WAIT_HOST_READ &&
          deps[2].flags == FEMU_DEP_F_CRITICAL);
    femu_dep_ring_free(&ring);
}

static void test_overlapping_critical_intervals_and_cycles(void)
{
    FemuIssue issue = { .id = 303, .arrival_ns = 0, .sequence = 3 };
    /*
     * Two overlapping wait intervals on the critical chain:
     *   [0, 30000) GC
     *   [20000, 50000) ERASE (higher tie-break priority than GC on [20k,30k))
     * Total window [0, 60000):
     *   [0, 20000) -> GC (20000)
     *   [20000, 50000) -> ERASE (30000)
     *   [50000, 60000) -> residual (10000)
     */
    const FemuCausalSpan spans[] = {
        { -1, FEMU_WAIT_GC,    0, 0, 1, 0,     30000 },
        {  0, FEMU_WAIT_ERASE, 0, 0, 2, 20000, 50000 },
    };
    const FemuCausalSpan bad_cycle[] = {
        { 1, FEMU_WAIT_GC, 0, 0, 1, 0, 1000 },
        { 0, FEMU_WAIT_GC, 0, 0, 2, 1000, 2000 },
    };
    FemuCausalSummary sum;

    CHECK(femu_causal_solve(&issue, 60000, spans, 2, 1000,
                            FEMU_DEP_AGGREGATE, NULL, &sum));
    CHECK(sum.critical_ns[FEMU_WAIT_GC] == 20000);
    CHECK(sum.critical_ns[FEMU_WAIT_ERASE] == 30000);
    CHECK(sum.residual_ns == 10000);
    CHECK(sum_array(sum.critical_ns, FEMU_WAIT_NCAT) + sum.residual_ns ==
          60000);

    /* Mode OFF skips attribution cleanly and sets residual == total. */
    CHECK(femu_causal_solve(&issue, 60000, spans, 2, 1000,
                            FEMU_DEP_OFF, NULL, &sum));
    CHECK(sum_array(sum.critical_ns, FEMU_WAIT_NCAT) == 0);
    CHECK(sum.residual_ns == 60000);

    /* Cycles must be rejected. */
    CHECK(!femu_causal_solve(&issue, 2000, bad_cycle, 2, 1000,
                             FEMU_DEP_AGGREGATE, NULL, &sum));
}

static void test_wait_parts_branch_and_ring_wrap(void)
{
    FemuIssue issue = { .id = 404, .arrival_ns = 5000, .domain_id = 2 };
    FemuWaitParts best;
    FemuWaitParts b1;
    FemuWaitParts b2;
    FemuWaitParts b3;
    FemuDepRing ring;
    FemuDependency snap[4];
    uint64_t maxlat = 0;

    memset(&best, 0, sizeof(best));
    memset(&b1, 0, sizeof(b1));
    memset(&b2, 0, sizeof(b2));
    memset(&b3, 0, sizeof(b3));

    /* Branch 1: 50 us total, 20 us HOST_PROG */
    b1.ns[FEMU_WAIT_HOST_PROG] = 20000;
    femu_wait_parts_branch(&maxlat, &best, 50000, &b1);
    CHECK(maxlat == 50000 && best.ns[FEMU_WAIT_HOST_PROG] == 20000);

    /* Branch 2: 80 us total, 35 us GC -> overtakes Branch 1! */
    b2.ns[FEMU_WAIT_GC] = 35000;
    femu_wait_parts_branch(&maxlat, &best, 80000, &b2);
    CHECK(maxlat == 80000);
    CHECK(best.ns[FEMU_WAIT_GC] == 35000);
    CHECK(best.ns[FEMU_WAIT_HOST_PROG] == 0);
    CHECK(best.overlap_ns[FEMU_WAIT_HOST_PROG] == 20000);

    /* Branch 3: 40 us total, 12 us ERASE -> hidden beneath 80 us! */
    b3.ns[FEMU_WAIT_ERASE] = 12000;
    femu_wait_parts_branch(&maxlat, &best, 40000, &b3);
    CHECK(maxlat == 80000);
    CHECK(best.overlap_ns[FEMU_WAIT_ERASE] == 12000);

    CHECK(femu_dep_ring_init(&ring, 4));
    femu_wait_parts_finalize(&best, maxlat, &issue, FEMU_DEP_DETAILED, &ring);
    CHECK(best.model_ns == 80000);
    CHECK(best.residual_ns == 45000);
    CHECK(sum_array(best.ns, FEMU_WAIT_NCAT) + best.residual_ns ==
          best.model_ns);
    CHECK(ring.count == 3);

    /* Push 3 more entries to exercise wraparound on capacity-4 ring. */
    for (uint32_t i = 0; i < 3; i++) {
        FemuDependency d = {
            .operation_id = 500 + i,
            .begin_ns = i * 10,
            .end_ns = i * 10 + 5,
            .reason = FEMU_WAIT_MAP,
            .flags = FEMU_DEP_F_CRITICAL,
        };

        CHECK(femu_dep_ring_push(&ring, &d) > 0);
    }
    CHECK(ring.count == 4);
    CHECK(femu_dep_ring_snapshot(&ring, snap, 4) == 4);
    CHECK(snap[1].operation_id == 500 && snap[3].operation_id == 502);
    femu_dep_ring_reset(&ring);
    CHECK(ring.count == 0);
    femu_dep_ring_free(&ring);
}

static void test_queue_probe_integral(void)
{
    FemuQueueProbe qp;

    femu_qprobe_init(&qp);
    CHECK(femu_qprobe_mean_milli(&qp, 1000) == 0);

    /*
     * t=1000: enter 2 -> depth 2 for [1000, 3000) => area 4000
     * t=3000: enter 4 -> depth 6 for [3000, 4000) => area +6000 = 10000
     * t=4000: leave 3 -> depth 3 for [4000, 6000) => area +6000 = 16000
     * t=6000: leave 3 -> depth 0 for [6000, 11000) => area +0 = 16000
     * Total span [1000, 11000) = 10000 ns => mean = 1.600 = 1600 milli.
     */
    femu_qprobe_enter(&qp, 1000, 2);
    femu_qprobe_enter(&qp, 3000, 4);
    /* Out-of-order timestamp <= last_ns must clamp without underflow. */
    femu_qprobe_leave(&qp, 2500, 1);
    femu_qprobe_enter(&qp, 2500, 1);
    femu_qprobe_leave(&qp, 4000, 3);
    femu_qprobe_leave(&qp, 6000, 3);
    CHECK(qp.depth == 0);
    CHECK(qp.peak_depth == 6);
    CHECK(qp.arrivals == 7 && qp.departures == 7);
    CHECK(femu_qprobe_mean_milli(&qp, 11000) == 1600);

    /* Large multi-day window (100 days at QD=1024) must not overflow. */
    femu_qprobe_reset(&qp, 0);
    femu_qprobe_enter(&qp, 0, 1024);
    CHECK(femu_qprobe_mean_milli(&qp, 100ULL * 86400ULL * 1000000000ULL) ==
          1024000);
}

int main(void)
{
    test_serial_chain();
    test_parallel_fork_join();
    test_overlapping_critical_intervals_and_cycles();
    test_wait_parts_branch_and_ring_wrap();
    test_queue_probe_integral();
    printf("1..%d\n", ntests);
    return failures ? 1 : 0;
}
