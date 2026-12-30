/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Unit tests for FemuCplQueue (hw/femu/inc/cpl-queue.h): O(1) 2.048 us
 * 2-level bitmap timing wheel (including circular wraparound, backward
 * min_tick overtakes, <= 2.048 us ceil-tick accuracy, and dynamic pool
 * growth), 64-byte-aligned 4-ary overflow min-heap (exact-ns mode and
 * multi-ms/INT64_MAX outliers), and femu_cplq_remove_if().
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"

#include "inc/cpl-queue.h"
#include "inc/nvme-spec.h"
#include "inc/pqueue.h"

typedef struct CplNode {
    int64_t exp;
    size_t  pos;
    int     tag;
} CplNode;

static int oracle_cmp(pqueue_pri_t next, pqueue_pri_t curr)
{
    return (int64_t)next > (int64_t)curr;
}

static pqueue_pri_t oracle_get_pri(void *a)
{
    return (pqueue_pri_t)((CplNode *)a)->exp;
}

static void oracle_set_pri(void *a, pqueue_pri_t pri)
{
    ((CplNode *)a)->exp = (int64_t)pri;
}

static size_t oracle_get_pos(void *a)
{
    return ((CplNode *)a)->pos;
}

static void oracle_set_pos(void *a, size_t pos)
{
    ((CplNode *)a)->pos = pos;
}

static void test_wheel_wraparound_and_accuracy(void)
{
    /* Walk across > 3 full 4096-slot wheel revolutions (25+ ms simulated). */
    enum { N = 14000 };
    FemuCplQueue *q = femu_cplq_init(32);
    CplNode *nodes = g_new0(CplNode, N);
    uint64_t rng = 0x517cc1b727220a95ULL;
    int64_t base_ns = 1000000;
    int64_t prev_due = 0;
    int popped = 0;

    g_assert_nonnull(q);
    g_assert_cmpuint(((uintptr_t)&q->heap[4]) & 63, ==, 0);

    for (int i = 0; i < N; i++) {
        int64_t jitter;

        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        /* Random multi-die NAND latencies from 3 us up to 1.5 ms! */
        jitter = 3000 + (int64_t)((rng >> 32) % 1500000);
        nodes[i].exp = base_ns + jitter;
        nodes[i].tag = i;
        g_assert_cmpint(femu_cplq_insert(q, &nodes[i], nodes[i].exp), ==, 0);
        base_ns += 2000;

        while (femu_cplq_size(q) > 1024) {
            int64_t due = -1;
            CplNode *out;

            g_assert_true(femu_cplq_peek_expire(q, &due));
            out = femu_cplq_pop(q);
            g_assert_nonnull(out);
            /* Never fires early, and within < 2.048 us of req->expire_time! */
            g_assert_cmpint(due, >=, out->exp);
            g_assert_cmpint(due - out->exp, <, (int64_t)FEMU_CPLQ_TICK_NS);
            g_assert_cmpint(due, >=, prev_due);
            prev_due = due;
            popped++;
        }
    }
    /* All <= 1.5 ms items stayed 100% inside the O(1) wheel (0 heap spills). */
    g_assert_cmpuint(q->heap_cnt, ==, 0);

    while (femu_cplq_size(q) > 0) {
        int64_t due = -1;
        CplNode *out;

        g_assert_true(femu_cplq_peek_expire(q, &due));
        out = femu_cplq_pop(q);
        g_assert_nonnull(out);
        g_assert_cmpint(due, >=, out->exp);
        g_assert_cmpint(due - out->exp, <, (int64_t)FEMU_CPLQ_TICK_NS);
        g_assert_cmpint(due, >=, prev_due);
        prev_due = due;
        popped++;
    }
    g_assert_cmpint(popped, ==, N);
    g_assert_false(femu_cplq_peek_expire(q, &prev_due));
    g_assert_null(femu_cplq_peek(q));
    g_assert_null(femu_cplq_pop(q));

    g_free(nodes);
    femu_cplq_free(q);
}

static void test_mixed_wheel_and_outliers(void)
{
    enum { N = 4096 };
    FemuCplQueue *q = femu_cplq_init(32);
    CplNode *nodes = g_new0(CplNode, N);
    uint64_t rng = 0x9e3779b97f4a7c15ULL;
    int64_t prev_due = -1;

    for (int i = 0; i < N; i++) {
        uint64_t pick;

        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        pick = (rng >> 32) % 100;
        if (pick == 0) {
            nodes[i].exp = INT64_MAX;
        } else if (pick == 1) {
            nodes[i].exp = 0;
        } else if (pick < 10) {
            /* > 8.388 ms multi-ms outlier -> overflow 4-ary heap */
            nodes[i].exp = 10000000 + (int64_t)((rng >> 20) % 50000000);
        } else {
            /* Normal 3 us .. 500 us NAND I/O -> O(1) wheel */
            nodes[i].exp = 3000 + (int64_t)((rng >> 20) % 500000);
        }
        nodes[i].tag = i;
        g_assert_cmpint(femu_cplq_insert(q, &nodes[i], nodes[i].exp), ==, 0);
    }
    g_assert_cmpuint(q->w_cnt, >, 0);
    g_assert_cmpuint(q->heap_cnt, >, 0);

    for (int i = 0; i < N; i++) {
        int64_t due = -1;
        void *pk;
        CplNode *out;

        g_assert_true(femu_cplq_peek_expire(q, &due));
        pk = femu_cplq_peek(q);
        out = femu_cplq_pop(q);
        g_assert_true(out == pk);
        g_assert_cmpint(due, >=, prev_due);
        g_assert_cmpint(due, >=, out->exp);
        if (out->exp < INT64_MAX - (int64_t)FEMU_CPLQ_TICK_NS) {
            g_assert_cmpint(due - out->exp, <, (int64_t)FEMU_CPLQ_TICK_NS);
        }
        prev_due = due;
    }
    g_assert_cmpuint(femu_cplq_size(q), ==, 0);

    g_free(nodes);
    femu_cplq_free(q);
}

static void test_exact_mode_oracle_stress(void)
{
    enum { N = 4096 };
    FemuCplQueue *q = femu_cplq_init(32);
    pqueue_t *ref = pqueue_init(N, oracle_cmp, oracle_get_pri, oracle_set_pri,
                                oracle_get_pos, oracle_set_pos);
    CplNode *nodes = g_new0(CplNode, N);
    uint64_t rng = 0xa5a55a5af0f00f0fULL;
    int next_in = 0;

    while (next_in < N || femu_cplq_size(q) > 0) {
        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        if (next_in < N && (femu_cplq_size(q) == 0 || (rng >> 32) % 100 < 65)) {
            int64_t exp = (int64_t)((rng >> 20) % 500);

            nodes[next_in].exp = exp;
            nodes[next_in].tag = next_in;
            g_assert_cmpint(femu_cplq_insert_exact(q, &nodes[next_in], exp),
                            ==, 0);
            g_assert_cmpint(pqueue_insert(ref, &nodes[next_in]), ==, 0);
            next_in++;
        } else {
            int64_t pe_exp = -1;
            void *pe_req;
            CplNode *a;
            CplNode *b;

            g_assert_true(femu_cplq_peek_expire(q, &pe_exp));
            pe_req = femu_cplq_peek(q);
            a = femu_cplq_pop(q);
            b = pqueue_pop(ref);
            g_assert_true(a == pe_req);
            g_assert_cmpint(a->exp, ==, pe_exp);
            g_assert_cmpint(a->exp, ==, b->exp);
        }
        g_assert_cmpuint(femu_cplq_size(q), ==, pqueue_size(ref));
    }

    g_free(nodes);
    pqueue_free(ref);
    femu_cplq_free(q);
}

static int match_odd_tag(void *item, void *arg)
{
    return (((CplNode *)item)->tag & 1) != 0;
}

static void test_remove_if(void)
{
    FemuCplQueue *q = femu_cplq_init(32);
    CplNode nodes[512];
    int64_t prev = -1;
    int popped = 0;

    for (int i = 0; i < 512; i++) {
        /* Populate both wheel slots (including shared buckets) and heap. */
        nodes[i].exp = (i % 16 == 0) ? (20000000 + i * 1000) :
                                       ((511 - i) * 1500);
        nodes[i].tag = i;
        g_assert_cmpint(femu_cplq_insert(q, &nodes[i], nodes[i].exp), ==, 0);
    }
    g_assert_cmpuint(q->w_cnt, >, 0);
    g_assert_cmpuint(q->heap_cnt, >, 0);

    femu_cplq_remove_if(q, match_odd_tag, NULL);
    g_assert_cmpuint(femu_cplq_size(q), ==, 256);

    while (femu_cplq_size(q) > 128) {
        int64_t due = -1;
        CplNode *out;

        g_assert_true(femu_cplq_peek_expire(q, &due));
        out = femu_cplq_pop(q);
        g_assert_nonnull(out);
        g_assert_cmpint(out->tag & 1, ==, 0);
        g_assert_cmpint(due, >=, prev);
        prev = due;
        popped++;
    }
    g_assert_cmpint(popped, ==, 128);

    femu_cplq_remove_if(q, NULL, NULL);
    g_assert_cmpuint(femu_cplq_size(q), ==, 0);
    g_assert_null(femu_cplq_pop(q));
    femu_cplq_free(q);
}

static void test_completion_wire_order(void)
{
    for (unsigned phase = 0; phase < 2; phase++) {
        const uint8_t bytes[] = { 0x34, 0xab, 0x06 | phase, 0x84 };
        uint32_t word = nvme_cqe_dw3(cpu_to_le16(0xab34),
                                     cpu_to_le16(0x8406 | phase));

        g_assert_cmpmem(&word, sizeof(word), bytes, sizeof(bytes));
    }
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);

    g_test_add_func("/femu/cpl-queue/wheel-wraparound-and-accuracy",
                    test_wheel_wraparound_and_accuracy);
    g_test_add_func("/femu/cpl-queue/mixed-wheel-and-outliers",
                    test_mixed_wheel_and_outliers);
    g_test_add_func("/femu/cpl-queue/exact-mode-oracle-stress",
                    test_exact_mode_oracle_stress);
    g_test_add_func("/femu/cpl-queue/wire-order", test_completion_wire_order);
    g_test_add_func("/femu/cpl-queue/remove-if", test_remove_if);

    return g_test_run();
}
