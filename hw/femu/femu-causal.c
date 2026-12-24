/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Critical-path causal attribution solver and dependency ring buffer.
 * Pure Tier-2 model implementation: no frontend controller dependencies.
 */

#include "qemu/osdep.h"
#include "inc/femu-model.h"

#define FEMU_CAUSAL_STACK_SPANS 64

static bool is_power_of_two_u32(uint32_t v)
{
    return v != 0 && (v & (v - 1)) == 0;
}

bool femu_dep_ring_init(FemuDepRing *ring, uint32_t capacity)
{
    if (!ring || !is_power_of_two_u32(capacity)) {
        return false;
    }
    memset(ring, 0, sizeof(*ring));
    ring->entries = calloc(capacity, sizeof(FemuDependency));
    if (!ring->entries) {
        return false;
    }
    ring->capacity = capacity;
    ring->next_event_id = 1;
    return true;
}

void femu_dep_ring_free(FemuDepRing *ring)
{
    if (!ring) {
        return;
    }
    free(ring->entries);
    memset(ring, 0, sizeof(*ring));
}

void femu_dep_ring_reset(FemuDepRing *ring)
{
    if (!ring || !ring->entries) {
        return;
    }
    ring->head = 0;
    ring->count = 0;
}

uint64_t femu_dep_ring_push(FemuDepRing *ring, const FemuDependency *dep)
{
    FemuDependency rec;
    uint32_t slot;

    if (!ring || !ring->entries || !ring->capacity || !dep) {
        return 0;
    }
    rec = *dep;
    rec.event_id = ring->next_event_id++;
    slot = ring->head;
    ring->entries[slot] = rec;
    ring->head = (slot + 1) & (ring->capacity - 1);
    if (ring->count < ring->capacity) {
        ring->count++;
    }
    return rec.event_id;
}

size_t femu_dep_ring_snapshot(const FemuDepRing *ring, FemuDependency *out,
                              size_t max_out)
{
    size_t n;
    uint32_t start;

    if (!ring || !ring->entries || !out || !max_out || !ring->count) {
        return 0;
    }
    n = ring->count < max_out ? ring->count : max_out;
    start = (ring->head + ring->capacity - (uint32_t)n) &
            (ring->capacity - 1);
    for (size_t i = 0; i < n; i++) {
        uint32_t idx = (start + (uint32_t)i) & (ring->capacity - 1);

        out[i] = ring->entries[idx];
    }
    return n;
}

/*
 * Merge one parallel branch (@lat, @parts) into (@maxlat, @best).
 * When @lat strictly exceeds *@maxlat, the previous winning branch was
 * overtaken by a slower parallel branch, so its critical waits move into
 * overlap_ns[] and @parts becomes the new critical branch. Otherwise @parts
 * ran in parallel beneath *@maxlat and contributes only to overlap_ns[].
 */
void femu_wait_parts_branch(uint64_t *maxlat, FemuWaitParts *best,
                            uint64_t lat, const FemuWaitParts *parts)
{
    uint64_t saved_overlap[FEMU_WAIT_NCAT];
    bool had_prev = (*maxlat > 0);

    for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
        saved_overlap[c] = best->overlap_ns[c];
        if (had_prev && lat > *maxlat) {
            saved_overlap[c] += best->ns[c];
        }
    }

    if (lat > *maxlat) {
        *maxlat = lat;
        memset(best, 0, sizeof(*best));
        if (parts) {
            for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
                best->ns[c] = parts->ns[c];
                saved_overlap[c] += parts->overlap_ns[c];
            }
        }
    } else if (parts) {
        for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
            saved_overlap[c] += parts->ns[c] + parts->overlap_ns[c];
        }
    }

    for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
        best->overlap_ns[c] = saved_overlap[c];
    }
}

/*
 * Enforce exact conservation (sum(ns[]) + residual_ns == model_ns) in
 * tie-break priority order and optionally emit FemuDependency records.
 */
void femu_wait_parts_finalize(FemuWaitParts *parts, uint64_t model_ns,
                              const FemuIssue *issue, FemuDepMode mode,
                              FemuDepRing *ring)
{
    uint64_t budget = model_ns;
    uint64_t cursor;

    if (!parts) {
        return;
    }
    for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
        if (parts->ns[c] > budget) {
            parts->overlap_ns[c] += parts->ns[c] - budget;
            parts->ns[c] = budget;
        }
        budget -= parts->ns[c];
    }
    parts->model_ns = model_ns;
    parts->residual_ns = budget;

    if (mode != FEMU_DEP_DETAILED || !ring || !issue) {
        return;
    }
    cursor = issue->arrival_ns;
    for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
        if (parts->ns[c]) {
            FemuDependency dep = {
                .operation_id = issue->id,
                .predecessor_id = 0,
                .begin_ns = cursor,
                .end_ns = cursor + parts->ns[c],
                .resource_id = issue->domain_id,
                .reason = (uint16_t)c,
                .flags = FEMU_DEP_F_CRITICAL,
            };

            femu_dep_ring_push(ring, &dep);
            cursor += parts->ns[c];
        }
        if (parts->overlap_ns[c]) {
            FemuDependency odep = {
                .operation_id = issue->id,
                .predecessor_id = 0,
                .begin_ns = issue->arrival_ns,
                .end_ns = issue->arrival_ns + parts->overlap_ns[c],
                .resource_id = issue->domain_id,
                .reason = (uint16_t)c,
                .flags = FEMU_DEP_F_OVERLAP,
            };

            femu_dep_ring_push(ring, &odep);
        }
    }
}

/*
 * Solve an operation's causal span DAG over [issue->arrival_ns, done_ns).
 * Returns false on invalid arguments or a cycle in parent_idx links.
 */
bool femu_causal_solve(const FemuIssue *issue, uint64_t done_ns,
                       const FemuCausalSpan *spans, size_t nspans,
                       uint64_t floor_ns, FemuDepMode mode,
                       FemuDepRing *ring, FemuCausalSummary *out)
{
    uint8_t stack_crit[FEMU_CAUSAL_STACK_SPANS];
    uint64_t stack_pts[2 * FEMU_CAUSAL_STACK_SPANS + 2];
    uint8_t *is_crit = stack_crit;
    uint64_t *pts = stack_pts;
    bool heap_alloc = false;
    uint64_t arrival_ns;
    uint64_t total_ns;
    uint64_t crit_sum = 0;
    uint64_t best_ns;
    size_t term_idx = 0;
    bool have_term = false;
    size_t npts = 0;

    if (!issue || !out || (nspans > 0 && !spans)) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->primary_reason = FEMU_WAIT_NCAT;
    arrival_ns = issue->arrival_ns;
    total_ns = done_ns > arrival_ns ? done_ns - arrival_ns : 0;
    out->total_ns = total_ns;

    if (mode == FEMU_DEP_OFF || nspans == 0) {
        out->residual_ns = total_ns;
        return true;
    }

    if (nspans > FEMU_CAUSAL_STACK_SPANS) {
        is_crit = calloc(nspans, sizeof(uint8_t));
        pts = calloc(2 * nspans + 2, sizeof(uint64_t));
        if (!is_crit || !pts) {
            free(is_crit);
            free(pts);
            return false;
        }
        heap_alloc = true;
    } else {
        memset(is_crit, 0, sizeof(stack_crit));
    }

    /* Validate parent indices, detect cycles, and find the binding leaf. */
    for (size_t i = 0; i < nspans; i++) {
        int32_t cur = spans[i].parent_idx;
        size_t hops = 0;

        if (cur < -1 || (cur >= 0 && (size_t)cur >= nspans)) {
            if (heap_alloc) {
                free(is_crit);
                free(pts);
            }
            return false;
        }
        while (cur >= 0) {
            if (++hops > nspans) {
                if (heap_alloc) {
                    free(is_crit);
                    free(pts);
                }
                return false;
            }
            cur = spans[cur].parent_idx;
        }
        if (!have_term || spans[i].end_ns > spans[term_idx].end_ns ||
            (spans[i].end_ns == spans[term_idx].end_ns &&
             spans[i].reason < spans[term_idx].reason)) {
            term_idx = i;
            have_term = true;
        }
    }

    if (have_term) {
        int32_t walk = (int32_t)term_idx;

        while (walk >= 0) {
            is_crit[walk] = 1;
            walk = spans[walk].parent_idx;
        }
    }

    /* Collect interval endpoints along the critical chain clipped to window. */
    pts[npts++] = arrival_ns;
    pts[npts++] = arrival_ns + total_ns;
    for (size_t i = 0; i < nspans; i++) {
        uint64_t b = spans[i].begin_ns;
        uint64_t e = spans[i].end_ns;

        if (e <= b) {
            continue;
        }
        if (is_crit[i]) {
            uint64_t cb = b < arrival_ns ? arrival_ns : b;
            uint64_t ce = e > arrival_ns + total_ns ?
                          arrival_ns + total_ns : e;

            if (ce > cb && spans[i].reason < FEMU_WAIT_NCAT) {
                pts[npts++] = cb;
                pts[npts++] = ce;
                out->critical_edges++;
            }
        } else if (spans[i].reason < FEMU_WAIT_NCAT) {
            out->overlap_ns[spans[i].reason] += e - b;
        }
    }

    /* Sort endpoints and assign each slice to highest priority. */
    for (size_t i = 1; i < npts; i++) {
        uint64_t key = pts[i];
        size_t j = i;

        while (j > 0 && pts[j - 1] > key) {
            pts[j] = pts[j - 1];
            j--;
        }
        pts[j] = key;
    }

    for (size_t i = 0; i + 1 < npts; i++) {
        uint64_t seg_b = pts[i];
        uint64_t seg_e = pts[i + 1];
        uint16_t win_reason = FEMU_WAIT_NCAT;

        if (seg_e <= seg_b) {
            continue;
        }
        for (size_t s = 0; s < nspans; s++) {
            if (!is_crit[s] || spans[s].reason >= FEMU_WAIT_NCAT) {
                continue;
            }
            if (spans[s].begin_ns <= seg_b && spans[s].end_ns >= seg_e) {
                if (spans[s].reason < win_reason) {
                    win_reason = spans[s].reason;
                }
            }
        }
        if (win_reason < FEMU_WAIT_NCAT) {
            out->critical_ns[win_reason] += seg_e - seg_b;
        }
    }

    best_ns = floor_ns;
    for (uint32_t c = 0; c < FEMU_WAIT_NCAT; c++) {
        crit_sum += out->critical_ns[c];
        if (out->critical_ns[c] > best_ns) {
            best_ns = out->critical_ns[c];
            out->primary_reason = c;
        }
    }
    out->residual_ns = total_ns > crit_sum ? total_ns - crit_sum : 0;

    if (mode == FEMU_DEP_DETAILED && ring) {
        for (size_t i = 0; i < nspans; i++) {
            FemuDependency dep;

            if (spans[i].end_ns <= spans[i].begin_ns ||
                spans[i].reason >= FEMU_WAIT_NCAT) {
                continue;
            }
            dep.event_id = 0;
            dep.operation_id = issue->id;
            dep.predecessor_id = spans[i].predecessor_id;
            dep.begin_ns = spans[i].begin_ns;
            dep.end_ns = spans[i].end_ns;
            dep.resource_id = spans[i].resource_id;
            dep.reason = spans[i].reason;
            dep.flags = is_crit[i] ? FEMU_DEP_F_CRITICAL : FEMU_DEP_F_OVERLAP;
            femu_dep_ring_push(ring, &dep);
        }
    }

    if (heap_alloc) {
        free(is_crit);
        free(pts);
    }
    return true;
}

static void femu_qprobe_advance(FemuQueueProbe *p, uint64_t now_ns)
{
    uint64_t t;
    unsigned __int128 area;

    if (!p->started) {
        p->start_ns = now_ns;
        p->last_ns = now_ns;
        p->started = true;
        return;
    }
    t = now_ns > p->last_ns ? now_ns : p->last_ns;
    if (t > p->last_ns && p->depth > 0) {
        area = ((unsigned __int128)p->area_hi << 64) | p->area_lo;
        area += (unsigned __int128)p->depth * (t - p->last_ns);
        p->area_lo = (uint64_t)area;
        p->area_hi = (uint64_t)(area >> 64);
    }
    p->last_ns = t;
}

void femu_qprobe_init(FemuQueueProbe *p)
{
    if (!p) {
        return;
    }
    memset(p, 0, sizeof(*p));
}

void femu_qprobe_reset(FemuQueueProbe *p, uint64_t now_ns)
{
    uint32_t cur;

    if (!p) {
        return;
    }
    cur = p->depth;
    memset(p, 0, sizeof(*p));
    p->depth = cur;
    p->peak_depth = cur;
    p->start_ns = now_ns;
    p->last_ns = now_ns;
    p->started = true;
}

void femu_qprobe_enter(FemuQueueProbe *p, uint64_t now_ns, uint32_t n)
{
    if (!p || !n) {
        return;
    }
    femu_qprobe_advance(p, now_ns);
    p->arrivals += n;
    if (UINT32_MAX - p->depth < n) {
        p->depth = UINT32_MAX;
    } else {
        p->depth += n;
    }
    if (p->depth > p->peak_depth) {
        p->peak_depth = p->depth;
    }
}

void femu_qprobe_leave(FemuQueueProbe *p, uint64_t now_ns, uint32_t n)
{
    if (!p || !n) {
        return;
    }
    femu_qprobe_advance(p, now_ns);
    p->departures += n;
    p->depth = p->depth > n ? p->depth - n : 0;
}

uint64_t femu_qprobe_mean_milli(const FemuQueueProbe *p, uint64_t now_ns)
{
    uint64_t end_ns;
    uint64_t span_ns;
    unsigned __int128 area;
    unsigned __int128 q;

    if (!p || !p->started) {
        return 0;
    }
    end_ns = now_ns > p->last_ns ? now_ns : p->last_ns;
    if (end_ns <= p->start_ns) {
        return 0;
    }
    span_ns = end_ns - p->start_ns;
    area = ((unsigned __int128)p->area_hi << 64) | p->area_lo;
    if (end_ns > p->last_ns && p->depth > 0) {
        area += (unsigned __int128)p->depth * (end_ns - p->last_ns);
    }
    /* Split (area * 1000) / span_ns to avoid 128-bit overflow on huge runs. */
    q = (area / span_ns) * 1000 + ((area % span_ns) * 1000) / span_ns;
    return q > UINT64_MAX ? UINT64_MAX : (uint64_t)q;
}
