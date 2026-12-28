/*
 * Uniform NAND media-layer timing implementation. The op math here reproduces the
 * bbssd staged model (the richest superset): channel-bus phases + LUN/plane array
 * contention rules + page-type program latency + ECC-wear-on-read + multi-plane +
 * copyback. ZNS and OCSSD use strict config subsets of the
 * same code.
 *
 * Bit-identical contract for the channel-off modes: the max() ordering and the
 * per-op phase sequence below mirror hw/femu/bbssd/ftl.c ssd_advance_status /
 * ssd_advance_multiplane / ssd_advance_copyback exactly. The staged channel
 * model books a read's data-out for the window in which it happens (see the
 * bus_* helpers); it is opt-in and was never on by default.
 */

#include "qemu/osdep.h"
#include <errno.h>
#include <limits.h>
#include "nand-media.h"

/* unit tests: allocation number @at of a media build fails; 0 is off */
static uint32_t media_fail_at;
static uint32_t media_allocs;

void nand_media_test_fail(uint32_t at)
{
    media_fail_at = at;
    media_allocs = 0;
}

static void *media_calloc(size_t nmemb, size_t size)
{
    if (media_fail_at && ++media_allocs == media_fail_at) {
        return NULL;
    }
    return calloc(nmemb, size);
}

static void bus_lists_free(NandBusResList *l, uint32_t nchs)
{
    if (l && l[0].growable) {
        for (uint32_t ch = 0; ch < nchs; ch++) {
            free(l[ch].base);
        }
    }
    free(l);
}

/*
 * Fixed windows follow the list headers in one allocation. A channel
 * that can grow needs independently resizable storage from the start.
 */
static NandBusResList *bus_lists_new(uint32_t nchs, bool growable)
{
    _Static_assert((NAND_BUS_RES_MAX & (NAND_BUS_RES_MAX - 1)) == 0,
                   "reservation capacity must be a power of two");
    size_t windows = growable ? 0 : NAND_BUS_RES_MAX * sizeof(NandBusRes);
    NandBusResList *l = media_calloc(nchs, sizeof(*l) + windows);

    if (!l) {
        return NULL;
    }
    for (uint32_t ch = 0; ch < nchs; ch++) {
        l[ch].cap = NAND_BUS_RES_MAX;
        l[ch].growable = growable;
        l[ch].pruned_target = NAND_RES_NO_TARGET;
        if (growable) {
            l[ch].hist_cap = NAND_BUS_HISTORY_MAX;
            l[ch].base = media_calloc(NAND_BUS_RES_MAX, sizeof(NandBusRes));
            if (!l[ch].base) {
                bus_lists_free(l, ch);
                return NULL;
            }
        } else {
            l[ch].base = (NandBusRes *)(l + nchs) +
                         (size_t)ch * NAND_BUS_RES_MAX;
        }
    }
    return l;
}

/* the least nonzero entry of @row[0..@n), or 0 when all are 0 */
static int64_t nand_row_min(const int64_t *row, int n)
{
    int64_t min = 0;
    int p;

    for (p = 0; p < n; p++) {
        if (row[p] > 0 && (!min || row[p] < min)) {
            min = row[p];
        }
    }
    return min;
}

/*
 * nand_media_cap_row - hold the page type 0 times of flash row @fast at or
 * below the fastest of the first @npt page types of row @slow, and the
 * erase time of @fast at or below that of @slow. A block run in a mode of
 * fewer bits per storage element (SLC mode of TLC NAND) is never slower
 * than the native mode of the same NAND. Returns how many times it lowered.
 */
uint32_t nand_media_cap_row(NandMediaTiming *t, int fast, int slow, int npt)
{
    int64_t rd = nand_row_min(t->rd_table_ns[slow], npt);
    int64_t wr = nand_row_min(t->wr_table_ns[slow], npt);
    int64_t er = t->er_table_ns[slow];
    uint32_t n = 0;

    if (fast == slow) {
        return 0;
    }
    if (rd > 0 && t->rd_table_ns[fast][0] > rd) {
        t->rd_table_ns[fast][0] = rd;
        n++;
    }
    if (wr > 0 && t->wr_table_ns[fast][0] > wr) {
        t->wr_table_ns[fast][0] = wr;
        n++;
    }
    if (er > 0 && t->er_table_ns[fast] > er) {
        t->er_table_ns[fast] = er;
        n++;
    }
    return n;
}

/* true when nand_media_try_init() allocates for @cfg */
bool nand_media_needs_memory(const NandMediaConfig *cfg)
{
    bool need_impr = cfg->policy.array_contend ==
                     NAND_CONTEND_LUN_PE_PLANE_READ &&
                     cfg->policy.impr_same_pgtype &&
                     cfg->nchs && cfg->luns_per_ch && cfg->planes_per_lun;

    return (!cfg->shared_bus && cfg->policy.channel_mode == NAND_CH_STAGED &&
            cfg->nchs) ||
           ((cfg->policy.pe_suspend || cfg->policy.read_prio) &&
            cfg->nchs && cfg->luns_per_ch && cfg->planes_per_lun) ||
           need_impr;
}

/*
 * Build @m from @cfg. Returns 0, or -ENOMEM with @m left empty. With
 * @strict false, two parts work without their memory and are left out:
 * the bounded bus lists (the bus is then booked from now) and the suspend
 * state (no suspend). Grown lists have no such fallback.
 */
static int media_init(NandMedia *m, const NandMediaConfig *cfg, bool strict)
{
    memset(m, 0, sizeof(*m));
    if (cfg->shared_bus &&
        (cfg->shared_bus->cfg.nchs < cfg->nchs ||
         cfg->shared_bus->cfg.policy.ca_separate != cfg->policy.ca_separate)) {
        return -EINVAL;
    }
    m->cfg = *cfg;
    if (cfg->shared_bus) {
        m->bus_res = cfg->shared_bus->bus_res;
        m->ca_res = cfg->shared_bus->ca_res;
        m->cfg.policy.bus_res_unbounded =
            cfg->shared_bus->cfg.policy.bus_res_unbounded;
    } else if (cfg->policy.channel_mode == NAND_CH_STAGED && cfg->nchs) {
        bool growable = cfg->policy.bus_res_unbounded ||
                        cfg->policy.ca_separate;

        m->cfg.policy.bus_res_unbounded = growable;
        m->bus_res = bus_lists_new(cfg->nchs, growable);
        if (!m->bus_res && (strict || growable)) {
            goto fail;
        }
        if (cfg->policy.ca_separate) {
            m->ca_res = bus_lists_new(cfg->nchs, true);
            if (!m->ca_res) {
                goto fail;
            }
        }
    }
    /* suspend and read_prio need the geometry for per-position state */
    if ((cfg->policy.pe_suspend || cfg->policy.read_prio) &&
        cfg->nchs && cfg->luns_per_ch && cfg->planes_per_lun) {
        m->susp = media_calloc((size_t)cfg->nchs * cfg->luns_per_ch *
                               cfg->planes_per_lun, sizeof(*m->susp));
        if (!m->susp && strict) {
            goto fail;
        }
    }
    if (cfg->policy.array_contend == NAND_CONTEND_LUN_PE_PLANE_READ &&
        cfg->policy.impr_same_pgtype &&
        cfg->nchs && cfg->luns_per_ch && cfg->planes_per_lun) {
        m->plane_pgtype = media_calloc((size_t)cfg->nchs * cfg->luns_per_ch *
                                       cfg->planes_per_lun, 1);
        if (!m->plane_pgtype && strict) {
            goto fail;
        }
    }
    return 0;

fail:
    nand_media_destroy(m);
    return -ENOMEM;
}

/* Convenience wrapper for nonallocating configurations and unit tests. */
void nand_media_init(NandMedia *m, const NandMediaConfig *cfg)
{
    if (media_init(m, cfg, false)) {
        abort();
    }
}

/* Require all requested timing state before starting a controller. */
int nand_media_try_init(NandMedia *m, const NandMediaConfig *cfg)
{
    return media_init(m, cfg, true);
}

/*
 * Release what nand_media_init() took. The staged channel model keeps a
 * per-channel reservation list; without this it is leaked for the lifetime of
 * the process, which a device that is unplugged and replaced does notice.
 * Safe to call on a media that was never initialised for a staged bus, and
 * safe to call twice.
 */
void nand_media_destroy(NandMedia *m)
{
    if (!m) {
        return;
    }
    if (!m->cfg.shared_bus) {
        bus_lists_free(m->bus_res, m->cfg.nchs);
        bus_lists_free(m->ca_res, m->cfg.nchs);
    }
    m->bus_res = NULL;
    m->ca_res = NULL;
    free(m->susp);
    m->susp = NULL;
    free(m->plane_pgtype);
    m->plane_pgtype = NULL;
    free(m->owner);
    m->owner = NULL;
}

/* empty every window list of @l, keeping its memory */
static void bus_lists_idle(NandBusResList *l, uint32_t nchs)
{
    for (uint32_t ch = 0; l && ch < nchs; ch++) {
        l[ch].head = 0;
        l[ch].n = 0;
        l[ch].high = 0;
        l[ch].low = 0;
        l[ch].pruned_target = NAND_RES_NO_TARGET;
        l[ch].pruned_flags = 0;
    }
}

/*
 * Forget all booked work, as on a new media: no bus or CA window, no
 * suspend or read priority state, and die_stats at zero. The caller
 * resets the busy-until timelines it owns. Preconditioning calls this
 * after its writes, so the guest finds idle dies.
 */
void nand_media_idle(NandMedia *m)
{
    const NandMediaConfig *cfg = &m->cfg;
    size_t luns = (size_t)cfg->nchs * cfg->luns_per_ch;

    if (!cfg->shared_bus || !cfg->shared_bus->cfg.timeline->lock_channel) {
        bus_lists_idle(m->bus_res, cfg->nchs);
        bus_lists_idle(m->ca_res, cfg->nchs);
    }
    if (m->susp) {
        memset(m->susp, 0, luns * cfg->planes_per_lun * sizeof(*m->susp));
    }
    if (m->die_stat) {
        memset(m->die_stat, 0, luns * sizeof(*m->die_stat));
    }
    if (m->owner) {
        memset(m->owner, 0, luns * (1 + cfg->planes_per_lun));
    }
    if (m->plane_pgtype) {
        memset(m->plane_pgtype, 0, luns * cfg->planes_per_lun);
    }
    m->seal_waits = 0;
    m->susp_rej_raw = 0;
    m->susp_rej_floor = 0;
    m->susp_rej_gap = 0;
    m->susp_rej_max = 0;
    m->susp_rej_shift = 0;
    m->susp_rej_policy = 0;
    m->prio_rej_policy = 0;
    m->prio_rej_bypass = 0;
    m->impr_staggers = 0;
}

static uint64_t bus_lists_bytes(const NandBusResList *l, uint32_t nchs)
{
    uint64_t bytes = (uint64_t)nchs * sizeof(*l);
    uint32_t ch;

    for (ch = 0; ch < nchs; ch++) {
        bytes += (uint64_t)l[ch].cap * sizeof(NandBusRes);
    }
    return bytes;
}

/*
 * The bytes nand_media_try_init() allocates for @cfg, before it runs.
 * nand_media_bytes() gives the same number after it.
 */
uint64_t nand_media_cfg_bytes(const NandMediaConfig *cfg)
{
    uint64_t bytes = 0;

    if (!cfg->shared_bus && cfg->policy.channel_mode == NAND_CH_STAGED &&
        cfg->nchs) {
        uint64_t windows = NAND_BUS_RES_MAX * sizeof(NandBusRes);

        bytes = cfg->nchs * (sizeof(NandBusResList) + windows);
        if (cfg->policy.ca_separate) {
            bytes *= 2;
        }
    }
    if ((cfg->policy.pe_suspend || cfg->policy.read_prio) &&
        cfg->nchs && cfg->luns_per_ch && cfg->planes_per_lun) {
        bytes += (uint64_t)cfg->nchs * cfg->luns_per_ch *
                 cfg->planes_per_lun * sizeof(*((NandMedia *)NULL)->susp);
    }
    if (cfg->policy.array_contend == NAND_CONTEND_LUN_PE_PLANE_READ &&
        cfg->policy.impr_same_pgtype &&
        cfg->nchs && cfg->luns_per_ch && cfg->planes_per_lun) {
        bytes += (uint64_t)cfg->nchs * cfg->luns_per_ch * cfg->planes_per_lun;
    }
    return bytes;
}

uint64_t nand_media_owner_bytes(const NandMedia *m)
{
    return (uint64_t)m->cfg.nchs * m->cfg.luns_per_ch *
           (1ULL + m->cfg.planes_per_lun);
}

uint64_t nand_media_bytes(const NandMedia *m)
{
    uint64_t bytes = 0;

    if (!m->cfg.shared_bus && m->bus_res) {
        bytes += bus_lists_bytes(m->bus_res, m->cfg.nchs);
    }
    if (!m->cfg.shared_bus && m->ca_res) {
        bytes += bus_lists_bytes(m->ca_res, m->cfg.nchs);
    }
    if (m->susp) {
        bytes += (uint64_t)m->cfg.nchs * m->cfg.luns_per_ch *
                 m->cfg.planes_per_lun * sizeof(*m->susp);
    }
    if (m->owner) {
        bytes += nand_media_owner_bytes(m);
    }
    if (m->plane_pgtype) {
        bytes += (uint64_t)m->cfg.nchs * m->cfg.luns_per_ch *
                 m->cfg.planes_per_lun;
    }
    return bytes;
}

static inline uint64_t mx(uint64_t a, uint64_t b) { return a > b ? a : b; }

/*
 * Channel bus bookkeeping. Two kinds of phase share one bus:
 *
 *  - phases that happen when the op reaches them: command/address, a program's
 *    data-in, and any status read. These queue FIFO behind the bus's busy-until
 *    accumulator (the controller's ch_avail) and advance it.
 *  - a read's data-out, which happens only once the array has finished (tR
 *    later) and is therefore booked as a window in the future. It does not
 *    advance busy-until: the bus is idle until the window opens and another
 *    die's phase may use it in the gap.
 *
 * Both kinds avoid every booked window. A zero-length phase touches nothing;
 * booking it was what made a read's command wait for another read's transfer.
 */

static const NandMediaConfig *bus_config(const NandMedia *m)
{
    return m->cfg.shared_bus ? &m->cfg.shared_bus->cfg : &m->cfg;
}

static uint64_t *bus_avail(const NandMedia *m, uint32_t ch)
{
    const NandMediaConfig *c = bus_config(m);

    return c->timeline->ch_avail(c->timeline_opaque, ch);
}

/* Protect the entire phase sequence, including searches for future gaps. */
typedef struct NandBusGuard {
    const NandMediaConfig *owner;
    uint32_t ch;
} NandBusGuard;

static NandBusGuard bus_lock(const NandMedia *m, uint32_t ch)
{
    const NandMedia *owner = m->cfg.shared_bus;

    if (owner && owner->cfg.timeline->lock_channel) {
        owner->cfg.timeline->lock_channel(owner->cfg.timeline_opaque, ch);
        return (NandBusGuard) { &owner->cfg, ch };
    }
    return (NandBusGuard) { 0 };
}

static void bus_unlock(NandBusGuard *g)
{
    if (g->owner) {
        g->owner->timeline->unlock_channel(g->owner->timeline_opaque, g->ch);
    }
}

#define NAND_BUS_GUARD NandBusGuard __attribute__((cleanup(bus_unlock)))

/* Disjoint windows are sorted by start, hence also by end. */
static uint64_t bus_last_end(const NandBusResList *l)
{
    return l->n ? nand_bus_window(l, l->n - 1)->end : 0;
}

/*
 * The latest end of any data-out or command window booked on any channel.
 * The busy-until timelines of the controller do not hold these: a read
 * books its data-out for later, and leaves the channel time as it was.
 */
uint64_t nand_media_last_end(const NandMedia *m)
{
    uint64_t end = 0;

    if (!m->bus_res && !m->ca_res) {
        return 0;
    }
    for (uint32_t ch = 0; ch < m->cfg.nchs; ch++) {
        NAND_BUS_GUARD guard = bus_lock(m, ch);

        if (guard.owner) {
            end = mx(end, *bus_avail(m, ch));
        }
        if (m->bus_res) {
            end = mx(end, bus_last_end(&m->bus_res[ch]));
        }
        if (m->ca_res) {
            end = mx(end, bus_last_end(&m->ca_res[ch]));
        }
    }
    return end;
}

/*
 * The first window that ends after @t. Each window is fitted around every
 * listed one and inserted by start, so the windows are disjoint and their
 * ends rise with their starts: a binary search on the ends is exact.
 */
static int bus_first_after(const NandBusResList *l, uint64_t t)
{
    int lo = 0, hi = l->n;

    /* Ordered submissions often start beyond the last reservation. */
    if (!hi || nand_bus_window(l, hi - 1)->end <= t) {
        return hi;
    }
    if (nand_bus_window(l, 0)->end > t) {
        return 0;
    }
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;

        if (nand_bus_window(l, mid)->end > t) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    return lo;
}

/* Drop the expired prefix and return the last end removed, or zero. */
static uint64_t bus_prune(NandBusResList *l, uint64_t now)
{
    const NandBusRes *last_cut;
    uint64_t end;
    int cut;

    if (!l->n) {
        return 0;
    }
    end = l->base[l->head].end;
    if (end > now) {
        return 0;
    }
    /* Most ordered submissions retire just the first window. */
    cut = 1;
    if (l->n > 1 && nand_bus_window(l, 1)->end <= now) {
        cut = bus_first_after(l, now);
        end = nand_bus_window(l, cut - 1)->end;
    }
    last_cut = nand_bus_window(l, cut - 1);
    l->pruned_target = last_cut->target;
    l->pruned_flags = last_cut->flags;
    l->n -= cut;
    l->head = (l->head + cut) & (l->cap - 1);
    return end;
}

static inline uint16_t loc_target(const NandMedia *m, const NandLoc *loc)
{
    uint32_t lpt = m->cfg.policy.luns_per_target;

    return (uint16_t)(lpt > 1 ? loc->lun / lpt : loc->lun);
}

static inline uint64_t bus_turn_guard(uint16_t prev_tgt, uint8_t prev_flags,
                                      uint16_t next_tgt, uint64_t turn_ns)
{
    if (!turn_ns) {
        return 0;
    }
    if (prev_flags & NAND_RES_MERGED) {
        return turn_ns;
    }
    if (prev_tgt == NAND_RES_NO_TARGET || next_tgt == NAND_RES_NO_TARGET) {
        return 0;
    }
    return prev_tgt != next_tgt ? turn_ns : 0;
}

/* Retain the gap index across a possible reallocation in bus_book(). */
typedef struct BusGap {
    uint64_t start;
    int index;
} BusGap;

/* earliest s >= start such that [s, s + len) overlaps no booked window */
static BusGap bus_fit(const NandBusResList *l, uint64_t start, uint64_t len)
{
    int i;

    for (i = bus_first_after(l, start); i < l->n; i++) {
        if (nand_bus_window(l, i)->start >= start + len) {
            break;
        }
        start = nand_bus_window(l, i)->end;
    }
    return (BusGap) { .start = start, .index = i };
}

/*
 * Reservation-local bi-directional target selection fit: [s, s + len) must
 * clear both predecessor turnaround guard(P, target) and successor
 * turnaround guard(target, S).
 */
static BusGap bus_fit_target(const NandBusResList *l, uint64_t start,
                             uint64_t len, uint16_t target, uint64_t turn_ns)
{
    int i;

    if (!turn_ns) {
        return bus_fit(l, mx(start, l->low), len);
    }
    if (l->low > 0) {
        uint64_t g0 = bus_turn_guard(l->pruned_target, l->pruned_flags,
                                     target, turn_ns);

        start = mx(start, l->low + g0);
    }
    i = bus_first_after(l, start > turn_ns ? start - turn_ns : 0);
    if (i > 0) {
        const NandBusRes *prev = nand_bus_window(l, i - 1);
        uint64_t gp = bus_turn_guard(prev->target, prev->flags,
                                     target, turn_ns);

        start = mx(start, prev->end + gp);
    }
    for (; i < l->n; i++) {
        const NandBusRes *cur = nand_bus_window(l, i);
        uint64_t gs = bus_turn_guard(target, 0, cur->target, turn_ns);
        uint64_t gp;

        if (start + len + gs <= cur->start) {
            break;
        }
        gp = bus_turn_guard(cur->target, cur->flags, target, turn_ns);
        start = mx(start, cur->end + gp);
    }
    return (BusGap) { .start = start, .index = i };
}

/* tell the optional observer of a bus phase of non-zero length */
static void bus_note(NandMedia *m, uint32_t ch, uint64_t start, uint64_t end)
{
    if (m->cfg.timeline->bus_phase) {
        m->cfg.timeline->bus_phase(m->cfg.timeline_opaque, ch, start, end);
    }
}

typedef enum BusBooking {
    BUS_FULL,
    BUS_MERGED,
    BUS_INSERTED,
} BusBooking;

/*
 * Move the shorter side one slot. For a wrapped move, save the element
 * crossing the boundary after moving its destination out of the way.
 * A prepend only changes head. Appends skip this helper altogether.
 */
static void bus_open_gap(NandBusResList *l, int i)
{
    NandBusRes *r = l->base;
    int last = l->cap - 1;
    int start, count;

    if (i < l->n - i) {
        l->head = (l->head - 1) & last;
        start = l->head;
        count = i;
        if (start + count > last) {
            memmove(r + start, r + start + 1, (last - start) * sizeof(*r));
            r[last] = r[0];
            count -= last - start + 1;
            start = 0;
        }
        if (count) {
            memmove(r + start, r + start + 1, count * sizeof(*r));
        }
    } else {
        start = (l->head + i) & last;
        count = l->n - i;
        if (start + count > last) {
            int spill = start + count - l->cap;

            memmove(r + 1, r, spill * sizeof(*r));
            r[0] = r[last];
            count = last - start;
        }
        if (count) {
            memmove(r + start + 1, r + start, count * sizeof(*r));
        }
    }
}

static BusBooking bus_book_target(NandMedia *m, NandBusResList *l, BusGap gap,
                                  uint64_t len, uint16_t target)
{
    NandBusRes *r;
    int i = gap.index;

    if (l->n == l->cap) {
        if (!l->growable) {
            return BUS_FULL;
        }
        r = NULL;
        if (l->cap <= INT_MAX / 2 &&
            (size_t)l->cap <= SIZE_MAX / sizeof(*r) / 2) {
            r = realloc(l->base, 2 * (size_t)l->cap * sizeof(*r));
        }
        if (!r) {
            /*
             * The phase fits before window i. Close the idle gap before
             * it, preserving all later reservations and their indices.
             * At the front the low watermark plays the same role.
             */
            if (i) {
                NandBusRes *prev = nand_bus_window(l, i - 1);

                prev->end = gap.start + len;
                prev->flags |= NAND_RES_MERGED;
            } else {
                l->low = gap.start + len;
                l->pruned_target = target;
                l->pruned_flags |= NAND_RES_MERGED;
            }
            return BUS_MERGED;
        }
        /* Unwrap the prefix into the newly allocated upper half. */
        if (l->head) {
            memcpy(r + l->cap, r, l->head * sizeof(*r));
        }
        l->base = r;
        if (bus_config(m)->timeline->bus_grow) {
            const NandMediaConfig *cfg = bus_config(m);

            cfg->timeline->bus_grow(cfg->timeline_opaque,
                                    (uint64_t)l->cap * sizeof(*r));
        }
        l->cap *= 2;
    }
    if (i != l->n) {
        bus_open_gap(l, i);
    }
    r = nand_bus_window(l, i);
    r->start = gap.start;
    r->end = gap.start + len;
    r->target = target;
    r->flags = 0;
    l->n++;
    return BUS_INSERTED;
}

static BusBooking bus_book(NandMedia *m, NandBusResList *l, BusGap gap,
                           uint64_t len)
{
    return bus_book_target(m, l, gap, len, NAND_RES_NO_TARGET);
}

/*
 * A data phase's bus time: the whole page, or rounded up for the sectors of
 * it the controller moves, as OC 1.2 charged partial pages.
 */
static uint64_t bus_xfer_ns(const NandMedia *m, const NandLoc *loc)
{
    uint64_t page = m->cfg.timing.page_xfer_ns;
    uint64_t spp = m->cfg.secs_per_page;

    if (!loc->xfer_secs || !spp) {
        return page;
    }
    return (page * loc->xfer_secs + spp - 1) / spp;
}

/* the command phase of @op: the profile's own field, else cmd_addr_ns */
static uint64_t cmd_phase_ns(const NandMedia *m, NandMediaOp op)
{
    const NandMediaTiming *t = &m->cfg.timing;
    int64_t v = op == NAND_MEDIA_READ ? t->rd_cmd_ns :
                op == NAND_MEDIA_PROGRAM ? t->wr_cmd_ns :
                op == NAND_MEDIA_ERASE ? t->er_cmd_ns : 0;

    return v ? v : t->cmd_addr_ns;
}

/* a read's data out: the page plus what goes before and after it */
static uint64_t dout_ns(const NandMedia *m, const NandLoc *loc)
{
    return m->cfg.timing.dout_pre_ns + bus_xfer_ns(m, loc) +
           m->cfg.timing.dout_post_ns;
}

/* a program's data in: the page plus its burst edges and confirm cycle */
static uint64_t din_ns(const NandMedia *m, const NandLoc *loc)
{
    return m->cfg.timing.din_burst_ns + bus_xfer_ns(m, loc) +
           m->cfg.timing.wr_post_ns;
}

/*
 * A GC write can be issued at a future read completion before another
 * LUN submits an earlier operation. Remember the end of the dropped
 * prefix so the earlier phase cannot overlap a forgotten window. ONFI
 * has already pruned at its history floor before scheduling the phases.
 */
static BusGap bus_start(NandBusResList *l, uint64_t now, uint64_t start,
                        uint64_t len)
{
    uint64_t dropped = bus_prune(l, now);

    l->low = mx(l->low, dropped);
    return bus_fit(l, mx(start, l->low), len);
}

/* a phase that happens now: FIFO on the bus, around any booked window */
static uint64_t bus_now(NandMedia *m, uint32_t ch, uint64_t now,
                        uint64_t earliest, uint64_t len)
{
    uint64_t *cha = bus_avail(m, ch);
    uint64_t start;

    if (!len) {
        return earliest;
    }
    start = mx(earliest, *cha);
    if (m->bus_res) {
        start = bus_start(&m->bus_res[ch], now, start, len).start;
    }
    *cha = start + len;
    bus_note(m, ch, start, *cha);
    return *cha;
}

/*
 * A steady stream often expires one window and appends one. Rotate the
 * ring in place, keeping its count even at capacity. Other arrivals still
 * search for a gap and can grow the list or fall back to a FIFO hold.
 */
static bool bus_reserve(NandMedia *m, NandBusResList *l, uint64_t now,
                        uint64_t *start, uint64_t len)
{
    BusGap gap;

    if (l->n && l->base[l->head].end <= now &&
        (l->n == 1 || nand_bus_window(l, 1)->end > now) &&
        nand_bus_window(l, l->n - 1)->end <= *start) {
        NandBusRes *tail = nand_bus_window(l, l->n);

        l->low = mx(l->low, l->base[l->head].end);
        *start = mx(*start, l->low);
        l->head = (l->head + 1) & (l->cap - 1);
        tail->start = *start;
        tail->end = *start + len;
        tail->target = NAND_RES_NO_TARGET;
        tail->flags = 0;
        return true;
    }
    gap = bus_start(l, now, *start, len);
    *start = gap.start;
    return bus_book(m, l, gap, len) != BUS_FULL;
}

/* a phase that happens later (a read's data-out): booked, busy-until untouched */
static uint64_t bus_later(NandMedia *m, uint32_t ch, uint64_t now,
                          uint64_t earliest, uint64_t len)
{
    uint64_t *cha = bus_avail(m, ch);
    uint64_t start;

    if (!len) {
        return earliest;
    }
    start = mx(earliest, *cha);
    if (m->bus_res && bus_reserve(m, &m->bus_res[ch], now, &start, len)) {
        bus_note(m, ch, start, start + len);
        return start + len;
    }
    *cha = start + len;   /* no room to book: bus held from now, as before */
    bus_note(m, ch, start, *cha);
    return *cha;
}

/*
 * Extra read time spent on error correction. Wear, retention age and the
 * caller's extra tiers (program disturb) push a block towards more correction
 * work, so their tiers add and are capped together. Returns 0 unless the
 * caller enabled the model and gave a step.
 */
static uint64_t ecc_extra_ns(NandMedia *m, const NandLoc *loc)
{
    const NandMediaTiming *t = &m->cfg.timing;
    uint64_t tiers = 0;

    if (!m->cfg.policy.ecc_on_read || !t->ecc_step_ns) {
        return 0;
    }
    if (t->ecc_pe_per_tier) {
        tiers += loc->pe_cycles / (uint32_t)t->ecc_pe_per_tier;
    }
    if (t->ecc_retention_per_tier_sec) {
        tiers += loc->age_sec / (uint32_t)t->ecc_retention_per_tier_sec;
    }
    tiers += loc->extra_tiers;
    if (tiers > (uint64_t)t->ecc_max_tiers) {
        tiers = t->ecc_max_tiers;
    }
    return (uint64_t)t->ecc_step_ns * tiers;
}

/* One permanent triangular draw per physical block, across all erases. */
static uint64_t block_variation(const NandMediaConfig *cfg, const NandLoc *l,
                                uint64_t ns)
{
    uint64_t x = ((uint64_t)cfg->timing_seed << 32) | l->blk;
    int64_t ppm;

    x ^= ((uint64_t)l->ch << 40 | (uint64_t)l->lun << 20 | l->pl) *
         UINT64_C(0xd1342543de82ef95);
    x += UINT64_C(0x243f6a8885a308d3);
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31;
    ppm = ((int64_t)(uint16_t)x - (uint16_t)(x >> 16)) *
          cfg->block_ppm / 65536;
    return ((__uint128_t)ns * (1000000 + ppm) + 500000) / 1000000;
}

/*
 * Stable per physical page and erase generation. Cost probes and actual
 * bookings see the same sample without advancing any shared PRNG state.
 */
static uint64_t page_variation(const NandMediaConfig *cfg, const NandLoc *l,
                               uint64_t ns)
{
    uint64_t x = ((uint64_t)l->blk << 32) | l->pg;
    int64_t ppm = 1000000;

    x ^= ((uint64_t)cfg->timing_seed << 32 | l->pe_cycles) *
         UINT64_C(0x9e3779b97f4a7c15);
    x ^= ((uint64_t)l->ch << 40 | (uint64_t)l->lun << 20 | l->pl) *
         UINT64_C(0xd1342543de82ef95);
    /* SplitMix64 finalizer. Two independent 16-bit draws give a triangle. */
    x += UINT64_C(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31;
    ppm += ((int64_t)(uint16_t)x - (uint16_t)(x >> 16)) *
           cfg->jitter_ppm / 65536;
    if (((x >> 32) * 1000000 >> 32) < cfg->tail_ppm) {
        ppm += cfg->tail_pct * 10000;
    }
    return ((__uint128_t)ns * ppm + 500000) / 1000000;
}

/*
 * The thermal throttle and a slow die (die_slow) stretch the array time
 * (tR, tPROG, tBERS) only: ECC, bus phases and queue wait keep their
 * length. 100 is nominal. The die factor applies after the thermal one,
 * when the op is booked: work booked before a change keeps its length.
 */
static uint64_t throttled(const NandMedia *m, const NandLoc *loc, uint64_t ns)
{
    uint32_t pct = m->throttle_pct ?
                   __atomic_load_n(m->throttle_pct, __ATOMIC_RELAXED) : 100;

    if (m->cfg.block_ppm) {
        ns = block_variation(&m->cfg, loc, ns);
    }
    if (m->cfg.jitter_ppm || m->cfg.tail_ppm) {
        ns = page_variation(&m->cfg, loc, ns);
    }
    if (m->cfg.temperature_k || m->cfg.wear_ppm_per_pe) {
        uint64_t ppm = (uint64_t)m->cfg.wear_ppm_per_pe * loc->pe_cycles;

        if (m->cfg.temperature_k && ppm < 1000000) {
            uint16_t k = __atomic_load_n(m->cfg.temperature_k,
                                         __ATOMIC_RELAXED);

            if (k > 300) {
                ppm += (uint64_t)(k - 300) * m->cfg.temp_ppm_per_k;
            }
        }
        /* The increment is capped at one nominal array time. */
        if (ppm > 1000000) {
            ppm = 1000000;
        }
        ns += (__uint128_t)ns * ppm / 1000000;
    }
    if (pct != 100) {
        ns = ns * pct / 100;
    }
    if (m->lun_pct) {
        pct = __atomic_load_n(&m->lun_pct[loc->ch * m->cfg.luns_per_ch +
                                          loc->lun], __ATOMIC_RELAXED);
        if (pct != 100) {
            ns = ns * pct / 100;
        }
    }
    return ns;
}

/*
 * One implicit Euler step per idle gap and array phase. Use the end of
 * booked work as the earliest sample and never mutate the state on query.
 */
uint64_t nand_die_rise_uk(const NandDieStat *d, uint64_t now, uint64_t tau)
{
    if (!tau || now <= d->end_ns || !d->rise_uk) {
        return d->rise_uk;
    }
    return (__uint128_t)d->rise_uk * tau /
           ((__uint128_t)tau + (now - d->end_ns));
}

static void die_heat(const NandMediaConfig *cfg, NandDieStat *d,
                     uint64_t start, uint64_t ns, NandMediaOp op,
                     unsigned planes)
{
    uint64_t tau = cfg->die_tau_ns;
    uint64_t energy = (uint64_t)cfg->die_energy_nj[op] * planes;
    uint64_t rise = nand_die_rise_uk(d, start, tau);
    __uint128_t heat = (__uint128_t)rise * tau;

    /* nJ/ns gives watts, and mK/mW equals K/W. Keep microkelvin. */
    heat += (__uint128_t)energy * cfg->die_r * 1000000;
    heat /= (__uint128_t)tau + ns;
    d->rise_uk = heat > UINT64_MAX ? UINT64_MAX : (uint64_t)heat;
    d->peak_uk = mx(d->peak_uk, d->rise_uk);
    d->end_ns = start + ns;
    d->energy_nj += energy > UINT64_MAX - d->energy_nj ?
                    UINT64_MAX - d->energy_nj : energy;
}

/*
 * The BBSSD worker serializes updates. Charge one energy interval per
 * booking, starting no earlier than the selected die can accept it.
 * A hot die doubles the interval, without moving an earlier reservation.
 */
static uint64_t power_start(NandMedia *m, const NandLoc *loc, uint64_t start,
                            NandMediaOp op, unsigned planes)
{
    const NandMediaConfig *cfg = &m->cfg;
    NandDieStat *ch;
    uint64_t charge;

    if (!cfg->channel_mw || !m->die_stat) {
        return start;
    }
    ch = &m->die_stat[loc->ch * cfg->luns_per_ch];
    start = mx(start, ch->channel_ready);
    charge = (uint64_t)cfg->die_energy_nj[op] * planes * 1000;
    if (cfg->channel_hot_k) {
        uint16_t ambient_k = cfg->temperature_k ?
                             __atomic_load_n(cfg->temperature_k,
                                             __ATOMIC_RELAXED) :
                             cfg->die_ambient_k;
        uint64_t rise_k = nand_die_rise_uk(&ch[loc->lun], start,
                                           cfg->die_tau_ns) / 1000000;

        if (ambient_k + rise_k >= cfg->channel_hot_k) {
            charge *= 2;
        }
    }
    ch->channel_ready = start + (charge + cfg->channel_mw - 1) /
                                cfg->channel_mw;
    return start;
}

/*
 * Count one booking of @loc's LUN: it could start at @eligible, started at
 * @start and holds the array for @ns. The FTL thread is the only caller.
 */
static inline void die_acct(NandMedia *m, const NandLoc *loc,
                            uint64_t eligible, uint64_t start, uint64_t ns,
                            NandMediaOp op, unsigned planes)
{
    NandDieStat *d;

    if (!m->die_stat) {
        return;
    }
    d = &m->die_stat[loc->ch * m->cfg.luns_per_ch + loc->lun];
    d->ops++;
    if (start > eligible) {
        d->waits++;
        d->wait_ns += start - eligible;
    }
    d->array_ns += ns;
    if (m->cfg.die_tau_ns) {
        die_heat(&m->cfg, d, start, ns, op, planes);
    }
}

/* per-op array latency, honoring flat vs table + bbssd page-type multiplier */
static uint64_t array_lat(NandMedia *m, const NandLoc *loc, NandMediaOp op)
{
    const NandMediaTiming *t = &m->cfg.timing;
    uint64_t lat;

    if (op == NAND_MEDIA_ERASE) {
        return throttled(m, loc, m->cfg.policy.use_flat_timing ? t->er_ns :
                            t->er_table_ns[loc->flash_type]);
    }
    if (op == NAND_MEDIA_READ) {
        lat = m->cfg.policy.use_flat_timing ?
              t->rd_ns : t->rd_table_ns[loc->flash_type][loc->page_type];
        return throttled(m, loc, lat) + ecc_extra_ns(m, loc);
    }
    /* program */
    if (loc->oneshot) {
        if (t->oneshot_wr_ns > 0) {
            lat = (uint64_t)t->oneshot_wr_ns;
        } else if (!m->cfg.policy.use_flat_timing) {
            int64_t best = 0;

            for (int p = 0; p < NAND_MEDIA_MAX_PGTYPE; p++) {
                if (t->wr_table_ns[loc->flash_type][p] > best) {
                    best = t->wr_table_ns[loc->flash_type][p];
                }
            }
            lat = best > 0 ? (uint64_t)best : (uint64_t)t->wr_ns;
        } else {
            lat = (uint64_t)t->wr_ns;
        }
        return throttled(m, loc, lat);
    }
    lat = m->cfg.policy.use_flat_timing ?
          t->wr_ns : t->wr_table_ns[loc->flash_type][loc->page_type];
    if (m->cfg.policy.use_flat_timing && t->pgtype_lat) {
        lat = lat * t->pgtype_mult[loc->page_type] / 1000;
    }
    return throttled(m, loc, lat);
}

/*
 * Planes share an array interval. With per-block wear, select the slowest
 * combined array and ECC time, keeping the ECC attribution of that plane.
 * Otherwise the group shares its first plane's nominal latency as before.
 */
static uint64_t multiplane_lat(NandMedia *m, const NandLoc *locs, int nlocs,
                               NandMediaOp op, uint64_t *ecc)
{
    uint64_t lat = array_lat(m, locs, op);
    uint64_t extra = op == NAND_MEDIA_READ ? ecc_extra_ns(m, locs) : 0;

    if (m->cfg.wear_ppm_per_pe || m->cfg.jitter_ppm || m->cfg.tail_ppm) {
        for (int i = 1; i < nlocs; i++) {
            uint64_t other = array_lat(m, &locs[i], op);

            if (other > lat) {
                lat = other;
                if (op == NAND_MEDIA_READ) {
                    extra = ecc_extra_ns(m, &locs[i]);
                }
            }
        }
    } else if (op == NAND_MEDIA_READ && m->cfg.policy.ecc_on_read) {
        lat -= extra;
        for (int i = 1; i < nlocs; i++) {
            extra = mx(extra, ecc_extra_ns(m, &locs[i]));
        }
        lat += extra;
    }
    if (ecc) {
        *ecc = extra;
    }
    return lat;
}

/* the timeline of plane @p of the LUN at @loc */
static uint64_t *plane_of(NandMedia *m, const NandLoc *loc, uint32_t p)
{
    NandLoc l = *loc;

    l.pl = p;
    return m->cfg.timeline->plane_avail(m->cfg.timeline_opaque, &l);
}

/*
 * NAND_CONTEND_LUN_PE_PLANE_READ (independent plane reads / IMPR):
 *   read:     start after the LUN's P/E barrier and its own plane,
 *             enforcing optional impr_max_planes, impr_same_pgtype and
 *             per-die peak-current (die_icc_max_ma / plane_read_ma) limits.
 *   P/E:      start after the barrier and every plane of the LUN.
 * Callers that do not name the operation get the P/E rule, the safe one.
 */
static size_t pr_plane_idx(const NandMedia *m, const NandLoc *loc, uint32_t p)
{
    return ((size_t)loc->ch * m->cfg.luns_per_ch + loc->lun) *
           m->cfg.planes_per_lun + p;
}

static uint64_t pr_start(NandMedia *m, const NandLoc *loc, uint64_t t,
                         bool read)
{
    uint64_t s = mx(t, *m->cfg.timeline->lun_avail(m->cfg.timeline_opaque,
                                                    loc));

    if (read) {
        uint32_t cap = m->cfg.planes_per_lun;
        bool same_pg = m->cfg.policy.impr_same_pgtype && m->plane_pgtype;

        s = mx(s, *plane_of(m, loc, loc->pl));
        if (m->cfg.policy.impr_max_planes &&
            m->cfg.policy.impr_max_planes < cap) {
            cap = m->cfg.policy.impr_max_planes;
        }
        if (m->cfg.policy.die_icc_max_ma && m->cfg.policy.plane_read_ma) {
            uint32_t icc_cap = m->cfg.policy.die_icc_max_ma /
                               m->cfg.policy.plane_read_ma;

            if (icc_cap < 1) {
                icc_cap = 1;
            }
            if (icc_cap < cap) {
                cap = icc_cap;
            }
        }
        if (cap >= m->cfg.planes_per_lun && !same_pg) {
            return s;
        }
        for (uint32_t guard = 0; guard <= m->cfg.planes_per_lun; guard++) {
            uint32_t active = 0;
            uint64_t earliest = UINT64_MAX;
            uint64_t conflict = 0;

            for (uint32_t p = 0; p < m->cfg.planes_per_lun; p++) {
                uint64_t pend;

                if (p == loc->pl) {
                    continue;
                }
                pend = *plane_of(m, loc, p);
                if (pend <= s) {
                    continue;
                }
                if (same_pg &&
                    m->plane_pgtype[pr_plane_idx(m, loc, p)] !=
                    loc->page_type) {
                    conflict = mx(conflict, pend);
                } else {
                    active++;
                    if (pend < earliest) {
                        earliest = pend;
                    }
                }
            }
            if (conflict > s) {
                s = conflict;
                m->impr_staggers++;
                continue;
            }
            if (active >= cap && earliest < UINT64_MAX) {
                s = earliest;
                m->impr_staggers++;
                continue;
            }
            break;
        }
        return s;
    }
    for (uint32_t p = 0; p < m->cfg.planes_per_lun; p++) {
        s = mx(s, *plane_of(m, loc, p));
    }
    return s;
}

static void pr_commit(NandMedia *m, const NandLoc *loc, uint64_t done,
                      bool read)
{
    if (read) {
        *plane_of(m, loc, loc->pl) = done;
        if (m->plane_pgtype) {
            m->plane_pgtype[pr_plane_idx(m, loc, loc->pl)] = loc->page_type;
        }
        return;
    }
    *m->cfg.timeline->lun_avail(m->cfg.timeline_opaque, loc) = done;
    for (uint32_t p = 0; p < m->cfg.planes_per_lun; p++) {
        *plane_of(m, loc, p) = done;
    }
}

/* bind the array start to the configured resources (exact bbssd ordering) */
static uint64_t array_contend_start(NandMedia *m, const NandLoc *loc, uint64_t t)
{
    uint64_t s = t;

    if (m->cfg.policy.array_contend == NAND_CONTEND_LUN_PE_PLANE_READ) {
        return pr_start(m, loc, t, false);
    }
    if (m->cfg.policy.array_contend == NAND_CONTEND_LUN_ONLY ||
        m->cfg.policy.array_contend == NAND_CONTEND_LUN_AND_PLANE) {
        uint64_t *lun = m->cfg.timeline->lun_avail(m->cfg.timeline_opaque, loc);
        s = mx(s, *lun);
    }
    if (m->cfg.policy.array_contend == NAND_CONTEND_PLANE_ONLY ||
        m->cfg.policy.array_contend == NAND_CONTEND_LUN_AND_PLANE) {
        uint64_t *pl = m->cfg.timeline->plane_avail(m->cfg.timeline_opaque, loc);
        s = mx(s, *pl);
    }
    return s;
}

/*
 * A read that preempted an in-flight P/E: push back every guarded timeline that
 * was busy at t by the read's occupancy, so the suspended operation finishes
 * that much later. Timelines that were already idle at t are left alone.
 */
static void array_suspend_extend(NandMedia *m, const NandLoc *loc, uint64_t t,
                                 uint64_t shift)
{
    if (m->cfg.policy.array_contend == NAND_CONTEND_LUN_ONLY ||
        m->cfg.policy.array_contend == NAND_CONTEND_LUN_AND_PLANE) {
        uint64_t *lun = m->cfg.timeline->lun_avail(m->cfg.timeline_opaque, loc);
        if (*lun > t) {
            *lun += shift;
        }
    }
    if (m->cfg.policy.array_contend == NAND_CONTEND_PLANE_ONLY ||
        m->cfg.policy.array_contend == NAND_CONTEND_LUN_AND_PLANE) {
        uint64_t *pl = m->cfg.timeline->plane_avail(m->cfg.timeline_opaque, loc);
        if (*pl > t) {
            *pl += shift;
        }
    }
}

static void array_commit(NandMedia *m, const NandLoc *loc, uint64_t done)
{
    if (m->cfg.policy.array_contend == NAND_CONTEND_LUN_PE_PLANE_READ) {
        pr_commit(m, loc, done, false);
        return;
    }
    if (m->cfg.policy.array_contend == NAND_CONTEND_LUN_ONLY ||
        m->cfg.policy.array_contend == NAND_CONTEND_LUN_AND_PLANE) {
        *m->cfg.timeline->lun_avail(m->cfg.timeline_opaque, loc) = done;
    }
    if (m->cfg.policy.array_contend == NAND_CONTEND_PLANE_ONLY ||
        m->cfg.policy.array_contend == NAND_CONTEND_LUN_AND_PLANE) {
        *m->cfg.timeline->plane_avail(m->cfg.timeline_opaque, loc) = done;
    }
}

/* the same, with the operation: a read binds only its plane under plane reads */
static uint64_t array_contend_op(NandMedia *m, const NandLoc *loc, uint64_t t,
                                 NandMediaOp op)
{
    if (m->cfg.policy.array_contend == NAND_CONTEND_LUN_PE_PLANE_READ) {
        return pr_start(m, loc, t, op == NAND_MEDIA_READ);
    }
    return array_contend_start(m, loc, t);
}

static void array_commit_op(NandMedia *m, const NandLoc *loc, uint64_t done,
                            NandMediaOp op)
{
    if (m->cfg.policy.array_contend == NAND_CONTEND_LUN_PE_PLANE_READ) {
        pr_commit(m, loc, done, op == NAND_MEDIA_READ);
        return;
    }
    array_commit(m, loc, done);
}

/* the owner slots of @loc's LUN: [0] the LUN word, [1 + p] plane p */
static uint8_t *own_of(const NandMedia *m, const NandLoc *loc)
{
    size_t lun = (size_t)loc->ch * m->cfg.luns_per_ch + loc->lun;

    return m->owner + lun * (1 + m->cfg.planes_per_lun);
}

/* a word that ends strictly later than the start so far sets the start */
static inline void own_pick(uint64_t v, uint8_t o, uint64_t *s, uint8_t *by)
{
    if (v > *s) {
        *s = v;
        *by = o;
    }
}

/*
 * The start array_contend_op() gives @op at @loc from @t, and in @by the
 * owner of the word that set it. The words go in a fixed order: LUN, then
 * the plane of @loc, or every plane for a program or erase under plane
 * reads; an equal end keeps the earlier word. @by stays as it was when no
 * word ends after @t, so a group of locations can share one call chain.
 */
static uint64_t own_start(NandMedia *m, const NandLoc *loc, uint64_t t,
                          bool pe, uint8_t *by)
{
    void *op = m->cfg.timeline_opaque;
    const uint8_t *o = own_of(m, loc);
    uint64_t s = t;

    switch (m->cfg.policy.array_contend) {
    case NAND_CONTEND_LUN_ONLY:
        own_pick(*m->cfg.timeline->lun_avail(op, loc), o[0], &s, by);
        break;
    case NAND_CONTEND_LUN_AND_PLANE:
        own_pick(*m->cfg.timeline->lun_avail(op, loc), o[0], &s, by);
        own_pick(*plane_of(m, loc, loc->pl), o[1 + loc->pl], &s, by);
        break;
    case NAND_CONTEND_PLANE_ONLY:
        own_pick(*plane_of(m, loc, loc->pl), o[1 + loc->pl], &s, by);
        break;
    case NAND_CONTEND_LUN_PE_PLANE_READ:
        own_pick(*m->cfg.timeline->lun_avail(op, loc), o[0], &s, by);
        if (!pe) {
            own_pick(*plane_of(m, loc, loc->pl), o[1 + loc->pl], &s, by);
            break;
        }
        for (uint32_t p = 0; p < m->cfg.planes_per_lun; p++) {
            own_pick(*plane_of(m, loc, p), o[1 + p], &s, by);
        }
        break;
    }
    return s;
}

static inline void own_set(uint64_t *w, uint8_t *o, uint64_t done, uint8_t by)
{
    if (done > *w) {
        *o = by;
    }
}

/*
 * Before a commit of @done: @by owns each word the commit moves forward.
 * The words are those array_commit_op() writes (@pe for a program or
 * erase); a word that stays where it is keeps its owner.
 */
static void own_commit(NandMedia *m, const NandLoc *loc, bool pe,
                       uint64_t done, uint8_t by)
{
    void *op = m->cfg.timeline_opaque;
    uint8_t *o = own_of(m, loc);

    switch (m->cfg.policy.array_contend) {
    case NAND_CONTEND_LUN_ONLY:
        own_set(m->cfg.timeline->lun_avail(op, loc), &o[0], done, by);
        break;
    case NAND_CONTEND_LUN_AND_PLANE:
        own_set(m->cfg.timeline->lun_avail(op, loc), &o[0], done, by);
        own_set(plane_of(m, loc, loc->pl), &o[1 + loc->pl], done, by);
        break;
    case NAND_CONTEND_PLANE_ONLY:
        own_set(plane_of(m, loc, loc->pl), &o[1 + loc->pl], done, by);
        break;
    case NAND_CONTEND_LUN_PE_PLANE_READ:
        if (!pe) {
            own_set(plane_of(m, loc, loc->pl), &o[1 + loc->pl], done, by);
            break;
        }
        own_set(m->cfg.timeline->lun_avail(op, loc), &o[0], done, by);
        for (uint32_t p = 0; p < m->cfg.planes_per_lun; p++) {
            own_set(plane_of(m, loc, p), &o[1 + p], done, by);
        }
        break;
    }
}

int nand_media_track(NandMedia *m)
{
    uint64_t bytes = nand_media_owner_bytes(m);

    if (m->owner) {
        return 0;
    }
    if (bytes > SIZE_MAX) {
        return -1;
    }
    m->owner = media_calloc(bytes, 1);
    return m->owner ? 0 : -1;
}

uint8_t nand_media_owner(const NandMedia *m, const NandLoc *loc, int plane)
{
    if (!m->owner) {
        return 0;
    }
    return own_of(m, loc)[plane < 0 ? 0 : 1 + plane];
}

/*
 * The suspend state for an array position: the plane under a plane-only rule,
 * otherwise the LUN, since a LUN rule makes the whole LUN one position.
 */
static NandSuspendState *suspend_state(NandMedia *m, const NandLoc *loc)
{
    const NandMediaConfig *c = &m->cfg;
    uint64_t idx;

    if (!m->susp || loc->ch >= c->nchs || loc->lun >= c->luns_per_ch ||
        loc->pl >= c->planes_per_lun) {
        return NULL;
    }
    idx = (uint64_t)loc->ch * c->luns_per_ch + loc->lun;
    if (c->policy.array_contend == NAND_CONTEND_PLANE_ONLY) {
        idx = idx * c->planes_per_lun + loc->pl;
    }

    return &m->susp[idx];
}

/* record what an operation that went through the ordinary rule occupies */
static void suspend_note(NandMedia *m, const NandLoc *loc, NandMediaOp op,
                         uint64_t done)
{
    NandSuspendState *st = suspend_state(m, loc);

    if (!st) {
        return;
    }
    if (op == NAND_MEDIA_READ) {
        st->rd_end = mx(st->rd_end, done);
    } else {
        if (done >= st->pe_end) {
            st->pe_is_erase = (op == NAND_MEDIA_ERASE);
            st->pe_origin = loc->origin;
            st->pe_prio = loc->prio;
        }
        if (done > mx(st->rd_end, st->prio_rd_end)) {
            st->bypass_cnt = 0;
        }
        st->pe_end = mx(st->pe_end, done);
    }
}

static uint8_t eff_sq_prio(uint8_t origin, uint8_t prio)
{
    if (origin != NAND_ORIGIN_HOST) {
        return 0;
    }
    return prio ? prio : 2;
}

static bool preempt_allow_suspend(const NandMedia *m, const NandLoc *rd,
                                  uint8_t pe_origin, uint8_t pe_prio)
{
    switch (m->cfg.policy.preempt_policy) {
    case NAND_PREEMPT_LEGACY:
        return true;
    case NAND_PREEMPT_HOST:
        return rd->origin == NAND_ORIGIN_HOST &&
               pe_origin != NAND_ORIGIN_HOST;
    case NAND_PREEMPT_SQ_PRIO:
        return eff_sq_prio(rd->origin, rd->prio) >
               eff_sq_prio(pe_origin, pe_prio);
    default:
        return true;
    }
}

static bool preempt_allow_bypass(const NandMedia *m, const NandLoc *rd,
                                 uint8_t win_origin, uint8_t win_prio)
{
    switch (m->cfg.policy.preempt_policy) {
    case NAND_PREEMPT_LEGACY:
        return true;
    case NAND_PREEMPT_HOST:
        return rd->origin == NAND_ORIGIN_HOST ||
               win_origin != NAND_ORIGIN_HOST;
    case NAND_PREEMPT_SQ_PRIO:
        return eff_sq_prio(rd->origin, rd->prio) >=
               eff_sq_prio(win_origin, win_prio);
    default:
        return true;
    }
}

/*
 * Slide the program/erase windows that read_prio keeps by @by: a window that
 * runs past @from ends later, and one that starts at or after @from starts
 * later.
 */
static void prio_slide(NandSuspendState *st, uint64_t from, uint64_t by)
{
    if (st->win_floor > from) {
        st->win_floor += by;
    }
    for (int i = 0; i < st->nwin; i++) {
        if (st->win_end[i] > from) {
            st->win_end[i] += by;
        }
        if (st->win_start[i] >= from) {
            st->win_start[i] += by;
        }
    }
}

/*
 * Record a program or erase window [start, end) for read_prio and
 * pe_suspend, with what it writes: pages [@pg, @pg + @npg) on plane
 * @loc->pl of block @loc->blk (NAND_PRIO_ALL_PAGES: the whole block). A
 * full list drops its first window; a read then waits at least for its
 * end, so a dropped window can only make a read later, never overlap it.
 */
static void prio_note(NandMedia *m, const NandLoc *loc, NandMediaOp op,
                      uint32_t pg, uint32_t npg, uint64_t start, uint64_t end)
{
    NandSuspendState *st;
    uint32_t pl = loc->pl < 32 ? 1u << loc->pl : ~0u;
    int i;

    if (!(m->cfg.policy.read_prio || m->cfg.policy.page_deps ||
          m->cfg.policy.pe_suspend)) {
        return;
    }
    st = suspend_state(m, loc);
    if (!st) {
        return;
    }
    /* a multi-plane booking under the LUN rule notes one window per plane */
    for (i = 0; i < st->nwin; i++) {
        if (st->win_start[i] == start && st->win_end[i] == end &&
            st->win_blk[i] == loc->blk && st->win_pg[i] == pg &&
            st->win_npg[i] == npg) {
            st->win_planes[i] |= pl;
            if (loc->prio > st->win_prio[i]) {
                st->win_prio[i] = loc->prio;
            }
            return;
        }
    }
    if (st->nwin == NAND_PRIO_WINDOWS) {
        st->win_floor = mx(st->win_floor, st->win_end[0]);
        memmove(st->win_start, st->win_start + 1,
                (NAND_PRIO_WINDOWS - 1) * sizeof(st->win_start[0]));
        memmove(st->win_end, st->win_end + 1,
                (NAND_PRIO_WINDOWS - 1) * sizeof(st->win_end[0]));
        memmove(st->win_blk, st->win_blk + 1,
                (NAND_PRIO_WINDOWS - 1) * sizeof(st->win_blk[0]));
        memmove(st->win_pg, st->win_pg + 1,
                (NAND_PRIO_WINDOWS - 1) * sizeof(st->win_pg[0]));
        memmove(st->win_npg, st->win_npg + 1,
                (NAND_PRIO_WINDOWS - 1) * sizeof(st->win_npg[0]));
        memmove(st->win_planes, st->win_planes + 1,
                (NAND_PRIO_WINDOWS - 1) * sizeof(st->win_planes[0]));
        memmove(st->win_origin, st->win_origin + 1,
                (NAND_PRIO_WINDOWS - 1) * sizeof(st->win_origin[0]));
        memmove(st->win_prio, st->win_prio + 1,
                (NAND_PRIO_WINDOWS - 1) * sizeof(st->win_prio[0]));
        memmove(st->win_op, st->win_op + 1,
                (NAND_PRIO_WINDOWS - 1) * sizeof(st->win_op[0]));
        st->nwin--;
    }
    for (i = st->nwin; i > 0 && st->win_start[i - 1] > start; i--) {
        st->win_start[i] = st->win_start[i - 1];
        st->win_end[i] = st->win_end[i - 1];
        st->win_blk[i] = st->win_blk[i - 1];
        st->win_pg[i] = st->win_pg[i - 1];
        st->win_npg[i] = st->win_npg[i - 1];
        st->win_planes[i] = st->win_planes[i - 1];
        st->win_origin[i] = st->win_origin[i - 1];
        st->win_prio[i] = st->win_prio[i - 1];
        st->win_op[i] = st->win_op[i - 1];
    }
    st->win_start[i] = start;
    st->win_end[i] = end;
    st->win_blk[i] = loc->blk;
    st->win_pg[i] = pg;
    st->win_npg[i] = npg;
    st->win_planes[i] = pl;
    st->win_origin[i] = loc->origin;
    st->win_prio[i] = loc->prio;
    st->win_op[i] = (uint8_t)op;
    st->nwin++;
}

/* whether window @i writes the page a read of @loc wants */
static bool prio_writes(const NandSuspendState *st, int i, const NandLoc *loc)
{
    uint32_t pl = loc->pl < 32 ? 1u << loc->pl : ~0u;

    return st->win_blk[i] == loc->blk && (st->win_planes[i] & pl) &&
           loc->pg >= st->win_pg[i] &&
           loc->pg - st->win_pg[i] < st->win_npg[i];
}

/*
 * Whether a window not yet ended at @t writes the page a read wants. A
 * dropped window that has not ended may have written it, so it counts.
 */
static bool prio_depends(NandMedia *m, const NandLoc *loc, uint64_t t)
{
    NandSuspendState *st;

    if (!(m->cfg.policy.read_prio || m->cfg.policy.page_deps)) {
        return false;
    }
    st = suspend_state(m, loc);
    if (st && st->win_floor > t) {
        return true;
    }
    for (int i = 0; st && i < st->nwin; i++) {
        if (st->win_end[i] > t && prio_writes(st, i, loc)) {
            return true;
        }
    }
    return false;
}

/*
 * Where a read starts under read_prio, given the time the array is busy
 * until. The read waits for the program or erase that runs when it can
 * start, and for the reads that went ahead before it; the programs and
 * erases queued after that slide as far as its array time @alat pushes
 * them. *slide is how far the last window moved. Returns false to leave
 * the read to the ordinary rule, when no queued window starts after the
 * read could.
 */
static bool prio_read_start(NandMedia *m, const NandLoc *loc, uint64_t t,
                            uint64_t busy_until, uint64_t alat,
                            uint64_t *start, uint64_t *slide)
{
    NandSuspendState *st = suspend_state(m, loc);
    uint64_t rs, cur, carry = 0;
    bool queued = false;
    bool policy_blocked = false;
    int i, k;

    if (!m->cfg.policy.read_prio || !st || t >= busy_until) {
        return false;
    }
    for (i = 0, k = 0; i < st->nwin; i++) {
        if (st->win_end[i] > t) {
            st->win_start[k] = st->win_start[i];
            st->win_end[k] = st->win_end[i];
            st->win_blk[k] = st->win_blk[i];
            st->win_pg[k] = st->win_pg[i];
            st->win_npg[k] = st->win_npg[i];
            st->win_planes[k] = st->win_planes[i];
            st->win_origin[k] = st->win_origin[i];
            st->win_prio[k] = st->win_prio[i];
            st->win_op[k++] = st->win_op[i];
        }
    }
    st->nwin = k;
    /*
     * A window runs if it started before the read could, or starts as the
     * read arrives; a window that starts where an earlier one ends is queued.
     * The read never goes ahead of a window that writes its page: it would
     * return data the die does not hold yet.
     */
    rs = mx(mx(t, mx(st->rd_end, st->prio_rd_end)), st->win_floor);
    for (i = 0; i < st->nwin; i++) {
        if (prio_writes(st, i, loc)) {
            rs = mx(rs, st->win_end[i]);
        } else if (!preempt_allow_bypass(m, loc, st->win_origin[i],
                                         st->win_prio[i])) {
            if (st->win_start[i] > t && st->win_start[i] >= rs) {
                policy_blocked = true;
            }
            rs = mx(rs, st->win_end[i]);
        }
    }
    for (i = 0; i < st->nwin; i++) {
        if (st->win_start[i] < rs ||
            (st->win_start[i] == t && rs == t)) {
            rs = mx(rs, st->win_end[i]);
        } else {
            queued = true;
        }
    }
    if (!queued || rs >= busy_until) {
        if (policy_blocked) {
            m->prio_rej_policy++;
        }
        return false;
    }
    if (m->cfg.policy.read_bypass_max &&
        st->bypass_cnt >= m->cfg.policy.read_bypass_max) {
        m->prio_rej_bypass++;
        st->bypass_cnt = 0;
        return false;
    }
    st->bypass_cnt++;
    /*
     * Push each queued window only as far as the work before it now ends:
     * a gap absorbs the delay, so a window far in the future stays put.
     */
    cur = rs + alat;
    for (i = 0; i < st->nwin; i++) {
        if (st->win_start[i] < rs) {
            continue;
        }
        carry = st->win_start[i] < cur ? cur - st->win_start[i] : 0;
        st->win_start[i] += carry;
        st->win_end[i] += carry;
        cur = st->win_end[i];
    }
    if (st->pe_end > rs) {
        st->pe_end += carry;
    }
    if (st->budget_end > rs) {
        st->budget_end += carry;
    }
    st->prio_rd_end = rs + alat;
    *start = rs;
    *slide = carry;

    return true;
}

/*
 * Where a read starts under program/erase suspend, given the time the array is
 * busy until. Only a program or erase is suspended: a read that finds the array
 * busy with other reads queues behind them, and one that finds a suspension
 * already open joins it behind the reads in it without paying the overhead a
 * second time. A program or erase allows max_suspends suspensions (0: any);
 * past them a read waits. Resuming adds tresume_ns to the suspended work.
 * Returns false to leave the read to the ordinary rule; otherwise sets
 * *start, and *shift, how far the suspended work slides.
 *
 * The state is read and written without a lock, so the caller must serialize
 * the operations on a position -- bbssd and ZNS run them on one FTL thread.
 */
void nand_media_set_preempt_cb(NandMedia *m, NandPreemptCb cb, void *opaque)
{
    m->preempt_cb = cb;
    m->preempt_opaque = opaque;
}

static bool suspend_read_start(NandMedia *m, const NandLoc *loc, uint64_t t,
                               uint64_t busy_until, uint64_t alat,
                               uint64_t *start, uint64_t *shift)
{
    NandSuspendState *st = suspend_state(m, loc);

    if (!m->cfg.policy.pe_suspend) {
        return false;
    }
    if (!st || t >= busy_until || t >= st->pe_end) {
        /*
         * No program or erase in flight: the next one starts a new budget.
         * Programs queued back to back share one, so a queued program
         * cannot refill the budget of the one that runs.
         */
        if (st && t >= st->pe_end) {
            st->nsusp = 0;
            st->shift_acc_ns = 0;
        }
        return false;
    }
    if (st->rd_end > t) {
        uint64_t active_end = st->pe_end;
        uint8_t act_orig = st->pe_origin;
        uint8_t act_prio = st->pe_prio;
        bool act_erase = st->pe_is_erase;

        for (int i = 0; i < st->nwin; i++) {
            if (st->win_start[i] <= t && t < st->win_end[i]) {
                active_end = st->win_end[i];
                act_orig = st->win_origin[i];
                act_prio = st->win_prio[i];
                act_erase = (st->win_op[i] == NAND_MEDIA_ERASE);
                break;
            }
        }
        if (!preempt_allow_suspend(m, loc, act_orig, act_prio)) {
            m->susp_rej_policy++;
            return false;
        }
        if (m->preempt_cb) {
            uint8_t cur_op = act_erase ? NAND_MEDIA_ERASE
                                       : NAND_MEDIA_PROGRAM;
            int dec = m->preempt_cb(m->preempt_opaque, loc->ch, loc->lun,
                                    cur_op, NAND_MEDIA_READ, st->nsusp,
                                    active_end > t ? active_end - t : 0, t);

            if (dec == 0) {
                m->susp_rej_policy++;
                return false;
            }
        }
        if (m->cfg.suspend_max_shift_ns &&
            st->shift_acc_ns + alat > m->cfg.suspend_max_shift_ns) {
            m->susp_rej_shift++;
            return false;
        }
        *start = st->rd_end;
        *shift = alat;
    } else {
        uint64_t active_end = st->pe_end;
        uint8_t act_orig = st->pe_origin;
        uint8_t act_prio = st->pe_prio;
        bool act_erase = st->pe_is_erase;
        int64_t tsusp, tresume;
        uint64_t cand_shift;

        for (int i = 0; i < st->nwin; i++) {
            if (st->win_start[i] <= t && t < st->win_end[i]) {
                active_end = st->win_end[i];
                act_orig = st->win_origin[i];
                act_prio = st->win_prio[i];
                act_erase = (st->win_op[i] == NAND_MEDIA_ERASE);
                break;
            }
            if (st->win_start[i] > t) {
                if (m->cfg.policy.read_prio && st->win_floor <= t) {
                    return false;
                }
                active_end = st->win_floor > t ? st->win_floor :
                             st->win_start[i];
                break;
            }
        }
        if (!preempt_allow_suspend(m, loc, act_orig, act_prio)) {
            m->susp_rej_policy++;
            return false;
        }
        if (m->preempt_cb) {
            uint8_t cur_op = act_erase ? NAND_MEDIA_ERASE : NAND_MEDIA_PROGRAM;
            int dec = m->preempt_cb(m->preempt_opaque, loc->ch, loc->lun,
                                    cur_op, NAND_MEDIA_READ, st->nsusp,
                                    active_end > t ? active_end - t : 0, t);

            if (dec == 0) {
                m->susp_rej_policy++;
                return false;
            }
        }
        /* Joining an existing read window pays no new entry cost. */
        if (active_end - t <= m->cfg.suspend_floor_ns) {
            m->susp_rej_floor++;
            return false;
        }
        if (m->cfg.timing.min_susp_gap_ns > 0 && st->rd_end > 0 &&
            t < st->rd_end + (uint64_t)m->cfg.timing.min_susp_gap_ns) {
            m->susp_rej_gap++;
            return false;
        }
        /* a new suspension: within the budget, it costs entry and resume */
        if (t >= st->budget_end) {
            st->nsusp = 0;      /* the suspended work ended: a new budget */
            st->shift_acc_ns = 0;
        }
        if (m->cfg.policy.max_suspends &&
            st->nsusp >= m->cfg.policy.max_suspends) {
            m->susp_rej_max++;
            return false;
        }
        tsusp = (act_erase && m->cfg.timing.tsusp_erase_ns > 0) ?
                m->cfg.timing.tsusp_erase_ns : m->cfg.timing.tsusp_ns;
        tresume = (act_erase && m->cfg.timing.tresume_erase_ns > 0) ?
                  m->cfg.timing.tresume_erase_ns : m->cfg.timing.tresume_ns;
        cand_shift = alat + (uint64_t)tsusp + (uint64_t)tresume;
        if (m->cfg.suspend_max_shift_ns &&
            st->shift_acc_ns + cand_shift > m->cfg.suspend_max_shift_ns) {
            m->susp_rej_shift++;
            return false;
        }
        st->nsusp++;
        *start = t + (uint64_t)tsusp;
        *shift = cand_shift;
    }
    st->shift_acc_ns += *shift;
    st->pe_end += *shift;
    st->budget_end = st->pe_end;
    st->rd_end = *start + alat;
    if (st->prio_rd_end > *start) {
        st->prio_rd_end += *shift;
    }
    prio_slide(st, t, *shift);

    return true;
}

/* the policies that move booked work, which a seal holds in place */
static bool seal_policy(const NandMedia *m)
{
    return m->cfg.policy.pe_suspend || m->cfg.policy.read_prio;
}

static uint64_t seal_at(NandMedia *m, const NandLoc *loc, uint64_t t)
{
    NandSuspendState *st = suspend_state(m, loc);

    if (!st) {
        return 0;
    }
    st->seal = mx(st->seal, t);
    return st->seal;
}

uint64_t nand_media_seal(NandMedia *m, const NandLoc *loc, uint64_t t)
{
    return m->cfg.policy.pe_suspend ? seal_at(m, loc, t) : 0;
}

uint64_t nand_media_seal_any(NandMedia *m, const NandLoc *loc, uint64_t t)
{
    return seal_policy(m) ? seal_at(m, loc, t) : 0;
}

uint64_t nand_media_pe_end(const NandMedia *m)
{
    const NandMediaConfig *c = &m->cfg;
    uint64_t n = (uint64_t)c->nchs * c->luns_per_ch * c->planes_per_lun;
    uint64_t end = 0;

    if (!c->policy.pe_suspend || !m->susp) {
        return 0;
    }
    for (uint64_t i = 0; i < n; i++) {
        end = mx(end, m->susp[i].pe_end);
    }
    return end;
}

/*
 * When a read that reaches the array at @t may start under pe_suspend or
 * read_prio: at the seal of its position, if that is after @t. The suspend
 * and priority rules then see the read arrive there, so they leave the
 * sealed work alone.
 */
static uint64_t seal_read_time(NandMedia *m, const NandLoc *loc, uint64_t t)
{
    NandSuspendState *st;

    if (!seal_policy(m)) {
        return t;
    }
    st = suspend_state(m, loc);
    if (!st || st->seal <= t) {
        return t;
    }
    m->seal_waits++;
    return st->seal;
}

/*
 * The prune time of an ONFI op, at its start @stime. Op times are not
 * monotonic (a copy's write starts at its read's end), so an older op may
 * still use a gap before the latest start time @high. Every phase of
 * non-zero length starts at or after ch_avail, and at or after @low
 * (onfi_earliest()), and neither mark falls, so a window that ends at or
 * before both can go. A grown list raises @low only past hist_cap history
 * windows, and then keeps the newest half; a bounded list has no room for
 * history and keeps @low at @high. Without a staged list nothing is pruned.
 *
 *   dropped  | history (end <= high)       | future windows
 *   [=] [==] | [==] [=]  [===]  ...  [==]  | [====]  [==]
 *            low                          high
 */
static uint64_t res_prune(NandBusResList *l, uint64_t stime, uint64_t floor)
{
    uint64_t now;
    uint32_t k;

    l->high = mx(l->high, stime);
    if (!l->growable) {
        l->low = l->high;
        bus_prune(l, l->low);
        return l->low;
    }
    if ((uint32_t)l->n > l->hist_cap &&
        nand_bus_window(l, l->hist_cap)->end <= l->high) {
        k = bus_first_after(l, l->high);
        l->low = mx(l->low, nand_bus_window(l, k - l->hist_cap / 2 - 1)->end);
    }
    now = mx(l->low, floor);
    bus_prune(l, now);
    return now;
}

static uint64_t onfi_prune_now(NandMedia *m, uint32_t ch, uint64_t stime)
{
    if (!m->bus_res) {
        return stime;
    }
    return res_prune(&m->bus_res[ch], stime,
                     *bus_avail(m, ch));
}

/* the earliest start of an ONFI phase: never before the channel's @low */
static uint64_t onfi_earliest(const NandMedia *m, uint32_t ch, uint64_t t)
{
    return m->bus_res ? mx(t, m->bus_res[ch].low) : t;
}

/*
 * A phase that waits for its LUN: at @a, when the LUN was free at the op's
 * start @stime, it happens now; when the LUN frees later, it is a future
 * window, so another die can use the bus before @a. @pnow prunes the
 * windows (onfi_prune_now()).
 */
static uint64_t bus_at(NandMedia *m, uint32_t ch, uint64_t stime,
                       uint64_t pnow, uint64_t a, uint64_t len)
{
    a = onfi_earliest(m, ch, a);
    return a > stime ? bus_later(m, ch, pnow, a, len) :
                       bus_now(m, ch, pnow, a, len);
}

static bool onfi_path(const NandMedia *m)
{
    return m->cfg.policy.onfi_order || m->cfg.policy.page_reg_hold;
}

/*
 * SCA protocol (policy.ca_separate). Commands, addresses and status are
 * CA bus phases: each takes the first idle CA gap at or after its earliest
 * time and the CA list's @low, with no "now" accumulator. The channel bus
 * (DQ) carries only data bursts. A burst owns DQ from its SCE packet to
 * the hold after its SCT packet, so no other SCE can come between them
 * (Section 5.9.2):
 *
 *   CA  |SCE|                         |SCT|
 *   DQ  |SCE| lead | page ....... | ..|SCT| hold |
 *       t                              t+L-tail   t+L
 *
 * Both lists keep their own @high and @low marks (onfi_prune_now()), so
 * each bus alone keeps the rule that no phase starts before its @low.
 */
static void ca_note(NandMedia *m, uint32_t ch, uint64_t start, uint64_t end)
{
    if (m->cfg.timeline->ca_phase) {
        m->cfg.timeline->ca_phase(m->cfg.timeline_opaque, ch, start, end);
    }
}

/* a CA phase of @len at or after @earliest; returns its end */
static uint64_t ca_book_target(NandMedia *m, uint32_t ch, uint64_t earliest,
                               uint64_t len, uint16_t target)
{
    NandBusResList *l = &m->ca_res[ch];
    uint64_t turn = m->cfg.policy.bus_guards ?
                    (uint64_t)m->cfg.timing.ca_turn_ns : 0;
    BusGap gap;

    if (!len) {
        return earliest;
    }
    gap = bus_fit_target(l, mx(earliest, l->low), len, target, turn);
    bus_book_target(m, l, gap, len, target);
    ca_note(m, ch, gap.start, gap.start + len);
    return gap.start + len;
}

static uint64_t ca_book(NandMedia *m, uint32_t ch, uint64_t earliest,
                        uint64_t len)
{
    return ca_book_target(m, ch, earliest, len, NAND_RES_NO_TARGET);
}

/*
 * A data burst of @len (page included) at or after @earliest. The start
 * moves forward until DQ is free for the whole burst and CA is free for
 * both packets. Each step jumps past the end of a booked window, so the
 * loop ends. Returns the end of the burst.
 */
static uint64_t sca_burst_target(NandMedia *m, uint32_t ch, uint64_t earliest,
                                 uint64_t len, uint16_t target)
{
    NandBusResList *dq = &m->bus_res[ch];
    NandBusResList *ca = &m->ca_res[ch];
    uint64_t pkt = m->cfg.timing.sca_packet_ns;
    uint64_t off = len - m->cfg.timing.sca_tail_ns;
    uint64_t turn = m->cfg.policy.bus_guards ?
                    (uint64_t)m->cfg.timing.ca_turn_ns : 0;
    uint64_t *cha = bus_avail(m, ch);
    uint64_t t = mx(mx(earliest, *cha), mx(dq->low, ca->low));
    BusGap data, first, last;

    for (;;) {
        data = bus_fit(dq, t, len);
        t = data.start;
        if (!pkt) {
            break;
        }
        first = bus_fit_target(ca, t, pkt, target, turn);
        if (first.start != t) {
            t = first.start;
            continue;
        }
        last = bus_fit_target(ca, t + off, pkt, target, turn);
        if (last.start != t + off) {
            t = last.start - off;
            continue;
        }
        break;
    }
    bus_book_target(m, dq, data, len, target);
    bus_note(m, ch, t, t + len);
    if (pkt) {
        /* A merged first packet leaves the second gap in place. */
        if (bus_book_target(m, ca, first, pkt, target) == BUS_INSERTED) {
            last.index++;
        }
        ca_note(m, ch, t, t + pkt);
        bus_book_target(m, ca, last, pkt, target);
        ca_note(m, ch, t + off, t + off + pkt);
    }
    return t + len;
}

/*
 * Decoupled SCA program burst (policy.bus_guards): books 12h command on CA,
 * finds a flexible SCE slot within [tSCD_min, tSCD_max] before DQ preamble,
 * and enforces payload start >= max(T_12h_end + tCDL, T_SCE_end + tSCD_min
 * + tWPRE2) without double-charging wlead.
 */
static uint64_t sca_din_decoupled(NandMedia *m, uint32_t ch, uint64_t earliest,
                                  uint64_t page, uint16_t target)
{
    const NandMediaTiming *tm = &m->cfg.timing;
    NandBusResList *dq = &m->bus_res[ch];
    NandBusResList *ca = &m->ca_res[ch];
    uint64_t pkt = tm->sca_packet_ns;
    uint64_t tail = tm->sca_tail_ns;
    uint64_t turn = (uint64_t)tm->ca_turn_ns;
    uint64_t tscd_min = tm->sca_tscd_min_ns ? (uint64_t)tm->sca_tscd_min_ns :
                                              50;
    uint64_t tscd_max = tm->sca_tscd_max_ns ? (uint64_t)tm->sca_tscd_max_ns :
                                              1000;
    uint64_t twpre2 = tm->sca_twpre2_ns ? (uint64_t)tm->sca_twpre2_ns : 25;
    uint64_t tcdl = tm->sca_tcdl_ns ? (uint64_t)tm->sca_tcdl_ns :
                    ((uint64_t)tm->din_gap_ns + pkt + tscd_min + twpre2);
    uint64_t dq_len = twpre2 + page + tail;
    uint64_t sct_off = twpre2 + page;
    uint64_t *cha = bus_avail(m, ch);
    uint64_t c_end = ca_book_target(m, ch, earliest, tm->wr_cmd_ns, target);
    uint64_t t_dq = mx(mx(c_end + (tcdl > twpre2 ? tcdl - twpre2 : 0), *cha),
                       dq->low);
    BusGap data, first, last;

    for (;;) {
        uint64_t sce_lo, sce_hi;

        data = bus_fit(dq, t_dq, dq_len);
        t_dq = data.start;
        if (!pkt) {
            break;
        }
        sce_hi = t_dq > tscd_min + pkt ? t_dq - tscd_min - pkt : 0;
        sce_lo = t_dq > tscd_max + pkt ? t_dq - tscd_max - pkt : 0;
        sce_lo = mx(mx(sce_lo, c_end), ca->low);
        first = bus_fit_target(ca, sce_lo, pkt, target, turn);
        if (first.start > sce_hi) {
            t_dq = first.start + pkt + tscd_min;
            continue;
        }
        last = bus_fit_target(ca, t_dq + sct_off, pkt, target, turn);
        if (last.start != t_dq + sct_off) {
            t_dq = last.start - sct_off;
            continue;
        }
        break;
    }
    bus_book_target(m, dq, data, dq_len, target);
    bus_note(m, ch, t_dq, t_dq + dq_len);
    if (pkt) {
        if (bus_book_target(m, ca, first, pkt, target) == BUS_INSERTED &&
            first.index <= last.index) {
            last.index++;
        }
        ca_note(m, ch, first.start, first.start + pkt);
        bus_book_target(m, ca, last, pkt, target);
        ca_note(m, ch, t_dq + sct_off, t_dq + sct_off + pkt);
    }
    return ca_book_target(m, ch, t_dq + dq_len, tm->wr_post_ns, target);
}

/* the read data out of SCA: column select, tCCS, then the burst */
static uint64_t sca_dout_target(NandMedia *m, uint32_t ch, uint64_t earliest,
                                uint64_t sel, uint64_t page, uint16_t target)
{
    const NandMediaTiming *tm = &m->cfg.timing;
    uint64_t s = ca_book_target(m, ch, earliest, sel, target);

    return sca_burst_target(m, ch, s + tm->ccs_ns, tm->dout_edge_ns + page,
                            target);
}

static uint64_t sca_dout(NandMedia *m, uint32_t ch, uint64_t earliest,
                         uint64_t sel, uint64_t page)
{
    return sca_dout_target(m, ch, earliest, sel, page, NAND_RES_NO_TARGET);
}

/* the program data in of SCA: command, tCDL, burst, then 10h or 11h */
static uint64_t sca_din_target(NandMedia *m, uint32_t ch, uint64_t earliest,
                               uint64_t page, uint16_t target)
{
    const NandMediaTiming *tm = &m->cfg.timing;
    uint64_t c, z;

    if (m->cfg.policy.bus_guards) {
        return sca_din_decoupled(m, ch, earliest, page, target);
    }
    c = ca_book_target(m, ch, earliest, tm->wr_cmd_ns, target);
    z = sca_burst_target(m, ch, c + tm->din_gap_ns,
                         tm->din_burst_ns + page, target);
    return ca_book_target(m, ch, z, tm->wr_post_ns, target);
}

/* prune both buses at the start of an SCA op */
static void sca_prune(NandMedia *m, uint32_t ch, uint64_t stime)
{
    onfi_prune_now(m, ch, stime);
    res_prune(&m->ca_res[ch], stime, 0);
}

/* one op with SCA; the array, ECC and LUN rules are those of onfi_op() */
static NandOpCompletion sca_op(NandMedia *m, const NandLoc *loc,
                               NandMediaOp op, uint64_t stime)
{
    const NandMediaTiming *tm = &m->cfg.timing;
    bool hold = m->cfg.policy.page_reg_hold;
    bool order = m->cfg.policy.onfi_order;
    uint32_t ch = loc->ch;
    uint16_t tgt = loc_target(m, loc);
    uint64_t alat = array_lat(m, loc, op);
    uint64_t a, d, end, held;
    NandOpCompletion c;

    sca_prune(m, ch, stime);
    a = hold ? array_contend_start(m, loc, stime) : stime;
    if (op == NAND_MEDIA_READ) {
        uint64_t out;
        uint64_t s = array_contend_start(m, loc,
                                         ca_book_target(m, ch, a,
                                                        tm->rd_cmd_ns, tgt));

        d = power_start(m, loc, s, op, 1) + alat;
        if (order) {
            end = ca_book_target(m, ch, d, tm->status_ns, tgt);
            out = end = sca_dout_target(m, ch, end, tm->dout_pre_ns,
                                        bus_xfer_ns(m, loc), tgt);
        } else {
            out = sca_dout_target(m, ch, d, tm->dout_pre_ns,
                                  bus_xfer_ns(m, loc), tgt);
            end = ca_book_target(m, ch, out, tm->status_ns, tgt);
        }
        held = out;
    } else if (op == NAND_MEDIA_PROGRAM) {
        uint64_t in = loc->latch_confirm ?
                      ca_book_target(m, ch, a, tm->wr_post_ns ?
                                     (uint64_t)tm->wr_post_ns :
                                     (uint64_t)tm->wr_cmd_ns, tgt) :
                      sca_din_target(m, ch, a, bus_xfer_ns(m, loc), tgt);
        uint64_t s = array_contend_start(m, loc, in);

        d = power_start(m, loc, s, op, 1) + alat;
        end = order ? ca_book_target(m, ch, d, tm->status_ns, tgt) : d;
        held = end;
    } else {
        uint64_t s = array_contend_start(m, loc,
                                         ca_book_target(m, ch, a,
                                                        tm->er_cmd_ns, tgt));

        d = power_start(m, loc, s, op, 1) + alat;
        end = ca_book_target(m, ch, d, tm->status_ns, tgt);
        held = end;
    }
    held = hold ? held : d;
    array_commit(m, loc, held);
    suspend_note(m, loc, op, held);
    c.done_ns = end;
    c.latency_ns = end - stime;
    return c;
}

/*
 * A multi-plane group with SCA. Each plane of a program has its own
 * command, burst and 11h (10h for the last), then tPLPBSY, which SCA calls
 * tDBSY; another LUN may use the buses between planes (Figure 5-34).
 */
static NandOpCompletion sca_multiplane(NandMedia *m, const NandLoc *locs,
                                       int nlocs, NandMediaOp op,
                                       uint64_t stime)
{
    const NandMediaTiming *tm = &m->cfg.timing;
    uint32_t ch = locs[0].ch;
    uint16_t tgt = loc_target(m, &locs[0]);
    uint64_t plbusy = op == NAND_MEDIA_PROGRAM ? tm->tplpbsy_ns :
                      op == NAND_MEDIA_ERASE ? tm->tplebsy_ns :
                                               tm->tplrbsy_ns;
    uint64_t cmd = op == NAND_MEDIA_READ ? tm->rd_cmd_ns : tm->er_cmd_ns;
    uint64_t a = stime;
    uint64_t t, start, alat, done, held;
    NandOpCompletion c;
    int i;

    sca_prune(m, ch, stime);
    if (m->cfg.policy.page_reg_hold) {
        for (i = 0; i < nlocs; i++) {
            a = mx(a, array_contend_start(m, &locs[i], stime));
        }
    }
    t = a;
    for (i = 0; i < nlocs; i++) {
        if (i) {
            t += plbusy;
        }
        if (op == NAND_MEDIA_PROGRAM && locs[i].latch_confirm) {
            t = ca_book_target(m, ch, t, tm->wr_post_ns ?
                               (uint64_t)tm->wr_post_ns : cmd, tgt);
        } else {
            t = op == NAND_MEDIA_PROGRAM ?
                sca_din_target(m, ch, t,
                               (uint64_t)tm->page_xfer_ns *
                               (locs[i].oneshot && locs[i].prog_npg > 1 ?
                                locs[i].prog_npg : 1), tgt) :
                ca_book_target(m, ch, t, cmd, tgt);
        }
    }
    start = t;
    for (i = 0; i < nlocs; i++) {
        start = mx(start, array_contend_start(m, &locs[i], start));
    }
    start = power_start(m, &locs[0], start, op, nlocs);
    alat = multiplane_lat(m, locs, nlocs, op, NULL);
    done = start + alat;
    t = done;
    if (op == NAND_MEDIA_READ) {
        t = ca_book_target(m, ch, t, tm->status_ns, tgt);
        for (i = 0; i < nlocs; i++) {
            t = sca_dout_target(m, ch, t, tm->dout_mp_pre_ns,
                                tm->page_xfer_ns, tgt);
        }
    } else {
        int nst = m->cfg.policy.mp_status_per_plane ? nlocs : 1;

        for (i = 0; i < nst; i++) {
            t = ca_book_target(m, ch, t, tm->status_ns, tgt);
        }
    }
    held = m->cfg.policy.page_reg_hold ? t : done;
    for (i = 0; i < nlocs; i++) {
        array_commit(m, &locs[i], held);
        suspend_note(m, &locs[i], op, held);
    }
    c.done_ns = t;
    c.latency_ns = t - stime;
    return c;
}

/* copyback with SCA: every phase is on the CA bus, no data moves */
static NandOpCompletion sca_copyback(NandMedia *m, const NandLoc *src,
                                     const NandLoc *dst, uint64_t stime)
{
    const NandMediaTiming *tm = &m->cfg.timing;
    bool hold = m->cfg.policy.page_reg_hold;
    uint32_t ch = src->ch;
    uint16_t stgt = loc_target(m, src);
    uint16_t dtgt = loc_target(m, dst);
    uint64_t a = hold ? array_contend_start(m, src, stime) : stime;
    uint64_t r, p, end;
    NandOpCompletion c;

    sca_prune(m, ch, stime);
    r = array_contend_start(m, src,
                            ca_book_target(m, ch, a, tm->cb_rd_cmd_ns, stgt)) +
        array_lat(m, src, NAND_MEDIA_READ) - ecc_extra_ns(m, src);
    p = array_contend_start(m, dst,
                            ca_book_target(m, ch, r, tm->status_ns +
                                           tm->cb_wr_cmd_ns, dtgt)) +
        array_lat(m, dst, NAND_MEDIA_PROGRAM);
    end = m->cfg.policy.onfi_order ?
          ca_book_target(m, ch, p, tm->status_ns, dtgt) : p;
    array_commit(m, src, hold ? end : r);
    suspend_note(m, src, NAND_MEDIA_PROGRAM, hold ? end : r);
    array_commit(m, dst, hold ? end : p);
    suspend_note(m, dst, NAND_MEDIA_PROGRAM, hold ? end : p);
    c.done_ns = end;
    c.latency_ns = end - stime;
    return c;
}

/*
 * Conventional ONFI phase booking with optional target-selection boundary
 * tCS guard (policy.bus_guards). When bus_guards is false, falls back directly
 * to bus_at / bus_later / bus_now so existing schedules are bit-identical.
 */
static uint64_t onfi_bus_phase(NandMedia *m, uint32_t ch, uint64_t stime,
                               uint64_t pnow, uint64_t earliest, uint64_t len,
                               uint16_t target, bool is_later)
{
    NandBusResList *l;
    uint64_t *cha;
    uint64_t turn;
    uint64_t start;
    BusGap gap;

    if (!m->cfg.policy.bus_guards || !m->bus_res) {
        if (is_later) {
            return bus_later(m, ch, pnow, earliest, len);
        }
        return bus_at(m, ch, stime, pnow, earliest, len);
    }
    if (!len) {
        return earliest;
    }
    l = &m->bus_res[ch];
    cha = bus_avail(m, ch);
    turn = (uint64_t)m->cfg.timing.tcs_ns;
    l->low = mx(l->low, bus_prune(l, pnow));
    start = mx(mx(earliest, *cha), l->low);
    gap = bus_fit_target(l, start, len, target, turn);
    if (bus_book_target(m, l, gap, len, target) == BUS_FULL ||
        (!is_later && earliest <= stime)) {
        *cha = mx(*cha, gap.start + len);
    }
    bus_note(m, ch, gap.start, gap.start + len);
    return gap.start + len;
}

/*
 * One op under the ONFI ordering bits (see NandMediaPolicy). The array and
 * ECC math are those of the staged path; only the phase order and the time
 * the LUN is held change. Suspend is refused with these bits.
 */
static NandOpCompletion onfi_op(NandMedia *m, const NandLoc *loc,
                                NandMediaOp op, uint64_t stime)
{
    const NandMediaTiming *tm = &m->cfg.timing;
    bool hold = m->cfg.policy.page_reg_hold;
    bool order = m->cfg.policy.onfi_order;
    uint16_t tgt = loc_target(m, loc);
    uint64_t alat = array_lat(m, loc, op);
    uint64_t pnow = onfi_prune_now(m, loc->ch, stime);
    uint64_t a = onfi_earliest(m, loc->ch, hold ?
                               array_contend_start(m, loc, stime) : stime);
    uint64_t d, end, held;
    NandOpCompletion c;

    if (op == NAND_MEDIA_READ) {
        uint64_t out;
        uint64_t s = array_contend_start(
            m, loc, onfi_bus_phase(m, loc->ch, stime, pnow, a,
                                   cmd_phase_ns(m, op), tgt, false));

        d = power_start(m, loc, s, op, 1) + alat;
        if (order) {
            end = onfi_bus_phase(m, loc->ch, stime, pnow, d, tm->status_ns,
                                 tgt, true);
            out = end = onfi_bus_phase(m, loc->ch, stime, pnow, end,
                                       dout_ns(m, loc), tgt, true);
        } else {
            out = onfi_bus_phase(m, loc->ch, stime, pnow, d, dout_ns(m, loc),
                                 tgt, true);
            end = onfi_bus_phase(m, loc->ch, stime, pnow, out, tm->status_ns,
                                 tgt, true);
        }
        held = out;
    } else if (op == NAND_MEDIA_PROGRAM) {
        uint64_t in;
        uint64_t s;

        if (loc->latch_confirm) {
            in = onfi_bus_phase(m, loc->ch, stime, pnow, a,
                                tm->wr_post_ns ? (uint64_t)tm->wr_post_ns :
                                cmd_phase_ns(m, op), tgt, false);
        } else if (hold || m->cfg.policy.bus_guards) {
            in = onfi_bus_phase(m, loc->ch, stime, pnow, a,
                                cmd_phase_ns(m, op) + din_ns(m, loc), tgt,
                                false);
        } else {
            in = bus_now(m, loc->ch, pnow, a, cmd_phase_ns(m, op));
            in = bus_now(m, loc->ch, pnow, in, din_ns(m, loc));
        }
        s = array_contend_start(m, loc, in);
        d = power_start(m, loc, s, op, 1) + alat;
        end = order ? onfi_bus_phase(m, loc->ch, stime, pnow, d,
                                     tm->status_ns, tgt, true) : d;
        held = end;
    } else {
        uint64_t s = array_contend_start(
            m, loc, onfi_bus_phase(m, loc->ch, stime, pnow, a,
                                   cmd_phase_ns(m, op), tgt, false));

        d = power_start(m, loc, s, op, 1) + alat;
        end = onfi_bus_phase(m, loc->ch, stime, pnow, d, tm->status_ns, tgt,
                             true);
        held = end;
    }
    held = hold ? held : d;
    array_commit(m, loc, held);
    suspend_note(m, loc, op, held);
    c.done_ns = end;
    c.latency_ns = end - stime;
    return c;
}

uint64_t nand_media_hold(NandMedia *m, const NandLoc *loc, uint32_t pg,
                         uint32_t npg, uint64_t stime, uint64_t ns)
{
    uint64_t alat = throttled(m, loc, ns);
    uint64_t s, done;

    /* the same single-word rule as nand_media_op()'s lock-free path */
    if (m->cfg.policy.channel_mode != NAND_CH_STAGED &&
        m->cfg.policy.array_contend == NAND_CONTEND_LUN_ONLY && !m->susp &&
        !m->owner && !m->cfg.channel_mw) {
        uint64_t *lun = m->cfg.timeline->lun_avail(m->cfg.timeline_opaque, loc);
        uint64_t old = __atomic_load_n(lun, __ATOMIC_RELAXED);

        do {
            done = mx(stime, old) + alat;
        } while (!__atomic_compare_exchange_n(lun, &old, done, false,
                                              __ATOMIC_ACQ_REL,
                                              __ATOMIC_RELAXED));
        die_acct(m, loc, stime, done - alat, alat, NAND_MEDIA_PROGRAM, 1);
        return done;
    }
    if (m->cfg.timeline->lock_lun) {
        m->cfg.timeline->lock_lun(m->cfg.timeline_opaque, loc);
    }
    s = array_contend_op(m, loc, stime, NAND_MEDIA_PROGRAM);
    s = power_start(m, loc, s, NAND_MEDIA_PROGRAM, 1);
    done = s + alat;
    die_acct(m, loc, stime, s, alat, NAND_MEDIA_PROGRAM, 1);
    if (m->owner) {
        /* a second pass of a wordline the host already programmed */
        own_commit(m, loc, true, done,
                   NAND_BY(NAND_ORIGIN_OTHER, NAND_MEDIA_PROGRAM));
    }
    array_commit_op(m, loc, done, NAND_MEDIA_PROGRAM);
    suspend_note(m, loc, NAND_MEDIA_PROGRAM, done);
    /* no read of the wordline goes ahead of its pass */
    prio_note(m, loc, NAND_MEDIA_PROGRAM, pg, npg, s, done);
    if (m->cfg.timeline->unlock_lun) {
        m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, loc);
    }
    return done;
}

NandOpCompletion nand_media_op(NandMedia *m, const NandLoc *loc,
                               NandMediaOp op, uint64_t stime)
{
    return nand_media_op_cause(m, loc, op, stime, NULL);
}

NandOpCompletion nand_media_op_cause(NandMedia *m, const NandLoc *loc,
                                     NandMediaOp op, uint64_t stime,
                                     NandOpCause *cause)
{
    NAND_BUS_GUARD guard = bus_lock(m, loc->ch);
    NandOpCompletion c;
    uint64_t t = stime;
    uint64_t alat = array_lat(m, loc, op);

    if (cause) {
        memset(cause, 0, sizeof(*cause));
    }

    if (m->cfg.policy.channel_mode != NAND_CH_STAGED) {
        /*
         * Plane-only / lun-only model (ZNS, bbssd without bus phases): array
         * rule only, including either OCSSD version without channel timing.
         */
        uint64_t done;
        /*
         * Lock-free fast path for the single-word LUN-only rule (array_contend ==
         * LUN_ONLY, no plane accumulator, no busy-extend). The whole critical
         * section is one word's read-max-add-store on next_lun_avail_time. A CAS
         * loop reproduces the EXACT same value sequence a lock would: each op
         * commits done = max(t, lun_at_commit) + alat, recomputed from the value
         * it actually observed, so the result matches some valid serial ordering
         * and is bit-identical to a plain locked read-max-add-store, without the
         * mutex. Falls through to the locked path for LUN_AND_PLANE, which is
         * two words and not atomically CAS-able.
         */
        /*
         * Suspend keeps state beside the timeline that one CAS cannot update
         * with it, so a device with suspend on takes the general path below.
         */
        if (m->cfg.policy.array_contend == NAND_CONTEND_LUN_ONLY && !m->susp &&
            !m->owner && !m->cfg.channel_mw) {
            uint64_t *lun = m->cfg.timeline->lun_avail(m->cfg.timeline_opaque, loc);
            uint64_t old = __atomic_load_n(lun, __ATOMIC_RELAXED);
            for (;;) {
                uint64_t s = (t > old) ? t : old;
                done = s + alat;
                /*
                 * x86-64: inlines to `lock cmpxchg` (no libatomic call). On
                 * success `old` is unchanged and we stop; on failure the
                 * builtin writes the observed value back into `old` and we
                 * retry with it (recomputing done from what we actually saw).
                 */
                if (__atomic_compare_exchange_n(lun, &old, done, false,
                                                __ATOMIC_ACQ_REL,
                                                __ATOMIC_RELAXED)) {
                    break;
                }
            }
            /* counted once, for the value the CAS took */
            die_acct(m, loc, t, done - alat, alat, op, 1);
            c.done_ns = done;
            c.latency_ns = done - stime;
            return c;
        }
        /*
         * With a single owner and no preemption or attribution, a plane
         * read consumes exactly the timelines it waits for. Resolve each
         * word once. Keep the LUN-only atomic rule above separate.
         */
        if (op == NAND_MEDIA_READ && !m->susp && !m->owner &&
            !m->cfg.channel_mw && !m->cfg.timeline->lock_lun &&
            !m->cfg.timeline->unlock_lun &&
            (m->cfg.policy.array_contend == NAND_CONTEND_PLANE_ONLY ||
             m->cfg.policy.array_contend == NAND_CONTEND_LUN_AND_PLANE)) {
            void *opaque = m->cfg.timeline_opaque;
            uint64_t *plane = m->cfg.timeline->plane_avail(opaque, loc);
            uint64_t *lun = NULL;
            uint64_t start = mx(t, *plane);

            if (m->cfg.policy.array_contend == NAND_CONTEND_LUN_AND_PLANE) {
                lun = m->cfg.timeline->lun_avail(opaque, loc);
                start = mx(start, *lun);
            }
            done = start + alat;
            die_acct(m, loc, t, start, alat, op, 1);
            if (lun) {
                *lun = done;
            }
            *plane = done;
            c.done_ns = done;
            c.latency_ns = done - stime;
            return c;
        }
        if (m->cfg.timeline->lock_lun) {
            m->cfg.timeline->lock_lun(m->cfg.timeline_opaque, loc);
        }
        {
            uint64_t s;
            uint64_t rs, shift;
            bool raw_dep = false;

            if (op == NAND_MEDIA_READ) {
                t = seal_read_time(m, loc, t);
                raw_dep = prio_depends(m, loc, t);
                if (raw_dep && m->cfg.policy.pe_suspend &&
                    t < array_contend_op(m, loc, t, op)) {
                    m->susp_rej_raw++;
                }
            }
            s = array_contend_op(m, loc, t, op);
            s = power_start(m, loc, s, op, 1);
            /* a read never suspends the work that writes its page */
            if (op == NAND_MEDIA_READ && !raw_dep &&
                suspend_read_start(m, loc, t, s, alat, &rs, &shift)) {
                /*
                 * The read goes ahead of the program or erase, and every guarded
                 * timeline that was busy resumes its work after it.
                 */
                done = rs + alat;
                array_suspend_extend(m, loc, t, shift);
            } else if (op == NAND_MEDIA_READ &&
                       prio_read_start(m, loc, t, s, alat, &rs, &shift)) {
                /* the read goes ahead of the queued programs and erases */
                done = rs + alat;
                array_suspend_extend(m, loc, rs, shift);
            } else {
                done = s + alat;
                die_acct(m, loc, t, s, alat, op, 1);
                if (m->owner) {
                    uint8_t by = 0;

                    own_start(m, loc, t, op != NAND_MEDIA_READ, &by);
                    if (cause) {
                        cause->wait_ns = s - t;
                        cause->by = s > t ? by : 0;
                        cause->ecc_ns = op == NAND_MEDIA_READ ?
                                        ecc_extra_ns(m, loc) : 0;
                    }
                    own_commit(m, loc, op != NAND_MEDIA_READ, done,
                               NAND_BY(loc->origin, op));
                }
                array_commit_op(m, loc, done, op);
                suspend_note(m, loc, op, done);
                if (op != NAND_MEDIA_READ) {
                    uint32_t npg = op == NAND_MEDIA_ERASE ?
                                   NAND_PRIO_ALL_PAGES :
                                   (loc->prog_npg ? loc->prog_npg : 1);

                    prio_note(m, loc, op,
                              op == NAND_MEDIA_ERASE ? 0 : loc->pg,
                              npg, s, done);
                }
            }
        }
        if (m->cfg.timeline->unlock_lun) {
            m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, loc);
        }
        c.done_ns = done;
        c.latency_ns = done - stime;
        return c;
    }

    /*
     * staged channel-bus model (bbssd). This path does several channel-timeline RMWs
     * (advance_chnl) plus the array rule, so under multiple FTL threads it must be
     * serialized per channel. lock_lun/unlock_lun (when provided) take the channel
     * lock; they are NULL for the single-FTL-thread default, leaving this lock-free.
     */
    if (m->cfg.timeline->lock_lun) {
        m->cfg.timeline->lock_lun(m->cfg.timeline_opaque, loc);
    }
    if (m->ca_res) {
        c = sca_op(m, loc, op, stime);
        if (m->cfg.timeline->unlock_lun) {
            m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, loc);
        }
        return c;
    }
    if (onfi_path(m)) {
        c = onfi_op(m, loc, op, stime);
        if (m->cfg.timeline->unlock_lun) {
            m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, loc);
        }
        return c;
    }
    if (op == NAND_MEDIA_READ) {
        t = bus_now(m, loc->ch, stime, t, cmd_phase_ns(m, op));
        /* the command phase is booked; the array sees the read at the seal */
        t = seal_read_time(m, loc, t);
        /*
         * Program/erase suspend: a read that finds its array mid-program or
         * mid-erase starts after a small suspend overhead instead of waiting
         * the operation out, and the suspended operation resumes after it.
         * Default off (pe_suspend=false) => identical to the plain rule.
         */
        {
            uint64_t busy = array_contend_start(m, loc, t);
            uint64_t rs, shift;
            bool raw_dep = prio_depends(m, loc, t);

            if (raw_dep && m->cfg.policy.pe_suspend && t < busy) {
                m->susp_rej_raw++;
            }
            if (!raw_dep &&
                suspend_read_start(m, loc, t, busy, alat, &rs, &shift)) {
                uint64_t done = rs + alat;

                array_suspend_extend(m, loc, t, shift);
                t = bus_later(m, loc->ch, stime, done, dout_ns(m, loc));
                t = bus_later(m, loc->ch, stime, t, m->cfg.timing.status_ns);
                c.done_ns = t;
                c.latency_ns = c.done_ns - stime;
                if (m->cfg.timeline->unlock_lun) {
                    m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, loc);
                }
                return c;
            } else if (prio_read_start(m, loc, t, busy, alat, &rs, &shift)) {
                uint64_t done = rs + alat;

                array_suspend_extend(m, loc, rs, shift);
                t = bus_later(m, loc->ch, stime, done, dout_ns(m, loc));
                t = bus_later(m, loc->ch, stime, t, m->cfg.timing.status_ns);
                c.done_ns = t;
                c.latency_ns = c.done_ns - stime;
                if (m->cfg.timeline->unlock_lun) {
                    m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, loc);
                }
                return c;
            }
        }
        uint64_t s = array_contend_start(m, loc, t);
        s = power_start(m, loc, s, op, 1);
        uint64_t done = s + alat;
        array_commit(m, loc, done);
        suspend_note(m, loc, op, done);
        t = bus_later(m, loc->ch, stime, done, dout_ns(m, loc));
        t = bus_later(m, loc->ch, stime, t, m->cfg.timing.status_ns);
        c.done_ns = t;
    } else if (op == NAND_MEDIA_PROGRAM) {
        if (!loc->latch_confirm) {
            t = bus_now(m, loc->ch, stime, t, cmd_phase_ns(m, op));
            t = bus_now(m, loc->ch, stime, t, din_ns(m, loc));
        } else if (m->cfg.timing.wr_post_ns) {
            t = bus_now(m, loc->ch, stime, t, m->cfg.timing.wr_post_ns);
        }
        uint64_t s = array_contend_start(m, loc, t);
        s = power_start(m, loc, s, op, 1);
        uint64_t done = s + alat;
        array_commit(m, loc, done);
        suspend_note(m, loc, op, done);
        prio_note(m, loc, op, loc->pg, loc->prog_npg ? loc->prog_npg : 1,
                  s, done);
        c.done_ns = done;
    } else { /* erase */
        t = bus_now(m, loc->ch, stime, t, cmd_phase_ns(m, op));
        uint64_t s = array_contend_start(m, loc, t);
        s = power_start(m, loc, s, op, 1);
        uint64_t done = s + alat;
        array_commit(m, loc, done);
        suspend_note(m, loc, op, done);
        prio_note(m, loc, op, 0, NAND_PRIO_ALL_PAGES, s, done);
        t = bus_later(m, loc->ch, stime, done, m->cfg.timing.status_ns);
        c.done_ns = t;
    }
    if (m->cfg.timeline->unlock_lun) {
        m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, loc);
    }
    c.latency_ns = c.done_ns - stime;
    return c;
}

/*
 * A multi-plane group under the ONFI ordering bits. A program sends every
 * plane's command and data with the tPLPBSY gaps as one bus window, so no
 * other phase enters between planes (Section 3.1.3). A read or erase books
 * each later plane command as a future window after the gap. With
 * mp_status_per_plane a program or erase reads one status per plane.
 */
static NandOpCompletion onfi_multiplane(NandMedia *m, const NandLoc *locs,
                                        int nlocs, NandMediaOp op,
                                        uint64_t stime)
{
    const NandMediaTiming *tm = &m->cfg.timing;
    bool hold = m->cfg.policy.page_reg_hold;
    uint32_t ch = locs[0].ch;
    uint64_t plbusy = op == NAND_MEDIA_PROGRAM ? tm->tplpbsy_ns :
                      op == NAND_MEDIA_ERASE ? tm->tplebsy_ns :
                                               tm->tplrbsy_ns;
    uint64_t a = stime;
    uint64_t pnow = onfi_prune_now(m, ch, stime);
    uint64_t t, start, alat, done, held;
    NandOpCompletion c;
    int i;

    if (hold) {
        for (i = 0; i < nlocs; i++) {
            a = mx(a, array_contend_start(m, &locs[i], stime));
        }
    }
    if (op == NAND_MEDIA_PROGRAM) {
        uint16_t tgt = loc_target(m, &locs[0]);
        uint64_t total_bus = (uint64_t)(nlocs - 1) * plbusy;

        for (i = 0; i < nlocs; i++) {
            if (locs[i].latch_confirm) {
                total_bus += tm->wr_post_ns ? (uint64_t)tm->wr_post_ns :
                             cmd_phase_ns(m, op);
            } else {
                uint64_t npg = (locs[i].oneshot && locs[i].prog_npg > 1) ?
                               locs[i].prog_npg : 1;

                total_bus += cmd_phase_ns(m, op) + tm->din_burst_ns +
                             npg * (uint64_t)tm->page_xfer_ns + tm->wr_post_ns;
            }
        }
        t = onfi_bus_phase(m, ch, stime, pnow, a, total_bus, tgt, false);
    } else {
        uint16_t tgt = loc_target(m, &locs[0]);

        t = onfi_bus_phase(m, ch, stime, pnow, a, cmd_phase_ns(m, op), tgt,
                           false);
        for (i = 1; i < nlocs; i++) {
            t = onfi_bus_phase(m, ch, stime, pnow, t + plbusy,
                               cmd_phase_ns(m, op), tgt, true);
        }
    }

    start = t;
    for (i = 0; i < nlocs; i++) {
        start = mx(start, array_contend_start(m, &locs[i], start));
    }
    start = power_start(m, &locs[0], start, op, nlocs);
    alat = multiplane_lat(m, locs, nlocs, op, NULL);
    done = start + alat;

    t = done;
    if (op == NAND_MEDIA_READ) {
        uint16_t tgt = loc_target(m, &locs[0]);
        uint64_t sel = tm->dout_mp_pre_ns ? (uint64_t)tm->dout_mp_pre_ns :
                       (uint64_t)tm->cmd_addr_ns;

        t = onfi_bus_phase(m, ch, stime, pnow, t, tm->status_ns, tgt, true);
        /*
         * A plane's column select and its page form one window: traffic of
         * another LUN between them would change the selected output.
         */
        for (i = 0; i < nlocs; i++) {
            t = onfi_bus_phase(m, ch, stime, pnow, t,
                               sel + tm->page_xfer_ns +
                               tm->dout_post_ns, tgt, true);
        }
    } else {
        uint16_t tgt = loc_target(m, &locs[0]);
        int nst = m->cfg.policy.mp_status_per_plane ? nlocs : 1;

        for (i = 0; i < nst; i++) {
            t = onfi_bus_phase(m, ch, stime, pnow, t, tm->status_ns, tgt,
                               true);
        }
    }
    held = hold ? t : done;
    for (i = 0; i < nlocs; i++) {
        array_commit(m, &locs[i], held);
        suspend_note(m, &locs[i], op, held);
    }
    c.done_ns = t;
    c.latency_ns = t - stime;
    return c;
}

NandOpCompletion nand_media_multiplane(NandMedia *m, const NandLoc *locs, int nlocs,
                                       NandMediaOp op, uint64_t stime)
{
    return nand_media_multiplane_cause(m, locs, nlocs, op, stime, NULL);
}

NandOpCompletion nand_media_multiplane_cause(NandMedia *m, const NandLoc *locs,
                                             int nlocs, NandMediaOp op,
                                             uint64_t stime,
                                             NandOpCause *cause)
{
    NAND_BUS_GUARD guard = bus_lock(m, locs[0].ch);
    NandOpCompletion c;
    uint64_t t = stime;
    uint32_t ch = locs[0].ch;
    uint64_t worst = 0;
    int plbusy = (op == NAND_MEDIA_PROGRAM) ? m->cfg.timing.tplpbsy_ns :
                 (op == NAND_MEDIA_ERASE)   ? m->cfg.timing.tplebsy_ns :
                                              m->cfg.timing.tplrbsy_ns;
    int i;

    if (cause) {
        memset(cause, 0, sizeof(*cause));
    }
    if (m->ca_res) {
        return sca_multiplane(m, locs, nlocs, op, stime);
    }
    if (m->cfg.policy.channel_mode == NAND_CH_STAGED && onfi_path(m)) {
        return onfi_multiplane(m, locs, nlocs, op, stime);
    }

    /* per-plane command/address (+ data-in for programs) serialized on the bus */
    for (i = 0; i < nlocs; i++) {
        if (op == NAND_MEDIA_PROGRAM && locs[i].latch_confirm) {
            if (m->cfg.timing.wr_post_ns) {
                t = bus_now(m, ch, stime, t, m->cfg.timing.wr_post_ns);
            }
        } else {
            t = bus_now(m, ch, stime, t, cmd_phase_ns(m, op));
            if (op == NAND_MEDIA_PROGRAM) {
                uint64_t npg = (locs[i].oneshot && locs[i].prog_npg > 1) ?
                               locs[i].prog_npg : 1;

                t = bus_now(m, ch, stime, t, m->cfg.timing.din_burst_ns +
                            npg * (uint64_t)m->cfg.timing.page_xfer_ns +
                            m->cfg.timing.wr_post_ns);
            }
        }
        if (i < nlocs - 1) {
            t += plbusy;
        }
    }

    /*
     * One array op in parallel across all planes, bound by every resource the
     * configured rule covers. Going through array_contend_start/array_commit rather
     * than reaching for the accumulators directly is what lets a LUN-only caller
     * (bbssd) use this: it leaves plane_avail untouched when the rule excludes it.
     */
    uint64_t start = t;
    for (i = 0; i < nlocs; i++) {
        start = mx(start, array_contend_op(m, &locs[i], start, op));
    }
    uint64_t alat = multiplane_lat(m, locs, nlocs, op, &worst);
    start = power_start(m, &locs[0], start, op, nlocs);
    uint64_t done = start + alat;
    /* one booking for the group, whatever the plane count */
    die_acct(m, &locs[0], t, start, alat, op, nlocs);
    if (m->owner) {
        uint64_t s = t;
        uint8_t by = 0;

        /* the locations in order, each with its own word order */
        for (i = 0; i < nlocs; i++) {
            s = own_start(m, &locs[i], s, op != NAND_MEDIA_READ, &by);
        }
        if (cause) {
            cause->wait_ns = start - t;
            cause->by = start > t ? by : 0;
            cause->ecc_ns = worst;
        }
        for (i = 0; i < nlocs; i++) {
            own_commit(m, &locs[i], op != NAND_MEDIA_READ, done,
                       NAND_BY(locs[i].origin, op));
        }
    }
    for (i = 0; i < nlocs; i++) {
        array_commit_op(m, &locs[i], done, op);
        suspend_note(m, &locs[i], op, done);
        if (op != NAND_MEDIA_READ) {
            uint32_t npg = op == NAND_MEDIA_ERASE ?
                           NAND_PRIO_ALL_PAGES :
                           (locs[i].prog_npg ? locs[i].prog_npg : 1);

            prio_note(m, &locs[i], op,
                      op == NAND_MEDIA_ERASE ? 0 : locs[i].pg,
                      npg, start, done);
        }
    }

    t = done;
    if (op == NAND_MEDIA_READ) {
        if (m->cfg.timing.status_ns)
            t = bus_later(m, ch, stime, t, m->cfg.timing.status_ns);
        /* each plane's column select, then its page */
        uint64_t sel = m->cfg.timing.dout_mp_pre_ns ?
                       (uint64_t)m->cfg.timing.dout_mp_pre_ns :
                       (uint64_t)m->cfg.timing.cmd_addr_ns;

        for (i = 0; i < nlocs; i++) {
            t = bus_later(m, ch, stime, t, sel);
            t = bus_later(m, ch, stime, t, m->cfg.timing.page_xfer_ns +
                          m->cfg.timing.dout_post_ns);
        }
    } else if (m->cfg.timing.status_ns) {
        t = bus_later(m, ch, stime, t, m->cfg.timing.status_ns);
    }

    c.done_ns = t;
    c.latency_ns = t - stime;
    return c;
}

NandOpCompletion nand_media_copyback(NandMedia *m, const NandLoc *src,
                                     const NandLoc *dst, uint64_t stime)
{
    NAND_BUS_GUARD guard = bus_lock(m, src->ch);
    NandOpCompletion c;
    bool staged = m->cfg.policy.channel_mode == NAND_CH_STAGED;
    uint64_t t = stime;
    uint64_t s;

    /*
     * On-chip read then program. The page stays in the die's page register,
     * so neither step moves data over the channel. In the staged model the
     * read sends its command and address, and its status poll and the
     * program's command and address follow back to back as one booking; the
     * program ends at the array, as an ordinary program does. The read gets
     * no ECC adder: the controller never sees the data. As for every other
     * op here, an operation cannot begin before it was requested, and its
     * start comes from array_contend_start() rather than the accumulators
     * directly, so a LUN-only caller's unset plane_avail is never read.
     */
    if (m->cfg.timeline->lock_lun) {
        m->cfg.timeline->lock_lun(m->cfg.timeline_opaque, src);
    }
    if (m->ca_res) {
        c = sca_copyback(m, src, dst, stime);
        if (m->cfg.timeline->unlock_lun) {
            m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, src);
        }
        return c;
    }
    if (staged && onfi_path(m)) {
        /*
         * ONFI ordering: the command waits for the die, the program ends at
         * its status, and the die is held to the end of the whole sequence.
         */
        bool hold = m->cfg.policy.page_reg_hold;
        uint64_t a = hold ? array_contend_start(m, src, stime) : stime;
        uint64_t pnow = onfi_prune_now(m, src->ch, stime);
        uint64_t r, p, end;

        t = bus_at(m, src->ch, stime, pnow, a, m->cfg.timing.cb_rd_cmd_ns ?
                   m->cfg.timing.cb_rd_cmd_ns : m->cfg.timing.cmd_addr_ns);
        r = array_contend_start(m, src, t) +
            array_lat(m, src, NAND_MEDIA_READ) - ecc_extra_ns(m, src);
        t = bus_later(m, src->ch, pnow, r, m->cfg.timing.status_ns +
                      (m->cfg.timing.cb_wr_cmd_ns ?
                       m->cfg.timing.cb_wr_cmd_ns :
                       m->cfg.timing.cmd_addr_ns));
        p = array_contend_start(m, dst, t) +
            array_lat(m, dst, NAND_MEDIA_PROGRAM);
        end = m->cfg.policy.onfi_order ?
              bus_later(m, src->ch, pnow, p, m->cfg.timing.status_ns) : p;
        array_commit(m, src, hold ? end : r);
        suspend_note(m, src, NAND_MEDIA_PROGRAM, hold ? end : r);
        array_commit(m, dst, hold ? end : p);
        suspend_note(m, dst, NAND_MEDIA_PROGRAM, hold ? end : p);
        if (m->cfg.timeline->unlock_lun) {
            m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, src);
        }
        c.done_ns = end;
        c.latency_ns = end - stime;
        return c;
    }
    if (staged) {
        t = bus_now(m, src->ch, stime, t, m->cfg.timing.cb_rd_cmd_ns ?
                    m->cfg.timing.cb_rd_cmd_ns : m->cfg.timing.cmd_addr_ns);
    }
    {
        uint64_t rs = array_contend_start(m, src, t);
        uint64_t rlat = array_lat(m, src, NAND_MEDIA_READ) -
                        ecc_extra_ns(m, src);

        rs = power_start(m, src, rs, NAND_MEDIA_READ, 1);
        die_acct(m, src, t, rs, rlat, NAND_MEDIA_READ, 1);
        s = rs + rlat;
    }
    if (m->owner) {
        own_commit(m, src, true, s, NAND_BY(NAND_ORIGIN_GC, NAND_MEDIA_READ));
    }
    array_commit(m, src, s);
    /* the on-chip read is part of the program, so it is suspended with it */
    suspend_note(m, src, NAND_MEDIA_PROGRAM, s);
    if (staged) {
        s = bus_later(m, src->ch, stime, s, m->cfg.timing.status_ns +
                      (m->cfg.timing.cb_wr_cmd_ns ?
                       m->cfg.timing.cb_wr_cmd_ns :
                       m->cfg.timing.cmd_addr_ns));
    }
    {
        uint64_t ps = array_contend_start(m, dst, s);
        uint64_t plat = array_lat(m, dst, NAND_MEDIA_PROGRAM);

        /* the program follows its read: that order is not a wait */
        ps = power_start(m, dst, ps, NAND_MEDIA_PROGRAM, 1);
        die_acct(m, dst, s, ps, plat, NAND_MEDIA_PROGRAM, 1);
        s = ps + plat;
    }
    if (m->owner) {
        own_commit(m, dst, true, s,
                   NAND_BY(NAND_ORIGIN_GC, NAND_MEDIA_PROGRAM));
    }
    array_commit(m, dst, s);
    suspend_note(m, dst, NAND_MEDIA_PROGRAM, s);
    if (m->cfg.timeline->unlock_lun) {
        m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, src);
    }

    c.done_ns = s;
    c.latency_ns = s - stime;
    return c;
}

/* a page that 31h reads: the next page of the same block and plane */
static bool read_seq_next(const NandLoc *a, const NandLoc *b)
{
    return a->blk == b->blk && a->pl == b->pl && b->pg == a->pg + 1;
}

/*
 * One read cache sequence on one LUN (Section 6.15). The trigger of page
 * i + 1 (31h, or 00h-addr-31h, or 3Fh after the last page) copies page i
 * to the page register once its array read ends, and starts the next
 * array read. Page i leaves the bus after the copy:
 *
 *   array  |== tR 0 ==|cp|== tR 1 ==|cp|== tR 2 ==|cp|
 *   bus      st+T1 --^    |st out0|T2  |st out1|T3   |st out2|
 *
 *   cp(i)   = max(T(i+1), d(i)) + tRCBSY
 *   d(i+1)  = cp(i) + tR(i+1)
 *   T(i+1)  = after out(i-1); a 78h select first with several LUNs
 */
static uint64_t seq_cmd(NandMedia *m, uint32_t ch, uint64_t stime,
                        uint64_t pnow, uint64_t a, uint64_t len)
{
    return m->ca_res ? ca_book(m, ch, a, len) :
                       bus_at(m, ch, stime, pnow, a, len);
}

static uint64_t seq_later(NandMedia *m, uint32_t ch, uint64_t pnow,
                          uint64_t e, uint64_t len)
{
    return m->ca_res ? ca_book(m, ch, e, len) :
                       bus_later(m, ch, pnow, e, len);
}

static uint64_t seq_dout(NandMedia *m, const NandLoc *loc, uint64_t pnow,
                         uint64_t e)
{
    if (m->ca_res) {
        return sca_dout(m, loc->ch, e, m->cfg.timing.dout_pre_ns,
                        bus_xfer_ns(m, loc));
    }
    return bus_later(m, loc->ch, pnow, e, dout_ns(m, loc));
}

NandOpCompletion nand_media_read_cache_seq(NandMedia *m, const NandLoc *locs,
                                           int n, uint64_t stime,
                                           NandOpCompletion *out)
{
    NAND_BUS_GUARD guard = { 0 };
    const NandMediaTiming *tm = &m->cfg.timing;
    uint32_t ch = locs[0].ch;
    uint64_t pnow, a, d, prev = 0, held = 0;
    NandOpCompletion c = { 0, 0 };
    int i;

    if (n < 2 || !m->cfg.policy.cache_read ||
        m->cfg.policy.channel_mode != NAND_CH_STAGED || !onfi_path(m)) {
        for (i = 0; i < n; i++) {
            c = nand_media_op(m, &locs[i], NAND_MEDIA_READ, stime);
            if (out) {
                out[i] = c;
            }
        }
        return c;
    }
    guard = bus_lock(m, ch);
    if (m->cfg.timeline->lock_lun) {
        m->cfg.timeline->lock_lun(m->cfg.timeline_opaque, &locs[0]);
    }
    if (m->ca_res) {
        sca_prune(m, ch, stime);
        pnow = stime;
    } else {
        pnow = onfi_prune_now(m, ch, stime);
    }
    a = m->cfg.policy.page_reg_hold ?
        array_contend_start(m, &locs[0], stime) : stime;
    if (!m->ca_res) {
        a = onfi_earliest(m, ch, a);
    }
    d = array_contend_start(m, &locs[0],
                            seq_cmd(m, ch, stime, pnow, a, tm->rd_cmd_ns)) +
        array_lat(m, &locs[0], NAND_MEDIA_READ);
    for (i = 0; i < n; i++) {
        uint64_t trig = i + 1 < n && !read_seq_next(&locs[i], &locs[i + 1]) ?
                        (uint64_t)tm->rd_cmd_ns : (uint64_t)tm->rc_step_ns;
        uint64_t t, cp;

        /* the first trigger follows the 30h read's status poll */
        t = i ? seq_later(m, ch, pnow, prev, tm->rc_sel_ns + trig) :
                seq_later(m, ch, pnow, d, tm->status_ns + trig);
        cp = mx(t, d) + tm->trcbsy_ns;
        if (i + 1 < n) {
            d = cp + array_lat(m, &locs[i + 1], NAND_MEDIA_READ);
        }
        held = cp;
        prev = seq_dout(m, &locs[i], pnow,
                        seq_later(m, ch, pnow, cp, tm->status_ns));
        c.done_ns = prev;
        c.latency_ns = prev - stime;
        if (out) {
            out[i] = c;
        }
    }
    held = m->cfg.policy.page_reg_hold ? prev : held;
    array_commit(m, &locs[0], held);
    suspend_note(m, &locs[0], NAND_MEDIA_READ, held);
    if (m->cfg.timeline->unlock_lun) {
        m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, &locs[0]);
    }
    return c;
}

/* the data out of a read of @loc on an idle bus, as each engine books it */
static uint64_t dout_idle_ns(const NandMedia *m, const NandLoc *loc)
{
    const NandMediaTiming *tm = &m->cfg.timing;

    if (m->ca_res) {
        return tm->dout_pre_ns + tm->ccs_ns + tm->dout_edge_ns +
               bus_xfer_ns(m, loc);
    }
    return dout_ns(m, loc);
}

/*
 * The recurrences of onfi_op() or sca_op() and of
 * nand_media_read_cache_seq() with every bus phase at its earliest time:
 *
 *   plain = sum of (cmd + tR(i) + status + dout(i))
 *   seq:  d = cmd + tR(0)
 *         T(i+1) = i ? out(i-1) + sel + trig : d + status + trig
 *         cp(i)  = max(T(i+1), d) + tRCBSY;  d = cp(i) + tR(i+1)
 *         out(i) = cp(i) + status + dout(i);  seq = out(n-1)
 */
void nand_media_read_seq_cost(NandMedia *m, const NandLoc *locs, int n,
                              uint64_t *plain, uint64_t *seq)
{
    const NandMediaTiming *tm = &m->cfg.timing;
    /* a plain read without SCA takes cmd_addr_ns for an unset command */
    uint64_t pcmd = m->ca_res ? (uint64_t)tm->rd_cmd_ns :
                                cmd_phase_ns(m, NAND_MEDIA_READ);
    uint64_t p = 0, d, prev = 0;
    int i;

    for (i = 0; i < n; i++) {
        p += pcmd + array_lat(m, &locs[i], NAND_MEDIA_READ) + tm->status_ns +
             dout_idle_ns(m, &locs[i]);
    }
    d = tm->rd_cmd_ns + array_lat(m, &locs[0], NAND_MEDIA_READ);
    for (i = 0; i < n; i++) {
        uint64_t trig = i + 1 < n && !read_seq_next(&locs[i], &locs[i + 1]) ?
                        (uint64_t)tm->rd_cmd_ns : (uint64_t)tm->rc_step_ns;
        uint64_t t = i ? prev + tm->rc_sel_ns + trig : d + tm->status_ns + trig;
        uint64_t cp = mx(t, d) + tm->trcbsy_ns;

        if (i + 1 < n) {
            d = cp + array_lat(m, &locs[i + 1], NAND_MEDIA_READ);
        }
        prev = cp + tm->status_ns + dout_idle_ns(m, &locs[i]);
    }
    *plain = p;
    *seq = prev;
}

/*
 * A controller that knows the timing parameters picks the faster of the
 * two for a group. The plain sum holds only when each read holds the LUN
 * to its data out with status first (the ONFI profile sets both) and the
 * LUN orders the reads; otherwise the sequence runs as before.
 */
NandOpCompletion nand_media_read_seq(NandMedia *m, const NandLoc *locs, int n,
                                     uint64_t stime, NandOpCompletion *out)
{
    const NandMediaPolicy *p = &m->cfg.policy;
    uint64_t plain, seq;
    NandOpCompletion c = { 0, 0 };

    if (n < 2 || !p->cache_read || p->channel_mode != NAND_CH_STAGED ||
        !p->onfi_order || !p->page_reg_hold ||
        (p->array_contend != NAND_CONTEND_LUN_ONLY &&
         p->array_contend != NAND_CONTEND_LUN_AND_PLANE)) {
        return nand_media_read_cache_seq(m, locs, n, stime, out);
    }
    nand_media_read_seq_cost(m, locs, n, &plain, &seq);
    if (seq <= plain) {
        return nand_media_read_cache_seq(m, locs, n, stime, out);
    }
    for (int i = 0; i < n; i++) {
        c = nand_media_op(m, &locs[i], NAND_MEDIA_READ, stime);
        if (out) {
            out[i] = c;
        }
    }
    return c;
}

uint64_t nand_media_read_ecc_ns(NandMedia *m, const NandLoc *loc)
{
    return ecc_extra_ns(m, loc);
}

uint64_t nand_media_latch_din(NandMedia *m, const NandLoc *loc,
                              uint64_t stime)
{
    NAND_BUS_GUARD guard = { 0 };
    uint32_t ch = loc->ch;
    uint16_t tgt = loc_target(m, loc);
    uint64_t end;

    if (m->cfg.policy.channel_mode != NAND_CH_STAGED) {
        return stime;
    }
    guard = bus_lock(m, ch);
    (void)guard;
    if (m->cfg.timeline->lock_lun) {
        m->cfg.timeline->lock_lun(m->cfg.timeline_opaque, loc);
    }
    if (m->ca_res) {
        const NandMediaTiming *tm = &m->cfg.timing;
        uint64_t c;

        sca_prune(m, ch, stime);
        c = ca_book_target(m, ch, stime, tm->wr_cmd_ns, tgt);
        end = sca_burst_target(m, ch, c + tm->din_gap_ns,
                               tm->din_burst_ns + bus_xfer_ns(m, loc), tgt);
    } else if (onfi_path(m)) {
        uint64_t pnow = onfi_prune_now(m, ch, stime);
        uint64_t a = onfi_earliest(m, ch, stime);

        end = onfi_bus_phase(m, ch, stime, pnow, a,
                             cmd_phase_ns(m, NAND_MEDIA_PROGRAM) +
                             bus_xfer_ns(m, loc) +
                             m->cfg.timing.din_burst_ns, tgt, false);
    } else {
        uint64_t t = bus_now(m, ch, stime, stime,
                             cmd_phase_ns(m, NAND_MEDIA_PROGRAM));

        end = bus_now(m, ch, stime, t,
                      m->cfg.timing.din_burst_ns + bus_xfer_ns(m, loc));
    }
    if (m->cfg.timeline->unlock_lun) {
        m->cfg.timeline->unlock_lun(m->cfg.timeline_opaque, loc);
    }
    return end;
}

/* the fallbacks below are the ones cmd_phase_ns() and the op paths take */
void nand_media_phases(const NandMedia *m, NandMediaPhases *out)
{
    const NandMediaTiming *t = &m->cfg.timing;
    const NandMediaPolicy *p = &m->cfg.policy;
    uint64_t ca = t->cmd_addr_ns;

    memset(out, 0, sizeof(*out));
    out->flat_timing = p->use_flat_timing && !t->pgtype_lat;
    out->pgtype_timing = p->use_flat_timing && t->pgtype_lat;
    if (p->use_flat_timing) {
        out->rd_base_ns = t->rd_ns;
        /* page type 0 with pgtype_lat: the multiplier is in thousandths */
        out->wr_base_ns = t->pgtype_lat ?
                          t->wr_ns * t->pgtype_mult[0] / 1000 : t->wr_ns;
        out->er_base_ns = t->er_ns;
    } else if (m->cfg.flash_row < NAND_MEDIA_MAX_FLASH) {
        out->rd_base_ns = t->rd_table_ns[m->cfg.flash_row][0];
        out->wr_base_ns = t->wr_table_ns[m->cfg.flash_row][0];
        out->er_base_ns = t->er_table_ns[m->cfg.flash_row];
    }
    out->tplrbsy_ns = t->tplrbsy_ns;
    out->tplpbsy_ns = t->tplpbsy_ns;
    out->tplebsy_ns = t->tplebsy_ns;
    out->staged = p->channel_mode == NAND_CH_STAGED;
    if (!out->staged) {
        return;
    }
    out->onfi_order = p->onfi_order;
    out->page_reg_hold = p->page_reg_hold;
    out->mp_status_per_plane = p->mp_status_per_plane;
    out->sca = m->ca_res != NULL;
    out->page_xfer_ns = t->page_xfer_ns;
    out->rd_cmd_ns = cmd_phase_ns(m, NAND_MEDIA_READ);
    out->wr_cmd_ns = cmd_phase_ns(m, NAND_MEDIA_PROGRAM);
    out->er_cmd_ns = cmd_phase_ns(m, NAND_MEDIA_ERASE);
    out->cb_rd_cmd_ns = t->cb_rd_cmd_ns ? (uint64_t)t->cb_rd_cmd_ns : ca;
    out->cb_wr_cmd_ns = t->cb_wr_cmd_ns ? (uint64_t)t->cb_wr_cmd_ns : ca;
    out->status_ns = t->status_ns;
    /* with SCA, tCCS is a wait after the select; report it in the lead */
    out->dout_pre_ns = t->dout_pre_ns + t->ccs_ns;
    out->dout_post_ns = t->dout_post_ns;
    out->dout_mp_pre_ns = t->dout_mp_pre_ns ?
                          (uint64_t)(t->dout_mp_pre_ns + t->ccs_ns) : ca;
    out->din_burst_ns = t->din_burst_ns;
    out->wr_post_ns = t->wr_post_ns;
    out->din_gap_ns = t->din_gap_ns;
    out->dout_edge_ns = t->dout_edge_ns;
    out->cache_read = p->cache_read;
    if (p->cache_read) {
        out->trcbsy_ns = t->trcbsy_ns;
        out->rc_step_ns = t->rc_step_ns;
        out->rc_sel_ns = t->rc_sel_ns;
    }
}
