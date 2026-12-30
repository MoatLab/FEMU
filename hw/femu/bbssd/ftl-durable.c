/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * durable_at_done (with power_loss): a written page is durable when its
 * program ends, not when it is booked. Each booked program of a host page
 * keeps a generation: the page's bytes and LBA states before it, and the
 * program's end time. A cut restores what did not end.
 *
 *   per LPN, oldest first:  durable base | g1 (d1) | g2 (d2) | g3 (d3)
 *   g2 ends (now >= d2):    drop g1 and g2; g3 stays
 *   cut at c:               from g3 back, restore while d > c, then stop
 *
 * Programs on different LUNs end out of order, so a generation that ends
 * takes every older one of its LPN with it: their data is older than data
 * that is now durable. The mapping is not rolled back; only the payload
 * and its LBA states are (the reduced model of the T10.5 design).
 *
 * At most gen_cap protected programs overlap in device time: each takes
 * the slot that is free first and starts no earlier than that, so a full
 * journal stalls the write as a full buffer does on a real drive.
 *
 *   slots f1 <= f2 <= ... :  program p starts at max(stime, f1),
 *                            ends at d, and f1 becomes d
 *
 * Before-images are taken when the write is handled, so the list can be
 * longer than gen_cap; at gen_max the FTL thread waits for a program to
 * end, which bounds the memory.
 */

#include "qemu/osdep.h"
#include "ftl.h"
#include "ftl-internal.h"
#include "ftl-qemu.h"

typedef struct ssd_gen {
    uint64_t lpn;
    NvmeNamespace *ns;
    uint8_t *undo;
    uint8_t *lba_state;
    int64_t done;
    uint32_t heap_pos;
    struct ssd_gen *lpn_prev;       /* older generation of the same LPN */
    struct ssd_gen *lpn_next;       /* newer generation of the same LPN */
    QTAILQ_ENTRY(ssd_gen) link;     /* all generations, in program order */
} ssd_gen;

bool ssd_durable_on(struct ssd *ssd)
{
    return ssd_ctrl(ssd) && ssd_ctrl(ssd)->durable_at_done;
}

bool ssd_durable_init(struct ssd *ssd)
{
    QTAILQ_INIT(&ssd->gens);
    ssd->nr_gens = 0;
    ssd->gen_heap = NULL;
    ssd->gen_heap_len = 0;
    ssd->gen_heap_cap = 0;
    ssd->gen_by_lpn = NULL;
    /* as many programs in flight as the buffer holds pages */
    ssd->gen_cap = MAX(ssd->sp.buffer_size, 1);
    ssd->gen_max = MAX(8 * ssd->gen_cap, 1024);
    ssd->gen_first = INT64_MAX;
    if (ssd_durable_on(ssd)) {
        ssd->gen_slot = ssd_try_alloc(ssd, ssd->gen_cap, sizeof(int64_t),
                                      "durable program slots");
        if (!ssd->gen_slot) {
            return false;
        }
        ssd_mem_hold(ssd, &ssd->mem_held.durable, FEMU_MEM_OTHER,
                     sizeof(int64_t) * ssd->gen_cap);
    }
    return true;
}

void ssd_durable_free(struct ssd *ssd)
{
    ssd_durable_drop_all(ssd);
    ssd_mem_hold(ssd, &ssd->mem_held.durable, FEMU_MEM_OTHER, 0);
    g_clear_pointer(&ssd->gen_slot, g_free);
    g_clear_pointer(&ssd->gen_heap, g_free);
    ssd->gen_heap_len = 0;
    ssd->gen_heap_cap = 0;
    g_clear_pointer(&ssd->gen_by_lpn, g_hash_table_destroy);
}

/*
 * The start of a protected program the caller would book at @stime: no
 * earlier than the first free slot. Sets @book and returns the wait.
 */
uint64_t ssd_durable_start(struct ssd *ssd, uint64_t stime, uint64_t *book)
{
    uint64_t base = stime ? stime : ssd_now(ssd);
    int64_t f = ssd->gen_slot[0];

    *book = stime;
    if (f <= (int64_t)base) {
        return 0;
    }
    *book = f;
    return f - base;
}

/* the program in the first slot was placed and ends at @done */
void ssd_durable_slot_used(struct ssd *ssd, int64_t done)
{
    int64_t *h = ssd->gen_slot;
    uint32_t n = ssd->gen_cap;
    uint32_t i = 0;

    h[0] = done;
    for (;;) {
        uint32_t l = 2 * i + 1;
        uint32_t m = i;
        int64_t t;

        if (l < n && h[l] < h[m]) {
            m = l;
        }
        if (l + 1 < n && h[l + 1] < h[m]) {
            m = l + 1;
        }
        if (m == i) {
            break;
        }
        t = h[i];
        h[i] = h[m];
        h[m] = t;
        i = m;
    }
}

static void ssd_gen_heap_sift_up(struct ssd *ssd, uint32_t i)
{
    ssd_gen **h = ssd->gen_heap;
    ssd_gen *g = h[i];

    while (i > 0) {
        uint32_t p = (i - 1) / 2;

        if (h[p]->done <= g->done) {
            break;
        }
        h[i] = h[p];
        h[i]->heap_pos = i;
        i = p;
    }
    h[i] = g;
    g->heap_pos = i;
}

static void ssd_gen_heap_sift_down(struct ssd *ssd, uint32_t i)
{
    ssd_gen **h = ssd->gen_heap;
    uint32_t n = ssd->gen_heap_len;
    ssd_gen *g = h[i];

    for (;;) {
        uint32_t l = 2 * i + 1;
        uint32_t m = i;

        if (l < n && h[l]->done < g->done) {
            m = l;
        }
        if (l + 1 < n && h[l + 1]->done < (m == i ? g->done : h[m]->done)) {
            m = l + 1;
        }
        if (m == i) {
            break;
        }
        h[i] = h[m];
        h[i]->heap_pos = i;
        i = m;
    }
    h[i] = g;
    g->heap_pos = i;
}

static void ssd_gen_heap_push(struct ssd *ssd, ssd_gen *g)
{
    if (ssd->gen_heap_len == ssd->gen_heap_cap) {
        uint32_t cap = ssd->gen_heap_cap ? ssd->gen_heap_cap * 2 : 64;

        ssd->gen_heap = g_renew(ssd_gen *, ssd->gen_heap, cap);
        ssd->gen_heap_cap = cap;
    }
    ssd->gen_heap[ssd->gen_heap_len] = g;
    g->heap_pos = ssd->gen_heap_len++;
    ssd_gen_heap_sift_up(ssd, g->heap_pos);
    ssd->gen_first = ssd->gen_heap[0]->done;
}

static void ssd_gen_heap_remove(struct ssd *ssd, ssd_gen *g)
{
    uint32_t pos = g->heap_pos;
    uint32_t last = --ssd->gen_heap_len;

    if (pos != last) {
        ssd_gen *moved = ssd->gen_heap[last];

        ssd->gen_heap[pos] = moved;
        moved->heap_pos = pos;
        if (pos > 0 && moved->done < ssd->gen_heap[(pos - 1) / 2]->done) {
            ssd_gen_heap_sift_up(ssd, pos);
        } else {
            ssd_gen_heap_sift_down(ssd, pos);
        }
    }
    ssd->gen_first = ssd->gen_heap_len ? ssd->gen_heap[0]->done : INT64_MAX;
}

static void ssd_gen_free(struct ssd *ssd, ssd_gen *g)
{
    if (!g->lpn_next) {
        if (ssd->gen_by_lpn) {
            g_hash_table_remove(ssd->gen_by_lpn, &g->lpn);
        }
        if (g->lpn_prev) {
            g->lpn_prev->lpn_next = NULL;
            if (ssd->gen_by_lpn) {
                g_hash_table_insert(ssd->gen_by_lpn, &g->lpn_prev->lpn,
                                    g->lpn_prev);
            }
        }
    } else {
        g->lpn_next->lpn_prev = g->lpn_prev;
        if (g->lpn_prev) {
            g->lpn_prev->lpn_next = g->lpn_next;
        }
    }
    ssd_gen_heap_remove(ssd, g);
    QTAILQ_REMOVE(&ssd->gens, g, link);
    g_free(g->undo);
    g_free(g->lba_state);
    g_free(g);
    ssd->nr_gens--;
}

void ssd_durable_drop_all(struct ssd *ssd)
{
    ssd_gen *g;

    while ((g = QTAILQ_FIRST(&ssd->gens))) {
        ssd_gen_free(ssd, g);
    }
    ssd->gen_first = INT64_MAX;
}

/*
 * Drop the generations whose program ended by @now, each with every older
 * generation of its LPN. The min-heap pops ended generations in O(log N)
 * without temporary allocations, and each popped entry walks its per-LPN
 * predecessor chain in O(1) per older generation.
 */
void ssd_durable_retire(struct ssd *ssd, int64_t now)
{
    /* the idle pass calls this often: nothing to do costs nothing */
    if (!ssd->gen_heap_len || now < ssd->gen_first) {
        return;
    }
    while (ssd->gen_heap_len && ssd->gen_heap[0]->done <= now) {
        ssd_gen *g = ssd->gen_heap[0];

        while (g) {
            ssd_gen *older = g->lpn_prev;

            ssd_gen_free(ssd, g);
            g = older;
        }
    }
}

/*
 * Room for one more generation. At gen_max the FTL thread waits for the
 * first pending program to end: every one has an end, so the wait ends.
 * A pause (a cut, a reset, an admin drain) waits for this request, so
 * then the request goes on past gen_max, by at most its own pages, and
 * the pause takes its time at once. False only when the FTL thread stops.
 */
bool ssd_durable_room(struct ssd *ssd)
{
    if (ssd->nr_gens < ssd->gen_max) {
        return true;
    }
    for (;;) {
        int64_t now = ssd_now(ssd);

        ssd_durable_retire(ssd, now);
        if (ssd->nr_gens < ssd->gen_max) {
            return true;
        }
        if (qatomic_read(&ssd_ctrl(ssd)->ftl_stopping)) {
            return false;
        }
        if (!qatomic_read(&ssd_ctrl(ssd)->dataplane_started)) {
            return true;
        }
        ssd->durable_waits++;
        g_usleep(MIN(MAX((ssd->gen_first - now) / 1000, 1), 1000));
    }
}

/* keep the before-image of a booked program; takes @undo and @state */
void ssd_durable_push(struct ssd *ssd, NvmeNamespace *ns, uint64_t lpn,
                      uint8_t *undo, uint8_t *state, int64_t done)
{
    ssd_gen *g = g_new0(ssd_gen, 1);
    ssd_gen *prev;

    g->lpn = lpn;
    g->ns = ns;
    g->undo = undo;
    g->lba_state = state;
    g->done = done;
    if (!ssd->gen_by_lpn) {
        ssd->gen_by_lpn = g_hash_table_new(g_int64_hash, g_int64_equal);
    }
    prev = g_hash_table_lookup(ssd->gen_by_lpn, &g->lpn);
    if (prev) {
        prev->lpn_next = g;
        g->lpn_prev = prev;
    }
    g_hash_table_replace(ssd->gen_by_lpn, &g->lpn, g);
    QTAILQ_INSERT_TAIL(&ssd->gens, g, link);
    ssd->nr_gens++;
    ssd_gen_heap_push(ssd, g);
}

static void ssd_gen_patch_one(struct ssd *ssd, NvmeNamespace *ns, ssd_gen *g,
                              uint64_t slba, uint32_t nlb, int how,
                              uint32_t page_size, uint8_t shift)
{
    uint64_t offset = g->lpn * page_size - ssd_ns_byte_base(ssd, ns);
    uint64_t first = offset >> shift;
    uint64_t count = page_size >> shift;
    uint64_t lo = MAX(first, slba);
    uint64_t hi = MIN(first + count, slba + nlb);

    if (g->ns != ns || lo >= hi) {
        return;
    }
    for (uint64_t lba = lo; lba < hi; lba++) {
        uint64_t i = lba - first;

        if (how != FEMU_DURABLE_UNCOR && ns->mdata) {
            uint16_t ms = nvme_ns_ms(ns);

            memset(g->undo + page_size + i * ms, 0, ms);
        }
        switch (how) {
        case FEMU_DURABLE_DEALLOC:
            memset(g->undo + (i << shift), 0, 1u << shift);
            /* DSM clears allocation and SDC but preserves read errors. */
            g->lba_state[i] &= ~(1 | 4);
            break;
        case FEMU_DURABLE_ZEROES_DEAC:
            memset(g->undo + (i << shift), 0, 1u << shift);
            g->lba_state[i] = 0;
            break;
        case FEMU_DURABLE_UNCOR:
            /* Write Uncorrectable replaces any previous SDC mark. */
            g->lba_state[i] = 3;
            break;
        }
    }
}

/*
 * LBAs [@slba, @slba + @nlb) of @ns changed with no program, durable at
 * once (@how, FEMU_DURABLE_*). Each pending before-image of their pages
 * takes the change, so a cut that rolls a page back keeps it. The live
 * bytes and bits changed already.
 */
void bbssd_durable_patch(NvmeNamespace *ns, uint64_t slba, uint32_t nlb,
                         int how)
{
    struct ssd *ssd = ns->ssd;
    uint32_t page_size;
    uint8_t shift = ns->lbaf.lbads;
    uint64_t base;
    uint64_t start_lpn;
    uint64_t end_lpn;
    ssd_gen *g;

    if (!ssd || !ssd_durable_on(ssd) || !ssd->nr_gens || !nlb) {
        return;
    }
    page_size = ssd_page_size(ssd);
    base = ssd_ns_byte_base(ssd, ns);
    start_lpn = (base + (slba << shift)) / page_size;
    end_lpn = (base + ((slba + nlb - 1) << shift)) / page_size;
    if (ssd->gen_by_lpn && end_lpn - start_lpn + 1 < ssd->nr_gens) {
        for (uint64_t lpn = start_lpn; lpn <= end_lpn; lpn++) {
            for (g = g_hash_table_lookup(ssd->gen_by_lpn, &lpn); g;
                 g = g->lpn_prev) {
                ssd_gen_patch_one(ssd, ns, g, slba, nlb, how,
                                  page_size, shift);
            }
        }
        return;
    }
    QTAILQ_FOREACH(g, &ssd->gens, link) {
        ssd_gen_patch_one(ssd, ns, g, slba, nlb, how, page_size, shift);
    }
}

/* every generation of @ns goes: its data was replaced (Format, Sanitize) */
void ssd_durable_drop_ns(struct ssd *ssd, NvmeNamespace *ns)
{
    ssd_gen *g;
    ssd_gen *next;

    QTAILQ_FOREACH_SAFE(g, &ssd->gens, link, next) {
        if (g->ns == ns) {
            ssd_gen_free(ssd, g);
        }
    }
}

/* the latest end of a pending program; 0 when none is pending */
int64_t ssd_durable_deadline(struct ssd *ssd)
{
    return ssd_durable_deadline_ns(ssd, NULL);
}

int64_t ssd_durable_deadline_ns(struct ssd *ssd, NvmeNamespace *ns)
{
    int64_t end = 0;
    ssd_gen *g;

    QTAILQ_FOREACH(g, &ssd->gens, link) {
        if (!ns || g->ns == ns) {
            end = MAX(end, g->done);
        }
    }
    return end;
}

/* Restore one generation except for LBAs selected by an optional keep mask. */
void ssd_page_restore(struct ssd *ssd, NvmeNamespace *ns, uint64_t lpn,
                      const uint8_t *undo, const uint8_t *state,
                      const uint8_t *keep)
{
    uint32_t page_size = ssd_page_size(ssd);
    uint8_t shift = ns->lbaf.lbads;
    uint64_t offset = lpn * page_size - ssd_ns_byte_base(ssd, ns);
    uint64_t slba = offset >> shift;
    uint8_t *base = (uint8_t *)ssd_ctrl(ssd)->mbe->logical_space +
                    ns->backend_offset;
    uint64_t added = 0;
    uint64_t gone = 0;
    uint16_t ms = nvme_ns_ms(ns);
    uint32_t count = page_size >> shift;

    if (ms) {
        qemu_mutex_lock(&ns->mdata_lock);
    }
    backend_lock_range(ssd_ctrl(ssd)->mbe, ns->backend_offset + offset,
                       page_size);
    if (!keep) {
        memcpy(base + offset, undo, page_size);
        if (ms) {
            memcpy(ns->mdata + slba * ms, undo + page_size, (size_t)count * ms);
        }
    }
    for (uint32_t i = 0; i < count; i++) {
        if (keep) {
            size_t pos = (size_t)i << shift;

            if (keep[i]) {
                continue;
            }
            memcpy(base + offset + pos, undo + pos, 1u << shift);
            if (ms) {
                memcpy(ns->mdata + (slba + i) * ms,
                       undo + page_size + (size_t)i * ms, ms);
            }
        }
        if (state[i] & 1) {
            set_bit(slba + i, ns->util);
        } else {
            clear_bit(slba + i, ns->util);
        }
        femu_lsi_restore(ns, slba + i, state[i] & 2, &added, &gone);
        if (ns->sdc && (state[i] & 4)) {
            set_bit(slba + i, ns->sdc);
        } else if (ns->sdc) {
            clear_bit(slba + i, ns->sdc);
        }
    }
    femu_lsi_changed(ns, added, gone);
    backend_unlock_range(ssd_ctrl(ssd)->mbe, ns->backend_offset + offset,
                         page_size);
    if (ms) {
        qemu_mutex_unlock(&ns->mdata_lock);
    }
    rcache_invalidate(ssd, lpn);
}

/*
 * A cut at @c, after the buffered pages are restored: from the newest
 * generation back, each one whose program did not end by @c gives back
 * the page as it was before it. The first one that ended stops the walk
 * of its LPN. Then every generation goes. Returns true when a page changed.
 */
bool ssd_durable_cut(struct ssd *ssd, int64_t c)
{
    bool lost = false;
    ssd_gen *g;
    GHashTable *stop = g_hash_table_new(g_int64_hash, g_int64_equal);

    QTAILQ_FOREACH_REVERSE(g, &ssd->gens, link) {
        if (g_hash_table_contains(stop, &g->lpn)) {
            continue;
        }
        if (g->done <= c) {
            g_hash_table_add(stop, &g->lpn);
            continue;
        }
        ssd_page_restore(ssd, g->ns, g->lpn, g->undo, g->lba_state, NULL);
        lost = true;
    }
    g_hash_table_destroy(stop);
    ssd_durable_drop_all(ssd);
    return lost;
}

/* qtest: LPNs with generations, generations, and those already ended */
void ssd_durable_counts(struct ssd *ssd, uint64_t *lpns, uint64_t *gens,
                        uint64_t *ended)
{
    int64_t now = ssd_now(ssd);
    ssd_gen *g;

    *gens = ssd->nr_gens;
    *ended = 0;
    QTAILQ_FOREACH(g, &ssd->gens, link) {
        *ended += g->done <= now;
    }
    *lpns = ssd->gen_by_lpn ? g_hash_table_size(ssd->gen_by_lpn) : 0;
}
