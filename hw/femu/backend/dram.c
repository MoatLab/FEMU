#include <sys/syscall.h>
#include "../dma.h"
#include "qapi/error.h"

/* Dedicated mappings only. Never change the policy of adjacent allocations. */
bool backend_bind_node(void *p, size_t len, int node)
{
    g_autofree unsigned long *mask = bitmap_new(node + 2);

    set_bit(node, mask);
    return syscall(SYS_mbind, p, len, 2 /* MPOL_BIND */, mask,
                   (unsigned long)node + 2, 0) == 0;
}

/* Coperd: FEMU Memory Backend (mbe) for emulated SSD */

/*
 * Optionally bind the emulated-SSD backend buffer to a NUMA node before it is
 * first touched. FEMU_MBE_INTERLEAVE=<n> binds every page to node n
 * (MPOL_BIND); =on interleaves across nodes 0-1 (MPOL_INTERLEAVE). This is the
 * device-side half of the strict socket-isolation setup: pin the guest's vCPUs
 * and RAM to one socket and the FEMU poller threads + this backend to the
 * other, so the only thing crossing the inter-socket link is the per-I/O
 * emulation copy and the two DRAM-bandwidth domains do not contend. A direct
 * mbind(2) syscall avoids a libnuma build dependency. No-op (default) when the
 * env var is unset, so existing single-socket setups are unchanged.
 */
static void mbe_numa_bind(void *addr, int64_t len)
{
    const char *il = getenv("FEMU_MBE_INTERLEAVE");
    if (!il || !il[0]) {
        return;
    }
    if (strcmp(il, "on") && strcmp(il, "0") && strcmp(il, "1")) {
        femu_err("backend: ignoring FEMU_MBE_INTERLEAVE=%s (want on|0|1)\n", il);
        return;
    }
    int mode = strcmp(il, "on") ? 2 /* MPOL_BIND */ : 3 /* MPOL_INTERLEAVE */;
    unsigned long nodemask = strcmp(il, "on") ? (1ul << atoi(il)) : 0x3ul;

    /*
     * mbind(2) requires a page-aligned start address; g_malloc0 returns only
     * malloc alignment. Round the start down and the length up to whole pages
     * so the policy covers every page backing the buffer. (Touching the shared
     * boundary pages is harmless: the policy only steers where not-yet-faulted
     * pages land, and the prealloc below faults our buffer immediately.)
     */
    long pgsz = sysconf(_SC_PAGESIZE);
    uintptr_t start = (uintptr_t)addr & ~((uintptr_t)pgsz - 1);
    uintptr_t end = ((uintptr_t)addr + len + pgsz - 1) & ~((uintptr_t)pgsz - 1);
    /*
     * MPOL_MF_MOVE (0x2): g_malloc0 has already zeroed (hence faulted) the
     * pages onto the default node, so a plain mbind would not relocate them.
     * MF_MOVE migrates the already-resident pages to the target node now.
     */
    if (syscall(SYS_mbind, (void *)start, end - start, mode, &nodemask,
                sizeof(nodemask) * 8, 0x2 /* MPOL_MF_MOVE */)) {
        femu_err("backend: mbind(FEMU_MBE_INTERLEAVE=%s) failed: %s\n",
                 il, strerror(errno));
    } else {
        femu_log("backend: %ld MB bound via FEMU_MBE_INTERLEAVE=%s\n",
                 (long)(len >> 20), il);
    }
}

/*
 * Returns -1, with *mbe NULL, when the host cannot give the backend its
 * memory, so realize can refuse the device instead of aborting QEMU.
 */
int init_dram_backend(SsdDramBackend **mbe, int64_t nbytes, int node,
                      Error **errp)
{
    SsdDramBackend *b = g_malloc0(sizeof(SsdDramBackend));

    b->size = nbytes;
    if (node >= 0) {
        b->logical_space = mmap(NULL, nbytes, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (b->logical_space == MAP_FAILED ||
            !backend_bind_node(b->logical_space, nbytes, node)) {
            error_setg_errno(errp, errno, "cannot map backend on node %d",
                             node);
            if (b->logical_space != MAP_FAILED) {
                munmap(b->logical_space, nbytes);
            }
            g_free(b);
            *mbe = NULL;
            return -1;
        }
        b->mapped = true;
    } else {
        b->logical_space = g_try_malloc0(nbytes);
    }
    if (!b->logical_space) {
        error_setg(errp, "femu: cannot allocate the %" PRId64 " MiB "
                   "memory backend; lower devsz_mb", nbytes / MiB);
        g_free(b);
        *mbe = NULL;
        return -1;
    }
    *mbe = b;

    /* bind to the requested NUMA node before mlock faults the pages in */
    if (!b->mapped) {
        mbe_numa_bind(b->logical_space, nbytes);
    }

    /*
     * Pinning keeps page faults out of the emulated latency, but it needs
     * RLIMIT_MEMLOCK to cover the backend, which an unprivileged run rarely
     * has. Say what that costs and carry on rather than refuse to start: the
     * device works either way, only its timing is then subject to faults.
     */
    if (mlock(b->logical_space, nbytes) == -1) {
        femu_err("cannot pin the %" PRId64 " MiB memory backend (%s); "
                 "latencies may jitter until RLIMIT_MEMLOCK allows it\n",
                 nbytes / MiB, strerror(errno));
    } else {
        b->pinned = true;
    }

    backend_init_range_locks(b);

    return 0;
}

/* A backend another device lends takes its locks from the borrower. */
void backend_init_range_locks(SsdDramBackend *b)
{
    if (b->range_locks) {
        return;
    }
    b->range_locks = g_new(QemuMutex, BACKEND_RANGE_LOCKS);
    for (int i = 0; i < BACKEND_RANGE_LOCKS; i++) {
        qemu_mutex_init(&b->range_locks[i]);
    }
}

void backend_free_range_locks(SsdDramBackend *b)
{
    if (!b || !b->range_locks) {
        return;
    }
    for (int i = 0; i < BACKEND_RANGE_LOCKS; i++) {
        qemu_mutex_destroy(&b->range_locks[i]);
    }
    g_free(b->range_locks);
    b->range_locks = NULL;
}

void free_dram_backend(SsdDramBackend *b)
{
    if (!b) {
        return;
    }
    if (b->logical_space) {
        munlock(b->logical_space, b->size);
        if (b->mapped) {
            munmap(b->logical_space, b->size);
        } else {
            g_free(b->logical_space);
        }
    }
    backend_free_range_locks(b);
    g_free(b->dirty);
    g_free(b);
}

/*
 * The locks of [off, off + len) as one or two runs of lock indexes, lowest
 * first. Every access takes its locks in index order, so two accesses never
 * wait on each other in a cycle.
 */
static int backend_range_runs(uint64_t off, uint64_t len, int run[2][2])
{
    uint64_t g0 = off >> BACKEND_RANGE_SHIFT;
    uint64_t g1 = (off + len - 1) >> BACKEND_RANGE_SHIFT;
    int s0 = g0 % BACKEND_RANGE_LOCKS;
    int s1 = g1 % BACKEND_RANGE_LOCKS;

    if (g1 - g0 >= BACKEND_RANGE_LOCKS - 1) {
        run[0][0] = 0;
        run[0][1] = BACKEND_RANGE_LOCKS - 1;
        return 1;
    }
    if (s0 <= s1) {
        run[0][0] = s0;
        run[0][1] = s1;
        return 1;
    }
    run[0][0] = 0;
    run[0][1] = s1;
    run[1][0] = s0;
    run[1][1] = BACKEND_RANGE_LOCKS - 1;
    return 2;
}

void backend_mark_dirty(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    if (unlikely(b->dirty) && len && off < b->size) {
        uint64_t end = off + MIN(len, b->size - off);

        for (uint64_t i = off / FEMU_DIRTY_UNIT;
             i <= (end - 1) / FEMU_DIRTY_UNIT; i++) {
            qatomic_set(&b->dirty[i], 1);
        }
    }
}

/*
 * Make an access to [off, off + len) of the backing store atomic with
 * respect to every other access that takes the locks of its range.
 */
static void lock_range(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    int run[2][2];
    int nr, r, i;

    if (!b || !b->range_locks || !len) {
        return;
    }
    nr = backend_range_runs(off, len, run);
    for (r = 0; r < nr; r++) {
        for (i = run[r][0]; i <= run[r][1]; i++) {
            if (qemu_mutex_trylock(&b->range_locks[i])) {
                qatomic_inc(&b->range_waits);
                qemu_mutex_lock(&b->range_locks[i]);
            }
        }
    }
}

/* Conservatively include mixed read/modify/write and rollback paths. */
void backend_lock_range(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    if (b) {
        backend_mark_dirty(b, off, len);
    }
    lock_range(b, off, len);
}

void backend_unlock_range(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    int run[2][2];
    int nr, r, i;

    if (!b || !b->range_locks || !len) {
        return;
    }
    nr = backend_range_runs(off, len, run);
    for (r = 0; r < nr; r++) {
        for (i = run[r][0]; i <= run[r][1]; i++) {
            qemu_mutex_unlock(&b->range_locks[i]);
        }
    }
}

/*
 * qtest only: stop a write halfway through its copy while x-copy-hold is set,
 * at most 60 s, and show the stop in x-copy-held. A read sent meanwhile meets
 * a half-written block unless the range locks keep it out.
 */
void femu_test_copy_hold(FemuCtrl *n)
{
    int ms;

    qatomic_store_release(&n->test_copy_held, 1);
    for (ms = 0; ms < 60000 && qatomic_load_acquire(&n->test_copy_hold);
         ms++) {
        g_usleep(1000);
    }
    qatomic_store_release(&n->test_copy_held, 0);
}

static bool backend_covers(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    if (unlikely(off > (uint64_t)b->size || len > (uint64_t)b->size - off)) {
        femu_err("backend: %" PRIu64 "+%" PRIu64 " is outside the %" PRId64
                 " byte backing store\n", off, len, b->size);
        return false;
    }
    return true;
}

/* Each sector or contiguous write ends exactly on a span boundary. */
static inline void backend_copy_spans(FemuCtrl *n, const FemuDmaSpan **next,
                                      uint8_t *dst, uint64_t left, bool *hold)
{
    while (left) {
        const FemuDmaSpan *s = (*next)++;
        const uint8_t *src = s->mr ?
            qemu_map_ram_ptr(s->mr->ram_block, s->xlat) : n->cmbuf + s->xlat;

        if (unlikely(*hold && s->len > 1)) {
            hwaddr half = s->len / 2;

            memcpy(dst, src, half);
            femu_test_copy_hold(n);
            memcpy(dst + half, src + half, s->len - half);
            *hold = false;
        } else {
            memcpy(dst, src, s->len);
        }
        dst += s->len;
        left -= s->len;
    }
}

/*
 * Translate outside the range locks. Keep the same view under RCU through
 * the copy. A write publishes its block state under the lock. On a failed
 * read the list contains only complete entries before the refused one.
 */
int backend_rw(FemuCtrl *n, NvmeRequest *req, FemuBlockMap *map, uint64_t off)
{
    FemuDmaSpan local[8];
    FemuDmaList list = { .v = local, .cap = ARRAY_SIZE(local) };
    SsdDramBackend *b = n->mbe;
    QEMUSGList *sg = &map->sg;
    uint8_t *base = b->logical_space;
    int ret;

    if (!backend_covers(b, off, sg->size)) {
        femu_unmap_blocks(map);
        return -ERANGE;
    }
    RCU_READ_LOCK_GUARD();
    ret = femu_dma_map_blocks(n, sg, !req->is_write, &list);
    if (!ret || (!req->is_write && list.nr)) {
        lock_range(b, off, sg->size);
        if (req->is_write) {
            const FemuDmaSpan *next = list.v;
            bool hold = qatomic_read(&n->test_copy_hold);

            backend_mark_dirty(b, off, sg->size);
            backend_copy_spans(n, &next, base + off, sg->size, &hold);
            nvme_mark_written(req->ns, req->slba, req->nlb);
        } else {
            femu_dma_store_blocks(n, list.v, list.nr, base + off, 0);
        }
        backend_unlock_range(b, off, sg->size);
    }
    femu_dma_list_release(&list);
    femu_unmap_blocks(map);
    return ret;
}

/*
 * Open-Channel maps one physical sector per scatter entry. Check every
 * translation before moving any data, then lock one sector at a time.
 * Bit i of fill_mask selects a predefined read value for sector i.
 * These sectors need no backend access. Only OC 2.0 uses the mask.
 */
int backend_rw_vector(SsdDramBackend *b, QEMUSGList *qsg,
                      const uint64_t *offsets, bool is_write,
                      uint64_t fill_mask, uint8_t fill_byte)
{
    FemuCtrl *n = container_of(qsg->dev, FemuCtrl, parent_obj.qdev);
    FemuDmaSpan local[8];
    FemuDmaList list = { .v = local, .cap = ARRAY_SIZE(local) };
    uint8_t *base = b->logical_space;
    bool hold = is_write && qatomic_read(&n->test_copy_hold);
    const FemuDmaSpan *next;
    int ret;

    for (int i = 0; i < qsg->nsg; i++) {
        if (!backend_covers(b, offsets[i], qsg->sg[i].len)) {
            qemu_sglist_destroy(qsg);
            return -ERANGE;
        }
    }
    RCU_READ_LOCK_GUARD();
    ret = femu_dma_map_blocks(n, qsg, !is_write, &list);
    if (ret && (is_write || !list.nr)) {
        goto out;
    }
    next = list.v;
    for (int i = 0; i < qsg->nsg && next < list.v + list.nr; i++) {
        uint64_t off = offsets[i];
        uint64_t len = qsg->sg[i].len;

        if (is_write) {
            backend_lock_range(b, off, len);
            backend_copy_spans(n, &next, base + off, len, &hold);
            backend_unlock_range(b, off, len);
        } else {
            const FemuDmaSpan *first = next;
            uint64_t left = len;

            /* A sector may cross several guest RAM sections. */
            while (left) {
                left -= next++->len;
            }
            if (fill_mask & 1) {
                femu_dma_store_blocks(n, first, next - first, NULL, fill_byte);
            } else {
                backend_lock_range(b, off, len);
                femu_dma_store_blocks(n, first, next - first, base + off, 0);
                backend_unlock_range(b, off, len);
            }
            fill_mask >>= 1;
        }
    }
out:
    femu_dma_list_release(&list);
    qemu_sglist_destroy(qsg);
    return ret;
}
