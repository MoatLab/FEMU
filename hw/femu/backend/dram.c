#include "qemu/osdep.h"
#include <sys/syscall.h>
#ifdef CONFIG_LINUX
#include <linux/falloc.h>
#endif
#include "../dma.h"
#include "qemu/memalign.h"
#include "qapi/error.h"
#include "migration/vmstate.h"
#include "system/hostmem.h"
#include "system/ramblock.h"

void *femu_mmap_anon(size_t bytes, bool noreserve)
{
    int flags = MAP_PRIVATE | MAP_ANONYMOUS | (noreserve ? MAP_NORESERVE : 0);
    void *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE, flags, -1, 0);

#if defined(CONFIG_LINUX) && UINTPTR_MAX == UINT64_MAX
    /*
     * On 64-bit Linux with 5-level paging (LA57), unhinted mmap(NULL, ...)
     * stays below the 47-bit DEFAULT_MAP_WINDOW (128 TiB), which under PIE
     * ASLR can lack a contiguous 100 TiB window. An unpinned hint above
     * 128 TiB lets the VMA allocator place large sparse mappings in 57-bit
     * virtual space.
     */
    if (p == MAP_FAILED && noreserve && bytes >= (1ULL << 40)) {
        p = mmap((void *)(1ULL << 48), bytes, PROT_READ | PROT_WRITE, flags,
                 -1, 0);
    }
#endif
    return p;
}

unsigned long *nvme_bitmap_try_new(uint64_t nbits)
{
    uint64_t nelem = BITS_TO_LONGS(nbits);
    size_t bytes;
    void *p;

    if (nelem > SIZE_MAX / sizeof(unsigned long)) {
        return NULL;
    }
    bytes = (size_t)nelem * sizeof(unsigned long);
    if (bytes < FEMU_LAZY_BM_MIN) {
        return g_try_new0(unsigned long, nelem);
    }
    p = femu_mmap_anon(bytes, true);
    return p == MAP_FAILED ? NULL : p;
}

void nvme_bitmap_free(unsigned long *bm, uint64_t nbits)
{
    size_t bytes = (size_t)BITS_TO_LONGS(nbits) * sizeof(unsigned long);

    if (!bm) {
        return;
    }
    if (bytes < FEMU_LAZY_BM_MIN) {
        g_free(bm);
        return;
    }
    munmap(bm, bytes);
}

void nvme_bitmap_zero(unsigned long *bm, uint64_t nbits)
{
    size_t bytes = (size_t)BITS_TO_LONGS(nbits) * sizeof(unsigned long);

    if (!bm || !nbits) {
        return;
    }
    if (bytes < FEMU_LAZY_BM_MIN) {
        bitmap_zero(bm, (long)nbits);
        return;
    }
#ifdef CONFIG_LINUX
    if (madvise(bm, bytes, MADV_DONTNEED) == 0) {
        return;
    }
#endif
    memset(bm, 0, bytes);
}

/* Dedicated mappings only. Never change the policy of adjacent allocations. */
bool backend_bind_node(void *p, size_t len, int node)
{
#if defined(CONFIG_LINUX) && defined(SYS_mbind)
    g_autofree unsigned long *mask = bitmap_new(node + 2);

    set_bit(node, mask);
    return syscall(SYS_mbind, p, len, 2 /* MPOL_BIND */, mask,
                   (unsigned long)node + 2, 0) == 0;
#else
    (void)p;
    (void)len;
    (void)node;
    return false;
#endif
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
#if defined(CONFIG_LINUX) && defined(SYS_mbind)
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

    long pgsz = sysconf(_SC_PAGESIZE);
    uintptr_t start = (uintptr_t)addr & ~((uintptr_t)pgsz - 1);
    uintptr_t end = ((uintptr_t)addr + len + pgsz - 1) & ~((uintptr_t)pgsz - 1);
    if (syscall(SYS_mbind, (void *)start, end - start, mode, &nodemask,
                sizeof(nodemask) * 8, 0x2 /* MPOL_MF_MOVE */)) {
        femu_err("backend: mbind(FEMU_MBE_INTERLEAVE=%s) failed: %s\n",
                 il, strerror(errno));
    } else {
        femu_log("backend: %ld MB bound via FEMU_MBE_INTERLEAVE=%s\n",
                 (long)(len >> 20), il);
    }
#else
    (void)addr;
    (void)len;
#endif
}

#ifdef MAP_HUGETLB
static void *mbe_map_hugetlb(size_t len)
{
    int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB;
    void *hp;

#if defined(CONFIG_LINUX) && defined(SYS_mbind) && defined(MADV_POPULATE_WRITE)
    const char *il = getenv("FEMU_MBE_INTERLEAVE");

    /*
     * MAP_POPULATE faults pages before mbind. MPOL_MF_MOVE can leave
     * them all on one allowed node for interleaving. Set the policy
     * first and prefault explicitly to keep faults out of guest I/O.
     */
    if (il && (!strcmp(il, "on") || !strcmp(il, "0") || !strcmp(il, "1"))) {
        hp = mmap(NULL, len, PROT_READ | PROT_WRITE, flags, -1, 0);
        if (hp == MAP_FAILED) {
            return MAP_FAILED;
        }
        mbe_numa_bind(hp, len);
        if (!madvise(hp, len, MADV_POPULATE_WRITE)) {
            return hp;
        }
        /* Older kernels may lack MADV_POPULATE_WRITE. */
        munmap(hp, len);
    }
#endif
    hp = mmap(NULL, len, PROT_READ | PROT_WRITE, flags | MAP_POPULATE, -1, 0);
    if (hp != MAP_FAILED) {
        mbe_numa_bind(hp, len);
    }
    return hp;
}
#endif

static bool backend_init_populated(SsdDramBackend *b, bool prefilled)
{
    uint64_t l1_bits;

    if (b->size <= 0) {
        return true;
    }
    b->pop_chunks = DIV_ROUND_UP((uint64_t)b->size, FEMU_POP_CHUNK);
    l1_bits = BITS_TO_LONGS(b->pop_chunks);
    b->populated = nvme_bitmap_try_new(b->pop_chunks);
    b->pop_l1 = nvme_bitmap_try_new(l1_bits);
    if (!b->populated || !b->pop_l1) {
        nvme_bitmap_free(b->populated, b->pop_chunks);
        nvme_bitmap_free(b->pop_l1, l1_bits);
        b->populated = NULL;
        b->pop_l1 = NULL;
        b->pop_chunks = 0;
        return false;
    }
    if (prefilled) {
        bitmap_fill(b->populated, (long)b->pop_chunks);
        bitmap_fill(b->pop_l1, (long)l1_bits);
    }
    return true;
}

/*
 * Returns -1, with *mbe NULL, when the host cannot give the backend its
 * memory, so realize can refuse the device instead of aborting QEMU.
 */
int init_dram_backend(SsdDramBackend **mbe, int64_t nbytes, int node,
                      bool reserve, Error **errp)
{
    SsdDramBackend *b = g_malloc0(sizeof(SsdDramBackend));

    b->fd = -1;
    b->size = nbytes;
    b->trim_granule = qemu_real_host_page_size();
    if (!reserve || node >= 0) {
        b->logical_space = femu_mmap_anon((size_t)nbytes, !reserve);
        if (b->logical_space == MAP_FAILED ||
            (node >= 0 && !backend_bind_node(b->logical_space, nbytes,
                                             node))) {
            if (node >= 0) {
                error_setg_errno(errp, errno, "cannot map backend on node %d",
                                 node);
            } else {
                error_setg_errno(errp, errno, "femu: cannot map %" PRId64
                                 " MiB sparse memory backend", nbytes / MiB);
            }
            if (b->logical_space != MAP_FAILED) {
                munmap(b->logical_space, nbytes);
            }
            g_free(b);
            *mbe = NULL;
            return -1;
        }
        b->mapped = true;
        b->mode = FEMU_STORE_ANON_MAPPED;
        b->noreserve = !reserve;
        b->zero_trim_ok = true;
    } else {
        /*
         * Prefer explicit 2 MiB hugetlb backing when the host pool allows
         * (deterministic 2 MiB TLB entries for hot-path copies), falling back
         * to anonymous heap + MADV_HUGEPAGE (THP).
         */
#ifdef MAP_HUGETLB
        if (nbytes >= (2 * MiB)) {
            int64_t hlen = QEMU_ALIGN_UP(nbytes, 2 * MiB);
            void *hp = mbe_map_hugetlb(hlen);

            if (hp != MAP_FAILED) {
                b->logical_space = hp;
                b->map_len = hlen;
                b->is_hugetlb = true;
                b->mapped = true;
                b->mode = FEMU_STORE_ANON_MAPPED;
                b->trim_granule = 2 * MiB;
            }
        }
#endif
        if (!b->logical_space) {
            b->logical_space = g_try_malloc0(nbytes);
            b->mode = FEMU_STORE_HEAP;
#ifdef MADV_HUGEPAGE
            if (b->logical_space) {
                madvise(b->logical_space, nbytes, MADV_HUGEPAGE);
            }
#endif
        }
    }
    if (!b->logical_space || !backend_init_populated(b, false)) {
        error_setg(errp, "femu: cannot allocate the %" PRId64 " MiB "
                   "memory backend; lower devsz_mb", nbytes / MiB);
        if (b->logical_space) {
            if (b->is_hugetlb) {
                munmap(b->logical_space, b->map_len);
            } else if (b->mapped) {
                munmap(b->logical_space, nbytes);
            } else {
                g_free(b->logical_space);
            }
        }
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
     * Pinning keeps page faults out of the emulated latency, but a
     * demand-paged reserve=off backend must stay unpinned so untouched
     * virtual capacity faults zero physical RAM. Explicit hugetlb pages
     * are already pinned by the kernel.
     */
    if (reserve && !b->is_hugetlb) {
        if (mlock(b->logical_space, nbytes) == -1) {
            femu_err("cannot pin the %" PRId64 " MiB memory backend (%s); "
                     "latencies may jitter until RLIMIT_MEMLOCK allows it\n",
                     nbytes / MiB, strerror(errno));
        } else {
            b->pinned = true;
            b->zero_trim_ok = false;
        }
    }

    backend_init_range_locks(b);

    return 0;
}

int init_dram_backend_memdev(SsdDramBackend **mbe,
                             struct HostMemoryBackend *hostmem,
                             int64_t nbytes, Error **errp)
{
    MemoryRegion *mr;
    RAMBlock *rb;
    SsdDramBackend *b;
    uint64_t mr_size;
    bool shared;
    bool named_file;
    int fd;

    *mbe = NULL;
    if (!hostmem) {
        error_setg(errp, "femu: missing memdev backend");
        return -1;
    }
    if (host_memory_backend_is_mapped(hostmem)) {
        g_autofree char *name = host_memory_backend_get_name(hostmem);

        error_setg(errp, "femu: memdev '%s' is already in use", name);
        return -1;
    }
    mr = host_memory_backend_get_memory(hostmem);
    rb = mr ? mr->ram_block : NULL;
    if (!mr || !rb || !memory_region_get_ram_ptr(mr)) {
        error_setg(errp, "femu: memdev does not provide direct host RAM");
        return -1;
    }
    mr_size = memory_region_size(mr);
    if (mr_size < (uint64_t)nbytes) {
        g_autofree char *name = host_memory_backend_get_name(hostmem);

        error_setg(errp, "femu: memdev '%s' has %" PRIu64 " bytes, need at "
                   "least %" PRId64 " bytes", name, mr_size, nbytes);
        return -1;
    }

    shared = qemu_ram_is_shared(rb);
    fd = qemu_ram_get_fd(rb);
    named_file = qemu_ram_is_named_file(rb);

    b = g_malloc0(sizeof(*b));
    b->fd = -1;
    b->logical_space = memory_region_get_ram_ptr(mr);
    b->size = nbytes;
    b->mode = shared ? FEMU_STORE_HOST_SYNC : FEMU_STORE_MEMDEV_RAM;
    b->noreserve = qemu_ram_is_noreserve(rb);
    /*
     * MADV_DONTNEED repopulates deterministic zeros only on private anonymous
     * mappings. File-backed private mappings revert to the underlying file,
     * and shared mappings keep file/memfd page cache intact.
     */
    b->zero_trim_ok = (!shared && fd < 0);
    b->trim_granule = MAX((size_t)qemu_real_host_page_size(),
                          qemu_ram_pagesize(rb));
    if (!backend_init_populated(b, named_file)) {
        error_setg(errp, "femu: cannot allocate memdev population bitmap");
        g_free(b);
        return -1;
    }
    object_ref(OBJECT(hostmem));
    host_memory_backend_set_mapped(hostmem, true);
    b->hostmem = hostmem;
    backend_init_range_locks(b);
    *mbe = b;
    return 0;
}

int init_dram_backend_migratable(SsdDramBackend **mbe, Object *owner,
                                 int64_t nbytes, bool reserve, Error **errp)
{
    SsdDramBackend *b = g_malloc0(sizeof(*b));
    MemoryRegion *mr = g_new0(MemoryRegion, 1);

    b->fd = -1;
    *mbe = NULL;
    if (!memory_region_init_ram_flags_nomigrate(mr, owner, "femu.backend",
                                                nbytes,
                                                reserve ? 0 : RAM_NORESERVE,
                                                errp)) {
        g_free(mr);
        g_free(b);
        return -1;
    }
    /* Preserve the device-scoped RAMBlock ID used by memory_region_init_ram. */
    vmstate_register_ram(mr, DEVICE(owner));
    b->mig_mr = mr;
    b->logical_space = memory_region_get_ram_ptr(mr);
    b->size = nbytes;
    b->mode = FEMU_STORE_MEMDEV_RAM;
    b->trim_granule = qemu_real_host_page_size();
    b->zero_trim_ok = false;
    /*
     * Mark all chunks populated so destination reads after RAM migration
     * always observe the migrated RAMBlock contents.
     */
    if (!backend_init_populated(b, true)) {
        error_setg(errp, "femu: cannot allocate migratable population bitmap");
        object_unparent(OBJECT(mr));
        g_free(mr);
        g_free(b);
        return -1;
    }
    backend_init_range_locks(b);
    *mbe = b;
    return 0;
}

int init_dram_backend_sparse_file(SsdDramBackend **mbe, const char *path,
                                  int64_t nbytes, Error **errp)
{
    SsdDramBackend *b;
    int fd;

    *mbe = NULL;
    if (!path || !*path) {
        error_setg(errp, "femu: backend_mode=sparse-file requires backend_file");
        return -1;
    }
    fd = open(path, O_RDWR | O_CREAT, 0644);
    if (fd < 0) {
        error_setg_errno(errp, errno, "femu: cannot open backend_file '%s'",
                         path);
        return -1;
    }
    if (ftruncate(fd, (off_t)nbytes) < 0) {
        error_setg_errno(errp, errno, "femu: cannot size backend_file '%s' "
                         "to %" PRId64 " bytes", path, nbytes);
        close(fd);
        return -1;
    }
    b = g_malloc0(sizeof(*b));
    b->fd = fd;
    b->fd_owned = true;
    b->size = nbytes;
    b->mode = FEMU_STORE_SPARSE_FILE;
    b->trim_granule = qemu_real_host_page_size();
    b->zero_trim_ok = true;
    backend_init_range_locks(b);
    *mbe = b;
    return 0;
}

int init_dram_backend_metaonly(SsdDramBackend **mbe, int64_t nbytes,
                               Error **errp)
{
    SsdDramBackend *b = g_malloc0(sizeof(*b));

    (void)errp;
    b->fd = -1;
    b->size = nbytes;
    b->mode = FEMU_STORE_METAONLY;
    b->trim_granule = qemu_real_host_page_size();
    b->zero_trim_ok = true;
    backend_init_range_locks(b);
    *mbe = b;
    return 0;
}

/* A backend another device lends takes its locks from the borrower. */
void backend_init_range_locks(SsdDramBackend *b)
{
    size_t bytes = sizeof(FemuRangeLock) * BACKEND_RANGE_LOCKS;

    if (b->range_locks) {
        return;
    }
    b->range_locks = qemu_memalign(64, bytes);
    memset(b->range_locks, 0, bytes);
    for (int i = 0; i < BACKEND_RANGE_LOCKS; i++) {
        qemu_mutex_init(&b->range_locks[i].lock);
    }
}

void backend_init_readers(SsdDramBackend *b, unsigned count)
{
    size_t bytes = sizeof(*b->readers) * count;
    size_t total = bytes + sizeof(*b->writing) * BACKEND_RANGE_LOCKS;

    /*
     * Keep the flags read by every poller together, off the mutex lines.
     * The aligned reader slots leave the flags on their own cache lines.
     */
    b->readers = qemu_memalign(64, total);
    memset(b->readers, 0, total);
    b->writing = (bool *)(b->readers + count);
    b->nr_readers = count;
}

void backend_free_range_locks(SsdDramBackend *b)
{
    if (!b || !b->range_locks) {
        return;
    }
    for (int i = 0; i < BACKEND_RANGE_LOCKS; i++) {
        qemu_mutex_destroy(&b->range_locks[i].lock);
    }
    if (b->readers) {
        qemu_vfree(b->readers);
        b->readers = NULL;
        b->writing = NULL;
        b->nr_readers = 0;
    }
    qemu_vfree(b->range_locks);
    b->range_locks = NULL;
}

void free_dram_backend(SsdDramBackend *b)
{
    if (!b) {
        return;
    }
    if (b->mig_mr) {
        object_unparent(OBJECT(b->mig_mr));
        g_free(b->mig_mr);
        b->mig_mr = NULL;
        b->logical_space = NULL;
    } else if (b->hostmem) {
        host_memory_backend_set_mapped(b->hostmem, false);
        object_unref(OBJECT(b->hostmem));
        b->hostmem = NULL;
        b->logical_space = NULL;
    } else if (b->logical_space) {
        if (b->pinned) {
            munlock(b->logical_space, b->size);
        }
        if (b->is_hugetlb) {
            munmap(b->logical_space, b->map_len);
        } else if (b->mapped) {
            munmap(b->logical_space, b->size);
        } else {
            g_free(b->logical_space);
        }
    }
    if (b->fd_owned && b->fd >= 0) {
        close(b->fd);
        b->fd = -1;
        b->fd_owned = false;
    }
    backend_free_range_locks(b);
    if (b->populated) {
        nvme_bitmap_free(b->pop_l1, BITS_TO_LONGS(b->pop_chunks));
        nvme_bitmap_free(b->populated, b->pop_chunks);
    }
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

void backend_mark_ckpt_dirty(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    uint64_t end;

    if (!b || !len || off >= (uint64_t)b->size) {
        return;
    }
    if (unlikely(b->dirty)) {
        end = off + MIN(len, (uint64_t)b->size - off);
        for (uint64_t i = off / FEMU_DIRTY_UNIT;
             i <= (end - 1) / FEMU_DIRTY_UNIT; i++) {
            qatomic_set(&b->dirty[i], 1);
        }
    }
}

void backend_mark_mig_dirty(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    uint64_t end;

    if (!b || !b->mig_mr || !len || off >= (uint64_t)b->size) {
        return;
    }
    end = off + MIN(len, (uint64_t)b->size - off);
    memory_region_set_dirty(b->mig_mr, off, end - off);
}

void backend_mark_dirty_slow(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    uint64_t end;

    if (!b || !len || off >= (uint64_t)b->size) {
        return;
    }
    end = off + MIN(len, (uint64_t)b->size - off);
    backend_mark_ckpt_dirty(b, off, len);
    if (b->populated) {
        uint64_t c0 = off >> FEMU_POP_SHIFT;
        uint64_t c1 = (end - 1) >> FEMU_POP_SHIFT;

        if (c0 == c1 &&
            (qatomic_read(&b->populated[BIT_WORD(c0)]) & BIT_MASK(c0))) {
            return;
        }
        bitmap_set_atomic(b->populated, c0, c1 - c0 + 1);
        if (b->pop_l1) {
            uint64_t w0 = c0 / BITS_PER_LONG;
            uint64_t w1 = c1 / BITS_PER_LONG;

            bitmap_set_atomic(b->pop_l1, w0, w1 - w0 + 1);
        }
    }
}

bool backend_chunk_populated(const SsdDramBackend *b, uint64_t off,
                             uint64_t len)
{
    uint64_t end;
    uint64_t c0;
    uint64_t c1;

    if (!b || !len || off >= (uint64_t)b->size) {
        return false;
    }
    if (!b->populated) {
        return true;
    }
    end = off + MIN(len, (uint64_t)b->size - off);
    c0 = off >> FEMU_POP_SHIFT;
    c1 = (end - 1) >> FEMU_POP_SHIFT;
    return find_next_bit(b->populated, c1 + 1, c0) <= c1;
}

static void backend_clear_populated_aligned(SsdDramBackend *b, uint64_t p0,
                                            uint64_t p1)
{
    uint64_t c0;
    uint64_t c1;

    if (!b || !b->populated || p0 >= p1) {
        return;
    }
    c0 = ROUND_UP(p0, FEMU_POP_CHUNK) >> FEMU_POP_SHIFT;
    c1 = p1 >> FEMU_POP_SHIFT;
    if (c0 >= c1) {
        return;
    }
    bitmap_test_and_clear_atomic(b->populated, c0, c1 - c0);
    if (b->pop_l1) {
        uint64_t w0 = c0 / BITS_PER_LONG;
        uint64_t w1 = (c1 - 1) / BITS_PER_LONG;

        for (uint64_t w = w0; w <= w1; w++) {
            if (!qatomic_read(&b->populated[w])) {
                clear_bit_atomic(w, b->pop_l1);
                /* Pair with writer's L2 set + L1 set so L1 is never stale. */
                smp_mb();
                if (qatomic_read(&b->populated[w])) {
                    set_bit_atomic(w, b->pop_l1);
                }
            }
        }
    }
}

static int backend_file_rw(int fd, uint64_t off, uint8_t *buf, uint64_t len,
                           bool is_write)
{
    uint64_t done = 0;

    while (done < len) {
        ssize_t n;

        if (is_write) {
            n = pwrite(fd, buf + done, (size_t)(len - done),
                       (off_t)(off + done));
        } else {
            n = pread(fd, buf + done, (size_t)(len - done),
                      (off_t)(off + done));
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            if (!is_write) {
                memset(buf + done, 0, (size_t)(len - done));
                return 0;
            }
            return -EIO;
        }
        done += (uint64_t)n;
    }
    return 0;
}

void backend_zero_range(SsdDramBackend *b, uint64_t off, uint64_t len,
                        bool trim_discard)
{
    uint64_t end;
    uint8_t *base;

    if (!b || !len || off >= (uint64_t)b->size) {
        return;
    }
    len = MIN(len, (uint64_t)b->size - off);
    if (b->mode == FEMU_STORE_METAONLY) {
        return;
    }
    if (b->mode == FEMU_STORE_SPARSE_FILE && b->fd >= 0) {
#if defined(CONFIG_LINUX) && defined(FALLOC_FL_PUNCH_HOLE)
        if (trim_discard &&
            fallocate(b->fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                      (off_t)off, (off_t)len) == 0) {
            return;
        }
#endif
        {
            uint8_t zeros[4096] = { 0 };
            uint64_t cur = 0;

            while (cur < len) {
                uint64_t chunk = MIN((uint64_t)sizeof(zeros), len - cur);

                if (backend_file_rw(b->fd, off + cur, zeros, chunk, true)) {
                    break;
                }
                cur += chunk;
            }
        }
        return;
    }
    if (!b->logical_space) {
        return;
    }
    end = off + len;
    base = (uint8_t *)b->logical_space;

#ifdef CONFIG_LINUX
    if (trim_discard && b->zero_trim_ok) {
        uint64_t gran = b->trim_granule ? b->trim_granule :
                        (uint64_t)qemu_real_host_page_size();
        uint64_t p0 = ROUND_UP(off, gran);
        uint64_t p1 = ROUND_DOWN(end, gran);

        if (p0 < p1) {
            if (p0 > off &&
                (!b->noreserve || backend_chunk_populated(b, off, p0 - off))) {
                memset(base + off, 0, p0 - off);
            }
            if (madvise(base + p0, p1 - p0, MADV_DONTNEED) < 0) {
                memset(base + p0, 0, p1 - p0);
            } else {
                backend_clear_populated_aligned(b, p0, p1);
            }
            if (end > p1 &&
                (!b->noreserve || backend_chunk_populated(b, p1, end - p1))) {
                memset(base + p1, 0, end - p1);
            }
            return;
        }
        if (b->noreserve && !backend_chunk_populated(b, off, len)) {
            return;
        }
    }
#endif
    memset(base + off, 0, len);
    if (b->mig_mr) {
        memory_region_set_dirty(b->mig_mr, off, len);
    }
}

void backend_sync_range(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    MemoryRegion *mr;

    if (!b || !len || off >= (uint64_t)b->size) {
        return;
    }
    if (b->mode == FEMU_STORE_SPARSE_FILE && b->fd >= 0) {
        (void)fdatasync(b->fd);
        return;
    }
    if (!b->hostmem || b->mode != FEMU_STORE_HOST_SYNC) {
        return;
    }
    mr = host_memory_backend_get_memory(b->hostmem);
    if (mr && mr->ram_block) {
        len = MIN(len, (uint64_t)b->size - off);
        qemu_ram_msync(mr->ram_block, off, len);
    }
}

/*
 * Two unrelated 4 KiB pages can hash to the same lock. A short copy
 * often finishes before parking and waking the waiter would. Count the
 * collision once, then fall back to the blocking mutex for long holds.
 */
static void backend_lock_contended(SsdDramBackend *b, QemuMutex *lock,
                                   uint64_t len)
{
    qatomic_inc(&b->range_waits);
    if (len <= (1ULL << BACKEND_RANGE_SHIFT)) {
        for (int retry = 0; retry < 6; retry++) {
            for (int pause = 0; pause < 8; pause++) {
                cpu_relax();
            }
            if (!qemu_mutex_trylock(lock)) {
                return;
            }
        }
    }
    qemu_mutex_lock(lock);
}

/*
 * The writer already owns the stripe mutexes, in index order. Close
 * those stripes to new readers, then wait only for overlapping copies.
 * Pair the barrier with the poller's publication before checking writing.
 * A reader never takes another lock while its slot is published.
 */
static void backend_wait_readers(SsdDramBackend *b, int run[2][2], int nr)
{
    for (int r = 0; r < nr; r++) {
        for (int i = run[r][0]; i <= run[r][1]; i++) {
            qatomic_set(&b->writing[i], true);
        }
    }
    smp_mb(); /* publish the closed stripes before scanning readers */
    for (unsigned i = 0; i < b->nr_readers; i++) {
        for (unsigned retry = 0; ; retry++) {
            unsigned token = qatomic_load_acquire(&b->readers[i].stripe);
            int stripe = (int)token - 1;

            if (!token || ((stripe < run[0][0] || stripe > run[0][1]) &&
                           (nr == 1 || stripe < run[1][0] ||
                            stripe > run[1][1]))) {
                break;
            }
            if (!retry) {
                qatomic_inc(&b->range_waits);
            }
            if (retry < 64) {
                cpu_relax();
            } else {
                g_usleep(1);
            }
        }
    }
}

/*
 * Make an access to [off, off + len) of the backing store atomic with
 * respect to every other access that takes the locks of its range.
 */
static void lock_range(SsdDramBackend *b, uint64_t off, uint64_t len,
                       bool write)
{
    int run[2][2];
    int nr, r, i;

    if (!b || !b->range_locks || !len) {
        return;
    }
    nr = backend_range_runs(off, len, run);
    for (r = 0; r < nr; r++) {
        for (i = run[r][0]; i <= run[r][1]; i++) {
            if (qemu_mutex_trylock(&b->range_locks[i].lock)) {
                backend_lock_contended(b, &b->range_locks[i].lock, len);
            }
        }
    }
    if (write && b->readers) {
        backend_wait_readers(b, run, nr);
    }
}

/* Conservatively include mixed read/modify/write and rollback paths. */
void backend_lock_range(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    lock_range(b, off, len, true);
    if (b) {
        backend_mark_dirty(b, off, len);
    }
}

void backend_lock_range_ro(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    lock_range(b, off, len, false);
}

void backend_lock_zero_range(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    lock_range(b, off, len, true);
    if (b) {
        backend_mark_ckpt_dirty(b, off, len);
    }
}

static void unlock_range(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    int run[2][2];
    int nr, r, i;

    if (!b || !b->range_locks || !len) {
        return;
    }
    nr = backend_range_runs(off, len, run);
    for (r = 0; r < nr; r++) {
        for (i = run[r][0]; i <= run[r][1]; i++) {
            if (b->readers && qatomic_read(&b->writing[i])) {
                qatomic_store_release(&b->writing[i], false);
            }
            qemu_mutex_unlock(&b->range_locks[i].lock);
        }
    }
}

void backend_unlock_range(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    /* Publish migration dirtiness AFTER the mutation, before unlocking. */
    backend_mark_mig_dirty(b, off, len);
    unlock_range(b, off, len);
}

void backend_unlock_range_ro(SsdDramBackend *b, uint64_t off, uint64_t len)
{
    unlock_range(b, off, len);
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

int backend_rw_raw(SsdDramBackend *b, uint64_t off, uint8_t *h0, uint64_t len0,
                   uint8_t *h1, uint64_t rem, bool is_write, bool need_lock)
{
    uint64_t total = len0 + rem;
    uint8_t *base = b->logical_space;

    if (!backend_covers(b, off, total)) {
        return -ERANGE;
    }
    if (unlikely(!base)) {
        if (b->mode == FEMU_STORE_METAONLY) {
            if (!is_write) {
                memset(h0, 0, len0);
                if (rem) {
                    memset(h1, 0, rem);
                }
            }
            return 0;
        }
        if (b->mode == FEMU_STORE_SPARSE_FILE && b->fd >= 0) {
            int rc;

            if (need_lock) {
                lock_range(b, off, total, is_write);
            }
            rc = backend_file_rw(b->fd, off, h0, len0, is_write);
            if (!rc && rem) {
                rc = backend_file_rw(b->fd, off + len0, h1, rem, is_write);
            }
            if (need_lock) {
                unlock_range(b, off, total);
            }
            return rc;
        }
        return -EIO;
    }
    if (need_lock) {
        lock_range(b, off, total, is_write);
    }
    if (is_write) {
        backend_mark_dirty(b, off, total);
        memcpy(base + off, h0, len0);
        if (rem) {
            memcpy(base + off + len0, h1, rem);
        }
    } else {
        memcpy(h0, base + off, len0);
        if (rem) {
            memcpy(h1, base + off + len0, rem);
        }
    }
    if (need_lock) {
        unlock_range(b, off, total);
    }
    return 0;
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
        lock_range(b, off, sg->size, req->is_write);
        if (unlikely(!base)) {
            if (b->mode == FEMU_STORE_METAONLY) {
                if (req->is_write) {
                    nvme_mark_written(req->ns, req->slba, req->nlb);
                } else {
                    femu_dma_store_blocks(n, list.v, list.nr, NULL, 0);
                }
            } else if (b->mode == FEMU_STORE_SPARSE_FILE && b->fd >= 0) {
                uint64_t cur_off = off;

                for (size_t si = 0; si < list.nr; si++) {
                    const FemuDmaSpan *s = &list.v[si];
                    uint8_t *ptr = s->mr ?
                        qemu_map_ram_ptr(s->mr->ram_block, s->xlat) :
                        (uint8_t *)n->cmbuf + s->xlat;
                    int frc = backend_file_rw(b->fd, cur_off, ptr, s->len,
                                              req->is_write);

                    if (frc) {
                        ret = frc;
                        break;
                    }
                    if (!req->is_write && s->mr) {
                        memory_region_set_dirty(s->mr, s->xlat, s->len);
                    }
                    cur_off += s->len;
                }
                if (!ret && req->is_write) {
                    nvme_mark_written(req->ns, req->slba, req->nlb);
                }
            } else {
                ret = -EIO;
            }
        } else if (req->is_write) {
            const FemuDmaSpan *next = list.v;
            bool hold = qatomic_read(&n->test_copy_hold);

            backend_mark_dirty(b, off, sg->size);
            backend_copy_spans(n, &next, base + off, sg->size, &hold);
            backend_mark_mig_dirty(b, off, sg->size);
            nvme_mark_written(req->ns, req->slba, req->nlb);
        } else {
            femu_dma_store_blocks(n, list.v, list.nr, base + off, 0);
        }
        unlock_range(b, off, sg->size);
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
            lock_range(b, off, len, true);
            backend_mark_dirty(b, off, len);
            backend_copy_spans(n, &next, base + off, len, &hold);
            backend_mark_mig_dirty(b, off, len);
            unlock_range(b, off, len);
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
                lock_range(b, off, len, false);
                femu_dma_store_blocks(n, first, next - first, base + off, 0);
                unlock_range(b, off, len);
            }
            fill_mask >>= 1;
        }
    }
out:
    femu_dma_list_release(&list);
    qemu_sglist_destroy(qsg);
    return ret;
}
