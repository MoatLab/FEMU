#ifndef __FEMU_MEM_BACKEND
#define __FEMU_MEM_BACKEND

#include <stddef.h>
#include <stdint.h>

struct HostMemoryBackend;
struct MemoryRegion;

/*
 * Pollers copy data in parallel, so an access holds the locks of the 4 KiB
 * granules it touches. Granules share BACKEND_RANGE_LOCKS locks, granule g
 * taking lock g % BACKEND_RANGE_LOCKS.
 */
#define BACKEND_RANGE_SHIFT     12
#define BACKEND_RANGE_LOCKS     1024

/*
 * Coarse 256 KiB population tracking for sparse backing stores. One L2 bit
 * covers 256 KiB; one L1 bit summarizes 64 L2 bits (16 MiB).
 */
#define FEMU_POP_SHIFT          18
#define FEMU_POP_CHUNK          (1ULL << FEMU_POP_SHIFT)
#define FEMU_LAZY_BM_MIN        (1024 * 1024)

typedef enum FemuStoreMode {
    FEMU_STORE_HEAP = 0,        /* g_try_malloc0 + best-effort mlock */
    FEMU_STORE_ANON_MAPPED = 1, /* anonymous private mmap */
    FEMU_STORE_MEMDEV_RAM = 2,  /* private QEMU HostMemoryBackend */
    FEMU_STORE_HOST_SYNC = 3,   /* MAP_SHARED QEMU HostMemoryBackend */
    FEMU_STORE_SPARSE_FILE = 4, /* host sparse file via pread/pwrite/fallocate */
    FEMU_STORE_METAONLY = 5,    /* zero payload RAM (FTL/NAND timing only) */
} FemuStoreMode;

/* Cacheline-isolated striped backend range lock. */
typedef struct FemuRangeLock {
    QemuMutex lock;
} QEMU_ALIGNED(64) FemuRangeLock;

/* Single writer per slot. Zero means idle, otherwise stripe index + 1. */
typedef struct FemuRangeReader {
    unsigned stripe;
} QEMU_ALIGNED(64) FemuRangeReader;

/* DRAM or HostMemoryBackend SSD logical byte store */
typedef struct SsdDramBackend {
    void    *logical_space;
    int      fd;            /* host file fd for FEMU_STORE_SPARSE_FILE, else -1 */
    bool     fd_owned;
    uint8_t *dirty;         /* one byte per 64 KiB of backend data */
    unsigned long *populated; /* one bit per 256 KiB touched by writes */
    unsigned long *pop_l1;    /* one bit per 64 populated chunks (16 MiB) */
    uint64_t pop_chunks;
    struct stat checkpoint; /* last successful synchronous save */
    int64_t size;           /* in bytes */
    int64_t map_len;        /* hugetlb mapping length (2 MiB rounded) */
    size_t  trim_granule;   /* page size for MADV_DONTNEED discard */
    FemuStoreMode mode;
    bool    mapped;
    bool    is_hugetlb;     /* explicit MAP_HUGETLB backing */
    bool    pinned;         /* mlock() took the whole backend */
    bool    noreserve;      /* demand-paged without swap reservation */
    bool    zero_trim_ok;   /* MADV_DONTNEED reads back deterministic zeros */
    struct HostMemoryBackend *hostmem;
    struct MemoryRegion *mig_mr; /* QEMU migratable RAMBlock (migratable=on) */
    FemuRangeLock *range_locks; /* NULL: accesses take no lock */
    FemuRangeReader *readers;
    bool *writing;          /* per-stripe flags after the reader slots */
    unsigned nr_readers;
    uint64_t range_waits;   /* lock takes that found the lock held */
} SsdDramBackend;

typedef SsdDramBackend FemuStore;

void *femu_mmap_anon(size_t bytes, bool noreserve);
bool backend_bind_node(void *p, size_t len, int node);
int init_dram_backend(SsdDramBackend **mbe, int64_t nbytes, int node,
                      bool reserve, Error **errp);
int init_dram_backend_memdev(SsdDramBackend **mbe,
                             struct HostMemoryBackend *hostmem,
                             int64_t nbytes, Error **errp);
int init_dram_backend_migratable(SsdDramBackend **mbe, Object *owner,
                                 int64_t nbytes, bool reserve, Error **errp);
int init_dram_backend_sparse_file(SsdDramBackend **mbe, const char *path,
                                  int64_t nbytes, Error **errp);
int init_dram_backend_metaonly(SsdDramBackend **mbe, int64_t nbytes,
                               Error **errp);
void free_dram_backend(SsdDramBackend *b);

int backend_rw_vector(SsdDramBackend *b, QEMUSGList *qsg,
                      const uint64_t *offsets, bool is_write,
                      uint64_t fill_mask, uint8_t fill_byte);
int backend_rw_raw(SsdDramBackend *b, uint64_t off, uint8_t *h0, uint64_t len0,
                   uint8_t *h1, uint64_t rem, bool is_write, bool need_lock);

static inline bool backend_has_payload(const SsdDramBackend *b)
{
    return b && (b->logical_space || b->mode == FEMU_STORE_SPARSE_FILE);
}
void backend_init_readers(SsdDramBackend *b, unsigned count);
void backend_init_range_locks(SsdDramBackend *b);
void backend_free_range_locks(SsdDramBackend *b);
#define FEMU_DIRTY_UNIT 65536
void backend_mark_dirty_slow(SsdDramBackend *b, uint64_t off, uint64_t len);
static inline void backend_mark_dirty(SsdDramBackend *b, uint64_t off,
                                      uint64_t len)
{
    if (unlikely(!b || !len || off >= (uint64_t)b->size)) {
        return;
    }
    if (likely(!b->dirty && b->populated)) {
        uint64_t c0 = off >> FEMU_POP_SHIFT;
        uint64_t end = off + (len <= (uint64_t)b->size - off ?
                              len : (uint64_t)b->size - off);
        uint64_t c1 = (end - 1) >> FEMU_POP_SHIFT;

        if (likely(c0 == c1 &&
                   (qatomic_read(&b->populated[BIT_WORD(c0)]) &
                    BIT_MASK(c0)))) {
            return;
        }
    }
    if (unlikely(b->dirty || b->populated)) {
        backend_mark_dirty_slow(b, off, len);
    }
}
void backend_mark_mig_dirty(SsdDramBackend *b, uint64_t off, uint64_t len);
void backend_mark_ckpt_dirty(SsdDramBackend *b, uint64_t off, uint64_t len);
bool backend_chunk_populated(const SsdDramBackend *b, uint64_t off,
                             uint64_t len);
void backend_zero_range(SsdDramBackend *b, uint64_t off, uint64_t len,
                        bool trim_discard);
void backend_sync_range(SsdDramBackend *b, uint64_t off, uint64_t len);
void backend_lock_range(SsdDramBackend *b, uint64_t off, uint64_t len);
void backend_lock_range_ro(SsdDramBackend *b, uint64_t off, uint64_t len);
void backend_lock_zero_range(SsdDramBackend *b, uint64_t off, uint64_t len);
void backend_unlock_range(SsdDramBackend *b, uint64_t off, uint64_t len);
void backend_unlock_range_ro(SsdDramBackend *b, uint64_t off, uint64_t len);

unsigned long *nvme_bitmap_try_new(uint64_t nbits);
void nvme_bitmap_free(unsigned long *bm, uint64_t nbits);
void nvme_bitmap_zero(unsigned long *bm, uint64_t nbits);

#endif
