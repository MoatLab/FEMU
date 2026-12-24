/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Pluggable storage backends for femu-ai-bench:
 *   posix, io-uring, nvme-fdp, nvme-zns, nvme-kv, cxl-mmap (+ CCA), nvme-csd
 */

#define _GNU_SOURCE
#include "ai-bench.h"
#include "cca.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/io_uring.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Self-contained Linux NVMe passthrough ioctl ABI */
struct ai_nvme_passthru_cmd {
    uint8_t  opcode;
    uint8_t  flags;
    uint16_t rsvd1;
    uint32_t nsid;
    uint32_t cdw2;
    uint32_t cdw3;
    uint64_t metadata;
    uint64_t addr;
    uint32_t metadata_len;
    uint32_t data_len;
    uint32_t cdw10;
    uint32_t cdw11;
    uint32_t cdw12;
    uint32_t cdw13;
    uint32_t cdw14;
    uint32_t cdw15;
    uint32_t timeout_ms;
    uint32_t result;
};

struct ai_nvme_passthru_cmd64 {
    uint8_t  opcode;
    uint8_t  flags;
    uint16_t rsvd1;
    uint32_t nsid;
    uint32_t cdw2;
    uint32_t cdw3;
    uint64_t metadata;
    uint64_t addr;
    uint32_t metadata_len;
    uint32_t data_len;
    uint32_t cdw10;
    uint32_t cdw11;
    uint32_t cdw12;
    uint32_t cdw13;
    uint32_t cdw14;
    uint32_t cdw15;
    uint32_t timeout_ms;
    uint32_t rsvd2;
    uint64_t result;
};

typedef struct AiNvmeDsmRange {
    uint32_t cattr;
    uint32_t nlb;
    uint64_t slba;
} AiNvmeDsmRange;

#define AI_NVME_IOCTL_IO_CMD \
    _IOWR('N', 0x43, struct ai_nvme_passthru_cmd)
#define AI_NVME_IOCTL_IO64_CMD \
    _IOWR('N', 0x47, struct ai_nvme_passthru_cmd64)

enum {
    AI_NVME_OP_WRITE      = 0x01,
    AI_NVME_OP_READ       = 0x02,
    AI_NVME_OP_DSM        = 0x09,
    AI_NVME_OP_ZMGMT_SEND = 0x79,
    AI_NVME_OP_ZMGMT_RECV = 0x7a,
    AI_NVME_OP_ZAPPEND    = 0x7d,
    AI_NVME_KV_STORE      = 0x01,
    AI_NVME_KV_RETRIEVE   = 0x02,
    AI_NVME_KV_DELETE     = 0x10,
    AI_NVME_CSD_ALLOC_FDM = 0xb0,
    AI_NVME_CSD_DEALLOC   = 0xc0,
    AI_NVME_CSD_NVM2AFDM  = 0xd0,
    AI_NVME_CSD_READ_AFDM = 0xf2,
};

static int pwrite_full(int fd, const void *buf, size_t len, uint64_t off)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;

    while (done < len) {
        ssize_t n = pwrite(fd, p + done, len - done, (off_t)(off + done));

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        done += (size_t)n;
    }
    return 0;
}

static int pread_full(int fd, void *buf, size_t len, uint64_t off)
{
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;

    while (done < len) {
        ssize_t n = pread(fd, p + done, len - done, (off_t)(off + done));

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        done += (size_t)n;
    }
    return 0;
}

static int discard_fd_range(int fd, bool is_blk, uint64_t off, uint64_t len)
{
    if (is_blk) {
        uint64_t range[2] = { off, len };

        if (ioctl(fd, BLKDISCARD, range) < 0 &&
            errno != EOPNOTSUPP && errno != ENOTTY) {
            return -errno;
        }
        return 0;
    }
#ifdef FALLOC_FL_PUNCH_HOLE
    if (fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                  (off_t)off, (off_t)len) < 0 &&
        errno != EOPNOTSUPP && errno != ENOSYS) {
        return -errno;
    }
#else
    (void)fd;
    (void)off;
    (void)len;
#endif
    return 0;
}

/* --- 1. POSIX / O_DIRECT Backend --- */

typedef struct AiPosixPriv {
    bool is_blk;
    bool direct_active;
} AiPosixPriv;

static int posix_open_file(const AiBackendConfig *cfg, bool *is_blk_out,
                           bool *direct_out)
{
    struct stat st;
    int flags = O_RDWR | O_CREAT;
    int fd;

    if (cfg->use_o_direct) {
        fd = open(cfg->target_path, flags | O_DIRECT, 0600);
        if (fd >= 0) {
            *direct_out = true;
        } else {
            fd = open(cfg->target_path, flags, 0600);
            *direct_out = false;
        }
    } else {
        fd = open(cfg->target_path, flags, 0600);
        *direct_out = false;
    }
    if (fd < 0) {
        return -errno;
    }
    if (fstat(fd, &st) < 0) {
        int err = -errno;

        close(fd);
        return err;
    }
    *is_blk_out = S_ISBLK(st.st_mode);
    if (S_ISREG(st.st_mode)) {
        uint64_t bytes = (uint64_t)cfg->capacity_slots * cfg->chunk_bytes;

        if (ftruncate(fd, (off_t)bytes) < 0) {
            int err = -errno;

            close(fd);
            return err;
        }
    }
    return fd;
}

static int ai_posix_open(AiBackend *b, const AiBackendConfig *cfg)
{
    AiPosixPriv *p = (AiPosixPriv *)calloc(1, sizeof(*p));
    int fd;

    if (!p) {
        return -ENOMEM;
    }
    fd = posix_open_file(cfg, &p->is_blk, &p->direct_active);
    if (fd < 0) {
        free(p);
        return fd;
    }
    b->fd = fd;
    b->priv = p;
    return 0;
}

static void ai_posix_close(AiBackend *b)
{
    if (b->fd >= 0) {
        close(b->fd);
        b->fd = -1;
    }
    free(b->priv);
    b->priv = NULL;
}

static int ai_posix_put(AiBackend *b, AiObjSlot *slot, const void *buf,
                        size_t len)
{
    uint64_t off = slot->slot_idx * (uint64_t)b->cfg.chunk_bytes;
    int rc = pwrite_full(b->fd, buf, len, off);

    if (rc == 0) {
        slot->backend_loc = off;
        b->bytes_written += len;
        b->write_ops++;
    }
    return rc;
}

static int ai_posix_get(AiBackend *b, const AiObjSlot *slot, void *buf,
                        size_t len, size_t slice_off)
{
    AiPosixPriv *p = (AiPosixPriv *)b->priv;
    uint64_t off = slot->backend_loc + slice_off;
    int rc;

    if (p->direct_active && ((off & 4095ULL) != 0 || (len & 4095u) != 0)) {
        uint64_t aoff = off & ~4095ULL;
        size_t lead = (size_t)(off - aoff);
        size_t xfer = ((lead + len + 4095u) / 4096u) * 4096u;
        uint8_t *bounce = NULL;

        if (posix_memalign((void **)&bounce, 4096u, xfer) != 0) {
            return -ENOMEM;
        }
        rc = pread_full(b->fd, bounce, xfer, aoff);
        if (rc == 0) {
            memcpy(buf, bounce + lead, len);
            b->bytes_read += len;
            b->read_ops++;
        }
        free(bounce);
        return rc;
    }

    rc = pread_full(b->fd, buf, len, off);
    if (rc == 0) {
        b->bytes_read += len;
        b->read_ops++;
    }
    return rc;
}

static int ai_posix_trim(AiBackend *b, const AiTrimRange *ranges, size_t nr)
{
    AiPosixPriv *p = (AiPosixPriv *)b->priv;
    size_t i;

    for (i = 0; i < nr; i++) {
        int rc = discard_fd_range(b->fd, p->is_blk, ranges[i].backend_loc,
                                  ranges[i].byte_len);

        if (rc < 0) {
            return rc;
        }
        b->bytes_trimmed += ranges[i].byte_len;
        b->trim_ops++;
    }
    return 0;
}

static int ai_posix_sync(AiBackend *b)
{
    return fsync(b->fd) < 0 ? -errno : 0;
}

/* --- 2. Raw Linux io_uring Backend (zero liburing dependency) --- */

typedef struct AiUringPriv {
    int                   ring_fd;
    bool                  is_blk;
    void                 *sq_ptr;
    size_t                sq_mmap_sz;
    void                 *cq_ptr;
    size_t                cq_mmap_sz;
    struct io_uring_sqe  *sqes;
    size_t                sqes_mmap_sz;
    uint32_t             *sq_head;
    uint32_t             *sq_tail;
    uint32_t             *sq_mask;
    uint32_t             *sq_array;
    uint32_t             *cq_head;
    uint32_t             *cq_tail;
    uint32_t             *cq_mask;
    struct io_uring_cqe  *cqes;
} AiUringPriv;

static int sys_io_uring_setup(unsigned entries, struct io_uring_params *p)
{
    return (int)syscall(__NR_io_uring_setup, entries, p);
}

static int sys_io_uring_enter(int fd, unsigned to_submit,
                              unsigned min_complete, unsigned flags)
{
    return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete,
                        flags, NULL, 0);
}

static int ai_uring_open(AiBackend *b, const AiBackendConfig *cfg)
{
    struct io_uring_params params;
    AiUringPriv *u;
    bool direct = false;
    uint32_t entries = cfg->queue_depth ? cfg->queue_depth : 32u;
    int fd, rfd;

    u = (AiUringPriv *)calloc(1, sizeof(*u));
    if (!u) {
        return -ENOMEM;
    }
    u->ring_fd = -1;
    fd = posix_open_file(cfg, &u->is_blk, &direct);
    if (fd < 0) {
        free(u);
        return fd;
    }
    memset(&params, 0, sizeof(params));
    rfd = sys_io_uring_setup(entries, &params);
    if (rfd < 0) {
        int err = -errno;

        close(fd);
        free(u);
        return err;
    }
    u->ring_fd = rfd;
    u->sq_mmap_sz = params.sq_off.array +
                    params.sq_entries * sizeof(uint32_t);
    u->cq_mmap_sz = params.cq_off.cqes +
                    params.cq_entries * sizeof(struct io_uring_cqe);
    u->sqes_mmap_sz = params.sq_entries * sizeof(struct io_uring_sqe);

    u->sq_ptr = mmap(NULL, u->sq_mmap_sz, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQ_RING);
    if (u->sq_ptr == MAP_FAILED) {
        int err = -errno;

        close(rfd);
        close(fd);
        free(u);
        return err;
    }
    if (params.features & IORING_FEAT_SINGLE_MMAP) {
        u->cq_ptr = u->sq_ptr;
        u->cq_mmap_sz = 0;
    } else {
        u->cq_ptr = mmap(NULL, u->cq_mmap_sz, PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_CQ_RING);
        if (u->cq_ptr == MAP_FAILED) {
            int err = -errno;

            munmap(u->sq_ptr, u->sq_mmap_sz);
            close(rfd);
            close(fd);
            free(u);
            return err;
        }
    }
    u->sqes = (struct io_uring_sqe *)mmap(NULL, u->sqes_mmap_sz,
                                          PROT_READ | PROT_WRITE,
                                          MAP_SHARED | MAP_POPULATE,
                                          rfd, IORING_OFF_SQES);
    if (u->sqes == MAP_FAILED) {
        int err = -errno;

        if (u->cq_mmap_sz) {
            munmap(u->cq_ptr, u->cq_mmap_sz);
        }
        munmap(u->sq_ptr, u->sq_mmap_sz);
        close(rfd);
        close(fd);
        free(u);
        return err;
    }

    u->sq_head = (uint32_t *)((uint8_t *)u->sq_ptr + params.sq_off.head);
    u->sq_tail = (uint32_t *)((uint8_t *)u->sq_ptr + params.sq_off.tail);
    u->sq_mask = (uint32_t *)((uint8_t *)u->sq_ptr + params.sq_off.ring_mask);
    u->sq_array = (uint32_t *)((uint8_t *)u->sq_ptr + params.sq_off.array);

    u->cq_head = (uint32_t *)((uint8_t *)u->cq_ptr + params.cq_off.head);
    u->cq_tail = (uint32_t *)((uint8_t *)u->cq_ptr + params.cq_off.tail);
    u->cq_mask = (uint32_t *)((uint8_t *)u->cq_ptr + params.cq_off.ring_mask);
    u->cqes = (struct io_uring_cqe *)((uint8_t *)u->cq_ptr +
                                      params.cq_off.cqes);

    b->fd = fd;
    b->priv = u;
    return 0;
}

static void ai_uring_close(AiBackend *b)
{
    AiUringPriv *u = (AiUringPriv *)b->priv;

    if (u) {
        if (u->sqes && u->sqes != MAP_FAILED) {
            munmap(u->sqes, u->sqes_mmap_sz);
        }
        if (u->cq_mmap_sz && u->cq_ptr && u->cq_ptr != MAP_FAILED) {
            munmap(u->cq_ptr, u->cq_mmap_sz);
        }
        if (u->sq_ptr && u->sq_ptr != MAP_FAILED) {
            munmap(u->sq_ptr, u->sq_mmap_sz);
        }
        if (u->ring_fd >= 0) {
            close(u->ring_fd);
        }
        free(u);
        b->priv = NULL;
    }
    if (b->fd >= 0) {
        close(b->fd);
        b->fd = -1;
    }
}

static int ai_uring_rw_one(AiBackend *b, uint8_t opcode, void *buf,
                           size_t len, uint64_t off)
{
    AiUringPriv *u = (AiUringPriv *)b->priv;
    uint32_t tail = *u->sq_tail;
    uint32_t idx = tail & *u->sq_mask;
    struct io_uring_sqe *sqe = &u->sqes[idx];
    uint32_t cq_head;
    int32_t res;
    int rc;

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = opcode;
    sqe->fd = b->fd;
    sqe->off = off;
    sqe->addr = (uint64_t)(uintptr_t)buf;
    sqe->len = (uint32_t)len;
    sqe->user_data = off ^ 0x55aaULL;
    u->sq_array[idx] = idx;

    /* Publish SQE fields before advancing sq_tail for kernel consumer. */
    __atomic_store_n(u->sq_tail, tail + 1u, __ATOMIC_RELEASE);

    do {
        rc = sys_io_uring_enter(u->ring_fd, 1u, 1u, IORING_ENTER_GETEVENTS);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        return -errno;
    }

    /* Acquire kernel-published CQE fields after observing cq_tail. */
    (void)__atomic_load_n(u->cq_tail, __ATOMIC_ACQUIRE);
    cq_head = *u->cq_head;
    res = u->cqes[cq_head & *u->cq_mask].res;

    /* Release consumed CQE slot back to the kernel CQ ring. */
    __atomic_store_n(u->cq_head, cq_head + 1u, __ATOMIC_RELEASE);

    if (res < 0) {
        return (int)res;
    }
    if ((size_t)res != len) {
        if (opcode == IORING_OP_WRITE) {
            return pwrite_full(b->fd, (const uint8_t *)buf + res,
                               len - (size_t)res, off + (uint64_t)res);
        }
        return pread_full(b->fd, (uint8_t *)buf + res,
                          len - (size_t)res, off + (uint64_t)res);
    }
    return 0;
}

static int ai_uring_put(AiBackend *b, AiObjSlot *slot, const void *buf,
                        size_t len)
{
    uint64_t off = slot->slot_idx * (uint64_t)b->cfg.chunk_bytes;
    int rc = ai_uring_rw_one(b, IORING_OP_WRITE, (void *)(uintptr_t)buf,
                             len, off);

    if (rc == 0) {
        slot->backend_loc = off;
        b->bytes_written += len;
        b->write_ops++;
    }
    return rc;
}

static int ai_uring_get(AiBackend *b, const AiObjSlot *slot, void *buf,
                        size_t len, size_t slice_off)
{
    uint64_t off = slot->backend_loc + slice_off;
    int rc;

    if (b->cfg.use_o_direct && ((off & 4095ULL) != 0 || (len & 4095u) != 0)) {
        uint64_t aoff = off & ~4095ULL;
        size_t lead = (size_t)(off - aoff);
        size_t xfer = ((lead + len + 4095u) / 4096u) * 4096u;
        uint8_t *bounce = NULL;

        if (posix_memalign((void **)&bounce, 4096u, xfer) != 0) {
            return -ENOMEM;
        }
        rc = ai_uring_rw_one(b, IORING_OP_READ, bounce, xfer, aoff);
        if (rc == 0) {
            memcpy(buf, bounce + lead, len);
            b->bytes_read += len;
            b->read_ops++;
        }
        free(bounce);
        return rc;
    }

    rc = ai_uring_rw_one(b, IORING_OP_READ, buf, len, off);
    if (rc == 0) {
        b->bytes_read += len;
        b->read_ops++;
    }
    return rc;
}

static int ai_uring_trim(AiBackend *b, const AiTrimRange *ranges, size_t nr)
{
    AiUringPriv *u = (AiUringPriv *)b->priv;
    size_t i;

    for (i = 0; i < nr; i++) {
        int rc = discard_fd_range(b->fd, u->is_blk, ranges[i].backend_loc,
                                  ranges[i].byte_len);

        if (rc < 0) {
            return rc;
        }
        b->bytes_trimmed += ranges[i].byte_len;
        b->trim_ops++;
    }
    return 0;
}

static int ai_uring_sync(AiBackend *b)
{
    return ai_uring_rw_one(b, IORING_OP_FSYNC, NULL, 0, 0);
}

/* --- 3. NVMe FDP Passthrough Backend (4-tier RUH lifetime steering) --- */

static int nvme_open_dev(AiBackend *b, const AiBackendConfig *cfg)
{
    int fd = open(cfg->target_path, O_RDWR);

    if (fd < 0) {
        return -errno;
    }
    b->fd = fd;
    if (b->cfg.nsid == 0) {
        b->cfg.nsid = 1u;
    }
    if (b->cfg.lba_bytes == 0) {
        b->cfg.lba_bytes = 4096u;
    }
    return 0;
}

static void nvme_close_dev(AiBackend *b)
{
    if (b->fd >= 0) {
        close(b->fd);
        b->fd = -1;
    }
    free(b->priv);
    b->priv = NULL;
}

static int nvme_io32(int fd, struct ai_nvme_passthru_cmd *cmd)
{
    int rc = ioctl(fd, AI_NVME_IOCTL_IO_CMD, cmd);

    if (rc < 0) {
        return -errno;
    }
    return rc == 0 ? 0 : -EIO;
}

static int ai_fdp_put(AiBackend *b, AiObjSlot *slot, const void *buf,
                      size_t len)
{
    uint32_t lba_sz = b->cfg.lba_bytes;
    uint64_t byte_off = slot->slot_idx * (uint64_t)b->cfg.chunk_bytes;
    uint64_t slba = byte_off / lba_sz;
    uint32_t nlb;
    struct ai_nvme_passthru_cmd cmd;
    int rc;

    if (len == 0 || (len % lba_sz) != 0) {
        return -EINVAL;
    }
    nlb = (uint32_t)(len / lba_sz) - 1u;
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = AI_NVME_OP_WRITE;
    cmd.nsid = b->cfg.nsid;
    cmd.addr = (uint64_t)(uintptr_t)buf;
    cmd.data_len = (uint32_t)len;
    cmd.cdw10 = (uint32_t)(slba & 0xffffffffULL);
    cmd.cdw11 = (uint32_t)(slba >> 32);
    /* DTYPE = 2 (Data Placement) in CDW12[23:20], DSPEC = RUH in CDW13 */
    cmd.cdw12 = (nlb & 0xffffu) | (2u << 20);
    cmd.cdw13 = ((uint32_t)(slot->ruh_tier & 0xffffu)) << 16;
    cmd.timeout_ms = 10000u;

    rc = nvme_io32(b->fd, &cmd);
    if (rc == 0) {
        slot->backend_loc = byte_off;
        b->bytes_written += len;
        b->write_ops++;
    }
    return rc;
}

static int ai_nvme_block_get(AiBackend *b, const AiObjSlot *slot, void *buf,
                             size_t len, size_t slice_off)
{
    uint32_t lba_sz = b->cfg.lba_bytes;
    uint64_t byte_off = slot->backend_loc + slice_off;
    uint64_t aligned_off = (byte_off / lba_sz) * lba_sz;
    size_t lead = (size_t)(byte_off - aligned_off);
    size_t xfer = ((lead + len + lba_sz - 1u) / lba_sz) * lba_sz;
    uint8_t *bounce = NULL;
    void *dst = buf;
    struct ai_nvme_passthru_cmd cmd;
    uint64_t slba = aligned_off / lba_sz;
    int rc;

    if (lead != 0 || xfer != len) {
        if (posix_memalign((void **)&bounce, 4096u, xfer) != 0) {
            return -ENOMEM;
        }
        dst = bounce;
    }
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = AI_NVME_OP_READ;
    cmd.nsid = b->cfg.nsid;
    cmd.addr = (uint64_t)(uintptr_t)dst;
    cmd.data_len = (uint32_t)xfer;
    cmd.cdw10 = (uint32_t)(slba & 0xffffffffULL);
    cmd.cdw11 = (uint32_t)(slba >> 32);
    cmd.cdw12 = (uint32_t)(xfer / lba_sz - 1u) & 0xffffu;
    cmd.timeout_ms = 10000u;

    rc = nvme_io32(b->fd, &cmd);
    if (rc == 0) {
        if (bounce) {
            memcpy(buf, bounce + lead, len);
        }
        b->bytes_read += len;
        b->read_ops++;
    }
    free(bounce);
    return rc;
}

static int ai_fdp_trim(AiBackend *b, const AiTrimRange *ranges, size_t nr)
{
    AiNvmeDsmRange dsm[AI_MAX_TRIM_BATCH];
    uint32_t lba_sz = b->cfg.lba_bytes;
    size_t pos = 0;

    while (pos < nr) {
        size_t batch = nr - pos;
        struct ai_nvme_passthru_cmd cmd;
        uint64_t batch_bytes = 0;
        size_t i;
        int rc;

        if (batch > AI_MAX_TRIM_BATCH) {
            batch = AI_MAX_TRIM_BATCH;
        }
        for (i = 0; i < batch; i++) {
            dsm[i].cattr = 0;
            dsm[i].nlb = ranges[pos + i].byte_len / lba_sz;
            dsm[i].slba = ranges[pos + i].backend_loc / lba_sz;
            batch_bytes += ranges[pos + i].byte_len;
        }
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = AI_NVME_OP_DSM;
        cmd.nsid = b->cfg.nsid;
        cmd.addr = (uint64_t)(uintptr_t)dsm;
        cmd.data_len = (uint32_t)(batch * sizeof(AiNvmeDsmRange));
        cmd.cdw10 = (uint32_t)(batch - 1u);
        cmd.cdw11 = 0x4u; /* AD: Attribute Deallocate */
        cmd.timeout_ms = 10000u;

        rc = nvme_io32(b->fd, &cmd);
        if (rc < 0) {
            return rc;
        }
        b->bytes_trimmed += batch_bytes;
        b->trim_ops++;
        pos += batch;
    }
    return 0;
}

static int ai_noop_sync(AiBackend *b)
{
    (void)b;
    return 0;
}

/* --- 4. NVMe ZNS Passthrough Backend (Zone Append + Zone Reset) --- */

typedef struct AiZnsZone {
    uint64_t zslba;
    uint64_t zcap_lbas;
    uint64_t used_lbas;
    uint32_t live_objs;
    uint16_t tier_owner;
    bool     active;
} AiZnsZone;

typedef struct AiZnsPriv {
    uint32_t   nr_zones;
    AiZnsZone *zones;
} AiZnsPriv;

static uint64_t zns_le64(const uint8_t *p)
{
    uint64_t v;

    memcpy(&v, p, sizeof(v));
    return v;
}

static int ai_zns_open(AiBackend *b, const AiBackendConfig *cfg)
{
    uint8_t *rep = NULL;
    size_t rep_bytes = 64u + 1024u * 64u;
    struct ai_nvme_passthru_cmd cmd;
    AiZnsPriv *zp;
    uint64_t nzones;
    uint32_t i;
    int rc = nvme_open_dev(b, cfg);

    if (rc < 0) {
        return rc;
    }
    if (posix_memalign((void **)&rep, 4096u, rep_bytes) != 0) {
        nvme_close_dev(b);
        return -ENOMEM;
    }
    memset(rep, 0, rep_bytes);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = AI_NVME_OP_ZMGMT_RECV;
    cmd.nsid = b->cfg.nsid;
    cmd.addr = (uint64_t)(uintptr_t)rep;
    cmd.data_len = (uint32_t)rep_bytes;
    cmd.cdw12 = (uint32_t)(rep_bytes / 4u - 1u);
    cmd.cdw13 = 0; /* ZRA = 0: Report Zones, all states */
    cmd.timeout_ms = 10000u;

    rc = nvme_io32(b->fd, &cmd);
    if (rc < 0) {
        free(rep);
        nvme_close_dev(b);
        return rc;
    }
    nzones = zns_le64(rep);
    if (nzones == 0) {
        free(rep);
        nvme_close_dev(b);
        return -EINVAL;
    }
    if (nzones > 1024u) {
        nzones = 1024u;
    }
    zp = (AiZnsPriv *)calloc(1, sizeof(*zp));
    if (!zp) {
        free(rep);
        nvme_close_dev(b);
        return -ENOMEM;
    }
    zp->nr_zones = (uint32_t)nzones;
    zp->zones = (AiZnsZone *)calloc((size_t)nzones, sizeof(AiZnsZone));
    if (!zp->zones) {
        free(zp);
        free(rep);
        nvme_close_dev(b);
        return -ENOMEM;
    }
    for (i = 0; i < zp->nr_zones; i++) {
        const uint8_t *d = rep + 64u + (size_t)i * 64u;

        zp->zones[i].zcap_lbas = zns_le64(d + 8u);
        zp->zones[i].zslba = zns_le64(d + 16u);
        zp->zones[i].tier_owner = 0xffffu;
    }
    free(rep);
    b->priv = zp;
    return 0;
}

static void ai_zns_close(AiBackend *b)
{
    AiZnsPriv *zp = (AiZnsPriv *)b->priv;

    if (zp) {
        free(zp->zones);
    }
    nvme_close_dev(b);
}

static int ai_zns_reset_zone(AiBackend *b, AiZnsZone *z)
{
    struct ai_nvme_passthru_cmd cmd;
    int rc;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = AI_NVME_OP_ZMGMT_SEND;
    cmd.nsid = b->cfg.nsid;
    cmd.cdw10 = (uint32_t)(z->zslba & 0xffffffffULL);
    cmd.cdw11 = (uint32_t)(z->zslba >> 32);
    cmd.cdw13 = 0x04u; /* ZSA = Reset Zone */
    cmd.timeout_ms = 10000u;

    rc = nvme_io32(b->fd, &cmd);
    if (rc == 0) {
        z->used_lbas = 0;
        z->live_objs = 0;
        z->active = false;
        z->tier_owner = 0xffffu;
        b->zone_resets++;
    }
    return rc;
}

static AiZnsZone *ai_zns_pick_zone(AiBackend *b, uint16_t tier, uint32_t nlbs,
                                   uint32_t *zidx_out)
{
    AiZnsPriv *zp = (AiZnsPriv *)b->priv;
    uint32_t i;

    for (i = 0; i < zp->nr_zones; i++) {
        AiZnsZone *z = &zp->zones[i];

        if (z->active && z->tier_owner == tier &&
            z->used_lbas + nlbs <= z->zcap_lbas) {
            *zidx_out = i;
            return z;
        }
    }
    for (i = 0; i < zp->nr_zones; i++) {
        AiZnsZone *z = &zp->zones[i];

        if (!z->active && z->used_lbas == 0 && z->zcap_lbas >= nlbs) {
            z->active = true;
            z->tier_owner = tier;
            *zidx_out = i;
            return z;
        }
    }
    for (i = 0; i < zp->nr_zones; i++) {
        AiZnsZone *z = &zp->zones[i];

        if (z->live_objs == 0 && z->used_lbas > 0 &&
            ai_zns_reset_zone(b, z) == 0) {
            z->active = true;
            z->tier_owner = tier;
            *zidx_out = i;
            return z;
        }
    }
    return NULL;
}

static int ai_zns_put(AiBackend *b, AiObjSlot *slot, const void *buf,
                      size_t len)
{
    uint32_t lba_sz = b->cfg.lba_bytes;
    uint32_t nlbs;
    uint32_t zidx = 0;
    AiZnsZone *z;
    struct ai_nvme_passthru_cmd64 cmd64;
    uint64_t assigned_slba = 0;
    int rc;

    if (len == 0 || (len % lba_sz) != 0) {
        return -EINVAL;
    }
    nlbs = (uint32_t)(len / lba_sz);
    z = ai_zns_pick_zone(b, slot->ruh_tier, nlbs, &zidx);
    if (!z) {
        return -ENOSPC;
    }
    memset(&cmd64, 0, sizeof(cmd64));
    cmd64.opcode = AI_NVME_OP_ZAPPEND;
    cmd64.nsid = b->cfg.nsid;
    cmd64.addr = (uint64_t)(uintptr_t)buf;
    cmd64.data_len = (uint32_t)len;
    cmd64.cdw10 = (uint32_t)(z->zslba & 0xffffffffULL);
    cmd64.cdw11 = (uint32_t)(z->zslba >> 32);
    cmd64.cdw12 = (nlbs - 1u) & 0xffffu;
    cmd64.timeout_ms = 10000u;

    rc = ioctl(b->fd, AI_NVME_IOCTL_IO64_CMD, &cmd64);
    if (rc == 0) {
        assigned_slba = cmd64.result;
    } else if (rc < 0 && errno == ENOTTY) {
        struct ai_nvme_passthru_cmd cmd32;

        memset(&cmd32, 0, sizeof(cmd32));
        cmd32.opcode = AI_NVME_OP_ZAPPEND;
        cmd32.nsid = b->cfg.nsid;
        cmd32.addr = (uint64_t)(uintptr_t)buf;
        cmd32.data_len = (uint32_t)len;
        cmd32.cdw10 = cmd64.cdw10;
        cmd32.cdw11 = cmd64.cdw11;
        cmd32.cdw12 = cmd64.cdw12;
        cmd32.timeout_ms = 10000u;
        rc = nvme_io32(b->fd, &cmd32);
        if (rc < 0) {
            return rc;
        }
        assigned_slba = cmd32.result;
    } else {
        return rc < 0 ? -errno : -EIO;
    }

    z->used_lbas += nlbs;
    z->live_objs++;
    if (z->used_lbas >= z->zcap_lbas) {
        z->active = false;
    }
    slot->zone_idx = zidx;
    slot->backend_loc = assigned_slba * (uint64_t)lba_sz;
    b->bytes_written += len;
    b->write_ops++;
    return 0;
}

static int ai_zns_trim(AiBackend *b, const AiTrimRange *ranges, size_t nr)
{
    AiZnsPriv *zp = (AiZnsPriv *)b->priv;
    size_t i;

    for (i = 0; i < nr; i++) {
        uint32_t zidx = ranges[i].zone_idx;

        if (zidx < zp->nr_zones) {
            AiZnsZone *z = &zp->zones[zidx];

            if (z->live_objs > 0) {
                z->live_objs--;
            }
            if (z->live_objs == 0 && (!z->active || z->used_lbas > 0)) {
                int rc = ai_zns_reset_zone(b, z);

                if (rc < 0) {
                    return rc;
                }
            }
        }
        b->bytes_trimmed += ranges[i].byte_len;
        b->trim_ops++;
    }
    return 0;
}

/* --- 5. NVMe-KV 1.3 Passthrough Backend --- */

static void ai_kv_pack_key(struct ai_nvme_passthru_cmd *cmd,
                           uint64_t obj_id, uint32_t layer_id, uint32_t gen)
{
    uint8_t k[16];

    memcpy(k, &obj_id, 8u);
    memcpy(k + 8u, &layer_id, 4u);
    memcpy(k + 12u, &gen, 4u);

    cmd->cdw2 = (uint32_t)k[0] | ((uint32_t)k[1] << 8) |
                ((uint32_t)k[2] << 16) | ((uint32_t)k[3] << 24);
    cmd->cdw3 = (uint32_t)k[4] | ((uint32_t)k[5] << 8) |
                ((uint32_t)k[6] << 16) | ((uint32_t)k[7] << 24);
    cmd->cdw14 = (uint32_t)k[8] | ((uint32_t)k[9] << 8) |
                 ((uint32_t)k[10] << 16) | ((uint32_t)k[11] << 24);
    cmd->cdw15 = (uint32_t)k[12] | ((uint32_t)k[13] << 8) |
                 ((uint32_t)k[14] << 16) | ((uint32_t)k[15] << 24);
    cmd->cdw11 = (cmd->cdw11 & ~0xffu) | 16u;
}

static int ai_kv_put(AiBackend *b, AiObjSlot *slot, const void *buf,
                     size_t len)
{
    struct ai_nvme_passthru_cmd cmd;
    int rc;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = AI_NVME_KV_STORE;
    cmd.nsid = b->cfg.nsid;
    cmd.addr = (uint64_t)(uintptr_t)buf;
    cmd.data_len = (uint32_t)len;
    cmd.cdw10 = (uint32_t)len;
    ai_kv_pack_key(&cmd, slot->object_id, slot->layer_id, slot->generation);
    cmd.timeout_ms = 10000u;

    rc = nvme_io32(b->fd, &cmd);
    if (rc == 0) {
        slot->backend_loc = slot->slot_idx;
        b->bytes_written += len;
        b->write_ops++;
    }
    return rc;
}

static int ai_kv_get(AiBackend *b, const AiObjSlot *slot, void *buf,
                     size_t len, size_t slice_off)
{
    struct ai_nvme_passthru_cmd cmd;
    uint8_t *full = NULL;
    void *dst = buf;
    size_t xfer = slot->byte_len;
    int rc;

    if (slice_off != 0 || len != xfer) {
        if (posix_memalign((void **)&full, 4096u, xfer) != 0) {
            return -ENOMEM;
        }
        dst = full;
    }
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = AI_NVME_KV_RETRIEVE;
    cmd.nsid = b->cfg.nsid;
    cmd.addr = (uint64_t)(uintptr_t)dst;
    cmd.data_len = (uint32_t)xfer;
    cmd.cdw10 = (uint32_t)xfer;
    ai_kv_pack_key(&cmd, slot->object_id, slot->layer_id, slot->generation);
    cmd.timeout_ms = 10000u;

    rc = nvme_io32(b->fd, &cmd);
    if (rc == 0) {
        if (full) {
            memcpy(buf, full + slice_off, len);
        }
        b->bytes_read += len;
        b->read_ops++;
    }
    free(full);
    return rc;
}

static int ai_kv_trim(AiBackend *b, const AiTrimRange *ranges, size_t nr)
{
    size_t i;

    for (i = 0; i < nr; i++) {
        struct ai_nvme_passthru_cmd cmd;
        int rc;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = AI_NVME_KV_DELETE;
        cmd.nsid = b->cfg.nsid;
        ai_kv_pack_key(&cmd, ranges[i].object_id, ranges[i].layer_id,
                       ranges[i].generation);
        cmd.timeout_ms = 10000u;
        rc = nvme_io32(b->fd, &cmd);
        if (rc < 0) {
            return rc;
        }
        b->bytes_trimmed += ranges[i].byte_len;
        b->trim_ops++;
    }
    return 0;
}

/* --- 6. CXL-SSD Memory-Semantic Backend (mmap + optional BAR5 CCA) --- */

typedef struct AiCxlPriv {
    uint8_t        *base;
    size_t          map_len;
    struct cca_dev *cca;
    bool            cca_attached;
} AiCxlPriv;

static void ai_cxl_flush_lines(void *addr, size_t len)
{
    uintptr_t page = (uintptr_t)4096u;
    uintptr_t base = (uintptr_t)addr & ~(page - 1u);
    size_t span = ((uintptr_t)addr - base) + len;

    /* Full memory barrier + page-aligned MS_INVALIDATE for portable CXL sync */
    __sync_synchronize();
    (void)msync((void *)base, span, MS_ASYNC | MS_INVALIDATE);
}

static int ai_cxl_open(AiBackend *b, const AiBackendConfig *cfg)
{
    AiCxlPriv *c = (AiCxlPriv *)calloc(1, sizeof(*c));
    bool is_blk = false;
    bool direct = false;
    int fd;

    if (!c) {
        return -ENOMEM;
    }
    fd = posix_open_file(cfg, &is_blk, &direct);
    if (fd < 0) {
        free(c);
        return fd;
    }
    c->map_len = (size_t)cfg->capacity_slots * (size_t)cfg->chunk_bytes;
    c->base = (uint8_t *)mmap(NULL, c->map_len, PROT_READ | PROT_WRITE,
                              MAP_SHARED, fd, 0);
    if (c->base == MAP_FAILED) {
        int err = -errno;

        close(fd);
        free(c);
        return err;
    }
    if (cfg->cca_dev_name && cfg->cca_dev_name[0] != '\0') {
        if (cca_open(cfg->cca_dev_name, &c->cca) == 0) {
            if (cca_attach_dax(c->cca, cfg->target_path, c->base,
                               c->map_len) == 0) {
                c->cca_attached = true;
            }
        }
    }
    b->fd = fd;
    b->priv = c;
    return 0;
}

static void ai_cxl_close(AiBackend *b)
{
    AiCxlPriv *c = (AiCxlPriv *)b->priv;

    if (c) {
        if (c->cca) {
            cca_close(c->cca);
        }
        if (c->base && c->base != MAP_FAILED) {
            munmap(c->base, c->map_len);
        }
        free(c);
        b->priv = NULL;
    }
    if (b->fd >= 0) {
        close(b->fd);
        b->fd = -1;
    }
}

static int ai_cxl_put(AiBackend *b, AiObjSlot *slot, const void *buf,
                      size_t len)
{
    AiCxlPriv *c = (AiCxlPriv *)b->priv;
    uint64_t off = slot->slot_idx * (uint64_t)b->cfg.chunk_bytes;

    if (off + len > c->map_len) {
        return -ENOSPC;
    }
    memcpy(c->base + off, buf, len);
    if (b->cfg.bypass_cpu_cache) {
        ai_cxl_flush_lines(c->base + off, len);
    }
    slot->backend_loc = off;
    b->bytes_written += len;
    b->write_ops++;
    return 0;
}

static int ai_cxl_get(AiBackend *b, const AiObjSlot *slot, void *buf,
                      size_t len, size_t slice_off)
{
    AiCxlPriv *c = (AiCxlPriv *)b->priv;
    uint64_t off = slot->backend_loc + slice_off;

    if (off + len > c->map_len) {
        return -EINVAL;
    }
    if (b->cfg.bypass_cpu_cache) {
        ai_cxl_flush_lines(c->base + off, len);
    }
    memcpy(buf, c->base + off, len);
    b->bytes_read += len;
    b->read_ops++;
    return 0;
}

static int ai_cxl_pin_set(AiBackend *b, AiObjSlot *slot, bool pin)
{
    AiCxlPriv *c = (AiCxlPriv *)b->priv;
    struct cca_result r;

    if (c->cca_attached) {
        int rc;

        if (pin) {
            rc = cca_pin_addr(c->cca, c->base + slot->backend_loc,
                              slot->byte_len, &r);
        } else {
            rc = cca_unpin_addr(c->cca, c->base + slot->backend_loc,
                                slot->byte_len, &r);
        }
        if (rc < 0) {
            return rc;
        }
    }
    slot->pinned = pin;
    if (pin) {
        b->cca_pins++;
    }
    return 0;
}

static int ai_cxl_trim(AiBackend *b, const AiTrimRange *ranges, size_t nr)
{
    AiCxlPriv *c = (AiCxlPriv *)b->priv;
    struct cca_result r;
    size_t i;

    for (i = 0; i < nr; i++) {
        uint64_t off = ranges[i].backend_loc;

        if (c->cca_attached) {
            (void)cca_invalidate_addr(c->cca, c->base + off,
                                      ranges[i].byte_len, CCA_FLAG_FORCE, &r);
            b->cca_invalidates++;
        }
        if (off + AI_HEADER_BYTES <= c->map_len) {
            memset(c->base + off, 0, AI_HEADER_BYTES);
        }
        b->bytes_trimmed += ranges[i].byte_len;
        b->trim_ops++;
    }
    return 0;
}

static int ai_cxl_sync(AiBackend *b)
{
    AiCxlPriv *c = (AiCxlPriv *)b->priv;

    return msync(c->base, c->map_len, MS_SYNC) < 0 ? -errno : 0;
}

/* --- 7. NVMe CSD Near-Storage Staging Backend --- */

typedef struct AiCsdPriv {
    bool     file_sim;
    bool     is_blk;
    uint32_t afdm_id;
    bool     afdm_live;
} AiCsdPriv;

static int ai_csd_open(AiBackend *b, const AiBackendConfig *cfg)
{
    struct stat st;
    AiCsdPriv *cp = (AiCsdPriv *)calloc(1, sizeof(*cp));

    if (!cp) {
        return -ENOMEM;
    }
    if (stat(cfg->target_path, &st) == 0 &&
        (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode))) {
        struct ai_nvme_passthru_cmd cmd;
        int rc = nvme_open_dev(b, cfg);

        if (rc < 0) {
            free(cp);
            return rc;
        }
        cp->is_blk = S_ISBLK(st.st_mode);
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = AI_NVME_CSD_ALLOC_FDM;
        cmd.nsid = b->cfg.nsid;
        cmd.cdw10 = cfg->chunk_bytes;
        cmd.timeout_ms = 10000u;
        if (ioctl(b->fd, AI_NVME_IOCTL_IO_CMD, &cmd) == 0) {
            cp->afdm_id = cmd.result;
            cp->afdm_live = true;
        }
        b->priv = cp;
        return 0;
    }

    cp->file_sim = true;
    {
        bool direct = false;
        int fd = posix_open_file(cfg, &cp->is_blk, &direct);

        if (fd < 0) {
            free(cp);
            return fd;
        }
        b->fd = fd;
        b->priv = cp;
    }
    return 0;
}

static void ai_csd_close(AiBackend *b)
{
    AiCsdPriv *cp = (AiCsdPriv *)b->priv;

    if (cp && cp->afdm_live && b->fd >= 0) {
        struct ai_nvme_passthru_cmd cmd;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = AI_NVME_CSD_DEALLOC;
        cmd.nsid = b->cfg.nsid;
        cmd.cdw10 = cp->afdm_id;
        cmd.timeout_ms = 10000u;
        (void)ioctl(b->fd, AI_NVME_IOCTL_IO_CMD, &cmd);
    }
    ai_posix_close(b);
}

static int ai_csd_put(AiBackend *b, AiObjSlot *slot, const void *buf,
                      size_t len)
{
    AiCsdPriv *cp = (AiCsdPriv *)b->priv;

    if (cp->file_sim) {
        return ai_posix_put(b, slot, buf, len);
    }
    return ai_fdp_put(b, slot, buf, len);
}

static int ai_csd_get(AiBackend *b, const AiObjSlot *slot, void *buf,
                      size_t len, size_t slice_off)
{
    AiCsdPriv *cp = (AiCsdPriv *)b->priv;

    if (cp->file_sim) {
        int rc = ai_posix_get(b, slot, buf, len, slice_off);

        if (rc == 0) {
            b->csd_execs++;
        }
        return rc;
    }
    if (cp->afdm_live && slice_off == 0 && len == b->cfg.chunk_bytes) {
        struct ai_nvme_passthru_cmd cmd;
        uint32_t lba_sz = b->cfg.lba_bytes;
        uint64_t slba = slot->backend_loc / lba_sz;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = AI_NVME_CSD_NVM2AFDM;
        cmd.nsid = b->cfg.nsid;
        cmd.cdw10 = (uint32_t)(slba & 0xffffffffULL);
        cmd.cdw11 = (uint32_t)(slba >> 32);
        cmd.cdw12 = cp->afdm_id;
        cmd.cdw14 = (uint32_t)len;
        cmd.timeout_ms = 10000u;
        if (nvme_io32(b->fd, &cmd) == 0) {
            memset(&cmd, 0, sizeof(cmd));
            cmd.opcode = AI_NVME_CSD_READ_AFDM;
            cmd.nsid = b->cfg.nsid;
            cmd.addr = (uint64_t)(uintptr_t)buf;
            cmd.data_len = (uint32_t)len;
            cmd.cdw12 = cp->afdm_id;
            cmd.cdw14 = (uint32_t)len;
            cmd.timeout_ms = 10000u;
            if (nvme_io32(b->fd, &cmd) == 0) {
                b->bytes_read += len;
                b->read_ops++;
                b->csd_execs++;
                return 0;
            }
        }
    }
    return ai_nvme_block_get(b, slot, buf, len, slice_off);
}

static int ai_csd_trim(AiBackend *b, const AiTrimRange *ranges, size_t nr)
{
    AiCsdPriv *cp = (AiCsdPriv *)b->priv;

    if (cp->file_sim) {
        return ai_posix_trim(b, ranges, nr);
    }
    return ai_fdp_trim(b, ranges, nr);
}

static const AiBackendOps backend_table[] = {
    [AI_BACKEND_POSIX] = {
        .name       = "posix",
        .open       = ai_posix_open,
        .close      = ai_posix_close,
        .put        = ai_posix_put,
        .get        = ai_posix_get,
        .trim_batch = ai_posix_trim,
        .pin_set    = NULL,
        .sync       = ai_posix_sync,
    },
    [AI_BACKEND_IO_URING] = {
        .name       = "io-uring",
        .open       = ai_uring_open,
        .close      = ai_uring_close,
        .put        = ai_uring_put,
        .get        = ai_uring_get,
        .trim_batch = ai_uring_trim,
        .pin_set    = NULL,
        .sync       = ai_uring_sync,
    },
    [AI_BACKEND_NVME_FDP] = {
        .name       = "nvme-fdp",
        .open       = nvme_open_dev,
        .close      = nvme_close_dev,
        .put        = ai_fdp_put,
        .get        = ai_nvme_block_get,
        .trim_batch = ai_fdp_trim,
        .pin_set    = NULL,
        .sync       = ai_noop_sync,
    },
    [AI_BACKEND_NVME_ZNS] = {
        .name       = "nvme-zns",
        .open       = ai_zns_open,
        .close      = ai_zns_close,
        .put        = ai_zns_put,
        .get        = ai_nvme_block_get,
        .trim_batch = ai_zns_trim,
        .pin_set    = NULL,
        .sync       = ai_noop_sync,
    },
    [AI_BACKEND_NVME_KV] = {
        .name       = "nvme-kv",
        .open       = nvme_open_dev,
        .close      = nvme_close_dev,
        .put        = ai_kv_put,
        .get        = ai_kv_get,
        .trim_batch = ai_kv_trim,
        .pin_set    = NULL,
        .sync       = ai_noop_sync,
    },
    [AI_BACKEND_CXL_MMAP] = {
        .name       = "cxl-mmap",
        .open       = ai_cxl_open,
        .close      = ai_cxl_close,
        .put        = ai_cxl_put,
        .get        = ai_cxl_get,
        .trim_batch = ai_cxl_trim,
        .pin_set    = ai_cxl_pin_set,
        .sync       = ai_cxl_sync,
    },
    [AI_BACKEND_NVME_CSD] = {
        .name       = "nvme-csd",
        .open       = ai_csd_open,
        .close      = ai_csd_close,
        .put        = ai_csd_put,
        .get        = ai_csd_get,
        .trim_batch = ai_csd_trim,
        .pin_set    = NULL,
        .sync       = ai_noop_sync,
    },
};

const char *ai_backend_kind_name(AiBackendKind kind)
{
    if ((size_t)kind >= sizeof(backend_table) / sizeof(backend_table[0])) {
        return "unknown";
    }
    return backend_table[kind].name;
}

bool ai_backend_kind_parse(const char *s, AiBackendKind *out)
{
    size_t i;

    if (!s || !out) {
        return false;
    }
    for (i = 0; i < sizeof(backend_table) / sizeof(backend_table[0]); i++) {
        if (strcmp(s, backend_table[i].name) == 0) {
            *out = (AiBackendKind)i;
            return true;
        }
    }
    return false;
}

int ai_backend_open(AiBackend *b, const AiBackendConfig *cfg)
{
    if (!b || !cfg ||
        (size_t)cfg->kind >= sizeof(backend_table) / sizeof(backend_table[0])) {
        return -EINVAL;
    }
    memset(b, 0, sizeof(*b));
    b->fd = -1;
    b->cfg = *cfg;
    b->ops = &backend_table[cfg->kind];
    return b->ops->open(b, &b->cfg);
}

void ai_backend_close(AiBackend *b)
{
    if (b && b->ops && b->ops->close) {
        b->ops->close(b);
    }
}
