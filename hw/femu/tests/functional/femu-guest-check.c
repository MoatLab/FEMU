/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The guest side of the FEMU boot test. /init runs it once with the mode
 * and the controller serial. It prints one line per check and stops at
 * the first failure:
 *
 *   FEMU-CHECK <name> ok
 *   FEMU-CHECK <name> fail <reason> errno=<n>
 *
 * The dev check prints the namespace size in bytes; the host compares
 * it with the size of the device line.
 *
 *   nossd:        dev serial queues data buffered
 *   bbssd:        dev serial queues data
 *   fdp:          dev serial queues fdp data
 *   zns:          dev serial queues append zone
 *   zns-cap-*:    dev serial queues append zone and two sets of zone reports
 *   kv:           kvdev serial irq kv
 *
 * Built static on the host (gcc -static), so the initramfs needs no
 * shared libraries.
 */

#define _GNU_SOURCE
#include <dirent.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/blkzoned.h>
#include <linux/fs.h>
#include <linux/nvme_ioctl.h>

#define BLK         4096
#define THREADS     2
#define ZONE_BLKS   16

static const char *g_mode;
static uint64_t g_size;           /* bytes, from /sys/block */
static const char *g_serial;

static int fail(const char *name, const char *why)
{
    printf("FEMU-CHECK %s fail %s errno=%d\n", name, why, errno);
    fflush(stdout);
    return 1;
}

static int ok(const char *name)
{
    printf("FEMU-CHECK %s ok\n", name);
    fflush(stdout);
    return 0;
}

/* read a small sysfs file into @buf; trailing blanks and newlines go */
static bool read_line(const char *path, char *buf, size_t n)
{
    FILE *f = fopen(path, "r");
    size_t len;

    if (!f) {
        return false;
    }
    len = fread(buf, 1, n - 1, f);
    fclose(f);
    buf[len] = 0;
    while (len && (buf[len - 1] == '\n' || buf[len - 1] == ' ')) {
        buf[--len] = 0;
    }
    return true;
}

/* wait up to 10 s for @path to exist with the file type @type */
static bool wait_node(const char *path, mode_t type)
{
    struct stat st;
    int i;

    for (i = 0; i < 100; i++) {
        if (!stat(path, &st) && (st.st_mode & S_IFMT) == type) {
            return true;
        }
        usleep(100000);
    }
    return false;
}

static int check_dev(void)
{
    char buf[64];

    if (!wait_node("/dev/nvme0n1", S_IFBLK)) {
        return fail("dev", "no-block-device");
    }
    if (!read_line("/sys/block/nvme0n1/size", buf, sizeof(buf))) {
        return fail("dev", "no-size");
    }
    if (sscanf(buf, "%" SCNu64, &g_size) != 1) {
        errno = 0;
        return fail("dev", "bad-size");
    }
    g_size *= 512;
    if (g_size < BLK * 64) {
        errno = 0;
        return fail("dev", "too-small");
    }
    printf("FEMU-CHECK dev ok size=%" PRIu64 "\n", g_size);
    fflush(stdout);
    return 0;
}

static int check_kvdev(void)
{
    if (!wait_node("/dev/ng0n1", S_IFCHR)) {
        return fail("kvdev", "no-generic-node");
    }
    return ok("kvdev");
}

/* each FEMU mode names its controller: vSSD0, vZNSSD0 and so on */
static int check_serial(void)
{
    char buf[64];

    if (!read_line("/sys/class/nvme/nvme0/serial", buf, sizeof(buf))) {
        return fail("serial", "no-serial");
    }
    if (strcmp(buf, g_serial)) {
        errno = 0;
        return fail("serial", "serial-differs");
    }
    return ok("serial");
}

/*
 * The chip name in /proc/interrupts is PCI-MSI on Linux 6.1 for MSI-X
 * too, and PCI-MSIX later, so the vector mode comes from sysfs.
 */
static bool irq_is_msix(int irq)
{
    char path[80];
    char buf[16];

    snprintf(path, sizeof(path),
             "/sys/class/nvme/nvme0/device/msi_irqs/%d", irq);
    return read_line(path, buf, sizeof(buf)) && !strcmp(buf, "msix");
}

/* interrupts of the MSI-X vector of I/O queue @q, or -1 without one */
static long long irq_count(int q)
{
    FILE *f = fopen("/proc/interrupts", "r");
    char line[512];
    char name[16];
    long long n = -1;

    if (!f) {
        return -1;
    }
    snprintf(name, sizeof(name), "nvme0q%d\n", q);
    while (fgets(line, sizeof(line), f)) {
        char *p = strchr(line, ':');

        if (!p || !strstr(line, name) || !irq_is_msix(atoi(line))) {
            continue;
        }
        n = 0;
        /* one count per CPU column, up to the chip name */
        for (p++; ; ) {
            long long v;
            int used;

            if (sscanf(p, " %lld%n", &v, &used) != 1) {
                break;
            }
            n += v;
            p += used;
        }
    }
    fclose(f);
    return n;
}

static bool irq_ok(void)
{
    return irq_count(1) >= 0 && irq_count(2) >= 0;
}

/* hardware queue @hctx serves exactly CPU @cpu */
static bool hctx_cpu(int hctx, const char *cpu)
{
    char path[64];
    char buf[16];

    snprintf(path, sizeof(path), "/sys/block/nvme0n1/mq/%d/cpu_list", hctx);
    return read_line(path, buf, sizeof(buf)) && !strcmp(buf, cpu);
}

static int check_queues(bool blk)
{
    const char *name = blk ? "queues" : "irq";
    char buf[16];
    DIR *d;
    struct dirent *e;
    int n = 0;

    if (!read_line("/sys/devices/system/cpu/online", buf, sizeof(buf)) ||
        strcmp(buf, "0-1")) {
        errno = 0;
        return fail(name, "not-two-cpus");
    }
    if (blk) {
        d = opendir("/sys/block/nvme0n1/mq");
        if (!d) {
            return fail(name, "no-mq");
        }
        while ((e = readdir(d))) {
            n += e->d_name[0] != '.';
        }
        closedir(d);
        /*
         * One hardware queue per CPU, in either order: Linux 7.x spreads
         * the CPUs over the vectors with new code and gives hctx 0 to
         * CPU 1. The data check needs only both queues busy.
         */
        if (n != 2 || !((hctx_cpu(0, "0") && hctx_cpu(1, "1")) ||
                        (hctx_cpu(0, "1") && hctx_cpu(1, "0")))) {
            char c0[16] = "none";
            char c1[16] = "none";
            char why[64];

            read_line("/sys/block/nvme0n1/mq/0/cpu_list", c0, sizeof(c0));
            read_line("/sys/block/nvme0n1/mq/1/cpu_list", c1, sizeof(c1));
            snprintf(why, sizeof(why), "queue-cpu-map hctx=%d q0=%s q1=%s",
                     n, c0, c1);
            errno = 0;
            return fail(name, why);
        }
    }
    if (!irq_ok()) {
        errno = 0;
        return fail(name, "no-msix-q1-q2");
    }
    return ok(name);
}

/* the bytes of block @lba in @epoch: no zero word, unique per block */
static void fill(uint64_t *p, uint64_t lba, uint64_t epoch)
{
    uint64_t x = lba * 0x9E3779B97F4A7C15ull ^ (epoch + 1) * 0xC2B2AE3D27D4EB4Full;
    size_t i;

    for (i = 0; i < BLK / 8; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        p[i] = x | 1;
    }
}

typedef struct Job {
    int cpu;
    int fd;
    uint64_t first;
    uint64_t nblk;
    uint64_t epoch;
    bool even_only;
    bool write;
    const uint8_t *epochs;      /* the epoch each block holds, for reads */
    int err;
    int bad;
} Job;

static void *run_job(void *opaque)
{
    Job *j = opaque;
    uint64_t *buf;
    uint64_t *want;
    uint64_t b;

    cpu_set_t set;

    CPU_ZERO(&set);
    CPU_SET(j->cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set)) {
        j->err = errno;
        return NULL;
    }
    if (posix_memalign((void **)&buf, BLK, BLK) ||
        posix_memalign((void **)&want, BLK, BLK)) {
        j->err = ENOMEM;
        return NULL;
    }
    for (b = j->first; b < j->first + j->nblk; b++) {
        off_t off = (off_t)b * BLK;

        if (j->write) {
            if (j->even_only && (b & 1)) {
                continue;
            }
            fill(buf, b, j->epoch);
            if (pwrite(j->fd, buf, BLK, off) != BLK) {
                j->err = errno ? errno : EIO;
                break;
            }
        } else {
            if (pread(j->fd, buf, BLK, off) != BLK) {
                j->err = errno ? errno : EIO;
                break;
            }
            fill(want, b, j->epochs[b]);
            if (memcmp(buf, want, BLK)) {
                j->bad++;
                break;
            }
        }
    }
    free(buf);
    free(want);
    return NULL;
}

/* @write or verify every block with THREADS threads; 0 or -errno */
static int pass(int fd, uint64_t nblk, uint64_t epoch, bool even_only,
                bool write, const uint8_t *epochs, int *bad)
{
    pthread_t t[THREADS];
    Job j[THREADS];
    uint64_t per = nblk / THREADS;
    int i;
    int err = 0;

    for (i = 0; i < THREADS; i++) {
        j[i] = (Job) {
            .cpu = i, .fd = fd, .first = per * i,
            .nblk = i == THREADS - 1 ? nblk - per * i : per,
            .epoch = epoch, .even_only = even_only, .write = write,
            .epochs = epochs,
        };
        if (pthread_create(&t[i], NULL, run_job, &j[i])) {
            return -EAGAIN;
        }
    }
    for (i = 0; i < THREADS; i++) {
        pthread_join(t[i], NULL);
        if (j[i].err && !err) {
            err = -j[i].err;
        }
        *bad += j[i].bad;
    }
    return err;
}

/*
 * Epoch 0 writes every block; epochs 1 and 2 write the even blocks
 * again, so bbssd lines hold valid and invalid pages and GC runs. Every
 * block is read back after each epoch. O_DIRECT keeps the page cache
 * out, so each read reaches the device.
 */
static int check_data(void)
{
    uint64_t nblk = g_size / BLK;
    uint8_t *epochs = calloc(nblk, 1);
    int fd = open("/dev/nvme0n1", O_RDWR | O_DIRECT);
    long long q1 = irq_count(1);
    long long q2 = irq_count(2);
    uint64_t e;
    uint64_t b;
    int bad = 0;
    int err;

    if (fd < 0 || !epochs) {
        return fail("data", "open");
    }
    for (e = 0; e < 3; e++) {
        err = pass(fd, nblk, e, e > 0, true, NULL, &bad);
        if (!err && fsync(fd)) {
            err = -errno;
        }
        if (err) {
            errno = -err;
            return fail("data", "write");
        }
        for (b = 0; b < nblk; b++) {
            if (e == 0 || !(b & 1)) {
                epochs[b] = e;
            }
        }
        err = pass(fd, nblk, 0, false, false, epochs, &bad);
        if (err) {
            errno = -err;
            return fail("data", "read");
        }
        if (bad) {
            errno = 0;
            return fail("data", "bytes-differ");
        }
    }
    close(fd);
    free(epochs);
    /* each worker runs on its own CPU, so each queue completes its I/O */
    q1 = irq_count(1) - q1;
    q2 = irq_count(2) - q2;
    printf("FEMU-CHECK data irq q1=%lld q2=%lld\n", q1, q2);
    if (q1 < 256 || q2 < 256) {
        errno = 0;
        return fail("data", "idle-queue");
    }
    return ok("data");
}

/*
 * The last direct pass left epoch 2 on even blocks and 0 on odd ones.
 * Overwrite a sector on each side of a page boundary through the cache.
 * Use blocks 1 and 4 as guards, and read back through the other path.
 */
static int check_buffered(void)
{
    uint64_t want[4 * BLK / 8] __attribute__((aligned(BLK)));
    uint64_t got[4 * BLK / 8] __attribute__((aligned(BLK)));
    uint8_t patch[1024];
    int direct = open("/dev/nvme0n1", O_RDWR | O_DIRECT);
    int cached = open("/dev/nvme0n1", O_RDWR);
    int lba;

    if (direct < 0 || cached < 0 || strcmp(g_serial, "vNoSSD0") ||
        g_size != 64 * 1024 * 1024 || ioctl(direct, NVME_IOCTL_ID) != 1 ||
        ioctl(direct, BLKSSZGET, &lba) || lba != 512) {
        return fail("buffered", "geometry");
    }
    for (int i = 0; i < 4; i++) {
        fill(want + i * BLK / 8, i + 1, i % 2 ? 2 : 0);
    }
    memset(patch, 0x53, 512);
    memset(patch + 512, 0x97, 512);
    if (pwrite(cached, patch, sizeof(patch), 3 * BLK - 512) != sizeof(patch) ||
        fsync(cached)) {
        return fail("buffered", "write");
    }
    memcpy((uint8_t *)want + 2 * BLK - 512, patch, sizeof(patch));
    if (pread(direct, got, sizeof(got), BLK) != sizeof(got) ||
        memcmp(got, want, sizeof(got))) {
        return fail("buffered", "direct-read");
    }
    if (pread(cached, got, sizeof(got), BLK) != sizeof(got) ||
        memcmp(got, want, sizeof(got))) {
        return fail("buffered", "prime");
    }
    fill(want + BLK / 8, 2, 3);
    if (pwrite(direct, want + BLK / 8, BLK, 2 * BLK) != BLK ||
        fsync(direct)) {
        return fail("buffered", "direct-write");
    }
    if (pread(cached, got, sizeof(got), BLK) != sizeof(got) ||
        memcmp(got, want, sizeof(got))) {
        return fail("buffered", "cached-read");
    }
    close(cached);
    close(direct);
    return ok("buffered");
}

/* the zone that holds @sector; false on a failed report */
static bool zone_at(int fd, uint64_t sector, struct blk_zone *z,
                    uint32_t *flags)
{
    struct {
        struct blk_zone_report r;
        struct blk_zone z;
    } rep = { .r = { .sector = sector, .nr_zones = 1 } };

    if (ioctl(fd, BLKREPORTZONE, &rep) || rep.r.nr_zones != 1) {
        return false;
    }
    *z = rep.z;
    if (flags) {
        *flags = rep.r.flags;
    }
    return true;
}

static bool zone0(int fd, struct blk_zone *z)
{
    return zone_at(fd, 0, z, NULL);
}

/* @n blocks of @epoch from byte @base */
static int zone_write_n(int fd, off_t base, uint64_t n, uint64_t epoch)
{
    uint64_t *buf;
    uint64_t b;

    if (posix_memalign((void **)&buf, BLK, BLK)) {
        return -ENOMEM;
    }
    for (b = 0; b < n; b++) {
        fill(buf, b, epoch);
        if (pwrite(fd, buf, BLK, base + (off_t)b * BLK) != BLK) {
            free(buf);
            return errno ? -errno : -EIO;
        }
    }
    free(buf);
    return 0;
}

static int zone_write(int fd, uint64_t epoch)
{
    return zone_write_n(fd, 0, ZONE_BLKS, epoch);
}

static int zone_verify_n(int fd, off_t base, uint64_t n, uint64_t epoch)
{
    uint64_t *buf;
    uint64_t *want;
    uint64_t b;
    int r = 0;

    if (posix_memalign((void **)&buf, BLK, BLK) ||
        posix_memalign((void **)&want, BLK, BLK)) {
        return -1;
    }
    for (b = 0; b < n && !r; b++) {
        fill(want, b, epoch);
        if (pread(fd, buf, BLK, base + (off_t)b * BLK) != BLK ||
            memcmp(buf, want, BLK)) {
            r = -1;
        }
    }
    free(buf);
    free(want);
    return r;
}

static int zone_verify(int fd, uint64_t epoch)
{
    return zone_verify_n(fd, 0, ZONE_BLKS, epoch);
}

/*
 * One I/O command on namespace 1 through passthru, @len bytes at LBA
 * @slba. Returns the NVMe status without DNR (0 is success), or -1 for
 * a transport error. Passthru errors are quiet, so an expected failure
 * prints no block layer I/O error.
 */
static int io_cmd(int fd, uint8_t opc, uint64_t slba, void *data,
                  uint32_t len, int lbasz, uint32_t cdw12, uint32_t cdw13)
{
    struct nvme_passthru_cmd c = { 0 };
    int r;

    c.opcode = opc;
    c.nsid = 1;
    c.addr = (uintptr_t)data;
    c.data_len = len;
    c.cdw10 = (uint32_t)slba;
    c.cdw11 = (uint32_t)(slba >> 32);
    c.cdw12 = len ? (len / lbasz - 1) | cdw12 : cdw12;
    c.cdw13 = cdw13;
    r = ioctl(fd, NVME_IOCTL_IO_CMD, &c);
    return r < 0 ? -1 : (r & 0x7ff);
}

#define NVME_SC_ZONE_FULL   0x1b9   /* SCT 1h, SC B9h: Zone Is Full */

/*
 * Zone 1, written to its capacity: the zone is Full, the bytes read
 * back, and a passthru write into it fails with Zone Is Full. The block
 * layer of Linux 6.10 and later stops a plain write to a Full zone
 * before the device sees it, so passthru is the one way to test the
 * device. The reduced-capacity tests also finish zone 2.
 */
static int zone_fill(int fd, struct blk_zone *z0)
{
    struct blk_zone z;
    uint32_t flags = 0;
    uint64_t n;
    uint64_t *buf;
    int lbasz = 0;
    int err;

    if (!zone_at(fd, z0->start + z0->len, &z, &flags)) {
        return fail("zone", "report-1");
    }
    if (!(flags & BLK_ZONE_REP_CAPACITY) || !z.capacity ||
        z.capacity % (BLK / 512) || z.wp != z.start) {
        errno = 0;
        return fail("zone", "zone-1-not-empty");
    }
    n = z.capacity * 512 / BLK;
    err = zone_write_n(fd, (off_t)z.start * 512, n, 3);
    if (err) {
        errno = -err;
        return fail("zone", "fill");
    }
    if (!zone_at(fd, z.start, &z, NULL) || z.cond != BLK_ZONE_COND_FULL) {
        errno = 0;
        return fail("zone", "not-full");
    }
    if (zone_verify_n(fd, (off_t)z.start * 512, n, 3)) {
        errno = 0;
        return fail("zone", "fill-bytes-differ");
    }
    if (posix_memalign((void **)&buf, BLK, BLK)) {
        return fail("zone", "alloc");
    }
    if (ioctl(fd, BLKSSZGET, &lbasz) || lbasz <= 0 || BLK % lbasz) {
        free(buf);
        return fail("zone", "lba-size");
    }
    fill(buf, 0, 4);
    err = io_cmd(fd, 0x01, z.start * 512 / lbasz, buf, BLK, lbasz, 0, 0);
    free(buf);
    if (err != NVME_SC_ZONE_FULL) {
        printf("FEMU-CHECK zone write-into-full status=0x%x\n", err);
        errno = 0;
        return fail("zone", "write-into-full");
    }
    printf("FEMU-CHECK zone full cap=%llu\n", (unsigned long long)n);
    return 0;
}

/* Linux reports 512-byte sectors even on a namespace with 4 KiB LBAs. */
#define ZONE_SECTORS 8192
#define CAP_SECTORS  6144

static int zone_geometry(int fd, int expected_lba, unsigned int capacity)
{
    unsigned int nr;
    int lba;

    if (strcmp(g_serial, "vZNSSD0") || ioctl(fd, NVME_IOCTL_ID) != 1 ||
        ioctl(fd, BLKSSZGET, &lba) || lba != expected_lba ||
        g_size != 64 * 1024 * 1024 || ioctl(fd, BLKGETNRZONES, &nr) ||
        nr != 16) {
        return fail("zone", "namespace-geometry");
    }
    for (unsigned int i = 0; i < nr; i++) {
        struct blk_zone z;
        uint32_t flags;

        if (!zone_at(fd, i * ZONE_SECTORS, &z, &flags) ||
            !(flags & BLK_ZONE_REP_CAPACITY) || z.start != i * ZONE_SECTORS ||
            z.len != ZONE_SECTORS || z.capacity != capacity ||
            z.type != BLK_ZONE_TYPE_SEQWRITE_REQ ||
            z.cond != BLK_ZONE_COND_EMPTY || z.wp != z.start) {
            return fail("zone", "initial-geometry");
        }
    }
    return 0;
}

/* Use passthrough for refusals so we can distinguish both NVMe statuses. */
static bool open_refused(int fd, int lba, uint64_t sector, int expected)
{
    struct blk_zone z;
    int status = io_cmd(fd, 0x79, sector * 512 / lba, NULL, 0, lba, 0, 3);

    printf("FEMU-OPEN sector=%" PRIu64 " status=0x%x\n", sector, status);
    return status == expected && zone_at(fd, sector, &z, NULL) &&
           z.start == sector && z.cond == BLK_ZONE_COND_EMPTY && z.wp == sector;
}

static int zone_resources(int fd, int lba)
{
    struct blk_zone_range zones[4];
    struct blk_zone_range all = {
        .sector = 4 * ZONE_SECTORS, .nr_sectors = 4 * ZONE_SECTORS,
    };
    char buf[32];

    for (unsigned int i = 0; i < 4; i++) {
        zones[i].sector = all.sector + i * ZONE_SECTORS;
        zones[i].nr_sectors = ZONE_SECTORS;
    }
    if (!read_line("/sys/block/nvme0n1/queue/max_open_zones",
                   buf, sizeof(buf)) || strcmp(buf, "1") ||
        !read_line("/sys/block/nvme0n1/queue/max_active_zones",
                   buf, sizeof(buf)) || strcmp(buf, "2")) {
        return fail("resources", "queue-limits");
    }
    /* Write before Close so the zone stays active. */
    if (ioctl(fd, BLKOPENZONE, &zones[0]) ||
        zone_write_n(fd, zones[0].sector * 512, 1, 6) ||
        !open_refused(fd, lba, zones[1].sector, 0x1be) ||
        ioctl(fd, BLKCLOSEZONE, &zones[0]) ||
        ioctl(fd, BLKOPENZONE, &zones[1])) {
        return fail("resources", "close-retry");
    }
    if (zone_write_n(fd, zones[1].sector * 512, 1, 7) ||
        ioctl(fd, BLKCLOSEZONE, &zones[1]) ||
        !open_refused(fd, lba, zones[2].sector, 0x1bd) ||
        ioctl(fd, BLKFINISHZONE, &zones[0]) ||
        ioctl(fd, BLKOPENZONE, &zones[2]) ||
        zone_verify_n(fd, zones[0].sector * 512, 1, 6)) {
        return fail("resources", "finish-retry");
    }
    if (zone_write_n(fd, zones[2].sector * 512, 1, 8) ||
        ioctl(fd, BLKCLOSEZONE, &zones[2]) ||
        !open_refused(fd, lba, zones[3].sector, 0x1bd) ||
        ioctl(fd, BLKRESETZONE, &zones[1]) ||
        ioctl(fd, BLKOPENZONE, &zones[3]) ||
        zone_verify_n(fd, zones[2].sector * 512, 1, 8)) {
        return fail("resources", "reset-retry");
    }
    if (ioctl(fd, BLKRESETZONE, &all)) {
        return fail("resources", "cleanup");
    }
    return zone_geometry(fd, lba, CAP_SECTORS) || ok("resources");
}

/* Keep the two reports separate. Linux synthesizes the WP of a Full zone. */
static int zone_finish_reports(int fd)
{
    struct blk_zone_range range = {
        .sector = 2 * ZONE_SECTORS, .nr_sectors = ZONE_SECTORS,
    };
    off_t base = range.sector * 512;
    uint64_t raw[BLK / 8] __attribute__((aligned(BLK))) = { 0 };
    int err = zone_write_n(fd, base, 1, 5);

    if (err) {
        errno = -err;
        return fail("zone", "finish-write");
    }
    if (ioctl(fd, BLKFINISHZONE, &range)) {
        return fail("zone", errno == ENOTTY || errno == EOPNOTSUPP ?
                    "finish-unsupported" : "finish");
    }
    if (zone_verify_n(fd, base, 1, 5)) {
        return fail("zone", "finish-prefix");
    }
    /* Zone Management Receive, Report Zones. CDW12 counts dwords. */
    if (io_cmd(fd, 0x7a, 0, raw, BLK, 4, 0, 0) || le64toh(raw[0]) != 16) {
        return fail("zone", "raw-report");
    }
    for (unsigned int i = 1; i <= 3; i++) {
        const uint64_t *d = raw + (i + 1) * 8; /* 64-byte header and entries */
        struct blk_zone z;
        uint32_t flags;

        if (!zone_at(fd, i * ZONE_SECTORS, &z, &flags)) {
            return fail("zone", "linux-report");
        }
        printf("FEMU-ZONE linux %u %u %u %llu %llu %llu %llu\n",
               i, flags & BLK_ZONE_REP_CAPACITY, z.cond, z.start, z.len,
               z.capacity, z.wp);
        printf("FEMU-ZONE raw %u %u %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
               i, (unsigned int)(le64toh(d[0]) >> 12) & 15,
               le64toh(d[2]), le64toh(d[1]), le64toh(d[3]));
    }
    return 0;
}

static int admin(int fd, uint8_t opc, uint32_t nsid, uint32_t cdw10,
                 uint32_t cdw11, void *data, uint32_t len, uint32_t *result)
{
    struct nvme_admin_cmd c = { 0 };
    int r;

    c.opcode = opc;
    c.nsid = nsid;
    c.cdw10 = cdw10;
    c.cdw11 = cdw11;
    c.addr = (uintptr_t)data;
    c.data_len = len;
    r = ioctl(fd, NVME_IOCTL_ADMIN_CMD, &c);
    if (result) {
        *result = c.result;
    }
    return r;
}

/* Append always targets the zone start. CQE DW0 and DW1 give placement. */
static bool append_at(int fd, uint64_t start, int lba, uint32_t bytes,
                      uint64_t epoch, uint64_t expected)
{
    uint64_t *data;
    struct nvme_passthru_cmd64 cmd = {
        .opcode = 0x7d, .nsid = 1, .data_len = bytes,
        .cdw10 = start, .cdw11 = start >> 32, .cdw12 = bytes / lba - 1,
    };
    int status;

    if (posix_memalign((void **)&data, BLK, bytes)) {
        return false;
    }
    for (unsigned int i = 0; i < bytes / BLK; i++) {
        fill(data + i * BLK / 8, i, epoch);
    }
    cmd.addr = (uintptr_t)data;
    status = ioctl(fd, NVME_IOCTL_IO64_CMD, &cmd);
    free(data);
    printf("FEMU-APPEND bytes=%u status=%d lba=%llu\n", bytes, status,
           (unsigned long long)cmd.result);
    return !status && cmd.result == expected;
}

static int check_append_io(int fd, int lba, unsigned int limit, bool over)
{
    struct blk_zone z;
    struct blk_zone_range range = {
        .sector = ZONE_SECTORS, .nr_sectors = ZONE_SECTORS,
    };
    uint64_t start = range.sector * 512 / lba;

    if (limit < BLK || limit > 128 * 1024 || limit % BLK) {
        return fail("append", "queue-limit");
    }
    if (over) {
        void *data;
        int sc;

        if (posix_memalign(&data, BLK, limit + lba)) {
            return fail("append", "alloc");
        }
        memset(data, 0xa5, limit + lba);
        sc = io_cmd(fd, 0x7d, start, data, limit + lba, lba, 0, 0);
        free(data);
        printf("FEMU-OVER bytes=%u status=%d\n", limit + lba, sc);
        /* Invalid Field, with no write pointer movement. */
        if (sc != 2 || !zone_at(fd, range.sector, &z, NULL) ||
            z.cond != BLK_ZONE_COND_EMPTY || z.wp != range.sector) {
            return fail("append", "over-limit");
        }
    }
    if (!append_at(fd, start, lba, limit, 9, start) ||
        !append_at(fd, start, lba, BLK, 10, start + limit / lba)) {
        return fail("append", "placement");
    }
    if (!zone_at(fd, range.sector, &z, NULL) ||
        z.wp != range.sector + (limit + BLK) / 512 ||
        zone_verify_n(fd, range.sector * 512, limit / BLK, 9) ||
        zone_verify_n(fd, range.sector * 512 + limit, 1, 10)) {
        return fail("append", "readback");
    }
    if (ioctl(fd, BLKRESETZONE, &range)) {
        return fail("append", "reset");
    }
    return 0;
}

/* Linux can cap the queue limit even when Identify reports a larger ZASL. */
static int check_append_limit(int fd, int lba)
{
    uint8_t id[BLK] __attribute__((aligned(BLK))) = { 0 };
    char bytes[32];
    unsigned int mdts, limit;
    int ctl = open("/dev/nvme0", O_RDWR);

    if (ctl < 0 || admin(ctl, 0x06, 0, 1, 0, id, BLK, NULL)) {
        return fail("append", "identify-ctrl");
    }
    mdts = id[77];
    memset(id, 0xff, sizeof(id));
    /* Identify I/O Command Set specific Controller, CSI Zoned. */
    if (admin(ctl, 0x06, 0, 6, 2 << 24, id, BLK, NULL)) {
        return fail("append", "identify-zns");
    }
    close(ctl);
    if (!read_line("/sys/block/nvme0n1/queue/zone_append_max_bytes",
                   bytes, sizeof(bytes)) || sscanf(bytes, "%u", &limit) != 1) {
        return fail("append", "queue-limit");
    }
    if (check_append_io(fd, lba, limit, id[0] && mdts > id[0])) {
        return 1;
    }
    printf("FEMU-CHECK append ok mdts=%u zasl=%u bytes=%s\n",
           mdts, id[0], bytes);
    return 0;
}

/*
 * Zone 0: sequential writes move the write pointer, the data reads back,
 * a reset moves the pointer back, and a second epoch writes again. Then
 * zone 1 is written to its capacity (zone_fill).
 */
static int check_zone(int lba, unsigned int capacity)
{
    char buf[32];
    struct blk_zone z;
    struct blk_zone_range range;
    int fd = open("/dev/nvme0n1", O_RDWR | O_DIRECT);
    int err;

    if (fd < 0) {
        return fail("zone", "open");
    }
    if (!read_line("/sys/block/nvme0n1/queue/zoned", buf, sizeof(buf)) ||
        strcmp(buf, "host-managed")) {
        errno = 0;
        return fail("zone", "not-host-managed");
    }
    if (zone_geometry(fd, lba, capacity) || check_append_limit(fd, lba) ||
        zone_geometry(fd, lba, capacity) ||
        (capacity < ZONE_SECTORS && zone_resources(fd, lba))) {
        return 1;
    }
    if (!zone0(fd, &z)) {
        return fail("zone", "report");
    }
    range = (struct blk_zone_range) { .sector = z.start, .nr_sectors = z.len };
    if (ioctl(fd, BLKRESETZONE, &range)) {
        return fail("zone", "reset");
    }
    err = zone_write(fd, 1);
    if (err) {
        errno = -err;
        return fail("zone", "write");
    }
    if (!zone0(fd, &z) || z.wp != z.start + ZONE_BLKS * BLK / 512) {
        errno = 0;
        return fail("zone", "wp-after-write");
    }
    if (zone_verify(fd, 1)) {
        errno = 0;
        return fail("zone", "bytes-differ");
    }
    if (ioctl(fd, BLKRESETZONE, &range)) {
        return fail("zone", "reset");
    }
    if (!zone0(fd, &z) || z.wp != z.start) {
        errno = 0;
        return fail("zone", "wp-after-reset");
    }
    err = zone_write(fd, 2);
    if (err || zone_verify(fd, 2)) {
        errno = -err;
        return fail("zone", "rewrite");
    }
    if (zone_fill(fd, &z) ||
        (capacity < ZONE_SECTORS && zone_finish_reports(fd))) {
        return 1;
    }
    close(fd);
    return ok("zone");
}

#define FDP_NRUH    4       /* fdp.nruh of the host's femu-subsys */

/* RUAMW of each placement handle, from I/O Management Receive */
static int ruh_status(int fd, uint64_t ruamw[FDP_NRUH], uint16_t *nruhsd)
{
    struct nvme_passthru_cmd c = { 0 };
    uint8_t st[16 + 32 * FDP_NRUH] __attribute__((aligned(8)));
    int i;

    memset(st, 0, sizeof(st));
    c.opcode = 0x12;
    c.nsid = 1;
    c.cdw10 = 1;                        /* RUH Status */
    c.cdw11 = sizeof(st) / 4 - 1;
    c.addr = (uintptr_t)st;
    c.data_len = sizeof(st);
    if (ioctl(fd, NVME_IOCTL_IO_CMD, &c)) {
        return -1;
    }
    memcpy(nruhsd, st + 14, 2);
    for (i = 0; i < FDP_NRUH; i++) {
        uint16_t pid;

        memcpy(&pid, st + 16 + 32 * i, 2);
        if (pid != i) {
            return -1;
        }
        memcpy(&ruamw[i], st + 16 + 32 * i + 8, 8);
    }
    return 0;
}

/*
 * FDP: Identify says FDP is supported, the FDP feature of the namespace's
 * endurance group is on, RUH Status has FDP_NRUH handles, and a write
 * with directive type 2 (data placement), placement handle 1 uses only
 * the RU of handle 1.
 */
static int check_fdp(void)
{
    uint8_t *id;
    uint32_t ctratt;
    uint32_t res = 0;
    uint16_t endgid;
    uint16_t nruhsd = 0;
    uint64_t before[FDP_NRUH];
    uint64_t after[FDP_NRUH];
    int lbasz = 0;
    int ctl = open("/dev/nvme0", O_RDWR);
    int fd = open("/dev/nvme0n1", O_RDWR);
    int i;

    if (ctl < 0 || fd < 0 || posix_memalign((void **)&id, BLK, BLK)) {
        return fail("fdp", "open");
    }
    if (admin(ctl, 0x06, 0, 1, 0, id, BLK, NULL)) {
        return fail("fdp", "identify-ctrl");
    }
    memcpy(&ctratt, id + 96, 4);
    if (!(ctratt & (1u << 19))) {
        errno = 0;
        return fail("fdp", "no-fdps");
    }
    if (admin(ctl, 0x06, 1, 0, 0, id, BLK, NULL)) {
        return fail("fdp", "identify-ns");
    }
    memcpy(&endgid, id + 102, 2);
    if (!endgid) {
        errno = 0;
        return fail("fdp", "no-endgid");
    }
    if (admin(ctl, 0x0a, 0, 0x1d, endgid, NULL, 0, &res)) {
        return fail("fdp", "get-feature");
    }
    if (!(res & 1)) {
        errno = 0;
        return fail("fdp", "fdpe-off");
    }
    if (ruh_status(fd, before, &nruhsd) || nruhsd != FDP_NRUH) {
        errno = 0;
        return fail("fdp", "ruh-status");
    }
    if (ioctl(fd, BLKSSZGET, &lbasz) || lbasz <= 0 || BLK % lbasz) {
        return fail("fdp", "lba-size");
    }
    memset(id, 0x5a, BLK);
    /* DTYPE 2 (data placement) in CDW12, DSPEC handle 1 in CDW13 */
    if (io_cmd(fd, 0x01, 0, id, BLK, lbasz, 2u << 20, 1u << 16)) {
        errno = 0;
        return fail("fdp", "placed-write");
    }
    memset(id, 0, BLK);
    if (io_cmd(fd, 0x02, 0, id, BLK, lbasz, 0, 0) || id[0] != 0x5a ||
        memcmp(id, id + 1, BLK - 1)) {
        errno = 0;
        return fail("fdp", "placed-bytes-differ");
    }
    nruhsd = 0;
    if (ruh_status(fd, after, &nruhsd) || nruhsd != FDP_NRUH) {
        errno = 0;
        return fail("fdp", "ruh-status-2");
    }
    for (i = 0; i < FDP_NRUH; i++) {
        if ((i == 1) != (after[i] < before[i]) ||
            (i != 1 && after[i] != before[i])) {
            printf("FEMU-CHECK fdp ruamw h%d %llu to %llu\n", i,
                   (unsigned long long)before[i],
                   (unsigned long long)after[i]);
            errno = 0;
            return fail("fdp", "wrong-handle");
        }
    }
    printf("FEMU-CHECK fdp handle-1 ruamw %llu to %llu\n",
           (unsigned long long)before[1], (unsigned long long)after[1]);
    free(id);
    close(fd);
    close(ctl);
    return ok("fdp");
}

/*
 * One KV command. Returns the NVMe status without DNR (0 is success),
 * or -1 for a transport error; @result gets completion Dword 0.
 */
static int kv_cmd(int fd, uint8_t opc, const char *key, void *data,
                  uint32_t len, uint32_t *result)
{
    struct nvme_passthru_cmd c = { 0 };
    uint8_t k[16] = { 0 };
    size_t kl = strlen(key);
    int r;

    memcpy(k, key, kl);
    c.opcode = opc;
    c.nsid = 1;
    memcpy(&c.cdw2, k, 4);
    memcpy(&c.cdw3, k + 4, 4);
    memcpy(&c.cdw14, k + 8, 4);
    memcpy(&c.cdw15, k + 12, 4);
    c.cdw10 = len;
    c.cdw11 = kl;
    c.addr = (uintptr_t)data;
    c.data_len = len;
    r = ioctl(fd, NVME_IOCTL_IO_CMD, &c);
    *result = c.result;
    return r < 0 ? -1 : (r & 0x7ff);
}

/* STORE, RETRIEVE equal bytes, DELETE, then RETRIEVE gives 87h */
static int check_kv(void)
{
    uint64_t val[BLK / 8];
    uint64_t got[BLK / 8];
    int fd = open("/dev/ng0n1", O_RDWR);
    uint32_t res;
    int st;

    if (fd < 0) {
        return fail("kv", "open");
    }
    fill(val, 7, 1);
    if (kv_cmd(fd, 0x01, "femu-key-1", val, sizeof(val), &res)) {
        return fail("kv", "store");
    }
    memset(got, 0, sizeof(got));
    if (kv_cmd(fd, 0x02, "femu-key-1", got, sizeof(got), &res)) {
        return fail("kv", "retrieve");
    }
    /* Dword 0 of RETRIEVE holds the full length of the value */
    if (res != sizeof(val)) {
        errno = 0;
        return fail("kv", "value-length");
    }
    if (memcmp(val, got, sizeof(val))) {
        errno = 0;
        return fail("kv", "bytes-differ");
    }
    if (kv_cmd(fd, 0x10, "femu-key-1", NULL, 0, &res)) {
        return fail("kv", "delete");
    }
    st = kv_cmd(fd, 0x02, "femu-key-1", got, sizeof(got), &res);
    if (st != 0x87) {
        errno = 0;
        return fail("kv", "deleted-key-found");
    }
    close(fd);
    return ok("kv");
}

/* Assign queues and vectors to SC 1 before exposing its VF. */
static int check_vf(unsigned vq, unsigned vi)
{
    static const char path[] = "/sys/class/nvme/nvme0/device/sriov_numvfs";
    struct nvme_admin_cmd cmds[] = {
        { .opcode = 0x1c, .cdw10 = 0x10008, .cdw11 = vq },
        { .opcode = 0x1c, .cdw10 = 0x10108, .cdw11 = vi },
        { .opcode = 0x1c, .cdw10 = 0x10009 },
    };
    int fd = open("/dev/nvme0", O_RDWR);

    if (fd < 0) {
        return fail("vf", "open-pf");
    }
    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
        if (ioctl(fd, NVME_IOCTL_ADMIN_CMD, &cmds[i])) {
            close(fd);
            return fail("vf", "virt-mgmt");
        }
    }
    close(fd);
    fd = open(path, O_WRONLY);
    if (fd < 0) {
        return fail("vf", "sriov-numvfs");
    }
    if (write(fd, "1", 1) != 1) {
        close(fd);
        return fail("vf", "enable");
    }
    close(fd);
    if (!wait_node("/dev/nvme1", S_IFCHR) ||
        !wait_node("/sys/class/nvme/nvme1/device/physfn", S_IFDIR)) {
        return fail("vf", "missing-controller");
    }
    return ok("vf");
}

/* Feature 08h is per controller. Program both paths in the benchmark VM. */
static int coalesce_eight(void)
{
    const char *paths[] = { "/dev/nvme0", "/dev/nvme1" };
    const uint32_t value = (1u << 8) | 7u;

    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        uint32_t got;
        int fd = open(paths[i], O_RDWR);

        if (fd < 0) {
            return fail("coalesce", "open");
        }
        if (admin(fd, 0x09, 0, 0x08, value, NULL, 0, NULL) ||
            admin(fd, 0x0a, 0, 0x08, 0, NULL, 0, &got) || got != value) {
            close(fd);
            return fail("coalesce", "feature-08");
        }
        close(fd);
    }
    return ok("coalesce");
}

/*
 * fio can switch directions to enforce per-direction rate limits.
 * Replay a fixed sequence instead, with four shuffled passes per worker.
 */
static int mixed_trace(unsigned seed, unsigned worker, unsigned rate,
                       unsigned burst, unsigned start_ms, unsigned region_mb)
{
    unsigned blocks = region_mb * 256;
    unsigned requests = 4 * blocks;
    unsigned order[384 * 256];
    unsigned reads = 91750 * region_mb / 128;

    if ((region_mb != 128 && region_mb != 192 && region_mb != 384) ||
        worker >= 384 / region_mb) {
        return 1;
    }

    if (!rate || !burst || burst > requests) {
        return 1;
    }
    if (start_ms && (start_ms > 60000 || burst * 1000 % rate ||
                     requests % burst || burst == requests)) {
        return 1;
    }
    srand(seed * 3 + worker);
    if (start_ms) {
        puts("fio version 2 iolog\ndisk add\ndisk open");
    } else {
        puts("fio version 3 iolog\n0 disk add\n0 disk open");
    }
    for (unsigned i = 0; i < requests; i++) {
        unsigned slot = i % blocks;
        bool read;

        if (!slot) {
            for (unsigned j = 0; j < blocks; j++) {
                unsigned k = rand() % (j + 1);

                if (k != j) {
                    order[j] = order[k];
                }
                order[k] = worker * blocks + j;
            }
        }
        read = (unsigned)rand() % (requests - i) < reads;
        reads -= read;
        if (!start_ms) {
            printf("%" PRIu64 " ", (uint64_t)(i - i % burst) * 1000000 / rate);
        } else if (i % burst == 0) {
            /* fio 3.36 v2 waits use milliseconds since the shared epoch. */
            printf("disk wait %u 0\n", start_ms + i * 1000 / rate);
        }
        printf("disk %s %u 4096\n", read ? "read" : "write",
               order[slot] * 4096);
    }
    if (!start_ms) {
        printf("%" PRIu64 " ", (uint64_t)requests * 1000000 / rate);
    }
    puts("disk close");
    return fflush(stdout) || ferror(stdout);
}

int main(int argc, char **argv)
{
    bool kv;

    /* Benchmark helper. The guest verifies both queue maps after enable. */
    if (argc >= 6 && argc <= 8 && !strcmp(argv[1], "--mixed-trace")) {
        return mixed_trace(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]),
                           atoi(argv[5]), argc >= 7 ? atoi(argv[6]) : 0,
                           argc == 8 ? atoi(argv[7]) : 128);
    }
    if (argc == 2 && !strcmp(argv[1], "--enable-vf4")) {
        return check_vf(4, 4);
    }
    if (argc == 2 && !strcmp(argv[1], "--coalesce8")) {
        return coalesce_eight();
    }
    if (argc != 3) {
        errno = EINVAL;
        return fail("args", "usage");
    }
    g_mode = argv[1];
    g_serial = argv[2];
    kv = !strcmp(g_mode, "kv");
    if (kv) {
        return check_kvdev() || check_serial() || check_queues(false) ||
               check_kv();
    }
    if (check_dev() || check_serial() || check_queues(true)) {
        return 1;
    }
    if (!strcmp(g_mode, "zns")) {
        return check_zone(512, ZONE_SECTORS);
    }
    if (!strcmp(g_mode, "zns-cap-512")) {
        return check_zone(512, CAP_SECTORS);
    }
    if (!strcmp(g_mode, "zns-cap-4096")) {
        return check_zone(4096, CAP_SECTORS);
    }
    if (!strcmp(g_mode, "fdp") && check_fdp()) {
        return 1;
    }
    if (check_data()) {
        return 1;
    }
    if (!strcmp(g_mode, "sriov")) {
        return check_vf(3, 2);
    }
    return !strcmp(g_mode, "nossd") && check_buffered();
}
