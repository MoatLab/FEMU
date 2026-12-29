/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "system/dma.h"
#include "system/ramblock.h"
#include "exec/cpu-common.h"
#include "./nvme.h"
#include "./dsa-copy.h"

#include <dirent.h>
#include <sys/mman.h>

#if defined(HOST_X86_64) && defined(CONFIG_LINUX) && \
    __has_include("linux/idxd.h")
#include <linux/idxd.h>
#define FEMU_HAVE_DSA 1
#endif

#ifdef FEMU_HAVE_DSA

#define DSA_DEV_DIR   "/dev/dsa"
#define DSA_SYS_FMT   "/sys/bus/dsa/devices/%s/%s"
#define DSA_MAX_PORTALS 16

/*
 * A dedicated-WQ cdev allows exactly ONE open (idxd_cdev_open returns
 * -EBUSY on the second, even within one process), so WQ portals are opened
 * once into a process-global registry and shared by the pollers mapped to
 * them. MOVDIR64B from multiple threads to one portal is legal; correctness
 * only requires total in-flight <= wq size, which the static per-poller
 * slot split guarantees.
 */
typedef struct DsaWqPortal {
    char name[32];
    int fd;
    volatile void *portal;  /* MMIO portal */
    int wq_size;
    int max_batch;
    bool bof;               /* WQ has block-on-fault enabled */
} DsaWqPortal;

static DsaWqPortal dsa_portals[DSA_MAX_PORTALS];
static int dsa_nportals = -1;   /* -1: not scanned yet */
static pthread_mutex_t dsa_portal_mutex = PTHREAD_MUTEX_INITIALIZER;

/*
 * One in-flight unit: a BATCH descriptor (or a direct MEMMOVE when the
 * batch holds a single copy) plus its level-2 array and completion records,
 * all pre-allocated and pre-programmed at open.
 */
typedef struct DsaBatch {
    struct dsa_hw_desc lv1 QEMU_ALIGNED(64);
    struct dsa_hw_desc *descs;              /* lv2 array, 64B aligned */
    struct dsa_completion_record *comp;     /* lv1 completion */
    struct dsa_completion_record *dcomp;    /* lv2 completions */
    void *reqs[DSA_BATCH_MAX];
    int n_reqs;
    int n_descs;
    bool busy;
} DsaBatch;

typedef struct DsaGpaEnt {
    uint64_t gpa_page;      /* page-aligned GPA + 1 (0 = empty) */
    void *hva_page;
} DsaGpaEnt;

struct DsaCopyCtx {
    DsaWqPortal *pw;        /* shared, registry-owned; never closed here */
    int batch_cap;          /* min(DSA_BATCH_MAX, wq max_batch_size) */
    int nb;                 /* batches in the ring (= this poller's slots) */
    int head, tail;         /* busy batches: [head, tail) mod nb */
    int n_busy;
    unsigned ratio;
    unsigned credit;
    DsaBatch *open;         /* batch being filled, NULL if none */
    DsaBatch batch[DSA_BATCH_RING];
    void *slab;             /* one allocation backing descs/comps */
    bool failed;
    DsaGpaEnt gpa[DSA_GPA_CACHE];
    DsaCopyStats st;
    uint64_t st_logged;     /* ios_offloaded at the last stats print */
};

/* MOVDIR64B writes a 64B descriptor atomically to the MMIO portal. */
static inline void movdir64b(volatile void *portal, const void *desc)
{
    /*
     * MOVDIR64B (66 0F 38 F8 /r): 64B atomic descriptor write, portal in
     * rax (destination register operand), source memory [rdx]. Direct
     * stores are weakly ordered w.r.t. other stores (SDM), so a real SFENCE
     * must flush the lv2 array / completion-status resets out of the store
     * buffer before the device can DMA-read them — QEMU's smp_wmb() is
     * compiler-only on x86 and does NOT suffice.
     */
    asm volatile("sfence\n\t"
                 ".byte 0x66, 0x0f, 0x38, 0xf8, 0x02"
                 : : "a" (portal), "d" (desc) : "memory");
}

/*
 * vfio backend — for hosts whose IOMMU lacks PRS (ecap bit 29 = 0), where
 * the idxd user-WQ cdev can never bind SVA. The DSA PCI function is bound
 * to vfio-pci instead and driven directly: device bring-up through the BAR0
 * register file, portals in BAR2, and every buffer the device touches
 * DMA-mapped into the vfio container with IOVA == VA, so descriptors carry
 * plain process pointers exactly as on the SVA path. Without PRS a touch of
 * an unmapped IOVA is a hard descriptor error (no fault-and-retry), hence
 * whole regions — the descriptor slab, the SSD DRAM backend, each guest RAM
 * block — are mapped up front.
 *
 * Selected when /dev/dsa offers no usable WQ and FEMU_DSA_PCI lists the
 * functions to claim, e.g. FEMU_DSA_PCI="0000:75:01.0,0000:f2:01.0".
 */
#include <sys/ioctl.h>
#include <linux/vfio.h>

#define DSA_VFIO_MAX_DEVS  4
#define DSA_VFIO_NWQS      8        /* WQs brought up per device */

/* BAR0 register file */
#define DSA_REG_GENCAP     0x10
#define DSA_REG_WQCAP      0x20
#define DSA_REG_OFFSETS0   0x60
#define DSA_REG_GENSTS     0x90
#define DSA_REG_CMD        0xA0
#define DSA_REG_CMDSTS     0xA8
#define DSA_CMD_ENABLE_DEV (1u << 20)
#define DSA_CMD_DISABLE_DEV (2u << 20)
#define DSA_CMD_RESET_DEV  (5u << 20)
#define DSA_CMD_ENABLE_WQ  (6u << 20)
#define DSA_PORTAL_STRIDE  0x4000   /* per-WQ portal block in BAR2 */

typedef struct DsaVfioDev {
    int group_fd;
    int dev_fd;
    volatile uint8_t *bar0; /* MMIO BAR0 */
    uint64_t bar0_len;
    volatile uint8_t *bar2; /* MMIO BAR2 */
    uint64_t bar2_len;
} DsaVfioDev;

static int dsa_vfio_container = -1;
static DsaVfioDev dsa_vfio_devs[DSA_VFIO_MAX_DEVS];
static int dsa_vfio_ndevs;

/*
 * Per-RAM-block bitmap of 2M chunks already MAP_DMA'd. A GPA-cache miss must
 * guarantee its chunk is pinned, but issuing the (EEXIST) ioctl every miss
 * costs ~1-2us of syscall in the poller hot path — measured as the bulk of
 * the residual iocmd cost. Atomic test-and-set keeps it one ioctl per chunk
 * ever; a losing racer just re-maps and gets EEXIST.
 */
#define DSA_CHUNK_SHIFT 21
typedef struct DsaRamMap {
    uintptr_t base;
    uintptr_t end;
    unsigned long *bits;
} DsaRamMap;
static DsaRamMap dsa_ram_maps[4];
static pthread_mutex_t dsa_ram_map_mutex = PTHREAD_MUTEX_INITIALIZER;

static bool dsa_chunk_mapped(uintptr_t base, uintptr_t end, uintptr_t hva)
{
    DsaRamMap *m = NULL;

    for (int i = 0; i < 4; i++) {
        if (dsa_ram_maps[i].base == base) {
            m = &dsa_ram_maps[i];
            break;
        }
    }
    if (!m) {
        pthread_mutex_lock(&dsa_ram_map_mutex);
        for (int i = 0; i < 4; i++) {
            if (dsa_ram_maps[i].base == base) {
                m = &dsa_ram_maps[i];
                break;
            }
            if (!dsa_ram_maps[i].base) {
                size_t nchunks = ((end - base) >> DSA_CHUNK_SHIFT) + 1;
                dsa_ram_maps[i].bits =
                    g_malloc0(BITS_TO_LONGS(nchunks) * sizeof(long));
                dsa_ram_maps[i].end = end;
                smp_wmb();      /* bits/end visible before base publishes */
                dsa_ram_maps[i].base = base;
                m = &dsa_ram_maps[i];
                break;
            }
        }
        pthread_mutex_unlock(&dsa_ram_map_mutex);
        if (!m) {
            return false;       /* >4 RAM blocks: always take the ioctl */
        }
    }
    size_t idx = (hva - base) >> DSA_CHUNK_SHIFT;
    if (test_bit(idx, m->bits)) {
        return true;
    }
    set_bit(idx, m->bits);      /* atomic; racers fall through to EEXIST */
    return false;
}

/* MMIO BAR0 register accessors */
static inline uint32_t vr32(volatile uint8_t *bar, uint32_t off)
{
    return *(volatile uint32_t *)(bar + off); /* MMIO */
}

static inline uint64_t vr64(volatile uint8_t *bar, uint32_t off)
{
    return *(volatile uint64_t *)(bar + off); /* MMIO */
}

static inline void vw32(volatile uint8_t *bar, uint32_t off, uint32_t v)
{
    *(volatile uint32_t *)(bar + off) = v; /* MMIO */
}

static inline void vw64(volatile uint8_t *bar, uint32_t off, uint64_t v)
{
    *(volatile uint64_t *)(bar + off) = v; /* MMIO */
}

/*
 * Issue a device command and wait for completion; returns the 8-bit error
 * code (0 = success), or -1 on timeout.
 */
static int dsa_vfio_cmd(volatile uint8_t *bar0, uint32_t cmd) /* MMIO */
{
    vw32(bar0, DSA_REG_CMD, cmd);
    for (int i = 0; i < 200000; i++) {
        uint32_t sts = vr32(bar0, DSA_REG_CMDSTS);
        if (!(sts & (1u << 31))) {
            return sts & 0xff;
        }
        g_usleep(5);
    }
    return -1;
}

bool dsa_copy_map_region(void *va, uint64_t len)
{
    /*
     * MAP_DMA requires page-aligned vaddr/iova/size; widen to page bounds
     * (the partial first/last heap page just gets pinned along).
     */
    uint64_t lo = (uint64_t)va & ~4095ull;
    uint64_t hi = QEMU_ALIGN_UP((uint64_t)va + len, 4096);
    struct vfio_iommu_type1_dma_map m = {
        .argsz = sizeof(m),
        .flags = VFIO_DMA_MAP_FLAG_READ | VFIO_DMA_MAP_FLAG_WRITE,
        .vaddr = lo,
        .iova = lo,
        .size = hi - lo,
    };

    if (dsa_vfio_container < 0) {
        return true;            /* SVA path: nothing to map */
    }
    if (ioctl(dsa_vfio_container, VFIO_IOMMU_MAP_DMA, &m) == 0 ||
        errno == EEXIST) {
        return true;
    }
    femu_err("dsa-copy: vfio MAP_DMA %p+0x%" PRIx64 " failed: %s\n", va, len,
             strerror(errno));
    return false;
}

/*
 * Bring up one vfio-bound DSA function and append its WQ portals to the
 * registry. Register sequence validated on EMR DSA v1.0.
 */
static void dsa_vfio_open_device(const char *bdf)
{
    char path[256], buf[256];
    DsaVfioDev *vd = &dsa_vfio_devs[dsa_vfio_ndevs];
    ssize_t r;
    int rc;

    if (dsa_vfio_ndevs >= DSA_VFIO_MAX_DEVS) {
        return;
    }

    if (dsa_vfio_container < 0) {
        dsa_vfio_container = open("/dev/vfio/vfio", O_RDWR);
        if (dsa_vfio_container < 0) {
            femu_log("dsa-copy: no /dev/vfio/vfio (%s)\n", strerror(errno));
            return;
        }
    }

    snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/iommu_group", bdf);
    r = readlink(path, buf, sizeof(buf) - 1);
    if (r < 0) {
        femu_log("dsa-copy: %s has no iommu_group\n", bdf);
        return;
    }
    buf[r] = 0;
    snprintf(path, sizeof(path), "/dev/vfio/%s", strrchr(buf, '/') + 1);
    vd->group_fd = open(path, O_RDWR);
    if (vd->group_fd < 0) {
        femu_log("dsa-copy: open %s: %s (is %s bound to vfio-pci?)\n", path,
                 strerror(errno), bdf);
        return;
    }
    if (ioctl(vd->group_fd, VFIO_GROUP_SET_CONTAINER, &dsa_vfio_container)) {
        femu_err("dsa-copy: SET_CONTAINER %s: %s\n", bdf, strerror(errno));
        goto err_group;
    }
    /* first attached group selects the IOMMU model for the container */
    if (dsa_vfio_ndevs == 0 &&
        ioctl(dsa_vfio_container, VFIO_SET_IOMMU, VFIO_TYPE1_IOMMU)) {
        femu_err("dsa-copy: SET_IOMMU type1: %s\n", strerror(errno));
        goto err_group;
    }
    vd->dev_fd = ioctl(vd->group_fd, VFIO_GROUP_GET_DEVICE_FD, bdf);
    if (vd->dev_fd < 0) {
        femu_err("dsa-copy: GET_DEVICE_FD %s: %s\n", bdf, strerror(errno));
        goto err_group;
    }

    /* memory + bus-master enable through the vfio config region */
    {
        struct vfio_region_info ci = {
            .argsz = sizeof(ci), .index = VFIO_PCI_CONFIG_REGION_INDEX,
        };
        uint16_t pcicmd;
        if (ioctl(vd->dev_fd, VFIO_DEVICE_GET_REGION_INFO, &ci) ||
            pread(vd->dev_fd, &pcicmd, 2, ci.offset + 4) != 2) {
            femu_err("dsa-copy: %s config region: %s\n", bdf, strerror(errno));
            goto err_dev;
        }
        pcicmd |= 0x6;
        if (pwrite(vd->dev_fd, &pcicmd, 2, ci.offset + 4) != 2) {
            femu_err("dsa-copy: %s bus-master enable failed\n", bdf);
            goto err_dev;
        }
    }

    /* map the register BAR and the portal BAR */
    {
        struct vfio_region_info ri = {
            .argsz = sizeof(ri), .index = VFIO_PCI_BAR0_REGION_INDEX,
        };
        if (ioctl(vd->dev_fd, VFIO_DEVICE_GET_REGION_INFO, &ri)) {
            goto err_dev;
        }
        vd->bar0_len = ri.size;
        vd->bar0 = mmap(NULL, ri.size, PROT_READ | PROT_WRITE, MAP_SHARED,
                        vd->dev_fd, ri.offset);
        ri.index = VFIO_PCI_BAR2_REGION_INDEX;
        if (vd->bar0 == MAP_FAILED ||
            ioctl(vd->dev_fd, VFIO_DEVICE_GET_REGION_INFO, &ri)) {
            goto err_dev;
        }
        vd->bar2_len = ri.size;
        vd->bar2 = mmap(NULL, ri.size, PROT_WRITE, MAP_SHARED, vd->dev_fd,
                        ri.offset);
        if (vd->bar2 == MAP_FAILED) {
            goto err_dev;
        }
    }

    uint64_t gencap = vr64(vd->bar0, DSA_REG_GENCAP);
    uint64_t wqcap = vr64(vd->bar0, DSA_REG_WQCAP);
    uint64_t off0 = vr64(vd->bar0, DSA_REG_OFFSETS0);
    uint32_t grpcfg = (off0 & 0xffff) * 0x100;
    uint32_t wqcfg = ((off0 >> 16) & 0xffff) * 0x100;
    uint32_t wqcfg_stride = 1u << (5 + ((wqcap >> 24) & 0xf));
    int total_wq_size = wqcap & 0xffff;
    int nwqs = DSA_VFIO_NWQS;
    int wq_size = total_wq_size / nwqs;
    uint32_t lg2_xfer = (gencap >> 16) & 0x1f;
    uint32_t lg2_batch = (gencap >> 21) & 0xf;

    rc = dsa_vfio_cmd(vd->bar0, DSA_CMD_RESET_DEV);
    if (rc) {
        femu_err("dsa-copy: %s device reset failed (%d)\n", bdf, rc);
        goto err_dev;
    }

    /* one engine and two WQs per group, DPDK-style round-robin */
    for (int g = 0; g < 4; g++) {
        vw64(vd->bar0, grpcfg + g * 64 + 32, 1ull << g);
        uint64_t wqmask = 0;
        for (int w = 0; w < nwqs; w++) {
            if (w % 4 == g) {
                wqmask |= 1ull << w;
            }
        }
        vw64(vd->bar0, grpcfg + g * 64 + 0, wqmask);
    }
    for (int w = 0; w < nwqs; w++) {
        uint32_t base = wqcfg + w * wqcfg_stride;
        vw32(vd->bar0, base + 0, wq_size);
        vw32(vd->bar0, base + 4, 0);
        vw32(vd->bar0, base + 8, (1u << 4) | 1u);    /* prio 1, dedicated */
        vw32(vd->bar0, base + 12, lg2_xfer | (lg2_batch << 5));
    }

    rc = dsa_vfio_cmd(vd->bar0, DSA_CMD_ENABLE_DEV);
    if (rc || (vr32(vd->bar0, DSA_REG_GENSTS) & 0x3) != 1) {
        femu_err("dsa-copy: %s enable failed (rc=%d gensts=0x%x)\n", bdf, rc,
                 vr32(vd->bar0, DSA_REG_GENSTS));
        goto err_dev;
    }
    for (int w = 0; w < nwqs; w++) {
        rc = dsa_vfio_cmd(vd->bar0, DSA_CMD_ENABLE_WQ | w);
        if (rc) {
            femu_err("dsa-copy: %s wq%d enable failed (%d)\n", bdf, w, rc);
            nwqs = w;
            break;
        }
    }

    for (int w = 0; w < nwqs && dsa_nportals < DSA_MAX_PORTALS; w++) {
        DsaWqPortal *p = &dsa_portals[dsa_nportals++];
        snprintf(p->name, sizeof(p->name), "%.12s-q%d", bdf + 5, w);
        p->fd = -1;             /* registry-owned via vd->dev_fd */
        p->portal = vd->bar2 + (uint64_t)w * DSA_PORTAL_STRIDE;
        p->wq_size = wq_size;
        p->max_batch = 1 << lg2_batch;
        p->bof = false;         /* no PRS -> block-on-fault unavailable */
    }
    dsa_vfio_ndevs++;
    femu_log("dsa-copy: vfio %s up (%d WQs x %d slots, max_batch=%d)\n", bdf,
             nwqs, wq_size, 1 << lg2_batch);
    return;

err_dev:
    close(vd->dev_fd);
err_group:
    close(vd->group_fd);
}

static void dsa_vfio_scan(void)
{
    const char *env = getenv("FEMU_DSA_PCI");
    char *list, *tok, *save = NULL;

    if (!env || !env[0]) {
        return;
    }
    list = g_strdup(env);
    for (tok = strtok_r(list, ",", &save); tok;
         tok = strtok_r(NULL, ",", &save)) {
        dsa_vfio_open_device(tok);
    }
    g_free(list);
}

static int dsa_sysfs_read_str(const char *wq, const char *attr,
                              char *buf, int len)
{
    char path[640];
    int fd, r;

    snprintf(path, sizeof(path), DSA_SYS_FMT, wq, attr);
    fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    r = read(fd, buf, len - 1);
    close(fd);
    if (r <= 0) {
        return -1;
    }
    buf[r] = 0;
    g_strchomp(buf);
    return 0;
}

static int dsa_sysfs_read_int(const char *wq, const char *attr)
{
    char buf[32];

    if (dsa_sysfs_read_str(wq, attr, buf, sizeof(buf))) {
        return -1;
    }
    return atoi(buf);
}

/*
 * Scan /dev/dsa once and open every usable WQ (user + dedicated only:
 * MOVDIR64B writes to a shared WQ are silently discarded).
 */
static void dsa_scan_portals(void)
{
    DIR *d;
    struct dirent *e;
    char names[DSA_MAX_PORTALS][32];
    int n = 0;

    dsa_nportals = 0;
    d = opendir(DSA_DEV_DIR);
    if (!d) {
        dsa_vfio_scan();
        return;
    }
    while ((e = readdir(d)) && n < DSA_MAX_PORTALS) {
        if (strncmp(e->d_name, "wq", 2) == 0 && strlen(e->d_name) < 32) {
            snprintf(names[n], sizeof(names[n]), "%.31s", e->d_name);
            n++;
        }
    }
    closedir(d);
    for (int i = 0; i < n - 1; i++) {
        for (int j = i + 1; j < n; j++) {
            if (strcmp(names[i], names[j]) > 0) {
                char t[32];
                memcpy(t, names[i], 32);
                memcpy(names[i], names[j], 32);
                memcpy(names[j], t, 32);
            }
        }
    }

    for (int i = 0; i < n; i++) {
        char mode[32] = "", type[32] = "";
        DsaWqPortal *p = &dsa_portals[dsa_nportals];

        dsa_sysfs_read_str(names[i], "mode", mode, sizeof(mode));
        dsa_sysfs_read_str(names[i], "type", type, sizeof(type));
        if (strcmp(mode, "dedicated") || strcmp(type, "user")) {
            femu_log("dsa-copy: skipping %s (mode=%s type=%s; need "
                     "dedicated+user)\n", names[i], mode, type);
            continue;
        }
        char path[64];
        snprintf(path, sizeof(path), DSA_DEV_DIR "/%.32s", names[i]);
        p->fd = open(path, O_RDWR);
        if (p->fd < 0) {
            femu_log("dsa-copy: cannot open %s: %s\n", path,
                     strerror(errno));
            continue;
        }
        p->portal = mmap(NULL, 4096, PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                         p->fd, 0);
        if (p->portal == MAP_FAILED) {
            close(p->fd);
            continue;
        }
        snprintf(p->name, sizeof(p->name), "%.31s", names[i]);
        p->wq_size = dsa_sysfs_read_int(names[i], "size");
        if (p->wq_size <= 0) {
            p->wq_size = 16;
        }
        p->max_batch = dsa_sysfs_read_int(names[i], "max_batch_size");
        if (p->max_batch <= 0) {
            p->max_batch = DSA_BATCH_MAX;
        }
        p->bof = dsa_sysfs_read_int(names[i], "block_on_fault") == 1;
        dsa_nportals++;
    }
    if (dsa_nportals == 0) {
        dsa_vfio_scan();
    }
}

DsaCopyCtx *dsa_copy_open(int index, int nr_pollers)
{
    DsaWqPortal *pw;
    DsaCopyCtx *c;
    int sharers, budget;
    const char *ratio = getenv("FEMU_DSA_RATIO");

    pthread_mutex_lock(&dsa_portal_mutex);
    if (dsa_nportals < 0) {
        dsa_scan_portals();
    }
    pthread_mutex_unlock(&dsa_portal_mutex);
    if (dsa_nportals == 0) {
        return NULL;
    }

    /*
     * FEMU_DSA_NUMA=on: split the portal registry in half by device (they
     * are appended in FEMU_DSA_PCI order, one socket each) and map the
     * first half of the pollers to device 0, the second half to device 1.
     * With a guest-NUMA VM whose queue q belongs to vCPU q-1, this keeps
     * every DSA copy on the queue's own socket. Default: flat round-robin.
     */
    const char *numa_env = getenv("FEMU_DSA_NUMA");
    if (numa_env && !strcmp(numa_env, "on") && dsa_nportals >= 2 &&
        nr_pollers >= 2) {
        int half_p = dsa_nportals / 2;
        int half_n = nr_pollers / 2;
        int sock = ((index - 1) >= half_n) ? 1 : 0;
        int sub = (index - 1) % half_n;
        pw = &dsa_portals[sock * half_p + sub % half_p];
        sharers = half_n / half_p + (sub % half_p < half_n % half_p);
    } else {
        pw = &dsa_portals[(index - 1) % dsa_nportals];

        /*
         * Static lock-free split of the WQ's slots among the pollers mapped
         * to it: poller i -> portal (i-1) % nportals.
         */
        sharers = nr_pollers / dsa_nportals +
                  ((index - 1) % dsa_nportals < nr_pollers % dsa_nportals);
    }
    if (sharers < 1) {
        sharers = 1;
    }
    budget = pw->wq_size / sharers;
    if (budget < 1) {
        return NULL;
    }
    if (budget > DSA_BATCH_RING) {
        budget = DSA_BATCH_RING;
    }

    c = qemu_memalign(64, sizeof(*c));
    memset(c, 0, sizeof(*c));
    c->ratio = ratio ? CLAMP(atoi(ratio), 0, 100) : 100;
    c->pw = pw;
    c->nb = budget;
    c->batch_cap = MIN(DSA_BATCH_MAX, pw->max_batch);

    /*
     * One slab: per batch, DSA_BATCH_MAX lv2 descs (64B each) + lv2
     * completion records (32B) + one lv1 completion record (32B), padded so
     * every batch's lv2 array stays 64B-aligned (DSA requires the batch
     * descriptor-list address to be 64B-aligned). mlock'd: the device
     * DMA-reads lv2 arrays and writes completion records — the lv1 batch
     * descriptor has no BOF, so a fault on either fails the whole batch.
     */
    size_t per = QEMU_ALIGN_UP(DSA_BATCH_MAX * 64 + DSA_BATCH_MAX * 32 + 32,
                               64);
    /*
     * Whole pages: VFIO_IOMMU_MAP_DMA requires page-multiple size, and the
     * slab must not share its tail page with other heap data (the map pins
     * the full page).
     */
    size_t slab_len = QEMU_ALIGN_UP(c->nb * per, 4096);
    c->slab = qemu_memalign(4096, slab_len);
    memset(c->slab, 0, slab_len);
    if (mlock(c->slab, slab_len)) {
        femu_log("dsa-copy: mlock of descriptor slab failed (%s); batch "
                 "faults would be fatal\n", strerror(errno));
    }
    if (!dsa_copy_map_region(c->slab, slab_len)) {
        qemu_vfree(c->slab);
        qemu_vfree(c);
        return NULL;
    }

    for (int b = 0; b < c->nb; b++) {
        DsaBatch *bt = &c->batch[b];
        char *base = (char *)c->slab + b * per;
        bt->descs = (struct dsa_hw_desc *)base;
        bt->dcomp = (struct dsa_completion_record *)(base + DSA_BATCH_MAX * 64);
        bt->comp = (struct dsa_completion_record *)(base + DSA_BATCH_MAX * 64 +
                                                    DSA_BATCH_MAX * 32);
        /*
         * Pre-program the constant fields once (SwarmIO pattern): the hot path
         * only writes src/dst/len and resets status bytes.
         *
         * RCR policy (measured +5-8% at 4-16 KiB batches): in a BATCH, only the
         * lv1 batch descriptor needs a completion record (we poll lv1 alone to
         * learn the batch finished); the lv2 sub-descriptors' individual
         * completion records are never read, so requesting them just makes
         * the engine DMA-write N extra 32 B records. Drop RCR from descs[1..].
         * descs[0] keeps RCR because the single-copy fast path (n_descs==1)
         * submits descs[0] directly and polls its completion (repointed to
         * bt->comp); for that path the descriptor IS the only completion
         * signal. CRAV stays set on all (the completion address must be valid
         * even when no record is written).
         */
        for (int i = 0; i < DSA_BATCH_MAX; i++) {
            bt->descs[i].opcode = DSA_OPCODE_MEMMOVE;
            bt->descs[i].flags = IDXD_OP_FLAG_CRAV |
                                 ((i == 0) ? IDXD_OP_FLAG_RCR : 0) |
                                 (pw->bof ? IDXD_OP_FLAG_BOF : 0);
            bt->descs[i].completion_addr = (uintptr_t)&bt->dcomp[i];
        }
        bt->lv1.flags = IDXD_OP_FLAG_CRAV | IDXD_OP_FLAG_RCR;
        bt->lv1.completion_addr = (uintptr_t)bt->comp;
    }

    femu_log("dsa-copy: poller %d -> %s (wq_size=%d max_batch=%d bof=%d "
             "sharers=%d budget=%d)\n", index, pw->name, pw->wq_size,
             c->batch_cap, pw->bof, sharers, c->nb);
    return c;
}

void dsa_copy_close(DsaCopyCtx *c)
{
    if (!c) {
        return;
    }
    dsa_copy_abandon(c);
    /* the WQ fd/portal are registry-owned and shared; not closed here */
    qemu_vfree(c->slab);
    qemu_vfree(c);
}

bool dsa_copy_take(DsaCopyCtx *c)
{
    if (!c || c->failed) {
        return false;
    }
    /* Poller numbers repeat across controllers, so credit belongs here. */
    c->credit += c->ratio;
    if (c->credit < 100) {
        return false;
    }
    c->credit -= 100;
    return true;
}

void *dsa_copy_gpa_hva(DsaCopyCtx *c, void *as_, uint64_t gpa, uint32_t len)
{
    AddressSpace *as = as_;
    uint64_t page = gpa & ~4095ULL;

    if (((gpa + len - 1) & ~4095ULL) != page) {
        return NULL;
    }

    DsaGpaEnt *e = &c->gpa[(page >> 12) & (DSA_GPA_CACHE - 1)];
    if (e->gpa_page == page + 1) {
        return (char *)e->hva_page + (gpa - page);
    }

    /*
     * Miss: translate via dma_memory_map and release the ref immediately.
     * Only real guest-RAM pages are cacheable: a non-RAM GPA takes QEMU's
     * bounce-buffer path, whose buffer is freed by the unmap — caching it
     * would hand DSA a dangling host pointer. The raw RAM HVA stays valid
     * under FEMU's mapping-stability invariant (same assumption as
     * sq->db_addr_hva; no ballooning/hotplug while the dataplane runs).
     * Note: dirty bitmap is touched once per probe, not per DSA write —
     * live migration is not supported here (pre-existing FEMU caveat).
     */
    dma_addr_t plen = 4096;
    ram_addr_t roff;
    RAMBlock *rb;
    void *hva = dma_memory_map(as, page, &plen, DMA_DIRECTION_FROM_DEVICE,
                               MEMTXATTRS_UNSPECIFIED);
    if (!hva) {
        return NULL;
    }
    rb = qemu_ram_block_from_host(hva, false, &roff);
    if (plen < 4096 || !rb) {
        dma_memory_unmap(as, hva, plen, DMA_DIRECTION_FROM_DEVICE, 0);
        return NULL;
    }
    dma_memory_unmap(as, hva, 4096, DMA_DIRECTION_FROM_DEVICE, 4096);

    /*
     * vfio mode has no PRS: the device hard-faults on any unmapped IOVA, so
     * every page handed to it must be pinned into the container first. Pin
     * the surrounding 2M chunk (clamped to the RAM block) rather than the
     * whole block — pinning tens of GB in one MAP_DMA gups millions of pages
     * and would stall the poller for seconds mid-dataplane. Chunks repeat as
     * EEXIST (~1us) and only on a GPA-cache miss.
     */
    {
        uintptr_t base = (uintptr_t)qemu_ram_get_host_addr(rb);
        uintptr_t end = base + qemu_ram_get_used_length(rb);
        if (!dsa_chunk_mapped(base, end, (uintptr_t)hva)) {
            uintptr_t lo = (uintptr_t)hva & ~((uintptr_t)(2 << 20) - 1);
            uintptr_t hi = lo + (2 << 20);
            lo = MAX(lo, base);
            hi = MIN(hi, end);
            if (!dsa_copy_map_region((void *)lo, hi - lo)) {
                return NULL;
            }
        }
    }
    e->gpa_page = page + 1;
    e->hva_page = hva;
    return (char *)hva + (gpa - page);
}

static void dsa_submit(DsaCopyCtx *c, DsaBatch *bt)
{
    if (bt->n_descs == 1) {
        /*
         * Single copy: submit the MEMMOVE desc directly (no NOOP pad);
         * MOVDIR64B carries the 64B descriptor by value, so repointing its
         * completion to the polled lv1 record and restoring afterwards is
         * race-free.
         */
        bt->descs[0].completion_addr = (uintptr_t)bt->comp;
        c->st.singles++;
        movdir64b(c->pw->portal, &bt->descs[0]);
        bt->descs[0].completion_addr = (uintptr_t)&bt->dcomp[0];
    } else {
        bt->lv1.opcode = DSA_OPCODE_BATCH;
        bt->lv1.desc_list_addr = (uintptr_t)bt->descs;
        bt->lv1.desc_count = bt->n_descs;
        c->st.batches++;
        movdir64b(c->pw->portal, &bt->lv1);
    }
    bt->busy = true;
    c->tail = (c->tail + 1) % c->nb;
    c->n_busy++;
    c->open = NULL;
}

bool dsa_copy_begin(DsaCopyCtx *c, int ndescs)
{
    if (c->failed) {
        return false;
    }
    if (c->open &&
        (c->open->n_descs + ndescs > c->batch_cap ||
         c->open->n_reqs >= DSA_BATCH_MAX)) {
        dsa_submit(c, c->open);
    }
    if (!c->open) {
        if (c->n_busy >= c->nb) {
            c->st.fallback_full++;
            return false;
        }
        DsaBatch *bt = &c->batch[c->tail];
        if (bt->busy) {
            c->st.fallback_full++;
            return false;
        }
        bt->n_reqs = 0;
        bt->n_descs = 0;
        bt->comp->status = 0;
        c->open = bt;
    }
    return true;
}

void dsa_copy_add(DsaCopyCtx *c, void *dst, const void *src, uint32_t len)
{
    DsaBatch *bt = c->open;
    struct dsa_hw_desc *d = &bt->descs[bt->n_descs];

    d->src_addr = (uintptr_t)src;
    d->dst_addr = (uintptr_t)dst;
    d->xfer_size = len;
    bt->dcomp[bt->n_descs].status = 0;
    bt->n_descs++;
}

void dsa_copy_attach_req(DsaCopyCtx *c, void *req)
{
    DsaBatch *bt = c->open;

    bt->reqs[bt->n_reqs++] = req;
    c->st.ios_offloaded++;
}

void dsa_copy_flush(DsaCopyCtx *c)
{
    if (c->open && c->open->n_descs) {
        dsa_submit(c, c->open);
    }
}

/*
 * Repair a finished-but-failed batch with CPU memcpys. A page fault on a
 * non-BOF WQ is transient (cold page): repair and keep going. Anything
 * else disables the context permanently (fallback-and-disable).
 */
static void dsa_repair(DsaCopyCtx *c, DsaBatch *bt)
{
    bool fatal = false;

    for (int i = 0; i < bt->n_descs; i++) {
        uint8_t st = (bt->n_descs == 1 ? bt->comp->status
                                       : bt->dcomp[i].status) &
                     DSA_COMP_STATUS_MASK;
        if (st != DSA_COMP_SUCCESS) {
            memcpy((void *)(uintptr_t)bt->descs[i].dst_addr,
                   (void *)(uintptr_t)bt->descs[i].src_addr,
                   bt->descs[i].xfer_size);
            c->st.fail_repair++;
            if (st != DSA_COMP_PAGE_FAULT_NOBOF) {
                fatal = true;
            }
        }
    }
    if (fatal && !c->failed) {
        c->failed = true;
        femu_err("dsa-copy: %s reported failure (lv1 status 0x%x); repaired "
                 "with memcpy and disabled — running on the CPU path\n",
                 c->pw->name, c->batch[c->head].comp->status);
    }
}

int dsa_copy_reap(DsaCopyCtx *c, void **reqs, int max)
{
    int k = 0;

    while (c->n_busy && k + DSA_BATCH_MAX <= max) {
        DsaBatch *bt = &c->batch[c->head];
        uint8_t st = qatomic_read(&bt->comp->status);

        if (st == 0) {
            break;              /* oldest still running; later ones wait */
        }
        smp_rmb();              /* data writes ordered before status */
        if ((st & DSA_COMP_STATUS_MASK) != DSA_COMP_SUCCESS) {
            dsa_repair(c, bt);
        }
        for (int i = 0; i < bt->n_reqs; i++) {
            reqs[k++] = bt->reqs[i];
        }
        bt->busy = false;
        c->head = (c->head + 1) % c->nb;
        c->n_busy--;
    }
    /* offload-fraction visibility: one line per ~4M offloaded IOs */
    if (c->st.ios_offloaded - c->st_logged >= (4u << 20)) {
        c->st_logged = c->st.ios_offloaded;
        femu_log("dsa-copy: %s offloaded=%" PRIu64 " batches=%" PRIu64
                 " singles=%" PRIu64 " full(cpu)=%" PRIu64 " repair=%" PRIu64
                 "\n", c->pw->name, c->st.ios_offloaded, c->st.batches,
                 c->st.singles, c->st.fallback_full, c->st.fail_repair);
    }
    return k;
}

int dsa_copy_inflight(DsaCopyCtx *c)
{
    return c->n_busy + (c->open && c->open->n_descs ? 1 : 0);
}

void dsa_copy_abandon(DsaCopyCtx *c)
{
    int spin = 0;

    c->open = NULL;
    while (c->n_busy) {
        DsaBatch *bt = &c->batch[c->head];
        if (qatomic_read(&bt->comp->status) == 0) {
            if (++spin > 10000) {   /* ~10ms; assume the WQ is wedged */
                break;
            }
            usleep(1);
            continue;
        }
        bt->busy = false;
        c->head = (c->head + 1) % c->nb;
        c->n_busy--;
    }
    if (c->n_busy) {
        /*
         * Timed out with descriptors still in flight. Drop ALL bookkeeping
         * (the stale reqs[] point into queues that are about to be freed —
         * a later reap must never see them) and disable the context. The
         * slab itself is never freed, so a very late hardware completion
         * write lands harmlessly in it.
         */
        for (int b = 0; b < c->nb; b++) {
            c->batch[b].busy = false;
            c->batch[b].n_reqs = 0;
        }
        c->n_busy = 0;
        c->failed = true;
        femu_err("dsa-copy: %s did not quiesce in 10ms; context disabled\n",
                 c->pw->name);
    }
    c->head = c->tail = 0;
}

const DsaCopyStats *dsa_copy_stats(DsaCopyCtx *c)
{
    return &c->st;
}

#else /* !FEMU_HAVE_DSA */

DsaCopyCtx *dsa_copy_open(int index, int nr_pollers) { return NULL; }
void dsa_copy_close(DsaCopyCtx *c) {}
bool dsa_copy_take(DsaCopyCtx *c) { return false; }
bool dsa_copy_map_region(void *va, uint64_t len) { return true; }
void *dsa_copy_gpa_hva(DsaCopyCtx *c, void *as, uint64_t gpa, uint32_t len)
{
    return NULL;
}
bool dsa_copy_begin(DsaCopyCtx *c, int ndescs) { return false; }
void dsa_copy_add(DsaCopyCtx *c, void *dst, const void *src, uint32_t len) {}
void dsa_copy_attach_req(DsaCopyCtx *c, void *req) {}
void dsa_copy_flush(DsaCopyCtx *c) {}
int dsa_copy_reap(DsaCopyCtx *c, void **reqs, int max) { return 0; }
int dsa_copy_inflight(DsaCopyCtx *c) { return 0; }
void dsa_copy_abandon(DsaCopyCtx *c) {}
const DsaCopyStats *dsa_copy_stats(DsaCopyCtx *c) { return NULL; }

#endif
