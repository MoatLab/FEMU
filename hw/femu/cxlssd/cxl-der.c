/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/visitor.h"
#include "qemu/module.h"
#include "qemu/units.h"
#include "qemu/main-loop.h"
#include "hw/core/qdev-properties.h"
#include "hw/cxl/cxl_device.h"
#include "system/hostmem.h"
#include "system/qtest.h"
#include "system/tcg.h"
#include "migration/vmstate.h"
#include "migration/misc.h"
#include "migration/blocker.h"
#include "migration/qemu-file-types.h"
#include "hw/pci/msix.h"
#include "../bbssd/ftl-qemu.h"
#include "cache.h"
#include "qemu-adapter.h"
#include "../femu-props.h"
#include "../trace.h"

#include "qemu/error-report.h"
#include "qemu/guest-random.h"
#include "hw/core/boards.h"
#include "system/system.h"
#include "hw/pci/pcie_port.h"
#include "hw/core/resettable.h"
#include "hw/cxl/cxl.h"
#include "hw/cxl/cxl_host.h"
#ifdef TARGET_I386
#include "hw/i386/x86.h"
#endif
#include "hw/pci/pci_bus.h"
#include "hw/pci/pci_bridge.h"
#include "hw/pci/pci_host.h"
#include "system/kvm.h"
#include "system/address-spaces.h"
#include "qemu/atomic.h"
#include "qemu/rcu.h"
#include "system/cpus.h"
#include "system/runstate.h"
#include "system/reset.h"
#include "spte.h"
#ifdef CONFIG_LINUX
#include <linux/userfaultfd.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#endif
#include "cxl-adapter-internal.h"

void femu_cxl_der_fallback(FemuCxlDer *der, const char *reason)
{
    der->available = false;
    der->fallbacks++;
    if (!der->warned) {
        der->warned = true;
        warn_report("FEMU CXL DER unavailable: %s; using MMIO", reason);
    }
}

#if defined(CONFIG_LINUX) && defined(__NR_userfaultfd) && defined(UFFDIO_COPY)
static void *femu_cxl_uffd_worker(void *opaque)
{
    FemuCxlDer *der = opaque;
    struct pollfd pfds[2] = {
        { .fd = der->uffd_fd, .events = POLLIN },
        { .fd = der->uffd_stop_fd, .events = POLLIN },
    };

    while (!qatomic_read(&der->uffd_stopping)) {
        int rc = poll(pfds, 2, -1);

        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pfds[1].revents & POLLIN) {
            break;
        }
        if (!(pfds[0].revents & POLLIN)) {
            continue;
        }
        for (;;) {
            struct uffd_msg msg;
            ssize_t n = read(der->uffd_fd, &msg, sizeof(msg));

            if (n <= 0) {
                break;
            }
            if (msg.event != UFFD_EVENT_PAGEFAULT) {
                continue;
            }
            uint64_t fault_addr = msg.arg.pagefault.address & ~4095ULL;
            uintptr_t base = (uintptr_t)der->uffd_region;

            if (fault_addr >= base && fault_addr < base + der->uffd_size) {
                uint32_t slot = (uint32_t)((fault_addr - base) >> 12);
                uint64_t lpn = qatomic_load_acquire(&der->uffd_slot_lpn[slot]);
                uint8_t *back = der->dev->media.backend.logical_space;
                uint64_t bsz = (uint64_t)der->dev->media.backend.size;
                uint8_t zero_pg[4096];
                const void *src = zero_pg;
                struct uffdio_copy cp;

                if (back && lpn < bsz / 4096ULL) {
                    src = back + lpn * 4096ULL;
                } else {
                    memset(zero_pg, 0, sizeof(zero_pg));
                }
                cp.dst = fault_addr;
                cp.src = (uintptr_t)src;
                cp.len = 4096;
                cp.mode = 0;
                cp.copy = 0;
                qatomic_inc(&der->uffd_faults);
                if (ioctl(der->uffd_fd, UFFDIO_COPY, &cp) == 0) {
                    qatomic_inc(&der->uffd_copies);
                } else {
                    struct uffdio_zeropage zp = {
                        .range = { .start = fault_addr, .len = 4096 },
                        .mode = 0,
                    };

                    if (ioctl(der->uffd_fd, UFFDIO_ZEROPAGE, &zp) != 0) {
                        struct uffdio_range wake = {
                            .start = fault_addr,
                            .len = 4096,
                        };

                        (void)ioctl(der->uffd_fd, UFFDIO_WAKE, &wake);
                    }
                }
            }
        }
    }
    return NULL;
}
#endif

void femu_cxl_der_init(FemuCxlDer *der, FemuCxlSsd *dev, const char *mode,
                       FemuCxlCache *cache)
{
    const char *reason = NULL;

    der->dev = dev;
    der->cache = cache;
    der->maps = g_hash_table_new(g_int64_hash, g_int64_equal);
    der->windows = g_ptr_array_new();
    g_queue_init(&der->installed);
    der->uffd_fd = -1;
    der->uffd_stop_fd = -1;
    der->cylon = mode && !strcmp(mode, "cylon");
    der->uffd = mode && !strcmp(mode, "uffd");
    if (der->cylon) {
        der->probes++;
        der->fast = femu_cylon_prepare(der, &reason);
        if (!der->fast) {
            femu_cxl_der_fallback(der, reason);
        }
    } else if (der->uffd) {
        der->probes++;
#if defined(CONFIG_LINUX) && defined(__NR_userfaultfd) && defined(UFFDIO_COPY)
        int fd = (int)syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK);
#ifdef UFFD_USER_MODE_ONLY
        if (fd < 0 && errno == EPERM) {
            fd = (int)syscall(__NR_userfaultfd,
                              O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
        }
#endif
        if (fd >= 0) {
            struct uffdio_api api = { .api = UFFD_API, .features = 0 };

            if (ioctl(fd, UFFDIO_API, &api) == 0) {
                uint32_t npgs = MAX(dev->media.cache_pages, 64U);
                size_t reg_sz;
                void *reg;

                npgs = MIN(npgs, 16384U); /* up to 64 MiB uffd cache window */
                reg_sz = (size_t)npgs * 4096U;
                reg = mmap(NULL, reg_sz, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (reg != MAP_FAILED) {
                    struct uffdio_register ureg = {
                        .range = {
                            .start = (uintptr_t)reg,
                            .len = reg_sz,
                        },
                        .mode = UFFDIO_REGISTER_MODE_MISSING,
                    };
                    int efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);

                    if (efd >= 0 && ioctl(fd, UFFDIO_REGISTER, &ureg) == 0) {
                        der->uffd_fd = fd;
                        der->uffd_stop_fd = efd;
                        der->uffd_region = reg;
                        der->uffd_size = reg_sz;
                        der->uffd_pages = npgs;
                        der->uffd_slot_lpn = g_new0(uint64_t, npgs);
                        der->uffd_stopping = false;
                        der->uffd_thread = g_new0(QemuThread, 1);
                        qemu_thread_create((QemuThread *)der->uffd_thread,
                                           "femu-cxl-uffd",
                                           femu_cxl_uffd_worker, der,
                                           QEMU_THREAD_JOINABLE);
                        der->uffd_thread_started = true;
                        der->available = true;
                        return;
                    }
                    if (efd >= 0) {
                        close(efd);
                    }
                    munmap(reg, reg_sz);
                }
            }
            close(fd);
        }
        femu_cxl_der_fallback(der, "Linux userfaultfd unavailable");
#else
        femu_cxl_der_fallback(der, "userfaultfd requires Linux");
#endif
    } else {
        der->memslot = mode && !strcmp(mode, "memslot");
        der->available = der->memslot;
    }
}

/* Limit direct mappings to a single endpoint on a decoderless host bridge. */
static void der_windows_scan(FemuCxlDer *der)
{
    GSList *windows = cxl_fmws_get_all_sorted();
    GSList *it;
    PCIBus *bus = pci_get_bus(PCI_DEVICE(der->dev));
    PCIDevice *rp = bus->parent_dev;
    uint32_t *regs = der->dev->parent_obj.cxl_cstate.crb.cache_mem_registers;
    unsigned i;

    g_ptr_array_set_size(der->windows, 0);
    for (i = 0; i < CXL_HDM_DECODER_COUNT; i++) {
        uint32_t ctrl = ldl_le_p(regs + R_CXL_HDM_DECODER0_CTRL + i * 8);

        if (FIELD_EX32(ctrl, CXL_HDM_DECODER0_CTRL, COMMITTED) &&
            FIELD_EX32(ctrl, CXL_HDM_DECODER0_CTRL, IW)) {
            goto out;
        }
    }
    if (!rp || !object_dynamic_cast(OBJECT(rp), "cxl-rp")) {
        goto out;
    }
    for (it = windows; it; it = it->next) {
        CXLFixedWindow *fw = CXL_FMW(it->data);
        PCIHostState *hb;

        if (fw->num_targets != 1) {
            continue;
        }
        hb = PCI_HOST_BRIDGE(fw->target_hbs[0]->cxl_host_bridge);
        if (hb->bus == pci_get_bus(rp) && cxl_get_hb_passthrough(hb) &&
            adapter_target(fw) == PCI_DEVICE(der->dev)) {
            g_ptr_array_add(der->windows, fw);
        }
    }
out:
    g_slist_free(windows);
}

/* Whether der_window() must scan again, which needs the BQL. */
bool der_windows_stale(FemuCxlDer *der)
{
    return !der->windows_valid ||
           der->windows_generation != der->dev->media.invalidations;
}

/*
 * Finding the windows walks the whole QOM tree, far too slow for every
 * access. Windows and topology are fixed once the machine is built, and
 * every decoder, config, CCI or reset write bumps the generation.
 */
static CXLFixedWindow *der_window(FemuCxlDer *der, uint64_t hpa)
{
    uint64_t generation = der->dev->media.invalidations;
    unsigned i;

    if (der_windows_stale(der)) {
        /* The scan walks the QOM tree and the topology. */
        if (!bql_locked()) {
            femu_cxl_need_bql();
            return NULL;
        }
        der_windows_scan(der);
        der->windows_generation = generation;
        der->windows_valid = true;
    }
    for (i = 0; i < der->windows->len; i++) {
        CXLFixedWindow *fw = g_ptr_array_index(der->windows, i);

        if (hpa >= fw->base && hpa - fw->base < fw->size) {
            return fw;
        }
    }
    return NULL;
}

/* Every device's aliases share address_space_memory's section limit. */
static uint64_t der_aliases;

static uint64_t der_alias_budget(void)
{
    uint64_t budget = der_aliases < FEMU_CXL_DER_ALIASES ?
                      FEMU_CXL_DER_ALIASES - der_aliases : 0;

#ifdef CONFIG_KVM
    /* Each alias is a KVM slot; keep room for splits of existing regions. */
    if (kvm_enabled()) {
        unsigned free = kvm_get_free_memslots();

        budget = MIN(budget, free > 8 ? free - 8 : 0);
    }
#endif
    return budget;
}

/* A unique name lets QOM add the child without probing indexes. */
static FemuCxlMap *der_alias(FemuCxlDer *der, MemoryRegion *container,
                             uint64_t offset, const char *kind, uint64_t lpn,
                             uint64_t pages)
{
    MemoryRegion *ram =
        host_memory_backend_get_memory(der->dev->parent_obj.hostvmem);
    g_autofree char *name = g_strdup_printf("%s-%" PRIx64, kind, lpn);
    FemuCxlMap *map = g_new0(FemuCxlMap, 1);

    map->lpn = lpn;
    map->pages = pages;
    map->container = container;
    memory_region_init_alias(&map->mr, OBJECT(der->dev), name, ram,
                             lpn * 4096, pages * 4096);
    /* QEMU owns slot allocation, revocation and TLB invalidation. */
    memory_region_add_subregion_overlap(container, offset, &map->mr, 1);
    g_hash_table_insert(der->maps, &map->lpn, map);
    der_aliases++;
    der->mapped += pages;
    der->remaps += pages;
    return map;
}

/*
 * With the budget full, let a page that keeps missing the direct path
 * displace the oldest cache alias of this device, at a bounded rate.
 * Accesses through an alias never reach QEMU, so installation order is
 * the only recency available.
 */
static bool der_replace_due(FemuCxlDer *der, FemuCxlEntry *e)
{
    int64_t now;

    if (!e || !der->replace_rate || ++e->der_hits < FEMU_CXL_DER_HOT ||
        g_queue_is_empty(&der->installed)) {
        return false;
    }
    now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    return !der->replace_last ||
           now - der->replace_last >= (NANOSECONDS_PER_SECOND /
                                       der->replace_rate) <<
                                      der->replace_backoff;
}

/* The oldest cache alias whose page is not pinned; CCA pins stay direct. */
static FemuCxlMap *der_replace_victim(FemuCxlDer *der)
{
    GList *link;

    for (link = der->installed.head; link; link = link->next) {
        FemuCxlMap *map = link->data;
        FemuCxlEntry *e = g_hash_table_lookup(der->cache->entries, &map->lpn);

        if (!e || e->queue != FEMU_CXL_PINNED) {
            return map;
        }
    }
    return NULL;
}

/* A hot set larger than the budget only rotates; back off when it does. */
static void der_displace(FemuCxlDer *der, FemuCxlMap *victim, FemuCxlEntry *e)
{
    /* A lookup, not an access: leave the hit counters and recency alone. */
    FemuCxlEntry *old = g_hash_table_lookup(der->cache->entries, &victim->lpn);

    if (e->der_displaced) {
        der->replace_backoff = MIN(der->replace_backoff + 1,
                                   FEMU_CXL_DER_BACKOFF);
        der->replace_clean = 0;
    } else if (der->replace_backoff &&
               ++der->replace_clean == FEMU_CXL_DER_CLEAN) {
        der->replace_backoff--;
        der->replace_clean = 0;
    }
    e->der_displaced = false;
    if (old) {
        old->der_displaced = true;
        old->der_hits = 0;
    }
    femu_cxl_der_remove(der, victim->lpn);
    der->replace_last = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    der->replacements++;
}

bool femu_cxl_der_map(FemuCxlDer *der, uint64_t hpa, uint64_t dpa,
                      FemuCxlEntry *e)
{
    uint64_t lpn = dpa / 4096;
    FemuCxlMap *map;
    FemuCxlMap *victim = NULL;
    CXLFixedWindow *fw;
    uint64_t check;

    assert(femu_cxl_locked());
    /* As in Cylon, a ratio adds to cached mappings instead of limiting them. */
    if ((!der->available && !der->fast) || (hpa & 4095) != (dpa & 4095)) {
        return false;
    }
    /*
     * Callers derive @hpa for pages they did not access, such as prefetches;
     * several decoders or a DPA skip can put that page elsewhere or nowhere.
     */
    if (!adapter_translate(&der->dev->parent_obj, hpa & ~4095ULL, 4096,
                           &check) || check != (dpa & ~4095ULL)) {
        der->fallbacks++;
        return false;
    }
    if (!der->cylon && g_hash_table_contains(der->maps, &lpn)) {
        return true;
    }
    if (der->uffd && der->available) {
        uint64_t *key = g_new(uint64_t, 1);

        *key = lpn;
        g_hash_table_insert(der->maps, key, key);
        der->mapped++;
#if defined(CONFIG_LINUX) && defined(UFFDIO_COPY)
        if (der->uffd_region && der->uffd_pages && der->uffd_slot_lpn) {
            uint32_t slot_idx = (uint32_t)(lpn % der->uffd_pages);
            volatile uint8_t *slot = (volatile uint8_t *)der->uffd_region +
                                     ((size_t)slot_idx << 12);

            /*
             * Publish LPN for the dedicated userfaultfd handler thread and
             * read the unmapped slot to trigger a real kernel UFFD missing
             * page fault serviced via UFFDIO_COPY.
             */
            qatomic_store_release(&der->uffd_slot_lpn[slot_idx], lpn);
            (void)madvise((void *)slot, 4096, MADV_DONTNEED);
            (void)*slot;
        }
#endif
        return true;
    }
    /* A ratio run covers selected pages; never add one-page aliases there. */
    if (!der->cylon && femu_cxl_ratio_selected(der->ratio, lpn)) {
        return lpn < der->ratio_end;
    }
    /* A full budget is the common refusal; decide it before the window. */
    if (!der->cylon && !der_alias_budget()) {
        victim = der_replace_due(der, e) ? der_replace_victim(der) : NULL;
        if (!victim) {
            der->fallbacks++;
            return false;
        }
    }
    fw = der_window(der, hpa);
    if (!fw) {
        der->fallbacks += !femu_cxl_bql_needed();
        return false;
    }
    if (der->cylon) {
        return femu_cylon_map(der, fw, hpa, dpa);
    }
    /* Alias changes rebuild the memory map. */
    if (!bql_locked()) {
        femu_cxl_need_bql();
        return false;
    }
    /* One transaction, so the swap rebuilds the flat view once. */
    memory_region_transaction_begin();
    if (victim) {
        der_displace(der, victim, e);
    }
    map = der_alias(der, &fw->mr, (hpa & ~4095ULL) - fw->base,
                    "femu-cxl-hit", lpn, 1);
    memory_region_transaction_commit();
    map->link.data = map;
    g_queue_push_tail_link(&der->installed, &map->link);
    return true;
}

/* Runs are the gaps between multiples of the period, or one whole run. */
static uint64_t der_ratio_runs(uint64_t period, uint64_t pages)
{
    if (period == 1) {
        return pages ? 1 : 0;
    }
    return pages > 1 ? DIV_ROUND_UP(pages - 1, period) : 0;
}

/* Map every run in one transaction, or nothing when the runs cannot fit. */
static bool der_ratio_apply(FemuCxlSsd *dev, CXLFixedWindow *fw, Error **errp)
{
    FemuCxlDer *der = &dev->media.direct;
    uint64_t pages = dev->media.backend.size / 4096;
    uint64_t period = femu_cxl_ratio_period(der->ratio);
    uint64_t runs = der_ratio_runs(period, pages);
    uint64_t budget = der_alias_budget();
    uint64_t run;
    GHashTableIter entries;
    gpointer value;

    if (runs > budget) {
        der->fallbacks++;
        error_setg(errp, "DER ratio needs %" PRIu64 " mappings, at most %"
                   PRIu64 " are available", runs, budget);
        return false;
    }
    memory_region_transaction_begin();
    for (run = 0; run < runs; run++) {
        uint64_t lpn = period == 1 ? 0 : run * period + 1;
        uint64_t end = period == 1 ? pages : MIN((run + 1) * period, pages);

        der_alias(der, &fw->mr, lpn * 4096, "femu-cxl-ratio", lpn, end - lpn);
    }
    memory_region_transaction_commit();
    der->ratio_end = pages;
    g_hash_table_iter_init(&entries, dev->media.cache.entries);
    while (g_hash_table_iter_next(&entries, NULL, &value)) {
        FemuCxlEntry *entry = value;

        if (femu_cxl_ratio_selected(der->ratio, entry->lpn)) {
            /* Alias writes cannot notify the resident cache metadata. */
            entry->dirty = true;
        }
    }
    return true;
}

/* Map the current ratio; the caller holds the guard and revoked everything. */
static bool cxl_ratio_map(FemuCxlSsd *dev, Error **errp)
{
    FemuCxlMedia *s = &dev->media;
    FemuCxlDer *der = &s->direct;
    GSList *windows;
    GSList *it;
    CXLFixedWindow *fw = NULL;

    /* After unplug the device has no bus to route a window through. */
    if (!der->ratio || s->closing || (!der->available && !der->fast)) {
        return true;
    }
    /* Refuse on the count first: a retry on every access must stay cheap. */
    if (!der->cylon) {
        uint64_t runs = der_ratio_runs(femu_cxl_ratio_period(der->ratio),
                                       s->backend.size / 4096);
        uint64_t budget = der_alias_budget();

        if (runs > budget) {
            der->fallbacks++;
            error_setg(errp, "DER ratio needs %" PRIu64 " mappings, at most %"
                       PRIu64 " are available", runs, budget);
            return false;
        }
    }
    windows = cxl_fmws_get_all_sorted();
    for (it = windows; it; it = it->next) {
        CXLFixedWindow *candidate = CXL_FMW(it->data);

        if (der_window(der, candidate->base) == candidate &&
            adapter_linear(&dev->parent_obj, candidate->base,
                           s->backend.size)) {
            fw = candidate;
            break;
        }
    }
    g_slist_free(windows);
    if (!fw) {
        error_setg(errp, "DER ratio requires a decoded linear window");
        return false;
    }
    /*
     * Disabled media must keep trapping. The ratio stays set: the first
     * access after the media is enabled maps a memslot ratio again, and a
     * Cylon ratio maps page by page on access, or all at once at the next
     * flush.
     */
    if (cxl_dev_media_disabled(&dev->parent_obj.cxl_dstate)) {
        return true;
    }
    if (der->cylon) {
        cylon_ratio_apply(der, fw);
        return true;
    }
    return der_ratio_apply(dev, fw, errp);
}

/*
 * Re-map a ratio that a flush, cache rebuild or invalidation revoked. The
 * shared budget may be taken meanwhile; keep the ratio configured, serve
 * its pages by MMIO, and let the next access try again.
 */
void cxl_ratio_restore(FemuCxlSsd *dev, Error **errp)
{
    FemuCxlDer *der = &dev->media.direct;
    Error *err = NULL;

    if (!cxl_ratio_map(dev, &err)) {
        if (!errp && !der->ratio_warned) {
            der->ratio_warned = true;
            warn_report_err(error_copy(err));
        }
        error_propagate(errp, err);
    } else {
        der->ratio_warned = false;
    }
}

void cxl_ratio(FemuCxlSsd *dev, uint64_t ratio, Error **errp)
{
    FemuCxlMedia *s = &dev->media;
    FemuCxlDer *der = &s->direct;

    if (ratio != 100 && femu_cxl_ratio_period(ratio) == 1) {
        error_setg(errp, "unsupported Cylon direct ratio");
        return;
    }
    if (ratio && (!s->der || !strcmp(s->der, "off") ||
                  !strcmp(s->der, "uffd"))) {
        error_setg(errp, "a direct ratio requires der=memslot or der=cylon");
        return;
    }
    object_ref(OBJECT(dev));
    femu_cxl_enter(s);
    if (!s->started || s->closing) {
        error_setg(errp, "der-ratio requires a realized device");
        goto out;
    }
    /* A ratio mapping would serve an uncached page at DRAM speed. */
    if (ratio && s->cca.uncached) {
        error_setg(errp, "a direct ratio cannot be set while CCA uncached "
                   "ranges exist");
        goto out;
    }
    if (ratio && cxl_dev_media_disabled(&dev->parent_obj.cxl_dstate)) {
        error_setg(errp, "a direct ratio cannot be set while the media is "
                   "disabled (sanitize)");
        goto out;
    }
    if (der->cylon) {
        cylon_ratio_revoke(der);
    } else {
        femu_cxl_der_clear(der);
    }
    der->ratio = ratio;
    if (!cxl_ratio_map(dev, errp)) {
        der->ratio = 0;
    } else {
        /* Stores to selected pages never reach this device. */
        femu_cxl_nvme_mark_ratio(s, 0, s->backend.size / 4096 - 1);
    }
out:
    femu_cxl_leave(s);
    object_unref(OBJECT(dev));
}

void femu_cxl_der_remove(FemuCxlDer *der, uint64_t lpn)
{
    FemuCxlMap *map;

    assert(femu_cxl_locked());
    if (der->cylon) {
        femu_cylon_remove(der, lpn);
        return;
    }
    if (der->uffd) {
        uint64_t *key = g_hash_table_lookup(der->maps, &lpn);

        if (!key) {
            return;
        }
        g_hash_table_remove(der->maps, &lpn);
        g_free(key);
        if (der->mapped) {
            der->mapped--;
        }
        der->revocations++;
        der->uffd_evicts++;
#ifdef CONFIG_LINUX
        if (der->uffd_region && der->uffd_pages) {
            uint8_t *slot = (uint8_t *)der->uffd_region +
                            ((size_t)(lpn % der->uffd_pages) << 12);

            (void)madvise(slot, 4096, MADV_DONTNEED);
        }
#endif
        return;
    }
    map = g_hash_table_lookup(der->maps, &lpn);
    if (!map) {
        return;
    }
    if (map->link.data) {
        g_queue_unlink(&der->installed, &map->link);
    }
    memory_region_del_subregion(map->container, &map->mr);
    g_hash_table_remove(der->maps, &lpn);
    der_aliases--;
    object_unparent(OBJECT(&map->mr));
    der->mapped -= map->pages;
    der->revocations += map->pages;
    /* A reader on the previous flat view may still reach the region. */
    g_free_rcu(map, rcu);
}

/*
 * How many more pages a revocation of the victim @lpn can take with its
 * own TLB flushes: zero unless Cylon version 2 batches revocations and
 * @lpn is mapped with an entry that needs the flushes.
 */
unsigned femu_cxl_der_batch(FemuCxlDer *der, uint64_t lpn)
{
    return der->cylon ? femu_cylon_batch(der, lpn) : 0;
}

/*
 * Revoke the victim @lpn and, sharing its flushes, the mappings of the
 * pages @ahead that the cache evicts next; those stay cached.
 */
void femu_cxl_der_remove_batch(FemuCxlDer *der, uint64_t lpn,
                               const uint64_t *ahead, unsigned n)
{
    if (der->cylon && n) {
        femu_cylon_remove_batch(der, lpn, ahead, n);
        return;
    }
    femu_cxl_der_remove(der, lpn);
}

/*
 * Whether a direct ratio page was written since the last sample. Memslot
 * cannot tell and keeps such entries dirty; Cylon reads the EPT dirty bit
 * and keeps the page mapped.
 */
bool femu_cxl_der_sample(FemuCxlDer *der, uint64_t lpn)
{
    return der->cylon && femu_cylon_sample(der, lpn);
}

void femu_cxl_der_clear(FemuCxlDer *der)
{
    GHashTableIter it;
    gpointer key;

    if (der->cylon) {
        femu_cylon_clear(der);
        return;
    }
    der->ratio_end = 0;
    memory_region_transaction_begin();
    while (g_hash_table_size(der->maps)) {
        g_hash_table_iter_init(&it, der->maps);
        g_hash_table_iter_next(&it, &key, NULL);
        femu_cxl_der_remove(der, *(uint64_t *)key);
    }
    memory_region_transaction_commit();
}

/* Revoke every mapping; a Cylon slot stays, so faults still reach FEMU. */
void femu_cxl_der_revoke(FemuCxlDer *der)
{
    if (der->cylon) {
        femu_cylon_revoke_all(der);
        return;
    }
    femu_cxl_der_clear(der);
}

/* An operation that can change the decoders or the media state ended. */
void femu_cxl_der_settle(FemuCxlDer *der)
{
    assert(femu_cxl_locked());
    if (der->cylon) {
        femu_cylon_settle(der);
    }
}

/* Revoke everything and refuse new mappings, keeping state for teardown. */
void femu_cxl_der_disable(FemuCxlDer *der)
{
    femu_cxl_der_clear(der);
    der->available = false;
    /* Unlock the backing now; a new device may reuse and lock it. */
    femu_cylon_destroy(der);
}

/*
 * A cache enable or an unpin made pages admissible again. Give their marked
 * leaves back the cold state, so a guest page walk or an event delivery
 * exits to FEMU instead of meeting an MMIO SPTE. CXL lock.
 */
void femu_cxl_der_unmark(FemuCxlDer *der)
{
    assert(femu_cxl_locked());
    if (der->marked && g_hash_table_size(der->marked)) {
        femu_cylon_unmark(der);
    }
}

void femu_cxl_der_destroy(FemuCxlDer *der)
{
    femu_cxl_der_clear(der);
    femu_cylon_destroy(der);
#if defined(CONFIG_LINUX) && defined(UFFDIO_UNREGISTER)
    if (der->uffd_thread_started) {
        uint64_t one = 1;

        qatomic_set(&der->uffd_stopping, true);
        if (der->uffd_stop_fd >= 0) {
            (void)!write(der->uffd_stop_fd, &one, sizeof(one));
        }
        qemu_thread_join((QemuThread *)der->uffd_thread);
        g_clear_pointer(&der->uffd_thread, g_free);
        der->uffd_thread_started = false;
    }
    if (der->uffd_fd >= 0 && der->uffd_region && der->uffd_size) {
        struct uffdio_range ur = {
            .start = (uintptr_t)der->uffd_region,
            .len = der->uffd_size,
        };

        (void)ioctl(der->uffd_fd, UFFDIO_UNREGISTER, &ur);
    }
    if (der->uffd_region && der->uffd_size) {
        munmap(der->uffd_region, der->uffd_size);
        der->uffd_region = NULL;
        der->uffd_size = 0;
    }
    g_clear_pointer(&der->uffd_slot_lpn, g_free);
    der->uffd_pages = 0;
    if (der->uffd_stop_fd >= 0) {
        close(der->uffd_stop_fd);
        der->uffd_stop_fd = -1;
    }
    if (der->uffd_fd >= 0) {
        close(der->uffd_fd);
        der->uffd_fd = -1;
    }
#endif
    der->available = false;
    g_clear_pointer(&der->marked, g_hash_table_destroy);
    g_hash_table_destroy(der->maps);
    g_ptr_array_free(der->windows, true);
}

#ifdef CONFIG_KVM
#include <linux/kvm.h>
#include <linux/magic.h>
#include <sys/vfs.h>
#include <sys/mman.h>
#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

#include "spt.h"
#define KVM_CYLON_DUAL_MODE (1U << 17)

typedef struct CylonSpteFlag {
    uint64_t gpa;
    uint64_t flag;
    uint64_t lpn;
} CylonSpteFlag;

#define CYLON_SET_SPTE_FLAG _IOW(KVMIO, 0xdd, CylonSpteFlag)
#define CYLON_GET_LINEAR_SPT _IOWR(KVMIO, 0xde, CylonGetLinearSpt)

typedef struct CylonPage {
    uint64_t lpn;
    uint64_t mmio;
    uint64_t *sptep;
} CylonPage;

static void cylon_pagemap_put(CylonPagemap *pm)
{
    if (qatomic_fetch_dec(&pm->refs) == 1) {
        close(pm->fd);
        g_free(pm);
    }
}

static void cylon_region_change(MemoryListener *listener,
                                MemoryRegionSection *section);
static void cylon_listener_commit(MemoryListener *listener);
static bool cylon_log_start(MemoryListener *listener, Error **errp);
static void cylon_log_stop(MemoryListener *listener);

static bool cylon_coverage(FemuCylon *c, CXLFixedWindow *fw)
{
    FemuCxlWindow *w;
    bool found = false;

    if (fw->size != c->size || adapter_target(fw) != PCI_DEVICE(c->der->dev) ||
        !adapter_linear(&c->der->dev->parent_obj, fw->base, fw->size)) {
        return false;
    }
    QLIST_FOREACH(w, &adapter_windows, next) {
        if (w->fw == fw) {
            MemoryRegionSection section = memory_region_find(
                get_system_memory(), fw->base, fw->size);

            found = section.mr == &w->io && !section.readonly &&
                    section.offset_within_region == 0 &&
                    int128_eq(section.size, int128_make64(fw->size));
            if (section.mr) {
                memory_region_unref(section.mr);
            }
            break;
        }
    }
    return found;
}

static bool cylon_flush(uint64_t gpa)
{
    CylonSpteFlag flag = { .gpa = gpa };
    CPUState *cpu = first_cpu;

    return cpu && !kvm_vcpu_ioctl(cpu, CYLON_SET_SPTE_FLAG, &flag);
}

/*
 * KVM implements the flush ioctl with kvm_flush_remote_tlbs_range(), which
 * on VMX falls back to a flush of the whole VM: every vCPU is kicked and
 * runs a global INVEPT before it enters the guest again. Only a host that
 * itself runs on Hyper-V gets a flush of the one GFN, through the Hyper-V
 * range flush; there each revocation must keep its own flushes.
 */
static bool cylon_flush_covers_vm(void)
{
#if defined(__x86_64__) || defined(__i386__)
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
    char vendor[13];

    __cpuid(1, eax, ebx, ecx, edx);
    if (!(ecx & (1U << 31))) {
        return true;
    }
    __cpuid(0x40000000, eax, ebx, ecx, edx);
    memcpy(vendor, &ebx, 4);
    memcpy(vendor + 4, &ecx, 4);
    memcpy(vendor + 8, &edx, 4);
    vendor[12] = 0;
    return strcmp(vendor, "Microsoft Hv");
#else
    return false;
#endif
}

static bool cylon_parameter(const char *path)
{
    g_autofree char *value = NULL;

    return g_file_get_contents(path, &value, NULL, NULL) &&
           (value[0] == 'Y' || value[0] == '1');
}

/*
 * Delete the slot. A fault exit may do this without the BQL: the slot is
 * outside QEMU's memory map (its ID is only reserved there, under the KVM
 * slots lock), and the kernel serializes slot updates itself.
 */
static void cylon_release(FemuCylon *c)
{
    unsigned i;

    assert(femu_cxl_locked());
    if (c->installed) {
        struct kvm_userspace_memory_region region = {
            .slot = kvm_reserved_memslot_id(c->reservation),
        };
        int ret = kvm_vm_ioctl(kvm_state, KVM_SET_USER_MEMORY_REGION, &region);

        if (ret) {
            error_report("FEMU cannot delete external KVM slot: %s",
                         strerror(-ret));
            abort();
        }
        c->installed = false;
    }
    c->der->available = false;
    for (i = 0; i < CYLON_SPT_CHUNKS; i++) {
        if (c->areas[i]) {
            munmap(c->areas[i], c->area_sizes[i]);
            c->areas[i] = NULL;
        }
    }
    memset(&c->spt, 0, sizeof(c->spt));
}

/* The kernel slot is already deleted, so give the ID back to QEMU. */
static void cylon_unreserve(FemuCylon *c)
{
    assert(femu_cxl_locked());
    if (c->reservation) {
        kvm_release_memslot(c->reservation);
        c->reservation = NULL;
    }
}

FemuCylon *femu_cylon_prepare(FemuCxlDer *der, const char **reason)
{
    CylonGetLinearSpt probe = { .gfn = UINT64_MAX };
    HostMemoryBackend *backend = der->dev->parent_obj.hostvmem;
    MemoryRegion *mr = host_memory_backend_get_memory(backend);
    struct statfs fs;
    FemuCylon *c;
    uint64_t count;
    uint64_t i;
    int fd;
    int get_result;
    bool set_result;

    *reason = "Cylon GET_LINEAR_SPT/SET_SPTE_FLAG require a Cylon KVM host";
    if (!kvm_enabled() || qemu_real_host_page_size() != CYLON_PAGE_SIZE) {
        return NULL;
    }
    /*
     * In SMM the vCPUs use another address space and another root, which
     * the shared leaf tables do not serve.
     */
#ifdef TARGET_I386
    if (object_dynamic_cast(OBJECT(current_machine), TYPE_X86_MACHINE) &&
        x86_machine_is_smm_enabled(X86_MACHINE(current_machine))) {
        *reason = "Cylon requires -machine smm=off";
        return NULL;
    }
#endif
    *reason = "Cylon external slots cannot use dirty-ring logging";
    if (kvm_dirty_ring_enabled()) {
        return NULL;
    }
    *reason = "Cylon GET_LINEAR_SPT/SET_SPTE_FLAG require a Cylon KVM host";
    get_result = kvm_vm_ioctl(kvm_state, CYLON_GET_LINEAR_SPT, &probe);
    set_result = cylon_flush(UINT64_MAX & ~(CYLON_PAGE_SIZE - 1));
    if (get_result != -EINVAL || !set_result) {
        return NULL;
    }
    *reason = "Cylon requires Intel EPT, EPT A/D and the TDP MMU";
    if (!cylon_parameter("/sys/module/kvm_intel/parameters/ept") ||
        !cylon_parameter("/sys/module/kvm_intel/parameters/eptad") ||
        !cylon_parameter("/sys/module/kvm/parameters/tdp_mmu") ||
        !cylon_parameter("/sys/module/kvm/parameters/mmio_caching")) {
        return NULL;
    }
    *reason = "Cylon requires shared, preallocated hugetlb backing";
    fd = memory_region_get_fd(mr);
    if (!backend->share || !backend->prealloc || fd < 0 ||
        fstatfs(fd, &fs) || fs.f_type != HUGETLBFS_MAGIC) {
        return NULL;
    }
    c = g_new0(FemuCylon, 1);
    c->pagemap = -1;
    c->der = der;
    c->flush_vm = cylon_flush_covers_vm();
    c->size = memory_region_size(mr);
    c->ram = memory_region_get_ram_ptr(mr);
    c->huge_size = host_memory_backend_pagesize(backend);
    if (c->huge_size < CYLON_PAGE_SIZE ||
        (c->huge_size & (c->huge_size - 1)) ||
        c->size % c->huge_size || (uintptr_t)c->ram % c->huge_size) {
        goto fail;
    }
    *reason = "Cylon cannot lock the hugetlb backing (check memlock limit)";
    if (mlock(c->ram, c->size)) {
        goto fail;
    }
    c->locked = true;
    *reason = "Cylon needs readable, present nonzero pagemap PFNs "
              "(CAP_SYS_ADMIN)";
    fd = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        goto fail;
    }
    count = c->size / c->huge_size;
    c->huge = g_new0(uint64_t, count);
    for (i = 0; i < count; i++) {
        uint64_t entry;
        uint64_t pa;
        off_t offset = ((uintptr_t)c->ram + i * c->huge_size) /
                       CYLON_PAGE_SIZE * sizeof(entry);

        if (pread(fd, &entry, sizeof(entry), offset) != sizeof(entry) ||
            !(entry & CYLON_PAGEMAP_PRESENT) ||
            !(entry & CYLON_PAGEMAP_PFN) ||
            (entry & CYLON_PAGEMAP_PFN) > CYLON_ADDR_MASK / CYLON_PAGE_SIZE) {
            close(fd);
            goto fail;
        }
        c->huge[i] = (entry & CYLON_PAGEMAP_PFN) * CYLON_PAGE_SIZE;
        if (!cylon_page_address(c->huge, count, c->huge_size,
                               i * c->huge_size, &pa)) {
            close(fd);
            goto fail;
        }
    }
    c->pagemap = fd;
    c->pm = g_new(CylonPagemap, 1);
    c->pm->fd = fd;
    c->pm->refs = 1;
    c->listener.region_add = cylon_region_change;
    c->listener.region_del = cylon_region_change;
    c->listener.commit = cylon_listener_commit;
    c->listener.log_global_start = cylon_log_start;
    c->listener.log_global_stop = cylon_log_stop;
    c->listener.name = "femu-cxl-external-slot";
    /* Forward order: delete before the KVM listener can add overlapping RAM. */
    c->listener.priority = MEMORY_LISTENER_PRIORITY_ACCEL - 1;
    der->fast = c;
    memory_listener_register(&c->listener, &address_space_memory);
    return c;
fail:
    if (c->locked) {
        munlock(c->ram, c->size);
    }
    g_free(c->huge);
    g_free(c);
    return NULL;
}

/*
 * Exit reason and capability of the Cylon host kernel: an access to an
 * unmapped page of the dual-mode slot whose instruction KVM cannot emulate
 * (VEX/EVEX, most SSE with a memory operand) returns here with the GPA.
 */
#define CYLON_EXIT_FAULT 0x4359
#define CYLON_CAP_FAULT_EXIT 0x4359
/* RIP lies on the unmapped page: map it for the code, do not emulate. */
#define CYLON_FAULT_FETCH (1U << 1)
/*
 * Version 2: an access to a page whose leaf is not present, with its exact
 * type; KVM emulated nothing. Enable bits for KVM_ENABLE_CAP.
 */
#define CYLON_FAULT_ACCESS (1U << 2)
#define CYLON_FAULT_READ (1U << 3)
#define CYLON_FAULT_WRITE (1U << 4)
#define CYLON_FAULT_FINAL (1U << 5)
#define CYLON_FAULT_PAGE_WALK (1U << 6)
/*
 * Version 2, kernel candidate 3: the access was part of an event delivery
 * (IDT, GDT, TSS, stack, or a page walk for them). KVM injects the event
 * again; the page must be mapped, never emulated.
 */
#define CYLON_FAULT_DELIVERY (1U << 8)
/* Only a mapping serves these: the emulator runs RIP's instruction. */
#define CYLON_FAULT_MAP_ONLY (CYLON_FAULT_PAGE_WALK | CYLON_FAULT_DELIVERY)
#define CYLON_FAULT_EXIT_ON 1
#define CYLON_FAULT_EXIT_V2 2


static uint64_t *cylon_sptep(FemuCylon *c, uint64_t index);

typedef struct CylonFault {
    uint64_t gpa;
    uint64_t rip;
    uint32_t flags;
    uint8_t insn_len;
    uint8_t insn_bytes;
    uint8_t pad[2];
    uint8_t insn[16];
} CylonFault;

QEMU_BUILD_BUG_ON(sizeof(CylonFault) > sizeof(((struct kvm_run *)0)->padding));

/*
 * Retries cover a revoked entry, a decoder change during the fill, and a
 * fill that waited for a way; the waits of one exit end within
 * CYLON_FAULT_WAIT_NS, after which the page goes to the emulator.
 */
#define CYLON_FAULT_TRIES 3
#define CYLON_FAULT_WAIT_NS (100 * 1000 * 1000)
/*
 * Progress across exits. KVM reports exits, not retired instructions, so a
 * repeat at one RIP may be a healthy loop whose page another vCPU evicted.
 * Count consecutive exits at one RIP whose page was already filled for that
 * RIP; the set of filled pages is cleared only when the RIP changes, so
 * cycling through pages cannot erase it. A livelock reaches the stop bound
 * (cylon-fault-stop, by default CYLON_FAULT_STOP) within seconds; a healthy
 * loop rarely exits that often back to back at one RIP with no exit
 * anywhere else. It is a watchdog, not proof: see cxlssd.md.
 */
#define CYLON_FAULT_WARN 1000
/*
 * The pages filled at one RIP, oldest dropped first: a set that is full
 * still records each new page, so a page that keeps failing is always in it.
 */
#define CYLON_FAULT_SET_MAX 4096
/* Consecutive exits at one RIP that FEMU served without a mapping. */
#define CYLON_FAULT_UNSERVED 1000
#define CYLON_FAULT_RECENT 8
/*
 * Version 2 working-set protection. KVM reports exits, not retired
 * instructions, so FEMU cannot tell one execution of a RIP from the next.
 * It keeps the 64 latest pages a vCPU filled at one RIP (enough for a
 * gather whose elements cross pages), oldest released first, and uses them
 * only as evidence: a fill evicts them freely, as a loop over distinct
 * pages needs, until the vCPU faults again on a page it already filled at
 * that RIP. That refault is the sign that the instruction needs pages that
 * evict each other; such a fill keeps the vCPU's protected pages, and a
 * page that then cannot stay goes to the emulator, which completes the
 * instruction. Fills of other vCPUs pass over the pages for a moment only:
 * a vCPU that stops faulting must not close a set to the others.
 */
#define CYLON_PROTECT_PAGES 64
/*
 * Pages mapped without a cache way for one instruction whose pages do not
 * fit in their set; see cylon_fault_overflow(). As many as the protected
 * pages: an event delivery adds the IDT, GDT, TSS and stack pages and their
 * page walks to the footprint of the instruction it interrupts.
 */
#define CYLON_OVERFLOW_PAGES 64

typedef struct CylonProtect {
    FemuCxlSsd *dev;
    uint64_t lpn;
    int owner;
    /* The fill was for a write fault. */
    bool write;
} CylonProtect;

/* Per vCPU, under the CXL lock. */
typedef struct CylonFaultTrack {
    CPUState *cpu;
    uint64_t rip;
    /* Page GPAs filled at @rip, and the same pages in fill order. */
    GHashTable *pages;
    GQueue order;
    uint64_t repeats;
    uint64_t unserved;
    /* The latest exit is on a page already filled at @rip. */
    bool refault;
    /* The latest exit's type is counted (it may be served twice). */
    bool counted;
    /* The latest exit GPAs at @rip, for reports. */
    uint64_t recent[CYLON_FAULT_RECENT];
    unsigned nrecent;
    int64_t warned_ms;
    /* The pages protected for @rip, oldest first (version 2). */
    CylonProtect protect[CYLON_PROTECT_PAGES];
    unsigned nprotect;
    /* Pages mapped outside the cache for the instruction at @rip. */
    CylonProtect overflow[CYLON_OVERFLOW_PAGES];
    unsigned noverflow;
    /* The latest overflow mapping released an older one of @rip. */
    bool overflow_replaced;
    /* Overflow mappings at @rip that released an older one. */
    uint64_t overflow_cycles;
} CylonFaultTrack;

/* Sized once for every possible vCPU, so entries never move. */
static CylonFaultTrack *cylon_fault_tracks;

static void cylon_fault_unprotect(CylonFaultTrack *t)
{
    while (t->nprotect) {
        CylonProtect *p = &t->protect[--t->nprotect];

        femu_cxl_unprotect(&p->dev->media, p->owner, p->lpn);
        cxl_unref(p->dev);
    }
}

static void cylon_overflow_release(CylonProtect *p)
{
    femu_cxl_overflow_release(&p->dev->media, p->lpn);
    cxl_unref(p->dev);
}

/* Release the overflow pages of the instruction; see cylon_fault_overflow(). */
static void cylon_fault_unoverflow(CylonFaultTrack *t)
{
    while (t->noverflow) {
        cylon_overflow_release(&t->overflow[--t->noverflow]);
    }
}

/*
 * Protect @lpn for the instruction at the vCPU's RIP. A page already held is
 * not taken twice, but a refill restarts its window for other vCPUs; at the
 * bound, the oldest page is released (counted).
 */
static void cylon_fault_protect(CylonFaultTrack *t, FemuCxlSsd *dev,
                                uint64_t lpn, bool write)
{
    unsigned i;

    for (i = 0; i < t->nprotect; i++) {
        if (t->protect[i].dev == dev && t->protect[i].lpn == lpn) {
            CylonProtect p = t->protect[i];

            /* The newest again: the window releases the oldest first. */
            memmove(&t->protect[i], &t->protect[i + 1],
                    (t->nprotect - i - 1) * sizeof(t->protect[0]));
            p.write |= write;
            t->protect[t->nprotect - 1] = p;
            femu_cxl_protect_renew(&dev->media, p.owner, lpn);
            return;
        }
    }
    if (t->nprotect == CYLON_PROTECT_PAGES) {
        CylonProtect *p = &t->protect[0];

        p->dev->media.direct.fault_unprotected++;
        femu_cxl_unprotect(&p->dev->media, p->owner, p->lpn);
        cxl_unref(p->dev);
        memmove(&t->protect[0], &t->protect[1],
                --t->nprotect * sizeof(t->protect[0]));
    }
    femu_cxl_protect(&dev->media, t->cpu->cpu_index, lpn);
    object_ref(OBJECT(dev));
    t->protect[t->nprotect++] = (CylonProtect) {
        .dev = dev, .lpn = lpn, .owner = t->cpu->cpu_index, .write = write,
    };
}

static void cylon_fault_track_clear(CylonFaultTrack *t)
{
    if (t->pages) {
        g_hash_table_remove_all(t->pages);
    }
    g_queue_clear(&t->order);
    cylon_fault_unprotect(t);
    cylon_fault_unoverflow(t);
    t->rip = 0;
    t->repeats = 0;
    t->unserved = 0;
    t->overflow_cycles = 0;
    t->refault = false;
    t->nrecent = 0;
}

/* Drop every protection on @dev: it is reset or going away. BQL. */
static void cylon_fault_forget(FemuCxlSsd *dev)
{
    unsigned i;
    unsigned j;

    for (i = 0; cylon_fault_tracks && i < current_machine->smp.max_cpus;
         i++) {
        CylonFaultTrack *t = &cylon_fault_tracks[i];

        for (j = 0; j < t->nprotect;) {
            CylonProtect p = t->protect[j];

            if (p.dev != dev) {
                j++;
                continue;
            }
            memmove(&t->protect[j], &t->protect[j + 1],
                    (--t->nprotect - j) * sizeof(t->protect[0]));
            femu_cxl_unprotect(&dev->media, p.owner, p.lpn);
            object_unref(OBJECT(dev));
        }
        /* Reset and unplug drop the mappings themselves. */
        for (j = 0; j < t->noverflow;) {
            if (t->overflow[j].dev != dev) {
                j++;
                continue;
            }
            memmove(&t->overflow[j], &t->overflow[j + 1],
                    (--t->noverflow - j) * sizeof(t->overflow[0]));
            object_unref(OBJECT(dev));
        }
    }
    if (dev->media.overflow) {
        g_hash_table_remove_all(dev->media.overflow);
    }
}

/*
 * A destroyed vCPU (unplug, exit) releases what its last instruction held.
 * The next vCPU with its index starts clean, whatever its address.
 */
static void cylon_fault_vcpu_destroyed(CPUState *cpu)
{
    FEMU_CXL_LOCK_GUARD();

    if (cylon_fault_tracks && cpu->cpu_index < current_machine->smp.max_cpus) {
        cylon_fault_track_clear(&cylon_fault_tracks[cpu->cpu_index]);
        cylon_fault_tracks[cpu->cpu_index].cpu = NULL;
    }
}

/* A system reset restarts every vCPU. */
static void cylon_fault_tracks_reset(void *opaque)
{
    unsigned i;
    FEMU_CXL_LOCK_GUARD();

    for (i = 0; i < current_machine->smp.max_cpus; i++) {
        cylon_fault_track_clear(&cylon_fault_tracks[i]);
    }
}

/* Allocated with the BQL, before the first fault exit can arrive. */
static void cylon_fault_tracks_init(void)
{
    assert(bql_locked());
    if (!cylon_fault_tracks) {
        cylon_fault_tracks = g_new0(CylonFaultTrack,
                                    current_machine->smp.max_cpus);
        qemu_register_reset(cylon_fault_tracks_reset, NULL);
    }
}

static CylonFaultTrack *cylon_fault_track(CPUState *cpu)
{
    CylonFaultTrack *t;

    assert(femu_cxl_locked());
    if (!cylon_fault_tracks) {
        cylon_fault_tracks_init();
    }
    assert(cpu->cpu_index < current_machine->smp.max_cpus);
    t = &cylon_fault_tracks[cpu->cpu_index];
    if (!t->pages) {
        t->pages = g_hash_table_new_full(g_int64_hash, g_int64_equal,
                                         g_free, NULL);
    }
    /*
     * The destroy hook clears a removed vCPU's track; this check only
     * covers a vCPU that left without it.
     */
    if (t->cpu != cpu) {
        cylon_fault_track_clear(t);
        t->cpu = cpu;
    }
    return t;
}

/* Record an exit; returns the consecutive repeats at this RIP. */
static uint64_t cylon_fault_note(CylonFaultTrack *t, uint64_t rip,
                                 uint64_t gpa)
{
    uint64_t page = gpa & ~4095ULL;
    uint64_t *key;

    if (t->rip != rip) {
        cylon_fault_track_clear(t);
        t->rip = rip;
    }
    t->recent[t->nrecent++ % CYLON_FAULT_RECENT] = gpa;
    t->counted = false;
    t->refault = g_hash_table_contains(t->pages, &page);
    if (t->refault) {
        return ++t->repeats;
    }
    t->repeats = 0;
    if (g_hash_table_size(t->pages) == CYLON_FAULT_SET_MAX) {
        uint64_t *oldest = g_queue_pop_head(&t->order);

        g_hash_table_remove(t->pages, oldest);
    }
    key = g_memdup2(&page, sizeof(page));
    g_hash_table_add(t->pages, key);
    g_queue_push_tail(&t->order, key);
    return 0;
}

static char *cylon_fault_recent(const CylonFaultTrack *t)
{
    GString *list = g_string_new(NULL);
    unsigned n = MIN(t->nrecent, CYLON_FAULT_RECENT);
    unsigned i;

    for (i = 0; i < n; i++) {
        g_string_append_printf(list, " 0x%" PRIx64,
                               t->recent[(t->nrecent - n + i) %
                                         CYLON_FAULT_RECENT]);
    }
    if (!n) {
        g_string_append(list, " none");
    }
    return g_string_free(list, false);
}

/*
 * The CXL lock protects the list; the caller's RCU read section keeps the
 * result alive across a fill that drops the lock.
 */
static FemuCxlWindow *cylon_fault_window(uint64_t gpa)
{
    FemuCxlWindow *w;

    QLIST_FOREACH(w, &adapter_windows, next) {
        if (gpa >= w->fw->base && gpa - w->fw->base < w->fw->size) {
            return w;
        }
    }
    return NULL;
}

/* The device that decodes @gpa now, if it is a femu-cxl-ssd. */
static FemuCxlSsd *cylon_fault_device(uint64_t gpa)
{
    FemuCxlWindow *w = cylon_fault_window(gpa);
    PCIDevice *dev = w ? adapter_route_locked(w, gpa - w->fw->base) : NULL;

    if (!dev || !object_dynamic_cast(OBJECT(dev), TYPE_FEMU_CXL_SSD)) {
        return NULL;
    }
    return FEMU_CXL_SSD(dev);
}

/*
 * Without the BQL, whether a map on @dev would first scan its windows,
 * which needs the BQL. Checked before a fill attempt counts anything, so
 * the attempt runs once, under the BQL, as it did before.
 */
static bool cylon_fault_scan_due(FemuCxlSsd *dev)
{
    return !bql_locked() && dev && dev->media.direct.fast &&
           der_windows_stale(&dev->media.direct);
}

static const char *cylon_fault_reason(uint64_t gpa, MemTxResult result)
{
    FemuCxlSsd *dev = cylon_fault_device(gpa);
    FemuCxlMedia *s;
    uint64_t dpa;
    uint64_t lpn;

    if (!dev) {
        return "no femu-cxl-ssd decodes it";
    }
    s = &dev->media;
    if (!adapter_translate(CXL_TYPE3(dev), gpa, 1, &dpa)) {
        return "the endpoint decoders do not translate it";
    }
    lpn = dpa / 4096;
    if (cxl_dev_media_disabled(&CXL_TYPE3(dev)->cxl_dstate)) {
        return "the media is disabled while a sanitize runs";
    }
    if (!s->direct.cylon || !s->direct.available) {
        return "Cylon direct mapping is not active";
    }
    if (femu_cxl_cca_uncached(&s->cca, lpn)) {
        return "it is in a caching API uncached range";
    }
    if (!s->cache.nsets) {
        return "the device has no cache";
    }
    if (!g_hash_table_contains(s->cache.entries, &lpn) &&
        femu_cxl_cache_all_pinned(&s->cache, lpn)) {
        return "every way of its cache set is pinned";
    }
    if (result != MEMTX_OK) {
        return "the media read failed";
    }
    return "the cache could not keep it or the mapping was refused";
}

static void cylon_fault_report(CPUState *cpu, const CylonFault *f,
                               const CylonFaultTrack *t, const char *why)
{
    g_autoptr(GString) bytes = g_string_new(NULL);
    g_autofree char *recent = cylon_fault_recent(t);
    unsigned i;

    for (i = 0; i < MIN(f->insn_bytes, sizeof(f->insn)); i++) {
        g_string_append_printf(bytes, " %02x", f->insn[i]);
    }
    error_report("femu-cxl-ssd: vCPU %d at RIP 0x%" PRIx64 " %s GPA 0x%"
                 PRIx64 " (bytes:%s; latest GPAs at this RIP:%s): %s. "
                 "Stopping the VM.", cpu->cpu_index, f->rip,
                 f->flags & CYLON_FAULT_FETCH ? "executed code from" :
                 "used an instruction KVM cannot decode on", f->gpa,
                 bytes->len ? bytes->str : " none", recent, why);
}

/*
 * Count an exit of @cpu against the repeat bound of its RIP. From
 * CYLON_FAULT_WARN repeats warn, at most once a second; at @dev's
 * cylon-fault-stop (never when it is 0) report, count a failure, and
 * return false: the VM must stop.
 */
static bool cylon_fault_budget(CPUState *cpu, const CylonFault *f,
                               CylonFaultTrack *t, FemuCxlSsd *dev)
{
    uint32_t stop = dev ? dev->media.cylon_fault_stop : CYLON_FAULT_STOP;
    uint64_t repeats = cylon_fault_note(t, f->rip, f->gpa);

    if (stop && repeats >= stop) {
        g_autofree char *why = g_strdup_printf(
            "retry budget exhausted: %" PRIu64 " consecutive exits at this "
            "RIP on pages already filled for it (cylon-fault-stop)", repeats);

        if (dev) {
            dev->media.direct.emul_failures++;
        }
        cylon_fault_report(cpu, f, t, why);
        cylon_fault_track_clear(t);
        return false;
    }
    if (repeats >= CYLON_FAULT_WARN) {
        int64_t now = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);

        if (now - t->warned_ms >= 1000) {
            g_autofree char *recent = cylon_fault_recent(t);

            t->warned_ms = now;
            if (stop) {
                warn_report("femu-cxl-ssd: vCPU %d has refilled pages %"
                            PRIu64 " times in a row at RIP 0x%" PRIx64
                            " (latest GPAs:%s); the VM stops at %" PRIu32
                            " (cylon-fault-stop)", cpu->cpu_index, repeats,
                            f->rip, recent, stop);
            } else {
                warn_report("femu-cxl-ssd: vCPU %d has refilled pages %"
                            PRIu64 " times in a row at RIP 0x%" PRIx64
                            " (latest GPAs:%s); cylon-fault-stop is 0, so "
                            "the VM does not stop", cpu->cpu_index, repeats,
                            f->rip, recent);
            }
        }
    }
    return true;
}

/* The leaf of @gpa in the Cylon slot of @dev, if the slot is installed. */
static uint64_t *cylon_fault_sptep(FemuCxlSsd *dev, uint64_t gpa)
{
    FemuCylon *c = dev->media.direct.cylon ? dev->media.direct.fast : NULL;

    if (!c || !c->installed || c->failed || gpa < c->window->base ||
        gpa - c->window->base >= c->size) {
        return NULL;
    }
    return cylon_sptep(c, (gpa - c->window->base) / CYLON_PAGE_SIZE);
}

/*
 * Version 2: hand a page that the caching API keeps uncached back to KVM's
 * emulator for its next accesses. Only a cold (zero) leaf changes; any other
 * value means another vCPU or a KVM update got there first, and the guest
 * simply retries.
 *
 * The marker becomes an MMIO SPTE, which an event delivery or a guest page
 * walk cannot pass. So no other page ever gets it: an admissible page is
 * mapped (outside the cache if need be), and a walk or a delivery maps even
 * an uncached page. Refused here too, so a new caller cannot break the rule.
 */
static bool cylon_fault_emulate(FemuCxlSsd *dev, const CylonFault *f,
                                bool *installed)
{
    uint64_t gpa = f->gpa;
    uint64_t *sptep = cylon_fault_sptep(dev, gpa);
    uint64_t dpa;

    *installed = false;
    if ((f->flags & CYLON_FAULT_MAP_ONLY) ||
        !adapter_translate(CXL_TYPE3(dev), gpa, 1, &dpa) ||
        femu_cxl_admissible(&dev->media, dpa / 4096)) {
        dev->media.direct.fault_marker_refused++;
        return false;
    }
    if (!sptep && dev->media.test_map) {
        FemuCxlWindow *w = cylon_fault_window(gpa);
        uint64_t data;

        /* qtest: the emulator's access, as an MMIO read would make it. */
        dev->media.direct.fault_emulated++;
        if (w) {
            adapter_access(w, gpa - w->fw->base, &data, 8, false,
                           MEMTXATTRS_UNSPECIFIED, NULL, 0);
        }
        *installed = true;
        return true;
    }
    if (!sptep) {
        return false;
    }
    if (cylon_spte_install(sptep, 0, CYLON_EMULATE_SPTE)) {
        FemuCxlDer *der = &dev->media.direct;

        if (!der->marked) {
            der->marked = g_hash_table_new_full(g_int64_hash, g_int64_equal,
                                                g_free, NULL);
        }
        g_hash_table_add(der->marked,
                         g_memdup2(&(uint64_t){dpa / 4096}, sizeof(uint64_t)));
        der->fault_emulated++;
        *installed = true;
    }
    return true;
}

/*
 * Fill the page at @gpa as a read miss and map it, for a fault exit of the
 * current vCPU. A retry runs for a page that is now resident, which is a
 * cache hit and charges no media time again (a revoked leaf, a decoder
 * change during the fill), or after a wait: a fill that kept nothing charged
 * nothing, and femu_cxl_fill_wait() found that another access or a recent
 * protection of another vCPU was the only obstacle and is gone. Before a
 * retry the page must still decode to the same device and page and be
 * admissible. @flags (FEMU_CXL_FILL_*) go to the fill. CXL lock, in an RCU
 * read section. Returns whether the page is mapped; @result is the last
 * access result.
 */
static bool cylon_fault_fill(uint64_t gpa, unsigned flags,
                             MemTxResult *result)
{
    int64_t deadline = qemu_clock_get_ns(QEMU_CLOCK_REALTIME) +
                       CYLON_FAULT_WAIT_NS;
    FemuCxlSsd *dev = cylon_fault_device(gpa);
    bool mapped = false;
    bool ready = false;
    uint64_t lpn = 0;
    unsigned i;

    *result = MEMTX_ERROR;
    for (i = 0; i < CYLON_FAULT_TRIES && !mapped; i++) {
        FemuCxlWindow *w = cylon_fault_window(gpa);
        FemuCxlSsd *now = cylon_fault_device(gpa);
        uint64_t dpa;

        if (!w || !now || now != dev || femu_cxl_bql_needed() ||
            !adapter_translate(CXL_TYPE3(now), gpa, 1, &dpa) ||
            (i && (dpa / 4096 != lpn ||
                   (!(flags & FEMU_CXL_FILL_FORCE) &&
                    !femu_cxl_admissible(&now->media, lpn)) ||
                   (!ready && !g_hash_table_contains(now->media.cache.entries,
                                                     &lpn))))) {
            break;
        }
        /* An invalidation during a wait: retry under the BQL only. */
        if (cylon_fault_scan_due(now)) {
            femu_cxl_need_bql();
            break;
        }
        lpn = dpa / 4096;
        ready = false;
        *result = adapter_access(w, gpa - w->fw->base, NULL, 1, false,
                                 MEMTXATTRS_UNSPECIFIED, &mapped, flags);
        if (*result != MEMTX_OK || mapped || i + 1 == CYLON_FAULT_TRIES ||
            cylon_fault_device(gpa) != dev || femu_cxl_bql_needed()) {
            break;
        }
        /* The wait drops the locks; the reference keeps the device. */
        object_ref(OBJECT(dev));
        ready = femu_cxl_fill_wait(&dev->media, lpn, deadline,
                                   flags & FEMU_CXL_FILL_KEEP_OWN);
        cxl_unref(dev);
    }
    return mapped;
}

bool cylon_test_fault_fill(uint64_t gpa, Error **errp)
{
    MemTxResult result;

    WITH_RCU_READ_LOCK_GUARD() {
        cylon_fault_fill(gpa, 0, &result);
    }
    if (result != MEMTX_OK) {
        error_setg(errp, "the fill failed");
        return false;
    }
    return true;
}

/*
 * KVM's emulator reaches the instruction's other pages through host memory,
 * not through FEMU and not through the EPT dirty bit. Before handing a
 * conflicting page to it, mark the resident pages that this instruction
 * faulted on for a write dirty, so their write-back is charged as the
 * emulated store would make it.
 */
static void cylon_fault_conflict_dirty(CylonFaultTrack *t, FemuCxlSsd *dev)
{
    unsigned i;

    for (i = 0; i < t->nprotect; i++) {
        CylonProtect *p = &t->protect[i];
        FemuCxlEntry *e;

        if (p->dev != dev || !p->write) {
            continue;
        }
        e = g_hash_table_lookup(dev->media.cache.entries, &p->lpn);
        if (e) {
            e->dirty = true;
        }
    }
}

/* What cylon_fault_overflow() may map outside the cache. */
typedef enum CylonOverflow {
    /* A refault whose instruction's own pages fill the set. */
    CYLON_OVERFLOW_CONFLICT,
    /* Any admissible page that a fill could not keep (version 2). */
    CYLON_OVERFLOW_ADMISSIBLE,
    /* Also a page that the caching API keeps uncached (walk, delivery). */
    CYLON_OVERFLOW_FORCE,
} CylonOverflow;

/*
 * Map a page that cannot keep a cache way without one, for this
 * instruction, charged as one fill, until the vCPU faults at another RIP or
 * 64 newer overflow pages replace it; the leaf then goes back to zero. Used
 * when the emulator cannot run the instruction (undecodable, a code fetch),
 * and in version 2 for every page that cannot stay, because the emulation
 * marker is an MMIO SPTE that a later event delivery or guest page walk
 * cannot pass. A model deviation, counted in der-fault-overflows (and
 * der-fault-forced for an uncached page): writes through that mapping are
 * not charged, and other vCPUs reach the page uncounted meanwhile. The
 * alternative, refilling into the set, evicts a page the instruction needs
 * and never ends.
 */
static bool cylon_fault_overflow(CylonFaultTrack *t, uint64_t gpa,
                                 CylonOverflow mode, MemTxResult *result)
{
    FemuCxlSsd *dev = cylon_fault_device(gpa);
    bool admissible;
    bool conflict;
    uint64_t dpa;
    uint64_t lpn;
    unsigned i;

    if (!dev || !adapter_translate(CXL_TYPE3(dev), gpa, 1, &dpa)) {
        return false;
    }
    admissible = femu_cxl_admissible(&dev->media, dpa / 4096);
    conflict = t->refault && admissible &&
               femu_cxl_fill_conflict(&dev->media, dpa / 4096);
    if ((mode == CYLON_OVERFLOW_CONFLICT && !conflict) ||
        (mode != CYLON_OVERFLOW_FORCE && !admissible)) {
        return false;
    }
    dev->media.direct.fault_conflicts += conflict;
    t->overflow_replaced = false;
    /*
     * FORCE follows the mode, not the check above: a cache disable or pin
     * that the fill waits behind can still make the page inadmissible.
     */
    if (!cylon_fault_fill(gpa, FEMU_CXL_FILL_KEEP_OWN |
                          FEMU_CXL_FILL_OVERFLOW |
                          (mode == CYLON_OVERFLOW_FORCE ?
                           FEMU_CXL_FILL_FORCE : 0), result)) {
        return false;
    }
    dev = cylon_fault_device(gpa);
    if (!dev || femu_cxl_bql_needed() ||
        !adapter_translate(CXL_TYPE3(dev), gpa, 1, &dpa)) {
        return false;
    }
    lpn = dpa / 4096;
    if (g_hash_table_contains(dev->media.cache.entries, &lpn)) {
        return true;
    }
    dev->media.direct.fault_overflows++;
    dev->media.direct.fault_forced +=
        !femu_cxl_admissible(&dev->media, lpn);
    for (i = 0; i < t->noverflow; i++) {
        if (t->overflow[i].dev == dev && t->overflow[i].lpn == lpn) {
            return true;
        }
    }
    if (t->noverflow == CYLON_OVERFLOW_PAGES) {
        cylon_overflow_release(&t->overflow[0]);
        memmove(&t->overflow[0], &t->overflow[1],
                --t->noverflow * sizeof(t->overflow[0]));
        t->overflow_replaced = true;
    }
    femu_cxl_overflow_add(&dev->media, lpn);
    object_ref(OBJECT(dev));
    t->overflow[t->noverflow++] = (CylonProtect) {
        .dev = dev, .lpn = lpn, .owner = t->cpu->cpu_index,
    };
    return true;
}

/*
 * Version 1 exit (an instruction the emulator cannot decode, or a code
 * fetch): fill and map the page. In version 2 the page is protected for the
 * instruction like any fill, and a refault whose instruction's own pages
 * fill the set maps outside the cache. Returns whether the page is mapped.
 */
static bool cylon_fault_decode(CylonFaultTrack *t, const CylonFault *f,
                               MemTxResult *result)
{
    uint64_t generation = 0;
    FemuCxlSsd *dev = cylon_fault_device(f->gpa);
    uint64_t dpa;
    bool mapped;

    if (dev) {
        generation = dev->media.invalidations;
    }
    mapped = cylon_fault_fill(f->gpa,
                              t->refault ? FEMU_CXL_FILL_KEEP_OWN : 0,
                              result);
    if (!mapped && !femu_cxl_bql_needed()) {
        mapped = cylon_fault_overflow(t, f->gpa, CYLON_OVERFLOW_CONFLICT,
                                      result);
    }
    dev = cylon_fault_device(f->gpa);
    if (!mapped || !dev || femu_cxl_bql_needed()) {
        return mapped && !femu_cxl_bql_needed();
    }
    dev->media.direct.emul_fills++;
    dev->media.direct.emul_fetch_fills += !!(f->flags & CYLON_FAULT_FETCH);
    if (cylon_v2 && dev->media.invalidations == generation &&
        adapter_translate(CXL_TYPE3(dev), f->gpa, 1, &dpa) &&
        g_hash_table_contains(dev->media.cache.entries,
                              &(uint64_t){dpa / 4096})) {
        cylon_fault_protect(t, dev, dpa / 4096, false);
    }
    t->unserved = 0;
    return true;
}

static bool cylon_fault_access(CylonFaultTrack *t, const CylonFault *f,
                               const char **why);

/*
 * A fault exit of vCPU test-owner at a fixed RIP, as KVM sends it for the
 * property @kind: test-fault a version 2 read, test-fault-walk the same by
 * the guest page walk, test-fault-delivery a misconfiguration during event
 * delivery (no access type), test-fault-decode an instruction the emulator
 * cannot decode (version 1).
 */
bool cylon_test_fault(FemuCxlSsd *dev, uint64_t gpa, const char *kind,
                             Error **errp)
{
    CPUState *cpu = qemu_get_cpu(MAX(dev->media.test_owner, 0));
    bool decode = !strcmp(kind, "test-fault-decode");
    CylonFault f = {
        .gpa = gpa,
        .rip = dev->media.test_rip,
        .flags = decode ? 0 : CYLON_FAULT_ACCESS,
    };
    MemTxResult result;
    const char *why = NULL;
    bool ok = false;

    if (!strcmp(kind, "test-fault-delivery")) {
        f.flags |= CYLON_FAULT_DELIVERY;
    } else if (!strcmp(kind, "test-fault-walk")) {
        f.flags |= CYLON_FAULT_READ | CYLON_FAULT_PAGE_WALK;
    } else if (!decode) {
        f.flags |= CYLON_FAULT_READ | CYLON_FAULT_FINAL;
    }
    if (!cpu) {
        error_setg(errp, "no vCPU %d", dev->media.test_owner);
        return false;
    }
    WITH_RCU_READ_LOCK_GUARD() {
        CylonFaultTrack *t = cylon_fault_track(cpu);

        if (!cylon_fault_budget(cpu, &f, t, dev)) {
            why = "retry budget exhausted (cylon-fault-stop)";
        } else if (decode) {
            ok = cylon_fault_decode(t, &f, &result);
        } else {
            ok = cylon_fault_access(t, &f, &why);
        }
    }
    if (!ok) {
        error_setg(errp, "%s", why ? why : "the fault failed");
    }
    return ok;
}

/*
 * A page mapped outside the cache for a version 2 exit: a served exit. It
 * restarts the repeat bound only while the instruction's overflow pages fit.
 * One that needs more than CYLON_OVERFLOW_PAGES releases its own pages in a
 * cycle, which mapping one more page does not end, and other fills at the
 * RIP can restart the repeat bound; so such mappings have a bound of their
 * own, cylon-fault-stop of them at one RIP. False: stop the VM.
 */
static bool cylon_fault_overflowed(CylonFaultTrack *t, const CylonFault *f)
{
    FemuCxlSsd *dev = cylon_fault_device(f->gpa);
    uint32_t stop = dev ? dev->media.cylon_fault_stop : CYLON_FAULT_STOP;

    if (dev) {
        dev->media.direct.emul_fills++;
        dev->media.direct.emul_fetch_fills += !!(f->flags & CYLON_FAULT_FETCH);
    }
    t->unserved = 0;
    if (!t->overflow_replaced) {
        t->repeats = 0;
        return true;
    }
    return !stop || ++t->overflow_cycles < stop;
}

#define CYLON_OVERFLOW_CYCLE "retry budget exhausted: the instruction at " \
    "this RIP needs more pages outside the cache than FEMU keeps, and they " \
    "replace each other (cylon-fault-stop)"


/*
 * Version 2 exit: the type is exact and nothing was emulated. Map an
 * admissible page (fill as a read miss; a store through the mapping sets the
 * EPT dirty bit) and protect it for this instruction. A page that cannot
 * keep a cache way maps outside the cache. Only a data access to a page
 * that the caching API keeps uncached goes back to KVM's emulator (version 1
 * path); a guest page walk or an event delivery maps even that page. So a
 * leaf of a page that may hold a guest page table, IDT, GDT, TSS or stack is
 * never an MMIO SPTE. Returns false to stop the VM, with @why set.
 */
static bool cylon_fault_access(CylonFaultTrack *t, const CylonFault *f,
                               const char **why)
{
    FemuCxlSsd *dev = cylon_fault_device(f->gpa);
    MemTxResult result = MEMTX_ERROR;
    uint64_t generation;
    bool installed;
    bool mapped;
    uint64_t *sptep;
    uint64_t dpa;
    uint64_t old;

    if (!dev || femu_cxl_bql_needed() ||
        !adapter_translate(CXL_TYPE3(dev), f->gpa, 1, &dpa)) {
        *why = cylon_fault_reason(f->gpa, MEMTX_ERROR);
        return false;
    }
    if (!t->counted) {
        t->counted = true;
        dev->media.direct.fault_reads += !!(f->flags & CYLON_FAULT_READ);
        dev->media.direct.fault_writes += !!(f->flags & CYLON_FAULT_WRITE);
        dev->media.direct.fault_fetches += !!(f->flags & CYLON_FAULT_FETCH);
        dev->media.direct.fault_walks += !!(f->flags & CYLON_FAULT_PAGE_WALK);
        dev->media.direct.fault_deliveries +=
            !!(f->flags & CYLON_FAULT_DELIVERY);
    }
    /* Decide before charging media time: emulation charges each access. */
    if (!femu_cxl_admissible(&dev->media, dpa / 4096)) {
        if (f->flags & CYLON_FAULT_MAP_ONLY) {
            if (cylon_fault_overflow(t, f->gpa, CYLON_OVERFLOW_FORCE,
                                     &result)) {
                if (!cylon_fault_overflowed(t, f)) {
                    *why = CYLON_OVERFLOW_CYCLE;
                    return false;
                }
                return true;
            }
            *why = cylon_fault_reason(f->gpa, result);
            return false;
        }
        if (cylon_fault_emulate(dev, f, &installed)) {
            return true;
        }
        *why = cylon_fault_reason(f->gpa, MEMTX_ERROR);
        return false;
    }
    generation = dev->media.invalidations;
    mapped = cylon_fault_fill(f->gpa,
                              t->refault ? FEMU_CXL_FILL_KEEP_OWN : 0,
                              &result);
    dev = cylon_fault_device(f->gpa);
    /* Decide nothing that the run under the BQL would decide again. */
    if (femu_cxl_bql_needed()) {
        return false;
    }
    if (!dev || !adapter_translate(CXL_TYPE3(dev), f->gpa, 1, &dpa)) {
        *why = cylon_fault_reason(f->gpa, result);
        return false;
    }
    if (mapped) {
        dev->media.direct.emul_fills++;
        dev->media.direct.emul_fetch_fills += !!(f->flags & CYLON_FAULT_FETCH);
        /* A reset or decoder change during the fill: protect nothing. */
        if (dev->media.invalidations == generation) {
            cylon_fault_protect(t, dev, dpa / 4096,
                                f->flags & CYLON_FAULT_WRITE);
        }
        t->unserved = 0;
        /*
         * A refault fill kept the vCPU's own pages, so it is not the
         * ping-pong the repeat bound looks for: another vCPU evicted the
         * page, and the instruction can run.
         */
        if (t->refault) {
            t->repeats = 0;
        }
        return true;
    }
    /* A frozen or newly present leaf: KVM or another vCPU acted; retry. */
    sptep = cylon_fault_sptep(dev, f->gpa);
    old = sptep ? qatomic_read(sptep) : 0;
    if (old != CYLON_REMOVED_SPTE && !(old & CYLON_MMU_PRESENT)) {
        /*
         * The fill kept nothing: the instruction's own pages fill the set
         * (more pages of one set than ways; der-fault-conflicts), or a held
         * victim outlasted the waits. Map the page outside the cache for
         * the instruction. Refilling here would evict a page the
         * instruction still needs, for ever.
         */
        if (cylon_fault_overflow(t, f->gpa,
                                 f->flags & CYLON_FAULT_MAP_ONLY ?
                                 CYLON_OVERFLOW_FORCE :
                                 CYLON_OVERFLOW_ADMISSIBLE, &result)) {
            if (!cylon_fault_overflowed(t, f)) {
                *why = CYLON_OVERFLOW_CYCLE;
                return false;
            }
            return true;
        }
        if (femu_cxl_bql_needed()) {
            return false;
        }
        dev = cylon_fault_device(f->gpa);
        /*
         * Only a cache disable or pin during the fill makes a data access
         * end on the emulator; cylon_fault_emulate() refuses the rest, and
         * a failed media read stops the VM.
         */
        if (!dev) {
            *why = cylon_fault_reason(f->gpa, result);
            return false;
        }
        cylon_fault_conflict_dirty(t, dev);
        if (!cylon_fault_emulate(dev, f, &installed)) {
            *why = cylon_fault_reason(f->gpa, result);
            return false;
        }
        /* The handoff serves the access: the budgets restart. */
        if (installed) {
            t->unserved = 0;
            t->repeats = 0;
            return true;
        }
    }
    /* A bounded budget for exits served without a mapping or a handoff. */
    if (++t->unserved > CYLON_FAULT_UNSERVED) {
        *why = "retry budget exhausted: 1000 consecutive exits at this RIP "
               "served without a mapping";
        return false;
    }
    return true;
}

typedef enum CylonServe {
    CYLON_SERVED,
    CYLON_STOP,
    /* Something on the way needs the BQL; nothing was decided. */
    CYLON_NEED_BQL,
} CylonServe;

/*
 * Serve one fault exit under the CXL lock, with or without the BQL. The
 * exit is recorded once (@noted), even when it is served a second time
 * under the BQL. Reports and stops only when it decided to.
 */
static CylonServe cylon_fault_serve(CPUState *cpu, const CylonFault *f,
                                    bool *noted)
{
    FemuCxlSsd *dev = cylon_fault_device(f->gpa);
    MemTxResult result = MEMTX_ERROR;
    const char *why = NULL;
    CylonFaultTrack *t;
    bool mapped;

    assert(femu_cxl_locked());
    /*
     * Ask for the BQL before anything is charged: a route it must walk, the
     * first fault, or a window scan that the mapping would need (a scan can
     * only become due with an invalidation, which also stops the mapping).
     */
    if (femu_cxl_bql_needed() || cylon_fault_scan_due(dev) ||
        (!bql_locked() && !cylon_fault_tracks)) {
        return CYLON_NEED_BQL;
    }
    t = cylon_fault_track(cpu);
    if (!*noted) {
        *noted = true;
        if (!cylon_fault_budget(cpu, f, t, dev)) {
            return CYLON_STOP;
        }
    }
    if (f->flags & CYLON_FAULT_ACCESS) {
        mapped = cylon_fault_access(t, f, &why);
    } else {
        mapped = cylon_fault_decode(t, f, &result);
    }
    if (mapped) {
        return CYLON_SERVED;
    }
    if (femu_cxl_bql_needed()) {
        return CYLON_NEED_BQL;
    }
    dev = cylon_fault_device(f->gpa);
    if (dev) {
        dev->media.direct.emul_failures++;
    }
    cylon_fault_report(cpu, f, t, why ? why :
                       cylon_fault_reason(f->gpa, result));
    cylon_fault_track_clear(t);
    return CYLON_STOP;
}

/*
 * Fill the page as a read miss and map it; the guest then executes the
 * instruction again, natively. A page that must stay uncached cannot be
 * served this way, and an instruction that keeps faulting at one RIP makes
 * no progress: both stop the VM instead of returning to the same fault.
 *
 * KVM calls this outside the BQL. With version 2 the fault is served under
 * the CXL lock alone, so misses of different vCPUs never wait for the BQL
 * or for each other's media time. Version 1 exits are rare and take the
 * BQL, so the CXL lock takes no mutex for version 1 MMIO. What needs the
 * BQL (a route through a switch or to another device, a window scan after
 * an invalidation) makes the service stop before it decides anything, and
 * the fault is served again under the BQL as before. As for MMIO dispatch,
 * an RCU read section keeps an unplugged window alive while the fill
 * waits; the window is looked up again by GPA after every wait instead of
 * trusting an earlier pointer.
 */
static bool cylon_fault_handle(CPUState *cpu, const CylonFault *f)
{
    /* Without version 2 the CXL lock is the BQL's (femu_cxl_lock()). */
    bool take = !bql_locked() && !femu_cxl_lock_is_bql_free();
    bool bql = bql_locked() || take;
    CylonServe served;
    bool noted = false;

    if (take) {
        bql_lock();
    }
    WITH_RCU_READ_LOCK_GUARD() {
        femu_cxl_lock();
        femu_cxl_clear_need_bql();
        served = cylon_fault_serve(cpu, f, &noted);
        femu_cxl_clear_need_bql();
        if (served == CYLON_NEED_BQL) {
            FemuCxlSsd *dev;

            assert(!bql);
            femu_cxl_unlock();
            bql_lock();
            femu_cxl_lock();
            dev = cylon_fault_device(f->gpa);
            if (dev) {
                dev->media.direct.fault_bql++;
            }
            served = cylon_fault_serve(cpu, f, &noted);
            assert(served != CYLON_NEED_BQL);
            femu_cxl_unlock();
            bql_unlock();
        } else {
            femu_cxl_unlock();
        }
    }
    if (take) {
        bql_unlock();
    }
    return served == CYLON_SERVED;
}

static bool cylon_fault_exit(CPUState *cpu, struct kvm_run *run)
{
    CylonFault f;

    memcpy(&f, run->padding, sizeof(f));
    return cylon_fault_handle(cpu, &f);
}

/*
 * qtest only: threads that act as vCPUs 0..n-1 and send fault exits at
 * random pages of a window, through the same service and locking as KVM's
 * exits, while the test changes the device under them. Mode 0 serves them
 * without the BQL, as KVM does with version 2; mode 1 holds the BQL for
 * each, as before; mode 2 calls the service without the BQL, as KVM does
 * with version 1, and leaves the CXL lock as it is.
 * A real vCPU cannot be unplugged inside its own exit, but these threads
 * are not the vCPUs: a test must not unplug a vCPU during a storm.
 */
typedef struct CylonStorm {
    QemuThread *threads;
    /* vCPUs 0..n-1, referenced while the threads run. */
    CPUState **cpus;
    unsigned nthreads;
    uint64_t base;
    uint64_t pages;
    uint64_t iters;
    uint32_t mode;
    uint32_t seed;
    uint64_t served;
    uint64_t stops;
    int64_t start_ns;
    uint64_t ns;
} CylonStorm;

static CylonStorm cylon_storm;

static void *cylon_storm_thread(void *opaque)
{
    unsigned index = (uintptr_t)opaque;
    CPUState *cpu = cylon_storm.cpus[index];
    GRand *rand = g_rand_new_with_seed(cylon_storm.seed + index);
    uint64_t i;

    rcu_register_thread();
    current_cpu = cpu;
    for (i = 0; i < cylon_storm.iters; i++) {
        uint32_t kind = g_rand_int_range(rand, 0, 16);
        CylonFault f = {
            .gpa = cylon_storm.base +
                   g_rand_int_range(rand, 0, cylon_storm.pages) * 4096 +
                   g_rand_int_range(rand, 0, 512) * 8,
            .rip = 0x1000 + index * 64 + (kind == 0 ? 16 : 0),
            .flags = kind == 0 ? 0 : CYLON_FAULT_ACCESS |
                     (kind < 4 ? CYLON_FAULT_WRITE : CYLON_FAULT_READ),
        };
        bool ok;

        if (cylon_storm.mode == 1) {
            bql_lock();
        }
        ok = cylon_fault_handle(cpu, &f);
        if (cylon_storm.mode == 1) {
            bql_unlock();
        }
        qatomic_inc(ok ? &cylon_storm.served : &cylon_storm.stops);
    }
    current_cpu = NULL;
    rcu_unregister_thread();
    g_rand_free(rand);
    return NULL;
}

/* "threads,pages,iters,mode,seed": start a storm on this device's window. */
void cylon_storm_start(FemuCxlSsd *dev, const char *spec,
                              Error **errp)
{
    unsigned threads;
    uint64_t pages;
    uint64_t iters;
    uint32_t mode;
    uint32_t seed;
    FemuCxlWindow *w;
    unsigned i;

    if (sscanf(spec, "%u,%" SCNu64 ",%" SCNu64 ",%" SCNu32 ",%" SCNu32,
               &threads, &pages, &iters, &mode, &seed) != 5 || !threads ||
        threads > current_machine->smp.max_cpus || !pages || mode > 2) {
        error_setg(errp, "test-storm is threads,pages,iters,mode,seed with "
                   "at most one thread per vCPU");
        return;
    }
    if (cylon_storm.threads) {
        error_setg(errp, "a storm is running");
        return;
    }
    for (i = 0; i < threads; i++) {
        if (!qemu_get_cpu(i)) {
            error_setg(errp, "test-storm needs vCPU %u", i);
            return;
        }
    }
    WITH_FEMU_CXL_LOCK() {
        w = QLIST_FIRST(&adapter_windows);
        if (w) {
            cylon_storm.base = w->fw->base;
            pages = MIN(pages, w->fw->size / 4096);
        }
        cylon_fault_tracks_init();
        /*
         * Mode 0 serves exits without the BQL, as version 2 does; mode 2
         * leaves the CXL lock as it is, so while it is no mutex the exits
         * take the BQL themselves, as version 1 exits do.
         */
        if (w && !mode) {
            adapter_lock_bql_free();
        }
    }
    if (!w) {
        error_setg(errp, "no window");
        return;
    }
    cylon_storm.nthreads = threads;
    cylon_storm.pages = pages;
    cylon_storm.iters = iters;
    cylon_storm.mode = mode;
    cylon_storm.seed = seed;
    cylon_storm.served = 0;
    cylon_storm.stops = 0;
    cylon_storm.start_ns = get_clock();
    cylon_storm.cpus = g_new0(CPUState *, threads);
    for (i = 0; i < threads; i++) {
        cylon_storm.cpus[i] = qemu_get_cpu(i);
        object_ref(OBJECT(cylon_storm.cpus[i]));
    }
    cylon_storm.threads = g_new0(QemuThread, threads);
    for (i = 0; i < threads; i++) {
        qemu_thread_create(&cylon_storm.threads[i], "femu-cxl-storm",
                           cylon_storm_thread, (void *)(uintptr_t)i,
                           QEMU_THREAD_JOINABLE);
    }
}

/* Join the storm; the threads may need the BQL meanwhile. */
void cylon_storm_wait(void)
{
    unsigned i;

    if (!cylon_storm.threads) {
        return;
    }
    bql_unlock();
    for (i = 0; i < cylon_storm.nthreads; i++) {
        qemu_thread_join(&cylon_storm.threads[i]);
    }
    bql_lock();
    cylon_storm.ns = get_clock() - cylon_storm.start_ns;
    for (i = 0; i < cylon_storm.nthreads; i++) {
        object_unref(OBJECT(cylon_storm.cpus[i]));
    }
    g_clear_pointer(&cylon_storm.cpus, g_free);
    g_clear_pointer(&cylon_storm.threads, g_free);
}

uint64_t cylon_storm_result(const char *name)
{
    return !strcmp(name, "test-storm-served") ?
               qatomic_read(&cylon_storm.served) :
           !strcmp(name, "test-storm-stops") ?
               qatomic_read(&cylon_storm.stops) : cylon_storm.ns;
}

/*
 * qtest only: the bookkeeping that concurrent faults share must add up once
 * they are idle: the guard and page holds are free, every set's queues hold
 * the cache's entries, and each protection and overflow count matches the
 * vCPU records that own it. Returns what is wrong, or NULL.
 */
const char *cylon_storm_check(FemuCxlSsd *dev)
{
    FemuCxlMedia *s = &dev->media;
    uint64_t queued = 0;
    GHashTableIter it;
    gpointer key;
    gpointer value;
    unsigned i;
    unsigned j;

    assert(femu_cxl_locked());
    if (s->busy || s->accesses || s->waiters || s->exclusive_waiters ||
        g_hash_table_size(s->pages)) {
        return "the guard or a page hold is still taken";
    }
    for (i = 0; s->started && i < s->cache.nsets; i++) {
        FemuCxlSet *set = &s->cache.sets[i];
        uint64_t n = set->small.length + set->main.length +
                     set->pinned.length;

        if (n > s->cache.ways) {
            return "a set holds more entries than ways";
        }
        queued += n;
    }
    if (s->started && (queued != g_hash_table_size(s->cache.entries) ||
                       s->cache_entries != queued)) {
        return "the set queues and the entry table disagree";
    }
    if (s->protect) {
        g_hash_table_iter_init(&it, s->protect);
        while (g_hash_table_iter_next(&it, &key, &value)) {
            GArray *guards = value;
            uint64_t lpn = *(uint64_t *)key;

            for (i = 0; i < guards->len; i++) {
                FemuCxlGuard *g = &g_array_index(guards, FemuCxlGuard, i);
                unsigned owned = 0;

                if (g->owner < 0 ||
                    g->owner >= current_machine->smp.max_cpus) {
                    return "a protection has no vCPU";
                }
                for (j = 0; j < cylon_fault_tracks[g->owner].nprotect; j++) {
                    CylonProtect *p = &cylon_fault_tracks[g->owner].protect[j];

                    owned += p->dev == dev && p->lpn == lpn;
                }
                if (owned != g->count) {
                    return "a protection count differs from its records";
                }
            }
        }
    }
    for (i = 0; cylon_fault_tracks && i < current_machine->smp.max_cpus;
         i++) {
        CylonFaultTrack *t = &cylon_fault_tracks[i];

        for (j = 0; j < t->nprotect; j++) {
            if (t->protect[j].dev == dev &&
                !femu_cxl_protected_by(s, i, t->protect[j].lpn)) {
                return "a vCPU record has no protection";
            }
        }
    }
    if (s->overflow) {
        g_hash_table_iter_init(&it, s->overflow);
        while (g_hash_table_iter_next(&it, &key, &value)) {
            uint64_t lpn = *(uint64_t *)key;
            unsigned owned = 0;

            for (i = 0; i < current_machine->smp.max_cpus; i++) {
                CylonFaultTrack *t = &cylon_fault_tracks[i];

                for (j = 0; j < t->noverflow; j++) {
                    owned += t->overflow[j].dev == dev &&
                             t->overflow[j].lpn == lpn;
                }
            }
            if (owned != GPOINTER_TO_UINT(value)) {
                return "an overflow count differs from its records";
            }
        }
    }
    return NULL;
}

/*
 * Per VM: the first slot whose device has cylon-emul-exit on turns it on.
 * Off, the kernel keeps stock KVM behaviour on such an access: #UD in guest
 * user mode, an internal-error exit in guest kernel mode. The first slot
 * also fixes the version, even with exits off (cylon_fault_version()); a
 * later device cannot change it.
 */
/*
 * Without version 2 every cold page is an MMIO SPTE. KVM ends the VM when an
 * event delivery meets one, so a guest page table, kernel stack or
 * descriptor table on a cold page is fatal. A guest kernel puts them there
 * when it onlines the CXL memory in a normal zone, which memory auto-online
 * does by default.
 */
static void cylon_warn_v1(void)
{
    if (!cylon_v2) {
        warn_report_once("femu-cxl-ssd: der=cylon runs without version 2 of "
                         "the fault exit: cold pages are MMIO entries, and "
                         "the VM stops with a KVM internal error when the "
                         "CPU delivers an interrupt through a guest page "
                         "table, stack or descriptor table on one. Online "
                         "the CXL memory as movable in the guest (no "
                         "auto-online; daxctl online-memory --movable)");
    }
}

static void cylon_fault_exit_enable(FemuCxlDer *der)
{
    static bool enabled;
    int version = kvm_check_extension(kvm_state, CYLON_CAP_FAULT_EXIT);
    bool want_v2 = cylon_fault_version(&der->dev->media, version);

    if (!der->dev->media.cylon_emul_exit) {
        cylon_warn_v1();
        return;
    }
    if (!enabled) {
        /*
         * Version 2 exits run without the BQL. Version 1 exits are rare
         * (undecodable instructions) and take the BQL, so with version 1
         * every holder of the CXL lock holds the BQL.
         */
        if (want_v2) {
            adapter_lock_bql_free();
        }
        if (version < 1 ||
            kvm_vm_enable_cap(kvm_state, CYLON_CAP_FAULT_EXIT, 0,
                              CYLON_FAULT_EXIT_ON |
                              (want_v2 ? CYLON_FAULT_EXIT_V2 : 0))) {
            warn_report_once("femu-cxl-ssd: the host kernel lacks "
                             "KVM_CAP_CYLON_FAULT_EXIT; an instruction KVM "
                             "cannot decode on an unmapped Cylon page fails "
                             "in the guest");
            cylon_warn_v1();
            return;
        }
        cylon_fault_tracks_init();
        kvm_set_exit_handler(CYLON_EXIT_FAULT, cylon_fault_exit);
        kvm_set_vcpu_destroy_hook(cylon_fault_vcpu_destroyed);
        cylon_v2 = want_v2;
        enabled = true;
    }
    cylon_warn_v1();
    der->emul_exit = true;
}

static bool cylon_install(FemuCxlDer *der, CXLFixedWindow *fw)
{
    FemuCylon *c = der->fast;
    uint64_t bytes = c->size / CYLON_PAGE_SIZE * sizeof(uint64_t);
    uint64_t covered = 0;
    unsigned i;

    if (!cylon_coverage(c, fw) || kvm_get_free_memslots() < 8 ||
        DIV_ROUND_UP(bytes, CYLON_SPT_CHUNK_SIZE) > CYLON_SPT_CHUNKS) {
        return false;
    }
    c->window = fw;
    for (i = 0; i < DIV_ROUND_UP(bytes, CYLON_SPT_CHUNK_SIZE); i++) {
        uint64_t length = cylon_spt_area_size(bytes, i);
        void *area = cylon_spt_area(length);

        if (area == MAP_FAILED) {
            return false;
        }
        c->areas[i] = area;
        c->area_sizes[i] = length;
        c->spt.spt_list[i].spt = area;
    }
    if (!c->reservation) {
        c->reservation = kvm_reserve_memslot();
        if (!c->reservation) {
            return false;
        }
    }
    {
        struct kvm_userspace_memory_region region = {
            .slot = kvm_reserved_memslot_id(c->reservation),
            .flags = KVM_CYLON_DUAL_MODE,
            .guest_phys_addr = fw->base,
            .memory_size = c->size,
            .userspace_addr = (uintptr_t)c->ram,
        };

        if (kvm_vm_ioctl(kvm_state, KVM_SET_USER_MEMORY_REGION, &region)) {
            return false;
        }
    }
    c->installed = true;
    cylon_fault_exit_enable(der);
    c->spt.gfn = fw->base / CYLON_PAGE_SIZE;
    if (kvm_vm_ioctl(kvm_state, CYLON_GET_LINEAR_SPT, &c->spt) ||
        c->spt.n <= 0 || c->spt.n > CYLON_SPT_CHUNKS) {
        return false;
    }
    for (i = 0; i < c->spt.n; i++) {
        CylonLinearSpt *part = &c->spt.spt_list[i];

        if (part->spt != c->areas[i] ||
            (uint64_t)part->npages * CYLON_PAGE_SIZE != c->area_sizes[i] ||
            !cylon_spt_chunk(part->offset, part->npages, bytes, &covered) ||
            !cylon_spt_mapped(c->areas[i], c->area_sizes[i])) {
            return false;
        }
    }
    if (covered != bytes) {
        return false;
    }
    der->available = true;
    return true;
}

static uint64_t *cylon_sptep(FemuCylon *c, uint64_t index)
{
    unsigned i;

    if (!c->installed || index >= c->size / CYLON_PAGE_SIZE ||
        !c->reservation) {
        return NULL;
    }
    for (i = 0; i < c->spt.n; i++) {
        CylonLinearSpt *part = &c->spt.spt_list[i];
        uint64_t first = (uint64_t)part->offset * 512;
        uint64_t entries = (uint64_t)part->npages * 512;

        if (index >= first && index - first < entries) {
            return part->spt + index - first;
        }
    }
    return NULL;
}

static void cylon_fail(FemuCxlDer *der)
{
    FemuCylon *c = der->fast;
    GHashTableIter it;
    gpointer value;

    g_hash_table_iter_init(&it, der->maps);
    while (g_hash_table_iter_next(&it, NULL, &value)) {
        CylonPage *page = value;
        FemuCxlEntry *entry = g_hash_table_lookup(der->cache->entries,
                                                 &page->lpn);

        if (entry) {
            entry->dirty = true;
        }
        if (page->sptep == cylon_sptep(c, page->lpn)) {
            uint64_t old = qatomic_read(page->sptep);

            while (!cylon_spte_revoked(old) &&
                   !cylon_spte_install(page->sptep, old, page->mmio)) {
                old = qatomic_read(page->sptep);
            }
            cylon_flush(c->window->base + page->lpn * CYLON_PAGE_SIZE);
        }
        der->revocations++;
        g_hash_table_iter_remove(&it);
        g_free(page);
    }
    der->mapped = 0;
    c->failed = true;
    cylon_release(c);
    cylon_unreserve(c);
    femu_cxl_der_fallback(der, "Cylon slot, SPT bounds or ioctl failure");
}

/* Slot publication precedes aux initialization in the host kernel. */
static void cylon_install_bh(void *opaque)
{
    FemuCylon *c = opaque;

    /*
     * A paused vCPU is outside every fault exit, so the pause is a full
     * barrier. Take the CXL lock only after it: a vCPU that waits for the
     * lock cannot pause.
     */
    pause_all_vcpus();
    femu_cxl_lock();
    /* Checked after the pause, so changes made while it waited count. */
    if (!c->detached && !c->failed &&
        !cxl_dev_media_disabled(&c->der->dev->parent_obj.cxl_dstate) &&
        cylon_coverage(c, c->pending_window) &&
        !cylon_install(c->der, c->pending_window)) {
        cylon_fail(c->der);
    }
    object_unref(OBJECT(c->pending_window));
    c->installing = false;
    /* Disabled media must keep trapping, so map nothing until re-enabled. */
    /* Cached pages map lazily on their next access; only a ratio is eager. */
    if (!c->detached && c->installed && c->der->ratio &&
        !cxl_dev_media_disabled(&c->der->dev->parent_obj.cxl_dstate)) {
        cylon_ratio_apply(c->der, c->window);
    }
    if (c->detached) {
        g_free_rcu(c, rcu);
    }
    femu_cxl_unlock();
    resume_all_vcpus();
}

static void cylon_drop(FemuCxlDer *der, CylonPage *page, bool dirty)
{
    FemuCxlEntry *entry = g_hash_table_lookup(der->cache->entries,
                                             &page->lpn);

    if (entry && dirty) {
        entry->dirty = true;
    }
    /* A kernel zap can be visible before its remote flush has completed. */
    if (dirty && !cylon_flush(der->fast->window->base +
                              page->lpn * CYLON_PAGE_SIZE)) {
        cylon_fail(der);
        return;
    }
    g_hash_table_remove(der->maps, &page->lpn);
    g_free(page);
    der->mapped--;
    der->revocations++;
}

/*
 * The frame check of the page that a fill maps next, made by the fill
 * itself while it waits for the media without the locks: a pagemap read
 * costs about 2 us. Its inputs are copied under the CXL lock; the slot may
 * be destroyed meanwhile, so the map trusts a passed check only if the
 * slot's inputs are still the same, and checks again under the lock
 * otherwise. Per thread: a thread runs one fill at a time.
 */
typedef struct CylonPfnCheck {
    bool pending;
    bool passed;
    CylonPagemap *pm;
    uintptr_t ram;
    uint64_t huge_size;
    uint64_t index;
    uint64_t frame;
} CylonPfnCheck;

static __thread CylonPfnCheck cylon_pfn_check;

/* An access ends: no later map may use its check. */
void femu_cxl_der_precheck_drop(void)
{
    CylonPfnCheck *p = &cylon_pfn_check;

    if (p->pending) {
        cylon_pagemap_put(p->pm);
    }
    p->pending = false;
    p->passed = false;
    p->pm = NULL;
}

void femu_cxl_der_precheck(FemuCxlDer *der, uint64_t lpn)
{
    FemuCylon *c = der->fast;

    assert(femu_cxl_locked());
    femu_cxl_der_precheck_drop();
    if (!der->cylon || !c || !c->installed || c->failed || c->batch ||
        lpn >= c->size / CYLON_PAGE_SIZE) {
        return;
    }
    qatomic_inc(&c->pm->refs);
    cylon_pfn_check = (CylonPfnCheck) {
        .pending = true,
        .pm = c->pm,
        .ram = (uintptr_t)c->ram,
        .huge_size = c->huge_size,
        .index = lpn * CYLON_PAGE_SIZE / c->huge_size,
        .frame = c->huge[lpn * CYLON_PAGE_SIZE / c->huge_size],
    };
}

/* Without locks; the reference keeps the descriptor open. */
void femu_cxl_der_precheck_run(void)
{
    CylonPfnCheck *p = &cylon_pfn_check;

    if (p->pending) {
        p->pending = false;
        p->passed = cylon_frame_current(p->pm->fd, p->ram, p->huge_size,
                                        p->index, p->frame);
        cylon_pagemap_put(p->pm);
    }
}

/* Whether this thread's check covers the frame of @dpa in @c; used once. */
static bool cylon_pfn_prechecked(FemuCylon *c, uint64_t dpa)
{
    CylonPfnCheck p = cylon_pfn_check;
    uint64_t index = dpa / c->huge_size;

    femu_cxl_der_precheck_drop();
    return p.passed && p.pm == c->pm && p.ram == (uintptr_t)c->ram &&
           p.huge_size == c->huge_size && p.index == index &&
           p.frame == c->huge[index];
}

bool femu_cylon_map(FemuCxlDer *der, CXLFixedWindow *fw,
                    uint64_t hpa, uint64_t dpa)
{
    FemuCylon *c = der->fast;
    uint64_t index;
    uint64_t pa;
    uint64_t *sptep = NULL;
    uint64_t old;
    CylonPage *page;

    if (!c || c->failed || c->installing) {
        return false;
    }
    /* A DPA skip or offset base is valid but cannot use the identity slot. */
    if (hpa < fw->base || hpa - fw->base != dpa) {
        der->fallbacks++;
        return false;
    }
    if (!cylon_page_index(dpa, c->size, c->size / CYLON_PAGE_SIZE, &index) ||
        !cylon_page_address(c->huge, c->size / c->huge_size, c->huge_size,
                            index * CYLON_PAGE_SIZE, &pa)) {
        cylon_fail(der);
        return false;
    }
    /* A ratio batch reads the pagemap once per huge page, not per page. */
    if (!cylon_pfn_prechecked(c, dpa) &&
        !cylon_pfn_current(c->pagemap, c->huge, (uintptr_t)c->ram,
                           c->huge_size, dpa,
                           c->batch ? &c->checked_huge : NULL)) {
        cylon_fail(der);
        return false;
    }
    if (!c->installed) {
        c->installing = true;
        c->pending_window = fw;
        object_ref(OBJECT(fw));
        aio_bh_schedule_oneshot(qemu_get_aio_context(), cylon_install_bh, c);
        return false;
    }
    if (c->window != fw || !c->reservation) {
        cylon_fail(der);
        return false;
    }
    sptep = cylon_sptep(c, index);
    if (!sptep) {
        cylon_fail(der);
        return false;
    }
    old = qatomic_read(sptep);
    page = g_hash_table_lookup(der->maps, &index);
    if (page && page->sptep == sptep && cylon_spte_revoked(old)) {
        cylon_drop(der, page, true);
        return false;
    }
    if (page) {
        if (page->sptep != sptep || !cylon_spte_is_direct(old, pa)) {
            cylon_fail(der);
            return false;
        }
        return true;
    }
    /*
     * Version 1: only a ratio pre-maps pages the guest never touched. An
     * empty leaf can be restored to zero without guessing a generation;
     * elsewhere let KVM's first fault create the MMIO entry, as before
     * ratios existed. Version 2: an empty leaf is the cold state.
     */
    if (old == CYLON_REMOVED_SPTE || (!old && !c->batch && !cylon_v2)) {
        return false;
    }
    if (old && old != CYLON_EMULATE_SPTE &&
        ((old & 7) != CYLON_MMIO_VALUE || (old & CYLON_MMU_PRESENT))) {
        cylon_fail(der);
        return false;
    }
    if (!cylon_spte_install(sptep, old, cylon_direct_spte(pa))) {
        return false;
    }
    page = g_new0(CylonPage, 1);
    page->lpn = index;
    /* Version 2 revokes to the cold state, never to an MMIO entry. */
    page->mmio = cylon_v2 ? 0 : old;
    page->sptep = sptep;
    g_hash_table_insert(der->maps, &page->lpn, page);
    der->mapped++;
    if (cylon_v2) {
        FemuCxlEntry *entry = g_hash_table_lookup(der->cache->entries, &index);

        /* Revoked ahead of an eviction that has not come. */
        if (entry && entry->der_ahead) {
            entry->der_ahead = false;
            der->ahead_remaps++;
        }
    }
    /*
     * No flush: the replaced MMIO entry is not present, so no TLB holds a
     * translation from it. KVM does not flush when a fault fills such an entry.
     */
    der->remaps++;
    return true;
}

void cylon_ratio_apply(FemuCxlDer *der, CXLFixedWindow *fw)
{
    FemuCylon *c = der->fast;
    uint64_t lpn;

    if (!c || c->failed) {
        return;
    }
    if (!c->installed) {
        femu_cylon_map(der, fw, fw->base, 0);
        return;
    }
    c->batch = true;
    c->checked_huge = UINT64_MAX;
    for (lpn = 0; c->installed && lpn < c->size / 4096; lpn++) {
        if (femu_cxl_ratio_selected(der->ratio, lpn)) {
            femu_cylon_map(der, fw, fw->base + lpn * 4096, lpn * 4096);
        }
    }
    c->batch = false;
    if (c->installed && !cylon_flush(fw->base)) {
        cylon_fail(der);
    }
}

typedef struct CylonRevokeFlush {
    FemuCxlDer *der;
    /* The victim's: where the flush covers one GFN, that is the one. */
    uint64_t gpa;
} CylonRevokeFlush;

static bool cylon_revoke_flush(void *opaque, unsigned step)
{
    CylonRevokeFlush *f = opaque;

    f->der->revoke_flushes++;
    return cylon_flush(f->gpa);
}

static bool cylon_listed(CylonPage **pages, unsigned n, CylonPage *page)
{
    unsigned i;

    for (i = 0; i < n; i++) {
        if (pages[i] == page) {
            return true;
        }
    }
    return false;
}

/*
 * A page that a revocation of another page can take along: tracked, cached,
 * and mapped by our direct entry with A set (one with A clear is revoked
 * later without a flush). Anything unexpected is left for the page's own
 * revocation to find.
 */
static bool cylon_ahead(FemuCxlDer *der, uint64_t lpn, CylonPage **pagep,
                        uint64_t *pa)
{
    FemuCylon *c = der->fast;
    CylonPage *page = g_hash_table_lookup(der->maps, &lpn);
    uint64_t old;

    if (!page || page->sptep != cylon_sptep(c, lpn) ||
        !g_hash_table_contains(der->cache->entries, &lpn) ||
        !cylon_page_address(c->huge, c->size / c->huge_size, c->huge_size,
                            lpn * CYLON_PAGE_SIZE, pa)) {
        return false;
    }
    old = qatomic_read(page->sptep);
    *pagep = page;
    return cylon_spte_is_direct(old, *pa) && (old & CYLON_EPT_ACCESSED);
}

/*
 * Revoke @lpn; with @n pages @ahead (version 2 only), revoke those in the
 * same two flushes. They keep their cache entries, with the dirty state
 * sampled here, and their next access maps them again as a hit.
 *
 * With @flush false the caller deletes the slot next, which flushes every
 * translation, so the flush after the swap would be redundant. With @all the
 * caller revokes every page, so none counts as taken ahead of an eviction.
 */
static void cylon_remove_pages(FemuCxlDer *der, uint64_t lpn,
                               const uint64_t *ahead, unsigned n, bool flush,
                               bool all)
{
    CylonPage *page = g_hash_table_lookup(der->maps, &lpn);
    FemuCylon *c = der->fast;
    CylonRevoke r[FEMU_CXL_REVOKE_BATCH_MAX];
    CylonPage *pages[FEMU_CXL_REVOKE_BATCH_MAX];
    CylonRevokeFlush f = { .der = der };
    unsigned count = 1;
    unsigned i;
    uint64_t old;
    uint64_t pa;

    if (!page) {
        return;
    }
    if (page->sptep != cylon_sptep(c, lpn) ||
        !cylon_page_address(c->huge, c->size / c->huge_size, c->huge_size,
                            lpn * CYLON_PAGE_SIZE, &pa)) {
        cylon_fail(der);
        return;
    }
    old = qatomic_read(page->sptep);
    if (cylon_spte_revoked(old)) {
        cylon_drop(der, page, true);
        return;
    }
    if (!cylon_spte_is_direct(old, pa)) {
        cylon_fail(der);
        return;
    }
    /*
     * A clear: no page walk has used the entry since it was installed, so no
     * TLB holds a translation from it, and D is clear too. Swap in the MMIO
     * entry without flushing; if the CPU sets A first, the exchange fails and
     * the full revocation below runs.
     */
    if (!(old & CYLON_EPT_ACCESSED) &&
        cylon_spte_install(page->sptep, old, page->mmio)) {
        der->quiet_revocations++;
        cylon_drop(der, page, false);
        return;
    }
    r[0] = (CylonRevoke) { .sptep = page->sptep, .pa = pa,
                           .cold = page->mmio };
    pages[0] = page;
    if (!cylon_v2 || !c->flush_vm) {
        n = 0;
    }
    for (i = 0; i < n && count < MIN(der->revoke_batch,
                                     FEMU_CXL_REVOKE_BATCH_MAX); i++) {
        CylonPage *next;
        uint64_t next_pa;

        if (cylon_ahead(der, ahead[i], &next, &next_pa) &&
            !cylon_listed(pages, count, next)) {
            r[count] = (CylonRevoke) { .sptep = next->sptep, .pa = next_pa,
                                       .cold = next->mmio };
            pages[count++] = next;
        }
    }
    f.gpa = c->window->base + lpn * CYLON_PAGE_SIZE;
    if (!cylon_revoke(r, count, flush, cylon_revoke_flush, &f)) {
        cylon_fail(der);
        return;
    }
    for (i = 0; i < count; i++) {
        FemuCxlEntry *entry = g_hash_table_lookup(der->cache->entries,
                                                 &pages[i]->lpn);

        if (entry && r[i].dirty) {
            entry->dirty = true;
        }
        if (entry && i && !all) {
            entry->der_ahead = true;
        }
        cylon_drop(der, pages[i], false);
    }
    if (!all) {
        der->revoked_ahead += count - 1;
    }
}

static void cylon_remove_page(FemuCxlDer *der, uint64_t lpn, bool flush)
{
    cylon_remove_pages(der, lpn, NULL, 0, flush, false);
}

void cylon_ratio_revoke(FemuCxlDer *der)
{
    while (g_hash_table_size(der->maps)) {
        GHashTableIter it;
        gpointer key;

        g_hash_table_iter_init(&it, der->maps);
        g_hash_table_iter_next(&it, &key, NULL);
        cylon_remove_page(der, *(uint64_t *)key, true);
    }
}

/*
 * Revoke every direct page and keep the slot. Without the slot the window is
 * plain MMIO, and an instruction that KVM cannot decode (VEX, EVEX) raises #UD
 * in the guest instead of reaching FEMU, until an instruction that KVM can
 * emulate reinstalls the slot. Pages share flushes as in a batched eviction.
 */
void femu_cylon_revoke_all(FemuCxlDer *der)
{
    uint64_t lpns[FEMU_CXL_REVOKE_BATCH_MAX];

    if (!der->fast || !der->fast->installed) {
        return;
    }
    while (g_hash_table_size(der->maps)) {
        GHashTableIter it;
        gpointer key;
        unsigned n = 0;

        g_hash_table_iter_init(&it, der->maps);
        while (n < MAX(1, MIN(der->revoke_batch, G_N_ELEMENTS(lpns))) &&
               g_hash_table_iter_next(&it, &key, NULL)) {
            lpns[n++] = *(uint64_t *)key;
        }
        cylon_remove_pages(der, lpns[0], lpns + 1, n - 1, true, true);
    }
}

/*
 * Match the slot to what the guest configured, after an operation that can
 * change the decoders or the media state. While the window decodes linearly
 * to this device and the media is enabled, the slot is installed, so the
 * guest's first access may be any instruction. Otherwise it is deleted: a
 * fault exit that cannot be served stops the VM, and MMIO does not. So a
 * device without a cache or a ratio, which never maps a page, gets no slot.
 * BQL and CXL lock.
 */
void femu_cylon_settle(FemuCxlDer *der)
{
    FemuCylon *c = der->fast;
    FemuCxlWindow *w;
    bool wanted;

    if (!c || c->failed || c->detached) {
        return;
    }
    assert(bql_locked());
    wanted = (der->dev->media.cache_pages || der->ratio) &&
             !cxl_dev_media_disabled(&der->dev->parent_obj.cxl_dstate);
    if (c->installed) {
        if (wanted && cylon_coverage(c, c->window)) {
            /* A ratio's pages stay mapped without an access. */
            if (der->ratio) {
                cylon_ratio_apply(der, c->window);
            }
            return;
        }
        femu_cylon_clear(der);
    }
    if (!wanted || c->installing) {
        return;
    }
    QLIST_FOREACH(w, &adapter_windows, next) {
        /* The coverage check is cheap; der_window() can walk the QOM tree. */
        if (cylon_coverage(c, w->fw) && der_window(der, w->fw->base) == w->fw) {
            /* Not installed yet: this only schedules cylon_install_bh(). */
            femu_cylon_map(der, w->fw, w->fw->base, 0);
            break;
        }
    }
}

/* Revoke every direct page and delete the slot. */
void femu_cylon_clear(FemuCxlDer *der)
{
    FemuCylon *c = der->fast;

    if (!c) {
        return;
    }
    while (g_hash_table_size(der->maps)) {
        GHashTableIter it;
        gpointer key;

        g_hash_table_iter_init(&it, der->maps);
        g_hash_table_iter_next(&it, &key, NULL);
        cylon_remove_page(der, *(uint64_t *)key, false);
    }
    cylon_release(c);
}

/* Evict one page and keep the slot, so other direct pages stay mapped. */
void femu_cylon_remove(FemuCxlDer *der, uint64_t lpn)
{
    if (der->fast && der->fast->installed) {
        cylon_remove_page(der, lpn, true);
    }
}

void femu_cylon_unmark(FemuCxlDer *der)
{
    FemuCylon *c = der->fast;
    GHashTableIter it;
    gpointer key;

    g_hash_table_iter_init(&it, der->marked);
    while (g_hash_table_iter_next(&it, &key, NULL)) {
        uint64_t lpn = *(uint64_t *)key;
        uint64_t *sptep = c ? cylon_sptep(c, lpn) : NULL;
        uint64_t old;

        if (sptep && !femu_cxl_admissible(&der->dev->media, lpn)) {
            continue;
        }
        old = sptep ? qatomic_read(sptep) : 0;
        /*
         * The marker, or the MMIO SPTE KVM made of it, to zero: both are
         * not present, so no TLB holds the page and no flush is needed.
         * KVM can turn the marker into its MMIO SPTE meanwhile: read again
         * until the exchange lands or the value is no longer the marker's.
         * A vCPU's software MMIO cache may still name the page; it only
         * sends an emulated access through FEMU's MMIO path, which serves
         * it.
         */
        while (old == CYLON_EMULATE_SPTE ||
               ((old & 7) == CYLON_MMIO_VALUE &&
                !(old & CYLON_MMU_PRESENT))) {
            if (cylon_spte_install(sptep, old, 0)) {
                break;
            }
            old = qatomic_read(sptep);
        }
        g_hash_table_iter_remove(&it);
    }
}

/*
 * Version 2 maps every filled page and the guest then uses it, so A is set
 * at nearly every eviction and each revocation flushes the VM twice. Those
 * flushes cover every page, so pages evicted soon after can share them.
 */
unsigned femu_cylon_batch(FemuCxlDer *der, uint64_t lpn)
{
    FemuCylon *c = der->fast;
    CylonPage *page;
    uint64_t old;

    if (!cylon_v2 || !c || !c->installed || !c->flush_vm ||
        der->revoke_batch < 2) {
        return 0;
    }
    page = g_hash_table_lookup(der->maps, &lpn);
    if (!page || page->sptep != cylon_sptep(c, lpn)) {
        return 0;
    }
    old = qatomic_read(page->sptep);
    if (cylon_spte_revoked(old) || !(old & CYLON_EPT_ACCESSED)) {
        return 0;
    }
    return MIN(der->revoke_batch, FEMU_CXL_REVOKE_BATCH_MAX) - 1;
}

void femu_cylon_remove_batch(FemuCxlDer *der, uint64_t lpn,
                                    const uint64_t *ahead, unsigned n)
{
    if (der->fast && der->fast->installed) {
        cylon_remove_pages(der, lpn, ahead, n, true, false);
    }
}

bool femu_cylon_sample(FemuCxlDer *der, uint64_t lpn)
{
    FemuCylon *c = der->fast;
    CylonPage *page;
    bool dirty;
    uint64_t pa;

    if (!c || !c->installed) {
        return false;
    }
    page = g_hash_table_lookup(der->maps, &lpn);
    if (!page) {
        return false;
    }
    if (page->sptep != cylon_sptep(c, lpn) ||
        !cylon_page_address(c->huge, c->size / c->huge_size, c->huge_size,
                            lpn * CYLON_PAGE_SIZE, &pa)) {
        cylon_fail(der);
        return false;
    }
    if (!cylon_spte_take_dirty(page->sptep, cylon_direct_spte(pa), &dirty)) {
        /* KVM revoked it, which counts as dirty; anything else is fatal. */
        if (cylon_spte_revoked(qatomic_read(page->sptep))) {
            cylon_drop(der, page, true);
        } else {
            cylon_fail(der);
        }
        return false;
    }
    /* A TLB entry that already has D set would not set it again. */
    if (dirty && !cylon_flush(c->window->base + lpn * CYLON_PAGE_SIZE)) {
        cylon_fail(der);
    }
    return dirty;
}

/* Only map changes over the installed window can expose overlapping RAM. */
static void cylon_region_change(MemoryListener *listener,
                                MemoryRegionSection *section)
{
    FemuCylon *c = container_of(listener, FemuCylon, listener);
    uint64_t start = section->offset_within_address_space;
    uint64_t size = int128_get64(section->size);
    FEMU_CXL_LOCK_GUARD();

    if (c->installed && size && start < c->window->base + c->window->size &&
        c->window->base < start + size) {
        femu_cylon_clear(c->der);
        c->rearm = true;
    }
}

static void cylon_listener_commit(MemoryListener *listener)
{
    FemuCylon *c = container_of(listener, FemuCylon, listener);
    FEMU_CXL_LOCK_GUARD();

    if (c->rearm && !c->detached && !c->failed && !c->installing &&
        cylon_coverage(c, c->window)) {
        c->rearm = false;
        /* With the slot back already, this would map page 0 uncached. */
        if (!c->installed) {
            femu_cylon_map(c->der, c->window, c->window->base, 0);
        }
    }
}

static bool cylon_log_start(MemoryListener *listener, Error **errp)
{
    FemuCylon *c = container_of(listener, FemuCylon, listener);
    FEMU_CXL_LOCK_GUARD();

    femu_cylon_clear(c->der);
    cylon_unreserve(c);
    c->failed = true;
    c->logging = true;
    femu_cxl_der_fallback(c->der, "external slots cannot track dirty logging");
    return true;
}

static void cylon_log_stop(MemoryListener *listener)
{
    FemuCylon *c = container_of(listener, FemuCylon, listener);
    FEMU_CXL_LOCK_GUARD();

    c->logging = false;
}

/* Retry after reset; the slot is gone, so no stale translation survives. */
void femu_cylon_reset(FemuCxlDer *der)
{
    FemuCylon *c = der->fast;

    cylon_fault_forget(der->dev);
    if (c && c->failed && !c->logging && !c->installed) {
        c->failed = false;
    }
}

void femu_cylon_destroy(FemuCxlDer *der)
{
    FemuCylon *c = der->fast;

    cylon_fault_forget(der->dev);
    if (c) {
        c->detached = true;
        memory_listener_unregister(&c->listener);
        cylon_release(c);
        cylon_unreserve(c);
        if (c->locked) {
            munlock(c->ram, c->size);
        }
        g_free(c->huge);
        cylon_pagemap_put(c->pm);
        if (!c->installing) {
            g_free_rcu(c, rcu);
        }
        der->fast = NULL;
    }
}
#else
void cylon_ratio_apply(FemuCxlDer *der, CXLFixedWindow *fw)
{
}

void cylon_ratio_revoke(FemuCxlDer *der)
{
}

FemuCylon *femu_cylon_prepare(FemuCxlDer *der, const char **reason)
{
    *reason = "Cylon requires KVM";
    return NULL;
}

bool femu_cylon_map(FemuCxlDer *der, CXLFixedWindow *fw,
                    uint64_t hpa, uint64_t dpa)
{
    return false;
}

void femu_cylon_remove(FemuCxlDer *der, uint64_t lpn)
{
}

void femu_cylon_unmark(FemuCxlDer *der)
{
}

unsigned femu_cylon_batch(FemuCxlDer *der, uint64_t lpn)
{
    return 0;
}

void femu_cylon_remove_batch(FemuCxlDer *der, uint64_t lpn,
                                    const uint64_t *ahead, unsigned n)
{
}

void femu_cylon_destroy(FemuCxlDer *der)
{
}

void femu_cylon_revoke_all(FemuCxlDer *der)
{
}

void femu_cylon_settle(FemuCxlDer *der)
{
}

void femu_cylon_clear(FemuCxlDer *der)
{
}

void femu_cylon_reset(FemuCxlDer *der)
{
}

bool femu_cylon_sample(FemuCxlDer *der, uint64_t lpn)
{
    return false;
}

void femu_cxl_der_precheck(FemuCxlDer *der, uint64_t lpn)
{
}

void femu_cxl_der_precheck_run(void)
{
}

void femu_cxl_der_precheck_drop(void)
{
}

bool cylon_test_fault_fill(uint64_t gpa, Error **errp)
{
    error_setg(errp, "fault exits need KVM support");
    return false;
}

bool cylon_test_fault(FemuCxlSsd *dev, uint64_t gpa,
                             const char *kind, Error **errp)
{
    error_setg(errp, "fault exits need KVM support");
    return false;
}

void cylon_storm_start(FemuCxlSsd *dev, const char *spec,
                              Error **errp)
{
    error_setg(errp, "fault exits need KVM support");
}

void cylon_storm_wait(void)
{
}

const char *cylon_storm_check(FemuCxlSsd *dev)
{
    return NULL;
}

uint64_t cylon_storm_result(const char *name)
{
    return 0;
}
#endif

/*
 * A Cylon ratio maps up to one entry per media page, so stop at @limit
 * bytes: the dump runs under the locks.
 */
void cxl_dump_spt(FemuCxlDer *der, FILE *file, uint64_t limit)
{
    GHashTableIter it;
    gpointer value;
    uint64_t bytes;
    int n;

    n = fprintf(file, "mode=%s ratio=%" PRIu64 " mapped=%" PRIu64 "\n",
                der->cylon ? "cylon" : (der->uffd ? "uffd" : "memslot"),
                der->ratio, der->mapped);
    bytes = MAX(n, 0);
    g_hash_table_iter_init(&it, der->maps);
    while (g_hash_table_iter_next(&it, NULL, &value)) {
        if (bytes >= limit) {
            fprintf(file, "truncated at log-limit\n");
            der->dev->media.log_dropped++;
            return;
        }
#ifdef CONFIG_KVM
        if (der->cylon) {
            CylonPage *page = value;

            n = fprintf(file, "lpn=%" PRIu64 " spte=%016" PRIx64 "\n",
                        page->lpn, qatomic_read(page->sptep));
        } else
#endif
        if (der->uffd) {
            uint64_t *lpn = value;

            n = fprintf(file, "lpn=%" PRIu64 " uffd=1\n", *lpn);
        } else {
            FemuCxlMap *map = value;

            n = fprintf(file, "lpn=%" PRIu64 " pages=%" PRIu64 "\n",
                        map->lpn, map->pages);
        }
        bytes += MAX(n, 0);
    }
}
