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
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#endif
#include "cxl-adapter-internal.h"

typedef struct FemuCxlLsaCommand {
    uint64_t command;
    uint64_t argument;
} FemuCxlLsaCommand;

/* Get LSA byte 0 for a command left to run after the read returns. */
#define FEMU_CXL_LSA_QUEUED 2
static void (*parent_realize)(PCIDevice *dev, Error **errp);
static void (*parent_exit)(PCIDevice *dev);
static void (*parent_config_write)(PCIDevice *, uint32_t, uint32_t, int);
static ResettablePhases parent_reset;
static uint64_t (*parent_lsa_size)(CXLType3Dev *);
static uint64_t (*parent_get_lsa)(CXLType3Dev *, void *, uint64_t, uint64_t);
static void (*parent_set_lsa)(CXLType3Dev *, const void *, uint64_t, uint64_t);

#define FEMU_CXL_LSA_SIZE (128 * MiB)
#define FEMU_CXL_IO_LOGS 64
/* Statistics appends a guest can cause: a burst, then this many a second. */
#define FEMU_CXL_STATS_BURST 64
#define FEMU_CXL_STATS_RATE 100
/* Version 2 of the Cylon fault exit is on for the VM (per VM). CXL lock. */
bool cylon_v2;
/* The first Cylon slot of the VM chose the fault exit version. CXL lock. */
static bool cylon_version_fixed;


/* Resolve by path only until machine-init-done has linked the targets. */
static PCIHostState *adapter_host(CXLFixedWindow *fw, unsigned index)
{
    Object *obj = fw->target_hbs[index] ? OBJECT(fw->target_hbs[index]) :
                  object_resolve_path_type(fw->targets[index],
                                           TYPE_PXB_CXL_DEV, NULL);

    return obj ? PCI_HOST_BRIDGE(PXB_CXL_DEV(obj)->cxl_host_bridge) : NULL;
}

static bool adapter_hdm_find_target(uint32_t *cache_mem, hwaddr addr,
                                uint8_t *target)
{
    int hdm_inc = R_CXL_HDM_DECODER1_BASE_LO - R_CXL_HDM_DECODER0_BASE_LO;
    unsigned int hdm_count;
    bool found = false;
    int i;
    uint32_t cap;

    cap = ldl_le_p(cache_mem + R_CXL_HDM_DECODER_CAPABILITY);
    hdm_count = cxl_decoder_count_dec(FIELD_EX32(cap,
                                                 CXL_HDM_DECODER_CAPABILITY,
                                                 DECODER_COUNT));
    for (i = 0; i < hdm_count; i++) {
        uint32_t ctrl;
        uint32_t ig_enc;
        uint32_t iw_enc;
        uint32_t target_idx;
        uint32_t low;
        uint32_t high;
        uint64_t base;
        uint64_t size;

        low = ldl_le_p(cache_mem + R_CXL_HDM_DECODER0_BASE_LO + i * hdm_inc);
        high = ldl_le_p(cache_mem + R_CXL_HDM_DECODER0_BASE_HI + i * hdm_inc);
        base = (low & 0xf0000000) | ((uint64_t)high << 32);
        low = ldl_le_p(cache_mem + R_CXL_HDM_DECODER0_SIZE_LO + i * hdm_inc);
        high = ldl_le_p(cache_mem + R_CXL_HDM_DECODER0_SIZE_HI + i * hdm_inc);
        size = (low & 0xf0000000) | ((uint64_t)high << 32);
        if (addr < base || addr >= base + size) {
            continue;
        }

        ctrl = ldl_le_p(cache_mem + R_CXL_HDM_DECODER0_CTRL + i * hdm_inc);
        if (!FIELD_EX32(ctrl, CXL_HDM_DECODER0_CTRL, COMMITTED)) {
            return false;
        }
        found = true;
        ig_enc = FIELD_EX32(ctrl, CXL_HDM_DECODER0_CTRL, IG);
        iw_enc = FIELD_EX32(ctrl, CXL_HDM_DECODER0_CTRL, IW);
        target_idx = (addr / cxl_decode_ig(ig_enc)) % (1 << iw_enc);
        /* The list holds eight targets; a guest can program more ways. */
        if (target_idx >= 8) {
            return false;
        }

        if (target_idx < 4) {
            uint32_t val = ldl_le_p(cache_mem +
                                    R_CXL_HDM_DECODER0_TARGET_LIST_LO +
                                    i * hdm_inc);
            *target = extract32(val, target_idx * 8, 8);
        } else {
            uint32_t val = ldl_le_p(cache_mem +
                                    R_CXL_HDM_DECODER0_TARGET_LIST_HI +
                                    i * hdm_inc);
            *target = extract32(val, (target_idx - 4) * 8, 8);
        }
        break;
    }

    return found;
}

static PCIDevice *adapter_route(CXLFixedWindow *fw, hwaddr addr)
{
    CXLComponentState *hb_cstate;
    CXLComponentState *usp_cstate;
    PCIHostState *hb;
    CXLUpstreamPort *usp;
    int rb_index;
    uint32_t *cache_mem;
    uint8_t target;
    bool target_found;
    PCIDevice *rp;
    PCIDevice *d;

    /* Address is relative to memory region. Convert to HPA */
    addr += fw->base;

    rb_index = (addr / cxl_decode_ig(fw->enc_int_gran)) % fw->num_targets;
    hb = adapter_host(fw, rb_index);
    if (!hb || !hb->bus || !pci_bus_is_cxl(hb->bus)) {
        return NULL;
    }

    if (cxl_get_hb_passthrough(hb)) {
        rp = pcie_find_port_first(hb->bus);
        if (!rp) {
            return NULL;
        }
    } else {
        hb_cstate = cxl_get_hb_cstate(hb);
        if (!hb_cstate) {
            return NULL;
        }

        cache_mem = hb_cstate->crb.cache_mem_registers;

        target_found = adapter_hdm_find_target(cache_mem, addr, &target);
        if (!target_found) {
            return NULL;
        }

        rp = pcie_find_port_by_pn(hb->bus, target);
        if (!rp) {
            return NULL;
        }
    }

    d = pci_bridge_get_sec_bus(PCI_BRIDGE(rp))->devices[0];
    if (!d) {
        return NULL;
    }

    if (object_dynamic_cast(OBJECT(d), TYPE_CXL_TYPE3)) {
        return d;
    }

    /*
     * Could also be a switch.  Note only one level of switching currently
     * supported.
     */
    if (!object_dynamic_cast(OBJECT(d), TYPE_CXL_USP)) {
        return NULL;
    }
    usp = CXL_USP(d);

    usp_cstate = cxl_usp_to_cstate(usp);
    if (!usp_cstate) {
        return NULL;
    }

    cache_mem = usp_cstate->crb.cache_mem_registers;

    target_found = adapter_hdm_find_target(cache_mem, addr, &target);
    if (!target_found) {
        return NULL;
    }

    d = pcie_find_port_by_pn(&PCI_BRIDGE(d)->sec_bus, target);
    if (!d) {
        return NULL;
    }

    d = pci_bridge_get_sec_bus(PCI_BRIDGE(d))->devices[0];
    if (!d) {
        return NULL;
    }

    if (!object_dynamic_cast(OBJECT(d), TYPE_CXL_TYPE3)) {
        return NULL;
    }

    return d;
}

PCIDevice *adapter_target(CXLFixedWindow *fw)
{
    PCIHostState *hb;
    PCIDevice *rp;

    if (fw->num_targets != 1) {
        return NULL;
    }
    hb = adapter_host(fw, 0);
    if (!hb || !hb->bus || !cxl_get_hb_passthrough(hb)) {
        return NULL;
    }
    rp = pcie_find_port_first(hb->bus);
    return rp ? pci_bridge_get_sec_bus(PCI_BRIDGE(rp))->devices[0] : NULL;
}

/* Whether a target host bridge of @fw is above @dev, even across a switch. */
static bool adapter_reaches(CXLFixedWindow *fw, PCIDevice *dev)
{
    unsigned i;

    for (i = 0; i < fw->num_targets; i++) {
        PCIHostState *hb = adapter_host(fw, i);
        PCIBus *bus = pci_get_bus(dev);

        while (hb && bus) {
            if (bus == hb->bus) {
                return true;
            }
            bus = bus->parent_dev ? pci_get_bus(bus->parent_dev) : NULL;
        }
    }
    return false;
}

/*
 * HPA to DPA through the endpoint decoders, including interleave, as
 * cxl_type3_dpa() does; an invalid way encoding fails the access instead
 * of exiting. The whole access must fall inside the volatile capacity.
 */
bool adapter_translate(CXLType3Dev *dev, uint64_t hpa,
                               unsigned size, uint64_t *dpa)
{
    uint32_t *regs = dev->cxl_cstate.crb.cache_mem_registers;
    uint64_t base = 0;
    unsigned i;

    for (i = 0; i < CXL_HDM_DECODER_COUNT; i++) {
        uint32_t *r = regs + i * 8;
        uint32_t ctrl = ldl_le_p(r + R_CXL_HDM_DECODER0_CTRL);
        uint64_t start = (uint64_t)ldl_le_p(r +
                            R_CXL_HDM_DECODER0_BASE_HI) << 32 |
                        (ldl_le_p(r + R_CXL_HDM_DECODER0_BASE_LO) & 0xf0000000);
        uint64_t length = (uint64_t)ldl_le_p(r +
                            R_CXL_HDM_DECODER0_SIZE_HI) << 32 |
                         (ldl_le_p(r + R_CXL_HDM_DECODER0_SIZE_LO) &
                          0xf0000000);
        uint64_t skip = (uint64_t)ldl_le_p(r +
                            R_CXL_HDM_DECODER0_DPA_SKIP_HI) << 32 |
                       (ldl_le_p(r + R_CXL_HDM_DECODER0_DPA_SKIP_LO) &
                        0xf0000000);
        unsigned iw = FIELD_EX32(ctrl, CXL_HDM_DECODER0_CTRL, IW);
        unsigned ig = FIELD_EX32(ctrl, CXL_HDM_DECODER0_CTRL, IG);
        int ways = cxl_interleave_ways_dec(iw, NULL);
        uint64_t capacity = dev->cxl_dstate.vmem_size;
        uint64_t offset;
        uint64_t local;

        if (!FIELD_EX32(ctrl, CXL_HDM_DECODER0_CTRL, COMMITTED) || !ways ||
            skip > UINT64_MAX - base) {
            return false;
        }
        base += skip;
        if (hpa < start || hpa - start >= length) {
            if (length / ways > UINT64_MAX - base) {
                return false;
            }
            base += length / ways;
            continue;
        }
        offset = hpa - start;
        if (iw < 8) {
            local = (offset & MAKE_64BIT_MASK(0, 8 + ig)) |
                    ((offset & MAKE_64BIT_MASK(8 + ig + iw,
                                               64 - 8 - ig - iw)) >> iw);
        } else {
            local = (offset & MAKE_64BIT_MASK(0, 8 + ig)) |
                    ((((offset & MAKE_64BIT_MASK(ig + iw, 64 - ig - iw)) >>
                       (ig + iw)) / 3) << (ig + 8));
        }
        if (local > UINT64_MAX - base || base + local >= capacity ||
            size > capacity - (base + local)) {
            return false;
        }
        *dpa = base + local;
        return true;
    }
    return false;
}

bool adapter_linear(CXLType3Dev *dev, uint64_t base, uint64_t size)
{
    uint32_t *regs = dev->cxl_cstate.crb.cache_mem_registers;
    uint64_t cursor = base;
    unsigned i;

    if (size > UINT64_MAX - base) {
        return false;
    }
    for (i = 0; i < CXL_HDM_DECODER_COUNT && cursor < base + size; i++) {
        uint32_t *r = regs + i * 8;
        uint64_t start = (uint64_t)ldl_le_p(r +
                            R_CXL_HDM_DECODER0_BASE_HI) << 32 |
                        (ldl_le_p(r + R_CXL_HDM_DECODER0_BASE_LO) & 0xf0000000);
        uint64_t length = (uint64_t)ldl_le_p(r +
                            R_CXL_HDM_DECODER0_SIZE_HI) << 32 |
                         (ldl_le_p(r + R_CXL_HDM_DECODER0_SIZE_LO) &
                          0xf0000000);
        uint64_t dpa;

        if (cursor < start || cursor - start >= length) {
            continue;
        }
        if (!adapter_translate(dev, cursor, 1, &dpa) || dpa != cursor - base) {
            return false;
        }
        cursor += MIN(length - (cursor - start), base + size - cursor);
        if (!adapter_translate(dev, cursor - 1, 1, &dpa) ||
            dpa != cursor - 1 - base) {
            return false;
        }
    }
    return cursor == base + size;
}

/* Decoder changes a fill waits through before it gives up. */
#define ADAPTER_FILL_REROUTES 8
/* Not a MemTxResult: the decoders changed while the access waited. */
#define ADAPTER_REROUTE (1U << 30)

static MemTxResult adapter_media_access(FemuCxlWindow *w, hwaddr offset,
                                        FemuCxlSsd *cxl, uint64_t *data,
                                        unsigned size, bool write,
                                        bool *mapped, unsigned flags);

static void cxl_unref_bh(void *opaque)
{
    object_unref(opaque);
}

/*
 * Drop a reference that a fault exit took on @dev. The last reference
 * finalizes the device, which needs the BQL. Until unplug sets @closing
 * (under the CXL lock, which the caller holds) the parent holds one, so
 * only a closing device's reference goes to a bottom half.
 */
void cxl_unref(FemuCxlSsd *dev)
{
    assert(femu_cxl_locked());
    if (!bql_locked() && dev->media.closing) {
        aio_bh_schedule_oneshot(qemu_get_aio_context(), cxl_unref_bh,
                                OBJECT(dev));
        return;
    }
    object_unref(OBJECT(dev));
}

FemuCxlWindowList adapter_windows =
    QLIST_HEAD_INITIALIZER(adapter_windows);
static unsigned adapter_users;

/*
 * Realized femu-cxl-ssd devices, under the CXL lock: added at the end of
 * realize, removed at the start of unplug, so one in the list is alive.
 */
static GPtrArray *adapter_live;

/*
 * Let fault exits take the CXL lock without the BQL. Until now a thread
 * asleep in a guard, page or fill wait sleeps on the BQL; wake every such
 * thread, so that it waits on the CXL lock's mutex from now on. BQL and CXL
 * lock.
 */
void adapter_lock_bql_free(void)
{
    unsigned i;

    assert(femu_cxl_locked());
    if (femu_cxl_lock_is_bql_free()) {
        return;
    }
    femu_cxl_lock_bql_free();
    for (i = 0; adapter_live && i < adapter_live->len; i++) {
        FemuCxlSsd *dev = g_ptr_array_index(adapter_live, i);

        qemu_cond_broadcast(&dev->media.idle);
    }
}

/*
 * Whether the slot that @m installs asks for version 2 of the Cylon fault
 * exit, when the host kernel offers @version of KVM_CAP_CYLON_FAULT_EXIT
 * (0 for none). Only the first slot of the VM chooses: the pages of its
 * slot hold version 1 state otherwise. cylon-never-emulate=auto takes
 * version 2 when the kernel offers it; on also does, and warns when it
 * cannot. A kernel without the capability gets its own warning when the
 * slot enables it.
 */
bool cylon_fault_version(const FemuCxlMedia *m, int version)
{
    bool first = !cylon_version_fixed;

    cylon_version_fixed = true;
    if (!first) {
        if (m->cylon_never_emulate == ON_OFF_AUTO_ON && !cylon_v2) {
            warn_report_once("femu-cxl-ssd: cylon-never-emulate must be on "
                             "for the first Cylon device of the VM; it stays "
                             "off");
        }
        return false;
    }
    if (m->cylon_never_emulate == ON_OFF_AUTO_OFF || !m->cylon_emul_exit) {
        return false;
    }
    if (version >= 2) {
        return true;
    }
    if (m->cylon_never_emulate == ON_OFF_AUTO_ON) {
        warn_report_once("femu-cxl-ssd: the host kernel lacks version 2 of "
                         "KVM_CAP_CYLON_FAULT_EXIT; cylon-never-emulate is "
                         "off and KVM emulates cold pages");
    } else if (version == 1) {
        warn_report_once("femu-cxl-ssd: the host kernel offers only version "
                         "1 of KVM_CAP_CYLON_FAULT_EXIT, so KVM emulates "
                         "accesses to cold pages, and instructions it cannot "
                         "emulate can fail in the guest; version 2 needs a "
                         "Cylon kernel that reports it (cylon-never-emulate="
                         "off hides this warning)");
    }
    return false;
}

static PCIDevice *adapter_pci(FemuCxlSsd *dev)
{
    return &dev->parent_obj.parent_obj;
}

/*
 * adapter_route() for a thread without the BQL, under the CXL lock. It
 * reads no decoder and no bus: a window with one passthrough host bridge
 * routes everything to that bridge's root port, and the device there is
 * the live femu-cxl-ssd whose parent port it is, if any. Anything else (an
 * interleaved or decoding window, a switch, another device or none) needs
 * the full walk under the BQL: the caller is told so with
 * femu_cxl_need_bql().
 */
static PCIDevice *adapter_route_fast(FemuCxlWindow *w)
{
    unsigned i;

    assert(femu_cxl_locked());
    for (i = 0; w->port && adapter_live && i < adapter_live->len; i++) {
        FemuCxlSsd *dev = g_ptr_array_index(adapter_live, i);

        if (dev->port == w->port) {
            return adapter_pci(dev);
        }
    }
    femu_cxl_need_bql();
    return NULL;
}

/* Publish @w's root port for adapter_route_fast(); BQL and CXL lock. */
static void adapter_window_port(FemuCxlWindow *w)
{
    PCIHostState *hb;

    if (w->port || w->fw->num_targets != 1 || !femu_cxl_locked()) {
        return;
    }
    hb = adapter_host(w->fw, 0);
    if (hb && hb->bus && pci_bus_is_cxl(hb->bus) &&
        cxl_get_hb_passthrough(hb)) {
        w->port = pcie_find_port_first(hb->bus);
    }
}

/* Route with the BQL if this thread holds it, else under the CXL lock. */
PCIDevice *adapter_route_locked(FemuCxlWindow *w, hwaddr addr)
{
    if (bql_locked()) {
        adapter_window_port(w);
        return adapter_route(w->fw, addr);
    }
    return adapter_route_fast(w);
}

/*
 * With @mapped, fill the page instead of moving data, and report whether it
 * is now mapped directly; anything that cannot be mapped is an error.
 * @flags (FEMU_CXL_FILL_*) go to the fill.
 */
MemTxResult adapter_access(FemuCxlWindow *w, hwaddr offset,
                                   uint64_t *data, unsigned size, bool write,
                                   MemTxAttrs attrs, bool *mapped,
                                   unsigned flags)
{
    unsigned reroutes = 0;

    for (;;) {
        PCIDevice *dev = adapter_route_locked(w, offset);
        /* The route without the BQL finds only femu-cxl-ssd devices. */
        bool femu = dev && (!bql_locked() ||
                            object_dynamic_cast(OBJECT(dev),
                                                TYPE_FEMU_CXL_SSD));
        MemTxResult result;

        /*
         * Nothing decodes the address: answer as the window would, without
         * letting its own router see decoder values that make it assert.
         */
        if (mapped && !femu) {
            return MEMTX_ERROR;
        }
        if (!dev) {
            if (!write) {
                *data = 0;
            }
            return write ? MEMTX_OK : MEMTX_ERROR;
        }
        if (!femu) {
            return write ? memory_region_dispatch_write(&w->fw->mr, offset,
                                *data, size_memop(size) | MO_LE, attrs) :
                           memory_region_dispatch_read(&w->fw->mr, offset,
                                data, size_memop(size) | MO_LE, attrs);
        }
        femu_cxl_lock();
        result = adapter_media_access(w, offset,
                                      container_of(dev, FemuCxlSsd,
                                                   parent_obj.parent_obj),
                                      data, size, write, mapped, flags);
        femu_cxl_unlock();
        if (result != ADAPTER_REROUTE) {
            return result;
        }
        /* A fill is retried by its caller; never spin here for it. */
        if (mapped && ++reroutes > ADAPTER_FILL_REROUTES) {
            return MEMTX_ERROR;
        }
    }
}

/*
 * The part of adapter_access() for a femu-cxl-ssd, under the CXL lock.
 * Returns ADAPTER_REROUTE when the decoders changed while it waited for the
 * guard, so the caller routes the access again.
 */
static MemTxResult adapter_media_access(FemuCxlWindow *w, hwaddr offset,
                                        FemuCxlSsd *cxl, uint64_t *data,
                                        unsigned size, bool write,
                                        bool *mapped, unsigned flags)
{
    uint64_t hpa = w->fw->base + offset;
    FemuCxlMedia *s = &cxl->media;
    CXLType3Dev *ct3d = CXL_TYPE3(cxl);
    MemTxResult result;
    uint64_t dpa;
    bool shared;

    /* Memslot mappings and ratios rebuild the memory map: BQL. */
    if (!bql_locked() && s->direct.memslot) {
        femu_cxl_need_bql();
        return MEMTX_ERROR;
    }
    if (!adapter_translate(ct3d, hpa, size, &dpa)) {
        return MEMTX_ERROR;
    }
    if (cxl_dev_media_disabled(&ct3d->cxl_dstate)) {
        /* Disabled media keeps trapping, so it is never mapped. */
        if (mapped) {
            return MEMTX_ERROR;
        }
        if (!write) {
            qemu_guest_getrandom_nofail(data, size);
        }
        return MEMTX_OK;
    }
    /*
     * Inside a device's re-entrancy guard, typically another device's DMA,
     * waiting would release the BQL, and that device would then refuse
     * other threads' accesses as re-entrant. See femu_cxl_access_nowait().
     * Outside a guard, the main loop must not wait either: a block layer
     * completion copies into CXL there, and a media wait, which can be
     * a whole NAND backlog, would stop every device the main loop serves.
     * So the main-loop thread does not wait, unless it runs a qtest
     * command, which tests the full model. Every other thread keeps the
     * full model: vCPUs, IOThreads and threads such as RCU's. Each holds
     * the BQL here, which QEMU takes for MMIO (prepare_mmio_access()), and
     * those without an AioContext of their own report the main one, so
     * only the thread itself tells the main loop apart.
     */
    if (qemu_in_guarded_io() ||
        (!mapped && qemu_thread_is_self(&cxl->main_loop) &&
         !qtest_command_running())) {
        if (mapped || !s->started || s->closing) {
            return MEMTX_ERROR;
        }
        return femu_cxl_access_nowait(s, dpa, data, size, write);
    }
    /* Inject a decoder change while this access waits for the guard. */
    if (cxl->test_change_dpa) {
        uint32_t *regs = ct3d->cxl_cstate.crb.cache_mem_registers;

        cxl->test_change_dpa = false;
        stl_le_p(regs + R_CXL_HDM_DECODER0_DPA_SKIP_LO, 256 * MiB);
    }
    object_ref(OBJECT(cxl));
    shared = femu_cxl_concurrent(s);
    if (shared) {
        femu_cxl_enter_access(s);
    } else {
        femu_cxl_enter(s);
    }
    /* Decoders may have changed while waiting; complete as they are now. */
    if (adapter_route_locked(w, offset) != adapter_pci(cxl)) {
        result = ADAPTER_REROUTE;
    } else if (mapped && !bql_locked() && s->direct.fast &&
               der_windows_stale(&s->direct)) {
        /*
         * An invalidation while this fill waited for the guard: its map
         * would scan the windows, so it runs under the BQL instead, before
         * it counts anything.
         */
        femu_cxl_need_bql();
        result = MEMTX_ERROR;
    } else if (!s->started || s->closing ||
               !adapter_translate(ct3d, hpa, size, &dpa)) {
        result = MEMTX_ERROR;
    } else if (cxl_dev_media_disabled(&ct3d->cxl_dstate)) {
        if (mapped) {
            result = MEMTX_ERROR;
        } else {
            if (!write) {
                qemu_guest_getrandom_nofail(data, size);
            }
            result = MEMTX_OK;
        }
    } else {
        /* Invalidation revoked a memslot ratio; map it again first. */
        if (s->direct.ratio && !s->direct.cylon && !s->direct.ratio_end) {
            cxl_ratio_restore(cxl, NULL);
        }
        result = mapped ? femu_cxl_fill(s, hpa, dpa, mapped, flags) :
                 femu_cxl_access(s, hpa, dpa, data, size, write);
    }
    if (shared) {
        femu_cxl_leave_access(s);
    } else {
        femu_cxl_leave(s);
    }
    cxl_unref(cxl);
    return result;
}

static MemTxResult adapter_read(void *opaque, hwaddr offset, uint64_t *data,
                                unsigned size, MemTxAttrs attrs)
{
    return adapter_access(opaque, offset, data, size, false, attrs, NULL, 0);
}

static MemTxResult adapter_write(void *opaque, hwaddr offset, uint64_t data,
                                 unsigned size, MemTxAttrs attrs)
{
    return adapter_access(opaque, offset, &data, size, true, attrs, NULL, 0);
}

static const MemoryRegionOps adapter_ops = {
    .read_with_attrs = adapter_read,
    .write_with_attrs = adapter_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

/*
 * A new KVM VM drops the DER memslots and the fault exit, but the device
 * still holds them. Refuse the change before the old VM closes; QEMU then
 * stops the guest with an internal error.
 */
static int adapter_vmfd_change(NotifierWithReturn *notifier, void *data,
                               Error **errp)
{
    VmfdChangeNotifier *change = data;

    if (!change->pre) {
        return 0;
    }
    error_report("femu-cxl-ssd: a DER mode cannot run with "
                 "x-change-vmfd-on-reset=on");
    return -EPERM;
}

static void adapter_machine_done(Notifier *notifier, void *opaque)
{
    FemuCxlSsd *dev = container_of(notifier, FemuCxlSsd, machine_done);
    GSList *windows = cxl_fmws_get_all_sorted();
    GSList *it;
    FEMU_CXL_LOCK_GUARD();

    dev->attached = true;
    adapter_users++;
    for (it = windows; it; it = it->next) {
        CXLFixedWindow *fw = CXL_FMW(it->data);
        FemuCxlWindow *w;
        bool found = false;

        /* Other windows never route here; leave their accesses untouched. */
        if (!adapter_reaches(fw, PCI_DEVICE(dev))) {
            continue;
        }
        QLIST_FOREACH(w, &adapter_windows, next) {
            if (w->fw == fw) {
                found = true;
                break;
            }
        }
        if (found) {
            continue;
        }
        w = g_new0(FemuCxlWindow, 1);
        w->fw = fw;
        memory_region_init_io(&w->io, OBJECT(fw), &adapter_ops, w,
                              "femu-cxl-media", fw->size);
        w->io.disable_reentrancy_guard = true;
        memory_region_add_subregion_overlap(&fw->mr, 0, &w->io, 0);
        QLIST_INSERT_HEAD(&adapter_windows, w, next);
    }
    g_slist_free(windows);
}

/* The CXL lock protects the window list, which BQL-free fault exits read. */
static void adapter_detach(FemuCxlSsd *dev)
{
    assert(femu_cxl_locked());
    qemu_remove_machine_init_done_notifier(&dev->machine_done);
    if (dev->vmfd_change.notify) {
        kvm_vmfd_remove_change_notifier(&dev->vmfd_change);
        dev->vmfd_change.notify = NULL;
    }
    if (dev->attached && !--adapter_users) {
        FemuCxlWindow *w;
        FemuCxlWindow *next;

        QLIST_FOREACH_SAFE(w, &adapter_windows, next, next) {
            memory_region_del_subregion(&w->fw->mr, &w->io);
            object_unparent(OBJECT(&w->io));
            QLIST_REMOVE(w, next);
            g_free_rcu(w, rcu);
        }
    }
    dev->attached = false;
}

/*
 * Callers run inside another owner's dispatch guard, so never wait here.
 * Revoke now; an access in flight sees the new generation and does not
 * install a mapping it translated before the change.
 */
static void cxl_invalidate(CXLType3Dev *ct3d)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(ct3d)->media;

    assert(femu_cxl_locked());
    s->invalidations++;
    if (s->started) {
        femu_cxl_der_clear(&s->direct);
    }
}

/*
 * A configuration write that changes routing runs between two
 * invalidations. The CXL lock is not held across the parent's write, which
 * can rebuild the memory map; a fault exit that routes while it changes
 * installs no mapping that the second invalidation does not revoke, and one
 * that starts after it sees the new routing.
 */
static void adapter_config_write(PCIDevice *dev, uint32_t addr,
                                   uint32_t value, int size)
{
    WITH_FEMU_CXL_LOCK() {
        cxl_invalidate(CXL_TYPE3(dev));
    }
    parent_config_write(dev, addr, value, size);
    WITH_FEMU_CXL_LOCK() {
        cxl_invalidate(CXL_TYPE3(dev));
    }
}

static MemTxResult adapter_component_read(void *opaque, hwaddr offset,
                                          uint64_t *data, unsigned size,
                                          MemTxAttrs attrs)
{
    CXLType3Dev *dev = CXL_TYPE3(opaque);

    return memory_region_dispatch_read(&dev->cxl_cstate.crb.cache_mem, offset,
                                       data, size_memop(size) | MO_LE, attrs);
}

static MemTxResult adapter_component_write(void *opaque, hwaddr offset,
                                           uint64_t data, unsigned size,
                                           MemTxAttrs attrs)
{
    CXLType3Dev *dev = CXL_TYPE3(opaque);
    FEMU_CXL_LOCK_GUARD();

    /* The decoders change under the lock that fault exits read them with. */
    cxl_invalidate(dev);
    return memory_region_dispatch_write(&dev->cxl_cstate.crb.cache_mem, offset,
                                        data, size_memop(size) | MO_LE, attrs);
}

static const MemoryRegionOps adapter_component_ops = {
    .read_with_attrs = adapter_component_read,
    .write_with_attrs = adapter_component_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 8 },
    .impl = { .min_access_size = 4, .max_access_size = 8 },
};

/* Get LSA carries a control command, not a configuration change. */
static bool adapter_command_changes(CXLCCI *cci, uint8_t set, uint8_t cmd)
{
    CXLType3Dev *dev = CXL_TYPE3(cci->d);

    return !(cci == &dev->cci && FEMU_CXL_SSD(dev)->media.lsa_control &&
             (set << 8 | cmd) == 0x4102);
}

/*
 * A mailbox command runs under the CXL lock, from this hook to the post hook,
 * so a fault exit never sees the media state or capacity it changes half
 * way. The handlers never wait for vCPUs; a Get LSA control command that
 * waits lets the lock go like any wait.
 */
static void adapter_pre_command(void *opaque, uint8_t set, uint8_t cmd)
{
    CXLCCI *cci = opaque;
    CXLType3Dev *dev = CXL_TYPE3(cci->d);

    femu_cxl_lock();
    if (adapter_command_changes(cci, set, cmd)) {
        cxl_invalidate(dev);
    }
    FEMU_CXL_SSD(dev)->lsa_limit = cci->payload_max;
}

static void adapter_post_command(void *opaque, uint8_t set, uint8_t cmd)
{
    femu_cxl_unlock();
}

static void adapter_bg_timer(void *opaque)
{
    CXLCCI *cci = opaque;
    CXLType3Dev *dev = CXL_TYPE3(cci->d);
    FemuCxlMedia *s = &FEMU_CXL_SSD(dev)->media;
    uint16_t opcode;
    bool running;
    FEMU_CXL_LOCK_GUARD();

    opcode = cci->bg.opcode;
    running = cci->bg.runtime != 0;
    if (running && (opcode == 0x4400 || opcode == 0x4402)) {
        cxl_invalidate(dev);
    }
    FEMU_CXL_SSD(dev)->bg_cb(cci);
    if (running && !cci->bg.runtime && !cci->bg.aborted &&
        (opcode == 0x4400 || opcode == 0x4402)) {
        cxl_invalidate(dev);
        if (opcode == 0x4400) {
            s->stream = (FemuCxlReadStream) { 0 };
            if (s->started && !s->closing && !s->busy && !s->accesses &&
                (!s->pages || !g_hash_table_size(s->pages))) {
                femu_cxl_cache_clear(&s->cache, NULL, NULL);
                femu_cxl_cache_clean_pinned(&s->cache, NULL, NULL);
                s->cache_entries = g_hash_table_size(s->cache.entries);
            }
        }
        if (s->migration_ram) {
            memory_region_set_dirty(s->migration_ram, 0, s->backend.size);
        }
    }
}

static void adapter_cci_hook(CXLCCI *cci, CXLType3Dev *dev)
{
    cci->pre_command = adapter_pre_command;
    cci->post_command = adapter_post_command;
    cci->pre_command_opaque = cci;
    if (cci->initialized && cci->bg.timer &&
        cci->bg.timer->cb != adapter_bg_timer) {
        FEMU_CXL_SSD(dev)->bg_cb = cci->bg.timer->cb;
        cci->bg.timer->cb = adapter_bg_timer;
    }
}

/* The upstream parent destroys only the primary mutex on exit. */
static void adapter_cci_dispose(CXLCCI *cci, bool parent_destroys)
{
    if (!cci->initialized) {
        return;
    }
    timer_free(cci->bg.timer);
    cci->bg.timer = NULL;
    if (cci->bg.runtime && cci->bg.opcode == 0x4402) {
        g_clear_pointer(&CXL_TYPE3(cci->d)->media_op_sanitize, g_free);
    }
    cci->bg.runtime = 0;
    if (!parent_destroys) {
        qemu_mutex_destroy(&cci->bg.lock);
        cci->initialized = false;
    }
}

/* The lock covers the parent's reset too: it clears the decoders. */
static void adapter_reset_hold(Object *obj, ResetType type)
{
    CXLType3Dev *dev = CXL_TYPE3(obj);
    FEMU_CXL_LOCK_GUARD();

    cxl_invalidate(dev);
    femu_cylon_reset(&FEMU_CXL_SSD(dev)->media.direct);
    /* A reboot loses the library state behind pins and uncached ranges. */
    femu_cxl_cca_reset(&FEMU_CXL_SSD(dev)->media, CCA_RESET_ALL);
    femu_cxl_dcd_reset(&FEMU_CXL_SSD(dev)->media);
    femu_cxl_hbf_reset(&FEMU_CXL_SSD(dev)->media);
    if (!dev->cci.initialized) {
        qemu_mutex_destroy(&dev->cci.bg.lock);
    } else {
        adapter_cci_dispose(&dev->cci, false);
    }
    adapter_cci_dispose(&dev->vdm_fm_owned_ld_mctp_cci, false);
    adapter_cci_dispose(&dev->ld0_cci, false);
    if (parent_reset.hold) {
        parent_reset.hold(obj, type);
    }
    if (!dev->cci.initialized) {
        qemu_mutex_init(&dev->cci.bg.lock);
    }
    adapter_cci_hook(&dev->cci, dev);
    femu_cxl_dcd_init(&FEMU_CXL_SSD(dev)->media, dev);
    adapter_cci_hook(&dev->vdm_fm_owned_ld_mctp_cci, dev);
    adapter_cci_hook(&dev->ld0_cci, dev);
}

static void cxl_flush(Object *obj, bool value, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    FemuCxlOp op = { .s = s };
    FEMU_CXL_LOCK_GUARD();

    object_ref(obj);
    femu_cxl_enter(s);
    if (!s->started || s->closing || !value) {
        goto out;
    }
    femu_cxl_der_clear(&s->direct);
    s->stream = (FemuCxlReadStream) { 0 };
    /* Pinned pages are written back but stay resident. */
    if (!femu_cxl_cache_clear(&s->cache, femu_cxl_evict, &op) ||
        !femu_cxl_cache_clean_pinned(&s->cache, femu_cxl_evict, &op)) {
        error_setg(errp, "CXL cache cannot flush: a page is in use");
    }
    s->cache_entries = g_hash_table_size(s->cache.entries);
    cxl_ratio_restore(FEMU_CXL_SSD(obj), errp);
    if (op.ns) {
        femu_cxl_delay(op.ns);
    }
out:
    femu_cxl_leave(s);
    object_unref(obj);
}

static bool cxl_fast_load_get(Object *obj, Error **errp)
{
    FEMU_CXL_LOCK_GUARD();

    return FEMU_CXL_SSD(obj)->media.fast_load;
}

/*
 * Turning fast load off is a short barrier: the guard waits for admitted
 * accesses, which skip their media wait, so none still sleeps as a fast
 * one. The NAND work they queued stays on the timelines; later accesses
 * wait behind it in their own threads. Sleeping it out here would stop the
 * main loop for as long, and with it every device the main loop serves.
 * nand-idle-ns tells a harness when the model is idle. The cache stays as
 * loaded.
 */
static void cxl_fast_load_set(Object *obj, bool value, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    int64_t start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    FEMU_CXL_LOCK_GUARD();

    object_ref(obj);
    femu_cxl_enter(s);
    if (value == s->fast_load) {
        goto out;
    }
    if (!value) {
        if (s->started && !s->closing) {
            femu_cxl_backlog(s);
        } else {
            qatomic_set(&s->fast_load_drain_ns, 0);
        }
    }
    s->fast_load = value;
out:
    femu_cxl_leave(s);
    if (!value) {
        qatomic_set(&s->fast_load_switch_ns,
                    qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - start);
    }
    object_unref(obj);
}

static void cxl_nand_idle_get(Object *obj, Visitor *v, const char *name,
                              void *opaque, Error **errp)
{
    uint64_t value;

    WITH_FEMU_CXL_LOCK() {
        value = femu_cxl_nand_idle(&FEMU_CXL_SSD(obj)->media);
    }
    visit_type_uint64(v, name, &value, errp);
}

/* The worker settles it without the CXL lock (femu_cxl_backlog()). */
static void cxl_drain_get(Object *obj, Visitor *v, const char *name,
                          void *opaque, Error **errp)
{
    uint64_t value = qatomic_read(&FEMU_CXL_SSD(obj)->media.fast_load_drain_ns);

    visit_type_uint64(v, name, &value, errp);
}

static void cxl_switch_get(Object *obj, Visitor *v, const char *name,
                           void *opaque, Error **errp)
{
    uint64_t value =
        qatomic_read(&FEMU_CXL_SSD(obj)->media.fast_load_switch_ns);

    visit_type_uint64(v, name, &value, errp);
}

static void cxl_stats_reset(Object *obj, bool value, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    FEMU_CXL_LOCK_GUARD();

    object_ref(obj);
    femu_cxl_enter(s);
    if (value) {
        s->snapshot[0] = s->read_hits;
        s->snapshot[1] = s->read_misses;
        s->snapshot[2] = s->write_hits;
        s->snapshot[3] = s->write_misses;
        s->snapshot[4] = s->cache.inserts;
        s->snapshot[5] = s->cache.evictions;
        s->snapshot[6] = s->cache_entries;
        s->snapshot[7] = s->prefetch_inserts;
        s->read_hits = s->read_misses = 0;
        s->write_hits = s->write_misses = 0;
        s->cache.cold_hits = s->cache.hits = s->cache.misses = 0;
        s->cache.inserts = s->cache.evictions = 0;
        s->prefetch_inserts = 0;
        femu_cxl_cca_stats_reset(&s->cca);
    }
    femu_cxl_leave(s);
    object_unref(obj);
}

static void cxl_runtime_get(Object *obj, Visitor *v, const char *name,
                            void *opaque, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    uint32_t value;

    WITH_FEMU_CXL_LOCK() {
        value = (!strcmp(name, "cache-ways") ||
                 !strcmp(name, "cache-rehash-ways")) ? s->cache_ways :
                !strcmp(name, "prefetch-degree") ? s->prefetch_degree :
                s->prefetch_stride;
    }
    visit_type_uint32(v, name, &value, errp);
}

/* FTL producers add to these counters without the BQL. */
static void cxl_atomic_get(Object *obj, Visitor *v, const char *name,
                           void *opaque, Error **errp)
{
    uint64_t value = qatomic_read((uint64_t *)opaque);

    visit_type_uint64(v, name, &value, errp);
}

static void cxl_runtime_set(Object *obj, Visitor *v, const char *name,
                            void *opaque, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    uint32_t value;
    FEMU_CXL_LOCK_GUARD();

    if (!visit_type_uint32(v, name, &value, errp)) {
        return;
    }
    object_ref(obj);
    femu_cxl_enter(s);
    if (!strcmp(name, "cache-ways") || !strcmp(name, "cache-rehash-ways")) {
        bool rehash = !strcmp(name, "cache-rehash-ways");

        if (!value || (s->started && s->cache_pages &&
                       (value > s->cache_pages || s->cache_pages % value))) {
            error_setg(errp, "cache-ways must divide cache-pages");
            goto out;
        }
        if (s->started && !s->closing) {
            /* Refuse before anything is flushed if pins cannot follow. */
            if (!femu_cxl_cache_pins_fit(&s->cache, s->cache_pages, value)) {
                error_setg(errp, "pinned pages do not fit %u cache ways",
                           value);
                goto out;
            }
            FemuCxlOp op = { .s = s };
            bool ok;

            femu_cxl_der_clear(&s->direct);
            if (rehash) {
                ok = femu_cxl_cache_rehash(&s->cache, s->cache_pages, value,
                                           femu_cxl_evict, &op);
            } else {
                ok = femu_cxl_cache_clear(&s->cache, femu_cxl_evict, &op) &&
                     femu_cxl_cache_clean_pinned(&s->cache, femu_cxl_evict,
                                                 &op) &&
                     femu_cxl_cache_rebuild(&s->cache, s->cache_pages, value);
            }
            if (!ok) {
                s->cache_entries = g_hash_table_size(s->cache.entries);
                cxl_ratio_restore(FEMU_CXL_SSD(obj), NULL);
                if (op.ns) {
                    femu_cxl_delay(op.ns);
                }
                error_setg(errp, "CXL cache cannot rebuild: a page is in use");
                goto out;
            }
            s->cache_entries = g_hash_table_size(s->cache.entries);
            cxl_ratio_restore(FEMU_CXL_SSD(obj), errp);
            if (op.ns) {
                femu_cxl_delay(op.ns);
            }
        }
        s->cache_ways = value;
    } else {
        uint64_t limit = s->started ? s->backend.size / 4096 :
                                     120 * GiB / 4096;

        if (value > limit) {
            error_setg(errp, "prefetch value exceeds media pages");
            goto out;
        }
        if (!strcmp(name, "prefetch-degree")) {
            s->prefetch_degree = value;
        } else {
            s->prefetch_stride = value;
        }
    }
    s->stream = (FemuCxlReadStream) { 0 };
out:
    femu_cxl_leave(s);
    object_unref(obj);
}

static FILE *cxl_log_open(FemuCxlMedia *s, const char *dir,
                          const char *name, const char *mode)
{
    g_autofree char *path = g_build_filename(dir && *dir ? dir : ".",
                                            name, NULL);
    FILE *file = fopen(path, mode);

    /* Warn once per file so one bad path does not hide another. */
    if (!file) {
        if (!s->log_warned) {
            s->log_warned = g_hash_table_new_full(g_str_hash, g_str_equal,
                                                  g_free, NULL);
        }
        if (g_hash_table_add(s->log_warned, g_strdup(path))) {
            warn_report("CXL cannot open %s: %s", path, strerror(errno));
        }
    }
    return file;
}

/*
 * Open the statistics log for one append, or refuse and count it when the
 * guest has used up its token bucket or the file is at its limit.
 */
static FILE *cxl_stats_open(FemuCxlMedia *s)
{
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    uint64_t refill;
    FILE *file;
    long size;

    if (!s->stats_last) {
        s->stats_tokens = FEMU_CXL_STATS_BURST;
        s->stats_last = now;
    }
    refill = (now - s->stats_last) * FEMU_CXL_STATS_RATE /
             NANOSECONDS_PER_SECOND;
    if (refill) {
        s->stats_tokens = MIN(s->stats_tokens + refill, FEMU_CXL_STATS_BURST);
        s->stats_last = now;
    }
    if (!s->stats_tokens) {
        s->log_dropped++;
        return NULL;
    }
    file = cxl_log_open(s, s->log_dir, "cxlssd-stats.log", "a");
    if (!file) {
        return NULL;
    }
    size = fseek(file, 0, SEEK_END) ? -1 : ftell(file);
    if (size < 0 || size >= s->log_limit) {
        fclose(file);
        s->log_dropped++;
        return NULL;
    }
    s->stats_tokens--;
    return file;
}

static const char *cxl_policy_name(FemuCxlPolicy policy)
{
    static const char *const names[] = {
        [FEMU_CXL_FIFO] = "FIFO",
        [FEMU_CXL_LIFO] = "LIFO",
        [FEMU_CXL_CLOCK] = "CLOCK",
        [FEMU_CXL_S3FIFO] = "S3FIFO",
        [FEMU_CXL_ADAPTIVE] = "ADAPTIVE",
    };

    return names[policy];
}

/* Cylon's cxlssd_buffer.txt header, so its parsers read FEMU output too. */
static void cxl_stats_header(FemuCxlMedia *s, FILE *file, uint64_t tag)
{
    fprintf(file, "NAND size: %" PRIu64 " MB, Buffer size: %u MB, "
            "eviction: %s, prefetch: %u, way: %u, == %" PRIu64 " ==\n",
            s->backend.size / MiB, s->cache_pages / 256,
            cxl_policy_name(s->cache.policy), s->prefetch_degree,
            s->cache_ways, tag);
}

/* Record a Cylon settings change in the statistics file. */
static void cxl_stats_note(Object *obj, uint64_t command, uint64_t argument)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    FILE *file = cxl_stats_open(s);

    if (!file) {
        return;
    }
    if (command == 3) {
        fprintf(file, "[Set way] eviction: %s, prefetch: %u, way: %u\n",
                cxl_policy_name(s->cache.policy), s->prefetch_degree,
                s->cache_ways);
    } else {
        /* Cylon's exact bytes, including the space before the newline. */
        fprintf(file, "[Set %s]\x20\n\t",
                command == 5 ? "degree" : "stride");
        cxl_stats_header(s, file, argument);
    }
    fclose(file);
}

/* Cylon's buffer_clear drops these counters along with the cache. */
static void cxl_counters_clear(Object *obj)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    FEMU_CXL_LOCK_GUARD();

    object_ref(obj);
    femu_cxl_enter(s);
    s->read_hits = s->read_misses = 0;
    s->write_hits = s->write_misses = 0;
    s->cache.cold_hits = s->cache.hits = s->cache.misses = 0;
    s->cache.inserts = s->cache.evictions = 0;
    femu_cxl_leave(s);
    object_unref(obj);
}

static void cxl_command(Object *obj, uint64_t command, uint64_t argument,
                         Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    FILE *file;
    FEMU_CXL_LOCK_GUARD();

    if (!s->started || s->closing) {
        error_setg(errp, "CXL control requires a realized device");
        return;
    }
    switch (command) {
    case 2:
    case 9:
    case 11:
        cxl_flush(obj, true, errp);
        if (!s->closing) {
            cxl_counters_clear(obj);
        }
        return;
    case 3:
        if (argument > 5) {
            error_setg(errp, "Cylon ways selector must be 0..5");
            return;
        }
        if (object_property_set_int(obj, "cache-ways",
                                    argument == 5 ? s->cache_pages :
                                    1 << argument, errp) && !s->closing) {
            cxl_counters_clear(obj);
            cxl_stats_note(obj, command, argument);
        }
        return;
    case 5:
    case 7:
        if (object_property_set_int(obj, command == 5 ? "prefetch-degree" :
                                    "prefetch-stride", argument, errp)) {
            cxl_stats_note(obj, command, argument);
        }
        return;
    case 80:
    case 90:
        /* Cylon's command 90 maps every page for argument zero. */
        cxl_ratio(FEMU_CXL_SSD(obj),
                  command == 80 ? 0 : argument ? argument : 100, errp);
        return;
    }
    object_ref(obj);
    femu_cxl_enter(s);
    if (!s->started || s->closing) {
        error_setg(errp, "CXL control requires a realized device");
        femu_cxl_leave(s);
        object_unref(obj);
        return;
    }
    switch (command) {
    case 1:
        file = cxl_stats_open(s);
        if (file) {
            cxl_stats_header(s, file, argument);
            fprintf(file, "Entry cnt: %" PRIu64 "/%u\n", s->cache_entries,
                    s->cache_pages);
            fprintf(file, "Buffer read: %" PRIu64 " hit/ %" PRIu64 " miss\n",
                    s->read_hits, s->read_misses);
            fprintf(file, "Buffer write: %" PRIu64 " hit/ %" PRIu64 " miss\n",
                    s->write_hits, s->write_misses);
            fprintf(file, "tag=%" PRIu64 " read=%" PRIu64 "/%" PRIu64
                    " write=%" PRIu64 "/%" PRIu64 " insert=%" PRIu64
                    " evict=%" PRIu64 " entries=%" PRIu64
                    " prefetch=%" PRIu64 "\n", argument,
                    s->read_hits, s->read_misses, s->write_hits,
                    s->write_misses, s->cache.inserts, s->cache.evictions,
                    s->cache_entries, s->prefetch_inserts);
            fclose(file);
        }
        femu_cxl_leave(s);
        cxl_stats_reset(obj, true, errp);
        object_unref(obj);
        return;
    case 13:
        if (s->io_log) {
            fclose(s->io_log);
        }
        {
            /*
             * Reuse a bounded set of names, each capped at log-limit, so
             * runs cannot fill a disk.
             */
            g_autofree char *name = g_strdup_printf("cxlssd-io-%u.log",
                                s->log_sequence++ % FEMU_CXL_IO_LOGS + 1);

            s->io_log = NULL;
            s->io_log_bytes = 0;
            if (s->log_limit) {
                s->io_log = cxl_log_open(s, s->log_dir, name, "w");
            } else {
                s->log_dropped++;
            }
        }
        break;
    case 15:
        if (s->io_log) {
            fclose(s->io_log);
            s->io_log = NULL;
        }
        break;
    case 17:
        file = cxl_log_open(s, s->log_dir, "cxlssd-spt.log", "w");
        if (file) {
            cxl_dump_spt(&s->direct, file, s->log_limit);
            fclose(file);
        }
        break;
    case 81:
    case 91:
        /*
         * As in Cylon, drive only the host tracefs; QEMU trace events are
         * global and belong to the -trace configuration.
         */
        s->tracing = command == 91;
        if (s->tracefs_dir && *s->tracefs_dir) {
            if (s->tracing) {
                file = cxl_log_open(s, s->tracefs_dir, "trace", "w");
                if (file) {
                    fclose(file);
                }
            }
            file = cxl_log_open(s, s->tracefs_dir, "tracing_on", "w");
            if (file) {
                fprintf(file, "%u\n", s->tracing);
                fclose(file);
            }
        }
        break;
    default:
        error_setg(errp, "unknown CXL control command %" PRIu64, command);
        break;
    }
    femu_cxl_leave(s);
    object_unref(obj);
}

static void cxl_control_get(Object *obj, Visitor *v, const char *name,
                            void *opaque, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    uint64_t value;

    WITH_FEMU_CXL_LOCK() {
        value = !strcmp(name, "der-ratio") ? s->direct.ratio :
                !strcmp(name, "control-command") ? s->control_command :
                                                   s->control_argument;
    }
    visit_type_uint64(v, name, &value, errp);
}

static void cxl_control_set(Object *obj, Visitor *v, const char *name,
                            void *opaque, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    uint64_t value;
    Error *local_err = NULL;
    FEMU_CXL_LOCK_GUARD();

    if (!visit_type_uint64(v, name, &value, errp)) {
        return;
    }
    if (!strcmp(name, "der-ratio")) {
        if (!s->started || s->closing) {
            error_setg(errp, "der-ratio requires a realized device");
            return;
        }
        cxl_ratio(FEMU_CXL_SSD(obj), value, errp);
        return;
    }
    if (!strcmp(name, "control-argument")) {
        s->control_argument = value;
        return;
    }
    /* A command may sleep through an unplug; keep the object until done. */
    object_ref(obj);
    s->control_command = value;
    cxl_command(obj, value, s->control_argument, &local_err);
    s->control_status = local_err != NULL;
    error_propagate(errp, local_err);
    object_unref(obj);
}

/*
 * Commands that never drop the locks, so they can finish inside the mailbox
 * handler once the guard is free. Flushes and way changes wait for the media.
 */
static bool cxl_lsa_inline(uint64_t command)
{
    switch (command) {
    case 1:
    case 5:
    case 7:
    case 13:
    case 15:
    case 17:
    case 80:
    case 81:
    case 90:
    case 91:
        return true;
    default:
        return false;
    }
}

static void cxl_lsa_bh(void *opaque)
{
    FemuCxlSsd *dev = opaque;
    FemuCxlMedia *s = &dev->media;
    FemuCxlLsaCommand *c;
    FEMU_CXL_LOCK_GUARD();

    /* Commands queued while one sleeps join this pass, in order. */
    while ((c = g_queue_pop_head(&dev->lsa_queue))) {
        Error *err = NULL;

        s->control_command = c->command;
        s->control_argument = c->argument;
        cxl_command(OBJECT(dev), c->command, c->argument, &err);
        s->control_status = err != NULL;
        error_free(err);
        g_free(c);
    }
    dev->lsa_running = false;
    object_unref(OBJECT(dev));
}

static uint64_t cxl_lsa_size(CXLType3Dev *dev)
{
    return FEMU_CXL_SSD(dev)->media.lsa_control ? FEMU_CXL_LSA_SIZE :
                                               parent_lsa_size(dev);
}

static uint64_t cxl_get_lsa(CXLType3Dev *dev, void *buf, uint64_t size,
                           uint64_t offset)
{
    FemuCxlSsd *cxl = FEMU_CXL_SSD(dev);
    FemuCxlMedia *s = &cxl->media;
    Error *err = NULL;
    FEMU_CXL_LOCK_GUARD();

    if (size > FEMU_CXL_SSD(dev)->lsa_limit) {
        s->control_status = 1;
        return 0;
    }
    if (!size) {
        return 0;
    }
    if (!s->lsa_control) {
        return parent_get_lsa(dev, buf, size, offset);
    }
    if (!size || offset >= FEMU_CXL_LSA_SIZE ||
        size > FEMU_CXL_LSA_SIZE - offset) {
        return 0;
    }
    if (!s->labels) {
        s->control_status = 1;
        return 0;
    }
    /*
     * The mailbox handler runs with this device's re-entrancy guard held,
     * so nothing here may wait: other vCPUs' MSI-X, mailbox and component
     * accesses would be refused meanwhile. Run a command now only if it
     * cannot wait and nothing is ahead of it; else leave it to a bottom
     * half and report it queued.
     */
    if (cxl_lsa_inline(size) && !s->busy && !s->accesses &&
        !cxl->lsa_running) {
        s->control_command = size;
        s->control_argument = offset;
        cxl_command(OBJECT(dev), size, offset, &err);
        s->control_status = err != NULL;
        error_free(err);
    } else {
        FemuCxlLsaCommand *c = g_new(FemuCxlLsaCommand, 1);

        c->command = size;
        c->argument = offset;
        g_queue_push_tail(&cxl->lsa_queue, c);
        s->control_status = FEMU_CXL_LSA_QUEUED;
        if (!cxl->lsa_running) {
            cxl->lsa_running = true;
            object_ref(OBJECT(dev));
            aio_bh_schedule_oneshot(qemu_get_aio_context(), cxl_lsa_bh, cxl);
        }
    }
    memcpy(buf, s->labels + offset, size);
    ((uint8_t *)buf)[0] = s->control_status;
    return size;
}

static void cxl_set_lsa(CXLType3Dev *dev, const void *buf, uint64_t size,
                       uint64_t offset)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(dev)->media;
    FEMU_CXL_LOCK_GUARD();

    if (!s->lsa_control) {
        if (size) {
            parent_set_lsa(dev, buf, size, offset);
        }
    } else if (offset < FEMU_CXL_LSA_SIZE &&
               size <= FEMU_CXL_LSA_SIZE - offset) {
        memcpy(s->labels + offset, buf, size);
        if (s->live_migration && size) {
            memory_region_set_dirty(&FEMU_CXL_SSD(dev)->label_ram,
                                    offset, size);
        }
    }
}

static bool adapter_media_enabled(FemuCxlMedia *s)
{
    FemuCxlSsd *dev = container_of(s, FemuCxlSsd, media);

    return !dev->test_media_disabled &&
           !cxl_dev_media_disabled(&dev->parent_obj.cxl_dstate);
}

/*
 * Cold checkpoint, version 1. Little-endian header, payload, optional LSA,
 * little-endian written-sector map, schema-2 FTL section, SHA-256 trailer.
 * A new device starts with cold caches and new clocks and counters.
 */
#define CXL_IMG_MAGIC_V1 UINT64_C(0x014c5843554d4546)
#define CXL_IMG_MAGIC_V2 UINT64_C(0x024c5843554d4546)

typedef struct CxlImageHeader {
    uint64_t magic, size, labels, bitmap, ftl_len;
    uint64_t channels, luns, blocks, pages, gc, high;
    uint64_t read_ns, program_ns, erase_ns, channel_ns;
} CxlImageHeader;

typedef struct CxlCacheSectionHdr {
    uint32_t policy;
    uint32_t ways;
    uint32_t upper_share;
    uint32_t count;
    uint64_t split;
    uint64_t cold_hits;
    uint64_t stream_last_plus_one;
    uint32_t stream_step;
    uint32_t stream_depth;
} CxlCacheSectionHdr;

static CxlImageHeader cxl_header_v(FemuCxlMedia *s, uint64_t size,
                                   uint64_t len, uint64_t magic)
{
    return (CxlImageHeader) {
        .magic = cpu_to_le64(magic),
        .size = cpu_to_le64(size),
        .labels = cpu_to_le64(s->lsa_control ? FEMU_CXL_LSA_SIZE : 0),
        .bitmap = cpu_to_le64(s->ftl ? size / 4096 : 0),
        .ftl_len = cpu_to_le64(len),
        .channels = cpu_to_le64(s->channels),
        .luns = cpu_to_le64(s->luns_per_channel),
        .blocks = cpu_to_le64(s->blocks_per_plane),
        .pages = cpu_to_le64(s->pages_per_block),
        .gc = cpu_to_le64(s->gc_threshold),
        .high = cpu_to_le64(s->gc_threshold_high),
        .read_ns = cpu_to_le64(s->read_ns),
        .program_ns = cpu_to_le64(s->program_ns),
        .erase_ns = cpu_to_le64(s->erase_ns),
        .channel_ns = cpu_to_le64(s->channel_ns),
    };
}

static CxlImageHeader cxl_header(FemuCxlMedia *s, uint64_t size, uint64_t len)
{
    return cxl_header_v(s, size, len, CXL_IMG_MAGIC_V1);
}

static bool cxl_image_write(int fd, GChecksum *sum, const void *buf,
                            uint64_t size)
{
    const uint8_t *p = buf;

    while (size) {
        size_t part = MIN(size, 4 * MiB);

        g_checksum_update(sum, p, part);
        if (qemu_write_full(fd, p, part) != part) {
            return false;
        }
        p += part;
        size -= part;
    }
    return true;
}

static void cxl_checkpoint_save(Object *obj, const char *path, Error **errp)
{
    FemuCxlSsd *dev = FEMU_CXL_SSD(obj);
    FemuCxlMedia *s = &dev->media;
    g_autoptr(GChecksum) sum = g_checksum_new(G_CHECKSUM_SHA256);
    g_autoptr(GByteArray) ftl = NULL;
    g_autoptr(GArray) cache = NULL;
    g_autofree unsigned long *map = NULL;
    CxlImageHeader h;
    CxlCacheSectionHdr ch = { 0 };
    uint8_t digest[32];
    gsize len = sizeof(digest);
    uint64_t size;
    int fd;
    bool ok;
    bool save_cache = s->checkpoint_cache;
    FEMU_CXL_LOCK_GUARD();

    size = s->backend.size;
    if (runstate_is_running() || !s->started || s->closing || s->busy ||
        s->accesses || s->waiters || s->exclusive_waiters || s->nvme ||
        s->cca_enabled || dev->lsa_running || s->fast_load ||
        s->direct.ratio || g_hash_table_size(s->pages) ||
        (!save_cache && g_hash_table_size(s->cache.entries))) {
        error_setg(errp, "CXL checkpoint requires a stopped VM, detached "
                   "peer, empty cache, idle device and no CCA, direct "
                   "ratio or fast load");
        return;
    }
    if (s->ftl) {
        QEMU_LOCK_GUARD(&s->lock);

        if (s->posted_done != qatomic_read(&s->posted) ||
            !QSIMPLEQ_EMPTY(&s->work) ||
            ssd_persist_max_len(s->ns.ssd) > G_MAXUINT) {
            error_setg(errp, "CXL FTL busy or too large for checkpoint");
            return;
        }
        ftl = ssd_persist_save(s->ns.ssd, 0, 2, false);
        map = g_malloc(size / 4096);
        bitmap_to_le(map, s->unlinked_written, size >> BDRV_SECTOR_BITS);
    }
    if (save_cache) {
        cache = femu_cxl_cache_save(&s->cache);
        ch = (CxlCacheSectionHdr) {
            .policy = cpu_to_le32(s->cache.policy),
            .ways = cpu_to_le32(s->cache_ways),
            .upper_share = cpu_to_le32(s->cache.upper_share),
            .count = cpu_to_le32(cache->len),
            .split = cpu_to_le64(s->cache.split),
            .cold_hits = cpu_to_le64(s->cache.cold_hits),
            .stream_last_plus_one = cpu_to_le64(s->stream.last_plus_one),
            .stream_step = cpu_to_le32(s->stream.step),
            .stream_depth = cpu_to_le32(s->stream.depth),
        };
    }
    h = cxl_header_v(s, size, ftl ? ftl->len : 0,
                     save_cache ? CXL_IMG_MAGIC_V2 : CXL_IMG_MAGIC_V1);
    fd = qemu_create(path, O_WRONLY | O_EXCL | O_BINARY, 0600, errp);
    if (fd < 0) {
        return;
    }
    ok = cxl_image_write(fd, sum, &h, sizeof(h)) &&
         cxl_image_write(fd, sum, s->backend.logical_space, size) &&
         cxl_image_write(fd, sum, s->labels, le64_to_cpu(h.labels)) &&
         cxl_image_write(fd, sum, map, le64_to_cpu(h.bitmap)) &&
         (!ftl || cxl_image_write(fd, sum, ftl->data, ftl->len));
    if (ok && save_cache) {
        ok = cxl_image_write(fd, sum, &ch, sizeof(ch));
        for (guint i = 0; ok && i < cache->len; i++) {
            uint64_t w = cpu_to_le64(g_array_index(cache, uint64_t, i));

            ok = cxl_image_write(fd, sum, &w, sizeof(w));
        }
    }
    g_checksum_get_digest(sum, digest, &len);
    if (!ok || qemu_write_full(fd, digest, len) != len || fsync(fd) < 0) {
        error_setg_errno(errp, errno, "cannot write CXL checkpoint");
        qemu_close(fd);
        return;
    }
    if (qemu_close(fd) < 0) {
        error_setg_errno(errp, errno, "cannot close CXL checkpoint");
    }
}

/* Validate the complete image before publishing any bytes to the backend. */
static GMappedFile *cxl_checkpoint_open(FemuCxlMedia *s, uint64_t size,
                                        uint64_t *cache_off_out, Error **errp)
{
    g_autoptr(GError) err = NULL;
    g_autoptr(GMappedFile) file = NULL;
    g_autoptr(GChecksum) sum = g_checksum_new(G_CHECKSUM_SHA256);
    SsdPersistKey key = { .aging = true };
    CxlImageHeader h, disk_h;
    const uint8_t *data;
    uint8_t digest[32];
    gsize len = sizeof(digest);
    uint64_t total, base, ftl_len, magic, tail_off;

    *cache_off_out = 0;
    file = g_mapped_file_new(s->checkpoint_in, false, &err);
    if (!file) {
        error_setg(errp, "cannot open CXL checkpoint: %s", err->message);
        return NULL;
    }
    total = g_mapped_file_get_length(file);
    data = (const uint8_t *)g_mapped_file_get_contents(file);
    base = sizeof(h) + size + (s->lsa_control ? FEMU_CXL_LSA_SIZE : 0);
    if (total < base + (s->ftl ? size / 4096 : 0) + len ||
        total > G_MAXSSIZE) {
        error_setg(errp, "invalid CXL checkpoint length");
        return NULL;
    }
    memcpy(&disk_h, data, sizeof(disk_h));
    magic = le64_to_cpu(disk_h.magic);
    if (magic != CXL_IMG_MAGIC_V1 && magic != CXL_IMG_MAGIC_V2) {
        error_setg(errp, "CXL checkpoint geometry, format or size mismatch");
        return NULL;
    }
    ftl_len = le64_to_cpu(disk_h.ftl_len);
    h = cxl_header_v(s, size, ftl_len, magic);
    if (ftl_len > G_MAXUINT || memcmp(data, &h, sizeof(h)) ||
        (s->ftl ? (!ftl_len || ftl_len > ssd_persist_max_len(s->ns.ssd)) :
                  ftl_len != 0)) {
        error_setg(errp, "CXL checkpoint geometry, format or size mismatch");
        return NULL;
    }
    tail_off = base + (s->ftl ? size / 4096 : 0) + ftl_len;
    if (magic == CXL_IMG_MAGIC_V1) {
        if (tail_off + len != total) {
            error_setg(errp, "invalid CXL checkpoint length");
            return NULL;
        }
    } else {
        CxlCacheSectionHdr ch;
        uint64_t cache_bytes;

        if (tail_off + sizeof(ch) + len > total) {
            error_setg(errp, "invalid CXL checkpoint length");
            return NULL;
        }
        memcpy(&ch, data + tail_off, sizeof(ch));
        cache_bytes = sizeof(ch) + (uint64_t)le32_to_cpu(ch.count) * 8;
        if (tail_off + cache_bytes + len != total ||
            le32_to_cpu(ch.count) > 2 * s->cache_pages ||
            le32_to_cpu(ch.upper_share) > 65536) {
            error_setg(errp, "invalid CXL cache checkpoint section");
            return NULL;
        }
        *cache_off_out = tail_off;
    }
    g_checksum_update(sum, data, total - len);
    g_checksum_get_digest(sum, digest, &len);
    if (memcmp(data + total - len, digest, len)) {
        error_setg(errp, "CXL checkpoint digest mismatch");
        return NULL;
    }
    if (s->ftl) {
        if (!ssd_persist_load(s->ns.ssd, data + base + size / 4096,
                              ftl_len, &key, true, errp)) {
            return NULL;
        }
        bitmap_from_le(s->unlinked_written,
                       (const unsigned long *)(data + base),
                       size >> BDRV_SECTOR_BITS);
    }
    return g_steal_pointer(&file);
}

static void cxl_checkpoint_restore_cache(FemuCxlMedia *s, const uint8_t *data,
                                         uint64_t cache_off)
{
    CxlCacheSectionHdr ch;
    uint32_t count;
    uint64_t pages = s->backend.size / 4096;

    memcpy(&ch, data + cache_off, sizeof(ch));
    if (le32_to_cpu(ch.policy) != (uint32_t)s->cache.policy ||
        le32_to_cpu(ch.ways) != s->cache_ways) {
        return;
    }
    count = le32_to_cpu(ch.count);
    for (uint32_t i = 0; i < count; i++) {
        uint64_t w = ldq_le_p(data + cache_off + sizeof(ch) + (size_t)i * 8);

        femu_cxl_cache_restore(&s->cache, pages, w);
    }
    s->cache.upper_share = le32_to_cpu(ch.upper_share);
    s->cache.cold_hits = le64_to_cpu(ch.cold_hits);
    s->stream.last_plus_one = le64_to_cpu(ch.stream_last_plus_one);
    s->stream.step = le32_to_cpu(ch.stream_step);
    s->stream.depth = le32_to_cpu(ch.stream_depth);
    s->cache_entries = g_hash_table_size(s->cache.entries);
}

/*
 * Seed a device-owned RAM block before the migration thread starts.
 * Only the FTL worker changes the standalone map, under the media lock.
 * The image is a compression dictionary, never authoritative on its own.
 */
static int cxl_ftl_setup(NotifierWithReturn *notify, MigrationEvent *event,
                         Error **errp)
{
    FemuCxlSsd *dev = container_of(notify, FemuCxlSsd, ftl_setup);
    FemuCxlMedia *s = &dev->media;
    uint8_t *ram = memory_region_get_ram_ptr(&dev->ftl_ram);
    g_autoptr(GByteArray) image = NULL;

    if (event->type != MIG_EVENT_SETUP) {
        return 0;
    }
    WITH_FEMU_CXL_LOCK() {
        if (!s->started || s->closing || s->nvme || s->busy) {
            /* A zero or previous baseline also decodes correctly. */
            return 0;
        }
        QEMU_LOCK_GUARD(&s->lock);
        if (s->ftl_precopy) {
            g_autoptr(GByteArray) hdr = NULL;
            g_autoptr(GByteArray) tail = NULL;
            const uint8_t *maps = NULL;
            const uint8_t *dirty = NULL;
            size_t maps_len = 0;
            size_t dirty_unit = 0;

            if (ssd_persist_save_parts(s->ns.ssd, 0, 2, &hdr, &maps, &maps_len,
                                       &dirty, &dirty_unit, &tail)) {
                size_t chunks = DIV_ROUND_UP(maps_len, dirty_unit);

                memcpy(ram, hdr->data, hdr->len);
                memory_region_set_dirty(&dev->ftl_ram, 0, hdr->len);
                for (size_t c = 0; c < chunks; c++) {
                    size_t off = c * dirty_unit;
                    size_t len = MIN(dirty_unit, maps_len - off);

                    if (!dirty || dirty[c]) {
                        memcpy(ram + hdr->len + off, maps + off, len);
                        memory_region_set_dirty(&dev->ftl_ram,
                                                hdr->len + off, len);
                    }
                }
                memcpy(ram + hdr->len + maps_len, tail->data, tail->len);
                memory_region_set_dirty(&dev->ftl_ram, hdr->len + maps_len,
                                        tail->len);
                ssd_persist_finish_dirty(s->ns.ssd, true);
                return 0;
            }
        }
        image = ssd_persist_save(s->ns.ssd, 0, 2, s->ftl_precopy);
    }
    memcpy(ram, image->data, image->len);
    memory_region_set_dirty(&dev->ftl_ram, 0, image->len);
    return 0;
}

static void cxl_unregister_failed_ram(PCIDevice *dev, bool ftl_ram_reg,
                                      bool label_ram_reg)
{
    FemuCxlSsd *cxl = FEMU_CXL_SSD(dev);
    FemuCxlMedia *s = &cxl->media;

    if (s->migration_map) {
        vmstate_unregister_ram(s->migration_map, DEVICE(dev));
        s->migration_map = NULL;
    }
    if (label_ram_reg) {
        vmstate_unregister_ram(&cxl->label_ram, DEVICE(dev));
    }
    if (ftl_ram_reg) {
        vmstate_unregister_ram(&cxl->ftl_ram, DEVICE(dev));
    }
}

static void cxl_realize(PCIDevice *dev, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(dev)->media;
    CXLType3Dev *ct3d = CXL_TYPE3(dev);
    FemuCxlPolicy policy;
    g_autoptr(GMappedFile) image = NULL;
    MemoryRegion *mr;
    Error *local_err = NULL;
    uint64_t size;
    bool ftl_ram_reg = false;
    bool label_ram_reg = false;

    if (s->der && strcmp(s->der, "off") && strcmp(s->der, "memslot") &&
        strcmp(s->der, "cylon") && strcmp(s->der, "uffd")) {
        error_setg(errp, "der must be off, memslot, uffd or cylon");
        return;
    }
    /*
     * Under TCG other vCPUs keep TLB entries for a revoked alias until their
     * queued flush runs, so they keep reaching the page directly after the
     * device has taken it back. Ratio mappings use the same aliases, so
     * refuse the mode rather than any later mapping.
     */
    if (s->der && !strcmp(s->der, "memslot") && tcg_enabled()) {
        error_setg(errp, "der=memslot is not supported with TCG; use KVM, "
                   "or der=off");
        return;
    }
    /* a new KVM VM on reset drops the DER memslots and the fault exit */
    if (s->der && strcmp(s->der, "off") &&
        MACHINE(qdev_get_machine())->new_accel_vmfd_on_reset) {
        error_setg(errp, "der=%s cannot run with x-change-vmfd-on-reset=on",
                   s->der);
        return;
    }
    if (s->der && !strcmp(s->der, "cylon") && !s->cylon_kernel_ack) {
        error_setg(errp, "der=cylon requires cylon-kernel-ack=on after "
                   "reviewing the host dual-mode leaf lifetime fix");
        return;
    }
    if (!ct3d->hostvmem || ct3d->hostmem || ct3d->hostpmem ||
        ct3d->dc.num_regions || ct3d->dc.host_dc ||
        (ct3d->lsa && s->lsa_control)) {
        error_setg(errp, "femu-cxl-ssd requires only volatile-memdev");
        return;
    }
    mr = host_memory_backend_get_memory(ct3d->hostvmem);
    if (!mr || host_memory_backend_is_mapped(ct3d->hostvmem)) {
        error_setg(errp, "volatile memory backend cannot be used "
                   "multiple times");
        return;
    }
    size = memory_region_size(mr);
    if (!size || size % (256 * MiB) || size > 120 * GiB) {
        error_setg(errp, "CXL media size must be a multiple of 256 MiB, "
                   "at most 120 GiB");
        return;
    }
    if (s->dcd_regions > FEMU_CXL_DCD_MAX_REGIONS ||
        (s->dcd_regions &&
         (size % s->dcd_regions ||
          (size / s->dcd_regions) % FEMU_CXL_DCD_BLOCK_SIZE))) {
        error_setg(errp, "dcd-regions must be 0 to %u and divide media size "
                   "into 2 MiB-aligned regions", FEMU_CXL_DCD_MAX_REGIONS);
        return;
    }
    if (s->hbf_stacks < 1 || s->hbf_stacks > 16 ||
        s->hbf_dies_per_stack < 1 || s->hbf_dies_per_stack > 16 ||
        s->hbf_planes_per_die < 1 || s->hbf_planes_per_die > 8) {
        error_setg(errp, "HBF geometry out of range (stacks 1..16, "
                   "dies-per-stack 1..16, planes-per-die 1..8)");
        return;
    }
    if (s->hbf_read_gbps < 1 || s->hbf_read_gbps > 6400 ||
        s->hbf_write_gbps < 1 || s->hbf_write_gbps > 3200 ||
        s->hbf_tile_bytes < 4096 || s->hbf_tile_bytes > 65536 ||
        (s->hbf_tile_bytes & (s->hbf_tile_bytes - 1)) != 0 ||
        s->hbf_pe_limit < 10 || s->hbf_pe_limit > 100000 ||
        s->hbf_hbm_cache_mb > 16384) {
        error_setg(errp, "HBF bandwidth, tile size, P/E limit or HBM cache "
                   "size out of range");
        return;
    }
    s->hdm_db_enabled = ct3d->hdmdb;
    if (s->prefetch_degree > size / 4096 ||
        s->prefetch_stride > size / 4096) {
        error_setg(errp, "prefetch value exceeds media pages");
        return;
    }
    if (s->media_mbps && !s->ftl) {
        error_setg(errp, "media-mbps requires ftl=on");
        return;
    }
    if (s->media_nvme_pct && (!s->media_mbps || s->media_nvme_pct >= 100)) {
        error_setg(errp, "media-nvme-pct needs media-mbps and a share "
                   "from 1 to 99, or 0 for a common queue");
        return;
    }
    if (s->media_borrow && !s->media_nvme_pct) {
        error_setg(errp, "media-borrow needs a nonzero media-nvme-pct");
        return;
    }
    if (!s->cache_ways || s->cache_ways > size / 4096 ||
        (s->cache_pages && (s->cache_pages % s->cache_ways ||
                           s->cache_pages > size / 4096))) {
        error_setg(errp, "cache-pages must fit the media and be divisible by "
                   "cache-ways");
        return;
    }
    if (!s->direct.revoke_batch ||
        s->direct.revoke_batch > FEMU_CXL_REVOKE_BATCH_MAX) {
        error_setg(errp, "cylon-revoke-batch must be 1 to %d",
                   FEMU_CXL_REVOKE_BATCH_MAX);
        return;
    }
    if (!femu_cxl_policy(s->cache_policy ? s->cache_policy : "fifo", &policy)) {
        error_setg(errp, "cache-policy must be fifo, lifo, clock, s3-fifo "
                   "or adaptive");
        return;
    }
    if (s->cold_hit_ns && (policy != FEMU_CXL_ADAPTIVE ||
                           s->cold_hit_ns > NANOSECONDS_PER_SECOND)) {
        error_setg(errp, "cold-hit-ns requires cache-policy=adaptive "
                   "and a delay of at most one second");
        return;
    }
    if (s->cache_split_page && (policy != FEMU_CXL_ADAPTIVE ||
                                s->cache_split_page >= size / 4096)) {
        error_setg(errp, "cache-split-page needs adaptive policy and a "
                   "page within the device");
        return;
    }
    if (s->read_ns > NANOSECONDS_PER_SECOND ||
        s->program_ns > NANOSECONDS_PER_SECOND ||
        s->erase_ns > NANOSECONDS_PER_SECOND) {
        error_setg(errp, "NAND timing must be at most one second");
        return;
    }
    if (!femu_cxl_geometry(s, size, errp)) {
        return;
    }
    if (s->ftl_precopy && (!s->live_migration || !s->ftl)) {
        error_setg(errp, "ftl-precopy requires live-migration and ftl");
        return;
    }
    if (s->live_migration &&
        (s->cca_enabled || (s->der && strcmp(s->der, "off")) ||
         !pci_get_bus(dev)->parent_dev ||
         !object_dynamic_cast(OBJECT(pci_get_bus(dev)->parent_dev),
                              "cxl-rp"))) {
        error_setg(errp, "live-migration needs a CXL root port, "
                   "der=off and cca=off");
        return;
    }
    if (s->fabric_socket && *s->fabric_socket &&
        !femu_cxl_fabric_connect(s, errp)) {
        return;
    }
    if (s->cca_enabled && !femu_cxl_cca_alloc(s, OBJECT(dev), errp)) {
        femu_cxl_fabric_disconnect(s);
        return;
    }
    /* before the parent: a refused FTL leaves only the CCA region to undo */
    s->ns.size = size;
    if (s->ftl && !femu_cxl_build_ftl(s, errp)) {
        if (s->cca_enabled) {
            object_unparent(OBJECT(&s->cca.shm));
        }
        femu_cxl_fabric_disconnect(s);
        return;
    }
    /*
     * Device-owned metadata participates in RAM pre-copy. Little-endian
     * bitmap words have the same byte layout as the checkpoint bitmap.
     * Big-endian hosts keep the explicit conversion at switchover.
     */
    if (s->ftl_precopy) {
        uint64_t len = ssd_persist_max_len(s->ns.ssd);

        if (len > G_MAXUINT) {
            error_setg(errp, "ftl-precopy requires an FTL below 4 GiB");
            femu_cxl_free_ftl(s);
            femu_cxl_fabric_disconnect(s);
            return;
        }
        if (!memory_region_init_ram(&FEMU_CXL_SSD(dev)->ftl_ram, OBJECT(dev),
                                    "femu-cxl-ftl", len, errp)) {
            femu_cxl_free_ftl(s);
            femu_cxl_fabric_disconnect(s);
            return;
        }
        ftl_ram_reg = true;
    }
    if (s->live_migration && s->lsa_control) {
        MemoryRegion *labels = &FEMU_CXL_SSD(dev)->label_ram;

        if (!memory_region_init_ram(labels, OBJECT(dev), "femu-cxl-labels",
                                    FEMU_CXL_LSA_SIZE, errp)) {
            cxl_unregister_failed_ram(dev, ftl_ram_reg, label_ram_reg);
            femu_cxl_free_ftl(s);
            femu_cxl_fabric_disconnect(s);
            return;
        }
        label_ram_reg = true;
        s->labels = memory_region_get_ram_ptr(labels);
    }
    if (s->live_migration && s->ftl && !HOST_BIG_ENDIAN) {
        MemoryRegion *map = &FEMU_CXL_SSD(dev)->written_ram;

        if (!memory_region_init_ram(map, OBJECT(dev), "femu-cxl-written",
                                    size / 4096, errp)) {
            cxl_unregister_failed_ram(dev, ftl_ram_reg, label_ram_reg);
            femu_cxl_free_ftl(s);
            femu_cxl_fabric_disconnect(s);
            return;
        }
        s->migration_map = map;
        s->unlinked_written = memory_region_get_ram_ptr(map);
    } else if (s->ftl) {
        uint64_t sectors = size >> BDRV_SECTOR_BITS;

        s->unlinked_written = g_try_new0(unsigned long, BITS_TO_LONGS(sectors));
        if (!s->unlinked_written) {
            cxl_unregister_failed_ram(dev, ftl_ram_reg, label_ram_reg);
            femu_cxl_free_ftl(s);
            if (s->cca_enabled) {
                object_unparent(OBJECT(&s->cca.shm));
            }
            femu_cxl_fabric_disconnect(s);
            error_setg(errp, "cannot allocate the CXL written sector bitmap");
            return;
        }
    }
    uint64_t cache_off = 0;

    if (s->checkpoint_in) {
        image = cxl_checkpoint_open(s, size, &cache_off, errp);
        if (!image) {
            cxl_unregister_failed_ram(dev, ftl_ram_reg, label_ram_reg);
            femu_cxl_free_ftl(s);
            if (s->cca_enabled) {
                object_unparent(OBJECT(&s->cca.shm));
            }
            femu_cxl_fabric_disconnect(s);
            return;
        }
    }
    /*
     * Realize runs in the main-loop thread, at startup or for device_add.
     * Where the main loop moves to a thread of its own after startup
     * (qemu_main), its accesses keep the full model instead.
     */
    qemu_thread_get_self(&FEMU_CXL_SSD(dev)->main_loop);
    if (!s->live_migration) {
        error_setg(&s->migration_blocker,
                   "femu-cxl-ssd needs live-migration=on for migration");
        migrate_add_blocker(&s->migration_blocker, &local_err);
    }
    if (!local_err) {
        parent_realize(dev, &local_err);
    }
    if (local_err) {
        migrate_del_blocker(&s->migration_blocker);
        /* PCI runs no exit for a refused realize */
        cxl_unregister_failed_ram(dev, ftl_ram_reg, label_ram_reg);
        femu_cxl_free_ftl(s);
        if (s->cca_enabled) {
            object_unparent(OBJECT(&s->cca.shm));
        }
        femu_cxl_fabric_disconnect(s);
        host_memory_backend_set_mapped(ct3d->hostvmem, false);
        error_propagate(errp, local_err);
        return;
    }
    if (s->live_migration) {
        s->migration_ram = mr;
        vmstate_register_ram(mr, DEVICE(dev));
    }
    if (s->lsa_control && !s->live_migration) {
        s->labels = g_malloc0(FEMU_CXL_LSA_SIZE);
    }
    if (image) {
        const char *data = g_mapped_file_get_contents(image) +
                           sizeof(CxlImageHeader);

        memcpy(memory_region_get_ram_ptr(mr), data, size);
        if (s->labels) {
            memcpy(s->labels, data + size, FEMU_CXL_LSA_SIZE);
        }
    }
    WITH_FEMU_CXL_LOCK() {
        femu_cxl_start(s, memory_region_get_ram_ptr(mr), size, policy);
        if (image && cache_off) {
            cxl_checkpoint_restore_cache(
                s, (const uint8_t *)g_mapped_file_get_contents(image),
                cache_off);
        }
        femu_cxl_der_init(&s->direct, FEMU_CXL_SSD(dev), s->der, &s->cache);
        s->closing = false;
        s->started = true;
        if (!adapter_live) {
            adapter_live = g_ptr_array_new();
        }
        FEMU_CXL_SSD(dev)->port = pci_get_bus(dev)->parent_dev;
        g_ptr_array_add(adapter_live, dev);
    }
    if (s->ftl_precopy) {
        migration_add_notifier(&FEMU_CXL_SSD(dev)->ftl_setup, cxl_ftl_setup);
    }
    memory_region_init_io(&FEMU_CXL_SSD(dev)->component_overlay, OBJECT(dev),
                          &adapter_component_ops, ct3d, "femu-cxl-component",
                          CXL2_COMPONENT_CM_REGION_SIZE);
    FEMU_CXL_SSD(dev)->component_overlay.disable_reentrancy_guard = true;
    memory_region_add_subregion_overlap(&ct3d->cxl_cstate.crb.cache_mem, 0,
                           &FEMU_CXL_SSD(dev)->component_overlay, 1);
    if (!ct3d->cci.initialized) {
        qemu_mutex_init(&ct3d->cci.bg.lock);
    }
    adapter_cci_hook(&ct3d->cci, ct3d);
    femu_cxl_dcd_init(s, ct3d);
    FEMU_CXL_SSD(dev)->machine_done.notify = adapter_machine_done;
    qemu_add_machine_init_done_notifier(&FEMU_CXL_SSD(dev)->machine_done);
    if (s->der && strcmp(s->der, "off") && kvm_enabled()) {
        FEMU_CXL_SSD(dev)->vmfd_change.notify = adapter_vmfd_change;
        kvm_vmfd_add_change_notifier(&FEMU_CXL_SSD(dev)->vmfd_change);
    }
    /* The thread starts last: nothing after it can fail. */
    if (s->cca_enabled) {
        femu_cxl_cca_start(s, dev, OBJECT(dev), adapter_media_enabled);
    }
}

/* Free the media once no operation holds the guard. */
static void cxl_media_release(FemuCxlMedia *s)
{
    femu_cxl_fabric_disconnect(s);
    femu_cxl_der_destroy(&s->direct);
    femu_cxl_stop(s);
    if (s->live_migration) {
        s->labels = NULL;
    } else {
        g_clear_pointer(&s->labels, g_free);
    }
    if (s->io_log) {
        fclose(s->io_log);
        s->io_log = NULL;
    }
}

static void cxl_exit(PCIDevice *dev)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(dev)->media;
    FEMU_CXL_LOCK_GUARD();

    /* A BQL-free fault exit no longer routes here; see adapter_route_fast(). */
    if (s->ftl_precopy) {
        migration_remove_notifier(&FEMU_CXL_SSD(dev)->ftl_setup);
    }
    g_ptr_array_remove(adapter_live, dev);
    femu_cxl_cca_stop(s);
    /*
     * A guest unplug arrives inside the host bridge's dispatch guard, so do
     * not wait for an access sleeping in its media delay. Revoke now; that
     * access holds a reference and frees the media as it leaves the guard.
     * With the guard idle, the teardown still waits for the worker, which
     * can be in device DMA work and a long collection: inside a guard, a
     * bottom half runs it.
     */
    s->closing = true;
    if (s->busy || s->accesses || qemu_in_guarded_io()) {
        femu_cxl_der_disable(&s->direct);
        s->release = cxl_media_release;
        if (!s->busy && !s->accesses) {
            femu_cxl_release_later(s);
        }
    } else {
        s->busy = true;
        cxl_media_release(s);
        femu_cxl_leave(s);
    }
    adapter_detach(FEMU_CXL_SSD(dev));
    memory_region_del_subregion(&CXL_TYPE3(dev)->cxl_cstate.crb.cache_mem,
                                &FEMU_CXL_SSD(dev)->component_overlay);
    object_unparent(OBJECT(&FEMU_CXL_SSD(dev)->component_overlay));
    adapter_cci_dispose(&CXL_TYPE3(dev)->cci, true);
    adapter_cci_dispose(&CXL_TYPE3(dev)->vdm_fm_owned_ld_mctp_cci, false);
    adapter_cci_dispose(&CXL_TYPE3(dev)->ld0_cci, false);
    if (s->ftl_precopy) {
        vmstate_unregister_ram(&FEMU_CXL_SSD(dev)->ftl_ram, DEVICE(dev));
    }
    if (s->live_migration && s->lsa_control) {
        vmstate_unregister_ram(&FEMU_CXL_SSD(dev)->label_ram, DEVICE(dev));
    }
    if (s->migration_map) {
        vmstate_unregister_ram(s->migration_map, DEVICE(dev));
    }
    if (s->migration_ram) {
        vmstate_unregister_ram(s->migration_ram, DEVICE(dev));
    }
    migrate_del_blocker(&s->migration_blocker);
    parent_exit(dev);
    /* A linked controller keeps using the payload; it releases it. */
    if (!s->nvme) {
        host_memory_backend_set_mapped(CXL_TYPE3(dev)->hostvmem, false);
    }
}

static bool cxl_der_emul_exit(Object *obj, Error **errp)
{
    FEMU_CXL_LOCK_GUARD();

    return FEMU_CXL_SSD(obj)->media.direct.emul_exit;
}

/* The version is per VM: every device reports the VM's state. */
static bool cxl_der_emul_v2(Object *obj, Error **errp)
{
    FEMU_CXL_LOCK_GUARD();

    return cylon_v2;
}

static bool cxl_der_active(Object *obj, Error **errp)
{
    FEMU_CXL_LOCK_GUARD();

    return FEMU_CXL_SSD(obj)->media.direct.available;
}

/* Exercise the real listener allocator without a custom kernel or guest. */
static bool adapter_reservation_test(Object *obj, Error **errp)
{
#ifdef CONFIG_KVM
    typedef struct SlotTestRegion {
        struct rcu_head rcu;
        MemoryRegion mr;
    } SlotTestRegion;
    KVMSlotReservation *first;
    KVMSlotReservation *next;
    KVMSlotReservation *again;
    SlotTestRegion *test;
    unsigned free_before;
    unsigned id;
    bool result;

    if (!kvm_enabled()) {
        return false;
    }
    free_before = kvm_get_free_memslots();
    first = kvm_reserve_memslot();
    if (!first) {
        return false;
    }
    id = kvm_reserved_memslot_id(first);
    test = g_new0(SlotTestRegion, 1);
    memory_region_init_ram(&test->mr, obj, "femu-slot-test", 4096,
                           &error_abort);
    memory_region_add_subregion(get_system_memory(), 8 * GiB, &test->mr);
    next = kvm_reserve_memslot();
    result = next && kvm_reserved_memslot_id(next) == id + 2 &&
             kvm_get_free_memslots() == free_before - 3;
    kvm_release_memslot(first);
    again = kvm_reserve_memslot();
    result = result && again && kvm_reserved_memslot_id(again) == id;
    if (again) {
        kvm_release_memslot(again);
    }
    if (next) {
        kvm_release_memslot(next);
    }
    memory_region_del_subregion(get_system_memory(), &test->mr);
    object_unparent(OBJECT(&test->mr));
    g_free_rcu(test, rcu);
    return result && kvm_get_free_memslots() == free_before;
#else
    return false;
#endif
}

/*
 * qtest hooks for the Cylon fill path: fill a page as a fault exit would
 * (test-fill, a DPA), protect or release a page (test-protect,
 * test-unprotect, an LPN), all for the vCPU that test-owner names, and race
 * the next fill (test-fill-race). test-revoke-ahead and
 * test-revoke-ahead-keep fail when a fill, or a refault fill, of test-owner
 * could not revoke an LPN ahead of its eviction. test-fault-fill serves a
 * fault exit at a GPA, with its waits; test-protect-window sets how long
 * another vCPU's protection stops a fill.
 */
static void adapter_test_fill(Object *obj, Visitor *v, const char *name,
                              void *opaque, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    uint64_t value;
    bool mapped;
    FEMU_CXL_LOCK_GUARD();

    if (!visit_type_uint64(v, name, &value, errp)) {
        return;
    }
    object_ref(obj);
    femu_cxl_enter(s);
    if (!s->started || s->closing) {
        error_setg(errp, "the device is not running");
    } else if (!strcmp(name, "test-fill")) {
        /* As a refault fills: the vCPU's protected pages stay. */
        if (femu_cxl_fill(s, value, value, &mapped,
                          FEMU_CXL_FILL_KEEP_OWN) != MEMTX_OK) {
            error_setg(errp, "the fill failed");
        }
    } else if (!strcmp(name, "test-protect")) {
        femu_cxl_protect(s, s->test_owner, value);
    } else if (g_str_has_prefix(name, "test-revoke-ahead")) {
        FemuCxlOp op = {
            .s = s, .owner = s->test_owner, .demand = true, .fill = true,
            .keep_own = !strcmp(name, "test-revoke-ahead-keep"),
        };

        if (!femu_cxl_revoke_ahead_ok(s, &op, value,
                                      qemu_clock_get_ns(QEMU_CLOCK_REALTIME))) {
            error_setg(errp, "a revocation cannot take the page ahead");
        }
    } else {
        femu_cxl_unprotect(s, s->test_owner, value);
    }
    femu_cxl_leave(s);
    object_unref(obj);
}

static void adapter_test_owner(Object *obj, Visitor *v, const char *name,
                               void *opaque, Error **errp)
{
    int32_t value;
    FEMU_CXL_LOCK_GUARD();

    if (!visit_type_int32(v, name, &value, errp)) {
        return;
    }
    if (value < -1) {
        error_setg(errp, "test-owner must be -1 or a vCPU index");
        return;
    }
    FEMU_CXL_SSD(obj)->media.test_owner = value;
}

static void adapter_test_protect_window(Object *obj, Visitor *v,
                                        const char *name, void *opaque,
                                        Error **errp)
{
    uint64_t value;
    FEMU_CXL_LOCK_GUARD();

    if (!visit_type_uint64(v, name, &value, errp)) {
        return;
    }
    /* Keeps since + window far from INT64_MAX. */
    if (value > 3600 * NANOSECONDS_PER_SECOND) {
        error_setg(errp, "test-protect-window is at most one hour");
        return;
    }
    FEMU_CXL_SSD(obj)->media.protect_window_ns = value;
}

/*
 * qtest only. test-guarded-write writes the GPA as its own value inside a
 * re-entrancy guard, as a device's DMA does. test-ftl-hold makes the
 * worker hold the FTL mutex in its next request until it is set to 0 (or
 * for at most that many ms), and test-ftl-holding reports whether it
 * holds. test-ftl-delay makes each device DMA operation take that many ms
 * more under the FTL mutex. test-lock-wanted reports whether another
 * thread waits for the FTL mutex. test-posted-done counts device DMA
 * operations run, and test-nvme-after-posted those booked before the last
 * linked NVMe request. test-thread-read reads 8 bytes at the GPA from a
 * thread that is neither a vCPU nor an IOThread, as an RCU callback might.
 * test-lock-mutex reports whether the CXL lock is a mutex, and setting it
 * makes it one, as version 2 does.
 */
static void adapter_test_guarded_write(Object *obj, Visitor *v,
                                       const char *name, void *opaque,
                                       Error **errp)
{
    uint64_t value;
    MemTxResult result;

    if (!visit_type_uint64(v, name, &value, errp)) {
        return;
    }
    qemu_guarded_io_enter();
    address_space_stq_le(&address_space_memory, value, value,
                         MEMTXATTRS_UNSPECIFIED, &result);
    qemu_guarded_io_leave();
    if (result != MEMTX_OK) {
        error_setg(errp, "the guarded write failed");
    }
}

static void adapter_test_ftl_hold(Object *obj, Visitor *v, const char *name,
                                  void *opaque, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    uint64_t *ms = !strcmp(name, "test-ftl-hold") ? &s->test_ftl_hold_ms :
                                                    &s->test_ftl_delay_ms;
    uint64_t value;

    if (!visit_type_uint64(v, name, &value, errp)) {
        return;
    }
    if (value > 60000) {
        error_setg(errp, "%s is at most 60000 ms", name);
        return;
    }
    qatomic_set(ms, value);
}

static bool adapter_test_ftl_holding(Object *obj, Error **errp)
{
    return qatomic_read(&FEMU_CXL_SSD(obj)->media.test_ftl_holding);
}

static void *adapter_test_thread_read_run(void *opaque)
{
    uint64_t *gpa = opaque;
    uint64_t value;
    MemTxResult result;

    rcu_register_thread();
    result = address_space_read(&address_space_memory, *gpa,
                                MEMTXATTRS_UNSPECIFIED, &value, sizeof(value));
    rcu_unregister_thread();
    return GINT_TO_POINTER(result == MEMTX_OK);
}

static void adapter_test_thread_read(Object *obj, Visitor *v,
                                     const char *name, void *opaque,
                                     Error **errp)
{
    QemuThread thread;
    uint64_t gpa;
    void *ok;

    if (!visit_type_uint64(v, name, &gpa, errp)) {
        return;
    }
    qemu_thread_create(&thread, "femu-cxl-test", adapter_test_thread_read_run,
                       &gpa, QEMU_THREAD_JOINABLE);
    /* The thread takes the BQL for the MMIO dispatch. */
    bql_unlock();
    ok = qemu_thread_join(&thread);
    bql_lock();
    if (!ok) {
        error_setg(errp, "the thread read failed");
    }
}

static void adapter_test_nvme_after_posted(Object *obj, Visitor *v,
                                           const char *name, void *opaque,
                                           Error **errp)
{
    uint64_t value = qatomic_read(&FEMU_CXL_SSD(obj)->media.nvme_after_posted);

    visit_type_uint64(v, name, &value, errp);
}

static bool adapter_test_lock_wanted(Object *obj, Error **errp)
{
    return qatomic_read(&FEMU_CXL_SSD(obj)->media.lock_wanted);
}

static void adapter_test_posted_done(Object *obj, Visitor *v,
                                     const char *name, void *opaque,
                                     Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    uint64_t value = 0;

    if (s->ftl && s->started) {
        qemu_mutex_lock(&s->post_lock);
        value = s->posted_done;
        qemu_mutex_unlock(&s->post_lock);
    }
    visit_type_uint64(v, name, &value, errp);
}

/*
 * Choose the fault exit version as the first Cylon slot of the VM does, as
 * if the host kernel offered the given version of KVM_CAP_CYLON_FAULT_EXIT.
 * KVM is not asked or changed.
 */
static void adapter_test_fault_version(Object *obj, Visitor *v,
                                       const char *name, void *opaque,
                                       Error **errp)
{
    int64_t version;
    FEMU_CXL_LOCK_GUARD();

    if (!visit_type_int64(v, name, &version, errp)) {
        return;
    }
    if (cylon_fault_version(&FEMU_CXL_SSD(obj)->media,
                            MIN(MAX(version, 0), 2))) {
        adapter_lock_bql_free();
        cylon_v2 = true;
    }
}

static bool adapter_test_lock_mutex(Object *obj, Error **errp)
{
    return femu_cxl_lock_is_bql_free();
}

static void adapter_test_lock_mutex_set(Object *obj, bool value,
                                        Error **errp)
{
    FEMU_CXL_LOCK_GUARD();

    if (value) {
        adapter_lock_bql_free();
    }
}

/*
 * test-storm starts threads that send fault exits without the BQL (see
 * cylon_storm_start()); test-storm-wait joins them and fails if the shared
 * bookkeeping does not add up; test-storm-served, -stops and -ns report.
 */
static void adapter_test_storm(Object *obj, const char *value, Error **errp)
{
    cylon_storm_start(FEMU_CXL_SSD(obj), value, errp);
}

static void adapter_test_storm_wait(Object *obj, bool value, Error **errp)
{
    const char *why;

    cylon_storm_wait();
    WITH_FEMU_CXL_LOCK() {
        why = cylon_storm_check(FEMU_CXL_SSD(obj));
    }
    if (why) {
        error_setg(errp, "%s", why);
    }
}

static void adapter_test_storm_get(Object *obj, Visitor *v, const char *name,
                                   void *opaque, Error **errp)
{
    uint64_t value = cylon_storm_result(name);

    visit_type_uint64(v, name, &value, errp);
}

static void adapter_test_map(Object *obj, bool value, Error **errp)
{
    FEMU_CXL_LOCK_GUARD();

    FEMU_CXL_SSD(obj)->media.test_map = value;
}

static void adapter_test_rip(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp)
{
    FEMU_CXL_LOCK_GUARD();

    visit_type_uint64(v, name, &FEMU_CXL_SSD(obj)->media.test_rip, errp);
}

static void adapter_test_fault(Object *obj, Visitor *v, const char *name,
                               void *opaque, Error **errp)
{
    uint64_t gpa;
    FEMU_CXL_LOCK_GUARD();

    if (visit_type_uint64(v, name, &gpa, errp)) {
        FemuCxlSsd *dev = FEMU_CXL_SSD(obj);
        uint64_t n = MAX(dev->test_fault_repeats, 1);

        dev->test_fault_repeats = 0;
        object_ref(obj);
        while (n-- && cylon_test_fault(dev, gpa, name, errp)) {
            continue;
        }
        object_unref(obj);
    }
}

static void adapter_test_fault_repeats(Object *obj, Visitor *v,
                                       const char *name, void *opaque,
                                       Error **errp)
{
    uint64_t n;
    FEMU_CXL_LOCK_GUARD();

    if (visit_type_uint64(v, name, &n, errp)) {
        FEMU_CXL_SSD(obj)->test_fault_repeats = n;
    }
}

/* Serve a fault exit at a GPA as the vCPU that test-owner names would. */
static void adapter_test_fault_fill(Object *obj, Visitor *v, const char *name,
                                    void *opaque, Error **errp)
{
    uint64_t gpa;
    FEMU_CXL_LOCK_GUARD();

    if (visit_type_uint64(v, name, &gpa, errp)) {
        object_ref(obj);
        cylon_test_fault_fill(gpa, errp);
        object_unref(obj);
    }
}

static void adapter_test_fill_race(Object *obj, bool value, Error **errp)
{
    FEMU_CXL_LOCK_GUARD();

    FEMU_CXL_SSD(obj)->media.test_fill_race = value;
}

static void adapter_test_prefetch_race(Object *obj, Visitor *v,
                                       const char *name, void *opaque,
                                       Error **errp)
{
    FEMU_CXL_LOCK_GUARD();

    visit_type_uint64(v, name, &FEMU_CXL_SSD(obj)->media.test_prefetch_race,
                      errp);
}

/* The other access's fill fails: it drops its entry and its hold. */
static void adapter_test_prefetch_race_end(Object *obj, bool value,
                                           Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    FemuCxlEntry *e;
    FEMU_CXL_LOCK_GUARD();

    object_ref(obj);
    femu_cxl_enter(s);
    if (s->test_race_active) {
        s->test_race_active = false;
        e = g_hash_table_lookup(s->cache.entries, &s->test_race_lpn);
        femu_cxl_fill_failed(s, s->test_race_lpn, e);
        g_hash_table_remove(s->pages, &s->test_race_lpn);
        qemu_cond_broadcast(&s->idle);
        s->cache_entries = g_hash_table_size(s->cache.entries);
    }
    femu_cxl_leave(s);
    object_unref(obj);
}

static void adapter_test_change_dpa(Object *obj, bool value, Error **errp)
{
    FEMU_CXL_LOCK_GUARD();

    FEMU_CXL_SSD(obj)->test_change_dpa = value;
}

/*
 * Sanitize disables the media only while its background operation runs;
 * let tests keep it disabled for the caching API.
 */
static void adapter_test_media_disabled(Object *obj, bool value, Error **errp)
{
    FEMU_CXL_LOCK_GUARD();

    FEMU_CXL_SSD(obj)->test_media_disabled = value;
}

/*
 * Fault exits update counters without the BQL, so a reader takes the CXL
 * lock, as every writer holds it.
 */
static void cxl_counter_get(Object *obj, Visitor *v, const char *name,
                            void *opaque, Error **errp)
{
    uint64_t value;

    WITH_FEMU_CXL_LOCK() {
        value = *(uint64_t *)opaque;
    }
    visit_type_uint64(v, name, &value, errp);
}

static void cxl_add_counter(Object *obj, const char *name, uint64_t *counter)
{
    object_property_add(obj, name, "uint64", cxl_counter_get, NULL, NULL,
                        counter);
}

FemuCxlMedia *femu_cxl_media_from_dev(DeviceState *d)
{
    return &FEMU_CXL_SSD(d)->media;
}

static char *adapter_test_dcd_stats(Object *obj, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    FemuCxlDcd *dcd = &s->dcd;
    uint32_t active = 0, i;
    FEMU_CXL_LOCK_GUARD();

    for (i = 0; i < FEMU_CXL_DCD_MAX_EXTENTS; i++) {
        if (dcd->extents[i].state == FEMU_CXL_DCD_ACTIVE) {
            active++;
        }
    }
    return g_strdup_printf("%u %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                           " %" PRIu64 " %u",
                           dcd->num_regions, active, dcd->adds, dcd->releases,
                           dcd->rejected_accesses, dcd->cache_invalidations,
                           dcd->ftl_trims, dcd->extent_list_gen);
}

static void adapter_test_dcd_offer(Object *obj, const char *val, Error **errp)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;
    uint64_t start = 0, len = 0;
    const char *p = val;
    const char *end = NULL;
    FEMU_CXL_LOCK_GUARD();

    if (qemu_strtou64(p, &end, 0, &start) < 0 || !end || *end != ':') {
        error_setg(errp, "x-dcd-offer expects <start_dpa>:<len>");
        return;
    }
    if (qemu_strtou64(end + 1, NULL, 0, &len) < 0 || !len) {
        error_setg(errp, "x-dcd-offer invalid length");
        return;
    }
    if (!femu_cxl_dcd_offer(s, start, len)) {
        error_setg(errp, "x-dcd-offer rejected extent");
    }
}

static void cxl_init(Object *obj)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(obj)->media;

    if (qtest_driver()) {
        object_property_add_uint32_ptr(obj, "test-ftl-fail-at",
                                       &s->test_ftl_fail_at,
                                       OBJ_PROP_FLAG_READWRITE);
        object_property_add_bool(obj, "test-change-dpa", NULL,
                                 adapter_test_change_dpa);
        object_property_add_bool(obj, "test-slot-reservation",
                                 adapter_reservation_test, NULL);
        object_property_add_bool(obj, "test-media-disabled", NULL,
                                 adapter_test_media_disabled);
        object_property_add(obj, "test-fill", "uint64", NULL,
                            adapter_test_fill, NULL, NULL);
        object_property_add(obj, "test-protect", "uint64", NULL,
                            adapter_test_fill, NULL, NULL);
        object_property_add(obj, "test-unprotect", "uint64", NULL,
                            adapter_test_fill, NULL, NULL);
        object_property_add(obj, "test-revoke-ahead", "uint64", NULL,
                            adapter_test_fill, NULL, NULL);
        object_property_add(obj, "test-revoke-ahead-keep", "uint64", NULL,
                            adapter_test_fill, NULL, NULL);
        object_property_add(obj, "test-owner", "int32", NULL,
                            adapter_test_owner, NULL, NULL);
        object_property_add(obj, "test-protect-window", "uint64", NULL,
                            adapter_test_protect_window, NULL, NULL);
        object_property_add(obj, "test-fault-fill", "uint64", NULL,
                            adapter_test_fault_fill, NULL, NULL);
        object_property_add(obj, "test-fault", "uint64", NULL,
                            adapter_test_fault, NULL, NULL);
        object_property_add(obj, "test-fault-decode", "uint64", NULL,
                            adapter_test_fault, NULL, NULL);
        object_property_add(obj, "test-fault-walk", "uint64", NULL,
                            adapter_test_fault, NULL, NULL);
        object_property_add(obj, "test-fault-delivery", "uint64", NULL,
                            adapter_test_fault, NULL, NULL);
        object_property_add(obj, "test-fault-repeats", "uint64", NULL,
                            adapter_test_fault_repeats, NULL, NULL);
        object_property_add_bool(obj, "test-map", NULL, adapter_test_map);
        object_property_add(obj, "test-rip", "uint64", NULL,
                            adapter_test_rip, NULL, NULL);
        object_property_add_bool(obj, "test-fill-race", NULL,
                                 adapter_test_fill_race);
        object_property_add(obj, "test-prefetch-race", "uint64", NULL,
                            adapter_test_prefetch_race, NULL, NULL);
        object_property_add_bool(obj, "test-prefetch-race-end", NULL,
                                 adapter_test_prefetch_race_end);
        object_property_add_str(obj, "test-storm", NULL, adapter_test_storm);
        object_property_add_bool(obj, "test-storm-wait", NULL,
                                 adapter_test_storm_wait);
        object_property_add(obj, "test-storm-served", "uint64",
                            adapter_test_storm_get, NULL, NULL, NULL);
        object_property_add(obj, "test-storm-stops", "uint64",
                            adapter_test_storm_get, NULL, NULL, NULL);
        object_property_add(obj, "test-storm-ns", "uint64",
                            adapter_test_storm_get, NULL, NULL, NULL);
        object_property_add(obj, "test-guarded-write", "uint64", NULL,
                            adapter_test_guarded_write, NULL, NULL);
        object_property_add(obj, "test-ftl-hold", "uint64", NULL,
                            adapter_test_ftl_hold, NULL, NULL);
        object_property_add(obj, "test-ftl-delay", "uint64", NULL,
                            adapter_test_ftl_hold, NULL, NULL);
        object_property_add_bool(obj, "test-ftl-holding",
                                 adapter_test_ftl_holding, NULL);
        object_property_add_bool(obj, "test-lock-wanted",
                                 adapter_test_lock_wanted, NULL);
        object_property_add(obj, "test-thread-read", "uint64", NULL,
                            adapter_test_thread_read, NULL, NULL);
        object_property_add(obj, "test-posted-done", "uint64",
                            adapter_test_posted_done, NULL, NULL, NULL);
        object_property_add(obj, "test-nvme-after-posted", "uint64",
                            adapter_test_nvme_after_posted, NULL, NULL, NULL);
        object_property_add(obj, "test-fault-version", "int64", NULL,
                            adapter_test_fault_version, NULL, NULL);
        object_property_add_bool(obj, "test-lock-mutex",
                                 adapter_test_lock_mutex,
                                 adapter_test_lock_mutex_set);
        object_property_add_str(obj, "x-dcd-stats",
                                adapter_test_dcd_stats, NULL);
        object_property_add_str(obj, "x-dcd-offer",
                                NULL, adapter_test_dcd_offer);
    }
    FEMU_CXL_SSD(obj)->lsa_limit = CXL_MAILBOX_MAX_PAYLOAD_SIZE;
    s->owner = obj;
    /* No vCPU: outside qtest, accesses from other threads match nothing. */
    s->test_owner = -1;
    s->protect_window_ns = FEMU_CXL_PROTECT_WINDOW_NS;
    s->test_rip = 0x1000;
    qemu_cond_init(&s->idle);
    s->pages = g_hash_table_new(g_int64_hash, g_int64_equal);
    femu_cxl_cca_init(&s->cca);
    s->der = g_strdup("off");
    object_property_add(obj, "der-ratio", "uint64", cxl_control_get,
                        cxl_control_set, NULL, NULL);
    object_property_add(obj, "control-command", "uint64", cxl_control_get,
                        cxl_control_set, NULL, NULL);
    object_property_add(obj, "control-argument", "uint64", cxl_control_get,
                        cxl_control_set, NULL, NULL);
    cxl_add_counter(obj, "control-status", &s->control_status);
    cxl_add_counter(obj, "last-read-hits", &s->snapshot[0]);
    cxl_add_counter(obj, "last-read-misses", &s->snapshot[1]);
    cxl_add_counter(obj, "last-write-hits", &s->snapshot[2]);
    cxl_add_counter(obj, "last-write-misses", &s->snapshot[3]);
    cxl_add_counter(obj, "last-inserts", &s->snapshot[4]);
    cxl_add_counter(obj, "last-evictions", &s->snapshot[5]);
    cxl_add_counter(obj, "last-entries", &s->snapshot[6]);
    cxl_add_counter(obj, "last-prefetch-inserts", &s->snapshot[7]);
    s->cache_ways = 16;
    s->prefetch_stride = 1;
    object_property_add(obj, "cache-ways", "uint32", cxl_runtime_get,
                        cxl_runtime_set, NULL, NULL);
    object_property_add(obj, "cache-rehash-ways", "uint32", cxl_runtime_get,
                        cxl_runtime_set, NULL, NULL);
    object_property_add(obj, "prefetch-degree", "uint32", cxl_runtime_get,
                        cxl_runtime_set, NULL, NULL);
    object_property_add(obj, "prefetch-stride", "uint32", cxl_runtime_get,
                        cxl_runtime_set, NULL, NULL);
    object_property_add_bool(obj, "stats-reset", NULL, cxl_stats_reset);
    object_property_add_bool(obj, "fast-load", cxl_fast_load_get,
                             cxl_fast_load_set);
    object_property_add(obj, "fast-load-drain-ns", "uint64", cxl_drain_get,
                        NULL, NULL, NULL);
    object_property_add(obj, "fast-load-switch-ns", "uint64", cxl_switch_get,
                        NULL, NULL, NULL);
    object_property_add(obj, "nand-idle-ns", "uint64", cxl_nand_idle_get,
                        NULL, NULL, NULL);
    cxl_add_counter(obj, "prefetch-inserts", &s->prefetch_inserts);
    cxl_add_counter(obj, "cache-entries", &s->cache_entries);
    cxl_add_counter(obj, "write-misses", &s->write_misses);
    cxl_add_counter(obj, "write-hits", &s->write_hits);
    cxl_add_counter(obj, "read-misses", &s->read_misses);
    cxl_add_counter(obj, "read-hits", &s->read_hits);
    cxl_add_counter(obj, "invalidations", &s->invalidations);
    cxl_add_counter(obj, "nvme-drops", &s->nvme_drops);
    cxl_add_counter(obj, "nvme-link-blocks", &s->nvme_link_blocks);
    cxl_add_counter(obj, "log-dropped", &s->log_dropped);
    object_property_add_bool(obj, "der-active", cxl_der_active, NULL);
    cxl_add_counter(obj, "der-remaps", &s->direct.remaps);
    cxl_add_counter(obj, "der-revocations", &s->direct.revocations);
    cxl_add_counter(obj, "der-quiet-revocations", &s->direct.quiet_revocations);
    cxl_add_counter(obj, "der-fallbacks", &s->direct.fallbacks);
    object_property_add_bool(obj, "der-emul-exit", cxl_der_emul_exit, NULL);
    object_property_add_bool(obj, "der-emul-v2", cxl_der_emul_v2, NULL);
    cxl_add_counter(obj, "der-fault-reads", &s->direct.fault_reads);
    cxl_add_counter(obj, "der-fault-writes", &s->direct.fault_writes);
    cxl_add_counter(obj, "der-fault-fetches", &s->direct.fault_fetches);
    cxl_add_counter(obj, "der-fault-page-walks", &s->direct.fault_walks);
    cxl_add_counter(obj, "der-fault-emulated", &s->direct.fault_emulated);
    cxl_add_counter(obj, "der-fault-unprotected", &s->direct.fault_unprotected);
    cxl_add_counter(obj, "der-fault-conflicts", &s->direct.fault_conflicts);
    cxl_add_counter(obj, "der-fault-overflows", &s->direct.fault_overflows);
    cxl_add_counter(obj, "der-fault-forced", &s->direct.fault_forced);
    cxl_add_counter(obj, "der-fault-deliveries", &s->direct.fault_deliveries);
    cxl_add_counter(obj, "der-fault-marker-refused",
                    &s->direct.fault_marker_refused);
    cxl_add_counter(obj, "der-revoke-flushes", &s->direct.revoke_flushes);
    cxl_add_counter(obj, "der-revoked-ahead", &s->direct.revoked_ahead);
    cxl_add_counter(obj, "der-ahead-remaps", &s->direct.ahead_remaps);
    cxl_add_counter(obj, "der-fault-bql", &s->direct.fault_bql);
    cxl_add_counter(obj, "der-emul-fills", &s->direct.emul_fills);
    cxl_add_counter(obj, "der-emul-fetch-fills", &s->direct.emul_fetch_fills);
    cxl_add_counter(obj, "der-emul-failures", &s->direct.emul_failures);
    cxl_add_counter(obj, "der-uffd-faults", &s->direct.uffd_faults);
    cxl_add_counter(obj, "der-uffd-copies", &s->direct.uffd_copies);
    cxl_add_counter(obj, "der-uffd-evicts", &s->direct.uffd_evicts);
    cxl_add_counter(obj, "der-replacements", &s->direct.replacements);
    object_property_add_str(obj, "checkpoint-save", NULL, cxl_checkpoint_save);
    object_property_add_bool(obj, "flush-cache", NULL, cxl_flush);
    cxl_add_counter(obj, "der-probes", &s->direct.probes);
    cxl_add_counter(obj, "der-mapped", &s->direct.mapped);
    cxl_add_counter(obj, "media-time-ns", &s->media_ns);
    cxl_add_counter(obj, "media-reads", &s->media_reads);
    cxl_add_counter(obj, "media-writes", &s->media_writes);
    cxl_add_counter(obj, "media-full", &s->media_full);
    cxl_add_counter(obj, "gc-stalls", &s->gc_stalls);
    cxl_add_counter(obj, "gc-stall-ns", &s->gc_stall_ns);
    cxl_add_counter(obj, "gc-stall-max-ns", &s->gc_stall_max_ns);
    cxl_add_counter(obj, "dma-accesses", &s->dma_accesses);
    cxl_add_counter(obj, "dma-media-ops", &s->dma_media_ops);
    object_property_add(obj, "dma-media-time-ns", "uint64",
                        cxl_atomic_get, NULL, NULL, &s->dma_media_ns);
    object_property_add(obj, "qos-cxl-ns", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->qos_ns[0]);
    object_property_add(obj, "qos-nvme-ns", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->qos_ns[1]);
    object_property_add(obj, "qos-cxl-bytes", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->qos_bytes[0]);
    object_property_add(obj, "qos-nvme-bytes", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->qos_bytes[1]);
    object_property_add(obj, "hbf-read-tiles", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->hbf_read_tiles);
    object_property_add(obj, "hbf-write-tiles", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->hbf_write_tiles);
    object_property_add(obj, "hbf-hbm-hits", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->hbf_hbm_hits);
    object_property_add(obj, "hbf-bw-throttles", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->hbf_bw_throttles);
    object_property_add(obj, "hbf-wear-pct", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->hbf_wear_pct);
    object_property_add(obj, "hdm-db-bi-sent", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->hdm_db_bi_sent);
    object_property_add(obj, "hdm-db-bi-acked", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->hdm_db_bi_acked);
    object_property_add(obj, "hdm-db-conflicts", "uint64", cxl_atomic_get,
                        NULL, NULL, &s->hdm_db_conflicts);
    cxl_add_counter(obj, "cold-hits", &s->cache.cold_hits);
    cxl_add_counter(obj, "cache-hits", &s->cache.hits);
    cxl_add_counter(obj, "cache-misses", &s->cache.misses);
    cxl_add_counter(obj, "cache-inserts", &s->cache.inserts);
    cxl_add_counter(obj, "cache-evictions", &s->cache.evictions);
    cxl_add_counter(obj, "cca-commands", &s->cca.commands);
    cxl_add_counter(obj, "cca-errors", &s->cca.errors);
    cxl_add_counter(obj, "cca-pinned", &s->cache.pinned);
    cxl_add_counter(obj, "cca-uncached", &s->cca.uncached);
    cxl_add_counter(obj, "cca-pin-fills", &s->cca.pin_fills);
    cxl_add_counter(obj, "cca-writebacks", &s->cca.writebacks);
    cxl_add_counter(obj, "cca-dropped", &s->cca.dropped);
    cxl_add_counter(obj, "cca-pinned-set-misses", &s->cca.pinned_set_misses);
    femu_cxl_describe_runtime(obj);
}

static const Property cxl_props[] = {
    DEFINE_PROP_BOOL("ftl-precopy", FemuCxlSsd, media.ftl_precopy, false),
    DEFINE_PROP_BOOL("live-migration", FemuCxlSsd, media.live_migration, false),
    DEFINE_PROP_STRING("checkpoint-in", FemuCxlSsd, media.checkpoint_in),
    DEFINE_PROP_BOOL("checkpoint-cache", FemuCxlSsd, media.checkpoint_cache,
                     false),
    DEFINE_PROP_UINT32("cache-pages", FemuCxlSsd, media.cache_pages, 1024),
    DEFINE_PROP_UINT32("dcd-regions", FemuCxlSsd, media.dcd_regions, 0),
    DEFINE_PROP_BOOL("hbf", FemuCxlSsd, media.hbf, false),
    DEFINE_PROP_UINT32("hbf-stacks", FemuCxlSsd, media.hbf_stacks, 8),
    DEFINE_PROP_UINT32("hbf-dies-per-stack", FemuCxlSsd,
                       media.hbf_dies_per_stack, 8),
    DEFINE_PROP_UINT32("hbf-planes-per-die", FemuCxlSsd,
                       media.hbf_planes_per_die, 4),
    DEFINE_PROP_UINT32("hbf-read-gbps", FemuCxlSsd, media.hbf_read_gbps, 1600),
    DEFINE_PROP_UINT32("hbf-write-gbps", FemuCxlSsd, media.hbf_write_gbps, 200),
    DEFINE_PROP_UINT32("hbf-tile-bytes", FemuCxlSsd,
                       media.hbf_tile_bytes, 16384),
    DEFINE_PROP_UINT32("hbf-pe-limit", FemuCxlSsd, media.hbf_pe_limit, 1000),
    DEFINE_PROP_UINT32("hbf-hbm-cache-mb", FemuCxlSsd,
                       media.hbf_hbm_cache_mb, 0),
    DEFINE_PROP_STRING("fabric-socket", FemuCxlSsd, media.fabric_socket),
    DEFINE_PROP_UINT32("fabric-host-id", FemuCxlSsd, media.fabric_host_id, 0),
    DEFINE_PROP_BOOL("adaptive-prefetch", FemuCxlSsd,
                     media.adaptive_prefetch, false),
    DEFINE_PROP_UINT32("cold-hit-ns", FemuCxlSsd, media.cold_hit_ns, 0),
    DEFINE_PROP_UINT64("cache-split-page", FemuCxlSsd,
                       media.cache_split_page, 0),
    DEFINE_PROP_STRING("cache-policy", FemuCxlSsd, media.cache_policy),
    DEFINE_PROP_BOOL("lsa-control", FemuCxlSsd, media.lsa_control, false),
    DEFINE_PROP_STRING("log-dir", FemuCxlSsd, media.log_dir),
    DEFINE_PROP_STRING("tracefs-dir", FemuCxlSsd, media.tracefs_dir),
    DEFINE_PROP_SIZE("log-limit", FemuCxlSsd, media.log_limit, 64 * MiB),
    DEFINE_PROP_UINT32("media-mbps", FemuCxlSsd, media.media_mbps, 0),
    DEFINE_PROP_BOOL("media-borrow", FemuCxlSsd, media.media_borrow, false),
    DEFINE_PROP_UINT32("media-nvme-pct", FemuCxlSsd, media.media_nvme_pct, 0),
    DEFINE_PROP_BOOL("ftl", FemuCxlSsd, media.ftl, true),
    DEFINE_PROP_BOOL("cylon-first-touch-program", FemuCxlSsd,
                     media.first_touch_program, false),
    DEFINE_PROP_BOOL("cylon-free-writeback", FemuCxlSsd,
                     media.free_writeback, false),
    DEFINE_PROP_UINT32("channels", FemuCxlSsd, media.channels, 4),
    DEFINE_PROP_UINT32("luns-per-channel", FemuCxlSsd,
                       media.luns_per_channel, 4),
    DEFINE_PROP_UINT32("blocks-per-plane", FemuCxlSsd,
                       media.blocks_per_plane, 0),
    DEFINE_PROP_UINT32("pages-per-block", FemuCxlSsd,
                       media.pages_per_block, 256),
    DEFINE_PROP_UINT32("gc-threshold", FemuCxlSsd, media.gc_threshold, 75),
    DEFINE_PROP_UINT32("gc-threshold-high", FemuCxlSsd,
                       media.gc_threshold_high, 95),
    DEFINE_PROP_UINT64("channel-ns", FemuCxlSsd, media.channel_ns, 0),
    DEFINE_PROP_STRING("der", FemuCxlSsd, media.der),
    DEFINE_PROP_UINT32("der-replace-rate", FemuCxlSsd,
                       media.direct.replace_rate, 64),
    DEFINE_PROP_BOOL("cylon-kernel-ack", FemuCxlSsd,
                     media.cylon_kernel_ack, false),
    DEFINE_PROP_BOOL("cylon-emul-exit", FemuCxlSsd,
                     media.cylon_emul_exit, true),
    DEFINE_PROP_ON_OFF_AUTO("cylon-never-emulate", FemuCxlSsd,
                            media.cylon_never_emulate, ON_OFF_AUTO_AUTO),
    DEFINE_PROP_UINT32("cylon-fault-stop", FemuCxlSsd,
                       media.cylon_fault_stop, CYLON_FAULT_STOP),
    DEFINE_PROP_UINT32("cylon-revoke-batch", FemuCxlSsd,
                       media.direct.revoke_batch, 64),
    DEFINE_PROP_ON_OFF_AUTO("concurrent-misses", FemuCxlSsd, media.concurrent,
                            ON_OFF_AUTO_AUTO),
    DEFINE_PROP_UINT64("read-ns", FemuCxlSsd, media.read_ns, 40000),
    DEFINE_PROP_UINT64("program-ns", FemuCxlSsd, media.program_ns, 200000),
    DEFINE_PROP_UINT64("erase-ns", FemuCxlSsd, media.erase_ns, 2000000),
    DEFINE_PROP_BOOL("cca", FemuCxlSsd, media.cca_enabled, false),
};

/* The RAM section carries the payload, including dirty cache lines. */
static bool cxl_migration_ready(void *opaque, Error **errp)
{
    FemuCxlSsd *dev = opaque;
    FemuCxlMedia *s = &dev->media;
    CXLType3Dev *ct = &dev->parent_obj;
    FEMU_CXL_LOCK_GUARD();

    if (!s->migration_ram || !s->started || s->closing || s->nvme ||
        s->busy || s->accesses || s->waiters || s->exclusive_waiters ||
        g_hash_table_size(s->pages) || s->cache.pinned || dev->lsa_running ||
        s->fast_load || s->io_log || s->tracing) {
        error_setg(errp, "CXL migration requires an idle, unlinked device "
                   "without tracing or fast load");
        return false;
    }
    if (ct->cci.bg.runtime || ct->cci.fw.transferring ||
        !qemu_uuid_is_null(&ct->set_feat_info.uuid) ||
        ct->doe_cdat.read_mbox_len || ct->doe_cdat.write_mbox_len ||
        ct->doe_cdat.status.busy || !QTAILQ_EMPTY(&ct->error_list) ||
        !QLIST_EMPTY(&ct->maint_list) || !QLIST_EMPTY(&ct->poison_list) ||
        !QLIST_EMPTY(&ct->poison_list_bkp) || ct->poison_list_overflowed ||
        !QLIST_EMPTY(&ct->scan_media_results)) {
        error_setg(errp, "CXL management operation or error state pending");
        return false;
    }
    if (!femu_cxl_drain_for_migration(s)) {
        error_setg(errp, "timed out draining CXL worker or NAND backlog");
        return false;
    }
    return true;
}

/* The parent's optional label backend is separate from volatile media. */
static uint8_t *cxl_live_labels(FemuCxlMedia *s, uint64_t *length)
{
    CXLType3Dev *ct = CXL_TYPE3(s->owner);

    *length = s->lsa_control ? 0 : cxl_lsa_size(ct);
    if (!*length) {
        return NULL;
    }
    return memory_region_get_ram_ptr(host_memory_backend_get_memory(ct->lsa));
}

static uint32_t cxl_live_flags(FemuCxlMedia *s)
{
    return s->first_touch_program | (s->free_writeback << 1) |
           ((s->migration_map != NULL) << 2) | (s->adaptive_prefetch << 3) |
           ((s->media_mbps != 0) << 4) | (s->media_borrow << 5) |
           (s->ftl_precopy << 6);
}

/* One bit per 4 KiB chunk followed by changed chunks in offset order. */
#define CXL_FTL_STEP 4096

static void cxl_ftl_put(QEMUFile *f, FemuCxlMedia *s, GByteArray *image)
{
    FemuCxlSsd *dev = FEMU_CXL_SSD(s->owner);
    const uint8_t *base = memory_region_get_ram_ptr(&dev->ftl_ram);
    size_t count = DIV_ROUND_UP((uint64_t)image->len, CXL_FTL_STEP);
    size_t bytes = DIV_ROUND_UP(count, 8);
    size_t sent = bytes;
    g_autofree uint8_t *bits = g_malloc0(bytes);

    for (size_t i = 0; i < count; i++) {
        size_t off = i * CXL_FTL_STEP;
        size_t len = MIN(CXL_FTL_STEP, image->len - off);

        if (memcmp(base + off, image->data + off, len)) {
            sent += len;
            bits[i / 8] |= 1u << (i % 8);
        }
    }
    qemu_put_buffer(f, bits, bytes);
    for (size_t i = 0; i < count; i++) {
        size_t off = i * CXL_FTL_STEP;

        if (bits[i / 8] & (1u << (i % 8))) {
            qemu_put_buffer(f, image->data + off,
                            MIN(CXL_FTL_STEP, image->len - off));
        }
    }
    trace_femu_cxl_ftl_delta(image->len, sent);
}

static bool cxl_ftl_get(QEMUFile *f, FemuCxlMedia *s, uint8_t *buf,
                        uint64_t len)
{
    FemuCxlSsd *dev = FEMU_CXL_SSD(s->owner);
    size_t count = DIV_ROUND_UP(len, CXL_FTL_STEP);
    size_t bytes = DIV_ROUND_UP(count, 8);
    g_autofree uint8_t *bits = g_malloc(bytes);

    if (qemu_get_buffer(f, bits, bytes) != bytes) {
        return false;
    }
    memcpy(buf, memory_region_get_ram_ptr(&dev->ftl_ram), len);
    for (size_t i = 0; i < count; i++) {
        size_t off = i * CXL_FTL_STEP;
        size_t take = MIN(CXL_FTL_STEP, len - off);

        if ((bits[i / 8] & (1u << (i % 8))) &&
            qemu_get_buffer(f, buf + off, take) != take) {
            return false;
        }
    }
    return true;
}

static bool cxl_media_save(QEMUFile *f, void *pv, size_t size,
                           const VMStateField *field, JSONWriter *vmdesc,
                           Error **errp)
{
    FemuCxlMedia *s = pv;
    g_autoptr(GByteArray) ftl = NULL;
    g_autoptr(GArray) cache = NULL;
    g_autofree unsigned long *map = NULL;
    uint64_t bytes = s->backend.size;
    uint64_t label_size;
    uint8_t *labels = cxl_live_labels(s, &label_size);
    CxlImageHeader h;

    /* No access can start while the VM is stopped and the BQL held. */
    WITH_FEMU_CXL_LOCK() {
        if (s->ftl) {
            QEMU_LOCK_GUARD(&s->lock);

            if (!QSIMPLEQ_EMPTY(&s->work) ||
                s->posted_done != qatomic_read(&s->posted) ||
                ssd_persist_max_len(s->ns.ssd) > G_MAXUINT) {
                error_setg(errp, "CXL migration needs an idle FTL with "
                           "a state section smaller than 4 GiB");
                return false;
            }
            ftl = ssd_persist_save(s->ns.ssd, 0, 2, s->ftl_precopy);
            if (!s->migration_map) {
                map = g_malloc(bytes / 4096);
                bitmap_to_le(map, s->unlinked_written,
                             bytes >> BDRV_SECTOR_BITS);
            }
        }
        cache = femu_cxl_cache_save(&s->cache);
    }
    h = cxl_header(s, bytes, ftl ? ftl->len : 0);
    qemu_put_buffer(f, (uint8_t *)&h, sizeof(h));
    qemu_put_be64(f, label_size);
    qemu_put_be32(f, cxl_live_flags(s));
    qemu_put_be32(f, s->cache.policy);
    qemu_put_be32(f, s->cache_ways);
    if (s->cache.policy == FEMU_CXL_ADAPTIVE) {
        qemu_put_be64(f, s->cache.split);
        qemu_put_be32(f, s->cold_hit_ns);
        qemu_put_be32(f, s->cache.upper_share);
        qemu_put_be64(f, s->cache.cold_hits);
    }
    if (s->adaptive_prefetch) {
        qemu_put_be64(f, s->stream.last_plus_one);
        qemu_put_be32(f, s->stream.step);
        qemu_put_be32(f, s->stream.depth);
    }
    if (s->media_mbps) {
        uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);

        qemu_put_be32(f, s->media_mbps);
        qemu_put_be32(f, s->media_nvme_pct);
        for (int i = 0; i < 2; i++) {
            qemu_put_be64(f, s->qos_ns[i]);
            qemu_put_be64(f, s->qos_bytes[i]);
            qemu_put_be64(f, MAX(now, s->media_ready[i]) - now);
        }
    }
    qemu_put_be32(f, cache->len);
    for (unsigned i = 0; i < cache->len; i++) {
        qemu_put_be64(f, g_array_index(cache, uint64_t, i));
    }
    if (label_size) {
        qemu_put_buffer(f, labels, label_size);
    }
    if (ftl) {
        if (map) {
            qemu_put_buffer(f, (uint8_t *)map, bytes / 4096);
        }
        if (s->ftl_precopy) {
            cxl_ftl_put(f, s, ftl);
        } else {
            qemu_put_buffer(f, ftl->data, ftl->len);
        }
    }
    return true;
}

static bool cxl_media_load(QEMUFile *f, void *pv, size_t size,
                           const VMStateField *field, Error **errp)
{
    FemuCxlMedia *s = pv;
    SsdPersistKey key = { .aging = true };
    uint64_t bytes = s->backend.size;
    uint64_t pages = bytes / 4096;
    uint64_t label_size;
    uint8_t *labels = cxl_live_labels(s, &label_size);
    CxlImageHeader h, expected;
    uint64_t len;
    uint32_t ways, count, share = 32768;
    uint64_t cold_hits = 0;
    uint64_t qos_ns[2], qos_bytes[2], backlog[2];
    FemuCxlReadStream stream = { 0 };
    FemuCxlCache cache;

    if (!s->migration_ram || qemu_get_buffer(f, (uint8_t *)&h, sizeof(h)) !=
        sizeof(h)) {
        error_setg(errp, "CXL migration disabled or missing header");
        return false;
    }
    len = le64_to_cpu(h.ftl_len);
    expected = cxl_header(s, bytes, len);
    if (memcmp(&h, &expected, sizeof(h)) || len > G_MAXUINT ||
        (s->ftl ? (!len || len > ssd_persist_max_len(s->ns.ssd)) : len) ||
        qemu_get_be64(f) != label_size ||
        qemu_get_be32(f) != cxl_live_flags(s) ||
        qemu_get_be32(f) != s->cache.policy) {
        error_setg(errp, "CXL migration configuration mismatch");
        return false;
    }
    ways = qemu_get_be32(f);
    if (s->cache.policy == FEMU_CXL_ADAPTIVE) {
        uint64_t split = qemu_get_be64(f);
        uint32_t cold_ns = qemu_get_be32(f);

        share = qemu_get_be32(f);
        if (split != s->cache.split || cold_ns != s->cold_hit_ns ||
            share > 65536) {
            error_setg(errp, "invalid adaptive cache configuration or demand");
            return false;
        }
        cold_hits = qemu_get_be64(f);
    }
    if (s->adaptive_prefetch) {
        stream.last_plus_one = qemu_get_be64(f);
        stream.step = qemu_get_be32(f);
        stream.depth = qemu_get_be32(f);
        if (stream.last_plus_one > pages || stream.step >= pages ||
            stream.depth > s->prefetch_degree ||
            (stream.depth && !stream.step) ||
            (stream.step && stream.step >= stream.last_plus_one)) {
            error_setg(errp, "invalid CXL read stream");
            return false;
        }
    }
    if (s->media_mbps) {
        if (qemu_get_be32(f) != s->media_mbps ||
            qemu_get_be32(f) != s->media_nvme_pct) {
            error_setg(errp, "CXL media bandwidth configuration mismatch");
            return false;
        }
        for (int i = 0; i < 2; i++) {
            qos_ns[i] = qemu_get_be64(f);
            qos_bytes[i] = qemu_get_be64(f);
            backlog[i] = qemu_get_be64(f);
            if (backlog[i] > INT64_MAX / 2) {
                error_setg(errp, "invalid CXL media backlog");
                return false;
            }
        }
    }
    count = qemu_get_be32(f);
    if (!ways || ways > pages || s->cache_pages % ways ||
        count > 2 * s->cache_pages || s->prefetch_degree > pages ||
        s->prefetch_stride > pages || qemu_file_get_error(f)) {
        error_setg(errp, "invalid CXL cache configuration");
        return false;
    }
    femu_cxl_cache_init(&cache, s->cache_pages, ways, s->cache.policy);
    cache.split = s->cache.split;
    cache.upper_share = share;
    cache.cold_hits = cold_hits;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t word = qemu_get_be64(f);

        if (qemu_file_get_error(f) ||
            !femu_cxl_cache_restore(&cache, pages, word)) {
            error_setg(errp, "invalid CXL cache record %u", i);
            goto fail;
        }
    }
    if (label_size && qemu_get_buffer(f, labels, label_size) != label_size) {
        error_setg(errp, "short CXL label section");
        goto fail;
    }
    if (s->ftl) {
        g_autofree unsigned long *map = NULL;
        g_autofree uint8_t *buf = g_try_malloc(len);

        if (!s->migration_map) {
            map = g_try_malloc(pages);
            if (!map || qemu_get_buffer(f, (uint8_t *)map, pages) != pages) {
                error_setg(errp, "cannot read CXL written sectors");
                goto fail;
            }
        }
        if (!buf || (s->ftl_precopy ? !cxl_ftl_get(f, s, buf, len) :
                     qemu_get_buffer(f, buf, len) != len)) {
            error_setg(errp, "cannot read CXL FTL state");
            goto fail;
        }
        QEMU_LOCK_GUARD(&s->lock);
        if (!ssd_persist_load(s->ns.ssd, buf, len, &key, true, errp)) {
            goto fail;
        }
        if (map) {
            bitmap_from_le(s->unlinked_written, map, bytes >> BDRV_SECTOR_BITS);
        }
        if (s->media_mbps) {
            uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);

            for (int i = 0; i < 2; i++) {
                s->media_ready[i] = now + backlog[i];
                qatomic_set(&s->qos_ns[i], qos_ns[i]);
                qatomic_set(&s->qos_bytes[i], qos_bytes[i]);
            }
        }
        s->ftl_gc_stalls = s->gc_stalls;
        s->ftl_gc_stall_ns = s->gc_stall_ns;
        s->ftl_gc_stall_max_ns = s->gc_stall_max_ns;
    }
    femu_cxl_cache_destroy(&s->cache);
    s->cache = cache;
    s->stream = stream;
    s->cache_ways = ways;
    s->cache_entries = g_hash_table_size(cache.entries);
    return true;
fail:
    femu_cxl_cache_destroy(&cache);
    return false;
}

static const VMStateInfo cxl_media_info = {
    .name = "femu-cxl-media",
    .save = cxl_media_save,
    .load = cxl_media_load,
};

/* Records already contain CXL wire bytes, including timestamp and handle. */
static bool cxl_events_save(QEMUFile *f, void *pv, size_t size,
                            const VMStateField *field, JSONWriter *vmdesc,
                            Error **errp)
{
    CXLEventLog *log = container_of(pv, CXLEventLog, events);
    CXLEvent *e;

    QSIMPLEQ_FOREACH(e, &log->events, node) {
        qemu_put_byte(f, 1);
        qemu_put_buffer(f, (uint8_t *)&e->data, sizeof(e->data));
    }
    qemu_put_byte(f, 0);
    return true;
}

static bool cxl_events_load(QEMUFile *f, void *pv, size_t size,
                            const VMStateField *field, Error **errp)
{
    CXLEventLog *log = container_of(pv, CXLEventLog, events);
    CXLEvent *e;
    int count = 0;
    int tag;

    while ((e = QSIMPLEQ_FIRST(&log->events))) {
        QSIMPLEQ_REMOVE_HEAD(&log->events, node);
        g_free(e);
    }
    while ((tag = qemu_get_byte(f))) {
        /* Match the CXL event model's eight-record limit. */
        if (tag != 1 || ++count > 8) {
            error_setg(errp, "invalid CXL event log");
            return false;
        }
        e = g_new0(CXLEvent, 1);
        if (qemu_get_buffer(f, (uint8_t *)&e->data, sizeof(e->data)) !=
            sizeof(e->data)) {
            g_free(e);
            error_setg(errp, "short CXL event record");
            return false;
        }
        QSIMPLEQ_INSERT_TAIL(&log->events, e, node);
    }
    return true;
}

static const VMStateInfo cxl_events_info = {
    .name = "femu-cxl-events",
    .load = cxl_events_load,
    .save = cxl_events_save,
};

static const VMStateDescription cxl_event_state = {
    .name = "femu-cxl-event",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT16(next_handle, CXLEventLog),
        VMSTATE_UINT16(overflow_err_count, CXLEventLog),
        VMSTATE_UINT64(first_overflow_timestamp, CXLEventLog),
        VMSTATE_UINT64(last_overflow_timestamp, CXLEventLog),
        VMSTATE_BOOL(irq_enabled, CXLEventLog),
        VMSTATE_INT32_EQUAL(irq_vec, CXLEventLog),
        VMSTATE_SINGLE(events, CXLEventLog, 1, cxl_events_info,
                       typeof_field(CXLEventLog, events)),
        VMSTATE_END_OF_LIST()
    }
};

/* These packed attributes are the byte strings returned by the mailbox. */
#define CXL_FEATURE_BYTES(member) \
    VMSTATE_BUFFER_UNSAFE(member, CXLType3Dev, 1, \
                          sizeof_field(CXLType3Dev, member))

static const VMStateDescription cxl_type3_state = {
    .name = "femu-cxl-type3",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_PCI_DEVICE(parent_obj, CXLType3Dev),
        VMSTATE_MSIX(parent_obj, CXLType3Dev),
        VMSTATE_STRUCT(parent_obj.exp.aer_log, CXLType3Dev, 1,
                       vmstate_pcie_aer_log, PCIEAERLog),
        VMSTATE_UINT64_EQUAL(sn, CXLType3Dev),
        VMSTATE_BOOL(scan_media_hasrun, CXLType3Dev),
        CXL_FEATURE_BYTES(alert_config),
        CXL_FEATURE_BYTES(soft_ppr_attrs),
        CXL_FEATURE_BYTES(hard_ppr_attrs),
        CXL_FEATURE_BYTES(patrol_scrub_attrs),
        CXL_FEATURE_BYTES(ecs_attrs),
        CXL_FEATURE_BYTES(cacheline_sparing_attrs),
        CXL_FEATURE_BYTES(row_sparing_attrs),
        CXL_FEATURE_BYTES(bank_sparing_attrs),
        CXL_FEATURE_BYTES(rank_sparing_attrs),
        VMSTATE_UINT32_ARRAY(cxl_cstate.crb.cache_mem_registers, CXLType3Dev,
                             CXL2_COMPONENT_CM_REGION_SIZE / 4),
        VMSTATE_BUFFER(cxl_dstate.dev_reg_state, CXLType3Dev),
        VMSTATE_BUFFER(cxl_dstate.mbox_reg_state, CXLType3Dev),
        VMSTATE_UINT64(cxl_dstate.event_status, CXLType3Dev),
        VMSTATE_UINT64(cxl_dstate.memdev_status, CXLType3Dev),
        VMSTATE_BOOL(cxl_dstate.timestamp.set, CXLType3Dev),
        VMSTATE_UINT64(cxl_dstate.timestamp.last_set, CXLType3Dev),
        VMSTATE_UINT64(cxl_dstate.timestamp.host_set, CXLType3Dev),
        VMSTATE_STRUCT_ARRAY(cxl_dstate.event_logs, CXLType3Dev,
                             CXL_EVENT_TYPE_MAX, 1, cxl_event_state,
                             CXLEventLog),
        VMSTATE_BOOL(doe_cdat.ctrl.intr, CXLType3Dev),
        VMSTATE_BOOL(doe_cdat.status.intr, CXLType3Dev),
        VMSTATE_BOOL(doe_cdat.status.error, CXLType3Dev),
        VMSTATE_UINT16(cci.bg.opcode, CXLType3Dev),
        VMSTATE_UINT16(cci.bg.complete_pct, CXLType3Dev),
        VMSTATE_UINT16(cci.bg.ret_code, CXLType3Dev),
        VMSTATE_BOOL(cci.bg.aborted, CXLType3Dev),
        VMSTATE_UINT8(cci.fw.active_slot, CXLType3Dev),
        VMSTATE_UINT8(cci.fw.staged_slot, CXLType3Dev),
        VMSTATE_BOOL_ARRAY(cci.fw.slot, CXLType3Dev, 4),
        VMSTATE_END_OF_LIST()
    }
};

#undef CXL_FEATURE_BYTES

static const VMStateDescription cxl_vmstate = {
    .name = TYPE_FEMU_CXL_SSD,
    .version_id = 2,
    .minimum_version_id = 2,
    .pre_save_errp = cxl_migration_ready,
    .fields = (const VMStateField[]) {
        VMSTATE_STRUCT(parent_obj, FemuCxlSsd, 1, cxl_type3_state, CXLType3Dev),
        VMSTATE_UINT32_EQUAL(media.cache_pages, FemuCxlSsd),
        VMSTATE_UINT32(media.prefetch_degree, FemuCxlSsd),
        VMSTATE_UINT32(media.prefetch_stride, FemuCxlSsd),
        VMSTATE_UINT64(media.read_hits, FemuCxlSsd),
        VMSTATE_UINT64(media.read_misses, FemuCxlSsd),
        VMSTATE_UINT64(media.write_hits, FemuCxlSsd),
        VMSTATE_UINT64(media.write_misses, FemuCxlSsd),
        VMSTATE_UINT64(media.prefetch_inserts, FemuCxlSsd),
        VMSTATE_UINT64(media.media_reads, FemuCxlSsd),
        VMSTATE_UINT64(media.media_writes, FemuCxlSsd),
        VMSTATE_UINT64(media.media_full, FemuCxlSsd),
        VMSTATE_UINT64(media.media_ns, FemuCxlSsd),
        VMSTATE_UINT64(media.gc_stalls, FemuCxlSsd),
        VMSTATE_UINT64(media.gc_stall_ns, FemuCxlSsd),
        VMSTATE_UINT64(media.gc_stall_max_ns, FemuCxlSsd),
        VMSTATE_UINT64(media.dma_accesses, FemuCxlSsd),
        VMSTATE_UINT64(media.dma_media_ops, FemuCxlSsd),
        VMSTATE_UINT64(media.dma_media_ns, FemuCxlSsd),
        VMSTATE_UINT64(media.control_command, FemuCxlSsd),
        VMSTATE_UINT64(media.control_argument, FemuCxlSsd),
        VMSTATE_UINT64(media.control_status, FemuCxlSsd),
        VMSTATE_UINT64_ARRAY(media.snapshot, FemuCxlSsd, 8),
        VMSTATE_SINGLE(media, FemuCxlSsd, 1, cxl_media_info, FemuCxlMedia),
        VMSTATE_UINT64(media.cache.hits, FemuCxlSsd),
        VMSTATE_UINT64(media.cache.misses, FemuCxlSsd),
        VMSTATE_UINT64(media.cache.inserts, FemuCxlSsd),
        VMSTATE_UINT64(media.cache.evictions, FemuCxlSsd),
        VMSTATE_END_OF_LIST()
    }
};

static void cxl_class_init(ObjectClass *oc, const void *data)
{
    CXLType3Class *cvc = CXL_TYPE3_CLASS(oc);
    PCIDeviceClass *pc = PCI_DEVICE_CLASS(oc);
    DeviceClass *dc = DEVICE_CLASS(oc);
    ResettableClass *rc = RESETTABLE_CLASS(oc);

    parent_lsa_size = cvc->get_lsa_size;
    parent_get_lsa = cvc->get_lsa;
    parent_set_lsa = cvc->set_lsa;
    cvc->get_lsa_size = cxl_lsa_size;
    cvc->get_lsa = cxl_get_lsa;
    cvc->set_lsa = cxl_set_lsa;
    parent_realize = pc->realize;
    parent_exit = pc->exit;
    pc->realize = cxl_realize;
    pc->exit = cxl_exit;
    dc->desc = "FEMU CXL SSD";
    dc->vmsd = &cxl_vmstate;
    device_class_set_props(dc, cxl_props);
    femu_cxl_describe_props(oc);
    parent_config_write = pc->config_write;
    pc->config_write = adapter_config_write;
    resettable_class_set_parent_phases(rc, NULL, adapter_reset_hold, NULL,
                                      &parent_reset);
}

static void cxl_finalize(Object *obj)
{
    g_queue_clear_full(&FEMU_CXL_SSD(obj)->lsa_queue, g_free);
    g_clear_pointer(&FEMU_CXL_SSD(obj)->media.log_warned,
                    g_hash_table_destroy);
    g_hash_table_destroy(FEMU_CXL_SSD(obj)->media.pages);
    g_clear_pointer(&FEMU_CXL_SSD(obj)->media.protect, g_hash_table_destroy);
    g_clear_pointer(&FEMU_CXL_SSD(obj)->media.overflow, g_hash_table_destroy);
    qemu_cond_destroy(&FEMU_CXL_SSD(obj)->media.idle);
    femu_cxl_cca_finalize(&FEMU_CXL_SSD(obj)->media.cca);
}

static const TypeInfo cxl_info = {
    .name = TYPE_FEMU_CXL_SSD,
    .parent = TYPE_CXL_TYPE3,
    .instance_size = sizeof(FemuCxlSsd),
    .instance_init = cxl_init,
    .instance_finalize = cxl_finalize,
    .class_init = cxl_class_init,
};

/* Lend the medium to a bbssd controller; see "NVMe front end" in cxlssd.md. */
static bool cxl_nvme_prepare(FemuCtrl *n, Error **errp)
{
    FemuCxlSsd *dev = FEMU_CXL_SSD(n->cxl_dev);
    FemuCxlMedia *s = &dev->media;
    uint64_t mib = s->backend.size / MiB;
    const char *id = DEVICE(n)->id ? DEVICE(n)->id : "femu";
    FEMU_CXL_LOCK_GUARD();

    if (!DEVICE(dev)->realized || !s->started || s->closing) {
        error_setg(errp, "cxl_ssd must name a realized femu-cxl-ssd");
        return false;
    }
    if (!s->ftl) {
        error_setg(errp, "cxl_ssd requires the femu-cxl-ssd to have ftl=on");
        return false;
    }
    if (s->nvme) {
        error_setg(errp, "the femu-cxl-ssd already serves an NVMe controller");
        return false;
    }
    /* 1024 is devsz_mb's default; the medium decides the size. */
    if (n->memsz != 1024 && n->memsz != mib) {
        error_setg(errp, "devsz_mb must be unset or %" PRIu64 ", the size "
                   "of the femu-cxl-ssd", mib);
        return false;
    }
    n->memsz = mib;
    n->mbe = &s->backend;
    n->cxl_ssd = s->ns.ssd;
    s->nvme = n;
    error_setg(&s->nvme_blocker, "femu-cxl-ssd is in use by NVMe "
               "controller %s", id);
    qdev_add_unplug_blocker(DEVICE(dev), s->nvme_blocker);
    if (!s->nvme_bh) {
        s->nvme_bh = qemu_bh_new(femu_cxl_nvme_bh, s);
    }
    return true;
}

/*
 * Transfer the written ranges while the pollers are stopped and the CXL
 * lock excludes stores. A larger destination LBA is written if any of its
 * sectors was written. A smaller destination inherits the whole source LBA.
 */
static void cxl_written_copy(unsigned long *dst, unsigned dst_shift,
                             const unsigned long *src, unsigned src_shift,
                             uint64_t bytes)
{
    uint64_t count = bytes >> src_shift;
    uint64_t first, end;

    if (src_shift == dst_shift) {
        bitmap_copy(dst, src, count);
        return;
    }
    bitmap_zero(dst, bytes >> dst_shift);
    for (first = find_first_bit(src, count); first < count;
         first = find_next_bit(src, count, end)) {
        uint64_t start = (first << src_shift) >> dst_shift;
        uint64_t last;

        end = find_next_zero_bit(src, count, first);
        last = ((end << src_shift) - 1) >> dst_shift;
        bitmap_set(dst, start, last - start + 1);
    }
}

static void cxl_nvme_attach(FemuCtrl *n, NvmeNamespace *ns)
{
    FemuCxlMedia *s = &FEMU_CXL_SSD(n->cxl_dev)->media;
    FEMU_CXL_LOCK_GUARD();

    s->nvme_ns = ns;
    n->cxl_done = &s->nvme_done;
    n->cxl_media = s;
    cxl_written_copy(ns->util, ns->lbaf.lbads, s->unlinked_written,
                     BDRV_SECTOR_BITS, ns->ns_blks << ns->lbaf.lbads);
    s->nvme_link_blocks = bitmap_count_one(ns->util, ns->ns_blks);
}

/* The controller's threads are stopped; it may never have attached. */
static void cxl_nvme_detach(FemuCtrl *n)
{
    FemuCxlSsd *dev = FEMU_CXL_SSD(n->cxl_dev);
    FemuCxlMedia *s = &dev->media;
    FEMU_CXL_LOCK_GUARD();

    if (s->nvme != n) {
        return;
    }
    if (s->nvme_ns && !s->closing) {
        NvmeNamespace *ns = s->nvme_ns;

        cxl_written_copy(s->unlinked_written, BDRV_SECTOR_BITS, ns->util,
                         ns->lbaf.lbads, ns->ns_blks << ns->lbaf.lbads);
    }
    if (s->nvme_owns_ftl) {
        /* The device went away first and left its FTL to this controller. */
        n->ssd = NULL;
        n->namespaces[0].ssd = NULL;
        femu_cxl_free_ftl(s);
        s->nvme_owns_ftl = false;
    }
    /* Unplug left the backend mapped for this controller; release it. */
    if (s->closing) {
        host_memory_backend_set_mapped(dev->parent_obj.hostvmem, false);
    }
    qdev_del_unplug_blocker(DEVICE(dev), s->nvme_blocker);
    g_clear_pointer(&s->nvme_blocker, error_free);
    s->nvme = NULL;
    s->nvme_ns = NULL;
    n->cxl_media = NULL;
    n->cxl_done = NULL;
    n->cxl_ssd = NULL;
}

static const FemuCxlNvmeOps cxl_nvme_ops = {
    .prepare = cxl_nvme_prepare,
    .attach = cxl_nvme_attach,
    .detach = cxl_nvme_detach,
    .ftl = femu_cxl_nvme_ftl,
    .flip = femu_cxl_nvme_flip,
};

static void cxl_register_types(void)
{
    type_register_static(&cxl_info);
    femu_cxl_nvme_ops = &cxl_nvme_ops;
}

type_init(cxl_register_types);
