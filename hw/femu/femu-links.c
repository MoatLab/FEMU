/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Shared host fabric and NAND channel lifetime */
#include "qemu/osdep.h"
#include "nvme.h"
#include "bbssd/ftl.h"
#include "qapi/error.h"
#include "femu-internal.h"

/* BQL protects membership. Pollers only touch the two link timelines. */
static QLIST_HEAD(, FemuFabric) femu_fabrics =
    QLIST_HEAD_INITIALIZER(femu_fabrics);

bool femu_fabric_join(FemuCtrl *n, Error **errp)
{
    FemuFabric *f;
    uint32_t rate = n->pcie_fabric_mbps ?: n->pcie_bandwidth_mbps;

    if (n->fabric_mtu_bytes && n->fabric_mtu_bytes < 64) {
        error_setg(errp, "fabric_mtu_bytes must be 0 (off) or at least 64");
        return false;
    }
    if (n->fabric_hdr_bytes && !n->fabric_mtu_bytes) {
        error_setg(errp, "fabric_hdr_bytes needs a nonzero fabric_mtu_bytes");
        return false;
    }
    if (n->fabric_hdr_bytes > 256) {
        error_setg(errp, "fabric_hdr_bytes must be at most 256");
        return false;
    }
    if (n->fabric_cmd_framing &&
        !n->pcie_bandwidth_mbps && !n->pcie_prop_delay_ns) {
        error_setg(errp, "fabric_cmd_framing needs pcie_bandwidth_mbps or "
                   "pcie_prop_delay_ns");
        return false;
    }
    if (n->fabric_dpu_cores > 64) {
        error_setg(errp, "fabric_dpu_cores must be 0 (off) to 64");
        return false;
    }
    if (n->fabric_dpu_page_ns && !n->fabric_dpu_cores) {
        error_setg(errp, "fabric_dpu_page_ns needs a nonzero "
                   "fabric_dpu_cores");
        return false;
    }
    if (!n->pcie_fabric && n->pcie_fabric_mbps) {
        error_setg(errp, "pcie_fabric_mbps needs a nonzero pcie_fabric");
        return false;
    }
    if (!n->pcie_fabric && n->fabric_dpu_cores) {
        error_setg(errp, "fabric_dpu_cores needs a nonzero pcie_fabric");
        return false;
    }
    if (!n->pcie_fabric) {
        return true;
    }
    if (!n->pcie_bandwidth_mbps || n->replay_clock || n->csd_params.pause) {
        error_setg(errp, "pcie_fabric needs pcie_bandwidth_mbps and a "
                   "real-time clock");
        return false;
    }
    QLIST_FOREACH(f, &femu_fabrics, entry) {
        if (f->id == n->pcie_fabric) {
            if (f->mbps != rate) {
                error_setg(errp, "pcie_fabric %u already runs at %u MB/s",
                           f->id, f->mbps);
                return false;
            }
            if (f->mtu_bytes != n->fabric_mtu_bytes ||
                f->hdr_bytes != n->fabric_hdr_bytes ||
                f->dpu_cores != n->fabric_dpu_cores ||
                f->dpu_page_ns != n->fabric_dpu_page_ns) {
                error_setg(errp, "pcie_fabric %u framing or DPU settings do "
                           "not match existing attached controllers", f->id);
                return false;
            }
            f->users++;
            n->fabric = f;
            return true;
        }
    }
    f = g_new0(FemuFabric, 1);
    f->id = n->pcie_fabric;
    f->mbps = rate;
    f->mtu_bytes = n->fabric_mtu_bytes;
    f->hdr_bytes = n->fabric_hdr_bytes;
    f->dpu_cores = n->fabric_dpu_cores;
    f->dpu_page_ns = n->fabric_dpu_page_ns;
    if (f->dpu_cores) {
        f->dpu_avail = g_new0(uint64_t, f->dpu_cores);
    }
    f->users = 1;
    qemu_spin_init(&f->lock);
    QLIST_INSERT_HEAD(&femu_fabrics, f, entry);
    n->fabric = f;
    return true;
}

void femu_fabric_leave(FemuCtrl *n)
{
    FemuFabric *f = n->fabric;

    if (f && !--f->users) {
        QLIST_REMOVE(f, entry);
        qemu_spin_destroy(&f->lock);
        g_free(f->dpu_avail);
        g_free(f);
    }
    n->fabric = NULL;
}

static uint64_t *femu_bus_available(void *opaque, uint32_t ch)
{
    FemuNandBus *bus = opaque;

    return &bus->ch[ch].available;
}

static void femu_bus_lock(void *opaque, uint32_t ch)
{
    FemuNandBus *bus = opaque;

    qemu_mutex_lock(&bus->ch[ch].lock);
}

static void femu_bus_unlock(void *opaque, uint32_t ch)
{
    FemuNandBus *bus = opaque;

    qemu_mutex_unlock(&bus->ch[ch].lock);
}

static void femu_bus_grow(void *opaque, uint64_t bytes)
{
    FemuNandBus *bus = opaque;

    femu_mem_charge(&bus->ctrl->mem, FEMU_MEM_MEDIA, bytes);
}

static const NandTimelineOps femu_bus_ops = {
    .ch_avail = femu_bus_available,
    .lock_channel = femu_bus_lock,
    .unlock_channel = femu_bus_unlock,
    .bus_grow = femu_bus_grow,
};

void femu_bus_free(FemuCtrl *n)
{
    if (n->nand_bus) {
        FemuNandBus *bus = n->nand_bus->cfg.timeline_opaque;
        uint32_t count = n->nand_bus->cfg.nchs;

        for (uint32_t i = 0; i < count; i++) {
            qemu_mutex_destroy(&bus->ch[i].lock);
        }
        femu_mem_release(&n->mem, FEMU_MEM_MEDIA,
                         sizeof(*bus) + count * sizeof(*bus->ch) +
                         nand_media_bytes(n->nand_bus));
        nand_media_destroy(n->nand_bus);
        n->nand_bus = NULL;
        qemu_vfree(bus);
    }
}

bool femu_bus_init(FemuCtrl *n, const uint8_t *modes, Error **errp)
{
    BbCtrlParams *p = &n->bb_params;
    NandMediaConfig cfg = { 0 };
    FemuNandBus *bus;
    unsigned users = 0;
    size_t size;

    if (!n->shared_nand_bus) {
        return true;
    }
    for (unsigned i = 0; i < n->num_namespaces; i++) {
        int channels;

        switch (modes[i]) {
        case FEMU_BBSSD_MODE:
        case FEMU_CSD_MODE:
        case FEMU_KVSSD_MODE:
            channels = p->nchs;
            if (!femu_onfi_on(n) && !p->pg_xfer_lat && !p->ch_xfer_lat &&
                !p->cmd_addr_lat && !p->status_lat) {
                error_setg(errp, "shared_nand_bus needs NAND bus timing "
                           "such as pg_xfer_lat");
                return false;
            }
            break;
        case FEMU_ZNSSD_MODE:
            channels = n->zns_params.zns_num_ch;
            if (!n->zns_params.zns_pg_xfer_lat &&
                !n->zns_params.zns_cmd_addr_lat &&
                !n->zns_params.zns_status_lat) {
                error_setg(errp, "shared_nand_bus needs ZNS bus timing "
                           "such as zns_pg_xfer_lat");
                return false;
            }
            break;
        default:
            continue;
        }
        if (channels <= 0 || channels > (1 << CH_BITS)) {
            error_setg(errp, "shared_nand_bus has invalid channel count");
            return false;
        }
        cfg.nchs = MAX(cfg.nchs, (uint32_t)channels);
        users++;
    }
    if (users < 2) {
        error_setg(errp, "shared_nand_bus needs two NAND namespaces");
        return false;
    }
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.policy.bus_res_unbounded = femu_onfi_on(n);
    cfg.policy.ca_separate = p->onfi_sca;
    cfg.timeline = &femu_bus_ops;
    size = sizeof(*bus) + cfg.nchs * sizeof(*bus->ch);
    if (!femu_mem_take(&n->budget, size + nand_media_cfg_bytes(&cfg),
                       "shared NAND channels")) {
        femu_mem_budget_error(&n->budget, errp);
        return false;
    }
    /* Independent channel timelines must not share a lock cache line. */
    bus = qemu_try_memalign(64, size);
    if (bus) {
        memset(bus, 0, size);
    }
    cfg.timeline_opaque = bus;
    if (!bus || nand_media_try_init(&bus->media, &cfg)) {
        qemu_vfree(bus);
        error_setg(errp, "cannot allocate shared NAND channels");
        return false;
    }
    bus->ctrl = n;
    for (uint32_t i = 0; i < cfg.nchs; i++) {
        qemu_mutex_init(&bus->ch[i].lock);
    }
    n->nand_bus = &bus->media;
    femu_mem_charge(&n->mem, FEMU_MEM_MEDIA,
                    size + nand_media_bytes(n->nand_bus));
    return true;
}
