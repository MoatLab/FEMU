/* SPDX-License-Identifier: GPL-2.0-or-later */
/* BAR reads and doorbell dispatch */
#include "qemu/osdep.h"
#include "nvme.h"
#include "femu-internal.h"

static uint64_t nvme_mmio_read(void *opaque, hwaddr addr, unsigned size)
{
    FemuCtrl *n = (FemuCtrl *)opaque;
    uint8_t *ptr = (uint8_t *)&n->bar;
    uint64_t val = 0;

    /*
     * The core widens a one-byte access to this region's two-byte minimum, so
     * a read of the last register byte asks for one byte past the block. Copy
     * only the bytes that exist; the caller keeps just the one it asked for.
     */
    if (addr < sizeof(n->bar)) {
        memcpy(&val, ptr + addr, MIN(size, sizeof(n->bar) - addr));
    } else if (addr >= NVME_REG_CRTO && addr < NVME_REG_CRTO + 4 &&
               NVME_CAP_CRMS(n->bar.cap)) {
        /* CRWMT, in CAP.TO's 500 ms units; CRIMT is 0, as CRIMS is clear */
        uint32_t crto = NVME_CAP_TO(n->bar.cap);

        memcpy(&val, (uint8_t *)&crto + (addr - NVME_REG_CRTO),
               MIN(size, NVME_REG_CRTO + 4 - addr));
    }

    return val;
}

/*
 * A write to a doorbell that does not exist, or of a value past the end of the
 * queue, is reported as an Error event (Base 2.3, Figure 152). It used to be
 * dropped without a word.
 */
static void nvme_bad_doorbell(FemuCtrl *n, uint8_t info)
{
    if (n->bar.csts & NVME_CSTS_READY) {
        nvme_enqueue_event(n, NVME_AER_TYPE_ERROR, info, NVME_LOG_ERROR_INFO);
    }
}

/*
 * The admin queue is driven through its doorbell registers even with a shadow
 * doorbell buffer, so keep its EventIdx at the value just written: a host
 * following Annex B.5 then always rings the register.
 */
static void nvme_publish_admin_eventidx(uint64_t hva, uint32_t val)
{
    if (hva) {
        stl_le_p((void *)hva, val);
    }
}

static void nvme_process_db_admin(FemuCtrl *n, hwaddr addr, int val)
{
    uint32_t qid;
    uint16_t new_val = val & 0xffff;
    NvmeSQueue *sq;

    if (((addr - 0x1000) >> (2 + n->db_stride)) & 1) {
        NvmeCQueue *cq;

        qid = ((addr - (0x1000 + (1 << (2 + n->db_stride)))) >> (3 +
                                                                 n->db_stride));
        if (nvme_check_cqid(n, qid)) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_SQ);
            return;
        }

        cq = n->cq[qid];
        if (new_val >= cq->size) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_DB);
            return;
        }

        cq->head = new_val;
        /* before CSTS.RDY a doorbell only keeps its value */
        if (n->starting) {
            return;
        }

        if (cq->tail != cq->head) {
            nvme_isr_notify_admin(cq);
        }
        nvme_irq_update(n);

        nvme_publish_admin_eventidx(cq->eventidx_addr_hva, cq->head);

        /* the host made room: resume what waited for it */
        if (n->sq[0]) {
            nvme_process_sq_admin(n->sq[0]);
        }
        nvme_process_aers(n);
    } else {
        qid = (addr - 0x1000) >> (3 + n->db_stride);
        if (nvme_check_sqid(n, qid)) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_SQ);
            return;
        }
        sq = n->sq[qid];
        if (new_val >= sq->size) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_DB);
            return;
        }

        sq->tail = new_val;
        nvme_process_sq_admin(sq);
        nvme_publish_admin_eventidx(sq->eventidx_addr_hva, sq->tail);
    }
}

static void nvme_process_db_io(FemuCtrl *n, hwaddr addr, int val)
{
    uint32_t qid;
    uint16_t new_val = val & 0xffff;
    NvmeSQueue *sq;

    if (addr & ((1 << (2 + n->db_stride)) - 1)) {
        return;
    }

    if (((addr - 0x1000) >> (2 + n->db_stride)) & 1) {
        NvmeCQueue *cq;

        qid = ((addr - (0x1000 + (1 << (2 + n->db_stride)))) >> (3 +
                                                                 n->db_stride));
        if (nvme_check_cqid(n, qid)) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_SQ);
            return;
        }

        cq = n->cq[qid];
        /*
         * A queue with a shadow doorbell is driven from the shadow instead.
         * The host still rings the register when EventIdx asks it to, and on
         * the pin that is the moment to drop the level: left asserted after
         * the host has caught up, the line storms and the host disables it.
         */
        if (cq->db_addr) {
            nvme_irq_update(n);
            nvme_wake_all_pollers(n, false);
            return;
        }
        if (new_val >= cq->size) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_DB);
            return;
        }

        qatomic_set(&cq->head, new_val);

        if (qatomic_read(&cq->tail) != new_val) {
            nvme_cq_notify_now(n, cq);
        }
        nvme_irq_update(n);
        nvme_wake_all_pollers(n, false);
    } else {
        qid = (addr - 0x1000) >> (3 + n->db_stride);
        if (nvme_check_sqid(n, qid)) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_SQ);
            return;
        }
        sq = n->sq[qid];
        if (sq->db_addr) {
            nvme_wake_poller_for_sq(n, qid);
            return;
        }
        if (new_val >= sq->size) {
            nvme_bad_doorbell(n, NVME_AER_INFO_ERR_INVALID_DB);
            return;
        }

        qatomic_set(&sq->tail, new_val);
        nvme_wake_poller_for_sq(n, qid);
    }
}

static void nvme_mmio_write(void *opaque, hwaddr addr, uint64_t data, unsigned size)
{
    FemuCtrl *n = (FemuCtrl *)opaque;
    if (addr < sizeof(n->bar)) {
        nvme_write_bar(n, addr, data, size);
    } else if (addr >= 0x1000 && addr < 0x1000 + 2 * (4 << n->db_stride)) {
        nvme_process_db_admin(n, addr, data);
    } else {
        nvme_process_db_io(n, addr, data);
    }
}

const MemoryRegionOps femu_mmio_ops = {
    .read = nvme_mmio_read,
    .write = nvme_mmio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .impl = {
        .min_access_size = 2,
        .max_access_size = 8,
    },
};

/*
 * New buffers need current queue positions before pollers see pointers.
 * Restore and later queue creation preserve the host's existing entries.
 * A guest address alone during VMState load is not a usable mapping.
 */
void nvme_bind_sq_dbbuf(FemuCtrl *n, NvmeSQueue *sq, bool seed)
{
    uint64_t off;
    uint64_t db, ei;

    if (!sq->sqid || !n->dbbuf_map_len) {
        return;
    }
    off = (2ULL * sq->sqid) << (2 + n->db_stride);
    db = n->dbs_addr_hva + off;
    ei = n->eis_addr_hva + off;
    if (seed) {
        stl_le_p((void *)db, sq->tail);
        stl_le_p((void *)ei, sq->tail);
    }
    qatomic_set(&sq->last_eventidx, UINT32_MAX);
    qatomic_store_release(&sq->eventidx_addr, n->eis_addr + off);
    qatomic_store_release(&sq->eventidx_addr_hva, ei);
    sq->db_addr = n->dbs_addr + off;
    qatomic_store_release(&sq->db_addr_hva, db);
}

void nvme_bind_cq_dbbuf(FemuCtrl *n, NvmeCQueue *cq, bool seed)
{
    uint64_t off;
    uint64_t db, ei;

    if (!cq->cqid || !n->dbbuf_map_len) {
        return;
    }
    off = (2ULL * cq->cqid + 1) << (2 + n->db_stride);
    db = n->dbs_addr_hva + off;
    ei = n->eis_addr_hva + off;
    if (seed) {
        stl_le_p((void *)db, cq->head);
        stl_le_p((void *)ei, cq->head);
    }
    qatomic_set(&cq->last_eventidx, UINT32_MAX);
    qatomic_store_release(&cq->eventidx_addr, n->eis_addr + off);
    qatomic_store_release(&cq->eventidx_addr_hva, ei);
    cq->db_addr = n->dbs_addr + off;
    qatomic_store_release(&cq->db_addr_hva, db);
}

bool nvme_map_dbbuf(FemuCtrl *n, uint64_t dbs_addr, uint64_t eis_addr,
                    bool seed)
{
    uint8_t stride = n->db_stride;
    uint64_t dbbuf_entry_sz;
    AddressSpace *as = pci_get_address_space(&n->parent_obj);
    void *dbs_hva, *eis_hva;
    dma_addr_t dbs_tlen = n->page_size, eis_tlen = n->page_size;

    /* Addresses should not be NULL and should be page aligned. */
    if (dbs_addr == 0 || dbs_addr & (n->page_size - 1) || eis_addr == 0 ||
            eis_addr & (n->page_size - 1)) {
        return false;
    }
    if (n->dbbuf_map_len || !n->sq[0] || !n->cq[0]) {
        return false;
    }
    /*
     * Each buffer is one memory page and holds two entries per queue plus the
     * admin pair, with a 4-byte entry at the final slot, so a controller with
     * more queues or a wider stride than fits cannot use them.
     */
    if (stride >= 62 || n->page_size < sizeof(uint32_t)) {
        return false;
    }
    dbbuf_entry_sz = 1ULL << (2 + stride);
    if (2ULL * n->nr_io_queues + 1 >
        (n->page_size - sizeof(uint32_t)) / dbbuf_entry_sz) {
        return false;
    }

    dbs_hva = dma_memory_map(as, dbs_addr, &dbs_tlen, DMA_DIRECTION_FROM_DEVICE,
                             MEMTXATTRS_UNSPECIFIED);
    eis_hva = dma_memory_map(as, eis_addr, &eis_tlen, DMA_DIRECTION_FROM_DEVICE,
                             MEMTXATTRS_UNSPECIFIED);
    /*
     * The host may name an address that cannot be mapped, or one backed by
     * something that does not hand out a whole page. Refuse the command in
     * that case: the pollers dereference these pointers on every sweep, so
     * accepting a short or absent mapping is a wild write from a guest
     * command. Nothing is recorded until both succeed, so the host can retry.
     */
    if (!dbs_hva || !eis_hva || dbs_tlen < n->page_size ||
        eis_tlen < n->page_size) {
        if (dbs_hva) {
            dma_memory_unmap(as, dbs_hva, dbs_tlen,
                             DMA_DIRECTION_FROM_DEVICE, 0);
        }
        if (eis_hva) {
            dma_memory_unmap(as, eis_hva, eis_tlen,
                             DMA_DIRECTION_FROM_DEVICE, 0);
        }
        return false;
    }

    n->dbs_addr = dbs_addr;
    n->eis_addr = eis_addr;
    n->dbs_addr_hva = (uint64_t)dbs_hva;
    n->eis_addr_hva = (uint64_t)eis_hva;
    n->dbbuf_map_len = n->page_size;

    /* Admin doorbells stay on MMIO. Only EventIdx uses the buffer. */
    n->sq[0]->eventidx_addr_hva = n->eis_addr_hva;
    n->cq[0]->eventidx_addr_hva = n->eis_addr_hva + dbbuf_entry_sz;
    if (seed) {
        stl_le_p((void *)n->sq[0]->eventidx_addr_hva, n->sq[0]->tail);
        stl_le_p((void *)n->cq[0]->eventidx_addr_hva, n->cq[0]->head);
    }
    for (uint32_t i = 1; i <= n->nr_io_queues; i++) {
        if (n->sq[i]) {
            nvme_bind_sq_dbbuf(n, n->sq[i], seed);
        }
        if (n->cq[i]) {
            nvme_bind_cq_dbbuf(n, n->cq[i], seed);
        }
    }
    return true;
}

/* Call after queue teardown, with pollers stopped. */
void nvme_unmap_dbbuf(FemuCtrl *n)
{
    if (n->dbs_addr_hva) {
        AddressSpace *as = pci_get_address_space(&n->parent_obj);

        dma_memory_unmap(as, (void *)n->dbs_addr_hva, n->dbbuf_map_len,
                         DMA_DIRECTION_FROM_DEVICE, 0);
        dma_memory_unmap(as, (void *)n->eis_addr_hva, n->dbbuf_map_len,
                         DMA_DIRECTION_FROM_DEVICE, 0);
    }
    n->dbs_addr = 0;
    n->dbs_addr_hva = 0;
    n->eis_addr = 0;
    n->eis_addr_hva = 0;
    n->dbbuf_map_len = 0;
}
