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
