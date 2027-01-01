#include "qemu/osdep.h"
#include "dma.h"
#include "system/memory_cached.h"

/*
 * Does this transfer land inside the controller memory buffer? The buffer is a
 * base address register, so it has no address until the host maps it, and an
 * unmapped region reports zero: without the mapped test every guest address
 * below the buffer's size was taken as an offset into it, so a queue or a list
 * the host had put in low memory was read and written from the wrong place and
 * the controller simply stopped answering.
 */
bool nvme_addr_is_cmb(FemuCtrl *n, uint64_t addr, uint64_t len)
{
    uint64_t base, size;

    if (!n->cmbsz || !memory_region_is_mapped(&n->ctrl_mem)) {
        return false;
    }

    base = n->ctrl_mem.addr;
    size = int128_get64(n->ctrl_mem.size);

    return addr >= base && addr - base < size && len <= size - (addr - base);
}

/*
 * Pollers and the FTL thread copy guest data without the BQL, and an access
 * served by a device's handlers takes it. A pause holds the BQL while it waits
 * for those threads, so neither side would progress. Only RAM the host can
 * reach directly qualifies: ROM refuses writes, and a ROM device or a RAM
 * device is served as I/O, so they are refused along with registers, as a
 * master abort would be.
 *
 * Each span is translated and checked once, before any is copied, and the
 * copy uses those translations. So a refused transfer changes nothing, and a
 * ROM the guest maps over the buffer in between is never dispatched to, as
 * a second lookup by pci_dma_rw() could do.
 */
static bool femu_dma_append(FemuDmaList *list, MemoryRegion *mr,
                            hwaddr xlat, hwaddr len)
{
    if (unlikely(list->nr == list->cap)) {
        FemuDmaSpan *more = g_try_new(FemuDmaSpan, list->cap * 2);

        if (!more) {
            return false;
        }
        memcpy(more, list->v, list->nr * sizeof(*more));
        if (list->heap) {
            g_free(list->v);
        }
        list->v = more;
        list->cap *= 2;
        list->heap = true;
    }
    list->v[list->nr++] = (FemuDmaSpan) { .mr = mr, .xlat = xlat, .len = len };
    return true;
}

/* Keep the same RCU read section through the last use of the spans. */
static MemTxResult femu_dma_collect(FemuCtrl *n, FlatView *fv, dma_addr_t addr,
                                    dma_addr_t len, bool to_host,
                                    FemuDmaList *list)
{
    if (len && addr > UINT64_MAX - (len - 1)) {
        return MEMTX_ACCESS_ERROR;
    }
    while (len) {
        hwaddr xlat;
        hwaddr l = len;
        MemoryRegion *mr = flatview_translate(fv, addr, &xlat, &l, to_host,
                                              FEMU_DMA_ATTRS);

        /* RAM only: a translation is clamped to its section only for RAM */
        if (!l || !memory_region_is_ram(mr) ||
            !memory_access_is_direct(mr, to_host, FEMU_DMA_ATTRS)) {
            return MEMTX_ACCESS_ERROR;
        }
        /*
         * x-fuzz: the generic fuzzer fills what the controller reads, as it
         * does for dma_memory_read(). No poller runs then, so this is the
         * fuzzer's own thread. Without --enable-fuzzing it does nothing.
         */
        if (unlikely(n->test_fuzz)) {
            if (!to_host) {
                fuzz_dma_read_cb(addr, l, mr);
            }
            femu_fuzz_touch(n, addr, l);
        }
        if (!femu_dma_append(list, mr, xlat, l)) {
            return MEMTX_ERROR;
        }
        addr += l;
        len -= l;
    }
    return MEMTX_OK;
}

static inline void femu_dma_store_span(const FemuDmaSpan *span, uint8_t *ram,
                                       const uint8_t *buf, uint8_t c)
{
    MemoryRegionCache dirty = {
        .ptr = ram, .xlat = span->xlat, .is_write = true, .mrs.mr = span->mr,
    };

    if (buf) {
        memcpy(ram, buf, span->len);
    } else {
        memset(ram, c, span->len);
    }
    /* Dirty logging and stale translated code, as a store does. */
    address_space_cache_invalidate(&dirty, 0, span->len);
}

void femu_dma_store_blocks(FemuCtrl *n, const FemuDmaSpan *spans, size_t nr,
                           const uint8_t *src, uint8_t fill)
{
    for (size_t i = 0; i < nr; i++) {
        const FemuDmaSpan *s = &spans[i];

        if (s->mr) {
            uint8_t *ram = qemu_map_ram_ptr(s->mr->ram_block, s->xlat);

            femu_dma_store_span(s, ram, src, fill);
        } else if (src) {
            memcpy(n->cmbuf + s->xlat, src, s->len);
        } else {
            memset(n->cmbuf + s->xlat, fill, s->len);
        }
        if (src) {
            src += s->len;
        }
    }
}

static MemTxResult femu_dma_direct(FemuCtrl *n, dma_addr_t addr, uint8_t *buf,
                                   dma_addr_t len, bool to_host,
                                   bool *match)
{
    AddressSpace *as = pci_get_address_space(&n->parent_obj);
    FemuDmaSpan local[4];
    FemuDmaList list = { .v = local, .cap = ARRAY_SIZE(local) };
    FemuDmaSpan *span;
    MemTxResult ret;
    size_t i;

    /* as dma_memory_rw() does, order the copy after earlier accesses */
    smp_mb();
    RCU_READ_LOCK_GUARD();
    ret = femu_dma_collect(n, address_space_to_flatview(as), addr, len,
                           to_host, &list);
    if (ret) {
        goto out;
    }
    span = list.v;
    for (i = 0; i < list.nr; i++) {
        uint8_t *ram = qemu_map_ram_ptr(span[i].mr->ram_block, span[i].xlat);
        hwaddr l = span[i].len;

        if (match) {
            if (memcmp(buf, ram, l)) {
                *match = false;
                break;
            }
        } else if (!to_host) {
            memcpy(buf, ram, l);
        } else {
            femu_dma_store_span(&span[i], ram, buf, 0);
        }
        buf += l;
    }
out:
    femu_dma_list_release(&list);
    return ret;
}

/*
 * x-fuzz: note a guest range the controller read or wrote. The reset clears
 * each one, so the next fuzz input finds none of this input's bytes there.
 */
void femu_fuzz_touch(FemuCtrl *n, uint64_t addr, uint64_t len)
{
    uint64_t r[2] = { addr, len };

    if (!n->fuzz_touched) {
        n->fuzz_touched = g_array_new(false, false, sizeof(r));
    }
    g_array_append_val(n->fuzz_touched, r);
}

/* x-fuzz: zero every range noted since the last reset */
void femu_fuzz_clear(FemuCtrl *n)
{
    AddressSpace *as = pci_get_address_space(&n->parent_obj);
    guint i;

    if (!n->fuzz_touched) {
        return;
    }
    for (i = 0; i < n->fuzz_touched->len; i++) {
        uint64_t *r = &g_array_index(n->fuzz_touched, uint64_t, 2 * i);

        address_space_set(as, r[0], 0, r[1], MEMTXATTRS_UNSPECIFIED);
    }
    g_array_set_size(n->fuzz_touched, 0);
}

/* The CMB belongs to this device, so it is copied without dispatch. */
MemTxResult femu_dma_rw(FemuCtrl *n, dma_addr_t addr, void *buf,
                        dma_addr_t len, bool to_host)
{
    if (nvme_addr_is_cmb(n, addr, len)) {
        uint8_t *cmb = &n->cmbuf[addr - n->ctrl_mem.addr];

        memcpy(to_host ? cmb : buf, to_host ? buf : cmb, len);
        return MEMTX_OK;
    }
    return femu_dma_direct(n, addr, buf, len, to_host, NULL);
}

/*
 * On failure retain only complete earlier entries. A Read can still
 * deliver those entries. A Write discards the entire list.
 * The caller releases the list on both success and failure.
 */
int femu_dma_map_blocks(FemuCtrl *n, const QEMUSGList *sg, bool to_host,
                        FemuDmaList *list)
{
    FlatView *fv;

    if (sg->nsg > list->cap) {
        list->v = g_try_new(FemuDmaSpan, sg->nsg);
        if (!list->v) {
            return -EIO;
        }
        list->cap = sg->nsg;
        list->heap = true;
    }
    /* Order all entries after earlier accesses with one DMA barrier. */
    smp_mb();
    fv = address_space_to_flatview(pci_get_address_space(&n->parent_obj));
    for (int i = 0; i < sg->nsg; i++) {
        dma_addr_t addr = sg->sg[i].base;
        dma_addr_t len = sg->sg[i].len;
        size_t start = list->nr;

        if (!len) {
            continue;
        }
        if (nvme_addr_is_cmb(n, addr, len)) {
            /* A NULL region denotes this controller's own CMB. */
            if (!femu_dma_append(list, NULL, addr - n->ctrl_mem.addr, len)) {
                return -EIO;
            }
        } else if (femu_dma_collect(n, fv, addr, len, to_host, list)) {
            list->nr = start;
            return -EIO;
        }
    }
    return 0;
}

/* Validate the whole entry before reporting a mismatch in any span. */
uint16_t femu_dma_compare(FemuCtrl *n, dma_addr_t addr, const void *expected,
                          dma_addr_t len)
{
    bool match = true;

    if (nvme_addr_is_cmb(n, addr, len)) {
        match = !memcmp(expected, &n->cmbuf[addr - n->ctrl_mem.addr], len);
    } else if (femu_dma_direct(n, addr, (void *)expected, len, false,
                               &match)) {
        return NVME_DATA_TRAS_ERROR | NVME_DNR;
    }
    return match ? NVME_SUCCESS : NVME_CMP_FAILURE | NVME_DNR;
}

MemTxResult nvme_addr_read(FemuCtrl *n, hwaddr addr, void *buf, int size)
{
    MemTxResult ret = femu_dma_read(n, addr, buf, size);

    if (ret) {
        /* a read the bus refuses returns all ones */
        memset(buf, 0xff, size);
    }
    return ret;
}

void nvme_addr_write(FemuCtrl *n, hwaddr addr, void *buf, int size)
{
    femu_dma_write(n, addr, buf, size);
}

/*
 * Add a stretch of the controller memory buffer to the transfer. The address
 * the host gives is an offset into a buffer this device owns, so both ends
 * have to land inside it: only the start of the first entry was ever checked,
 * and every entry after it was turned into a host pointer with no check at
 * all, which let a host reach memory outside the buffer entirely.
 */
static bool nvme_cmb_iovec_add(FemuCtrl *n, QEMUIOVector *iov, uint64_t addr,
                               uint64_t len)
{
    if (!nvme_addr_is_cmb(n, addr, len)) {
        return false;
    }
    qemu_iovec_add(iov, (void *)&n->cmbuf[addr - n->ctrl_mem.addr], len);

    return true;
}

/*
 * A cut waits for the FTL with the BQL held. Pin every RAM span before copying
 * so payload DMA never calls an MMIO handler or changes its mapping mid-copy.
 * The CMB is device-owned memory and can also be copied directly.
 */
static uint16_t nvme_power_dma(FemuCtrl *n, QEMUSGList *qsg, uint8_t *buf,
                                bool to_host)
{
    typedef struct NvmeRamSpan {
        void *ptr;
        hwaddr len;
        bool ram;
    } NvmeRamSpan;
    g_autoptr(GArray) spans = g_array_new(false, false, sizeof(NvmeRamSpan));
    uint16_t status = NVME_DATA_TRAS_ERROR | NVME_DNR;
    size_t off = 0;
    int i;

    for (i = 0; i < qsg->nsg; i++) {
        hwaddr addr = qsg->sg[i].base;
        hwaddr left = qsg->sg[i].len;

        if (left && addr > UINT64_MAX - (left - 1)) {
            goto out;
        }
        while (left) {
            NvmeRamSpan span = { .len = left };

            if (nvme_addr_is_cmb(n, addr, left)) {
                span.ptr = n->cmbuf + addr - n->ctrl_mem.addr;
            } else {
                MemoryRegion *mr;
                hwaddr xlat;

                RCU_READ_LOCK_GUARD();
                mr = address_space_translate(qsg->as, addr, &xlat, &span.len,
                                             to_host, MEMTXATTRS_UNSPECIFIED);
                if (!span.len || !memory_region_is_ram(mr) ||
                    !memory_access_is_direct(mr, true,
                                             MEMTXATTRS_UNSPECIFIED)) {
                    goto out;
                }
                memory_region_ref(mr);
                span.ptr = (uint8_t *)memory_region_get_ram_ptr(mr) + xlat;
                span.ram = true;
            }
            g_array_append_val(spans, span);
            addr += span.len;
            left -= span.len;
        }
    }

    for (i = 0; i < spans->len; i++) {
        NvmeRamSpan *span = &g_array_index(spans, NvmeRamSpan, i);

        if (to_host) {
            memcpy(span->ptr, buf + off, span->len);
        } else {
            memcpy(buf + off, span->ptr, span->len);
        }
        off += span->len;
    }
    status = NVME_SUCCESS;
out:
    for (i = 0; i < spans->len; i++) {
        NvmeRamSpan *span = &g_array_index(spans, NvmeRamSpan, i);

        if (span->ram) {
            /* Release the RAM reference and account for guest-memory writes. */
            address_space_unmap(qsg->as, span->ptr, span->len, to_host,
                             status == NVME_SUCCESS ? span->len : 0);
        }
    }
    return status;
}

/* Indirect lists need the same restriction as the payload they describe. */
static uint16_t nvme_read_list(FemuCtrl *n, hwaddr addr, void *buf, int size)
{
    QEMUSGList qsg;
    uint16_t status;

    if (!n->power_loss) {
        return nvme_addr_read(n, addr, buf, size) ?
               NVME_DATA_TRAS_ERROR | NVME_DNR : NVME_SUCCESS;
    }
    pci_dma_sglist_init(&qsg, &n->parent_obj, 1);
    qemu_sglist_add(&qsg, addr, size);
    status = nvme_power_dma(n, &qsg, buf, false);
    qemu_sglist_destroy(&qsg);
    return status;
}

/*
 * Map the first @len bytes of a host buffer of @buf_len bytes. The PRP
 * layout follows the buffer, not the data: past two pages PRP2 is a list
 * pointer, and the last entry of a full list page points to the next list,
 * also when the data ends before them.
 */
static uint16_t nvme_map_prp_buf(QEMUSGList *qsg, QEMUIOVector *iov,
                                 uint64_t prp1, uint64_t prp2, uint32_t len,
                                 uint64_t buf_len, FemuCtrl *n)
{
    hwaddr trans_len = n->page_size - (prp1 % n->page_size);
    trans_len = MIN(len, trans_len);
    int num_prps = (len >> n->page_bits) + 1;
    uint64_t buf_left;
    uint16_t status = NVME_INVALID_FIELD | NVME_DNR;
    bool cmb = false;

    if (!prp1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* the first entry may start anywhere in its page, but on a dword */
    if (prp1 & 0x3) {
        return NVME_INVALID_PRP_OFFSET | NVME_DNR;
    } else if (!n->power_loss && nvme_addr_is_cmb(n, prp1, 1)) {
        cmb = true;
        qsg->nsg = 0;
        qemu_iovec_init(iov, num_prps);
        if (!nvme_cmb_iovec_add(n, iov, prp1, trans_len)) {
            goto unmap;
        }
    } else {
        pci_dma_sglist_init(qsg, &n->parent_obj, num_prps);
        qemu_sglist_add(qsg, prp1, trans_len);
    }

    len -= trans_len;
    buf_left = buf_len - trans_len;
    if (len) {
        if (!prp2) {
            goto unmap;
        }
        if (buf_left > n->page_size) {
            uint64_t *prp_list = g_malloc0(sizeof(uint64_t) * n->max_prp_ents);
            uint32_t nents, prp_trans;
            int i = 0;

            /* a list pointer addresses whole entries */
            if (prp2 & (sizeof(uint64_t) - 1)) {
                g_free(prp_list);
                status = NVME_INVALID_PRP_OFFSET | NVME_DNR;
                goto unmap;
            }

            /*
             * The first list may start part way into its page, and the last
             * entry before the end of that page is what points at the next
             * list (Base 2.3, Figure 110), so the page holds fewer entries
             * than a whole one. Read only the entries the buffer uses unless
             * the list has to chain from the final slot of the page.
             */
            nents = (n->page_size - (prp2 & (n->page_size - 1))) >> 3;
            if (buf_left < ((uint64_t)nents << n->page_bits)) {
                nents = DIV_ROUND_UP(buf_left, n->page_size);
            }
            prp_trans = nents * sizeof(uint64_t);
            if (nvme_read_list(n, prp2, prp_list, prp_trans)) {
                g_free(prp_list);
                status = NVME_DATA_TRAS_ERROR | NVME_DNR;
                goto unmap;
            }
            while (len != 0) {
                uint64_t prp_ent = le64_to_cpu(prp_list[i]);

                if (i == nents - 1 && buf_left > n->page_size) {
                    if (!prp_ent || prp_ent & (n->page_size - 1)) {
                        g_free(prp_list);
                        if (prp_ent) {
                            status = NVME_INVALID_PRP_OFFSET | NVME_DNR;
                        }
                        goto unmap;
                    }

                    i = 0;
                    nents = MIN(n->max_prp_ents,
                                (buf_left + n->page_size - 1) >> n->page_bits);
                    prp_trans = nents * sizeof(uint64_t);
                    if (nvme_read_list(n, prp_ent, prp_list, prp_trans)) {
                        g_free(prp_list);
                        status = NVME_DATA_TRAS_ERROR | NVME_DNR;
                        goto unmap;
                    }
                    prp_ent = le64_to_cpu(prp_list[i]);
                }

                /* every entry after the first starts a page (Figure 110) */
                if (!prp_ent || prp_ent & (n->page_size - 1)) {
                    g_free(prp_list);
                    if (prp_ent) {
                        status = NVME_INVALID_PRP_OFFSET | NVME_DNR;
                    }
                    goto unmap;
                }

                trans_len = MIN(len, n->page_size);
                if (!cmb) {
                    qemu_sglist_add(qsg, prp_ent, trans_len);
                } else if (!nvme_cmb_iovec_add(n, iov, prp_ent, trans_len)) {
                    g_free(prp_list);
                    goto unmap;
                }
                len -= trans_len;
                buf_left -= trans_len;
                i++;
            }
            g_free(prp_list);
        } else {
            if (prp2 & (n->page_size - 1)) {
                status = NVME_INVALID_PRP_OFFSET | NVME_DNR;
                goto unmap;
            }
            if (!cmb) {
                qemu_sglist_add(qsg, prp2, len);
            } else if (!nvme_cmb_iovec_add(n, iov, prp2, len)) {
                /* the remaining length, not the first entry's */
                goto unmap;
            }
        }
    }

    return NVME_SUCCESS;

unmap:
    if (!cmb) {
        qemu_sglist_destroy(qsg);
    } else {
        qemu_iovec_destroy(iov);
    }

    return status;
}

uint16_t nvme_map_prp(QEMUSGList *qsg, QEMUIOVector *iov, uint64_t prp1,
                      uint64_t prp2, uint32_t len, FemuCtrl *n)
{
    return nvme_map_prp_buf(qsg, iov, prp1, prp2, len, len, n);
}

/*
 * Map an NVMe SGL into a QEMUSGList, the PRP-path equivalent of nvme_map_prp.
 * Supports address SGLs: DATA_BLOCK descriptors (a direct segment) and
 * SEGMENT / LAST_SEGMENT descriptors (which point at a further array of
 * descriptors in guest memory). Bit-bucket and keyed SGLs are rejected, and
 * so is any subtype but address: the offset one exists only for fabrics.
 * Descriptors in a CMB need no special case: nvme_addr_read() reads guest
 * memory and the CMB of this or another device alike. Builds the same qsg
 * the backend_rw path consumes, so no other code path changes.
 *
 * @exact: @len is the whole transfer of the command, so a data block after
 * it makes the SGL longer than the data. The controller does not report
 * NVME_CTRL_SGLS_EXCESS_LENGTH, and refuses such a list. When @exact is
 * false, descriptors providing more than @len bytes are clamped to @len.
 */
uint16_t nvme_map_sgl(QEMUSGList *qsg, QEMUIOVector *iov,
                      NvmeSglDescriptor sgl, uint32_t len, bool exact,
                      FemuCtrl *n)
{
    const int max_descrs = 4096; /* guard against a runaway/looping SGL */
    uint8_t type = NVME_SGL_TYPE(sgl.type);
    int nsegs = 0;
    uint16_t status = NVME_SGL_DESCR_TYPE_INVALID;

    if (NVME_SGL_SUBTYPE(sgl.type)) {
        return NVME_SGL_DESCR_TYPE_INVALID | NVME_DNR;
    }
    if (type == NVME_SGL_DESCR_TYPE_DATA_BLOCK) {
        uint32_t dlen = le32_to_cpu(sgl.len);

        if (dlen < len || (exact && dlen != len)) {
            return NVME_DATA_SGL_LEN_INVALID | NVME_DNR;
        }
        if (!len) {
            memset(qsg, 0, sizeof(*qsg));
            if (iov) {
                qemu_iovec_init(iov, 0);
            }
            return NVME_SUCCESS;
        }
        pci_dma_sglist_init(qsg, &n->parent_obj, 1);
        qemu_sglist_add(qsg, le64_to_cpu(sgl.addr), len);
        return NVME_SUCCESS;
    }
    if (type != NVME_SGL_DESCR_TYPE_SEGMENT &&
        type != NVME_SGL_DESCR_TYPE_LAST_SEGMENT) {
        return NVME_SGL_DESCR_TYPE_INVALID | NVME_DNR;
    }
    if (!len) {
        uint32_t seg_bytes = le32_to_cpu(sgl.len);

        if (!seg_bytes || seg_bytes % sizeof(NvmeSglDescriptor)) {
            return NVME_INVALID_SGL_SEG_DESCR | NVME_DNR;
        }
        if (seg_bytes / sizeof(NvmeSglDescriptor) > max_descrs) {
            return NVME_INVALID_NUM_SGL_DESCRS | NVME_DNR;
        }
        memset(qsg, 0, sizeof(*qsg));
        if (iov) {
            qemu_iovec_init(iov, 0);
        }
        return NVME_SUCCESS;
    }

    /* worst case one descriptor per controller page; grow lazily */
    pci_dma_sglist_init(qsg, &n->parent_obj, (len >> n->page_bits) + 1);

    for (;;) {
        uint32_t seg_bytes = le32_to_cpu(sgl.len);
        uint64_t seg_addr = le64_to_cpu(sgl.addr);
        int ndesc = seg_bytes / sizeof(NvmeSglDescriptor);
        NvmeSglDescriptor *descs;
        bool chained = false;
        int i;

        type = NVME_SGL_TYPE(sgl.type);
        if (NVME_SGL_SUBTYPE(sgl.type)) {
            status = NVME_SGL_DESCR_TYPE_INVALID;
            goto inval;
        }
        if (!ndesc || seg_bytes % sizeof(NvmeSglDescriptor)) {
            status = NVME_INVALID_SGL_SEG_DESCR;
            goto inval;
        }
        if (ndesc > max_descrs) {
            status = NVME_INVALID_NUM_SGL_DESCRS;
            goto inval;
        }
        descs = g_malloc(seg_bytes);
        if (nvme_read_list(n, seg_addr, descs, seg_bytes)) {
            g_free(descs);
            status = NVME_DATA_TRAS_ERROR;
            goto inval;
        }
        for (i = 0; i < ndesc; i++) {
            uint8_t dt = NVME_SGL_TYPE(descs[i].type);
            uint32_t dl = le32_to_cpu(descs[i].len);

            if (NVME_SGL_SUBTYPE(descs[i].type)) {
                status = NVME_SGL_DESCR_TYPE_INVALID;
                g_free(descs);
                goto inval;
            }
            if (dt == NVME_SGL_DESCR_TYPE_DATA_BLOCK) {
                if (len) {
                    uint32_t chunk;

                    if (!dl || (exact && dl > len)) {
                        status = NVME_DATA_SGL_LEN_INVALID;
                        g_free(descs);
                        goto inval;
                    }
                    chunk = MIN(dl, len);
                    qemu_sglist_add(qsg, le64_to_cpu(descs[i].addr), chunk);
                    len -= chunk;
                    nsegs++;
                    if (nsegs > max_descrs) {
                        status = NVME_INVALID_NUM_SGL_DESCRS;
                        g_free(descs);
                        goto inval;
                    }
                } else if (exact && dl) {
                    status = NVME_DATA_SGL_LEN_INVALID;
                    g_free(descs);
                    goto inval;
                }
            } else if ((dt == NVME_SGL_DESCR_TYPE_SEGMENT ||
                        dt == NVME_SGL_DESCR_TYPE_LAST_SEGMENT) &&
                       type != NVME_SGL_DESCR_TYPE_LAST_SEGMENT &&
                       i == ndesc - 1) {
                /*
                 * Only the final entry of a non-last segment may chain.
                 * Count the follow so a cyclic list cannot spin forever.
                 */
                nsegs++;
                if (nsegs > max_descrs) {
                    status = NVME_INVALID_NUM_SGL_DESCRS;
                    g_free(descs);
                    goto inval;
                }
                sgl = descs[i];
                chained = true;
            } else {
                status = (dt == NVME_SGL_DESCR_TYPE_SEGMENT ||
                          dt == NVME_SGL_DESCR_TYPE_LAST_SEGMENT) ?
                         NVME_INVALID_SGL_SEG_DESCR :
                         NVME_SGL_DESCR_TYPE_INVALID;
                g_free(descs);
                goto inval;
            }
        }
        g_free(descs);
        if (type == NVME_SGL_DESCR_TYPE_LAST_SEGMENT) {
            break;
        }
        if (!chained) {
            /* a non-last segment must chain from its end */
            status = NVME_INVALID_SGL_SEG_DESCR;
            goto inval;
        }
    }

    if (len) {
        status = NVME_DATA_SGL_LEN_INVALID; /* under-described transfer */
        goto inval;
    }
    return NVME_SUCCESS;

inval:
    qemu_sglist_destroy(qsg);
    return status | NVME_DNR;
}

/* The caller owns the mapping, which may live on the poller stack. */
static uint16_t dma_copy_sg(FemuCtrl *n, QEMUSGList *qsg, uint8_t *ptr,
                            uint32_t len, bool to_host)
{
    if (n->power_loss) {
        return nvme_power_dma(n, qsg, ptr, to_host);
    }
    for (int i = 0; i < qsg->nsg && len; i++) {
        dma_addr_t l = MIN(len, qsg->sg[i].len);

        if (femu_dma_rw(n, qsg->sg[i].base, ptr, l, to_host)) {
            return NVME_DATA_TRAS_ERROR | NVME_DNR;
        }
        ptr += l;
        len -= l;
    }
    return len ? NVME_DATA_TRAS_ERROR | NVME_DNR : NVME_SUCCESS;
}

/* Copy between a buffer and a mapped transfer, then release the mapping. */
static uint16_t dma_copy(FemuCtrl *n, QEMUSGList *qsg, QEMUIOVector *iov,
                         uint8_t *ptr, uint32_t len, bool to_host)
{
    uint16_t status = NVME_SUCCESS;

    if (qsg->nsg > 0) {
        status = dma_copy_sg(n, qsg, ptr, len, to_host);
        qemu_sglist_destroy(qsg);
    } else {
        size_t done = 0;

        if (len) {
            done = to_host ? qemu_iovec_from_buf(iov, 0, ptr, len) :
                             qemu_iovec_to_buf(iov, 0, ptr, len);
        }
        if (done != len) {
            status = NVME_INVALID_FIELD | NVME_DNR;
        }
        qemu_iovec_destroy(iov);
    }

    return status;
}

/*
 * Keep an index into the validated mapping across batches, including when
 * the first PRP ends in the middle of the report header. An independent
 * cursor can fill in the header after the descriptor count is known.
 */
uint16_t femu_report_append(FemuCtrl *n, QEMUSGList *qsg, QEMUIOVector *iov,
                            FemuReportCursor *cursor, const uint8_t *src,
                            uint32_t len)
{
    static const uint8_t zeroes[4096];
    int count = qsg->nsg ? qsg->nsg : iov->niov;

    while (len && cursor->segment < count) {
        int i = cursor->segment;
        size_t off = cursor->offset;
        size_t size = qsg->nsg ? qsg->sg[i].len : iov->iov[i].iov_len;
        size_t chunk;

        if (off >= size) {
            cursor->segment++;
            cursor->offset -= size;
            continue;
        }
        chunk = MIN(size - off, len);
        if (qsg->nsg) {
            dma_addr_t addr = qsg->sg[i].base + off;

            if (!src) {
                chunk = MIN(chunk, sizeof(zeroes));
            }
            if (addr < qsg->sg[i].base ||
                femu_dma_write(n, addr, src ? src : zeroes,
                               chunk) != MEMTX_OK) {
                return NVME_DATA_TRAS_ERROR | NVME_DNR;
            }
        } else {
            uint8_t *dst = (uint8_t *)iov->iov[i].iov_base + off;

            if (src) {
                memcpy(dst, src, chunk);
            } else {
                memset(dst, 0, chunk);
            }
        }
        if (src) {
            src += chunk;
        }
        cursor->offset += chunk;
        len -= chunk;
    }
    return len ? NVME_DATA_TRAS_ERROR | NVME_DNR : NVME_SUCCESS;
}

static uint16_t dma_copy_fill(FemuCtrl *n, QEMUSGList *qsg, QEMUIOVector *iov,
                              const uint8_t *ptr, uint32_t len, uint32_t xfer)
{
    FemuReportCursor cursor = { 0 };
    uint16_t status = femu_report_append(n, qsg, iov, &cursor, ptr, len);

    if (!status && xfer > len) {
        status = femu_report_append(n, qsg, iov, &cursor, NULL, xfer - len);
    }
    dma_unmap(qsg, iov);
    return status;
}

/**
 * dma_fill_mapped - copy @len bytes into a mapping, then zeros to @xfer
 * @n: the controller
 * @qsg: @iov: a mapping of nvme_map_prp() for @xfer bytes
 * @ptr: the data
 * @len: the data length; bytes past @xfer are not copied
 * @xfer: the mapped length
 *
 * The caller maps first and fills later, so a bad PRP list fails before
 * the data is made. The mapping is released.
 */
uint16_t dma_fill_mapped(FemuCtrl *n, QEMUSGList *qsg, QEMUIOVector *iov,
                         const uint8_t *ptr, uint32_t len, uint32_t xfer)
{
    return dma_copy_fill(n, qsg, iov, ptr, MIN(len, xfer), xfer);
}

/* release a mapping of nvme_map_prp() that moved no data */
void dma_unmap(QEMUSGList *qsg, QEMUIOVector *iov)
{
    if (qsg->nsg == 0) {
        qemu_iovec_destroy(iov);
    } else {
        qemu_sglist_destroy(qsg);
    }
}

uint16_t dma_write_prp(FemuCtrl *n, uint8_t *ptr, uint32_t len, uint64_t prp1,
                       uint64_t prp2)
{
    QEMUSGList qsg;
    QEMUIOVector iov;
    uint16_t status = nvme_map_prp(&qsg, &iov, prp1, prp2, len, n);

    if (status) {
        return status;
    }

    return dma_copy(n, &qsg, &iov, ptr, len, false);
}

uint16_t dma_read_prp(FemuCtrl *n, uint8_t *ptr, uint32_t len, uint64_t prp1,
                      uint64_t prp2)
{
    QEMUSGList qsg;
    QEMUIOVector iov;
    uint16_t status = nvme_map_prp(&qsg, &iov, prp1, prp2, len, n);

    if (status) {
        return status;
    }

    return dma_copy(n, &qsg, &iov, ptr, len, true);
}

uint16_t dma_read_prp_fill(FemuCtrl *n, const uint8_t *ptr, uint32_t len,
                           uint32_t xfer, uint64_t prp1, uint64_t prp2)
{
    QEMUSGList qsg;
    QEMUIOVector iov;
    uint16_t status;

    if (!xfer) {
        return NVME_SUCCESS;
    }
    status = nvme_map_prp(&qsg, &iov, prp1, prp2, xfer, n);
    if (status) {
        return status;
    }

    return dma_copy_fill(n, &qsg, &iov, ptr, MIN(len, xfer), xfer);
}

/*
 * Open-Channel pairs each physical address with one whole data sector.
 * Both versions use PRPs and pass one backend offset per scatter entry.
 */
uint16_t femu_map_oc_vector(FemuCtrl *n, NvmeRequest *req, uint64_t prp1,
                            uint64_t prp2, uint32_t count, uint8_t lbads)
{
    QEMUSGList *sg = &req->qsg;
    uint64_t bytes = (uint64_t)count << lbads;
    uint64_t unit = 1ULL << lbads;
    uint32_t dst = count;

    if (bytes > UINT32_MAX ||
        nvme_map_prp(sg, &req->iov, prp1, prp2, bytes, n)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!sg->nsg || sg->size != bytes || sg->nsg > count) {
        goto invalid;
    }
    for (int i = 0; i < sg->nsg; i++) {
        if (!sg->sg[i].len || (sg->sg[i].len & (unit - 1))) {
            goto invalid;
        }
    }
    if (sg->nsg == count) {
        return NVME_SUCCESS;
    }

    /*
     * Every source entry produces one or more sectors. Expanding backward
     * leaves unread entries intact and retains the device reference.
     */
    if (sg->nalloc < count) {
        sg->sg = g_renew(ScatterGatherEntry, sg->sg, count);
        sg->nalloc = count;
    }
    for (int i = sg->nsg - 1; i >= 0; i--) {
        ScatterGatherEntry src = sg->sg[i];

        while (src.len) {
            src.len -= unit;
            sg->sg[--dst].base = src.base + src.len;
            sg->sg[dst].len = unit;
        }
    }
    sg->nsg = count;
    return NVME_SUCCESS;

invalid:
    dma_unmap(sg, &req->iov);
    return NVME_INVALID_FIELD | NVME_DNR;
}

/*
 * Block transfers consume the entire host buffer as a scatter list.
 * A PRP mapping into the controller memory buffer returns an iovec
 * instead. Reject it before admitting a write or advancing a zone.
 */
uint16_t femu_map_blocks(FemuCtrl *n, NvmeCmd *cmd, FemuBlockMap *map,
                         uint32_t len)
{
    QEMUSGList *sg = &map->sg;
    QEMUIOVector iov;
    uint16_t status;

    if (cmd->psdt == NVME_PSDT_PRP) {
        uint64_t first = le64_to_cpu(cmd->dptr.prp1);
        uint64_t second = le64_to_cpu(cmd->dptr.prp2);
        uint32_t mask = n->page_size - 1;
        uint32_t head = MIN(len, n->page_size - (first & mask));
        uint32_t tail = len - head;

        /* A direct PRP pair needs neither a heap list nor a device ref. */
        if (!n->cmbsz && first && !(first & 3) &&
            (!tail || (tail <= n->page_size && second && !(second & mask)))) {
            map->local[0] = (ScatterGatherEntry){ .base = first, .len = head };
            if (tail) {
                map->local[1] = (ScatterGatherEntry){
                    .base = second, .len = tail,
                };
            }
            sg->sg = map->local;
            sg->nsg = tail ? 2 : 1;
            sg->size = len;
            return NVME_SUCCESS;
        }
        status = nvme_map_prp(sg, &iov, first, second, len, n);
    } else if (n->sgl && cmd->psdt <= NVME_PSDT_SGL_MPTR_SGL) {
        NvmeSglDescriptor desc = cmd->dptr.sgl;

        if (!desc.type && le32_to_cpu(desc.len) == len) {
            map->local[0] = (ScatterGatherEntry){
                .base = le64_to_cpu(desc.addr), .len = len,
            };
            sg->sg = map->local;
            sg->nsg = 1;
            sg->size = len;
            return NVME_SUCCESS;
        }
        status = nvme_map_sgl(sg, &iov, desc, len, true, n);
    } else {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (status) {
        return status;
    }
    if (!sg->nsg) {
        qemu_iovec_destroy(&iov);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (sg->size != len) {
        qemu_sglist_destroy(sg);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    return NVME_SUCCESS;
}

/*
 * Map the data pointer of an I/O command: a PRP pair, or an SGL descriptor
 * when PSDT says so. SGL support is reported for the whole controller, so
 * every I/O command with a data buffer has to honour it, not only Read and
 * Write.
 */
uint16_t femu_map_dptr(FemuCtrl *n, NvmeCmd *cmd, QEMUSGList *qsg,
                       QEMUIOVector *iov, uint32_t len)
{
    if (cmd->psdt == NVME_PSDT_PRP) {
        return nvme_map_prp(qsg, iov, le64_to_cpu(cmd->dptr.prp1),
                            le64_to_cpu(cmd->dptr.prp2), len, n);
    }
    if (!n->sgl || cmd->psdt > NVME_PSDT_SGL_MPTR_SGL) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /* some callers map less than the host buffer, so more may follow */
    return nvme_map_sgl(qsg, iov, cmd->dptr.sgl, len, false, n);
}

/* host to controller, through an I/O command's data pointer */
uint16_t dma_write_cmd(FemuCtrl *n, NvmeCmd *cmd, uint8_t *ptr, uint32_t len)
{
    QEMUSGList qsg;
    QEMUIOVector iov;
    uint16_t status;

    status = femu_map_dptr(n, cmd, &qsg, &iov, len);
    if (status) {
        return status;
    }

    return dma_copy(n, &qsg, &iov, ptr, len, false);
}

/* Staged data commands also require a mapping of exactly @len bytes. */
static uint16_t dma_cmd_exact(FemuCtrl *n, NvmeCmd *cmd, uint8_t *ptr,
                              uint32_t len, bool to_host)
{
    FemuBlockMap map;
    uint16_t status;

    /* Staged transfers can use the PRP mapper's CMB iovec directly. */
    if (cmd->psdt == NVME_PSDT_PRP && n->cmbsz) {
        return to_host ? dma_read_cmd(n, cmd, ptr, len) :
                         dma_write_cmd(n, cmd, ptr, len);
    }
    status = femu_map_blocks(n, cmd, &map, len);
    if (status) {
        return status;
    }
    if (n->power_loss && map.sg.sg == map.local) {
        /* The power-loss model walks all spans before moving any data. */
        map.sg.as = pci_get_address_space(&n->parent_obj);
    }
    status = dma_copy_sg(n, &map.sg, ptr, len, to_host);
    femu_unmap_blocks(&map);
    return status;
}

uint16_t dma_write_cmd_exact(FemuCtrl *n, NvmeCmd *cmd, uint8_t *ptr,
                             uint32_t len)
{
    return dma_cmd_exact(n, cmd, ptr, len, false);
}

uint16_t dma_read_cmd_exact(FemuCtrl *n, NvmeCmd *cmd, uint8_t *ptr,
                            uint32_t len)
{
    return dma_cmd_exact(n, cmd, ptr, len, true);
}

/* as dma_read_cmd(), then zeroes up to @xfer */
uint16_t dma_read_cmd_fill(FemuCtrl *n, NvmeCmd *cmd, const uint8_t *ptr,
                           uint32_t len, uint32_t xfer)
{
    QEMUSGList qsg;
    QEMUIOVector iov;
    uint16_t status;

    /* an empty SGL maps no iov either, so there is nothing to release */
    if (!xfer) {
        return NVME_SUCCESS;
    }
    status = femu_map_dptr(n, cmd, &qsg, &iov, xfer);
    if (status) {
        return status;
    }

    return dma_copy_fill(n, &qsg, &iov, ptr, MIN(len, xfer), xfer);
}

/*
 * Controller to host, @len bytes into a host buffer of @buf_len bytes, as
 * for a KV Retrieve or List that returns less than the buffer holds.
 */
uint16_t dma_read_cmd_buf(FemuCtrl *n, NvmeCmd *cmd, uint8_t *ptr,
                          uint32_t len, uint64_t buf_len)
{
    QEMUSGList qsg;
    QEMUIOVector iov;
    uint16_t status;

    if (cmd->psdt != NVME_PSDT_PRP) {
        return dma_read_cmd(n, cmd, ptr, len);
    }
    status = nvme_map_prp_buf(&qsg, &iov, le64_to_cpu(cmd->dptr.prp1),
                              le64_to_cpu(cmd->dptr.prp2), len,
                              MAX(buf_len, len), n);
    if (status) {
        return status;
    }

    return dma_copy(n, &qsg, &iov, ptr, len, true);
}

/* controller to host, through an I/O command's data pointer */
uint16_t dma_read_cmd(FemuCtrl *n, NvmeCmd *cmd, uint8_t *ptr, uint32_t len)
{
    QEMUSGList qsg;
    QEMUIOVector iov;
    uint16_t status;

    status = femu_map_dptr(n, cmd, &qsg, &iov, len);
    if (status) {
        return status;
    }

    return dma_copy(n, &qsg, &iov, ptr, len, true);
}
