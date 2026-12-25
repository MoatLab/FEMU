#include "qemu/osdep.h"
#include "./oc12.h"
#include "./oc-timing.h"

static inline int qemu_fls(int i)
{
    return 32 - clz32(i);
}

static void oc12_tbl_initialize(NvmeNamespace *ns)
{
    for (uint64_t i = 0; i < ns->tbl_entries; i++) {
        ns->tbl[i] = OC12_LBA_UNMAPPED;
    }
}

static uint64_t ppa2secidx(Oc12Ctrl *ln, uint64_t ppa)
{
    uint64_t ch, lun, pln, blk, pg, sec;
    uint64_t r;

    ch  = PPA_CH(ln, ppa);
    lun = PPA_LUN(ln, ppa);
    pln = PPA_PLN(ln, ppa);
    blk = PPA_BLK(ln, ppa);
    pg  = PPA_PG(ln, ppa);
    sec = PPA_SEC(ln, ppa);

    /*
     * Flatten the address, sector fastest, then plane, page, block, lun and
     * channel. The strides for that are worked out once at start-up and kept
     * in params; this multiplied each axis by its own count instead, which is
     * not a stride at all and is not even injective -- with three channels
     * and four sectors to a page, channel 1 sector 0 and channel 0 sector 3
     * both come to 3, so metadata stored against one sector reads back
     * against another.
     */
    r  = sec;
    r += pln * ln->params.pl_units;
    r += pg  * ln->params.pg_units;
    r += blk * ln->params.blk_units;
    r += lun * ln->params.lun_units;
    r += ch  * ln->params.ch_units;

    if (r >= ln->params.total_units) {
        femu_err("Out-of-range PPA detected!"
                 "ch:%lu,lun:%lu,blk:%lu,pg:%lu,pl:%lu,sec:%lu\n", ch, lun, blk,
                 pg, pln, sec);
        return ~(0ULL);
    }

    return r;
}

#ifdef DEBUG_OC12
static void pr_ppa(Oc12Ctrl *ln, uint64_t ppa)
{
    uint64_t ch = PPA_CH(ln, ppa);
    uint64_t lun = PPA_LUN(ln, ppa);
    uint64_t blk = PPA_BLK(ln, ppa);
    uint64_t pg = PPA_PG(ln, ppa);
    uint64_t pln = PPA_PLN(ln, ppa);
    uint64_t sec = PPA_SEC(ln, ppa);

    femu_log("ppa(0x%lx): ch(%lu), lun(%lu), blk(%lu), pg(%lu), pl(%lu),"
             "sec(%lu)\n", ppa, ch, lun, blk, pg, pln, sec);
}
#endif

/*
 * Is every axis of this address inside the geometry the device reported? The
 * only check on a host-supplied address was a comparison of the whole packed
 * value against the sector count, which says nothing about the individual
 * fields: a geometry whose axis counts are not powers of two leaves values
 * that are representable and out of range, and those reached the timing
 * model's per-chip array and the metadata buffer.
 */
static bool oc12_ppa_in_geometry(Oc12Ctrl *ln, uint64_t ppa)
{
    Oc12IdGroup *c = &ln->id_ctrl.groups[0];

    return PPA_CH(ln, ppa)  < c->num_ch &&
           PPA_LUN(ln, ppa) < c->num_lun &&
           PPA_PLN(ln, ppa) < c->num_pln &&
           PPA_BLK(ln, ppa) < le16_to_cpu(c->num_blk) &&
           PPA_PG(ln, ppa)  < le16_to_cpu(c->num_pg) &&
           PPA_SEC(ln, ppa) < ln->params.sec_per_pg;
}

/*
 * Bad block table entry bits (OCSSD 1.2, 2.1.3). Factory bad, grown bad and
 * device reserved blocks cannot be used. Host reserved and media manager
 * reserved blocks record the host's own allocation, so the device does not
 * refuse the host access to them.
 */
#define OC12_BBT_FACTORY    0x1
#define OC12_BBT_GROWN      0x2
#define OC12_BBT_DEVICE     0x4
#define OC12_BBT_HOST       0x8
#define OC12_BBT_UNUSABLE   (OC12_BBT_FACTORY | OC12_BBT_GROWN | \
                             OC12_BBT_DEVICE)

/* The table holds one byte per plane: block 0 plane 0, block 0 plane 1, ... */
static uint8_t *oc12_bbt_entry(Oc12Ctrl *ln, NvmeNamespace *ns, uint64_t ppa,
                               uint64_t pln)
{
    Oc12IdGroup *c = &ln->id_ctrl.groups[0];
    uint64_t lunid = PPA_CH(ln, ppa) * c->num_lun + PPA_LUN(ln, ppa);

    return &ns->bbtbl[lunid]->blk[PPA_BLK(ln, ppa) * c->num_pln + pln];
}

/*
 * Does the access touch a block the table marks unusable? A single-plane
 * access touches the plane in the address; a multi-plane one (control bits
 * 1:0 nonzero) touches the block on every plane.
 */
static bool oc12_ppa_is_bad(Oc12Ctrl *ln, NvmeNamespace *ns, uint64_t ppa,
                            bool multi_plane)
{
    Oc12IdGroup *c = &ln->id_ctrl.groups[0];
    uint64_t pln = PPA_PLN(ln, ppa);
    uint64_t end = pln + 1;

    if (multi_plane) {
        pln = 0;
        end = c->num_pln;
    }
    for (; pln < end; pln++) {
        if (*oc12_bbt_entry(ln, ns, ppa, pln) & OC12_BBT_UNUSABLE) {
            return true;
        }
    }

    return false;
}

/*
 * Refuse an erase or write that names an unusable block. The command fails
 * as a whole with Write Fault (OCSSD 1.2, 2.3.2), so no address in it was
 * carried out and every bit of the per-address status in dword 0-1 is set.
 */
static uint16_t oc12_check_bad_blocks(Oc12Ctrl *ln, NvmeNamespace *ns,
                                      NvmeRequest *req, const uint64_t *psl,
                                      uint32_t nr_ppas, uint16_t control)
{
    bool multi_plane = (control & 0x3) != Oc12PMODE_SNGL;
    uint32_t i;

    for (i = 0; i < nr_ppas; i++) {
        if (oc12_ppa_is_bad(ln, ns, psl[i], multi_plane)) {
            req->cqe.res64 = cpu_to_le64(nr_ppas >= 64 ? ~0ULL :
                                         (1ULL << nr_ppas) - 1);
            return NVME_WRITE_FAULT | NVME_DNR;
        }
    }

    return NVME_SUCCESS;
}

/*
 * ppa2secidx() hands back ~0 for an address outside the geometry. Multiplying
 * that by the entry size wraps to an offset far past the metadata buffer, and
 * these used to assert on it: a host could kill the process with one badly
 * formed address, and with assertions compiled out it would have been a write
 * at a wild offset instead. Refuse the access and leave the metadata alone;
 * the data side of the same command is caught by the backend's own range
 * check.
 */
static bool oc12_meta_offset(Oc12Ctrl *ln, uint64_t ppa, uint64_t extra,
                             uint64_t len, uint64_t *oft)
{
    uint64_t sec_idx = ppa2secidx(ln, ppa);

    if (sec_idx == ~(0ULL) || sec_idx > ln->meta_tbytes / ln->meta_len) {
        return false;
    }
    *oft = sec_idx * ln->meta_len + extra;

    return *oft <= ln->meta_tbytes && len <= ln->meta_tbytes - *oft;
}

/* Write a single out-of-bound (OOB) area entry */
static int oc12_write_oob_meta(Oc12Ctrl *ln, uint64_t ppa, void *meta)
{
    uint64_t oft;

    if (!oc12_meta_offset(ln, ppa, ln->int_meta_size, ln->params.sos, &oft)) {
        return 1;
    }
    memcpy(&ln->meta_buf[oft], meta, ln->params.sos);

    return 0;
}

/* Read a single out-of-bound (OOB) area entry */
static int oc12_read_oob_meta(Oc12Ctrl *ln, uint64_t ppa, void *meta)
{
    uint64_t oft;

    if (!oc12_meta_offset(ln, ppa, ln->int_meta_size, ln->params.sos, &oft)) {
        return 1;
    }
    memcpy(meta, &ln->meta_buf[oft], ln->params.sos);

    return 0;
}

/*
 * A plane occupies one contiguous run per page in the metadata store.
 * Erase all planes with one fill, or only the selected run on each page.
 */
static void oc12_erase_meta(Oc12Ctrl *ln, uint64_t ppa, bool multi)
{
    uint64_t base = ppa & (ln->ppaf.ch_mask | ln->ppaf.lun_mask |
                           ln->ppaf.blk_mask);
    uint64_t off;
    uint64_t stride = (uint64_t)ln->params.pg_units * ln->meta_len;
    uint64_t bytes = (uint64_t)ln->params.pl_units * ln->meta_len;

    if (!multi) {
        base |= ppa & ln->ppaf.pln_mask;
    }
    if (!oc12_meta_offset(ln, base, 0, bytes, &off)) {
        return;
    }
    if (multi || bytes == stride) {
        bytes = (uint64_t)ln->params.pgs_per_blk * stride;
        if (bytes <= ln->meta_tbytes - off) {
            memset(ln->meta_buf + off, 0, bytes);
        }
        return;
    }
    for (uint32_t pg = 0; pg < ln->params.pgs_per_blk; pg++, off += stride) {
        if (off > ln->meta_tbytes || bytes > ln->meta_tbytes - off) {
            break;
        }
        memset(ln->meta_buf + off, 0, bytes);
    }
}

/*
 * Reserve in vector order under program_lock. A repeated address sees the
 * earlier reservation. Undo the prefix on a conflict or failed transfer.
 */
static uint32_t oc12_reserve(Oc12Ctrl *ln, uint64_t *ppas, uint32_t count)
{
    for (uint32_t i = 0; i < count; i++) {
        uint64_t off;

        if (!oc12_meta_offset(ln, ppas[i], 0, ln->meta_len, &off) ||
            ln->meta_buf[off] != OC12_SEC_ERASED) {
            return i;
        }
        ln->meta_buf[off] = OC12_SEC_WRITTEN;
    }
    return count;
}

static void oc12_unreserve(Oc12Ctrl *ln, uint64_t *ppas, uint32_t count)
{
    for (uint32_t i = 0; i < count; i++) {
        uint64_t off = ppa2secidx(ln, ppas[i]) * ln->meta_len;

        ln->meta_buf[off] = OC12_SEC_ERASED;
    }
}

static void *oc12_meta_index(Oc12Ctrl *ln, void *meta, uint32_t index)
{
    return meta + (index * ln->params.sos);
}

/* One inline address or a list of little-endian physical addresses. */
static uint16_t oc12_read_ppa_list(FemuCtrl *n, Oc12RwCmd *cmd,
                                   uint64_t *ppas, uint32_t count)
{
    uint64_t spba = le64_to_cpu(cmd->spba);

    if (count == 1) {
        ppas[0] = spba;
    } else {
        if (nvme_addr_read(n, spba, ppas, count * sizeof(*ppas))) {
            return NVME_DATA_TRAS_ERROR | NVME_DNR;
        }
        for (uint32_t i = 0; i < count; i++) {
            le64_to_cpus(&ppas[i]);
        }
    }
    return NVME_SUCCESS;
}

/* Record the command's modelled time for x-oc12-trace, when a test asks. */
static void oc12_trace(FemuCtrl *n, uint8_t opcode, NvmeRequest *req)
{
    FemuOc12Trace *t = n->oc12_trace;
    uint64_t i;

    if (!t) {
        return;
    }
    i = qatomic_fetch_inc(&t->count);
    if (i < FEMU_OC12_TRACE_MAX) {
        t->opcode[i] = opcode;
        t->ns[i] = req->expire_time - req->stime;
    }
}

static uint64_t oc12_blk_base_ppa(Oc12Ctrl *ln, uint64_t ppa, uint64_t pln)
{
    return (ppa & (ln->ppaf.ch_mask | ln->ppaf.lun_mask |
                   ln->ppaf.blk_mask)) |
           ((pln << ln->ppaf.pln_offset) & ln->ppaf.pln_mask);
}

static uint32_t oc12_blk_pe(Oc12Ctrl *ln, uint64_t ppa, uint64_t pln)
{
    uint64_t base;
    uint64_t off;
    const uint8_t *p;

    if (!ln->meta_buf) {
        return 0;
    }
    base = oc12_blk_base_ppa(ln, ppa, pln);
    if (!oc12_meta_offset(ln, base, 0, ln->int_meta_size, &off)) {
        return 0;
    }
    p = &ln->meta_buf[off];
    return (uint32_t)qatomic_read(&p[1]) |
           ((uint32_t)qatomic_read(&p[2]) << 8) |
           ((uint32_t)qatomic_read(&p[3]) << 16);
}

static void oc12_record_erase(Oc12Ctrl *ln, uint64_t ppa, bool multi,
                              bool write_once)
{
    Oc12IdGroup *c = &ln->id_ctrl.groups[0];
    uint64_t start = multi ? 0 : PPA_PLN(ln, ppa);
    uint64_t end = multi ? c->num_pln : start + 1;
    uint32_t pe[4] = { 0 };
    uint64_t pln;

    for (pln = start; pln < end && pln < ARRAY_SIZE(pe); pln++) {
        pe[pln] = oc12_blk_pe(ln, ppa, pln);
    }
    if (write_once) {
        oc12_erase_meta(ln, ppa, multi);
    }
    for (pln = start; pln < end && pln < ARRAY_SIZE(pe); pln++) {
        uint64_t base = oc12_blk_base_ppa(ln, ppa, pln);
        uint64_t off;
        uint8_t *p;
        uint32_t next = pe[pln] < 0xffffff ? pe[pln] + 1 : pe[pln];

        if (ln->meta_buf &&
            oc12_meta_offset(ln, base, 0, ln->int_meta_size, &off)) {
            p = &ln->meta_buf[off];
            qatomic_set(&p[1], next & 0xff);
            qatomic_set(&p[2], (next >> 8) & 0xff);
            qatomic_set(&p[3], (next >> 16) & 0xff);
        }
    }
}

/* when an op at @ppa issued at @now completes, moving @xfer_secs */
static int64_t oc12_media_op(FemuCtrl *n, uint64_t ppa, uint8_t page_type,
                             uint32_t xfer_secs, int64_t now, NandMediaOp op)
{
    Oc12Ctrl *ln = n->oc12_ctrl;
    uint64_t pl = PPA_PLN(ln, ppa);
    NandLoc loc = {
        .ch = PPA_CH(ln, ppa),
        .lun = PPA_LUN(ln, ppa),
        .pl = pl,
        .blk = PPA_BLK(ln, ppa),
        .pg = PPA_PG(ln, ppa),
        .flash_type = n->flash_type,
        .page_type = page_type,
        .pe_cycles = oc12_blk_pe(ln, ppa, pl),
        .xfer_secs = xfer_secs,
    };

    return nand_media_op(&ln->media, &loc, op, now).done_ns;
}

/*
 * A read or program spans consecutive sectors of the same NAND page
 * across planes. An erase charges every block, even on the same LUN.
 */
static void oc12_advance_status(FemuCtrl *n, NvmeRequest *req,
                                const uint64_t *ppas, uint32_t count)
{
    Oc12Ctrl *ln = n->oc12_ctrl;
    uint64_t mask = ~(ln->ppaf.sec_mask | ln->ppaf.pln_mask);
    int64_t done = req->stime;
    uint32_t i = 0;

    while (i < count) {
        uint32_t first = i;
        uint64_t ppa = ppas[i++];
        NandMediaOp op = NAND_MEDIA_ERASE;
        uint32_t sectors = 0;
        uint8_t type = 0;
        int64_t end;

        if (req->cmd_opcode != OC12_CMD_ERASE) {
            while (i < count && !((ppas[i] ^ ppa) & mask)) {
                i++;
            }
            op = req->is_write ? NAND_MEDIA_PROGRAM : NAND_MEDIA_READ;
            type = get_page_type(n->flash_type, PPA_PG(ln, ppa));
            if (n->oc_params.channel_timing) {
                sectors = i - first;
            }
        }
        end = oc12_media_op(n, ppa, type, sectors, req->stime, op);
        done = MAX(done, end);
    }
    req->expire_time = done;
    oc12_trace(n, req->cmd_opcode, req);
}

/* Keep the default vector on the stack and support larger device limits. */
#define OC12_INLINE_SECTORS 64

static uint16_t oc12_rw(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                        NvmeRequest *req)
{
    Oc12Ctrl *ln = n->oc12_ctrl;
    Oc12RwCmd *rw = (Oc12RwCmd *)cmd;
    uint32_t nlb = le16_to_cpu(rw->nlb) + 1;
    uint64_t meta = le64_to_cpu(rw->metadata);
    uint8_t lbaid = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    uint8_t lbads = NVME_ID_NS_LBAF_DS(ns, lbaid);
    uint64_t bytes = (uint64_t)nlb << lbads;
    uint32_t oob_bytes = nlb * ln->params.sos;
    uint64_t local[2 * OC12_INLINE_SECTORS];
    g_autofree uint64_t *large = NULL;
    g_autofree uint8_t *oob = NULL;
    bool once = n->oc_params.oc12_write_once;
    uint64_t *ppas = local;
    uint64_t *offsets;
    uint16_t err;
    int ret;

    req->is_write = cmd->opcode == OC12_CMD_WRITE;
    if (nlb > ln->params.max_sec_per_rq ||
        (req->is_write && nlb < ln->params.sec_per_pl) ||
        le64_to_cpu(rw->spba) == OC12_PBA_UNMAPPED) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (nlb > OC12_INLINE_SECTORS) {
        large = g_new(uint64_t, 2 * nlb);
        ppas = large;
    }
    offsets = ppas + nlb;
    err = oc12_read_ppa_list(n, rw, ppas, nlb);
    if (err) {
        return err;
    }
    for (uint32_t i = 0; i < nlb; i++) {
        if (ppas[i] >= le64_to_cpu(ns->id_ns.nsze) ||
            !oc12_ppa_in_geometry(ln, ppas[i])) {
            return NVME_LBA_RANGE | NVME_DNR;
        }
        offsets[i] = ns->backend_offset + (ppas[i] << lbads);
    }
    if (nvme_check_mdts(n, bytes) || NVME_ID_NS_LBAF_MS(ns, lbaid)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (req->is_write) {
        err = oc12_check_bad_blocks(ln, ns, req, ppas, nlb,
                                    le16_to_cpu(rw->control));
        if (err) {
            return err;
        }
    } else {
        /* A vector can be sparse, out of order or a single sector. */
        for (uint32_t i = 0; i < nlb; i++) {
            if (test_bit(ppas[i], ns->uncorrectable)) {
                return NVME_UNRECOVERED_READ | NVME_DNR;
            }
        }
    }
    if (meta && oob_bytes) {
        oob = g_malloc0(oob_bytes);
        if (req->is_write && nvme_addr_read(n, meta, oob, oob_bytes)) {
            return NVME_DATA_TRAS_ERROR | NVME_DNR;
        }
    }
    err = femu_map_oc_vector(n, req, le64_to_cpu(rw->prp1),
                             le64_to_cpu(rw->prp2), nlb, lbads);
    if (err) {
        return err;
    }
    if (once) {
        qemu_mutex_lock(&ln->program_lock);
        if (req->is_write) {
            uint32_t nr = oc12_reserve(ln, ppas, nlb);

            if (nr != nlb) {
                oc12_unreserve(ln, ppas, nr);
                qemu_mutex_unlock(&ln->program_lock);
                qemu_sglist_destroy(&req->qsg);
                req->cqe.res64 = cpu_to_le64(nlb >= 64 ? ~0ULL :
                                             (1ULL << nlb) - 1);
                return NVME_WRITE_FAULT | NVME_DNR;
            }
        }
    }
    ret = backend_rw_vector(n->mbe, &req->qsg, offsets, req->is_write, 0, 0);
    if (ret && once && req->is_write) {
        oc12_unreserve(ln, ppas, nlb);
    }
    if (!ret && oob) {
        for (uint32_t i = 0; i < nlb; i++) {
            void *entry = oc12_meta_index(ln, oob, i);

            if (req->is_write) {
                oc12_write_oob_meta(ln, ppas[i], entry);
            } else {
                oc12_read_oob_meta(ln, ppas[i], entry);
            }
        }
    }
    if (once) {
        qemu_mutex_unlock(&ln->program_lock);
    }
    if (ret) {
        return ret == -EIO ? NVME_DATA_TRAS_ERROR | NVME_DNR :
                             NVME_LBA_RANGE | NVME_DNR;
    }
    if (!req->is_write && oob && femu_dma_write(n, meta, oob, oob_bytes)) {
        return NVME_DATA_TRAS_ERROR | NVME_DNR;
    }
    req->slba = ppas[0];
    req->nlb = nlb;
    oc12_advance_status(n, req, ppas, nlb);
    return NVME_SUCCESS;
}

/* bytes: 4 GiB or more from 2^29 entries, so not a 32-bit value */
static uint64_t oc12_tbl_size(NvmeNamespace *ns)
{
    return ns->tbl_entries * sizeof(*(ns->tbl));
}

static uint16_t oc12_identity(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint32_t nsid = le32_to_cpu(c->nsid);
    uint64_t prp1 = le64_to_cpu(c->prp1);
    uint64_t prp2 = le64_to_cpu(c->prp2);

    if (nsid == 0 || nsid > n->num_namespaces) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    return dma_read_prp(n, (uint8_t *)&n->oc12_ctrl->id_ctrl,
                             sizeof(Oc12IdCtrl), prp1, prp2);
}

static uint16_t oc12_get_l2p_tbl(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeNamespace *ns;
    Oc12GetL2PTbl *gtbl = (Oc12GetL2PTbl*)cmd;
    uint64_t slba = le64_to_cpu(gtbl->slba);
    uint32_t nlb = le32_to_cpu(gtbl->nlb);
    uint64_t prp1 = le64_to_cpu(gtbl->prp1);
    uint64_t prp2 = le64_to_cpu(gtbl->prp2);
    uint32_t nsid = le32_to_cpu(gtbl->nsid);
    uint64_t xfer_len = (uint64_t)nlb * sizeof(uint64_t);

    if (nsid == 0 || nsid > n->num_namespaces) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    ns = &n->namespaces[nsid - 1];

    if (slba >= ns->tbl_entries) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if ((slba + nlb) > ns->tbl_entries) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* the data pointer is walked with a 32-bit length */
    if (xfer_len > UINT32_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (dma_read_prp(n, (uint8_t *)&ns->tbl[slba], xfer_len, prp1, prp2)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    return NVME_SUCCESS;
}

static uint16_t oc12_bbt_get(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeNamespace *ns;
    Oc12Ctrl *ln = n->oc12_ctrl;
    Oc12IdGroup *c = &ln->id_ctrl.groups[0];
    Oc12BbtGet *bbt_cmd = (Oc12BbtGet*)cmd;

    uint32_t nsid = le32_to_cpu(bbt_cmd->nsid);
    uint64_t prp1 = le64_to_cpu(bbt_cmd->prp1);
    uint64_t prp2 = le64_to_cpu(bbt_cmd->prp2);
    uint64_t ppa = le64_to_cpu(bbt_cmd->spba);
    int blks_per_lun = le16_to_cpu(c->num_blk) * c->num_pln;
    int lun, ch, lunid;
    Oc12Bbt *bbt;
    int ret = NVME_SUCCESS;

    if (nsid == 0 || nsid > n->num_namespaces) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    ns = &n->namespaces[nsid - 1];
    /*
     * The table is one entry per lun, and the lun comes out of the address the
     * host supplied. Nothing checked it, so an address outside the geometry
     * read a pointer from past the end of that array and then transferred
     * whatever it pointed at back to the host.
     */
    if (!oc12_ppa_in_geometry(ln, ppa)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    ch = (ppa & ln->ppaf.ch_mask) >> ln->ppaf.ch_offset;
    lun = (ppa & ln->ppaf.lun_mask) >> ln->ppaf.lun_offset;
    lunid = ch * c->num_lun + lun;
    bbt = ns->bbtbl[lunid];

    if (dma_read_prp(n, (uint8_t*)bbt, sizeof(Oc12Bbt) + blks_per_lun,
                          prp1, prp2)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    return ret;
}

/*
 * Set the entry for the block and plane in @ppa, in the layout Get Bad Block
 * Table reports, and keep the counts in the table header in step.
 */
static void oc12_bbt_update(Oc12Ctrl *ln, NvmeNamespace *ns, uint64_t ppa,
                            uint8_t value)
{
    Oc12IdGroup *c = &ln->id_ctrl.groups[0];
    Oc12Bbt *bbt = ns->bbtbl[PPA_CH(ln, ppa) * c->num_lun + PPA_LUN(ln, ppa)];
    uint32_t fact = 0;
    uint32_t grown = 0;
    uint32_t dresv = 0;
    uint32_t hresv = 0;
    uint32_t i;

    *oc12_bbt_entry(ln, ns, ppa, PPA_PLN(ln, ppa)) = value;
    for (i = 0; i < (uint32_t)le16_to_cpu(c->num_blk) * c->num_pln; i++) {
        fact += !!(bbt->blk[i] & OC12_BBT_FACTORY);
        grown += !!(bbt->blk[i] & OC12_BBT_GROWN);
        dresv += !!(bbt->blk[i] & OC12_BBT_DEVICE);
        hresv += !!(bbt->blk[i] & OC12_BBT_HOST);
    }
    bbt->tfact = cpu_to_le32(fact);
    bbt->tgrown = cpu_to_le32(grown);
    bbt->tdresv = cpu_to_le32(dresv);
    bbt->thresv = cpu_to_le32(hresv);
}

static uint16_t oc12_bbt_set(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeNamespace *ns;
    Oc12Ctrl *ln = n->oc12_ctrl;
    Oc12BbtSet *bbt_cmd = (Oc12BbtSet *)cmd;
    uint32_t nsid = le32_to_cpu(bbt_cmd->nsid);
    uint32_t nlb = le16_to_cpu(bbt_cmd->nlb) + 1;
    uint64_t spba = le64_to_cpu(bbt_cmd->spba);
    uint8_t value = bbt_cmd->value;
    uint64_t *ppas;
    uint32_t i;

    if (nsid == 0 || nsid > n->num_namespaces) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    ns = &n->namespaces[nsid - 1];

    /*
     * Both indexes below come from the address the host supplied, and neither
     * was checked: an address outside the geometry picked a pointer from past
     * the end of the per-lun table and then wrote the host's byte through it.
     */
    if (nlb == 1) {
        bool resume;

        if (!oc12_ppa_in_geometry(ln, spba)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        resume = nvme_pause_pollers(n);
        oc12_bbt_update(ln, ns, spba, value);
        nvme_resume_pollers(n, resume);
        return NVME_SUCCESS;
    }

    /* same short list as the erase path above */
    if (nlb > ln->params.max_sec_per_rq) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    ppas = g_new0(uint64_t, nlb);
    if (nvme_addr_read(n, spba, ppas, nlb * sizeof(*ppas))) {
        g_free(ppas);
        return NVME_DATA_TRAS_ERROR | NVME_DNR;
    }

    for (i = 0; i < nlb; i++) {
        le64_to_cpus(&ppas[i]);
        if (!oc12_ppa_in_geometry(ln, ppas[i])) {
            g_free(ppas);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    {
        bool resume = nvme_pause_pollers(n);

        for (i = 0; i < nlb; i++) {
            oc12_bbt_update(ln, ns, ppas[i], value);
        }
        nvme_resume_pollers(n, resume);
    }

    g_free(ppas);
    return NVME_SUCCESS;
}

static int oc12_read_tbls(FemuCtrl *n)
{
    for (uint32_t i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        uint64_t tbl_size = oc12_tbl_size(ns);
        femu_debug("tbl_size=%" PRIu64 "\n", tbl_size);
        assert(tbl_size);
    }

    return 0;
}

static uint16_t oc12_admin_cmd(FemuCtrl *n, NvmeCmd *cmd)
{
    switch (cmd->opcode) {
    case OC12_ADM_CMD_IDENTITY:
        femu_debug("oc12_cmd_identity\n");
        return oc12_identity(n, cmd);
    case OC12_ADM_CMD_GET_L2P_TBL:
        femu_debug("oc12_get_l2p_tbl\n");
        return oc12_get_l2p_tbl(n, cmd);
    case OC12_ADM_CMD_GET_BB_TBL:
        femu_debug("oc12_get_bb_tbl\n");
        return oc12_bbt_get(n, cmd);
    case OC12_ADM_CMD_SET_BB_TBL:
        femu_debug("oc12_set_bb_tbl\n");
        return oc12_bbt_set(n, cmd);
    default:
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
}

static uint16_t oc12_erase_async(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                 NvmeRequest *req)
{
    Oc12Ctrl *ln = n->oc12_ctrl;
    Oc12RwCmd *dm = (Oc12RwCmd *)cmd;
    uint32_t nlb = le16_to_cpu(dm->nlb) + 1;
    uint64_t psl[UINT8_MAX]; /* max_sec_per_rq is an eight-bit count */
    uint16_t err;
    uint32_t i;

    if (nlb > ln->params.max_sec_per_rq) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    err = oc12_read_ppa_list(n, dm, psl, nlb);
    if (err) {
        return err;
    }
    for (i = 0; i < nlb; i++) {
        if (!oc12_ppa_in_geometry(ln, psl[i])) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    err = oc12_check_bad_blocks(ln, ns, req, psl, nlb,
                                le16_to_cpu(dm->control));
    if (err) {
        return err;
    }

    req->slba = psl[0];
    oc12_advance_status(n, req, psl, nlb);

    {
        bool multi = (le16_to_cpu(dm->control) & 3) != Oc12PMODE_SNGL;
        bool once = n->oc_params.oc12_write_once;

        QEMU_LOCK_GUARD(&ln->program_lock);
        for (i = 0; i < nlb; i++) {
            oc12_record_erase(ln, psl[i], multi, once);
        }
    }

    return NVME_SUCCESS;
}

static void oc12_init_id_ctrl(Oc12Ctrl *ln)
{
    Oc12IdCtrl *ln_id = &ln->id_ctrl;

    ln_id->ver_id = 1;
    ln_id->dom = 0;
    ln_id->vmnt = 0;
    ln_id->cgrps = 1;
    /* Bad-block management is supported; hybrid commands are not. */
    ln_id->cap = cpu_to_le32(0x1);

    /* Addr format: CHANNEL | LUN | BLOCK | PAGE | PLANE | SECTOR */
    ln_id->ppaf.sect_offset = 0;
    ln_id->ppaf.sect_len    = qemu_fls(ln->params.sec_per_pg - 1);
    ln_id->ppaf.pln_offset  = ln_id->ppaf.sect_offset + ln_id->ppaf.sect_len;
    ln_id->ppaf.pln_len     = qemu_fls(ln->params.num_pln - 1);
    ln_id->ppaf.pg_offset   = ln_id->ppaf.pln_offset + ln_id->ppaf.pln_len;
    ln_id->ppaf.pg_len      = qemu_fls(ln->params.pgs_per_blk - 1);
    ln_id->ppaf.blk_offset  = ln_id->ppaf.pg_offset + ln_id->ppaf.pg_len;
    ln_id->ppaf.blk_len     =
        qemu_fls(le16_to_cpu(ln->id_ctrl.groups[0].num_blk) - 1);
    ln_id->ppaf.lun_offset  = ln_id->ppaf.blk_offset + ln_id->ppaf.blk_len;
    ln_id->ppaf.lun_len     = qemu_fls(ln->params.num_lun - 1);
    ln_id->ppaf.ch_offset   = ln_id->ppaf.lun_offset + ln_id->ppaf.lun_len;
    ln_id->ppaf.ch_len      = qemu_fls(ln->params.num_ch - 1);
}

static int oc12_init_meta(FemuCtrl *n, Oc12Ctrl *ln)
{
    /* Internal meta (state: ERASED / WRITTEN) */
    ln->int_meta_size = 4;

    /*
     * Internal meta are the first "ln->int_meta_size" bytes
     * Then comes the tgt_oob_len which is the following ln->param.sos bytes
     */
    ln->meta_len    = ln->int_meta_size + ln->params.sos;
    /* 64-bit: 20 bytes per sector passed INT_MAX near 51 GiB */
    ln->meta_tbytes = (uint64_t)ln->meta_len * ln->params.total_secs;

    /* Coperd: we put all the meta data into this buffer */
    femu_debug("Allocating OOB: %.1f MB\n", ln->meta_tbytes / 1024 / 1024.0);
    ln->meta_buf = g_try_malloc0(ln->meta_tbytes);
    if (!ln->meta_buf) {
        femu_err("ocssd: cannot allocate %" PRIu64 " bytes of OOB metadata\n",
                 ln->meta_tbytes);
        return -1;
    }
    femu_mem_charge(&n->mem, FEMU_MEM_MEDIA, ln->meta_tbytes);

    return 0;
}

/* charge @ns for its translation and bad block tables */
static void oc12_mem_charge(FemuCtrl *n, NvmeNamespace *ns)
{
    Oc12IdGroup *c = &n->oc12_ctrl->id_ctrl.groups[0];
    uint64_t luns = (uint64_t)c->num_ch * c->num_lun;
    uint64_t now[FEMU_MEM__MAX] = { 0 };

    now[FEMU_MEM_MAPPING] = ns->tbl ? oc12_tbl_size(ns) : 0;
    if (ns->bbtbl) {
        now[FEMU_MEM_MEDIA] = luns * (sizeof(Oc12Bbt *) + sizeof(Oc12Bbt) +
                                      (uint64_t)le16_to_cpu(c->num_blk) *
                                      c->num_pln);
    }
    nvme_ns_mem_mode(ns, now);
}

static int oc12_init_bbtbl(FemuCtrl *n, NvmeNamespace *ns)
{
    Oc12Ctrl *ln = n->oc12_ctrl;
    Oc12IdGroup *c = &ln->id_ctrl.groups[0];
    uint32_t nr_tt_luns;
    uint32_t blks_per_lun;
    int ret = 0;
    int i;

    nr_tt_luns = c->num_ch * c->num_lun;
    blks_per_lun = le16_to_cpu(c->num_blk) * c->num_pln;
    ns->bbtbl = g_malloc0(sizeof(Oc12Bbt *) * nr_tt_luns);

    for (i = 0; i < nr_tt_luns; i++) {
        /* Coperd: init per-lun bbtbl */
        Oc12Bbt *bbt = g_malloc0(sizeof(Oc12Bbt) + blks_per_lun);
        bbt->tblid[0] = 'B';
        bbt->tblid[1] = 'B';
        bbt->tblid[2] = 'L';
        bbt->tblid[3] = 'T';
        bbt->verid    = cpu_to_le16(1);
        bbt->tblks    = cpu_to_le32(blks_per_lun);
        ns->bbtbl[i]  = bbt;
    }

    return ret;
}

static uint64_t *oc12_tl_lun_avail(void *opaque, const NandLoc *loc)
{
    Oc12Ctrl *ln = ((FemuCtrl *)opaque)->oc12_ctrl;

    return &ln->lun_avail[loc->ch * ln->num_lun + loc->lun].avail;
}

static uint64_t *oc12_tl_ch_avail(void *opaque, uint32_t ch)
{
    return &((FemuCtrl *)opaque)->oc12_ctrl->ch_avail[ch].avail;
}

static const NandTimelineOps oc12_timeline_ops = {
    .bus_grow   = oc_charge_media,
    .ch_avail   = oc12_tl_ch_avail,
    .lun_avail  = oc12_tl_lun_avail,
    .lock_lun   = oc_channel_lock,
    .unlock_lun = oc_channel_unlock,
};

/* Copy this flash type's page, erase and transfer times into the media. */
static void oc12_fill_timing(FemuCtrl *n, NandMediaTiming *t)
{
    int ft = n->flash_type;
    int p;

    QEMU_BUILD_BUG_ON(NAND_MEDIA_MAX_PGTYPE != MAX_FLASH_TYPE);
    QEMU_BUILD_BUG_ON(NAND_MEDIA_MAX_FLASH != MAX_FLASH_TYPE);
    for (p = 0; p < MAX_FLASH_TYPE; p++) {
        t->rd_table_ns[ft][p] = n->oc_pg_rd_lat[p];
        t->wr_table_ns[ft][p] = n->oc_pg_wr_lat[p];
    }
    t->er_table_ns[ft] = n->oc_blk_er_lat;
    t->page_xfer_ns = n->oc_chnl_pg_xfer_lat;
}

/*
 * Open-Channel 1.2 charges each LUN its page-type time after whatever it is
 * busy with. With oc12_channel_timing on, a program first moves its sectors
 * over the channel and a read's data-out is booked in the window after its
 * array time, with no cap on queued reads; off, the bus costs nothing.
 */
static bool oc12_media_init(FemuCtrl *n)
{
    Oc12Ctrl *ln = n->oc12_ctrl;
    NandMediaConfig cfg = {0};
    size_t nchips = (size_t)n->oc_params.num_ch * n->oc_params.num_lun;

    ln->num_lun = n->oc_params.num_lun;
    ln->lun_avail = g_try_new0(OcTimelineSlot, nchips);
    ln->ch_avail = g_try_new0(OcTimelineSlot, n->oc_params.num_ch);
    if (!ln->lun_avail || !ln->ch_avail) {
        g_clear_pointer(&ln->lun_avail, g_free);
        g_clear_pointer(&ln->ch_avail, g_free);
        return false;
    }
    oc12_fill_timing(n, &cfg.timing);
    cfg.policy.use_flat_timing = false;
    cfg.flash_row = n->flash_type;
    cfg.timeline = &oc12_timeline_ops;
    if (!oc_media_init(n, &ln->media, &cfg, n->oc_params.channel_timing)) {
        g_clear_pointer(&ln->lun_avail, g_free);
        g_clear_pointer(&ln->ch_avail, g_free);
        return false;
    }
    return true;
}

/* Vendor command 0xEE changed the times this mode charges. */
void oc12_refresh_timing(FemuCtrl *n)
{
    Oc12Ctrl *ln = n->oc12_ctrl;

    if (ln) {
        oc12_fill_timing(n, &ln->media.cfg.timing);
    }
}

/* Pass-along the parameters from command line */
static int oc12_init_params(FemuCtrl *n)
{
    Oc12Ctrl *ln;
    Oc12Params *lps;

    ln = n->oc12_ctrl;
    lps = &ln->params;

    lps->sec_size = n->oc_params.sec_size;
    lps->sec_per_pg = n->oc_params.secs_per_pg;
    lps->pgs_per_blk = n->oc_params.pgs_per_blk;
    lps->max_sec_per_rq = n->oc_params.max_sec_per_rq;
    lps->num_ch = n->oc_params.num_ch;
    lps->num_lun = n->oc_params.num_lun;
    lps->num_pln = n->oc_params.num_pln;
    lps->sos = n->oc_params.sos;

    return 0;
}

static int oc12_init_more(FemuCtrl *n, Error **errp)
{
    Oc12Ctrl *ln;
    Oc12IdGroup *c;
    NvmeNamespace *ns;
    struct Oc12IdAddrFormat *ppaf;
    Oc12Params *lps;
    uint64_t chnl_blks;
    uint64_t blks_per_lun;
    int ret = 0;
    int i;

    ln = n->oc12_ctrl = g_malloc0(sizeof(Oc12Ctrl));
    qemu_mutex_init(&ln->program_lock);
    ppaf = &ln->id_ctrl.ppaf;
    lps = &ln->params;

    oc12_init_params(n);

    /*
     * These used to print and carry on, and the failures further down returned
     * an error nobody looked at, so the device realized with an address format
     * of all zeroes and no bad block table. Every address then decoded to the
     * first sector and the first bad block table command dereferenced a null
     * pointer. Refuse the device instead.
     */
    if (lps->mtype != 0) {
        error_setg(errp, "FEMU ocssd: only NAND flash memory is supported");
        return -1;
    }
    if (lps->num_pln > 4 || lps->num_pln == 3) {
        error_setg(errp, "FEMU ocssd: lnum_pln must be 1, 2 or 4, got %d",
                   lps->num_pln);
        return -1;
    }

    set_latency(n);
    if (!oc12_media_init(n)) {
        error_setg(errp, "FEMU ocssd: cannot allocate NAND timing state");
        return -1;
    }

    for (i = 0; i < n->num_namespaces; i++) {
        ns = &n->namespaces[i];

        chnl_blks = ns->ns_blks / (lps->sec_per_pg * lps->pgs_per_blk *
                                   lps->num_ch);

        femu_debug("chnl_blks=%"PRIu64",ns_blks=%"PRIu64",sec_per_pg=%d,"
                   "pgs_per_blk=%d\n", chnl_blks, ns->ns_blks, lps->sec_per_pg,
                   lps->pgs_per_blk);

        c = &ln->id_ctrl.groups[0];
        c->mtype = lps->mtype;
        c->fmtype = lps->fmtype;
        c->num_ch = lps->num_ch;
        c->num_lun = lps->num_lun;
        c->num_pln = lps->num_pln;

        /*
         * The count is reported in a 16 bit field, so it has to fit in one:
         * passing a 64 bit value through the byte swap before dividing silently
         * described a fraction of the media on a large device, and gave the
         * wrong answer on a big-endian host for any size.
         */
        blks_per_lun = chnl_blks / ((uint64_t)c->num_lun * c->num_pln);
        if (!blks_per_lun || blks_per_lun > UINT16_MAX) {
            error_setg(errp, "FEMU ocssd: the geometry gives %" PRIu64
                       " blocks per lun; it must be in [1, %u]",
                       blks_per_lun, UINT16_MAX);
            return -1;
        }
        c->num_blk = cpu_to_le16((uint16_t)blks_per_lun);
        c->num_pg = cpu_to_le16(lps->pgs_per_blk);
        c->csecs = cpu_to_le16(lps->sec_size);
        c->fpg_sz = cpu_to_le16(lps->sec_size * lps->sec_per_pg);
        c->sos = cpu_to_le16(lps->sos);

        femu_debug("num_ch=%d,num_lun=%d,num_pln=%d,num_blk=%d,num_pg=%d,"
                   "pg_sz=%d,sos=%d,csecs=%d\n", c->num_ch, c->num_lun,
                   c->num_pln, c->num_blk, c->num_pg, c->fpg_sz, c->sos,
                   c->csecs);

        c->trdt = cpu_to_le32(40000);
        c->trdm = cpu_to_le32(80000);
        c->tprt = cpu_to_le32(1500000);
        c->tprm = cpu_to_le32(3700000);
        c->tbet = cpu_to_le32(6000000);
        c->tbem = cpu_to_le32(20000000);

        switch (c->num_pln) {
        case 1:
            c->mpos = cpu_to_le32(0x10101); /* single plane */
            break;
        case 2:
            c->mpos = cpu_to_le32(0x20202); /* dual plane */
            break;
        case 4:
            c->mpos = cpu_to_le32(0x40404); /* quad plane */
            break;
        default:
            error_setg(errp, "FEMU ocssd: unsupported NAND plane count %d",
                       c->num_pln);
            return -1;
        }

        /* sector counts and address strides are 32-bit fields */
        if (ns->ns_blks > UINT32_MAX) {
            error_setg(errp, "FEMU ocssd: OCSSD 1.2 addresses at most %" PRIu64
                       " sectors, the namespace has %" PRIu64
                       "; lower devsz_mb", (uint64_t)UINT32_MAX, ns->ns_blks);
            return -1;
        }

        c->cpar = cpu_to_le16(0);
        c->mccap = 1;
        ret = oc12_init_bbtbl(n, ns);
        if (ret) {
            error_setg(errp, "FEMU ocssd: could not build the bad block table");
            return ret;
        }

        /* calculated values */
        lps->sec_per_pl = lps->sec_per_pg * c->num_pln;
        lps->sec_per_blk = lps->sec_per_pl * lps->pgs_per_blk;
        lps->sec_per_lun = lps->sec_per_blk * le16_to_cpu(c->num_blk);
        lps->sec_per_ch = lps->sec_per_lun * c->num_lun;
        lps->total_secs = lps->sec_per_ch * c->num_ch;

        femu_debug("sec_per_pl=%d,sec_per_blk=%d,sec_per_lun=%d,total_secs=%d\n",
                   lps->sec_per_pl, lps->sec_per_blk, lps->sec_per_lun,
                   lps->total_secs);

        /* Calculated unit values for ordering */
        lps->pl_units = lps->sec_per_pg;
        lps->pg_units = lps->pl_units * c->num_pln;
        lps->blk_units = lps->pg_units * lps->pgs_per_blk;
        lps->lun_units = lps->blk_units * le16_to_cpu(c->num_blk);
        lps->ch_units = lps->lun_units * c->num_lun;
        lps->total_units = lps->ch_units * c->num_ch;

        femu_debug("pl_units=%d,pg_units=%d,blk_units=%d,lun_units=%d,"
                   "ch_units=%d,total_units=%d\n", lps->pl_units, lps->pg_units,
                   lps->blk_units, lps->lun_units, lps->ch_units,
                   lps->total_units);

        oc12_init_id_ctrl(ln);

        /* Address format: CH | LUN | BLK | PG | PL | SEC */
        ln->ppaf.sec_offset = ppaf->sect_offset;
        ln->ppaf.pln_offset = ppaf->pln_offset;
        ln->ppaf.pg_offset  = ppaf->pg_offset;
        ln->ppaf.blk_offset = ppaf->blk_offset;
        ln->ppaf.lun_offset = ppaf->lun_offset;
        ln->ppaf.ch_offset  = ppaf->ch_offset;

        /* Address component selection MASK */
        ln->ppaf.sec_mask =
            ((1ULL << ppaf->sect_len) - 1) << ln->ppaf.sec_offset;
        ln->ppaf.pln_mask =
            ((1ULL << ppaf->pln_len) - 1) << ln->ppaf.pln_offset;
        ln->ppaf.pg_mask =
            ((1ULL << ppaf->pg_len) - 1) << ln->ppaf.pg_offset;
        ln->ppaf.blk_mask =
            ((1ULL << ppaf->blk_len) - 1) << ln->ppaf.blk_offset;
        ln->ppaf.lun_mask =
            ((1ULL << ppaf->lun_len) - 1) << ln->ppaf.lun_offset;
        ln->ppaf.ch_mask =
            ((1ULL << ppaf->ch_len) - 1) << ln->ppaf.ch_offset;

        ns->tbl_entries = ns->ns_blks;
        if (ns->tbl) {
            qemu_vfree(ns->tbl);
        }
        /* 8 bytes per sector: a 32-bit size wrapped to 0 at 256 GiB */
        ns->tbl = qemu_try_memalign(4096, oc12_tbl_size(ns));
        if (!ns->tbl) {
            error_setg(errp, "FEMU ocssd: cannot allocate the %" PRIu64
                       " MiB translation table", oc12_tbl_size(ns) / MiB);
            return -1;
        }
        oc12_tbl_initialize(ns);
        oc12_mem_charge(n, ns);
    }

    init_nand_flash(n);

    ret = oc12_init_meta(n, ln);
    if (ret) {
        error_setg(errp, "FEMU ocssd: could not build the metadata area");
        return ret;
    }

    ret = (n->oc12_ctrl->read_l2p_tbl) ? oc12_read_tbls(n) : 0;
    if (ret) {
        error_setg(errp, "FEMU ocssd: could not read the translation tables");
        return ret;
    }

    return 0;
}

static void oc12_exit(FemuCtrl *n)
{
    Oc12Ctrl *ln = n->oc12_ctrl;
    int i;

    g_clear_pointer(&n->oc12_trace, g_free);

    /*
     * Everything the setup allocated: the per-lun bad block tables, the
     * translation table of each namespace and the metadata area. None of it was
     * released, so each add and remove of the device cost tens of megabytes.
     */
    for (i = 0; ln && n->namespaces && i < n->num_namespaces; i++) {
        static const uint64_t none[FEMU_MEM__MAX];
        NvmeNamespace *ns = &n->namespaces[i];
        Oc12IdGroup *c = &ln->id_ctrl.groups[0];
        int nr_luns = c->num_ch * c->num_lun;
        int j;

        nvme_ns_mem_mode(ns, none);
        for (j = 0; ns->bbtbl && j < nr_luns; j++) {
            g_free(ns->bbtbl[j]);
        }
        g_free(ns->bbtbl);
        ns->bbtbl = NULL;
        qemu_vfree(ns->tbl);
        ns->tbl = NULL;
        ns->tbl_entries = 0;
    }

    if (ln) {
        if (ln->meta_buf) {
            femu_mem_release(&n->mem, FEMU_MEM_MEDIA, ln->meta_tbytes);
        }
        qemu_mutex_destroy(&ln->program_lock);
        g_free(ln->meta_buf);
        ln->meta_buf = NULL;
        oc_media_exit(n, &ln->media);
        g_clear_pointer(&ln->lun_avail, g_free);
        g_clear_pointer(&ln->ch_avail, g_free);
    }
    g_free(n->oc12_ctrl);
    n->oc12_ctrl = NULL;
}

static uint16_t oc12_io_cmd(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                            NvmeRequest *req)
{
    /* PRPs only, as for 2.0: a descriptor read as PRPs is a wrong address */
    if ((cmd->opcode == OC12_CMD_READ || cmd->opcode == OC12_CMD_WRITE) &&
        cmd->psdt != NVME_PSDT_PRP) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    switch (cmd->opcode) {
    case NVME_CMD_READ:
    case NVME_CMD_WRITE:
        return NVME_INVALID_OPCODE | NVME_DNR;
    case OC12_CMD_READ:
    case OC12_CMD_WRITE:
        return oc12_rw(n, ns, cmd, req);
    case OC12_CMD_ERASE:
        return oc12_erase_async(n, ns, cmd, req);
    default:
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
}

static void oc12_set_ctrl_str(FemuCtrl *n, NvmeNamespace *ns)
{
    static int fsid_voc12 = 0;
    const char *vocssd12_mn = "FEMU OpenChannel-SSD Controller (v1.2)";
    const char *vocssd12_sn   = "vOCSSD";

    nvme_set_ctrl_name(n, ns, vocssd12_mn, vocssd12_sn, &fsid_voc12);
}

static void oc12_init(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{
    (void)ns;

    int i;

    /* oc12_init_more() initializes controller state and all namespaces once */
    if (n->oc12_ctrl) {
        return;
    }

    /* Guest page addresses index the selected NAND page-type table. */
    if (n->flash_type < SLC || n->flash_type > QLC ||
        n->oc_params.pgs_per_blk > MAX_SUPPORTED_PAGES_PER_BLOCK) {
        error_setg(errp, "OC 1.2 requires SLC, MLC, TLC or QLC and at most "
                   "%u pages per block", MAX_SUPPORTED_PAGES_PER_BLOCK);
        return;
    }
    if (n->oc_params.channel_timing && n->bb_params.ch_xfer_lat < 0) {
        error_setg(errp, "OC 1.2 ch_xfer_lat must be nonnegative");
        return;
    }

    if (!oc_timing_geometry_ok(n, errp)) {
        return;
    }

    NVME_CAP_SET_OC(n->bar.cap, 1);
    if (!n->ns_mgmt) {
        oc12_set_ctrl_str(n, ns);
    }

    for (i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *cur_ns = &n->namespaces[i];
        NvmeIdNs *id_ns = &cur_ns->id_ns;
        id_ns->vs[0] = 0x1;
    }

    if (oc12_init_more(n, errp)) {
        return;
    }
}

const FemuExtCtrlOps femu_ocssd12_ext_ops = {
    .name           = "ocssd12",
    .init_ctrl_name = oc12_set_ctrl_str,
    .init           = oc12_init,
    .exit           = oc12_exit,
    .admin_cmd      = oc12_admin_cmd,
    .io_cmd         = oc12_io_cmd,
};

