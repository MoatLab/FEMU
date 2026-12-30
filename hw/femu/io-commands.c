/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Namespace admission, payload mapping and command execution. */
#include "qemu/osdep.h"
#include "nvme.h"
#include "dsa-copy.h"
#include "nvme-pi.h"
#include "nvme-opal.h"
#include "csd/csd.h"
#include "kvssd/kvssd.h"
#include "femu-plugin-loader.h"
#include "trace.h"

static bool nvme_rw_rawmap(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                           NvmeRequest *req, uint64_t slba, uint32_t nlb,
                           uint64_t data_offset, uint32_t data_size)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint64_t off1 = prp1 & (n->page_size - 1);
    uint64_t len0 = MIN((uint64_t)data_size, n->page_size - off1);
    uint64_t rem = data_size - len0;
    uint8_t *h0, *h1;
    bool need_lock;

    if (!prp1 || (prp1 & 0x3) || rem > n->page_size ||
        (rem && (!prp2 || (prp2 & (n->page_size - 1))))) {
        return false;
    }
    h0 = hiops_gpa_hva(n, prp1, len0, NULL);
    h1 = rem ? hiops_gpa_hva(n, prp2, rem, NULL) : (uint8_t *)1;
    if (!h0 || !h1) {
        return false;
    }
    need_lock = !((NOSSD(n) || BBSSD(n)) && !n->cxl_dev &&
                  !n->sriov_max_vfs && !n->sriov_is_vf &&
                  !nvme_ns_shared(n) && !n->persist_file &&
                  !n->fused_cw && !n->migratable) &&
                (n->nr_pollers > 1 || n->cxl_dev || n->sriov_max_vfs ||
                 n->sriov_is_vf || nvme_ns_shared(n));
    if (unlikely(n->hiops_dsa) && !req->is_write && BBSSD(n) && n->dsa_ctx &&
        n->mbe && n->mbe->logical_space &&
        !need_lock &&
        (!n->dsa_min_copy || data_size >= n->dsa_min_copy)) {
        int pidx = (req->sq->sqid - 1) % n->nr_pollers + 1;
        DsaCopyCtx *dc = n->dsa_ctx[pidx];
        int nseg = rem ? 2 : 1;

        if (dsa_copy_take(dc) && dsa_copy_begin(dc, nseg)) {
            uint8_t *mb = (uint8_t *)n->mbe->logical_space + data_offset;

            qatomic_set(&req->dsa_pending, true);
            dsa_copy_add(dc, h0, mb, (uint32_t)len0);
            if (rem) {
                dsa_copy_add(dc, h1, mb + len0, (uint32_t)rem);
            }
            dsa_copy_attach_req(dc, req);
            req->slba = slba;
            req->nlb = nlb;
            req->status = NVME_SUCCESS;
            return true;
        }
    }
    if (backend_rw_raw(n->mbe, data_offset, h0, len0, h1, rem,
                       req->is_write, need_lock)) {
        return false;
    }
    req->slba = slba;
    req->nlb = nlb;
    req->status = NVME_SUCCESS;
    if (req->is_write) {
        nvme_mark_written(ns, slba, nlb);
        if (n->subsys && n->subsys->endgrp.fdp.enabled) {
            req->fdp_dspec = le16_to_cpu(rw->dspec);
            req->fdp_dtype = (le16_to_cpu(rw->control) >> 4) & 0xF;
            nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec,
                                nlb, true);
        }
    }
    return true;
}

static uint16_t nvme_rw_map(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                            NvmeRequest *req, FemuBlockMap *map, uint32_t len)
{
    uint16_t status = femu_map_blocks(n, cmd, map, len);

    if (status) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, status & ~NVME_DNR,
                            offsetof(NvmeRwCmd, prp1), 0, ns->id,
                            cmd->opcode, ns->csi);
    }
    return status;
}

/*
 * Extended LBAs (NVM 1.2, 2.1.4.1): each block's metadata follows its data in
 * the host buffer, so the transfer is nlb * (block + ms) bytes, split between
 * the two stores. A write takes the whole buffer before storing any of it,
 * and both directions hold the metadata lock so a block's pair stays together.
 */
static uint16_t nvme_rw_extended(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                 NvmeRequest *req, uint64_t slba, uint32_t nlb,
                                 uint64_t data_offset)
{
    uint16_t ms = nvme_ns_ms(ns);
    uint64_t ds = 1ULL << NVME_ID_NS_LBADS(ns);
    uint64_t unit = ds + ms;
    uint64_t len = (uint64_t)nlb * unit;
    uint8_t *data = (uint8_t *)n->mbe->logical_space + data_offset;
    g_autofree uint8_t *buf = NULL;
    uint16_t status;
    uint32_t i;

    /*
     * The data pointer is walked with a 32-bit length; without MDTS the
     * interleaved total can pass it where the data alone does not.
     */
    if (len > UINT32_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    buf = g_malloc(len);
    if (req->is_write) {
        status = dma_write_cmd_exact(n, cmd, buf, len);
        if (status) {
            return status;
        }
        qemu_mutex_lock(&ns->mdata_lock);
        backend_lock_range(n->mbe, data_offset, nlb * ds);
        for (i = 0; i < nlb; i++) {
            memcpy(data + i * ds, buf + i * unit, ds);
            memcpy(ns->mdata + (slba + i) * ms, buf + i * unit + ds, ms);
        }
        nvme_mark_written(ns, slba, nlb);
        backend_unlock_range(n->mbe, data_offset, nlb * ds);
        qemu_mutex_unlock(&ns->mdata_lock);
    } else {
        qemu_mutex_lock(&ns->mdata_lock);
        backend_lock_range_ro(n->mbe, data_offset, nlb * ds);
        for (i = 0; i < nlb; i++) {
            memcpy(buf + i * unit, data + i * ds, ds);
            memcpy(buf + i * unit + ds, ns->mdata + (slba + i) * ms, ms);
        }
        backend_unlock_range_ro(n->mbe, data_offset, nlb * ds);
        qemu_mutex_unlock(&ns->mdata_lock);
        status = dma_read_cmd_exact(n, cmd, buf, len);
        if (status) {
            return status;
        }
    }

    req->slba = slba;
    req->nlb = nlb;
    req->status = NVME_SUCCESS;
    return NVME_SUCCESS;
}

static uint16_t nvme_rw_transfer(FemuCtrl *n, NvmeNamespace *ns,
                                 NvmeCmd *cmd, NvmeRequest *req)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    FemuBlockMap map;
    uint16_t ctrl = le16_to_cpu(rw->control);
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint64_t slba = le64_to_cpu(rw->slba);
    const uint8_t lba_index = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    const uint16_t ms = le16_to_cpu(ns->id_ns.lbaf[lba_index].ms);
    const uint8_t data_shift = ns->id_ns.lbaf[lba_index].lbads;
    uint64_t data_size = (uint64_t)nlb << data_shift;
    /*
     * Namespace LBAs start at zero. Add the namespace's backend offset to
     * keep the ranges disjoint. The first namespace has offset zero.
     */
    uint64_t data_offset = ns->backend_offset + (slba << data_shift);
    uint64_t meta_size = nlb * ms;
    /* interleaved metadata counts towards the transfer, and so MDTS */
    bool extended = meta_size && NVME_ID_NS_FLBAS_EXTENDED(ns->id_ns.flbas);
    uint64_t mptr = le64_to_cpu(rw->mptr);
    g_autofree uint8_t *mbuf = NULL;
    uint64_t elba = slba + nlb;
    uint16_t err;
    int ret;

    req->is_write = (rw->opcode == NVME_CMD_WRITE) ? 1 : 0;
    if (req->is_write) {
        nvme_note_user_write(n);
    }

    if (n->streams && ns->streams_enabled && req->is_write &&
        ((ctrl >> 4) & 15) > 1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (req->is_write && nvme_dp_dtype_invalid(ns, (ctrl >> 4) & 15)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (femu_pi_type(ns) && ms == femu_pi_size(ns) &&
        (ctrl & NVME_RW_PRINFO_PRACT)) {
        extended = false;
    }
    err = femu_nvme_rw_check_req(n, ns, cmd, req, slba, elba, nlb, ctrl,
                                 extended ? data_size + meta_size : data_size,
                                 meta_size);
    if (err) {
        return err;
    }

    if (n->power_loss && req->is_write) {
        uint8_t *data = g_malloc(data_size);

        err = dma_write_cmd_exact(n, cmd, data, data_size);
        if (err) {
            g_free(data);
            return err;
        }
        req->write_data = data;
        req->slba = slba;
        req->nlb = nlb;
        return NVME_SUCCESS;
    }

    if (n->power_loss) {
        req->slba = slba;
        req->nlb = nlb;
        backend_lock_range_ro(n->mbe, data_offset, data_size);
        err = dma_read_cmd_exact(n, cmd,
                                 (uint8_t *)n->mbe->logical_space + data_offset,
                                 data_size);
        backend_unlock_range_ro(n->mbe, data_offset, data_size);
        return err;
    }

    if (femu_pi_type(ns)) {
        return femu_pi_rw(n, ns, cmd, req);
    }
    if (extended) {
        return nvme_rw_extended(n, ns, cmd, req, slba, nlb, data_offset);
    }

    /*
     * Separate metadata travels through one contiguous, dword aligned buffer
     * at MPTR, whichever way the data does; only PSDT 10b would make MPTR an
     * SGL descriptor, and that is not offered. A write's metadata is taken
     * before any data moves and stored only once the data is, so a bad MPTR
     * leaves the blocks as they were rather than new data with old metadata.
     */
    if (meta_size) {
        if (cmd->psdt == NVME_PSDT_SGL_MPTR_SGL || (mptr & 0x3)) {
            nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_INVALID_FIELD,
                                offsetof(NvmeRwCmd, mptr), 0, ns->id,
                                cmd->opcode, ns->csi);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (req->is_write) {
            /*
             * Take all of both before storing either: a transfer that fails
             * part way must leave the blocks as they were, data and metadata.
             */
            g_autofree uint8_t *dbuf = g_malloc(data_size);

            mbuf = g_malloc(meta_size);
            if (femu_dma_read(n, mptr, mbuf, meta_size)) {
                return NVME_DATA_TRAS_ERROR | NVME_DNR;
            }
            err = dma_write_cmd_exact(n, cmd, dbuf, data_size);
            if (err) {
                return err;
            }
            nvme_store_with_metadata(ns, slba, nlb, dbuf, mbuf);
            req->slba = slba;
            req->nlb = nlb;
            req->status = NVME_SUCCESS;
            return NVME_SUCCESS;
        }
    }

    if (!meta_size && n->hiops_nram && !cmd->psdt &&
        !qatomic_read(&n->test_copy_hold) &&
        nvme_rw_rawmap(n, ns, cmd, req, slba, nlb, data_offset, data_size)) {
        return NVME_SUCCESS;
    }

    err = nvme_rw_map(n, ns, cmd, req, &map, data_size);
    if (err) {
        return err;
    }

    req->slba = slba;
    req->status = NVME_SUCCESS;
    req->nlb = nlb;

    /*
     * Extract FDP placement information from write commands.
     * DTYPE is in CDW12 bits [23:20] = control bits [7:4] (fio: dtype<<20).
     * DSPEC is in CDW13 bits [31:16] = rw->dspec (fio: dspec<<16).
     */
    if (req->is_write && n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dspec = le16_to_cpu(rw->dspec);
        req->fdp_dtype = (le16_to_cpu(rw->control) >> 4) & 0xF;
    }

    /* a read takes a block's data and metadata as one snapshot */
    if (meta_size) {
        qemu_mutex_lock(&ns->mdata_lock);
    }
    ret = backend_rw(n, req, &map, data_offset);
    if (!ret && meta_size &&
        femu_dma_write(n, mptr, ns->mdata + slba * ms, meta_size)) {
        ret = -EIO;
    }
    if (meta_size) {
        qemu_mutex_unlock(&ns->mdata_lock);
    }
    if (!ret && req->is_write) {
        nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, nlb, true);
    }
    if (!ret) {
        return NVME_SUCCESS;
    }

    /* a bare DNR has a status code of zero, which the host reads as success */
    return nvme_backend_status(ret);
}

uint16_t nvme_rw(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd, NvmeRequest *req)
{
    uint16_t status = nvme_rw_transfer(n, ns, cmd, req);

    /* Staged data is recorded as the FTL applies each page. */
    if (!status && req->is_write && !req->write_data) {
        nvme_track_dirty(n, ns, req->slba, req->nlb);
    }
    return status;
}

/*
 * Verify (NVM 1.2, 3.3.4) checks that a range could be read, moving no data: it
 * reports the blocks a Read would fail on, uncorrectable ones and, with DULBE
 * set, unwritten ones. A zoned namespace applies its read rules first.
 */
/*
 * A read-type command found block @lba of @ns unreadable (femu_lba_bad()):
 * one Error Information entry names it, and the command fails with 81h.
 */
static uint16_t nvme_read_fail(FemuCtrl *n, NvmeRequest *req, NvmeCmd *cmd,
                               NvmeNamespace *ns, uint64_t lba)
{
    nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_UNRECOVERED_READ,
                        offsetof(NvmeRwCmd, slba), lba, ns->id, cmd->opcode,
                        ns->csi);
    return NVME_UNRECOVERED_READ | NVME_DNR;
}

static uint16_t nvme_verify(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                            NvmeRequest *req)
{
    uint64_t bad;
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb = le16_to_cpu(rw->nlb) + 1;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint64_t elba = slba + nlb;
    uint16_t status;

    if (slba > nsze || nlb > nsze - slba) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    /* the FTL charges the media read, as for a Read */
    req->slba = slba;
    req->nlb = nlb;
    if (NS_ZNSSD(ns)) {
        status = zns_check_compare(ns, cmd);
        if (status) {
            return status;
        }
    }
    if (femu_lba_bad(ns, slba, elba, &bad)) {
        return nvme_read_fail(n, req, cmd, ns, bad);
    }

    status = nvme_check_dulbe(n, ns, slba, elba);
    if (!status && femu_pi_type(ns)) {
        uint16_t control = le16_to_cpu(rw->control);
        g_autofree uint8_t *data = NULL;
        g_autofree uint8_t *meta = NULL;

        if (control & NVME_RW_PRINFO_PRACT) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        data = g_malloc((size_t)nlb << NVME_ID_NS_LBADS(ns));
        meta = g_malloc((size_t)nlb * nvme_ns_ms(ns));
        femu_pi_snapshot(ns, slba, nlb, data, meta);
        status = femu_pi_check(ns, data, meta, nlb, control, slba,
                               femu_pi_ref(ns, rw),
                               le16_to_cpu(rw->apptag),
                               le16_to_cpu(rw->appmask));
    }
    return status;
}

static int nvme_dsm_compare(const void *a, const void *b)
{
    const NvmeDsmRange *ra = a, *rb = b;
    uint64_t x = le64_to_cpu(ra->slba);
    uint64_t y = le64_to_cpu(rb->slba);

    return (x > y) - (x < y);
}

static uint16_t nvme_dsm(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                         NvmeRequest *req)
{
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    uint32_t cdw11 = le32_to_cpu(cmd->cdw11);
    int nr_ranges = (cdw10 & 0xff) + 1;
    NvmeDsmRange *ranges;
    size_t ranges_size = sizeof(*ranges) * nr_ranges;
    uint64_t ns_size = le64_to_cpu(ns->id_ns.nsze);
    uint64_t total_blocks = 0;
    uint64_t start, left;
    bool ordered = true;
    int i;
    uint16_t status;

    if (!(cdw11 & NVME_DSMGMT_AD)) {
        return NVME_SUCCESS;
    }

    ranges = g_new(NvmeDsmRange, nr_ranges);
    status = dma_write_cmd(n, cmd, (uint8_t *)ranges, ranges_size);
    if (status) {
        status = n->power_loss ? status : NVME_INVALID_FIELD | NVME_DNR;
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, status & ~NVME_DNR,
                            offsetof(NvmeCmd, dptr.prp1), 0, ns->id,
                            cmd->opcode, ns->csi);
        g_free(ranges);
        return status;
    }

    /*
     * Validate every range before mutating anything. Deallocate zeroes the
     * backing store, so it must be all-or-nothing: a later invalid range must
     * not leave earlier ranges already destroyed while the command completes
     * with an error. The bound test avoids slba + nlb overflowing past UINT64.
     */
    for (i = 0; i < nr_ranges; i++) {
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le32_to_cpu(ranges[i].nlb);

        /* Validate LBA range against namespace size */
        if (slba >= ns_size || nlb > ns_size - slba) {
            femu_err("DSM: Range %d [%lu,+%u) exceeds namespace size %lu\n",
                     i, slba, nlb, ns_size);
            nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                                offsetof(NvmeCmd, cdw10), slba, ns->id,
                                cmd->opcode, ns->csi);
            g_free(ranges);
            return NVME_LBA_RANGE | NVME_DNR;
        }

        if (i && slba < le64_to_cpu(ranges[i - 1].slba)) {
            ordered = false;
        }
        /* At most 256 descriptors of UINT32_MAX blocks each. */
        total_blocks += nlb;
    }
    /* x-opal: a write-locked range refuses the whole command */
    for (i = 0; n->opal_tper && i < nr_ranges; i++) {
        uint32_t nlb = le32_to_cpu(ranges[i].nlb);

        if (nlb && femu_opal_access(n->opal_view, FEMU_OPAL_OP_WRITE,
                                    le64_to_cpu(ranges[i].slba), nlb) ==
                   FEMU_OPAL_DENY) {
            g_free(ranges);
            return NVME_ACCESS_DENIED | NVME_DNR;
        }
    }

    if (n->power_loss && !total_blocks) {
        g_free(ranges);
        return NVME_SUCCESS;
    }
    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        g_free(ranges);
        return status;
    }

    /* Preserve host order through validation, then clear each block once. */
    if (!ordered) {
        qsort(ranges, nr_ranges, sizeof(*ranges), nvme_dsm_compare);
    }
    i = 0;
    while (nvme_dsm_next(ranges, nr_ranges, &i, &start, &left)) {
        while (left) {
            uint32_t blocks = MIN(left, UINT32_MAX);

            nvme_deallocate_range(n, ns, start, blocks);
            bbssd_durable_patch(ns, start, blocks, FEMU_DURABLE_DEALLOC);
            nvme_track_dirty(n, ns, start, blocks);
            start += blocks;
            left -= blocks;
        }
    }

    femu_debug("DSM: Total blocks to deallocate: %lu\n", total_blocks);

    /* Store ranges in request for FTL processing */
    req->dsm_ranges = ranges;
    req->dsm_nr_ranges = nr_ranges;
    req->dsm_attributes = cdw11;
    req->cmd_opcode = NVME_CMD_DSM;

    /* Don't free ranges here - FTL will handle them */
    req->status = NVME_SUCCESS;
    return NVME_SUCCESS;
}

/*
 * Copy (NVM 1.2, 3.3.2), descriptor format 0: read the source ranges in order
 * and write them as one run at the destination. The data moves through a
 * staging buffer, then the ranges go on the request so the FTL reads the
 * sources and programs the destination like a write, which is what keeps its
 * mapping, garbage collection and write amplification right.
 */
/*
 * The namespace a Copy range reads from: the command's own for descriptor
 * format 0, or the one the SNSID of a format 2 range names. Format 2 reads
 * logical blocks, so both ends have to be block namespaces; and they have to
 * have matching or corresponding PI formats (NVM 1.2, 3.3.2). A range in the
 * command's own namespace is a format 0 range, so it is allowed in every mode
 * that accepts Copy.
 */
static uint16_t nvme_copy_source(FemuCtrl *n, NvmeNamespace *ns, uint8_t fmt,
                                 const NvmeCopyRange *r, NvmeNamespace **out)
{
    uint32_t snsid = le32_to_cpu(r->snsid);
    NvmeNamespace *s;

    if (fmt == 0) {
        *out = ns;
        return NVME_SUCCESS;
    }
    s = nvme_ns(n, snsid);
    if (!s) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    if (s != ns && (!(NS_BBSSD(s) || NS_NOSSD(s)) ||
                    !(NS_BBSSD(ns) || NS_NOSSD(ns)))) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /* a source being sanitized reads nothing (8.1.26.5) */
    if (qatomic_read(&s->san_busy)) {
        return NVME_SANITIZE_NS_IN_PROGRESS;
    }
    /* a source is read: its reservation is checked as a read (Figure 703) */
    if (s != ns && nvme_resv_check(n, s, false)) {
        return NVME_NS_RESV_CONFLICT;
    }
    *out = s;
    return NVME_SUCCESS;
}

/*
 * The source of a Copy with descriptor format 4h: byte ranges of the memory
 * namespace, staged into one buffer of whole destination blocks (NVM 1.2,
 * 3.3.2). The SNSID rules are the NVM ones, which differ from Memory Copy.
 * The memory has no media, so the FTL charges only the write.
 */
static uint16_t nvme_copy_slm_source(FemuCtrl *n, NvmeNamespace *ns,
                                     NvmeCmd *cmd, uint32_t nr, uint64_t sdlba,
                                     uint8_t **out, uint64_t *blocks)
{
    unsigned fmt = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    uint8_t lbads = ns->id_ns.lbaf[fmt].lbads;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    g_autofree NvmeSlmCopyRange *ranges = NULL;
    g_autofree uint8_t *data = NULL;
    uint64_t total = 0;
    uint64_t done = 0;
    uint16_t status;
    uint32_t i;

    if (nr > FEMU_COPY_MSRC + 1) {
        return NVME_CMD_SIZE_LIMIT | NVME_DNR;
    }
    /* format 4h carries no protection information (NVM Figure 38) */
    if (femu_pi_type(ns)) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    ranges = g_new(NvmeSlmCopyRange, nr);
    status = dma_write_cmd(n, cmd, (uint8_t *)ranges, nr * sizeof(*ranges));
    if (status) {
        return status;
    }
    for (i = 0; i < nr; i++) {
        uint32_t snsid = le32_to_cpu(ranges[i].snsid);
        uint64_t saddr = le64_to_cpu(ranges[i].saddr);
        uint32_t nbyte = le32_to_cpu(ranges[i].nbyte);
        NvmeNamespace *s;

        if (le16_to_cpu(ranges[i].sopt) & (1 << 15)) {
            return NVME_SLM_FAST_COPY_NOT_POSSIBLE | NVME_DNR;
        }
        if (!snsid || snsid == NVME_NSID_BROADCAST ||
            !nvme_nsid_valid(n, snsid)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        s = nvme_ns(n, snsid);
        if (!s) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (!NS_SLM(s)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        if ((saddr | nbyte) & 3) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (nbyte > (uint64_t)femu_copy_mssrl(n) << lbads) {
            return NVME_CMD_SIZE_LIMIT | NVME_DNR;
        }
        total += nbyte;
    }
    if (total & ((1ULL << lbads) - 1)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (total >> lbads > femu_copy_mcl(n)) {
        return NVME_CMD_SIZE_LIMIT | NVME_DNR;
    }
    if (sdlba >= nsze || total >> lbads > nsze - sdlba) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    data = g_malloc(total);
    for (i = 0; i < nr; i++) {
        uint32_t nbyte = le32_to_cpu(ranges[i].nbyte);

        status = femu_csd_slm_read(n, le32_to_cpu(ranges[i].snsid),
                                   le64_to_cpu(ranges[i].saddr), nbyte,
                                   data + done);
        if (status) {
            return status;
        }
        done += nbyte;
    }
    *out = g_steal_pointer(&data);
    *blocks = total >> lbads;
    return NVME_SUCCESS;
}

static uint16_t nvme_copy(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                          NvmeRequest *req)
{
    uint64_t bad;
    uint32_t dw12 = le32_to_cpu(cmd->cdw12);
    uint64_t sdlba = ((uint64_t)le32_to_cpu(cmd->cdw11) << 32) |
                     le32_to_cpu(cmd->cdw10);
    uint32_t nr = (dw12 & 0xff) + 1;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint8_t lbaf = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    uint8_t lbads = ns->id_ns.lbaf[lbaf].lbads;
    uint8_t fmt = (dw12 >> 8) & 0xf;
    uint16_t read_control = ((dw12 >> 12) & 0xf) << 10;
    uint16_t write_control = ((dw12 >> 26) & 0xf) << 10;
    uint32_t ref = le32_to_cpu(cmd->cdw14);
    uint16_t app = le32_to_cpu(cmd->cdw15);
    uint16_t mask = le32_to_cpu(cmd->cdw15) >> 16;
    g_autofree NvmeCopyRange *ranges = NULL;
    g_autofree NvmeNamespace **sns = NULL;
    g_autofree uint8_t *data = NULL;
    g_autofree uint8_t *mstage = NULL;
    uint16_t ms;
    g_autofree NvmeDsmRange *src = NULL;
    g_autofree bool *shadow = NULL;
    uint8_t *base;
    uint64_t total = 0;
    uint64_t done = 0;
    uint16_t status;
    uint32_t i;

    if (nvme_dp_dtype_invalid(ns, (dw12 >> 20) & 0xf)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!n->mbe || !n->mbe->logical_space) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    base = (uint8_t *)n->mbe->logical_space + ns->backend_offset;
    ms = nvme_ns_ms(ns);
    /* durable_at_done keeps the before-images of data bytes only */
    if (n->durable_at_done && (ms || femu_pi_type(ns))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* x-opal: formats 0h only (OCFS), one namespace */
    if (n->opal_tper && fmt) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* format 4h reads the memory namespace, once the host enabled it */
    if (fmt == 4 && CSD_SLM(n) && (n->features.host_behavior[4] & (1 << 4))) {
        status = nvme_copy_slm_source(n, ns, cmd, nr, sdlba, &data, &total);
        if (status) {
            return status;
        }
        if (ns->mdata) {
            mstage = g_malloc0(total * ms);
        }
        nr = 0;
        /* no bytes: nothing to write, and the FTL gets no block either */
        if (!total) {
            req->slba = sdlba;
            req->nlb = 0;
            return NVME_SUCCESS;
        }
        goto write;
    }
    /* format 2 works only once the host has enabled it (Figure 426) */
    if ((fmt != 0 && fmt != 2) ||
        (fmt == 2 && !(n->features.host_behavior[4] & (1 << 2)))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (nr > FEMU_COPY_MSRC + 1) {
        return NVME_CMD_SIZE_LIMIT | NVME_DNR;
    }

    ranges = g_new(NvmeCopyRange, nr);
    status = dma_write_cmd(n, cmd, (uint8_t *)ranges, nr * sizeof(*ranges));
    if (status) {
        return status;
    }

    /* every range is checked before anything moves */
    sns = g_new(NvmeNamespace *, nr);
    for (i = 0; i < nr; i++) {
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le16_to_cpu(ranges[i].nlb) + 1;
        uint64_t snsze;

        status = nvme_copy_source(n, ns, fmt, &ranges[i], &sns[i]);
        if (status) {
            return status;
        }
        if (i && !!femu_pi_type(sns[i]) != !!femu_pi_type(sns[0])) {
            return NVME_NS_INCOMPATIBLE | NVME_DNR;
        }
        status = femu_pi_copy_compatible(sns[i], ns, read_control,
                                         write_control);
        if (status) {
            return status;
        }
        snsze = le64_to_cpu(sns[i]->id_ns.nsze);
        if (nlb > femu_copy_mssrl(n)) {
            return NVME_CMD_SIZE_LIMIT | NVME_DNR;
        }
        total += nlb;
        if (total > femu_copy_mcl(n)) {
            return NVME_CMD_SIZE_LIMIT | NVME_DNR;
        }
        if (slba >= snsze || nlb > snsze - slba) {
            return NVME_LBA_RANGE | NVME_DNR;
        }
    }
    if (sdlba >= nsze || total > nsze - sdlba) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    /*
     * x-opal: the destination is written and each source is read (SIIS
     * 6.7.11), checked before any media check. A source in the MBR shadow
     * reads the MBR bytes.
     */
    if (n->opal_tper) {
        if (femu_opal_access(n->opal_view, FEMU_OPAL_OP_WRITE, sdlba,
                             total) == FEMU_OPAL_DENY) {
            return NVME_ACCESS_DENIED | NVME_DNR;
        }
        shadow = g_new0(bool, nr);
        for (i = 0; i < nr; i++) {
            FemuOpalAccess a;

            a = femu_opal_access(n->opal_view, FEMU_OPAL_OP_COPY_SRC,
                                 le64_to_cpu(ranges[i].slba),
                                 le16_to_cpu(ranges[i].nlb) + 1);
            if (a == FEMU_OPAL_DENY) {
                req->cqe.n.result = cpu_to_le32(i);
                return NVME_ACCESS_DENIED | NVME_DNR;
            }
            shadow[i] = a == FEMU_OPAL_SHADOW;
        }
    }
    for (i = 0; i < nr; i++) {
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le16_to_cpu(ranges[i].nlb) + 1;
        uint64_t elba = slba + nlb;

        /* only a range in the destination namespace can overlap it */
        if (sns[i] == ns && slba < sdlba + total && sdlba < elba) {
            return NVME_CMD_OVERLAP_IO_RANGE | NVME_DNR;
        }
        if (shadow && shadow[i]) {
            continue;
        }
        /* Dword 0 names the source range that failed */
        if (femu_lba_bad(sns[i], slba, elba, &bad)) {
            req->cqe.n.result = cpu_to_le32(i);
            return nvme_read_fail(n, req, cmd, sns[i], bad);
        }
        status = nvme_check_dulbe(n, sns[i], slba, elba);
        if (status) {
            return status;
        }
    }

    data = g_malloc(total << lbads);
    /* the blocks' metadata moves with them, staged the same way */
    if (ns->mdata) {
        mstage = g_malloc(total * ms);
    }
    src = g_new(NvmeDsmRange, nr);
    for (i = 0; i < nr; i++) {
        NvmeNamespace *s = sns[i];
        uint8_t *sbase = (uint8_t *)n->mbe->logical_space + s->backend_offset;
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le16_to_cpu(ranges[i].nlb) + 1;
        uint16_t sms = nvme_ns_ms(s);
        uint8_t *dbuf = data + (done << lbads);
        uint8_t *mbuf = mstage ? mstage + done * ms : NULL;
        uint32_t dref = femu_pi_type(ns) == DPS_TYPE_3 ? ref : ref + done;

        if (femu_pi_type(s)) {
            g_autofree uint8_t *smeta = g_malloc((size_t)nlb * sms);

            femu_pi_snapshot(s, slba, nlb, dbuf, smeta);
            status = femu_pi_check(s, dbuf, smeta, nlb, read_control, slba,
                                   le32_to_cpu(ranges[i].eilbrt),
                                   le16_to_cpu(ranges[i].elbat),
                                   le16_to_cpu(ranges[i].elbatm));
            if (status) {
                return status;
            }
            if (mbuf) {
                memcpy(mbuf, smeta, (size_t)nlb * ms);
            }
        } else if (shadow && shadow[i]) {
            femu_opal_mbr_read(n->opal_tper, slba << lbads, dbuf,
                               (uint64_t)nlb << lbads);
        } else {
            if (sms) {
                qemu_mutex_lock(&s->mdata_lock);
            }
            backend_lock_range_ro(n->mbe, s->backend_offset + (slba << lbads),
                                  (uint64_t)nlb << lbads);
            memcpy(dbuf, sbase + (slba << lbads), (uint64_t)nlb << lbads);
            backend_unlock_range_ro(n->mbe, s->backend_offset + (slba << lbads),
                                    (uint64_t)nlb << lbads);
            if (sms) {
                memcpy(mbuf, s->mdata + slba * ms, (size_t)nlb * ms);
                qemu_mutex_unlock(&s->mdata_lock);
            } else if (mbuf) {
                memset(mbuf, 0, (size_t)nlb * ms);
            }
        }
        if (femu_pi_type(ns)) {
            if (write_control & NVME_RW_PRINFO_PRACT) {
                femu_pi_generate(ns, dbuf, mbuf, nlb, dref, app);
            } else {
                status = femu_pi_check(ns, dbuf, mbuf, nlb, write_control,
                                       sdlba + done, dref, app, mask);
                if (status) {
                    return status;
                }
            }
        }
        done += nlb;
        /*
         * The FTL charges each read to the namespace it comes from. A
         * source from the MBR shadow reads no NAND, so it gets no blocks.
         */
        src[i].cattr = cpu_to_le32(s->id);
        src[i].slba = cpu_to_le64(slba);
        src[i].nlb = cpu_to_le32(shadow && shadow[i] ? 0 : nlb);
    }
write:
    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        return status;
    }
    /*
     * durable_at_done: the gathered bytes go to the FTL as a write's
     * payload, so it takes each destination page's before-image first.
     * awupf_lbas: a short Copy is then one transaction there.
     */
    if (n->durable_at_done || n->awupf_lbas || n->sdc) {
        req->write_data = g_steal_pointer(&data);
        goto staged;
    }
    if (mstage) {
        qemu_mutex_lock(&ns->mdata_lock);
    }
    backend_lock_range(n->mbe, ns->backend_offset + (sdlba << lbads),
                       total << lbads);
    if (unlikely(qatomic_read(&n->test_copy_hold))) {
        /* as for a write: a qtest stops the copy halfway */
        uint64_t half = (total << lbads) / 2;

        memcpy(base + (sdlba << lbads), data, half);
        femu_test_copy_hold(n);
        memcpy(base + (sdlba << lbads) + half, data + half,
               (total << lbads) - half);
    } else {
        memcpy(base + (sdlba << lbads), data, total << lbads);
    }
    nvme_mark_written(ns, sdlba, total);
    backend_unlock_range(n->mbe, ns->backend_offset + (sdlba << lbads),
                         total << lbads);
    if (mstage) {
        memcpy(ns->mdata + sdlba * ms, mstage, total * ms);
    }
    if (mstage) {
        qemu_mutex_unlock(&ns->mdata_lock);
    }
staged:
    if (!req->write_data) {
        nvme_track_dirty(n, ns, sdlba, total);
    }
    nvme_note_user_write(n);

    req->dsm_ranges = g_steal_pointer(&src);
    req->dsm_nr_ranges = nr;
    req->slba = sdlba;
    req->nlb = total;
    if (n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dtype = (dw12 >> 20) & 0xf;
        req->fdp_dspec = le32_to_cpu(cmd->cdw13) >> 16;
        nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, total,
                            true);
    }

    return NVME_SUCCESS;
}

/* Compare with extended LBAs: the interleaved buffer against both stores. */
static uint16_t nvme_compare_extended(FemuCtrl *n, NvmeNamespace *ns,
                                      NvmeCmd *cmd, uint64_t slba,
                                      uint32_t nlb, uint64_t data_offset)
{
    uint64_t bad;
    uint16_t ms = nvme_ns_ms(ns);
    uint64_t ds = 1ULL << NVME_ID_NS_LBADS(ns);
    uint64_t unit = ds + ms;
    uint64_t len = (uint64_t)nlb * unit;
    const uint8_t *data = (uint8_t *)n->mbe->logical_space + data_offset;
    g_autofree uint8_t *host = NULL;
    uint16_t status = NVME_SUCCESS;
    uint32_t i;

    /* as for Read and Write, the data pointer takes a 32-bit length */
    if (nvme_check_mdts(n, len) || len > UINT32_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (femu_lba_bad(ns, slba, slba + nlb, &bad)) {
        return NVME_UNRECOVERED_READ | NVME_DNR;
    }
    host = g_malloc(len);
    status = dma_write_cmd_exact(n, cmd, host, len);
    if (status) {
        return status;
    }
    qemu_mutex_lock(&ns->mdata_lock);
    backend_lock_range_ro(n->mbe, data_offset, nlb * ds);
    for (i = 0; i < nlb && status == NVME_SUCCESS; i++) {
        if (memcmp(host + i * unit, data + i * ds, ds) ||
            memcmp(host + i * unit + ds, ns->mdata + (slba + i) * ms, ms)) {
            status = NVME_CMP_FAILURE | NVME_DNR;
        }
    }
    backend_unlock_range_ro(n->mbe, data_offset, nlb * ds);
    qemu_mutex_unlock(&ns->mdata_lock);
    return status;
}

static uint16_t nvme_compare(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                             NvmeRequest *req)
{
    FemuBlockMap map;
    uint64_t bad;
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint16_t sc;
    int i;

    uint64_t elba = slba + nlb;
    uint8_t lba_index = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    uint8_t data_shift = ns->id_ns.lbaf[lba_index].lbads;
    uint64_t data_size = (uint64_t)nlb << data_shift;
    /* address the media within this namespace's slice, as nvme_rw() does */
    uint64_t offset  = ns->backend_offset + (slba << data_shift);
    uint64_t lock_off;

    if (slba > le64_to_cpu(ns->id_ns.nsze) ||
        nlb > le64_to_cpu(ns->id_ns.nsze) - slba) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                            offsetof(NvmeRwCmd, nlb), elba, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_LBA_RANGE | NVME_DNR;
    }
    /* the FTL charges the media read, as for a Read */
    req->slba = slba;
    req->nlb = nlb;
    uint16_t dulbe = nvme_check_dulbe(n, ns, slba, elba);
    if (dulbe) {
        return dulbe;
    }
    if (femu_pi_type(ns)) {
        return femu_pi_compare(n, ns, cmd);
    }
    if (ns->mdata && NVME_ID_NS_FLBAS_EXTENDED(ns->id_ns.flbas)) {
        return nvme_compare_extended(n, ns, cmd, slba, nlb, offset);
    }
    /* as for Read and Write, the data pointer takes a 32-bit length */
    if (nvme_check_mdts(n, data_size) || data_size > UINT32_MAX) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_INVALID_FIELD,
                            offsetof(NvmeRwCmd, nlb), nlb, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* metadata is compared too, from the buffer at MPTR as a Write takes it */
    if (ns->mdata && (cmd->psdt == NVME_PSDT_SGL_MPTR_SGL ||
                      (le64_to_cpu(rw->mptr) & 0x3))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!n->mbe || !n->mbe->logical_space) {
        if (n->mbe && n->mbe->mode == FEMU_STORE_METAONLY) {
            return NVME_INVALID_OPCODE | NVME_DNR;
        }
        if (n->mbe && n->mbe->mode == FEMU_STORE_SPARSE_FILE) {
            g_autofree uint8_t *host = g_malloc(data_size);
            g_autofree uint8_t *dev = g_malloc(data_size);
            uint16_t status;

            if (femu_lba_bad(ns, slba, elba, &bad)) {
                return nvme_read_fail(n, req, cmd, ns, bad);
            }
            status = dma_write_cmd_exact(n, cmd, host, data_size);
            if (status) {
                return status;
            }
            if (backend_rw_raw(n->mbe, offset, dev, data_size, NULL, 0,
                               false, true)) {
                return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
            }
            return memcmp(dev, host, data_size) ?
                   NVME_CMP_FAILURE | NVME_DNR : NVME_SUCCESS;
        }
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    if (n->power_loss) {
        g_autofree uint8_t *host = g_malloc(data_size);
        uint16_t status;

        if (femu_lba_bad(ns, slba, elba, &bad)) {
            return nvme_read_fail(n, req, cmd, ns, bad);
        }
        status = dma_write_cmd_exact(n, cmd, host, data_size);
        if (status) {
            return status;
        }
        backend_lock_range_ro(n->mbe, offset, data_size);
        status = memcmp((uint8_t *)n->mbe->logical_space + offset, host,
                        data_size) ? NVME_CMP_FAILURE | NVME_DNR :
                                     NVME_SUCCESS;
        backend_unlock_range_ro(n->mbe, offset, data_size);
        return status;
    }
    sc = nvme_rw_map(n, ns, cmd, req, &map, data_size);
    if (sc) {
        return sc;
    }
    if (femu_lba_bad(ns, slba, elba, &bad)) {
        femu_unmap_blocks(&map);
        return nvme_read_fail(n, req, cmd, ns, bad);
    }

    /* data and metadata are compared against one snapshot of the blocks */
    if (ns->mdata) {
        qemu_mutex_lock(&ns->mdata_lock);
    }
    lock_off = offset;
    backend_lock_range_ro(n->mbe, lock_off, data_size);
    for (i = 0; i < map.sg.nsg; i++) {
        const ScatterGatherEntry *sg = &map.sg.sg[i];
        const uint8_t *dev = (const uint8_t *)n->mbe->logical_space + offset;

        sc = femu_dma_compare(n, sg->base, dev, sg->len);
        if (sc) {
            break;
        }
        offset += sg->len;
    }
    backend_unlock_range_ro(n->mbe, lock_off, data_size);
    femu_unmap_blocks(&map);

    if (ns->mdata) {
        if (!sc) {
            uint16_t ms = nvme_ns_ms(ns);

            sc = femu_dma_compare(n, le64_to_cpu(rw->mptr),
                                  ns->mdata + slba * ms, (uint64_t)nlb * ms);
        }
        qemu_mutex_unlock(&ns->mdata_lock);
    }
    return sc;
}

static uint16_t nvme_flush(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                           NvmeRequest *req)
{
    /* a KV namespace programs the open page of packed values */
    if (NS_KVSSD(ns)) {
        return kvssd_flush(n, ns, req);
    }
    return NVME_SUCCESS;
}

static uint16_t nvme_write_zeros(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                 NvmeRequest *req)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint16_t control = le16_to_cpu(rw->control);
    bool deac = (control & NVME_WZ_DEAC) != 0;
    uint16_t status;

    /* the encryption engine charges what a programming Write Zeroes writes */
    req->wz_deac = deac;
    req->slba = slba;
    req->nlb = nlb;
    nvme_note_user_write(n);

    /* DTYPE is bits 22:20 here; bit 23 is NSZ (NVM 1.2, Figure 82) */
    if (nvme_dp_dtype_invalid(ns, (control >> 4) & 0x7)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /*
     * End-of-life admission makes WZSL (= MDTS) a hard limit. It counts the
     * metadata too when it is interleaved with the data (NVM 1.2, Figure
     * 120): FEMU does not report CTRATT.MEM.
     */
    if (n->eol_admit) {
        uint64_t bytes = (uint64_t)nlb << ns->lbaf.lbads;

        if (NVME_ID_NS_FLBAS_EXTENDED(ns->id_ns.flbas)) {
            bytes += (uint64_t)nlb * le16_to_cpu(ns->lbaf.ms);
        }
        if (nvme_check_mdts(n, bytes)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    /*
     * Check the range without adding slba and nlb. Deallocation zeroes
     * the backing store, so the range must fit within this namespace.
     */
    if (slba >= ns->id_ns.nsze || nlb > ns->id_ns.nsze - slba) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                            offsetof(NvmeRwCmd, nlb), slba, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_LBA_RANGE | NVME_DNR;
    }

    /*
     * durable_at_done keeps the before-images of data bytes only, so a
     * namespace with metadata cannot take a programming Write Zeroes.
     */
    if (!deac && n->durable_at_done && (femu_pi_type(ns) || nvme_ns_ms(ns))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (femu_pi_type(ns)) {
        return femu_pi_zeroes(n, ns, cmd);
    }

    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        return status;
    }

    /* Write Zeroes carries directives as Write does, with a 3-bit DTYPE */
    if (n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dspec = le16_to_cpu(rw->dspec);
        req->fdp_dtype = (control >> 4) & 0x7;
    }

    /*
     * Both paths zero the range. Deallocated blocks lose their utilization
     * bits so DULBE applies and the device can reclaim them. Written zeros
     * count as allocated blocks.
     */
    if (deac) {
        /*
         * The blocks read back zeros now, also ones Write Uncorrectable
         * marked (OCP NVMe-IO-6): a Write Zeroes modifies them.
         */
        nvme_zero_range(n, ns, slba, nlb, FEMU_ZERO_CLEAR_LSI);
        /* a write of zeros: the namespace no longer reads as erased */
        nvme_note_ns_write(ns);
        bbssd_durable_patch(ns, slba, nlb, FEMU_DURABLE_ZEROES_DEAC);
    } else if (n->durable_at_done || n->awupf_lbas || n->sdc) {
        /*
         * The zeros go to the FTL as a write's payload: it takes each
         * page's before-image there, before the bytes change, and
         * awupf_lbas makes a short one one transaction.
         */
        req->write_data = g_malloc0((size_t)nlb << ns->lbaf.lbads);
        req->slba = slba;
    } else {
        /* kpio: the key id the admission took (femu_kpio_io) */
        nvme_zero_range_kid(n, ns, slba, nlb, FEMU_ZERO_WRITTEN,
                            req->kpio_kid);
    }
    /* HBMW counts every Write Zeroes, the Deallocate bit or not (4.1.4.6) */
    nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, nlb, !deac);

    return NVME_SUCCESS;
}

static uint16_t nvme_write_uncor(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                 NvmeRequest *req)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint16_t control = le16_to_cpu(rw->control);
    uint16_t status;

    /* DTYPE is CDW12 bits 23:20 and DSPEC CDW13 31:16 (NVM 1.2, Fig 77, 78) */
    if (nvme_dp_dtype_invalid(ns, (control >> 4) & 0xf)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (slba > le64_to_cpu(ns->id_ns.nsze) ||
        nlb > le64_to_cpu(ns->id_ns.nsze) - slba) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                            offsetof(NvmeRwCmd, nlb), slba + nlb, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_LBA_RANGE | NVME_DNR;
    }

    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        return status;
    }
    nvme_mark_uncorrectable(ns, slba, nlb);
    bbssd_durable_patch(ns, slba, nlb, FEMU_DURABLE_UNCOR);
    nvme_track_dirty(n, ns, slba, nlb);

    /* HBMW counts it (NVM 1.2, 4.1.4.6); bbssd counts in the FTL thread */
    req->slba = slba;
    req->nlb = nlb;
    if (n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dspec = le16_to_cpu(rw->dspec);
        req->fdp_dtype = (control >> 4) & 0xf;
        nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, nlb,
                            false);
    }

    return NVME_SUCCESS;
}

/* ========== FDP IO Command Helpers ========== */

/* PHNDL is bits (15 - RGIF):0 of a placement identifier (Base 2.3, Fig 290) */
uint16_t nvme_pid2ph(NvmeNamespace *ns, uint16_t pid)
{
    uint16_t rgif = ns->endgrp->fdp.rgif;

    if (!rgif) {
        return pid;
    }

    return pid & ((1 << (16 - rgif)) - 1);
}

uint16_t nvme_pid2rg(NvmeNamespace *ns, uint16_t pid)
{
    uint16_t rgif = ns->endgrp->fdp.rgif;

    if (!rgif) {
        return 0;
    }

    return pid >> (16 - rgif);
}

static inline bool nvme_ph_valid(NvmeNamespace *ns, uint16_t ph)
{
    return ph < ns->fdp.nphs;
}

static inline bool nvme_rg_valid(NvmeEnduranceGroup *endgrp, uint16_t rg)
{
    return rg < endgrp->fdp.nrg;
}

static inline uint16_t nvme_make_pid(NvmeNamespace *ns, uint16_t rg,
                                     uint16_t ph)
{
    uint16_t rgif = ns->endgrp->fdp.rgif;

    if (!rgif) {
        return ph;
    }

    return (rg << (16 - rgif)) | ph;
}

bool nvme_parse_pid(NvmeNamespace *ns, uint16_t pid,
                    uint16_t *ph, uint16_t *rg)
{
    *rg = nvme_pid2rg(ns, pid);
    *ph = nvme_pid2ph(ns, pid);

    return nvme_ph_valid(ns, *ph) && nvme_rg_valid(ns->endgrp, *rg);
}

/*
 * Whether handle @ruh has event @type enabled. The FTL thread and the pollers
 * ask while Set Features may change the filter; a 64-bit atomic is not on
 * every host, so the ring's lock guards the filter too.
 */
bool nvme_fdp_event_enabled(NvmeEnduranceGroup *eg, NvmeRuHandle *ruh,
                            uint8_t type)
{
    bool on;

    qemu_mutex_lock(&eg->fdp.events_lock);
    on = (ruh->event_filter >> nvme_fdp_evf_shifts[type]) & 0x1;
    qemu_mutex_unlock(&eg->fdp.events_lock);
    return on;
}

/* turn the event types in @mask on or off for handle @ruh */
void nvme_fdp_event_filter_set(NvmeEnduranceGroup *eg, NvmeRuHandle *ruh,
                               uint64_t mask, bool on)
{
    qemu_mutex_lock(&eg->fdp.events_lock);
    if (on) {
        ruh->event_filter |= mask;
    } else {
        ruh->event_filter &= ~mask;
    }
    qemu_mutex_unlock(&eg->fdp.events_lock);
}

/*
 * Append one event to a ring of the endurance group. A poller and the FTL
 * thread both append and the admin path reads, and each append used to run the
 * index arithmetic unlocked: between the increment and the wrap the next index
 * briefly held the ring's length, so a second writer that read it then wrote a
 * whole event past the end of the array. The caller builds the event first, so
 * the copy under the lock never leaves a half-filled entry for the reader.
 */
void nvme_fdp_record_event(FemuCtrl *n, NvmeEnduranceGroup *eg, bool host,
                           const NvmeFdpEvent *ev)
{
    NvmeFdpEventBuffer *ebuf = host ? &eg->fdp.host_events :
                                      &eg->fdp.ctrl_events;
    unsigned int slot;

    qemu_mutex_lock(&eg->fdp.events_lock);
    slot = ebuf->next;
    ebuf->events[slot] = *ev;
    /* the Timestamp feature's current value (Base 2.3, Figure 296) */
    ebuf->events[slot].timestamp = cpu_to_le64(nvme_timestamp(n));
    ebuf->next = (slot + 1) % NVME_FDP_MAX_EVENTS;
    if (ebuf->nelems == NVME_FDP_MAX_EVENTS) {
        ebuf->start = ebuf->next;   /* full: the oldest is overwritten */
    } else {
        ebuf->nelems++;
    }
    qemu_mutex_unlock(&eg->fdp.events_lock);
}

/* Report that the unit a handle is leaving still had room for writes */
void nvme_fdp_note_ru_left(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid,
                           const NvmeReclaimUnit *ru)
{
    NvmeEnduranceGroup *endgrp = ns->endgrp;
    uint16_t ph, rg, ruhid;

    if (!ru->ruamw || !nvme_parse_pid(ns, pid, &ph, &rg)) {
        return;
    }
    ruhid = ns->fdp.phs[ph];
    if (nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                               FDP_EVT_RU_NOT_FULLY_WRITTEN)) {
        NvmeFdpEvent e = {
            .type = FDP_EVT_RU_NOT_FULLY_WRITTEN,
            .flags = FDPEF_PIV | FDPEF_NSIDV | FDPEF_LV,
            .pid = cpu_to_le16(pid),
            .nsid = cpu_to_le32(ns->id),
            .rgid = cpu_to_le16(rg),
            .ruhid = cpu_to_le16(ruhid),
        };

        nvme_fdp_record_event(n, endgrp, true, &e);
    }
}

/*
 * A write named placement identifier @pid, which @ns does not have. The
 * controller placed it through placement handle 0 in group @rg, and the
 * event names that group and handle (Base 2.3, Figure 296).
 */
void nvme_fdp_note_invalid_pid(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid,
                               uint16_t rg)
{
    NvmeEnduranceGroup *endgrp = ns->endgrp;
    uint16_t ruhid = ns->fdp.phs[0];
    NvmeFdpEvent e = {
        .type = FDP_EVT_INVALID_PID,
        .flags = FDPEF_PIV | FDPEF_NSIDV | FDPEF_LV,
        .pid = cpu_to_le16(pid),
        .nsid = cpu_to_le32(ns->id),
        .rgid = cpu_to_le16(rg),
        .ruhid = cpu_to_le16(ruhid),
    };

    if (nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                               FDP_EVT_INVALID_PID)) {
        nvme_fdp_record_event(n, endgrp, true, &e);
    }
}

/* the placement handle through which @ns reaches handle @ruhid, or -1 */
int nvme_ns_ruh_ph(NvmeNamespace *ns, uint16_t ruhid)
{
    for (uint16_t ph = 0; ns->fdp.phs && ph < ns->fdp.nphs; ph++) {
        if (ns->fdp.phs[ph] == ruhid) {
            return ph;
        }
    }
    return -1;
}

/*
 * The namespace an event about handle @ruhid names. Namespaces may share a
 * handle, so the FTL passes the one whose data the event is about, @ns, when
 * it has one. Else, or when @ns does not use the handle, the first namespace
 * that does; with none, @ns.
 */
static NvmeNamespace *nvme_fdp_event_ns(FemuCtrl *n, NvmeNamespace *ns,
                                        uint16_t ruhid)
{
    if (ns && nvme_ns_ruh_ph(ns, ruhid) >= 0) {
        return ns;
    }
    for (uint32_t i = 1; i <= n->namespace_limit; i++) {
        NvmeNamespace *o = nvme_ns(n, i);

        if (o && nvme_ns_ruh_ph(o, ruhid) >= 0) {
            return o;
        }
    }
    return ns;
}

/*
 * Fill the location of a controller event about handle @ruhid in group @rg.
 * The handle is always known; the namespace when nvme_fdp_event_ns() finds
 * one, and the placement identifier when that namespace reaches the handle
 * through one of its placement handles. Returns the namespace named.
 */
static NvmeNamespace *nvme_fdp_ctrl_event_loc(FemuCtrl *n, NvmeNamespace *ns,
                                              uint16_t rg, uint16_t ruhid,
                                              NvmeFdpEvent *e)
{
    e->flags = FDPEF_LV;
    e->rgid = cpu_to_le16(rg);
    e->ruhid = cpu_to_le16(ruhid);
    ns = nvme_fdp_event_ns(n, ns, ruhid);
    if (!ns) {
        return NULL;
    }
    e->flags |= FDPEF_NSIDV;
    e->nsid = cpu_to_le32(ns->id);
    if (nvme_ns_ruh_ph(ns, ruhid) >= 0) {
        e->flags |= FDPEF_PIV;
        e->pid = cpu_to_le16(nvme_make_pid(ns, rg, nvme_ns_ruh_ph(ns, ruhid)));
    }
    return ns;
}

/*
 * Report that collection or a refresh moved @nlb written blocks of Initially
 * Isolated data out of a unit of handle @ruhid; with @lbav, @lba is one of
 * them, in @ns. A count of 0 means none is reported.
 */
void nvme_fdp_note_media_realloc(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                 uint16_t ruhid, uint64_t nlb, bool lbav,
                                 uint64_t lba)
{
    NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
    NvmeFdpEventRealloc r = {
        .nlbam = cpu_to_le16(MIN(nlb, UINT16_MAX)),
    };
    NvmeFdpEvent e = { .type = FDP_EVT_MEDIA_REALLOC };

    if (!nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                                FDP_EVT_MEDIA_REALLOC)) {
        return;
    }
    /* the LBA is one of @ns's, so only when the event names @ns */
    if (nvme_fdp_ctrl_event_loc(n, ns, rg, ruhid, &e) == ns && ns && lbav) {
        r.sef = FDP_REALLOC_LBAV;
        r.lba = cpu_to_le64(lba);
    }
    memcpy(e.type_specific, &r, sizeof(r));
    nvme_fdp_record_event(n, endgrp, false, &e);
}

/*
 * Report that a move, not the host, changed the unit handle @ruhid references
 * in group @rg.
 */
void nvme_fdp_note_ruh_modified(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                uint16_t ruhid)
{
    NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
    NvmeFdpEvent e = { .type = FDP_EVT_RUH_IMPLICIT_RU_CHANGE };

    if (!nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                                FDP_EVT_RUH_IMPLICIT_RU_CHANGE)) {
        return;
    }
    nvme_fdp_ctrl_event_loc(n, ns, rg, ruhid, &e);
    nvme_fdp_record_event(n, endgrp, false, &e);
}

/*
 * Report that the controller moved handle @ruhid in group @rg to a new unit
 * because its unit stayed open too long (pd_open_close_sec): host event
 * 01h, Reclaim Unit Active Time Limit Exceeded.
 */
void nvme_fdp_note_ru_time_limit(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                 uint16_t ruhid)
{
    NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
    NvmeFdpEvent e = { .type = FDP_EVT_RU_ATL_EXCEEDED };

    if (!nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                                FDP_EVT_RU_ATL_EXCEEDED)) {
        return;
    }
    nvme_fdp_ctrl_event_loc(n, ns, rg, ruhid, &e);
    nvme_fdp_record_event(n, endgrp, true, &e);
}

/*
 * A handle with no media behind it leaves a written unit by starting a fresh
 * one. An empty unit may stay (Base 2.3, 7.4.1.1), and the handle then does
 * not move, so no event. The caller holds stats_lock.
 */
bool nvme_update_ruh(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid)
{
    NvmeRuHandle *ruh;
    NvmeReclaimUnit *ru;
    uint16_t ph, rg;

    if (!nvme_parse_pid(ns, pid, &ph, &rg)) {
        return false;
    }

    ruh = &ns->endgrp->fdp.ruhs[ns->fdp.phs[ph]];
    ru = ruh->rus[rg];
    if (ru->ruamw != ruh->ruamw) {
        nvme_fdp_note_ru_left(n, ns, pid, ru);
        ru->ruamw = ruh->ruamw;
    }

    return true;
}

/*
 * Count a host write of @nlb blocks to NoSSD namespace @ns, placed by
 * @dtype and @dspec. HBMW counts what the host asked to write (NVM 1.2,
 * 4.1.4.6). NoSSD has no NAND model: with @media the backend keeps each
 * byte once and no controller write exists, so MBMW adds the same (Base
 * 2.3, Figure 293) and the unit of the handle fills by the blocks; a full
 * unit gives the handle a fresh one. Without @media (Write Zeroes with
 * Deallocate, Write Uncorrectable) no user data is stored, as on bbssd.
 * Nothing is erased. bbssd counts its writes in the FTL.
 */
void nvme_fdp_host_write(FemuCtrl *n, NvmeNamespace *ns, uint8_t dtype,
                         uint16_t dspec, uint64_t nlb, bool media)
{
    NvmeEnduranceGroup *eg = ns->endgrp;
    uint64_t bytes = nlb << ns->lbaf.lbads;
    NvmeRuHandle *ruh;
    NvmeReclaimUnit *ru;
    uint64_t full;
    uint16_t ph, rg;
    bool placed;

    if (!eg || !eg->fdp.enabled || !NS_NOSSD(ns) || !ns->fdp.phs || !nlb) {
        return;
    }

    qemu_mutex_lock(&eg->fdp.stats_lock);
    placed = dtype == NVME_DIRECTIVE_DATA_PLACEMENT &&
             nvme_parse_pid(ns, dspec, &ph, &rg);
    if (!placed) {
        /* placement handle 0, in a group the controller selects (8.1.11) */
        ph = 0;
        rg = eg->fdp.rg_next;
        eg->fdp.rg_next = (rg + 1) % eg->fdp.nrg;
        if (dtype == NVME_DIRECTIVE_DATA_PLACEMENT) {
            nvme_fdp_note_invalid_pid(n, ns, dspec, rg);
        }
    }
    ruh = &eg->fdp.ruhs[ns->fdp.phs[ph]];
    nvme_fdp_stat_add128(eg->fdp.hbmw, bytes);
    nvme_fdp_stat_inc(&ruh->hbmw, bytes);
    if (media) {
        nvme_fdp_stat_add128(eg->fdp.mbmw, bytes);
        nvme_fdp_stat_inc(&ruh->mbmw, bytes);

        /* realize and Format keep a unit at one block or more */
        ru = ruh->rus[rg];
        full = ruh->ruamw;
        if (nlb < ru->ruamw) {
            ru->ruamw -= nlb;
        } else {
            ru->ruamw = full - (nlb - ru->ruamw) % full;
        }
    }
    qemu_mutex_unlock(&eg->fdp.stats_lock);
}

static uint16_t nvme_io_mgmt_recv_ruhs(FemuCtrl *n, NvmeRequest *req,
                                       size_t len)
{
    NvmeNamespace *ns = req->ns;
    NvmeEnduranceGroup *endgrp;
    NvmeRuhStatus *hdr;
    NvmeRuhStatusDescr *ruhsd;
    unsigned int nruhsd;
    uint16_t rg, ph, *ruhid;
    size_t trans_len;
    g_autofree uint8_t *buf = NULL;
    NvmeCmd *cmd = &req->cmd;

    if (!n->subsys) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (ns->id == 0 || ns->id == 0xffffffff) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    if (!n->subsys->endgrp.fdp.enabled) {
        return NVME_FDP_DISABLED | NVME_DNR;
    }

    if (!ns->endgrp) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    endgrp = ns->endgrp;
    nruhsd = ns->fdp.nphs * endgrp->fdp.nrg;
    trans_len = sizeof(NvmeRuhStatus) + nruhsd * sizeof(NvmeRuhStatusDescr);
    buf = g_malloc0(trans_len);
    trans_len = MIN(trans_len, len);

    hdr = (NvmeRuhStatus *)buf;
    ruhsd = (NvmeRuhStatusDescr *)(buf + sizeof(NvmeRuhStatus));
    hdr->nruhsd = cpu_to_le16(nruhsd);

    /* NoSSD writes change RUAMW on the pollers under this lock */
    qemu_mutex_lock(&endgrp->fdp.stats_lock);
    ruhid = ns->fdp.phs;
    for (ph = 0; ph < ns->fdp.nphs; ph++, ruhid++) {
        NvmeRuHandle *ruh = &endgrp->fdp.ruhs[*ruhid];

        for (rg = 0; rg < endgrp->fdp.nrg; rg++, ruhsd++) {
            uint16_t pid = nvme_make_pid(ns, rg, ph);
            /* the FTL thread publishes a handle's unit with qatomic_set */
            NvmeReclaimUnit *ru = qatomic_read(&ruh->rus[rg]);
            ruhsd->pid = cpu_to_le16(pid);
            ruhsd->ruhid = cpu_to_le16(*ruhid);
            ruhsd->earutr = 0;
            ruhsd->ruamw = cpu_to_le64(ru->ruamw);
        }
    }
    qemu_mutex_unlock(&endgrp->fdp.stats_lock);

    /* zeroes past the report (Base 2.3, 7.3.1.1) */
    return dma_read_cmd_fill(n, cmd, (uint8_t *)buf, trans_len, len);
}

static uint16_t nvme_io_mgmt_recv(FemuCtrl *n, NvmeRequest *req)
{
    NvmeCmd *cmd = &req->cmd;
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    uint32_t numd = le32_to_cpu(cmd->cdw11);
    uint8_t mo = (cdw10 & 0xff);
    uint64_t len = ((uint64_t)numd + 1) << 2;

    switch (mo) {
    case NVME_IOMR_MO_NOP:
        return NVME_SUCCESS;
    case NVME_IOMR_MO_RUH_STATUS:
        if (len > UINT32_MAX || nvme_check_mdts(n, len)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return nvme_io_mgmt_recv_ruhs(n, req, len);
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

static uint16_t nvme_io_mgmt_send_ruh_update(FemuCtrl *n, NvmeRequest *req)
{
    NvmeCmd *cmd = &req->cmd;
    NvmeNamespace *ns = req->ns;
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    /*
     * The count of placement identifiers is the field at bits 31:16; the
     * management operation occupies bits 7:0 of the same dword, so shifting by
     * one mixed the operation into the count and every update naming more than
     * one identifier was refused.
     */
    uint32_t npid = (cdw10 >> 16) + 1;
    unsigned int i;
    g_autofree uint16_t *pids = NULL;
    uint32_t maxnpid;
    uint16_t ph, rg;
    uint16_t ret;

    if (!n->subsys || !n->subsys->endgrp.fdp.enabled) {
        return NVME_FDP_DISABLED | NVME_DNR;
    }

    maxnpid = n->subsys->endgrp.fdp.nrg * n->subsys->endgrp.fdp.nruh;
    /* MAXPIDS is 0's based in the log, and naming every handle is allowed */
    if (unlikely(npid > MIN(NVME_FDP_MAXPIDS, maxnpid))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    pids = g_new(uint16_t, npid);
    ret = dma_write_cmd(n, cmd, (uint8_t *)pids, npid * sizeof(uint16_t));
    if (ret) {
        return ret;
    }

    /* nothing changes unless every identifier is valid */
    for (i = 0; i < npid; i++) {
        pids[i] = le16_to_cpu(pids[i]);
        if (!nvme_parse_pid(ns, pids[i], &ph, &rg)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    /* units with media behind them belong to the FTL thread, CSD's too */
    if (NS_BBSSD(ns) || NS_CSD(ns)) {
        req->nr_fdp_pids = npid;
        req->fdp_pids = g_steal_pointer(&pids);
        return NVME_SUCCESS;
    }

    /* no NoSSD write of this group comes between two of the updates */
    qemu_mutex_lock(&ns->endgrp->fdp.stats_lock);
    for (i = 0; i < npid; i++) {
        nvme_update_ruh(n, ns, pids[i]);
    }
    qemu_mutex_unlock(&ns->endgrp->fdp.stats_lock);

    return NVME_SUCCESS;
}

static uint16_t nvme_io_mgmt_send(FemuCtrl *n, NvmeRequest *req)
{
    NvmeCmd *cmd = &req->cmd;
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    uint8_t mo = (cdw10 & 0xff);

    switch (mo) {
    case NVME_IOMS_MO_NOP:
        return NVME_SUCCESS;
    case NVME_IOMS_MO_RUH_UPDATE:
        return nvme_io_mgmt_send_ruh_update(n, req);
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

/* ========== End FDP IO Commands ========== */

uint16_t nvme_io_cmd(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req)
{
    NvmeNamespace *ns;
    uint32_t nsid = le32_to_cpu(cmd->nsid);

    trace_femu_io_cmd(cmd->cid, nsid, cmd->opcode);
    /* Cancel names FFFFFFFFh or an NSID it checks itself (Figure 591) */
    if (unlikely(cmd->opcode == NVME_CMD_CANCEL) && n->cancel) {
        return femu_cancel_cmd(n, cmd, req);
    }
    req->ns = ns = nvme_ns(n, nsid);
    if (!ns) {
        if (nvme_ns_mgmt_cmds(n) && nsid && nsid <= n->namespace_limit) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        femu_err("%s, NVME_INVALID_NSID %" PRIu32 "\n", __func__, nsid);
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /*
     * FUSES is 0: no fused operation is supported, so a command that names
     * one fails (Base 2.3, 3.4.2) and does not run alone. A Compare and
     * Write pair run as two commands would write after a miscompare.
     */
    if (unlikely(cmd->fuse)) {
        /* a SECOND that no FIRST took (fused_cw); 11b is reserved */
        if (n->fused_cw && cmd->fuse == FEMU_FUSE_SECOND) {
            return NVME_CMD_ABORT_MISSING_FUSE | NVME_DNR;
        }
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /* a path that cannot reach the namespace fails its I/O (8.1.1) */
    if (unlikely(n->ana)) {
        uint16_t status = nvme_ana_io_check(n, ns);

        if (status) {
            return status;
        }
    }
    /*
     * The memory and compute command sets reuse NVM opcodes (Memory Fill is
     * 04h, Memory Write 05h), so their namespaces are served before the NVM
     * commands below are matched.
     */
    if (NS_SLM(ns) || NS_CP(ns)) {
        return ns->ext_ops.io_cmd(n, ns, cmd, req);
    }
    /*
     * CC.CSS 000b selects the NVM command set for every I/O queue, so the
     * key-value set runs only when 110b enables all sets (Base 2.3,
     * Figure 41). FEMU's one I/O Command Set combination holds KV.
     */
    if (NS_KVSSD(ns) && NVME_CC_CSS(n->bar.cc) != NVME_CC_CSS_CSI) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    /*
     * The media went read-only at its end of life, or after a failed
     * power-loss protection, before this write-class command was
     * admitted: it fails with nothing changed. Status 82h is the
     * one for media that is read-only; Namespace Is Write Protected is only
     * for the namespace write protection state (Base 2.3, Figure 102).
     */
    if (unlikely(req->eol_ro) &&
        (cmd->opcode == NVME_CMD_WRITE ||
         nvme_ns_io_effects(n, ns, cmd->opcode))) {
        return NVME_WRITE_TO_RO | NVME_DNR;
    }
    /* Namespace Write Protection (Figure 671) */
    if (unlikely(n->ns_wp)) {
        bool noop;
        uint16_t status = femu_wp_io(ns, cmd, &noop);

        if (status || noop) {
            return status;
        }
    }
    /* a Sanitize Namespace in progress on it: all but Flush (8.1.26.5) */
    if (unlikely(qatomic_read(&ns->san_busy)) &&
        cmd->opcode != NVME_CMD_FLUSH) {
        return NVME_SANITIZE_NS_IN_PROGRESS;
    }
    /* a sanitize in progress refuses every I/O command but Flush */
    if (unlikely(nvme_sanitize_busy(n)) && cmd->opcode != NVME_CMD_FLUSH) {
        return NVME_SANITIZE_IN_PROGRESS;
    }
    /* Reservations (Base 2.3, Figure 703): the read and write groups */
    if (unlikely(n->reservations) && nvme_resv_ns(n, ns)) {
        uint16_t status;

        if (nvme_resv_opcode(cmd->opcode)) {
            return nvme_resv_io(n, ns, cmd);
        }
        status = nvme_resv_cmd_check(n, ns, cmd->opcode);
        if (status) {
            return status;
        }
        req->resv_gen = qatomic_read(&ns->resv->preempt_gen);
    }
    /* x-opal: the locking ranges and the MBR shadow (SIIS 6.7) */
    if (unlikely(n->opal)) {
        uint16_t status;

        if (femu_opal_io(n, ns, cmd, req, &status)) {
            return status;
        }
    }
    /* kpio: the key tag of each I/O (Base 8.1.14) */
    if (unlikely(n->kpio_view)) {
        uint16_t status;

        if (femu_kpio_io(n, ns, cmd, req, &status)) {
            return status;
        }
    }

    switch (cmd->opcode) {
    case NVME_CMD_FLUSH:
        if ((!n->vwc || !n->features.volatile_wc) &&
            !(n->bb_params.prog_mode &&
              !strncmp(n->bb_params.prog_mode, "oneshot-", 8))) {
            return NVME_SUCCESS;
        }
        return nvme_flush(n, ns, cmd, req);
    /*
     * The optional commands run where the registry lists them, which is also
     * what the Commands Supported and Effects log and ONCS report.
     */
    case NVME_CMD_DSM:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_dsm(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_COMPARE:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            if (NS_ZNSSD(ns)) {
                uint16_t status = zns_check_compare(ns, cmd);

                if (status) {
                    return status;
                }
            }
            return nvme_compare(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_WRITE_ZEROES:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            uint16_t status = nvme_write_zeros(n, ns, cmd, req);

            if (!status && !req->write_data) {
                nvme_track_dirty(n, ns, req->slba, req->nlb);
            }
            return status;
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_COPY:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_copy(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_VERIFY:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_verify(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_WRITE_UNCOR:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_write_uncor(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_IO_MGMT_RECV:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_io_mgmt_recv(n, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_IO_MGMT_SEND:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_io_mgmt_send(n, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    default: {
        uint16_t ext_rc = NVME_INVALID_OPCODE | NVME_DNR;

        /* dispatch on the namespace's mode, not the controller's */
        if (ns->ext_ops.io_cmd) {
            ext_rc = ns->ext_ops.io_cmd(n, ns, cmd, req);
            if ((ext_rc & 0x7ff) != NVME_INVALID_OPCODE) {
                return ext_rc;
            }
        }
        if (unlikely(n->policy_plugin_inst != NULL) &&
            cmd->opcode >= 0xc0 &&
            n->policy_plugin_inst->desc->handle_vendor_cmd) {
            FemuVendorCmd vcmd;
            uint8_t kbuf[4096];
            uint32_t xfer = 0;
            uint8_t dir = cmd->opcode & 0x3;
            uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);

            memset(&vcmd, 0, sizeof(vcmd));
            vcmd.opcode = cmd->opcode;
            vcmd.flags = cmd->fuse;
            vcmd.cid = le16_to_cpu(cmd->cid);
            vcmd.nsid = le32_to_cpu(cmd->nsid);
            vcmd.cdw10 = le32_to_cpu(cmd->cdw10);
            vcmd.cdw11 = le32_to_cpu(cmd->cdw11);
            vcmd.cdw12 = le32_to_cpu(cmd->cdw12);
            vcmd.cdw13 = le32_to_cpu(cmd->cdw13);
            vcmd.cdw14 = le32_to_cpu(cmd->cdw14);
            vcmd.cdw15 = le32_to_cpu(cmd->cdw15);
            vcmd.now_ns = req->stime;
            if (dir && prp1 && vcmd.cdw10 > 0) {
                uint64_t pg_off = prp1 & (n->page_size - 1);

                xfer = MIN(vcmd.cdw10, (uint32_t)sizeof(kbuf));
                if (pg_off + xfer > n->page_size) {
                    return NVME_INVALID_FIELD | NVME_DNR;
                }
                vcmd.data = kbuf;
                vcmd.data_len = xfer;
                if (dir & 0x1) {
                    if (pci_dma_read(&n->parent_obj, prp1, kbuf,
                                     xfer) != MEMTX_OK) {
                        return NVME_DATA_TRAS_ERROR | NVME_DNR;
                    }
                } else {
                    memset(kbuf, 0, xfer);
                }
            }
            if (femu_plugin_handle_vendor_cmd(n->policy_plugin_inst, &vcmd)) {
                if ((dir & 0x2) && xfer && prp1) {
                    if (pci_dma_write(&n->parent_obj, prp1, kbuf,
                                      xfer) != MEMTX_OK) {
                        return NVME_DATA_TRAS_ERROR | NVME_DNR;
                    }
                }
                req->cqe.n.result = cpu_to_le32(vcmd.cqe_dw0);
                req->reqlat = vcmd.modeled_lat_ns;
                return vcmd.status;
            }
        }
        if (ns->ext_ops.io_cmd) {
            return ext_rc;
        }

        femu_err("%s, NVME_INVALID_OPCODE\n", __func__);
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    }
}

/* The opt-in model accesses payloads on the same thread as its write buffer. */
uint16_t nvme_power_io(FemuCtrl *n, NvmeRequest *req)
{
    return nvme_io_cmd(n, &req->cmd, req);
}
