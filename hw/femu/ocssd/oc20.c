#include "qemu/osdep.h"
#include "./oc20.h"
#include "./oc-timing.h"

static int64_t oc20_chip_op(FemuCtrl *n, NvmeNamespace *ns, uint64_t lba,
                            uint8_t page_type, uint32_t pe_cycles,
                            uint32_t sectors, int64_t now, int opcode);

static uint16_t oc20_dma_read(FemuCtrl *n, uint8_t *ptr, uint32_t len,
                              NvmeCmd *cmd)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    return dma_read_prp(n, ptr, len, prp1, prp2);
}

static uint16_t oc20_dma_write(FemuCtrl *n, uint8_t *ptr, uint32_t len,
                               NvmeCmd *cmd)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    return dma_write_prp(n, ptr, len, prp1, prp2);
}

#ifdef DEBUG_OC20
static int oc20_lba_str(char *buf, size_t bufsz, FemuCtrl *n,
                        NvmeNamespace *ns, uint64_t lba)
{
    Oc20Namespace *lns = ns->state;
    Oc20AddrF *addrf = &lns->lbaf;

    uint8_t pugrp, punit;
    uint16_t chunk;
    uint32_t sectr;

    pugrp = OC20_LBA_GET_GROUP(addrf, lba);
    punit = OC20_LBA_GET_PUNIT(addrf, lba);
    chunk = OC20_LBA_GET_CHUNK(addrf, lba);
    sectr = OC20_LBA_GET_SECTR(addrf, lba);

    return snprintf(buf, bufsz, "lba 0x%016"PRIx64" pugrp %"PRIu8
                    " punit %"PRIu8" chunk %"PRIu16" sectr %"PRIu32,
                    lba, pugrp, punit, chunk, sectr);
}
#endif

#ifdef DEBUG_OC20
static void pr_lba(Oc20Namespace *lns, uint64_t lba)
{
    Oc20AddrF *addrf = &lns->lbaf;

    uint64_t grp = OC20_LBA_GET_GROUP(addrf, lba);
    uint64_t lun = OC20_LBA_GET_PUNIT(addrf, lba);
    uint64_t chk = OC20_LBA_GET_CHUNK(addrf, lba);
    uint64_t sec = OC20_LBA_GET_SECTR(addrf, lba);

    femu_log("LBA(0x%lx): ch(%lu), lun(%lu), blk(%lu), sec(%lu)\n", lba, grp,
             lun, chk, sec);
}
#endif

static uint16_t oc20_init_chunk_info(Oc20Namespace *lns)
{
    Oc20CS *cs = lns->chunk_info;
    uint64_t chunks = lns->id_ctrl.geo.num_chk;
    uint64_t punits = lns->id_ctrl.geo.num_lun;
    uint32_t sectors = lns->id_ctrl.geo.clba;
    uint64_t i;

    Oc20AddrF addrf = lns->lbaf;
    for (i = 0; i < lns->chks_total; i++) {
        cs[i].state = OC20_CHUNK_FREE;
        cs[i].type = OC20_CHUNK_TYPE_SEQ;
        cs[i].wear_index = 0;
        cs[i].slba = (i / (chunks * punits)) << addrf.grp_offset |
                     (i % (chunks * punits) / chunks) << addrf.lun_offset |
                     (i % chunks) << addrf.chk_offset;
        cs[i].cnlb = sectors;
        cs[i].wp = 0;
    }

    return NVME_SUCCESS;
}

static Oc20CS *oc20_chunk_get_state(FemuCtrl *n, NvmeNamespace *ns, uint64_t lba)
{
    Oc20Namespace *lns = ns->state;

    if (!oc20_lba_valid(n, ns, lba)) {
        return NULL;
    }

    return &lns->chunk_info[oc20_lba_to_chunk_index(n, ns, lba)];
}

typedef struct Oc20WritePointer {
    Oc20CS *chunk;
    uint64_t next;
} Oc20WritePointer;

/* Commit each sequential chunk once, after all data has transferred. */
static void oc20_commit_write(const Oc20WritePointer *updates, unsigned nr)
{
    for (unsigned i = 0; i < nr; i++) {
        Oc20CS *chunk = updates[i].chunk;

        chunk->wp = updates[i].next;
        chunk->state = chunk->wp == chunk->cnlb ?
                       OC20_CHUNK_CLOSED : OC20_CHUNK_OPEN;
    }
}

/*
 * Charge each consecutive chunk run once. With page or bus timing a
 * NAND page boundary also starts a new operation. Parallel units share
 * the command arrival time and the last one sets the completion time.
 */
static void oc20_advance_status(FemuCtrl *n, NvmeRequest *req,
                                const uint64_t *lbas)
{
    Oc20Namespace *lns = req->ns->state;
    const Oc20AddrF *addrf = &lns->lbaf;
    bool pages = n->oc_params.page_types || n->oc_params.oc20_channel_timing;
    uint32_t span = n->oc_params.secs_per_pg * n->oc_params.num_pln;
    int64_t done = req->stime;

    for (uint32_t i = 0; i < req->nlb; ) {
        uint64_t lba = lbas[i];
        uint64_t chunk = lba & ~addrf->sec_mask;
        uint64_t page = OC20_LBA_GET_SECTR(addrf, lba) / span;
        Oc20CS *cs = oc20_chunk_get_state(n, req->ns, lba);
        uint32_t pe = cs ? cs->wear_index : 0;
        uint32_t first = i++;
        uint8_t type = 0;
        int64_t end;

        while (i < req->nlb && (lbas[i] & ~addrf->sec_mask) == chunk &&
               (!pages || OC20_LBA_GET_SECTR(addrf, lbas[i]) / span == page)) {
            i++;
        }
        if (n->oc_params.page_types) {
            type = get_page_type(n->flash_type,
                                 MIN(page, MAX_SUPPORTED_PAGES_PER_BLOCK - 1));
        }
        end = oc20_chip_op(n, req->ns, lba, type, pe, i - first,
                           req->stime, req->cmd_opcode);
        done = MAX(done, end);
    }
    req->expire_time = done;
}

/*
 * Validate contiguous runs against the position left by earlier runs of
 * this command. A vector may interleave chunks. Its first visit to each
 * sequential chunk reserves one local slot, at most one per address.
 */
static uint16_t oc20_prepare_write(FemuCtrl *n, NvmeRequest *req,
                                   const uint64_t *lbas,
                                   Oc20WritePointer *updates, unsigned *nr)
{
    NvmeNamespace *ns = req->ns;
    Oc20Namespace *lns = ns->state;
    const Oc20AddrF *addrf = &lns->lbaf;
    uint64_t seen = 0;
    unsigned i = 0;

    while (i < req->nlb) {
        unsigned first = i;
        uint64_t lba = lbas[i++];
        Oc20CS *chunk = oc20_chunk_get_state(n, ns, lba);
        uint64_t start = OC20_LBA_GET_SECTR(addrf, lba);
        uint64_t end, bit;
        unsigned slot = *nr;

        if (!chunk || (chunk->state != OC20_CHUNK_FREE &&
                       chunk->state != OC20_CHUNK_OPEN)) {
            return NVME_WRITE_FAULT | NVME_DNR;
        }
        while (i < req->nlb && !((lbas[i] ^ lba) & ~addrf->sec_mask)) {
            if (lbas[i] != lbas[i - 1] + 1) {
                return OC20_OUT_OF_ORDER_WRITE | NVME_DNR;
            }
            i++;
        }
        end = start + (i - first);
        if (end > chunk->cnlb) {
            return NVME_WRITE_FAULT | NVME_DNR;
        }
        if (chunk->type == OC20_CHUNK_TYPE_RAN) {
            if (chunk->state != OC20_CHUNK_OPEN) {
                return NVME_WRITE_FAULT | NVME_DNR;
            }
            continue;
        }

        /* A clear bit rules out a revisit. Resolve collisions by identity. */
        bit = 1ULL << ((chunk - lns->chunk_info) & 63);
        if (seen & bit) {
            for (slot = 0; slot < *nr; slot++) {
                if (updates[slot].chunk == chunk) {
                    break;
                }
            }
        }
        if (start != (slot == *nr ? chunk->wp : updates[slot].next)) {
            return OC20_OUT_OF_ORDER_WRITE | NVME_DNR;
        }
        if (slot == *nr) {
            seen |= bit;
            updates[slot].chunk = chunk;
            (*nr)++;
        }
        updates[slot].next = end;
    }
    return NVME_SUCCESS;
}

static uint16_t oc20_rw_check_chunk_read(FemuCtrl *n,
                                         NvmeRequest *req, uint64_t lba)
{
    NvmeNamespace *ns = req->ns;
    Oc20Namespace *lns = ns->state;
    Oc20AddrF *addrf = &lns->lbaf;
    Oc20Params *params = &n->params.oc20;

    uint64_t sectr, mw_cunits, wp;
    uint8_t state;

    Oc20CS *cnk;

    cnk = oc20_chunk_get_state(n, ns, lba);
    if (!cnk) {
        return NVME_LBA_RANGE | NVME_DNR;
    }

    sectr = OC20_LBA_GET_SECTR(addrf, lba);
    mw_cunits = params->mw_cunits;
    wp = cnk->wp;
    state = cnk->state;

    if (cnk->type == OC20_CHUNK_TYPE_RAN) {
        /* for OC20_CHUNK_TYPE_RAN it is sufficient to ensure that the chunk is
           OPEN and that we are reading a valid LBA */
        if (state != OC20_CHUNK_OPEN || sectr >= cnk->cnlb) {
            return NVME_DULB;
        }

        return NVME_SUCCESS;
    }

    if (state == OC20_CHUNK_CLOSED && sectr < wp) {
        return NVME_SUCCESS;
    }

    if (state == OC20_CHUNK_OPEN) {
        if (wp < mw_cunits) {
            return NVME_DULB;
        }

        if (sectr < (wp - mw_cunits)) {
            return NVME_SUCCESS;
        }
    }

    return NVME_DULB;
}

static uint16_t oc20_rw_check_read_req(FemuCtrl *n,
                                       NvmeRequest *req, const uint64_t *lbas,
                                       uint64_t *predef)
{
    uint16_t err;
    int i;

    for (i = 0; i < req->nlb; i++) {
        err = oc20_rw_check_chunk_read(n, req, lbas[i]);
        if (err) {
            /*
             * Only an unwritten block may be skipped. The range error added
             * beside it also has the DULB bits set, so a bitmask test let an
             * address outside the geometry carry on into the transfer and
             * return whatever sector the dense index landed on.
             */
            if (err == NVME_DULB) {
                /* one bit per address, and the count reaches 64 */
                *predef |= 1ULL << i;
                continue;
            }

            return err;
        }
    }

    return NVME_SUCCESS;
}

static uint16_t oc20_chunk_set_free(FemuCtrl *n, NvmeNamespace *ns,
                                    uint64_t lba, Oc20CS *chunk_meta,
                                    bool *erased)
{
    Oc20Params *params = &n->params.oc20;
    Oc20Namespace *lns = ns->state;

    uint32_t resetfail_prob = 0;

    *erased = false;
    if (lns->resetfail) {
        resetfail_prob = lns->resetfail[oc20_lba_to_chunk_index(n, ns, lba)];
    }

    if (resetfail_prob) {
        if ((rand() % 100) < resetfail_prob) {
            /* the erase ran and failed: the chunk is marked offline */
            chunk_meta->state = OC20_CHUNK_OFFLINE;
            chunk_meta->wp = 0xffff;
            *erased = true;
            return OC20_OFFLINE_CHUNK | NVME_DNR;
        }
    }

    if (chunk_meta->state & OC20_CHUNK_RESETABLE) {
        switch (chunk_meta->state) {
        case OC20_CHUNK_FREE:
            if (!(params->mccap & OC20_PARAMS_MCCAP_MULTIPLE_RESETS)) {
                return OC20_INVALID_RESET | NVME_DNR;
            }
            break;
        case OC20_CHUNK_OPEN:
            if (!(params->mccap & OC20_PARAMS_MCCAP_EARLY_RESET)) {
                return OC20_INVALID_RESET | NVME_DNR;
            }
            break;
        }

        chunk_meta->state = OC20_CHUNK_FREE;
        chunk_meta->wear_index++;
        chunk_meta->wp = 0;
        *erased = true;

        return NVME_SUCCESS;
    }

    return NVME_DNR | OC20_OFFLINE_CHUNK;
}

static unsigned get_unsigned(char *string, const char *key, unsigned int *value)
{
    char *keyvalue = strstr(string, key);
    if (!keyvalue) {
        return 0;
    }
    return sscanf(keyvalue + strlen(key), "%u", value);
}

static int get_ch_lun_chk(char *chunkinfo, unsigned int *grp, unsigned int *lun,
                          unsigned int *chk)
{
    if (!get_unsigned(chunkinfo, "grp=", grp)) {
        return 0;
    }

    if (!get_unsigned(chunkinfo, "pu=", lun)) {
        return 0;
    }

    if (!get_unsigned(chunkinfo, "chk=", chk)) {
        return 0;
    }

    return 1;
}

static int get_chunk_meta_index(FemuCtrl *n, NvmeNamespace *ns,
                                unsigned int grp, unsigned int lun,
                                unsigned int chk)
{
    Oc20Namespace *lns = ns->state;
    Oc20IdGeo *geo = &lns->id_ctrl.geo;

    if (chk >= geo->num_chk) {
        return -1;
    }

    if (lun >= geo->num_lun) {
        return -1;
    }

    if (grp >= geo->num_grp) {
        return -1;
    }

    return geo->num_chk * (grp * geo->num_lun + lun) + chk;
}

static int set_resetfail_chunk(FemuCtrl *n, NvmeNamespace *ns, char *chunkinfo)
{
    Oc20Namespace *lns = ns->state;
    unsigned int ch, lun, chk, resetfail_prob;
    int i;

    if (!get_ch_lun_chk(chunkinfo, &ch, &lun, &chk)) {
        return 1;
    }

    if (!get_unsigned(chunkinfo, "resetfail_prob=", &resetfail_prob)) {
        return 1;
    }

    if (resetfail_prob > 100) {
        return 1;
    }

    i = get_chunk_meta_index(n, ns, ch, lun, chk);
    if (i < 0) {
        return 1;
    }

    lns->resetfail[i] = resetfail_prob;

    return 0;
}

static int set_writefail_sector(FemuCtrl *n, NvmeNamespace *ns, char *secinfo)
{
    Oc20Namespace *lns = ns->state;
    Oc20AddrF *addrf = &lns->lbaf;
    Oc20IdGeo *geo = &lns->id_ctrl.geo;
    unsigned int ch, lun, chk, sec, writefail_prob;
    uint64_t lba;

    if (!get_ch_lun_chk(secinfo, &ch, &lun, &chk)) {
        return 1;
    }

    if (ch >= geo->num_grp || lun >= geo->num_lun || chk >= geo->num_chk) {
        return 1;
    }

    if (!get_unsigned(secinfo, "sec=", &sec)) {
        return 1;
    }

    if (sec >= geo->clba) {
        return 1;
    }

    if (!get_unsigned(secinfo, "writefail_prob=", &writefail_prob)) {
        return 1;
    }

    if (writefail_prob > 100) {
        return 1;
    }

    lba = OC20_LBA(addrf, ch, lun, chk, sec);
    lns->writefail[oc20_lba_to_sector_index(n, ns, lba)] = writefail_prob;

    return 0;
}

static int oc20_resetfail_load(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{
    Oc20Params *params = &n->params.oc20;
    FILE *fp;
    char line[256];

    if (!params->resetfail_fname) {
        return 0;
    }

    fp = fopen(params->resetfail_fname, "r");
    if (!fp) {
        error_setg(errp, "OC 2.0: could not open resetfail file '%s'",
                   params->resetfail_fname);
        return 1;
    }

    while (fgets(line, sizeof(line), fp)) {
        if (set_resetfail_chunk(n, ns, line)) {
            fclose(fp);
            error_setg(errp, "OC 2.0: invalid resetfail entry in '%s'",
                       params->resetfail_fname);
            return 1;
        }
    }

    fclose(fp);
    return 0;
}

static int oc20_writefail_load(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{
    Oc20Params *params = &n->params.oc20;
    FILE *fp;
    char line[256];

    if (!params->writefail_fname) {
        return 0;
    }

    fp = fopen(params->writefail_fname, "r");
    if (!fp) {
        error_setg(errp, "OC 2.0: could not open writefail file '%s'",
                   params->writefail_fname);
        return 1;
    }

    while (fgets(line, sizeof(line), fp)) {
        if (set_writefail_sector(n, ns, line)) {
            fclose(fp);
            error_setg(errp, "OC 2.0: invalid writefail entry in '%s'",
                       params->writefail_fname);
            return 1;
        }
    }

    fclose(fp);
    return 0;
}

/* Inline addresses are already decoded. Lists are little-endian on DMA. */
static uint16_t oc20_get_lbas(FemuCtrl *n, NvmeRequest *req, uint64_t lbal,
                              uint32_t nlb, bool vector, uint64_t *lbas)
{
    if (nlb > OC20_CMD_MAX_LBAS) {
        nvme_set_error_page(n, req->sq->sqid, req->cqe.cid, NVME_INVALID_FIELD,
                            offsetof(Oc20RwCmd, lbal), 0, req->ns->id, 0, 0);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (vector && nlb > 1) {
        if (nvme_addr_read(n, lbal, lbas, nlb * sizeof(*lbas))) {
            return NVME_DATA_TRAS_ERROR | NVME_DNR;
        }
        for (uint32_t i = 0; i < nlb; i++) {
            le64_to_cpus(&lbas[i]);
        }
    } else {
        for (uint32_t i = 0; i < nlb; i++) {
            lbas[i] = lbal + i;
        }
    }
    req->nlb = nlb;
    req->slba = lbas[0];
    return NVME_SUCCESS;
}

static uint16_t oc20_rw(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req,
                        const uint64_t *lbas)
{
    int ret;
    Oc20RwCmd *lrw = (Oc20RwCmd *)cmd;
    Oc20Namespace *lns = req->ns->state;
    uint8_t meta[OC20_CMD_MAX_LBAS][OC20_META_BYTES];
    uint64_t mptr = le64_to_cpu(cmd->mptr);
    NvmeNamespace *ns = req->ns;
    uint64_t prp1 = le64_to_cpu(lrw->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(lrw->dptr.prp2);
    uint32_t nlb = req->nlb;
    int lbads = NVME_ID_NS_LBADS(ns);
    uint16_t err;
    int i;
    Oc20WritePointer updates[OC20_CMD_MAX_LBAS];
    unsigned nr_updates = 0;
    uint64_t predef = 0;
    uint8_t pattern = (ns->id_ns.dlfeat & 0x7) == 0x2 ? 0xff : 0x00;

    err = nvme_check_mdts(n, (uint64_t)nlb << lbads);
    if (err) {
        return err;
    }

    req->is_write = oc20_rw_is_write(req);
    if (req->is_write) {
        err = oc20_prepare_write(n, req, lbas, updates, &nr_updates);
    } else {
        err = oc20_rw_check_read_req(n, req, lbas, &predef);
    }
    if (err) {
        return err;
    }

    /* Fetch all write metadata before modifying data or chunk state. */
    if (mptr && req->is_write &&
        nvme_addr_read(n, mptr, meta, nlb * OC20_META_BYTES)) {
        return NVME_DATA_TRAS_ERROR | NVME_DNR;
    }
    err = femu_map_oc_vector(n, req, prp1, prp2, nlb, lbads);
    if (err) {
        return err;
    }
    uint64_t aio_sector_list[OC20_CMD_MAX_LBAS];
    for (i = 0; i < nlb; i++) {
#ifdef DEBUG_OC20
        pr_lba(ns->state, lbas[i]);
#endif
        /*
         * The address is sparse -- group/punit/chunk/sector sit at fixed bit
         * offsets -- so it has to be turned into a position before it can index
         * the flat backing store. Shifting the raw value ran far past the end
         * of it and wrote over whatever followed.
         */
        uint64_t sect = oc20_lba_to_sector_index(n, ns, lbas[i]);

        aio_sector_list[i] = ns->backend_offset + (sect << lbads);
    }
    /* Fill unreadable sectors in vector order without copying stale data. */
    ret = backend_rw_vector(n->mbe, &req->qsg, aio_sector_list, req->is_write,
                            predef, pattern);
    if (ret) {
        return ret == -EIO ? NVME_DATA_TRAS_ERROR | NVME_DNR :
                             NVME_LBA_RANGE | NVME_DNR;
    }

    /* Chunk locks cover the data transfer, metadata and pointer commit. */
    if (mptr && req->is_write && !qatomic_read(&lns->metadata_used)) {
        qatomic_set(&lns->metadata_used, true);
    }
    /* Keep the zero allocation untouched for data-only workloads. */
    if (mptr || (req->is_write && qatomic_read(&lns->metadata_used))) {
        for (i = 0; i < nlb; i++) {
            uint64_t index = (aio_sector_list[i] - ns->backend_offset) >> lbads;
            uint8_t *entry = lns->metadata[index];

            if (req->is_write) {
                if (mptr) {
                    memcpy(entry, meta[i], OC20_META_BYTES);
                } else {
                    memset(entry, 0, OC20_META_BYTES);
                }
            } else if (predef & (1ULL << i)) {
                memset(meta[i], pattern, OC20_META_BYTES);
            } else {
                memcpy(meta[i], entry, OC20_META_BYTES);
            }
        }
        if (!req->is_write &&
            femu_dma_write(n, mptr, meta, nlb * OC20_META_BYTES)) {
            return NVME_DATA_TRAS_ERROR | NVME_DNR;
        }
    }
    oc20_advance_status(n, req, lbas);
    oc20_commit_write(updates, nr_updates);
    return NVME_SUCCESS;
}

static uint16_t oc20_identify(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeNamespace *ns;
    uint32_t nsid = le32_to_cpu(cmd->nsid);

    if (unlikely(nsid == 0 || nsid > n->num_namespaces)) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    ns = &n->namespaces[nsid - 1];

    return oc20_dma_read(n, (uint8_t *) &((Oc20Namespace *)ns->state)->id_ctrl,
                         sizeof(Oc20NamespaceGeometry), cmd);
}

/*
 * A chunk reset takes its parallel unit for one erase, so resets of chunks on
 * one unit queue up behind each other and resets on other units overlap.
 */
static void oc20_charge_reset(FemuCtrl *n, NvmeNamespace *ns,
                              NvmeRequest *req, uint64_t lba,
                              uint32_t pe_cycles)
{
    int64_t ts = oc20_chip_op(n, ns, lba, 0, pe_cycles, 0, req->stime,
                              OC20_CMD_VECT_ERASE);

    if (ts > req->expire_time) {
        req->expire_time = ts;
    }
}

/*
 * Vector Chunk Reset works on each entry of the LBA list on its own. An entry
 * that fails does not stop the others; its bit in Dword 0 and 1 of the
 * completion is set, and the command reports the status of the first failure.
 * With a metadata pointer, each entry gets the chunk descriptor after the
 * command, in list order.
 */
static uint16_t oc20_erase(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req,
                           const uint64_t *lbas)
{
    hwaddr mptr = le64_to_cpu(cmd->mptr);
    uint64_t failed = 0;
    uint16_t status = NVME_SUCCESS;

    for (uint32_t i = 0; i < req->nlb; i++) {
        Oc20CS *cs = oc20_chunk_get_state(n, req->ns, lbas[i]);
        uint32_t pe = cs ? cs->wear_index : 0;
        bool erased = false;
        uint16_t err;

        err = cs ? oc20_chunk_set_free(n, req->ns, lbas[i], cs, &erased) :
                   OC20_INVALID_RESET | NVME_DNR;
        if (err) {
            failed |= 1ULL << i;
            if (status == NVME_SUCCESS) {
                status = err;
            }
        }
        if (erased) {
            Oc20Namespace *lns = req->ns->state;
            uint64_t first = (cs - lns->chunk_info) * lns->secs_per_chk;

            if (qatomic_read(&lns->metadata_used)) {
                memset(lns->metadata[first], 0,
                       lns->secs_per_chk * OC20_META_BYTES);
            }
            oc20_charge_reset(n, req->ns, req, lbas[i], pe);
        }

        if (mptr) {
            if (cs) {
                nvme_addr_write(n, mptr, cs, sizeof(*cs));
            }
            mptr += sizeof(Oc20CS);
        }
    }

    req->cqe.res64 = cpu_to_le64(failed);

    return status;
}

/*
 * The set direction of the chunk log is FEMU's own, for a host that wants to
 * put chunks into a given state. The I/O path trusts these descriptors -- it
 * bounds a sector by cnlb and places writes at wp -- so the host's bytes are
 * staged and checked first: whole descriptors only, the address and size left
 * as the controller has them, a defined state and type, and a write pointer
 * the state allows. Nothing changes unless all of them pass.
 */
static uint16_t oc20_set_chunks(FemuCtrl *n, Oc20Namespace *lns, uint64_t off,
                                uint32_t len, NvmeCmd *cmd)
{
    g_autofree Oc20CS *cs = NULL;
    Oc20CS *cur;
    uint32_t nr = len / sizeof(Oc20CS);
    uint16_t ret;
    bool resume;
    uint32_t i;

    if (off % sizeof(Oc20CS) || len % sizeof(Oc20CS)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    cs = g_try_new(Oc20CS, nr);
    if (!cs) {
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    ret = oc20_dma_write(n, (uint8_t *)cs, len, cmd);
    if (ret) {
        return ret;
    }

    cur = lns->chunk_info + off / sizeof(Oc20CS);
    for (i = 0; i < nr; i++) {
        uint64_t wp = le64_to_cpu(cs[i].wp);
        uint64_t cnlb = le64_to_cpu(cs[i].cnlb);
        bool ok;

        if (le64_to_cpu(cs[i].slba) != cur[i].slba || cnlb != cur[i].cnlb ||
            (cs[i].type != OC20_CHUNK_TYPE_SEQ &&
             cs[i].type != OC20_CHUNK_TYPE_RAN)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        switch (cs[i].state) {
        case OC20_CHUNK_FREE:
            ok = wp == 0;
            break;
        case OC20_CHUNK_OPEN:
            ok = wp < cnlb;
            break;
        case OC20_CHUNK_CLOSED:
            ok = wp <= cnlb;
            break;
        case OC20_CHUNK_OFFLINE:
            ok = true;
            break;
        default:
            ok = false;
            break;
        }
        if (!ok) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    /* the pollers read and advance these descriptors */
    resume = nvme_pause_pollers(n);
    for (i = 0; i < nr; i++) {
        cur[i].state = cs[i].state;
        cur[i].type = cs[i].type;
        cur[i].wear_index = cs[i].wear_index;
        cur[i].wp = le64_to_cpu(cs[i].wp);
    }
    nvme_resume_pollers(n, resume);

    return NVME_SUCCESS;
}

static uint16_t oc20_chunk_info(FemuCtrl *n, NvmeCmd *cmd, uint64_t buf_len,
                                uint64_t off)
{
    NvmeNamespace *ns;
    Oc20Namespace *lns;
    uint8_t *log_page;
    uint64_t log_len;
    uint32_t trans_len, nsid;
    uint16_t ret;

    nsid = le32_to_cpu(cmd->nsid);
    if (unlikely(nsid == 0 || nsid > n->num_namespaces)) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    ns = &n->namespaces[nsid - 1];

    lns = ns->state;

    log_len = (uint64_t)lns->chks_total * sizeof(Oc20CS);

    /*
     * A host that reads this log in fixed-size chunks asks for the last one
     * past the end. That is a bad field, not a reason to take the process
     * down with it.
     *
     * Test the offset on its own before going near the length. Comparing
     * their sum instead let the sum wrap: an offset just below 2^64 with a
     * small length came to nearly zero, passed, and then moved the pointer
     * to before the buffer -- which the set direction of this command writes
     * the host's own bytes through.
     */
    if (unlikely(buf_len > UINT32_MAX || off >= log_len ||
                 buf_len > log_len - off)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    trans_len = buf_len;

    log_page = (uint8_t *) lns->chunk_info + off;

    if (cmd->opcode == NVME_ADM_CMD_GET_LOG_PAGE) {
        /* Copy a coherent descriptor image even with one active poller. */
        bool resume = nvme_pause_pollers(n);

        ret = oc20_dma_read(n, log_page, trans_len, cmd);
        nvme_resume_pollers(n, resume);
        return ret;
    }
    return oc20_set_chunks(n, lns, off, trans_len, cmd);
}

static uint16_t oc20_get_log(FemuCtrl *n, NvmeCmd *cmd)
{
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint32_t dw12 = le32_to_cpu(cmd->cdw12);
    uint32_t dw13 = le32_to_cpu(cmd->cdw13);
    uint16_t lid = dw10 & 0xff;
    uint32_t numdl, numdu;
    uint64_t len;
    uint64_t off, lpol, lpou;

    numdl = (dw10 >> 16);
    numdu = (dw11 & 0xffff);
    lpol = dw12;
    lpou = dw13;

    len = ((((uint64_t)numdu << 16) | numdl) + 1) << 2;
    off = (lpou << 32ULL) | lpol;

    switch (lid) {
    case OC20_CHUNK_INFO:
        return oc20_chunk_info(n, cmd, len, off);
    default:
        return NVME_INVALID_LOG_ID | NVME_DNR;
    }
}

static uint16_t oc20_set_log(FemuCtrl *n, NvmeCmd *cmd)
{
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint32_t dw12 = le32_to_cpu(cmd->cdw12);
    uint32_t dw13 = le32_to_cpu(cmd->cdw13);
    uint16_t lid = dw10 & 0xff;
    uint32_t numdl, numdu;
    uint64_t len;
    uint64_t off, lpol, lpou;

    /* NVMe R1.3 */
    numdl = (dw10 >> 16);
    numdu = (dw11 & 0xffff);
    lpol = dw12;
    lpou = dw13;

    len = ((((uint64_t)numdu << 16) | numdl) + 1) << 2;
    off = (lpou << 32ULL) | lpol;

    switch (lid) {
    case OC20_CHUNK_INFO:
        return oc20_chunk_info(n, cmd, len, off);
    default:
        return NVME_INVALID_LOG_ID | NVME_DNR;
    }
}

static uint16_t oc20_admin_cmd(FemuCtrl *n, NvmeCmd *cmd)
{
    switch (cmd->opcode) {
    case OC20_ADM_CMD_IDENTIFY:
        femu_debug("oc20_identify\n");
        return oc20_identify(n, cmd);
    case OC20_ADM_CMD_SET_LOG_PAGE:
        return oc20_set_log(n, cmd);
    default:
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
}

#define OC20_CHUNK_LOCKS 64

/*
 * A vector can name several chunks in any order. Acquire their stripes
 * once, in ascending order, before checking write pointers or read state.
 * Leave unrelated chunks available to other pollers during the copy.
 */
static uint64_t oc20_lock_chunks(Oc20Namespace *lns, const uint64_t *lbas,
                                 uint32_t count)
{
    Oc20AddrF *fmt = &lns->lbaf;
    uint64_t mask = 0;

    for (uint32_t i = 0; i < count; i++) {
        /* Spread matching chunk numbers even with 64 chunks per unit. */
        uint64_t unit = OC20_LBA_GET_GROUP(fmt, lbas[i]) *
                        lns->id_ctrl.geo.num_lun +
                        OC20_LBA_GET_PUNIT(fmt, lbas[i]);
        uint64_t idx = OC20_LBA_GET_CHUNK(fmt, lbas[i]) + unit;

        mask |= 1ULL << (idx % OC20_CHUNK_LOCKS);
    }
    for (uint64_t left = mask; left; left &= left - 1) {
        qemu_mutex_lock(&lns->chunk_locks[ctz64(left)].lock);
    }
    return mask;
}

static uint16_t oc20_io_cmd(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                            NvmeRequest *req)
{
    Oc20Namespace *lns = ns->state;
    Oc20RwCmd *rw = (Oc20RwCmd *)cmd;
    uint64_t lbas[OC20_CMD_MAX_LBAS];
    uint32_t count = le16_to_cpu(rw->nlb) + 1;
    uint64_t locks = 0;
    uint16_t status;
    bool vector;

    if (cmd->opcode != OC20_CMD_VECT_ERASE && cmd->psdt != NVME_PSDT_PRP) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    switch (cmd->opcode) {
    case NVME_CMD_READ:
    case NVME_CMD_WRITE:
        /* SPDK uses ordinary commands for contiguous addresses. */
        vector = false;
        break;
    case OC20_CMD_VECT_READ:
    case OC20_CMD_VECT_WRITE:
    case OC20_CMD_VECT_ERASE:
        vector = true;
        break;
    default:
        return NVME_INVALID_OPCODE | NVME_DNR;
    }

    status = oc20_get_lbas(n, req, le64_to_cpu(rw->lbal), count, vector, lbas);
    if (status) {
        return status;
    }
    if (lns->chunk_locks) {
        locks = oc20_lock_chunks(lns, lbas, count);
    }

    status = cmd->opcode == OC20_CMD_VECT_ERASE ?
             oc20_erase(n, cmd, req, lbas) : oc20_rw(n, cmd, req, lbas);

    for (; locks; locks &= locks - 1) {
        qemu_mutex_unlock(&lns->chunk_locks[ctz64(locks)].lock);
    }
    return status;
}

/* charge @ns for its chunk state; see query-femu-memory */
static void oc20_mem_charge(NvmeNamespace *ns)
{
    Oc20Namespace *lns = ns->state;
    uint64_t now[FEMU_MEM__MAX] = { 0 };

    if (lns) {
        now[FEMU_MEM_MEDIA] = sizeof(*lns) + lns->chunkinfo_size +
            ns->ns_blks * sizeof(*lns->metadata) +
            (lns->chunk_locks ? OC20_CHUNK_LOCKS * sizeof(Oc20ChunkLock) : 0) +
            (lns->resetfail ? lns->chks_total * sizeof(*lns->resetfail) : 0);
    }
    nvme_ns_mem_mode(ns, now);
}

static void oc20_free_namespace(FemuCtrl *n, NvmeNamespace *ns)
{
    static const uint64_t none[FEMU_MEM__MAX];
    Oc20Namespace *lns = ns->state;

    if (!lns) {
        return;
    }
    nvme_ns_mem_mode(ns, none);
    g_free(lns->writefail);
    g_free(lns->resetfail);
    if (lns->chunk_locks) {
        for (int i = 0; i < OC20_CHUNK_LOCKS; i++) {
            qemu_mutex_destroy(&lns->chunk_locks[i].lock);
        }
        qemu_vfree(lns->chunk_locks);
    }
    g_free(lns->metadata);
    g_free(lns->chunk_info);
    g_free(lns);
    ns->state = NULL;
}

static void femu_oc20_init_id_ctrl(FemuCtrl *n, Oc20NamespaceGeometry *ln,
                                   uint32_t num_chunks,
                                   uint32_t num_secs_per_chunk)
{
    uint8_t mjr, mnr;
    uint16_t num_groups, num_punits;
    uint32_t mccap, wit, ws_min, ws_opt, mw_cunits;
    uint32_t trdt, trdm, twrt, twrm, tcrst, tcrsm;
    uint32_t max_open_chks, max_open_punits;

    /*
     * Byte 0: Major Version Number (MJR)
     * - Value 1: OCSSD Revision 1.2
     * - Value 2: OCSSD Revision 2.0
     */
    mjr = 2;

    /* Byte 1: Minor Version Number (MNR) */
    mnr = 0;

    /* Byte 2-7: Reserved */

    /*
     * Byte 8-15: LBA Format (LBAF)
     * 8 : Group bit length - Number of bits assigned to Group addressing
     * 9 : PU bit length - number of bits assigned to PU addressing
     * 10: Chunk bit length - number of bits assigned to Chunk addressing
     * 11: Logical block bit length - number of bits assigned to logical blocks
     *     within Chunk
     * 12-15: Reserved
     */
    /* Coperd: lbaf is auto-calculated below */

    /*
     * Byte 16-19: Media and Controller Capabilities (MCCAP):
     * Bit 0: Support for Vector Chunk Copy IO Command
     * Bit 1: Support for multi-resets when a chunk is in free state
     */
    mccap = 0x0;

    /* Byte 20-31: Reserved */

    /* Byte 32: Wear-level Index Delta Threshold (WIT) */
    wit = 0;

    /* Byte 33-63: Reserved */

    /* Byte 64-65: Number of Groups (NUM_GRP) */
    num_groups = n->oc_params.num_ch;
    num_punits = n->oc_params.num_lun;

    /* Byte 128-131: Minimum Write Size (WS_MIN) */
    ws_min = 4;

    /* Byte 132-135: Optimal Write Size (WS_OPT) */
    ws_opt = 8;

    /* Byte 136-139: Cache Minimum Write Size Units (MW_CUNITS) */
    mw_cunits = 24;

    /* Byte 140-143: Maximum Open Chunks (MAXOC) */
    max_open_chks = 0; /* 0 indicates all available chunks can be open at any
                          given time */

    /* Byte 144-147: Maximum Open Chunks per PU (MAXOCPU) */
    max_open_punits = 0; /* If zero, the maximum open chunks defines the upper
                            limit of open chunks available in a parallel unit */

    /* Byte 148:191 Reserved */

    /* Byte 192-195: tRD Typical - Typical time to read a write unit (in ns) */
    trdt = 70000;
    /* Byte 196-199: RD Max (TRDM) - Max time to read a write unit (in ns) */
    trdm = 100000;
    /* Byte 200-203: tWR Typical - Typical time to write a write unit (in ns) */
    twrt = 1900000;
    /* Byte 204-207: tWR Max (TWRM) - Max time to write a write time (in ns) */
    twrm = 3500000;
    /* Byte 208-211: tCRS Typical (TCRST) - Typical chunk reset time (in ns) */
    tcrst = 3000000;
    /* Byte 212-215: tCRS Max (TCRSM) - Max chunk reset time (in ns) */
    tcrsm = 3000000;

    /* Byte 255-216: Reserved */
    /* Byte 3071-256: Reserved */
    /* Byte 3072-4095: Vendor Specific */

    *ln = (Oc20NamespaceGeometry) {
        .ver.major = mjr,
        .ver.minor = mnr,
        .lbaf = (Oc20IdLBAF) {
            .grp_len = 32 - clz32(num_groups - 1),
            .lun_len = 32 - clz32(num_punits - 1),
            .chk_len = 32 - clz32(num_chunks - 1),
            .sec_len = 32 - clz32(num_secs_per_chunk - 1),
        },
        .mccap = mccap,
        .wit   = wit,
        .geo = (Oc20IdGeo) {
            .num_grp = num_groups,
            .num_lun = num_punits,
            .num_chk = num_chunks,
            .clba    = num_secs_per_chunk,
        },
        .wrt = (Oc20IdWrt) {
            .ws_min = ws_min,
            .ws_opt = ws_opt,
            .mw_cunits = mw_cunits,
            .max_open_chks = max_open_chks,
            .max_open_punits = max_open_punits,
        },
        .perf = (Oc20IdPerf) {
            .trdt = cpu_to_le32(trdt),
            .trdm = cpu_to_le32(trdm),
            .tprt = cpu_to_le32(twrt),
            .tprm = cpu_to_le32(twrm),
            .tbet = cpu_to_le32(tcrst),
            .tbem = cpu_to_le32(tcrsm),
        },
    };
}

static int oc20_init_namespace(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{
    Oc20Ctrl *ln = n->ext_ops.state;
    NvmeIdNs *id_ns = &ns->id_ns;
    Oc20Params *params = &n->params.oc20;
    Oc20NamespaceGeometry *id_ctrl;
    Oc20IdGeo *id_geo;
    Oc20AddrF *lbaf;
    Oc20Namespace *lns;
    uint64_t units = n->oc_params.num_ch * n->oc_params.num_lun;
    uint64_t sectors = (uint64_t)n->oc_params.secs_per_pg *
                       n->oc_params.pgs_per_blk * n->oc_params.num_pln;
    uint64_t chunks = ns->size / ln->blk_hdr.sector_size / (sectors * units);

    /*
     * OC 2.0 always stores 4 KiB of data per sector. Chunk descriptors
     * and metadata do not consume space in the data backend.
     */
    id_ns->nsfeat = 0x4;
    id_ns->nlbaf = 0;
    id_ns->flbas = 0;
    id_ns->lbaf[0].lbads = 63 - clz64(ln->blk_hdr.sector_size);
    id_ns->lbaf[0].ms = cpu_to_le16(ln->blk_hdr.md_size);
    id_ns->mc = 2; /* separate metadata buffer */
    ns->lbaf = id_ns->lbaf[0];
    if (!chunks) {
        error_setg(errp, "OC 2.0 needs at least one chunk per parallel unit "
                   "(%" PRIu64 " sectors at 4096 bytes)", sectors * units);
        return 1;
    }
    if (chunks > UINT32_MAX / units) {
        error_setg(errp, "OC 2.0 chunk count exceeds the descriptor index");
        return 1;
    }

    lns = ns->state = g_malloc0(sizeof(Oc20Namespace));

    lbaf = &lns->lbaf;
    id_ctrl = &lns->id_ctrl;
    id_geo = &lns->id_ctrl.geo;

    femu_oc20_init_id_ctrl(n, id_ctrl, chunks, sectors);

    params->mccap = id_ctrl->mccap;
    params->ws_min = id_ctrl->wrt.ws_min;
    params->ws_opt = id_ctrl->wrt.ws_opt;
    params->mw_cunits = id_ctrl->wrt.mw_cunits;

    if (params->early_reset) {
        params->mccap |= OC20_PARAMS_MCCAP_EARLY_RESET;
    }

    lns->id_ctrl.mccap = cpu_to_le32(params->mccap);

    /* calculated values */
    lns->chks_per_grp = id_geo->num_chk * id_geo->num_lun;
    lns->chks_total   = lns->chks_per_grp * id_geo->num_grp;
    lns->secs_per_chk = id_geo->clba;
    lns->secs_per_lun = lns->secs_per_chk * id_geo->num_chk;
    lns->secs_per_grp = lns->secs_per_lun * id_geo->num_lun;
    ns->ns_blks = lns->secs_per_grp * id_geo->num_grp;
    lns->metadata = g_try_malloc0_n(ns->ns_blks, sizeof(*lns->metadata));
    if (!lns->metadata) {
        error_setg(errp, "OC 2.0 cannot allocate sector metadata");
        return 1;
    }
    lns->chunkinfo_size = (uint64_t)lns->chks_total * sizeof(Oc20CS);
    lns->chunk_info = g_try_new0(Oc20CS, lns->chks_total);
    if (!lns->chunk_info) {
        error_setg(errp, "OC 2.0 cannot allocate chunk descriptors");
        return 1;
    }

    /* Address format: GRP | LUN | CHK | SEC */
    lbaf->sec_offset = 0;
    lbaf->chk_offset = id_ctrl->lbaf.sec_len;
    lbaf->lun_offset = id_ctrl->lbaf.sec_len + id_ctrl->lbaf.chk_len;
    lbaf->grp_offset = (id_ctrl->lbaf.sec_len + id_ctrl->lbaf.chk_len +
                        id_ctrl->lbaf.lun_len);
    if (lbaf->grp_offset + id_ctrl->lbaf.grp_len >= 64) {
        error_setg(errp, "OC 2.0 address bit width exceeds 63 bits");
        return 1;
    }

    /* Address component selection MASK */
    lbaf->grp_mask = ((1ULL << id_ctrl->lbaf.grp_len) - 1) << lbaf->grp_offset;
    lbaf->lun_mask = ((1ULL << id_ctrl->lbaf.lun_len) - 1) << lbaf->lun_offset;
    lbaf->chk_mask = ((1ULL << id_ctrl->lbaf.chk_len) - 1) << lbaf->chk_offset;
    lbaf->sec_mask = ((1ULL << id_ctrl->lbaf.sec_len) - 1) << lbaf->sec_offset;

    /* report size of address space */
    id_ns->nuse = id_ns->ncap = id_ns->nsze =
        cpu_to_le64(1ULL << (lbaf->grp_offset + id_ctrl->lbaf.grp_len));

    if (oc20_init_chunk_info(lns)) {
        error_setg(errp, "OC 2.0: could not initialize chunk descriptors");
        return 1;
    }

    lns->resetfail = NULL;
    if (params->resetfail_fname) {
        lns->resetfail = g_malloc0_n(lns->chks_total, sizeof(*lns->resetfail));
        if (oc20_resetfail_load(n, ns, errp)) {
            return 1;
        }
    }
    if (n->multipoller_enabled && n->nr_io_queues > MAX(1u, n->poller_ratio)) {
        size_t bytes = sizeof(Oc20ChunkLock) * OC20_CHUNK_LOCKS;

        lns->chunk_locks = qemu_memalign(64, bytes);
        memset(lns->chunk_locks, 0, bytes);
        for (int i = 0; i < OC20_CHUNK_LOCKS; i++) {
            qemu_mutex_init(&lns->chunk_locks[i].lock);
        }
    }
    oc20_mem_charge(ns);

    lns->writefail = NULL;
    if (params->writefail_fname) {
        lns->writefail = g_malloc0_n(ns->ns_blks, sizeof(*lns->writefail));
        if (oc20_writefail_load(n, ns, errp)) {
            return 1;
        }

        /*
         * We fail resets for a chunk after a write failure to it, so make sure
         * to allocate the resetfailure buffer if it has not been already
         */
        if (!lns->resetfail) {
            lns->resetfail = g_malloc0_n(lns->chks_total, sizeof(*lns->resetfail));
        }
    }

    return 0;
}

static int oc20_init_namespaces(FemuCtrl *n, Error **errp)
{
    Oc20Ctrl *ln = n->ext_ops.state;
    int i;

    ln->blk_hdr = (Oc20Header) {
        .magic = OC20_MAGIC,
        .version = 0x1,
        .num_namespaces = 1,
        .ns_size = n->ns_size,
        .sector_size = 4096,
        .md_size = OC20_META_BYTES,
    };

    for (i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        NvmeIdNs *id_ns = &ns->id_ns;
        id_ns->vs[0] = 0x1;

        if (oc20_init_namespace(n, ns, errp)) {
            return 1;
        }
    }

    return 0;
}

static void oc20_set_ctrl_str(FemuCtrl *n, NvmeNamespace *ns)
{
    static int fsid_voc20 = 0;
    const char *vocssd20_mn = "FEMU OpenChannel-SSD Controller (v2.0)";
    const char *vocssd20_sn = "vOCSSD";

    nvme_set_ctrl_name(n, ns, vocssd20_mn, vocssd20_sn, &fsid_voc20);
}

static uint64_t *oc20_tl_lun_avail(void *opaque, const NandLoc *loc)
{
    Oc20Ctrl *ln = ((FemuCtrl *)opaque)->ext_ops.state;

    return &ln->lun_avail[loc->ch * ln->num_lun + loc->lun].avail;
}

static uint64_t *oc20_tl_ch_avail(void *opaque, uint32_t ch)
{
    Oc20Ctrl *ln = ((FemuCtrl *)opaque)->ext_ops.state;

    return &ln->ch_avail[ch].avail;
}

static const NandTimelineOps oc20_timeline_ops = {
    .bus_grow   = oc_charge_media,
    .ch_avail   = oc20_tl_ch_avail,
    .lun_avail  = oc20_tl_lun_avail,
    .lock_lun   = oc_channel_lock,
    .unlock_lun = oc_channel_unlock,
};

/* with oc20_page_types: this flash type's times per page type, as OC 1.2 */
static void oc20_fill_tables(FemuCtrl *n, NandMediaTiming *t)
{
    int ft = n->flash_type;
    int p;

    for (p = 0; p < MAX_FLASH_TYPE; p++) {
        t->rd_table_ns[ft][p] = n->oc_pg_rd_lat[p];
        t->wr_table_ns[ft][p] = n->oc_pg_wr_lat[p];
    }
    t->er_table_ns[ft] = n->oc_blk_er_lat;
}

/* Array timing and the shared channel are independent options. */
static bool oc20_media_init(FemuCtrl *n)
{
    Oc20Ctrl *ln = n->ext_ops.state;
    NandMediaConfig cfg = {0};

    ln->num_lun = n->oc_params.num_lun;
    ln->lun_avail = g_try_new0(OcTimelineSlot,
                               (size_t)n->oc_params.num_ch *
                               n->oc_params.num_lun);
    ln->ch_avail = g_try_new0(OcTimelineSlot, n->oc_params.num_ch);
    if (!ln->lun_avail || !ln->ch_avail) {
        g_clear_pointer(&ln->lun_avail, g_free);
        g_clear_pointer(&ln->ch_avail, g_free);
        return false;
    }
    cfg.timing.page_xfer_ns = n->oc_chnl_pg_xfer_lat;
    cfg.timing.rd_ns = n->oc_pg_rd_lat[0];
    cfg.timing.wr_ns = n->oc_pg_wr_lat[0];
    cfg.timing.er_ns = n->oc_blk_er_lat;
    cfg.policy.use_flat_timing = !n->oc_params.page_types;
    if (n->oc_params.page_types) {
        oc20_fill_tables(n, &cfg.timing);
        cfg.flash_row = n->flash_type;
    }
    cfg.timeline = &oc20_timeline_ops;
    if (!oc_media_init(n, &ln->media, &cfg,
                       n->oc_params.oc20_channel_timing)) {
        g_clear_pointer(&ln->lun_avail, g_free);
        g_clear_pointer(&ln->ch_avail, g_free);
        return false;
    }
    return true;
}

/* Vendor command 0xEE changed the lower-page times this mode charges. */
void oc20_refresh_timing(FemuCtrl *n)
{
    Oc20Ctrl *ln = n->ext_ops.state;

    ln->media.cfg.timing.page_xfer_ns = n->oc_chnl_pg_xfer_lat;
    ln->media.cfg.timing.rd_ns = n->oc_pg_rd_lat[0];
    ln->media.cfg.timing.wr_ns = n->oc_pg_wr_lat[0];
    ln->media.cfg.timing.er_ns = n->oc_blk_er_lat;
    if (n->oc_params.page_types) {
        oc20_fill_tables(n, &ln->media.cfg.timing);
    }
}

/* when an op at @lba in @ns issued at @now completes */
static int64_t oc20_chip_op(FemuCtrl *n, NvmeNamespace *ns, uint64_t lba,
                            uint8_t page_type, uint32_t pe_cycles,
                            uint32_t sectors, int64_t now, int opcode)
{
    Oc20Ctrl *ln = n->ext_ops.state;
    Oc20Namespace *lns = ns->state;
    const Oc20AddrF *addrf = &lns->lbaf;
    uint64_t sec = OC20_LBA_GET_SECTR(addrf, lba);
    uint32_t spp = n->oc_params.secs_per_pg;
    uint32_t npl = n->oc_params.num_pln;
    NandLoc loc = {
        .ch = OC20_LBA_GET_GROUP(addrf, lba),
        .lun = OC20_LBA_GET_PUNIT(addrf, lba),
        .blk = OC20_LBA_GET_CHUNK(addrf, lba),
        .flash_type = n->oc_params.page_types ? n->flash_type : 0,
        .page_type = page_type,
        .pe_cycles = pe_cycles,
        .xfer_secs = sectors,
    };
    NandMediaOp op;

    switch (opcode) {
    case NVME_CMD_OC_READ:
    case NVME_CMD_READ:
        op = NAND_MEDIA_READ;
        break;
    case NVME_CMD_OC_WRITE:
    case NVME_CMD_WRITE:
        op = NAND_MEDIA_PROGRAM;
        break;
    case NVME_CMD_OC_ERASE:
        op = NAND_MEDIA_ERASE;
        break;
    default:
        g_assert_not_reached();
    }
    if (op != NAND_MEDIA_ERASE) {
        loc.pl = (sec / spp) % npl;
        loc.pg = sec / ((uint64_t)spp * npl);
    }
    return nand_media_op(&ln->media, &loc, op, now).done_ns;
}

static void oc20_init(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{
    Oc20Ctrl *ln = n->ext_ops.state;

    (void)ns;

    /* oc20_init_namespaces() and oc20_media_init() initialize once */
    if (ln && ln->lun_avail) {
        return;
    }

    if (!oc_timing_geometry_ok(n, errp)) {
        return;
    }
    if (n->oc_params.oc20_channel_timing && n->bb_params.ch_xfer_lat < 0) {
        error_setg(errp, "OC 2.0 ch_xfer_lat must be nonnegative");
        return;
    }
    /* the page type tables cover MAX_SUPPORTED_PAGES_PER_BLOCK pages */
    if (n->oc_params.page_types &&
        n->oc_params.pgs_per_blk > MAX_SUPPORTED_PAGES_PER_BLOCK) {
        error_setg(errp, "oc20_page_types needs at most %u pages per block",
                   MAX_SUPPORTED_PAGES_PER_BLOCK);
        return;
    }

    NVME_CAP_SET_OC(n->bar.cap, 1);
    if (!n->ns_mgmt) {
        oc20_set_ctrl_str(n, ns);
    }
    if (oc20_init_namespaces(n, errp)) {
        return;
    }

    set_latency(n);
    if (!oc20_media_init(n)) {
        error_setg(errp, "FEMU ocssd: cannot allocate NAND timing state");
    }
}

static void oc20_exit(FemuCtrl *n)
{
    Oc20Ctrl *ln = n->ext_ops.state;
    int i;

    for (i = 0; n->namespaces && i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        oc20_free_namespace(n, ns);
    }

    if (!ln) {
        return;
    }
    oc_media_exit(n, &ln->media);
    g_clear_pointer(&ln->lun_avail, g_free);
    g_clear_pointer(&ln->ch_avail, g_free);
    g_free(ln);
    n->ext_ops.state = NULL;
}

/* OC 2.0 keeps its chunk state in the controller copy of the table */
void *oc20_ctrl_state_new(void)
{
    return g_new0(Oc20Ctrl, 1);
}

const FemuExtCtrlOps femu_ocssd20_ext_ops = {
    .name           = "ocssd20",
    .init_ctrl_name = oc20_set_ctrl_str,
    .init           = oc20_init,
    .exit           = oc20_exit,
    .admin_cmd      = oc20_admin_cmd,
    .io_cmd         = oc20_io_cmd,
    .get_log        = oc20_get_log,
};

