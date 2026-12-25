#include "qemu/osdep.h"
#include "../nvme.h"
#include "./oc12.h"
#include "./oc20.h"
#include "./oc-timing.h"
#include "../femu-query.h"

/*
 * Both versions keep a LUN timeline array indexed by the flat LUN id --
 * channel * num_lun + lun -- and a per-channel array, all fixed-size, so the
 * product has to fit. Bounding each axis on its own lets a geometry that looks
 * legal write past the end of the array. The counts also divide the namespace
 * size when the geometry is built, so a zero is a division fault at realize.
 */
bool oc_timing_geometry_ok(FemuCtrl *n, Error **errp)
{
    unsigned ch = n->oc_params.num_ch;
    unsigned lun = n->oc_params.num_lun;

    if (!ch || !lun || !n->oc_params.num_pln || !n->oc_params.secs_per_pg ||
        !n->oc_params.pgs_per_blk || !n->oc_params.sec_size) {
        error_setg(errp, "FEMU ocssd: lnum_ch, lnum_lun, lnum_pln, "
                   "lsecs_per_pg, lpgs_per_blk and lsec_size must all be "
                   "greater than zero");
        return false;
    }

    if (ch > FEMU_MAX_NUM_CHNLS || ch * lun > FEMU_MAX_NUM_CHIPS) {
        error_setg(errp, "FEMU ocssd: lnum_ch must not exceed %d and "
                   "lnum_ch * lnum_lun must not exceed %d, got %u and %u",
                   FEMU_MAX_NUM_CHNLS, FEMU_MAX_NUM_CHIPS, ch, lun);
        return false;
    }

    return true;
}

/* pollers time commands in parallel: one channel, bus and LUNs, at a time */
void oc_channel_lock(void *opaque, const NandLoc *loc)
{
    pthread_spin_lock(&((FemuCtrl *)opaque)->chnl_locks[loc->ch].lock);
}

void oc_channel_unlock(void *opaque, const NandLoc *loc)
{
    pthread_spin_unlock(&((FemuCtrl *)opaque)->chnl_locks[loc->ch].lock);
}

void oc_charge_media(void *opaque, uint64_t bytes)
{
    FemuCtrl *n = opaque;

    femu_mem_charge(&n->mem, FEMU_MEM_MEDIA, bytes);
}

bool oc_media_init(FemuCtrl *n, NandMedia *m, NandMediaConfig *cfg, bool bus)
{
    cfg->nchs = n->oc_params.num_ch;
    cfg->luns_per_ch = n->oc_params.num_lun;
    cfg->planes_per_lun = 1;
    cfg->secs_per_page = n->oc_params.secs_per_pg;
    cfg->policy.array_contend = NAND_CONTEND_LUN_ONLY;
    cfg->policy.channel_mode = bus ? NAND_CH_STAGED : NAND_CH_OFF;
    cfg->policy.bus_res_unbounded = true;
    cfg->timeline_opaque = n;
    if (nand_media_try_init(m, cfg)) {
        return false;
    }
    femu_nand_environment(n, m);
    if (bus) {
        n->chnl_locks = g_try_new0(OcChLock, cfg->nchs);
        if (!n->chnl_locks) {
            nand_media_destroy(m);
            return false;
        }
        for (uint32_t i = 0; i < cfg->nchs; i++) {
            int ret = pthread_spin_init(&n->chnl_locks[i].lock,
                                        PTHREAD_PROCESS_PRIVATE);

            if (ret) {
                while (i) {
                    pthread_spin_destroy(&n->chnl_locks[--i].lock);
                }
                g_clear_pointer(&n->chnl_locks, g_free);
                nand_media_destroy(m);
                return false;
            }
        }
        oc_charge_media(n, nand_media_bytes(m));
    }
    return true;
}

void oc_media_exit(FemuCtrl *n, NandMedia *m)
{
    if (m->bus_res) {
        if (n->chnl_locks) {
            for (uint32_t i = 0; i < m->cfg.nchs; i++) {
                pthread_spin_destroy(&n->chnl_locks[i].lock);
            }
            g_clear_pointer(&n->chnl_locks, g_free);
        }
        femu_mem_release(&n->mem, FEMU_MEM_MEDIA, nand_media_bytes(m));
    }
    nand_media_destroy(m);
}

void set_latency(FemuCtrl *n)
{
    int ft = n->flash_type;

    init_nand_flash(n);
    for (int p = 0; p < MAX_FLASH_TYPE; p++) {
        n->oc_pg_rd_lat[p] = nand_flash_timing.pg_rd_lat[ft][p];
        n->oc_pg_wr_lat[p] = nand_flash_timing.pg_wr_lat[ft][p];
    }
    n->oc_blk_er_lat = nand_flash_timing.blk_er_lat[ft];
    n->oc_chnl_pg_xfer_lat = n->bb_params.ch_xfer_lat ?
                             n->bb_params.ch_xfer_lat :
                             nand_flash_timing.chnl_pg_xfer_lat[ft];
}

/*
 * Vendor admin command 0xEE: set this controller's NAND times at run time.
 * A cell holds flash_type bits, so its lowest page type is the lower page and
 * page type flash_type - 1 the upper one; the centre pages of TLC and QLC keep
 * their times. SLC has a single page type, which takes the lower page times.
 */
void oc_set_latency(FemuCtrl *n, uint32_t rd_upper, uint32_t rd_lower,
                    uint32_t wr_upper, uint32_t wr_lower, uint32_t erase,
                    uint32_t xfer)
{
    int upper = n->flash_type - 1;
    /* the pollers read these per command; keep a command from mixing them */
    bool resume = nvme_pause_pollers(n);

    n->oc_pg_rd_lat[upper] = rd_upper;
    n->oc_pg_wr_lat[upper] = wr_upper;
    n->oc_pg_rd_lat[0] = rd_lower;
    n->oc_pg_wr_lat[0] = wr_lower;
    n->oc_blk_er_lat = erase;
    n->oc_chnl_pg_xfer_lat = xfer;
    if (n->lver == OCSSD12) {
        oc12_refresh_timing(n);
    } else if (n->lver == OCSSD20) {
        oc20_refresh_timing(n);
    }
    nvme_resume_pollers(n, resume);
}

/* query-femu: the media layer of this controller, once realize built it */
const NandMedia *oc_query_media(FemuCtrl *n)
{
    if (n->lver == OCSSD12 && n->oc12_ctrl) {
        return &n->oc12_ctrl->media;
    }
    if (n->lver == OCSSD20 && n->ext_ops.state) {
        return &((Oc20Ctrl *)n->ext_ops.state)->media;
    }
    return NULL;
}
