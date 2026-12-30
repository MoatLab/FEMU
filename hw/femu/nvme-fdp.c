/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Flexible Data Placement identifiers, events and I/O management. */
#include "qemu/osdep.h"
#include "nvme.h"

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

uint16_t nvme_io_mgmt_recv(FemuCtrl *n, NvmeRequest *req)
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

uint16_t nvme_io_mgmt_send(FemuCtrl *n, NvmeRequest *req)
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
