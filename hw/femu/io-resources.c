/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Controller service times and host traffic accounting. The poller owns
 * command ordering. Each reservation advances the appropriate timeline
 * before the request crosses the next submission or completion boundary.
 */
#include "qemu/osdep.h"
#include "nvme.h"
#include "csd/csd.h"

/* KV Store and Retrieve share the block Write and Read opcodes. */
static inline bool nvme_host_rw(uint8_t op)
{
    return op == NVME_CMD_READ || op == NVME_CMD_WRITE ||
           op == NVME_CMD_ZONE_APPEND || op == NVME_CMD_OC_READ ||
           op == NVME_CMD_OC_WRITE;
}

/* KV reports the transferred value length, not the host buffer capacity. */
static inline uint64_t nvme_payload_bytes(const NvmeRequest *req)
{
    if (NS_KVSSD(req->ns) || NS_SLM(req->ns) || NS_CP(req->ns)) {
        return req->xfer_bytes;
    }
    /* A Format can change the block size after a fused pair was staged. */
    if (unlikely(req->fused_bytes)) {
        return req->fused_bytes;
    }
    return (uint64_t)req->nlb << NVME_ID_NS_LBADS(req->ns);
}

/*
 * Count once on the execution owner, before any CQ retries. Power-loss
 * emulation executes on the FTL thread. Fused writes settle separately.
 */
void nvme_account_host_io(FemuCtrl *n, int index, const NvmeRequest *req)
{
    FemuPollerCtr *ctr = &n->poller_ctr[index];
    uint64_t bytes;

    if (req->status != NVME_SUCCESS || !req->ns ||
        !nvme_host_rw(req->cmd_opcode) || NS_SLM(req->ns) || NS_CP(req->ns)) {
        return;
    }
    bytes = nvme_payload_bytes(req);
    /* The main loop samples these counters for SMART and query-stats. */
    if (req->cmd_opcode == NVME_CMD_READ ||
        req->cmd_opcode == NVME_CMD_OC_READ) {
        qatomic_set(&ctr->nr_host_rd_cmds, ctr->nr_host_rd_cmds + 1);
        qatomic_set(&ctr->nr_host_rd_bytes, ctr->nr_host_rd_bytes + bytes);
    } else {
        qatomic_set(&ctr->nr_host_wr_cmds, ctr->nr_host_wr_cmds + 1);
        qatomic_set(&ctr->nr_host_wr_bytes, ctr->nr_host_wr_bytes + bytes);
    }
}

static bool nvme_link_applies(const NvmeRequest *req)
{
    if (!req->ns || req->status != NVME_SUCCESS) {
        return false;
    }
    if (NS_SLM(req->ns) || NS_CP(req->ns)) {
        return req->xfer_bytes != 0;
    }
    return nvme_host_rw(req->cmd_opcode);
}

/*
 * The bytes a command passes through the media side of the controller: data
 * it reads from or programs to the media. A Copy decrypts its source and
 * encrypts its destination. A failed command moved no data.
 */
uint64_t nvme_media_payload(const NvmeRequest *req)
{
    if (!req->ns || req->status != NVME_SUCCESS) {
        return 0;
    }
    if (nvme_host_rw(req->cmd_opcode) || NS_KVSSD(req->ns) ||
        NS_SLM(req->ns) || NS_CP(req->ns)) {
        return nvme_payload_bytes(req);
    }
    switch (req->cmd_opcode) {
    case NVME_CMD_COMPARE:
    case NVME_CMD_VERIFY:
        return nvme_payload_bytes(req);
    case NVME_CMD_WRITE_ZEROES:
        return req->wz_deac ? 0 : nvme_payload_bytes(req);
    case NVME_CMD_COPY:
        return 2 * nvme_payload_bytes(req);
    default:
        return 0;
    }
}

/*
 * Whether a write books its link transfer before its media. Only where the
 * media is booked later, on the FTL thread, from req->stime: bbssd, FDP and
 * CSD block namespaces with no write buffer, and NoSSD. KV and OCSSD book
 * media inside nvme_io_cmd(), ZNS and the write buffer hold pages with no
 * arrival time, power_loss checks the command on the FTL thread, and CP
 * Execute keeps its own arrival time; all of them keep the old order.
 */
static bool nvme_link_write_first(FemuCtrl *n, const NvmeRequest *req)
{
    NvmeNamespace *ns = req->ns;

    if (req->cmd_opcode != NVME_CMD_WRITE || !ns || n->power_loss ||
        n->cxl_ssd || NS_SLM(ns) || NS_CP(ns)) {
        return false;
    }
    if (NS_NOSSD(ns)) {
        return true;
    }
    return NS_BBSSD(ns) || NS_CSD(ns);
}

/*
 * Only pollers book controller resources unless GC shares firmware cores.
 * Reset clears their timelines after pausing the dataplane.
 */
static inline void nvme_resource_lock(FemuCtrl *n, QemuSpin *lock)
{
    if (n->nr_pollers > 1 || unlikely(n->fw_gc_shared)) {
        qemu_spin_lock(lock);
    }
}

static inline void nvme_resource_unlock(FemuCtrl *n, QemuSpin *lock)
{
    if (n->nr_pollers > 1 || unlikely(n->fw_gc_shared)) {
        qemu_spin_unlock(lock);
    }
}

uint64_t femu_ctrl_dram_access(FemuCtrl *n, uint64_t addr, uint64_t bytes,
                               uint64_t stime)
{
    uint64_t done;

    qemu_spin_lock(&n->dram_lock);
    done = femu_dram_access(&n->dram_model, addr, bytes, stime);
    n->dram_next_avail_time = n->dram_model.bus_avail_ns;
    qemu_spin_unlock(&n->dram_lock);
    return done;
}

/*
 * One shared buffer port for both directions. Count the media side and
 * the host side as one reservation. Internal Copy already includes both
 * legs. Compare also transfers a reference buffer from the host.
 */
static void nvme_dram_book(FemuCtrl *n, NvmeRequest *req, uint64_t bytes)
{
    uint64_t start, duration;

    if (nvme_link_applies(req) || req->cmd_opcode == NVME_CMD_COMPARE) {
        bytes *= 2;
    }
    if (unlikely(n->dram_banks > 0)) {
        uint8_t shift = req->ns ? req->ns->lbaf.lbads : 9;
        uint64_t addr = FEMU_DRAM_TAG_STAGE |
                        ((req->slba << shift) & ((1ULL << 56) - 1ULL));

        req->expire_time = (int64_t)femu_ctrl_dram_access(
            n, addr, bytes, (uint64_t)req->expire_time);
        return;
    }
    duration = DIV_ROUND_UP(bytes * 1000, n->dram_mbps);
    nvme_resource_lock(n, &n->dram_lock);
    start = MAX(n->dram_next_avail_time, (uint64_t)req->expire_time);
    n->dram_next_avail_time = start + duration;
    req->expire_time = n->dram_next_avail_time;
    nvme_resource_unlock(n, &n->dram_lock);
}

static inline uint64_t nvme_link_time_ns(const FemuCtrl *n, uint64_t bytes,
                                         uint32_t mbps)
{
    uint32_t mtu;
    uint32_t hdr;
    uint64_t wire = bytes;

    if (!mbps || !bytes) {
        return 0;
    }
    mtu = n->fabric ? n->fabric->mtu_bytes : n->fabric_mtu_bytes;
    hdr = n->fabric ? n->fabric->hdr_bytes : n->fabric_hdr_bytes;
    if (mtu) {
        uint64_t pkts = DIV_ROUND_UP(bytes, mtu);

        wire = bytes + pkts * hdr;
        return DIV_ROUND_UP(wire * 1000, mbps);
    }
    if (n->fabric_cmd_framing) {
        return DIV_ROUND_UP(wire * 1000, mbps);
    }
    return wire * 1000 / mbps;
}

/*
 * Book @bytes on the link in one direction, no earlier than @ready, and
 * return when the data arrives. The link is one physical resource, so
 * transfers queue behind each other through a next-available time, kept
 * per direction: a read and a write travel opposite ways.
 */
static int64_t nvme_link_book(FemuCtrl *n, bool to_device, uint64_t bytes,
                              int64_t ready)
{
    uint64_t trans_ns = nvme_link_time_ns(n, bytes, n->pcie_bandwidth_mbps);
    uint64_t *next;
    uint64_t start;

    if (unlikely(n->fabric)) {
        FemuFabric *f = n->fabric;
        uint64_t shared_ns = n->pcie_fabric_mbps ?
                             nvme_link_time_ns(n, bytes, f->mbps) : trans_ns;
        uint64_t endpoint_ns = n->pcie_fabric_mbps ? trans_ns : 0;

        /*
         * Explicit fabric rate models store-and-forward. The fabric lock
         * protects both stages so opposite traversals never nest locks.
         * Without an explicit rate only the shared link is charged.
         */
        next = to_device ? &n->pcie_rx_next_avail_time :
                           &n->pcie_tx_next_avail_time;
        qemu_spin_lock(&f->lock);
        start = ready;
        if (!to_device && endpoint_ns) {
            *next = MAX(*next, start) + endpoint_ns;
            start = *next;
        }
        start = MAX(f->next[to_device], start) + shared_ns;
        f->next[to_device] = start;
        if (to_device && endpoint_ns) {
            *next = MAX(*next, start) + endpoint_ns;
            start = *next;
        }
        qemu_spin_unlock(&f->lock);
        return start + n->pcie_prop_delay_ns;
    }
    nvme_resource_lock(n, &n->pcie_lock);
    next = to_device ? &n->pcie_rx_next_avail_time :
                       &n->pcie_tx_next_avail_time;
    start = MAX(*next, (uint64_t)ready);
    *next = start + trans_ns;
    nvme_resource_unlock(n, &n->pcie_lock);
    return (int64_t)(start + trans_ns + n->pcie_prop_delay_ns);
}

/* Only admitted writes may advance the link before the FTL handoff. */
void nvme_book_write_ingress(FemuCtrl *n, NvmeRequest *req)
{
    if (!nvme_link_write_first(n, req)) {
        return;
    }
    FemuReqTiming *rt = nvme_req_timing(req);
    int64_t shift = nvme_link_book(n, true, nvme_payload_bytes(req),
                                   req->stime) - req->stime;

    req->stime += shift;
    req->expire_time += shift;
    req->link_early = true;
    if (rt) {
        rt->ingress_done_ns = req->stime;
        rt->media_ready_ns = req->stime;
        rt->booked_mask |= FEMU_TIM_BOOKED_PAYLOAD_IN;
    }
}

/*
 * Firmware time for one I/O command: the per-opcode figure when it is set,
 * otherwise fw_cpu_ns. fw_cpu_ns alone covers Read, Write and Zone Append, as
 * it always has; other commands pay only fw_other_ns.
 */
static uint64_t nvme_fw_cost(FemuCtrl *n, uint8_t opcode)
{
    switch (opcode) {
    case NVME_CMD_READ:
    case NVME_CMD_OC_READ:
        return n->fw_read_ns ? n->fw_read_ns : n->fw_cpu_ns;
    case NVME_CMD_WRITE:
    case NVME_CMD_ZONE_APPEND:
    case NVME_CMD_OC_WRITE:
        return n->fw_write_ns ? n->fw_write_ns : n->fw_cpu_ns;
    default:
        return n->fw_other_ns;
    }
}

static uint64_t nvme_core_pool_book(uint64_t *times, uint32_t ncores,
                                    uint64_t ready, uint64_t cost)
{
    uint64_t done;
    uint32_t pos = 0;

    if (ncores <= 4) {
        uint64_t *core = times;

        for (uint32_t i = 1; i < ncores; i++) {
            if (times[i] < *core) {
                core = &times[i];
            }
        }
        *core = MAX(*core, ready) + cost;
        return *core;
    }

    done = MAX(times[0], ready) + cost;
    while (pos < ncores / 2) {
        uint32_t child = 2 * pos + 1;

        if (child + 1 < ncores && times[child + 1] < times[child]) {
            child++;
        }
        if (times[child] >= done) {
            break;
        }
        times[pos] = times[child];
        pos = child;
    }
    times[pos] = done;
    return done;
}

static uint64_t nvme_core_pool_peek(const uint64_t *times, uint32_t ncores,
                                    uint64_t ready, uint64_t cost)
{
    uint64_t best = times[0];

    if (ncores <= 4) {
        for (uint32_t i = 1; i < ncores; i++) {
            if (times[i] < best) {
                best = times[i];
            }
        }
    }
    return MAX(best, ready) + cost;
}

uint64_t nvme_fw_gc_slot(FemuCtrl *n, uint64_t ready, uint64_t now,
                         uint64_t cost)
{
    uint64_t end;

    if (!cost || !n->fw_core_avail) {
        return MAX(ready, now);
    }
    nvme_resource_lock(n, &n->fw_cpu_lock);
    end = nvme_core_pool_peek(n->fw_core_avail, n->fw_cores,
                              MAX(ready, now), cost);
    nvme_resource_unlock(n, &n->fw_cpu_lock);
    return end;
}

void nvme_fw_gc_take(FemuCtrl *n, uint64_t slot_end, uint64_t cost)
{
    uint64_t ready;

    if (!cost || !n->fw_core_avail) {
        return;
    }
    ready = slot_end > cost ? slot_end - cost : 0;
    nvme_resource_lock(n, &n->fw_cpu_lock);
    (void)nvme_core_pool_book(n->fw_core_avail, n->fw_cores, ready, cost);
    nvme_resource_unlock(n, &n->fw_cpu_lock);
}

static void nvme_cmd_work_counts(FemuCtrl *n, const NvmeCmd *cmd,
                                 uint64_t *n_map_out, uint64_t *n_desc_out,
                                 uint64_t *n_ranges_out,
                                 uint64_t *cmd_in_bytes_out)
{
    uint64_t n_map = 0;
    uint64_t n_desc = 0;
    uint64_t n_ranges = 0;
    uint64_t cmd_in = sizeof(NvmeCmd);
    NvmeNamespace *ns = nvme_ns(n, le32_to_cpu(cmd->nsid));
    uint8_t lbads = ns ? ns->lbaf.lbads : 9;

    switch (cmd->opcode) {
    case NVME_CMD_READ:
    case NVME_CMD_WRITE:
    case NVME_CMD_ZONE_APPEND:
    case NVME_CMD_COMPARE:
    case NVME_CMD_VERIFY:
    case NVME_CMD_WRITE_ZEROES: {
        const NvmeRwCmd *rw = (const NvmeRwCmd *)cmd;
        uint64_t slba = le64_to_cpu(rw->slba);
        uint64_t nlb = (uint64_t)le16_to_cpu(rw->nlb) + 1;
        bool deac = (cmd->opcode == NVME_CMD_WRITE_ZEROES) &&
                    ((le16_to_cpu(rw->control) << 16) & NVME_WZ_DEAC);
        uint64_t off = slba << lbads;
        uint64_t len = deac ? 0 : (nlb << lbads);

        if (len) {
            uint64_t page_sz = MAX((uint64_t)n->page_size, 4096ULL);
            uint64_t p_off = le64_to_cpu(cmd->dptr.prp1) & (page_sz - 1);

            n_map = ((off + len - 1) >> 12) - (off >> 12) + 1;
            if (cmd->opcode != NVME_CMD_VERIFY &&
                cmd->opcode != NVME_CMD_WRITE_ZEROES) {
                n_desc = (p_off + len + page_sz - 1) / page_sz;
            }
        }
        break;
    }
    case NVME_CMD_DSM:
        n_ranges = (le32_to_cpu(cmd->cdw10) & 0xff) + 1;
        n_desc = 1;
        cmd_in += n_ranges * 16;
        break;
    case NVME_CMD_COPY:
        n_ranges = (le32_to_cpu(cmd->cdw12) & 0xff) + 1;
        n_desc = 1;
        cmd_in += n_ranges * 32;
        break;
    default:
        break;
    }
    *n_map_out = n_map;
    *n_desc_out = n_desc;
    *n_ranges_out = n_ranges;
    *cmd_in_bytes_out = cmd_in;
}

static uint64_t nvme_fw_extra_cost(FemuCtrl *n, const NvmeCmd *cmd)
{
    uint64_t n_map, n_desc, n_ranges, cmd_in;

    if (!n->fw_page_ns && !n->fw_desc_ns && !n->fw_range_ns) {
        return 0;
    }
    nvme_cmd_work_counts(n, cmd, &n_map, &n_desc, &n_ranges, &cmd_in);
    return n_map * n->fw_page_ns + n_desc * n->fw_desc_ns +
           n_ranges * n->fw_range_ns;
}

void nvme_submit_resources_book(FemuCtrl *n, NvmeRequest *req,
                                const NvmeCmd *cmd)
{
    FemuReqTiming *rt = nvme_req_timing(req);
    int64_t t = req->stime;
    uint64_t n_map = 0, n_desc = 0, n_ranges = 0, cmd_in = sizeof(NvmeCmd);
    bool have_counts = false;

    if (unlikely(n->pcie_enabled && n->fabric_cmd_framing)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_CMD_IN)) {
            nvme_cmd_work_counts(n, cmd, &n_map, &n_desc, &n_ranges, &cmd_in);
            have_counts = true;
            t = nvme_link_book(n, true, cmd_in, t);
            if (rt) {
                rt->ingress_done_ns = t;
                rt->booked_mask |= FEMU_TIM_BOOKED_CMD_IN;
            }
        }
    }
    if (unlikely(n->fw_enabled &&
                 n->fw_stage_mode != FEMU_FW_STAGE_COMPLETE)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_FW_SUBMIT)) {
            uint64_t base = (n->fw_stage_mode == FEMU_FW_STAGE_SUBMIT) ?
                (n->fw_submit_ns ? n->fw_submit_ns :
                                   nvme_fw_cost(n, cmd->opcode)) :
                n->fw_submit_ns;
            uint64_t cost = base + nvme_fw_extra_cost(n, cmd);

            if (cost) {
                nvme_resource_lock(n, &n->fw_cpu_lock);
                t = (int64_t)nvme_core_pool_book(n->fw_core_avail,
                                                 n->fw_cores,
                                                 (uint64_t)t, cost);
                nvme_resource_unlock(n, &n->fw_cpu_lock);
            }
            if (rt) {
                rt->submit_fw_done_ns = t;
                rt->booked_mask |= FEMU_TIM_BOOKED_FW_SUBMIT;
            }
        }
    }
    if (unlikely(n->fabric && n->fabric->dpu_cores &&
                 n->fabric->dpu_page_ns)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_DPU)) {
            uint64_t units;
            FemuFabric *f = n->fabric;

            if (!have_counts) {
                nvme_cmd_work_counts(n, cmd, &n_map, &n_desc, &n_ranges,
                                     &cmd_in);
            }
            units = MAX(n_map, 1ULL);
            qemu_spin_lock(&f->lock);
            t = (int64_t)nvme_core_pool_book(f->dpu_avail, f->dpu_cores,
                                             (uint64_t)t,
                                             units * f->dpu_page_ns);
            qemu_spin_unlock(&f->lock);
            if (rt) {
                rt->booked_mask |= FEMU_TIM_BOOKED_DPU;
            }
        }
    }
    req->stime = t;
    req->expire_time = t;
    if (rt) {
        rt->media_ready_ns = t;
    }
}

void nvme_complete_resources_book(FemuCtrl *n, int index_poller,
                                  NvmeRequest *req)
{
    FemuReqTiming *rt = nvme_req_timing(req);

    if (n->stage_sets) {
        req->t_return = femu_io_now(n);
    }
    if (rt) {
        rt->media_done_ns = req->expire_time;
    }
    /* a bbssd fused Write ran on the FTL thread: settle it here */
    if (unlikely(n->fused_cw) && n->use_ftl_thread &&
        req->cmd.fuse == FEMU_FUSE_SECOND) {
        femu_fused_account(n, index_poller, req);
    }

    /*
     * Optional host-link model: a read's data crosses the link after the
     * media, before the completion is posted. A write booked its
     * transfer at submit, unless pcie_write_first=off keeps the old
     * order.
     */
    if (unlikely(n->pcie_enabled) && !req->link_early &&
        nvme_link_applies(req)) {
        uint32_t bit = req->is_write ? FEMU_TIM_BOOKED_PAYLOAD_IN :
                                       FEMU_TIM_BOOKED_PAYLOAD_OUT;

        if (!rt || !(rt->booked_mask & bit)) {
            req->expire_time = nvme_link_book(n, req->is_write,
                                              nvme_payload_bytes(req),
                                              req->expire_time);
            if (rt) {
                rt->egress_done_ns = req->expire_time;
                rt->booked_mask |= bit;
            }
        }
    }

    /* Book each shared resource once, after media and link timing. */
    if (unlikely(n->dram_mbps || n->dram_banks || n->crypto_mbps)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_DRAM_CRYPTO)) {
            uint64_t bytes = nvme_media_payload(req);

            if ((n->dram_mbps || n->dram_banks) && bytes) {
                nvme_dram_book(n, req, bytes);
            }
            if (n->crypto_mbps && bytes) {
                uint64_t ns = bytes * 1000 / n->crypto_mbps;
                uint64_t start;

                nvme_resource_lock(n, &n->crypto_lock);
                start = MAX(n->crypto_next_avail_time,
                            (uint64_t)req->expire_time);
                n->crypto_next_avail_time = start + ns;
                req->expire_time = (int64_t)n->crypto_next_avail_time;
                nvme_resource_unlock(n, &n->crypto_lock);
            }
            if (rt) {
                rt->booked_mask |= FEMU_TIM_BOOKED_DRAM_CRYPTO;
            }
        }
    }

    /*
     * Optional controller-CPU model: charge completion firmware time on the
     * core that is free soonest.
     */
    if (unlikely(n->fw_enabled)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_FW_COMPLETE)) {
            uint64_t cost = 0;

            if (n->fw_stage_mode == FEMU_FW_STAGE_COMPLETE) {
                cost = (n->fw_complete_ns ? n->fw_complete_ns :
                        nvme_fw_cost(n, req->cmd_opcode)) +
                       nvme_fw_extra_cost(n, &req->cmd);
            } else if (n->fw_stage_mode == FEMU_FW_STAGE_SUBMIT) {
                cost = n->fw_complete_ns;
            } else {
                cost = n->fw_complete_ns ? n->fw_complete_ns :
                       nvme_fw_cost(n, req->cmd_opcode);
            }
            if (cost) {
                nvme_resource_lock(n, &n->fw_cpu_lock);
                req->expire_time = (int64_t)nvme_core_pool_book(
                    n->fw_core_avail, n->fw_cores,
                    (uint64_t)req->expire_time, cost);
                nvme_resource_unlock(n, &n->fw_cpu_lock);
            }
            if (rt) {
                rt->complete_fw_done_ns = req->expire_time;
                rt->booked_mask |= FEMU_TIM_BOOKED_FW_COMPLETE;
            }
        }
    }

    /* Optional 16 B CQE egress framing across the host link / fabric. */
    if (unlikely(n->pcie_enabled && n->fabric_cmd_framing)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_CMD_OUT)) {
            req->expire_time = nvme_link_book(n, false, sizeof(NvmeCqe),
                                              req->expire_time);
            if (rt) {
                rt->egress_done_ns = req->expire_time;
                rt->booked_mask |= FEMU_TIM_BOOKED_CMD_OUT;
            }
        }
    }
}
