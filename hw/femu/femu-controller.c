/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Controller register writes, enable, shutdown and reset. */
#include "qemu/osdep.h"
#include "hw/pci/pcie_sriov.h"
#include "nvme.h"
#include "bbssd/ftl-qemu.h"
#include "kvssd/kvssd.h"
#include "femu-sriov.h"
#include "femu-fsched.h"
#include "femu-internal.h"

/*
 * @why names the path for the records of the commands that an
 * events_file hang, cfs or power-loss holds: a FEMU_FS_WHY_* reason.
 */
void nvme_clear_ctrl(FemuCtrl *n, bool shutdown, uint8_t why)
{
    NvmeAsyncEvent *event;
    int i;
    bool resume;

    /*
     * Stop the dataplane before anything below runs. Waiting for the pollers
     * alone is not enough: the FTL thread holds a request for the whole of its
     * media-latency calculation, and requests sit in each poller's pending
     * list, so the request arrays freed further down stay reachable from both.
     *
     * nvme_pause_pollers() clears dataplane_started itself and then waits for
     * both to go quiet. Clearing the flag here first made it return at its own
     * first line without waiting for anything, which is what this call was
     * added to do.
     */
    resume = nvme_pause_pollers(n);
    n->mig_resume_pollers = false;
    hiops_rammap_teardown(n);
    femu_nvme_mig_reset(n);
    femu_rate_stop(n);
    /* the queues go below: a held cache disable cannot complete now */
    femu_vwc_drop(n);
    /* nor a held Set 14h */
    femu_plm_drop(n);
    /* a start still under way ends here; a cut keeps recovery_pending */
    if (n->ready_timer) {
        timer_del(n->ready_timer);
    }
    n->starting = false;

    /*
     * Drop every Async Event Request the controller was holding, along with any
     * event queued for one. A reset ends the commands the host had outstanding,
     * so completing one afterwards would post to an entry the host has already
     * reclaimed -- which the driver takes as a completion for a request it no
     * longer owns.
     */
    qemu_mutex_lock(&n->aer_lock);
    while ((event = QSIMPLEQ_FIRST(&n->aer_queue)) != NULL) {
        QSIMPLEQ_REMOVE_HEAD(&n->aer_queue, entry);
        g_free(event);
    }
    n->aer_queued = 0;
    qemu_mutex_unlock(&n->aer_lock);
    n->aer_mask = 0;
    n->ns_notice_pending = false;
    n->ns_notice_masked = false;
    n->outstanding_aers = 0;
    n->temp_warn_issued = 0;
    n->temp_cond_prev = false;
    qatomic_set(&n->health_pending, 0);
    /* A discarded request must not delay either direction after reset. */
    qemu_spin_lock(&n->pcie_lock);
    n->pcie_tx_next_avail_time = 0;
    n->pcie_rx_next_avail_time = 0;
    qemu_spin_unlock(&n->pcie_lock);
    /* commands the reset dropped no longer hold a firmware core */
    if (n->fw_core_avail) {
        qemu_spin_lock(&n->fw_cpu_lock);
        memset(n->fw_core_avail, 0, n->fw_cores * sizeof(*n->fw_core_avail));
        qemu_spin_unlock(&n->fw_cpu_lock);
    }
    /* Discard outstanding controller buffer transfers. */
    qemu_spin_lock(&n->dram_lock);
    n->dram_next_avail_time = 0;
    femu_dram_reset(&n->dram_model);
    qemu_spin_unlock(&n->dram_lock);
    /* nor the encryption engine */
    qemu_spin_lock(&n->crypto_lock);
    n->crypto_next_avail_time = 0;
    qemu_spin_unlock(&n->crypto_lock);

    if (shutdown) {
        femu_debug("shutting down NVMe Controller ...\n");
    } else {
        femu_debug("disabling NVMe Controller ...\n");
    }

    if (shutdown) {
        femu_debug("%s,clear_guest_notifier\n", __func__);
        nvme_clear_virq(n);
    }

    /* before the queues go: a hung or parked command is in none of them */
    if (unlikely(n->fsched)) {
        femu_fsched_reclaim(n, NULL, why);
    }
    nvme_drain_sq(n, NULL);
    for (i = 0; i <= n->nr_io_queues; i++) {
        if (n->sq[i] != NULL) {
            nvme_free_sq(n->sq[i], n);
        }
    }
    n->cq_teardown = true;
    for (i = 0; i <= n->nr_io_queues; i++) {
        if (n->cq[i] != NULL) {
            nvme_free_cq(n->cq[i], n);
        }
    }
    n->cq_teardown = false;
    n->irq_status = 0;
    if (n->parent_obj.config[PCI_INTERRUPT_PIN]) {
        pci_irq_deassert(&n->parent_obj);
    }

    if (n->streams) {
        for (i = 0; i < n->namespace_limit; i++) {
            nvme_streams_release(&n->namespaces[i], true);
            n->namespaces[i].streams_enabled = false;
        }
    }
    n->bar.cc = 0;
    nvme_reset_features(n);
    n->temp_warn_issued = 0;
    n->temp_cond_prev = false;
    /*
     * Release the doorbell buffers as well as forgetting them: each enable and
     * configure took a mapping reference that only the device going away gave
     * back, so a guest that resets repeatedly kept one reference per cycle.
     */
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
    if (nvme_ns_shared(n)) {
        n->subsys->ns_resume[n->cntlid] = false;
    }
    /* A reset drops only this controller's queues. Restart its peers. */
    if (n->sriov_is_vf) {
        n->sriov_pf->sriov_vf_resume[pcie_sriov_vf_number(&n->parent_obj)] =
            false;
    } else if (n->sriov_max_vfs && !nvme_ns_shared(n)) {
        n->sriov_pf_resume = false;
    }
    if (nvme_ns_shared(n) || n->sriov_is_vf || n->sriov_max_vfs) {
        nvme_resume_pollers(n, resume);
    }
}

/*
 * The table of each distinct mode on the controller, once: the controller's
 * copy first, then the copies of the allocated namespaces in order. No two
 * modes share a start_ctrl or an exit function, so one entry per mode name
 * calls each of those hooks once.
 */
static size_t femu_ext_ops_modes(FemuCtrl *n, const FemuExtCtrlOps **out,
                                 size_t max)
{
    g_autofree const FemuExtCtrlOps **list =
        g_new(const FemuExtCtrlOps *, n->namespace_limit + 1);
    size_t nr = 0;

    list[nr++] = &n->ext_ops;
    for (uint32_t i = 0; n->namespaces && i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated) {
            list[nr++] = &n->namespaces[i].ext_ops;
        }
    }

    return femu_ext_ops_distinct(list, nr, out, max);
}

/*
 * Every distinct mode the controller serves gets a say in whether it can run
 * with the settings the host has chosen, and derives from them what it needs.
 * Only the controller's own hook was called, so a namespace whose mode differs
 * from the controller's never ran: a zoned namespace on a controller in any
 * other mode came ready with a zero append limit, which rejects every append
 * larger than one host page while Identify reports no limit at all, and without
 * the memory-page size it refuses.
 */
static int femu_start_ctrl_extensions(FemuCtrl *n)
{
    const FemuExtCtrlOps *modes[FEMU_NR_MODES];
    size_t nr = femu_ext_ops_modes(n, modes, ARRAY_SIZE(modes));

    for (size_t i = 0; i < nr; i++) {
        if (modes[i]->start_ctrl && modes[i]->start_ctrl(n)) {
            return -1;
        }
    }

    return 0;
}

static int nvme_start_ctrl(FemuCtrl *n)
{
    uint32_t page_bits = NVME_CC_MPS(n->bar.cc) + 12;
    uint32_t page_size = 1 << page_bits;

    if (n->sriov_is_vf) {
        FemuSriovSecState *sec = femu_sriov_vf_sec(n);

        if (!sec || !sec->online || !n->sriov_pf) {
            return -1;
        }
        n->mbe = n->sriov_pf->mbe;
        n->ssd = n->sriov_pf->ssd;
        n->namespaces = n->sriov_pf->namespaces;
        /*
         * Controllers of one NVM subsystem report its serial and model
         * number; the PF named them after the VF was realized.
         */
        memcpy(n->id_ctrl.sn, n->sriov_pf->id_ctrl.sn, sizeof(n->id_ctrl.sn));
        memcpy(n->id_ctrl.mn, n->sriov_pf->id_ctrl.mn, sizeof(n->id_ctrl.mn));
        memcpy(n->id_ctrl.fr, n->sriov_pf->id_ctrl.fr, sizeof(n->id_ctrl.fr));
        memcpy(n->id_ctrl.subnqn, n->sriov_pf->id_ctrl.subnqn,
               sizeof(n->id_ctrl.subnqn));
    }

    if (n->cq[0] || n->sq[0] || !n->bar.asq || !n->bar.acq ||
        n->bar.asq & (page_size - 1) || n->bar.acq & (page_size - 1) ||
        NVME_CC_MPS(n->bar.cc) < NVME_CAP_MPSMIN(n->bar.cap) ||
        NVME_CC_MPS(n->bar.cc) > NVME_CAP_MPSMAX(n->bar.cap) ||
        (NVME_CC_IOCQES(n->bar.cc) &&
         (NVME_CC_IOCQES(n->bar.cc) < NVME_CTRL_CQES_MIN(n->id_ctrl.cqes) ||
          NVME_CC_IOCQES(n->bar.cc) > NVME_CTRL_CQES_MAX(n->id_ctrl.cqes))) ||
        (NVME_CC_IOSQES(n->bar.cc) &&
         (NVME_CC_IOSQES(n->bar.cc) < NVME_CTRL_SQES_MIN(n->id_ctrl.sqes) ||
          NVME_CC_IOSQES(n->bar.cc) > NVME_CTRL_SQES_MAX(n->id_ctrl.sqes))) ||
        !NVME_AQA_ASQS(n->bar.aqa) || NVME_AQA_ASQS(n->bar.aqa) > 4095 ||
        !NVME_AQA_ACQS(n->bar.aqa) || NVME_AQA_ACQS(n->bar.aqa) > 4095) {
        return -1;
    }
    /* a command set selection CAP.CSS does not offer is reserved */
    if (!(NVME_CAP_CSS(n->bar.cap) & (1 << NVME_CC_CSS(n->bar.cc)))) {
        return -1;
    }
    /* round robin, or weighted round robin when CAP.AMS offers it */
    if (NVME_CC_AMS(n->bar.cc) > (n->wrr ? 1 : 0)) {
        return -1;
    }

    n->page_bits = page_bits;
    n->page_size = 1 << n->page_bits;
    n->max_prp_ents = n->page_size / sizeof(uint64_t);
    /*
     * The host may leave the I/O entry sizes at 0 until it creates an I/O
     * queue, and the admin queue's entries have a fixed size anyway. Realize
     * allows no other size, so every queue uses these.
     */
    n->cqe_size = 1 << NVME_MIN_CQUEUE_ES;
    n->sqe_size = 1 << NVME_MIN_SQUEUE_ES;

    /*
     * Either admin queue can fail to come up: the host chooses both addresses
     * and both sizes, and a ring that cannot be mapped whole is refused. The
     * results were discarded, so a completion queue that failed left the
     * submission queue asserting on it, and a submission queue that failed let
     * the controller report itself ready with no queue to take commands.
     */
    if (nvme_init_cq(&n->admin_cq, n, n->bar.acq, 0, 0,
                     NVME_AQA_ACQS(n->bar.aqa) + 1, 1, 1)) {
        return -1;
    }
    if (nvme_init_sq(&n->admin_sq, n, n->bar.asq, 0, 0,
                     NVME_AQA_ASQS(n->bar.aqa) + 1, NVME_Q_PRIO_HIGH, 1)) {
        nvme_free_cq(&n->admin_cq, n);
        return -1;
    }

    /*
     * A mode that cannot serve the settings the host has chosen says so here,
     * and the controller must then not come ready. The result used to be
     * discarded, so it started anyway.
     */
    if (femu_start_ctrl_extensions(n)) {
        nvme_free_sq(&n->admin_sq, n);
        nvme_free_cq(&n->admin_cq, n);
        return -1;
    }

    return 0;
}

/* The controller comes ready: the I/O path starts and admin commands run. */
static void femu_ctrl_ready(FemuCtrl *n)
{
    n->starting = false;
    n->recovery_pending = false;
    femu_rate_start(n);
    nvme_start_dataplane(n);
    n->bar.csts = NVME_CSTS_READY;
    femu_mi_note(n);
    femu_lsi_eval(n);
    /* the first ready controller starts the events_file times */
    femu_events_start(n);
    /* commands the host queued while the controller started */
    if (n->sq[0]) {
        nvme_process_sq_admin(n->sq[0]);
    }
}

static void femu_ready_timer_cb(void *opaque)
{
    FemuCtrl *n = opaque;

    if (n->starting && NVME_CC_EN(n->bar.cc) &&
        !(n->bar.csts & NVME_CSTS_FAILED)) {
        femu_ctrl_ready(n);
    }
}

/* the time from CC.EN to CSTS.RDY: recovery_ms (else ready_ms) after a cut */
static uint32_t femu_ready_delay_ms(FemuCtrl *n)
{
    if (n->recovery_pending && n->recovery_ms) {
        return n->recovery_ms;
    }
    return n->ready_ms;
}

/* no shutdown: a reset, a power cut or the next enable ends one */
void femu_shut_clear(FemuCtrl *n)
{
    if (n->shut_timer) {
        timer_del(n->shut_timer);
    }
    if (n->durable_timer) {
        timer_del(n->durable_timer);
    }
    n->shut_wait = 0;
    n->shut = FEMU_SHUT_NONE;
    n->bar.csts &= ~(CSTS_SHST_MASK << CSTS_SHST_SHIFT);
    /* a held cache disable ends with the queues it would post to */
    femu_vwc_drop(n);
    femu_plm_drop(n);
}

/* the SHST field alone, never ORed: 01b then 10b must not read 11b */
static void femu_shst_set(FemuCtrl *n, uint32_t shst)
{
    n->bar.csts = (n->bar.csts & ~(CSTS_SHST_MASK << CSTS_SHST_SHIFT)) | shst;
    femu_mi_note(n);
}

/* one wait of a shutdown ended; SHST 10b when no other is left */
static void femu_shut_wait_done(FemuCtrl *n, uint8_t bit)
{
    n->shut_wait &= ~bit;
    if (!n->shut_wait && n->shut == FEMU_SHUT_PROGRESS &&
        !(n->bar.csts & NVME_CSTS_FAILED)) {
        n->shut = FEMU_SHUT_DONE;
        femu_shst_set(n, NVME_CSTS_SHST_COMPLETE);
    }
}

/* shutdown_ms has passed: the shutdown work was done before it began */
static void femu_shut_timer_cb(void *opaque)
{
    femu_shut_wait_done(opaque, 1);
}

/* durable_at_done: the last program pending at the shutdown has ended */
static void femu_durable_timer_cb(void *opaque)
{
    femu_shut_wait_done(opaque, 2);
}

/* durable_at_done: the latest end of a pending host program, or 0 */
int64_t femu_durable_deadline(FemuCtrl *n)
{
    int64_t end = 0;

    for (uint32_t i = 0; n->durable_at_done && i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (ns->allocated && ns->ssd && !ns->ssd_shared && NS_BBSSD(ns)) {
            end = MAX(end, ssd_durable_deadline(ns->ssd));
        }
    }
    return end;
}

void nvme_write_bar(FemuCtrl *n, hwaddr offset, uint64_t data, unsigned size)
{
    switch (offset) {
    case 0xc:
        n->bar.intms |= data & 0xffffffff;
        n->bar.intmc = n->bar.intms;
        nvme_irq_mask_changed(n, 0);
        break;
    case 0x10:
        n->bar.intms &= ~(data & 0xffffffff);
        n->bar.intmc = n->bar.intms;
        nvme_irq_mask_changed(n, data & 0xffffffff);
        break;
    case 0x14: {
        /*
         * Compare against the value before this write. Each branch used to
         * update n->bar.cc before the next one looked at it, so a write that
         * cleared EN and set SHN at once never reported the shutdown.
         */
        uint32_t cc = n->bar.cc;
        bool reset = !NVME_CC_EN(data) && NVME_CC_EN(cc);
        bool start = NVME_CC_EN(data) && !NVME_CC_EN(cc);
        /*
         * One shutdown per notification, until a reset or the next enable;
         * an enable in the same write ends the old one first.
         */
        bool shutdown = NVME_CC_SHN(data) && !NVME_CC_SHN(cc) &&
                        (start || n->shut == FEMU_SHUT_NONE);
        uint16_t fail = 0;
        bool fw_new = false;

        /*
         * A controller that an events_file cfs stopped does no shutdown
         * work: SHST stays 00b until a reset, and a host that waits for
         * it times out. A FEMU policy for a fatal condition.
         */
        if (unlikely(n->fs_cfs) && !reset) {
            shutdown = false;
        }

        /*
         * A completed shutdown, normal or abrupt, leaves nothing the host
         * acknowledged in the write buffer (NVM Command Set 2.1.4.3.2).
         */
        /*
         * The pollers stay paused from the flush to the teardown below, so
         * no write is acknowledged between them.
         */
        if (n->power_loss && shutdown) {
            nvme_pause_pollers(n);
            fail = bbssd_flush_all(n);
        }

        /* reserved bits, and CRIME, which CAP.CRMS does not offer */
        data &= 0x00fffff1;

        if (NVME_CC_EN(data) && !NVME_CC_EN(cc)) {
            /*
             * A new start ends a finished shutdown (Base 2.3, Figure 42),
             * and the fatal status a failed one left.
             */
            if (n->shut == FEMU_SHUT_FAILED) {
                n->bar.csts &= ~NVME_CSTS_FAILED;
            }
            femu_shut_clear(n);
            n->bar.cc = data;
            /* the power-on protection check comes before any write */
            if (!shutdown) {
                femu_plp_enable(n);
                femu_lsi_start(n);
            }
            if (shutdown) {
                /* shut down in the same write: the controller never starts */
            } else if (nvme_start_ctrl(n)) {
                n->bar.csts = NVME_CSTS_FAILED;
            } else if (femu_ready_delay_ms(n)) {
                n->starting = true;
                timer_mod(n->ready_timer,
                          qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                          (int64_t)femu_ready_delay_ms(n) * SCALE_MS);
            } else {
                femu_ctrl_ready(n);
            }
        } else if (reset) {
            /*
             * A reset clears the fatal and shutdown status as well as ready;
             * left set, a controller that failed to start could never be
             * recovered. A shutdown asked for in the same write still
             * completes below.
             */
            nvme_clear_ctrl(n, shutdown, FEMU_FS_WHY_RESET);
            /* wb-fail: a reset ends every report, sticky too */
            if (unlikely(n->wbf)) {
                femu_wbf_reset(n);
            }
            n->bar.csts &= ~(NVME_CSTS_READY | NVME_CSTS_FAILED);
            femu_shut_clear(n);
            /*
             * The Timestamp is not kept across a Controller Level Reset,
             * except with ocp (OCP 2.7 NVMe-OPT-4).
             */
            if (!n->ocp) {
                nvme_timestamp_set(n, 0, 0);
            }
            n->clr_ms = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
            fw_new = femu_fw_reset(n);
            femu_pel_reset(n);
            /* the E8h SPDM sessions end; the DOE ones live on */
            femu_spdm_ctrl_reset(n);
            n->bar.cc = data;
            /* after CC.EN goes to 0: the reset state is the new base */
            femu_mi_ctrl_reset(n, fw_new);
        } else if (!NVME_CC_EN(data)) {
            /* the other fields are the host's to set while disabled */
            n->bar.cc = data;
        } else {
            /* enabled: SHN is the field the host may still change */
            n->bar.cc = (cc & ~(CC_SHN_MASK << CC_SHN_SHIFT)) |
                        (data & (CC_SHN_MASK << CC_SHN_SHIFT));
        }

        if (shutdown) {
            if (!reset) {
                /* the teardown zeroes CC; the host's value stays readable */
                uint32_t keep = n->bar.cc;

                nvme_clear_ctrl(n, true, FEMU_FS_WHY_SHUTDOWN);
                n->bar.cc = keep;
            }
            /* the queues are idle: KV programs its open pages of values */
            if (!fail) {
                fail = kvssd_flush_all(n);
            }
            if (fail) {
                /* no completion until a reset: SHST 00b, and CFS says why */
                n->shut = FEMU_SHUT_FAILED;
                n->bar.csts |= NVME_CSTS_FAILED;
            } else if (n->shutdown_ms ||
                       femu_durable_deadline(n) > femu_dev_now(n)) {
                /*
                 * The work is done; the status takes shutdown_ms, and with
                 * durable_at_done the end of the last pending program.
                 */
                int64_t end = femu_durable_deadline(n);

                n->shut = FEMU_SHUT_PROGRESS;
                femu_shst_set(n, NVME_CSTS_SHST_PROGRESS);
                n->shut_wait = 0;
                if (n->shutdown_ms) {
                    n->shut_wait |= 1;
                    timer_mod(n->shut_timer,
                              qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                              (int64_t)n->shutdown_ms * SCALE_MS);
                }
                if (end > femu_dev_now(n)) {
                    n->shut_wait |= 2;
                    timer_mod(n->durable_timer, end);
                }
                /* the program ended between the two looks: done now */
                if (!n->shut_wait) {
                    n->shut = FEMU_SHUT_DONE;
                    femu_shst_set(n, NVME_CSTS_SHST_COMPLETE);
                }
            } else {
                n->shut = FEMU_SHUT_DONE;
                femu_shst_set(n, NVME_CSTS_SHST_COMPLETE);
            }
        }
        /* SHN back to 00b has no shutdown effect: SHST stays */
        femu_mi_note(n);
        break;
    }
    case 0x24:
        n->bar.aqa = data & 0x0fff0fff;
        break;
    /*
     * ASQ and ACQ may be written as two dwords in either order, so each half
     * keeps the other. The low 12 bits are reserved.
     */
    case 0x28:
        n->bar.asq = size == 8 ? data :
                     (n->bar.asq & ~0xffffffffULL) | (uint32_t)data;
        n->bar.asq &= ~0xfffULL;
        break;
    case 0x2c:
        n->bar.asq = (n->bar.asq & 0xffffffffULL) | (data << 32);
        break;
    case 0x30:
        n->bar.acq = size == 8 ? data :
                     (n->bar.acq & ~0xffffffffULL) | (uint32_t)data;
        n->bar.acq &= ~0xfffULL;
        break;
    case 0x34:
        n->bar.acq = (n->bar.acq & 0xffffffffULL) | (data << 32);
        break;
    default:
        break;
    }
}

void femu_ctrl_exit_modes(FemuCtrl *n)
{
    const FemuExtCtrlOps *modes[FEMU_NR_MODES];
    size_t nr = femu_ext_ops_modes(n, modes, ARRAY_SIZE(modes));

    for (size_t i = 0; i < nr; i++) {
        if (modes[i]->exit) {
            modes[i]->exit(n);
        }
    }
}

void femu_ctrl_timers_init(FemuCtrl *n)
{
    if (n->shutdown_ms) {
        /* the host polls CSTS.SHST in guest time */
        n->shut_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, femu_shut_timer_cb,
                                     n);
    }
    if (n->durable_at_done) {
        /* programs end on the host clock of the device */
        n->durable_timer = timer_new_ns(QEMU_CLOCK_REALTIME,
                                        femu_durable_timer_cb, n);
        n->vwc_timer = timer_new_ns(QEMU_CLOCK_REALTIME, femu_vwc_timer_cb,
                                    n);
    }
    if (n->ready_ms || n->recovery_ms) {
        /* the host polls CSTS.RDY in guest time */
        n->ready_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                      femu_ready_timer_cb, n);
    }
}

void femu_ctrl_timers_free(FemuCtrl *n)
{
    g_clear_pointer(&n->ready_timer, timer_free);
    g_clear_pointer(&n->shut_timer, timer_free);
    g_clear_pointer(&n->durable_timer, timer_free);
    g_clear_pointer(&n->vwc_timer, timer_free);
}
