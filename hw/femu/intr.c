#include "qemu/osdep.h"
#include "./nvme.h"
#include "qemu/range.h"
#include "system/accel-irq.h"

static void nvme_isr_notify_legacy(void *opaque);

void nvme_irq_vectors_init(FemuCtrl *n)
{
    n->features.int_vector_config =
        g_malloc0(sizeof(*n->features.int_vector_config) *
                  (n->nr_io_queues + 1));
    n->features.ic_vec = g_new0(NvmeIcVector, n->nr_io_queues + 1);
    for (int v = 0; v <= n->nr_io_queues; v++) {
        qemu_spin_init(&n->features.ic_vec[v].lock);
    }
}

/* Poller count is fixed after controller realization chooses the topology. */
void nvme_irq_bind_pollers(FemuCtrl *n)
{
    /*
     * Vector i belongs to poller i % nr_pollers (zero is the last).
     * Pack each owner's strided vectors together for the deadline scan.
     */
    n->ic_words = BITS_TO_LONGS(n->nr_io_queues / n->nr_pollers + 1);
    n->ic_held = g_new0(unsigned long, n->ic_words * n->nr_pollers);
    for (int i = 0; i <= n->nr_io_queues; i++) {
        NvmeIcVector *v = &n->features.ic_vec[i];
        unsigned slot = i / n->nr_pollers;

        v->held_word = (i % n->nr_pollers) * n->ic_words + BIT_WORD(slot);
        v->held_bit = slot % BITS_PER_LONG;
    }
}

void nvme_irq_vectors_cleanup(FemuCtrl *n)
{
    g_clear_pointer(&n->ic_held, g_free);
    n->ic_words = 0;
    g_clear_pointer(&n->features.ic_vec, g_free);
    g_clear_pointer(&n->features.int_vector_config, g_free);
}

/* Hold the vector lock or pause the pollers before dropping a deadline. */
static inline void nvme_ic_clear(FemuCtrl *n, NvmeIcVector *v)
{
    if (v->held) {
        qatomic_and(&n->ic_held[v->held_word], ~BIT_MASK(v->held_bit));
        v->held = false;
    }
    v->pending = 0;
    v->urgent = false;
}

static int nvme_add_kvm_msi_virq(FemuCtrl *n, NvmeCQueue *cq)
{
    int virq;
    int vector_n;
    AccelRouteChange c;

    /* only an MSI-X vector can have a route; others are notified directly */
    if (!msix_enabled(&(n->parent_obj))) {
        return -1;
    }
    /* the route lifecycle below is KVM only; others notify directly */
    if (!kvm_msi_via_irqfd_enabled()) {
        return -1;
    }

    if (event_notifier_init(&cq->guest_notifier, 0)) {
        femu_err("Initiated guest notifier failed");
        return -1;
    }
    event_notifier_set_handler(&cq->guest_notifier, NULL);

    vector_n = cq->vector;

    c = accel_irqchip_begin_route_changes();
    virq = accel_irqchip_add_msi_route(&c, vector_n, &n->parent_obj);
    if (virq < 0) {
        femu_debug("no KVM route for MSI-X vector %d\n", vector_n);
        event_notifier_cleanup(&cq->guest_notifier);
        return -1;
    }
    accel_irqchip_commit_route_changes(&c);
    cq->virq = virq;
    cq->msg = msix_get_message(&n->parent_obj, vector_n);
    femu_debug("%s,cq[%d]->virq=%d\n", __func__, cq->cqid, virq);

    return 0;
}

/*
 * Stop the irqfd fast path of @cq. Called with the BQL held.
 *
 * A poller may have read irqfd_on just before it went false, so wait for
 * it to leave. Then remove the irqfd: KVM must not deliver through a mask
 * or an old route. A signal that came after KVM stopped reading the
 * eventfd stays in it; with @drain, send it through the PCI core, which
 * holds the vector pending while it is masked.
 */
static void nvme_irqfd_stop(NvmeCQueue *cq, bool drain)
{
    qatomic_set(&cq->irqfd_on, false);
    /*
     * Order the irqfd_on store before the irqfd_users loads. Pairs with
     * smp_mb__after_rmw() in nvme_isr_notify_io(): a poller that has not
     * yet been counted here sees irqfd_on false.
     */
    smp_mb();
    while (qatomic_read(&cq->irqfd_users)) {
        cpu_relax();
    }

    /* a removal that fails keeps the flag, so the next stop tries again */
    if (cq->irqfd_attached) {
        if (kvm_irqchip_remove_irqfd_notifier_gsi(kvm_state,
                                                  &cq->guest_notifier,
                                                  cq->virq)) {
            femu_err("remove_irqfd_notifier_gsi failed");
        } else {
            cq->irqfd_attached = false;
        }
    }

    if (event_notifier_test_and_clear(&cq->guest_notifier) && drain) {
        nvme_isr_notify_legacy(cq);
    }
}

/*
 * Make the irqfd of @cq match the MSI-X state. Called with the BQL held,
 * after each change that can matter: a vector mask or unmask, a write of
 * the MSI-X control byte, and the creation of the queue.
 *
 * The fast path is on only while MSI-X is enabled, the vector and the
 * function are not masked, the route holds the vector's current message,
 * and the irqfd is attached. In every other state the queue notifies
 * through the PCI core.
 */
static void nvme_irqfd_sync(FemuCtrl *n, NvmeCQueue *cq)
{
    PCIDevice *pci = &n->parent_obj;
    MSIMessage msg;

    if (!cq->irq_enabled || cq->virq <= 0) {
        return;
    }
    if (!msix_enabled(pci) || msix_is_masked(pci, cq->vector)) {
        nvme_irqfd_stop(cq, true);
        return;
    }

    msg = msix_get_message(pci, cq->vector);
    if (cq->msg.data != msg.data || cq->msg.address != msg.address) {
        nvme_irqfd_stop(cq, true);
        if (kvm_irqchip_update_msi_route(kvm_state, cq->virq, msg, pci) < 0) {
            femu_err("MSI irq update vector %u failed", cq->vector);
            return;
        }
        kvm_irqchip_commit_routes(kvm_state);
        cq->msg = msg;
    }

    if (!cq->irqfd_attached) {
        if (kvm_irqchip_add_irqfd_notifier_gsi(kvm_state, &cq->guest_notifier,
                                               NULL, cq->virq) < 0) {
            femu_err("MSI add irqfd gsi vector %u failed", cq->vector);
            return;
        }
        cq->irqfd_attached = true;
    }
    qatomic_set(&cq->irqfd_on, true);
}

/* sync every queue on @vector, or every queue when @vector is negative */
static void nvme_irqfd_sync_vector(FemuCtrl *n, int vector)
{
    /* a config write can come before realize allocates the queues */
    if (!n->cq) {
        return;
    }
    for (uint32_t qid = 1; qid <= n->nr_io_queues; qid++) {
        NvmeCQueue *cq = n->cq[qid];

        if (cq && (vector < 0 || cq->vector == vector)) {
            nvme_irqfd_sync(n, cq);
        }
    }
}

/*
 * A config write that reaches the MSI-X Enable or Function Mask bit. The
 * PCI core sends no mask notifier when MSI-X goes off, and none when it
 * comes back on with the function masked, so sync every queue here.
 */
void nvme_irqfd_config_written(FemuCtrl *n, uint32_t addr, int len)
{
    PCIDevice *pci = &n->parent_obj;

    if (msix_present(pci) &&
        range_covers_byte(addr, len, pci->msix_cap + PCI_MSIX_FLAGS + 1)) {
        nvme_irqfd_sync_vector(n, -1);
    }
}

static void nvme_remove_kvm_msi_virq(NvmeCQueue *cq)
{
    /* the queue goes away: a stranded signal has no queue to notify */
    nvme_irqfd_stop(cq, false);
    kvm_irqchip_release_virq(kvm_state, cq->virq);
    event_notifier_set_handler(&cq->guest_notifier, NULL);
    event_notifier_cleanup(&cq->guest_notifier);
    cq->virq = -1;
}

static void nvme_clear_guest_notifier(FemuCtrl *n)
{
    NvmeCQueue *cq;
    int qid;

    /*
     * Keep going past a queue the guest has deleted -- stopping there left the
     * routes of every queue above it in place -- and release only a route that
     * was really taken. A queue whose route could not be added keeps the id it
     * was allocated with, and releasing that releases an interrupt this device
     * does not own.
     */
    for (qid = 1; qid <= n->nr_io_queues; qid++) {
        cq = n->cq[qid];
        if (!cq) {
            continue;
        }

        if (cq->irq_enabled && cq->virq > 0) {
            nvme_remove_kvm_msi_virq(cq);
        }
    }

    if (n->vector_poll_started) {
        msix_unset_vector_notifiers(&n->parent_obj);
        n->vector_poll_started = false;
    }
}

static int nvme_vector_unmask(PCIDevice *dev, unsigned vector, MSIMessage msg)
{
    FemuCtrl *n = container_of(dev, FemuCtrl, parent_obj);

    /* a queue that cannot use its irqfd notifies through the PCI core */
    nvme_irqfd_sync_vector(n, vector);
    return 0;
}

static void nvme_vector_mask(PCIDevice *dev, unsigned vector)
{
    FemuCtrl *n = container_of(dev, FemuCtrl, parent_obj);

    nvme_irqfd_sync_vector(n, vector);
}

static void nvme_vector_poll(PCIDevice *dev, unsigned int vector_start, unsigned
                             int vector_end)
{
    FemuCtrl *n = container_of(dev, FemuCtrl, parent_obj);
    NvmeCQueue *cq;
    EventNotifier *e;
    uint32_t vector;

    for (uint32_t qid = 1; qid <= n->nr_io_queues; qid++) {
        cq = n->cq[qid];
        if (!cq || !cq->irq_enabled || cq->virq <= 0) {
            continue;
        }

        vector = cq->vector;
        if (vector < vector_end && vector >= vector_start) {
            e = &cq->guest_notifier;
            if (!msix_is_masked(dev, vector)) {
                continue;
            }

            if (event_notifier_test_and_clear(e)) {
                msix_set_pending(dev, vector);
            }
        }
    }
}

static bool nvme_irq_by_pin(FemuCtrl *n)
{
    PCIDevice *pci = &n->parent_obj;

    return !msix_enabled(pci) && !msi_enabled(pci);
}

/*
 * The pin is level triggered: it stays asserted while an interrupt-enabled
 * completion queue holds entries the host has not consumed and INTMS does not
 * mask it, and drops once the host has caught up. Called with the BQL held.
 */
void nvme_irq_update(FemuCtrl *n)
{
    bool pending = false;
    int qid;

    if (!nvme_irq_by_pin(n)) {
        return;
    }

    for (qid = 0; qid <= n->nr_io_queues && !pending; qid++) {
        NvmeCQueue *cq = n->cq[qid];

        if (!cq || !cq->irq_enabled) {
            continue;
        }
        uint32_t head = qid ? nvme_cq_read_head(cq) : cq->head;

        pending = head != qatomic_read(&cq->tail);
    }

    n->irq_status = pending ? 1 : 0;
    /* SR-IOV VFs have no legacy INTx pin (PCI_INTERRUPT_PIN == 0). */
    if (!n->parent_obj.config[PCI_INTERRUPT_PIN]) {
        return;
    }
    if (~n->bar.intms & n->irq_status) {
        pci_irq_assert(&n->parent_obj);
    } else {
        pci_irq_deassert(&n->parent_obj);
    }
}

/* INTMS or INTMC was written; unmasked holds the bits INTMC just cleared */
void nvme_irq_mask_changed(FemuCtrl *n, uint32_t unmasked)
{
    PCIDevice *pci = &n->parent_obj;
    uint32_t held;
    int v;

    if (msix_enabled(pci)) {
        return;
    }
    if (!msi_enabled(pci)) {
        nvme_irq_update(n);
        return;
    }

    /* an MSI raised while its vector was masked is sent once it is not */
    held = n->irq_status & unmasked;
    n->irq_status &= ~held;
    for (v = 0; v < 32; v++) {
        if (held & (1U << v)) {
            msi_notify(pci, v);
        }
    }
}

static void nvme_isr_notify_legacy(void *opaque)
{
    NvmeCQueue *cq = opaque;
    FemuCtrl *n = cq->ctrl;
    PCIDevice *pci = &n->parent_obj;

    if (!cq->irq_enabled) {
        return;
    }

    if (msix_enabled(pci)) {
        msix_notify(pci, cq->vector);
    } else if (msi_enabled(pci)) {
        if (cq->vector >= msi_nr_vectors_allocated(pci)) {
            return;
        }
        if (n->bar.intms & (1U << cq->vector)) {
            n->irq_status |= 1U << cq->vector;
        } else {
            msi_notify(pci, cq->vector);
        }
    } else {
        nvme_irq_update(n);
    }
}

void nvme_isr_notify_admin(void *opaque)
{
    NvmeCQueue *cq = opaque;
    FemuCtrl *n = cq->ctrl;

    /* I/O queues that share the vector get this interrupt too */
    if (cq->irq_enabled && n->features.ic_vec &&
        cq->vector <= n->nr_io_queues) {
        NvmeIcVector *v = &n->features.ic_vec[cq->vector];

        qemu_spin_lock(&v->lock);
        nvme_ic_clear(n, v);
        qemu_spin_unlock(&v->lock);
    }
    nvme_isr_notify_legacy(opaque);
}

/*
 * Signal @cq's vector now, on a thread that holds the BQL: no bottom half
 * that a queue delete could cancel before it runs.
 */
static void nvme_isr_notify_now(NvmeCQueue *cq)
{
    nvme_isr_notify_legacy(cq);
}

static void nvme_isr_notify_io(void *opaque)
{
    NvmeCQueue *cq = opaque;

    if (!cq->irq_enabled) {
        return;
    }

    /*
     * The queue's own KVM route, while nvme_irqfd_sync() allows it. The
     * user count lets nvme_irqfd_stop() wait for a signal in flight.
     * Otherwise the PCI core notifies, and holds the vector pending while
     * it is masked.
     */
    if (cq->virq > 0) {
        qatomic_inc(&cq->irqfd_users);
        smp_mb__after_rmw();
        if (qatomic_read(&cq->irqfd_on)) {
            event_notifier_set(&cq->guest_notifier);
            qatomic_dec(&cq->irqfd_users);
            return;
        }
        qatomic_dec(&cq->irqfd_users);
    }

    /*
     * Without one, the notification goes through the PCI core, which needs the
     * BQL. A poller thread does not hold it, so leave the rest to a bottom
     * half on the main loop.
     */
    qemu_bh_schedule(cq->irq_bh);
}

/*
 * Interrupt Coalescing (Feature 08h) for @cq: the entries and the delay that
 * may wait for one interrupt. It is off for the Admin Completion Queue, when
 * the threshold or the time is 0h, and for a vector with Coalescing Disable
 * set in Feature 09h.
 */
static bool nvme_cq_coalesces(FemuCtrl *n, NvmeCQueue *cq, uint32_t *thr,
                              int64_t *time_ns)
{
    uint32_t ic = n->features.int_coalescing;
    PCIDevice *pci = &n->parent_obj;

    if (!cq->cqid || !NVME_INTC_THR(ic) || !NVME_INTC_TIME(ic)) {
        return false;
    }
    /*
     * The pin is a level the controller recomputes from the queues, so it
     * cannot hold one; the threshold is only a recommendation.
     */
    if (!msix_enabled(pci) && !msi_enabled(pci)) {
        return false;
    }
    if (cq->vector <= n->nr_io_queues &&
        (n->features.int_vector_config[cq->vector] & (1 << 16))) {
        return false;
    }
    *thr = NVME_INTC_THR(ic) + 1;
    *time_ns = (int64_t)NVME_INTC_TIME(ic) * 100 * SCALE_US;
    return true;
}

/*
 * Interrupt the host for the entries posted to @cq, unless coalescing holds
 * them: fewer than the threshold, none with an error, and the first posted
 * less than the aggregation time ago. Without coalescing every call with an
 * entry posted interrupts, as before.
 */
void nvme_cq_notify(FemuCtrl *n, NvmeCQueue *cq)
{
    NvmeIcVector *v;
    uint32_t thr;
    int64_t time_ns;
    bool fire = false;
    bool armed = false;

    if (!cq->cqid || !n->features.int_coalescing) {
        nvme_isr_notify_io(cq);
        return;
    }
    /* it counted nothing, and must not send what other queues hold */
    if (!cq->irq_enabled) {
        return;
    }
    v = &n->features.ic_vec[cq->vector];
    qemu_spin_lock(&v->lock);
    /* another queue on the vector may have sent its interrupt already */
    if (v->pending &&
        (!nvme_cq_coalesces(n, cq, &thr, &time_ns) || v->urgent ||
         v->pending >= thr ||
         femu_dev_now(n) - v->first_ns >= time_ns)) {
        nvme_ic_clear(n, v);
        fire = true;
    } else if (v->pending && !v->held) {
        /* Other pollers may arm different vectors in this same word. */
        v->held = true;
        qatomic_or(&n->ic_held[v->held_word], BIT_MASK(v->held_bit));
        armed = true;
    }
    qemu_spin_unlock(&v->lock);
    if (fire) {
        nvme_isr_notify_io(cq);
    } else if (armed && n->nr_pollers > 0) {
        unsigned rem = cq->vector % n->nr_pollers;
        int owner_idx = rem ? (int)rem : n->nr_pollers;

        /* Wake the poller that owns this IC vector so it arms its deadline. */
        nvme_wake_poller(n, owner_idx);
    }
}

/*
 * Posts check threshold and urgency themselves. Between posts only the
 * deadline needs polling. Read the clock once for all nonempty words and
 * leave the queue and vector lock alone until a deadline is due.
 */
void nvme_ic_poll(FemuCtrl *n, unsigned index)
{
    unsigned first = index == n->nr_pollers ? 0 : index;
    unsigned long *held = n->ic_held + first * n->ic_words;
    int64_t delay = NVME_INTC_TIME(n->features.int_coalescing) * 100 * SCALE_US;
    int64_t now = -1;

    for (unsigned w = 0; w < n->ic_words; w++) {
        unsigned long bits = qatomic_load_acquire(&held[w]);

        if (!bits) {
            continue;
        }
        if (now < 0) {
            now = femu_dev_now(n);
        }
        while (bits) {
            unsigned slot = w * BITS_PER_LONG + ctzl(bits);
            unsigned i = first + slot * n->nr_pollers;
            NvmeIcVector *v = &n->features.ic_vec[i];
            NvmeCQueue *cq;

            bits &= bits - 1;
            if (now - qatomic_read(&v->first_ns) < delay) {
                continue;
            }
            /* A concurrent send can clear the bit. Recheck under lock. */
            cq = qatomic_read(&v->cq);
            if (cq && cq->is_active) {
                nvme_update_cq_eventidx(cq);
                nvme_cq_notify(n, cq);
            }
        }
    }
}

/* Interrupt for @cq now, and drop what its vector held. */
void nvme_cq_notify_now(FemuCtrl *n, NvmeCQueue *cq)
{
    if (!cq->irq_enabled) {
        return;
    }
    if (n->features.ic_vec && cq->vector <= n->nr_io_queues) {
        NvmeIcVector *v = &n->features.ic_vec[cq->vector];

        qemu_spin_lock(&v->lock);
        nvme_ic_clear(n, v);
        qemu_spin_unlock(&v->lock);
    }
    nvme_isr_notify_io(cq);
}

/*
 * Send what every vector holds: Feature 08h or 09h is changing, so the
 * held entries no longer follow the rules they were held under. The
 * caller holds the BQL and has paused the pollers.
 */
void nvme_ic_flush(FemuCtrl *n)
{
    for (uint32_t i = 0; n->features.ic_vec && i <= n->nr_io_queues; i++) {
        NvmeIcVector *v = &n->features.ic_vec[i];

        if (v->pending && v->cq) {
            nvme_isr_notify_now(v->cq);
        }
        nvme_ic_clear(n, v);
    }
}

bool nvme_ic_has_held(FemuCtrl *n, unsigned index)
{
    unsigned first;
    unsigned long *held;

    if (!n->ic_held) {
        return false;
    }
    first = index == n->nr_pollers ? 0 : index;
    held = n->ic_held + first * n->ic_words;
    for (unsigned w = 0; w < n->ic_words; w++) {
        if (qatomic_load_acquire(&held[w])) {
            return true;
        }
    }
    return false;
}

int64_t nvme_ic_earliest_deadline(FemuCtrl *n, unsigned index)
{
    unsigned first;
    unsigned long *held;
    int64_t delay;
    int64_t earliest = INT64_MAX;

    if (!n->ic_held || !n->features.int_coalescing) {
        return INT64_MAX;
    }
    first = index == n->nr_pollers ? 0 : index;
    held = n->ic_held + first * n->ic_words;
    delay = (int64_t)NVME_INTC_TIME(n->features.int_coalescing) *
            100 * SCALE_US;
    for (unsigned w = 0; w < n->ic_words; w++) {
        unsigned long bits = qatomic_load_acquire(&held[w]);

        while (bits) {
            unsigned slot = w * BITS_PER_LONG + ctzl(bits);
            unsigned i = first + slot * n->nr_pollers;
            NvmeIcVector *v = &n->features.ic_vec[i];
            int64_t due = qatomic_read(&v->first_ns) + delay;

            bits &= bits - 1;
            if (due < earliest) {
                earliest = due;
            }
        }
    }
    return earliest;
}

void nvme_cq_irq_init(NvmeCQueue *cq)
{
    FemuCtrl *n = cq->ctrl;

    cq->virq = -1;
    cq->irqfd_on = false;
    cq->irqfd_attached = false;
    cq->irqfd_users = 0;
    msix_vector_use(&n->parent_obj, cq->vector);
    cq->irq_bh = qemu_bh_new(nvme_isr_notify_legacy, cq);
    if (cq->cqid && cq->irq_enabled && cq->vector <= n->nr_io_queues) {
        n->features.ic_vec[cq->vector].io_users++;
    }
}

void nvme_cq_irq_cleanup(NvmeCQueue *cq)
{
    FemuCtrl *n = cq->ctrl;

    /*
     * Other queues on this vector may have entries whose interrupt is still
     * counted, or already handed to this queue's eventfd or bottom half,
     * which go with the queue. Signal the vector now, with the BQL held: an
     * early interrupt is allowed, a lost one is not. A controller reset
     * frees every queue, and the host reads none of them then.
     */
    if (cq->irq_enabled && n->features.ic_vec &&
        cq->vector <= n->nr_io_queues) {
        NvmeIcVector *v = &n->features.ic_vec[cq->vector];

        if (cq->cqid) {
            assert(v->io_users);
            v->io_users--;
        }
        if (!n->cq_teardown && (v->pending || v->io_users)) {
            nvme_isr_notify_now(cq);
        }
        nvme_ic_clear(n, v);
        if (v->cq == cq) {
            v->cq = NULL;
        }
    }
    /*
     * The route and its notifier belong to this queue, and only the controller
     * shutdown path used to give them back: a guest that created and deleted a
     * queue in a loop leaked one interrupt id and one file descriptor each time
     * until the host had neither left.
     */
    if (cq->irq_enabled && cq->virq > 0) {
        nvme_remove_kvm_msi_virq(cq);
    }
    msix_vector_unuse(&n->parent_obj, cq->vector);
    if (cq->irq_bh) {
        qemu_bh_delete(cq->irq_bh);
        cq->irq_bh = NULL;
    }
}

int nvme_setup_virq(FemuCtrl *n, NvmeCQueue *cq)
{
    int ret;

    if (cq->cqid && cq->irq_enabled) {
        ret = nvme_add_kvm_msi_virq(n, cq);
        if (ret < 0) {
            return -1;
        }
    }

    if (cq->irq_enabled && !n->vector_poll_started) {
        /* the flag tells teardown to unset them, so set it on success only */
        if (msix_set_vector_notifiers(&n->parent_obj, nvme_vector_unmask,
                                      nvme_vector_mask, nvme_vector_poll)) {
            femu_err("nvme: msix_set_vector_notifiers failed\n");
            return -1;
        }
        n->vector_poll_started = true;
        return 0;
    }

    /*
     * The notifiers act only when a vector changes. A host that unmasks its
     * vectors before it creates the queues (FreeBSD does) sends no unmask
     * for this queue, so sync it here.
     */
    if (cq->cqid) {
        nvme_irqfd_sync(n, cq);
    }

    return 0;
}

int nvme_clear_virq(FemuCtrl *n)
{
    nvme_clear_guest_notifier(n);

    return 0;
}
