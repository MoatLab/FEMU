/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Host-configured admission budgets for ordinary block Reads and Writes. */
#include "qemu/osdep.h"
#include "nvme.h"

enum {
    RATE_BYTES,
    RATE_IOPS,
    RATE_WRITE_BYTES,
    RATE_WRITE_IOPS,
    RATE_COUNT,
};

typedef struct FemuBucket {
    uint64_t credit;
    uint64_t burst_cap;
    uint32_t rate;
} FemuBucket;

typedef struct FemuRateHead {
    QTAILQ_ENTRY(FemuRateHead) entry;
    QTAILQ_ENTRY(FemuRateHead) reader;
    uint64_t retry_ns; /* earliest refill for this command alone */
    uint32_t nsid; /* zero while the SQ has no reservation */
    uint32_t bytes;
    bool write;
    bool urgent;
    uint8_t lbads;
} FemuRateHead;

typedef struct FemuWaiters {
    QTAILQ_HEAD(, FemuRateHead) pending;
    QTAILQ_HEAD(, FemuRateHead) reads;
} FemuWaiters;

typedef struct FemuBudget {
    QemuMutex lock;
    uint64_t last;
    FemuBucket bucket[RATE_COUNT];
    FemuWaiters wait[2];
    uint32_t turns; /* first SQ and first reader, 16 bits each */
    bool defer_read; /* a read would delay the first write */
    FemuRateHead *head; /* shared array, one reservation per SQ */
    QTAILQ_ENTRY(FemuBudget) ready;
    uint16_t nominee; /* SQ representing this namespace at the root */
} FemuBudget;

/* Only namespaces with local credit compete for controller credit. */
typedef struct FemuRateRoot {
    FemuBudget pool;
    QTAILQ_HEAD(, FemuBudget) queue[2];
    FemuBudget *turn;
} FemuRateRoot;

typedef struct FemuRate {
    FemuRateRoot *root;
    FemuBudget first;
    uint64_t start;
    uint64_t page_bytes;
    unsigned nextra;
    FemuBudget *extra[];
} FemuRate;

/*
 * One MB/s earns one thousandth of a byte per ns. One IOPS earns one
 * billionth of a command per ns. Idle accumulation stops at burst_cap
 * (one ms of rate, floored at one controller page or one command); a
 * waiting command larger than burst_cap accrues up to its own cost.
 */
static void rate_configure(FemuBucket *b, uint32_t rate, uint64_t min_burst)
{
    b->rate = rate;
    b->burst_cap = MAX((uint64_t)rate * SCALE_MS, min_burst);
}

static void rate_init(FemuCtrl *n, FemuBudget *s, uint64_t page_bytes)
{
    qemu_mutex_init(&s->lock);
    for (int i = 0; i < ARRAY_SIZE(s->wait); i++) {
        QTAILQ_INIT(&s->wait[i].pending);
        QTAILQ_INIT(&s->wait[i].reads);
    }
    rate_configure(&s->bucket[RATE_BYTES], n->rw_mbps_limit,
                   page_bytes * 1000);
    rate_configure(&s->bucket[RATE_IOPS], n->rw_iops_limit,
                   NANOSECONDS_PER_SECOND);
    rate_configure(&s->bucket[RATE_WRITE_BYTES], n->write_mbps_limit,
                   page_bytes * 1000);
    rate_configure(&s->bucket[RATE_WRITE_IOPS], n->write_iops_limit,
                   NANOSECONDS_PER_SECOND);
}

/*
 * The shared budget (or namespace 1) is always present. Other slots
 * retain their balance across detach/reattach until the controller resets.
 */
static FemuBudget *rate_for(FemuCtrl *n, uint32_t nsid)
{
    FemuRate *base = n->rate;
    FemuBudget **slot, *s, *existing;

    if (!base->nextra || nsid == 1) {
        return &base->first;
    }
    slot = &base->extra[nsid - 2];
    s = qatomic_load_acquire(slot);
    if (likely(s)) {
        return s;
    }

    /*
     * Two pollers may see the first I/O concurrently. Publish only a
     * fully initialized budget, accruing credit from controller start.
     */
    s = g_new0(FemuBudget, 1);
    rate_init(n, s, base->page_bytes);
    s->last = base->start;
    s->head = base->first.head;
    existing = qatomic_cmpxchg(slot, NULL, s);
    if (existing) {
        qemu_mutex_destroy(&s->lock);
        g_free(s);
        return existing;
    }
    return s;
}

void femu_rate_start(FemuCtrl *n)
{
    FemuRate *base;
    unsigned extra = n->rate_per_ns ? MAX(1U, n->namespace_limit) - 1 : 0;
    uint64_t page_bytes = 1ULL << (12 + NVME_CAP_MPSMIN(n->bar.cap));

    if (!n->rw_mbps_limit && !n->rw_iops_limit &&
        !n->write_mbps_limit && !n->write_iops_limit &&
        !n->controller_mbps_limit && !n->controller_iops_limit) {
        return;
    }
    base = g_malloc0(sizeof(*base) + extra * sizeof(base->extra[0]));
    n->rate = base;
    base->nextra = extra;
    rate_init(n, &base->first, page_bytes);
    base->first.head = g_new0(FemuRateHead, n->nr_io_queues + 1);
    base->start = femu_io_now(n);
    base->first.last = base->start;
    base->page_bytes = page_bytes;
    if (n->controller_mbps_limit || n->controller_iops_limit) {
        FemuRateRoot *r = g_new0(FemuRateRoot, 1);

        base->root = r;
        qemu_mutex_init(&r->pool.lock);
        QTAILQ_INIT(&r->queue[0]);
        QTAILQ_INIT(&r->queue[1]);
        r->pool.last = base->start;
        rate_configure(&r->pool.bucket[RATE_BYTES], n->controller_mbps_limit,
                       page_bytes * 1000);
        rate_configure(&r->pool.bucket[RATE_IOPS], n->controller_iops_limit,
                       NANOSECONDS_PER_SECOND);
    }
}

/* The controller is paused. Credit never crosses a controller reset. */
void femu_rate_stop(FemuCtrl *n)
{
    FemuRate *base = n->rate;

    if (!base) {
        return;
    }
    for (unsigned i = 0; i < base->nextra; i++) {
        FemuBudget *s = base->extra[i];

        if (s) {
            qemu_mutex_destroy(&s->lock);
            g_free(s);
        }
    }
    if (base->root) {
        qemu_mutex_destroy(&base->root->pool.lock);
        g_free(base->root);
    }
    qemu_mutex_destroy(&base->first.lock);
    g_free(base->first.head);
    g_clear_pointer(&n->rate, g_free);
}

static uint64_t rate_cost(int i, const FemuRateHead *h)
{
    return i == RATE_BYTES || i == RATE_WRITE_BYTES ?
           (uint64_t)h->bytes * 1000 : NANOSECONDS_PER_SECOND;
}

static uint64_t rate_head_cap(int i, const FemuRateHead *h)
{
    if (!h || (!h->write && i >= RATE_WRITE_BYTES)) {
        return 0;
    }
    return rate_cost(i, h);
}

static uint64_t rate_bucket_cap(const FemuBudget *s, int i)
{
    uint64_t cap = s->bucket[i].burst_cap;

    for (int u = 0; u < ARRAY_SIZE(s->wait); u++) {
        const FemuWaiters *w = &s->wait[u];

        cap = MAX(cap, rate_head_cap(i, QTAILQ_FIRST(&w->pending)));
        cap = MAX(cap, rate_head_cap(i, QTAILQ_FIRST(&w->reads)));
    }
    return cap;
}

static uint64_t root_bucket_cap(const FemuRateRoot *r, int i)
{
    uint64_t cap = r->pool.bucket[i].burst_cap;

    for (int u = 0; u < ARRAY_SIZE(r->queue); u++) {
        const FemuBudget *s = QTAILQ_FIRST(&r->queue[u]);

        if (s && s->nominee) {
            cap = MAX(cap, rate_head_cap(i, &s->head[s->nominee]));
        }
    }
    return cap;
}

static void rate_refill_one(FemuBucket *b, uint64_t dt, uint64_t cap)
{
    uint64_t fill_ns;

    if (!b->rate) {
        return;
    }
    if (b->credit >= cap) {
        b->credit = cap;
        return;
    }
    if (!dt) {
        return;
    }
    fill_ns = DIV_ROUND_UP(cap - b->credit, b->rate);
    b->credit = dt >= fill_ns ? cap : b->credit + dt * b->rate;
}

static void rate_refill(FemuBudget *s, uint64_t now)
{
    uint64_t dt = now > s->last ? now - s->last : 0;

    for (int i = 0; i < RATE_COUNT; i++) {
        rate_refill_one(&s->bucket[i], dt, rate_bucket_cap(s, i));
    }
    if (dt) {
        s->last = now;
    }
}

static void root_refill(FemuRateRoot *r, uint64_t now)
{
    uint64_t dt = now > r->pool.last ? now - r->pool.last : 0;

    for (int i = 0; i < RATE_WRITE_BYTES; i++) {
        rate_refill_one(&r->pool.bucket[i], dt, root_bucket_cap(r, i));
    }
    if (dt) {
        r->pool.last = now;
    }
}

static void rate_unlink(FemuBudget *s, FemuRateHead *h)
{
    FemuWaiters *w = &s->wait[h->urgent];

    QTAILQ_REMOVE(&w->pending, h, entry);
    if (!h->write) {
        QTAILQ_REMOVE(&w->reads, h, reader);
    }
    s->defer_read = false;
    h->nsid = 0;
    h->retry_ns = 0;
    rate_refill(s, s->last);
}

static FemuWaiters *rate_active(FemuBudget *s)
{
    return &s->wait[!QTAILQ_EMPTY(&s->wait[1].pending)];
}

/*
 * Publish both candidates in one word. This is only a polling hint.
 * Every grant rechecks the live lists and balances under the lock.
 */
static void rate_publish(FemuBudget *s)
{
    FemuWaiters *w = rate_active(s);
    FemuRateHead *first = QTAILQ_FIRST(&w->pending);
    FemuRateHead *read = QTAILQ_FIRST(&w->reads);
    uint32_t turns = first ? first - s->head : 0;

    if (read && read != first && !s->defer_read) {
        turns |= (uint32_t)(read - s->head) << 16;
    }
    if (turns != qatomic_read(&s->turns)) {
        qatomic_set(&s->turns, turns);
    }
}

/* Admin changes run with the pollers paused. */
static void rate_lock(FemuCtrl *n, FemuBudget *s)
{
    if (n->nr_pollers > 1) {
        qemu_mutex_lock(&s->lock);
    }
}

static void rate_unlock(FemuCtrl *n, FemuBudget *s)
{
    rate_publish(s);
    if (n->nr_pollers > 1) {
        qemu_mutex_unlock(&s->lock);
    }
}

static FemuBudget *root_first(FemuRateRoot *r)
{
    return QTAILQ_FIRST(&r->queue[!QTAILQ_EMPTY(&r->queue[1])]);
}

/* Always take the namespace lock before the root lock, never the reverse. */
static void root_remove(FemuRateRoot *r, FemuBudget *s)
{
    bool urgent = s->head[s->nominee].urgent;

    QTAILQ_REMOVE(&r->queue[urgent], s, ready);
    qatomic_set(&s->nominee, 0);
    root_refill(r, r->pool.last);
    qatomic_set(&r->turn, root_first(r));
}

static void root_withdraw(FemuCtrl *n, FemuBudget *s)
{
    FemuRateRoot *r = n->rate->root;

    if (s->nominee) {
        QEMU_LOCK_GUARD(&r->pool.lock);
        root_remove(r, s);
    }
}

/* Only the SQ owner or a paused admin path can change this entry. */
void femu_rate_withdraw(FemuCtrl *n, uint16_t sqid)
{
    FemuBudget *s;

    if (n->rate && n->rate->first.head[sqid].nsid) {
        s = rate_for(n, n->rate->first.head[sqid].nsid);
        rate_lock(n, s);
        if (s->nominee == sqid) {
            root_withdraw(n, s);
        }
        rate_unlink(s, &s->head[sqid]);
        rate_unlock(n, s);
    }
}

/* Paused namespace detach/delete. Other queues keep their turn and credit. */
void femu_rate_forget_ns(FemuCtrl *n, NvmeNamespace *ns)
{
    if (!n->rate) {
        return;
    }
    for (unsigned i = 1; i <= n->nr_io_queues; i++) {
        if (!ns || n->rate->first.head[i].nsid == ns->id) {
            femu_rate_withdraw(n, i);
        }
    }
}

/* With no further spending, when can all applicable buckets pay? */
static uint64_t rate_delay(FemuBudget *s, const FemuRateHead *h)
{
    uint64_t wait = 0;

    for (int i = 0; i < (h->write ? RATE_COUNT : RATE_WRITE_BYTES); i++) {
        FemuBucket *b = &s->bucket[i];
        uint64_t cost = rate_cost(i, h);

        if (b->rate && b->credit < cost) {
            wait = MAX(wait, DIV_ROUND_UP(cost - b->credit, b->rate));
        }
    }
    return wait;
}

/*
 * The first waiting read may pass a write only if the shared balances
 * will still cover the write at the original deadline. Compare required
 * refill time instead of multiplying an arbitrary time by a rate.
 */
static bool rate_spare_read(FemuBudget *s, FemuRateHead *read,
                            FemuRateHead *write, uint64_t wait)
{
    for (int i = 0; i < RATE_WRITE_BYTES; i++) {
        FemuBucket *b = &s->bucket[i];
        uint64_t cost = rate_cost(i, read);
        uint64_t needed = rate_cost(i, write);

        if (!b->rate) {
            continue;
        }
        if (b->credit < cost + needed &&
            DIV_ROUND_UP(cost + needed - b->credit, b->rate) > wait) {
            return false;
        }
    }
    return true;
}

static void rate_spend(FemuBudget *s, FemuRateHead *h)
{
    for (int i = 0; i < (h->write ? RATE_COUNT : RATE_WRITE_BYTES); i++) {
        if (s->bucket[i].rate) {
            s->bucket[i].credit -= rate_cost(i, h);
        }
    }
}

/*
 * One position per eligible namespace, regardless of its SQ count. A
 * passing reader can yield the same position back to the first writer.
 * Neither level spends credit until both have enough for the command.
 */
static bool root_try(FemuRateRoot *r, FemuBudget *s, FemuRateHead *h,
                     uint64_t now)
{
    uint64_t wait;
    uint16_t sqid = h - s->head;
    QEMU_LOCK_GUARD(&r->pool.lock);

    if (s->nominee != sqid) {
        root_refill(r, now);
        if (!s->nominee) {
            QTAILQ_INSERT_TAIL(&r->queue[h->urgent], s, ready);
            qatomic_set(&r->turn, root_first(r));
        }
        qatomic_set(&s->nominee, sqid);
        root_refill(r, r->pool.last);
    }
    if (root_first(r) != s) {
        return false;
    }
    root_refill(r, now);
    wait = rate_delay(&r->pool, h);
    if (wait) {
        h->retry_ns = r->pool.last + wait;
        return false;
    }
    rate_spend(&r->pool, h);
    root_remove(r, s);
    return true;
}

static bool rate_try(FemuRateRoot *root, FemuBudget *s, FemuRateHead *h,
                     uint64_t now)
{
    FemuWaiters *w = rate_active(s);
    FemuRateHead *first = QTAILQ_FIRST(&w->pending);
    uint64_t wait;

    if (h != first && (!first->write || h != QTAILQ_FIRST(&w->reads))) {
        return false;
    }
    rate_refill(s, now);
    wait = rate_delay(s, h);
    if (wait) {
        /* Other queues can spend credit but cannot bring refill forward. */
        h->retry_ns = s->last + wait;
        return false;
    }
    if (h != first) {
        wait = rate_delay(s, first);
        if (!wait || !rate_spare_read(s, h, first, wait)) {
            /*
             * With unchanged waiters, refill at the write's deadline
             * cannot increase. A list change lets the read try again.
             */
            s->defer_read = true;
            return false;
        }
    }
    if (root && !root_try(root, s, h, now)) {
        return false;
    }
    rate_spend(s, h);
    rate_unlink(s, h);
    return true;
}

static bool rate_has_turn(FemuBudget *s, uint16_t sqid)
{
    uint32_t turns = qatomic_read(&s->turns);

    return sqid == (uint16_t)turns || sqid == turns >> 16;
}

/*
 * An outstanding SQE stays at the head until admission. Skip its DMA read
 * while waiting, but let a mark or a changed LBA format force a new look.
 * Detach, deletion and reset withdraw reservations with pollers paused.
 * EOL admission must still see changes in the media reserve on each pass.
 */
bool femu_rate_waiting(FemuCtrl *n, NvmeSQueue *sq)
{
    FemuBudget *s;
    FemuRateHead *h = &n->rate->first.head[sq->sqid];
    NvmeNamespace *ns;

    if (!h->nsid || n->eol_admit ||
        (sq->nr_aborts && sq->abort_cid[sq->head])) {
        return false;
    }
    ns = nvme_ns(n, h->nsid);
    if (!ns || ns->lbaf.lbads != h->lbads) {
        return false;
    }
    s = rate_for(n, h->nsid);
    return !rate_has_turn(s, sq->sqid) ||
           (qatomic_read(&s->nominee) == sq->sqid &&
            qatomic_read(&n->rate->root->turn) != s) ||
           (h->retry_ns && femu_io_now(n) < h->retry_ns);
}

bool femu_rate_admit(FemuCtrl *n, NvmeSQueue *sq, NvmeCmd *cmd, uint64_t now)
{
    FemuBudget *s;
    FemuRateHead *h = &n->rate->first.head[sq->sqid];
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    bool write = cmd->opcode == NVME_CMD_WRITE;
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    NvmeNamespace *ns = nvme_ns(n, nsid);
    uint64_t slba = le64_to_cpu(rw->slba);
    uint64_t nlb = le16_to_cpu(rw->nlb) + 1;
    uint64_t bytes, size;
    bool granted, reserved;

    if ((!write && cmd->opcode != NVME_CMD_READ) || cmd->fuse || !ns ||
        !(NS_BBSSD(ns) || NS_NOSSD(ns) || NS_CSD(ns) || NS_ZNSSD(ns)) ||
        (!write && !n->rw_mbps_limit && !n->rw_iops_limit && !n->rate->root)) {
        goto skip_rate;
    }
    size = le64_to_cpu(ns->id_ns.nsze);
    bytes = nlb << ns->lbaf.lbads;
    if (slba >= size || nlb > size - slba || bytes > UINT32_MAX ||
        nvme_check_mdts(n, bytes)) {
        goto skip_rate;
    }

    /* The SQ owner alone changes its command or its refill deadline. */
    s = rate_for(n, nsid);
    if (h->nsid && h->nsid != nsid && n->rate_per_ns) {
        /* Never hold two namespace locks at once. */
        femu_rate_withdraw(n, sq->sqid);
    }
    reserved = h->nsid == nsid && h->bytes == bytes && h->write == write;
    if (reserved && n->eol_admit &&
        (now < h->retry_ns || !rate_has_turn(s, sq->sqid))) {
        return false;
    }

    h->lbads = ns->lbaf.lbads;
    rate_lock(n, s);
    if (!reserved) {
        FemuWaiters *w;

        /* Settle idle credit at burst_cap before queueing a large command. */
        rate_refill(s, now);
        if (h->nsid) {
            if (s->nominee == sq->sqid) {
                root_withdraw(n, s);
            }
            rate_unlink(s, h);
        }
        s->defer_read = false;
        h->urgent = NVME_CC_AMS(n->bar.cc) == 1 &&
                    sq->qprio == NVME_Q_PRIO_URGENT;
        if (h->urgent && s->nominee && !s->head[s->nominee].urgent) {
            /* The ordinary SQ loses its turn even if the urgent one waits. */
            root_withdraw(n, s);
        }
        h->nsid = nsid;
        h->bytes = bytes;
        h->write = write;
        w = &s->wait[h->urgent];
        QTAILQ_INSERT_TAIL(&w->pending, h, entry);
        if (!write) {
            QTAILQ_INSERT_TAIL(&w->reads, h, reader);
        }
    }
    granted = rate_try(n->rate->root, s, h, now);
    rate_unlock(n, s);
    return granted;

skip_rate:
    /* Invalid or unthrottled commands skip admission and drop any hold. */
    femu_rate_withdraw(n, sq->sqid);
    return true;
}
