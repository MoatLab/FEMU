/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Persistent Event log page (Base 2.3, 5.2.12.1.14).
 *
 * Events are kept encoded, oldest first, in a buffer sized by PELS less the
 * header; the oldest go when a new one does not fit. A reporting context is a
 * frozen copy of the header and the events, newest first, so that events
 * logged while the host reads it are kept but not reported in it.
 *
 * An optional backing file retains events and power cycles across runs.
 */
#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "qemu/main-loop.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "system/system.h"
#include "nvme.h"

#define PEL_UNIT            (64 * KiB)  /* PELS counts 64 KiB units */
#define PEL_HDR_SIZE        512
#define PEL_EV_HDR_SIZE     24
/* one unit, or 80 (5 MiB, OCP 2.7 STD-LOG-22) with ocp=on */
#define PEL_UNITS(n)        ((n)->ocp ? 80 : 1)
#define PEL_SNAPSHOT_MS     (24 * 60 * 60 * 1000LL)

#define PEL_ACT_READ        0
#define PEL_ACT_ESTABLISH   1
#define PEL_ACT_RELEASE     2
#define PEL_ACT_HEADER      3

/* the event types this log records, which its header reports as supported */
static const uint8_t pel_supported[] = {
    NVME_PEL_SMART_SNAPSHOT,
    NVME_PEL_FW_COMMIT,
    NVME_PEL_TIMESTAMP_CHANGE,
    NVME_PEL_POWER_ON_RESET,
    NVME_PEL_HW_ERROR,
    NVME_PEL_CHANGE_NS,
    NVME_PEL_FORMAT_START,
    NVME_PEL_FORMAT_COMPLETION,
    NVME_PEL_SANITIZE_START,
    NVME_PEL_SANITIZE_COMPLETION,
    NVME_PEL_SET_FEATURE,
    NVME_PEL_TELEMETRY_CREATED,
};

/* NVM Subsystem Hardware Error event codes (Figure 240) */
#define PEL_HWE_CRITICAL_WARNING    0x06
#define PEL_HWE_MEDIA_INTEGRITY     0x0a

/*
 * A media error can come back on every command of a failing workload. Each
 * status is limited to 10 events a second, in bursts of up to 10, which the
 * spec allows for an event that recurs, so a storm of one kind cannot push
 * everything else out of the log.
 */
#define PEL_MEDIA_RATE          10
#define PEL_MEDIA_BURST         10

struct FemuPel {
    /* guards everything below; taken from the pollers as well as the BQL */
    QemuMutex   lock;
    QemuThread  writer;
    QemuCond    changed;
    bool        running;
    uint64_t    requested, completed;
    uint32_t    start;
    int         file_lock_fd;
    bool        closed;        /* exit has ended event collection */
    Notifier    exit_notifier;
    FemuCtrl    *ctrl;
    uint8_t     *events;
    uint32_t    cap;            /* event bytes: PELS units less the header */
    uint32_t    used;
    uint32_t    nev;
    uint16_t    gnum;
    uint8_t     *ctx;           /* header and events, or NULL for no context */
    uint32_t    ctx_len;
    QEMUTimer   *snapshot;
    /* per status code: allowance in thousandths of an event, and when */
    int32_t     media_tokens[256];
    int64_t     media_ms[256];
    /*
     * The critical warning bits last seen, and the event for a bit that
     * comes on, under warn_lock: the FTL thread reports wear bits too, and
     * one lock keeps the bits, the timestamps and the event order together.
     */
    uint8_t     warning;
    QemuMutex   warn_lock;
};

static uint32_t pel_event_len(const uint8_t *e)
{
    return 3 + e[2] + lduw_le_p(e + 22);
}

/* Private file format: little-endian metadata, SHA-256, encoded events. */
#define PEL_FILE_HDR_SIZE 64

static void pel_file_digest(const uint8_t *buf, size_t len, uint8_t *digest)
{
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    gsize size = 32;

    g_checksum_update(sum, buf, 32);
    g_checksum_update(sum, buf + PEL_FILE_HDR_SIZE, len - PEL_FILE_HDR_SIZE);
    g_checksum_get_digest(sum, digest, &size);
    g_checksum_free(sum);
}

static bool pel_file_load(FemuCtrl *n, Error **errp)
{
    FemuPel *pel = n->pel;
    g_autofree uint8_t *buf = g_malloc(PEL_FILE_HDR_SIZE + pel->cap + 1);
    uint8_t digest[32];
    size_t len = 0;
    uint32_t off;
    uint32_t count = 0;
    ssize_t got;
    int fd;

    fd = femu_persist_open_read(n->pel_path);
    if (fd < 0) {
        if (errno == ENOENT) {
            return true;
        }
        error_setg_errno(errp, errno, "Cannot read PEL file '%s'", n->pel_file);
        return false;
    }
    do {
        got = read(fd, buf + len,
                   PEL_FILE_HDR_SIZE + pel->cap + 1 - len);
        if (got > 0) {
            len += got;
        }
    } while ((got > 0 && len <= PEL_FILE_HDR_SIZE + pel->cap) ||
             (got < 0 && errno == EINTR));
    close(fd);
    if (got < 0 || len < PEL_FILE_HDR_SIZE ||
        len > PEL_FILE_HDR_SIZE + pel->cap ||
        memcmp(buf, "FEMUPEL\0", 8) || ldl_le_p(buf + 8) != 1 ||
        ldl_le_p(buf + 12) != len - PEL_FILE_HDR_SIZE) {
        goto invalid;
    }
    pel_file_digest(buf, len, digest);
    if (memcmp(digest, buf + 32, sizeof(digest))) {
        goto invalid;
    }
    for (off = PEL_FILE_HDR_SIZE; off < len; count++) {
        uint32_t size;

        if (len - off < PEL_EV_HDR_SIZE || buf[off + 2] != 21) {
            goto invalid;
        }
        size = pel_event_len(buf + off);
        if (size > len - off) {
            goto invalid;
        }
        off += size;
    }
    if (count != ldl_le_p(buf + 16) || ldq_le_p(buf + 24) == UINT64_MAX) {
        goto invalid;
    }
    pel->used = len - PEL_FILE_HDR_SIZE;
    pel->nev = count;
    pel->gnum = lduw_le_p(buf + 20);
    n->pel_power_cycles = ldq_le_p(buf + 24);
    memcpy(pel->events, buf + PEL_FILE_HDR_SIZE, pel->used);
    return true;

invalid:
    error_setg(errp, "Invalid or incompatible PEL file '%s'", n->pel_file);
    return false;
}

/* Offsets are relative to the oldest record, even for wrapped headers. */
static void pel_read(FemuPel *pel, uint32_t off, void *dst, uint32_t len)
{
    uint32_t pos = (pel->start + off) % pel->cap;
    uint32_t first = MIN(len, pel->cap - pos);

    memcpy(dst, pel->events + pos, first);
    memcpy((uint8_t *)dst + first, pel->events, len - first);
}

static uint32_t pel_length(FemuPel *pel, uint32_t off)
{
    uint8_t hdr[PEL_EV_HDR_SIZE];

    pel_read(pel, off, hdr, sizeof(hdr));
    return pel_event_len(hdr);
}

static void pel_append(FemuPel *pel, const void *src, uint32_t len)
{
    uint32_t pos = (pel->start + pel->used) % pel->cap;
    uint32_t first = MIN(len, pel->cap - pos);

    if (len) {
        memcpy(pel->events + pos, src, first);
        memcpy(pel->events, (const uint8_t *)src + first, len - first);
        pel->used += len;
    }
}

static bool pel_file_save(FemuCtrl *n, Error **errp)
{
    FemuPel *pel = n->pel;
    g_autofree uint8_t *buf = NULL;
    size_t len;

    if (!n->pel_path) {
        return true;
    }
    buf = g_try_malloc(PEL_FILE_HDR_SIZE + pel->cap);
    if (!buf) {
        error_setg(errp, "Cannot allocate PEL snapshot");
        return false;
    }
    memset(buf, 0, PEL_FILE_HDR_SIZE);
    qemu_mutex_lock(&pel->lock);
    len = PEL_FILE_HDR_SIZE + pel->used;
    memcpy(buf, "FEMUPEL\0", 8);
    stl_le_p(buf + 8, 1);
    stl_le_p(buf + 12, pel->used);
    stl_le_p(buf + 16, pel->nev);
    stw_le_p(buf + 20, pel->gnum);
    stq_le_p(buf + 24, n->pel_power_cycles);
    pel_read(pel, 0, buf + PEL_FILE_HDR_SIZE, pel->used);
    qemu_mutex_unlock(&pel->lock);
    pel_file_digest(buf, len, buf + 32);

    if (!femu_persist_write_blob(n->pel_path, buf, len, errp)) {
        error_prepend(errp, "Cannot save PEL file '%s': ", n->pel_path);
        return false;
    }
    return true;
}

/*
 * A generation counter coalesces changes while a single immutable
 * snapshot is in flight. Reset and exit wait for their own generation.
 */
static void pel_dirty(FemuPel *pel)
{
    if (pel->running && !pel->closed) {
        pel->requested++;
        qemu_cond_broadcast(&pel->changed);
    }
}

static void *pel_writer(void *opaque)
{
    FemuPel *pel = opaque;

    qemu_mutex_lock(&pel->lock);
    for (;;) {
        uint64_t generation;
        Error *err = NULL;

        while (!pel->closed && pel->requested == pel->completed) {
            qemu_cond_wait(&pel->changed, &pel->lock);
        }
        if (pel->closed && pel->requested == pel->completed) {
            break;
        }
        generation = pel->requested;
        qemu_mutex_unlock(&pel->lock);
        if (!pel_file_save(pel->ctrl, &err)) {
            error_report_err(err);
        }
        qemu_mutex_lock(&pel->lock);
        pel->completed = generation;
        qemu_cond_broadcast(&pel->changed);
    }
    qemu_mutex_unlock(&pel->lock);
    return NULL;
}

static void pel_stop(FemuPel *pel)
{
    qemu_mutex_lock(&pel->lock);
    if (!pel->running) {
        qemu_mutex_unlock(&pel->lock);
        return;
    }
    pel_dirty(pel);
    pel->closed = true;
    qemu_mutex_unlock(&pel->lock);
    qemu_thread_join(&pel->writer);
    qemu_mutex_lock(&pel->lock);
    pel->running = false;
    qemu_mutex_unlock(&pel->lock);
}

static void pel_file_exit(Notifier *notifier, void *data)
{
    pel_stop(container_of(notifier, FemuPel, exit_notifier));
}

/* Figure 414: the value alone, its top two bytes reserved */
static uint64_t pel_ts414(FemuCtrl *n)
{
    return nvme_timestamp(n) & ((1ULL << 48) - 1);
}

void femu_pel_log(FemuCtrl *n, uint8_t et, uint8_t etr, const void *data,
                  uint16_t len)
{
    FemuPel *pel = n->pel;
    uint32_t size = PEL_EV_HDR_SIZE + len;
    uint8_t e[PEL_EV_HDR_SIZE];

    if (!pel || size > pel->cap) {
        return;
    }

    qemu_mutex_lock(&pel->lock);
    if (pel->closed) {
        qemu_mutex_unlock(&pel->lock);
        return;
    }
    while (pel->used + size > pel->cap) {
        uint32_t first = pel_length(pel, 0);

        pel->start = (pel->start + first) % pel->cap;
        pel->used -= first;
        pel->nev--;
    }
    memset(e, 0, PEL_EV_HDR_SIZE);
    e[0] = et;
    e[1] = etr;
    e[2] = PEL_EV_HDR_SIZE - 3;                 /* EHL */
    e[3] = 0x3;                                 /* PIT 11b: no port */
    stw_le_p(e + 4, n->cntlid);
    stq_le_p(e + 6, pel_ts414(n));
    stw_le_p(e + 22, len);                      /* EL, no vendor data */
    pel_append(pel, e, sizeof(e));
    pel_append(pel, data, len);
    pel->nev++;
    pel_dirty(pel);
    qemu_mutex_unlock(&pel->lock);
}

/* Base Figure 250; unchanged successful settings are logged as permitted. */
void femu_pel_set_feature(FemuCtrl *n, const NvmeCmd *cmd,
                          const void *buffer, uint16_t len)
{
    g_autofree uint8_t *ev = NULL;

    /*
     * Figure 249 excludes P/NR entries for an I/O controller; LBA Range Type
     * is NR in the NVM Command Set (Figure 16), and its 4 KiB buffer would
     * push out a log's worth of events in a few commands.
     */
    switch (NVME_GETSETFEAT_FID(le32_to_cpu(cmd->cdw10))) {
    case NVME_ARBITRATION:
    case NVME_TEMPERATURE_THRESHOLD:
    case NVME_ERROR_RECOVERY:
    case NVME_VOLATILE_WRITE_CACHE:
    case NVME_NUMBER_OF_QUEUES:
    case NVME_INTERRUPT_COALESCING:
    case NVME_INTERRUPT_VECTOR_CONF:
    case NVME_WRITE_ATOMICITY:
    case NVME_HOST_BEHAVIOR_SUPPORT:
    case NVME_COMMAND_SET_PROFILE:
    case NVME_FDP_MODE:
    case NVME_FDP_EVENTS:
    case NVME_KV_FEAT_CONFIG:
        break;
    default:
        return;
    }

    ev = g_malloc(28 + len);
    stl_le_p(ev, 6 | ((uint32_t)len << 16));
    memcpy(ev + 4, &cmd->cdw10, 24);
    if (len) {
        memcpy(ev + 28, buffer, len);
    }
    femu_pel_log(n, NVME_PEL_SET_FEATURE, 1, ev, 28 + len);
}

/* Figure 237 with one Figure 238 descriptor: FEMU has one controller */
static void pel_log_power_on_reset(FemuCtrl *n)
{
    uint8_t ev[8 + 36] = { 0 };
    uint8_t *d = ev + 8;

    memcpy(ev, n->id_ctrl.fr, 8);
    stw_le_p(d, n->cntlid);
    stl_le_p(d + 16, MIN(n->pel_power_cycles, UINT32_MAX));
    stq_le_p(d + 20, nvme_power_on_ms(n));
    stq_le_p(d + 28, pel_ts414(n));
    femu_pel_log(n, NVME_PEL_POWER_ON_RESET, 1, ev, sizeof(ev));
}

/* an NVM Subsystem Hardware Error event (Figure 239), revision 2 */
static void pel_log_hw_error(FemuCtrl *n, uint16_t code, const void *info,
                             uint16_t len)
{
    uint8_t ev[4 + sizeof(NvmeCqe)] = { 0 };

    stw_le_p(ev, code);
    memcpy(ev + 4, info, len);
    femu_pel_log(n, NVME_PEL_HW_ERROR, 2, ev, 4 + len);
}

/* Figures 239-241: code 08h and the 17-byte power-loss information field. */
void femu_pel_power_loss(FemuCtrl *n)
{
    uint8_t ev[21] = { 0 };

    stw_le_p(ev, 0x08);
    stq_le_p(ev + 4, n->unsafe_shutdowns[0]);
    stq_le_p(ev + 12, n->unsafe_shutdowns[1]);
    /* No out-of-band management operation caused this cut. */
    femu_pel_log(n, NVME_PEL_HW_ERROR, 2, ev, sizeof(ev));
}

/* the warnings the FTL thread reports itself when the wear model is on */
#define PEL_WEAR_BITS   (NVME_SMART_SPARE | NVME_SMART_RELIABILITY | \
                         NVME_SMART_MEDIA_READ_ONLY)

/*
 * A Critical Warning bit that has just come on is an event (code 06h), with
 * the whole warning byte as it now stands. Bits that go off are only noted,
 * so the same bit coming back on is a new event. Only the bits in @mask take
 * the value in @bits; the others keep the value the event log last saw. The
 * FTL thread calls this too; femu_pel_log() takes pel->lock inside.
 */
static void pel_warning_update(FemuCtrl *n, uint8_t mask, uint8_t bits)
{
    FemuPel *pel = n->pel;
    uint8_t old, new;

    if (!pel) {
        return;
    }
    qemu_mutex_lock(&pel->warn_lock);
    old = pel->warning;
    new = (old & ~mask) | (bits & mask);
    pel->warning = new;
    if (new & ~old) {
        pel_log_hw_error(n, PEL_HWE_CRITICAL_WARNING, &new, 1);
    }
    qemu_mutex_unlock(&pel->warn_lock);
}

/*
 * The FTL thread reports the wear bits itself (femu_pel_wear_warning())
 * with the wear model or rain_read_only on: both can end the life.
 */
static bool pel_ftl_owns_wear(FemuCtrl *n)
{
    return n->blk_pe_limit || n->bb_params.rain_read_only;
}

/*
 * The whole byte, from a SMART collection. When the FTL thread owns the
 * wear bits, a collection that read them a moment earlier cannot turn one
 * off and report it twice.
 */
void femu_pel_warning(FemuCtrl *n, uint8_t warning)
{
    pel_warning_update(n, pel_ftl_owns_wear(n) ? ~PEL_WEAR_BITS : 0xff,
                       warning);
}

/*
 * The temperature bit alone, from the thermal model: the other bits keep
 * the value the event log last saw, so no SMART collection runs for it.
 */
void femu_pel_temp_warning(FemuCtrl *n, bool on)
{
    pel_warning_update(n, NVME_SMART_TEMPERATURE,
                       on ? NVME_SMART_TEMPERATURE : 0);
}

/*
 * The spare, reliability and read-only bits from the FTL thread, when the
 * wear changes them: the event carries the warning byte at that moment.
 */
void femu_pel_wear_warning(FemuCtrl *n, uint8_t bits)
{
    pel_warning_update(n, PEL_WEAR_BITS, bits);
}

/* the bits a failed power-loss protection sets, when it fails */
void femu_pel_plp_warning(FemuCtrl *n, uint8_t bits)
{
    pel_warning_update(n, bits, bits);
}

/*
 * A completion with a Media and Data Integrity status other than Access
 * Denied or Deallocated or Unwritten Logical Block (code 0Ah), carrying the
 * completion entry. Called from wherever completions are written, pollers
 * included.
 */
void femu_pel_media_error(FemuCtrl *n, const NvmeCqe *cqe)
{
    FemuPel *pel = n->pel;
    uint8_t sc = (le16_to_cpu(cqe->status) >> 1) & 0xff;
    int64_t now, refill;
    bool log;

    if (!pel) {
        return;
    }
    /*
     * Read the clock under the lock: pollers on other queues post the same
     * status, and a time taken before waiting here could be older than the
     * one already applied, which would take tokens away.
     */
    qemu_mutex_lock(&pel->lock);
    now = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
    refill = MAX(0, now - pel->media_ms[sc]) * PEL_MEDIA_RATE;
    pel->media_tokens[sc] = MIN(PEL_MEDIA_BURST * 1000LL,
                                pel->media_tokens[sc] + refill);
    pel->media_ms[sc] = now;
    log = pel->media_tokens[sc] >= 1000;
    if (log) {
        pel->media_tokens[sc] -= 1000;
    }
    qemu_mutex_unlock(&pel->lock);

    if (log) {
        pel_log_hw_error(n, PEL_HWE_MEDIA_INTEGRITY, cqe, sizeof(*cqe));
    }
}

/* @all: the whole byte, at power on, before any I/O can change a bit */
static void pel_log_smart(FemuCtrl *n, bool all)
{
    NvmeSmartLog smart;

    nvme_smart_fill(n, &smart);
    femu_pel_log(n, NVME_PEL_SMART_SNAPSHOT, 1, &smart, sizeof(smart));
    if (all) {
        pel_warning_update(n, 0xff, smart.critical_warning);
    } else {
        femu_pel_warning(n, smart.critical_warning);
    }
}

/*
 * At least one snapshot every 24 power-on hours (5.2.12.1.14.2.1). The I/O
 * path updates the counters it reads, so it stops for the snapshot.
 */
static void pel_snapshot_timer(void *opaque)
{
    FemuCtrl *n = opaque;
    bool resume = nvme_pause_pollers(n);

    pel_log_smart(n, false);
    nvme_resume_pollers(n, resume);
    timer_mod(n->pel->snapshot,
              qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + PEL_SNAPSHOT_MS);
}

bool femu_pel_init(FemuCtrl *n, Error **errp)
{
    FemuPel *pel;
    g_autofree char *res = NULL;
    int lock_fd = -1;

    if (n->pel_file) {
        struct stat st;

        if (g_str_has_suffix(n->pel_file, ".lock")) {
            error_setg(errp, "pel_file '%s' ends in .lock, which names a lock "
                       "file", n->pel_file);
            return false;
        }
        res = femu_persist_resolve(n->pel_file, "pel_file", errp);
        if (!res) {
            return false;
        }
        if (femu_save_path_busy(res)) {
            error_setg(errp, "pel_file '%s' is the file of a background "
                       "femu-save-data", n->pel_file);
            return false;
        }
        /* a save by rename would replace the trace of a device made earlier */
        if (femu_path_in_use(n, res, true) ||
            (stat(res, &st) == 0 && S_ISREG(st.st_mode) &&
             femu_inode_in_use(n, &st, true))) {
            error_setg(errp, "pel_file: '%s' is an io_trace or events_log "
                       "of a device", res);
            return false;
        }
        lock_fd = femu_persist_lock_output(res, "pel_file", errp);
        if (lock_fd < 0) {
            return false;
        }
    }
    pel = g_new0(FemuPel, 1);
    pel->file_lock_fd = lock_fd;
    n->pel_path = g_steal_pointer(&res);

    pel->cap = PEL_UNITS(n) * PEL_UNIT - PEL_HDR_SIZE;
    pel->events = g_malloc0(pel->cap);
    qemu_cond_init(&pel->changed);
    qemu_mutex_init(&pel->lock);
    qemu_mutex_init(&pel->warn_lock);
    for (int i = 0; i < ARRAY_SIZE(pel->media_tokens); i++) {
        pel->media_tokens[i] = PEL_MEDIA_BURST * 1000;
    }
    n->pel = pel;
    n->pel_power_cycles = 1;
    if (n->pel_file) {
        n->pel_power_cycles = 0;
        if (!pel_file_load(n, errp)) {
            femu_pel_exit(n);
            return false;
        }
        n->pel_power_cycles++;
    }
    pel->snapshot = timer_new_ms(QEMU_CLOCK_REALTIME, pel_snapshot_timer, n);
    timer_mod(pel->snapshot, n->power_on_ms + PEL_SNAPSHOT_MS);

    pel_log_power_on_reset(n);
    pel_log_smart(n, true);
    if (!pel_file_save(n, errp)) {
        femu_pel_exit(n);
        return false;
    }
    if (n->pel_file) {
        pel->ctrl = n;
        pel->running = true;
        qemu_thread_create(&pel->writer, "femu-pel", pel_writer, pel,
                           QEMU_THREAD_JOINABLE);
        pel->exit_notifier.notify = pel_file_exit;
        qemu_add_exit_notifier(&pel->exit_notifier);
    }
    return true;
}

void femu_pel_exit(FemuCtrl *n)
{
    FemuPel *pel = n->pel;

    if (!pel) {
        return;
    }
    if (pel->ctrl) {
        pel_stop(pel);
        qemu_remove_exit_notifier(&pel->exit_notifier);
    }
    if (pel->snapshot) {
        timer_free(pel->snapshot);
    }
    if (pel->file_lock_fd >= 0) {
        close(pel->file_lock_fd);
    }
    g_clear_pointer(&n->pel_path, g_free);
    n->pel = NULL;
    qemu_cond_destroy(&pel->changed);
    qemu_mutex_destroy(&pel->lock);
    qemu_mutex_destroy(&pel->warn_lock);
    g_free(pel->ctx);
    g_free(pel->events);
    g_free(pel);
}

/*
 * A Controller Level Reset drops the reporting context, then is itself an
 * event, followed by the snapshot the spec asks for at power on or reset.
 */
void femu_pel_reset(FemuCtrl *n)
{
    FemuPel *pel = n->pel;

    if (!pel) {
        return;
    }
    qemu_mutex_lock(&pel->lock);
    g_clear_pointer(&pel->ctx, g_free);
    pel->ctx_len = 0;
    qemu_mutex_unlock(&pel->lock);

    pel_log_power_on_reset(n);
    pel_log_smart(n, false);
    qemu_mutex_lock(&pel->lock);
    uint64_t generation = pel->requested;

    while (pel->running && pel->completed < generation) {
        qemu_cond_wait(&pel->changed, &pel->lock);
    }
    qemu_mutex_unlock(&pel->lock);
}

/* build the context: Figure 230's header, then the events newest first */
static void pel_establish(FemuCtrl *n)
{
    FemuPel *pel = n->pel;
    NvmeIdCtrl *id = &n->id_ctrl;
    g_autofree uint32_t *offs = g_new(uint32_t, pel->nev + 1);
    uint8_t *h, *p;
    uint32_t o, i;

    pel->ctx_len = PEL_HDR_SIZE + pel->used;
    pel->ctx = g_malloc0(pel->ctx_len);
    h = pel->ctx;

    h[0] = NVME_LOG_PERSISTENT_EVENT;
    stl_le_p(h + 4, pel->nev);
    stq_le_p(h + 8, pel->ctx_len);
    h[16] = 3;                                  /* LREV */
    stw_le_p(h + 18, PEL_HDR_SIZE - 20);        /* LHL */
    stq_le_p(h + 20, nvme_timestamp(n));        /* Figure 415 */
    stq_le_p(h + 44, n->pel_power_cycles);       /* PWRCC */
    memcpy(h + 52, &id->vid, 2);
    memcpy(h + 54, &id->ssvid, 2);
    /*
     * Byte loops avoid a GCC 15 -Warray-bounds false positive on memcpy
     * with the UBSan nonnull checks.
     */
    for (i = 0; i < sizeof(id->sn); i++) {
        h[56 + i] = id->sn[i];
    }
    for (i = 0; i < sizeof(id->mn); i++) {
        h[76 + i] = id->mn[i];
    }
    for (i = 0; i < sizeof(id->subnqn); i++) {
        h[116 + i] = id->subnqn[i];
    }
    pel->gnum++;                                /* wraps FFFFh to 0 */
    pel_dirty(pel);
    stw_le_p(h + 372, pel->gnum);
    for (i = 0; i < ARRAY_SIZE(pel_supported); i++) {
        if (pel_supported[i] == NVME_PEL_CHANGE_NS &&
            !nvme_ns_mgmt_cmds(n)) {
            continue;
        }
        /* Firmware Commit only where the command exists (fw_slots > 1) */
        if (pel_supported[i] == NVME_PEL_FW_COMMIT && n->fw_slots <= 1) {
            continue;
        }
        h[480 + pel_supported[i] / 8] |= 1 << (pel_supported[i] % 8);
    }

    for (o = 0, i = 0; o < pel->used; o += pel_length(pel, o)) {
        offs[i++] = o;
    }
    p = h + PEL_HDR_SIZE;
    while (i--) {
        uint32_t len = pel_length(pel, offs[i]);

        pel_read(pel, offs[i], p, len);
        p += len;
    }
}

/* write a header field into the part of the page this read returns */
static void pel_overlay(uint8_t *out, uint64_t off, uint32_t out_len,
                        uint32_t field, const uint8_t *val, uint32_t len)
{
    uint32_t i;

    for (i = 0; i < len; i++) {
        if (field + i >= off && field + i < off + out_len) {
            out[field + i - off] = val[i];
        }
    }
}

/*
 * Get Log Page 0Dh. The action is bits 9:8 of CDW10 (Figure 229). Release
 * and header-only ignore the length and offset, which the caller has not
 * checked for them.
 */
uint16_t femu_pel_get_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                          uint64_t off)
{
    FemuPel *pel = n->pel;
    uint8_t act = (le32_to_cpu(cmd->cdw10) >> 8) & 0x3;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    g_autofree uint8_t *out = NULL;
    uint8_t poh[16] = { 0 };
    uint8_t rci[4] = { 0 };
    uint32_t out_len;
    bool existed;

    if (!pel) {
        return NVME_INVALID_LOG_ID | NVME_DNR;
    }

    qemu_mutex_lock(&pel->lock);
    existed = pel->ctx;
    switch (act) {
    case PEL_ACT_RELEASE:
        g_clear_pointer(&pel->ctx, g_free);
        pel->ctx_len = 0;
        qemu_mutex_unlock(&pel->lock);
        return NVME_SUCCESS;
    case PEL_ACT_READ:
        if (!existed) {
            qemu_mutex_unlock(&pel->lock);
            return NVME_CMD_SEQ_ERROR;
        }
        break;
    case PEL_ACT_ESTABLISH:
        if (existed) {
            qemu_mutex_unlock(&pel->lock);
            return NVME_CMD_SEQ_ERROR;
        }
        pel_establish(n);
        break;
    case PEL_ACT_HEADER:
        if (!existed) {
            pel_establish(n);
        }
        off = 0;
        len = PEL_HDR_SIZE;
        break;
    }
    if (off >= pel->ctx_len) {
        qemu_mutex_unlock(&pel->lock);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    out_len = MIN(len, pel->ctx_len - off);
    out = g_memdup2(pel->ctx + off, out_len);
    qemu_mutex_unlock(&pel->lock);

    /*
     * Two header fields describe the request rather than the snapshot:
     * Power on Hours at retrieval, and Reporting Context Information, which
     * says whether a context existed before this command. One that existed
     * was made through the host's port, port 0 here.
     */
    stq_le_p(poh, nvme_power_on_ms(n) / 3600000);
    pel_overlay(out, off, out_len, 28, poh, sizeof(poh));
    if (existed) {
        stl_le_p(rci, 1 << 18 | 1 << 16);
    }
    pel_overlay(out, off, out_len, 374, rci, sizeof(rci));

    return dma_read_prp_fill(n, out, out_len, len, prp1, prp2);
}
