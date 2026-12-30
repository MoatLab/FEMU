/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The data path side of x-opal (TCG SIIS 1.20, 6.7): lock checks of the
 * I/O commands, the MBR shadow, the erase that a new key or a new owner
 * causes, and the Format, Sanitize and reset rules. The engine
 * (femu-opal.c) owns the state; the pollers read only a copy of its lock
 * view, which changes only while they are stopped.
 *
 *   admin (BQL)                                  pollers
 *   Security Send --> freeze + drain             (stopped)
 *     engine --> erase --> view copy
 *   resume, thaw                                 read n->opal_view
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "system/reset.h"
#include "crypto/random.h"
#include "nvme-opal.h"
#include "bbssd/ftl-qemu.h"

#define FEMU_OPAL_DRAIN_US  (10 * G_USEC_PER_SEC)

/* x-opal allows one namespace only (femu_opal_config_check) */
static NvmeNamespace *opal_ns(FemuCtrl *n)
{
    return nvme_ns_allocated(n, 1);
}

/*
 * The engine erases [slba, slba + nlb) of the current format when a range
 * gets a new key or a new owner (Opal 2.30, 4.3.6.6). The data, the
 * written state and the lost, uncorrectable and LSI marks go. A NAND page
 * the extent covers in part keeps its mapping for the neighbour LBAs.
 */
static void opal_dealloc_step(void *opaque, uint64_t slba, uint32_t nlb)
{
    FemuCtrl *n = opaque;

    nvme_deallocate_range(n, opal_ns(n), slba, nlb);
}

static void opal_erase(void *opaque, uint64_t slba, uint64_t nlb)
{
    FemuCtrl *n = opaque;
    NvmeNamespace *ns = opal_ns(n);

    if (!ns) {
        return;
    }
    femu_opal_steps(slba, nlb, opal_dealloc_step, n);
    femu_lsi_clear(ns, slba, nlb);
    if (NS_BBSSD(ns)) {
        bbssd_deallocate_lbas(ns, slba, nlb);
    }
}

/* the namespace of KPIO row @row: NSID row + 1 (KPIO 4.3.5.2) */
static NvmeNamespace *kpio_ns(FemuCtrl *n, int row)
{
    return row >= 0 ? nvme_ns_allocated(n, row + 1) : NULL;
}

typedef struct KpioZero {
    FemuCtrl *n;
    NvmeNamespace *ns;
} KpioZero;

/*
 * Key Per I/O data removal (KPIO SSC 4.3.5.2.5): the whole namespace reads
 * as deallocated, key id 0. The engine calls it inside a quiet send.
 */
static void kpio_zero_step(void *opaque, uint64_t slba, uint32_t nlb)
{
    KpioZero *z = opaque;

    nvme_zero_range(z->n, z->ns, slba, nlb, FEMU_ZERO_CLEAR_LSI);
}

static void kpio_remove(void *opaque, int row)
{
    FemuCtrl *n = opaque;
    KpioZero z = { .n = n, .ns = kpio_ns(n, row) };

    if (z.ns) {
        femu_opal_steps(0, le64_to_cpu(z.ns->id_ns.nsze), kpio_zero_step,
                        &z);
    }
}

/*
 * A publish runs only while no poller can read the views: every
 * controller of a subsystem with shared namespaces, else @n alone. The
 * freeze handshake is the proof; this is a check of it.
 */
static void femu_opal_assert_stopped(FemuCtrl *n)
{
    if (!nvme_ns_shared(n)) {
        assert(!n->dataplane_started);
        return;
    }
    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *c = nvme_subsys_ctrl(n->subsys, i);

        assert(!c || !c->dataplane_started);
    }
}

/*
 * The geometry of namespace 1, then new views for the pollers. Quiet only:
 * the pollers are stopped, so they never see a row half written.
 */
void femu_opal_publish(FemuCtrl *n)
{
    NvmeNamespace *ns = opal_ns(n);

    femu_opal_assert_stopped(n);

    if (ns) {
        n->opal_tper->cfg.lba_size = NVME_ID_NS_LBADS_BYTES(ns);
        n->opal_tper->cfg.nlbas = le64_to_cpu(ns->id_ns.nsze);
    }
    femu_opal_view(n->opal_tper, n->opal_view);
    for (int r = 0; n->kpio_view && r < n->opal_tper->cfg.kpio_rows; r++) {
        femu_kpio_view(n->opal_tper, r, &n->kpio_view[r]);
    }
}

/* the published KPIO view of @ns, or NULL without kpio */
const FemuKpioView *femu_kpio_ns_view(FemuCtrl *n, NvmeNamespace *ns)
{
    if (!n->kpio_view || !ns || ns->id < 1 ||
        ns->id > n->opal_tper->cfg.kpio_rows) {
        return NULL;
    }
    return &n->kpio_view[ns->id - 1];
}

/* KPIO SSC 5.8: no Format with SES 2h on a Managed target namespace */
bool femu_kpio_format_ok(FemuCtrl *n, uint32_t nsid)
{
    for (int r = 0; n->kpio_view && r < n->opal_tper->cfg.kpio_rows; r++) {
        if ((nsid == NVME_NSID_BROADCAST || nsid == r + 1) &&
            n->kpio_view[r].enabled) {
            return false;
        }
    }
    return true;
}

/*
 * A machine reset is a PCIe warm reset: a TCG Hardware Reset (SIIS Table
 * 20). The device reset callback also serves an FLR and a bridge hot
 * reset, which are no TCG reset, so this hook runs on a machine reset
 * only.
 */
static void opal_machine_reset(void *opaque)
{
    FemuCtrl *n = opaque;
    bool resume = nvme_pause_pollers(n);

    femu_opal_hw_reset(n->opal_tper);
    femu_opal_publish(n);
    nvme_resume_pollers(n, resume);
}

static bool opal_rand(void *opaque, uint8_t *buf, size_t len)
{
    return !qcrypto_random_bytes(buf, len, NULL);
}

/* the engine at realize, before the dataplane runs */
void femu_opal_start(FemuCtrl *n, FemuOpalCfg *cfg)
{
    cfg->erase = opal_erase;
    cfg->rand = opal_rand;
    cfg->opaque = n;
    if (cfg->kpio) {
        cfg->kpio_remove = kpio_remove;
        n->kpio_view = g_new0(FemuKpioView, cfg->kpio_rows);
    }
    n->opal_tper = g_new(FemuOpal, 1);
    n->opal_view = g_new0(FemuOpalView, 1);
    femu_opal_init(n->opal_tper, cfg);
    femu_opal_publish(n);
    qemu_register_reset(opal_machine_reset, n);
}

/*
 * A TCG power cycle for the qtest: QMP system_reset is a hardware reset
 * (opal_machine_reset). False when the I/O did not drain.
 */
bool femu_opal_test_power_cycle(FemuCtrl *n)
{
    bool resume;

    if (!n->opal_tper || !femu_opal_quiet(n, &resume)) {
        return false;
    }
    femu_opal_power_cycle(n->opal_tper);
    femu_opal_publish(n);
    femu_opal_loud(n, resume);
    return true;
}

/*
 * Shared namespaces: the storage object of the subsystem takes the engine
 * that the first controller started, with the callbacks and the reset
 * handler. The engine then lives as long as the shared namespaces, and
 * the controller borrows it.
 */
void femu_opal_adopt(FemuCtrl *storage, FemuCtrl *n)
{
    qemu_unregister_reset(opal_machine_reset, n);
    storage->opal_tper = n->opal_tper;
    storage->opal_view = n->opal_view;
    storage->kpio_view = n->kpio_view;
    storage->opal_tper->cfg.opaque = storage;
    qemu_register_reset(opal_machine_reset, storage);
    n->opal_borrowed = true;
}

/* a later controller of shared namespaces uses the engine of the storage */
void femu_opal_borrow(FemuCtrl *n)
{
    FemuCtrl *storage = n->subsys->storage;

    n->opal_tper = storage->opal_tper;
    n->opal_view = storage->opal_view;
    n->kpio_view = storage->kpio_view;
    n->opal_borrowed = true;
}

void femu_opal_stop(FemuCtrl *n)
{
    if (n->opal_borrowed) {
        n->opal_tper = NULL;
        n->opal_view = NULL;
        n->kpio_view = NULL;
        n->opal_borrowed = false;
        return;
    }
    if (n->opal_tper) {
        qemu_unregister_reset(opal_machine_reset, n);
    }
    g_clear_pointer(&n->opal_tper, femu_opal_free);
    g_clear_pointer(&n->opal_view, g_free);
    g_clear_pointer(&n->kpio_view, g_free);
}

/*
 * Stop new I/O and wait for the I/O already taken. Returns false when it
 * did not drain in time; then nothing is stopped.
 */
bool femu_opal_quiet(FemuCtrl *n, bool *resume)
{
    bool held = qatomic_read(&n->test_ftl_hold) == 2;
    Error *err = NULL;

    if (!nvme_freeze_drain(n, g_get_monotonic_time() + FEMU_OPAL_DRAIN_US,
                           resume, &err)) {
        error_free(err);
        return false;
    }
    if (held) {
        femu_ftl_hold_put(n, 2);
    }
    return true;
}

void femu_opal_loud(FemuCtrl *n, bool resume)
{
    nvme_resume_pollers(n, resume);
    nvme_thaw(n);
}

/*
 * Security Send (SECP 01h, 02h and 03h). Every Send can change locks, keys
 * or MBR bytes, and a STACK_RESET can roll back a transaction, so the
 * engine runs only while no I/O is in flight. @nsid is the namespace the
 * command names, for the Key Per I/O Clear MEK requests.
 */
FemuOpalIf femu_opal_quiet_send(FemuCtrl *n, uint8_t secp, uint16_t spsp,
                                uint32_t nsid, const uint8_t *buf,
                                uint32_t len, bool *timeout)
{
    FemuOpalIf r;
    bool resume;

    *timeout = !femu_opal_quiet(n, &resume);
    if (*timeout) {
        return FEMU_OPAL_IF_GOOD;
    }
    femu_opal_publish(n);
    r = femu_opal_send_ns(n->opal_tper, secp, spsp, nsid, buf, len);
    femu_opal_publish(n);
    femu_opal_loud(n, resume);
    return r;
}

/*
 * The lock check of Read, Write, Write Zeroes, Write Uncorrectable, Compare
 * and Verify, which give SLBA and NLB at the same place. Returns true when
 * the command ends here with *status: refused, or served from the MBR
 * shadow or as zeros. A range past the namespace or past MDTS goes on, so
 * that its handler reports it.
 */
bool femu_opal_io(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                  NvmeRequest *req, uint16_t *status)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb = le16_to_cpu(rw->nlb) + 1;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint64_t size = (uint64_t)nlb << NVME_ID_NS_LBADS(ns);
    g_autofree uint8_t *buf = NULL;
    g_autofree uint8_t *host = NULL;
    FemuOpalAccess a;
    FemuOpalOp op;

    switch (cmd->opcode) {
    case NVME_CMD_READ:
        op = FEMU_OPAL_OP_READ;
        break;
    case NVME_CMD_COMPARE:
    case NVME_CMD_VERIFY:
        op = FEMU_OPAL_OP_VERIFY;
        break;
    case NVME_CMD_WRITE:
    case NVME_CMD_WRITE_ZEROES:
    case NVME_CMD_WRITE_UNCOR:
        op = FEMU_OPAL_OP_WRITE;
        break;
    default:
        return false;
    }
    if (cmd->opcode != NVME_CMD_READ && cmd->opcode != NVME_CMD_WRITE &&
        !nvme_ns_io_effects(n, ns, cmd->opcode)) {
        return false;
    }
    if (slba > nsze || nlb > nsze - slba) {
        return false;
    }
    /* a structural error comes before the lock result */
    if ((cmd->opcode == NVME_CMD_READ || cmd->opcode == NVME_CMD_WRITE ||
         cmd->opcode == NVME_CMD_COMPARE) &&
        (nvme_check_mdts(n, size) || size > UINT32_MAX)) {
        return false;
    }
    a = femu_opal_access(n->opal_view, op, slba, nlb);
    if (a == FEMU_OPAL_MEDIA) {
        return false;
    }
    if (a == FEMU_OPAL_DENY) {
        *status = NVME_ACCESS_DENIED | NVME_DNR;
        return true;
    }
    /* no media: the FTL charges one page read (femu_opal_synth_lat) */
    req->is_write = 0;
    req->slba = slba;
    req->nlb = nlb;
    req->opal_synth = true;
    *status = NVME_SUCCESS;
    if (cmd->opcode == NVME_CMD_VERIFY) {
        return true;
    }
    buf = g_try_malloc0(size);
    if (!buf) {
        *status = NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        return true;
    }
    if (a == FEMU_OPAL_SHADOW) {
        femu_opal_mbr_read(n->opal_tper, slba * NVME_ID_NS_LBADS_BYTES(ns),
                           buf, size);
    }
    if (cmd->opcode == NVME_CMD_READ) {
        *status = dma_read_cmd(n, cmd, buf, size);
        return true;
    }
    host = g_try_malloc(size);
    if (!host) {
        *status = NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        return true;
    }
    *status = dma_write_cmd(n, cmd, host, size);
    if (!*status && memcmp(host, buf, size)) {
        *status = NVME_CMP_FAILURE | NVME_DNR;
    }
    return true;
}

/*
 * Key Per I/O data. Each block keeps the key id it was written with. A
 * read with that key returns the bytes; a read with another valid key
 * returns a stream that the stored bytes and both key ids seed, so it is
 * stable and unlike the plain data. Key id 0 reads as zeros.
 */
static uint64_t kpio_mix(uint64_t *s)
{
    uint64_t z = (*s += 0x9e3779b97f4a7c15ull);

    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

static void kpio_transform(uint8_t *buf, const uint64_t *kids, uint32_t nlb,
                           uint32_t lbsz, uint64_t slba, uint64_t kid)
{
    for (uint32_t i = 0; i < nlb; i++) {
        uint8_t *b = buf + (uint64_t)i * lbsz;
        uint64_t s;

        if (!kids[i]) {
            memset(b, 0, lbsz);
            continue;
        }
        if (kids[i] == kid) {
            continue;
        }
        s = (slba + i) ^ kids[i] ^ rol64(kid, 17);
        for (uint32_t j = 0; j + 8 <= lbsz; j += 8) {
            s ^= ldq_le_p(b + j);
            s = kpio_mix(&s);
        }
        for (uint32_t j = 0; j + 8 <= lbsz; j += 8) {
            stq_le_p(b + j, kpio_mix(&s));
        }
    }
}

/* the backend bytes of [slba, slba + nlb); the caller holds the range */
static uint8_t *kpio_media(FemuCtrl *n, NvmeNamespace *ns, uint64_t slba,
                           uint64_t *off, uint64_t *len, uint32_t nlb)
{
    *off = ns->backend_offset + (slba << NVME_ID_NS_LBADS(ns));
    *len = (uint64_t)nlb << NVME_ID_NS_LBADS(ns);
    return (uint8_t *)n->mbe->logical_space + *off;
}

/* Read and Compare: bytes and key ids as one snapshot, then transformed */
static uint16_t kpio_read(FemuCtrl *n, NvmeNamespace *ns, uint64_t slba,
                          uint32_t nlb, uint64_t kid, uint8_t *buf)
{
    g_autofree uint64_t *kids = g_try_new(uint64_t, nlb);
    uint64_t off;
    uint64_t len;
    uint64_t bad;
    uint16_t status = NVME_SUCCESS;
    uint8_t *media = kpio_media(n, ns, slba, &off, &len, nlb);

    if (!kids) {
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }

    backend_lock_range(n->mbe, off, len);
    if (femu_lba_bad(ns, slba, slba + nlb, &bad)) {
        status = NVME_UNRECOVERED_READ | NVME_DNR;
    } else {
        status = nvme_check_dulbe(n, ns, slba, slba + nlb);
    }
    if (!status) {
        memcpy(buf, media, len);
        memcpy(kids, ns->kpio_kid + slba, sizeof(uint64_t) * nlb);
    }
    backend_unlock_range(n->mbe, off, len);
    if (!status) {
        kpio_transform(buf, kids, nlb, NVME_ID_NS_LBADS_BYTES(ns), slba, kid);
    }
    return status;
}

/* Write: the host bytes first, then bytes and key ids in one range lock */
static uint16_t kpio_write(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                           uint64_t slba, uint32_t nlb, uint64_t kid)
{
    uint64_t off;
    uint64_t len;
    uint8_t *media = kpio_media(n, ns, slba, &off, &len, nlb);
    g_autofree uint8_t *buf = g_try_malloc(len);
    uint16_t status;

    if (!buf) {
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }

    /* a PRP, SGL or CMB write moves data from here, also when it fails */
    nvme_note_ns_write(ns);
    status = dma_write_cmd_exact(n, cmd, buf, len);
    if (status) {
        return status;
    }
    backend_lock_range(n->mbe, off, len);
    memcpy(media, buf, len);
    nvme_mark_written(ns, slba, nlb);
    for (uint32_t i = 0; i < nlb; i++) {
        ns->kpio_kid[slba + i] = kid;
    }
    backend_unlock_range(n->mbe, off, len);
    nvme_track_dirty(n, ns, slba, nlb);
    return NVME_SUCCESS;
}

/*
 * The key tag of Read, Write, Write Zeroes, Compare, Verify and Copy
 * (Base 8.1.14). Returns true when the command ends here with *status. A
 * namespace without managed keys takes CETYPE 0 only. With managed keys,
 * each command names a valid tag: Read, Write and Compare then run here,
 * and Verify, Write Zeroes and Copy go on to their handlers.
 */
bool femu_kpio_io(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                  NvmeRequest *req, uint16_t *status)
{
    const FemuKpioView *v = femu_kpio_ns_view(n, ns);
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint8_t cetype = (le32_to_cpu(cmd->cdw12) >> 16) & 0xf;
    uint16_t tag = le32_to_cpu(cmd->cdw13) & 0xffff;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb = le16_to_cpu(rw->nlb) + 1;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint64_t size = (uint64_t)nlb << NVME_ID_NS_LBADS(ns);
    g_autofree uint8_t *buf = NULL;
    g_autofree uint8_t *host = NULL;
    uint64_t kid;

    switch (cmd->opcode) {
    case NVME_CMD_READ:
    case NVME_CMD_WRITE:
        break;
    case NVME_CMD_COMPARE:
    case NVME_CMD_VERIFY:
    case NVME_CMD_WRITE_ZEROES:
    case NVME_CMD_COPY:
        /* an opcode that ONCS turns off stays Invalid Opcode */
        if (!nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return false;
        }
        break;
    default:
        return false;
    }
    if (!v || !v->enabled) {
        if (!cetype) {
            return false;
        }
        *status = NVME_INVALID_FIELD | NVME_DNR;
        return true;
    }
    /* CETYPE 1h (KPIOTAG) only; Fh is a vendor extension FEMU lacks */
    if (cetype != 1) {
        *status = NVME_INVALID_FIELD | NVME_DNR;
        return true;
    }
    kid = tag < v->ntags ? v->kid[tag] : 0;
    if (!kid) {
        *status = NVME_INVALID_KEY_TAG | NVME_DNR;
        return true;
    }
    if (cmd->opcode == NVME_CMD_VERIFY ||
        cmd->opcode == NVME_CMD_WRITE_ZEROES ||
        cmd->opcode == NVME_CMD_COPY) {
        req->kpio_kid = kid;
        return false;
    }
    if (slba > nsze || nlb > nsze - slba) {
        *status = NVME_LBA_RANGE | NVME_DNR;
        return true;
    }
    if (nvme_check_mdts(n, size) || size > UINT32_MAX) {
        *status = NVME_INVALID_FIELD | NVME_DNR;
        return true;
    }
    req->slba = slba;
    req->nlb = nlb;
    req->is_write = cmd->opcode == NVME_CMD_WRITE;
    if (cmd->opcode == NVME_CMD_WRITE) {
        *status = kpio_write(n, ns, cmd, slba, nlb, kid);
        return true;
    }
    buf = g_try_malloc(size);
    if (!buf) {
        *status = NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        return true;
    }
    *status = kpio_read(n, ns, slba, nlb, kid, buf);
    if (*status) {
        return true;
    }
    if (cmd->opcode == NVME_CMD_READ) {
        *status = dma_read_cmd_exact(n, cmd, buf, size);
        return true;
    }
    /* Compare moves data to the controller only (NVM 3.3.1) */
    host = g_try_malloc(size);
    if (!host) {
        *status = NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        return true;
    }
    *status = dma_write_cmd_exact(n, cmd, host, size);
    if (!*status && memcmp(host, buf, size)) {
        *status = NVME_CMP_FAILURE | NVME_DNR;
    }
    return true;
}

/* one page read for a command served from the MBR shadow or as zeros */
uint64_t femu_opal_synth_lat(NvmeRequest *req)
{
    uint16_t sc = req->status & 0x7ff;

    if (sc != NVME_SUCCESS && sc != NVME_CMP_FAILURE) {
        return 0;
    }
    return req->ns && NS_BBSSD(req->ns) && req->ns->ssd ?
           req->ns->ssd->sp.pg_rd_lat : 0;
}

/*
 * Format NVM is refused when an LBA it formats has a write-locked owner
 * (SIIS 6.7.3). The MBR shadow plays no part, and a range past the end
 * or an empty one owns no LBA.
 */
bool femu_opal_format_ok(FemuCtrl *n)
{
    NvmeNamespace *ns = opal_ns(n);
    FemuOpalView v = *n->opal_view;
    uint64_t nsze;

    if (!ns) {
        return true;
    }
    nsze = le64_to_cpu(ns->id_ns.nsze);
    v.shadow = false;
    return !nsze ||
           femu_opal_access(&v, FEMU_OPAL_OP_WRITE, 0, nsze) != FEMU_OPAL_DENY;
}

/*
 * Sanitize is refused while the Locking SP is active (SIIS 6.7.4), and
 * while the KPIO SP is owned (KPIO 5.9 choice b, SIIS 10.1.4). An
 * Inactive KPIO SP has no key id on any block: a Managed change and a
 * Revert remove the data and the ids, so a sanitize has none to clear.
 */
bool femu_opal_owned(FemuCtrl *n)
{
    return (n->opal_view && n->opal_view->enabled) ||
           (n->kpio && femu_opal_kpio_owned(n->opal_tper));
}
