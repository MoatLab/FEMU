/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * NVMe-MI over the in-band tunnel (NVMe-MI 2.1, 4.3): admin NVMe-MI Send
 * (1Dh) and NVMe-MI Receive (1Eh) with nvme_mi=on.
 *
 *   SQE 1Dh/1Eh: CDW10 message header, CDW11 opcode, CDW12/13 NMD0/NMD1
 *     --> outer checks in nvme_admin_cmd() (PSDT, FUSE, lockdown)
 *     --> header, opcode and direction, parameters: an MI error is an
 *         NVMe success with the MI status and response in CQE DW0
 *     --> build the reply, pad it to a dword, DMA it to DPTR: a failure
 *         here is an NVMe error with DW0 zero, and nothing is cleared
 *     --> clear the flags the command asked to clear
 *
 * Each Send and each Receive is one round trip. No MIC goes over the
 * tunnel, and only NVMe-MI commands (NMIMT 1h) are taken in-band.
 *
 * MI commands: Read NVMe-MI Data Structure (00h), NVM Subsystem Health
 * Status Poll (01h), Controller Health Status Poll (02h), Configuration
 * Set and Get (03h, 04h) for Health Status Change (02h) only, and VPD
 * Read (05h).
 *
 * Each controller is a responder with its own change flags (Figures 98,
 * 107): one Composite Controller Status Flags field, and one view per
 * controller of the subsystem. A view keeps the last values it saw and
 * the sticky NAC, FA and TCIDA bits. A change sets flags at the event,
 * at a poll and at a 1 s tick, so a change that reverts between polls
 * still leaves its flag.
 *
 *   event (CC write, ready, SHST, temperature, firmware, namespace,
 *          telemetry) --> femu_mi_note() or femu_mi_latch()
 *     --> for each responder: compare with its view, set CHSCF bits
 *     --> each CHSCF bit that goes 0 to 1 also sets the CCSF bit
 *
 * The subsystem has one port (PORTID 0), as CMIC.MPORTS 0 says, and one
 * FRU image built from the model and serial numbers of the controller
 * with the lowest ID.
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/timer.h"
#include "qapi/error.h"
#include "hw/pci/pci.h"
#include "hw/pci/pci_device.h"
#include "hw/pci/pcie.h"
#include "nvme.h"

/* MI status values (Figure 29) */
#define MI_SUCCESS              0x00
#define MI_INVALID_OPCODE       0x03
#define MI_INVALID_PARAM        0x04

/* NVMe-MI command opcodes (Figure 68) */
#define MI_OPC_READ_DS          0x00
#define MI_OPC_SUBSYS_HEALTH    0x01
#define MI_OPC_CTRL_HEALTH      0x02
#define MI_OPC_CONFIG_SET       0x03
#define MI_OPC_CONFIG_GET       0x04
#define MI_OPC_VPD_READ         0x05

#define MI_CID_HEALTH_CHANGE    0x02

/* CHDS Controller Status bits (Figure 97) */
#define MI_CSTS_RDY             (1u << 0)
#define MI_CSTS_CFS             (1u << 1)
#define MI_CSTS_SHST            (3u << 2)
#define MI_CSTS_CECO            (1u << 5)
#define MI_CSTS_NAC             (1u << 6)
#define MI_CSTS_FA              (1u << 7)
#define MI_CSTS_TCIDA           (1u << 8)

/* CHSCF and CCSF bits (Figures 98 and 107); bit 3 is reserved in both */
#define MI_CF_RDY               (1u << 0)
#define MI_CF_CFS               (1u << 1)
#define MI_CF_SHST              (1u << 2)
#define MI_CF_CECO              (1u << 5)
#define MI_CF_NAC               (1u << 6)
#define MI_CF_FA                (1u << 7)
#define MI_CF_CSTS              (1u << 8)
#define MI_CF_CTEMP             (1u << 9)
#define MI_CF_PDLU              (1u << 10)
#define MI_CF_SPARE             (1u << 11)
#define MI_CF_CWARN             (1u << 12)
#define MI_CF_TCIDA             (1u << 13)

#define MI_FRU_SIZE             256     /* MFIDS 8 */
#define MI_CHDS_SIZE            16
#define MI_TICK_MS              1000

/* the live health of one controller, as a CHDS reports it */
typedef struct FemuMiLive {
    uint16_t csts;                      /* RDY, CFS, SHST, CECO */
    uint16_t ctemp;                     /* Kelvin */
    uint8_t  pdlu;
    uint8_t  spare;
    uint8_t  cwarn;
} FemuMiLive;

/* what one responder knows of one controller */
typedef struct FemuMiView {
    FemuMiLive last;
    bool       seen;
    uint16_t   sticky;                  /* MI_CSTS_NAC, _FA, _TCIDA */
    uint16_t   chscf;
} FemuMiView;

typedef struct FemuMi {
    uint16_t   ccsf;
    QEMUTimer  *tick;
    FemuMiView view[NVME_MAX_CONTROLLERS];
} FemuMi;

/* the controller with @cntlid in the subsystem of @n, or @n alone */
static FemuCtrl *mi_ctrl(FemuCtrl *n, uint32_t cntlid)
{
    if (!n->subsys) {
        return cntlid == n->cntlid ? n : NULL;
    }
    return nvme_subsys_ctrl(n->subsys, cntlid);
}

static void mi_live(FemuCtrl *t, FemuMiLive *l, NvmeSmartLog *smart)
{
    NvmeSmartLog s;

    if (!smart) {
        smart = &s;
    }
    nvme_smart_fill(t, smart);
    l->csts = (t->bar.csts & (MI_CSTS_RDY | MI_CSTS_CFS | MI_CSTS_SHST)) |
              (NVME_CC_EN(t->bar.cc) ? MI_CSTS_CECO : 0);
    l->ctemp = lduw_le_p(smart->temperature);
    l->pdlu = smart->percentage_used;
    l->spare = smart->available_spare;
    l->cwarn = smart->critical_warning;
}

/* set CHSCF bits in @v; each one that goes from 0 to 1 sets CCSF too */
static void mi_flag(FemuMi *r, FemuMiView *v, uint16_t bits)
{
    r->ccsf |= bits & ~v->chscf;
    v->chscf |= bits;
}

static void mi_apply(FemuMi *r, FemuMiView *v, const FemuMiLive *l)
{
    uint16_t d = v->last.csts ^ l->csts;
    uint16_t bits = 0;

    if (!v->seen) {
        v->last = *l;
        v->seen = true;
        return;
    }
    bits |= d & MI_CSTS_RDY ? MI_CF_RDY : 0;
    bits |= d & MI_CSTS_CFS ? MI_CF_CFS : 0;
    bits |= d & MI_CSTS_SHST ? MI_CF_SHST : 0;
    bits |= d & MI_CSTS_CECO ? MI_CF_CECO : 0;
    bits |= d ? MI_CF_CSTS : 0;
    bits |= v->last.ctemp != l->ctemp ? MI_CF_CTEMP : 0;
    bits |= v->last.pdlu != l->pdlu ? MI_CF_PDLU : 0;
    bits |= v->last.spare != l->spare ? MI_CF_SPARE : 0;
    bits |= v->last.cwarn != l->cwarn ? MI_CF_CWARN : 0;
    v->last = *l;
    if (bits) {
        mi_flag(r, v, bits);
    }
}

/**
 * femu_mi_note - compare the health of @t with what each responder saw
 * @t: the controller whose state may have changed
 *
 * Every responder of the subsystem keeps a view of @t; a changed field
 * sets the flags of that view. Call it under the BQL.
 */
void femu_mi_note(FemuCtrl *t)
{
    FemuMiLive l;
    bool done = false;

    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *r = mi_ctrl(t, i);

        if (!r || !r->mi) {
            continue;
        }
        if (!done) {
            mi_live(t, &l, NULL);
            done = true;
        }
        mi_apply(r->mi, &r->mi->view[t->cntlid], &l);
    }
}

/**
 * femu_mi_latch - a sticky CHDS status bit of @t goes to 1
 * @t: the controller the event is for
 * @what: FEMU_MI_NAC, FEMU_MI_FA or FEMU_MI_TCIDA
 *
 * A Namespace Attribute Changed condition, a firmware activation or new
 * controller-initiated telemetry. No Asynchronous Event Request and no
 * event enable is needed (Figure 97).
 */
void femu_mi_latch(FemuCtrl *t, FemuMiEvent what)
{
    static const struct {
        uint16_t csts;
        uint16_t flag;
    } map[] = {
        [FEMU_MI_NAC]   = { MI_CSTS_NAC,   MI_CF_NAC },
        [FEMU_MI_FA]    = { MI_CSTS_FA,    MI_CF_FA },
        [FEMU_MI_TCIDA] = { MI_CSTS_TCIDA, MI_CF_TCIDA },
    };

    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *r = mi_ctrl(t, i);
        FemuMiView *v;

        if (!r || !r->mi) {
            continue;
        }
        v = &r->mi->view[t->cntlid];
        if (!(v->sticky & map[what].csts)) {
            v->sticky |= map[what].csts;
            mi_flag(r->mi, v, map[what].flag | MI_CF_CSTS);
        }
    }
}

/**
 * femu_mi_latch_all - femu_mi_latch() for each controller of the subsystem
 * @n: a controller of the subsystem
 * @what: the event
 *
 * For a change of the allocated namespace list, which every controller
 * can see, attached or not.
 */
void femu_mi_latch_all(FemuCtrl *n, FemuMiEvent what)
{
    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *t = mi_ctrl(n, i);

        if (t) {
            femu_mi_latch(t, what);
        }
    }
}

/* take the current values as the new base of each view of @r */
static void mi_rebase(FemuCtrl *r)
{
    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *t = mi_ctrl(r, i);
        FemuMiView *v = &r->mi->view[i];

        v->seen = false;
        if (t) {
            FemuMiLive l;

            mi_live(t, &l, NULL);
            mi_apply(r->mi, v, &l);
        }
    }
}

/**
 * femu_mi_ctrl_reset - a Controller Level Reset or power cut of @r
 * @r: the controller that reset
 * @fw_new: the reset activated a new firmware image
 *
 * The reset ends the state of the responder @r (Figures 97, 98, 107,
 * note 1). TCIDA persists across all resets. FA of @r itself resets to 1
 * when the reset activated firmware. The other responders keep their
 * flags and see the change of @r at the next note.
 */
void femu_mi_ctrl_reset(FemuCtrl *r, bool fw_new)
{
    FemuMi *mi = r->mi;

    if (!mi) {
        return;
    }
    /* TCIDA stays, and with it CSTS, the selection bit that finds it */
    mi->ccsf &= MI_CF_TCIDA;
    mi->ccsf |= mi->ccsf ? MI_CF_CSTS : 0;
    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuMiView *v = &mi->view[i];

        v->sticky &= MI_CSTS_TCIDA;
        v->chscf &= MI_CF_TCIDA;
        v->chscf |= v->chscf ? MI_CF_CSTS : 0;
    }
    if (fw_new) {
        FemuMiView *v = &mi->view[r->cntlid];

        v->sticky |= MI_CSTS_FA;
        mi_flag(mi, v, MI_CF_FA | MI_CF_CSTS);
    }
    mi_rebase(r);
}

/* the catch-all: a change no hook sees still sets its flag within 1 s */
static void mi_tick(void *opaque)
{
    FemuCtrl *n = opaque;

    femu_mi_note(n);
    timer_mod(n->mi->tick,
              qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + MI_TICK_MS);
}

/* every controller of the subsystem, before a poll reports them */
static void mi_note_all(FemuCtrl *n)
{
    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *t = mi_ctrl(n, i);

        if (t) {
            femu_mi_note(t);
        }
    }
}

/* MI 04h with the Parameter Error Location of a request byte and bit */
static uint32_t mi_pel(uint32_t byte, uint32_t bit)
{
    return MI_INVALID_PARAM | (bit & 7) << 8 | MIN(byte, 0xffff) << 16;
}

/*
 * The message header in CDW10 (Figures 19, 20). FEMU checks the fields in
 * byte and bit order; MI 2.1 4.1.2.2 lets a responder pick among several
 * faults. CSI is ignored in-band, and so are reserved bits (1.9.6).
 */
static uint32_t mi_check_header(uint32_t nmh)
{
    if ((nmh & 0x7f) != 0x4) {
        return mi_pel(0, 0);                    /* MT: NVMe-MI */
    }
    if (nmh & (1u << 7)) {
        return mi_pel(0, 7);                    /* IC: no MIC in-band */
    }
    if (((nmh >> 11) & 0xf) != 0x1) {
        return mi_pel(1, 3);                    /* NMIMT: MI commands */
    }
    if (nmh & (1u << 15)) {
        return mi_pel(1, 7);                    /* ROR: a request */
    }
    if (nmh & (1u << 16)) {
        return mi_pel(2, 0);                    /* MEB (Figure 20) */
    }
    if (nmh & (1u << 17)) {
        return mi_pel(2, 1);                    /* CIAP (Figure 20) */
    }
    return MI_SUCCESS;
}

/* NVM Subsystem Composite Temperature (Figure 108) from Kelvin */
static uint8_t mi_ctemp_code(int k)
{
    int c = k - 273;

    if (c >= 127) {
        return 0x7f;
    }
    if (c <= -60) {
        return 0xc4;
    }
    return (uint8_t)c;
}

static bool mi_ns_failed(FemuCtrl *t)
{
    FemuCtrl *s = t->shared_storage ? t->subsys->storage : t;

    for (uint32_t i = 0; s && s->namespaces && i < s->namespace_limit; i++) {
        if (s->namespaces[i].allocated &&
            (s->namespaces[i].san_sstat & 0x7) == 0x3) {
            return true;
        }
    }
    return false;
}

/* the NVM Subsystem Health data structure, 8 bytes (Figure 108) */
static void mi_nshds(FemuCtrl *n, uint8_t *d)
{
    uint8_t cw = 0;
    uint8_t pdlu = 0;
    int hot = INT_MIN;
    int cold = INT_MAX;
    bool under = false;
    bool over = false;
    bool cfs = false;
    bool snfm = false;
    bool sfm;

    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *t = mi_ctrl(n, i);
        NvmeSmartLog s;
        FemuMiLive l;
        int k;

        if (!t) {
            continue;
        }
        mi_live(t, &l, &s);
        k = l.ctemp;
        cw |= l.cwarn;
        pdlu = MAX(pdlu, l.pdlu);
        hot = MAX(hot, k);
        cold = MIN(cold, k);
        under |= k <= t->features.temp_thresh_under;
        over |= k >= t->features.temp_thresh;
        cfs |= l.csts & MI_CSTS_CFS;
        snfm |= mi_ns_failed(t);
    }
    sfm = (qatomic_read(&nvme_sanitize_state(n)->sstat) & 0x7) == 0x3;

    memset(d, 0, 8);
    /* SFM, DF, RNR, P0LA (link up), SNFM; ATF and P1LA stay 0 */
    d[0] = (sfm ? 1 << 6 : 0) | (cfs ? 0 : 1 << 5) | 1 << 4 | 1 << 3 |
           (snfm ? 1 << 1 : 0);
    d[1] = ~cw;
    d[2] = mi_ctemp_code(under && !over ? cold : hot);
    d[3] = pdlu;
    stw_le_p(&d[4], n->mi->ccsf);
}

/* the 16 byte Controller Health data structure (Figure 97) */
static void mi_chds(FemuCtrl *t, const FemuMiView *v, uint8_t *d)
{
    memset(d, 0, MI_CHDS_SIZE);
    stw_le_p(&d[0], t->cntlid);
    stw_le_p(&d[2], v->last.csts | v->sticky);
    stw_le_p(&d[4], v->last.ctemp);
    d[6] = v->last.pdlu;
    d[7] = v->last.spare;
    d[8] = v->last.cwarn;
    stw_le_p(&d[9], v->chscf);
}

/* one ASCII type/length field of the Product Info Area, spaces trimmed */
static size_t mi_fru_str(uint8_t *p, const char *s, size_t len, size_t max)
{
    len = MIN(len, max);
    while (len && (s[len - 1] == ' ' || s[len - 1] == '\0')) {
        len--;
    }
    memcpy(&p[1], s, len);
    /* C1h is End of Record (IPMI FRU 13): one character gets a NUL pad */
    if (len == 1) {
        p[2] = '\0';
        len = 2;
    }
    p[0] = 0xc0 | len;
    return len + 1;
}

static uint8_t mi_sum(const uint8_t *p, size_t len)
{
    uint8_t s = 0;

    while (len--) {
        s += *p++;
    }
    return -s;
}

/* the PCIe link of a controller, in the encodings of Figure 115 */
typedef struct MiLink {
    uint8_t mps;        /* Max_Payload_Size, 0h is 128 bytes */
    uint8_t slsv;       /* supported speeds, bit 0 is 2.5 GT/s */
    uint8_t cls;        /* current speed, 0h is link not active */
    uint8_t mlw;        /* maximum width */
    uint8_t nlw;        /* negotiated width, 0 is link not active */
    uint8_t pn;         /* port number */
} MiLink;

/*
 * Read the link from the PCI Express capability, as the host sees it. A
 * function on a conventional PCI bus has none: x1 at 2.5 GT/s, with no
 * active link.
 */
static void mi_link(FemuCtrl *n, MiLink *k)
{
    PCIDevice *pd = &n->parent_obj;
    uint8_t cap = pci_find_capability(pd, PCI_CAP_ID_EXP);
    uint32_t lnkcap;
    uint32_t lnkcap2;
    uint16_t lnksta;

    *k = (MiLink) { .slsv = 0x01, .mlw = 1 };
    if (!cap) {
        return;
    }
    lnkcap = pci_get_long(pd->config + cap + PCI_EXP_LNKCAP);
    lnkcap2 = pci_get_long(pd->config + cap + PCI_EXP_LNKCAP2);
    lnksta = pci_get_word(pd->config + cap + PCI_EXP_LNKSTA);
    k->mps = (pci_get_word(pd->config + cap + PCI_EXP_DEVCTL) &
              PCI_EXP_DEVCTL_PAYLOAD) >> 5;
    /* LNKCAP2 bits 7:1 list the speeds; without it, all up to the max */
    k->slsv = (lnkcap2 >> 1) & 0x3f;
    if (!k->slsv) {
        k->slsv = (1u << MIN(lnkcap & PCI_EXP_LNKCAP_SLS, 6)) - 1;
    }
    k->mlw = MAX((lnkcap & PCI_EXP_LNKCAP_MLW) >> 4, 1);
    k->pn = lnkcap >> 24;
    k->nlw = (lnksta & PCI_EXP_LNKSTA_NLW) >> 4;
    k->cls = k->nlw ? lnksta & PCI_EXP_LNKSTA_CLS : 0;
}

/*
 * The FRU image (8.2): Common Header, Product Info Area and one Topology
 * MultiRecord with an Upstream Connector, the NVM Subsystem and the FRU
 * Information Device. The port speeds and width come from the PCI
 * Express capability, with common RefClk. No 2-Wire port exists, so the
 * 2-Wire fields and the timeouts are 0h.
 */
static void mi_fru(FemuCtrl *n, uint8_t *fru)
{
    uint8_t *p = fru + 8;
    uint8_t *m;
    size_t i = 0;
    size_t len;
    size_t e = 0;
    uint16_t watts;
    const char *sn;
    const char *mn;
    MiLink k;

    /*
     * One FRU for the subsystem: the model and serial numbers of its
     * controller with the lowest ID, whichever controller reads it.
     */
    for (uint32_t c = 0; c < NVME_MAX_CONTROLLERS; c++) {
        FemuCtrl *t = mi_ctrl(n, c);

        if (t) {
            n = t;
            break;
        }
    }
    sn = (const char *)n->id_ctrl.sn;
    mn = (const char *)n->id_ctrl.mn;
    watts = MIN(n->ps_max_watts, UINT16_MAX);
    mi_link(n, &k);

    memset(fru, 0, MI_FRU_SIZE);

    p[i++] = 0x01;
    i++;                                        /* PALEN */
    p[i++] = 0x19;                              /* English */
    i += mi_fru_str(&p[i], "FEMU", 4, 8);
    i += mi_fru_str(&p[i], mn, sizeof(n->id_ctrl.mn), 24);
    i += mi_fru_str(&p[i], mn, sizeof(n->id_ctrl.mn), 40);
    i += mi_fru_str(&p[i], "01", 2, 2);
    i += mi_fru_str(&p[i], sn, sizeof(n->id_ctrl.sn), 20);
    p[i++] = 0xc0;                              /* no Asset Tag */
    p[i++] = 0xc0;                              /* no FRU File ID */
    p[i++] = 0xc1;                              /* End of Record */
    len = ROUND_UP(i + 1, 8);
    p[1] = len / 8;
    p[len - 1] = mi_sum(p, len - 1);

    fru[0] = 0x01;
    fru[4] = 1;                                 /* PIAOFF: byte 8 */
    fru[5] = (8 + len) / 8;                     /* MRIOFF */
    fru[7] = mi_sum(fru, 7);

    m = fru + 8 + len;
    m[5 + e++] = 0x00;                          /* VNUM */
    m[5 + e++] = 0x00;
    m[5 + e++] = 3;                             /* ELEMC */
    /* index 0: Upstream Connector, PCIe Other, one PCIe port to index 1 */
    {
        static const uint8_t up[] = {
            0x02, 0x00, 17, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 1,
            0x01, 0x06, 0, 3, 1, 0,
        };

        memcpy(&m[5 + e], up, sizeof(up));
        stw_le_p(&m[5 + e + 8], watts);
        m[5 + e + 14] = k.mlw - 1;              /* the width less 1 */
        e += sizeof(up);
    }
    /* index 1: the NVM Subsystem with port 0 */
    {
        static const uint8_t ss[] = {
            0x07, 0x01, 19, 0x00, 0x00, 1,
            0x00, 0x07, 0x0f, 4, 0x01, 0, 0x00,
            0, 0, 0, 0, 0, 0,
        };

        memcpy(&m[5 + e], ss, sizeof(ss));
        m[5 + e + 8] = k.slsv;
        m[5 + e + 9] = k.mlw;
        e += sizeof(ss);
    }
    /* index 2: the FRU Information Device, 2^8 bytes */
    {
        static const uint8_t fd[] = { 0x08, 0x01, 6, 0x00, 0x00, 8 };

        memcpy(&m[5 + e], fd, sizeof(fd));
        e += sizeof(fd);
    }
    m[0] = 0x0d;
    m[1] = 0x82;                                /* last record, version 2 */
    m[2] = e;
    m[3] = mi_sum(&m[5], e);
    m[4] = mi_sum(m, 4);
}

/* copy @len bytes of the reply, zero padded to a dword, to DPTR */
static uint16_t mi_reply(FemuCtrl *n, NvmeCmd *cmd, uint8_t *buf,
                         uint32_t len)
{
    uint32_t xfer = ROUND_UP(len, 4);
    uint16_t status;

    if (!xfer) {
        return NVME_SUCCESS;
    }
    memset(buf + len, 0, xfer - len);
    status = nvme_check_mdts(n, xfer);
    if (status) {
        return status;
    }
    return dma_read_prp(n, buf, xfer, le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

static uint16_t mi_subsys_health(FemuCtrl *n, NvmeCmd *cmd, uint32_t nmd1,
                                 uint32_t *dw0)
{
    uint8_t d[8];
    uint16_t status;

    mi_note_all(n);
    mi_nshds(n, d);
    status = mi_reply(n, cmd, d, sizeof(d));
    /* CS: clear only after the reply reached the host (5.6, Figure 106) */
    if (!status && (nmd1 & (1u << 31))) {
        n->mi->ccsf = 0;
    }
    *dw0 = MI_SUCCESS;
    return status;
}

static uint16_t mi_ctrl_health(FemuCtrl *n, NvmeCmd *cmd, uint32_t nmd0,
                               uint32_t nmd1, uint32_t *dw0)
{
    uint8_t buf[255 * MI_CHDS_SIZE];
    uint8_t sel[255];
    uint16_t sctlid = nmd0 & 0xffff;
    uint32_t limit = ((nmd0 >> 16) & 0xff) + 1;
    bool all = nmd0 & (1u << 31);
    bool incf = nmd0 & (1u << 24);
    uint16_t mask = 0;
    uint32_t max = 0;
    uint32_t rent = 0;
    uint16_t status;

    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        if (mi_ctrl(n, i)) {
            max = i;
        }
    }
    if (sctlid > max) {
        *dw0 = mi_pel(8, 0);
        return NVME_SUCCESS;
    }
    if (limit > 255) {
        *dw0 = mi_pel(10, 0);
        return NVME_SUCCESS;
    }
    /* NMD1 bits 4:0 select CHSCF bits 12:8 */
    for (int b = 0; b < 5; b++) {
        mask |= nmd1 & (1u << b) ? MI_CF_CSTS << b : 0;
    }

    mi_note_all(n);
    /* FEMU controllers are PCI functions without SR-IOV: INCF selects */
    for (uint32_t i = sctlid; incf && i <= max && rent < limit; i++) {
        FemuCtrl *t = mi_ctrl(n, i);
        FemuMiView *v = &n->mi->view[i];

        if (!t || (!all && !(v->chscf & mask))) {
            continue;
        }
        mi_chds(t, v, &buf[rent * MI_CHDS_SIZE]);
        sel[rent++] = i;
    }
    status = mi_reply(n, cmd, buf, rent * MI_CHDS_SIZE);
    /* CCF: only the controllers returned, after the reply (Figure 95) */
    if (!status && (nmd1 & (1u << 31))) {
        for (uint32_t j = 0; j < rent; j++) {
            FemuMiView *v = &n->mi->view[sel[j]];

            v->chscf = 0;
            v->sticky &= ~(MI_CSTS_NAC | MI_CSTS_FA | MI_CSTS_TCIDA);
        }
    }
    *dw0 = rent << 24;
    return status;
}

/*
 * Configuration Set and Get. Health Status Change is the one identifier
 * in-band (Figure 75): Set clears the CCSF bits NMD1 selects, and NMD1
 * has no hole at CCSF bit 3 (Figure 88).
 */
static uint16_t mi_config(FemuCtrl *n, bool set, uint32_t nmd0, uint32_t nmd1,
                          uint32_t *dw0)
{
    if ((nmd0 & 0xff) != MI_CID_HEALTH_CHANGE) {
        *dw0 = mi_pel(8, 0);
        return NVME_SUCCESS;
    }
    if (set) {
        /* take the changes so far, so a clear is not undone at once */
        mi_note_all(n);
        n->mi->ccsf &= ~((nmd1 & 0x7) | (nmd1 & 0x1ff8) << 1);
    }
    *dw0 = MI_SUCCESS;
    return NVME_SUCCESS;
}

/* VPD Read (5.11): DOFST is checked first; then DLEN 0 is a success */
static uint16_t mi_vpd_read(FemuCtrl *n, NvmeCmd *cmd, uint32_t nmd0,
                            uint32_t nmd1, uint32_t *dw0)
{
    uint8_t fru[MI_FRU_SIZE + 4];
    uint32_t off = nmd0 & 0xffff;
    uint32_t len = nmd1 & 0xffff;

    *dw0 = MI_SUCCESS;
    if (off >= MI_FRU_SIZE) {
        *dw0 = mi_pel(8, 0);
        return NVME_SUCCESS;
    }
    if (!len) {
        return NVME_SUCCESS;
    }
    if (off + len > MI_FRU_SIZE) {
        *dw0 = mi_pel(12, 0);
        return NVME_SUCCESS;
    }
    mi_fru(n, fru);
    memmove(fru, fru + off, len);
    return mi_reply(n, cmd, fru, len);
}

/*
 * Read NVMe-MI Data Structure (5.7). NMD0: DTYP 31:24, PORTID 23:16,
 * CTRLID 15:0. The response is RDL in bits 15:0.
 *
 *   DTYP 00h  NVM Subsystem Information, 32 bytes
 *        01h  Port Information of PORTID 0, the one PCIe port, 32 bytes
 *        02h  Controller List from CTRLID up, 2 + 2 * NUMID bytes
 *        03h  Controller Information of CTRLID, 32 bytes
 *        04h  Optionally Supported Command List: 00h, 03h, 04h
 *        05h  reserved: no Management Endpoint Buffer (MEBS 0)
 */
static uint16_t mi_read_ds(FemuCtrl *n, NvmeCmd *cmd, uint32_t nmd0,
                           uint32_t *dw0)
{
    static const uint8_t opt[] = { MI_OPC_READ_DS, MI_OPC_CONFIG_SET,
                                   MI_OPC_CONFIG_GET };
    uint8_t buf[2 + 2 * 2047 + 4] = { 0 };
    uint8_t dtyp = nmd0 >> 24;
    uint16_t ctrlid = nmd0 & 0xffff;
    uint32_t len = 32;
    FemuCtrl *t;
    MiLink k;

    switch (dtyp) {
    case 0x00:
        buf[0] = 0;                             /* NUMP: one port */
        buf[1] = 2;                             /* MJR */
        buf[2] = 1;                             /* MNR */
        buf[3] = 1;                             /* NNSC.SRE */
        break;
    case 0x01:
        if ((nmd0 >> 16) & 0xff) {
            *dw0 = mi_pel(10, 0);
            return NVME_SUCCESS;
        }
        mi_link(n, &k);
        buf[0] = 1;                             /* PRTTYP: PCIe */
        buf[8] = k.mps;
        buf[9] = k.slsv;
        buf[10] = k.cls;
        buf[11] = k.mlw;
        buf[12] = k.nlw;
        buf[13] = k.pn;
        break;
    case 0x02: {
        uint16_t num = 0;

        for (uint32_t i = ctrlid; i < NVME_MAX_CONTROLLERS && num < 2047;
             i++) {
            if (mi_ctrl(n, i)) {
                stw_le_p(&buf[2 + 2 * num++], i);
            }
        }
        stw_le_p(&buf[0], num);
        len = 2 + 2 * num;
        break;
    }
    case 0x03: {
        PCIDevice *pd;

        t = ctrlid < NVME_MAX_CONTROLLERS ? mi_ctrl(n, ctrlid) : NULL;
        if (!t) {
            *dw0 = mi_pel(8, 0);
            return NVME_SUCCESS;
        }
        pd = &t->parent_obj;
        buf[0] = 0;                             /* PORTID */
        buf[5] = 1;                             /* PCIERIV */
        stw_le_p(&buf[6], pci_requester_id(pd));
        stw_le_p(&buf[8], pci_get_word(pd->config + PCI_VENDOR_ID));
        stw_le_p(&buf[10], pci_get_word(pd->config + PCI_DEVICE_ID));
        stw_le_p(&buf[12], pci_get_word(pd->config +
                                        PCI_SUBSYSTEM_VENDOR_ID));
        stw_le_p(&buf[14], pci_get_word(pd->config + PCI_SUBSYSTEM_ID));
        break;
    }
    case 0x04:
        /* no NVMe Admin commands in-band, so CTRLID and IOCSI do nothing */
        stw_le_p(&buf[0], ARRAY_SIZE(opt));
        for (size_t i = 0; i < ARRAY_SIZE(opt); i++) {
            buf[2 + 2 * i] = 0x1 << 3;          /* CTYP: NMIMT 1h */
            buf[3 + 2 * i] = opt[i];
        }
        len = 2 + 2 * ARRAY_SIZE(opt);
        break;
    default:
        *dw0 = mi_pel(11, 0);
        return NVME_SUCCESS;
    }
    *dw0 = len << 8;
    return mi_reply(n, cmd, buf, len);
}

/**
 * femu_mi_admin - an NVMe-MI Send (1Dh) or NVMe-MI Receive (1Eh)
 * @n: the controller that received the command
 * @cmd: the submission queue entry
 * @cqe: the completion; DW0 holds the MI status and response
 *
 * Returns the NVMe status. An MI error is an NVMe success.
 */
uint16_t femu_mi_admin(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    bool send = cmd->opcode == NVME_ADM_CMD_MI_SEND;
    uint32_t nmh = le32_to_cpu(cmd->cdw10);
    uint8_t opc = le32_to_cpu(cmd->cdw11) & 0xff;
    uint32_t nmd0 = le32_to_cpu(cmd->cdw12);
    uint32_t nmd1 = le32_to_cpu(cmd->cdw13);
    uint32_t dw0 = mi_check_header(nmh);
    uint16_t status = NVME_SUCCESS;

    if (!n->mi) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    if (dw0 == MI_SUCCESS) {
        /* each opcode has one direction (Figure 70) */
        switch (send ? 0x100 | opc : opc) {
        case MI_OPC_READ_DS:
            status = mi_read_ds(n, cmd, nmd0, &dw0);
            break;
        case MI_OPC_SUBSYS_HEALTH:
            status = mi_subsys_health(n, cmd, nmd1, &dw0);
            break;
        case MI_OPC_CTRL_HEALTH:
            status = mi_ctrl_health(n, cmd, nmd0, nmd1, &dw0);
            break;
        case 0x100 | MI_OPC_CONFIG_SET:
            status = mi_config(n, true, nmd0, nmd1, &dw0);
            break;
        case MI_OPC_CONFIG_GET:
            status = mi_config(n, false, nmd0, nmd1, &dw0);
            break;
        case MI_OPC_VPD_READ:
            status = mi_vpd_read(n, cmd, nmd0, nmd1, &dw0);
            break;
        default:
            dw0 = MI_INVALID_OPCODE;
            break;
        }
    }
    if (status == NVME_SUCCESS) {
        cqe->n.result = cpu_to_le32(dw0);
    }
    return status;
}

/**
 * femu_mi_effects - the NVMe-MI Commands Supported and Effects entry
 * @n: the controller
 * @opc: the NVMe-MI command opcode
 *
 * CSUPP for each MI command FEMU takes in-band. Configuration Set has
 * controller scope (CSP bit 1), as it clears the flags of one responder.
 */
uint32_t femu_mi_effects(FemuCtrl *n, uint8_t opc)
{
    if (!n->nvme_mi) {
        return 0;
    }
    switch (opc) {
    case MI_OPC_READ_DS:
    case MI_OPC_SUBSYS_HEALTH:
    case MI_OPC_CTRL_HEALTH:
    case MI_OPC_CONFIG_GET:
    case MI_OPC_VPD_READ:
        return NVME_CMD_EFF_CSUPP;
    case MI_OPC_CONFIG_SET:
        return NVME_CMD_EFF_CSUPP | 1u << 21;
    default:
        return 0;
    }
}

/**
 * femu_mi_check - refuse an nvme_mi setting FEMU cannot model
 * @n: the controller being realized
 * @errp: the error
 *
 * Every controller of a femu-subsys must agree, as NVMSR describes the
 * subsystem. OC-SSD has no NVMe-MI here.
 */
bool femu_mi_check(FemuCtrl *n, Error **errp)
{
    if (n->nvme_mi && OCSSD(n)) {
        error_setg(errp, "femu: nvme_mi needs a mode other than OC-SSD");
        return false;
    }
    for (uint32_t i = 0; n->subsys && i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *c = nvme_subsys_ctrl(n->subsys, i);

        if (c && c != n && c->nvme_mi != n->nvme_mi) {
            error_setg(errp, "femu: nvme_mi must be the same on every "
                       "controller of a femu-subsys");
            return false;
        }
    }
    return true;
}

/**
 * femu_mi_init - start the responder of @n
 * @n: the controller, with its controller ID set
 *
 * The other responders of the subsystem take @n as a new controller.
 */
void femu_mi_init(FemuCtrl *n)
{
    FemuMiLive l;

    if (!n->nvme_mi) {
        return;
    }
    n->mi = g_new0(FemuMi, 1);
    mi_live(n, &l, NULL);
    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *r = mi_ctrl(n, i);

        if (r && r != n && r->mi) {
            /* a new controller: its state now is the base, with no flags */
            r->mi->view[n->cntlid] = (FemuMiView) { 0 };
            mi_apply(r->mi, &r->mi->view[n->cntlid], &l);
        }
    }
    mi_rebase(n);
    n->mi->tick = timer_new_ms(QEMU_CLOCK_VIRTUAL, mi_tick, n);
    timer_mod(n->mi->tick,
              qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + MI_TICK_MS);
}

/**
 * femu_mi_exit - free the responder of @n
 * @n: the controller
 */
void femu_mi_exit(FemuCtrl *n)
{
    if (!n->mi) {
        return;
    }
    timer_free(n->mi->tick);
    g_clear_pointer(&n->mi, g_free);
}
