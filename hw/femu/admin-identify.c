/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "./nvme.h"
#include "femu-sriov.h"
#include "femu-writes.h"
#include "./femu-fsched.h"
#include "./bbssd/ftl-qemu.h"
#include "./kvssd/kvssd.h"
#include "./ocssd/oc-timing.h"
#include "./nvme-opal.h"
#include "system/qtest.h"
#include "system/tcg.h"
#include "qemu/host-utils.h"
#include "trace.h"
#include "admin-internal.h"

static uint16_t nvme_rpt_empty_id_struct(FemuCtrl *n, NvmeCmd *cmd)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint8_t id[NVME_IDENTIFY_DATA_SIZE] = {};

    return dma_read_prp(n, id, sizeof(id), prp1, prp2);
}

/* the I/O command sets this controller can have namespaces of */
bool nvme_csi_supported(FemuCtrl *n, uint8_t csi)
{
    switch (csi) {
    case NVME_CSI_NVM:
    case NVME_CSI_ZONED:
    case NVME_CSI_KV:
        return true;
    case NVME_CSI_SLM:
        return CSD_SLM(n);
    case NVME_CSI_CP:
        return CSD_CP(n);
    default:
        return false;
    }
}

/*
 * Currently Write Protected (NSATTR bit 0, CNS 00h byte 99 and CNS 08h
 * byte 8): the namespace is write protected (feature 84h), or its media
 * is read-only at its end of life, so every write to it fails.
 */
QEMU_BUILD_BUG_ON(offsetof(NvmeIdNs, nsattr) != 99);

static bool nvme_ns_media_ro(NvmeNamespace *ns)
{
    return femu_wp(ns) ||
           (ns->ssd && (NS_BBSSD(ns) || NS_CSD(ns)) &&
            ssd_media_read_only(ns->ssd));
}

/*
 * The Key Per I/O status of a namespace: KPIOSNS (bit 1) with kpio, and
 * KPIOENS (bit 0) from the published view (Base Figure 335, NVM Figure 114).
 */
static uint8_t nvme_kpio_ns_status(FemuCtrl *n, NvmeNamespace *ns)
{
    const FemuKpioView *v = femu_kpio_ns_view(n, ns);

    if (!v) {
        return 0;
    }
    return 0x2 | (v->enabled ? 0x1 : 0);
}

static uint16_t nvme_identify_ns(FemuCtrl *n, NvmeCmd *cmd,
                                  bool present)
{
    NvmeNamespace *ns;
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint32_t nsid = le32_to_cpu(c->nsid);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    if (!present && nsid == NVME_NSID_BROADCAST &&
        nvme_ns_mgmt_cmds(n)) {
        NvmeIdNs id;

        nvme_ns_common_identify(n, &id);
        return dma_read_prp(n, (uint8_t *)&id, sizeof(id), prp1, prp2);
    }
    if (!nvme_nsid_valid(n, nsid) || nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    ns = present ? nvme_ns_allocated(n, nsid) : nvme_ns(n, nsid);
    if (unlikely(!ns)) {
        return nvme_rpt_empty_id_struct(n, cmd);
    }

    /*
     * CNS 00h belongs to the NVM Command Set and the sets built on it; Base
     * 2.0 prohibits it for any other (Figure 273 note 11). A host reads such
     * a namespace's size and format from CNS 08h instead.
     */
    if (ns->csi != NVME_CSI_NVM && ns->csi != NVME_CSI_ZONED) {
        return NVME_INVALID_CMD_SET | NVME_DNR;
    }
    if (nvme_ns_media_ro(ns) || n->ocp || n->kpio_view) {
        NvmeIdNs id = ns->id_ns;

        if (nvme_ns_media_ro(ns)) {
            id.nsattr |= NVME_NSATTR_CWP;
        }
        id.kpios = nvme_kpio_ns_status(n, ns);
        id.nuse = cpu_to_le64(nvme_ns_nuse(n, ns));
        return dma_read_prp(n, (uint8_t *)&id, sizeof(id), prp1, prp2);
    }
    return dma_read_prp(n, (uint8_t *)&ns->id_ns, sizeof(NvmeIdNs), prp1, prp2);
}

/*
 * CNS 05h for the NVM Command Set. Without pif=2 it is all zero. With it,
 * every format with metadata reports the 64-bit guard (ELBAF PIF 10b),
 * and Linux then reads 16-byte PI tuples (CTRATT.ELBAS).
 */
QEMU_BUILD_BUG_ON(sizeof(FemuIdNsNvm) != NVME_IDENTIFY_DATA_SIZE);

/*
 * The extended formats of @id_ns. PIC: 16-bit guard with storage tag
 * (bit 0) and storage tag check read (bit 2), as NVM 1.2 Figure 118 asks
 * when a 64-bit guard format exists.
 */
static void nvme_fill_ns_nvm(FemuCtrl *n, const NvmeIdNs *id_ns,
                             FemuIdNsNvm *id)
{
    if (n->pif != 1 && n->pif != 2) {
        return;
    }
    id->pic = n->pif == 2 ? 0x05 : 0x03;
    for (int i = 0; i <= id_ns->nlbaf && i < 16; i++) {
        if (le16_to_cpu(id_ns->lbaf[i].ms) >= 16) {
            id->elbaf[i] = cpu_to_le32((uint32_t)n->pif << 7);
        }
    }
}

static uint16_t nvme_identify_ns_nvm(FemuCtrl *n, NvmeCmd *cmd,
                                     NvmeNamespace *ns)
{
    g_autofree FemuIdNsNvm *id = g_new0(FemuIdNsNvm, 1);
    NvmeIdNs caps;

    /* with no namespace, the formats the controller can make */
    if (!ns) {
        nvme_ns_common_identify(n, &caps);
    }
    nvme_fill_ns_nvm(n, ns ? &ns->id_ns : &caps, id);
    return dma_read_prp(n, (uint8_t *)id, sizeof(*id),
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

static uint16_t nvme_identify_ns_csi(FemuCtrl *n, NvmeCmd *cmd,
                                  bool present)
{
    NvmeNamespace *ns;
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint32_t nsid = le32_to_cpu(c->nsid);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    if (!present && nsid == NVME_NSID_BROADCAST &&
        nvme_ns_mgmt_cmds(n)) {
        if (c->csi != NVME_CSI_NVM) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        /* the extended formats of every namespace the pool can make */
        return nvme_identify_ns_nvm(n, cmd, NULL);
    }
    if (!nvme_nsid_valid(n, nsid) || nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    ns = present ? nvme_ns_allocated(n, nsid) : nvme_ns(n, nsid);
    if (unlikely(!ns)) {
        return nvme_rpt_empty_id_struct(n, cmd);
    }

    if (c->csi == NVME_CSI_NVM && nvme_csi_has_nvm_support(ns)) {
        return nvme_identify_ns_nvm(n, cmd, ns);
    } else if (c->csi == NVME_CSI_ZONED && ns->csi == NVME_CSI_ZONED) {
        /*
         * An Identify data structure is 4096 bytes. This transferred the
         * host's memory page size instead, which a guest sets through CC.MPS
         * and can raise above that whenever the controller advertises it,
         * reading past the end of the structure.
         */
        return dma_read_prp(n, (uint8_t *)ns->id_ns_zoned,
                            NVME_IDENTIFY_DATA_SIZE, prp1, prp2);
    } else if (c->csi == NVME_CSI_KV && ns->csi == NVME_CSI_KV) {
        return kvssd_identify_ns_csi(n, ns, cmd);
    } else if ((c->csi == NVME_CSI_SLM || c->csi == NVME_CSI_CP) &&
               ns->csi == c->csi) {
        return femu_csd_identify_ns(n, ns, cmd);
    }

    return NVME_INVALID_FIELD | NVME_DNR;
}

/*
 * A block erase sanitizes the whole subsystem, which here means every
 * namespace, and only block namespaces can be erased the way Format erases
 * them; the other modes keep geometry of their own. Offer it only then.
 */
bool nvme_can_sanitize(FemuCtrl *n)
{
    /*
     * A sanitize would erase the medium behind its CXL cache. Key Per I/O
     * takes choice b) of KPIO SSC 5.9: Sanitize fails while the SP is
     * owned (femu_opal_owned()).
     */
    if (n->cxl_dev || n->sriov_vf_nsid) {
        return false;
    }
    for (int i = 0; i < n->namespace_limit; i++) {
        if (!n->namespaces[i].allocated) {
            continue;
        }
        if (!NS_BBSSD(&n->namespaces[i]) && !NS_NOSSD(&n->namespaces[i])) {
            return false;
        }
    }
    return n->namespace_limit > 0;
}

static uint16_t nvme_identify_ctrl(FemuCtrl *n, NvmeCmd *cmd)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    NvmeIdCtrl id;

    /* assigned when the controller joins its subsystem, after realize */
    n->id_ctrl.cntlid = cpu_to_le16(n->cntlid);
    for (int i = 0; i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated && NS_ZNSSD(&n->namespaces[i])) {
            n->id_ctrl.oaes |= cpu_to_le32(NVME_AEC_ZDCN);
        }
    }

    /*
     * The capabilities are derived again for the answer, which keeps it in
     * step with logs 00h and 05h; the copy leaves the controller's own fields,
     * which the FTL reads, untouched.
     */
    id = n->id_ctrl;
    nvme_caps_id_ctrl(n, &id);

    return dma_read_prp(n, (uint8_t *)&id, sizeof(id), prp1, prp2);
}

static uint16_t nvme_identify_ctrl_csi(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    /* ZNS 1.2 Figure 61 */
    typedef struct NvmeIdCtrlZoned {
        uint8_t     zasl;
        uint8_t     rsvd1[31];
        uint32_t    ver;
        uint8_t     rsvd36[4060];
    } NvmeIdCtrlZoned;

    NvmeIdCtrlZoned id = {};

    QEMU_BUILD_BUG_ON(sizeof(NvmeIdCtrlZoned) != NVME_IDENTIFY_DATA_SIZE);
    QEMU_BUILD_BUG_ON(offsetof(NvmeIdCtrlZoned, ver) != 32);

    if (c->csi == NVME_CSI_NVM) {
        uint8_t nvm[NVME_IDENTIFY_DATA_SIZE] = {};

        /* WZSL, byte 1, in MDTS units: a hard limit with NVMWZSV clear */
        if (n->eol_admit &&
            nvme_io_effects(n, NVME_CSI_NVM, NVME_CMD_WRITE_ZEROES)) {
            nvm[1] = n->mdts;
        }
        if (!OCSSD(n)) {
            /*
             * AOCS.RALBAS, byte 18 bit 0: Get LBA Status serves action type
             * 02h wherever dispatch accepts the command.
             */
            if (nvme_admin_effects(n, NVME_ADM_CMD_GET_LBA_STATUS)) {
                nvm[18] |= 0x1;
            }
            /* VER, bytes 23:20 (NVM 1.1 Figure 120, mandatory) */
            stl_le_p(&nvm[20], NVME_NVM_SPEC_VER);
        }
        /* KPIOCAP, byte 16: KPIOS 1, KPIOSC 0 */
        nvm[16] = n->kpio ? 0x1 : 0;
        return dma_read_prp(n, nvm, sizeof(nvm), prp1, prp2);
    } else if (c->csi == NVME_CSI_ZONED) {
        id.zasl = n->zasl;
        if (!OCSSD(n)) {
            id.ver = cpu_to_le32(NVME_ZNS_SPEC_VER);
        }
        return dma_read_prp(n, (uint8_t *)&id, sizeof(id), prp1, prp2);
    } else if (c->csi == NVME_CSI_KV) {
        return kvssd_identify_ctrl_csi(n, cmd);
    } else if ((c->csi == NVME_CSI_SLM && CSD_SLM(n)) ||
               (c->csi == NVME_CSI_CP && CSD_CP(n))) {
        return femu_csd_identify_ctrl(n, cmd);
    }

    return NVME_INVALID_FIELD | NVME_DNR;
}

/*
 * The Format Index of CNS 09h and 0Ah, CDW11 bits 15:0, if it names a format
 * of this controller: at most the raw NLBAF (FEMU reports NULBAF 0). FEMU
 * offers these CNS values only with Namespace Management, where a host needs
 * them to pick a format for a new namespace.
 */
static bool nvme_identify_fmt_ok(FemuCtrl *n, NvmeCmd *cmd, NvmeIdNs *caps)
{
    uint16_t fidx = le32_to_cpu(cmd->cdw11) & 0xffff;

    if (!nvme_ns_mgmt_cmds(n)) {
        return false;
    }
    nvme_ns_common_identify(n, caps);
    return fidx <= caps->nlbaf;
}

/* CNS 09h: the Identify Namespace fields that hold for a format index */
static uint16_t nvme_identify_fmt_nvm(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    NvmeIdNs id;

    if (c->csi != NVME_CSI_NVM || !nvme_identify_fmt_ok(n, cmd, &id)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    return dma_read_prp(n, (uint8_t *)&id, sizeof(id), prp1, prp2);
}

/*
 * CNS 0Ah with CSI 00h: the NVM Command Set specific structure for a format
 * index, with the same extended formats as CNS 05h.
 */
static uint16_t nvme_identify_fmt_csi_nvm(FemuCtrl *n, NvmeCmd *cmd)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    g_autofree FemuIdNsNvm *id = g_new0(FemuIdNsNvm, 1);
    NvmeIdNs caps;

    if (!nvme_identify_fmt_ok(n, cmd, &caps)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    nvme_fill_ns_nvm(n, &caps, id);
    return dma_read_prp(n, (uint8_t *)id, sizeof(*id), prp1, prp2);
}

static uint16_t nvme_identify_nslist(FemuCtrl *n, NvmeCmd *cmd,
                                  bool present)
{
    NvmeNamespace *ns;
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint32_t min_nsid = le32_to_cpu(c->nsid);
    uint8_t list[NVME_IDENTIFY_DATA_SIZE] = {};
    static const int data_len = sizeof(list);
    uint32_t *list_ptr = (uint32_t *)list;
    int i, j = 0;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    /*
     * Both 0xffffffff (NVME_NSID_BROADCAST) and 0xfffffffe are invalid values
     * since the Active Namespace ID List should return namespaces with ids
     * *higher* than the NSID specified in the command. This is also specified
     * in the spec (NVM Express v1.3d, Section 5.15.4).
     */
    if (min_nsid >= NVME_NSID_BROADCAST - 1) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    for (i = 1; i <= n->namespace_limit; i++) {
        ns = present ? nvme_ns_allocated(n, i) : nvme_ns(n, i);
        if (!ns) {
            continue;
        }
        if (ns->id <= min_nsid) {
            continue;
        }
        list_ptr[j++] = cpu_to_le32(ns->id);
        if (j == data_len / sizeof(uint32_t)) {
            break;
        }
    }

    return dma_read_prp(n, list, data_len, prp1, prp2);
}

static uint16_t nvme_identify_nslist_csi(FemuCtrl *n, NvmeCmd *cmd,
                                  bool present)
{
    NvmeNamespace *ns;
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint32_t min_nsid = le32_to_cpu(c->nsid);
    uint8_t list[NVME_IDENTIFY_DATA_SIZE] = {};
    static const int data_len = sizeof(list);
    uint32_t *list_ptr = (uint32_t *)list;
    int i, j = 0;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    if (min_nsid >= NVME_NSID_BROADCAST - 1) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    /*
     * A set that is not supported is refused, and for the active list
     * (5.2.13.2.7, not 1Ah) also one that is not enabled. The one
     * combination FEMU offers enables every set when CC.CSS selects by CSI,
     * and only NVM under CC.CSS 000b.
     */
    if (!nvme_csi_supported(n, c->csi)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!present && NVME_CC_CSS(n->bar.cc) != NVME_CC_CSS_CSI &&
        (c->csi != NVME_CSI_NVM ||
         NVME_CC_CSS(n->bar.cc) == NVME_CC_CSS_ADMIN_ONLY)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    for (i = 1; i <= n->namespace_limit; i++) {
        ns = present ? nvme_ns_allocated(n, i) : nvme_ns(n, i);
        if (!ns) {
            continue;
        }
        if (ns->id <= min_nsid || c->csi != ns->csi) {
            continue;
        }
        list_ptr[j++] = cpu_to_le32(ns->id);
        if (j == data_len / sizeof(uint32_t)) {
            break;
        }
    }

    return dma_read_prp(n, list, data_len, prp1, prp2);
}

/*
 * A namespace with no EUI64 or NGUID needs a UUID of its own (Base 2.3,
 * 4.7.1.4), and one that survives a restart. Derive it from the serial number
 * and the namespace ID: RFC 9562 version 8, from a SHA-256 of the two.
 */
static void nvme_ns_uuid(FemuCtrl *n, NvmeNamespace *ns, uint8_t *uuid)
{
    g_autofree char *name = g_strdup_printf("%.20s:%u", n->id_ctrl.sn,
                                            ns->id);
    GChecksum *ck = g_checksum_new(G_CHECKSUM_SHA256);
    guint8 digest[32];
    gsize len = sizeof(digest);

    /* Boot namespaces retain the original serial/NSID identity. */
    if (ns->creation_generation) {
        char *created = g_strdup_printf("%s:%" PRIu64, name,
                                       ns->creation_generation);

        g_free(name);
        name = created;
    }
    g_checksum_update(ck, (const guchar *)name, strlen(name));
    g_checksum_get_digest(ck, digest, &len);
    g_checksum_free(ck);

    memcpy(uuid, digest, NVME_NIDL_UUID);
    uuid[6] = (uuid[6] & 0x0f) | 0x80;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
}

/*
 * NUSE. With ocp it counts the blocks that hold data: a write allocates a
 * block, a deallocate frees it (OCP 2.7 NUSE-1 forbids a fixed value).
 * Otherwise it is the capacity, as every block counts as in use.
 */
/*
 * Pollers set and clear bits of ns->util with atomic operations, so each
 * word is read atomically too. The sum is a snapshot that may lag writes
 * still in flight, as NUSE may.
 */
uint64_t nvme_ns_nuse(FemuCtrl *n, NvmeNamespace *ns)
{
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint64_t words = BITS_TO_LONGS(nsze);
    uint64_t sum = 0;

    if (!n->ocp || !ns->util) {
        return le64_to_cpu(ns->id_ns.nuse);
    }
    for (uint64_t i = 0; i < words; i++) {
        unsigned long w = qatomic_read(&ns->util[i]);

        if (i == words - 1 && nsze % BITS_PER_LONG) {
            w &= BITMAP_LAST_WORD_MASK(nsze);
        }
        sum += ctpopl(w);
    }
    return sum;
}

/*
 * The I/O Command Set Independent Identify Namespace structure (CNS 08h,
 * Base 2.3, Figure 335), mandatory with the command sets FEMU offers. Linux
 * asks for it first and takes readiness, sharing and the endurance group from
 * it, so NRDY has to be set.
 */
/* the UUIDs of the UUID List (CNS 17h), in the byte order of the list */
static const uint8_t nvme_ocp_uuid[16] = {
    0xc1, 0x94, 0xd5, 0x5b, 0xe0, 0x94, 0x47, 0x94,
    0xa2, 0x1d, 0x29, 0x99, 0x8f, 0x56, 0xbe, 0x6f,
};
/* 2ff92965-47be-4ce0-923d-649d30079203: the FEMU counter page (C0h) */
static const uint8_t nvme_femu_uuid[16] = {
    0x2f, 0xf9, 0x29, 0x65, 0x47, 0xbe, 0x4c, 0xe0,
    0x92, 0x3d, 0x64, 0x9d, 0x30, 0x07, 0x92, 0x03,
};

/*
 * UUID List (CNS 17h, Base 2.1, 5.1.13.2.17), with ocp=on only: entry 1 is
 * the OCP UUID and entry 2 the FEMU one. An entry is 32 bytes, the first at
 * byte 32, and its UUID is at byte 16 of it.
 */
static uint16_t nvme_identify_uuid_list(FemuCtrl *n, NvmeCmd *cmd)
{
    uint8_t list[NVME_IDENTIFY_DATA_SIZE] = {};

    if (!n->ocp) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    memcpy(&list[32 + 16], nvme_ocp_uuid, sizeof(nvme_ocp_uuid));
    memcpy(&list[64 + 16], nvme_femu_uuid, sizeof(nvme_femu_uuid));
    return dma_read_prp(n, list, sizeof(list), le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

static uint16_t nvme_identify_ns_cs_indep(FemuCtrl *n, NvmeCmd *cmd,
                                          bool present)
{
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    uint8_t id[NVME_IDENTIFY_DATA_SIZE] = {};
    NvmeNamespace *ns;

    if (!nsid || (nsid != NVME_NSID_BROADCAST && !nvme_nsid_valid(n, nsid))) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /* CNS 1Fh, mandatory with Namespace Management from 2.1 (5.2.13.2.20) */
    if (present && nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    if (nsid == NVME_NSID_BROADCAST) {
        ns = NULL;
    } else {
        ns = present ? nvme_ns_allocated(n, nsid) : nvme_ns(n, nsid);
    }
    if (ns) {
        id[0] = n->vwc ? 0 : 1 << 5;        /* NSFEAT.VWCNP */
        id[1] = ns->id_ns.nmic;
        id[2] = ns->id_ns.rescap;
        id[3] = ns->id_ns.fpi;
        /* ANAGRPID: Linux reads the group from this structure */
        memcpy(&id[4], &ns->id_ns.anagrpid, 4);
        if (nvme_ns_media_ro(ns)) {
            id[8] = NVME_NSATTR_CWP;        /* NSATTR */
        }
        /* NSFEAT.RMEDIA for the namespaces of a rotational group */
        if (nvme_subsys_rotational(n->subsys) &&
            le16_to_cpu(ns->id_ns.endgid) == 1) {
            id[0] |= 1 << 4;
        }
        stw_le_p(&id[10], le16_to_cpu(ns->id_ns.nvmsetid));
        stw_le_p(&id[12], le16_to_cpu(ns->id_ns.endgid));
        id[14] = 0x1;                       /* NSTAT.NRDY */
        /* KPIOS, byte 15; MAXKT, bytes 17:16, valid with KPIOENS only */
        id[15] = nvme_kpio_ns_status(n, ns);
        if (id[15] & 0x1) {
            stw_le_p(&id[16], MAX(femu_kpio_ns_view(n, ns)->ntags, 1) - 1);
        }
        /* one Reachability Group holds every namespace (Base 8.1.21) */
        if (CSD_SLM(n)) {
            stl_le_p(&id[20], 1);           /* RGRPID */
        }
    }

    return dma_read_prp(n, id, sizeof(id), le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

static uint16_t nvme_identify_ns_descr_list(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeNamespace *ns;
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint32_t nsid = le32_to_cpu(c->nsid);
    uint8_t list[NVME_IDENTIFY_DATA_SIZE] = {};
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    struct data {
        struct {
            NvmeIdNsDescr hdr;
            uint8_t v[NVME_NIDL_UUID];
        } uuid;
        struct {
            NvmeIdNsDescr hdr;
            uint8_t v;
        } csi;
    };

    struct data *ns_descrs = (struct data *)list;

    if (!nvme_nsid_valid(n, nsid) || nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    ns = nvme_ns(n, nsid);
    if (unlikely(!ns)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    ns_descrs->uuid.hdr.nidt = NVME_NIDT_UUID;
    ns_descrs->uuid.hdr.nidl = NVME_NIDL_UUID;
    nvme_ns_uuid(nvme_ns_shared(n) ? ns->ctrl : n, ns,
                 ns_descrs->uuid.v);

    ns_descrs->csi.hdr.nidt = NVME_NIDT_CSI;
    ns_descrs->csi.hdr.nidl = NVME_NIDL_CSI;
    ns_descrs->csi.v = ns->csi;

    return dma_read_prp(n, list, sizeof(list), prp1, prp2);
}

static uint16_t nvme_identify_cmd_set(FemuCtrl *n, NvmeCmd *cmd)
{
    uint8_t list[NVME_IDENTIFY_DATA_SIZE] = {};
    static const int data_len = sizeof(list);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    NVME_SET_CSI(*list, NVME_CSI_NVM);
    NVME_SET_CSI(*list, NVME_CSI_ZONED);
    NVME_SET_CSI(*list, NVME_CSI_KV);
    if (CSD_SLM(n)) {
        NVME_SET_CSI(*list, NVME_CSI_SLM);
    }
    if (CSD_CP(n)) {
        NVME_SET_CSI(*list, NVME_CSI_CP);
    }

    return dma_read_prp(n, list, data_len, prp1, prp2);
}

static uint16_t nvme_identify_ctrl_list(FemuCtrl *n, NvmeCmd *cmd,
                                        bool attached)
{
    uint16_t list[2048] = { 0 };
    uint16_t min = le32_to_cpu(cmd->cdw10) >> 16;
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    NvmeNamespace *ns;
    uint16_t count = 0;

    if (!nvme_ns_mgmt_supported(n)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (attached) {
        if (nsid == NVME_NSID_BROADCAST) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        ns = nvme_ns_allocated(n, nsid);
        if (!ns) {
            return (nvme_nsid_valid(n, nsid) ? NVME_INVALID_FIELD :
                    NVME_INVALID_NSID) | NVME_DNR;
        }
        if (nvme_ns_shared(n)) {
            for (uint32_t i = min; i < NVME_MAX_CONTROLLERS; i++) {
                FemuCtrl *ctrl = nvme_subsys_ctrl(n->subsys, i);

                if (ctrl && nvme_ns_attached(ctrl, ns)) {
                    list[++count] = cpu_to_le16(i);
                }
            }
        } else if (ns->attached && n->cntlid >= min) {
            list[++count] = cpu_to_le16(n->cntlid);
        }
    } else if (n->subsys) {
        for (uint32_t i = min; i < NVME_MAX_CONTROLLERS; i++) {
            if (nvme_subsys_ctrl(n->subsys, i)) {
                list[++count] = cpu_to_le16(i);
            }
        }
    } else if (n->cntlid >= min) {
        list[++count] = cpu_to_le16(n->cntlid);
    }
    list[0] = cpu_to_le16(count);
    return dma_read_prp(n, (uint8_t *)list, sizeof(list),
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/*
 * Endurance Group List (CNS 19h): the groups this controller can reach whose
 * identifier is at least the one in CDW11 bits 15:0. A controller in a
 * subsystem has one group, 1; one without a subsystem reports no groups in
 * CTRATT, so it does not take this CNS.
 */
static uint16_t nvme_identify_endgrp_list(FemuCtrl *n, NvmeCmd *cmd)
{
    uint16_t list[2048] = { 0 };
    uint16_t min = le32_to_cpu(cmd->cdw11) & 0xffff;

    if (!n->subsys) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (min <= 1) {
        list[0] = cpu_to_le16(1);
        list[1] = cpu_to_le16(1);
    }
    return dma_read_prp(n, (uint8_t *)list, sizeof(list),
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

uint16_t nvme_identify(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    /* CNS is bits 7:0; the controller identifier sits above it */
    uint32_t cns  = le32_to_cpu(c->cns) & 0xff;

    switch (cns) {
    case NVME_ID_CNS_NS_CTRL_LIST:
        return nvme_identify_ctrl_list(n, cmd, true);
    case NVME_ID_CNS_CTRL_LIST:
        return nvme_identify_ctrl_list(n, cmd, false);
    case NVME_ID_CNS_PRIMARY_CTRL_CAP:
        return femu_sriov_identify_pri_cap(n, cmd);
    case NVME_ID_CNS_SECONDARY_CTRL_LIST:
        return femu_sriov_identify_sec_list(n, cmd);
    case NVME_ID_CNS_NS_CS_INDEP:
        return nvme_identify_ns_cs_indep(n, cmd, false);
    case NVME_ID_CNS_NS_CS_INDEP_PRESENT:
        return nvme_identify_ns_cs_indep(n, cmd, true);
    case NVME_ID_CNS_NS:
        return nvme_identify_ns(n, cmd, false);
    case NVME_ID_CNS_NS_PRESENT:
        return nvme_identify_ns(n, cmd, true);
    case NVME_ID_CNS_CS_NS:
        return nvme_identify_ns_csi(n, cmd, false);
    case NVME_ID_CNS_CS_NS_PRESENT:
        return nvme_identify_ns_csi(n, cmd, true);
    case NVME_ID_CNS_CTRL:
        return nvme_identify_ctrl(n, cmd);
    case NVME_ID_CNS_CS_CTRL:
        return nvme_identify_ctrl_csi(n, cmd);
    case NVME_ID_CNS_NS_FMT:
        return nvme_identify_fmt_nvm(n, cmd);
    case NVME_ID_CNS_CS_NS_FMT:
        /*
         * Identify for a Format Index: CDW11 names the format, and NSID is
         * not used (KV 1.1 Figure 40), so any NSID gets the same reply.
         */
        if (c->csi == NVME_CSI_KV) {
            for (int i = 0; i < n->namespace_limit; i++) {
                if (n->namespaces[i].allocated &&
                    NS_KVSSD(&n->namespaces[i])) {
                    return kvssd_identify_ns_csi_fmt(n, &n->namespaces[i],
                                                     cmd);
                }
            }
        } else if (c->csi == NVME_CSI_NVM) {
            return nvme_identify_fmt_csi_nvm(n, cmd);
        }
        return NVME_INVALID_FIELD | NVME_DNR;
    case NVME_ID_CNS_NS_ACTIVE_LIST:
        return nvme_identify_nslist(n, cmd, false);
    case NVME_ID_CNS_NS_PRESENT_LIST:
        return nvme_identify_nslist(n, cmd, true);
    case NVME_ID_CNS_CS_NS_ACTIVE_LIST:
        return nvme_identify_nslist_csi(n, cmd, false);
    case NVME_ID_CNS_CS_NS_PRESENT_LIST:
        return nvme_identify_nslist_csi(n, cmd, true);
    case NVME_ID_CNS_NS_DESCR_LIST:
        return nvme_identify_ns_descr_list(n, cmd);
    case NVME_ID_CNS_NVMSET_LIST:
        return femu_plm_nvmset_list(n, cmd);
    case NVME_ID_CNS_IO_COMMAND_SET:
        return nvme_identify_cmd_set(n, cmd);
    case NVME_ID_CNS_ENDGRP_LIST:
        return nvme_identify_endgrp_list(n, cmd);
    case NVME_ID_CNS_UUID_LIST:
        return nvme_identify_uuid_list(n, cmd);
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

/* true when some namespace answers the key-value command set */
/*
 * The value a feature has before the host changes it: what realize set, so
 * Select = Default agrees with the first Get after a reset.
 */
/*
 * Flexible Data Placement (1Dh) names an endurance group, and a subsystem has
 * exactly one, identifier 1. Dword 0 holds FDPE and the configuration index,
 * which is always 0 (Base 2.3, 5.2.26.1.20).
 */
uint16_t nvme_get_feature_fdp(FemuCtrl *n, uint32_t dw11, bool dflt,
                                     uint32_t *result)
{
    if (!n->subsys || (dw11 & 0xffff) != 1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    *result = !dflt && n->subsys->endgrp.fdp.enabled ? 1 : 0;
    return NVME_SUCCESS;
}
