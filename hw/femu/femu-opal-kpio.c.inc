/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * FEMU TCG Key Per I/O SSC 1.00: the Key Per I/O SP and its Admin SP
 * rows. Included by femu-opal.c. The kpio profile has the Admin SP and
 * the Key Per I/O SP and no Locking SP, so the KPIO SP Admin1 (UID
 * 0000000900010001, the same UID as Locking SP Admin1) uses the engine
 * slot FEMU_OPAL_AU_LSP_ADMIN1.
 */

/* data_removal_mechanism values (KPIO Table 40) */
#define KPIO_DRM_BLOCK_ERASE    1

/* reset_types bit of a Power Cycle */
#define KPIO_LOR_POWER          (1u << FEMU_OPAL_RESET_POWER)

/* the second SP of the profile: KPIO SP or Locking SP */
static uint64_t sp2_uid(const FemuOpal *o)
{
    return o->cfg.kpio ? UID_SP_KPIO : UID_SP_LOCKING;
}

/* the life cycle state of the second SP in @sp */
static uint8_t sp2_life(const FemuOpal *o, const FemuOpalSp *sp)
{
    return o->cfg.kpio ? sp->kpio.life : sp->lsp_life;
}

/* Total Number of Key Tags Supported: kpio_total, or rows x tags */
static uint32_t kpio_total(const FemuOpal *o)
{
    return o->cfg.kpio_total ? o->cfg.kpio_total :
           (uint32_t)o->cfg.kpio_rows * o->cfg.kpio_tags;
}

/* KEK row UID of row @r: KeyEncryptionKey1 is 0000120200010001 */
static uint64_t kpio_kek_uid(int r)
{
    return 0x0000120200010001ull + r;
}

/*
 * The Key Per I/O SP as it leaves the factory (KPIO Tables 53, 56, 58,
 * 60) and an empty key cache. KPIO Scope is 0, so no row is managed.
 */
/* the payload status of a Clear response (KPIO Tables 16 and 19) */
#define KPIO_CLR_OK             0
#define KPIO_CLR_CMDLOCKED      2
#define KPIO_CLR_INVALID_TAG    3
#define KPIO_CLR_NOT_MANAGED    4
#define KPIO_NSID_ALL           0xFFFFFFFFu

/*
 * Clear Single MEK (@code 3) and Clear All MEKs (@code 4), KPIO 3.2.4 and
 * 3.2.5. An IF error gives no response. Else *st gets the payload status.
 * The checks follow the order of the SSC text. A Clear All with NSID
 * FFFFFFFFh and no managed namespace succeeds.
 */
static FemuOpalIf kpio_clear(FemuOpal *o, uint32_t code, uint32_t nsid,
                             const uint8_t *buf, uint32_t len, uint32_t *st)
{
    const FemuKpioTs *k = &committed(o)->kpio;
    bool all = code == MGMT_CLEAR_ALL;
    uint16_t tag;
    int r;

    if (k->life != FEMU_OPAL_LIFE_MANUFACTURED) {
        return FEMU_OPAL_IF_DENIED;
    }
    if (nsid == 0 || (!all && (nsid == KPIO_NSID_ALL || len < 10)) ||
        (nsid != KPIO_NSID_ALL && nsid > o->cfg.kpio_rows)) {
        return FEMU_OPAL_IF_INVALID;
    }
    if (nsid == KPIO_NSID_ALL) {
        if (!k->clear_all) {
            *st = KPIO_CLR_CMDLOCKED;
            return FEMU_OPAL_IF_GOOD;
        }
        for (r = 0; r < o->cfg.kpio_rows; r++) {
            if (k->kta[r].managed && k->kta[r].ntags) {
                memset(o->kid[r], 0, sizeof(o->kid[r]));
            }
        }
        *st = KPIO_CLR_OK;
        return FEMU_OPAL_IF_GOOD;
    }
    r = nsid - 1;
    if (!k->kta[r].managed) {
        *st = KPIO_CLR_NOT_MANAGED;
        return FEMU_OPAL_IF_GOOD;
    }
    if (all) {
        if (!k->clear_all) {
            *st = KPIO_CLR_CMDLOCKED;
            return FEMU_OPAL_IF_GOOD;
        }
        memset(o->kid[r], 0, sizeof(o->kid[r]));
        *st = KPIO_CLR_OK;
        return FEMU_OPAL_IF_GOOD;
    }
    tag = get16(buf + 8);
    if (tag >= k->kta[r].ntags || !o->kid[r][tag]) {
        *st = KPIO_CLR_INVALID_TAG;
    } else if (!k->clear_single) {
        *st = KPIO_CLR_CMDLOCKED;
    } else {
        o->kid[r][tag] = 0;
        *st = KPIO_CLR_OK;
    }
    return FEMU_OPAL_IF_GOOD;
}

/*
 * A TCG reset of @type on an owned KPIO SP. A lock that is enabled and
 * lists @type in its LockOnReset becomes True (KPIO 4.3.5.1.9, 4.3.5.3.6).
 * Only a Power Cycle clears the MEK slots (KPIO 5.6.1).
 */
static void kpio_reset(FemuOpal *o, int type)
{
    FemuKpioTs *k = &o->sp.kpio;
    int r;

    if (!o->cfg.kpio || k->life != FEMU_OPAL_LIFE_MANUFACTURED) {
        return;
    }
    if (k->ifl_en && (k->ifl_lor & (1u << type))) {
        k->ifl = true;
    }
    for (r = 0; r < o->cfg.kpio_rows; r++) {
        if (k->kek[r].ale && (k->kek[r].lor & (1u << type))) {
            k->kek[r].al = true;
        }
    }
    if (type == FEMU_OPAL_RESET_POWER) {
        memset(o->kid, 0, sizeof(o->kid));
    }
}

static void kpio_factory(FemuOpal *o)
{
    FemuKpioTs *k = &o->sp.kpio;
    int r;

    memset(k, 0, sizeof(*k));
    k->life = FEMU_OPAL_LIFE_INACTIVE;
    k->clear_single = true;
    k->clear_all = true;
    k->ifl_lor = KPIO_LOR_POWER;
    k->drm = KPIO_DRM_BLOCK_ERASE;
    for (r = 0; r < ARRAY_SIZE(k->ace_expr); r++) {
        k->ace_expr[r] = EXPR_ADMINS;
    }
    for (r = 0; r < o->cfg.kpio_rows; r++) {
        k->kta[r].ntags = MIN(o->cfg.kpio_tags,
                              kpio_total(o) / o->cfg.kpio_rows);
        k->kek[r].lor = KPIO_LOR_POWER;
        k->kek[r].nallowed = 1;
        k->kek[r].allowed[0] = kpio_kek_uid(r);
    }
    for (int i = FEMU_OPAL_AU_LSP_ADMIN1; i < FEMU_OPAL_AU_COUNT; i++) {
        memset(&o->sp.au[i], 0, sizeof(o->sp.au[i]));
        memset(&o->sp.au_cn[i], 0, sizeof(o->sp.au_cn[i]));
        o->tries[i] = 0;
    }
    o->sp.au[FEMU_OPAL_AU_LSP_ADMIN1].enabled = true;
    mpa_wipe(o->kek, sizeof(o->kek));
    memset(o->kid, 0, sizeof(o->kid));
}

/*
 * Remove the data of every managed namespace (KPIO 5.1.2.2): the device
 * deallocates the range. The MEK slots go with kpio_factory().
 */
static void kpio_remove_managed(FemuOpal *o)
{
    int r;

    for (r = 0; r < o->cfg.kpio_rows; r++) {
        if (o->sp.kpio.kta[r].managed && o->cfg.kpio_remove) {
            o->cfg.kpio_remove(o->cfg.opaque, r);
        }
    }
}

/*
 * Level 0 of the kpio profile after the TPer descriptor (KPIO 3.1.1):
 * SIIS 0005h, Key Per I/O 0305h, Block SID 0402h and Supported Data
 * Removal Mechanism 0404h. There is no Locking SP, so no 0002h or 0203h.
 * @d is the start of the response, @p the next descriptor.
 */
static uint32_t kpio_level0_rest(const FemuOpal *o, uint8_t *d, uint8_t *p,
                                 uint8_t *buf, uint32_t cap)
{
    const FemuOpalSp *sp = committed(o);

    /* SIIS 0005h (SIIS 3.6): revision 1.20 */
    put16(p, 0x0005);
    p[2] = 0x10;
    p[3] = 0x0c;
    p[4] = 0x20;
    p += 16;

    /* Key Per I/O SSC 0305h (KPIO 3.1.1.3, Table 4) */
    put16(p, 0x0305);
    p[2] = 0x10;                        /* version 1, SSC minor 0 */
    p[3] = 0x2c;
    put16(p + 4, FEMU_OPAL_COMID);
    put16(p + 6, 1);
    put16(p + 8, FEMU_OPAL_COMID_KMIP);
    put16(p + 10, 1);
    p[12] = 0x00;                       /* initial SID PIN = MSID PIN */
    p[13] = 0x00;                       /* Revert: SID PIN = MSID PIN */
    put16(p + 14, 1);                   /* KPIO SP Admin authorities */
    p[16] = (sp->kpio.life != FEMU_OPAL_LIFE_INACTIVE ? 0x01 : 0);
    put16(p + 17, FEMU_OPAL_KPIO_UID_MAX);
    p[19] = 0x01;                       /* KMIP formatted key injection */
    p[21] = 0x01;                       /* NIST AES-KW */
    p[23] = 0x01;                       /* AES-256 wrapping key */
    p[27] = 0x01;                       /* plaintext KEK provisioning */
    put32(p + 32, o->cfg.kpio_rows);    /* KEKs */
    put32(p + 36, kpio_total(o));
    put16(p + 40, o->cfg.kpio_tags);
    p += 48;

    /* Block SID Authentication 0402h (Block SID 3.1): no Freeze */
    put16(p, 0x0402);
    p[2] = 0x20;
    p[3] = 0x0c;
    p[4] = (pin_eq(&sp->au[FEMU_OPAL_AU_SID].pin, &o->cfg.msid) ? 0 : 1) |
           (o->sid_blocked ? 2 : 0);
    p[5] = o->sid_block_hw;
    p += 16;

    /* Supported Data Removal Mechanism 0404h (KPIO 4.2.7.1): Block Erase */
    put16(p, 0x0404);
    p[2] = 0x20;
    p[3] = 0x20;
    p[6] = 1u << KPIO_DRM_BLOCK_ERASE;
    p += 36;

    put32(d, (p - d) - 4);
    memcpy(buf, d, MIN(cap, (uint32_t)(p - d)));
    return p - d;
}

/*
 * Namespace Level 0 (KPIO 3.1.2.3): the header and descriptor 040Ah of
 * one namespace, with no session. NSID FFFFFFFFh gets the header alone;
 * any other NSID that is not allocated is an invalid parameter.
 */
static FemuOpalIf kpio_ns_level0(const FemuOpal *o, uint32_t nsid,
                                 uint8_t *buf, uint32_t cap)
{
    uint8_t d[48 + 32] = { 0 };
    uint32_t n = 48;

    if (nsid != KPIO_NSID_ALL && (nsid == 0 || nsid > o->cfg.kpio_rows)) {
        return FEMU_OPAL_IF_INVALID;
    }
    put32(d + 4, 1);                    /* revision */
    if (nsid != KPIO_NSID_ALL) {
        const FemuKpioKta *t = &committed(o)->kpio.kta[nsid - 1];

        put16(d + 48, 0x040a);
        d[50] = 0x10;
        d[51] = 0x1c;
        d[52] = t->managed ? 0x01 : 0;
        put16(d + 53, t->ntags);
        n += 32;
    }
    put32(d, n - 4);
    memcpy(buf, d, MIN(cap, n));
    return FEMU_OPAL_IF_GOOD;
}

/* ---- Key Per I/O SP tables (KPIO 4.3) ---- */

#define UID_T_KTA           0x0000120100000000ull
#define UID_KTA1            0x0000120100000001ull
#define UID_T_KEK           0x0000120200000000ull
#define UID_KEK_NULL        0x0000120200000001ull
#define UID_KEK_PKI         0x0000120200000002ull
#define UID_KEK1            0x0000120200010001ull
#define UID_KPIOPOL         0x0000120300000001ull
#define UID_KPIO_CPIN_ADMIN1 0x0000000B00010001ull

/* KPIO SP ACEs (KPIO Table 51) */
#define UID_ACE_ANYBODY_GET_CN  0x0000000800000003ull
#define UID_ACE_ADMINS_SET_CN   0x0000000800000004ull
#define UID_ACE_AUTH_GET_ALL    0x0000000800039000ull
#define UID_ACE_CPIN_GET_NOPIN  0x000000080003A000ull
#define UID_ACE_POL_SET         0x0000000800060001ull
#define UID_ACE_POL_GET         0x0000000800060002ull
#define UID_ACE_KTA_SET         0x0000000800061001ull
#define UID_ACE_KTA_GET         0x0000000800061002ull
#define UID_ACE_KEK_SET         0x0000000800062001ull
#define UID_ACE_KEK_GET         0x0000000800062002ull

/* the objects of the KPIO SP that FEMU keeps */
typedef enum {
    KO_NONE,
    KO_POL,
    KO_KTA,
    KO_KEK,
    KO_KEK_NULL,
    KO_CPIN,
    KO_AUTH,
    KO_SPINFO,
    KO_TABLE,
    KO_TMPL,
    KO_METHOD,
    KO_ACE,
} KpioObj;

/* the Table table of the KPIO SP (KPIO Table 45): no optional rows */
static const struct {
    uint32_t t;
    const char *name;
} kpio_tables[] = {
    { 0x0001, "Table" }, { 0x0002, "SPInfo" }, { 0x0003, "SPTemplates" },
    { 0x0006, "MethodID" }, { 0x0007, "AccessControl" }, { 0x0008, "ACE" },
    { 0x0009, "Authority" }, { 0x000B, "C_PIN" },
    { 0x1201, "KeyTagAllocation" }, { 0x1202, "KeyEncryptionKey" },
    { 0x1203, "KPIOPolicies" },
};

/* the MethodID rows (KPIO Table 49) */
static const struct {
    uint64_t uid;
    const char *name;
} kpio_methods[] = {
    { UID_M_NEXT, "Next" }, { UID_M_GETACL, "GetACL" },
    { UID_M_GET, "Get" }, { UID_M_SET, "Set" },
    { UID_M_AUTHENTICATE, "Authenticate" }, { UID_M_RANDOM, "Random" },
};

/*
 * The ACE rows (KPIO Table 51): BooleanExpr and Columns. A set index
 * (0 to 3) names the slot in ace_expr[] of a row a host may Set.
 */
static const struct {
    uint64_t uid;
    const char *name;
    uint32_t expr;
    uint32_t cols;              /* COLS_ALL: All */
    int8_t set;
} kpio_aces[] = {
    { 0x0000000800000001ull, "ACE_Anybody", EXPR_ANYBODY, COLS_ALL, -1 },
    { 0x0000000800000002ull, "ACE_Admin", EXPR_ADMINS, COLS_ALL, -1 },
    { 0x0000000800000003ull, "ACE_Anybody_Get_CommonName", EXPR_ANYBODY,
      1u | 1u << 2, -1 },
    { 0x0000000800000004ull, "ACE_Admins_Set_CommonName", EXPR_ADMINS,
      1u << 2, -1 },
    { 0x0000000800038000ull, "ACE_ACE_Get_All", EXPR_ADMINS, COLS_ALL, 0 },
    { 0x0000000800038001ull, "ACE_ACE_Set_BooleanExpression", EXPR_ADMINS,
      1u << 3, -1 },
    { 0x0000000800039000ull, "ACE_Authority_Get_All", EXPR_ADMINS,
      COLS_ALL, 1 },
    { 0x0000000800039001ull, "ACE_Authority_Set_Enabled", EXPR_ADMINS,
      1u << 5, -1 },
    { 0x000000080003A000ull, "ACE_C_PIN_Admins_Get_All_NOPIN", EXPR_ADMINS,
      1u | COLS(4, 7), -1 },
    { 0x000000080003A001ull, "ACE_C_PIN_Admins_Set_PIN", EXPR_ADMINS,
      1u << 3, -1 },
    { 0x0000000800060001ull, "ACE_KPIOPolicies_Admin_Set", EXPR_ADMINS,
      COLS(1, 8), -1 },
    { 0x0000000800060002ull, "ACE_KPIOPolicies_Admin_Get", EXPR_ADMINS,
      COLS_ALL, -1 },
    { 0x0000000800061001ull, "ACE_KeyTagAllocation_Admin_Set", EXPR_ADMINS,
      COLS(4, 6), -1 },
    { 0x0000000800061002ull, "ACE_KeyTagAllocation_Admin_Get", EXPR_ADMINS,
      COLS_ALL, -1 },
    { 0x0000000800062001ull, "ACE_KeyEncryptionKey_Admin_Set", EXPR_ADMINS,
      COLS(3, 6), -1 },
    { 0x0000000800062002ull, "ACE_KeyEncryptionKey_Admin_Get", EXPR_ADMINS,
      1u | COLS(3, 6), -1 },
    { 0x000000080003FC00ull, "ACE_DataStore_Get_All", EXPR_ADMINS,
      COLS_ALL, 2 },
    { 0x000000080003FC01ull, "ACE_DataStore_Set_All", EXPR_ADMINS,
      COLS_ALL, 3 },
};

static int kpio_find(uint64_t uid, int kind)
{
    int i;

    switch (kind) {
    case KO_TABLE:
        for (i = 0; i < ARRAY_SIZE(kpio_tables); i++) {
            if (uid == UID_TABLE(kpio_tables[i].t)) {
                return i;
            }
        }
        break;
    case KO_METHOD:
        for (i = 0; i < ARRAY_SIZE(kpio_methods); i++) {
            if (uid == kpio_methods[i].uid) {
                return i;
            }
        }
        break;
    case KO_ACE:
        for (i = 0; i < ARRAY_SIZE(kpio_aces); i++) {
            if (uid == kpio_aces[i].uid) {
                return i;
            }
        }
        break;
    }
    return -1;
}

/* the BooleanExpr of ACE row @i, with a host Set applied */
static uint32_t kpio_ace_expr(const FemuOpal *o, int i)
{
    return kpio_aces[i].set < 0 ? kpio_aces[i].expr :
           o->sp.kpio.ace_expr[kpio_aces[i].set];
}

#define BITS(lo, hi)    ((2u << (hi)) - (1u << (lo)))

static int kpio_kta_row(const FemuOpal *o, uint64_t uid)
{
    return uid >= UID_KTA1 && uid - UID_KTA1 < o->cfg.kpio_rows ?
           (int)(uid - UID_KTA1) : -1;
}

static int kpio_kek_row(const FemuOpal *o, uint64_t uid)
{
    return uid >= UID_KEK1 && uid - UID_KEK1 < o->cfg.kpio_rows ?
           (int)(uid - UID_KEK1) : -1;
}

static KpioObj kpio_obj(const FemuOpal *o, uint64_t uid)
{
    if (uid == UID_KPIOPOL) {
        return KO_POL;
    }
    if (kpio_kta_row(o, uid) >= 0) {
        return KO_KTA;
    }
    if (kpio_kek_row(o, uid) >= 0) {
        return KO_KEK;
    }
    switch (uid) {
    case UID_KEK_NULL:
        return KO_KEK_NULL;
    case UID_KPIO_CPIN_ADMIN1:
        return KO_CPIN;
    case UID_AU_ANYBODY:
    case UID_AU_ADMINS:
    case UID_AU_LSP_ADMIN(0):
        return KO_AUTH;
    case UID_SPINFO:
        return KO_SPINFO;
    case UID_T_SPTEMPLATES + 1:
        return KO_TMPL;
    }
    if (kpio_find(uid, KO_TABLE) >= 0) {
        return KO_TABLE;
    }
    if (kpio_find(uid, KO_METHOD) >= 0) {
        return KO_METHOD;
    }
    if (kpio_find(uid, KO_ACE) >= 0) {
        return KO_ACE;
    }
    return KO_NONE;
}

static int kpio_maxcol(KpioObj k)
{
    static const int8_t max[] = {
        [KO_NONE] = -1, [KO_POL] = 8, [KO_KTA] = 6, [KO_KEK] = 8,
        [KO_KEK_NULL] = 8, [KO_CPIN] = 7, [KO_AUTH] = 18, [KO_SPINFO] = 6,
        [KO_TABLE] = 14, [KO_TMPL] = 3, [KO_METHOD] = 3, [KO_ACE] = 4,
    };
    return max[k];
}

/*
 * The ACL of method @m on @uid (KPIO Table 50) into @ace, and the columns
 * the session may use in *@cols. Every ACE but the Anybody ones resolves
 * to Admins, which only KPIO SP Admin1 is. Returns the ACE count.
 */
static int kpio_acl(FemuOpal *o, uint64_t uid, uint64_t m, uint64_t *ace,
                    uint32_t *cols)
{
    bool admins = sess_has(o, FEMU_OPAL_AU_LSP_ADMIN1);
    uint32_t c = 0;
    int k = 0;

    switch (m == UID_M_GET || m == UID_M_SET ? kpio_obj(o, uid) : KO_NONE) {
    case KO_POL:
        ace[k++] = m == UID_M_GET ? UID_ACE_POL_GET : UID_ACE_POL_SET;
        c = m == UID_M_GET ? BITS(0, 8) : BITS(1, 8);
        break;
    case KO_KTA:
        ace[k++] = m == UID_M_GET ? UID_ACE_KTA_GET : UID_ACE_KTA_SET;
        c = m == UID_M_GET ? BITS(0, 6) : BITS(4, 6);
        break;
    case KO_KEK:
        ace[k++] = m == UID_M_GET ? UID_ACE_KEK_GET : UID_ACE_KEK_SET;
        c = m == UID_M_GET ? 1u | BITS(3, 6) : BITS(3, 6);
        break;
    case KO_KEK_NULL:
        if (m == UID_M_GET) {
            ace[k++] = UID_ACE_KEK_GET;
            c = 1u | BITS(3, 6);
        }
        break;
    case KO_CPIN:
        ace[k++] = m == UID_M_GET ? UID_ACE_CPIN_GET_NOPIN :
                                    UID_ACE_ADMINS_SET_PIN;
        c = m == UID_M_GET ? 1u | BITS(4, 7) : 1u << 3;
        break;
    case KO_AUTH:
        if (m == UID_M_GET) {
            ace[k++] = UID_ACE_AUTH_GET_ALL;
            ace[k++] = UID_ACE_ANYBODY_GET_CN;
            *cols = lsp_expr_ok(o, o->sp.kpio.ace_expr[1]) ? BITS(0, 18) :
                    1u | 1u << 2;
            return k;
        }
        if (uid == UID_AU_LSP_ADMIN(0)) {
            ace[k++] = UID_ACE_ADMINS_SET_CN;
            c = 1u << 2;
        }
        break;
    case KO_SPINFO:
    case KO_TABLE:
    case KO_TMPL:
    case KO_METHOD:
        if (m == UID_M_GET) {
            ace[k++] = UID_ACE_ANYBODY;
            *cols = BITS(0, 14);
            return k;
        }
        break;
    case KO_ACE:
        if (m == UID_M_GET) {
            ace[k++] = kpio_aces[4].uid;
            *cols = lsp_expr_ok(o, o->sp.kpio.ace_expr[0]) ? BITS(0, 4) : 0;
            return k;
        }
        if (kpio_aces[kpio_find(uid, KO_ACE)].set >= 0) {
            ace[k++] = kpio_aces[5].uid;
            c = 1u << 3;
        }
        break;
    case KO_NONE:
        if (m == UID_M_NEXT && (uid == UID_T_KTA || uid == UID_T_KEK ||
                                uid == UID_T_AUTHORITY || uid == UID_T_CPIN ||
                                uid == UID_T_TABLE || uid == UID_T_ACE ||
                                uid == UID_T_SPTEMPLATES ||
                                uid == UID_T_METHODID)) {
            ace[k++] = UID_ACE_ANYBODY;
            *cols = 1;
            return k;
        }
        if ((m == UID_M_AUTHENTICATE || m == UID_M_RANDOM) &&
            uid == UID_THISSP) {
            ace[k++] = UID_ACE_ANYBODY;
            *cols = 1;
            return k;
        }
        break;
    }
    *cols = admins ? c : 0;
    return k;
}

static void enc_kek_list(FemuOpalEnc *e, const uint64_t *l, int n)
{
    int i;

    femu_opal_enc_ctrl(e, TOK_SL);
    for (i = 0; i < n; i++) {
        femu_opal_enc_uid(e, l[i]);
    }
    femu_opal_enc_ctrl(e, TOK_EL);
}

static void kpio_enc_name(FemuOpalEnc *e, const char *pfx, int i)
{
    char nm[32];

    if (i < 0) {
        femu_opal_enc_bytes(e, pfx, strlen(pfx));
        return;
    }
    snprintf(nm, sizeof(nm), "%s%d", pfx, i + 1);
    femu_opal_enc_bytes(e, nm, strlen(nm));
}

/* one column of a KPIO SP object; false when it has no value */
static bool kpio_col(FemuOpal *o, uint64_t uid, uint32_t col, FemuOpalEnc *e)
{
    const FemuKpioTs *k = &o->sp.kpio;
    KpioObj ob = kpio_obj(o, uid);
    int r;

    if (col == 0) {
        femu_opal_enc_uid(e, uid);
        return true;
    }
    switch (ob) {
    case KO_POL: {
        const bool b[] = {
            [1] = k->clear_single, [2] = k->clear_all, [3] = k->replay,
            [4] = k->pki, [5] = k->plaintext, [6] = k->ifl_en, [7] = k->ifl,
        };

        if (col == 8) {
            enc_resets(e, k->ifl_lor);
        } else {
            femu_opal_enc_uint(e, b[col]);
        }
        return true;
    }
    case KO_KTA:
        r = kpio_kta_row(o, uid);
        switch (col) {
        case 1:
            kpio_enc_name(e, "KeyTagAllocation", r);
            return true;
        case 2:
            femu_opal_enc_bytes(e, "", 0);
            return true;
        case 3: {
            uint8_t ns[4] = { 0, 0, 0, r + 1 };

            femu_opal_enc_bytes(e, ns, 4);
            return true;
        }
        case 4:
            femu_opal_enc_uint(e, k->kta[r].managed);
            return true;
        case 5:
            femu_opal_enc_uint(e, k->kta[r].ntags);
            return true;
        case 6:
            enc_kek_list(e, k->kta[r].allowed, k->kta[r].nallowed);
            return true;
        }
        return false;
    case KO_KEK:
        r = kpio_kek_row(o, uid);
        switch (col) {
        case 3:
            femu_opal_enc_uint(e, k->kek[r].ale);
            return true;
        case 4:
            femu_opal_enc_uint(e, k->kek[r].al);
            return true;
        case 5:
            enc_resets(e, k->kek[r].lor);
            return true;
        case 6:
            enc_kek_list(e, k->kek[r].allowed, k->kek[r].nallowed);
            return true;
        }
        return false;
    case KO_CPIN:
        switch (col) {
        case 4:
            femu_opal_enc_uid(e, 0);            /* CharSet: NULL */
            return true;
        case 5:
            femu_opal_enc_uint(e, o->sp.au[FEMU_OPAL_AU_LSP_ADMIN1].try_limit);
            return true;
        case 6:
            femu_opal_enc_uint(e, o->tries[FEMU_OPAL_AU_LSP_ADMIN1]);
            return true;
        case 7:
            femu_opal_enc_uint(e, 0);           /* Persistence: False */
            return true;
        }
        return false;
    case KO_AUTH: {
        int a = uid == UID_AU_ADMINS ? -1 :
                femu_opal_auth_index(FEMU_OPAL_SP_KPIO, uid);
        bool admin1 = a == FEMU_OPAL_AU_LSP_ADMIN1;

        switch (col) {
        case 1:
            kpio_enc_name(e, a < 0 ? "Admins" : admin1 ? "Admin1" : "Anybody",
                     -1);
            return true;
        case 2:
            if (admin1) {
                femu_opal_enc_bytes(e, o->sp.au_cn[a].v, o->sp.au_cn[a].len);
            } else {
                femu_opal_enc_bytes(e, "", 0);
            }
            return true;
        case 3:                                 /* IsClass */
            femu_opal_enc_uint(e, a < 0);
            return true;
        case 4:                                 /* Class */
            femu_opal_enc_uid(e, admin1 ? UID_AU_ADMINS : 0);
            return true;
        case 5:                                 /* Enabled */
            femu_opal_enc_uint(e, a < 0 || o->sp.au[a].enabled);
            return true;
        case 6:                                 /* Secure: None */
        case 7:                                 /* HashAndSign: None */
        case 8:                                 /* PresentCertificate */
            femu_opal_enc_uint(e, 0);
            return true;
        case 9:                                 /* Operation: Password */
            femu_opal_enc_uint(e, admin1);
            return true;
        case 10:                                /* Credential */
            femu_opal_enc_uid(e, admin1 ? UID_KPIO_CPIN_ADMIN1 : 0);
            return true;
        case 11:                                /* ResponseSign */
        case 12:                                /* ResponseExch */
            femu_opal_enc_uid(e, 0);
            return true;
        }
        return false;
    }
    case KO_TABLE:
        r = kpio_find(uid, KO_TABLE);
        switch (col) {
        case 1:
            kpio_enc_name(e, kpio_tables[r].name, -1);
            return true;
        case 4:                                 /* Kind: Object */
            femu_opal_enc_uint(e, 1);
            return true;
        case 13:                                /* write granularity */
        case 14:                                /* access granularity */
            femu_opal_enc_uint(e, 0);
            return true;
        }
        return false;
    case KO_TMPL:
        switch (col) {
        case 1:
            femu_opal_enc_uid(e, 0x0000020400000001ull);
            return true;
        case 2:
            kpio_enc_name(e, "Base", -1);
            return true;
        case 3:                                 /* Version */
            femu_opal_enc_uint(e, 2);
            return true;
        }
        return false;
    case KO_METHOD:
        if (col != 1) {
            return false;
        }
        kpio_enc_name(e, kpio_methods[kpio_find(uid, KO_METHOD)].name, -1);
        return true;
    case KO_ACE: {
        int a = kpio_find(uid, KO_ACE);
        uint32_t cm = kpio_aces[a].cols;
        int c;

        switch (col) {
        case 1:
            kpio_enc_name(e, kpio_aces[a].name, -1);
            return true;
        case 3:
            enc_expr(e, kpio_ace_expr(o, a));
            return true;
        case 4:                                 /* Columns: empty is All */
            femu_opal_enc_ctrl(e, TOK_SL);
            for (c = 0; cm != COLS_ALL && c < 32; c++) {
                if (cm & (1u << c)) {
                    femu_opal_enc_uint(e, c);
                }
            }
            femu_opal_enc_ctrl(e, TOK_EL);
            return true;
        }
        return false;
    }
    case KO_SPINFO:
        switch (col) {
        case 1:
            femu_opal_enc_uid(e, UID_SP_KPIO);
            return true;
        case 2:
            kpio_enc_name(e, "KeyPerI/O", -1);
            return true;
        case 3:                                 /* Size */
        case 4:                                 /* SizeInUse */
        case 5:                                 /* SPSessionTimeout */
            femu_opal_enc_uint(e, 0);
            return true;
        case 6:                                 /* Enabled */
            femu_opal_enc_uint(e, 1);
            return true;
        }
        return false;
    default:
        return false;
    }
}

/* Get[Cellblock] on a KPIO SP object (Core 5.3.3.6) */
static void kpio_get(FemuOpal *o, uint64_t uid, const FemuOpalTok *t, int n,
                     FemuOpalReply *r)
{
    KpioObj ob = kpio_obj(o, uid);
    uint64_t ace[2];
    uint32_t cols = 0;
    uint64_t start = 0;
    uint64_t end = kpio_maxcol(ob);
    uint32_t c;
    int i;

    if (!kpio_acl(o, uid, UID_M_GET, ace, &cols) || !cols) {
        r->status = FEMU_OPAL_ST_NOT_AUTHORIZED;
        return;
    }
    if (n < 2 || !tok_is(&t[0], TOK_SL) || !tok_is(&t[n - 1], TOK_EL)) {
        r->status = FEMU_OPAL_ST_INVALID_PARAMETER;
        return;
    }
    for (i = 1; i < n - 1; i += 4) {
        uint64_t name = ~0ull;
        const FemuOpalTok *v = named(t, n - 1, i, &name);

        if (!v || v->type != FEMU_OPAL_TOK_UINT || (name != 3 && name != 4)) {
            r->status = FEMU_OPAL_ST_INVALID_PARAMETER;
            return;
        }
        *(name == 3 ? &start : &end) = v->val;
    }
    if (start > end || end > kpio_maxcol(ob)) {
        r->status = FEMU_OPAL_ST_INVALID_PARAMETER;
        return;
    }
    /* no readable column in the range, such as the KEK Key (4.3.5.3.9) */
    if (!(cols & BITS(start, end))) {
        r->status = FEMU_OPAL_ST_NOT_AUTHORIZED;
        return;
    }
    femu_opal_enc_ctrl(&r->e, TOK_SL);
    femu_opal_enc_ctrl(&r->e, TOK_SL);
    for (c = start; c <= end; c++) {
        uint32_t mark = r->e.len;

        if (!(cols & (1u << c))) {
            continue;
        }
        femu_opal_enc_ctrl(&r->e, TOK_SN);
        femu_opal_enc_uint(&r->e, c);
        if (!kpio_col(o, uid, c, &r->e)) {
            r->e.len = mark;
            continue;
        }
        femu_opal_enc_ctrl(&r->e, TOK_EN);
    }
    femu_opal_enc_ctrl(&r->e, TOK_EL);
    femu_opal_enc_ctrl(&r->e, TOK_EL);
}

/*
 * A kek_obj_uidref_list (KPIO 4.3.5.2.8, 4.3.5.3.7). A KTA list takes
 * KEK rows only; a KEK list also takes the NULL KEK, since plaintext KEK
 * provisioning is supported. The PKI KEK is never valid here.
 */
static bool val_kek_list(const FemuOpal *o, const FemuOpalTok *v, int vn,
                         bool null_ok, uint64_t *out, uint8_t *nout)
{
    int i;

    if (vn < 2 || !tok_is(&v[0], TOK_SL) || !tok_is(&v[vn - 1], TOK_EL) ||
        vn - 2 > FEMU_OPAL_KPIO_KEKS) {
        return false;
    }
    for (i = 1; i < vn - 1; i++) {
        uint64_t u;

        if (!tok_uid(&v[i], &u) ||
            !(kpio_kek_row(o, u) >= 0 || (null_ok && u == UID_KEK_NULL))) {
            return false;
        }
        out[i - 1] = u;
    }
    *nout = vn - 2;
    return true;
}

/* one column of a Set into @next; returns false for a bad value */
static bool kpio_apply(FemuOpal *o, FemuOpalSp *next, uint64_t uid,
                       uint32_t col, const FemuOpalTok *v, int vn)
{
    FemuKpioTs *k = &next->kpio;
    bool b;
    int r;

    switch (kpio_obj(o, uid)) {
    case KO_POL:
        if (col == 8) {
            return val_resets(v, vn, &k->ifl_lor);
        }
        if (!val_bool(v, vn, &b)) {
            return false;
        }
        switch (col) {
        case 1:
            k->clear_single = b;
            return true;
        case 2:
            k->clear_all = b;
            return true;
        case 3:                     /* no Replay Protection in Level 0 */
            return !b;
        case 4:                     /* no PKI transport: any Set fails */
            return false;
        case 5:
            k->plaintext = b;
            return true;
        case 6:
            k->ifl_en = b;
            return true;
        case 7:
            k->ifl = b;
            return true;
        }
        return false;
    case KO_KTA:
        r = kpio_kta_row(o, uid);
        switch (col) {
        case 4:
            return val_bool(v, vn, &k->kta[r].managed);
        case 5:
            if (vn != 1 || v->type != FEMU_OPAL_TOK_UINT ||
                v->val > o->cfg.kpio_tags) {
                return false;
            }
            k->kta[r].ntags = v->val;
            return true;
        case 6:
            return val_kek_list(o, v, vn, false, k->kta[r].allowed,
                                &k->kta[r].nallowed);
        }
        return false;
    case KO_KEK:
        r = kpio_kek_row(o, uid);
        switch (col) {
        case 3:
            return val_bool(v, vn, &k->kek[r].ale);
        case 4:
            return val_bool(v, vn, &k->kek[r].al);
        case 5:
            return val_resets(v, vn, &k->kek[r].lor);
        case 6:
            return val_kek_list(o, v, vn, true, k->kek[r].allowed,
                                &k->kek[r].nallowed);
        }
        return false;
    case KO_CPIN:
        return col == 3 &&
               val_name(v, vn, &next->au[FEMU_OPAL_AU_LSP_ADMIN1].pin);
    case KO_AUTH:
        return col == 2 &&
               val_name(v, vn, &next->au_cn[FEMU_OPAL_AU_LSP_ADMIN1]);
    case KO_ACE: {
        int a = kpio_find(uid, KO_ACE);
        uint32_t m;

        /* only the authorities of this SP (KPIO 4.3.1.7) */
        if (col != 3 || kpio_aces[a].set < 0 || !val_expr(v, vn, &m) ||
            (m & ~(EXPR_ANYBODY | EXPR_ADMINS | EXPR_ADMIN(0)))) {
            return false;
        }
        k->ace_expr[kpio_aces[a].set] = m;
        return true;
    }
    default:
        return false;
    }
}

/* ---- effect log (Managed and NumberOfKeyTags) ---- */

/* the populated tags of row @r end below this count */
static uint16_t kpio_hi(const FemuOpal *o, int r)
{
    int t;

    for (t = FEMU_OPAL_KPIO_TAGS - 1; t >= 0; t--) {
        if (o->kid[r][t]) {
            return t + 1;
        }
    }
    return 0;
}

/* check @e against the projection @hi and update it; a status or 0 */
static uint8_t kpio_eff_check(const FemuKpioEff *e, uint16_t *hi)
{
    if (e->kind == FEMU_KPIO_SHRINK) {
        return hi[e->row] > e->count ? FEMU_OPAL_ST_NOT_AUTHORIZED : 0;
    }
    hi[e->row] = 0;
    return 0;
}

/*
 * Check @n new entries after the logged ones on a projection of the real
 * MEK slots (valid bits only). Returns a status, or 0.
 */
static uint8_t kpio_log_check(FemuOpal *o, const FemuKpioEff *e, int n)
{
    uint16_t hi[FEMU_OPAL_KPIO_ROWS];
    uint8_t st;
    int i;

    for (i = 0; i < o->cfg.kpio_rows; i++) {
        hi[i] = kpio_hi(o, i);
    }
    for (i = 0; i < o->s.nklog + n; i++) {
        st = kpio_eff_check(i < o->s.nklog ? &o->s.klog[i] :
                            &e[i - o->s.nklog], hi);
        if (st) {
            return st;
        }
    }
    return 0;
}

/* apply one entry to the MEK slots; a Managed change removes the data */
static void kpio_eff_apply(FemuOpal *o, const FemuKpioEff *e)
{
    if (e->kind == FEMU_KPIO_SHRINK) {
        memset(&o->kid[e->row][e->count], 0,
               (FEMU_OPAL_KPIO_TAGS - e->count) * sizeof(o->kid[0][0]));
        return;
    }
    memset(o->kid[e->row], 0, sizeof(o->kid[e->row]));
    if (o->cfg.kpio_remove) {
        o->cfg.kpio_remove(o->cfg.opaque, e->row);
    }
}

/*
 * ET commit: check the whole log again on the real slots, which Protocol
 * 03h may have changed, then apply it in order. False: nothing applied,
 * the transaction must abort.
 */
static bool kpio_commit(FemuOpal *o)
{
    int i;

    if (kpio_log_check(o, NULL, 0)) {
        o->s.nklog = 0;
        return false;
    }
    for (i = 0; i < o->s.nklog; i++) {
        kpio_eff_apply(o, &o->s.klog[i]);
    }
    o->s.nklog = 0;
    return true;
}

/*
 * The entries of a Set on KTA row @r, in column order: Managed, then
 * NumberOfKeyTags. Returns the count.
 */
static int kpio_set_effects(const FemuOpal *o, const FemuOpalSp *next, int r,
                            uint32_t seen, FemuKpioEff *e)
{
    const FemuKpioKta *a = &o->sp.kpio.kta[r];
    const FemuKpioKta *b = &next->kpio.kta[r];
    int n = 0;

    if ((seen & (1u << 4)) && a->managed != b->managed) {
        e[n++] = (FemuKpioEff) {
            b->managed ? FEMU_KPIO_MANAGED_ON : FEMU_KPIO_MANAGED_OFF, r, 0,
        };
    }
    if ((seen & (1u << 5)) && b->ntags < a->ntags) {
        e[n++] = (FemuKpioEff) { FEMU_KPIO_SHRINK, r, b->ntags };
    }
    return n;
}

/* the KTA rules across columns and rows (KPIO 4.3.5.2.6, 4.3.5.2.7) */
static bool kpio_kta_ok(const FemuOpal *o, const FemuOpalSp *next, int r,
                        uint32_t seen)
{
    uint32_t sum = 0;
    int i;

    if (!next->kpio.kta[r].managed && (seen & BITS(5, 6))) {
        return false;
    }
    for (i = 0; i < o->cfg.kpio_rows; i++) {
        sum += next->kpio.kta[i].ntags;
    }
    return sum <= kpio_total(o);
}

/* Set[Where = 0, Values = 1] on a KPIO SP object (Core 5.3.3.7) */
static void kpio_set_into(FemuOpal *o, FemuOpalSp *next, uint64_t uid,
                          const FemuOpalTok *t, int n, FemuOpalReply *r)
{
    KpioObj ob = kpio_obj(o, uid);
    FemuKpioEff e[2];
    uint64_t ace[2];
    uint32_t cols = 0;
    uint32_t seen = 0;
    bool denied = false;
    int ne = 0;
    int i;

    if (!kpio_acl(o, uid, UID_M_SET, ace, &cols) || !cols || !o->s.write) {
        r->status = FEMU_OPAL_ST_NOT_AUTHORIZED;
        return;
    }
    if (n && (n < 5 || !tok_is(&t[0], TOK_SN) ||
              t[1].type != FEMU_OPAL_TOK_UINT || t[1].val != 1 ||
              !tok_is(&t[2], TOK_SL) ||
              !tok_is(&t[n - 2], TOK_EL) || !tok_is(&t[n - 1], TOK_EN))) {
        r->status = FEMU_OPAL_ST_INVALID_PARAMETER;
        return;
    }
    for (i = 3; i < n - 2;) {
        const FemuOpalTok *col = &t[i + 1];
        int ve;

        if (i + 3 >= n - 1 || !tok_is(&t[i], TOK_SN) ||
            col->type != FEMU_OPAL_TOK_UINT ||
            col->val > kpio_maxcol(ob) || (seen & (1u << col->val))) {
            r->status = FEMU_OPAL_ST_INVALID_PARAMETER;
            return;
        }
        ve = value_end(t, n - 2, i + 2);
        if (ve < 0 || ve >= n - 2 || !tok_is(&t[ve], TOK_EN)) {
            r->status = FEMU_OPAL_ST_INVALID_PARAMETER;
            return;
        }
        seen |= 1u << col->val;
        if (!(cols & (1u << col->val))) {
            denied = true;
        } else if (!kpio_apply(o, next, uid, col->val, &t[i + 2],
                               ve - (i + 2))) {
            r->status = FEMU_OPAL_ST_INVALID_PARAMETER;
            return;
        }
        i = ve + 1;
    }
    if (denied) {
        r->status = FEMU_OPAL_ST_NOT_AUTHORIZED;
        return;
    }
    if (ob == KO_KTA) {
        int row = kpio_kta_row(o, uid);

        if (!kpio_kta_ok(o, next, row, seen)) {
            r->status = FEMU_OPAL_ST_INVALID_PARAMETER;
            return;
        }
        ne = kpio_set_effects(o, next, row, seen, e);
        if (o->s.txn && o->s.nklog + ne > FEMU_OPAL_KPIO_LOG) {
            r->status = FEMU_OPAL_ST_INSUFFICIENT_SPACE;
            return;
        }
        r->status = kpio_log_check(o, e, ne);
        if (r->status) {
            return;
        }
    }
    o->sp = *next;
    for (i = 0; i < ne; i++) {
        if (o->s.txn) {
            o->s.klog[o->s.nklog++] = e[i];
        } else {
            kpio_eff_apply(o, &e[i]);
        }
    }
    femu_opal_enc_ctrl(&r->e, TOK_SL);
    femu_opal_enc_ctrl(&r->e, TOK_EL);
}

static void kpio_set(FemuOpal *o, uint64_t uid, const FemuOpalTok *t, int n,
                     FemuOpalReply *r)
{
    g_autofree FemuOpalSp *next = g_memdup2(&o->sp, sizeof(o->sp));

    kpio_set_into(o, next, uid, t, n, r);
    mpa_wipe(next, sizeof(*next));
}

/* the rows Next walks in the KPIO SP, in table order; returns the count */
static int kpio_rows(const FemuOpal *o, uint64_t table, uint64_t *rows)
{
    int k = 0;
    int i;

    switch (table) {
    case UID_T_KTA:
        for (i = 0; i < o->cfg.kpio_rows; i++) {
            rows[k++] = UID_KTA1 + i;
        }
        break;
    case UID_T_KEK:
        rows[k++] = UID_KEK_NULL;
        for (i = 0; i < o->cfg.kpio_rows; i++) {
            rows[k++] = UID_KEK1 + i;
        }
        break;
    case UID_T_AUTHORITY:
        rows[k++] = UID_AU_ANYBODY;
        rows[k++] = UID_AU_ADMINS;
        rows[k++] = UID_AU_LSP_ADMIN(0);
        break;
    case UID_T_CPIN:
        rows[k++] = UID_KPIO_CPIN_ADMIN1;
        break;
    case UID_T_TABLE:
        for (i = 0; i < ARRAY_SIZE(kpio_tables); i++) {
            rows[k++] = UID_TABLE(kpio_tables[i].t);
        }
        break;
    case UID_T_SPTEMPLATES:
        rows[k++] = UID_T_SPTEMPLATES + 1;
        break;
    case UID_T_METHODID:
        for (i = 0; i < ARRAY_SIZE(kpio_methods); i++) {
            rows[k++] = kpio_methods[i].uid;
        }
        break;
    case UID_T_ACE:
        for (i = 0; i < ARRAY_SIZE(kpio_aces); i++) {
            rows[k++] = kpio_aces[i].uid;
        }
        break;
    }
    return k;
}

static void kpio_getacl(FemuOpal *o, const FemuOpalTok *t, int n,
                        FemuOpalReply *r)
{
    uint64_t obj;
    uint64_t m;
    uint64_t ace[2];
    uint32_t cols;
    int na;
    int i;

    if (n != 2 || !tok_uid(&t[0], &obj) || !tok_uid(&t[1], &m)) {
        r->status = FEMU_OPAL_ST_INVALID_PARAMETER;
        return;
    }
    na = kpio_acl(o, obj, m, ace, &cols);
    if (!na) {
        r->status = FEMU_OPAL_ST_NOT_AUTHORIZED;
        return;
    }
    femu_opal_enc_ctrl(&r->e, TOK_SL);
    femu_opal_enc_ctrl(&r->e, TOK_SL);
    for (i = 0; i < na; i++) {
        femu_opal_enc_uid(&r->e, ace[i]);
    }
    femu_opal_enc_ctrl(&r->e, TOK_EL);
    femu_opal_enc_ctrl(&r->e, TOK_EL);
}

/*
 * A method in a KPIO SP session. Authenticate, Random and Next use the
 * shared code. Returns false for a method that the shared code runs.
 */
static bool kpio_method(FemuOpal *o, uint64_t obj, uint64_t m,
                        const FemuOpalTok *t, int n, FemuOpalReply *r)
{
    switch (m) {
    case UID_M_GET:
        kpio_get(o, obj, t, n, r);
        return true;
    case UID_M_SET:
        kpio_set(o, obj, t, n, r);
        return true;
    case UID_M_GETACL:
        if (obj != UID_T_ACCESSCONTROL) {
            r->status = FEMU_OPAL_ST_NOT_AUTHORIZED;
        } else {
            kpio_getacl(o, t, n, r);
        }
        return true;
    case UID_M_NEXT:
    case UID_M_AUTHENTICATE:
    case UID_M_RANDOM:
        return false;
    }
    r->status = FEMU_OPAL_ST_NOT_AUTHORIZED;
    return true;
}

/* ---- Key Per I/O view for the I/O path ---- */

void femu_kpio_view(const FemuOpal *o, int row, FemuKpioView *v)
{
    const FemuOpalSp *sp = committed(o);
    const FemuKpioKta *t = &sp->kpio.kta[row];

    memset(v, 0, sizeof(*v));
    if (!o->cfg.kpio || sp->kpio.life != FEMU_OPAL_LIFE_MANUFACTURED ||
        !t->managed) {
        return;
    }
    v->enabled = true;
    v->ntags = t->ntags;
    memcpy(v->kid, o->kid[row], sizeof(uint64_t) * t->ntags);
}
