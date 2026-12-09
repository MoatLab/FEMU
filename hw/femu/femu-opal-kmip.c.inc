/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * TCG Key Per I/O SSC, Security Protocol 03h (KPIO 3.3.4, 5.4): one
 * ComPacket holds one KMIP Request Message. FEMU runs Discover Versions,
 * Query and Import. The values come from KMIP 2.1 OS, section 11.
 * Included by femu-opal.c after femu-opal-kpio.c.inc.
 */

#define KM_OP_QUERY             0x18
#define KM_OP_DISCOVER          0x1E
#define KM_OP_IMPORT            0x2A
#define KM_QF_OPERATIONS        1
#define KM_QF_OBJECTS           2
#define KM_OBJ_SYMMETRIC        2
#define KM_ROLE_DEK             0x03
#define KM_ROLE_KEK             0x0B
#define KM_ALG_AES              3
#define KM_FMT_RAW              1
#define KM_WRAP_ENCRYPT         1
#define KM_WRAP_TYPE_NOT        1               /* Key Wrap Type Not Wrapped */
#define KM_MODE_KEYWRAP         0x0D
#define KM_LINK_PREV            0x10A
#define KM_LINK_NEXT            0x10B
#define KM_BECO_CONTINUE        1
#define KM_BECO_STOP            2

/* Result Reason (KMIP 2.1 Table 479); 0 here means success */
#define KM_R_TOO_LARGE          0x02
#define KM_R_INVALID_MSG        0x04
#define KM_R_OP_UNSUPPORTED     0x05
#define KM_R_FEATURE            0x08
#define KM_R_CRYPTO             0x0A
#define KM_R_PERMISSION         0x0C
#define KM_R_ENCODING           0x12
#define KM_R_EXISTS             0x18
#define KM_R_INVALID_ATTR       0x2C
#define KM_R_ATTR_VALUE         0x2D
#define KM_R_LIMIT              0x3A
#define KM_R_VERSION            0x3F

/* tags femu-kmip.h does not name (KMIP 2.1 Table 487) */
#define KM_T_BECO               0x42000E
#define KM_T_MAX_RSP            0x420050
#define KM_T_WRAP_TYPE          0x4200F8
#define KM_T_REPLACE            0x420124
#define KM_T_ENCODING           0x4200A3
#define KM_ENC_NONE             1
#define KM_ENC_TTLV             2

/* Protocol3MaxKmipBatchItems of the TPer (KPIO 4.1.1.1.2) */
#define KM_TPER_BATCH           4
#define KM_HDR                  20              /* ComPacket header */
#define KM_UID_MAX              FEMU_OPAL_KPIO_UID_MAX
/* a longer Unique Batch Item ID fails its item (a FEMU bound) */
#define KM_ID_MAX               64

/* one Import request after its checks */
typedef struct KmKey {
    uint32_t role;
    uint32_t alg;
    uint32_t len;
    int uid;                    /* Unique Identifier of the object */
    int row;                    /* KEK: target row; DEK: namespace row */
    uint32_t nsid;
    uint32_t tag;
    uint32_t link_type;
    int link_id;
    int value;                  /* Key Material, or the wrapped Key Value */
    int wrap_uid;               /* -1: plaintext */
    bool replace;               /* Replace Existing */
} KmKey;

/* one request Batch Item */
typedef struct KmItem {
    int bi;
    int op;                     /* the Operation item, or -1 */
    int id;                     /* the Unique Batch Item ID item, or -1 */
    int payload;
    uint32_t opv;
    uint32_t reason;
    int peer;                   /* the other half of an MEK, or -1 */
    bool done;
    KmKey k;
    uint8_t key[32];            /* the unwrapped half of an MEK pair */
} KmItem;

static bool km_is(const FemuKmipMsg *m, int i, uint8_t type)
{
    return i >= 0 && m->it[i].type == type;
}

/* an Integer that is not negative (KMIP Integers are signed) */
static bool km_uint(const FemuKmipMsg *m, int i, uint32_t *v)
{
    return femu_kmip_u32(m, i, FEMU_KMIP_INT, v) && *v <= INT32_MAX;
}

static bool km_same(const FemuKmipMsg *m, int a, int b)
{
    return m->it[a].len == m->it[b].len &&
           !memcmp(m->it[a].val, m->it[b].val, m->it[a].len);
}

/*
 * Map the children of @parent to @tags, which list the fields in their
 * KMIP order. With @ordered a child may not come before an earlier field.
 * An unknown or repeated tag fails, and so does a missing field whose bit
 * is set in @need. @out gets the item index of each field, or -1.
 */
static bool km_fields(const FemuKmipMsg *m, int parent, const uint32_t *tags,
                      int n, uint32_t need, bool ordered, int *out)
{
    int pos = 0;
    int c;
    int i;

    for (i = 0; i < n; i++) {
        out[i] = -1;
    }
    if (!km_is(m, parent, FEMU_KMIP_STRUCT)) {
        return false;
    }
    for (c = m->it[parent].first; c >= 0; c = m->it[c].next) {
        for (i = ordered ? pos : 0; i < n && tags[i] != m->it[c].tag; i++) {
            continue;
        }
        if (i == n || out[i] >= 0) {
            return false;
        }
        out[i] = c;
        pos = i + 1;
    }
    for (i = 0; i < n; i++) {
        if ((need & (1u << i)) && out[i] < 0) {
            return false;
        }
    }
    return true;
}

/* Protocol Version { Major, Minor } */
static bool km_version(const FemuKmipMsg *m, int i, uint32_t *maj,
                       uint32_t *min)
{
    static const uint32_t t[] = {
        FEMU_KMIP_T_PROTO_MAJOR, FEMU_KMIP_T_PROTO_MINOR,
    };
    int f[2];

    return km_fields(m, i, t, 2, 3, true, f) && km_uint(m, f[0], maj) &&
           km_uint(m, f[1], min);
}

/* the Cryptographic Parameters of an object: Key Role, AES, Length */
static bool km_cparams(const FemuKmipMsg *m, int i, KmKey *k)
{
    static const uint32_t t[] = {
        FEMU_KMIP_T_KEY_ROLE, FEMU_KMIP_T_CRYPTO_ALG, FEMU_KMIP_T_CRYPTO_LEN,
    };
    int f[3];

    return km_fields(m, i, t, 3, 7, false, f) &&
           femu_kmip_u32(m, f[0], FEMU_KMIP_ENUM, &k->role) &&
           femu_kmip_u32(m, f[1], FEMU_KMIP_ENUM, &k->alg) &&
           femu_kmip_u32(m, f[2], FEMU_KMIP_INT, &k->len) &&
           (k->role == KM_ROLE_KEK || k->role == KM_ROLE_DEK);
}

/*
 * The Attributes of an Import (KPIO 5.4.4.2.2): Cryptographic Parameters,
 * the TCG-SWG vendor attributes of the key role, and a Link for a DEK.
 * Returns 0 or the Result Reason.
 */
static uint32_t km_attrs(const FemuKmipMsg *m, int at, KmKey *k)
{
    static const uint32_t ta[] = {
        FEMU_KMIP_T_VENDOR_ID, FEMU_KMIP_T_ATTR_NAME, FEMU_KMIP_T_ATTR_VALUE,
    };
    static const uint32_t tl[] = {
        FEMU_KMIP_T_LINK_TYPE, FEMU_KMIP_T_LINKED_ID,
    };
    int cp = -1;
    int uid = -1;
    int ns = -1;
    int tag = -1;
    int link = -1;
    int f[3];
    int c;

    if (!km_is(m, at, FEMU_KMIP_STRUCT)) {
        return KM_R_INVALID_MSG;
    }
    for (c = m->it[at].first; c >= 0; c = m->it[c].next) {
        int *slot;
        int v = c;

        switch (m->it[c].tag) {
        case FEMU_KMIP_T_CRYPTO_PARAMS:
            slot = &cp;
            break;
        case FEMU_KMIP_T_LINK:
            slot = &link;
            break;
        case FEMU_KMIP_T_ATTRIBUTE:
            if (!km_fields(m, c, ta, 3, 7, true, f) ||
                !femu_kmip_text_is(m, f[0], "TCG-SWG")) {
                return KM_R_INVALID_MSG;
            }
            if (femu_kmip_text_is(m, f[1], "UID")) {
                slot = &uid;
            } else if (femu_kmip_text_is(m, f[1], "NamespaceID")) {
                slot = &ns;
            } else if (femu_kmip_text_is(m, f[1], "KeyTag")) {
                slot = &tag;
            } else {
                return KM_R_INVALID_MSG;
            }
            v = f[2];                   /* the slot keeps the value */
            break;
        default:
            return KM_R_INVALID_MSG;
        }
        if (*slot >= 0) {
            return KM_R_INVALID_MSG;
        }
        *slot = v;
    }
    if (cp < 0 || !km_cparams(m, cp, k)) {
        return KM_R_INVALID_MSG;
    }
    if (k->role == KM_ROLE_KEK) {
        if (uid < 0 || ns >= 0 || tag >= 0 || link >= 0 ||
            !km_is(m, uid, FEMU_KMIP_BYTES)) {
            return KM_R_INVALID_MSG;
        }
        k->row = -1;
        if (m->it[uid].len == 8) {
            uint64_t v = get_be(m->it[uid].val, 8);

            if (v >= UID_KEK1 && v - UID_KEK1 < FEMU_OPAL_KPIO_ROWS) {
                k->row = v - UID_KEK1;
            }
        }
    } else {
        /* no shared tweak key in Level 0: a Link is required */
        if (uid >= 0 || ns < 0 || tag < 0 || link < 0 ||
            !km_fields(m, link, tl, 2, 3, true, f) ||
            !femu_kmip_u32(m, f[0], FEMU_KMIP_ENUM, &k->link_type) ||
            !km_is(m, f[1], FEMU_KMIP_TEXT) ||
            (k->link_type != KM_LINK_NEXT && k->link_type != KM_LINK_PREV) ||
            !femu_kmip_u32(m, ns, FEMU_KMIP_INT, &k->nsid) ||
            !femu_kmip_u32(m, tag, FEMU_KMIP_INT, &k->tag)) {
            return KM_R_INVALID_MSG;
        }
        k->link_id = f[1];
        if (k->nsid > INT32_MAX || k->tag > INT32_MAX) {
            return KM_R_ATTR_VALUE;
        }
    }
    if (k->alg != KM_ALG_AES || k->len != 256) {
        return KM_R_ATTR_VALUE;
    }
    return 0;
}

/*
 * The Import Request Payload (KMIP 6.1.25, KPIO 5.4.4.2.3 and 5.4.4.2.4).
 * Returns 0 or the Result Reason; @k gets the fields. As in the AN, a
 * wrapped Key Value holds the raw key bytes, and Key Wrap Type may be
 * absent.
 */
static uint32_t km_import_parse(const FemuKmipMsg *m, int pl, KmKey *k)
{
    static const uint32_t tp[] = {
        FEMU_KMIP_T_UNIQUE_ID, FEMU_KMIP_T_OBJECT_TYPE, KM_T_REPLACE,
        KM_T_WRAP_TYPE, FEMU_KMIP_T_ATTRIBUTES, FEMU_KMIP_T_SYMMETRIC_KEY,
    };
    static const uint32_t tb[] = {
        FEMU_KMIP_T_KEY_FORMAT, FEMU_KMIP_T_KEY_VALUE, FEMU_KMIP_T_CRYPTO_ALG,
        FEMU_KMIP_T_CRYPTO_LEN, FEMU_KMIP_T_KEY_WRAP_DATA,
    };
    static const uint32_t tw[] = {
        FEMU_KMIP_T_WRAP_METHOD, FEMU_KMIP_T_ENC_KEY_INFO, KM_T_ENCODING,
    };
    static const uint32_t te[] = {
        FEMU_KMIP_T_UNIQUE_ID, FEMU_KMIP_T_CRYPTO_PARAMS,
    };
    static const uint32_t tc[] = {
        FEMU_KMIP_T_CRYPTO_ALG, FEMU_KMIP_T_BLOCK_MODE,
    };
    uint64_t rep = 0;
    uint32_t alg;
    uint32_t len;
    int f[6];
    int b[5];
    int kb;
    uint32_t v;
    uint32_t r;

    memset(k, 0, sizeof(*k));
    k->wrap_uid = -1;
    k->link_id = -1;
    if (!km_fields(m, pl, tp, 6, 0x33, true, f) ||
        !km_is(m, f[0], FEMU_KMIP_TEXT) || !m->it[f[0]].len ||
        m->it[f[0]].len > KM_UID_MAX ||
        !femu_kmip_u32(m, f[1], FEMU_KMIP_ENUM, &v) ||
        v != KM_OBJ_SYMMETRIC ||
        (f[2] >= 0 && !femu_kmip_u64(m, f[2], FEMU_KMIP_BOOL, &rep)) ||
        (f[3] >= 0 && (!femu_kmip_u32(m, f[3], FEMU_KMIP_ENUM, &v) ||
                       v != KM_WRAP_TYPE_NOT))) {
        return KM_R_INVALID_MSG;
    }
    k->uid = f[0];
    k->replace = rep;
    r = km_attrs(m, f[4], k);
    if (r == KM_R_INVALID_MSG) {
        return r;
    }
    /* Symmetric Key { Key Block } (KMIP 3.1) */
    kb = femu_kmip_child(m, f[5], FEMU_KMIP_T_KEY_BLOCK, 0);
    if (femu_kmip_count(m, f[5], 0) != 1 || kb < 0 ||
        !km_fields(m, kb, tb, 5, 3, true, b) ||
        !femu_kmip_u32(m, b[0], FEMU_KMIP_ENUM, &v) || v != KM_FMT_RAW ||
        (b[2] >= 0) != (b[3] >= 0) ||
        (b[2] >= 0 && (!femu_kmip_u32(m, b[2], FEMU_KMIP_ENUM, &alg) ||
                       !femu_kmip_u32(m, b[3], FEMU_KMIP_INT, &len)))) {
        return KM_R_INVALID_MSG;
    }
    if (b[4] < 0) {
        int km = femu_kmip_child(m, b[1], FEMU_KMIP_T_KEY_MATERIAL, 0);

        /* plaintext: a KEK only; an MEK is always wrapped */
        if (k->role != KM_ROLE_KEK || !km_is(m, b[1], FEMU_KMIP_STRUCT) ||
            femu_kmip_count(m, b[1], 0) != 1 ||
            !km_is(m, km, FEMU_KMIP_BYTES) || m->it[km].len != 32) {
            return KM_R_INVALID_MSG;
        }
        k->value = km;
    } else {
        int w[3];
        int e[2];
        int c[2];

        if (!km_is(m, b[1], FEMU_KMIP_BYTES) || m->it[b[1]].len != 40 ||
            !km_fields(m, b[4], tw, 3, 3, true, w) ||
            !femu_kmip_u32(m, w[0], FEMU_KMIP_ENUM, &v) ||
            v != KM_WRAP_ENCRYPT ||
            !km_fields(m, w[1], te, 2, 3, true, e) ||
            !km_is(m, e[0], FEMU_KMIP_TEXT) ||
            !km_fields(m, e[1], tc, 2, 3, false, c) ||
            !femu_kmip_u32(m, c[0], FEMU_KMIP_ENUM, &v) || v != KM_ALG_AES ||
            !femu_kmip_u32(m, c[1], FEMU_KMIP_ENUM, &v) ||
            v != KM_MODE_KEYWRAP ||
            (w[2] >= 0 && !femu_kmip_u32(m, w[2], FEMU_KMIP_ENUM, &v))) {
            return KM_R_INVALID_MSG;
        }
        if (w[2] >= 0 && v != KM_ENC_NONE) {
            return v == KM_ENC_TTLV ? KM_R_ENCODING : KM_R_INVALID_MSG;
        }
        k->value = b[1];
        k->wrap_uid = e[0];
    }
    /* Algorithm and Length may repeat in the Key Block (KPIO 5.4.4.2.3) */
    if (!r && b[2] >= 0 && (alg != k->alg || len != k->len)) {
        r = KM_R_ATTR_VALUE;
    }
    return r;
}

/* the KEK row whose KMIP Unique Identifier is item @i, or -1 */
static int km_kek_by_uid(const FemuOpal *o, const FemuKmipMsg *m, int i)
{
    int r;

    for (r = 0; r < o->cfg.kpio_rows; r++) {
        if (o->kek[r].len && o->kek[r].uid_len == m->it[i].len &&
            !memcmp(o->kek[r].uid, m->it[i].val, m->it[i].len)) {
            return r;
        }
    }
    return -1;
}

static bool km_listed(const uint64_t *l, int n, uint64_t uid)
{
    int i;

    for (i = 0; i < n; i++) {
        if (l[i] == uid) {
            return true;
        }
    }
    return false;
}

static bool km_locked(const FemuKpioTs *ts, int r)
{
    return ts->kek[r].ale && ts->kek[r].al;
}

/*
 * Unwrap the key of @k with the KEK it names, after the allowed list
 * (@allow, @n) and lock checks. Returns 0 or the Result Reason; @out
 * gets 32 bytes, all zero on a failure.
 */
static uint32_t km_unwrap(FemuOpal *o, const FemuKmipMsg *m, const KmKey *k,
                          const uint64_t *allow, int n, uint8_t *out)
{
    const FemuKpioTs *ts = &committed(o)->kpio;
    int w = km_kek_by_uid(o, m, k->wrap_uid);

    memset(out, 0, 32);
    if (w < 0) {
        return KM_R_INVALID_ATTR;
    }
    if (!km_listed(allow, n, kpio_kek_uid(w)) || km_locked(ts, w)) {
        return KM_R_PERMISSION;
    }
    if (!femu_aes_kw_unwrap(o->kek[w].key, o->kek[w].len,
                            m->it[k->value].val, 40, out)) {
        return KM_R_CRYPTO;
    }
    return 0;
}

/* the injection interface lock (KPIO 5.4.4.2.1) */
static bool km_if_locked(const FemuOpal *o)
{
    const FemuKpioTs *ts = &committed(o)->kpio;

    return ts->ifl_en && ts->ifl;
}

/* KEK injection (KPIO 5.4.4.2.3); returns 0 or the Result Reason */
static uint32_t km_import_kek(FemuOpal *o, const FemuKmipMsg *m,
                              const KmKey *k)
{
    const FemuKpioTs *ts = &committed(o)->kpio;
    const FemuKpioKekPol *p;
    FemuKpioKek *dst;
    uint8_t key[32];
    uint32_t r;
    int i;

    if (k->row < 0 || k->row >= o->cfg.kpio_rows) {
        return KM_R_ATTR_VALUE;
    }
    /* a KMIP object lives in one row; the same one needs Replace Existing */
    i = km_kek_by_uid(o, m, k->uid);
    if (i >= 0 && (i != k->row || !k->replace)) {
        return KM_R_EXISTS;
    }
    p = &ts->kek[k->row];
    dst = &o->kek[k->row];
    if (km_locked(ts, k->row)) {
        return KM_R_PERMISSION;
    }
    if (k->wrap_uid < 0) {
        if (!ts->plaintext && dst->len &&
            !km_listed(p->allowed, p->nallowed, UID_KEK_NULL)) {
            return KM_R_PERMISSION;
        }
        memcpy(key, m->it[k->value].val, 32);
    } else {
        r = km_unwrap(o, m, k, p->allowed, p->nallowed, key);
        if (r) {
            return r;
        }
    }
    if (km_if_locked(o)) {
        femu_kmip_wipe(key, sizeof(key));
        return KM_R_PERMISSION;
    }
    femu_kmip_wipe(dst, sizeof(*dst));
    memcpy(dst->key, key, 32);
    dst->len = 32;
    dst->uid_len = m->it[k->uid].len;
    memcpy(dst->uid, m->it[k->uid].val, dst->uid_len);
    femu_kmip_wipe(key, sizeof(key));
    return 0;
}

/* the key id of an MEK pair: FNV-1a 64 over both halves, never 0 */
static uint64_t km_kid(const uint8_t *k1, const uint8_t *k2)
{
    uint64_t h = 0xcbf29ce484222325ull;
    int i;

    for (i = 0; i < 64; i++) {
        h ^= i < 32 ? k1[i] : k2[i - 32];
        h *= 0x100000001b3ull;
    }
    return h ? h : 1;
}

/* the namespace checks of one MEK half; returns 0 or the Result Reason */
static uint32_t km_mek_ns(const FemuOpal *o, const KmKey *k)
{
    const FemuKpioKta *t;

    if (!k->nsid || k->nsid > o->cfg.kpio_rows) {
        return KM_R_ATTR_VALUE;
    }
    t = &committed(o)->kpio.kta[k->nsid - 1];
    if (!t->managed || !t->ntags) {
        return KM_R_PERMISSION;
    }
    return k->tag >= t->ntags ? KM_R_ATTR_VALUE : 0;
}

/*
 * One half of an MEK (KPIO 5.4.4.2.4): the namespace checks and the
 * unwrap with the KEK the half names, at the position of the half in
 * the message. Returns 0 or the Result Reason; @out gets the key.
 */
static uint32_t km_mek_half(FemuOpal *o, const FemuKmipMsg *m,
                            const KmKey *k, uint8_t *out)
{
    const FemuKpioKta *t;
    uint32_t r = km_mek_ns(o, k);

    memset(out, 0, 32);
    if (r) {
        return r;
    }
    t = &committed(o)->kpio.kta[k->nsid - 1];
    return km_unwrap(o, m, k, t->allowed, t->nallowed, out);
}

/* an MEK half whose Link fields parsed (a value may still be wrong) */
static bool km_half(const KmItem *x)
{
    return x->opv == KM_OP_IMPORT && x->k.role == KM_ROLE_DEK &&
           (!x->reason || x->reason == KM_R_ATTR_VALUE);
}

/*
 * Link the MEK halves of the message (KPIO 5.4.4.2.4): each Link must
 * name exactly one other DEK item, which links back with the other Link
 * Type. A half without such a partner fails with Invalid Attribute
 * Value. A linked pair is one unit: both halves get the first failure,
 * and they must agree on NamespaceID, KeyTag, Algorithm and Length.
 */
static void km_pair(const FemuKmipMsg *m, KmItem *it, int n)
{
    int a;
    int b;

    for (a = 0; a < n; a++) {
        int hit = -1;
        int cnt = 0;

        it[a].peer = -1;
        if (!km_half(&it[a])) {
            continue;
        }
        for (b = 0; b < n; b++) {
            if (b != a && km_half(&it[b]) &&
                km_same(m, it[b].k.uid, it[a].k.link_id)) {
                hit = b;
                cnt++;
            }
        }
        if (cnt == 1 && km_same(m, it[hit].k.link_id, it[a].k.uid) &&
            it[hit].k.link_type != it[a].k.link_type) {
            it[a].peer = hit;
        }
    }
    for (a = 0; a < n; a++) {
        KmItem *x = &it[a];
        KmItem *y;

        if (!km_half(x)) {
            continue;
        }
        if (x->peer < 0 || it[x->peer].peer != a) {
            x->reason = KM_R_ATTR_VALUE;
            x->peer = -1;
            continue;
        }
        y = &it[x->peer];
        if (x->k.nsid != y->k.nsid || x->k.tag != y->k.tag ||
            x->k.alg != y->k.alg || x->k.len != y->k.len) {
            x->reason = KM_R_ATTR_VALUE;
        }
        if (!x->reason) {
            x->reason = y->reason;
        }
        y->reason = x->reason;
    }
}

/* the versions FEMU speaks, in its order of preference */
static const uint8_t km_versions[][2] = { { 2, 1 }, { 2, 0 } };

static void km_put_version(FemuKmipEnc *e, uint32_t maj, uint32_t min)
{
    femu_kmip_open(e, FEMU_KMIP_T_PROTO_VERSION);
    femu_kmip_put_int(e, FEMU_KMIP_T_PROTO_MAJOR, maj);
    femu_kmip_put_int(e, FEMU_KMIP_T_PROTO_MINOR, min);
    femu_kmip_close(e);
}

/* the payload checks of Discover Versions and Query */
static uint32_t km_check_info(const FemuKmipMsg *m, KmItem *x)
{
    uint32_t want = x->opv == KM_OP_QUERY ? FEMU_KMIP_T_QUERY_FUNCTION :
                                            FEMU_KMIP_T_PROTO_VERSION;
    uint32_t a;
    uint32_t b;
    int c;

    if (x->opv == KM_OP_QUERY && m->it[x->payload].first < 0) {
        return KM_R_INVALID_MSG;        /* one Query Function or more */
    }
    for (c = m->it[x->payload].first; c >= 0; c = m->it[c].next) {
        if (m->it[c].tag != want ||
            (x->opv == KM_OP_QUERY ?
             !femu_kmip_u32(m, c, FEMU_KMIP_ENUM, &a) :
             !km_version(m, c, &a, &b))) {
            return KM_R_INVALID_MSG;
        }
    }
    return 0;
}

static void km_put_payload(FemuKmipEnc *e, const FemuKmipMsg *m,
                           const KmItem *x)
{
    static const uint32_t ops[] = {
        KM_OP_QUERY, KM_OP_IMPORT, KM_OP_DISCOVER,
    };
    uint32_t maj;
    uint32_t min;
    uint32_t qf;
    bool any;
    int c;
    int i;

    femu_kmip_open(e, FEMU_KMIP_T_RSP_PAYLOAD);
    switch (x->opv) {
    case KM_OP_IMPORT:
        femu_kmip_put_text(e, FEMU_KMIP_T_UNIQUE_ID, m->it[x->k.uid].val,
                           m->it[x->k.uid].len);
        break;
    case KM_OP_DISCOVER:
        any = m->it[x->payload].first >= 0;
        for (i = 0; i < ARRAY_SIZE(km_versions); i++) {
            bool both = !any;

            for (c = m->it[x->payload].first; c >= 0; c = m->it[c].next) {
                km_version(m, c, &maj, &min);
                both |= maj == km_versions[i][0] && min == km_versions[i][1];
            }
            if (both) {
                km_put_version(e, km_versions[i][0], km_versions[i][1]);
            }
        }
        break;
    case KM_OP_QUERY:
        for (i = 0; i < 2; i++) {
            any = false;
            for (c = m->it[x->payload].first; c >= 0; c = m->it[c].next) {
                femu_kmip_u32(m, c, FEMU_KMIP_ENUM, &qf);
                any |= qf == (i ? KM_QF_OBJECTS : KM_QF_OPERATIONS);
            }
            if (any && !i) {
                for (c = 0; c < ARRAY_SIZE(ops); c++) {
                    femu_kmip_put_enum(e, FEMU_KMIP_T_OPERATION, ops[c]);
                }
            } else if (any) {
                femu_kmip_put_enum(e, FEMU_KMIP_T_OBJECT_TYPE,
                                   KM_OBJ_SYMMETRIC);
            }
        }
        break;
    }
    femu_kmip_close(e);
}

/*
 * The Request Batch Item fields (KMIP 8.3): Operation, Unique Batch Item
 * ID (required when the message has more than one item), Payload.
 */
static void km_item(const FemuKmipMsg *m, int bi, bool multi, KmItem *x)
{
    static const uint32_t t[] = {
        FEMU_KMIP_T_OPERATION, FEMU_KMIP_T_BATCH_ITEM_ID,
        FEMU_KMIP_T_REQ_PAYLOAD,
    };
    int f[3];

    memset(x, 0, sizeof(*x));
    x->bi = bi;
    x->peer = -1;
    x->op = femu_kmip_child(m, bi, FEMU_KMIP_T_OPERATION, 0);
    x->id = femu_kmip_child(m, bi, FEMU_KMIP_T_BATCH_ITEM_ID, 0);
    if (!femu_kmip_u32(m, x->op, FEMU_KMIP_ENUM, &x->opv)) {
        x->op = -1;
    }
    if (!km_is(m, x->id, FEMU_KMIP_BYTES) || m->it[x->id].len > KM_ID_MAX) {
        x->id = -1;
    }
    if (!km_fields(m, bi, t, 3, multi ? 7 : 5, true, f) || x->op < 0 ||
        (f[1] >= 0 && x->id < 0) || !km_is(m, f[2], FEMU_KMIP_STRUCT)) {
        x->reason = KM_R_INVALID_MSG;
        return;
    }
    x->payload = f[2];
}

/* the versions FEMU speaks; another one fails the message */
static bool km_version_ok(uint32_t maj, uint32_t min)
{
    return maj == 2 && min <= 1;
}

/*
 * The checks of a whole Request Message (KPIO 5.4.4.1). Returns 0 when
 * the items may run, else the reason each listed item gets; *nb then
 * says how many items the response lists: min(N, T, H), at least 1.
 */
static uint32_t km_message(FemuOpal *o, const FemuKmipMsg *m, int *bis,
                           int *nall, int *nb, uint32_t *beco, uint32_t *ver,
                           uint32_t *maxrsp)
{
    static const uint32_t th[] = {
        FEMU_KMIP_T_PROTO_VERSION, KM_T_MAX_RSP, KM_T_BECO,
        FEMU_KMIP_T_BATCH_ORDER, FEMU_KMIP_T_TIME_STAMP,
        FEMU_KMIP_T_BATCH_COUNT,
    };
    uint32_t cap = MIN(KM_TPER_BATCH, o->host.p3_batch);
    uint32_t count;
    uint32_t maj = 0;
    uint32_t min = 0;
    uint64_t b;
    bool bad;
    int f[6];
    int n = 0;
    int hdr = m->it[0].first;
    int c;

    *beco = KM_BECO_STOP;
    *maxrsp = 0;
    for (c = hdr >= 0 ? m->it[hdr].next : -1; c >= 0; c = m->it[c].next) {
        if (n < KM_TPER_BATCH) {
            bis[n] = c;
        }
        n++;
    }
    bad = hdr < 0 || m->it[hdr].tag != FEMU_KMIP_T_REQ_HEADER ||
          !km_fields(m, hdr, th, 6, 0x21, true, f) ||
          !km_version(m, f[0], &maj, &min) ||
          (f[1] >= 0 && !km_uint(m, f[1], maxrsp)) ||
          (f[2] >= 0 && (n < 2 ||
                         !femu_kmip_u32(m, f[2], FEMU_KMIP_ENUM, beco))) ||
          (f[3] >= 0 && !femu_kmip_u64(m, f[3], FEMU_KMIP_BOOL, &b)) ||
          (f[4] >= 0 && !femu_kmip_u64(m, f[4], FEMU_KMIP_TIME, &b)) ||
          !km_uint(m, f[5], &count) || count != n || !n ||
          *beco < KM_BECO_CONTINUE || *beco > 3;
    for (c = hdr >= 0 ? m->it[hdr].next : -1; !bad && c >= 0;
         c = m->it[c].next) {
        bad = m->it[c].tag != FEMU_KMIP_T_BATCH_ITEM ||
              !km_is(m, c, FEMU_KMIP_STRUCT);
    }
    *ver = km_version_ok(maj, min) ? min : 1;
    *nall = n;
    *nb = MAX(1, MIN((uint32_t)n, cap));
    if (bad) {
        return KM_R_INVALID_MSG;
    }
    if (*beco == 3) {
        return KM_R_FEATURE;            /* Undo */
    }
    if (!km_version_ok(maj, min)) {
        return KM_R_VERSION;
    }
    if (n > cap) {
        return KM_R_LIMIT;
    }
    return 0;
}

/*
 * Run the items in order (KMIP 8.2: Batch Order Option True). An MEK
 * pair commits when its second half runs: the first half only checks and
 * unwraps. Both halves then get the result of the pair (FEMU policy).
 * Stop ends the run at a failed item; a first half whose partner did not
 * run then fails with Invalid Attribute Value.
 */
static void km_run_items(FemuOpal *o, const FemuKmipMsg *m, KmItem *it,
                         int n, uint32_t beco)
{
    int i;
    int j;

    for (i = 0; i < n; i++) {
        KmItem *x = &it[i];

        for (j = 0; j < i && !x->reason && x->id >= 0; j++) {
            if (it[j].id >= 0 && km_same(m, it[j].id, x->id)) {
                x->reason = KM_R_INVALID_MSG;   /* a repeated ID */
            }
        }
        if (x->reason) {
            continue;
        }
        if (x->opv == KM_OP_IMPORT) {
            x->reason = km_import_parse(m, x->payload, &x->k);
        } else if (x->opv == KM_OP_QUERY || x->opv == KM_OP_DISCOVER) {
            x->reason = km_check_info(m, x);
        } else {
            x->reason = KM_R_OP_UNSUPPORTED;
        }
    }
    km_pair(m, it, n);
    for (i = 0; i < n; i++) {
        KmItem *x = &it[i];
        KmItem *y = x->peer >= 0 ? &it[x->peer] : NULL;

        if (y && x->peer > i) {
            if (!x->reason) {
                x->reason = km_mek_half(o, m, &x->k, x->key);
            }
            y->reason = x->reason;
        } else if (y) {
            if (!x->reason) {
                x->reason = km_mek_half(o, m, &x->k, x->key);
            }
            if (!x->reason && km_if_locked(o)) {
                x->reason = KM_R_PERMISSION;
            }
            if (!x->reason) {
                /* Key1 is the half with the Next Link */
                const KmItem *k1 = x->k.link_type == KM_LINK_NEXT ? x : y;
                const KmItem *k2 = k1 == x ? y : x;

                o->kid[x->k.nsid - 1][x->k.tag] = km_kid(k1->key, k2->key);
            }
            y->reason = x->reason;
        } else if (!x->reason && x->opv == KM_OP_IMPORT) {
            x->reason = km_import_kek(o, m, &x->k);
        }
        x->done = true;
        if (x->reason && beco == KM_BECO_STOP) {
            break;
        }
    }
    for (i = 0; i < n; i++) {
        if (it[i].done && it[i].peer >= 0 && !it[it[i].peer].done &&
            !it[i].reason) {
            it[i].reason = KM_R_ATTR_VALUE;
        }
        femu_kmip_wipe(it[i].key, sizeof(it[i].key));
    }
}

/* KMIP bytes of an item with @n value bytes */
static uint32_t km_sz(uint32_t n)
{
    return 8 + ROUND_UP(n, 8);
}

/* the largest response item @x can give, in bytes */
static uint32_t km_item_max(const FemuKmipMsg *m, const KmItem *x)
{
    uint32_t pay = 8;

    if (x->opv == KM_OP_IMPORT && x->payload > 0) {
        int u = femu_kmip_child(m, x->payload, FEMU_KMIP_T_UNIQUE_ID, 0);

        pay += u >= 0 ? km_sz(m->it[u].len) : 0;
    } else if (x->opv == KM_OP_DISCOVER) {
        pay += ARRAY_SIZE(km_versions) * km_sz(2 * km_sz(4));
    } else if (x->opv == KM_OP_QUERY) {
        pay += 4 * km_sz(4);
    }
    return 8 + km_sz(4) + (x->id >= 0 ? km_sz(m->it[x->id].len) : 0) +
           km_sz(4) + MAX(pay, km_sz(4));
}

static void km_put_item(FemuKmipEnc *e, const FemuKmipMsg *m,
                        const KmItem *x, uint32_t reason)
{
    femu_kmip_open(e, FEMU_KMIP_T_BATCH_ITEM);
    if (x->op >= 0) {
        femu_kmip_put_enum(e, FEMU_KMIP_T_OPERATION, x->opv);
    }
    if (x->id >= 0) {
        femu_kmip_put_bytes(e, FEMU_KMIP_T_BATCH_ITEM_ID, m->it[x->id].val,
                            m->it[x->id].len);
    }
    femu_kmip_put_enum(e, FEMU_KMIP_T_RESULT_STATUS, reason ? 1 : 0);
    if (reason) {
        femu_kmip_put_enum(e, FEMU_KMIP_T_RESULT_REASON, reason);
    } else {
        km_put_payload(e, m, x);
    }
    femu_kmip_close(e);
}

/*
 * Run one KMIP Request Message of @n bytes and put the Response Message
 * in the 03h slot, inside a ComPacket for ComID 0801h. A response that
 * may break Maximum Response Size or the host Protocol3MaxPayloadSize
 * fails every item with Response Too Large before any item runs.
 */
static void km_run(FemuOpal *o, const uint8_t *req, uint32_t n)
{
    FemuKmipMsg *m = g_new(FemuKmipMsg, 1);
    KmItem it[KM_TPER_BATCH];
    FemuKmipEnc e;
    uint32_t reason = KM_R_INVALID_MSG;
    uint32_t beco = KM_BECO_STOP;
    uint32_t ver = 1;
    uint32_t maxrsp = 0;
    uint32_t size;
    int bis[KM_TPER_BATCH];
    int nall = 0;
    int nb = 1;
    int cnt = 0;
    int i;

    memset(it, 0, sizeof(it));
    for (i = 0; i < KM_TPER_BATCH; i++) {
        it[i].op = it[i].id = it[i].peer = -1;
    }
    if (femu_kmip_parse(m, req, n) == FEMU_KMIP_OK &&
        m->it[0].tag == FEMU_KMIP_T_REQ_MESSAGE &&
        m->it[0].type == FEMU_KMIP_STRUCT) {
        reason = km_message(o, m, bis, &nall, &nb, &beco, &ver, &maxrsp);
        for (i = 0; i < MIN(nb, nall); i++) {
            km_item(m, bis[i], nall > 1, &it[i]);
        }
    }
    size = 8 + 80;
    for (i = 0; i < nb; i++) {
        size += km_item_max(m, &it[i]);
    }
    if (!reason && ((maxrsp && size > maxrsp) ||
                    KM_HDR + size > o->host.p3_payload)) {
        reason = KM_R_TOO_LARGE;
    }
    if (!reason) {
        km_run_items(o, m, it, nb, beco);
        for (i = 0; i < nb; i++) {
            cnt += it[i].done;
        }
    } else {
        cnt = nb;
    }

    memset(o->kresp, 0, KM_HDR);
    femu_kmip_enc_init(&e, o->kresp + KM_HDR, sizeof(o->kresp) - KM_HDR);
    femu_kmip_open(&e, FEMU_KMIP_T_RSP_MESSAGE);
    femu_kmip_open(&e, FEMU_KMIP_T_RSP_HEADER);
    km_put_version(&e, 2, ver);
    femu_kmip_put_u64(&e, FEMU_KMIP_T_TIME_STAMP, FEMU_KMIP_TIME, 0);
    femu_kmip_put_int(&e, FEMU_KMIP_T_BATCH_COUNT, cnt);
    femu_kmip_close(&e);
    for (i = 0; i < nb; i++) {
        if (reason) {
            km_put_item(&e, m, &it[i], reason);
        } else if (it[i].done) {
            km_put_item(&e, m, &it[i], it[i].reason);
        }
    }
    femu_kmip_close(&e);
    g_free(m);
    o->klen = 0;
    if (e.overflow) {
        return;
    }
    put16(o->kresp + 4, FEMU_OPAL_COMID_KMIP);
    put32(o->kresp + 16, e.len);
    o->klen = KM_HDR + e.len;
}

/*
 * Protocol 03h works only on ComID 0801h of an owned KPIO SP; else the
 * IF command fails with Invalid Security Protocol ID (KPIO 3.3.4).
 */
static bool km_open(const FemuOpal *o, uint16_t spsp)
{
    return o->cfg.kpio && spsp == FEMU_OPAL_COMID_KMIP &&
           committed(o)->kpio.life == FEMU_OPAL_LIFE_MANUFACTURED;
}

/* a Protocol 03h Send (KPIO 3.3.4); the checks ran in send_check */
static FemuOpalIf km_send(FemuOpal *o, const uint8_t *buf, uint32_t len)
{
    uint32_t n;

    /* Extended ComID 0801h:0000h; reserved fields are ignored */
    if (len < KM_HDR || get16(buf + 4) != FEMU_OPAL_COMID_KMIP ||
        get16(buf + 6)) {
        return FEMU_OPAL_IF_INVALID;
    }
    n = get32(buf + 16);
    if (n > len - KM_HDR) {
        return FEMU_OPAL_IF_INVALID;
    }
    km_run(o, buf + KM_HDR, n);
    return FEMU_OPAL_IF_GOOD;
}

/* a Protocol 03h Receive: the response, or a header that says its size */
static void km_recv(FemuOpal *o, uint8_t *buf, uint32_t al)
{
    uint8_t h[KM_HDR] = { 0 };

    if (o->klen && al >= o->klen) {
        memcpy(buf, o->kresp, o->klen);
        o->consume = CONSUME_KMIP;
        return;
    }
    put16(h + 4, FEMU_OPAL_COMID_KMIP);
    if (o->klen) {
        put32(h + 8, o->klen);
        put32(h + 12, o->klen);
    }
    memcpy(buf, h, MIN(al, sizeof(h)));
}
