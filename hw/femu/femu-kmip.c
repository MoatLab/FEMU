/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * FEMU KMIP subset for TCG Key Per I/O: TTLV decode and encode (KMIP 2.0,
 * 9.1) and AES key wrap (RFC 3394). The decoder trusts no length: each
 * item must fit inside its parent, and the depth, width and item count
 * have fixed limits, so a host buffer cannot make it read past the end.
 */

#include "qemu/osdep.h"
#include "crypto/aes.h"
#include "femu-kmip.h"

static uint32_t be24(const uint8_t *p)
{
    return (uint32_t)p[0] << 16 | (uint32_t)p[1] << 8 | p[2];
}

static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | be24(p + 1);
}

static uint64_t be64(const uint8_t *p)
{
    return (uint64_t)be32(p) << 32 | be32(p + 4);
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24;
    p[1] = v >> 16;
    p[2] = v >> 8;
    p[3] = v;
}

static void put_be64(uint8_t *p, uint64_t v)
{
    put_be32(p, v >> 32);
    put_be32(p + 4, v);
}

void femu_kmip_wipe(void *p, size_t n)
{
    volatile uint8_t *q = p;    /* keeps the stores to dead memory */

    while (n--) {
        *q++ = 0;
    }
}

/* the value size a fixed-size type must have, or 0 for a variable one */
static uint32_t fixed_len(uint8_t type)
{
    switch (type) {
    case FEMU_KMIP_INT:
    case FEMU_KMIP_ENUM:
    case FEMU_KMIP_INTERVAL:
        return 4;
    case FEMU_KMIP_LONG:
    case FEMU_KMIP_BOOL:
    case FEMU_KMIP_TIME:
        return 8;
    default:
        return 0;
    }
}

/* decode the items in [off, end) as children of @parent */
static FemuKmipErr parse_range(FemuKmipMsg *m, const uint8_t *buf,
                               uint32_t off, uint32_t end, int parent,
                               int depth)
{
    int prev = -1;
    int count = 0;

    while (off < end) {
        FemuKmipItem *it;
        uint64_t pad;
        uint32_t i;
        uint8_t type;
        uint32_t len;
        FemuKmipErr r;

        if (end - off < 8) {
            return FEMU_KMIP_E_SHORT;
        }
        if (buf[off] != 0x42) {
            return FEMU_KMIP_E_TAG;
        }
        type = buf[off + 3];
        len = be32(buf + off + 4);
        if (type < FEMU_KMIP_STRUCT || type > FEMU_KMIP_INTERVAL ||
            (fixed_len(type) && len != fixed_len(type)) ||
            ((type == FEMU_KMIP_STRUCT || type == FEMU_KMIP_BIGINT) &&
             len % 8)) {
            return FEMU_KMIP_E_TYPE;
        }
        pad = ((uint64_t)len + 7) & ~(uint64_t)7;
        if (8 + pad > end - off) {
            return FEMU_KMIP_E_OVERRUN;
        }
        for (i = len; i < pad; i++) {
            if (buf[off + 8 + i]) {
                return FEMU_KMIP_E_PAD;
            }
        }
        if (m->n >= FEMU_KMIP_MAX_ITEMS) {
            return FEMU_KMIP_E_COUNT;
        }
        if (++count > FEMU_KMIP_MAX_CHILDREN) {
            return FEMU_KMIP_E_WIDTH;
        }
        it = &m->it[m->n];
        it->tag = be24(buf + off);
        it->type = type;
        it->depth = depth;
        it->len = len;
        it->val = buf + off + 8;
        it->parent = parent;
        it->first = -1;
        it->next = -1;
        if (prev >= 0) {
            m->it[prev].next = m->n;
        } else if (parent >= 0) {
            m->it[parent].first = m->n;
        }
        prev = m->n++;
        if (type == FEMU_KMIP_STRUCT && len) {
            if (depth + 1 >= FEMU_KMIP_MAX_DEPTH) {
                return FEMU_KMIP_E_DEPTH;
            }
            r = parse_range(m, buf, off + 8, off + 8 + len, prev, depth + 1);
            if (r != FEMU_KMIP_OK) {
                return r;
            }
        }
        off += 8 + pad;
    }
    return FEMU_KMIP_OK;
}

FemuKmipErr femu_kmip_parse(FemuKmipMsg *m, const uint8_t *buf, uint32_t len)
{
    FemuKmipErr r;

    m->n = 0;
    if (len < 8) {
        return FEMU_KMIP_E_SHORT;
    }
    r = parse_range(m, buf, 0, len, -1, 0);
    if (r == FEMU_KMIP_OK &&
        (m->n == 0 || m->it[0].next != -1 ||
         m->it[0].type != FEMU_KMIP_STRUCT)) {
        r = FEMU_KMIP_E_TOP;
    }
    if (r != FEMU_KMIP_OK) {
        m->n = 0;
    }
    return r;
}

int femu_kmip_child(const FemuKmipMsg *m, int parent, uint32_t tag, int nth)
{
    int i;

    if (parent >= m->n) {
        return -1;
    }
    i = parent < 0 ? (m->n ? 0 : -1) : m->it[parent].first;
    for (; i >= 0; i = m->it[i].next) {
        if ((!tag || m->it[i].tag == tag) && nth-- == 0) {
            return i;
        }
    }
    return -1;
}

int femu_kmip_count(const FemuKmipMsg *m, int parent, uint32_t tag)
{
    int n = 0;

    while (femu_kmip_child(m, parent, tag, n) >= 0) {
        n++;
    }
    return n;
}

bool femu_kmip_u32(const FemuKmipMsg *m, int i, uint8_t type, uint32_t *v)
{
    if (i < 0 || i >= m->n || m->it[i].type != type ||
        m->it[i].len != 4) {
        return false;
    }
    *v = be32(m->it[i].val);
    return true;
}

bool femu_kmip_u64(const FemuKmipMsg *m, int i, uint8_t type, uint64_t *v)
{
    if (i < 0 || i >= m->n || m->it[i].type != type ||
        m->it[i].len != 8) {
        return false;
    }
    *v = be64(m->it[i].val);
    return true;
}

bool femu_kmip_text_is(const FemuKmipMsg *m, int i, const char *s)
{
    size_t n = strlen(s);

    return i >= 0 && i < m->n && m->it[i].type == FEMU_KMIP_TEXT &&
           m->it[i].len == n && !memcmp(m->it[i].val, s, n);
}

void femu_kmip_enc_init(FemuKmipEnc *e, uint8_t *buf, uint32_t cap)
{
    memset(e, 0, sizeof(*e));
    e->buf = buf;
    e->cap = cap;
}

/* one item header and @n value bytes, zero padded to 8 */
static uint8_t *enc_item(FemuKmipEnc *e, uint32_t tag, uint8_t type,
                         uint32_t n)
{
    uint64_t pad = ((uint64_t)n + 7) & ~(uint64_t)7;
    uint8_t *p;

    if (e->overflow || 8 + pad > e->cap - e->len) {
        e->overflow = true;
        return NULL;
    }
    p = e->buf + e->len;
    put_be32(p, tag << 8 | type);
    put_be32(p + 4, n);
    memset(p + 8, 0, pad);
    e->len += 8 + pad;
    return p + 8;
}

void femu_kmip_open(FemuKmipEnc *e, uint32_t tag)
{
    uint32_t at = e->len;

    if (e->depth >= FEMU_KMIP_MAX_DEPTH) {
        e->overflow = true;
        return;
    }
    if (enc_item(e, tag, FEMU_KMIP_STRUCT, 0)) {
        e->open[e->depth++] = at;
    }
}

void femu_kmip_close(FemuKmipEnc *e)
{
    uint32_t at;

    if (e->overflow || !e->depth) {
        e->overflow = true;
        return;
    }
    at = e->open[--e->depth];
    put_be32(e->buf + at + 4, e->len - at - 8);
}

void femu_kmip_put_int(FemuKmipEnc *e, uint32_t tag, uint32_t v)
{
    uint8_t *p = enc_item(e, tag, FEMU_KMIP_INT, 4);

    if (p) {
        put_be32(p, v);
    }
}

void femu_kmip_put_enum(FemuKmipEnc *e, uint32_t tag, uint32_t v)
{
    uint8_t *p = enc_item(e, tag, FEMU_KMIP_ENUM, 4);

    if (p) {
        put_be32(p, v);
    }
}

void femu_kmip_put_u64(FemuKmipEnc *e, uint32_t tag, uint8_t type,
                       uint64_t v)
{
    uint8_t *p = enc_item(e, tag, type, 8);

    if (p) {
        put_be64(p, v);
    }
}

void femu_kmip_put_text(FemuKmipEnc *e, uint32_t tag, const void *s,
                        uint32_t n)
{
    uint8_t *p = enc_item(e, tag, FEMU_KMIP_TEXT, n);

    if (p) {
        memcpy(p, s, n);
    }
}

void femu_kmip_put_bytes(FemuKmipEnc *e, uint32_t tag, const void *p,
                         uint32_t n)
{
    uint8_t *q = enc_item(e, tag, FEMU_KMIP_BYTES, n);

    if (q) {
        memcpy(q, p, n);
    }
}

static const uint8_t kw_iv[8] = {
    0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6,
};

static bool kw_key_ok(uint32_t kek_len)
{
    return kek_len == 16 || kek_len == 24 || kek_len == 32;
}

bool femu_aes_kw_wrap(const uint8_t *kek, uint32_t kek_len,
                      const uint8_t *in, uint32_t n, uint8_t *out)
{
    uint32_t blocks = n / 8;
    uint8_t b[16];
    AES_KEY key;
    uint32_t i;
    uint32_t j;

    if (!kw_key_ok(kek_len) || n < 16 || n % 8 ||
        AES_set_encrypt_key(kek, kek_len * 8, &key)) {
        return false;
    }
    memcpy(out, kw_iv, 8);
    memmove(out + 8, in, n);
    for (j = 0; j < 6; j++) {
        for (i = 1; i <= blocks; i++) {
            uint64_t t = (uint64_t)blocks * j + i;
            uint64_t a;

            memcpy(b, out, 8);
            memcpy(b + 8, out + 8 * i, 8);
            AES_encrypt(b, b, &key);
            a = be64(b) ^ t;
            put_be64(out, a);
            memcpy(out + 8 * i, b + 8, 8);
        }
    }
    femu_kmip_wipe(b, sizeof(b));
    femu_kmip_wipe(&key, sizeof(key));
    return true;
}

bool femu_aes_kw_unwrap(const uint8_t *kek, uint32_t kek_len,
                        const uint8_t *in, uint32_t n, uint8_t *out)
{
    uint32_t blocks;
    uint8_t a[8];
    uint8_t b[16];
    uint8_t diff = 0;
    AES_KEY key;
    uint32_t i;
    int j;
    bool ok;

    if (!kw_key_ok(kek_len) || n < 24 || n % 8 ||
        AES_set_decrypt_key(kek, kek_len * 8, &key)) {
        if (out && n > 8) {
            femu_kmip_wipe(out, n - 8);
        }
        femu_kmip_wipe(&key, sizeof(key));
        return false;
    }
    blocks = n / 8 - 1;
    memcpy(a, in, 8);
    memmove(out, in + 8, n - 8);
    for (j = 5; j >= 0; j--) {
        for (i = blocks; i >= 1; i--) {
            uint64_t t = (uint64_t)blocks * j + i;

            put_be64(b, be64(a) ^ t);
            memcpy(b + 8, out + 8 * (i - 1), 8);
            AES_decrypt(b, b, &key);
            memcpy(a, b, 8);
            memcpy(out + 8 * (i - 1), b + 8, 8);
        }
    }
    for (i = 0; i < 8; i++) {
        diff |= a[i] ^ kw_iv[i];
    }
    ok = (diff == 0);
    if (!ok) {
        femu_kmip_wipe(out, n - 8);
    }
    femu_kmip_wipe(a, sizeof(a));
    femu_kmip_wipe(b, sizeof(b));
    femu_kmip_wipe(&key, sizeof(key));
    return ok;
}
