/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Unit test of hw/femu/femu-kmip.c: AES key wrap against RFC 3394 4.1 to
 * 4.6, the TTLV decoder against the KMIP messages of the TCG Key Per I/O
 * application note, one refusal per decoder rule, a mutation loop over
 * the note's messages, and the encoder against a note response.
 */

#include "qemu/osdep.h"
#include "hw/femu/femu-kmip.h"
#include "kpio-an-vectors.h"

/* parse @hex into @out; returns the byte count */
static size_t unhex(uint8_t *out, const char *hex)
{
    size_t n = strlen(hex) / 2;
    size_t i;

    g_assert_cmpuint(strlen(hex) % 2, ==, 0);
    for (i = 0; i < n; i++) {
        unsigned v;

        g_assert_cmpint(sscanf(hex + 2 * i, "%2x", &v), ==, 1);
        out[i] = v;
    }
    return n;
}

static const struct {
    const char *kek;
    const char *key;
    const char *wrapped;
} rfc3394[] = {
    { "000102030405060708090A0B0C0D0E0F",
      "00112233445566778899AABBCCDDEEFF",
      "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5" },
    { "000102030405060708090A0B0C0D0E0F1011121314151617",
      "00112233445566778899AABBCCDDEEFF",
      "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D" },
    { "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
      "00112233445566778899AABBCCDDEEFF",
      "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7" },
    { "000102030405060708090A0B0C0D0E0F1011121314151617",
      "00112233445566778899AABBCCDDEEFF0001020304050607",
      "031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A93"
      "6BA814915C6762D2" },
    { "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
      "00112233445566778899AABBCCDDEEFF0001020304050607",
      "A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB895"
      "8CD5D17D6B254DA1" },
    { "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
      "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
      "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326"
      "CBC7F0E71A99F43BFB988B9B7A02DD21" },
};

static void test_kw_rfc3394(void)
{
    for (size_t t = 0; t < ARRAY_SIZE(rfc3394); t++) {
        uint8_t kek[32];
        uint8_t key[32];
        uint8_t want[40];
        uint8_t got[40];
        size_t kl = unhex(kek, rfc3394[t].kek);
        size_t n = unhex(key, rfc3394[t].key);

        g_assert_cmpuint(unhex(want, rfc3394[t].wrapped), ==, n + 8);
        g_assert_true(femu_aes_kw_wrap(kek, kl, key, n, got));
        g_assert_cmpmem(got, n + 8, want, n + 8);
        memset(got, 0xEE, sizeof(got));
        g_assert_true(femu_aes_kw_unwrap(kek, kl, want, n + 8, got));
        g_assert_cmpmem(got, n, key, n);
    }
}

/* any changed byte or a wrong key fails, and leaves zeros behind */
static void test_kw_integrity(void)
{
    uint8_t kek[32];
    uint8_t wrapped[40];
    uint8_t out[32];
    uint8_t zero[32] = { 0 };
    size_t kl = unhex(kek, rfc3394[5].kek);
    size_t n = unhex(wrapped, rfc3394[5].wrapped);

    for (size_t i = 0; i < n; i++) {
        wrapped[i] ^= 0x01;
        memset(out, 0xEE, sizeof(out));
        g_assert_false(femu_aes_kw_unwrap(kek, kl, wrapped, n, out));
        g_assert_cmpmem(out, n - 8, zero, n - 8);
        wrapped[i] ^= 0x01;
    }
    kek[31] ^= 0x80;
    g_assert_false(femu_aes_kw_unwrap(kek, kl, wrapped, n, out));
    kek[31] ^= 0x80;
    g_assert_true(femu_aes_kw_unwrap(kek, kl, wrapped, n, out));
}

static void test_kw_sizes(void)
{
    uint8_t kek[32] = { 0 };
    uint8_t in[48] = { 0 };
    uint8_t out[56];

    g_assert_false(femu_aes_kw_wrap(kek, 20, in, 16, out));
    g_assert_false(femu_aes_kw_wrap(kek, 32, in, 8, out));
    g_assert_false(femu_aes_kw_wrap(kek, 32, in, 20, out));
    g_assert_false(femu_aes_kw_unwrap(kek, 32, in, 16, out));
    g_assert_false(femu_aes_kw_unwrap(kek, 32, in, 28, out));
    g_assert_false(femu_aes_kw_unwrap(kek, 0, in, 24, out));

    /* a refused size still clears the @n - 8 output bytes */
    for (size_t t = 0; t < 3; t++) {
        static const uint32_t kl[3] = { 0, 32, 32 };
        static const uint32_t n[3] = { 24, 16, 28 };
        uint8_t zero[32] = { 0 };

        memset(out, 0xEE, sizeof(out));
        g_assert_false(femu_aes_kw_unwrap(kek, kl[t], in, n[t], out));
        g_assert_cmpmem(out, n[t] - 8, zero, n[t] - 8);
    }
}

typedef struct AnVec {
    const char *name;
    const uint8_t *p;
    uint32_t n;
} AnVec;

#define AN(x) { #x, x, sizeof(x) }

static const AnVec an_all[] = {
    AN(an_kek_plain_req), AN(an_kek_plain_rsp), AN(an_kek1_new_req),
    AN(an_kek1_new_rsp), AN(an_kek2_req), AN(an_kek2_rsp),
    AN(an_mek_req), AN(an_mek_rsp),
};

static void test_parse_an(void)
{
    static FemuKmipMsg m;

    for (size_t i = 0; i < ARRAY_SIZE(an_all); i++) {
        g_test_message("%s", an_all[i].name);
        g_assert_cmpint(femu_kmip_parse(&m, an_all[i].p, an_all[i].n), ==,
                        FEMU_KMIP_OK);
        g_assert_cmpint(m.n, >, 5);
    }
}

/* the value of the vendor attribute @name in an Attributes structure */
static int vendor_attr(const FemuKmipMsg *m, int attrs, const char *name)
{
    int a;

    for (int k = 0;
         (a = femu_kmip_child(m, attrs, FEMU_KMIP_T_ATTRIBUTE, k)) >= 0;
         k++) {
        if (femu_kmip_text_is(m, femu_kmip_child(m, a, FEMU_KMIP_T_VENDOR_ID,
                                                 0), "TCG-SWG") &&
            femu_kmip_text_is(m, femu_kmip_child(m, a, FEMU_KMIP_T_ATTR_NAME,
                                                 0), name)) {
            return femu_kmip_child(m, a, FEMU_KMIP_T_ATTR_VALUE, 0);
        }
    }
    return -1;
}

/* the AN MEK request: two halves, each unwraps with KEK1 = 00h..1Fh */
static void test_an_mek(void)
{
    static FemuKmipMsg m;
    static const char *half[2] = {
        "a0112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f",
        "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f",
    };
    static const uint32_t link[2] = { 0x10B, 0x10A };
    uint8_t kek1[32];
    uint32_t v;
    int hdr;

    for (int i = 0; i < 32; i++) {
        kek1[i] = i;
    }
    g_assert_cmpint(femu_kmip_parse(&m, an_mek_req, sizeof(an_mek_req)), ==,
                    FEMU_KMIP_OK);
    g_assert_cmpuint(m.it[0].tag, ==, FEMU_KMIP_T_REQ_MESSAGE);
    hdr = femu_kmip_child(&m, 0, FEMU_KMIP_T_REQ_HEADER, 0);
    g_assert_true(femu_kmip_u32(&m, femu_kmip_child(&m, hdr,
                                FEMU_KMIP_T_BATCH_COUNT, 0),
                                FEMU_KMIP_INT, &v));
    g_assert_cmpuint(v, ==, 2);
    g_assert_cmpint(femu_kmip_count(&m, 0, FEMU_KMIP_T_BATCH_ITEM), ==, 2);
    for (int b = 0; b < 2; b++) {
        int bi = femu_kmip_child(&m, 0, FEMU_KMIP_T_BATCH_ITEM, b);
        int pl = femu_kmip_child(&m, bi, FEMU_KMIP_T_REQ_PAYLOAD, 0);
        int at = femu_kmip_child(&m, pl, FEMU_KMIP_T_ATTRIBUTES, 0);
        int cp = femu_kmip_child(&m, at, FEMU_KMIP_T_CRYPTO_PARAMS, 0);
        int lk = femu_kmip_child(&m, at, FEMU_KMIP_T_LINK, 0);
        int kb = femu_kmip_child(&m, femu_kmip_child(&m, pl,
                                 FEMU_KMIP_T_SYMMETRIC_KEY, 0),
                                 FEMU_KMIP_T_KEY_BLOCK, 0);
        int kv = femu_kmip_child(&m, kb, FEMU_KMIP_T_KEY_VALUE, 0);
        uint8_t want[32];
        uint8_t got[32];

        g_assert_true(femu_kmip_u32(&m, femu_kmip_child(&m, bi,
                                    FEMU_KMIP_T_OPERATION, 0),
                                    FEMU_KMIP_ENUM, &v));
        g_assert_cmphex(v, ==, 0x2A);           /* Import */
        g_assert_true(femu_kmip_u32(&m, femu_kmip_child(&m, cp,
                                    FEMU_KMIP_T_KEY_ROLE, 0),
                                    FEMU_KMIP_ENUM, &v));
        g_assert_cmpuint(v, ==, 3);             /* DEK */
        g_assert_true(femu_kmip_u32(&m, vendor_attr(&m, at, "NamespaceID"),
                                    FEMU_KMIP_INT, &v));
        g_assert_cmpuint(v, ==, 1);
        g_assert_true(femu_kmip_u32(&m, vendor_attr(&m, at, "KeyTag"),
                                    FEMU_KMIP_INT, &v));
        g_assert_cmpuint(v, ==, 1);
        g_assert_true(femu_kmip_u32(&m, femu_kmip_child(&m, lk,
                                    FEMU_KMIP_T_LINK_TYPE, 0),
                                    FEMU_KMIP_ENUM, &v));
        g_assert_cmphex(v, ==, link[b]);
        g_assert_cmpuint(m.it[kv].type, ==, FEMU_KMIP_BYTES);
        g_assert_cmpuint(m.it[kv].len, ==, 40);
        g_assert_true(femu_aes_kw_unwrap(kek1, 32, m.it[kv].val, 40, got));
        unhex(want, half[b]);
        g_assert_cmpmem(got, 32, want, 32);
    }
}

/* the plaintext KEK1 is a Key Material inside a Key Value structure */
static void test_an_kek(void)
{
    static FemuKmipMsg m;
    int pl;
    int kv;
    int km;
    int uid;

    g_assert_cmpint(femu_kmip_parse(&m, an_kek_plain_req,
                                    sizeof(an_kek_plain_req)), ==,
                    FEMU_KMIP_OK);
    pl = femu_kmip_child(&m, femu_kmip_child(&m, 0, FEMU_KMIP_T_BATCH_ITEM,
                         0), FEMU_KMIP_T_REQ_PAYLOAD, 0);
    kv = femu_kmip_child(&m, femu_kmip_child(&m, femu_kmip_child(&m, pl,
                         FEMU_KMIP_T_SYMMETRIC_KEY, 0),
                         FEMU_KMIP_T_KEY_BLOCK, 0), FEMU_KMIP_T_KEY_VALUE, 0);
    g_assert_cmpuint(m.it[kv].type, ==, FEMU_KMIP_STRUCT);
    km = femu_kmip_child(&m, kv, FEMU_KMIP_T_KEY_MATERIAL, 0);
    g_assert_cmpuint(m.it[km].len, ==, 32);
    for (int i = 0; i < 32; i++) {
        g_assert_cmpuint(m.it[km].val[i], ==, i);
    }
    uid = vendor_attr(&m, femu_kmip_child(&m, pl, FEMU_KMIP_T_ATTRIBUTES, 0),
                      "UID");
    g_assert_cmpuint(m.it[uid].len, ==, 8);
    g_assert_cmpmem(m.it[uid].val, 8,
                    "\x00\x00\x12\x02\x00\x01\x00\x01", 8);
}

/* the wrapped KEK updates of the note unwrap with KEK1 */
static void test_an_kek_wrapped(void)
{
    static FemuKmipMsg m;
    static const struct {
        const uint8_t *p;
        uint32_t n;
        uint8_t first;
    } v[] = {
        { an_kek1_new_req, sizeof(an_kek1_new_req), 0xAB },
        { an_kek2_req, sizeof(an_kek2_req), 0xDE },
    };
    uint8_t kek1[32];

    for (int i = 0; i < 32; i++) {
        kek1[i] = i;
    }
    for (size_t t = 0; t < ARRAY_SIZE(v); t++) {
        uint8_t got[32];
        int pl;
        int kv;

        g_assert_cmpint(femu_kmip_parse(&m, v[t].p, v[t].n), ==, FEMU_KMIP_OK);
        pl = femu_kmip_child(&m, femu_kmip_child(&m, 0,
                             FEMU_KMIP_T_BATCH_ITEM, 0),
                             FEMU_KMIP_T_REQ_PAYLOAD, 0);
        kv = femu_kmip_child(&m, femu_kmip_child(&m, femu_kmip_child(&m, pl,
                             FEMU_KMIP_T_SYMMETRIC_KEY, 0),
                             FEMU_KMIP_T_KEY_BLOCK, 0),
                             FEMU_KMIP_T_KEY_VALUE, 0);
        g_assert_true(femu_aes_kw_unwrap(kek1, 32, m.it[kv].val,
                                         m.it[kv].len, got));
        g_assert_cmphex(got[0], ==, v[t].first);
        g_assert_cmphex(got[1], ==, 0xC1 + (v[t].first == 0xDE ? 0x30 : 0));
        for (int i = 2; i < 32; i++) {
            g_assert_cmpuint(got[i], ==, i);
        }
    }
}

/* build a buffer from 8-byte headers and value words */
static uint32_t hdr(uint8_t *p, uint32_t tag, uint8_t type, uint32_t len)
{
    p[0] = tag >> 16;
    p[1] = tag >> 8;
    p[2] = tag;
    p[3] = type;
    p[4] = len >> 24;
    p[5] = len >> 16;
    p[6] = len >> 8;
    p[7] = len;
    return 8;
}

static void test_parse_refusals(void)
{
    static FemuKmipMsg m;
    static uint8_t b[8192];
    uint32_t n;

    /* SHORT: fewer than 8 bytes */
    memset(b, 0, sizeof(b));
    g_assert_cmpint(femu_kmip_parse(&m, b, 7), ==, FEMU_KMIP_E_SHORT);

    /* TAG: the first byte is not 42h */
    hdr(b, 0x430078, FEMU_KMIP_STRUCT, 0);
    g_assert_cmpint(femu_kmip_parse(&m, b, 8), ==, FEMU_KMIP_E_TAG);

    /* TYPE: type 0, type 0Bh, an Integer of 8 bytes, a structure of 5 */
    hdr(b, 0x420078, 0, 0);
    g_assert_cmpint(femu_kmip_parse(&m, b, 8), ==, FEMU_KMIP_E_TYPE);
    hdr(b, 0x420078, 0x0B, 0);
    g_assert_cmpint(femu_kmip_parse(&m, b, 8), ==, FEMU_KMIP_E_TYPE);
    n = hdr(b, 0x420078, FEMU_KMIP_STRUCT, 16);
    hdr(b + n, 0x42000D, FEMU_KMIP_INT, 8);
    g_assert_cmpint(femu_kmip_parse(&m, b, 24), ==, FEMU_KMIP_E_TYPE);
    hdr(b, 0x420078, FEMU_KMIP_STRUCT, 5);
    g_assert_cmpint(femu_kmip_parse(&m, b, 16), ==, FEMU_KMIP_E_TYPE);

    /* OVERRUN: a child longer than its parent, a top past the buffer */
    memset(b, 0, sizeof(b));
    n = hdr(b, 0x420078, FEMU_KMIP_STRUCT, 16);
    hdr(b + n, 0x420094, FEMU_KMIP_TEXT, 16);
    g_assert_cmpint(femu_kmip_parse(&m, b, 24), ==, FEMU_KMIP_E_OVERRUN);
    hdr(b, 0x420078, FEMU_KMIP_STRUCT, 0xFFFFFFF8);
    g_assert_cmpint(femu_kmip_parse(&m, b, 64), ==, FEMU_KMIP_E_OVERRUN);

    /* PAD: a text of 3 bytes with a nonzero padding byte */
    memset(b, 0, sizeof(b));
    n = hdr(b, 0x420078, FEMU_KMIP_STRUCT, 16);
    hdr(b + n, 0x420094, FEMU_KMIP_TEXT, 3);
    b[n + 8 + 5] = 1;
    g_assert_cmpint(femu_kmip_parse(&m, b, 24), ==, FEMU_KMIP_E_PAD);

    /* DEPTH: MAX_DEPTH levels pass, one more level fails */
    for (int lv = FEMU_KMIP_MAX_DEPTH; lv <= FEMU_KMIP_MAX_DEPTH + 1; lv++) {
        memset(b, 0, sizeof(b));
        for (int d = 0; d < lv; d++) {
            hdr(b + 8 * d, 0x420078, FEMU_KMIP_STRUCT, 8 * (lv - 1 - d));
        }
        g_assert_cmpint(femu_kmip_parse(&m, b, 8 * lv), ==,
                        lv > FEMU_KMIP_MAX_DEPTH ? FEMU_KMIP_E_DEPTH :
                        FEMU_KMIP_OK);
    }

    /* WIDTH: 65 empty structures in one */
    memset(b, 0, sizeof(b));
    n = hdr(b, 0x420078, FEMU_KMIP_STRUCT, 65 * 8);
    for (int i = 0; i < 65; i++) {
        n += hdr(b + n, 0x42000F, FEMU_KMIP_STRUCT, 0);
    }
    g_assert_cmpint(femu_kmip_parse(&m, b, n), ==, FEMU_KMIP_E_WIDTH);

    /* COUNT: 1 + 5 x (1 + 63) items, more than 256 */
    memset(b, 0, sizeof(b));
    n = hdr(b, 0x420078, FEMU_KMIP_STRUCT, 5 * 64 * 8);
    for (int s = 0; s < 5; s++) {
        n += hdr(b + n, 0x42000F, FEMU_KMIP_STRUCT, 63 * 8);
        for (int i = 0; i < 63; i++) {
            n += hdr(b + n, 0x420079, FEMU_KMIP_STRUCT, 0);
        }
    }
    g_assert_cmpint(femu_kmip_parse(&m, b, n), ==, FEMU_KMIP_E_COUNT);

    /* TOP: two top items, a top Integer, trailing bytes after the top */
    memset(b, 0, sizeof(b));
    hdr(b, 0x420078, FEMU_KMIP_STRUCT, 0);
    hdr(b + 8, 0x420078, FEMU_KMIP_STRUCT, 0);
    g_assert_cmpint(femu_kmip_parse(&m, b, 16), ==, FEMU_KMIP_E_TOP);
    hdr(b, 0x42000D, FEMU_KMIP_INT, 4);
    g_assert_cmpint(femu_kmip_parse(&m, b, 16), ==, FEMU_KMIP_E_TOP);
    hdr(b, 0x420078, FEMU_KMIP_STRUCT, 0);
    g_assert_cmpint(femu_kmip_parse(&m, b, 12), ==, FEMU_KMIP_E_SHORT);

    /* a refused parse leaves no items behind */
    g_assert_cmpint(m.n, ==, 0);
}

/* every accepted item lies inside the buffer and inside its parent */
static void check_bounds(const FemuKmipMsg *m, const uint8_t *buf,
                         uint32_t len)
{
    for (int i = 0; i < m->n; i++) {
        const FemuKmipItem *it = &m->it[i];

        g_assert_true(it->val >= buf + 8);
        g_assert_true(it->val + it->len <= buf + len);
        if (it->parent >= 0) {
            const FemuKmipItem *p = &m->it[it->parent];

            g_assert_true(it->val - 8 >= p->val);
            g_assert_true(it->val + it->len <= p->val + p->len);
        }
    }
}

/* random flips, byte sets and cuts of the note messages; seed fixed */
static void test_parse_mutations(void)
{
    static FemuKmipMsg m;
    static uint8_t b[2048];
    GRand *r = g_rand_new_with_seed(0x4B50494F);
    int ok = 0;
    int bad = 0;

    for (int round = 0; round < 40000; round++) {
        const AnVec *v = &an_all[round % ARRAY_SIZE(an_all)];
        uint32_t n = v->n;
        int edits = g_rand_int_range(r, 1, 5);

        memcpy(b, v->p, n);
        for (int e = 0; e < edits; e++) {
            uint32_t at = g_rand_int_range(r, 0, n);

            switch (g_rand_int_range(r, 0, 4)) {
            case 0:
                b[at] ^= 1u << g_rand_int_range(r, 0, 8);
                break;
            case 1:
                b[at] = g_rand_int_range(r, 0, 256);
                break;
            case 2:
                b[at] = (at % 8 == 4) ? 0xFF : 0x00;
                break;
            default:
                n = at ? at : 1;
                break;
            }
        }
        if (femu_kmip_parse(&m, b, n) == FEMU_KMIP_OK) {
            check_bounds(&m, b, n);
            ok++;
        } else {
            g_assert_cmpint(m.n, ==, 0);
            bad++;
        }
    }
    g_test_message("mutations: %d accepted, %d refused", ok, bad);
    g_assert_cmpint(ok, >, 0);
    g_assert_cmpint(bad, >, 0);
    g_rand_free(r);
}

/* the note's plaintext KEK response, rebuilt byte for byte */
static void test_encode_an_rsp(void)
{
    static const char uid[] = "c51a6ce0-e11c-4320-80c2-f1f270d2368e";
    uint8_t buf[sizeof(an_kek_plain_rsp)];
    uint8_t one = 1;
    FemuKmipEnc e;

    femu_kmip_enc_init(&e, buf, sizeof(buf));
    femu_kmip_open(&e, FEMU_KMIP_T_RSP_MESSAGE);
    femu_kmip_open(&e, FEMU_KMIP_T_RSP_HEADER);
    femu_kmip_open(&e, FEMU_KMIP_T_PROTO_VERSION);
    femu_kmip_put_int(&e, FEMU_KMIP_T_PROTO_MAJOR, 2);
    femu_kmip_put_int(&e, FEMU_KMIP_T_PROTO_MINOR, 1);
    femu_kmip_close(&e);
    femu_kmip_put_u64(&e, FEMU_KMIP_T_TIME_STAMP, FEMU_KMIP_TIME, 0);
    femu_kmip_put_int(&e, FEMU_KMIP_T_BATCH_COUNT, 1);
    femu_kmip_close(&e);
    femu_kmip_open(&e, FEMU_KMIP_T_BATCH_ITEM);
    femu_kmip_put_enum(&e, FEMU_KMIP_T_OPERATION, 0x2A);
    femu_kmip_put_bytes(&e, FEMU_KMIP_T_BATCH_ITEM_ID, &one, 1);
    femu_kmip_put_enum(&e, FEMU_KMIP_T_RESULT_STATUS, 0);
    femu_kmip_open(&e, FEMU_KMIP_T_RSP_PAYLOAD);
    femu_kmip_put_text(&e, FEMU_KMIP_T_UNIQUE_ID, uid, strlen(uid));
    femu_kmip_close(&e);
    femu_kmip_close(&e);
    femu_kmip_close(&e);
    g_assert_false(e.overflow);
    g_assert_cmpint(e.depth, ==, 0);
    g_assert_cmpuint(e.len, ==, sizeof(an_kek_plain_rsp));
    g_assert_cmpmem(buf, e.len, an_kek_plain_rsp, sizeof(an_kek_plain_rsp));
}

/* a full buffer sets overflow; a close with nothing open does too */
static void test_encode_overflow(void)
{
    uint8_t buf[24];
    FemuKmipEnc e;

    femu_kmip_enc_init(&e, buf, sizeof(buf));
    femu_kmip_open(&e, FEMU_KMIP_T_RSP_MESSAGE);
    femu_kmip_put_int(&e, FEMU_KMIP_T_BATCH_COUNT, 1);
    g_assert_false(e.overflow);
    femu_kmip_put_int(&e, FEMU_KMIP_T_BATCH_COUNT, 2);
    g_assert_true(e.overflow);
    g_assert_cmpuint(e.len, ==, 24);

    femu_kmip_enc_init(&e, buf, sizeof(buf));
    femu_kmip_close(&e);
    g_assert_true(e.overflow);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/femu/kmip/kw-rfc3394", test_kw_rfc3394);
    g_test_add_func("/femu/kmip/kw-integrity", test_kw_integrity);
    g_test_add_func("/femu/kmip/kw-sizes", test_kw_sizes);
    g_test_add_func("/femu/kmip/parse-an", test_parse_an);
    g_test_add_func("/femu/kmip/an-mek", test_an_mek);
    g_test_add_func("/femu/kmip/an-kek", test_an_kek);
    g_test_add_func("/femu/kmip/an-kek-wrapped", test_an_kek_wrapped);
    g_test_add_func("/femu/kmip/parse-refusals", test_parse_refusals);
    g_test_add_func("/femu/kmip/parse-mutations", test_parse_mutations);
    g_test_add_func("/femu/kmip/encode-an-rsp", test_encode_an_rsp);
    g_test_add_func("/femu/kmip/encode-overflow", test_encode_overflow);
    return g_test_run();
}
