/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * FEMU TCG Opal TPer tests: token codec, Level 0, the ComID state machine,
 * STACK_RESET and the Session Manager Properties method. The byte
 * fixtures come from the Core 2.01 and Opal 2.30 tables, not from the
 * encoder under test.
 */

#include "qemu/osdep.h"
#include <glib/gstdio.h>
#include "qemu/bswap.h"
#include "hw/femu/femu-opal.h"
#include "hw/femu/femu-hpke.h"
#include "hw/femu/femu-kmip.h"
#include "kpio-an-vectors.h"

static const FemuOpalCfg cfg = { .lba_size = 4096, .admins = 4, .users = 8 };

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

static uint16_t be16(const uint8_t *p)
{
    return (p[0] << 8) | p[1];
}

static void set32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24;
    p[1] = v >> 16;
    p[2] = v >> 8;
    p[3] = v;
}

/* one ComPacket, Packet and Subpacket around @payload (Core 3.2.3) */
static uint32_t frame(uint8_t *buf, const uint8_t *payload, uint32_t n,
                      uint16_t comid)
{
    uint32_t pad = -n & 3;

    memset(buf, 0, FEMU_OPAL_BUF);
    buf[4] = comid >> 8;
    buf[5] = comid;
    set32(buf + 16, 24 + 12 + n + pad);
    set32(buf + 20 + 20, 12 + n + pad);
    set32(buf + 20 + 24 + 8, n);
    memcpy(buf + 56, payload, n);
    return 56 + n + pad;
}

/* CALL SMUID Properties SL EL EOD SL 0 0 0 EL */
static const uint8_t props_call[] = {
    0xF8,
    0xA8, 0, 0, 0, 0, 0, 0, 0, 0xFF,
    0xA8, 0, 0, 0, 0, 0, 0, 0xFF, 0x01,
    0xF0, 0xF1,
    0xF9, 0xF0, 0x00, 0x00, 0x00, 0xF1,
};

static void test_decode_fixtures(void)
{
    FemuOpalTok t[8];
    /* tiny 5, short int 1234h, 8-byte UID, medium bytes of 16, empty atom */
    uint8_t ok[40] = { 0x05, 0x82, 0x12, 0x34,
                       0xA8, 0, 0, 0, 9, 0, 0, 0, 6,
                       0xD0, 0x10 };
    int n;

    ok[31] = 0xFF;
    ok[32] = 0xF0;
    n = femu_opal_decode(ok, 33, t, 8);
    g_assert_cmpint(n, ==, 5);
    g_assert_cmpint(t[0].type, ==, FEMU_OPAL_TOK_UINT);
    g_assert_cmpuint(t[0].val, ==, 5);
    g_assert_cmpuint(t[1].val, ==, 0x1234);
    g_assert_cmpint(t[2].type, ==, FEMU_OPAL_TOK_BYTES);
    g_assert_cmpuint(t[2].len, ==, 8);
    g_assert_cmpuint(t[3].len, ==, 16);
    g_assert_cmpint(t[4].type, ==, FEMU_OPAL_TOK_CTRL);
    g_assert_cmpuint(t[4].val, ==, 0xF0);
}

static void test_decode_errors(void)
{
    FemuOpalTok t[4];
    static const uint8_t sign_tiny[] = { 0x41 };
    static const uint8_t sign_short[] = { 0x91, 0x01 };
    static const uint8_t reserved[] = { 0xE4 };
    static const uint8_t reserved2[] = { 0xFD };
    static const uint8_t short_cut[] = { 0x84, 0x01 };
    static const uint8_t medium_cut[] = { 0xD0 };
    static const uint8_t wide_int[] = { 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    static const uint8_t empty_int[] = { 0x80 };
    static const uint8_t empty_medium[] = { 0xD0, 0x00 };
    static const uint8_t empty_long[] = { 0xE2, 0, 0, 0 };
    static const uint8_t empty_long_int[] = { 0xE0, 0, 0, 0 };

    g_assert_cmpint(femu_opal_decode(sign_tiny, 1, t, 4), ==, -1);
    g_assert_cmpint(femu_opal_decode(sign_short, 2, t, 4), ==, -1);
    g_assert_cmpint(femu_opal_decode(reserved, 1, t, 4), ==, -1);
    g_assert_cmpint(femu_opal_decode(reserved2, 1, t, 4), ==, -1);
    g_assert_cmpint(femu_opal_decode(short_cut, 2, t, 4), ==, -1);
    g_assert_cmpint(femu_opal_decode(medium_cut, 1, t, 4), ==, -1);
    g_assert_cmpint(femu_opal_decode(wide_int, 10, t, 4), ==, -1);
    g_assert_cmpint(femu_opal_decode(empty_int, 1, t, 4), ==, -1);
    g_assert_cmpint(femu_opal_decode(empty_medium, 2, t, 4), ==, -1);
    g_assert_cmpint(femu_opal_decode(empty_long, 4, t, 4), ==, -1);
    g_assert_cmpint(femu_opal_decode(empty_long_int, 4, t, 4), ==, -1);
}

static void test_decode_wide(void)
{
    FemuOpalTok t[4];
    /* nine bytes with a leading zero: legal, the value fits */
    static const uint8_t lead0[] = { 0x89, 0, 1, 2, 3, 4, 5, 6, 7, 8 };
    /* a medium integer atom of 3 bytes */
    static const uint8_t medium[] = { 0xC0, 0x03, 0x01, 0x02, 0x03 };
    /* the empty byte string A0 is legal */
    static const uint8_t a0[] = { 0xA0 };

    g_assert_cmpint(femu_opal_decode(lead0, 10, t, 4), ==, 1);
    g_assert_cmphex(t[0].val, ==, 0x0102030405060708ull);
    g_assert_cmpint(femu_opal_decode(medium, 5, t, 4), ==, 1);
    g_assert_cmphex(t[0].val, ==, 0x010203);
    g_assert_cmpint(femu_opal_decode(a0, 1, t, 4), ==, 1);
    g_assert_cmpint(t[0].type, ==, FEMU_OPAL_TOK_BYTES);
    g_assert_cmpuint(t[0].len, ==, 0);
}

static void test_encode(void)
{
    uint8_t b[4096];
    uint8_t big[2048] = { 0 };
    FemuOpalEnc e = { .buf = b, .cap = sizeof(b) };
    FemuOpalTok t[16];
    int n;

    femu_opal_enc_uint(&e, 63);
    femu_opal_enc_uint(&e, 64);
    femu_opal_enc_uint(&e, 0x123456);
    femu_opal_enc_uint(&e, UINT64_MAX);
    femu_opal_enc_bytes(&e, big, 0);
    femu_opal_enc_bytes(&e, big, 15);
    femu_opal_enc_bytes(&e, big, 16);
    femu_opal_enc_bytes(&e, big, 2048);
    g_assert_false(e.overflow);
    /* shortest atoms: 3F, 81 40, 83 12 34 56 */
    g_assert_cmpuint(b[0], ==, 0x3F);
    g_assert_cmpuint(b[1], ==, 0x81);
    g_assert_cmpuint(b[2], ==, 0x40);
    g_assert_cmpuint(b[3], ==, 0x83);
    g_assert_cmpuint(b[7], ==, 0x88);
    g_assert_cmpuint(b[16], ==, 0xA0);
    n = femu_opal_decode(b, e.len, t, 16);
    g_assert_cmpint(n, ==, 8);
    g_assert_cmpuint(t[3].val, ==, UINT64_MAX);
    g_assert_cmpuint(t[6].len, ==, 16);
    g_assert_cmpuint(t[7].len, ==, 2048);

    e = (FemuOpalEnc){ .buf = b, .cap = 4 };
    femu_opal_enc_bytes(&e, big, 8);
    g_assert_true(e.overflow);
}

static void test_level0(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t b[FEMU_OPAL_BUF] = { 0 };
    static const struct {
        uint32_t off;
        uint16_t code;
        uint8_t ver;
        uint8_t len;
    } d[] = {
        { 48, 0x0001, 0x10, 0x0c },
        { 64, 0x0002, 0x30, 0x0c },
        { 80, 0x0003, 0x10, 0x1c },
        { 112, 0x0005, 0x10, 0x0c },
        { 128, 0x0203, 0x23, 0x10 },
        { 148, 0x0402, 0x20, 0x0c },
        { 164, 0x0404, 0x20, 0x20 },
    };
    int i;

    femu_opal_init(o, &cfg);
    g_assert_cmpint(femu_opal_recv(o, 1, 1, b, sizeof(b)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(be32(b), ==, 200 - 4);
    g_assert_cmpuint(be32(b + 4), ==, 1);
    for (i = 0; i < ARRAY_SIZE(d); i++) {
        g_assert_cmpuint(be16(b + d[i].off), ==, d[i].code);
        g_assert_cmpuint(b[d[i].off + 2], ==, d[i].ver);
        g_assert_cmpuint(b[d[i].off + 3], ==, d[i].len);
    }
    g_assert_cmpuint(b[52], ==, 0x11);          /* Sync, Streaming */
    g_assert_cmpuint(b[68], ==, 0x09);          /* Supported, encryption */
    g_assert_cmpuint(be32(b + 92), ==, 4096);   /* LogicalBlockSize */
    g_assert_cmpuint(b[116], ==, 0x20);         /* SIIS 1.20 */
    g_assert_cmpuint(be16(b + 132), ==, FEMU_OPAL_COMID);
    g_assert_cmpuint(be16(b + 134), ==, 1);
    g_assert_cmpuint(be16(b + 137), ==, 4);
    g_assert_cmpuint(be16(b + 139), ==, 8);
    g_assert_cmpuint(b[152], ==, 0);            /* SID is MSID */
    g_assert_cmpuint(b[170], ==, 0);            /* no erase yet */
    g_free(o);
}

static void test_protocol_list(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t b[64] = { 0 };

    femu_opal_init(o, &cfg);
    g_assert_cmpint(femu_opal_recv(o, 0, 0, b, sizeof(b)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(be16(b + 6), ==, 3);
    g_assert_cmpuint(b[8], ==, 0);
    g_assert_cmpuint(b[9], ==, 1);
    g_assert_cmpuint(b[10], ==, 2);
    g_assert_cmpint(femu_opal_recv(o, 0, 2, b, sizeof(b)), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_recv(o, 3, 0, b, sizeof(b)), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_send(o, 0, 0, b, 8), ==, FEMU_OPAL_IF_INVALID);
    g_free(o);
}

static void test_comid_state(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t s[FEMU_OPAL_BUF];
    uint8_t r[FEMU_OPAL_BUF];
    uint32_t n = frame(s, props_call, sizeof(props_call), FEMU_OPAL_COMID);
    uint32_t need;

    femu_opal_init(o, &cfg);

    /* idle: an empty ComPacket */
    memset(r, 0xAA, sizeof(r));
    g_assert_cmpint(femu_opal_recv(o, 1, FEMU_OPAL_COMID, r, 20), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(be16(r + 4), ==, FEMU_OPAL_COMID);
    g_assert_cmpuint(be32(r + 8), ==, 0);
    g_assert_cmpuint(be32(r + 16), ==, 0);

    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s, n), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_true(o->ready);
    need = o->resp_len;

    /* a Send while the response waits */
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s, n), ==,
                    FEMU_OPAL_IF_SEQUENCE);

    /* a short Receive keeps the response and says what it needs */
    memset(r, 0, sizeof(r));
    g_assert_cmpint(femu_opal_recv(o, 1, FEMU_OPAL_COMID, r, need - 1), ==,
                    FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    g_assert_true(o->ready);
    g_assert_cmpuint(be32(r + 8), ==, need);
    g_assert_cmpuint(be32(r + 12), ==, need);
    g_assert_cmpuint(be32(r + 16), ==, 0);

    /* zero length: nothing moves, nothing is taken */
    g_assert_cmpint(femu_opal_recv(o, 1, FEMU_OPAL_COMID, r, 0), ==,
                    FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    g_assert_true(o->ready);

    /* a Receive whose transfer failed: no consume, the response stays */
    g_assert_cmpint(femu_opal_recv(o, 1, FEMU_OPAL_COMID, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_true(o->ready);

    memset(r, 0, sizeof(r));
    g_assert_cmpint(femu_opal_recv(o, 1, FEMU_OPAL_COMID, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    g_assert_false(o->ready);
    g_assert_cmpuint(be32(r + 8), ==, 0);
    g_assert_cmpuint(be32(r + 16) + 20, ==, need);
    /* Packet TSN and HSN echo the control session: 0 */
    g_assert_cmpuint(be32(r + 20), ==, 0);
    g_assert_cmpuint(be32(r + 24), ==, 0);
    /* the reply opens with CALL SMUID Properties */
    g_assert_cmpuint(r[56], ==, 0xF8);
    g_assert_cmpmem(r + 57, 19, props_call + 1, 18 + 1);
    g_free(o);
}

/* the status list at the end of a reply: EOD SL 0 0 0 EL */
static void assert_status_ok(const uint8_t *r)
{
    uint32_t slen = be32(r + 52);
    const uint8_t *e = r + 56 + slen;

    g_assert_cmpuint(e[-6], ==, 0xF9);
    g_assert_cmpuint(e[-5], ==, 0xF0);
    g_assert_cmpuint(e[-4], ==, 0);
    g_assert_cmpuint(e[-1], ==, 0xF1);
}

static void test_properties_host(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t p[256];
    uint8_t s[FEMU_OPAL_BUF];
    uint8_t r[FEMU_OPAL_BUF] = { 0 };
    FemuOpalEnc e = { .buf = p, .cap = sizeof(p) };
    FemuOpalTok *t = g_new(FemuOpalTok, 256);
    uint64_t host_cp = 0;
    uint64_t host_pkts = 0;
    int n;
    int i;
    int section = 0;

    femu_opal_init(o, &cfg);
    memcpy(p, props_call, 19);
    e.len = 19;
    femu_opal_enc_ctrl(&e, 0xF0);
    femu_opal_enc_ctrl(&e, 0xF2);
    femu_opal_enc_uint(&e, 0);
    femu_opal_enc_ctrl(&e, 0xF0);
    femu_opal_enc_ctrl(&e, 0xF2);
    femu_opal_enc_bytes(&e, "MaxComPacketSize", 16);
    femu_opal_enc_uint(&e, 100);            /* below the minimum */
    femu_opal_enc_ctrl(&e, 0xF3);
    femu_opal_enc_ctrl(&e, 0xF2);
    femu_opal_enc_bytes(&e, "MaxPackets", 10);
    femu_opal_enc_uint(&e, 3);
    femu_opal_enc_ctrl(&e, 0xF3);
    femu_opal_enc_ctrl(&e, 0xF1);
    femu_opal_enc_ctrl(&e, 0xF3);
    femu_opal_enc_ctrl(&e, 0xF1);
    memcpy(p + e.len, props_call + 21, 6);
    e.len += 6;

    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s,
                                   frame(s, p, e.len, FEMU_OPAL_COMID)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(femu_opal_recv(o, 1, FEMU_OPAL_COMID, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    assert_status_ok(r);
    n = femu_opal_decode(r + 56, be32(r + 52), t, 256);
    g_assert_cmpint(n, >, 0);
    /* the host list is the second SL inside the parameters */
    for (i = 0; i + 2 < n; i++) {
        if (t[i].type == FEMU_OPAL_TOK_CTRL && t[i].val == 0xF2 &&
            t[i + 1].type == FEMU_OPAL_TOK_UINT && t[i + 1].val == 0) {
            section = 1;
        }
        if (section && t[i].type == FEMU_OPAL_TOK_BYTES &&
            t[i].len == 16 && !memcmp(t[i].p, "MaxComPacketSize", 16)) {
            host_cp = t[i + 1].val;
        }
        if (section && t[i].type == FEMU_OPAL_TOK_BYTES &&
            t[i].len == 10 && !memcmp(t[i].p, "MaxPackets", 10)) {
            host_pkts = t[i + 1].val;
        }
    }
    g_assert_cmpuint(host_cp, ==, 2048);
    g_assert_cmpuint(host_pkts, ==, 3);

    /* STACK_RESET puts the host properties back to their minimums */
    memset(s, 0, 8);
    set32(s, FEMU_OPAL_COMID << 16);
    set32(s + 4, 2);
    g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID, s, 8), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(o->host.max_packets, ==, 1);
    g_free(t);
    g_free(o);
}

static void test_bad_frames(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t s[FEMU_OPAL_BUF];
    uint32_t n;
    static const uint8_t other_method[] = {
        0xF8,
        0xA8, 0, 0, 0, 0, 0, 0, 0, 0xFF,
        0xA8, 0, 0, 0, 0, 0, 0, 0xFF, 0x77,
        0xF0, 0xF1,
        0xF9, 0xF0, 0x00, 0x00, 0x00, 0xF1,
    };

    femu_opal_init(o, &cfg);
    /* wrong ComID inside the ComPacket: dropped, no response */
    n = frame(s, props_call, sizeof(props_call), 0x1001);
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s, n), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_false(o->ready);
    /* Subpacket length past the Packet */
    n = frame(s, props_call, sizeof(props_call), FEMU_OPAL_COMID);
    set32(s + 52, 4000);
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s, n), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_false(o->ready);
    /* ComPacket length past the transfer */
    n = frame(s, props_call, sizeof(props_call), FEMU_OPAL_COMID);
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s, n - 8), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_false(o->ready);
    /* a nonzero pad byte */
    n = frame(s, props_call, sizeof(props_call), FEMU_OPAL_COMID);
    s[56 + sizeof(props_call)] = 1;
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s, n), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_false(o->ready);
    /* a Packet with room for a second Subpacket */
    n = frame(s, props_call, sizeof(props_call), FEMU_OPAL_COMID);
    set32(s + 16, be32(s + 16) + 16);
    set32(s + 40, be32(s + 40) + 16);
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s, n + 16), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_false(o->ready);
    /* an unknown Session Manager method gets no response */
    n = frame(s, other_method, sizeof(other_method), FEMU_OPAL_COMID);
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s, n), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_false(o->ready);
    /* a session other than the control session: none exists yet */
    n = frame(s, props_call, sizeof(props_call), FEMU_OPAL_COMID);
    set32(s + 20, 4096);
    set32(s + 24, 0x41);
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s, n), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_false(o->ready);
    /* interface errors */
    g_assert_cmpint(femu_opal_send(o, 1, 0x1001, s, 64), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s,
                                   FEMU_OPAL_BUF + 1), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID_TPER_RESET, s, 64),
                    ==, FEMU_OPAL_IF_INVALID);
    /* a Level 0 send is discarded */
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID_L0, s, 64), ==,
                    FEMU_OPAL_IF_GOOD);
    g_free(o);
}

/* a host status of 1 aborts Properties: empty result, status 1 */
static void test_properties_abort(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t p[sizeof(props_call)];
    uint8_t s[FEMU_OPAL_BUF];
    uint8_t r[FEMU_OPAL_BUF] = { 0 };
    uint32_t slen;

    femu_opal_init(o, &cfg);
    memcpy(p, props_call, sizeof(p));
    p[23] = 0x01;
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s,
                                   frame(s, p, sizeof(p), FEMU_OPAL_COMID)),
                    ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(femu_opal_recv(o, 1, FEMU_OPAL_COMID, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    slen = be32(r + 52);
    /* CALL SMUID Properties SL EL EOD SL 1 0 0 EL */
    g_assert_cmpuint(slen, ==, sizeof(props_call));
    g_assert_cmpuint(r[56 + 19], ==, 0xF0);
    g_assert_cmpuint(r[56 + 20], ==, 0xF1);
    g_assert_cmpuint(r[56 + 23], ==, 0x01);
    g_free(o);
}

static void test_properties_count(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t s[FEMU_OPAL_BUF];
    uint8_t r[FEMU_OPAL_BUF] = { 0 };
    FemuOpalTok *t = g_new(FemuOpalTok, FEMU_OPAL_MAX_TOKS);
    int n;
    int i;
    bool dst = false;

    femu_opal_init(o, &cfg);
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s,
                                   frame(s, props_call, sizeof(props_call),
                                         FEMU_OPAL_COMID)),
                    ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(femu_opal_recv(o, 1, FEMU_OPAL_COMID, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    assert_status_ok(r);
    n = femu_opal_decode(r + 56, be32(r + 52), t, FEMU_OPAL_MAX_TOKS);
    /* Linux parses at most 64 tokens */
    g_assert_cmpint(n, >, 0);
    g_assert_cmpint(n, <=, 64);
    for (i = 0; i < n; i++) {
        if (t[i].type == FEMU_OPAL_TOK_BYTES && t[i].len == 17 &&
            !memcmp(t[i].p, "DefSessionTimeout", 17)) {
            dst = true;
        }
    }
    g_assert_true(dst);
    g_free(t);
    g_free(o);
}

static void test_stack_reset(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t s[FEMU_OPAL_BUF];
    uint8_t r[64];
    uint32_t n = frame(s, props_call, sizeof(props_call), FEMU_OPAL_COMID);
    uint8_t m[8] = { 0 };

    femu_opal_init(o, &cfg);
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s, n), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_true(o->ready);

    /* no request yet: "No Response Available" */
    memset(r, 0xAA, sizeof(r));
    g_assert_cmpint(femu_opal_recv(o, 2, FEMU_OPAL_COMID, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    g_assert_cmpuint(be32(r), ==, 0);
    g_assert_cmpuint(be32(r + 4), ==, 0);
    g_assert_cmpuint(be16(r + 10), ==, 0);
    g_assert_true(o->ready);

    /* fewer than 8 bytes, a wrong ComID, an unknown request */
    set32(m, FEMU_OPAL_COMID << 16);
    set32(m + 4, 2);
    g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID, m, 7), ==,
                    FEMU_OPAL_IF_INVALID);
    set32(m, 0x10010000);
    g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID, m, 8), ==,
                    FEMU_OPAL_IF_INVALID);
    set32(m, FEMU_OPAL_COMID << 16);
    set32(m + 4, 3);
    g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID, m, 8), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_true(o->ready);

    set32(m + 4, 2);
    g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID, m, 8), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_false(o->ready);
    /* a short Receive leaves the result for a full one */
    g_assert_cmpint(femu_opal_recv(o, 2, FEMU_OPAL_COMID, r, 12), ==,
                    FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    g_assert_cmpuint(o->mgmt_req, ==, 2);
    memset(r, 0xAA, sizeof(r));
    g_assert_cmpint(femu_opal_recv(o, 2, FEMU_OPAL_COMID, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    g_assert_cmpuint(be32(r + 4), ==, 2);
    g_assert_cmpuint(be16(r + 8), ==, 0);
    g_assert_cmpuint(be16(r + 10), ==, 4);
    g_assert_cmpuint(be32(r + 12), ==, 0);
    /* the response is taken once */
    g_assert_cmpint(femu_opal_recv(o, 2, FEMU_OPAL_COMID, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(be32(r + 4), ==, 0);

    /* VERIFY_COMID_VALID: Issued, no clock; it stays for each Receive */
    set32(m + 4, 1);
    g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID, m, 8), ==,
                    FEMU_OPAL_IF_GOOD);
    for (int i = 0; i < 2; i++) {
        g_assert_cmpint(femu_opal_recv(o, 2, FEMU_OPAL_COMID, r, sizeof(r)),
                        ==, FEMU_OPAL_IF_GOOD);
        femu_opal_consume(o);
        g_assert_cmpuint(be32(r), ==, FEMU_OPAL_COMID << 16);
        g_assert_cmpuint(be16(r + 10), ==, 0x22);
        g_assert_cmpuint(be32(r + 12), ==, FEMU_OPAL_COMID_ISSUED);
    }
    /* about another ComID: Invalid */
    set32(m, 0x20000000);
    g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID, m, 8), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(femu_opal_recv(o, 2, FEMU_OPAL_COMID, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(be32(r), ==, 0x20000000);
    g_assert_cmpuint(be32(r + 12), ==, 0);
    /* a bad request after it: "No Response Available" */
    set32(m + 4, 9);
    g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID, m, 8), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_recv(o, 2, FEMU_OPAL_COMID, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(be32(r + 4), ==, 0);
    g_free(o);
}

/*
 * S2: sessions, the Admin SP and Block SID. Requests come from a small
 * byte builder here, so the encoder under test does not write them.
 */
#define U_SMUID     0x00000000000000FFull
#define U_START     0x000000000000FF02ull
#define U_THISSP    0x0000000000000001ull
#define U_ADMINSP   0x0000020500000001ull
#define U_LOCKINGSP 0x0000020500000002ull
#define U_TPERINFO  0x0000020100030001ull
#define U_ANYBODY   0x0000000900000001ull
#define U_ADMINS    0x0000000900000002ull
#define U_SID       0x0000000900000006ull
#define U_ASP_ADM1  0x0000000900000201ull
#define U_PSID      0x000000090001FF01ull
#define U_LSP_ADM1  0x0000000900010001ull
#define U_CPIN_SID  0x0000000B00000001ull
#define U_CPIN_MSID 0x0000000B00008402ull
#define U_CPIN_ADM1 0x0000000B00000201ull
#define U_CPIN_PSID 0x0000000B0001FF01ull
#define U_T_CPIN    0x0000000B00000000ull
#define M_NEXT      0x0000000600000008ull
#define M_GET       0x0000000600000016ull
#define M_SET       0x0000000600000017ull
#define M_AUTH      0x000000060000001Cull
#define M_REVERT    0x0000000600000202ull
#define M_ACTIVATE  0x0000000600000203ull
#define M_RANDOM    0x0000000600000601ull
#define HSN         0x42

typedef struct Tb {
    uint8_t b[FEMU_OPAL_BUF];
    uint32_t n;
} Tb;

static void tb_c(Tb *t, uint8_t c)
{
    t->b[t->n++] = c;
}

/* tiny atom below 64, else a short atom (Core 3.2.2.3.1) */
static void tb_u(Tb *t, uint64_t v)
{
    int len = 0;
    int i;

    if (v < 64) {
        tb_c(t, v);
        return;
    }
    for (i = 0; i < 8; i++) {
        if (v >> (8 * i)) {
            len = i + 1;
        }
    }
    tb_c(t, 0x80 | len);
    for (i = len - 1; i >= 0; i--) {
        tb_c(t, v >> (8 * i));
    }
}

static void tb_s(Tb *t, const void *p, uint32_t len)
{
    g_assert_cmpuint(len, <, 16);
    tb_c(t, 0xA0 | len);
    memcpy(t->b + t->n, p, len);
    t->n += len;
}

static void tb_uid(Tb *t, uint64_t uid)
{
    int i;

    tb_c(t, 0xA8);
    for (i = 7; i >= 0; i--) {
        tb_c(t, uid >> (8 * i));
    }
}

static void tb_call(Tb *t, uint64_t obj, uint64_t m)
{
    tb_c(t, 0xF8);
    tb_uid(t, obj);
    tb_uid(t, m);
    tb_c(t, 0xF0);
}

/* EL EOD SL 0 0 0 EL */
static void tb_end(Tb *t)
{
    static const uint8_t e[] = { 0xF1, 0xF9, 0xF0, 0, 0, 0, 0xF1 };

    memcpy(t->b + t->n, e, sizeof(e));
    t->n += sizeof(e);
}

static uint8_t rb[FEMU_OPAL_BUF];
static FemuOpalTok rt[FEMU_OPAL_MAX_TOKS];

/* send @t in a Packet for @tsn; returns the reply token count, or -1 */
static int xfer(FemuOpal *o, Tb *t, uint32_t tsn)
{
    uint8_t b[FEMU_OPAL_BUF];
    uint32_t len = frame(b, t->b, t->n, FEMU_OPAL_COMID);

    if (tsn) {
        set32(b + 20, tsn);
        set32(b + 24, HSN);
    }
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, b, len), ==,
                    FEMU_OPAL_IF_GOOD);
    memset(rb, 0, sizeof(rb));
    g_assert_cmpint(femu_opal_recv(o, 1, FEMU_OPAL_COMID, rb, sizeof(rb)),
                    ==, FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    if (!be32(rb + 16)) {
        return -1;
    }
    if (tsn) {
        g_assert_cmpuint(be32(rb + 20), ==, tsn);
        g_assert_cmpuint(be32(rb + 24), ==, HSN);
    }
    return femu_opal_decode(rb + 56, be32(rb + 52), rt, FEMU_OPAL_MAX_TOKS);
}

/* the status of a method reply: ... EOD SL s 0 0 EL */
static uint64_t reply_status(int n)
{
    g_assert_cmpint(n, >=, 6);
    g_assert_cmpuint(rt[n - 6].val, ==, 0xF9);
    return rt[n - 4].val;
}

/* the Write parameter of the next StartSession calls */
static int start_write = 1;

/* StartSession to @sp as @auth (0: Anybody); sets *tsn, returns status */
static uint64_t start(FemuOpal *o, uint64_t sp, uint64_t auth,
                      const char *pin, uint32_t *tsn)
{
    Tb t = { .n = 0 };
    int n;

    tb_call(&t, U_SMUID, U_START);
    tb_u(&t, HSN);
    tb_uid(&t, sp);
    tb_u(&t, start_write);
    if (pin) {
        tb_c(&t, 0xF2);
        tb_u(&t, 0);
        tb_s(&t, pin, strlen(pin));
        tb_c(&t, 0xF3);
    }
    if (auth) {
        tb_c(&t, 0xF2);
        tb_u(&t, 3);
        tb_uid(&t, auth);
        tb_c(&t, 0xF3);
    }
    tb_end(&t);
    n = xfer(o, &t, 0);
    g_assert_cmpint(n, >, 0);
    if (!reply_status(n)) {
        g_assert_cmpuint(rt[4].val, ==, HSN);
        g_assert_cmpuint(rt[5].val, >=, 0x1000);
        *tsn = rt[5].val;
    }
    return reply_status(n);
}

static void eos(FemuOpal *o, uint32_t tsn)
{
    Tb t = { .n = 0 };

    tb_c(&t, 0xFA);
    g_assert_cmpint(xfer(o, &t, tsn), ==, 1);
    g_assert_cmpuint(rt[0].val, ==, 0xFA);
}

/*
 * End a session as Linux sed-opal does: its cmd_finalize() adds the empty
 * method status list after the EOS token.
 */
static void eos_linux(FemuOpal *o, uint32_t tsn)
{
    Tb t = { .n = 0 };

    tb_c(&t, 0xFA);
    tb_end(&t);
    g_assert_cmpint(xfer(o, &t, tsn), ==, 1);
    g_assert_cmpuint(rt[0].val, ==, 0xFA);
}

/* Get columns @c0..@c1 of @obj; returns the reply token count */
static int get(FemuOpal *o, uint32_t tsn, uint64_t obj, int c0, int c1)
{
    Tb t = { .n = 0 };

    tb_call(&t, obj, M_GET);
    tb_c(&t, 0xF0);
    tb_c(&t, 0xF2);
    tb_u(&t, 3);
    tb_u(&t, c0);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF2);
    tb_u(&t, 4);
    tb_u(&t, c1);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF1);
    tb_end(&t);
    return xfer(o, &t, tsn);
}

/* Set one column of @obj to a uint, or to bytes when @s is not NULL */
static uint64_t set(FemuOpal *o, uint32_t tsn, uint64_t obj, int col,
                    const char *s, uint64_t v, bool txn)
{
    Tb t = { .n = 0 };

    if (txn) {
        tb_c(&t, 0xFB);
        tb_u(&t, 0);
    }
    tb_call(&t, obj, M_SET);
    tb_c(&t, 0xF2);
    tb_u(&t, 1);
    tb_c(&t, 0xF0);
    tb_c(&t, 0xF2);
    tb_u(&t, col);
    if (s) {
        tb_s(&t, s, strlen(s));
    } else {
        tb_u(&t, v);
    }
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF1);
    tb_c(&t, 0xF3);
    tb_end(&t);
    return reply_status(xfer(o, &t, tsn));
}

/* a method with no parameters on @obj */
static uint64_t call0(FemuOpal *o, uint32_t tsn, uint64_t obj, uint64_t m)
{
    Tb t = { .n = 0 };

    tb_call(&t, obj, m);
    tb_end(&t);
    return reply_status(xfer(o, &t, tsn));
}

static void s2_init(FemuOpal *o)
{
    FemuOpalCfg c = cfg;

    c.msid.len = 6;
    memcpy(c.msid.v, "MSID-1", 6);
    c.psid.len = 6;
    memcpy(c.psid.v, "PSID-1", 6);
    femu_opal_init(o, &c);
}

/* the take-ownership flow of sed-opal and sedutil */
static void test_s2_ownership(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    int n;

    s2_init(o);
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    n = get(o, tsn, U_CPIN_MSID, 3, 3);
    g_assert_cmpuint(reply_status(n), ==, 0);
    /* SL SL SN 3 PIN EN EL EL */
    g_assert_cmpuint(rt[3].val, ==, 3);
    g_assert_cmpuint(rt[4].len, ==, 6);
    g_assert(!memcmp(rt[4].p, "MSID-1", 6));
    /* Anybody cannot read C_PIN_SID at all */
    g_assert_cmpuint(reply_status(get(o, tsn, U_CPIN_SID, 0, 7)), ==, 0x01);
    eos(o, tsn);

    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "owner", 0, false), ==, 0);
    /* SID reads the row, but never its PIN */
    n = get(o, tsn, U_CPIN_SID, 0, 7);
    g_assert_cmpuint(reply_status(n), ==, 0);
    for (int i = 0; i < n; i++) {
        g_assert(!(rt[i].type == FEMU_OPAL_TOK_UINT && rt[i].val == 3 &&
                   i > 0 && rt[i - 1].val == 0xF2));
    }
    eos(o, tsn);

    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0x01);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "owner", &tsn), ==, 0);
    eos(o, tsn);
    g_free(o);
}

static bool session_gone(FemuOpal *o, uint32_t tsn);

/*
 * The steps of the Linux IOC_OPAL_TAKE_OWNERSHIP ioctl, each session closed
 * with the Linux EOS packet. A packet with a bad tail still gets no reply.
 */
static void test_s2_linux_eos(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    Tb t = { .n = 0 };
    uint32_t tsn;

    s2_init(o);
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    g_assert_cmpuint(reply_status(get(o, tsn, U_CPIN_MSID, 3, 3)), ==, 0);
    eos_linux(o, tsn);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "owner", 0, false), ==, 0);
    eos_linux(o, tsn);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "owner", &tsn), ==, 0);

    /*
     * EOS with any other tail aborts the session with no reply: a status
     * word that is not zero, a tail of the wrong length, the first two
     * tokens swapped, and a trailing End of Data in place of End of List.
     * Each check covers one field of eos_tail().
     */
    for (int k = 0; k < 4; k++) {
        tb_c(&t, 0xFA);
        tb_end(&t);
        switch (k) {
        case 0:
            t.b[t.n - 4] = 1;           /* a status word that is not zero */
            break;
        case 1:
            t.n -= 2;                   /* a tail of five tokens */
            break;
        case 2: {
            uint8_t x = t.b[t.n - 7];   /* EL and EOD swapped */

            t.b[t.n - 7] = t.b[t.n - 6];
            t.b[t.n - 6] = x;
            break;
        }
        default:
            t.b[t.n - 1] = 0xF9;        /* EOD in place of the last EL */
            break;
        }
        g_assert_cmpint(xfer(o, &t, tsn), ==, -1);
        g_assert(session_gone(o, tsn));
        /* a session that this packet opened serves the next round */
        g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "owner", &tsn), ==, 0);
    }
    /* the well-formed tail still closes a session */
    eos_linux(o, tsn);
    g_assert(session_gone(o, tsn));
    g_free(o);
}

static void test_s2_sessions(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    uint32_t t2;
    Tb t = { .n = 0 };

    s2_init(o);
    /* no session to a Manufactured-Inactive Locking SP */
    g_assert_cmpuint(start(o, U_LOCKINGSP, 0, NULL, &tsn), ==, 0x3F);
    /* a class authority cannot open a session */
    g_assert_cmpuint(start(o, U_ADMINSP, U_ADMINS, "x", &tsn), ==, 0x0C);
    /* Anybody ignores a host challenge */
    g_assert_cmpuint(start(o, U_ADMINSP, 0, "x", &tsn), ==, 0);
    /* MaxSessions 1 */
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &t2), ==, 0x07);
    /* a Packet for another session gets no reply */
    tb_c(&t, 0xFA);
    g_assert_cmpint(xfer(o, &t, tsn + 1), ==, -1);
    /* Anybody cannot write */
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "x", 0, false), ==, 0x01);
    eos(o, tsn);
    /* each session gets a new TSN */
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &t2), ==, 0);
    g_assert_cmpuint(t2, !=, tsn);
    /* STACK_RESET ends it */
    {
        uint8_t b[8] = { 0x10, 0, 0, 0, 0, 0, 0, 2 };

        g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID, b, 8), ==,
                        FEMU_OPAL_IF_GOOD);
    }
    g_assert_cmpint(xfer(o, &t, t2), ==, -1);
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    g_free(o);
}

static void test_s2_activate_revert(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    int n;

    s2_init(o);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    n = get(o, tsn, U_LOCKINGSP, 6, 6);
    g_assert_cmpuint(rt[4].val, ==, 8);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_ACTIVATE), ==, 0);
    get(o, tsn, U_LOCKINGSP, 6, 6);
    g_assert_cmpuint(rt[4].val, ==, 9);
    /* a second Activate changes nothing */
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_ACTIVATE), ==, 0);
    eos(o, tsn);

    /* Admin1 of the Locking SP took the SID PIN */
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    eos(o, tsn);

    /* Revert of the Admin SP: success, then the session is gone */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_ADMINSP, M_REVERT), ==, 0);
    g_assert_cmpuint(start(o, U_LOCKINGSP, 0, NULL, &tsn), ==, 0x3F);
    g_free(o);
}

static void test_s2_psid(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    int n;

    s2_init(o);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "lost", 0, false), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_ACTIVATE), ==, 0);
    eos(o, tsn);

    g_assert_cmpuint(start(o, U_ADMINSP, U_PSID, "wrong", &tsn), ==, 0x01);
    g_assert_cmpuint(start(o, U_ADMINSP, U_PSID, "PSID-1", &tsn), ==, 0);
    /* PSID may not change PINs or activate */
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "x", 0, false), ==, 0x01);
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_ACTIVATE), ==, 0x01);
    /* C_PIN_PSID never shows its PIN */
    n = get(o, tsn, U_CPIN_PSID, 3, 3);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpint(n, ==, 4 + 6);
    g_assert_cmpuint(call0(o, tsn, U_ADMINSP, M_REVERT), ==, 0);

    /* factory state: SID is MSID again, the Locking SP is inactive */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    get(o, tsn, U_LOCKINGSP, 6, 6);
    g_assert_cmpuint(rt[4].val, ==, 8);
    eos(o, tsn);
    g_free(o);
}

static void test_s2_transactions(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    Tb t = { .n = 0 };
    int n;

    s2_init(o);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    /* ST 0, Set: the reply opens with ST 0 */
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "new", 0, true), ==, 0);
    g_assert_cmpuint(rt[0].val, ==, 0xFB);
    /* Activate inside a transaction fails */
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_ACTIVATE), ==, 0x3F);
    /* ET 1 aborts, and the reply mirrors it */
    tb_c(&t, 0xFC);
    tb_u(&t, 1);
    n = xfer(o, &t, tsn);
    g_assert_cmpint(n, ==, 2);
    g_assert_cmpuint(rt[0].val, ==, 0xFC);
    g_assert_cmpuint(rt[1].val, ==, 1);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);

    /* ET 0 commits */
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "new", 0, true), ==, 0);
    t.n = 0;
    tb_c(&t, 0xFC);
    tb_u(&t, 0);
    g_assert_cmpint(xfer(o, &t, tsn), ==, 2);
    g_assert_cmpuint(rt[1].val, ==, 0);

    /* nested ST aborts the session with no reply */
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "newer", 0, true), ==, 0);
    t.n = 0;
    tb_c(&t, 0xFB);
    tb_u(&t, 0);
    g_assert_cmpint(xfer(o, &t, tsn), ==, -1);
    g_assert_cmpint(xfer(o, &t, tsn), ==, -1);
    /* the open transaction rolled back with the session */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "newer", &tsn), ==, 0x01);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "new", &tsn), ==, 0);
    g_free(o);
}

static uint8_t l0_block_sid(FemuOpal *o, int byte)
{
    uint8_t b[256] = { 0 };

    femu_opal_level0(o, b, sizeof(b));
    g_assert_cmpuint(be16(b + 148), ==, 0x0402);
    return b[148 + byte];
}

static void test_s2_block_sid(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t hw[2] = { 1, 0 };
    uint8_t freeze[2] = { 0, 1 };
    uint32_t tsn;

    s2_init(o);
    g_assert_cmpuint(l0_block_sid(o, 4), ==, 0);
    g_assert_cmpint(femu_opal_send_check(o, 2, 5, 0), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_send(o, 2, 5, freeze, 2), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_send(o, 2, 5, hw, 2), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(l0_block_sid(o, 4), ==, 0x02);
    g_assert_cmpuint(l0_block_sid(o, 5), ==, 0x01);
    g_assert_cmpint(femu_opal_send(o, 2, 5, hw, 2), ==,
                    FEMU_OPAL_IF_INVALID);
    /* SID with the MSID PIN is blocked; Anybody is not */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0x01);
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    eos(o, tsn);

    femu_opal_power_cycle(o);
    g_assert_cmpuint(l0_block_sid(o, 4), ==, 0);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "owned", 0, false), ==, 0);
    eos(o, tsn);
    /* an owned SID: the command succeeds and blocks nothing */
    g_assert_cmpuint(l0_block_sid(o, 4), ==, 0x01);
    g_assert_cmpint(femu_opal_send(o, 2, 5, hw, 2), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(l0_block_sid(o, 4), ==, 0x01);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "owned", &tsn), ==, 0);
    g_free(o);
}

static void test_s2_tper_reset(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t z[8] = { 0 };
    uint32_t tsn;
    Tb t = { .n = 0 };

    s2_init(o);
    g_assert_cmpint(femu_opal_send(o, 2, 4, z, 8), ==, FEMU_OPAL_IF_INVALID);
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    /* only SID may set ProgrammaticResetEnable */
    g_assert_cmpuint(set(o, tsn, U_TPERINFO, 8, NULL, 1, false), ==, 0x01);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_TPERINFO, 8, NULL, 1, false), ==, 0);
    get(o, tsn, U_TPERINFO, 8, 8);
    g_assert_cmpuint(rt[4].val, ==, 1);
    /* the reset ends the open session */
    g_assert_cmpint(femu_opal_send(o, 2, 4, z, 8), ==, FEMU_OPAL_IF_GOOD);
    tb_c(&t, 0xFA);
    g_assert_cmpint(xfer(o, &t, tsn), ==, -1);
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    g_free(o);
}

static void test_s2_methods(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    Tb t = { .n = 0 };
    int n;

    s2_init(o);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    /* Next on C_PIN: four rows */
    tb_call(&t, U_T_CPIN, M_NEXT);
    tb_end(&t);
    n = xfer(o, &t, tsn);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpint(n, ==, 4 + 4 + 6);
    /* Random: at most 32 bytes */
    t.n = 0;
    tb_call(&t, U_THISSP, M_RANDOM);
    tb_u(&t, 16);
    tb_end(&t);
    n = xfer(o, &t, tsn);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(rt[1].len, ==, 16);
    t.n = 0;
    tb_call(&t, U_THISSP, M_RANDOM);
    tb_u(&t, 33);
    tb_end(&t);
    g_assert_cmpuint(reply_status(xfer(o, &t, tsn)), ==, 0x0C);

    /* enable Admin1 of the Admin SP and give it a PIN */
    g_assert_cmpuint(set(o, tsn, U_ASP_ADM1, 5, NULL, 1, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_CPIN_ADM1, 3, "adm", 0, false), ==, 0);
    /* Authenticate: a wrong PIN is a SUCCESS with result False */
    t.n = 0;
    tb_call(&t, U_THISSP, M_AUTH);
    tb_uid(&t, U_ASP_ADM1);
    tb_c(&t, 0xF2);
    tb_u(&t, 0);
    tb_s(&t, "bad", 3);
    tb_c(&t, 0xF3);
    tb_end(&t);
    n = xfer(o, &t, tsn);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(rt[1].val, ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_ADMINSP, U_ASP_ADM1, "adm", &tsn), ==, 0);
    /* Admin1 cannot set ProgrammaticResetEnable */
    g_assert_cmpuint(set(o, tsn, U_TPERINFO, 8, NULL, 1, false), ==, 0x01);
    eos(o, tsn);
    g_free(o);
}

#define U_T_AUTH    0x0000000900000000ull
#define U_T_AC      0x0000000700000000ull
#define M_GETACL    0x000000060000000Dull

/* send raw payload bytes in session @tsn; returns the reply token count */
static int raw(FemuOpal *o, uint32_t tsn, const uint8_t *p, uint32_t len)
{
    Tb t = { .n = len };

    memcpy(t.b, p, len);
    return xfer(o, &t, tsn);
}

/* true when session @tsn is gone: a Random[1] in it gets no reply */
static bool session_gone(FemuOpal *o, uint32_t tsn)
{
    Tb t = { .n = 0 };

    tb_call(&t, U_THISSP, M_RANDOM);
    tb_u(&t, 1);
    tb_end(&t);
    return xfer(o, &t, tsn) == -1;
}

/* the tables a transaction changes stay hidden outside the session */
static void test_s2_txn_isolation(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t hw[2] = { 1, 0 };
    uint8_t z[8] = { 0 };
    uint32_t tsn;
    Tb t = { .n = 0 };

    s2_init(o);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "owned", 0, true), ==, 0);
    /* Level 0 still shows the committed MSID PIN, and Block SID blocks */
    g_assert_cmpuint(l0_block_sid(o, 4), ==, 0);
    g_assert_cmpint(femu_opal_send(o, 2, 5, hw, 2), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(l0_block_sid(o, 4), ==, 0x02);
    /* PRE set in the transaction does not allow TPER_RESET yet */
    g_assert_cmpuint(set(o, tsn, U_TPERINFO, 8, NULL, 1, false), ==, 0);
    g_assert_cmpint(femu_opal_send(o, 2, 4, z, 8), ==, FEMU_OPAL_IF_INVALID);
    tb_c(&t, 0xFC);
    tb_u(&t, 1);
    g_assert_cmpint(xfer(o, &t, tsn), ==, 2);
    g_assert_cmpint(femu_opal_send(o, 2, 4, z, 8), ==, FEMU_OPAL_IF_INVALID);
    g_free(o);
}

/* bad streams abort the session and roll back its transaction */
static void test_s2_aborts(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    static const uint8_t reserved[] = { 0xE4 };
    static const uint8_t st_st[] = { 0xFB, 0x00, 0xFB, 0x00 };
    uint32_t tsn;
    Tb t = { .n = 0 };
    int n;

    s2_init(o);
    /* a reserved token in a transaction: abort, the PIN rolls back */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "new", 0, true), ==, 0);
    g_assert_cmpint(raw(o, tsn, reserved, 1), ==, -1);
    g_assert(session_gone(o, tsn));
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "new", &tsn), ==, 0x01);

    /* ST inside a method's parameters */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    tb_call(&t, U_THISSP, M_RANDOM);
    tb_c(&t, 0xFB);
    tb_u(&t, 0);
    tb_end(&t);
    g_assert_cmpint(xfer(o, &t, tsn), ==, -1);
    g_assert(session_gone(o, tsn));

    /* a status list with a byte string where a uint must be */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    t.n = 0;
    tb_call(&t, U_CPIN_SID, M_SET);
    tb_c(&t, 0xF2);
    tb_u(&t, 1);
    tb_c(&t, 0xF0);
    tb_c(&t, 0xF2);
    tb_u(&t, 3);
    tb_s(&t, "bad", 3);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF1);
    tb_c(&t, 0xF3);
    memcpy(t.b + t.n, (uint8_t[]){ 0xF1, 0xF9, 0xF0, 0, 0xA0, 0, 0xF1 }, 7);
    t.n += 7;
    g_assert_cmpint(xfer(o, &t, tsn), ==, -1);
    g_assert(session_gone(o, tsn));
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "bad", &tsn), ==, 0x01);

    /* ST ST: over MaxTransactionLimit */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpint(raw(o, tsn, st_st, 4), ==, -1);
    g_assert(session_gone(o, tsn));

    /* a method, then EOS: the reply has both, and the session ends */
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    t.n = 0;
    tb_call(&t, U_THISSP, M_RANDOM);
    tb_u(&t, 1);
    tb_end(&t);
    tb_c(&t, 0xFA);
    n = xfer(o, &t, tsn);
    g_assert_cmpint(n, >, 7);
    g_assert_cmpuint(rt[n - 1].val, ==, 0xFA);
    g_assert(session_gone(o, tsn));
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    g_free(o);
}

static uint64_t authenticate(FemuOpal *o, uint32_t tsn, uint64_t au,
                             const char *pin, bool txn)
{
    Tb t = { .n = 0 };
    int n;

    if (txn) {
        tb_c(&t, 0xFB);
        tb_u(&t, 0);
    }
    tb_call(&t, U_THISSP, M_AUTH);
    tb_uid(&t, au);
    tb_c(&t, 0xF2);
    tb_u(&t, 0);
    tb_s(&t, pin, strlen(pin));
    tb_c(&t, 0xF3);
    tb_end(&t);
    n = xfer(o, &t, tsn);
    g_assert_cmpuint(reply_status(n), ==, 0);
    /* [ST 0] SL result EL */
    return rt[txn ? 3 : 1].val;
}

static void test_s2_authenticate(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    Tb t = { .n = 0 };

    s2_init(o);
    /* Anybody, then SID by Authenticate: True, and SID may write */
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    g_assert_cmpuint(authenticate(o, tsn, U_SID, "MSID-1", false), ==, 1);
    g_assert_cmpuint(set(o, tsn, U_ASP_ADM1, 5, NULL, 1, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_CPIN_ADM1, 3, "adm", 0, false), ==, 0);
    /* a third authority is over MaxAuthentications 2: False */
    g_assert_cmpuint(authenticate(o, tsn, U_ASP_ADM1, "adm", false), ==, 0);
    eos(o, tsn);

    /* an aborted transaction takes the authentication back */
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    g_assert_cmpuint(authenticate(o, tsn, U_SID, "MSID-1", true), ==, 1);
    tb_c(&t, 0xFC);
    tb_u(&t, 1);
    g_assert_cmpint(xfer(o, &t, tsn), ==, 2);
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "x", 0, false), ==, 0x01);
    eos(o, tsn);

    /* TryLimit 0: failures never count in Tries */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "bad", &tsn), ==, 0x01);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(authenticate(o, tsn, U_SID, "bad", false), ==, 0);
    get(o, tsn, U_CPIN_SID, 6, 6);
    g_assert_cmpuint(rt[3].val, ==, 6);
    g_assert_cmpuint(rt[4].val, ==, 0);
    eos(o, tsn);
    g_free(o);
}

static void test_s2_tables(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    Tb t = { .n = 0 };
    int n;

    s2_init(o);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    /* Admin1: Class is Admins, Credential is C_PIN_Admin1 */
    n = get(o, tsn, U_ASP_ADM1, 4, 4);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(rt[4].len, ==, 8);
    g_assert_cmpuint(rt[4].p[7], ==, 0x02);
    n = get(o, tsn, U_ASP_ADM1, 10, 10);
    g_assert_cmpuint(rt[4].len, ==, 8);
    g_assert_cmpuint(rt[4].p[3], ==, 0x0B);
    g_assert_cmpuint(rt[4].p[6], ==, 0x02);
    /* CharSet is a NULL uid */
    get(o, tsn, U_CPIN_SID, 4, 4);
    g_assert_cmpuint(rt[4].type, ==, FEMU_OPAL_TOK_BYTES);
    g_assert_cmpuint(rt[4].len, ==, 8);
    /* columns outside the table */
    g_assert_cmpuint(reply_status(get(o, tsn, U_CPIN_SID, 32, 32)), ==, 0x0C);
    g_assert_cmpuint(reply_status(get(o, tsn, U_CPIN_SID, 0, 8)), ==, 0x0C);
    g_assert_cmpuint(reply_status(get(o, tsn, U_CPIN_SID, 5, 4)), ==, 0x0C);

    /* Set with one column twice fails and changes nothing */
    tb_call(&t, U_CPIN_SID, M_SET);
    memcpy(t.b + t.n, (uint8_t[]){ 0xF2, 1, 0xF0,
                                   0xF2, 3, 0xA3, 'o', 'n', 'e', 0xF3,
                                   0xF2, 3, 0xA3, 't', 'w', 'o', 0xF3,
                                   0xF1, 0xF3 }, 19);
    t.n += 19;
    tb_end(&t);
    g_assert_cmpuint(reply_status(xfer(o, &t, tsn)), ==, 0x0C);
    /* Set with no Values: success, no change */
    g_assert_cmpuint(call0(o, tsn, U_CPIN_SID, M_SET), ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);

    /* Next on Authority: Where = SID, Count = 2 gives Admin1, PSID */
    t.n = 0;
    tb_call(&t, U_T_AUTH, M_NEXT);
    tb_c(&t, 0xF2);
    tb_u(&t, 0);
    tb_uid(&t, U_SID);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF2);
    tb_u(&t, 1);
    tb_u(&t, 2);
    tb_c(&t, 0xF3);
    tb_end(&t);
    n = xfer(o, &t, tsn);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpint(n, ==, 4 + 2 + 6);
    g_assert_cmpuint(rt[2].p[6], ==, 0x02);
    g_assert_cmpuint(rt[3].p[5], ==, 0x01);
    /* after the last row: an empty list */
    t.n = 0;
    tb_call(&t, U_T_AUTH, M_NEXT);
    tb_c(&t, 0xF2);
    tb_u(&t, 0);
    tb_uid(&t, U_PSID);
    tb_c(&t, 0xF3);
    tb_end(&t);
    n = xfer(o, &t, tsn);
    g_assert_cmpint(n, ==, 4 + 6);
    eos(o, tsn);
    g_free(o);
}

/* GetACL[obj, method] in session @tsn; returns the reply token count */
static int getacl(FemuOpal *o, uint32_t tsn, uint64_t obj, uint64_t m)
{
    Tb t = { .n = 0 };

    tb_call(&t, U_T_AC, M_GETACL);
    tb_uid(&t, obj);
    tb_uid(&t, m);
    tb_end(&t);
    return xfer(o, &t, tsn);
}

static uint64_t uid_of(const FemuOpalTok *k)
{
    uint64_t v = 0;
    uint32_t i;

    g_assert_cmpuint(k->len, ==, 8);
    for (i = 0; i < 8; i++) {
        v = v << 8 | k->p[i];
    }
    return v;
}

static void test_s2_getacl(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    int n;

    s2_init(o);
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    /* Revert of the Admin SP: ACE_SP_SID and ACE_SP_PSID */
    n = getacl(o, tsn, U_ADMINSP, M_REVERT);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpint(n, ==, 4 + 2 + 6);
    g_assert_cmphex(uid_of(&rt[2]), ==, 0x0000000800030002ull);
    g_assert_cmphex(uid_of(&rt[3]), ==, 0x00000008000100E0ull);
    /* C_PIN_PSID Get: the NoPIN ACE of the PSID feature */
    n = getacl(o, tsn, U_CPIN_PSID, M_GET);
    g_assert_cmphex(uid_of(&rt[2]), ==, 0x00000008000100E1ull);
    n = getacl(o, tsn, U_CPIN_MSID, M_GET);
    g_assert_cmphex(uid_of(&rt[2]), ==, 0x0000000800008C04ull);
    /* no such association */
    g_assert_cmpuint(reply_status(getacl(o, tsn, 0xDEADBEEFull, M_GET)), ==,
                     0x01);
    g_assert_cmpuint(reply_status(getacl(o, tsn, U_CPIN_PSID, M_SET)), ==,
                     0x01);
    eos(o, tsn);
    g_free(o);
}

/* interface rules: TPER_RESET length, Block SID records its choice */
static void test_s2_interface(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t hw[2] = { 1, 0 };
    uint8_t z[8] = { 0 };
    uint32_t tsn;
    int n;
    Tb t = { .n = 0 };

    s2_init(o);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_TPERINFO, 8, NULL, 1, false), ==, 0);
    eos(o, tsn);
    /* Block SID, then TPER_RESET: SID stays blocked */
    g_assert_cmpint(femu_opal_send(o, 2, 5, hw, 2), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(femu_opal_send_check(o, 2, 4, 0), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_send(o, 2, 4, z, 8), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(l0_block_sid(o, 4), ==, 0x02);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0x01);

    /* a failed StartSession still names HSN and TSN 0 */
    tb_call(&t, U_SMUID, U_START);
    tb_u(&t, HSN);
    tb_uid(&t, U_ADMINSP);
    tb_u(&t, 1);
    tb_c(&t, 0xF2);
    tb_u(&t, 0);
    tb_s(&t, "bad", 3);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF2);
    tb_u(&t, 3);
    tb_uid(&t, U_PSID);
    tb_c(&t, 0xF3);
    tb_end(&t);
    n = xfer(o, &t, 0);
    g_assert_cmpuint(reply_status(n), ==, 0x01);
    g_assert_cmpuint(rt[4].val, ==, HSN);
    g_assert_cmpuint(rt[5].val, ==, 0);

    /* an owned SID: Block SID blocks nothing, but keeps the choice */
    femu_opal_power_cycle(o);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "owned", 0, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(femu_opal_send(o, 2, 5, hw, 2), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(l0_block_sid(o, 4), ==, 0x01);
    g_assert_cmpuint(l0_block_sid(o, 5), ==, 0x01);
    g_free(o);
}

/* ---- S3a: the Locking SP ---- */

#define U_LOCK(r)   ((r) ? 0x0000080200030000ull + (r) : 0x0000080200000001ull)
#define U_KAES(r)   ((r) ? 0x0000080600030000ull + (r) : 0x0000080600000001ull)
#define U_T_LOCK    0x0000080200000000ull
#define U_MBRCTL    0x0000080300000001ull
#define U_T_MBR     0x0000080400000000ull
#define U_T_DS      0x0000100100000000ull
#define U_USER(i)   (0x0000000900030001ull + (i))
#define U_USERS     0x0000000900030000ull
#define U_LCPIN_USER(i) (0x0000000B00030001ull + (i))
#define U_ACE_RDLOCKED(r) (0x000000080003E000ull + (r))
#define U_ACE_WRLOCKED(r) (0x000000080003E800ull + (r))
#define U_ACE_GLOBAL_SET  0x000000080003F000ull
#define U_ACE_RANGE_SET   0x000000080003F001ull
#define U_ACE_ADMINS_CN   0x0000000800000004ull
#define U_ACE_CPIN_USER(i) (0x000000080003A801ull + (i))
#define M_GENKEY    0x0000000600000010ull
#define M_REVERTSP  0x0000000600000011ull
#define NLBAS       1000

/* the erases the engine asked for */
static struct {
    int n;
    uint64_t slba[32];
    uint64_t nlb[32];
} er;

static void erase_cb(void *opaque, uint64_t slba, uint64_t nlb)
{
    g_assert_cmpint(er.n, <, 32);
    er.slba[er.n] = slba;
    er.nlb[er.n] = nlb;
    er.n++;
}

/* exactly the erases @want, as (slba, nlb) pairs, then the log is cleared */
static void erased(int n, const uint64_t *want)
{
    int i;

    g_assert_cmpint(er.n, ==, n);
    for (i = 0; i < n; i++) {
        g_assert_cmpuint(er.slba[i], ==, want[2 * i]);
        g_assert_cmpuint(er.nlb[i], ==, want[2 * i + 1]);
    }
    er.n = 0;
}

/* an active Locking SP and an Admin1 session to it */
static FemuOpal *s3_init(uint32_t *tsn)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    FemuOpalCfg c = cfg;
    uint32_t t;

    c.msid.len = 6;
    memcpy(c.msid.v, "MSID-1", 6);
    c.nlbas = NLBAS;
    c.erase = erase_cb;
    femu_opal_init(o, &c);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &t), ==, 0);
    g_assert_cmpuint(call0(o, t, U_LOCKINGSP, M_ACTIVATE), ==, 0);
    eos(o, t);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", tsn), ==, 0);
    er.n = 0;
    return o;
}

/* Set uint columns @cols[i] = @vals[i] of @obj; -1 ends the list */
static uint64_t lset(FemuOpal *o, uint32_t tsn, uint64_t obj, const int *cols,
                     const uint64_t *vals, bool txn)
{
    Tb t = { .n = 0 };
    int i;

    if (txn) {
        tb_c(&t, 0xFB);
        tb_u(&t, 0);
    }
    tb_call(&t, obj, M_SET);
    tb_c(&t, 0xF2);
    tb_u(&t, 1);
    tb_c(&t, 0xF0);
    for (i = 0; cols[i] >= 0; i++) {
        tb_c(&t, 0xF2);
        tb_u(&t, cols[i]);
        tb_u(&t, vals[i]);
        tb_c(&t, 0xF3);
    }
    tb_c(&t, 0xF1);
    tb_c(&t, 0xF3);
    tb_end(&t);
    return reply_status(xfer(o, &t, tsn));
}

static uint64_t range_set(FemuOpal *o, uint32_t tsn, int r, uint64_t start,
                          uint64_t len)
{
    static const int cols[] = { 3, 4, -1 };
    uint64_t vals[] = { start, len };

    return lset(o, tsn, U_LOCK(r), cols, vals, false);
}

/* LockEnabled and Locked for both directions of range @r */
static uint64_t range_lock(FemuOpal *o, uint32_t tsn, int r, bool lock)
{
    static const int cols[] = { 5, 6, 7, 8, -1 };
    uint64_t vals[] = { 1, 1, lock, lock };

    return lset(o, tsn, U_LOCK(r), cols, vals, false);
}

/* Set a reset_types list column of @obj */
static uint64_t resets_set(FemuOpal *o, uint32_t tsn, uint64_t obj, int col,
                           const int *types)
{
    Tb t = { .n = 0 };
    int i;

    tb_call(&t, obj, M_SET);
    tb_c(&t, 0xF2);
    tb_u(&t, 1);
    tb_c(&t, 0xF0);
    tb_c(&t, 0xF2);
    tb_u(&t, col);
    tb_c(&t, 0xF0);
    for (i = 0; types[i] >= 0; i++) {
        tb_u(&t, types[i]);
    }
    tb_c(&t, 0xF1);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF1);
    tb_c(&t, 0xF3);
    tb_end(&t);
    return reply_status(xfer(o, &t, tsn));
}

/* Set the BooleanExpr of ACE @ace to @uids joined by @op (1: OR) */
static uint64_t expr_set(FemuOpal *o, uint32_t tsn, uint64_t ace,
                         const uint64_t *uids, int n, int op)
{
    static const uint8_t au_ref[] = { 0, 0, 0x0C, 0x05 };
    static const uint8_t bool_ace[] = { 0, 0, 0x04, 0x0E };
    Tb t = { .n = 0 };
    int i;

    tb_call(&t, ace, M_SET);
    tb_c(&t, 0xF2);
    tb_u(&t, 1);
    tb_c(&t, 0xF0);
    tb_c(&t, 0xF2);
    tb_u(&t, 3);
    tb_c(&t, 0xF0);
    for (i = 0; i < n; i++) {
        tb_c(&t, 0xF2);
        tb_s(&t, au_ref, 4);
        tb_uid(&t, uids[i]);
        tb_c(&t, 0xF3);
        if (i) {
            tb_c(&t, 0xF2);
            tb_s(&t, bool_ace, 4);
            tb_u(&t, op);
            tb_c(&t, 0xF3);
        }
    }
    tb_c(&t, 0xF1);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF1);
    tb_c(&t, 0xF3);
    tb_end(&t);
    return reply_status(xfer(o, &t, tsn));
}

/* Set[Where, Values] on a byte table */
static uint64_t bytes_set(FemuOpal *o, uint32_t tsn, uint64_t table,
                          uint64_t off, const char *s, bool txn)
{
    Tb t = { .n = 0 };

    if (txn) {
        tb_c(&t, 0xFB);
        tb_u(&t, 0);
    }
    tb_call(&t, table, M_SET);
    tb_c(&t, 0xF2);
    tb_u(&t, 0);
    tb_u(&t, off);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF2);
    tb_u(&t, 1);
    tb_s(&t, s, strlen(s));
    tb_c(&t, 0xF3);
    tb_end(&t);
    return reply_status(xfer(o, &t, tsn));
}

/* Get[startRow, endRow] on a byte table; the bytes are rt[1] */
static int bytes_get(FemuOpal *o, uint32_t tsn, uint64_t table,
                     uint64_t first, uint64_t last)
{
    Tb t = { .n = 0 };

    tb_call(&t, table, M_GET);
    tb_c(&t, 0xF0);
    tb_c(&t, 0xF2);
    tb_u(&t, 1);
    tb_u(&t, first);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF2);
    tb_u(&t, 2);
    tb_u(&t, last);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF1);
    tb_end(&t);
    return xfer(o, &t, tsn);
}

static void et(FemuOpal *o, uint32_t tsn, int abort)
{
    Tb t = { .n = 0 };

    tb_c(&t, 0xFC);
    tb_u(&t, abort);
    g_assert_cmpint(xfer(o, &t, tsn), ==, 2);
    g_assert_cmpuint(rt[1].val, ==, abort);
}

static FemuOpalAccess check(FemuOpal *o, FemuOpalOp op, uint64_t slba,
                            uint64_t nlb)
{
    FemuOpalView v;

    femu_opal_view(o, &v);
    return femu_opal_access(&v, op, slba, nlb);
}

static uint8_t l0_locking(FemuOpal *o)
{
    uint8_t b[256];

    femu_opal_level0(o, b, sizeof(b));
    return b[68];
}

/* RevertSP with KeepGlobalRangeKey = @keep (-1: no parameter) */
static uint64_t revertsp(FemuOpal *o, uint32_t tsn, int keep)
{
    Tb t = { .n = 0 };

    tb_call(&t, U_THISSP, M_REVERTSP);
    if (keep >= 0) {
        tb_c(&t, 0xF2);
        tb_u(&t, 0x060000);
        tb_u(&t, keep);
        tb_c(&t, 0xF3);
    }
    tb_end(&t);
    return reply_status(xfer(o, &t, tsn));
}

static void test_s3_ranges(void)
{
    static const uint64_t r1[] = { 100, 50 };
    static const uint64_t back[] = { 100, 50 };
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    int n;

    /* Activate keeps the data: no erase so far */
    g_assert_cmpint(er.n, ==, 0);
    g_assert_cmpuint(l0_locking(o), ==, 0x0B);
    /* Range1 takes LBAs 100..149 from Global: they are erased */
    g_assert_cmpuint(range_set(o, tsn, 1, 100, 50), ==, 0);
    erased(1, r1);
    n = get(o, tsn, U_LOCK(1), 3, 4);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(rt[4].val, ==, 100);
    g_assert_cmpuint(rt[8].val, ==, 50);
    /* overlap, past the end, wrap: INVALID_PARAMETER, no change */
    g_assert_cmpuint(range_set(o, tsn, 2, 140, 20), ==, 0x0C);
    g_assert_cmpuint(range_set(o, tsn, 2, 990, 20), ==, 0x0C);
    g_assert_cmpuint(range_set(o, tsn, 2, ~0ull - 5, 10), ==, 0x0C);
    g_assert_cmpint(er.n, ==, 0);
    /* an adjacent range is fine */
    g_assert_cmpuint(range_set(o, tsn, 2, 150, 10), ==, 0);
    er.n = 0;
    /* Global has no start or length to set */
    g_assert_cmpuint(range_set(o, tsn, 0, 0, 10), ==, 0x01);
    /* a range set to its own extent erases nothing */
    g_assert_cmpuint(range_set(o, tsn, 1, 100, 50), ==, 0);
    g_assert_cmpint(er.n, ==, 0);
    /* back to length 0: the LBAs return to Global and are erased */
    g_assert_cmpuint(range_set(o, tsn, 1, 100, 0), ==, 0);
    erased(1, back);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

static void test_s3_locks(void)
{
    static const int lor03[] = { 0, 3, -1 };
    static const int lor3[] = { 3, -1 };
    static const int lor00[] = { 0, 0, -1 };
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    uint8_t z[8] = { 0 };

    g_assert_cmpuint(range_set(o, tsn, 1, 100, 50), ==, 0);
    g_assert_cmpuint(range_lock(o, tsn, 1, true), ==, 0);
    g_assert_cmpuint(l0_locking(o) & 0x04, ==, 0x04);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_WRITE, 149, 1), ==, FEMU_OPAL_DENY);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 99, 1), ==, FEMU_OPAL_MEDIA);
    /* one locked LBA in the command denies all of it */
    g_assert_cmpint(check(o, FEMU_OPAL_OP_COPY_SRC, 90, 20), ==,
                    FEMU_OPAL_DENY);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_WRITE, 150, 10), ==,
                    FEMU_OPAL_MEDIA);
    /* unlock: the next power cycle locks again (LockOnReset {0}) */
    g_assert_cmpuint(range_lock(o, tsn, 1, false), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);
    g_assert_cmpuint(l0_locking(o) & 0x04, ==, 0);
    femu_opal_power_cycle(o);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    /* Global is locked now too, but its lock is not enabled */
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 0, 1), ==, FEMU_OPAL_MEDIA);
    /* LockOnReset takes {0} or {0, 3} only */
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(resets_set(o, tsn, U_LOCK(1), 9, lor3), ==, 0x0C);
    g_assert_cmpuint(resets_set(o, tsn, U_LOCK(1), 9, lor00), ==, 0x0C);
    g_assert_cmpuint(resets_set(o, tsn, U_LOCK(1), 9, lor03), ==, 0);
    g_assert_cmpuint(range_lock(o, tsn, 1, false), ==, 0);
    /* Global: lock enabled, unlocked, LockOnReset {0} */
    g_assert_cmpuint(range_lock(o, tsn, 0, false), ==, 0);
    eos(o, tsn);
    /* TPER_RESET is type 3, once ProgrammaticResetEnable is on */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_TPERINFO, 8, NULL, 1, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);
    g_assert_cmpint(femu_opal_send(o, 2, 4, z, 8), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    /* Global keeps {0}: still unlocked after TPER_RESET */
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 0, 1), ==, FEMU_OPAL_MEDIA);
    femu_opal_cleanup(o);
    g_free(o);
}

static void test_s3_genkey(void)
{
    static const uint64_t r1[] = { 100, 50 };
    static const uint64_t glob[] = { 0, 100, 150, NLBAS - 150 };
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);

    g_assert_cmpuint(range_set(o, tsn, 1, 100, 50), ==, 0);
    er.n = 0;
    g_assert_cmpuint(call0(o, tsn, U_KAES(1), M_GENKEY), ==, 0);
    erased(1, r1);
    g_assert_cmpuint(call0(o, tsn, U_KAES(0), M_GENKEY), ==, 0);
    erased(2, glob);
    /* a GenKey for an empty range erases nothing */
    g_assert_cmpuint(call0(o, tsn, U_KAES(2), M_GENKEY), ==, 0);
    g_assert_cmpint(er.n, ==, 0);
    /* not a key row */
    g_assert_cmpuint(call0(o, tsn, U_LOCK(1), M_GENKEY), ==, 0x01);
    eos(o, tsn);
    /* Anybody may not */
    g_assert_cmpuint(start(o, U_LOCKINGSP, 0, NULL, &tsn), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_KAES(1), M_GENKEY), ==, 0x01);
    g_assert_cmpint(er.n, ==, 0);
    eos(o, tsn);
    /* a read-only session changes nothing, even as Admin1 */
    start_write = 0;
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    start_write = 1;
    g_assert_cmpuint(call0(o, tsn, U_KAES(1), M_GENKEY), ==, 0x01);
    g_assert_cmpuint(range_set(o, tsn, 2, 300, 10), ==, 0x01);
    g_assert_cmpuint(bytes_set(o, tsn, U_T_DS, 0, "x", false), ==, 0x01);
    g_assert_cmpuint(revertsp(o, tsn, -1), ==, 0x01);
    g_assert_cmpint(er.n, ==, 0);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

static void test_s3_users(void)
{
    static const int rl[] = { 7, -1 };
    static const int wl[] = { 8, -1 };
    static const uint64_t zero[] = { 0 };
    uint64_t u1[] = { U_USER(0) };
    uint64_t adm_u1[] = { U_ADMINS, U_USER(0) };
    uint64_t adm_u2[] = { U_ADMINS, U_USER(1) };
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);

    g_assert_cmpuint(range_set(o, tsn, 1, 100, 50), ==, 0);
    g_assert_cmpuint(range_lock(o, tsn, 1, true), ==, 0);
    /* a disabled user cannot start a session */
    g_assert_cmpuint(set(o, tsn, U_LCPIN_USER(0), 3, "u1", 0, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_USER(0), "u1", &tsn), ==, 0x01);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_USER(0), 5, NULL, 1, false), ==, 0);
    /* RdLocked of Range1 by User1 alone; AND is not supported */
    g_assert_cmpuint(expr_set(o, tsn, U_ACE_RDLOCKED(1), u1, 1, 1), ==, 0);
    g_assert_cmpuint(expr_set(o, tsn, U_ACE_WRLOCKED(1), adm_u1, 2, 0),
                     ==, 0x0C);
    /* C_PIN_User1 Set takes Admins, or Admins OR User1 only */
    g_assert_cmpuint(expr_set(o, tsn, U_ACE_CPIN_USER(0), adm_u2, 2, 1),
                     ==, 0x0C);
    g_assert_cmpuint(expr_set(o, tsn, U_ACE_CPIN_USER(0), adm_u1, 2, 1),
                     ==, 0);
    /* the ACE reads back as Admin bits joined by OR */
    g_assert_cmpuint(reply_status(get(o, tsn, U_ACE_RDLOCKED(1), 3, 3)),
                     ==, 0);
    eos(o, tsn);

    g_assert_cmpuint(start(o, U_LOCKINGSP, U_USER(0), "u1", &tsn), ==, 0);
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), rl, zero, false), ==, 0);
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), wl, zero, false), ==, 0x01);
    g_assert_cmpuint(lset(o, tsn, U_LOCK(2), rl, zero, false), ==, 0x01);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_WRITE, 100, 1), ==, FEMU_OPAL_DENY);
    /* User1 may now change its own PIN, never User2's */
    g_assert_cmpuint(set(o, tsn, U_LCPIN_USER(0), 3, "u1b", 0, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_LCPIN_USER(1), 3, "x", 0, false), ==, 0x01);
    /* users cannot read the ACE table */
    g_assert_cmpuint(reply_status(get(o, tsn, U_ACE_RDLOCKED(1), 3, 3)),
                     ==, 0x01);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_USER(0), "u1b", &tsn), ==, 0);
    eos(o, tsn);
    /* by default, User2 sets its own PIN */
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_USER(1), 5, NULL, 1, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_LCPIN_USER(1), 3, "u2", 0, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_USER(1), "u2", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_LCPIN_USER(1), 3, "u2b", 0, false), ==, 0);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

static void test_s3_mbr(void)
{
    static const int enable[] = { 1, -1 };
    static const int done[] = { 2, -1 };
    static const uint64_t one[] = { 1 };
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    uint64_t mbr_lbas = FEMU_OPAL_MBR_SIZE / 4096;
    char b[8];
    int n;

    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, 4090, "hello", false), ==, 0);
    femu_opal_mbr_read(o, 4090, b, 5);
    g_assert(!memcmp(b, "hello", 5));
    n = bytes_get(o, tsn, U_T_MBR, 4091, 4093);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(rt[1].len, ==, 3);
    g_assert(!memcmp(rt[1].p, "ell", 3));
    /* an untouched chunk reads as zeros */
    femu_opal_mbr_read(o, 1 << 20, b, 4);
    g_assert_cmpuint(b[0] | b[1] | b[2] | b[3], ==, 0);
    /* past the end, a reply too large: INVALID_PARAMETER */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, FEMU_OPAL_MBR_SIZE - 2, "abc",
                               false), ==, 0x0C);
    g_assert_cmpuint(reply_status(bytes_get(o, tsn, U_T_MBR, 0, 4095)),
                     ==, 0x0C);

    g_assert_cmpuint(lset(o, tsn, U_MBRCTL, enable, one, false), ==, 0);
    g_assert_cmpuint(l0_locking(o) & 0x30, ==, 0x10);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 0, 8), ==, FEMU_OPAL_SHADOW);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_VERIFY, 0, 8), ==,
                    FEMU_OPAL_SHADOW);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_WRITE, 0, 8), ==, FEMU_OPAL_DENY);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, mbr_lbas - 1, 2), ==,
                    FEMU_OPAL_DENY);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, mbr_lbas, 2), ==,
                    FEMU_OPAL_MEDIA);
    /* outside the shadow, an all read-locked Read returns zeros */
    g_assert_cmpuint(range_lock(o, tsn, 0, true), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, mbr_lbas, 2), ==,
                    FEMU_OPAL_ZEROS);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_VERIFY, mbr_lbas, 2), ==,
                    FEMU_OPAL_DENY);
    g_assert_cmpuint(range_lock(o, tsn, 0, false), ==, 0);
    /* Done hides the shadow until the next power cycle (DoneOnReset {0}) */
    g_assert_cmpuint(lset(o, tsn, U_MBRCTL, done, one, false), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 0, 8), ==, FEMU_OPAL_MEDIA);
    eos(o, tsn);
    femu_opal_power_cycle(o);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 0, 8), ==, FEMU_OPAL_SHADOW);
    femu_opal_cleanup(o);
    g_free(o);
}

static void test_s3_txn(void)
{
    static const int cols[] = { 3, 4, -1 };
    static const uint64_t vals[] = { 100, 50 };
    static const uint64_t r1[] = { 100, 50 };
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    char b[4];

    /* an aborted transaction erases nothing and keeps the bytes */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_DS, 0, "abc", false), ==, 0);
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), cols, vals, true), ==, 0);
    g_assert_cmpuint(bytes_set(o, tsn, U_T_DS, 1, "XY", false), ==, 0);
    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, 0, "Z", false), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_KAES(0), M_GENKEY), ==, 0);
    g_assert_cmpint(er.n, ==, 0);
    et(o, tsn, 1);
    g_assert_cmpint(er.n, ==, 0);
    g_assert_cmpuint(reply_status(bytes_get(o, tsn, U_T_DS, 0, 2)), ==, 0);
    g_assert(!memcmp(rt[1].p, "abc", 3));
    femu_opal_mbr_read(o, 0, b, 1);
    g_assert_cmpuint(b[0], ==, 0);
    /* the lock view shows committed state only */
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), cols, vals, true), ==, 0);
    g_assert_cmpuint(range_lock(o, tsn, 1, true), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);
    g_assert_cmpint(er.n, ==, 0);
    /* commit: the erase happens at ET 0 */
    et(o, tsn, 0);
    erased(1, r1);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    /* EOS inside a transaction rolls the bytes back too */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_DS, 0, "q", true), ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    bytes_get(o, tsn, U_T_DS, 0, 0);
    g_assert_cmpuint(rt[1].p[0], ==, 'a');
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/* a cryptographic erase: new keys, and an open transaction stays true */
static void test_s3_rekey(void)
{
    static const uint64_t r1[] = { 100, 50 };
    uint64_t k[FEMU_OPAL_RANGES + 1];
    uint64_t g;
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    int r;
    int i;

    g_assert_cmpuint(range_set(o, tsn, 1, 100, 50), ==, 0);
    er.n = 0;
    for (r = 0; r <= FEMU_OPAL_RANGES; r++) {
        k[r] = femu_opal_key(o, r);
    }
    femu_opal_rekey(o);
    for (r = 0; r <= FEMU_OPAL_RANGES; r++) {
        g_assert_cmpuint(femu_opal_key(o, r), !=, k[r]);
        for (i = 0; i < r; i++) {
            g_assert_cmpuint(femu_opal_key(o, r), !=, femu_opal_key(o, i));
        }
    }
    /* the engine erases nothing itself, and no other column moves */
    g_assert_cmpint(er.n, ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 50), ==, FEMU_OPAL_MEDIA);
    g_assert_cmpuint(range_lock(o, tsn, 1, true), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 99, 1), ==, FEMU_OPAL_MEDIA);
    g_assert_cmpuint(range_lock(o, tsn, 1, false), ==, 0);

    /* in a transaction: the commit of an untouched range erases nothing */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_DS, 0, "a", true), ==, 0);
    femu_opal_rekey(o);
    g = femu_opal_key(o, 1);
    et(o, tsn, 0);
    g_assert_cmpint(er.n, ==, 0);
    g_assert_cmpuint(femu_opal_key(o, 1), ==, g);
    /* an abort keeps the new key */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_DS, 0, "b", true), ==, 0);
    femu_opal_rekey(o);
    g = femu_opal_key(o, 0);
    et(o, tsn, 1);
    g_assert_cmpint(er.n, ==, 0);
    g_assert_cmpuint(femu_opal_key(o, 0), ==, g);
    /* a pending GenKey still erases its range at the commit */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_DS, 0, "c", true), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_KAES(1), M_GENKEY), ==, 0);
    femu_opal_rekey(o);
    g = femu_opal_key(o, 1);
    g_assert_cmpint(er.n, ==, 0);
    et(o, tsn, 0);
    erased(1, r1);
    g_assert_cmpuint(femu_opal_key(o, 1), !=, g);
    /* a session that ends in a transaction keeps the new key too */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_DS, 0, "d", true), ==, 0);
    femu_opal_rekey(o);
    g = femu_opal_key(o, 1);
    eos(o, tsn);
    g_assert_cmpint(er.n, ==, 0);
    g_assert_cmpuint(femu_opal_key(o, 1), ==, g);
    femu_opal_cleanup(o);
    g_free(o);
}

static void test_s3_revertsp(void)
{
    static const uint64_t r1[] = { 100, 50 };
    static const uint64_t all[] = { 0, NLBAS };
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    char b[4];

    g_assert_cmpuint(range_set(o, tsn, 1, 100, 50), ==, 0);
    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, 0, "m", false), ==, 0);
    er.n = 0;
    /* Keep with a fully locked Global range fails */
    g_assert_cmpuint(range_lock(o, tsn, 0, true), ==, 0);
    g_assert_cmpuint(revertsp(o, tsn, 1), ==, 0x3F);
    g_assert_cmpuint(range_lock(o, tsn, 0, false), ==, 0);
    /* Keep: only Range1 changes owner and key */
    g_assert_cmpuint(revertsp(o, tsn, 1), ==, 0);
    erased(1, r1);
    g_assert(session_gone(o, tsn));
    femu_opal_mbr_read(o, 0, b, 1);
    g_assert_cmpuint(b[0], ==, 0);
    g_assert_cmpuint(l0_locking(o), ==, 0x09);
    g_assert_cmpuint(start(o, U_LOCKINGSP, 0, NULL, &tsn), ==, 0x3F);

    /* again, without Keep: every LBA */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_ACTIVATE), ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(revertsp(o, tsn, -1), ==, 0);
    erased(1, all);

    /* Revert of the Locking SP from the Admin SP erases too */
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_ACTIVATE), ==, 0);
    g_assert_cmpint(er.n, ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_REVERT), ==, 0);
    erased(1, all);
    /* while inactive, a revert keeps the data */
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_REVERT), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_ADMINSP, M_REVERT), ==, 0);
    g_assert_cmpint(er.n, ==, 0);
    femu_opal_cleanup(o);
    g_free(o);
}

static void test_s3_tables(void)
{
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    Tb t = { .n = 0 };
    int n;

    /* Next on the Locking table: Global, then Range1 to Range8 */
    tb_call(&t, U_T_LOCK, M_NEXT);
    tb_end(&t);
    n = xfer(o, &t, tsn);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpint(n, ==, 4 + 9 + 6);
    g_assert_cmpuint(uid_of(&rt[2]), ==, U_LOCK(0));
    g_assert_cmpuint(uid_of(&rt[10]), ==, U_LOCK(8));
    /* GetACL of Set on Range1 */
    n = getacl(o, tsn, U_LOCK(1), M_SET);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpint(n, ==, 4 + 4 + 6);
    g_assert_cmpuint(uid_of(&rt[2]), ==, U_ACE_RANGE_SET);
    g_assert_cmpuint(uid_of(&rt[3]), ==, U_ACE_RDLOCKED(1));
    g_assert_cmpuint(uid_of(&rt[4]), ==, U_ACE_WRLOCKED(1));
    g_assert_cmpuint(uid_of(&rt[5]), ==, U_ACE_ADMINS_CN);
    n = getacl(o, tsn, U_LOCK(0), M_SET);
    g_assert_cmpuint(uid_of(&rt[2]), ==, U_ACE_GLOBAL_SET);
    /* the K_AES Key column and the C_PIN PIN never show */
    n = get(o, tsn, U_KAES(1), 3, 3);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpint(n, ==, 4 + 6);
    n = get(o, tsn, U_LCPIN_USER(0), 3, 3);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpint(n, ==, 4 + 6);
    /* the Admin SP methods do not exist here */
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_ACTIVATE), ==, 0x01);
    eos(o, tsn);
    /* Anybody reads the range CommonName only */
    g_assert_cmpuint(start(o, U_LOCKINGSP, 0, NULL, &tsn), ==, 0);
    n = get(o, tsn, U_LOCK(1), 0, 10);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpint(n, ==, 4 + 2 * 4 + 6);
    g_assert_cmpuint(rt[3].val, ==, 0);
    g_assert_cmpuint(rt[7].val, ==, 2);
    g_assert_cmpuint(reply_status(get(o, tsn, U_T_DS, 0, 0)), ==, 0x01);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/* the access table on hand-built views (Core Tables 230 and 231) */
static void test_s3_check(void)
{
    FemuOpalView v = { .enabled = true, .mbr_lbas = 10 };

    v.r[1].start = 20;
    v.r[1].len = 10;
    v.r[1].rlocked = true;
    v.r[2].start = 40;
    v.r[2].len = 10;
    v.r[2].wlocked = true;
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_READ, 15, 10), ==,
                    FEMU_OPAL_DENY);
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_WRITE, 15, 10), ==,
                    FEMU_OPAL_MEDIA);
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_READ, 40, 10), ==,
                    FEMU_OPAL_MEDIA);
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_WRITE, 49, 2), ==,
                    FEMU_OPAL_DENY);
    /* shadow on: a fully read-locked Read outside it reads zeros */
    v.shadow = true;
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_READ, 20, 10), ==,
                    FEMU_OPAL_ZEROS);
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_READ, 15, 10), ==,
                    FEMU_OPAL_DENY);
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_READ, 9, 2), ==,
                    FEMU_OPAL_DENY);
    /* inside the shadow: Read ignores locks, Verify and Copy do not */
    v.r[0].rlocked = true;
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_READ, 0, 4), ==,
                    FEMU_OPAL_SHADOW);
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_VERIFY, 0, 4), ==,
                    FEMU_OPAL_DENY);
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_COPY_SRC, 0, 4), ==,
                    FEMU_OPAL_DENY);
    v.r[0].rlocked = false;
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_VERIFY, 0, 4), ==,
                    FEMU_OPAL_SHADOW);
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_COPY_SRC, 0, 4), ==,
                    FEMU_OPAL_SHADOW);
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_WRITE, 0, 4), ==,
                    FEMU_OPAL_DENY);
    /* an inactive Locking SP never blocks */
    v.enabled = false;
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_WRITE, 0, 100), ==,
                    FEMU_OPAL_MEDIA);
}

#define U_T_ACE     0x0000000800000000ull
#define U_T_TABLE   0x0000000100000000ull
#define U_T_TMPL    0x0000000300000000ull
#define U_T_METHOD  0x0000000600000000ull
#define U_T_SECRET  0x0000001D00000000ull
#define U_LOCKINFO  0x0000080100000001ull
#define U_ACE_ANYBODY 0x0000000800000001ull
#define U_ACE_SET_BE  0x0000000800038001ull
#define U_ACE_KAES_MODE 0x000000080003BFFFull
#define U_ACE_DS_SET  0x000000080003FC01ull

/* Next on @table with no parameters; returns the row count */
static int next_rows(FemuOpal *o, uint32_t tsn, uint64_t table)
{
    Tb t = { .n = 0 };
    int n;

    tb_call(&t, table, M_NEXT);
    tb_end(&t);
    n = xfer(o, &t, tsn);
    g_assert_cmpuint(reply_status(n), ==, 0);
    return n - 4 - 6;
}

/* the value token of column @col in a Get reply of @n tokens, or NULL */
static const FemuOpalTok *col_of(int n, uint64_t col)
{
    int i;

    for (i = 2; i + 2 < n; i++) {
        if (rt[i].type == FEMU_OPAL_TOK_CTRL && rt[i].val == 0xF2 &&
            rt[i + 1].type == FEMU_OPAL_TOK_UINT && rt[i + 1].val == col) {
            return &rt[i + 2];
        }
    }
    return NULL;
}

static bool tok_str(const FemuOpalTok *k, const char *s)
{
    return k && k->type == FEMU_OPAL_TOK_BYTES && k->len == strlen(s) &&
           !memcmp(k->p, s, k->len);
}

/* only the ACEs of Opal Table 38 take a new BooleanExpr */
static void test_s3_ace_set(void)
{
    static const uint64_t fixed[] = {
        U_ACE_ANYBODY, U_ACE_SET_BE, U_ACE_KAES_MODE, U_ACE_GLOBAL_SET,
        U_ACE_RANGE_SET, U_ACE_ADMINS_CN, 0x0000000800000002ull,
        0x0000000800000003ull, 0x0000000800039001ull,
        0x000000080003A000ull, 0x000000080003A001ull,
        0x000000080003F800ull,
    };
    uint64_t adm[] = { U_ADMINS };
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    int i;
    int n;

    for (i = 0; i < ARRAY_SIZE(fixed); i++) {
        g_assert_cmpuint(expr_set(o, tsn, fixed[i], adm, 1, 1), ==, 0x01);
        g_assert_cmpint(getacl(o, tsn, fixed[i], M_SET), >, 0);
        g_assert_cmpuint(reply_status(getacl(o, tsn, fixed[i], M_SET)),
                         ==, 0x01);
    }
    g_assert_cmpuint(expr_set(o, tsn, U_ACE_DS_SET, adm, 1, 1), ==, 0);
    g_assert_cmpuint(expr_set(o, tsn, 0x000000080003B801ull, adm, 1, 1),
                     ==, 0);
    g_assert_cmpuint(expr_set(o, tsn, 0x000000080003D001ull, adm, 1, 1),
                     ==, 0);
    n = getacl(o, tsn, U_ACE_DS_SET, M_SET);
    g_assert_cmpuint(uid_of(&rt[2]), ==, U_ACE_SET_BE);
    g_assert_cmpuint(reply_status(n), ==, 0);
    /* every ACE has its Name */
    n = get(o, tsn, 0x000000080003D001ull, 1, 1);
    g_assert(tok_str(col_of(n, 1),
                     "ACE_Locking_Range1_Get_RangeStartToActiveKey"));
    n = get(o, tsn, 0x000000080003B800ull, 1, 1);
    g_assert(tok_str(col_of(n, 1), "ACE_K_AES_256_GlobalRange_GenKey"));
    n = get(o, tsn, U_ACE_DS_SET, 1, 1);
    g_assert(tok_str(col_of(n, 1), "ACE_DataStore_Set_All"));
    /* Next walks all 69 ACEs */
    g_assert_cmpint(next_rows(o, tsn, U_T_ACE), ==, FEMU_OPAL_ACE_COUNT);
    g_assert_cmpuint(uid_of(&rt[2 + FEMU_OPAL_ACE_COUNT - 1]), ==,
                     0x000000080003FC01ull);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/* BooleanExpr reads back in full, postfix OR included */
static void test_s3_expr_encoding(void)
{
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    int n;

    /* default of C_PIN_User1_Set_PIN: Admins OR User1 */
    n = get(o, tsn, U_ACE_CPIN_USER(0), 3, 3);
    g_assert_cmpuint(reply_status(n), ==, 0);
    /* SL SL SN 3 SL {SN half uid EN} x2 {SN half 1 EN} EL EN EL EL */
    g_assert_cmpint(n, ==, 4 + 1 + 12 + 1 + 1 + 2 + 6);
    g_assert_cmpuint(rt[3].val, ==, 3);
    g_assert_cmpuint(rt[6].len, ==, 4);
    g_assert(!memcmp(rt[6].p, "\x00\x00\x0c\x05", 4));
    g_assert_cmpuint(uid_of(&rt[7]), ==, U_ADMINS);
    g_assert(!memcmp(rt[10].p, "\x00\x00\x0c\x05", 4));
    g_assert_cmpuint(uid_of(&rt[11]), ==, U_USER(0));
    g_assert(!memcmp(rt[14].p, "\x00\x00\x04\x0e", 4));
    g_assert_cmpuint(rt[15].val, ==, 1);
    g_assert_cmpuint(rt[16].val, ==, 0xF3);
    g_assert_cmpuint(rt[17].val, ==, 0xF1);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/* the discovery tables (Opal Tables 35 to 37, 42) and fixed columns */
static void test_s3_discovery(void)
{
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    const FemuOpalTok *k;
    int n;

    g_assert_cmpuint(start(o, U_LOCKINGSP, 0, NULL, &tsn), ==, 0x07);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_LOCKINGSP, 0, NULL, &tsn), ==, 0);
    g_assert_cmpint(next_rows(o, tsn, U_T_TABLE), ==, 15);
    g_assert_cmpint(next_rows(o, tsn, U_T_TMPL), ==, 2);
    g_assert_cmpint(next_rows(o, tsn, U_T_METHOD), ==, 8);
    g_assert_cmpint(next_rows(o, tsn, U_T_SECRET), ==, 1);
    /* GetACL names the same rights */
    g_assert_cmpuint(reply_status(getacl(o, tsn, U_T_TABLE, M_NEXT)), ==, 0);
    g_assert_cmpuint(uid_of(&rt[2]), ==, U_ACE_ANYBODY);
    g_assert_cmpuint(reply_status(getacl(o, tsn, U_T_METHOD, M_NEXT)), ==,
                     0);
    g_assert_cmpuint(reply_status(getacl(o, tsn, 0x0000000100000804ull,
                                         M_GET)), ==, 0);
    /* the MBR descriptor: a byte table of 128 MiB, granularity 1 */
    n = get(o, tsn, 0x0000000100000804ull, 0, 14);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert(tok_str(col_of(n, 1), "MBR"));
    g_assert_cmpuint(col_of(n, 4)->val, ==, 2);
    g_assert_cmpuint(col_of(n, 7)->val, ==, FEMU_OPAL_MBR_SIZE);
    g_assert_cmpuint(col_of(n, 13)->val, ==, 1);
    g_assert_cmpuint(col_of(n, 14)->val, ==, 1);
    n = get(o, tsn, 0x0000000100001001ull, 7, 7);
    g_assert_cmpuint(col_of(n, 7)->val, ==, FEMU_OPAL_DS_SIZE);
    n = get(o, tsn, 0x0000000100000802ull, 4, 13);
    g_assert_cmpuint(col_of(n, 4)->val, ==, 1);
    g_assert_cmpuint(col_of(n, 13)->val, ==, 0);
    g_assert_null(col_of(n, 7));
    n = get(o, tsn, 0x0000000300000002ull, 1, 2);
    g_assert_cmpuint(uid_of(col_of(n, 1)), ==, 0x0000020400000006ull);
    g_assert(tok_str(col_of(n, 2), "Locking"));
    n = get(o, tsn, 0x0000000600000011ull, 1, 1);
    g_assert(tok_str(col_of(n, 1), "RevertSP"));
    n = get(o, tsn, 0x0000001D0000001Eull, 1, 2);
    g_assert_cmpuint(uid_of(col_of(n, 1)), ==, 0x0000000100000806ull);
    g_assert_cmpuint(col_of(n, 2)->val, ==, 3);
    /* LockingInfo, every column */
    n = get(o, tsn, U_LOCKINFO, 0, 10);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(col_of(n, 2)->val, ==, 1);
    g_assert_cmpuint(col_of(n, 3)->val, ==, 1);
    g_assert_cmpuint(col_of(n, 4)->val, ==, 8);
    g_assert_cmpuint(col_of(n, 5)->val, ==, 0);
    g_assert_cmpuint(col_of(n, 7)->val, ==, 0);
    g_assert_cmpuint(col_of(n, 8)->val, ==, 4096);
    g_assert_cmpuint(col_of(n, 9)->val, ==, 1);
    g_assert_cmpuint(col_of(n, 10)->val, ==, 0);
    eos(o, tsn);

    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    /* Authority columns 6 to 8, 11 and 12 */
    n = get(o, tsn, U_USER(0), 6, 12);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(col_of(n, 6)->val, ==, 0);
    g_assert_cmpuint(col_of(n, 7)->val, ==, 0);
    g_assert_cmpuint(col_of(n, 8)->val, ==, 0);
    g_assert_cmpuint(uid_of(col_of(n, 11)), ==, 0);
    g_assert_cmpuint(uid_of(col_of(n, 12)), ==, 0);
    /* C_PIN: UID, CharSet, TryLimit, Tries, Persistence (Table 39) */
    n = get(o, tsn, U_LCPIN_USER(0), 0, 7);
    g_assert_null(col_of(n, 1));
    g_assert_null(col_of(n, 3));
    g_assert_cmpuint(uid_of(col_of(n, 4)), ==, 0);
    g_assert_cmpuint(col_of(n, 5)->val, ==, 0);
    g_assert_cmpuint(col_of(n, 6)->val, ==, 0);
    k = col_of(n, 7);
    g_assert_nonnull(k);
    g_assert_cmpuint(k->val, ==, 0);
    /* K_AES_256 Mode: Media Encryption */
    n = get(o, tsn, U_KAES(1), 4, 4);
    g_assert_cmpuint(col_of(n, 4)->val, ==, 23);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/* the MBR reader: bounds, committed bytes, chunk edges */
static void test_s3_mbr_reader(void)
{
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    char b[8];
    int n;

    /* across a 64 KiB chunk edge */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, FEMU_OPAL_CHUNK - 2,
                               "edge", false), ==, 0);
    g_assert(femu_opal_mbr_read(o, FEMU_OPAL_CHUNK - 2, b, 4));
    g_assert(!memcmp(b, "edge", 4));
    n = bytes_get(o, tsn, U_T_MBR, FEMU_OPAL_CHUNK - 2, FEMU_OPAL_CHUNK + 1);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert(!memcmp(rt[1].p, "edge", 4));
    /* the DataStore is not past the MBR end */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_DS, 0, "secret", false), ==, 0);
    memset(b, 'x', sizeof(b));
    g_assert(!femu_opal_mbr_read(o, FEMU_OPAL_MBR_SIZE, b, 6));
    g_assert(!femu_opal_mbr_read(o, FEMU_OPAL_MBR_SIZE - 2, b, 4));
    g_assert(!femu_opal_mbr_read(o, UINT64_MAX, b, 1));
    g_assert_cmpuint(b[0], ==, 'x');
    g_assert(femu_opal_mbr_read(o, FEMU_OPAL_MBR_SIZE - 2, b, 2));
    g_assert(femu_opal_mbr_read(o, FEMU_OPAL_MBR_SIZE, b, 0));
    /* a transaction's MBR writes stay out of the shadow until ET 0 */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, 0, "old", false), ==, 0);
    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, 0, "new", true), ==, 0);
    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, 1, "EW", false), ==, 0);
    g_assert(femu_opal_mbr_read(o, 0, b, 3));
    g_assert(!memcmp(b, "old", 3));
    /* in-session Get sees the open transaction */
    bytes_get(o, tsn, U_T_MBR, 0, 2);
    g_assert(!memcmp(rt[1].p, "nEW", 3));
    et(o, tsn, 1);
    g_assert(femu_opal_mbr_read(o, 0, b, 3));
    g_assert(!memcmp(b, "old", 3));
    /* commit: kept after the session ends */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, 0, "new", true), ==, 0);
    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, 1, "EW", false), ==, 0);
    et(o, tsn, 0);
    eos(o, tsn);
    g_assert(femu_opal_mbr_read(o, 0, b, 3));
    g_assert(!memcmp(b, "nEW", 3));
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    bytes_get(o, tsn, U_T_MBR, 0, 2);
    g_assert(!memcmp(rt[1].p, "nEW", 3));
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/* the undo copies of one transaction have a limit */
static void test_s3_undo_budget(void)
{
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    char b[2];
    int i;

    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, 0, "a", true), ==, 0);
    /* the same chunk again costs nothing */
    for (i = 0; i < 300; i++) {
        g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR, i, "b", false), ==, 0);
    }
    for (i = 1; i < FEMU_OPAL_UNDO_CHUNKS; i++) {
        g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR,
                                   (uint64_t)i * FEMU_OPAL_CHUNK, "c", false),
                         ==, 0);
    }
    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR,
                               (uint64_t)i * FEMU_OPAL_CHUNK, "d", false),
                     ==, 0x3F);
    et(o, tsn, 1);
    g_assert(femu_opal_mbr_read(o, 0, b, 1));
    g_assert_cmpuint(b[0], ==, 0);
    g_assert(femu_opal_mbr_read(o, (uint64_t)5 * FEMU_OPAL_CHUNK, b, 1));
    g_assert_cmpuint(b[0], ==, 0);
    /* after the transaction the budget is free again */
    g_assert_cmpuint(bytes_set(o, tsn, U_T_MBR,
                               (uint64_t)i * FEMU_OPAL_CHUNK, "d", true),
                     ==, 0);
    et(o, tsn, 0);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/* resets relock writes too, and DoneOnReset {0, 3} follows TPER_RESET */
static void test_s3_resets(void)
{
    static const int enable[] = { 1, 2, -1 };
    static const uint64_t on[] = { 1, 1 };
    static const int lor03[] = { 0, 3, -1 };
    static const int lor0[] = { 0, -1 };
    static const int unlock[] = { 7, 8, -1 };
    static const uint64_t off[] = { 0, 0 };
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    uint8_t z[8] = { 0 };
    FemuOpalView v;

    g_assert_cmpuint(range_set(o, tsn, 1, 100, 50), ==, 0);
    g_assert_cmpuint(range_lock(o, tsn, 1, false), ==, 0);
    g_assert_cmpuint(resets_set(o, tsn, U_MBRCTL, 3, lor03), ==, 0);
    g_assert_cmpuint(lset(o, tsn, U_MBRCTL, enable, on, false), ==, 0);
    g_assert_cmpuint(l0_locking(o) & 0x30, ==, 0x30);
    eos(o, tsn);
    femu_opal_power_cycle(o);
    femu_opal_view(o, &v);
    g_assert(v.r[1].wlocked && v.r[1].rlocked);
    g_assert_cmpuint(l0_locking(o) & 0x30, ==, 0x10);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), unlock, off, false), ==, 0);
    g_assert_cmpuint(lset(o, tsn, U_MBRCTL, enable, on, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_TPERINFO, 8, NULL, 1, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 0, 1), ==, FEMU_OPAL_MEDIA);
    g_assert_cmpint(femu_opal_send(o, 2, 4, z, 8), ==, FEMU_OPAL_IF_GOOD);
    /* Done cleared: the shadow is back; Range1 keeps {0}: still open */
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 0, 1), ==, FEMU_OPAL_SHADOW);
    femu_opal_view(o, &v);
    g_assert(!v.r[1].wlocked && !v.r[1].rlocked);
    /* DoneOnReset {0}: TPER_RESET keeps Done */
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(resets_set(o, tsn, U_MBRCTL, 3, lor0), ==, 0);
    g_assert_cmpuint(lset(o, tsn, U_MBRCTL, enable, on, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(femu_opal_send(o, 2, 4, z, 8), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 0, 1), ==, FEMU_OPAL_MEDIA);
    femu_opal_cleanup(o);
    g_free(o);
}

/* edge cases of Level 0, GenKey parameters, key reuse, wide extents */
static void test_s3_edges(void)
{
    static const int done[] = { 2, -1 };
    static const uint64_t one[] = { 1 };
    static const uint64_t r1[] = { 100, 50 };
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    FemuOpalView v = { .enabled = true };
    Tb t = { .n = 0 };

    /* Done without Enable: MBR Done stays 0 in Level 0 */
    g_assert_cmpuint(lset(o, tsn, U_MBRCTL, done, one, false), ==, 0);
    g_assert_cmpuint(l0_locking(o), ==, 0x0B);
    /* GenKey takes no parameters on a K_AES row */
    tb_call(&t, U_KAES(0), M_GENKEY);
    tb_c(&t, 0xF2);
    tb_u(&t, 0);
    tb_u(&t, 65537);
    tb_c(&t, 0xF3);
    tb_end(&t);
    g_assert_cmpuint(reply_status(xfer(o, &t, tsn)), ==, 0x0C);
    g_assert_cmpint(er.n, ==, 0);
    /* a new owner erases even if the key numbers matched */
    o->sp.range[1].key = o->sp.range[0].key;
    g_assert_cmpuint(range_set(o, tsn, 1, 100, 50), ==, 0);
    erased(1, r1);
    eos(o, tsn);
    /* an extent that wraps the LBA space is denied */
    v.r[1].start = UINT64_MAX - 10;
    v.r[1].len = 10;
    v.r[1].rlocked = true;
    g_assert_cmpint(femu_opal_access(&v, FEMU_OPAL_OP_READ, UINT64_MAX - 5,
                                    10), ==, FEMU_OPAL_DENY);
    femu_opal_cleanup(o);
    g_free(o);
}

/* a Format that shrinks the LBA count keeps far ranges; other Sets work */
static void test_s3_far_ranges(void)
{
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);

    g_assert_cmpuint(range_set(o, tsn, 1, 800, 100), ==, 0);
    g_assert_cmpuint(range_set(o, tsn, 2, 900, 100), ==, 0);
    o->cfg.nlbas = 500;
    g_assert_cmpuint(range_lock(o, tsn, 1, true), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_LCPIN_USER(0), 3, "x", 0, false), ==, 0);
    /* a moved range must fit the new size and miss the far ones */
    g_assert_cmpuint(range_set(o, tsn, 1, 800, 50), ==, 0x0C);
    g_assert_cmpuint(range_set(o, tsn, 3, 450, 100), ==, 0x0C);
    g_assert_cmpuint(range_set(o, tsn, 1, 400, 100), ==, 0);
    g_assert_cmpuint(range_set(o, tsn, 3, 0, 100), ==, 0);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/* a Hardware Reset keeps locks and Tries; Block SID clears on request */
static void test_s3_hw_reset(void)
{
    static const int lor03[] = { 0, 3, -1 };
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    FemuOpal *b = g_new(FemuOpal, 1);
    uint8_t hw[2] = { 1, 0 };
    uint8_t keep[2] = { 0, 0 };

    g_assert_cmpuint(range_set(o, tsn, 1, 100, 50), ==, 0);
    g_assert_cmpuint(range_lock(o, tsn, 1, false), ==, 0);
    g_assert_cmpuint(resets_set(o, tsn, U_LOCK(1), 9, lor03), ==, 0);
    femu_opal_hw_reset(o);
    g_assert(session_gone(o, tsn));
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);
    o->tries[FEMU_OPAL_AU_LSP_ADMIN1] = 2;
    femu_opal_hw_reset(o);
    g_assert_cmpuint(o->tries[FEMU_OPAL_AU_LSP_ADMIN1], ==, 2);
    femu_opal_power_cycle(o);
    g_assert_cmpuint(o->tries[FEMU_OPAL_AU_LSP_ADMIN1], ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    femu_opal_cleanup(o);
    g_free(o);

    /* Block SID needs the MSID PIN in C_PIN_SID */
    s2_init(b);
    g_assert_cmpint(femu_opal_send(b, 2, 5, keep, 2), ==, FEMU_OPAL_IF_GOOD);
    femu_opal_hw_reset(b);
    g_assert_cmpuint(l0_block_sid(b, 4), ==, 0x02);
    femu_opal_power_cycle(b);
    g_assert_cmpuint(l0_block_sid(b, 4), ==, 0);
    g_assert_cmpint(femu_opal_send(b, 2, 5, hw, 2), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(l0_block_sid(b, 4), ==, 0x02);
    femu_opal_hw_reset(b);
    g_assert_cmpuint(l0_block_sid(b, 4), ==, 0);
    femu_opal_cleanup(b);
    g_free(b);
}

/* ---- MEK Multiparty Authorization (TCG MEK-MPA 1.00) ---- */

#define U_AC(x)         (0x0000170100000000ull + (x))
#define U_T_ACS         0x0000170100000000ull
#define U_CERT(c)       (0x0000000A00000400ull + (c))
#define U_T_CERTS       0x0000000A00000000ull
#define U_CERTDATA(c)   (0x0000180000000000ull + ((uint64_t)(c) << 32))
#define U_TABLE_ROW(t)  (0x0000000100000000ull | (t))
#define M_MPA(m)        (0x0000000600000B00ull + (m))
#define MPA_INIT        1
#define MPA_TEST        2
#define MPA_CHANGE      3
#define MPA_ENABLE      4
#define MPA_DISABLE     5

/* bytes of any length: a short atom below 16, else a medium atom */
static void tb_b(Tb *t, const void *p, uint32_t len)
{
    if (len < 16) {
        tb_s(t, p, len);
        return;
    }
    tb_c(t, 0xD0 | (len >> 8));
    tb_c(t, len & 0xFF);
    memcpy(t->b + t->n, p, len);
    t->n += len;
}

static void put_be64(uint8_t *p, uint64_t v)
{
    int i;

    for (i = 0; i < 8; i++) {
        p[i] = v >> (56 - 8 * i);
    }
}

/* the random source of the MPA tests; fails while rand_fail is set */
static bool rand_fail;

static bool ut_rand(void *opaque, uint8_t *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        b[i] = rand_fail ? 0xA5 : g_random_int();
    }
    return !rand_fail;
}

/* an active Locking SP with MPA and an Admin1 session to it */
static FemuOpal *mpa_init_dev(uint32_t *tsn)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    FemuOpalCfg c = cfg;
    uint32_t t;

    c.msid.len = 6;
    memcpy(c.msid.v, "MSID-1", 6);
    c.nlbas = NLBAS;
    c.erase = erase_cb;
    c.mpa = true;
    c.rand = ut_rand;
    rand_fail = false;
    snprintf(c.serial, sizeof(c.serial), "UT-1");
    femu_opal_init(o, &c);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &t), ==, 0);
    g_assert_cmpuint(call0(o, t, U_LOCKINGSP, M_ACTIVATE), ==, 0);
    eos(o, t);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", tsn), ==, 0);
    er.n = 0;
    return o;
}

/* read Certificate @c through its CertSize and CertData; returns the length */
static uint32_t mpa_read_cert(FemuOpal *o, uint32_t tsn, int c, uint8_t *der)
{
    uint64_t size;
    int n;

    n = get(o, tsn, U_CERT(c), 3, 4);
    g_assert_cmpint(n, >, 0);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(uid_of(&rt[4]), ==, U_CERTDATA(c));
    size = rt[8].val;
    g_assert_cmpuint(size, >, 100);
    g_assert_cmpuint(size, <=, FEMU_OPAL_MPA_CERT_MAX);
    n = bytes_get(o, tsn, U_CERTDATA(c), 0, size - 1);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(rt[1].len, ==, size);
    memcpy(der, rt[1].p, size);
    return size;
}

static const uint8_t *find(const uint8_t *h, uint32_t hl, const uint8_t *n,
                           uint32_t nl)
{
    uint32_t i;

    for (i = 0; i + nl <= hl; i++) {
        if (!memcmp(h + i, n, nl)) {
            return h + i;
        }
    }
    return NULL;
}

/* the 32-byte key of the SubjectPublicKeyInfo with OID 1.3.101.@alg */
static void spki_key(const uint8_t *der, uint32_t len, uint8_t alg,
                     uint8_t pk[32])
{
    const uint8_t pat[] = { 0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65,
                            alg, 0x03, 0x21, 0x00 };
    const uint8_t *p = find(der, len, pat, sizeof(pat));

    g_assert_nonnull(p);
    memcpy(pk, p + sizeof(pat), 32);
}

/* the header length of the DER item at @p; *len gets its content length */
static uint32_t der_hdr(const uint8_t *p, uint32_t *len)
{
    if (p[1] < 0x80) {
        *len = p[1];
        return 2;
    }
    if (p[1] == 0x81) {
        g_assert_cmpuint(p[2], >=, 0x80);
        *len = p[2];
        return 3;
    }
    g_assert_cmpuint(p[1], ==, 0x82);
    *len = (uint32_t)p[2] << 8 | p[3];
    g_assert_cmpuint(*len, >=, 0x100);
    return 4;
}

/* check the Ed25519 signature of @der with @pk; the TBS is the first item */
static bool cert_signed_by(const uint8_t *der, uint32_t len,
                           const uint8_t pk[32])
{
    uint32_t cl;
    uint32_t tl;
    uint32_t h = der_hdr(der, &cl);

    g_assert_cmpuint(der[0], ==, 0x30);
    g_assert_cmpuint(h + cl, ==, len);
    g_assert_cmpuint(der[h], ==, 0x30);
    tl = der_hdr(der + h, &tl) + tl;
    return femu_ed25519_verify(der + len - 64, der + h, tl, pk);
}

static uint8_t kem_pk[32];

static void mpa_load_kem(FemuOpal *o, uint32_t tsn)
{
    uint8_t der[FEMU_OPAL_MPA_CERT_MAX];
    uint32_t n = mpa_read_cert(o, tsn, 1, der);

    spki_key(der, n, 0x6E, kem_pk);
}

/*
 * Method @m on AC @x, with the access keys sealed by an independent host
 * context: SetupBaseS(kem_pk, info = method UID || AC UID). @ak2 is the new
 * key of ChangeAccessKey; @nonce is the TestAccessKey nonce. @bad: 1 a
 * wrong info, 2 a changed tag, 3 an all-zero enc.
 */
static int mpa_call(FemuOpal *o, uint32_t tsn, int m, int x,
                    const uint8_t *ak, const uint8_t *ak2,
                    const uint8_t *nonce, int bad)
{
    uint8_t info[16];
    uint8_t ske[32];
    uint8_t enc[32];
    uint8_t ct[2][48];
    FemuHpkeCtx c;
    Tb t = { .n = 0 };
    int i;

    put_be64(info, M_MPA(bad == 1 ? (m == MPA_TEST ? MPA_ENABLE : MPA_TEST) :
                         m));
    put_be64(info + 8, U_AC(x));
    for (i = 0; i < 32; i++) {
        ske[i] = g_random_int();
    }
    g_assert_true(femu_hpke_setup_s(&c, enc, ske, kem_pk, info, 16));
    femu_hpke_seal(&c, ct[0], NULL, 0, ak, 32);
    if (ak2) {
        femu_hpke_seal(&c, ct[1], NULL, 0, ak2, 32);
    }
    if (bad == 2) {
        ct[0][47] ^= 1;
    }
    if (bad == 3) {
        memset(enc, 0, sizeof(enc));
    }
    tb_call(&t, U_AC(x), M_MPA(m));
    if (m != MPA_DISABLE) {
        tb_b(&t, enc, 32);
        tb_b(&t, ct[0], 48);
    }
    if (ak2) {
        tb_b(&t, ct[1], 48);
    }
    if (nonce) {
        tb_b(&t, nonce, 32);
    }
    tb_end(&t);
    return xfer(o, &t, tsn);
}

static uint64_t mpa_st(FemuOpal *o, uint32_t tsn, int m, int x,
                       const uint8_t *ak)
{
    return reply_status(mpa_call(o, tsn, m, x, ak, NULL, NULL, 0));
}

/* AccessEnabled of AC @x */
static uint64_t ac_enabled(FemuOpal *o, uint32_t tsn, int x)
{
    int n = get(o, tsn, U_AC(x), 3, 3);

    g_assert_cmpuint(reply_status(n), ==, 0);
    return rt[4].val;
}

/* Set a list of AC references in column @col of @obj */
static uint64_t ac_list_set(FemuOpal *o, uint32_t tsn, uint64_t obj, int col,
                            const int *acs, bool txn)
{
    Tb t = { .n = 0 };
    int i;

    if (txn) {
        tb_c(&t, 0xFB);
        tb_u(&t, 0);
    }
    tb_call(&t, obj, M_SET);
    tb_c(&t, 0xF2);
    tb_u(&t, 1);
    tb_c(&t, 0xF0);
    tb_c(&t, 0xF2);
    tb_u(&t, col);
    tb_c(&t, 0xF0);
    for (i = 0; acs[i] > 0; i++) {
        tb_uid(&t, U_AC(acs[i]));
    }
    tb_c(&t, 0xF1);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF1);
    tb_c(&t, 0xF3);
    tb_end(&t);
    return reply_status(xfer(o, &t, tsn));
}

/* GenKey on K_AES row @r; @add: AdditionalAccessConditions, or NULL */
static uint64_t mpa_genkey(FemuOpal *o, uint32_t tsn, int r, const int *add)
{
    Tb t = { .n = 0 };
    int i;

    tb_call(&t, U_KAES(r), M_GENKEY);
    if (add) {
        tb_c(&t, 0xF2);
        tb_u(&t, 0x070000);
        tb_c(&t, 0xF0);
        for (i = 0; add[i] > 0; i++) {
            tb_uid(&t, U_AC(add[i]));
        }
        tb_c(&t, 0xF1);
        tb_c(&t, 0xF3);
    }
    tb_end(&t);
    return reply_status(xfer(o, &t, tsn));
}

/* the AC numbers of list column @col of K_AES row @r, ended by 0 */
static void kaes_list(FemuOpal *o, uint32_t tsn, int r, int col, int *out)
{
    int n = get(o, tsn, U_KAES(r), col, col);
    int i;
    int k = 0;

    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(rt[3].val, ==, col);
    g_assert_cmpuint(rt[4].val, ==, 0xF0);
    for (i = 5; rt[i].type == FEMU_OPAL_TOK_BYTES; i++) {
        out[k++] = uid_of(&rt[i]) - U_T_ACS;
    }
    out[k] = 0;
}

static const uint8_t ak_a[32] = "access key A, thirty-two bytes.";
static const uint8_t ak_b[32] = "access key B, thirty-two bytes.";
static const uint8_t ak_c[32] = "access key C, thirty-two bytes.";

static void test_mpa_off(void)
{
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    uint8_t b[512];
    uint32_t len = femu_opal_level0(o, b, sizeof(b));

    g_assert_cmpuint(len, ==, 200);
    g_assert_cmpint(get(o, tsn, U_AC(1), 0, 5), >, 0);
    g_assert_cmpuint(reply_status(get(o, tsn, U_AC(1), 0, 5)), ==, 0x01);
    g_assert_cmpuint(reply_status(get(o, tsn, U_CERT(1), 0, 6)), ==, 0x01);
    g_assert_cmpuint(call0(o, tsn, U_AC(1), M_MPA(MPA_DISABLE)), ==, 0x01);
    g_assert_cmpuint(reply_status(get(o, tsn, U_TABLE_ROW(0x1701), 0, 1)),
                     ==, 0x01);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

static void test_mpa_tables(void)
{
    static const uint8_t ku[] = { 0x03, 0x02, 0x03, 0x28 };
    static const uint8_t hpke[] = { 0x06, 0x06, 0x67, 0x81, 0x05, 0x15, 0x01,
                                    0x01, 0x04, 0x0B, 0x30, 0x09, 0x02, 0x01,
                                    0x20, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03 };
    static const uint8_t not_after[] = "99991231235959Z";
    uint8_t c1[FEMU_OPAL_MPA_CERT_MAX];
    uint8_t c2[FEMU_OPAL_MPA_CERT_MAX];
    uint8_t c1b[FEMU_OPAL_MPA_CERT_MAX];
    uint8_t id_pk[32];
    uint8_t b[512];
    uint32_t l1;
    uint32_t l2;
    uint32_t tsn;
    FemuOpal *o = mpa_init_dev(&tsn);
    uint8_t *d;
    int n;

    /* Level 0: 040Ch after 0404h, 12 bytes */
    g_assert_cmpuint(femu_opal_level0(o, b, sizeof(b)), ==, 212);
    d = b + 200;
    g_assert_cmpuint(be16(d), ==, 0x040C);
    g_assert_cmpuint(d[2], ==, 0x10);
    g_assert_cmpuint(d[3], ==, 8);
    g_assert_cmpuint(be16(d + 4), ==, FEMU_OPAL_MPA_ACS);
    g_assert_cmpuint(be16(d + 6), ==, FEMU_OPAL_MPA_PER_KEY);
    g_assert_cmpuint(d[8], ==, 48);
    g_assert_cmpuint(d[9], ==, 0);
    g_assert_cmpuint(be32(b), ==, 208);

    /* the rows */
    g_assert_cmpint(next_rows(o, tsn, U_T_ACS), ==, FEMU_OPAL_MPA_ACS);
    g_assert_cmpuint(uid_of(&rt[2 + FEMU_OPAL_MPA_ACS - 1]), ==,
                     U_AC(FEMU_OPAL_MPA_ACS));
    g_assert_cmpint(next_rows(o, tsn, U_T_CERTS), ==, 2);
    g_assert_cmpint(next_rows(o, tsn, U_T_ACE), ==, FEMU_OPAL_ACE_MAX);
    g_assert_cmpuint(uid_of(&rt[2 + FEMU_OPAL_ACE_MAX - 1]), ==,
                     0x0000000800064700ull + FEMU_OPAL_MPA_ACS);
    n = get(o, tsn, U_AC(2), 0, 5);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpmem(rt[8].p, rt[8].len, "AccessCondition2", 16);
    g_assert_cmpuint(rt[16].val, ==, 0);            /* AccessEnabled */
    g_assert_cmpuint(rt[20].val, ==, 0xF0);         /* {0} */
    g_assert_cmpuint(rt[21].val, ==, 0);
    g_assert_cmpuint(uid_of(&rt[26]), ==, U_CERT(1));
    n = get(o, tsn, U_CERT(1), 5, 6);
    g_assert_cmpuint(rt[4].val, ==, 1);             /* EphemeralKeyPair */
    g_assert_cmpuint(uid_of(&rt[8]), ==, U_CERT(2));
    n = get(o, tsn, U_CERT(2), 5, 6);
    g_assert_cmpuint(rt[4].val, ==, 0);
    g_assert_cmpuint(uid_of(&rt[8]), ==, 0);
    /* the ACEs of the methods (MPA Table 12) */
    n = getacl(o, tsn, U_AC(3), M_MPA(MPA_ENABLE));
    g_assert_cmpuint(uid_of(&rt[2]), ==, 0x0000000800064603ull);
    n = getacl(o, tsn, U_KAES(2), M_SET);
    g_assert_cmpuint(uid_of(&rt[2]), ==, 0x0000000800064102ull);
    n = getacl(o, tsn, U_KAES(0), M_GET);
    g_assert_cmpuint(uid_of(&rt[3]), ==, 0x0000000800064001ull);

    /* Certificate1 is signed by Certificate2, which signs itself */
    l1 = mpa_read_cert(o, tsn, 1, c1);
    l2 = mpa_read_cert(o, tsn, 2, c2);
    spki_key(c2, l2, 0x70, id_pk);
    g_assert_true(cert_signed_by(c2, l2, id_pk));
    g_assert_true(cert_signed_by(c1, l1, id_pk));
    c1[20] ^= 1;
    g_assert_false(cert_signed_by(c1, l1, id_pk));
    c1[20] ^= 1;
    g_assert_nonnull(find(c1, l1, ku, sizeof(ku)));
    g_assert_nonnull(find(c1, l1, hpke, sizeof(hpke)));
    g_assert_nonnull(find(c1, l1, not_after, 15));
    g_assert_null(find(c2, l2, hpke, sizeof(hpke)));

    /* GenKey on Certificate1 makes a new key and serial; not on 2 */
    g_assert_cmpuint(call0(o, tsn, U_CERT(1), M_GENKEY), ==, 0);
    g_assert_cmpuint(mpa_read_cert(o, tsn, 1, c1b), ==, l1);
    g_assert_cmpint(memcmp(c1, c1b, l1), !=, 0);
    g_assert_true(cert_signed_by(c1b, l1, id_pk));
    g_assert_cmpuint(call0(o, tsn, U_CERT(2), M_GENKEY), ==, 0x0C);
    eos(o, tsn);
    /* each Activate, even on an active SP, makes a new KEM key */
    memcpy(c1, c1b, l1);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_ACTIVATE), ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(mpa_read_cert(o, tsn, 1, c1b), ==, l1);
    g_assert_cmpint(memcmp(c1, c1b, l1), !=, 0);
    eos(o, tsn);
    /* Anybody reads but may not GenKey */
    g_assert_cmpuint(start(o, U_LOCKINGSP, 0, NULL, &tsn), ==, 0);
    g_assert_cmpuint(mpa_read_cert(o, tsn, 1, c1), ==, l1);
    g_assert_cmpuint(call0(o, tsn, U_CERT(1), M_GENKEY), ==, 0x01);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

static void test_mpa_methods(void)
{
    uint8_t seal[FEMU_OPAL_MPA_SEAL];
    uint8_t nonce[32];
    uint8_t want[48];
    uint8_t uid[8];
    gsize dl = sizeof(want);
    GChecksum *h;
    uint32_t tsn;
    FemuOpal *o = mpa_init_dev(&tsn);
    int n;

    mpa_load_kem(o, tsn);
    /* an AC that was never initialized */
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 2, ak_a), ==, 0x0C);
    n = mpa_call(o, tsn, MPA_TEST, 2, ak_a, NULL, ak_b, 0);
    g_assert_cmpuint(reply_status(n), ==, 0x3F);
    n = mpa_call(o, tsn, MPA_CHANGE, 2, ak_a, ak_b, NULL, 0);
    g_assert_cmpuint(reply_status(n), ==, 0x3F);

    g_assert_cmpuint(mpa_st(o, tsn, MPA_INIT, 1, ak_a), ==, 0);
    g_assert_cmpuint(ac_enabled(o, tsn, 1), ==, 0);
    /* bad payloads: wrong info, changed tag, all-zero enc */
    g_assert_cmpuint(reply_status(mpa_call(o, tsn, MPA_ENABLE, 1, ak_a, NULL,
                                           NULL, 1)), ==, 0x0C);
    g_assert_cmpuint(reply_status(mpa_call(o, tsn, MPA_ENABLE, 1, ak_a, NULL,
                                           NULL, 2)), ==, 0x0C);
    g_assert_cmpuint(reply_status(mpa_call(o, tsn, MPA_ENABLE, 1, ak_a, NULL,
                                           NULL, 3)), ==, 0x0C);
    /* a payload for AC1 does not open on AC2 either */
    g_assert_cmpuint(ac_enabled(o, tsn, 1), ==, 0);

    /* TestAccessKey: SHA2-384(AC UID || ak || nonce) */
    memset(nonce, 0x5A, sizeof(nonce));
    n = mpa_call(o, tsn, MPA_TEST, 1, ak_a, NULL, nonce, 0);
    g_assert_cmpuint(reply_status(n), ==, 0);
    put_be64(uid, U_AC(1));
    h = g_checksum_new(G_CHECKSUM_SHA384);
    g_checksum_update(h, uid, 8);
    g_checksum_update(h, ak_a, 32);
    g_checksum_update(h, nonce, 32);
    g_checksum_get_digest(h, want, &dl);
    g_checksum_free(h);
    g_assert_cmpuint(rt[0].val, ==, 0xF0);
    g_assert_cmpmem(rt[1].p, rt[1].len, want, 48);
    n = mpa_call(o, tsn, MPA_TEST, 1, ak_b, NULL, nonce, 0);
    g_assert_cmpuint(reply_status(n), ==, 0x3F);

    /* EnableAccess: a wrong key fails, the right one enables */
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_b), ==, 0x3F);
    g_assert_cmpuint(ac_enabled(o, tsn, 1), ==, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0);
    g_assert_cmpuint(ac_enabled(o, tsn, 1), ==, 1);
    /* Initialize needs AccessEnabled False */
    g_assert_cmpuint(mpa_st(o, tsn, MPA_INIT, 1, ak_c), ==, 0x3F);

    /* ChangeAccessKey A to B, on one context; a wrong current key fails */
    n = mpa_call(o, tsn, MPA_CHANGE, 1, ak_c, ak_b, NULL, 0);
    g_assert_cmpuint(reply_status(n), ==, 0x3F);
    n = mpa_call(o, tsn, MPA_CHANGE, 1, ak_a, ak_b, NULL, 0);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(ac_enabled(o, tsn, 1), ==, 1);
    g_assert_cmpuint(call0(o, tsn, U_AC(1), M_MPA(MPA_DISABLE)), ==, 0);
    g_assert_cmpuint(ac_enabled(o, tsn, 1), ==, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0x3F);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_b), ==, 0);
    /* a second Initialize with the same key seals with a new nonce */
    g_assert_cmpuint(call0(o, tsn, U_AC(1), M_MPA(MPA_DISABLE)), ==, 0);
    memcpy(seal, o->sp.ac[0].seal, sizeof(seal));
    g_assert_cmpuint(mpa_st(o, tsn, MPA_INIT, 1, ak_b), ==, 0);
    g_assert_cmpint(memcmp(seal, o->sp.ac[0].seal, 12), !=, 0);
    g_assert_cmpint(memcmp(seal + 12, o->sp.ac[0].seal + 12, 48), !=, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_b), ==, 0);
    /* parameter counts */
    g_assert_cmpuint(call0(o, tsn, U_AC(1), M_MPA(MPA_ENABLE)), ==, 0x0C);
    eos(o, tsn);
    /* Anybody has no method ACE; a read session runs only TestAccessKey */
    g_assert_cmpuint(start(o, U_LOCKINGSP, 0, NULL, &tsn), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_AC(1), M_MPA(MPA_DISABLE)), ==, 0x01);
    eos(o, tsn);
    start_write = 0;
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    start_write = 1;
    g_assert_cmpuint(call0(o, tsn, U_AC(1), M_MPA(MPA_DISABLE)), ==, 0x01);
    n = mpa_call(o, tsn, MPA_TEST, 1, ak_b, NULL, nonce, 0);
    g_assert_cmpuint(reply_status(n), ==, 0);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/* two enabled ACs bound to Range1 at 100 + 50 */
static FemuOpal *mpa_bound_dev(uint32_t *tsn)
{
    static const int both[] = { 1, 2, 0 };
    FemuOpal *o = mpa_init_dev(tsn);

    mpa_load_kem(o, *tsn);
    g_assert_cmpuint(range_set(o, *tsn, 1, 100, 50), ==, 0);
    g_assert_cmpuint(range_lock(o, *tsn, 1, false), ==, 0);
    g_assert_cmpuint(mpa_st(o, *tsn, MPA_INIT, 1, ak_a), ==, 0);
    g_assert_cmpuint(mpa_st(o, *tsn, MPA_INIT, 2, ak_b), ==, 0);
    g_assert_cmpuint(ac_list_set(o, *tsn, U_KAES(1), 6, both, false), ==, 0);
    er.n = 0;
    return o;
}

static void test_mpa_bind(void)
{
    static const uint64_t r1[] = { 100, 50 };
    static const int three[] = { 1, 2, 3, 0 };
    static const int ac3[] = { 3, 0 };
    static const int ac2l[] = { 2, 0 };
    static const int cols_rle[] = { 5, -1 };
    static const int cols_unlock[] = { 7, 8, -1 };
    static const uint64_t zero[] = { 0, 0 };
    uint32_t tsn;
    FemuOpal *o = mpa_bound_dev(&tsn);
    int l[4];

    /* the lists */
    kaes_list(o, tsn, 1, 6, l);
    g_assert_cmpint(l[0], ==, 1);
    g_assert_cmpint(l[1], ==, 2);
    g_assert_cmpint(l[2], ==, 0);
    kaes_list(o, tsn, 1, 5, l);
    g_assert_cmpint(l[0], ==, 0);
    g_assert_cmpuint(ac_list_set(o, tsn, U_KAES(1), 6, three, false), ==,
                     0x0C);
    g_assert_cmpuint(ac_list_set(o, tsn, U_KAES(1), 5, ac3, false), ==, 0x01);
    /* Initialize refuses an AC in a list */
    g_assert_cmpuint(mpa_st(o, tsn, MPA_INIT, 1, ak_a), ==, 0x0C);
    /* the union is too long; a known AC alone is a good list */
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, ac3), ==, 0x0C);
    g_assert_cmpint(er.n, ==, 0);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, three), ==, 0x0C);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, three + 1), ==, 0x0C);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, ac2l), ==, 0);
    erased(1, r1);
    kaes_list(o, tsn, 1, 5, l);
    g_assert_cmpint(l[0], ==, 1);
    g_assert_cmpint(l[1], ==, 2);
    g_assert_cmpint(l[2], ==, 0);

    /* GenKey with both ACs disabled: the old MEK goes, no new MEK */
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, NULL), ==, 0);
    erased(1, r1);
    kaes_list(o, tsn, 1, 5, l);
    g_assert_cmpint(l[0], ==, 1);
    g_assert_cmpint(l[1], ==, 2);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 99, 1), ==, FEMU_OPAL_MEDIA);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_WRITE, 100, 1), ==, FEMU_OPAL_DENY);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 2, ak_b), ==, 0);
    /* the MEK exists now, and the range was never locked */
    g_assert_cmpint(check(o, FEMU_OPAL_OP_WRITE, 100, 1), ==, FEMU_OPAL_MEDIA);
    g_assert_cmpint(er.n, ==, 0);

    /* a bound range keeps its LockEnabled columns */
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), cols_rle, zero, false), ==, 0x3F);
    /* DisableAccess locks the range, and EnableAccess does not unlock it */
    g_assert_cmpuint(call0(o, tsn, U_AC(2), M_MPA(MPA_DISABLE)), ==, 0);
    get(o, tsn, U_LOCK(1), 7, 8);
    g_assert_cmpuint(rt[4].val, ==, 1);
    g_assert_cmpuint(rt[8].val, ==, 1);
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), cols_unlock, zero, false), ==,
                     0x01);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 2, ak_b), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), cols_unlock, zero, false), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);

    /* GenKey with an AdditionalAccessConditions list, deduplicated */
    g_assert_cmpuint(ac_list_set(o, tsn, U_KAES(1), 6, ac3, false), ==, 0);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, three + 2), ==, 0);
    erased(1, r1);
    kaes_list(o, tsn, 1, 5, l);
    g_assert_cmpint(l[0], ==, 3);
    g_assert_cmpint(l[1], ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    /* an empty list unbinds, and the MEK is there at once */
    g_assert_cmpuint(ac_list_set(o, tsn, U_KAES(1), 6, three + 3, false), ==,
                     0);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, NULL), ==, 0);
    erased(1, r1);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);
    /* a bound GenKey needs both LockEnabled columns */
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), cols_rle, zero, false), ==, 0);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, ac3), ==, 0x3F);
    g_assert_cmpint(er.n, ==, 0);
    /* not on a certificate */
    g_assert_cmpuint(mpa_genkey(o, tsn, 0, NULL), ==, 0);
    er.n = 0;
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/*
 * The rules run on the working image of a transaction (design v2.1 11.1):
 * a rebind to AC2, then DisableAccess AC2, must leave Range1 locked.
 */
static void test_mpa_txn(void)
{
    static const int ac1[] = { 1, 0 };
    static const int ac2[] = { 2, 0 };
    static const int cols_unlock[] = { 7, 8, -1 };
    static const uint64_t zero[] = { 0, 0 };
    uint32_t tsn;
    FemuOpal *o = mpa_bound_dev(&tsn);
    Tb t = { .n = 0 };

    g_assert_cmpuint(ac_list_set(o, tsn, U_KAES(1), 6, ac1, false), ==, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 2, ak_b), ==, 0);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, NULL), ==, 0);
    er.n = 0;
    g_assert_cmpuint(ac_list_set(o, tsn, U_KAES(1), 6, ac2, true), ==, 0);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, NULL), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_AC(2), M_MPA(MPA_DISABLE)), ==, 0);
    /* the I/O view still reads the committed image */
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);
    et(o, tsn, 0);
    g_assert_cmpint(er.n, ==, 1);
    er.n = 0;
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 2, ak_b), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), cols_unlock, zero, false), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);

    /* an aborted Initialize and Enable of AC3 leaves AC3 as it was */
    tb_c(&t, 0xFB);
    tb_u(&t, 0);
    g_assert_cmpint(xfer(o, &t, tsn), ==, 2);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_INIT, 3, ak_c), ==, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 3, ak_c), ==, 0);
    g_assert_cmpuint(ac_enabled(o, tsn, 3), ==, 1);
    et(o, tsn, 1);
    g_assert_cmpuint(ac_enabled(o, tsn, 3), ==, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 3, ak_c), ==, 0x0C);
    g_assert_cmpint(er.n, ==, 0);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/* a deferred MEK and a DisableAccess of an AC that is already disabled */
static void test_mpa_deferred(void)
{
    static const int ac1[] = { 1, 0 };
    static const int cols_unlock[] = { 7, 8, -1 };
    static const uint64_t zero[] = { 0, 0 };
    uint32_t tsn;
    FemuOpal *o = mpa_bound_dev(&tsn);

    g_assert_cmpuint(ac_list_set(o, tsn, U_KAES(1), 6, ac1, false), ==, 0);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, NULL), ==, 0);
    er.n = 0;
    g_assert_cmpuint(call0(o, tsn, U_AC(1), M_MPA(MPA_DISABLE)), ==, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), cols_unlock, zero, false), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);
    /* the unlock and the enable made no new erase */
    g_assert_cmpint(er.n, ==, 0);
    /* a bound GenKey on a locked range erases; the MEK waits for unlock */
    g_assert_cmpuint(range_lock(o, tsn, 1, true), ==, 0);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, NULL), ==, 0);
    g_assert_cmpint(er.n, ==, 1);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    g_assert_cmpuint(lset(o, tsn, U_LOCK(1), cols_unlock, zero, false), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

static void tper_reset_on(FemuOpal *o)
{
    uint32_t t;

    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &t), ==, 0);
    g_assert_cmpuint(set(o, t, U_TPERINFO, 8, NULL, 1, false), ==, 0);
    eos(o, t);
}

static void test_mpa_resets(void)
{
    static const int ac1[] = { 1, 0 };
    static const int prog[] = { 0, 3, -1 };
    static const int power[] = { 0, -1 };
    uint8_t z[8] = { 0 };
    uint8_t pk0[32];
    uint32_t tsn;
    FemuOpal *o = mpa_bound_dev(&tsn);
    Tb t = { .n = 0 };

    g_assert_cmpuint(ac_list_set(o, tsn, U_KAES(1), 6, ac1, false), ==, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, NULL), ==, 0);
    g_assert_cmpuint(resets_set(o, tsn, U_AC(1), 4, prog), ==, 0);
    /* LockOnReset of Range1 is {0}, so only the AC rule locks it at type 3 */
    eos(o, tsn);
    tper_reset_on(o);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    /* a transaction drops type 3, then TPER_RESET aborts it first */
    tb_c(&t, 0xFB);
    tb_u(&t, 0);
    g_assert_cmpint(xfer(o, &t, tsn), ==, 2);
    g_assert_cmpuint(resets_set(o, tsn, U_AC(1), 4, power), ==, 0);
    g_assert_cmpint(femu_opal_send(o, 2, 4, z, 8), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_DENY);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(ac_enabled(o, tsn, 1), ==, 0);
    get(o, tsn, U_LOCK(1), 7, 8);
    g_assert_cmpuint(rt[4].val, ==, 1);
    /* the KEM key stays across TPER_RESET */
    memcpy(pk0, kem_pk, 32);
    mpa_load_kem(o, tsn);
    g_assert_cmpmem(pk0, 32, kem_pk, 32);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0);
    /* with {0} only, TPER_RESET leaves the AC enabled */
    g_assert_cmpuint(resets_set(o, tsn, U_AC(1), 4, power), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(femu_opal_send(o, 2, 4, z, 8), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(ac_enabled(o, tsn, 1), ==, 1);
    eos(o, tsn);

    /* a power cycle disables every AC and makes a new KEM key */
    femu_opal_power_cycle(o);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(ac_enabled(o, tsn, 1), ==, 0);
    g_assert_cmpuint(ac_enabled(o, tsn, 2), ==, 0);
    /* the old KEM key no longer opens a payload */
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0x0C);
    mpa_load_kem(o, tsn);
    g_assert_cmpint(memcmp(pk0, kem_pk, 32), !=, 0);
    /* the seal stays: the same access key enables the AC again */
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/*
 * Lock columns with LockEnabled False do not count (design v2.1 11.2): a
 * power cycle sets them on Range2, and an unbound GenKey still makes a MEK.
 */
static void test_mpa_lock_columns(void)
{
    uint32_t tsn;
    FemuOpal *o = mpa_init_dev(&tsn);

    g_assert_cmpuint(range_set(o, tsn, 2, 300, 10), ==, 0);
    eos(o, tsn);
    femu_opal_power_cycle(o);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    get(o, tsn, U_LOCK(2), 7, 7);
    g_assert_cmpuint(rt[4].val, ==, 1);
    g_assert_cmpuint(mpa_genkey(o, tsn, 2, NULL), ==, 0);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_WRITE, 300, 1), ==,
                    FEMU_OPAL_MEDIA);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

static void test_mpa_revert(void)
{
    static const int ac1[] = { 1, 0 };
    uint32_t tsn;
    FemuOpal *o = mpa_init_dev(&tsn);
    int l[4];

    mpa_load_kem(o, tsn);
    g_assert_cmpuint(range_lock(o, tsn, 0, false), ==, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_INIT, 1, ak_a), ==, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0);
    g_assert_cmpuint(ac_list_set(o, tsn, U_KAES(0), 6, ac1, false), ==, 0);
    g_assert_cmpuint(mpa_genkey(o, tsn, 0, NULL), ==, 0);
    /* a bound Global key cannot stay */
    g_assert_cmpuint(revertsp(o, tsn, 1), ==, 0x0C);
    g_assert_cmpuint(revertsp(o, tsn, 0), ==, 0);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_ACTIVATE), ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    kaes_list(o, tsn, 0, 5, l);
    g_assert_cmpint(l[0], ==, 0);
    kaes_list(o, tsn, 0, 6, l);
    g_assert_cmpint(l[0], ==, 0);
    g_assert_cmpuint(ac_enabled(o, tsn, 1), ==, 0);
    mpa_load_kem(o, tsn);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0x0C);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/* Format and crypto Sanitize rekey: the lists and the AC state stay */
static void test_mpa_rekey(void)
{
    static const int ac1[] = { 1, 0 };
    static const int ac2[] = { 2, 0 };
    uint32_t tsn;
    FemuOpal *o = mpa_bound_dev(&tsn);
    int l[4];

    g_assert_cmpuint(ac_list_set(o, tsn, U_KAES(1), 6, ac1, false), ==, 0);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0);
    g_assert_cmpuint(mpa_genkey(o, tsn, 1, NULL), ==, 0);
    g_assert_cmpuint(ac_list_set(o, tsn, U_KAES(1), 6, ac2, false), ==, 0);
    femu_opal_rekey(o);
    kaes_list(o, tsn, 1, 5, l);
    g_assert_cmpint(l[0], ==, 1);
    kaes_list(o, tsn, 1, 6, l);
    g_assert_cmpint(l[0], ==, 2);
    g_assert_cmpuint(ac_enabled(o, tsn, 1), ==, 1);
    g_assert_cmpint(check(o, FEMU_OPAL_OP_READ, 100, 1), ==, FEMU_OPAL_MEDIA);
    eos(o, tsn);
    femu_opal_cleanup(o);
    g_free(o);
}

/*
 * A failed random source: GenKey on Certificate1 and Activate give FAIL and
 * keep the old KEM key; after a power cycle CertificateData1 gives FAIL
 * until a GenKey succeeds (design 11.5).
 */
static void test_mpa_rand_fail(void)
{
    uint8_t c1[FEMU_OPAL_MPA_CERT_MAX];
    uint8_t c1b[FEMU_OPAL_MPA_CERT_MAX];
    uint32_t tsn;
    uint32_t l1;
    FemuOpal *o = mpa_init_dev(&tsn);

    l1 = mpa_read_cert(o, tsn, 1, c1);
    rand_fail = true;
    g_assert_cmpuint(call0(o, tsn, U_CERT(1), M_GENKEY), ==, 0x3F);
    g_assert_cmpuint(mpa_read_cert(o, tsn, 1, c1b), ==, l1);
    g_assert_cmpmem(c1, l1, c1b, l1);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_LOCKINGSP, M_ACTIVATE), ==, 0x3F);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(mpa_read_cert(o, tsn, 1, c1b), ==, l1);
    g_assert_cmpmem(c1, l1, c1b, l1);
    eos(o, tsn);

    /* the power cycle destroys the KEM key before it fails */
    femu_opal_power_cycle(o);
    rand_fail = false;
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(reply_status(bytes_get(o, tsn, U_CERTDATA(1), 0, 9)),
                     ==, 0x3F);
    g_assert_cmpuint(mpa_st(o, tsn, MPA_ENABLE, 1, ak_a), ==, 0x3F);
    g_assert_cmpuint(call0(o, tsn, U_CERT(1), M_GENKEY), ==, 0);
    g_assert_cmpuint(mpa_read_cert(o, tsn, 1, c1b), >, 100);
    g_assert_cmpint(memcmp(c1, c1b, 32), !=, 0);

    femu_opal_free(o);
}

/* openssl with @args (ended by NULL); returns its exit status */
static int ossl_run(const char *ossl, const char *const *args, char **out)
{
    g_autoptr(GPtrArray) argv = g_ptr_array_new();
    g_autoptr(GError) err = NULL;
    GSpawnFlags flags = G_SPAWN_STDERR_TO_DEV_NULL;
    int status = -1;

    g_ptr_array_add(argv, (char *)ossl);
    for (; *args; args++) {
        g_ptr_array_add(argv, (char *)*args);
    }
    g_ptr_array_add(argv, NULL);
    /* Keep unrequested child output out of the test's TAP stream. */
    if (!out) {
        flags |= G_SPAWN_STDOUT_TO_DEV_NULL;
    }
    g_assert_true(g_spawn_sync(NULL, (char **)argv->pdata, NULL, flags,
                               NULL, NULL, out, NULL, &status, &err));
    g_assert_no_error(err);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

/* write @der to @dir/@name.der and convert it to @dir/@name.pem */
static char *ossl_pem(const char *ossl, const char *dir, const char *name,
                      const uint8_t *der, uint32_t len)
{
    g_autofree char *d = g_strdup_printf("%s/%s.der", dir, name);
    char *pem = g_strdup_printf("%s/%s.pem", dir, name);
    const char *args[] = { "x509", "-inform", "DER", "-in", d, "-out", pem,
                           NULL };

    g_assert_true(g_file_set_contents(d, (const char *)der, len, NULL));
    g_assert_cmpint(ossl_run(ossl, args, NULL), ==, 0);
    g_assert_cmpint(g_remove(d), ==, 0);
    return pem;
}

/*
 * An independent verifier checks both certificates (design 11.4):
 * openssl parses them, Certificate2 verifies itself and Certificate1, and
 * a changed signature byte fails. Skipped when no openssl is on the PATH.
 */
static void test_mpa_openssl(void)
{
    g_autofree char *ossl = g_find_program_in_path("openssl");
    g_autofree char *dir = NULL;
    g_autofree char *p1 = NULL;
    g_autofree char *p2 = NULL;
    g_autofree char *pbad = NULL;
    g_autofree char *text = NULL;
    uint8_t c1[FEMU_OPAL_MPA_CERT_MAX];
    uint8_t c2[FEMU_OPAL_MPA_CERT_MAX];
    uint32_t l1;
    uint32_t l2;
    uint32_t tsn;
    FemuOpal *o;

    if (!ossl) {
        g_test_skip("no openssl");
        return;
    }
    o = mpa_init_dev(&tsn);
    l1 = mpa_read_cert(o, tsn, 1, c1);
    l2 = mpa_read_cert(o, tsn, 2, c2);
    eos(o, tsn);
    femu_opal_free(o);
    dir = g_dir_make_tmp("femu-mpa-XXXXXX", NULL);
    g_assert_nonnull(dir);
    p1 = ossl_pem(ossl, dir, "c1", c1, l1);
    p2 = ossl_pem(ossl, dir, "c2", c2, l2);
    {
        const char *show[] = { "x509", "-noout", "-text", "-in", p1, NULL };
        const char *self[] = { "verify", "-CAfile", p2, p2, NULL };
        const char *kem[] = { "verify", "-CAfile", p2, p1, NULL };

        g_assert_cmpint(ossl_run(ossl, show, &text), ==, 0);
        g_assert_nonnull(strstr(text, "ED25519"));
        g_assert_cmpint(ossl_run(ossl, self, NULL), ==, 0);
        g_assert_cmpint(ossl_run(ossl, kem, NULL), ==, 0);
    }
    c1[l1 - 1] ^= 1;
    pbad = ossl_pem(ossl, dir, "bad", c1, l1);
    {
        const char *bad[] = { "verify", "-CAfile", p2, pbad, NULL };

        g_assert_cmpint(ossl_run(ossl, bad, NULL), !=, 0);
    }
    g_assert_cmpint(g_remove(p1), ==, 0);
    g_assert_cmpint(g_remove(p2), ==, 0);
    g_assert_cmpint(g_remove(pbad), ==, 0);
    g_assert_cmpint(g_rmdir(dir), ==, 0);
}

/*
 * ST GenKey, then ET 0 with a stray token after it: the packet is
 * malformed, so the session ends with no reply and nothing commits. The
 * same holds for a method outside a transaction (Core 3.2.2.3.3.4).
 */
static void test_s3_bad_tail(void)
{
    uint32_t tsn;
    FemuOpal *o = s3_init(&tsn);
    uint64_t k1 = femu_opal_key(o, 1);
    Tb t = { .n = 0 };

    er.n = 0;
    tb_c(&t, 0xFB);
    tb_u(&t, 0);
    tb_call(&t, U_KAES(1), M_GENKEY);
    tb_end(&t);
    g_assert_cmpuint(reply_status(xfer(o, &t, tsn)), ==, 0);
    t.n = 0;
    tb_c(&t, 0xFC);
    tb_u(&t, 0);
    tb_u(&t, 5);
    g_assert_cmpint(xfer(o, &t, tsn), ==, -1);
    g_assert_cmpuint(femu_opal_key(o, 1), ==, k1);
    g_assert_cmpint(er.n, ==, 0);
    /* a GenKey with a stray token after its status list */
    g_assert_cmpuint(start(o, U_LOCKINGSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    t.n = 0;
    tb_call(&t, U_KAES(1), M_GENKEY);
    tb_end(&t);
    tb_u(&t, 5);
    g_assert_cmpint(xfer(o, &t, tsn), ==, -1);
    g_assert_cmpuint(femu_opal_key(o, 1), ==, k1);
    g_assert_cmpint(er.n, ==, 0);
    femu_opal_free(o);
}

/* Key Per I/O profile (KPIO SSC 1.00) */
#define U_KPIOSP    0x0000020500000003ull
#define U_DRM       0x0000110100000001ull

/* the rows the engine asked the device to remove, in order */
static int kp_removed[8];
static int kp_nremoved;

static void kpio_remove_cb(void *opaque, int row)
{
    g_assert_cmpint(kp_nremoved, <, ARRAY_SIZE(kp_removed));
    kp_removed[kp_nremoved++] = row;
}

static void kpio_init(FemuOpal *o, uint8_t rows, uint16_t tags)
{
    FemuOpalCfg c = cfg;

    kp_nremoved = 0;
    c.kpio_remove = kpio_remove_cb;

    c.msid.len = 6;
    memcpy(c.msid.v, "MSID-1", 6);
    c.psid.len = 6;
    memcpy(c.psid.v, "PSID-1", 6);
    c.kpio = true;
    c.kpio_rows = rows;
    c.kpio_tags = tags;
    femu_opal_init(o, &c);
}

/* the descriptor with @code in Level 0 response @b, or NULL */
static const uint8_t *l0_find(const uint8_t *b, uint16_t code)
{
    uint32_t end = be32(b) + 4;
    uint32_t off = 48;

    while (off + 4 <= end) {
        if (be16(b + off) == code) {
            return b + off;
        }
        off += 4 + b[off + 3];
    }
    return NULL;
}

/*
 * KPIO 3.1.2: Namespace Level 0 on ComID 0002h. NSID FFFFFFFFh gets the
 * header alone; NSID 0 and a namespace that is not allocated are invalid.
 * Descriptor 040Ah follows the Managed and NumberOfKeyTags columns.
 */
static void test_kpio_ns_level0(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t b[FEMU_OPAL_BUF];
    uint8_t s[8];

    kpio_init(o, 2, 16);
    memset(b, 0, 128);
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 0xffffffffu, b, 128), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(be32(b), ==, 0x2c);
    g_assert_cmpuint(be32(b + 4), ==, 1);
    for (int i = 8; i < 128; i++) {
        g_assert_cmpuint(b[i], ==, 0);
    }
    for (uint32_t nsid = 0; nsid <= 3; nsid += 3) {
        g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, nsid, b, 128), ==,
                        FEMU_OPAL_IF_INVALID);
    }

    for (uint32_t nsid = 1; nsid <= 2; nsid++) {
        memset(b, 0, 128);
        g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, nsid, b, 128), ==,
                        FEMU_OPAL_IF_GOOD);
        g_assert_cmpuint(be32(b), ==, 0x4c);
        g_assert_cmpuint(be32(b + 4), ==, 1);
        g_assert_cmpuint(be16(b + 48), ==, 0x040a);
        g_assert_cmpuint(b[50], ==, 0x10);
        g_assert_cmpuint(b[51], ==, 0x1c);
        g_assert_cmpuint(b[52], ==, 0);
        g_assert_cmpuint(be16(b + 53), ==, o->sp.kpio.kta[nsid - 1].ntags);
        for (int i = 55; i < 128; i++) {
            g_assert_cmpuint(b[i], ==, 0);
        }
    }

    o->sp.kpio.kta[1].managed = true;
    o->sp.kpio.kta[1].ntags = 7;
    memset(b, 0, 128);
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 2, b, 128), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(b[52], ==, 0x01);
    g_assert_cmpuint(be16(b + 53), ==, 7);
    memset(b, 0, 128);
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 1, b, 128), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(b[52], ==, 0);

    /* a short Receive gets the first bytes and the full Length */
    memset(b, 0xa5, sizeof(b));
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 2, b, 52), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(be32(b), ==, 0x4c);
    g_assert_cmpuint(be16(b + 48), ==, 0x040a);
    g_assert_cmpuint(b[52], ==, 0xa5);
    memset(b, 0xa5, sizeof(b));
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 2, b, 4), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(be32(b), ==, 0x4c);
    g_assert_cmpuint(b[4], ==, 0xa5);
    memset(b, 0xa5, sizeof(b));
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 0xffffffffu, b, 128), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(b[48], ==, 0xa5);
    /* a zero-length Receive checks the NSID and copies nothing */
    memset(b, 0xa5, sizeof(b));
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 1, b, 0), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 3, b, 0), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpuint(b[0], ==, 0xa5);

    /* a send to 0002h is taken and dropped */
    memset(s, 0x5a, sizeof(s));
    g_assert_cmpint(femu_opal_send_check(o, 1, 2, sizeof(s)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_free(o);

    /* the Opal profile has no Namespace Level 0 */
    o = g_new(FemuOpal, 1);
    femu_opal_init(o, &cfg);
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 1, b, 128), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 0xffffffffu, b, 128), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_send_check(o, 1, 2, sizeof(s)), ==,
                    FEMU_OPAL_IF_INVALID);
    g_free(o);
}

/* Block SID (ComID 0005h) under the kpio profile, as in test_s2_block_sid */
static void test_kpio_block_sid(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t b[FEMU_OPAL_BUF] = { 0 };
    uint8_t hw[2] = { 1, 0 };
    const uint8_t *k;
    uint32_t tsn;

    kpio_init(o, 1, 16);
    femu_opal_level0(o, b, sizeof(b));
    k = l0_find(b, 0x0402);
    g_assert_nonnull(k);
    g_assert_cmpuint(k[4], ==, 0);
    g_assert_cmpint(femu_opal_send(o, 2, 5, hw, 2), ==, FEMU_OPAL_IF_GOOD);
    memset(b, 0, sizeof(b));
    femu_opal_level0(o, b, sizeof(b));
    k = l0_find(b, 0x0402);
    g_assert_cmpuint(k[4], ==, 0x02);
    g_assert_cmpuint(k[5], ==, 0x01);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0x01);

    femu_opal_power_cycle(o);
    memset(b, 0, sizeof(b));
    femu_opal_level0(o, b, sizeof(b));
    g_assert_cmpuint(l0_find(b, 0x0402)[4], ==, 0);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    eos(o, tsn);
    g_free(o);
}

/* KPIO 3.1.1: 0001h, 0005h, 0305h, 0402h, 0404h; no Locking descriptors */
static void test_kpio_level0(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t b[FEMU_OPAL_BUF] = { 0 };
    static const uint16_t want[] = { 0x0001, 0x0005, 0x0305, 0x0402, 0x0404 };
    const uint8_t *k;
    uint32_t off = 48;

    kpio_init(o, 1, 16);
    g_assert_cmpint(femu_opal_recv(o, 1, 1, b, sizeof(b)), ==,
                    FEMU_OPAL_IF_GOOD);
    for (int i = 0; i < ARRAY_SIZE(want); i++) {
        g_assert_cmpuint(be16(b + off), ==, want[i]);
        off += 4 + b[off + 3];
    }
    g_assert_cmpuint(be32(b), ==, off - 4);
    g_assert_null(l0_find(b, 0x0002));
    g_assert_null(l0_find(b, 0x0203));

    k = l0_find(b, 0x0305);
    g_assert_cmpuint(k[2], ==, 0x10);
    g_assert_cmpuint(k[3], ==, 0x2c);
    g_assert_cmpuint(be16(k + 4), ==, FEMU_OPAL_COMID);
    g_assert_cmpuint(be16(k + 6), ==, 1);
    g_assert_cmpuint(be16(k + 8), ==, FEMU_OPAL_COMID_KMIP);
    g_assert_cmpuint(be16(k + 10), ==, 1);
    g_assert_cmpuint(be16(k + 14), ==, 1);
    g_assert_cmpuint(k[16], ==, 0);             /* not Enabled: inactive */
    g_assert_cmpuint(be16(k + 17), ==, FEMU_OPAL_KPIO_UID_MAX);
    g_assert_cmpuint(k[19], ==, 0x01);
    g_assert_cmpuint(k[20], ==, 0);
    g_assert_cmpuint(k[21], ==, 0x01);          /* AES-KW only */
    g_assert_cmpuint(k[22], ==, 0);
    g_assert_cmpuint(k[23], ==, 0x01);          /* AES-256 wrapping key */
    g_assert_cmpuint(k[25], ==, 0);             /* no RSA */
    g_assert_cmpuint(k[27], ==, 0x01);          /* plaintext KEK only */
    g_assert_cmpuint(be32(k + 32), ==, 1);
    g_assert_cmpuint(be32(k + 36), ==, 16);
    g_assert_cmpuint(be16(k + 40), ==, 16);
    for (int i = 43; i < 48; i++) {
        g_assert_cmpuint(k[i], ==, 0);
    }
    k = l0_find(b, 0x0404);
    g_assert_cmpuint(k[6], ==, 0x02);           /* Block Erase */
    g_free(o);

    /* three rows: KEKs and the total follow the rows */
    o = g_new(FemuOpal, 1);
    kpio_init(o, 3, 8);
    femu_opal_recv(o, 1, 1, b, sizeof(b));
    k = l0_find(b, 0x0305);
    g_assert_cmpuint(be32(k + 32), ==, 3);
    g_assert_cmpuint(be32(k + 36), ==, 24);
    g_assert_cmpuint(be16(k + 40), ==, 8);
    g_free(o);
}

/* sessions: the KPIO SP replaces the Locking SP; inactive refuses one */
static void test_kpio_sessions(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    int n;

    kpio_init(o, 1, 16);
    g_assert_cmpuint(start(o, U_LOCKINGSP, 0, NULL, &tsn), ==, 0x0C);
    g_assert_cmpuint(start(o, U_KPIOSP, 0, NULL, &tsn), ==, 0x3F);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    n = get(o, tsn, U_KPIOSP, 6, 6);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(rt[4].val, ==, 8);         /* Manufactured-Inactive */
    n = get(o, tsn, U_LOCKINGSP, 6, 6);
    g_assert_cmpuint(reply_status(n), !=, 0);   /* no Locking SP row */
    eos(o, tsn);
    g_free(o);
}

/* the DataRemovalMechanism row (KPIO 4.2.7.1, 4.2.6.1.2) */
static void test_kpio_drm(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    int n;

    kpio_init(o, 1, 16);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    n = get(o, tsn, U_DRM, 1, 1);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(rt[4].val, ==, 1);         /* Block Erase */
    g_assert_cmpuint(set(o, tsn, U_DRM, 1, NULL, 1, false), ==, 0);
    for (uint64_t v = 0; v < 8; v++) {
        if (v != 1) {
            g_assert_cmpuint(set(o, tsn, U_DRM, 1, NULL, v, false), ==,
                             0x0C);
        }
    }
    g_assert_cmpuint(set(o, tsn, U_DRM, 0, NULL, 0, false), ==, 0x01);
    eos(o, tsn);

    /* Anybody may not set it */
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_DRM, 1, NULL, 1, false), ==, 0x01);
    eos(o, tsn);

    /* the Opal profile has no such row */
    femu_opal_init(o, &cfg);
    g_assert_cmpuint(start(o, U_ADMINSP, 0, NULL, &tsn), ==, 0);
    n = get(o, tsn, U_DRM, 1, 1);
    g_assert_cmpuint(reply_status(n), !=, 0);
    eos(o, tsn);
    g_free(o);
}

static uint8_t l0_kpio_enabled(FemuOpal *o)
{
    uint8_t b[FEMU_OPAL_BUF] = { 0 };

    femu_opal_recv(o, 1, 1, b, sizeof(b));
    return l0_find(b, 0x0305)[16] & 1;
}

static uint64_t kpio_life(FemuOpal *o, uint32_t tsn)
{
    int n = get(o, tsn, U_KPIOSP, 6, 6);

    g_assert_cmpuint(reply_status(n), ==, 0);
    return rt[4].val;
}

/* Activate copies the SID PIN; Revert removes managed data (KPIO 5.1) */
static void test_kpio_activate_revert(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    uint32_t t2;
    Tb t = { .n = 0 };

    kpio_init(o, 2, 16);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_CPIN_SID, 3, "sid-2", 0, false), ==, 0);
    /* Revert of an inactive KPIO SP: success, no removal */
    g_assert_cmpuint(call0(o, tsn, U_KPIOSP, M_REVERT), ==, 0);
    g_assert_cmpint(kp_nremoved, ==, 0);
    /* Activate inside a transaction: INVALID_PARAMETER */
    tb_c(&t, 0xFB);
    tb_u(&t, 0);
    tb_call(&t, U_KPIOSP, M_ACTIVATE);
    tb_end(&t);
    g_assert_cmpuint(reply_status(xfer(o, &t, tsn)), ==, 0x0C);
    et(o, tsn, 1);
    g_assert_cmpuint(kpio_life(o, tsn), ==, 8);
    g_assert_cmpuint(l0_kpio_enabled(o), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_KPIOSP, M_ACTIVATE), ==, 0);
    g_assert_cmpuint(kpio_life(o, tsn), ==, 9);
    g_assert_cmpuint(l0_kpio_enabled(o), ==, 1);
    eos(o, tsn);

    /* Admin1 of the KPIO SP has the SID PIN */
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &t2), ==, 0x01);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "sid-2", &t2), ==, 0);
    eos(o, t2);

    /* Revert of the KPIO SP: managed row 1 only, slots cleared */
    o->sp.kpio.kta[1].managed = true;
    o->kid[1][3] = 77;
    o->kid[0][2] = 55;
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "sid-2", &tsn), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_KPIOSP, M_REVERT), ==, 0);
    g_assert_cmpint(kp_nremoved, ==, 1);
    g_assert_cmpint(kp_removed[0], ==, 1);
    g_assert_cmpuint(o->kid[1][3], ==, 0);
    g_assert_cmpuint(o->kid[0][2], ==, 0);
    g_assert_false(o->sp.kpio.kta[1].managed);
    g_assert_cmpuint(kpio_life(o, tsn), ==, 8);
    g_assert_cmpuint(l0_kpio_enabled(o), ==, 0);
    /* the SID PIN stays: only the KPIO SP went back */
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "sid-2", &t2), ==, 0x3F);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "sid-2", &tsn), ==, 0);

    /* Admin SP Admin1 may Revert the KPIO SP but not Activate it */
    g_assert_cmpuint(call0(o, tsn, U_KPIOSP, M_ACTIVATE), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_ASP_ADM1, 5, NULL, 1, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_CPIN_ADM1, 3, "adm", 0, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_ADMINSP, U_ASP_ADM1, "adm", &tsn), ==, 0);
    o->sp.kpio.kta[0].managed = true;
    g_assert_cmpuint(call0(o, tsn, U_KPIOSP, M_REVERT), ==, 0);
    g_assert_cmpint(kp_nremoved, ==, 2);
    g_assert_cmpint(kp_removed[1], ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_KPIOSP, M_ACTIVATE), ==, 0x01);
    eos(o, tsn);
    g_free(o);
}

/* Admin SP Revert and PSID Revert remove managed data first */
static void test_kpio_tper_revert(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;

    for (int psid = 0; psid < 2; psid++) {
        kpio_init(o, 3, 4);
        g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
        g_assert_cmpuint(call0(o, tsn, U_KPIOSP, M_ACTIVATE), ==, 0);
        eos(o, tsn);
        o->sp.kpio.kta[0].managed = true;
        o->sp.kpio.kta[2].managed = true;
        o->kid[2][1] = 9;
        o->kek[1].len = 32;
        memset(o->kek[1].key, 0xAA, sizeof(o->kek[1].key));
        o->kek[1].uid_len = 3;
        memset(o->kek[1].uid, 'u', 3);
        g_assert_cmpuint(start(o, U_ADMINSP, psid ? U_PSID : U_SID,
                               psid ? "PSID-1" : "MSID-1", &tsn), ==, 0);
        g_assert_cmpuint(call0(o, tsn, U_ADMINSP, M_REVERT), ==, 0);
        g_assert_cmpint(kp_nremoved, ==, 2);
        g_assert_cmpint(kp_removed[0], ==, 0);
        g_assert_cmpint(kp_removed[1], ==, 2);
        g_assert_cmpuint(o->kid[2][1], ==, 0);
        g_assert_cmpuint(o->kek[1].len, ==, 0);
        g_assert_cmpuint(o->kek[1].uid_len, ==, 0);
        for (int b = 0; b < sizeof(o->kek[1].key); b++) {
            g_assert_cmpuint(o->kek[1].key[b], ==, 0);
        }
        for (int b = 0; b < sizeof(o->kek[1].uid); b++) {
            g_assert_cmpuint(o->kek[1].uid[b], ==, 0);
        }
        g_assert_cmpuint(l0_kpio_enabled(o), ==, 0);
    }
    g_free(o);
}

#define U_KTA(r)    (0x0000120100000001ull + (r))
#define U_KEK(r)    (0x0000120200010001ull + (r))
#define U_KEKNULL   0x0000120200000001ull
#define U_KEKPKI    0x0000120200000002ull
#define U_KPOL      0x0000120300000001ull
#define U_KCPIN     0x0000000B00010001ull
#define U_T_KTA     0x0000120100000000ull
#define U_T_KEK     0x0000120200000000ull

/* the value of column @c in a Get reply of @n tokens, or NULL */
static const FemuOpalTok *gcol(int n, uint64_t c)
{
    for (int i = 0; i + 2 < n; i++) {
        if (rt[i].type == FEMU_OPAL_TOK_CTRL && rt[i].val == 0xF2 &&
            rt[i + 1].type == FEMU_OPAL_TOK_UINT && rt[i + 1].val == c) {
            return &rt[i + 2];
        }
    }
    return NULL;
}

/* Set column @col of @obj to a list of UIDs */
static uint64_t uids_set(FemuOpal *o, uint32_t tsn, uint64_t obj, int col,
                         const uint64_t *u, int nu)
{
    Tb t = { .n = 0 };

    tb_call(&t, obj, M_SET);
    tb_c(&t, 0xF2);
    tb_u(&t, 1);
    tb_c(&t, 0xF0);
    tb_c(&t, 0xF2);
    tb_u(&t, col);
    tb_c(&t, 0xF0);
    for (int i = 0; i < nu; i++) {
        tb_uid(&t, u[i]);
    }
    tb_c(&t, 0xF1);
    tb_c(&t, 0xF3);
    tb_c(&t, 0xF1);
    tb_c(&t, 0xF3);
    tb_end(&t);
    return reply_status(xfer(o, &t, tsn));
}

/* an active KPIO SP and an open Admin1 session to it */
static void kpio_up(FemuOpal *o, uint8_t rows, uint16_t tags, uint32_t *tsn)
{
    kpio_init(o, rows, tags);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", tsn), ==, 0);
    g_assert_cmpuint(call0(o, *tsn, U_KPIOSP, M_ACTIVATE), ==, 0);
    eos(o, *tsn);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", tsn), ==, 0);
}

static int knext_rows(FemuOpal *o, uint32_t tsn, uint64_t table, uint64_t *u)
{
    Tb t = { .n = 0 };
    int n;
    int k = 0;

    tb_call(&t, table, M_NEXT);
    tb_end(&t);
    n = xfer(o, &t, tsn);
    if (reply_status(n)) {
        return -1;
    }
    for (int i = 2; i < n && rt[i].type == FEMU_OPAL_TOK_BYTES; i++) {
        u[k++] = uid_of(&rt[i]);
    }
    return k;
}

/* the KPIO SP tables: preconfiguration and access (KPIO 4.3) */
static void test_kpio_sp_get(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    const FemuOpalTok *v;
    uint64_t u[8];
    uint32_t tsn;
    int n;

    kpio_up(o, 2, 16, &tsn);
    n = get(o, tsn, U_KPOL, 0, 8);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(gcol(n, 1)->val, ==, 1);
    g_assert_cmpuint(gcol(n, 2)->val, ==, 1);
    for (int c = 3; c <= 7; c++) {
        g_assert_cmpuint(gcol(n, c)->val, ==, 0);
    }
    v = gcol(n, 8);
    g_assert_cmpuint(v[0].val, ==, 0xF0);
    g_assert_cmpuint(v[1].val, ==, 0);      /* Power Cycle */
    g_assert_cmpuint(v[2].val, ==, 0xF1);

    n = get(o, tsn, U_KTA(1), 0, 6);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(uid_of(gcol(n, 0)), ==, U_KTA(1));
    g_assert_cmpmem(gcol(n, 1)->p, gcol(n, 1)->len, "KeyTagAllocation2", 17);
    g_assert_cmpmem(gcol(n, 3)->p, 4, "\0\0\0\2", 4);
    g_assert_cmpuint(gcol(n, 4)->val, ==, 0);   /* Scope 0: unmanaged */
    g_assert_cmpuint(gcol(n, 5)->val, ==, 16);
    g_assert_cmpuint(gcol(n, 6)[1].val, ==, 0xF1);  /* empty list */

    /* KEK rows: no Name, KMIPKeyUID or Key for Get (Table 51) */
    n = get(o, tsn, U_KEK(0), 0, 8);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_null(gcol(n, 1));
    g_assert_null(gcol(n, 7));
    g_assert_null(gcol(n, 8));
    g_assert_cmpuint(gcol(n, 3)->val, ==, 0);
    g_assert_cmpuint(uid_of(&gcol(n, 6)[1]), ==, U_KEK(0));
    g_assert_cmpuint(reply_status(get(o, tsn, U_KEK(0), 8, 8)), ==, 0x01);
    g_assert_cmpuint(reply_status(get(o, tsn, U_KEK(2), 0, 0)), ==, 0x01);
    g_assert_cmpuint(reply_status(get(o, tsn, U_KEKPKI, 0, 0)), ==, 0x01);

    /* C_PIN_Admin1: never the PIN */
    g_assert_cmpuint(reply_status(get(o, tsn, U_KCPIN, 3, 3)), ==, 0x01);
    n = get(o, tsn, U_KCPIN, 0, 7);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_null(gcol(n, 3));
    g_assert_nonnull(gcol(n, 6));

    n = get(o, tsn, 0x0000000200000001ull, 2, 2);
    g_assert_cmpmem(gcol(n, 2)->p, gcol(n, 2)->len, "KeyPerI/O", 9);
    /* no Locking SP objects here */
    g_assert_cmpuint(reply_status(get(o, tsn, U_LOCK(0), 0, 0)), ==, 0x01);

    g_assert_cmpint(knext_rows(o, tsn, U_T_KEK, u), ==, 3);
    g_assert_cmpuint(u[0], ==, U_KEKNULL);
    g_assert_cmpuint(u[2], ==, U_KEK(1));
    g_assert_cmpint(knext_rows(o, tsn, U_T_KTA, u), ==, 2);
    g_assert_cmpint(knext_rows(o, tsn, U_T_CPIN, u), ==, 1);
    g_assert_cmpuint(u[0], ==, U_KCPIN);
    n = getacl(o, tsn, U_KEK(1), M_SET);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(uid_of(&rt[2]), ==, 0x0000000800062001ull);
    eos(o, tsn);

    /* Anybody: the Authority UID and CommonName, nothing else */
    g_assert_cmpuint(start(o, U_KPIOSP, 0, NULL, &tsn), ==, 0);
    g_assert_cmpuint(reply_status(get(o, tsn, U_KPOL, 0, 8)), ==, 0x01);
    g_assert_cmpuint(reply_status(get(o, tsn, U_KTA(0), 0, 6)), ==, 0x01);
    n = get(o, tsn, U_LSP_ADM1, 0, 18);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_nonnull(gcol(n, 2));
    g_assert_null(gcol(n, 5));
    g_assert_cmpint(knext_rows(o, tsn, U_T_KTA, u), ==, 2);
    eos(o, tsn);
    g_free(o);
}

/* Set rules of the KPIO SP tables (KPIO 4.3.5) */
static void test_kpio_sp_set(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    static const int pw[] = { 0, -1 };
    static const int pw_prog[] = { 0, 3, -1 };
    static const int pw_hw[] = { 0, 1, -1 };
    uint64_t l[5] = { U_KEK(0), U_KEK(1), U_KEK(0), U_KEK(1), U_KEK(0) };
    uint32_t tsn;
    int n;

    kpio_up(o, 2, 16, &tsn);
    /* KPIOPolicies */
    g_assert_cmpuint(set(o, tsn, U_KPOL, 1, NULL, 0, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 3, NULL, 1, false), ==, 0x0C);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 3, NULL, 0, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 4, NULL, 1, false), ==, 0x0C);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 4, NULL, 0, false), ==, 0x0C);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 5, NULL, 1, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 7, NULL, 2, false), ==, 0x0C);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 0, NULL, 0, false), ==, 0x01);
    g_assert_cmpuint(resets_set(o, tsn, U_KPOL, 8, pw_prog), ==, 0);
    g_assert_cmpuint(resets_set(o, tsn, U_KPOL, 8, pw_hw), ==, 0x0C);
    n = get(o, tsn, U_KPOL, 1, 8);
    g_assert_cmpuint(gcol(n, 1)->val, ==, 0);
    g_assert_cmpuint(gcol(n, 5)->val, ==, 1);
    g_assert_cmpuint(gcol(n, 8)[2].val, ==, 3);

    /* KeyTagAllocation: NumberOfKeyTags and the list need Managed */
    g_assert_cmpuint(set(o, tsn, U_KTA(0), 5, NULL, 4, false), ==, 0x0C);
    g_assert_cmpuint(uids_set(o, tsn, U_KTA(0), 6, l, 1), ==, 0x0C);
    g_assert_cmpuint(set(o, tsn, U_KTA(0), 3, NULL, 9, false), ==, 0x01);
    g_assert_cmpuint(set(o, tsn, U_KTA(0), 4, NULL, 1, false), ==, 0);
    g_assert_cmpint(kp_nremoved, ==, 1);
    g_assert_cmpuint(set(o, tsn, U_KTA(0), 5, NULL, 17, false), ==, 0x0C);
    g_assert_cmpuint(set(o, tsn, U_KTA(0), 5, NULL, 0, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KTA(0), 5, NULL, 16, false), ==, 0);
    g_assert_cmpuint(uids_set(o, tsn, U_KTA(0), 6, l, 2), ==, 0);
    g_assert_cmpuint(uids_set(o, tsn, U_KTA(0), 6, l, 5), ==, 0x0C);
    l[0] = U_KEKNULL;
    g_assert_cmpuint(uids_set(o, tsn, U_KTA(0), 6, l, 1), ==, 0x0C);
    l[0] = U_KEKPKI;
    g_assert_cmpuint(uids_set(o, tsn, U_KTA(0), 6, l, 1), ==, 0x0C);
    l[0] = U_KEK(2);
    g_assert_cmpuint(uids_set(o, tsn, U_KTA(0), 6, l, 1), ==, 0x0C);
    n = get(o, tsn, U_KTA(0), 6, 6);
    g_assert_cmpuint(uid_of(&gcol(n, 6)[2]), ==, U_KEK(1));

    /* KeyEncryptionKey policy columns */
    l[0] = U_KEKNULL;
    l[1] = U_KEK(0);
    g_assert_cmpuint(uids_set(o, tsn, U_KEK(0), 6, l, 2), ==, 0);
    l[0] = U_KEKPKI;
    g_assert_cmpuint(uids_set(o, tsn, U_KEK(0), 6, l, 1), ==, 0x0C);
    g_assert_cmpuint(set(o, tsn, U_KEK(0), 3, NULL, 1, false), ==, 0);
    g_assert_cmpuint(resets_set(o, tsn, U_KEK(0), 5, pw), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KEK(0), 7, "id", 0, false), ==, 0x01);
    g_assert_cmpuint(set(o, tsn, U_KEK(0), 8, "k", 0, false), ==, 0x01);
    g_assert_cmpuint(set(o, tsn, U_KEKNULL, 3, NULL, 1, false), ==, 0x01);

    /* C_PIN_Admin1 and the Admin1 CommonName */
    g_assert_cmpuint(set(o, tsn, U_KCPIN, 3, "kp-2", 0, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_LSP_ADM1, 2, "ops", 0, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_LSP_ADM1, 5, NULL, 0, false), ==, 0x01);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 1);
    g_assert_cmpuint(start(o, U_KPIOSP, 0, NULL, &tsn), ==, 0);
    n = get(o, tsn, U_LSP_ADM1, 2, 2);
    g_assert_cmpmem(gcol(n, 2)->p, gcol(n, 2)->len, "ops", 3);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 1, NULL, 1, false), ==, 0x01);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "kp-2", &tsn), ==, 0);
    eos(o, tsn);
    g_free(o);

    /* the total of all rows (Level 0 bytes 36 to 39) */
    o = g_new(FemuOpal, 1);
    kpio_init(o, 2, 16);
    {
        FemuOpalCfg c = o->cfg;

        c.kpio_total = 20;
        femu_opal_init(o, &c);
    }
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(call0(o, tsn, U_KPIOSP, M_ACTIVATE), ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    n = get(o, tsn, U_KTA(0), 5, 5);
    g_assert_cmpuint(gcol(n, 5)->val, ==, 10);
    g_assert_cmpuint(set(o, tsn, U_KTA(0), 4, NULL, 1, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KTA(0), 5, NULL, 11, false), ==, 0x0C);
    g_assert_cmpuint(set(o, tsn, U_KTA(1), 4, NULL, 1, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KTA(1), 5, NULL, 4, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KTA(0), 5, NULL, 16, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KTA(0), 5, NULL, 17, false), ==, 0x0C);
    eos(o, tsn);
    g_free(o);
}

/* ET with @abort; returns the status the TPer gave its ET */
static uint64_t et_st(FemuOpal *o, uint32_t tsn, int abort)
{
    Tb t = { .n = 0 };

    tb_c(&t, 0xFC);
    tb_u(&t, abort);
    g_assert_cmpint(xfer(o, &t, tsn), ==, 2);
    return rt[1].val;
}

static uint64_t kta_set(FemuOpal *o, uint32_t tsn, int r, int col,
                        uint64_t v, bool txn)
{
    const int cols[] = { col, -1 };

    return lset(o, tsn, U_KTA(r), cols, &v, txn);
}

/* Managed and NumberOfKeyTags in and out of transactions */
/* femu_opal_load() of @b into a fresh 2-row, 16-tag KPIO TPer */
static const char *kp_load(GByteArray *b, uint16_t tags)
{
    g_autofree FemuOpal *o = g_new(FemuOpal, 1);
    const char *why;

    kpio_init(o, 2, tags);
    why = femu_opal_load(o, b->data, b->len);
    femu_opal_cleanup(o);
    return why;
}

/* a saved, owned TPer with a KEK, a managed row and a lock to reset */
static FemuOpal *kp_saved(GByteArray *b, bool ale)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;

    kpio_up(o, 2, 16, &tsn);
    o->kek[0].len = 32;
    memset(o->kek[0].key, 0x5A, 32);
    o->kek[0].uid_len = 5;
    memcpy(o->kek[0].uid, "kek-1", 5);
    o->sp.kpio.kta[0].managed = true;
    o->sp.kpio.kta[0].ntags = 8;
    o->sp.kpio.kek[0].ale = ale;
    o->tries[FEMU_OPAL_AU_LSP_ADMIN1] = 2;
    femu_opal_save(o, b);
    return o;
}

/* persist_file: committed tables and KEKs come back, then a Power Cycle */
static void test_kpio_save(void)
{
    g_autoptr(GByteArray) b1 = g_byte_array_new();
    g_autoptr(GByteArray) b2 = g_byte_array_new();
    g_autoptr(GByteArray) b3 = g_byte_array_new();
    g_autofree FemuOpal *o2 = g_new(FemuOpal, 1);
    g_autofree FemuOpal *o3 = g_new(FemuOpal, 1);
    FemuOpal *o = kp_saved(b1, false);

    kpio_init(o2, 2, 16);
    g_assert_null(femu_opal_load(o2, b1->data, b1->len));
    femu_opal_save(o2, b2);
    g_assert_cmpmem(b1->data, b1->len, b2->data, b2->len);
    g_assert_cmpmem(&o2->kek[0], sizeof(o2->kek[0]),
                    &o->kek[0], sizeof(o->kek[0]));
    g_assert_cmpmem(&o2->sp.au[FEMU_OPAL_AU_LSP_ADMIN1].pin,
                    sizeof(FemuOpalPin),
                    &o->sp.au[FEMU_OPAL_AU_LSP_ADMIN1].pin,
                    sizeof(FemuOpalPin));
    g_assert_true(o2->sp.kpio.kta[0].managed);
    g_assert_cmpuint(o2->sp.kpio.life, ==, FEMU_OPAL_LIFE_MANUFACTURED);
    /* Tries has Persistence False; the source keeps its count and session */
    g_assert_cmpuint(o2->tries[FEMU_OPAL_AU_LSP_ADMIN1], ==, 0);
    g_assert_cmpuint(o->tries[FEMU_OPAL_AU_LSP_ADMIN1], ==, 2);
    g_assert_true(o->s.open);
    femu_opal_cleanup(o2);
    femu_opal_cleanup(o);
    g_free(o);

    /* LockOnReset holds Power Cycle: the KEK is locked after a load */
    o = kp_saved(b3, true);
    g_assert_false(o->sp.kpio.kek[0].al);
    kpio_init(o3, 2, 16);
    g_assert_null(femu_opal_load(o3, b3->data, b3->len));
    g_assert_true(o3->sp.kpio.kek[0].al);
    femu_opal_cleanup(o3);
    femu_opal_cleanup(o);
    g_free(o);
}

/* an open transaction saves the committed tables, not the tentative ones */
static void test_kpio_save_txn(void)
{
    g_autoptr(GByteArray) b = g_byte_array_new();
    g_autofree FemuOpal *o2 = g_new(FemuOpal, 1);
    FemuOpal *o = g_new(FemuOpal, 1);
    FemuOpalPin old;
    uint32_t tsn;

    kpio_up(o, 2, 16, &tsn);
    old = o->sp.au[FEMU_OPAL_AU_LSP_ADMIN1].pin;
    o->s.txn = true;
    o->s.txn_sp = o->sp;
    o->sp.au[FEMU_OPAL_AU_LSP_ADMIN1].pin.len = 3;
    memcpy(o->sp.au[FEMU_OPAL_AU_LSP_ADMIN1].pin.v, "NEW", 3);
    femu_opal_save(o, b);
    kpio_init(o2, 2, 16);
    g_assert_null(femu_opal_load(o2, b->data, b->len));
    g_assert_cmpmem(&o2->sp.au[FEMU_OPAL_AU_LSP_ADMIN1].pin,
                    sizeof(old), &old, sizeof(old));
    femu_opal_cleanup(o2);
    femu_opal_cleanup(o);
    g_free(o);
}

/* one bad source field: the save loads nowhere, with @why */
static void kp_bad_src(void (*edit)(FemuOpal *o), const char *why)
{
    g_autoptr(GByteArray) b = g_byte_array_new();
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    const char *got;

    kpio_up(o, 2, 16, &tsn);
    edit(o);
    femu_opal_save(o, b);
    got = kp_load(b, 16);
    g_assert_nonnull(got);
    g_assert_nonnull(strstr(got, why));
    femu_opal_cleanup(o);
    g_free(o);
}

static void ed_life(FemuOpal *o)
{
    o->sp.kpio.life = 0x07;
}

static void ed_drm(FemuOpal *o)
{
    o->sp.kpio.drm = 2;
}

static void ed_ntags(FemuOpal *o)
{
    o->sp.kpio.kta[1].ntags = 17;
}

static void ed_allowed(FemuOpal *o)
{
    o->sp.kpio.kek[0].allowed[0] = U_KEK(2);
}

static void ed_kek_len(FemuOpal *o)
{
    o->kek[1].len = 16;
}

static void ed_kek_uid(FemuOpal *o)
{
    o->kek[1].uid_len = 3;
}

static void ed_lor(FemuOpal *o)
{
    o->sp.kpio.kek[1].lor = 0x2;
}

static void ed_expr(FemuOpal *o)
{
    o->sp.kpio.ace_expr[2] = 1u << (FEMU_OPAL_AU_LSP_USER1);
}

static void ed_expr0(FemuOpal *o)
{
    o->sp.kpio.ace_expr[3] = 0;
}

static void ed_replay(FemuOpal *o)
{
    o->sp.kpio.replay = true;
}

static void ed_pki(FemuOpal *o)
{
    o->sp.kpio.pki = true;
}

static void ed_kta_null(FemuOpal *o)
{
    o->sp.kpio.kta[0].nallowed = 1;
    o->sp.kpio.kta[0].allowed[0] = U_KEKNULL;
}

static void ed_kek_pki(FemuOpal *o)
{
    o->sp.kpio.kek[0].allowed[0] = U_KEKPKI;
}

static void ed_kek_dup(FemuOpal *o)
{
    for (int r = 0; r < 2; r++) {
        o->kek[r].len = 32;
        o->kek[r].uid_len = 3;
        memcpy(o->kek[r].uid, "dup", 3);
    }
}

static void ed_kek_null(FemuOpal *o)
{
    o->sp.kpio.kek[1].nallowed = 2;
    o->sp.kpio.kek[1].allowed[1] = U_KEKNULL;
}

/* a valid source: the load takes it */
static void kp_good_src(void (*edit)(FemuOpal *o))
{
    g_autoptr(GByteArray) b = g_byte_array_new();
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;

    kpio_up(o, 2, 16, &tsn);
    edit(o);
    femu_opal_save(o, b);
    g_assert_null(kp_load(b, 16));
    femu_opal_cleanup(o);
    g_free(o);
}

/* rows within kpio_tags each, but over kpio_total together */
static void test_kpio_save_total(void)
{
    g_autoptr(GByteArray) b = g_byte_array_new();
    g_autofree FemuOpal *o2 = g_new(FemuOpal, 1);
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;

    kpio_up(o, 2, 16, &tsn);
    o->cfg.kpio_total = 20;
    o->sp.kpio.kta[0].ntags = 10;
    o->sp.kpio.kta[1].ntags = 10;
    femu_opal_save(o, b);
    kpio_init(o2, 2, 16);
    o2->cfg.kpio_total = 20;
    g_assert_null(femu_opal_load(o2, b->data, b->len));
    femu_opal_cleanup(o2);
    g_byte_array_set_size(b, 0);
    o->sp.kpio.kta[1].ntags = 11;
    femu_opal_save(o, b);
    kpio_init(o2, 2, 16);
    o2->cfg.kpio_total = 20;
    g_assert_nonnull(strstr(femu_opal_load(o2, b->data, b->len) ?: "",
                            "more key tags than the TPer"));
    femu_opal_cleanup(o2);
    femu_opal_cleanup(o);
    g_free(o);
}

/* femu_opal_load() refuses a blob that does not fit, and changes nothing */
static void test_kpio_save_bad(void)
{
    g_autoptr(GByteArray) b = g_byte_array_new();
    g_autofree FemuOpal *x = g_new(FemuOpal, 1);
    FemuOpal *o = kp_saved(b, false);
    FemuKpioKek kek;
    const char *why;
    guint len = b->len;
    uint8_t hdr[2];

    kp_bad_src(ed_life, "life cycle state");
    kp_bad_src(ed_drm, "data removal mechanism");
    kp_bad_src(ed_ntags, "more key tags than kpio_tags");
    kp_bad_src(ed_allowed, "unknown KEK");
    kp_bad_src(ed_kek_len, "not 0 or 32 bytes");
    kp_bad_src(ed_kek_uid, "has no key");
    kp_bad_src(ed_lor, "unknown reset");
    kp_bad_src(ed_expr, "another authority");
    kp_bad_src(ed_expr0, "is empty");
    kp_bad_src(ed_replay, "Replay or PKI");
    kp_bad_src(ed_pki, "Replay or PKI");
    kp_bad_src(ed_kta_null, "unknown KEK");
    kp_bad_src(ed_kek_pki, "unknown KEK");
    kp_bad_src(ed_kek_dup, "one Unique Identifier");
    kp_good_src(ed_kek_null);

    /* the blob itself: length, magic, version and the config record */
    g_assert_nonnull(strstr(femu_opal_load(o, b->data, len - 1) ?: "",
                            "truncated"));
    g_byte_array_append(b, (const uint8_t *)"x", 1);
    g_assert_nonnull(strstr(kp_load(b, 16) ?: "", "after its end"));
    g_byte_array_set_size(b, len);
    g_assert_nonnull(strstr(kp_load(b, 8) ?: "", "other key tags"));
    b->data[0] ^= 1;
    g_assert_nonnull(strstr(kp_load(b, 16) ?: "", "magic"));
    b->data[0] ^= 1;
    b->data[8] ^= 1;
    g_assert_nonnull(strstr(kp_load(b, 16) ?: "", "version"));
    b->data[8] ^= 1;
    /* after the 59-byte header: the first Enabled flag, then its PIN length */
    hdr[0] = b->data[59];
    hdr[1] = b->data[60];
    b->data[59] = 2;
    g_assert_nonnull(strstr(kp_load(b, 16) ?: "", "not 0 or 1"));
    b->data[59] = hdr[0];
    b->data[60] = FEMU_OPAL_PIN_MAX + 1;
    g_assert_nonnull(strstr(kp_load(b, 16) ?: "", "PIN or name is too long"));
    b->data[60] = hdr[1];
    g_assert_null(kp_load(b, 16));

    /* a KEK list of 5 entries: the byte before KEK1's UID is its count */
    {
        uint8_t uid[8];
        guint i;

        stq_le_p(uid, U_KEK(0));
        for (i = 1; i + 8 <= len && memcmp(b->data + i, uid, 8); i++) {
        }
        g_assert_cmpuint(i + 8, <=, len);
        b->data[i - 1] = FEMU_OPAL_KPIO_KEKS + 1;
        why = kp_load(b, 16);
        g_test_message("kek list at %u: %s", i, why ?: "(null)");
        g_assert_nonnull(strstr(why ?: "", "list is too long"));
        b->data[i - 1] = 1;
        g_assert_null(kp_load(b, 16));
    }

    /* a refused load leaves the target as it was */
    b->data[60] = FEMU_OPAL_PIN_MAX + 1;
    kek = o->kek[0];
    why = femu_opal_load(o, b->data, b->len);
    g_assert_nonnull(why);
    g_assert_cmpmem(&o->kek[0], sizeof(kek), &kek, sizeof(kek));
    g_assert_true(o->s.open);

    /* only a KPIO TPer takes the state */
    femu_opal_init(x, &cfg);
    g_assert_nonnull(strstr(femu_opal_load(x, b->data, b->len) ?: "",
                            "only a Key Per I/O"));
    femu_opal_cleanup(x);
    femu_opal_cleanup(o);
    g_free(o);
}

typedef struct StepLog {
    int n;
    uint64_t slba[4];
    uint32_t nlb[4];
} StepLog;

static void step_log(void *opaque, uint64_t slba, uint32_t nlb)
{
    StepLog *l = opaque;

    g_assert_cmpint(l->n, <, 4);
    l->slba[l->n] = slba;
    l->nlb[l->n++] = nlb;
}

/* a range of 2^32 blocks or more goes out in parts with no gap or overlap */
static void test_opal_steps(void)
{
    const uint64_t m = UINT32_MAX;
    StepLog l = { 0 };

    femu_opal_steps(7, 0, step_log, &l);
    g_assert_cmpint(l.n, ==, 0);

    femu_opal_steps(0, m, step_log, &l);
    g_assert_cmpint(l.n, ==, 1);
    g_assert_cmpuint(l.slba[0], ==, 0);
    g_assert_cmpuint(l.nlb[0], ==, m);

    l = (StepLog) { 0 };
    femu_opal_steps(0, m + 1, step_log, &l);
    g_assert_cmpint(l.n, ==, 2);
    g_assert_cmpuint(l.nlb[0], ==, m);
    g_assert_cmpuint(l.slba[1], ==, m);
    g_assert_cmpuint(l.nlb[1], ==, 1);

    l = (StepLog) { 0 };
    femu_opal_steps(5, m + 2, step_log, &l);
    g_assert_cmpint(l.n, ==, 2);
    g_assert_cmpuint(l.slba[0], ==, 5);
    g_assert_cmpuint(l.slba[1], ==, 5 + m);
    g_assert_cmpuint(l.nlb[1], ==, 2);
}

static void test_kpio_effects(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint8_t b[128];
    uint32_t tsn;
    int i;

    kpio_up(o, 2, 8, &tsn);
    g_assert_cmpuint(kta_set(o, tsn, 0, 4, 1, false), ==, 0);
    g_assert_cmpint(kp_nremoved, ==, 1);
    /* a removed tag may not hold a MEK */
    o->kid[0][5] = 1;
    g_assert_cmpuint(kta_set(o, tsn, 0, 5, 4, false), ==, 0x01);
    g_assert_cmpuint(kta_set(o, tsn, 0, 5, 6, false), ==, 0);
    g_assert_cmpuint(o->kid[0][5], ==, 1);

    /* Managed 1 to 0 to 1, then a shrink: all checks pass at commit */
    g_assert_cmpuint(kta_set(o, tsn, 0, 4, 0, true), ==, 0);
    g_assert_cmpuint(kta_set(o, tsn, 0, 4, 1, false), ==, 0);
    g_assert_cmpuint(kta_set(o, tsn, 0, 5, 2, false), ==, 0);
    g_assert_cmpint(kp_nremoved, ==, 1);        /* nothing before ET */
    g_assert_cmpuint(o->kid[0][5], ==, 1);
    /* Namespace Level 0 shows the committed tables until ET */
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 1, b, sizeof(b)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(b[52], ==, 0x01);
    g_assert_cmpuint(be16(b + 53), ==, 6);
    g_assert_cmpuint(et_st(o, tsn, 0), ==, 0);
    g_assert_cmpint(femu_opal_recv_ns(o, 1, 2, 1, b, sizeof(b)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(be16(b + 53), ==, 2);
    g_assert_cmpint(kp_nremoved, ==, 3);
    g_assert_cmpuint(o->kid[0][5], ==, 0);
    g_assert_cmpuint(gcol(get(o, tsn, U_KTA(0), 5, 5), 5)->val, ==, 2);

    /* abort: no effect, a slot written in the transaction stays */
    g_assert_cmpuint(kta_set(o, tsn, 0, 4, 0, true), ==, 0);
    o->kid[0][1] = 7;
    g_assert_cmpuint(et_st(o, tsn, 1), ==, 1);
    g_assert_cmpint(kp_nremoved, ==, 3);
    g_assert_cmpuint(o->kid[0][1], ==, 7);
    g_assert_cmpuint(gcol(get(o, tsn, U_KTA(0), 4, 4), 4)->val, ==, 1);

    /* a slot filled after the Set fails the commit; key state stays */
    o->kid[0][1] = 0;
    g_assert_cmpuint(kta_set(o, tsn, 0, 5, 1, true), ==, 0);
    o->kid[0][1] = 9;
    g_assert_cmpuint(et_st(o, tsn, 0), ==, 1);
    g_assert_cmpuint(o->kid[0][1], ==, 9);
    g_assert_cmpuint(gcol(get(o, tsn, U_KTA(0), 5, 5), 5)->val, ==, 2);

    /* 64 log entries, then INSUFFICIENT_SPACE with no change */
    g_assert_cmpuint(kta_set(o, tsn, 1, 4, 1, true), ==, 0);
    for (i = 1; i < 64; i++) {
        g_assert_cmpuint(kta_set(o, tsn, 1, 4, !(i & 1), false), ==, 0);
    }
    g_assert_cmpuint(kta_set(o, tsn, 1, 4, 1, false), ==, 0x09);
    g_assert_cmpuint(gcol(get(o, tsn, U_KTA(1), 4, 4), 4)->val, ==, 0);
    g_assert_cmpuint(et_st(o, tsn, 1), ==, 1);

    /* EOS in a transaction drops the log */
    g_assert_cmpuint(kta_set(o, tsn, 0, 4, 0, true), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(kp_nremoved, ==, 3);
    g_assert_cmpuint(o->kid[0][1], ==, 9);

    /* outside a transaction, Managed 1 to 0 removes data and slots */
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(kta_set(o, tsn, 0, 4, 0, false), ==, 0);
    g_assert_cmpint(kp_nremoved, ==, 4);
    g_assert_cmpuint(o->kid[0][1], ==, 0);
    eos(o, tsn);
    g_free(o);
}

/* the configuration limits (rows, tags, total) */
static void test_kpio_cfg(void)
{
    FemuOpalCfg c = cfg;

    g_assert_true(femu_opal_cfg_ok(&c));
    c.kpio = true;
    c.kpio_rows = 0;
    c.kpio_tags = 16;
    g_assert_false(femu_opal_cfg_ok(&c));
    c.kpio_rows = FEMU_OPAL_KPIO_ROWS + 1;
    g_assert_false(femu_opal_cfg_ok(&c));
    c.kpio_rows = FEMU_OPAL_KPIO_ROWS;
    c.kpio_tags = FEMU_OPAL_KPIO_TAGS;
    g_assert_true(femu_opal_cfg_ok(&c));
    c.kpio_tags = FEMU_OPAL_KPIO_TAGS + 1;
    g_assert_false(femu_opal_cfg_ok(&c));
    c.kpio_rows = 2;
    c.kpio_tags = 16;
    c.kpio_total = 32;
    g_assert_true(femu_opal_cfg_ok(&c));
    c.kpio_total = 33;
    g_assert_false(femu_opal_cfg_ok(&c));
    c.kpio_tags = 0;
    c.kpio_total = 0;
    g_assert_true(femu_opal_cfg_ok(&c));
}

/* Admin SP rows of the kpio profile: SP Name, TPerInfo SSC, GetACL */
static void test_kpio_admin_rows(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    uint32_t tsn;
    int n;

    for (int kp = 0; kp < 2; kp++) {
        if (kp) {
            kpio_init(o, 1, 4);
        } else {
            s2_init(o);
        }
        g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
        n = get(o, tsn, kp ? U_KPIOSP : U_LOCKINGSP, 1, 1);
        g_assert_cmpuint(reply_status(n), ==, 0);
        g_assert_cmpmem(gcol(n, 1)->p, gcol(n, 1)->len,
                        kp ? "KeyPerI/O" : "Locking", kp ? 9 : 7);
        n = get(o, tsn, U_TPERINFO, 7, 7);
        g_assert_cmpmem(gcol(n, 7)[1].p, gcol(n, 7)[1].len,
                        kp ? "Key Per I/O" : "Opal", kp ? 11 : 4);
        n = getacl(o, tsn, U_LOCKINGSP, M_ACTIVATE);
        g_assert_cmpuint(reply_status(n), ==, kp ? 0x01 : 0);
        n = getacl(o, tsn, U_LOCKINGSP, M_REVERT);
        g_assert_cmpuint(reply_status(n), ==, kp ? 0x01 : 0);
        n = getacl(o, tsn, U_KPIOSP, M_REVERT);
        g_assert_cmpuint(reply_status(n), ==, kp ? 0 : 0x01);
        eos(o, tsn);
    }
    /* KPIO Authority: the fixed columns of Table 52 */
    kpio_up(o, 1, 4, &tsn);
    n = get(o, tsn, U_LSP_ADM1, 6, 12);
    for (int c = 6; c <= 12; c++) {
        g_assert_nonnull(gcol(n, c));
    }
    eos(o, tsn);
    g_free(o);
}

static void stack_reset(FemuOpal *o)
{
    uint8_t m[8] = { 0 };

    set32(m, FEMU_OPAL_COMID << 16);
    set32(m + 4, 2);
    g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID, m, 8), ==,
                    FEMU_OPAL_IF_GOOD);
}

/* the effect log: whole-log check, Set atomicity, column order, resets */
static void test_kpio_log_edges(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    static const int c54[] = { 5, 4, -1 };
    uint64_t v11[] = { 1, 1 };
    uint32_t tsn;
    int i;

    /* a failed commit applies no entry, not even an earlier one */
    kpio_up(o, 3, 8, &tsn);
    g_assert_cmpuint(kta_set(o, tsn, 0, 4, 1, false), ==, 0);
    g_assert_cmpuint(kta_set(o, tsn, 1, 4, 1, false), ==, 0);
    kp_nremoved = 0;
    o->kid[1][0] = 5;
    g_assert_cmpuint(kta_set(o, tsn, 1, 4, 0, true), ==, 0);
    g_assert_cmpuint(kta_set(o, tsn, 0, 5, 1, false), ==, 0);
    o->kid[0][1] = 9;
    g_assert_cmpuint(et_st(o, tsn, 0), ==, 1);
    g_assert_cmpint(kp_nremoved, ==, 0);
    g_assert_cmpuint(o->kid[1][0], ==, 5);
    g_assert_cmpuint(o->kid[0][1], ==, 9);
    g_assert_cmpuint(gcol(get(o, tsn, U_KTA(1), 4, 4), 4)->val, ==, 1);
    g_assert_cmpuint(gcol(get(o, tsn, U_KTA(0), 5, 5), 5)->val, ==, 8);

    /* one Set with two entries needs two free log entries */
    g_assert_cmpuint(kta_set(o, tsn, 1, 4, 0, true), ==, 0);
    for (i = 1; i < 63; i++) {
        g_assert_cmpuint(kta_set(o, tsn, 1, 4, i & 1, false), ==, 0);
    }
    g_assert_cmpuint(lset(o, tsn, U_KTA(2), c54, v11, false), ==, 0x09);
    g_assert_cmpuint(gcol(get(o, tsn, U_KTA(2), 4, 4), 4)->val, ==, 0);
    g_assert_cmpuint(gcol(get(o, tsn, U_KTA(2), 5, 5), 5)->val, ==, 8);
    g_assert_cmpuint(kta_set(o, tsn, 2, 4, 1, false), ==, 0);
    g_assert_cmpuint(et_st(o, tsn, 1), ==, 1);

    /* entries follow column order, not wire order */
    o->kid[2][3] = 4;
    g_assert_cmpuint(lset(o, tsn, U_KTA(2), c54, v11, false), ==, 0);
    g_assert_cmpuint(o->kid[2][3], ==, 0);
    g_assert_cmpint(kp_nremoved, ==, 1);
    g_assert_cmpint(kp_removed[0], ==, 2);

    /* Stack Reset drops the log; a slot cleared in the transaction stays */
    o->kid[2][0] = 6;
    g_assert_cmpuint(kta_set(o, tsn, 2, 4, 0, true), ==, 0);
    o->kid[2][0] = 0;
    stack_reset(o);
    g_assert_false(o->s.open);
    g_assert_cmpint(kp_nremoved, ==, 1);
    g_assert_cmpuint(o->kid[2][0], ==, 0);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(gcol(get(o, tsn, U_KTA(2), 4, 4), 4)->val, ==, 1);
    /* the next transaction starts with an empty log */
    g_assert_cmpuint(kta_set(o, tsn, 2, 5, 2, true), ==, 0);
    g_assert_cmpuint(et_st(o, tsn, 0), ==, 0);
    g_assert_cmpint(kp_nremoved, ==, 1);
    eos(o, tsn);
    g_free(o);
}

/* the KPIO SP metadata tables and its ACE table (KPIO 4.3.1) */
static void test_kpio_meta(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    const uint64_t any[] = { U_ANYBODY };
    const uint64_t users[] = { U_USERS };
    const uint64_t ace_get_all = 0x0000000800038000ull;
    const uint64_t ace_auth_get = 0x0000000800039000ull;
    const uint64_t ace_kek_get = 0x0000000800062002ull;
    uint64_t u[32];
    uint32_t tsn;
    const FemuOpalTok *v;
    int n;

    kpio_up(o, 1, 4, &tsn);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_KPIOSP, 0, NULL, &tsn), ==, 0);
    g_assert_cmpint(knext_rows(o, tsn, U_T_TABLE, u), ==, 11);
    g_assert_cmpuint(u[10], ==, 0x0000000100001203ull);
    n = get(o, tsn, u[10], 1, 1);
    g_assert_cmpmem(gcol(n, 1)->p, gcol(n, 1)->len, "KPIOPolicies", 12);
    g_assert_cmpint(knext_rows(o, tsn, 0x0000000600000000ull, u), ==, 6);
    n = get(o, tsn, M_GET, 1, 1);
    g_assert_cmpmem(gcol(n, 1)->p, gcol(n, 1)->len, "Get", 3);
    g_assert_cmpint(knext_rows(o, tsn, 0x0000000300000000ull, u), ==, 1);
    n = get(o, tsn, u[0], 2, 2);
    g_assert_cmpmem(gcol(n, 2)->p, gcol(n, 2)->len, "Base", 4);
    g_assert_cmpint(knext_rows(o, tsn, U_T_ACE, u), ==, 18);
    /* ACE rows: Admins only, by ACE_ACE_Get_All */
    g_assert_cmpuint(reply_status(get(o, tsn, ace_kek_get, 0, 4)), ==, 1);
    g_assert_cmpuint(reply_status(get(o, tsn, U_LSP_ADM1, 5, 5)), ==, 1);
    eos(o, tsn);

    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    n = get(o, tsn, ace_kek_get, 0, 4);
    g_assert_cmpuint(reply_status(n), ==, 0);
    v = gcol(n, 3);
    g_assert_cmpuint(uid_of(&v[3]), ==, U_ADMINS);
    v = gcol(n, 4);
    g_assert_cmpuint(v[1].val, ==, 0);
    g_assert_cmpuint(v[2].val, ==, 3);
    g_assert_cmpuint(v[5].val, ==, 6);
    g_assert_cmpuint(v[6].val, ==, 0xF1);
    /* only four ACEs take a new BooleanExpr, from this SP only */
    g_assert_cmpuint(expr_set(o, tsn, ace_kek_get, any, 1, 1), ==, 0x01);
    g_assert_cmpuint(expr_set(o, tsn, ace_auth_get, users, 1, 1), ==, 0x0C);
    g_assert_cmpuint(expr_set(o, tsn, ace_auth_get, any, 1, 1), ==, 0);
    g_assert_cmpuint(expr_set(o, tsn, ace_get_all, any, 1, 1), ==, 0);
    n = getacl(o, tsn, ace_auth_get, M_SET);
    g_assert_cmpuint(uid_of(&rt[2]), ==, 0x0000000800038001ull);
    eos(o, tsn);

    /* Anybody now reads Authority and ACE rows */
    g_assert_cmpuint(start(o, U_KPIOSP, 0, NULL, &tsn), ==, 0);
    n = get(o, tsn, U_LSP_ADM1, 5, 5);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(gcol(n, 5)->val, ==, 1);
    n = get(o, tsn, ace_auth_get, 3, 3);
    g_assert_cmpuint(reply_status(n), ==, 0);
    g_assert_cmpuint(uid_of(&gcol(n, 3)[3]), ==, U_ANYBODY);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 1, NULL, 0, false), ==, 0x01);
    eos(o, tsn);
    g_free(o);
}

static FemuOpalIf clr_req(FemuOpal *o, uint16_t comid, uint32_t ext,
                          uint32_t code, uint32_t nsid, uint16_t tag,
                          uint32_t len)
{
    uint8_t m[16] = { 0 };

    set32(m, ext);
    set32(m + 4, code);
    m[8] = tag >> 8;
    m[9] = tag;
    return femu_opal_send_ns(o, 2, comid, nsid, m, len);
}

static FemuOpalIf clr(FemuOpal *o, uint16_t comid, uint32_t code,
                      uint32_t nsid, uint16_t tag)
{
    return clr_req(o, comid, (uint32_t)comid << 16, code, nsid, tag, 16);
}

/* the payload status of a Clear response, or -1: "No Response Available" */
static int clr_st(FemuOpal *o, uint16_t comid, uint32_t code)
{
    uint8_t r[32];

    memset(r, 0, sizeof(r));
    g_assert_cmpint(femu_opal_recv(o, 2, comid, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    if (be16(r + 10) == 0) {
        g_assert_cmpuint(be32(r + 4), ==, 0);
        return -1;
    }
    g_assert_cmpuint(be32(r), ==, (uint32_t)comid << 16);
    g_assert_cmpuint(be32(r + 4), ==, code);
    g_assert_cmpuint(be16(r + 10), ==, 4);
    return be32(r + 12);
}

/* Clear Single MEK and Clear All MEKs (KPIO 3.2.4, 3.2.5) */
static void test_kpio_clear(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    const uint16_t K = FEMU_OPAL_COMID_KMIP;
    const uint16_t C = FEMU_OPAL_COMID;
    const uint32_t ALL = 0xFFFFFFFFu;
    uint32_t tsn;

    /* the Opal profile has no Clear and no ComID 0801h */
    s2_init(o);
    g_assert_cmpint(clr(o, C, 3, 1, 0), ==, FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(clr(o, C, 4, 1, 0), ==, FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(clr(o, K, 4, 1, 0), ==, FEMU_OPAL_IF_INVALID);

    /* an inactive KPIO SP: Operation Denied, then no response */
    kpio_init(o, 3, 8);
    g_assert_cmpint(clr(o, K, 3, 1, 0), ==, FEMU_OPAL_IF_DENIED);
    g_assert_cmpint(clr(o, K, 4, ALL, 0), ==, FEMU_OPAL_IF_DENIED);
    g_assert_cmpint(clr_st(o, K, 3), ==, -1);

    kpio_up(o, 3, 8, &tsn);
    g_assert_cmpuint(kta_set(o, tsn, 0, 4, 1, false), ==, 0);
    g_assert_cmpuint(kta_set(o, tsn, 1, 4, 1, false), ==, 0);
    eos(o, tsn);
    o->kid[0][0] = 1;
    o->kid[0][7] = 2;
    o->kid[1][3] = 3;
    o->kid[2][0] = 4;

    /* Other Invalid Command Parameter: an IF error, no response */
    g_assert_cmpint(clr(o, K, 3, 0, 0), ==, FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(clr(o, K, 3, ALL, 0), ==, FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(clr(o, K, 3, 4, 0), ==, FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(clr(o, K, 4, 0, 0), ==, FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(clr(o, K, 4, 4, 0), ==, FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(clr_req(o, K, K << 16, 3, 1, 7, 9), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(clr_req(o, K, C << 16, 3, 1, 7, 16), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(clr_st(o, K, 3), ==, -1);
    g_assert_cmpuint(o->kid[0][7], ==, 2);

    /* Clear Single: not managed, tag out of range, empty slot, success */
    g_assert_cmpint(clr(o, K, 3, 3, 0), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 3), ==, 4);
    g_assert_cmpint(clr(o, K, 3, 1, 8), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 3), ==, 3);
    g_assert_cmpint(clr(o, K, 3, 1, 1), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 3), ==, 3);
    g_assert_cmpint(clr_req(o, K, K << 16, 3, 1, 7, 10), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(o->kid[0][7], ==, 0);
    g_assert_cmpuint(o->kid[0][0], ==, 1);
    g_assert_cmpuint(o->kid[2][0], ==, 4);
    /* the answer waits on its own ComID, and goes once read */
    g_assert_cmpint(clr_st(o, C, 3), ==, -1);
    g_assert_cmpint(clr_st(o, K, 3), ==, 0);
    g_assert_cmpint(clr_st(o, K, 3), ==, -1);
    /* the Opal ComID carries a Clear too */
    g_assert_cmpint(clr(o, C, 3, 1, 7), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 3), ==, -1);
    g_assert_cmpint(clr(o, C, 3, 1, 7), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, C, 3), ==, 3);

    /* Clear All: not managed, one namespace, every managed namespace */
    g_assert_cmpint(clr(o, K, 4, 3, 0), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 4), ==, 4);
    g_assert_cmpint(clr(o, K, 4, 2, 0), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 4), ==, 0);
    g_assert_cmpuint(o->kid[1][3], ==, 0);
    g_assert_cmpuint(o->kid[0][0], ==, 1);
    o->kid[1][3] = 3;
    g_assert_cmpint(clr(o, K, 4, ALL, 0), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 4), ==, 0);
    g_assert_cmpuint(o->kid[0][0], ==, 0);
    g_assert_cmpuint(o->kid[1][3], ==, 0);
    g_assert_cmpuint(o->kid[2][0], ==, 4);
    o->kid[2][0] = 0;

    /* CmdLocked: the committed policy decides, not a pending Set */
    o->kid[0][2] = 5;
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 1, NULL, 0, true), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 2, NULL, 0, false), ==, 0);
    g_assert_cmpint(clr(o, K, 4, 2, 0), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 4), ==, 0);
    g_assert_cmpuint(o->kid[0][2], ==, 5);
    g_assert_cmpuint(et_st(o, tsn, 0), ==, 0);
    g_assert_cmpint(clr(o, K, 3, 1, 2), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 3), ==, 2);
    g_assert_cmpint(clr(o, K, 3, 1, 3), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 3), ==, 3);
    g_assert_cmpint(clr(o, K, 4, 1, 0), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 4), ==, 2);
    g_assert_cmpint(clr(o, K, 4, ALL, 0), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_st(o, K, 4), ==, 2);
    g_assert_cmpuint(o->kid[0][2], ==, 5);
    eos(o, tsn);
    g_free(o);
}

/* the KPIO SP after TCG resets (KPIO 3.2.3, 4.3.5.1.9, 4.3.5.3.6, 5.6.1) */
static void test_kpio_resets(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    static const int lor03[] = { 0, 3, -1 };
    uint8_t z[8] = { 0 };
    uint32_t tsn;

    kpio_up(o, 2, 4, &tsn);
    /* KEK1: lock on both resets; KEK2: power only, lock not enabled */
    g_assert_cmpuint(set(o, tsn, U_KEK(0), 3, NULL, 1, false), ==, 0);
    g_assert_cmpuint(resets_set(o, tsn, U_KEK(0), 5, lor03), ==, 0);
    g_assert_cmpuint(resets_set(o, tsn, U_KEK(1), 5, lor03), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 6, NULL, 1, false), ==, 0);
    g_assert_cmpuint(resets_set(o, tsn, U_KPOL, 8, lor03), ==, 0);
    g_assert_cmpuint(kta_set(o, tsn, 0, 4, 1, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpuint(start(o, U_ADMINSP, U_SID, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_TPERINFO, 8, NULL, 1, false), ==, 0);
    eos(o, tsn);
    o->kid[0][1] = 7;

    /* TPER_RESET: the enabled locks close, MEK slots stay */
    g_assert_cmpint(femu_opal_send(o, 2, 4, z, 8), ==, FEMU_OPAL_IF_GOOD);
    g_assert_true(o->sp.kpio.kek[0].al);
    g_assert_false(o->sp.kpio.kek[1].al);
    g_assert_true(o->sp.kpio.ifl);
    g_assert_cmpuint(o->kid[0][1], ==, 7);

    /* the host opens the locks, then a Power Cycle */
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KEK(0), 4, NULL, 0, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 7, NULL, 0, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 6, NULL, 0, false), ==, 0);
    eos(o, tsn);
    o->kek[0].len = 32;
    femu_opal_power_cycle(o);
    g_assert_true(o->sp.kpio.kek[0].al);
    g_assert_false(o->sp.kpio.kek[1].al);
    g_assert_false(o->sp.kpio.ifl);
    g_assert_cmpuint(o->kid[0][1], ==, 0);
    g_assert_cmpuint(o->kek[0].len, ==, 32);
    g_assert_cmpuint(o->sp.kpio.life, ==, 0x09);

    /* a Hardware Reset keeps the MEK slots */
    o->kid[0][1] = 7;
    femu_opal_hw_reset(o);
    g_assert_cmpuint(o->kid[0][1], ==, 7);
    g_free(o);
}

/* ---- Protocol 03h: a KMIP request builder and the AN messages ---- */

/* one Import item of a built request */
typedef struct KmB {
    const char *uid;
    uint32_t role;              /* 0Bh KEK, 03h DEK */
    uint32_t len;               /* Cryptographic Length; 0: 256 */
    uint64_t row;               /* KEK: the KeyEncryptionKey row UID */
    uint32_t ns;                /* DEK */
    uint32_t tag;
    uint32_t link;              /* DEK: 10Ah or 10Bh; 0: no Link */
    const char *linked;
    const uint8_t *key;         /* 32 plaintext or 40 wrapped bytes */
    const char *wrap;           /* NULL: plaintext */
    uint32_t op;                /* 0: Import */
    bool replace;               /* Replace Existing True */
    uint32_t kb_len;            /* Algorithm and Length in the Key Block */
    uint32_t enc;               /* Encoding Option; 0: absent */
    bool noqf;                  /* a Query with no Query Function */
} KmB;

/* the Request Header of a built request */
typedef struct KmH {
    uint32_t maj;               /* 0: 2.1 */
    uint32_t min;
    int count;                  /* -1: the item count */
    uint32_t beco;              /* 0: absent */
    bool order;                 /* Batch Order Option True */
    bool noid;                  /* no Unique Batch Item ID */
    bool dupid;                 /* every item has ID 1 */
    uint32_t idlen;             /* 0: 1 byte */
    uint32_t maxrsp;            /* Maximum Response Size; 0: absent */
} KmH;

static void kb_attr(FemuKmipEnc *e, const char *name)
{
    femu_kmip_open(e, FEMU_KMIP_T_ATTRIBUTE);
    femu_kmip_put_text(e, FEMU_KMIP_T_VENDOR_ID, "TCG-SWG", 7);
    femu_kmip_put_text(e, FEMU_KMIP_T_ATTR_NAME, name, strlen(name));
}

static void kb_item(FemuKmipEnc *e, const KmH *h, int id, const KmB *k)
{
    uint8_t idb[128] = { h->dupid ? 1 : id };
    uint8_t row[8];

    femu_kmip_open(e, FEMU_KMIP_T_BATCH_ITEM);
    femu_kmip_put_enum(e, FEMU_KMIP_T_OPERATION, k->op ? k->op : 0x2A);
    if (!h->noid) {
        femu_kmip_put_bytes(e, FEMU_KMIP_T_BATCH_ITEM_ID, idb,
                            h->idlen ? h->idlen : 1);
    }
    femu_kmip_open(e, FEMU_KMIP_T_REQ_PAYLOAD);
    if (k->op) {
        if (k->op == 0x18 && !k->noqf) {
            femu_kmip_put_enum(e, FEMU_KMIP_T_QUERY_FUNCTION, 1);
            femu_kmip_put_enum(e, FEMU_KMIP_T_QUERY_FUNCTION, 2);
        }
        femu_kmip_close(e);
        femu_kmip_close(e);
        return;
    }
    femu_kmip_put_text(e, FEMU_KMIP_T_UNIQUE_ID, k->uid, strlen(k->uid));
    femu_kmip_put_enum(e, FEMU_KMIP_T_OBJECT_TYPE, 2);
    if (k->replace) {
        femu_kmip_put_u64(e, 0x420124, FEMU_KMIP_BOOL, 1);
    }
    femu_kmip_open(e, FEMU_KMIP_T_ATTRIBUTES);
    femu_kmip_open(e, FEMU_KMIP_T_CRYPTO_PARAMS);
    femu_kmip_put_enum(e, FEMU_KMIP_T_KEY_ROLE, k->role);
    femu_kmip_put_enum(e, FEMU_KMIP_T_CRYPTO_ALG, 3);
    femu_kmip_put_int(e, FEMU_KMIP_T_CRYPTO_LEN, k->len ? k->len : 256);
    femu_kmip_close(e);
    if (k->role == 0x0B) {
        for (int i = 0; i < 8; i++) {
            row[i] = k->row >> (56 - 8 * i);
        }
        kb_attr(e, "UID");
        femu_kmip_put_bytes(e, FEMU_KMIP_T_ATTR_VALUE, row, 8);
        femu_kmip_close(e);
    } else {
        kb_attr(e, "NamespaceID");
        femu_kmip_put_int(e, FEMU_KMIP_T_ATTR_VALUE, k->ns);
        femu_kmip_close(e);
        kb_attr(e, "KeyTag");
        femu_kmip_put_int(e, FEMU_KMIP_T_ATTR_VALUE, k->tag);
        femu_kmip_close(e);
        if (k->link) {
            femu_kmip_open(e, FEMU_KMIP_T_LINK);
            femu_kmip_put_enum(e, FEMU_KMIP_T_LINK_TYPE, k->link);
            femu_kmip_put_text(e, FEMU_KMIP_T_LINKED_ID, k->linked,
                               strlen(k->linked));
            femu_kmip_close(e);
        }
    }
    femu_kmip_close(e);
    femu_kmip_open(e, FEMU_KMIP_T_SYMMETRIC_KEY);
    femu_kmip_open(e, FEMU_KMIP_T_KEY_BLOCK);
    femu_kmip_put_enum(e, FEMU_KMIP_T_KEY_FORMAT, 1);
    if (!k->wrap) {
        femu_kmip_open(e, FEMU_KMIP_T_KEY_VALUE);
        femu_kmip_put_bytes(e, FEMU_KMIP_T_KEY_MATERIAL, k->key, 32);
        femu_kmip_close(e);
    } else {
        femu_kmip_put_bytes(e, FEMU_KMIP_T_KEY_VALUE, k->key, 40);
        if (k->kb_len) {
            femu_kmip_put_enum(e, FEMU_KMIP_T_CRYPTO_ALG, 3);
            femu_kmip_put_int(e, FEMU_KMIP_T_CRYPTO_LEN, k->kb_len);
        }
        femu_kmip_open(e, FEMU_KMIP_T_KEY_WRAP_DATA);
        femu_kmip_put_enum(e, FEMU_KMIP_T_WRAP_METHOD, 1);
        femu_kmip_open(e, FEMU_KMIP_T_ENC_KEY_INFO);
        femu_kmip_put_text(e, FEMU_KMIP_T_UNIQUE_ID, k->wrap, strlen(k->wrap));
        femu_kmip_open(e, FEMU_KMIP_T_CRYPTO_PARAMS);
        femu_kmip_put_enum(e, FEMU_KMIP_T_CRYPTO_ALG, 3);
        femu_kmip_put_enum(e, FEMU_KMIP_T_BLOCK_MODE, 0x0D);
        femu_kmip_close(e);
        femu_kmip_close(e);
        if (k->enc) {
            femu_kmip_put_enum(e, 0x4200A3, k->enc);
        }
        femu_kmip_close(e);
    }
    femu_kmip_close(e);
    femu_kmip_close(e);
    femu_kmip_close(e);
    femu_kmip_close(e);
}

static uint32_t kb_msg(uint8_t *out, const KmH *h, const KmB *k, int n)
{
    FemuKmipEnc e;

    femu_kmip_enc_init(&e, out, FEMU_OPAL_BUF - 20);
    femu_kmip_open(&e, FEMU_KMIP_T_REQ_MESSAGE);
    femu_kmip_open(&e, FEMU_KMIP_T_REQ_HEADER);
    femu_kmip_open(&e, FEMU_KMIP_T_PROTO_VERSION);
    femu_kmip_put_int(&e, FEMU_KMIP_T_PROTO_MAJOR, h->maj ? h->maj : 2);
    femu_kmip_put_int(&e, FEMU_KMIP_T_PROTO_MINOR, h->maj ? h->min : 1);
    femu_kmip_close(&e);
    if (h->maxrsp) {
        femu_kmip_put_int(&e, 0x420050, h->maxrsp);
    }
    if (h->beco) {
        femu_kmip_put_enum(&e, 0x42000E, h->beco);
    }
    if (h->order) {
        femu_kmip_put_u64(&e, FEMU_KMIP_T_BATCH_ORDER, FEMU_KMIP_BOOL, 1);
    }
    femu_kmip_put_int(&e, FEMU_KMIP_T_BATCH_COUNT,
                      h->count < 0 ? n : h->count);
    femu_kmip_close(&e);
    for (int i = 0; i < n; i++) {
        kb_item(&e, h, i + 1, &k[i]);
    }
    femu_kmip_close(&e);
    g_assert_false(e.overflow);
    return e.len;
}

static FemuOpalIf km_tx(FemuOpal *o, const uint8_t *msg, uint32_t n)
{
    static uint8_t b[FEMU_OPAL_BUF];

    memset(b, 0, 20);
    b[4] = 0x08;
    b[5] = 0x01;
    set32(b + 16, n);
    memcpy(b + 20, msg, n);
    return femu_opal_send(o, 3, FEMU_OPAL_COMID_KMIP, b, 20 + n);
}

/* the response of the last request: its TTLV in @r, its length back */
static uint32_t km_rx(FemuOpal *o, uint8_t *r)
{
    static uint8_t b[FEMU_OPAL_BUF];
    uint32_t n;

    memset(b, 0, sizeof(b));
    g_assert_cmpint(femu_opal_recv(o, 3, FEMU_OPAL_COMID_KMIP, b, sizeof(b)),
                    ==, FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    g_assert_cmpuint(be16(b + 4), ==, FEMU_OPAL_COMID_KMIP);
    n = be32(b + 16);
    memcpy(r, b + 20, n);
    return n;
}

/*
 * Send @n bytes of KMIP, read the response, and give the Result Reason of
 * each Batch Item (0: success) in @rs. Returns the item count.
 */
static int km_xchg(FemuOpal *o, const uint8_t *msg, uint32_t n, uint32_t *rs)
{
    static FemuKmipMsg m;
    static uint8_t r[FEMU_OPAL_BUF];
    uint32_t v;
    int hdr;
    int k;
    int b;

    g_assert_cmpint(km_tx(o, msg, n), ==, FEMU_OPAL_IF_GOOD);
    n = km_rx(o, r);
    g_assert_cmpint(femu_kmip_parse(&m, r, n), ==, FEMU_KMIP_OK);
    g_assert_cmphex(m.it[0].tag, ==, FEMU_KMIP_T_RSP_MESSAGE);
    for (k = 0; (b = femu_kmip_child(&m, 0, FEMU_KMIP_T_BATCH_ITEM, k)) >= 0;
         k++) {
        uint32_t st;

        g_assert_true(femu_kmip_u32(&m, femu_kmip_child(&m, b,
                                    FEMU_KMIP_T_RESULT_STATUS, 0),
                                    FEMU_KMIP_ENUM, &st));
        rs[k] = 0;
        if (st) {
            g_assert_true(femu_kmip_u32(&m, femu_kmip_child(&m, b,
                                        FEMU_KMIP_T_RESULT_REASON, 0),
                                        FEMU_KMIP_ENUM, &rs[k]));
            g_assert_cmpint(femu_kmip_child(&m, b, FEMU_KMIP_T_RSP_PAYLOAD,
                                            0), <, 0);
        }
    }
    hdr = femu_kmip_child(&m, 0, FEMU_KMIP_T_RSP_HEADER, 0);
    g_assert_true(femu_kmip_u32(&m, femu_kmip_child(&m, hdr,
                                FEMU_KMIP_T_BATCH_COUNT, 0),
                                FEMU_KMIP_INT, &v));
    g_assert_cmpuint(v, ==, k);
    return k;
}

#define AN_KEK1_UID "c51a6ce0-e11c-4320-80c2-f1f270d2368e"
#define AN_MEK1_UID "dbf8d112-cd66-424a-a3e9-d5e1ae131fc7"
#define AN_MEK2_UID "7f3afd46-4bb0-4724-a1de-d5304f3b1301"

static void an_kek1(uint8_t *k)
{
    for (int i = 0; i < 32; i++) {
        k[i] = i;
    }
}

/* the two wrapped halves of the AN MEK (AN 3.4.6.2) */
static void an_mek(uint8_t w[2][40], uint8_t first0, uint8_t first1)
{
    uint8_t kek[32];
    uint8_t h[32];

    an_kek1(kek);
    for (int b = 0; b < 2; b++) {
        static const uint8_t pre[16] = {
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        };

        memcpy(h, pre, 16);
        for (int i = 0; i < 16; i++) {
            h[16 + i] = i;
        }
        h[0] = b ? first1 : first0;
        g_assert_true(femu_aes_kw_wrap(kek, 32, h, 32, w[b]));
    }
}

static void an_mek_items(KmB *k, uint8_t w[2][40])
{
    k[0] = (KmB) { .uid = AN_MEK1_UID, .role = 3, .ns = 1, .tag = 1,
                   .link = 0x10B, .linked = AN_MEK2_UID, .key = w[0],
                   .wrap = AN_KEK1_UID };
    k[1] = (KmB) { .uid = AN_MEK2_UID, .role = 3, .ns = 1, .tag = 1,
                   .link = 0x10A, .linked = AN_MEK1_UID, .key = w[1],
                   .wrap = AN_KEK1_UID };
}

/* a KPIO SP with KEK1 = the AN plaintext key, namespace 1 managed */
static void km_setup(FemuOpal *o, uint8_t rows, uint16_t tags)
{
    const uint64_t kek1[] = { 0x0000120200010001ull };
    uint32_t rs[4];
    uint32_t tsn;

    kpio_up(o, rows, tags, &tsn);
    g_assert_cmpuint(kta_set(o, tsn, 0, 4, 1, false), ==, 0);
    g_assert_cmpuint(uids_set(o, tsn, U_KTA(0), 6, kek1, 1), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(km_xchg(o, an_kek_plain_req, sizeof(an_kek_plain_req),
                            rs), ==, 1);
    g_assert_cmpuint(rs[0], ==, 0);
}

/* the AN flow end to end; each response matches the AN bytes */
static void test_kpio_kmip_an(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    static uint8_t m[FEMU_OPAL_BUF];
    static uint8_t r[FEMU_OPAL_BUF];
    const uint64_t kek12[] = { 0x0000120200010001ull, 0x0000120200010002ull };
    uint8_t info[16] = { 0 };
    uint8_t w[2][40];
    uint8_t key[32];
    KmB k[2];
    KmH h = { .count = -1 };
    uint32_t rs[4];
    uint64_t kid;
    uint32_t tsn;
    uint32_t n;

    /* the builder gives the AN bytes */
    an_kek1(key);
    k[0] = (KmB) { .uid = AN_KEK1_UID, .role = 0x0B,
                   .row = 0x0000120200010001ull, .key = key };
    n = kb_msg(m, &h, k, 1);
    g_assert_cmpmem(m, n, an_kek_plain_req, sizeof(an_kek_plain_req));
    an_mek(w, 0xa0, 0x00);
    an_mek_items(k, w);
    h.order = true;
    n = kb_msg(m, &h, k, 2);
    g_assert_cmpmem(m, n, an_mek_req, sizeof(an_mek_req));

    /* no Protocol 03h in the Opal profile, or before Activate */
    s2_init(o);
    g_assert_cmpint(km_tx(o, m, n), ==, FEMU_OPAL_IF_INVALID);
    kpio_init(o, 1, 4);
    g_assert_cmpint(km_tx(o, m, n), ==, FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_recv(o, 3, FEMU_OPAL_COMID_KMIP, r, 64), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(femu_opal_recv(o, 0, 0, info, sizeof(info)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(info[7], ==, 4);
    g_assert_cmpuint(info[11], ==, 3);

    /* AN 3.4.2: plaintext KEK1 */
    kpio_up(o, 1, 4, &tsn);
    g_assert_cmpuint(kta_set(o, tsn, 0, 4, 1, false), ==, 0);
    g_assert_cmpuint(uids_set(o, tsn, U_KTA(0), 6, kek12, 1), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(femu_opal_send(o, 3, FEMU_OPAL_COMID, m, 64), ==,
                    FEMU_OPAL_IF_INVALID);
    g_assert_cmpint(km_tx(o, an_kek_plain_req, sizeof(an_kek_plain_req)), ==,
                    FEMU_OPAL_IF_GOOD);
    n = km_rx(o, r);
    g_assert_cmpmem(r, n, an_kek_plain_rsp, sizeof(an_kek_plain_rsp));
    g_assert_cmpuint(o->kek[0].len, ==, 32);
    g_assert_cmpmem(o->kek[0].key, 32, key, 32);
    g_assert_cmpmem(o->kek[0].uid, o->kek[0].uid_len, AN_KEK1_UID, 36);

    /* AN 3.4.6: the MEK; the same MEK again gives the same key id */
    g_assert_cmpint(km_tx(o, an_mek_req, sizeof(an_mek_req)), ==,
                    FEMU_OPAL_IF_GOOD);
    n = km_rx(o, r);
    g_assert_cmpmem(r, n, an_mek_rsp, sizeof(an_mek_rsp));
    kid = o->kid[0][1];
    g_assert_cmpuint(kid, !=, 0);
    g_assert_cmpint(clr(o, FEMU_OPAL_COMID_KMIP, 3, 1, 1), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(o->kid[0][1], ==, 0);
    g_assert_cmpint(km_tx(o, an_mek_req, sizeof(an_mek_req)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(km_rx(o, r), >, 0);
    g_assert_cmpuint(o->kid[0][1], ==, kid);
    /* another MEK gives another key id; Key1 and Key2 are not symmetric */
    an_mek(w, 0x00, 0xa0);
    an_mek_items(k, w);
    n = kb_msg(m, &h, k, 2);
    g_assert_cmpint(km_tx(o, m, n), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(km_rx(o, r), >, 0);
    g_assert_cmpuint(o->kid[0][1], !=, kid);
    g_assert_cmpuint(o->kid[0][1], !=, 0);

    /* AN 3.4.3: KEK1 wrapped by KEK1 takes a new KMIP identifier */
    g_assert_cmpint(km_tx(o, an_kek1_new_req, sizeof(an_kek1_new_req)), ==,
                    FEMU_OPAL_IF_GOOD);
    n = km_rx(o, r);
    g_assert_cmpmem(r, n, an_kek1_new_rsp, sizeof(an_kek1_new_rsp));
    g_assert_cmphex(o->kek[0].key[0], ==, 0xAB);
    g_assert_cmpmem(o->kek[0].uid, o->kek[0].uid_len,
                    "aff7a01b-7a5d-4d0f-a3d3-e6a9fd8020b6", 36);

    /* AN 3.4.4: KEK2 wrapped by KEK1, once KEK2 allows KEK1 */
    kpio_up(o, 2, 4, &tsn);
    eos(o, tsn);
    g_assert_cmpint(km_tx(o, an_kek_plain_req, sizeof(an_kek_plain_req)), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(km_rx(o, r), >, 0);
    g_assert_cmpint(km_xchg(o, an_kek2_req, sizeof(an_kek2_req), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x0C);
    g_assert_cmpuint(o->kek[1].len, ==, 0);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(uids_set(o, tsn, U_KEK(1), 6, kek12, 2), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(km_tx(o, an_kek2_req, sizeof(an_kek2_req)), ==,
                    FEMU_OPAL_IF_GOOD);
    n = km_rx(o, r);
    g_assert_cmpmem(r, n, an_kek2_rsp, sizeof(an_kek2_rsp));
    g_assert_cmphex(o->kek[1].key[0], ==, 0xDE);
    g_free(o);
}

/* the Result Reasons of Protocol 03h (design section 20) */
static void test_kpio_kmip_rules(void)
{
    FemuOpal *o = g_new(FemuOpal, 1);
    static uint8_t m[FEMU_OPAL_BUF];
    static uint8_t r[FEMU_OPAL_BUF];
    const uint64_t kek1[] = { 0x0000120200010001ull };
    const uint64_t K1 = 0x0000120200010001ull;
    uint8_t key[32];
    uint8_t bad[40];
    uint8_t w[2][40];
    uint8_t hdr[64];
    uint32_t rs[8];
    uint32_t tsn;
    uint32_t n;
    KmB k[5];
    KmH h = { .count = -1 };
    int i;

    km_setup(o, 2, 4);
    an_kek1(key);
    an_mek(w, 0xa0, 0x00);

    /* message checks: every listed item gets the reason */
    g_assert_cmpint(km_xchg(o, (const uint8_t *)"\x42\x00\x78\x01\0\0\0\0",
                            8, rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x04);
    memcpy(m, "\x42\x00\x78\x02\0\0\0\x04\0\0\0\x01\0\0\0\0", 16);
    g_assert_cmpint(km_xchg(o, m, 16, rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x04);
    for (i = 0; i < 5; i++) {
        k[i] = (KmB) { .uid = "x", .op = 0x1E };
    }
    h.count = 3;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[1], ==, 0x04);
    h.count = -1;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 0), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x04);
    /* item faults fail their item only: no ID, a repeated or long ID */
    h.beco = 1;
    h.noid = true;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[0] & rs[1], ==, 0x04);
    h.noid = false;
    h.dupid = true;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[0], ==, 0);
    g_assert_cmphex(rs[1], ==, 0x04);
    h.dupid = false;
    h.idlen = 65;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[1], ==, 0x04);
    h.idlen = 64;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[1], ==, 0);
    h.idlen = 0;
    /* a continuation option needs two items or more */
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x04);
    h.beco = 0;
    h.maj = 1;
    h.min = 4;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[1], ==, 0x3F);
    h.maj = 2;
    h.min = 2;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x3F);
    h.min = 0;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0);
    h.maj = 0;
    h.beco = 3;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[1], ==, 0x08);
    h.beco = 0;
    /* errors list at most H items: 4 bad items, H = 2 */
    h.maj = 1;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 4), rs), ==, 2);
    h.maj = 0;
    /* Maximum Response Size */
    h.maxrsp = 100;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x02);
    h.maxrsp = 400;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0);
    h.maxrsp = 0;
    /* the host limit (2), then the TPer limit (4) */
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[0] | rs[1], ==, 0);
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 3), rs), ==, 2);
    g_assert_cmphex(rs[1], ==, 0x3A);
    o->host.p3_batch = 8;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 4), rs), ==, 4);
    g_assert_cmphex(rs[3], ==, 0);
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 5), rs), ==, 4);
    g_assert_cmphex(rs[3], ==, 0x3A);
    o->host.p3_batch = 2;

    /* Query, Discover Versions, an operation FEMU lacks */
    k[0].op = 0x18;
    k[1].op = 0x0A;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[0], ==, 0);
    g_assert_cmphex(rs[1], ==, 0x05);
    k[0].op = 0x1E;
    k[1].op = 0x1E;

    /* the 03h slot: one request at a time, a short Receive, resets */
    g_assert_cmpint(km_tx(o, m, kb_msg(m, &h, k, 1)), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(km_tx(o, m, kb_msg(m, &h, k, 1)), ==,
                    FEMU_OPAL_IF_SEQUENCE);
    memset(hdr, 0, sizeof(hdr));
    g_assert_cmpint(femu_opal_recv(o, 3, FEMU_OPAL_COMID_KMIP, hdr, 40), ==,
                    FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    g_assert_cmpuint(be32(hdr + 16), ==, 0);
    g_assert_cmpuint(be32(hdr + 8), >, 40);
    g_assert_cmpuint(km_rx(o, r), >, 0);
    g_assert_cmpuint(km_rx(o, r), ==, 0);
    g_assert_cmpint(km_tx(o, m, kb_msg(m, &h, k, 1)), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpint(clr_req(o, FEMU_OPAL_COMID_KMIP, 0x08010000u, 2, 0, 0,
                            8), ==, FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(km_rx(o, r), ==, 0);
    g_assert_cmpint(km_tx(o, m, kb_msg(m, &h, k, 1)), ==, FEMU_OPAL_IF_GOOD);
    femu_opal_power_cycle(o);
    g_assert_cmpuint(km_rx(o, r), ==, 0);
    /* a header that claims more than the transfer */
    memset(hdr, 0, sizeof(hdr));
    hdr[4] = 0x08;
    hdr[5] = 0x01;
    set32(hdr + 16, 45);
    g_assert_cmpint(femu_opal_send(o, 3, FEMU_OPAL_COMID_KMIP, hdr, 64), ==,
                    FEMU_OPAL_IF_INVALID);
    hdr[5] = 0x02;
    set32(hdr + 16, 0);
    g_assert_cmpint(femu_opal_send(o, 3, FEMU_OPAL_COMID_KMIP, hdr, 64), ==,
                    FEMU_OPAL_IF_INVALID);
    hdr[5] = 0x01;
    hdr[7] = 0x01;
    g_assert_cmpint(femu_opal_send(o, 3, FEMU_OPAL_COMID_KMIP, hdr, 64), ==,
                    FEMU_OPAL_IF_INVALID);

    /* KEK import */
    memcpy(bad, w[0], 40);
    k[0] = (KmB) { .uid = "kek2", .role = 0x0B, .row = K1 + 1, .key = key };
    k[1] = k[0];
    k[1].row = K1 + 2;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x2D);
    k[1] = k[0];
    k[1].len = 128;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x2D);
    k[1] = k[0];
    k[1].uid = AN_KEK1_UID;
    k[1].replace = true;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x18);
    /* the same object in its own row needs Replace Existing */
    k[1].row = K1;
    k[1].replace = false;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x18);
    /* a plaintext KEK over a loaded key needs the policy or NULL */
    k[1].replace = true;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x0C);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 5, NULL, 1, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0);
    /* wrapped KEK2: unknown wrap UID, not allowed, bad bytes */
    k[1] = k[0];
    k[1].wrap = "nobody";
    k[1].key = w[0];
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x2C);
    k[1].wrap = AN_KEK1_UID;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x0C);
    k[1].kb_len = 128;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x2D);
    k[1].kb_len = 0;
    k[1].enc = 2;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x12);
    k[1].enc = 1;
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(uids_set(o, tsn, U_KEK(1), 6, kek1, 1), ==, 0);
    eos(o, tsn);
    bad[5] ^= 1;
    k[1].key = bad;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x0A);
    g_assert_cmpuint(o->kek[1].len, ==, 0);
    k[1].key = w[0];
    /* locks: the wrapping KEK, the target KEK, the interface */
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KEK(0), 3, NULL, 1, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KEK(0), 4, NULL, 1, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x0C);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KEK(0), 4, NULL, 0, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KEK(1), 3, NULL, 1, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KEK(1), 4, NULL, 1, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x0C);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KEK(1), 4, NULL, 0, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 6, NULL, 1, false), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 7, NULL, 1, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x0C);
    g_assert_cmpuint(o->kek[1].len, ==, 0);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 7, NULL, 0, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0);
    g_assert_cmpuint(o->kek[1].len, ==, 32);
    /* a KEK with a namespace attribute: the other role's field */
    k[1] = k[0];
    k[1].role = 3;
    k[1].ns = 1;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, &k[1], 1), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x04);

    /* MEK pairs */
    an_mek_items(k, w);
    k[1].linked = "nobody";
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x2D);
    h.beco = 1;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[1], ==, 0x2D);
    h.beco = 0;
    an_mek_items(k, w);
    k[1].tag = 2;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x2D);
    h.beco = 1;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[0] & rs[1], ==, 0x2D);
    an_mek_items(k, w);
    k[0].link = 0;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[0], ==, 0x04);
    g_assert_cmphex(rs[1], ==, 0x2D);
    for (i = 0; i < 4; i++) {
        static const uint32_t ns[] = { 3, 2, 1, 1 };
        static const uint32_t tag[] = { 0, 0, 4, 0x80000000u };
        static const uint32_t want[] = { 0x2D, 0x0C, 0x2D, 0x2D };

        an_mek_items(k, w);
        k[0].ns = k[1].ns = ns[i];
        k[0].tag = k[1].tag = tag[i];
        g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
        g_assert_cmphex(rs[0], ==, want[i]);
        g_assert_cmphex(rs[1], ==, want[i]);
    }
    h.beco = 0;
    /* a bad second half keeps the old slot */
    an_mek_items(k, w);
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmpuint(o->kid[0][1], !=, 0);
    n = o->kid[0][1];
    k[1].key = bad;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[0] & rs[1], ==, 0x0A);
    g_assert_cmpuint((uint32_t)o->kid[0][1], ==, n);
    /* a locked injection interface refuses the pair (Operation Denied) */
    k[1].key = w[1];
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 7, NULL, 1, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[0], ==, 0x0C);
    g_assert_cmphex(rs[1], ==, 0x0C);
    g_assert_cmpuint((uint32_t)o->kid[0][1], ==, n);
    g_assert_cmpuint(start(o, U_KPIOSP, U_LSP_ADM1, "MSID-1", &tsn), ==, 0);
    g_assert_cmpuint(set(o, tsn, U_KPOL, 7, NULL, 0, false), ==, 0);
    eos(o, tsn);
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[0] | rs[1], ==, 0);

    /* a Query needs a Query Function; an MEK half is never plaintext */
    h.beco = 1;
    k[0] = (KmB) { .uid = "x", .op = 0x18, .noqf = true };
    k[1] = (KmB) { .uid = "x", .op = 0x18 };
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[0], ==, 0x04);
    g_assert_cmphex(rs[1], ==, 0);
    an_mek_items(k, w);
    k[0].wrap = NULL;
    k[0].key = key;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[0], ==, 0x04);
    g_assert_cmphex(rs[1], ==, 0x2D);

    /* items run in order: a failed item between the halves of a pair */
    o->host.p3_batch = 3;
    an_mek(w, 0x11, 0x22);
    an_mek_items(k, w);
    k[2] = k[1];
    k[1] = (KmB) { .uid = "kek9", .role = 0x0B, .row = K1 + 1, .key = w[0],
                   .wrap = "nobody" };
    n = o->kid[0][1];
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 3), rs), ==, 3);
    g_assert_cmphex(rs[0], ==, 0);
    g_assert_cmphex(rs[1], ==, 0x2C);
    g_assert_cmphex(rs[2], ==, 0);
    g_assert_cmpuint((uint32_t)o->kid[0][1], !=, n);
    n = o->kid[0][1];
    an_mek(w, 0x33, 0x44);
    h.beco = 0;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 3), rs), ==, 2);
    g_assert_cmphex(rs[0], ==, 0x2D);
    g_assert_cmphex(rs[1], ==, 0x2C);
    g_assert_cmpuint((uint32_t)o->kid[0][1], ==, n);
    o->host.p3_batch = 2;

    /* Stop (the default) and Continue after a failed first unit */
    k[0] = (KmB) { .uid = "kek2", .role = 0x0B, .row = K1 + 3, .key = key };
    k[1] = (KmB) { .uid = "x", .op = 0x1E };
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0x2D);
    h.beco = 1;
    g_assert_cmpint(km_xchg(o, m, kb_msg(m, &h, k, 2), rs), ==, 2);
    g_assert_cmphex(rs[1], ==, 0);
    g_free(o);
}

/* send Properties with host values @names = @vals; decode the reply */
static int props_xchg(FemuOpal *o, const char *const *names,
                      const uint32_t *vals, int cnt, FemuOpalTok *t)
{
    static uint8_t p[512];
    static uint8_t s[FEMU_OPAL_BUF];
    static uint8_t r[FEMU_OPAL_BUF];
    FemuOpalEnc e = { .buf = p, .cap = sizeof(p) };
    int i;

    memcpy(p, props_call, 19);
    e.len = 19;
    femu_opal_enc_ctrl(&e, 0xF0);
    if (cnt) {
        femu_opal_enc_ctrl(&e, 0xF2);
        femu_opal_enc_uint(&e, 0);
        femu_opal_enc_ctrl(&e, 0xF0);
        for (i = 0; i < cnt; i++) {
            femu_opal_enc_ctrl(&e, 0xF2);
            femu_opal_enc_bytes(&e, names[i], strlen(names[i]));
            femu_opal_enc_uint(&e, vals[i]);
            femu_opal_enc_ctrl(&e, 0xF3);
        }
        femu_opal_enc_ctrl(&e, 0xF1);
        femu_opal_enc_ctrl(&e, 0xF3);
    }
    femu_opal_enc_ctrl(&e, 0xF1);
    memcpy(p + e.len, props_call + 21, 6);
    e.len += 6;
    g_assert_cmpint(femu_opal_send(o, 1, FEMU_OPAL_COMID, s,
                                   frame(s, p, e.len, FEMU_OPAL_COMID)), ==,
                    FEMU_OPAL_IF_GOOD);
    memset(r, 0, sizeof(r));
    g_assert_cmpint(femu_opal_recv(o, 1, FEMU_OPAL_COMID, r, sizeof(r)), ==,
                    FEMU_OPAL_IF_GOOD);
    femu_opal_consume(o);
    assert_status_ok(r);
    return femu_opal_decode(r + 56, be32(r + 52), t, FEMU_OPAL_MAX_TOKS);
}

/* the value of @name in the TPer list (@host false) or host list; -1 */
static int64_t prop_val(const FemuOpalTok *t, int n, bool host,
                        const char *name)
{
    bool in_host = false;
    int i;

    for (i = 0; i + 2 < n; i++) {
        if (t[i].type == FEMU_OPAL_TOK_CTRL && t[i].val == 0xF2 &&
            t[i + 1].type == FEMU_OPAL_TOK_UINT && t[i + 1].val == 0) {
            in_host = true;
        }
        if (in_host == host && t[i].type == FEMU_OPAL_TOK_BYTES &&
            t[i].len == strlen(name) && !memcmp(t[i].p, name, t[i].len)) {
            return t[i + 1].val;
        }
    }
    return -1;
}

/* the Protocol 03h properties (KPIO 4.1.1.1) */
static void test_kpio_p3_props(void)
{
    static const char *const names[] = {
        "Protocol3MaxPayloadSize", "Protocol3MaxKmipBatchItems",
    };
    FemuOpal *o = g_new(FemuOpal, 1);
    FemuOpalTok *t = g_new(FemuOpalTok, FEMU_OPAL_MAX_TOKS);
    uint32_t v[2] = { 4096, 3 };
    uint8_t m[8] = { 0 };
    int n;

    /* an Opal device neither reports nor takes them */
    femu_opal_init(o, &cfg);
    n = props_xchg(o, names, v, 2, t);
    g_assert_cmpint(prop_val(t, n, false, names[0]), ==, -1);
    g_assert_cmpint(prop_val(t, n, true, names[1]), ==, -1);
    g_assert_cmpuint(o->host.p3_payload, ==, 2048);
    g_assert_cmpuint(o->host.p3_batch, ==, 2);
    v[0] = 1000;
    v[1] = 1;

    kpio_init(o, 1, 4);
    n = props_xchg(o, NULL, NULL, 0, t);
    g_assert_cmpint(prop_val(t, n, false, names[0]), ==, FEMU_OPAL_BUF);
    g_assert_cmpint(prop_val(t, n, false, names[1]), ==, 4);
    g_assert_cmpint(prop_val(t, n, true, names[0]), ==, -1);
    /* a value below the minimum is raised to it */
    n = props_xchg(o, names, v, 2, t);
    g_assert_cmpint(prop_val(t, n, true, names[0]), ==, 2048);
    g_assert_cmpint(prop_val(t, n, true, names[1]), ==, 2);
    v[0] = 4096;
    v[1] = 3;
    n = props_xchg(o, names, v, 2, t);
    g_assert_cmpint(prop_val(t, n, true, names[0]), ==, 4096);
    g_assert_cmpint(prop_val(t, n, true, names[1]), ==, 3);
    g_assert_cmpuint(o->host.p3_payload, ==, 4096);
    g_assert_cmpuint(o->host.p3_batch, ==, 3);
    /* a Stack Reset on the Opal ComID restores the assumptions */
    set32(m, FEMU_OPAL_COMID << 16);
    set32(m + 4, 2);
    g_assert_cmpint(femu_opal_send(o, 2, FEMU_OPAL_COMID, m, 8), ==,
                    FEMU_OPAL_IF_GOOD);
    g_assert_cmpuint(o->host.p3_payload, ==, 2048);
    g_assert_cmpuint(o->host.p3_batch, ==, 2);
    g_free(t);
    g_free(o);
}

static void test_opal_save_locking(void)
{
    FemuOpalCfg cfg = {
        .lba_size = 512,
        .nlbas = 4096,
        .kpio = false,
    };
    FemuOpal *o = g_new0(FemuOpal, 1);
    FemuOpal *o2 = g_new0(FemuOpal, 1);
    g_autoptr(GByteArray) blob = g_byte_array_new();

    snprintf(cfg.serial, sizeof(cfg.serial), "OPALSAVE000000000001");
    femu_opal_init(o, &cfg);
    o->sp.lsp_life = FEMU_OPAL_LIFE_MANUFACTURED;
    o->sp.mbr_enable = true;
    o->sp.mbr_done = true;
    o->sp.mbr_dor = 1u << FEMU_OPAL_RESET_POWER;
    o->sp.range[1].start = 64;
    o->sp.range[1].len = 128;
    o->sp.range[1].rle = true;
    o->sp.range[1].wle = true;
    o->sp.range[1].rl = false;
    o->sp.range[1].wl = false;
    o->sp.range[1].lor = 1u << FEMU_OPAL_RESET_POWER;
    o->sp.range[1].key = 7;
    o->next_key = 8;
    o->mbr[0] = g_malloc0(FEMU_OPAL_CHUNK);
    o->mbr[0][0] = 0xa5;
    o->ds[0] = g_malloc0(FEMU_OPAL_CHUNK);
    o->ds[0][1] = 0x5a;

    femu_opal_save(o, blob);
    femu_opal_init(o2, &cfg);
    g_assert_null(femu_opal_load(o2, blob->data, blob->len));
    g_assert_cmpuint(o2->sp.lsp_life, ==, FEMU_OPAL_LIFE_MANUFACTURED);
    g_assert_true(o2->sp.mbr_enable);
    g_assert_false(o2->sp.mbr_done);
    g_assert_cmpuint(o2->sp.range[1].start, ==, 64);
    g_assert_cmpuint(o2->sp.range[1].len, ==, 128);
    g_assert_true(o2->sp.range[1].rl);
    g_assert_true(o2->sp.range[1].wl);
    g_assert_cmpuint(o2->sp.range[1].key, ==, 7);
    g_assert_cmpuint(o2->next_key, ==, 8);
    g_assert_nonnull(o2->mbr[0]);
    g_assert_cmphex(o2->mbr[0][0], ==, 0xa5);
    g_assert_nonnull(o2->ds[0]);
    g_assert_cmphex(o2->ds[0][1], ==, 0x5a);

    femu_opal_cleanup(o2);
    femu_opal_cleanup(o);
    g_free(o2);
    g_free(o);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/femu/opal/decode-fixtures", test_decode_fixtures);
    g_test_add_func("/femu/opal/decode-errors", test_decode_errors);
    g_test_add_func("/femu/opal/decode-wide", test_decode_wide);
    g_test_add_func("/femu/opal/properties-abort", test_properties_abort);
    g_test_add_func("/femu/opal/properties-count", test_properties_count);
    g_test_add_func("/femu/opal/encode", test_encode);
    g_test_add_func("/femu/opal/level0", test_level0);
    g_test_add_func("/femu/opal/protocol-list", test_protocol_list);
    g_test_add_func("/femu/opal/comid-state", test_comid_state);
    g_test_add_func("/femu/opal/properties-host", test_properties_host);
    g_test_add_func("/femu/opal/bad-frames", test_bad_frames);
    g_test_add_func("/femu/opal/stack-reset", test_stack_reset);
    g_test_add_func("/femu/opal/s2-ownership", test_s2_ownership);
    g_test_add_func("/femu/opal/s2-linux-eos", test_s2_linux_eos);
    g_test_add_func("/femu/opal/s2-sessions", test_s2_sessions);
    g_test_add_func("/femu/opal/s2-activate-revert",
                    test_s2_activate_revert);
    g_test_add_func("/femu/opal/s2-psid", test_s2_psid);
    g_test_add_func("/femu/opal/s2-transactions", test_s2_transactions);
    g_test_add_func("/femu/opal/s2-block-sid", test_s2_block_sid);
    g_test_add_func("/femu/opal/s2-tper-reset", test_s2_tper_reset);
    g_test_add_func("/femu/opal/s2-methods", test_s2_methods);
    g_test_add_func("/femu/opal/s2-txn-isolation", test_s2_txn_isolation);
    g_test_add_func("/femu/opal/s2-aborts", test_s2_aborts);
    g_test_add_func("/femu/opal/s2-authenticate", test_s2_authenticate);
    g_test_add_func("/femu/opal/s2-tables", test_s2_tables);
    g_test_add_func("/femu/opal/s2-getacl", test_s2_getacl);
    g_test_add_func("/femu/opal/s2-interface", test_s2_interface);
    g_test_add_func("/femu/opal/s3-ranges", test_s3_ranges);
    g_test_add_func("/femu/opal/s3-locks", test_s3_locks);
    g_test_add_func("/femu/opal/s3-genkey", test_s3_genkey);
    g_test_add_func("/femu/opal/s3-users", test_s3_users);
    g_test_add_func("/femu/opal/s3-mbr", test_s3_mbr);
    g_test_add_func("/femu/opal/s3-txn", test_s3_txn);
    g_test_add_func("/femu/opal/s3-rekey", test_s3_rekey);
    g_test_add_func("/femu/opal/s3-revertsp", test_s3_revertsp);
    g_test_add_func("/femu/opal/s3-tables", test_s3_tables);
    g_test_add_func("/femu/opal/s3-bad-tail", test_s3_bad_tail);
    g_test_add_func("/femu/opal/s3-check", test_s3_check);
    g_test_add_func("/femu/opal/s3-ace-set", test_s3_ace_set);
    g_test_add_func("/femu/opal/s3-expr-encoding", test_s3_expr_encoding);
    g_test_add_func("/femu/opal/s3-discovery", test_s3_discovery);
    g_test_add_func("/femu/opal/s3-mbr-reader", test_s3_mbr_reader);
    g_test_add_func("/femu/opal/s3-undo-budget", test_s3_undo_budget);
    g_test_add_func("/femu/opal/s3-resets", test_s3_resets);
    g_test_add_func("/femu/opal/s3-edges", test_s3_edges);
    g_test_add_func("/femu/opal/s3-far-ranges", test_s3_far_ranges);
    g_test_add_func("/femu/opal/s3-hw-reset", test_s3_hw_reset);
    g_test_add_func("/femu/opal/mpa-off", test_mpa_off);
    g_test_add_func("/femu/opal/mpa-tables", test_mpa_tables);
    g_test_add_func("/femu/opal/mpa-methods", test_mpa_methods);
    g_test_add_func("/femu/opal/mpa-bind", test_mpa_bind);
    g_test_add_func("/femu/opal/mpa-txn", test_mpa_txn);
    g_test_add_func("/femu/opal/mpa-deferred", test_mpa_deferred);
    g_test_add_func("/femu/opal/mpa-resets", test_mpa_resets);
    g_test_add_func("/femu/opal/mpa-lock-columns", test_mpa_lock_columns);
    g_test_add_func("/femu/opal/mpa-revert", test_mpa_revert);
    g_test_add_func("/femu/opal/mpa-rekey", test_mpa_rekey);
    g_test_add_func("/femu/opal/mpa-openssl", test_mpa_openssl);
    g_test_add_func("/femu/opal/mpa-rand-fail", test_mpa_rand_fail);
    g_test_add_func("/femu/opal/kpio-level0", test_kpio_level0);
    g_test_add_func("/femu/opal/kpio-ns-level0", test_kpio_ns_level0);
    g_test_add_func("/femu/opal/kpio-block-sid", test_kpio_block_sid);
    g_test_add_func("/femu/opal/kpio-sessions", test_kpio_sessions);
    g_test_add_func("/femu/opal/kpio-drm", test_kpio_drm);
    g_test_add_func("/femu/opal/kpio-activate-revert",
                    test_kpio_activate_revert);
    g_test_add_func("/femu/opal/kpio-tper-revert", test_kpio_tper_revert);
    g_test_add_func("/femu/opal/kpio-sp-get", test_kpio_sp_get);
    g_test_add_func("/femu/opal/kpio-sp-set", test_kpio_sp_set);
    g_test_add_func("/femu/opal/kpio-effects", test_kpio_effects);
    g_test_add_func("/femu/opal/kpio-cfg", test_kpio_cfg);
    g_test_add_func("/femu/opal/kpio-admin-rows", test_kpio_admin_rows);
    g_test_add_func("/femu/opal/kpio-log-edges", test_kpio_log_edges);
    g_test_add_func("/femu/opal/kpio-meta", test_kpio_meta);
    g_test_add_func("/femu/opal/kpio-clear", test_kpio_clear);
    g_test_add_func("/femu/opal/kpio-resets", test_kpio_resets);
    g_test_add_func("/femu/opal/kpio-kmip-an", test_kpio_kmip_an);
    g_test_add_func("/femu/opal/kpio-kmip-rules", test_kpio_kmip_rules);
    g_test_add_func("/femu/opal/kpio-p3-props", test_kpio_p3_props);
    g_test_add_func("/femu/opal/steps", test_opal_steps);
    g_test_add_func("/femu/opal/kpio-save", test_kpio_save);
    g_test_add_func("/femu/opal/kpio-save-txn", test_kpio_save_txn);
    g_test_add_func("/femu/opal/kpio-save-bad", test_kpio_save_bad);
    g_test_add_func("/femu/opal/kpio-save-total", test_kpio_save_total);
    g_test_add_func("/femu/opal/save-locking", test_opal_save_locking);
    return g_test_run();
}
