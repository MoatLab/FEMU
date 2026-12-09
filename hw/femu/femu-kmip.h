/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * FEMU KMIP subset for TCG Key Per I/O (KPIO SSC 1.00, 5.4): a bounded
 * TTLV decoder and encoder (KMIP 2.0, 9.1) and AES key wrap (RFC 3394).
 * The code is for emulation only: it is not constant time.
 */

#ifndef FEMU_KMIP_H
#define FEMU_KMIP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* TTLV item types (KMIP 2.0, 9.1.1.2) */
enum {
    FEMU_KMIP_STRUCT = 0x01,
    FEMU_KMIP_INT = 0x02,
    FEMU_KMIP_LONG = 0x03,
    FEMU_KMIP_BIGINT = 0x04,
    FEMU_KMIP_ENUM = 0x05,
    FEMU_KMIP_BOOL = 0x06,
    FEMU_KMIP_TEXT = 0x07,
    FEMU_KMIP_BYTES = 0x08,
    FEMU_KMIP_TIME = 0x09,
    FEMU_KMIP_INTERVAL = 0x0A,
};

/* the tags the KPIO subset uses (KMIP 2.0, 9.1.3.1) */
enum {
    FEMU_KMIP_T_ATTRIBUTE = 0x420008,
    FEMU_KMIP_T_ATTR_NAME = 0x42000A,
    FEMU_KMIP_T_ATTR_VALUE = 0x42000B,
    FEMU_KMIP_T_BATCH_COUNT = 0x42000D,
    FEMU_KMIP_T_BATCH_ITEM = 0x42000F,
    FEMU_KMIP_T_BATCH_ORDER = 0x420010,
    FEMU_KMIP_T_BLOCK_MODE = 0x420011,
    FEMU_KMIP_T_CRYPTO_ALG = 0x420028,
    FEMU_KMIP_T_CRYPTO_LEN = 0x42002A,
    FEMU_KMIP_T_CRYPTO_PARAMS = 0x42002B,
    FEMU_KMIP_T_ENC_KEY_INFO = 0x420036,
    FEMU_KMIP_T_KEY_BLOCK = 0x420040,
    FEMU_KMIP_T_KEY_FORMAT = 0x420042,
    FEMU_KMIP_T_KEY_MATERIAL = 0x420043,
    FEMU_KMIP_T_KEY_VALUE = 0x420045,
    FEMU_KMIP_T_KEY_WRAP_DATA = 0x420046,
    FEMU_KMIP_T_LINK = 0x42004A,
    FEMU_KMIP_T_LINK_TYPE = 0x42004B,
    FEMU_KMIP_T_LINKED_ID = 0x42004C,
    FEMU_KMIP_T_OBJECT_TYPE = 0x420057,
    FEMU_KMIP_T_OPERATION = 0x42005C,
    FEMU_KMIP_T_PROTO_VERSION = 0x420069,
    FEMU_KMIP_T_PROTO_MAJOR = 0x42006A,
    FEMU_KMIP_T_PROTO_MINOR = 0x42006B,
    FEMU_KMIP_T_QUERY_FUNCTION = 0x420074,
    FEMU_KMIP_T_REQ_HEADER = 0x420077,
    FEMU_KMIP_T_REQ_MESSAGE = 0x420078,
    FEMU_KMIP_T_REQ_PAYLOAD = 0x420079,
    FEMU_KMIP_T_RSP_HEADER = 0x42007A,
    FEMU_KMIP_T_RSP_MESSAGE = 0x42007B,
    FEMU_KMIP_T_RSP_PAYLOAD = 0x42007C,
    FEMU_KMIP_T_RESULT_MESSAGE = 0x42007D,
    FEMU_KMIP_T_RESULT_REASON = 0x42007E,
    FEMU_KMIP_T_RESULT_STATUS = 0x42007F,
    FEMU_KMIP_T_KEY_ROLE = 0x420083,
    FEMU_KMIP_T_SYMMETRIC_KEY = 0x42008F,
    FEMU_KMIP_T_TIME_STAMP = 0x420092,
    FEMU_KMIP_T_BATCH_ITEM_ID = 0x420093,
    FEMU_KMIP_T_UNIQUE_ID = 0x420094,
    FEMU_KMIP_T_VENDOR_ID = 0x42009D,
    FEMU_KMIP_T_WRAP_METHOD = 0x42009E,
    FEMU_KMIP_T_ATTRIBUTES = 0x420125,
};

/*
 * Parse limits. The note's messages have at most 73 items, 9 levels
 * and 8 items in one structure.
 */
#define FEMU_KMIP_MAX_ITEMS     256
#define FEMU_KMIP_MAX_DEPTH     12
#define FEMU_KMIP_MAX_CHILDREN  64

/* why a TTLV buffer was refused */
typedef enum FemuKmipErr {
    FEMU_KMIP_OK = 0,
    FEMU_KMIP_E_SHORT,          /* fewer than 8 bytes left for a header */
    FEMU_KMIP_E_OVERRUN,        /* an item runs past its parent */
    FEMU_KMIP_E_PAD,            /* a padding byte is not zero */
    FEMU_KMIP_E_TYPE,           /* unknown type, or a fixed size is wrong */
    FEMU_KMIP_E_TAG,            /* a tag outside the 42xxxx range */
    FEMU_KMIP_E_DEPTH,          /* structures nest too deep */
    FEMU_KMIP_E_WIDTH,          /* a structure holds too many items */
    FEMU_KMIP_E_COUNT,          /* the message has too many items */
    FEMU_KMIP_E_TOP,            /* not exactly one top structure */
} FemuKmipErr;

/* one decoded item; indexes are -1 when absent */
typedef struct FemuKmipItem {
    uint32_t tag;
    uint8_t type;
    uint8_t depth;
    uint32_t len;               /* value bytes, without padding */
    const uint8_t *val;         /* points into the parsed buffer */
    int16_t parent;
    int16_t first;              /* first child of a structure */
    int16_t next;               /* next item with the same parent */
} FemuKmipItem;

typedef struct FemuKmipMsg {
    int n;
    FemuKmipItem it[FEMU_KMIP_MAX_ITEMS];
} FemuKmipMsg;

/**
 * femu_kmip_parse: decode one TTLV structure that fills @len bytes
 * @m: the result; its items point into @buf
 * @buf: the TTLV bytes
 * @len: the byte count; the top item must end exactly here
 *
 * Returns FEMU_KMIP_OK, or the first defect found. On a defect @m holds
 * no usable items.
 */
FemuKmipErr femu_kmip_parse(FemuKmipMsg *m, const uint8_t *buf,
                            uint32_t len);

/**
 * femu_kmip_child: find the @nth child of @parent with @tag
 *
 * Returns the item index, or -1. @parent -1 means the top level.
 */
int femu_kmip_child(const FemuKmipMsg *m, int parent, uint32_t tag, int nth);

/* number of children of @parent with @tag; @tag 0 counts all */
int femu_kmip_count(const FemuKmipMsg *m, int parent, uint32_t tag);

/* the value of an Integer or Enumeration item of @type */
bool femu_kmip_u32(const FemuKmipMsg *m, int i, uint8_t type, uint32_t *v);

/* the value of a Long Integer, Date-Time or Boolean item of @type */
bool femu_kmip_u64(const FemuKmipMsg *m, int i, uint8_t type, uint64_t *v);

/* true when item @i is a Text String equal to @s */
bool femu_kmip_text_is(const FemuKmipMsg *m, int i, const char *s);

/* an encoder into a fixed buffer; overflow sticks once set */
typedef struct FemuKmipEnc {
    uint8_t *buf;
    uint32_t cap;
    uint32_t len;
    bool overflow;
    int depth;
    uint32_t open[FEMU_KMIP_MAX_DEPTH];
} FemuKmipEnc;

void femu_kmip_enc_init(FemuKmipEnc *e, uint8_t *buf, uint32_t cap);
void femu_kmip_open(FemuKmipEnc *e, uint32_t tag);
void femu_kmip_close(FemuKmipEnc *e);
void femu_kmip_put_int(FemuKmipEnc *e, uint32_t tag, uint32_t v);
void femu_kmip_put_enum(FemuKmipEnc *e, uint32_t tag, uint32_t v);
void femu_kmip_put_u64(FemuKmipEnc *e, uint32_t tag, uint8_t type,
                       uint64_t v);
void femu_kmip_put_text(FemuKmipEnc *e, uint32_t tag, const void *s,
                        uint32_t n);
void femu_kmip_put_bytes(FemuKmipEnc *e, uint32_t tag, const void *p,
                         uint32_t n);

/**
 * femu_aes_kw_wrap: AES key wrap (RFC 3394, 2.2.1) with the default IV
 * @kek: the key encryption key, 16, 24 or 32 bytes
 * @in: the plaintext key, a multiple of 8 bytes, 16 or more
 * @out: @n + 8 bytes
 *
 * Returns false on a bad size; @out is then untouched.
 */
bool femu_aes_kw_wrap(const uint8_t *kek, uint32_t kek_len,
                      const uint8_t *in, uint32_t n, uint8_t *out);

/**
 * femu_aes_kw_unwrap: AES key unwrap (RFC 3394, 2.2.2)
 * @in: the wrapped key, a multiple of 8 bytes, 24 or more
 * @out: @n - 8 bytes
 *
 * Returns false on a bad size or a wrong integrity value. @out is then
 * all zeros for its first @n - 8 bytes, when @n is above 8. No temporary
 * keeps key bytes after the return.
 */
bool femu_aes_kw_unwrap(const uint8_t *kek, uint32_t kek_len,
                        const uint8_t *in, uint32_t n, uint8_t *out);

/* zero @n bytes at @p; the compiler keeps the stores */
void femu_kmip_wipe(void *p, size_t n);

#endif
