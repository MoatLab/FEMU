/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * FEMU TCG Opal TPer: the security protocol engine behind NVMe Security
 * Send and Security Receive. It takes byte buffers in and gives byte
 * buffers out, and has no QEMU device types, so a unit test builds it alone.
 */

#ifndef FEMU_OPAL_H
#define FEMU_OPAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* the one static ComID (Opal 3.3.3, Table 14) */
#define FEMU_OPAL_COMID         0x1000
#define FEMU_OPAL_COMID_L0      0x0001
#define FEMU_OPAL_COMID_NSL0    0x0002  /* Namespace Level 0 (kpio) */
#define FEMU_OPAL_COMID_TPER_RESET 0x0004
#define FEMU_OPAL_COMID_BLOCK_SID 0x0005
/* the ComID bound to Security Protocol 03h (KPIO 3.3.3) */
#define FEMU_OPAL_COMID_KMIP    0x0801
/* VERIFY_COMID_VALID state of the static ComID with no session */
#define FEMU_OPAL_COMID_ISSUED  2
/* MaxComPacketSize and MaxResponseComPacketSize (Opal Table 17) */
#define FEMU_OPAL_BUF           2048

/* security protocols (SECP) the TPer answers */
#define FEMU_OPAL_SECP_INFO     0x00
#define FEMU_OPAL_SECP_TCG      0x01
#define FEMU_OPAL_SECP_COMID    0x02
#define FEMU_OPAL_SECP_KMIP     0x03    /* Key Per I/O (KPIO 3.3.4) */

/* Session Manager methods */
#define FEMU_OPAL_UID_SMUID     0x00000000000000FFull
#define FEMU_OPAL_UID_PROPERTIES 0x000000000000FF01ull

/* method status codes (Core Table 166) */
#define FEMU_OPAL_ST_SUCCESS            0x00
#define FEMU_OPAL_ST_NOT_AUTHORIZED     0x01
#define FEMU_OPAL_ST_SP_BUSY            0x03
#define FEMU_OPAL_ST_NO_SESSIONS        0x07
#define FEMU_OPAL_ST_INSUFFICIENT_SPACE 0x09
#define FEMU_OPAL_ST_INVALID_PARAMETER  0x0C
#define FEMU_OPAL_ST_LOCKED_OUT         0x12
#define FEMU_OPAL_ST_FAIL               0x3F

/* Locking SP life cycle states (Core Table 241) */
#define FEMU_OPAL_LIFE_INACTIVE         0x08
#define FEMU_OPAL_LIFE_MANUFACTURED     0x09

#define FEMU_OPAL_PIN_MAX               32

/* Locking SP sizes (Opal 4.3.5.4, 4.3.8.1, Table 44) */
#define FEMU_OPAL_RANGES        8
#define FEMU_OPAL_MBR_SIZE      (128u << 20)
#define FEMU_OPAL_DS_SIZE       (10u << 20)
#define FEMU_OPAL_CHUNK         (64u << 10)
#define FEMU_OPAL_ACE_COUNT     69
/*
 * Key Per I/O SSC 1.00: KeyTagAllocation rows (one per namespace), one
 * KEK row per namespace, and key tags per row. Unit fixtures use up to
 * FEMU_OPAL_KPIO_ROWS rows; the device uses one.
 */
#define FEMU_OPAL_KPIO_ROWS     4
#define FEMU_OPAL_KPIO_TAGS     1024
#define FEMU_OPAL_KPIO_KEKS     4       /* AllowedKeyEncryptionKeys entries */
#define FEMU_OPAL_KPIO_UID_MAX  64      /* KMIP Unique Identifier bytes */
/* MEK Multiparty Authorization (TCG MEK-MPA 1.00): 10 + 6 per AC */
#define FEMU_OPAL_MPA_ACS       4       /* Number of AccessConditions */
#define FEMU_OPAL_MPA_PER_KEY   2       /* AccessConditions per key */
#define FEMU_OPAL_MPA_AK_LEN    48      /* the encrypted access key */
#define FEMU_OPAL_MPA_SEAL      60
#define FEMU_OPAL_MPA_CERT_MAX  512
#define FEMU_OPAL_ACE_MAX \
    (FEMU_OPAL_ACE_COUNT + 10 + 6 * FEMU_OPAL_MPA_ACS)
/* byte-table chunks one transaction may change (16 MiB) */
#define FEMU_OPAL_UNDO_CHUNKS   256

/* reset_types (Opal Table 16), one bit each in LockOnReset and DoneOnReset */
#define FEMU_OPAL_RESET_POWER   0
#define FEMU_OPAL_RESET_PROG    3

/*
 * Authorities, one bit each in a session's authenticated set. Admin SP:
 * Anybody, SID, PSID, Admin1. Locking SP: Anybody, Admin1 to 4, User1 to 8.
 */
enum {
    FEMU_OPAL_AU_ANYBODY = 0,
    FEMU_OPAL_AU_SID,
    FEMU_OPAL_AU_PSID,
    FEMU_OPAL_AU_ASP_ADMIN1,
    FEMU_OPAL_AU_LSP_ADMIN1,
    FEMU_OPAL_AU_LSP_USER1 = FEMU_OPAL_AU_LSP_ADMIN1 + 4,
    FEMU_OPAL_AU_COUNT = FEMU_OPAL_AU_LSP_USER1 + 8,
};

typedef struct FemuOpalPin {
    uint8_t len;
    uint8_t v[FEMU_OPAL_PIN_MAX];
} FemuOpalPin;

/* one authority with its C_PIN row */
typedef struct FemuOpalAuth {
    bool enabled;
    FemuOpalPin pin;
    uint32_t try_limit;
} FemuOpalAuth;

/* one row of the Locking table; row 0 is the Global range */
typedef struct FemuOpalRange {
    uint64_t start;
    uint64_t len;
    bool rle;                   /* ReadLockEnabled */
    bool wle;                   /* WriteLockEnabled */
    bool rl;                    /* ReadLocked */
    bool wl;                    /* WriteLocked */
    uint8_t lor;                /* LockOnReset, one bit per reset type */
    uint64_t key;               /* key generation; a new one erases */
    FemuOpalPin cn;             /* CommonName */
    /* MPA lists of AC numbers (1 based), packed, 0 ends a short list */
    uint8_t active[FEMU_OPAL_MPA_PER_KEY];
    uint8_t pending[FEMU_OPAL_MPA_PER_KEY];
} FemuOpalRange;

/* one AccessCondition row; enabled and secret end at a power cycle */
typedef struct FemuOpalAc {
    bool initialized;
    bool enabled;               /* AccessEnabled */
    uint8_t dor;                /* DisableAccessOnReset, one bit per type */
    FemuOpalPin cn;             /* CommonName */
    uint8_t seal[FEMU_OPAL_MPA_SEAL];   /* the secret under the access key */
    uint8_t secret[32];
} FemuOpalAc;

/* KeyTagAllocation row (KPIO 4.3.5.2) */
typedef struct FemuKpioKta {
    bool managed;
    uint16_t ntags;             /* NumberOfKeyTags */
    uint8_t nallowed;
    uint64_t allowed[FEMU_OPAL_KPIO_KEKS];  /* AllowedKeyEncryptionKeys */
} FemuKpioKta;

/* the policy columns of a KeyEncryptionKey row (KPIO 4.3.5.3) */
typedef struct FemuKpioKekPol {
    bool ale;                   /* AccessLockEnabled */
    bool al;                    /* AccessLocked */
    uint8_t lor;                /* LockOnReset, one bit per reset type */
    uint8_t nallowed;
    uint64_t allowed[FEMU_OPAL_KPIO_KEKS];
} FemuKpioKekPol;

/* the Key Per I/O SP tables; keys and MEK slots live in FemuOpal */
typedef struct FemuKpioTs {
    uint8_t life;               /* KPIO SP life cycle state */
    /* KPIOPolicies (KPIO 4.3.5.1) */
    bool clear_single;
    bool clear_all;
    bool replay;
    bool plaintext;
    bool pki;
    bool ifl_en;                /* KeyInjectionInterfaceLockEnabled */
    bool ifl;                   /* KeyInjectionInterfaceLocked */
    uint8_t ifl_lor;
    FemuKpioKta kta[FEMU_OPAL_KPIO_ROWS];
    FemuKpioKekPol kek[FEMU_OPAL_KPIO_ROWS];
    uint8_t drm;                /* ActiveDataRemovalMechanism */
    /* BooleanExpr of the four ACEs a host may Set (KPIO Table 50) */
    uint32_t ace_expr[4];
} FemuKpioTs;

/*
 * The personalization a transaction can roll back. Tries stays outside it:
 * a TPer update to Tries survives an abort (Core 5.3.4.1.1.2).
 */
typedef struct FemuOpalSp {
    FemuOpalAuth au[FEMU_OPAL_AU_COUNT];
    FemuOpalPin au_cn[FEMU_OPAL_AU_COUNT];  /* Authority CommonName */
    uint8_t lsp_life;
    bool pre;                   /* TPerInfo ProgrammaticResetEnable */
    FemuOpalRange range[FEMU_OPAL_RANGES + 1];
    bool mbr_enable;
    bool mbr_done;
    uint8_t mbr_dor;            /* DoneOnReset */
    uint32_t ace[FEMU_OPAL_ACE_MAX];        /* BooleanExpr: OR of bits */
    /* MPA: the rows and the ephemeral KEM key of Certificate1 */
    FemuOpalAc ac[FEMU_OPAL_MPA_ACS];
    bool kem_ok;                /* false: no KEM key until a new one */
    uint8_t kem_sk[32];
    uint8_t kem_pk[32];
    uint16_t cert1_len;
    uint8_t cert1[FEMU_OPAL_MPA_CERT_MAX];
    FemuKpioTs kpio;
} FemuOpalSp;

/* the SP a session is open to */
typedef enum FemuOpalSpId {
    FEMU_OPAL_SP_ADMIN = 0,
    FEMU_OPAL_SP_LOCKING,
    FEMU_OPAL_SP_KPIO,
} FemuOpalSpId;

/*
 * A KeyTagAllocation change that touches the MEK slots. A Set yields its
 * entries in column order; a transaction applies them at commit.
 */
typedef enum FemuKpioEffKind {
    FEMU_KPIO_MANAGED_ON,
    FEMU_KPIO_MANAGED_OFF,
    FEMU_KPIO_SHRINK,
} FemuKpioEffKind;

typedef struct FemuKpioEff {
    uint8_t kind;
    uint8_t row;
    uint16_t count;             /* SHRINK: the new NumberOfKeyTags */
} FemuKpioEff;

#define FEMU_OPAL_KPIO_LOG      64

/* the one session (MaxSessions 1) */
typedef struct FemuOpalSession {
    bool open;
    FemuOpalSpId spid;
    bool write;
    uint32_t hsn;
    uint32_t tsn;
    uint32_t auth;              /* authenticated authorities, by bit */
    bool txn;                   /* a transaction is open */
    uint32_t txn_auth;
    FemuOpalSp txn_sp;
    uint8_t nklog;              /* KPIO effect log of the transaction */
    FemuKpioEff klog[FEMU_OPAL_KPIO_LOG];
} FemuOpalSession;

/*
 * The TPer errors of SIIS 6.5 Table 25 that S1 can raise. The caller maps
 * each one to an NVMe status with DNR set.
 */
typedef enum FemuOpalIf {
    FEMU_OPAL_IF_GOOD = 0,
    FEMU_OPAL_IF_INVALID,       /* Invalid Field in Command */
    FEMU_OPAL_IF_SEQUENCE,      /* Command Sequence Error */
    FEMU_OPAL_IF_DENIED,        /* Operation Denied */
} FemuOpalIf;

/* a decoded token (Core 3.2.2.3) */
typedef enum FemuOpalTokType {
    FEMU_OPAL_TOK_UINT,
    FEMU_OPAL_TOK_BYTES,
    FEMU_OPAL_TOK_CTRL,         /* F0 to FC: the value is the token byte */
} FemuOpalTokType;

typedef struct FemuOpalTok {
    FemuOpalTokType type;
    uint64_t val;               /* UINT value, or the CTRL byte */
    const uint8_t *p;           /* BYTES data */
    uint32_t len;               /* BYTES length */
} FemuOpalTok;

/* one token per byte at most, so a ComPacket never runs out */
#define FEMU_OPAL_MAX_TOKS      FEMU_OPAL_BUF

typedef struct FemuOpalEnc {
    uint8_t *buf;
    uint32_t cap;
    uint32_t len;
    bool overflow;
} FemuOpalEnc;

/* erase @nlb LBAs at @slba: their old data must not come back */
typedef void FemuOpalEraseFn(void *opaque, uint64_t slba, uint64_t nlb);
/* remove the data of the namespace of KPIO row @row (deallocate it) */
typedef void FemuKpioRemoveFn(void *opaque, int row);
/* fill @buf with @len random bytes; false on a failure */
typedef bool FemuOpalRandFn(void *opaque, uint8_t *buf, size_t len);

typedef struct FemuOpalCfg {
    uint32_t lba_size;
    uint64_t nlbas;             /* user LBAs of the namespace */
    FemuOpalEraseFn *erase;
    void *opaque;
    uint16_t admins;            /* Locking SP admin authorities */
    uint16_t users;             /* Locking SP user authorities */
    bool crypto_erase;          /* GenKey, Revert and RevertSP erase */
    FemuOpalPin msid;           /* C_PIN_MSID */
    FemuOpalPin psid;           /* C_PIN_PSID */
    bool mpa;                   /* MEK Multiparty Authorization */
    FemuOpalRandFn *rand;       /* NULL: glib random, for the unit test */
    char serial[24];            /* the controller serial, for certificates */
    /* Key Per I/O profile: Admin SP + KPIO SP, no Locking SP */
    bool kpio;
    uint16_t kpio_tags;         /* key tags per row, 1 to FEMU_OPAL_KPIO_TAGS */
    uint8_t kpio_rows;          /* namespaces, 1 to FEMU_OPAL_KPIO_ROWS */
    uint32_t kpio_total;        /* key tags of all rows; 0: rows x tags */
    FemuKpioRemoveFn *kpio_remove;
} FemuOpalCfg;

/* communication properties a host may set (Core 5.2.2.4) */
typedef struct FemuOpalHostProps {
    uint32_t max_compacket;
    uint32_t max_packet;
    uint32_t max_ind_token;
    uint32_t max_packets;
    uint32_t max_subpackets;
    uint32_t max_methods;
    uint32_t p3_payload;        /* Protocol3MaxPayloadSize (KPIO 4.1.1.1) */
    uint32_t p3_batch;          /* Protocol3MaxKmipBatchItems */
} FemuOpalHostProps;

/* the key of a KeyEncryptionKey row and its KMIP Unique Identifier */
typedef struct FemuKpioKek {
    uint8_t len;                /* 0: the Key column is empty */
    uint8_t key[32];
    uint8_t uid_len;
    uint8_t uid[FEMU_OPAL_KPIO_UID_MAX];
} FemuKpioKek;

typedef struct FemuOpal {
    FemuOpalCfg cfg;
    FemuOpalHostProps host;
    /* ComID state machine (Core 3.3.10): a response waits in resp */
    bool ready;
    uint32_t resp_len;
    uint8_t resp[FEMU_OPAL_BUF];
    /* the last HANDLE_COMID_REQUEST, answered by GET_COMID_RESPONSE */
    uint32_t mgmt_req;
    uint32_t mgmt_ext;          /* the Extended ComID VERIFY asked about */
    uint16_t mgmt_comid;        /* the ComID that carried the request */
    uint32_t mgmt_status;       /* the payload status of a Clear */
    /* what the last Receive returned, taken by femu_opal_consume() */
    uint8_t consume;
    FemuOpalSp sp;
    uint32_t tries[FEMU_OPAL_AU_COUNT];
    FemuOpalSession s;
    uint32_t next_tsn;
    /* Block SID Authentication (Block SID 4.2) */
    bool sid_blocked;
    bool sid_block_hw;          /* a Hardware Reset clears it too */
    /* byte tables, sparse: a missing chunk reads as zeros */
    uint8_t *mbr[FEMU_OPAL_MBR_SIZE / FEMU_OPAL_CHUNK];
    uint8_t *ds[FEMU_OPAL_DS_SIZE / FEMU_OPAL_CHUNK];
    void *undo;                 /* chunks a transaction changed: the old */
    uint64_t next_key;          /* 64 bits: never wraps */
    /* MPA device state outside the rollback image */
    bool id_ok;
    uint8_t dev_root[32];
    uint8_t id_seed[32];        /* the Ed25519 identity key */
    uint8_t id_pk[32];
    uint32_t cert_serial;
    uint16_t cert2_len;
    uint8_t cert2[FEMU_OPAL_MPA_CERT_MAX];
    /*
     * Key Per I/O key state, outside the rollback image: a transaction
     * abort never brings back a replaced KEK or a cleared MEK.
     */
    FemuKpioKek kek[FEMU_OPAL_KPIO_ROWS];
    /* the Protocol 03h response slot: a ComPacket of klen bytes */
    uint32_t klen;
    uint8_t kresp[FEMU_OPAL_BUF];
    /* MEK slot (row, tag): the key id, 0 when no MEK is injected */
    uint64_t kid[FEMU_OPAL_KPIO_ROWS][FEMU_OPAL_KPIO_TAGS];
    FemuOpalTok toks[FEMU_OPAL_MAX_TOKS];
} FemuOpal;

bool femu_opal_cfg_ok(const FemuOpalCfg *cfg);
void femu_opal_init(FemuOpal *o, const FemuOpalCfg *cfg);
void femu_opal_cleanup(FemuOpal *o);
/* femu_opal_cleanup(), then free the g_new() allocation */
void femu_opal_free(FemuOpal *o);

/* how a command class may touch user LBAs (Core Tables 230, 231) */
typedef enum FemuOpalOp {
    FEMU_OPAL_OP_READ,
    FEMU_OPAL_OP_VERIFY,        /* Verify and Compare */
    FEMU_OPAL_OP_COPY_SRC,
    FEMU_OPAL_OP_WRITE,         /* every class that changes LBAs */
} FemuOpalOp;

typedef enum FemuOpalAccess {
    FEMU_OPAL_MEDIA,            /* the normal path */
    FEMU_OPAL_SHADOW,           /* MBR table bytes */
    FEMU_OPAL_ZEROS,            /* zeros, no media access */
    FEMU_OPAL_DENY,             /* Data Protection Error */
} FemuOpalAccess;

/* the committed lock state, copied for the I/O path */
typedef struct FemuOpalView {
    bool enabled;               /* the Locking SP is active */
    bool shadow;                /* MBR Enable and not Done */
    uint64_t mbr_lbas;
    struct {
        uint64_t start;
        uint64_t len;           /* Global: 0 */
        bool rlocked;
        bool wlocked;
    } r[FEMU_OPAL_RANGES + 1];
} FemuOpalView;

void femu_opal_view(const FemuOpal *o, FemuOpalView *v);

/* the committed Key Per I/O state of one namespace, for the I/O path */
typedef struct FemuKpioView {
    bool enabled;               /* KPIOENS: the SP is active, Managed True */
    uint16_t ntags;             /* NumberOfKeyTags */
    uint64_t kid[FEMU_OPAL_KPIO_TAGS];  /* 0: no MEK in the slot */
} FemuKpioView;

void femu_kpio_view(const FemuOpal *o, int row, FemuKpioView *v);
FemuOpalAccess femu_opal_access(const FemuOpalView *v, FemuOpalOp op,
                               uint64_t slba, uint64_t nlb);
/* committed MBR bytes; false (and nothing read) outside the table */
bool femu_opal_mbr_read(const FemuOpal *o, uint64_t off, void *buf,
                        uint32_t len);

/*
 * The checks of a Security Send that need no data: the caller runs them
 * before it moves any, so an interface error transfers nothing.
 */
FemuOpalIf femu_opal_send_check(FemuOpal *o, uint8_t secp, uint16_t spsp,
                                uint32_t len);

/*
 * Security Send of @len bytes from @buf. A method runs to its end inside
 * this call; its response waits for the next Security Receive.
 */
FemuOpalIf femu_opal_send(FemuOpal *o, uint8_t secp, uint16_t spsp,
                          const uint8_t *buf, uint32_t len);

/*
 * femu_opal_send() for a command that names namespace @nsid. The Key Per
 * I/O Clear requests need it (KPIO 3.2.4 and 3.2.5).
 */
FemuOpalIf femu_opal_send_ns(FemuOpal *o, uint8_t secp, uint16_t spsp,
                             uint32_t nsid, const uint8_t *buf,
                             uint32_t len);

/*
 * Security Receive: fill @buf (@al bytes, zeroed by the caller). The
 * response stays until femu_opal_consume() runs after the data reached the
 * host, so a failed transfer keeps it.
 */
FemuOpalIf femu_opal_recv(FemuOpal *o, uint8_t secp, uint16_t spsp,
                          uint8_t *buf, uint32_t al);
/* femu_opal_recv() with the NSID of the command (Namespace Level 0) */
FemuOpalIf femu_opal_recv_ns(FemuOpal *o, uint8_t secp, uint16_t spsp,
                             uint32_t nsid, uint8_t *buf, uint32_t al);
void femu_opal_consume(FemuOpal *o);

/* a TCG Power Cycle: the state a device has when it comes up */
void femu_opal_power_cycle(FemuOpal *o);
void femu_opal_hw_reset(FemuOpal *o);

/* a cryptographic erase: a new key for every range, also in a transaction */
void femu_opal_rekey(FemuOpal *o);
/* the committed key number of @range (0 is Global) */
uint64_t femu_opal_key(const FemuOpal *o, int range);

/* Level 0 discovery data; returns the full length, copies at most @cap */
uint32_t femu_opal_level0(const FemuOpal *o, uint8_t *buf, uint32_t cap);

/* token codec, exposed for the unit test */
int femu_opal_decode(const uint8_t *p, uint32_t len, FemuOpalTok *toks,
                     int max);
void femu_opal_enc_uint(FemuOpalEnc *e, uint64_t v);
void femu_opal_enc_bytes(FemuOpalEnc *e, const void *p, uint32_t len);
void femu_opal_enc_uid(FemuOpalEnc *e, uint64_t uid);
void femu_opal_enc_ctrl(FemuOpalEnc *e, uint8_t tok);

/* true while the committed KPIO SP is Manufactured (owned) */
bool femu_opal_kpio_owned(const FemuOpal *o);
/*
 * The committed SP tables and the KEKs of a Key Per I/O TPer, appended to
 * @out for persist_file. MEK slots, sessions and Tries are not saved.
 */
void femu_opal_save(const FemuOpal *o, GByteArray *out);
/*
 * Restore a femu_opal_save() blob into a fresh TPer of the same config,
 * then run a Power Cycle. Returns NULL, or the reason, with @o unchanged.
 */
const char *femu_opal_load(FemuOpal *o, const uint8_t *p, size_t len);

/*
 * Call @fn on [@slba, @slba + @nlb) in parts with a 32-bit block count:
 * the namespace range helpers take a uint32_t, and 2 TiB of 512 B blocks
 * do not fit one.
 */
static inline void femu_opal_steps(uint64_t slba, uint64_t nlb,
                                   void (*fn)(void *opaque, uint64_t slba,
                                              uint32_t nlb),
                                   void *opaque)
{
    uint64_t done = 0;

    while (done < nlb) {
        uint32_t step = MIN(nlb - done, UINT32_MAX);

        fn(opaque, slba + done, step);
        done += step;
    }
}

#endif
