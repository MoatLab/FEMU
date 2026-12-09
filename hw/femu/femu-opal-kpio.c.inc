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
    for (r = 0; r < o->cfg.kpio_rows; r++) {
        k->kta[r].ntags = o->cfg.kpio_tags;
        k->kek[r].lor = KPIO_LOR_POWER;
        k->kek[r].nallowed = 1;
        k->kek[r].allowed[0] = kpio_kek_uid(r);
    }
    for (int i = FEMU_OPAL_AU_LSP_ADMIN1; i < FEMU_OPAL_AU_COUNT; i++) {
        memset(&o->sp.au[i], 0, sizeof(o->sp.au[i]));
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
