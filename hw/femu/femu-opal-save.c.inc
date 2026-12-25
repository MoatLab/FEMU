/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The persistent state of a Key Per I/O TPer, for persist_file.
 *
 * A Power Cycle keeps the committed SP tables and the KEKs (KPIO 2.2.3.1)
 * and drops the MEK slots, which never reach non-volatile media (KPIO
 * 2.2.4). So the blob holds the committed tables of the Admin SP and the
 * KPIO SP, and the KEKs; a load restores them and then runs a Power Cycle.
 * Tries is not saved: every C_PIN row reports Persistence False.
 * Version 1 also fixes the key id of an MEK pair: FNV-1a over both halves.
 *
 *   "FEMUTCG1" | u32 version | u32 flags | config | authorities | ACEs |
 *   KPIO tables | KEKs            (little-endian, fixed width)
 *
 * Included by femu-opal.c.
 */

#define SAVE_MAGIC          "FEMUTCG1"
#define SAVE_VERSION        1
#define SAVE_FLAG_KPIO      1u
#define SAVE_FLAG_OPAL      2u
#define SAVE_LOR_MASK       ((1u << FEMU_OPAL_RESET_POWER) | \
                             (1u << FEMU_OPAL_RESET_PROG))
#define SAVE_EXPR_MASK      (EXPR_ANYBODY | EXPR_ADMINS | EXPR_ADMIN(0))

/* the authorities a Key Per I/O TPer can change, in blob order */
static const uint8_t save_au[] = {
    FEMU_OPAL_AU_SID, FEMU_OPAL_AU_PSID, FEMU_OPAL_AU_ASP_ADMIN1,
    FEMU_OPAL_AU_LSP_ADMIN1,
};

static void sv_put8(GByteArray *b, uint8_t v)
{
    g_byte_array_append(b, &v, 1);
}

static void sv_put16(GByteArray *b, uint16_t v)
{
    uint8_t x[2];

    stw_le_p(x, v);
    g_byte_array_append(b, x, sizeof(x));
}

static void sv_put32(GByteArray *b, uint32_t v)
{
    uint8_t x[4];

    stl_le_p(x, v);
    g_byte_array_append(b, x, sizeof(x));
}

static void sv_put64(GByteArray *b, uint64_t v)
{
    uint8_t x[8];

    stq_le_p(x, v);
    g_byte_array_append(b, x, sizeof(x));
}

static void sv_put_pin(GByteArray *b, const FemuOpalPin *p)
{
    sv_put8(b, p->len);
    g_byte_array_append(b, p->v, p->len);
}

static void sv_put_allowed(GByteArray *b, uint8_t n, const uint64_t *allowed)
{
    sv_put8(b, n);
    for (int i = 0; i < n; i++) {
        sv_put64(b, allowed[i]);
    }
}

static void sv_put_chunks(GByteArray *b, uint8_t *const *chunks, size_t n)
{
    uint32_t cnt = 0;

    for (size_t i = 0; i < n; i++) {
        if (chunks[i]) {
            cnt++;
        }
    }
    sv_put32(b, cnt);
    for (size_t i = 0; i < n; i++) {
        if (chunks[i]) {
            sv_put32(b, (uint32_t)i);
            g_byte_array_append(b, chunks[i], FEMU_OPAL_CHUNK);
        }
    }
}

void femu_opal_save(const FemuOpal *o, GByteArray *b)
{
    const FemuOpalSp *sp = committed(o);
    const FemuKpioTs *k = &sp->kpio;
    int r;

    g_byte_array_append(b, (const uint8_t *)SAVE_MAGIC, 8);
    sv_put32(b, SAVE_VERSION);
    if (!o->cfg.kpio) {
        sv_put32(b, SAVE_FLAG_OPAL);
        g_byte_array_append(b, (const uint8_t *)o->cfg.serial,
                            sizeof(o->cfg.serial));
        sv_put32(b, o->cfg.lba_size);
        sv_put64(b, o->cfg.nlbas);

        for (r = 0; r < FEMU_OPAL_AU_COUNT; r++) {
            sv_put8(b, sp->au[r].enabled);
            sv_put_pin(b, &sp->au[r].pin);
            sv_put32(b, sp->au[r].try_limit);
            sv_put_pin(b, &sp->au_cn[r]);
        }
        sv_put8(b, sp->lsp_life);
        sv_put8(b, sp->pre);
        sv_put8(b, sp->mbr_enable);
        sv_put8(b, sp->mbr_done);
        sv_put8(b, sp->mbr_dor);
        sv_put64(b, o->next_key);

        for (r = 0; r <= FEMU_OPAL_RANGES; r++) {
            const FemuOpalRange *rg = &sp->range[r];

            sv_put64(b, rg->start);
            sv_put64(b, rg->len);
            sv_put8(b, rg->rle);
            sv_put8(b, rg->wle);
            sv_put8(b, rg->rl);
            sv_put8(b, rg->wl);
            sv_put8(b, rg->lor);
            sv_put64(b, rg->key);
            sv_put_pin(b, &rg->cn);
        }
        for (r = 0; r < FEMU_OPAL_ACE_MAX; r++) {
            sv_put32(b, sp->ace[r]);
        }
        sv_put_chunks(b, o->mbr, ARRAY_SIZE(o->mbr));
        sv_put_chunks(b, o->ds, ARRAY_SIZE(o->ds));
        return;
    }

    sv_put32(b, SAVE_FLAG_KPIO);
    sv_put16(b, o->cfg.kpio_tags);
    sv_put8(b, o->cfg.kpio_rows);
    sv_put32(b, kpio_total(o));
    g_byte_array_append(b, (const uint8_t *)o->cfg.serial,
                        sizeof(o->cfg.serial));
    sv_put32(b, o->cfg.lba_size);
    sv_put64(b, o->cfg.nlbas);

    for (r = 0; r < ARRAY_SIZE(save_au); r++) {
        int a = save_au[r];

        sv_put8(b, sp->au[a].enabled);
        sv_put_pin(b, &sp->au[a].pin);
        sv_put32(b, sp->au[a].try_limit);
        sv_put_pin(b, &sp->au_cn[a]);
    }
    sv_put8(b, sp->pre);

    sv_put8(b, k->life);
    sv_put8(b, k->clear_single);
    sv_put8(b, k->clear_all);
    sv_put8(b, k->replay);
    sv_put8(b, k->pki);
    sv_put8(b, k->plaintext);
    sv_put8(b, k->ifl_en);
    sv_put8(b, k->ifl);
    sv_put8(b, k->ifl_lor);
    for (r = 0; r < o->cfg.kpio_rows; r++) {
        sv_put8(b, k->kta[r].managed);
        sv_put16(b, k->kta[r].ntags);
        sv_put_allowed(b, k->kta[r].nallowed, k->kta[r].allowed);
        sv_put8(b, k->kek[r].ale);
        sv_put8(b, k->kek[r].al);
        sv_put8(b, k->kek[r].lor);
        sv_put_allowed(b, k->kek[r].nallowed, k->kek[r].allowed);
    }
    sv_put8(b, k->drm);
    for (r = 0; r < ARRAY_SIZE(k->ace_expr); r++) {
        sv_put32(b, k->ace_expr[r]);
    }

    /* the KEKs stay outside the rollback image, so take them as they are */
    for (r = 0; r < o->cfg.kpio_rows; r++) {
        sv_put8(b, o->kek[r].len);
        g_byte_array_append(b, o->kek[r].key, o->kek[r].len);
        sv_put8(b, o->kek[r].uid_len);
        g_byte_array_append(b, o->kek[r].uid, o->kek[r].uid_len);
    }
}

/* a bounded reader: the first fault sets why and every later get fails */
typedef struct SaveRd {
    const uint8_t *p;
    size_t len;
    size_t pos;
    const char *why;
} SaveRd;

static const uint8_t *sv_get_n(SaveRd *rd, size_t n)
{
    const uint8_t *p;

    if (rd->why) {
        return NULL;
    }
    if (n > rd->len - rd->pos) {
        rd->why = "the TCG state is truncated";
        return NULL;
    }
    p = rd->p + rd->pos;
    rd->pos += n;
    return p;
}

static uint8_t sv_get8(SaveRd *rd)
{
    const uint8_t *p = sv_get_n(rd, 1);

    return p ? *p : 0;
}

static uint16_t sv_get16(SaveRd *rd)
{
    const uint8_t *p = sv_get_n(rd, 2);

    return p ? lduw_le_p(p) : 0;
}

static uint32_t sv_get32(SaveRd *rd)
{
    const uint8_t *p = sv_get_n(rd, 4);

    return p ? ldl_le_p(p) : 0;
}

static uint64_t sv_get64(SaveRd *rd)
{
    const uint8_t *p = sv_get_n(rd, 8);

    return p ? ldq_le_p(p) : 0;
}

static void sv_bad(SaveRd *rd, const char *why)
{
    if (!rd->why) {
        rd->why = why;
    }
}

static bool sv_get_bool(SaveRd *rd)
{
    uint8_t v = sv_get8(rd);

    if (v > 1) {
        sv_bad(rd, "a TCG flag is not 0 or 1");
    }
    return v;
}

static void sv_get_pin(SaveRd *rd, FemuOpalPin *p)
{
    const uint8_t *v;

    memset(p, 0, sizeof(*p));
    p->len = sv_get8(rd);
    if (p->len > FEMU_OPAL_PIN_MAX) {
        sv_bad(rd, "a TCG PIN or name is too long");
        p->len = 0;
        return;
    }
    v = sv_get_n(rd, p->len);
    if (v) {
        memcpy(p->v, v, p->len);
    }
}

static uint8_t sv_get_lor(SaveRd *rd)
{
    uint8_t v = sv_get8(rd);

    if (v & ~SAVE_LOR_MASK) {
        sv_bad(rd, "a TCG LockOnReset names an unknown reset");
    }
    return v;
}

/* a KPIO ACE: a nonempty OR of Anybody, Admins and Admin1 (KPIO 4.3.1.7) */
static uint32_t sv_get_expr(SaveRd *rd)
{
    uint32_t v = sv_get32(rd);

    if (!v || (v & ~SAVE_EXPR_MASK)) {
        sv_bad(rd, "a KPIO BooleanExpr is empty or names another authority");
    }
    return v;
}

/*
 * An AllowedKeyEncryptionKeys list, as val_kek_list() takes it: KEK rows
 * of this TPer, and the NULL KEK only in a KEK row's own list.
 */
static uint8_t sv_get_allowed(SaveRd *rd, const FemuOpal *o, bool null_ok,
                              uint64_t *allowed)
{
    uint8_t n = sv_get8(rd);

    memset(allowed, 0, sizeof(uint64_t) * FEMU_OPAL_KPIO_KEKS);
    if (n > FEMU_OPAL_KPIO_KEKS) {
        sv_bad(rd, "a TCG KEK list is too long");
        return 0;
    }
    for (int i = 0; i < n; i++) {
        uint64_t uid = sv_get64(rd);

        if (kpio_kek_row(o, uid) < 0 && !(null_ok && uid == UID_KEK_NULL)) {
            sv_bad(rd, "a TCG KEK list names an unknown KEK");
        }
        allowed[i] = uid;
    }
    return n;
}

static void sv_get_chunks(SaveRd *rd, uint8_t **chunks, size_t n)
{
    uint32_t cnt = sv_get32(rd);

    if (cnt > n) {
        sv_bad(rd, "too many Opal byte-table chunks");
        return;
    }
    for (uint32_t i = 0; i < cnt && !rd->why; i++) {
        uint32_t idx = sv_get32(rd);
        const uint8_t *src = sv_get_n(rd, FEMU_OPAL_CHUNK);

        if (rd->why) {
            return;
        }
        if (idx >= n || chunks[idx]) {
            sv_bad(rd, "invalid or duplicate Opal byte-table chunk index");
            return;
        }
        chunks[idx] = g_memdup2(src, FEMU_OPAL_CHUNK);
    }
}

static const char *femu_opal_load_locking(FemuOpal *o, SaveRd *rd)
{
    g_autofree FemuOpalSp *sp = g_new0(FemuOpalSp, 1);
    uint8_t *mbr[ARRAY_SIZE(o->mbr)] = { 0 };
    uint8_t *ds[ARRAY_SIZE(o->ds)] = { 0 };
    const uint8_t *v;
    uint64_t next_key;
    int r;

    v = sv_get_n(rd, sizeof(o->cfg.serial));
    if (!v || memcmp(v, o->cfg.serial, sizeof(o->cfg.serial))) {
        return rd->why ? rd->why : "the TCG state is of another serial";
    }
    if (sv_get32(rd) != o->cfg.lba_size || sv_get64(rd) != o->cfg.nlbas) {
        return rd->why ? rd->why : "the TCG state is of another namespace";
    }

    *sp = o->sp;
    for (r = 0; r < FEMU_OPAL_AU_COUNT; r++) {
        sp->au[r].enabled = sv_get_bool(rd);
        sv_get_pin(rd, &sp->au[r].pin);
        sp->au[r].try_limit = sv_get32(rd);
        sv_get_pin(rd, &sp->au_cn[r]);
    }
    sp->lsp_life = sv_get8(rd);
    if (sp->lsp_life != FEMU_OPAL_LIFE_INACTIVE &&
        sp->lsp_life != FEMU_OPAL_LIFE_MANUFACTURED) {
        sv_bad(rd, "the Locking SP life cycle state is unknown");
    }
    sp->pre = sv_get_bool(rd);
    sp->mbr_enable = sv_get_bool(rd);
    sp->mbr_done = sv_get_bool(rd);
    sp->mbr_dor = sv_get_lor(rd);
    next_key = sv_get64(rd);

    for (r = 0; r <= FEMU_OPAL_RANGES; r++) {
        FemuOpalRange *rg = &sp->range[r];

        rg->start = sv_get64(rd);
        rg->len = sv_get64(rd);
        if (r == 0) {
            if (rg->start || rg->len) {
                sv_bad(rd, "the Opal Global Range cannot have bounds");
            }
        } else if (rg->start > o->cfg.nlbas ||
                   rg->len > o->cfg.nlbas - rg->start) {
            sv_bad(rd, "an Opal locking range exceeds the namespace");
        } else if (rg->len) {
            for (int j = 1; j < r; j++) {
                const FemuOpalRange *prev = &sp->range[j];

                if (prev->len && rg->start < prev->start + prev->len &&
                    prev->start < rg->start + rg->len) {
                    sv_bad(rd, "Opal locking ranges overlap");
                    break;
                }
            }
        }
        rg->rle = sv_get_bool(rd);
        rg->wle = sv_get_bool(rd);
        rg->rl = sv_get_bool(rd);
        rg->wl = sv_get_bool(rd);
        rg->lor = sv_get_lor(rd);
        rg->key = sv_get64(rd);
        sv_get_pin(rd, &rg->cn);
    }
    for (r = 0; r < FEMU_OPAL_ACE_MAX; r++) {
        sp->ace[r] = sv_get32(rd);
    }
    sv_get_chunks(rd, mbr, ARRAY_SIZE(mbr));
    sv_get_chunks(rd, ds, ARRAY_SIZE(ds));

    if (!rd->why && rd->pos != rd->len) {
        rd->why = "the TCG state has bytes after its end";
    }
    if (rd->why) {
        for (size_t i = 0; i < ARRAY_SIZE(mbr); i++) {
            g_free(mbr[i]);
        }
        for (size_t i = 0; i < ARRAY_SIZE(ds); i++) {
            g_free(ds[i]);
        }
        mpa_wipe(sp, sizeof(*sp));
        return rd->why;
    }

    femu_opal_close(o);
    o->sp = *sp;
    o->next_key = next_key;
    for (size_t i = 0; i < ARRAY_SIZE(o->mbr); i++) {
        g_free(o->mbr[i]);
        o->mbr[i] = mbr[i];
    }
    for (size_t i = 0; i < ARRAY_SIZE(o->ds); i++) {
        g_free(o->ds[i]);
        o->ds[i] = ds[i];
    }
    mpa_wipe(sp, sizeof(*sp));
    femu_opal_power_cycle(o);
    return NULL;
}

const char *femu_opal_load(FemuOpal *o, const uint8_t *p, size_t len)
{
    g_autofree FemuOpalSp *sp = g_new0(FemuOpalSp, 1);
    g_autofree FemuKpioKek *kek = g_new0(FemuKpioKek, FEMU_OPAL_KPIO_ROWS);
    SaveRd rd = { .p = p, .len = len };
    FemuKpioTs *k = &sp->kpio;
    const uint8_t *v;
    uint32_t flags;
    uint32_t tags = 0;
    int r;

    v = sv_get_n(&rd, 8);
    if (!v || memcmp(v, SAVE_MAGIC, 8)) {
        return "the TCG state has no FEMUTCG1 magic";
    }
    if (sv_get32(&rd) != SAVE_VERSION) {
        return "the TCG state has another version";
    }
    flags = sv_get32(&rd);
    if (!o->cfg.kpio) {
        if (flags == SAVE_FLAG_OPAL) {
            return femu_opal_load_locking(o, &rd);
        }
        return "only a Key Per I/O TPer keeps its KPIO TCG state";
    }
    if (flags != SAVE_FLAG_KPIO) {
        return "the TCG state is not of a Key Per I/O TPer";
    }
    if (sv_get16(&rd) != o->cfg.kpio_tags || sv_get8(&rd) != o->cfg.kpio_rows ||
        sv_get32(&rd) != kpio_total(o)) {
        return rd.why ? rd.why : "the TCG state has other key tags";
    }
    v = sv_get_n(&rd, sizeof(o->cfg.serial));
    if (!v || memcmp(v, o->cfg.serial, sizeof(o->cfg.serial))) {
        return rd.why ? rd.why : "the TCG state is of another serial";
    }
    if (sv_get32(&rd) != o->cfg.lba_size || sv_get64(&rd) != o->cfg.nlbas) {
        return rd.why ? rd.why : "the TCG state is of another namespace";
    }

    /* start from the live tables: fields outside the blob keep them */
    *sp = o->sp;
    for (r = 0; r < ARRAY_SIZE(save_au); r++) {
        int a = save_au[r];

        sp->au[a].enabled = sv_get_bool(&rd);
        sv_get_pin(&rd, &sp->au[a].pin);
        sp->au[a].try_limit = sv_get32(&rd);
        sv_get_pin(&rd, &sp->au_cn[a]);
    }
    sp->pre = sv_get_bool(&rd);

    memset(k, 0, sizeof(*k));
    k->life = sv_get8(&rd);
    if (k->life != FEMU_OPAL_LIFE_INACTIVE &&
        k->life != FEMU_OPAL_LIFE_MANUFACTURED) {
        sv_bad(&rd, "the KPIO SP life cycle state is unknown");
    }
    k->clear_single = sv_get_bool(&rd);
    k->clear_all = sv_get_bool(&rd);
    /* no Replay Protection and no PKI transport: Set refuses both */
    if (sv_get_bool(&rd) || sv_get_bool(&rd)) {
        sv_bad(&rd, "the KPIO policies turn on Replay or PKI");
    }
    k->plaintext = sv_get_bool(&rd);
    k->ifl_en = sv_get_bool(&rd);
    k->ifl = sv_get_bool(&rd);
    k->ifl_lor = sv_get_lor(&rd);
    for (r = 0; r < o->cfg.kpio_rows; r++) {
        k->kta[r].managed = sv_get_bool(&rd);
        k->kta[r].ntags = sv_get16(&rd);
        if (k->kta[r].ntags > o->cfg.kpio_tags) {
            sv_bad(&rd, "a KPIO row has more key tags than kpio_tags");
        }
        tags += k->kta[r].ntags;
        k->kta[r].nallowed = sv_get_allowed(&rd, o, false,
                                            k->kta[r].allowed);
        k->kek[r].ale = sv_get_bool(&rd);
        k->kek[r].al = sv_get_bool(&rd);
        k->kek[r].lor = sv_get_lor(&rd);
        k->kek[r].nallowed = sv_get_allowed(&rd, o, true, k->kek[r].allowed);
    }
    if (tags > kpio_total(o)) {
        sv_bad(&rd, "the KPIO rows have more key tags than the TPer");
    }
    k->drm = sv_get8(&rd);
    if (k->drm != KPIO_DRM_BLOCK_ERASE) {
        sv_bad(&rd, "the KPIO data removal mechanism is unknown");
    }
    for (r = 0; r < ARRAY_SIZE(k->ace_expr); r++) {
        k->ace_expr[r] = sv_get_expr(&rd);
    }

    for (r = 0; r < o->cfg.kpio_rows; r++) {
        kek[r].len = sv_get8(&rd);
        if (kek[r].len != 0 && kek[r].len != sizeof(kek[r].key)) {
            sv_bad(&rd, "a KEK is not 0 or 32 bytes");
            kek[r].len = 0;
        }
        v = sv_get_n(&rd, kek[r].len);
        if (v) {
            memcpy(kek[r].key, v, kek[r].len);
        }
        kek[r].uid_len = sv_get8(&rd);
        if (kek[r].uid_len > FEMU_OPAL_KPIO_UID_MAX ||
            (!kek[r].len && kek[r].uid_len)) {
            sv_bad(&rd, "a KEK Unique Identifier is too long or has no key");
            kek[r].uid_len = 0;
        }
        v = sv_get_n(&rd, kek[r].uid_len);
        if (v) {
            memcpy(kek[r].uid, v, kek[r].uid_len);
        }
    }
    /* km_kek_by_uid() takes the first match, so a KMIP id owns one row */
    for (r = 0; r < o->cfg.kpio_rows; r++) {
        for (int q = 0; q < r; q++) {
            if (kek[r].len && kek[q].len &&
                kek[r].uid_len == kek[q].uid_len &&
                !memcmp(kek[r].uid, kek[q].uid, kek[r].uid_len)) {
                sv_bad(&rd, "two KEKs have one Unique Identifier");
            }
        }
    }
    if (!rd.why && rd.pos != rd.len) {
        rd.why = "the TCG state has bytes after its end";
    }
    if (rd.why) {
        mpa_wipe(sp, sizeof(*sp));
        mpa_wipe(kek, sizeof(*kek) * FEMU_OPAL_KPIO_ROWS);
        return rd.why;
    }

    femu_opal_close(o);
    o->sp = *sp;
    mpa_wipe(o->kek, sizeof(o->kek));
    memcpy(o->kek, kek, sizeof(*kek) * FEMU_OPAL_KPIO_ROWS);
    mpa_wipe(sp, sizeof(*sp));
    mpa_wipe(kek, sizeof(*kek) * FEMU_OPAL_KPIO_ROWS);
    femu_opal_power_cycle(o);
    return NULL;
}
