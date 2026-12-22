/*
 * NAND profile file parser. See nand-profile.h and
 * hw/femu/docs/features/nand-profiles.md for the format.
 *
 * It needs only GLib and osdep.h, so the unit tests build it standalone.
 */

#include "qemu/osdep.h"
#include "nand-profile.h"

enum {
    K_VERSION, K_NAME, K_TYPE, K_READ, K_PROGRAM, K_ERASE, K_CMD, K_XFER,
    K_STATUS, K_REQ_NR,
    /* Version 2 optional keys */
    K_RD_LOWER = K_REQ_NR, K_RD_CENTER, K_RD_UPPER, K_RD_TOP,
    K_PG_LOWER, K_PG_CENTER, K_PG_UPPER, K_PG_TOP,
    K_ONFI_MODE, K_PE_RATED, K_PROFILE_CLASS,
    K_NR,
};

static const char *const nand_profile_keys[K_NR] = {
    "femu_nand_profile", "name", "nand_type", "read_ns", "program_ns",
    "erase_ns", "cmd_addr_ns", "xfer_ns", "status_ns",
    "read_ns_lower", "read_ns_center", "read_ns_upper", "read_ns_top",
    "program_ns_lower", "program_ns_center", "program_ns_upper",
    "program_ns_top", "onfi_mode", "pe_cycles_rated", "profile_class",
};

/* a decimal value from @lo to @hi, nothing after it */
static bool nand_profile_num(const char *v, int64_t lo, int64_t hi,
                             int64_t *out)
{
    char *end;
    long long x;

    if (!g_ascii_isdigit(*v)) {
        return false;
    }
    errno = 0;
    x = strtoll(v, &end, 10);
    if (errno || *end || x < lo || x > hi) {
        return false;
    }
    *out = x;
    return true;
}

static const char *const nand_profile_types[] = {
    "none", "slc", "mlc", "tlc", "qlc",
};

static const char *const nand_profile_classes[] = {
    "synthetic", "literature", "calibrated", "validated",
};

static int nand_profile_class_parse(const char *v)
{
    for (int i = 0; i < ARRAY_SIZE(nand_profile_classes); i++) {
        if (!strcmp(v, nand_profile_classes[i])) {
            return i;
        }
    }
    return -1;
}

const char *nand_profile_class_name(int cls)
{
    if (cls < 0 || cls >= (int)ARRAY_SIZE(nand_profile_classes)) {
        return "synthetic";
    }
    return nand_profile_classes[cls];
}

static int nand_profile_type(const char *v)
{
    for (int i = 0; i < ARRAY_SIZE(nand_profile_types); i++) {
        if (!strcmp(v, nand_profile_types[i])) {
            return i;
        }
    }
    return -1;
}

const char *nand_profile_value_key(int i)
{
    return nand_profile_keys[K_TYPE + i];
}

char *nand_profile_value_text(const NandProfile *p, int i)
{
    const int64_t ns[NAND_PROFILE_VALUES] = {
        0, p->read_ns, p->program_ns, p->erase_ns, p->cmd_addr_ns,
        p->xfer_ns, p->status_ns,
    };

    if (i == 0) {
        return g_strdup(nand_profile_types[p->nand_type]);
    }
    return g_strdup_printf("%" PRId64, ns[i]);
}

/*
 * A source line: "source.KEY = TEXT". It is read before comment removal,
 * so TEXT keeps any ';' and '#'. Returns false and sets @err on an error.
 */
static bool nand_profile_source(const char *path, int ln, char *line,
                                NandProfile *p, bool *seen, char **err)
{
    char *eq = strchr(line, '=');
    char *key;
    char *text;
    int k;

    if (!eq) {
        *err = g_strdup_printf("%s:%d: expected source.KEY = TEXT, not '%s'",
                               path, ln, g_strstrip(line));
        return false;
    }
    *eq = '\0';
    /* white space may end the key, but not follow "source." */
    key = g_strchomp(line + strlen("source."));
    text = g_strstrip(eq + 1);
    for (k = 0; k < NAND_PROFILE_VALUES &&
         strcmp(key, nand_profile_value_key(k)); k++) {
    }
    if (k == NAND_PROFILE_VALUES) {
        *err = g_strdup_printf("%s:%d: source for '%s', which is not a "
                               "value key", path, ln, key);
        return false;
    }
    if (seen[k]) {
        *err = g_strdup_printf("%s:%d: source for '%s' given twice", path, ln,
                               key);
        return false;
    }
    seen[k] = true;
    if (!*text || strlen(text) >= NAND_PROFILE_SOURCE_MAX) {
        *err = g_strdup_printf("%s:%d: the source of '%s' must have 1 to %d "
                               "bytes", path, ln, key,
                               NAND_PROFILE_SOURCE_MAX - 1);
        return false;
    }
    if (!g_utf8_validate(text, -1, NULL)) {
        *err = g_strdup_printf("%s:%d: the source of '%s' is not UTF-8", path,
                               ln, key);
        return false;
    }
    for (const char *c = text; *c; c++) {
        if (((unsigned char)*c < 0x20 && *c != '\t') || *c == 0x7f) {
            *err = g_strdup_printf("%s:%d: the source of '%s' holds a "
                                   "control byte", path, ln, key);
            return false;
        }
    }
    p->val[k].source_line = ln;
    g_strlcpy(p->val[k].source, text, sizeof(p->val[k].source));
    return true;
}

bool nand_profile_parse(const char *path, const char *buf, NandProfile *p,
                        char **err)
{
    g_auto(GStrv) lines = g_strsplit(buf, "\n", -1);
    bool seen[K_NR] = { false };
    bool seen_src[NAND_PROFILE_VALUES] = { false };
    bool first = true;

    memset(p, 0, sizeof(*p));
    p->onfi_mode = -1;
    for (int ln = 0; lines[ln]; ln++) {
        char *line = lines[ln];
        char *eq, *key, *val;
        int64_t num;
        int k;

        line = g_strchug(line);
        if (g_str_has_prefix(line, "source.")) {
            if (first) {
                line[strcspn(line, "= \t")] = '\0';
                *err = g_strdup_printf("%s:%d: the first key must be "
                                       "femu_nand_profile, not '%s'", path,
                                       ln + 1, line);
                return false;
            }
            if (!nand_profile_source(path, ln + 1, line, p, seen_src, err)) {
                return false;
            }
            continue;
        }
        line[strcspn(line, ";#")] = '\0';
        g_strstrip(line);
        if (!*line) {
            continue;
        }
        eq = strchr(line, '=');
        if (!eq) {
            *err = g_strdup_printf("%s:%d: expected key = value", path,
                                   ln + 1);
            return false;
        }
        *eq = '\0';
        key = g_strstrip(line);
        val = g_strstrip(eq + 1);
        for (k = 0; k < K_NR && strcmp(key, nand_profile_keys[k]); k++) {
        }
        if (k == K_NR) {
            *err = g_strdup_printf("%s:%d: unknown key '%s'", path, ln + 1,
                                   key);
            return false;
        }
        if (first && k != K_VERSION) {
            *err = g_strdup_printf("%s:%d: the first key must be "
                                   "femu_nand_profile", path, ln + 1);
            return false;
        }
        first = false;
        if (seen[k]) {
            *err = g_strdup_printf("%s:%d: key '%s' given twice", path, ln + 1,
                                   key);
            return false;
        }
        if (k >= K_REQ_NR && p->version < 2) {
            *err = g_strdup_printf("%s:%d: key '%s' requires "
                                   "femu_nand_profile = 2", path, ln + 1, key);
            return false;
        }
        seen[k] = true;
        if (k >= K_TYPE && k < K_REQ_NR) {
            p->val[k - K_TYPE].line = ln + 1;
        }

        switch (k) {
        case K_VERSION:
            if (!strcmp(val, "1")) {
                p->version = 1;
            } else if (!strcmp(val, "2")) {
                p->version = 2;
            } else {
                *err = g_strdup_printf("%s:%d: version '%s' is not supported; "
                                       "this FEMU reads version 1 or 2", path,
                                       ln + 1, val);
                return false;
            }
            break;
        case K_NAME:
            if (!*val || strlen(val) >= NAND_PROFILE_NAME_MAX) {
                *err = g_strdup_printf("%s:%d: name must have 1 to %d "
                                       "characters", path, ln + 1,
                                       NAND_PROFILE_NAME_MAX - 1);
                return false;
            }
            g_strlcpy(p->name, val, sizeof(p->name));
            break;
        case K_TYPE:
            p->nand_type = nand_profile_type(val);
            if (p->nand_type < 0) {
                *err = g_strdup_printf("%s:%d: nand_type must be none, slc, "
                                       "mlc, tlc or qlc", path, ln + 1);
                return false;
            }
            break;
        case K_ONFI_MODE:
            if (!nand_profile_num(val, 0, 26, &num)) {
                *err = g_strdup_printf("%s:%d: onfi_mode must be 0 to 26",
                                       path, ln + 1);
                return false;
            }
            p->onfi_mode = (int)num;
            break;
        case K_PE_RATED:
            if (!nand_profile_num(val, 1, INT32_MAX, &num)) {
                *err = g_strdup_printf("%s:%d: pe_cycles_rated must be 1 to "
                                       "%d", path, ln + 1, INT32_MAX);
                return false;
            }
            p->pe_cycles_rated = num;
            break;
        case K_PROFILE_CLASS:
            p->profile_class = nand_profile_class_parse(val);
            if (p->profile_class < 0) {
                *err = g_strdup_printf("%s:%d: profile_class must be "
                                       "synthetic, literature, calibrated or "
                                       "validated", path, ln + 1);
                return false;
            }
            break;
        default: {
            int64_t lo = (k <= K_ERASE || k >= K_REQ_NR) ? 1 : 0;

            /* array times are at least 1 ns; bus phases may be 0 */
            if (!nand_profile_num(val, lo, INT32_MAX, &num)) {
                *err = g_strdup_printf("%s:%d: %s must be a whole number of "
                                       "ns from %" PRId64 " to %d", path,
                                       ln + 1, key, lo, INT32_MAX);
                return false;
            }
            switch (k) {
            case K_READ:
                p->read_ns = num;
                break;
            case K_PROGRAM:
                p->program_ns = num;
                break;
            case K_ERASE:
                p->erase_ns = num;
                break;
            case K_CMD:
                p->cmd_addr_ns = num;
                break;
            case K_XFER:
                p->xfer_ns = num;
                break;
            case K_STATUS:
                p->status_ns = num;
                break;
            case K_RD_LOWER:
            case K_RD_CENTER:
            case K_RD_UPPER:
            case K_RD_TOP:
                p->read_page_ns[k - K_RD_LOWER] = num;
                p->has_page_lat = true;
                break;
            default:
                p->prog_page_ns[k - K_PG_LOWER] = num;
                p->has_page_lat = true;
                break;
            }
            break;
        }
        }
    }
    for (int k = 0; k < K_REQ_NR; k++) {
        if (!seen[k]) {
            *err = g_strdup_printf("%s: missing key '%s' at end of file", path,
                                   nand_profile_keys[k]);
            return false;
        }
    }
    return true;
}
