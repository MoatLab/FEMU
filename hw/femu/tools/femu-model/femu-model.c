/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Standalone Tier-3 CLI runner for FEMU's Tier-2 BBSSD, FDP, and ZNS engines.
 * Links only qemuutil and core storage/media model objects (no QEMU emulator).
 */

#include "qemu/osdep.h"
#include "hw/femu/inc/femu-model.h"
#include <errno.h>
#include <getopt.h>
#include <math.h>
#include <time.h>
#include <sys/stat.h>

typedef struct TraceRow {
    size_t ordinal;
    uint64_t t_submit;
    uint64_t t_cqe;
    uint32_t sqid;
    uint32_t cid;
    uint32_t nsid;
    uint32_t opcode;
    uint64_t slba;
    uint32_t nlb;
    uint16_t status;
    uint16_t dspec;
    bool     has_range;
    bool     has_placement;
    bool     has_fua, has_deac, deac;
    bool     fua;
} TraceRow;

static uint64_t monotonic_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Keep the standalone CLI independent of the full QEMU osdep macros. */
static uint64_t ceil_div_u64(uint64_t value, uint64_t unit)
{
    return value / unit + (value % unit != 0);
}

static uint64_t u64_max(uint64_t a, uint64_t b)
{
    return a > b ? a : b;
}

static bool parse_u64_tok(const char *s, int base, uint64_t *out)
{
    gchar *end = NULL;
    guint64 v;

    if (!s || !g_ascii_isdigit(*s)) {
        return false;
    }
    errno = 0;
    v = g_ascii_strtoull(s, &end, (guint)base);
    if (errno != 0 || !end || *end != '\0') {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static bool parse_bounded(const char *text, int base, uint64_t min,
                          uint64_t max, uint64_t *value)
{
    return parse_u64_tok(text, base, value) && *value >= min && *value <= max;
}

static bool parse_nonnegative(const char *text, double *value)
{
    char *end = NULL;

    errno = 0;
    *value = g_ascii_strtod(text, &end);
    return !errno && end != text && !*end && isfinite(*value) && *value >= 0;
}

static void trim_crlf(char *s)
{
    size_t len = strlen(s);

    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r')) {
        s[--len] = '\0';
    }
}

/* QEMU logs completions, which can arrive out of submission order. */
static int trace_submit_order(const void *a, const void *b)
{
    const TraceRow *x = a, *y = b;

    if (x->t_submit != y->t_submit) {
        return x->t_submit < y->t_submit ? -1 : 1;
    }
    return (x->ordinal > y->ordinal) - (x->ordinal < y->ordinal);
}

/* Stop at the delimiter without splitting or copying the input row. */
static bool trace_number(const char **cursor, bool decimal, uint64_t *out)
{
    const char *s = *cursor;
    uint64_t value = 0;

    if (*s < '0' || *s > '9') {
        return false;
    }
    if (!decimal && *s == '0' && s[1] && s[1] != ',') {
        char *end;

        /* Preserve base-0 parsing of octal and hexadecimal input. */
        errno = 0;
        value = g_ascii_strtoull(s, &end, 0);
        if (errno) {
            return false;
        }
        s = end;
    } else {
        do {
            unsigned digit = *s++ - '0';

            if (value > UINT64_MAX / 10 ||
                (value == UINT64_MAX / 10 && digit > UINT64_MAX % 10)) {
                return false;
            }
            value = value * 10 + digit;
        } while (*s >= '0' && *s <= '9');
    }
    *cursor = s;
    *out = value;
    return true;
}

static bool parse_trace_row(const char *line, TraceRow *row)
{
    enum {
        SUBMIT, CQE, SQ, CID, NS, OP, SLBA, NLB, STATUS, DSPEC, FUA, DEAC, NCOLS
    };
    static const uint64_t max_value[NCOLS] = {
        UINT64_MAX, UINT64_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT8_MAX,
        UINT64_MAX, UINT32_MAX, UINT16_MAX, UINT16_MAX, 1, 1
    };
    uint64_t v[NCOLS] = { 0 };
    bool present[NCOLS] = { false };
    unsigned col = 0;

    for (;;) {
        if (*line == ',' || !*line) {
            if (col != CQE && col != SLBA && col != NLB &&
                col != STATUS && col != DSPEC) {
                return false;
            }
        } else {
            if (!trace_number(&line, col >= FUA, &v[col]) ||
                v[col] > max_value[col]) {
                return false;
            }
            present[col] = true;
        }
        if (!*line) {
            break;
        }
        if (*line++ != ',' || ++col == NCOLS) {
            return false;
        }
    }
    if (col < STATUS || present[SLBA] != present[NLB] ||
        (v[FUA] && v[OP] != 0x01 && v[OP] != 0x08) ||
        (v[DEAC] && v[OP] != 0x08)) {
        return false;
    }
    row->t_submit = v[SUBMIT];
    row->t_cqe = v[CQE];
    row->sqid = v[SQ];
    row->cid = v[CID];
    row->nsid = v[NS];
    row->opcode = v[OP];
    row->slba = v[SLBA];
    row->nlb = v[NLB];
    row->status = v[STATUS];
    row->dspec = v[DSPEC];
    row->has_range = present[SLBA];
    row->has_placement = present[DSPEC];
    row->has_fua = present[FUA];
    row->has_deac = present[DEAC];
    row->deac = v[DEAC];
    row->fua = v[FUA];
    return true;
}

static TraceRow *load_trace_csv(const char *path, size_t *count_out)
{
    FILE *fp = fopen(path, "r");
    TraceRow *rows = NULL;
    size_t cap = 0, cnt = 0, lineno = 0;
    char buf[512];
    bool ordered = true;

    if (!fp) {
        fprintf(stderr, "femu-model: cannot open trace '%s'\n", path);
        return NULL;
    }
    while (fgets(buf, sizeof(buf), fp)) {
        TraceRow row = { .ordinal = cnt };

        lineno++;
        if (!strchr(buf, '\n') && !feof(fp)) {
            goto malformed;
        }
        trim_crlf(buf);
        if (!buf[0] || buf[0] == '#' ||
            (!cnt && !strncmp(buf, "t_submit", 8))) {
            continue;
        }
        if (!parse_trace_row(buf, &row)) {
            goto malformed;
        }
        if (cnt == cap) {
            size_t ncap = cap ? cap * 2 : 1024;
            TraceRow *tmp = g_try_realloc_n(rows, ncap, sizeof(*rows));

            if (!tmp) {
                fprintf(stderr, "femu-model: trace allocation failed\n");
                goto fail;
            }
            rows = tmp;
            cap = ncap;
        }
        if (cnt && row.t_submit < rows[cnt - 1].t_submit) {
            ordered = false;
        }
        rows[cnt++] = row;
    }
    if (ferror(fp) || !cnt) {
        fprintf(stderr, "femu-model: unreadable or empty trace '%s'\n", path);
        goto fail;
    }
    fclose(fp);
    if (!ordered) {
        qsort(rows, cnt, sizeof(*rows), trace_submit_order);
    }
    *count_out = cnt;
    return rows;

malformed:
    fprintf(stderr, "femu-model: malformed trace '%s' at line %zu\n",
            path, lineno);
fail:
    fclose(fp);
    g_free(rows);
    return NULL;
}

/* Also compare parent directories for two outputs that don't exist yet. */
static bool replay_same_file(const char *a, const char *b)
{
    if (!a || !b) {
        return false;
    }
#ifdef _WIN32
    g_autofree char *ca = g_canonicalize_filename(a, NULL);
    g_autofree char *cb = g_canonicalize_filename(b, NULL);

    return !g_ascii_strcasecmp(ca, cb);
#else
    struct stat sa, sb;

    if (!stat(a, &sa) && !stat(b, &sb)) {
        return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
    }
    g_autofree char *name_a = g_path_get_basename(a);
    g_autofree char *name_b = g_path_get_basename(b);
    g_autofree char *dir_a = g_path_get_dirname(a);
    g_autofree char *dir_b = g_path_get_dirname(b);

    return !strcmp(a, b) ||
           (!strcmp(name_a, name_b) && !stat(dir_a, &sa) && !stat(dir_b, &sb) &&
            sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino);
#endif
}

static bool replay_outputs_distinct(const char *trace, const char *csv,
                                    const char *load, const char *save)
{
#ifdef __linux__
    g_autofree char *lock = save ? g_strconcat(save, ".lock", NULL) : NULL;

    if (replay_same_file(lock, csv) || replay_same_file(lock, trace) ||
        replay_same_file(lock, load)) {
        fprintf(stderr, "femu-model: checkpoint lock conflicts with replay "
                "input or output\n");
        return false;
    }
#endif
    /* Loading and republishing the same checkpoint is intentional. */
    if (replay_same_file(trace, csv) || replay_same_file(trace, save) ||
        replay_same_file(csv, load) || replay_same_file(csv, save)) {
        fprintf(stderr, "femu-model: trace, CSV output and checkpoint paths "
                "must be distinct\n");
        return false;
    }
    return true;
}

/* Append unpadded decimal digits without a terminating NUL. */
static inline char *trace_decimal(char *dst, uint64_t value)
{
    char digits[20];
    char *end = digits + sizeof(digits);
    char *p = end;

    if (value < 10) {
        *dst++ = '0' + value;
        return dst;
    }
    do {
        *--p = '0' + value % 10;
        value /= 10;
    } while (value);
    memcpy(dst, p, end - p);
    return dst + (end - p);
}

static inline char *trace_hex_byte(char *dst, uint8_t value)
{
    static const char hex[] = "0123456789abcdef";

    *dst++ = hex[value >> 4];
    *dst++ = hex[value & 15];
    return dst;
}

static bool write_trace_csv(const char *path, const TraceRow *rows, size_t cnt,
                            bool extended)
{
    FILE *fp = fopen(path, "w");
    bool with_fua = false, with_deac = false;
    bool ok = true;

    if (!fp) {
        fprintf(stderr, "femu-model: cannot open output '%s'\n", path);
        return false;
    }
    for (size_t i = 0; extended && i < cnt; i++) {
        with_fua |= rows[i].has_fua;
        with_deac |= rows[i].has_deac;
    }
    fprintf(fp, "t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status%s\n",
            with_deac ? ",dspec,fua,deac" : with_fua ? ",dspec,fua" :
            extended ? ",dspec" : "");
    for (size_t i = 0; i < cnt && !ferror(fp); i++) {
        const TraceRow *r = &rows[i];
        bool emit_range = r->has_range &&
                          (extended || r->opcode == 0x01 || r->opcode == 0x02 ||
                           r->opcode == 0x05 || r->opcode == 0x08 ||
                           r->opcode == 0x0c || r->opcode == 0x7d);

        /*
         * Three u64, four u32, opcode, status, placement, two flags,
         * eleven separators and newline, at most 129 bytes.
         */
        char line[3 * 20 + 4 * 10 + 4 + 6 + 5 + 2 + 12];
        char *p = trace_decimal(line, r->t_submit);

        *p++ = ',';
        p = trace_decimal(p, r->t_cqe);
        *p++ = ',';
        p = trace_decimal(p, r->sqid);
        *p++ = ',';
        p = trace_decimal(p, r->cid);
        *p++ = ',';
        p = trace_decimal(p, r->nsid);
        *p++ = ',';
        *p++ = '0';
        *p++ = 'x';
        p = trace_hex_byte(p, r->opcode);
        *p++ = ',';
        if (emit_range) {
            p = trace_decimal(p, r->slba);
            *p++ = ',';
            p = trace_decimal(p, r->nlb);
        } else {
            *p++ = ',';
        }
        *p++ = ',';
        *p++ = '0';
        *p++ = 'x';
        p = trace_hex_byte(p, r->status >> 8);
        p = trace_hex_byte(p, r->status);
        if (extended) {
            *p++ = ',';
            if (r->has_placement) {
                p = trace_decimal(p, r->dspec);
            }
            if (with_fua) {
                *p++ = ',';
                *p++ = '0' + r->fua;
            }
            if (with_deac) {
                *p++ = ',';
                *p++ = '0' + r->deac;
            }
        }
        *p++ = '\n';
        if (fwrite(line, 1, p - line, fp) != (size_t)(p - line)) {
            ok = false;
            break;
        }
    }
    ok = ok && !ferror(fp);
    if (fclose(fp) || !ok) {
        fprintf(stderr, "femu-model: failed writing trace '%s'\n", path);
        return false;
    }
    return true;
}

/*
 * Slots form a min-heap of completion times. Consuming the earliest free
 * slot keeps the issue clock monotonic even when latency varies by die.
 */
static void slot_complete(uint64_t *slots, size_t depth, uint64_t done)
{
    size_t i = 0;

    while (i < depth / 2) {
        size_t child = 2 * i + 1;

        if (child + 1 < depth && slots[child + 1] < slots[child]) {
            child++;
        }
        if (slots[child] >= done) {
            break;
        }
        slots[i] = slots[child];
        i = child;
    }
    slots[i] = done;
}

typedef struct FemuCompState {
    double compress_ratio;
    uint32_t thin_limit_pct;
    uint64_t pg_sz;
    uint64_t lbas_per_pg;
    uint64_t capacity;
    uint64_t ns_lbas;
    uint8_t *live;
    uint64_t phys_used_bytes;
    uint64_t container_fill;
    FtlIo tail;
    uint64_t logical_write_pages;
    uint64_t packed_write_pages;
    uint64_t thin_alerts;
    bool thin_above;
} FemuCompState;

static uint64_t comp_bytes(const FemuCompState *cs, uint64_t lpn)
{
    uint64_t span = MIN(cs->pg_sz, cs->capacity - lpn * cs->pg_sz);

    return MAX(1.0, (double)span / cs->compress_ratio);
}

static void comp_account(FemuCompState *cs, uint64_t first, uint64_t end,
                         bool live)
{
    for (uint64_t lpn = first; lpn < end; lpn++) {
        uint8_t *byte = &cs->live[lpn / 8];
        uint8_t bit = 1U << (lpn % 8);

        if (live && !(*byte & bit)) {
            *byte |= bit;
            cs->phys_used_bytes += comp_bytes(cs, lpn);
        } else if (!live && (*byte & bit)) {
            *byte &= ~bit;
            cs->phys_used_bytes -= comp_bytes(cs, lpn);
        }
    }
    if (cs->thin_limit_pct) {
        bool above = (__uint128_t)cs->phys_used_bytes * 100 >=
                     (__uint128_t)cs->capacity * cs->thin_limit_pct;

        if (above && !cs->thin_above) {
            cs->thin_alerts++;
        }
        cs->thin_above = above;
    }
}

static void comp_note_discard(FemuCompState *cs, uint64_t slba, uint32_t nlb)
{
    if (cs->live && nlb) {
        uint64_t first = ceil_div_u64(slba, cs->lbas_per_pg);
        uint64_t limit = slba + nlb;
        uint64_t end = limit == cs->ns_lbas ?
                       ceil_div_u64(limit, cs->lbas_per_pg) :
                       limit / cs->lbas_per_pg;

        comp_account(cs, first, end, false);
    }
}

/* Seal before a barrier or trim so a later flush cannot revive data. */
static FtlResult comp_seal(FemuBlockEngine *eng, FemuIssue *iss,
                           FemuCompState *cs)
{
    FtlResult res = { 0 };

    if (cs->container_fill) {
        res = ftl_submit(eng, iss, &cs->tail);
        if (res.status == FEMU_MODEL_OK) {
            cs->container_fill = 0;
            cs->packed_write_pages++;
            iss->arrival_ns = res.completion_ns;
        }
    }
    return res;
}

static FtlResult comp_submit_io(FemuBlockEngine *eng, const FemuIssue *iss,
                                FtlIo *io, FemuCompState *cs)
{
    FtlResult res = { .completion_ns = iss->arrival_ns };
    uint64_t first, end, emit, fill = 0;

    if (!cs->live ||
        (io->op != FTL_OP_WRITE && io->op != FTL_OP_WRITE_ZEROES) ||
        !io->nlb ||
        io->slba >= cs->ns_lbas || io->nlb > cs->ns_lbas - io->slba) {
        return ftl_submit(eng, iss, io);
    }
    first = io->slba / cs->lbas_per_pg;
    end = ceil_div_u64(io->slba + io->nlb, cs->lbas_per_pg);
    emit = end - first;
    if (cs->compress_ratio > 1.0) {
        FtlIo packed = *io;
        uint64_t bytes = cs->container_fill;

        for (uint64_t lpn = first; lpn < end; lpn++) {
            bytes += comp_bytes(cs, lpn);
        }
        emit = bytes / cs->pg_sz;
        fill = bytes % cs->pg_sz;
        /* FUA starts with a drained container and seals its own tail. */
        if (fill && (io->flags & FTL_IO_F_FUA)) {
            emit++;
            fill = 0;
        }
        if (emit) {
            uint64_t count = MIN(emit * cs->lbas_per_pg,
                                 cs->ns_lbas - first * cs->lbas_per_pg);

            if (count > UINT32_MAX) {
                res.status = FEMU_MODEL_ERR_INVALID;
                return res;
            }
            packed.slba = first * cs->lbas_per_pg;
            packed.nlb = count;
            packed.write_buf = NULL;
            res = ftl_submit(eng, iss, &packed);
        }
    } else {
        res = ftl_submit(eng, iss, io);
    }
    if (res.status == FEMU_MODEL_OK) {
        cs->container_fill = fill;
        if (fill) {
            cs->tail = *io;
            cs->tail.slba = (end - 1) * cs->lbas_per_pg;
            cs->tail.nlb = MIN(cs->lbas_per_pg, cs->ns_lbas - cs->tail.slba);
            cs->tail.write_buf = NULL;
        }
        cs->logical_write_pages += end - first;
        cs->packed_write_pages += emit;
        comp_account(cs, first, end, true);
    }
    return res;
}

typedef struct SynthWorkload {
    bool extended_trace;
    uint64_t ops;
    uint32_t read_pct;
    double   zipf_alpha;
    uint64_t gap;
    bool mapping_digest;
    uint64_t seed;
    bool     latency_pct;
} SynthWorkload;

static int cmp_u64_asc(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;

    return (x > y) - (x < y);
}

static uint64_t synth_next_rng(uint64_t *st)
{
    uint64_t x = *st ? *st : 0x9e3779b97f4a7c15ULL;

    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *st = x;
    return x * 0x2545f4914f6cdd1dULL;
}

typedef struct ReplaySamples {
    uint64_t *values;
    size_t capacity;
    uint64_t seen;
    uint64_t failed;
    uint64_t rng;
} ReplaySamples;

static bool replay_samples_init(ReplaySamples *samples, uint64_t commands,
                                bool enabled)
{
    *samples = (ReplaySamples) { .rng = 0x8918be1728db92d5ULL };
    if (enabled && commands) {
        samples->capacity = MIN(commands, 65536U);
        samples->values = calloc(samples->capacity, sizeof(uint64_t));
        return samples->values != NULL;
    }
    return true;
}

static void replay_record(ReplaySamples *samples, uint16_t status,
                          uint64_t latency_ns)
{
    if (status != FEMU_MODEL_OK) {
        samples->failed++;
        return;
    }
    if (samples->capacity) {
        /* Algorithm R, with a separate stream from workload generation. */
        uint64_t slot = samples->seen++;

        if (slot >= samples->capacity) {
            slot = synth_next_rng(&samples->rng) % samples->seen;
        }
        if (slot < samples->capacity) {
            samples->values[slot] = latency_ns;
        }
    }
}

static void replay_print_samples(ReplaySamples *samples)
{
    size_t n = MIN(samples->seen, samples->capacity);
    uint64_t *values = samples->values;

    printf(",\n"
           "  \"failed_commands\": %" PRIu64 ",\n"
           "  \"latency_samples\": %zu", samples->failed, n);
    if (n) {
        qsort(values, n, sizeof(*values), cmp_u64_asc);
        printf(",\n"
               "  \"p50_us\": %.3f,\n"
               "  \"p99_us\": %.3f,\n"
               "  \"p999_us\": %.3f",
               (double)values[(n * 50 - 1) / 100] / 1000.0,
               (double)values[(n * 99 - 1) / 100] / 1000.0,
               (double)values[(n * 999 - 1) / 1000] / 1000.0);
    }
}

/*
 * Queue slots are a min-heap. The last command issued need not finish
 * last. Count from the first admission, excluding the trace time origin
 * and host work such as loading or writing the checkpoint.
 */
static void replay_print_duration(const uint64_t *slots, int depth,
                                  uint64_t start)
{
    uint64_t end = start;

    for (int i = 0; i < depth; i++) {
        end = u64_max(end, slots[i]);
    }
    printf(",\n  \"simulated_elapsed_ns\": %" PRIu64, end - start);
}

static uint64_t replay_rate(uint64_t commands, uint64_t elapsed_ns)
{
    __uint128_t rate = (__uint128_t)commands * 1000000000ULL / elapsed_ns;

    return MIN(rate, UINT64_MAX);
}

typedef struct ZipfSampler {
    double mass[64], total, alpha;
    uint64_t n;
    unsigned buckets;
} ZipfSampler;

/*
 * Dyadic rejection sampler. The envelope on [2^j,2^(j+1)) is
 * (2^j)^-alpha. Accepting with (2^j/k)^alpha gives mass k^-alpha.
 */
static ZipfSampler zipf_init(uint64_t n, double alpha)
{
    ZipfSampler z = { .alpha = alpha, .n = n };

    for (uint64_t lo = 1; lo && lo <= n; lo <<= 1) {
        z.total += MIN(lo, n - lo + 1) * pow((double)lo, -alpha);
        z.mass[z.buckets++] = z.total;
    }
    return z;
}

static double synth_unit(uint64_t *rng)
{
    return (synth_next_rng(rng) >> 11) / 0x1p53;
}

static uint64_t synth_pick_lpn(uint64_t *rng, const ZipfSampler *z)
{
    if (z->n <= 1) {
        return 0;
    }
    if (!z->alpha) {
        return synth_next_rng(rng) % z->n;
    }
    for (;;) {
        double u = synth_unit(rng) * z->total;
        unsigned i = 0;
        uint64_t lo, k;

        while (i + 1 < z->buckets && u >= z->mass[i]) {
            i++;
        }
        lo = UINT64_C(1) << i;
        k = lo + synth_next_rng(rng) % MIN(lo, z->n - lo + 1);
        if (synth_unit(rng) < pow((double)lo / k, z->alpha)) {
            return k - 1;
        }
    }
}

/*
 * Retire outstanding commands without sending a flush. All queue slots
 * restart at the same cut boundary, including a slot with no prior I/O.
 */
static uint64_t block_cut(FemuBlockEngine *eng, uint64_t *slots, int depth,
                          uint64_t issue_ns)
{
    uint64_t cut = issue_ns;

    for (int i = 0; i < depth; i++) {
        cut = u64_max(cut, slots[i]);
    }
    ftl_power_cut(eng, cut);
    for (int i = 0; i < depth; i++) {
        slots[i] = cut;
    }
    return cut;
}

/*
 * Keep the replay clock in the signed nanosecond range used by QEMU.
 * Never publish a completion that wrapped behind its admission time.
 */
static bool replay_time_valid(uint64_t start, uint64_t done)
{
    return done >= start && done <= INT64_MAX;
}

static int run_block_engine(const FemuBlockConfig *cfg, TraceRow *rows,
                            size_t nrows, const SynthWorkload *sw, int depth,
                            const char *from_ckpt, const char *save_ckpt,
                            bool checked, const char *out_path,
                            double compress_ratio,
                            uint32_t thin_limit_pct, uint64_t cut_after)
{
    uint64_t cut_ns = 0;
    char *err = NULL;
    FemuBlockEngine *eng = ftl_engine_create(cfg, &err);
    FtlEngineStats st, baseline, published;
    uint64_t save_ns = 0;
    char mapping[65] = { 0 };
    uint64_t t0;
    uint64_t t1;
    uint64_t *slot_free = NULL;
    ReplaySamples samples;
    uint64_t bench_ops = sw ? sw->ops : 0;
    size_t total_ops = nrows ? nrows : (size_t)bench_ops;
    FemuCompState cs = {
        .compress_ratio = compress_ratio,
        .thin_limit_pct = thin_limit_pct,
        .pg_sz = (uint64_t)cfg->secsz * cfg->secs_per_pg,
        .lbas_per_pg = ((uint64_t)cfg->secsz * cfg->secs_per_pg) /
                       cfg->lba_bytes,
        .capacity = cfg->devsz_mb << 20,
        .ns_lbas = (cfg->devsz_mb << 20) / cfg->lba_bytes,
    };

    if (!eng) {
        fprintf(stderr, "femu-model: create failed: %s\n",
                err ? err : "unknown");
        free(err);
        return 1;
    }
    if (compress_ratio > 1.0 || thin_limit_pct) {
        uint64_t pages = ceil_div_u64(cs.ns_lbas, cs.lbas_per_pg);

        cs.live = calloc(ceil_div_u64(pages, 8), 1);
        if (!cs.live) {
            ftl_engine_destroy(eng);
            return 1;
        }
    }
    if (from_ckpt && !(checked ? ftl_engine_load_checked : ftl_engine_load)(
            eng, from_ckpt, &err)) {
        fprintf(stderr, "femu-model: load checkpoint failed: %s\n",
                err ? err : "unknown");
        free(err);
        free(cs.live);
        ftl_engine_destroy(eng);
        return 1;
    }
    if (depth < 1) {
        depth = 1;
    }
    slot_free = calloc((size_t)depth, sizeof(uint64_t));
    if (!slot_free) {
        free(cs.live);
        ftl_engine_destroy(eng);
        return 1;
    }
    if (!replay_samples_init(&samples, total_ops, sw && sw->latency_pct)) {
        free(slot_free);
        free(cs.live);
        ftl_engine_destroy(eng);
        return 1;
    }

    ftl_engine_stats(eng, &baseline);
    t0 = monotonic_ns();
    if (nrows > 0) {
        for (size_t i = 0; i < nrows; i++) {
            TraceRow *r = &rows[i];
            uint64_t due = r->t_submit;
            uint64_t issue_ns = u64_max(due, slot_free[0]);
            FemuIssue iss = {
                .id = i + 1,
                .arrival_ns = issue_ns,
                .sequence = i + 1,
                .domain_id = r->nsid,
                .flags = r->opcode,
            };
            FtlResult res;

            bool trim = r->opcode == 0x09 || r->deac;

            memset(&res, 0, sizeof(res));
            if (r->opcode == 0x00 ||
                ((trim || r->fua) && r->has_range && r->nlb &&
                 r->slba < cs.ns_lbas &&
                 r->nlb <= cs.ns_lbas - r->slba)) {
                res = comp_seal(eng, &iss, &cs);
                if (!replay_time_valid(issue_ns, iss.arrival_ns)) {
                    goto time_error;
                }
                if (res.status != FEMU_MODEL_OK) {
                    goto record_result;
                }
            }
            if (r->opcode == 0x00) {
                res = ftl_flush(eng, &iss, r->nsid);
            } else if (!r->has_range || !r->nlb) {
                res.status = FEMU_MODEL_ERR_INVALID;
                res.completion_ns = issue_ns;
            } else if (trim) {
                FtlDiscardRange dr = { .slba = r->slba, .nlb = r->nlb };

                res = ftl_discard(eng, &iss, r->nsid, &dr, 1);
            } else {
                FtlIo io;

                memset(&io, 0, sizeof(io));
                io.nsid = r->nsid;
                io.slba = r->slba;
                io.nlb = r->nlb;
                io.placement_id = r->dspec;
                if (!r->has_placement) {
                    io.flags |= FTL_IO_F_NO_PLACEMENT;
                }
                if (r->opcode == 0x01) {
                    io.op = FTL_OP_WRITE;
                    io.flags |= FTL_IO_F_TIMING_ONLY;
                    if (r->fua) {
                        io.flags |= FTL_IO_F_FUA;
                    }
                } else if (r->opcode == 0x02) {
                    io.op = FTL_OP_READ;
                } else if (r->opcode == 0x08) {
                    io.op = FTL_OP_WRITE_ZEROES;
                    io.flags |= r->fua ? FTL_IO_F_FUA : 0;
                } else if (r->opcode == 0x05) {
                    io.op = FTL_OP_COMPARE;
                } else {
                    res.status = FEMU_MODEL_ERR_INVALID;
                    res.completion_ns = issue_ns;
                }
                if (res.status == 0) {
                    res = comp_submit_io(eng, &iss, &io, &cs);
                }
            }
            if (trim && res.status == FEMU_MODEL_OK) {
                comp_note_discard(&cs, r->slba, r->nlb);
            }
            res.latency_ns += iss.arrival_ns - issue_ns;
record_result:
            if (!replay_time_valid(iss.arrival_ns, res.completion_ns)) {
                goto time_error;
            }
            r->t_submit = issue_ns;
            r->t_cqe = res.completion_ns;
            r->status = res.status;
            slot_complete(slot_free, depth, MAX(issue_ns, res.completion_ns));
            if (cut_after && i + 1 == cut_after) {
                cut_ns = block_cut(eng, slot_free, depth, issue_ns);
            }
            replay_record(&samples, res.status, res.latency_ns);
        }
    } else {
        uint64_t lbas_per_pg =
            ((uint64_t)cfg->secsz * cfg->secs_per_pg) / cfg->lba_bytes;
        uint64_t max_pgs = ((cfg->devsz_mb << 20) /
                            ((uint64_t)cfg->secsz * cfg->secs_per_pg));
        uint64_t cur_ns = 0;
        uint64_t rng = (sw && sw->seed) ? sw->seed : 0x517cc1b727220a95ULL;
        uint32_t read_pct = sw ? sw->read_pct : 75;
        ZipfSampler sampler = zipf_init(max_pgs, sw->zipf_alpha);
        unsigned rgif = femu_fdp_rgif(cfg->fdp_nrg);

        for (uint64_t i = 0; i < bench_ops; i++) {
            uint64_t lpn = synth_pick_lpn(&rng, &sampler);
            bool is_rd = (synth_next_rng(&rng) % 100ULL) < read_pct;
            uint64_t issue_ns = u64_max(cur_ns, slot_free[0]);
            FemuIssue iss = {
                .id = i + 1,
                .arrival_ns = issue_ns,
                .sequence = i + 1,
                .domain_id = 1,
            };
            FtlIo io = {
                .op = is_rd ? FTL_OP_READ : FTL_OP_WRITE,
                .flags = FTL_IO_F_TIMING_ONLY,
                .nsid = 1,
                .slba = lpn * lbas_per_pg,
                .nlb = (uint32_t)lbas_per_pg,
                .placement_id = cfg->fdp_enabled ?
                    femu_fdp_pid((i / cfg->fdp_nruhs) % cfg->fdp_nrg,
                                 i % cfg->fdp_nruhs, rgif) : 0,
            };
            FtlResult res = comp_submit_io(eng, &iss, &io, &cs);

            if (!replay_time_valid(issue_ns, res.completion_ns)) {
                goto time_error;
            }
            slot_complete(slot_free, depth, MAX(issue_ns, res.completion_ns));
            if (cut_after && i + 1 == cut_after) {
                cut_ns = block_cut(eng, slot_free, depth, issue_ns);
            }
            cur_ns = issue_ns + sw->gap;
            replay_record(&samples, res.status, res.latency_ns);
        }
    }
    t1 = monotonic_ns();
    ftl_engine_stats(eng, &st);
    if (sw->mapping_digest) {
        uint32_t nsid = 1;

        for (size_t i = 0; i < nrows; i++) {
            if (rows[i].nsid != UINT32_MAX) {
                nsid = rows[i].nsid;
                break;
            }
        }
        ftl_engine_mapping_digest(eng, nsid, mapping);
    }
    save_ns = monotonic_ns();

    if (save_ckpt && !(checked ? ftl_engine_save_checked : ftl_engine_save)(
            eng, save_ckpt, &err)) {
        fprintf(stderr, "femu-model: save checkpoint failed: %s\n",
                err ? err : "unknown");
        free(err);
        free(samples.values);
        free(cs.live);
        free(slot_free);
        ftl_engine_destroy(eng);
        return 1;
    }
    save_ns = save_ckpt ? monotonic_ns() - save_ns : 0;
    published = st;
    if (save_ckpt) {
        ftl_engine_stats(eng, &published);
    }
    /* Publication may have resolved a previously dangling CSV symlink. */
    if (out_path && nrows > 0 &&
        (!replay_outputs_distinct(NULL, out_path, from_ckpt, save_ckpt) ||
         !write_trace_csv(out_path, rows, nrows, sw->extended_trace))) {
        free(samples.values);
        free(cs.live);
        free(slot_free);
        ftl_engine_destroy(eng);
        return 1;
    }

    {
        uint64_t dt = t1 > t0 ? t1 - t0 : 1;
        uint64_t ops_sec = replay_rate(total_ops, dt);

        printf("{\n"
               "  \"mode\": \"%s\",\n"
               "  \"commands\": %zu,\n"
               "  \"elapsed_wall_ns\": %" PRIu64 ",\n"
               "  \"ops_per_sec\": %" PRIu64 ",\n"
               "  \"host_write_pages\": %" PRIu64 ",\n"
               "  \"nand_write_pages\": %" PRIu64 ",\n"
               "  \"gc_write_pages\": %" PRIu64 ",\n"
               "  \"bus_write_pages\": %" PRIu64 ",\n"
               "  \"total_erases\": %" PRIu64 ",\n"
               "  \"erase_min\": %u,\n"
               "  \"erase_max\": %u,\n"
               "  \"waf_x1000\": %u,\n"
               "  \"waf_bus_x1000\": %u,\n"
               "  \"oneshot_groups\": %" PRIu64 ",\n"
               "  \"oneshot_seals\": %" PRIu64 ",\n"
               "  \"oneshot_pending\": %u,\n"
               "  \"oneshot_cut_lost_pages\": %" PRIu64 ",\n"
               "  \"dram_row_hits\": %" PRIu64 ",\n"
               "  \"dram_row_conflicts\": %" PRIu64 ",\n"
               "  \"physical_digest\": \"sha256:%s\",\n"
               "  \"victim_digest\": \"0x%016" PRIx64 "\"",
               cfg->fdp_enabled ? "fdp" : "bbssd", total_ops,
               dt, ops_sec,
               st.host_write_pages, st.nand_write_pages, st.gc_write_pages,
               st.bus_write_pages, st.total_erases, st.erase_min,
               st.erase_max, st.waf_x1000, st.waf_bus_x1000,
               st.oneshot_groups, st.oneshot_seals, st.oneshot_pending,
               st.oneshot_cut_lost, st.dram_row_hits, st.dram_row_conflicts,
               st.physical_digest, st.victim_digest);
        printf(",\n  \"successful_ops_per_sec\": %" PRIu64
               ",\n  \"run_host_write_pages\": %" PRIu64
               ",\n  \"run_nand_write_pages\": %" PRIu64
               ",\n  \"run_gc_write_pages\": %" PRIu64
               ",\n  \"run_bus_write_pages\": %" PRIu64
               ",\n  \"run_erases\": %" PRIu64
               ",\n  \"checkpoint_wall_ns\": %" PRIu64
               ",\n  \"checkpoint_nand_write_pages\": %" PRIu64
               ",\n  \"checkpoint_oneshot_seals\": %" PRIu64,
               replay_rate(total_ops - samples.failed, dt),
               st.host_write_pages - baseline.host_write_pages,
               st.nand_write_pages - baseline.nand_write_pages,
               st.gc_write_pages - baseline.gc_write_pages,
               st.bus_write_pages - baseline.bus_write_pages,
               st.total_erases - baseline.total_erases, save_ns,
               published.nand_write_pages - st.nand_write_pages,
               published.oneshot_seals - st.oneshot_seals);
        if (*mapping) {
            printf(",\n  \"mapping_digest\": \"sha256:%s\"", mapping);
        }
        if (cut_after) {
            printf(",\n"
                   "  \"power_cut_after\": %" PRIu64 ",\n"
                   "  \"power_cut_ns\": %" PRIu64, cut_after, cut_ns);
        }
        if (!rows) {
            printf(",\n  \"issue_gap_ns\": %" PRIu64
                   ",\n  \"zipf_alpha\": %.17g", sw->gap, sw->zipf_alpha);
        }
        replay_print_duration(slot_free, depth, nrows ? rows[0].t_submit : 0);
        replay_print_samples(&samples);
        if (compress_ratio > 1.0 || thin_limit_pct) {
            uint64_t cap_bytes = cs.capacity;
            double used_pct = cap_bytes ?
                (double)cs.phys_used_bytes * 100.0 / (double)cap_bytes :
                0.0;

            printf(",\n"
                   "  \"compress_ratio\": %.2f,\n"
                   "  \"logical_write_pages\": %" PRIu64 ",\n"
                   "  \"packed_write_pages\": %" PRIu64 ",\n"
                   "  \"pending_packed_bytes\": %" PRIu64 ",\n"
                   "  \"live_phys_bytes\": %" PRIu64 ",\n"
                   "  \"thin_used_pct\": %.2f,\n"
                   "  \"thin_alerts\": %" PRIu64 "\n"
                   "}\n",
                   compress_ratio, cs.logical_write_pages,
                   cs.packed_write_pages, cs.container_fill, cs.phys_used_bytes,
                   used_pct, cs.thin_alerts);
        } else {
            printf("\n}\n");
        }
    }

    free(samples.values);
    free(cs.live);
    free(slot_free);
    ftl_engine_destroy(eng);
    return 0;

time_error:
    fprintf(stderr, "femu-model: block replay timestamp overflow\n");
    free(samples.values);
    free(cs.live);
    free(slot_free);
    ftl_engine_destroy(eng);
    return 2;
}

/*
 * Fill each zone with 4 KiB appends. Drain outstanding I/O and reset
 * the device only when the next append would exceed zone capacity.
 * Maintenance resets do not consume the requested host operation count.
 */
static bool bench_zns(FemuZnsEngine *eng, const SynthWorkload *sw,
                      uint64_t *slots, int depth, ReplaySamples *samples)
{
    const FemuZnsConfig *cfg = zftl_engine_config(eng);
    uint64_t zones = (cfg->devsz_mb << 20) / cfg->zone_size_bytes;
    uint64_t stride = cfg->zone_size_bytes / cfg->lba_bytes;
    uint64_t pages = cfg->zone_cap_bytes / 4096;
    uint64_t rng = sw->seed ? sw->seed : 0x517cc1b727220a95ULL;
    uint64_t writes = 0, now = 0, drained = 0, seq = 0;
    ZipfSampler sampler = zipf_init(pages * zones, sw->zipf_alpha);
    FemuIssue issue = { .domain_id = 1 };

    if (!pages || !zones || sw->read_pct > 100 ||
        cfg->lba_bytes > 4096 || 4096 % cfg->lba_bytes) {
        return false;
    }
    for (uint64_t i = 0; i < sw->ops; i++) {
        ZftlIo io = { .nsid = 1, .nlb = 4096 / cfg->lba_bytes };
        ZftlResult res;

        now = u64_max(now, slots[0]);
        if (synth_next_rng(&rng) % 100 < sw->read_pct) {
            uint64_t p = synth_pick_lpn(&rng, &sampler);

            io.op = ZFTL_OP_READ;
            io.slba = (p / pages) * stride + (p % pages) * io.nlb;
        } else {
            if (writes == pages * zones) {
                ZftlIo reset = { .op = ZFTL_OP_RESET_ALL, .nsid = 1 };

                issue.id = issue.sequence = ++seq;
                issue.arrival_ns = u64_max(now, drained);
                res = zftl_submit(eng, &issue, &reset);
                if (res.status != FEMU_MODEL_OK ||
                    !replay_time_valid(issue.arrival_ns, res.completion_ns)) {
                    return false;
                }
                now = res.completion_ns;
                writes = 0;
            }
            io.op = ZFTL_OP_APPEND;
            /*
             * Finish one zone before opening the next to avoid partial
             * cache evictions consuming the synthetic capacity.
             */
            io.slba = (writes++ / pages) * stride;
        }
        issue.id = issue.sequence = ++seq;
        issue.arrival_ns = now;
        res = zftl_submit(eng, &issue, &io);
        if (res.status != FEMU_MODEL_OK ||
            !replay_time_valid(now, res.completion_ns)) {
            return false;
        }
        replay_record(samples, res.status, res.latency_ns);
        slot_complete(slots, depth, res.completion_ns);
        drained = u64_max(drained, res.completion_ns);
        now += sw->gap;
    }
    return true;
}

static int run_zns_engine(const FemuZnsConfig *zcfg, TraceRow *rows,
                          size_t nrows, int depth, const char *out_path,
                          const SynthWorkload *sw)
{
    uint64_t count = rows ? nrows : sw->ops;
    char *err = NULL;
    FemuZnsEngine *zeng = zftl_engine_create(zcfg, &err);
    uint64_t *slot_free;
    uint64_t t0;
    uint64_t t1;
    ReplaySamples samples = { 0 };
    FemuZnsStats zst;

    if (!zeng) {
        fprintf(stderr, "femu-model: zns create failed: %s\n",
                err ? err : "unknown");
        free(err);
        return 1;
    }
    if (depth < 1) {
        depth = 1;
    }
    slot_free = calloc((size_t)depth, sizeof(uint64_t));
    if (!slot_free || !replay_samples_init(&samples, count, sw->latency_pct)) {
        free(samples.values);
        free(slot_free);
        zftl_engine_destroy(zeng);
        return 1;
    }

    t0 = monotonic_ns();
    if (!rows && !bench_zns(zeng, sw, slot_free, depth, &samples)) {
        fprintf(stderr, "femu-model: ZNS synthetic workload failed\n");
        free(samples.values);
        free(slot_free);
        zftl_engine_destroy(zeng);
        return 1;
    }
    for (size_t i = 0; i < nrows; i++) {
        TraceRow *r = &rows[i];
        uint64_t due = r->t_submit;
        uint64_t issue_ns = u64_max(due, slot_free[0]);
        FemuIssue iss = {
            .id = i + 1,
            .arrival_ns = issue_ns,
            .sequence = i + 1,
            .domain_id = r->nsid,
        };
        ZftlIo zio;
        ZftlResult zres;

        memset(&zio, 0, sizeof(zio));
        zio.nsid = r->nsid;
        zio.slba = r->slba;
        zio.nlb = r->nlb;
        if (!r->has_range) {
            /* A bare Zone Management Send carries neither action nor SLBA. */
            r->t_submit = r->t_cqe = issue_ns;
            r->status = FEMU_MODEL_ERR_UNSUPPORTED;
            replay_record(&samples, r->status, 0);
            continue;
        }
        if (r->opcode == 0x01) {
            zio.op = ZFTL_OP_WRITE;
        } else if (r->opcode == 0x7d) {
            const FemuZnsConfig *cfg = zftl_engine_config(zeng);
            uint64_t stride = cfg->zone_size_bytes / cfg->lba_bytes;

            /* Completion traces record the landing LBA. Recover the ZSLBA. */
            zio.slba -= zio.slba % stride;
            zio.op = ZFTL_OP_APPEND;
        } else if (r->opcode == 0x02) {
            zio.op = ZFTL_OP_READ;
        } else if (r->opcode == 0x79) {
            zio.op = ZFTL_OP_RESET_ZONE;
        } else {
            r->t_submit = issue_ns;
            r->t_cqe = issue_ns;
            r->status = FEMU_MODEL_ERR_INVALID;
            replay_record(&samples, r->status, 0);
            continue;
        }
        zres = zftl_submit(zeng, &iss, &zio);
        if (!replay_time_valid(issue_ns, zres.completion_ns)) {
            fprintf(stderr, "femu-model: ZNS replay timestamp overflow\n");
            free(samples.values);
            free(slot_free);
            zftl_engine_destroy(zeng);
            return 2;
        }
        r->t_submit = issue_ns;
        r->t_cqe = zres.completion_ns;
        r->status = zres.status;
        replay_record(&samples, zres.status, zres.latency_ns);
        if (zio.op == ZFTL_OP_APPEND && zres.status == FEMU_MODEL_OK) {
            r->slba = zres.appended_slba;
        }
        slot_complete(slot_free, depth, MAX(issue_ns, zres.completion_ns));
    }
    t1 = monotonic_ns();

    if (out_path && nrows > 0 && !write_trace_csv(out_path, rows, nrows,
                                                  sw->extended_trace)) {
        free(samples.values);
        free(slot_free);
        zftl_engine_destroy(zeng);
        return 1;
    }
    {
        uint64_t dt = t1 > t0 ? t1 - t0 : 1;
        uint64_t ops_sec = replay_rate(count, dt);

        zftl_engine_stats(zeng, &zst);
        printf("{\n"
               "  \"mode\": \"znssd\",\n"
               "  \"commands\": %" PRIu64 ",\n"
               "  \"read_ops\": %" PRIu64 ",\n"
               "  \"write_ops\": %" PRIu64 ",\n"
               "  \"elapsed_wall_ns\": %" PRIu64 ",\n"
               "  \"ops_per_sec\": %" PRIu64 ",\n"
               "  \"reset_ops\": %" PRIu64 ",\n"
               "  \"async_resets\": %" PRIu64 ",\n"
               "  \"page_overruns\": %" PRIu64 ",\n"
               "  \"padding_bytes\": %" PRIu64 ",\n"
               "  \"blocks_erased\": %" PRIu64 ",\n"
               "  \"implicit_pages\": %" PRIu64 ",\n"
               "  \"explicit_pages\": %" PRIu64 ",\n"
               "  \"wear_remaps\": %" PRIu64 ",\n"
               "  \"erase_min\": %u,\n"
               "  \"erase_max\": %u,\n"
               "  \"physical_digest\": \"sha256:%s\"",
               count, zst.read_ops, zst.write_ops, dt, ops_sec,
               zst.reset_ops, zst.async_resets,
               zst.page_overruns, zst.padding_bytes, zst.blocks_erased,
               zst.implicit_pages, zst.explicit_pages,
               zst.wear_remaps, zst.erase_min, zst.erase_max,
               zst.physical_digest);
        printf(",\n  \"successful_ops_per_sec\": %" PRIu64
               ",\n  \"read_pages\": %" PRIu64
               ",\n  \"mapped_read_pages\": %" PRIu64
               ",\n  \"mapped_read_fraction\": %.9g",
               replay_rate(count - samples.failed, dt), zst.read_pages,
               zst.mapped_read_pages, zst.read_pages ?
               (double)zst.mapped_read_pages / zst.read_pages : 0.0);
        if (!rows) {
            printf(",\n  \"issue_gap_ns\": %" PRIu64
                   ",\n  \"zipf_alpha\": %.17g", sw->gap, sw->zipf_alpha);
        }
        replay_print_duration(slot_free, depth, nrows ? rows[0].t_submit : 0);
        replay_print_samples(&samples);
        printf("\n}\n");
    }

    free(samples.values);
    free(slot_free);
    zftl_engine_destroy(zeng);
    return zst.page_overruns ? 1 : 0;
}

enum {
    OPT_MODE = 1000,
    OPT_TRACE,
    OPT_OUTPUT,
    OPT_EXTENDED_TRACE,
    OPT_SIZE_MB,
    OPT_BLOCK_SIZE,
    OPT_DEPTH,
    OPT_SECSZ,
    OPT_SECS_PER_PG,
    OPT_CH_XFER_LAT,
    OPT_GC_SEED,
    OPT_BUFFER_THRES_PCENT,
    OPT_TRIM_LAT_NS,
    OPT_L2P_DRAM_NS,
    OPT_DRAM_HIT_NS,
    OPT_DRAM_ROW_BYTES,
    OPT_DRAM_TRP_NS,
    OPT_DRAM_TRCD_NS,
    OPT_DRAM_TCL_NS,
    OPT_NCHS,
    OPT_LUNS,
    OPT_PLS,
    OPT_PGS,
    OPT_BLKS,
    OPT_CXL_GEOMETRY,
    OPT_PG_RD,
    OPT_PG_WR,
    OPT_BLK_ER,
    OPT_CMD_ADDR,
    OPT_PG_XFER,
    OPT_STATUS_LAT,
    OPT_GC_THRES,
    OPT_GC_HIGH,
    OPT_GC_POLICY,
    OPT_BUF_SZ,
    OPT_FDP_NRG,
    OPT_FDP_NRUHS,
    OPT_FDP_RUNS,
    OPT_FDP_NRU,
    OPT_FDP_LPR,
    OPT_ZNS_ZONE_CH,
    OPT_ZNS_ZONE_LUN,
    OPT_ZNS_ZONE_ORDER,
    OPT_ZNS_NUM_WC,
    OPT_ZNS_CH,
    OPT_ZNS_LUN,
    OPT_ZNS_PLANE,
    OPT_ZNS_BLK,
    OPT_ZNS_FT,
    OPT_ZNS_CMD_ADDR_LAT,
    OPT_ZNS_PG_XFER_LAT,
    OPT_ZNS_STATUS_LAT,
    OPT_ZNS_RESET_CMD_NS,
    OPT_ZNS_ZONE_CAP,
    OPT_ZNS_RESET_BY_FILL,
    OPT_ZNS_ROTATE_PLANES,
    OPT_ZNS_WL_ALIGN,
    OPT_ZNS_PE_SUSPEND,
    OPT_ZNS_TSUSP_NS,
    OPT_ZNS_CROSS_ZONE_READ,
    OPT_ZNS_LUN_CONTENTION,
    OPT_ZNS_PAGE_TYPES,
    OPT_ZNS_RD,
    OPT_ZNS_WR,
    OPT_ZNS_ER,
    OPT_POWER_CUT_AFTER,
    OPT_FROM_CKPT,
    OPT_SAVE_CKPT,
    OPT_CHECKED_CKPT,
    OPT_BENCH_OPS,
    OPT_DEP_MODE,
    OPT_PAYLOAD_MODE,
    OPT_SPARSE_MAPS,
    OPT_PI,
    OPT_OPAL,
    OPT_PAYLOAD_COMPRESS,
    OPT_COMPRESS_RATIO,
    OPT_THIN_LIMIT_PCT,
    OPT_PROG_MODE,
    OPT_ONESHOT_PROG_NS,
    OPT_ONESHOT_LATCH_NS,
    OPT_CELL_PAGES,
    OPT_DRAM_BANKS,
    OPT_DRAM_MBPS,
    OPT_FW_CORES,
    OPT_FW_SUBMIT_NS,
    OPT_FW_COMPLETE_NS,
    OPT_PREEMPT_POLICY,
    OPT_ONFI_BUS_GUARDS,
    OPT_ZNS_ASYNC_RESET,
    OPT_ZNS_WEAR_LEVEL,
    OPT_POLICY_PLUGIN,
    OPT_POLICY_PLUGIN_ARG,
    OPT_AGE_GB,
    OPT_AGE_TBW,
    OPT_MIX_READ_PCT,
    OPT_GAP,
    OPT_MAPPING_DIGEST,
    OPT_ZIPF,
    OPT_SEED,
    OPT_LATENCY_PCT,
};

int main(int argc, char **argv)
{
    static const struct option long_opts[] = {
        { "mode", required_argument, NULL, OPT_MODE },
        { "trace", required_argument, NULL, OPT_TRACE },
        { "power-cut-after", required_argument, NULL, OPT_POWER_CUT_AFTER },
        { "output", required_argument, NULL, OPT_OUTPUT },
        { "extended-trace", no_argument, NULL, OPT_EXTENDED_TRACE },
        { "size-mb", required_argument, NULL, OPT_SIZE_MB },
        { "block-size", required_argument, NULL, OPT_BLOCK_SIZE },
        { "depth", required_argument, NULL, OPT_DEPTH },
        { "secsz", required_argument, NULL, OPT_SECSZ },
        { "secs-per-pg", required_argument, NULL, OPT_SECS_PER_PG },
        { "ch-xfer-lat", required_argument, NULL, OPT_CH_XFER_LAT },
        { "gc-seed", required_argument, NULL, OPT_GC_SEED },
        { "buffer-thres-pcent",
            required_argument, NULL, OPT_BUFFER_THRES_PCENT },
        { "trim-lat-ns", required_argument, NULL, OPT_TRIM_LAT_NS },
        { "l2p-dram-ns", required_argument, NULL, OPT_L2P_DRAM_NS },
        { "dram-hit-ns", required_argument, NULL, OPT_DRAM_HIT_NS },
        { "dram-row-bytes", required_argument, NULL, OPT_DRAM_ROW_BYTES },
        { "dram-trp-ns", required_argument, NULL, OPT_DRAM_TRP_NS },
        { "dram-trcd-ns", required_argument, NULL, OPT_DRAM_TRCD_NS },
        { "dram-tcl-ns", required_argument, NULL, OPT_DRAM_TCL_NS },
        { "nchs", required_argument, NULL, OPT_NCHS },
        { "luns-per-ch", required_argument, NULL, OPT_LUNS },
        { "pls-per-lun", required_argument, NULL, OPT_PLS },
        { "pgs-per-blk", required_argument, NULL, OPT_PGS },
        { "cxl-geometry", no_argument, NULL, OPT_CXL_GEOMETRY },
        { "blks-per-pl", required_argument, NULL, OPT_BLKS },
        { "pg-rd-lat", required_argument, NULL, OPT_PG_RD },
        { "pg-wr-lat", required_argument, NULL, OPT_PG_WR },
        { "blk-er-lat", required_argument, NULL, OPT_BLK_ER },
        { "cmd-addr-lat", required_argument, NULL, OPT_CMD_ADDR },
        { "pg-xfer-lat", required_argument, NULL, OPT_PG_XFER },
        { "status-lat", required_argument, NULL, OPT_STATUS_LAT },
        { "gc-thres-pcent", required_argument, NULL, OPT_GC_THRES },
        { "gc-thres-pcent-high", required_argument, NULL, OPT_GC_HIGH },
        { "gc-policy", required_argument, NULL, OPT_GC_POLICY },
        { "buffer-size", required_argument, NULL, OPT_BUF_SZ },
        { "fdp-nrg", required_argument, NULL, OPT_FDP_NRG },
        { "fdp-nruhs", required_argument, NULL, OPT_FDP_NRUHS },
        { "fdp-runs", required_argument, NULL, OPT_FDP_RUNS },
        { "fdp-nru", required_argument, NULL, OPT_FDP_NRU },
        { "fdp-lines-per-ru", required_argument, NULL, OPT_FDP_LPR },
        { "zns-chnls-per-zone", required_argument, NULL, OPT_ZNS_ZONE_CH },
        { "zns-luns-per-zone", required_argument, NULL, OPT_ZNS_ZONE_LUN },
        { "zns-zone-order", required_argument, NULL, OPT_ZNS_ZONE_ORDER },
        { "zns-num-wc", required_argument, NULL, OPT_ZNS_NUM_WC },
        { "zns-num-ch", required_argument, NULL, OPT_ZNS_CH },
        { "zns-num-lun", required_argument, NULL, OPT_ZNS_LUN },
        { "zns-num-plane", required_argument, NULL, OPT_ZNS_PLANE },
        { "zns-num-blk", required_argument, NULL, OPT_ZNS_BLK },
        { "zns-flash-type", required_argument, NULL, OPT_ZNS_FT },
        { "zns-cmd-addr-lat", required_argument, NULL, OPT_ZNS_CMD_ADDR_LAT },
        { "zns-pg-xfer-lat", required_argument, NULL, OPT_ZNS_PG_XFER_LAT },
        { "zns-status-lat", required_argument, NULL, OPT_ZNS_STATUS_LAT },
        { "zns-reset-cmd-ns", required_argument, NULL, OPT_ZNS_RESET_CMD_NS },
        { "zns-zone-cap", required_argument, NULL, OPT_ZNS_ZONE_CAP },
        { "zns-reset-by-fill", no_argument, NULL, OPT_ZNS_RESET_BY_FILL },
        { "zns-rotate-planes", no_argument, NULL, OPT_ZNS_ROTATE_PLANES },
        { "zns-wl-align", no_argument, NULL, OPT_ZNS_WL_ALIGN },
        { "zns-pe-suspend", no_argument, NULL, OPT_ZNS_PE_SUSPEND },
        { "zns-tsusp-ns", required_argument, NULL, OPT_ZNS_TSUSP_NS },
        { "zns-cross-zone-read", no_argument, NULL, OPT_ZNS_CROSS_ZONE_READ },
        { "zns-lun-contention", no_argument, NULL, OPT_ZNS_LUN_CONTENTION },
        { "zns-page-types", no_argument, NULL, OPT_ZNS_PAGE_TYPES },
        { "zns-pg-rd-lat", required_argument, NULL, OPT_ZNS_RD },
        { "zns-pg-wr-lat", required_argument, NULL, OPT_ZNS_WR },
        { "zns-blk-er-lat", required_argument, NULL, OPT_ZNS_ER },
        { "from-checkpoint", required_argument, NULL, OPT_FROM_CKPT },
        { "save-checkpoint", required_argument, NULL, OPT_SAVE_CKPT },
        { "checked-checkpoint", no_argument, NULL, OPT_CHECKED_CKPT },
        { "bench-ops", required_argument, NULL, OPT_BENCH_OPS },
        { "dep-mode", required_argument, NULL, OPT_DEP_MODE },
        { "payload-mode", required_argument, NULL, OPT_PAYLOAD_MODE },
        { "sparse-maps", no_argument, NULL, OPT_SPARSE_MAPS },
        { "pi", no_argument, NULL, OPT_PI },
        { "opal", no_argument, NULL, OPT_OPAL },
        { "payload-compress", no_argument, NULL, OPT_PAYLOAD_COMPRESS },
        { "compress-ratio", required_argument, NULL, OPT_COMPRESS_RATIO },
        { "thin-limit-pct", required_argument, NULL, OPT_THIN_LIMIT_PCT },
        { "prog-mode", required_argument, NULL, OPT_PROG_MODE },
        { "oneshot-prog-ns", required_argument, NULL, OPT_ONESHOT_PROG_NS },
        { "oneshot-latch-ns", required_argument, NULL, OPT_ONESHOT_LATCH_NS },
        { "cell-pages", required_argument, NULL, OPT_CELL_PAGES },
        { "dram-banks", required_argument, NULL, OPT_DRAM_BANKS },
        { "dram-mbps", required_argument, NULL, OPT_DRAM_MBPS },
        { "fw-cores", required_argument, NULL, OPT_FW_CORES },
        { "fw-submit-ns", required_argument, NULL, OPT_FW_SUBMIT_NS },
        { "fw-complete-ns", required_argument, NULL, OPT_FW_COMPLETE_NS },
        { "preempt-policy", required_argument, NULL, OPT_PREEMPT_POLICY },
        { "onfi-bus-guards", no_argument, NULL, OPT_ONFI_BUS_GUARDS },
        { "zns-async-reset", no_argument, NULL, OPT_ZNS_ASYNC_RESET },
        { "zns-wear-level", no_argument, NULL, OPT_ZNS_WEAR_LEVEL },
        { "policy-plugin", required_argument, NULL, OPT_POLICY_PLUGIN },
        { "policy-plugin-arg", required_argument, NULL, OPT_POLICY_PLUGIN_ARG },
        { "age-gb", required_argument, NULL, OPT_AGE_GB },
        { "age-tbw", required_argument, NULL, OPT_AGE_TBW },
        { "mix-read-pct", required_argument, NULL, OPT_MIX_READ_PCT },
        { "issue-gap-ns", required_argument, NULL, OPT_GAP },
        { "mapping-digest", no_argument, NULL, OPT_MAPPING_DIGEST },
        { "zipf", required_argument, NULL, OPT_ZIPF },
        { "seed", required_argument, NULL, OPT_SEED },
        { "latency-pct", no_argument, NULL, OPT_LATENCY_PCT },
        { NULL, 0, NULL, 0 },
    };
    FemuBlockConfig bcfg;
    FemuZnsConfig zcfg;
    const char *mode = "bbssd";
    uint64_t cut_after = 0;
    const char *trace_path = NULL;
    const char *out_path = NULL;
    const char *from_ckpt = NULL;
    const char *save_ckpt = NULL;
    bool checked = false;
    bool explicit_lpr = false;
    bool cxl_geometry = false;
    bool explicit_blocks = false;
    bool explicit_channels = false;
    bool explicit_luns = false;
    SynthWorkload sw = {
        .ops = 0,
        .read_pct = 75,
        .gap = 1000,
        .zipf_alpha = 0.0,
        .seed = 0,
        .latency_pct = false,
    };
    double age_gb = 0.0;
    bool read_pct_set = false;
    int depth = 1;
    int opt, option_index = 0;
    bool want_pi = false;
    bool want_opal = false;
    bool want_payload_compress = false;
    double compress_ratio = 1.0;
    uint32_t thin_limit_pct = 0;
    TraceRow *rows = NULL;
    size_t nrows = 0;
    int rc;

    femu_block_config_default(&bcfg);
    femu_zns_config_default(&zcfg);

    /* Check the full token before narrowing to the destination field. */
#define READ_UINT(field, base, low, high) do {                              \
        uint64_t parsed;                                                    \
        if (!parse_bounded(optarg, base, low, high, &parsed)) {              \
            fprintf(stderr, "femu-model: invalid --%s value '%s'\n",         \
                    long_opts[option_index].name, optarg);                  \
            return 2;                                                       \
        }                                                                   \
        (field) = parsed;                                                   \
    } while (0)

    while ((opt = getopt_long(argc, argv,
                              "", long_opts, &option_index)) != -1) {
        switch (opt) {
        case OPT_MODE:
            mode = optarg;
            break;
        case OPT_POWER_CUT_AFTER:
            if (cut_after || !g_ascii_isdigit(optarg[0]) ||
                !parse_u64_tok(optarg, 10, &cut_after) || !cut_after) {
                fprintf(stderr, "femu-model: specify one positive cut index\n");
                return 2;
            }
            break;
        case OPT_TRACE:
            trace_path = optarg;
            break;
        case OPT_EXTENDED_TRACE:
            sw.extended_trace = true;
            break;
        case OPT_OUTPUT:
            out_path = optarg;
            break;
        case OPT_SIZE_MB:
            READ_UINT(bcfg.devsz_mb, 0, 1, UINT64_MAX >> 20);
            zcfg.devsz_mb = bcfg.devsz_mb;
            break;
        case OPT_BLOCK_SIZE: {
            uint64_t v = 0;

            if (!parse_u64_tok(optarg, 0, &v) || (v != 512 && v != 4096)) {
                fprintf(stderr, "femu-model: --block-size must be 512 or "
                        "4096\n");
                return 2;
            }
            bcfg.lba_bytes = (uint32_t)v;
            zcfg.lba_bytes = bcfg.lba_bytes;
            break;
        }
        case OPT_DEPTH:
            READ_UINT(depth, 10, 1, INT_MAX);
            break;
        case OPT_SECSZ:
            READ_UINT(bcfg.secsz, 0, 1, INT32_MAX);
            break;
        case OPT_SECS_PER_PG:
            READ_UINT(bcfg.secs_per_pg, 0, 1, INT32_MAX);
            break;
        case OPT_CH_XFER_LAT:
            READ_UINT(bcfg.ch_xfer_lat, 0, 0, INT32_MAX);
            break;
        case OPT_GC_SEED:
            READ_UINT(bcfg.gc_seed, 0, 0, UINT64_MAX);
            break;
        case OPT_BUFFER_THRES_PCENT:
            READ_UINT(bcfg.buffer_thres_pcent, 0, 0, 100);
            break;
        case OPT_TRIM_LAT_NS:
            READ_UINT(bcfg.trim_lat_ns, 0, 0, INT32_MAX);
            break;
        case OPT_L2P_DRAM_NS:
            READ_UINT(bcfg.l2p_dram_ns, 0, 0, INT32_MAX);
            break;
        case OPT_DRAM_HIT_NS:
            READ_UINT(bcfg.dram_hit_ns, 0, 0, INT32_MAX);
            break;
        case OPT_DRAM_ROW_BYTES:
            READ_UINT(bcfg.dram_row_bytes, 0, 0, UINT32_MAX);
            break;
        case OPT_DRAM_TRP_NS:
            READ_UINT(bcfg.dram_trp_ns, 0, 0, UINT32_MAX);
            break;
        case OPT_DRAM_TRCD_NS:
            READ_UINT(bcfg.dram_trcd_ns, 0, 0, UINT32_MAX);
            break;
        case OPT_DRAM_TCL_NS:
            READ_UINT(bcfg.dram_tcl_ns, 0, 0, UINT32_MAX);
            break;
        case OPT_CXL_GEOMETRY:
            cxl_geometry = true;
            break;
        case OPT_NCHS:
            explicit_channels = true;
            READ_UINT(bcfg.nchs, 10, 1, INT32_MAX);
            break;
        case OPT_LUNS:
            explicit_luns = true;
            READ_UINT(bcfg.luns_per_ch, 10, 1, INT32_MAX);
            break;
        case OPT_PLS:
            READ_UINT(bcfg.pls_per_lun, 10, 1, INT32_MAX);
            break;
        case OPT_PGS:
            READ_UINT(bcfg.pgs_per_blk, 10, 1, INT32_MAX);
            break;
        case OPT_BLKS:
            explicit_blocks = true;
            READ_UINT(bcfg.blks_per_pl, 10, 1, INT32_MAX);
            break;
        case OPT_PG_RD:
            READ_UINT(bcfg.pg_rd_lat, 10, 0, INT32_MAX);
            break;
        case OPT_PG_WR:
            READ_UINT(bcfg.pg_wr_lat, 10, 0, INT32_MAX);
            break;
        case OPT_BLK_ER:
            READ_UINT(bcfg.blk_er_lat, 10, 0, INT32_MAX);
            break;
        case OPT_CMD_ADDR:
            READ_UINT(bcfg.cmd_addr_lat, 10, 0, INT32_MAX);
            break;
        case OPT_PG_XFER:
            READ_UINT(bcfg.pg_xfer_lat, 10, 0, INT32_MAX);
            break;
        case OPT_STATUS_LAT:
            READ_UINT(bcfg.status_lat, 10, 0, INT32_MAX);
            break;
        case OPT_GC_THRES:
            READ_UINT(bcfg.gc_thres_pcent, 10, 0, 100);
            break;
        case OPT_GC_HIGH:
            READ_UINT(bcfg.gc_thres_pcent_high, 10, 0, 100);
            break;
        case OPT_GC_POLICY:
            if (!*optarg ||
                g_strlcpy(bcfg.gc_policy, optarg, sizeof(bcfg.gc_policy)) >=
                sizeof(bcfg.gc_policy)) {
                fprintf(stderr, "femu-model: invalid GC policy name\n");
                return 2;
            }
            break;
        case OPT_BUF_SZ:
            READ_UINT(bcfg.buffer_size, 10, 0, INT32_MAX);
            break;
        case OPT_FDP_NRG: {
            uint64_t v = 0;

            if (!parse_u64_tok(optarg, 0, &v) || v < 1 || v > UINT16_MAX) {
                fprintf(stderr, "femu-model: --fdp-nrg must be in 1..65535\n");
                return 2;
            }
            bcfg.fdp_nrg = (uint16_t)v;
            break;
        }
        case OPT_FDP_NRUHS: {
            uint64_t v = 0;

            if (!parse_u64_tok(optarg, 0, &v) || v < 1 || v > UINT16_MAX) {
                fprintf(stderr,
                        "femu-model: --fdp-nruhs must be in 1..65535\n");
                return 2;
            }
            bcfg.fdp_nruhs = (uint16_t)v;
            break;
        }
        case OPT_FDP_RUNS:
            READ_UINT(bcfg.fdp_runs, 10, 0, UINT64_MAX);
            break;
        case OPT_FDP_NRU:
            READ_UINT(bcfg.fdp_nru, 10, 1, 65536);
            break;
        case OPT_FDP_LPR:
            explicit_lpr = true;
            READ_UINT(bcfg.fdp_lines_per_ru, 10, 1, INT32_MAX);
            break;
        case OPT_ZNS_ZONE_CH:
            READ_UINT(zcfg.chnls_per_zone, 10, 0, UINT8_MAX);
            break;
        case OPT_ZNS_ZONE_LUN:
            READ_UINT(zcfg.luns_per_zone, 10, 0, UINT8_MAX);
            break;
        case OPT_ZNS_NUM_WC:
            READ_UINT(zcfg.num_wc, 10, 0, UINT32_MAX);
            break;
        case OPT_ZNS_ZONE_ORDER:
            if (strcmp(optarg, "ch") && strcmp(optarg, "lun")) {
                fprintf(stderr,
                        "femu-model: --zns-zone-order expects ch or lun\n");
                return 2;
            }
            zcfg.zone_order_lun = !strcmp(optarg, "lun");
            break;
        case OPT_ZNS_CH: {
            uint64_t v = 0;

            if (!parse_u64_tok(optarg, 0, &v) || v < 1 || v > UINT8_MAX) {
                fprintf(stderr,
                        "femu-model: --zns-num-ch must be in 1..255\n");
                return 2;
            }
            zcfg.num_ch = (uint8_t)v;
            break;
        }
        case OPT_ZNS_LUN: {
            uint64_t v = 0;

            if (!parse_u64_tok(optarg, 0, &v) || v < 1 || v > UINT8_MAX) {
                fprintf(stderr,
                        "femu-model: --zns-num-lun must be in 1..255\n");
                return 2;
            }
            zcfg.num_lun = (uint8_t)v;
            break;
        }
        case OPT_ZNS_PLANE: {
            uint64_t v = 0;

            if (!parse_u64_tok(optarg, 0, &v) || v < 1 || v > UINT8_MAX) {
                fprintf(stderr,
                        "femu-model: --zns-num-plane must be in 1..255\n");
                return 2;
            }
            zcfg.num_plane = (uint8_t)v;
            break;
        }
        case OPT_ZNS_BLK: {
            uint64_t v = 0;

            if (!parse_u64_tok(optarg, 0, &v) || v < 1 || v > UINT8_MAX) {
                fprintf(stderr,
                        "femu-model: --zns-num-blk must be in 1..255\n");
                return 2;
            }
            zcfg.num_blk = (uint8_t)v;
            break;
        }
        case OPT_ZNS_FT: {
            uint64_t v = 0;

            if (!parse_u64_tok(optarg, 0, &v) || v < 1 || v > 4) {
                fprintf(stderr,
                        "femu-model: --zns-flash-type must be in 1..4\n");
                return 2;
            }
            zcfg.flash_type = (uint8_t)v;
            break;
        }
        case OPT_ZNS_CMD_ADDR_LAT:
            READ_UINT(zcfg.cmd_addr_lat_ns, 0, 0, INT64_MAX);
            break;
        case OPT_ZNS_PG_XFER_LAT:
            READ_UINT(zcfg.pg_xfer_lat_ns, 0, 0, INT64_MAX);
            break;
        case OPT_ZNS_STATUS_LAT:
            READ_UINT(zcfg.status_lat_ns, 0, 0, INT64_MAX);
            break;
        case OPT_ZNS_RESET_CMD_NS:
            READ_UINT(zcfg.reset_cmd_ns, 0, 0, INT64_MAX);
            break;
        case OPT_ZNS_ZONE_CAP:
            READ_UINT(zcfg.zone_cap_bytes, 0, 0, INT64_MAX);
            break;
        case OPT_ZNS_RESET_BY_FILL:
            zcfg.reset_by_fill = true;
            break;
        case OPT_ZNS_ROTATE_PLANES:
            zcfg.rotate_planes = true;
            break;
        case OPT_ZNS_WL_ALIGN:
            zcfg.wl_align = true;
            break;
        case OPT_ZNS_PE_SUSPEND:
            zcfg.pe_suspend = true;
            break;
        case OPT_ZNS_TSUSP_NS:
            READ_UINT(zcfg.tsusp_ns, 0, 0, INT64_MAX);
            break;
        case OPT_ZNS_CROSS_ZONE_READ:
            zcfg.cross_zone_read = true;
            break;
        case OPT_ZNS_LUN_CONTENTION:
            zcfg.lun_contention = true;
            break;
        case OPT_ZNS_PAGE_TYPES:
            zcfg.page_types = true;
            break;
        case OPT_ZNS_RD:
            READ_UINT(zcfg.pg_rd_lat_ns, 0, 0, INT64_MAX);
            break;
        case OPT_ZNS_WR:
            READ_UINT(zcfg.pg_wr_lat_ns, 0, 0, INT64_MAX);
            break;
        case OPT_ZNS_ER:
            READ_UINT(zcfg.blk_er_lat_ns, 0, 0, INT64_MAX);
            break;
        case OPT_FROM_CKPT:
            from_ckpt = optarg;
            break;
        case OPT_CHECKED_CKPT:
            checked = true;
            break;
        case OPT_SAVE_CKPT:
            save_ckpt = optarg;
            break;
        case OPT_BENCH_OPS:
            READ_UINT(sw.ops, 0, 0, UINT64_MAX);
            break;
        case OPT_DEP_MODE:
            if (!strcmp(optarg, "detailed")) {
                bcfg.dep_mode = FEMU_DEP_DETAILED;
            } else if (!strcmp(optarg, "aggregate")) {
                bcfg.dep_mode = FEMU_DEP_AGGREGATE;
            } else if (!strcmp(optarg, "off")) {
                bcfg.dep_mode = FEMU_DEP_OFF;
            } else {
                fprintf(stderr, "femu-model: unknown dependency mode '%s'\n",
                        optarg);
                return 2;
            }
            break;
        case OPT_PAYLOAD_MODE:
            if (!strcmp(optarg, "metadata-only")) {
                bcfg.payload_mode = FEMU_PAYLOAD_METADATA_ONLY;
            } else if (!strcmp(optarg, "bytes")) {
                bcfg.payload_mode = FEMU_PAYLOAD_BYTES;
            } else {
                fprintf(stderr, "femu-model: unknown --payload-mode '%s' "
                        "(want metadata-only|bytes)\n", optarg);
                return 2;
            }
            break;
        case OPT_SPARSE_MAPS:
            bcfg.sparse_maps = true;
            break;
        case OPT_PI:
            want_pi = true;
            break;
        case OPT_OPAL:
            want_opal = true;
            break;
        case OPT_PAYLOAD_COMPRESS:
            want_payload_compress = true;
            break;
        case OPT_COMPRESS_RATIO:
            if (!parse_nonnegative(optarg, &compress_ratio) ||
                compress_ratio < 1.0) {
                fprintf(stderr,
                        "femu-model: --compress-ratio must be >= 1.0\n");
                return 2;
            }
            break;
        case OPT_THIN_LIMIT_PCT:
            READ_UINT(thin_limit_pct, 0, 0, 100);
            break;
        case OPT_PROG_MODE:
            if (!strcmp(optarg, "page")) {
                bcfg.prog_mode = 0;
            } else if (!strcmp(optarg, "oneshot-buffered")) {
                bcfg.prog_mode = 2;
            } else if (!strcmp(optarg, "oneshot-latched")) {
                bcfg.prog_mode = 3;
            } else {
                fprintf(stderr, "femu-model: unknown --prog-mode '%s'\n",
                        optarg);
                return 2;
            }
            break;
        case OPT_ONESHOT_PROG_NS:
            READ_UINT(bcfg.oneshot_prog_ns, 0, 0, INT64_MAX);
            break;
        case OPT_ONESHOT_LATCH_NS:
            READ_UINT(bcfg.oneshot_latch_ns, 0, 0, INT64_MAX);
            break;
        case OPT_CELL_PAGES:
            READ_UINT(bcfg.cell_pages, 10, 1, 5);
            break;
        case OPT_DRAM_BANKS:
            READ_UINT(bcfg.dram_banks, 0, 0, 64);
            break;
        case OPT_DRAM_MBPS:
            READ_UINT(bcfg.dram_mbps, 0, 0, UINT32_MAX);
            break;
        case OPT_FW_CORES:
            READ_UINT(bcfg.fw_cores, 0, 0, 64);
            break;
        case OPT_FW_SUBMIT_NS:
            READ_UINT(bcfg.fw_submit_ns, 0, 0, UINT32_MAX);
            break;
        case OPT_FW_COMPLETE_NS:
            READ_UINT(bcfg.fw_complete_ns, 0, 0, UINT32_MAX);
            break;
        case OPT_PREEMPT_POLICY:
            if (!strcmp(optarg, "host") || !strcmp(optarg, "fair")) {
                bcfg.preempt_policy = 1;
            } else if (!strcmp(optarg, "sq-priority") ||
                       !strcmp(optarg, "deadline")) {
                bcfg.preempt_policy = 2;
            } else if (!strcmp(optarg, "legacy") ||
                       !strcmp(optarg, "read-first")) {
                bcfg.preempt_policy = 0;
            } else {
                fprintf(stderr, "femu-model: unknown preemption policy '%s'\n",
                        optarg);
                return 2;
            }
            break;
        case OPT_ONFI_BUS_GUARDS:
            bcfg.onfi_bus_guards = true;
            break;
        case OPT_ZNS_ASYNC_RESET:
            zcfg.async_reset = true;
            break;
        case OPT_ZNS_WEAR_LEVEL:
            zcfg.wear_level = true;
            break;
        case OPT_POLICY_PLUGIN:
            bcfg.policy_plugin = optarg;
            break;
        case OPT_POLICY_PLUGIN_ARG:
            bcfg.policy_plugin_arg = optarg;
            break;
        case OPT_AGE_GB:
        case OPT_AGE_TBW:
            if (!parse_nonnegative(optarg, &age_gb)) {
                fprintf(stderr, "femu-model: invalid aging amount\n");
                return 2;
            }
            if (opt == OPT_AGE_TBW) {
                age_gb *= 1024.0;
            }
            break;
        case OPT_MIX_READ_PCT:
            READ_UINT(sw.read_pct, 0, 0, 100);
            read_pct_set = true;
            break;
        case OPT_GAP:
            READ_UINT(sw.gap, 0, 0, UINT32_MAX);
            break;
        case OPT_MAPPING_DIGEST:
            sw.mapping_digest = true;
            break;
        case OPT_ZIPF:
            if (!parse_nonnegative(optarg, &sw.zipf_alpha)) {
                fprintf(stderr, "femu-model: invalid Zipf exponent\n");
                return 2;
            }
            break;
        case OPT_SEED:
            READ_UINT(sw.seed, 0, 0, UINT64_MAX);
            break;
        case OPT_LATENCY_PCT:
            sw.latency_pct = true;
            break;
        default:
            fprintf(stderr,
                    "usage: femu-model [--mode bbssd|fdp|znssd] "
                    "[--payload-mode metadata-only|bytes] "
                    "[--from-checkpoint FILE] [--save-checkpoint FILE] "
                    "[--checked-checkpoint] [--trace IN.csv] [--output OUT.csv] [--bench-ops N] [--issue-gap-ns N] [--mapping-digest] [--power-cut-after N]\n");
            return 2;
        }
    }

#undef READ_UINT
    if (cxl_geometry) {
        char *err = NULL;

        if (strcmp(mode, "bbssd")) {
            fprintf(stderr, "femu-model: --cxl-geometry requires BBSSD mode\n");
            return 2;
        }
        if (!explicit_channels) {
            bcfg.nchs = 4;
        }
        if (!explicit_luns) {
            bcfg.luns_per_ch = 4;
        }
        if (!explicit_blocks) {
            bcfg.blks_per_pl = 0;
        }
        if (!femu_block_config_cxl_geometry(&bcfg, &err)) {
            fprintf(stderr, "femu-model: %s\n",
                    err ? err : "invalid CXL geometry");
            free(err);
            return 2;
        }
    }
    if (explicit_lpr && bcfg.fdp_runs) {
        fprintf(stderr,
                "femu-model: choose --fdp-runs or --fdp-lines-per-ru\n");
        return 2;
    }
    if (optind < argc) {
        fprintf(stderr, "femu-model: unexpected argument '%s'\n", argv[optind]);
        return 2;
    }
    if (!replay_outputs_distinct(trace_path, out_path, from_ckpt, save_ckpt)) {
        return 2;
    }
    if (out_path && !trace_path) {
        fprintf(stderr, "femu-model: --output requires --trace\n");
        return 2;
    }
    if (trace_path && (sw.ops || age_gb > 0.0)) {
        fprintf(stderr, "femu-model: choose a trace or a synthetic workload\n");
        return 2;
    }
    if ((from_ckpt || save_ckpt) && strcmp(mode, "bbssd")) {
        fprintf(stderr, "femu-model: checkpoint I/O requires BBSSD mode\n");
        return 2;
    }
    if (!strcmp(mode, "znssd") && sw.mapping_digest) {
        fprintf(stderr,
                "femu-model: --mapping-digest requires a block engine\n");
        return 2;
    }
    if (!strcmp(mode, "znssd") &&
        (bcfg.payload_mode == FEMU_PAYLOAD_BYTES || compress_ratio > 1.0 ||
         thin_limit_pct || bcfg.policy_plugin || bcfg.policy_plugin_arg)) {
        fprintf(stderr,
                "femu-model: ZNS replay does not support byte payloads, "
                "compression, thin provisioning or block policy plugins\n");
        return 2;
    }
    if (checked && (strcmp(mode, "bbssd") || (!from_ckpt && !save_ckpt) ||
                    compress_ratio > 1.0 || thin_limit_pct ||
                    want_payload_compress)) {
        fprintf(stderr, "femu-model: --checked-checkpoint requires a BBSSD "
                "checkpoint path without compression or thin provisioning\n");
        return 2;
    }

    if (bcfg.lba_bytes > (uint64_t)bcfg.secsz * bcfg.secs_per_pg) {
        fprintf(stderr,
                "femu-model: --block-size exceeds NAND page size\n");
        return 2;
    }

    if (bcfg.payload_mode == FEMU_PAYLOAD_METADATA_ONLY &&
        (want_pi || want_opal || want_payload_compress ||
         !strcmp(mode, "csd"))) {
        fprintf(stderr, "femu-model: payload-mode=metadata-only refuses PI, "
                "Opal/KPIO, CSD, Compare, and payload-dependent compression\n");
        return 2;
    }

    if (want_pi || want_opal || want_payload_compress) {
        fprintf(stderr, "femu-model: replay has no payload input for PI, "
                "Opal or content-based compression\n");
        return 2;
    }

    if (age_gb > 0.0) {
        uint64_t pg_sz = !strcmp(mode, "znssd") ? 4096 :
                         (uint64_t)bcfg.secsz * bcfg.secs_per_pg;
        double requested = age_gb * 1073741824.0 / pg_sz;

        if (!isfinite(requested) || requested >= 0x1p64) {
            fprintf(stderr, "femu-model: aging page count out of range\n");
            return 2;
        }
        uint64_t pages = (uint64_t)requested;

        if (!sw.ops) {
            sw.ops = pages > 0 ? pages : 1;
        }
        if (!read_pct_set) {
            sw.read_pct = 0;
        }
    }

    if (!trace_path && !sw.ops) {
        fprintf(stderr,
                "femu-model: specify --trace, --bench-ops, or --age-gb\n");
        return 2;
    }
    if (trace_path) {
        rows = load_trace_csv(trace_path, &nrows);
        if (!rows) {
            return 1;
        }
        uint32_t nsid = 0;

        for (size_t i = 0; i < nrows; i++) {
            TraceRow *r = &rows[i];
            const char *why = NULL;

            if (r->t_submit > INT64_MAX) {
                fprintf(stderr, "femu-model: submission timestamp overflow "
                        "at row %zu\n", i + 1);
                g_free(rows);
                return 2;
            }
            if (!r->opcode && r->nsid == UINT32_MAX) {
                continue;
            }
            if (!r->nsid || r->nsid == UINT32_MAX ||
                (nsid && nsid != r->nsid)) {
                why = "replay requires a single valid namespace";
            } else if (r->opcode == 0x05) {
                why = "CSV Compare has no comparison bytes";
            } else if (r->opcode == 0x08 && !r->deac && compress_ratio > 1.0) {
                why = "packed replay cannot preserve allocated zero placement";
            } else if (r->opcode == 0x08 && !r->has_deac) {
                why = "Write Zeroes requires a deac column";
            }
            if (why) {
                fprintf(stderr, "femu-model: %s at row %zu\n", why, i + 1);
                g_free(rows);
                return 2;
            }
            nsid = r->nsid;
        }
    }

    if (save_ckpt && bcfg.payload_mode == FEMU_PAYLOAD_BYTES) {
        bool missing = !rows && sw.read_pct < 100;

        for (size_t i = 0; i < nrows; i++) {
            missing |= rows[i].opcode == 0x01;
        }
        if (missing) {
            fprintf(stderr,
                    "femu-model: byte checkpoint requires write data\n");
            g_free(rows);
            return 2;
        }
    }

    if (cut_after && (cut_after > (nrows ? nrows : sw.ops) ||
                      (strcmp(mode, "bbssd") && strcmp(mode, "fdp")) ||
                      compress_ratio > 1.0 || thin_limit_pct ||
                      want_payload_compress)) {
        fprintf(stderr, "femu-model: cut requires an existing command in "
                "BBSSD or FDP without compression or thin provisioning\n");
        g_free(rows);
        return 2;
    }

    if (!strcmp(mode, "znssd")) {
        rc = run_zns_engine(&zcfg, rows, nrows, depth, out_path, &sw);
    } else if (!strcmp(mode, "fdp")) {
        bcfg.fdp_enabled = true;
        rc = run_block_engine(&bcfg, rows, nrows, &sw, depth,
                              from_ckpt, save_ckpt, checked, out_path,
                              compress_ratio, thin_limit_pct, cut_after);
    } else if (!strcmp(mode, "bbssd")) {
        rc = run_block_engine(&bcfg, rows, nrows, &sw, depth,
                              from_ckpt, save_ckpt, checked, out_path,
                              compress_ratio, thin_limit_pct, cut_after);
    } else {
        fprintf(stderr, "femu-model: unknown mode '%s'\n", mode);
        rc = 2;
    }

    g_free(rows);
    return rc;
}
