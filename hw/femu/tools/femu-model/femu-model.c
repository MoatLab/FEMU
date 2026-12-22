/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Standalone Tier-3 CLI runner for FEMU's Tier-2 BBSSD, FDP, and ZNS engines.
 * Links only qemuutil and core storage/media model objects (no QEMU emulator).
 */

#include "qemu/osdep.h"
#include "hw/femu/inc/femu-model.h"
#include <getopt.h>
#include <time.h>

typedef struct TraceRow {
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
} TraceRow;

static uint64_t monotonic_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t u64_max(uint64_t a, uint64_t b)
{
    return a > b ? a : b;
}

static bool parse_u64_tok(const char *s, int base, uint64_t *out)
{
    gchar *end = NULL;
    guint64 v;

    if (!s || !*s) {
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

static int split_csv(char *line, char **cols, int max_cols)
{
    int n = 0;
    char *p = line;

    while (n < max_cols) {
        char *comma = strchr(p, ',');

        cols[n++] = p;
        if (!comma) {
            break;
        }
        *comma = '\0';
        p = comma + 1;
    }
    return n;
}

static void trim_crlf(char *s)
{
    size_t len = strlen(s);

    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r')) {
        s[--len] = '\0';
    }
}

static TraceRow *load_trace_csv(const char *path, size_t *count_out)
{
    FILE *fp = fopen(path, "r");
    TraceRow *rows = NULL;
    size_t cap = 0;
    size_t cnt = 0;
    char buf[512];
    int lineno = 0;

    if (!fp) {
        fprintf(stderr, "femu-model: cannot open trace '%s'\n", path);
        return NULL;
    }
    while (fgets(buf, sizeof(buf), fp)) {
        char *cols[12];
        int nc;
        TraceRow r;
        uint64_t v = 0;

        lineno++;
        trim_crlf(buf);
        if (!buf[0] || buf[0] == '#') {
            continue;
        }
        if (lineno == 1 && strncmp(buf, "t_submit", 8) == 0) {
            continue;
        }
        nc = split_csv(buf, cols, 12);
        if (nc < 9) {
            fprintf(stderr, "femu-model: malformed CSV at line %d\n", lineno);
            free(rows);
            fclose(fp);
            return NULL;
        }
        memset(&r, 0, sizeof(r));
        if (!parse_u64_tok(cols[0], 0, &r.t_submit) ||
            !parse_u64_tok(cols[2], 0, &v)) {
            free(rows);
            fclose(fp);
            return NULL;
        }
        r.sqid = (uint32_t)v;
        if (!parse_u64_tok(cols[3], 0, &v)) {
            free(rows);
            fclose(fp);
            return NULL;
        }
        r.cid = (uint32_t)v;
        if (!parse_u64_tok(cols[4], 0, &v)) {
            free(rows);
            fclose(fp);
            return NULL;
        }
        r.nsid = (uint32_t)v;
        if (!parse_u64_tok(cols[5], 0, &v)) {
            free(rows);
            fclose(fp);
            return NULL;
        }
        r.opcode = (uint32_t)v;
        if (cols[6][0] && cols[7][0]) {
            uint64_t slba = 0;
            uint64_t nlb = 0;

            if (!parse_u64_tok(cols[6], 0, &slba) ||
                !parse_u64_tok(cols[7], 0, &nlb)) {
                free(rows);
                fclose(fp);
                return NULL;
            }
            r.slba = slba;
            r.nlb = (uint32_t)nlb;
            r.has_range = true;
        }
        if (cols[8][0] && parse_u64_tok(cols[8], 0, &v)) {
            r.status = (uint16_t)v;
        }
        if (nc >= 10 && cols[9][0] && parse_u64_tok(cols[9], 0, &v)) {
            r.dspec = (uint16_t)v;
        }

        if (cnt == cap) {
            size_t ncap = cap ? cap * 2 : 1024;
            TraceRow *tmp = realloc(rows, ncap * sizeof(*rows));

            if (!tmp) {
                free(rows);
                fclose(fp);
                return NULL;
            }
            rows = tmp;
            cap = ncap;
        }
        rows[cnt++] = r;
    }
    fclose(fp);
    *count_out = cnt;
    return rows;
}

static bool write_trace_csv(const char *path, const TraceRow *rows, size_t cnt)
{
    FILE *fp = fopen(path, "w");

    if (!fp) {
        fprintf(stderr, "femu-model: cannot open output '%s'\n", path);
        return false;
    }
    fprintf(fp,
            "t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status\n");
    for (size_t i = 0; i < cnt; i++) {
        const TraceRow *r = &rows[i];
        bool emit_range = r->has_range &&
                          (r->opcode == 0x01 || r->opcode == 0x02 ||
                           r->opcode == 0x05 || r->opcode == 0x08 ||
                           r->opcode == 0x0c || r->opcode == 0x7d);

        if (emit_range) {
            fprintf(fp,
                    "%" PRIu64 ",%" PRIu64 ",%u,%u,%u,0x%02x,%" PRIu64
                    ",%u,0x%04x\n",
                    r->t_submit, r->t_cqe, r->sqid, r->cid, r->nsid,
                    r->opcode, r->slba, r->nlb, r->status);
        } else {
            fprintf(fp,
                    "%" PRIu64 ",%" PRIu64 ",%u,%u,%u,0x%02x,,,0x%04x\n",
                    r->t_submit, r->t_cqe, r->sqid, r->cid, r->nsid,
                    r->opcode, r->status);
        }
    }
    fclose(fp);
    return true;
}

typedef struct FemuCompState {
    double compress_ratio;
    uint32_t thin_limit_pct;
    uint64_t pg_sz;
    uint64_t lbas_per_pg;
    uint64_t max_phys_pgs;
    uint32_t *lpn_bytes;     /* live compressed bytes per logical page */
    uint64_t phys_used_bytes;
    uint64_t container_fill; /* buffered compressed bytes awaiting page flush */
    uint64_t logical_write_pages;
    uint64_t packed_write_pages;
    uint64_t thin_alerts;
    bool     thin_above;     /* edge-trigger state for thin_limit_pct */
} FemuCompState;

static void comp_update_thin(FemuCompState *cs)
{
    uint64_t cap_bytes;
    bool above;

    if (!cs->thin_limit_pct || !cs->max_phys_pgs) {
        return;
    }
    cap_bytes = cs->max_phys_pgs * cs->pg_sz;
    above = (cs->phys_used_bytes * 100ULL) >=
            (cap_bytes * (uint64_t)cs->thin_limit_pct);
    if (above && !cs->thin_above) {
        cs->thin_alerts++;
    }
    cs->thin_above = above;
}

static FtlResult comp_submit_io(FemuBlockEngine *eng, const FemuIssue *iss,
                                FtlIo *io, FemuCompState *cs)
{
    FtlResult res = { .completion_ns = iss->arrival_ns };

    if (io->op == FTL_OP_WRITE && cs->lpn_bytes &&
        (cs->compress_ratio > 1.0 || cs->thin_limit_pct)) {
        uint64_t start_lpn = io->slba / cs->lbas_per_pg;
        uint64_t lpgs = MAX(1ULL,
                            ((uint64_t)io->nlb + cs->lbas_per_pg - 1) /
                            cs->lbas_per_pg);
        uint32_t cbytes = cs->compress_ratio > 1.0 ?
                          (uint32_t)MAX(1.0, (double)cs->pg_sz /
                                             cs->compress_ratio) :
                          (uint32_t)cs->pg_sz;
        uint64_t emit_pgs = 0;

        cs->logical_write_pages += lpgs;
        for (uint64_t k = 0; k < lpgs; k++) {
            uint64_t lpn = start_lpn + k;

            if (lpn < cs->max_phys_pgs) {
                cs->phys_used_bytes -= cs->lpn_bytes[lpn];
                cs->lpn_bytes[lpn] = cbytes;
                cs->phys_used_bytes += cbytes;
            }
            cs->container_fill += cbytes;
            while (cs->container_fill >= cs->pg_sz) {
                cs->container_fill -= cs->pg_sz;
                emit_pgs++;
            }
        }
        comp_update_thin(cs);
        if (cs->compress_ratio > 1.0) {
            if (emit_pgs > 0) {
                FtlIo packed = *io;

                cs->packed_write_pages += emit_pgs;
                packed.nlb = (uint32_t)(emit_pgs * cs->lbas_per_pg);
                res = ftl_submit(eng, iss, &packed);
            }
            return res;
        }
        cs->packed_write_pages += lpgs;
    }
    return ftl_submit(eng, iss, io);
}

static void comp_note_discard(FemuCompState *cs, uint64_t slba, uint32_t nlb)
{
    uint64_t start_lpn;
    uint64_t lpgs;

    if (!cs->lpn_bytes || !nlb) {
        return;
    }
    start_lpn = slba / cs->lbas_per_pg;
    lpgs = ((uint64_t)nlb + cs->lbas_per_pg - 1) / cs->lbas_per_pg;
    for (uint64_t k = 0; k < lpgs && start_lpn + k < cs->max_phys_pgs; k++) {
        uint64_t lpn = start_lpn + k;

        cs->phys_used_bytes -= cs->lpn_bytes[lpn];
        cs->lpn_bytes[lpn] = 0;
    }
    comp_update_thin(cs);
}

static int run_block_engine(const FemuBlockConfig *cfg, TraceRow *rows,
                            size_t nrows, uint64_t bench_ops, int depth,
                            const char *from_ckpt, const char *save_ckpt,
                            const char *out_path, double compress_ratio,
                            uint32_t thin_limit_pct)
{
    char *err = NULL;
    FemuBlockEngine *eng = ftl_engine_create(cfg, &err);
    FtlEngineStats st;
    uint64_t t0;
    uint64_t t1;
    uint64_t *slot_free = NULL;
    size_t total_ops = nrows ? nrows : (size_t)bench_ops;
    FemuCompState cs = {
        .compress_ratio = compress_ratio,
        .thin_limit_pct = thin_limit_pct,
        .pg_sz = (uint64_t)cfg->secsz * cfg->secs_per_pg,
        .lbas_per_pg = ((uint64_t)cfg->secsz * cfg->secs_per_pg) /
                       cfg->lba_bytes,
        .max_phys_pgs = (cfg->devsz_mb << 20) /
                        ((uint64_t)cfg->secsz * cfg->secs_per_pg),
    };

    if (!eng) {
        fprintf(stderr, "femu-model: create failed: %s\n",
                err ? err : "unknown");
        free(err);
        return 1;
    }
    if ((compress_ratio > 1.0 || thin_limit_pct) && cs.max_phys_pgs) {
        cs.lpn_bytes = calloc(cs.max_phys_pgs, sizeof(uint32_t));
        if (!cs.lpn_bytes) {
            ftl_engine_destroy(eng);
            return 1;
        }
    }
    if (from_ckpt && !ftl_engine_load(eng, from_ckpt, &err)) {
        fprintf(stderr, "femu-model: load checkpoint failed: %s\n",
                err ? err : "unknown");
        free(err);
        free(cs.lpn_bytes);
        ftl_engine_destroy(eng);
        return 1;
    }
    if (depth < 1) {
        depth = 1;
    }
    slot_free = calloc((size_t)depth, sizeof(uint64_t));
    if (!slot_free) {
        free(cs.lpn_bytes);
        ftl_engine_destroy(eng);
        return 1;
    }

    t0 = monotonic_ns();
    if (nrows > 0) {
        for (size_t i = 0; i < nrows; i++) {
            TraceRow *r = &rows[i];
            size_t slot = i % (size_t)depth;
            uint64_t due = r->t_submit;
            uint64_t issue_ns = u64_max(due, slot_free[slot]);
            FemuIssue iss = {
                .id = i + 1,
                .arrival_ns = issue_ns,
                .sequence = i + 1,
                .domain_id = r->nsid,
                .flags = r->opcode,
            };
            FtlResult res;

            memset(&res, 0, sizeof(res));
            if (r->opcode == 0x00) {
                res = ftl_flush(eng, &iss, r->nsid);
            } else if (r->opcode == 0x09) {
                FtlDiscardRange dr = { .slba = r->slba, .nlb = r->nlb };

                comp_note_discard(&cs, r->slba, r->nlb);
                res = ftl_discard(eng, &iss, r->nsid, &dr, 1);
            } else {
                FtlIo io;

                memset(&io, 0, sizeof(io));
                io.nsid = r->nsid;
                io.slba = r->slba;
                io.nlb = r->nlb;
                io.placement_id = r->dspec;
                if (r->opcode == 0x01) {
                    io.op = FTL_OP_WRITE;
                } else if (r->opcode == 0x02) {
                    io.op = FTL_OP_READ;
                } else if (r->opcode == 0x08) {
                    io.op = FTL_OP_WRITE_ZEROES;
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
            r->t_submit = issue_ns;
            r->t_cqe = res.completion_ns;
            r->status = res.status;
            slot_free[slot] = res.completion_ns;
        }
    } else {
        uint64_t lbas_per_pg =
            ((uint64_t)cfg->secsz * cfg->secs_per_pg) / cfg->lba_bytes;
        uint64_t max_pgs = ((cfg->devsz_mb << 20) /
                            ((uint64_t)cfg->secsz * cfg->secs_per_pg));
        uint64_t cur_ns = 0;

        for (uint64_t i = 0; i < bench_ops; i++) {
            uint64_t lpn = (i * 2654435761ULL) % max_pgs;
            FemuIssue iss = {
                .id = i + 1,
                .arrival_ns = cur_ns,
                .sequence = i + 1,
                .domain_id = 1,
            };
            FtlIo io = {
                .op = (i & 3) == 0 ? FTL_OP_WRITE : FTL_OP_READ,
                .nsid = 1,
                .slba = lpn * lbas_per_pg,
                .nlb = (uint32_t)lbas_per_pg,
                .placement_id = cfg->fdp_enabled ?
                                (uint16_t)(i % cfg->fdp_nruhs) : 0,
            };
            FtlResult res = comp_submit_io(eng, &iss, &io, &cs);

            cur_ns = iss.arrival_ns + 1000ULL;
            (void)res;
        }
    }
    t1 = monotonic_ns();

    if (save_ckpt && !ftl_engine_save(eng, save_ckpt, &err)) {
        fprintf(stderr, "femu-model: save checkpoint failed: %s\n",
                err ? err : "unknown");
        free(err);
        free(cs.lpn_bytes);
        free(slot_free);
        ftl_engine_destroy(eng);
        return 1;
    }
    if (out_path && nrows > 0 && !write_trace_csv(out_path, rows, nrows)) {
        free(cs.lpn_bytes);
        free(slot_free);
        ftl_engine_destroy(eng);
        return 1;
    }

    ftl_engine_stats(eng, &st);
    {
        uint64_t dt = t1 > t0 ? t1 - t0 : 1;
        uint64_t ops_sec = ((uint64_t)total_ops * 1000000000ULL) / dt;

        printf("{\n"
               "  \"mode\": \"%s\",\n"
               "  \"commands\": %zu,\n"
               "  \"elapsed_wall_ns\": %" PRIu64 ",\n"
               "  \"ops_per_sec\": %" PRIu64 ",\n"
               "  \"host_write_pages\": %" PRIu64 ",\n"
               "  \"nand_write_pages\": %" PRIu64 ",\n"
               "  \"gc_write_pages\": %" PRIu64 ",\n"
               "  \"total_erases\": %" PRIu64 ",\n"
               "  \"waf_x1000\": %u,\n"
               "  \"victim_digest\": \"0x%016" PRIx64 "\"",
               cfg->fdp_enabled ? "fdp" : "bbssd", total_ops, dt, ops_sec,
               st.host_write_pages, st.nand_write_pages, st.gc_write_pages,
               st.total_erases, st.waf_x1000, st.victim_digest);
        if (compress_ratio > 1.0 || thin_limit_pct) {
            uint64_t cap_bytes = cs.max_phys_pgs * cs.pg_sz;
            double used_pct = cap_bytes ?
                (double)cs.phys_used_bytes * 100.0 / (double)cap_bytes :
                0.0;

            printf(",\n"
                   "  \"compress_ratio\": %.2f,\n"
                   "  \"logical_write_pages\": %" PRIu64 ",\n"
                   "  \"packed_write_pages\": %" PRIu64 ",\n"
                   "  \"live_phys_bytes\": %" PRIu64 ",\n"
                   "  \"thin_used_pct\": %.2f,\n"
                   "  \"thin_alerts\": %" PRIu64 "\n"
                   "}\n",
                   compress_ratio, cs.logical_write_pages,
                   cs.packed_write_pages, cs.phys_used_bytes,
                   used_pct, cs.thin_alerts);
        } else {
            printf("\n}\n");
        }
    }

    free(cs.lpn_bytes);
    free(slot_free);
    ftl_engine_destroy(eng);
    return 0;
}

static int run_zns_engine(const FemuZnsConfig *zcfg, TraceRow *rows,
                          size_t nrows, int depth, const char *out_path)
{
    char *err = NULL;
    FemuZnsEngine *zeng = zftl_engine_create(zcfg, &err);
    uint64_t *slot_free;
    uint64_t t0;
    uint64_t t1;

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
    if (!slot_free) {
        zftl_engine_destroy(zeng);
        return 1;
    }

    t0 = monotonic_ns();
    for (size_t i = 0; i < nrows; i++) {
        TraceRow *r = &rows[i];
        size_t slot = i % (size_t)depth;
        uint64_t due = r->t_submit;
        uint64_t issue_ns = u64_max(due, slot_free[slot]);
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
        if (r->opcode == 0x01) {
            zio.op = ZFTL_OP_WRITE;
        } else if (r->opcode == 0x7d) {
            zio.op = ZFTL_OP_APPEND;
        } else if (r->opcode == 0x02) {
            zio.op = ZFTL_OP_READ;
        } else if (r->opcode == 0x79) {
            zio.op = ZFTL_OP_RESET_ZONE;
        } else {
            r->t_submit = issue_ns;
            r->t_cqe = issue_ns;
            r->status = FEMU_MODEL_ERR_INVALID;
            continue;
        }
        zres = zftl_submit(zeng, &iss, &zio);
        r->t_submit = issue_ns;
        r->t_cqe = zres.completion_ns;
        r->status = zres.status;
        if (zio.op == ZFTL_OP_APPEND && zres.status == FEMU_MODEL_OK) {
            r->slba = zres.appended_slba;
        }
        slot_free[slot] = zres.completion_ns;
    }
    t1 = monotonic_ns();

    if (out_path && nrows > 0 && !write_trace_csv(out_path, rows, nrows)) {
        free(slot_free);
        zftl_engine_destroy(zeng);
        return 1;
    }
    {
        uint64_t dt = t1 > t0 ? t1 - t0 : 1;
        uint64_t ops_sec = nrows ? ((uint64_t)nrows * 1000000000ULL) / dt : 0;

        printf("{\n"
               "  \"mode\": \"znssd\",\n"
               "  \"commands\": %zu,\n"
               "  \"elapsed_wall_ns\": %" PRIu64 ",\n"
               "  \"ops_per_sec\": %" PRIu64 "\n"
               "}\n",
               nrows, dt, ops_sec);
    }

    free(slot_free);
    zftl_engine_destroy(zeng);
    return 0;
}

enum {
    OPT_MODE = 1000,
    OPT_TRACE,
    OPT_OUTPUT,
    OPT_SIZE_MB,
    OPT_BLOCK_SIZE,
    OPT_DEPTH,
    OPT_NCHS,
    OPT_LUNS,
    OPT_PLS,
    OPT_PGS,
    OPT_BLKS,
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
    OPT_FDP_LPR,
    OPT_ZNS_CH,
    OPT_ZNS_LUN,
    OPT_ZNS_PLANE,
    OPT_ZNS_BLK,
    OPT_ZNS_FT,
    OPT_ZNS_RD,
    OPT_ZNS_WR,
    OPT_ZNS_ER,
    OPT_FROM_CKPT,
    OPT_SAVE_CKPT,
    OPT_BENCH_OPS,
    OPT_DEP_MODE,
    OPT_PAYLOAD_MODE,
    OPT_SPARSE_MAPS,
    OPT_PI,
    OPT_OPAL,
    OPT_PAYLOAD_COMPRESS,
    OPT_COMPRESS_RATIO,
    OPT_THIN_LIMIT_PCT,
};

int main(int argc, char **argv)
{
    static const struct option long_opts[] = {
        { "mode", required_argument, NULL, OPT_MODE },
        { "trace", required_argument, NULL, OPT_TRACE },
        { "output", required_argument, NULL, OPT_OUTPUT },
        { "size-mb", required_argument, NULL, OPT_SIZE_MB },
        { "block-size", required_argument, NULL, OPT_BLOCK_SIZE },
        { "depth", required_argument, NULL, OPT_DEPTH },
        { "nchs", required_argument, NULL, OPT_NCHS },
        { "luns-per-ch", required_argument, NULL, OPT_LUNS },
        { "pls-per-lun", required_argument, NULL, OPT_PLS },
        { "pgs-per-blk", required_argument, NULL, OPT_PGS },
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
        { "fdp-lines-per-ru", required_argument, NULL, OPT_FDP_LPR },
        { "zns-num-ch", required_argument, NULL, OPT_ZNS_CH },
        { "zns-num-lun", required_argument, NULL, OPT_ZNS_LUN },
        { "zns-num-plane", required_argument, NULL, OPT_ZNS_PLANE },
        { "zns-num-blk", required_argument, NULL, OPT_ZNS_BLK },
        { "zns-flash-type", required_argument, NULL, OPT_ZNS_FT },
        { "zns-pg-rd-lat", required_argument, NULL, OPT_ZNS_RD },
        { "zns-pg-wr-lat", required_argument, NULL, OPT_ZNS_WR },
        { "zns-blk-er-lat", required_argument, NULL, OPT_ZNS_ER },
        { "from-checkpoint", required_argument, NULL, OPT_FROM_CKPT },
        { "save-checkpoint", required_argument, NULL, OPT_SAVE_CKPT },
        { "bench-ops", required_argument, NULL, OPT_BENCH_OPS },
        { "dep-mode", required_argument, NULL, OPT_DEP_MODE },
        { "payload-mode", required_argument, NULL, OPT_PAYLOAD_MODE },
        { "sparse-maps", no_argument, NULL, OPT_SPARSE_MAPS },
        { "pi", no_argument, NULL, OPT_PI },
        { "opal", no_argument, NULL, OPT_OPAL },
        { "payload-compress", no_argument, NULL, OPT_PAYLOAD_COMPRESS },
        { "compress-ratio", required_argument, NULL, OPT_COMPRESS_RATIO },
        { "thin-limit-pct", required_argument, NULL, OPT_THIN_LIMIT_PCT },
        { NULL, 0, NULL, 0 },
    };
    FemuBlockConfig bcfg;
    FemuZnsConfig zcfg;
    const char *mode = "bbssd";
    const char *trace_path = NULL;
    const char *out_path = NULL;
    const char *from_ckpt = NULL;
    const char *save_ckpt = NULL;
    uint64_t bench_ops = 0;
    int depth = 1;
    int opt;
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

    while ((opt = getopt_long(argc, argv, "", long_opts, NULL)) != -1) {
        switch (opt) {
        case OPT_MODE:
            mode = optarg;
            break;
        case OPT_TRACE:
            trace_path = optarg;
            break;
        case OPT_OUTPUT:
            out_path = optarg;
            break;
        case OPT_SIZE_MB:
            bcfg.devsz_mb = (uint64_t)g_ascii_strtoull(optarg, NULL, 0);
            zcfg.devsz_mb = bcfg.devsz_mb;
            break;
        case OPT_BLOCK_SIZE:
            bcfg.lba_bytes = (uint32_t)g_ascii_strtoull(optarg, NULL, 0);
            zcfg.lba_bytes = bcfg.lba_bytes;
            break;
        case OPT_DEPTH:
            depth = atoi(optarg);
            break;
        case OPT_NCHS:
            bcfg.nchs = atoi(optarg);
            break;
        case OPT_LUNS:
            bcfg.luns_per_ch = atoi(optarg);
            break;
        case OPT_PLS:
            bcfg.pls_per_lun = atoi(optarg);
            break;
        case OPT_PGS:
            bcfg.pgs_per_blk = atoi(optarg);
            break;
        case OPT_BLKS:
            bcfg.blks_per_pl = atoi(optarg);
            break;
        case OPT_PG_RD:
            bcfg.pg_rd_lat = atoi(optarg);
            break;
        case OPT_PG_WR:
            bcfg.pg_wr_lat = atoi(optarg);
            break;
        case OPT_BLK_ER:
            bcfg.blk_er_lat = atoi(optarg);
            break;
        case OPT_CMD_ADDR:
            bcfg.cmd_addr_lat = atoi(optarg);
            break;
        case OPT_PG_XFER:
            bcfg.pg_xfer_lat = atoi(optarg);
            break;
        case OPT_STATUS_LAT:
            bcfg.status_lat = atoi(optarg);
            break;
        case OPT_GC_THRES:
            bcfg.gc_thres_pcent = atoi(optarg);
            break;
        case OPT_GC_HIGH:
            bcfg.gc_thres_pcent_high = atoi(optarg);
            break;
        case OPT_GC_POLICY:
            snprintf(bcfg.gc_policy, sizeof(bcfg.gc_policy), "%s", optarg);
            break;
        case OPT_BUF_SZ:
            bcfg.buffer_size = atoi(optarg);
            break;
        case OPT_FDP_NRG:
            bcfg.fdp_nrg = (uint16_t)atoi(optarg);
            break;
        case OPT_FDP_NRUHS:
            bcfg.fdp_nruhs = (uint16_t)atoi(optarg);
            break;
        case OPT_FDP_LPR:
            bcfg.fdp_lines_per_ru = atoi(optarg);
            break;
        case OPT_ZNS_CH:
            zcfg.num_ch = (uint8_t)atoi(optarg);
            break;
        case OPT_ZNS_LUN:
            zcfg.num_lun = (uint8_t)atoi(optarg);
            break;
        case OPT_ZNS_PLANE:
            zcfg.num_plane = (uint8_t)atoi(optarg);
            break;
        case OPT_ZNS_BLK:
            zcfg.num_blk = (uint8_t)atoi(optarg);
            break;
        case OPT_ZNS_FT:
            zcfg.flash_type = (uint8_t)atoi(optarg);
            break;
        case OPT_ZNS_RD:
            zcfg.pg_rd_lat_ns = (int64_t)g_ascii_strtoll(optarg, NULL, 0);
            break;
        case OPT_ZNS_WR:
            zcfg.pg_wr_lat_ns = (int64_t)g_ascii_strtoll(optarg, NULL, 0);
            break;
        case OPT_ZNS_ER:
            zcfg.blk_er_lat_ns = (int64_t)g_ascii_strtoll(optarg, NULL, 0);
            break;
        case OPT_FROM_CKPT:
            from_ckpt = optarg;
            break;
        case OPT_SAVE_CKPT:
            save_ckpt = optarg;
            break;
        case OPT_BENCH_OPS:
            bench_ops = (uint64_t)g_ascii_strtoull(optarg, NULL, 0);
            break;
        case OPT_DEP_MODE:
            if (!strcmp(optarg, "detailed")) {
                bcfg.dep_mode = FEMU_DEP_DETAILED;
            } else if (!strcmp(optarg, "aggregate")) {
                bcfg.dep_mode = FEMU_DEP_AGGREGATE;
            } else {
                bcfg.dep_mode = FEMU_DEP_OFF;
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
            compress_ratio = g_ascii_strtod(optarg, NULL);
            if (compress_ratio < 1.0) {
                fprintf(stderr,
                        "femu-model: --compress-ratio must be >= 1.0\n");
                return 2;
            }
            break;
        case OPT_THIN_LIMIT_PCT:
            thin_limit_pct = (uint32_t)g_ascii_strtoull(optarg, NULL, 0);
            if (thin_limit_pct > 100) {
                fprintf(stderr,
                        "femu-model: --thin-limit-pct must be 0..100\n");
                return 2;
            }
            break;
        default:
            fprintf(stderr,
                    "usage: femu-model [--mode bbssd|fdp|znssd] "
                    "[--payload-mode metadata-only|bytes] "
                    "[--trace IN.csv] [--output OUT.csv] [--bench-ops N]\n");
            return 2;
        }
    }

    if (bcfg.payload_mode == FEMU_PAYLOAD_METADATA_ONLY &&
        (want_pi || want_opal || want_payload_compress ||
         !strcmp(mode, "csd"))) {
        fprintf(stderr, "femu-model: payload-mode=metadata-only refuses PI, "
                "Opal/KPIO, CSD, Compare, and payload-dependent compression\n");
        return 2;
    }

    if (!trace_path && !bench_ops) {
        fprintf(stderr, "femu-model: specify --trace or --bench-ops\n");
        return 2;
    }
    if (trace_path) {
        rows = load_trace_csv(trace_path, &nrows);
        if (!rows) {
            return 1;
        }
        if (bcfg.payload_mode == FEMU_PAYLOAD_METADATA_ONLY) {
            for (size_t i = 0; i < nrows; i++) {
                if (rows[i].opcode == 0x05) {
                    fprintf(stderr, "femu-model: payload-mode=metadata-only "
                            "refuses Compare (opcode 0x05 at row %zu)\n",
                            i + 1);
                    free(rows);
                    return 2;
                }
            }
        }
    }

    if (!strcmp(mode, "znssd")) {
        rc = run_zns_engine(&zcfg, rows, nrows, depth, out_path);
    } else if (!strcmp(mode, "fdp")) {
        bcfg.fdp_enabled = true;
        rc = run_block_engine(&bcfg, rows, nrows, bench_ops, depth,
                              from_ckpt, save_ckpt, out_path,
                              compress_ratio, thin_limit_pct);
    } else if (!strcmp(mode, "bbssd")) {
        rc = run_block_engine(&bcfg, rows, nrows, bench_ops, depth,
                              from_ckpt, save_ckpt, out_path,
                              compress_ratio, thin_limit_pct);
    } else {
        fprintf(stderr, "femu-model: unknown mode '%s'\n", mode);
        rc = 2;
    }

    free(rows);
    return rc;
}
