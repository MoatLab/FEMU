/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-bbssd.h"

/* x-place-fail: the next @n data pages of device @id find no place */
void femu_place_fail_id(QTestState *qts, const char *id, uint32_t n)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':%s,"
                           "'property':'x-place-fail','value':%u}}", path, n);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

int64_t femu_nand_pages(QTestState *qts)
{
    QDict *rsp;
    QDict *ctr = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "counters");
    int64_t v = qdict_get_int(ctr, "nand-write-pages");

    qobject_unref(rsp);
    return v;
}

uint16_t femu_flush_sc(FemuCtrlState *c)
{
    NvmeCmd cmd = { 0 };
    uint16_t got;

    cmd.opcode = NVME_CMD_FLUSH;
    cmd.nsid = cpu_to_le32(1);
    femu_submit(c, &c->io, &cmd);
    return FEMU_SC(femu_complete(c, &c->io, &got, NULL));
}

/* the state and valid pages of line @id, from query-femu */
char *femu_line_state(QTestState *qts, const char *path, int id,
                             uint64_t *vpc)
{
    g_autofree char *args = g_strdup_printf(
        "'path':'%s','kind':'lines','offset':%d,'limit':1", path, id);
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, args, &rsp);
    QDict *l = qobject_to(QDict,
                          qlist_peek(qdict_get_qlist(ns, "lines")));
    char *st = g_strdup(qdict_get_str(l, "state"));

    *vpc = qdict_get_int(l, "vpc");
    qobject_unref(rsp);
    return st;
}

/* modelled time of a read of 4 KiB page @page */
uint64_t femu_pd_read_ns(FemuCtrlState *c, QTestState *qts,
                                uint64_t page, uint64_t buf)
{
    uint64_t before = femu_ftl_trace_field(qts, 1);

    g_assert_cmphex(femu_rw(c, NVME_CMD_READ, page * (4096 / c->lba_size),
                            buf), ==, NVME_SUCCESS);
    return femu_ftl_trace_field(qts, 1) - before;
}

/* modelled time of a write of @npages pages from @page */
uint64_t femu_pd_write_ns(FemuCtrlState *c, QTestState *qts,
                                 uint64_t page, uint32_t npages,
                                 uint64_t buf, uint64_t list)
{
    uint64_t before = femu_ftl_trace_field(qts, 1);

    g_assert_cmphex(FEMU_SC(femu_write_pages(c, page, npages, buf, list)), ==,
                    NVME_SUCCESS);
    return femu_ftl_trace_field(qts, 1) - before;
}

/* free lines of the only namespace, from query-femu */
uint32_t femu_free_lines(QTestState *qts)
{
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, "", &rsp);
    uint32_t n = qdict_get_int(qdict_get_qdict(ns, "line-counts"), "free");

    qobject_unref(rsp);
    return n;
}

/* x-tp-hold of the device at @path: keep pending TPs pending, or not */
void femu_tp_hold(QTestState *qts, const char *path, bool hold)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':%s,'property':'x-tp-hold','value':%i}}",
                           path, hold);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/* deallocate the one logical block @lba, with @buf for the range */
uint16_t femu_dealloc_lba(FemuCtrlState *c, uint64_t lba, uint64_t buf)
{
    uint8_t range[16] = { 0 };
    NvmeCmd cmd = { 0 };

    stl_le_p(range + 4, 1);
    stq_le_p(range + 8, lba);
    qtest_memwrite(c->pdev->bus->qts, buf, range, sizeof(range));
    cmd.opcode = NVME_CMD_DSM;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw11 = cpu_to_le32(FEMU_DSM_AD);
    femu_submit(c, &c->io, &cmd);
    return FEMU_SC(femu_complete(c, &c->io, NULL, NULL));
}

/*
 * The set-up of the tests of the TP reserve rules. Pages are 512 bytes,
 * so a TP holds 64 mappings and the 2 MiB namespace has 64 TPs; a line
 * is 4 pages, and the CMT holds one TP.
 *   - A sequential fill programs TPs 0 to 62 in turn, 4 to a TP line, and
 *     leaves @free lines free. TP 63 stays dirty in the CMT.
 *   - Under x-tp-hold, a deallocate of block 0 of TPs 1, 2, 3, 5, 6, 7 and
 *     so on makes 47 TPs pending. Each old TP line keeps its first TP
 *     valid, so publication empties no line.
 * The hold is still on at return.
 */
void femu_dftl_tp_pending(FemuCtrlState *c, const char *path,
                                 uint64_t buf, uint64_t list, uint32_t free)
{
    QTestState *qts = c->pdev->bus->qts;
    uint64_t v[7];
    uint32_t tp, i;

    qtest_memset(qts, buf, 0x5a, 4 * 4096);
    /* 16 KiB per write, the MDTS of a device with read-only end of life */
    for (i = 0; i < 64 * 64 / 8; i += 4) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(c, i, 4, buf, list)), ==,
                        NVME_SUCCESS);
    }
    femu_tp_check(qts, path, v);
    g_assert_cmpuint(v[3], ==, 63);
    g_assert_cmpuint(femu_free_lines(qts), ==, free);

    femu_tp_hold(qts, path, true);
    for (tp = 1; tp < 63; tp++) {
        if (tp % 4) {
            g_assert_cmphex(femu_dealloc_lba(c, tp * 64, list), ==,
                            NVME_SUCCESS);
        }
    }
    femu_tp_check(qts, path, v);
    g_assert_cmpuint(v[0], ==, 64 * 64 - 47);
    g_assert_cmpuint(v[6], ==, 47);
    g_assert_cmpuint(femu_free_lines(qts), ==, free);
}

/* the die parity counters of the device's only namespace */
void femu_parity_counters(QTestState *qts, uint64_t *parity,
                                 uint64_t *degraded, double *waf)
{
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, "", &rsp);
    QDict *ctr = qdict_get_qdict(ns, "counters");

    *parity = qdict_get_int(ctr, "parity-write-pages");
    *degraded = qdict_get_int(ctr, "degraded-reads");
    *waf = qdict_get_double(ctr, "waf");
    qobject_unref(rsp);
}

/* x-rain-fail: die @die of device gc-test fails; false on an error */
bool femu_rain_fail(QTestState *qts, int die)
{
    g_autofree char *v = g_strdup_printf("%d", die);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-rain-fail','value':%s}}", v);
    bool ok = !qdict_haskey(rsp, "error");

    qobject_unref(rsp);
    return ok;
}

/*
 * field @i of x-ftl-trace on device gc-test: 2 host pages, 3 NAND pages,
 * 4 GC pages, 5 erases, 6 media reads
 */
uint64_t femu_rain_trace(QTestState *qts, int i)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-ftl-trace'}}");
    uint64_t f[10];

    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64 " %" SCNu64, &f[0], &f[1], &f[2],
                           &f[3], &f[4], &f[5], &f[6], &f[7], &f[8], &f[9]),
                    ==, 10);
    qobject_unref(rsp);
    return f[i];
}

/* SMART Available Spare (byte 3) and Critical Warning (byte 0) */
uint8_t femu_rain_spare(FemuCtrlState *c, uint64_t buf, uint8_t *cw)
{
    g_assert_cmpint(FEMU_SC(femu_get_log(c, NVME_LOG_SMART_INFO, buf, 512,
                                         0)), ==, NVME_SUCCESS);
    *cw = qtest_readb(c->pdev->bus->qts, buf);
    return qtest_readb(c->pdev->bus->qts, buf + 3);
}

/* x-rain-check of device gc-test: failures, old lines with data, moved */
void femu_rain_check(QTestState *qts, uint64_t *nfail, uint64_t *left,
                            uint64_t *moved)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-rain-check'}}");

    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           nfail, left, moved), ==, 3);
    qobject_unref(rsp);
}

/* Set Features 0Dh: @ehm, @hsize pages, a descriptor list at @list */
uint16_t femu_hmb_set(FemuCtrlState *c, bool ehm, uint32_t hsize,
                             uint64_t list, uint32_t entries)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
    cmd.cdw10 = cpu_to_le32(0x0d);
    cmd.cdw11 = cpu_to_le32(ehm ? 1 : 0);
    cmd.cdw12 = cpu_to_le32(hsize);
    cmd.cdw13 = cpu_to_le32((uint32_t)list);
    cmd.cdw14 = cpu_to_le32((uint32_t)(list >> 32));
    cmd.cdw15 = cpu_to_le32(entries);
    return FEMU_SC(femu_admin(c, &cmd));
}

/* one timed 4 KiB read of LBA page @page, in microseconds */
int64_t femu_timed_read(FemuCtrlState *c, uint64_t page, uint64_t buf)
{
    int64_t t0 = g_get_monotonic_time();

    g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_READ, page * 8, buf)), ==,
                    NVME_SUCCESS);
    return g_get_monotonic_time() - t0;
}

/* x-stage-hold-ms of device stage-test */
void femu_stage_hold(QTestState *qts, uint32_t ms)
{
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/stage-test',"
                             "'property':'x-stage-hold-ms','value':%u}}", ms);
}

/* CSTS of the controller of @c */
uint32_t femu_csts(FemuCtrlState *c)
{
    return qpci_io_readl(c->pdev, c->bar, 0x1c);
}

void femu_power_cut(FemuCtrlState *c)
{
    QDict *response = qtest_qmp(c->pdev->bus->qts,
        "{'execute':'qom-set', 'arguments':{'path':'/machine/peripheral/power',"
        "'property':'simulate-power-loss', 'value':true}}");

    g_assert_true(qdict_haskey(response, "return"));
    qobject_unref(response);
    femu_queue_free(c, &c->io);
    femu_disable(c);
    femu_enable(c, c->pdev, c->alloc);
    femu_create_io_queues(c);
}

void femu_power_write(FemuCtrlState *c, uint64_t buf, uint32_t nsid,
                              uint64_t lba, uint16_t nlb, uint8_t pattern,
                              bool fua)
{
    NvmeRwCmd rw = { 0 };

    qtest_memset(c->pdev->bus->qts, buf, pattern, nlb * 512);
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(nsid);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.slba = cpu_to_le64(lba);
    rw.nlb = cpu_to_le16(nlb - 1);
    rw.control = cpu_to_le16(fua ? NVME_RW_FUA : 0);
    g_assert_cmpint(femu_io(c, (NvmeCmd *)&rw), ==, NVME_SUCCESS);
}

void femu_power_flush(FemuCtrlState *c, uint32_t nsid)
{
    NvmeCmd cmd = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(nsid) };

    g_assert_cmpint(femu_io(c, &cmd), ==, NVME_SUCCESS);
}

/* the field @key of event @i of device @id */
const char *femu_events_field(QTestState *qts, const char *id, int i,
                                     const char *key, QDict **rsp)
{
    QDict *r = femu_events_q(qts, id, rsp);
    QList *ev = qdict_get_qlist(r, "events");
    QListEntry *e;

    QLIST_FOREACH_ENTRY(ev, e) {
        if (!i--) {
            return qdict_get_str(qobject_to(QDict, qlist_entry_obj(e)), key);
        }
    }
    g_assert_not_reached();
}

/* when event @i of device @id ran, in ms after the first enable */
int64_t femu_events_ran(QTestState *qts, const char *id, int i)
{
    QDict *rsp;
    QDict *r = femu_events_q(qts, id, &rsp);
    QListEntry *e;
    int64_t ran = -1;

    QLIST_FOREACH_ENTRY(qdict_get_qlist(r, "events"), e) {
        if (!i--) {
            ran = qdict_get_int(qobject_to(QDict, qlist_entry_obj(e)),
                                "ran-ms");
            break;
        }
    }
    qobject_unref(rsp);
    return ran;
}

/*
 * Command lines of events_file (femu-fsched.c). No action has an effect
 * yet, so the tests read x-fault-sel: per line, in file order,
 * "<line>:<matched>:<selected>:<applied>:<superseded>:<no-effect>".
 */
char *femu_fault_sel(QTestState *qts, const char *id)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':'x-fault-sel'}}", path);
    char *v;

    g_assert_true(qdict_haskey(rsp, "return"));
    v = g_strdup(qdict_get_str(rsp, "return"));
    qobject_unref(rsp);
    return v;
}

/* field @f (0 is the line) of entry @i of x-fault-sel of device @id */
uint64_t femu_fault_sel_field(QTestState *qts, const char *id, int i,
                                     int f)
{
    g_autofree char *sel = femu_fault_sel(qts, id);
    g_auto(GStrv) ent = g_strsplit(sel, " ", -1);
    g_auto(GStrv) fld = NULL;

    g_assert_cmpint(i, <, g_strv_length(ent));
    fld = g_strsplit(ent[i], ":", -1);
    g_assert_cmpint(g_strv_length(fld), ==, 6);
    return g_ascii_strtoull(fld[f], NULL, 10);
}

/* one command of @nlb blocks at @slba on namespace 1, FUA when @fua */
uint16_t femu_fs_io(FemuCtrlState *c, uint8_t opc, uint64_t slba,
                           uint16_t nlb, bool fua, uint64_t buf)
{
    NvmeRwCmd rw = { 0 };

    rw.opcode = opc;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.slba = cpu_to_le64(slba);
    rw.nlb = cpu_to_le16(nlb - 1);
    rw.control = cpu_to_le16(fua ? NVME_RW_FUA : 0);
    return femu_io(c, (NvmeCmd *)&rw);
}

/* qom-set simulate-power-loss on device @id */
void femu_cut_power(QTestState *qts, const char *id)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':%s,'property':'simulate-power-loss',"
                           "'value':true}}", path);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/* Get Log Page @lid of @nsid with UUID index @uidx, @len bytes at @off */
uint16_t femu_ocp_log_ns(FemuCtrlState *c, uint8_t lid, uint8_t uidx,
                                uint32_t nsid, uint32_t off, uint64_t buf,
                                uint32_t len)
{
    NvmeCmd cmd;

    qtest_memset(c->pdev->bus->qts, buf, 0xa5, len);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(lid | ((len / 4 - 1) << 16));
    cmd.cdw12 = cpu_to_le32(off);
    cmd.cdw14 = cpu_to_le32(uidx);
    return FEMU_SC(femu_admin(c, &cmd));
}

uint16_t femu_ocp_log(FemuCtrlState *c, uint8_t lid, uint8_t uidx,
                             uint32_t off, uint64_t buf, uint32_t len)
{
    return femu_ocp_log_ns(c, lid, uidx, NVME_NSID_BROADCAST, off, buf, len);
}

/* Get (or Set) Features @fid with UUID index @uidx; dword 0 into @result */
uint16_t femu_ocp_feat(FemuCtrlState *c, bool set, uint8_t fid,
                              uint8_t sel_or_sv, uint8_t uidx, uint32_t dw11,
                              uint32_t *result)
{
    NvmeCmd cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = set ? NVME_ADM_CMD_SET_FEATURES : NVME_ADM_CMD_GET_FEATURES;
    cmd.cdw10 = cpu_to_le32(fid | (set ? (uint32_t)sel_or_sv << 31 :
                                         (uint32_t)sel_or_sv << 8));
    cmd.cdw11 = cpu_to_le32(dw11);
    cmd.cdw14 = cpu_to_le32(uidx);
    return FEMU_SC(femu_admin_result(c, &cmd, result));
}

/* the 8-byte field at @off of OCP log C0h */
uint64_t femu_ocp_c0h_field(FemuCtrlState *c, uint64_t buf, int off)
{
    uint8_t page[512];

    g_assert_cmphex(femu_ocp_log(c, 0xc0, 1, 0, buf, sizeof(page)), ==,
                    NVME_SUCCESS);
    qtest_memread(c->pdev->bus->qts, buf, page, sizeof(page));
    return ldq_le_p(page + off);
}

/* field 1 of x-ftl-trace (modelled request time, ns) on device @id */
uint64_t femu_model_ns(QTestState *qts, const char *id)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':'x-ftl-trace'}}", path);
    g_auto(GStrv) v = NULL;
    uint64_t ns;

    g_assert_true(qdict_haskey(rsp, "return"));
    v = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
    ns = g_ascii_strtoull(v[1], NULL, 10);
    qobject_unref(rsp);
    return ns;
}

uint32_t femu_ps_now(FemuCtrlState *c)
{
    uint32_t res = 0;

    g_assert_cmphex(FEMU_SC(femu_get_feature(c, 0x02, 0, 0, 0, &res)), ==,
                    NVME_SUCCESS);
    return res & 0x1f;
}

/* Set Features 23h with @dw13 (PLS, PLV) */
uint16_t femu_pl(FemuCtrlState *c, uint32_t dw13, bool save)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
    cmd.cdw10 = cpu_to_le32(FEMU_FID_POWER_LIMIT | (save ? 1u << 31 : 0));
    cmd.cdw13 = cpu_to_le32(dw13);
    return FEMU_SC(femu_admin(c, &cmd));
}

uint32_t femu_pl_read(FemuCtrlState *c, uint8_t sel)
{
    uint32_t res = 0;

    g_assert_cmphex(FEMU_SC(femu_get_feature(c, FEMU_FID_POWER_LIMIT, sel, 0,
                                             0, &res)), ==, NVME_SUCCESS);
    return res;
}

/*
 * Identify with @npss visible states: PSD0's MP, relative ranks at most
 * NPSS, and every PSD slot past NPSS zero.
 */
void femu_pl_check_id(FemuCtrlState *c, uint64_t buf, uint8_t npss,
                             uint16_t mp0)
{
    QTestState *qts = c->pdev->bus->qts;
    int i;

    g_assert_cmphex(femu_identify(c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 96) & (1u << 20), ==, 1u << 20);
    g_assert_cmpuint(qtest_readb(qts, buf + 385), ==, 2);
    g_assert_cmpuint(qtest_readw(qts, buf + 390), ==, 1500);
    g_assert_cmphex(qtest_readw(qts, buf + 520) & (1 << 4), ==, 1 << 4);
    g_assert_cmpuint(qtest_readb(qts, buf + 263), ==, npss);
    g_assert_cmpuint(qtest_readw(qts, buf + 2048), ==, mp0);
    for (i = 0; i <= npss; i++) {
        for (int f = 12; f < 16; f++) {
            g_assert_cmpuint(qtest_readb(qts, buf + 2048 + i * 32 + f), ==,
                             i);
        }
    }
    for (i = 2048 + (npss + 1) * 32; i < 3072; i++) {
        g_assert_cmpuint(qtest_readb(qts, buf + i), ==, 0);
    }
}

/* query-femu-stages for @nsid (0: none), with @reset; the reply */
QDict *femu_stages_ns(QTestState *qts, uint32_t nsid, bool reset,
                             QDict **rsp)
{
    g_autofree char *args = nsid ?
        g_strdup_printf("{'nsid':%u,'reset':%s}", nsid,
                        reset ? "true" : "false") :
        g_strdup_printf("{'reset':%s}", reset ? "true" : "false");

    *rsp = qtest_qmp(qts, "{'execute':'query-femu-stages','arguments':%p}",
                     qobject_from_json(args, &error_abort));
    g_assert_true(qdict_haskey(*rsp, "return"));
    return qdict_get_qdict(*rsp, "return");
}

int64_t femu_stage_count(QDict *cls)
{
    return qdict_get_int(femu_stage(cls, "total"), "count");
}

/* read one block of namespace 1: the status, and its first byte in *@b0 */
uint16_t femu_sdc_read(FemuCtrlState *c, uint64_t buf, uint64_t lba,
                              uint8_t *b0, uint8_t *b1)
{
    NvmeRwCmd rw = { 0 };
    uint16_t status;

    qtest_memset(c->pdev->bus->qts, buf, 0x5a, 512);
    rw.opcode = NVME_CMD_READ;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.slba = cpu_to_le64(lba);
    status = FEMU_SC(femu_io(c, (NvmeCmd *)&rw));
    *b0 = qtest_readb(c->pdev->bus->qts, buf);
    *b1 = qtest_readb(c->pdev->bus->qts, buf + 1);
    return status;
}

/* x-gc-idle of the device "gc-test": steps, victims, free lines, target */
uint64_t femu_gci_state(QTestState *qts, int *v)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-gc-idle'}}");
    g_auto(GStrv) f = NULL;

    g_assert_true(qdict_haskey(rsp, "return"));
    f = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
    g_assert_true(g_strv_length(f) == 4 || g_strv_length(f) == 5);
    for (int i = 0; i < 4; i++) {
        v[i] = atoi(f[i]);
    }
    qobject_unref(rsp);
    return f[4] ? g_ascii_strtoull(f[4], NULL, 10) : 0;
}

void femu_gci_hold(QTestState *qts, bool on)
{
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/gc-test',"
                             "'property':'x-gc-idle-hold','value':%i}}",
                             on);
}

/* x-gc-idle-kick: one step now, and its outcome or "not-due" */
char *femu_gci_kick(QTestState *qts)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-gc-idle-kick'}}");
    char *out;

    g_assert_true(qdict_haskey(rsp, "return"));
    out = g_strdup(qdict_get_str(rsp, "return"));
    qobject_unref(rsp);
    return out;
}

/*
 * x-maint-idle of "gc-test": idle reclaims, idle refreshes, all read
 * reclaims, all retention refreshes, GC copies, erases
 */
void femu_maint_state(QTestState *qts, uint64_t *v)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-maint-idle'}}");
    g_auto(GStrv) f = NULL;

    g_assert_true(qdict_haskey(rsp, "return"));
    g_test_message("x-maint-idle: %s", qdict_get_str(rsp, "return"));
    f = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
    g_assert_cmpuint(g_strv_length(f), ==, 6);
    for (int i = 0; i < 6; i++) {
        v[i] = g_ascii_strtoull(f[i], NULL, 10);
    }
    qobject_unref(rsp);
}

/*
 * Kick idle steps until one does work, and return its outcome. A step that
 * meets booked media work only moves its fence ("none"), so it is retried.
 */
char *femu_maint_kick_work(QTestState *qts)
{
    char *what = NULL;

    for (int i = 0; i < 500; i++) {
        g_free(what);
        what = femu_gci_kick(qts);
        if (strcmp(what, "not-due") && strcmp(what, "none")) {
            break;
        }
        g_usleep(10000);
    }
    return what;
}

/*
 * Fill the namespace, then overwrite LPNs 0 to 63: four lines hold no
 * valid page, and 27 lines stay free, above the write path threshold.
 */
void femu_gci_dead_lines(FemuCtrlState *c, QTestState *qts,
                                uint64_t buf)
{
    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 768 + 64; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_WRITE,
                                        (uint64_t)(lpn % 768) * 8, buf)),
                        ==, NVME_SUCCESS);
    }
}

/*
 * x-rber-u of "rber-test": used, length, short, the 4 counters, generator,
 * and the time the last host read added in ns
 */
void femu_rber_state(QTestState *qts, uint64_t *v)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/rber-test',"
                           "'property':'x-rber-u'}}");
    g_auto(GStrv) f = NULL;

    g_assert_true(qdict_haskey(rsp, "return"));
    f = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
    g_assert_cmpuint(g_strv_length(f), ==, 9);
    for (int i = 0; i < 9; i++) {
        v[i] = g_ascii_strtoull(f[i], NULL, 10);
    }
    qobject_unref(rsp);
}

/* load the next decode draws, or "off" for the generator */
void femu_rber_script(QTestState *qts, const char *u)
{
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/rber-test',"
                             "'property':'x-rber-u','value':%s}}", u);
}

/* one 4 KiB host read of @lpn, and its time in us */
int64_t femu_rber_read_st(FemuCtrlState *c, uint64_t buf,
                                 uint64_t lpn, uint16_t status)
{
    int64_t t0 = g_get_monotonic_time();

    g_assert_cmphex(FEMU_SC(femu_rw(c, NVME_CMD_READ, lpn * 8, buf)), ==,
                    status);
    return g_get_monotonic_time() - t0;
}

int64_t femu_rber_read(FemuCtrlState *c, uint64_t buf, uint64_t lpn)
{
    return femu_rber_read_st(c, buf, lpn, NVME_SUCCESS);
}

/* SMART: Media and Data Integrity Errors and error log entries (low 64) */
void femu_err_smart(FemuCtrlState *c, uint64_t log, uint64_t *media,
                           uint64_t *entries)
{
    g_assert_cmpint(FEMU_SC(femu_get_log(c, NVME_LOG_SMART_INFO, log, 512,
                                         0)), ==, NVME_SUCCESS);
    *media = qtest_readq(c->pdev->bus->qts, log + 160);
    *entries = qtest_readq(c->pdev->bus->qts, log + 176);
}

/* Media and Data Integrity Errors of the SMART log, low 64 bits */
uint64_t femu_rrl_media_errors(FemuCtrlState *c, uint64_t log)
{
    g_assert_cmphex(FEMU_SC(femu_get_log(c, 0x02, log, 512, 0)), ==,
                    NVME_SUCCESS);
    return qtest_readq(c->pdev->bus->qts, log + 160);
}

bool femu_plm_zero(const uint8_t *p, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (p[i]) {
            return false;
        }
    }
    return true;
}

/* an admin command of the plm tests: the status code, Dword 0 in @res */
uint16_t femu_plm_admin(FemuCtrlState *c, uint8_t opcode, uint32_t nsid,
                               uint32_t dw10, uint32_t dw11, uint32_t dw12,
                               uint64_t buf, uint32_t *res)
{
    NvmeCmd cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = opcode;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(dw10);
    cmd.cdw11 = cpu_to_le32(dw11);
    cmd.cdw12 = cpu_to_le32(dw12);
    return FEMU_SC(femu_admin_result(c, &cmd, res));
}

/* Get Features @fid with Select @sel and CDW11 @dw11 */
uint16_t femu_plm_get(FemuCtrlState *c, uint8_t fid, uint8_t sel,
                             uint32_t nsid, uint32_t dw11, uint64_t buf,
                             uint32_t *res)
{
    return femu_plm_admin(c, NVME_ADM_CMD_GET_FEATURES, nsid,
                          fid | (uint32_t)sel << 8, dw11, 0, buf, res);
}

/* Set Features @fid with SV @sv, CDW11 @dw11 and CDW12 @dw12 */
uint16_t femu_plm_set(FemuCtrlState *c, uint8_t fid, bool sv,
                             uint32_t nsid, uint32_t dw11, uint32_t dw12,
                             uint64_t buf)
{
    return femu_plm_admin(c, NVME_ADM_CMD_SET_FEATURES, nsid,
                          fid | (sv ? 1u << 31 : 0), dw11, dw12, buf, NULL);
}

/* the Figure 423 structure: ENEV, DTRT, DTWT, DTTT and nothing else */
void femu_plm_cfg(uint8_t *cfg, uint16_t enev, uint64_t dtrt,
                         uint64_t dtwt, uint64_t dttt)
{
    memset(cfg, 0, 512);
    stw_le_p(cfg, enev);
    stq_le_p(cfg + 32, dtrt);
    stq_le_p(cfg + 40, dtwt);
    stq_le_p(cfg + 48, dttt);
}

/* Set Features 13h on set 1 with @cfg as data */
uint16_t femu_plm_set13(FemuCtrlState *c, uint32_t dw12,
                               const uint8_t *cfg, uint64_t buf)
{
    qtest_memwrite(c->pdev->bus->qts, buf, cfg, 512);
    return femu_plm_set(c, 0x13, false, 0, 1, dw12, buf);
}

/*
 * Get Log Page @lid with LSI @lsi, RAE @rae, @len bytes from @off. The
 * buffer starts as A5h, so bytes the controller does not write show.
 */
uint16_t femu_plm_log(FemuCtrlState *c, uint8_t lid, uint16_t lsi,
                             bool rae, uint64_t off, uint32_t len,
                             uint64_t buf, uint8_t *out)
{
    QTestState *qts = c->pdev->bus->qts;
    uint32_t numd = len / 4 - 1;
    NvmeCmd cmd;
    uint16_t sc;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    cmd.nsid = cpu_to_le32(NVME_NSID_BROADCAST);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(lid | (rae ? 1u << 15 : 0) |
                            (numd & 0xffff) << 16);
    cmd.cdw11 = cpu_to_le32((numd >> 16) | (uint32_t)lsi << 16);
    cmd.cdw12 = cpu_to_le32((uint32_t)off);
    cmd.cdw13 = cpu_to_le32((uint32_t)(off >> 32));
    qtest_memset(qts, buf, 0xa5, len);
    sc = FEMU_SC(femu_admin(c, &cmd));
    if (out && sc == NVME_SUCCESS) {
        qtest_memread(qts, buf, out, len);
    }
    return sc;
}

/* log 0Ah of set 1, all 512 bytes */
void femu_plm_log0a(FemuCtrlState *c, bool rae, uint64_t buf,
                           uint8_t *log)
{
    g_assert_cmphex(femu_plm_log(c, 0x0a, 1, rae, 0, 512, buf, log), ==,
                    NVME_SUCCESS);
}

/* x-plm-ftl of device @id: the FTL side of the window */
void femu_plm_ftl(QTestState *qts, const char *id, int64_t *v)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':'x-plm-ftl'}}", path);
    g_auto(GStrv) f = NULL;

    g_assert_true(qdict_haskey(rsp, "return"));
    f = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
    g_assert_cmpuint(g_strv_length(f), ==, FEMU_PLMF_N);
    for (int i = 0; i < FEMU_PLMF_N; i++) {
        v[i] = g_ascii_strtoll(f[i], NULL, 10);
    }
    qobject_unref(rsp);
}

/*
 * x-plm-dtwwt of device @id: DTWWT past the room of a full NDWIN, for a
 * test that writes many lines in one DTWIN with no MVEAT exit
 */
void femu_plm_dtwwt(QTestState *qts, const char *id, int dtwwt)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);

    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':%s,'property':'x-plm-dtwwt',"
                             "'value':%d}}", path, dtwwt);
}

/* LPE=1, then Set 14h to window @w (1 DTWIN, 2 NDWIN) */
void femu_plm_start(FemuCtrlState *c, uint64_t buf, uint32_t w)
{
    uint8_t cfg[512];

    femu_plm_cfg(cfg, 0, 0, 0, 0);
    g_assert_cmphex(femu_plm_set13(c, 1, cfg, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_plm_set(c, 0x14, false, 0, 1, w, buf), ==,
                    NVME_SUCCESS);
}

/* DSM Deallocate of the 4 KiB pages [@page, @page + @npages) */
uint16_t femu_plm_trim(FemuCtrlState *c, uint64_t buf, uint64_t page,
                              uint32_t npages)
{
    uint8_t range[16] = { 0 };
    NvmeCmd cmd = { 0 };

    stl_le_p(range + 4, npages * (4096 / c->lba_size));
    stq_le_p(range + 8, page * (4096 / c->lba_size));
    qtest_memwrite(c->pdev->bus->qts, buf, range, sizeof(range));
    cmd.opcode = NVME_CMD_DSM;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw11 = cpu_to_le32(FEMU_DSM_AD);
    return FEMU_SC(femu_io(c, &cmd));
}

/* poll x-plm-ftl of @id for up to @ms until field @f reaches @want */
void femu_plm_wait(QTestState *qts, const char *id, int f,
                          int64_t want, int ms, int64_t *v)
{
    int64_t end = g_get_monotonic_time() + (int64_t)ms * 1000;

    for (;;) {
        femu_plm_ftl(qts, id, v);
        if (v[f] >= want || g_get_monotonic_time() > end) {
            return;
        }
        g_usleep(20 * 1000);
    }
}

/* log C0h into @log */
void femu_plm_c0(FemuCtrlState *c, uint64_t buf, uint8_t *log)
{
    g_assert_cmphex(FEMU_SC(femu_get_log(c, FEMU_LOG_FEMU_STATS, buf, 512,
                                         0)), ==, NVME_SUCCESS);
    qtest_memread(c->pdev->bus->qts, buf, log, 512);
}

uint64_t femu_plmr(const uint8_t *log, int off)
{
    return ldq_le_p(log + off);
}

/* Set 13h LPE=1 with ENEV @enev and no threshold: NDWIN */
void femu_plm_enable(FemuCtrlState *c, uint64_t buf, uint16_t enev)
{
    uint8_t cfg[512];

    femu_plm_cfg(cfg, enev, 0, 0, 0);
    g_assert_cmphex(femu_plm_set13(c, 1, cfg, buf), ==, NVME_SUCCESS);
}

/* Set 14h to window @w (1 DTWIN, 2 NDWIN) */
void femu_plm_win(FemuCtrlState *c, uint64_t buf, uint32_t w)
{
    g_assert_cmphex(femu_plm_set(c, 0x14, false, 0, 1, w, buf), ==,
                    NVME_SUCCESS);
}

/* one command of @op over @npages 4 KiB pages; every page reads @data */
uint16_t femu_plm_pages(FemuCtrlState *c, uint8_t op, uint64_t page,
                               uint32_t npages, uint64_t data, uint64_t list)
{
    NvmeRwCmd rw;

    for (uint32_t i = 0; i + 1 < npages; i++) {
        qtest_writeq(c->pdev->bus->qts, list + i * 8, data);
    }
    memset(&rw, 0, sizeof(rw));
    rw.opcode = op;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(data);
    rw.dptr.prp2 = cpu_to_le64(npages > 2 ? list : npages == 2 ? data : 0);
    rw.slba = cpu_to_le64(page * (4096 / c->lba_size));
    rw.nlb = cpu_to_le16(npages * (4096 / c->lba_size) - 1);
    return FEMU_SC(femu_io(c, (NvmeCmd *)&rw));
}

/* an admin command with CDW10 to CDW12 and data @buf; do not wait: its CID */
uint16_t femu_plm_send(FemuCtrlState *c, uint8_t opcode, uint32_t nsid,
                              uint32_t dw10, uint32_t dw11, uint32_t dw12,
                              uint64_t buf)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = opcode;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(dw10);
    cmd.cdw11 = cpu_to_le32(dw11);
    cmd.cdw12 = cpu_to_le32(dw12);
    femu_submit(c, &c->admin, &cmd);
    return le16_to_cpu(cmd.cid);
}

/* the next admin CQE, which must be for @cid: its status code */
uint16_t femu_plm_next(FemuCtrlState *c, uint16_t cid, uint32_t *res)
{
    uint16_t got;
    uint16_t sc = FEMU_SC(femu_complete(c, &c->admin, &got, res));

    g_assert_cmpint(got, ==, cid);
    return sc;
}

/*
 * LPE=1, then a Set 14h DTWIN that the hold keeps: its CID. A Get 14h
 * behind it completes first with NDWIN, so the admin queue still runs.
 */
uint16_t femu_plm_hold_start(FemuCtrlState *c, uint64_t buf)
{
    uint16_t cid;
    uint32_t res;

    femu_plm_enable(c, buf, 0);
    cid = femu_plm_send(c, NVME_ADM_CMD_SET_FEATURES, 0, 0x14, 1, 1, buf);
    g_assert_cmphex(femu_plm_get(c, 0x14, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 2);
    return cid;
}

/* the window by Get 14h (2 NDWIN, 1 DTWIN), and the FTL hold and prep */
void femu_plm_hold_check(FemuCtrlState *c, uint64_t buf,
                                const char *id, uint32_t w, int hold,
                                int prep)
{
    int64_t v[FEMU_PLMF_N];
    uint32_t res;

    g_assert_cmphex(femu_plm_get(c, 0x14, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, w);
    femu_plm_ftl(c->pdev->bus->qts, id, v);
    g_assert_cmpint(v[FEMU_PLMF_HOLD], ==, hold);
    g_assert_cmpint(v[FEMU_PLMF_PREP], ==, prep);
}

/* x-plm-pace of device @id; the read clears FEMU_PACE_RD_MAX */
void femu_pace_get(QTestState *qts, const char *id, int64_t *v)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':'x-plm-pace'}}", path);
    g_auto(GStrv) f = NULL;

    g_assert_true(qdict_haskey(rsp, "return"));
    f = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
    g_assert_cmpuint(g_strv_length(f), ==, FEMU_PACE_N);
    for (int i = 0; i < FEMU_PACE_N; i++) {
        v[i] = g_ascii_strtoll(f[i], NULL, 10);
    }
    qobject_unref(rsp);
}

/* qtest property @prop of device @id to @val */
void femu_pace_set(QTestState *qts, const char *id, const char *prop,
                          int64_t val)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);

    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':%s,'property':%s,'value':%" PRId64
                             "}}", path, prop, val);
}

/* write command chunk @k (FEMU_PACE_CMD pages); every page holds @val */
void femu_pace_write(FemuCtrlState *c, uint64_t data, uint64_t list,
                            uint32_t k, uint32_t val, uint32_t *vals)
{
    qtest_writel(c->pdev->bus->qts, data, val);
    g_assert_cmphex(femu_plm_pages(c, NVME_CMD_WRITE,
                                   (uint64_t)k * FEMU_PACE_CMD,
                                   FEMU_PACE_CMD, data, list), ==,
                    NVME_SUCCESS);
    if (vals) {
        vals[k] = val;
    }
}

/*
 * GC debt: write all @user pages once, then overwrite the first @band
 * pages of each user line in turn until at most @lines lines are free.
 * A victim then holds @line - @band valid pages, spread over every LUN.
 * @vals, when set, records the value of each chunk. Run it in DTWIN with
 * a large DTWWT, so no GC runs and no MVEAT ends the DTWIN.
 */
void femu_pace_debt(FemuCtrlState *c, const char *id, uint64_t data,
                           uint64_t list, uint32_t user, uint32_t line,
                           uint32_t band, int64_t lines, uint32_t *vals)
{
    QTestState *qts = c->pdev->bus->qts;
    uint32_t per = band / FEMU_PACE_CMD;
    uint32_t nl = user / line;
    int64_t v[FEMU_PLMF_N];
    uint32_t val = 1;

    qtest_memset(qts, data, 0x3c, FEMU_DATA_SIZE);
    for (uint32_t k = 0; k < user / FEMU_PACE_CMD; k++) {
        femu_pace_write(c, data, list, k, val++, vals);
    }
    for (uint32_t i = 0; ; i++) {
        uint32_t ln = (i / per) % nl;

        femu_plm_ftl(qts, id, v);
        if (v[FEMU_PLMF_FREE] <= lines) {
            return;
        }
        g_assert_cmpuint(i, <, 4 * user / FEMU_PACE_CMD);
        femu_pace_write(c, data, list,
                        (ln * line) / FEMU_PACE_CMD + i % per, val++,
                        vals);
    }
}

/* poll for up to @ms until the target is met and no victim is open */
bool femu_pace_done(QTestState *qts, const char *id, int ms,
                           int64_t *rd_max)
{
    int64_t end = g_get_monotonic_time() + (int64_t)ms * 1000;
    int64_t v[FEMU_PLMF_N];
    int64_t p[FEMU_PACE_N];

    for (;;) {
        femu_plm_ftl(qts, id, v);
        femu_pace_get(qts, id, p);
        if (rd_max) {
            *rd_max = MAX(*rd_max, p[FEMU_PACE_RD_MAX]);
        }
        if (v[FEMU_PLMF_FREE] >= v[FEMU_PLMF_TARGET] &&
            !p[FEMU_PACE_OPEN]) {
            return true;
        }
        if (g_get_monotonic_time() > end) {
            return false;
        }
        g_usleep(20 * 1000);
    }
}

/* LPE=1, DTWIN, and a debt down to 4 free lines on the 2 x 2 device */
void femu_pace_start(FemuCtrlState *c, const char *id, uint64_t buf,
                            uint64_t list, uint32_t *vals)
{
    femu_plm_dtwwt(c->pdev->bus->qts, id, 1000000);
    femu_plm_start(c, buf, 1);
    femu_pace_debt(c, id, buf, list, 4096, 256, 160, 4, vals);
}

/* the value of each page from the values of its write chunk */
void femu_pace_expand(const uint32_t *vals, uint32_t *want,
                             uint32_t pages)
{
    for (uint32_t pg = 0; pg < pages; pg++) {
        want[pg] = vals[pg / FEMU_PACE_CMD];
    }
}

/* x-ftl-check of device @id: mapped, lost and orphan pages */
void femu_pace_mapping(QTestState *qts, const char *id, uint64_t *v)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':'x-ftl-check'}}", path);

    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           &v[0], &v[1], &v[2]), ==, 3);
    qobject_unref(rsp);
}

/*
 * Read pages [0, @pages) in commands of FEMU_PACE_CMD pages into @big,
 * one PRP entry per page, and check that page p reads @want[p]; 0 is a
 * deallocated page. The data store is indexed by LBA, so these reads
 * cannot see an FTL fault. x-ftl-check can: @mapped mappings, none of
 * them to a page that does not hold it, and no valid page without one.
 */
void femu_pace_verify(FemuCtrlState *c, const char *id, uint64_t big,
                             uint64_t list, const uint32_t *want,
                             uint32_t pages, uint64_t mapped)
{
    QTestState *qts = c->pdev->bus->qts;
    uint32_t lbas = 4096 / c->lba_size;
    uint64_t v[3];
    NvmeRwCmd rw;

    for (uint32_t i = 1; i < FEMU_PACE_CMD; i++) {
        qtest_writeq(qts, list + (i - 1) * 8, big + (uint64_t)i * 4096);
    }
    for (uint32_t k = 0; k < pages / FEMU_PACE_CMD; k++) {
        for (uint32_t i = 0; i < FEMU_PACE_CMD; i++) {
            qtest_writel(qts, big + (uint64_t)i * 4096, 0xffffffff);
        }
        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_READ;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(big);
        rw.dptr.prp2 = cpu_to_le64(list);
        rw.slba = cpu_to_le64((uint64_t)k * FEMU_PACE_CMD * lbas);
        rw.nlb = cpu_to_le16(FEMU_PACE_CMD * lbas - 1);
        g_assert_cmphex(FEMU_SC(femu_io(c, (NvmeCmd *)&rw)), ==,
                        NVME_SUCCESS);
        for (uint32_t i = 0; i < FEMU_PACE_CMD; i++) {
            g_assert_cmphex(qtest_readl(qts, big + (uint64_t)i * 4096), ==,
                            want[k * FEMU_PACE_CMD + i]);
        }
    }
    femu_pace_mapping(qts, id, v);
    g_test_message("x-ftl-check: %" PRIu64 " mapped, %" PRIu64 " lost, %"
                   PRIu64 " orphans", v[0], v[1], v[2]);
    g_assert_cmpuint(v[0], ==, mapped);
    g_assert_cmpuint(v[1], ==, 0);
    g_assert_cmpuint(v[2], ==, 0);
}

/* wait until @want write-class requests hold credits */
void femu_eol_wait_held(QTestState *qts, uint64_t want)
{
    bool ro;
    uint64_t cap, pages, reqs = 0;
    int waited;

    for (waited = 0; waited < FEMU_POLL_LIMIT_MS; waited++) {
        g_assert_true(femu_eol_state(qts, &ro, &cap, &pages, &reqs));
        if (reqs == want) {
            return;
        }
        g_usleep(1000);
    }
    g_assert_cmpuint(reqs, ==, want);
}

/*
 * x-tier-check of device gc-test into @v, with every tier rule and the
 * mapping rules of x-ftl-check holding, @lines static pool lines of
 * @line_pgs pages. Returns the mapped pages.
 */
uint64_t femu_tier_check_geo(QTestState *qts, uint64_t *v,
                                    uint64_t lines, uint64_t line_pgs)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-tier-check'}}");
    g_auto(GStrv) f = NULL;
    uint64_t mapped;
    uint64_t lost;
    uint64_t orphans;
    int i;

    g_assert_true(qdict_haskey(rsp, "return"));
    g_test_message("x-tier-check %s", qdict_get_str(rsp, "return"));
    f = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
    qobject_unref(rsp);
    g_assert_cmpuint(g_strv_length(f), ==, TIER_FIELDS);
    for (i = 0; i < TIER_FIELDS; i++) {
        v[i] = g_ascii_strtoull(f[i], NULL, 10);
    }
    for (i = TIER_BAD_RANGE; i <= TIER_STALE; i++) {
        g_assert_cmpuint(v[i], ==, 0);
    }
    for (i = TIER_BAD_LIVE; i <= TIER_CAP_FAIL; i++) {
        g_assert_cmpuint(v[i], ==, 0);
    }
    /* an idle step never starts before the work of the last one ended */
    g_assert_cmpuint(v[TIER_IDLE_EARLY], ==, 0);
    /* a fold never reads a page whose multi-plane program is still held */
    g_assert_cmpuint(v[TIER_FOLD_HELD], ==, 0);
    /* pe_suspend: each seal covers its work, and no fold read suspends */
    g_assert_cmpuint(v[TIER_SEAL_SHORT], ==, 0);
    g_assert_cmpuint(v[TIER_FOLD_SUSP], ==, 0);
    g_assert_cmpuint(v[TIER_LINES], ==, lines);
    g_assert_cmpuint(v[TIER_LINE_PGS], ==, line_pgs);
    g_assert_cmpuint(v[TIER_FREE] + v[TIER_CLOSED] + v[TIER_OPEN], ==,
                     lines + v[TIER_DYN]);
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    return mapped;
}

/* a uint32 test property of device @id */
int64_t femu_g1_qom_get(QTestState *qts, const char *id,
                               const char *prop)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':%s}}", path, prop);
    int64_t v;

    g_assert_true(qdict_haskey(rsp, "return"));
    v = qdict_get_int(rsp, "return");
    qobject_unref(rsp);
    return v;
}

/*
 * Boot one QEMU with the devices of @d, each enabled with an I/O queue.
 * A device with no lines has no events_file.
 */
QOSState *femu_lie_boot_mode(const char *dir, FemuLieDev *d, int nr, int nrg)
{
    GString *cmd = g_string_new("-machine pc -nodefaults");
    QOSState *qs;

    for (int i = 0; i < nr; i++) {
        g_autofree char *name = g_strdup_printf("%s.txt", d[i].id);
        g_autofree char *path = g_build_filename(dir, name, NULL);

        if (nrg) {
            g_string_append_printf(cmd, " -device femu-subsys,id=sub%d,"
                                   "nqn=fdp%d,fdp=on,fdp.nruh=4,fdp.nrg=%d",
                                   i, i, nrg);
        }
        g_string_append_printf(cmd, " -device femu,id=%s,addr=0x%x,"
                               "devsz_mb=16,%s", d[i].id, d[i].addr,
                               d[i].props);
        if (nrg) {
            g_string_append_printf(cmd, ",subsys=sub%d", i);
        }
        if (d[i].lines) {
            g_assert_true(g_file_set_contents(path, d[i].lines, -1, NULL));
            g_string_append_printf(cmd, ",events_file=%s", path);
        }
    }
    qs = qtest_pc_boot("%s", cmd->str);
    g_string_free(cmd, true);
    for (int i = 0; i < nr; i++) {
        d[i].pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(d[i].addr, 0));
        g_assert_nonnull(d[i].pdev);
        memset(&d[i].c, 0, sizeof(d[i].c));
        femu_enable(&d[i].c, d[i].pdev, &qs->alloc);
        femu_create_io_queues(&d[i].c);
    }
    return qs;
}

QOSState *femu_lie_boot(const char *dir, FemuLieDev *d, int nr)
{
    return femu_lie_boot_mode(dir, d, nr, 0);
}

void femu_lie_end(QOSState *qs, const char *dir, FemuLieDev *d,
                         int nr)
{
    for (int i = 0; i < nr; i++) {
        g_autofree char *name = g_strdup_printf("%s.txt", d[i].id);
        g_autofree char *path = g_build_filename(dir, name, NULL);

        femu_queue_free(&d[i].c, &d[i].c.io);
        femu_disable(&d[i].c);
        g_free(d[i].pdev);
        if (d[i].lines) {
            unlink(path);
        }
    }
    qtest_pc_shutdown(qs);
    rmdir(dir);
}

/* a power cut of device @d, then enable it again with an I/O queue */
void femu_lie_cut(FemuLieDev *d)
{
    femu_cut_power(d->pdev->bus->qts, d->id);
    femu_queue_free(&d->c, &d->c.io);
    femu_disable(&d->c);
    femu_enable(&d->c, d->pdev, d->c.alloc);
    femu_create_io_queues(&d->c);
}

/*
 * The records of device @id, joined by "; ". One record reads
 * "<id><<cause> l<line> m<match> <action> <phase> <outcome>[/<reason>]
 * c<cid> o<opc> f<fua> <slba>+<nlb>[ B<pages>| L<pages>]": B for
 * buffered-at-flush-lie, L for lie-pages. A wb-fail record adds its
 * slot (S), and when it has them its pages (P), lost blocks (M, hex
 * mask; N, count), found (F) and status (x, hex). Each is of queue 1
 * and namespace 1, except a record of a time line or QMP cut: it names
 * no command and ends in " @sched-time" or " @qmp".
 */
char *femu_lie_recs(QTestState *qts, const char *id)
{
    QDict *rsp;
    QDict *q = femu_events_q(qts, id, &rsp);
    GString *g = g_string_new(NULL);
    QListEntry *e;

    QLIST_FOREACH_ENTRY(qdict_get_qlist(q, "faults"), e) {
        QDict *r = qobject_to(QDict, qlist_entry_obj(e));
        const char *why = qdict_haskey(r, "reason") ?
                          qdict_get_str(r, "reason") : NULL;
        g_autofree char *pages = NULL;
        GString *wb = g_string_new(NULL);

        /* wb-fail: S slot, P pages, M lost mask, N lost, F found, x status */
        if (qdict_haskey(r, "slot")) {
            g_string_append_printf(wb, " S%" PRId64,
                                   qdict_get_int(r, "slot"));
            if (qdict_haskey(r, "pages")) {
                g_string_append_printf(wb, " P%" PRId64,
                                       qdict_get_int(r, "pages"));
            }
            if (qdict_haskey(r, "lba-mask")) {
                g_string_append_printf(wb, " M%" PRIx64,
                                       (uint64_t)qdict_get_int(r,
                                                               "lba-mask"));
            }
            if (qdict_haskey(r, "lost")) {
                g_string_append_printf(wb, " N%" PRId64,
                                       qdict_get_int(r, "lost"));
            }
            if (qdict_haskey(r, "found")) {
                g_string_append_printf(wb, " F%s",
                                       qdict_get_str(r, "found"));
            }
            if (qdict_haskey(r, "status")) {
                g_string_append_printf(wb, " x%" PRIx64,
                                       (uint64_t)qdict_get_int(r, "status"));
            }
        }
        if (qdict_haskey(r, "buffered-at-flush-lie")) {
            pages = g_strdup_printf(" B%" PRId64,
                                    qdict_get_int(r, "buffered-at-flush-lie"));
        } else if (qdict_haskey(r, "lie-pages")) {
            pages = g_strdup_printf(" L%" PRId64,
                                    qdict_get_int(r, "lie-pages"));
        }
        if (!strcmp(qdict_get_str(r, "origin"), "sched-cmd")) {
            g_assert_cmpint(qdict_get_int(r, "sqid"), ==, 1);
            g_assert_cmpint(qdict_get_int(r, "nsid"), ==, 1);
        } else {
            g_assert_cmpint(qdict_get_int(r, "sqid"), ==, 0);
            g_assert_cmpint(qdict_get_int(r, "nsid"), ==, 0);
            g_string_append_printf(wb, " @%s", qdict_get_str(r, "origin"));
        }
        g_string_append_printf(
            g, "%s%" PRId64 "<%" PRId64 " l%" PRId64 " m%" PRId64
            " %s %s %s%s%s c%" PRId64 " o%" PRId64 " f%d %" PRId64 "+%"
            PRId64 "%s", g->len ? "; " : "", qdict_get_int(r, "id"),
            qdict_haskey(r, "cause") ? qdict_get_int(r, "cause") : 0,
            qdict_get_int(r, "line"), qdict_get_int(r, "match"),
            qdict_get_str(r, "action"), qdict_get_str(r, "phase"),
            qdict_get_str(r, "outcome"), why ? "/" : "", why ? why : "",
            qdict_get_int(r, "cid"), qdict_get_int(r, "opc"),
            qdict_get_bool(r, "fua"), qdict_get_int(r, "slba"),
            qdict_get_int(r, "nlb"), pages ? pages : "");
        g_string_append(g, wb->str);
        g_string_free(wb, true);
    }
    qobject_unref(rsp);
    return g_string_free(g, false);
}

void femu_lie_want(QTestState *qts, const char *id, const char *want)
{
    g_autofree char *got = femu_lie_recs(qts, id);

    g_test_message("%s records: %s", id, got);
    g_assert_cmpstr(got, ==, want);
}

/* write version byte @pat to all 8 blocks of page @page (8 blocks a page) */
void femu_lie_page(FemuCtrlState *c, uint64_t buf, int page,
                          uint8_t pat, bool fua)
{
    femu_power_write(c, buf, 1, page * 8, 8, pat, fua);
}

/* page @page reads @pat in its first and its last block */
void femu_lie_page_is(FemuCtrlState *c, uint64_t buf, int page,
                             uint8_t pat)
{
    femu_power_read(c, buf, 1, page * 8, pat);
    femu_power_read(c, buf, 1, page * 8 + 7, pat);
}
