/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-bbssd.h"

/*
 * The cases where a selected lie has no effect, each with its reason in
 * the apply record and its data kept as without the line:
 *   rp  working plp: both lies; the cut writes A1 back
 *   rq  the same, but the plp has no energy at the cut: A0 comes back,
 *       which shows the read can see a loss; no page has the lie mark
 *   ra  awupf_lbas=2: a FUA Write of two blocks over two pages is one
 *       transaction and programs directly
 *   rb  vwc=0 and no plp: the buffer takes no write
 */
void femu_test_fsched_lie_reasons(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-lie-XXXXXX", NULL);
    static const char both[] = "@fua,lba=0-7#1 fua-lie\n@flush#1 flush-lie\n";
    FemuLieDev d[] = {
        { "rp", 5, FEMU_LIE_PL ",plp=on", both },
        { "rq", 6, FEMU_LIE_PL ",plp=on", both },
        { "ra", 7, FEMU_LIE_PL ",awupf_lbas=2", "@fua#1 fua-lie\n" },
        { "rb", 8, "femu_mode=1,buffer_size=16,vwc=0,power_loss=on",
          "@fua#1 fua-lie\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < 2; i++) {
        FemuCtrlState *c = &d[i].c;
        uint16_t cid[2];
        g_autofree char *want = NULL;

        /* with plp only a cut puts A0 on the media */
        femu_power_write(c, buf, 1, 0, 8, 0xa0, false);
        femu_lie_cut(&d[i]);
        cid[0] = c->cid;
        femu_power_write(c, buf, 1, 0, 8, 0xa1, true);
        cid[1] = c->cid;
        femu_power_flush(c, 1);
        want = g_strdup_printf(
            "1<0 l0 m0 power-loss apply done c0 o0 f0 0+0 @qmp; "
            "2<0 l1 m1 fua-lie select selected c%u o1 f1 0+8; "
            "3<2 l1 m1 fua-lie apply no-effect/plp c%u o1 f1 0+8; "
            "4<0 l2 m1 flush-lie select selected c%u o0 f0 0+0; "
            "5<4 l2 m1 flush-lie apply no-effect/plp c%u o0 f0 0+0",
            cid[0], cid[0], cid[1], cid[1]);
        femu_lie_want(qts, d[i].id, want);
        if (i == 1) {
            g_autofree char *path = g_strdup_printf("/machine/peripheral/%s",
                                                    d[i].id);

            qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':"
                                     "{'path':%s,'property':'plp-health',"
                                     "'value':0}}", path);
        }
        femu_lie_cut(&d[i]);
        femu_power_read(c, buf, 1, 0, i == 0 ? 0xa1 : 0xa0);
        g_assert_cmpint(femu_g1_qom_get(qts, d[i].id, "x-fault-lie-lost"),
                        ==, 0);
    }

    for (int i = 2; i < 4; i++) {
        FemuCtrlState *c = &d[i].c;
        bool atomic = i == 2;
        uint64_t slba = atomic ? 7 : 0;
        uint16_t nlb = atomic ? 2 : 8;
        uint16_t cid = c->cid;
        g_autofree char *want = NULL;

        femu_power_write(c, buf, 1, slba, nlb, 0xc1, true);
        want = g_strdup_printf(
            "1<0 l1 m1 fua-lie select selected c%u o1 f1 %" PRIu64 "+%u; "
            "2<1 l1 m1 fua-lie apply no-effect/%s c%u o1 f1 %" PRIu64 "+%u",
            cid, slba, nlb, atomic ? "atomic" : "no-buffer", cid, slba, nlb);
        femu_lie_want(qts, d[i].id, want);
        femu_lie_cut(&d[i]);
        femu_power_read(c, buf, 1, slba, 0xc1);
        femu_power_read(c, buf, 1, slba + nlb - 1, 0xc1);
        g_assert_cmpint(femu_g1_qom_get(qts, d[i].id, "x-fault-lie-lost"),
                        ==, 0);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

#define FEMU_FSF_FIRST      1
#define FEMU_FSF_SECOND     2

/* a command of 8 blocks at @slba of namespace 1, fused by @fuse */
static void femu_fsf_cmd(NvmeCmd *cmd, uint8_t opc, uint8_t fuse,
                         uint64_t slba, uint64_t buf)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;

    memset(cmd, 0, sizeof(*cmd));
    rw->opcode = opc;
    rw->flags = fuse;
    rw->nsid = cpu_to_le32(1);
    rw->dptr.prp1 = cpu_to_le64(buf);
    rw->slba = cpu_to_le64(slba);
    rw->nlb = cpu_to_le16(7);
}

/* send @nr commands with one doorbell; 0 when each one succeeds */
static uint16_t femu_fsf_send(FemuCtrlState *c, FemuQueue *q, NvmeCmd *cmds,
                              int nr)
{
    uint16_t st = 0;

    for (int k = 0; k < nr; k++) {
        femu_zap_queue(c, q, &cmds[k]);
    }
    femu_zap_ring(c, q);
    for (int k = 0; k < nr; k++) {
        st |= femu_zap_complete(c, q, NULL);
    }
    return st;
}

/*
 * A fused Compare and Write pair never matches a command line. Device fp
 * gets a Write, a fused pair, then a Write to blocks 16 to 23: its
 * @write#2 line selects that last plain Write and counts two matches.
 * Device fc, the control, gets a plain Write in place of the pair, so
 * the same line selects the middle Write and counts three. A matcher
 * that counted the Write of a pair would give fp the result of fc.
 */
void femu_test_fsched_fused(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-fused-XXXXXX", NULL);
    static const char *const id[] = { "fp", "fc" };
    GString *cmd = g_string_new("-machine pc -nodefaults");
    char *path[2];
    QOSState *qs;
    QTestState *qts;
    uint64_t buf;

    for (int i = 0; i < 2; i++) {
        g_autofree char *name = g_strdup_printf("%s.txt", id[i]);

        path[i] = g_build_filename(dir, name, NULL);
        g_assert_true(g_file_set_contents(path[i], "@write#2 delay ms=1\n",
                                          -1, NULL));
        g_string_append_printf(cmd, " -device femu,id=%s,addr=%d,"
                               "devsz_mb=16,femu_mode=1,fused_cw=on,"
                               "events_file=%s", id[i], 5 + i, path[i]);
    }
    qs = qtest_pc_boot("%s", cmd->str);
    g_string_free(cmd, true);
    qts = qs->qts;
    buf = guest_alloc(&qs->alloc, 4096);
    qtest_memset(qts, buf, 0x5a, 4096);
    for (int i = 0; i < 2; i++) {
        QPCIDevice *pdev = qpci_device_find(qs->pcibus,
                                            QPCI_DEVFN(5 + i, 0));
        FemuCtrlState c = { 0 };
        FemuQueue q;
        NvmeCmd cmds[2];
        uint16_t sel;
        g_autofree char *want = NULL;
        g_autofree char *got = NULL;

        g_assert_nonnull(pdev);
        femu_enable(&c, pdev, &qs->alloc);
        femu_zap_create_queue(&c, &q, 1);
        femu_fsf_cmd(&cmds[0], NVME_CMD_WRITE, 0, 0, buf);
        g_assert_cmphex(femu_fsf_send(&c, &q, cmds, 1), ==, 0);
        if (i == 0) {
            /* the Compare matches the data just written: both succeed */
            femu_fsf_cmd(&cmds[0], NVME_CMD_COMPARE, FEMU_FSF_FIRST, 0, buf);
            femu_fsf_cmd(&cmds[1], NVME_CMD_WRITE, FEMU_FSF_SECOND, 0, buf);
            g_assert_cmphex(femu_fsf_send(&c, &q, cmds, 2), ==, 0);
            sel = c.cid;
        } else {
            sel = c.cid;
            femu_fsf_cmd(&cmds[0], NVME_CMD_WRITE, 0, 0, buf);
            g_assert_cmphex(femu_fsf_send(&c, &q, cmds, 1), ==, 0);
        }
        femu_fsf_cmd(&cmds[0], NVME_CMD_WRITE, 0, 16, buf);
        g_assert_cmphex(femu_fsf_send(&c, &q, cmds, 1), ==, 0);
        want = g_strdup_printf("1<0 l1 m2 delay select selected c%u o1 f0 "
                               "%d+8; 2<1 l1 m2 delay apply done c%u o1 f0 "
                               "%d+8", sel, i == 0 ? 16 : 0, sel,
                               i == 0 ? 16 : 0);
        femu_lie_want(qts, id[i], want);
        got = femu_fault_sel(qts, id[i]);
        g_assert_cmpstr(got, ==, i == 0 ? "1:2:1:1:0:0" : "1:3:1:1:0:0");
        femu_queue_free(&c, &q);
        femu_disable(&c);
        g_free(pdev);
    }
    qtest_pc_shutdown(qs);
    for (int i = 0; i < 2; i++) {
        unlink(path[i]);
        g_free(path[i]);
    }
    rmdir(dir);
}

/*
 * wb-fail. Pages 0 to 3 get version 0 (0xa0 + page) on the media, then
 * version 1 (0xb0 + page) in the buffer, in page order. The Write of
 * version 1 of page 1 is the 2nd Write of blocks 8 to 15, which
 * FEMU_WBF_SEL marks. Its twin FEMU_WBF_NONE never selects, so a device
 * with it runs the same commands as a control.
 */
#define FEMU_WBF_SEL    "@write,lba=8-15#2 wb-fail"
#define FEMU_WBF_NONE   "@write,lba=8-15#9 wb-fail\n"
#define FEMU_WBF_WF     0x0280      /* Write Fault */
#define FEMU_WBF_IE     0x0006      /* Internal Error */
#define FEMU_WBF_DNR    0x4000
#define FEMU_WBF_URE    0x0281      /* Unrecovered Read Error */
#define FEMU_WBF_SC(x)  ((x) & (FEMU_WBF_DNR | 0x7ff))
#define FEMU_CSTS_CFS   (1u << 1)

/* the I/O classes, then the Admin ones from FEMU_WBF_VWC */
enum {
    FEMU_WBF_FLUSH,
    FEMU_WBF_WRITE,
    FEMU_WBF_WZERO,
    FEMU_WBF_DSM,
    FEMU_WBF_COPY,
    FEMU_WBF_WUNC,
    FEMU_WBF_VWC,
    FEMU_WBF_WP,
    FEMU_WBF_FORMAT,
    FEMU_WBF_SANITIZE,
};

/* what page 1 reads after its write-back */
enum { FEMU_WBF_KEEP, FEMU_WBF_UNC, FEMU_WBF_OLD };

/* the pages as above; returns the CID of the Write that the line marks */
static uint16_t femu_wbf_seed(FemuCtrlState *c, uint64_t buf)
{
    uint16_t cid = 0;

    for (int p = 0; p < 4; p++) {
        femu_lie_page(c, buf, p, 0xa0 + p, false);
    }
    femu_power_flush(c, 1);
    for (int p = 0; p < 4; p++) {
        if (p == 1) {
            cid = c->cid;
        }
        femu_lie_page(c, buf, p, 0xb0 + p, false);
    }
    return cid;
}

/* page 1 as @how says; pages 0, 2 and 3 keep version 1 */
static void femu_wbf_pages(FemuCtrlState *c, uint64_t buf, int how)
{
    switch (how) {
    case FEMU_WBF_KEEP:
        femu_lie_page_is(c, buf, 1, 0xb1);
        break;
    case FEMU_WBF_OLD:
        femu_lie_page_is(c, buf, 1, 0xa1);
        break;
    default:
        for (int b = 8; b < 16; b++) {
            g_assert_cmphex(femu_fs_io(c, NVME_CMD_READ, b, 1, false, buf),
                            ==, FEMU_WBF_URE);
        }
        break;
    }
    femu_lie_page_is(c, buf, 0, 0xb0);
    femu_lie_page_is(c, buf, 2, 0xb2);
    femu_lie_page_is(c, buf, 3, 0xb3);
}

/* the opcode of the draining command of each class */
static const uint8_t femu_wbf_opc[] = {
    [FEMU_WBF_FLUSH] = NVME_CMD_FLUSH,
    [FEMU_WBF_WRITE] = NVME_CMD_WRITE,
    [FEMU_WBF_WZERO] = NVME_CMD_WRITE_ZEROES,
    [FEMU_WBF_DSM] = NVME_CMD_DSM,
    [FEMU_WBF_COPY] = FEMU_CMD_COPY,
    [FEMU_WBF_WUNC] = NVME_CMD_WRITE_UNCOR,
    [FEMU_WBF_VWC] = NVME_ADM_CMD_SET_FEATURES,
    [FEMU_WBF_WP] = NVME_ADM_CMD_SET_FEATURES,
    [FEMU_WBF_FORMAT] = NVME_ADM_CMD_FORMAT_NVM,
    [FEMU_WBF_SANITIZE] = FEMU_ADM_SANITIZE,
};

/*
 * One draining command of class @kind; its status with DNR, and
 * its CID in @cid. Round 0 meets the mark. Round 1 runs the same class
 * again: a Write fills the buffer to the watermark again, so it writes
 * back too. Write Zeroes, Dataset Management, Copy and Write
 * Uncorrectable act on page 6 or 7, away from pages 0 to 3.
 */
static uint16_t femu_wbf_drain(FemuCtrlState *c, uint64_t buf, int kind,
                               int round, uint16_t *cid)
{
    QTestState *qts = c->pdev->bus->qts;
    uint64_t src = 32;
    uint16_t nlb = 8;
    NvmeCmd cmd = { 0 };

    *cid = c->cid;
    switch (kind) {
    case FEMU_WBF_FLUSH:
        femu_fs_io(c, NVME_CMD_FLUSH, 0, 1, false, buf);
        return FEMU_WBF_SC(femu_io_status);
    case FEMU_WBF_WRITE:
        /*
         * 4 pages buffered, watermark 14, batch 2: pages 4 to 13 fill it,
         * and page 14 writes back pages 0 and 1. In round 1, page 15
         * fills it again, and page 16 writes back pages 2 and 3.
         */
        if (!round) {
            for (int p = 4; p < 14; p++) {
                femu_lie_page(c, buf, p, 0xb0 + p, false);
            }
        } else {
            femu_lie_page(c, buf, 15, 0xbf, false);
        }
        *cid = c->cid;
        femu_fs_io(c, NVME_CMD_WRITE, (round ? 16 : 14) * 8, 8, false, buf);
        return FEMU_WBF_SC(femu_io_status);
    case FEMU_WBF_WZERO:
        femu_fs_io(c, NVME_CMD_WRITE_ZEROES, 48 + round * 8, 8, false, buf);
        return FEMU_WBF_SC(femu_io_status);
    case FEMU_WBF_DSM:
        /* one deallocate range: attributes, blocks, first block */
        qtest_memset(qts, buf, 0, 16);
        qtest_writel(qts, buf + 4, 8);
        qtest_writeq(qts, buf + 8, 48 + round * 8);
        cmd.opcode = NVME_CMD_DSM;
        cmd.nsid = cpu_to_le32(1);
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw11 = cpu_to_le32(FEMU_DSM_AD);
        femu_io(c, &cmd);
        return FEMU_WBF_SC(femu_io_status);
    case FEMU_WBF_COPY:
        femu_copy(c, buf, 48 + round * 8, &src, &nlb, 1, 1, 0);
        return FEMU_WBF_SC(femu_io_status);
    case FEMU_WBF_WUNC:
        femu_fs_io(c, NVME_CMD_WRITE_UNCOR, 48 + round * 8, 8, false, buf);
        return FEMU_WBF_SC(femu_io_status);
    case FEMU_WBF_VWC:
        return FEMU_WBF_SC(femu_set_feature(c, 0x06, false, 0, 0, NULL));
    case FEMU_WBF_WP:
        /* Write Protect on; a failed change keeps the state it had */
        return FEMU_WBF_SC(femu_set_feature(c, FEMU_FID_NS_WP, false, 1, 1,
                                            NULL));
    case FEMU_WBF_FORMAT:
        return FEMU_WBF_SC(femu_format(c, 1, 0, 0));
    default:
        cmd.opcode = FEMU_ADM_SANITIZE;
        cmd.cdw10 = cpu_to_le32(0x2);       /* Block Erase */
        return FEMU_WBF_SC(femu_admin(c, &cmd));
    }
}

/* the Volatile Write Cache feature: 1 for enabled */
static uint32_t femu_wbf_vwc(FemuCtrlState *c)
{
    uint32_t res = 0;

    g_assert_cmphex(femu_get_feature(c, 0x06, 0, 0, 0, &res), ==, 0);
    return res & 1;
}

/* the newest Error Information entry, 64 bytes at @lbuf */
static uint64_t femu_wbf_elog(FemuCtrlState *c, uint64_t lbuf)
{
    g_assert_cmphex(FEMU_SC(femu_get_log(c, 0x01, lbuf, 64, 0)), ==, 0);
    return qtest_readq(c->pdev->bus->qts, lbuf);
}

/* the fields of the entry femu_wbf_elog() read (Figure 205) */
static void femu_wbf_elog_is(FemuCtrlState *c, uint64_t lbuf, uint16_t sqid,
                             uint16_t cid, uint16_t status, uint64_t lba,
                             uint8_t opc)
{
    QTestState *qts = c->pdev->bus->qts;

    g_assert_cmphex(qtest_readw(qts, lbuf + 8), ==, sqid);
    g_assert_cmphex(qtest_readw(qts, lbuf + 10), ==, cid);
    g_assert_cmphex(qtest_readw(qts, lbuf + 12) >> 1, ==, status);
    g_assert_cmphex(qtest_readw(qts, lbuf + 14), ==, 0xffff);
    g_assert_cmphex(qtest_readq(qts, lbuf + 16), ==, lba);
    g_assert_cmphex(qtest_readl(qts, lbuf + 24), ==, 1);
    g_assert_cmphex(qtest_readb(qts, lbuf + 31), ==, opc);
    /* the fault slot, so a host can tie the entry to the record */
    g_assert_cmphex(qtest_readq(qts, lbuf + 32), ==, 1);
}

/* disable and enable again: a Controller Reset */
static void femu_wbf_ctrl_reset(FemuLieDev *d)
{
    femu_queue_free(&d->c, &d->c.io);
    femu_disable(&d->c);
    femu_enable(&d->c, d->pdev, d->c.alloc);
    femu_create_io_queues(&d->c);
}

/*
 * One write-back class, on three devices: wo (report=once,
 * mode=old, aer=on), ws (sticky, mode=unc) and the control wc. Round 0
 * of the class meets the mark: Write Fault for I/O and Internal Error
 * for Admin, with DNR only under sticky. Page 1 then reads old
 * data on wo and Unrecovered Read Error on ws; its neighbours and the
 * control keep version 1. Round 1 of the same class succeeds on wo,
 * since once is spent, and fails again on ws. A failed cache disable
 * keeps VWC on. Write Protect is an Admin drain of its namespace.
 *
 * The Flush class also checks the records, the Error Information entry
 * of the reporting command, the AER of aer=on (the others must post no
 * AER, or the next Admin command takes its CQE), a shutdown that finds
 * a sticky failure (CFS, SHST 00b) and the reset that ends it. Its
 * round 1 is the sticky Flush over a clean buffer.
 *
 * Planted defects and the check that fails:
 *   once is never consumed           round 1 on wo
 *   sticky is consumed               round 1 on ws
 *   DNR on once or none on sticky    round 0 status
 *   Admin keeps Write Fault          round 0 status of the Admin classes
 *   the mark is lost or never made   round 0 status, page 1 reads
 *   the failure restores nothing     page 1 reads on wo
 *   the failure writes neighbours    page 0, 2 and 3 reads
 *   VWC goes off on a failure        femu_wbf_vwc() on wo and ws
 */
static void femu_wbf_class(int kind)
{
    g_autofree char *dir = g_dir_make_tmp("femu-wbf-XXXXXX", NULL);
    /* Write Uncorrectable (ONCS bit 1), and ns_wp for Write Protect */
    g_autofree char *pl = g_strdup_printf("%s,oncs=415%s", FEMU_LIE_PL,
                                          kind == FEMU_WBF_WP ?
                                          ",ns_wp=on" : "");
    FemuLieDev d[] = {
        { "wo", 5, pl, FEMU_WBF_SEL " report=once mode=old aer=on\n" },
        { "ws", 6, pl, FEMU_WBF_SEL "\n" },
        { "wc", 7, pl, FEMU_WBF_NONE },
    };
    bool admin = kind >= FEMU_WBF_VWC;
    uint16_t sc = admin ? FEMU_WBF_IE : FEMU_WBF_WF;
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    uint64_t lbuf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool flush = kind == FEMU_WBF_FLUSH;
        uint16_t want0 = i == 2 ? 0 : sc | (i == 1 ? FEMU_WBF_DNR : 0);
        uint16_t want1 = i == 1 ? sc | FEMU_WBF_DNR : 0;
        uint16_t aer = 0;
        uint16_t cid[3];
        uint64_t nerr = 0;

        cid[0] = femu_wbf_seed(c, buf);
        nerr = femu_wbf_elog(c, lbuf);
        if (flush) {
            aer = femu_aer(c);
        }
        g_assert_cmphex(femu_wbf_drain(c, buf, kind, 0, &cid[1]), ==, want0);
        if (flush && i == 0) {
            uint16_t got;
            uint32_t res;

            /* Error, Error Information log, Internal Device Error */
            g_assert_cmphex(femu_complete(c, &c->admin, &got, &res), ==, 0);
            g_assert_cmpint(got, ==, aer);
            g_assert_cmphex(res, ==, 0x010400);
        }
        /*
         * Two entries: the failure's, then the one of the command that
         * reports. An Admin entry keeps the namespace, the block and
         * the slot too.
         */
        g_assert_cmpint(femu_wbf_elog(c, lbuf), ==, nerr + 2 * (i < 2));
        if (i < 2) {
            femu_wbf_elog_is(c, lbuf, admin ? 0 : 1, cid[1], sc, 8,
                             femu_wbf_opc[kind]);
        }
        if (kind == FEMU_WBF_VWC) {
            g_assert_cmpint(femu_wbf_vwc(c), ==, i < 2);
        }
        /* a Format or a Sanitize that succeeds erases the data */
        if (i < 2 || kind < FEMU_WBF_FORMAT) {
            femu_wbf_pages(c, buf, i == 0 ? FEMU_WBF_OLD :
                                   i == 1 ? FEMU_WBF_UNC : FEMU_WBF_KEEP);
        }
        g_assert_cmphex(femu_wbf_drain(c, buf, kind, 1, &cid[2]), ==, want1);
        if (kind == FEMU_WBF_VWC) {
            g_assert_cmpint(femu_wbf_vwc(c), ==, i == 1);
        }
        if (!flush) {
            continue;
        }
        if (i < 2) {
            g_autofree char *want = g_strdup_printf(
                "1<0 l1 m2 wb-fail select selected c%u o1 f0 8+8; "
                "2<1 l1 m2 wb-fail apply marked c%u o1 f0 8+8 S1 P1; "
                "3<1 l1 m2 wb-fail fail %s c%u o1 f0 8+8 S1 Mff N8 Fcommand "
                "x280; "
                "4<3 l1 m2 wb-fail report reported c%u o0 f0 8+8 S1 Fself "
                "x%x",
                cid[0], cid[0], i ? "unc" : "old", cid[0], cid[1], want0);
            g_autofree char *more = g_strdup_printf(
                "%s; 5<3 l1 m2 wb-fail report reported c%u o0 f0 8+8 S1 "
                "Fpending x%x", want, cid[2], want1);

            femu_lie_want(qts, d[i].id, i ? more : want);
        } else {
            femu_lie_want(qts, d[i].id, "");
        }
        /* a shutdown that finds a failure ends with CFS, SHST 00b */
        qpci_io_writel(c->pdev, c->bar, 0x14,
                       FEMU_CC_ENABLE | FEMU_CC_SHN_NORMAL);
        g_assert_cmphex(qpci_io_readl(c->pdev, c->bar, 0x1c) &
                        FEMU_CSTS_CFS, ==, i == 1 ? FEMU_CSTS_CFS : 0);
        g_assert_cmpint(FEMU_CSTS_SHST(qpci_io_readl(c->pdev, c->bar, 0x1c)),
                        ==, i == 1 ? 0 : 2);
        /* a Controller Reset ends sticky */
        femu_wbf_ctrl_reset(&d[i]);
        g_assert_cmphex(femu_wbf_drain(c, buf, kind, 1, &cid[2]), ==, 0);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

void femu_test_fsched_wbf_flush(void *obj, void *data, QGuestAllocator *alloc)
{
    femu_wbf_class(FEMU_WBF_FLUSH);
}

void femu_test_fsched_wbf_write(void *obj, void *data, QGuestAllocator *alloc)
{
    femu_wbf_class(FEMU_WBF_WRITE);
}

void femu_test_fsched_wbf_wzero(void *obj, void *data, QGuestAllocator *alloc)
{
    femu_wbf_class(FEMU_WBF_WZERO);
}

void femu_test_fsched_wbf_dsm(void *obj, void *data, QGuestAllocator *alloc)
{
    femu_wbf_class(FEMU_WBF_DSM);
}

void femu_test_fsched_wbf_copy(void *obj, void *data, QGuestAllocator *alloc)
{
    femu_wbf_class(FEMU_WBF_COPY);
}

void femu_test_fsched_wbf_wunc(void *obj, void *data, QGuestAllocator *alloc)
{
    femu_wbf_class(FEMU_WBF_WUNC);
}

void femu_test_fsched_wbf_vwc(void *obj, void *data, QGuestAllocator *alloc)
{
    femu_wbf_class(FEMU_WBF_VWC);
}

void femu_test_fsched_wbf_wp(void *obj, void *data, QGuestAllocator *alloc)
{
    femu_wbf_class(FEMU_WBF_WP);
}

void femu_test_fsched_wbf_format(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    femu_wbf_class(FEMU_WBF_FORMAT);
}

void femu_test_fsched_wbf_sanitize(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    femu_wbf_class(FEMU_WBF_SANITIZE);
}

/* the records of device @id in phase @phase */
static int femu_wbf_nrec(QTestState *qts, const char *id, const char *phase)
{
    QDict *rsp;
    QDict *q = femu_events_q(qts, id, &rsp);
    QListEntry *e;
    int nr = 0;

    QLIST_FOREACH_ENTRY(qdict_get_qlist(q, "faults"), e) {
        QDict *r = qobject_to(QDict, qlist_entry_obj(e));

        nr += !strcmp(qdict_get_str(r, "phase"), phase);
    }
    qobject_unref(rsp);
    return nr;
}

/*
 * The background class and the PLP-first cut, on plp
 * devices. A Flush with working plp writes nothing back, so the mark
 * waits in the buffer.
 *
 * bg: plp_health 0 and a reset. The enable then fails the protection,
 * and the wtm write-back meets the mark with no command: an Error
 * Information entry with SQID, CID and location FFFFh, and a
 * failure that stays pending. The next Flush reports it, and the reset
 * before the enable kept the mark.
 * cp: a power cut. Its PLP write-back meets the mark the same way, then
 * the post-cut cleanup drops the failure, so the Flush after the cut
 * succeeds. Page 1 still reads as lost.
 * bs: bg with report=sticky: both Flushes fail, with DNR.
 * bc, cc: the same commands with no mark.
 *
 * Planted defects and the check that fails:
 *   no background entry               the entry of bg and cp
 *   a reset drops the marks           the Flush of bg
 *   no cleanup after the cut          the Flush of cp
 *   the cut rolls page 1 back         the reads of cp
 */
void femu_test_fsched_wbf_bg(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-wbf-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "bg", 5, FEMU_LIE_PL ",plp=on,plp_fail_mode=wtm",
          FEMU_WBF_SEL " report=once\n" },
        { "bc", 6, FEMU_LIE_PL ",plp=on,plp_fail_mode=wtm", FEMU_WBF_NONE },
        { "cp", 7, FEMU_LIE_PL ",plp=on", FEMU_WBF_SEL "\n" },
        { "cc", 8, FEMU_LIE_PL ",plp=on", FEMU_WBF_NONE },
        { "bs", 9, FEMU_LIE_PL ",plp=on,plp_fail_mode=wtm",
          FEMU_WBF_SEL "\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    uint64_t lbuf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool cut = i == 2 || i == 3;
        bool mark = !(i & 1);
        bool sticky = i == 4;
        uint16_t want = mark && !cut ? FEMU_WBF_WF : 0;
        uint16_t want1 = sticky ? FEMU_WBF_WF | FEMU_WBF_DNR : 0;
        uint16_t cid[2];
        uint64_t nerr;

        cid[0] = femu_wbf_seed(c, buf);
        nerr = femu_wbf_elog(c, lbuf);
        if (cut) {
            femu_lie_cut(&d[i]);
        } else {
            femu_cancel_hook(qts, d[i].id, "plp-health", 0);
            femu_wbf_ctrl_reset(&d[i]);
        }
        /* the write-back of the enable or the cut found the mark */
        g_assert_cmpint(femu_wbf_elog(c, lbuf), ==, nerr + mark);
        if (mark) {
            femu_wbf_elog_is(c, lbuf, 0xffff, 0xffff, FEMU_WBF_WF, 8, 0);
        }
        g_assert_cmphex(femu_wbf_drain(c, buf, FEMU_WBF_FLUSH, 0, &cid[1]),
                        ==, want | want1);
        g_assert_cmphex(femu_wbf_drain(c, buf, FEMU_WBF_FLUSH, 1, &cid[1]),
                        ==, want1);
        femu_wbf_pages(c, buf, mark ? FEMU_WBF_UNC : FEMU_WBF_KEEP);
        if (!mark) {
            femu_lie_want(qts, d[i].id, cut ? "1<0 l0 m0 power-loss apply "
                          "done c0 o0 f0 0+0 @qmp" : "");
        } else if (cut) {
            g_autofree char *w = g_strdup_printf(
                "1<0 l1 m2 wb-fail select selected c%u o1 f0 8+8; "
                "2<1 l1 m2 wb-fail apply marked c%u o1 f0 8+8 S1 P1; "
                "3<1 l1 m2 wb-fail fail unc c%u o1 f0 8+8 S1 Mff N8 "
                "Fbackground x280; "
                "4<0 l0 m0 power-loss apply done c0 o0 f0 0+0 @qmp",
                cid[0], cid[0], cid[0]);

            femu_lie_want(qts, d[i].id, w);
        } else {
            g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "fail"), ==, 1);
            g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "report"), ==,
                            1 + sticky);
        }
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * A report=once failure belongs to the completion that reports
 * it until its CQE posts. x-cpl-hold 1 keeps each CQE back. Flush A on
 * queue 1 reports the failure and waits.
 *   hk: Flush B on queue 2 succeeds, since A holds the failure. A then
 *       posts Write Fault and B success, and Flush C on queue 2
 *       succeeds: A spent it.
 *   hd: queue 1 is deleted with A in it. A never posts, so the failure
 *       is pending again, and Flush C on queue 2 reports it.
 *
 * Planted defects and the check that fails:
 *   a held failure is reported again   B on hk
 *   publication consumes nothing       C on hk
 *   a dropped CQE consumes it          C on hd
 */
void femu_test_fsched_wbf_hold(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-wbf-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "hk", 5, FEMU_LIE_PL, FEMU_WBF_SEL " report=once\n" },
        { "hd", 6, FEMU_LIE_PL, FEMU_WBF_SEL " report=once\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool del = i == 1;
        NvmeCmd flush = { .opcode = NVME_CMD_FLUSH,
                          .nsid = cpu_to_le32(1) };
        FemuQueue q2 = { 0 };
        uint16_t got;
        uint16_t a;

        femu_wbf_seed(c, buf);
        femu_zap_create_queue(c, &q2, 2);
        femu_cancel_hook(qts, d[i].id, "x-cpl-hold", 1);
        a = c->cid;
        femu_submit(c, &c->io, &flush);
        femu_cancel_wait_cpl(qts, d[i].id, 1);
        if (del) {
            g_assert_cmphex(FEMU_SC(femu_delete_sq(c, 1)), ==, 0);
            femu_cancel_wait_cpl(qts, d[i].id, 0);
        } else {
            femu_zap_queue(c, &q2, &flush);
            femu_zap_ring(c, &q2);
            femu_cancel_wait_cpl(qts, d[i].id, 2);
        }
        femu_cancel_hook(qts, d[i].id, "x-cpl-hold", 0);
        if (!del) {
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, &got, NULL)),
                            ==, FEMU_WBF_WF);
            g_assert_cmpint(got, ==, a);
            g_assert_cmphex(femu_zap_complete(c, &q2, NULL), ==, 0);
        }
        /* Flush C */
        femu_zap_queue(c, &q2, &flush);
        femu_zap_ring(c, &q2);
        g_assert_cmphex(femu_zap_complete(c, &q2, NULL), ==,
                        del ? FEMU_WBF_WF : 0);
        /* A reported on both; C reported again on hd only */
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "report"), ==, 1 + del);
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "fail"), ==, 1);
        femu_queue_free(c, &q2);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * A direct program and a rewrite before the write-back.
 *   fp: a FUA Write of blocks 10 and 11 over the marked page. The page
 *       is written back first and fails there, so the FUA Write gets
 *       Write Fault. Then its own program runs: blocks 10 and 11 read
 *       its data, the other blocks of the page read as lost.
 *   fk: a plain Write of blocks 12 and 13 keeps the mark, so the Flush
 *       fails, and every block of the page reads as lost.
 *   ff: a plain Write of the whole page clears the mark with a
 *       supersede record, so the Flush succeeds with its data.
 *   fc: the FUA Write of fp with no mark.
 *
 * Planted defects and the check that fails:
 *   no write-back before the direct program   the FUA status of fp
 *   the program skipped after the failure     block 10 of fp
 *   a partial rewrite clears the mark         the Flush of fk
 *   a full rewrite keeps the mark             the Flush of ff
 */
void femu_test_fsched_wbf_fua(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-wbf-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "fp", 5, FEMU_LIE_PL, FEMU_WBF_SEL " report=once\n" },
        { "fk", 6, FEMU_LIE_PL, FEMU_WBF_SEL " report=once\n" },
        { "ff", 7, FEMU_LIE_PL, FEMU_WBF_SEL " report=once\n" },
        { "fc", 8, FEMU_LIE_PL, FEMU_WBF_NONE },
    };
    QOSState *qs = femu_lie_boot_mode(dir, d, ARRAY_SIZE(d), data != NULL);
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool fua = i == 0 || i == 3;
        uint64_t slba = i == 1 ? 12 : i == 2 ? 8 : 10;
        uint16_t nlb = i == 2 ? 8 : 2;
        uint16_t cid;

        cid = femu_wbf_seed(c, buf);
        qtest_memset(qts, buf, 0xe1, nlb * 512);
        g_assert_cmphex(femu_fs_io(c, NVME_CMD_WRITE, slba, nlb, fua, buf),
                        ==, i == 0 ? FEMU_WBF_WF : 0);
        g_assert_cmphex(femu_wbf_drain(c, buf, FEMU_WBF_FLUSH, 0, &cid), ==,
                        i == 1 ? FEMU_WBF_WF : 0);
        for (int b = 8; b < 16; b++) {
            bool mine = b >= slba && b < slba + nlb;
            /* fk loses its own blocks too: the buffer held them */
            bool lost = i == 1 || (i == 0 && !mine);

            if (!lost) {
                femu_power_read(c, buf, 1, b, mine ? 0xe1 : 0xb1);
            } else {
                g_assert_cmphex(femu_fs_io(c, NVME_CMD_READ, b, 1, false,
                                           buf), ==, FEMU_WBF_URE);
            }
        }
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "fail"), ==, i < 2);
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "supersede"), ==,
                        i == 2);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/* the status of a Read or a Flush of @nsid, with DNR */
static uint16_t femu_wbf_ns_io(FemuCtrlState *c, uint8_t opc, uint32_t nsid,
                               uint64_t lba, uint64_t buf)
{
    NvmeRwCmd rw = { 0 };

    rw.opcode = opc;
    rw.nsid = cpu_to_le32(nsid);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.slba = cpu_to_le64(lba);
    femu_io(c, (NvmeCmd *)&rw);
    return FEMU_WBF_SC(femu_io_status);
}

/*
 * The newest record of device @id in @phase, as "<outcome>[/<reason>]
 * [ S<slot>]", and in @nsids the namespace of each such record, in order.
 */
static char *femu_wbf_last(QTestState *qts, const char *id,
                           const char *phase, GString *nsids)
{
    QDict *rsp;
    QDict *q = femu_events_q(qts, id, &rsp);
    char *last = g_strdup("");
    QListEntry *e;

    QLIST_FOREACH_ENTRY(qdict_get_qlist(q, "faults"), e) {
        QDict *r = qobject_to(QDict, qlist_entry_obj(e));
        GString *g;

        if (strcmp(qdict_get_str(r, "phase"), phase)) {
            continue;
        }
        g = g_string_new(qdict_get_str(r, "outcome"));
        if (qdict_haskey(r, "reason")) {
            g_string_append_printf(g, "/%s", qdict_get_str(r, "reason"));
        }
        if (qdict_haskey(r, "slot")) {
            g_string_append_printf(g, " S%" PRId64,
                                   qdict_get_int(r, "slot"));
        }
        g_free(last);
        last = g_string_free(g, false);
        if (nsids) {
            g_string_append_printf(nsids, "%s%" PRId64,
                                   nsids->len ? " " : "",
                                   qdict_get_int(r, "nsid"));
        }
    }
    qobject_unref(rsp);
    return last;
}

/*
 * aer= and the power cut. x-fault-wbf-aer counts the AERs that wb-fail
 * queued, since the reset after a cut drops queued events unseen.
 *   ac: aer=on with plp. The PLP write-back of a cut meets the mark:
 *       a fail record, and no AER.
 *   as: sticky with aer=on: one AER, Error with the Error Information
 *       log, after the failure. A second Flush reports the same failure
 *       and queues no new AER.
 *   an: sticky with aer off: no AER. An AER command waits, so the next
 *       Admin command must take the next CQE.
 *
 * Planted defects and the check that fails:
 *   an AER at a cut                       x-fault-wbf-aer of ac
 *   aer= ignored under sticky             the AER CQE of as, counter of an
 *   an AER per report, not per failure    x-fault-wbf-aer of as
 */
void femu_test_fsched_wbf_aer(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-wbf-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "ac", 5, FEMU_LIE_PL ",plp=on", FEMU_WBF_SEL " aer=on\n" },
        { "as", 6, FEMU_LIE_PL, FEMU_WBF_SEL " aer=on\n" },
        { "an", 7, FEMU_LIE_PL, FEMU_WBF_SEL "\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    uint64_t lbuf = guest_alloc(&qs->alloc, 4096);
    const uint16_t sticky = FEMU_WBF_WF | FEMU_WBF_DNR;

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        uint16_t aer = 0;
        uint16_t cid;
        uint16_t got;
        uint32_t res;

        femu_wbf_seed(c, buf);
        if (i == 0) {
            femu_lie_cut(&d[i]);
            g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "fail"), ==, 1);
            g_assert_cmpint(femu_g1_qom_get(qts, d[i].id, "x-fault-wbf-aer"),
                            ==, 0);
            continue;
        }
        aer = femu_aer(c);
        g_assert_cmphex(femu_wbf_drain(c, buf, FEMU_WBF_FLUSH, 0, &cid), ==,
                        sticky);
        if (i == 1) {
            g_assert_cmphex(femu_complete(c, &c->admin, &got, &res), ==, 0);
            g_assert_cmpint(got, ==, aer);
            g_assert_cmphex(res, ==, 0x010400);
        }
        /* with no AER queued, the AER command still waits */
        femu_wbf_elog(c, lbuf);
        femu_wbf_elog_is(c, lbuf, 1, cid, FEMU_WBF_WF, 8, NVME_CMD_FLUSH);
        g_assert_cmphex(femu_wbf_drain(c, buf, FEMU_WBF_FLUSH, 1, &cid), ==,
                        sticky);
        g_assert_cmpint(femu_g1_qom_get(qts, d[i].id, "x-fault-wbf-aer"),
                        ==, i == 1);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * Two namespaces, each with its own buffer and a once mark on page 1.
 * plp_health 0 and a reset: the write-through switch writes both
 * buffers back, and both failures wait.
 *   Write Protect of namespace 1 reports its failure alone: Internal
 *   Error. A Flush of namespace 1 then succeeds, and a Flush of
 *   namespace 2 reports the failure of namespace 2.
 *   nc: the same commands with no mark.
 *
 * Planted defects and the check that fails:
 *   Write Protect drains every namespace   the 1st Flush of namespace 2
 *   a drain reports another namespace      the Flush of namespace 1
 *   the switch writes back one namespace   the 1st Flush of namespace 2
 */
#define FEMU_WBF_NS_PL  FEMU_LIE_PL ",plp=on,plp_fail_mode=wtm,ns_wp=on," \
                        "namespaces=2,secsz=512,secs_per_pg=8," \
                        "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1," \
                        "luns_per_ch=4,nchs=4"

void femu_test_fsched_wbf_ns(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-wbf-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "na", 5, FEMU_WBF_NS_PL,
          "@write,ns=1,lba=8-15#2 wb-fail report=once\n"
          "@write,ns=2,lba=8-15#2 wb-fail report=once\n" },
        { "nc", 6, FEMU_WBF_NS_PL,
          "@write,ns=1,lba=8-15#9 wb-fail\n"
          "@write,ns=2,lba=8-15#9 wb-fail\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    uint64_t lbuf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool mark = i == 0;
        g_autoptr(GString) nsids = g_string_new(NULL);
        g_autofree char *last = NULL;
        uint64_t nerr;

        for (uint32_t ns = 1; ns <= 2; ns++) {
            for (int p = 0; p < 4; p++) {
                femu_power_write(c, buf, ns, p * 8, 8, 0xa0 + p, false);
            }
            femu_power_flush(c, ns);
            for (int p = 0; p < 4; p++) {
                femu_power_write(c, buf, ns, p * 8, 8, 0xb0 + p, false);
            }
        }
        nerr = femu_wbf_elog(c, lbuf);
        femu_cancel_hook(qts, d[i].id, "plp-health", 0);
        femu_wbf_ctrl_reset(&d[i]);
        /* one entry per failure, at the write-back */
        g_assert_cmpint(femu_wbf_elog(c, lbuf), ==, nerr + 2 * mark);
        g_assert_cmphex(FEMU_WBF_SC(femu_set_feature(c, FEMU_FID_NS_WP,
                                                     false, 1, 1, NULL)),
                        ==, mark ? FEMU_WBF_IE : 0);
        g_assert_cmphex(femu_wbf_ns_io(c, NVME_CMD_FLUSH, 1, 0, buf), ==, 0);
        g_assert_cmphex(femu_wbf_ns_io(c, NVME_CMD_FLUSH, 2, 0, buf), ==,
                        mark ? FEMU_WBF_WF : 0);
        g_assert_cmphex(femu_wbf_ns_io(c, NVME_CMD_FLUSH, 2, 0, buf), ==, 0);
        for (uint32_t ns = 1; ns <= 2; ns++) {
            for (int b = 0; b < 32; b++) {
                if (mark && b >= 8 && b < 16) {
                    g_assert_cmphex(femu_wbf_ns_io(c, NVME_CMD_READ, ns, b,
                                                   buf), ==,
                                    FEMU_WBF_URE | FEMU_WBF_DNR);
                } else {
                    femu_power_read(c, buf, ns, b, 0xb0 + b / 8);
                }
            }
        }
        /* the report of namespace 1, then the one of namespace 2 */
        last = femu_wbf_last(qts, d[i].id, "report", nsids);
        g_assert_cmpstr(nsids->str, ==, mark ? "1 2" : "");
        g_assert_cmpstr(last, ==, mark ? "reported S2" : "");
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "fail"), ==, 2 * mark);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * The 256 fault slots. A line that selects every Write of page 1 marks
 * it, and a Flush writes it back and fails it.
 *   so: report=once. The Flush spends the failure and frees its slot,
 *       so 300 rounds each take slot 1 again and each Flush fails.
 *   ss: sticky. Each failure keeps its slot until a reset, so the
 *       257th selection finds none: no-effect, slots-full. After a
 *       reset the next selection takes slot 1.
 *   sd: once, and a deallocate of page 1. Dataset Management writes
 *       the buffer back first, so it meets the mark: Write Fault, and the
 *       deallocate does not run. The next selection takes slot 1.
 *   sp: once, and 300 writes of the whole page 1 with no write-back.
 *       Each write clears the mark of the one before it (supersede).
 *       The new mark takes its slot before the old one is freed, so
 *       each mark takes slot 1 or 2, and never a higher one.
 *
 * Planted defects and the check that fails:
 *   a spent failure keeps its slot     the Flushes after 256 on so
 *   no slot limit                      the apply record of ss
 *   a reset keeps the slots            the last apply record of ss
 *   a deallocate leaks the slot        the slot of the last mark on sd
 *   a supersede leaks the slot         an apply record of sp
 */
#define FEMU_WBF_EVERY  "@write,lba=8-15%1000000~1 wb-fail"

void femu_test_fsched_wbf_slots(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-wbf-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "so", 5, FEMU_LIE_PL, FEMU_WBF_EVERY " report=once\n" },
        { "ss", 6, FEMU_LIE_PL, FEMU_WBF_EVERY "\n" },
        { "sd", 7, FEMU_LIE_PL, FEMU_WBF_EVERY " report=once\n" },
        { "sp", 8, FEMU_LIE_PL, FEMU_WBF_EVERY " report=once\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    const uint16_t sticky = FEMU_WBF_WF | FEMU_WBF_DNR;
    NvmeCmd dsm = { 0 };
    char *last;
    uint16_t cid;

    /* so */
    for (int k = 0; k < 300; k++) {
        femu_lie_page(&d[0].c, buf, 1, k, false);
        g_assert_cmphex(femu_wbf_drain(&d[0].c, buf, FEMU_WBF_FLUSH, 0, &cid),
                        ==, FEMU_WBF_WF);
    }
    g_assert_cmpint(femu_wbf_nrec(qts, "so", "fail"), ==, 300);
    last = femu_wbf_last(qts, "so", "apply", NULL);
    g_assert_cmpstr(last, ==, "marked S1");
    g_free(last);

    /* ss */
    for (int k = 0; k < 257; k++) {
        femu_lie_page(&d[1].c, buf, 1, k, false);
        g_assert_cmphex(femu_wbf_drain(&d[1].c, buf, FEMU_WBF_FLUSH, 0, &cid),
                        ==, sticky);
        if (k == 255) {
            last = femu_wbf_last(qts, "ss", "apply", NULL);
            g_assert_cmpstr(last, ==, "marked S256");
            g_free(last);
        }
    }
    last = femu_wbf_last(qts, "ss", "apply", NULL);
    g_assert_cmpstr(last, ==, "no-effect/slots-full");
    g_free(last);
    femu_wbf_ctrl_reset(&d[1]);
    femu_lie_page(&d[1].c, buf, 1, 0x5a, false);
    g_assert_cmphex(femu_wbf_drain(&d[1].c, buf, FEMU_WBF_FLUSH, 0, &cid), ==,
                    sticky);
    last = femu_wbf_last(qts, "ss", "apply", NULL);
    g_assert_cmpstr(last, ==, "marked S1");
    g_free(last);

    /* sd: one deallocate range over page 1 */
    femu_lie_page(&d[2].c, buf, 1, 0xb1, false);
    qtest_memset(qts, buf, 0, 16);
    qtest_writel(qts, buf + 4, 8);
    qtest_writeq(qts, buf + 8, 8);
    dsm.opcode = NVME_CMD_DSM;
    dsm.nsid = cpu_to_le32(1);
    dsm.dptr.prp1 = cpu_to_le64(buf);
    dsm.cdw11 = cpu_to_le32(FEMU_DSM_AD);
    femu_io(&d[2].c, &dsm);
    g_assert_cmphex(FEMU_WBF_SC(femu_io_status), ==, FEMU_WBF_WF);
    for (int b = 8; b < 16; b++) {
        g_assert_cmphex(femu_fs_io(&d[2].c, NVME_CMD_READ, b, 1, false, buf),
                        ==, FEMU_WBF_URE);
    }
    femu_lie_page(&d[2].c, buf, 1, 0xc1, false);
    g_assert_cmphex(femu_wbf_drain(&d[2].c, buf, FEMU_WBF_FLUSH, 0, &cid), ==,
                    FEMU_WBF_WF);
    last = femu_wbf_last(qts, "sd", "apply", NULL);
    g_assert_cmpstr(last, ==, "marked S1");
    g_free(last);

    /* sp: the buffer keeps page 1, so no write-back meets a mark */
    for (int k = 0; k < 300; k++) {
        femu_lie_page(&d[3].c, buf, 1, k, false);
        last = femu_wbf_last(qts, "sp", "apply", NULL);
        if (strcmp(last, "marked S1")) {
            g_assert_cmpstr(last, ==, "marked S2");
        }
        g_free(last);
    }
    g_assert_cmpint(femu_wbf_nrec(qts, "sp", "supersede"), ==, 299);
    g_assert_cmpint(femu_wbf_nrec(qts, "sp", "fail"), ==, 0);
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * hang and cfs. A hang lets its command run, then holds its CQE until a
 * reclaim. A cfs holds its command before it runs and sets CSTS.CFS.
 * x-fault-hung counts the hung commands, x-fault-parked tells a cfs park.
 */

/* the integer, or the bool as 0 or 1, of property @prop of device @id */
static int64_t femu_hang_prop(QTestState *qts, const char *id,
                              const char *prop)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':%s}}", path, prop);
    int64_t v;

    g_assert_true(qdict_haskey(rsp, "return"));
    v = qobject_type(qdict_get(rsp, "return")) == QTYPE_QBOOL ?
        qdict_get_bool(rsp, "return") : qdict_get_int(rsp, "return");
    qobject_unref(rsp);
    return v;
}

/*
 * Time for each poller to ack the fence of a park. A reclaim before the
 * acks lifts the fence, and the BH then never acts, stale or not.
 */
#define FEMU_FENCE_ACK_MS   20

/* wait until property @prop of device @id reads @want */
static void femu_hang_wait(QTestState *qts, const char *id, const char *prop,
                           int64_t want)
{
    int64_t got = -1;

    for (int i = 0; i < FEMU_POLL_LIMIT_MS; i++) {
        got = femu_hang_prop(qts, id, prop);
        if (got == want) {
            return;
        }
        g_usleep(1000);
    }
    g_assert_cmpint(got, ==, want);
}

/* no CQE comes to @q for 100 ms; each look lets the main loop run */
static void femu_hang_none(FemuCtrlState *c, FemuQueue *q)
{
    for (int i = 0; i < 100; i++) {
        g_assert_false(femu_rwa_cq_ready(c, q));
        g_usleep(1000);
    }
}

/* submit, with no wait, @opc of page @page on namespace 1 */
static uint16_t femu_hang_submit(FemuCtrlState *c, FemuQueue *q, uint8_t opc,
                                 int page, uint64_t buf)
{
    NvmeRwCmd rw = { 0 };
    uint16_t cid = c->cid;

    rw.opcode = opc;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    if (opc != NVME_CMD_FLUSH) {
        rw.slba = cpu_to_le64(page * 8);
        rw.nlb = cpu_to_le16(7);
    }
    femu_submit(c, q, (NvmeCmd *)&rw);
    return cid;
}

/* Abort of @cid on queue 1: dword 0 of its CQE, bit 0 for not aborted */
static uint32_t femu_hang_abort(FemuCtrlState *c, uint16_t cid)
{
    NvmeCmd cmd = { .opcode = NVME_ADM_CMD_ABORT };
    uint32_t res = 0;

    cmd.cdw10 = cpu_to_le32(((uint32_t)cid << 16) | 1);
    g_assert_cmphex(FEMU_SC(femu_admin_result(c, &cmd, &res)), ==, 0);
    return res;
}

/* the select, apply and reclaim records of one held command */
static char *femu_hang_recs(const char *act, int match, uint16_t cid,
                            int opc, int page, const char *why)
{
    int slba = opc == NVME_CMD_FLUSH ? 0 : page * 8;
    int nlb = opc == NVME_CMD_FLUSH ? 0 : 8;
    g_autofree char *cmd = g_strdup_printf("c%u o%d f0 %d+%d", cid, opc,
                                           slba, nlb);
    GString *g = g_string_new(NULL);

    g_string_append_printf(g, "1<0 l1 m%d %s select selected %s; "
                           "2<1 l1 m%d %s apply done %s", match, act, cmd,
                           match, act, cmd);
    if (why) {
        g_string_append_printf(g, "; 3<1 l1 m%d %s reclaim reclaimed/%s %s",
                               match, act, why, cmd);
    }
    return g_string_free(g, false);
}

/*
 * A hung Read, Write and Flush on queue 1, and the control hn whose line
 * never selects. Page 0 holds 0xa0 from Write 1. Each command runs:
 * the hung Write leaves 0xb0 on page 0. Its CQE never comes, while
 * Writes and Reads on queue 1 and on queue 2 complete. An Abort of it is
 * not performed and leaves it hung. A Delete SQ of queue 1 gives it back
 * with no CQE: x-fault-hung reads 0 and a reclaim record names
 * sq-deleted. On hn the same command completes.
 *
 * Planted defects and the check that fails:
 *   the poller posts a hung command      femu_hang_none, the cid of femu_io
 *   the hang skips the FTL               page 0 of hw
 *   Delete SQ skips the reclaim          x-fault-hung after it
 *   an Abort reclaims or posts it        x-fault-hung after it
 */
void femu_test_fsched_hang_io(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-hang-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "hr", 5, FEMU_LIE_PL, "@read#1 hang\n" },
        { "hw", 6, FEMU_LIE_PL, "@write#2 hang\n" },
        { "hf", 7, FEMU_LIE_PL, "@flush#1 hang\n" },
        { "hn", 8, FEMU_LIE_PL, "@write#9 hang\n" },
    };
    static const uint8_t opc[] = {
        NVME_CMD_READ, NVME_CMD_WRITE, NVME_CMD_FLUSH, NVME_CMD_WRITE,
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool hang = i < 3;
        FemuQueue q2 = { 0 };
        NvmeRwCmd rw = { 0 };
        g_autofree char *want = NULL;
        uint16_t a;

        femu_lie_page(c, buf, 0, 0xa0, false);
        femu_zap_create_queue(c, &q2, 2);
        qtest_memset(qts, buf, 0xb0, 4096);
        a = femu_hang_submit(c, &c->io, opc[i], 0, buf);
        if (!hang) {
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, NULL, NULL)),
                            ==, 0);
        }
        femu_hang_wait(qts, d[i].id, "x-fault-hung", hang);
        femu_hang_none(c, &c->io);

        /* queue 1 works: femu_io wants its own CID, not the hung one */
        femu_lie_page_is(c, buf, 0, opc[i] == NVME_CMD_WRITE ? 0xb0 : 0xa0);
        /* queue 2 writes the blocks the hung command used */
        qtest_memset(qts, buf, 0xc0, 4096);
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.nlb = cpu_to_le16(7);
        femu_zap_queue(c, &q2, (NvmeCmd *)&rw);
        femu_zap_ring(c, &q2);
        g_assert_cmphex(femu_zap_complete(c, &q2, NULL), ==, 0);
        femu_lie_page_is(c, buf, 0, 0xc0);

        /* an Abort finds nothing in the SQ: not performed */
        g_assert_cmphex(femu_hang_abort(c, a) & 1, ==, 1);
        g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-hung"), ==,
                        hang);
        femu_hang_none(c, &c->io);

        g_assert_cmphex(FEMU_SC(femu_delete_sq(c, 1)), ==, 0);
        g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-hung"), ==, 0);
        femu_hang_none(c, &c->io);
        want = hang ? femu_hang_recs("hang", i == 1 ? 2 : 1, a, opc[i], 0,
                                     "sq-deleted") : g_strdup("");
        femu_lie_want(qts, d[i].id, want);
        femu_queue_free(c, &q2);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * The other reclaim paths of a hung Write 2 of page 1: Controller Reset
 * (rr), power cut (rp) and a normal shutdown with CC.EN 1 (rs). Before
 * the path x-fault-hung reads 1, after it 0, and the reclaim record
 * names the path. The shutdown completes: SHST 10b. Each device then
 * works after an enable, and page 1 holds the data of the hung Write.
 *
 * Planted defects and the check that fails:
 *   nvme_clear_ctrl() skips the reclaim   x-fault-hung after each path
 *   the wrong path reason                 the records
 */
void femu_test_fsched_hang_reclaim(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-hang-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "rr", 5, FEMU_LIE_PL, "@write#2 hang\n" },
        { "rp", 6, FEMU_LIE_PL, "@write#2 hang\n" },
        { "rs", 7, FEMU_LIE_PL, "@write#2 hang\n" },
    };
    static const char *const why[] = { "reset", "power-cut", "shutdown" };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        g_autofree char *want = NULL;
        g_autofree char *h = NULL;
        uint16_t a;

        femu_lie_page(c, buf, 0, 0xa0, false);
        qtest_memset(qts, buf, 0xb1, 4096);
        a = femu_hang_submit(c, &c->io, NVME_CMD_WRITE, 1, buf);
        femu_hang_wait(qts, d[i].id, "x-fault-hung", 1);
        /* the Flush makes page 1 durable before a cut */
        femu_power_flush(c, 1);
        switch (i) {
        case 0:
            femu_wbf_ctrl_reset(&d[i]);
            break;
        case 1:
            femu_lie_cut(&d[i]);
            break;
        default:
            qpci_io_writel(c->pdev, c->bar, 0x14,
                           FEMU_CC_ENABLE | FEMU_CC_SHN_NORMAL);
            g_assert_cmpint(FEMU_CSTS_SHST(qpci_io_readl(c->pdev, c->bar,
                                                         0x1c)), ==, 2);
            femu_wbf_ctrl_reset(&d[i]);
            break;
        }
        g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-hung"), ==, 0);
        h = femu_hang_recs("hang", 2, a, NVME_CMD_WRITE, 1, why[i]);
        /* only the cut of rp writes a record of its own */
        want = g_strconcat(h, i == 1 ? "; 4<0 l0 m0 power-loss apply done "
                           "c0 o0 f0 0+0 @qmp" : "", NULL);
        femu_lie_want(qts, d[i].id, want);
        femu_lie_page_is(c, buf, 1, 0xb1);
        for (int p = 3; p < 6; p++) {
            femu_lie_page(c, buf, p, 0xa0 + p, false);
            femu_lie_page_is(c, buf, p, 0xa0 + p);
        }
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * The reset contract of x-fault-hung: three Writes hang on rh, then a
 * Controller Reset. x-fault-hung reads 3 before and 0 after, and the
 * hang line selects again: the next Write hangs once more. The control
 * rc hangs the same Writes and skips the reclaim: it deletes no queue
 * and resets nothing, so x-fault-hung still reads 3 at the same point.
 * That shows the 0 on rh comes from the reset.
 */
void femu_test_fsched_hang_count(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-hang-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "rh", 5, FEMU_LIE_PL, "@write%1000000~1 hang\n" },
        { "rc", 6, FEMU_LIE_PL, "@write%1000000~1 hang\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool reset = i == 0;

        for (int p = 0; p < 3; p++) {
            femu_hang_submit(c, &c->io, NVME_CMD_WRITE, p, buf);
        }
        femu_hang_wait(qts, d[i].id, "x-fault-hung", 3);
        if (reset) {
            femu_wbf_ctrl_reset(&d[i]);
        }
        g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-hung"), ==,
                        reset ? 0 : 3);
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "reclaim"), ==,
                        reset ? 3 : 0);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, 4, buf);
        femu_hang_wait(qts, d[i].id, "x-fault-hung", reset ? 1 : 4);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * A hang with another action on the same command.
 *   hl: flush-lie and hang on Flush 2. Both apply: the Flush lies, then
 *       hangs. The power cut reclaims it and rolls page 0 back to 0xa0.
 *   hk: the control, hang only: the Flush writes page 0 back, so it
 *       keeps 0xb0 over the cut.
 *   hb: wb-fail and hang on Write 2 of page 1. The hung Write still
 *       marks its page: the next Flush gets Write Fault, and block 8
 *       reads Unrecovered Read Error.
 *   hd: the control, wb-fail only: the same Flush and Read results.
 *
 * Planted defects and the check that fails:
 *   a hang leaves the lie out        page 0 of hl
 *   a hang leaves the mark out       the Flush and the Read of hb
 */
void femu_test_fsched_hang_mix(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-hang-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "hl", 5, FEMU_LIE_PL, "@flush#2 flush-lie\n@flush#2 hang\n" },
        { "hk", 6, FEMU_LIE_PL, "@flush#2 hang\n" },
        { "hb", 7, FEMU_LIE_PL, FEMU_WBF_SEL " report=once\n"
                                "@write,lba=8-15#2 hang\n" },
        { "hd", 8, FEMU_LIE_PL, FEMU_WBF_SEL " report=once\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < 2; i++) {
        FemuCtrlState *c = &d[i].c;
        bool lie = i == 0;
        g_autofree char *want = NULL;
        uint16_t a;

        femu_lie_page(c, buf, 0, 0xa0, false);
        femu_power_flush(c, 1);
        femu_lie_page(c, buf, 0, 0xb0, false);
        a = femu_hang_submit(c, &c->io, NVME_CMD_FLUSH, 0, buf);
        femu_hang_wait(qts, d[i].id, "x-fault-hung", 1);
        femu_lie_cut(&d[i]);
        g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-hung"), ==, 0);
        femu_lie_page_is(c, buf, 0, lie ? 0xa0 : 0xb0);
        if (lie) {
            want = g_strdup_printf(
                "1<0 l1 m2 flush-lie select selected c%u o0 f0 0+0; "
                "2<0 l2 m2 hang select selected c%u o0 f0 0+0; "
                "3<1 l1 m2 flush-lie apply done c%u o0 f0 0+0 B1; "
                "4<2 l2 m2 hang apply done c%u o0 f0 0+0; "
                "5<2 l2 m2 hang reclaim reclaimed/power-cut c%u o0 f0 0+0; "
                "6<0 l0 m0 power-loss apply done c0 o0 f0 0+0 @qmp; "
                "7<6 l0 m0 power-loss evidence done c0 o0 f0 0+0 @qmp",
                a, a, a, a, a);
        } else {
            g_autofree char *h = femu_hang_recs("hang", 2, a, NVME_CMD_FLUSH,
                                                0, "power-cut");

            want = g_strconcat(h, "; 4<0 l0 m0 power-loss apply done c0 o0 "
                               "f0 0+0 @qmp", NULL);
        }
        femu_lie_want(qts, d[i].id, want);
    }
    for (int i = 2; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool hang = i == 2;
        uint16_t cid;

        femu_lie_page(c, buf, 1, 0xa1, false);
        femu_power_flush(c, 1);
        qtest_memset(qts, buf, 0xb1, 4096);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, 1, buf);
        if (hang) {
            femu_hang_wait(qts, d[i].id, "x-fault-hung", 1);
        } else {
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, NULL, NULL)),
                            ==, 0);
        }
        g_assert_cmphex(femu_wbf_drain(c, buf, FEMU_WBF_FLUSH, 0, &cid), ==,
                        FEMU_WBF_WF);
        g_assert_cmphex(femu_fs_io(c, NVME_CMD_READ, 8, 1, false, buf), ==,
                        FEMU_WBF_URE);
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "fail"), ==, 1);
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "report"), ==, 1);
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "apply"), ==, 1 + hang);
        g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-hung"), ==,
                        hang);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * A hung reporting Flush. Flush A on queue 1 drains the wb-fail mark of
 * page 1 and hangs on hh, so its failure stays pending: Flush C on
 * queue 2 reports it, with found pending. On the control hc the hang line
 * never selects: A reports Write Fault and C succeeds.
 *
 * Planted defects and the check that fails:
 *   a hung Flush takes the report        C on hh, and its found
 *   the hang skips the write-back        the fail record of hh
 */
void femu_test_fsched_hang_report(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-hang-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "hh", 5, FEMU_LIE_PL, FEMU_WBF_SEL " report=once\n"
                                "@flush#2 hang\n" },
        { "hc", 6, FEMU_LIE_PL, FEMU_WBF_SEL " report=once\n"
                                "@flush#9 hang\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool hang = i == 0;
        NvmeCmd flush = { .opcode = NVME_CMD_FLUSH,
                          .nsid = cpu_to_le32(1) };
        FemuQueue q2 = { 0 };
        g_autofree char *last = NULL;

        femu_wbf_seed(c, buf);
        femu_zap_create_queue(c, &q2, 2);
        femu_hang_submit(c, &c->io, NVME_CMD_FLUSH, 0, buf);
        if (hang) {
            femu_hang_wait(qts, d[i].id, "x-fault-hung", 1);
        } else {
            g_assert_cmphex(FEMU_WBF_SC(femu_complete(c, &c->io, NULL,
                                                      NULL)),
                            ==, FEMU_WBF_WF);
        }
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "fail"), ==, 1);
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "report"), ==, !hang);

        /* Flush C */
        femu_zap_queue(c, &q2, &flush);
        femu_zap_ring(c, &q2);
        g_assert_cmphex(FEMU_WBF_SC(femu_zap_complete(c, &q2, NULL)), ==,
                        hang ? FEMU_WBF_WF : 0);
        g_assert_cmpint(femu_wbf_nrec(qts, d[i].id, "report"), ==, 1);
        if (hang) {
            QDict *rsp;
            QDict *q = femu_events_q(qts, d[i].id, &rsp);
            QListEntry *e;
            const char *found = NULL;

            QLIST_FOREACH_ENTRY(qdict_get_qlist(q, "faults"), e) {
                QDict *r = qobject_to(QDict, qlist_entry_obj(e));

                if (!strcmp(qdict_get_str(r, "phase"), "report")) {
                    found = qdict_get_str(r, "found");
                    g_assert_cmpint(qdict_get_int(r, "sqid"), ==, 2);
                }
            }
            g_assert_cmpstr(found, ==, "pending");
            qobject_unref(rsp);
        }
        last = femu_wbf_last(qts, d[i].id, "apply", NULL);
        g_assert_cmpstr(last, ==, hang ? "done" : "marked S1");
        femu_hang_none(c, &c->io);
        femu_queue_free(c, &q2);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/* CSTS of @c */
static uint32_t femu_cfs_csts(FemuCtrlState *c)
{
    return qpci_io_readl(c->pdev, c->bar, 0x1c);
}

/* wait until CSTS.CFS of @c reads 1 */
static void femu_cfs_wait(FemuCtrlState *c)
{
    for (int ms = 0; ms < FEMU_POLL_LIMIT_MS &&
         !(femu_cfs_csts(c) & FEMU_CSTS_CFS); ms++) {
        g_usleep(1000);
    }
    g_assert_cmphex(femu_cfs_csts(c) & FEMU_CSTS_CFS, ==, FEMU_CSTS_CFS);
}

/*
 * cfs on Write 2 of page 0. Page 0 holds 0xa0, made durable by a Flush.
 *   cf: the Write parks before it runs, and CSTS.CFS comes up. A Read on
 *       queue 1 and a Get Features on the Admin queue get no CQE. A
 *       normal shutdown leaves SHST 00b and CFS 1. A Controller Reset
 *       clears CFS and gives the Write back: page 0 still reads 0xa0,
 *       and new I/O works.
 *   cb: x-fault-bh-hold keeps the BH back. A reset comes between the
 *       park and the BH, so the BH that runs after the release sets no
 *       CFS, and the controller works.
 *   cn: the control: the line never selects. The Write lands, the Read
 *       and the Get Features complete, and the shutdown ends with SHST
 *       10b.
 *
 * Planted defects and the check that fails:
 *   the FTL runs the parked command      page 0 of cf
 *   the dataplane runs after CFS         the Read of cf
 *   the Admin queue runs after CFS       the Get Features of cf
 *   a shutdown after CFS does its work   SHST of cf
 *   the reset keeps CFS or the park      CSTS and x-fault-parked of cf
 *   the BH does not check its park       CSTS of cb
 */
void femu_test_fsched_cfs(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cfs-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "cf", 5, FEMU_LIE_PL, "@write#2 cfs\n" },
        { "cb", 6, FEMU_LIE_PL, "@write#2 cfs\n" },
        { "cn", 7, FEMU_LIE_PL, "@write#9 cfs\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool cfs = i == 0;
        bool held = i == 1;
        NvmeCmd gf = { .opcode = NVME_ADM_CMD_GET_FEATURES,
                       .cdw10 = cpu_to_le32(0x06) };
        g_autofree char *want = NULL;
        uint16_t a;
        int ms;

        femu_lie_page(c, buf, 0, 0xa0, false);
        femu_power_flush(c, 1);
        if (held) {
            femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 1);
        }
        qtest_memset(qts, buf, 0xb0, 4096);
        a = femu_hang_submit(c, &c->io, NVME_CMD_WRITE, 0, buf);
        if (i == 2) {
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, NULL, NULL)),
                            ==, 0);
        } else {
            femu_hang_wait(qts, d[i].id, "x-fault-parked", 1);
        }
        for (ms = 0; ms < FEMU_POLL_LIMIT_MS && cfs &&
             !(femu_cfs_csts(c) & FEMU_CSTS_CFS); ms++) {
            g_usleep(1000);
        }
        g_assert_cmphex(femu_cfs_csts(c) & FEMU_CSTS_CFS, ==,
                        cfs ? FEMU_CSTS_CFS : 0);

        if (held) {
            femu_hang_none(c, &c->io);
            femu_wbf_ctrl_reset(&d[i]);
            g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-parked"),
                            ==, 0);
            femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 0);
            femu_lie_page_is(c, buf, 0, 0xa0);
            g_assert_cmphex(femu_cfs_csts(c) & (FEMU_CSTS_CFS | 1), ==, 1);
            want = g_strdup_printf("1<0 l1 m2 cfs select selected c%u o1 f0 "
                                   "0+8; 2<1 l1 m2 cfs reclaim "
                                   "reclaimed/reset c%u o1 f0 0+8", a, a);
            femu_lie_want(qts, d[i].id, want);
            continue;
        }

        /* later commands: a Read on queue 1, Get Features on Admin */
        femu_hang_submit(c, &c->io, NVME_CMD_READ, 0, buf);
        femu_submit(c, &c->admin, &gf);
        if (cfs) {
            femu_hang_none(c, &c->io);
            femu_hang_none(c, &c->admin);
        } else {
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, NULL, NULL)),
                            ==, 0);
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->admin, NULL,
                                                  NULL)), ==, 0);
        }
        /* a shutdown: none after CFS, so SHST stays 00b */
        qpci_io_writel(c->pdev, c->bar, 0x14,
                       FEMU_CC_ENABLE | FEMU_CC_SHN_NORMAL);
        g_assert_cmpint(FEMU_CSTS_SHST(femu_cfs_csts(c)), ==, cfs ? 0 : 2);
        g_assert_cmphex(femu_cfs_csts(c) & FEMU_CSTS_CFS, ==,
                        cfs ? FEMU_CSTS_CFS : 0);

        femu_wbf_ctrl_reset(&d[i]);
        g_assert_cmphex(femu_cfs_csts(c) & (FEMU_CSTS_CFS | 1), ==, 1);
        g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-parked"), ==, 0);
        femu_lie_page_is(c, buf, 0, cfs ? 0xa0 : 0xb0);
        femu_lie_page(c, buf, 1, 0xc1, false);
        femu_lie_page_is(c, buf, 1, 0xc1);
        want = cfs ? femu_hang_recs("cfs", 2, a, NVME_CMD_WRITE, 0, "reset")
                   : g_strdup("");
        femu_lie_want(qts, d[i].id, want);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * cfs with the other paths, each on Write 2 of page 0 unless named.
 *   pd: x-fault-bh-hold keeps the BH back, and a Delete SQ of queue 1
 *       reclaims the park. The BH after the release sets no CFS, the
 *       FTL runs again, and a Write on a new queue 2 completes.
 *   ps: the same with a normal shutdown in place of the Delete SQ. The
 *       shutdown does its work (SHST 10b), and the BH sets no CFS.
 *   pc: CFS, then a power cut. The cut clears CFS and reclaims the
 *       park; page 0 keeps 0xa0, and new I/O works.
 *   pa: aer=on wb-fail, then cfs on Read 1. The Flush queues an Error
 *       AER while no AER command waits. After CFS the AER command gets
 *       no CQE. The control pn has a cfs line that never selects: its
 *       AER command gets the event.
 *   pw: wb-fail and cfs on Write 2 of page 1. cfs wins: the wb-fail
 *       line has no effect, reason pre. After the reset a Flush finds
 *       no mark, and page 1 keeps 0xa1.
 *
 * Planted defects and the check that fails:
 *   the BH does not check its park       CSTS of pd and ps
 *   a reclaim leaves the FTL parked      the Write on queue 2 of pd
 *   a power cut keeps CFS or the park    CSTS and x-fault-parked of pc
 *   the Admin queue runs after CFS       the AER command of pa
 *   wb-fail applies beside a cfs         the record and Flush of pw
 */
void femu_test_fsched_cfs_paths(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cfs-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "pd", 5, FEMU_LIE_PL, "@write#2 cfs\n" },
        { "ps", 6, FEMU_LIE_PL, "@write#2 cfs\n" },
        { "pc", 7, FEMU_LIE_PL, "@write#2 cfs\n" },
        { "pa", 8, FEMU_LIE_PL, FEMU_WBF_SEL " report=once aer=on\n"
                                "@read#1 cfs\n" },
        { "pn", 9, FEMU_LIE_PL, FEMU_WBF_SEL " report=once aer=on\n"
                                "@read#9 cfs\n" },
        { "pw", 10, FEMU_LIE_PL, FEMU_WBF_SEL "\n@write,lba=8-15#2 cfs\n" },
    };
    static const char *const why[] = { "sq-deleted", "shutdown" };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    /* pd, ps: a reclaim between the park and the BH */
    for (int i = 0; i < 2; i++) {
        FemuCtrlState *c = &d[i].c;
        g_autofree char *want = NULL;
        uint16_t a;

        femu_lie_page(c, buf, 0, 0xa0, false);
        femu_power_flush(c, 1);
        femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 1);
        qtest_memset(qts, buf, 0xb0, 4096);
        a = femu_hang_submit(c, &c->io, NVME_CMD_WRITE, 0, buf);
        femu_hang_wait(qts, d[i].id, "x-fault-parked", 1);
        /* each poller acks the fence, so a stale BH would act */
        g_usleep(FEMU_FENCE_ACK_MS * 1000);
        if (i == 0) {
            g_assert_cmphex(FEMU_SC(femu_delete_sq(c, 1)), ==, 0);
        } else {
            qpci_io_writel(c->pdev, c->bar, 0x14,
                           FEMU_CC_ENABLE | FEMU_CC_SHN_NORMAL);
            g_assert_cmpint(FEMU_CSTS_SHST(femu_cfs_csts(c)), ==, 2);
        }
        g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-parked"), ==,
                        0);
        femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 0);
        g_assert_cmphex(femu_cfs_csts(c) & FEMU_CSTS_CFS, ==, 0);
        if (i == 0) {
            FemuQueue q2 = { 0 };
            NvmeRwCmd rw = { 0 };

            femu_zap_create_queue(c, &q2, 2);
            rw.opcode = NVME_CMD_WRITE;
            rw.nsid = cpu_to_le32(1);
            rw.dptr.prp1 = cpu_to_le64(buf);
            rw.slba = cpu_to_le64(8);
            rw.nlb = cpu_to_le16(7);
            femu_zap_queue(c, &q2, (NvmeCmd *)&rw);
            femu_zap_ring(c, &q2);
            g_assert_cmphex(femu_zap_complete(c, &q2, NULL), ==, 0);
            femu_queue_free(c, &q2);
        } else {
            femu_wbf_ctrl_reset(&d[i]);
            femu_lie_page_is(c, buf, 0, 0xa0);
        }
        g_assert_cmphex(femu_cfs_csts(c) & FEMU_CSTS_CFS, ==, 0);
        want = g_strdup_printf("1<0 l1 m2 cfs select selected c%u o1 f0 "
                               "0+8; 2<1 l1 m2 cfs reclaim reclaimed/%s "
                               "c%u o1 f0 0+8", a, why[i], a);
        femu_lie_want(qts, d[i].id, want);
    }

    /* pc: CFS, then a power cut */
    {
        FemuCtrlState *c = &d[2].c;
        g_autofree char *want = NULL;
        g_autofree char *h = NULL;
        uint16_t a;

        femu_lie_page(c, buf, 0, 0xa0, false);
        femu_power_flush(c, 1);
        qtest_memset(qts, buf, 0xb0, 4096);
        a = femu_hang_submit(c, &c->io, NVME_CMD_WRITE, 0, buf);
        femu_cfs_wait(c);
        femu_lie_cut(&d[2]);
        g_assert_cmphex(femu_cfs_csts(c) & (FEMU_CSTS_CFS | 1), ==, 1);
        g_assert_cmpint(femu_hang_prop(qts, "pc", "x-fault-parked"), ==, 0);
        femu_lie_page_is(c, buf, 0, 0xa0);
        femu_lie_page(c, buf, 1, 0xc1, false);
        femu_lie_page_is(c, buf, 1, 0xc1);
        h = femu_hang_recs("cfs", 2, a, NVME_CMD_WRITE, 0, "power-cut");
        want = g_strconcat(h, "; 4<0 l0 m0 power-loss apply done c0 o0 f0 "
                           "0+0 @qmp", NULL);
        femu_lie_want(qts, "pc", want);
    }

    /* pa, pn: an AER queued before CFS */
    for (int i = 3; i < 5; i++) {
        FemuCtrlState *c = &d[i].c;
        bool cfs = i == 3;
        uint16_t cid;
        uint32_t res = 0;

        femu_wbf_seed(c, buf);
        g_assert_cmphex(femu_wbf_drain(c, buf, FEMU_WBF_FLUSH, 0, &cid), ==,
                        FEMU_WBF_WF);
        g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-wbf-aer"), ==,
                        1);
        femu_hang_submit(c, &c->io, NVME_CMD_READ, 0, buf);
        if (cfs) {
            femu_cfs_wait(c);
        } else {
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, NULL, NULL)),
                            ==, 0);
        }
        femu_aer(c);
        if (cfs) {
            femu_hang_none(c, &c->admin);
        } else {
            g_assert_cmphex(femu_complete(c, &c->admin, NULL, &res), ==, 0);
            g_assert_cmphex(res, ==, 0x010400);
        }
    }

    /* pw: wb-fail and cfs on one Write */
    {
        FemuCtrlState *c = &d[5].c;
        g_autofree char *want = NULL;
        uint16_t cid;
        uint16_t a;

        femu_lie_page(c, buf, 1, 0xa1, false);
        femu_power_flush(c, 1);
        qtest_memset(qts, buf, 0xb1, 4096);
        a = femu_hang_submit(c, &c->io, NVME_CMD_WRITE, 1, buf);
        femu_cfs_wait(c);
        femu_wbf_ctrl_reset(&d[5]);
        g_assert_cmphex(femu_wbf_drain(c, buf, FEMU_WBF_FLUSH, 0, &cid), ==,
                        0);
        femu_lie_page_is(c, buf, 1, 0xa1);
        want = g_strdup_printf(
            "1<0 l1 m2 wb-fail select no-effect/pre c%u o1 f0 8+8; "
            "2<0 l2 m2 cfs select selected c%u o1 f0 8+8; "
            "3<2 l2 m2 cfs apply done c%u o1 f0 8+8; "
            "4<2 l2 m2 cfs reclaim reclaimed/reset c%u o1 f0 8+8",
            a, a, a, a);
        femu_lie_want(qts, "pw", want);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * femu-events-start and femu-events-stop. events_start=qmp makes the
 * schedule wait for femu-events-start; femu-events-stop freezes the match
 * counts and the times until the next start.
 */

/* run femu-events-@what on device @id; the error text, or NULL */
static char *femu_ev_cmd(QTestState *qts, const char *id, const char *what)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    g_autofree char *cmd = g_strdup_printf("femu-events-%s", what);
    QDict *rsp = qtest_qmp(qts, "{'execute':%s,'arguments':{'path':%s}}",
                           cmd, path);
    char *err = NULL;

    if (qdict_haskey(rsp, "error")) {
        err = g_strdup(qdict_get_str(qdict_get_qdict(rsp, "error"), "desc"));
    } else {
        g_assert_true(qdict_haskey(rsp, "return"));
    }
    qobject_unref(rsp);
    return err;
}

/* femu-events-@what on @id succeeds */
static void femu_ev_ok(QTestState *qts, const char *id, const char *what)
{
    g_autofree char *err = femu_ev_cmd(qts, id, what);

    g_assert_null(err);
}

/* femu-events-@what on @id fails, and the reason holds @msg */
static void femu_ev_fails(QTestState *qts, const char *id, const char *what,
                          const char *msg)
{
    g_autofree char *err = femu_ev_cmd(qts, id, what);

    g_assert_nonnull(err);
    g_test_message("femu-events-%s on %s: %s", what, id, err);
    g_assert_nonnull(strstr(err, msg));
}

/* the state of the schedule of @id is @want */
static void femu_ev_state(QTestState *qts, const char *id, const char *want)
{
    QDict *rsp;

    g_assert_cmpstr(qdict_get_str(femu_events_q(qts, id, &rsp), "state"),
                    ==, want);
    qobject_unref(rsp);
}

/* the step count of @id */
static int64_t femu_ev_step(QTestState *qts, const char *id)
{
    QDict *rsp;
    int64_t step = qdict_get_int(femu_events_q(qts, id, &rsp), "step");

    qobject_unref(rsp);
    return step;
}

/* @nr Writes of page 0 on @c; their status is not checked */
static void femu_ev_writes(FemuCtrlState *c, uint64_t buf, int nr)
{
    for (int i = 0; i < nr; i++) {
        femu_fs_io(c, NVME_CMD_WRITE, 0, 8, false, buf);
    }
}

/* matched and selected of the command line of @id, which is entry 0 */
static void femu_ev_sel(QTestState *qts, const char *id, uint64_t matched,
                        uint64_t selected)
{
    g_assert_cmpuint(femu_fault_sel_field(qts, id, 0, 1), ==, matched);
    g_assert_cmpuint(femu_fault_sel_field(qts, id, 0, 2), ==, selected);
}

/*
 * Three devices with "1000 ana=1:3" and "@write#5 write-fail". sq and sr
 * have events_start=qmp, se the default enable. All three are enabled.
 *   sq, sr: waiting, so 3 Writes count for no line, and a stop is
 *       refused. Both start; a second start is refused. 2 Writes count.
 *   sq stops: 3 Writes count for no line, the step count goes on, and
 *       a second stop is refused. After 1500 ms its time line still
 *       waits. It resumes: the 5th match after the start is its 8th
 *       Write since, and the time line runs 1000 ms after the start,
 *       not counting the stop.
 *   sr, the control of the stop: its #5 selects at the 5th Write after
 *       the start, and its time line has run after the 1500 ms.
 *   se, the control of the wait: it counts the first 3 Writes too.
 *
 * Planted defects and the check that fails:
 *   qmp starts at the enable too         matched of sq before the start
 *   the stop leaves the counts on        matched of sq while stopped
 *   the stop leaves the timer on         result of sq after 1500 ms
 *   the resume keeps the old epoch       ran-ms of sq
 */
void femu_test_fsched_start(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-start-XXXXXX", NULL);
    static const char *lines = "1000 ana=1:3\n@write#5 write-fail\n";
    FemuLieDev d[] = {
        { "sq", 5, "femu_mode=1,ana=on,events_start=qmp", lines },
        { "sr", 6, "femu_mode=1,ana=on,events_start=qmp", lines },
        { "se", 7, "femu_mode=1,ana=on", lines },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    QDict *rsp;
    int64_t step;
    int ms;

    femu_ev_state(qts, "sq", "waiting");
    femu_ev_state(qts, "sr", "waiting");
    femu_ev_state(qts, "se", "running");
    femu_ev_fails(qts, "sq", "stop", "has not started");
    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        femu_ev_writes(&d[i].c, buf, 3);
    }
    femu_ev_sel(qts, "sq", 0, 0);
    femu_ev_sel(qts, "sr", 0, 0);
    femu_ev_sel(qts, "se", 3, 0);

    femu_ev_ok(qts, "sq", "start");
    femu_ev_ok(qts, "sr", "start");
    femu_ev_fails(qts, "sq", "start", "runs already");
    femu_ev_state(qts, "sq", "running");
    femu_ev_writes(&d[0].c, buf, 2);
    femu_ev_writes(&d[1].c, buf, 2);
    femu_ev_sel(qts, "sq", 2, 0);
    femu_ev_sel(qts, "sr", 2, 0);

    femu_ev_ok(qts, "sq", "stop");
    femu_ev_state(qts, "sq", "stopped");
    femu_ev_fails(qts, "sq", "stop", "stopped already");
    step = femu_ev_step(qts, "sq");
    femu_ev_writes(&d[0].c, buf, 3);
    femu_ev_writes(&d[1].c, buf, 3);
    femu_ev_sel(qts, "sq", 2, 0);
    femu_ev_sel(qts, "sr", 5, 1);
    g_assert_cmpint(femu_ev_step(qts, "sq"), ==, step + 3);

    g_usleep(1500 * 1000);
    g_assert_cmpstr(femu_events_field(qts, "sq", 0, "result", &rsp), ==,
                    "pending");
    qobject_unref(rsp);
    g_assert_cmpstr(femu_events_field(qts, "sr", 0, "result", &rsp), ==,
                    "done");
    qobject_unref(rsp);
    g_assert_cmpstr(femu_events_field(qts, "se", 0, "result", &rsp), ==,
                    "done");
    qobject_unref(rsp);
    femu_ev_state(qts, "sq", "stopped");

    femu_ev_ok(qts, "sq", "start");
    femu_ev_state(qts, "sq", "running");
    femu_ev_writes(&d[0].c, buf, 2);
    femu_ev_sel(qts, "sq", 4, 0);
    femu_ev_writes(&d[0].c, buf, 1);
    femu_ev_sel(qts, "sq", 5, 1);
    for (ms = 0; ms < FEMU_POLL_LIMIT_MS; ms += 10) {
        const char *r = femu_events_field(qts, "sq", 0, "result", &rsp);
        bool done = !strcmp(r, "done");

        qobject_unref(rsp);
        if (done) {
            break;
        }
        g_usleep(10 * 1000);
    }
    g_assert_cmpint(ms, <, FEMU_POLL_LIMIT_MS);
    /* the old epoch would put it past the 1500 ms of the stop */
    g_assert_cmpint(femu_events_ran(qts, "sq", 0), >=, 1000);
    g_assert_cmpint(femu_events_ran(qts, "sq", 0), <, 1400);
    /* every #N line selected and the time line ran */
    femu_ev_state(qts, "sq", "done");
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * A start before the first enable. sb (qmp) and sc (enable) start while
 * the controllers are off, so both run from then; after the enable 2
 * Writes select @write#2 on both. The control sd (qmp) is never
 * started: it stays waiting after the enable and counts nothing. Realize
 * refuses an unknown events_start and qmp with no events_file; the
 * twins with enable and with a file realize.
 *
 * Planted defects and the check that fails:
 *   a start before the enable is refused     the start of sb
 *   the enable starts a qmp schedule         state and matched of sd
 *   the enable restarts a started schedule   matched of sc
 */
void femu_test_fsched_start_early(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-start-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "ev.txt", NULL);
    static const struct {
        const char *id;
        int addr;
        const char *start;
    } k[] = {
        { "sb", 5, ",events_start=qmp" },
        { "sc", 6, "" },
        { "sd", 7, ",events_start=qmp" },
    };
    static const struct {
        const char *props;
        bool file;
        const char *msg;
    } bad[] = {
        { "'events_start':'later'", true, "takes enable or qmp" },
        { "'events_start':'enable'", true, NULL },
        { "'events_start':'qmp'", false, "qmp needs events_file" },
        { "'events_start':'enable'", false, NULL },
    };
    FemuCtrlState c[ARRAY_SIZE(k)];
    QPCIDevice *pdev[ARRAY_SIZE(k)];
    GString *cmd = g_string_new("-machine pc -nodefaults");
    QOSState *qs;
    QTestState *qts;
    uint64_t buf;

    g_assert_true(g_file_set_contents(path, "@write#2 write-fail\n", -1,
                                      NULL));
    for (int i = 0; i < ARRAY_SIZE(k); i++) {
        g_string_append_printf(cmd, " -device femu,id=%s,addr=%d,devsz_mb=16,"
                               "femu_mode=1,events_file=%s%s", k[i].id,
                               k[i].addr, path, k[i].start);
    }
    qs = qtest_pc_boot("%s", cmd->str);
    g_string_free(cmd, true);
    qts = qs->qts;
    buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(k); i++) {
        femu_ev_state(qts, k[i].id, "waiting");
    }
    femu_ev_ok(qts, "sb", "start");
    femu_ev_ok(qts, "sc", "start");
    femu_ev_state(qts, "sb", "running");
    femu_ev_state(qts, "sc", "running");
    for (int i = 0; i < ARRAY_SIZE(k); i++) {
        pdev[i] = qpci_device_find(qs->pcibus, QPCI_DEVFN(k[i].addr, 0));
        g_assert_nonnull(pdev[i]);
        memset(&c[i], 0, sizeof(c[i]));
        femu_enable(&c[i], pdev[i], &qs->alloc);
        femu_create_io_queues(&c[i]);
        femu_ev_writes(&c[i], buf, 2);
    }
    femu_ev_state(qts, "sb", "done");
    femu_ev_state(qts, "sc", "done");
    femu_ev_state(qts, "sd", "waiting");
    femu_ev_sel(qts, "sb", 2, 1);
    femu_ev_sel(qts, "sc", 2, 1);
    femu_ev_sel(qts, "sd", 0, 0);

    for (int i = 0; i < ARRAY_SIZE(bad); i++) {
        g_autofree char *args = g_strdup_printf(
            "{'driver':'femu','id':'sx%d','addr':'%d','devsz_mb':16,"
            "'femu_mode':1,%s%s%s%s}", i, 10 + i, bad[i].props,
            bad[i].file ? ",'events_file':'" : "", bad[i].file ? path : "",
            bad[i].file ? "'" : "");
        QDict *rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':%p}",
                               qobject_from_json(args, &error_abort));

        if (bad[i].msg) {
            g_assert_true(qdict_haskey(rsp, "error"));
            g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp,
                                                                  "error"),
                                                  "desc"), bad[i].msg));
        } else {
            g_assert_true(qdict_haskey(rsp, "return"));
        }
        qobject_unref(rsp);
    }
    for (int i = 0; i < ARRAY_SIZE(k); i++) {
        femu_queue_free(&c[i], &c[i].io);
        femu_disable(&c[i]);
        g_free(pdev[i]);
    }
    qtest_pc_shutdown(qs);
    unlink(path);
    rmdir(dir);
}

/*
 * power-loss at a command. The cut Write goes to page 125 (blocks 1000
 * to 1007); the lines name it with lba=, so the Writes before it do not
 * count. Pages 0 to 7 hold 0xa0 + page on the media, then 0xb0 + page in
 * the buffer, in that order.
 */
#define FEMU_CUT_PAGE   125
#define FEMU_CUT_LINE   "@write,lba=1000-1007#1 power-loss"
/* the I/O CQEs of femu_cut_fill() over @nr pages: 2 Writes a page, a Flush */
#define FEMU_CUT_FILL_CQES(nr)  (2 * (nr) + 1)

/* the last cut summary and its evidence of device @id */
typedef struct FemuCutSum {
    int64_t id;                 /* -1: no cut summary */
    int cuts;                   /* the cut summaries */
    char origin[16];            /* of the last one */
    int64_t line;
    int64_t rolled;
    int64_t lie;
    int64_t kept;
    int64_t ranges;
    int64_t chunks;
    int64_t boundary;
    bool trunc;
    int64_t stored;             /* ranges in the chunk records */
    /* "R 0+8 16+16|K 8+8": chunk by chunk; "n2:0+8" for namespace 2 */
    char *ev;
} FemuCutSum;

static void femu_cut_sum(QTestState *qts, const char *id, FemuCutSum *s)
{
    QDict *rsp;
    QDict *q = femu_events_q(qts, id, &rsp);
    GString *g = g_string_new(NULL);
    QListEntry *e;
    int64_t next = 0;

    memset(s, 0, sizeof(*s));
    s->id = -1;
    QLIST_FOREACH_ENTRY(qdict_get_qlist(q, "faults"), e) {
        QDict *r = qobject_to(QDict, qlist_entry_obj(e));
        const char *ph = qdict_get_str(r, "phase");
        QListEntry *x;
        QList *rl;

        if (strcmp(qdict_get_str(r, "action"), "power-loss")) {
            continue;
        }
        if (!strcmp(ph, "apply")) {
            /* a later cut starts the evidence again */
            s->cuts++;
            s->stored = 0;
            next = 0;
            g_string_truncate(g, 0);
            s->id = qdict_get_int(r, "id");
            g_strlcpy(s->origin, qdict_get_str(r, "origin"),
                      sizeof(s->origin));
            s->line = qdict_get_int(r, "line");
            /* only a command line cuts at a point of its command */
            if (!strcmp(s->origin, "sched-cmd")) {
                g_assert_cmpstr(qdict_get_str(r, "at"), ==, "pre");
            } else {
                g_assert_false(qdict_haskey(r, "at"));
            }
            g_assert_cmpstr(qdict_get_str(r, "outcome"), ==, "done");
            s->rolled = qdict_get_int(r, "rolled-back-pages");
            s->lie = qdict_get_int(r, "rolled-back-lie-pages");
            s->kept = qdict_get_int(r, "kept-pages");
            s->ranges = qdict_get_int(r, "ranges");
            s->chunks = qdict_get_int(r, "chunks");
            s->boundary = qdict_get_int(r, "cqe-publish-boundary");
            s->trunc = qdict_get_bool(r, "truncated");
            continue;
        }
        if (strcmp(ph, "evidence")) {
            continue;
        }
        g_assert_cmpint(qdict_get_int(r, "cause"), ==, s->id);
        g_assert_cmpint(qdict_get_int(r, "chunk"), ==, next);
        g_assert_cmpint(qdict_get_int(r, "chunks"), ==, s->chunks);
        next++;
        g_string_append_printf(g, "%s%c", g->len ? "|" : "",
                               strcmp(qdict_get_str(r, "kind"), "kept") ?
                               'R' : 'K');
        /* an evidence record with no ranges fails here, not in the walk */
        rl = qdict_get_qlist(r, "r");
        g_assert_nonnull(rl);
        QLIST_FOREACH_ENTRY(rl, x) {
            QDict *rg = qobject_to(QDict, qlist_entry_obj(x));
            int64_t nsid = qdict_get_int(rg, "nsid");

            g_assert_cmpint(nsid, >=, 1);
            if (nsid != 1) {
                g_string_append_printf(g, " n%" PRId64 ":", nsid);
            } else {
                g_string_append_c(g, ' ');
            }
            g_string_append_printf(g, "%" PRId64 "+%" PRId64,
                                   qdict_get_int(rg, "slba"),
                                   qdict_get_int(rg, "nlb"));
            s->stored++;
        }
    }
    g_assert_cmpint(next, ==, s->chunks);
    s->ev = g_string_free(g, false);
    qobject_unref(rsp);
}

/* the cut of @d came: CSTS is 0; enable it again with an I/O queue */
static void femu_cut_back(FemuLieDev *d)
{
    int ms;

    for (ms = 0; ms < FEMU_POLL_LIMIT_MS && (femu_cfs_csts(&d->c) & 1);
         ms++) {
        g_usleep(1000);
    }
    g_assert_cmphex(femu_cfs_csts(&d->c) & 1, ==, 0);
    femu_wbf_ctrl_reset(d);
}

/*
 * pages 0 to @nr - 1: 0xa0 + page durable, then 0xb0 + page buffered.
 * It writes no block of page 125, which the cut lines match.
 */
static void femu_cut_fill(FemuCtrlState *c, uint64_t buf, int nr)
{
    for (int p = 0; p < nr; p++) {
        femu_lie_page(c, buf, p, 0xa0 + (p & 0xf), false);
    }
    femu_power_flush(c, 1);
    for (int p = 0; p < nr; p++) {
        femu_lie_page(c, buf, p, 0xb0 + (p & 0xf), false);
    }
}

/*
 * keep= at a cut, on the 8 buffered pages. Each cut device submits the
 * Write of page 125 (0xbf); it parks, the power goes, and it gets no
 * CQE. Page 125 then reads 0, as no Write reached it: the cut came
 * before the Write ran.
 *   k0: keep=0 rolls every page back: one range 0+64.
 *   k1: keep=1000000 writes every page back.
 *   k4, k5: keep=500000 seed=4, two devices: pages 1, 4, 5 and 6 kept
 *       (0x72), the same pages on both.
 *   k3: seed=3 keeps 0, 1, 3 and 6 (0x4b): the seed decides.
 *   kn: the control, a line that never selects: the Write runs and
 *       completes, and the pages keep 0xb0 + page with no cut.
 * The cqe-publish-boundary is the count of I/O CQEs the fill took, 17:
 * the CQE of the cut Write is not in it.
 *
 * Planted defects and the check that fails:
 *   the parked Write runs before the cut     page 125 of k0
 *   keep= compares with <= or > at an end    the pages of k0 or k1
 *   the draws run in reverse buffer order    the pages of k4 (0x4e)
 *   the draw state is not the line's seed    k4 against k3
 *   ranges of one kind do not merge          the evidence of k4
 *   the boundary counts the cut Write         the boundary of k0
 */
void femu_test_fsched_cut_keep(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "k0", 5, FEMU_LIE_PL, FEMU_CUT_LINE " keep=0\n" },
        { "k1", 6, FEMU_LIE_PL, FEMU_CUT_LINE " keep=1000000\n" },
        { "k4", 7, FEMU_LIE_PL, FEMU_CUT_LINE " keep=500000 seed=4\n" },
        { "k5", 8, FEMU_LIE_PL, FEMU_CUT_LINE " keep=500000 seed=4\n" },
        { "k3", 9, FEMU_LIE_PL, FEMU_CUT_LINE " keep=500000 seed=3\n" },
        { "kn", 10, FEMU_LIE_PL,
          "@write,lba=2000-2007#1 power-loss keep=500000 seed=4\n" },
    };
    static const struct {
        uint32_t mask;          /* bit p: page p kept */
        const char *ev;
    } want[] = {
        { 0x00, "R 0+64" },
        { 0xff, "K 0+64" },
        { 0x72, "R 0+8 16+16 56+8|K 8+8 32+24" },
        { 0x72, "R 0+8 16+16 56+8|K 8+8 32+24" },
        { 0x4b, "R 16+8 32+16 56+8|K 0+16 24+8 48+8" },
    };
    QOSState *qs = femu_lie_boot_mode(dir, d, ARRAY_SIZE(d), data != NULL);
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool cut = i < ARRAY_SIZE(want);
        FemuCutSum s;

        femu_cut_fill(c, buf, 8);
        qtest_memset(qts, buf, 0xbf, 4096);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        if (cut) {
            femu_cut_back(&d[i]);
        } else {
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, NULL, NULL)),
                            ==, 0);
        }
        femu_lie_page_is(c, buf, FEMU_CUT_PAGE, cut ? 0 : 0xbf);
        for (int p = 0; p < 8; p++) {
            bool kept = !cut || (want[i].mask >> p & 1);

            femu_lie_page_is(c, buf, p, (kept ? 0xb0 : 0xa0) + p);
        }
        femu_cut_sum(qts, d[i].id, &s);
        if (!cut) {
            g_assert_cmpint(s.id, ==, -1);
            g_free(s.ev);
            continue;
        }
        g_test_message("%s: %s", d[i].id, s.ev);
        g_assert_cmpint(s.kept, ==, __builtin_popcount(want[i].mask));
        g_assert_cmpint(s.rolled, ==, 8 - s.kept);
        g_assert_cmpint(s.lie, ==, 0);
        g_assert_cmpint(s.boundary, ==, FEMU_CUT_FILL_CQES(8));
        g_assert_false(s.trunc);
        g_assert_cmpint(s.ranges, ==, s.stored);
        g_assert_cmpstr(s.ev, ==, want[i].ev);
        g_free(s.ev);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/* A torn page keeps the same sectors in both payload and metadata. */
static void cut_metadata(void)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-md-XXXXXX", NULL);
    FemuLieDev d = {
        "gm", 5, FEMU_LIE_PL ",meta=16,mc=3,pi=on",
        FEMU_CUT_LINE " keep=500000 grain=lba seed=4\n"
    };
    QOSState *qs = femu_lie_boot(dir, &d, 1);
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    uint64_t meta = guest_alloc(&qs->alloc, 4096);
    NvmeRwCmd trigger = {
        .opcode = NVME_CMD_WRITE,
        .nsid = cpu_to_le32(1),
        .slba = cpu_to_le64(1000),
        .dptr.prp1 = cpu_to_le64(buf),
        .mptr = cpu_to_le64(meta),
        .control = cpu_to_le16(8 << 10),
        .reftag = cpu_to_le32(1000),
    };

    g_assert_cmphex(femu_format_dw10(&d.c, FEMU_MD_NLBAF | (1 << 5)), ==,
                    NVME_SUCCESS);
    for (int pass = 0; pass < 2; pass++) {
        qtest_memset(qts, buf, 0x30 + pass, 4096);
        qtest_memset(qts, meta, 0x60 + pass, 128);
        g_assert_cmphex(femu_pi_io(&d.c, NVME_CMD_WRITE, 1, 0, 8, buf, meta,
                                   8, 0, 0x80 + pass, 0xffff), ==,
                        NVME_SUCCESS);
        if (!pass) {
            femu_power_flush(&d.c, 1);
        }
    }
    femu_submit(&d.c, &d.c.io, (NvmeCmd *)&trigger);
    femu_cut_back(&d);
    for (int i = 0; i < 8; i++) {
        int keep = (0x72 >> i) & 1;

        g_assert_cmphex(femu_pi_io(&d.c, NVME_CMD_READ, 1, i, 1, buf, meta,
                                   7, i, 0x80 + keep, 0xffff), ==,
                        NVME_SUCCESS);
        femu_g1_all(qts, buf, 512, 0x30 + keep);
        femu_g1_all(qts, meta, 8, 0x60 + keep);
    }
    guest_free(&qs->alloc, meta);
    guest_free(&qs->alloc, buf);
    femu_lie_end(qs, dir, &d, 1);
}

/*
 * grain= on one buffered page, seed 4, keep=500000. With grain=lba the
 * draws go block by block: blocks 1, 4, 5 and 6 keep 0xb0, the others
 * read 0xa0, and the page counts as kept and as rolled back. With
 * grain=page the page takes the first draw alone, which rolls it back.
 *
 * Planted defects and the check that fails:
 *   grain=lba draws once a page               the blocks of gl
 *   grain=page draws once a block             the blocks of gp
 *   a torn page restores no block             block 0 of gl
 */
void femu_test_fsched_cut_grain(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "gl", 5, FEMU_LIE_PL, FEMU_CUT_LINE " keep=500000 grain=lba "
                                "seed=4\n" },
        { "gp", 6, FEMU_LIE_PL, FEMU_CUT_LINE " keep=500000 grain=page "
                                "seed=4\n" },
    };
    static const char *const ev[] = {
        "R 0+1 2+2 7+1|K 1+1 4+3", "R 0+8",
    };
    QOSState *qs = femu_lie_boot_mode(dir, d, ARRAY_SIZE(d), data != NULL);
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool lba = i == 0;
        FemuCutSum s;

        femu_cut_fill(c, buf, 1);
        qtest_memset(qts, buf, 0xbf, 4096);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        femu_cut_back(&d[i]);
        for (int b = 0; b < 8; b++) {
            bool kept = lba && (0x72 >> b & 1);

            femu_power_read(c, buf, 1, b, kept ? 0xb0 : 0xa0);
        }
        femu_cut_sum(qts, d[i].id, &s);
        g_test_message("%s: %s", d[i].id, s.ev);
        g_assert_cmpstr(s.ev, ==, ev[i]);
        g_assert_cmpint(s.kept, ==, lba);
        g_assert_cmpint(s.rolled, ==, 1);
        g_free(s.ev);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
    cut_metadata();
}

/*
 * Evidence past its chunks. 40 buffered pages of a 64-page buffer, with
 * grain=lba and keep=500000, give 77 ranges of each kind: the cut
 * stores the 8 chunks of rolled-back ranges that come first, sets
 * truncated and counts all 154. The
 * control tc, keep=0 grain=page, merges the 40 pages into one range.
 *
 * Planted defects and the check that fails:
 *   no truncated flag past the chunks         truncated of tt
 *   ranges counts only the stored ones        ranges of tt
 *   a ninth chunk record                      chunks of tt
 */
void femu_test_fsched_cut_truncate(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "tt", 5, "femu_mode=1,buffer_size=64,vwc=1,power_loss=on",
          FEMU_CUT_LINE " keep=500000 grain=lba seed=4\n" },
        { "tc", 6, "femu_mode=1,buffer_size=64,vwc=1,power_loss=on",
          FEMU_CUT_LINE "\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        FemuCutSum s;

        femu_cut_fill(c, buf, 40);
        qtest_memset(qts, buf, 0xbf, 4096);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        femu_cut_back(&d[i]);
        femu_cut_sum(qts, d[i].id, &s);
        g_test_message("%s: %" PRId64 " ranges, %" PRId64 " stored",
                       d[i].id, s.ranges, s.stored);
        if (i) {
            g_assert_cmpstr(s.ev, ==, "R 0+320");
            g_assert_false(s.trunc);
            g_assert_cmpint(s.ranges, ==, 1);
            for (int p = 0; p < 40; p++) {
                femu_lie_page_is(c, buf, p, 0xa0 + (p & 0xf));
            }
        } else {
            /* seed 4 over 320 blocks: 77 runs of each kind */
            g_assert_true(s.trunc);
            g_assert_cmpint(s.chunks, ==, 8);
            g_assert_cmpint(s.stored, ==, 64);
            g_assert_cmpint(s.ranges, ==, 154);
            g_assert_cmpint(s.kept, ==, 40);
            g_assert_cmpint(s.rolled, ==, 40);
            g_assert_true(g_str_has_prefix(s.ev, "R 0+1 2+2 7+3 12+2 "));
        }
        g_assert_cmpint(s.boundary, ==, FEMU_CUT_FILL_CQES(40));
        g_free(s.ev);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * One Write that a power-loss line and a hang line both select. On pp
 * the power-loss line is first: the cut comes, the hang line is
 * superseded and writes no apply record, and x-fault-hung stays 0. On
 * the control ph the hang line is first: the Write runs and is held, an
 * apply record tells of it, and no cut comes (CSTS.RDY stays 1).
 *
 * Planted defects and the check that fails:
 *   the terminal group ignores file order     the records of pp
 *   the hang applies beside the cut           x-fault-hung of pp
 */
void femu_test_fsched_cut_hang(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "pp", 5, FEMU_LIE_PL,
          FEMU_CUT_LINE "\n@write,lba=1000-1007#1 hang\n" },
        { "ph", 6, FEMU_LIE_PL,
          "@write,lba=1000-1007#1 hang\n" FEMU_CUT_LINE "\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        g_autofree char *want = NULL;
        g_autofree char *got = NULL;
        FemuCutSum s;
        uint16_t a;

        femu_cut_fill(c, buf, 1);
        qtest_memset(qts, buf, 0xbf, 4096);
        a = femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        if (i == 0) {
            femu_cut_back(&d[i]);
            femu_lie_page_is(c, buf, 0, 0xa0);
            want = g_strdup_printf(
                "1<0 l1 m1 power-loss select selected c%u o1 f0 1000+8; "
                "2<0 l2 m1 hang select superseded c%u o1 f0 1000+8; "
                "3<1 l1 m1 power-loss apply done c%u o1 f0 1000+8; "
                "4<3 l1 m1 power-loss evidence done c%u o1 f0 1000+8",
                a, a, a, a);
        } else {
            femu_hang_wait(qts, d[i].id, "x-fault-hung", 1);
            femu_hang_none(c, &c->io);
            g_assert_cmphex(femu_cfs_csts(c) & 1, ==, 1);
            femu_lie_page_is(c, buf, 0, 0xb0);
            want = g_strdup_printf(
                "1<0 l1 m1 hang select selected c%u o1 f0 1000+8; "
                "2<0 l2 m1 power-loss select superseded c%u o1 f0 1000+8; "
                "3<1 l1 m1 hang apply done c%u o1 f0 1000+8", a, a, a);
        }
        got = femu_lie_recs(qts, d[i].id);
        g_test_message("%s records: %s", d[i].id, got);
        g_assert_cmpstr(got, ==, want);
        femu_cut_sum(qts, d[i].id, &s);
        g_assert_cmpint(s.id, ==, i ? -1 : 3);
        g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-hung"), ==,
                        i ? 1 : 0);
        g_free(s.ev);
        if (i) {
            femu_wbf_ctrl_reset(&d[i]);
        }
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * power_loss=off refuses each power-loss command line, also one with
 * keep=, while the same lines realize with power_loss=on. Lines that
 * need no power_loss (hang) realize either way.
 *
 * Planted defects and the check that fails:
 *   the power_loss check is dropped           the device_add with off
 */
void femu_test_fsched_cut_refused(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "ev.txt", NULL);
    static const struct {
        const char *line;
        bool pl;
        const char *msg;
    } k[] = {
        { "@write#1 power-loss\n", false, "power-loss needs power_loss=on" },
        { "@write#1 power-loss\n", true, NULL },
        { "@any#2 power-loss keep=300000 grain=lba seed=9\n", false,
          "power-loss needs power_loss=on" },
        { "@any#2 power-loss keep=300000 grain=lba seed=9\n", true, NULL },
        { "@write#1 hang\n", false, NULL },
    };
    QTestState *qts = qtest_init("-machine pc -nodefaults");

    for (int i = 0; i < ARRAY_SIZE(k); i++) {
        g_autofree char *args = g_strdup_printf(
            "{'driver':'femu','id':'pl%d','addr':'%d','devsz_mb':16,"
            "'femu_mode':1,'buffer_size':16,'vwc':1,'power_loss':%s,"
            "'events_file':'%s'}",
            i, 5 + i, k[i].pl ? "true" : "false", path);
        QDict *rsp;

        g_assert_true(g_file_set_contents(path, k[i].line, -1, NULL));
        rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':%p}",
                        qobject_from_json(args, &error_abort));
        if (k[i].msg) {
            const char *desc;

            g_assert_true(qdict_haskey(rsp, "error"));
            desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
            g_test_message("%s", desc);
            g_assert_nonnull(strstr(desc, k[i].msg));
        } else {
            g_assert_true(qdict_haskey(rsp, "return"));
        }
        qobject_unref(rsp);
    }
    qtest_quit(qts);
    qos_invalidate_command_line();
    unlink(path);
    rmdir(dir);
}

/*
 * A cut beside a lie and a wb-fail mark (17.5). Pages 0 to 3 are
 * buffered as 0xb0 + page, page 1 by the Write that the wb-fail line
 * marks (mode=old), and the 2nd Flush lies, so all four carry the lie.
 * keep=1000000 writes all four back before the rollback: pages 0, 2 and
 * 3 keep their version, and page 1 fails its write-back and reads 0xa1.
 * One lie page is lost. On the control lk, keep=0 rolls all four back.
 *
 * Planted defects and the check that fails:
 *   a marked page is written back             page 1 of lw
 *   a kept lie page counts as lost            x-fault-lie-lost of lw
 *   the cut skips the lie count                rolled-back-lie-pages
 */
void femu_test_fsched_cut_lie(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "lw", 5, FEMU_LIE_PL, FEMU_WBF_SEL " mode=old\n@flush#2 flush-lie\n"
                                FEMU_CUT_LINE " keep=1000000\n" },
        { "lk", 6, FEMU_LIE_PL, FEMU_WBF_SEL " mode=old\n@flush#2 flush-lie\n"
                                FEMU_CUT_LINE " keep=0\n" },
    };
    QOSState *qs = femu_lie_boot_mode(dir, d, ARRAY_SIZE(d), data != NULL);
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool keep = i == 0;
        FemuCutSum s;

        femu_cut_fill(c, buf, 4);
        femu_power_flush(c, 1);
        qtest_memset(qts, buf, 0xbf, 4096);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        femu_cut_back(&d[i]);
        for (int p = 0; p < 4; p++) {
            bool kept = keep && p != 1;

            femu_lie_page_is(c, buf, p, (kept ? 0xb0 : 0xa0) + p);
        }
        femu_cut_sum(qts, d[i].id, &s);
        g_test_message("%s: %s", d[i].id, s.ev);
        g_assert_cmpint(s.kept, ==, keep ? 3 : 0);
        g_assert_cmpint(s.rolled, ==, keep ? 1 : 4);
        g_assert_cmpint(s.lie, ==, keep ? 1 : 4);
        g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-lie-lost"),
                        ==, keep ? 1 : 4);
        g_assert_cmpstr(s.ev, ==, keep ? "R 8+8|K 0+8 16+16" : "R 0+32");
        g_free(s.ev);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * The fence and the park. Page 0 is buffered as 0xb0 over 0xa0. With
 * x-cpl-hold on, a Read of page 0 comes back from the FTL and waits;
 * then the Write of page 125 parks, its BH held back.
 *   fq: x-cpl-hold off: the Read gets no CQE, since the poller acks the
 *       fence first. The BH then cuts: no CQE still, page 0 reads 0xa0,
 *       and the boundary counts the 3 CQEs before the Read.
 *   fr: a Controller Reset before the BH ends the park: no cut, page 0
 *       keeps 0xb0, and the Write has a reclaim record.
 *   fc: the control, a line that never selects: the Read and the Write
 *       complete once x-cpl-hold is off.
 *
 * Planted defects and the check that fails:
 *   the poller does not check the fence       the Read CQE of fq
 *   the BH does not check its gen             page 0 of fr
 *   the reclaim leaves the fence set          new I/O on fr
 */
void femu_test_fsched_cut_fence(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "fq", 5, FEMU_LIE_PL, FEMU_CUT_LINE "\n" },
        { "fr", 6, FEMU_LIE_PL, FEMU_CUT_LINE "\n" },
        { "fc", 7, FEMU_LIE_PL, "@write,lba=2000-2007#1 power-loss\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        g_autofree char *want = NULL;
        FemuCutSum s;
        uint16_t w;

        femu_lie_page(c, buf, 0, 0xa0, false);
        femu_power_flush(c, 1);
        femu_lie_page(c, buf, 0, 0xb0, false);
        femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 1);
        femu_cancel_hook(qts, d[i].id, "x-cpl-hold", 1);
        femu_hang_submit(c, &c->io, NVME_CMD_READ, 0, buf);
        w = femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        if (i < 2) {
            femu_hang_wait(qts, d[i].id, "x-fault-parked", 1);
            femu_cancel_wait_cpl(qts, d[i].id, 1);
        } else {
            femu_cancel_wait_cpl(qts, d[i].id, 2);
        }
        femu_cancel_hook(qts, d[i].id, "x-cpl-hold", 0);
        if (i == 2) {
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, NULL, NULL)),
                            ==, 0);
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, NULL, NULL)),
                            ==, 0);
            femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 0);
            femu_lie_page_is(c, buf, 0, 0xb0);
            continue;
        }
        femu_hang_none(c, &c->io);
        if (i == 1) {
            femu_wbf_ctrl_reset(&d[i]);
            femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 0);
            g_assert_cmphex(femu_cfs_csts(c) & 1, ==, 1);
            femu_lie_page_is(c, buf, 0, 0xb0);
            femu_cut_sum(qts, d[i].id, &s);
            g_assert_cmpint(s.id, ==, -1);
            g_free(s.ev);
            want = g_strdup_printf(
                "1<0 l1 m1 power-loss select selected c%u o1 f0 1000+8; "
                "2<1 l1 m1 power-loss reclaim reclaimed/reset c%u o1 f0 "
                "1000+8", w, w);
            femu_lie_want(qts, d[i].id, want);
            continue;
        }
        femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 0);
        femu_hang_none(c, &c->io);
        femu_cut_back(&d[i]);
        femu_lie_page_is(c, buf, 0, 0xa0);
        femu_cut_sum(qts, d[i].id, &s);
        /* 2 Writes and a Flush; not the held Read, not the cut Write */
        g_assert_cmpint(s.boundary, ==, 3);
        g_assert_cmpint(s.rolled, ==, 1);
        g_assert_cmpstr(s.ev, ==, "R 0+8");
        g_free(s.ev);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/* x-durable-check of device @id: its generations, and the ended ones */
static void femu_cut_gens(QTestState *qts, const char *id, uint64_t *gens,
                          uint64_t *ended)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':'x-durable-check'}}", path);
    uint64_t lpns;

    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64, &lpns, gens,
                           ended), ==, 3);
    qobject_unref(rsp);
}

/*
 * Idle FTL work and the park. A power-loss line refuses each property
 * that gives the FTL idle work, so a cfs line takes the same park here.
 * With durable_at_done the idle FTL retires the generations of ended
 * programs, and 1 s programs keep them pending for a while. Pages 0 to 7
 * are written (0xa0 + page), and a Flush that the test does not wait for
 * books their programs. Pages 8 to 15 are then written (0xb0 + page) and
 * stay in the buffer.
 *   ib: the Write of page 125 parks with its BH held. In 2.5 s the
 *       programs end, but the idle FTL retires no generation. Then CFS
 *       comes, and a QMP cut rolls back pages 8 to 15. Its boundary is
 *       the 16 Writes: the Flush CQE comes after the fence.
 *   ic: the control, a line that never selects. The idle FTL retires
 *       every generation, and a QMP cut rolls back pages 8 to 15.
 *
 * Planted defects and the check that fails:
 *   the idle block runs while parked        the generations of ib
 *   the cut sees a changed buffer           rolled-back-pages of ib
 */
#define FEMU_CUT_IDLE   "femu_mode=1,buffer_size=16,vwc=1,power_loss=on," \
                        "durable_at_done=on,pg_wr_lat=1000000000"

void femu_test_fsched_cut_idle(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "ib", 5, FEMU_CUT_IDLE, "@write,lba=1000-1007#1 cfs\n" },
        { "ic", 6, FEMU_CUT_IDLE, "@write,lba=2000-2007#1 cfs\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        FemuCutSum s;
        uint64_t before;
        uint64_t gens;
        uint64_t ended;
        int ms;

        for (int p = 0; p < 8; p++) {
            femu_lie_page(c, buf, p, 0xa0 + p, false);
        }
        femu_hang_submit(c, &c->io, NVME_CMD_FLUSH, 0, buf);
        for (int p = 8; p < 16; p++) {
            femu_lie_page(c, buf, p, 0xb0 + p, false);
        }
        if (i == 1) {
            for (ms = 0; ms < 10000; ms += 50) {
                femu_cut_gens(qts, d[i].id, &gens, &ended);
                if (!gens) {
                    break;
                }
                g_usleep(50 * 1000);
            }
            g_assert_cmpuint(gens, ==, 0);
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, NULL, NULL)),
                            ==, 0);
            femu_lie_cut(&d[i]);
            femu_cut_sum(qts, d[i].id, &s);
            g_assert_cmpstr(s.origin, ==, "qmp");
            g_assert_cmpint(s.rolled, ==, 8);
            g_assert_cmpint(s.boundary, ==, 17);
            g_free(s.ev);
            continue;
        }
        femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 1);
        qtest_memset(qts, buf, 0xbf, 4096);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        femu_hang_wait(qts, d[i].id, "x-fault-parked", 1);
        femu_cut_gens(qts, d[i].id, &before, &ended);
        g_test_message("ib: %" PRIu64 " generations, %" PRIu64 " ended, at "
                       "the park", before, ended);
        g_assert_cmpuint(before, >, ended);
        g_usleep(2500 * 1000);
        femu_cut_gens(qts, d[i].id, &gens, &ended);
        g_assert_cmpuint(gens, ==, before);
        g_assert_cmpuint(ended, ==, gens);
        femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 0);
        femu_cfs_wait(c);
        femu_lie_cut(&d[i]);
        femu_cut_sum(qts, d[i].id, &s);
        g_assert_cmpstr(s.origin, ==, "qmp");
        g_assert_cmpint(s.rolled, ==, 8);
        g_assert_cmpint(s.boundary, ==, 16);
        g_free(s.ev);
        for (int p = 0; p < 8; p++) {
            femu_lie_page_is(c, buf, p, 0xa0 + p);
        }
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/* page 0: 0xa0 on the media, then 0xb0 in the buffer; 3 I/O CQEs */
static void femu_cut_one(FemuCtrlState *c, uint64_t buf)
{
    femu_lie_page(c, buf, 0, 0xa0, false);
    femu_power_flush(c, 1);
    femu_lie_page(c, buf, 0, 0xb0, false);
}

/*
 * The paths that end a power-loss park, each with its BH held, on the cut
 * Write of page 125 over page 0 buffered (0xb0 over 0xa0).
 *   qd: a Delete SQ of the parked queue reclaims it. The BH after the
 *       release cuts nothing: CSTS.RDY stays 1, page 0 keeps 0xb0.
 *   qs: the same with a normal shutdown (SHST 10b).
 *   qt: a time line cuts first. The park goes back with a power-cut
 *       reclaim record; the cut writes its summary (sched-time, line 2)
 *       and evidence. The BH after the release cuts no second time.
 *   qq: the same with QMP simulate-power-loss (qmp, line 0).
 *   qp: femu-events-stop while parked. The selection stands: the BH
 *       after the release cuts, and the state stays stopped. A start
 *       gives done; in done a stop and a start work too.
 *
 * Planted defects and the check that fails:
 *   no gen_next in the reclaim of one queue  CSTS and page 0 of qd
 *   a cut ends the park with no gen_next     the cut count of qt and qq
 *   a time or QMP cut writes no records      the records of qt and qq
 *   a stop drops the park                    CSTS of qp
 *   a stop is refused in done                the last stop of qp
 */
void femu_test_fsched_cut_paths(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "qd", 5, FEMU_LIE_PL, FEMU_CUT_LINE "\n" },
        { "qs", 6, FEMU_LIE_PL, FEMU_CUT_LINE "\n" },
        { "qt", 7, FEMU_LIE_PL, FEMU_CUT_LINE "\n600000 power-loss\n" },
        { "qq", 8, FEMU_LIE_PL, FEMU_CUT_LINE "\n" },
        { "qp", 9, FEMU_LIE_PL, FEMU_CUT_LINE "\n" },
    };
    static const char *const why[] = { "sq-deleted", "shutdown" };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        g_autofree char *want = NULL;
        FemuCutSum s;
        uint16_t w;

        femu_cut_one(c, buf);
        femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 1);
        qtest_memset(qts, buf, 0xbf, 4096);
        w = femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        femu_hang_wait(qts, d[i].id, "x-fault-parked", 1);

        if (i < 2) {
            /* each poller acks the fence, so a stale BH would cut */
            g_usleep(FEMU_FENCE_ACK_MS * 1000);
            if (i == 0) {
                g_assert_cmphex(FEMU_SC(femu_delete_sq(c, 1)), ==, 0);
            } else {
                qpci_io_writel(c->pdev, c->bar, 0x14,
                               FEMU_CC_ENABLE | FEMU_CC_SHN_NORMAL);
                g_assert_cmpint(FEMU_CSTS_SHST(femu_cfs_csts(c)), ==, 2);
            }
            g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-parked"),
                            ==, 0);
            femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 0);
            g_usleep(100 * 1000);
            /* a cut would clear CSTS: RDY and SHST stay */
            if (i == 0) {
                g_assert_cmphex(femu_cfs_csts(c) & 1, ==, 1);
            } else {
                g_assert_cmpint(FEMU_CSTS_SHST(femu_cfs_csts(c)), ==, 2);
            }
            femu_wbf_ctrl_reset(&d[i]);
            femu_lie_page_is(c, buf, 0, 0xb0);
            femu_cut_sum(qts, d[i].id, &s);
            g_assert_cmpint(s.id, ==, -1);
            g_free(s.ev);
            want = g_strdup_printf(
                "1<0 l1 m1 power-loss select selected c%u o1 f0 1000+8; "
                "2<1 l1 m1 power-loss reclaim reclaimed/%s c%u o1 f0 "
                "1000+8", w, why[i], w);
            femu_lie_want(qts, d[i].id, want);
            continue;
        }

        if (i < 4) {
            const char *org = i == 2 ? "sched-time" : "qmp";
            int line = i == 2 ? 2 : 0;

            if (i == 2) {
                femu_cancel_hook(qts, d[i].id, "x-events-now", 600000);
            } else {
                femu_cut_power(qts, d[i].id);
            }
            g_assert_cmpint(femu_hang_prop(qts, d[i].id, "x-fault-parked"),
                            ==, 0);
            femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 0);
            femu_cut_back(&d[i]);
            femu_lie_page_is(c, buf, 0, 0xa0);
            femu_cut_sum(qts, d[i].id, &s);
            g_assert_cmpint(s.cuts, ==, 1);
            g_assert_cmpstr(s.origin, ==, org);
            g_assert_cmpint(s.line, ==, line);
            g_assert_cmpint(s.rolled, ==, 1);
            g_assert_cmpint(s.boundary, ==, 3);
            g_assert_cmpstr(s.ev, ==, "R 0+8");
            g_free(s.ev);
            want = g_strdup_printf(
                "1<0 l1 m1 power-loss select selected c%u o1 f0 1000+8; "
                "2<1 l1 m1 power-loss reclaim reclaimed/power-cut c%u o1 "
                "f0 1000+8; "
                "3<0 l%d m0 power-loss apply done c0 o0 f0 0+0 @%s; "
                "4<3 l%d m0 power-loss evidence done c0 o0 f0 0+0 @%s",
                w, w, line, org, line, org);
            femu_lie_want(qts, d[i].id, want);
            continue;
        }

        /* qp: a stop while parked, then a start, then both in done */
        femu_ev_ok(qts, "qp", "stop");
        femu_ev_state(qts, "qp", "stopped");
        femu_cancel_hook(qts, "qp", "x-fault-bh-hold", 0);
        femu_cut_back(&d[i]);
        femu_lie_page_is(c, buf, 0, 0xa0);
        femu_cut_sum(qts, "qp", &s);
        g_assert_cmpstr(s.origin, ==, "sched-cmd");
        g_assert_cmpstr(s.ev, ==, "R 0+8");
        g_free(s.ev);
        femu_ev_state(qts, "qp", "stopped");
        femu_ev_ok(qts, "qp", "start");
        femu_ev_state(qts, "qp", "done");
        femu_ev_ok(qts, "qp", "stop");
        femu_ev_state(qts, "qp", "stopped");
        femu_ev_fails(qts, "qp", "stop", "stopped already");
        femu_ev_ok(qts, "qp", "start");
        femu_ev_state(qts, "qp", "done");
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/* slot @i of the I/O completion queue of @c holds an entry of phase @ph */
static bool femu_cut_cqe_is(FemuCtrlState *c, int i, int ph)
{
    NvmeCqe cqe;

    qtest_memread(c->pdev->bus->qts, c->io.cq_addr + i * sizeof(cqe), &cqe,
                  sizeof(cqe));
    return (le16_to_cpu(cqe.status) & 1) == ph;
}

/*
 * The fence checks inside a pass. x-cpl-hold=3 makes the last poller
 * skip the check at the start of its pass, as if the fence came just
 * after it; that poller then never acks.
 *   mi: a Read waits in the ring (x-cpl-hold=1) when the cut Write parks.
 *       With x-cpl-hold=3 the poller takes it, but the check before each
 *       CQE stops it: no CQE in 100 ms.
 *   mp: two pollers (queues=2). With x-cpl-hold=3 poller 2 never acks,
 *       so the BH cuts nothing for 100 ms, while poller 1 has acked.
 *       With x-cpl-hold=0 the cut comes.
 *   mb: 15 Reads fill the 15 slots of the CQ, and a 16th waits in the
 *       backlog. After the park the host frees the slots, with
 *       x-cpl-hold=3: the backlog check posts nothing. The boundary
 *       counts the 15 CQEs and the 3 before them, not the 16th.
 *   mc: the control of mb, a line that never selects: the 16th CQE
 *       posts once the slots are free.
 *
 * Planted defects and the check that fails:
 *   no fence check before a pq CQE           the Read CQE of mi
 *   femu_fsched_fenced always true           CSTS of mp
 *   femu_fsched_fenced reads poller 1 only   CSTS of mp
 *   no fence check before a backlog CQE      slot 15 of mb
 */
void femu_test_fsched_cut_miss(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "mi", 5, FEMU_LIE_PL, FEMU_CUT_LINE "\n" },
        { "mp", 6, FEMU_LIE_PL ",queues=2,multipoller_enabled=1,"
                   "poller_ratio=1", FEMU_CUT_LINE "\n" },
        { "mb", 7, FEMU_LIE_PL, FEMU_CUT_LINE "\n" },
        { "mc", 8, FEMU_LIE_PL, "@write,lba=2000-2007#1 power-loss\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    FemuCutSum s;

    /* mi: the check before each pq CQE */
    {
        FemuCtrlState *c = &d[0].c;

        femu_cut_one(c, buf);
        femu_cancel_hook(qts, "mi", "x-fault-bh-hold", 1);
        femu_cancel_hook(qts, "mi", "x-cpl-hold", 1);
        femu_hang_submit(c, &c->io, NVME_CMD_READ, 0, buf);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        femu_hang_wait(qts, "mi", "x-fault-parked", 1);
        femu_cancel_wait_cpl(qts, "mi", 1);
        femu_cancel_hook(qts, "mi", "x-cpl-hold", 3);
        femu_cancel_wait_cpl(qts, "mi", 1);
        femu_hang_none(c, &c->io);
        femu_cancel_hook(qts, "mi", "x-cpl-hold", 0);
        femu_cancel_hook(qts, "mi", "x-fault-bh-hold", 0);
        femu_hang_none(c, &c->io);
        femu_cut_back(&d[0]);
        femu_lie_page_is(c, buf, 0, 0xa0);
        femu_cut_sum(qts, "mi", &s);
        g_assert_cmpint(s.boundary, ==, 3);
        g_free(s.ev);
    }

    /* mp: the BH waits for each poller */
    {
        FemuCtrlState *c = &d[1].c;

        femu_cut_one(c, buf);
        femu_cancel_hook(qts, "mp", "x-cpl-hold", 3);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        femu_hang_wait(qts, "mp", "x-fault-parked", 1);
        for (int ms = 0; ms < 100; ms++) {
            g_assert_cmphex(femu_cfs_csts(c) & 1, ==, 1);
            g_usleep(1000);
        }
        g_assert_cmpint(femu_hang_prop(qts, "mp", "x-fault-parked"), ==, 1);
        femu_cut_sum(qts, "mp", &s);
        g_assert_cmpint(s.id, ==, -1);
        g_free(s.ev);
        femu_cancel_hook(qts, "mp", "x-cpl-hold", 0);
        femu_cut_back(&d[1]);
        femu_lie_page_is(c, buf, 0, 0xa0);
        femu_cut_sum(qts, "mp", &s);
        g_assert_cmpint(s.cuts, ==, 1);
        g_assert_cmpint(s.boundary, ==, 3);
        g_free(s.ev);
    }

    /* mb, mc: a backlog CQE at the fence */
    for (int i = 2; i < 4; i++) {
        FemuCtrlState *c = &d[i].c;
        bool cut = i == 2;
        int ms;

        femu_cut_one(c, buf);
        /* new queues: the 15 CQEs below take slots 0 to 14 */
        femu_wbf_ctrl_reset(&d[i]);
        for (int r = 0; r < FEMU_QSIZE - 1; r++) {
            femu_hang_submit(c, &c->io, NVME_CMD_READ, 0, buf);
        }
        for (ms = 0; ms < FEMU_POLL_LIMIT_MS &&
             !femu_cut_cqe_is(c, FEMU_QSIZE - 2, c->io.phase); ms++) {
            g_usleep(1000);
        }
        g_assert_true(femu_cut_cqe_is(c, FEMU_QSIZE - 2, c->io.phase));
        /*
         * The 16th Read finds the CQ full: it waits in the backlog, so
         * none waits in a ring or in pq when the cut Write parks.
         */
        femu_hang_submit(c, &c->io, NVME_CMD_READ, 0, buf);
        g_usleep(50 * 1000);
        femu_cancel_wait_cpl(qts, d[i].id, 0);
        femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 1);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        if (cut) {
            femu_hang_wait(qts, d[i].id, "x-fault-parked", 1);
        }
        femu_cancel_hook(qts, d[i].id, "x-cpl-hold", 3);
        qpci_io_writel(c->pdev, c->bar, femu_cq_doorbell(c, c->io.qid),
                       FEMU_QSIZE - 1);
        if (cut) {
            for (ms = 0; ms < 100; ms++) {
                g_assert_false(femu_cut_cqe_is(c, FEMU_QSIZE - 1,
                                               c->io.phase));
                g_usleep(1000);
            }
            femu_cancel_hook(qts, d[i].id, "x-cpl-hold", 0);
            femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 0);
            femu_cut_back(&d[i]);
            femu_lie_page_is(c, buf, 0, 0xa0);
            femu_cut_sum(qts, d[i].id, &s);
            g_assert_cmpint(s.boundary, ==, 3 + FEMU_QSIZE - 1);
            g_free(s.ev);
            continue;
        }
        for (ms = 0; ms < FEMU_POLL_LIMIT_MS &&
             !femu_cut_cqe_is(c, FEMU_QSIZE - 1, c->io.phase); ms++) {
            g_usleep(1000);
        }
        g_assert_true(femu_cut_cqe_is(c, FEMU_QSIZE - 1, c->io.phase));
        femu_cancel_hook(qts, d[i].id, "x-cpl-hold", 0);
        femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 0);
        femu_wbf_ctrl_reset(&d[i]);
        femu_lie_page_is(c, buf, 0, 0xb0);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * The media at a cut, with keep=. Page 1 holds 0xa1 on the media.
 *   mn: pages 0 and 1 buffered (0xb0, 0xb1), keep=1000000. After the
 *       park, x-place-skip=1 and x-place-fail=1: page 0 is written back,
 *       page 1 finds no free line and rolls back. mk, the control, has
 *       no hook: both pages are kept.
 *   mt: page 1 buffered (0xb1) by the Write that a wb-fail line marks
 *       (mode=old). grain=lba seed=4 keeps blocks 1, 4, 5 and 6 (0x72),
 *       a torn page; its write-back fails, so every block reads 0xa1. mu,
 *       the control, has a wb-fail line that never selects: the kept
 *       blocks read 0xb1, and the page counts as kept and rolled back.
 *
 * Planted defects and the check that fails:
 *   a page with no free line counts as kept   kept-pages of mn
 *   a marked torn page keeps its kept blocks  blocks 1 and 4 of mt
 *   a marked torn page counts as kept         kept-pages of mt
 */
void femu_test_fsched_cut_media(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "mn", 5, FEMU_LIE_PL, FEMU_CUT_LINE " keep=1000000\n" },
        { "mk", 6, FEMU_LIE_PL, FEMU_CUT_LINE " keep=1000000\n" },
        { "mt", 7, FEMU_LIE_PL, FEMU_WBF_SEL " mode=old\n"
                                FEMU_CUT_LINE " keep=500000 grain=lba "
                                "seed=4\n" },
        { "mu", 8, FEMU_LIE_PL, "@write,lba=8-15#9 wb-fail mode=old\n"
                                FEMU_CUT_LINE " keep=500000 grain=lba "
                                "seed=4\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool hook = i == 0 || i == 2;
        FemuCutSum s;

        if (i < 2) {
            femu_cut_fill(c, buf, 2);
        } else {
            femu_lie_page(c, buf, 1, 0xa1, false);
            femu_power_flush(c, 1);
            femu_lie_page(c, buf, 1, 0xb1, false);
        }
        femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 1);
        qtest_memset(qts, buf, 0xbf, 4096);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        femu_hang_wait(qts, d[i].id, "x-fault-parked", 1);
        if (i == 0) {
            femu_cancel_hook(qts, "mn", "x-place-skip", 1);
            femu_place_fail_id(qts, "mn", 1);
        }
        femu_cancel_hook(qts, d[i].id, "x-fault-bh-hold", 0);
        femu_cut_back(&d[i]);
        femu_cut_sum(qts, d[i].id, &s);
        g_test_message("%s: %s", d[i].id, s.ev);
        g_assert_cmpint(s.lie, ==, 0);
        if (i < 2) {
            femu_lie_page_is(c, buf, 0, 0xb0);
            femu_lie_page_is(c, buf, 1, hook ? 0xa1 : 0xb1);
            g_assert_cmpint(s.kept, ==, hook ? 1 : 2);
            g_assert_cmpint(s.rolled, ==, hook ? 1 : 0);
            g_assert_cmpstr(s.ev, ==, hook ? "R 8+8|K 0+8" : "K 0+16");
            g_assert_cmpint(s.boundary, ==, FEMU_CUT_FILL_CQES(2));
        } else {
            for (int b = 0; b < 8; b++) {
                bool kept = !hook && (0x72 >> b & 1);

                femu_power_read(c, buf, 1, 8 + b, kept ? 0xb1 : 0xa1);
            }
            g_assert_cmpint(s.kept, ==, hook ? 0 : 1);
            g_assert_cmpint(s.rolled, ==, 1);
            g_assert_cmpstr(s.ev, ==, hook ? "R 8+8" :
                            "R 8+1 10+2 15+1|K 9+1 12+3");
            g_assert_cmpint(s.boundary, ==, 3);
        }
        g_free(s.ev);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * Two namespaces, each with its own FTL and buffer. Page 0 of namespace
 * 1 holds 0xa0 then 0xb0; page 0 of namespace 2 holds 0xc0 then 0xd0.
 * The cut rolls back both, and the ranges name each namespace: two
 * ranges at block 0 that do not merge.
 *
 * Planted defects and the check that fails:
 *   every range names namespace 1            the evidence
 *   the cut rolls back one namespace only     page 0 of namespace 2
 */
#define FEMU_CUT_NS     FEMU_LIE_PL ",namespaces=2,secsz=512,secs_per_pg=8," \
                        "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1," \
                        "luns_per_ch=4,nchs=4"

/*
 * Seed 3 selects the first two pages and rejects the third. Group 0 has
 * no space for the first. Counting successful programs instead of pages
 * examined would incorrectly commit the third page through group 1.
 */
void femu_test_fsched_fdp_full(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-fdp-XXXXXX", NULL);
    FemuLieDev d = {
        "fg", 5, FEMU_LIE_PL ",secsz=512,secs_per_pg=8,pgs_per_blk=64,"
        "blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,lba_index=3,"
        "gc_thres_pcent=100,gc_thres_pcent_high=100",
        "@flush#1 power-loss keep=500000 seed=3\n"
    };
    QOSState *qs = femu_lie_boot_mode(dir, &d, 1, 2);
    QTestState *qts = qs->qts;
    FemuCtrlState *c = &d.c;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    uint64_t list = guest_alloc(&qs->alloc, 4096);
    FemuCutSum sum;
    uint16_t sc = NVME_SUCCESS;

    c->lba_size = 4096;
    qtest_memset(qts, buf, 0x75, 4096);
    /* Retire nonempty units until the last active unit cannot rotate. */
    for (int i = 0; i < 64 && sc == NVME_SUCCESS; i++) {
        g_assert_cmphex(femu_fdp_wb_write(c, i, 1, buf, list, 0, true), ==,
                        NVME_SUCCESS);
        qtest_writew(qts, list, 0);
        sc = femu_ruh_update(c, list, 1);
    }
    g_assert_cmphex(sc, ==, NVME_CAP_EXCEEDED);
    /* Fill the remaining pages without leaving any buffered writes. */
    for (int i = 0; i < 512; i++) {
        sc = femu_fdp_wb_write(c, 64 + i, 1, buf, list, 0, true);
        if (sc == NVME_CAP_EXCEEDED) {
            break;
        }
        g_assert_cmphex(sc, ==, NVME_SUCCESS);
    }
    g_assert_cmphex(sc, ==, NVME_CAP_EXCEEDED);
    for (int i = 0; i < 3; i++) {
        uint16_t pid = i ? 1 << 15 : 0;

        g_assert_cmphex(femu_fdp_wb_write(c, 600 + i, 1, buf, list, pid,
                                         false), ==, NVME_SUCCESS);
    }
    femu_hang_submit(c, &c->io, NVME_CMD_FLUSH, 0, buf);
    femu_cut_back(&d);
    for (int i = 0; i < 3; i++) {
        uint8_t bytes[4096];

        g_assert_cmphex(femu_wbf_ns_io(c, NVME_CMD_READ, 1, 600 + i, buf),
                        ==, 0);
        qtest_memread(qts, buf, bytes, sizeof(bytes));
        for (int b = 0; b < sizeof(bytes); b++) {
            g_assert_cmphex(bytes[b], ==, i == 1 ? 0x75 : 0);
        }
    }
    femu_cut_sum(qts, d.id, &sum);
    g_assert_cmpint(sum.kept, ==, 1);
    g_assert_cmpint(sum.rolled, ==, 2);
    g_assert_cmpstr(sum.ev, ==, "R 600+1 602+1|K 601+1");
    g_free(sum.ev);
    femu_lie_end(qs, dir, &d, 1);
}

/* The buffer is shared, but the lies and pending reports belong to an NS. */
void femu_test_fsched_fdp_ns(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-fdp-XXXXXX", NULL);
    FemuLieDev d = {
        "fn", 5, FEMU_CUT_NS,
        "@flush,ns=2#1 flush-lie\n"
        "@fua,ns=1#1 fua-lie\n"
        "@write,ns=2,lba=16-23#1 wb-fail mode=old report=once\n"
    };
    QOSState *qs = femu_lie_boot_mode(dir, &d, 1, 1);
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    FemuCtrlState *c = &d.c;

    femu_power_write(c, buf, 1, 0, 8, 0x11, false);
    femu_power_write(c, buf, 2, 0, 8, 0x22, false);
    femu_power_flush(c, 2);
    femu_lie_cut(&d);
    femu_power_read(c, buf, 1, 0, 0);
    femu_power_read(c, buf, 2, 0, 0);
    g_assert_cmpint(femu_hang_prop(qts, d.id, "x-fault-lie-lost"), ==, 1);

    femu_power_write(c, buf, 1, 8, 8, 0x33, true);
    femu_power_write(c, buf, 2, 8, 8, 0x44, true);
    femu_lie_cut(&d);
    femu_power_read(c, buf, 1, 8, 0);
    femu_power_read(c, buf, 2, 8, 0x44);
    g_assert_cmpint(femu_hang_prop(qts, d.id, "x-fault-lie-lost"), ==, 2);

    femu_power_write(c, buf, 2, 16, 8, 0x55, false);
    femu_power_write(c, buf, 1, 16, 8, 0x66, false);
    femu_power_flush(c, 1);
    femu_power_read(c, buf, 2, 16, 0x55);
    g_assert_cmphex(femu_wbf_ns_io(c, NVME_CMD_FLUSH, 2, 0, buf), ==,
                    FEMU_WBF_WF);
    femu_power_flush(c, 2);
    femu_lie_cut(&d);
    femu_power_read(c, buf, 1, 16, 0x66);
    femu_power_read(c, buf, 2, 16, 0);
    femu_lie_end(qs, dir, &d, 1);
}

void femu_test_fsched_cut_ns(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "n2", 5, FEMU_CUT_NS, FEMU_CUT_LINE "\n" },
    };
    QOSState *qs = femu_lie_boot_mode(dir, d, ARRAY_SIZE(d), data != NULL);
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    FemuCtrlState *c = &d[0].c;
    FemuCutSum s;

    femu_power_write(c, buf, 1, 0, 8, 0xa0, false);
    femu_power_write(c, buf, 2, 0, 8, 0xc0, false);
    femu_power_flush(c, 1);
    femu_power_flush(c, 2);
    femu_power_write(c, buf, 1, 0, 8, 0xb0, false);
    femu_power_write(c, buf, 2, 0, 8, 0xd0, false);
    qtest_memset(qts, buf, 0xbf, 4096);
    femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
    femu_cut_back(&d[0]);
    femu_power_read(c, buf, 1, 0, 0xa0);
    femu_power_read(c, buf, 1, 7, 0xa0);
    femu_power_read(c, buf, 2, 0, 0xc0);
    femu_power_read(c, buf, 2, 7, 0xc0);
    femu_cut_sum(qts, "n2", &s);
    g_test_message("n2: %s", s.ev);
    g_assert_cmpint(s.rolled, ==, 2);
    g_assert_cmpint(s.ranges, ==, 2);
    g_assert_cmpstr(s.ev, ==, "R 0+8 n2:0+8");
    g_assert_cmpint(s.boundary, ==, 6);
    g_free(s.ev);
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * One line cuts twice. A %1000000 line selects each Write of page 125,
 * keep=500000 seed=4 over 8 buffered pages each time.
 *   ra: the first cut keeps pages 1, 4, 5 and 6 (0x72), with draws 0 to
 *       7 of seed 4. The second goes on with draws 8 to 15: pages 2, 3
 *       and 6 (0x4c).
 *   rb: the control, a new device with the same line: its first cut is
 *       0x72 again.
 *
 * Planted defects and the check that fails:
 *   the draw state starts again at each cut  the second cut of ra
 */
void femu_test_fsched_cut_again(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    static const char *line =
        "@write,lba=1000-1007%1000000~1 power-loss keep=500000 seed=4\n";
    FemuLieDev d[] = {
        { "ra", 5, FEMU_LIE_PL, line },
        { "rb", 6, FEMU_LIE_PL, line },
    };
    static const struct {
        uint32_t mask;
        const char *ev;
    } want[] = {
        { 0x72, "R 0+8 16+16 56+8|K 8+8 32+24" },
        { 0x4c, "R 0+16 32+16 56+8|K 16+16 48+8" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < 3; i++) {
        FemuLieDev *x = &d[i == 2];
        FemuCtrlState *c = &x->c;
        int k = i == 1;
        FemuCutSum s;

        femu_cut_fill(c, buf, 8);
        qtest_memset(qts, buf, 0xbf, 4096);
        femu_hang_submit(c, &c->io, NVME_CMD_WRITE, FEMU_CUT_PAGE, buf);
        femu_cut_back(x);
        for (int p = 0; p < 8; p++) {
            bool kept = want[k].mask >> p & 1;

            femu_lie_page_is(c, buf, p, (kept ? 0xb0 : 0xa0) + p);
        }
        femu_cut_sum(qts, x->id, &s);
        g_test_message("%s cut %d: %s", x->id, s.cuts, s.ev);
        g_assert_cmpint(s.cuts, ==, i == 1 ? 2 : 1);
        g_assert_cmpint(s.kept, ==, __builtin_popcount(want[k].mask));
        g_assert_cmpstr(s.ev, ==, want[k].ev);
        g_free(s.ev);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * A power cut with no command line behind it. Page 0 is buffered (0xb0
 * over 0xa0) on each device.
 *   ot: a time line at 600000 ms, run with x-events-now, cuts. A command
 *       line that never selects makes the ring: the cut writes a summary
 *       (sched-time, line 2, no "at") and its evidence, "R 0+8".
 *   oq: QMP simulate-power-loss: the same records, qmp and line 0.
 *   ox: only the time line, no command line: no ring, so no records.
 *   on: no events_file: the cut works, and query-femu-events fails.
 *
 * Planted defects and the check that fails:
 *   a time or QMP cut writes no records      the records of ot and oq
 *   the records name the wrong origin        the records of ot and oq
 *   a cut with no ring writes records        the crash on ox or on
 */
void femu_test_fsched_cut_origin(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cut-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "ot", 5, FEMU_LIE_PL, "@write#999 hang\n600000 power-loss\n" },
        { "oq", 6, FEMU_LIE_PL, "@write#999 hang\n" },
        { "ox", 7, FEMU_LIE_PL, "600000 power-loss\n" },
        { "on", 8, FEMU_LIE_PL, NULL },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool timed = i == 0 || i == 2;
        QDict *rsp;

        femu_cut_one(c, buf);
        if (timed) {
            femu_cancel_hook(qts, d[i].id, "x-events-now", 600000);
            femu_cut_back(&d[i]);
        } else {
            femu_lie_cut(&d[i]);
        }
        femu_lie_page_is(c, buf, 0, 0xa0);
        if (i < 2) {
            const char *org = timed ? "sched-time" : "qmp";
            int line = timed ? 2 : 0;
            g_autofree char *want = g_strdup_printf(
                "1<0 l%d m0 power-loss apply done c0 o0 f0 0+0 @%s; "
                "2<1 l%d m0 power-loss evidence done c0 o0 f0 0+0 @%s",
                line, org, line, org);
            FemuCutSum s;

            femu_lie_want(qts, d[i].id, want);
            femu_cut_sum(qts, d[i].id, &s);
            g_assert_cmpint(s.rolled, ==, 1);
            g_assert_cmpint(s.kept, ==, 0);
            g_assert_cmpint(s.boundary, ==, 3);
            g_assert_false(s.trunc);
            g_assert_cmpstr(s.ev, ==, "R 0+8");
            g_free(s.ev);
            continue;
        }
        if (i == 2) {
            g_assert_false(qdict_haskey(femu_events_q(qts, "ox", &rsp),
                                        "faults"));
            qobject_unref(rsp);
            continue;
        }
        rsp = qtest_qmp(qts, "{'execute':'query-femu-events','arguments':{"
                        "'path':'/machine/peripheral/on'}}");
        g_assert_true(qdict_haskey(rsp, "error"));
        qobject_unref(rsp);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * events_file actions that change one command. Each record of device
 * @id as "id<cause lL mM origin action phase outcome[/reason]
 * slba+nlb", then
 * " ms=N" for a delay, " x=S" for a status in hex, and " K@L" for an
 * sdc fault K on block L.
 */
static char *femu_cmd_recs(QTestState *qts, const char *id)
{
    QDict *rsp;
    QDict *q = femu_events_q(qts, id, &rsp);
    QList *list = qdict_get_qlist(q, "faults");
    GString *g = g_string_new(NULL);
    QListEntry *e;

    g_assert_nonnull(list);
    QLIST_FOREACH_ENTRY(list, e) {
        QDict *r = qobject_to(QDict, qlist_entry_obj(e));

        g_assert_nonnull(r);
        g_string_append_printf(
            g, "%s%" PRId64 "<%" PRId64 " l%" PRId64 " m%" PRId64
            " %s %s %s %s", g->len ? "; " : "", qdict_get_int(r, "id"),
            qdict_haskey(r, "cause") ? qdict_get_int(r, "cause") : 0,
            qdict_get_int(r, "line"), qdict_get_int(r, "match"),
            qdict_get_str(r, "origin"), qdict_get_str(r, "action"),
            qdict_get_str(r, "phase"), qdict_get_str(r, "outcome"));
        if (qdict_haskey(r, "reason")) {
            g_string_append_printf(g, "/%s", qdict_get_str(r, "reason"));
        }
        g_string_append_printf(g, " %" PRId64 "+%" PRId64,
                               qdict_get_int(r, "slba"),
                               qdict_get_int(r, "nlb"));
        if (qdict_haskey(r, "ms")) {
            g_string_append_printf(g, " ms=%" PRId64,
                                   qdict_get_int(r, "ms"));
        }
        if (qdict_haskey(r, "status")) {
            g_string_append_printf(g, " x=%" PRIx64,
                                   (uint64_t)qdict_get_int(r, "status"));
        }
        if (qdict_haskey(r, "sdc-kind")) {
            g_string_append_printf(g, " %s@%" PRId64,
                                   qdict_get_str(r, "sdc-kind"),
                                   qdict_get_int(r, "sdc-lba"));
        }
    }
    qobject_unref(rsp);
    return g_string_free(g, false);
}

static void femu_cmd_want(QTestState *qts, const char *id, const char *want)
{
    g_autofree char *got = femu_cmd_recs(qts, id);

    g_test_message("%s records: %s", id, got);
    g_assert_cmpstr(got, ==, want);
}

/* a FUA Write of page @page whose data pointer has no memory behind it */
static uint16_t femu_cmd_bad_write(FemuCtrlState *c, int page)
{
    NvmeRwCmd rw = { .opcode = NVME_CMD_WRITE, .nsid = cpu_to_le32(1),
                     .slba = cpu_to_le64(page * 8), .nlb = cpu_to_le16(7),
                     .control = cpu_to_le16(NVME_RW_FUA),
                     .dptr.prp1 = cpu_to_le64(0xfed00000) };

    return femu_io(c, (NvmeCmd *)&rw);
}

/* the host time the next command of @c takes, in us; @st gets its status */
static int64_t femu_cmd_timed(FemuCtrlState *c, uint8_t opc, uint64_t slba,
                              uint64_t buf, uint16_t *st)
{
    int64_t t0 = g_get_monotonic_time();

    *st = femu_fs_io(c, opc, slba, 8, false, buf);
    return g_get_monotonic_time() - t0;
}

#define FEMU_CMD_D      (2 * G_USEC_PER_SEC)    /* the delay, in us */

/*
 * delay ms=2000 holds the CQE of a Write, a Read, a Flush and a Write
 * Zeroes of device dy for 2 s or more, and less than 3 s. Write 3 fails
 * its data transfer: no-effect, reason cmd-failed, and it takes no
 * delay. Device dn, the control, has its lines on command 9: each of its
 * commands must finish within 2 s, or the host is too slow to tell the
 * two apart and the test skips.
 *
 * Planted defects and the check that fails:
 *   no time added                       dy Write 2 under 2 s
 *   ms taken as us                      dy Write 2 under 2 s
 *   ms taken as 10 ms                   dy Write 2 over 3 s
 *   a failed command takes the delay    record 4 says done; Write 3 slow
 *   no apply record                     the record list
 */
void femu_test_fsched_delay(void *obj, void *data, QGuestAllocator *alloc)
{
    static const struct {
        uint8_t opc;
        uint64_t slba;
    } k[] = {
        { NVME_CMD_WRITE, 0 }, { NVME_CMD_WRITE, 8 }, { NVME_CMD_WRITE, 16 },
        { NVME_CMD_READ, 8 }, { NVME_CMD_FLUSH, 0 },
        { NVME_CMD_WRITE_ZEROES, 24 },
    };
    g_autofree char *dir = g_dir_make_tmp("femu-cmd-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "dn", 5, FEMU_LIE_PL ",oncs=415",
          "@write#9 delay ms=2000\n@read#9 delay ms=2000\n"
          "@flush#9 delay ms=2000\n@wzero#9 delay ms=2000\n" },
        { "dy", 6, FEMU_LIE_PL ",oncs=415",
          "@write#2 delay ms=2000\n@write#3 delay ms=2000\n"
          "@read#1 delay ms=2000\n@flush#1 delay ms=2000\n"
          "@wzero#1 delay ms=2000\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    int64_t us[2][ARRAY_SIZE(k)];

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;

        for (int j = 0; j < ARRAY_SIZE(k); j++) {
            uint16_t st;

            qtest_memset(qts, buf, 0xa5, 4096);
            if (j == 2) {
                int64_t t0 = g_get_monotonic_time();

                st = femu_cmd_bad_write(c, 2);
                us[i][j] = g_get_monotonic_time() - t0;
                g_assert_cmphex(st, ==, NVME_DATA_TRAS_ERROR);
                continue;
            }
            us[i][j] = femu_cmd_timed(c, k[j].opc, k[j].slba, buf, &st);
            g_assert_cmphex(st, ==, NVME_SUCCESS);
        }
        for (int j = 0; j < ARRAY_SIZE(k); j++) {
            g_test_message("%s: command %d took %" PRId64 " us", d[i].id, j,
                           us[i][j]);
        }
    }
    femu_cmd_want(qts, "dn", "");
    femu_cmd_want(qts, "dy",
                  "1<0 l1 m2 sched-cmd delay select selected 8+8; "
                  "2<1 l1 m2 sched-cmd delay apply done 8+8 ms=2000; "
                  "3<0 l2 m3 sched-cmd delay select selected 16+8; "
                  "4<3 l2 m3 sched-cmd delay apply no-effect/cmd-failed "
                  "16+8 ms=2000; "
                  "5<0 l3 m1 sched-cmd delay select selected 8+8; "
                  "6<5 l3 m1 sched-cmd delay apply done 8+8 ms=2000; "
                  "7<0 l4 m1 sched-cmd delay select selected 0+0; "
                  "8<7 l4 m1 sched-cmd delay apply done 0+0 ms=2000; "
                  "9<0 l5 m1 sched-cmd delay select selected 24+8; "
                  "10<9 l5 m1 sched-cmd delay apply done 24+8 ms=2000");
    for (int j = 0; j < ARRAY_SIZE(k); j++) {
        bool held = j != 0 && j != 2;

        if (held) {
            g_assert_cmpint(us[1][j], >=, FEMU_CMD_D);
            g_assert_cmpint(us[1][j], <, FEMU_CMD_D + G_USEC_PER_SEC);
        }
    }
    for (int j = 0; j < ARRAY_SIZE(k); j++) {
        if (us[0][j] >= FEMU_CMD_D) {
            g_test_skip("a control command took 2 s: the host is too slow");
            femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
            return;
        }
    }
    /* the failed Write 3 took no delay */
    g_assert_cmpint(us[1][2], <, FEMU_CMD_D);
    femu_lie_page_is(&d[1].c, buf, 1, 0xa5);
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * A delay holds one CQE only. With the host link model on, Read A of
 * device la has a delay of 2 s and Read B follows it at once. B must
 * complete first, within 2 s: the delay must not move the link time that
 * A booked. Device lc, the control, runs the same pair with its line on
 * Read 9; if its pair takes 2 s, the test skips.
 *
 * Planted defects and the check that fails:
 *   delay added before the link booking   B completes after A
 *   delay added in the FTL step           B completes after A
 */
void femu_test_fsched_delay_link(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cmd-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "lc", 5, FEMU_LIE_PL ",pcie_bandwidth_mbps=100",
          "@read#9 delay ms=2000\n" },
        { "la", 6, FEMU_LIE_PL ",pcie_bandwidth_mbps=100",
          "@read,lba=0-7#1 delay ms=2000\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    uint64_t buf = guest_alloc(&qs->alloc, 8192);
    int64_t us[2];

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        NvmeRwCmd rw[2] = { 0 };
        uint16_t cid[2];
        uint16_t got;
        int64_t t0;

        femu_lie_page(c, buf, 0, 0xa0, true);
        femu_lie_page(c, buf, 1, 0xa1, true);
        for (int r = 0; r < 2; r++) {
            rw[r].opcode = NVME_CMD_READ;
            rw[r].nsid = cpu_to_le32(1);
            rw[r].dptr.prp1 = cpu_to_le64(buf + r * 4096);
            rw[r].slba = cpu_to_le64(r * 8);
            rw[r].nlb = cpu_to_le16(7);
        }
        t0 = g_get_monotonic_time();
        for (int r = 0; r < 2; r++) {
            cid[r] = c->cid;
            femu_submit(c, &c->io, (NvmeCmd *)&rw[r]);
        }
        g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, &got, NULL)), ==,
                        NVME_SUCCESS);
        us[i] = g_get_monotonic_time() - t0;
        /* the control may post either first */
        if (i) {
            g_assert_cmpint(got, ==, cid[1]);
        }
        g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, &got, NULL)), ==,
                        NVME_SUCCESS);
        if (i) {
            g_assert_cmpint(got, ==, cid[0]);
            g_assert_cmpint(g_get_monotonic_time() - t0, >=, FEMU_CMD_D);
        }
        g_test_message("%s: first CQE after %" PRId64 " us", d[i].id, us[i]);
    }
    if (us[0] >= FEMU_CMD_D) {
        g_test_skip("the control pair took 2 s: the host is too slow");
    } else {
        g_assert_cmpint(us[1], <, FEMU_CMD_D);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * The newest Error Information entry names queue 1, command @cid, status
 * @sc, block @lba and namespace @nsid.
 */
static void femu_cmd_elog_is(FemuCtrlState *c, uint64_t lbuf, uint16_t cid,
                             uint16_t sc, uint64_t lba, uint32_t nsid)
{
    QTestState *qts = c->pdev->bus->qts;

    femu_wbf_elog(c, lbuf);
    g_assert_cmpuint(qtest_readw(qts, lbuf + 8), ==, 1);
    g_assert_cmpuint(qtest_readw(qts, lbuf + 10), ==, cid);
    g_assert_cmphex((qtest_readw(qts, lbuf + 12) >> 1) & 0x7ff, ==, sc);
    g_assert_cmpuint(qtest_readq(qts, lbuf + 16), ==, lba);
    g_assert_cmpuint(qtest_readl(qts, lbuf + 24), ==, nsid);
}

/*
 * write-fail on Write 2 and read-unc on Read 1 of device fe end them with
 * Write Fault, and with Unrecovered Read Error and DNR. Each adds one
 * SMART media error and one Error Information entry with the queue, the
 * command, the first block and the namespace, as the ppm faults do. The
 * data the Write moved stays. Write 3 fails its data transfer:
 * no-effect, reason cmd-failed. write-fail also ends a Write Zeroes and
 * a FUA Write. Device fc, the control, has its lines on command 9: the
 * same commands succeed and add no error.
 *
 * Planted defects and the check that fails:
 *   post keeps the FTL status            fe Write 2 is 0
 *   read-unc gives Write Fault           fe Read 1 is 280h
 *   no DNR on read-unc                   the DNR check
 *   no error entry or media count        the SMART counts
 *   the entry takes req->slba            the Write Zeroes entry block
 *   write-fail drops the data            page 1 or 3 does not read a5h
 *   a failed command takes the fault     Write 3 is 280h
 */
void femu_test_fsched_media_fault(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cmd-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "fc", 5, FEMU_LIE_PL ",oncs=415",
          "@write#9 write-fail\n@read#9 read-unc\n@wzero#9 write-fail\n"
          "@fua#9 write-fail\n" },
        { "fe", 6, FEMU_LIE_PL ",oncs=415",
          "@write#2 write-fail\n@read#1 read-unc\n@write#3 write-fail\n"
          "@wzero#1 write-fail\n@fua#2 write-fail\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    uint64_t log = guest_alloc(&qs->alloc, 512);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool on = i == 1;
        uint16_t wf = on ? NVME_WRITE_FAULT : NVME_SUCCESS;
        uint16_t cid;
        uint64_t me0;
        uint64_t el0;
        uint64_t me;
        uint64_t el;

        femu_err_smart(c, log, &me0, &el0);
        qtest_memset(qts, buf, 0xa5, 4096);
        g_assert_cmphex(femu_fs_io(c, NVME_CMD_WRITE, 0, 8, false, buf), ==,
                        NVME_SUCCESS);
        cid = c->cid;
        g_assert_cmphex(femu_fs_io(c, NVME_CMD_WRITE, 8, 8, false, buf), ==,
                        wf);
        g_assert_cmphex(femu_io_status & NVME_DNR, ==, 0);
        if (on) {
            femu_cmd_elog_is(c, log, cid, NVME_WRITE_FAULT, 8, 1);
        }
        cid = c->cid;
        g_assert_cmphex(femu_fs_io(c, NVME_CMD_READ, 8, 8, false, buf), ==,
                        on ? NVME_UNRECOVERED_READ : NVME_SUCCESS);
        g_assert_cmphex(femu_io_status & NVME_DNR, ==, on ? NVME_DNR : 0);
        if (on) {
            femu_cmd_elog_is(c, log, cid, NVME_UNRECOVERED_READ, 8, 1);
        }
        femu_err_smart(c, log, &me, &el);
        g_assert_cmpuint(me - me0, ==, on ? 2 : 0);
        g_assert_cmpuint(el - el0, ==, on ? 2 : 0);
        g_assert_cmphex(femu_cmd_bad_write(c, 2), ==, NVME_DATA_TRAS_ERROR);
        femu_err_smart(c, log, &me0, &el0);
        g_assert_cmpuint(me0, ==, me);

        /* Write Zeroes, then a FUA Write of page 3 */
        cid = c->cid;
        g_assert_cmphex(femu_fs_io(c, NVME_CMD_WRITE_ZEROES, 48, 8, false,
                                   buf), ==, wf);
        if (on) {
            femu_cmd_elog_is(c, log, cid, NVME_WRITE_FAULT, 48, 1);
        }
        qtest_memset(qts, buf, 0xa5, 4096);
        cid = c->cid;
        g_assert_cmphex(femu_fs_io(c, NVME_CMD_WRITE, 24, 8, true, buf), ==,
                        wf);
        if (on) {
            femu_cmd_elog_is(c, log, cid, NVME_WRITE_FAULT, 24, 1);
        }
        femu_err_smart(c, log, &me, &el);
        g_assert_cmpuint(me - me0, ==, on ? 2 : 0);
        femu_lie_page_is(c, buf, 1, 0xa5);
        femu_lie_page_is(c, buf, 3, 0xa5);
    }
    femu_cmd_want(qts, "fc", "");
    femu_cmd_want(qts, "fe",
                  "1<0 l1 m2 sched-cmd write-fail select selected 8+8; "
                  "2<1 l1 m2 sched-cmd write-fail apply done 8+8 x=280; "
                  "3<0 l2 m1 sched-cmd read-unc select selected 8+8; "
                  "4<3 l2 m1 sched-cmd read-unc apply done 8+8 x=4281; "
                  "5<0 l3 m3 sched-cmd write-fail select selected 16+8; "
                  "6<5 l3 m3 sched-cmd write-fail apply "
                  "no-effect/cmd-failed 16+8; "
                  "7<0 l4 m1 sched-cmd write-fail select selected 48+8; "
                  "8<7 l4 m1 sched-cmd write-fail apply done 48+8 x=280; "
                  "9<0 l5 m2 sched-cmd write-fail select selected 24+8; "
                  "10<9 l5 m2 sched-cmd write-fail apply done 24+8 x=280");
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * A Write Zeroes that write-fail ends also drains a page that wb-fail
 * marked. It keeps its Write Fault and its one Error Information entry
 * (block 48), and the failed write-back stays pending: the next Flush
 * reports it. On device wc, the control, the Write Zeroes reports the
 * failure itself, so the Flush succeeds. Both use report=once: a sticky
 * failure fails each Flush until a reset.
 *
 * Planted defects and the check that fails:
 *   the Write Zeroes reports the failure too   wa Flush succeeds
 *   write-fail adds no entry                   wa entry count
 */
void femu_test_fsched_fail_wbf(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cmd-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "wc", 5, FEMU_LIE_PL ",oncs=415",
          FEMU_WBF_SEL " report=once\n@wzero#9 write-fail\n" },
        { "wa", 6, FEMU_LIE_PL ",oncs=415",
          FEMU_WBF_SEL " report=once\n@wzero#1 write-fail\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    uint64_t lbuf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool on = i == 1;
        uint64_t nerr;
        uint16_t cid;

        femu_wbf_seed(c, buf);
        nerr = femu_wbf_elog(c, lbuf);
        g_assert_cmphex(femu_wbf_drain(c, buf, FEMU_WBF_WZERO, 0, &cid), ==,
                        FEMU_WBF_WF);
        /*
         * one entry at the write-back, then one from write-fail on wa,
         * or one of the Write Zeroes that reports the failure on wc
         */
        g_assert_cmpint(femu_wbf_elog(c, lbuf), ==, nerr + 2);
        if (on) {
            femu_cmd_elog_is(c, lbuf, cid, NVME_WRITE_FAULT, 48, 1);
        } else {
            femu_wbf_elog_is(c, lbuf, 1, cid, FEMU_WBF_WF, 8,
                             NVME_CMD_WRITE_ZEROES);
        }
        g_assert_cmphex(femu_fs_io(c, NVME_CMD_FLUSH, 0, 1, false, buf), ==,
                        on ? NVME_WRITE_FAULT : NVME_SUCCESS);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/* qom-set x-sdc of device @id: one fault on the next install of a block */
static void femu_cmd_sdc_one(QTestState *qts, const char *id,
                             const char *spec)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':%s,'property':'x-sdc','value':%s}}",
                           path, spec);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

#define FEMU_CMD_SDC    FEMU_LIE_PL ",sdc=on"

/*
 * sdc on device sa, with e2e_check, so a read of a spoiled block fails:
 *   Write 2, lba=13 lost    blocks 8 to 15 keep the old data: done
 *   Write 3, lba=40         outside its blocks 16 to 23: no-effect
 *   Write 4, flip           the first block, 24: done
 *   Write 5                 the data transfer fails: cmd-failed
 *   Write 6, lba=44 lost    x-sdc put a flip on 41 of the same install:
 *                           lost replaces it, and a prop record names it
 * Devices sp and sq draw flips at sdc_ppm 200000 with one seed over
 * pages 0 to 39; sp has a lost line on Write 11. Every page but page 10
 * must read the same on both: the line leaves the draws in place. On
 * page 10, sp's prop record names the flip sq has, or there is none.
 *
 * Planted defects and the check that fails:
 *   the override skips the draws        sp and sq differ after page 10
 *   the override runs before the draws  sa record 10 names no flip
 *   lba= ignored                        sa record 2
 *   no prop record                      sa record 10
 *   no outside check                    sa record 3
 */
void femu_test_fsched_sdc(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cmd-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "sa", 5, FEMU_CMD_SDC,
          "@write#2 sdc kind=lost lba=13\n@write#3 sdc kind=flip lba=40\n"
          "@write#4 sdc kind=flip\n@write#5 sdc kind=flip\n"
          "@write#6 sdc kind=lost lba=44\n" },
        { "sp", 6, FEMU_CMD_SDC ",sdc_ppm=200000,sdc_kind=flip,sdc_seed=7",
          "@write#11 sdc kind=lost lba=83\n" },
        { "sq", 7, FEMU_CMD_SDC ",sdc_ppm=200000,sdc_kind=flip,sdc_seed=7",
          NULL },
    };
    QOSState *qs = femu_lie_boot_mode(dir, d, ARRAY_SIZE(d), data != NULL);
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    FemuCtrlState *c = &d[0].c;
    g_autofree char *recs = NULL;
    g_autofree char *want = NULL;
    uint16_t sc[2][320];
    int later = 0;
    int flip = -1;
    uint8_t b0;
    uint8_t b1;

    /* sa: Write 1 has no line */
    femu_lie_page(c, buf, 0, 0xb0, false);
    femu_cmd_want(qts, "sa", "");
    femu_lie_page(c, buf, 1, 0xb1, false);
    femu_lie_page(c, buf, 2, 0xb2, false);
    femu_lie_page(c, buf, 3, 0xb3, false);
    g_assert_cmphex(femu_cmd_bad_write(c, 4), ==, NVME_DATA_TRAS_ERROR);
    femu_cmd_sdc_one(qts, "sa", "1:flip:41");
    femu_lie_page(c, buf, 5, 0xb5, false);
    femu_cmd_want(qts, "sa",
                  "1<0 l1 m2 sched-cmd sdc select selected 8+8; "
                  "2<1 l1 m2 sched-cmd sdc apply done 8+8 lost@13; "
                  "3<0 l2 m3 sched-cmd sdc select no-effect/outside 16+8; "
                  "4<0 l3 m4 sched-cmd sdc select selected 24+8; "
                  "5<4 l3 m4 sched-cmd sdc apply done 24+8 flip@24; "
                  "6<0 l4 m5 sched-cmd sdc select selected 32+8; "
                  "7<6 l4 m5 sched-cmd sdc apply no-effect/cmd-failed "
                  "32+8 flip@32; "
                  "8<0 l5 m6 sched-cmd sdc select selected 40+8; "
                  "9<8 l5 m6 sched-cmd sdc apply done 40+8 lost@44; "
                  "10<9 l0 m0 prop sdc apply superseded 40+8 flip@41");
    for (int b = 8; b < 16; b++) {
        g_assert_cmphex(femu_sdc_read(c, buf, b, &b0, &b1), ==,
                        NVME_UNRECOVERED_READ);
    }
    femu_lie_page_is(c, buf, 2, 0xb2);
    g_assert_cmphex(femu_sdc_read(c, buf, 24, &b0, &b1), ==,
                    NVME_UNRECOVERED_READ);
    femu_power_read(c, buf, 1, 25, 0xb3);
    for (int b = 40; b < 48; b++) {
        g_assert_cmphex(femu_sdc_read(c, buf, b, &b0, &b1), ==,
                        NVME_UNRECOVERED_READ);
    }

    /* sp and sq: one page per Write, in order, then each block once */
    for (int i = 0; i < 2; i++) {
        for (int p = 0; p < 40; p++) {
            femu_lie_page(&d[1 + i].c, buf, p, 0xc0, false);
        }
        for (int b = 0; b < 320; b++) {
            sc[i][b] = femu_sdc_read(&d[1 + i].c, buf, b, &b0, &b1);
        }
    }
    for (int b = 0; b < 320; b++) {
        if (b / 8 == 10) {
            g_assert_cmphex(sc[0][b], ==, NVME_UNRECOVERED_READ);
            continue;
        }
        g_assert_cmphex(sc[0][b], ==, sc[1][b]);
        later += b >= 88 && sc[1][b];
    }
    /* the seed puts a flip after page 10, so the compare can fail */
    g_assert_cmpint(later, >, 0);
    /* sq page 10: one install, so one flip at most */
    for (int b = 80; b < 88; b++) {
        if (sc[1][b]) {
            g_assert_cmpint(flip, ==, -1);
            flip = b;
        }
    }
    want = g_strdup_printf("1<0 l1 m11 sched-cmd sdc select selected 80+8; "
                           "2<1 l1 m11 sched-cmd sdc apply done 80+8 "
                           "lost@83%s", flip < 0 ? "" : "; 3<2 l0 m0 prop "
                           "sdc apply superseded 80+8 flip@");
    if (flip >= 0) {
        g_autofree char *at = g_strdup_printf("%s%d", want, flip);

        g_free(want);
        want = g_steal_pointer(&at);
    }
    recs = femu_cmd_recs(qts, "sp");
    g_test_message("sp records: %s", recs);
    g_assert_cmpstr(recs, ==, want);
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/* one block of namespace @nsid: the status of its Read */
static uint16_t femu_cmd_read_one(FemuCtrlState *c, uint64_t buf,
                                  uint32_t nsid, uint64_t lba)
{
    NvmeRwCmd rw = { .opcode = NVME_CMD_READ, .nsid = cpu_to_le32(nsid),
                     .slba = cpu_to_le64(lba),
                     .dptr.prp1 = cpu_to_le64(buf) };

    return femu_io(c, (NvmeCmd *)&rw);
}

#define FEMU_CMD_SDC_NS FEMU_CMD_SDC ",namespaces=2,secsz=512," \
                        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80," \
                        "pls_per_lun=1,luns_per_ch=4,nchs=4"

/*
 * sdc on the second page of a two-page Write, and on a second namespace.
 * On device sb, Write 1 puts blocks 16 to 31 of namespace 1 in two page
 * installs, and its line flips block 27, in the second one. The first
 * Write of namespace 2 flips its block 13. A Write of blocks 8 to 15 of
 * namespace 1 stays clean. Device sk, the control, has its lines on
 * Write 9: every block reads back.
 *
 * Planted defects and the check that fails:
 *   the first install takes the override   sb block 16 or 27
 *   the override reaches another namespace sb namespace 1 block 13
 *   no override on namespace 2             sb namespace 2 block 13
 */
void femu_test_fsched_sdc_span(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-cmd-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "sk", 5, FEMU_CMD_SDC_NS,
          "@write#9 sdc kind=flip lba=27\n"
          "@write,ns=2#9 sdc kind=flip lba=13\n" },
        { "sb", 6, FEMU_CMD_SDC_NS,
          "@write#1 sdc kind=flip lba=27\n"
          "@write,ns=2#1 sdc kind=flip lba=13\n" },
    };
    QOSState *qs = femu_lie_boot_mode(dir, d, ARRAY_SIZE(d), data != NULL);
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 8192);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool on = i == 1;
        uint16_t bad = on ? NVME_UNRECOVERED_READ : NVME_SUCCESS;
        NvmeRwCmd rw = { .opcode = NVME_CMD_WRITE, .nsid = cpu_to_le32(1),
                         .slba = cpu_to_le64(16), .nlb = cpu_to_le16(15),
                         .dptr.prp1 = cpu_to_le64(buf),
                         .dptr.prp2 = cpu_to_le64(buf + 4096) };

        qtest_memset(qts, buf, 0xc1, 8192);
        g_assert_cmphex(femu_io(c, (NvmeCmd *)&rw), ==, NVME_SUCCESS);
        femu_power_write(c, buf, 2, 8, 8, 0xc2, false);
        femu_power_write(c, buf, 1, 8, 8, 0xc3, false);
        for (uint64_t b = 8; b < 32; b++) {
            g_assert_cmphex(femu_cmd_read_one(c, buf, 1, b), ==,
                            b == 27 ? bad : NVME_SUCCESS);
        }
        for (uint64_t b = 8; b < 16; b++) {
            g_assert_cmphex(femu_cmd_read_one(c, buf, 2, b), ==,
                            b == 13 ? bad : NVME_SUCCESS);
        }
    }
    femu_cmd_want(qts, "sk", "");
    femu_cmd_want(qts, "sb",
                  "1<0 l1 m1 sched-cmd sdc select selected 16+16; "
                  "2<1 l1 m1 sched-cmd sdc apply done 16+16 flip@27; "
                  "3<0 l2 m1 sched-cmd sdc select selected 8+8; "
                  "4<3 l2 m1 sched-cmd sdc apply done 8+8 flip@13");
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}
