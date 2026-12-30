/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-nossd.h"

/*
 * Properties kept only so old command lines still start. Each is set to a
 * value other than its default, and to its default in the control run.
 */
static const struct {
    const char *name;
    const char *other;
    const char *dflt;
} femu_ignored_props[] = {
    { "ms", "8", "16" },
    { "ms_max", "32", "64" },
    { "dlfeat", "0", "1" },
    { "trcbsy", "100", "0" },
    { "nr_thread", "8", "4" },
    { "time_slice", "1", "200000" },
    { "context_switch_time", "1", "200" },
};

/*
 * query-femu-memory: the backend, and the per-block bitmaps (util and
 * uncorrectable, 8 bytes per 64 blocks each) plus metadata of each
 * namespace, all of 512-byte blocks.
 */
static const struct {
    const char *opts;
    uint64_t backend;
    uint32_t nr_ns;
    uint64_t ns_other;          /* each namespace */
    uint64_t ns_values;         /* the key-value arena of each namespace */
} femu_mem_cases[] = {
    { "femu_mode=2,devsz_mb=64", 64 * MiB, 1, 2 * 16384, 0 },
    { "femu_mode=2,devsz_mb=64,meta=8,mc=3", 64 * MiB, 1,
      2 * 16384 + 131072 * 8, 0 },
    { "femu_mode=2,devsz_mb=64,namespaces=2", 64 * MiB, 2, 2 * 8192, 0 },
    { "femu_mode=5,devsz_mb=64", 0, 1, 2 * 16384, 64 * MiB },
};

void femu_test_memory(void *obj, void *data, QGuestAllocator *unused)
{
    for (unsigned i = 0; i < ARRAY_SIZE(femu_mem_cases); i++) {
        QTestState *qts = qtest_initf("-machine pc -nodefaults "
                                      "-device femu,addr=5,id=mem,%s",
                                      femu_mem_cases[i].opts);
        QDict *rsp = qtest_qmp(qts, "{'execute':'query-femu-memory'}");
        QDict *ret = qdict_get_qdict(rsp, "return");
        QList *owners = qdict_get_qlist(ret, "owners");
        QList *nss = qdict_get_qlist(ret, "namespaces");
        const QListEntry *e;
        uint32_t seen_ns = 0;
        uint32_t seen_ctrl = 0;
        uint32_t seen_ftl = 0;
        uint64_t total = 0;

        g_assert_cmpstr(qdict_get_str(ret, "path"), ==,
                        "/machine/peripheral/mem");
        g_assert_false(qdict_get_bool(ret, "backend-pinned") &&
                       !femu_mem_cases[i].backend);
        QLIST_FOREACH_ENTRY(owners, e) {
            QDict *o = qobject_to(QDict, qlist_entry_obj(e));
            const char *kind = qdict_get_str(o, "kind");

            /*
             * A key-value namespace has an FTL with no block L2P: its
             * mapping is the reverse map, 8 bytes per page of the default
             * 16 GiB geometry.
             */
            if (!strcmp(kind, "ftl")) {
                g_assert_cmpuint(femu_mem_cases[i].ns_values, >, 0);
                g_assert_cmpuint(qdict_get_int(o, "mapping"), ==,
                                 16 * GiB / 4096 * 8);
                g_assert_cmpuint(qdict_get_int(o, "media"), >, 0);
                seen_ftl++;
                continue;
            }
            total += qdict_get_int(o, "backend") + qdict_get_int(o, "other");
            if (!strcmp(kind, "controller")) {
                seen_ctrl++;
                g_assert_cmpstr(qdict_get_str(o, "id"), ==,
                                "/machine/peripheral/mem");
                g_assert_cmpuint(qdict_get_int(o, "backend"), ==,
                                 femu_mem_cases[i].backend);
            } else {
                g_assert_cmpstr(kind, ==, "namespace");
                g_assert_cmpuint(qdict_get_int(o, "backend"), ==, 0);
                g_assert_cmpuint(qdict_get_int(o, "other"), ==,
                                 femu_mem_cases[i].ns_other);
                g_assert_cmpuint(qdict_get_int(o, "values"), ==,
                                 femu_mem_cases[i].ns_values);
                /* a key-value namespace has a key table, the others none */
                g_assert_true(!!qdict_get_int(o, "index") ==
                              !!femu_mem_cases[i].ns_values);
                seen_ns++;
            }
        }
        g_assert_cmpuint(seen_ctrl, ==, 1);
        g_assert_cmpuint(seen_ftl, ==, !!femu_mem_cases[i].ns_values);
        g_assert_cmpuint(seen_ns, ==, femu_mem_cases[i].nr_ns);
        g_assert_cmpuint(total, ==, femu_mem_cases[i].backend +
                         femu_mem_cases[i].nr_ns * femu_mem_cases[i].ns_other);
        g_assert_cmpuint(qlist_size(nss), ==, femu_mem_cases[i].nr_ns);
        QLIST_FOREACH_ENTRY(nss, e) {
            QDict *ns = qobject_to(QDict, qlist_entry_obj(e));
            g_autofree char *id = g_strdup_printf(
                "/machine/peripheral/mem/ns%" PRId64,
                qdict_get_int(ns, "nsid"));
            QList *ids = qdict_get_qlist(ns, "owners");
            const QListEntry *ie;
            bool has_ns = false;
            bool has_ctrl = false;
            bool has_ftl = false;

            g_assert_true(qdict_get_bool(ns, "attached"));
            QLIST_FOREACH_ENTRY(ids, ie) {
                const char *s = qstring_get_str(qobject_to(QString,
                                                qlist_entry_obj(ie)));

                has_ns |= !strcmp(s, id);
                has_ctrl |= !strcmp(s, "/machine/peripheral/mem");
                has_ftl |= !!strstr(s, "/ftl");
            }
            g_assert_true(has_ns);
            /* the backend owner, for a namespace with a backend slice */
            g_assert_true(has_ctrl == !!femu_mem_cases[i].backend);
            g_assert_true(has_ftl == !!femu_mem_cases[i].ns_values);
            g_assert_cmpuint(qlist_size(ids), ==, 1 + has_ctrl + has_ftl);
        }
        qobject_unref(rsp);

        rsp = qtest_qmp(qts, "{'execute':'query-femu-memory','arguments':{"
                        "'path':'/machine/peripheral/none'}}");
        g_assert_true(qdict_haskey(rsp, "error"));
        qobject_unref(rsp);
        qtest_quit(qts);
    }
}

/*
 * The subsystem takes its FDP units and handles in one sum before it
 * allocates. A joining controller of shared storage allocates nothing.
 */
void femu_test_mem_limit_subsys(void *obj, void *data,
                                QGuestAllocator *unused)
{
    QTestState *qts = qtest_init("-machine pc -nodefaults "
        "-device femu-subsys,id=sh,nqn=sh,ns_mgmt=on "
        "-device femu,addr=5,id=a,femu_mode=2,devsz_mb=16,subsys=sh "
        "-device femu,addr=6,id=b,femu_mode=2,devsz_mb=16,subsys=sh");
    const char *qemu = g_getenv("QTEST_QEMU_BINARY");
    g_autofree char *line = NULL;
    g_autofree char *err = NULL;
    g_auto(GStrv) argv = NULL;
    uint64_t sub = 0;
    int status = -1;

    g_assert_cmpuint(femu_mem_taken(qts, "a"), >=, 16 * MiB);
    g_assert_cmpuint(femu_mem_taken(qts, "b"), ==, 0);
    qtest_quit(qts);

    /* 4 handles of 2 groups of 128 units: read the sum, then one less */
    qts = qtest_init("-machine pc -nodefaults "
        "-device femu-subsys,id=s1,nqn=s1,fdp=on,fdp.nruh=4,fdp.nrg=2 "
        "-device femu,addr=5,id=f," FEMU_FDP_REFUSE ",secs_per_pg=8,"
        "lba_index=3,subsys=s1");
    femu_mem_total(qts, "f", &sub);
    g_assert_cmpuint(sub, >, 0);
    g_assert_cmpuint(femu_mem_taken(qts, "s1"), ==, sub);
    qtest_quit(qts);

    line = g_strdup_printf("%s -machine pc -accel qtest -nodefaults "
                           "-display none -device femu-subsys,id=s1,nqn=s1,"
                           "fdp=on,fdp.nruh=4,fdp.nrg=2,mem_limit=%" PRIu64,
                           qemu, sub - 1);
    g_assert_true(g_shell_parse_argv(line, NULL, &argv, NULL));
    g_assert_true(g_spawn_sync(NULL, argv, NULL,
                               G_SPAWN_STDOUT_TO_DEV_NULL, NULL, NULL,
                               NULL, &err, &status, NULL));
    g_assert_false(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    if (!strstr(err, "femu-subsys: memory limit")) {
        g_test_message("%s", err);
        g_assert_not_reached();
    }
}

/*
 * The optional parts of an FTL, each against the same FTL without it, on
 * the 4-LUN geometry above (384 pages, 49 logical blocks with the one past
 * the end). The slot structs are 24 bytes: two uint64_t and their bools,
 * padded. A hash entry is an int32_t. Sizes are for x86-64.
 */
void femu_test_memory_parts(void *obj, void *data,
                            QGuestAllocator *unused)
{
    static const struct {
        const char *base;
        const char *with;
        uint64_t add[3];        /* mapping, media, other */
        const char *geo;        /* NULL: FEMU_MEM_FTL */
    } cases[] = {
        /* read cache of 1 MiB: 256 slots and a hash of 1024 */
        { "", ",read_cache_mb=1", { 0, 0, 256 * 24 + 1024 * 4 } },
        /* RAIN over 4 dies: 4 failure ids and a 4 x 3 rank matrix */
        { "", ",rain_parity=1", { 0, 4 * 4 + 4 * 3 * 4, 0 } },
        /* a durable slot per buffer page */
        { ",buffer_size=16,power_loss=on",
          ",buffer_size=16,power_loss=on,durable_at_done=on",
          { 0, 0, 16 * 8 } },
        /*
         * DFTL with a 1 MiB cache: 256 slots and a hash of 1024, and one
         * translation page of 512 LPNs (32 bytes and two one-word bitmaps)
         */
        { "", ",mapping=dftl,mapping_cache_mb=1",
          { 256 * 24 + 1024 * 4 + 32 + 2 * 8, 0, 0 }, FEMU_MEM_FTL13 },
        /* hybrid: 80-byte state, 16 logs of 24 bytes, 49 blocks of 12 */
        { "", ",mapping=hybrid", { 80 + 16 * 24 + 49 * 12, 0, 0 } },
        /* FAST: 96-byte state, 49 dirty flags, 4096 dirty block ids */
        { "", ",mapping=fast", { 96 + 49 + 4096 * 8, 0, 0 } },
        /* a 72-byte statistics entry per die */
        { "", ",die_stats=on", { 0, 4 * 72, 0 } },
        /*
         * two namespace slices of one shared FTL: an offset, 3 counters
         * and 3 query-stats copies
         */
        { "", ",namespaces=2,shared_ftl=on", { 0, 0, 2 * (32 + 24) } },
    };

    for (unsigned i = 0; i < ARRAY_SIZE(cases); i++) {
        const char *geo = cases[i].geo ?: FEMU_MEM_FTL;
        g_autofree char *a = g_strdup_printf("%s%s", geo, cases[i].base);
        g_autofree char *b = g_strdup_printf("%s%s", geo, cases[i].with);
        uint64_t without[3];
        uint64_t with[3];

        femu_mem_ftl_bytes(a, without);
        femu_mem_ftl_bytes(b, with);
        for (int c = 0; c < 3; c++) {
            g_test_message("%s: category %d %" PRIu64 " -> %" PRIu64,
                           cases[i].with, c, without[c], with[c]);
            g_assert_cmpuint(with[c] - without[c], ==, cases[i].add[c]);
        }
    }
}

void femu_test_ignored_props(void *obj, void *data,
                             QGuestAllocator *unused)
{
    g_autoptr(GString) other = g_string_new("");
    g_autoptr(GString) dflt = g_string_new("");
    g_autofree char *warned = NULL;
    g_autofree char *quiet = NULL;
    unsigned i;

    for (i = 0; i < ARRAY_SIZE(femu_ignored_props); i++) {
        g_string_append_printf(other, ",%s=%s", femu_ignored_props[i].name,
                               femu_ignored_props[i].other);
        g_string_append_printf(dflt, ",%s=%s", femu_ignored_props[i].name,
                               femu_ignored_props[i].dflt);
    }

    warned = femu_realize_stderr(other->str);
    quiet = femu_realize_stderr(dflt->str);
    for (i = 0; i < ARRAY_SIZE(femu_ignored_props); i++) {
        const char *name = femu_ignored_props[i].name;
        g_autofree char *needle =
            g_strdup_printf("femu: %s has no effect", name);
        const char *hit = strstr(warned, needle);

        g_assert_nonnull(hit);
        g_assert_null(strstr(hit + 1, needle));
        g_assert_null(strstr(quiet, needle));
    }
    g_assert_null(strstr(quiet, "has no effect"));
}

void femu_test_doc_examples(void *obj, void *data,
                            QGuestAllocator *unused)
{
    const char *path = g_getenv("FEMU_DOC_EXAMPLES");
    g_autofree char *text = NULL;
    g_auto(GStrv) lines = NULL;
    int ran = 0;
    int i;

    if (!path) {
        g_test_skip("FEMU_DOC_EXAMPLES is not set; "
                    "hw/femu/scripts/check-doc-examples.py sets it");
        return;
    }
    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    lines = g_strsplit(text, "\n", -1);
    for (i = 0; lines[i]; i++) {
        g_auto(GStrv) f = g_strsplit(lines[i], "\t", 3);

        if (!lines[i][0]) {
            continue;
        }
        g_assert_cmpint(g_strv_length(f), ==, 3);
        femu_doc_example(f[0], f[1], f[2]);
        ran++;
    }
    /* an empty list must not pass as if every example had run */
    g_assert_cmpint(ran, >, 0);
}
#define FEMU_LOG_MI_EFFECTS     0x13
#define FEMU_FID_SCOPE_CTRL     0x2

/*
 * LID 12h and 13h are listed in LID 00h and answer. 12h is built from the
 * check Get Features uses, so the two agree on every identifier; 13h is all
 * zero because there is no NVMe-MI Send or Receive.
 */
void femu_test_fid_effects(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint32_t lids[256], fis[256];
    g_autofree uint8_t *mi = g_malloc(4096);
    uint64_t buf;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);

    g_assert_cmpint(femu_get_log_csi(&c, FEMU_LOG_SUPPORTED, 0, buf,
                                     sizeof(lids), 0), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, lids, sizeof(lids));
    g_assert_cmpint(le32_to_cpu(lids[FEMU_LOG_FID_EFFECTS]) & FEMU_LIDS_LSUPP,
                    ==, FEMU_LIDS_LSUPP);
    g_assert_cmpint(le32_to_cpu(lids[FEMU_LOG_MI_EFFECTS]) & FEMU_LIDS_LSUPP,
                    ==, FEMU_LIDS_LSUPP);

    g_assert_cmpint(femu_get_log_csi(&c, FEMU_LOG_FID_EFFECTS, 0, buf,
                                     sizeof(fis), 0), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, fis, sizeof(fis));
    femu_check_fid_effects(&c, fis);
    g_assert_cmphex(FEMU_FID_FSP(le32_to_cpu(fis[NVME_ARBITRATION])), ==,
                    FEMU_FID_SCOPE_CTRL);
    g_assert_cmphex(FEMU_FID_FSP(le32_to_cpu(fis[NVME_LBA_RANGE_TYPE])), ==,
                    FEMU_FID_SCOPE_NS);
    g_assert_cmphex(le32_to_cpu(fis[FEMU_FEAT_KV_CONFIG]), ==, 0);
    g_assert_cmphex(le32_to_cpu(fis[FEMU_FEAT_FDP]), ==, 0);
    g_assert_cmphex(le32_to_cpu(fis[FEMU_FEAT_FDP_EVENTS]), ==, 0);
    /* no volatile write cache without vwc=1 */
    g_assert_cmphex(le32_to_cpu(fis[NVME_VOLATILE_WRITE_CACHE]), ==, 0);
    g_assert_cmpint(femu_get_log_csi(&c, FEMU_LOG_FID_EFFECTS, 0, buf, 64,
                                     sizeof(fis)), ==, NVME_INVALID_FIELD);

    qtest_memset(qts, buf, 0xa5, 4096);
    g_assert_cmpint(femu_get_log_csi(&c, FEMU_LOG_MI_EFFECTS, 0, buf, 4096,
                                     0), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, mi, 4096);
    for (i = 0; i < 4096; i++) {
        g_assert_cmpint(mi[i], ==, 0);
    }
    g_assert_cmpint(femu_get_log_csi(&c, FEMU_LOG_MI_EFFECTS, 0, buf, 64,
                                     4096), ==, NVME_INVALID_FIELD);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * CC.CSS values CAP.CSS does not offer are reserved (Base 2.3, Figure 41), so
 * enabling with one fails the controller instead of bringing it up; a reset
 * then recovers it, and the NVM command set still comes up.
 */
void femu_test_cc_css(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint32_t csts = 0;
    uint64_t cap;
    uint8_t cap_css;
    int css, waited, refused = 0;

    c.pdev = &femu->dev;
    c.alloc = alloc;
    femu_queue_init(&c, &c.admin, 0);
    qpci_device_enable(c.pdev);
    c.bar = qpci_iomap(c.pdev, 0, NULL);
    cap = qpci_io_readq(c.pdev, c.bar, 0x0);
    cap_css = (cap >> 37) & 0xff;
    g_assert_cmphex(cap_css & 0x1, ==, 0x1);

    for (css = 0; css < 8; css++) {
        uint32_t want = cap_css & (1 << css) ? NVME_CSTS_READY
                                              : NVME_CSTS_FAILED;

        qpci_io_writel(c.pdev, c.bar, 0x24,
                       ((FEMU_QSIZE - 1) << 16) | (FEMU_QSIZE - 1));
        qpci_io_writeq(c.pdev, c.bar, 0x28, c.admin.sq_addr);
        qpci_io_writeq(c.pdev, c.bar, 0x30, c.admin.cq_addr);
        qpci_io_writel(c.pdev, c.bar, 0x14,
                       (6 << 16) | (4 << 20) | (css << 4) | 1);
        for (waited = 0; waited < FEMU_POLL_LIMIT_MS; waited++) {
            csts = qpci_io_readl(c.pdev, c.bar, 0x1c);
            if (csts & (NVME_CSTS_READY | NVME_CSTS_FAILED)) {
                break;
            }
            g_usleep(1000);
        }
        g_assert_cmphex(csts & (NVME_CSTS_READY | NVME_CSTS_FAILED), ==, want);
        refused += want == NVME_CSTS_FAILED;

        qpci_io_writel(c.pdev, c.bar, 0x14, 0);
        for (waited = 0; waited < FEMU_POLL_LIMIT_MS; waited++) {
            csts = qpci_io_readl(c.pdev, c.bar, 0x1c);
            if (!(csts & (NVME_CSTS_READY | NVME_CSTS_FAILED))) {
                break;
            }
            g_usleep(1000);
        }
        g_assert_cmphex(csts & (NVME_CSTS_READY | NVME_CSTS_FAILED), ==, 0);
    }
    /* 001b to 101b are reserved whatever CAP.CSS says */
    g_assert_cmpint(refused, >=, 5);

    femu_queue_free(&c, &c.admin);
    qpci_iounmap(c.pdev, c.bar);
}

/*
 * PRPs are used for every admin command over PCIe (Base 2.3, Figure 91), so an
 * admin command naming SGLs in PSDT is an invalid field, whether or not it
 * moves data.
 */
void femu_test_admin_psdt(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf;
    NvmeCmd cmd;
    int psdt;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);

    for (psdt = 1; psdt < 4; psdt++) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_IDENTIFY;
        cmd.flags = psdt << 6;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(1);
        g_assert_cmphex(femu_admin(&c, &cmd), ==,
                        NVME_INVALID_FIELD | NVME_DNR);

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_GET_FEATURES;
        cmd.flags = psdt << 6;
        cmd.cdw10 = cpu_to_le32(NVME_NUMBER_OF_QUEUES);
        g_assert_cmphex(femu_admin(&c, &cmd), ==,
                        NVME_INVALID_FIELD | NVME_DNR);
    }
    /* the same commands with PRPs still work */
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * A Compare that miscompares and a read of a block made uncorrectable fail
 * the same way if retried, so every such completion carries DNR (Base 2.3,
 * Figure 100), on Read, Verify, Copy and Compare alike.
 */
void femu_test_media_dnr(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t stride, buf, list;
    uint64_t slba[1];
    uint16_t nlb[1];
    NvmeCmd cmd;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    stride = FEMU_DATA_SIZE / c.lba_size;
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    list = guest_alloc(alloc, 4096);

    /* a miscompare */
    qtest_memset(qts, buf, 0x5a, FEMU_DATA_SIZE);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 0, buf), ==, NVME_SUCCESS);
    qtest_memset(qts, buf, 0xa5, FEMU_DATA_SIZE);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_COMPARE, 0, buf), ==,
                    NVME_CMP_FAILURE | NVME_DNR);

    /* an uncorrectable block, read three ways */
    g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE_UNCOR, stride, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, stride, buf), ==,
                    NVME_UNRECOVERED_READ | NVME_DNR);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_VERIFY, stride, 0), ==,
                    NVME_UNRECOVERED_READ | NVME_DNR);

    slba[0] = stride;
    nlb[0] = 1;
    qtest_memset(qts, list, 0, 4096);
    qtest_writeq(qts, list + 8, slba[0]);
    qtest_writew(qts, list + 16, nlb[0] - 1);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = FEMU_CMD_COPY;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(list);
    cmd.cdw10 = cpu_to_le32(4 * stride);
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmphex(femu_complete(&c, &c.io, NULL, NULL), ==,
                    NVME_UNRECOVERED_READ | NVME_DNR);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * FRMW reports one firmware slot, read-only, matching the firmware log, which
 * fills slot 1 only, and the firmware commands, which are not offered.
 */
void femu_test_frmw(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint8_t log[64];
    uint64_t buf;
    uint8_t frmw;
    int slot, i;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);

    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    frmw = qtest_readb(qts, buf + FEMU_ID_FRMW);
    g_assert_cmpint((frmw >> 1) & 0x7, ==, 1);
    g_assert_cmpint(frmw & 0x1, ==, 1);
    g_assert_cmpint(qtest_readw(qts, buf + 256) & NVME_OACS_FW, ==, 0);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_FW_SLOT_INFO, buf,
                                         sizeof(log), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, log, sizeof(log));
    g_assert_cmpint(log[0] & 0x7, ==, 1);
    g_assert_cmpint(log[8], !=, 0);
    for (slot = 2; slot <= 7; slot++) {
        for (i = 0; i < 8; i++) {
            g_assert_cmpint(log[slot * 8 + i], ==, 0);
        }
    }

    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * rain_read_only refusals, each against a device that realizes without the
 * one change. "failed_die": 21 lines, 1 forced GC line, 16 usable; die 1
 * failed from the start leaves cap 16 * 16 = 256, the namespace: spare 0.
 */
void femu_test_rain_ro_refused(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const struct {
        const char *opts;
        const char *msg;
        const char *mode;
        const char *ro;
    } cases[] = {
        { "'rain_parity':1,'mdts':4,'blks_per_pl':44", NULL },
        /* NoSSD: no FTL holds the reserve */
        { "'rain_parity':1,'mdts':4,'blks_per_pl':44",
          "not supported with a mode other than bbssd", "2" },
        { "'rain_parity':0,'mdts':4,'blks_per_pl':44", "needs rain_parity=1" },
        { "'rain_parity':1,'mdts':4,'eol_read_only':false,'blks_per_pl':44",
          "needs rain_parity=1 and eol_read_only=on" },
        { "'rain_parity':1,'mdts':4,'buffer_size':16,'blks_per_pl':44",
          "not supported with buffer_size" },
        { "'rain_parity':1,'mdts':4,'iu_pages':4,'blks_per_pl':44",
          "iu_pages above 1" },
        /* the wear model works with RAIN */
        { "'rain_parity':1,'mdts':4,'blk_pe_limit':9,'blks_per_pl':44", NULL },
        { "'rain_parity':1,'mdts':0,'blks_per_pl':44",
          "rain_read_only needs mdts" },
        { "'rain_parity':1,'mdts':4,'failed_die':1,'blks_per_pl':21",
          "failed_die leaves no spare" },
        { "'rain_parity':1,'mdts':4,'failed_die':1,'blks_per_pl':22", NULL },
        /* the wear end of life alone keeps the start check */
        { "'rain_parity':1,'mdts':4,'failed_die':1,'blk_pe_limit':9,"
          "'blks_per_pl':21",
          "failed_die leaves no spare", NULL, "false" },
        { "'rain_parity':1,'mdts':4,'failed_die':1,'blk_pe_limit':9,"
          "'blks_per_pl':22",
          NULL, NULL, "false" },
    };
    QDict *rsp;

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        const char *mode = cases[i].mode;
        const char *ro = cases[i].ro;
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'rro%d','addr':'%d','devsz_mb':1,"
            "'femu_mode':%s,'secsz':512,'secs_per_pg':8,'pgs_per_blk':8,"
            "'luns_per_ch':2,'nchs':2,'pls_per_lun':1,"
            "'rain_read_only':%s,%s}}", i, 5 + i, mode ?: "1",
            ro ? ro : "true", cases[i].opts);

        rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        if (!cases[i].msg) {
            g_assert_false(qdict_haskey(rsp, "error"));
        } else {
            const char *desc;

            g_assert_true(qdict_haskey(rsp, "error"));
            desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
            g_test_message("%s: %s", cases[i].opts, desc);
            g_assert_nonnull(strstr(desc, cases[i].msg));
        }
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

/* without the property: no ANA reporting, no log 0Ch */
void femu_test_ana_off(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 76) & 8, ==, 0);
    g_assert_cmpuint(qtest_readl(qts, buf + 344), ==, 0);
    g_assert_cmphex(femu_ana_log(&c, buf, false), ==, 0x109);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* without the property: no NWPC, no feature 84h */
void femu_test_ns_wp_off(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 531), ==, 0);
    g_assert_cmphex(femu_wp_set(&c, 1, 1), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FID_NS_WP, 0, 1, 0,
                                             NULL)), ==, NVME_INVALID_FIELD);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * NoSSD has no FTL thread: the poller reads to_ftl itself. x-cpl-hold 1
 * keeps two Writes there, and a Cancel of all namespaces defers both.
 * The firmware CPU model (fw_cpu_ns) sends NoSSD I/O through the rings;
 * without a model it can complete in the fetch sweep, with nothing left
 * for a Cancel to find.
 */
void femu_test_cancel_nossd(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint16_t cid[2];
    uint16_t sc[2];
    uint32_t res = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_cancel_hook(qts, "cancel", "x-cpl-hold", 1);
    /* one pattern: a shared buffer cannot change under the Writes */
    cid[0] = femu_cancel_rw(&c, buf, 1, 0, true, 0xe6);
    cid[1] = femu_cancel_rw(&c, buf, 1, 8, true, 0xe6);
    femu_cancel_wait_cpl(qts, "cancel", 2);
    g_assert_cmphex(femu_cancel(&c, NVME_NSID_BROADCAST, 0xffff, c.io.qid,
                                1, &res), ==, NVME_SUCCESS);
    g_assert_cmphex(res, ==, 2 << 16);
    femu_cancel_hook(qts, "cancel", "x-cpl-hold", 0);
    femu_cancel_reap(&c, 2, cid, sc, NULL);
    g_assert_cmphex(sc[0], ==, NVME_CMD_ABORT_REQ);
    g_assert_cmphex(sc[1], ==, NVME_CMD_ABORT_REQ);
    femu_power_read(&c, buf, 1, 0, 0xe6);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* without the property: one power state, no APST */
void femu_test_power_states_off(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 263), ==, 0);
    g_assert_cmpuint(qtest_readb(qts, buf + 265), ==, 0);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x0c, 0, 0, 0, NULL)), ==,
                    NVME_INVALID_FIELD);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* Without Namespace Management FEMU does not offer CNS 09h or 0Ah for NVM */
void femu_test_identify_fmt_off(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 0, 0x09, 0, buf), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmpint(femu_identify(&c, 0, 0x0a, 0, buf), ==,
                    NVME_INVALID_FIELD);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * Run a 90/10 skewed overwrite on a hot-added device and return the pages
 * collection copied over the measured window. Greedy victims, queue depth
 * 1, a fixed seed and no time-based maintenance keep the counts exact. Both
 * GC thresholds at 95% leave collection to the forced passes, so it starts
 * only when free lines run short, not at the first victim with two
 * invalid pages.
 */
static uint64_t femu_gcf_skew_run(QFemu *femu, QGuestAllocator *alloc,
                                  bool on, int slot)
{
    QTestState *qts = femu->dev.bus->qts;
    g_autofree char *id = g_strdup_printf("gcs%d", slot);
    g_autofree char *cmd = g_strdup_printf(
        "{'execute':'device_add','arguments':{'driver':'femu','id':'%s',"
        "'addr':'%d','devsz_mb':4,'femu_mode':1,'secsz':512,"
        "'secs_per_pg':8,'pgs_per_blk':16,'blks_per_pl':80,"
        "'pls_per_lun':1,'luns_per_ch':1,'nchs':1,'gc_thres_pcent':95,"
        "'gc_thres_pcent_high':95,'gc_frontier':%s}}",
        id, slot, on ? "true" : "false");
    QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
    uint64_t data = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t log = guest_alloc(alloc, 512);
    FemuCtrlState c = { 0 };
    QPCIDevice *pdev;
    uint32_t lcg = 777;
    uint64_t gc0 = 0;
    uint8_t page[512];

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(slot, 0));
    femu_enable(&c, pdev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, data, 0x6b, FEMU_DATA_SIZE);
    for (int i = 0; i < 1024; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, data)),
                        ==, NVME_SUCCESS);
    }
    for (int i = 0; i < 12288; i++) {
        uint32_t lpn;

        lcg = lcg * 1103515245u + 12345u;
        /* 90% of the writes go to the first 10% of the LPNs */
        lpn = ((lcg >> 8) % 10) ? (lcg >> 12) % 102 : (lcg >> 12) % 1024;
        if (i == 4096) {
            g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS,
                                                 log, sizeof(page), 0)), ==,
                            NVME_SUCCESS);
            qtest_memread(qts, log, page, sizeof(page));
            gc0 = ldq_le_p(page + 16);
        }
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8, data)),
                        ==, NVME_SUCCESS);
    }
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qpci_unplug_acpi_device_test(qts, id, slot);
    g_free(pdev);
    guest_free(alloc, log);
    guest_free(alloc, data);
    return ldq_le_p(page + 16) - gc0;
}

/*
 * On a skewed overwrite, keeping the cold pages collection copies apart
 * from hot host writes leaves fewer valid pages in later victims. This
 * pins the order for this workload; the counts are exact for it.
 */
void femu_test_gc_frontier_skew(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    uint64_t off = femu_gcf_skew_run(obj, alloc, false, 5);
    uint64_t on = femu_gcf_skew_run(obj, alloc, true, 6);

    g_test_message("gc pages copied: gc_frontier off %" PRIu64 ", on %" PRIu64,
                   off, on);
    g_assert_cmpuint(off, >, 0);
    g_assert_cmpuint(on, <, off);
}

/*
 * gc_bg_invalid_pcent: the least share of invalid pages in the victim of a
 * background pass. One channel, one LUN, 16 pages a line, 60 lines. The
 * fill writes the 768 pages of the namespace once: 48 full lines, and at
 * most 12 free lines, under the background threshold of 15 and above the
 * forced one of 3. Each overwrite of LPN k < 16 then makes one page of the
 * first line invalid, and a background attempt follows each command.
 *
 *   pcent   attempt takes the line at    copies    erases
 *   0       2 invalid (16 / 8)           14        1
 *   50      8 invalid (8 x 100 >= 800)   8         1
 *   100     16 invalid, no valid page    0         1
 *
 * Before that overwrite no page moves and no block is erased. With the
 * property at its default the runs for 50 and 100 fail at the second
 * overwrite: the 1/8 rule copies 14 pages where they expect none.
 */
void femu_test_gc_bg_invalid(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    int pcent = atoi(data);
    int take = pcent ? 16 * pcent / 100 : 2;
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 768; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    g_assert_cmpuint(femu_ftl_trace_field(qts, 4), ==, 0);
    g_assert_cmpuint(femu_ftl_trace_field(qts, 5), ==, 0);

    for (int k = 0; k < take; k++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, k * 8, buf)), ==,
                        NVME_SUCCESS);
        g_test_message("gc-bg-invalid %d: %d invalid, %" PRIu64 " copies, %"
                       PRIu64 " erases", pcent, k + 1,
                       femu_ftl_trace_field(qts, 4),
                       femu_ftl_trace_field(qts, 5));
        g_assert_cmpuint(femu_ftl_trace_field(qts, 4), ==,
                         k + 1 < take ? 0 : 16 - take);
        g_assert_cmpuint(femu_ftl_trace_field(qts, 5), ==,
                         k + 1 < take ? 0 : 1);
    }
    g_assert_cmpuint(femu_ftl_trace_field(qts, 2), ==, 768 + take);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * atomic_write_lbas in Identify Namespace: with @data "on" (N = 16), NSFEAT
 * bit 1, NAWUN 15, NAWUPF 0, NABSN 15, NABO 0, NABSPF 0. With it off, bit 1
 * is clear and every field is 0.
 */
void femu_test_atomic_identify(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool on = !strcmp(data, "on");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 24) & 0x2, ==, on ? 0x2 : 0);
    g_assert_cmpuint(qtest_readw(qts, buf + 34), ==, on ? 15 : 0);
    g_assert_cmpuint(qtest_readw(qts, buf + 36), ==, 0);
    g_assert_cmpuint(qtest_readw(qts, buf + 40), ==, on ? 15 : 0);
    g_assert_cmpuint(qtest_readw(qts, buf + 42), ==, 0);
    g_assert_cmpuint(qtest_readw(qts, buf + 44), ==, 0);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/* realize refuses a tier it cannot run, and says why */
void femu_test_tier_refused(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const struct {
        int mode;
        const char *opts;
        const char *msg;
    } cases[] = {
        { 1, "'nand_cell_type':3,'tier_mode':'cache','tier_static_mb':1",
          "tier_mode must be off, static or dynamic" },
        { 1, "'nand_cell_type':3,'tier_mode':'dynamic',"
          "'tier_full_policy':'through'", "tier_full_policy=through" },
        { 1, "'nand_cell_type':3,'tier_mode':'dynamic','tier_shrink_pct':100",
          "tier_shrink_pct must be 0 to 99" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'tier_idle_ms':10,'tier_lazy_pct':100",
          "tier_lazy_pct must be 0 to 99" },
        { 1, "'nand_cell_type':3,'tier_mode':'dynamic','pe_suspend':1,"
          "'buffer_size':64",
          "tier_mode=dynamic is not supported with pe_suspend with a write "
          "buffer" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'tier_full_policy':'concurrent'",
          "tier_full_policy must be direct or through" },
        { 1, "'tier_mode':'static','tier_static_mb':1",
          "needs nand_cell_type 2" },
        { 1, "'nand_cell_type':1,'tier_mode':'static','tier_static_mb':1",
          "needs nand_cell_type 2" },
        { 1, "'nand_cell_type':3,'tier_mode':'static'",
          "needs tier_static_mb above 0" },
        { 1, "'nand_cell_type':3,'tier_mode':'static',"
          "'tier_full_policy':'through'", "tier_full_policy=through" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'tier_pslc_read_ns':20000000000", "must be at most" },
        /* pe_suspend: only what the fold seals do not cover is refused */
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'pe_suspend':1,'subsys':'fdpsub'", "pe_suspend under FDP" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'pe_suspend':1,'buffer_size':64",
          "pe_suspend with a write buffer" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'pe_suspend':1,'mapping':'dftl'", "pe_suspend with mapping=dftl" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'pe_suspend':1,'die_parity':1", "pe_suspend with die_parity" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'ecc_step_ns':1000000", "ecc_step_ns" },
        { 3, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1",
          "a mode other than bbssd" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'mapping':'hybrid'", "a mapping other than page or dftl" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'hot_cold_sep':true", "hot_cold_sep" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'gc_pace':true", "gc_pace" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'gc_copyback':true", "gc_copyback" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'wl_spread':8", "wl_spread" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'read_reclaim_limit':8", "read_reclaim_limit" },
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':1,"
          "'namespaces':2", "more than one namespace" },
        /* 12 pool lines leave 18 x 192 pages, short of the 4096 exposed */
        { 1, "'nand_cell_type':3,'tier_mode':'static','tier_static_mb':3",
          "tier_static_mb pSLC pool" },
    };

    for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'tier-bad','addr':'5','devsz_mb':16,"
            "'femu_mode':%d,'secsz':512,'secs_per_pg':8,'pgs_per_blk':48,"
            "'blks_per_pl':32,'pls_per_lun':1,'luns_per_ch':2,'nchs':2,"
            "%s}}", cases[i].mode, cases[i].opts);
        QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        const char *desc;

        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("tier refused %s: %s", cases[i].opts, desc);
        g_assert_nonnull(strstr(desc, cases[i].msg));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

/*
 * Data pointer targets. A data pointer can name memory that is not guest
 * RAM: the controller memory buffer (CMB) of the same device, the CMB or
 * the registers of a second device, a ROM, or an address with no region.
 * These tests fix the status of each case and check which bytes move.
 *
 * The CMB is RAM, so the CMB of a peer is an accepted target: a transfer
 * into it is peer-to-peer DMA and moves the data. The registers of a peer
 * and an address with no region stay refused.
 *
 *  device A (addr 5): sgl=on, CMB   serves the commands
 *  device B (addr 6): CMB           a peer, never enabled
 *  device C (addr 7): no CMB        copies a short PRP transfer by itself
 *  device D (addr 8): bbssd         FEMU_DPT_MACHINE_BB only, media path
 *
 * Each test starts this machine itself, so the shared device line of the
 * other tests stays as it is.
 */
#define FEMU_DPT_MACHINE_OPTS(opts) \
    "-machine pc -m 128M -nodefaults " \
    "-device femu,id=dpt-a,addr=5,devsz_mb=16,femu_mode=2,sgl=on," \
    "cmbsz=0x400000,cmbloc=2,serial=dpt-a" opts " " \
    "-device femu,id=dpt-b,addr=6,devsz_mb=16,femu_mode=2," \
    "cmbsz=0x400000,cmbloc=2,serial=dpt-b " \
    "-device femu,id=dpt-c,addr=7,devsz_mb=16,femu_mode=2,serial=dpt-c"

#define FEMU_DPT_MACHINE FEMU_DPT_MACHINE_OPTS("")

/* the geometry of the bbssd in the fuzz-mode test */
#define FEMU_DPT_MACHINE_BB FEMU_DPT_MACHINE \
    " -device femu,id=dpt-d,addr=8,femu_mode=1,devsz_mb=1,secsz=512," \
    "secs_per_pg=8,pgs_per_blk=4,blks_per_pl=80,pls_per_lun=1," \
    "luns_per_ch=1,nchs=1,serial=dpt-d"

#define FEMU_DPT_PAGE       4096u
#define FEMU_DPT_GUARD      512u
/* the first address after the 128 MiB of RAM, and an address with no region */
#define FEMU_DPT_RAM_TOP    0x8000000ULL
#define FEMU_DPT_HOLE       (FEMU_DPT_RAM_TOP + 0x100000)
/* the BIOS image, as in pause-mmio */
#define FEMU_DPT_ROM        0xfffc0000ULL
#define FEMU_DPT_CMB_SIZE   0x400000ULL
/* the part of the namespace that the tests use: LBA 0 and up */
#define FEMU_DPT_NS_BYTES   (4 * FEMU_DPT_PAGE)
#define FEMU_DPT_NS_SEED    0x31
#define FEMU_DPT_NEW_SEED   0x5a
#define FEMU_DPT_GUARD_SEED 0xc5
/* values for AQA, ASQ and ACQ of the peer: a guard on its registers */
#define FEMU_DPT_AQA        0x000f000f
#define FEMU_DPT_ASQ        0x0000000001234000ULL
#define FEMU_DPT_ACQ        0x0000000005678000ULL

typedef struct FemuDpt {
    QOSState *qs;
    QTestState *qts;
    QPCIDevice *dev_a;
    QPCIDevice *dev_b;
    QPCIDevice *dev_c;
    FemuCtrlState a;
    QPCIBar own_cmb;
    QPCIBar peer_cmb;
    QPCIBar peer_regs;
    /* seven pages of RAM; ent[] names pages 1, 3 and 5 of them */
    uint64_t ram;
    uint64_t ent[3];
    uint64_t list;
    uint64_t scratch;
} FemuDpt;

/*
 * A target that every command must refuse. The CMB of a peer is RAM and
 * is not one: the tests check the data that moves into it.
 */
typedef struct FemuDptTarget {
    const char *name;
    uint64_t addr;
    /* the test can fill it and read it again */
    bool pattern;
} FemuDptTarget;

/* byte @off + i of the pattern @seed, so each page differs from the next */
static void femu_dpt_pattern(uint8_t *p, size_t len, uint8_t seed, size_t off)
{
    size_t i;

    for (i = 0; i < len; i++) {
        size_t pos = off + i;

        p[i] = seed ^ (uint8_t)pos ^ (uint8_t)(pos >> 8);
    }
}

static void femu_dpt_mem_put(FemuDpt *t, uint64_t addr, size_t len,
                             uint8_t seed, size_t off)
{
    g_autofree uint8_t *p = g_malloc(len);

    femu_dpt_pattern(p, len, seed, off);
    qtest_memwrite(t->qts, addr, p, len);
}

static void femu_dpt_mem_is(FemuDpt *t, uint64_t addr, size_t len,
                            uint8_t seed, size_t off)
{
    g_autofree uint8_t *want = g_malloc(len);
    g_autofree uint8_t *got = g_malloc(len);

    femu_dpt_pattern(want, len, seed, off);
    qtest_memread(t->qts, addr, got, len);
    g_assert_cmpmem(got, len, want, len);
}

/* a guard pattern in [addr, addr + len) and in 512 bytes on each side */
static void femu_dpt_guard_put(FemuDpt *t, uint64_t addr, uint32_t len)
{
    femu_dpt_mem_put(t, addr - FEMU_DPT_GUARD, len + 2 * FEMU_DPT_GUARD,
                     FEMU_DPT_GUARD_SEED, 0);
}

static void femu_dpt_guard_is(FemuDpt *t, uint64_t addr, uint32_t len)
{
    femu_dpt_mem_is(t, addr - FEMU_DPT_GUARD, len + 2 * FEMU_DPT_GUARD,
                    FEMU_DPT_GUARD_SEED, 0);
}

/* the peer is disabled and its queue registers hold what the test wrote */
static void femu_dpt_regs_is(FemuDpt *t)
{
    g_assert_cmphex(qpci_io_readl(t->dev_b, t->peer_regs, 0x14), ==, 0);
    g_assert_cmphex(qpci_io_readl(t->dev_b, t->peer_regs, 0x1c), ==, 0);
    g_assert_cmphex(qpci_io_readl(t->dev_b, t->peer_regs, 0x24), ==,
                    FEMU_DPT_AQA);
    g_assert_cmphex(qpci_io_readq(t->dev_b, t->peer_regs, 0x28), ==,
                    FEMU_DPT_ASQ);
    g_assert_cmphex(qpci_io_readq(t->dev_b, t->peer_regs, 0x30), ==,
                    FEMU_DPT_ACQ);
}

/*
 * One Read, Write or Compare of @len bytes at byte @off of namespace 1.
 * With @sgl the data pointer is that descriptor, else the PRP pair.
 */
static uint16_t femu_dpt_cmd(FemuCtrlState *c, uint8_t opcode, uint32_t off,
                             uint32_t len, uint64_t prp1, uint64_t prp2,
                             const NvmeSglDescriptor *sgl)
{
    NvmeRwCmd rw;

    memset(&rw, 0, sizeof(rw));
    rw.opcode = opcode;
    rw.nsid = cpu_to_le32(1);
    rw.slba = cpu_to_le64(off / c->lba_size);
    rw.nlb = cpu_to_le16(len / c->lba_size - 1);
    if (sgl) {
        rw.flags = 1 << 6;                  /* PSDT: SGL */
        memcpy(&rw.dptr.sgl, sgl, sizeof(*sgl));
    } else {
        rw.dptr.prp1 = cpu_to_le64(prp1);
        rw.dptr.prp2 = cpu_to_le64(prp2);
    }
    return femu_io(c, (NvmeCmd *)&rw);
}

/* fill the tested part of the namespace with the pattern @seed */
static void femu_dpt_ns_put(FemuDpt *t, FemuCtrlState *c, uint8_t seed)
{
    uint32_t off;

    for (off = 0; off < FEMU_DPT_NS_BYTES; off += FEMU_DPT_PAGE) {
        femu_dpt_mem_put(t, t->scratch, FEMU_DPT_PAGE, seed, off);
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, off, FEMU_DPT_PAGE,
                                     t->scratch, 0, NULL), ==, NVME_SUCCESS);
    }
}

/* bytes [off, off + len) of the namespace hold the pattern @seed */
static void femu_dpt_ns_is(FemuDpt *t, FemuCtrlState *c, uint32_t off,
                           uint32_t len, uint8_t seed)
{
    uint32_t end = off + len;

    for (; off < end; off += FEMU_DPT_PAGE) {
        qtest_memset(t->qts, t->scratch, 0, FEMU_DPT_PAGE);
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, off, FEMU_DPT_PAGE,
                                     t->scratch, 0, NULL), ==, NVME_SUCCESS);
        femu_dpt_mem_is(t, t->scratch, FEMU_DPT_PAGE, seed, off);
    }
}

static void femu_dpt_boot(FemuDpt *t, const char *machine)
{
    QGuestAllocator *alloc;
    int i;

    memset(t, 0, sizeof(*t));
    t->qs = qtest_pc_boot("%s", machine);
    t->qts = t->qs->qts;
    alloc = &t->qs->alloc;
    t->dev_a = qpci_device_find(t->qs->pcibus, QPCI_DEVFN(5, 0));
    t->dev_b = qpci_device_find(t->qs->pcibus, QPCI_DEVFN(6, 0));
    t->dev_c = qpci_device_find(t->qs->pcibus, QPCI_DEVFN(7, 0));
    g_assert_nonnull(t->dev_a);
    g_assert_nonnull(t->dev_b);
    g_assert_nonnull(t->dev_c);

    femu_enable(&t->a, t->dev_a, alloc);
    femu_create_io_queues(&t->a);
    t->own_cmb = qpci_iomap(t->dev_a, 2, NULL);

    /* the peer decodes its regions and stays disabled */
    qpci_device_enable(t->dev_b);
    t->peer_regs = qpci_iomap(t->dev_b, 0, NULL);
    t->peer_cmb = qpci_iomap(t->dev_b, 2, NULL);
    qpci_io_writel(t->dev_b, t->peer_regs, 0x24, FEMU_DPT_AQA);
    qpci_io_writeq(t->dev_b, t->peer_regs, 0x28, FEMU_DPT_ASQ);
    qpci_io_writeq(t->dev_b, t->peer_regs, 0x30, FEMU_DPT_ACQ);
    femu_dpt_regs_is(t);

    t->ram = guest_alloc(alloc, 7 * FEMU_DPT_PAGE);
    for (i = 0; i < ARRAY_SIZE(t->ent); i++) {
        t->ent[i] = t->ram + (2 * i + 1) * FEMU_DPT_PAGE;
    }
    t->list = guest_alloc(alloc, FEMU_DPT_PAGE);
    t->scratch = guest_alloc(alloc, FEMU_DPT_PAGE);
    g_assert_cmpuint(t->ram + 7 * FEMU_DPT_PAGE, <, FEMU_DPT_RAM_TOP);
    femu_dpt_ns_put(t, &t->a, FEMU_DPT_NS_SEED);
}

static void femu_dpt_start(FemuDpt *t)
{
    femu_dpt_boot(t, FEMU_DPT_MACHINE);
}

static void femu_dpt_stop(FemuDpt *t)
{
    guest_free(&t->qs->alloc, t->scratch);
    guest_free(&t->qs->alloc, t->list);
    guest_free(&t->qs->alloc, t->ram);
    femu_queue_free(&t->a, &t->a.io);
    femu_disable(&t->a);
    g_free(t->dev_c);
    g_free(t->dev_b);
    g_free(t->dev_a);
    qtest_pc_shutdown(t->qs);
}

/* the targets that are not memory: no RAM, no CMB */
#define FEMU_DPT_NR_TARGETS 2

static void femu_dpt_targets(FemuDpt *t,
                             FemuDptTarget tg[FEMU_DPT_NR_TARGETS])
{
    tg[0] = (FemuDptTarget) { "registers of the peer", t->peer_regs.addr,
                              false };
    tg[1] = (FemuDptTarget) { "no region", FEMU_DPT_HOLE, false };
}

/* a page in the CMB of the peer, and a second one for a list */
#define FEMU_DPT_PEER(t)      ((t)->peer_cmb.addr + FEMU_DPT_PAGE)
#define FEMU_DPT_PEER_LIST(t) ((t)->peer_cmb.addr + 3 * FEMU_DPT_PAGE)

/* the guard bytes on each side of [addr, addr + len) kept their pattern */
static void femu_dpt_around_is(FemuDpt *t, uint64_t addr, uint32_t len)
{
    femu_dpt_mem_is(t, addr - FEMU_DPT_GUARD, FEMU_DPT_GUARD,
                    FEMU_DPT_GUARD_SEED, 0);
    femu_dpt_mem_is(t, addr + len, FEMU_DPT_GUARD, FEMU_DPT_GUARD_SEED,
                    FEMU_DPT_GUARD + len);
}

static void femu_dpt_target_prep(FemuDpt *t, const FemuDptTarget *tg)
{
    g_test_message("target: %s", tg->name);
    if (tg->pattern) {
        femu_dpt_guard_put(t, tg->addr, FEMU_DPT_PAGE);
    }
}

/* no byte of the target changed, and no register of the peer */
static void femu_dpt_target_intact(FemuDpt *t, const FemuDptTarget *tg)
{
    if (tg->pattern) {
        femu_dpt_guard_is(t, tg->addr, FEMU_DPT_PAGE);
    }
    femu_dpt_regs_is(t);
}

/*
 * Read, Write and Compare of @len bytes each end with @sc, and the
 * namespace keeps its data. The caller checks the memory side.
 */
static void femu_dpt_refused(FemuDpt *t, FemuCtrlState *c, uint32_t len,
                             uint64_t prp1, uint64_t prp2,
                             const NvmeSglDescriptor *sgl, uint16_t sc)
{
    static const uint8_t ops[] = {
        NVME_CMD_READ, NVME_CMD_WRITE, NVME_CMD_COMPARE,
    };
    int i;

    for (i = 0; i < ARRAY_SIZE(ops); i++) {
        g_test_message("opcode 0x%x", ops[i]);
        g_assert_cmphex(femu_dpt_cmd(c, ops[i], 0, len, prp1, prp2, sgl),
                        ==, sc);
    }
    femu_dpt_ns_is(t, c, 0, FEMU_DPT_NS_BYTES, FEMU_DPT_NS_SEED);
}

/* an SGL data block descriptor */
static NvmeSglDescriptor femu_dpt_blk(uint64_t addr, uint32_t len)
{
    NvmeSglDescriptor d = { 0 };

    d.addr = cpu_to_le64(addr);
    d.len = cpu_to_le32(len);
    return d;
}

/*
 * Write @nr descriptors to @list and return a descriptor of @type
 * (Segment or Last Segment) that points at them.
 */
static NvmeSglDescriptor femu_dpt_seg(FemuDpt *t, uint64_t list,
                                      const NvmeSglDescriptor *d, int nr,
                                      uint8_t type)
{
    NvmeSglDescriptor s = { 0 };

    qtest_memwrite(t->qts, list, d, nr * sizeof(*d));
    s.addr = cpu_to_le64(list);
    s.len = cpu_to_le32(nr * sizeof(*d));
    s.type = type << 4;
    return s;
}

/* bytes [off, off + FEMU_DPT_PAGE) of the namespace equal @want */
static void femu_dpt_ns_equals(FemuDpt *t, FemuCtrlState *c, uint32_t off,
                               const uint8_t *want)
{
    uint8_t got[FEMU_DPT_PAGE];

    qtest_memset(t->qts, t->scratch, 0, FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, off, FEMU_DPT_PAGE,
                                 t->scratch, 0, NULL), ==, NVME_SUCCESS);
    qtest_memread(t->qts, t->scratch, got, sizeof(got));
    g_assert_cmpmem(got, sizeof(got), want, FEMU_DPT_PAGE);
}

/*
 * A ROM is a source and never a destination. A Read into it fails and
 * leaves it as it was; a Write from it stores its bytes, and a Compare
 * against those bytes then matches.
 */
static void femu_dpt_rom(FemuDpt *t, FemuCtrlState *c,
                         const NvmeSglDescriptor *sgl)
{
    uint8_t rom[FEMU_DPT_PAGE];
    uint8_t after[FEMU_DPT_PAGE];

    g_test_message("target: ROM");
    qtest_memread(t->qts, FEMU_DPT_ROM, rom, sizeof(rom));
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, FEMU_DPT_PAGE,
                                 FEMU_DPT_ROM, 0, sgl), ==,
                    NVME_DATA_TRAS_ERROR);
    qtest_memread(t->qts, FEMU_DPT_ROM, after, sizeof(after));
    g_assert_cmpmem(after, sizeof(after), rom, sizeof(rom));
    femu_dpt_ns_is(t, c, 0, FEMU_DPT_NS_BYTES, FEMU_DPT_NS_SEED);

    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, FEMU_DPT_PAGE,
                                 FEMU_DPT_ROM, 0, sgl), ==, NVME_SUCCESS);
    femu_dpt_ns_equals(t, c, 0, rom);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, FEMU_DPT_PAGE,
                                 FEMU_DPT_ROM, 0, sgl), ==, NVME_SUCCESS);
    femu_dpt_ns_put(t, c, FEMU_DPT_NS_SEED);
}

/*
 * One page between the namespace and @addr: a Read fills @addr byte for
 * byte, a Write stores it, and a Compare of equal data matches.
 */
static void femu_dpt_page_ok(FemuDpt *t, FemuCtrlState *c, uint64_t addr,
                             const NvmeSglDescriptor *sgl)
{
    femu_dpt_mem_put(t, addr, FEMU_DPT_PAGE, FEMU_DPT_GUARD_SEED, 0);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, FEMU_DPT_PAGE, addr, 0,
                                 sgl), ==, NVME_SUCCESS);
    femu_dpt_mem_is(t, addr, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, FEMU_DPT_PAGE, addr,
                                 0, sgl), ==, NVME_SUCCESS);

    femu_dpt_mem_put(t, addr, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED, 0);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, FEMU_DPT_PAGE, addr,
                                 0, sgl), ==, NVME_CMP_FAILURE);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, FEMU_DPT_PAGE, addr, 0,
                                 sgl), ==, NVME_SUCCESS);
    femu_dpt_ns_is(t, c, 0, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED);
    femu_dpt_ns_is(t, c, FEMU_DPT_PAGE, FEMU_DPT_NS_BYTES - FEMU_DPT_PAGE,
                   FEMU_DPT_NS_SEED);
    femu_dpt_ns_put(t, c, FEMU_DPT_NS_SEED);
}

/*
 * femu_dpt_page_ok() on the page FEMU_DPT_PEER(): peer-to-peer DMA moves
 * the data, and no byte next to the page or register of the peer changes.
 * @sgl, if set, names that page.
 */
static void femu_dpt_peer_ok(FemuDpt *t, FemuCtrlState *c,
                             const NvmeSglDescriptor *sgl)
{
    uint64_t peer = FEMU_DPT_PEER(t);

    g_test_message("target: CMB of the peer");
    femu_dpt_guard_put(t, peer, FEMU_DPT_PAGE);
    femu_dpt_page_ok(t, c, peer, sgl);
    femu_dpt_around_is(t, peer, FEMU_DPT_PAGE);
    femu_dpt_regs_is(t);
}

/*
 * Compare returns the status of the PRP mapper, as Read and Write do. It
 * returned Invalid Field for each mapper failure: a list page that cannot
 * be read is a Data Transfer Error, and an offset in PRP2 or in a list
 * pointer is PRP Offset Invalid.
 */
void femu_test_dma_target_compare_status(void *obj, void *data,
                                         QGuestAllocator *unused)
{
    static const uint8_t ops[] = { NVME_CMD_READ, NVME_CMD_COMPARE };
    FemuDptTarget tg[FEMU_DPT_NR_TARGETS];
    uint64_t peer_list;
    uint64_t ents[2];
    FemuDpt t;
    FemuCtrlState *c;
    int op;
    int i;

    femu_dpt_start(&t);
    c = &t.a;
    femu_dpt_targets(&t, tg);
    femu_dpt_mem_put(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);

    for (op = 0; op < ARRAY_SIZE(ops); op++) {
        g_test_message("opcode 0x%x", ops[op]);
        /* three pages: PRP2 is a list pointer, and the list is not RAM */
        for (i = 0; i < ARRAY_SIZE(tg); i++) {
            femu_dpt_target_prep(&t, &tg[i]);
            g_assert_cmphex(femu_dpt_cmd(c, ops[op], 0, 3 * FEMU_DPT_PAGE,
                                         t.ent[0], tg[i].addr, NULL), ==,
                            NVME_DATA_TRAS_ERROR);
            femu_dpt_target_intact(&t, &tg[i]);
        }
        /* a list pointer that does not name whole entries */
        g_assert_cmphex(femu_dpt_cmd(c, ops[op], 0, 3 * FEMU_DPT_PAGE,
                                     t.ent[0], t.list + 4, NULL), ==,
                        NVME_INVALID_PRP_OFFSET);
        /* two pages: PRP2 is data and must start a page */
        g_assert_cmphex(femu_dpt_cmd(c, ops[op], 0, 2 * FEMU_DPT_PAGE,
                                     t.ent[0], t.ent[1] + 8, NULL), ==,
                        NVME_INVALID_PRP_OFFSET);
        /* no pointer at all stays an invalid field */
        g_assert_cmphex(femu_dpt_cmd(c, ops[op], 0, FEMU_DPT_PAGE, 0, 0,
                                     NULL), ==, NVME_INVALID_FIELD);
    }

    /* three pages: the list lies in the CMB of the peer and is read */
    peer_list = FEMU_DPT_PEER_LIST(&t);
    femu_dpt_guard_put(&t, peer_list, sizeof(ents));
    ents[0] = cpu_to_le64(t.ent[1]);
    ents[1] = cpu_to_le64(t.ent[2]);
    qtest_memwrite(t.qts, peer_list, ents, sizeof(ents));
    for (op = 0; op < ARRAY_SIZE(ops); op++) {
        g_assert_cmphex(femu_dpt_cmd(c, ops[op], 0, 3 * FEMU_DPT_PAGE,
                                     t.ent[0], peer_list, NULL), ==,
                        NVME_SUCCESS);
    }
    for (i = 0; i < ARRAY_SIZE(t.ent); i++) {
        femu_dpt_mem_is(&t, t.ent[i], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED,
                        i * FEMU_DPT_PAGE);
    }
    femu_dpt_around_is(&t, peer_list, sizeof(ents));
    femu_dpt_regs_is(&t);

    /* control: a Compare with a good pointer reads the data */
    femu_dpt_mem_put(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, FEMU_DPT_PAGE,
                                 t.ent[0], 0, NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_put(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED, 0);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, FEMU_DPT_PAGE,
                                 t.ent[0], 0, NULL), ==, NVME_CMP_FAILURE);
    femu_dpt_ns_is(&t, c, 0, FEMU_DPT_NS_BYTES, FEMU_DPT_NS_SEED);

    femu_dpt_stop(&t);
}

/*
 * PRP1 alone, one page. RAM and the CMB of the peer work both ways, and a
 * ROM is a source only. The CMB of the same device is refused with Invalid
 * Field, as the media path takes no iovec. Each target that is not memory
 * gets Data Transfer Error, and no byte of it or of the namespace changes.
 */
void femu_test_dma_target_prp1(void *obj, void *data,
                               QGuestAllocator *unused)
{
    FemuDptTarget tg[FEMU_DPT_NR_TARGETS];
    FemuDptTarget own;
    FemuDpt t;
    int i;

    femu_dpt_start(&t);
    femu_dpt_targets(&t, tg);

    /* control: the same command form with RAM */
    femu_dpt_page_ok(&t, &t.a, t.ent[0], NULL);

    own = (FemuDptTarget) { "own CMB", t.own_cmb.addr + FEMU_DPT_PAGE,
                            true };
    femu_dpt_target_prep(&t, &own);
    femu_dpt_refused(&t, &t.a, FEMU_DPT_PAGE, own.addr, 0, NULL,
                     NVME_INVALID_FIELD);
    femu_dpt_target_intact(&t, &own);

    femu_dpt_peer_ok(&t, &t.a, NULL);

    for (i = 0; i < ARRAY_SIZE(tg); i++) {
        femu_dpt_target_prep(&t, &tg[i]);
        femu_dpt_refused(&t, &t.a, FEMU_DPT_PAGE, tg[i].addr, 0, NULL,
                         NVME_DATA_TRAS_ERROR);
        femu_dpt_target_intact(&t, &tg[i]);
    }

    femu_dpt_rom(&t, &t.a, NULL);
    femu_dpt_stop(&t);
}

/*
 * PRP2 and PRP lists. An entry after the first may name the CMB of the
 * same device, and so may the list page itself. The list page and any
 * entry may name the CMB of the peer. A refused list page moves nothing.
 * A failed Read fills earlier entries. A failed Write leaves media intact.
 */
void femu_test_dma_target_prp_list(void *obj, void *data,
                                   QGuestAllocator *unused)
{
    const uint32_t len3 = 3 * FEMU_DPT_PAGE;
    uint64_t own = 0;
    uint64_t own_list = 0;
    uint64_t low = FEMU_DPT_RAM_TOP - FEMU_DPT_PAGE;
    uint64_t ents[2];
    uint64_t peer;
    uint64_t peer_list;
    FemuDptTarget tg[FEMU_DPT_NR_TARGETS];
    FemuDpt t;
    FemuCtrlState *c;
    int i;

    femu_dpt_start(&t);
    c = &t.a;
    femu_dpt_targets(&t, tg);
    peer = FEMU_DPT_PEER(&t);
    peer_list = FEMU_DPT_PEER_LIST(&t);
    own = t.own_cmb.addr + FEMU_DPT_PAGE;
    own_list = t.own_cmb.addr + 2 * FEMU_DPT_PAGE;

    /* two pages: PRP1 in RAM, PRP2 in the own CMB */
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, 2 * FEMU_DPT_PAGE,
                                 t.ent[0], own, NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    femu_dpt_mem_is(&t, own, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED,
                    FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, 2 * FEMU_DPT_PAGE,
                                 t.ent[0], own, NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_put(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED, 0);
    femu_dpt_mem_put(&t, own, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED,
                     FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, 2 * FEMU_DPT_PAGE,
                                 t.ent[0], own, NULL), ==, NVME_SUCCESS);
    femu_dpt_ns_is(&t, c, 0, 2 * FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED);
    femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);

    /* two pages: PRP1 in the own CMB, PRP2 in RAM */
    femu_dpt_guard_put(&t, own, FEMU_DPT_PAGE);
    femu_dpt_refused(&t, c, 2 * FEMU_DPT_PAGE, own, t.ent[1], NULL,
                     NVME_INVALID_FIELD);
    femu_dpt_guard_is(&t, own, FEMU_DPT_PAGE);

    /* three pages: the list page lies in the own CMB */
    ents[0] = cpu_to_le64(t.ent[1]);
    ents[1] = cpu_to_le64(t.ent[2]);
    qtest_memwrite(t.qts, own_list, ents, sizeof(ents));
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, len3, t.ent[0],
                                 own_list, NULL), ==, NVME_SUCCESS);
    for (i = 0; i < 3; i++) {
        femu_dpt_mem_is(&t, t.ent[i], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED,
                        i * FEMU_DPT_PAGE);
    }
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, len3, t.ent[0],
                                 own_list, NULL), ==, NVME_SUCCESS);

    /* three pages: the list is in RAM and its last entry in the own CMB */
    ents[1] = cpu_to_le64(own);
    qtest_memwrite(t.qts, t.list, ents, sizeof(ents));
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, len3, t.ent[0],
                                 t.list, NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, own, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED,
                    2 * FEMU_DPT_PAGE);

    /* three pages: the list page lies in the CMB of the peer */
    femu_dpt_guard_put(&t, peer_list, sizeof(ents));
    ents[0] = cpu_to_le64(t.ent[1]);
    ents[1] = cpu_to_le64(t.ent[2]);
    qtest_memwrite(t.qts, peer_list, ents, sizeof(ents));
    for (i = 0; i < ARRAY_SIZE(t.ent); i++) {
        femu_dpt_mem_put(&t, t.ent[i], FEMU_DPT_PAGE, FEMU_DPT_GUARD_SEED, 0);
    }
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, len3, t.ent[0],
                                 peer_list, NULL), ==, NVME_SUCCESS);
    for (i = 0; i < ARRAY_SIZE(t.ent); i++) {
        femu_dpt_mem_is(&t, t.ent[i], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED,
                        i * FEMU_DPT_PAGE);
    }
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, len3, t.ent[0],
                                 peer_list, NULL), ==, NVME_SUCCESS);
    femu_dpt_around_is(&t, peer_list, sizeof(ents));

    /* three pages: the list is in RAM and its last entry in the peer CMB */
    femu_dpt_guard_put(&t, peer, FEMU_DPT_PAGE);
    ents[1] = cpu_to_le64(peer);
    qtest_memwrite(t.qts, t.list, ents, sizeof(ents));
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, len3, t.ent[0],
                                 t.list, NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    femu_dpt_mem_is(&t, t.ent[1], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED,
                    FEMU_DPT_PAGE);
    femu_dpt_mem_is(&t, peer, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED,
                    2 * FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, len3, t.ent[0],
                                 t.list, NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_put(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED, 0);
    femu_dpt_mem_put(&t, t.ent[1], FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED,
                     FEMU_DPT_PAGE);
    femu_dpt_mem_put(&t, peer, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED,
                     2 * FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, len3, t.ent[0],
                                 t.list, NULL), ==, NVME_SUCCESS);
    femu_dpt_ns_is(&t, c, 0, len3, FEMU_DPT_NEW_SEED);
    femu_dpt_ns_is(&t, c, len3, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED);
    femu_dpt_around_is(&t, peer, FEMU_DPT_PAGE);
    femu_dpt_regs_is(&t);
    femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);

    /* the list page is not memory: nothing moves */
    for (i = 0; i < ARRAY_SIZE(tg); i++) {
        femu_dpt_target_prep(&t, &tg[i]);
        femu_dpt_refused(&t, c, len3, t.ent[0], tg[i].addr, NULL,
                         NVME_DATA_TRAS_ERROR);
        femu_dpt_target_intact(&t, &tg[i]);
    }

    /* only a Read transfers the first two pages on a refused third */
    for (i = 0; i < ARRAY_SIZE(tg); i++) {
        femu_dpt_target_prep(&t, &tg[i]);
        ents[1] = cpu_to_le64(tg[i].addr);
        qtest_memwrite(t.qts, t.list, ents, sizeof(ents));

        femu_dpt_mem_put(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_GUARD_SEED, 0);
        femu_dpt_mem_put(&t, t.ent[1], FEMU_DPT_PAGE, FEMU_DPT_GUARD_SEED, 0);
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, len3, t.ent[0],
                                     t.list, NULL), ==, NVME_DATA_TRAS_ERROR);
        femu_dpt_mem_is(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
        femu_dpt_mem_is(&t, t.ent[1], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED,
                        FEMU_DPT_PAGE);
        /* equal data up to the refused entry */
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, len3,
                                     t.ent[0], t.list, NULL), ==,
                        NVME_DATA_TRAS_ERROR);

        femu_dpt_mem_put(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED, 0);
        femu_dpt_mem_put(&t, t.ent[1], FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED,
                         FEMU_DPT_PAGE);
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, len3, t.ent[0],
                                     t.list, NULL), ==, NVME_DATA_TRAS_ERROR);
        femu_dpt_ns_is(&t, c, 0, FEMU_DPT_NS_BYTES, FEMU_DPT_NS_SEED);
        femu_dpt_target_intact(&t, &tg[i]);
        femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);
    }

    /* two pages: the last page of RAM, then the first address after it */
    femu_dpt_mem_put(&t, low, FEMU_DPT_PAGE, FEMU_DPT_GUARD_SEED, 0);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, 2 * FEMU_DPT_PAGE, low,
                                 FEMU_DPT_RAM_TOP, NULL), ==,
                    NVME_DATA_TRAS_ERROR);
    femu_dpt_mem_is(&t, low, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    femu_dpt_mem_put(&t, low, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED, 0);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, 2 * FEMU_DPT_PAGE, low,
                                 FEMU_DPT_RAM_TOP, NULL), ==,
                    NVME_DATA_TRAS_ERROR);
    femu_dpt_ns_is(&t, c, 0, FEMU_DPT_NS_BYTES, FEMU_DPT_NS_SEED);

    femu_dpt_stop(&t);
}

/*
 * One SGL data block. RAM, the CMB of the same device and the CMB of the
 * peer all work, and a ROM is a source only. A block that is not memory,
 * or that runs past the end of a region, moves nothing: each part of a
 * block is checked before any part is copied.
 */
void femu_test_dma_target_sgl(void *obj, void *data,
                              QGuestAllocator *unused)
{
    NvmeSglDescriptor blk;
    FemuDptTarget tg[FEMU_DPT_NR_TARGETS];
    FemuDpt t;
    FemuCtrlState *c;
    uint64_t end;
    int i;

    femu_dpt_start(&t);
    c = &t.a;
    femu_dpt_targets(&t, tg);

    blk = femu_dpt_blk(t.ent[0], FEMU_DPT_PAGE);
    femu_dpt_page_ok(&t, c, t.ent[0], &blk);
    blk = femu_dpt_blk(t.own_cmb.addr + FEMU_DPT_PAGE, FEMU_DPT_PAGE);
    femu_dpt_page_ok(&t, c, t.own_cmb.addr + FEMU_DPT_PAGE, &blk);
    blk = femu_dpt_blk(FEMU_DPT_PEER(&t), FEMU_DPT_PAGE);
    femu_dpt_peer_ok(&t, c, &blk);

    for (i = 0; i < ARRAY_SIZE(tg); i++) {
        femu_dpt_target_prep(&t, &tg[i]);
        blk = femu_dpt_blk(tg[i].addr, FEMU_DPT_PAGE);
        femu_dpt_refused(&t, c, FEMU_DPT_PAGE, 0, 0, &blk,
                         NVME_DATA_TRAS_ERROR);
        femu_dpt_target_intact(&t, &tg[i]);
    }

    blk = femu_dpt_blk(FEMU_DPT_ROM, FEMU_DPT_PAGE);
    femu_dpt_rom(&t, c, &blk);

    /* half a page at the end of the own CMB, then past its end */
    end = t.own_cmb.addr + FEMU_DPT_CMB_SIZE;
    /*
     * A block that runs past the end of the own CMB is refused. The check
     * here needs no accessible RAM right after the CMB; when the peer CMB
     * follows, the own-CMB check still rejects the block first.
     */
    femu_dpt_mem_put(&t, end - FEMU_DPT_PAGE, FEMU_DPT_PAGE,
                     FEMU_DPT_GUARD_SEED, 0);
    blk = femu_dpt_blk(end - FEMU_DPT_PAGE / 2, FEMU_DPT_PAGE);
    femu_dpt_refused(&t, c, FEMU_DPT_PAGE, 0, 0, &blk, NVME_DATA_TRAS_ERROR);
    femu_dpt_mem_is(&t, end - FEMU_DPT_PAGE, FEMU_DPT_PAGE,
                    FEMU_DPT_GUARD_SEED, 0);

    /* half a page at the end of RAM, then the hole after it */
    end = FEMU_DPT_RAM_TOP;
    femu_dpt_mem_put(&t, end - FEMU_DPT_PAGE, FEMU_DPT_PAGE,
                     FEMU_DPT_GUARD_SEED, 0);
    blk = femu_dpt_blk(end - FEMU_DPT_PAGE / 2, FEMU_DPT_PAGE);
    femu_dpt_refused(&t, c, FEMU_DPT_PAGE, 0, 0, &blk, NVME_DATA_TRAS_ERROR);
    femu_dpt_mem_is(&t, end - FEMU_DPT_PAGE, FEMU_DPT_PAGE,
                    FEMU_DPT_GUARD_SEED, 0);

    femu_dpt_stop(&t);
}

/*
 * SGL segments. A list may lie in the CMB of the same device or of the
 * peer, and so may a data block. A list that is not memory fails the
 * command before any data moves, also when a Segment chains to it. A data
 * block outside memory fails the command. Only a Read transfers the
 * preceding block.
 */
void femu_test_dma_target_sgl_chain(void *obj, void *data,
                                    QGuestAllocator *unused)
{
    const uint32_t half = FEMU_DPT_PAGE / 2;
    NvmeSglDescriptor d[2];
    NvmeSglDescriptor seg;
    FemuDptTarget tg[FEMU_DPT_NR_TARGETS];
    FemuDpt t;
    FemuCtrlState *c;
    uint64_t own;
    uint64_t own_list;
    uint64_t peer;
    uint64_t peer_list;
    int i;

    femu_dpt_start(&t);
    c = &t.a;
    femu_dpt_targets(&t, tg);
    peer = FEMU_DPT_PEER(&t);
    peer_list = FEMU_DPT_PEER_LIST(&t);
    own = t.own_cmb.addr + FEMU_DPT_PAGE;
    own_list = t.own_cmb.addr + 2 * FEMU_DPT_PAGE;

    /* a last segment in RAM: half a page in RAM, half in the own CMB */
    d[0] = femu_dpt_blk(t.ent[0], half);
    d[1] = femu_dpt_blk(own, half);
    seg = femu_dpt_seg(&t, t.list, d, 2, NVME_SGL_DESCR_TYPE_LAST_SEGMENT);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, FEMU_DPT_PAGE, 0, 0,
                                 &seg), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, t.ent[0], half, FEMU_DPT_NS_SEED, 0);
    femu_dpt_mem_is(&t, own, half, FEMU_DPT_NS_SEED, half);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, FEMU_DPT_PAGE, 0, 0,
                                 &seg), ==, NVME_SUCCESS);
    femu_dpt_mem_put(&t, t.ent[0], half, FEMU_DPT_NEW_SEED, 0);
    femu_dpt_mem_put(&t, own, half, FEMU_DPT_NEW_SEED, half);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, FEMU_DPT_PAGE, 0, 0,
                                 &seg), ==, NVME_SUCCESS);
    femu_dpt_ns_is(&t, c, 0, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED);
    femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);

    /* a Segment in RAM chains to a last segment in the own CMB */
    d[0] = femu_dpt_blk(t.ent[1], half);
    seg = femu_dpt_seg(&t, own_list, d, 1, NVME_SGL_DESCR_TYPE_LAST_SEGMENT);
    d[0] = femu_dpt_blk(t.ent[0], half);
    d[1] = seg;
    seg = femu_dpt_seg(&t, t.list, d, 2, NVME_SGL_DESCR_TYPE_SEGMENT);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, FEMU_DPT_PAGE, 0, 0,
                                 &seg), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, t.ent[0], half, FEMU_DPT_NS_SEED, 0);
    femu_dpt_mem_is(&t, t.ent[1], half, FEMU_DPT_NS_SEED, half);

    /* a last segment in RAM: half a page in RAM, half in the peer CMB */
    femu_dpt_guard_put(&t, peer, half);
    d[0] = femu_dpt_blk(t.ent[0], half);
    d[1] = femu_dpt_blk(peer, half);
    seg = femu_dpt_seg(&t, t.list, d, 2, NVME_SGL_DESCR_TYPE_LAST_SEGMENT);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, FEMU_DPT_PAGE, 0, 0,
                                 &seg), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, t.ent[0], half, FEMU_DPT_NS_SEED, 0);
    femu_dpt_mem_is(&t, peer, half, FEMU_DPT_NS_SEED, half);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, FEMU_DPT_PAGE, 0, 0,
                                 &seg), ==, NVME_SUCCESS);
    femu_dpt_mem_put(&t, t.ent[0], half, FEMU_DPT_NEW_SEED, 0);
    femu_dpt_mem_put(&t, peer, half, FEMU_DPT_NEW_SEED, half);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, FEMU_DPT_PAGE, 0, 0,
                                 &seg), ==, NVME_SUCCESS);
    femu_dpt_ns_is(&t, c, 0, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED);
    femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);
    femu_dpt_around_is(&t, peer, half);

    /* a Segment in RAM chains to a last segment in the peer CMB */
    femu_dpt_guard_put(&t, peer_list, sizeof(d[0]));
    d[0] = femu_dpt_blk(t.ent[1], half);
    seg = femu_dpt_seg(&t, peer_list, d, 1,
                       NVME_SGL_DESCR_TYPE_LAST_SEGMENT);
    d[0] = femu_dpt_blk(t.ent[0], half);
    d[1] = seg;
    seg = femu_dpt_seg(&t, t.list, d, 2, NVME_SGL_DESCR_TYPE_SEGMENT);
    femu_dpt_mem_put(&t, t.ent[0], half, FEMU_DPT_GUARD_SEED, 0);
    femu_dpt_mem_put(&t, t.ent[1], half, FEMU_DPT_GUARD_SEED, 0);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, FEMU_DPT_PAGE, 0, 0,
                                 &seg), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, t.ent[0], half, FEMU_DPT_NS_SEED, 0);
    femu_dpt_mem_is(&t, t.ent[1], half, FEMU_DPT_NS_SEED, half);
    femu_dpt_around_is(&t, peer_list, sizeof(d[0]));

    /* the only list lies in the peer CMB */
    femu_dpt_guard_put(&t, peer_list, sizeof(d));
    d[0] = femu_dpt_blk(t.ent[0], half);
    d[1] = femu_dpt_blk(t.ent[1], half);
    seg = femu_dpt_seg(&t, peer_list, d, 2,
                       NVME_SGL_DESCR_TYPE_LAST_SEGMENT);
    femu_dpt_mem_put(&t, t.ent[0], half, FEMU_DPT_GUARD_SEED, 0);
    femu_dpt_mem_put(&t, t.ent[1], half, FEMU_DPT_GUARD_SEED, 0);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, FEMU_DPT_PAGE, 0, 0,
                                 &seg), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, t.ent[0], half, FEMU_DPT_NS_SEED, 0);
    femu_dpt_mem_is(&t, t.ent[1], half, FEMU_DPT_NS_SEED, half);
    femu_dpt_around_is(&t, peer_list, sizeof(d));
    femu_dpt_regs_is(&t);

    for (i = 0; i < ARRAY_SIZE(tg); i++) {
        /* the only list is not memory */
        femu_dpt_target_prep(&t, &tg[i]);
        seg = femu_dpt_blk(tg[i].addr, sizeof(d[0]));
        seg.type = NVME_SGL_DESCR_TYPE_LAST_SEGMENT << 4;
        femu_dpt_refused(&t, c, FEMU_DPT_PAGE, 0, 0, &seg,
                         NVME_DATA_TRAS_ERROR);
        femu_dpt_target_intact(&t, &tg[i]);

        /* a Segment in RAM chains to a list that is not memory */
        femu_dpt_mem_put(&t, t.ent[0], half, FEMU_DPT_GUARD_SEED, 0);
        d[0] = femu_dpt_blk(t.ent[0], half);
        d[1] = femu_dpt_blk(tg[i].addr, sizeof(d[0]));
        d[1].type = NVME_SGL_DESCR_TYPE_LAST_SEGMENT << 4;
        seg = femu_dpt_seg(&t, t.list, d, 2, NVME_SGL_DESCR_TYPE_SEGMENT);
        femu_dpt_refused(&t, c, FEMU_DPT_PAGE, 0, 0, &seg,
                         NVME_DATA_TRAS_ERROR);
        femu_dpt_mem_is(&t, t.ent[0], half, FEMU_DPT_GUARD_SEED, 0);
        femu_dpt_target_intact(&t, &tg[i]);

        /* only a Read transfers the first block on a refused second */
        femu_dpt_mem_put(&t, t.ent[0], half, FEMU_DPT_GUARD_SEED, 0);
        d[1] = femu_dpt_blk(tg[i].addr, half);
        seg = femu_dpt_seg(&t, t.list, d, 2,
                           NVME_SGL_DESCR_TYPE_LAST_SEGMENT);
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, FEMU_DPT_PAGE, 0,
                                     0, &seg), ==, NVME_DATA_TRAS_ERROR);
        femu_dpt_mem_is(&t, t.ent[0], half, FEMU_DPT_NS_SEED, 0);
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_COMPARE, 0, FEMU_DPT_PAGE,
                                     0, 0, &seg), ==, NVME_DATA_TRAS_ERROR);
        femu_dpt_mem_put(&t, t.ent[0], half, FEMU_DPT_NEW_SEED, 0);
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, FEMU_DPT_PAGE, 0,
                                     0, &seg), ==, NVME_DATA_TRAS_ERROR);
        femu_dpt_ns_is(&t, c, 0, FEMU_DPT_NS_BYTES, FEMU_DPT_NS_SEED);
        femu_dpt_target_intact(&t, &tg[i]);
        femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);
    }

    femu_dpt_stop(&t);
}

/*
 * Device C has no CMB, so a Read or Write of one or two pages takes the
 * short PRP path, which copies each page itself. The CMBs of A and B are
 * both peer memory here and take the data. A refused first page moves
 * nothing. Only a Read transfers the first page on a refused second.
 */
void femu_test_dma_target_single_prp(void *obj, void *data,
                                     QGuestAllocator *unused)
{
    static const uint8_t ops[] = { NVME_CMD_READ, NVME_CMD_WRITE };
    FemuCtrlState cs = { 0 };
    FemuCtrlState *c = &cs;
    FemuDptTarget tg[FEMU_DPT_NR_TARGETS];
    FemuDptTarget peer[2];
    FemuDpt t;
    int op;
    int i;

    femu_dpt_start(&t);
    femu_dpt_targets(&t, tg);
    peer[0] = (FemuDptTarget) { "CMB of device B", FEMU_DPT_PEER(&t), true };
    peer[1] = (FemuDptTarget) { "CMB of device A",
                                t.own_cmb.addr + FEMU_DPT_PAGE, true };
    femu_enable(c, t.dev_c, &t.qs->alloc);
    femu_create_io_queues(c);
    femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);

    /* control: RAM, one page and two pages */
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, 2 * FEMU_DPT_PAGE,
                                 t.ent[0], t.ent[1], NULL), ==,
                    NVME_SUCCESS);
    femu_dpt_mem_is(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    femu_dpt_mem_is(&t, t.ent[1], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED,
                    FEMU_DPT_PAGE);
    femu_dpt_mem_put(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED, 0);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, FEMU_DPT_PAGE,
                                 t.ent[0], 0, NULL), ==, NVME_SUCCESS);
    femu_dpt_ns_is(&t, c, 0, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED);
    femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);

    for (i = 0; i < ARRAY_SIZE(peer); i++) {
        g_test_message("target: %s", peer[i].name);
        femu_dpt_guard_put(&t, peer[i].addr, FEMU_DPT_PAGE);
        /* one page each way */
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, FEMU_DPT_PAGE,
                                     peer[i].addr, 0, NULL), ==,
                        NVME_SUCCESS);
        femu_dpt_mem_is(&t, peer[i].addr, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED,
                        0);
        femu_dpt_mem_put(&t, peer[i].addr, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED,
                         0);
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, FEMU_DPT_PAGE,
                                     peer[i].addr, 0, NULL), ==,
                        NVME_SUCCESS);
        femu_dpt_ns_is(&t, c, 0, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED);
        femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);

        /* two pages: RAM, then the peer page */
        femu_dpt_mem_put(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_GUARD_SEED, 0);
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, 2 * FEMU_DPT_PAGE,
                                     t.ent[0], peer[i].addr, NULL), ==,
                        NVME_SUCCESS);
        femu_dpt_mem_is(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
        femu_dpt_mem_is(&t, peer[i].addr, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED,
                        FEMU_DPT_PAGE);
        femu_dpt_around_is(&t, peer[i].addr, FEMU_DPT_PAGE);
        femu_dpt_regs_is(&t);
        femu_dpt_ns_is(&t, c, 0, FEMU_DPT_NS_BYTES, FEMU_DPT_NS_SEED);
    }

    for (i = 0; i < ARRAY_SIZE(tg); i++) {
        femu_dpt_target_prep(&t, &tg[i]);
        for (op = 0; op < ARRAY_SIZE(ops); op++) {
            g_assert_cmphex(femu_dpt_cmd(c, ops[op], 0, FEMU_DPT_PAGE,
                                         tg[i].addr, 0, NULL), ==,
                            NVME_DATA_TRAS_ERROR);
        }
        femu_dpt_ns_is(&t, c, 0, FEMU_DPT_NS_BYTES, FEMU_DPT_NS_SEED);
        femu_dpt_target_intact(&t, &tg[i]);

        /* a refused second page leaves the entire Write unapplied */
        femu_dpt_mem_put(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_GUARD_SEED, 0);
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, 2 * FEMU_DPT_PAGE,
                                     t.ent[0], tg[i].addr, NULL), ==,
                        NVME_DATA_TRAS_ERROR);
        femu_dpt_mem_is(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
        femu_dpt_mem_put(&t, t.ent[0], FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED, 0);
        g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, 0, 2 * FEMU_DPT_PAGE,
                                     t.ent[0], tg[i].addr, NULL), ==,
                        NVME_DATA_TRAS_ERROR);
        femu_dpt_ns_is(&t, c, 0, FEMU_DPT_NS_BYTES, FEMU_DPT_NS_SEED);
        femu_dpt_target_intact(&t, &tg[i]);
        femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);
    }

    femu_dpt_rom(&t, c, NULL);

    femu_queue_free(c, &c->io);
    femu_disable(c);
    femu_dpt_stop(&t);
}

/*
 * Commands that name foreign memory are in flight while a Format pauses
 * the pollers with the BQL held. A copy that waited for a handler would
 * stop the VM, so each round has to end within the deadline, and every
 * command fails with Data Transfer Error.
 */
void femu_test_dma_target_pause(void *obj, void *data,
                                QGuestAllocator *unused)
{
    FemuPauseDeadline d = { 0 };
    FemuDptTarget tg[FEMU_DPT_NR_TARGETS];
    GThread *watchdog;
    FemuDpt t;
    FemuCtrlState *c;
    NvmeRwCmd rw;
    int round;
    int j;

    /* only refused targets: a copy into the peer CMB would succeed */
    femu_dpt_start(&t);
    c = &t.a;
    femu_dpt_targets(&t, tg);

    g_mutex_init(&d.lock);
    g_cond_init(&d.cond);
    watchdog = g_thread_new("dpt-pause-timeout", femu_pause_deadline, &d);
    for (round = 0; round < 16; round++) {
        for (j = 0; j < 14; j++) {
            memset(&rw, 0, sizeof(rw));
            rw.opcode = j & 1 ? NVME_CMD_READ : NVME_CMD_WRITE;
            rw.nsid = cpu_to_le32(1);
            rw.nlb = cpu_to_le16(FEMU_DPT_PAGE / c->lba_size - 1);
            rw.dptr.prp1 = cpu_to_le64(tg[(round + j) %
                                          ARRAY_SIZE(tg)].addr);
            femu_submit(c, &c->io, (NvmeCmd *)&rw);
        }
        g_assert_cmphex(femu_format(c, 1, 0, 0), ==, NVME_SUCCESS);
        for (j = 0; j < 14; j++) {
            g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, NULL, NULL)),
                            ==, NVME_DATA_TRAS_ERROR);
        }
    }
    g_mutex_lock(&d.lock);
    d.done = true;
    g_cond_signal(&d.cond);
    g_mutex_unlock(&d.lock);
    g_thread_join(watchdog);
    g_cond_clear(&d.cond);
    g_mutex_clear(&d.lock);

    for (j = 0; j < ARRAY_SIZE(tg); j++) {
        femu_dpt_target_intact(&t, &tg[j]);
    }
    /* control: the controller still moves data */
    femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);
    femu_dpt_ns_is(&t, c, 0, FEMU_DPT_NS_BYTES, FEMU_DPT_NS_SEED);
    femu_dpt_stop(&t);
}

/*
 * Format of namespace 2 pauses all pollers on A. Ring a batch for
 * namespace 1 just before Format so its data has one expected value
 * whether a transfer runs before or after the pause. Each page in B's
 * CMB has its own guards. Even pages receive data, odd pages supply it.
 */
void femu_test_dma_peer_pause(void *obj, void *data, QGuestAllocator *unused)
{
    enum { NR = FEMU_QSIZE - 2 };
    FemuPauseDeadline d = { 0 };
    FemuDpt t;
    FemuCtrlState *c = &t.a;
    FemuQueue *q = &c->io;
    GThread *watchdog;
    uint64_t peer[NR];

    femu_dpt_boot(&t, FEMU_DPT_MACHINE_OPTS(",namespaces=2"));
    for (int i = 0; i < NR; i++) {
        peer[i] = FEMU_DPT_PEER(&t) + 2 * i * FEMU_DPT_PAGE;
    }
    g_mutex_init(&d.lock);
    g_cond_init(&d.cond);
    watchdog = g_thread_new("peer-pause", femu_pause_deadline, &d);
    for (int round = 0; round < 5; round++) {
        uint8_t seed = FEMU_DPT_NEW_SEED + round;
        uint8_t format = (round + 1) & 1;
        bool hold = round == 4;
        bool seen[NR] = { false };
        uint16_t first;

        for (int i = 0; i < NR; i++) {
            uint32_t off = i * FEMU_DPT_PAGE;

            femu_dpt_guard_put(&t, peer[i], FEMU_DPT_PAGE);
            if (i & 1) {
                femu_dpt_mem_put(&t, peer[i], FEMU_DPT_PAGE, seed, off);
            } else {
                femu_dpt_mem_put(&t, t.scratch, FEMU_DPT_PAGE, seed, off);
                g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, off,
                                             FEMU_DPT_PAGE, t.scratch, 0,
                                             NULL), ==, NVME_SUCCESS);
            }
        }
        first = c->cid;
        for (int i = 0; i < NR; i++) {
            NvmeRwCmd rw = { 0 };

            rw.opcode = i & 1 ? NVME_CMD_WRITE : NVME_CMD_READ;
            rw.cid = cpu_to_le16(c->cid++);
            rw.nsid = cpu_to_le32(1);
            rw.slba = cpu_to_le64(i * FEMU_DPT_PAGE / c->lba_size);
            rw.nlb = cpu_to_le16(FEMU_DPT_PAGE / c->lba_size - 1);
            rw.dptr.prp1 = cpu_to_le64(peer[i]);
            qtest_memwrite(t.qts, q->sq_addr + q->sq_tail * sizeof(rw),
                           &rw, sizeof(rw));
            q->sq_tail = (q->sq_tail + 1) % FEMU_QSIZE;
        }
        if (hold) {
            femu_fetch_hold(t.qts, "dpt-a", 1);
        }
        qpci_io_writel(c->pdev, c->bar, femu_sq_doorbell(c, q->qid),
                       q->sq_tail);
        if (hold) {
            g_assert_false(femu_cq_ready(c, q));
        }
        g_assert_cmphex(femu_format(c, 2, format, 0), ==, NVME_SUCCESS);
        g_assert_cmphex(femu_identify(c, 2, 0, 0, t.scratch), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(qtest_readb(t.qts, t.scratch + 26), ==, format);
        if (hold) {
            g_assert_false(femu_cq_ready(c, q));
            femu_fetch_hold(t.qts, "dpt-a", 0);
        }
        for (int i = 0; i < NR; i++) {
            uint16_t cid;

            g_assert_cmphex(femu_complete(c, q, &cid, NULL), ==, NVME_SUCCESS);
            g_assert_cmpuint(cid, >=, first);
            g_assert_cmpuint(cid - first, <, NR);
            g_assert_false(seen[cid - first]);
            seen[cid - first] = true;
        }
        for (int i = 0; i < NR; i++) {
            femu_dpt_mem_is(&t, peer[i], FEMU_DPT_PAGE, seed,
                            i * FEMU_DPT_PAGE);
            femu_dpt_around_is(&t, peer[i], FEMU_DPT_PAGE);
        }
        femu_dpt_regs_is(&t);
        femu_dpt_ns_is(&t, c, 0, NR * FEMU_DPT_PAGE, seed);
    }
    g_mutex_lock(&d.lock);
    d.done = true;
    g_cond_signal(&d.cond);
    g_mutex_unlock(&d.lock);
    g_thread_join(watchdog);
    g_cond_clear(&d.cond);
    g_mutex_clear(&d.lock);
    femu_dpt_stop(&t);
}

/*
 * Peer-to-peer DMA. The CMB of device B is RAM, so device A reads into it
 * and writes from it with a PRP, and reads into it with an SGL data block.
 * Device D, a bbssd, reads into it through its media path. No byte next
 * to the page in the CMB changes, and no register of the peer.
 */
void femu_test_dma_target_peer_cmb(void *obj, void *data,
                                   QGuestAllocator *unused)
{
    FemuCtrlState ds = { 0 };
    NvmeSglDescriptor blk;
    QPCIDevice *dev_d;
    FemuCtrlState *c;
    uint64_t peer;
    uint64_t src;
    FemuDpt t;

    femu_dpt_boot(&t, FEMU_DPT_MACHINE_BB);
    c = &t.a;
    peer = FEMU_DPT_PEER(&t);
    src = t.peer_cmb.addr + 3 * FEMU_DPT_PAGE;

    /* a PRP Read of LBA 0 into the peer CMB */
    femu_dpt_guard_put(&t, peer, FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, FEMU_DPT_PAGE, peer, 0,
                                 NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, peer, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    femu_dpt_around_is(&t, peer, FEMU_DPT_PAGE);

    /* a PRP Write of the second page from the peer CMB, read into RAM */
    femu_dpt_guard_put(&t, src, FEMU_DPT_PAGE);
    femu_dpt_mem_put(&t, src, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED,
                     FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_WRITE, FEMU_DPT_PAGE,
                                 FEMU_DPT_PAGE, src, 0, NULL), ==,
                    NVME_SUCCESS);
    femu_dpt_ns_is(&t, c, FEMU_DPT_PAGE, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED);
    femu_dpt_ns_is(&t, c, 0, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED);
    femu_dpt_ns_is(&t, c, 2 * FEMU_DPT_PAGE, 2 * FEMU_DPT_PAGE,
                   FEMU_DPT_NS_SEED);
    femu_dpt_mem_is(&t, src, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED,
                    FEMU_DPT_PAGE);
    femu_dpt_around_is(&t, src, FEMU_DPT_PAGE);
    femu_dpt_ns_put(&t, c, FEMU_DPT_NS_SEED);

    /* one SGL data block: a Read of LBA 0 into the peer CMB */
    femu_dpt_guard_put(&t, peer, FEMU_DPT_PAGE);
    blk = femu_dpt_blk(peer, FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(c, NVME_CMD_READ, 0, FEMU_DPT_PAGE, 0, 0,
                                 &blk), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, peer, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    femu_dpt_around_is(&t, peer, FEMU_DPT_PAGE);
    femu_dpt_regs_is(&t);

    /* the bbssd copies from its media into the peer CMB */
    dev_d = qpci_device_find(t.qs->pcibus, QPCI_DEVFN(8, 0));
    g_assert_nonnull(dev_d);
    femu_enable(&ds, dev_d, &t.qs->alloc);
    femu_create_io_queues(&ds);
    femu_dpt_ns_put(&t, &ds, FEMU_DPT_NS_SEED);
    femu_dpt_guard_put(&t, peer, FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(&ds, NVME_CMD_READ, 0, FEMU_DPT_PAGE, peer,
                                 0, NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, peer, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    femu_dpt_around_is(&t, peer, FEMU_DPT_PAGE);
    femu_dpt_regs_is(&t);

    femu_queue_free(&ds, &ds.io);
    femu_disable(&ds);
    g_free(dev_d);
    femu_dpt_stop(&t);
}

/*
 * The peer leaves and a new device takes its slot, with a CMB of its own.
 * Between the two, the old CMB address gets a transfer error. A CMB with
 * an offset or in another PCI region is refused. Then a new device
 * realizes at the same PCI address, and its CMB takes peer data again.
 */
void femu_test_dma_target_peer_replug(void *obj, void *data,
                                      QGuestAllocator *unused)
{
    QPCIDevice *dev;
    uint64_t peer;
    QDict *rsp;
    FemuDpt t;

    femu_dpt_start(&t);
    peer = FEMU_DPT_PEER(&t);
    femu_dpt_guard_put(&t, peer, FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(&t.a, NVME_CMD_READ, 0, FEMU_DPT_PAGE, peer,
                                 0, NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, peer, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);

    qpci_unplug_acpi_device_test(t.qts, "dpt-b", 6);
    g_assert_cmphex(femu_dpt_cmd(&t.a, NVME_CMD_READ, 0, FEMU_DPT_PAGE, peer,
                                 0, NULL), ==, NVME_DATA_TRAS_ERROR);

    /* an offset of one unit, then region 4: both refused at realize */
    rsp = qtest_qmp(t.qts,
        "{'execute':'device_add','arguments':{'driver':'femu','id':'dpt-bad',"
        "'addr':'6','devsz_mb':16,'femu_mode':2,'cmbsz':4194304,"
        "'cmbloc':4098}}");
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"), "offset"));
    qobject_unref(rsp);
    rsp = qtest_qmp(t.qts,
        "{'execute':'device_add','arguments':{'driver':'femu','id':'dpt-bad',"
        "'addr':'6','devsz_mb':16,'femu_mode':2,'cmbsz':4194304,"
        "'cmbloc':4}}");
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"), "must be 2"));
    qobject_unref(rsp);

    rsp = qtest_qmp(t.qts,
        "{'execute':'device_add','arguments':{'driver':'femu','id':'dpt-b2',"
        "'addr':'6','devsz_mb':16,'femu_mode':2,'cmbsz':4194304,"
        "'cmbloc':2,'serial':'dpt-b2'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    dev = qpci_device_find(t.qs->pcibus, QPCI_DEVFN(6, 0));
    g_assert_nonnull(dev);
    g_free(t.dev_b);
    t.dev_b = dev;
    qpci_device_enable(dev);
    t.peer_cmb = qpci_iomap(dev, 2, NULL);
    peer = FEMU_DPT_PEER(&t);
    femu_dpt_guard_put(&t, peer, FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(&t.a, NVME_CMD_READ, 0, FEMU_DPT_PAGE, peer,
                                 0, NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, peer, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    femu_dpt_around_is(&t, peer, FEMU_DPT_PAGE);
    femu_dpt_stop(&t);
}

/*
 * The CMB of a peer stays RAM at its limits. A single SGL block that ends
 * one block past the last page is refused and changes no byte of the CMB;
 * the last page itself moves data. The peer's registers stay as the test
 * wrote them, and the peer needs no second page.
 */
void femu_test_dma_target_peer_edge(void *obj, void *data,
                                    QGuestAllocator *unused)
{
    NvmeSglDescriptor blk;
    uint64_t last;
    FemuDpt t;

    femu_dpt_start(&t);
    last = t.peer_cmb.addr + FEMU_DPT_CMB_SIZE - FEMU_DPT_PAGE;

    /* the last page of the CMB: a Read lands there */
    femu_dpt_mem_put(&t, last, FEMU_DPT_PAGE, FEMU_DPT_GUARD_SEED, 0);
    blk = femu_dpt_blk(last, FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(&t.a, NVME_CMD_READ, 0, FEMU_DPT_PAGE,
                                 0, 0, &blk), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, last, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    femu_dpt_regs_is(&t);

    /* one SGL block of two pages from the last page: past the end, refused */
    femu_dpt_mem_put(&t, last, FEMU_DPT_PAGE, FEMU_DPT_GUARD_SEED, 0);
    blk = femu_dpt_blk(last, 2 * FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(&t.a, NVME_CMD_READ, 0, 2 * FEMU_DPT_PAGE,
                                 0, 0, &blk), ==, NVME_DATA_TRAS_ERROR);
    femu_dpt_mem_is(&t, last, FEMU_DPT_PAGE, FEMU_DPT_GUARD_SEED, 0);
    femu_dpt_regs_is(&t);

    /* a Write from the last page moves the peer's bytes */
    femu_dpt_mem_put(&t, last, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED, 0);
    blk = femu_dpt_blk(last, FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(&t.a, NVME_CMD_WRITE, 0, FEMU_DPT_PAGE,
                                 0, 0, &blk), ==, NVME_SUCCESS);
    femu_dpt_ns_is(&t, &t.a, 0, FEMU_DPT_PAGE, FEMU_DPT_NEW_SEED);
    femu_dpt_ns_put(&t, &t.a, FEMU_DPT_NS_SEED);
    femu_dpt_stop(&t);
}

/*
 * A machine reset is over when its RESET event arrives. PCI reset clears
 * the peer's BARs and decoding, so the test maps them again, then checks
 * that the CMB bytes survived and that B still serves DMA into them.
 */
void femu_test_dma_target_peer_reset(void *obj, void *data,
                                     QGuestAllocator *unused)
{
    uint64_t peer;
    FemuDpt t;

    femu_dpt_start(&t);
    peer = FEMU_DPT_PEER(&t);
    femu_dpt_guard_put(&t, peer, FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(&t.a, NVME_CMD_READ, 0, FEMU_DPT_PAGE, peer,
                                 0, NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, peer, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);

    qtest_qmp_assert_success(t.qts, "{'execute':'system_reset'}");
    qtest_qmp_eventwait(t.qts, "RESET");
    /* Reset clears PCI decoding but libqos still tracks the old mappings. */
    qpci_iounmap(t.dev_b, t.peer_regs);
    qpci_iounmap(t.dev_b, t.peer_cmb);
    qpci_iounmap(t.dev_a, t.a.bar);
    qpci_iounmap(t.dev_a, t.own_cmb);

    qpci_device_enable(t.dev_b);
    t.peer_regs = qpci_iomap(t.dev_b, 0, NULL);
    t.peer_cmb = qpci_iomap(t.dev_b, 2, NULL);
    peer = FEMU_DPT_PEER(&t);
    femu_dpt_mem_is(&t, peer, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);

    /*
     * Device A keeps its controller state across the reset, but its BAR is
     * gone: map it again so the disable reaches CC, then enable it.
     */
    qpci_device_enable(t.dev_a);
    t.a.bar = qpci_iomap(t.dev_a, 0, NULL);
    femu_queue_free(&t.a, &t.a.io);
    femu_disable(&t.a);
    femu_enable(&t.a, t.dev_a, &t.qs->alloc);
    femu_create_io_queues(&t.a);
    femu_dpt_guard_put(&t, peer, FEMU_DPT_PAGE);
    g_assert_cmphex(femu_dpt_cmd(&t.a, NVME_CMD_READ, 0, FEMU_DPT_PAGE, peer,
                                 0, NULL), ==, NVME_SUCCESS);
    femu_dpt_mem_is(&t, peer, FEMU_DPT_PAGE, FEMU_DPT_NS_SEED, 0);
    femu_dpt_around_is(&t, peer, FEMU_DPT_PAGE);
    femu_dpt_ns_put(&t, &t.a, FEMU_DPT_NS_SEED);
    femu_dpt_stop(&t);
}

/* A's CMB also takes queues: SQS, CQS, RDS and WDS set */
#define FEMU_DPT_MACHINE_Q \
    "-machine pc -m 128M -nodefaults " \
    "-device femu,id=dpt-a,addr=5,devsz_mb=16,femu_mode=2,sgl=on," \
    "cmbsz=0x40001b,cmbloc=2,serial=dpt-a " \
    "-device femu,id=dpt-b,addr=6,devsz_mb=16,femu_mode=2," \
    "cmbsz=0x400000,cmbloc=2,serial=dpt-b " \
    "-device femu,id=dpt-c,addr=7,devsz_mb=16,femu_mode=2,serial=dpt-c"

/* a Write and a Read per round: 20 commands wrap a ring of FEMU_QSIZE */
#define FEMU_DPT_QROUNDS    10

/* I/O queue pair @qid of A: the SQ at @base, the CQ one page above it */
static void femu_dpt_cmb_queue(FemuDpt *t, FemuQueue *q, uint16_t qid,
                               uint64_t base)
{
    NvmeCmd cmd;

    q->qid = qid;
    q->sq_addr = base;
    q->cq_addr = base + FEMU_DPT_PAGE;
    q->sq_tail = 0;
    q->cq_head = 0;
    q->phase = 1;
    qtest_memset(t->qts, q->sq_addr, 0, FEMU_QSIZE * sizeof(NvmeCmd));
    qtest_memset(t->qts, q->cq_addr, 0, FEMU_QSIZE * sizeof(NvmeCqe));

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_CQ;
    cmd.dptr.prp1 = cpu_to_le64(q->cq_addr);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | qid);
    cmd.cdw11 = cpu_to_le32(NVME_CQ_PC);
    g_assert_cmphex(femu_admin(&t->a, &cmd), ==, NVME_SUCCESS);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_SQ;
    cmd.dptr.prp1 = cpu_to_le64(q->sq_addr);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | qid);
    cmd.cdw11 = cpu_to_le32((qid << 16) | NVME_SQ_PC);
    g_assert_cmphex(femu_admin(&t->a, &cmd), ==, NVME_SUCCESS);
}

/*
 * The EventIdx buffer at @eis, and the doorbell writes that it let the host
 * skip. NULL @eis in femu_dpt_qio(): every doorbell goes to its register.
 */
typedef struct FemuDptEi {
    uint64_t eis;
    /* FEMU polls the shadow doorbells: write no register at all */
    bool shadow_only;
    unsigned sq_quiet;
    unsigned sq_rung;
    unsigned cq_quiet;
    unsigned cq_rung;
} FemuDptEi;

/*
 * The shadow doorbell at @off holds @new. Write the register too only when
 * the EventIdx asks for it, as Linux's nvme_dbbuf_need_event() does.
 */
static void femu_dpt_ring(FemuDpt *t, FemuDptEi *e, uint64_t off,
                          uint16_t old, uint16_t new, bool sq)
{
    uint16_t ei = qtest_readl(t->qts, e->eis + off - 0x1000);

    if (e->shadow_only) {
        sq ? e->sq_quiet++ : e->cq_quiet++;
    } else if ((uint16_t)(new - ei - 1) < (uint16_t)(new - old)) {
        qpci_io_writel(t->a.pdev, t->a.bar, off, new);
        sq ? e->sq_rung++ : e->cq_rung++;
    } else {
        sq ? e->sq_quiet++ : e->cq_quiet++;
    }
}

/* one command on @q of A; with @e, by the shadow doorbells */
static uint16_t femu_dpt_qio(FemuDpt *t, FemuQueue *q, NvmeCmd *cmd,
                             FemuDptEi *e)
{
    FemuCtrlState *c = &t->a;
    uint16_t want = c->cid;
    uint16_t old;
    uint16_t got;
    uint16_t status;

    old = q->sq_tail;
    femu_submit(c, q, cmd);
    if (e) {
        femu_dpt_ring(t, e, femu_sq_doorbell(c, q->qid), old, q->sq_tail,
                      true);
    }
    old = q->cq_head;
    status = femu_complete(c, q, &got, NULL);
    g_assert_cmpuint(got, ==, want);
    if (e) {
        femu_dpt_ring(t, e, femu_cq_doorbell(c, q->qid), old, q->cq_head,
                      false);
    }
    return FEMU_SC(status);
}

/*
 * FEMU polls the queues, so its SQ EventIdx is one behind the tail and the
 * host never has to write the register; each sweep publishes it. For a
 * polling CQ (irq_enabled == false), CQ EventIdx is likewise one behind the
 * head that the controller sampled after posting the last entry (which may
 * be the previous head or the newly advanced shadow head).
 */
static void femu_dpt_ei_is(FemuDpt *t, FemuDptEi *e, FemuQueue *q)
{
    uint64_t sq_ei = e->eis + femu_sq_doorbell(&t->a, q->qid) - 0x1000;
    uint64_t cq_ei = e->eis + femu_cq_doorbell(&t->a, q->qid) - 0x1000;
    uint32_t want_sq = (q->sq_tail + FEMU_QSIZE - 1) % FEMU_QSIZE;
    uint32_t want_cq = (q->cq_head + FEMU_QSIZE - 1) % FEMU_QSIZE;
    uint32_t prev_cq = (q->cq_head + FEMU_QSIZE - 2) % FEMU_QSIZE;
    int waited = 0;

    for (;;) {
        uint32_t sq = qtest_readl(t->qts, sq_ei);
        uint32_t cq = qtest_readl(t->qts, cq_ei);

        if (sq == want_sq &&
            (cq == want_cq || cq == prev_cq || cq == q->cq_head)) {
            return;
        }
        g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
        waited++;
    }
}

/*
 * FEMU_DPT_QROUNDS of a Write of a new pattern and a Read of it, on @q.
 * With @e, the EventIdx in the buffer follows each round.
 */
static void femu_dpt_queue_rounds(FemuDpt *t, FemuQueue *q, uint8_t seed,
                                  FemuDptEi *e)
{
    NvmeRwCmd rw;
    uint32_t off;
    int i;

    memset(&rw, 0, sizeof(rw));
    rw.nsid = cpu_to_le32(1);
    rw.nlb = cpu_to_le16(FEMU_DPT_PAGE / t->a.lba_size - 1);
    rw.dptr.prp1 = cpu_to_le64(t->scratch);
    for (i = 0; i < FEMU_DPT_QROUNDS; i++) {
        off = (i % 4) * FEMU_DPT_PAGE;
        rw.slba = cpu_to_le64(off / t->a.lba_size);
        femu_dpt_mem_put(t, t->scratch, FEMU_DPT_PAGE, seed + i, off);
        rw.opcode = NVME_CMD_WRITE;
        g_assert_cmphex(femu_dpt_qio(t, q, (NvmeCmd *)&rw, e), ==,
                        NVME_SUCCESS);
        qtest_memset(t->qts, t->scratch, 0, FEMU_DPT_PAGE);
        rw.opcode = NVME_CMD_READ;
        g_assert_cmphex(femu_dpt_qio(t, q, (NvmeCmd *)&rw, e), ==,
                        NVME_SUCCESS);
        femu_dpt_mem_is(t, t->scratch, FEMU_DPT_PAGE, seed + i, off);
        if (e && !e->shadow_only) {
            femu_dpt_ei_is(t, e, q);
        }
    }
}

/* the cursors of @q in the shadow doorbell buffer at @dbs */
static void femu_dpt_shadow_is(FemuDpt *t, uint64_t dbs, FemuQueue *q)
{
    uint32_t tail;
    uint32_t head;

    qtest_memread(t->qts, dbs + femu_sq_doorbell(&t->a, q->qid) - 0x1000,
                  &tail, sizeof(tail));
    qtest_memread(t->qts, dbs + femu_cq_doorbell(&t->a, q->qid) - 0x1000,
                  &head, sizeof(head));
    g_assert_cmpuint(le32_to_cpu(tail), ==, q->sq_tail);
    g_assert_cmpuint(le32_to_cpu(head), ==, q->cq_head);
}

/*
 * The controller maps a queue or a doorbell buffer once, at creation. In a
 * CMB of RAM, the map is direct: a copy made at map time would take the
 * first commands and then stall, or never show a completion. The rings
 * here wrap, in A's own CMB and in the peer's. Then the shadow doorbells
 * and EventIdx of A's CMB carry the doorbells, under the EventIdx rule.
 */
void femu_test_dma_target_cmb_queues(void *obj, void *data,
                                     QGuestAllocator *unused)
{
    FemuQueue own_q;
    FemuQueue peer_q;
    FemuDptEi ei = { 0 };
    uint64_t dbs;
    uint64_t eis;
    NvmeCmd cmd;
    FemuDpt t;

    femu_dpt_boot(&t, FEMU_DPT_MACHINE_Q);
    g_assert_cmphex(qpci_io_readl(t.dev_a, t.a.bar, 0x3c) & 0x1b, ==, 0x1b);

    femu_dpt_cmb_queue(&t, &own_q, 2, t.own_cmb.addr + 4 * FEMU_DPT_PAGE);
    femu_dpt_queue_rounds(&t, &own_q, 0x10, NULL);
    femu_dpt_cmb_queue(&t, &peer_q, 3, t.peer_cmb.addr + 4 * FEMU_DPT_PAGE);
    femu_dpt_queue_rounds(&t, &peer_q, 0x40, NULL);
    femu_dpt_regs_is(&t);

    /* the controller publishes the cursors into the buffers it maps */
    dbs = t.own_cmb.addr + 8 * FEMU_DPT_PAGE;
    eis = t.own_cmb.addr + 9 * FEMU_DPT_PAGE;
    qtest_memset(t.qts, dbs, 0, FEMU_DPT_PAGE);
    qtest_memset(t.qts, eis, 0, FEMU_DPT_PAGE);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_DBBUF_CONFIG;
    cmd.dptr.prp1 = cpu_to_le64(dbs);
    cmd.dptr.prp2 = cpu_to_le64(eis);
    g_assert_cmphex(femu_admin(&t.a, &cmd), ==, NVME_SUCCESS);
    femu_dpt_shadow_is(&t, dbs, &t.a.io);
    femu_dpt_shadow_is(&t, dbs, &own_q);
    femu_dpt_shadow_is(&t, dbs, &peer_q);

    /*
     * From here on, each doorbell goes to the buffer in the CMB, and to its
     * register only when the EventIdx in the CMB asks for it. The EventIdx
     * values must show up in the CMB after each round.
     */
    t.a.dbs_addr = dbs;
    ei.eis = eis;
    femu_dpt_queue_rounds(&t, &t.a.io, 0x70, &ei);
    femu_dpt_queue_rounds(&t, &own_q, 0xa0, &ei);
    femu_dpt_queue_rounds(&t, &peer_q, 0xd0, &ei);
    g_test_message("SQ doorbells: %u quiet, %u rung; CQ: %u quiet, %u rung",
                   ei.sq_quiet, ei.sq_rung, ei.cq_quiet, ei.cq_rung);

    /*
     * FEMU only: its pollers read the shadow doorbells on each sweep, so
     * commands complete with no register write. This shows that the
     * controller reads the shadow buffer in the CMB.
     */
    ei.shadow_only = true;
    femu_dpt_queue_rounds(&t, &t.a.io, 0x13, &ei);
    femu_dpt_queue_rounds(&t, &own_q, 0x43, &ei);
    femu_dpt_queue_rounds(&t, &peer_q, 0x73, &ei);
    t.a.dbs_addr = 0;
    femu_dpt_stop(&t);
}

#define FEMU_G1_QUEUES      64

/*
 * With nlbaf 8 or more, one command can move 4 GiB. An mdts of 0, or one
 * that allows 4 GiB, becomes 19: 2 GiB with CAP.MPSMIN 0. A Write and a
 * Read of 8 blocks still move their data. @data is the block size.
 */
void femu_test_g1_mdts_cap(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const uint32_t nlb = 8;
    const uint64_t slba = 16;
    uint64_t id = guest_alloc(alloc, FEMU_G1_PAGE);
    uint64_t buf;
    uint64_t list;
    uint8_t *wbuf;
    uint8_t *rbuf;
    uint64_t nsze;
    uint32_t lba_size;
    uint32_t bytes;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmpuint(femu_g1_mdts(&c, id), ==, 19);
    femu_identify_ns(&c, &nsze, &lba_size);
    g_assert_cmpuint(lba_size, ==, GPOINTER_TO_UINT(data));
    g_assert_cmpuint(nsze, >=, slba + nlb);
    c.lba_size = lba_size;
    bytes = nlb * lba_size;
    buf = guest_alloc(alloc, bytes);
    list = guest_alloc(alloc, femu_g1_list_pages(bytes / FEMU_G1_PAGE) *
                       FEMU_G1_PAGE);
    wbuf = g_malloc(bytes);
    rbuf = g_malloc0(bytes);

    femu_g1_fill(wbuf, bytes, 9);
    femu_g1_put(qts, buf, wbuf, bytes);
    g_assert_cmphex(femu_g1_rw(&c, NVME_CMD_WRITE, slba, nlb, buf, list), ==,
                    NVME_SUCCESS);
    qtest_memset(qts, buf, 0, bytes);
    g_assert_cmphex(femu_g1_rw(&c, NVME_CMD_READ, slba, nlb, buf, list), ==,
                    NVME_SUCCESS);
    femu_g1_get(qts, buf, rbuf, bytes);
    g_assert_cmpint(memcmp(wbuf, rbuf, bytes), ==, 0);

    g_free(rbuf);
    g_free(wbuf);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    guest_free(alloc, id);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * queues=64: Number of Queues reports 64 of each kind, queue 64 can be
 * created and queue 65 cannot. Each queue writes its own page. Then each
 * queue holds one Read of the page of another queue before the test takes
 * a completion, so every queue has work at one time. The same test runs
 * with three pollers that share the 64 queues.
 */
void femu_test_g1_many_queues(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q[FEMU_G1_QUEUES];
    uint16_t cid[FEMU_G1_QUEUES];
    uint64_t buf = guest_alloc(alloc, FEMU_G1_QUEUES * FEMU_DATA_SIZE);
    uint64_t ring = guest_alloc(alloc, FEMU_G1_PAGE);
    uint32_t result = 0;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FEAT_NUM_QUEUES, 0, 0,
                                             0, &result)), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, (FEMU_G1_QUEUES - 1) |
                    ((FEMU_G1_QUEUES - 1) << 16));

    for (i = 0; i < FEMU_G1_QUEUES; i++) {
        femu_burst_queue(&c, &q[i], i + 1);
    }
    g_assert_cmphex(femu_queue_cmd(&c, NVME_ADM_CMD_CREATE_CQ,
                                   FEMU_G1_QUEUES + 1, ring, NVME_CQ_PC),
                    ==, FEMU_INVALID_QID);
    g_assert_cmphex(femu_queue_cmd(&c, NVME_ADM_CMD_CREATE_SQ,
                                   FEMU_G1_QUEUES + 1, ring,
                                   (1 << 16) | NVME_SQ_PC),
                    ==, FEMU_INVALID_QID);

    for (i = 0; i < FEMU_G1_QUEUES; i++) {
        qtest_memset(qts, buf, 0x40 + i, FEMU_DATA_SIZE);
        cid[i] = femu_g1_queue_submit(&c, &q[i], NVME_CMD_WRITE, 8 * i, buf);
        g_assert_cmphex(femu_g1_queue_reap(&c, &q[i], cid[i]), ==,
                        NVME_SUCCESS);
    }

    /* queue 64 - i reads page i into a buffer page of its own */
    qtest_memset(qts, buf, 0, FEMU_G1_QUEUES * FEMU_DATA_SIZE);
    for (i = 0; i < FEMU_G1_QUEUES; i++) {
        cid[i] = femu_g1_queue_submit(&c, &q[FEMU_G1_QUEUES - 1 - i],
                                      NVME_CMD_READ, 8 * i,
                                      buf + (uint64_t)i * FEMU_DATA_SIZE);
    }
    for (i = 0; i < FEMU_G1_QUEUES; i++) {
        g_assert_cmphex(femu_g1_queue_reap(&c, &q[FEMU_G1_QUEUES - 1 - i],
                                           cid[i]), ==, NVME_SUCCESS);
        femu_g1_all(qts, buf + (uint64_t)i * FEMU_DATA_SIZE, FEMU_DATA_SIZE,
                    0x40 + i);
    }

    for (i = 0; i < FEMU_G1_QUEUES; i++) {
        femu_queue_free(&c, &q[i]);
    }
    guest_free(alloc, ring);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * entries=4095: CAP.MQES is 4095, so a queue holds 4096 entries and no more.
 * A full queue, 4095 commands behind one doorbell write, completes each
 * command once. Three more commands then take both rings over their end.
 */
void femu_test_g1_deep_queue(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q = { .qid = 1, .phase = 1 };
    const uint32_t sq_bytes = FEMU_G1_DEPTH * sizeof(NvmeCmd);
    const uint32_t cq_bytes = FEMU_G1_DEPTH * sizeof(NvmeCqe);
    uint64_t buf = guest_alloc(alloc, FEMU_G1_PAGE);
    uint16_t first;
    NvmeCqe cqe;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpuint(qpci_io_readq(c.pdev, c.bar, 0x0) & 0xffff, ==,
                     FEMU_G1_DEPTH - 1);
    q.sq_addr = guest_alloc(alloc, sq_bytes);
    q.cq_addr = guest_alloc(alloc, cq_bytes);
    qtest_memset(qts, q.cq_addr, 0, cq_bytes);

    g_assert_cmphex(femu_g1_create(&c, NVME_ADM_CMD_CREATE_CQ, 1, q.cq_addr,
                                   FEMU_G1_DEPTH, NVME_CQ_PC), ==,
                    FEMU_INVALID_QSIZE | NVME_DNR);
    g_assert_cmphex(femu_g1_create(&c, NVME_ADM_CMD_CREATE_CQ, 1, q.cq_addr,
                                   FEMU_G1_DEPTH - 1, NVME_CQ_PC), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_g1_create(&c, NVME_ADM_CMD_CREATE_SQ, 1, q.sq_addr,
                                   FEMU_G1_DEPTH, (1 << 16) | NVME_SQ_PC),
                    ==, FEMU_INVALID_QSIZE | NVME_DNR);
    g_assert_cmphex(femu_g1_create(&c, NVME_ADM_CMD_CREATE_SQ, 1, q.sq_addr,
                                   FEMU_G1_DEPTH - 1, (1 << 16) | NVME_SQ_PC),
                    ==, NVME_SUCCESS);

    /* a ring of 4096 entries is full with 4095 */
    first = c.cid;
    femu_g1_deep_submit(&c, &q, buf, FEMU_G1_DEPTH - 1);
    g_assert_cmpuint(q.sq_tail, ==, FEMU_G1_DEPTH - 1);
    femu_g1_deep_reap(&c, &q, first, FEMU_G1_DEPTH - 1);

    /* slots 4095, 0 and 1: the tail, the head and the phase wrap */
    first = c.cid;
    femu_g1_deep_submit(&c, &q, buf, 3);
    g_assert_cmpuint(q.sq_tail, ==, 2);
    femu_g1_deep_reap(&c, &q, first, 3);
    g_assert_cmpuint(q.cq_head, ==, 2);
    g_assert_cmpuint(q.phase, ==, 0);

    /* nothing completes a second time */
    g_usleep(10 * 1000);
    qtest_memread(qts, q.cq_addr + q.cq_head * sizeof(cqe), &cqe,
                  sizeof(cqe));
    g_assert_cmpint(le16_to_cpu(cqe.status) & 1, !=, q.phase);

    guest_free(alloc, q.cq_addr);
    guest_free(alloc, q.sq_addr);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/* where the pieces of the 8 KiB scattered transfer lie in a 16 KiB area */
typedef struct FemuG1Piece {
    uint32_t off;
    uint32_t len;
} FemuG1Piece;

static const FemuG1Piece femu_g1_sgl_pieces[] = {
    { 0x0001, 1 }, { 0x0403, 1023 }, { 0x1001, 3073 }, { 0x2001, 4095 },
};

/* PRP1 4 bytes before a page end, then two list entries out of order */
static const FemuG1Piece femu_g1_prp_pieces[] = {
    { 0x0ffc, 4 }, { 0x2000, 4096 }, { 0x1000, 4092 },
};

/* PRP1 in the middle of a page, PRP2 a page that does not follow it */
static const FemuG1Piece femu_g1_prp2_pieces[] = {
    { 0x0800, 2048 }, { 0x2000, 2048 },
};

/* lay @buf out over the pieces of @image, in transfer order */
static void femu_g1_scatter(uint8_t *image, const FemuG1Piece *p, int nr,
                            const uint8_t *buf)
{
    int i;

    for (i = 0; i < nr; i++) {
        memcpy(image + p[i].off, buf, p[i].len);
        buf += p[i].len;
    }
}

/* an I/O command of @nlb blocks at @slba with the data pointer of @dptr */
static uint16_t femu_g1_dptr_io(FemuCtrlState *c, uint8_t opcode,
                                uint64_t slba, uint32_t nlb,
                                const NvmeCmd *dptr)
{
    NvmeRwCmd rw;

    memset(&rw, 0, sizeof(rw));
    rw.opcode = opcode;
    rw.flags = dptr->flags;
    rw.nsid = cpu_to_le32(1);
    memcpy(&rw.dptr, &dptr->dptr, sizeof(rw.dptr));
    rw.slba = cpu_to_le64(slba);
    rw.nlb = cpu_to_le16(nlb - 1);
    return femu_io(c, (NvmeCmd *)&rw);
}

/*
 * Write @nlb blocks at @slba through the layout of @dptr, whose pieces lie
 * in @area. A Read through whole pages returns them in transfer order, and a
 * Read through the layout fills the pieces and no byte beside them.
 */
static void femu_g1_layout_round(FemuCtrlState *c, uint64_t slba,
                                 uint32_t nlb, const NvmeCmd *dptr,
                                 uint64_t area, const FemuG1Piece *p, int nr,
                                 uint64_t plain, uint64_t list, uint32_t seed)
{
    QTestState *qts = c->pdev->bus->qts;
    const uint32_t bytes = nlb * 512;
    const uint32_t area_bytes = 4 * FEMU_G1_PAGE;
    g_autofree uint8_t *wbuf = g_malloc(bytes);
    g_autofree uint8_t *rbuf = g_malloc0(bytes);
    g_autofree uint8_t *want = g_malloc0(area_bytes);
    g_autofree uint8_t *got = g_malloc0(area_bytes);

    femu_g1_fill(wbuf, bytes, seed);
    femu_g1_scatter(want, p, nr, wbuf);
    qtest_memwrite(qts, area, want, area_bytes);
    g_assert_cmphex(femu_g1_dptr_io(c, NVME_CMD_WRITE, slba, nlb, dptr), ==,
                    NVME_SUCCESS);

    qtest_memset(qts, plain, 0, bytes);
    g_assert_cmphex(femu_g1_rw(c, NVME_CMD_READ, slba, nlb, plain, list), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, plain, rbuf, bytes);
    g_assert_cmpint(memcmp(wbuf, rbuf, bytes), ==, 0);

    memset(want, 0xee, area_bytes);
    femu_g1_scatter(want, p, nr, wbuf);
    qtest_memset(qts, area, 0xee, area_bytes);
    g_assert_cmphex(femu_g1_dptr_io(c, NVME_CMD_READ, slba, nlb, dptr), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, area, got, area_bytes);
    g_assert_cmpint(memcmp(want, got, area_bytes), ==, 0);
}

/*
 * Data pointers as a passthrough command of a host can carry them, on
 * 512-byte blocks. An SGL of two chained segments holds data blocks of 1,
 * 1023, 3073 and 4095 bytes at odd addresses. A PRP1 that leaves 4 bytes of
 * its page takes a list whose two entries end a list page, and a PRP1 in
 * the middle of a page takes a PRP2 page. Compare reads the scattered
 * buffer, and Dataset Management reads a range list that crosses a page.
 * A list that describes one byte more than the command moves is refused.
 */
void femu_test_g1_dptr_layouts(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t area = guest_alloc(alloc, 4 * FEMU_G1_PAGE);
    uint64_t plain = guest_alloc(alloc, 2 * FEMU_G1_PAGE);
    uint64_t list = guest_alloc(alloc, FEMU_G1_PAGE);
    uint64_t seg = guest_alloc(alloc, 2 * FEMU_G1_PAGE);
    NvmeSglDescriptor d[3];
    NvmeSglDescriptor next;
    uint8_t range[16];
    uint64_t ents[2];
    NvmeCmd dptr;
    NvmeCmd dsm;
    uint8_t byte;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    /* segment one: two data blocks and the pointer to the last segment */
    memset(d, 0, sizeof(d));
    d[0].addr = cpu_to_le64(area + femu_g1_sgl_pieces[0].off);
    d[0].len = cpu_to_le32(femu_g1_sgl_pieces[0].len);
    d[1].addr = cpu_to_le64(area + femu_g1_sgl_pieces[1].off);
    d[1].len = cpu_to_le32(femu_g1_sgl_pieces[1].len);
    d[2].addr = cpu_to_le64(seg + FEMU_G1_PAGE);
    d[2].len = cpu_to_le32(2 * sizeof(d[0]));
    d[2].type = NVME_SGL_DESCR_TYPE_LAST_SEGMENT << 4;
    qtest_memwrite(qts, seg, d, 3 * sizeof(d[0]));
    memset(d, 0, sizeof(d));
    d[0].addr = cpu_to_le64(area + femu_g1_sgl_pieces[2].off);
    d[0].len = cpu_to_le32(femu_g1_sgl_pieces[2].len);
    d[1].addr = cpu_to_le64(area + femu_g1_sgl_pieces[3].off);
    d[1].len = cpu_to_le32(femu_g1_sgl_pieces[3].len);
    qtest_memwrite(qts, seg + FEMU_G1_PAGE, d, 2 * sizeof(d[0]));
    memset(&dptr, 0, sizeof(dptr));
    dptr.flags = 1 << 6;                    /* PSDT: SGL */
    dptr.dptr.sgl.addr = cpu_to_le64(seg);
    dptr.dptr.sgl.len = cpu_to_le32(3 * sizeof(d[0]));
    dptr.dptr.sgl.type = NVME_SGL_DESCR_TYPE_SEGMENT << 4;
    femu_g1_layout_round(&c, 64, 16, &dptr, area, femu_g1_sgl_pieces,
                         G_N_ELEMENTS(femu_g1_sgl_pieces), plain, list, 11);

    /* Compare takes the same list; one changed byte is a miscompare */
    g_assert_cmphex(femu_g1_dptr_io(&c, NVME_CMD_COMPARE, 64, 16, &dptr), ==,
                    NVME_SUCCESS);
    for (i = 0; i < (int)G_N_ELEMENTS(femu_g1_sgl_pieces); i++) {
        uint64_t last = area + femu_g1_sgl_pieces[i].off +
                        femu_g1_sgl_pieces[i].len - 1;

        byte = qtest_readb(qts, last);
        qtest_writeb(qts, last, byte ^ 0xff);
        g_assert_cmphex(femu_g1_dptr_io(&c, NVME_CMD_COMPARE, 64, 16, &dptr),
                        ==, NVME_CMP_FAILURE);
        g_assert_cmphex(femu_io_status & NVME_DNR, ==, NVME_DNR);
        qtest_writeb(qts, last, byte);
    }
    g_assert_cmphex(femu_g1_dptr_io(&c, NVME_CMD_COMPARE, 64, 16, &dptr), ==,
                    NVME_SUCCESS);

    /* the last data block one byte long, then one byte short */
    d[1].len = cpu_to_le32(femu_g1_sgl_pieces[3].len + 1);
    qtest_memwrite(qts, seg + FEMU_G1_PAGE, d, 2 * sizeof(d[0]));
    g_assert_cmphex(femu_g1_dptr_io(&c, NVME_CMD_WRITE, 64, 16, &dptr), ==,
                    NVME_DATA_SGL_LEN_INVALID);
    g_assert_cmphex(femu_io_status & NVME_DNR, ==, NVME_DNR);
    d[1].len = cpu_to_le32(femu_g1_sgl_pieces[3].len - 1);
    qtest_memwrite(qts, seg + FEMU_G1_PAGE, d, 2 * sizeof(d[0]));
    g_assert_cmphex(femu_g1_dptr_io(&c, NVME_CMD_WRITE, 64, 16, &dptr), ==,
                    NVME_DATA_SGL_LEN_INVALID);
    g_assert_cmphex(femu_io_status & NVME_DNR, ==, NVME_DNR);

    /*
     * A third data block of one byte after the 8192 bytes of the command.
     * The controller does not report support for a list longer than the
     * data, so it refuses the command and moves nothing.
     */
    d[1].len = cpu_to_le32(femu_g1_sgl_pieces[3].len);
    d[2].addr = cpu_to_le64(area + 3 * FEMU_G1_PAGE + 1);
    d[2].len = cpu_to_le32(1);
    qtest_memwrite(qts, seg + FEMU_G1_PAGE, d, 3 * sizeof(d[0]));
    memset(&next, 0, sizeof(next));
    next.addr = cpu_to_le64(seg + FEMU_G1_PAGE);
    next.len = cpu_to_le32(3 * sizeof(d[0]));
    next.type = NVME_SGL_DESCR_TYPE_LAST_SEGMENT << 4;
    qtest_memwrite(qts, seg + 2 * sizeof(d[0]), &next, sizeof(next));
    qtest_memset(qts, area, 0xee, 4 * FEMU_G1_PAGE);
    g_assert_cmphex(femu_g1_dptr_io(&c, NVME_CMD_WRITE, 64, 16, &dptr), ==,
                    NVME_DATA_SGL_LEN_INVALID);
    g_assert_cmphex(femu_io_status & NVME_DNR, ==, NVME_DNR);
    g_assert_cmphex(femu_g1_dptr_io(&c, NVME_CMD_READ, 64, 16, &dptr), ==,
                    NVME_DATA_SGL_LEN_INVALID);
    g_assert_cmphex(femu_io_status & NVME_DNR, ==, NVME_DNR);
    g_assert_cmphex(femu_g1_dptr_io(&c, NVME_CMD_COMPARE, 64, 16, &dptr), ==,
                    NVME_DATA_SGL_LEN_INVALID);
    femu_g1_all(qts, area, 4 * FEMU_G1_PAGE, 0xee);
    /* the refused Write of 0xee bytes changed no block */
    g_assert_cmphex(femu_g1_rw(&c, NVME_CMD_READ, 64, 16, plain, list), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, plain), !=, 0xeeeeeeee);

    /* PRP1 at 0xffc; the list is the last two entries of its page */
    ents[0] = cpu_to_le64(area + femu_g1_prp_pieces[1].off);
    ents[1] = cpu_to_le64(area + femu_g1_prp_pieces[2].off);
    qtest_memwrite(qts, seg + FEMU_G1_PAGE - sizeof(ents), ents,
                   sizeof(ents));
    memset(&dptr, 0, sizeof(dptr));
    dptr.dptr.prp1 = cpu_to_le64(area + femu_g1_prp_pieces[0].off);
    dptr.dptr.prp2 = cpu_to_le64(seg + FEMU_G1_PAGE - sizeof(ents));
    femu_g1_layout_round(&c, 96, 16, &dptr, area, femu_g1_prp_pieces,
                         G_N_ELEMENTS(femu_g1_prp_pieces), plain, list, 12);

    /* PRP1 at 0x800 and a PRP2 page, for a transfer of one page */
    memset(&dptr, 0, sizeof(dptr));
    dptr.dptr.prp1 = cpu_to_le64(area + femu_g1_prp2_pieces[0].off);
    dptr.dptr.prp2 = cpu_to_le64(area + femu_g1_prp2_pieces[1].off);
    femu_g1_layout_round(&c, 112, 8, &dptr, area, femu_g1_prp2_pieces,
                         G_N_ELEMENTS(femu_g1_prp2_pieces), plain, list, 13);

    /*
     * Dataset Management, two ranges: blocks 128 to 135 in the last 16 bytes
     * of a page, blocks 168 to 175 at PRP2. The page after the first range
     * holds a range the command does not name, blocks 136 to 143.
     */
    qtest_memset(qts, plain, 0x5c, 2 * FEMU_G1_PAGE);
    g_assert_cmphex(femu_g1_rw(&c, NVME_CMD_WRITE, 128, 16, plain, list), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_g1_rw(&c, NVME_CMD_WRITE, 160, 16, plain, list), ==,
                    NVME_SUCCESS);
    qtest_memset(qts, area, 0, 4 * FEMU_G1_PAGE);
    for (i = 0; i < 3; i++) {
        static const uint64_t first[] = { 128, 136, 168 };
        static const uint32_t at[] = { 0x0ff0, 0x1000, 0x2000 };

        memset(range, 0, sizeof(range));
        stl_le_p(range + 4, 8);
        stq_le_p(range + 8, first[i]);
        qtest_memwrite(qts, area + at[i], range, sizeof(range));
    }
    memset(&dsm, 0, sizeof(dsm));
    dsm.opcode = NVME_CMD_DSM;
    dsm.nsid = cpu_to_le32(1);
    dsm.dptr.prp1 = cpu_to_le64(area + 0x0ff0);
    dsm.dptr.prp2 = cpu_to_le64(area + 0x2000);
    dsm.cdw10 = cpu_to_le32(1);
    dsm.cdw11 = cpu_to_le32(FEMU_DSM_AD);
    g_assert_cmphex(femu_io(&c, &dsm), ==, NVME_SUCCESS);
    for (i = 0; i < 4; i++) {
        static const uint64_t first[] = { 128, 136, 160, 168 };
        static const uint8_t want[] = { 0, 0x5c, 0x5c, 0 };

        qtest_memset(qts, plain, 0xee, FEMU_G1_PAGE);
        g_assert_cmphex(femu_g1_rw(&c, NVME_CMD_READ, first[i], 8, plain,
                                   list), ==, NVME_SUCCESS);
        femu_g1_all(qts, plain, FEMU_G1_PAGE, want[i]);
    }

    guest_free(alloc, seg);
    guest_free(alloc, list);
    guest_free(alloc, plain);
    guest_free(alloc, area);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Fused Compare and Write (fused_cw). Statuses are type and code, as
 * FEMU_SC() gives them.
 */
#define FUSED_INVALID   0x002
#define FUSED_FAILED    0x009
#define FUSED_MISSING   0x00a
#define FUSED_AWU       0x014
#define FUSED_CMP_FAIL  0x285
#define FUSED_BS        4096
#define FUSED_FIRST     1
#define FUSED_SECOND    2

static void femu_fused_cmd(NvmeCmd *cmd, uint8_t opcode, uint8_t fuse,
                           uint64_t slba, uint64_t buf, uint16_t nlb0,
                           uint16_t control)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;

    memset(cmd, 0, sizeof(*cmd));
    rw->opcode = opcode;
    rw->flags = fuse;
    rw->nsid = cpu_to_le32(1);
    rw->dptr.prp1 = cpu_to_le64(buf);
    rw->slba = cpu_to_le64(slba);
    rw->nlb = cpu_to_le16(nlb0);
    rw->control = cpu_to_le16(control);
}

/*
 * Collect @nr completions of @q and give each status by submit order.
 * Each CID must come back exactly once.
 */
static void femu_fused_collect(FemuCtrlState *c, FemuQueue *q, int nr,
                               uint16_t first_cid, uint16_t *st)
{
    bool seen[8] = { false };

    g_assert_cmpint(nr, <=, ARRAY_SIZE(seen));
    for (int k = 0; k < nr; k++) {
        uint64_t slot = q->cq_addr + q->cq_head * sizeof(NvmeCqe);
        NvmeCqe cqe;
        int waited = 0;
        uint16_t i;

        for (;;) {
            qtest_memread(c->pdev->bus->qts, slot, &cqe, sizeof(cqe));
            if ((le16_to_cpu(cqe.status) & 1) == q->phase) {
                break;
            }
            g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
            g_usleep(1000);
            waited++;
        }
        i = le16_to_cpu(cqe.cid) - first_cid;
        g_assert_cmpuint(i, <, nr);
        g_assert_false(seen[i]);
        seen[i] = true;
        st[i] = FEMU_SC(le16_to_cpu(cqe.status) >> 1);
        q->cq_head = (q->cq_head + 1) % ZAP_QDEPTH;
        if (q->cq_head == 0) {
            q->phase ^= 1;
        }
        qpci_io_writel(c->pdev, c->bar, femu_cq_doorbell(c, q->qid),
                       q->cq_head);
    }
}

/* send @nr commands with one doorbell write; give their statuses */
static void femu_fused_send(FemuCtrlState *c, FemuQueue *q, NvmeCmd *cmds,
                            int nr, uint16_t *st)
{
    uint16_t first = c->cid;

    for (int k = 0; k < nr; k++) {
        femu_zap_queue(c, q, &cmds[k]);
    }
    femu_zap_ring(c, q);
    femu_fused_collect(c, q, nr, first, st);
}

/* the pair Compare(@cmp) and Write(@wr) at @slba; @nlb0 is 0's based */
static void femu_fused_pair(FemuCtrlState *c, FemuQueue *q, uint64_t slba,
                            uint64_t cmp, uint64_t wr, uint16_t nlb0,
                            uint16_t control, uint16_t *st)
{
    NvmeCmd cmds[2];

    femu_fused_cmd(&cmds[0], NVME_CMD_COMPARE, FUSED_FIRST, slba, cmp,
                   nlb0, control);
    femu_fused_cmd(&cmds[1], NVME_CMD_WRITE, FUSED_SECOND, slba, wr,
                   nlb0, 0);
    femu_fused_send(c, q, cmds, 2, st);
}

static void femu_fused_expect(const char *what, uint16_t *st, uint16_t sc,
                              uint16_t sw)
{
    g_test_message("%s: Compare %03x, Write %03x", what, st[0], st[1]);
    g_assert_cmphex(st[0], ==, sc);
    g_assert_cmphex(st[1], ==, sw);
}

/* the 8 blocks at 0 read back @fill in every byte */
static void femu_pair_reads(FemuCtrlState *c, FemuQueue *q, uint64_t rd,
                            uint8_t fill)
{
    g_autofree uint8_t *got = g_malloc(FUSED_BS);
    NvmeCmd cmd;
    uint16_t st;

    femu_fused_cmd(&cmd, NVME_CMD_READ, 0, 0, rd, FUSED_BS / 512 - 1, 0);
    femu_fused_send(c, q, &cmd, 1, &st);
    g_assert_cmphex(st, ==, NVME_SUCCESS);
    qtest_bufread(c->pdev->bus->qts, rd, got, FUSED_BS);
    for (int k = 0; k < FUSED_BS; k++) {
        g_assert_cmphex(got[k], ==, fill);
    }
}

/*
 * The Write of a pair runs only when its Compare matches, and a pair that
 * breaks a rule of NVM 1.2 2.1.3.1 fails with the status that rule names.
 */
void femu_test_fused_cw(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q;
    uint16_t nlb0 = FUSED_BS / 512 - 1;
    uint64_t buf[4];
    uint64_t id_buf;
    NvmeIdCtrl id;
    NvmeCmd cmds[2];
    NvmeCmd cmd;
    uint16_t st[2];
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_zap_create_queue(&c, &q, 1);
    for (i = 0; i < 4; i++) {
        buf[i] = guest_alloc(alloc, FUSED_BS);
        qtest_memset(qts, buf[i], 0xa0 + i, FUSED_BS);
    }

    /* FUSES bit 0, and ACWU: 1 MiB of the largest format (8 KiB) */
    id_buf = guest_alloc(alloc, 4096);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_IDENTIFY;
    cmd.dptr.prp1 = cpu_to_le64(id_buf);
    cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_CTRL);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
    qtest_memread(qts, id_buf, &id, sizeof(id));
    g_assert_cmphex(le16_to_cpu(id.fuses), ==, 1);
    g_assert_cmpuint(le16_to_cpu(id.acwu), ==, 127);

    /* blocks 0 to 7 hold A */
    femu_fused_cmd(&cmd, NVME_CMD_WRITE, 0, 0, buf[0], nlb0, 0);
    femu_fused_send(&c, &q, &cmd, 1, st);
    g_assert_cmphex(st[0], ==, NVME_SUCCESS);

    /* a match writes B; a miscompare then leaves B */
    femu_fused_pair(&c, &q, 0, buf[0], buf[1], nlb0, 0, st);
    femu_fused_expect("match", st, NVME_SUCCESS, NVME_SUCCESS);
    femu_pair_reads(&c, &q, buf[3], 0xa1);
    femu_fused_pair(&c, &q, 0, buf[0], buf[2], nlb0, 0, st);
    femu_fused_expect("miscompare", st, FUSED_CMP_FAIL, FUSED_FAILED);
    femu_pair_reads(&c, &q, buf[3], 0xa1);

    /* the two commands name other blocks */
    femu_fused_cmd(&cmds[0], NVME_CMD_COMPARE, FUSED_FIRST, 0, buf[1],
                   nlb0, 0);
    femu_fused_cmd(&cmds[1], NVME_CMD_WRITE, FUSED_SECOND, 8, buf[2],
                   nlb0, 0);
    femu_fused_send(&c, &q, cmds, 2, st);
    femu_fused_expect("mismatch", st, FUSED_INVALID, FUSED_INVALID);

    /* a FIRST with no SECOND after it, then a SECOND alone */
    femu_fused_cmd(&cmds[0], NVME_CMD_COMPARE, FUSED_FIRST, 0, buf[1],
                   nlb0, 0);
    femu_fused_cmd(&cmds[1], NVME_CMD_READ, 0, 0, buf[3], nlb0, 0);
    femu_fused_send(&c, &q, cmds, 2, st);
    femu_fused_expect("first alone", st, FUSED_MISSING, NVME_SUCCESS);
    femu_fused_cmd(&cmd, NVME_CMD_WRITE, FUSED_SECOND, 0, buf[2],
                   nlb0, 0);
    femu_fused_send(&c, &q, &cmd, 1, st);
    g_assert_cmphex(st[0], ==, FUSED_MISSING);
    femu_pair_reads(&c, &q, buf[3], 0xa1);

    /* one block past ACWU, and a Compare with FUA */
    femu_fused_pair(&c, &q, 0, buf[1], buf[2], 128, 0, st);
    femu_fused_expect("acwu", st, FUSED_AWU, FUSED_FAILED);
    femu_fused_pair(&c, &q, 0, buf[1], buf[2], nlb0, NVME_RW_FUA, st);
    femu_fused_expect("fua", st, FUSED_INVALID, FUSED_FAILED);
    femu_pair_reads(&c, &q, buf[3], 0xa1);

    guest_free(alloc, id_buf);
    for (i = 0; i < 4; i++) {
        guest_free(alloc, buf[i]);
    }
    femu_queue_free(&c, &q);
    femu_disable(&c);
}

/* fused_cw is refused where a pair cannot stay atomic */
void femu_test_fused_cw_refused(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'femu_mode':3", "mode" },
        { "'cancel':true", "cancel" },
        { "'reservations':true", "reservations" },
        { "'femu_mode':1,'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,"
          "'blks_per_pl':80,'pls_per_lun':1,'luns_per_ch':1,'nchs':1,"
          "'buffer_size':16,'vwc':1,'power_loss':true", "power_loss" },
        { "'femu_mode':1,'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,"
          "'blks_per_pl':80,'pls_per_lun':1,'luns_per_ch':1,'nchs':1,"
          "'buffer_size':16,'buffer_low_pcent':25,'buffer_adaptive':true",
          "buffer_adaptive" },
        { "'meta':8,'mc':3", "metadata" },
        { "'oncs':412", "Compare" },
        { "'mdts':1,'nlbaf':6", "MDTS" },
        { "'pcie_bandwidth_mbps':1000", "host link" },
    };

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        for (int on = 1; on >= 0; on--) {
            g_autofree char *cmd = NULL;
            QDict *rsp;

            cmd = g_strdup_printf("{'execute':'device_add','arguments':{"
                                  "'driver':'femu','id':'fcw','addr':'5',"
                                  "'devsz_mb':4,'fused_cw':%s,%s}}",
                                  on ? "true" : "false", cases[i].opts);
            rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
            if (on) {
                const char *desc;

                g_assert_true(qdict_haskey(rsp, "error"));
                desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
                g_test_message("%s: %s", cases[i].opts, desc);
                g_assert_nonnull(strstr(desc, "fused_cw"));
                g_assert_nonnull(strstr(desc, cases[i].msg));
            } else {
                if (!qdict_haskey(rsp, "return")) {
                    g_test_message("control %s refused: %s", cases[i].opts,
                                   qdict_get_str(qdict_get_qdict(rsp,
                                                 "error"), "desc"));
                    g_assert_not_reached();
                }
                qpci_unplug_acpi_device_test(qts, "fcw", 5);
            }
            qobject_unref(rsp);
        }
    }
}

/*
 * A pair is atomic against a Write on another poller. x-copy-hold stops
 * the pair after its compare, inside its range lock. The Write must wait
 * for the lock (x-range-waits), and once the pair goes on, the blocks
 * hold the Write's data: pair, then Write. Without the lock the Write
 * completes during the hold.
 */
void femu_test_fused_lock(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q1;
    FemuQueue q2;
    uint16_t nlb0 = FUSED_BS / 512 - 1;
    uint64_t buf[4];
    NvmeCmd cmds[2];
    NvmeCmd cmd;
    uint16_t first;
    uint16_t st[2];
    bool early = false;
    uint64_t waits;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_zap_create_queue(&c, &q1, 1);
    femu_zap_create_queue(&c, &q2, 2);
    for (i = 0; i < 4; i++) {
        buf[i] = guest_alloc(alloc, FUSED_BS);
        qtest_memset(qts, buf[i], 0xa0 + i, FUSED_BS);
    }
    femu_fused_cmd(&cmd, NVME_CMD_WRITE, 0, 0, buf[0], nlb0, 0);
    femu_fused_send(&c, &q1, &cmd, 1, st);
    g_assert_cmphex(st[0], ==, NVME_SUCCESS);

    femu_rwa_hold(qts, 1);
    first = c.cid;
    femu_fused_cmd(&cmds[0], NVME_CMD_COMPARE, FUSED_FIRST, 0, buf[0],
                   nlb0, 0);
    femu_fused_cmd(&cmds[1], NVME_CMD_WRITE, FUSED_SECOND, 0, buf[1],
                   nlb0, 0);
    femu_zap_queue(&c, &q1, &cmds[0]);
    femu_zap_queue(&c, &q1, &cmds[1]);
    femu_zap_ring(&c, &q1);
    for (i = 0; i < FEMU_POLL_LIMIT_MS && !femu_rwa_get(qts, "x-copy-held");
         i++) {
        g_usleep(1000);
    }
    g_assert_cmpuint(femu_rwa_get(qts, "x-copy-held"), ==, 1);

    waits = femu_rwa_get(qts, "x-range-waits");
    femu_fused_cmd(&cmd, NVME_CMD_WRITE, 0, 0, buf[2], nlb0, 0);
    femu_zap_queue(&c, &q2, &cmd);
    femu_zap_ring(&c, &q2);
    for (i = 0; i < FEMU_POLL_LIMIT_MS && !early &&
         femu_rwa_get(qts, "x-range-waits") == waits; i++) {
        g_usleep(1000);
        early = femu_rwa_cq_ready(&c, &q2);
    }
    g_assert_cmpuint(femu_rwa_get(qts, "x-copy-held"), ==, 1);
    g_assert_false(early);
    g_assert_cmpuint(femu_rwa_get(qts, "x-range-waits"), >, waits);
    femu_rwa_hold(qts, 0);
    femu_fused_collect(&c, &q1, 2, first, st);
    femu_fused_expect("held pair", st, NVME_SUCCESS, NVME_SUCCESS);
    g_assert_cmpint(femu_zap_complete(&c, &q2, NULL), ==, NVME_SUCCESS);
    g_assert_false(early);
    femu_pair_reads(&c, &q1, buf[3], 0xa2);

    for (i = 0; i < 4; i++) {
        guest_free(alloc, buf[i]);
    }
    femu_queue_free(&c, &q2);
    femu_queue_free(&c, &q1);
    femu_disable(&c);
}

static void femu_fused_ftl_hold(QTestState *qts, bool hold)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/fcl',"
                           "'property':'x-ftl-hold','value':%d}}", hold);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

static uint32_t femu_fused_inflight(QTestState *qts)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/fcl',"
                           "'property':'x-fused-inflight'}}");
    uint32_t v;

    g_assert_true(qdict_haskey(rsp, "return"));
    v = qdict_get_int(rsp, "return");
    qobject_unref(rsp);
    return v;
}

/*
 * Stage the pair Compare(@cmp) and Write(@wr) at 0 while the FTL is held,
 * and wait until the fetch took it (x-fused-inflight is 1).
 */
static uint16_t femu_fused_stage_held(FemuCtrlState *c, FemuQueue *q,
                                      uint64_t cmp, uint64_t wr)
{
    QTestState *qts = c->pdev->bus->qts;
    NvmeCmd cmds[2];
    uint16_t first = c->cid;
    int i;

    femu_fused_ftl_hold(qts, true);
    femu_fused_cmd(&cmds[0], NVME_CMD_COMPARE, FUSED_FIRST, 0, cmp,
                   FUSED_BS / 512 - 1, 0);
    femu_fused_cmd(&cmds[1], NVME_CMD_WRITE, FUSED_SECOND, 0, wr,
                   FUSED_BS / 512 - 1, 0);
    femu_zap_queue(c, q, &cmds[0]);
    femu_zap_queue(c, q, &cmds[1]);
    femu_zap_ring(c, q);
    for (i = 0; i < FEMU_POLL_LIMIT_MS && femu_fused_inflight(qts) != 1;
         i++) {
        g_usleep(1000);
    }
    g_assert_cmpuint(femu_fused_inflight(qts), ==, 1);
    return first;
}

/* Delete queue @q: the SQ, a check that its CQ got no entry, the CQ */
static void femu_fused_delete_queue(FemuCtrlState *c, FemuQueue *q)
{
    QTestState *qts = c->pdev->bus->qts;
    size_t len = ZAP_QDEPTH * sizeof(NvmeCqe);
    g_autofree uint8_t *before = g_malloc(len);
    g_autofree uint8_t *after = g_malloc(len);
    NvmeCmd cmd;

    qtest_memread(qts, q->cq_addr, before, len);
    g_assert_cmphex(FEMU_SC(femu_delete_sq(c, q->qid)), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_fused_inflight(qts), ==, 0);
    femu_fused_ftl_hold(qts, false);
    g_usleep(20 * 1000);
    qtest_memread(qts, q->cq_addr, after, len);
    g_assert_cmpint(memcmp(before, after, len), ==, 0);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_DELETE_CQ;
    cmd.cdw10 = cpu_to_le32(q->qid);
    g_assert_cmphex(FEMU_SC(femu_admin(c, &cmd)), ==, NVME_SUCCESS);
}

/*
 * A bbssd pair waits for the FTL thread with its Write staged. A Sanitize
 * or a Format ends it at once: the Compare with the status of the
 * operation, the Write with 09h. The blocks read as zeros, so a pair that
 * ran anyway would match and land. A deleted SQ drops its pair with no
 * completion. 17 drops in a row must give back each of the 16 pair slots,
 * or the last pair never runs.
 */
void femu_test_fused_life(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q;
    uint64_t buf[3];
    uint16_t first;
    uint16_t st[2];
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_zap_create_queue(&c, &q, 1);
    for (i = 0; i < 3; i++) {
        buf[i] = guest_alloc(alloc, FUSED_BS);
    }
    qtest_memset(qts, buf[0], 0, FUSED_BS);
    qtest_memset(qts, buf[1], 0xb1, FUSED_BS);

    /* Sanitize (Block Erase, in the background): the pair ends at start */
    first = femu_fused_stage_held(&c, &q, buf[0], buf[1]);
    g_assert_cmphex(femu_sanitize(&c, 0x2), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_fused_inflight(qts), ==, 0);
    femu_fused_ftl_hold(qts, false);
    femu_fused_collect(&c, &q, 2, first, st);
    femu_fused_expect("pair at Sanitize", st, 0x01d,
                      FUSED_FAILED);
    /* sanitize_ms runs on the virtual clock, which qtest steps */
    g_assert_cmphex(femu_sstat(&c, buf[2], NULL) & 0x7, ==, 0x2);
    qtest_clock_step(qts, 450 * 1000 * 1000LL);
    g_assert_cmphex(femu_sstat(&c, buf[2], NULL) & 0x7, ==, 0x1);
    femu_pair_reads(&c, &q, buf[2], 0);

    /* Format */
    first = femu_fused_stage_held(&c, &q, buf[0], buf[1]);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_fused_inflight(qts), ==, 0);
    femu_fused_ftl_hold(qts, false);
    femu_fused_collect(&c, &q, 2, first, st);
    femu_fused_expect("pair at Format", st, 0x084, FUSED_FAILED);
    femu_pair_reads(&c, &q, buf[2], 0);

    /* Delete I/O SQ: the pair goes with its queue, with no completion */
    for (i = 0; i <= 16; i++) {
        femu_fused_stage_held(&c, &q, buf[0], buf[1]);
        femu_fused_delete_queue(&c, &q);
        femu_queue_free(&c, &q);
        femu_zap_create_queue(&c, &q, 1);
    }
    femu_pair_reads(&c, &q, buf[2], 0);
    femu_fused_pair(&c, &q, 0, buf[0], buf[1], FUSED_BS / 512 - 1, 0, st);
    femu_fused_expect("pair after 17 drops", st, NVME_SUCCESS, NVME_SUCCESS);
    femu_pair_reads(&c, &q, buf[2], 0xb1);

    for (i = 0; i < 3; i++) {
        guest_free(alloc, buf[i]);
    }
    femu_queue_free(&c, &q);
    femu_disable(&c);
}
