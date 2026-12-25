/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Unit tests for FemuPolicyOps v1 runtime plugin ABI and libfemu-core wiring.
 */

#include "qemu/osdep.h"
#include "hw/femu/inc/femu-model.h"
#include "hw/femu/femu-plugin-loader.h"

#ifndef FEMU_TEST_PLUGIN_PATH
#define FEMU_TEST_PLUGIN_PATH "./example-policy-plugin.so"
#endif

static const char *resolve_plugin_path(void)
{
    const char *env = getenv("FEMU_TEST_PLUGIN_SO");

    if (env && *env) {
        return env;
    }
    if (g_file_test(FEMU_TEST_PLUGIN_PATH, G_FILE_TEST_EXISTS)) {
        return FEMU_TEST_PLUGIN_PATH;
    }
    if (g_file_test("hw/femu/tests/example-policy-plugin.so",
                    G_FILE_TEST_EXISTS)) {
        return "hw/femu/tests/example-policy-plugin.so";
    }
    return FEMU_TEST_PLUGIN_PATH;
}

static void test_plugin_loader_errors(void)
{
    FemuPluginDeviceInfo info = { .abi_version = FEMU_PLUGIN_ABI_VERSION };
    char *err = NULL;
    FemuPluginInstance *inst;

    inst = femu_plugin_load("", &info, &err);
    g_assert_null(inst);
    g_assert_nonnull(err);
    g_free(err);
    err = NULL;

    inst = femu_plugin_load("/nonexistent/femu-plugin-does-not-exist.so",
                            &info, &err);
    g_assert_null(inst);
    g_assert_nonnull(err);
    g_free(err);
    err = NULL;

    info.arg = "fail_init";
    inst = femu_plugin_load(resolve_plugin_path(), &info, &err);
    g_assert_null(inst);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "requested init failure"));
    g_free(err);
}

static void test_plugin_engine_gc_classify_and_vendor(void)
{
    FemuBlockConfig cfg;
    FemuBlockEngine *eng;
    FtlEngineStats st;
    char *err = NULL;
    uint32_t buf[8] = { 0 };
    uint16_t vstatus = 0xffff;
    uint32_t vdw0 = 0;
    uint64_t vlat = 0;

    femu_block_config_default(&cfg);
    cfg.devsz_mb = 3;
    cfg.nchs = 2;
    cfg.luns_per_ch = 2;
    cfg.pgs_per_blk = 16;
    cfg.blks_per_pl = 20;
    cfg.gc_thres_pcent = 70;
    cfg.gc_thres_pcent_high = 85;
    cfg.policy_plugin = resolve_plugin_path();
    cfg.policy_plugin_arg = "mode=oldest,skip_even";

    eng = ftl_engine_create(&cfg, &err);
    g_assert_null(err);
    g_assert_nonnull(eng);

    for (uint64_t step = 0; step < 1800; step++) {
        uint64_t lpn = (step * 17ULL) % 768ULL;
        FemuIssue iss = {
            .id = step + 1,
            .arrival_ns = step * 10000ULL,
            .sequence = step + 1,
        };
        FtlIo wio = {
            .op = FTL_OP_WRITE,
            .nsid = 1,
            .slba = lpn * 8ULL,
            .nlb = 8,
        };

        g_assert_cmpuint(ftl_submit(eng, &iss, &wio).status, ==,
                         FEMU_MODEL_OK);
    }

    {
        FemuIssue viss = { .id = 9000, .arrival_ns = 90000000ULL };
        bool handled = ftl_engine_vendor_cmd(eng, &viss, 0xc2, 1, 32,
                                             0x11223344U, buf, sizeof(buf),
                                             &vstatus, &vdw0, &vlat);

        g_assert_true(handled);
        g_assert_cmpuint(vstatus, ==, 0);
        g_assert_cmpuint(vlat, ==, 12345ULL);
        g_assert_cmpuint(buf[0], ==, 0xfe40c201U);
        g_assert_cmpuint(buf[1], >, 0);
        g_assert_cmpuint(buf[7], ==, 0x11223344U ^ 0xfe40c201U);
        g_assert_cmpuint(vdw0, ==, buf[1]);
    }

    ftl_engine_stats(eng, &st);
    g_assert_cmpuint(st.plugin_victim_calls, >, 0);
    g_assert_cmpuint(st.plugin_classify_calls, ==, 1800);
    g_assert_cmpuint(st.plugin_vendor_calls, ==, 1);
    g_assert_true(ftl_engine_check_invariants(eng, &err));
    g_assert_null(err);

    ftl_engine_destroy(eng);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/femu/plugin-abi/loader-errors",
                    test_plugin_loader_errors);
    g_test_add_func("/femu/plugin-abi/engine-gc-classify-vendor",
                    test_plugin_engine_gc_classify_and_vendor);
    return g_test_run();
}
