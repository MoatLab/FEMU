/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef FEMU_TEST_REG_H
#define FEMU_TEST_REG_H

#include "femu-test.h"


/*
 * Program disturb tests. A single-LUN device with 16-page blocks puts page k
 * of a fresh device on page k of block 0, line 0. The ECC step is 10 ms, so
 * one tier stands far above the read time and the few ms a die can be busy.
 */
/* a one-channel bbssd device for the ONFI timing tests; luns_per_ch follows */
#define FEMU_ONFI_GEO \
    "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8," \
    "pgs_per_blk=16,blks_per_pl=24,pls_per_lun=1,nchs=1,"
#define FEMU_PD_GEO \
    "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8," \
    "pgs_per_blk=16,blks_per_pl=24,pls_per_lun=1,luns_per_ch=1,nchs=1," \
    "ecc_step_ns=10000000"

#define FEMU_LSI_DEV    "id=lsi-test,oncs=0x19f"
/* the same on a -device line, where a comma in a value is written twice */
#define KV_MODEL_TEST_OPT \
    "0.02,,0,,0,,0.03,,0.08" ",,0,,0,,0,,0,,0,,0,,0,,0,,0,,0" \
    ",,0,,0,,0,,0,,0,,0,,0,,0,,0,,0" ",,0,,0,,0,,0,,0,,0,,0,,0,,0,,0" ",,0"

/*
 * kv_index=lsm tests. Keys are 8 bytes whose byte order is the order of
 * the number, so List order can be checked as numbers.
 */
#define FEMU_LSM_KNOBS \
    "kv_index=lsm,kv_lsm_memtable_keys=16,kv_lsm_size_ratio=2,"

#define FEMU_CAPS_GEO \
    "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1," \
    "luns_per_ch=4,nchs=4"
/*
 * plm with GC: 80 lines of 16 pages, 48 of them user data. The tests of
 * the burst preparation set plm_ndwin_gc_us=0; the paced tests use
 * FEMU_PLM_PACE_GEO.
 */
#define FEMU_PLM_GC_GEO \
    "femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,pgs_per_blk=16," \
    "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,gc_thres_pcent=90," \
    "gc_thres_pcent_high=95,rrl=on,plm=on,subsys=plmsub,plm_ndwin_gc_us=0"
/* ... with a DTWIN that no test outlasts (DTWTM one hour) */
#define FEMU_PLM_GC_LONG FEMU_PLM_GC_GEO ",plm_dtwin_ms=3600000"
/*
 * paced GC: 2 x 2 LUNs, 32 lines of 256 pages, 16 of them user data;
 * gc_thres_lines 3, gc_thres_lines_high 1, NDWIN target 10
 */
#define FEMU_PLM_PACE_GEO \
    "femu_mode=1,devsz_mb=16,secsz=512,secs_per_pg=8,pgs_per_blk=64," \
    "blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2,gc_thres_pcent=90," \
    "gc_thres_pcent_high=95,rrl=on,plm=on,subsys=plmsub," \
    "plm_dtwin_ms=3600000,plm_ndwin_lines=10"
/* a Set 14h DTWIN waits 2 s in NDWIN (NTWTML) */
#define FEMU_PLM_HOLD \
    "id=plmh,femu_mode=1,rrl=on,plm=on,subsys=plmsub,plm_ndwin_ms=3000," \
    "plm_ndwin_min_ms=2000,plm_ndwin_gc_us=0," FEMU_CAPS_GEO
/* gc_thres_base: 64 lines of 32 pages; op_pcent=7 leaves 4 spare lines */
#define GC_LINES_DEV "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8," \
    "pgs_per_blk=8,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,nchs=2,"
/* the same lines on CSD; op_pcent does not size a CSD namespace: 32 lines */
#define GC_LINES_CSD "id=gc-test,femu_mode=4,devsz_mb=4,secsz=512," \
    "secs_per_pg=8,pgs_per_blk=8,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2," \
    "nchs=2,fdm_size=16"
#define FEMU_CPS_OPTS   "femu_mode=4,fdm_size=16,csd_slm_size=4,csd_cp=on," \
                        "nr_cu=2"

/*
 * The pSLC tier (tier_mode=static). The geometry has 4 dies of 48-page TLC
 * blocks: a dense line holds 192 pages and a pool line 4 x 16 = 64 pages.
 * tier_static_mb=1 is 256 pages, so the pool takes 4 lines.
 */
#define FEMU_TIER_GEO \
    "secsz=512,secs_per_pg=8,pgs_per_blk=48,blks_per_pl=32,pls_per_lun=1," \
    "luns_per_ch=2,nchs=2,nand_cell_type=3"

void *femu_create(void *pci_bus, QGuestAllocator *alloc, void *addr);
extern const FtlTraceMp ftl_trace_mp_off;
extern const FtlTraceMp ftl_trace_mp_fdp;
extern const FtlTraceMp ftl_trace_mp_on;
extern const FtlTraceVar ftl_trace_fdp_placement;
extern const FtlTraceVar ftl_trace_fdp_placement_ii;
extern const FtlTraceVar ftl_trace_fdp_noisy;
extern const FtlTraceVar ftl_trace_fdp_noisy_ii;
extern const FtlTraceVar ftl_trace_fdp_trim;
extern const FtlTraceVar ftl_trace_fdp_reread;
extern const FtlTraceVar ftl_trace_read_reclaim;
void *femu_cb_page_before(GString *cmd_line, void *arg);
extern FemuWideLba femu_wide_4k;
extern FemuWideLba femu_wide_8k;
extern FemuWideLba femu_wide_fdp;
extern bool femu_zoned;
extern bool femu_vwc;
extern const FemuIoFuzz femu_io_fuzz_conv;
extern const FemuIoFuzz femu_io_fuzz_zoned;
extern const FemuIoFuzz femu_io_fuzz_fdp;
extern const FemuOc12TraceWant femu_oc12_trace_want[2];
void *femu_csd_warn_before(GString *cmd_line, void *arg);
void *femu_ns_subsys_before(GString *cmd_line, void *arg);
void *femu_shared_before(GString *cmd_line, void *arg);
extern const FemuIdentity femu_id_nossd;
extern const FemuIdentity femu_id_bbssd;
extern const FemuIdentity femu_id_kvssd;
extern const FemuWrrCase femu_wrr_cases[6];
extern const FemuPreconCase femu_precon_base;
extern const FemuPreconCase femu_precon_seq;
extern const FemuPreconCase femu_precon_policy;
extern const FemuPreconCase femu_precon_buffer;
extern const FemuPreconCase femu_precon_wear;
extern const FemuPreconCase femu_precon_pace;
extern const FemuPreconCase femu_precon_break;
extern const FemuPreconCase femu_precon_short;
extern const FemuPreconCase femu_precon_permuted_hotcold;
void *femu_rot_before(GString *cmd_line, void *arg);
void *femu_rrl_before(GString *cmd_line, void *arg);
void *femu_plm_before(GString *cmd_line, void *arg);
void *femu_kpio_subsys_before(GString *cmd_line, void *arg);
void *femu_kpio_shared_before(GString *cmd_line, void *arg);
void *femu_ocp_before(GString *cmd_line, void *arg);
extern const FemuCapsCfg femu_caps_cfgs[29];
extern const char *const femu_tier_gc_policies[5];
extern const FemuG1CqfSize femu_g1_cqf_pow2;
extern const FemuG1CqfSize femu_g1_cqf_odd;

void femu_register_tests_core(void);
void femu_register_tests_bbssd_a(void);
void femu_register_tests_bbssd_b(void);
void femu_register_tests_modes(void);

#endif /* FEMU_TEST_REG_H */
