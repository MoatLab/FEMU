/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef FEMU_TEST_BBSSD_H
#define FEMU_TEST_BBSSD_H

#include "femu-test.h"

#define FEMU_PD_STEP_NS         10000000ULL
#define FEMU_CNS_ENDGRP_LIST    0x19
#define FEMU_LOG_SANITIZE       0x81
#define FEMU_CMD_SIZE_LIMIT     0x183

#define FEMU_CMD_ABORT_REQ      0x007

#define FEMU_FID_POWER_LIMIT    0x23
#define FEMU_PL_W(w)            (2u << 16 | (w) * 100)  /* PLS 10b */

/*
 * The S3 tests use one channel, one LUN and 80 lines of 16 pages, with
 * 48 lines of user data (768 pages). gc_thres_lines is 7 and
 * gc_thres_lines_high is 4, so the default NDWIN target is 7.
 */
#define FEMU_PLM_USER_PGS   768

/* fields of x-plm-ftl */
enum {
    FEMU_PLMF_HOLD,
    FEMU_PLMF_PREP,
    FEMU_PLMF_STALLED,
    FEMU_PLMF_FREE,
    FEMU_PLMF_TARGET,
    FEMU_PLMF_STEPS,
    FEMU_PLMF_ERASES,
    FEMU_PLMF_COPIES,
    FEMU_PLMF_RECLAIMS,
    FEMU_PLMF_BGPAGES,
    FEMU_PLMF_N,
};

/* offsets of the plm NDWIN record in log C0h */
enum {
    FEMU_PLMR_NDWINS = 352,
    FEMU_PLMR_SEQ = 360,
    FEMU_PLMR_MS = 368,
    FEMU_PLMR_TARGET = 376,
    FEMU_PLMR_FREE0 = 384,
    FEMU_PLMR_FREE1 = 392,
    FEMU_PLMR_VICTIMS0 = 400,
    FEMU_PLMR_AHEAD0 = 408,
    FEMU_PLMR_AHEAD_MAX = 416,
    FEMU_PLMR_COPIES = 424,
    FEMU_PLMR_ERASES = 432,
    FEMU_PLMR_GC_LUN = 440,
    FEMU_PLMR_BG = 448,
    FEMU_PLMR_PREP = 456,
    FEMU_PLMR_FORCED = 464,
    FEMU_PLMR_WALL = 472,
    FEMU_PLMR_GC_TOTAL = 480,
    FEMU_PLMR_LUNS = 488,
};

/*
 * The paced GC tests (plm_ndwin_gc_us). Unless a test says other, the
 * device has 2 channels of 2 LUNs, lines of 4 blocks of 64 pages (256
 * pages), 32 lines and 16 lines of user data (4096 pages).
 * gc_thres_lines is 3, gc_thres_lines_high 1 and the NDWIN target 10.
 */
#define FEMU_PACE_CMD       32      /* pages of one write command */

/* fields of x-plm-pace */
enum {
    FEMU_PACE_NS,
    FEMU_PACE_OPEN,
    FEMU_PACE_READY,
    FEMU_PACE_STALLED,
    FEMU_PACE_GC_LEAD,
    FEMU_PACE_MEDIA_LEAD,
    FEMU_PACE_CAP,
    FEMU_PACE_RD_MAX,
    FEMU_PACE_WAITS,
    FEMU_PACE_N,
};

/* the fields of x-tier-check, in order */
enum {
    TIER_LINES, TIER_LINE_PGS, TIER_FREE, TIER_CLOSED, TIER_OPEN, TIER_VALID,
    TIER_HOST_PSLC, TIER_HOST_DENSE, TIER_FOLD_PAGES, TIER_FOLDS,
    TIER_ERASES, TIER_BAD_RANGE, TIER_BAD_QUEUE, TIER_BAD_COUNT,
    TIER_BAD_MAP, TIER_BAD_RESERVE, TIER_BAD_PLACE, TIER_STALE,
    TIER_DAMAGE, TIER_FOLD_NS, TIER_FOLD_PROG_NS, TIER_FOLD_ERASE_NS,
    TIER_BUSY, TIER_DYN, TIER_ALLOWED, TIER_BAD_LIVE, TIER_BAD_DYN,
    TIER_CAP_FAIL, TIER_RULE_B, TIER_RULE_C, TIER_IDLE_STEPS,
    TIER_IDLE_FOLDS, TIER_IDLE_PAGES, TIER_IDLE_EARLY, TIER_FOLD_OPEN,
    TIER_UPKEEP_STEPS, TIER_BG_DEFERS, TIER_FOLD_HELD, TIER_SEALS,
    TIER_SEAL_SHORT, TIER_FOLD_SUSP, TIER_SEAL_WAITS,
    TIER_FIELDS,
};

/*
 * flush-lie and fua-lie. Each test boots devices that differ only in
 * their events_file: the lie runs on one, and its twin has a line that
 * never selects, so the same commands keep their data there.
 */
typedef struct FemuLieDev {
    const char *id;
    int addr;                   /* PCI slot; -device reads addr= as hex */
    const char *props;
    const char *lines;
    FemuCtrlState c;
    QPCIDevice *pdev;
} FemuLieDev;

#define FEMU_LIE_PL     "femu_mode=1,buffer_size=16,vwc=1,power_loss=on"

void femu_place_fail_id(QTestState *qts, const char *id, uint32_t n);
int64_t femu_nand_pages(QTestState *qts);
uint16_t femu_flush_sc(FemuCtrlState *c);
char *femu_line_state(QTestState *qts,  const char *path,  int id,
                      uint64_t *vpc);
uint64_t femu_pd_read_ns(FemuCtrlState *c,  QTestState *qts,  uint64_t page,
                         uint64_t buf);
uint64_t femu_pd_write_ns(FemuCtrlState *c,  QTestState *qts,  uint64_t page,
                          uint32_t npages,  uint64_t buf,  uint64_t list);
uint32_t femu_free_lines(QTestState *qts);
void femu_tp_hold(QTestState *qts, const char *path, bool hold);
uint16_t femu_dealloc_lba(FemuCtrlState *c, uint64_t lba, uint64_t buf);
void femu_dftl_tp_pending(FemuCtrlState *c,  const char *path,  uint64_t buf,
                          uint64_t list,  uint32_t free);
void femu_parity_counters(QTestState *qts,  uint64_t *parity,
                          uint64_t *degraded,  double *waf);
bool femu_rain_fail(QTestState *qts, int die);
uint64_t femu_rain_trace(QTestState *qts, int i);
uint8_t femu_rain_spare(FemuCtrlState *c, uint64_t buf, uint8_t *cw);
void femu_rain_check(QTestState *qts,  uint64_t *nfail,  uint64_t *left,
                     uint64_t *moved);
uint16_t femu_hmb_set(FemuCtrlState *c,  bool ehm,  uint32_t hsize,
                      uint64_t list,  uint32_t entries);
int64_t femu_timed_read(FemuCtrlState *c, uint64_t page, uint64_t buf);
void femu_stage_hold(QTestState *qts, uint32_t ms);
uint32_t femu_csts(FemuCtrlState *c);
void femu_power_cut(FemuCtrlState *c);
void femu_power_write(FemuCtrlState *c,  uint64_t buf,  uint32_t nsid,
                      uint64_t lba,  uint16_t nlb,  uint8_t pattern,
                      bool fua);
void femu_power_flush(FemuCtrlState *c, uint32_t nsid);
const char *femu_events_field(QTestState *qts,  const char *id,  int i,
                              const char *key,  QDict **rsp);
int64_t femu_events_ran(QTestState *qts, const char *id, int i);
char *femu_fault_sel(QTestState *qts, const char *id);
uint64_t femu_fault_sel_field(QTestState *qts, const char *id, int i, int f);
uint16_t femu_fs_io(FemuCtrlState *c,  uint8_t opc,  uint64_t slba,
                    uint16_t nlb,  bool fua,  uint64_t buf);
void femu_cut_power(QTestState *qts, const char *id);
uint16_t femu_ocp_log_ns(FemuCtrlState *c,  uint8_t lid,  uint8_t uidx,
                         uint32_t nsid,  uint32_t off,  uint64_t buf,
                         uint32_t len);
uint16_t femu_ocp_log(FemuCtrlState *c,  uint8_t lid,  uint8_t uidx,
                      uint32_t off,  uint64_t buf,  uint32_t len);
uint16_t femu_ocp_feat(FemuCtrlState *c,  bool set,  uint8_t fid,
                       uint8_t sel_or_sv,  uint8_t uidx,  uint32_t dw11,
                       uint32_t *result);
uint64_t femu_ocp_c0h_field(FemuCtrlState *c, uint64_t buf, int off);
uint64_t femu_model_ns(QTestState *qts, const char *id);
uint32_t femu_ps_now(FemuCtrlState *c);
uint16_t femu_pl(FemuCtrlState *c, uint32_t dw13, bool save);
uint32_t femu_pl_read(FemuCtrlState *c, uint8_t sel);
void femu_pl_check_id(FemuCtrlState *c,  uint64_t buf,  uint8_t npss,
                      uint16_t mp0);
QDict *femu_stages_ns(QTestState *qts, uint32_t nsid, bool reset, QDict **rsp);
int64_t femu_stage_count(QDict *cls);
uint16_t femu_sdc_read(FemuCtrlState *c,  uint64_t buf,  uint64_t lba,
                       uint8_t *b0,  uint8_t *b1);
uint64_t femu_gci_state(QTestState *qts, int *v);
void femu_gci_hold(QTestState *qts, bool on);
char *femu_gci_kick(QTestState *qts);
void femu_maint_state(QTestState *qts, uint64_t *v);
char *femu_maint_kick_work(QTestState *qts);
void femu_gci_dead_lines(FemuCtrlState *c, QTestState *qts, uint64_t buf);
void femu_rber_state(QTestState *qts, uint64_t *v);
void femu_rber_script(QTestState *qts, const char *u);
int64_t femu_rber_read_st(FemuCtrlState *c,  uint64_t buf,  uint64_t lpn,
                          uint16_t status);
int64_t femu_rber_read(FemuCtrlState *c, uint64_t buf, uint64_t lpn);
void femu_err_smart(FemuCtrlState *c,  uint64_t log,  uint64_t *media,
                    uint64_t *entries);
uint64_t femu_rrl_media_errors(FemuCtrlState *c, uint64_t log);
bool femu_plm_zero(const uint8_t *p, size_t len);
uint16_t femu_plm_admin(FemuCtrlState *c,  uint8_t opcode,  uint32_t nsid,
                        uint32_t dw10,  uint32_t dw11,  uint32_t dw12,
                        uint64_t buf,  uint32_t *res);
uint16_t femu_plm_get(FemuCtrlState *c,  uint8_t fid,  uint8_t sel,
                      uint32_t nsid,  uint32_t dw11,  uint64_t buf,
                      uint32_t *res);
uint16_t femu_plm_set(FemuCtrlState *c,  uint8_t fid,  bool sv,
                      uint32_t nsid,  uint32_t dw11,  uint32_t dw12,
                      uint64_t buf);
void femu_plm_cfg(uint8_t *cfg,  uint16_t enev,  uint64_t dtrt,
                  uint64_t dtwt,  uint64_t dttt);
uint16_t femu_plm_set13(FemuCtrlState *c,  uint32_t dw12,  const uint8_t *cfg,
                        uint64_t buf);
uint16_t femu_plm_log(FemuCtrlState *c,  uint8_t lid,  uint16_t lsi,
                      bool rae,  uint64_t off,  uint32_t len,  uint64_t buf,
                      uint8_t *out);
void femu_plm_log0a(FemuCtrlState *c, bool rae, uint64_t buf, uint8_t *log);
void femu_plm_ftl(QTestState *qts, const char *id, int64_t *v);
void femu_plm_dtwwt(QTestState *qts, const char *id, int dtwwt);
void femu_plm_start(FemuCtrlState *c, uint64_t buf, uint32_t w);
uint16_t femu_plm_trim(FemuCtrlState *c,  uint64_t buf,  uint64_t page,
                       uint32_t npages);
void femu_plm_wait(QTestState *qts,  const char *id,  int f,  int64_t want,
                   int ms,  int64_t *v);
void femu_plm_c0(FemuCtrlState *c, uint64_t buf, uint8_t *log);
uint64_t femu_plmr(const uint8_t *log, int off);
void femu_plm_enable(FemuCtrlState *c, uint64_t buf, uint16_t enev);
void femu_plm_win(FemuCtrlState *c, uint64_t buf, uint32_t w);
uint16_t femu_plm_pages(FemuCtrlState *c,  uint8_t op,  uint64_t page,
                        uint32_t npages,  uint64_t data,  uint64_t list);
uint16_t femu_plm_send(FemuCtrlState *c,  uint8_t opcode,  uint32_t nsid,
                       uint32_t dw10,  uint32_t dw11,  uint32_t dw12,
                       uint64_t buf);
uint16_t femu_plm_next(FemuCtrlState *c, uint16_t cid, uint32_t *res);
uint16_t femu_plm_hold_start(FemuCtrlState *c, uint64_t buf);
void femu_plm_hold_check(FemuCtrlState *c,  uint64_t buf,  const char *id,
                         uint32_t w,  int hold,  int prep);
void femu_pace_get(QTestState *qts, const char *id, int64_t *v);
void femu_pace_set(QTestState *qts,  const char *id,  const char *prop,
                   int64_t val);
void femu_pace_write(FemuCtrlState *c,  uint64_t data,  uint64_t list,
                     uint32_t k,  uint32_t val,  uint32_t *vals);
void femu_pace_debt(FemuCtrlState *c,  const char *id,  uint64_t data,
                    uint64_t list,  uint32_t user,  uint32_t line,
                    uint32_t band,  int64_t lines,  uint32_t *vals);
bool femu_pace_done(QTestState *qts, const char *id, int ms, int64_t *rd_max);
void femu_pace_start(FemuCtrlState *c,  const char *id,  uint64_t buf,
                     uint64_t list,  uint32_t *vals);
void femu_pace_expand(const uint32_t *vals, uint32_t *want, uint32_t pages);
void femu_pace_mapping(QTestState *qts, const char *id, uint64_t *v);
void femu_pace_verify(FemuCtrlState *c,  const char *id,  uint64_t big,
                      uint64_t list,  const uint32_t *want,  uint32_t pages,
                      uint64_t mapped);
void femu_eol_wait_held(QTestState *qts, uint64_t want);
uint64_t femu_tier_check_geo(QTestState *qts,  uint64_t *v,  uint64_t lines,
                             uint64_t line_pgs);
int64_t femu_g1_qom_get(QTestState *qts, const char *id, const char *prop);
QOSState *femu_lie_boot_mode(const char *dir, FemuLieDev *d, int nr, int nrg);
QOSState *femu_lie_boot(const char *dir, FemuLieDev *d, int nr);
void femu_lie_end(QOSState *qs, const char *dir, FemuLieDev *d, int nr);
void femu_lie_cut(FemuLieDev *d);
char *femu_lie_recs(QTestState *qts, const char *id);
void femu_lie_want(QTestState *qts, const char *id, const char *want);
void femu_lie_page(FemuCtrlState *c,  uint64_t buf,  int page,  uint8_t pat,
                   bool fua);
void femu_lie_page_is(FemuCtrlState *c, uint64_t buf, int page, uint8_t pat);

#endif /* FEMU_TEST_BBSSD_H */
