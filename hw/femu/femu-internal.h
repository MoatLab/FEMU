/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef FEMU_INTERNAL_H
#define FEMU_INTERNAL_H

#include "nand/nand-media.h"
#include "femu-opal.h"

/*
 * Namespace devices may be rebuilt on Format. The controller owns the
 * channels until the last mode (including the KV idle worker) has exited.
 */
typedef struct FemuBusChannel {
    QemuMutex lock;
    uint64_t available;
} QEMU_ALIGNED(64) FemuBusChannel;

typedef struct FemuNandBus {
    NandMedia media;
    FemuCtrl *ctrl;
    FemuBusChannel ch[];
} FemuNandBus;

/* A bounded burst keeps the next poller and admin pause from starving. */
enum {
    FEMU_FTL_BURST = 8,
    FEMU_FTL_DOMAIN_BURST = 64,
    FEMU_FTL_WORKERS_MAX = 16,
};

void femu_fdp_snap_restore(FemuCtrl *n);
void femu_fdp_snap_commit(FemuCtrl *n);
void nvme_subsys_release_storage(NvmeSubsystem *subsys);
extern const TypeInfo nvme_subsys_info;
bool nvme_check_phls(FemuCtrl *n, Error **errp);
bool nvme_ns_init_fdp(NvmeNamespace *ns, Error **errp);
int nvme_init_subsys(FemuCtrl *n, Error **errp);
void nvme_reset_features(FemuCtrl *n);
extern const MemoryRegionOps femu_mmio_ops;
bool femu_fabric_join(FemuCtrl *n, Error **errp);
void femu_fabric_leave(FemuCtrl *n);
bool femu_bus_init(FemuCtrl *n, const uint8_t *modes, Error **errp);
void femu_bus_free(FemuCtrl *n);

void nvme_write_bar(FemuCtrl *n, hwaddr offset, uint64_t data, unsigned size);
void femu_stop_pollers(FemuCtrl *n);
void nvme_destroy_poller(FemuCtrl *n);
void femu_ctrl_timers_init(FemuCtrl *n);
void femu_ctrl_timers_free(FemuCtrl *n);
void femu_ctrl_exit_modes(FemuCtrl *n);
void femu_shut_clear(FemuCtrl *n);
bool nvme_check_constraints(FemuCtrl *n, Error **errp);
int nvme_init_namespaces(FemuCtrl *n, Error **errp);
bool femu_kv_timing_set(FemuCtrl *n);
void nvme_register_extensions_ns(FemuCtrl *n, NvmeNamespace *ns);
void nvme_release_namespaces(FemuCtrl *n);
void nvme_ns_init_identify(FemuCtrl *n, NvmeIdNs *id_ns);
void nvme_ns_release(FemuCtrl *n, NvmeNamespace *ns);
int nvme_init_namespace(FemuCtrl *n, NvmeNamespace *ns, Error **errp);
int nvme_mode_from_token(const char *tok);
bool femu_kv_index_set(FemuCtrl *n);
bool femu_kv_pack_set(FemuCtrl *n);
int femu_kv_index_check(FemuCtrl *n, Error **errp);
int nvme_resolve_ns_modes(FemuCtrl *n, uint8_t *out_modes, Error **errp);
int nvme_resolve_ns_sizes(FemuCtrl *n, uint64_t total, const uint8_t *modes,
                          uint64_t *out_sizes, Error **errp);
void nvme_set_ctrl_capacity(FemuCtrl *n);
bool femu_onfi_on(FemuCtrl *n);
bool femu_pd_actions_on(FemuCtrl *n);
bool femu_pd_on(FemuCtrl *n);
int nvme_check_fdp_namespaces(FemuCtrl *n, const uint8_t *modes,
                              const uint64_t *sizes, Error **errp);
int nvme_check_rotational_namespaces(FemuCtrl *n, const uint8_t *modes,
                                     Error **errp);
int nvme_check_hmb_namespaces(FemuCtrl *n, const uint8_t *modes, Error **errp);
bool femu_durable_check(FemuCtrl *n, Error **errp);
bool femu_shared_ftl_check(FemuCtrl *n, Error **errp);
int nvme_check_shared_ftl(FemuCtrl *n, const uint8_t *modes,
                          const uint64_t *sizes, Error **errp);
int nvme_check_da4_namespaces(FemuCtrl *n, Error **errp);
int nvme_check_ocp_namespaces(FemuCtrl *n, const uint8_t *modes, Error **errp);
int nvme_check_profile_namespaces(FemuCtrl *n, const uint8_t *modes,
                                  Error **errp);
uint64_t femu_ftl_process_req(FemuCtrl *n, NvmeRequest *req);
void *femu_ftl_thread(void *arg);
bool femu_needs_ftl_thread(FemuCtrl *n);
const FemuExtCtrlOps *femu_ext_ops_table(uint8_t mode, uint8_t lver);
void femu_warn_ignored_props(FemuCtrl *n);
bool femu_check_multiplane_props(FemuCtrl *n, Error **errp);
bool femu_check_wear_props(FemuCtrl *n, Error **errp);
bool femu_check_rain_ro_props(FemuCtrl *n, Error **errp);
bool femu_check_pd_props(FemuCtrl *n, Error **errp);
bool femu_check_onfi_props(FemuCtrl *n, Error **errp);
bool femu_check_copyback_props(FemuCtrl *n, Error **errp);
bool femu_check_gc_fw_props(FemuCtrl *n, Error **errp);
bool femu_apply_nand_profile(FemuCtrl *n, Error **errp);
bool femu_plane_reads_check(FemuCtrl *n, Error **errp);
bool femu_fw_resolve(FemuCtrl *n, Error **errp);
bool femu_ocp_resolve(FemuCtrl *n, Error **errp);
void femu_opal_pin(FemuOpalPin *pin, const char *tag, const char *serial);
bool femu_opal_config_check(FemuCtrl *n, Error **errp);
int femu_all_ns_kv(FemuCtrl *n, bool *all_kv, Error **errp);
bool femu_mem_limit_check(FemuCtrl *n, Error **errp);
bool femu_io_cpus_init(FemuCtrl *n, Error **errp);
bool femu_nand_tiers(FemuCtrl *n, Error **errp);
bool femu_partition_nand(FemuCtrl *n, Error **errp);
void femu_realize(PCIDevice *pci_dev, Error **errp);
void femu_realize_steps(PCIDevice *pci_dev, Error **errp);
void femu_config_register(ObjectClass *oc);
FemuCtrl *femu_config_clone(FemuCtrl *n);
FemuCtrl *nvme_subsys_take_storage(FemuCtrl *n);
void femu_test_namespace(Object *obj, const char *value, Error **errp);
char *femu_test_rain_check(Object *obj, Error **errp);
void femu_test_ftl_hold_get(Object *obj, Visitor *v, const char *name,
                            void *opaque, Error **errp);
void femu_test_ftl_hold_set(Object *obj, Visitor *v, const char *name,
                            void *opaque, Error **errp);
void femu_test_rain_fail(Object *obj, const char *value, Error **errp);
char *femu_test_durable_check(Object *obj, Error **errp);
char *femu_test_flush_check(Object *obj, Error **errp);
char *femu_test_gc_order(Object *obj, Error **errp);
char *femu_test_gc_fw(Object *obj, Error **errp);
char *femu_test_gc_lines(Object *obj, Error **errp);
char *femu_test_gc_clock(Object *obj, Error **errp);
void femu_test_ftl_probe_set(Object *obj, const char *value, Error **errp);
char *femu_test_ftl_probe_get(Object *obj, Error **errp);
char *femu_test_ftl_check(Object *obj, Error **errp);
char *femu_test_ftl_check_all(Object *obj, Error **errp);
char *femu_test_tier_check(Object *obj, Error **errp);
char *femu_test_fdp_check(Object *obj, Error **errp);
char *femu_test_fdp_slc(Object *obj, Error **errp);
char *femu_test_fdp_ns_mapped(Object *obj, Error **errp);
char *femu_test_ftl_trace(Object *obj, Error **errp);
char *femu_test_ftl_state(Object *obj, Error **errp);
char *femu_test_gc_frontier(Object *obj, Error **errp);
char *femu_test_gc_idle(Object *obj, Error **errp);
char *femu_test_maint_idle(Object *obj, Error **errp);
bool femu_test_gc_idle_hold_get(Object *obj, Error **errp);
void femu_test_gc_idle_hold_set(Object *obj, bool on, Error **errp);
char *femu_test_rber_get(Object *obj, Error **errp);
void femu_test_rber_set(Object *obj, const char *value, Error **errp);
void femu_test_gc_idle_latch(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp);
char *femu_test_gc_idle_order(Object *obj, Error **errp);
char *femu_test_gc_idle_kick(Object *obj, Error **errp);
char *femu_test_pause_stats(Object *obj, Error **errp);
void femu_die_slow_set(Object *obj, const char *value, Error **errp);
char *femu_die_slow_get(Object *obj, Error **errp);
void femu_test_fetch_hold_set(Object *obj, bool value, Error **errp);
bool femu_test_fetch_hold_get(Object *obj, Error **errp);
void femu_test_cpl_count_get(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp);
char *femu_test_mig_stats_get(Object *obj, Error **errp);
char *femu_test_mig_stage_get(Object *obj, Error **errp);
char *femu_test_sriov_stats_get(Object *obj, Error **errp);
char *femu_test_fdp_interference_get(Object *obj, Error **errp);
char *femu_test_pass2_stats_get(Object *obj, Error **errp);
char *femu_test_rber_research_get(Object *obj, Error **errp);
char *femu_test_comp_stats_get(Object *obj, Error **errp);
char *femu_test_power_broker_get(Object *obj, Error **errp);
char *femu_test_poll_stats_get(Object *obj, Error **errp);
bool femu_test_poll_arm_hold_get(Object *obj, Error **errp);
void femu_test_poll_arm_hold_set(Object *obj, bool val, Error **errp);
void femu_replay_clock_set(Object *obj, bool value, Error **errp);
void femu_replay_queued_set(Object *obj, bool value, Error **errp);
char *femu_replay_booking(Object *obj, Error **errp);
void femu_test_oc12_clock(Object *obj, bool value, Error **errp);
char *femu_test_oc12_trace(Object *obj, Error **errp);
void femu_simulate_power_loss(Object *obj, bool value, Error **errp);
void femu_test_copy_hold_get(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp);
void femu_test_copy_hold_set(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp);
void femu_test_copy_held_get(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp);
void femu_test_add_u32(Object *obj, const char *name, uint32_t *field,
                       bool writable);
void femu_test_backend_size_get(Object *obj, Visitor *v, const char *name,
                                void *opaque, Error **errp);
void femu_test_range_waits_get(Object *obj, Visitor *v, const char *name,
                               void *opaque, Error **errp);
void femu_test_fused_inflight_get(Object *obj, Visitor *v, const char *name,
                                  void *opaque, Error **errp);
void femu_test_opal_gkey_get(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp);
void femu_test_opal_power_cycle_set(Object *obj, bool value, Error **errp);
bool femu_test_fuzz_get(Object *obj, Error **errp);
void femu_test_fuzz_set(Object *obj, bool value, Error **errp);
bool femu_test_fuzz_control_get(Object *obj, Error **errp);
void femu_test_fuzz_control_set(Object *obj, bool value, Error **errp);
bool femu_test_tp_hold_get(Object *obj, Error **errp);
void femu_test_tp_hold_set(Object *obj, bool value, Error **errp);
void femu_test_eol_enter(Object *obj, bool value, Error **errp);
void femu_test_telemetry_trigger(Object *obj, bool value, Error **errp);
void femu_instance_finalize(Object *obj);
bool femu_test_save_hold_get(Object *obj, Error **errp);
void femu_test_save_hold_set(Object *obj, bool v, Error **errp);
void femu_grant_get(Object *obj, Visitor *v, const char *name, void *opaque,
                    Error **errp);
void femu_grant_set(Object *obj, Visitor *v, const char *name, void *opaque,
                    Error **errp);

#endif /* FEMU_INTERNAL_H */
