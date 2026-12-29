/* SPDX-License-Identifier: GPL-2.0-or-later */
/* PCI, mailbox and event state of the parent CXL Type 3 device. */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "hw/cxl/cxl_device.h"
#include "hw/pci/pcie_aer.h"
#include "hw/pci/msix.h"
#include "migration/vmstate.h"
#include "migration/qemu-file-types.h"
#include "cxl-type3-state.h"

/* Records already contain CXL wire bytes, including timestamp and handle. */
static bool cxl_events_save(QEMUFile *f, void *pv, size_t size,
                            const VMStateField *field, JSONWriter *vmdesc,
                            Error **errp)
{
    CXLEventLog *log = container_of(pv, CXLEventLog, events);
    CXLEvent *e;

    QSIMPLEQ_FOREACH(e, &log->events, node) {
        qemu_put_byte(f, 1);
        qemu_put_buffer(f, (uint8_t *)&e->data, sizeof(e->data));
    }
    qemu_put_byte(f, 0);
    return true;
}

static bool cxl_events_load(QEMUFile *f, void *pv, size_t size,
                            const VMStateField *field, Error **errp)
{
    CXLEventLog *log = container_of(pv, CXLEventLog, events);
    /* Match the eight-record limit in the CXL event model. */
    CXLEventRecordRaw records[8];
    unsigned count = 0;
    CXLEvent *e;

    /* A missing terminator must not turn a partial log into a short one. */
    for (;;) {
        uint8_t tag;

        if (qemu_get_buffer(f, &tag, 1) != 1) {
            error_setg(errp, "short CXL event log");
            return false;
        }
        if (!tag) {
            break;
        }
        if (tag != 1 || count == ARRAY_SIZE(records)) {
            error_setg(errp, "invalid CXL event log");
            return false;
        }
        if (qemu_get_buffer(f, (uint8_t *)&records[count],
                            sizeof(*records)) != sizeof(*records)) {
            error_setg(errp, "short CXL event record");
            return false;
        }
        count++;
    }

    /* Publish only complete lists, preserving the incoming event order. */
    QEMU_LOCK_GUARD(&log->lock);
    while ((e = QSIMPLEQ_FIRST(&log->events))) {
        QSIMPLEQ_REMOVE_HEAD(&log->events, node);
        g_free(e);
    }
    for (unsigned i = 0; i < count; i++) {
        e = g_new0(CXLEvent, 1);
        e->data = records[i];
        QSIMPLEQ_INSERT_TAIL(&log->events, e, node);
    }
    return true;
}

static const VMStateInfo cxl_events_info = {
    .name = "femu-cxl-events",
    .load = cxl_events_load,
    .save = cxl_events_save,
};

static const VMStateDescription cxl_event_state = {
    .name = "femu-cxl-event",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT16(next_handle, CXLEventLog),
        VMSTATE_UINT16(overflow_err_count, CXLEventLog),
        VMSTATE_UINT64(first_overflow_timestamp, CXLEventLog),
        VMSTATE_UINT64(last_overflow_timestamp, CXLEventLog),
        VMSTATE_BOOL(irq_enabled, CXLEventLog),
        VMSTATE_INT32_EQUAL(irq_vec, CXLEventLog),
        VMSTATE_SINGLE(events, CXLEventLog, 1, cxl_events_info,
                       typeof_field(CXLEventLog, events)),
        VMSTATE_END_OF_LIST()
    }
};

/* These packed attributes are the byte strings returned by the mailbox. */
#define CXL_FEATURE_BYTES(member) \
    VMSTATE_BUFFER_UNSAFE(member, CXLType3Dev, 1, \
                          sizeof_field(CXLType3Dev, member))

const VMStateDescription femu_cxl_type3_state = {
    .name = "femu-cxl-type3",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_PCI_DEVICE(parent_obj, CXLType3Dev),
        VMSTATE_MSIX(parent_obj, CXLType3Dev),
        VMSTATE_STRUCT(parent_obj.exp.aer_log, CXLType3Dev, 1,
                       vmstate_pcie_aer_log, PCIEAERLog),
        VMSTATE_UINT64_EQUAL(sn, CXLType3Dev),
        VMSTATE_BOOL(scan_media_hasrun, CXLType3Dev),
        CXL_FEATURE_BYTES(alert_config),
        CXL_FEATURE_BYTES(soft_ppr_attrs),
        CXL_FEATURE_BYTES(hard_ppr_attrs),
        CXL_FEATURE_BYTES(patrol_scrub_attrs),
        CXL_FEATURE_BYTES(ecs_attrs),
        CXL_FEATURE_BYTES(cacheline_sparing_attrs),
        CXL_FEATURE_BYTES(row_sparing_attrs),
        CXL_FEATURE_BYTES(bank_sparing_attrs),
        CXL_FEATURE_BYTES(rank_sparing_attrs),
        VMSTATE_UINT32_ARRAY(cxl_cstate.crb.cache_mem_registers, CXLType3Dev,
                             CXL2_COMPONENT_CM_REGION_SIZE / 4),
        VMSTATE_BUFFER(cxl_dstate.dev_reg_state, CXLType3Dev),
        VMSTATE_BUFFER(cxl_dstate.mbox_reg_state, CXLType3Dev),
        VMSTATE_UINT64(cxl_dstate.event_status, CXLType3Dev),
        VMSTATE_UINT64(cxl_dstate.memdev_status, CXLType3Dev),
        VMSTATE_BOOL(cxl_dstate.timestamp.set, CXLType3Dev),
        VMSTATE_UINT64(cxl_dstate.timestamp.last_set, CXLType3Dev),
        VMSTATE_UINT64(cxl_dstate.timestamp.host_set, CXLType3Dev),
        VMSTATE_STRUCT_ARRAY(cxl_dstate.event_logs, CXLType3Dev,
                             CXL_EVENT_TYPE_MAX, 1, cxl_event_state,
                             CXLEventLog),
        VMSTATE_BOOL(doe_cdat.ctrl.intr, CXLType3Dev),
        VMSTATE_BOOL(doe_cdat.status.intr, CXLType3Dev),
        VMSTATE_BOOL(doe_cdat.status.error, CXLType3Dev),
        VMSTATE_UINT16(cci.bg.opcode, CXLType3Dev),
        VMSTATE_UINT16(cci.bg.complete_pct, CXLType3Dev),
        VMSTATE_UINT16(cci.bg.ret_code, CXLType3Dev),
        VMSTATE_BOOL(cci.bg.aborted, CXLType3Dev),
        VMSTATE_UINT8(cci.fw.active_slot, CXLType3Dev),
        VMSTATE_UINT8(cci.fw.staged_slot, CXLType3Dev),
        VMSTATE_BOOL_ARRAY(cci.fw.slot, CXLType3Dev, 4),
        VMSTATE_END_OF_LIST()
    }
};

#undef CXL_FEATURE_BYTES
