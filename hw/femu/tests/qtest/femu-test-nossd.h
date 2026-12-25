/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef FEMU_TEST_NOSSD_H
#define FEMU_TEST_NOSSD_H

#include "femu-test.h"


/* feature 01h at reset: AB 7 (no burst limit), HPW 31, MPW 15, LPW 7 */
#define FEMU_ARB_DEFAULT    0x1f0f0707
#define FEMU_LIDS_LSUPP             (1u << 0)   /* LID Supported */
#define FEMU_ONCS_TIMESTAMP     (1 << 6)

#define FEMU_INVALID_QID        0x101   /* command specific */
#define FEMU_CMD_SEQ_ERROR      0x0c
#define FEMU_INVALID_QSIZE  0x102   /* command specific */

#define FEMU_ADM_DBBUF_CONFIG   0x7c
#define FEMU_UNRECOVERED_READ   0x281   /* media error */

#define FEMU_ADM_DEV_SELF_TEST  0x14

typedef struct FemuPauseDeadline {
    GMutex lock;
    GCond cond;
    bool done;
} FemuPauseDeadline;

/*
 * Command lines from the documentation, handed over by
 * hw/femu/scripts/check-doc-examples.py. FEMU_DOC_EXAMPLES names a file of
 * "name<TAB>io,io,...<TAB>QEMU options" lines with one io entry per femu
 * controller, in command-line order: "rw" writes and reads back one block of
 * namespace 1, "kv" stores and retrieves one value, "identify" stops after
 * Identify. A controller whose namespace 1 is not attached is identified
 * only, but every example has to move data through at least one controller
 * unless all its entries are "identify".
 */
#define FEMU_DOC_MAX_CTRLS  16

typedef struct FemuDocCtrls {
    QPCIDevice *dev[FEMU_DOC_MAX_CTRLS];
    int n;
} FemuDocCtrls;

uint16_t femu_sgl_write(FemuCtrlState *c, const NvmeSglDescriptor *sgl);
unsigned femu_wait_full_cq(FemuCtrlState *c);
void femu_create_pair_irq(FemuCtrlState *c,  FemuQueue *q,  uint16_t qid,
                          uint16_t vector,  bool ien);
uint16_t femu_queue_cmd(FemuCtrlState *c,  uint8_t opcode,  uint16_t qid,
                        uint64_t prp1,  uint32_t dw11);
uint8_t femu_pel_event(QTestState *qts, uint64_t buf, int i);
void femu_ns_notice_complete(FemuCtrlState *c, uint16_t want);
void femu_shared_start(QFemu *femu,  QGuestAllocator *alloc,
                       FemuCtrlState *a,  FemuCtrlState *b,  int mode);
void femu_shared_stop(FemuCtrlState *a, FemuCtrlState *b);
void femu_shared_ctrl_list(FemuCtrlState *c,  uint64_t buf,  uint8_t cns,
                           uint16_t min,  uint16_t count,  uint16_t first);
uint16_t femu_shared_create(FemuCtrlState *c,  uint64_t buf,  uint8_t flbas,
                            bool shared,  uint32_t *nsid);
void femu_shared_remove(FemuCtrlState *c, const char *id, int slot);
void *femu_pause_deadline(void *opaque);
void femu_doc_collect(QPCIDevice *dev, int devfn, void *data);
uint16_t femu_doc_io(FemuCtrlState *c, NvmeCmd *cmd);
bool femu_doc_ctrl(FemuCtrlState *c, const char *io);
void femu_doc_example(const char *name, const char *ios, const char *args);

#endif /* FEMU_TEST_NOSSD_H */
