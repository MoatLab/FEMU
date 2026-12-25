/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Tier-1 shared CXL 3.2 fabric wire protocol between femu-cxl-fabricd
 * and QEMU femu-cxl-ssd (pure C11, zero QEMU dependencies).
 */

#ifndef FEMU_INC_CXL_FABRIC_H
#define FEMU_INC_CXL_FABRIC_H

#include <stdint.h>

#define FEMU_CXL_FABRIC_MAGIC       0x43584c46U /* "CXLF" */
#define FEMU_CXL_FABRIC_MAX_HOSTS   16U
#define FEMU_CXL_FABRIC_MAX_EXTENTS 64U

typedef enum FemuCxlFabricOp {
    FOP_CONNECT        = 1,
    FOP_EXTENT_ADD     = 2,
    FOP_EXTENT_RELEASE = 3,
    FOP_BI_SNOOP       = 4,
    FOP_BI_ACK         = 5,
    FOP_STATS          = 6,
    FOP_QUIT           = 7,
    FOP_CONNECT_SNOOP  = 8, /* Auxiliary peer snoop callback channel */
} FemuCxlFabricOp;

typedef struct FemuCxlFabricMsg {
    uint32_t magic;
    uint32_t opcode;
    uint32_t host_id;
    int32_t  status;
    uint64_t arg0; /* base_mb / dpa_page / bi_sent */
    uint64_t arg1; /* len_mb / shared_flag / bi_acked */
    uint64_t arg2; /* bi_conflicts / active_extents */
} FemuCxlFabricMsg;

#endif /* FEMU_INC_CXL_FABRIC_H */
