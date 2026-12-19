/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Internal DMA translations shared with the memory backend. */
#ifndef FEMU_DMA_H
#define FEMU_DMA_H

#include "nvme.h"

typedef struct FemuDmaSpan {
    MemoryRegion *mr;
    hwaddr xlat;
    hwaddr len;
} FemuDmaSpan;

typedef struct FemuDmaList {
    FemuDmaSpan *v;
    size_t nr;
    size_t cap;
    bool heap;
} FemuDmaList;

/* The caller holds RCU from translation through the final copy. */
int femu_dma_map_blocks(FemuCtrl *n, const QEMUSGList *sg, bool to_host,
                        FemuDmaList *list);
void femu_dma_store_blocks(FemuCtrl *n, const FemuDmaSpan *spans, size_t nr,
                           const uint8_t *src, uint8_t fill);

static inline void femu_dma_list_release(FemuDmaList *list)
{
    if (list->heap) {
        g_free(list->v);
    }
}

#endif
