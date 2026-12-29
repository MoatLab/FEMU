/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef FEMU_DSA_COPY_H
#define FEMU_DSA_COPY_H

/*
 * Batched asynchronous Intel DSA memcpy offload for the NoSSD inline path.
 *
 * Algorithm after SwarmIO's DSA engine (GPL-2.0): per-poller contexts each
 * own a slice of a dedicated user work queue (/dev/dsa/wqX.Y portal mmap,
 * MOVDIR64B submission). Descriptors are pre-programmed once at open; the
 * per-copy hot path writes only src/dst/len and one completion-status byte.
 * Up to DSA_BATCH_MAX MEMMOVE descriptors are folded into one BATCH
 * descriptor (a single-copy batch is submitted directly as MEMMOVE, no NOOP
 * pad), so the portal write and the completion poll are paid once per batch.
 * Completion is a spin-free poll of the level-1 completion-record status
 * byte, drained oldest-first.
 *
 * Addressing: descriptors always carry QEMU virtual addresses. Two ways the
 * hardware resolves them, chosen at open:
 *   - idxd cdev (/dev/dsa/wqX.Y): host SVA/PASID — needs intel_iommu=on,sm_on
 *     AND IOMMU PRS support (VT-d ecap bit 29).
 *   - vfio (FEMU_DSA_PCI="0000:75:01.0,..."): for hosts without PRS. The DSA
 *     function is bound to vfio-pci; FEMU brings the device up itself and
 *     DMA-maps every touched region into the vfio container at IOVA == VA
 *     (descriptor slab, SSD DRAM backend via dsa_copy_map_region(), guest
 *     RAM blocks on first GPA resolution). Regions are pinned; no PRS means
 *     an unmapped IOVA is a hard error, so mapping is up-front and whole.
 * Guest pages are resolved through a per-context GPA->HVA page cache;
 * the cached HVAs rely on the same mapping-stability invariant as the
 * shadow-doorbell db_addr_hva pointers (guest RAM is not resized/ballooned
 * while the dataplane runs).
 *
 * Failure model: any descriptor failure is repaired with a CPU memcpy and
 * the context is permanently disabled (fallback-and-disable); callers must
 * route new requests through the CPU path when dsa_copy_take() is false.
 * If /dev/dsa has no usable WQs, dsa_copy_open() returns NULL and the
 * device runs unchanged on the CPU path.
 */

#include <stdint.h>
#include <stdbool.h>

/*
 * Batch sizing: the engine executes batch sub-descriptors serially and the
 * request's CQE can only post when its whole batch completes, so large
 * batches trade per-IO latency for portal-write amortization — at fixed
 * guest QD that LOSES IOPS (measured: 64 -> 30M, 16 -> 43M IOPS at 512B).
 * Small batches keep the pipeline latency near one descriptor's worth; most
 * single-segment IOs then take the direct MEMMOVE path (no batch
 * indirection at all).
 */
#define DSA_BATCH_MAX     16   /* MEMMOVE descs folded into one BATCH desc */
#define DSA_BATCH_RING    32   /* max in-flight batches per context (cap) */
#define DSA_GPA_CACHE     4096 /* per-ctx GPA->HVA page-cache entries */

typedef struct DsaCopyStats {
    uint64_t ios_offloaded;
    uint64_t batches;
    uint64_t singles;
    uint64_t fallback_full;    /* no batch slot free -> CPU path */
    uint64_t fail_repair;      /* descriptors repaired by CPU memcpy */
} DsaCopyStats;

typedef struct DsaCopyCtx DsaCopyCtx;

/*
 * Open a context for poller `index` (1-based) of `nr_pollers`. WQs found
 * under /dev/dsa are distributed round-robin; the WQ's slot budget is split
 * statically between the pollers sharing it (lock-free). Returns NULL if no
 * WQ is usable (missing sm_on/idxd config, permissions, ...).
 */
DsaCopyCtx *dsa_copy_open(int index, int nr_pollers);
void dsa_copy_close(DsaCopyCtx *c);

/* Call once per eligible read to apply this poller's FEMU_DSA_RATIO. */
bool dsa_copy_take(DsaCopyCtx *c);

/*
 * vfio mode only: pin a host region into the device's IOMMU container at
 * IOVA == VA (no-op true on the SVA path). Call once for any buffer the
 * device will copy to/from that is not guest RAM — e.g. the SSD DRAM
 * backend. Idempotent (EEXIST is success).
 */
bool dsa_copy_map_region(void *va, uint64_t len);

/*
 * Resolve a guest physical address to a host VA via the per-ctx page cache
 * (miss probes through `as`, an AddressSpace*). The (gpa, len) range must
 * not cross a 4K page boundary. Returns NULL if unmappable (caller falls
 * back to the CPU path).
 */
void *dsa_copy_gpa_hva(DsaCopyCtx *c, void *as, uint64_t gpa, uint32_t len);

/*
 * Reserve room for `ndescs` copies plus one request slot in the open batch,
 * flushing/rotating as needed. After it returns true, the same number of
 * dsa_copy_add() calls and one dsa_copy_attach_req() cannot fail — so an
 * I/O's segments are offloaded all-or-nothing. False -> CPU path this I/O.
 */
bool dsa_copy_begin(DsaCopyCtx *c, int ndescs);
void dsa_copy_add(DsaCopyCtx *c, void *dst, const void *src, uint32_t len);
void dsa_copy_attach_req(DsaCopyCtx *c, void *req);

/* Submit the open batch, if any (call once per poller sweep). */
void dsa_copy_flush(DsaCopyCtx *c);

/*
 * Drain completed batches oldest-first (non-blocking): repairs failures,
 * recycles batch slots, and returns up to `max` request pointers whose data
 * movement is complete (post their CQEs now). Returns the count.
 */
int dsa_copy_reap(DsaCopyCtx *c, void **reqs, int max);

int dsa_copy_inflight(DsaCopyCtx *c);

/*
 * Controller-reset path: wait (bounded) until the hardware is done with all
 * in-flight descriptors, then drop the bookkeeping WITHOUT touching the
 * attached requests (their queues are being torn down). Call from the
 * poller's quiesce branch before parking.
 */
void dsa_copy_abandon(DsaCopyCtx *c);

const DsaCopyStats *dsa_copy_stats(DsaCopyCtx *c);

#endif
