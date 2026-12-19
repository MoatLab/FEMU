#ifndef __FEMU_OC_TIMING_H
#define __FEMU_OC_TIMING_H

#include "../nand/nand-media.h"

typedef struct FemuCtrl FemuCtrl;

void oc_channel_lock(void *opaque, const NandLoc *loc);
void oc_channel_unlock(void *opaque, const NandLoc *loc);
void oc_charge_media(void *opaque, uint64_t bytes);
bool oc_media_init(FemuCtrl *n, NandMedia *m, NandMediaConfig *cfg, bool bus);
void oc_media_exit(FemuCtrl *n, NandMedia *m);
void set_latency(FemuCtrl *n);
void oc_set_latency(FemuCtrl *n, uint32_t rd_upper, uint32_t rd_lower,
                    uint32_t wr_upper, uint32_t wr_lower, uint32_t erase,
                    uint32_t xfer);
bool oc_timing_geometry_ok(FemuCtrl *n, Error **errp);
#endif
