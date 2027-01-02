<!--
SPDX-License-Identifier: GPL-2.0-or-later
-->
# FEMU AI-Storage Benchmark & Campaign Suite (`femu-ai-bench`)

`femu-ai-bench` is a zero-external-dependency C11 workload engine and Python 3
experiment orchestrator for evaluating LLM KV-cache offloading, Mixture-of-Experts
(MoE) weight streaming, and paper-analog flash systems mechanisms across FEMU's
NVMe and CXL-SSD modes without requiring a physical GPU or CUDA runtime.

## Build and Self-Test

```sh
make -C hw/femu/tools/femu-ai-bench check
```

## Core Architecture

1. **Completion-Driven 6-State Object Lifecycle (`ai-core.c`)**:
   Every slot transitions strictly through
   `ABSENT -> WRITE_IN_FLIGHT -> RESIDENT -> EVICTING -> TRIM_IN_FLIGHT -> REUSABLE`.
   Reads only enter `RESIDENT`; trim/deallocate/zone-reset waits until
   `active_readers == 0`; and slot reuse increments `generation` only after
   trim/reset completion.
2. **Deterministic Payload & Sub-Page Slice Verifier (`AiObjectHeader`)**:
   Every stored chunk embeds a 64-byte header (`magic`, `version`, `kind`,
   `object_id`, `generation`, `layer_id`, `logical_offset`, `payload_length`,
   `ruh_hint`, `seed`, `header_crc32c`, `payload_crc32c`) and a SplitMix64
   body verified with Castagnoli CRC-32C on every full read and sub-object
   slice read.
3. **Seven Pluggable Storage Backends (`ai-backends.c`)**:
   - `posix`: `pread`/`pwrite` (`--o-direct` optional) + `fallocate` hole-punch
     or `BLKDISCARD`
   - `io-uring`: raw Linux `io_uring_setup` / `io_uring_enter` syscall rings
     (no `liburing` dependency)
   - `nvme-fdp`: NVMe passthrough Write (`DTYPE=2`, 4-tier `DSPEC` RUH steering:
     `RUH 0` shared system prefix, `RUH 1` multi-turn session history,
     `RUH 2` decode tail, `RUH 3` speculative draft tokens) + batched
     multi-range `DSM` Deallocate
   - `nvme-zns`: NVMe Zone Management Receive discovery, lifetime-grouped
     Zone Append (`0x7d`), and Zone Reset (`0x79`) on full-zone eviction
   - `nvme-kv`: NVMe-KV 1.3 passthrough (`Store 01h`, `Retrieve 02h`,
     `Delete 10h`)
   - `cxl-mmap`: `mmap` load/store with optional `clflush`+`mfence` CPU-cache
     bypass (`--bypass-cpu-cache`) and BAR5 hardware cache pinning/invalidation
     via `hw/femu/tools/cca` (`--cca-dev`, `--cca-pin`)
   - `nvme-csd`: FEMU CSD AFDM near-storage staging (`b0h`/`d0h`/`f2h`/`c0h`)
4. **Closed-Loop Workload Engines (`ai-engines.c`)**:
   - `--engine kv`: `prefix-chain` or `content-hash` block addressing,
     `monolithic` or `layerwise` chunking, speculative draft rollback trims,
     capacity eviction, and TTFT storage-stall accounting.
   - `--engine moe`: Zipf top-`k` router, per-layer GPU HBM LRU +
     `inclusive`/`exclusive` Host DRAM tier + SSD/CXL store, intra-batch
     `(layer, expert)` inflight fetch deduplication, lookahead `--prefetch-window`,
     and closed-loop critical-path layer stall accounting.

## Reproducible Campaign Runner (`run_campaigns.py`)

`run_campaigns.py` defines 14 paper-analog and AI-storage campaigns (`C01`..`C14`),
pairs QMP `query-femu` provenance digests (`physical-digest`, `input-digest`) with
`femu-ai-bench --json` into an Experiment Manifest (`femu.experiment.manifest.v1`),
and runs Level-1 (deterministic CRC-32C, lifecycle, digest, and FTL/FDP/ZNS
conservation) and Level-2 (paired 95% confidence interval) verifiers:

```sh
python3 hw/femu/tools/femu-ai-bench/run_campaigns.py --list
python3 hw/femu/tools/femu-ai-bench/run_campaigns.py --self-test
```

## Latency measurements

The mean and maximum use every observation. For each latency metric,
the benchmark reports nearest-rank percentiles from up to 65,536
observations. Longer runs use deterministic reservoir sampling across
the entire run. For example, the p99 of 100 observations is the 99th
smallest value. Compare campaigns built with the same benchmark version.

A failed final backend sync fails the KV workload. A backend with a
no-op sync cannot establish persistence across a power cut.

## Paired Linux workloads

Build the benchmark on an x86-64 Linux host with Python 3.10+, cpio, ldd,
static BusyBox and KVM. Use a trusted kernel with a serial console,
initramfs, devtmpfs, sysfs, NVMe, zoned block support and io_uring built in.
For C12 and C14 use the VM-only options in the CXL SSD guest requirements,
with DEV_DAX_CXL, FS_DAX and FILE_LOCKING enabled and DEV_DAX_KMEM
disabled. The guest sets up one
256 MiB RAM region on the only endpoint. No host disks are attached.

```sh
make -C hw/femu/tools/femu-ai-bench
python3 hw/femu/tools/femu-ai-bench/guest_campaigns.py \
    --qemu "$QEMU" --kernel "$KERNEL" --out "$NEW_DIRECTORY" \
    --campaign C01 C02 C03 C04 C05 C06 C07 C08 C09 C10 C11 C12 C13 C14
```

Each pair uses the same seed and fresh guests. Arm order alternates. The
default is three pairs. Each campaign summary includes the raw samples and
a paired 95% interval for treatment minus control. A failed hypothesis is
a valid result. Missing reports, invalid data or failed guest runs produce
a nonzero exit. Keep the entire output directory for the input hashes,
initramfs, serial consoles, QEMU logs and per-device manifests.

C06 rejects all draft chunks to force zone resets. C09 averages the two
concurrent device samples within each arm. C11 measures logical bytes and
cannot establish physical packing savings. C12 combines adaptive replacement
and CCA pins against FIFO without pins. C14 uses a 256-page cache to put
pressure on HBF. Both CXL cases use live QOM counters instead of NVMe
namespace snapshots. C13 measures MoE fetch latency with one slow LUN,
then issues a direct write and cuts power through QMP. The controller's
cut evidence covers buffered rollback independently of latency. A partial
control record can omit pending one-shot latches. The runner requires the
LBA 0 rollback range in control and a complete zero-loss treatment record. Guest recovery
and post-reboot data verification require a separate experiment.

Short trials may end before GC. Check activity counters and use matched,
isolated hosts for performance claims. Use --accel tcg for functional runs.
