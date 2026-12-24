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

`run_campaigns.py` defines 13 paper-analog and AI-storage campaigns (`C01`..`C13`),
pairs QMP `query-femu` provenance digests (`physical-digest`, `input-digest`) with
`femu-ai-bench --json` into an Experiment Manifest (`femu.experiment.manifest.v1`),
and runs Level-1 (deterministic CRC-32C, lifecycle, digest, and FTL/FDP/ZNS
conservation) and Level-2 (paired 95% confidence interval) verifiers:

```sh
python3 hw/femu/tools/femu-ai-bench/run_campaigns.py --list
python3 hw/femu/tools/femu-ai-bench/run_campaigns.py --self-test
```
