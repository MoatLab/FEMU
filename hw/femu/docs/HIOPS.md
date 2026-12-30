# FEMU high-IOPS (NoSSD) — optimizations, results, and reproduction

This document describes a set of optimizations that let FEMU's **NoSSD** mode
(`-device femu` with no FTL — an SCM/NVRAM-style zero-latency device) sustain
high IOPS for a single VM, the configuration that achieves it, and a complete
reproduction harness.

The measurements below predate range locking for overlapping I/O in the
burst paths. Multiple pollers now serialize overlapping copies across both
PRPs. They use CPU copies because an asynchronous DSA transfer can outlive
the lock protecting the data. A private BBSSD device with a single poller
can still offload eligible reads. Rebenchmark before using the historical
figures for capacity planning.

On a 2-socket Intel Xeon Gold 6548Y+ host (Emerald Rapids, 64 physical / 128
logical cores, 16-channel DDR5, 2 MiB hugepages), FEMU sustains the following
measured peak random-read (and random-write) throughput:

| Configuration | 512 B | 4 KiB |
|---|---|---|
| **Single VM, dual-vNUMA NoSSD, SPDK `spdk_nvme_perf` — L3-resident SCM/cache** (4 ctrls × 16 ns, 64 MiB working set, 64 reactors + 64 pollers, `QD=256`, `io_numa_node=0/1`, `mitigations=off`) | **441.67M IOPS (226.1 GB/s)** read *(111.09M/ctrl)* / **435.30M IOPS (222.9 GB/s)** write | **189.92M IOPS (777.9 GB/s)** read (`bdevperf`, *203.4 GB/s/ctrl*; `184.29M / 754.9 GB/s` `spdk_nvme_perf`) / **146.31M (599.3 GB/s)** write |
| **Single VM, dual-vNUMA NoSSD, SPDK `spdk_nvme_perf` / `bdevperf` — DRAM-miss** (4 ctrls, 2 GiB working set, `io_numa_node=0/1`, `mitigations=off`) | **384.35M IOPS (196.8 GB/s)** read *(96.59M/ctrl, 64v+64p `spdk_nvme_perf`; `278.94M` 80v+40p `bdevperf`)* / **233.16M (119.4 GB/s)** write *(32v+96p)* | **92.92M IOPS (380.6 GB/s)** read *(64v+64p `bdevperf`; `89.24M / 365.5 GB/s` 32v+96p `spdk_nvme_perf`)* / **44.11M (180.7 GB/s)** write *(32v+96p)* |
| **Single VM, dual-vNUMA SPDK `bdevperf`** (2 ctrls, 64 reactors + 32 dedicated pollers, `mitigations=off`) | **181.12M IOPS** *(91.32M/ctrl)* | 43.09M (176.5 GB/s) |
| **Single VM, dual-vNUMA kernel `io_uring_cmd`** (2 ctrls, 112 vCPUs + 16 pollers, true interrupts, `mitigations=off`) | **115.05M IOPS** (47.4 us / p99 85.5 us; *111.83M @ p99 63.7 us w/ `poll_queues`*) | 41.48M (169.9 GB/s) |
| **Single VM, dual-vNUMA kernel `io_uring_cmd`** (2 ctrls, 64 vCPUs + 32 dedicated pollers, true interrupts, `mitigations=off`) | 70.42M IOPS (44.1 us / p99 69.1 us) | **68.06M (278.8 GB/s)** (45.7 us / p99 72.2 us) |
| **Single VM, dual-vNUMA full BBSSD FTL, SPDK `spdk_nvme_perf`** (2,560-LUN / 2,048-LUN ZNAND 3/20 us, 4 ctrls, `QD=256`, `io_numa_node=0/1`, `mitigations=off`) | **201.01M IOPS (102.9 GB/s)** read *(50.66M/ctrl, 40v+40p+40 FTL)* / **74.94M (38.4 GB/s)** write *(82.80M active-GC overwrite; 37.53M 70/30 10/60 us `QD=512`)* | **62.88M (257.6 GB/s)** read / **33.42M (136.9 GB/s)** write *(32v+32p+32 FTL)* |
| **Single VM, dual-vNUMA full BBSSD FTL, kernel `io_uring_cmd`** (1,024-LUN / 2,048-LUN ZNAND 3/20 us, 2 ctrls, `io_numa_node=0/1`, `mitigations=off`) | **64.32M IOPS** read (48.4 us / p99 74.2 us) / **54.77M** write *(2,048-LUN)* | **51.12M (209.4 GB/s)** read *(1,024-LUN)* / **27.06M (110.8 GB/s)** write *(2,048-LUN)* |
| **Single VM, single-vNUMA kernel `io_uring_cmd`** (104 vCPUs + 18 pollers, true interrupts) | **103.74M IOPS** *(105.33M w/ `mitigations=off`)* | 36.35M (148.9 GB/s) |
| **Single VM, single-vNUMA kernel `io_uring_cmd`** (60 vCPUs + 30 pollers, true interrupts) | 63.50M IOPS (45.9 us) | **60.48M (247.7 GB/s)** (49.9 us) |
| **Single VM, single-vNUMA full BBSSD FTL** (512-LUN ZNAND 3/20 us, 16 ns, 8 FTL workers, 24 pollers, 48 vCPUs, `io_uring_cmd`) | **43.88M IOPS** | **28.88M (118.3 GB/s)** |
| **2 VMs, local-NUMA kernel `io_uring_cmd`** (40 vCPUs + 20 pollers/socket) | 89.87M IOPS | **75.24M (308.2 GB/s)** |
| **2 VMs, local-NUMA SPDK `bdevperf`** (32 reactors + 16 pollers/socket) | **141.88M IOPS** | **81.21M (332.6 GB/s)** |
| **4 VMs, local-NUMA SPDK `bdevperf`** (96 reactors + 32 pollers total) | **237.60M IOPS** *(240.95M w/ `mitigations=off`)* | 43.41M (177.8 GB/s) |
| **2 VMs, local-NUMA full BBSSD FTL** (1,024-LUN ZNAND 3/20 us, 32 vCPUs + 16 pollers + 8 FTL workers/socket, `io_uring_cmd`) | **60.71M IOPS** | **29.27M (119.9 GB/s)** (21.16M / 86.7 GB/s write) |

All write/verify runs pass (`crc32c`, 0 miscompares). Measured against a
bare-metal host `memcpy` microbenchmark on the same 2-socket Xeon Gold 6548Y+
system (**532.0 GB/s** = 129.87M ops/s 16-channel DDR5 random 4 KiB read
ceiling; **500.67M ops/s** 32-physical-core LFB random 512 B DRAM-miss ceiling),
a **single FEMU VM** sustains **76.8%** of the 32-core bare-metal 512 B
DRAM-miss LFB ceiling (**384.35M IOPS**) and **71.5%** of the 2-socket DDR5
physical 4 KiB read bandwidth ceiling (**380.6 GB/s**, with the remainder
consumed by guest destination-buffer coherency traffic) while executing the
complete NVMe SQ/CQ protocol, PRP translation, and KVM guest isolation.

## What's included

These changes are upstreamed as a series of focused commits. The first three are
mode-agnostic and benefit every device mode; the rest are limited to NoSSD and have
no effect on bbssd/zns/ocssd/csd.

| Area | Change |
|---|---|
| Shadow doorbell | Publish the dbbuf eventidx one slot behind the ring position so the guest actually suppresses its SQ-tail / CQ-head doorbell MMIO (each a VM-exit), including for polling CQs (`cq->irq_enabled == false`, e.g., SPDK under `vfio-pci` without MSI-X, which otherwise took 1.04M/s BQL-serialized MMIO exits and capped 4-controller single-VM SPDK at 51.7M instead of 384M–441M IOPS), cache `last_eventidx` per queue, and skip empty-SQ `nvme_update_sq_eventidx()` calls once seeded (-10% poller cycles). |
| Scaling | Shard the per-I/O accounting into cacheline-isolated per-poller counters (removes a shared-line ping-pong across pollers/sockets). |
| Scaling | Decouple poller threads from queues: `poller_ratio` lets M pollers each sweep a round-robin shard of N≥M queues (default 1 = one poller per queue). |
| NoSSD fast path | Complete zero-latency NoSSD I/O inline in the SQ sweep (`hiops_inline`, default on) via `nvme_nossd_inline_burst()` with `nvme_process_sq_io_general()` extracted out-of-line to keep fast-path loop invariants in registers: precompute static dataplane predicates (`fast_nossd_cfg`, `fast_ssd_cfg`, `fast_cpl_cfg`, `mdts_max_bytes`), batch SQ head, CQ tail/phase, poller counters, and IC updates, prefetch 3 SQEs ahead, pipeline staggered 4-way 8-line prefetches across all <= 512 B read tiles, write CQEs in 3 aligned stores (`res64`, `sq_head|sq_id`, `cid|status`), inline `pqueue_size()`/`pqueue_peek()`, and skip `nvme_process_cq_cpl()` when idle. |
| Direct DMA copy & Intel DSA | Cache guest-RAM GPA-to-HVA sections at dataplane start (`hiops_rawmap`, default on) with per-SQ `hiops_ram_hint` and out-of-line `hiops_gpa_hva_miss()` so every vNUMA socket hits its local RAM section in registers for direct 1-or-2 PRP copies in both NoSSD and BBSSD. Optional `hiops_dsa=on` (with `dsa_min_copy` and `FEMU_DSA_RATIO` hybrid CPU+DSA split, configured via `scripts/dsa-setup.sh` or `FEMU_DSA_PCI`) offloads qualifying single-poller BBSSD reads asynchronously to Intel DSA during the FTL+NAND latency window, falling back cleanly to CPU copy when unavailable. |
| BBSSD ring & FTL scaling | Lock-free per-domain `to_ftl_w[slot]` rings (`ftl_workers`), burst BBSSD SQ submission (`nvme_ssd_submit_burst()`) with 4-way <= 512 B read prefetch tiling and per-domain multi-bucket SQ coalescing, 2-cache-line `NvmeRequest` packing + 4-ahead FTL/completion prefetching + LIFO `sq->req_list` recycling, per-poller multi-bucket return coalescing (`femu_ftl_run_domain_batch`), power-of-two `pg_shift` LPN/partial-page bit-shift math, skipped `FemuWaitParts` stack zeroing when `io_causes` is off, lazy `cq->head` caching in `nvme_cq_full()`, direct register stores in `nvme_write_cqe()`, hoisted `fast_cpl` + coalesced IC vector locking (`nvme_ic_flush_run`) in `nvme_process_cq_cpl()`, and inline `femu_ring_count()`/`enqueue()`/`dequeue()`. |
| Completion wheel & FTL GC heap | Replace the per-poller pointer-chasing callback binary heap `pq[i]` with `FemuCplQueue` (`inc/cpl-queue.h`), an `O(1)` 2-level bitmap-indexed timing wheel at `2.048 us` resolution (4,096 slots = `8.388 ms` direct window, ceil-tick quantization so completions never fire early, backed by a 64-byte-aligned 4-ary inline `{expire_time, req}` overflow min-heap for multi-ms outliers and synthetic/frozen exact-ns clocks: **12.3×–19.3×** faster out-of-order multi-die scheduling at `QD=1024..16384`), and cache contiguous `pqueue_pri_t *pri` keys with an inline `O(1)` `pqueue_key_decreased()` fast path in `lib/pqueue.c` for FTL GC victim heaps (`victim_line_pq`, `victim_ru_pq`: **2.57×** faster `vpc--` invalidations). |
| Poller quiesce | Amortize the poller quiesce handshake in busy-poll mode, removing two per-sweep full memory barriers (`smp_mb()`) from every mode's poller loop. |
| Completion & FTL indexes | A request that is already due posts its CQE directly even while other requests wait in `pq[i]`; overwrites of written blocks skip the locked OR on `ns->util` when every bit is already set; the BBSSD write buffer finds pages through an open-addressed power-of-two hash instead of a `GTree`; the read cache and DFTL CMT indexes use power-of-two tables with a mask instead of a modulo. |
| Inline FTL (opt-in) | `ftl_inline=on` (with `ftl_workers > 1`) lets a poller run the FTL step of a read on a namespace no worker holds, under a per-namespace lock on its own cache line; writes stay with the workers. Measured on the 2,560-LUN ZNAND setup with SPDK spreading every namespace over all queues: 512 B random read +3.6% (200.8M to 207.9M IOPS), random write unchanged (75.3M vs 74.0M), 70/30 mix -8% (100.9M to 92.9M) from lock contention with the workers. It stays off by default. |
| Inline ZNS reads (opt-in) | With one private ZNS namespace and one FTL worker, `ftl_inline=on` lets pollers time mapped single-page reads under a per-LUN lock. Each LUN has its own cache line for the lock and timing state. A single-plane LUN stores its plane there too. The submission burst checks zone state and read boundaries before copying data. The worker waits for readers before changing mappings or answering state queries. Writes, zone management and multi-page reads stay on the worker. Staged channels, suspend, refresh and read-disturb models keep serialized timing. |
| Inline BBSSD and FDP reads (opt-in) | With one private unsharded BBSSD or FDP namespace, page mapping and one FTL worker, `ftl_inline=on` uses the atomic LUN timeline for mapped single-page reads. Each poller counts its reads separately. For a 4 KiB burst read within one backend granule, a dedicated poller can prefetch the LUN timeline and block read counter before copying the payload. It releases the mapping before the copy and looks it up again when scheduling the read. Plain reads can use burst submission with end-of-life write protection and FDP. Writes still use the general path in these configurations. The worker handles writes, pending garbage collection, staged channels, read caching, recovery and wear policies. Migration and FTL persistence disable this path. |
| Concurrent inline copies | On a private DRAM namespace with one dedicated poller per queue, eligible inline BBSSD, FDP and ZNS burst reads within one backend granule publish their stripe in a per-poller slot. Writers close the affected stripes and wait for overlapping copies. Writes scan all slots, so measure mixed workloads separately. |
| Backend TLB | Prefer explicit 2 MiB hugetlb backing (falling back to anonymous heap + `MADV_HUGEPAGE`) for the internal DRAM backend. |
| Block data mapping | NoSSD, BBSSD and ZNS use stack storage for direct PRP pairs without a CMB and for single data-block SGLs. |
| NUMA placement | `FEMU_MBE_INTERLEAVE=<node>` binds the emulated-SSD backend buffer to a NUMA node — the device half of strict socket isolation. |

## The configuration that achieves it

Two things matter beyond the code:

1. **Run SPDK in the guest, not the kernel block stack.** The guest kernel
   io_uring / blk-mq / nvme path caps at ~3M IOPS here; SPDK's userspace
   poll-mode driver bypasses it. Drive it with one queue pair per core
   (`bdevperf -C`, or `numjobs=N` with the SPDK fio plugin).
2. **Strict socket isolation on a 2-socket host.** Pin the guest's vCPUs and RAM
   to one socket; pin FEMU's poller threads and the emulated backend to the
   other (`FEMU_MBE_INTERLEAVE`). Only the per-I/O emulation copy crosses the
   inter-socket link, and the guest and the emulation stop contending for the
   same cores and DRAM bandwidth. On this host that isolation lifts SPDK 512 B
   from ~45M (un-pinned) to 80M.

The measured peak used: a 48-vCPU guest on one socket (1 GiB hugepages),
`-device femu,queues=48,multipoller_enabled=1,poller_ratio=1`, the backend bound
to the other socket, and 48 SPDK reactors at QD128.

Driving the device from the guest **kernel** (no SPDK) works too but is far
slower — the kernel I/O stack, not FEMU, becomes the wall.

### Completion batching for inline NAND reads

For BBSSD, FDP and ZNS with a dedicated poller per queue, try adding
`-C 16` to the guest **spdk_nvme_perf** command. In this application
`-C` limits completions per poll. Queue depth is still set by `-q`.
Keep the queue count, placement and depth fixed when comparing with
the default. Check tail latency as well as throughput.

On a dual-socket host with separate guest and device sockets, the extra
option raised BBSSD and FDP throughput by about 1% in one run each.
This used one controller, a prefilled 1 GiB namespace, 4,096 LUNs, 40 µs
reads, `ftl_inline=on`, 62 reactors and 62 busy pollers. The guest ran
`-w randread -o 4096 -A 4096 -q 72 -a 5 -t 30 -L`. Per-core p99 latency
did not consistently improve.

## Reproduce

A complete, parameterized harness lives in `femu-scripts/hiops/` — host check,
VM launch (guest→node0, backend→node1), guest SPDK bind, vCPU/poller pinning,
and the measurement (SPDK bdevperf or fio-on-SPDK). See
`femu-scripts/hiops/README.md` for the host kernel cmdline, the guest-image
prerequisites (SPDK + fio build), and the run commands. A simpler single-socket
runner for casual use is `femu-scripts/run-nossd-hiops.sh`.

## PMU, microarchitecture, and hypervisor profile

Hardware PMU telemetry (`perf stat` + `kvm:*` tracepoints) on the 60-vCPU +
30-poller Emerald Rapids run (63.50M IOPS @512 B / 60.48M IOPS = 247.7 GB/s
@4 KiB) confirms that QEMU/KVM virtualization overhead is effectively
eliminated on the I/O hot path:

- **Hypervisor exits:** `kvm:kvm_mmio` = 0–10 exits over 3 s (EventIdx
  shadow-doorbell suppression eliminates >99.9999% of doorbell VM-exits);
  `kvm:kvm_inj_virq` = 0 (Intel APICv posted interrupts deliver MSI-X
  completions without VM-exits).
- **TLB & branches:** 2 MiB hugepages keep `dTLB-load-misses` (~19k/3 s) and
  `branch-misses` (0.04%–0.13%) negligible.
- **Memory & ISA:** At 4 KiB, poller IPC is 0.16 with an 86.9% LLC miss rate —
  100% bounded by DRAM/UPI payload copy bandwidth. A/B testing on Emerald
  Rapids confirmed glibc's IFUNC `__memmove_avx512_unaligned_erms` (AVX-512
  for 512 B, FSRM/ERMS `rep movsb` for >= 2 KiB: **247.7 GB/s**) beats both
  explicit cacheable AVX-512 loops (231.6 GB/s) and non-temporal
  `_mm512_stream_si512` + `_mm_sfence()` (102.8 GB/s, which evicts the
  L3-resident `--fixedbufs` guest buffer pool and stalls on WC drain).

- **Historical Intel DSA measurements** were collected on both Emerald Rapids
  DSA engines (`0000:75:01.0`, `0000:f2:01.0`, 16 WQs × 16 slots via
  `vfio-pci.disable_denylist=1` and `FEMU_DSA_PCI`), passing `crc32c`
  write/verify with 0 errors. On 512-LUN ZNAND BBSSD with 24 pollers, 24 CPU
  cores sustain 27.15M IOPS (111.2 GB/s) @4 KiB vs 21.69M (88.8 GB/s) on 100%
  DSA and 23.01M (94.3 GB/s) on 50% hybrid; with 4 pollers (freeing 20 host
  cores), 70% DSA + 30% CPU hybrid reaches 3.00M IOPS (24.6 GB/s) @8 KiB vs
  2.95M (24.2 GB/s) CPU-only — confirming DSA's crossover starts at >= 8 KiB
  when poller cores are constrained.

## Notes

- The optimizations change only per-command work, queue lifecycle, and thread/
  memory placement; the device's externally visible behavior is unchanged.
- The dbbuf eventidx is a pure MMIO-suppression hint and is correct only because
  FEMU sweeps every active queue unconditionally; a future move to adaptive/halt
  polling would have to revert it (documented in-code).

## Compare verified SPDK guest runs

For a single PCIe namespace under a closed-loop workload, capture a separate
guest transcript for each repetition. Alternate builds on the same host.
Emit `VERIFIED` after checking the payload, `READY` before running SPDK,
`DONE` after the workload, and `GUEST-EXIT 0` only after successful exit.
Each marker occupies its own line. Include one-second IOPS reports, warmup
lines, per-core throughput, the SPDK total and per-core latency histograms.

Prepare one JSON manifest per build. Use at least three independent runs
per build. Paths are relative to the manifest. For example, a baseline
manifest might contain

```json
{
  "config": {
    "host": "lab-a",
    "mode": "bbssd",
    "workload": "prefilled-1GiB-randread",
    "placement": "same-socket-sibling-pairs",
    "geometry": "8ch-16lun-40us",
    "workers": 8,
    "block_bytes": 4096,
    "depth": 32,
    "seconds": 30,
    "warmup": 5
  },
  "logs": ["run1.log", "run2.log", "run3.log"]
}
```

Use identical configuration fields in both manifests. Include any extra
settings that affect comparability, such as guest driver revision, seed,
power policy and huge page size. Record build revisions separately. The
tool checks the worker IDs and rates, implied I/O size, elapsed samples
and approximate depth per worker from IOPS and mean latency. It relies
on the operator for placement, prefill and other declared settings.

```sh
python3 hw/femu/scripts/check-spdk-perf.py baseline.json candidate.json \
    --max-iops-drop-pct 5 --max-latency-rise-pct 10
```

The thresholds above are examples. Set them from repeatability measurements
on the target host. The command compares medians of run-level IOPS, mean
latency and the highest worker p99 in each run. That last metric describes
the worst worker. It cannot estimate a pooled p99. Exit status 0 means all
three metrics stayed within bounds, 1 signals a regression, and 2 signals
invalid or unmatched evidence. This is a screening test. Inspect the
individual trials before attributing a change to a patch.
