# Code structure

All FEMU code, scripts, tests and documentation live under `hw/femu/`, so
the rest of the tree stays QEMU. A top-level `femu-scripts` link points to
`hw/femu/scripts/`, which keeps the `cd build-femu && ../femu-scripts/...`
workflow working. How the pieces fit together at run time, layer by layer,
is in [architecture](../concepts/architecture.md).

## Directory map

| Path | What is there |
| --- | --- |
| [`femu.c`](../../femu.c) | QOM types `femu` and `femu-subsys`, property definitions, realize and exit, the FTL thread, mode registration |
| [`femu-props.c`](../../femu-props.c) | Help text for every `femu` and `femu-subsys` property (what `-device femu,help` prints) |
| [`nvme.h`](../../nvme.h) | NVMe structures, the `femu_mode` enum and the controller state `FemuCtrl` |
| [`femu-ext-ops.h`](../../femu-ext-ops.h) | `FemuExtCtrlOps`: the handler table each mode exports, and its rules ([extension interface](extension-interface.md)) |
| [`nvme-admin.c`](../../nvme-admin.c) | Admin commands, starting the pollers, namespace management, asynchronous events |
| [`nvme-caps.c`](../../nvme-caps.c) | What the controller advertises: the Commands Supported and Effects and Supported Log Pages entries, and the Identify bits derived from them |
| [`nvme-io.c`](../../nvme-io.c) | I/O commands and the poller loop that fetches submissions and posts completions |
| [`nvme-util.c`](../../nvme-util.c) | Deallocation state per LBA (TRIM, Write Zeroes with deallocate, DULBE), queue head and tail and completion posting helpers, poller pause and resume, the Timestamp feature |
| [`nvme-pel.c`](../../nvme-pel.c) | Persistent Event log and its `pel_file` |
| [`femu-checkpoint.c`](../../femu-checkpoint.c) | Incremental persistence, chunk checksums, generation indexes and recovery |
| [`femu-persist.c`](../../femu-persist.c) | `persist_file`: the data backend kept across runs, and the FTL sections of `persist_ftl` |
| [`femu-sriov.c`](../../femu-sriov.c) | PCIe SR-IOV PF/VF capability setup, resource pools, Virtualization Management and VF inheritance |
| [`femu-migrate.c`](../../femu-migrate.c) | Opt-in QEMU VMState live migration (`migratable=on`), switchover quiesce and config-digest checks |
| [`femu-causal.c`](../../femu-causal.c) | Critical-path wait attribution and dependency ring (`io_causes`, `io_causes_detail`) |
| [`nvme-pi.c`](../../nvme-pi.c) | Metadata and protection information |
| [`nvme-streams.c`](../../nvme-streams.c) | Streams directive |
| [`dma.c`](../../dma.c) | PRP and SGL mapping, copies between guest memory and the device |
| [`intr.c`](../../intr.c) | MSI-X, MSI and pin interrupts |
| [`bbssd/`](../../bbssd) | BlackBox mode (`bb.c`) and its FTL: geometry, data path, mapping schemes (including `ftl-map-coarse.c`), standalone Tier-2 engine (`ftl-engine.c`, `ftl-qemu.h`), read cache, GC and lines, FDP, the bridge to the NAND media layer |
| [`zns/`](../../zns) | ZNS mode (`zns.c`), its zone FTL (`zftl.c`) and standalone Tier-2 engine (`zftl-engine.c`) |
| [`ocssd/`](../../ocssd) | Open-Channel 1.2 (`oc12.c`) and 2.0 (`oc20.c`); their `flash_type` times, geometry check and vendor command 0xEE (`oc-timing.c`) |
| [`nossd/`](../../nossd) | NoSSD mode (`nop.c`) |
| [`kvssd/`](../../kvssd) | Key-value mode: commands, its FTL, Identify and features |
| [`csd/`](../../csd) | Computational storage mode and its private commands |
| [`cxlssd/`](../../cxlssd) | `femu-cxl-ssd`: QOM glue, the page cache, the DER modes, the caching API, CXL 3.1 DCD (`dcd.c`) |
| [`nand/`](../../nand) | NAND media layer: per-cell-type timing tables and the timing of each operation |
| [`backend/`](../../backend) | The DRAM backend that holds the emulated medium |
| [`lib/`](../../lib), [`inc/`](../../inc) | Lock-free rings, FTL victim priority queue, `O(1)` poller completion deadline queue (`inc/cpl-queue.h`), and public Tier-1 model types (`inc/femu-model.h`) |
| [`scripts/`](../../scripts) | Build and launch scripts, configs, guest tools, model-tier and documentation checks ([scripts reference](../reference/scripts.md)) |
| [`tools/`](../../tools) | Guest tools for the CXL caching API (`tools/cca/`) and the standalone `femu-model` runner (`tools/femu-model/`) |
| [`container/`](../../container) | The Containerfile for the build image and the devcontainer ([container](../getting-started/container.md)) |
| [`tests/`](../../tests) | Unit tests, the qtest file, CSD guest tests ([testing](../guides/testing.md)) |
| [`docs/`](..) | This documentation ([doc map](../README.md)) |

## Model/engine dependency tiers

Core storage and media models are kept independent of QEMU device glue so
they can be built and verified standalone (via `tools/femu-model/` and
`scripts/femu-diff-replay.py`). `hw/femu/scripts/check-model-deps.py`
enforces two boundaries:

- **Tier 1** (`inc/femu-model.h`, `bbssd/*-math.h`, `bbssd/ftl-index.h`,
  `zns/zns-math.h`): standard C headers only; no QEMU or GLib headers.
- **Tier 2** (`bbssd/ftl-engine.c`, `bbssd/ftl-map*.c`, `zns/zftl-engine.c`,
  `nand/`, `kvssd/kv-*.c`, `femu-causal.c`): standard C, GLib and `qemuutil`
  only; no `nvme.h`, `hw/*`, `system/*`, `exec/*`, `migration/*`, frontend
  types (`FemuCtrl`, `NvmeRequest`, queues) or BQL calls.

## Making a change

[CONTRIBUTING.md](../../../../CONTRIBUTING.md) has the process: style
(`checkpatch.pl`), tests, sign-off and pull requests. For a new property,
add its help text in `femu-props.c` and regenerate the property reference
([keeping the documentation correct](docs-maintenance.md)). For a new mode,
add it to the `femu_mode` enum in `nvme.h`, export its handler table as
the existing modes do, return it from `femu_ext_ops_lookup()` in `femu.c`, and add an entry to `docs/modes.py`.
