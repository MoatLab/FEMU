# Code structure

All FEMU code, scripts, tests and documentation live under `hw/femu/`, so
the rest of the tree stays QEMU. A top-level `femu-scripts` link points to
`hw/femu/scripts/`, which keeps the `cd build-femu && ../femu-scripts/...`
workflow working. How the pieces fit together at run time, layer by layer,
is in [architecture](../concepts/architecture.md).

## Directory map

| Path | What is there |
| --- | --- |
| [`femu.c`](../../femu.c) | QOM type `femu`, realize/exit lifecycle, mode registration |
| [`femu-config.c`](../../femu-config.c) | Controller property definitions and configuration cloning for shared storage |
| [`femu-validate.c`](../../femu-validate.c) | Realize-time geometry, mode, and cross-property constraint validation |
| [`femu-workers.c`](../../femu-workers.c) | FTL main thread, multi-domain / multi-shard worker loops, and adaptive sleep |
| [`femu-subsys.c`](../../femu-subsys.c) | `femu-subsys` QOM type, FDP subsystem/endurance-group management, shared-namespace registry |
| [`femu-test-hooks.c`](../../femu-test-hooks.c) | Qtest-only `x-*` fault, hold, and synchronization QOM hooks |
| [`femu-props.c`](../../femu-props.c) | Help text for every `femu` and `femu-subsys` property (what `-device femu,help` prints) |
| [`nvme.h`](../../nvme.h), [`femu-ctrl.h`](../../femu-ctrl.h), [`femu-ns.h`](../../femu-ns.h), [`femu-req.h`](../../femu-req.h) | Modular controller (`FemuCtrl`), namespace (`NvmeNamespace`), and cacheline-aligned request/queue (`NvmeRequest`, `NvmeSQueue`, `NvmeCQueue`) headers |
| [`femu-ext-ops.h`](../../femu-ext-ops.h) | `FemuExtCtrlOps`: the handler table each mode exports, and its rules ([extension interface](extension-interface.md)) |
| [`admin-queues.c`](../../admin-queues.c) | I/O queue creation, resource checks and deletion |
| [`nvme-admin.c`](../../nvme-admin.c), [`admin-identify.c`](../../admin-identify.c), [`admin-features.c`](../../admin-features.c), [`admin-logs.c`](../../admin-logs.c) | Admin command dispatch, Identify builders, Get/Set Features, SMART/OCP/telemetry logs |
| [`nvme-caps.c`](../../nvme-caps.c) | What the controller advertises: the Commands Supported and Effects and Supported Log Pages entries, and the Identify bits derived from them |
| [`nvme-io.c`](../../nvme-io.c) | Poller loop, submission fetch and completion posting |
| [`io-commands.c`](../../io-commands.c) | Namespace admission, command dispatch, mapping and execution |
| [`nvme-fdp.c`](../../nvme-fdp.c) | FDP placement identifiers, host write accounting, events and reclaim unit management |
| [`femu-controller.c`](../../femu-controller.c) | Register writes, enable, shutdown, reset and controller timers |
| [`femu-dataplane.c`](../../femu-dataplane.c) | Poller lifetime, rings and RAM mapping listeners |
| [`nvme-util.c`](../../nvme-util.c) | Deallocation state per LBA (TRIM, Write Zeroes with deallocate, DULBE), queue head and tail and completion posting helpers, the Timestamp feature |
| [`nvme-quiesce.c`](../../nvme-quiesce.c) | Group admission freeze, FTL drain, worker pause and resume for independent controllers, shared namespaces and SR-IOV |
| [`nvme-pel.c`](../../nvme-pel.c) | Persistent Event log and its `pel_file` |
| [`femu-stream.c`](../../femu-stream.c), [`femu-stream.h`](../../femu-stream.h) | Unified `FemuStateStream v2` TLV + CRC-32C binary state codec shared by live migration, TP4159, and checkpoints |
| [`femu-checkpoint.c`](../../femu-checkpoint.c) | Incremental persistence, chunk checksums, generation indexes and recovery |
| [`femu-persist.c`](../../femu-persist.c) | `persist_file`: the data backend kept across runs, and the FTL sections of `persist_ftl` |
| [`femu-sriov.c`](../../femu-sriov.c) | PCIe SR-IOV PF/VF capability setup, resource pools, Virtualization Management and VF inheritance |
| [`nvme-cdq.c`](../../nvme-cdq.c), [`femu-migrate-tracking.c`](../../femu-migrate-tracking.c) | Guest dirty tracking, controller data queue operations and their VMState subsection |
| [`femu-migrate.c`](../../femu-migrate.c), [`femu-nvme-mig.c`](../../femu-nvme-mig.c) | Opt-in QEMU VMState live migration (`migratable=on`, including multi-shard FTL) and NVMe 2.1/2.2 TP4159 (`0x3d/3e/41/42/45`, CDQ) hardware live migration |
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
| [`cxlssd/`](../../cxlssd) | `femu-cxl-ssd`: QOM glue (`qemu-adapter.c`), DER (`cxl-der.c` incl. `der=uffd` thread), page cache, 3D HBF `(stack, die, plane)` + 4-way LRU HBM, CXL 3.1 DCD (`dcd.c`), `femu-cxl-fabricd` client, CCA |
| [`nand/`](../../nand) | NAND media layer: per-cell-type timing tables, ONFI, IMPR, and plugin `decide_preempt` |
| [`backend/`](../../backend) | Cacheline-padded striped DRAM/sparse-file/metaonly backend that holds the emulated medium |
| [`lib/`](../../lib), [`inc/`](../../inc) | Lock-free rings, FTL victim priority queue, `O(1)` completion wheel (`cpl-queue.h`), and pure Tier-1 headers (`nvme-spec.h`, `femu-model.h`, `femu-ppa.h`, `femu-dram.h`, `femu-plugin.h`, `femu-cxl-fabric.h`) |
| [`pyfemu/`](../../pyfemu), [`profiles/`](../../profiles) | Shared Python QMP/TOML config library (`pyfemu`) and declarative SSD-DSL profiles (`profiles/*.toml`) |
| [`scripts/`](../../scripts), [`subsystems.json`](../../subsystems.json) | Build/launch scripts, `femu-dev.py` agent/developer test router, `femu-profile.py`, model-tier and documentation checks ([scripts reference](../reference/scripts.md)) |
| [`tools/`](../../tools) | Standalone `femu-model`, `femu-transports` (Linux `nvme-tcp`, `vfio-user`, `io_uring` `ublk`), `femu-cxl-fabricd`, `femu-calib`, `femu-ui`, `femu-plugin-sdk`, `femu-ai-bench`, and `cca` |
| [`container/`](../../container) | The Containerfile for the build image and the devcontainer ([container](../getting-started/container.md)) |
| [`tests/`](../../tests) | 29 unit suites (`tests/unit/`) and modular domain qtests (`tests/qtest/femu-test-*.c`), CSD guest tests ([testing](../guides/testing.md)) |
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
