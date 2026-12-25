# FEMU Roadmap

A living plan. Items move as maintainers and contributors take them on; open an
issue to propose or claim one.

## Recently landed (2026)
- NVMe conformance: telemetry logs, LBA metadata (separate and extended),
  Get LBA Status, Copy (formats 0 and 2), Verify, Device Self-test, Sanitize,
  Timestamp, Persistent Event log (optionally retained across runs in a file).
- Namespace Management and Attachment (opt-in, NoSSD and black-box SSD),
  including namespaces shared by the controllers of one subsystem.
- Crash-consistency testing: an opt-in power-loss model for the volatile write
  cache.
- Open-Channel 1.2 per-channel transfer timing (opt-in).
- CXL-attached SSD emulation (Cylon, FAST '26): merged into master as the
  `femu-cxl-ssd` device; see `hw/femu/docs/cxlssd.md`.
- End-to-end protection information (opt-in, Types 1-3).
- Streams directive (opt-in) alongside Flexible Data Placement.
- Zoned: ZRWA, conventional zones, zone width, Changed Zone List.
- Robustness: structured fuzzers for admin, I/O, zoned, FDP, key-value,
  Open-Channel and computational storage paths; ASan/UBSan + `-DFEMU_FTL_ASSERT`
  build-once/fan-out CI covering all standalone tools and unit suites.
- Architecture & performance: modular core headers (`inc/nvme-spec.h`,
  `femu-{ctrl,ns,req,stream,validate,workers}.*`), unified `FemuStateStream v2`
  (TLV + CRC-32C) with first-class `ftl_shards` live migration, cacheline-aligned
  `NvmeRequest` (`cmd` at CL2 offset 128), isolated queue/lock cachelines,
  `slow_path_mask` + `MemoryListener` for guest-RAM rawmap safety.
- Real bare-metal/disaggregated protocols & fidelity: Linux `nvme-tcp` target
  (`femu-nvmf`), `SOCK_STREAM` `vfio-user` and pure-C11 Linux `io_uring` `ublk`
  (`femu-hostd`), 2-VM `femu-cxl-fabricd` wire `BI_SNOOP`/`BI_ACK`, `der=uffd`
  fault-handler thread, 3D HBF `(stack, die, plane)` + 4-way LRU HBM, ratified
  NVMe 2.1/2.2 TP4159 (`0x3d/3e/41/42/45`), real `liblz4` compression +
  refcounted inline dedup, preconditioned `femu-model` calibration (`dell-cd8p-e3s-1.6t.toml`),
  unified `pyfemu` library, and `femu-dev.py` + `subsystems.json` agent-native DX.

## Next
- A published guest regression suite (`hw/femu/tests/guest/`).
- A release with signed tags, checksums, SBOM and build provenance.

## Later / proposals
- More calibrated device profiles and timing validation against real SSDs.

## How to help
See CONTRIBUTING.md. Issues labelled `good first issue` are sized for a first
contribution.
