# FEMU documentation

Start with the goal you have. What changed since the last release is in the
[changelog](CHANGELOG.md).

## I am new to FEMU

Read these in order:

1. [Requirements](getting-started/requirements.md): host OS, KVM, memory, and
   the guest kernel each mode needs.
2. [Build](getting-started/build.md): dependencies, `femu-compile.sh`, optional
   features, common build errors.
3. [Guest image](getting-started/guest-image.md): `make-guest-image.sh`, other
   ways to get an image, SSH access.
4. [Quick start](getting-started/quick-start.md): build, boot a BlackBox SSD,
   run fio and read the write amplification factor.
5. [Automated VM boot](getting-started/automated-vm.md): unattended KVM VM
   boot, SSH execution, and clean shutdown steps.

To build in a container instead, or to work in a devcontainer, see
[Container](getting-started/container.md).

## I want to learn by doing

The [tutorials](tutorials/README.md) walk through nine tasks in a real
guest, with the output each step should print: a first SSD, GC and WAF,
ZNS, FDP, latency tuning, several namespaces, KV, CXL memory and
configuration files.

## I teach a course

The [teaching labs](labs/README.md) are four graded labs: GC and WAF,
hot and cold data, DFTL, and FDP. In each one, a student predicts a
number, measures it on a VM in under 30 minutes, and explains the gap.
Each lab has an answer key for the instructor.

## I want a specific kind of SSD

[Choosing a mode](concepts/choosing-a-mode.md) has the full decision table:
every `femu_mode` value, the settings for each goal, which features combine,
and what the guest needs. In short:

| Goal | Mode | Launcher | Guide |
| --- | --- | --- | --- |
| A fast NVMe drive with no FTL timing | NoSSD (`femu_mode=2`, the default) | `run-nossd.sh` | [NoSSD](modes/nossd.md) |
| A conventional SSD with a device FTL, GC and WAF | BlackBox SSD (`femu_mode=1`) | `run-blackbox.sh` | [BlackBox](modes/blackbox.md) |
| A Zoned Namespace SSD | ZNS (`femu_mode=3`) | `run-zns.sh` | [ZNS](modes/zns.md) |
| A host-managed OpenChannel SSD | OCSSD (`femu_mode=0`) | `run-whitebox.sh` | [OCSSD](modes/ocssd.md) |
| A key-value SSD | KV (`femu_mode=5`) | `run-kvssd.sh` | [KV](modes/kvssd.md) |
| Computational storage | CSD (`femu_mode=4`) | `run-csd.sh` | [CSD](modes/csd.md), [CSD guest tools](../tests/csd/README.md) |
| NVMe Computational Programs and Subsystem Local Memory | CSD with `csd_slm_size`, `csd_cp=on` | none | [CP and SLM](features/cp-slm.md) |
| Flexible Data Placement | BBSSD with `femu-subsys,fdp=on` | `run-blackbox-fdp.sh` | [FDP](features/fdp.md) |
| One NAND timing file for bbssd and ZNS | `nand_profile` | none | [NAND profiles](features/nand-profiles.md) |
| SLC, MLC, TLC and QLC in one device | BBSSD with `nand_tiers` and optional `hot_cold_sep` | none | [Mixed physical NAND](features/tiered-nand.md#mixed-physical-nand) |
| A pSLC cache in front of MLC, TLC or QLC NAND | BBSSD with `nand_cell_type` and `tier_mode=static` | none | [Tiered NAND](features/tiered-nand.md) |
| Host-selected windows that keep a short read tail (Predictable Latency Mode) | BBSSD with `femu-subsys`, `rrl=on`, `plm=on` | none | [PLM](features/plm.md) |
| Create and delete namespaces from the guest | NoSSD or BBSSD with `ns_mgmt=on` | none | [Namespace management](features/ns-management-and-pi.md#namespace-management) |
| Per-block metadata and protection information | NoSSD or BBSSD with `meta`, `mc`, `pi=on` | none | [Metadata and PI](features/ns-management-and-pi.md#metadata-and-protection-information) |
| A TCG Opal self-encrypting drive: locking ranges and an MBR shadow | NoSSD or BBSSD with `x-opal=on` | none | [TCG Opal](features/tcg-opal.md) |
| TCG Key Per I/O: host MEKs by KMIP and a key tag on each I/O | NoSSD with `kpio=on` | none | [Key Per I/O](features/key-per-io.md) |
| SPDM device identity and sessions over PCIe DOE or Security Send/Receive (E8h), with an outside responder | any NVMe mode with `spdm_port`; DOE needs q35 | none | [SPDM](features/spdm.md) |
| Health polls, health change flags and FRU data over the NVMe-MI in-band tunnel (1Dh, 1Eh) | any NVMe mode but OC-SSD, with `nvme_mi=on` | none | [NVMe-MI](features/nvme-mi.md) |
| Several namespaces on one controller | any NVMe mode | none | [Several namespaces](features/multi-namespace.md) |
| PCIe SR-IOV (PF and up to 64 VFs sharing one medium) | `femu` on a PCIe root port with `sriov_max_vfs` | none | [SR-IOV](features/sr-iov.md) |
| Live migration of a BlackBox NVMe controller | BBSSD (single namespace) with `migratable=on` | none | [Live migration](features/live-migration.md) |
| An LSM-tree key index for KV namespaces | KV with `kv_index=lsm` | `run-kvssd.sh` with `KV_INDEX=lsm` | [LSM-tree key index](features/kv-lsm-index.md) |
| Small KV values packed into shared NAND pages | KV (default; `kv_pack=off` for one value a page) | `run-kvssd.sh` | [KV value packing](features/kv-value-packing.md) |
| A CXL memory-semantic SSD | `femu-cxl-ssd` device | `run-cxlssd.sh` | [CXL SSD](modes/cxl-ssd.md), [design note](cxlssd.md) |
| Guest control of the CXL SSD cache: pin, drop, uncached ranges | `femu-cxl-ssd,cca=on` | `run-cxlssd.sh` | [CXL caching API](features/cxl-cca.md) |
| The CXL SSD medium also as an NVMe namespace | `femu,femu_mode=1,cxl_ssd=<id>` | `run-cxlssd.sh` plus `-device femu,...` | [CXL NVMe link](features/cxl-nvme-link.md) |

The guest kernel each mode needs is in
[requirements.md](getting-started/requirements.md#kernel-per-mode).

## I want to look up a parameter or counter

- [Device properties](reference/properties.md): every `-device femu`,
  `femu-subsys` and `femu-cxl-ssd` property, generated from the binary.
- [Parameter manual](reference/parameter-manual.md): the parameters grouped
  by component, with units, valid values, interactions and worked
  configurations.
- [Runtime properties](reference/runtime-properties.md): QOM properties and
  counters you read or set with `qom-get` and `qom-set`.
- [Log pages and counters](reference/log-pages-and-counters.md): vendor log C0h
  (WAF and media counters), telemetry, supported log pages, asynchronous
  events, keeping the Persistent Event log in a file.
- [QMP query-femu](reference/query-femu.md): the FTL state of a
  namespace, read from the host with no guest tools. It gives the lines
  of a bbssd namespace, the reclaim units of an FDP namespace, or the
  zones of a znssd namespace. `query-femu-stages` gives the time of
  each stage of an I/O command, with `io_stages=on`.
- [QMP query-stats](reference/query-stats.md): the counters of every
  `femu` device through QEMU's generic `query-stats` command, provider
  and target `femu`, with types and units in `query-stats-schemas`.
- [Changelog](CHANGELOG.md): what changed since femu-v9.0.1, including
  properties that are now refused and settings whose effect changed.
- [Scripts and tools](reference/scripts.md): every shipped script and tool,
  its arguments and environment variables, and which ones are legacy.

## I want to understand how FEMU works

- [Architecture](concepts/architecture.md): the layers from the guest
  interface to the memory backend, the threads, and a walk through one NVMe
  write and one CXL load.
- [Choosing a mode](concepts/choosing-a-mode.md): which mode or feature fits
  a goal, and which ones combine.
- [Timing model](concepts/timing-model.md): how latency is computed and
  enforced, the properties that control it, and how to measure it.
- [Security and limits](concepts/security-and-limits.md): what a guest can
  do to the host, migration and snapshots, property compatibility, host
  sizing.
- [CXL SSD design](cxlssd.md): the design note for `femu-cxl-ssd`.

## I want the full design

The [design manual](design/README.md) has one chapter per component, each
with diagrams, data structures, algorithms, parameters, counters, limits
and a source map:

- [Overview](design/README.md) and [NVMe frontend](design/nvme-frontend.md):
  the component hierarchy, queues, pollers, dispatch and completion.
- [BlackBox FTL](design/ftl.md) and [NAND media and timing](design/nand-timing.md).
- [ZNS](design/zns.md), [FDP](design/fdp.md) and
  [namespaces and subsystems](design/namespaces.md).
- [OCSSD](design/ocssd.md), [KV](design/kvssd.md), [CSD](design/csd.md),
  [NoSSD](design/nossd.md) and [CXL SSD](design/cxl-ssd.md).

The same pages, with figures, are collected in one PDF:
[the FEMU Manual](https://femu-ose.github.io/pdf/femu-manual.pdf), hosted on the
[FEMU website](https://femu-ose.github.io/). The Markdown pages are the reference when the
two differ.

## I want to measure or tune

- [Measuring](guides/measuring.md): WAF and counters from log page C0h,
  SMART, CXL counters, fio recipes per mode, repeatable numbers.
- [Trace replay and I/O shapes](guides/trace-replay.md): replay an
  `io_trace` capture or a public block trace with fio, a shape report,
  and rate-limited fio jobs for accelerator workload shapes.
- [Workload recipes](recipes/README.md): DLIO, DiskANN vector search,
  LLM KV-cache offload and RocksDB on a FEMU device, with no accelerator
  in the guest. Each recipe ran on a host; parts are not yet confirmed.
- [Performance tuning](guides/performance-tuning.md): pollers, CPU pinning,
  hugepages, NUMA, host settings, and what each knob trades.

## Something does not work

- [Troubleshooting and FAQ](troubleshooting.md): answers to the 18 most
  common questions from the issue tracker.
- [Debugging](guides/debugging.md): where messages go, gdb, compile-time
  debug switches, common crash reports, what to put in a bug report.
- [Build errors](getting-started/build.md#common-build-errors).

## I want to change FEMU

- [Testing](guides/testing.md): unit tests, the qtests, the documentation
  checks, guest-side tests, and how to add a test.
- [Porting an old fork](guides/porting-old-forks.md): move a fork of
  femu-v5.2 to femu-v9.0.1 onto master, with a symbol map from git, the
  hook points, old and current command lines, and the checks to run.
- [Keeping the documentation correct](development/docs-maintenance.md): the
  generated references, the mode table and the example checks.
- [QEMU base](development/qemu-base.md): the QEMU version under FEMU, and
  each QEMU file that FEMU changes.
- [Releases](development/release.md): the release checklist and what a
  release promises.
- [Extension interface](development/extension-interface.md): the hook tables
  of modes, mapping schemes and GC policies, with their rules and versions.
- [Code structure](development/code-structure.md): what lives where under
  `hw/femu/`, and where to start a change. [Architecture](concepts/architecture.md)
  explains how the parts work together.
- [Contributing](../../../CONTRIBUTING.md): style, tests, sign-off and pull
  requests.
- [Where to start](development/good-first-tasks.md): small tasks that need
  no design decision, each with the check that proves it.
- [AI policy](ai-policy.md): using AI coding tools, disclosure with
  `Assisted-by:`, and what is not allowed.
- `hw/femu/scripts/gen-property-docs.py` regenerates the property reference,
  and `hw/femu/scripts/check-doc-links.py` checks that every relative link in
  the docs resolves. CI runs both.

## How to cite

If you use FEMU in your research, cite the FAST '18 paper. The BibTeX entry
is in [the README](../../../README.md#primary-citation), and
[CITATION.cff](../../../CITATION.cff) has the same entry for citation tools.
If you use FDP, the CXL SSD or CSD, also cite the paper that mode comes from:
[WARP](features/fdp.md#citation) (FAST '26), [Cylon](modes/cxl-ssd.md#citation)
(FAST '26) or [CEMU](modes/csd.md#citation) (ASPLOS '26).
