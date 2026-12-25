<!--
SPDX-License-Identifier: GPL-2.0-or-later
-->

# FEMU Engineering Guide for Coding Agents

This file is the engineering contract for AI coding agents (`AGENTS.md` and
symlink `CLAUDE.md`) and human contributors editing `MoatLab/FEMU`.
For unattended KVM guest VM boot instructions, see
[hw/femu/docs/getting-started/automated-vm.md](hw/femu/docs/getting-started/automated-vm.md).
The full user and design manual is in [hw/femu/docs/README.md](hw/femu/docs/README.md).

## 1. Architecture Seams & Module Boundaries

All FEMU code lives under `hw/femu/` so upstream QEMU rebases stay minimal
(checked by `hw/femu/scripts/check-qemu-base.py`). Never touch files outside
`hw/femu/` unless a hook is strictly required and recorded in
[qemu-base.md](hw/femu/docs/development/qemu-base.md).

FEMU enforces three clean architectural tiers via
`hw/femu/scripts/check-model-deps.py` (CI hard gate, 0 violations):

| Tier | Paths | Allowed Dependencies |
| --- | --- | --- |
| **Tier 1 (Pure headers)** | `hw/femu/inc/{nvme-spec,femu-model,femu-ppa,femu-dram,femu-plugin,femu-cxl-fabric,cpl-queue,pqueue,rte_ring}.h`, `bbssd/*-math.h`, `zns/zns-math.h` | Standard C headers only; zero QEMU or GLib headers |
| **Tier 2 (Reusable core)** | `bbssd/ftl-engine.c`, `bbssd/ftl-map*.c`, `zns/zftl-engine.c`, `nand/`, `kvssd/kv-*.c`, `femu-causal.c`, `femu-stream.c`, `femu-plugin-loader.c` | Standard C + GLib/`qemuutil`; zero `nvme.h`, `hw/*`, `system/*`, `FemuCtrl`, `NvmeRequest`, or BQL calls |
| **Tier 3 (QEMU adapters)** | `femu.c`, `femu-validate.c`, `femu-workers.c`, `femu-subsys.c`, `femu-migrate.c`, `nvme-*.c`, `admin-*.c`, `bbssd/bb.c`, `zns/zns.c`, `cxlssd/qemu-adapter.c`, `cxlssd/cxl-der.c` | Full QEMU QOM/PCI/CXL/KVM APIs |

Shared Python libraries live in `hw/femu/pyfemu/` (`qmp.py`, `config.py`).
Declarative SSD-DSL profiles live in `hw/femu/profiles/*.toml` and compile via
`hw/femu/scripts/femu-profile.py`. Standalone host tools and transports live in
`hw/femu/tools/` (`femu-model`, `femu-transports`, `femu-cxl-fabricd`,
`femu-calib`, `femu-ui`, `femu-plugin-sdk`, `femu-ai-bench`, `cca`).

## 2. Hard Engineering Invariants

Every commit MUST satisfy all of the following before pushing:

1. **Header order & C style:** Every `.c` file begins with `#include "qemu/osdep.h"`
   (except standalone Tier-1/Tier-2 tools). Use C89 `/* */` comments only (never
   `//`), no trailing whitespace, and 0 errors in `hw/femu/scripts/check-patches.sh`.
   Always sign off commits (`git commit -s`).
2. **Memory safety & no DoS:** Never call `abort()` on guest- or client-triggerable
   paths; return NVMe error status / `CSTS.CFS = 1` / `Error **errp`. Never use
   `strcpy`/`sprintf` (use `pstrcpy`/`snprintf`). Always validate DMA lengths,
   PRP/SGL boundaries, and PCI address space (never raw `&address_space_memory`
   bypassing vIOMMU).
3. **Concurrency & locking:** Use QEMU primitives (`QemuMutex`, `QemuSpin`,
   `qatomic_load_acquire`/`qatomic_store_release`) — never raw `pthread_spin_*`
   or `volatile bool`. Preserve `WITH_FEMU_CXL_LOCK()` BQL rules in `cxlssd/`
   (any background thread taking `s->lock` must hold BQL; unlock BQL around
   `qemu_thread_join()`).
4. **Hot-path cacheline layout:** Preserve `QEMU_BUILD_BUG_ON` invariants in
   `femu-req.h` (`offsetof(NvmeRequest, cmd) == 128`, `sizeof(NvmeRequest) % 64 == 0`,
   isolated `NvmeSQueue.head`/`tail`, `NvmeCQueue.head`/`tail`, and `FemuCtrl`
   locks). Any feature hooking I/O must register its bit in
   `femu_compute_slow_path_mask()` (`hw/femu/nvme-admin.c`).
5. **Serialization:** Multi-section state transfers (live migration, TP4159,
   checkpoints) use `FemuStateStream v2` (`hw/femu/femu-stream.{h,c}`) with
   TLV chunking and CRC-32C verification.
6. **Tests & coverage:** Every unit test `hw/femu/tests/unit/test-<name>.c`
   must be registered as `test-femu-<name>` in **both**
   `hw/femu/tests/meson.build` and `hw/femu/tests/Makefile`
   (`check-unit-tests.py`). Every device property must be exercised by a test
   under `hw/femu/tests/` (`check-property-tests.py`).

## 3. Fast 5-Second Inner Loop

Use `hw/femu/scripts/femu-dev.py` to route changed files automatically to the
exact style checks, unit tests, and targeted qtests:

```sh
# Dry-run or run fast checks + unit tests for current changes (structured JSON)
python3 hw/femu/scripts/femu-dev.py --changed --fast --json

# Incremental QEMU + qos-test rebuild (never run make clean unnecessarily)
ninja -C build qemu-system-x86_64 tests/qtest/qos-test

# Run a single targeted qtest (~1-3 seconds; use detect_leaks=0 under ASan)
ASAN_OPTIONS=detect_leaks=0 QTEST_QEMU_BINARY=build/qemu-system-x86_64 \
    build/tests/qtest/qos-test -m quick \
    -p /x86_64/pc/i440FX-pcihost/pci-bus-pc/pci-bus/femu/femu-tests/<name>

# Run standalone unit tests without QEMU (~2 seconds)
make -C hw/femu/tests check
```

## 4. Property & Documentation Checklist

When adding or changing any `DEFINE_PROP_*` or QOM property:

1. Add help text in `hw/femu/femu-props.c` (or `hw/femu/cxlssd/props.c`) and
   classify the topic in `hw/femu/docs/property-topics.py`.
2. Add a real test in the appropriate domain file under `hw/femu/tests/qtest/`
   (`femu-test-{bbssd-*,nossd-*,cxl,zns,kv,csd,oc}.c`).
3. Regenerate docs and verify all gates pass:

```sh
python3 hw/femu/scripts/gen-property-docs.py --qemu build/qemu-system-x86_64
python3 hw/femu/scripts/gen-property-docs.py --qemu build/qemu-system-x86_64 --check
python3 hw/femu/scripts/gen-combinations.py
python3 hw/femu/scripts/check-c-style.py
python3 hw/femu/scripts/check-model-deps.py
python3 hw/femu/scripts/check-unit-tests.py
python3 hw/femu/scripts/check-property-tests.py
python3 hw/femu/scripts/check-doc-links.py
hw/femu/scripts/check-patches.sh HEAD~1 HEAD
```
