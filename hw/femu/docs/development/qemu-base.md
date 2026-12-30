# QEMU base

FEMU is a QEMU tree with FEMU code added. The QEMU base is **v11.1.3**.
This page lists the QEMU files whose contents FEMU changes, why, and
where each change can go upstream. It omits `hw/femu/`, `roms/`, file
mode changes, and files that FEMU removes.

```
 QEMU v11.1.3 tree
   + hw/femu/            FEMU devices, tests, docs, scripts (FEMU only)
   + roms/               firmware sources (kept as FEMU ships them)
   + 31 QEMU files       content changes, listed below
```

## Rule

FEMU code goes in `hw/femu`. A change to a QEMU file is the last choice:
each one is a conflict at each rebase onto a new QEMU base. Before such a
change, look for a hook, a callback or an environment setting that keeps
the code in `hw/femu`. The fuzzer configs are an example: they moved from
`tests/qtest/fuzz/generic_fuzz_configs.h` to
`hw/femu/tests/fuzz/femu-generic-fuzz.sh`. CI runs
`hw/femu/scripts/check-qemu-base.py` to check the file list and count
below against the base tag.

## Files that FEMU changes

### Build and schema hooks (FEMU only)

| File | Change |
| --- | --- |
| `hw/Kconfig`, `hw/meson.build` | Add the `hw/femu` directory |
| `meson.build`, `meson_options.txt`, `scripts/meson-buildoptions.sh` | The `femu_csd_ubpf` options for computational storage |
| `qapi/meson.build`, `qapi/qapi-schema.json` | Add `qapi/femu.json` (`query-femu`) |
| `tests/qtest/meson.build` | Build the FEMU qtests into `qos-test` |
| `tests/qtest/libqos/qgraph.h` | Longer qgraph path elements for the FEMU test names |
| `tests/qtest/qmp-cmd-test.c` | `query-femu` fails without a FEMU device |
| `scripts/checkpatch.pl` | Allow the test file layout of `hw/femu/tests/` |
| `.gitignore` | FEMU build folders; object and log patterns are in `hw/femu/.gitignore` |
| `MAINTAINERS` | Add the FEMU maintainer entry and file list |

### Core hooks (upstream candidates)

| File | Change | Upstream path |
| --- | --- | --- |
| `migration/savevm.c` | Register the migration yank instance before device-only load and close failed device saves. Incoming cleanup always unregisters the instance, even if a device rejects the image. Device callbacks cannot own this lifetime. | Generic Xen QMP fix for upstream QEMU |
| `util/async.c`, `include/qemu/main-loop.h`, `system/memory.c`, `net/net.c` | Guarded I/O sections: a device thread can tell one MMIO dispatch or bottom half from the next | Propose with a user in QEMU |
| `accel/kvm/kvm-all.c`, `include/system/kvm.h` | Memory slot reservations, exit handlers by reason, and a vCPU destroy hook for the CXL SSD DER modes | Needs a QEMU user; FEMU only for now |
| `system/qtest.c`, `include/system/qtest.h` | `qtest_command_running()` for test-only paths | FEMU only |
| `hw/cxl/cxl-device-utils.c`, `include/hw/cxl/cxl_device.h` | Atomic memory device status, read outside the BQL | Upstream candidate |
| `hw/cxl/cxl-mailbox-utils.c`, `include/hw/cxl/cxl_device.h` | Hooks before and after each mailbox command | Upstream candidate |
| `hw/cxl/cxl-host.c` | Turn off the 11.1 direct mapping of CXL decoders | Report the alias bugs first (below) |
| `hw/pci-bridge/cxl_root_port.c`, `hw/pci-bridge/pci_expander_bridge.c` | Migrate CXL root port and host bridge component registers and restore negotiated root port FLIT status | Upstream candidate |
| `qapi/stats.json`, `stats/stats-qmp-cmds.c`, `stats/stats-hmp-cmds.c` | The `query-stats` provider and target `femu`; HMP `info stats` prints the QOM path of each `femu` result | FEMU only; QEMU takes a provider with an in-tree user |

### Changes that the 11.1 base already holds

The TCG fix that removed `iotlb_to_section()` is in QEMU 11.1. FEMU no
longer changes `accel/tcg/cputlb.c`, `include/accel/tcg/iommu.h`,
`include/exec/cputlb.h`, `include/hw/core/cpu.h` or `system/physmem.c`.

## The CXL direct mapping

QEMU 11.1 maps a committed CXL decoder without interleave straight into
the window. FEMU turns this off.

```
 guest access --> CXL window --> device handlers --> femu-cxl-ssd timing, DER, prefetch
                             x-> direct alias (off in FEMU)
```

- An alias stays after the decoder uncommits or the machine resets.
- An alias covers the whole decoder, also a part routed to another device.
- With an alias, `femu-cxl-ssd` sees no access, so its model does nothing.

## FEMU CI scheduling hook

The FEMU-only workflow `.github/workflows/ci.yml` sets the runner
matrices. Only the workflow can allocate these parallel jobs. The split
logic stays in `hw/femu/scripts/qtest-shard.py`. Local runs without
`--ci` still split by count. Nightly sanitizer main0 still runs every
non-fuzz test in order in one process to detect state leaks.

The build, sanitizer and compatibility jobs invoke
`hw/femu/scripts/check-device-modes.py` in place of their shell timeout
loops. Only the workflow can change those startup checks. Each launch
must report a running machine, return the requested FEMU properties
through QMP and exit cleanly. A timeout now fails the job. The checks
exercise realization and shutdown. Guest boot and qtests cover I/O.

The first tests of the eight release, eight sanitizer main and four
sanitizer fuzz ranges were selected using elapsed time between TAP
results in runs 52262171566, 52456865907 and 52672632178. Release
includes fuzz. Sanitizer fuzz workers run each test in its own process.
When rebalancing, minimize the longest contiguous range across runs
for each build type. Check against a separate run and the current
test listing. Keep the matrix sizes and CI_STARTS in sync. A renamed
or reordered boundary fails the check so it can be reviewed.

## Pinned machine types

The launchers pin a versioned machine, so a new QEMU base keeps the
guest-visible machine. `FEMU_MACHINE` sets another one.

| Launcher | Machine |
| --- | --- |
| `run-*.sh` for NVMe modes, `guest-conformance.sh` | `pc-i440fx-10.1` |
| `run-cxlssd.sh`, the guest boot test | `pc-q35-10.1` |

## QEMU canary

Once a week, the `QEMU canary` workflow merges FEMU master with QEMU
master. It builds the result and runs the FEMU qtests. You can also start
it by hand with another QEMU ref.

```
 QEMU base (v + VERSION) --+
 FEMU master --------------+--> qemu-canary.py --> build --> FEMU qtests
 QEMU master --------------+      report.txt
```

`hw/femu/scripts/qemu-canary.py` does the merge. Two lists in the script
hold the conflicts that follow FEMU policy:

- QEMU changes a file that FEMU does not ship, for example GitLab CI.
- QEMU has a submodule where FEMU ships a directory, for example
  `roms/edk2`.

Any other conflict makes the run red, and `report.txt` names the path. A
red run shows work for the next base move. It does not block a push.

Both `.github/workflows/ci.yml` and `.github/workflows/qemu-canary.yml`
call `hw/femu/scripts/check-guest-boot.py` on the guest TAP log. Keep
the required modes there when changing the guest suite. Each mode must
pass once. The canary also builds the fabric daemon and exports its
absolute path before running qtests from the build directory. Without
that path, the two-VM reconnect check can return without running.
The report counts tests excluded by request separately from runtime
skips and successful tests.

## Move to a new QEMU base

Do a base move about twice a year, after a QEMU release.

1. Run the canary on the release tag. Fix each conflict and build error.
2. Make one commit, `Rebase FEMU onto QEMU X.Y.Z`, with `VERSION` set to
   `X.Y.Z`.
3. Keep the pinned machine types. Compare the guest view on the old and
   the new base.
4. Update the file table on this page.

CI checks only the `hw/femu/` part of the base move commit, since the
rest is upstream QEMU code.

## Update an old checkout

QEMU 11.1 installs `qemu.qmp` into the build `pyvenv` at configure time.
An old checkout keeps an ignored `python/qemu/qmp/` directory.

1. Remove `python/qemu/qmp/`.
2. Configure in a new build directory.

Without these steps, the functional tests stop with an `ImportError`.

## Related pages

- [Testing](../guides/testing.md)
