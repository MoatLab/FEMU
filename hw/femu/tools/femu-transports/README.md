<!--
SPDX-License-Identifier: GPL-2.0-or-later
-->
# FEMU Multi-Transport Daemons (`femu-hostd` & `femu-nvmf`)

Standalone bare-metal and disaggregated storage transport daemons linking the
exact same Tier-2 `libfemu-core.a` FTL and NAND media engine as QEMU FEMU:

- **`femu-hostd`**: Exposes `libfemu-core.a` over `vfio-user` (Unix socket
  PCIe NVMe server for SPDK/KVM without compiling into QEMU) or Linux 6.0+
  `ublk` (`/dev/ublk-control` userspace block device with zero kernel modules).
- **`femu-nvmf`**: Standard NVMe-oF/TCP 1.1 target supporting Fabrics
  `Connect`/`Property Get`/`Property Set`, `Identify`, FDP `Write`
  (`DTYPE=2`/`DSPEC`), `Read`, `Flush`, `DSM Deallocate`, and JBOF DPU pacing.

## Build & Self-Test

```bash
make -C hw/femu/tools/femu-transports check
```

## Linux client test

Use an empty build directory for the transport kernel. The optional
fragment adds Linux NVMe/TCP and ublk to the functional guest configuration.
On a Linux x86-64 host, install the guest kernel build prerequisites,
static BusyBox, cpio and GLib development files. Set QEMU to the local
x86-64 system emulator and OUT to the new directory.

```bash
bash hw/femu/scripts/build-guest-kernel.sh "$OUT" --transports
hw/femu/tools/femu-transports/transport-test.sh "$QEMU" "$OUT/bzImage" "$OUT"
```

The script builds the two daemons and packages them and their runtime
libraries into an initramfs. A diskless VM uses Linux ublk and two
NVMe/TCP I/O queues over guest loopback. Each path must return two
concurrently written 32 KiB random payloads after fsync and cache eviction.
A second Linux TCP client uses a distinct host ID and NQN. The clients
write disjoint ranges and verify each other's data with multipath disabled.
After deleting the second controller, the first reads both original ranges,
reconnects and verifies them again. The guest stops the ublk daemon,
requires both device nodes to disappear and restarts it on the same ID.
It suspends the new daemon, waits for a direct read to appear in the kernel
inflight count and kills the daemon. The read must fail, the block device
must disappear and TCP data must still match. The restarted ublk device has
fresh volatile storage. The host checks all six markers and
retains the console log in the output directory. TCG is the default. Set
`FEMU_GUEST_ACCEL=kvm` to use KVM.

The TCP target allocates a controller ID per admin connection and keeps it
until its I/O queues drain. All controllers access one namespace. The daemon
accepts up to 64 simultaneous connections including admin and I/O queues.
The socket self-test interrupts a write halfway through its data transfer,
checks continued progress on another queue and compares the original data
byte for byte. These tests exercise a single machine. Multi-host performance
and recovery across target process restarts require separate tests.
