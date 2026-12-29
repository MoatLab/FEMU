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
The TCP client
also removes the controller, reconnects and verifies both ranges again.
The host checks all three markers and retains the console log in the
output directory. TCG is the default. Set FEMU_GUEST_ACCEL=kvm to use KVM.
This checks client
interoperability and data integrity on a single machine.
