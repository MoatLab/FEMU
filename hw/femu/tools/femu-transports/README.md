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
