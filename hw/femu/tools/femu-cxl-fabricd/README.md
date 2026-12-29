<!--
SPDX-License-Identifier: GPL-2.0-or-later
-->
# `femu-cxl-fabricd` — Multi-VM CXL 3.2 Coherence & Dynamic Capacity Fabric

Standalone Unix-socket fabric daemon coordinating a shared `memfd` CXL memory
pool across multiple QEMU VMs or host clients:

- **`SCM_RIGHTS` shared pool distribution:** distributes a single backing
  `memfd` across up to 16 host clients.
- **Dynamic Capacity Device (DCD) extent manager:** enforces exclusive vs.
  shared extent ownership (`FOP_EXTENT_ADD`, `FOP_EXTENT_RELEASE`).
- **HDM-DB Back-Invalidation arbitration:** broadcasts `FOP_BI_SNOOP` across
  peer hosts sharing an extent and accounts `bi_sent`, `bi_acked`, and
  `bi_conflicts`.

## Build & Self-Test

```bash
make -C hw/femu/tools/femu-cxl-fabricd check
```

The Linux qtest `cxl-hbf-and-hdmdb-uffd` also starts two QEMU instances.
Set `FEMU_CXL_FABRICD` to the absolute path of the built daemon to require
that part of the test from an out-of-tree build. Release CI sets it.
The peers write adjacent words in the same page, disconnect one VM and
reuse its host ID. The new VM must observe the surviving VM's writes
and acknowledge a fresh invalidation.
