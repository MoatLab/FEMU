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

Register the callback before joining a shared extent. The daemon serializes
callback delivery with release and disconnect for that host. A missing or
failed callback returns an I/O error to the initiator. Replies must identify
the receiving host and the requested DPA page. After an invalid reply or
transport failure, establish a fresh callback before issuing more snoops.
The daemon discards the old connection to keep late replies from satisfying
the next request.

The Python tests in the check target cover independent sockets, including
invalid acknowledgements, release during an invalidation, reconnection and
shutdown with a pending client. The shared memfd and Unix sockets require
the participating processes to run on one physical host.
