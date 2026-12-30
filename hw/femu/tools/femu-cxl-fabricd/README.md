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
The peers write adjacent words in the same page concurrently and check
both acknowledgement counts. After one VM disconnects, the test reuses
its host ID and forces eviction of a partial store from the new VM. The
surviving VM's words must remain intact.

For a shared page, the memfd holds the current data. Each emulated CPU
store publishes its byte range before notifying peers. An eviction only
updates local cache and media state. The writer drops its page holds
before waiting for acknowledgements so two VMs writing the same page
can each process the other's callback. Direct guest stores through
`der=memslot` or `der=cylon` bypass these steps. Use `der=off` or
`der=uffd` with a fabric socket.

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
