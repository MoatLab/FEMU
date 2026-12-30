# Live migration (`migratable=on`)

By default, a `femu` NVMe controller installs a QEMU migration blocker.
Setting `migratable=on` removes that blocker and enables QEMU VMState live
migration (`migrate`, `savevm`/`loadvm`) for BlackBox SSD controllers.

## Guest-admin state transfer

The separate `nvme_live_mig=on` interface exposes CDQ (45h), Migration
Send (41h) and Migration Receive (42h). Get State with NUMD zero returns
the fixed controller summary. A larger buffer can also carry a v2 FTL
stream. Check the completion byte count and bit 1 of the summary flags.
A summary alone contains no FTL state. The entire transfer must fit in
64 MiB and a whole number of dwords. The controller plans each section
while paused and emits directly into one DMA buffer.

The summary totals host and NAND write pages across allocated BBSSD
namespaces and shards owned by the storage group. A shared FTL contributes once. Each total saturates at the
largest 64-bit unsigned value. Queue and page counts are captured while
workers are paused, before resuming I/O and transferring the result to
guest memory. Failed result transfers do not increment the save count.

Set State requires the exact returned length. A stream contains an optional
source clock followed by one section per distinct FTL in ascending NSID
and shard order. Holes in the namespace table are skipped. Shared FTLs
are emitted and installed once. Both peers must already have matching
namespace layouts. All section digests include namespace IDs, offsets,
sizes, LBA shifts, shard counts, stripe widths and FTL sharing. Both
endpoints must support the new layout digest, even for fixed namespaces.
VMState additionally binds queue geometry. Get State drains buffered
writes before exporting the FTL.

A mixed layout containing an allocated non-BBSSD namespace or an FTL
borrowed from CXL returns only a summary. Set State rejects a stream for
such a layout. All sections are validated before installation. An older
snapshot that only covered the first of several independent namespaces
cannot restore the full device. This path does not transfer user payloads,
guest RAM, namespace creation records or attachment tables.

### Pausing a controller group

Guest Suspend stops admission for the controller and its storage peers.
A PF includes its enabled VFs. Shared namespaces include controllers in
the same namespace management subsystem. The drain uses one deadline for
the group. A timeout releases admission and restores the previous running
set. A peer enabled during Suspend starts processing I/O on Resume.
Resetting the suspending controller releases its peers after discarding
its own queues. Resetting a peer removes that peer from the resume set.

For SR-IOV, configure tracking on the PF. Its dirty queue includes ranges
written by VFs using their original namespace IDs. The PF owns the queue
memory mapping and the sequence, so a VF reset cannot clear the PF queue.
Records do not identify the submitting function. For separate controllers
in a namespace management subsystem, coordinate tracking on all writers
or quiesce them before copying data. QEMU VMState migration of SR-IOV
devices remains unsupported.

### Using dirty ranges

Allocate at least two 24-byte entries. One slot stays empty. Both CDQ
Set Head and Track Send Head accept the current head or an advance through
published records up to the tail, including across wraparound. An advance
past the tail fails without consuming records.

Treat each UDMQ entry as a request to refresh the indicated namespace
range. The record carries a starting LBA, block count and sequence.
It cannot distinguish a deallocation from a write or certify durability.
Read the dropped counter as well as the sequence. A full queue can drop a
range without consuming a sequence number. Resynchronize if drops increase.
Up to 32 contiguous entries share one DMA batch. A failed batch leaves
the tail unchanged and counts every entry as dropped. The
`femu_cdq_batch` trace reports cumulative queue wait and DMA times in
nanoseconds. Reset, tracking changes and queue deletion drain admitted
records before replacing the queue.

Tracking covers NVM writes including the fast paths, metadata and PI,
key-tagged writes, fused writes, Copy destinations, Write Zeroes,
Write Uncorrectable, DSM deallocation and zoned writes at their assigned
LBAs. Deferred writes can produce multiple entries as pages change.
Ranges may overlap or later be rolled back. Administrative operations,
zone management and simulated power loss require separate reconciliation.

### Guest tracking across QEMU migration

When both `nvme_live_mig=on` and `migratable=on` are selected, an enabled
controller includes the `femu/tracking` subsection in QEMU VMState. Use
updated endpoints with matching settings. The QMP peer manager compares
the guest migration setting before starting the transfer. A receiver
without support for the subsection cannot load it.

Guest RAM carries the queued dirty-write records. FEMU saves each queue's
ID, type, resolved page addresses, size, head, tail and posted and dropped
counts. It also preserves the next ID, active tracking queue, record
sequence, guest suspension and migration counters. Restore validates the
queue geometry, IDs and addresses before replacing the current queues.
The original guest PRP list can be reused after queue creation.

An idle controller suspended by Migration Send stays suspended after
the VM resumes. The guest must issue Migration Send Resume. If a suspended
controller still has pending I/O, resume and drain it before saving the VM.
This subsection belongs to QEMU migration. Guest Get State and Set State
continue to use the separate summary and optional FTL format above.

## How it works

1. **Dirty-tracked backing store.** When `migratable=on`, the controller's
   DRAM backing store is allocated as a QEMU RAMBlock
   registered with VMState, so guest data migrates iteratively during
   pre-copy alongside guest RAM. For an internal backing store,
   `backend_reserve=off` requests demand allocation via `RAM_NORESERVE`.
   Make sure the host can supply memory for pages the guest actually uses.
2. **Switchover quiesce.** When the VM stops for switchover,
   `femu_mig_quiesce()` freezes SQ admission. Each poller reports when
   its completion queue has drained or a completion is parked. FEMU then
   pauses the pollers and FTL workers and checks all rings and heaps with
   their owners stopped. A late FTL return triggers a fresh drain with
   admission still frozen. The acknowledgements, sweep waits and retries
   share one 10 s deadline. On success FEMU flushes held interrupts and
   marks mapped CQ, EventIdx and shadow-doorbell pages dirty for the final
   RAM pass.
3. **Full-CQ refusal.** If any completion is parked in `cpl_backlog` because
   its CQ is full, only the guest can free a slot and the guest is stopped.
   FEMU refuses the transfer and retains the pending completion until
   resume. After a timeout the drain releases its own freeze. The first
   stop error is retained until resume or reset, so a save during the
   same stop does not repeat the wait.
4. **VMState transfer and validation.** PCI config space, MSI-X tables, BAR0
   registers, NVMe features, shadow-doorbell GPAs, Admin and I/O queue
   descriptors, and serialized BBSSD FTL state travel in `femu_vmstate`. On
   the destination, `femu_vmstate_post_load()` verifies the magic, version,
   configuration digest and all FTL sections. It stages the BAR registers,
   feature values, queue memory and doorbells before retiring existing
   queues. It installs the queues with workers paused, commits the FTLs
   and clears the receiver’s previous NAND reservations before resuming
   the dataplane. The stream preserves line ages. It carries no pending
   NAND deadlines after the source drains its requests.

If FEMU rejects a section or cannot map a ring or doorbell page, it drops
the incoming resources before replacing the current FEMU queues. During
an in-place restore both sets of DMA mappings may briefly coexist.
QEMU loads guest RAM, PCI configuration and MSI-X state independently.
A failed VM restore can therefore still change the machine. Do not rely
on the prior VM being resumable after a failed load.

### Queue memory and doorbells

Configure both endpoints with the same page size range, maximum queue
depth, doorbell stride and contiguous queue requirement. The QMP manager
includes these in its compatibility identifier. Restore checks queue
slots, ring positions and SQ-to-CQ links before reading the FTL. Mapping
shadow doorbells uses the same page checks as Doorbell Buffer Config.
Creating a queue with a previously used ID resets its shadow doorbell
and EventIdx to zero before the poller sees the new queue. Restore keeps
guest RAM contents intact so an outstanding doorbell survives the move.

When any active I/O ring is noncontiguous (`cqr=0`), both endpoints need
the `femu/queue-pages` VMState subsection. The guest can reuse the PRP
list after Create Queue. The source therefore sends its decoded page
addresses, in ascending queue ID order with SQ before CQ. Each such ring
has a big-endian 32-bit page count and big-endian 64-bit addresses.
The receiver derives the required count from the queue geometry and
rejects missing lists, misaligned pages and duplicate sections. Contiguous
rings require no subsection. Old images missing the decoded addresses
cannot recover noncontiguous queues.

### Asynchronous event requests

The QMP peer manager enables the `femu/async-events` subsection when
the destination advertises `async-events`. Check `send-events` on the
source. Without negotiation, select `mig_async_events=on` on the source
only when the receiver supports this subsection. This applies to either
FTL version. Both peers should use the same `aerl`. An explicit request
fails negotiation if the receiver lacks support.

This subsection preserves held admin request IDs in completion order,
queued notifications in arrival order, log masks and the namespace each
mask acknowledges, the Changed Namespace List and pending SMART warning
bits. The destination validates counts and queue references before
installing state. Event delivery resumes through the normal admin path,
including full completion queue handling. Devices producing notifications
can have separate log contents or timers outside this subsection.

Bit 2 of the notice flags records an issued SMART temperature alert.
Reading the SMART log acknowledges the event but does not rearm the
alert while its condition persists. A managed source requires the
receiver's `temperature-latch` capability while the bit is set, including
at final save. Older receivers reject unmanaged streams with this bit
set. Older sources omit the bit and can repeat an acknowledged alert
after migration.

The `femu/sanitize` subsection preserves the controller log, namespace
status and remaining virtual time for an operation in progress. A
controller with `sanitize_ops` or `sanitize_ms` enabled, or with a prior
sanitize command, requires the peer's `sanitize-state` capability. Match
`sanitize_ops`, `sanitize_ns` and `sanitize_ms` on both peers. Images made
with optional sanitize settings before this extension are incompatible.
With default settings and no prior command, the header carries the Global
Data Erased bit. Older images lack this indication and restore it clear.

Unmanaged saves automatically include pending event state. Updated peers
require version 2 of the logical media subsection. It carries allocation
and uncorrectable maps, error recovery settings, LBA status information,
the report interval and last clear time, interrupt vector configuration
and pending masked interrupts. Match the effective optional command set
(`oncs`) on both peers. Older VMState images cannot be restored.
If a guest holds a retained LBA Status Information log page, finish the
read with RAE cleared before migration. Migration refuses a retained page
to keep all fragments of the guest read consistent. Both FTL encodings remain available between updated peers.
Save drains buffered writes and open program groups before serialization.
LBA format changes are disabled while migratable. The fixed layout
restrictions apply even with one namespace. Disable SDC, RAIN loss and
key-per-I/O before enabling migration.

## Launch

Both source and destination must use the same device geometry and options
(verified by `femu_migrate_config_digest()`):

<!-- femu-example: migratable-bbssd -->
```
-device femu,id=ssd0,femu_mode=1,devsz_mb=64,migratable=on
```

Start the destination with `-incoming` and identical device parameters, then
trigger migration over QMP:

<!-- femu-untested: live migration requires a paired source and destination QEMU -->
```sh
# Destination: add -incoming unix:/tmp/femu-mig.sock to the same QEMU command
# Source QMP:
{"execute": "migrate", "arguments": {"uri": "unix:/tmp/femu-mig.sock"}}
```

## Supported configurations and limits

Realize refuses `migratable=on` in the following cases:

- Mode other than BlackBox SSD (`femu_mode=1`).
- More than 64 I/O queues (`FEMU_MIG_MAX_Q` is Admin queue plus 64 I/O queues).
- Dynamic, mixed, unequal or shared namespaces, multiple FTL workers,
  metadata/PI (`meta > 0`), Controller
  Memory Buffer (`cmbsz > 0`), `events_file`, SDC, RAIN loss or KPIO.
- Volatile write cache (`vwc=on`) or `power_loss=on`.
- SR-IOV (`sriov_max_vfs > 0`), shared storage, `femu-subsys`, or `cxl_ssd`.

The FTL layout includes the effective write order. A multi-plane device
using `plane_first=1` requires a peer that also records plane-first order.
Update both endpoints before migrating such a device. The default order
and single-plane devices retain their previous layout IDs.

Additional limits:

- **FTL payload size.** By default the encoded payload must fit in 64 MiB.
  With `sparse_maps=on` or `mapping=coarse-iu` the sender uses schema 3
  to encode populated mapping records. The RAM stream carries the backing
  store. Dense page maps use schema 2. A single FTL retains the original
  representation.
  Equal independent namespaces or shards use ordered, checksummed sections.
  The receiver validates every section before applying any of them.
  The sender plans section sizes while quiesced and writes at most 64 KiB
  at a time. Sparse maps use a counting pass before emission. The receiver
  keeps the payload in RAM by default through validation and commit.
  It reads dense
  page tables directly from those bytes without allocating a second copy.
- **CXL SSD:** `femu-cxl-ssd` has its own live migration support
  (`live-migration=on`, `ftl-precopy=on`); see
  [CXL SSD design](../design/cxl-ssd.md#pre-copy-the-ftl).

### Test CXL migration between builds

The four `cxl-migrate` qtests support `QTEST_QEMU_BINARY_SRC` and
`QTEST_QEMU_BINARY_DST`. Each defaults to `QTEST_QEMU_BINARY`. Setting
either override selects `pc-q35-11.1` on both ends so a newer Q35 alias
cannot silently change the machine. Run the cases in both directions
with `-m slow` to cover all staging combinations for ordinary and
incremental FTL migration. The source reads PCIe Link Status as a
guest would during enumeration. The destination checks the restored
FLIT status before reading Link Status again. Older receivers can
reject this negotiated bit as a PCI configuration mismatch.

## File-backed FTL staging on Linux

Set `mig_file_staging=on` with `migratable=on` on both peers to allow
larger dense FTL images. The VMState v2 length field permits at most
4 GiB minus one byte for the complete encoded image. The dense section
limit also depends on the configured NAND geometry. For compatibility,
v2 retains a 64 MiB limit per sparse section. Peers without file staging
only support the original aggregate limit.

### Negotiate the stream before migration

With both QMP sockets available, run the manager before issuing QEMU's
migration command. It selects settings and prints JSON without starting
migration or pausing guest I/O.

<!-- femu-untested: requires two live QMP monitors -->
```sh
python3 hw/femu/scripts/femu-migrate-peer.py --source /run/src.qmp --destination /run/dst.qmp
python3 hw/femu/scripts/femu-migrate-peer.py --source /run/src.qmp --clear
```

The second command restores launch settings. Run it after migration ends
or before an unrelated save. For multiple controllers, repeat
`--device SRC=DST` with paired QOM paths for every controller. A single
path uses the same path on each side. Use source paths alone for clearing.
The manager queries all devices first and attempts to undo acknowledged
changes on failure. Serialize management operations. After a lost reply
or rollback failure, query each source again before proceeding.

A manager can also pass the destination's `query-femu-migration` result
field `receive` as `peer` to `femu-set-migration-peer` on the source.
Omitting `peer` clears the selection. The source checks geometry, FTL
properties, section count and sparse mode. It chooses v3 when both peers
enable it, otherwise v2 if supported, and applies the smaller byte limit.
This limit excludes guest RAM and v3 framing. Actual encoded sizes are
checked while quiesced before sending FTL data. Reserve staging space
separately. There is no retry with another format midstream.

The selection survives subsequent saves in this process. It does not
change receive capabilities or travel with the VM. A peer without these
commands requires manual version selection at launch.

### Confirm the receiver before retiring the source

A sender can finish writing a small migration stream into the socket
before the receiver reports a staging failure. For a bidirectional
transport that supports it, enable QEMU's `return-path` capability on
both endpoints before starting migration. This lets the receiver report
late errors to the sender. FEMU stream negotiation does not enable it.

Check `query-migrate` on both peers for the current transfer. Keep the
source until the destination has completed loading and the manager has
confirmed ownership. A disconnected monitor leaves the outcome uncertain.
Fence the other copy before resuming either VM. If the receiver exited
on a staging error, correct its storage limit and start a fresh incoming
process before retrying from the surviving source.

On Linux, run `python3 hw/femu/scripts/femu-scale-bench.py --qemu QEMU
--check-recovery` with QEMU replaced by the emulator path. The test
cancels twice before switchover, limits only a disposable receiver's
file size, checks that the sender sees failure, writes new data and
retries to a fresh receiver. It verifies the destination data and FTL
mappings for dense and sparse v2 and v3 transfers.

The partition test uses a 90% permuted fill of a 5 GiB namespace with
320 GiB of simulated raw flash. It reduces the disposable receiver's
descriptor limit during restore. After each partition failure it checks
the old FTL state, data, descriptors and deleted-file mappings. Restoring
the limit must allow the same controller to load all 1,179,648 records.

The checkpoint case forces a temporary file write to fail while exporting
two dense namespaces. It checks that the error reports the file size limit,
the previous export survives and a retry restores both namespaces.
The CXL pre-copy case also forces a staged snapshot write to fail before
retrying the export on the same controller.

For a real disk-full error, run
`python3 hw/femu/scripts/femu-scale-bench.py --qemu QEMU --check-enospc`.
This separate Linux test uses `unshare` and `mount` and requires user
and mount namespaces. It leaves one page free on a private 8 MiB tmpfs
before updating an indexed BBSSD checkpoint. After the save fails with
ENOSPC, a fresh controller must recover the previous payload. The live
writer then retries with space available and a second restore must
recover the new payload. Only the private tmpfs is filled.

With two namespaces, the recovery test interrupts the transport after
each FTL section in turn. It checks the receiver error, reads both
namespaces on the original source and changes their data before trying
again. The final transfer must preserve both new values. This exercises
transport loss during device serialization. QMP cancellation is tested
separately before switchover, when QEMU releases the main lock.

A second interruption case uses two 4 MiB namespaces. Each pass writes
one cold 32 KiB extent and rewrites seven hot extents per line for 40
lines. Each page carries its generation, namespace, line and LBA. The
driver trims a different set of ranges in each namespace and requires
both block erases and live-page relocation in each pass. After each
disconnect it verifies the source's mapping counts and reads every LBA,
including unwritten ranges and holes.

For the successful retry, the driver pauses the source, checks that the
destination remains paused, then resumes it and verifies both namespaces
through the migrated queues. A fourth pass on the destination rewrites
the first bank of cold data and fills the original holes. The test reads
both namespaces again before and after an NVMe controller reset with
fresh queues. This covers dense and sparse maps with v2 and v3 streams.

To repeat the garbage collection and interruption cases between two
builds, run the following command separately. Both executables must
support the `pc-i440fx-10.1` machine, QTest, file staging, both stream
versions, the FTL checks and the GC counters used by the test.

```sh
python3 hw/femu/scripts/femu-scale-bench.py --qemu "$CURRENT_QEMU" \
    --check-recovery-peer "$PREVIOUS_QEMU"
```

The driver runs all four layout and stream combinations in each
direction. A receiver that fails in the wrong section fails the test.
Use the same-build recovery suite for the remaining cases.

The same-build test exercises a populated controller with QEMU's device-only
save and load commands. It checks the image header, each contiguous admin
and I/O ring, both doorbell buffers and the FTL sections. Two-namespace
tests include a repeated section ID and a damaged second payload after
the first section has been prepared. They cover dense and sparse maps,
including four-page coarse IUs with sparse allocation on and off. Each
namespace starts with a different mapped count. After each rejection the
test resumes the old queues, checks both FTLs and reads both namespaces.
It then restores the original queue pages and host cursors and reloads
the good state twice. For schema 3 the test verifies that writes added
blocks and advanced existing write pointers, then compares the maps and
block records from each reload with the original snapshot.
These checks cover local FEMU mappings and queue ownership. Device-only
images omit guest RAM, including the namespace backing. A VM manager still
has to coordinate RAM, PCI state and interrupts across a whole-VM restore.

The recovery matrix also uses a Q35 CXL device with external labels,
with and without FTL pre-copy and file staging. It checks short transfers,
damaged FTL state, invalid padding in the delta bitmap, and staging
failures during label and FTL import. Each rejected load must preserve
the current labels. A valid retry must install the saved labels.

### Opt-in 64-bit FTL stream

For dense or sparse metadata beyond the v2 limits, set `mig_stream_v3=on` and
`mig_file_staging=on` on both Linux peers. The destination accepts both
versions. A v2-only destination rejects v3. Configure the receiver first
and keep v2 output when migrating to an older peer. Without a manager, the
source sends the version selected at launch.
The outer QEMU VMState descriptor and RAMBlock path are unchanged.

The FEMU header selects version 3. All framing integers use big endian.
The stream starts with the total encoded section bytes (u64) and section
count (u32). Each section starts with its size (u64). Each batch carries
its zero-based section index (u32), contiguous byte offset in the section
(u64), length (u32), CRC-32C of the payload (u32) and 1 to 65,536 bytes.
The section checksum and encoding are unchanged. A four-byte FEND marker
and a zero legacy data length terminate the stream. The destination checks
the exact count, geometry limits, order, checksums and terminator before
installing any FTL. The configured NAND geometry bounds each v3 section.
For sparse sections above 64 MiB both endpoints must include large sparse
section support. Earlier v3 readers reject those sections. The default
in-memory path and NVMe admin state transfers retain their original limits.

Sparse restore reads mapping records, implicit runs and variable-length
block records directly from the immutable staged file. It indexes at most
1,048,576 block positions and uses up to 8 MiB of explicit workspace for
physical-key uniqueness. Strictly increasing physical keys need no second
scan or ownership workspace. Otherwise compact ranges use a bitmap and
scattered ranges use a sorted vector. Larger ranges partition keys into
eight temporary streams per level. Only keys in an oversized partition
need further subdivision.
Allow eight bytes per key per active level plus filesystem overhead. A
4,096-slot cache holds recently used block pointers during validation.
Temporary storage failures stop restore. The memory limits exclude stdio,
the sorting library,
page cache, line and plane arrays, and final device state. They do not
bound the total resident memory of either peer.

### Temporary storage

The destination needs temporary filesystem space for the encoded FTL,
in addition to the normal RAMBlock backing store. It writes 64 KiB batches
to a private temporary file, maps it read-only and releases pages during
CRC and table scans. This trades disk I/O for lower resident memory.
The kernel may retain file cache and a temporary filesystem backed by RAM
still consumes memory. Dense restore reads the block table in place and
accumulates page totals per line. Both paths retain per-line and per-plane
metadata in RAM.
No user data is moved out of the RAMBlock migration path.

A failed temporary write, short transfer, invalid section or incompatible
queue layout prevents installation of the FTL. A successful transfer
prepares each namespace once and retains its decoded line and plane
metadata while setting up queues and doorbells. Sparse lookup indexes and
duplicate-checking workspace are released after each section is checked.
The receiver installs the prepared states without reparsing the stream
and publishes statistics for the group before workers resume. Cancellation at pre-switchover lets the source resume on
the existing queues and retry.

## Related pages

- [Architecture](../concepts/architecture.md)
- [SR-IOV](sr-iov.md)
- [BlackBox FTL design](../design/ftl.md)

## Measuring migration

From the repository root, run
`python3 hw/femu/scripts/femu-scale-bench.py --qemu "$QEMU" --migrate-gib 1,4,8,16,32 --stage-ftl`.
Use the path of the built x86-64 system emulator for QEMU. For a default
receiver comparison omit `--stage-ftl` and limit the sweep to 1,4,8 GiB.

Each size runs once with dense maps and once with sparse maps. The
benchmark verifies all 64 written pages on the restored queue and checks
FTL accounting. It reports the process high-water RSS after migration
minus the pre-migration RSS. This includes earlier startup peaks and
excludes the kernel file cache. The elapsed time includes transfer of
guest RAM and the FEMU backing store.

For an occupancy sweep, run `femu-scale-bench.py --qemu "$QEMU"
--migrate-gib 1 --stream-v3 --migration-extents 128` and vary the number
of 32 KiB extents. Each 4 KiB page carries its own LBA tag. The driver
checks every page and the final mapping counts. Use `--raw-gib` to vary
physical geometry independently of the exported size. A large raw capacity
can require several GiB of memory on each endpoint even for a small
exported device.

The JSON fields `fill_s` and `verify_s` measure source writes and receiver
readback separately from `elapsed_s`, which measures migration. Both I/O
phases include QTest transport and Python processing. Transfers of at
least 4 KiB use QTest base64 commands. Short queue entries use hexadecimal.

On Linux, add `--stage-stats` to a migration run with `--stage-ftl`
or `--stream-v3`. The receiver records these values under `stage` in
each JSON result.

| Field | Measurement |
| --- | --- |
| `allocated_bytes` | Blocks allocated to the completed temporary file, from `fstat` in units of 512 bytes. |
| `cached_received_bytes` | Bytes resident in the page cache when the completed file is mapped, before restore. |
| `cached_restored_bytes` | Bytes resident in the page cache after successful restore, before unmapping. |
| `host_page_bytes` | Host page size used to count both cache snapshots. |

The cache counts use `mincore` and include the final partial page.
They can overlap process RSS. Do not add them to RSS. These snapshots
can miss changes during restore. The filesystem may allocate extra space
or compress the file. Compare against `ftl_bytes` for the logical length.
The optional measurements take time inside the migration interval.
The driver reports an error if a requested measurement is unavailable.

To exercise writes and trims during active pre-copy, run

```sh
python3 hw/femu/scripts/femu-scale-bench.py --qemu "$QEMU" \
    --migrate-gib 1 --stream-v3 --migration-extents 31744 --live-updates 513
```

This fills 992 MiB of a 1 GiB namespace. The source temporarily limits
migration bandwidth based on fill time and requests 1 ms downtime. Once
QEMU reports at least 496 MiB of normal RAM transfers (including guest
RAM), the driver overwrites 257 extents and trims 256 on the same queue.
It fails the trial if pre-copy ends during those operations. It restores
the migration parameters and checks all populated extents, including
zeroes for trimmed data, and the surviving mapping count on the receiver.
Use this mode for correctness checks only, since throttling affects timing.

Live updates require at least 1024 populated extents and an update count
from two through the number of extents. The recovery suite runs a smaller
sparse v3 case with 65 updates.
