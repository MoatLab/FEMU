# OCSSD: the Open-Channel extension

This chapter describes how FEMU emulates an Open-Channel SSD (`femu_mode=0`).
It covers the internals: the two protocol versions, their address formats,
the per-chunk state that 2.0 keeps, and how each command is timed. To run the
mode, see the [OCSSD guide](../modes/ocssd.md).

## Purpose

An Open-Channel SSD has no device FTL. The host sees the NAND geometry and
addresses physical sectors directly. Mapping, garbage collection, wear
levelling and bad-block handling all run in the host: LightNVM and pblk in
Linux before 5.15, or SPDK in user space. FEMU's job in this mode is to
check the addresses the host sends, store the data, and charge NAND time per
chip and per channel.

FEMU implements two versions, selected by
[`lver`](../reference/properties.md#ocssd-open-channel):

| | Open-Channel 1.2 (`lver=1`) | Open-Channel 2.0 (`lver=2`, the default) |
| --- | --- | --- |
| Address | physical page address (PPA): channel, LUN, block, page, plane, sector | logical block address: group, parallel unit, chunk, sector |
| Unit of erase | a block on one plane, named by a PPA | a chunk: one block on every plane of a parallel unit |
| Write rule | optional write-once per sector | sequential within a chunk, at the chunk's write pointer |
| Per-unit state | sector state and out-of-band bytes | chunk descriptor: state, type, wear index, write pointer |
| Plain NVMe Read and Write | refused | accepted (SPDK uses them) |
| Channel transfer time | optional (`oc12_channel_timing`) | optional (`oc20_channel_timing`) |
| Page-type timing | yes (lower, center, upper page) | no (every access is charged as a lower page) |
| Log page | none | chunk information, CAh |
| Model string | `FEMU OpenChannel-SSD Controller (v1.2)` | `FEMU OpenChannel-SSD Controller (v2.0)` |

**Guest requirement.** Linux removed LightNVM in 5.15, so a guest that uses
the kernel's Open-Channel stack must run an older kernel.
[Requirements: kernel per mode](../getting-started/requirements.md#kernel-per-mode)
gives the range for each version. On a newer kernel the controller still
appears, and SPDK can drive it from user space.

## Place in the hierarchy

```text
  guest: pblk / LightNVM (Linux < 5.15)  or  SPDK
                         |
                 NVMe submission queue
                         |
          +--------------v---------------+
          | poller thread                |   nvme_process_sq_io()
          |   nvme_io_cmd()              |   io-commands.c
          |     default: ns io_cmd hook  |
          +--------------+---------------+
                         |
            +------------+-------------+
            |                          |
   +--------v--------+        +--------v--------+
   | oc12_io_cmd()   |        | oc20_io_cmd()   |
   | ocssd/oc12.c    |        | ocssd/oc20.c    |
   |  check PPAs     |        |  check chunks   |
   |  OOB metadata   |        |  write pointer  |
   +--------+--------+        +--------+--------+
            |  data                    |  data
            v                          v
   +---------------------------------------------+
   | memory backend: backend_rw_vector()         |
   +---------------------------------------------+
            |  timing                  |  timing
            v                          v
   +---------------------------------------------+
   | per-LUN and per-channel busy-until times    |
   | nand/nand-media.c (shared media layer)      |
   +---------------------------------------------+
                         |
                expire_time on the request
                         |
          poller priority queue -> completion
```

There is no FTL thread in this mode. The whole command, data copy and timing
included, runs on the poller thread inside `nvme_io_cmd()`. The request then
goes to the poller's own priority queue and is completed when the host clock
passes its `expire_time`. The
[architecture page](../concepts/architecture.md#completion) describes that
completion step.

Registration happens in `nvme_register_extensions()` in `hw/femu/femu.c`: with
`femu_mode=0`, `lver=1` copies `femu_ocssd12_ext_ops` and `lver=2` copies
`femu_ocssd20_ext_ops` into the controller. Each table has `init`, `exit`,
`io_cmd` and `admin_cmd`, plus `get_log` for 2.0. For 2.0 the controller copy
also gets its chunk state from `oc20_ctrl_state_new()`.

## Open-Channel 1.2

### Address format

A 1.2 address is a 64-bit PPA. Each field gets just enough bits for its
count, rounded up to a power of two, packed from the sector upward
(`oc12_init_id_ctrl()`):

```text
 63                                                              0
 +--------+--------+----------+---------+---------+-------------+
 | unused | channel|   LUN    |  block  |  page   | plane | sec |
 +--------+--------+----------+---------+---------+-------------+
            ch_len   lun_len    blk_len   pg_len   pln_len sect_len

 field width = ceil(log2(count)); for example lsecs_per_pg=4 -> 2 bits
```

`oc12_ppa_in_geometry()` checks every field against the real count. Because
the fields are rounded up to powers of two, a value can fit in its field and
still name a unit the device does not have; such an address is refused.

### Data structures

`Oc12Ctrl` (`hw/femu/ocssd/oc12.h`) holds the controller state:

- `id_ctrl`: the 1.2 identity structure the host reads with admin command
  0xE2. One configuration group: channel, LUN, plane, block, page and sector
  counts, sector size (`lsec_size`), out-of-band size (`lmetasize`), the
  multi-plane mask (`mpos`) for 1, 2 or 4 planes, fixed timing hints, and
  capability bit 0 (bad block table management).
- `params`: the geometry from the properties plus derived strides
  (`sec_per_pl`, `sec_per_blk`, `pl_units`, `pg_units`, ...).
- `ppaf`: the masks and offsets for each address field.
- `meta_buf`: one entry per sector, `4 + lmetasize` bytes. The first 4 bytes
  are a sector state (`OC12_SEC_WRITTEN`, `OC12_SEC_ERASED`); the rest are
  the out-of-band bytes the host passes through the command's metadata
  pointer. `ppa2secidx()` flattens a PPA to the entry index.

Per namespace (`NvmeNamespace`):

- `bbtbl`: one bad block table per LUN, `blocks * planes` bytes, one byte
  per plane in the order block 0 plane 0, block 0 plane 1, and so on. The
  host reads it with admin command 0xF2 and marks blocks with 0xF1, which
  sets the entry for the block and plane in each address and keeps the
  header counts (factory bad, grown bad, device reserved, host reserved) in
  step.
- `tbl`: a table the host can read with admin command 0xEA (Get L2P Table).
  FEMU fills it with "unmapped" at start-up and never updates it.

### Commands

| Opcode | Kind | Handler | What it does |
| --- | --- | --- | --- |
| 0x92 | I/O | `oc12_rw()` | vector read of up to `lmax_sec_per_rq` sectors |
| 0x91 | I/O | `oc12_rw()` | vector write; at least `lsecs_per_pg * lnum_pln` sectors |
| 0x90 | I/O | `oc12_erase_async()` | vector erase of the listed blocks |
| 0x01, 0x02 | I/O | | plain Write and Read are refused with Invalid Opcode |
| 0xE2 | admin | `oc12_identity()` | identity structure |
| 0xEA | admin | `oc12_get_l2p_tbl()` | the `tbl` described above |
| 0xF2 | admin | `oc12_bbt_get()` | bad block table of one LUN |
| 0xF1 | admin | `oc12_bbt_set()` | mark one or more blocks |

The Commands Supported and Effects log (05h) lists these commands, the
timing command 0xEE, and for 2.0 its own vector commands and admin 0xC1;
for 1.2 it leaves plain Read and Write out.

A vector command carries either one PPA in the command or a list of PPAs in
host memory. Read and write accept only PRP data pointers, check the list
against the geometry and MDTS and keep the original PPAs for timing.
Each read checks the requested sectors individually, including the last
entry of an unordered vector. Writes fetch optional out-of-band data once
and update the sector metadata after a successful data transfer.
Each PPA must pair with one sector of the data transfer. FEMU returns
Invalid Field if the data pointer cannot be split into exactly one
segment per address.

The backend stores 1.2 data at the PPA value itself, used as a sector
number: `backend_offset + (ppa << lbads)`. Because the PPA fields are padded to
powers of two, this address space can be larger than the device. An address
that lands past the end of the memory backend fails with LBA Out of Range.

Other refusals: a PPA value at or above the namespace size fails with LBA Out of
Range before the backend is reached; an LBA format with metadata (`meta`)
makes read and write fail with Invalid Field; and an address outside the
geometry on erase or on a bad block command fails with Invalid Field.

### Bad blocks

Write and erase check every address against `bbtbl`. An entry with bit 0
(factory bad), bit 1 (grown bad) or bit 2 (device reserved) set makes the
block unusable. Bit 3 (host reserved) and bit 4 (media manager reserved)
record the host's own allocation, so the device does not refuse them. A
single-plane access (control bits 1:0 zero) checks the plane in the
address; a dual- or quad-plane access checks the block on every plane.

A command that names an unusable block fails as a whole with Write Fault
(status type 2h, code 80h, the 1.2 error code for data that cannot be
committed) and Do Not Retry. Nothing in it is written or erased, so every
bit of the per-address status in completion dwords 0 and 1 is set. Reads
are not checked. Clearing an entry with 0xF1 makes the block usable again.
The table starts empty; `nand_bad_blocks` does not seed it.

In both versions, Flush is handled by `nvme_io_cmd()` before the
Open-Channel handler. The optional NVM commands (Dataset Management, Compare,
Write Zeroes, Copy, Verify, Write Uncorrectable) fail with Invalid Opcode, and
ONCS and the command effects log leave them out, whatever `oncs` sets. Their
common handlers address the backing store with a flat LBA. An Open-Channel
address is sparse, so these handlers would touch the wrong media or memory
past the store.

### Open-Channel 1.2 write rules

By default a write may replace existing data. With `oc12_write_once=on`
each sector starts blank and accepts one program per erase. A previously
programmed sector or a duplicate PPA in a vector fails the whole write
with Write Fault and every address marked failed. A failed transfer
releases the reserved sectors. The controller serializes vector transfers
and erase state changes across pollers in this mode.

Single-plane erase clears sector state and out-of-band bytes for that
plane of the block. Multi-plane erase clears all planes of that block.
Neither operation fills the backing data with an erase pattern.

- Reads do not check the state, so an unwritten sector returns whatever the
  backend holds.
- Blocks marked bad in `bbtbl` can still be read; write and erase are
  refused (see [Bad blocks](#bad-blocks)).

Write the host FTL as if these rules applied, because real devices apply
them.

## Open-Channel 2.0

### Address format and geometry

A 2.0 address is a logical block address split into four fields
(`femu_oc20_init_id_ctrl()`, macros in `hw/femu/ocssd/oc20.h`):

```text
 63                                                    0
 +--------+---------+------------------+--------+-------+
 | unused |  group  | parallel unit    | chunk  |sector |
 +--------+---------+------------------+--------+-------+
            grp_len   lun_len            chk_len sec_len

 group           = channel                 (NUM_GRP = lnum_ch)
 parallel unit   = LUN                     (NUM_PU  = lnum_lun)
 chunk           = one block on every plane of the LUN
 sector          = index inside the chunk  (CLBA = lsecs_per_pg
                                            * lpgs_per_blk * lnum_pln)
 NUM_CHK = namespace blocks / (lsecs_per_pg * lpgs_per_blk
                               * lnum_ch * lnum_lun * lnum_pln)
```

`NUM_CHK` counts complete chunks per parallel unit using the 4096-byte
sectors of OC 2.0, independent of `lba_index`. Each unit receives the
same number of chunks. The unused tail stays outside the geometry.
The namespace must fit at least one chunk per unit. The default geometry
requires 256 MiB. For a 64 MiB device, `lpgs_per_blk=64` fits two chunks
per unit.

The namespace reports its size as `2^(grp_len + lun_len + chk_len +
sec_len)` sectors, the whole address space including the padding. The
sector size is always 4096 bytes. Unlike 1.2, the data path turns the
address into a dense sector index (`oc20_lba_to_sector_index()`) before it
touches the backend, so the padding costs no memory.

The geometry structure returned by admin command 0xE2 also carries fixed
values: minimum write size 4 sectors, optimal write size 8, cache minimum
write size units (`mw_cunits`) 24, no limit on open chunks, and typical and
maximum read, write and reset times. Those times are hints for the host;
the timing model below does not use them.

### Data structures

`Oc20Namespace` (`ns->state`) holds:

- `id_ctrl`: the 4096-byte geometry structure.
- `lbaf`: masks and offsets for the four address fields.
- `chunk_info`: one 32-byte descriptor (`Oc20CS`) per chunk, the same layout
  the chunk information log page returns:

```text
  Oc20CS (32 bytes)
  +-------+------+------------+---------+---------+---------+---------+
  | state | type | wear_index | rsvd[5] |  slba   |  cnlb   |   wp    |
  |  u8   |  u8  |     u8     |         |  u64    |  u64    |  u64    |
  +-------+------+------------+---------+---------+---------+---------+
   state: FREE 0x1, CLOSED 0x2, OPEN 0x4, OFFLINE 0x8
   type : SEQ 0x1 (all chunks at start-up), RAN 0x2
```

`Oc20Ctrl` (`n->ext_ops.state`) holds a header with the sector size (4096)
and metadata size (16) the namespace reports.

### Chunk state machine

```text
                  write at wp
        +------+  (first)      +------+   write that reaches cnlb   +--------+
        | FREE |-------------->| OPEN |--------------------------->| CLOSED |
        +------+               +------+                            +--------+
          ^  ^                    | ^ |                                 |
          |  |  reset (only with  | | | write at wp                     |
          |  |  learly_reset)     | | +--- (wp advances)                |
          |  +--------------------+ |                                  |
          |                                       reset                |
          +------------------------------------------------------------+

   reset of a FREE chunk  : refused (multiple resets are not offered)
   write to an OFFLINE one: Write Fault
   reset of an OFFLINE one: Offline Chunk (0x2C0)
   read of an OFFLINE one : succeeds and returns zeros
   OFFLINE is only set through Set Log Page
   each reset             : wear_index + 1, wp = 0
```

The rules, from `oc20_prepare_write()` and `oc20_chunk_set_free()`:

- A write is split into runs of consecutive sectors within each chunk.
  For a sequential chunk the first sector must match the write pointer.
  If a vector returns to that chunk, its next run must start where the
  previous run ended. A mismatch fails the entire command with Out of
  Order Write (0x2F2) before any data or pointer changes.
- A write to a closed or offline chunk, or one that would pass the chunk's
  capacity, fails with Write Fault.
- After the data is stored, `oc20_commit_write()` advances each sequential
  chunk's pointer once by the total length of its runs. A free chunk
  becomes open and a chunk whose write pointer reaches `cnlb` closes.
- Vector erase (0x90) resets each listed chunk. Resetting a closed chunk is
  always allowed. Resetting an open chunk needs
  [`learly_reset`](../reference/properties.md#ocssd-open-channel). Resetting
  a free chunk is refused, because FEMU does not advertise multiple resets.
  When the command has a metadata pointer, FEMU writes the new descriptor of
  each chunk there.
- A read of a sector that is not yet readable returns the namespace's
  deallocated-block pattern, normally zeros. FEMU fills the guest buffer
  directly in vector order and skips the backing store for that sector.
  A sequential sector is readable below the write pointer of a closed
  chunk or more than `mw_cunits` (24) sectors below the write pointer of
  an open one.
  The 24-sector window models data still held in the device's write cache.
- Random chunks (type RAN) skip the write pointer: a write run may start at
  any sector of an open random chunk, though its sectors must still be
  consecutive, and it moves neither the write pointer nor the state. Any
  sector of an open random chunk can be read. Chunks only become random
  through Set Log Page.

With multiple pollers, each namespace shares 64 locks among its chunks.
A command acquires the locks for its chunks in ascending order before
checking their state. It holds them through data transfer and write
pointer updates so a concurrent read, write or reset sees consistent
state. Chunks that share a lock also wait for each other. A single
poller needs no chunk locks. Get Log Page pauses pollers while copying
the chunk descriptors.

The minimum write size (4 sectors) is reported but not checked, so that SPDK
works.

### Commands

| Opcode | Kind | Handler | What it does |
| --- | --- | --- | --- |
| 0x92 | I/O | `oc20_rw()` | vector read, list of up to 64 addresses |
| 0x91 | I/O | `oc20_rw()` | vector write |
| 0x90 | I/O | `oc20_erase()` | vector chunk reset |
| 0x02, 0x01 | I/O | `oc20_rw()` | plain Read and Write over consecutive addresses, with the same chunk rules |
| 0xE2 | admin | `oc20_identify()` | geometry |
| 0x02 (Get Log Page), LID CAh | admin | `oc20_get_log()` | chunk descriptors |
| 0xC1 | admin | `oc20_set_log()` | write chunk descriptors (FEMU extension) |

Read and write accept only PRP data pointers. A command with more than 64
addresses fails with Invalid Field.

Set Log Page (0xC1) with LID CAh lets the host put chunks into a given state,
type, wear index and write pointer, for example to start a test from a
partly used device. FEMU checks every descriptor before it changes any:
`slba` and `cnlb` must match the controller's, the type must be SEQ or RAN,
and the write pointer must suit the state (0 for FREE, below `cnlb` for
OPEN, at most `cnlb` for CLOSED). It pauses the pollers while it copies the
descriptors in.

Plain and vector commands accept a separate metadata buffer of 16 bytes
per sector, in command order. FEMU indexes this storage by dense sector
number and charges it to media memory. A write without a metadata pointer
stores zeros. Data-only workloads leave the zero allocation untouched.
Reads return the same fill pattern for unreadable metadata as for data.
Reset clears metadata for each successfully erased chunk and retains its
descriptor output format. A failed write metadata fetch leaves data,
metadata and write pointers unchanged.

Both Open-Channel versions pass byte offsets to `backend_rw_vector()`.
The backend checks every sector against its capacity before copying any
data. A range error leaves the entire vector untouched. Each sector has
its own range lock. Writes map every source before changing the backend.
A read can deliver a prefix before a guest transfer fails.

## Host I/O accounting

Each successful vector read or write adds one host command and the data
bytes of all its sectors to the controller counters used by SMART and
query-stats. Address lists and out-of-band metadata add no data bytes.
Failed vectors, erases and resets contribute no host transfers.

## Timing

Both versions use the shared media layer (`nand_media_op()` in
`hw/femu/nand/nand-media.c`), each with its own `NandMedia` and the LUN rule.
Open-Channel 2.0 uses lower-page times by default and per-page times with
`oc20_page_types=on`. Open-Channel 1.2 always uses page-type tables.
Enable the staged bus with `oc12_channel_timing=on` or
`oc20_channel_timing=on` for the corresponding version. Vendor command
0xEE refreshes the read, program, erase and transfer times for future
operations. Each channel lock covers the transfer and chip reservation
together, so concurrent pollers book a consistent order.

- `lun_avail[ch * num_lun + lun]` holds the chip timeline for up to 128
  chips.
- `ch_avail[ch]` holds the channel timeline for up to 32 channels. With
  channel timing enabled the media layer also keeps a growable list of
  reserved read windows per channel.

An operation starts at the larger of "now" and the chip's busy-until time,
adds the operation's latency, and the end becomes the new busy-until
time. Latencies come from the built-in table for
[`flash_type`](../reference/properties.md#ocssd-open-channel) (1 SLC, 2 MLC,
3 TLC, 4 QLC) in `hw/femu/nand/nand.h`, by operation and page type. The
NAND timing properties of the black-box mode (`pg_rd_lat` and the others)
do not apply.

Version 1.2 uses `oc12_advance_status()` to charge consecutive entries
on the same NAND page as a group across planes. Each run contributes
its actual sector count when channel timing is enabled.
Version 2.0 decodes at most 64 addresses into a local list and charges each
run directly in `oc20_advance_status()`. The command waits for the last
operation to finish.

```text
  write bucket:  [ channel transfer ][ program on chip ........ ]
                 ^ the channel's first free time at or after now,
                   fitted around reserved read transfers     ^ done

  read bucket:   [ read on chip ....... ][ channel transfer ]
                 ^ now                                      ^ done
                 (the transfer is fitted into a free gap of the
                  channel's reservation list)

  command done = now + max over buckets of (done - now)
  erase       = one block erase on the chip of each listed address;
                command done = the latest of them
```

Version differences:

- **1.2.** A bucket is one page across all planes of a LUN. Its page type
  (lower, center and upper; QLC has two center types) comes from the page number, so MLC, TLC and QLC
  pages cost different times. With
  [`oc12_channel_timing`](../reference/properties.md#ocssd-open-channel)
  on, each bucket also pays channel time: `ch_xfer_lat` per page, or the
  `flash_type` table's transfer time when `ch_xfer_lat` is 0, scaled by the
  sectors it carries out of `lsecs_per_pg`.
- **2.0.** By default a run covers consecutive entries in the same chunk
  and pays one lower-page operation. With `oc20_page_types=on` or
  `oc20_channel_timing=on`, crossing
  a NAND page boundary starts another run. Each page spans
  `secs_per_pg * num_pln` sectors. Returning to a previous chunk or page
  after another run incurs a new operation. Transfer time scales by the
  sectors in the run divided by `lsecs_per_pg`, rounded up to nanoseconds.
  A full two-plane run therefore transfers two pages. Two parallel units
  in one group share a channel. Separate groups can transfer concurrently.

The time is computed on the poller when the command arrives, and stored as
the request's `expire_time`. With channel timing, the channel's spin
lock (`chnl_locks[]`) covers the bus and its LUNs; otherwise a chip's time
is updated with a compare-and-swap. So several pollers can time commands at
once.

## Parameters

All OCSSD properties are listed in the
[OCSSD section of the property reference](../reference/properties.md#ocssd-open-channel).
How they interact:

| Property | 1.2 | 2.0 | Notes |
| --- | --- | --- | --- |
| `lver` | 1 | 2 | Any other value fails realize. |
| `lnum_ch` | channels | groups | `lnum_ch * lnum_lun` at most 128, `lnum_ch` at most 32: the chip and channel arrays are that size. |
| `lnum_lun` | LUNs per channel | parallel units per group | |
| `lnum_pln` | 1, 2 or 4 | any value above 0 | 2.0 folds the planes into the chunk size. |
| `lpgs_per_blk` | at most 512 | any value above 0 | 1.2 looks up the page type in a 512-entry table. |
| `lsecs_per_pg` | sectors per page | sectors per page | |
| `lsec_size` | reported sector size | must be above 0, otherwise ignored | |
| `lmetasize` | out-of-band bytes per sector | ignored (16) | |
| `lmax_sec_per_rq` | addresses per command | ignored (64) | |
| `flash_type` | timing table | timing table | 1 to 4; others fail realize. |
| `oc12_channel_timing`, `oc20_channel_timing`, `ch_xfer_lat` | 1.2 switch | 2.0 switch | `ch_xfer_lat` must not be negative when channel timing is on. |
| `learly_reset` | ignored | early reset capability | |
| `devsz_mb` | sets blocks per LUN | sets chunks per parallel unit | 1.2 needs 1 to 65535 blocks per LUN. |

`ms_max` has no effect; a value other than the default prints a warning. An Open-Channel
controller has exactly one namespace, and `namespace_modes`, if given, must
say `ocssd`.

A minimal 2.0 device with the geometry of `run-whitebox.sh`:

<!-- femu-example: design-ocssd20 -->
```text
-device femu,devsz_mb=4096,namespaces=1,lver=2,nlbaf=5,lba_index=3,lnum_ch=2,lnum_lun=4,lnum_pln=2,lsecs_per_pg=4,lpgs_per_blk=512,femu_mode=0
```

## Counters

OCSSD has no device FTL, so the vendor log page C0h stays zero. What the
mode does report:

- The SMART log's host read and write counts. The poller counts only the
  plain NVMe Read and Write opcodes (0x02 and 0x01), so vector commands are
  not counted: on 1.2 the counts stay at zero, and on 2.0 they move only for
  plain Read and Write.
- In 2.0, the chunk information log (CAh): each chunk's state, write pointer
  and wear index. The wear index counts resets.

## Validation status

- The qtest suite in `hw/femu/tests/qtest/`, most in `femu-test-ocssd.c`,
  run in CI, has command-level cases for both versions. For 1.2: `oc12-opcodes`,
  `oc12-capabilities`, `oc12-small-sectors`, `oc12-ppa-timing`,
  `oc12-flash-type`, `oc12-page-count`, `oc12-transfer-cost` and the
  `oc12-channel-*` cases for channel time. For 2.0: `oc20-channel-timing`,
  `oc20-vector-io`,
  `oc20-set-chunks`, `oc20-log-length`, `oc20-sgl-refused` and `oc20-fuzz`,
  a fuzzer over the command fields.
- `oc12-trace-on` and `oc12-trace-off` pin the time of each 1.2 command
  exactly, with and without channel time, through the qtest-only
  `x-oc12-trace`. The workload uses TLC pages of each type, part pages, two
  planes, erases of several blocks, 40 queued reads on one channel and a
  0xEE change of the NAND times. A change to the 1.2 timing model must not
  move these times.
- The documentation check starts each OCSSD example in this guide and in
  the mode guide, and sends Identify; it does not move data in this mode.
- No guest test runs in CI: LightNVM needs a guest kernel older than 5.15,
  and the guest image FEMU builds runs Linux 6.8.

## Limits

- One namespace per controller.
- 1.2 enforces its bad block table on write and erase only.
- The vendor admin command 0xEE can change the read, program and erase
  times of the lower and upper pages and the channel time at run time, but
  not those of the centre pages of TLC and QLC
  ([0xEE](nand-timing.md#runtime-switches)).
- The Get L2P Table command of 1.2 always returns unmapped entries.
- Data lives only in host memory and is lost when QEMU exits.

Refusals at realize are listed in the
[mode guide](../modes/ocssd.md#limits-and-refusals).

## Extending the mode

- **A new cell type.** Add its latencies and page-type table in
  `hw/femu/nand/nand.h` and `hw/femu/nand/nand.c`, then widen the
  `flash_type` checks in `nvme_check_constraints()` (`hw/femu/femu.c`) and
  `oc12_init()`.
- **Another log page.** Add a case to `oc20_get_log()`; the generic Get Log
  Page handler offers unknown log IDs to the namespace's `get_log` hook.

## Source map

| File | Contents |
| --- | --- |
| [`hw/femu/ocssd/oc12.c`](../../ocssd/oc12.c), [`oc12.h`](../../ocssd/oc12.h) | 1.2 commands, PPA format, sector metadata, bad block tables, init and exit |
| [`hw/femu/ocssd/oc20.c`](../../ocssd/oc20.c), [`oc20.h`](../../ocssd/oc20.h) | 2.0 commands, chunk descriptors, write pointer rules, geometry, log page |
| [`hw/femu/ocssd/oc-timing.c`](../../ocssd/oc-timing.c), [`oc-timing.h`](../../ocssd/oc-timing.h) | `flash_type` times (`set_latency()`), geometry bound check, 0xEE |
| [`hw/femu/nand/nand-media.c`](../../nand/nand-media.c) | chip and channel busy-until times for both versions |
| [`hw/femu/nand/nand.h`](../../nand/nand.h), [`nand.c`](../../nand/nand.c) | per-cell-type latency tables and page-type tables |
| [`hw/femu/femu.c`](../../femu.c) | `nvme_register_extensions()`, realize-time checks |
| [`hw/femu/io-commands.c`](../../io-commands.c) | `nvme_io_cmd()` dispatch |
| [`hw/femu/nvme-io.c`](../../nvme-io.c) | Completion queue |

## Related pages

- [OCSSD guide](../modes/ocssd.md): launching, guest tools, troubleshooting
- [Timing model: OCSSD](../concepts/timing-model.md#ocssd)
- [Property reference: OCSSD](../reference/properties.md#ocssd-open-channel)
