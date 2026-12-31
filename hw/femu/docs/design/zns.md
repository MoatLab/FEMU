# ZNS: the zoned namespace model

This chapter describes how FEMU implements the NVMe Zoned Namespace (ZNS)
command set: the zone state machine, how zones are laid out on the emulated
NAND, where each cost is charged, and what every property changes. To run a
ZNS device and use it from a guest, read the [ZNS mode guide](../modes/zns.md)
first; this page explains what happens inside.

## Purpose

A zoned namespace splits its logical blocks into zones. The host writes each
zone sequentially at the zone's write pointer, or with Zone Append, and
resets a zone before it writes it again. The device keeps no page-level
remapping for overwrites and runs no garbage collection; reclaiming space is
the host's job. FEMU's ZNS mode gives you:

- the zone state machine of the ZNS specification, with open and active
  zone limits, Zone Append, Zone Random Write Area (ZRWA), conventional
  zones, zone descriptor extensions and the Changed Zone List log page;
- a zone-to-NAND layout that decides which channels, LUNs and planes a zone
  occupies, so zone width changes internal parallelism;
- a per-zone write cache and NAND read, program and erase timing, so a
  zoned workload sees realistic latency.

ZNS is selected with `femu_mode=3` for the whole controller, or per
namespace with `znssd` in `namespace_modes` (see
[namespaces](namespaces.md#per-namespace-modes)).

## Place in the hierarchy

```text
 guest: blkzone, nvme zns, fio --zonemode=zbd, zoned btrfs/f2fs, zonefs
   |
   | NVMe queues (Read, Write, Zone Append, Zone Mgmt Send/Receive)
   v
 poller thread  -- io-commands.c: nvme_io_cmd() --> ns->ext_ops.io_cmd = zns_io_cmd()
   |               zns.c: zone checks, write pointer, state machine,
   |                      data copy to the DRAM backend (backend_rw)
   | to_ftl ring
   v
 FTL thread     -- femu.c: femu_ftl_process_req() --> zftl.c: zns_ftl_process_req()
   |               write cache, L2P table, zone erase, NAND timing
   v
 NAND media     -- nand/: nand_media_op(), plane-guarded timelines,
                   optional channel bus and program/erase suspend
   |
   | latency added to req->expire_time; to_poller ring
   v
 poller completes the command when the clock passes expire_time
```

The data itself always lives in the controller's DRAM backend. The NAND
model holds no data: it tracks where each 4 KiB logical page would sit and
how long each operation takes. The general request path is described in
[architecture](../concepts/architecture.md#2-frontend).

## Data structures

| Structure | File | Fields that matter |
| --- | --- | --- |
| `NvmeZone` | `zns/zns.h` | `d` (the zone descriptor the host reads: type `zt`, state `zs`, attributes `za`, `zcap`, `zslba`, `wp`), `w_ptr` (the write pointer used to place writes), list `entry` |
| `NvmeNamespace` (zoned part) | `nvme.h` | `zone_array`, `num_zones`, `zone_size` and `zone_capacity` in logical blocks, `zone_size_log2`, the lists `exp_open_zones`, `imp_open_zones`, `closed_zones`, `full_zones`, the counters `nr_open_zones` and `nr_active_zones` with their limits, the ZRWA fields `zrwa_size`, `zrwafg_size`, `zrwa_num`, `zrwa_avail`, `zd_extensions`, `id_ns_zoned` |
| `struct zns_ssd` | `zns/zns.h` | NAND geometry (`num_ch`, `num_lun`, `num_plane`, `num_blk`, `num_page`), the `ch -> fc -> plane -> blk` tree with per-block `page_wp`, `maptbl` (L2P per 4 KiB page), `cache` (write caches), `program_unit`, `stripe_unit`, `chnls_per_zone`, `zone_wp_slot[]`, `zone_wp_plane[]`, `media`, `zone_lock`, the changed zone list |
| `struct zns_write_cache` | `zns/zns.h` | `sblk` (the zone it serves), `used`, `cap`, `lpns[]` |

There are two write pointers per zone. `w_ptr` moves when a write is
accepted, before its data is copied, so that two writes on different
pollers, or two appends, never get the same LBA. `d.wp` is the pointer the
host sees in a zone report; it moves when the write is finalized after the
copy. Without a ZRWA they agree once every accepted write has finished.

## Zone geometry

### Size, capacity and count

There is no zone size property. `zns_init_zone_cap()` derives it from the
namespace size and the `zns_` geometry, with a fixed 16 KiB NAND page
(`ZNS_PAGE_SIZE`):

```text
pages per block  = namespace bytes / 16 KiB / (zns_num_ch * zns_num_lun * zns_num_blk)
zone width       = zns_chnls_per_zone, or zns_num_ch when it is 0
zone LUNs        = zns_luns_per_zone, or zns_num_lun when it is 0
zone size        = zone width * zone LUNs * zns_num_plane * pages per block * 16 KiB
zone count       = namespace bytes / zone size          (rounded down)
ZSZE in blocks   = zone size / logical block size
capacity bytes   = zns_zone_cap, or the zone size when it is 0
ZCAP in blocks   = capacity bytes / logical block size (rounded down)
```

The namespace exposes `zone count * ZSZE` logical blocks (NSZE).
Bytes past the last whole zone are not exposed. SLC zones can have
a lower ZCAP while retaining the same ZSZE. A zone accepts writes
only below `ZSLBA + ZCAP` and reads below `ZSLBA + ZSZE`.
The [mode guide](../modes/zns.md#zone-size-and-zone-count) has a table of
zone sizes for common settings.

### Zone layout over NAND

Zone `i` occupies one block index in a set of channels. With full-width
zones (`zns_chnls_per_zone` unset) the zone owns block `i` on every channel,
LUN and plane:

```text
 full width: zns_num_ch=4, zns_num_lun=2, zns_num_plane=2

             ch0         ch1         ch2         ch3
          LUN0 LUN1   LUN0 LUN1   LUN0 LUN1   LUN0 LUN1
  pl0     b0   b0     b0   b0     b0   b0     b0   b0     <- zone 0 = block 0
  pl1     b0   b0     b0   b0     b0   b0     b0   b0        everywhere
  pl0     b1   b1     b1   b1     b1   b1     b1   b1     <- zone 1 = block 1
  pl1     b1   b1     b1   b1     b1   b1     b1   b1
  ...
```

A narrower zone spans `zns_chnls_per_zone` channels. The channels form
`groups = zns_num_ch / zns_chnls_per_zone` groups, and the zones that share
one block index sit in different groups:

```text
 zns_num_ch=4, zns_chnls_per_zone=2 -> 2 channel groups

             group 0 (ch0, ch1)      group 1 (ch2, ch3)
  block 0    zone 0                  zone 1
  block 1    zone 2                  zone 3
  block 2    zone 4                  zone 5

  zone i: channels (i % groups) * width .. + width - 1, block i / groups
```

So narrowing the zones doubles the zone count for each halving of the
width, and each zone has fewer channels to program in parallel.

`zns_luns_per_zone` splits the LUNs of each channel group the same way.
The groups are then pairs of a channel group and a LUN group.
`zns_zone_span()` in `zftl.c` computes them, and the write, reset and erase
paths all call it:

```text
 ch_groups = zns_num_ch / width       lun_groups = zns_num_lun / zone LUNs
 groups    = ch_groups * lun_groups
 g         = zone % groups
 channels  = (g % ch_groups) * width     .. + width - 1
 LUNs      = (g / ch_groups) * zone LUNs .. + zone LUNs - 1
 block     = zone / groups

 zns_num_ch=2, zns_num_lun=2, width 1, zone LUNs 1 -> 4 groups

          ch0      ch1
  LUN0    z0, z4   z1, z5      block 0: z0..z3
  LUN1    z2, z6   z3, z7      block 1: z4..z7
```

The geometry check refuses a configuration with more zones than
`zns_num_blk * groups`, since every zone needs its own block.

### Placement inside a zone

`get_new_page()` in `zftl.c` picks the next location from the zone's slot
counter `zone_wp_slot[zone]`, through `zns_zone_die()`. A slot is one
(channel, LUN) pair of the zone. Slots go channel first, then LUN, unless
`zns_zone_order=lun`:

```text
 order ch (default):  ch  = first channel + s % width
                      lun = first LUN + (s / width) % zone LUNs
 order lun:           lun = first LUN + s % zone LUNs
                      ch  = first channel + (s / zone LUNs) % width

 one slot programs, on each plane of that LUN, zns_flash_type pages of
 16 KiB (4 logical 4 KiB pages each):

   program unit = 16 KiB * zns_flash_type * zns_num_plane
   stripe unit  = program unit * zone width * zone LUNs
```

With `run-zns.sh` (8 channels, 4 LUNs, 2 planes, QLC) the program unit is
128 KiB and the stripe unit 4 MiB. Each block keeps its own page write
pointer `page_wp`; a zone reset sets it, the zone's slot counter and the
zone's plane cursor back to zero.

The L2P table reserves eight bytes per logical page. Each entry stores
the bitwise complement of the physical address, so an untouched page
already represents unmapped data. Physical address zero remains valid.
Linux can release entire host pages of the table during zone reset.
Entries on the edges of the zone are cleared individually to preserve
neighboring zones. `query-femu-memory` reports the reserved mapping
size, which can exceed the resident memory in use.

A flush of a full write cache uses every plane of each slot. A flush of a
partial cache (an eviction) can stop after the first planes of a slot. The
zone then keeps that position in `zone_wp_plane[zone]`, and its next flush
continues on the first free plane of the same slot. The slot counter moves
only after all planes of the slot are used:

```text
 eviction 1:  slot 0  [pl 0: data] [pl 1: free ]   zone_wp_plane = 1
 eviction 2:  slot 0  [pl 0: data] [pl 1: data ]   slot -> 1, zone_wp_plane = 0
```

Without the cursor, every flush started at plane 0, so plane 0's block ran
past its last page while the other planes stayed empty.

A partial flush still programs a whole 16 KiB page for each group of up to
4 logical pages it holds. A workload that evicts caches with fewer than 4
logical pages, or a `zns_flash_type` that does not divide the pages of a
block, can still use more pages than a block has. FEMU does not refuse or
redirect those writes.

## Zone state machine

The states and transitions below are the ones `zns.c` implements. Every
transition the host drives goes through `zns_assign_zone_state()`, which
also moves the zone between the per-state lists.

```text
     +-------+   write, append
     | Empty |----------------------------------------------------+
     +-------+                                                    |
      |  |  |      Open      +-----------------+   Open   +-------v---------+
      |  |  +--------------->| Explicitly Open |<---------| Implicitly Open |
      |  |                   +-----------------+          +-----------------+
      |  |                     |           ^                |           ^
      |  |               Close |           | Open    Close, |           | write
      |  |                     v           |     auto close v           |
      |  |  Set ZD Ext     +-----------------------------------------------+
      |  +---------------->|                    Closed                     |
      |                    +-----------------------------------------------+
      |  Finish            +-----------------------------------------------+
      +------------------->|                     Full                      |
                           +-----------------------------------------------+

  also to Full: a write that reaches ZCAP (from Empty, either Open state or
  Closed), or Finish from either Open state or Closed
  Reset: Explicitly Open, Implicitly Open, Closed, Full --> Empty
  controller: injected write fault --> Read Only --(Offline action)--> Offline
```

| From | Event | To | Code |
| --- | --- | --- | --- |
| Empty | write or Zone Append | Implicitly Open | `zns_auto_open_zone()`, `zns_advance_zone_wp()` |
| Empty, Implicitly Open, Closed | Open Zone | Explicitly Open | `zns_open_zone()` |
| Empty | Set Zone Descriptor Extension | Closed (extension valid) | `zns_set_zd_ext()` |
| Implicitly or Explicitly Open | Close Zone | Closed | `zns_close_zone()` |
| Implicitly Open | another zone needs an open resource at the open limit | Closed | `zns_auto_transition_zone()` |
| Closed | write | Implicitly Open | `zns_advance_zone_wp()` |
| Empty, Open, Closed | Finish Zone | Full | `zns_finish_zone()` |
| Empty, Open, Closed | write reaches the zone capacity | Full | `zns_finalize_zoned_write()` |
| Open, Closed, Full | Reset Zone | Empty | `zns_reset_zone()` |
| any but Read Only | injected write fault on the zone | Read Only | `zns_nvme_rw()` |
| Read Only | Offline Zone | Offline | `zns_offline_zone()` |

Offline is final, and Read Only leaves only through Offline. Open, Close,
Finish and Reset refuse both with Invalid Zone State Transition. Reads work in every state except Offline. Writes are
refused in Full (Zone Is Full), Read Only (Zone Is Read Only) and Offline
(Zone Is Offline).

Reset and Offline also deallocate the zone's slice of the DRAM backend
(`zns_deallocate_zone()`), so a read of a reset zone returns zeros, as the
specification requires for Empty and Offline zones.

For a Reset or Finish the poller records each affected zone together with
its generation. The first record fits in the request. A second zone moves
both records into an array that doubles as needed. The FTL processes the
records in order, and completion releases the array.

Zone state lives only in QEMU memory. It survives a controller reset and a
guest reboot, and is lost when QEMU exits. `zns_ns_shutdown()`, which moves
open and closed zones to Closed, or to Empty when they hold no data and no
descriptor extension, runs only when the device is removed.

### Open and active resources

`zns_max_open` and `zns_max_active` set the limits; 0 means no limit, and
then FEMU does not count. An active zone is one that is open or closed;
an open zone is implicitly or explicitly open.

```text
 write to an Empty zone, or Open of an Empty zone:
   1. need an active resource      -> else Too Many Active Zones, nothing changes
   2. at the open limit? close the head of the Implicitly Open list
   3. need an open resource        -> else Too Many Open Zones
 write to a Closed zone: steps 2 and 3 only
```

Only implicitly open zones are closed to make room, oldest first by default.
With `zns_open_lru=on` and a finite `zns_max_open`, an admitted write,
append or explicit ZRWA flush moves its implicitly open zone to the back
of the list. This keeps recently written streams open when new ones arrive.
Ordering follows admission under the namespace lock. Reads and rejected
commands leave the order unchanged. Updates and victim selection take
constant time and use the existing list.

If every
open zone is explicitly open, the command fails with Too Many Open Zones.
Open with Select All opens every closed zone or none: it fails up front if
the closed zones would not fit under the open limit.

The `zone-contend-open` and `zone-contend-active` tests submit two Opens
through separate pollers with one resource left. Either command may win.
The tests match each completion to its submission queue and command ID,
check both zone descriptors, reset the winning zone and retry the refused
Open on its original queue. The active-limit case keeps a written zone
closed throughout and checks its data at the end.

## Commands

`zns_io_cmd()` handles Read, Write, Zone Append, Zone Management Send and
Zone Management Receive. Other I/O opcodes go through the common path in
`io-commands.c`, with these zoned rules:

- Compare is checked like a Read (`zns_check_compare()`). Compare and
  Verify take the NAND read time of a Read, also after a miscompare.
- Dataset Management, Write Zeroes, Copy and Write Uncorrectable fail with
  Invalid Opcode on a zoned namespace: they would change blocks without
  going through the state machine. The command effects log for CSI 2 leaves
  them out, and Identify Namespace reports no Copy limits (MSSRL, MCL and
  MSRC are zero) even when `oncs` turns Copy on.
- Verify runs the common path without zone state or boundary checks.
- Flush behaves as on any namespace. I/O Management Send and Receive fail
  with Invalid Command Opcode, since log 05h lists them for NVM only.

### Read and Write

A Write must start exactly at `w_ptr` and end at or below the zone
capacity, or it fails with Zone Invalid Write or Zone Boundary Error. A Read
must stay inside its zone unless cross-zone reads are on; see
[below](#reads-across-zone-boundaries).

### Zone Append

Zone Append names the zone by its ZSLBA. Under `zone_lock` the poller takes
`w_ptr` as the append's LBA and advances the pointer in one step, so appends
on different queues never overlap; the data is copied afterwards, outside
the lock. The completion carries the LBA
where the data landed. An append fails with Invalid Field when it does not
name a zone start or exceeds the Zone Append Size Limit, and with Zone
Boundary Error when it would cross the zone capacity.

The limit comes from `zns_zasl_bs` in bytes. At controller enable,
`zns_start_ctrl()` converts it to ZASL, a power of two in units of the
4 KiB minimum memory page. A nonzero MDTS bounds that exponent.
Identify Controller for CSI 2 reports the result. Both 0 and 4096
encode as ZASL zero. In that case the common MDTS check handles the
transfer size, including exponents too large for a 32-bit byte count.
Realize refuses a nonzero value unless it is a power-of-two multiple
of 4 KiB.

### Zone Management Send

| Action | Select All acts on | Notes |
| --- | --- | --- |
| Close (01h) | open zones | |
| Finish (02h) | open and closed zones | moves `w_ptr` and `wp` to the capacity; the FTL thread programs what the zone's write cache holds, and the command completes when those programs end |
| Open (03h) | closed zones, all or none | bit 9 of CDW13 also allocates a ZRWA (single zone only) |
| Reset (04h) | open, closed and full zones | descriptor changes on the poller; the erase runs on the FTL thread |
| Offline (05h) | read-only zones | |
| Set Zone Descriptor Extension (10h) | not allowed | data is staged first and copied only if the zone is Empty |
| ZRWA Flush (11h) | not allowed | see [ZRWA](#zone-random-write-area-zrwa) |

A single-zone action must name the zone's start LBA, except ZRWA Flush,
which names a boundary inside the zone. Every action runs under the
namespace's `zone_lock`.

### Zone Management Receive

Report Zones (00h) and Extended Report Zones (01h, only with
`zns_zd_ext_size` set) return a 64-byte header with the matching zone count,
then one 64-byte descriptor per zone, followed in the extended report by
that zone's extension. The filter field takes the states 0 to 7, plus 9 for
zones with the Finished by Controller, Finish Recommended or Reset
Recommended attribute. The Partial Report bit limits the count to the descriptors
that fit. The write pointer field is all ones for Full, Read Only and
Offline zones and for conventional zones. The report is built under
`zone_lock`, so it is a consistent snapshot.

## Optional zone features

### Zone Random Write Area (ZRWA)

A ZRWA lets the host write anywhere in a window above the write pointer and
commit the window later. `zns_zrwa_size` (ZRWAS) and `zns_zrwafg_size`
(ZRWAFG, the flush granularity) are in logical blocks; `zns_zrwa_num` is
how many zones may hold a ZRWA at once (NUMZRWA).

```text
        w_ptr                      w_ptr + ZRWAS              w_ptr + 2*ZRWAS
          |<------- ZRWA window ------->|<-- implicit flush area -->|
  zone: [..committed..|.................|...........................|....]
                      ^ a write may start anywhere in here ---------^
  a write that ends past the window moves w_ptr up by whole ZRWAFG units
  ZRWA Flush to LBA x (inside the window, x - w_ptr + 1 a multiple of
  ZRWAFG) sets w_ptr = x + 1
```

- A ZRWA is allocated by Open Zone, or by Set Zone Descriptor Extension,
  with CDW13 bit 9, on an Empty zone while `zrwa_avail` is non-zero;
  otherwise the command fails with Invalid Zone Operation or No ZRWA
  Resources.
- Writes must start in `[w_ptr, w_ptr + 2 * ZRWAS)` and stay below the
  zone capacity. Zone Append to a ZRWA zone fails with Invalid Zone
  Operation.
- When `w_ptr` reaches the capacity the zone becomes Full and the resource
  goes back. Finish, Reset and Offline also return it.
- Identify Namespace for CSI 2 sets OZCS bit 1 (ZRWASUP), NUMZRWA
  (zero-based), ZRWAS, ZRWAFG and ZRWACAP bit 0 (explicit flush).

Realize refuses a ZRWA configuration where ZRWAS or ZRWAFG exceed 65535,
ZRWAS is not a multiple of ZRWAFG, the zone capacity is not a multiple of
ZRWAFG, `zns_zrwa_num` is 0, or the granularity or count is set without a
window.

### Conventional zones

`zns_num_conv_zones=N` makes the first N zones conventional (zone type 1).
A conventional zone accepts writes anywhere below ZSLBA + ZCAP and keeps no
write pointer. Its state changes only through an injected write fault, which
can take it to Read Only like any zone. It rejects Zone Append (Invalid
Field), single-zone Open, Close, Finish, Reset, Offline and Set Zone
Descriptor Extension (Invalid Zone State Transition), and ZRWA Flush
(Invalid Zone Operation). Zone reports describe it as usual. N above the
zone count is lowered to the zone count. The ZNS specification defines only
sequential-write-required zones, so Linux refuses a namespace that reports
a conventional zone; the [mode guide](../modes/zns.md#optional-zone-features)
explains the consequence.

### Reads across zone boundaries

`zns_cross_zone_read=on` sets OZCS bit 0 (Read Across Zone Boundaries). A
read that runs past its zone is then accepted if every zone it touches is
readable (not Offline). Without it, such a read fails with Zone Boundary
Error.

### Zone descriptor extensions

`zns_zd_ext_size` sets a per-zone extension in bytes, a multiple of 64 and
at most 255 units of 64. Identify reports it in LBAFE.ZDES. Setting an
extension takes an Empty zone to Closed with the Zone Descriptor Extension
Valid attribute, and needs an active resource.

### Changed Zone List and Zone Descriptor Changed notices

The Changed Zone List log page (BFh) lists zones whose descriptor changed
for a reason the host did not cause. The ZNS specification excludes every
change that follows a Zone Management Send, a write that opens or fills a
zone, and the controller closing a zone to free a resource. FEMU records the following changes through
`zns_record_changed_zone()`.

- With `err_write_fail_ppm` set, one write in
  `1000000 / err_write_fail_ppm` fails and its zone becomes Read Only.
- `zns_fzr_sec` sets Finish Recommended after the first write ages past
  the threshold. With `zns_frl_sec` set, the controller can finish the
  zone once the limit expires and outstanding writes have completed.
- `zns_rzr_sec` sets Reset Recommended on a Full zone. With `zns_rrl_sec`
  set, the controller clears the recommendation on expiry and restarts
  the age counter. The zone stays Full.

The timers use guest time. See the [ZNS guide](../modes/zns.md) for
examples. An injected write fault follows this notification path.

```text
 failed write --> zone Read Only --> changed_zones[] (dedup, up to 511)
                                       |
                    AEC bit 27 set? ---+--> Asynchronous Event Notice,
                    (Set Features 0Bh)      Zone Descriptor Changed,
                                            log page BFh, this NSID
 Get Log Page BFh, NSID = the zoned namespace:
   8-byte count, then 8-byte ZSLBAs (count FFFFh and no entries on overflow)
   read without RAE: list and pending event cleared
```

- The list is per namespace. The command must name the zoned namespace's
  NSID: 0, FFFFFFFFh or a non-zoned namespace fail. The offset must be a
  multiple of 8.
- Identify Controller advertises OAES bit 27 (ZDCN) whenever a zoned
  namespace exists. The notice itself is sent only when the host has set
  bit 27 of Asynchronous Event Configuration; the list is kept either way.
  The [mode guide](../modes/zns.md#changed-zone-list) notes that Linux
  leaves the bit clear, which is why `scripts/zone-aen-probe.c` sets it
  itself.
- The supported log pages list (log 00h) shows BFh for CSI 2 only.

### Rotating plane allocation

`zns_rotate_planes=on` requires at least two planes. A reset advances the
zone's starting plane by one, distributing the first partial stripe across
successive fills. With `zns_refresh_media=on`, a refresh stages occupied blocks
per die, waits for their erases, and restores their pages one plane over
within the same zone. The model accounts for media traffic and assumes
sufficient staging space. Each mapping stores a plane relative to the
zone's starting plane. Refresh advances the base once, avoiding a walk of
the mapping table. Reads resolve the current physical plane. Physical wear
stays with each block. Logical write pointers, zone ownership and user
data stay unchanged.

## Threads, locks and where latency is charged

| Work | Thread | Lock |
| --- | --- | --- |
| Zone checks, auto open, `w_ptr` advance, append placement | poller of the submission queue | `zns->zone_lock` |
| Data copy between guest memory and the DRAM backend | poller | none (the LBA range was reserved under the lock) |
| `d.wp` update, Full transition, injected fault | poller | `zone_lock` |
| Zone Management Send and Receive, reset state change | poller | `zone_lock` |
| Changed Zone List read | admin path | `zone_lock` |
| Write cache, L2P table, block page pointers, erase, NAND timing | the controller's FTL thread | single owner, no lock |

One FTL thread serves every ZNS, bbssd and CSD namespace of a controller
(`femu_ftl_thread()` in `femu.c`). It returns a latency for each request,
which is added to `expire_time`; the poller posts the completion once the
clock passes it. See [timing model](../concepts/timing-model.md#compute-then-hold).

What each command is charged, in `zftl.c`:

| Command | Cost |
| --- | --- |
| Write, Zone Append | the larger of two figures: 1 us for each 4 KiB logical page put into the zone's write cache, summed over the pages added since the request's last cache flush, and the program time of any cache this write caused to be programmed: an evicted cache, or this zone's own cache when a page of this write found it full. The write that fills a cache is not charged for programming it; the next write to the zone is. The write that brings the last LBA of a sequential zone to the FTL thread programs the cache at once and pays for it, since no later write joins the stripe; a Finish of the zone waits for that program |
| Read | the largest NAND read time over the 4 KiB pages it touches that have been programmed; pages still in a write cache, or never written, cost nothing |
| Zone Reset | the largest erase time over the blocks of each reset zone; zones reset by one command share planes, so the command ends with its last erase. An Empty zone has no erase. With `zns_reset_by_fill`, only blocks that hold a programmed page are erased, so a zone whose data is all still in its write cache costs nothing |
| Finish | the program time of what the finished zones' write caches held, from the request's start; nothing when the caches were empty or the zone was already Full with its programs done |
| Open, Close, Report, Offline | nothing |

### Write cache

A write cache holds the logical page numbers of one zone's partial stripe;
its capacity is one stripe unit (`stripe unit / 4 KiB` pages). There are
`zns_num_wc` caches, or `zns_max_open` when that is 0, or 3 when both are 0.

```text
 write to zone z
   cache bound to z?  yes -> append LPNs
                      no  -> take an empty cache, else evict the fullest
                             cache (program it now, cost charged to this
                             write), bind it to z
   for each page:     cache already full? program it first: one program
                      unit per slot, each plane of the slot's LUN one NAND
                      program op, L2P updated; then add the page
 Zone Reset of z: drop z's cache without programming it
```

Fewer caches than zones written at once makes writes evict each other's
caches and pay a program each time. That is why the default follows
`zns_max_open`. The [timing model](../concepts/timing-model.md#zns-write-cache)
puts this in context with the other modes.

### NAND timing

`zns_nand_media_init()` hands the timing to the shared NAND media layer
(see [NAND timing](nand-timing.md)) with:

- base read, program and erase times for each cell type from the
  `zns_flash_type` row of the built-in table in `zns/zns.h` and
  `nand/nand.h`, replaced by `zns_pg_rd_lat`, `zns_pg_wr_lat` and
  `zns_blk_er_lat` when set; MLC and PLC have no built-in row and need all
  three;
- optional page-type read latencies with `zns_page_types=1` and extra
  ECC read time with `zns_ecc_step_ns` for each 750 block erases, up to
  four steps total. With ECC enabled, each `zns_ecc_retention_sec`
  virtual seconds since the block's first program and each
  `zns_ecc_disturb_reads` prior NAND reads of that block add one step
  under the same cap. Both default to zero (disabled). The read counter
  saturates at UINT32_MAX. Reset clears both histories and retains wear.
- the array held per plane only (`NAND_CONTEND_PLANE_ONLY`) by default:
  operations on different planes of one LUN overlap, operations on one plane
  queue;
- with `zns_lun_contention` non-zero, the LUN and the plane both
  (`NAND_CONTEND_LUN_AND_PLANE`): the planes of one LUN take turns, as on one
  die, and `zns_zone_reset()` erases each LUN's planes with one
  `nand_media_multiplane()` call instead of one erase per plane;
- with `zns_reset_by_fill` non-zero, `zns_zone_reset()` skips each block
  whose `page_wp` is 0, before it clears the block state; the erase time,
  the block's `erase_cnt` and the device's `total_erases` (SMART Percentage
  Used) then follow the zone's fill;
- a shared channel bus only if `zns_cmd_addr_lat`, `zns_pg_xfer_lat` or
  `zns_status_lat` is non-zero;
- program and erase suspend for reads if `zns_pe_suspend` is non-zero, with
  `zns_tsusp_ns` charged per preempting read.

## Parameters

All ZNS properties are on the `femu` device and are listed with types and
defaults in the [ZNS section of the property reference](../reference/properties.md#zns).
The geometry and limits are controller-wide: every zoned namespace of a
controller uses the same `zns_` values with its own size.

| Group | Properties | Interactions |
| --- | --- | --- |
| Geometry | `zns_num_ch`, `zns_num_lun`, `zns_num_plane`, `zns_num_blk`, `zns_chnls_per_zone` | Set zone size and count with the namespace size. `zns_num_ch` 1 to 128 and `zns_num_plane` 1 to 8 (PPA field widths). Pages per block must come out in 1 to 65536. `zns_chnls_per_zone` must divide `zns_num_ch`. |
| Zone shape | `zns_zone_cap`, `zns_num_conv_zones`, `zns_zd_ext_size` | `zns_zone_cap` between one logical block and the zone size. |
| Limits | `zns_max_open`, `zns_max_active` | Each at most the zone count; open at most active when both are set. `zns_max_open` also sets the default cache count. |
| Write cache | `zns_num_wc` | At most the zone count. |
| ZRWA | `zns_zrwa_size`, `zns_zrwafg_size`, `zns_zrwa_num` | All three together, or none. |
| Reads, appends | `zns_cross_zone_read`, `zns_zasl_bs` | `zns_zasl_bs` 0 follows `mdts`. |
| Timing | `zns_flash_type`, `zns_pg_rd_lat`, `zns_pg_wr_lat`, `zns_blk_er_lat`, `zns_cmd_addr_lat`, `zns_pg_xfer_lat`, `zns_status_lat`, `zns_pe_suspend`, `zns_tsusp_ns`, `zns_lun_contention`, `zns_reset_by_fill` | Cell type also multiplies the program unit. All latencies are in ns and must not be negative. |
| Shared with other modes | `devsz_mb`, `namespaces`, `namespace_sizes`, `namespace_modes`, `lba_index`, `nlbaf`, `mdts`, `err_write_fail_ppm` | `lba_index` must select a block of 4 KiB or less. |

The BlackBox geometry and timing properties (`nchs`, `pg_rd_lat` and so on)
do not apply to a zoned namespace. The controller also refuses to become
ready unless the host selects a 4 KiB memory page (CC.MPS).

A device with 64 MiB zones of half width on an 8-channel geometry:

<!-- femu-example: design-zns-narrow -->
```text
-device femu,devsz_mb=2048,femu_mode=3,zns_num_ch=8,zns_num_lun=4,zns_num_plane=2,zns_num_blk=32,zns_chnls_per_zone=4,zns_max_open=8,zns_max_active=16
```

## Statistics and outputs

| Output | What it shows | Source |
| --- | --- | --- |
| Zone report (Zone Management Receive) | state, write pointer, capacity and attributes of each zone | `zns_zone_mgmt_recv()` |
| Changed Zone List (BFh) | injected write faults, recommendations, controller finishes and refreshes | `zns_changed_zone_list()` |
| SMART / Health (02h) | host data units and commands read and written, counted on the poller for every mode; Media Errors includes the injected ZNS write faults; Percentage Used counts the block erases of Zone Reset against `pe_cycles_rated`, or the rating of `zns_flash_type` | `nvme-io.c`, `zns_media_errors()`, `zns_percentage_used()` |
| Vendor log C0h | not filled for zoned namespaces: ZNS runs no garbage collection, so there is no write amplification to report | [log pages and counters](../reference/log-pages-and-counters.md#vendor-log-page-c0h) |
| QEMU log | the ZNS geometry, program unit, stripe unit and cache count at realize (`[FEMU] Log:` lines) | `zns_init_params()` |

## Validation

| Check | What it covers |
| --- | --- |
| qtest cases in `hw/femu/tests/qtest/`, most in `femu-test-zns.c` | `zone-reset`, `zns-reset-fill-off`, `zns-reset-fill-on`, `zns-reset-fill-lun`, `zone-open-limits`, `zone-active-limit`, `zone-append-parallel`, `zoned-append-limit`, `zoned-append-mdts0`, `zone-bad-dptr`, `zone-report-length`, `mdts0-zone-report`, `zoned-format-index`, `zoned-compare`, `compare-verify-media-zns`, `zone-change-notice`, `log-contents-zoned`, `sgl-zoned`, `dma-error-zoned`, `ns-mgmt-unavailable-zoned`, `zrwa-reopen`, `zrwa-write-bounds`, `zrwa-odd-granule`, `zrwa-zd-ext`, `io-fuzz-zoned` |
| Documentation examples | each tagged ZNS example starts under qtest, identifies the controller and writes and reads one block |
| `hw/femu/scripts/zone-aen-probe.c` | in-guest, manual: Zone Descriptor Changed notice end to end with `err_write_fail_ppm` |
| Guest tools | `blkzone`, `nvme zns`, fio `--zonemode=zbd` on a Linux guest, as in the [mode guide](../modes/zns.md#verify) |

The NAND timing goes through the same media layer as bbssd, whose timing
math has unit tests in `hw/femu/tests/unit/test-nand-media.c`.

## Limits

- Reset counts block erases. Wear can increase ECC read time, but
  wear alone never makes a zone Read Only or Offline.
- By default the controller refresh after Reset Recommended restarts
  the descriptor timer only. With `zns_refresh_media=on` and a nonzero
  `zns_rrl_sec`, the FTL drains the cache and models a read of each
  programmed physical page, one erase per occupied block and one program
  per occupied wordline. It resets read and retention history and counts
  erases toward SMART wear. The descriptor changes at the deadline.
  Mapped reads of the finished zone wait for its restore to complete.
  Refresh preserves mappings and write pointers. There is no garbage
  collection or data relocation.
- Finish programs the remaining cached data and waits for outstanding
  programs. Close leaves the cache in place. A read of a page that has
  no NAND mapping incurs no NAND latency.
- The zone geometry properties are shared by all zoned namespaces of a
  controller.
- Zone state and data exist only in QEMU memory and are lost when QEMU
  exits. A large namespace needs that much free host memory.
- Namespace Management cannot create zoned namespaces, and metadata and
  Streams are refused on them (see [namespaces](namespaces.md)).

## How to extend it

- A new zone management action: add a case to `zns_zone_mgmt_send()` and an
  `op_handler_t` that `zns_do_zone_op()` can apply to one zone or a list.
  Return resources through the same ladder the existing handlers use
  (`zns_aor_dec_open()`, `zns_aor_dec_active()`, `zns_zrwa_release()`).
- A new reason for a zone to change on its own: change the state, then call
  `zns_record_changed_zone()`. Never call it from a host-driven transition;
  the specification excludes those from the log.
- New timing: extend `zns_nand_media_init()` and `zns_advance_status()` in
  `zftl.c`; the media layer does the plane and channel bookkeeping. Work that
  touches the L2P table, block page pointers or timelines must run on the
  FTL thread, as Zone Reset does through `req->zone_resets`.
- A new property: declare it in `femu-config.c` next to the other `zns_` ones, add
  the field to `ZNSCtrlParams`, copy it per namespace in
  `nvme_init_namespaces()` if the zoned code reads it from the namespace,
  validate it in
  `zns_check_params()` or `zns_init_zone_geometry()`, give it a description
  and topic so `gen-property-docs.py` documents it, and add a qtest case.

## Source map

| File | What is there |
| --- | --- |
| `hw/femu/zns/zns.h` | zone and zoned Identify structures, `struct zns_ssd`, write cache, built-in cell timings, open and active counters |
| `hw/femu/zns/zns.c` | geometry checks, zone state machine, Read/Write/Append, Zone Management Send and Receive, ZRWA, Changed Zone List, Identify, mode table (`femu_zns_ext_ops`) |
| `hw/femu/zns/zftl.c` | zone-to-NAND placement, write cache, L2P table, zone reset and erase, media layer setup, `zns_ftl_process_req()` |
| `hw/femu/zns/zftl-engine.c` | Tier-2 standalone ZNS engine (decoupled from QEMU headers and `FemuCtrl`) |
| `hw/femu/inc/femu-model.h` | Tier-1 public model types shared with the standalone `femu-model` runner |
| `hw/femu/zns/zftl.h` | `zns_zone_reset()`, debug and assert macros |
| `hw/femu/femu-config.c` | `zns_` property definitions |
| `hw/femu/femu-namespaces.c` | Per-namespace copies of the zone limits |
| `hw/femu/femu.c` | FTL request dispatch |
| `hw/femu/nvme-io.c` | host counters |
| `hw/femu/io-commands.c` | opcode filtering for zoned namespaces |
| `hw/femu/nvme-admin.c` | Identify Controller CSI 2 (ZASL), OAES.ZDCN, supported log pages, SMART media errors |
| `hw/femu/nand/` | shared NAND media timing |

## Related pages

- [ZNS mode guide](../modes/zns.md)
- [Namespaces and subsystems](namespaces.md)
- [Timing model](../concepts/timing-model.md)
- [Property reference: ZNS](../reference/properties.md#zns)

### ZNS checkpoint storage

The controller stores zone descriptors and write pointers in FEMUZNS1.
With wear leveling enabled, FEMUZNS2 adds block ownership, wear, program
positions and ordered nonempty logical page mappings. The wire format
is unchanged. The maximum section length follows namespace geometry,
including one mapping record per logical page.

The writer keeps up to 64 MiB of serialized ZNS records in memory. It
moves larger sections into a private temporary file before resuming the
workers. Flat and indexed checkpoint writers consume the same snapshot.
The reader stages larger sections in a temporary file and maps that file
read-only. Budget temporary storage for the entire section on each end.
The threshold controls serialization buffers. Resident memory also
depends on mapping occupancy, the host page cache and other sections.

The writer skips unbound wear units when collecting logical mappings.
Restore validates all namespaces in the private ZNS section before
installing any zone state. Each bound block belongs to one zone in its
die group. A mapping must name that block and a programmed page on the
physical plane after rotation. The reader rejects duplicate bindings,
out-of-order logical pages and mismatched block densities. It restores
sequential write progress so the last write after restart can flush a
full zone. This validation covers the ZNS section only. Other checkpoint
sections have their own load order and failure handling.
