# NVMe frontend

The NVMe frontend is the part of `-device femu` that a guest driver talks to:
the PCI function, the controller registers, the admin and I/O queues, the
poller threads that fetch and complete commands, and the interrupts. It turns
NVMe commands into calls to a mode (BBSSD, ZNS, KV and the others) and holds
each completion until the time the mode charged has passed.

This chapter describes the frontend as the code in this tree implements it.
The [design overview](README.md) shows where it sits among the other
components.

## Place in the hierarchy

```text
              guest NVMe driver
                 |          ^
   MMIO writes   |          | CQEs and interrupts
   DMA reads     v          |
 +-------------------------------------------------------------------+
 | NVMe FRONTEND (this chapter)                                      |
 |   PCI function, BAR0 registers, doorbells, shadow doorbells       |
 |   admin queue (vCPU thread)   I/O queues (femu-poller threads)    |
 |   dispatch, completion heap, interrupts, reset, teardown          |
 +-------------------------------------------------------------------+
        | ns->ext_ops.io_cmd         | to_ftl[i]      ^ to_poller[i]
        v                            v                |
   mode extensions             FEMU-FTL-Thread (BBSSD, ZNS, CSD)
   (zns.md, kvssd.md, ...)     (ftl.md, nand-timing.md)
        |
        v
   memory backend (data copies happen here, on the poller)
```

## PCI function and BAR layout

The controller is a PCIe endpoint with class code 01 08 02 (NVMe). Its vendor
and device IDs come from `vid` and `did` (by default `1d1d:1f1f`), and it
reports NVMe version 1.4. It has INTA, an MSI capability with up to 32
vectors at config offset 0x50, a PCIe capability at 0x80, and MSI-X with
`queues` + 1 vectors in a BAR of its own. `nvme_init_pci()` sets this up.

| BAR | Contents | When |
| --- | --- | --- |
| 0-1 | controller registers and doorbells (64-bit) | always |
| 2-3 | Controller Memory Buffer (64-bit) | `cmbsz` non-zero; `cmbloc` must select BAR 2 |
| 4-5 | MSI-X table and pending bits | always |

```text
 BAR0, reg_size bytes
 offset   register   FEMU behaviour
 0x0000   CAP        MQES = entries, CQR = cqr, AMS = 0, TO = 0xf, DSTRD = stride,
                     NSSRS = 0, CSS = NVM + I/O command sets by CSI,
                     MPSMIN = mpsmin, MPSMAX = mpsmax,
                     CRMS = CRWMS (not with OCSSD)                         read only
 0x0008   VS         0x00020100 (2.1); 0x00010400 (1.4) with OCSSD         read only
 0x000c   INTMS      set interrupt mask bits (MSI and pin; ignored with MSI-X)
 0x0010   INTMC      clear interrupt mask bits; a held MSI is sent when unmasked
 0x0014   CC         EN, SHN, MPS, IOSQES, IOCQES, CSS; AMS must be 0 (round
                     robin); see the state machine below
 0x001c   CSTS       RDY, CFS, SHST                                        read only
 0x0020   NSSR       reads 0; writes ignored (no subsystem reset)
 0x0024   AQA        admin ASQS and ACQS, 1..4095 (0's based): 2..4096 entries
 0x0028   ASQ        admin SQ base, 64 bits, may be written as two dwords
 0x0030   ACQ        admin CQ base, 64 bits, may be written as two dwords
 0x0038   CMBLOC     cmbloc                                                read only
 0x003c   CMBSZ      cmbsz                                                 read only
 0x0068   CRTO       CRWMT = CAP.TO, CRIMT = 0 (reads 0 with OCSSD)        read only
 0x1000   doorbells: DB = 4 << stride bytes
          0x1000 + (2 * qid)     * DB   SQ qid tail
          0x1000 + (2 * qid + 1) * DB   CQ qid head
          qid 0 is the admin pair, 1 .. queues are I/O queues

 reg_size = max(16 KiB, pow2ceil(0x1000 + 2 * (queues + 1) * DB))
```

BAR0 is at least 16 KiB because the PCIe transport makes bits 13:4 of the BAR
read only. Writes go to `nvme_mmio_write()`: offsets inside the register block
go to `nvme_write_bar()`, the admin doorbell pair to `nvme_process_db_admin()`,
and everything else to `nvme_process_db_io()`. All of them run on the vCPU
thread that made the access, holding the BQL.

The CMB is a RAM region of the size `cmbsz` describes, not migrated. A guest
CPU access goes to the buffer with no exit to QEMU. PRP and SGL data
pointers, and the entries of PRP-list queues, that fall inside it are served
from that buffer (`nvme_addr_is_cmb()` in `hw/femu/dma.c`). A physically
contiguous queue is mapped directly, also when it is in the CMB.

### Data pointer targets

A data pointer can name memory that is not guest RAM. FEMU copies command
data only to and from RAM that the host can reach directly. The CMB of each
FEMU controller is RAM, so it is a target too. The table below is for a Read, Write or Compare with
no metadata and with `power_loss` off. `femu_dma_rw()` in `hw/femu/dma.c` makes this choice
for each entry of the transfer.

```text
 entry of a PRP or SGL transfer
   |
   +-- inside the CMB of this controller --> copy with the CMB buffer
   |
   +-- else: translate each part of the entry
         every part is RAM that takes this direction --> copy
         (RAM includes the CMB of another FEMU device)
         a part is a register or a hole, or a ROM
         as the destination ----------------------> refuse the entry
```

| Target | Read fills it | Write or Compare reads it |
| --- | --- | --- |
| guest RAM | yes | yes |
| CMB of this controller, PRP1 | Invalid Field | Invalid Field |
| CMB of this controller, PRP2, PRP list, SGL | yes | yes |
| ROM | Data Transfer Error | yes |
| CMB of another FEMU device | yes | yes |
| registers of another device | Data Transfer Error | Data Transfer Error |
| an address with no region | Data Transfer Error | Data Transfer Error |

### Peer-to-peer DMA

A FEMU device can move data to and from the CMB of a second FEMU device. In a
Linux guest the nvme driver offers a CMB as p2pmem when three conditions hold:

- `cmbsz` sets RDS (bit 3) and WDS (bit 4);
- the buffer is at least 2 MiB (`memremap_compat_align()` on x86-64);
- the two devices share a PCIe switch, because QEMU host bridges are not on
  the Linux P2P DMA list.

```text
 q35 --> pcie-root-port --> x3130 upstream port
                              |-- downstream port --> femu A (cmbsz=0x400018)
                              `-- downstream port --> femu B
 B reads with O_DIRECT into a buffer from A's p2pmem
```

A CMB with SQS set also lets Linux place submission queues in it.

A pointer to the CMB in PRP1 takes a separate path, which the media commands
do not accept. A PRP list or an SGL segment list that FEMU cannot read also
gives Data Transfer Error, and no data moves.

A refused entry moves no bytes, even when only its end leaves RAM.
A Read may already have filled earlier entries in the host buffer.
Direct backend transfers translate the scatter list before acquiring the
data range locks. The same RCU read section protects these translations
through the copy. Writes take the lock only after every entry succeeds
and publish the written blocks before releasing it. A refused entry
therefore leaves the data and FDP host write counters unchanged. This
does not make a vector of separate sectors atomic to concurrent readers.
The qtests `dma-target-*` cover these cases.

Some paths copy the data through a buffer of their own:

- extended LBAs and protection information;
- a Write with separate metadata;
- each command when `power_loss` is on.

These paths take PRP1 in the CMB. On them, a failed Write with extended
LBAs, separate metadata or `power_loss` on leaves the logical blocks as
they were. With `power_loss` on, a ROM is refused also as a source.

## Controller states

```text
                 realize
                    |
                    v
        +-----------------------+   the host programs AQA, ASQ, ACQ
        | DISABLED              |   and the CC fields while EN = 0
        | CC.EN=0  CSTS.RDY=0   |<------------------------------------------+
        +-----------+-----------+                                          |
                    | CC.EN 0 -> 1                                         |
                    v                                                      |
        nvme_start_ctrl():                                                 |
          check MPS against CAP, IOSQES/IOCQES, AQA, ASQ/ACQ alignment      |
          check CC.CSS against CAP.CSS (000b and 110b are offered)         |
          map the admin CQ and SQ                                          |
          run each distinct mode's start_ctrl hook                         |
          nvme_start_dataplane(): create pollers on the first enable,      |
          set dataplane_started                                            |
             | all ok                       | any check fails              |
             v                              v                              |
   +-------------------+          +-------------------+                    |
   | READY  RDY=1      |          | FAILED  CFS=1     |---- CC.EN 1 -> 0 --+
   +----+---------+----+          +-------------------+                    |
        |         | CC.SHN set (EN still 1)                                |
        |         v                                                        |
        |   nvme_clear_ctrl(shutdown), CSTS.SHST = complete                |
        | CC.EN 1 -> 0                                                     |
        v                                                                  |
   nvme_write_bar(), CC.EN 1 -> 0:                                         |
     nvme_clear_ctrl(): pause pollers and FTL thread; drop held AERs and   |
       queued events; drain and free every SQ and CQ; deassert the pin;    |
       reset features; unmap the shadow doorbell buffers                   |
     then clear RDY, CFS and SHST, reset the Timestamp, and record a       |
     reset in the Persistent Event Log ------------------------------------+
```

A shutdown with CC.EN still 1 runs `nvme_clear_ctrl()` but leaves RDY set
and resets neither the Timestamp nor the Persistent Event Log context.

Pollers are created once and survive a reset; a reset only clears
`dataplane_started` until the next enable. With `power_loss=on`, a
shutdown of any kind (CC.SHN 01b, 10b or 11b) first flushes the BBSSD
write buffer: a completed shutdown leaves nothing the host was told is
written in the buffer. A failed BBSSD or KV flush sets CSTS.CFS and
leaves SHST at 00b.

The shutdown has its own state, apart from CC.SHN:

```text
 CC.SHN 00b -> nonzero, no shutdown yet --> flush, clear, SHST = 10b
                                             (01b for shutdown_ms first)
 CC.SHN changes again                    --> CC readback only
 CC.SHN -> 00b                           --> SHST stays as it is
 next CC.EN 0 -> 1, a controller reset, a power cut, a PCI or
   system reset                          --> SHST = 00b
 a power cut after SHST 10b: no unsafe shutdown, no new recovery
 a failed flush: CFS, SHST 00b, and no shutdown until a reset or the
   next enable, which also clears that CFS
 CC.EN 0 -> 1 with a new SHN in the same write: no start, a shutdown
```

## Queues

### Data structures

| Structure | Fields that matter |
| --- | --- |
| `NvmeSQueue` | `sqid`, `cqid` (the CQ it reports to), `head`, `tail`, `size`; `dma_addr` and `dma_addr_hva` (contiguous ring) or `prp_list`; `io_req` (one `NvmeRequest` per slot) and `req_list` (the free ones); `db_addr`/`db_addr_hva` and `eventidx_addr`/`eventidx_addr_hva` (shadow doorbell) |
| `NvmeCQueue` | `cqid`, `head`, `tail`, `size`, `phase`; `vector`, `irq_enabled`, `virq` and `guest_notifier` (irqfd route), `irq_bh` (fallback); `sq_list`; `post_lock`; the same four shadow doorbell fields; `is_active` |
| `NvmeRequest` | `cmd`, `cqe`, `sq`, `ns`, `status`; `slba`, `nlb`, `is_write`, `xfer_bytes`; `stime`, `expire_time`, `reqlat` (ns); `cxl_seq` |
| `FemuCtrl` | `sq[]`, `cq[]` (index 0 is admin); `nr_pollers`, `poller[]`; `to_ftl[]`, `to_poller[]`, `pq[]`, `cpl_backlog[]`, `poller_in_sweep[]`, `poller_ctr[]` (all indexed by poller, 1-based); `dataplane_started`, `ftl_in_sweep`, `use_ftl_thread` |

A submission queue owns one request per slot, so it can have at most `size`
commands outstanding; when its free list is empty the poller leaves the rest
of the queue for a following sweep.

### Admin queue

The admin queue pair is created from AQA, ASQ and ACQ when the controller is
enabled. It is processed synchronously: a write to the admin SQ tail doorbell
calls `nvme_process_sq_admin()` on the vCPU thread, which fetches each new
entry, runs `nvme_admin_cmd()`, writes the completion and notifies the admin
CQ's interrupt. It fetches only while the admin CQ has a free slot; a CQ head
doorbell write resumes it. The admin queue always uses its doorbell registers,
even after Doorbell Buffer Config.

Admin commands that free or replace state the I/O path reads (Delete SQ and
CQ, Format NVM, Namespace Management and Attachment, Sanitize, Streams, some
Set Features) first stop the pollers and the FTL thread with
`nvme_pause_pollers()` and restart them after (see
[Quiescing the data plane](#quiescing-the-data-plane)).

### I/O queues

The host creates I/O queues with Create I/O CQ and Create I/O SQ. Queue ids run
from 1 to `queues`, sizes from 2 to `entries` + 1. With `cqr=1` (the default)
queues must be physically contiguous; with `cqr=0` a queue may be a PRP list.
A completion queue's interrupt vector must be at most `queues`, and below the
number of MSI vectors the guest enabled when MSI is in use. Several SQs may
share one CQ.

Create I/O SQ publishes the fully initialized SQ pointer with a release store.
Each poller uses an acquire load before reading the SQ's completion queue ID
or any other field. Delete I/O SQ pauses the data plane,
returns the queue's requests to it, and frees it. Delete I/O CQ is refused
while an SQ still reports to it.

Set Features Number of Queues reports `queues` for both SQs and CQs and is
accepted only before any I/O queue exists.

## Doorbells and shadow doorbells

### Doorbell registers

A doorbell write records the new value and returns. For an I/O SQ the vCPU
stores `sq->tail`; the poller notices it on its next sweep. For an I/O CQ it
stores `cq->head`, notifies the CQ again if entries remain, and on the pin
updates the interrupt level. A write to a doorbell that does not exist, or of
a value past the end of its queue, is ignored and, while the controller is
ready, raises an Error asynchronous event (event information 00h, write to an
invalid doorbell register, or 01h, invalid doorbell write value). An I/O
doorbell write that is not aligned to DB, and a register write to a queue
that has a shadow doorbell, are dropped without an event (for a shadowed CQ
the write only updates the pin level).

### Doorbell Buffer Config

The controller always advertises Doorbell Buffer Config (OACS bit 8). The host
gives two page-aligned pages of its memory with this admin command: a shadow
doorbell page, where it writes tails and heads instead of the registers, and
an EventIdx page, where the controller writes back hints.
`nvme_set_db_memory()` maps both pages and points every existing I/O queue at
its two entries:

```text
 shadow doorbell page (host writes)              EventIdx page (controller writes)
 entry size DB = 4 << stride bytes               same layout
 offset          +------------------+            +------------------+
 0 * DB          | SQ0 tail (unused)|            | SQ0 EventIdx     | admin pair: kept
 1 * DB          | CQ0 head (unused)|            | CQ0 EventIdx     | equal to the value
 2 * DB          | SQ1 tail         |            | SQ1 EventIdx     | just written
 3 * DB          | CQ1 head         |            | CQ1 EventIdx     |
 ...             | ...              |            | ...              |
 2q * DB         | SQq tail         |            | SQq EventIdx     |
 (2q + 1) * DB   | CQq head         |            | CQq EventIdx     |
                 +------------------+            +------------------+
```

Rules the code enforces:

- Both addresses must be non-zero and page aligned, and both pages must map
  completely; otherwise the command fails with Invalid Field and nothing is
  recorded.
- The pages are set once per enable. A second command before a reset fails.
- All entries must fit in one page: (2 x `queues` + 1) x DB bytes at most.
  With a 4 KiB page and `stride=0` that is 511 I/O queues.
- Each queue that already exists is seeded with its current tail or head
  before it is switched to its entry, so a poller never reads a stale zero.
  A queue created afterwards starts at 0 and points at its entry at once,
  relying on the host's zeroed entry.
- A controller reset unmaps both pages and forgets them.

Once a queue has a shadow doorbell, its register doorbell no longer moves it.
The poller reads the SQ tail from the shadow at the start of every sweep
(`nvme_update_sq_tail()`) and the CQ head whenever it checks for space or
posts an interrupt (`nvme_cq_read_head()`). A value past the end of the
queue is ignored.

When several SQs share a CQ, inline admission, EventIdx and INTx each
sample the head without updating the cache. Only the serialized space
check before posting saves a valid shadow head for use if a later read
fails. This keeps a delayed observer from rolling back that saved position.
The producer wraps the tail before publishing it so readers always see an
in-range slot. The inline check is advisory. Another poller may take the
last slot before posting, in which case the completion waits for space.

### EventIdx

With shadow doorbells the host rings the real doorbell only when its new
value passes the EventIdx the controller published. FEMU's pollers read the
shadow values of every active I/O queue on every sweep, so I/O queues do not
depend on doorbell writes. Two queues are handled differently:

- **The admin pair** keeps its EventIdx equal to the value just written, so a
  host that follows the EventIdx protocol still rings it (the admin queue is
  driven only by its registers).
- **Pin interrupts.** With neither MSI-X nor MSI enabled, the CQ EventIdx is
  the head itself. The pin is level triggered and can only drop after the host
  reports its new head, so the host must ring the CQ head doorbell after every
  batch; the register write then updates the pin level.

## Pollers

### How many and who owns what

`nvme_init_poller()` creates the pollers the first time the host enables the
controller. Their number depends on two properties:

| `multipoller_enabled` | Pollers | Poller `i` of `N` owns |
| --- | --- | --- |
| `0` (default) | 1 | every I/O SQ |
| `1` | ceil(`queues` / `poller_ratio`); `poller_ratio=0` counts as 1 | SQs `i`, `i + N`, `i + 2N`, ... |
| anything else | realize fails | |

```text
 multipoller_enabled=0                 multipoller_enabled=1, queues=8, poller_ratio=3
                                       N = ceil(8 / 3) = 3

 femu-poller 1: SQ1 SQ2 ... SQ8        femu-poller 1: SQ1 SQ4 SQ7
                                       femu-poller 2: SQ2 SQ5 SQ8
                                       femu-poller 3: SQ3 SQ6

 per poller i:  to_ftl[i]    ring, poller i -> FTL thread
                to_poller[i] ring, FTL thread -> poller i
                  each ring holds 65535 requests, or more when
                  ceil(queues / N) x (entries + 1) is larger
                pq[i]        completion deadline queue (2.048 us O(1) wheel +
                             4-ary overflow heap) on expire_time
                cpl_backlog[i]  completions waiting for CQ space
                poller_in_sweep[i], poller_ctr[i]
```

<!-- femu-example: frontend-sharded-pollers -->
```text
-device femu,femu_mode=2,queues=8,multipoller_enabled=1,poller_ratio=3
```

By default, `io_numa_node=-1` leaves worker affinity unchanged. With a
host node selected, FEMU intersects that node's CPUs with the affinity
of the thread realizing the device. In ascending CPU order, the FTL
thread takes the first CPU if present, then pollers take successive CPUs,
wrapping when necessary. Each controller starts at the first CPU. This
setting leaves guest NUMA and memory placement unchanged. An unavailable
node, empty intersection or build without NUMA support fails realization.
If a CPU becomes unavailable at worker startup, FEMU warns and the
worker keeps its inherited affinity.

Each FTL sweep takes at most eight requests per poller, in ring order,
without waiting to fill the burst. The return ring must have space for
the whole burst. The FTL publishes completions together before servicing
a pause. With event injection, power loss or fused commands enabled,
the FTL takes one request at a time. A fused pair returns together.
The `femu_ftl_burst` trace event records poller and dequeue count.

Every SQ has exactly one owner because a poller fetches from it without a
lock. Values of `multipoller_enabled` greater than 1 used to start one poller
per shard but had each of them sweep every queue; two pollers then fetched,
executed and completed the same command. Realize now refuses them.

Each poller scans from its lowest live SQID to its highest, keeping its
usual stride. On a gap, it looks up the next installed queue in a bitmap.
The bitmap packs each poller's stride into consecutive bits, using one bit
per SQ. Queue creation publishes the two bounds together after installing
the SQ and setting its bit. Deletion clears the bit and updates the bounds
while pollers are paused.
An empty shard still services completions and acknowledges drain requests.

A CQ is not owned. Its SQs may belong to different pollers, so with more than
one poller a completion is posted under the CQ's `post_lock`, and each poller
tracks its completions locally. The poller starts with a sparse bitmap.
CQIDs below 64 use the first
word directly. A summary bit marks each additional group of 64 CQs that
received a completion. The poller initializes those words on first use
and visits only marked queues in ascending CQID order.

When a sweep posts to at least two distinct CQs covering half or more
of the configured queues, the next sweep uses a byte flag per CQ and
scans in the same order. A less dense productive sweep switches back.
Idle sweeps preserve the choice and skip the scan.
Coalescing timers still run on idle sweeps.
Each poller walks its assigned vectors in steps of the poller count,
with vector zero assigned to the last poller.

### The sweep

```text
 nvme_poller(i), forever until poller_stopping:
   if !dataplane_started: in_sweep = false, sleep 1 ms, retry
   in_sweep = true; smp_mb; recheck dataplane_started
   for each SQ this poller owns, active and with an active CQ:
       nvme_process_sq_io(sq, i)          fetch and execute new commands
   nvme_process_cq_cpl(i)                 time and post completions
   smp_mb; in_sweep = false
```

A poller never sleeps while the data plane runs: it spins on a host core.
Plan one core per poller and one for the FTL thread
([performance tuning](../guides/performance-tuning.md#threads-and-cores)).

### Data copies and write atomicity

Identify reports AWUN 0, so a one-block write must reach the media whole
with respect to every other command. With `atomic_write_lbas` = N, each
namespace reports NAWUN and NABSN as N - 1. The same locks cover each
whole command, so a write of up to N blocks inside one N-block boundary
is atomic too. NAWUPF stays 0: a power loss can still tear a buffered
write, so `power_loss` refuses the property. With more than one poller, two commands
on the same blocks copy at the same time. Each access to the memory backend
therefore holds the locks of the 4 KiB granules it touches. The granules share
1024 locks: granule `g` takes lock `g % 1024`.

```text
 poller 1: Write LBA 0 ---+                       +--> memcpy into backend
                          |   lock granules of    |
 poller 2: Read LBA 0  ---+-> [off, off + len)  --+--> memcpy out of backend
                              in index order          (waits for the write)
```

- Every path that moves block data takes the locks:
  - Read, Write and Zone Append (`backend_rw()`);
  - Copy, for each source range and for the destination;
  - Compare;
  - Write Zeroes and deallocate;
  - the protection information and metadata paths;
  - the power-loss write cache;
  - CSD memory reads.
- Read, Write and Compare hold the locks of their whole range, so a
  multi-block Read or Write is also atomic. OCSSD takes the locks per vector
  entry.
- Copy takes one source range at a time, then the destination. Its write to
  the destination is atomic, but a Write between two of its source reads can
  leave old data from one range and new data from the next. Deallocate and
  Write Zeroes also take one range at a time.
- A bbssd controller linked to a `femu-cxl-ssd` medium (`cxl_ssd=`) brings
  the locks to the medium's backend. CXL.mem loads and stores, and pages
  mapped straight into the guest, do not take them.
- The data-remanence debug output (`FEMU_EXP_LOG`, `FEMU_SECRET`,
  `FEMU_DUMP_LPN`) reads the backend without the locks.
- The tests `rw-atomic-split-write` and `rw-atomic-split-copy` stop a write
  halfway through its copy (`x-copy-hold`, qtest builds only) and read the
  block meanwhile. The write goes on once `x-range-waits` shows the read
  waiting for its lock. Without the locks the read returns half old, half
  new data.
- These paths change the block state in the same lock acquisition as the
  bytes. The state is the allocated and uncorrectable bits. The paths are:
  - a Write through `backend_rw()` without metadata, including NoSSD;
  - writes with separate or extended metadata, including protection information;
  - Zone Append;
  - the Copy destination;
  - deallocate, Write Zeroes and Write Uncorrectable.

  Another command on those blocks sees the old bytes and state or the new
  ones.

  ```text
   lock(range) --> bytes --> allocated / uncorrectable bits --> unlock
  ```

- The test `rw-atomic-wu` holds a Write in its copy and sends Write
  Uncorrectable for the same block. The mark waits for the Write, so the
  block then reads as uncorrectable.
- Locks are taken in index order, so two commands never wait in a cycle. A
  namespace with metadata takes its `mdata_lock` first.
- Two commands on different blocks wait for each other only when their
  granules share a lock. For random 4 KiB commands that happens once in 1024.

### Poller load adaptation

With `adaptive_batch=on`, each poller starts with a four-entry completion
ring dequeue. A sweep fetching at least that many commands doubles the
limit up to 32. Empty sweeps halve it down to four. The limit also caps
round-robin SQ visits when multiple SQs share that poller. A single SQ
keeps its full arbitration burst. Weighted arbitration retains its own
credits and grants.

With `idle_backoff=on`, 256 idle sweeps trigger a one-microsecond sleep.
Successive idle sweeps double the requested delay up to 32 microseconds.
Actual wakeup depends on host scheduling. Fetches, completion work, a
nonempty deadline queue or backlog, and admin freezes reset the count.
Event schedules disable sleeping. Both options default to off.

### Local memory placement

Set `numa_local_memory=on` with `io_numa_node` to bind the private data
backend, anonymous BBSSD tables of at least 1 MiB and ZNS mapping tables
to that node before first touch. The backend uses a dedicated mapping
and this setting overrides `FEMU_MBE_INTERLEAVE`. A binding error stops
initialization. Shared namespace storage and linked CXL media have no
private backend and reject the option. Small heap allocations keep the
host policy. CPU placement alone retains the previous memory behavior.

### Sparse page maps and 100 TiB+ scale stores

On Linux, `sparse_maps=on` adds a directory of live entry counts above
each BBSSD or CSD forward and reverse mapping table of at least 1 MiB.
Each 64 KiB leaf costs two bytes in the directory. The FTL discards
empty leaves after the final invalidation. Full FDP trims skip leaves
that are empty in both directories. Sequential preconditioning
(`precon_pattern=seq`) encodes full 64 KiB leaves with a closed-form
implicit-sequential sentinel (`0xffff`), avoiding page faults at realize
and materializing individual leaves on first overwrite or deallocate.

For multi-terabyte capacities up to 100 TiB+ on 5-level paging (LA57)
hosts, combine `sparse_maps=on` with either `backend_reserve=off`
(internal demand-paged `MAP_NORESERVE` backing store) or `memdev=`
pointing to a QEMU `HostMemoryBackend` (such as
`memory-backend-ram,reserve=off`). A two-level swap-safe population
bitmap tracks touched 256 KiB granules and reclaims full deallocated
host pages via `MADV_DONTNEED` while preserving `DLFEAT` deterministic
zeroes (`001b`). Setting `mapping=coarse-iu` with a power-of-two
`iu_pages` (`2` to `64`) further divides forward and reverse mapping
entries by the indirection unit while tracking sub-page validity bits
and coalescing buffered sub-IU writes during write-buffer destaging.
When `persist_ftl=on` is enabled on a sparse or coarse-IU device, FEMU
writes streaming sparse checkpoints (FTL schema 3 and `PERSIST_F_SPARSE`)
whose file size and peak restore memory remain proportional to touched
state rather than logical capacity.

### Adaptive polling (`poll_mode=adaptive`)

By default (`poll_mode=busy`), pollers and the FTL thread spin
unconditionally for deterministic low-jitter timing. Setting
`poll_mode=adaptive` enables a race-verified per-worker sleep state
machine (`ACTIVE -> ARMING -> PARKED -> QUIESCED`) backed by monotonic
futex/condition waits with `PR_SET_TIMERSLACK=1`:

- Before parking, each poller enters `ARMING`, echoes every owned SQ
  tail into its shadow `EventIdx` (and every `cpl_backlog` CQ head into
  its `EventIdx`), issues a full memory barrier, and re-checks shadow
  doorbells, `to_poller` rings, backlog space, `adm_freeze`, and
  earliest completion or held interrupt-coalescing deadlines.
- BAR0 I/O doorbell writes (`nvme_process_db_io()`), FTL and CSD
  completion enqueues, `query-femu` submissions, ZNS refresh timers,
  `adm_freeze`, queue teardown, and `csd_pause` resume increment the
  target worker's `wake_generation` and wake parked sleepers.
- Timed parks wake 15 us before the earliest modeled completion or held
  MSI-X coalescing deadline so wakeup latency stays off the critical
  path. `poll_mode=adaptive` is refused with `events_file`,
  `idle_backoff`, `x-replay-clock`, or BBSSD `pg_rd_lat` below 5000 ns
  (other than 0).

### Multi-domain parallel FTL workers (`ftl_workers`) and `device_mw`

By default (`ftl_workers=1`), one `FEMU-FTL-Thread` executes all
namespaces sequentially. On static multi-namespace BBSSD controllers
with independent FTL domains (no `shared_ftl`, `shared_nand_bus`,
`ns_mgmt`, `events_file`, `power_loss`, `fused_cw`, or
`parallel_read_kib`), setting `ftl_workers=N` (`2` to `16`) spawns
independent domain worker threads (`femu-ftl-w1`, ...) that each drain
their own lock-free `to_ftl_w[slot]` ring for disjoint namespace
`struct ssd` subsets (`(nsid - 1) % n_workers`) and return completions
directly to each poller's `to_poller[p]` ring. Setting `device_mw`
enables a controller-wide 1 ms energy budget broker shared across all
workers so aggregate device power pacing stays invariant with respect
to `ftl_workers`.

`ftl_workers` helps once the single `FEMU-FTL-Thread` saturates (for
example, high-LUN ultra-low-latency NAND with `multipoller_enabled=1`).
On a 2026-12 measurement (Linux 6.8 KVM guest, node 0, 4 namespaces,
4 KiB fio):

| Geometry, pollers, vCPUs | Workload | `ftl_workers=1` | `ftl_workers=4` |
|--------------------------|----------|-----------------|-----------------|
| 16 LUNs (40/200 us), 1 poller, 8 vCPUs | randwrite | 77.7k IOPS | 78.1k IOPS |
| 16 LUNs (40/200 us), 1 poller, 8 vCPUs | randread | 382k IOPS | 379k IOPS |
| 128 LUNs (40/200 us), 8 pollers, 8 vCPUs | randwrite | 577k IOPS | 571k IOPS |
| 256 LUNs (3/20 us ZNAND), 8 pollers (`poller_ratio=2`), 16 vCPUs | randread | 6.00M IOPS | 8.05M IOPS |
| 256 LUNs (3/20 us ZNAND), 8 pollers (`poller_ratio=2`), 16 vCPUs | randwrite | 3.03M IOPS | 6.33M IOPS |

Scaling further on the same 2-socket Emerald Rapids host to 512 LUNs
(16 namespaces x 32 LUNs, 3 us read / 20 us write) with `ftl_workers=8`,
24 pollers (`poller_ratio=2`), and 48 vCPUs (`io_uring_cmd` with
`--fixedbufs=1 --registerfiles=1` and `intc_thresh=31,intc_time=1`)
sustains **28.88M IOPS (118.3 GB/s)** 4 KiB mapped randread, **13.05M IOPS
(53.5 GB/s)** 4 KiB randwrite, and **43.88M IOPS** 512 B mapped randread.

With 16–128 slow LUNs, the media or a single poller is the limit, so
enable `multipoller_enabled` first. On 256 ultra-low-latency LUNs (3 us
read / 20 us write), a single FTL thread saturates at 6.0M read / 3.0M
write IOPS; `ftl_workers=4` lifts throughput to 8.05M read (33.0 GB/s)
and 6.33M write (25.9 GB/s) when host cores are not oversubscribed.

### Runtime grant sizing and workload phases

Set the QOM property `grant-bytes` with `femu-stat.py --grant-bytes N`
for one controller. The tool verifies the applied value. Zero restores the
normal command-only budget. Pollers snapshot the value at each grant and
yield after a whole command reaches or exceeds it. This lets short requests
share a sweep with fewer large transfers. RR and WRR retain their command
limits, priority, and credits. The charge uses modeled media bytes (both
legs of Copy). Commands with zero modeled bytes and commands deferred by
power-loss emulation retain the command limit alone.

Add `--phases` to a multi-sample run to classify each controller's host
read/write command mix. The first sample establishes totals. Later intervals
are read or write at 80 percent dominance, mixed otherwise, or idle with no
counted commands. A counter decrease starts a fresh baseline. This controller
view includes all namespaces even with a namespace filter. It cannot infer
background work or activity in other command classes.

## Block data mapping

Read, Write, Compare and Zone Append use `femu_map_blocks()` for ordinary
block data. The mapping must cover the entire command. A PRP pointing
into the controller memory buffer yields an iovec, which this path
rejects before placing a zoned write. A segmented SGL with an extra
data block also fails before placement.

A direct PRP pair on a controller without a CMB and a single address
SGL fit on the poller stack. Their mappings need no heap allocation
or PCI device reference. Indirect lists use the regular DMA mapper.
The mapping ends with the synchronous transfer, before media timing
or completion scheduling.

## Command lifecycle

```text
 SQ slot in guest memory (or the CMB)
   |  nvme_process_sq_io(): copy the 64-byte SQE, take a free NvmeRequest,
   |  stime = expire_time = now (QEMU_CLOCK_REALTIME)
   v
 nvme_io_cmd()
   |  nsid -> nvme_ns(): allocated and attached, else Invalid Namespace
   |  Flush, Dataset Management, Compare, Write Zeroes, Copy, Verify,
   |  Write Uncorrectable, I/O Management Send/Receive: handled here
   |  any other opcode -> ns->ext_ops.io_cmd() of the namespace's mode
   |     NoSSD, BBSSD, CSD Read/Write: nvme_rw() maps PRP/SGL, copies data
   |     ZNS, OCSSD, KV: their own paths; OCSSD and KV add NAND time now
   |  status stored; on success the SMART host counters are updated
   |  book eligible write transfers before media service
   |  inline NoSSD -> post or join the FIFO for this poller and CQ
   |  deferred command -> hand off to its callback
   v
 to_ftl[i] (remaining requests, including failures)
   |
   +-- controller has an FTL thread: it dequeues, calls
   |   femu_ftl_process_req(), adds the latency to expire_time,
   |   enqueues on to_poller[i]
   +-- no FTL thread: the poller reads to_ftl[i] itself
   v
 nvme_process_cq_cpl(i)
   |  dequeue up to 16 ready requests at a time, without waiting to fill
   |  book remaining eligible link transfers, encryption and firmware
   |  service, then insert into pq[i]
   |  retry cpl_backlog[i]
   |  while the heap's earliest request is due (now >= expire_time)
   |  and, for a CXL-linked request, the medium has dropped stale pages:
   |      CQ inactive -> request back to the free list
   |      FIFO pending, CQ full or posting fenced -> cpl_backlog[i]
   |      otherwise   -> post CQE
   v
 request back on sq->req_list; mark the CQ for notification
 end of sweep: for each flagged CQ, raise its interrupt
```

Things to note:

- **Data movement.** By the time a request reaches
  `to_ftl[i]`, a Read's data is already in guest memory and a Write's data is
  already in the backend. The FTL thread only computes time. (With
  `power_loss=on` the poller skips `nvme_io_cmd()` and the FTL thread
  executes every I/O command, data copy included, through `nvme_power_io()`.)
- **Failed commands** still return a completion. A request that reaches
  the poller with an error skips deferred PCIe transfer accounting. A
  write that already used the link before a media failure keeps that
  charge. The firmware cost on the ring path depends on the opcode
  regardless of status.
- **Order.** The poller takes due completions from its priority queue in
  `expire_time` order. Backpressure can delay delivery independently per CQ.
- **Full completion queues.** Each poller keeps a FIFO for each CQ used by
  its submission queues. A failed post stops retries for that FIFO until
  the next sweep. Other CQs still progress. Only nonempty FIFOs need a
  retry. Newly due completions join the tail even if space opens during
  the sweep. Deleting one SQ preserves the other SQs' pending completions.
  The full-CQ counter counts completions held for space once on arrival.
  A fence alone does not increment it.
- **Abort** looks for the command in the SQ between head and tail with the
  pollers paused. If it is there, the controller records it in its own state
  (the SQ itself is never written) and the Abort completes with dword 0 bit 0
  clear; the command then completes with Command Abort Requested when it is
  fetched, without running. A command already fetched is not aborted, and the
  Abort completes with bit 0 set. Admin commands run one at a time, so the
  Aborts outstanding together are the one running and those still in the
  admin SQ; with more than `acl` of them waiting, the running one fails with
  Abort Command Limit Exceeded. A command queued behind an Abort on the admin
  queue can be aborted too.
- **Media errors carry DNR.** Unrecovered Read Error (a block marked by Write
  Uncorrectable, or an injected read error) and Compare Failure always set Do
  Not Retry, on every command that can return them: a retry would fail again.
- **Admin commands use PRPs.** An admin command whose PSDT is not 00b fails
  with Invalid Field in Command.

## Completion timing

`nvme_process_cq_cpl()` is where FEMU enforces latency. A request's
`expire_time` starts at its fetch time and grows as each model adds to it:

| Added by | When | Property |
| --- | --- | --- |
| OCSSD, KV, CSD compute units | while the command executes on the poller | mode properties |
| FTL thread (BBSSD, ZNS, CSD NAND time) | before `to_poller[i]` | FTL and NAND properties |
| host link | in `nvme_process_cq_cpl()`; a per-direction next-free time | `pcie_bandwidth_mbps`, `pcie_prop_delay_ns` |
| controller DRAM | one port shared by reads and writes across all pollers, after media and link timing | `dram_mbps` |
| firmware CPU | in `nvme_process_cq_cpl()`; one next-free time per firmware core (`nvme_fw_cost()` picks the time per opcode) | `fw_cpu_ns`, `fw_read_ns`, `fw_write_ns`, `fw_other_ns`, `fw_cores` |
| GC firmware | on the FTL thread, or on the poller for KV; one next-free time per FTL, one slot per GC page move, merge copy, tier fold page or KV GC page, between its read and its program; not a host cost | `fw_gc_page_ns` |

The completion queue `pq[i]` (`hw/femu/inc/cpl-queue.h`) is a 2-level
bitmap-indexed timing wheel at 2.048 us resolution (4,096 slots covering
8.388 ms in `O(1)`, rounding deadlines up to the end of their tick so
completions never fire early) backed by a 64-byte-aligned 4-ary overflow
min-heap for multi-ms outliers and synthetic/frozen clocks (`x-replay-clock`,
`x-oc12-clock`, `csd_pause`). Each sweep
pops every request that is due and stops at the first that is not. Nothing
sleeps: a request simply stays in `pq[i]` until a sweep finds it due. The
guest therefore sees at least the charged time, plus however long the poller
takes to come round.

The clock is `QEMU_CLOCK_REALTIME`. Only the qtest-only property
`x-oc12-clock` switches it to the virtual clock, for deterministic tests.

### Individual request latency

Enable `io_stages=on` and the QEMU log trace event
`-trace enable=femu_io_stages`. Convert the trace with
`python3 hw/femu/scripts/femu-stages.py trace.log`. One CSV record per
completion identifies the device, queue, command, namespace, opcode and
submit time. Frontend, worker round trip, remaining modeled hold and
posting delay sum to the total. Missing handoff or return timestamps
leave the first two fields empty. Past-due time overlaps these stages.
The ordinary nine-column I/O trace remains unchanged.

### Shared PCIe bandwidth

A nonzero `pcie_fabric` joins controllers in this QEMU process to one
full-duplex link. By default all members use the same positive
`pcie_bandwidth_mbps` and pay one serialization delay. Set
`pcie_fabric_mbps` to model a shared uplink and a separate private
endpoint link at `pcie_bandwidth_mbps`. The shared rate must agree
across members. Endpoint speeds and propagation delays can differ.

The two stages use store-and-forward timing. Host writes book the shared
uplink first and reads book the endpoint first. Each direction has its own
queue. Reset leaves peer reservations intact. Last unplug releases the
group. All members require a common real-time clock.

## Interrupts

Each I/O CQ created with interrupts enabled gets its vector. After a sweep
that posted to a CQ through the heap, the poller calls `nvme_isr_notify_io()`
once for that CQ:

```text
 nvme_isr_notify_io(cq)                      (poller thread, no BQL)
   |
   +-- cq->virq > 0 (MSI-X under KVM, route added at Create I/O CQ):
   |      event_notifier_set() -> KVM irqfd injects the MSI-X vector
   |
   +-- otherwise: qemu_bh_schedule(cq->irq_bh)      (main loop, BQL)
          nvme_isr_notify_legacy():
            MSI-X enabled  -> msix_notify(vector)
            MSI enabled    -> msi_notify(vector), or hold the bit in
                              irq_status while INTMS masks it
            neither (pin)  -> nvme_irq_update(): assert INTA while any
                              enabled CQ has head != tail and INTMS allows
```

The admin CQ is notified on the vCPU thread through the same legacy path.
MSI-X mask, unmask and pending-bit polling are handled by vector notifiers
(`nvme_vector_mask()`, `nvme_vector_unmask()`, `nvme_vector_poll()`) that move
the irqfd routes.

On the heap path a poller raises at most one interrupt per CQ per sweep.

### Interrupt coalescing

Single completions, inline NoSSD bursts and batched fast completions use
`nvme_ic_account()` in `nvme-io.c`. The first pending entry starts the
timer. An error in any batch remains urgent until the vector is cleared.
`intr.c` owns the notification decision and the deadline lookup used by
both active and parked pollers.

The controller allocates vector state before creating queues. Once the
poller count is known, `nvme_irq_bind_pollers()` assigns every vector a
bit in its owner's deadline bitmap. Queue installation registers the
MSI-X vector and its notification bottom half. Deletion releases the
queue's route and bottom half before unmapping its ring. Outside reset,
a pending interrupt or a remaining I/O queue on that vector triggers a
synchronous notification before the route is removed. The controller
releases the bitmap and vector tables together after queue teardown.

Interrupt Coalescing (Feature 08h) holds the interrupt of an I/O completion
queue's vector until enough entries wait, or until the oldest waits too
long. The threshold THR (0's based entries) and the time TIME (100 us steps)
both must be non-zero, or coalescing is off. The threshold counts per
interrupt vector, so queues that share a vector share one count. Coalescing
Disable in Feature 09h turns it off for one vector.

These are never held: the admin queue, completions with an error, and the
pin. The pin is a level the controller recomputes from the queues, and the
threshold is only a recommendation. `intc_thresh`, `intc_time` and `intc`
set the reset values.

```
 entry posted:  vector pending++; first entry: first_ns = now; error: urgent
 end of a sweep, CQs it posted to:     off, urgent, pending >= THR + 1,
 and every sweep, vectors in its share: or now - first_ns >= TIME x 100 us
                                          --> interrupt, pending = 0
 Set Features 08h or 09h: pause the pollers, send what is held, apply
```

Each vector is checked for its time by one poller. A CQ head doorbell write
that leaves entries behind still interrupts at once, which the spec allows,
and it clears the vector's count. With Feature 08h at 0h nothing is counted.

A Set Features 08h or 09h, and the delete of a queue whose vector holds
entries or carries other queues, signal the vector at once on the thread
that holds the BQL. They do not use the queue's bottom half or eventfd,
which a delete would close. A controller reset sends nothing. The rule
is that an interrupt may come early but is never lost. One extra interrupt
can follow when an admin completion on vector 0 races a poller that has
just posted an I/O entry; the host then finds no new entry.

## Quiescing the data plane

Admin commands, controller reset and some features must change state the
pollers and the FTL thread read without locks. `nvme_pause_pollers()` waits
until neither is inside a sweep:

```text
 caller (vCPU, BQL)                    poller i                       FTL thread
 dataplane_started = false             in_sweep[i] = true             ftl_in_sweep = true
 smp_mb                                smp_mb                         smp_mb
 wait while any in_sweep[i]            dataplane_started? no:         dataplane_started? no:
   or ftl_in_sweep is true               in_sweep[i] = false, back off  ftl_in_sweep = false, skip
 ... change queues or namespaces ...   ... sweep ...                  ... one burst ...
 nvme_resume_pollers():                smp_mb                         ftl_in_sweep = false
   dataplane_started = true            in_sweep[i] = false
```

Either the caller sees a sweep in progress and waits for it, or the thread
sees the cleared flag and backs off. With shared namespaces
(`femu-subsys,ns_mgmt=on`) the pause covers every controller in the
subsystem, and a nested pause does not resume its caller's work.

## Teardown

`femu_exit()` runs when the device is unplugged (`device_del`). QEMU does not
call it when the process exits. It stops the threads before freeing anything
they read:

1. Set `poller_stopping` and join every poller. Pollers go first because they
   feed the FTL thread.
2. Set `ftl_stopping` and join the FTL thread.
3. Close the Persistent Event Log, detach a linked CXL medium.
4. Run each distinct mode's `exit` hook once (not for a controller on a
   shared subsystem's storage).
5. `nvme_clear_ctrl(shutdown)`, then free the rings, heaps and per-poller
   arrays, the AER bottom half and the memory backend (unless it is shared or
   lent by a CXL medium).

## Commands, namespaces and modes

### Dispatch into modes

A mode is a constant `FemuExtCtrlOps` table (`hw/femu/femu-ext-ops.h`):

| Hook | Called from | For |
| --- | --- | --- |
| `init` | realize, once per namespace of that mode, and Namespace Management create | build the mode's state for the namespace |
| `init_ctrl_name` | realize, only with `ns_mgmt` (otherwise each mode's `init` sets the name); only a namespace of the controller's `femu_mode` names it, and the controller's own table names it when no namespace does | Identify model number and serial |
| `start_ctrl` | controller enable, once per distinct mode | refuse settings the mode cannot serve; derive values from CC |
| `io_cmd` | poller, or the FTL thread with `power_loss`, for opcodes the frontend does not handle | the mode's I/O commands |
| `admin_cmd`, `admin_cmd_cqe` | vCPU, for admin opcodes the frontend does not handle | mode admin commands, such as the Open-Channel commands, BBSSD 0xEF and the CSD commands |
| `get_log` | vCPU, for log ids the frontend does not handle | OC 2.0 chunk information, the ZNS Changed Zone List |
| `exit`, `ns_exit` | teardown, namespace deletion | free the mode's state |

`nvme_register_extensions()` copies the table of the controller's
`femu_mode`, and `nvme_register_extensions_ns()` gives each namespace a copy of
the table of its own mode, so I/O dispatches on the namespace, not the controller.
Admin commands go to the controller's table. Get Log Page uses the named
namespace's `get_log` when that table has one, and returns its status. Only
when it has none does the controller's table answer. The
[extension interface](../development/extension-interface.md) gives the rules
of each hook.

### Admin report transfers

Get Log Page decodes the zero-based dword count into a 64-bit byte
length before checking the transfer limit. A short page can end after
the first PRP while the requested buffer spans three or more pages.
In that case PRP2 still points to a list. `nvme_log_transfer()` keeps
the requested length separate from the bytes the handler returns.
Pages that specify zero padding use the mapped fill path instead.

Get LBA Status resolves the full PRP list before scanning the namespace.
It writes 16-byte descriptors in 4 KiB batches, zeroes unused space,
then writes the count and completion flag. The PRP mapping grows with
the transfer size. Descriptor scratch space stays fixed. If DMA fails,
the command reports failure and earlier batches can remain in host
memory.

### Capability registry

`hw/femu/nvme-caps.c` is the one place that says what the controller
handles. `nvme_admin_effects()` and `nvme_io_effects()` return the Commands
Supported and Effects entry of an admin opcode, or of an I/O opcode in one
command set, and zero for an opcode that is not handled.
`nvme_log_support()` returns the Supported Log Pages entry of a log id in one
command set.

An I/O opcode's entry for a command set is what the namespaces of that set
handle between them (`nvme_ns_io_effects()` for one namespace): Flush, the
optional commands and I/O Management, which `nvme_io_cmd()` serves itself,
and then the mode's own table, so log 05h lists the Open-Channel vector
commands, the CSD commands and the key value commands of the modes present,
and leaves Read and Write out for Open-Channel 1.2, which refuses them. A
command set with no namespace reports what a namespace of it would handle.
The admin entries add the commands of the controller's mode: BBSSD 0xEF, the
Open-Channel and CSD admin commands. `nvme_caps_id_ctrl()` fills OACS, ONCS, OCFS, LPA and SANICAP
from those three each time Identify Controller is answered. LPA bit 5 stays
clear: setting it would oblige a Command Scope in every log 05h entry, and
Linux warns about any I/O entry bit beyond CSUPP and LBCC as an unusual
effect.

Identify CNS 06h reports the version of each command set: NVM 1.1 in bytes
23:20 (CSI 00h) and ZNS 1.2 in bytes 35:32 (CSI 02h). The NVM structure also
sets AOCS bit 0, as Get LBA Status serves action type 02h. KV reports 1.3,
and SLM and CP 1.2. An Open-Channel controller keeps its 1.4 replies: the
NVM and ZNS VER fields and AOCS stay 0, and CSI 01h still reports KV 1.3.

Logs 05h and 00h are built from the same functions, and `nvme_io_cmd()` runs
an optional NVM command (Compare, Dataset Management, Write Zeroes, Copy,
Verify, Write Uncorrectable) only where `nvme_io_effects()` lists it for the
namespace's command set. Features follow the same rule through
`nvme_fid_supported()`, which Get Features, Set Features and log 12h share.

The `caps-*` qtests check the registry against dispatch. Vendor command 0xEE
answers Invalid Command Opcode outside Open-Channel, as any unlisted admin
opcode does. I/O Management Send and Receive answer Invalid Command
Opcode where log 05h does not list them: without FDP, and on namespaces of
other command sets. Two differences are outside the test's reach. Get
Features serves the Select field while ONCS bit 4 is clear. CNS 1Ch always
lists the NVM, zoned and key value sets.

### Namespace routing

`nvme_ns()` maps an NSID to a namespace that is both allocated and attached
to this controller. NSIDs run from 1 to `namespaces` (or to 256 with
Namespace Management). An unknown NSID fails with Invalid Namespace, and with
Namespace Management an unallocated or detached NSID within range fails with
Invalid Field. A Flush to every namespace (NSID FFFFFFFFh) is refused, which
Identify reports as Flush Behavior 10b.

The FTL thread routes each request by its namespace: a namespace borrowed
from a linked CXL medium goes to the medium's FTL; with `power_loss=on` the
command is first executed; then ZNS namespaces go to `zns_ftl_process_req()`,
BBSSD and CSD namespaces to `bb_ftl_process_req()`, and others charge
nothing. One FTL thread serves all of them, and it exists only
when a namespace needs it. With shared namespaces, the subsystem's `ns_lock`
is held around command execution and FTL processing.
[namespaces.md](namespaces.md) covers sizing, per-namespace modes and
Namespace Management.

### Log pages and features at a glance

| Log page | Id | Notes |
| --- | --- | --- |
| Supported Log Pages | 00h | lists the ids the controller advertises (04h only with Namespace Management) |
| Error Information | 01h | newest `elpe` + 1 entries; each names the command set (byte 30) and opcode (byte 31) of its command, and every entry, an empty one too, has Log Page Version 1h (byte 63); Open-Channel entries keep the 1.4 layout |
| SMART / Health | 02h | host totals from the pollers, media wear, `temperature` |
| Firmware Slot | 03h | slot 1 read-only; with `fw_slots` above 1, AFI shows the running slot and the slot for the next reset, and FRS2 to FRS7 the committed images; a read without RAE clears the Firmware Activation Starting notice |
| Changed Namespace List | 04h | namespaces whose attributes changed |
| Commands Supported and Effects | 05h | per command set (NVM, zoned, KV) |
| Device Self-test | 06h | tests complete at once |
| Telemetry Host / Controller | 07h, 08h | 07h: header plus the C0h counters captured by the last Create; 08h: the counters captured when a SMART warning, the temperature condition or thermal protection begins, kept until a read without RAE (header only with `ocp=on`) |
| Endurance Group | 09h | with `femu-subsys`; Identify reports the group (CTRATT bit 4, ENDGIDMAX, ENDGID, and the Endurance Group List, CNS 19h) with it |
| Predictable Latency Per NVM Set, Event Aggregate | 0Ah, 0Bh | with `plm=on`; see [NVM Sets](#nvm-sets-plm) |
| Asymmetric Namespace Access | 0Ch | with `ana=on`: one group per namespace; the state comes from the runtime property `ana-state`; RGO leaves out the namespace lists |
| Persistent Event | 0Dh | kept in `pel_file` if set |
| OCP Hardware Component | C6h | with `ocp=on`: the emulated controller, NAND, DRAM, PMIC and board, then the serial number, the country of origin (not available), the hardware revision and the born-on date, the day the device was realized |
| OCP Latency Monitor | C3h | with `ocp=on`: 512 bytes, version 0005h, configured by Feature C5h; bytes 512 to 4095 read as zeros |
| OCP SMART / Health Extended, Error Recovery | C0h, C1h | with `ocp=on`: OCP 2.7 layouts at UUID index 0 and 1 (CNS 17h lists the OCP UUID, then the FEMU UUID `2ff92965-47be-4ce0-923d-649d30079203`); the FEMU counters at C0h, UUID index 2. Fields FEMU does not model are 0, capacitor health is FFFFh (no PLP) |
| Rotational Media Information | 16h | with `femu-subsys,rotational=on`: one actuator, one spinup and one load per QEMU run; Spinup Control (Feature 1Ah) is fixed off |
| LBA Status Information | 0Eh | one element per attached namespace with tracked blocks; see [LBA Status Information](#lba-status-information-log-0eh) |
| Feature Identifiers Supported and Effects | 12h | built from the check Get and Set Features use; per command set (CSI) when CC.CSS is 110b |
| NVMe-MI Commands Supported and Effects | 13h | all zero: no NVMe-MI Send or Receive |
| Command and Feature Lockdown | 14h | with `lockdown=on`: what the Lockdown command (24h) can prohibit, and what the admin queue refuses now; no Management Endpoint, so Contents 10b is Invalid Field |
| FDP Configurations, RUH Usage, Statistics, Events | 20h-23h | with FDP |
| Reservation Notification | 80h | with `reservations=on`: the oldest notice of the queue (32 pages), which a successful read removes. Failed transfers leave the notice queued. An empty queue reads as zeroes |
| Sanitize Status | 81h | SPROG while a background sanitize (`sanitize_ms`) runs, estimated times, and a read without RAE clears Sanitize Operation Completed |
| Changed Zone List | BFh | ZNS, from the mode |
| Chunk Information | CAh | Open-Channel 2.0, from the mode |
| FEMU media counters | C0h | WAF and FTL counters |

`nvme_log_csi()` gives the command set of a Get Log Page. It is CDW14.CSI
when CC.CSS is 110b, and NVM when CC.CSS is 000b (Base 2.3, Figure 205).
Get Log Page refuses an id that log 00h does not list for that command
set with Invalid Log Page. So the Changed Zone List (BFh) answers only for
the zoned set, and the Open-Channel 2.0 Chunk Information (CAh) only for
NVM. When CC.CSS selects by CSI, logs 00h, 05h, 12h and BFh refuse an
unknown CSI with I/O Command Set Not Supported.
With FDP off there is no FDP capability, so the FDP pages are neither
listed nor answered.

Get and Set Features answer Arbitration (01h), Power Management (02h, one
power state, or four with `power_states=on`, which adds Autonomous Power
State Transition, 0Ch), LBA Range Type (03h), Temperature Threshold (04h), Error
Recovery (05h), Volatile Write Cache (06h, only with `vwc=1`), Number of
Queues (07h), Interrupt Coalescing (08h), Interrupt Vector Configuration
(09h), Write Atomicity (0Ah), Asynchronous Event Configuration (0Bh),
Timestamp (0Eh), Read Recovery Level (12h, only with `rrl=on`; see
[NVM Sets](#nvm-sets-plm) for its NVMSETID), Predictable Latency Mode
Config and Window (13h, 14h, only with `plm=on`), LBA
Status Information Attributes (15h, NVM and ZNS), Host Behavior Support
(16h), Command Set Profile (19h), FDP (1Dh, 1Eh, only with FDP on), Key
Value Configuration (20h, only with a KV namespace) and Software Progress
Marker (80h). Any other identifier, or one of these without what it needs,
fails with Invalid Field in Command, and log 12h lists exactly the
identifiers that answer.

LBA Status Information Attributes (NVM 1.2, 4.1.3.5) return LSIPI in bits
31:16 and LSIRI in bits 15:0, both in 100 ms units. LSIPI is fixed at 10
(1 s). A Set takes LSIRI from bits 15:0; a value below 10 becomes 10, the
closest supported value. The feature is not saveable, and a controller
reset sets LSIRI back to 10.

### LBA Status Information (log 0Eh)

The tracked blocks are the uncorrectable map of each namespace. Write
Uncorrectable sets them. A write, a Write Zeroes, a Format or a Sanitize
clears them.

The log has one element for each attached
namespace with a tracked block. An element lists the runs as LBA Range
Descriptors with RATYPE 11h. A run longer than 2^32 blocks takes several
descriptors. More than 256 descriptors give NLRD FFFFFFFFh and no list.
ESTULB is the sum of the tracked blocks, and saturates at FFFFFFFEh.

```
 first read after a clear --> capture (pollers paused): page S, gen G_S
 read OK, any RAE          --> R = what S listed, G_R = G_S
 RAE=1                     --> S stays: later reads return the same bytes
 RAE=0                     --> S goes: the next read captures again
 gen with no S             = max(G_pub, G_R + 1 if a tracked block is
                             not in R)       G_pub: highest gen given out
```

- LSGC (Figure 109) steps only when the page lists a block that the last
  host read did not list. A repair alone, or a repeat Write Uncorrectable
  of a listed block, does not step it.
- Take an element that the last read gave with FFFFFFFFh descriptors.
  The next page is new when it lists descriptors, or when a block was
  added since. Figure 109 compares descriptors only; this is the FEMU rule for
  an element with none.
- A failed transfer or a bad offset changes nothing. A controller reset
  drops the held page and keeps R, so the same blocks do not step LSGC
  again.

The alert is an AER of type Notice, information 05h, log 0Eh (AEC bit 13,
OAES bit 13). FEMU sends it when the generation is above the last one it
announced:

```
 new block --> wait: LSIRI after the last clear --> scan (at most 1 per 100 ms)
           --> queue Notice 05h --> AER --> capture S, check its gen --> post
 component failure --> no LSIRI wait (also with no tracked blocks)
 posted --> no more 05h until a read with RAE=0 clears it
```

- The page is captured when the alert is posted, so the alert and the
  page agree. A block added after that waits for the next alert.
- A full event queue refuses the alert. It goes in when an event leaves
  the queue. AEC bit 13 off drops a queued alert.
- A controller reset keeps the generation the host was told. An alert the
  host did not read is sent again, one LSIRI after the next enable; a
  cleared one is not.
- `persist_file` keeps the generations, the last alert, a pending
  component failure, and the last host read. A restart then acts as a
  reset: an alert the host did not read comes back one LSIRI after the
  enable.
- Format and Sanitize clear the blocks with no LSGC step. After a Format
  to the same LBA size, the last host read still covers its blocks; after
  a new LBA size it covers none. A namespace created again with the same
  NSID is a new namespace for LSGC.
- LSGC is 16 bits and wraps from FFFFh to 0.

With `power_states=on` and `power_limit=on`, Power Limit (23h, Base 2.3
8.1.18.6) takes a limit in CDW13 (PLS 01b or 10b, PLV). The states whose
MP is above it are prohibited. MP falls with the state number, so these
are always the first states; the rest are renumbered from 0.

```text
 ps_max_watts 15:  PS0 15 W   PS1 9 W   PS2 5.25 W   PS3 0.05 W (non-op)
 limit             prohibited    host PS0..   NPSS
 none, >= 15 W     none          PS0          3
 9 to 14.99 W      PS0           PS1          2
 5.25 to 8.99 W    PS0, PS1      PS2          1
 below 5.25 W      Invalid Power Limit (0x13e); nothing changes
```

- Identify reports CTRATT bit 20, MUPS 10b and MUP (the MP of PS0
  without a limit). PSD slots past NPSS read 0, and the relative ranks
  are renumbered with the states.
- The controller stays in the state it is in. A limit that prohibits it
  moves the controller to the new PS0. A wake from PS3 goes to the last
  operational state, or to the new PS0 if that state is prohibited.
- The APST table is renumbered too. When the limit first comes, FEMU
  keeps the table; a higher limit or none brings it back, cut again for
  the states that stay prohibited (8.1.18.6.2).
- 23h is saveable (ONCS bit 4 set). The default is PLS 10b, PLV 0 (no
  limit). A reset and a power cut take the saved value; it lives in
  memory, so `persist_file` is refused.
- The MP figures are nominal. The limit restricts the states; it does
  not cap the energy that the thermal model and log 25h count.
- Not with `ocp=on`: OCP 2.7 NVMe-OPT-21 forbids 23h, and
  `power_states` is refused with `ocp` already.

With `ns_wp=on`, Namespace Write Protection (84h, Base 2.3 8.1.17) takes
the No Write Protect (0) and Write Protect (1) states of a namespace, or
of all for NSID FFFFFFFFh. The other two states need an RPMB, which FEMU
does not have, so they fail with Feature Not Changeable.

```text
 Set 84h, WPS 1: refuse new writes --> wait for fetched requests to reach
   the FTL (1 s at most, else Command Interrupted, state unchanged)
   --> destage the namespace's write buffer --> release its Streams
 I/O to a protected namespace (Figure 671):
   Read, Compare, Verify, Reservations, DSM without AD   as before
   Flush                                                 success, no effect
   Write, Write Zeroes, Write Uncorrectable, DSM with AD,
   Copy into it, I/O Management, others                  20h
 Admin: Format NVM or Sanitize that covers it, Get LBA Status on it,
   Streams Allocate Resources on it                      20h
```

- Identify reports NWPC bit 0, and NSATTR bit 0 (CWP) for a protected
  namespace in CNS 00h and 08h. SMART does not report the media as
  read-only.
- A reset and a power cut keep the state. Default and Saved read the
  current state, since the spec gives 84h no default.
- A Copy from a protected namespace into another one works.
- bbssd and NoSSD namespaces only. Not with FDP (its namespaces share
  one write buffer), `ns_mgmt`, shared namespaces, `cxl_ssd` or
  `persist_file`.
- Logs 12h and 05h report NCC and NIC for 84h and Set Features: one
  Set can change CWP of several namespaces.

With `sanitize_ops=on` and `sanitize_ns=on`, Sanitize Namespace (8Ch,
Base 2.3 5.2.23) runs a Crypto Erase of one namespace. One runs at a
time (MNSOIP 1).

```text
 8Ch, NSID n, SANACT 100b, dataplane paused:
   refuse n's new commands --> mark n's queued commands and retire its
   unfinished ones (each completes with 2Ch) --> erase n: backend slice,
   metadata, bitmaps, FTL mappings, buffered pages --> SOS 010b
 sanitize_ms later, or at once: SOS 001b, NDE --> event (log 81h, NSID)
 while it runs: I/O to n but Flush, a Copy from n, Format of n or of
   all, Get LBA Status of n --> Sanitize Namespace In Progress (2Ch)
```

- The buffered pages are dropped, not written back, so the operation
  cannot fail. Work that finished before the start keeps its status.
- NDE clears before a write moves data, so a write that fails part way
  also clears it.
- Log 81h with NSID n reports that namespace: its SOS, NDE (bit 10),
  the subsystem's GDE, STNSID n. NSID 0 or FFFFFFFFh reports the
  subsystem, with MNSOIP 1.
- A second namespace sanitize fails with SCT 1, SC 12h (Figure 392;
  Figure 103 lists 3Ch for the same status). A Sanitize (84h) fails with
  2Ch while one runs, and 8Ch fails with 1Dh during a Sanitize.
- NDE is set for a new namespace and by a sanitize, and cleared by a
  write. The state lives in memory: `persist_file` is refused.
- Admin commands while it runs (Figures 144 and 145) fail with 2Ch:
  Firmware Commit and Download and Lockdown always; Device Self-test
  and the Directives for n or for all; Get Log Page for n, except log
  81h; Get or Set Features of a namespace-scoped feature for n, and Set
  for all.
- Log 7Fh lists NSIDs: NLT 0 the namespaces in progress, NLT 1 the idle
  ones with NDE set. GENCTR counts every change of either list.
- Not with a femu-subsys, `ns_mgmt` or `cxl_ssd`; bbssd and NoSSD only.

With `cancel=on`, Cancel (I/O 18h, Base 2.3 7.1) aborts commands of its
own submission queue: one by CID (ACODE 00b) or all of a namespace
(ACODE 01b, NSID FFFFFFFFh for all). Dword 0 of its completion holds
CEDA (bits 31:16) and CMDA (bits 15:0).

```text
 poller: fetch 18h --> field checks --> fail: CQE without the FTL
                                    --> pass: held for a bottom half
 bottom half, dataplane paused, on the poller that owns the queue:
   past the FTL step (return ring, pq, backlog), or a held Cancel
     --> Command Abort Requested now; CMDA + 1
   before the FTL step (to_ftl)
     --> the step runs, then Command Abort Requested; CEDA + 1
   Cancel CQE
```

- A command past its FTL step has moved its data and changed the
  mapping, so only its CQE is left: the abort leaves no effect after the
  Cancel completes (5.2.1.1). A command that already failed keeps its
  status.
- A single cancel finds the CID first. If that command names another
  namespace, the Cancel fails with Invalid Field and changes nothing. A
  CID that is not found gives CEDA 0 and CMDA 0. The Cancel's own CID
  gives status 184h.
- A held Cancel can be aborted; a Cancel that ran keeps its effects.
- A namespace retirement (sanitize, detach, delete) wins over a deferred
  abort, so CEDA counts the commands eligible for one.
- Needs `mapping=page`. Not with `buffer_size`, `cxl_ssd`, `ocp`,
  `power_loss` or a femu-subsys: each leaves work after the FTL step, or
  more than one controller.

With `ocp=on` the OCP 2.7 features answer through UUID index 0 or 1 (OCP
4.15). C5h configures the latency monitor, C7h selects a DSSD power state
and C9h configures the DSSD events. C6h, C8h and CAh hold one value each,
with a current, default and saved value. C2h exists with DP-CFG-6 A
only, and picks what a failed PLP does (`plp=on`, see
[FTL](ftl.md#power-loss-protection-plp)). C6h sets how often the PLP
check runs. FEMU models no idle mode. DP-CFG-13 prohibits CBh, so it
fails.

```text
 FID  name                         CDW11 bits  default  note
 C2h  PLP failure mode             31:30       01b      ROM; 10b WTM, 11b normal
 C3h  clear PCIe error counters    31          -        not saveable; reads 0
 C6h  PLP health check interval    31:16       0        minutes; 15 with plp
 C8h  telemetry profile            7:0         0        saved without SV
 CAh  idle wake up time            15:0        0        ms
```

The NVM subsystem features (C0h, C6h, C7h, C8h, CAh) take NSID 0 or
FFFFFFFFh only.

C0h is OCP Event Injection (4.15.3). FEMU supports one event type, 0016h
NAND Die Offline, on a controller with a bbssd or CSD namespace; any other
type fails with Invalid Field. The entry takes NRTDE, the number of
Read commands that complete before the event, with any status. NUME 0 clears the event, and
Get Features returns NUME 1 while the event waits. The event is not
saveable, and `simulate-power-loss` clears it. See
[Die parity](nand-timing.md#die-parity) for its effect.

With `hmb_mb` (bbssd, `mapping=dftl`), the controller is DRAM-less and
asks for a Host Memory Buffer: Identify reports HMPRE and HMMIN as
`hmb_mb` in 4 KiB pages, and HMMAXD as 4096 descriptors. `hmb_mb` must
hold the whole mapping table, 8 bytes per page. Set Features 0Dh with EHM
checks the descriptor list (MPS-aligned entries whose sizes add up to
HSIZE, HSIZE at least HMMIN; entries of size 0 are skipped) and refuses a
second enable with Command Sequence Error. While the
buffer is enabled the mapping table lives there: a lookup costs `hmb_ns`
and writes move no translation page. A disable, a Controller Level Reset
or a system reset returns the lookups to the DFTL cache. FEMU stores
nothing in the buffer.

When the buffer goes off, the controller owns the table again. Each
translation page whose mappings changed while it was on goes dirty in the
cache, or pending if the cache does not hold it. The next request writes
the pending ones, as for any other change.

```text
 lookup, HMB off: CMT hit, or a translation page read from flash on a miss
 lookup, HMB on:  hmb_ns (PCIe round trip), no flash read
 HMB on --> off:  TPs changed under the HMB --> dirty (cached) or pending
```

With `ocp=on` the PCIe function also has Function Level Reset (OCP PCI-6),
Advanced Error Reporting (PCI-26) and the Device Serial Number (PCI-25).
The serial number is a 64-bit FNV-1a hash of `serial`. An FLR, or a
system reset, is a Controller Level Reset that also clears CC, CSTS, AQA,
ASQ, ACQ and the interrupt mask. Without `ocp` none of this is there, and
a system reset leaves the controller as it was.

```text
 config space   80h PCIe capability (DEVCAP.FLR with ocp)
                100h AER (48h bytes)  -->  148h Device Serial Number
```
Only the FDP features report a saved value: FDP Mode is fixed at realize,
FDP Events can be changed at run time. A controller reset
(`nvme_reset_features()`) restores Arbitration, Power Management, the
temperature thresholds, Volatile Write Cache, Number of Queues, Interrupt
Coalescing, Interrupt Vector Configuration, Write Atomicity, Asynchronous
Event Configuration, Host Behavior Support and each namespace's Error
Recovery; the Software Progress Marker, LBA Range Type data, Key Value
Configuration and FDP event filters keep their values.

### Fused Compare and Write

With `fused_cw=on`, a Compare with FUSE 01b and the Write after it with
FUSE 10b run as one atomic unit (NVM 1.2, 2.1.3.1). FUSES bit 0 is set.
The Write runs only when the Compare matches, and no other command on
the blocks sees a state between the two.

```text
 fetch: both SQEs, checks, both payloads staged.
 run:   lock range; DULBE, uncorrectable, memcmp.
        match:    book the Write (bbssd); copy; mark; unlock.
        no match: Compare 0285h; Write 09h; nothing booked.
```

- A NoSSD pair runs at fetch on the poller. A bbssd pair runs on the FTL
  thread, and the Write starts where the Compare read ends.
- The pair takes two SQEs, two requests and one unit of the Arbitration
  Burst. At most 16 pairs are staged at a time.
- ACWU is the blocks of the largest LBA format that fit in MDTS and in
  1 MiB, minus one. With the defaults it is 127.

| Case | Compare | Write |
| --- | --- | --- |
| FIRST with no SECOND after it, or SECOND alone | 0Ah | 0Ah |
| opcode, NSID, SLBA or NLB differ | 02h | 02h |
| NLB above ACWU | 14h | 09h |
| Compare with FUA | 02h | 09h |
| Compare fails a check or the compare | its status | 09h |
| Write fails a check, Compare passes | Compare's result | its status |

- A Write that fails its checks keeps its status only when its Compare
  succeeds. A Compare that fails gives its Write 09h, also a Write that an
  Abort marked.
- Not with metadata, `x-opal`, `cancel`, `reservations`, `power_loss`,
  `cxl_ssd`, `streams`, `namespace_modes`, a femu-subsys, the host link
  model or `oncs` without Compare. Each of these keeps a second copy of
  block data, ends commands by another path, or times the Write data
  before the media.
- A bbssd pair waits in `to_ftl` until the FTL thread runs it. A Format,
  a Sanitize or a Sanitize Namespace first ends each waiting pair, so no
  staged Write lands after the change. The Compare gets the status of
  that operation and the Write gets 09h. A namespace retirement ends it
  the same way with the retirement status. A deleted SQ drops it with no
  completion. A pair that ran keeps its status.

```text
 to_ftl: [C+W] --FTL--> ran: C, W keep their status
            \--Format-------------> C 84h, W 09h, staging freed
            \--Sanitize (start)---> C 1Dh, W 09h
            \--Sanitize Namespace-> C 2Ch, W 09h
             \--Delete I/O SQ-----> dropped, staging and slot freed
```

- The tests `fused-cw-nossd`, `fused-cw-bbssd` and `fused-cw-refused`
  cover the cases above. `fused-cw-lock` holds a pair in its range lock
  (`x-copy-hold`) and checks that a Write on another poller waits.
  `fused-cw-life` holds the FTL thread and checks Sanitize, Format and SQ
  deletion.

### NVM Sets (`plm`)

Predictable Latency Mode (Base 2.3, 8.1.20) works per NVM Set. A set
belongs to one Endurance Group, and FEMU reports a group only with a
femu-subsys. With `plm=on`, the controller has one NVM Set, NVMSETID 1,
in Endurance Group 1. The set holds the one namespace and its bbssd FTL.

```text
 femu-subsys
   controller (rrl=on, plm=on)
     namespace 1 --> NVM Set 1 --> Endurance Group 1

 Identify Controller   CTRATT bit 2 (NSETS), NSETIDMAX 1
 Identify Namespace    NVMSETID 1: CNS 00h bytes 101:100, CNS 08h 11:10
 Identify CNS 04h      NVM Set List: NUMENT 1 for a start of 0 or 1, else 0
 Feature 12h           NVM Set scope (log 12h bit 22); CDW11 NVMSETID 1 only
```

The one entry of CNS 04h (Figure 334) has these fields:

| Field | Value |
| --- | --- |
| NSETID, ENDGID | 1, 1 |
| R4KRT | one NAND page read plus the channel time of 4 KiB, in 100 ns |
| OWS | NOWS + 1 blocks in bytes with `perf_hints=on`; 0 (not specified) when the namespace has no NOWS hint |
| TNVMSC | the capacity of the namespace, as TNVMCAP |
| UNVMSC | 0: there is no Namespace Management |

Get and Set Features 12h take NSID 0 only. With `plm=on`, an NVMSETID
other than 1 fails with Invalid Field in Command. NVMSETID 0h is reserved
(3.2.2). Without NVM Sets, Feature 12h ignores NVMSETID, as before.
Create I/O Submission Queue ignores its NVMSETID: FEMU has no SQ
Associations.

The `plm` property needs `rrl=on`, because PLM needs Read Recovery
Levels. It also needs a femu-subsys, exactly one namespace and page
mapping. Realize refuses the configurations below. The rrl rule of a
subsystem applies too: the subsystem takes this one controller.

```text
 refused with plm=on   femu_mode other than bbssd, namespace_modes, ns_mgmt,
                       shared namespaces, FDP, ocp, gc_pace, streams,
                       tier_mode, cxl_ssd, power_loss, persist_file
 needed with plm=on    rrl=on, a femu-subsys, namespaces=1, mapping=page
```

#### The windows: features 13h and 14h, logs 0Ah and 0Bh

The host enables Predictable Latency Mode with Feature 13h and then
selects the window with Feature 14h. A Deterministic Window (DTWIN) also
ends on its own when it passes a limit (MVEAT), or when a forced GC
pass is due (DEAT). Identify Controller sets CTRATT bit 5 (PLM) and OAES
bit 12 (PLEAN), and a new log 0Bh entry raises the notice.

```text
 DISABLED (PLMW 000b) --Set 13h LPE=1--> NDWIN (PLMW 010b)
 NDWIN --Set 14h WSEL 001b, held to its deadline--> DTWIN (PLMW 001b)
 DTWIN --Set 14h WSEL 010b, or Set 13h LPE=1--> NDWIN
 DTWIN --a limit passed (MVEAT), or a forced GC pass (DEAT)--> NDWIN
 DTWIN --Format NVM or Sanitize, no event--> NDWIN
 NDWIN, DTWIN --Set 13h LPE=0, or a reset--> DISABLED
```

Format NVM and Sanitize move the set to NDWIN before their drain, with
no ETYP bit, no log 0Bh entry and no AEN: the host asked for the media
work. A background Sanitize does this again when it ends, since the host
may select DTWIN while it runs. Today `sanitize_ms` refuses a femu-subsys,
which plm needs, so that second step finds NDWIN.

The Format and Sanitize drains run only with `power_loss`, which plm
refuses. Without it, the buffered pages are dropped with no GC. A Format
that fails after its start stays in NDWIN: the window moved before any
media work, and the host selects DTWIN again.

| Command | Rule |
| --- | --- |
| Set 13h | CDW11 is NVMSETID 1, CDW12 bit 0 is LPE; the 512-byte data holds ENEV, DTRT, DTWT and DTTT (Figure 423). ENEV bits 13:3, bytes 31:2 and bytes 511:56 must be 0. LPE=1 enters NDWIN, also from DTWIN; LPE=0 disables PLM and keeps the thresholds |
| Get 13h | Dword 0 is LPE, the data the 512-byte structure; Select 1 and 2 give LPE 0 and zeros |
| Set 14h | needs LPE=1; WSEL 001b DTWIN or 010b NDWIN. NDWIN takes effect at once. DTWIN from NDWIN completes at its deadline (below). DTWIN while in DTWIN keeps the window and its start time |
| Get 14h | needs LPE=1; Dword 0 is the window; Select 1 and 2 give NDWIN |
| both | NSID 0 only, CDW11 bits 31:16 reserved, SV=1 is Feature Identifier Not Saveable; log 12h gives NVM Set scope (bit 22). A reset returns both to their defaults (Figure 403); the level of 12h stays |

Log 0Ah takes NVMSETID 1 in LSI (CDW11 bits 31:16) and has 512 bytes; an
offset of 512 or more fails with Invalid Field. It reports PLMW, ETYP, the
limits and the estimates:

| Field | Bytes | Value |
| --- | --- | --- |
| DTWRT, DTWTM | 39:32, 55:48 | `plm_dtwin_reads`, `plm_dtwin_ms` |
| NTWTMH, NTWTML | 63:56, 71:64 | `plm_ndwin_ms`, `plm_ndwin_min_ms` |
| DTWWT | 47:40 | `plm_dtwin_writes`; by default the room of a full NDWIN, in OWS units (a flash page without NOWS): free lines at `plm_ndwin_lines`, less the high mark |
| DTWRE, DTWWE, DTWTE | 151:128 | 0 while disabled. In NDWIN: DTWRT, min(DTWWT, room), DTWTM (after a DEAT, the time the DTWIN had left). In DTWIN: DTWRT, min(DTWWT, the low point of room since the entry), DTWTM less the time in DTWIN |

The room is the writes that fit before forced collection: free lines above
the high mark, plus the free pages of the open line, less the pages the
write buffer holds. Log 0Bh has NUMENT and one entry for set 1 while an
enabled event is pending; bytes past its 10 bytes read as zeros, at any
offset. The rules of the events are those of Figures 223 to 225:

- MVEAT and DEAT always set their ETYP bit; a warning bit needs its ENEV bit.
- A warning fires once per DTWIN, when its estimate falls below its threshold: DTRW for DTWRE below DTRT, DTWW for DTWWE below DTWT, DTTW for DTWTE below DTTT.
- An event whose ENEV bit is set adds the log 0Bh entry.
- A new entry raises an AEN (Notice, information 04h, log 0Bh) when AEC bit 12 is set.
- A read of log 0Ah without RAE that returns ETYP (bytes 3:2) clears the ETYP bits and the entry it reported.
- A read of log 0Bh without RAE ends its Notice; the entry stays.

```text
 FTL thread: limit, excursion or warning
   |
   v
 ETYP bits (+ entry if ENEV) --> entry new and AEC bit 12? --yes--> AEN queue
                                                                     |
 main loop: aer_bh posts the AEN; the Notice type is masked  <-------+
            Get Log 0Bh, no RAE --> mask cleared, a queued notice dropped
            Get Log 0Ah, no RAE --> ETYP and entry cleared
```

The FTL thread may add an entry while a log 0Bh read runs, after the
read copied the data and before it drops the queued notice. The read
then sends the notice again, so the host learns of the entry.

The time warning, like the time limit, needs no request: the idle FTL
thread checks both.

A log read never pauses the data plane. The FTL thread publishes its free
lines, the free pages of the open line and the buffer count under a
seqlock after each request and each idle collection or write-back step.
The window, the start time and the event word
are atomics. Only Set 13h, Set 14h and a reset pause the data plane.

```text
 Set 13h, 14h, reset --> pause --> window, start time, snapshot --> resume
 FTL request or idle step -------> snapshot (seqlock write)
 Get Log 0Ah, 0Bh ---------------> seqlock read + atomic reads, no pause
```

#### The held Set 14h

A Set 14h DTWIN from NDWIN completes at a deadline (design 5.2). With
`plm_ndwin_gc_us=0`, the deadline is the later of two times. One is
`plm_ndwin_min_ms` (NTWTML) after the NDWIN entry. The other is the end
of the media work booked when the command came. Host I/O after the command does not move it.
So the DTWIN starts with no GC work still on the dies.

```text
 Set 14h DTWIN --> deadline = MAX(NDWIN entry + NTWTML, media end now)
                     |past        |future
                     v            v
                   DTWIN, CQE   NO_COMPLETE: cid, sqid, cqid kept; timer
                                NDWIN stays; the FTL starts no background work
                                timer at the deadline, CQ has room --> CQE, DTWIN
```

With paced GC (`plm_ndwin_gc_us` above 0) the hold has no fixed end.
Paced GC goes on in the hold. The timer looks at the FTL once per
millisecond. The main loop reads only values that the FTL thread publishes, with no
pause:

```
 now >= Set 14h arrival + 30 s (hold_cap_ms) -----------> end (cap)
 now < NDWIN entry + NTWTML ----------------------------> wait
 plm_stalled -------------------------------------------> end (stall)
 plm_ready (free >= target, no paced victim) and
   plm_gc_end <= now -----------------------------------> end (done)
 else --------------------------------------------------> wait 1 ms
 end: latched; a later host write cannot undo it
 timer: MIN(MAX(now + 1 ms, NTWTML end), cap)
```

The cap counts from the Set 14h, so it can end the hold before NTWTML
ends. NTWTML stays a separate rule for the other ends.

Only GC bookings set `plm_gc_end` (`ssd_plm_gc_time()`). A host booking
does not end or extend the hold by itself. A GC booking that waits
behind host work on its LUN ends later, and so extends the hold, up to
the cap. `femu_plm_snap()` publishes `plm_ready` with release order
after the GC bookings of the same step.

```
 state   plm_hold   plm_prep
 NDWIN   0          1
 hold    1          1 with paced GC, 0 with plm_ndwin_gc_us=0
 DTWIN   1          0
```

Unlike a held cache disable, the hold does not stop the admin queue: an
AER, a Get Features or a log read still runs. While a 14h is held, the
admin queue fetches a command only with room for two completions. So a
command that ends the hold posts the held CQE first:

| Event while held | The held Set 14h | The new command |
| --- | --- | --- |
| CC.EN 1 to 0, shutdown, reset, unplug | timer stops; no CQE, the queues are gone | n/a |
| Abort, SQID 0, the held CID | CQE Command Abort Requested (07h) | Dword 0 bit 0 clear |
| Cancel | none: Cancel names only commands of its own I/O queue | as usual |
| a second Set 14h | CQE Command Sequence Error (0Ch) | runs as usual |
| Set 13h LPE=0 | CQE Invalid Field in Command | runs as usual |
| Set 13h LPE=1 | CQE Command Sequence Error | runs: a new NDWIN |
| Format NVM, Sanitize | CQE Command Sequence Error | runs as usual |

After a drop, the FTL works as the window says again.

A size-2 admin CQ holds one CQE, so it never has room for two. There the
rule is off, so an Abort still ends the hold:

```text
 admin CQ size > 2: fetch while held only with 2 free slots
                    --> held CQE, then the command's CQE
 admin CQ size 2:   fetch as usual
   Abort, Format, Sanitize --> the command's CQE; the timer posts the
                               held CQE once the host frees the slot
   Set 13h, Set 14h        --> 0Ch for the new command; the hold stays,
                               so the host may send it again
```

#### The DTWIN limits

The FTL thread counts the reads and writes of each DTWIN from its entry.
Reads count in 4 KiB units: Read, Compare, Verify and the source of a
Copy. Writes count in OWS units: Write, Write Zeroes and the target of a
Copy. The bytes add up over the DTWIN and round up to units once, so a
16 KiB read is four reads, and sixteen 4 KiB writes with a 64 KiB OWS
are one write. Write Zeroes counts also with DEAC, as its blocks change.
A failed command, DSM Deallocate and Flush count nothing:

```text
 command done, status success? --no--> no count
        |yes
        v
 rd_bytes += read bytes, wr_bytes += write bytes
 reads  = ceil(rd_bytes / 4 KiB)
 writes = ceil(wr_bytes / OWS)
```

Format and Sanitize publish the log 0Ah snapshot at once, so NDWIN
shows the new room before the next FTL step.

At the end of each request, and in the idle pass, the FTL thread checks
the limits. It leaves DTWIN on its own, with ETYP MVEAT (8.1.20.1):

```text
 request --> count reads, writes --> reads > DTWRT?  --+
 idle pass (no request) ----------> writes > DTWWT? --+--yes--> NDWIN, ETYP MVEAT
                                    time >= DTWTM?  --+
```

The request that passes a limit completes as usual; the exit follows it.
A second Set 14h DTWIN in DTWIN keeps the amounts, so a host cannot renew
the budget without an NDWIN. The estimates of log 0Ah never rise in a
DTWIN: DTWWE keeps the low point of the room, so a deallocate of a
buffered page does not raise it.

#### Work in each window

In DTWIN the FTL thread does the work that host commands need, and holds
the rest. A held item keeps its state, for example a queued read
reclaim line or the wear levelling credit, and runs in the next NDWIN.

| Work | DTWIN | NDWIN |
| --- | --- | --- |
| host commands, Flush, destage of a full write buffer | run | run |
| forced GC at the high mark (`gc_thres_pcent_high`) | exit to NDWIN (DEAT), then run | run |
| background GC at `gc_thres_lines`, idle GC and `maint_idle` | hold | run |
| idle write-back (`buffer_low_pcent`) | hold | run |
| read reclaim, retention refresh, wear levelling | hold | run |
| RAIN rebuild, pad and close of aged open lines | hold | run |
| paced GC, or with `plm_ndwin_gc_us=0` the preparation GC, up to `plm_ndwin_lines` | hold | run |

A forced GC pass in DTWIN is a Deterministic Excursion (DEAT). The
check sits in `do_gc_pass()` for a forced pass, after the victim choice,
so a pass with no victim does no work and ends no DTWIN. Each forced GC
site reaches it: the write path, a buffer
destage, `ssd_gc_until_clear()` and a cache disable. The set leaves
DTWIN first, and the pass then collects as before, so a full device
never blocks a write:

```text
 write --> should_gc_high? --no--> program pages
              |yes
              v
           do_gc(ssd, true) --> do_gc_pass(force) --> victim? --no--> return
                                                        |yes
                                                        +-- DTWIN? --yes--> NDWIN, ETYP DEAT
                                                        v
                                                     reclaim --> program pages
```

DEAT sets its ETYP bit also with ENEV clear; the log 0Bh entry needs
ENEV bit 15 (DTE). A cache disable (Set Features 06h, WCE 0) drains the
write buffer on the main loop with the FTL thread paused. The host
caused that drain, so a forced GC pass in it is a DEAT with its event;
a drain that forces no GC keeps the DTWIN.

```text
 Set 06h WCE 0 --> pause --> drain the buffer --> free lines at the high mark?
                                                   |yes                |no
                                                   v                   v
                                     do_gc_pass(force): DEAT       still DTWIN
```

A failed die (`x-rain-fail`) is a DEAT too: the
failure closes the open lines and starts a rebuild. Read-only media
alone is no excursion, since no GC can run there. After a DEAT, DTWTE
in NDWIN keeps the time the aborted DTWIN had left, so the host can line
the set up with other sets again (8.1.20.1).

With `plm_ndwin_gc_us` above 0, paced GC (`ssd_plm_pace_step()`) takes
the place of background GC, idle GC and the preparation in NDWIN and in
the hold. It runs while fewer free lines than the target are left, or
while `should_gc()` is true, so no band of free lines runs no GC. Idle
collection waits, but the other `maint_idle` work runs. It reuses the victim slot of `gc_pace` (`pace_line`), which
`plm` refuses, so the two never share it. A forced pass finishes that
victim first (`pace_finish()`), which counts as a forced victim:

```
 open a victim (forced choice) if none --> visit LUN l = turn, turn = l + 1
   cursor of l at the end, or LUN l ends past now + H --> idle + 1, next
   the LUN the GC pointer programs next ends past now + H --> pass ends
   else copy one page, idle = 0 --> next
 pass ends: 64 copies, or idle = LUN count
 no copy, victim open --> plm_pace_wake = first LUN end it waited for - H
 victim empty --> erase; no line gained after pgs_per_line victims, or
                  after a victim that copied a whole line --> stalled
```

`ssd_plm_pace_due()` is false before `plm_pace_wake`, so the idle FTL
thread does not call a step that cannot copy on each pass.

A stall also comes from no victim, read-only media, precon break, or a
copy with no room; that victim goes back to the queue. Format,
Sanitize, a reset and Set 13h LPE=0 give the open victim back the same
way (`ssd_plm_pace_release()`).

With `plm_ndwin_gc_us=0`, a preparation GC raises the free lines to
`plm_ndwin_lines` in NDWIN. It runs after a request and in the idle
pass of the FTL thread. A step
starts when the media work of the last step, and of idle GC, has ended;
both share one fence. It uses forced passes, since a background pass
skips a victim with few invalid pages:

```text
 NDWIN, free < plm_ndwin_lines, not stalled, media idle
   |
   v
 f0 = free --> forced pass --> free > f0? --yes--> step done, fence = media end
                  ^               |no
                  |          copied a whole line? --yes--> stalled
                  |               |no
                  +-- at most pgs_per_line passes
                                  |still no gain
                                  v
                               stalled: no step until the host writes
                               or deallocates a line of pages, or Format
```

With one invalid page per victim, a step of `pgs_per_line` passes still
frees a line. A pass that copies as many pages as the newest line holds
and frees none ends the step at once. A fully valid line never enters
the victim queue, so this needs a newest line shorter than the victim,
for example one with a grown bad block. The stall stops the FTL thread
from spinning on a device where no victim can free a line. A retry
needs a line of new host pages or deallocated pages, since fewer pages
cannot give a forced pass a line to free. The count of host pages only
grows: precon and a failed write do not lower it. Write Zeroes with
DEAC counts as a deallocate, a Copy as host pages, and Format or
Sanitize clears the stall.

`plm_ndwin_lines` is at least one line above the high mark. It is at
most the lines in service, less the lines the user data fills when
packed, the open write pointer lines and one spare. By default it is
`gc_thres_lines`, kept in that range. Realize refuses a value out of
range, and refuses `plm` when no value fits.

Figure 249 makes 14h prohibited in the Persistent Event Log of an I/O
controller and 13h optional, so FEMU logs neither. With `plm=off`, every
field above stays as before. CNS 04h, 13h and 14h fail with Invalid Field
in Command, and logs 0Ah and 0Bh fail with Invalid Log Page.

The [Predictable Latency Mode](../features/plm.md) guide shows how to
turn PLM on, drive it with nvme-cli and check it in a guest.

### Asynchronous events

The controller holds up to `aerl` + 1 Asynchronous Event Requests; one more
fails with Asynchronous Event Request Limit Exceeded. An event is queued (at
most 16; more are dropped) and posted by `nvme_process_aers()` from a
main-loop bottom half, because a poller may raise it and must not touch the
admin CQ. A request that arrives while events are queued is matched at once
on the vCPU thread. The
event types and their log pages are listed in
[log pages and counters](../reference/log-pages-and-counters.md#asynchronous-events).

## Parameters

The frontend reads these `-device femu` properties. Their defaults and
ranges are in the generated reference; follow the link of each group.

| Property | Effect on the frontend | Reference |
| --- | --- | --- |
| `queues` | number of I/O queue pairs; sizes BAR0, MSI-X vectors, `sq[]`, `cq[]` and the shadow doorbell page | [queues, pollers and interrupts](../reference/properties.md#queues-pollers-and-interrupts) |
| `entries` | CAP.MQES; the largest queue is `entries` + 1 | same |
| `max_sqes`, `max_cqes` | Identify SQES and CQES; only 64-byte SQEs and 16-byte CQEs are accepted | same |
| `stride` | doorbell spacing, 4 << `stride` bytes; also the shadow doorbell entry size | same |
| `multipoller_enabled`, `poller_ratio` | number of pollers and queue ownership | same |
| `hiops_inline` | NoSSD only: performance option, on by default; set off only when debugging | same |
| `aerl`, `elpe` | held AER limit, Error log length | same |
| `mdts` | largest data transfer per command | same |
| `intc`, `intc_thresh`, `intc_time` | reset values of the coalescing features | same |
| `vid`, `did` | PCI IDs | [controller identity and capabilities](../reference/properties.md#controller-identity-and-capabilities) |
| `cqr` | whether queues must be physically contiguous | same |
| `mpsmin`, `mpsmax` | memory page sizes CC.MPS may choose | same |
| `oacs`, `oncs`, `vwc` | which optional admin and NVM commands are answered | same |
| `sgl` | accept SGL data pointers | same |
| `cmbsz`, `cmbloc` | Controller Memory Buffer on BAR 2 | same |
| `femu_mode`, `namespaces`, `namespace_modes` | which mode tables are installed, NSID range | [mode, capacity and namespaces](../reference/properties.md#mode-capacity-and-namespaces) |
| `ns_mgmt`, `streams`, `power_loss` | admin commands answered; FTL thread applies data with `power_loss` | [namespace management, streams and power loss](../reference/properties.md#namespace-management-streams-and-power-loss) |
| `pcie_bandwidth_mbps`, `pcie_prop_delay_ns`, `fw_cpu_ns` | time added in `nvme_process_cq_cpl()` | [host link and controller firmware](../reference/properties.md#host-link-and-controller-firmware) |
| `subsys` | CNTLID, FDP, shared namespaces | [femu-subsys](../reference/properties.md#femu-subsys-nvme-subsystem) |

Interactions:

- With the defaults (`queues=8`, `stride=0`) BAR0 is 16 KiB. Large `queues`
  or `stride` values grow it; `queues` above 511 with `stride=0` and 4 KiB
  pages leaves Doorbell Buffer Config unusable (the host then rings the
  registers).
- `multipoller_enabled=1` with `poller_ratio=1` starts one poller per queue,
  which needs that many spare host cores.
- The host's CC.MPS must fall within `mpsmin`..`mpsmax`, or enabling the
  controller sets CSTS.CFS.

## Counters

SMART rounds the total bytes transferred up to units of 512,000 bytes.
A successful small KV transfer contributes even when it is shorter than
one sector. Endurance group counters use units of 1,000,000,000 bytes.
Only the detailed FEMU log and its telemetry snapshots scan flash blocks
for the maximum read count. Completion totals include requests that had
to wait for CQ space, counted once when the controller posts the entry.

| Counter | Where kept | How to read it |
| --- | --- | --- |
| Host read and write commands and bytes | `poller_ctr[i]`, counted on the poller after execution, successful commands only, for every mode (the FTL thread counts them with `power_loss`) | SMART log: Host Read/Write Commands, Data Units Read/Written |
| Completions, and completions posted 20 us or more past their due time | `poller_ctr[i]` | BBSSD vendor command 0xEF, CDW10=5, prints both and resets them ([timing model](../concepts/timing-model.md#changing-timing-at-run-time)) |
| Error log entries | `num_errors` | SMART log, Error Information log |

The per-poller counters are padded to separate cache lines so pollers never
share one; readers sum them. Media counters (WAF, GC pages, buffer hits) come
from the FTL, not the frontend; see
[log pages and counters](../reference/log-pages-and-counters.md#vendor-log-page-c0h).

## Validation

The frontend is covered by the qtest suite in
`hw/femu/tests/qtest/`, which drives the controller through its
registers with no guest. Cases that target this chapter include:

| Case | Checks |
| --- | --- |
| `bar0-size` | BAR0 size for the queue count and stride |
| `cc-states` | enable, disable, shutdown and failure transitions of CC and CSTS |
| `doorbell-errors` | invalid doorbell writes raise Error events |
| `io-by-doorbell`, `io-by-shadow-doorbell` | I/O through registers and through Doorbell Buffer Config |
| `dbbuf-too-many-queues` | Doorbell Buffer Config refused when the entries do not fit |
| `intx-shadow-doorbell` | the pin drops with shadow doorbells |
| `queue-mapping` | Create I/O queue refused when the ring cannot be mapped |
| `shared-cq`, `shared-cq-pollers` | SQs that share one CQ, with one and several pollers |
| `shared-cq-wrap-inline`, `shared-cq-wrap-deferred` | two pollers fill one CQ with overlapping command IDs and check phase, spare slot, completion identity and data across wraps |
| `poller-burst`, `poller-burst-per-queue`, `poller-burst-sharded` | full-queue bursts complete exactly once, in their own queue, under each poller layout |
| `cq-full` | completions wait for CQ space |
| `delete-sq-in-flight`, `ns-retire-pollers` | queue and namespace removal with I/O in flight |
| `aer-limit` | the AER limit |
| `abort` | Abort leaves the SQ unwritten, aborts queued admin and I/O commands, and enforces ACL |
| `cc-css` | an unoffered CC.CSS fails the enable |
| `admin-psdt` | admin commands naming SGLs are refused |
| `media-dnr` | Unrecovered Read and Compare Failure set DNR |
| `fid-effects`, `fid-effects-kv`, `fid-effects-fdp` | log 12h agrees with Get Features; log 13h is zero |
| `frmw` | FRMW and the firmware slot log agree |
| `caps-*` (22 configurations: every mode, the optional commands on, off and in pairs, Namespace Management, Streams, PI, FDP, mixed namespace modes) | every admin opcode, every I/O opcode on every namespace and every log id per command set is answered exactly when logs 05h and 00h list it; log 12h agrees with Get Features; OACS, ONCS, OCFS, LPA, SANICAP, VWC, FRMW, SGLS, CNS 1Ch and the Copy limits in Identify Namespace agree with the logs and with what the controller does; ONCS and the Format bit match what the configuration asks for; VS, CAP.CRMS, CRTO and BPCAP match the reported version (2.1, or 1.4 for Open-Channel); CNS 06h reports the version of each command set it offers and AOCS bit 0, CAP.AMS is 0, and LPA bit 5 and every command scope are clear |
| `ns-mgmt-before-identify` | a managed bbssd namespace is addressed correctly before the host reads Identify Controller |
| `v2-refusals` | CC.AMS other than round robin fails the enable; Identify CNS 00h on a KV namespace fails with Invalid I/O Command Set while CNS 08h answers; logs 00h and 05h refuse an unknown CSI; CNS 07h for KV is refused under CC.CSS 000b while CNS 1Ah is not; CNS 1Fh answers an allocated NSID and refuses 0 and FFFFFFFFh |
| `endgrp-reported` | with a subsystem and FDP off, CTRATT bit 4, ENDGIDMAX and the ENDGID of a block and a KV namespace (CNS 08h, and CNS 05h for KV) report the one endurance group; CNS 19h lists group 1 for a start of 0 or 1 and no group for 2 or FFFFh; the FDP pages, FDP Mode and I/O Management are refused |
| `endgrp-list-absent` | without a subsystem, CNS 19h fails with Invalid Field |
| `plm-golden-off` | with `rrl=on`, a subsystem and `plm=off`: CTRATT bits 2 and 5, OAES bit 12, NSETIDMAX and both NVMSETID fields are 0; log 00h LSUPP of 0Ah and 0Bh is 0; CNS 04h fails; Feature 12h keeps subsystem scope and ignores NVMSETID; 13h, 14h, logs 0Ah and 0Bh are refused |
| `plm-identify`, `plm-identify-hints` | with `plm=on`: CTRATT bits 2 and 5, OAES bit 12, NSETIDMAX 1, NVMSETID 1 in CNS 00h and 08h; CNS 04h lists set 1 in group 1 for a start of 0 or 1 and no set from 2; OWS is 0 without a NOWS hint and NOWS + 1 blocks with `perf_hints=on` |
| `plm-rrl` | with `plm=on`: Feature 12h refuses NVMSETID 0 and 7, and CDW11 bits 31:16, and takes 1; a refused Set keeps the level; SEL 3 gives changeable only; log 12h gives it NVM Set scope |
| `plm-refused` | each realize refusal of `plm`, the window limit ranges, `plm_ndwin_lines` out of range, a limit without `plm=on`, and a device with no line above the high mark |
| `plm-nsid` | NSID 1h and FFFFFFFFh on Get and Set 12h, 13h and 14h fail with Invalid Field |
| `plm-config` | the checks of 13h and 14h, the 512-byte round trip, Select 1 to 3, 14h while disabled, 13h LPE=1 from DTWIN, log 12h and 00h entries, CTRATT bit 5 and OAES bit 12 set |
| `plm-lpe0` | 13h LPE=0 in DTWIN disables PLM, keeps the new thresholds and keeps the event until log 0Ah is read; LPE=0 from DISABLED |
| `plm-logs` | log 0Ah limits, estimates, offsets and LSI checks; DTWTE falls and a second 14h DTWIN keeps it; log 0Bh zeros past 10 bytes; RAE; a read without ETYP clears nothing; ETYP with ENEV clear |
| `plm-reset` | a reset in DTWIN with an event: 13h and 14h at defaults, logs empty, the 12h level kept |
| `plm-no-pause` | log 0Ah reads return within 800 ms while idle GC steps sleep 1 s inside the FTL sweep |
| `plm-defer` | DTWIN writes take the free lines under `gc_thres_lines` with no erase or GC copy; idle time in DTWIN runs no idle GC step; NDWIN runs them |
| `plm-ndwin-prep` | with no host I/O, NDWIN raises the free lines to exactly `plm_ndwin_lines`, then runs no more steps; DTWIN runs none |
| `plm-prep-steady` | every victim 94 % valid: the preparation still frees lines, up to the packed bound, then stalls and stops; 15 written pages start no step and no copy, the 16th starts one; the same for 15 and 16 deallocated pages; Format clears the stall |
| `plm-fence` | with `gc_idle_ms` 3000, an idle GC step with no victim moves the shared fence; no preparation step runs before it |
| `plm-reclaim` | a read reclaim queued by `read_reclaim_limit` waits through DTWIN writes and runs on the first NDWIN write |
| `plm-buffer` | idle write-back (`buffer_low_pcent`) writes nothing back in DTWIN and drains to the low mark in NDWIN |
| `plm-excursion` | a full device in DTWIN: the first fill keeps DTWIN; the first forced GC pass moves the set to NDWIN with ETYP DEAT and the log 0Bh entry; every write succeeds; DTWTE keeps what the DTWIN had left; a second DEAT with ENEV clear sets ETYP DEAT and adds no entry |
| `plm-rain` | a failed die in DTWIN with ENEV bit 15: NDWIN, ETYP DEAT, a log 0Bh entry |
| `plm-limits` | `plm_dtwin_reads` 64: a 16 KiB read takes DTWRE down by 4; read 65 leaves DTWIN with MVEAT; with ENEV clear, ETYP has MVEAT and log 0Bh no entry; with EXV, the entry |
| `plm-mveat-writes` | `plm_dtwin_writes` 32: DTWWE falls by one per 4 KiB write, four for 16 KiB, one for Write Zeroes; write 33 leaves DTWIN with MVEAT |
| `plm-dtwwe-min` | with a write buffer, a deallocate raises the room but not DTWWE in DTWIN; NDWIN shows the higher room |
| `plm-counts` | Compare and Verify of 4 pages lower DTWRE by 4; Copy of 4 pages lowers DTWRE and DTWWE by 4; Write Zeroes with DEAC lowers DTWWE by 1; DSM, Flush and a failed Read change nothing |
| `plm-ows` | `perf_hints=on` with a 64 KiB OWS: sixteen 4 KiB writes lower DTWWE by 1, the 17th by 2 |
| `plm-mveat-time` | `plm_dtwin_ms` 300 and no I/O: the idle FTL thread leaves DTWIN after 300 ms and within 800 ms, with MVEAT |
| `plm-warn` | DTRW, DTWW and DTTW each fire once per DTWIN when the estimate falls below the threshold, with their ENEV bit; with ENEV clear, no bit and no entry; DTTW comes from the idle FTL thread |
| `plm-aen` | AEC bit 12 clear: an entry and no AEN; set: an MVEAT exit gives AEN 04h, log 0Bh; no second AEN while the Notice is masked; the log 0Bh read ends it; no AEN while the entry stays; a masked MVEAT exit on the FTL thread gives no AEN |
| `plm-format`, `plm-sanitize` | Format NVM and Sanitize in DTWIN, with every ENEV bit and AEC bit 12: NDWIN after the command, ETYP 0, no log 0Bh entry, no AEN; the FTL runs NDWIN work again |
| `plm-format-buffer` | Format NVM in DTWIN with 40 buffered pages and the free lines at the high mark + 1: NDWIN, ETYP 0, no log 0Bh entry |
| `plm-vwc` | a cache disable in DTWIN that forces no GC keeps DTWIN; one whose drain forces GC at the high mark leaves with ETYP DEAT and the log 0Bh entry |
| `plm-hold` | `plm_ndwin_min_ms` 1000: a Set 14h DTWIN completes after 1000 ms, while a Get 14h behind it answers NDWIN and the FTL holds background work; with 1.5 s programs, a 14h after a write completes when the program ends |
| `plm-hold-reset` | CC.EN 0 while a 14h waits: no CQE after the next enable, past the deadline; the FTL holds nothing |
| `plm-hold-abort` | Abort of the held CID: its CQE 07h comes first, then the Abort with Dword 0 bit 0 clear; NDWIN; no CQE at the old deadline |
| `plm-hold-cancel` | a Cancel that names the held CID fails; the 14h still completes at its deadline and enters DTWIN |
| `plm-hold-second` | a second 14h NDWIN: 0Ch first, then success; a second 14h DTWIN: 0Ch first, and the second is held |
| `plm-hold-lpe0`, `plm-hold-lpe1` | 13h LPE=0: the held 14h gets Invalid Field first, PLM is disabled; LPE=1: 0Ch first, a new NDWIN |
| `plm-hold-format`, `plm-hold-sanitize` | Format or Sanitize: the held 14h gets 0Ch first, then the command succeeds; NDWIN |
| `plm-hold-small-abort`, `plm-hold-small-seq`, `plm-hold-small-full` | admin CQ of 2 entries: an Abort ends the hold, its CQE first, then 07h; a second 14h gets 0Ch and the hold stays to its deadline; a held CQE waits while the CQ is full and posts once the host takes a CQE |
| `plm-hold-room` | admin CQ of 4 with one free slot: an Abort waits in the SQ; once the host takes a CQE, 07h comes first, then the Abort |
| `plm-hold-unplug` | unplug while a 14h waits: QEMU answers past the deadline (liveness only; the sanitizer run checks the timer leak) |
| `plm-pace-wait` | paced GC with H 5 ms: no host read in the NDWIN waits past H + 2 tR + tPROG + tBERS |
| `plm-pace-rate` | 4 x 4 LUNs: paced GC reaches the target within 1.5 times the media time of its copies and erases; every page then reads back, and x-ftl-check finds no lost mapping |
| `plm-pace-hold` | the hold runs paced GC (hold 1, prep 1); its CQE comes with the target met, no open victim and no GC lead; DTWIN writes run no GC |
| `plm-pace-io-hold` | a 1.5 s host program in the hold does not move its end past NTWTML |
| `plm-pace-stall` | no victim: paced GC stalls with no copy, and a Set 14h DTWIN completes at once |
| `plm-pace-cap` | default cap 30 s; with a 1.5 s cap and slow erases the DTWIN starts at the cap, DTWWE below DTWWT |
| `plm-pace-forced` | forced GC finishes the paced victim (a takeover in log C0h) and counts forced victims; every write succeeds, and every page reads back |
| `plm-pace-zero` | `plm_ndwin_gc_us=0`: preparation steps, a lead of 3 ms or more, and prep 0 in the hold |
| `plm-pace-off` | `plm=off`: x-plm-pace refuses, background GC copies at `gc_thres_lines`, the NDWIN record stays zero |
| `plm-pace-reset` | CC.EN 0 with a paced victim open: the victim goes back, and every page reads its last value |
| `plm-pace-churn` | the host writes and deallocates pages under and ahead of the cursors of an open paced victim; GC reaches the target with no stall and no lost mapping |
| `plm-pace-release-lpe`, `-format`, `-gcus` | Set 13h LPE=0, Format NVM or x-plm-gc-us 0 with a paced victim open and the FTL held: no open victim after the command, and every page reads back |
| `plm-pace-maint` | in a paced NDWIN, an idle step still runs the queued read reclaim |
| `plm-pace-cap-min` | `plm_ndwin_min_ms` 8000 and a 1 second cap: the held Set 14h completes at the cap |
| `plm-pace-spin` | while an erase blocks every LUN, steps that copy nothing stay few |
| `plm-pace-band` | `plm_ndwin_lines` 2 under `gc_thres_lines` 3: paced GC raises the free lines past `gc_thres_lines` |
| `plm-gc-record-2pl` | two planes: erases = 2 x victims, and the LUN time counts each multi-plane erase once |
| `plm-aen-race` | 64 log 0Bh reads race an MVEAT exit: each time the log data or the AEN shows the entry (timing dependent) |
| `features-reset`, `features-reset-vwc` | features return to defaults on reset |
| `admin-fuzz`, `io-fuzz` and its variants | structured fuzzing of admin and I/O commands |

Run them all, or one by name, from a build directory
([testing](../guides/testing.md)):

```sh
QTEST_QEMU_BINARY=./qemu-system-x86_64 ./tests/qtest/qos-test -m quick \
    -p /x86_64/pc/i440FX-pcihost/pci-bus-pc/pci-bus/femu/femu-tests/io-by-shadow-doorbell
```

The documentation example above (`frontend-sharded-pollers`) is started by
`check-docs`, which enables the controller and moves one block.

## Limits

- At most 2047 I/O queue pairs (the MSI-X table size), at most 65535 entries
  per queue.
- SQEs are 64 bytes and CQEs 16 bytes; other sizes are refused at realize.
- No NVM Subsystem Reset and no controller memory for PMR. PCIe SR-IOV
  (one PF and up to 64 VFs sharing the PF's media) is opt-in via
  `sriov_max_vfs`; see [SR-IOV](../features/sr-iov.md).
- Interrupt coalescing (Features 08h and 09h) applies only to MSI and MSI-X
  I/O queues. Legacy pin interrupts and the Admin CQ do not coalesce.
- Arbitration is round robin by default (CAP.AMS 0). Each poller sweeps
  its queues in id order and takes at most 2^AB commands from each, AB
  being the Arbitration Burst of feature 01h; AB 7, the reset value, is
  no limit. The queue priority of Create I/O SQ is ignored.
- With `wrr=on` (one poller only), CAP.AMS offers weighted round robin
  with an urgent class, and the host selects it with CC.AMS 001b. Each
  poller pass makes one grant: an urgent queue first, else high, medium
  and low by credits of HPW + 1, MPW + 1 and LPW + 1. A grant takes at
  most 2^AB commands (no limit for AB 7) and at most what the queue held
  when the grant chose it. The poller lists nonempty queues in ID order
  while checking the doorbells. Queues waiting for rate credit stay off
  the list. A full inline CQ releases its reservation so that other queues
  can proceed. Each class starts after its previous
  winner and skips blocked queues without charging them. An idle queue
  that receives a command after its check joins the next sweep. Admin
  commands prevent new grants. A grant already underway can finish.
- A queue can have at most `size` commands outstanding. Each ring of a
  poller holds every request of its queues, and at least 65535.
- The FTL thread takes a request only when the ring to the poller has
  room. A full ring leaves the request on the ring to the FTL thread, so
  the thread holds no request across a pause.
- Abort only reaches commands not yet fetched.
- Latency is a lower bound that depends on poller scheduling.
- The controller is not migratable.

## Extension points

- **A new mode**: write a `FemuExtCtrlOps` table and a `nvme_register_*()`
  function, add the mode to the enum in `hw/femu/nvme.h`, to the
  `femu_mode` bound in `nvme_check_constraints()`, to
  `nvme_mode_from_token()` for `namespace_modes`, to
  `nvme_register_extensions()`, and to `femu_needs_ftl_thread()` and
  `femu_ftl_process_req()` if it charges time on the FTL thread. A mode that
  charges time on the poller adds it to `req->expire_time` in its `io_cmd`.
- **A new I/O command shared by all block modes**: add it to `nvme_io_cmd()`
  and to `nvme_io_effects()` in `hw/femu/nvme-caps.c`.
- **A new admin command, feature or log page**: `nvme_admin_cmd()` and
  `nvme_admin_effects()`; `nvme_set_feature()`, `nvme_get_feature()` and the
  support tables `nvme_feature_support[]` and `nvme_feature_cap[]` (with
  `nvme_fid_supported()` for a feature that needs something else present);
  `nvme_get_log()` and `nvme_log_support()`. An Identify bit that sums up
  commands or pages is derived in `nvme_caps_id_ctrl()`, not set by hand.
- **A new host-side cost**: add it next to the host-link and firmware-CPU
  models in `nvme_process_cq_cpl()`.
- **Anything that changes state the I/O path reads**: wrap it in
  `nvme_pause_pollers()` and `nvme_resume_pollers()`.
- **A new property**: define it in `femu_props[]` in `hw/femu/femu-config.c`,
  describe it in `hw/femu/femu-props.c`, check it in
  `nvme_check_constraints()`, and regenerate the property reference
  ([docs maintenance](../development/docs-maintenance.md)).

## Source map

| File | Functions |
| --- | --- |
| `hw/femu/femu.c` | PCI realization, Identify Controller defaults, mode registration and device removal |
| `hw/femu/femu-config.c` | `femu_config_register()` installs the same ordered property table that `femu_config_clone()` copies for shared storage |
| `hw/femu/femu-mmio.c` | MMIO and doorbells |
| `hw/femu/femu-controller.c` | `nvme_write_bar()`, `nvme_start_ctrl()`, `nvme_clear_ctrl()`, ready and shutdown timers |
| `hw/femu/femu-validate.c`, `hw/femu/femu-subsys.c` | Configuration checks, subsystem state and feature reset |
| `hw/femu/femu-workers.c` | `femu_ftl_thread()`, `femu_needs_ftl_thread()` |
| `hw/femu/femu-dataplane.c` | `nvme_init_poller()`, `nvme_start_dataplane()`, RAM listeners, poller shutdown and ring cleanup |
| `hw/femu/nvme-admin.c` | Admin dispatch, doorbell buffer setup, abort and command completion |
| `hw/femu/admin-namespaces.c` | Namespace management, Format and Get LBA Status |
| `hw/femu/admin-sanitize.c`, `hw/femu/admin-security.c` | Sanitize, Lockdown and security commands |
| `hw/femu/admin-events.c` | Asynchronous events and changed namespace reporting |
| `hw/femu/admin-queues.c` | Submission and completion queue creation and deletion |
| `hw/femu/admin-identify.c`, `hw/femu/admin-features.c`, `hw/femu/admin-logs.c` | Identify, feature capabilities and handlers, Get Log Page routing and log construction |
| `hw/femu/nvme-caps.c` | `nvme_admin_effects()`, `nvme_io_effects()`, `nvme_ns_io_effects()`, `nvme_log_support()`, `nvme_log_csi()`, `nvme_caps_id_ctrl()` |
| `hw/femu/nvme-io.c` | `nvme_poller()`, `nvme_process_sq_io()`, `nvme_update_sq_eventidx()`, `nvme_process_cq_cpl()`, `nvme_post_cqe()` |
| `hw/femu/io-commands.c` | `nvme_io_cmd()`, `nvme_rw()`, optional commands and mode dispatch |
| `hw/femu/nvme-util.c` | `nvme_pause_pollers()`, `nvme_resume_pollers()`, `nvme_cq_read_head()`, `nvme_update_cq_eventidx()`, `nvme_init_sq()`, `nvme_init_cq()` |
| `hw/femu/intr.c` | `nvme_cq_notify()`, `nvme_ic_poll()`, `nvme_ic_earliest_deadline()`, `nvme_isr_notify_io()`, `nvme_isr_notify_admin()`, `nvme_irq_update()`, `nvme_irq_mask_changed()`, `nvme_setup_virq()`, vector notifiers |
| `hw/femu/dma.c` | PRP and SGL mapping, `femu_dma_rw` |
| `hw/femu/lib/rte_ring.c`, `hw/femu/inc/cpl-queue.h` | the rings and the poller completion deadline queue |
| `hw/femu/nvme.h` | `nvme_update_sq_tail()`, `NvmeSQueue`, `NvmeCQueue`, `NvmeRequest`, `FemuCtrl`, `FemuPollerCtr`, register layout |
| `hw/femu/femu-plm.c` | `femu_plm_check()`, `femu_plm_nvmset_list()` (CNS 04h), features 13h and 14h, logs 0Ah and 0Bh, the FTL snapshot, the NDWIN target in `femu_plm_init()`, the DTWIN amounts, limits and warnings in `femu_plm_count()` and `femu_plm_step()`, the AEN in `femu_plm_event()`, the NDWIN of Format and Sanitize in `femu_plm_format()`, the held Set 14h and its drop paths in `femu_plm_hold_post()`, `femu_plm_abort()` and `femu_plm_drop()` |
| `hw/femu/bbssd/ftl-line-gc.c`, `hw/femu/bbssd/bb.c` | `ssd_plm_prep_due()`, `ssd_plm_prep_step()`, `bb_plm_idle()`: the NDWIN preparation GC; `ssd_plm_pace_step()`, `ssd_plm_pace_release()`: paced GC; the DEAT check in `do_gc_pass()` |
| `hw/femu/femu-ext-ops.h` | `FemuExtCtrlOps`, the mode handler table, and its rules |

## Related pages

- [Design overview](README.md)
- [Architecture](../concepts/architecture.md)
- [Timing model](../concepts/timing-model.md)
- [Device property reference](../reference/properties.md)
- [Log pages and counters](../reference/log-pages-and-counters.md)
- [Performance tuning](../guides/performance-tuning.md)
