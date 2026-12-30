# BlackBox SSD (BBSSD)

BlackBox mode (`femu_mode=1`) emulates a conventional NVMe SSD: the device
runs its own flash translation layer (FTL), garbage collection (GC) and NAND
timing, and the guest sees an ordinary block device. Use it to study how a
host workload behaves on a real-looking SSD: latency under GC, write
amplification, the effect of over-provisioning, caches and write buffers.

If you want a drive with no media timing at all, use [NoSSD](nossd.md). If you
want the host to run the FTL, use [OCSSD](ocssd.md) or [ZNS](zns.md).

## Requirements

- Host and guest: see [the mode table](../concepts/choosing-a-mode.md#every-mode-at-a-glance)
  and [requirements.md](../getting-started/requirements.md#kernel-per-mode).
  Any guest kernel with the NVMe driver works.
- Host memory: the whole namespace lives in host DRAM. `run-blackbox.sh`
  creates a 12 GiB device, so it needs about 17 GiB of free RAM
  ([memory planning](../getting-started/requirements.md#memory)).
- Guest tools: `nvme-cli` and `fio`, both in the image from
  `make-guest-image.sh`.

## Launch

From `build-femu/`, with a guest image in place:

<!-- femu-example: blackbox-launcher -->
```bash
./run-blackbox.sh
```

The script prints the `-device` line it builds. It is equivalent to:

<!-- femu-example: blackbox-device -->
```
-device femu,devsz_mb=12288,namespaces=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=256,blks_per_pl=256,pls_per_lun=1,luns_per_ch=8,nchs=8,pg_rd_lat=40000,pg_wr_lat=200000,blk_er_lat=2000000,ch_xfer_lat=0,gc_thres_pcent=75,gc_thres_pcent_high=95
```

To change the geometry or latency, edit the variables at the top of
`run-blackbox.sh`. Its console output goes to `build-femu/log`.

## Configuration

Every property below is listed with its default and range in the
[property reference](../reference/properties.md). This section says which
ones matter for BlackBox and how they interact.

### Capacity and geometry

Properties: [mode and capacity](../reference/properties.md#mode-capacity-and-namespaces),
[NAND geometry](../reference/properties.md#nand-geometry-bbssd-csd-kv).

The NAND geometry is `nchs` channels, each with `luns_per_ch` LUNs, each
with `pls_per_lun` planes of `blks_per_pl` blocks of `pgs_per_blk` pages. A
page is `secs_per_pg` sectors of `secsz` bytes. The raw NAND capacity is
the product of all seven. With the defaults it is 16 GiB
(8 x 8 x 1 x 256 x 256 x 8 x 512 = 17,179,869,184 bytes), and a page is
4 KiB.

The namespace the guest sees is `devsz_mb` MiB, which can be smaller than
the raw NAND. The rest is spare area for GC. FEMU refuses a namespace that
leaves GC no free lines (see [Limits and refusals](#limits-and-refusals)).
A line is one block on every plane of every LUN, so there are `blks_per_pl`
lines.

To state the over-provisioning directly, set `op_pcent`. FEMU then backs the
device with the full raw NAND and exposes `raw / (1 + op_pcent/100)`, and
`devsz_mb` is ignored. This example has 512 MiB of NAND and exposes about
410 MiB:

<!-- femu-example: blackbox-op -->
```
-device femu,femu_mode=1,nchs=2,luns_per_ch=4,blks_per_pl=64,op_pcent=25
```

### NAND timing

Properties: [NAND timing](../reference/properties.md#nand-timing-bbssd-csd-kv).
How the time is computed: [timing model](../concepts/timing-model.md#nand-operations).

- `pg_rd_lat`, `pg_wr_lat` and `blk_er_lat` set flat read, program and erase
  times in nanoseconds.
- `nand_cell_type` (1 SLC, 2 MLC, 3 TLC, 4 QLC) replaces the flat times with
  built-in per-page-type timing:

<!-- femu-example: blackbox-tlc -->
```
-device femu,devsz_mb=1024,femu_mode=1,nand_cell_type=3
```

- `cmd_addr_lat`, `pg_xfer_lat` (or `ch_xfer_lat`) and `status_lat` add a
  shared channel bus. It is modelled only when one of them is non-zero.
- `pe_suspend` and `tsusp_ns` let a read suspend a program or erase on its
  LUN. With `buffer_size`, a Flush waits for the moved programs and holds
  them in place.
- `read_prio` lets a read go ahead of the programs and erases queued on its
  LUN; it waits only for the one that runs.
- `trim_lat_ns` charges each Dataset Management deallocate range.

### Garbage collection

Properties: [garbage collection, mapping and caches](../reference/properties.md#garbage-collection-mapping-and-caches).

Two rules start GC. Each rule compares the free lines with a threshold.

```
 background rule: after each command that reaches the FTL with no error
        |
        v
 free lines <= (1 - gc_thres_pcent / 100) x lines ?  --no-->  no attempt
        | yes
        v
 gc_policy picks one closed line (the victim)
        |
        v
 invalid pages >= 1/8 of its data pages ?  --no-->  no GC in this attempt
        | yes
        v
 copy its valid pages and erase it: one line for each attempt

 forced rule: at the start of a write and before each page it programs
        |
        v
 free lines <= (1 - gc_thres_pcent_high / 100) x lines ?  --no-->  write
        | yes
        v
 collect victims with no 1/8 test, until free lines are above the
 threshold or no victim is left
```

- The background rule starts when the share of lines in use reaches
  `gc_thres_pcent` (75). It makes one attempt after each command, reads
  included. It does not wait for idle time.
- The background rule takes a victim only when its invalid pages are at
  least its data pages / 8, rounded down. For 16 data pages the limit is 2.
  For 15 data pages it is 1, so the share can be below 1/8.
- The forced rule runs inside writes from `gc_thres_pcent_high` (95). It
  has no 1/8 test.
- With FDP the two rules are the same. They count free reclaim units in
  each reclaim group.

`gc_thres_base` sets the lines that the two percentages count:

- `raw` counts every line of the NAND, as FEMU always did.
- `spare` counts the spare lines: the lines left once the namespace is
  full. The forced level is at least one line per open write pointer.
- `auto` (the default) is `spare` with `op_pcent` and `raw` without it.
  When the spare is too small for the spare levels, `auto` keeps `raw`.

A device with little spare shows the difference. With `raw`, the forced
level can take nearly all of the spare, and each victim is then nearly
full:

```
 op_pcent=7: 64 lines of 64 MiB, the namespace fills 60, 4 spare lines
 base    forced level            background level        lines for invalid pages
 raw     5 % of 64 = 3           25 % of 64 = 16         4 - 3 - 1 open = 0
 spare   5 % of 4 = 0, floor 1   25 % of 4 = 1, floor 2  4 - 1 - 1 open = 2

 line-level model, uniform 4 KiB random writes:   raw WAF 162   spare WAF 14.6
```

With `gc_thres_base=spare`, realize refuses a namespace that leaves fewer
than 2 spare lines beyond the forced level and the open pointers. `auto`
does not refuse such a namespace. It keeps the raw levels and prints one
warning per namespace with the spare lines and the need. So a device that
realized before `gc_thres_base` existed still realizes. `raw` keeps the
old levels, and with `op_pcent` it warns when fewer than 2 such lines are
left.

```
 auto, op_pcent > 0
   avail >= hi + open + 2 ? --yes--> spare levels
                          \--no---> raw levels + warning --> raw capacity check
 spare: avail < hi + open + 2 --> refused
```

<!-- femu-example: blackbox-gc-thres-base -->
```
-device femu,femu_mode=1,nchs=2,luns_per_ch=4,blks_per_pl=64,op_pcent=25,gc_thres_base=raw
```

The 1/8 test permits a victim that is 7/8 valid. Such a victim costs 7
copies for each page that it frees. Let the data pages of a line be a
multiple of 8. Background reclaim then programs at most 8 pages for each
page that it frees.

A namespace that fills `gc_thres_pcent` of
the lines keeps the device at the background threshold at all times. Each
command then starts an attempt. One measured random overwrite workload of
this kind gave a WAF of 7.76.

To prevent this, keep the namespace below that share of the lines. A higher
`gc_thres_pcent` has the same effect. Equal values of the two properties
remove the space between the thresholds. They do not turn off the
background rule. The background attempt comes after the command, and the
last page of a write can take the free count down to the threshold.

`gc_bg_invalid_pcent` replaces the 1/8 test of the background rule. It is
the least percent of invalid pages in a background victim, from 1 to 100.
A victim with no valid page always passes. The default 0 keeps the 1/8
test, and the forced rule does not use the property.

```
 gc_bg_invalid_pcent   background victim must have    copies for each
                                                      freed page, at most
 0 (default)           invalid pages >= pages / 8     7 (pages a multiple
                       (rounded down)                 of 8)
 25                    invalid x 100 >= pages x 25    3
 50                    invalid x 100 >= pages x 50    1
 100                   no valid page                  0
```

<!-- femu-example: blackbox-gc-bg-invalid -->
```
-device femu,devsz_mb=1024,femu_mode=1,gc_bg_invalid_pcent=50
```

With a high value the background rule takes fewer victims. The free lines
then fall to the forced threshold sooner, and the forced rule collects
inside writes.

`gc_policy` picks the victim line:

- `greedy` (the default): the line with the fewest valid pages.
- `random`: a random line among the GC candidates.
- `cost-benefit`: the line with the largest age x (1 - u) / 2u, where u is
  the share of valid pages. Background passes rank only lines that meet
  the invalid-page threshold. Forced passes consider all candidates.
- `fifo`: the oldest closed line.
- `d-choice`: samples 4 candidate lines at random (a line can be drawn
  twice) and takes the one with the fewest valid pages.

`random` and `d-choice` draw from a generator seeded by `gc_seed` (default
0), so the same configuration and workload pick the same victims and give the
same write amplification on every run. Set a different `gc_seed` per run to
vary them.

### Mapping and caches

Properties: [garbage collection, mapping and caches](../reference/properties.md#garbage-collection-mapping-and-caches).

- `mapping`: `page` (default, a full table in DRAM), `dftl` (a cached table
  of `mapping_cache_mb` MiB whose misses cost NAND reads), `hybrid` or `fast`
  (log-block schemes).
- `read_cache_mb` and `cache_evict` add a DRAM read cache. It models timing
  only: a hit costs DRAM time and skips the NAND read, but the cache holds no
  data, so NAND stays the source of truth. `cache_evict` is `clock` (the
  default), `random`, `lru` or `arc` (a scan-resistant 2Q variant, not full
  ARC).

The two log-block schemes follow published designs:

| `mapping` | Model |
| --- | --- |
| `hybrid` | BAST log-block mapping (Kim 2002): one log block per data block, merged when that log block fills or the log pool runs out |
| `fast` | FAST log-block mapping (Lee et al. 2007): a sequential log block plus a shared, fully associative pool for random writes |

Both suit some workloads more than others: sequential overwrites merge
cheaply, random overwrites force full merges. A merge is charged to the NAND
timeline and counted as relocated pages, so it shows in latency and in the
write amplification factor.
- `hot_cold_sep` writes overwrites of mapped pages to separate lines.

### Write buffer and power loss

Properties: [garbage collection, mapping and caches](../reference/properties.md#garbage-collection-mapping-and-caches),
[namespace management, streams and power loss](../reference/properties.md#namespace-management-streams-and-power-loss).

`buffer_size` is the DRAM write buffer capacity in NAND pages, not bytes.
Once the buffer is `buffer_thres_pcent` full, the next write programs a batch
of the least recently written pages. A write the buffer absorbs costs no
NAND time; the cost moves to the write that evicts it. Flush drains the
buffer. Set `vwc=1` so that the guest sees a volatile write cache: Linux
then sends Flush, and the guest can turn the buffer off with feature 06h. A read of a page the buffer
still holds costs no NAND time, and deallocating such a page drops it
instead of writing it out later.

<!-- femu-example: blackbox-buffer -->
```
-device femu,devsz_mb=1024,femu_mode=1,buffer_size=1024,vwc=1
```

`power_loss=on` makes the buffer hold data, and the QOM property
`simulate-power-loss` drops what it holds
([runtime properties](../reference/runtime-properties.md#power-loss-trigger)).

### Wear, retention and errors

Properties: [reliability and wear](../reference/properties.md#reliability-and-wear).

All of these are off by default.

- `ecc_step_ns` and `ecc_retention_sec` make reads of worn or old blocks
  slower.
- `pe_cycles_rated` and `nand_bad_blocks` feed SMART Percentage Used and
  Available Spare.
- Log page C0h counts plane reads, programs and erases. With
  `energy_read_nj`, `energy_prog_nj` and `energy_erase_nj` set from a part's
  datasheet, it also reports their energy in uJ. With `thermal_tau_ms`,
  `thermal_r` and `idle_mw` too, that energy heats a first-order thermal model,
  and the SMART temperature follows it
  ([thermal model](../reference/log-pages-and-counters.md#thermal-model)).
- `wl_spread` turns on static wear levelling. When the lines in service
  differ by more than that many erases, the least worn full line moves into
  the most worn free line, so cold data rests on worn blocks and young blocks
  rejoin the rotation. It runs only when the data write pointer has just
  taken an empty line, which it exchanges for the worn one, so it adds no
  write pointer, and it copies at most a quarter of what the host writes.
- `gc_pace` collects the victim line a few pages per host page written, in
  proportion to its valid pages, instead of in one pass. A write then waits
  for about one copy instead of a whole line. The forced pass stays as the
  last resort. It is refused where `blk_pe_limit` is.
- `gc_copyback` (off by default) moves collected pages on their die, with no
  data on the channel, and works with FDP too. A copyback skips ECC: on a
  real SSD its bit errors are not corrected and can add up. FEMU models no
  bit errors, so only timing changes; pages with extra ECC time and refresh
  moves stay off-chip ([design](../design/ftl.md#copyback-gc_copyback)).
- `age_scale` makes data age faster than wall time for `retention_limit_sec`
  and `ecc_retention_sec`, so a study of months of retention runs in
  minutes. I/O timing and collection order stay as they are.
- `blk_pe_limit` gives each block an erase limit (`blk_pe_spread` varies it
  per block, from `blk_pe_seed`). When a line's erase takes a block to its
  limit, the line leaves service if enough lines remain: the namespace's
  lines, the free lines forced collection keeps, and two more.
- With `eol_read_only` (on by default), the media goes read-only when no
  block can replace a worn-out one. A real SSD does the same at the end of
  its life. Reads go on. The writes in flight at that point finish from the
  reserve lines. The SMART log shows critical warning bit 3 and Available
  Spare 0; see [end of life](../reference/log-pages-and-counters.md#end-of-life).
- In read-only state, Write, Write Zeroes, Write Uncorrectable, Copy and a
  deallocating Dataset Management change nothing. They fail with Attempted
  Write to Read Only Range (182h). Flush and Dataset Management without
  deallocation succeed. Format NVM and Sanitize deallocate the data, and the
  media stays read-only.
- With `eol_read_only=off`, a worn-out block that cannot leave service stays
  in service and sets the SMART reliability warning (critical warning bit
  2). Retirement also needs an open line and a free line then, and wear
  makes no write fail.
- `spare_lines` holds lines back as spare blocks. A worn-out block is first
  replaced by a spare of its plane, when every plane with a worn-out block in
  the line has one. With `eol_read_only`, a pool that cannot replace it is
  the end of life; with it off, the line retires as without spare lines. SMART Available Spare is then the spare blocks the
  emptiest plane has left; without spare lines, it is the lines retirement can
  still take.
- With `blk_pe_limit`, `eol_read_only` (on by default) keeps reserve lines
  erased for the writes in flight at the end of life. Before a write-class
  command changes data, it takes credits for the NAND pages it may program.
  It waits in its queue while the reserve cannot take them. So one command
  needs a bound: `mdts` must be 1 or more. Write Zeroes is limited to MDTS
  (WZSL, with ONCS bit 3 clear). Copy is limited to MDTS (MCL), or to one
  block of the largest LBA format when that is larger.
- With `mapping=dftl`, read-only media opens no new translation page line.
  The reserve stays for the writes in flight. Their mapping changes stay in
  the CMT or pending, in power-loss-protected DRAM.
- The controller raises a SMART asynchronous event each time one of these
  starts, if the host enabled its bit of Asynchronous Event Configuration:

  | Condition | AEC bit | Information |
  | --- | --- | --- |
  | the spare falls below its threshold | 0 | 02h |
  | a block stays in service past its limit while none did | 2 | 00h |
  | the media goes read-only | 3 | 00h |

- The read-only end of life covers bbssd and CSD (the NVM namespace).
- FDP takes `blk_pe_limit` too. A worn-out block retires its reclaim unit
  while the unit's group keeps the units the namespaces and placement
  need. Otherwise the media goes read-only (`eol_read_only`), or the block
  stays in service with critical warning bit 2 (`eol_read_only=off`). Each
  reclaim group then holds its own reserve units, and RUH Update fails
  after the end of life ([FDP wear-out](../design/fdp.md#block-wear-out)).
- ZNS ends the life of a zone with the Read Only and Offline zone states.
  This model does not drive them. KV has no NVM write path. Both refuse
  `blk_pe_limit`.
- With `blk_pe_limit`, SMART Percentage Used counts erases against the sum
  of the blocks' limits. `query-femu` shows retired and spare lines with
  their own states.
- `err_read_unc_ppm` and `err_write_fail_ppm` fail a fixed share of reads or
  writes. The failures come at a fixed period, so a run repeats exactly.
- `read_reclaim_limit` and `retention_limit_sec` rewrite lines that were read
  too often or hold old data. The line is picked on a read and rewritten on a
  following write, so a workload that never writes never triggers it.

This small device wears out after a few thousand writes and then goes
read-only. Its 16 KiB MDTS keeps the reserve at one line:

<!-- femu-example: blackbox-eol -->
```
-device femu,femu_mode=1,devsz_mb=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,blks_per_pl=40,luns_per_ch=2,nchs=2,blk_pe_limit=8,spare_lines=8,mdts=2
```

Both refresh knobs act only when something reads the line. A region nothing
reads is never refreshed: modelling a background media scan would need a
timer that FEMU does not run.

`read_reclaim_limit` is the number of reads a block may take before its line
is refreshed:

<!-- femu-example: blackbox-read-reclaim -->
```
-device femu,devsz_mb=1024,femu_mode=1,read_reclaim_limit=100000
```

The line is chosen on the read but rewritten on the next write, where
relocation already costs something, so a read never waits behind a whole
line. One line is queued at a time and at most one is refreshed per write,
so the rate follows how often the host writes, not how hard it reads. The
cost shows up as write amplification. On a 512 MiB region read six times
over with a low limit, 5 lines were refreshed and 77824 pages relocated, and
the write amplification factor went from 1.000 to 1.542. Lowering the limit
from 500 to 10 moved it only from 1.542 to 1.628. A workload that only reads
never refreshes anything, where a real drive would do it in the background,
so model read-only ageing some other way.

### Host link and controller firmware

Properties: [host link and controller firmware](../reference/properties.md#host-link-and-controller-firmware).

`pcie_bandwidth_mbps`, `pcie_prop_delay_ns` and `fw_cpu_ns` add link and
firmware time to every Read and Write. See the
[timing model](../concepts/timing-model.md#host-link-and-controller-firmware).

### Features on top of BlackBox

- [Flexible Data Placement](../features/fdp.md) (`femu-subsys,fdp=on`).
- [Several namespaces](../features/multi-namespace.md), each with its own FTL.
- [Namespace management, metadata and protection information](../features/ns-management-and-pi.md).
- Streams (`streams=on`), which needs `mapping` `page` or `dftl`.

## Use it from the guest

These commands run inside the guest. From the host, prefix each with
`./run-guest-ssh.sh` as in the [quick start](../getting-started/quick-start.md).

Check the device:

```sh
sudo nvme list
sudo nvme id-ctrl /dev/nvme0 | grep -E '^(mn|sn) '
```

The model is `FEMU BlackBox-SSD Controller` and the serial number starts
with `vSSD`.

Write before you read. A read of a page that was never written costs no
NAND time, so a read benchmark on a fresh device measures nothing. Fill the
range first, then read it:

```sh
sudo fio --name=fill --filename=/dev/nvme0n1 --direct=1 --ioengine=libaio \
    --rw=write --bs=128k --iodepth=16 --size=4G
sudo fio --name=rr --filename=/dev/nvme0n1 --direct=1 --ioengine=libaio \
    --rw=randread --bs=4k --iodepth=1 --size=4G --runtime=30 --time_based
```

With an idle device and queue depth 1, the completion latency (`clat`) is
about `pg_rd_lat` plus guest and poller overhead.

To make GC run, write more than the free lines hold. GC starts when 75% of
the lines are in use, so on the default 16 GiB of NAND that takes about
12 GiB of writes, one pass over the 12 GiB namespace. Random writes over
the namespace several times keep GC busy:

```sh
sudo fio --name=age --filename=/dev/nvme0n1 --direct=1 --ioengine=libaio \
    --rw=randwrite --bs=4k --iodepth=32 --loops=5
```

Read the write amplification factor and media counters from the vendor log
page C0h. The first four bytes are the WAF times 1000, bytes 4 to 7 are
reserved, and the three 8-byte counters from byte 8 are host pages written,
pages GC moved, and host pages programmed. The third counter does not
include the pages that GC moved. The data-page programs of a run are the
total of the second and third counters. Translation, pad and parity pages
are not in either counter:

```sh
sudo nvme get-log /dev/nvme0 --log-id=0xc0 --log-len=512 -b | od -An -t u4 -N 4
sudo nvme get-log /dev/nvme0 --log-id=0xc0 --log-len=512 -b | od -An -t u8 -j 8 -N 24 -w24
```

[log-pages-and-counters.md](../reference/log-pages-and-counters.md#vendor-log-page-c0h)
lists every field. Wear and host totals are in the SMART log:

```sh
sudo nvme smart-log /dev/nvme0
```

The vendor admin command 0xEF switches GC time and the NAND times on or off
while the guest runs, for example to fill a device quickly:

```sh
sudo nvme admin-passthru /dev/nvme0 --opcode=0xef --cdw10=4   # NAND times to 0
sudo nvme admin-passthru /dev/nvme0 --opcode=0xef --cdw10=3   # back to 40 us, 200 us, 2 ms
```

Code 3 restores the built-in times, not the ones on your command line.
Codes 3 and 4 change only the flat times, so they have no effect with
`nand_cell_type` set. The
[timing model](../concepts/timing-model.md#changing-timing-at-run-time) lists
every code.

## Limits and refusals

FEMU checks the configuration at realize and stops QEMU with a message.
The common ones:

| Message | Cause and fix |
| --- | --- |
| `FEMU bbssd: namespace 1 exposes 1024 MiB of the 1024 MiB this geometry has, leaving garbage collection no room; expose at most 960 MiB per namespace (lower devsz_mb, or set op_pcent)` | `devsz_mb` (or the namespace size) does not leave the free lines GC needs. Lower `devsz_mb`, grow the geometry, or set `op_pcent`. |
| `FEMU bbssd: the geometry has only N lines, fewer than the M garbage collection needs free` | `blks_per_pl` is too small for the reserve that `gc_thres_pcent_high`, `hot_cold_sep`, Streams and log-block mapping add up to. |
| `FEMU bbssd: nchs must be greater than 0, got 0` | A geometry property is 0 or negative. The same message names any of them. |
| `FEMU bbssd: a line has N sectors, more than 2147483647; ...` | A line is one block of every plane. Reduce `secs_per_pg`, `pgs_per_blk`, `pls_per_lun`, `luns_per_ch` or `nchs`. To keep the capacity, raise `blks_per_pl` too. |
| `FEMU bbssd: the geometry has N blocks, more than 2147483647; ...` | Reduce `blks_per_pl`, `pls_per_lun`, `luns_per_ch` or `nchs`. To keep the capacity, raise `pgs_per_blk` too. |
| `FEMU bbssd: a page has N bytes, more than 16777216; ...` | `secsz` times `secs_per_pg` is above 16 MiB. |
| `FEMU bbssd: the geometry has more than 72057594037927936 bytes of NAND; ...` | The NAND is above 64 PiB. Reduce `secsz` or a geometry axis. |
| `FEMU bbssd: unknown mapping "x"`, `unknown gc_policy "x"`, `unknown cache_evict "x"; ...` | A misspelled policy name. |

If the host cannot allocate `devsz_mb` (or, with `op_pcent`, the raw NAND)
of memory, QEMU aborts in GLib with `failed to allocate N bytes` and a core
dump.

Reserve per namespace: `(1 - gc_thres_pcent_high/100) * blks_per_pl` lines,
rounded down, plus one for the write pointer, one more with `hot_cold_sep`,
one more with `mapping=hybrid` or `fast`, and `streams.max + 1` with Streams.
The namespace must fit in the remaining lines.

## Verify

1. `sudo nvme list` in the guest shows `/dev/nvme0n1` with model
   `FEMU BlackBox-SSD Controller` and the size you set.
2. After a 4 KiB random write run, the C0h WAF reads 1000 or more and the
   host page counter (byte 8) equals the pages fio wrote.
3. A queue depth 1 random read of written data takes about `pg_rd_lat`.

## Troubleshooting

- **Reads are faster than the configured latency.**
  The range was never written. Unwritten pages have no mapping and cost no
  NAND time. Fill the range first.
- **The WAF stays at 1.000.** GC has not run, or found only lines with no
  valid pages, as after a sequential overwrite. GC starts after about 12 GiB
  of writes on the default geometry. Run random writes over the namespace
  more than once, or use `op_pcent` to make the namespace a known fraction
  of the NAND.
- **`Property 'femu.cell_type' not found`, or `flash_type` has no effect.**
  The BlackBox cell type is `nand_cell_type`. `flash_type` belongs to OCSSD.
- **QEMU aborts with `failed to allocate`.** The device is in host DRAM. Lower
  `devsz_mb` or free host memory.
- **Latency is higher than the model.** Completions are posted by the
  poller, which needs a host core. Give each `femu-poller` thread and the
  `FEMU-FTL-Thread` a core of its own
  ([timing model](../concepts/timing-model.md#compute-then-hold)).
- **Data is gone after QEMU exits, unless `persist_file` keeps it.** FEMU
  keeps the device in host memory. A guest reboot keeps the data.
  `persist_ftl` keeps the FTL state too.

### Large FTL checkpoints

The current dense and sparse checkpoint encodings use an eight-byte section
length. When a namespace section exceeds 4 GiB minus one byte, the writer
stages that section in a private temporary file while workers are paused.
A flat export copies the staged data in chunks. Incremental saves compare
the staged chunks with the previous generation. They cannot skip clean
mapping segments using the in-memory map cache for these large sections.

On restore, the reader reconstructs each large section in a temporary file
and maps the completed file read-only. All namespaces must pass validation
before installation. Allow temporary space for the combined large sections
in addition to the checkpoint itself. A RAM-backed temporary directory can
consume substantial memory. A background export still spends time staging
the FTL before workers resume and still copies the guest data separately.
Older readers that use a 32-bit byte array cannot load these large sections.
The legacy schema 1 writer retains its size restriction.

Related issues: #16, #50, #52, #92, #113, #130, #132, #137.

## Related pages

- [Timing model](../concepts/timing-model.md)
- [Architecture: the BBSSD FTL](../concepts/architecture.md#bbssd)
- [Quick start](../getting-started/quick-start.md), which runs this mode end
  to end
- [Device property reference](../reference/properties.md)
