# Trace replay and I/O shapes

This page shows how to capture the I/O of a workload once and replay it
many times. It also describes five fio job files that give the I/O
shapes of an accelerator workload with no accelerator in the guest.

```
 live run (once)                             replay (many times)
 guest workload --> FEMU, io_trace=FILE      fio --read_iolog --> FEMU
                        |                            ^
                        v                            |
               trace CSV (host file)                 |
                        |                            |
                        v                            |
               femu-trace2fio.py ----------> fio I/O log, version 3
                        |
                        v
               shape report: mix, sizes, queues, depth,
               arrival gaps, bursts, sequential share

 scripts/fio/gpu-*.fio (fixed rate) --> fio --> FEMU, io_trace=FILE
                                                      |
                                                      v
                                   femu-trace2fio.py: check the shape
```

All tools are in `hw/femu/scripts/`. They need Python 3 and no other
package. [Scripts and tools](../reference/scripts.md) lists their
arguments.

## Capture a trace

Add `io_trace=FILE` to the `femu` device. FEMU then writes one CSV line
per completed I/O command to FILE on the host.
[Per-command I/O trace](measuring.md#per-command-io-trace-io_trace)
describes each field.

Run the workload in the guest and wait for it to end. Then stop QEMU.
QEMU flushes the trace when it exits.

The trace holds completed commands only. A command that is not complete
when QEMU exits is not in it, and the file does not show that. QEMU
prints a warning when it drops trace lines.

## Replay directly against FEMU

Run from the source tree with an x86 FEMU build that includes qtest.
The driver starts an empty RAM-backed device, programs its PCI BAR,
creates NVMe queues and submits commands through their doorbells.
It needs no guest image. The output must be a new file.

```sh
python3 hw/femu/scripts/femu_replay.py --qemu build/qemu-system-x86_64 \
    --mode bbssd --size-mb 256 --namespaces 2 --block-size 512 \
    --speed 2 --depth 32 --timing pg_wr_lat=180000 input.csv measured.csv
```

Choose bbssd, nossd, znssd or csd. Capacity is total MiB, divided
across namespaces. Supply the original namespace count if the trace
omits the highest namespace. The default is the largest observed ID.
Use 512 or 4096 bytes per LBA. Repeat `--timing` for additional
nanosecond overrides.

The driver sorts by submission time, keeping file order for ties within
a queue. A speed of 2 halves the gaps. Each queue can hold up to
`--depth` outstanding commands. A full queue delays its own submissions
while others continue. Completion order and command IDs can change.
The JSON report compares requested and measured submission spans.
Maximum dispatch lag includes the time to publish a batch. Check it
before interpreting rates, especially for dense bursts where qtest
and host scheduling can dominate the gaps.

For BBSSD, single-controller FDP, ZNS and NoSSD, `--deterministic` advances
device time under qtest.
Depth one serializes commands across queues. At higher depths the driver
waits for each command's modeled deadline to become known before admitting
the next command. Multiple commands can remain outstanding. Completions at
the same time drain before new arrivals. Among queues with room, the
earliest scheduled command wins, with file order breaking ties. Dispatch
lag in this mode measures simulated backpressure. Host runtime includes a
monitor exchange for every booking.

The emulation calibration search first measures the midpoint and each
axis endpoint. Later trials prioritize the largest observed score changes.
A convex local fit can suggest an intermediate timing within the sampled
bracket. Only measured fit trials can win. The optimizer narrows the
bracket after a small gain and evaluates held-out traces after selection.

The driver supports successful reads, writes, write zeroes and flushes.
Zone appends become writes at the recorded landing address. Writes
use synthetic bytes. Start with a trace valid on an empty device,
especially for sequential zones. Unsupported commands, failed I/O,
ranges past capacity and transfers over 2 MiB stop the run. Queue and
namespace IDs must be in 1..256. Reduce depth if read buffers exhaust
the 128 MiB guest RAM. The schedule and resulting trace must fit in host
memory. Before publishing the CSV the driver verifies the completed
command counts by queue, namespace, opcode, range and status.

## Standalone model replay and differential oracle

When protocol-level PCIe, PRP/SGL or interrupt emulation is not required,
`femu-model` executes the same Tier-2 BBSSD, FDP and ZNS media and FTL
models directly on `io_trace` CSV files without starting QEMU:

```sh
./build/hw/femu/tests/femu-model --mode bbssd --size-mb 256 \
    --block-size 512 --trace input.csv --output model.csv
```

The model reorders completed commands by submission timestamp, preserving
input order for ties. The earliest free slot determines admission at the
requested depth. The default output has the original nine columns.

Set `io_trace_extended=on` alongside `io_trace` to capture a tenth column,
`dspec`, for FDP placement. An empty field means controller-selected
placement. A numeric zero explicitly selects group and handle zero.
The high bits encode the group using the width of the largest group ID.
The remaining bits select the handle. For two groups, `0x8001` selects
group one and handle one. The standalone engine assumes an identity
mapping between namespace handles and reclaim unit handles. A missing or
invalid placement uses handle zero in the group with the most free units,
rotating ties. The original nine-column input has no placement field.

For NVM Write durability studies, enable both `io_trace_extended=on` and
`io_trace_fua=on`. The eleventh column, `fua`, is 1 for an NVM Write
or Write Zeroes with Force Unit Access and 0 otherwise. The twelfth
column, `deac`, distinguishes deallocating Write Zeroes from allocated
zero writes. Older formats remain readable for other commands. Write
Zeroes without the twelfth column is ambiguous and replay rejects it.
Nine- and ten-column inputs assume no FUA. Use `--extended-trace` to
retain both flags. An FUA write bypasses the volatile write buffer and
seals its one-shot group. Ratio-based replay drains any earlier packed
tail and rounds the FUA write up to whole containers. This models an
engine without power-loss protection.

The extended format also retains the range of a single DSM
deallocation and the starting LBA of a single zone reset (block count
zero). Use `--extended-trace` on the model to preserve these fields in
its output. Multi-range DSM and operations selecting all zones cannot
be represented by one range. A Zone Management Send without a recorded
range is unsupported and leaves zone zero unchanged. Use the default
format for consumers that require exactly nine columns.

`femu-diff-replay.py` compares completion timestamps, status
codes, page/erase counters and `victim_digest` between QEMU
`x-replay-clock=on` and `femu-model` across BBSSD (including checkpoint
save/load continuation), multi-handle FDP and ZNS. The BBSSD check
also compares issue and completion times at depths 1, 2, 3 and 8 with
equal timestamps and reordered input. The FDP check compares extended
placement and FUA fields, including explicit handle zero and writes
without a placement directive.

For each 1 MiB BBSSD and FDP fixture the checker also reads all 256
logical pages through the QEMU test probe and compares the physical
mapping with the model's `--mapping-digest`. This includes the BBSSD
state on both sides of the checkpoint. The probe pauses pollers after
the workload, so exclude that scan from timing comparisons.

```sh
python3 hw/femu/scripts/femu-diff-replay.py \
    --qemu build/qemu-system-x86_64 \
    --femu-model build/hw/femu/tests/femu-model \
    --modes bbssd,fdp,znssd --check-checkpoint
```

Add `--min-commands 62000` to exercise command ID reuse after 60,000
serial submissions. BBSSD extends its mixed GC workload, FDP keeps the
initial cold writes and extends the hot phase, and ZNS completes whole
reset cycles. The checkpoint continuation and queued replay checks keep
their original lengths. Both serial traces must follow the same command
ID sequence. Queued replay assigns its own IDs.

Use `--timings --min-commands 320000` for longer comparisons. Each result
includes three wall-clock measurements in nanoseconds for its main trace.
The optional checkpoint, queued replay and FDP pressure checks are excluded.

| Field | Measured interval |
| --- | --- |
| `qtest_serial_ns` | Serial QTest commands including socket traffic, clock steps and completion polling, after controller initialization and before state probes |
| `model_process_ns` | Standalone process including startup, CSV input and output, state digests where applicable, and shutdown |
| `model_loop_ns` | Execution loop inside the standalone process, excluding CSV parsing and writing |

Compare repeated trials on the same CPUs and report the trace length.
The ratio of serial QTest time to model process time measures the cost
of these two replay paths. QTest transport contributes to this ratio.
It cannot establish guest IOPS or an engine-only speedup.

## Convert the trace

```sh
femu-trace2fio.py --block-size 512 --device-size 4g \
    --filename /dev/nvme0n1 --iolog workload.iolog femu-trace.csv
```

The trace holds LBAs and no LBA size, so `--block-size` is necessary.
Give the LBA size of the namespace: 512 for `lba_index=0`, 4k for
`lba_index=3`. `--filename` is the namespace device in the guest. The
tool prints the shape report and writes the I/O log. It does not write
over a file. Without `--iolog` it prints the report only.

The tool checks each line before it writes a result. A wrong line stops
it with exit status 1 and the line number.

| Fault | Message |
| --- | --- |
| a line with a field count other than 9 | `N fields, not 9` |
| a field that is not a number | `is not a decimal number`, `is not a 0x hex number` |
| a field too wide for its NVMe field | `is above` |
| a range on a command that has none in the trace | `a range on opcode` |
| a CQE time below the fetch time | `the time goes backward` |
| a range past `--device-size` | `ends past the device size` |
| a start LBA with no block count | `half a range` |
| two namespaces and no `--nsid` | `select one namespace with --nsid` |
| a last line with no newline | `the trace is cut short` |
| an offset, length or time that fio cannot hold | `above what fio can hold` |
| `--iolog` and no read or write to replay | `no read or write to replay` |

Options:

| Option | Effect |
| --- | --- |
| `--nsid N` | use the commands of namespace N |
| `--filename PATH` | device name in the I/O log; necessary with `--iolog` |
| `--device-size BYTES` | size of the replay target; without it the tool does not check the ranges |
| `--time-scale F` | divide each time stamp by F; 2 replays at twice the speed |
| `--lba-scale F` | multiply each start LBA by F and round down, for a target of another size |
| `--strict` | fail when the tool cannot replay a command |
| `--buckets N` | number of time slices in the depth profile (default 10) |
| `--burst-gap NS` | a gap above NS between two fetches starts a new burst (default 1000000) |

Sizes accept the suffixes k, m, g and t (powers of 1024). Scales accept
a fraction such as `1/2`.

### What the replay holds

```
 trace command                    I/O log action
 -------------------------------  ---------------------------------
 Read with a range, status 0      read  <byte offset> <byte length>
 Write with a range, status 0     write <byte offset> <byte length>
 Zone Append with a range,        write <landed byte offset> <length>
   status 0
 Flush, status 0                  sync 0 0
 Dataset Management (trim)        none: the trace holds no range
 Compare, Write Zeroes, Verify,   none: fio has no such action
   Copy, Zone Management
 each other opcode                none
 a command with a status above 0  none
```

The report counts each command that is not replayed, by name. An opcode
with no name shows as `opcode-0xNN`.

A successful Zone Append replays as a write at the LBA where it landed,
so the replay target need not be zoned. The replay keeps the landed
ranges only. It skips zone resets and finishes, so it does not give a
valid zoned workload. The report counts each append in the write mix.
Only a successful append counts in the bytes, sizes, sequential share
and the append count.

A successful append with no range comes from an FEMU older than this
change. The tool counts it as `zone-append-no-range`. A failed append
counts as `failed`, with or without a range. A `femu-trace2fio.py` older
than this change refuses an append line with a range.

A replay of a workload that trims leaves more valid data on the device
than the live run. Use `--strict` when that matters.

The opcode names are those of the NVM and zoned command sets. The trace
does not hold the command set of a namespace. A Read or Write opcode
with no range, as on a key-value namespace, counts as `other`.

The I/O log time is the fetch time of the command, in microseconds from
the first fetch. The tool sorts the commands by fetch time. The trace
file itself is in completion order. Two commands with one fetch time
keep the completion order, and the `arrival` line counts these ties.

## Read the shape report

```
trace: 9 commands, namespace 1, block size 512
mix (kind, commands, share):
  read  5 55.6%
  write 2 22.2%
  flush 1 11.1%
  trim  1 11.1%
  other 0 0.0%
  failed 1
  bytes read 12800 written 16384
sizes (bytes up to, reads, writes):
  512 1 0
  4096 3 0
  8192 0 2
queues (sqid, commands, share, bursts, largest burst):
  1 5 55.6% 1 5
  2 4 44.4% 2 3
depth (fetch to CQE): max 3 mean 0.16 over 4053000 ns
  slices (start_ns, max, mean):
  0 3 0.29
  2026500 2 0.03
arrival (gap between fetches, ns): min 1000 mean 500375 p50 1000 p99 3680000 max 3680000 ties 0
bursts (all queues, gap up to 1000000 ns): count 2 mean 4.50 max 6
sequential (same queue, same kind): read 1 of 4 25.0%, write 1 of 2 50.0%
replay: 7 commands (read 4, write 2, sync 1)
not replayed: dsm 1, failed 1
```

| Section | Meaning |
| --- | --- |
| `mix` | commands per kind; `failed` counts a status above 0; the byte counts cover successful reads and writes with a range |
| `sizes` | successful reads and writes per size, rounded up to a power of two |
| `queues` | commands per submission queue, with the bursts of that queue alone |
| `depth` | commands between fetch and CQE: the maximum and the mean over time, for the whole trace and per time slice |
| `arrival` | gap between two fetches in a row; the percentiles use the nearest rank |
| `bursts` | runs of fetches with no gap above `--burst-gap`, over all queues together |
| `sequential` | reads (or writes) that start where the previous read (or write) on the same queue ended |

The depth is the depth inside the device. Time in the submission queue
before the fetch is not in it. A fetch time is the time when a poller
took the command, so one poller pass gives a small burst. Two commands
that meet at one time count as an overlap.

## Import a public trace

`femu-trace-import.py` turns a public trace into an `io_trace` file.
`femu-trace2fio.py` then reads it as it reads a capture of a live run.

```
 public trace --> femu-trace-import.py --> io_trace CSV --> femu-trace2fio.py --> fio I/O log
                  one volume, whole blocks,                 report, time sort,
                  fold to --device-size                     --time-scale
```

```sh
femu-trace-import.py --format alibaba --volume 27 --block-size 512 \
    --device-size 4g --fold scale --volume-sizes device_size.csv \
    --out vol27.csv io_traces.csv.gz
femu-trace2fio.py --block-size 512 --device-size 4g \
    --filename /dev/nvme0n1 --iolog vol27.iolog vol27.csv
```

Use the same `--block-size` and `--device-size` for both tools. The
tool reads a `.gz` file directly. It never writes over a file.

### Formats

| `--format` | Trace set | Columns, in order | Units |
| --- | --- | --- | --- |
| `msr` | MSR Cambridge, SNIA IOTTA | `Timestamp,Hostname,DiskNumber,Type,Offset,Size,ResponseTime` | Windows filetime (100 ns), bytes; `Type` is `Read` or `Write` |
| `alibaba` | Alibaba block traces 2020 | `device_id,opcode,offset,length,timestamp` | bytes, microseconds; `opcode` is `R` or `W` |
| `tencent` | Tencent CBS, SNIA IOTTA | `Timestamp,Offset,Size,IOType,VolumeID` | 512-byte sectors, time unit not confirmed; `IOType` 0 is read, 1 is write |
| `cachelib` | Meta CacheLib key-value cache traces | by header name: `key`, `op`, `size`, `key_size`; optional `op_time`, `op_count`, `usecase` | bytes, time unit not confirmed |

The column tables come from these pages:

- the Alibaba README: https://github.com/alibaba/block-traces
- the trace list of the cacheMon group: https://github.com/cacheMon/cache_dataset

Read the page of your trace set before a study. The sources do not
confirm the time unit of the Tencent and CacheLib sets. So for these
formats, give the unit with `--time-unit` on the command line. The first three formats accept one optional header
line with the names above. A CacheLib trace needs its header
line, because the tool reads its columns by name.

### Volumes and the device size

A trace file can hold many volumes. The volume is `HOST:DISK` for `msr`
(for example `usr:0`), `device_id` for `alibaba` and `VolumeID` for
`tencent`. The tool uses one volume. With no `--volume` and two volumes
in the file, it stops. `--list-volumes` prints each volume with its
request count and its largest end byte.

The tool rounds each byte range out to whole blocks and counts the
unaligned ranges. It drops a request of size 0. It splits a long range
into several commands at one time. A command holds at most 65536 blocks
and less than 4 GiB, the limits of `femu-trace2fio.py` and fio.

A volume can be larger than the FEMU namespace. `--fold` sets what
happens then:

```
 --fold none   (default)  a range past --device-size is an error
 --fold wrap              block modulo the device size: keeps the local order,
                          puts two parts of the volume on one place (more overwrites);
                          a range across the device end goes on at block 0
 --fold scale             start block x device / volume, length kept: keeps the
                          order of the volume, shrinks the gaps (ranges can overlap);
                          a range across the device end moves down to end there
 each fold                a range larger than the device is an error
```

`--fold scale` takes the volume size from `--volume-size`, from
`--volume-sizes` (the Alibaba `device_size.csv` file), or from the
largest end of the whole volume in the trace. The summary names the
source. A range past a given volume size is an error. Both folds
change the overwrite pattern, so a WAF from a folded trace is not the
WAF of the original volume.

### Time

The tool runs its steps in this order:

```
 select the volume (whole file) --> sort by time (file order for equal times)
   --> repeat a CacheLib line op_count times --> --spread
   --> --duration, then --limit (in requests) --> whole blocks --> fold --> split
```

- The first request of the volume is time 0. The output is in time
  order. The summary counts the requests that are out of order in the
  file.
- A trace with coarse times puts many requests at one time. `--spread`
  places the k-th of n requests at one time t at t + k/n of one time
  unit. The trace does not hold those times.
- `--duration SEC` keeps the requests before the first time plus SEC.
  `--limit N` then keeps the first N requests. A CacheLib miss counts as
  a request.
- `femu-trace2fio.py` starts the I/O log at the first command. A
  request with no command (a miss, size 0) at the start does not move
  the replay.
- To replay faster or slower, use `femu-trace2fio.py --time-scale`.

Only MSR has a latency (`ResponseTime`, from the original disk). Each
piece of a split MSR request has it. For the other formats, the tool
writes the submit time as the CQE time. In the shape report of an
imported trace, the `depth` and `queues` lines do not show the original
system. The tool puts each command on queue 1. Do not set the fio
`iodepth` from them.

### CacheLib traces

A key-value trace has no block address. The tool puts the objects in a
FIFO log over the namespace:

```
 SET k, size above 0  --> write ceil((key_size + size) / block) blocks at the
                          log head; an older copy of k becomes dead space
 SET k, size 0        --> no command; the log does not change
 GET k, GET_LEASE k   --> k in the log: read its blocks; else a miss, no command
 DELETE k             --> k leaves the log; no command (io_trace has no trim range)
 object past the end  --> the rest of the device is skipped; the head goes to block 0
 head reaches an old  --> each object that the new one overwrites, in whole
 object                   or in part, leaves the log
```

- This is a simple model, not the CacheLib engine. It has no DRAM tier
  and no small-object engine. It ignores `ttl` and `cache_hits`, and a
  GET reads the stored extent, not the `size` of the GET line.
- A line stands for `op_count` requests, as in the CacheBench replay of
  CacheLib.
- One key of two `usecase` values is two objects.
- A trace with no `op_time` column needs `--rate N`. The tool then gives
  line i the time i / N seconds, a synthetic clock.
- `--max-bad` is not for CacheLib traces: a skipped line changes each
  later state of the model.

### Bad lines

A bad line stops the tool with exit status 1 and the line number. A
number field takes decimal digits only: no sign, no fraction.
`--max-bad N` skips up to N bad lines and prints the count and the first
line numbers. A bad header line always stops the tool. Exit status 2 is
a usage or file error.

The tool writes the output file only after a successful run, so a
failed run leaves no file. The tool holds the selected volume in
memory, and so does `femu-trace2fio.py`. For a large trace, select a
short window with `--duration` or `--limit`.

## Replay

Copy the I/O log to the guest, then run fio there:

```sh
sudo fio --name=replay --read_iolog=workload.iolog \
    --ioengine=io_uring --direct=1 --iodepth=64
```

- The I/O log names the device, so the job needs no `filename`. Use
  `--replay_redirect=/dev/nvme1n1` for another device.
- Set `iodepth` to the `depth` maximum of the report or above. A lower
  value makes fio fall behind the trace. For an imported trace, the
  depth is not a measurement: use a high value such as 64.
- fio follows the time stamps of the capture. Do not set
  `replay_no_stall`: it removes the time of the workload from the result.
- fio needs version 3.31 or newer for this log format.

The replay is close to the capture, not equal to it.

```
 capture                         replay through /dev/nvme0n1
 ------------------------------  ---------------------------------------
 one command per trace line      the block layer can split or merge it
 one queue per guest CPU         one fio job, so few queues
 Flush                           fsync, which gives zero or more Flushes
```

To check a replay, capture it with `io_trace` and convert that trace
too. Compare `bytes read` and `bytes written` of the two reports. The
command counts and the `sizes` lines can differ for the reasons above.

## I/O shapes of an accelerator workload

`hw/femu/scripts/fio/` holds five job files. Each gives the storage side
of one workload phase. CPU threads in the guest submit the I/O, so the
guest needs no accelerator.

| Job file | Phase | Shape |
| --- | --- | --- |
| `gpu-model-load.fio` | model and dataset load | 4 jobs, sequential 1 MiB reads, one quarter of the namespace each |
| `gpu-small-random-read.fio` | vector search, graph sampling | 8 jobs, random reads of 512 B and 4 KiB, bursts of 64 with a pause |
| `gpu-checkpoint-burst.fio` | checkpoint | 1 MiB sequential writes for 2 s, then a pause of 8 s |
| `gpu-kv-offload.fio` | KV-cache offload | entries of 4 MiB (32 commands of 128 KiB), one store job and one load job |
| `gpu-kv-offload-fdp.fio` | KV-cache offload of two tenants | the same entries; a short-lived and a long-lived store job, each with its own placement index, and one load job |

```sh
sudo FEMU_DEV=/dev/ng0n1 fio gpu-small-random-read.fio
```

`FEMU_DEV` names the NVMe generic character device of the namespace.
The jobs use the `io_uring_cmd` engine, which needs Linux 5.19 or newer
and fio 3.31 or newer. `gpu-checkpoint-burst.fio` needs fio 3.34 or
newer for its first pause. `gpu-small-random-read.fio` needs a 512-byte
LBA format. The write jobs write over the namespace.

`gpu-kv-offload-fdp.fio` also needs `FEMU_FDP` (1 for placement, 0 for
none) and `FEMU_RUNTIME` (seconds). With `FEMU_FDP=1` it needs fio 3.34
or newer and an FDP namespace. The
[KV-cache offload recipe](../recipes/kv-cache-offload.md) runs it with a
prefill and reads the counters.

The shapes come from public descriptions of these workloads. They are
not traces of a real accelerator.

### The rate limit

Each job has a fixed `rate` or `rate_iops` option.

```
 question                               tool
 -------------------------------------  --------------------------------
 how does the SSD model behave under    these job files, with the limit
 this shape? (read time, GC, WAF,
 tail latency, read disturb)
 how fast is the emulator?              not these job files
```

FEMU gives each command a completion time from the SSD model. That time
is valid only while the host keeps up with the load. The limit keeps the
mean load low. It does not prove that the host kept up in each burst.
Check that for each run: [timing model](../concepts/timing-model.md).

Rules:

- Do not remove or raise a limit to report a speed of the emulator.
- Report results of the device model: latency percentiles, WAF, GC
  counts, read reclaim counts.
- State the effective configuration with each result.
  `femu-config-check.py` reports it.

A limit caps the mean rate. After a pause, fio lets the start of a burst
run without a delay. The pauses in the burst jobs keep the mean rate
below the limit, so each burst stays whole.

`check-fio-jobs.py` checks that each job has a limit for each direction
it uses. CI runs it. It reads the files only, so it does not see an
option on the fio command line.

```sh
python3 hw/femu/scripts/check-fio-jobs.py
```

### Check a shape

Run a job with `io_trace=FILE` on the device, then give the trace to
`femu-trace2fio.py`.

| Job file | What the report must show |
| --- | --- |
| `gpu-model-load.fio` | reads only; all in the `1048576` size line; a high sequential share |
| `gpu-small-random-read.fio` | reads only; half in the `512` line and half in the `4096` line; per queue, a largest burst that is a multiple of 64 |
| `gpu-checkpoint-burst.fio` | writes only; a depth profile that falls to 0 in the pause |
| `gpu-kv-offload.fio` | reads and writes in the `131072` line; a sequential share near 31 of 32 for each kind, when each job stays on one CPU |
| `gpu-kv-offload-fdp.fio` | the same as `gpu-kv-offload.fio` |

A queue is not a job. The guest maps each CPU to a queue, so two jobs
on one CPU share a queue, and a job that moves changes its queue. Give
the guest 8 CPUs or more and the device `queues=8` or more for the small
read job. Add `cpus_allowed_policy=split` with `cpus_allowed=0-7` to the
job when each job must keep one queue.

## Replay inputs and outputs

Choose one workload source, either a trace or a synthetic run.
`--output` writes the completion CSV for `--trace`. Keep both paths
separate from each other and from checkpoint files. On POSIX systems
the CLI compares existing device and inode numbers, including hard
links. On Windows it compares normalized path strings. BBSSD supports
loading and publishing the same checkpoint in place. On POSIX systems
the standalone reader follows links to regular files. For saves, use a
new path or name the regular file directly. The writer refuses to replace
a symlink, FIFO or device node. Keep the input immutable while loading
and leave the destination directory unchanged during publication. FDP
and ZNS reject checkpoint options.

The `.lock` suffix is reserved for checkpoint locks. On Linux, a save
takes an exclusive lock on the adjacent `FILE.lock` before draining the
write buffer. A conflicting save or running controller can cause the save
to fail. Leave the lock file in place and keep it separate from the trace,
CSV and checkpoint inputs. The lock covers publication through directory
sync. Use separate destinations for independent replay runs, since two
runs can still finish and publish in sequence. The standalone and QEMU
checkpoint formats remain distinct.

CSV replay accepts one namespace per run plus broadcast block flushes.
Submission and modeled completion times must fit in nonnegative signed
64-bit nanoseconds. Replay stops before publishing the output trace or
checkpoint if a completion precedes admission or exceeds that range.
It rejects Compare, PI, Opal and content-based compression because
there are no command bytes. A timing-only write invalidates byte reads,
comparisons and byte checkpoint export until the engine loads fresh
state. On late write failure, accepted pages retain their new contents.
Ratio-based packing cannot replay allocated zero writes.

Synthetic workloads use uniform ranks by default. Positive `--zipf`
values select discrete rank probabilities proportional to rank raised
to the negative exponent. The default `--issue-gap-ns 1000` caps the
offered rate at one million commands per simulated second. Zero issues
as soon as a depth slot becomes available. ZNS starts empty and uses
4 KiB operations. Inspect `mapped_read_fraction` and `read_pages`
because unwritten reads skip media service. No prefill is implied.

`ops_per_sec` counts attempts per wall second. `successful_ops_per_sec`
excludes failed commands. `simulated_elapsed_ns` measures time from the
first admission to the last completion on the simulated clock. It
includes idle gaps, excludes checkpoint I/O, and can be zero when all
requests complete immediately. For a nonzero duration, divide successful
commands by that duration in seconds to obtain modeled IOPS.

Block totals are cumulative through the end
of replay. The `run_` fields subtract the loaded baseline and exclude
checkpoint draining. The `checkpoint_` fields isolate publication and
drain work. `physical_digest` identifies configuration, including FDP
geometry. `victim_digest` describes eviction history. For block engines,
`--mapping-digest` scans the pre-save L2P table outside the timed interval.
It hashes little-endian 64-bit schema 1, NSID, shard 0, logical page
count and one physical page index per logical page in order. All ones
denotes unmapped. Buffered data still awaiting placement is excluded.

## Zoned replay geometry and timing

Reads stay within one zone by default. Use `--zns-cross-zone-read`
to match a controller with `zns_cross_zone_read=on`. An incomplete
trailing zone is always outside the namespace. A single-zone reset
requires the zone start. Replay converts the recorded landing LBA of
an append to its zone start before submission and records the new
landing LBA on success.

For `--mode znssd`, set `--zns-chnls-per-zone` and
`--zns-luns-per-zone` to divisors of the channel and LUN counts.
Zero uses the whole dimension. The resulting groups have independent
blocks, erase counts and wear-leveling spares. Within a group,
`--zns-zone-order ch` advances channels first. Use `lun` to advance
LUNs first. `--zns-num-wc` selects the number of write caches, with
zero selecting three. An explicit count cannot exceed the zone count.

`--zns-page-types` scales read times by page type while preserving the
configured mean up to rounding. `--zns-lun-contention` serializes
plane service on a LUN and issues one multi-plane erase per LUN.
Use `--zns-pe-suspend` and `--zns-tsusp-ns` to enable read preemption
with the configured suspend cost. Multi-page programs charge the configured bus
transfer cost per physical page. The schema 2 ZNS physical digest
includes these timing and stripe settings. It differs from older runs.

The JSON field `page_overruns` counts NAND pages that did not fit after
partial cache evictions consumed physical capacity. Their logical pages
become unmapped. Writes to the exhausted zone report capacity exhaustion
until Reset Zone or Reset All. Reads and other zones remain available.
When eviction exposes the failure, the incoming write to a different zone
can complete. Any overrun still fails the workload. Require zero overruns for physical comparisons.

### Mapping footprint

`implicit_pages` counts 4 KiB logical pages whose locations follow
directly from complete sequential stripes. After a partial eviction,
`explicit_pages` counts slots in the remaining programmed range,
including overrun entries marked unmapped. Both counts describe the
current layout and fall on reset. Buffered pages awaiting their first
program contribute to neither count.

The fallback array reserves eight bytes of virtual address space per
logical page. Only irregular mappings need array writes. Reset drops the
two range lengths without scanning the zone. It does not reclaim resident
array pages. Measure peak resident memory separately, especially with
frequent evictions across many zones.

### Zone resets and wear

Resetting an empty zone succeeds immediately. It does not issue an
erase, rotate planes or increment the media reset counters. Reset All
skips empty zones.

For a nonempty zone, `--zns-async-reset` completes a reset after `--zns-reset-cmd-ns`
(default zero). Earlier standalone runs charged 1 µs when this value
was zero. A nonzero command time requires asynchronous reset. NAND
programs wait for the target physical unit to finish erasing even if
the host has already received the reset completion.

With `--zns-wear-level`, the first cache flush binds the zone to an
available unit in its channel and LUN group. Ready units take priority,
then the earliest erase completion, lowest wear and lowest block number.
A reset releases this binding. `wear_remaps` counts a different unit
selected on a subsequent binding. `erase_min` and `erase_max` summarize
the maximum block wear per unit, including unused units.

- `--zns-reset-by-fill` skips unprogrammed blocks. `blocks_erased` counts
  individual physical blocks even during a multi-plane erase.
- `--zns-rotate-planes` changes the starting plane after each reset.
  This requires at least two planes.
- `--zns-wl-align` pads partial programs to a full wordline when space
  permits. `padding_bytes` includes these extra pages and unused slots
  in partially programmed NAND pages.

## Block replay barriers

The standalone model tracks when each buffered payload is available.
A buffered read, overwrite, eviction or direct FUA overwrite waits for
that payload. When the buffer reaches its watermark, the model releases
the evicted slots as a batch after the last eviction finishes. Incoming
DRAM service can overlap eviction. A new page becomes available only
after both the transfer and the slot release complete. Writes to existing
entries can proceed independently. A flush drains buffered
writes and pending one-shot groups and waits for previously issued write
and trim work across the engine. It can therefore take time even when
the buffer is empty.

Power cuts occur at command boundaries. The model restores the volatile
write buffer's saved bytes and zeroes unconfirmed one-shot pages. It
does not reconstruct the state of a partly programmed NAND page.

## FDP reclaim units

Profile projection converts `fdp.runs` to bytes for `--fdp-runs` and
passes `fdp.nru` to `--fdp-nru`, defaulting to the controller limit of
128 units per group. Direct standalone runs without a limit can use all
complete units in the geometry. Each unit consists of whole group lines.
A size smaller than one line or larger than the group selects one line.
Incomplete trailing units stay outside the pool. Use either a nonzero
byte size or `--fdp-lines-per-ru`. Each group needs at least one unit per
handle. Page placement in standalone replay follows the last write to
that page, including for partial writes.

## Block and zoned replay latency statistics

The JSON summary counts all submitted commands and reports
`failed_commands` separately. With `--latency-pct`, p50, p99 and p99.9
use nearest ranks over successful commands. Above 65,536 successes a
deterministic reservoir samples the whole run. Its random stream is
independent of workload generation. See `latency_samples` for the sample
size. No percentiles appear when the sample is empty. Wall throughput
counts attempts, including failures. Synthetic zoned maintenance resets
are excluded from the command count and latency sample. Reset commands
in a supplied trace are host operations and count toward both.

## Compression and thin provisioning in block replay

Use `--compress-ratio R` to estimate packed write traffic at a fixed ratio
and `--thin-limit-pct P` to count upward crossings of a usage threshold.
Each touched page counts once per logical write. Overwriting a live page
adds traffic without increasing its live footprint. A discard or a Write
Zeroes with DEAC releases a page only when it covers the entire page
within the namespace. With thin accounting alone, Write Zeroes without
DEAC keeps the page allocated.

Full containers are submitted as page-aligned writes using representative
logical addresses. A flush, discard or write zeroes first seals any partial
container. At the end of a trace, `pending_packed_bytes` reports the
remaining unsealed bytes. End with a flush to include their write cost.

The estimate assumes a single namespace and a common packing pool across
placement IDs. It cannot predict compressed read locality, reconstruct
payloads or measure the compressibility of real data. Live usage starts
empty on each invocation. Legacy snapshots omit the bitmap and pending
container. Checked snapshots exclude these options.

### Replaying the NAND geometry of a CXL device

For a CXL profile with its FTL enabled, use the profile compiler's
`--target femu-model` output. Its `--cxl-geometry` flag selects BBSSD
geometry with 512-byte LBAs, eight sectors per page, one plane per LUN
and defaults of four channels and four LUNs per channel. Explicit channel
and LUN counts take precedence regardless of option order.

Omit `--blks-per-pl` for automatic sizing. The CXL device and replay
engine start with 125% of the media page count rounded up to whole lines
plus four lines. Both increase the count as needed to leave 7% spare
capacity after the forced GC reserve and two working lines. An explicit
count must satisfy the same reserve. This models NAND capacity and timing
only. Cache hits, fabric traffic and host memory access costs still require
the CXL device.

## Related pages

- [Workload recipes](../recipes/README.md): DLIO, DiskANN and KV-cache
  offload on a FEMU device.
- [Measuring](measuring.md): counters, the I/O trace format and steady
  state.
- [Scripts and tools](../reference/scripts.md): each script and its
  arguments.
- [Timing model](../concepts/timing-model.md): when a completion time is
  valid.
