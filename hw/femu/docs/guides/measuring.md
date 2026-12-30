# Measuring

How to read FEMU's counters, measure latency and throughput from the guest,
and get numbers that repeat from run to run. Commands in `sh` blocks run
inside the guest unless they say otherwise. From the host, prefix a single
command with `./run-guest-ssh.sh` as in the
[quick start](../getting-started/quick-start.md); run multi-line blocks in a
shell inside the guest (`./run-guest-ssh.sh` with no arguments).

Before you measure anything, tune the host as in
[performance tuning](performance-tuning.md). Most surprising numbers come
from a FEMU thread that did not get a core.

## What FEMU can tell you

| Source | Read with | Modes | What it holds |
| --- | --- | --- | --- |
| Vendor log page C0h | `nvme get-log --log-id=0xc0` | BlackBox (with or without FDP), CSD, KV | WAF, host, GC and NAND page counts, write buffer hits, read reclaim, log-block merges |
| SMART log | `nvme smart-log` | every NVMe mode | data read and written, command counts, Percentage Used, Available Spare, media errors |
| FDP statistics | `nvme fdp stats` | BlackBox with FDP | host and media bytes written |
| `query-femu`, `query-femu-stages` | QMP on the host, or [`femu-stat.py`](#live-counters-on-the-host-femu-stat) | BlackBox (with or without FDP), ZNS; NAND timing for CSD, KV, OCSSD | host, NAND, GC and pad pages, WAF, line, reclaim unit and zone counts, I/O stage times |
| `query-stats` (provider and target `femu`) | QMP on the host, [reference](../reference/query-stats.md) | BlackBox | the same page counters, WAF and line counts as `query-femu`, host commands and bytes, and I/O stage time histograms, for every device in one call |
| QOM counters | QMP `qom-get` on the host | `femu-cxl-ssd` | cache hits and misses, media reads, programs and time, direct mapping |
| fio | in the guest | every block mode | latency and throughput as the guest sees them |

ZNS, NoSSD and OCSSD leave the C0h counters at zero. ZNS has no device
garbage collection: the host resets zones.

The guest's own tools show I/O from the guest's side: `iostat -x 1` per
device, `iotop` per process, `dstat -cdn` for CPU, disk and network
together.

## Write amplification and media counters (C0h)

The first 4 bytes of log page C0h are the write amplification factor (WAF)
times 1000. The three 8-byte counters from byte 8 are pages the host wrote,
pages garbage collection moved, and pages programmed for the host:

```sh
sudo nvme get-log /dev/nvme0 --log-id=0xc0 --log-len=512 -b | od -An -t u4 -N 4
sudo nvme get-log /dev/nvme0 --log-id=0xc0 --log-len=512 -b | od -An -t u8 -j 8 -N 24 -w24
```

FEMU computes the WAF as
`(pages programmed + pages GC moved) x 1000 / pages the host wrote`. The
counters are summed over every BlackBox, CSD and KV namespace of the
controller, and they count from the moment QEMU started the device (or
from when namespace management created the namespace). The WAF
in the log is therefore the WAF since start, not the WAF of your last run.
To measure one run, read the counters before and after it and use the
differences:

```sh
c0() {
    sudo nvme get-log /dev/nvme0 --log-id=0xc0 --log-len=512 -b |
        od -An -t u8 -j 8 -N 24 -w24
}
c0 > before.txt
sudo fio --name=run --filename=/dev/nvme0n1 --direct=1 --ioengine=libaio \
    --rw=randwrite --bs=4k --iodepth=32 --size=4G
c0 > after.txt
paste before.txt after.txt | awk '{ h = $4 - $1; g = $5 - $2; n = $6 - $3;
    printf "host %d  gc %d  nand %d  WAF %.3f\n", h, g, n, (n + g) / h }'
```

Pages the write buffer absorbs (`buffer_size`) count as host pages but not
as programmed pages until they leave the buffer, so with a buffer the WAF
of a short run can be below 1. The other fields (read reclaim, write
buffer hits, log-block merges) are listed in
[log pages and counters](../reference/log-pages-and-counters.md#vendor-log-page-c0h).

GC starts when `gc_thres_pcent` (75% by default) of the lines are in use. A
WAF of 1.000 after a run means GC has not run yet, or found no valid pages
to move. To make GC run, write more than the free space, as in
[the BlackBox guide](../modes/blackbox.md#use-it-from-the-guest).

## SMART and FDP statistics

```sh
sudo nvme smart-log /dev/nvme0
```

FEMU fills these SMART fields:

- `data_units_read`, `data_units_written`: thousands of 512-byte units the
  host moved, rounded up.
- `host_read_commands`, `host_write_commands`.
- `percentage_used`: wear of the most worn namespace, from erase counts and
  `pe_cycles_rated`. With no explicit rating, the NAND cell type supplies
  the rating. Mixed `nand_tiers` sum the erase budgets of all blocks.
  The value is zero when the device has no endurance estimate.
- `available_spare`: the worst namespace, from `nand_bad_blocks`.
- `media_errors`, `num_err_log_entries`, `temperature` (the `temperature`
  property), power-on hours and unsafe shutdowns.

With FDP, the endurance group statistics give host and media bytes written.
Their ratio is the WAF over the endurance group, every FDP namespace of the
subsystem:

```sh
sudo nvme fdp stats /dev/nvme0 -e 1
```

## Live counters on the host: femu-stat

`hw/femu/scripts/femu-stat.py` shows the FTL counters of a running VM from
the host, like `top`. It needs no guest tools. It polls the QMP commands
[`query-femu`](../reference/query-femu.md) and
[`query-femu-stages`](../reference/query-femu.md#io-stage-times-query-femu-stages)
on the QMP socket of QEMU. It never resets the counts.

```
 femu-stat.py --connect--> QMP socket of QEMU
      every --interval s:  query-femu          per namespace state
                           query-femu-stages   I/O stage histograms
      this sample - last sample --> view (or one JSON line)
```

Start QEMU with a QMP socket. `io_stages=on` adds the stage times:

<!-- femu-example: femu-stat-qmp -->
```
-device femu,id=femu0,devsz_mb=1024,femu_mode=1,io_stages=on -qmp unix:/tmp/femu-qmp.sock,server=on,wait=off
```

Then, on the host:

```sh
python3 hw/femu/scripts/femu-stat.py /tmp/femu-qmp.sock
python3 hw/femu/scripts/femu-stat.py /tmp/femu-qmp.sock --once
python3 hw/femu/scripts/femu-stat.py localhost:4444 --json --count 60 > stat.jsonl
```

Use `--pressure --phases` to correlate the controller read/write mix with
completions delayed by full queues and contention on backend ranges.
Both options share one `query-stats` request per sample. They work without
stage histograms and cover the whole controller even with `--ns`.
The JSON `pressure` object reports each counter's total, interval change
and events per second. A missing or decreasing counter starts a new
baseline for that counter. Missing values appear as unavailable in text
and are omitted from JSON. The counters measure events. They do not
record wait duration.
When controllers share storage, count the backend range waits only once.

Use `--memory` to include `query-femu-memory` in every sample. Text totals
are per controller and count reserved bytes including lazy tables.
The JSON view includes individual owners. Deduplicate owner IDs across
controllers before adding their totals.

On a controller started with `nand_profile`, use `--reload-nand FILE`
to change its timing once before the first sample. The file is read
by QEMU. Select a single controller with `--path` when several exist.
This option changes the running emulator. A rejected profile stops
the command. The normal sampling path remains read-only. The media
view includes the active profile name and base array timing.

```sh
python3 hw/femu/scripts/femu-stat.py /tmp/femu-qmp.sock --once --memory \
    --path /machine/peripheral/femu0 --reload-nand next.profile
```

This is a BlackBox namespace after the guest wrote 200 pages in one second:

```
femu-stat  2026-10-14T05:40:20  interval 1.00 s  /tmp/femu-qmp.sock
/machine/peripheral/femu0  bbssd
  ns 1 bbssd
    total:    host 264  nand 264  gc 0  pad 0  erases 0
    interval: host +200  nand +200  gc +0  pad +0  erases +0  (host 200.0/s, gc 0.0/s, erases 0.0/s)
    WAF: 1.000 since start, 1.000 interval
    lines: free 255 of 256, victim 0, full 0, retired 0, spare 0
    media: bus phases not charged
  stages (interval):
    stage          count      mean         p50         p99      max*
    submit           200     2.4us     <=2.0us     <=8.2us    41.0us
    ftl              200     829ns     <=1.0us     <=2.0us    94.9ms
    hold             200   196.8us   <=197.8us   <=197.8us   197.8us
    post-delay       200     235ns     <=255ns     <=1.0us   274.1us
    total            200   200.2us   <=262.1us   <=262.1us    94.9ms
    past-due         200     235ns     <=255ns     <=1.0us    94.7ms
    * max since the counts were reset; p50 and p99 are bucket bounds
    band    bucket    count     total      due+  due+ %
    p50         17      199   199.8us     186ns    0.1%
    p90         17      199   199.8us     186ns    0.1%
    p99         17      199   199.8us     186ns    0.1%
    p99.9       18        1   270.0us    10.0us    3.7%
    due+: mean past-due time of the band; not a cause
```

What each namespace shows depends on what `query-femu` returns for it:

| Mode | Shown |
| --- | --- |
| `bbssd` | host, NAND, GC and pad pages and block erases, with the change over the interval; host, GC and erase rates; WAF since start and over the interval; line counts |
| `bbssd` with FDP | the same counters, reclaim unit counts, and host and media bytes per handle with the WAF of each handle over the interval |
| `znssd` | zone counts by state, and the open and active zone limits |
| `csd`, `kvssd`, `ocssd` | the NAND bus timing only |
| `nossd`, or a namespace on a `femu-cxl-ssd` medium | the error that `query-femu` gives; the other namespaces still show |
| a mode or counter that the tool does not know | its members by their QMP names |

Read the figures as follows:

- The interval WAF is (NAND + GC + pad pages) / host pages over the
  interval. It is `-` when the host wrote no page in the interval.
- Host pages count NAND pages. A 512-byte write to one page counts as one
  page, so the page rate is not a byte rate.
- p50 and p99 are the bounds of the histogram bucket that holds them. A
  bucket spans a factor of two. The tool caps the upper bound at the
  largest time counted, so a bound can be narrower than its bucket. The
  last bucket has no upper bound of its own; without the cap it shows as
  `>=`.
- The band table takes the `total` bucket of p50, p90, p99 and p99.9 over
  the interval. For the commands in that bucket it shows the mean total
  time, the mean past-due time (`due+`) and its share. A high share means
  the completions landed after the model's due time. An older QEMU
  without `bands` shows no band table.
- `max*` is the largest time since the stage counts were last reset. The
  histograms do not give the largest time of one interval.
- The first sample has no interval. Its figures are totals since the device
  started, or since the last reset of the stage counts.
- A counter that goes down starts a new baseline for its group: the
  namespace counters, the stages, or one FDP handle. This detection is best
  effort. A namespace that is deleted and created again between two samples
  can show a wrong interval.
- Each namespace and each command is a separate copy, so two namespaces can
  show slightly different times. The stage counts of a busy device can
  differ by the commands in flight.
- A `bbssd` namespace reports nothing until the guest enables the
  controller.

Options: `--interval SEC` (default 1), `--count N`, `--once`, `--json`
(one object per sample on one line), `--ns 1,2` (namespaces to show) and
`--path QOMPATH` (one device, repeatable). With `--json`, the keys are the
QMP member names. The tool exits with status 2 when it cannot connect, finds
no `femu` device, or loses the connection. On a terminal it redraws the
screen; in a pipe it prints one block per sample.

## Per-command I/O trace (io_trace)

`io_trace=FILE` writes one CSV line for each I/O command whose completion
FEMU posts, in every mode. FEMU creates the file and refuses one that
exists, so it never writes over a file.

```text
t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status
1053200417,1053313090,1,7,1,0x01,0,8,0x0
 |          |          | |  | |    | |  status: SCT and SC, with DNR
 |          |          | |  | |    | +- blocks (Read, Write, Compare,
 |          |          | |  | |    +--- SLBA     Write Zeroes, Verify,
 |          |          | |  | |                  Zone Append)
 |          |          | |  | +-------- opcode
 |          |          | |  +---------- NSID of the command
 |          |          | +------------- command ID
 |          |          +--------------- submission queue
 |          +-------------------------- CQE written (device clock, ns)
 +------------------------------------- command fetched (device clock, ns)
```

`t_cqe_ns - t_submit_ns` runs from the fetch of the command to the CQE
write, every model stage included. Time in the SQ before the fetch and
the interrupt after the CQE are not in it. The trace, `io_stages` and the
OCP latency monitor (log C3h) take one time right after the CQE write, so
a command has the same end in all three.

Only NVM and zoned namespaces get a range. A Zone Append on a zoned namespace gets the LBA where it
landed (CQE Dword 0 and 1) and its submitted block count. A failed
append gets its submitted SLBA, as sent. A failed append can fail after
its data copy, so the SLBA tells only that no landed LBA came back. An
append with no namespace, as one aborted before its fetch, has no range.
Admin commands are not in the trace.

```
 Zone Append line   slba                 nlb
 success            landed LBA (CQE)     submitted NLB + 1
 failure            submitted SLBA       submitted NLB + 1
 no namespace       empty                empty
```

A `femu-trace2fio.py` older than this change refuses an append line
with a range.

The file is written through a 1 MiB buffer. QEMU exit flushes it, and
lines that come after are dropped and counted. Unplug closes it. A
device refuses a trace path that is any device's `persist_file`,
`pel_file` or `io_trace`. `femu-trace2csv.py` in
[scripts](../reference/scripts.md) gives another format from QEMU
tracing: no NSID and no submit time.

`femu-trace2fio.py` turns the trace into an fio I/O log and a shape
report. See [trace replay and I/O shapes](trace-replay.md).

### Zone management completions

The CSV records Zone Management Send as opcode `0x79`. To see which
action completed, add `-trace femu_zms_cqe -D zones.log` to the QEMU
command line with the log backend. This event covers I/O completions
with a zoned namespace. It leaves the CSV format unchanged.

For example, `sq 1 cid 747 nsid 1 slba 32768 action 0x2 all 0 status 0x0`
records a successful Finish on one zone. The action is the low byte of
command dword 13. Close is 1, Finish is 2, Open is 3 and Reset is 4.
The `all` field gives the Select All bit. The event reports the submitted
SLBA even when Select All makes it irrelevant. A failed command carries
its NVMe status including DNR.

Match the submission queue, command ID and namespace to the corresponding
CSV completion. Command IDs can recur, so keep the order of repeated
IDs within each queue. A zone that fills on a Write or Zone Append has
no separate Finish command.

## Timed actions (events_file)

`events_file=PATH` gives the controller a list of actions at fixed times,
so a fault in an experiment comes at the same point every run. Realize
reads and checks the whole file and names the line of any error.

```text
 # ANA path goes to Inaccessible at 100 ms, back at 300 ms
 100 ana=1:3
 300 ana=1:1
 # a power cut at a seeded time in [2000, 2500) ms
 2000+500~42 power-loss
```

```text
 realize: check, compile each time once (state waiting)
 first successful enable: times count from here (state running)
 each event: its action, as the runtime property would do it
 resets and power cuts keep the times and what already ran
```

- Actions: `ana=<group>:<state>` with state 1, 2 or 3 (needs `ana=on`),
  `power-loss` (needs `power_loss=on`), and `slow=<ch>:<lun>:<pct>`
  (needs `die_slow=on`, see below).
- A window `<ms>+<window>~<seed>` draws its time once from the seed with
  splitmix64, so the same file and seed give the same time.
- The times are host time. Events also run while the VM is stopped.
- `query-femu-events` lists each event with its time, when it ran and
  its result. A failed action stops the events after it.
- Limits: 1024 lines, each of at most 256 bytes, and 64 KiB a file. Time
  lines and command lines share the 1024. Not with `csd_pause`.

### Start and stop

`events_start` sets when the schedule starts. `enable` (the default)
starts it at the first enable. `qmp` waits for the QMP command
`femu-events-start`, so a test can boot, make a file system and then
start the faults. `femu-events-stop` stops a running schedule, and
`femu-events-start` resumes it. Both work with either value.

```text
 WAITING --femu-events-start, or first enable (enable)--> RUNNING
 RUNNING --femu-events-stop--> STOPPED --femu-events-start--> RUNNING
 RUNNING --every event ran, no line can select--> DONE
```

- A stop freezes the match count of each command line and the time of
  the time lines. On a resume the times move on by the time of the
  stop: a line at 1000 ms runs 1000 ms of running time after the start.
- The `step` count goes on during a stop, since it counts commands.
- A stop cancels nothing that a line selected before it: a pending cut,
  a `wb-fail` mark and a held command stay.
- A start before the first enable is the start: the enable then changes
  nothing. `events_start=qmp` needs `events_file`.
- A start of a running schedule, and a stop of a waiting or a stopped
  one, fail with an error. A schedule with a `%` line never reaches
  DONE.

```text
 -> { "execute": "femu-events-start",
      "arguments": { "path": "/machine/peripheral/femu0" } }
 <- { "return": {} }
```

### Command lines

A line that starts with `@` names commands, not a time. The FTL thread
checks each command against these lines while the schedule runs (see
[start and stop](#start-and-stop)). A file
can mix time lines and command lines. Command lines work on bbssd only.

```text
 # the 3rd Write that touches blocks 0-4095 of namespace 1
 @write,ns=1,lba=0-4095#3 power-loss
 # each Flush, odds 1000000 ppm
 @flush%1000000~7 flush-lie
 @write#100 wb-fail mode=old report=once
 @read#50 hang
 @any#1000 cfs
```

```text
 line    = "@" op *("," key "=" value) ("#" N | "%" PPM "~" SEED)
           SP action *(SP option)
 op      = any | read | write | fua | flush | wzero
 key     = ns (an attached namespace) | lba (A-B, blocks, A <= B)

 command --> opcode in the set? namespace attached? range in NSZE?
             transfer within MDTS (Read, Write; with extended metadata)?
   no  --> no line counts it
   yes --> each line that matches, in file order:
             count the match; #N: select the Nth; %PPM: draw, select
             when the draw (0 to 999999) is below PPM
           in each group the first selected line wins; later ones are
           superseded
```

- `lba=A-B` matches any command with a block in A to B. A Flush has no
  blocks, so it never matches `lba=`. `fua` is a Write with FUA set.
  `any` is each command of the set. Dataset Management and Copy are not
  matchable, since their ranges are in guest memory.
- `ns=N` matches the NSID of the command. A Flush to all namespaces
  (NSID FFFFFFFFh) matches only lines with no `ns=`.
- `#N` takes N from 1 to 2^64 - 1. `%PPM~SEED` takes PPM 0 to 1000000
  and a seed 0 to 2^63 - 1. Each line draws from its own splitmix64
  state, which starts at SEED.

| Action | Options | Op | Group | Needs |
| --- | --- | --- | --- | --- |
| `power-loss` | `at=pre`, `keep=PPM`, `grain=page\|lba`, `seed=S` | any | terminal | `power_loss=on`; no `durable_at_done`; `grain=lba` needs `awupf_lbas` 0 or 1 |
| `cfs` | `at=pre` | any | terminal | `power_loss=on` |
| `hang` | none | any | terminal | |
| `write-fail` | none | `write`, `fua`, `wzero` | data | |
| `wb-fail` | `mode=unc\|old`, `report=sticky\|once`, `aer=off\|on` | `write` | data | `power_loss=on`, `vwc=1`; no `durable_at_done` or `buffer_low_pcent` |
| `fua-lie` | none | `fua` | data | `power_loss=on`; no `durable_at_done` |
| `read-unc` | none | `read` | data | |
| `flush-lie` | none | `flush` | data | `power_loss=on`, `vwc=1`; no `durable_at_done` |
| `sdc` | `kind=flip\|lost\|misdirect` (needed), `lba=L` | `write` | sdc | `sdc=on` |
| `delay` | `ms=D`, 1 to 600000 (needed) | any | timing | |
| `ana=`, `slow=` | none | any | none | as on a time line |

- The group rules: a selected line that an earlier line of its group
  beat is superseded, and it still uses its count. A winning
  `power-loss` or `cfs` leaves every other winner with no effect; a
  winning `hang` does that to a `delay` only. A `wb-fail` on a FUA Write
  has no effect, since a FUA Write never enters the buffer. These checks
  use the command as the host sent it, never as another action changes
  it.
- Realize refuses command lines with `ns_mgmt`, `namespace_modes`, a
  non-FDP subsystem, `shared_ftl`, `cxl_ssd` and modes other than bbssd. An
  unknown, repeated or out-of-range op, key or option fails realize, and
  the error names the line. A time line keeps its grammar: one action of
  `ana=`, `power-loss` or `slow=`, with no option.
- A fused Compare and Write pair (`fused_cw=on`) never matches. Neither
  command of the pair counts toward `#N` or draws for `%PPM`, so
  `@write#N` counts plain Writes only. No action applies to half of a
  pair, which the host asked to run as one atomic unit.
- A comment takes a whole line: `#` after an action is an option, and
  realize refuses it.
- The MDTS check counts extended metadata, as the Read and Write
  handler does, except a PRACT tuple that the controller inserts.
- With no command line, the FTL thread has no schedule to check: one
  pointer test per command, and no decode, count or draw.
- Each action has an effect: `flush-lie`, `fua-lie` (see
  [lies](#lies)), `wb-fail` (see
  [write-back failures](#write-back-failures)), `hang` and `cfs` (see
  [hang and controller fatal status](#hang-and-controller-fatal-status)),
  `power-loss` (see [a cut at a command](#a-cut-at-a-command)), and
  `delay`, `read-unc`, `write-fail` and `sdc` (see
  [one-command faults](#one-command-faults)).
- `ana=` and `slow=` act on time lines only. On a command line each
  selection has no effect, reason `not-modelled`: their change runs
  from the main loop, which a command does not wait for.
- With no `wb-fail` line, none of its hooks runs: the data path tests
  one pointer or one counter. The qtest property `x-fault-sel` reports,
  per command line,
  `<line>:<matched>:<selected>:<applied>:<superseded>:<no-effect>`.
  `x-fault-draw` takes a seed and returns its draws in order.
  `x-fault-hold` parks the FTL thread for that many ms at the next
  matched command, and `x-fault-held` reads 1 while it is parked.
- `query-femu-events` lists the time lines in `events`. Its `state`
  stays `running` while a line can select: a `#N` line before its Nth
  match, or any `%` line. The fault records of the command lines come
  next.

### Lies

A lie makes a command succeed without the durability it claims. The
buffered pages stay volatile, so a later power cut
(`simulate-power-loss`) rolls them back and the host loses a version it
saw acknowledged.

```text
 host                      FTL                          power cut
 ----                      ---                          ---------
 Write A0, Flush           A0 on the media
 Write A1                  buffer: A1 (undo image A0)
 Flush (flush-lie)         no write-back, no wait;
   <-- success             every buffered page: lie mark
                                                        A1 rolled back
 read A --> A0, though the host saw A1 flushed
```

- `flush-lie`: the Flush skips the write-back of the buffer and the
  waits after it, and completes with success. The controller marks and
  counts only the target namespace's pages in `buffered_at_flush_lie`,
  even in a shared FDP buffer. If that namespace has no buffered pages,
  the Flush runs as usual and the lie has no effect.
- `fua-lie`: the FUA Write takes the buffered path, as a Write without
  FUA does. Each buffered page of the write gets the lie mark when the
  write completes; `lie_pages` counts these buffered pages.
- The mark goes with the page. A later Flush or write-back that programs
  the page makes it durable, and a cut then loses nothing. A cut or a
  `wb-fail` that rolls a marked page back counts it in the qtest
  property `x-fault-lie-lost`.
- After the FTL ran the command, the lie writes an `apply` record whose
  `cause` is its `select` record:

| Outcome | Reason | When |
| --- | --- | --- |
| `done` | | the lie took place; the record has its page count |
| `no-effect` | `cmd-failed` | the command failed after the match, for example on a data transfer error |
| `no-effect` | `plp` | working `plp`: the cut writes the buffer back. With no energy left at the cut, the pages roll back as they would with no lie |
| `no-effect` | `no-buffer` | the write buffer takes no write: `vwc=0` with no `plp`, a cache the host disabled, or a failed `plp` in write-through mode |
| `no-effect` | `atomic` | `fua-lie` on a write that `awupf_lbas` makes one transaction: it programs directly |
| `no-effect` | `durable` | no buffered page is left volatile: a Flush over an empty buffer (a write-protected namespace has one), or a FUA Write that a stream or a write-back in the command programmed |

```text
 {"id":2,"cause":1,"origin":"sched-cmd","line":1,"match":2,
  "action":"flush-lie","phase":"apply","step":5,"nsid":1,"sqid":1,
  "cid":4,"opc":0,"fua":false,"slba":0,"nlb":0,"outcome":"done",
  "buffered_at_flush_lie":1}
```

- The checks of the line use the command as the host sent it, so a
  later `@fua` line still matches a FUA Write that `fua-lie` selected.
  The command keeps its FUA bit: the FTL reads the lie from the
  request. The `select` record keeps `fua` true.
- The counters of `x-fault-sel` count the selection. A lie with no
  effect counts as applied there; its `apply` record gives the reason.

### Write-back failures

`wb-fail` marks the buffered pages of the Write it selects. A
write-back that meets a marked page fails it: the page never programs.
A later completion tells the host.

```text
 select (FTL step)       the Write marks each page it buffers: slot S
 write-back meets mark   restore the undo image; lost blocks:
                           mode=unc  Unrecovered Read Error
                           mode=old  the old data (no error)
                         fail record, AER if aer=on
 draining completion     Write Fault (I/O) or Internal Error (Admin)
 report=once             spent when that CQE posts
 report=sticky           every later drain fails, until a reset
```

- A lost block is a block whose bytes or state differ from the undo
  image. A block that no buffered write changed keeps its data.
- A page keeps one mark, the oldest. A Write of the whole page before
  the write-back clears the mark, with a `supersede` record. A
  partial Write keeps it.
- A direct program (FUA, a stream, an `awupf_lbas` transaction) over a
  marked page writes the page back first. The failure fires
  there, and the Write gets Write Fault. Then the direct program of its
  new bytes runs as usual.
- Which completion reports:

| Class | Write-back | The completion that reports |
| --- | --- | --- |
| foreground | a Write at the watermark | that Write |
| drain command | Flush, Write Zeroes, Dataset Management, Copy, Write Uncorrectable | that command, Write Fault |
| drain command | cache disable (Set Features VWC=0), Write Protect (Set Features 84h), Format NVM, Sanitize | that command, Internal Error |
| background | the `plp` write-through switch at enable, a shutdown | the next draining completion |
| power cut | the `plp` write-back of a cut | none: the cut drops every report |

- A completion reports the failures of the namespaces it drains. A
  Write Protect change and a Format drain the namespace they name, or
  all of them for FFFFFFFFh. A cache disable and a Sanitize drain all.
  An I/O command drains its own namespace; a Flush to FFFFFFFFh drains
  all.
- A draining completion is a Flush (not a lying one) or any command
  whose FTL step wrote the buffer back. A Flush over an empty buffer
  reports a sticky failure too. A fused pair reports nothing; its
  failure stays pending.
- A command that `read-unc` or `write-fail` ended reports no failed
  write-back. It keeps its own status and its one Error Information
  entry, and the failure stays pending for the next draining
  completion.
- A failure is pending, then reserved by the completion that reports
  it, then spent when that CQE posts. A CQE that never posts (the
  SQ is deleted, a reset, a cut) puts it back to pending. A reserved
  failure is not reported again by another completion.
- `report=sticky` sets DNR. A Controller Reset ends every report and
  keeps the marks: their pages are still in the buffer. A failed cache
  disable keeps the cache on. A shutdown that meets a failure
  keeps SHST at 00b and sets CFS.
- Error Information log: each failure writes an entry at once, with
  SQID, CID and location FFFFh, the first lost block and the namespace.
  Each reporting completion then adds an entry with its own SQID and
  CID. `csinfo` holds the fault slot in both.
- `aer=on` queues an Error AER (information 04h, log 01h) after the
  entry of the failure, except at a power cut. So the host always finds
  the entry that the AER names. The qtest property `x-fault-wbf-aer`
  counts these AERs, since the reset after a cut drops queued events.
- At most 256 fault slots are live. A selection with no free slot has
  no effect, reason `slots-full`.

| Phase | Outcome | Fields |
| --- | --- | --- |
| `apply` | `marked`, or `no-effect` | `slot`, `pages`; the reasons of a lie, `slots-full`, or `marked` when every page kept an older mark |
| `fail` | `unc` or `old` | `slot`, `lba_mask` (the first 64 blocks), `lost` (every lost block), `found`: `command` or `background`, `status` 640 |
| `report` | `reported` | `slot`, `found`: `self` or `pending`, `status`; the reporting command |
| `supersede` | `superseded` | `slot`; the Write that cleared the mark |

### Hang and controller fatal status

`hang` lets its command run, then holds its CQE. `cfs` holds its
command before it runs and stops the controller. A reclaim gives each
held command back to its queue, with no CQE.

```text
 hang:  FTL step (the command runs) --> poller: no CQE, held
          apply record (done, status = the withheld status)
          x-fault-hung + 1
 cfs:   FTL step: the command parks, unrun; the FTL takes no more
          --> main loop: pause the dataplane, CSTS.CFS = 1
          apply record (done)
 reclaim: Delete SQ (its commands), Controller Reset, shutdown,
          power cut, unplug (all) --> reclaim record, no CQE
```

- A hung command did its work: a hung Write programs its data, and a
  hung Read transfers its data. Its LBA ranges go back, so later
  commands on the same blocks run. Other commands of the same queue and
  of other queues complete as usual.
- An Abort finds no hung command in its SQ, so it is not performed
  (dword 0 bit 0 set), and the command stays held. A Cancel does not
  find it either.
- A hung command reports no `wb-fail` failure. Its failure stays
  pending, and the next draining completion reports it, with `found`
  `pending`.
- The qtest property `x-fault-hung` counts the held commands. A
  Controller Reset takes it back to 0, and the hang line can select
  again.
- After `cfs` the controller fetches no I/O or Admin command, posts no
  CQE and sends no AER. A shutdown does no work: SHST stays 00b and CFS
  stays 1, so a host that waits for it times out (Linux reports a
  shutdown timeout). A Controller Reset clears CFS and gives the parked
  command back; a power cut does too. The parked command never ran, so
  its blocks keep their old data.
- `cfs` needs `power_loss=on`. A time line cannot name `cfs`.
- A reset, a queue deletion or a cut that comes between the park and
  the main loop step ends the park. That step then does nothing. The
  qtest property `x-fault-bh-hold` keeps that step back, and
  `x-fault-parked` reads 1 while a command is parked.

| Phase | Outcome | Fields |
| --- | --- | --- |
| `apply` | `done` | `status` for `hang`: the status its CQE would carry |
| `reclaim` | `reclaimed` | `reason`: `sq-deleted`, `reset`, `shutdown`, `power-cut` or `unplug` |

### A cut at a command

A `power-loss` command line cuts the power before its command runs
(`at=pre`, the only point). The command parks, unrun, as for `cfs`, and
a fence stops the I/O CQEs. Once each poller has seen the fence, the
main loop cuts the power as `simulate-power-loss` does.

```text
 FTL step: the command parks; fence = gen; the FTL takes no more
   pollers: fence set --> ack, post no I/O CQE
   main loop: every poller acked? no --> run again later
              yes --> keep= write-back, rollback, CSTS = 0
                      apply record (the cut summary), chunk records
 a reset, a queue deletion or a cut first --> the park ends, no cut
```

- The fence is a device boundary. After a poller acks, it posts no I/O
  CQE until the park ends, and a CQE that waits at the ack is dropped by
  the cut. A pass that is posting stops before its next CQE. Admin
  commands still run until the cut. `cfs` uses the same fence.
- While a command is parked, the FTL thread does no idle work: no idle
  write-back, idle GC or pSLC fold changes the buffer before the cut.
- A poller that does not ack for about a million main loop passes ends
  the wait with one warning. The park then waits for a reset, a queue
  deletion or a cut.
- The parked command gets no CQE and writes no `reclaim` record: the
  cut summary tells of it. Hung commands are reclaimed as at any cut.
- `keep=PPM` (0 to 1000000, default 0) writes back each buffered page
  with odds PPM before the rollback. `grain=page` (the default) draws
  once a page, `grain=lba` once a block, so a page can tear; realize
  refuses `grain=lba` when `awupf_lbas` is over 1. With FDP the controller
  attempts only the selected pages. If a reclaim group has no space,
  a page in another group can survive only if the draw selected it.
  The draws run in buffer order, from a splitmix64 state of the line that
  starts at `seed=S` (default 0) and goes on from cut to cut. The same
  file and the same buffer give the same pages.
- A kept page with a `wb-fail` mark fails its write-back, as at a PLP
  write-back. A kept page that finds no free line stays volatile. Both
  count as rolled back. With working `plp` the buffer is empty at the
  rollback, so `keep=` changes nothing.
- A lie page that loses a block counts in `x-fault-lie-lost` and in
  `rolled_back_lie_pages`.
- A `power-loss` line needs `power_loss=on`; realize refuses it, and
  `keep=`, `grain=` and `seed=`, without it. A time line `power-loss`
  takes no option and keeps the full rollback.
- `power-loss` and `hang` on the same command: the earlier line in the
  file wins. A cut first leaves the `hang` line `superseded`, with no
  `apply` record.
- A time line `power-loss` or `simulate-power-loss` also writes a cut
  summary and its evidence when the file has a command line. Their
  `origin` is `sched-time` (with the time line in `line`) or `qmp`
  (`line` 0). They name no command and have no `at`. Such a cut before
  the BH of a park gives the parked command back with a `reclaim`
  record, reason `power-cut`; the BH then does nothing.
- With `durable_at_done`, the evidence names only buffered pages, so a
  cut that also gave back programs sets `truncated`.

```text
 buffer at the cut:  p0  p1  p2  p3  p4      keep=400000
 draws:              K   .   K   .   .
 result:             p0, p2 written back; p1, p3, p4 rolled back
 chunk 0  rolled_back  [[1,8,8],[1,24,16]]    (p1; p3 and p4 merged)
 chunk 1  kept         [[1,0,8],[1,16,8]]
```

The `apply` record is the cut summary. The evidence follows in up to 8
`evidence` records, each with up to 8 ranges `[nsid, slba, nlb]` of one
kind; `rolled_back` chunks come first. The ranges of one kind are
sorted by `nsid` and `slba`, and ranges that touch or overlap merge.
So the ranges are not in buffer order: pages leave the buffer
interleaved, and one file extent still gives one range. A full store
of one kind merges before it drops a range. A cut that drops a range,
or has more ranges than the chunks hold, sets `truncated`. The test
must then call the evidence incomplete.

| Field | Record | Meaning |
| --- | --- | --- |
| `at` | summary | `pre` |
| `rolled_back_pages` | summary | buffered pages with a block rolled back |
| `rolled_back_lie_pages` | summary | of those, the pages a lie called durable |
| `kept_pages` | summary | pages written back, whole or in part; a torn page counts here and above |
| `ranges` | summary | the ranges of both kinds after merges, plus those dropped |
| `chunks` | both | the chunk records of the cut |
| `truncated` | summary | a range was dropped, or the chunks do not hold every range |
| `cqe_publish_boundary` | summary | I/O CQEs the controller posted since realize, up to the cut; whether the host read them is not known |
| `chunk` | chunk | its index, from 0; `cause` names the summary |
| `kind` | chunk | `rolled_back` or `kept` |
| `r` | chunk | the ranges; QMP gives each as `nsid`, `slba` and `nlb` |

```text
 {"id":12,"cause":11,"origin":"sched-cmd","line":2,"match":1,
  "action":"power-loss","phase":"apply",...,"outcome":"done",
  "at":"pre","rolled_back_pages":3,"rolled_back_lie_pages":0,
  "kept_pages":2,"ranges":4,"chunks":2,"truncated":false,
  "cqe_publish_boundary":118}
 {"id":13,"cause":12,...,"phase":"evidence",...,"chunk":0,"chunks":2,
  "kind":"rolled_back","r":[[1,8,8],[1,24,16]]}
```

### One-command faults

These actions change one command and nothing after it. Each writes an
`apply` record once the FTL has run the command; its `cause` is the
`select` record.

```text
 FTL step: match --> select record --> FTL call --> FTL status S
   S is success:   delay       expire time + ms: the CQE posts ms later
                   read-unc    Unrecovered Read Error, DNR
                   write-fail  Write Fault
                   apply record "done"
   S is an error:  the command keeps S; apply record "no-effect",
                   reason cmd-failed
 sdc: the install of the page that holds the block takes the fault
```

- `delay ms=D` holds the CQE of its command for D ms more, 1 to 600000.
  The command runs as usual and other commands complete in the
  meantime. A winning `hang` gives the `delay` no effect, reason `hang`,
  as no CQE comes.
- The poller adds the delay after the link, engine and firmware
  bookings (`pcie_bandwidth_mbps`, `crypto_mbps`, `fw_cores`), so it
  moves no other command. `nr_model_ns` counts the delay, and the
  `io_trace` time `t_cqe_ns` shows it.
- `read-unc` and `write-fail` give the status, the SMART media error
  count and the Error Information entry that `err_read_unc_ppm` and
  `err_write_fail_ppm` give, with location `slba` and the first block of
  the command. The data the command moved stays, as with those
  properties. They need no `power_loss`. A `write-fail` takes a Write,
  a FUA Write or a Write Zeroes; a `read-unc` takes a Read.
- `read-unc` and `write-fail` take no draw of `err_read_unc_ppm` or
  `err_write_fail_ppm`, so a line leaves those faults on the same
  commands. A command that one of them failed first has no effect,
  reason `cmd-failed`, and gets no `prop` record.
- The failure check uses the status the FTL gave, before any line of
  the step changed it. So a `delay` beside a `write-fail` still applies.
- `sdc kind=K` puts fault K (`flip`, `lost` or `misdirect`, as
  `sdc_kind`) on block `lba=L` of its Write, or on the first block of
  the Write with no `lba=`. It needs `sdc=on`, so the FTL thread
  installs each page of the Write. The draws of `sdc_ppm` and the `x-sdc`
  slot run for each install as without the line, then the install that
  holds the block takes K in place of their result. So every later
  fault of `sdc_ppm` stays where it was.
- When the draws gave that install a fault, a second record names it:
  origin `prop`, outcome `superseded`, its own `sdc_kind` and `sdc_lba`,
  and `cause` the `apply` record.
- `sdc_lba` names one block. A `flip` spoils that block only. A `lost`
  or `misdirect` fault spoils each block of the page install that holds
  it, and `misdirect` also the page after it.
- An `sdc` line with `lba=` outside the Write has no effect, reason
  `outside`, at the selection. An `sdc` whose Write fails before it
  installs the block has no effect, reason `cmd-failed`. One that
  installed the block is `done`, even if the Write fails later: the
  stored bytes are wrong. FDP supports scheduled `sdc` actions as well as
  fault draws and `x-sdc`. With `durable_at_done`, use `flip` or `lost`.
  The journal cannot restore the destination of a misdirected write.

| Action | `apply` outcome | Fields |
| --- | --- | --- |
| `delay` | `done`, or `no-effect` | `ms` |
| `read-unc` | `done`, or `no-effect` | `status` 17025 (4281h) |
| `write-fail` | `done`, or `no-effect` | `status` 640 (280h) |
| `sdc` | `done`, or `no-effect` | `sdc_kind`, `sdc_lba` (QMP: `sdc-kind`, `sdc-lba`) |

```text
 {"id":2,"cause":1,"origin":"sched-cmd","line":1,"match":2,
  "action":"delay","phase":"apply","step":4,"nsid":1,"sqid":1,
  "cid":3,"opc":1,"fua":false,"slba":8,"nlb":8,"outcome":"done",
  "ms":2000}
```

### Fault records

Each command that a command line selects writes one record per line
that selected it, in file order. A record tells what the line did with
the command. It is an observation, never an instruction to replay. The
records go to a ring of `events_max_faults` slots (1 to 65536, default
4096). A record has 208 bytes and a slot 216, with its sequence word.
Realize allocates the ring only for a file with a command line.

```text
 FTL thread                        ring       readers
 ----------                        ----       -------
 step++ (each command)
 match --> one record per line --> slot  --> query-femu-events "faults"
           id = next id (always)         \-> writer thread (events_log):
                                             write one JSON line, then
                                             free the slot
```

| Field | Meaning |
| --- | --- |
| `id` | from 1; each record takes one, stored or dropped |
| `origin` | `sched-cmd`: a command line; `sched-time` or `qmp`: a cut summary and its evidence; `prop`: an `sdc_ppm` or `x-sdc` fault that an `sdc` line replaced |
| `line`, `match` | the line, and its matches so far, this one too |
| `action`, `phase` | the action of the line; `select`, or `apply` for what came of a `delay`, `read-unc`, `write-fail`, `sdc`, lie, `wb-fail`, `hang`, `cfs` or `power-loss`; `fail`, `report` and `supersede` for a `wb-fail` mark; `reclaim` for a held command that went back; `evidence` for a chunk of a cut |
| `step` | commands the FTL thread took so far, this one too |
| `nsid`, `sqid`, `cid`, `opc`, `fua`, `slba`, `nlb` | the command as the host sent it; `slba` and `nlb` are 0 for a Flush |
| `outcome` | `selected`, `superseded` or `no-effect`; `done` for an `apply` record; `superseded` for a `prop` record; `marked`, `unc`, `old` and `reported` for `wb-fail`; `reclaimed` for a `reclaim` record |
| `reason` | for `no-effect`: `fua`, `pre` or `hang`; for a lie also `plp`, `atomic`, `no-buffer`, `cmd-failed` or `durable`; for `wb-fail` also `slots-full` and `marked`; `cmd-failed` for `delay`, `read-unc`, `write-fail` and `sdc`; `outside` for `sdc`; `not-modelled` for `ana=` and `slow=`; for `reclaimed`: the path |
| `buffered_at_flush_lie`, `lie_pages` | for a `done` lie: the pages it left volatile (QMP: `buffered-at-flush-lie`, `lie-pages`) |
| `cause` | the id of the parent record: an `apply` record names its `select` record |
| `status` | the status a `fail` or `report` record carries, the withheld status of a `hang`, or the status a `done` `read-unc` or `write-fail` gave; absent for none |
| `ms`, `sdc_kind`, `sdc_lba` | see [one-command faults](#one-command-faults) |
| `slot`, `pages`, `lba_mask`, `lost`, `found` | `wb-fail` only, see [write-back failures](#write-back-failures) (QMP: `lba-mask`) |

```text
 {"id":3,"origin":"sched-cmd","line":2,"match":2,"action":"wb-fail",
  "phase":"select","step":3,"nsid":1,"sqid":1,"cid":5,"opc":1,
  "fua":false,"slba":0,"nlb":1,"outcome":"superseded"}
```

The ring has two overflow rules. Neither is silent.

| `events_log` | Ring | When it is full |
| --- | --- | --- |
| unset | the last `events_max_faults` records | the oldest gives way; `overwritten` counts it |
| a host file | the records not yet written | the new record is dropped; `dropped` counts it, `dropped-ids` names the first 16 id ranges |

- `query-femu-events` adds `step`, `faults`, `last-id`, `dropped`,
  `dropped-ids`, `overwritten` and `log-error` for a file with a command
  line. A file of time lines only has none of them, and the FTL thread
  counts no step for it. `faults` gives at most the newest 4096 records;
  `events_log` keeps them all.
- Ids come from their own counter. A dropped record leaves a gap that
  `dropped-ids` names, and a later child record can still name it.
- `events_log` needs a command line in `events_file`. Realize opens the
  file write-only to append. It takes only a regular file, `/dev/null`
  or `/dev/full`, and refuses:
  - a FIFO, a socket, a directory or another device: a FIFO with no
    reader would stall the writer;
  - a link to nothing;
  - a regular file that a `persist_file`, `pel_file`, `io_trace` or
    `events_log` of a device uses, or the device's own `events_file`,
    by an alias or a hard link too; several devices may share
    `/dev/null` or `/dev/full`;
  - a file whose last line has no newline: the next record would join
    that partial line. A file that the QEMU user cannot read skips this
    check.
- A later device refuses a `pel_file` or `persist_file` on a live
  `events_log`, and `femu-save-data` refuses it as a target. Their save
  by rename would replace the log.
- A thread of its own writes the file, so a slow file never holds the
  main loop. It frees a slot only after it writes its line. A write
  error stops the file, not the run: later records free their slots
  unwritten, `log-error` says why, and QEMU reports the first error.
- Unplug and QEMU exit stop the writer after it writes what the ring
  holds at that time. QEMU then reports the records that did not reach
  the file: the dropped ones, the ones freed after a write error, and
  any that came later. A close error is reported too. A realize that
  fails after the writer started also stops it. Exit waits for the
  writer, so a file that stalls also stalls the exit.
- The FTL thread, the pollers (`hang`) and the main loop (`wb-fail`,
  `cfs`, a reclaim) write records under one lock. The query takes no
  lock. A record moves as 64-bit atomic words between two reads of
  the slot's sequence word, so a read skips a record that the producer
  replaces during the copy.
- Two runs with equal input (file, seeds and command stream) make equal
  selections. Their `events_log` files are equal only when neither run
  loses a record: a full ring drops by timing, and a host error stops a
  file. With a different seed, the selections first differ at the match
  where one draw is below PPM and the other is not; a different draw on
  the same side changes nothing. The qtest `fsched-replay` checks both
  with no record lost.
- The qtest property `x-fault-log-hold` stops the `events_log` writer, so
  a test can fill the ring.

## A slow die (die_slow)

With `die_slow=on`, the QOM property `die-slow` (or a `slow=` action of
`events_file`) sets the array time of one LUN in percent of nominal.
The LUN stays busy longer, so later ops on it wait: real contention,
not a delay added at completion.

```text
 die-slow "0:1:500"  --> LUN 1 of channel 0: tR, tPROG, tBERS x 5
 thermal throttle first, then the die factor; ECC and bus phases unchanged
 die-slow "0:1:100"  --> back to nominal, for ops booked from then on
```

- The factor applies when an op is booked. Work booked before a change
  keeps its length, so a backlog stays after the die is fast again.
- It covers host, GC, fold, translation page, multi-plane, copyback and
  two-pass ops of bbssd and CSD namespaces. GC with its delay off stays
  untimed. The CSD NVM-to-AFDM copy takes a fixed `pg_rd_lat`, not this.
- A controller reset keeps the factors: they model the media.
- One namespace only: `<ch>:<lun>` names no namespace, so `namespaces`
  above 1 and `ns_mgmt` are refused.
- `query-femu` lists each slow LUN and its factor under `media`,
  `slow-luns`.

## Waits per die (die_stats)

With `die_stats=on`, the media counts, for each LUN, the array bookings,
the ones that waited for a busy LUN, the wait and the array time.
`query-femu` kind `dies` lists them, and names the LUN with the most
wait.

```text
 booking: one array op (a multi-plane group 1, a copyback 2)
 could start at e, started at s, holds the array for a
   ops += 1 ; s > e --> waits += 1, wait-ns += s - e ; array-ns += a
```

- The counters cover every booked op: host, GC, folds and translation
  pages. GC that is not timed books nothing.
- `array-ns` can exceed the elapsed time when planes overlap.
- Plane reads (with more than one plane), suspend, read priority, cache
  reads and the bus phases choose their starts another way;
  `die_stats` refuses them for now. FDP and a `femu-subsys` are refused
  too. A setting that has no effect (`plane_reads` with one plane) is
  accepted.
- Off, the media gets no table and the timing is as before.

### Per-die energy and temperature

With `die_stats=on`, set both `die_thermal_tau_ms` and `die_thermal_r`
above zero and supply at least one of `energy_read_nj`, `energy_prog_nj`
and `energy_erase_nj`. A zero price contributes no energy. The same
`query-femu` die records then include `energy-nj`, `active-power-uw`
(energy divided by total booked array time), `temperature-mk` and
`peak-mk`. A multi-plane booking pays once per plane. Copyback pays for
read and program, and a second program pass pays the program price.

Each die starts at the configured `temperature` in kelvin. The model
advances one implicit Euler step per idle gap and one per booking.
For a duration D and time constant T in ns, energy E in nJ and resistance
R in mK/mW, the new rise in microkelvin is
`(old_rise * T + E * R * 1000000) / (T + D)`. Idle gaps have E = 0.
A query samples at the later of device time and the die's last booked
end, without changing future results. The model measures independent
dynamic heating. It excludes package idle power, leaves controller
throttling unchanged and starts fresh with the die statistics.

## Ready and recovery time

A real SSD takes time to come ready after CC.EN, and longer after an
unsafe power cut, while it rebuilds its state. `ready_ms` and
`recovery_ms` model this. Both are 0 by default: ready at once.

```text
 CC.EN 0 -> 1 --> admin queues set up, CSTS.RDY = 0
              --> ready_ms later (recovery_ms after a power cut) --> RDY = 1
 admin doorbells before RDY: the value is kept, the commands run at RDY
 CC.EN 1 -> 0 or a power cut before RDY --> the start ends; enable again
```

- The time is guest time (the QEMU virtual clock). It stops while the VM
  is stopped. An `events_file` power cut runs on host time, so it can
  end a start while the VM is stopped.
- A power cut (`simulate-power-loss` or an `events_file`
  `power-loss`) makes the next successful start a recovery, unless the
  shutdown had completed (SHST 10b). A completed shutdown does not end a
  recovery an earlier cut asked for. A start that a reset or another cut
  ends does not count.
- `recovery_ms` 0 uses `ready_ms`. Both are nominal times below
  7500 ms, the CAP.TO and CRTO the host reads. Start-up work and timer
  latency add to them, so a value near 7500 ms can exceed the host limit.
- Recovery only delays CSTS.RDY. The roll back of buffered writes still
  happens at the cut.
- A system reset ends a start under way, with or without `ocp`.
- `shutdown_ms` holds CSTS.SHST at 01b (in progress) that long after a
  shutdown, then 10b. The flush and the teardown are done before 01b,
  so a power cut during 01b loses nothing, but it counts as an unsafe
  shutdown. A reset or a power cut ends the 01b time; a second
  notification does not restart it. Keep it below 5000 ms, the time a
  Linux host waits by default.
- A failed start (CSTS.CFS) does not take part: the admin queue then
  behaves as before.

## CXL SSD counters

The `femu-cxl-ssd` counters are QOM properties, read on the host through
QMP. Add a QMP socket to the `run-cxlssd.sh` command line
(`-qmp unix:/tmp/qmp.sock,server=on,wait=off`), then on the host, from the
QEMU source tree:

```sh
export QMP_SOCKET=/tmp/qmp.sock
scripts/qmp/qom-get /machine/peripheral/cxlssd.cache-misses
scripts/qmp/qom-get /machine/peripheral/cxlssd.media-time-ns
scripts/qmp/qom-get /machine/peripheral/cxlssd.media-full
```

`cxlssd` is the `id=` that `run-cxlssd.sh` gives the device.

- `stats-reset` clears the cache, prefetch and caching API (`cca-*`) event
  counters. It copies the cache and prefetch counters to the `last-*`
  properties first. It does not clear the media
  counters (`media-reads`, `media-writes`, `media-time-ns`) or the `der-*`
  counters, so measure those as differences between two reads.
- `media-full` must stay 0. A non-zero value means some NAND programs found
  no free page and were not timed, and the run is not valid. The
  over-provisioning rule at realize keeps it at 0.
- `gc-stalls` and `gc-stall-ns` show how often and how long writes waited
  for forced garbage collection. Take differences, as for the media
  counters. `gc-stall-max-ns` is the longest single wait. Waits of a second
  or more come from the NAND timing or queued NAND work; more
  `blocks-per-plane` make them shorter.
- Accesses served through a direct mapping (`der=memslot` or `cylon`) never
  reach QEMU and are not counted as hits.

The full list is in
[runtime properties](../reference/runtime-properties.md#femu-cxl-ssd-cxl-type-3-ssd).

## Latency and throughput with fio

Use `--direct=1` so the guest page cache does not answer for the device.
Report the completion latency (`clat`) percentiles, not only the mean.

### NoSSD

NoSSD has no media time, so it measures FEMU's own path. Unwritten blocks
read as fast as written ones.

```sh
sudo fio --name=lat --filename=/dev/nvme0n1 --direct=1 --ioengine=io_uring \
    --rw=randread --bs=4k --iodepth=1 --runtime=30 --time_based
sudo fio --name=tput --filename=/dev/nvme0n1 --direct=1 --ioengine=io_uring \
    --rw=randread --bs=4k --iodepth=64 --numjobs=4 --group_reporting \
    --runtime=30 --time_based
```

For throughput beyond one poller, see
[pollers and queues](performance-tuning.md#pollers-and-queues).

### BlackBox and CSD

A read of a page that was never written costs no NAND time. Fill the range
first, then read it:

```sh
sudo fio --name=fill --filename=/dev/nvme0n1 --direct=1 --ioengine=libaio \
    --rw=write --bs=128k --iodepth=16 --size=4G
sudo fio --name=rr --filename=/dev/nvme0n1 --direct=1 --ioengine=libaio \
    --rw=randread --bs=4k --iodepth=1 --size=4G --runtime=30 --time_based
```

On an idle device at queue depth 1, a 4 KiB read takes about `pg_rd_lat`
(40 us by default) plus the guest's and the poller's overhead, and a 4 KiB
write about `pg_wr_lat` (200 us) when there is no write buffer. Measure the
overhead on a NoSSD device with the same guest and subtract it.

To see GC in the latency, age the device first: random writes over the
whole namespace, several times, until the C0h WAF stops rising. Then
measure. The tail percentiles (`clat` 99th and above) show GC; the median
mostly does not.

### ZNS

Write sequentially inside zones, and reset the zones between runs:

```sh
sudo fio --name=zns --filename=/dev/nvme0n1 --direct=1 --ioengine=psync \
    --zonemode=zbd --rw=write --bs=128k --size=1G
sudo fio --name=zr --filename=/dev/nvme0n1 --direct=1 --ioengine=psync \
    --zonemode=zbd --rw=randread --bs=4k --size=1G --runtime=30 --time_based
sudo blkzone reset /dev/nvme0n1
```

A write costs 1 us per 4 KiB page while it fits in the zone's write cache;
the write that fills the cache pays for programming it
([timing model](../concepts/timing-model.md#zns-write-cache)).

### FDP

fio places data with its `io_uring_cmd` engine on the generic node. Run the
same job with and without `--fdp=1` and compare the WAF:

```sh
sudo fio --name=fdp --filename=/dev/ng0n1 --ioengine=io_uring_cmd --cmd_type=nvme \
    --fdp=1 --fdp_pli=0,1,2,3 --rw=randwrite --bs=4k --iodepth=16 --size=4G
```

### KV, OCSSD and CXL

- KV has no block device, and fio has no key-value engine. Time the
  passthrough commands in your own program; `kv-probe.c` is a starting
  point ([KV guide](../modes/kvssd.md#with-kv-probe)).
- OCSSD needs a guest kernel older than 5.15 with pblk, or SPDK
  ([OCSSD guide](../modes/ocssd.md)).
- For the CXL SSD, run your workload on the DAX device or NUMA node of the
  region ([CXL SSD guide](../modes/cxl-ssd.md#creating-the-region-in-the-guest)),
  and read the QOM counters above before and after.

## Repeatable numbers

1. **Fix the host.** Pin vCPUs, pollers and the FTL thread to their own
   cores, set the CPU frequency policy to performance, and keep other work
   off those cores ([performance tuning](performance-tuning.md)).
2. **Record the setup.** The FEMU commit, the `-device` line
   (`run-blackbox.sh`, `run-blackbox-fdp.sh` and `run-csd.sh` print it;
   `DRY_RUN=1 ../femu-scripts/run-cxlssd.sh` prints the CXL command), the guest kernel and the fio job file. A number without these
   cannot be compared.
3. **Start from a known state.** Restart QEMU between configurations. The
   device memory and the counters start from zero when QEMU starts, unless
   a `persist_file` loads saved data (and with `persist_ftl`, saved
   counters). A guest reboot or controller reset keeps both. A checkpoint
   with `persist_load_only=on` gives each run the same state. A namespace created with
   namespace management starts its counters at zero, and deleting one
   removes its counts from C0h. Then precondition: fill the range you will read,
   and for steady-state write numbers, overwrite at random until the WAF
   stops changing. To decide when it stops, run the writes in rounds of
   equal length (for example `--runtime=60` each, with
   `--output-format=json --output=round-N.json`) and give the rounds, in
   order, to `femu-steady-state.py`. It applies the SNIA PTS rule: over the
   last 5 rounds, the spread is at most 20% and the trend at most 10% of the
   average. Measure only after the round it reports:

   ```sh
   python3 hw/femu/scripts/femu-steady-state.py round-*.json
   ```

   Sort the names by number if there are more than nine rounds. Per-round
   WAF values, one per line, work too.
4. **Measure intervals, not totals.** Read C0h, SMART or the QOM counters
   before and after each run and use the differences.
5. **Run long enough, more than once.** Use `--time_based` with a
   `--ramp_time`, run each point at least three times, and report the median
   and the spread.
6. **Check FEMU kept up.** On a BlackBox controller, vendor command 0xEF
   with CDW10 5 prints to QEMU's console how many completions were posted 20
   us or more after they were due, out of all completions, and resets both
   counts. `run-blackbox.sh` copies the console to `build-femu/log`. Its
   standard output goes through a pipe there, so the line can appear only
   later; put `stdbuf -oL` in front of `./qemu-system-x86_64` on the
   launcher's `sudo` line to see it at once. Reset the counts before a run,
   read them after:

   ```sh
   sudo nvme admin-passthru /dev/nvme0 --opcode=0xef --cdw10=5
   ```

   The line ends with the two counts as `A/B`. If A is more than a small
   share of B, the pollers did not get enough CPU and the latencies are
   longer than the model.
7. **Keep the timing switches in mind.** 0xEF codes 2 and 4 turn GC time and
   NAND time off until you turn them back on with 1 and 3, and code 3
   restores the built-in times, not the ones on your command line
   ([timing model](../concepts/timing-model.md#changing-timing-at-run-time)).
   Restart QEMU after using them.

## Compare mixed workloads across builds

Run the following on a Linux KVM host from the source tree. Supply two
x86-64 QEMU executables with their firmware, a Linux kernel with PCI,
NVMe, devtmpfs, io_uring, timerfd and initramfs built in, and a gzip
initramfs containing /bin/sh, /bin/busybox, /bin/fio and their libraries.
The host needs Python 3, cpio, and enough physical cores to pin four
vCPUs, four pollers and one FTL thread with a separate helper placement.
Use an empty machine where possible. Check the memory lock limit before
comparing latency.

```sh
python3 hw/femu/scripts/femu-mixed-bench.py \
    --base "$BASE_QEMU" --next "$NEXT_QEMU" --kernel "$KERNEL" \
    --initrd "$INITRD" --pairs 4 --out "$NEW_RESULT_DIR"
```

Choose a new output directory. Each trial boots a fresh 1 GiB emulated
device with a temporary initramfs overlay. The script alternates build
order and runs both BBSSD and FDP. FDP uses the default placement handle.
The guest prewrites 256 MiB and then runs random reads, a 70/30 random
mix and random writes in order on that same device. Each phase issues
8 GiB at 4 KiB across four disjoint 64 MiB regions with depth 32 per
worker. Later phases inherit earlier media state. Locks can still collide
because ranges 4 MiB apart share a stripe.

The script checks worker counts, matching I/O counts per worker,
controller byte deltas, placement and guest exit status. Keep the serial
logs and per-run JSON alongside the input hashes. In `summary.json`,
each mode has per-phase IOPS for every run, paired candidate/baseline
ratios and medians. IOPS uses the longest fio worker runtime as an
estimate of elapsed I/O time. Tail latency is the worst worker's p99
completion latency for each direction. CPU time covers surviving QEMU
threads including vCPUs during fio startup, execution and exit. Serial
transfer of the JSON is outside that interval. The two pressure counters
are phase deltas. Inspect individual runs and memory pinning warnings
before interpreting a median. A single pair only checks the harness.

### Separate scheduling delays from changes in the build

To check host variation, supply the same binary twice. Both slots use
adaptive polling by default. To measure the cost of polling with one
binary, set `--base-poll adaptive --next-poll busy`. Keep polling modes
equal when comparing code changes.

On Linux hosts with task scheduler accounting, each phase records the
CPU time, time runnable but waiting for a CPU, and number of scheduling
slices for each surviving QEMU thread. The summary records the largest
wait as a percentage of phase wall time among the pinned vCPUs, pollers
and FTL thread for every measured phase. The per-build median of
`wait_us_per_io` includes helper threads. Waits can overlap, so adding
them does not give the time a guest lost. Sleeping while idle does not
count as runnable delay.

Choose a maximum acceptable delay before starting a comparison. For
example, `--max-wait-pct 5` fails the command after saving all results
if any pinned worker spent more than 5% of a measured phase waiting for
a CPU. The prefill is excluded. Check `scheduling` in `summary.json`
for the affected threads. The medians include every pair. Without the
option, the benchmark reports delays without imposing a limit. On hosts
without scheduler accounting it falls back to CPU ticks and rejects a
requested wait limit.

## Compare an SR-IOV PF and VF

Use the mixed benchmark's guest prerequisites above, plus Linux PCI
IOV support, at least three CPUs enabled in the guest kernel, BusyBox
cmp, host task scheduler accounting and a host compiler with static
libc. Give eight distinct physical cores on one NUMA node.
Assign three vCPUs first, then active poller and FTL, idle
poller and FTL, then helper threads. The example CPU numbers must be
adapted to the host topology. On multiple sockets, bind memory to the
same node before launching the script.

```sh
python3 hw/femu/scripts/femu-vf-bench.py --qemu "$QEMU" \
    --kernel "$KERNEL" --initrd "$INITRD" --out "$NEW_RESULT_DIR" \
    --cpus 0 2 4 6 8 12 13 14 --pairs 3 --depths 32 171
```

Each side boots a fresh 512 MiB BBSSD with 16 channels and eight LUNs
per channel. The guest enables one VF with four VQs including admin and
four VIs. It checks that both functions expose three I/O queues, the
same CPU mapping and four vectors. Native multipath is disabled. Each
function has one adaptive poller and one FTL thread. A 384 MiB prefill
identifies the active FTL by CPU time before pinning. Ambiguous thread
assignments stop the comparison.

Every seed runs on both paths, alternating which goes first. The default
is three workers. Each fio worker issues 512 MiB of 4 KiB requests in
its own 128 MiB region per phase. Random reads precede a 70/30 mix and
then random writes. Use `--read-rate 100000` for a separate comparison targeting
300,000 read IOPS across three workers. The independent `--write-rate`
option sets the randwrite IOPS per worker. Zero leaves a phase uncapped.

Use `--workers 1`, `--workers 2` or `--workers 3` with separate output
directories to vary active jobs while keeping the three vCPUs, prefill,
controller geometry and host placement fixed. Workers use consecutive
CPUs starting at CPU 0. For fewer than three workers, both functions
must map their queues to CPUs 0, 1 and 2 in that order. With
`--kvm-stats`, every assigned queue must interrupt and all unused queues
must stay idle during each measured phase.

By default depth, region size, work and rate limits are per worker. Adding workers
also increases total depth, address coverage and data transferred. For a
fixed aggregate rate, divide it by the number of workers and choose a
compatible burst interval. The report checks the worker count and CPU
binding in the fio records and rejects changes within a comparison.

Add `--fixed-work` to divide the 384 MiB address range and 1,536 MiB
of I/O per phase evenly among workers. Each replay then reads 275,250
blocks and writes 117,966 across four shuffled passes. Worker count
changes the partition and access order. Depth, rate and burst size
remain per worker. For a fixed aggregate depth of 510 and 24,000 mixed
IOPS, use the following settings with `--mixed-start-ms 100` and
`--drain-mixed-bursts`.

| Workers | Depth | Read rate | Mixed rate | Mixed burst | Write rate |
| --- | --- | --- | --- | --- | --- |
| 1 | 510 | 150000 | 24000 | 24 | 72000 |
| 2 | 255 | 75000 | 12000 | 12 | 36000 |
| 3 | 170 | 50000 | 8000 | 8 | 24000 |

### Match offered load across PF and VF

For example, add these options to the command above to request 150,000
read IOPS, 24,000 mixed IOPS and 72,000 write IOPS across three workers.

```sh
--read-rate 50000 --mixed-rate 8000 --mixed-burst 8 --write-rate 24000 \
    --max-rate-error-pct 5
```

A nonzero `--mixed-rate` defaults to timed fio v3 replay. With native
per-direction rate limits fio can change the number of reads and writes
even with the same random seed. Before prefill the guest generates four
shuffled passes over each worker's own 128 MiB region with 91,750 reads
and 39,322 writes per worker. fio redirects each trace to the selected
function. Use the same helper binary and seed for comparisons.

By default each request has its own scheduled time. `--mixed-burst 8`
groups eight requests at each scheduled time, one group per millisecond
at 8,000 IOPS per worker. This changes the arrival pattern and can
affect both latency and CPU. Compare like burst sizes only. The measured
CPU includes the guest's fio trace parsing and replay overhead.

For fio 3.36, add `--mixed-start-ms 500` to the example to use absolute
deadlines. The helper keeps the same offsets, directions and worker
counts. It writes a v2 wait record before each burst, starting 500 ms
after fio sets its shared clock. The next burst is due at 501 ms even
if a worker was descheduled during the first burst. Late workers can
issue several bursts back to back. Choose a start time that allows
for guest startup and trace parsing. The default value of zero keeps
v3 replay. Absolute mode requires equal bursts covering 131,072
requests per worker and an integral number of milliseconds between
bursts. The benchmark checks the guest fio version because the wait
record timing depends on how that version implements replay.

The reported job runtime includes the initial wait after the worker
starts. No time is subtracted to meet the requested rate. Absolute
waits also change how fio handles completions between bursts, which
can affect observed latency and CPU. Keep the same replay mode and
start time across sides and trials.

With absolute waits, fio can delay collecting completions until the
queue fills. At a low offered rate and a high queue depth this delay
can dominate the reported completion latency. Inspect each job's
`iodepth_level` in the raw JSON.

To drain every burst, use `--drain-mixed-bursts` with
`--mixed-start-ms`. After issuing each burst, fio collects all its
completions and requests a one-microsecond pause. At most one burst
per worker is outstanding, even if the configured queue depth is
larger. Late bursts can delay subsequent submissions. Check the rate
errors again and compare only runs with the same drain policy.
A difference in fio latency between policies includes changes in
completion collection and concurrency.

Inspect `target_fraction` per phase and `worker_rate_error_pct` for each
worker in each trial. Errors are signed percentages of the requested
IOPS using individual fio job runtimes. The optional tolerance check
writes the report and exits unsuccessfully if any absolute worker error
exceeds the limit. Normal completion alone cannot establish matching
rates when the check is omitted. These are average rates over a job,
with no guarantee of meeting every scheduled timestamp.

### Interpret the PF and VF results

The script checks each function's byte deltas against fio, verifies
that the peer stays idle, compares the first 64 KiB across paths and
requires GC copies and erases during random writes. It keeps raw logs
and JSON. In `report.json`, throughput uses the longest worker runtime.
Each directional p50 and p99 is the largest worker percentile. CPU
time includes guest vCPUs and QEMU workers during the guest phase,
including fio setup. GC deltas come from the shared PF media. Report
paired VF/PF ratios separately from the medians of absolute results.
Review scheduler delays and unlocked memory warnings before attributing
differences to the controller.

### Separate controller latency from GC policy effects

Add `--io-causes` to collect each active function's stage histograms
and critical-path waits. The benchmark reads and clears them after
prefill and each phase, outside the CPU measurement window. It checks
read and write counts against fio and reconciles each total-time band
with modeled time plus past-due time. Stage means include queueing.
The FTL thread's CPU use appears separately in `ftl_us_per_io`.

The slow group starts at bucket 24 (16,777,216 ns) of controller total
time. Its count and cumulative nanoseconds cover both reads and writes.
These are controller measurements, distinct from fio percentiles.
Wait labels identify the immediately preceding booking. A host program
can itself have waited for an erase. Parallel waits are excluded.
The raw snapshots retain every band and cause.

Repeat with `--io-causes --gc-pace` in a new output directory to compare
paced copying with whole-line collection. Keep instrumentation equal.
Check median latency, p99, copies, erases, throughput and CPU together.
Pacing changes simulated media scheduling and can increase the median.

### Measure VM exits and interrupt batching

Use `--kvm-stats` on an x86 KVM host that exports vCPU statistics via
QMP. The guest needs a mounted procfs with separate NVMe queue IRQs.
The benchmark samples all three vCPUs before and after each fio phase,
outside the scheduler measurements. It reports exits, MMIO exits, halt
exits and interrupt injections per I/O. Guest queue interrupt counts
come from Linux and exclude the admin queues. KVM interrupt injections
can be zero even when the guest receives MSI-X interrupts.

`halt_poll_us_per_io` sums elapsed successful and unsuccessful halt
polling across vCPUs. It can overlap the scheduler CPU measurements
and includes elapsed time during preemption. Do not add it to CPU
time or subtract it to estimate guest execution time. The separate
`halt_wait_ns_per_io` counter includes time spent blocked.

For a paired experiment, repeat the same command in a new output
directory with `--coalesce8`. This sets and reads back NVMe Feature 08h
on both guest controllers before prefill. The threshold is eight
completions per vector and the timer is 100 us. Compare guest interrupts,
VM exits, halt polling, CPU per I/O and latency at the same depths and
seeds. Neither option changes host KVM settings.

### Isolate KVM halt polling for one VM

Run the same PF/VF command twice in separate output directories with
`--kvm-stats --host-halt-poll on` and `--kvm-stats --host-halt-poll off`.
Use the same x86 Linux kernel with built-in KVM guest support, CPU idle,
the haltpoll driver and its governor. Linux 6.12 uses
`CONFIG_KVM_GUEST=y`, `CONFIG_CPU_IDLE=y`, `CONFIG_HALTPOLL_CPUIDLE=y`
and `CONFIG_CPU_IDLE_GOV_HALTPOLL=y`. The host must support KVM poll
control and have a nonzero halt polling budget.

Both settings force the Linux haltpoll driver with a zero guest poll
budget. The guest checks its driver, governor and budget before I/O.
With `off`, QEMU exposes KVM poll control so Linux disables host polling
on each guest vCPU. With `on`, QEMU hides that feature and KVM retains
its host policy. Linux may log that the host lacks poll control in this
case. The report rejects a measured phase with any host polling time
for `off` or no observed polling time for `on`. A workload that never
halts cannot establish an active polling baseline.

The default leaves the CPU model and guest idle policy unchanged.
These options never write host module parameters. Compare CPU per I/O
alongside throughput and latency for each workload and queue depth.

## Digital-twin calibration and live browser microscope

- **Black-box SSD calibration (`hw/femu/tools/femu-calib/`):**
  `femu-probe.py` characterizes a physical NVMe block device (using `O_DIRECT`
  multi-QD sweeps), a scratch file, or `femu-model` into a `femu.probe.v1`
  curve JSON covering QD=1 read/write, QD scaling, SLC write knee, 70/30 mixed
  interference, and IU RMW ratios. `femu-calibrate.py` fits FEMU timing,
  geometry, write-buffer, and firmware parameters against the probe, enforces
  a held-out p50/p99 relative error gate, and emits a validated SSD-DSL
  `.toml` preset plus `femu.calibration.v1` provenance JSON.
- **Live SSD microscope (`hw/femu/tools/femu-ui/femu-ui.py`):**
  Zero-dependency local HTTP/SSE web UI connecting to QEMU's QMP socket (or
  replaying recorded manifests) to render live channel/die Gantt timelines,
  block wear heatmaps, `io_stages` latency waterfalls, HBF/CXL tier KPIs, and
  A/B experiment diffs.

## Related pages

- [Timing model](../concepts/timing-model.md)
- [Log pages and counters](../reference/log-pages-and-counters.md)
- [Runtime properties](../reference/runtime-properties.md)
- [Performance tuning](performance-tuning.md)

Related issues: #7, #15, #92, #130, #137, #151.
