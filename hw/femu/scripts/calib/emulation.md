<!--
SPDX-License-Identifier: GPL-2.0-or-later
-->

# Calibrate against a FEMU reference

Run `python3 hw/femu/scripts/calib/calib-emulation.py sweep.csv` on
completed emulator traces. Each configuration ID identifies a previously
run set of device options. The tool selects one ID and prints JSON.
Keep the options and workload definitions with the sweep.

```csv
config,mode,workload,split,trace
reference,bbssd,read,fit,base-read.csv
candidate1,bbssd,read,fit,trial-read.csv
reference,bbssd,mixed,held,base-mixed.csv
candidate1,bbssd,mixed,held,trial-mixed.csv
```

Add the same rows for other modes and candidates. Supply one file per
row, relative to the manifest. Use `cxl` for the native headerless CXL
log of start, direction, address, bytes and modeled delay. All other
labels select FEMU's `io_trace` format, including CXL via the NVMe peer.
Use distinct labels for different storage modes. Match workload inputs,
queue depths, run lengths in operations, warmup and seeds yourself.
The tool checks operation counts by namespace, opcode and block count
or CXL direction and byte count. It cannot infer address locality,
check the provenance of copies or identify all truncated captures.

The reader counts equal latencies together and computes exact ranks.
At 65,536 distinct group and latency pairs, it starts merging batches
into a temporary SQLite database. RAM use then depends on the batch,
SQLite page cache and number of command groups. Allow temporary disk
space for the distinct pairs in the largest trace. The database closes
after each trace, including on input errors.

The score averages absolute differences in log(1 + value) for median
latency in ns, nearest-rank p99 at 100 or more samples per group, and
NVMe trace-wide IOPS from first submission to last completion. Native
CXL reports modeled delay only, including zero-cost hits. Workloads
within a mode have equal weight, as do modes. The lowest fit score
wins, with ties broken by configuration ID. Only then are held traces
read for that candidate and the reference. Lower scores indicate a
closer match to the emulated reference.

## Search automatically with guestless FEMU replay

Use separate FEMU captures for fitting and evaluation. Supply the same
device geometry, LBA size and workload settings used for the captures.
For example, to search page read and program times in nanoseconds, run

```sh
python3 hw/femu/scripts/femu-optimize.py --qemu build/qemu-system-x86_64 \
    --mode bbssd --size-mb 256 --block-size 512 --depth 32 \
    --fit read.csv --fit write.csv --held mixed.csv \
    --vary pg_rd_lat=20000:80000 --vary pg_wr_lat=100000:500000 \
    --budget 15 --repeat 3 > fit.json
```

Each trial starts a fresh RAM-backed FEMU for each workload. Only
emulator captures are inputs. Trace provenance cannot be inferred from
CSV alone. The driver rejects repeated files including identical copies.
Use independent workloads and include the operations that exercise each
varied parameter. The direct replay limits apply. Zone appends are
excluded because replaying them as writes changes the score groups.
Use the ZNS timing names for znssd. NoSSD supports PCIe delay alone.

The search starts at the integer midpoint of each range, tries both
directions in sorted parameter order and halves step sizes when no
neighbor wins. It tries each tuple once, up to the budget of distinct
settings. Reserve at least one plus twice the number of parameters.
The score is the median of repeated whole-suite scores computed as
above. Ties favor the lexicographically smallest timing tuple. This is a
local search. Timing noise can change the winner between runs.

The JSON contains every fit trial, the selected settings and the held
measurements for that winner alone. Inspect dispatch lag and actual
submission spans for overload. Use the selected values as FEMU device
properties. No configuration changes are applied to a running device.

## Deterministic serial replay

Use `--deterministic --depth 1` with the replay or optimization tool for a
standalone BBSSD or NoSSD. The qtest-only clock starts at one nanosecond.
One command is outstanding across all queues. Ties use original CSV line
order. Submission occurs at the later of the scaled arrival and the
previous completion, and the device advances to the modeled deadline.
Trace timestamps exclude host overhead. Dispatch lag is null in this
mode. Compare like clock modes and queue depths. Use ordinary replay for
concurrency, interrupt timing or host scheduling experiments.

## Fork an experiment

For BBSSD or NoSSD, replay a warm-up with `--save-checkpoint start.img`.
Add `--from-checkpoint start.img` to each subsequent replay with the same
geometry and compatible timing settings. Each run starts from a private
copy. Specify a fresh `--save-checkpoint` name to keep the resulting
branch. Without that option, the copy is load-only. Use flat images or
flat exports. BBSSD saves the page FTL as well as data. Allow temporary
space for the copy and its replacement. The trace uses synthetic data.

The optional `--manifest run.json` records the effective controller options,
queue depth, speed, spans, command count and SHA-256 digests of the binary,
workload, resulting trace and any parent and child images. Input names and
host paths are excluded. Keep all inputs immutable while replay runs.
Outputs require distinct new names.

## Objective weights and sensitivity

`--weights 1 1 2` gives equal weights to achieved IOPS and median
latency and twice that weight to p99 latency. For each workload the
optimizer averages absolute log errors within each family before
weighting. Groups below 100 commands have no p99. Missing families
drop out of the denominator. At least one measured family must have
positive weight. Omitting the flag retains the original per-metric
score.

The sensitivity section uses fit trials only. For each timing parameter
it compares the low and high endpoints with all other parameters fixed
at the integer midpoint. It reports median measured values over repeats
and their signed difference divided by the parameter range in ns.
This is a finite difference over that range. Nonlinear interactions
can change the slope elsewhere.

## Compare workload phases

Run `python3 hw/femu/scripts/femu-phases.py a.csv b.csv --html phases.html`
on FEMU NVM or zoned traces. The tool emits JSON and an optional offline
interactive chart. Device numbers follow input order. The default uses
the common device clock. Use `--align-start` for independent captures.
Set `--window-ns` to change the 1 ms interval.

Each window counts submissions and their outcomes. Read or write phases
require 80% of classified data commands. Writes include zeroes and zone
appends. A window with less than half data commands is other. A window
with outstanding work but no new submissions is draining. P99 needs at
least 100 commands. Busy time is the union of fetch-to-completion
intervals. Mean depth integrates concurrent commands across window
boundaries. These metrics describe in-flight requests and cannot infer
physical NAND or host CPU utilization.
