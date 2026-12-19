# CSD: the computational storage extension

This chapter describes how FEMU emulates a computational storage drive
(`femu_mode=4`): the device memory, how programs are loaded and run, how
compute time is charged, and what the guest is trusted with. To run the
mode, see the [CSD guide](../modes/csd.md).

## Origin and credit

CSD mode is derived from CEMU, by Qiuyang Zhang, Jiapin Wang, You Zhou, Peng
Xu, Kai Lu, Jiguang Wan, Fei Wu and Tao Lu (ASPLOS '26), and was ported to
FEMU by Emilio ([@Emilio597](https://github.com/Emilio597)) in
[#188](https://github.com/MoatLab/FEMU/pull/188). The command layouts follow
CEMU's. The port keeps CEMU's device-side model and leaves out its modified
guest kernel, its FDMFS file system, and its VM freezing and virtual clock
changes. If you use this mode, cite CEMU as well as FEMU; the BibTeX entry is
in the [CSD guide's citation section](../modes/csd.md#citation).

## Purpose

A computational storage drive runs programs next to the data. The host
allocates memory on the device, copies namespace data into it without a trip
through host memory, runs a program on that memory, and reads back only the
result. FEMU emulates the control path of such a device with NVMe commands,
and runs each program inside the QEMU process on the host. The program's
time on the device is modelled with a small set of compute units.

The namespace under the device memory is an ordinary block namespace on the
black-box FTL, so plain reads and writes have SSD timing and garbage
collection.

## Place in the hierarchy

```text
            guest: csd-passthru, or own tool, via NVMe passthrough
                 |                                  |
          I/O queue commands                 admin queue commands
                 |                                  |
   +-------------v---------------+    +-------------v-------------+
   | poller thread               |    | vCPU thread               |
   | nvme_io_cmd() -> csd_io_cmd |    | nvme_admin_cmd()          |
   +----+-------------+----------+    |  -> csd_admin_cmd()       |
        |             |               |  memory range sets 0xc9   |
   Read, Write   CSD commands         |  program load 0xc5, 0xcd  |
        |        0xb0 .. 0xf8         |  activate 0xc8            |
        |             |               +-------------+-------------+
   nvme_rw()     +----v-----------------------------v----+
   copy data     | FemuCsdState (one per controller)     |
        |        |  FDM pool, AFDM table, programs,      |
        |        |  memory range sets, groups,           |
        |        |  compute unit busy-until times,       |
        |        |  queue of Execute jobs                |
        |        +----+------------------+---------------+
        |             | Execute job      | copy namespace data
        |             v                  v into an AFDM
        |   +-------------------+    memory backend
        |   | femu-csd-cu x     |
        |   | nr_cu: run the    |--> completion ring of the poller
        |   | program, charge a |    that fetched the command
        |   | compute unit      |
        |   +-------------------+
   +----v------------------------+
   | FTL thread: black-box FTL   |   timing for Read and Write; CSD
   +-----------------------------+   commands other than Execute pass
                                     through it and are charged nothing
                                     there, though the FTL may run GC
```

`csd_init()` runs the black-box geometry and capacity checks, builds a full
black-box FTL for the namespace (`ns->ssd`), and allocates `FemuCsdState`.
The state is controller-wide (`n->csd_ctrl_state`), which is why a controller
may have only one CSD namespace. Its other namespaces may run other modes,
but the CSD admin commands (0xc5, 0xc8, 0xc9, 0xcd) reach `csd_admin_cmd()`
only through the controller's own handler table. On a controller whose
`femu_mode` is not 4, for example `femu_mode=2` with
`namespace_modes=nossd,,csd`, those commands fail with Invalid Opcode, so
programs cannot be loaded. Set `femu_mode=4` on a controller that should run
programs. A `femu_mode=4` controller with no CSD namespace has no
`FemuCsdState` either, so it refuses them the same way, and log 05h does
not list them. A CSD namespace makes the controller start its FTL thread.

## Data structures

`FemuCsdState` in `hw/femu/csd/csd.c`, guarded by one mutex. No program
runs under it:

```text
  FemuCsdState
  +----------------------------------------------------------------+
  | fdm_capacity = fdm_size MiB       fdm_used                     |
  | afdms     id   -> FemuCsdAfdm { id, size, data }               |
  | programs  pind -> FemuCsdProgram { type, active, loading,      |
  |                     runtime, runtime_scale, size, data,        |
  |                     module + function, or uBPF VM + JIT }      |
  | mrs       rsid -> FemuCsdMrs { numr, ranges[] }                |
  | groups    id   -> FemuCsdGroup { prio, qos_flags, bandwidth,   |
  |                     deadline }                                 |
  | cu_next_avail[nr_cu]   when each compute unit is free again    |
  | prog_used              bytes held by loaded programs           |
  | workers[nr_cu]         femu-csd-cu threads                     |
  | pending, running       FemuCsdJob { req, poller, program,      |
  |                          AFDMs, args, runtime }                |
  +----------------------------------------------------------------+
```

AFDMs and programs are reference counted. The table holds one reference,
and each Execute that is queued or running holds one on its program and on
each AFDM it names. Deallocating an AFDM or unloading or replacing a program
takes it out of its table at once, but its memory, and its share of the
`fdm_size` quota or of the program limits, is given back only when the last
Execute using it has finished. A program whose last reference goes is
closed by a compute unit thread without the CSD lock, since closing a
library runs its destructors.

- **FDM and AFDM.** Function data memory (FDM) is the device memory pool,
  `fdm_size` MiB. An allocation from it (AFDM) is a buffer in host memory
  with an id. `fdm_size` is a quota: FEMU allocates each AFDM when the guest
  asks for it, and refuses an allocation that would pass the quota with
  Capacity Exceeded. Only the host-visible type (0) is supported.
- **Memory range.** A 32-byte descriptor `{nsid, len, sb}`. FEMU accepts only
  `nsid` 0, meaning device memory, where `sb` is an AFDM id and `len` is the
  bytes to use (0 for the whole AFDM).
- **Memory range set.** A stored list of up to 255 memory ranges with an id
  (`rsid`), so a program can be run many times without sending its ranges
  again. The ranges are checked only when a program runs.
- **Program.** Indexed by `pind` (1 to 65535). One program may be up to
  16 MiB and all loaded programs together up to 64 MiB.
- **Group.** A priority (1 to 9, 0 means 5), QoS flags, bandwidth and
  deadline. Execute can name a live group from 1 to 255. Creation fails
  when all IDs are in use. Deleting a group releases its ID. Jobs retain
  the settings and bandwidth reservation taken at submission.

## Commands

I/O commands, on the CSD namespace (`csd_io_cmd()`):

| Opcode | Command | Effect | Time charged |
| --- | --- | --- | --- |
| 0x01, 0x02 | Write, Read | `nvme_rw()` then the black-box FTL | black-box FTL timing |
| 0xb0 | Allocate FDM | new AFDM of `size` bytes; Dword 0 = id | none |
| 0xc0 | Deallocate AFDM | frees it, returns its bytes to the quota | none |
| 0xd0 | NVM to AFDM | copy `nlb + 1` blocks (`nlb` is 0-based) from `slba` into an AFDM at `offset` | namespace FTL read time, including media contention |
| 0xe1 | Execute | run a program on memory ranges; Dword 0 = its return value | compute unit time, below |
| 0xf2 | Read AFDM | AFDM bytes to the host | none |
| 0xf5 | Write AFDM | host bytes into an AFDM | none |
| 0xf6, 0xf7, 0xf8 | Create group, Set QoS, Delete group | configure Execute scheduling | none |

Admin commands (`csd_admin_cmd()`):

| Opcode | Command |
| --- | --- |
| 0xc9 | Memory range set management: `sel` 0 creates a set from `numr` ranges in the data buffer (Dword 0 = `rsid`), `sel` 1 deletes one |
| 0xc5, 0xcd | Load program, or load more of its bytes; `sel` 1 unloads |
| 0xc8 | Activate (`sel` 1) or deactivate (`sel` 0) a program |

Every opcode is vendor specific, and bits 1:0 give the data direction of a
command that moves data (Base 2.3 Figure 91). `csd_admin_opcode()` maps the
old CEMU admin opcodes onto these handlers when `csd_legacy_opcodes=on`,
and refuses the layout that is not in use:

```text
 legacy off:  admin c5h c8h c9h cdh  --> handlers
              admin 21h 22h 23h 25h  --> Invalid Command Opcode
 legacy on:   the reverse
 both layouts refuse 24h
```

`hw/femu/tests/csd/csd-passthru.c` builds every one of these commands and is
the reference for their layouts; `hw/femu/csd/csd.h` declares them.

NVM to AFDM validates the namespace range on the poller. The FTL thread
checks the destination allocation and runs the source range through the
same read path as block I/O. Cache hits use the cache timing. Flash reads
on the same LUN queue behind each other and independent channels can run
in parallel. On success the controller copies the bytes from the namespace
slice into the allocation and returns the byte count. A failed media read
leaves the destination unchanged.

When `oncs` turns them on, the generic NVM commands (Dataset Management,
Compare, Write Zeroes and the others) are handled by the common layer in
`nvme_io_cmd()` before `csd_io_cmd()` is consulted.

## Loading a program

```text
   (no program at pind)
          |
          | load, loff = 0: size psize, type, runtime, runtime_scale
          v
     +---------+   load, loff > 0: more bytes (same size, type, pid)
     | LOADING |<--+
     +----+----+---+
          | all psize bytes received: resolve and open by type
          v
     +----------+   activate sel=1   +--------+
     | INACTIVE |------------------->| ACTIVE |
     |          |<-------------------|        |
     +----+-----+   activate sel=0   +--------+
          | load sel=1 (only when inactive)
          v
     (no program at pind)
```

The diagram simplifies a few edges. A load with `loff = 0` replaces
whatever the index held, even an active program; an Execute already queued
or running keeps the old one. A further chunk (`loff > 0`) is accepted only
while the program is still loading, so a loaded program never changes. A load with `sel=1` also
unloads a program that is still loading. A further chunk must repeat the size
and type, and the `pid` only when the command's `pit` field is 1. Every
chunk adds its byte count toward the size, so a chunk sent twice counts
twice. When the byte count reaches the size, `csd_load_program_data()` prepares the
program by type, without the CSD lock held: opening a library runs its
constructors, and the pollers must not wait for them. The program is still
loading then, so nothing can run it, and admin commands, the only ones that
change programs, run one at a time under QEMU's global lock:

| Type | Value | Payload | Prepared by |
| --- | --- | --- | --- |
| Phantom | 0 | none needed | nothing; runs built-in code |
| eBPF | 1 | `name\0symbol\0` | read the ELF file, load the section into a uBPF VM, JIT-compile it when the command's `jit` bit is set |
| Shared library | 3 | `name\0symbol\0` | `g_module_open()` the file and look up the symbol |

Bitstream programs (type 2) and any other type fail with Invalid Field, but
only when the last byte arrives. If
preparing fails, the load command fails and the program stays at that index
in the loading state until a new load replaces it.

### Program files and the trust model

`csd_program_path()` turns the guest's `name` into a host path:

- With [`csd_program_dir`](../reference/properties.md#csd-computational-storage)
  unset, every shared-library and eBPF load fails; only phantom programs
  load.
- The name must be a plain file name: not empty, no `/`, not `.` or `..`.
- The joined path is resolved with `realpath()`, symbolic links included, and
  must still lie inside the resolved directory.

This keeps the guest from naming any other file on the host. It does not
make the programs safe. A shared library runs as native code in the QEMU
process, with QEMU's privileges and access to all of its memory, and the
launchers start QEMU with `sudo`. A uBPF program runs in uBPF's interpreter,
or as native code when JIT-compiled, also inside QEMU; FEMU adds no checks of
its own to what uBPF does. So the directory must hold only programs you
built and trust, and must not be writable by anyone else. FEMU does not
check the directory at realize; a missing one makes every load fail.

eBPF needs a build with uBPF (`./femu-compile.sh --enable-csd-ubpf`, meson
option `femu_csd_ubpf`). Without it, an eBPF load fails with Invalid Field.

## Running a program

```text
  Execute (0xe1), on the poller thread (csd_exec):
   1. read numr inline ranges (+ optional extra data, dlen <= 1 MiB)
      from the data buffer, or take the stored set named by rsid
   2. lock; check the program exists and is active, and the group exists
   3. map each range to its AFDM buffer (nsid 0, sb = AFDM id), and take
      a reference on each AFDM and on the program
   4. choose the command runtime or the program default. Reserve a
      compute unit now for known runtimes outside group scheduling
   5. hand the request to the CSD as a job (req->defer); the poller
      moves on without sending it to the FTL thread

  on one of nr_cu femu-csd-cu threads (csd_worker):
   6. take the first runnable job in scheduling order and make any
      deferred compute reservation. Mark the program running and
      call it without the CSD lock, timing it with
      the host clock:
        phantom    copy range 1 into range 0
        shared lib fn(&args)
        eBPF       JIT function or ubpf_exec(&args)
   7. lock; Dword 0 = return value (above 2^32 - 1 clamped to that; a
      negative value keeps its low 32 bits)
   8. with no runtime from step 4: runtime = measured host time x scale,
      and take the compute unit now
   9. put the request on the completion ring of the poller that fetched
      it, retrying while the ring is full; drop the references; unlock
```

Taking the compute unit means: pick the unit that is free first, hold it
for the runtime from the command's arrival, and set `expire_time` to the end
of that hold. Normally the poller reserves known runtimes in arrival
order. While groups exist or deferred reservations remain, workers
reserve all known runtimes in dispatch order before running the program.
A failed run still holds its unit. A measured runtime is known only
after the run, so those take their unit in the order runs end.

The poller then posts the completion once `expire_time` has passed, as for
any other command. A long program therefore holds one `femu-csd-cu` thread
and nothing else: the pollers keep serving every queue, CSD admin commands
and other CSD I/O commands take the CSD lock only briefly, and the vCPU
that sends an admin command never waits for a program.

When a submission queue is deleted, or the controller is reset, while one of
its Execute commands is queued or running, `nvme_drain_sq()` first calls
`femu_csd_drain_sq()`, which frees its queued jobs and detaches the
request from a running one. A running program still runs to the end, but
its result is dropped, as the specification
allows for commands on a deleted queue, and nothing touches the freed
request.

The program sees one argument, `struct femu_csd_args`
(`hw/femu/tests/csd/femu-csd-kernel.h`):

```text
  int        numr          number of memory ranges
  void     **mr_addr       one pointer per range; by convention
                           mr_addr[0] is output, mr_addr[1] input
  long long *mr_len        bytes per range
  long long  cparam1, cparam2   from the command
  void      *data_buffer   extra bytes after the ranges, or NULL
  long long  buffer_len
```

### Compute units and runtime scaling

The program runs to completion on the host as soon as a `femu-csd-cu`
thread is free; the compute units' busy-until times then decide when the
guest sees the completion. This is the same
"compute, then hold" approach the rest of FEMU uses
([timing model](../concepts/timing-model.md#compute-then-hold)).

```text
  runtime (ns), first that applies:
    1. the runtime field of the Execute command
    2. the runtime given when the program was loaded
    3. measured host time x program runtime_scale / 10
    4. measured host time x csf_runtime_scale

  compute units (nr_cu = 3):
    cu0  |==== A ====|
    cu1  |== B ==|    |===== D =====|
    cu2  |====== C ======|
                      ^ D arrives: cu1 is already free, D starts at once

    cu   = the unit with the smallest cu_next_avail
    start = max(arrival, cu_next_avail[cu])
    cu_next_avail[cu] = start + runtime
    expire_time = cu_next_avail[cu]
```

[`nr_cu`](../reference/properties.md#csd-computational-storage) bounds how
many programs run at once in device time;
[`csf_runtime_scale`](../reference/properties.md#csd-computational-storage)
stands for how much slower the device's cores are than the host's.

The completion carries the program's return value, so the poller cannot post
it before the worker has finished the run. A runtime shorter than the host's
own run time, declared or scaled below 1, is therefore not reached: the guest
sees the host's time. `csd_finish_locked()` warns once when a run's runtime
is shorter than its measured host time, unless `csd_pause` is on.

### Freeze service (csd_pause)

With `csd_pause=on` the worker hides the host run from the guest. It calls
`femu_freeze_begin()` before the run and `femu_freeze_end()` after it, with
no lock held. A main loop bottom half in `hw/femu/femu-freeze.c` does the
stop and the restart under the BQL, so the worker never takes the BQL.

```
 worker                         main loop (BQL)
 ------                         ---------------
 femu_freeze_begin() --BH-->    pause_all_vcpus()
   wait for the answer          save kvmclock C0 + host TSC, TSC offsets
                                stop the device clock, cpu_disable_ticks()
 run program (hidden)
 femu_freeze_end()  --BH-->     KVM_SET_CLOCK(C0); measure the span lost
                                move each TSC offset back by that span
                                device clock hides the span
                                cpu_enable_ticks(), resume_all_vcpus()
```

- The service is process-wide and counts its users, so runs on several
  compute units and several controllers share one stop.
- `femu-freeze-kvm.c` reads the kvmclock with the host TSC before and after
  the set. The difference to the clock the guest would read is the span.
  Each vCPU TSC offset moves back by the same span. The cycles come from
  the pvclock scale that KVM derives from the host TSC rate, with the
  fraction of a cycle carried to the next stop. So an old pvclock page of a
  halted vCPU reads the time a new one does, up to the rounding of the two
  clock samples. That rounding is about 1 ns a stop and need not cancel
  out. An old page keeps the sum until its vCPU next runs, so a reader that
  mixes the vDSO and a system call can see a step back of that sum.
- With `csd_pause`, `femu_io_now()` reads the device clock. It is the raw
  monotonic clock less every hidden span. It also stands while the VM is
  stopped. Under qtest it is the virtual clock.
- A reset, suspend, VM stop, hot plug or other resume during a stop marks it
  spoiled. The restart then does no clock step, and the guest sees that
  span.
- `csd_exit()` sets `csd->stopping` and wakes the waiters; a worker that did
  not get its stop fails the job instead of running it.
- A REALTIME timer ends a stop after `csd_pause_max_ms`.
- A KVM failure after the set leaves the kvmclock and the TSC apart, and no
  set can undo it to the instant. The service then stops the VM with
  `RUN_STATE_INTERNAL_ERROR` instead of a resume.

### Streaming range staging

`csd_stage_mbps` sets a shared internal transfer rate in decimal MB/s for
Execute memory ranges. At zero, jobs only reserve their compute unit. Otherwise
the model splits the total range length into equal slices of up to 4 KiB,
treating all named bytes as input. The compute unit can start after the
first slice arrives. The finish time is the later of compute start plus
runtime and final transfer plus one slice of compute. A one-slice job pays
both in full. The staging port is available to the next job when transfer
ends. QoS bandwidth reservations still bound completion.

Staging models internal data movement. It issues no additional NAND commands
and leaves the atomicity of SLM updates unchanged. Host-measured runtimes
reserve the port when the runtime becomes known.

## Parameters

Properties: [CSD](../reference/properties.md#csd-computational-storage). The
[NAND geometry](../reference/properties.md#nand-geometry-bbssd-csd-kv),
[NAND timing](../reference/properties.md#nand-timing-bbssd-csd-kv) and
[garbage collection](../reference/properties.md#garbage-collection-mapping-and-caches)
properties apply to the namespace as in the black-box mode.

| Property | Role |
| --- | --- |
| `fdm_size` | device memory quota in MiB; required |
| `nr_cu` | compute units, 1 to 64 |
| `csf_runtime_scale` | host-to-device time factor for programs that give no runtime; not 0 |
| `csd_program_dir` | where shared-library and eBPF programs load from |
| `csd_pause`, `csd_pause_max_ms` | stop the guest during a program run, and the longest stop |
| `pg_rd_lat` | base NAND page read time for NVM to AFDM |
| `nr_thread`, `time_slice`, `context_switch_time` | accepted for CEMU configurations; no effect, and a non-default value warns at realize (`nr_thread` must still not be 0) |

The smallest device line that loads programs:

<!-- femu-example: design-csd -->
```text
-device femu,devsz_mb=4096,femu_mode=4,fdm_size=64,nr_cu=2,csd_program_dir=/home/you/csd-programs
```

## Counters

- The vendor log page C0h counts the namespace's NAND traffic as for the
  black-box mode
  ([log pages and counters](../reference/log-pages-and-counters.md#vendor-log-page-c0h)).
  NVM to AFDM uses the namespace media scheduler and shares its read
  resources with host commands.
- The SMART log counts plain Read and Write. CSD commands are not counted.
- FEMU keeps no counter of programs run or compute unit use. Time the
  Execute commands from the guest; `csd-passthru benchmark-kernels` times
  whole program runs, and `csd-passthru bench` times the device memory and
  NVM to AFDM transfers.

## Validation status

- qtest cases in CI: `csd-program-dir`, run with the property set, checks
  that a missing file, a symbolic link out of the directory and a file that
  is not a library are refused; `csd-fuzz` fuzzes the fields of the CSD I/O
  commands; `csd-exec-concurrency` builds a shared-library program that
  sleeps (it skips when the host has no C compiler), loads and runs it, and
  checks that a read on another queue, an admin command and another
  program complete while it runs, that a loaded program refuses a further
  load piece, and that deleting the program's queue or disabling the
  controller under it leaves the controller working. No qtest covers the
  case where `csd_program_dir` is unset, or the `/`, `.` and `..` name
  rules. Phantom and eBPF programs and compute unit timing are tested only
  in a guest. `csd-pause` and its control `csd-pause-off` run a program
  that sleeps 20 ms with a declared 300 ms: with `csd_pause` it completes
  exactly when the test clock reaches 300 ms, and makes one stop and one
  restart; without it, it completes on the host clock. A qtest has no KVM,
  so it cannot show the guest clocks stop.
- The script `hw/femu/scripts/csd-pause-check/run.sh` boots a KVM guest
  twice, with the option and without it. It times Execute from the guest.
  It also watches for a clock step back on each vCPU and for a sleep that
  ends early.
- The documentation check starts each CSD example and writes and reads one
  block of the namespace.
- Shared-library and eBPF programs run only in a guest, with
  `hw/femu/tests/csd/csd-passthru` and the example programs in
  `hw/femu/tests/csd/`. When `femu-test.sh` finds a CSD namespace, it runs a
  smoke check that allocates device memory, copies into it and reads it back;
  it runs no program. CI does not build uBPF, so the eBPF path is not tested
  there.

## Limits

- Programs run on `nr_cu` host threads, one per compute unit, so at most
  `nr_cu` run at once on the host; further Execute commands queue for a
  thread. Two runs of the same program never overlap; different programs
  do. A program that never returns keeps its thread and, at device removal
  (`device_del`), keeps QEMU waiting for it; FEMU cannot stop native code
  it has called.
- A program runs on the AFDMs it was given while other commands may read
  or write the same AFDMs; FEMU does not order them. Device memory freed
  while a program uses it counts against `fdm_size` until the program
  returns.
- The guest's program runs in the QEMU process. Treat `csd_program_dir` as
  code you are choosing to run on the host.
- FEMU models group QoS locally. Workers choose the highest priority
  runnable job (9 first, default 5), then the earliest absolute deadline,
  then FIFO. Each program orders its own waiting jobs. Only the first job
  of each idle program appears in the scheduler's ready queue, so workers
  skip an entire busy program even when it has a long backlog.
  Flag bit 1 enables a relative deadline in ns. Zero means no
  deadline. Deadlines are soft and running programs are never preempted.
  Group deletion leaves queued jobs and their priorities intact.
- Flag bit 0 caps each group's aggregate range bandwidth in decimal MB/s.
  Zero disables the cap. All resolved range lengths count, including
  repeated ranges. Each job reserves consecutive transfer time starting
  at the later of arrival and the last reservation's end. Completion
  waits for both this transfer and compute, which can overlap. The cap
  affects modeled completion time only. Other flag bits are ignored.
- Device memory transfers (Read and Write AFDM) take no device time.
- One CSD namespace per controller. No `meta` and no namespace management.

Refusal messages are listed in the
[CSD guide](../modes/csd.md#limits-and-refusals).

## Extending the mode

- **A new program type.** Add a case to `csd_load_program_data()` to prepare
  it, and one to the switch in `csd_run_program()` to run it.
- **Group scheduling.** `csd_exec()` already looks up the group. Choosing the
  compute unit by group priority or deadline would happen in
  `csd_finish_locked()`, where it picks the unit with the smallest
  `cu_next_avail`, and the order jobs leave the queue in `csd_worker()`.
- **Preemption.** A compute unit thread runs a program to the end. A time
  slice, which CEMU's `time_slice` and `context_switch_time` describe, would
  need programs that yield.

## CP and SLM command sets

`csd_slm_size` and `csd_cp` add the ratified NVMe Subsystem Local Memory
(SLM 1.2) and Computational Programs (CP 1.2) command sets. The guide is
[CP and SLM](../features/cp-slm.md).

### Namespaces

`femu_csd_add_namespaces()` appends the memory namespace, then the compute
namespace, after the configured ones. They keep `femu_mode` 4, so they share
the CSD handler table, and their CSI tells them apart. They have no backend
slice and no FTL. `NS_CSD()` is true only for the block namespace, so no FTL
code sees them. `csd_init()` copies its handler table to them.

```
 nvme_io_cmd(): NS_SLM / NS_CP --> csd_io_cmd() before the NVM opcodes
 csd_io_cmd():  NS_SLM --> csd_slm_io_cmd()   NS_CP --> csd_cp_io_cmd()
                else   --> the CEMU switch (unchanged)
 csd_admin_cmd(): 85h 88h 89h --> csd_cp_admin_cmd() with csd_cp only
```

The early hook is necessary. SLM uses 04h and 05h, which the NVM switch
takes as Write Uncorrectable and Compare.

### State

```
 FemuCsdState
   slm, slm_size, slm_lock     the memory; slm_lock nests inside lock
   cp_prog[16]                 PIND 0, 1 device-defined; 2..15 downloaded
   cp_mrs                      RSID -> FemuCsdCpMrs
   lock, workers, job queue    shared with the CEMU commands
```

### Execute and its lifetime

Three counts keep a program and its range set alive and in use:

```
 fetch      csd_cp_exec():   program->refs++, program->use++, mrs->use++,
                             req->csd_use = {PIND, RSID}
 run        csd_worker():    copy ranges to scratch (slm_lock), run unlocked,
                             write back changed bytes if job->req is set
 job freed  worker:          program->refs--   (the job's own reference)
 CQE posted nvme_post_cqe(): femu_csd_post_cqe(): under lock, write the
                             CQE, then program->use--, mrs->use--
 dropped    nvme_free_sq():  femu_csd_req_done()
```

- `use` is the protocol state: Program In Use and Memory Range Set In Use
  while a command is outstanding.
- `refs` is the object lifetime: a program dropped while it runs stays alive
  until the worker frees its job.
- `femu_csd_drain_sq()` clears `job->req` under `lock`, and the write-back
  checks it under the same lock. A command dropped while its program runs
  therefore writes nothing. A command dropped later, while it waits for its
  modeled time or for room in its completion queue, keeps what it wrote.

### Memory access

Every access to the memory takes the lock `slm_lock`. Host transfers go
through a buffer. Thus no DMA runs under the lock, and a failed DMA changes
nothing. Programs never see an address in the memory. They work on scratch
copies.

### Timing

Memory Copy, format 2h, puts its block ranges in `req->dsm_ranges` for the
FTL thread. There, `femu_ftl_process_req()` sends such a request to
`bb_ftl_read_ranges()`, the read loop that `ssd_copy()` also uses. Copy,
format 4h, gives the FTL no source range, so only the write is charged.

## Source map

| File | Contents |
| --- | --- |
| [`hw/femu/csd/csd.c`](../../csd/csd.c) | state, every CSD command, program loading, compute unit threads, execution |
| [`hw/femu/csd/csd-int.h`](../../csd/csd-int.h) | state shared by the CEMU and the CP and SLM code |
| [`hw/femu/csd/cp-slm.c`](../../csd/cp-slm.c) | the SLM and CP command sets, their namespaces, Identify and logs |
| [`hw/femu/csd/csd.h`](../../csd/csd.h) | command layouts, opcodes, program types |
| [`hw/femu/tests/csd/`](../../tests/csd/README.md) | guest tool, example programs, program ABI |
| [`hw/femu/bbssd/`](../../bbssd/ftl.c) | the black-box FTL under the namespace |
| [`hw/femu/femu.c`](../../femu.c) | the one-CSD-namespace check, FTL thread start |

## Related pages

- [CSD guide](../modes/csd.md): launching, guest tool, citation
- [Timing model: KV and CSD](../concepts/timing-model.md#kv-and-csd)
- [BlackBox SSD guide](../modes/blackbox.md): the FTL under the namespace
