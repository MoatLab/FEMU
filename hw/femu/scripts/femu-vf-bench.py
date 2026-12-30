#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare a PF and a 4 VQ / 4 VI VF with matched KVM placement."""

import argparse
import json
import os
from pathlib import Path
import runpy
import signal
import statistics
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
BENCH = runpy.run_path(str(HERE / 'femu-mixed-bench.py'))
PIN = runpy.run_path(str(HERE / 'femu-placement.py'))
INIT = r"""#!/bin/sh
set -e
bb=/bin/busybox
trap 'echo GUEST-EXIT $?; /bin/busybox poweroff -f' EXIT
$bb mkdir -p /proc /sys /dev /tmp /run /etc
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
$bb mount -t devtmpfs devtmpfs /dev
$bb mkdir -p /dev/shm
$bb mount -t tmpfs tmpfs /dev/shm
wait_device() {
    for i in 1 2 3 4 5 6 7 8 9 10; do
        [ -b /dev/nvme${1}n1 ] && return 0
        $bb sleep 1
    done
    exit 1
}
wait_device 0
echo READY-pf
read side seed depth rr mix wr burst start drain stats coal polling \
    workers region
case $workers in
    1) allowed=0 ;;
    2|3) allowed=0-$((workers - 1)) ;;
    *) exit 1 ;;
esac
if [ "$polling" != default ]; then
    idle=/sys/devices/system/cpu/cpuidle
    driver=$($bb cat "$idle/current_driver")
    governor=$($bb cat "$idle/current_governor")
    limit=$($bb cat /sys/module/haltpoll/parameters/guest_halt_poll_ns)
    echo "idle driver=$driver governor=$governor guest_halt_poll_ns=$limit"
    [ "$driver:$governor:$limit" = haltpoll:haltpoll:0 ]
fi
/enable --enable-vf4
wait_device 1
if [ "$coal" = 1 ]; then /enable --coalesce8; fi
for d in 0 1; do
    set -- /sys/block/nvme${d}n1/mq/*
    echo nvme$d queues $#
    [ $# = 3 ]
    map=""
    for q in "$@"; do map="$map $($bb cat "$q/cpu_list")"; done
    echo queue-map "$map"
    if [ "$workers" -lt 3 ]; then [ "$map" = " 0 1 2" ]; fi
    if [ "$d" = 0 ]; then pfmap=$map; else [ "$map" = "$pfmap" ]; fi
    set -- /sys/class/nvme/nvme$d/device/msi_irqs/*
    echo nvme$d vectors $#
    [ $# = 4 ]
done
case $side in
    pf) dev=/dev/nvme0n1 ;;
    vf) dev=/dev/nvme1n1 ;;
    *) exit 1 ;;
esac
if [ "$mix" != 0 ]; then
    trace=/tmp/m$mix-b$burst
    if [ "$start" != 0 ]; then
        [ "$(/bin/fio --version)" = fio-3.36 ]
        trace=$trace-s$start
    fi
    traces=
    worker=0
    while [ "$worker" -lt "$workers" ]; do
        /enable --mixed-trace "$seed" "$worker" "$mix" "$burst" \
            "$start" "$region" > $trace-$worker
        traces=${traces:+$traces:}$trace-$worker
        worker=$((worker + 1))
    done
fi
for phase in fill randread randrw randwrite; do
    echo READY-$phase
    read ack
    if [ "$phase" = fill ]; then
        set -- --filename=$dev --rw=write --size=384m --bs=128k --iodepth=32
    elif [ "$phase" = randrw ] && [ "$mix" != 0 ]; then
        set -- --read_iolog="$traces" \
            --replay_redirect=$dev --bs=4k --numjobs="$workers" \
            --cpus_allowed="$allowed" --cpus_allowed_policy=split \
            --randseed=$seed --iodepth=$depth
        if [ "$drain" = 1 ]; then
            set -- "$@" --thinktime=1us --thinktime_blocks="$burst" \
                --thinktime_blocks_type=issue
        fi
    else
        set -- --filename=$dev --rw=$phase --bs=4k --size=${region}m \
            --offset_increment=${region}m --io_size=$((region * 4))m \
            --numjobs="$workers" \
            --cpus_allowed="$allowed" --cpus_allowed_policy=split \
            --rwmixread=70 --randseed=$seed --iodepth=$depth
        case $phase in
            randread) rate=$rr ;;
            randrw) rate=$mix ;;
            randwrite) rate=$wr ;;
        esac
        if [ "$rate" != 0 ]; then
            set -- "$@" --rate_iops=$rate
        fi
    fi
    /bin/fio --direct=1 --thread=1 --name=$phase \
        --ioengine=io_uring --eta=never --output-format=json \
        --output=/tmp/result "$@" || { $bb cat /tmp/result; exit 1; }
    echo DONE-$phase
    read ack
    if [ "$stats" = 1 ]; then
        $bb grep nvme /proc/interrupts
    fi
    echo BEGIN
    $bb cat /tmp/result
    echo END
done
$bb cmp -n 65536 /dev/nvme0n1 /dev/nvme1n1
"""


def role(task, pf):
    if task.role == 'guest':
        return 'cpu' + task.name.split('/')[0].split()[1]
    if task.role == 'io':
        side = 'pf' if (task.tid, task.start) in pf else 'vf'
        return side + '-' + task.name
    return 'helper'


def place(pid, pf, side, cpus):
    other = 'vf' if side == 'pf' else 'pf'
    roles = ['cpu0', 'cpu1', 'cpu2']
    for label in (side, other):
        roles += [label + '-femu-poller', label + '-FEMU-FTL-Thread']
    plan = dict(zip(roles + ['helper'], cpus))
    tasks = PIN['snapshot'](pid)
    names = {t.tid: role(t, pf) for t in tasks}
    if any(list(names.values()).count(r) != 1 for r in roles):
        raise ValueError(f'unexpected PF/VF thread layout {names}')
    masks = {tid: {plan[r]} for tid, r in names.items()}
    PIN['apply'](pid, tasks, masks)
    return names, plan


KVM_COUNTERS = ('exits', 'mmio_exits', 'halt_exits', 'irq_injections',
                'halt_poll_success_ns', 'halt_poll_fail_ns', 'halt_wait_ns')


def irq_snapshot(lines):
    expected = {f'nvme{d}q{q}' for d in range(2) for q in range(1, 4)}
    irqs = {}
    for line in lines.decode().splitlines():
        fields = line.split()
        if fields and fields[-1] in expected:
            if fields[-1] in irqs or len(fields) < 5:
                raise ValueError('invalid guest interrupt row')
            irqs[fields[-1]] = sum(int(n) for n in fields[1:4])
    if set(irqs) != expected:
        raise ValueError('missing guest queue interrupts')
    return irqs


def irq_count(before, after, side, workers=3):
    if (not before or not after or len(before) != 6 or
            before.keys() != after.keys()):
        raise ValueError('missing guest queue interrupts')
    active = 'nvme0q' if side == 'pf' else 'nvme1q'
    assigned = {active + str(i + 1) for i in range(workers)}
    if not assigned <= before.keys():
        raise ValueError('missing assigned queues')
    count = 0
    for key, value in before.items():
        delta = after[key] - value
        if key in assigned:
            if delta <= 0:
                raise ValueError('inactive or reset guest queue')
            count += delta
        elif delta:
            raise ValueError('unexpected peer or idle queue interrupts')
    return count


def kvm_snapshot(stream):
    rows = BENCH['qmp'](stream, 'query-stats', target='vcpu',
                        providers=[dict(provider='kvm', names=KVM_COUNTERS)])
    snapshot = {}
    for row in rows:
        path = row['qom-path']
        values = {item['name']: item['value'] for item in row['stats']}
        if (path in snapshot or row['provider'] != 'kvm' or
                len(row['stats']) != len(KVM_COUNTERS) or
                set(values) != set(KVM_COUNTERS) or
                any(type(n) is not int or n < 0 for n in values.values())):
            raise ValueError(f'incomplete KVM vCPU stats for {path}')
        snapshot[path] = values
    if len(snapshot) != 3:
        raise ValueError('need KVM statistics for all three vCPUs')
    return snapshot


def kvm_summary(sample, total):
    start, end = sample['kvm']
    if len(start) != 3 or start.keys() != end.keys():
        raise ValueError('vCPUs changed during measurement')
    result = {}
    for key in KVM_COUNTERS:
        delta = [end[c][key] - start[c][key] for c in start]
        if min(delta) < 0:
            raise ValueError(f'KVM counter reset for {key}')
        result[key + '_per_io'] = sum(delta) / total
    result['halt_poll_us_per_io'] = (
        result['halt_poll_success_ns_per_io'] +
        result['halt_poll_fail_ns_per_io']) / 1000
    return result


WORKER_IOS = 512 * 1024**2 // 4096
RATE_KEYS = {'randread': 'read_rate', 'randrw': 'mixed_rate',
             'randwrite': 'write_rate'}


def region_mb(workers, fixed):
    if type(fixed) is not bool:
        raise ValueError('invalid aggregate work setting')
    return 384 // workers if fixed else 128


def check_schedule(rate, burst, start, requests=WORKER_IOS):
    if (type(start) is not int or not 0 <= start <= 60000 or
            type(burst) is not int or not 1 <= burst <= requests or
            (burst != 1 and not rate)):
        raise ValueError('invalid mixed rate, burst or start time')
    if start and (not rate or burst * 1000 % rate or
                  requests % burst or burst == requests):
        raise ValueError('deadlines need multiple equal bursts with a '
                         'whole number of milliseconds between them')


def trial(proc, log, stream, side, seed, depth, cpus, args):
    region = region_mb(args.workers, args.fixed_work)
    start_ms = args.mixed_start_ms
    rates = {key: getattr(args, key) for key in RATE_KEYS.values()}
    if any(rates.values()):
        # Keep the usual watchdog allowance in addition to paced I/O.
        seconds = sum((region * 1024 + r - 1) // r
                      for r in rates.values() if r)
        signal.alarm(180 + (start_ms + 999) // 1000 + seconds)
    limits = ' '.join(map(str, rates.values()))
    pf = {(t.tid, t.start) for t in PIN['snapshot'](proc.pid)}
    flags = f'{args.mixed_burst} {start_ms} {int(args.drain_mixed_bursts)}'
    flags += f' {int(args.kvm_stats)} {int(args.coalesce8)}'
    flags += f' {args.host_halt_poll} {args.workers} {region}'
    proc.stdin.write(f'{side} {seed} {depth} {limits} {flags}\n'.encode())
    proc.stdin.flush()
    until, resume = BENCH['until'], BENCH['resume']
    until(proc, log, 'READY-fill')
    result = dict(command=proc.args, gc_pace=args.gc_pace, **rates,
                  workers=args.workers, fixed_work=args.fixed_work,
                  mixed_burst=args.mixed_burst, mixed_start_ms=start_ms,
                  drain_mixed_bursts=args.drain_mixed_bursts,
                  io_causes=args.io_causes, kvm_stats=args.kvm_stats,
                  coalesce8=args.coalesce8, host_halt_poll=args.host_halt_poll)
    for phase in BENCH['PHASES']:
        if phase != 'fill':
            until(proc, log, 'READY-' + phase)
        if args.kvm_stats:
            before = kvm_snapshot(stream)
        start = BENCH['scheduler_snapshot'](proc.pid)
        begin = time.monotonic()
        resume(proc)
        until(proc, log, 'DONE-' + phase)
        elapsed = time.monotonic() - begin
        end = BENCH['scheduler_snapshot'](proc.pid)
        if args.kvm_stats:
            after = kvm_snapshot(stream)
        cpu = BENCH['scheduler_delta'](start, end, [])
        if phase == 'fill':
            # Both FTL threads exist before VF enable. Use the isolated
            # prefill to identify the active one, never TID ordering.
            ftls = sorted((v['cpu_s'], int(k.split()[0]))
                          for k, v in cpu.items() if '(FEMU-FTL-Thread)' in k)
            if len(ftls) != 2 or ftls[1][0] <= 2 * ftls[0][0]:
                raise ValueError(f'ambiguous prefill CPU {ftls}')
            vf_tid = ftls[int(side == 'vf')][1]
            pf = {t for t in pf if t[0] != vf_tid}
            names, plan = place(proc.pid, pf, side, cpus)
            result.update(placement=plan,
                          roles={str(tid): role for tid, role in names.items()})
        stats = BENCH['qmp'](stream, 'query-femu',
                             path='/machine/peripheral/pf0')
        pressure = BENCH['qmp'](stream, 'query-stats', target='femu')
        if args.io_causes:
            path = controllers(pressure)[side][0]
            stages = BENCH['qmp'](stream, 'query-femu-stages',
                                  path=path, reset=True)
        resume(proc)
        irq_lines = until(proc, log, 'BEGIN')
        fio = json.loads(until(proc, log, 'END'))
        result[phase] = dict(cpu=cpu, elapsed=elapsed, stats=stats,
                             pressure=pressure, fio=fio)
        if args.io_causes:
            result[phase]['stages'] = stages
        if args.kvm_stats:
            result[phase]['kvm'] = [before, after]
            result[phase]['irqs'] = irq_snapshot(irq_lines)
    until(proc, log, 'GUEST-EXIT 0')
    if proc.wait(timeout=10):
        raise RuntimeError('QEMU failed')
    return result


def launch(args, initrd, tmp, side, seed, depth):
    sock = tmp / f'{side}-{seed}-{depth}'
    cmd = BENCH['command'](args.qemu.resolve(), args.kernel, initrd, sock,
                           'bbssd', 'adaptive')
    cmd[cmd.index('-smp') + 1] = '3'
    if args.host_halt_poll != 'default':
        # Linux disables host polling when it sees KVM poll control.
        feature = 'on' if args.host_halt_poll == 'off' else 'off'
        cmd[cmd.index('-cpu') + 1] += ',kvm-poll-control=' + feature
        cmd[cmd.index('-append') + 1] += (
            ' cpuidle_haltpoll.force=1 haltpoll.guest_halt_poll_ns=0')
    cmd[-1] = ('femu,id=pf0,bus=rp1,devsz_mb=512,queues=4,'
               'multipoller_enabled=0,poll_mode=adaptive,femu_mode=1,'
               'secsz=512,secs_per_pg=8,pgs_per_blk=64,pls_per_lun=1,'
               'luns_per_ch=8,nchs=16,blks_per_pl=24,sriov_max_vfs=1,'
               'sriov_vq_flexible=4,sriov_vi_flexible=4')

    if args.io_causes:
        cmd[-1] += ',io_stages=on,io_causes=on'
    if args.gc_pace:
        cmd[-1] += ',gc_pace=on'

    def collect(proc, log, stream):
        return trial(proc, log, stream, side, seed, depth, args.cpus, args)

    prefix = args.out / sock.name
    print(prefix, flush=True)
    with prefix.with_suffix('.log').open('wb') as log:
        data = BENCH['run'](cmd, sock, log, collect, 'READY-pf')
    prefix.with_suffix('.json').write_text(json.dumps(data))
    return data


def run(args):
    cpus = args.cpus
    topo = PIN['topology'](os.sched_getaffinity(0))
    if (len(cpus) != 8 or not set(cpus) <= topo.keys() or
            len({topo[c] for c in cpus}) != 8 or
            len({topo[c][0] for c in cpus}) != 1):
        raise ValueError('need eight allowed physical cores on one NUMA node')
    if not BENCH['has_schedstat']():
        raise ValueError('need Linux task scheduler accounting')
    signal.signal(signal.SIGALRM, BENCH['timeout'])
    args.out.mkdir(parents=True)
    src = HERE.parent / 'tests' / 'functional' / 'femu-guest-check.c'
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        helper = tmp / 'enable'
        subprocess.run(['gcc', '-static', '-O2', '-pthread', str(src),
                        '-o', str(helper)], check=True)
        image = BENCH['add_init'](args.initrd, tmp, INIT, ['enable'])
        files = [args.qemu, args.kernel, args.initrd, src, helper, image]
        hashes = {str(f.resolve()): BENCH['digest'](f) for f in files}
        (args.out / 'inputs.json').write_text(json.dumps(hashes, indent=2))
        for depth in args.depths:
            for seed in range(1, args.pairs + 1):
                order = ('pf', 'vf') if seed % 2 else ('vf', 'pf')
                for side in order:
                    data = launch(args, image, tmp, side, seed, depth)
                    # Reject an ineffective policy before starting another VM.
                    if args.host_halt_poll != 'default':
                        summarize(data, side, seed, depth)


def controllers(pressure):
    result = {}
    for entry in pressure:
        if entry['provider'] != 'femu':
            continue
        stats = {s['name']: s['value'] for s in entry['stats']}
        if stats['nsid']:
            continue
        path = entry['qom-path']
        side = 'pf' if path == '/machine/peripheral/pf0' else 'vf'
        if side in result:
            raise ValueError('expected exactly two controller counters')
        result[side] = (path, stats)
    if set(result) != {'pf', 'vf'}:
        raise ValueError('missing PF or VF stats')
    return result


def counters(sample):
    return {side: stats for side, (_, stats) in
            controllers(sample['pressure']).items()}


# The QMP total-time histogram uses powers of two in nanoseconds.
SLOW_BUCKET = 24


def stage_summary(snapshot, path, reads, writes):
    """Reconcile controller time and critical-path waits per latency band."""
    if snapshot['path'] != path:
        raise ValueError('stage snapshot came from the wrong function')
    total = reads + writes
    stages = {s['stage']: s for s in snapshot['stages']}
    parts = ('submit', 'ftl', 'hold', 'post-delay')
    if (set(stages) != {*parts, 'total', 'past-due'} or
            len(stages) != len(snapshot['stages']) or
            sum(stages[k]['sum-ns'] for k in parts) !=
            stages['total']['sum-ns']):
        raise ValueError('inconsistent controller stages')
    for stage in stages.values():
        if stage['count'] != total or sum(stage['buckets']) != total:
            raise ValueError('incomplete stage counts')
    # Stage wall time includes queueing. Keep it distinct from thread CPU.
    row = {s + '_stage_us_per_io': stages[s]['sum-ns'] / (total * 1000)
           for s in (*parts, 'past-due')}
    bands = {b['bucket']: b for b in snapshot['bands']}
    expected = {i: n for i, n in enumerate(stages['total']['buckets']) if n}
    if (len(bands) != len(snapshot['bands']) or
            {i: b['count'] for i, b in bands.items()} != expected):
        raise ValueError('inconsistent stage histogram')
    for key in ('total', 'past-due'):
        elapsed = sum(b[key + '-sum-ns'] for b in bands.values())
        if elapsed != stages[key]['sum-ns']:
            raise ValueError('inconsistent stage time')
    pending = expected.copy()
    modeled = {i: b['total-sum-ns'] - b['past-due-sum-ns']
               for i, b in bands.items()}
    waits = {key: 0 for key in ('gc', 'erase', 'host-read', 'host-program')}
    for direction, count in (('read', reads), ('write', writes)):
        for band in snapshot['causes'][direction]:
            i = band['bucket']
            if i not in bands or band['uncovered']:
                raise ValueError('missing command causes')
            critical = band['residual-ns']
            for cause in band['causes']:
                count -= cause['count']
                pending[i] -= cause['count']
                critical += cause['sum-ns']
                if i >= SLOW_BUCKET and cause['cause'] in waits:
                    waits[cause['cause']] += cause['sum-ns']
            if critical != band['model-ns']:
                raise ValueError('inconsistent critical-path waits')
            modeled[i] -= critical
        if count:
            raise ValueError(f'{direction} cause counts disagree with fio')
    if any(pending.values()) or any(modeled.values()):
        raise ValueError('stage and cause bands disagree')
    slow = [b for i, b in bands.items() if i >= SLOW_BUCKET]
    row['slow_ios'] = sum(b['count'] for b in slow)
    row['slow_total_ns'] = sum(b['total-sum-ns'] for b in slow)
    row['slow_past_due_ns'] = sum(b['past-due-sum-ns'] for b in slow)
    for key, value in waits.items():
        row['slow_' + key + '_wait_ns'] = value
    return row


def summarize(data, side, seed, depth):
    workers = data.get('workers', 3)
    if type(workers) is not int or not 1 <= workers <= 3:
        raise ValueError('expected one to three fio workers')
    fixed = data.get('fixed_work', False)
    region = region_mb(workers, fixed)
    requests = region * 1024
    allowed = '0' if workers == 1 else f'0-{workers - 1}'
    polling = data.get('host_halt_poll', 'default')
    if polling != 'default' and not data.get('kvm_stats'):
        raise ValueError('halt polling requires KVM statistics')
    previous = counters(data['fill'])
    peer = 'pf' if side == 'vf' else 'vf'
    if (previous[side]['host-write-bytes'] != 384 * 1024**2 or
            previous[peer]['host-write-bytes']):
        raise ValueError('prefill used wrong device or size')
    prior_irqs = data['fill'].get('irqs')
    prior = data['fill']['stats']['namespaces'][0]['counters']
    rows = {}
    for phase in BENCH['PHASES'][1:]:
        sample = data[phase]
        jobs = sample['fio']['jobs']
        if len(jobs) != workers:
            raise ValueError(f'expected {workers} fio workers')
        rate = data.get(RATE_KEYS[phase], 0)
        if type(rate) is not int or rate < 0:
            raise ValueError('invalid offered load')
        replay = phase == 'randrw' and rate > 0
        burst = data.get('mixed_burst', 1)
        start = data.get('mixed_start_ms', 0)
        drain = data.get('drain_mixed_bursts', False)
        if type(drain) is not bool or (drain and not start):
            raise ValueError('burst draining requires absolute deadlines')
        if phase == 'randrw':
            check_schedule(rate, burst, start, requests)
            if start and sample['fio'].get('fio version') != 'fio-3.36':
                raise ValueError('absolute waits require fio 3.36')
        suffix = f'-s{start}' if start else ''
        trace = f'/tmp/m{rate}-b{burst}{suffix}'
        traces = ':'.join(f'{trace}-{i}' for i in range(workers))
        dev = '/dev/nvme0n1' if side == 'pf' else '/dev/nvme1n1'
        pacing = ('thinktime', 'thinktime_blocks', 'thinktime_blocks_type')
        expected = (('1us', str(burst), 'issue') if replay and drain else
                    (None, None, None))
        counts = []
        for job in jobs:
            opts = job.get('job options', {})
            reads, writes = (job[d]['total_ios'] for d in ('read', 'write'))
            if (opts.get('numjobs') != str(workers) or
                    opts.get('cpus_allowed') != allowed or
                    opts.get('cpus_allowed_policy') != 'split'):
                raise ValueError(f'{phase}: wrong worker count or CPU binding')
            if fixed and not replay and (
                    opts.get('size') != f'{region}m' or
                    opts.get('offset_increment') != f'{region}m' or
                    opts.get('io_size') != f'{region * 4}m'):
                raise ValueError(f'{phase}: wrong fixed work region')
            if (job['error'] or job['jobname'] != phase or
                    tuple(opts.get(k) for k in pacing) != expected or
                    int(opts['randseed']) != seed or
                    int(opts['iodepth']) != depth or
                    int(opts.get('rate_iops', 0)) != (0 if replay else rate) or
                    ('read_iolog' in opts) != replay or
                    (replay and (opts.get('read_iolog') != traces or
                                 opts.get('replay_redirect') != dev or
                                 reads != 91750 * region // 128)) or
                    job['job_runtime'] <= 0 or reads + writes != requests or
                    (phase == 'randread' and writes) or
                    (phase == 'randwrite' and reads) or
                    (phase == 'randrw' and not (reads and writes))):
                raise ValueError(f'incomplete or mismatched {phase} job')
            counts.append((reads, writes))
        total = sum(r + w for r, w in counts)
        seconds = max(j['job_runtime'] for j in jobs) / 1000
        row = dict(counts=counts, iops=total / seconds)
        if rate:
            row['target_iops'] = workers * rate
            row['target_fraction'] = row['iops'] / row['target_iops']
        if data.get('kvm_stats'):
            row.update(kvm_summary(sample, total))
            if polling != 'default':
                observed = 'on' if row['halt_poll_us_per_io'] else 'off'
                if observed != polling:
                    raise ValueError(f'{phase}: host polling {observed}')
            irqs = sample.get('irqs')
            row['nvme_irqs_per_io'] = irq_count(
                prior_irqs, irqs, side, workers) / total
            prior_irqs = irqs
        if data.get('io_causes'):
            path = controllers(sample['pressure'])[side][0]
            reads = sum(r for r, _ in counts)
            row.update(stage_summary(sample['stages'], path, reads,
                                     total - reads))
        current = counters(sample)
        for i, direction in enumerate(('read', 'write')):
            key = f'host-{direction}-bytes'
            expected = sum(c[i] for c in counts) * 4096
            if (current[side][key] - previous[side][key] != expected or
                    current[peer][key] != previous[peer][key]):
                raise ValueError(f'{phase}: wrong path or {key} delta')
            if expected:
                for p in (50, 99):
                    values = [j[direction]['clat_ns']['percentile'][f'{p:.6f}']
                              for j in jobs if j[direction]['total_ios']]
                    row[f'{direction}_p{p}_us'] = max(values) / 1000
        now = sample['stats']['namespaces'][0]['counters']
        for k in ('gc-write-pages', 'block-erases'):
            row[k] = now[k] - prior[k]
            if row[k] < 0 or (phase == 'randwrite' and not row[k]):
                raise ValueError(f'{phase}: missing GC or reset {k}')
        active = {}
        cpu = sample['cpu']
        for key, value in cpu.items():
            label = data['roles'].get(key.split()[0], 'helper')
            active[label] = active.get(label, 0) + value['cpu_s']
        for name, thread in [('poller', 'femu-poller'),
                             ('ftl', 'FEMU-FTL-Thread')]:
            cost = active[side + '-' + thread]
            if cost <= active[peer + '-' + thread]:
                raise ValueError(f'{phase}: ambiguous active {thread}')
            row[name + '_us_per_io'] = cost * 1e6 / total
        row['cpu_us_per_io'] = sum(active.values()) * 1e6 / total
        row['guest_us_per_io'] = sum(active['cpu' + str(i)]
                                     for i in range(3)) * 1e6 / total
        wait = sum(v['wait_s'] for v in cpu.values())
        row['wait_us_per_io'] = wait * 1e6 / total
        rows[phase] = row
        previous, prior = current, now
    return rows


def rate_errors(data):
    """Return each capped worker's signed percentage error after validation."""
    region = region_mb(data.get('workers', 3), data.get('fixed_work', False))
    errors = {}
    for phase, key in RATE_KEYS.items():
        rate = data.get(key, 0)
        if rate:
            errors[phase] = []
            for job in data[phase]['fio']['jobs']:
                target = job['job_runtime'] * rate
                error = 100 * (region * 1024 * 1000 - target) / target
                errors[phase].append(error)
    return errors


def report(out, pairs, depths):
    result = {'warnings': [], 'depths': {}, 'worker_rate_error_pct': {}}
    policy = None
    placement = None
    rates = None
    for depth in depths:
        trials = []
        for seed in range(1, pairs + 1):
            pair = {}
            for side in ('pf', 'vf'):
                path = out / f'{side}-{seed}-{depth}'
                data = json.loads(path.with_suffix('.json').read_bytes())
                settings = (data.get('gc_pace', False),
                            data.get('io_causes', False),
                            data.get('kvm_stats', False),
                            data.get('coalesce8', False),
                            data.get('host_halt_poll', 'default'),
                            data.get('mixed_burst', 1),
                            data.get('mixed_start_ms', 0),
                            data.get('drain_mixed_bursts', False),
                            data.get('workers', 3),
                            data.get('fixed_work', False))
                if policy is not None and settings != policy:
                    raise ValueError('policy or instrumentation changed')
                policy = settings
                limits = {k: data.get(k, 0) for k in RATE_KEYS.values()}
                if rates is not None and limits != rates:
                    raise ValueError('offered load changed between trials')
                rates = limits
                peer = 'pf' if side == 'vf' else 'vf'
                roles = ['cpu0', 'cpu1', 'cpu2', side + '-femu-poller',
                         side + '-FEMU-FTL-Thread', peer + '-femu-poller',
                         peer + '-FEMU-FTL-Thread', 'helper']
                cpus = [data['placement'][name] for name in roles]
                if placement is not None and cpus != placement:
                    raise ValueError('placement changed between trials')
                placement = cpus
                log = path.with_suffix('.log').read_bytes()
                if b'cannot pin' in log:
                    result['warnings'].append(path.name + ': unlocked backend')
                pair[side] = summarize(data, side, seed, depth)
                if any(limits.values()):
                    errors = result['worker_rate_error_pct']
                    errors[path.name] = rate_errors(data)
            trials.append(pair)
        summary = {}
        for phase in BENCH['PHASES'][1:]:
            for pair in trials:
                if pair['pf'][phase]['counts'] != pair['vf'][phase]['counts']:
                    raise ValueError(f'unmatched worker counts for {phase}')
            ratios = [p['vf'][phase]['iops'] / p['pf'][phase]['iops']
                      for p in trials]
            row = dict(vf_over_pf=ratios,
                       median_ratio=statistics.median(ratios))
            for side in ('pf', 'vf'):
                row[side] = {
                    k: statistics.median(p[side][phase][k] for p in trials)
                    for k in trials[0][side][phase] if k != 'counts'
                }
            summary[phase] = row
        result['depths'][depth] = dict(trials=trials, summary=summary)
    (result['gc_pace'], result['io_causes'], result['kvm_stats'],
     result['coalesce8'], result['host_halt_poll'],
     result['mixed_burst'], result['mixed_start_ms'],
     result['drain_mixed_bursts'], result['workers'],
     result['fixed_work']) = policy
    if result['mixed_start_ms'] and not result['drain_mixed_bursts']:
        result['warnings'].append(
            'absolute waits can delay fio completion collection until '
            'the queue fills; do not interpret clat as device latency')
    result.update(rates)
    result['max_rate_error_pct'] = max(
        (abs(error) for trial in result['worker_rate_error_pct'].values()
         for errors in trial.values() for error in errors), default=None)
    if result['io_causes']:
        result['slow_threshold_ns'] = 1 << SLOW_BUCKET
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('qemu', 'kernel', 'initrd', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--cpus', type=int, nargs=8, required=True)
    parser.add_argument('--fixed-work', action='store_true',
                        help='split 384 MiB and four passes across workers')
    parser.add_argument('--workers', type=int, choices=(1, 2, 3), default=3,
                        help='active fio jobs on the fixed three-vCPU guest')
    parser.add_argument('--read-rate', type=int, default=0,
                        help='randread IOPS per worker, zero for uncapped')
    parser.add_argument('--mixed-rate', type=int, default=0,
                        help='timed 70/30 replay IOPS per worker')
    parser.add_argument('--mixed-burst', type=int, default=1,
                        help='mixed I/Os sharing a replay timestamp')
    parser.add_argument('--mixed-start-ms', type=int, default=0,
                        help='first absolute fio 3.36 burst deadline in ms, '
                             'zero keeps relative replay')
    parser.add_argument('--drain-mixed-bursts', action='store_true',
                        help='wait for completions after each absolute burst')
    parser.add_argument('--write-rate', type=int, default=0,
                        help='randwrite IOPS per worker, zero for uncapped')
    parser.add_argument('--max-rate-error-pct', type=float,
                        help='fail after reporting if any worker misses a cap '
                             'by more than this percentage in either direction')
    parser.add_argument('--gc-pace', action='store_true',
                        help='pace GC copies with host writes')
    parser.add_argument('--coalesce8', action='store_true',
                        help='set Feature 08h to 8 entries or 100 us')
    parser.add_argument('--kvm-stats', action='store_true',
                        help='measure KVM exits and halt polling per phase')
    parser.add_argument('--host-halt-poll', choices=['default', 'on', 'off'],
                        default='default',
                        help='compare host polling with guest polling disabled')
    parser.add_argument('--io-causes', action='store_true',
                        help='record stage histograms and NAND waits per phase')
    parser.add_argument('--pairs', type=int, default=3)
    parser.add_argument('--depths', type=int, nargs='+', default=[32, 171])
    args = parser.parse_args()
    if args.host_halt_poll != 'default' and not args.kvm_stats:
        parser.error('--host-halt-poll needs --kvm-stats')
    if any(not 0 <= getattr(args, k) <= 2147483647 for k in RATE_KEYS.values()):
        parser.error('rates must be between zero and 2147483647')
    try:
        region = region_mb(args.workers, args.fixed_work)
        check_schedule(args.mixed_rate, args.mixed_burst, args.mixed_start_ms,
                       region * 1024)
    except ValueError as exc:
        parser.error(str(exc))
    if args.drain_mixed_bursts and not args.mixed_start_ms:
        parser.error('--drain-mixed-bursts needs --mixed-start-ms')
    if args.max_rate_error_pct is not None:
        if (not 0 <= args.max_rate_error_pct <= 100 or
                not any(getattr(args, key) for key in RATE_KEYS.values())):
            parser.error('need a capped phase and tolerance from 0 to 100')
    if (args.pairs < 1 or len(set(args.depths)) != len(args.depths) or
            not all(1 <= d <= 1024 for d in args.depths)):
        parser.error('need positive pairs and unique depths from 1 to 1024')
    run(args)
    result = report(args.out, args.pairs, args.depths)
    result['rate_tolerance_pct'] = args.max_rate_error_pct
    (args.out / 'report.json').write_text(json.dumps(result, indent=2))
    error = result['max_rate_error_pct']
    if args.max_rate_error_pct is not None and error > args.max_rate_error_pct:
        raise SystemExit(f'worker rate error {error:.3f}% exceeds tolerance')


if __name__ == '__main__':
    main()
