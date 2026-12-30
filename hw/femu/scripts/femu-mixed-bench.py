#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare two local FEMU builds with fixed-work Linux KVM guests."""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import statistics
import subprocess
import tempfile
import time


PHASES = ('fill', 'randread', 'randrw', 'randwrite')
COUNTERS = ('cq-full-completions', 'backend-range-waits')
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
for i in 1 2 3 4 5 6 7 8 9 10; do
    [ -b /dev/nvme0n1 ] && break
    $bb sleep 1
done
[ -b /dev/nvme0n1 ]
runfio() {
    /bin/fio --filename=/dev/nvme0n1 --direct=1 --thread=1 \
        --ioengine=io_uring --iodepth=32 --eta=never --output-format=json \
        --output=/tmp/result "$@" || { $bb cat /tmp/result; exit 1; }
}
for phase in fill randread randrw randwrite; do
    echo READY-$phase
    read ack
    if [ "$phase" = fill ]; then
        runfio --name=fill --rw=write --size=256m --bs=128k
    else
        runfio --name=$phase --rw=$phase --bs=4k --size=64m \
            --offset_increment=64m --io_size=2g --numjobs=4 \
            --cpus_allowed=0-3 --cpus_allowed_policy=split \
            --randseed=1234 --rwmixread=70
    fi
    echo DONE-$phase
    read ack
    echo BEGIN
    $bb cat /tmp/result
    echo END
done
"""


def add_init(source, tmp, init=None, files=()):
    script = tmp / 'mixed'
    script.write_text(INIT if init is None else init)
    script.chmod(0o755)
    archive = subprocess.check_output(
        ['cpio', '--quiet', '-o', '-H', 'newc'],
        input="".join(f"{f}\n" for f in ("mixed", *files)).encode(), cwd=tmp)
    image = tmp / 'guest.gz'
    with image.open('wb') as out, source.open('rb') as src:
        shutil.copyfileobj(src, out)
        out.write(gzip.compress(archive, mtime=0))
    return image


def command(qemu, kernel, image, sock, mode, poll):
    dev = ('femu,id=pf0,bus=rp1,devsz_mb=1024,queues=4,'
           f'multipoller_enabled=1,poller_ratio=1,poll_mode={poll},'
           'femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=64,'
           'pls_per_lun=1,luns_per_ch=8,nchs=16,blks_per_pl=48')
    extra = []
    if mode == 'fdp':
        dev += ',subsys=fs0'
        extra = ['-device', 'femu-subsys,id=fs0,nqn=fs0,fdp=on,fdp.nruh=4']
    return [str(qemu), '-qmp', f'unix:{sock},server=on,wait=off',
            '-name', 'femu-placement,debug-threads=on',
            '-machine', 'pc-q35-10.1', '-enable-kvm', '-cpu', 'host',
            '-smp', '4', '-m', '1536', '-nodefaults', '-display', 'none',
            '-serial', 'stdio', '-no-reboot', '-kernel', str(kernel),
            '-initrd', str(image), '-append',
            'rdinit=/mixed console=ttyS0 nvme_core.multipath=N panic=1 quiet',
            '-device', 'pcie-root-port,id=rp1,chassis=1,slot=1',
            *extra, '-device', dev]


def cpu_seconds(pid):
    ticks = os.sysconf('SC_CLK_TCK')
    result = {}
    for path in Path(f'/proc/{pid}/task').glob('*/stat'):
        try:
            name, fields = path.read_text().rsplit(')', 1)
        except FileNotFoundError:
            continue
        result[name + ')'] = sum(map(int, fields.split()[11:13])) / ticks
    return result


def scheduler_snapshot(pid):
    result = {}
    for path in Path(f'/proc/{pid}/task').glob('*/schedstat'):
        try:
            name = path.with_name('comm').read_text().strip()
            values = path.read_text().split()
        except FileNotFoundError:
            continue
        result[f'{path.parent.name} ({name})'] = tuple(map(int, values[:3]))
    return result


def scheduler_delta(start, end, threads):
    delta = {}
    for key in start.keys() & end.keys():
        runtime, wait, slices = (b - a for a, b in zip(start[key], end[key]))
        if min(runtime, wait, slices) < 0:
            raise ValueError(f'scheduler counter reset for {key}')
        delta[key] = dict(cpu_s=runtime / 1e9, wait_s=wait / 1e9,
                          slices=slices)
    for thread in threads:
        if thread['role'] != 'helper':
            key = f"{thread['tid']} ({thread['name']})"
            if key not in delta:
                raise ValueError(f'missing scheduler data for {key}')
    if not any(row['cpu_s'] for row in delta.values()):
        raise ValueError('Linux task scheduler accounting unavailable')
    return delta


def qmp(stream, name, **args):
    request = {'execute': name, 'arguments': args}
    stream.write(json.dumps(request).encode() + b'\n')
    stream.flush()
    while True:
        reply = json.loads(stream.readline())
        if 'return' in reply:
            return reply['return']
        if 'event' not in reply:
            raise ValueError(reply)


def until(proc, log, marker):
    lines = []
    for line in proc.stdout:
        log.write(line)
        log.flush()
        if line.strip() == marker.encode():
            return b''.join(lines)
        lines.append(line)
    raise RuntimeError(f'{log.name}: guest exited before {marker}')


def resume(proc):
    proc.stdin.write(b'y\n')
    proc.stdin.flush()


def collect(proc, log, stream):
    pin = Path(__file__).with_name('pin.sh')
    placement = json.loads(subprocess.check_output(
        ['bash', str(pin), '--auto', '--expected-pairs', '4', '--apply'],
        env=dict(os.environ, QEMU_PID=str(proc.pid))))
    if not placement['applied'] or placement['mode'] != 'physical':
        raise ValueError('need separate physical cores for the guest and FEMU')
    result = {'args': proc.args, 'placement': placement}
    snapshot = scheduler_snapshot if has_schedstat() else cpu_seconds
    for phase in PHASES:
        if phase != 'fill':
            until(proc, log, 'READY-' + phase)
        start = snapshot(proc.pid)
        begin = time.monotonic()
        resume(proc)
        until(proc, log, 'DONE-' + phase)
        duration = time.monotonic() - begin
        end = snapshot(proc.pid)
        if snapshot is scheduler_snapshot:
            sched = scheduler_delta(start, end, placement['threads'])
            cpu = {k: v['cpu_s'] for k, v in sched.items()}
        else:
            sched = None
            cpu = {k: end[k] - start[k] for k in start.keys() & end.keys()}
        stats = qmp(stream, 'query-femu')
        pressure = qmp(stream, 'query-stats', target='femu')
        resume(proc)
        until(proc, log, 'BEGIN')
        fio = json.loads(until(proc, log, 'END'))
        result[phase] = dict(cpu=cpu, scheduler=sched, seconds=duration,
                             stats=stats, pressure=pressure, fio=fio)
    until(proc, log, 'GUEST-EXIT 0')
    if proc.wait(timeout=10):
        raise RuntimeError(f'{log.name}: QEMU failed')
    return result


def run(args, sock, log, collector=collect, ready="READY-fill"):
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as proc:
        try:
            signal.alarm(180)
            until(proc, log, ready)
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(str(sock))
                with client.makefile('rwb') as stream:
                    if 'QMP' not in json.loads(stream.readline()):
                        raise ValueError('invalid QMP greeting')
                    qmp(stream, 'qmp_capabilities')
                    return collector(proc, log, stream)
        finally:
            signal.alarm(0)
            if proc.poll() is None:
                proc.kill()


def summarize(data, mode):
    rows = {}
    for phase in PHASES:
        sample = data[phase]
        ns, = sample['stats']['namespaces']
        if ('fdp' in ns) != (mode == 'fdp'):
            raise ValueError('wrong namespace mode')
        jobs = sample['fio']['jobs']
        fill = phase == 'fill'
        if len(jobs) != (1 if fill else 4):
            raise ValueError('wrong job count')
        counts = []
        for job in jobs:
            reads, writes = (job[d]['total_ios'] for d in ('read', 'write'))
            if (job['error'] or job['jobname'] != phase or
                    job['job_runtime'] <= 0 or
                    reads + writes != (2048 if fill else 524288) or
                    (phase == 'randread' and writes) or
                    (phase in ('fill', 'randwrite') and reads) or
                    (phase == 'randrw' and not (reads and writes))):
                raise ValueError(f'invalid fio job for {phase}')
            counts.append((reads, writes))
        counters = [{s['name']: s['value'] for s in entry['stats']}
                    for entry in sample['pressure']
                    if entry['provider'] == 'femu']
        controller, = (c for c in counters if c['nsid'] == 0)
        if fill and controller["host-write-bytes"] != 256 * 1024 ** 2:
            raise ValueError("incorrect prefill size")
        if not fill:
            for i, direction in enumerate(('read', 'write')):
                key = f'host-{direction}-bytes'
                expected = sum(pair[i] for pair in counts) * 4096
                if controller[key] - prev[key] != expected:
                    raise ValueError(f'{phase}: fio and FEMU disagree on {key}')
            total = sum(r + w for r, w in counts)
            # Summing per-worker rates overstates throughput for uneven runs.
            duration = max(j['job_runtime'] for j in jobs) / 1000
            row = {'counts': counts, 'iops': total / duration,
                   'cpu_us_per_io': sum(sample['cpu'].values()) * 1e6 / total}
            if sample.get('scheduler'):
                delays = [v['wait_s'] for v in sample['scheduler'].values()]
                row['max_thread_wait_ms'] = max(delays) * 1000
                row['wait_us_per_io'] = sum(delays) * 1e6 / total
            for direction in ('read', 'write'):
                tails = [job[direction]['clat_ns']['percentile']['99.000000']
                         for job in jobs if job[direction]['total_ios']]
                if tails:
                    row[direction + '_p99_us'] = max(tails) / 1000
            for key in COUNTERS:
                row[key] = controller[key] - prev[key]
                if row[key] < 0:
                    raise ValueError('counter reset during measurement')
            rows[phase] = row
        prev = controller
    return rows


def compare(pairs):
    report = {}
    for phase in PHASES[1:]:
        base, candidate = zip(*[(a[phase], b[phase]) for a, b in pairs])
        if any(row['counts'] != base[0]['counts'] for row in base + candidate):
            raise ValueError(f'unmatched worker counts for {phase}')
        ratios = [b['iops'] / a['iops'] for a, b in zip(base, candidate)]
        report[phase] = {
            'paired_iops_ratios': ratios,
            'base_iops': [r['iops'] for r in base],
            'next_iops': [r['iops'] for r in candidate],
            'median_paired_iops_ratio': statistics.median(ratios),
            **{name: {key: statistics.median(r[key] for r in rows)
                      for key in rows[0] if key != 'counts'}
               for name, rows in [('base', base), ('next', candidate)]}}
    return report


def has_schedstat():
    try:
        return int(Path('/proc/self/schedstat').read_text().split()[2]) > 0
    except FileNotFoundError:
        return False


def scheduling_report(data, limit):
    """Keep every phase, including runs that exceed the requested limit."""
    pinned = {f"{t['tid']} ({t['name']})"
              for t in data['placement']['threads'] if t['role'] != 'helper'}
    report = {}
    for phase in PHASES[1:]:
        sample = data[phase]
        if sample['scheduler'] is None:
            if limit is not None:
                raise ValueError('scheduler data required for the wait limit')
            return {}
        waits = {k: sample['scheduler'][k]['wait_s'] for k in pinned}
        key = max(sorted(waits), key=waits.get)
        percent = waits[key] * 100 / sample['seconds']
        report[phase] = dict(thread=key, wait_pct=percent,
                             exceeded=limit is not None and percent > limit)
    return report


def timeout(signum, frame):
    raise TimeoutError('guest timed out')


def digest(path):
    checksum = hashlib.sha256()
    with path.open('rb') as src:
        for block in iter(lambda: src.read(1024 * 1024), b''):
            checksum.update(block)
    return checksum.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('base', 'next', 'kernel', 'initrd', 'out'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--pairs', type=int, default=4)
    for label in ('base', 'next'):
        parser.add_argument('--' + label + '-poll', default='adaptive',
                            choices=('adaptive', 'busy'))
    parser.add_argument('--max-wait-pct', type=float,
                        help='fail after saving all runs if a pinned thread '
                             'waited longer than this percentage of a phase')
    args = parser.parse_args()
    if args.max_wait_pct is not None and not 0 <= args.max_wait_pct <= 100:
        parser.error('--max-wait-pct must be between 0 and 100')
    if args.max_wait_pct is not None and not has_schedstat():
        parser.error('--max-wait-pct requires Linux task scheduler accounting')
    if args.pairs < 1:
        parser.error('--pairs must be positive')
    inputs = [args.base, args.next, args.kernel, args.initrd]
    hashes = {str(p.resolve()): digest(p) for p in inputs}
    args.out.mkdir(parents=True)
    (args.out / 'inputs.json').write_text(json.dumps(hashes, indent=2))
    signal.signal(signal.SIGALRM, timeout)
    results = {'bbssd': [], 'fdp': []}
    placement = None
    warnings = []
    scheduling = {}
    if not has_schedstat():
        warnings.append('task scheduler accounting unavailable')
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        image = add_init(args.initrd, tmp)
        for i in range(1, args.pairs + 1):
            order = ('next', 'base') if i % 2 else ('base', 'next')
            for mode, pairs in results.items():
                pair = {}
                for label in order:
                    prefix = f'{i}-{mode}-{label}'
                    print(prefix, flush=True)
                    sock = tmp / prefix
                    cmd = command(getattr(args, label).resolve(), args.kernel,
                                  image, sock, mode,
                                  getattr(args, label + '_poll'))
                    with (args.out / (prefix + '.log')).open('wb') as log:
                        data = run(cmd, sock, log)
                    if b'cannot pin the' in Path(log.name).read_bytes():
                        warnings.append(prefix + ': backend memory unlocked')
                        print(warnings[-1], flush=True)
                    (args.out / (prefix + '.json')).write_text(json.dumps(data))
                    layout = [(t['name'], t['cpus'])
                              for t in data['placement']['threads']
                              if t['role'] != 'helper']
                    if placement is not None and layout != placement:
                        raise ValueError('CPU placement changed')
                    placement = layout
                    pair[label] = summarize(data, mode)
                    scheduling[prefix] = scheduling_report(
                        data, args.max_wait_pct)
                pairs.append((pair['base'], pair['next']))
    if hashes != {str(p.resolve()): digest(p) for p in inputs}:
        raise ValueError('benchmark inputs changed during the run')
    report = {mode: compare(pairs) for mode, pairs in results.items()}
    report['warnings'] = warnings
    report['poll_mode'] = dict(base=args.base_poll, next=args.next_poll)
    report['scheduling'] = scheduling
    report['max_wait_pct'] = args.max_wait_pct
    (args.out / 'summary.json').write_text(json.dumps(report, indent=2))
    if any(row['exceeded'] for phases in scheduling.values()
           for row in phases.values()):
        raise SystemExit('scheduler wait limit exceeded, see summary.json')


if __name__ == '__main__':
    main()
