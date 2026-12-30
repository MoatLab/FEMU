#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the mixed benchmark's accounting without KVM."""

from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
bench = runpy.run_path(str(SCRIPTS / 'femu-mixed-bench.py'))
summarize = bench['summarize']
compare = bench['compare']


def direction(count, us):
    return dict(total_ios=count, clat_ns={
        'percentile': {'99.000000': us * 1000}})


def samples():
    data = {}
    counters = {'nsid': 0, 'host-read-bytes': 4096,
                'host-write-bytes': 0, 'cq-full-completions': 0,
                'backend-range-waits': 0}
    for phase, reads in zip(bench['PHASES'], (0, 524288, 367002, 0)):
        fill = phase == 'fill'
        writes = (2048 if fill else 524288) - reads
        jobs = [dict(jobname=phase, error=0, job_runtime=1000 + i * 1000,
                     read=direction(reads, 10 + i),
                     write=direction(writes, 20 + i))
                for i in range(1 if fill else 4)]
        counters['host-read-bytes'] += reads * len(jobs) * 4096
        counters['host-write-bytes'] += writes * (131072 if fill else 16384)
        counters['backend-range-waits'] += 7
        stats = [dict(name=k, value=v) for k, v in counters.items()]
        data[phase] = dict(fio=dict(jobs=jobs), cpu={'thread': 2.0},
                           stats=dict(namespaces=[{}]),
                           pressure=[dict(provider='femu', stats=stats)])
    return data


class TestMixedBench(unittest.TestCase):
    def test_thread_accounting(self):
        threads = [dict(tid=8, name='CPU 0/KVM', role='guest'),
                   dict(tid=9, name='femu-poller', role='io'),
                   dict(tid=10, name='helper', role='helper')]
        start = {'8 (CPU 0/KVM)': (100, 400, 5),
                 '9 (femu-poller)': (200, 300, 2),
                 '10 (helper)': (50, 20, 1)}
        end = {'8 (CPU 0/KVM)': (1000000100, 5000400, 9),
               '9 (femu-poller)': (500000200, 10000300, 3)}
        delta = bench['scheduler_delta'](start, end, threads)
        self.assertEqual(delta['8 (CPU 0/KVM)'],
                         dict(cpu_s=1, wait_s=0.005, slices=4))
        data = samples()
        for sample in data.values():
            sample['scheduler'] = delta
        row = summarize(data, 'bbssd')['randrw']
        self.assertEqual(row['max_thread_wait_ms'], 10)
        self.assertAlmostEqual(row['wait_us_per_io'], 15000 / 2097152)
        with self.assertRaises(ValueError):
            bench['scheduler_delta'](end, start, threads)
        with self.assertRaises(ValueError):
            bench['scheduler_delta'](start, start, threads)
        del end['9 (femu-poller)']
        with self.assertRaises(ValueError):
            bench['scheduler_delta'](start, end, threads)

    def test_wait_limit(self):
        data = samples()
        data['placement'] = dict(threads=[
            dict(tid=1, name='ftl', role='io'),
            dict(tid=2, name='helper', role='helper')])
        for phase in bench['PHASES']:
            data[phase].update(seconds=2, scheduler={
                '1 (ftl)': dict(wait_s=0.1), '2 (helper)': dict(wait_s=1)})
        data['randwrite']['seconds'] = 1
        rows = bench['scheduling_report'](data, 5)
        self.assertFalse(rows['randrw']['exceeded'])
        self.assertEqual(rows['randwrite']['wait_pct'], 10)
        self.assertTrue(rows['randwrite']['exceeded'])
        self.assertNotIn('fill', rows)
        rows = bench['scheduling_report'](data, None)
        self.assertFalse(rows['randwrite']['exceeded'])
        data['randread']['scheduler'] = None
        self.assertEqual(bench['scheduling_report'](data, None), {})
        with self.assertRaises(ValueError):
            bench['scheduling_report'](data, 5)

    def test_rates_and_tails(self):
        rows = summarize(samples(), 'bbssd')
        mixed = rows['randrw']
        self.assertEqual(mixed['iops'], 524288)
        self.assertEqual(mixed['read_p99_us'], 13)
        self.assertEqual(mixed['write_p99_us'], 23)
        self.assertEqual(mixed['backend-range-waits'], 7)
        self.assertNotIn('read_p99_us', rows['randwrite'])

    def test_paired_ratios(self):
        rows = summarize(samples(), 'bbssd')
        other = deepcopy(rows)
        other['randrw']['iops'] *= 2
        pairs = [(rows, other), (other, rows)]
        self.assertEqual(compare(pairs)['randrw']['paired_iops_ratios'],
                         [2, 0.5])
        other['randrw']['counts'][0] = (1, 524287)
        with self.assertRaises(ValueError):
            compare(pairs)

    def test_bad_job(self):
        for key, value in [('error', 1), ('job_runtime', 0),
                           ('jobname', 'fill')]:
            data = samples()
            data['randrw']['fio']['jobs'][3][key] = value
            with self.assertRaises(ValueError):
                summarize(data, 'bbssd')

    def test_mode_and_counters(self):
        data = samples()
        with self.assertRaises(ValueError):
            summarize(data, 'fdp')
        for key in ('host-write-bytes', 'backend-range-waits'):
            data = samples()
            for item in data['randwrite']['pressure'][0]['stats']:
                if item['name'] == key:
                    item['value'] = 0
            with self.assertRaises(ValueError):
                summarize(data, 'bbssd')


vf = runpy.run_path(str(SCRIPTS / 'femu-vf-bench.py'))


def vf_sample(mixed_reads=91000, workers=3, region=128):
    data = dict(workers=workers)
    labels = ['cpu0', 'cpu1', 'cpu2', 'pf-femu-poller', 'pf-FEMU-FTL-Thread',
              'vf-femu-poller', 'vf-FEMU-FTL-Thread']
    data['roles'] = {str(i): name for i, name in enumerate(labels)}
    cpu = {str(i): dict(cpu_s=int(i < 5), wait_s=0) for i in range(7)}
    r, w = 0, 384 * 1024**2
    for index, phase in enumerate(bench['PHASES']):
        reads = [0, 131072, mixed_reads, 0][index] * region // 128
        writes = 1024 * region - reads
        jobs = []
        if index:
            for i in range(workers):
                job = dict(error=0, jobname=phase, job_runtime=1000 + 500 * i,
                           read=direction(reads, 10),
                           write=direction(writes, 20))
                job['job options'] = dict(
                    randseed='1', iodepth='32', numjobs=str(workers),
                    size=f'{region}m', offset_increment=f'{region}m',
                    io_size=f'{region * 4}m',
                    cpus_allowed='0' if workers == 1 else f'0-{workers - 1}',
                    cpus_allowed_policy='split')
                for key in ('read', 'write'):
                    job[key]['clat_ns']['percentile']['50.000000'] = 1000
                jobs.append(job)
            r += reads * workers * 4096
            w += writes * workers * 4096
        pressure = []
        for path in ('/machine/peripheral/pf0', '/machine/unattached/dev'):
            pf = path.endswith('pf0')
            values = {'nsid': 0, 'host-read-bytes': r if pf else 0,
                      'host-write-bytes': w if pf else 0}
            pressure.append({'provider': 'femu', 'qom-path': path,
                             'stats': [dict(name=k, value=v)
                                       for k, v in values.items()]})
        counters = {'gc-write-pages': index, 'block-erases': index}
        stats = dict(namespaces=[dict(counters=counters)])
        data[phase] = dict(fio=dict(jobs=jobs), stats=stats, cpu=cpu,
                           pressure=pressure)
    return data


class TestVfBench(unittest.TestCase):
    def test_summary(self):
        rows = vf['summarize'](vf_sample(), 'pf', 1, 32)
        self.assertEqual(rows['randread']['iops'], 196608)
        self.assertEqual(rows['randrw']['read_p50_us'], 1)
        self.assertEqual(rows['randrw']['write_p99_us'], 20)
        self.assertEqual(rows['randwrite']['block-erases'], 1)

    def test_host_halt_poll(self):
        data = vf_sample()
        data['host_halt_poll'] = 'off'
        with self.assertRaisesRegex(ValueError, 'requires KVM'):
            vf['summarize'](data, 'pf', 1, 32)
        data['kvm_stats'] = True
        for i, phase in enumerate(bench['PHASES']):
            data[phase]['irqs'] = {f'nvme{d}q{q}': i if d == 0 else 0
                                   for d in range(2) for q in range(1, 4)}
            data[phase]['kvm'] = [
                {c: dict.fromkeys(vf['KVM_COUNTERS'], 0) for c in range(3)}
                for _ in range(2)]
        vf['summarize'](data, 'pf', 1, 32)
        incomplete = deepcopy(data)
        del incomplete['randwrite']['irqs']
        with self.assertRaisesRegex(ValueError, 'missing guest queue'):
            vf['summarize'](incomplete, 'pf', 1, 32)
        data['host_halt_poll'] = 'on'
        with self.assertRaisesRegex(ValueError, 'host polling off'):
            vf['summarize'](data, 'pf', 1, 32)
        for phase in bench['PHASES'][1:]:
            data[phase]['kvm'][1][2]['halt_poll_fail_ns'] = 1
        vf['summarize'](data, 'pf', 1, 32)
        data['host_halt_poll'] = 'off'
        with self.assertRaisesRegex(ValueError, 'host polling on'):
            vf['summarize'](data, 'pf', 1, 32)

    def test_kvm_snapshot(self):
        rows = [{'provider': 'kvm', 'qom-path': path,
                 'stats': [dict(name=k, value=0) for k in vf['KVM_COUNTERS']]}
                for path in ('cpu0', 'cpu1', 'cpu2')]

        def sample(data):
            def query(stream, name, **options):
                self.assertEqual(name, 'query-stats')
                self.assertEqual(options['target'], 'vcpu')
                return data

            with patch.dict(vf['BENCH'], qmp=query):
                return vf['kvm_snapshot'](None)

        self.assertEqual(list(sample(rows)), ['cpu0', 'cpu1', 'cpu2'])
        for bad in (rows[:2], rows + rows[:1]):
            with self.assertRaises(ValueError):
                sample(bad)
        rows[0]['stats'][0]['value'] = False
        with self.assertRaises(ValueError):
            sample(rows)
        rows[0]['stats'].pop(0)
        with self.assertRaises(ValueError):
            sample(rows)

    def test_kvm_counters(self):
        start = {c: dict.fromkeys(vf['KVM_COUNTERS'], 10) for c in 'abc'}
        end = deepcopy(start)
        end['a']['halt_poll_success_ns'] += 5000
        end['b']['halt_poll_fail_ns'] += 2000
        end['c']['exits'] += 4
        sample = {'kvm': [start, end]}
        row = vf['kvm_summary'](sample, 10)
        self.assertEqual(row['halt_poll_us_per_io'], 0.7)
        self.assertEqual(row['exits_per_io'], 0.4)
        end['b']['exits'] -= 1
        with self.assertRaisesRegex(ValueError, 'counter reset'):
            vf['kvm_summary'](sample, 10)
        del end['c']
        with self.assertRaisesRegex(ValueError, 'vCPUs changed'):
            vf['kvm_summary'](sample, 10)

    def test_guest_irqs(self):
        lines = [f' 25: 10 20 30 PCI-MSIX 0-edge nvme{d}q{q}\r\n'.encode()
                 for d in range(2) for q in range(4)]
        before = vf['irq_snapshot'](b''.join(lines))
        self.assertEqual(len(before), 6)
        self.assertEqual(before['nvme1q2'], 60)
        for bad in (lines[:-1], lines + lines):
            with self.assertRaises(ValueError):
                vf['irq_snapshot'](b''.join(bad))
        after = {k: v + int(k.startswith('nvme1')) for k, v in before.items()}
        self.assertEqual(vf['irq_count'](before, after, 'vf'), 3)
        with self.assertRaises(ValueError):
            vf['irq_count'](before, after, 'pf')
        for workers in (1, 2):
            partial = dict(before)
            for i in range(workers):
                partial[f'nvme1q{i + 1}'] += 2
            self.assertEqual(vf['irq_count'](before, partial, 'vf', workers),
                             2 * workers)
            with self.assertRaisesRegex(ValueError, 'idle'):
                vf['irq_count'](before, after, 'vf', workers)
            with self.assertRaisesRegex(ValueError, 'inactive'):
                vf['irq_count'](before, partial, 'vf', workers + 1)
        after['nvme0q3'] += 1
        with self.assertRaisesRegex(ValueError, 'peer'):
            vf['irq_count'](before, after, 'vf')

    def test_stage_accounting(self):
        hist = [0] * 40
        hist[23:25] = [1, 1]
        stages = []
        for name in ('submit', 'ftl', 'post-delay', 'past-due', 'hold',
                     'total'):
            ns = {'hold': 29999900, 'total': 30000000,
                  'past-due': 100, 'post-delay': 100}.get(name, 0)
            stages.append(dict(stage=name, count=2, buckets=hist,
                               **{'sum-ns': ns}))
        bands, causes = [], []
        for i, ns in enumerate((10000000, 20000000), 23):
            bands.append({'bucket': i, 'count': 1, 'total-sum-ns': ns,
                          'past-due-sum-ns': 50})
            causes.append({'bucket': i, 'uncovered': 0,
                           'model-ns': ns - 50, 'residual-ns': 50,
                           'causes': [{'cause': 'gc', 'count': 1,
                                       'sum-ns': ns - 100,
                                       'overlap-ns': 2000}]})
        snap = dict(path='vf', stages=stages, bands=bands,
                    causes=dict(read=[], write=causes, flush=[]))
        check = vf['stage_summary']
        row = check(snap, 'vf', 0, 2)
        self.assertEqual(row['slow_ios'], 1)
        self.assertEqual(row['slow_total_ns'], 20000000)
        self.assertEqual(row['slow_gc_wait_ns'], 19999900)
        self.assertEqual(row['slow_past_due_ns'], 50)
        self.assertNotIn('ftl_us_per_io', row)
        for args in [('pf', 0, 2), ('vf', 1, 1), ('vf', 0, 1)]:
            with self.assertRaises(ValueError):
                check(snap, *args)
        for key in ('model-ns', 'uncovered', 'residual-ns'):
            bad = deepcopy(snap)
            bad['causes']['write'][0][key] += 1
            with self.assertRaises(ValueError):
                check(bad, 'vf', 0, 2)
        bands[0]['count'] += 1
        with self.assertRaises(ValueError):
            check(snap, 'vf', 0, 2)

    def test_read_rate(self):
        data = vf_sample()
        data['read_rate'] = 65536
        with self.assertRaisesRegex(ValueError, 'mismatched'):
            vf['summarize'](data, 'pf', 1, 32)
        for job in data['randread']['fio']['jobs']:
            job['job options']['rate_iops'] = '65536'
        rows = vf['summarize'](data, 'pf', 1, 32)
        self.assertEqual(rows['randread']['target_fraction'], 1)
        self.assertNotIn('target_fraction', rows['randrw'])

    def test_fixed_work(self):
        for workers in (1, 2, 3):
            region = 384 // workers
            data = vf_sample(91750, workers, region)
            data.update(fixed_work=True, mixed_rate=24000 // workers,
                        mixed_burst=24 // workers, mixed_start_ms=100)
            fio = data['randrw']['fio']
            fio['fio version'] = 'fio-3.36'
            trace = f'/tmp/m{24000 // workers}-b{24 // workers}-s100'
            traces = ':'.join(f'{trace}-{i}' for i in range(workers))
            for job in fio['jobs']:
                job['job options'].update(
                    read_iolog=traces, replay_redirect='/dev/nvme0n1')
                job['job_runtime'] = 16384
            row = vf['summarize'](data, 'pf', 1, 32)['randrw']
            self.assertEqual(row['iops'], 24000)
            self.assertEqual(sum(r for r, w in row['counts']), 275250)
            self.assertEqual(vf['rate_errors'](data)['randrw'], [0] * workers)
            opts = data['randread']['fio']['jobs'][0]['job options']
            for key in ('size', 'io_size', 'offset_increment'):
                with patch.dict(opts, {key: '1m'}), self.assertRaises(
                        ValueError):
                    vf['summarize'](data, 'pf', 1, 32)

    def test_worker_scaling(self):
        for workers in (1, 2, 3):
            data = vf_sample(91750, workers)
            data['mixed_rate'] = 8000
            jobs = data['randrw']['fio']['jobs']
            traces = ':'.join(f'/tmp/m8000-b1-{i}' for i in range(workers))
            for job in jobs:
                job['job options'].update(
                    read_iolog=traces, replay_redirect='/dev/nvme0n1')
            rows = vf['summarize'](data, 'pf', 1, 32)
            self.assertEqual(rows['randrw']['target_iops'], 8000 * workers)
            opts = jobs[0]['job options']
            for key in ('numjobs', 'cpus_allowed', 'cpus_allowed_policy',
                        'read_iolog'):
                with patch.dict(opts, {key: 'wrong'}), self.assertRaises(
                        ValueError):
                    vf['summarize'](data, 'pf', 1, 32)
            jobs.pop()
            with self.assertRaises(ValueError):
                vf['summarize'](data, 'pf', 1, 32)
        data = vf_sample()
        for invalid in (0, 4, 3.0, True):
            data['workers'] = invalid
            with self.assertRaisesRegex(ValueError, 'fio workers'):
                vf['summarize'](data, 'pf', 1, 32)
        del data['workers']
        vf['summarize'](data, 'pf', 1, 32)

    def test_mixed_replay(self):
        data = vf_sample(91750)
        data['mixed_rate'] = 8000
        jobs = data['randrw']['fio']['jobs']
        for job in jobs:
            job['job options'].update(
                read_iolog='/tmp/m8000-b1-0:/tmp/m8000-b1-1:/tmp/m8000-b1-2',
                replay_redirect='/dev/nvme0n1')
        rows = vf['summarize'](data, 'pf', 1, 32)
        self.assertEqual(rows['randrw']['target_iops'], 24000)
        for key, value in [('read_iolog', '/tmp/m8000-b1-0'),
                           ('replay_redirect', '/dev/nvme1n1'),
                           ('rate_iops', '8000')]:
            with patch.dict(jobs[0]['job options'], {key: value}):
                with self.assertRaisesRegex(ValueError, 'mismatched'):
                    vf['summarize'](data, 'pf', 1, 32)
        jobs[1]['read']['total_ios'] -= 1
        jobs[1]['write']['total_ios'] += 1
        with self.assertRaisesRegex(ValueError, 'mismatched'):
            vf['summarize'](data, 'pf', 1, 32)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux NVMe guest helper')
    def test_trace_deadlines(self):
        src = Path(__file__).parent / 'functional/femu-guest-check.c'
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'enable'
            subprocess.run(['cc', '-O2', '-pthread', src, '-o', exe],
                           check=True)
            cmd = [exe, '--mixed-trace', '2', '1', '8000', '8']
            relative = subprocess.check_output(cmd).splitlines()
            actual = subprocess.check_output(cmd + ['500']).splitlines()
            self.assertEqual(relative[0], b'fio version 3 iolog')
            self.assertEqual(actual[:3], [b'fio version 2 iolog',
                                          b'disk add', b'disk open'])
            self.assertEqual(actual[-1], b'disk close')
            steps = iter(actual[3:-1])
            self.assertEqual(len(relative), 131072 + 4)
            for i, row in enumerate(relative[3:-1]):
                if not i % 8:
                    wait = f'disk wait {500 + i // 8} 0'
                    self.assertEqual(next(steps), wait.encode())
                self.assertEqual(next(steps), row.split(b' ', 1)[1])
            self.assertIsNone(next(steps, None))
            bad = cmd[:-1] + ['7', '500']
            self.assertNotEqual(subprocess.run(bad).returncode, 0)
            for region in (192, 384):
                workers = 384 // region
                args = cmd[:3] + [str(workers - 1), str(24000 // workers),
                                  str(24 // workers), '100', str(region)]
                lines = subprocess.check_output(args).splitlines()[3:-1]
                offsets = [int(row.split()[2]) for row in lines
                           if not row.startswith(b'disk wait')]
                self.assertEqual(len(lines) - len(offsets), 16384)
                blocks = region * 256
                self.assertEqual(len(offsets), 4 * blocks)
                expected = set(range((384 - region) << 20, 384 << 20, 4096))
                for index in range(0, len(offsets), blocks):
                    self.assertEqual(set(offsets[index:index + blocks]),
                                     expected)
                args[3] = str(workers)
                self.assertNotEqual(subprocess.run(args).returncode, 0)

    def test_mixed_deadlines(self):
        data = vf_sample(91750)
        data.update(mixed_rate=8000, mixed_burst=8, mixed_start_ms=500)
        fio = data['randrw']['fio']
        fio['fio version'] = 'fio-3.36'
        trace = ':'.join(f'/tmp/m8000-b8-s500-{i}' for i in range(3))
        for job in fio['jobs']:
            job['job options'].update(read_iolog=trace,
                                      replay_redirect='/dev/nvme0n1')
        vf['summarize'](data, 'pf', 1, 32)
        for key, value in [('mixed_start_ms', 0), ('mixed_start_ms', -1),
                           ('mixed_burst', 7), ('mixed_rate', 0)]:
            with patch.dict(data, {key: value}):
                with self.assertRaises(ValueError):
                    vf['summarize'](data, 'pf', 1, 32)
        fio['fio version'] = 'fio-unknown'
        with self.assertRaises(ValueError):
            vf['summarize'](data, 'pf', 1, 32)

    def test_drain_policy(self):
        data = vf_sample(91750)
        data.update(mixed_rate=8000, mixed_burst=8, mixed_start_ms=500,
                    drain_mixed_bursts=True)
        fio = data['randrw']['fio']
        fio['fio version'] = 'fio-3.36'
        for job in fio['jobs']:
            job['job options'].update(
                read_iolog=':'.join(
                    f'/tmp/m8000-b8-s500-{i}' for i in range(3)),
                replay_redirect='/dev/nvme0n1', thinktime='1us',
                thinktime_blocks='8', thinktime_blocks_type='issue')
        vf['summarize'](data, 'pf', 1, 32)
        for key, value in [('thinktime', '0'), ('thinktime_blocks', '32'),
                           ('thinktime_blocks_type', 'complete')]:
            with patch.dict(fio['jobs'][1]['job options'], {key: value}):
                with self.assertRaises(ValueError):
                    vf['summarize'](data, 'pf', 1, 32)
        data['drain_mixed_bursts'] = False
        with self.assertRaises(ValueError):
            vf['summarize'](data, 'pf', 1, 32)

    def test_write_rate(self):
        data = vf_sample()
        data['write_rate'] = 65536
        with self.assertRaisesRegex(ValueError, 'mismatched'):
            vf['summarize'](data, 'pf', 1, 32)
        for job in data['randwrite']['fio']['jobs']:
            job['job options']['rate_iops'] = '65536'
        rows = vf['summarize'](data, 'pf', 1, 32)
        self.assertEqual(rows['randwrite']['target_fraction'], 1)
        errors = vf['rate_errors'](data)
        self.assertEqual(list(errors), ['randwrite'])
        self.assertEqual(errors['randwrite'][0], 100)
        self.assertEqual(errors['randwrite'][2], 0)

    def test_load_pair(self):
        data = vf_sample()
        data['write_rate'] = 65536
        for job in data['randwrite']['fio']['jobs']:
            job['job options']['rate_iops'] = '65536'
        data['placement'] = {v: int(k) for k, v in data['roles'].items()}
        data['placement']['helper'] = 7
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / 'pf-1-32.json').write_text(json.dumps(data))
            (out / 'pf-1-32.log').touch()
            data['workers'] = 2
            (out / 'vf-1-32.json').write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, 'policy'):
                vf['report'](out, 1, [32])
            data['workers'] = 3
            data['write_rate'] += 1
            (out / 'vf-1-32.json').write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, 'offered load changed'):
                vf['report'](out, 1, [32])

    def test_mismatch(self):
        for args in [('vf', 1, 32), ('pf', 2, 32), ('pf', 1, 171)]:
            with self.assertRaises(ValueError):
                vf['summarize'](vf_sample(), *args)
        data = vf_sample()
        data['randrw']['pressure'][1]['stats'][1]['value'] = 4096
        with self.assertRaisesRegex(ValueError, 'wrong path'):
            vf['summarize'](data, 'pf', 1, 32)
        data = vf_sample()
        ns = data['randwrite']['stats']['namespaces'][0]
        ns['counters']['block-erases'] = 2
        with self.assertRaisesRegex(ValueError, 'missing GC'):
            vf['summarize'](data, 'pf', 1, 32)


if __name__ == '__main__':
    unittest.main()
