#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the mixed benchmark's accounting without KVM."""

from copy import deepcopy
from pathlib import Path
import runpy
import unittest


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


if __name__ == '__main__':
    unittest.main()
