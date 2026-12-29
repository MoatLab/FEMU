#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Manual Linux test for the placement of an explicit hugetlb backend.

Run with the path to qemu-system-x86_64 on a two-node host with numactl,
MADV_POPULATE_WRITE and 512 free 2 MiB huge pages on each node. No guest
image, KVM or host configuration changes are required.
"""

import argparse
import os
from pathlib import Path
import re
import subprocess
import time


def check(binary, policy, expected):
    env = os.environ.copy()
    env.pop('FEMU_MBE_INTERLEAVE', None)
    if policy:
        env['FEMU_MBE_INTERLEAVE'] = policy

    # Interleave must override the process default even when every page
    # would otherwise be allocated on an allowed node.
    device = ('femu,femu_mode=1,devsz_mb=1024,secsz=512,secs_per_pg=8,'
              'pgs_per_blk=2,blks_per_pl=40,pls_per_lun=1,luns_per_ch=64,'
              'nchs=64,io_numa_node=-1')
    cmd = ['numactl', '--membind=0', binary, '-S', '-machine', 'q35',
           '-nodefaults', '-display', 'none', '-monitor', 'stdio',
           '-device', device]
    with subprocess.Popen(cmd, env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.DEVNULL) as proc:
        try:
            maps = Path(f'/proc/{proc.pid}/numa_maps')
            # A populated mapping may briefly retain the process policy
            # while a legacy backend is still executing mbind.
            target = {'1': 'bind:1', 'on': 'interleave:0-1'}
            wanted = target.get(policy, 'bind:0')
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f'QEMU exited with {proc.returncode}')
                rows = [line for line in maps.read_text().splitlines()
                        if ' huge anon=512 ' in line and
                        'kernelpagesize_kB=2048' in line]
                if len(rows) == 1 and rows[0].split()[1] == wanted:
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError(f'expected mapping with {wanted}')
            proc.communicate(b'quit\n', timeout=10)
            if proc.returncode:
                raise RuntimeError(f'QEMU exited with {proc.returncode}')
        finally:
            if proc.poll() is None:
                proc.kill()

    nodes = dict(re.findall(r'N(\d+)=(\d+)', rows[0]))
    counts = tuple(int(nodes.get(str(i), 0)) for i in range(2))
    print(policy or 'unset', rows[0], flush=True)
    if counts != expected:
        raise RuntimeError(f'expected {expected} huge pages, got {counts}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('qemu')
    args = parser.parse_args()
    for policy, counts in [('0', (512, 0)), ('1', (0, 512)),
                           ('on', (256, 256)), ('bad', (512, 0)),
                           ('', (512, 0))]:
        check(args.qemu, policy, counts)


if __name__ == '__main__':
    main()
