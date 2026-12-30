#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Topology, matching and affinity update checks without changing host pins."""

from itertools import product
import tempfile
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
placement = runpy.run_path(str(SCRIPTS / "femu-placement.py"))
Task = placement["Task"]
plan = placement["plan"]


class TestPlacement(unittest.TestCase):
    def setUp(self):
        # Sparse numbering, two hardware threads per core, two NUMA nodes.
        self.topo = {2: (0, 2), 3: (0, 2), 7: (0, 7), 8: (0, 7),
                     11: (3, 11), 17: (3, 17), 31: (3, 31)}
        self.tasks = [Task(i, name, i, set(self.topo))
                      for i, name in enumerate(("qemu", "CPU 1/KVM",
                                                "CPU 0/KVM", "femu-poller",
                                                "FEMU-FTL-Thread"), 1)]

    def test_topology(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cpu").mkdir()
            (root / "cpu/online").write_text("0-3,7,15")
            for node, cpus in [(0, "0-3"), (4, "7-8,15")]:
                path = root / f"node/node{node}"
                path.mkdir(parents=True)
                (path / "cpulist").write_text(cpus)
            for cpu, group in [(3, "2-3"), (7, "7,15"), (15, "7,15")]:
                path = root / f"cpu/cpu{cpu}/topology"
                path.mkdir(parents=True)
                (path / "thread_siblings_list").write_text(group)
            self.assertEqual(placement["topology"]({3, 7, 8, 15}, root),
                             {3: (0, 2), 7: (4, 7), 15: (4, 7)})

    def test_split(self):
        g, w, mode, masks = plan(self.tasks, self.topo)
        self.assertEqual((g, w, mode), (0, 3, "physical"))
        self.assertEqual(masks, {1: {31}, 2: {7}, 3: {2}, 4: {11}, 5: {17}})
        self.assertEqual(Task(0, "femu-ftl-w12", 0, set()).role, "io")
        self.assertEqual(Task(0, "femu-read", 0, set()).role, "io")

    def test_restricted(self):
        self.tasks[2].allowed = {8}
        self.tasks[3].allowed = {17}
        _, _, _, masks = plan(self.tasks, self.topo, 0, 3)
        self.assertEqual(masks[3], {8})
        self.assertEqual(masks[4], {17})
        self.assertEqual(masks[2], {2})
        with self.assertRaises(ValueError):
            plan(self.tasks, self.topo, 3, 0)
        with self.assertRaises(ValueError):
            plan(self.tasks, self.topo, expected_pairs=2)

    def test_smt(self):
        topo = dict(self.topo)
        del topo[31]
        with self.assertRaises(ValueError):
            plan(self.tasks, topo)
        _, _, mode, masks = plan(self.tasks, topo, 0, 3, allow_smt=True)
        self.assertEqual(mode, "logical")
        self.assertEqual(sum(map(len, masks.values())), len(topo))
        self.assertEqual(set.union(*masks.values()), set(topo))

    def test_shared(self):
        _, _, mode, masks = plan(self.tasks, self.topo, shared_node=3)
        self.assertEqual(mode, "shared")
        self.assertTrue(all(m == {11, 17, 31} for m in masks.values()))
        with self.assertRaises(ValueError):
            plan(self.tasks, self.topo, shared_node=1)

    def test_matching(self):
        # Exhaust all triples of affinity masks, including empty sets.
        pools = [{i for i in range(3) if mask & (1 << i)} for mask in range(8)]
        for choices in product(pools, repeat=3):
            result = placement["match"](dict(enumerate(choices)))
            fits = any(len(set(p)) == 3 for p in product(*choices))
            self.assertEqual(result is not None, fits)
            if fits:
                self.assertEqual(len(set(result.values())), 3)
                self.assertTrue(all(result[i] in choices[i] for i in range(3)))

    def test_rollback(self):
        masks = plan(self.tasks, self.topo)[3]
        apply = placement["apply"]
        with patch.dict(apply.__globals__, snapshot=lambda pid: self.tasks,
                        start_time=lambda entry: int(entry.name)), \
                patch("os.sched_setaffinity", create=True) as set_mask:
            set_mask.side_effect = [None, OSError("pin failed"), None]
            with self.assertRaisesRegex(OSError, "pin failed"):
                apply(1, self.tasks, masks)
            set_mask.assert_called_with(1, self.tasks[0].allowed)
        with patch.dict(apply.__globals__, snapshot=lambda pid: []), \
                patch("os.sched_setaffinity", create=True) as set_mask:
            with self.assertRaises(ValueError):
                apply(1, self.tasks, masks)
            set_mask.assert_not_called()

    def test_benchmark_topology(self):
        # Two 32-core sockets with two logical CPUs per core. The default
        # benchmark needs 48 vCPUs, 48 pollers and a shared helper pool.
        topo = {i: (i // 64, i // 2) for i in range(128)}
        names = (["qemu"] + [f"CPU {i}/KVM" for i in range(48)] +
                 ["femu-poller"] * 48)
        tasks = [Task(i, name, i, set(topo)) for i, name in enumerate(names)]
        _, _, mode, masks = plan(tasks, topo, 0, 1, True, expected_pairs=48)
        self.assertEqual(mode, "logical")
        for start in (1, 49):
            cpus = [next(iter(masks[i])) for i in range(start, start + 48)]
            self.assertEqual(len(set(cpus)), 48)
            self.assertEqual(len({topo[c][1] for c in cpus}), 32)
            self.assertEqual({topo[c][0] for c in cpus}, {int(start == 49)})
            self.assertTrue(masks[0].isdisjoint(cpus))

    def test_reactor_mask(self):
        for n in (1, 48, 64, 96, 128):
            mask = subprocess.check_output([
                "bash", "-c", 'unset CPUMASK; SMP=$1; . ./env.sh; '
                'printf "%s" "$CPUMASK"', "test", str(n)],
                cwd=SCRIPTS / "hiops", text=True)
            self.assertEqual(int(mask, 16), (1 << n) - 1)


if __name__ == "__main__":
    unittest.main()
