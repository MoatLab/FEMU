#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Plan or apply physical-core placement for a running FEMU VM on Linux."""

import argparse
from collections import deque
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys


@dataclass
class Task:
    tid: int
    name: str
    start: int
    allowed: set

    @property
    def role(self):
        if re.match(r"CPU [0-9]+/", self.name):
            return "guest"
        if self.name in ("femu-poller", "FEMU-FTL-Thread", "femu-read",
                         "femu-cxl-ftl", "femu-cxl-cca") or re.fullmatch(
                             r"femu-ftl-w[0-9]+", self.name):
            return "io"
        return "helper"


def cpu_list(text):
    cpus = set()
    for part in text.strip().split(","):
        first, _, last = part.partition("-")
        cpus.update(range(int(first), int(last or first) + 1))
    return cpus


def topology(cpus, root=Path("/sys/devices/system")):
    """Map allowed online CPU numbers to (node, physical core)."""
    nodes = sorted((root / "node").glob("node[0-9]*"))
    online = cpus & cpu_list((root / "cpu/online").read_text())
    result = {}
    for node in nodes or [None]:
        local = online
        if node is not None:
            local = online & cpu_list((node / "cpulist").read_text())
        for cpu in sorted(local):
            path = root / f"cpu/cpu{cpu}/topology/thread_siblings_list"
            siblings = cpu_list(path.read_text())
            result[cpu] = (int(node.name[4:]) if node else 0, min(siblings))
    return result


def start_time(entry):
    # The comm field may contain spaces and parentheses. Field 22 is
    # the thread start time in ticks since boot.
    return int((entry / "stat").read_text().rsplit(")", 1)[1].split()[19])


def snapshot(pid):
    tasks = []
    entries = Path(f"/proc/{pid}/task").iterdir()
    for entry in sorted(entries, key=lambda p: int(p.name)):
        tid = int(entry.name)
        tasks.append(Task(tid, (entry / "comm").read_text().rstrip(),
                          start_time(entry), os.sched_getaffinity(tid)))
    return tasks


def match(options):
    """Find distinct cores, moving earlier choices along augmenting paths."""
    owner = {}
    assigned = {}
    for tid in sorted(options, key=lambda t: len(options[t])):
        queue = deque([tid])
        seen = set()
        parent = {}
        while queue:
            current = queue.popleft()
            for core in options[current]:
                if core in seen:
                    continue
                seen.add(core)
                if core not in owner:
                    while True:
                        owner[core] = current
                        assigned[current] = core
                        if current == tid:
                            break
                        current, core = parent[current]
                    break
                other = owner[core]
                parent[other] = (current, core)
                queue.append(other)
            else:
                continue
            break
        else:
            return None
    return assigned


def slots(topo, logical):
    """List one CPU per core before considering additional SMT siblings."""
    counts = {}
    order = {}
    for cpu in sorted(topo):
        core = topo[cpu][1]
        order[cpu] = counts.get(core, 0)
        counts[core] = order[cpu] + 1
    return {cpu: cpu if logical else topo[cpu][1]
            for cpu in sorted(order, key=lambda c: (order[c], c))}


def isolated(guest, workers, helpers, topo, g, w, logical):
    slot = slots(topo, logical)
    candidates = {}
    for t in guest + workers:
        local = g if t.role == "guest" else w
        choices = {}
        for cpu in slot:
            if cpu in t.allowed and topo[cpu][0] == local:
                choices.setdefault(slot[cpu], cpu)
        candidates[t.tid] = choices

    # Reserve a slot for each distinct helper pool. A narrower pool also
    # satisfies a wider pool that contains it.
    pools = {}
    for t in helpers:
        pool = frozenset(slot[c] for c in t.allowed & slot.keys())
        pools[pool] = t.tid
    for pool, tid in pools.items():
        if not any(other < pool for other in pools):
            candidates[tid] = {slot[c]: c for c in slot if slot[c] in pool}
    assigned = match(candidates)
    if assigned is None:
        return None
    masks = {t.tid: {candidates[t.tid][assigned[t.tid]]}
             for t in guest + workers}
    used = {assigned[t.tid] for t in guest + workers}
    for t in helpers:
        masks[t.tid] = {c for c in t.allowed & slot.keys()
                        if slot[c] not in used}
    return masks


def plan(tasks, topo, guest_node=None, io_node=None, allow_smt=False,
         shared_node=None, expected_pairs=None):
    guest = sorted((t for t in tasks if t.role == "guest"),
                   key=lambda t: int(t.name.split()[1].split("/")[0]))
    workers = [t for t in tasks if t.role == "io"]
    helpers = [t for t in tasks if t.role == "helper"]
    if not guest or not workers:
        raise ValueError("need named vCPUs and FEMU workers, use "
                         "debug-threads=on and enable the controller first")
    if expected_pairs is not None:
        pollers = sum(t.name == "femu-poller" for t in workers)
        if len(guest) != expected_pairs or pollers != expected_pairs:
            raise ValueError(f"expected {expected_pairs} pairs, found "
                             f"{len(guest)} vCPUs and {pollers} pollers")
    if shared_node is not None:
        if guest_node is not None or io_node is not None or allow_smt:
            raise ValueError("--shared-node requires no isolation options")
        local = {c for c in topo if topo[c][0] == shared_node}
        masks = {t.tid: local & t.allowed for t in tasks}
        if not all(masks.values()):
            raise ValueError("a thread cannot run on the shared node")
        return shared_node, shared_node, "shared", masks

    nodes = sorted({n for n, _ in topo.values()})
    pairs = [(g, w) for g in nodes for w in nodes
             if guest_node in (None, g) and io_node in (None, w)]
    for logical in ([False, True] if allow_smt else [False]):
        for g, w in sorted(pairs, key=lambda pair: pair[0] != pair[1]):
            masks = isolated(guest, workers, helpers, topo, g, w, logical)
            if masks is not None:
                return g, w, "logical" if logical else "physical", masks
    raise ValueError("no placement fits the allowed CPUs and NUMA nodes "
                     f"for {len(guest)} vCPUs and {len(workers)} workers "
                     "with separate helper capacity")


def apply(pid, tasks, masks):
    """Reject stale plans and restore modified masks on a failed pin."""
    if snapshot(pid) != tasks:
        raise ValueError("thread list or affinity changed, repeat discovery")
    changed = []
    try:
        for task in tasks:
            if masks[task.tid] != task.allowed:
                entry = Path(f"/proc/{pid}/task/{task.tid}")
                if start_time(entry) != task.start:
                    raise ValueError(f"TID {task.tid} changed during placement")
                os.sched_setaffinity(task.tid, masks[task.tid])
                changed.append(task)
        expected = [Task(t.tid, t.name, t.start, masks[t.tid]) for t in tasks]
        if snapshot(pid) != expected:
            raise ValueError("thread list or affinity changed during placement")
    except (OSError, ValueError, KeyboardInterrupt):
        for task in reversed(changed):
            try:
                entry = Path(f"/proc/{pid}/task/{task.tid}")
                if start_time(entry) != task.start:
                    continue
                os.sched_setaffinity(task.tid, task.allowed)
            except OSError as exc:
                print(f"cannot restore TID {task.tid} affinity ({exc})",
                      file=sys.stderr)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--guest-node", type=int)
    parser.add_argument("--io-node", type=int)
    parser.add_argument("--allow-smt", action="store_true",
                        help="allow distinct logical CPUs if cores run out")
    parser.add_argument("--shared-node", type=int,
                        help="baseline with all threads sharing one node")
    parser.add_argument("--expected-pairs", type=int,
                        help="require this many vCPUs and this many pollers")
    parser.add_argument("--apply", action="store_true",
                        help="set and verify affinities, default is a preview")
    args = parser.parse_args()
    try:
        tasks = snapshot(args.pid)
        topo = topology(os.sched_getaffinity(0))
        guest, io, mode, masks = plan(
            tasks, topo, args.guest_node, args.io_node, args.allow_smt,
            args.shared_node, args.expected_pairs)
        if args.apply:
            apply(args.pid, tasks, masks)
        print(json.dumps({
            "pid": args.pid, "applied": args.apply, "mode": mode,
            "guest_node": guest, "io_node": io,
            "threads": [{"tid": t.tid, "name": t.name, "role": t.role,
                         "cpus": sorted(masks[t.tid])} for t in tasks],
        }, indent=2))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
