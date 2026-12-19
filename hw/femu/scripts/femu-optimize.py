#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Fit FEMU timing parameters by replaying emulator reference traces."""

import argparse
import csv
import hashlib
import json
import math
import runpy
import sqlite3
import statistics
import subprocess
import tempfile
from pathlib import Path

import femu_replay as replay

CALIB = runpy.run_path(str(Path(__file__).parent / "calib" /
                           "calib-emulation.py"))


def bounds(args):
    limits = {}
    for field in args.vary:
        key, raw = field.split("=", 1)
        low, high = map(int, raw.split(":"))
        common = key == "pcie_prop_delay_ns"
        if (key in limits or key not in replay.TIMINGS or
                not 0 <= low < high < 2**31 or
                (not common and (args.mode == "nossd" or
                 key.startswith("zns_") != (args.mode == "znssd")))):
            raise ValueError(f"invalid timing range for {args.mode}: {field}")
        limits[key] = low, high
    if args.budget < 1 + 2 * len(limits) or args.repeat < 1:
        raise ValueError("need positive repeats and budget >= 1 + 2 * axes")
    return limits


def search(limits, budget, measure):
    """Refine responsive axes with measured trials and bounded interpolation."""
    keys = sorted(limits)
    center = tuple(sum(limits[k]) // 2 for k in keys)
    steps = [(limits[k][1] - limits[k][0] + 1) // 2 for k in keys]
    tried = {}

    def score(point):
        return tried[point]["score"], point

    def visit(point):
        if point not in tried:
            params = dict(zip(keys, point))
            tried[point] = dict(timings=params, **measure(params))

    visit(center)
    priority = [0.0] * len(keys)
    while len(tried) < budget and any(steps):
        # Always sample both endpoints of every axis at the initial center.
        # Later polls spend a partial budget on responsive axes first.
        order = sorted(range(len(keys)), key=lambda i: -priority[i])
        proposals = []
        local_best = {}
        for i in order:
            low, high = limits[keys[i]]
            x = center[i]
            left, right = max(low, x - steps[i]), min(high, x + steps[i])

            def along(value):
                return center[:i] + (value,) + center[i+1:]

            endpoints = along(left), along(right)
            for point in endpoints:
                if len(tried) == budget and point not in tried:
                    break
                visit(point)
            if not all(point in tried for point in endpoints):
                break
            local_best[i] = min((center, *endpoints), key=score)
            a, b, c = (score(along(v))[0] for v in (left, x, right))
            priority[i] = max(a, b, c) - min(a, b, c)
            if left < x < right:
                # A convex local quadratic gives a candidate between the
                # measured neighbors. Only a measured fit score can win.
                slope = (b - a) / (x - left)
                curve = ((c - b) / (right - x) - slope) / (right - left)
                if curve > 0:
                    vertex = (left + x - slope / curve) / 2
                    if left < vertex < right:
                        proposals.append(
                            (priority[i], along(round(vertex)), i))
            if len(tried) == budget:
                break
        for _, point, i in sorted(proposals, reverse=True):
            if len(tried) == budget and point not in tried:
                break
            visit(point)
            local_best[i] = min((local_best[i], point), key=score)
            if len(tried) == budget:
                break
        winner = min(tried, key=score)
        # A small interpolated win should narrow the next bracket too.
        # Otherwise the same distant endpoints can dominate every fit.
        for i, step in enumerate(steps):
            if (i in local_best and
                    abs(local_best[i][i] - center[i]) <= step // 2):
                steps[i] = step // 2
        center = winner
    return tried[center]["timings"], list(tried.values())


def joint_score(result, weights):
    """Avoid letting workloads with many sizes drown out throughput."""
    scores = []
    for row in result["conditions"]:
        measured = row["measured"]
        groups = {"iops": [], "p50_ns": [], "p99_ns": []}
        for key, target in row["reference"].items():
            family = key.split("/")[-1]
            error = abs(math.log1p(measured[key]) - math.log1p(target))
            groups[family].append(error)
        errors = {k: statistics.mean(v) for k, v in groups.items() if v}
        denominator = sum(weights[k] for k in errors)
        if not denominator:
            raise ValueError("no weighted measurements for this workload")
        row["component_errors"] = errors
        total = sum(weights[k] * v for k, v in errors.items())
        row["score"] = total / denominator
        scores.append(row["score"])
    return statistics.mean(scores)


def sensitivity(history, limits):
    """Compare endpoints with all other parameters at the fit midpoint."""
    base = history[0]["timings"]
    effects = {}
    for key, (lo, hi) in limits.items():
        def endpoint(value):
            target = {**base, key: value}
            run = next(h for h in history if h["timings"] == target)
            groups = {}
            for trial in run["trials"]:
                for condition in trial["conditions"]:
                    name = condition["workload"]
                    groups.setdefault(name, []).append(condition["measured"])
            return {name: {m: statistics.median(d[m] for d in data)
                           for m in data[0]} for name, data in groups.items()}

        low, high = endpoint(lo), endpoint(hi)
        effects[key] = {
            name: {m: {"low": x, "high": high[name][m],
                       "delta_per_ns": (high[name][m] - x) / (hi - lo)}
                   for m, x in values.items()}
            for name, values in low.items()
        }
    return effects


def optimize(args):
    limits = bounds(args)
    weights = None
    if args.weights:
        if (not all(math.isfinite(w) and 0 <= w <= 1e6 for w in args.weights)
                or not any(args.weights)):
            raise ValueError("use weights in [0, 1e6] with a positive sum")
        weights = dict(zip(("iops", "p50_ns", "p99_ns"), args.weights))
    # Exclude aliases and byte-for-byte copies from both splits.
    seen = set()
    splits = {}
    runs = {"reference": {}}
    for split, paths in (("fit", args.fit), ("held", args.held)):
        for path in paths:
            if not path.is_file():
                raise ValueError(f"expected a regular trace file at {path}")
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for piece in iter(lambda: stream.read(1048576), b""):
                    digest.update(piece)
            if digest.digest() in seen:
                raise ValueError(f"reused reference trace at {path}")
            seen.add(digest.digest())
            key = args.mode, str(path)
            splits[key] = split
            runs["reference"][key] = path

    references = {}

    def prepare(split):
        plans = {}
        for key, group in splits.items():
            if group == split:
                path = runs["reference"][key]
                plans[key] = replay.workload(path, args, allow_append=False)
                references[key] = CALIB["capture"](path, args.mode)
        return plans

    def measure(params, split, plans):
        trials = []
        for _ in range(args.repeat):
            with tempfile.TemporaryDirectory() as tmp:
                runs["candidate"] = {}
                reports = []
                for i, (key, plan) in enumerate(plans.items()):
                    trace = Path(tmp) / f"{i}.csv"
                    info = replay.replay(args, plan, params, trace)
                    reports.append(dict(workload=key[1], **info))
                    runs["candidate"][key] = trace
                result = CALIB["evaluate"](runs, splits, split,
                                           ["candidate"], references)
                score = (joint_score(result, weights) if weights else
                         result["scores"]["candidate"])
                trials.append(dict(score=score,
                                   conditions=result["conditions"],
                                   dispatch=reports))
        return dict(score=statistics.median(t["score"] for t in trials),
                    trials=trials)

    fit = prepare("fit")
    selected, history = search(limits, args.budget,
                               lambda p: measure(p, "fit", fit))
    fit.clear()
    held = measure(selected, "held", prepare("held"))
    return dict(mode=args.mode, limits=limits, selected=selected,
                fit=history, held=held, weights=weights,
                sensitivity=sensitivity(history, limits))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    replay.options(parser)
    for name in ("fit", "held"):
        parser.add_argument("--" + name, action="append", type=Path,
                            required=True)
    parser.add_argument("--vary", action="append", required=True,
                        metavar="KEY=LOW:HIGH")
    parser.add_argument("--weights", nargs=3, type=float,
                        metavar=("IOPS", "P50", "P99"))
    parser.add_argument("--budget", type=int, default=15)
    parser.add_argument("--repeat", type=int, default=3)
    args = parser.parse_args()
    try:
        print(json.dumps(optimize(args), indent=2, allow_nan=False))
    except (OSError, ValueError, OverflowError, csv.Error, sqlite3.Error,
            subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
