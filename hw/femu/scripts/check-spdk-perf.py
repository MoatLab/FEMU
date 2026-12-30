#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare repeated, verified, single-namespace SPDK guest runs."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import sys


def parse_run(text):
    """Read a verified guest transcript, including each worker's histogram."""
    text = text.replace("\x1b[2K", "")
    markers = re.findall(r"^(?:VERIFIED|READY|DONE|GUEST-EXIT .*)$", text, re.M)
    if markers != ["VERIFIED", "READY", "DONE", "GUEST-EXIT 0"]:
        raise ValueError("expected one verified guest run and a clean exit")
    measurement = text.split("\nREADY\n", 1)[1]
    body = measurement.split("\nDONE\n", 1)[0]
    if re.search(r"error|failed|abort|panic", measurement, re.I):
        raise ValueError("guest reported a failure")
    totals = re.findall(r"^Total +: *(.*)$", body, re.M)
    if len(totals) != 1:
        raise ValueError("expected one SPDK total")
    iops, mib, mean, low, high = map(float, totals[0].split())
    if not (0 < low <= mean <= high < math.inf and
            0 < iops < math.inf and 0 < mib < math.inf):
        raise ValueError("invalid throughput or latency")
    rows = re.findall(r"^PCIE (.*?) from core +(\d+): +(\S+)", body, re.M)
    workers = {int(cpu): float(rate) for _, cpu, rate in rows}
    if (len({dev.strip() for dev, _, _ in rows}) != 1 or
            len(workers) != len(rows) or
            not all(0 < rate < math.inf for rate in workers.values()) or
            abs(sum(workers.values()) - iops) > 0.01 * (len(rows) + 1)):
        raise ValueError("inconsistent worker totals")
    hist = re.split(r"^Summary latency data for (.*?) from core +(\d+): *$",
                    body, flags=re.M)
    tails = {}
    for device, cpu, block in zip(hist[1::3], hist[2::3], hist[3::3]):
        values = re.findall(r"^ *99\.00000% : +([0-9.]+)us *$", block, re.M)
        cpu = int(cpu)
        if (len(values) != 1 or cpu in tails or
                device.strip() != "PCIE " + rows[0][0].strip()):
            raise ValueError("unexpected worker histogram")
        tails[cpu] = float(values[0])
    if (tails.keys() != workers.keys() or
            not all(0 < v < math.inf for v in tails.values())):
        raise ValueError("missing or invalid per-worker p99")
    ticks = len(re.findall(r"^ *\d+ IOPS,", body, re.M))
    warmup = body.count("[warmup]")
    metrics = {"iops": iops, "mean_us": mean,
               "max_worker_p99_us": max(tails.values())}
    return sorted(workers), mib, ticks, warmup, metrics


def load(path, seen):
    data = json.loads(path.read_text())
    config = data["config"]
    for key in ("host", "mode", "workload", "placement", "geometry"):
        if not isinstance(config[key], str) or not config[key].strip():
            raise ValueError(f"missing {key}")
    for key in ("workers", "block_bytes", "depth", "seconds", "warmup"):
        if type(config[key]) is not int or config[key] < 1:
            raise ValueError(f"invalid {key}")
    if config["seconds"] < 2:
        raise ValueError("measurement needs at least two seconds")
    runs = []
    cores = None
    if not isinstance(data["logs"], list) or len(data["logs"]) < 3:
        raise ValueError("supply at least three runs per side")
    for name in data["logs"]:
        log = path.parent / name
        text = log.read_text()
        key = hashlib.sha256(text.encode()).digest()
        if key in seen:
            raise ValueError(f"reused log {log}")
        seen.add(key)
        ids, mib, ticks, warmup, metrics = parse_run(text)
        observed_depth = metrics["iops"] * metrics["mean_us"] / 1e6 / len(ids)
        expected_mib = metrics["iops"] * config["block_bytes"] / 2**20
        if (len(ids) != config["workers"] or cores not in (None, ids) or
                ticks not in (config["seconds"] - 1, config["seconds"]) or
                warmup != config["warmup"] or
                abs(observed_depth - config["depth"]) >= 1 or
                abs(mib - expected_mib) > 0.02):
            raise ValueError(f"configuration mismatch in {log}")
        cores = ids
        runs.append(metrics)
    return config, cores, runs


def compare(base, candidate, drop, rise):
    result = {}
    for metric in base[0]:
        a, b = (statistics.median(r[metric] for r in side)
                for side in (base, candidate))
        change = 100 * (b - a) / a
        if not math.isfinite(change):
            raise ValueError("non-finite change")
        failed = change < -drop if metric == "iops" else change > rise
        result[metric] = dict(baseline=a, candidate=b, change_pct=change,
                              regression=failed)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--max-iops-drop-pct", type=float, required=True)
    parser.add_argument("--max-latency-rise-pct", type=float, required=True)
    args = parser.parse_args()
    drop, rise = args.max_iops_drop_pct, args.max_latency_rise_pct
    if not (0 <= drop < 100 and 0 <= rise < math.inf):
        parser.error("invalid regression thresholds")
    try:
        seen = set()
        config, cores, base = load(args.baseline, seen)
        other, ids, candidate = load(args.candidate, seen)
        if config != other or cores != ids or len(base) != len(candidate):
            raise ValueError("unmatched settings, worker IDs or run counts")
        result = compare(base, candidate, drop, rise)
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2, allow_nan=False))
    return int(any(v["regression"] for v in result.values()))


if __name__ == "__main__":
    sys.exit(main())
