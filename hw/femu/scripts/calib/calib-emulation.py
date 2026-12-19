#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Select a FEMU configuration from emulator CSV captures only.

Use one manifest per sweep. Each row names a configuration (use 'reference'
for the emulated target), a mode, a workload, a split and a trace path
relative to the manifest. The same configuration ID can bundle different
settings for each mode. No devices are opened or workloads launched.
"""

import argparse
import csv
import json
import math
import sqlite3
import statistics
from collections import Counter, defaultdict
from contextlib import ExitStack, closing
from itertools import groupby
from pathlib import Path

HEADER = "t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status".split(",")
FIELDS = "config,mode,workload,split,trace".split(",")


def rows(path, header):
    if not path.is_file():
        raise ValueError(f"expected a regular file at {path}")
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        if reader.fieldnames != header:
            raise ValueError(f"unexpected header in {path}")
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"bad row in {path} at {reader.line_num}")
            yield row


def samples(path, mode):
    if mode == "cxl":
        # Native CXL log has no header. Cache hits can take zero model ns.
        fields = ["start", "op", "dpa", "size", "ns"]
        if not path.is_file():
            raise ValueError(f"expected a regular file at {path}")
        with path.open(encoding="utf-8", newline="") as stream:
            for row in csv.DictReader(stream, fieldnames=fields, strict=True):
                if (None in row or None in row.values() or
                        row["op"] not in ("R", "W")):
                    raise ValueError(f"invalid CXL sample in {path}")
                start, ns = int(row["start"]), int(row["ns"])
                name = "%s/bytes%d" % (row["op"], int(row["size"]))
                yield start, start + ns, name
        return
    for row in rows(path, HEADER):
        if int(row["status"], 0):
            raise ValueError(f"failed command in {path}")
        key = (int(row["nsid"]), int(row["opcode"], 0), int(row["nlb"] or 0))
        name = "ns%d/op%02x/nlb%d" % key
        yield int(row["t_submit_ns"]), int(row["t_cqe_ns"]), name


# Bound distinct (command group, latency) pairs, even for long noisy runs.
HISTOGRAM_LIMIT = 65536


def histogram_rows(bins, database):
    if database is None:
        for (name, ns), frequency in sorted(bins.items()):
            yield name, ns, frequency
    else:
        spill(database, bins)
        for name, ns, frequency in database.execute(
                "SELECT name, ns, frequency FROM bins "
                "ORDER BY name, digits, ns"):
            yield name, int(ns), frequency


def spill(database, bins):
    # Ordering by decimal length and then text also covers unsigned 64-bit ns.
    def records():
        for (name, ns), frequency in bins.items():
            value = str(ns)
            yield name, len(value), value, frequency

    database.executemany(
        "INSERT INTO bins VALUES (?, ?, ?, ?) "
        "ON CONFLICT(name, digits, ns) DO UPDATE SET "
        "frequency = frequency + excluded.frequency", records())
    bins.clear()


def quantiles(histogram, counts):
    metrics = {}
    for name, group in groupby(histogram, key=lambda row: row[0]):
        n = counts[name]
        lo, hi, tail = (n - 1) // 2, n // 2, (99 * n - 1) // 100
        seen = 0
        for _, ns, frequency in group:
            end = seen + frequency
            if seen <= lo < end:
                lower = ns
            if seen <= hi < end:
                metrics[name + "/p50_ns"] = ns if n % 2 else (lower + ns) / 2
            if n >= 100 and seen <= tail < end:
                metrics[name + "/p99_ns"] = ns
            seen = end
    return metrics


def capture(path, mode):
    counts, bins = Counter(), Counter()
    first, last = math.inf, 0
    database = None
    with ExitStack() as stack:
        for start, end, key in samples(path, mode):
            if start < 0 or end < start:
                raise ValueError(f"failed or untimed command in {path}")
            first, last = min(first, start), max(last, end)
            counts[key] += 1
            bins[key, end - start] += 1
            if len(bins) >= HISTOGRAM_LIMIT:
                if database is None:
                    # SQLite closes and discards this private temporary file
                    # on every return path, including malformed input.
                    database = stack.enter_context(closing(sqlite3.connect("")))
                    database.execute(
                        "CREATE TABLE bins (name TEXT, digits INTEGER, ns TEXT,"
                        " frequency INTEGER, PRIMARY KEY(name, digits, ns))"
                        " WITHOUT ROWID")
                spill(database, bins)
        if not counts:
            raise ValueError(f"empty trace in {path}")
        metrics = quantiles(histogram_rows(bins, database), counts)
    if mode != "cxl":
        if last < first:
            raise ValueError(f"no elapsed time in {path}")
        elapsed = max(last - first, 1)
        metrics["iops"] = sum(counts.values()) * 1e9 / elapsed
    return dict(sorted(counts.items())), metrics


def manifest(path):
    runs = defaultdict(dict)
    splits, sources = {}, set()
    for row in rows(path, FIELDS):
        if not all(v.strip() for v in row.values()):
            raise ValueError("empty manifest field")
        key = row["mode"], row["workload"]
        split = row["split"]
        if (split not in ("fit", "held") or
                splits.setdefault(key, split) != split):
            raise ValueError(f"inconsistent split for {key}")
        trace = path.parent / row["trace"]
        stat = trace.stat()
        source = stat.st_dev, stat.st_ino
        cohort = runs[row["config"]]
        if key in cohort or source in sources:
            raise ValueError(f"duplicate run or reused trace at {trace}")
        sources.add(source)
        cohort[key] = trace
    if "reference" not in runs or len(runs) < 2:
        raise ValueError("need reference and at least one candidate")
    for name, cohort in runs.items():
        if cohort.keys() != splits.keys():
            raise ValueError(f"incomplete workload matrix for {name}")
    for mode in {key[0] for key in splits}:
        if {v for k, v in splits.items() if k[0] == mode} != {"fit", "held"}:
            raise ValueError(f"need fit and held workloads for {mode}")
    return runs, splits


def evaluate(runs, splits, split, names, references=None):
    errors = {name: defaultdict(list) for name in names}
    details = []
    for key in sorted(k for k in splits if splits[k] == split):
        if references is None:
            counts, target = capture(runs["reference"][key], key[0])
        else:
            counts, target = references[key]
        for name in names:
            observed, values = capture(runs[name][key], key[0])
            if observed != counts:
                raise ValueError(f"command mix differs for {name} at {key}")
            score = statistics.mean(abs(math.log1p(values[m]) - math.log1p(v))
                                    for m, v in target.items())
            errors[name][key[0]].append(score)
            details.append(dict(config=name, mode=key[0], workload=key[1],
                                reference=target, measured=values, score=score))
    scores = {name: statistics.mean(map(statistics.mean, modes.values()))
              for name, modes in errors.items()}
    return dict(scores=scores, conditions=details)


def calibrate(path):
    runs, splits = manifest(path)
    candidates = sorted(set(runs) - {"reference"})
    fit = evaluate(runs, splits, "fit", candidates)
    best = min(candidates, key=fit["scores"].get)
    held = evaluate(runs, splits, "held", [best])
    return dict(selected=best, fit=fit, held=held)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(calibrate(args.manifest), indent=2, allow_nan=False))
    except (OSError, ValueError, csv.Error, OverflowError,
            sqlite3.Error) as exc:
        parser.error(str(exc))
