#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare held-out drive and FEMU command latencies across SSDs."""

import argparse
from contextlib import closing, contextmanager
import csv
import hashlib
from itertools import chain, islice
import json
from operator import itemgetter
from pathlib import Path
import re
import runpy
import sqlite3
import sys
import tempfile


CALIB = runpy.run_path(str(Path(__file__).with_name("femu-calibrate.py")))
PROBE = CALIB["PROBE_MOD"]
WORKLOADS = ("fio", "rocksdb", "ai")
HEADER = "t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status".split(",")
LIMIT = 5


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def records(path, stream, checksum):
    def lines():
        for raw in stream:
            checksum.update(raw)
            yield raw.decode("ascii")

    rows = csv.reader(lines(), strict=True)
    if next(rows, None) != HEADER:
        raise ValueError(f"{path}: expected FEMU io_trace header")
    for i, row in enumerate(rows, 2):
        if len(row) != len(HEADER):
            raise ValueError(f"{path}:{i}: incomplete record")
        start, end = int(row[0]), int(row[1])
        sq, cid, ns = int(row[2]), int(row[3]), int(row[4])
        op, lba, count = int(row[5], 0), int(row[6]), int(row[7])
        status = int(row[8], 0)
        if (not 0 <= start < end < 2**63 or status or op not in (1, 2)
                or not 0 < sq < 2**16 or not 0 <= cid < 2**16
                or not 0 < ns < 2**32 or not 0 < count <= 65536
                or lba < 0 or lba + count > 2**64):
            raise ValueError(f"{path}:{i}: invalid or failed read/write")
        # Keep the full unsigned LBA range outside SQLite's signed integers.
        yield start, end - start, f"{ns},{op},{lba},{count}\n"


def ranks(path, count):
    if count < 100:
        raise ValueError(f"{path}: need at least 100 completions for p99")
    return (count * 50 - 1) // 100, (count * 99 - 1) // 100


def disk_order(path, rows, signature):
    """Use private temporary storage for large completion-order captures."""
    try:
        # SQLite removes the temporary file on close, including on error.
        with closing(sqlite3.connect("")) as db:
            db.execute("PRAGMA temp_store = FILE")
            db.execute("CREATE TABLE io (start INTEGER, latency INTEGER,"
                       " cmd TEXT)")
            db.executemany("INSERT INTO io VALUES (?, ?, ?)", rows)
            count = db.total_changes
            p50, p99 = ranks(path, count)
            # Preserve file order on tied submissions, including across runs.
            for cmd, in db.execute("SELECT cmd FROM io ORDER BY start, rowid"):
                signature.update(cmd.encode("ascii"))
            times = db.execute("SELECT latency FROM io ORDER BY latency")
            median, = next(islice(times, p50, None))
            tail, = next(islice(times, p99 - p50 - 1, None))
            return count, median, tail
    except sqlite3.Error as exc:
        raise ValueError(f"{path}: temporary trace sort failed: {exc}") from exc


def trace(path, memory_rows=65536):
    """Sort by submission time without retaining every I/O in RAM."""
    checksum = hashlib.sha256()
    signature = hashlib.sha256()
    with path.open("rb") as stream:
        rows = records(path, stream, checksum)
        prefix = list(islice(rows, memory_rows + 1))
        if len(prefix) > memory_rows:
            count, median, tail = disk_order(
                path, chain(prefix, rows), signature)
        else:
            count = len(prefix)
            p50, p99 = ranks(path, count)
            prefix.sort(key=itemgetter(0))
            for _, _, cmd in prefix:
                signature.update(cmd.encode("ascii"))
            times = sorted(row[1] for row in prefix)
            median = times[p50]
            tail = times[p99]
    return {
        "digest": "sha256:" + checksum.hexdigest(),
        "commands_digest": "sha256:" + signature.hexdigest(),
        "count": count,
        "p50_ns": median,
        "p99_ns": tail,
    }


def compare(drive, femu):
    if (drive["commands_digest"] != femu["commands_digest"] or
            drive["count"] != femu["count"]):
        raise ValueError("drive and FEMU issued different workloads")
    result = {"drive": drive, "femu": femu, "passed": True}
    for key in ("p50_ns", "p99_ns"):
        delta = abs(femu[key] - drive[key])
        result[key[:-3] + "_error_pct"] = 100 * delta / drive[key]
        # The decision is exact, including at the boundary.
        if 100 * delta > LIMIT * drive[key]:
            result["passed"] = False
    return result


def calibration_passed(calibration, probe):
    depth = max(r["qd"] for r in probe["curves"]["qd_sweep_randread_4k"])
    errors = calibration["held_out_errors_pct"]
    if (not isinstance(errors, dict) or depth <= 1 or
            calibration["held_out_read_qd"] != depth or
            set(errors) != {"mix_p50", "mix_p99", "qd_hi_p50", "qd_hi_p99"}):
        return False
    worst = calibration["held_out_max_error_pct"]
    return (calibration["gate_passed"] is True and
            type(worst) in (float, int) and
            all(type(e) in (float, int) and 0 <= e <= LIMIT
                for e in errors.values()) and worst == max(errors.values()))


def evaluate(manifest):
    data = manifest.read_bytes()
    doc = json.loads(data)
    if doc["schema"] != "femu.holdout.v1":
        raise ValueError("unknown campaign schema")
    devices = doc["devices"]
    if not isinstance(devices, list) or len(devices) < 3:
        raise ValueError("need three or more independent devices")
    root = manifest.parent
    fingerprints = set()
    ids, probes, captures = set(), set(), set()
    report = {"schema": "femu.holdout.results.v1", "devices": [],
              "manifest_digest": digest(data), "limit_pct": LIMIT,
              "passed": True}
    for device in devices:
        name = device["id"]
        if not isinstance(name, str) or not name.strip():
            raise ValueError("missing physical device identifier")
        key = name.strip().casefold()
        probe = json.loads((root / device["probe"]).read_bytes())
        PROBE.validate_probe_doc(probe)
        if (probe["source"] != "o_direct-block" or
                not isinstance(probe["target"], str) or
                not probe["target"].strip()):
            raise ValueError(f"{name}: expected a physical block probe")
        if key in ids or probe["probe_digest"] in probes:
            raise ValueError(f"{name}: duplicate device or probe")
        fingerprint = probe.get("device_fingerprint")
        if "device_fingerprint" in probe:
            if not isinstance(fingerprint, str) or not re.fullmatch(
                    r"sha256:[0-9a-f]{64}", fingerprint):
                raise ValueError(f"{name}: invalid physical fingerprint")
            if fingerprint in fingerprints:
                raise ValueError(f"{name}: repeated physical drive")
            fingerprints.add(fingerprint)
        ids.add(key)
        probes.add(probe["probe_digest"])
        profile = digest((root / device["preset"]).read_bytes())
        raw = (root / device["calibration"]).read_bytes()
        calibration = json.loads(raw)
        if (calibration["schema"] != "femu.calibration.v1" or
                calibration["probe_source"] != probe["source"] or
                calibration["probe_digest"] != probe["probe_digest"] or
                calibration["toml_digest"] != profile):
            raise ValueError(f"{name}: mismatched calibration inputs")
        expected = CALIB["render_toml_preset"](calibration)
        if digest(expected.encode("utf-8")) != profile:
            raise ValueError(f"{name}: preset differs from recorded fit")
        inputs = device["workloads"]
        if set(inputs) != set(WORKLOADS):
            raise ValueError(f"{name}: expected fio, rocksdb and ai")
        rows = {}
        signatures = set()
        for workload in WORKLOADS:
            pair = inputs[workload]
            if pair["preset_digest"] != profile:
                raise ValueError(f"{name}/{workload}: preset changed")
            drive = trace(root / pair["drive"])
            femu = trace(root / pair["femu"])
            for capture in (drive, femu):
                if capture["digest"] in captures:
                    raise ValueError(f"{name}/{workload}: reused capture")
                captures.add(capture["digest"])
            if drive["commands_digest"] in signatures:
                raise ValueError(f"{name}/{workload}: reused workload")
            signatures.add(drive["commands_digest"])
            rows[workload] = compare(drive, femu)
        calibrated = calibration_passed(calibration, probe)
        passed = calibrated and all(row["passed"] for row in rows.values())
        report["devices"].append({
            "device_fingerprint": fingerprint,
            "id": name, "probe_digest": probe["probe_digest"],
            "preset_digest": profile, "calibration_digest": digest(raw),
            "calibration_gate_passed": calibrated,
            "workloads": rows, "passed": passed,
        })
        report["passed"] &= passed
    return report


@contextmanager
def test_campaign():
    """Temporary fixtures exercise decisions only. No device is accessed."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        campaign = root / "test.json"
        devices = []

        def store(name, obj):
            (root / name).write_text(json.dumps(obj), encoding="utf-8")
            return name

        def capture(name, base, start, tail):
            with (root / name).open("w", encoding="ascii") as f:
                print(",".join(HEADER), file=f)
                for i in reversed(range(100)):
                    t = start + i * 10000
                    done = t + (tail if i >= 98 else 1000)
                    print(f"{t},{done},1,{i},1,2,{base + i * 8},8,0", file=f)
            return name

        for i in range(3):
            name = f"test-only-{i}"
            probe = PROBE.probe_analytical_target({})
            probe.update(source="o_direct-block", target=name)
            if i < 2:
                probe["device_fingerprint"] = digest(name.encode())
            probe["probe_digest"] = PROBE.canonical_digest(probe)
            preset = root / (name + ".toml")
            passed, text, calibration = CALIB["calibrate"](probe, name)
            if not passed:
                raise AssertionError("fixture calibration failed")
            preset.write_bytes(text.encode("utf-8"))
            sha = digest(preset.read_bytes())
            pairs = {}
            for j, workload in enumerate(WORKLOADS):
                base = j * 1024
                pairs[workload] = {
                    "drive": capture(name + workload + ".ref", base, i, 2000),
                    "femu": capture(name + workload + ".sim", base, i, 2100),
                    "preset_digest": sha,
                }
            devices.append(dict(id=name, probe=store(name + ".json", probe),
                                preset=preset.name, workloads=pairs,
                                calibration=store(name + ".fit", calibration)))
        store(campaign.name, dict(schema="femu.holdout.v1", devices=devices))
        yield campaign, devices, store, capture


def self_test():
    with test_campaign() as (campaign, devices, store, capture):
        def read(key):
            return json.loads((campaign.parent / devices[-1][key]).read_bytes())

        # Exercise both sorting paths, including ties at the spill boundary.
        sample = campaign.parent / "ordering.csv"
        data = [",".join(HEADER)]
        expected = []
        for i in range(101):
            lba = 2**64 - 1 - i
            t = 99 - i // 2
            data.append(f"{t},{t + i + 1},1,{i},1,0x2,{lba},1,0")
            expected.append((t, f"1,2,{lba},1\n"))
        raw = ("\r\n".join(data) + "\r\n").encode("ascii")
        sample.write_bytes(raw)
        ordered = "".join(cmd for _, cmd in sorted(expected, key=itemgetter(0)))
        want = dict(digest=digest(raw),
                    commands_digest=digest(ordered.encode()),
                    count=101, p50_ns=51, p99_ns=100)
        for limit in (101, 51):
            if trace(sample, limit) != want:
                raise AssertionError("changed capture ordering or percentiles")

        with sample.open("ab") as stream:
            stream.write(b"0,1,1,0,1,2,0,1,1\n")
        try:
            trace(sample, 51)
        except ValueError as exc:
            if "failed read/write" not in str(exc):
                raise
        else:
            raise AssertionError("accepted failed command after disk spill")

        calibration = read("calibration")
        probe = read("probe")
        if not evaluate(campaign)["passed"]:
            raise AssertionError("rejected exact 5% boundary")
        last = devices[-1]["workloads"]["ai"]
        capture(last["femu"], 2048, 2, 2101)
        report = evaluate(campaign)
        row = report["devices"][-1]["workloads"]["ai"]
        if (report["passed"] or row["passed"] or row["p50_error_pct"] or
                row["p99_error_pct"] != 5.05):
            raise AssertionError("missed isolated AI p99 failure")

        capture(last["femu"], 2048, 2, 2100)
        original = calibration["held_out_errors_pct"]["mix_p99"]
        calibration["held_out_errors_pct"]["mix_p99"] = 5.1
        store(devices[-1]["calibration"], calibration)
        if evaluate(campaign)["passed"]:
            raise AssertionError("trusted inconsistent calibration pass flag")
        calibration["held_out_errors_pct"]["mix_p99"] = original
        store(devices[-1]["calibration"], calibration)

        def reject(expected):
            store(campaign.name,
                  dict(schema="femu.holdout.v1", devices=devices))
            try:
                evaluate(campaign)
            except ValueError as exc:
                if expected not in str(exc):
                    raise
                return
            raise AssertionError("accepted invalid holdout")

        calibration["fitted_params"]["pg_rd_lat"] += 1
        store(devices[-1]["calibration"], calibration)
        reject("preset differs from recorded fit")
        calibration["fitted_params"]["pg_rd_lat"] -= 1
        store(devices[-1]["calibration"], calibration)
        capture(last["femu"], 3072, 2, 2100)
        reject("different workloads")
        last["femu"] = last["drive"]
        reject("reused capture")
        last["preset_digest"] = "wrong"
        reject("preset changed")
        for value, reason in [(None, "invalid physical fingerprint"),
                              (digest(devices[0]["id"].encode()),
                               "repeated physical drive")]:
            changed = dict(probe, device_fingerprint=value)
            changed["probe_digest"] = PROBE.canonical_digest(changed)
            store(devices[-1]["probe"], changed)
            reject(reason)
        store(devices[-1]["probe"], probe)
        devices[-1]["id"] = devices[0]["id"]
        reject("duplicate device")
        devices.pop()
        reject("three or more")
        probe["source"] = "synthetic"
        probe["probe_digest"] = PROBE.canonical_digest(probe)
        store(devices[0]["probe"], probe)
        devices.append(devices[1])
        reject("physical block probe")
    print("femu-holdout: fixture checks passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, nargs="?")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not args.manifest:
        parser.error("provide a campaign manifest")
    try:
        report = evaluate(args.manifest)
    except (KeyError, OSError, OverflowError, TypeError,
            ValueError, csv.Error) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, allow_nan=False))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
