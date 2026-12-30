#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare held-out drive and FEMU command latencies across SSDs."""

import argparse
from contextlib import contextmanager
import csv
import hashlib
import io
import json
from pathlib import Path
import runpy
import sys
import tempfile


CALIB = runpy.run_path(str(Path(__file__).with_name("femu-calibrate.py")))
PROBE = CALIB["PROBE_MOD"]
WORKLOADS = ("fio", "rocksdb", "ai")
HEADER = "t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status".split(",")
LIMIT = 5


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def trace(path):
    """Read native nine-column captures, which may be in completion order."""
    data = path.read_bytes()
    rows = csv.reader(io.StringIO(data.decode("ascii")), strict=True)
    if next(rows, None) != HEADER:
        raise ValueError(f"{path}: expected FEMU io_trace header")
    commands = []
    latency = []
    for i, row in enumerate(rows, 2):
        if len(row) != len(HEADER):
            raise ValueError(f"{path}:{i}: incomplete record")
        start, end, sq, cid, ns, op, lba, count, status = [
            int(field, 0 if col in (5, 8) else 10)
            for col, field in enumerate(row)]
        if (not 0 <= start < end < 2**63 or status or op not in (1, 2)
                or not 0 < sq < 2**16 or not 0 <= cid < 2**16
                or not 0 < ns < 2**32 or not 0 < count <= 65536
                or lba < 0 or lba + count > 2**64):
            raise ValueError(f"{path}:{i}: invalid or failed read/write")
        commands.append((start, ns, op, lba, count))
        latency.append(end - start)
    if len(latency) < 100:
        raise ValueError(f"{path}: need at least 100 completions for p99")
    # CIDs and queue assignments can change between hosts. Keep the
    # original order for ties, as in the standalone model's trace reader.
    commands.sort(key=lambda row: row[0])
    signature = hashlib.sha256()
    for _, ns, op, lba, count in commands:
        signature.update(f"{ns},{op},{lba},{count}\n".encode("ascii"))
    latency.sort()
    return {
        "digest": digest(data),
        "commands_digest": "sha256:" + signature.hexdigest(),
        "count": len(latency),
        "p50_ns": latency[(len(latency) * 50 - 1) // 100],
        "p99_ns": latency[(len(latency) * 99 - 1) // 100],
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
