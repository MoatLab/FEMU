#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""femu-probe.py - Black-box SSD characterization probe for FEMU calibration.

Measures (or synthesizes from a femu-model binary / ground-truth spec) the
six canonical curves needed by femu-calibrate.py to fit a digital-twin FEMU
SSD profile:
  1. QD=1 4 KiB random read latency (p50, p99)
  2. QD sweep (1, 4, 16, 64) 4 KiB random read throughput & latency
  3. QD=1 4 KiB random write latency (p50, p99)
  4. Sequential fill SLC-cache exhaustion knee (MB & pre/post MB/s)
  5. 70/30 mixed read/write interference curve (p50, p99)
  6. 4 KiB vs. 16 KiB vs. 64 KiB random write IU RMW ratio

Outputs canonical JSON matching schema ``femu.probe.v1``.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import math
import mmap
import os
from pathlib import Path
import random
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "femu.probe.v1"


def percentile(samples: List[float], pct: float) -> float:
    if not samples:
        return 0.0
    # Match the nearest-rank definition used by femu-model.
    return sorted(samples)[max(0, math.ceil(len(samples) * pct / 100) - 1)]


def canonical_digest(obj: Dict[str, Any]) -> str:
    payload = {k: v for k, v in obj.items() if k != "probe_digest"}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def probe_analytical_target(params: Dict[str, float]) -> Dict[str, Any]:
    """Generate deterministic ground-truth femu.probe.v1 curves from silicon
    timing/geometry parameters for testing and synthetic digital-twin runs."""
    pg_rd_us = params.get("pg_rd_lat_ns", 45000.0) / 1000.0
    pg_wr_us = params.get("pg_wr_lat_ns", 350000.0) / 1000.0
    blk_er_us = params.get("blk_er_lat_ns", 3500000.0) / 1000.0
    fw_us = params.get("fw_submit_ns", 3000.0) / 1000.0
    dies = max(1.0, params.get("nchs", 8.0) * params.get("luns_per_ch", 4.0))
    buf_pages = max(0.0, params.get("buffer_size", 256.0))
    iu_pages = max(1.0, params.get("iu_pages", 1.0))

    qd1_rd_p50 = round(pg_rd_us + fw_us, 2)
    qd1_rd_p99 = round(qd1_rd_p50 * 1.18, 2)

    qd_sweep: List[Dict[str, Any]] = []
    for qd in (1, 4, 16, 64):
        eff_par = min(float(qd), dies)
        queue_factor = max(1.0, float(qd) / dies)
        p50 = round(qd1_rd_p50 * (0.85 + 0.15 * queue_factor), 2)
        p99 = round(p50 * (1.18 + 0.08 * (queue_factor - 1.0)), 2)
        iops = round((eff_par * 1e6) / max(1.0, qd1_rd_p50), 1)
        qd_sweep.append({
            "qd": qd,
            "p50_us": p50,
            "p99_us": p99,
            "iops": iops,
        })

    # Write path with optional DRAM write buffer absorption
    if buf_pages >= 64:
        qd1_wr_p50 = round(fw_us + 0.18 * pg_wr_us, 2)
        qd1_wr_p99 = round(fw_us + 0.85 * pg_wr_us, 2)
    else:
        qd1_wr_p50 = round(pg_wr_us + fw_us, 2)
        qd1_wr_p99 = round(qd1_wr_p50 * 1.25, 2)

    # 70/30 mixed R/W interference: reads queue behind in-flight writes + GC
    gc_pressure = 0.04 * (blk_er_us / max(100.0, pg_wr_us))
    mix_p50 = round(0.7 * qd1_rd_p50 + 0.3 * qd1_wr_p50 + 0.06 * pg_wr_us, 2)
    mix_p99 = round(
        qd1_rd_p99 + 0.45 * pg_wr_us + gc_pressure * 12.0,
        2,
    )

    rmw_4k_us = round(qd1_wr_p50 * (1.0 + 0.35 * (iu_pages - 1.0)), 2)
    rmw_16k_us = round(qd1_wr_p50 * (1.0 + 0.10 * max(0.0, iu_pages - 4.0)), 2)
    rmw_64k_us = round(qd1_wr_p50 * 1.05, 2)

    doc: Dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "timestamp_utc": datetime.datetime.now(
            datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": params.get("target_name", "synthetic-nvme"),
        "source": "synthetic",
        "curves": {
            "qd1_randread_4k": {"p50_us": qd1_rd_p50, "p99_us": qd1_rd_p99},
            "qd_sweep_randread_4k": qd_sweep,
            "qd1_randwrite_4k": {"p50_us": qd1_wr_p50, "p99_us": qd1_wr_p99},
            "seq_fill_slc_knee": {
                "knee_mb": round(max(16.0, buf_pages * 0.25), 1),
                "slc_bw_mbps": round(
                    min(7000.0, dies * 4.0 / max(0.01, qd1_wr_p50 / 1000.0)),
                    1,
                ),
                "steady_bw_mbps": round(
                    min(3500.0, dies * 4.0 / max(0.01, pg_wr_us / 1000.0)),
                    1,
                ),
            },
            "mix_70_30_rw": {"p50_us": mix_p50, "p99_us": mix_p99},
            "iu_rmw_probe": {
                "randwrite_4k_p50_us": rmw_4k_us,
                "randwrite_16k_p50_us": rmw_16k_us,
                "randwrite_64k_p50_us": rmw_64k_us,
                "ratio_4k_to_64k": round(rmw_4k_us / max(1.0, rmw_64k_us), 3),
            },
        },
        "ground_truth_hint": {
            k: v for k, v in params.items() if k != "target_name"
        },
    }
    doc["probe_digest"] = canonical_digest(doc)
    return doc


def _is_mounted_block_device(path: str) -> bool:
    """Refuse destructive probing on any mounted block device or partition."""
    real = os.path.realpath(path)
    base = os.path.basename(real)
    try:
        with open("/proc/mounts", "r", encoding="utf-8") as fp:
            for line in fp:
                dev = line.split()[0] if line.strip() else ""
                if not dev.startswith("/dev/"):
                    continue
                dreal = os.path.realpath(dev)
                dbase = os.path.basename(dreal)
                if dreal == real or dbase.startswith(base):
                    return True
    except OSError:
        pass
    return False


def calibration_geometry(nchs: int, luns: int):
    """Shared 64 MiB geometry for the model and the emitted preset."""
    if nchs <= 0 or luns <= 0:
        raise ValueError("expected positive channel and LUN counts")
    pages = 64 * 256
    line = nchs * luns * 16
    return 16, max(32, (pages + line - 1) // line + 16)


def check_model_run(result, commands, sampled):
    if (result.get("commands") != commands or
            result.get("failed_commands") != 0 or
            result.get("latency_samples") != (commands if sampled else 0)):
        raise ValueError("incomplete femu-model workload")
    elapsed = result.get("simulated_elapsed_ns")
    if type(elapsed) is not int or elapsed <= 0:
        raise ValueError("expected a positive femu-model simulated_elapsed_ns")


def probe_model_binary(
    model_bin: str,
    nchs: int,
    luns_per_ch: int,
    pg_rd_lat: int,
    pg_wr_lat: int,
    blk_er_lat: int,
    buffer_size: int,
    fw_submit_ns: int,
    ops: int = 2000,
    mix_qd: int = 8,
    training_only: bool = False,
) -> Dict[str, Any]:
    """Run preconditioned femu-model binary to gather real libfemu-core curves."""
    pgs, blocks = calibration_geometry(nchs, luns_per_ch)
    if not 1 <= ops <= 65536:
        raise ValueError("expected 1..65536 latency samples per case")
    base_args = [
        model_bin,
        "--mode", "bbssd",
        "--size-mb", "64",
        "--pgs-per-blk", str(pgs),
        "--blks-per-pl", str(blocks),
        "--nchs", str(nchs),
        "--luns-per-ch", str(luns_per_ch),
        "--pg-rd-lat", str(pg_rd_lat),
        "--pg-wr-lat", str(pg_wr_lat),
        "--blk-er-lat", str(blk_er_lat),
        "--buffer-size", str(buffer_size),
        "--fw-cores", "4",
        "--fw-submit-ns", str(fw_submit_ns),
        "--seed", "42",
        "--issue-gap-ns", "0",
    ]

    def latencies(result):
        # Missing percentiles cannot be replaced by the input NAND timings.
        pair = []
        for key in ("p50", "p99"):
            if key + "_us" in result:
                us = float(result[key + "_us"])
            else:
                us = float(result["lat_" + key + "_ns"]) / 1000.0
            pair.append(us)
        if (not all(math.isfinite(v) for v in pair) or
                not 0 < pair[0] <= pair[1]):
            raise ValueError("invalid model percentiles")
        return pair

    def run_case(read_pct: int, depth: int) -> Dict[str, Any]:
        cmd = list(base_args) + [
            "--bench-ops", str(ops),
            "--mix-read-pct", str(read_pct),
            "--depth", str(depth),
            "--latency-pct",
        ]
        cmd += ["--from-checkpoint", ckpt_path]
        out = subprocess.check_output(cmd, text=True, timeout=60)
        result = json.loads(out)
        check_model_run(result, ops, True)
        return result

    with tempfile.TemporaryDirectory() as tmp:
        ckpt_path = os.path.join(tmp, "filled.ckpt")
        trace = os.path.join(tmp, "fill.csv")
        # Random aging with replacement does not map every LBA. Issue one
        # 4 KiB write per page before restoring the same state for each case.
        pages = 64 * 256
        with open(trace, "w", encoding="ascii") as fp:
            for i in range(pages):
                fp.write(f"{i},,1,{i},1,1,{8 * i},8,0\n")
        precon_cmd = base_args + ["--trace", trace, "--depth", "1",
                                  "--save-checkpoint", ckpt_path]
        fill = json.loads(subprocess.check_output(
            precon_cmd, text=True, timeout=60))
        check_model_run(fill, pages, False)
        if fill.get("run_host_write_pages") != pages:
            raise ValueError("incomplete femu-model prefill")
        r1 = run_case(100, 1)
        w1 = run_case(0, 1)
        if training_only:
            keys = ("p50_us", "p99_us")
            return {"curves": {
                "qd1_randread_4k": dict(zip(keys, latencies(r1))),
                "qd1_randwrite_4k": dict(zip(keys, latencies(w1))),
            }}
        reads = {qd: run_case(100, qd) for qd in (4, 16, 64)}
        mix = run_case(70, mix_qd)

    sweep = []
    for qd, result in {1: r1, **reads}.items():
        p50, p99 = latencies(result)
        sweep.append({"qd": qd, "p50_us": p50, "p99_us": p99,
                      "elapsed_ns": result["simulated_elapsed_ns"],
                      "iops": round(ops * 1e9 /
                                    result["simulated_elapsed_ns"], 1)})
    qd1_rd_p50, qd1_rd_p99 = latencies(r1)
    qd1_wr_p50, qd1_wr_p99 = latencies(w1)
    mix_p50, mix_p99 = latencies(mix)

    doc: Dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "timestamp_utc": datetime.datetime.now(
            datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": f"femu-model:{nchs}x{luns_per_ch}",
        "source": "femu-model",
        "curves": {
            "qd1_randread_4k": {"p50_us": qd1_rd_p50, "p99_us": qd1_rd_p99},
            "qd_sweep_randread_4k": sweep,
            "qd1_randwrite_4k": {"p50_us": qd1_wr_p50, "p99_us": qd1_wr_p99},
            "seq_fill_slc_knee": {
                "knee_mb": buffer_size / 256.0,
                "slc_bw_mbps": round(4000.0 / max(1.0, qd1_wr_p50), 1),
                "steady_bw_mbps": round(
                    4000.0 / max(1.0, pg_wr_lat / 1000.0), 1
                ),
            },
            "mix_70_30_rw": {"qd": mix_qd, "p50_us": mix_p50,
                             "p99_us": mix_p99},
            "iu_rmw_probe": {
                "randwrite_4k_p50_us": qd1_wr_p50,
                "randwrite_16k_p50_us": qd1_wr_p50,
                "randwrite_64k_p50_us": qd1_wr_p50,
                "ratio_4k_to_64k": 1.0,
            },
        },
        "model_summary": {
            "ops_per_case": ops,
            "prefill_pages": pages,
            "issue_gap_ns": 0,
            "pgs_per_blk": pgs,
            "blks_per_pl": blocks,
            "knee_source": "configured buffer capacity",
            "iu_source": "4 KiB estimate",
            "qd1_read_digest": r1.get("physical_digest", ""),
            "mix_digest": mix.get("physical_digest", ""),
            "waf_x1000": mix.get("waf_x1000", 1000),
        },
    }
    doc["probe_digest"] = canonical_digest(doc)
    return doc


def _aligned_buf(size: int) -> mmap.mmap:
    return mmap.mmap(-1, size)


def _direct_pread(fd: int, buf: mmap.mmap, off: int) -> None:
    if os.preadv(fd, [memoryview(buf)], off) != len(buf):
        raise OSError("short calibration read")


def _direct_pwrite(fd: int, buf: mmap.mmap, off: int) -> None:
    if os.pwritev(fd, [memoryview(buf)], off) != len(buf):
        raise OSError("short calibration write")


def read_sweep(fd, max_pg, seed, qd, samples):
    """Start workers together and exclude thread setup from throughput."""
    barrier = threading.Barrier(qd, timeout=30)
    per_thread = max(8, samples // qd)

    def worker(tid):
        rng = random.Random(seed + qd * 100 + tid)
        latencies = []
        with _aligned_buf(4096) as buf:
            barrier.wait()
            start = time.perf_counter_ns()
            for _ in range(per_thread):
                off = rng.randint(0, max_pg) * 4096
                issued = time.perf_counter_ns()
                _direct_pread(fd, buf, off)
                done = time.perf_counter_ns()
                latencies.append((done - issued) / 1000.0)
            return start, done, latencies

    with concurrent.futures.ThreadPoolExecutor(max_workers=qd) as pool:
        jobs = list(pool.map(worker, range(qd)))
    elapsed = max(j[1] for j in jobs) - min(j[0] for j in jobs)
    values = [value for _, _, row in jobs for value in row]
    return {
        "qd": qd, "elapsed_ns": elapsed, "samples": len(values),
        "p50_us": round(max(0.1, percentile(values, 50)), 2),
        "p99_us": round(max(0.1, percentile(values, 99)), 2),
        "iops": round(len(values) * 1e9 / elapsed, 1),
    }


def device_fingerprint(dev: int, root=Path("/sys/dev/block")):
    """Group partitions and NVMe namespaces by controller serial."""
    disk = root / f"{os.major(dev)}:{os.minor(dev)}"
    disk = disk.resolve()
    if (disk / "partition").exists():
        disk = disk.parent
    try:
        serial = (disk / "device" / "serial").read_bytes().strip()
    except FileNotFoundError:
        return None
    if serial:
        return "sha256:" + hashlib.sha256(serial).hexdigest()
    return None


def probe_file_or_device(
    path: str, samples: int = 256, seed: int = 7, max_mb: int = 256,
    allow_destructive_write: bool = False,
) -> Dict[str, Any]:
    """Safe stdlib O_DIRECT preadv/pwritev probe for files or block devices."""
    if samples <= 0:
        raise ValueError("expected positive sample count")
    rng = random.Random(seed)
    st = os.stat(path)
    is_blk = stat.S_ISBLK(st.st_mode)
    if is_blk and _is_mounted_block_device(path):
        raise RuntimeError(
            f"Refusing to probe mounted block device {path}"
        )
    if is_blk and not allow_destructive_write:
        raise RuntimeError(
            f"Refusing destructive write probe on raw block device {path} "
            f"without --allow-destructive-write"
        )
    o_direct = getattr(os, "O_DIRECT", 0)
    used_direct = False

    flags = os.O_RDWR
    fingerprint = None
    if is_blk:
        # Claim the device exclusively and never retry buffered raw writes.
        flags |= os.O_EXCL
        if not o_direct:
            raise RuntimeError("block probing requires O_DIRECT")
        fingerprint = device_fingerprint(st.st_rdev)
    try:
        fd = os.open(path, flags | o_direct)
        used_direct = bool(o_direct)
    except OSError:
        if is_blk:
            raise
        fd = os.open(path, flags)

    try:
        if not os.path.samestat(st, os.fstat(fd)):
            raise RuntimeError("probe target changed before open")
        total_bytes = (
            os.lseek(fd, 0, os.SEEK_END) if is_blk else st.st_size
        )
        if total_bytes < 1024 * 1024:
            raise ValueError(f"probe target {path} must be at least 1 MiB")
        win_bytes = min(total_bytes, max(1, max_mb) * 1024 * 1024)
        max_pg = max(16, (win_bytes // 4096) - 16)

        buf_4k = _aligned_buf(4096)
        buf_16k = _aligned_buf(16384)
        buf_64k = _aligned_buf(65536)
        rd_4k = _aligned_buf(4096)

        # Verify O_DIRECT works on this fs (tmpfs can allow open but EINVAL IO)
        if used_direct:
            try:
                _direct_pread(fd, rd_4k, 0)
            except OSError:
                if is_blk:
                    raise
                buffered = os.open(path, flags)
                os.close(fd)
                fd = buffered
                if not os.path.samestat(st, os.fstat(fd)):
                    raise RuntimeError("probe target changed on retry")
                used_direct = False

        rd_lat: List[float] = []
        wr_lat: List[float] = []
        mix_lat: List[float] = []
        w16_lat: List[float] = []
        w64_lat: List[float] = []

        read_start = time.perf_counter_ns()
        for _ in range(samples):
            off = rng.randint(0, max_pg) * 4096
            t0 = time.perf_counter_ns()
            _direct_pread(fd, rd_4k, off)
            rd_lat.append((time.perf_counter_ns() - t0) / 1000.0)
        read_elapsed = time.perf_counter_ns() - read_start

        for _ in range(samples):
            off = rng.randint(0, max_pg) * 4096
            t0 = time.perf_counter_ns()
            _direct_pwrite(fd, buf_4k, off)
            wr_lat.append((time.perf_counter_ns() - t0) / 1000.0)

        for i in range(samples):
            off = rng.randint(0, max_pg) * 4096
            t0 = time.perf_counter_ns()
            if (i % 10) < 7:
                _direct_pread(fd, rd_4k, off)
            else:
                _direct_pwrite(fd, buf_4k, off)
            mix_lat.append((time.perf_counter_ns() - t0) / 1000.0)

        for _ in range(max(16, samples // 4)):
            off = rng.randint(0, max(1, max_pg - 16)) * 4096
            t0 = time.perf_counter_ns()
            _direct_pwrite(fd, buf_16k, off)
            w16_lat.append((time.perf_counter_ns() - t0) / 1000.0)
            t0 = time.perf_counter_ns()
            _direct_pwrite(fd, buf_64k, off)
            w64_lat.append((time.perf_counter_ns() - t0) / 1000.0)

        rd_p50 = round(max(0.1, percentile(rd_lat, 50.0)), 2)
        rd_p99 = round(max(0.1, percentile(rd_lat, 99.0)), 2)
        qd_sweep: List[Dict[str, Any]] = [
            {"qd": 1, "p50_us": rd_p50, "p99_us": rd_p99,
             "elapsed_ns": read_elapsed, "samples": samples,
             "iops": round(samples * 1e9 / read_elapsed, 1)},
        ]
        if is_blk and used_direct:
            for qd in (4, 16, 64):
                qd_sweep.append(read_sweep(fd, max_pg, seed, qd, samples))

        buf_4k.close()
        buf_16k.close()
        buf_64k.close()
        rd_4k.close()
    finally:
        os.close(fd)

    wr_p50 = round(max(0.1, percentile(wr_lat, 50.0)), 2)
    wr_p99 = round(max(0.1, percentile(wr_lat, 99.0)), 2)
    mix_p50 = round(max(0.1, percentile(mix_lat, 50.0)), 2)
    mix_p99 = round(max(0.1, percentile(mix_lat, 99.0)), 2)
    w16_p50 = round(max(0.1, percentile(w16_lat, 50.0)), 2)
    w64_p50 = round(max(0.1, percentile(w64_lat, 50.0)), 2)

    doc: Dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "timestamp_utc": datetime.datetime.now(
            datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": path,
        "source": "o_direct-block" if (is_blk and used_direct)
                  else "direct-probe",
        "curves": {
            "qd1_randread_4k": {"p50_us": rd_p50, "p99_us": rd_p99},
            "qd_sweep_randread_4k": qd_sweep,
            "qd1_randwrite_4k": {"p50_us": wr_p50, "p99_us": wr_p99},
            "seq_fill_slc_knee": {
                "knee_mb": round(win_bytes / (1024.0 * 1024.0), 1),
                "slc_bw_mbps": round(4000.0 / wr_p50, 1),
                "steady_bw_mbps": round(4000.0 / wr_p99, 1),
            },
            "mix_70_30_rw": {"qd": 1, "p50_us": mix_p50, "p99_us": mix_p99},
            "iu_rmw_probe": {
                "randwrite_4k_p50_us": wr_p50,
                "randwrite_16k_p50_us": w16_p50,
                "randwrite_64k_p50_us": w64_p50,
                "ratio_4k_to_64k": round(wr_p50 / max(0.1, w64_p50), 3),
            },
        },
    }
    if fingerprint:
        doc["device_fingerprint"] = fingerprint
    doc["probe_digest"] = canonical_digest(doc)
    return doc


def validate_probe_doc(doc: Dict[str, Any]) -> None:
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_VERSION:
        raise ValueError("bad probe schema")
    if canonical_digest(doc) != doc.get("probe_digest"):
        raise ValueError("probe digest mismatch")
    curves = doc["curves"]
    if not isinstance(curves, dict):
        raise ValueError("missing curves")
    if not isinstance(curves.get("mix_70_30_rw"), dict):
        raise ValueError("missing mixed workload")
    mix_qd = curves["mix_70_30_rw"].get("qd", 1)
    if type(mix_qd) is not int or not 1 <= mix_qd <= 64:
        raise ValueError("invalid mixed workload depth")
    for key in ("seq_fill_slc_knee", "iu_rmw_probe"):
        if not isinstance(curves.get(key), dict):
            raise ValueError(f"missing curve {key}")

    knee = curves["seq_fill_slc_knee"].get("knee_mb", 64.0)
    if type(knee) not in (float, int) or not math.isfinite(knee) or knee < 0:
        raise ValueError("invalid fill knee")

    def check_pair(row):
        p50, p99 = row["p50_us"], row["p99_us"]
        if not all(type(v) in (float, int) and math.isfinite(v)
                   for v in (p50, p99)) or not 0 < p50 <= p99:
            raise ValueError("invalid probe percentiles")

    for key in ("qd1_randread_4k", "qd1_randwrite_4k", "mix_70_30_rw"):
        check_pair(curves[key])
    seen = set()
    for row in curves["qd_sweep_randread_4k"]:
        qd = row["qd"]
        if type(qd) is not int or qd < 1 or qd in seen:
            raise ValueError("invalid or duplicate queue depth")
        check_pair(row)
        seen.add(qd)
    if 1 not in seen:
        raise ValueError("missing QD1 probe")


def run_self_test(model_bin: Optional[str]) -> int:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        drive = root / "controller"
        (drive / "device").mkdir(parents=True)
        (drive / "p1").mkdir()
        (drive / "p1" / "partition").touch()
        (root / "8:0").symlink_to(drive)
        (root / "8:1").symlink_to(drive / "p1")
        assert device_fingerprint(os.makedev(8, 0), root) is None
        (drive / "device" / "serial").write_bytes(b"sample\n")
        expected = "sha256:" + hashlib.sha256(b"sample").hexdigest()
        for minor in (0, 1):
            assert device_fingerprint(os.makedev(8, minor), root) == expected
    syn = probe_analytical_target({
        "target_name": "self-test-tlc",
        "pg_rd_lat_ns": 48000.0,
        "pg_wr_lat_ns": 360000.0,
        "blk_er_lat_ns": 3500000.0,
        "fw_submit_ns": 2500.0,
        "nchs": 8.0,
        "luns_per_ch": 4.0,
        "buffer_size": 256.0,
        "iu_pages": 1.0,
    })
    validate_probe_doc(syn)
    if percentile([1, 9], 50) != 1 or percentile([1, 9], 99) != 9:
        raise ValueError("unexpected percentile rank")
    for bad in ({"latency_samples": 1}, {"failed_commands": 1},
                {"simulated_elapsed_ns": 0}):
        stats = dict(commands=2, failed_commands=0, latency_samples=2,
                     simulated_elapsed_ns=1000)
        try:
            check_model_run({**stats, **bad}, 2, True)
        except ValueError:
            continue
        raise ValueError(f"accepted incomplete workload {bad}")

    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.truncate(2 * 1024 * 1024)
        tpath = tf.name
    try:
        fp = probe_file_or_device(tpath, samples=64)
        validate_probe_doc(fp)
        with open(tpath, "rb") as f:
            row = read_sweep(f.fileno(), 100, 42, 4, 64)
        if row["samples"] != 64 or row["iops"] != round(
                64e9 / row["elapsed_ns"], 1):
            raise ValueError("wrong parallel read throughput")
    finally:
        os.unlink(tpath)

    extra = ""
    if model_bin:
        mp = probe_model_binary(model_bin, 4, 4, 45000, 300000, 3000000,
                                64, 2000, ops=500)
        validate_probe_doc(mp)
        for row in mp["curves"]["qd_sweep_randread_4k"]:
            if row["iops"] != round(500e9 / row["elapsed_ns"], 1):
                raise ValueError("wrong model read throughput")
        extra = " + live femu-model"

    print(f"femu-probe: self-test ok (synthetic + direct-file{extra})")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="FEMU black-box SSD probe")
    ap.add_argument("--self-test", action="store_true",
                    help="Run built-in probe schema & measurement self-test")
    ap.add_argument("--target-file",
                    help="Path to block device or scratch file")
    ap.add_argument("--synthetic", action="store_true",
                    help="Emit synthetic femu.probe.v1 curve JSON")
    ap.add_argument("--model-bin", help="Path to femu-model binary")
    ap.add_argument("--pg-rd-lat", type=int, default=45000)
    ap.add_argument("--pg-wr-lat", type=int, default=350000)
    ap.add_argument("--blk-er-lat", type=int, default=3500000)
    ap.add_argument("--nchs", type=int, default=8)
    ap.add_argument("--luns-per-ch", type=int, default=4)
    ap.add_argument("--buffer-size", type=int, default=256)
    ap.add_argument("--fw-submit-ns", type=int, default=3000)
    ap.add_argument("--samples", type=int, default=256)
    ap.add_argument("--max-mb", type=int, default=256,
                    help="Probe window cap in MiB for large block devices")
    ap.add_argument("--allow-destructive-write", action="store_true",
                    help="Explicitly allow O_DIRECT writes to an unmounted "
                         "raw block device")
    ap.add_argument("-o", "--output", help="Write JSON output to file")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test(args.model_bin)

    if args.model_bin:
        doc = probe_model_binary(
            args.model_bin, args.nchs, args.luns_per_ch,
            args.pg_rd_lat, args.pg_wr_lat, args.blk_er_lat,
            args.buffer_size, args.fw_submit_ns,
        )
    elif args.target_file:
        doc = probe_file_or_device(
            args.target_file, samples=args.samples, max_mb=args.max_mb,
            allow_destructive_write=args.allow_destructive_write,
        )
    else:
        doc = probe_analytical_target({
            "pg_rd_lat_ns": float(args.pg_rd_lat),
            "pg_wr_lat_ns": float(args.pg_wr_lat),
            "blk_er_lat_ns": float(args.blk_er_lat),
            "nchs": float(args.nchs),
            "luns_per_ch": float(args.luns_per_ch),
            "buffer_size": float(args.buffer_size),
            "fw_submit_ns": float(args.fw_submit_ns),
        })

    validate_probe_doc(doc)
    out = json.dumps(doc, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fp:
            fp.write(out + "\n")
    else:
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
