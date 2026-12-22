#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify deterministic replay digests and optional sparse RSS baselines.

In replay mode (--qemu), this script generates a fixed multi-operation BBSSD
trace (sequential writes, overwrites that trigger GC on a compact geometry,
reads, and flush), runs femu_replay.py --deterministic N times (default 3),
and checks that every run produces an identical io_trace SHA-256 digest and
an identical persisted checkpoint digest.

Usage:
  femu-baseline-verify.py --self-test
  femu-baseline-verify.py --qemu BUILD/qemu-system-x86_64 [--runs 3]
                          [--save-golden FILE] [--compare-golden FILE]
                          [--rss-probe]
"""

import argparse
import hashlib
import json
import os
import runpy
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_trace_lines(text: str) -> bytes:
    """Keep every deterministic column of an io_trace CSV file."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise ValueError("empty trace output")
    return ("\n".join(lines) + "\n").encode("utf-8")


def verify_run_digests(
    run_digests: List[str], golden_digest: Optional[str] = None
) -> None:
    if len(run_digests) < 2:
        raise ValueError("need at least 2 runs to verify determinism")
    first = run_digests[0]
    for idx, cur in enumerate(run_digests[1:], start=2):
        if cur != first:
            raise ValueError(
                f"non-deterministic digest on run {idx}: {cur} != {first}"
            )
    if golden_digest is not None and first != golden_digest:
        raise ValueError(
            f"digest {first} differs from golden {golden_digest}"
        )


def build_synthetic_trace(path: Path) -> None:
    """Write a deterministic BBSSD workload trace in femu io_trace CSV format.

    Columns expected by femu-trace2fio.py / femu_replay.py:
      t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status
    """
    rows = [
        "t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status"
    ]
    t_ns = 1_000_000
    cid = 0
    # 1. Sequential 32 KiB writes across 8 MiB to populate pages.
    for i in range(256):
        slba = (i * 64) % 16384
        rows.append(
            f"{t_ns},{t_ns + 50000},1,{cid},1,0x01,{slba},64,0x0000"
        )
        t_ns += 100_000
        cid = (cid + 1) & 0xFFFF
    # 2. Overwrites across hot LBAs + interleaved 4 KiB reads.
    for i in range(128):
        hot = ((i * 37) % 128) * 8
        rows.append(f"{t_ns},{t_ns + 50000},1,{cid},1,0x01,{hot},8,0x0000")
        t_ns += 80_000
        cid = (cid + 1) & 0xFFFF
        rd = ((i * 53) % 256) * 8
        rows.append(f"{t_ns},{t_ns + 25000},1,{cid},1,0x02,{rd},8,0x0000")
        t_ns += 60_000
        cid = (cid + 1) & 0xFFFF
    # 3. Final NVMe Flush (opcode 0x00, no slba/nlb range).
    rows.append(f"{t_ns},{t_ns + 20000},1,{cid},1,0x00,,,0x0000")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


def run_deterministic_corpus(qemu: Path, runs: int) -> Dict[str, object]:
    replay_py = Path(__file__).with_name("femu_replay.py")
    if not replay_py.is_file():
        raise RuntimeError(f"missing {replay_py}")

    trace_digests: List[str] = []
    ckpt_digests: List[str] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        workload = tmp / "workload.csv"
        build_synthetic_trace(workload)

        for r in range(runs):
            out_csv = tmp / f"out-{r}.csv"
            ckpt = tmp / f"ckpt-{r}.img"
            manifest = tmp / f"manifest-{r}.json"
            cmd = [
                sys.executable,
                str(replay_py),
                "--qemu",
                str(qemu),
                "--deterministic",
                "--mode",
                "bbssd",
                "--size-mb",
                "64",
                "--depth",
                "1",
                "--save-checkpoint",
                str(ckpt),
                "--manifest",
                str(manifest),
                str(workload),
                str(out_csv),
            ]
            proc = subprocess.run(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"femu_replay failed (rc={proc.returncode}): {proc.stderr}"
                )
            norm = normalize_trace_lines(out_csv.read_text(encoding="utf-8"))
            trace_digests.append(sha256_bytes(norm))
            ckpt_digests.append(sha256_file(ckpt))

    verify_run_digests(trace_digests)
    verify_run_digests(ckpt_digests)
    return {
        "format": "femu-baseline-v1",
        "runs": runs,
        "trace_sha256": trace_digests[0],
        "checkpoint_sha256": ckpt_digests[0],
    }


def read_proc_rss_kib(pid: int) -> Dict[str, int]:
    info: Dict[str, int] = {}
    status_path = Path(f"/proc/{pid}/status")
    for line in status_path.read_text(encoding="utf-8").splitlines():
        for key in ("VmSize", "VmRSS", "VmHWM"):
            if line.startswith(key + ":"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    info[key] = int(parts[1])
    return info


def probe_sparse_rss(qemu: Path, sizes_tb: List[int]) -> Dict[str, object]:
    """Measure realize-time VmRSS/VmHWM for sparse_maps=on across capacities.

    Uses memory-backend-ram,reserve=off for guest RAM and probes whether
    femu realizes cleanly at each requested capacity on this host.
    """
    results: Dict[str, object] = {}
    for tb in sizes_tb:
        devsz_mb = tb * 1024 * 1024
        blks_per_pl = tb * 160
        cmd = [
            str(qemu),
            "-machine",
            "pc,accel=qtest",
            "-nodefaults",
            "-display",
            "none",
            "-m",
            "128M",
            "-device",
            f"femu,femu_mode=1,devsz_mb={devsz_mb},sparse_maps=on,"
            "backend_reserve=off,"
            f"nchs=16,luns_per_ch=8,pls_per_lun=4,pgs_per_blk=4096,"
            f"blks_per_pl={blks_per_pl}",
            "-qtest",
            "stdio",
            "-qtest-log",
            "/dev/null",
        ]
        t0 = time.monotonic()
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write("clock_step 1000\n")
            proc.stdin.flush()
            line = proc.stdout.readline().strip()
            if line.startswith("OK"):
                rss = read_proc_rss_kib(proc.pid)
                proc.terminate()
                proc.wait(timeout=15)
                results[f"{tb}TB"] = {
                    "status": "ok",
                    "devsz_mb": devsz_mb,
                    "elapsed_s": round(time.monotonic() - t0, 3),
                    **rss,
                }
            else:
                _, err = proc.communicate(timeout=15)
                results[f"{tb}TB"] = {
                    "status": "failed",
                    "devsz_mb": devsz_mb,
                    "rc": proc.returncode,
                    "error": err.strip()[-400:],
                }
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    return results


def run_self_test() -> int:
    # 1. Identical digests pass.
    d1 = sha256_bytes(normalize_trace_lines("a,b\n1,2\n"))
    d2 = sha256_bytes(normalize_trace_lines("a,b\n1,2\n\n"))
    verify_run_digests([d1, d2], golden_digest=d1)

    # 2. Planted fault: run-to-run mismatch must raise ValueError.
    bad = sha256_bytes(normalize_trace_lines("a,b\n1,3\n"))
    caught = False
    try:
        verify_run_digests([d1, bad])
    except ValueError:
        caught = True
    if not caught:
        print("self-test missed planted non-deterministic run", file=sys.stderr)
        return 1

    # 3. Planted fault: golden mismatch must raise ValueError.
    caught = False
    try:
        verify_run_digests([d1, d2], golden_digest=bad)
    except ValueError:
        caught = True
    if not caught:
        print("self-test missed planted golden mismatch", file=sys.stderr)
        return 1

    # 4. Synthetic workload generator parses cleanly via femu-trace2fio.py.
    t2f = runpy.run_path(str(Path(__file__).with_name("femu-trace2fio.py")))
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "w.csv"
        build_synthetic_trace(p)
        with p.open(encoding="ascii") as stream:
            parsed = t2f["parse_trace"](stream)
        if len(parsed) != 513 or parsed[-1].opcode != 0x00:
            print("self-test workload shape invalid", file=sys.stderr)
            return 1

    print("femu-baseline-verify: self-test ok (4 cases)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--qemu", type=Path, help="path to qemu-system-x86_64")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--save-golden", type=Path)
    ap.add_argument("--compare-golden", type=Path)
    ap.add_argument(
        "--rss-probe",
        action="store_true",
        help="probe sparse_maps=on realize RSS at 8, 32, and 100 TB",
    )
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.qemu:
        ap.error("--qemu is required unless --self-test is set")

    qemu = Path(os.path.abspath(args.qemu))
    if not qemu.is_file():
        print(f"missing binary: {qemu}", file=sys.stderr)
        return 2

    report = run_deterministic_corpus(qemu, args.runs)
    if args.compare_golden:
        golden = json.loads(args.compare_golden.read_text(encoding="utf-8"))
        verify_run_digests(
            [str(report["trace_sha256"]), str(report["trace_sha256"])],
            golden_digest=str(golden["trace_sha256"]),
        )
        if "checkpoint_sha256" in golden:
            verify_run_digests(
                [
                    str(report["checkpoint_sha256"]),
                    str(report["checkpoint_sha256"]),
                ],
                golden_digest=str(golden["checkpoint_sha256"]),
            )
    if args.rss_probe:
        report["rss_probe"] = probe_sparse_rss(qemu, [8, 32, 100])
    if args.save_golden:
        args.save_golden.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
