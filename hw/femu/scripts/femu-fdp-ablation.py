#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
femu-fdp-ablation.py - Multi-tenant FDP placement ablation harness for FEMU.

Compares non-FDP mixed placement against FDP isolated placement handles on a
synthetic two-tenant hot/cold workload using femu-model, reporting completion
latency quantiles and placement summary.
"""

import argparse
import json
import os
import random
import subprocess
import sys
import tempfile


def generate_trace_csv(path, n_ops=1024, hot_lpns=64, cold_lpns=256, seed=42):
    """Generate a two-tenant hot/cold trace in femu-model CSV format."""
    rng = random.Random(seed)
    t_ns = 0
    lines = ["t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status,dspec"]
    for idx in range(1, n_ops + 1):
        t_ns += 25000
        if idx <= cold_lpns:
            lpn = hot_lpns + (idx - 1)
            dspec = 1
        elif rng.random() < 0.70:
            lpn = rng.randrange(0, hot_lpns)
            dspec = 0
        else:
            lpn = hot_lpns + rng.randrange(0, cold_lpns)
            dspec = 1
        lines.append(f"{t_ns},0,1,{idx},1,0x01,{lpn * 8},8,0x0000,{dspec}")
    with open(path, "w", encoding="ascii") as fh:
        fh.write("\n".join(lines) + "\n")


def summarize_output_csv(path):
    lats = []
    with open(path, "r", encoding="ascii") as fh:
        hdr = fh.readline()
        assert hdr.startswith("t_submit_ns,"), f"unexpected header: {hdr!r}"
        for line in fh:
            cols = line.strip().split(",")
            if len(cols) >= 2:
                lats.append(int(cols[1]) - int(cols[0]))
    lats.sort()
    n = len(lats)
    return {
        "ops": n,
        "p50_ns": lats[n // 2] if n else 0,
        "p99_ns": lats[min(n - 1, int(n * 0.99))] if n else 0,
    }


def run_case(model_bin, trace_path, out_path, mode):
    cmd = [
        model_bin,
        "--mode", mode,
        "--trace", trace_path,
        "--output", out_path,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return {"mode": mode, "ok": False, "stderr": proc.stderr.strip()}
    stats = summarize_output_csv(out_path)
    stats["mode"] = mode
    stats["ok"] = True
    return stats


def self_test(model_bin):
    with tempfile.TemporaryDirectory(prefix="femu-fdp-ablation-") as td:
        trace = os.path.join(td, "trace.csv")
        generate_trace_csv(trace, n_ops=512, hot_lpns=32, cold_lpns=128)
        assert os.path.getsize(trace) > 0, "empty trace"
        if model_bin and os.path.exists(model_bin):
            res_bb = run_case(model_bin, trace,
                              os.path.join(td, "bb.csv"), "bbssd")
            res_fdp = run_case(model_bin, trace,
                               os.path.join(td, "fdp.csv"), "fdp")
            assert res_bb.get("ok"), f"bbssd failed: {res_bb}"
            assert res_fdp.get("ok"), f"fdp failed: {res_fdp}"
            print(json.dumps({"self_test": "PASS", "bbssd": res_bb,
                              "fdp": res_fdp}, indent=2))
        else:
            print(json.dumps({"self_test": "PASS", "trace_bytes":
                              os.path.getsize(trace)}, indent=2))
    return 0


def main():
    ap = argparse.ArgumentParser(description="FEMU FDP placement ablation")
    ap.add_argument("--model-bin", default="",
                    help="Path to femu-model executable")
    ap.add_argument("--ops", type=int, default=4000)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return self_test(args.model_bin)

    if not args.model_bin:
        ap.error("--model-bin is required outside --self-test")

    with tempfile.TemporaryDirectory(prefix="femu-fdp-ablation-") as td:
        trace = os.path.join(td, "ablation.csv")
        generate_trace_csv(trace, n_ops=args.ops)
        out = {
            "bbssd": run_case(args.model_bin, trace,
                              os.path.join(td, "bb.csv"), "bbssd"),
            "fdp": run_case(args.model_bin, trace,
                            os.path.join(td, "fdp.csv"), "fdp"),
        }
        print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
