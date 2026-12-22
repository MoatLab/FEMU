#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
femu-kv-workload.py - LLM KV-cache prefill/decode trace generator & SLA tool.

Generates multi-turn KV-cache offload traces (sequential prefill writes +
latency-sensitive decode reads with shared prefix blocks) in femu-model CSV
format, replays them against femu-model when provided, and evaluates TTFT/TPOT
SLA compliance.
"""

import argparse
import json
import os
import random
import subprocess
import sys
import tempfile


def generate_kv_trace_csv(path, sessions=8, turns=4, block_kb=4,
                          prefix_blocks=4, turn_blocks=4, seed=7):
    """Emit a deterministic LLM KV-cache prefill/decode trace in CSV format."""
    rng = random.Random(seed)
    nlb_cnt = (block_kb * 1024) // 512
    nlb_field = nlb_cnt - 1
    t_ns = 0
    rows = []

    for b in range(prefix_blocks):
        t_ns += 15000
        rows.append((t_ns, 0x01, b * nlb_cnt, nlb_field))

    next_blk = prefix_blocks
    sess_blocks = {s: [] for s in range(sessions)}

    for _turn in range(turns):
        for s in range(sessions):
            for _ in range(turn_blocks):
                t_ns += 20000
                rows.append((t_ns, 0x01, next_blk * nlb_cnt, nlb_field))
                sess_blocks[s].append(next_blk)
                next_blk += 1
            t_ns += 5000
            pblk = rng.randrange(0, prefix_blocks)
            rows.append((t_ns, 0x02, pblk * nlb_cnt, nlb_field))
            for blk in rng.sample(sess_blocks[s],
                                  min(2, len(sess_blocks[s]))):
                t_ns += 5000
                rows.append((t_ns, 0x02, blk * nlb_cnt, nlb_field))

    lines = ["t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status,dspec"]
    for idx, (ts, op, slba, nlb) in enumerate(rows, 1):
        lines.append(f"{ts},0,1,{idx},1,0x{op:02x},{slba},{nlb},0x0000,0")
    with open(path, "w", encoding="ascii") as fh:
        fh.write("\n".join(lines) + "\n")
    return {
        "total_ops": len(rows),
        "prefill_writes": sum(1 for r in rows if r[1] == 0x01),
        "decode_reads": sum(1 for r in rows if r[1] == 0x02),
        "footprint_mb": round((next_blk * block_kb) / 1024.0, 2),
    }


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


def evaluate_sla(summary, ttft_budget_ms=50.0, tpot_budget_ms=5.0):
    p99_ns = summary.get("p99_ns", 0)
    ttft_ms = (p99_ns / 1e6) * 4.0
    tpot_ms = p99_ns / 1e6
    return {
        "ttft_est_ms": round(ttft_ms, 3),
        "tpot_est_ms": round(tpot_ms, 3),
        "ttft_sla_pass": ttft_ms <= ttft_budget_ms,
        "tpot_sla_pass": tpot_ms <= tpot_budget_ms,
    }


def main():
    ap = argparse.ArgumentParser(description="FEMU LLM KV-cache workload tool")
    ap.add_argument("--model-bin", default="")
    ap.add_argument("--sessions", type=int, default=8)
    ap.add_argument("--turns", type=int, default=4)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="femu-kv-wl-") as td:
        trace = os.path.join(td, "kv.csv")
        out_csv = os.path.join(td, "kv-out.csv")
        meta = generate_kv_trace_csv(trace, sessions=args.sessions,
                                     turns=args.turns)
        out = {"trace": meta}
        if args.model_bin and os.path.exists(args.model_bin):
            proc = subprocess.run(
                [args.model_bin, "--mode", "bbssd", "--trace", trace,
                 "--output", out_csv],
                capture_output=True, text=True, check=False,
            )
            if proc.returncode != 0:
                print(proc.stderr, file=sys.stderr)
                return 1
            model_res = summarize_output_csv(out_csv)
            out["model"] = model_res
            out["sla"] = evaluate_sla(model_res)
        if args.self_test:
            assert meta["prefill_writes"] > 0 and meta["decode_reads"] > 0
            out["self_test"] = "PASS"
        print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
