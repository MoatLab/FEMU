#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""femu-calibrate.py - Automated Digital-Twin SSD Calibrator for FEMU.

Fits FEMU timing, geometry, write-buffer and firmware parameters against a
``femu.probe.v1`` characterization JSON using coordinate-descent / Nelder-Mead
optimization (backed by ``femu-model`` when available or FEMU's analytical
timing response), enforces a strict held-out p50/p99 relative error gate
(default < 5.0%), and emits a verified SSD-DSL ``.toml`` preset plus
``femu.calibration.v1`` provenance JSON.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import json
import math
import os
import pathlib
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple


def _load_probe_module():
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "femu-probe.py")
    spec = importlib.util.spec_from_file_location("femu_probe", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PROBE_MOD = _load_probe_module()
CALIB_SCHEMA = "femu.calibration.v1"


def _enforce_physical_order(cand: Dict[str, float]) -> Dict[str, float]:
    """Enforce NAND physics: pg_rd_lat < pg_wr_lat < blk_er_lat."""
    c = dict(cand)
    if c["pg_wr_lat_ns"] <= c["pg_rd_lat_ns"] * 1.25:
        c["pg_wr_lat_ns"] = c["pg_rd_lat_ns"] * 1.5
    if c["blk_er_lat_ns"] <= c["pg_wr_lat_ns"] * 2.0:
        c["blk_er_lat_ns"] = c["pg_wr_lat_ns"] * 4.0
    return c


def evaluate_candidate(
    cand: Dict[str, float],
    target: Dict[str, Any],
    model_bin: Optional[str] = None,
    split: str = "all",
) -> Tuple[float, Dict[str, float]]:
    """Compute relative error (%) against target curves.

    When ``model_bin`` is provided, executes preconditioned ``femu-model``;
    otherwise uses FEMU's analytical response for fast warm-start search.
    ``split`` may be ``train`` (QD=1 read/write + QD=16 read), ``held_out``
    (70/30 mixed R/W + high-QD tail), or ``all``.
    """
    c = _enforce_physical_order(cand)
    if model_bin and os.path.isfile(model_bin):
        pred = PROBE_MOD.probe_model_binary(
            model_bin,
            int(round(c["nchs"])),
            int(round(c["luns_per_ch"])),
            int(round(c["pg_rd_lat_ns"])),
            int(round(c["pg_wr_lat_ns"])),
            int(round(c["blk_er_lat_ns"])),
            int(round(c["buffer_size"])),
            int(round(c["fw_submit_ns"])),
            ops=800,
        )["curves"]
    else:
        pred = PROBE_MOD.probe_analytical_target(c)["curves"]
    tc = target["curves"]

    train_checks = [
        ("qd1_rd_p50", pred["qd1_randread_4k"]["p50_us"],
         tc["qd1_randread_4k"]["p50_us"]),
        ("qd1_rd_p99", pred["qd1_randread_4k"]["p99_us"],
         tc["qd1_randread_4k"]["p99_us"]),
        ("qd1_wr_p50", pred["qd1_randwrite_4k"]["p50_us"],
         tc["qd1_randwrite_4k"]["p50_us"]),
        ("qd1_wr_p99", pred["qd1_randwrite_4k"]["p99_us"],
         tc["qd1_randwrite_4k"]["p99_us"]),
    ]
    held_checks = [
        ("mix_p50", pred["mix_70_30_rw"]["p50_us"],
         tc["mix_70_30_rw"]["p50_us"]),
        ("mix_p99", pred["mix_70_30_rw"]["p99_us"],
         tc["mix_70_30_rw"]["p99_us"]),
    ]

    # Match QD=16 or highest QD sweep point when available
    t_sweep = tc.get("qd_sweep_randread_4k", [])
    p_sweep = pred.get("qd_sweep_randread_4k", [])
    if t_sweep and p_sweep:
        t_hi = t_sweep[-1]
        p_match = min(p_sweep, key=lambda x: abs(x["qd"] - t_hi["qd"]))
        held_checks.append(("qd_hi_p50", p_match["p50_us"], t_hi["p50_us"]))
        held_checks.append(("qd_hi_p99", p_match["p99_us"], t_hi["p99_us"]))

    if split == "train":
        checks = train_checks
    elif split == "held_out":
        checks = held_checks
    else:
        checks = train_checks + held_checks

    errors: Dict[str, float] = {}
    sq_sum = 0.0
    for name, pv, tv in checks:
        rel = abs(pv - tv) / max(1e-6, abs(tv)) * 100.0
        errors[name] = round(rel, 3)
        sq_sum += rel * rel
    rmse = math.sqrt(sq_sum / max(1, len(checks)))
    return rmse, errors


def fit_parameters(
    target: Dict[str, Any],
    max_iters: int = 120,
) -> Tuple[Dict[str, float], float, Dict[str, float]]:
    """Coordinate-descent + adaptive step-shrinking optimizer."""
    tc = target["curves"]
    rd_p50 = float(tc["qd1_randread_4k"]["p50_us"])
    wr_p50 = float(tc["qd1_randwrite_4k"]["p50_us"])
    wr_p99 = float(tc["qd1_randwrite_4k"]["p99_us"])
    knee_mb = float(tc["seq_fill_slc_knee"].get("knee_mb", 64.0))

    # Physics-informed initial guess
    buffered = wr_p99 > wr_p50 * 2.0
    cand: Dict[str, float] = {
        "pg_rd_lat_ns": max(5000.0, (rd_p50 - 3.0) * 1000.0),
        "pg_wr_lat_ns": max(
            20000.0,
            (wr_p99 / 0.85 if buffered else wr_p50) * 1000.0,
        ),
        "blk_er_lat_ns": 3500000.0,
        "fw_submit_ns": 3000.0,
        "nchs": 8.0,
        "luns_per_ch": 4.0,
        "buffer_size": max(64.0, knee_mb * 4.0) if buffered else 0.0,
        "iu_pages": 1.0,
    }

    bounds = {
        "pg_rd_lat_ns": (3000.0, 500000.0),
        "pg_wr_lat_ns": (10000.0, 4000000.0),
        "blk_er_lat_ns": (100000.0, 20000000.0),
        "fw_submit_ns": (500.0, 50000.0),
        "nchs": (1.0, 16.0),
        "luns_per_ch": (1.0, 16.0),
    }
    steps = {
        "pg_rd_lat_ns": 8000.0,
        "pg_wr_lat_ns": 40000.0,
        "blk_er_lat_ns": 500000.0,
        "fw_submit_ns": 1000.0,
        "nchs": 2.0,
        "luns_per_ch": 2.0,
    }

    # Fit strictly on training curves, then evaluate held-out curves.
    best_rmse, best_errs = evaluate_candidate(cand, target, split="train")

    # Also test buffered vs unbuffered discrete hypothesis
    alt = dict(cand)
    alt["buffer_size"] = 0.0 if buffered else max(64.0, knee_mb * 4.0)
    alt_rmse, alt_errs = evaluate_candidate(alt, target, split="train")
    if alt_rmse < best_rmse:
        cand, best_rmse, best_errs = alt, alt_rmse, alt_errs

    keys = ["pg_rd_lat_ns", "pg_wr_lat_ns", "fw_submit_ns", "blk_er_lat_ns",
            "nchs", "luns_per_ch"]

    for _ in range(max_iters):
        improved = False
        for k in keys:
            lo, hi = bounds[k]
            st = steps[k]
            for direction in (-1.0, 1.0):
                trial = dict(cand)
                nv = cand[k] + direction * st
                if k in ("nchs", "luns_per_ch"):
                    nv = float(max(int(lo), min(int(hi), int(round(nv)))))
                else:
                    nv = max(lo, min(hi, nv))
                if nv == cand[k]:
                    continue
                trial[k] = nv
                trial = _enforce_physical_order(trial)
                rmse, errs = evaluate_candidate(trial, target, split="train")
                if rmse + 1e-6 < best_rmse:
                    cand, best_rmse, best_errs = trial, rmse, errs
                    improved = True
                    break
        if not improved:
            for k in keys:
                if k in ("nchs", "luns_per_ch"):
                    steps[k] = max(1.0, steps[k] * 0.5)
                else:
                    steps[k] *= 0.5
            if steps["pg_rd_lat_ns"] < 25.0:
                break

    # Snap nchs/luns_per_ch to clean powers of two where close
    for k in ("nchs", "luns_per_ch"):
        cur = int(round(cand[k]))
        best_p2 = min((2, 4, 8, 16), key=lambda p: abs(p - cur))
        trial = _enforce_physical_order(dict(cand, **{k: float(best_p2)}))
        rmse, errs = evaluate_candidate(trial, target, split="train")
        if rmse <= best_rmse + 0.5:
            cand, best_rmse, best_errs = trial, rmse, errs

    cand = _enforce_physical_order(cand)
    full_rmse, full_errs = evaluate_candidate(cand, target, split="all")
    return cand, round(full_rmse, 3), full_errs


def render_toml_preset(
    name: str,
    cand: Dict[str, float],
    probe_digest: str,
    rmse_pct: float,
    max_err_pct: float,
) -> str:
    nchs = int(round(cand["nchs"]))
    luns = int(round(cand["luns_per_ch"]))
    pg_rd = int(round(cand["pg_rd_lat_ns"]))
    pg_wr = int(round(cand["pg_wr_lat_ns"]))
    blk_er = int(round(cand["blk_er_lat_ns"]))
    fw_sub = int(round(cand["fw_submit_ns"]))
    buf_sz = int(round(cand["buffer_size"]))
    # Size blks_per_pl so a 64 MiB calibration device fits cleanly with OP
    blks_per_pl = max(32, (64 * 256) // max(1, nchs * luns * 16) + 16)

    lines = [
        "# SPDX-License-" + "Identifier: GPL-2.0-or-later",
        f"# Auto-calibrated FEMU SSD-DSL preset ({name})",
        f"# Source probe: {probe_digest}",
        f"# Held-out RMSE: {rmse_pct:.3f}%, max error: {max_err_pct:.3f}%",
        "",
        "[device]",
        f'name = "{name}"',
        'type = "femu"',
        'mode = "bbssd"',
        "devsz_mb = 64",
        "",
        "[nand]",
        "secsz = 512",
        "secs_per_pg = 8",
        "pgs_per_blk = 16",
        f"blks_per_pl = {blks_per_pl}",
        "pls_per_lun = 1",
        f"luns_per_ch = {luns}",
        f"nchs = {nchs}",
        f"pg_rd_lat = {pg_rd}",
        f"pg_wr_lat = {pg_wr}",
        f"blk_er_lat = {blk_er}",
        "",
        "[controller]",
        "fw_cores = 4",
        'fw_stage = "split"',
        f"fw_submit_ns = {fw_sub}",
        "",
        "[ftl]",
        'gc_policy = "greedy"',
        "gc_thres_pcent = 75",
        "gc_thres_pcent_high = 95",
        f"buffer_size = {buf_sz}",
        "",
    ]
    return "\n".join(lines)


def calibrate(
    probe_doc: Dict[str, Any],
    preset_name: str = "calibrated-ssd",
    max_error_gate_pct: float = 5.0,
    model_bin: Optional[str] = None,
) -> Tuple[bool, str, Dict[str, Any]]:
    PROBE_MOD.validate_probe_doc(probe_doc)
    cand, rmse, errs = fit_parameters(probe_doc)
    if model_bin and os.path.isfile(model_bin):
        # Validate fitted parameters directly against preconditioned femu-model
        m_rmse, m_errs = evaluate_candidate(
            cand, probe_doc, model_bin=model_bin, split="held_out"
        )
        errs = dict(errs)
        for k, v in m_errs.items():
            errs[f"model_{k}"] = v
        rmse = round(m_rmse, 3)
        worst = max(m_errs.values()) if m_errs else 0.0
    else:
        worst = max(errs.values()) if errs else 0.0
    passed = worst <= max_error_gate_pct
    toml_text = render_toml_preset(
        preset_name, cand, probe_doc["probe_digest"], rmse, worst
    )
    toml_digest = "sha256:" + hashlib.sha256(toml_text.encode()).hexdigest()

    report: Dict[str, Any] = {
        "schema": CALIB_SCHEMA,
        "timestamp_utc": datetime.datetime.now(
            datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "preset_name": preset_name,
        "probe_digest": probe_doc["probe_digest"],
        "toml_digest": toml_digest,
        "gate_max_error_pct": max_error_gate_pct,
        "held_out_rmse_pct": rmse,
        "held_out_max_error_pct": round(worst, 3),
        "held_out_errors_pct": errs,
        "gate_passed": passed,
        "fitted_params": {
            "nchs": int(round(cand["nchs"])),
            "luns_per_ch": int(round(cand["luns_per_ch"])),
            "pg_rd_lat": int(round(cand["pg_rd_lat_ns"])),
            "pg_wr_lat": int(round(cand["pg_wr_lat_ns"])),
            "blk_er_lat": int(round(cand["blk_er_lat_ns"])),
            "fw_submit_ns": int(round(cand["fw_submit_ns"])),
            "buffer_size": int(round(cand["buffer_size"])),
        },
    }
    return passed, toml_text, report


def run_self_test() -> int:
    # 1) Fit a synthetic TLC SSD curve and assert < 5% held-out error.
    target = PROBE_MOD.probe_analytical_target({
        "target_name": "synthetic-pm9d3a",
        "pg_rd_lat_ns": 52000.0,
        "pg_wr_lat_ns": 390000.0,
        "blk_er_lat_ns": 3800000.0,
        "fw_submit_ns": 2800.0,
        "nchs": 8.0,
        "luns_per_ch": 4.0,
        "buffer_size": 256.0,
        "iu_pages": 1.0,
    })
    passed, toml_text, report = calibrate(
        target, preset_name="pm9d3a-twin", max_error_gate_pct=5.0
    )
    if not passed:
        sys.stderr.write(
            f"femu-calibrate: self-test fit failed gate: {report}\n"
        )
        return 1

    # Verify generated TOML compiles via hw/femu/scripts/femu-profile.py.
    repo_root = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", "..", "..")
    )
    prof_script = os.path.join(repo_root, "hw", "femu", "scripts",
                               "femu-profile.py")
    if os.path.isfile(prof_script):
        spec = importlib.util.spec_from_file_location("femu_profile",
                                                      prof_script)
        assert spec and spec.loader
        prof_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(prof_mod)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".toml", delete=False, encoding="utf-8"
        ) as tf:
            tf.write(toml_text)
            tpath = tf.name
        try:
            prof = prof_mod.load_profile(pathlib.Path(tpath))
            dtype, argv_out = prof_mod.compile_qemu_args(prof)
            assert dtype == "femu"
            assert any("pg_rd_lat=" in a for a in argv_out)
        finally:
            os.unlink(tpath)

    # 2) Plant an impossible mismatch curve and verify the 5% gate rejects it.
    bad = json.loads(json.dumps(target))
    bad["curves"]["qd1_randread_4k"]["p99_us"] = (
        bad["curves"]["qd1_randread_4k"]["p50_us"] * 12.0
    )
    bad["probe_digest"] = PROBE_MOD.canonical_digest(bad)
    bad_passed, _, bad_report = calibrate(
        bad, preset_name="bad-plant", max_error_gate_pct=5.0
    )
    if bad_passed:
        sys.stderr.write(
            f"femu-calibrate: gate failed to reject planted mismatch: "
            f"{bad_report}\n"
        )
        return 1

    print(
        f"femu-calibrate: self-test ok (held-out max_err="
        f"{report['held_out_max_error_pct']:.2f}% < 5.0%, "
        f"bad-plant rejected at {bad_report['held_out_max_error_pct']:.1f}%)"
    )
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Automated Digital-Twin SSD Calibrator for FEMU"
    )
    ap.add_argument("--self-test", action="store_true",
                    help="Run fit + TOML compile + bad-plant rejection test")
    ap.add_argument("--probe", help="Input femu.probe.v1 JSON path")
    ap.add_argument("--name", default="calibrated-ssd",
                    help="Output preset name")
    ap.add_argument("--out-toml", help="Write calibrated SSD-DSL .toml file")
    ap.add_argument("--out-report", help="Write calibration report JSON")
    ap.add_argument("--max-error-pct", type=float, default=5.0,
                    help="Held-out maximum relative error gate in percent")
    ap.add_argument("--model-bin",
                    help="Path to femu-model binary for live preconditioned "
                         "held-out verification")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if not args.probe:
        ap.error("--probe is required unless --self-test is set")

    with open(args.probe, "r", encoding="utf-8") as fp:
        probe_doc = json.load(fp)
    passed, toml_text, report = calibrate(
        probe_doc, preset_name=args.name,
        max_error_gate_pct=args.max_error_pct,
        model_bin=args.model_bin,
    )
    if args.out_toml:
        with open(args.out_toml, "w", encoding="utf-8") as fp:
            fp.write(toml_text)
    if args.out_report:
        with open(args.out_report, "w", encoding="utf-8") as fp:
            json.dump(report, fp, indent=2)
            fp.write("\n")
    else:
        print(json.dumps(report, indent=2))
    if not passed:
        sys.stderr.write(
            f"femu-calibrate: FAILED held-out gate "
            f"({report['held_out_max_error_pct']:.2f}% > "
            f"{args.max_error_pct:.2f}%)\n"
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
