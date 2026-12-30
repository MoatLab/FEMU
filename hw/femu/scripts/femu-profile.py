#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Declarative SSD-DSL (.toml/.json/.conf) compiler for FEMU and femu-model.

Thin CLI wrapper around ``hw/femu/pyfemu/config.py``.
"""

import argparse
import hashlib
import json
import os
import shlex
import sys
from pathlib import Path

_FEMU_DIR = Path(__file__).resolve().parents[1]
if str(_FEMU_DIR) not in sys.path:
    sys.path.insert(0, str(_FEMU_DIR))

from pyfemu.config import (  # noqa: E402
    compile_model_args,
    compile_qemu_args,
    load_profile,
    model_projection,
    parse_toml_profile,
    profile_digest,
    profile_registry,
    verify_qemu_realize,
)


def run_self_test(qemu: str = "") -> int:
    for stage in ("submit", "split", "complete"):
        ctrl = {"fw_stage": stage, "fw_complete_ns": 23}
        if stage != "complete":
            ctrl["fw_submit_ns"] = 17
        args, ignored = model_projection({"controller": ctrl})
        if ignored or args[args.index("--fw-cores") + 1] != "1":
            raise AssertionError((stage, args, ignored))
        for key, value in ctrl.items():
            if key != "fw_stage":
                flag = "--" + key.replace("_", "-")
                if args[args.index(flag) + 1] != str(value):
                    raise AssertionError((stage, args))
    for ctrl in ({"fw_cores": 0}, {"fw_cores": 65}, {"fw_stage": "bad"},
                 {"fw_submit_ns": 1}):
        try:
            model_projection({"controller": ctrl})
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid firmware timing {ctrl}")
    _, ignored = model_projection({"controller": {"fw_stage": "split",
                                                   "fw_read_ns": 17}})
    if ignored != ["controller.fw_read_ns"]:
        raise AssertionError(ignored)
    prof_dir = _FEMU_DIR / "profiles"
    tomls = sorted(prof_dir.glob("*.toml"))
    confs = sorted((_FEMU_DIR / "scripts" / "configs").glob("*.conf"))
    if len(tomls) < 6:
        print(f"femu-profile: expected >=6 presets, got {len(tomls)}",
              file=sys.stderr)
        return 1
    registry = profile_registry(prof_dir)["profiles"]
    for p in tomls:
        prof = load_profile(p)
        dtype, qargs = compile_qemu_args(prof)
        margs = compile_model_args(prof)
        dig = profile_digest(prof)
        key = "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
        entry = registry[key]
        if entry["digest"] != dig or p.name not in entry["files"]:
            raise AssertionError(f"registry mismatch for {p.name}")
        if not qargs or not margs or not dig.startswith("sha256:"):
            print(f"femu-profile: invalid compile for {p.name}",
                  file=sys.stderr)
            return 1
        if qemu:
            verify_qemu_realize(qemu, p, prof)
        print(f"  ok  {p.name:32s}  {dtype:13s}  {dig[:22]}...")
    for p in confs:
        prof = load_profile(p)
        dtype, qargs = compile_qemu_args(prof)
        if not qargs:
            print(f"femu-profile: invalid compile for {p.name}",
                  file=sys.stderr)
            return 1
    print(f"femu-profile: self-test ok ({len(tomls)} toml, {len(confs)} conf)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "profile", nargs="?", help="path to .toml, .json, or .conf preset"
    )
    ap.add_argument("--target", choices=("qemu", "femu-model", "json"),
                    default="qemu")
    ap.add_argument("--strict-model", action="store_true",
                    help="reject settings outside the standalone model")
    ap.add_argument("--registry", type=Path, metavar="DIR",
                    help="Index a directory of TOML presets as JSON")
    ap.add_argument("--id", default="femu0", help="QEMU device id")
    ap.add_argument("--qemu", default="",
                    help="QEMU binary to validate realization against")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test(args.qemu)
    if args.registry:
        if args.profile or args.strict_model or args.qemu:
            ap.error("--registry takes a directory alone")
        try:
            print(json.dumps(profile_registry(args.registry), indent=2))
        except (OSError, TypeError, ValueError, KeyError) as exc:
            ap.error(str(exc))
        return 0
    if not args.profile:
        ap.error("profile path required (or use --self-test)")
    p = Path(args.profile)
    evidence = {}
    if p.suffix.lower() == ".toml" and args.target == "json":
        raw = p.read_bytes()
        evidence["toml_digest"] = "sha256:" + hashlib.sha256(raw).hexdigest()
        prof = parse_toml_profile(raw.decode("utf-8"), p)
    else:
        prof = load_profile(p)
    if args.qemu:
        verify_qemu_realize(args.qemu, p, prof)
    if args.target == "qemu":
        if args.strict_model:
            ap.error("--strict-model requires --target femu-model or json")
        _, qargs = compile_qemu_args(prof, dev_id=args.id)
        print(shlex.join(qargs))
        return 0
    try:
        model_args, ignored = model_projection(prof)
    except (TypeError, ValueError) as exc:
        if args.target != "json" or args.strict_model:
            ap.error(str(exc))
        model_args, ignored = [], [str(exc)]
    if ignored:
        msg = "settings omitted from standalone model: " + ", ".join(ignored)
        if args.strict_model:
            ap.error(msg)
        if args.target == "femu-model":
            print("femu-profile: " + msg, file=sys.stderr)
    if args.target == "femu-model":
        print(shlex.join(model_args))
    else:
        dtype, qargs = compile_qemu_args(prof, dev_id=args.id)
        print(json.dumps({
            "profile": os.path.basename(args.profile),
            "device_type": dtype,
            "digest": profile_digest(prof),
            **evidence,
            "qemu_args": qargs,
            "model_args": model_args,
            "model_omissions": ignored,
        }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
