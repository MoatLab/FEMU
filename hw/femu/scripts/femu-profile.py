#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Declarative SSD-DSL (.toml/.json) compiler for FEMU and femu-model.

Compiles a structured SSD description ([device], [nand], [controller], [ftl],
[fabric], [zns], [cxl], [plugin]) into validated QEMU `-device` arguments or
standalone `femu-model` CLI flags. Uses only the Python 3 standard library
(works on Python 3.10+ without external TOML dependencies).
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None  # type: ignore[assignment]


def _strip_toml_comment(line: str) -> str:
    in_str = False
    esc = False
    out = []
    for ch in line:
        if esc:
            out.append(ch)
            esc = False
            continue
        if ch == "\\" and in_str:
            out.append(ch)
            esc = True
            continue
        if ch == '"':
            in_str = not in_str
            out.append(ch)
            continue
        if ch == "#" and not in_str:
            break
        out.append(ch)
    return "".join(out).strip()


def _parse_toml_scalar(raw: str) -> Any:
    raw = raw.strip()
    if raw == "true":
        return True
    if raw == "false":
        return False
    if raw.startswith('"') and raw.endswith('"'):
        return json.loads(raw)
    if raw.startswith("'") and raw.endswith("'"):
        return raw[1:-1]
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return [_parse_toml_scalar(tok) for tok in inner.split(",")]
    clean = raw.replace("_", "")
    if re.match(r"^[+-]?0x[0-9a-fA-F]+$", clean):
        return int(clean, 16)
    if re.match(r"^[+-]?\d+$", clean):
        return int(clean)
    if re.match(r"^[+-]?\d+\.\d+([eE][+-]?\d+)?$", clean):
        return float(clean)
    raise ValueError(f"unsupported TOML value: {raw!r}")


def load_profile(path: Path) -> Dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        return json.loads(text)
    if tomllib is not None:
        return tomllib.loads(text)
    data: Dict[str, Any] = {}
    cur: Dict[str, Any] = data
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = _strip_toml_comment(raw_line)
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            if not re.match(r"^[a-zA-Z0-9_.-]+$", sec):
                raise ValueError(f"{path}:{lineno}: bad section [{sec}]")
            cur = data.setdefault(sec, {})
            continue
        if "=" not in line:
            raise ValueError(f"{path}:{lineno}: expected key = value")
        k, v = line.split("=", 1)
        cur[k.strip()] = _parse_toml_scalar(v)
    return data


def _fmt_qemu_val(v: Any) -> str:
    if isinstance(v, bool):
        return "on" if v else "off"
    return str(v).replace(",", ",,")


def compile_qemu_args(
    prof: Dict[str, Any], dev_id: str = "femu0"
) -> Tuple[str, List[str]]:
    dev = prof.get("device", {})
    dtype = dev.get("type", "femu")
    props: Dict[str, Any] = {}

    if dtype == "femu-cxl-ssd":
        props["id"] = dev_id
        for sec in ("device", "cxl", "nand", "controller", "ftl"):
            for k, v in prof.get(sec, {}).items():
                if sec == "device" and k in (
                    "type", "name", "description", "mem_size_mb"
                ):
                    continue
                props[k] = v
        kv = ",".join(f"{k}={_fmt_qemu_val(v)}" for k, v in props.items())
        return dtype, ["-device", f"femu-cxl-ssd,{kv}"]

    props["id"] = dev_id
    mode = dev.get("mode", "bbssd")
    props["mode"] = mode
    if "devsz_mb" in dev:
        props["devsz_mb"] = dev["devsz_mb"]
    if "lba_index" in dev:
        props["lba_index"] = dev["lba_index"]

    for sec in ("nand", "controller", "ftl", "fabric", "zns", "plugin"):
        for k, v in prof.get(sec, {}).items():
            if sec == "plugin" and k == "path":
                props["policy_plugin"] = v
            elif sec == "plugin" and k == "arg":
                props["policy_plugin_arg"] = v
            else:
                props[k] = v

    kv = ",".join(f"{k}={_fmt_qemu_val(v)}" for k, v in props.items())
    return dtype, ["-device", f"femu,{kv}"]


def compile_model_args(prof: Dict[str, Any]) -> List[str]:
    dev = prof.get("device", {})
    mode = dev.get("mode", "bbssd")
    if dev.get("type", "femu") == "femu-cxl-ssd":
        mode = "bbssd"
    args = ["--mode", str(mode)]
    if "devsz_mb" in dev:
        args += ["--size-mb", str(dev["devsz_mb"])]
    nand = prof.get("nand", {})
    ftl = prof.get("ftl", {})
    ctrl = prof.get("controller", {})
    zns = prof.get("zns", {})
    plug = prof.get("plugin", {})

    mapping = [
        (nand, "nchs", "--nchs"),
        (nand, "luns_per_ch", "--luns-per-ch"),
        (nand, "pls_per_lun", "--pls-per-lun"),
        (nand, "pgs_per_blk", "--pgs-per-blk"),
        (nand, "blks_per_pl", "--blks-per-pl"),
        (nand, "pg_rd_lat", "--pg-rd-lat"),
        (nand, "pg_wr_lat", "--pg-wr-lat"),
        (nand, "blk_er_lat", "--blk-er-lat"),
        (nand, "prog_mode", "--prog-mode"),
        (nand, "oneshot_prog_ns", "--oneshot-prog-ns"),
        (nand, "oneshot_latch_ns", "--oneshot-latch-ns"),
        (nand, "cell_pages", "--cell-pages"),
        (ftl, "gc_thres_pcent", "--gc-thres-pcent"),
        (ftl, "gc_thres_pcent_high", "--gc-thres-pcent-high"),
        (ftl, "gc_policy", "--gc-policy"),
        (ftl, "buffer_size", "--buffer-size"),
        (ctrl, "dram_banks", "--dram-banks"),
        (ctrl, "dram_mbps", "--dram-mbps"),
        (ctrl, "fw_cores", "--fw-cores"),
        (ctrl, "fw_submit_ns", "--fw-submit-ns"),
        (ctrl, "fw_complete_ns", "--fw-complete-ns"),
        (zns, "zns_num_ch", "--zns-num-ch"),
        (zns, "zns_num_lun", "--zns-num-lun"),
        (zns, "zns_num_plane", "--zns-num-plane"),
        (zns, "zns_num_blk", "--zns-num-blk"),
        (zns, "zns_flash_type", "--zns-flash-type"),
        (zns, "zns_pg_rd_lat", "--zns-pg-rd-lat"),
        (zns, "zns_pg_wr_lat", "--zns-pg-wr-lat"),
        (zns, "zns_blk_er_lat", "--zns-blk-er-lat"),
        (plug, "path", "--policy-plugin"),
        (plug, "arg", "--policy-plugin-arg"),
    ]
    for sec, key, flag in mapping:
        if key in sec:
            args += [flag, str(sec[key])]
    if nand.get("onfi_bus_guards"):
        args.append("--onfi-bus-guards")
    if zns.get("zns_async_reset"):
        args.append("--zns-async-reset")
    if zns.get("zns_wear_level"):
        args.append("--zns-wear-level")
    return args


def profile_digest(prof: Dict[str, Any]) -> str:
    canon = json.dumps(prof, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()


def verify_qemu_realize(
    qemu: str, prof_path: Path, prof: Dict[str, Any]
) -> None:
    dtype, dev_args = compile_qemu_args(prof, dev_id="dsl0")
    if dtype == "femu-cxl-ssd":
        mem_mb = prof.get("device", {}).get("mem_size_mb", 64)
        cmd = [
            qemu, "-M", "q35,cxl=on", "-display", "none", "-nodefaults",
            "-qtest", "/dev/null", "-S",
            "-object", f"memory-backend-ram,id=cxlmem0,size={mem_mb}M",
            "-device", "pxb-cxl,bus_nr=12,bus=pcie.0,id=cxl.0",
            "-device", "cxl-rp,port=0,bus=cxl.0,id=rp0,chassis=0,slot=2",
            "-device", f"{dev_args[1]},bus=rp0,volatile-memdev=cxlmem0",
            "-qmp", "stdio",
        ]
    else:
        cmd = [
            qemu, "-M", "q35", "-display", "none", "-nodefaults",
            "-qtest", "/dev/null", "-S",
            *dev_args,
            "-qmp", "stdio",
        ]
    qmp_in = '{"execute":"qmp_capabilities"}\n{"execute":"quit"}\n'
    res = subprocess.run(
        cmd,
        input=qmp_in,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"{prof_path.name}: QEMU realize failed (rc={res.returncode}): "
            f"{res.stderr.strip()}"
        )


def run_self_test(qemu: str = "") -> int:
    prof_dir = Path(__file__).resolve().parents[1] / "profiles"
    tomls = sorted(prof_dir.glob("*.toml"))
    if len(tomls) < 6:
        print(f"femu-profile: expected >=6 presets, got {len(tomls)}",
              file=sys.stderr)
        return 1
    for p in tomls:
        prof = load_profile(p)
        dtype, qargs = compile_qemu_args(prof)
        margs = compile_model_args(prof)
        dig = profile_digest(prof)
        if not qargs or not margs or not dig.startswith("sha256:"):
            print(f"femu-profile: invalid compile for {p.name}",
                  file=sys.stderr)
            return 1
        if qemu:
            verify_qemu_realize(qemu, p, prof)
        print(f"  ok  {p.name:32s}  {dtype:13s}  {dig[:22]}...")
    print(f"femu-profile: self-test ok ({len(tomls)} presets)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("profile", nargs="?", help="path to .toml or .json preset")
    ap.add_argument("--target", choices=("qemu", "femu-model", "json"),
                    default="qemu")
    ap.add_argument("--id", default="femu0", help="QEMU device id")
    ap.add_argument("--qemu", default="",
                    help="QEMU binary to validate realization against")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test(args.qemu)
    if not args.profile:
        ap.error("profile path required (or use --self-test)")
    p = Path(args.profile)
    prof = load_profile(p)
    if args.qemu:
        verify_qemu_realize(args.qemu, p, prof)
    if args.target == "qemu":
        _, qargs = compile_qemu_args(prof, dev_id=args.id)
        print(" ".join(qargs))
    elif args.target == "femu-model":
        print(" ".join(compile_model_args(prof)))
    else:
        dtype, qargs = compile_qemu_args(prof, dev_id=args.id)
        print(json.dumps({
            "profile": os.path.basename(args.profile),
            "device_type": dtype,
            "digest": profile_digest(prof),
            "qemu_args": qargs,
            "model_args": compile_model_args(prof),
        }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
