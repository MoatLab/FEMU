#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Unified SSD-DSL (.toml/.json) and legacy .conf compiler for FEMU.

Compiles structured SSD profiles ([device], [nand], [controller], [ftl],
[fabric], [zns], [cxl], [subsys], [plugin]) or legacy INI `.conf` files
(with `include =`, `[subsys]` FDP wiring, and `mode =` expansion) into
validated QEMU `-device` arguments or standalone `femu-model` CLI flags.
"""

import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None  # type: ignore[assignment]

if __package__:
    from .qmp import run_qmp_stdio
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from pyfemu.qmp import run_qmp_stdio

MODE_MAP = {
    "ocssd": 0,
    "bbssd": 1,
    "nossd": 2,
    "znssd": 3,
    "zns": 3,
    "csd": 4,
    "kvssd": 5,
    "kv": 5,
}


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


def _parse_conf_file(
    path: Path,
    dev: Dict[str, Any],
    subsys: Dict[str, Any],
    seen: Set[Path],
) -> None:
    canon = path.resolve()
    if canon in seen:
        raise ValueError(f"include cycle: {path}")
    seen.add(canon)
    section = "device"
    try:
        for lineno, raw in enumerate(
            canon.read_text(encoding="utf-8").splitlines(), 1
        ):
            line = raw.split("#", 1)[0].split(";", 1)[0].strip()
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                sec = line[1:-1].strip().lower()
                section = (
                    "subsys" if sec in ("subsys", "subsystem") else "device"
                )
                continue
            if "=" not in line:
                raise ValueError(f"{path}:{lineno}: not a 'key = value' line")
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if not k:
                raise ValueError(f"{path}:{lineno}: empty key")
            if not v:
                continue
            if k == "include":
                target = Path(v) if os.path.isabs(v) else canon.parent / v
                _parse_conf_file(target, dev, subsys, seen)
                continue
            if section == "subsys":
                subsys[k] = v
            else:
                dev[k] = v
    finally:
        seen.remove(canon)


def _load_conf(path: Path) -> Dict[str, Any]:
    dev: Dict[str, Any] = {}
    subsys: Dict[str, Any] = {}
    _parse_conf_file(path, dev, subsys, set())
    if "mode" in dev and "femu_mode" in dev:
        raise ValueError(f"{path}: set either 'mode' or 'femu_mode', not both")
    if "mode" in dev:
        m = str(dev["mode"]).lower()
        if m not in MODE_MAP:
            raise ValueError(f"{path}: unknown mode {dev['mode']!r}")
        dev["mode"] = m
    prof: Dict[str, Any] = {"device": dev}
    if subsys:
        prof["subsys"] = subsys
    return prof


def load_profile(path: Path) -> Dict[str, Any]:
    """Load a `.toml`, `.json`, or legacy `.conf` FEMU SSD profile."""
    suffix = path.suffix.lower()
    if suffix in (".conf", ".ini"):
        return _load_conf(path)
    text = path.read_text(encoding="utf-8")
    if suffix == ".json":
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
    """Compile a loaded profile dict into ``(device_type, qemu_argv)``."""
    dev = prof.get("device", {})
    dtype = dev.get("type", "femu")
    props: Dict[str, Any] = {}

    if dtype == "femu-cxl-ssd":
        props["id"] = dev.get("id", dev_id)
        for sec in ("device", "cxl", "nand", "controller", "ftl"):
            for k, v in prof.get(sec, {}).items():
                if sec == "device" and k in (
                    "type",
                    "name",
                    "description",
                    "mem_size_mb",
                    "id",
                ):
                    continue
                props[k] = v
        kv = ",".join(f"{k}={_fmt_qemu_val(v)}" for k, v in props.items())
        return dtype, ["-device", f"femu-cxl-ssd,{kv}"]

    props["id"] = dev.get("id", dev_id)
    if "femu_mode" in dev:
        props["femu_mode"] = dev["femu_mode"]
    else:
        props["mode"] = dev.get("mode", "bbssd")

    for k, v in dev.items():
        if k in ("type", "name", "description", "mem_size_mb", "id",
                 "mode", "femu_mode"):
            continue
        props[k] = v

    for sec in ("geometry", "nand", "controller", "ftl", "fabric", "zns",
                "plugin"):
        for k, v in prof.get(sec, {}).items():
            if sec == "plugin" and k == "path":
                props["policy_plugin"] = v
            elif sec == "plugin" and k == "arg":
                props["policy_plugin_arg"] = v
            else:
                props[k] = v

    argv: List[str] = []
    subsys = prof.get("subsys") or prof.get("subsystem")
    if isinstance(subsys, dict) and subsys:
        sub_id = str(subsys.get("id", "femu-subsys-0"))
        sub_props: Dict[str, Any] = {"id": sub_id}
        if "nqn" not in subsys:
            sub_props["nqn"] = "subsys0"
        for k, v in subsys.items():
            if k == "id":
                continue
            sub_props[k] = v
        sub_kv = ",".join(
            f"{k}={_fmt_qemu_val(v)}" for k, v in sub_props.items()
        )
        argv.extend(["-device", f"femu-subsys,{sub_kv}"])
        if "subsys" not in props:
            props["subsys"] = sub_id

    kv = ",".join(f"{k}={_fmt_qemu_val(v)}" for k, v in props.items())
    argv.extend(["-device", f"femu,{kv}"])
    return dtype, argv


def compile_model_args(prof: Dict[str, Any]) -> List[str]:
    """Compile a loaded profile dict into standalone ``femu-model`` flags."""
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
    """Validate that QEMU realizes the compiled device cleanly."""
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
        # Cap devsz_mb to 512 MiB during realization checks so large presets
        # do not require multi-GiB RAM allocations.
        patched = [
            re.sub(
                r"devsz_mb=([0-9]+)",
                lambda m: (
                    "devsz_mb=512" if int(m.group(1)) > 512 else m.group(0)
                ),
                a,
            )
            for a in dev_args
        ]
        cmd = [
            qemu, "-M", "q35", "-display", "none", "-nodefaults",
            "-qtest", "/dev/null", "-S",
            *patched,
            "-qmp", "stdio",
        ]
    rc, replies, stderr = run_qmp_stdio(
        cmd, [{"execute": "query-status"}], timeout=30.0
    )
    if rc != 0 or len(replies) != 1 or "error" in replies[0]:
        raise RuntimeError(
            f"{prof_path.name}: QEMU realize failed (rc={rc}): "
            f"{stderr.strip()}"
        )


def _self_test() -> int:
    femu_dir = Path(__file__).resolve().parents[1]
    tomls = sorted((femu_dir / "profiles").glob("*.toml"))
    confs = sorted((femu_dir / "scripts" / "configs").glob("*.conf"))
    assert len(tomls) >= 6, f"expected >=6 toml presets, got {len(tomls)}"
    assert len(confs) >= 10, f"expected >=10 legacy confs, got {len(confs)}"
    for p in tomls + confs:
        prof = load_profile(p)
        dtype, qargs = compile_qemu_args(prof)
        dig = profile_digest(prof)
        assert qargs and dig.startswith("sha256:"), p.name
        if p.name == "fdp.conf":
            joined = " ".join(qargs)
            assert "-device femu-subsys," in joined, joined
            assert "subsys=femu-subsys-0" in joined, joined
        if p.name == "heterogeneous.conf":
            joined = " ".join(qargs)
            assert "namespace_modes=bbssd,,znssd,,nossd" in joined, joined
    print(
        f"pyfemu.config: self-test ok ({len(tomls)} toml, {len(confs)} conf)"
    )
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(_self_test())
    print(
        "Usage: python3 hw/femu/pyfemu/config.py --self-test",
        file=sys.stderr,
    )
    sys.exit(2)
