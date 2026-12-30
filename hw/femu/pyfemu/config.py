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
from typing import Any, Dict, Iterator, List, Set, Tuple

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
    return parse_toml_profile(text, path)


def parse_toml_profile(text: str, path: Path) -> Dict[str, Any]:
    """Parse the same TOML snapshot used to compute the file digest."""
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


_BLOCK_SECTIONS = ("device", "geometry", "nand", "controller", "ftl",
                   "fabric", "zns", "plugin")
_CXL_SECTIONS = ("device", "cxl", "nand", "controller", "ftl")
_CXL_MODEL_NAMES = {
    "channels": "nchs", "luns-per-channel": "luns_per_ch",
    "blocks-per-plane": "blks_per_pl", "pages-per-block": "pgs_per_blk",
    "gc-threshold": "gc_thres_pcent",
    "gc-threshold-high": "gc_thres_pcent_high",
    "channel-ns": "ch_xfer_lat", "read-ns": "pg_rd_lat",
    "program-ns": "pg_wr_lat", "erase-ns": "blk_er_lat",
}


def _device_settings(
    prof: Dict[str, Any], cxl: bool
) -> Iterator[Tuple[str, str, Any]]:
    """Yield source and QOM property in the order overrides take effect."""
    for section in (_CXL_SECTIONS if cxl else _BLOCK_SECTIONS):
        for key, value in prof.get(section, {}).items():
            if section == "device":
                if key in ("type", "name", "description", "mem_size_mb", "id"):
                    continue
                if not cxl and key in ("mode", "femu_mode"):
                    continue
            name = key
            if section == "plugin":
                name = {"path": "policy_plugin",
                        "arg": "policy_plugin_arg"}.get(key, key)
            yield f"{section}.{key}", name, value


def compile_qemu_args(
    prof: Dict[str, Any], dev_id: str = "femu0"
) -> Tuple[str, List[str]]:
    """Compile a loaded profile dict into ``(device_type, qemu_argv)``."""
    dev = prof.get("device", {})
    dtype = dev.get("type", "femu")
    cxl = dtype == "femu-cxl-ssd"
    props: Dict[str, Any] = {"id": dev.get("id", dev_id)}
    if not cxl:
        if "femu_mode" in dev:
            props["femu_mode"] = dev["femu_mode"]
        else:
            props["mode"] = dev.get("mode", "bbssd")
    for _, name, value in _device_settings(prof, cxl):
        props[name] = value
    if cxl:
        kv = ",".join(f"{k}={_fmt_qemu_val(v)}" for k, v in props.items())
        return dtype, ["-device", f"femu-cxl-ssd,{kv}"]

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


def _model_switch(value: Any) -> bool:
    # Legacy INI values are strings, including "off" and "0".
    text = str(value).strip().lower()
    if text in ("1", "true", "on", "yes"):
        return True
    if text in ("0", "false", "off", "no"):
        return False
    raise ValueError(f"invalid boolean setting {value!r}")


def _model_size(value: Any) -> int:
    match = re.fullmatch(r"(\d+)([kKmMgGtT]?)(?:[iI]?[bB])?", str(value))
    if not match:
        raise ValueError(f"invalid byte size {value!r}")
    shift = {"": 0, "k": 10, "m": 20, "g": 30, "t": 40}
    return int(match[1]) << shift[match[2].lower()]


def model_projection(prof: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """Return model arguments and settings without a standalone equivalent."""
    dev = prof.get("device", {})
    cxl = dev.get("type") == "femu-cxl-ssd"
    mode = str(dev.get("femu_mode", dev.get("mode", "bbssd"))).lower()
    mode = {"1": "bbssd", "3": "znssd", "zns": "znssd"}.get(mode, mode)
    sub = prof.get("subsys") or prof.get("subsystem") or {}
    if cxl:
        mode = "bbssd"
    elif mode == "bbssd" and _model_switch(sub.get("fdp", False)):
        mode = "fdp"
    if mode not in ("bbssd", "fdp", "znssd"):
        raise ValueError(f"standalone model does not support mode {mode!r}")

    # Match QEMU's override order. Legacy INI flattens the sections into
    # device. Keep source names for diagnostics, including aliased keys.
    args = ["--mode", mode]
    props: Dict[str, Tuple[str, Any]] = {}
    sections = _CXL_SECTIONS if cxl else _BLOCK_SECTIONS
    for source, name, value in _device_settings(prof, cxl):
        if cxl:
            name = _CXL_MODEL_NAMES.get(name, name)
        props[name] = (source, value)
    if "mem_size_mb" in dev:
        props["mem_size_mb"] = ("device.mem_size_mb", dev["mem_size_mb"])
    if cxl and _model_switch(props.get("ftl", ("", True))[1]):
        args.append("--cxl-geometry")
        props.pop("ftl", None)
    if cxl and "blks_per_pl" in props and str(props["blks_per_pl"][1]) == "0":
        # A zero property requests automatic sizing on the CXL device.
        del props["blks_per_pl"]

    size = "mem_size_mb" if cxl and "mem_size_mb" in props else "devsz_mb"
    if size in props:
        args += ["--size-mb", str(props.pop(size)[1])]
    if "lba_index" in props:
        index = int(props.pop("lba_index")[1])
        if index not in (0, 3):
            raise ValueError("standalone lba_index must be 0 or 3")
        args += ["--block-size", str(512 << index)]

    if mode == "znssd":
        values = (
            "zns_num_ch", "zns_num_lun", "zns_num_plane", "zns_num_blk",
            "zns_chnls_per_zone", "zns_luns_per_zone", "zns_zone_order",
            "zns_num_wc", "zns_flash_type", "zns_pg_rd_lat", "zns_pg_wr_lat",
            "zns_blk_er_lat", "zns_cmd_addr_lat", "zns_pg_xfer_lat",
            "zns_status_lat",
            "zns_reset_cmd_ns", "zns_zone_cap", "zns_tsusp_ns",
        )
        switches = ("zns_page_types", "zns_lun_contention",
                    "zns_async_reset", "zns_wear_level", "zns_cross_zone_read",
                    "zns_reset_by_fill", "zns_rotate_planes", "zns_wl_align",
                    "zns_pe_suspend")
    else:
        if not cxl:
            # The block engine books explicit costs at submission and
            # completion. Per-opcode and per-unit fallbacks remain in
            # props and are reported as unsupported below.
            stage = props.pop("fw_stage", ("", "complete"))[1]
            if stage not in ("", "complete", "submit", "split"):
                raise ValueError("fw_stage must be complete, submit or split")
            submit = int(props.get("fw_submit_ns", ("", 0))[1])
            complete = int(props.get("fw_complete_ns", ("", 0))[1])
            if submit and stage in ("", "complete"):
                raise ValueError("fw_submit_ns needs fw_stage=submit or split")
            if "fw_cores" in props and not 1 <= int(props["fw_cores"][1]) <= 64:
                raise ValueError("fw_cores must be 1 to 64")
            if submit or complete:
                # QEMU defaults to one core. Zero disables the model pool.
                props.setdefault("fw_cores", ("controller.fw_cores", 1))
        values = (
            "secsz", "secs_per_pg", "nchs", "luns_per_ch", "pls_per_lun",
            "pgs_per_blk", "blks_per_pl", "pg_rd_lat", "pg_wr_lat",
            "blk_er_lat", "ch_xfer_lat", "cmd_addr_lat", "pg_xfer_lat",
            "status_lat", "prog_mode", "oneshot_prog_ns", "oneshot_latch_ns",
            "cell_pages", "gc_thres_pcent", "gc_thres_pcent_high", "gc_seed",
            "gc_policy", "buffer_size", "buffer_thres_pcent", "trim_lat_ns",
            "l2p_dram_ns", "dram_hit_ns", "dram_banks", "dram_mbps",
            "dram_row_bytes", "dram_trp_ns", "dram_trcd_ns", "dram_tcl_ns",
            "fw_cores", "fw_submit_ns", "fw_complete_ns", "policy_plugin",
            "policy_plugin_arg",
        )
        switches = ("onfi_bus_guards", "sparse_maps")
    for name in values:
        if name in props:
            _, value = props.pop(name)
            if name == "zns_zone_cap":
                value = _model_size(value)
            args += ["--" + name.replace("_", "-"), str(value)]
    for name in switches:
        if name in props and _model_switch(props.pop(name)[1]):
            args.append("--" + name.replace("_", "-"))

    ignored = [source for source, _ in props.values()]
    ignored.extend(key for key in prof
                   if key not in sections
                   and key not in ("subsys", "subsystem"))
    if cxl:
        ignored.append("device.type")
    if mode != "fdp" and _model_switch(sub.get("fdp", False)):
        ignored.append("subsys.fdp")
    fdp_flags = {
        "fdp.nrg": "--fdp-nrg", "fdp.nruh": "--fdp-nruhs",
        "fdp.nru": "--fdp-nru", "fdp.runs": "--fdp-runs",
    }
    if mode == "fdp" and "fdp.nru" not in sub:
        args += ["--fdp-nru", "128"]
    for key, value in sub.items():
        if key in ("id", "nqn", "fdp"):
            continue
        if mode == "fdp" and key in fdp_flags:
            if key == "fdp.runs":
                value = _model_size(value)
            args += [fdp_flags[key], str(value)]
        else:
            ignored.append("subsys." + key)
    return args, sorted(ignored)


def compile_model_args(prof: Dict[str, Any]) -> List[str]:
    """Compile a loaded profile dict into standalone femu-model flags."""
    return model_projection(prof)[0]


def profile_digest(prof: Dict[str, Any]) -> str:
    canon = json.dumps(prof, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()


def profile_registry(directory: Path) -> Dict[str, Any]:
    """Index TOML snapshots by file digest, independent of display names."""
    entries = {}
    for path in sorted(directory.glob("*.toml")):
        raw = path.read_bytes()
        prof = parse_toml_profile(raw.decode("utf-8"), path)
        dev = prof.get("device")
        if not isinstance(dev, dict):
            raise ValueError(f"{path}: expected a device section")
        sections = _BLOCK_SECTIONS + ("cxl", "subsys", "subsystem")
        for section in sections:
            if not isinstance(prof.get(section, {}), dict):
                raise ValueError(f"{path}: expected a table for {section}")
        name = dev.get("name", path.stem)
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"{path}: expected a profile name")
        key = "sha256:" + hashlib.sha256(raw).hexdigest()
        if key in entries:
            entries[key]["files"].append(path.name)
            continue
        dtype, _ = compile_qemu_args(prof)
        if dtype not in ("femu", "femu-cxl-ssd"):
            raise ValueError(f"{path}: unknown device type {dtype!r}")
        try:
            args, omitted = model_projection(prof)
            model = args[args.index("--mode") + 1]
        except ValueError as exc:
            # Keep QEMU-only modes visible alongside block models.
            model, omitted = None, [str(exc)]
        entries[key] = {
            "files": [path.name], "name": name, "device_type": dtype,
            "digest": profile_digest(prof), "toml_digest": key,
            "model_mode": model,
            "model_omissions": omitted,
        }
    if not entries:
        raise ValueError(f"{directory}: no TOML profiles")
    return {"schema": "femu.profile.registry.v1", "profiles": entries}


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
