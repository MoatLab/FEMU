#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run paired campaigns on freshly booted, diskless Linux guests."""

import argparse
import gzip
import hashlib
import json
import math
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from run_campaigns import (CAMPAIGNS, QmpClient, build_manifest,
                           verify_level1, verify_level2, workload_errors)
from pyfemu.qmp import QmpError

SUPPORTED = {c.cid[:3]: c for c in CAMPAIGNS}


def build_initrd(out, busybox, bench):
    """Install only the benchmark, a static shell and its runtime libraries."""
    root = out / "root"
    for directory in ("bin", "proc", "dev", "sys", "tmp"):
        (root / directory).mkdir(parents=True)
    shutil.copy(busybox, root / "bin/busybox")
    (root / "bin/sh").symlink_to("busybox")
    shutil.copy(bench, root / "bin/femu-ai-bench")
    shutil.copy(HERE / "guest-init", root / "init")
    (root / "init").chmod(0o755)
    libs = subprocess.check_output(["ldd", bench], text=True)
    for line in libs.splitlines():
        name = line.split("=>")[-1].strip().split()[0]
        if name.startswith("/"):
            dest = root / name[1:]
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(name, dest)
        elif "not found" in line:
            raise ValueError(line)
    names = [str(f.relative_to(root)) for f in sorted(root.rglob("*"))]
    archive = subprocess.run(
        ["cpio", "--quiet", "-o", "-H", "newc", "-R", "0:0"],
        input=("\n".join(names) + "\n").encode(), cwd=root,
        stdout=subprocess.PIPE, check=True,
    )
    initrd = out / "guest.gz"
    initrd.write_bytes(gzip.compress(archive.stdout, compresslevel=1, mtime=0))
    return initrd


def wait_for(proc, serial, marker, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end and proc.poll() is None:
        text = serial.read_text(errors="replace")
        if marker in text:
            return text
        if "FAIL-FEMU" in text or "Kernel panic" in text:
            break
        time.sleep(0.1)
    raise RuntimeError(f"guest failed or timed out, see {serial}")


def reports(text, count):
    if "BEGIN-FEMU\n" not in text:
        raise ValueError("missing report marker")
    data = text.split("BEGIN-FEMU\n", 1)[1].split("END-FEMU")[0]
    decoder = json.JSONDecoder()
    out = []
    for _ in range(count):
        data = data.lstrip()
        report, offset = decoder.raw_decode(data)
        out.append(report)
        data = data[offset:]
    if data.strip():
        raise ValueError("unexpected guest output")
    return out


def metric_value(spec, workload, after):
    metrics = workload["metrics"]
    if spec.metric == "bytes_written":
        return workload["backend"]["bytes_written"]
    if spec.metric == "waf_data":
        counters = after["return"]["namespaces"][0]["counters"]
        if not counters["host-write-pages"]:
            raise ValueError("no measured host writes")
        return counters["waf-data"]
    for op in ("get", "put", "ssd_fetch"):
        if spec.metric.startswith(op + "_"):
            return metrics[op + "_lat"][spec.metric[len(op) + 1:]]
    return metrics[spec.metric]


def cxl_snapshot(qmp, path):
    keys = ("cache-hits", "cache-misses", "media-reads", "media-writes",
            "cca-commands", "cca-errors", "cca-pinned", "hbf-read-tiles",
            "hbf-write-tiles", "hbf-hbm-hits")
    return {key: qmp.cmd("qom-get", {"path": path, "property": key})["return"]
            for key in keys}


def verify_cxl(manifest, pin, hbf):
    errors = workload_errors(manifest)
    before = manifest["qmp_before"]
    after = manifest["qmp_after"]
    if after["cache-misses"] <= before["cache-misses"]:
        errors.append("no CXL misses")
    if after["cca-errors"] != before["cca-errors"]:
        errors.append("CCA command failed")
    if pin and manifest["workload"]["metrics"]["cca_pinned_experts"] != 24:
        errors.append("expected two pinned experts per layer")
    if pin != (after["cca-pinned"] > before["cca-pinned"]):
        errors.append("unexpected CCA pin state")
    if hbf != (after["hbf-read-tiles"] > before["hbf-read-tiles"]):
        errors.append("unexpected HBF flash activity")
    return not errors, errors


def power_cut(qmp, path, folder, protected):
    qmp.cmd("qom-set", {"path": path, "property": "simulate-power-loss",
                        "value": True})
    record = qmp.cmd("query-femu-events", {"path": path})["return"]
    (folder / "cut.json").write_text(json.dumps(record, indent=2))
    cuts = [r for r in record["faults"] if r["origin"] == "qmp"
            and r["phase"] == "apply" and r["action"] == "power-loss"]
    if (len(cuts) != 1 or record["dropped"] or record["overwritten"] or
            record["events"][0]["result"] != "done"):
        raise ValueError("missing slow-die or cut evidence")
    # A pending one-shot latch can mark the overall report partial.
    # Require explicit coverage of the direct write at LBA 0.
    lost = any(r["phase"] == "evidence" and r["cause"] == cuts[0]["id"]
               and r["kind"] == "rolled_back" and
               any(x["nsid"] == 1 and x["slba"] == 0 for x in r["r"])
               for r in record["faults"])
    if not protected and not lost:
        raise ValueError("missing rollback range for LBA 0")
    if not protected and not cuts[0]["rolled-back-pages"]:
        raise ValueError("no unprotected pages lost")
    if protected and (cuts[0]["rolled-back-pages"] or cuts[0]["truncated"]):
        raise ValueError("protected data lost")
    return record


def machine_args(devices, cxl):
    if cxl:
        return [
            "-machine", "q35,cxl=on,cxl-fmw.0.targets.0=cxl.0,"
            "cxl-fmw.0.size=256M",
            "-object", "memory-backend-ram,id=ram0,size=768M",
            "-numa", "node,nodeid=0,cpus=0-1,memdev=ram0",
            "-object", "memory-backend-ram,id=cxlmem,size=256M",
            "-device", "pxb-cxl,id=cxl.0,bus=pcie.0,bus_nr=52",
            "-device", "cxl-rp,id=rp0,bus=cxl.0,chassis=0,slot=0",
            "-device", devices[0] + ",bus=rp0,volatile-memdev=cxlmem",
        ]
    return ["-machine", "pc"] + [arg for d in devices for arg in ("-device", d)]


def run_arm(args, spec, arm, seed, initrd, hashes):
    folder = args.out / spec.cid / str(seed) / arm
    folder.mkdir(parents=True)
    devices = getattr(spec, arm + "_devices")
    cxl = devices[0].startswith("femu-cxl-ssd,")
    cut = spec.cid.startswith("C13_")
    treatment = arm == "treatment"
    count = len(devices) if cxl else sum(d.startswith("femu,") for d in devices)
    if cut:
        schedule = folder / "events"
        # Enable cut evidence with a command threshold beyond this workload.
        schedule.write_text("0 slow=0:0:500\n@write#1000000 power-loss\n")
        filename = str(schedule).replace(",", ",,")
        devices = [devices[0] + f",die_slow=on,events_file={filename}"]
    bench = list(spec.bench_args)
    idx = bench.index("--backend") + 1
    if bench[idx] == "nvme-fdp" and arm == "control":
        bench[idx] = "posix"
    if bench[idx] in ("posix", "io-uring"):
        bench.append("--o-direct")
    if "--cca-pin" in bench:
        if treatment:
            bench.extend(["--cca-dev", "mem0"])
        else:
            bench.remove("--cca-pin")
    bench.extend(["--seed", str(seed)])
    kernel_args = ["console=ttyS0", "panic=1", "femu.campaign=1",
                   "--", str(count), bench[idx], "yes" if cut else "no"] + bench
    serial = folder / "console"
    cmd = [str(args.qemu), "-S", "-nodefaults", "-no-reboot",
           "-display", "none", "-accel", args.accel,
           "-smp", "2", "-m", "768M", "-monitor", "none", "-serial", "stdio",
           "-kernel", str(args.kernel), "-initrd", str(initrd),
           "-append", " ".join(kernel_args)]
    cmd.extend(machine_args(devices, cxl))
    paths = ["/machine/peripheral/cxl0"] if cxl else [
        f"/machine/peripheral/femu{i}" for i in range(count)]

    def snapshot():
        if cxl:
            return [cxl_snapshot(qmp, paths[0])]
        return [qmp.cmd("query-femu", {"path": p}) for p in paths]

    with (tempfile.TemporaryDirectory() as tmp,
          (folder / "qemu.log").open("w") as log, serial.open("w") as uart):
        sock = tmp + "/qmp"
        channel = ["-qmp", f"unix:{sock},server=on,wait=off"]
        proc = subprocess.Popen(cmd + channel,
                                stdin=subprocess.PIPE, stdout=uart, stderr=log)
        qmp = None
        try:
            qmp = QmpClient(sock)
            qmp.cmd("cont")
            wait_for(proc, serial, "READY-FEMU", args.timeout)
            before = snapshot()
            proc.stdin.write(b"GO\n")
            proc.stdin.flush()
            text = wait_for(proc, serial, "END-FEMU", args.timeout)
            data = reports(text, count)
            after = snapshot()
            if cut:
                evidence = power_cut(qmp, paths[0], folder, treatment)
            qmp.cmd("quit")
        finally:
            proc.stdin.close()
            if qmp:
                qmp.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    values = []
    for i, workload in enumerate(data):
        manifest = build_manifest(spec.cid, str(ROOT), cmd, seed,
                                  before[i], after[i], workload)
        manifest.update(arm=arm, device=paths[i], inputs=hashes)
        if cut:
            manifest["events"] = evidence
        if cxl:
            manifest["snapshot_kind"] = "cxl-qom"
        output = folder / f"manifest-{i}.json"
        output.write_text(json.dumps(manifest, indent=2))
        if cxl:
            ok, errors = verify_cxl(manifest, "--cca-pin" in bench,
                                    "hbf=on" in devices[0])
        else:
            ok, errors = verify_level1(manifest)
        if "--reject-all" in bench and not workload["backend"]["zone_resets"]:
            raise ValueError("no zones reset")
        if (not ok or workload["seed"] != seed or
                workload["backend"]["kind"] != bench[idx]):
            raise ValueError(f"invalid workload in {folder} {errors}")
        value = metric_value(spec, workload, after[i])
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"invalid {spec.metric} in {folder}")
        values.append(value)
    return sum(values) / len(values)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--campaign", nargs="+", required=True, choices=SUPPORTED)
    ap.add_argument("--qemu", type=Path, required=True)
    ap.add_argument("--kernel", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--busybox", type=Path, default=Path("/usr/bin/busybox"))
    ap.add_argument("--bench", type=Path, default=HERE / "femu-ai-bench")
    ap.add_argument("--accel", choices=["kvm", "tcg"], default="kvm")
    ap.add_argument("--pairs", type=int, default=3)
    ap.add_argument("--seed", type=int, default=20261224)
    ap.add_argument("--timeout", type=int, default=120)
    args = ap.parse_args()
    if args.timeout <= 0 or len(set(args.campaign)) != len(args.campaign):
        ap.error("use a positive timeout and unique campaigns")
    if args.pairs < 3 or not 0 < args.seed <= 2**64 - args.pairs:
        ap.error("use at least three pairs with positive uint64 seeds")
    args.out = args.out.resolve()
    args.out.mkdir(parents=True)
    initrd = build_initrd(args.out, args.busybox, args.bench)
    hashes = {key: hashlib.sha256(path.read_bytes()).hexdigest()
              for key, path in (("kernel", args.kernel), ("qemu", args.qemu),
                                ("bench", args.bench), ("initrd", initrd))}
    errors = []
    for name in args.campaign:
        spec = SUPPORTED[name]
        runs = {"control": [], "treatment": []}
        try:
            for pair in range(args.pairs):
                seed = args.seed + pair
                for arm in list(runs)[::(-1 if pair % 2 else 1)]:
                    value = run_arm(args, spec, arm, seed, initrd, hashes)
                    runs[arm].append(value)
                    print(name, seed, arm, value, flush=True)
            passed, summary = verify_level2(runs["treatment"], runs["control"],
                                            spec.hypothesis, spec.equiv_band)
            summary.update(campaign=spec.cid, metric=spec.metric, samples=runs,
                           first_seed=args.seed, equiv_band=spec.equiv_band)
            (args.out / name).with_suffix(".json").write_text(
                json.dumps(summary, indent=2) + "\n")
            verdict = "supported" if passed else "not established"
            print(name, verdict, flush=True)
        except (OSError, RuntimeError, ValueError, KeyError, QmpError) as exc:
            errors.append(name)
            print(name, exc, flush=True)
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
