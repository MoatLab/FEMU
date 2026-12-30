#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check that QEMU realizes the CI modes and exposes the requested values."""

import argparse
from pathlib import Path
import re
import subprocess
import sys

FEMU = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FEMU))
from pyfemu.qmp import run_qmp_stdio  # noqa: E402


def check(qemu, properties, timeout):
    mode = properties["femu_mode"]
    options = ",".join(f"{key}={value}" for key, value in properties.items())
    argv = [qemu, "-L", str(FEMU.parents[1] / "pc-bios"),
            "-device", f"femu,id=ssd,serial=test{mode},{options}",
            "-M", "accel=qtest", "-display", "none", "-qmp", "stdio"]
    commands = [{"execute": "query-status", "id": "status"}]
    for key in properties:
        commands.append({"execute": "qom-get", "id": key, "arguments": {
            "path": "/machine/peripheral/ssd", "property": key}})
    try:
        rc, replies, stderr = run_qmp_stdio(argv, commands, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{options}: timeout after {timeout}s") from exc

    if (rc or re.search(r"Sanitizer|runtime error:|Assertion.*failed", stderr)
            or len(replies) != len(commands)
            or replies[0].get("id") != "status"
            or replies[0].get("return", {}).get("running") is not True):
        raise RuntimeError(f"{options}: exit {rc}, QMP {replies}\n{stderr}")
    for key, reply in zip(properties, replies[1:]):
        value = reply.get("return")
        if (reply.get("id") != key or type(value) is not int
                or value != properties[key]):
            raise RuntimeError(f"{options}: unexpected {key} reply {reply}")
    print(f"PASS {options}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu")
    parser.add_argument("--geometry", action="store_true")
    parser.add_argument("--timeout", type=int, default=10)
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("timeout must be positive")
    if args.geometry:
        check(args.qemu, dict(femu_mode=1, devsz_mb=2048, secsz=512,
                              secs_per_pg=8, pgs_per_blk=256), args.timeout)
        return
    for mode in range(6):
        properties = dict(femu_mode=mode, devsz_mb=1024)
        if mode == 4:
            properties["fdm_size"] = 64
        check(args.qemu, properties, args.timeout)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError) as exc:
        sys.exit(str(exc))
