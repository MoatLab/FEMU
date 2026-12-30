#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check a trusted local build and its staged PC firmware after relocation."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[3]
TOOL = ROOT / "hw/femu/scripts/release-artifacts.py"
BINARY = "qemu-system-x86_64"


def verify(path):
    subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=path, check=True)
    record = json.loads((path / "build.json").read_text())
    inventory = json.loads((path / "runtime.cdx.json").read_text())
    hashes = {c["name"]: c["hashes"][0]["content"]
              for c in inventory["components"] if c["type"] == "firmware"}
    expected = {}
    for name, checksum in record.get("pc_firmware", {}).items():
        rom = path / name
        if (rom.is_symlink() or
                hashlib.sha256(rom.read_bytes()).hexdigest() != checksum):
            raise RuntimeError(f"invalid staged ROM {rom}")
        expected[rom.name] = checksum
    if expected != hashes:
        raise RuntimeError("firmware inventory mismatch")
    return len(hashes)


def check(build):
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "stage"
        moved = Path(tmp) / "relocated candidate"
        cmd = [sys.executable, str(TOOL), build, str(stage)]
        subprocess.run(cmd + ["--pc-firmware"], check=True)
        stage.rename(moved)
        if verify(moved) != 8:
            raise RuntimeError("missing PC firmware")
        subprocess.run([str(moved / BINARY), "-S", "-display", "none",
                       "-nodefaults", "-machine", "pc,accel=qtest",
                       "-device", "femu,id=test,femu_mode=2,devsz_mb=64",
                       "-monitor", "stdio"], input="quit\n", text=True,
                       stdout=subprocess.PIPE, timeout=30, check=True)
        subprocess.run(cmd, check=True)
        if verify(stage) or (stage / "qemu-bundle").exists():
            raise RuntimeError("default staging unexpectedly added firmware")
        repeat = subprocess.run(cmd + ["--pc-firmware"], capture_output=True)
        if repeat.returncode == 0 or verify(stage):
            raise RuntimeError("staging replaced an existing candidate")
    print("release artifacts: defaults, relocation and existing target passed")


if __name__ == "__main__":
    check(sys.argv[1])
