#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage a trusted local Linux build, runtime SBOM and unsigned build record."""

import argparse
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[3]
BINARY = "qemu-system-x86_64"
PC_FIRMWARE = (
    "bios-256k.bin", "bios.bin", "kvmvapic.bin", "linuxboot_dma.bin",
    "vgabios-stdvga.bin", "efi-virtio.rom", "efi-e1000.rom", "efi-e1000e.rom",
)


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def component(path, kind):
    return {"type": kind, "name": path.name,
            "hashes": [{"alg": "SHA-256", "content": digest(path)}]}


def runtime_libraries(binary):
    # Run ldd only on the local binary built by this checkout.
    paths = set()
    for line in output("env", "LC_ALL=C", "ldd", binary).splitlines():
        words = line.split("=>", 1)[-1].strip().rsplit(" (", 1)
        if words[0].startswith("linux-vdso"):
            continue
        path = Path(words[0])
        if not path.is_absolute() or not path.is_file():
            raise ValueError(f"unresolved library: {line}")
        paths.add(path)
    return [component(path, "library") for path in sorted(paths)]


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def stage_firmware(binary, revision):
    # QEMU relocates the configured data directory under qemu-bundle.
    # Discover it from the staged executable, including custom prefixes.
    root = binary.parent / "qemu-bundle"
    root.mkdir()
    paths = output(binary, "-L", "help").splitlines()
    if not paths:
        raise ValueError("no QEMU data directory")
    data = Path(paths[-1]).resolve()
    data.relative_to(root.resolve())
    data.mkdir(parents=True, exist_ok=True)
    files = {}
    for name in PC_FIRMWARE:
        path = data / name
        blob = subprocess.check_output(
            ["git", "cat-file", "blob", f"{revision}:pc-bios/{name}"], cwd=ROOT)
        path.write_bytes(blob)
        files[path] = hashlib.sha256(blob).hexdigest()

    # Check the relocated PC machine with no external -L argument before
    # publishing the manifest. No guest image or KVM device is required.
    commands = ("qmp_capabilities", "query-status", "quit")
    requests = "".join(json.dumps({"execute": cmd}) + "\n" for cmd in commands)
    proc = subprocess.run(
        [binary, "-nodefaults", "-display", "none", "-S", "-machine",
         "pc,accel=qtest", "-device", "femu,id=local,femu_mode=2,devsz_mb=64",
         "-qmp", "stdio"], input=requests, text=True, stdout=subprocess.PIPE,
        check=True, timeout=30, cwd=binary.parent)
    replies = [json.loads(line) for line in proc.stdout.splitlines()]
    results = [r["return"] for r in replies if "return" in r]
    if len(results) != 3 or results[1].get("status") != "prelaunch":
        raise ValueError("staged PC controller did not reach prelaunch")
    return files


def stage(build, dest, pc_firmware=False):
    config = (build / "config-host.mak").read_text().splitlines()
    if f"SRC_PATH={ROOT}" not in config:
        raise ValueError("build tree does not belong to this checkout")
    if output("git", "status", "--porcelain", "--untracked-files=no"):
        raise ValueError("commit tracked changes before staging a candidate")
    revision = output("git", "rev-parse", "HEAD")
    subprocess.run(["ninja", "-C", build, BINARY], check=True)
    info = build / "meson-info"

    def meson(name):
        return json.loads((info / f"intro-{name}.json").read_text())

    source = build / BINARY
    source_digest = digest(source)
    cmd = (build / "config.status").read_text().splitlines()[-1]
    if not cmd.startswith("exec ") or not cmd.endswith('"$@"'):
        raise ValueError("cannot recover configure command")
    record = {
        "revision": revision, "qemu_version": meson("projectinfo")["version"],
        "target": BINARY, "bytes": source.stat().st_size,
        "sha256": source_digest,
        "compiler": meson("compilers")["host"]["c"]["full_version"],
        "host": meson("machines")["host"],
        "configure_args": shlex.split(cmd)[2:-1],
        "ninja_version": output("ninja", "--version"),
        "scope": "unsigned local build, runtime shared libraries only",
    }
    if (revision != output("git", "rev-parse", "HEAD") or
            output("git", "status", "--porcelain", "--untracked-files=no")):
        raise ValueError("source changed during the build")
    # Reserve a fresh directory. A failed attempt never publishes SHA256SUMS.
    dest.mkdir(parents=True)
    dest = dest.resolve()
    binary = dest / BINARY
    shutil.copy2(source, binary)
    app = component(binary, "application")
    if (app["hashes"][0]["content"] != source_digest or
            binary.stat().st_size != record["bytes"]):
        raise ValueError("binary changed while staging")
    app["version"] = revision
    # $ORIGIN in a runtime search path follows the executable. Resolve the
    # staged copy so a build-tree-only dependency cannot silently disappear.
    firmware = stage_firmware(binary, revision) if pc_firmware else {}
    if firmware:
        record["scope"] = "unsigned local build, runtime libraries and PC ROMs"
        record["pc_firmware"] = {
            str(path.relative_to(dest)): value
            for path, value in firmware.items()
        }
    inventory = dest / "runtime.cdx.json"
    write_json(inventory, {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": app},
        "components": runtime_libraries(binary) + [
            component(path, "firmware") for path in firmware
        ],
    })
    record["runtime_sbom"] = {
        "name": inventory.name, "bytes": inventory.stat().st_size,
        "sha256": digest(inventory),
    }
    provenance = dest / "build.json"
    write_json(provenance, record)

    # Check the exact digests recorded above. Rehashing a changed binary
    # for the manifest would let it disagree with both provenance and SBOM.
    pending = dest / ".SHA256SUMS.pending"
    with pending.open("x", encoding="utf-8") as sums:
        sums.write(f"{source_digest}  {BINARY}\n")
        for path, value in firmware.items():
            sums.write(f"{value}  {path.relative_to(dest)}\n")
        sums.write(f"{record['runtime_sbom']['sha256']}  {inventory.name}\n")
        sums.write(f"{digest(provenance)}  {provenance.name}\n")
    subprocess.run(["sha256sum", "--check", pending.name], cwd=dest,
                   check=True)
    pending.rename(dest / "SHA256SUMS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="trusted build directory")
    parser.add_argument("dest", type=Path, help="new staging directory")
    parser.add_argument("--pc-firmware", action="store_true",
                        help="include PC ROMs and check a paused FEMU machine")
    args = parser.parse_args()
    try:
        stage(args.build.resolve(), args.dest.absolute(), args.pc_firmware)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
