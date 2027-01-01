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


def stage(build, dest):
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
    binary = dest / BINARY
    shutil.copy2(source, binary)
    app = component(binary, "application")
    if (app["hashes"][0]["content"] != source_digest or
            binary.stat().st_size != record["bytes"]):
        raise ValueError("binary changed while staging")
    app["version"] = revision
    # $ORIGIN in a runtime search path follows the executable. Resolve the
    # staged copy so a build-tree-only dependency cannot silently disappear.
    inventory = dest / "runtime.cdx.json"
    write_json(inventory, {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": app},
        "components": runtime_libraries(binary),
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
        sums.write(f"{record['runtime_sbom']['sha256']}  {inventory.name}\n")
        sums.write(f"{digest(provenance)}  {provenance.name}\n")
    subprocess.run(["sha256sum", "--check", pending.name], cwd=dest,
                   check=True)
    pending.rename(dest / "SHA256SUMS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="trusted build directory")
    parser.add_argument("dest", type=Path, help="new staging directory")
    args = parser.parse_args()
    try:
        stage(args.build.resolve(), args.dest.absolute())
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
