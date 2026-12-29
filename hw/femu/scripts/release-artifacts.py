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

    binary = build / BINARY
    app = component(binary, "application")
    app["version"] = revision
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": app},
            "components": runtime_libraries(binary)}
    cmd = (build / "config.status").read_text().splitlines()[-1]
    if not cmd.startswith("exec ") or not cmd.endswith('"$@"'):
        raise ValueError("cannot recover configure command")
    record = {
        "revision": revision, "qemu_version": meson("projectinfo")["version"],
        "target": BINARY, "bytes": binary.stat().st_size,
        "sha256": app["hashes"][0]["content"],
        "compiler": meson("compilers")["host"]["c"]["full_version"],
        "host": meson("machines")["host"],
        "configure_args": shlex.split(cmd)[2:-1],
        "ninja_version": output("ninja", "--version"),
        "scope": "unsigned local build, runtime shared libraries only",
    }
    if (revision != output("git", "rev-parse", "HEAD") or
            output("git", "status", "--porcelain", "--untracked-files=no")):
        raise ValueError("source changed during the build")
    dest.mkdir(parents=True)
    shutil.copy2(binary, dest / BINARY)
    if digest(dest / BINARY) != record["sha256"]:
        raise ValueError("binary changed while staging")
    write_json(dest / "runtime.cdx.json", sbom)
    write_json(dest / "build.json", record)
    names = [BINARY, "runtime.cdx.json", "build.json"]
    with (dest / "SHA256SUMS").open("x", encoding="utf-8") as sums:
        for name in names:
            sums.write(f"{digest(dest / name)}  {name}\n")
    subprocess.run(["sha256sum", "--check", "SHA256SUMS"], cwd=dest,
                   check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="trusted local build directory")
    parser.add_argument("dest", type=Path, help="new staging directory")
    args = parser.parse_args()
    try:
        stage(args.build.resolve(), args.dest.absolute())
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
