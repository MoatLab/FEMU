#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check standalone replay, checkpoint compatibility and synthetic zoning."""

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def run(binary, reads, count, lba):
    raw = subprocess.check_output([
        binary, "--mode", "znssd", "--bench-ops", str(count),
        "--mix-read-pct", str(reads), "--seed", "42",
        "--block-size", str(lba), "--depth", "8",
    ], timeout=30)
    row = json.loads(raw)
    if (row["commands"] != count or
            row["read_ops"] + row["write_ops"] != count):
        raise RuntimeError(f"missing ZNS operations: {row}")
    return row


def replay_checks(binary):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "commands.csv"
        image = Path(tmp) / "state"

        def submit(rows, *args, reject=None):
            path.write_text("\n".join(rows) + "\n", encoding="ascii")
            proc = subprocess.run([binary, "--mode", "bbssd", "--trace",
                                   str(path), *args], capture_output=True,
                                  text=True, timeout=30)
            if reject:
                if proc.returncode != 2 or reject not in proc.stderr:
                    raise RuntimeError((proc.returncode, proc.stderr))
                return None
            proc.check_returncode()
            return json.loads(proc.stdout)

        write = "0,,1,1,1,1,0,8,0"
        zero = "1,,1,2,1,8,0,8,0"
        submit([write, "1,,1,2,2,2,0,8,0"], reject="single valid namespace")
        submit(["0,,1,1,1,5,0,8,0"], "--payload-mode", "bytes",
               reject="comparison bytes")
        submit([write], "--payload-mode", "bytes", "--save-checkpoint",
               str(image), reject="requires write data")
        submit([zero], reject="deac column")
        output = Path(tmp) / "replay.csv"
        for start in (2**64 - 6, 2**63 - 1):
            submit([str(start) + write[1:]], "--output", str(output),
                   "--save-checkpoint", str(image), reject="timestamp overflow")
            if output.exists() or image.exists():
                raise RuntimeError("overflow published replay artifacts")
        assigned = submit([zero + ",,1,0"], "--mapping-digest")
        removed = submit([zero + ",,0,1"], "--mapping-digest")
        if (assigned["failed_commands"] or removed["failed_commands"] or
                assigned["mapping_digest"] == removed["mapping_digest"] or
                assigned["run_host_write_pages"] != 1 or
                removed["run_host_write_pages"] != 0):
            raise RuntimeError((assigned, removed))

        saved = submit([write], "--buffer-size", "16",
                       "--save-checkpoint", str(image))
        loaded = submit(["2,,1,3,4294967295,0,,,0"], "--buffer-size", "16",
                        "--from-checkpoint", str(image))
        if (saved["run_nand_write_pages"] or
                saved["checkpoint_nand_write_pages"] != 1 or
                loaded["run_host_write_pages"] or
                loaded["host_write_pages"] != 1 or loaded["failed_commands"]):
            raise RuntimeError((saved, loaded))


def check_failed_save(base, image, options):
    """An interrupted replacement must leave a usable checkpoint."""
    if not sys.platform.startswith("linux"):
        return

    import resource
    import signal

    def limit_file_size():
        # Deliver EFBIG to the writer so its error path can clean up.
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (1024, 1024))

    def digest():
        result = hashlib.sha256()
        with image.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                result.update(chunk)
        return result.digest()

    files = set(image.parent.iterdir())
    before = digest()
    proc = subprocess.run([*base, "--save-checkpoint", image, *options],
                          capture_output=True, text=True, timeout=30,
                          preexec_fn=limit_file_size)
    if proc.returncode != 1 or "save checkpoint failed" not in proc.stderr:
        raise RuntimeError((image, proc.returncode, proc.stderr))
    if files != set(image.parent.iterdir()) or digest() != before:
        raise RuntimeError(
            f"failed save changed checkpoint or left files: {image}")


def checkpoint_checks(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        trace = root / "trace.csv"
        legacy = root / "legacy"
        checked = root / "checked"
        candidate = root / "candidate"
        output = root / "result.csv"
        base = [binary, "--mode", "bbssd", "--size-mb", "4",
                "--payload-mode", "bytes", "--mapping-digest",
                "--trace", str(trace)]

        def invoke(*args, reject=False):
            proc = subprocess.run([*base, *args], capture_output=True,
                                  text=True, timeout=30)
            if reject:
                if (proc.returncode != 1 or "load checkpoint failed" not in
                        proc.stderr or output.exists()):
                    raise RuntimeError((args, proc.returncode, proc.stderr))
                return None
            proc.check_returncode()
            return json.loads(proc.stdout)

        # Write Zeroes with DEAC clear allocates a real page without a
        # synthetic payload. The two native versions share the same body.
        trace.write_text("0,,1,1,1,8,0,8,0,,1,0\n", encoding="ascii")
        invoke("--save-checkpoint", legacy)
        saved = invoke("--save-checkpoint", checked, "--checked-checkpoint")
        trace.write_text("1,,1,2,1,2,0,8,0\n", encoding="ascii")
        original = checked.read_bytes()
        body_size = legacy.stat().st_size
        strict = ["--checked-checkpoint"]
        check_failed_save(base, legacy, [])
        check_failed_save(base, checked, strict)
        for image, options in ((legacy, []), (checked, []), (checked, strict)):
            loaded = invoke("--from-checkpoint", image, *options)
            if (loaded["failed_commands"] or loaded["host_write_pages"] != 1
                    or loaded["mapping_digest"] != saved["mapping_digest"]):
                raise RuntimeError(loaded)
        invoke("--from-checkpoint", legacy, *strict, "--output", output,
               reject=True)
        invoke("--from-checkpoint", checked, "--buffer-size", "17",
               "--output", output, reject=True)

        # Older checked images ended in configuration identity and checksum
        # immediately after the native body, before wear records existed.
        old = original[:body_size] + original[-64:-32]
        candidate.write_bytes(old + hashlib.sha256(old).digest())
        loaded = invoke("--from-checkpoint", candidate, *strict)
        if loaded["mapping_digest"] != saved["mapping_digest"]:
            raise RuntimeError(loaded)

        for offset in (0, body_size - 1, body_size, -64, -1):
            corrupt = bytearray(original)
            corrupt[offset] ^= 1
            candidate.write_bytes(corrupt)
            invoke("--from-checkpoint", candidate, "--output", output,
                   reject=True)
        for malformed in (original[:-1], original + b"x"):
            candidate.write_bytes(malformed)
            invoke("--from-checkpoint", candidate, *strict,
                   "--output", output, reject=True)
        if checked.read_bytes() != original:
            raise RuntimeError("checkpoint changed during restore")


def main(binary):
    replay_checks(binary)
    checkpoint_checks(binary)
    # The default 256 MiB namespace fits exactly 65536 4 KiB appends.
    for lba in (512, 4096):
        full = run(binary, 0, 65536, lba)
        if full["read_ops"] or full["reset_ops"] or full["page_overruns"]:
            raise RuntimeError(f"premature reset: {full}")
        wrapped = run(binary, 0, 65537, lba)
        if wrapped["read_ops"] or not wrapped["reset_ops"]:
            raise RuntimeError(f"no reset on wrap: {wrapped}")
        reads = run(binary, 100, 1000, lba)
        if (reads["write_ops"] or reads["reset_ops"] or
                reads["mapped_read_pages"]):
            raise RuntimeError(f"read-only workload wrote data: {reads}")
        mixed = run(binary, 75, 1000, lba)
        if not mixed["read_ops"] or not mixed["write_ops"]:
            raise RuntimeError(f"missing workload mix: {mixed}")
    print("ZNS synthetic read, append, mix and reset checks passed")


if __name__ == "__main__":
    main(sys.argv[1])
