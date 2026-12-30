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

        def submit(rows, *args, reject=None, exit_code=2):
            path.write_text("\n".join(rows) + "\n", encoding="ascii")
            proc = subprocess.run([binary, "--mode", "bbssd", "--trace",
                                   str(path), *args], capture_output=True,
                                  text=True, timeout=30)
            if reject:
                if proc.returncode != exit_code or reject not in proc.stderr:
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
        # The later unmapped read finishes first. The unused queue slots
        # and the input time origin must not affect the simulated duration.
        timing = submit(["9000,,1,1,1,1,0,8,0", "9001,,1,2,1,2,512,8,0"],
                        "--depth", "4", "--output", str(output))
        rows = output.read_text(encoding="ascii").splitlines()[1:]
        first, last = [list(map(int, r.split(",")[:2])) for r in rows]
        if (first[1] <= last[1] or
                timing["simulated_elapsed_ns"] != first[1] - first[0]):
            raise RuntimeError((rows, timing))
        # Preserve base-0 input, decimal flags, blank fields and full
        # integer widths when normalizing mixed trace versions.
        submit([
            "010,18446744073709551615,4294967295,4294967295,1,0x01,"
            "0,010,0xffff,,01,00",
            "12,,1,0,1,0x00,,,",
            "15,,1,1,1,0x02,18446744073709551615,4294967295,0",
        ], "--output", str(output), "--extended-trace")
        emitted = output.read_text(encoding="ascii").splitlines()[1:]
        if (len(emitted) != 3 or not emitted[0].startswith("8,") or
                [line.split(",", 2)[2] for line in emitted] != [
                    "4294967295,4294967295,1,0x01,0,8,0x0000,,1,0",
                    "1,0,1,0x00,,,0x0000,,0,0",
                    "1,1,1,0x02,18446744073709551615,4294967295,0x0080,,0,0",
                ]):
            raise RuntimeError(emitted)
        for invalid in ("18446744073709551616" + write[1:],
                        "08" + write[1:], "1x" + write[1:],
                        "1,,1,4294967296,1,1,0,8,0",
                        "1,,1,1,1,256,0,8,0", "1,,1,1,1,1,0,,0",
                        "1,,1,1,1,1,,8,0", write[:-1] + "65536",
                        write + ",65536", write + ",,",
                        write + ",,0x1", write + ",,0,1",
                        write + ",,0,0,"):
            submit([invalid], reject="malformed trace", exit_code=1)

        # At 2:1 a page fills half a container. Flush seals that tail.
        # FUA must also seal its own page in a separate container.
        for extra, flush_extra in (("", ""), (",0", ","), (",0,0", ",,0")):
            opts = ["--compress-ratio", "2", "--output", str(output),
                    "--size-mb", "2", "--nchs", "2", "--luns-per-ch", "2",
                    "--pgs-per-blk", "16", "--blks-per-pl", "16"]
            if extra:
                opts.append("--extended-trace")
            tail = "1,,1,2,1,1,8,8,0"
            cases = [([], 0, 2048), ([tail + extra], 1, 0),
                     (["1,,1,2,1,0,,,0" + flush_extra], 1, 0)]
            if extra == ",0,0":
                cases.append(([tail + ",0,1"], 2, 0))
            for suffix, packed, pending in cases:
                rows = [write + extra] + suffix
                for attempt in range(2):
                    stats = submit(rows, *opts)
                    emitted = output.read_text(encoding="ascii").splitlines()
                    if (stats["failed_commands"] or
                            stats["packed_write_pages"] != packed or
                            stats["pending_packed_bytes"] != pending or
                            (attempt and emitted != rows)):
                        raise RuntimeError((rows, emitted, stats))
                    if not attempt:
                        fields = [r.split(",")[9:] for r in emitted[1:]]
                        if fields != [r.split(",")[9:] for r in rows]:
                            raise RuntimeError((rows, emitted))
                    rows = emitted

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


def profile_checks(binary):
    """Compare structured and flattened settings through the public CLI."""
    script = Path(__file__).resolve().parents[1] / "scripts" / "femu-profile.py"
    with tempfile.TemporaryDirectory() as tmp:
        legacy = Path(tmp) / "legacy.conf"
        structured = Path(tmp) / "structured.json"

        def compile_profile(path, strict=True):
            args = [sys.executable, str(script), str(path), "--target", "json"]
            if strict:
                args.append("--strict-model")
            return subprocess.run(args, capture_output=True, text=True,
                                  timeout=30)

        preset = Path(tmp) / "drive.toml"
        parsed = []
        for ending in (b"\n", b"\r\n"):
            raw = ending.join([b"[controller]", b'fw_stage = "split"',
                               b"fw_submit_ns = 1000", b""])
            preset.write_bytes(raw)
            proc = compile_profile(preset)
            proc.check_returncode()
            result = json.loads(proc.stdout)
            expected = "sha256:" + hashlib.sha256(raw).hexdigest()
            if result["toml_digest"] != expected:
                raise RuntimeError(result)
            parsed.append(result["digest"])
        if parsed[0] != parsed[1]:
            raise RuntimeError("line endings changed parsed profile digest")

        # An unmapped read isolates the firmware submission cost. QEMU
        # defaults to one core, but a zero-core engine skips the booking.
        trace = Path(tmp) / "read.csv"
        trace.write_text("0,,1,1,1,2,0,8,0\n", encoding="ascii")
        raw = subprocess.check_output([
            binary, *result["model_args"], "--trace", str(trace),
        ], timeout=30)
        if json.loads(raw)["simulated_elapsed_ns"] != 1000:
            raise RuntimeError("lost firmware submission cost")

        for enabled, seed in ((False, 0), (True, 2**64 - 1)):
            device = {"mode": "bbssd", "devsz_mb": 256}
            geo = {"nchs": 4, "luns_per_ch": 4, "blks_per_pl": 24}
            ftl = {"sparse_maps": enabled, "gc_seed": seed}
            structured.write_text(json.dumps({
                "device": device, "geometry": geo, "ftl": ftl,
            }), encoding="ascii")
            legacy.write_text(
                "[device]\nmode=bbssd\ndevsz_mb=256\n[geometry]\nnchs=4\n"
                "luns_per_ch=4\nblks_per_pl=24\n[ftl]\n"
                f"sparse_maps={'on' if enabled else 'off'}\ngc_seed={seed}\n",
                encoding="ascii")
            a, b = (compile_profile(p) for p in (legacy, structured))
            a.check_returncode()
            b.check_returncode()
            old, new = json.loads(a.stdout), json.loads(b.stdout)
            for field in ("model_args", "qemu_args", "model_omissions"):
                if old[field] != new[field]:
                    raise RuntimeError((old, new))
            args = new["model_args"]
            if (("--sparse-maps" in args) != enabled or
                    args[args.index("--gc-seed") + 1] != str(seed)):
                raise RuntimeError(args)
            proc = subprocess.run([binary, *args, "--bench-ops", "8"],
                                  text=True, capture_output=True,
                                  check=True, timeout=30)
            if json.loads(proc.stdout)["failed_commands"]:
                raise RuntimeError(proc.stdout)

        omitted = {"device": {"mode": "bbssd", "serial": "test"}}
        structured.write_text(json.dumps(omitted), encoding="ascii")
        report = compile_profile(structured, strict=False)
        report.check_returncode()
        strict = compile_profile(structured)
        if (json.loads(report.stdout)["model_omissions"] != ["device.serial"]
                or strict.returncode != 2 or strict.stdout
                or "device.serial" not in strict.stderr):
            raise RuntimeError((report, strict))
        for flag, value in (("--gc-seed", 2**64), ("--nchs", 2**31),
                            ("--depth", 0), ("--depth", -1)):
            bad = subprocess.run([binary, flag, str(value), "--bench-ops", "8"],
                                 capture_output=True, text=True, timeout=30)
            if bad.returncode != 2 or bad.stdout:
                raise RuntimeError(bad)


def scheduling_checks(binary):
    """Replay completion-ordered input with stable ties at several depths."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "input.csv"
        output = Path(tmp) / "result.csv"
        rows = [
            "12,101,1,4,1,2,8,8,0,,0,0",
            "10,102,1,2,1,1,0,8,0,0,1,0",
            "10,103,1,1,1,1,8,8,0,,0,0",
            "11,104,1,3,1,2,0,8,0,,0,0",
            "13,105,1,5,1,8,16,8,0,,0,1",
        ]
        path.write_text("\n".join(rows) + "\n", encoding="ascii")
        base = [binary, "--mode", "bbssd", "--extended-trace",
                "--trace", str(path)]
        for depth in (1, 2, 3, 8):
            proc = subprocess.run(base + ["--depth", str(depth), "--output",
                                          str(output)], capture_output=True,
                                  check=True, text=True, timeout=30)
            if json.loads(proc.stdout)["failed_commands"]:
                raise RuntimeError(proc.stdout)
            ordered = sorted(rows, key=lambda r: int(r.split(",")[0]))
            results = output.read_text(encoding="ascii").splitlines()[1:]
            if len(results) != len(rows):
                raise RuntimeError(results)
            free = [0] * depth
            for original, result in zip(ordered, results):
                cols = original.split(",")
                actual = result.split(",")
                start = max(int(cols[0]), min(free))
                done = int(actual[1])
                if (int(actual[0]) != start or done < start or
                        actual[2:5] != cols[2:5] or actual[9:] != cols[9:]):
                    raise RuntimeError((depth, original, result, free))
                free[free.index(min(free))] = done

        if Path("/dev/full").is_char_device():
            proc = subprocess.run(base + ["--output", "/dev/full"],
                                  capture_output=True, text=True, timeout=30)
            if (proc.returncode != 1 or proc.stdout or
                    "failed writing trace" not in proc.stderr):
                raise RuntimeError(proc)

        path.write_text("0,,1,1,1,0x79,,,0\n", encoding="ascii")
        proc = subprocess.run([binary, "--mode", "znssd", "--trace", str(path),
                               "--output", str(output)], capture_output=True,
                              text=True, check=True, timeout=30)
        row = output.read_text(encoding="ascii").splitlines()[1].split(",")
        stats = json.loads(proc.stdout)
        if (row[6:8] != ["", ""] or not int(row[8], 0) or
                stats["failed_commands"] != 1 or stats["reset_ops"]):
            raise RuntimeError((row, stats))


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

        invoke("--from-checkpoint", candidate, *strict, "--buffer-size", "17",
               "--output", output, reject=True)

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
    scheduling_checks(binary)
    profile_checks(binary)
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
    print("profile, scheduling, checkpoint and synthetic ZNS checks passed")


if __name__ == "__main__":
    main(sys.argv[1])
