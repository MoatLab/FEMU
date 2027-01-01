#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run SPDK initiators against a private, disposable FEMU vfio-user socket."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


def run(client, *options):
    host = Path(__file__).resolve().with_name("femu-hostd")
    with tempfile.TemporaryDirectory(prefix="femu-spdk-") as directory:
        sock = Path(directory) / "cntrl"
        address = (f"trtype:VFIOUSER traddr:{directory} "
                   "subnqn:nqn.2026-12.org.femu:test")
        with subprocess.Popen([host,
                              "--mapped-doorbells", "--socket", sock]) as proc:
            try:
                deadline = time.monotonic() + 10
                while not sock.is_socket():
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("vfio-user listener did not start")
                    time.sleep(0.02)
                result = subprocess.run(
                    [client, "--no-huge", *options, "-r", address],
                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    timeout=45)
                if (result.returncode or proc.wait(timeout=10) or
                        "*ERROR*" in result.stdout or
                        "failed" in result.stdout):
                    raise RuntimeError(result.stdout)
                return result.stdout
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin", type=Path, help="SPDK binary directory")
    args = parser.parse_args()
    report = run(args.bin / "spdk_nvme_identify", "-d", "64")
    if ("FEMU-HOSTD-VFIO-USER" not in report or
            not re.search(r"Namespace ID:\s*1\b", report)):
        raise RuntimeError(report)
    mask = hex(1 << min(os.sched_getaffinity(0)))
    report = run(args.bin / "spdk_nvme_perf", "-s", "64", "-c", mask,
                 "-q", "8", "-o", "4096", "-w", "read", "-t", "2")
    # Some SPDK versions return zero even when no namespace was usable.
    match = re.search(r"VFIOUSER .*NSID 1 .*?:\s*([0-9.]+)", report)
    if not match or float(match[1]) <= 0:
        raise RuntimeError(report)
    print("SPDK vfio-user discovery and 4 KiB reads passed")


if __name__ == "__main__":
    main()
