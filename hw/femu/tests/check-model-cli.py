#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise synthetic mode without supplying a trace."""

import json
import subprocess
import sys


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


def main(binary):
    # The default 256 MiB namespace fits exactly 65536 4 KiB appends.
    for lba in (512, 4096):
        full = run(binary, 0, 65536, lba)
        if full["read_ops"] or full["reset_ops"]:
            raise RuntimeError(f"premature reset: {full}")
        wrapped = run(binary, 0, 65537, lba)
        if wrapped["read_ops"] or not wrapped["reset_ops"]:
            raise RuntimeError(f"no reset on wrap: {wrapped}")
        reads = run(binary, 100, 1000, lba)
        if reads["write_ops"] or reads["reset_ops"]:
            raise RuntimeError(f"read-only workload wrote data: {reads}")
        mixed = run(binary, 75, 1000, lba)
        if not mixed["read_ops"] or not mixed["write_ops"]:
            raise RuntimeError(f"missing workload mix: {mixed}")
    print("ZNS synthetic read, append, mix and reset checks passed")


if __name__ == "__main__":
    main(sys.argv[1])
