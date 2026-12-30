#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the complete pycotap transcript from the FEMU guest suite."""

import argparse
from pathlib import Path

MODES = "bbssd csd cxl fdp kv nossd sriov zns".split()
PREFIX = "test_x86_64_femu_guest.FemuGuest.test_"


def check(lines):
    """Require one unqualified success for each mode, in any order."""
    remaining = set(MODES)
    number = 1
    plan = f"1..{len(MODES)}"
    if not lines or lines[0] != "TAP version 13" or lines[-1] != plan:
        raise ValueError(f"expected TAP version 13 and final plan {plan}")
    for line in lines[1:-1]:
        if not line or line.startswith("#"):
            continue
        prefix = f"ok {number} {PREFIX}"
        mode = line[len(prefix):]
        if not line.startswith(prefix) or mode not in remaining:
            raise ValueError(f"unexpected guest result: {line}")
        remaining.remove(mode)
        number += 1
    if remaining:
        missing = ", ".join(sorted(remaining))
        raise ValueError(f"missing guest results: {missing}")


def self_test():
    results = [f"ok {i} {PREFIX}{mode}"
               for i, mode in enumerate(reversed(MODES), 1)]
    tap = ["TAP version 13", *results, f"1..{len(results)}"]
    check(tap)
    for bad in ([], tap[:-1], tap[:-2] + tap[-1:], tap + ["Bail out!"],
                [*tap[:-1], "1..5"], [*tap, *tap]):
        expect_failure(bad)
    for replacement in (results[0] + " # SKIP",
                        results[0].replace("ok", "not ok"),
                        results[1].replace("ok 2", "ok 1"), results[1]):
        expect_failure([tap[0], replacement, *tap[2:]])


def expect_failure(lines):
    try:
        check(lines)
    except ValueError:
        return
    raise AssertionError(f"accepted incomplete guest run: {lines}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("log", type=Path, nargs="?")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    elif args.log:
        try:
            check(args.log.read_text().splitlines())
        except ValueError as err:
            parser.error(str(err))
    else:
        parser.error("supply a guest log or --self-test")
