#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Split the FEMU qtests into contiguous shards for CI.

qos-test reuses one QEMU for tests with the same device line, and a test
can leak state into the next one. So a shard is a contiguous run of the
list, in list order, in one qos-test process: the process runs the whole
femu-tests path and skips every test outside the shard. A full run of all
tests in one process stays as the nightly check.

Usage:
    qos-test -l | qtest-shard.py --shards K --index I [--only PAT] [--skip PAT]
        print the -s arguments that leave shard I of K
    qos-test -l | qtest-shard.py --shards K --check [--only PAT] [--skip PAT]
        check that the K shards cover each test once, none empty
    qos-test -l | qtest-shard.py --shards K --index I --ran TAP [...]
        check from the TAP output of the shard's run that each of its tests
        has a result, no other test ran, and none failed
    Add --ci release, --ci main or --ci fuzz to split at measured boundaries.
    Use --paths to print the selected test paths instead of skip arguments.
    qtest-shard.py --self-test

--only keeps the tests whose path contains PAT, --skip drops them; both
apply before the split, and every dropped test is skipped in each shard.
"""

import argparse
import re
import sys

BASE = "/x86_64/pc/i440FX-pcihost/pci-bus-pc/pci-bus/femu/femu-tests"


# First test of each subsequent shard. Use names so additions stay in
# list order without shifting expensive tests across shard boundaries.
# See docs/development/qemu-base.md for the timing inputs and CI hook.
CI_STARTS = {
    "release": ("pe-suspend-flush-off", "plm-pace-stall", "fsched-hang-io",
                "tier-dyn-gc-random", "fdp-rg2-gc", "invalid-nsid-reuse",
                "oc20-fuzz"),
    "main": ("cxl-nvme-prp-queues", "gc-bg-invalid-100", "precon-buffer",
             "spdm-doe-reset-failure", "tier-dyn-gc-random", "fdp-wide-gc",
             "kv-pack-flush-wait"),
    "fuzz": ("io-fuzz-zoned", "oc20-fuzz", "io-fuzz-metadata"),
}


def test_paths(text):
    """The femu-tests paths in qos-test -l output, in order, once each."""
    out = []
    seen = set()
    for line in text.split("\n"):
        line = line.strip()
        if line.startswith("# "):
            line = line[2:].strip()
        if line.startswith(BASE + "/") and line not in seen:
            seen.add(line)
            out.append(line)
    return out


def select(paths, only, skip):
    keep = [p for p in paths
            if (not only or only in p) and not (skip and skip in p)]
    return keep


def shards(paths, k, ci=None):
    """K contiguous chunks, equal in size by default."""
    if ci:
        starts = CI_STARTS[ci]
        if len(starts) + 1 != k:
            raise ValueError(f"{ci} requires {len(starts) + 1} shards")
        positions = {p: i for i, p in enumerate(paths)}
        cuts = [0]
        for name in starts:
            pos = positions.get(f"{BASE}/{name}")
            if pos is None or pos <= cuts[-1]:
                raise ValueError(f"{ci}: missing or misplaced boundary {name}")
            cuts.append(pos)
        cuts.append(len(paths))
        return [paths[i:j] for i, j in zip(cuts, cuts[1:])]

    n = len(paths)
    out = []
    start = 0
    for i in range(k):
        size = n // k + (1 if i < n % k else 0)
        out.append(paths[start:start + size])
        start += size
    return out


def skip_args(all_paths, chunk):
    keep = set(chunk)
    return [p for p in all_paths if p not in keep]


def check(all_paths, chosen, k, ci=None):
    problems = []
    if not chosen:
        problems.append("no test selected")
        return problems
    if k < 1 or k > len(chosen):
        problems.append(f"{k} shards for {len(chosen)} tests")
        return problems
    try:
        parts = shards(chosen, k, ci)
    except ValueError as exc:
        return [str(exc)]
    seen = {}
    for i, part in enumerate(parts):
        if not part:
            problems.append(f"shard {i} is empty")
        skipped = set(skip_args(all_paths, part))
        run = [p for p in all_paths if p not in skipped]
        if run != part:
            problems.append(f"shard {i}: the skip list does not leave the shard")
        for p in part:
            if p in seen:
                problems.append(f"{p}: in shard {seen[p]} and shard {i}")
            seen[p] = i
    for p in chosen:
        if p not in seen:
            problems.append(f"{p}: in no shard")
    return problems


def ran_problems(tap, part, skipped=None):
    """Problems with the TAP output of one shard's run. qos-test ignores the
    test result, so its exit status alone does not show that tests ran."""
    results = {}
    problems = []
    # GLib can omit the test number on an assertion failure.
    result = re.compile(r"^(ok|not ok) (?:[0-9]+ )?(\S+)")
    for line in tap.splitlines():
        match = result.match(line)
        if not match:
            continue
        status, path = match.groups()
        passed = status == "ok"
        if passed and "# SKIP by request" in line:
            continue
        if skipped is not None and passed and "# SKIP" in line:
            skipped.add(path)
        if path in results:
            problems.append(f"{path}: duplicate result")
        results[path] = passed and results.get(path, True)
    problems += [f"{p}: no result" for p in part if p not in results]
    expected = set(part)
    problems += [f"{p}: ran outside the shard" for p in results
                 if p.startswith(BASE + "/") and p not in expected]
    problems += [f"{p}: failed" for p, good in results.items() if not good]
    return problems


def self_test():
    names = [f"{BASE}/t{i:02d}" for i in range(10)] + [f"{BASE}/io-fuzz-{i}"
                                                       for i in range(3)]
    listing = "\n".join(["/x86_64/pc/other/test"] + [f"# {p}" for p in names]
                        + [f"# {names[0]}"])
    bad = total = 0

    def expect(name, cond):
        nonlocal bad, total
        total += 1
        if not cond:
            print(f"self-test: {name}")
            bad += 1

    paths = test_paths(listing)
    expect("parse keeps femu-tests paths once, in order", paths == names)
    plain = select(paths, None, "fuzz")
    expect("--skip drops the fuzz tests", len(plain) == 10)
    expect("--only keeps the fuzz tests", len(select(paths, "fuzz", None)) == 3)
    expect("nightly runs every non-fuzz test in order",
           check(paths, plain, 1) == [] and shards(plain, 1) == [plain])
    parts = shards(plain, 3)
    expect("shard sizes 4 3 3", [len(p) for p in parts] == [4, 3, 3])
    expect("shards keep list order", sum(parts, []) == plain)
    expect("a good split passes", check(paths, plain, 3) == [])
    expect("more shards than tests fails", check(paths, plain, 11) != [])
    expect("no tests fails", check(paths, [], 2) != [])
    skips = skip_args(paths, parts[1])
    expect("the skip list leaves only shard 1",
           [p for p in paths if p not in skips] == parts[1])
    expect("a fuzz test is skipped in a plain shard", names[10] in skips)
    tap = "\n".join([f"ok {i + 1} {p}" for i, p in enumerate(parts[1])] +
                     [f"ok 9 {names[0]} # SKIP by request (-s option)"])
    expect("a full shard run passes", ran_problems(tap, parts[1]) == [])
    expect("a missing result fails",
           ran_problems(tap.split("\n", 1)[1], parts[1]) != [])
    expect("a failed test fails",
           ran_problems(tap.replace("ok 2 ", "not ok 2 ", 1),
                        parts[1]) != [])
    expect("a test outside the shard fails",
           ran_problems(tap + f"\nok 10 {names[0]}", parts[1]) != [])
    expect("a repeated pass fails",
           ran_problems(tap + f"\nok 10 {parts[1][0]}", parts[1]) != [])
    failed = f"not ok 1 {parts[1][0]}\n" + tap
    assertion = f"not ok {names[0]} - ERROR: assertion failed"
    expect("an unnumbered assertion names the failed test",
           ran_problems(assertion, names[:1]) == [f"{names[0]}: failed"])
    expect("a later pass cannot hide a failure",
           f"{parts[1][0]}: failed" in ran_problems(failed, parts[1]))
    expect("a failed test cannot claim a requested skip",
           ran_problems(tap.replace("ok 9 ", "not ok 9 "), parts[1]) != [])
    skipped = set()
    partial = tap.replace(parts[1][0], parts[1][0] + " # SKIP needs KVM")
    expect("runtime skips exclude shard selection",
           not ran_problems(partial, parts[1], skipped) and
           skipped == {parts[1][0]})
    for ci, starts in CI_STARTS.items():
        cases = [names[0]] + [f"{BASE}/{name}" for name in starts]
        k = len(cases)
        cases.insert(1, names[1])
        expect(f"{ci} includes new tests in order",
               not check(cases, cases, k, ci) and
               shards(cases, k, ci)[0] == names[:2])
        expect(f"{ci} rejects matrix drift", check(cases, cases, k - 1, ci))
        expect(f"{ci} rejects a missing boundary",
               check(cases, cases[:-1], k, ci))
        cases[-2:] = reversed(cases[-2:])
        expect(f"{ci} rejects reordered boundaries", check(cases, cases, k, ci))
    print(f"qtest-shard self-test: {total - bad} of {total} passed")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--shards", type=int)
    ap.add_argument("--ci", choices=CI_STARTS)
    ap.add_argument("--paths", action="store_true")
    ap.add_argument("--index", type=int)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--only")
    ap.add_argument("--skip")
    ap.add_argument("--ran", metavar="TAP")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if not a.shards or (a.index is None) == (not a.check):
        ap.error("give --shards with exactly one of --index or --check")
    all_paths = test_paths(sys.stdin.read())
    chosen = select(all_paths, a.only, a.skip)
    problems = check(all_paths, chosen, a.shards, a.ci)
    if problems:
        for p in problems:
            print(f"qtest-shard: {p}", file=sys.stderr)
        return 1
    if a.check:
        sizes = " ".join(str(len(p)) for p in shards(chosen, a.shards, a.ci))
        print(f"qtest-shard: {len(chosen)} tests in {a.shards} shards ({sizes})")
        return 0
    if not 0 <= a.index < a.shards:
        ap.error("--index must be in 0 to K-1")
    part = shards(chosen, a.shards, a.ci)[a.index]
    if a.ran:
        skipped = set()
        with open(a.ran) as f:
            problems = ran_problems(f.read(), part, skipped)
        if not problems:
            print(f"qtest-shard: {len(part) - len(skipped)} passed, "
                  f"{len(skipped)} skipped at runtime")
        for p in problems:
            print(f"qtest-shard: {p}", file=sys.stderr)
        print(f"qtest-shard: shard {a.index}: {len(part)} tests, "
              f"{len(problems)} problem(s)")
        return 1 if problems else 0
    if a.paths:
        print("\n".join(part))
    else:
        print(" ".join(f"-s {p}" for p in skip_args(all_paths, part)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
