#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""FEMU developer and coding-agent test router.

Maps changed files (via git diff or --files) through hw/femu/subsystems.json
to the minimal set of style checks, standalone unit tests, and optional QEMU
qtests, emitting either human-readable summaries or structured JSON verdicts.

Usage:
    femu-dev.py --changed [--fast] [--build-dir DIR] [--dry-run] [--json]
    femu-dev.py --files PATH [PATH ...] [--fast] [--dry-run] [--json]
    femu-dev.py --self-test
"""

import argparse
import fnmatch
import json
import os
import shlex
import subprocess
import sys
import time


REPO_ROOT = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
MANIFEST_PATH = os.path.join(REPO_ROOT, "hw/femu/subsystems.json")


def load_manifest(path=MANIFEST_PATH):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if data.get("schema") != "femu.subsystems.v1" or "subsystems" not in data:
        raise ValueError(f"invalid manifest schema in {path}")
    return data


def match_pattern(relpath, pattern):
    """Match repo-relative path against glob supporting /** suffixes."""
    relpath = relpath.replace("\\", "/").lstrip("./")
    if pattern.endswith("/**"):
        prefix = pattern[:-3].rstrip("/")
        return relpath == prefix or relpath.startswith(prefix + "/")
    return fnmatch.fnmatch(relpath, pattern)


def changed_files_from_git(repo_root, base_ref):
    files = set()
    cmds = [
        ["git", "-C", repo_root, "diff", "--name-only", base_ref],
        ["git", "-C", repo_root, "diff", "--cached", "--name-only"],
        ["git", "-C", repo_root, "ls-files", "--others", "--exclude-standard"],
    ]
    for cmd in cmds:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True)
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                line = line.strip()
                if line:
                    files.add(line)
    return sorted(files)


def route_files(files, manifest):
    """Return matched subsystems and deduplicated checks/unit/qtests."""
    subs = manifest["subsystems"]
    matched = []
    unit_tests = []
    qtest_patterns = []
    checks = []

    for name, cfg in subs.items():
        pats = cfg.get("paths", [])
        if any(match_pattern(f, p) for f in files for p in pats):
            matched.append(name)
            for u in cfg.get("unit_tests", []):
                if u not in unit_tests:
                    unit_tests.append(u)
            for q in cfg.get("qtest_patterns", []):
                if q not in qtest_patterns:
                    qtest_patterns.append(q)
            for c in cfg.get("checks", []):
                if c not in checks:
                    checks.append(c)
    return {
        "files": list(files),
        "subsystems": matched,
        "checks": checks,
        "unit_tests": unit_tests,
        "qtest_patterns": qtest_patterns,
    }


def build_plan(plan, build_dir, fast):
    commands = []
    for chk in plan["checks"]:
        commands.append({"kind": "check", "cmd": chk})
    if plan["unit_tests"]:
        targets = " ".join(shlex.quote(t) for t in plan["unit_tests"])
        commands.append({
            "kind": "unit-build",
            "cmd": f"make -C hw/femu/tests {targets}",
        })
        for t in plan["unit_tests"]:
            commands.append({
                "kind": "unit-run",
                "cmd": f"./hw/femu/tests/{shlex.quote(t)}",
            })
    if not fast and build_dir and plan["qtest_patterns"]:
        qemu = os.path.join(build_dir, "qemu-system-x86_64")
        qos = os.path.join(build_dir, "tests/qtest/qos-test")
        for pat in plan["qtest_patterns"]:
            commands.append({
                "kind": "qtest",
                "cmd": (
                    f"ASAN_OPTIONS=detect_leaks=0 "
                    f"QTEST_QEMU_BINARY={shlex.quote(qemu)} "
                    f"{shlex.quote(qos)} -m quick "
                    f"-p /x86_64/pc/i440FX-pcihost/pci-bus-pc/pci-bus/"
                    f"femu/femu-tests/{shlex.quote(pat)}"
                ),
            })
    return commands


def execute_commands(commands, repo_root, dry_run):
    results = []
    ok = True
    for item in commands:
        t0 = time.monotonic()
        if dry_run:
            results.append({
                "kind": item["kind"],
                "cmd": item["cmd"],
                "status": "dry-run",
                "rc": 0,
                "elapsed_s": 0.0,
            })
            continue
        r = subprocess.run(item["cmd"], shell=True, cwd=repo_root,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True)
        elapsed = round(time.monotonic() - t0, 3)
        passed = r.returncode == 0
        if not passed:
            ok = False
        tail = "\n".join(r.stdout.splitlines()[-20:]) if r.stdout else ""
        results.append({
            "kind": item["kind"],
            "cmd": item["cmd"],
            "status": "pass" if passed else "fail",
            "rc": r.returncode,
            "elapsed_s": elapsed,
            "output_tail": tail,
        })
    return ok, results


def self_test():
    manifest = load_manifest()
    bad = 0

    def check(cond, msg):
        nonlocal bad
        if not cond:
            print(f"self-test FAIL: {msg}", file=sys.stderr)
            bad += 1

    # 1. Verify key subsystems route accurately.
    r1 = route_files(["hw/femu/bbssd/ftl-rber.c"], manifest)
    check("bbssd-ftl" in r1["subsystems"], "ftl-rber.c -> bbssd-ftl")
    check("test-femu-rber-math" in r1["unit_tests"], "rber unit test routed")

    r2 = route_files(["hw/femu/cxlssd/cxlssd.c"], manifest)
    check("cxlssd" in r2["subsystems"], "cxlssd.c -> cxlssd")
    check("test-femu-cxl-cache" in r2["unit_tests"], "cxl cache test routed")

    r3 = route_files(["hw/femu/nvme-io.c", "hw/femu/tools/femu-ui/femu-ui.py"],
                     manifest)
    check("core-nvme" in r3["subsystems"] and
          "tools-and-profiles" in r3["subsystems"],
          "multi-subsystem routing")
    check("test-femu-stream" in r3["unit_tests"], "stream test routed")

    r4 = route_files(["AGENTS.md", "hw/femu/docs/README.md"], manifest)
    check("docs-and-scripts" in r4["subsystems"], "docs routing")
    check(not r4["unit_tests"], "docs-only skips C unit tests")

    # 2. Verify every unit test referenced in manifest exists in tests/Makefile.
    mk_path = os.path.join(REPO_ROOT, "hw/femu/tests/Makefile")
    with open(mk_path, encoding="utf-8") as f:
        mk_text = f.read()
    for name, cfg in manifest["subsystems"].items():
        for ut in cfg.get("unit_tests", []):
            check(ut in mk_text,
                  f"subsystem {name} references unknown unit target {ut}")

    # 3. Verify dry-run plan generation and JSON serializability.
    cmds = build_plan(r1, build_dir="build", fast=False)
    ok, res = execute_commands(cmds, REPO_ROOT, dry_run=True)
    check(ok and len(res) >= 3, "dry-run command generation")
    payload = json.dumps({"ok": ok, "route": r1, "results": res})
    check(json.loads(payload)["ok"] is True, "JSON verdict roundtrip")

    if bad:
        return 1
    print(f"femu-dev self-test: ok ({len(manifest['subsystems'])} subsystems)")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--changed", action="store_true",
                    help="route files changed vs --base in git")
    ap.add_argument("--base", default="HEAD",
                    help="git ref for --changed (default: HEAD)")
    ap.add_argument("--files", nargs="+",
                    help="explicit repo-relative files to route")
    ap.add_argument("--fast", action="store_true",
                    help="run style checks and unit tests only (skip qtests)")
    ap.add_argument("--build-dir", default=None,
                    help="QEMU build directory for targeted qtests")
    ap.add_argument("--dry-run", action="store_true",
                    help="print planned commands without executing them")
    ap.add_argument("--json", action="store_true",
                    help="emit structured JSON verdict")
    ap.add_argument("--self-test", action="store_true",
                    help="run built-in self-test")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    manifest = load_manifest()
    if args.files:
        files = args.files
    elif args.changed:
        files = changed_files_from_git(REPO_ROOT, args.base)
    else:
        ap.error("pass --changed, --files, or --self-test")

    route = route_files(files, manifest)
    commands = build_plan(route, args.build_dir, args.fast)
    ok, results = execute_commands(commands, REPO_ROOT, args.dry_run)

    if args.json:
        print(json.dumps({
            "schema": "femu.dev.verdict.v1",
            "ok": ok,
            "dry_run": args.dry_run,
            "route": route,
            "results": results,
        }, indent=2))
    else:
        print(f"femu-dev: {len(files)} file(s) -> subsystems: "
              f"{', '.join(route['subsystems']) or '(none)'}")
        for r in results:
            print(f"  [{r['status']:7s}] ({r['elapsed_s']:.2f}s) {r['cmd']}")
            if r["status"] == "fail" and r.get("output_tail"):
                for line in r["output_tail"].splitlines():
                    print(f"      {line}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
