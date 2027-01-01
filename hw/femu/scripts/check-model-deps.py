#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify the three-tier include and symbol boundary inside hw/femu/.

Tier 1 (public model headers):
  Allowed: standard C headers (<stdint.h>, <stddef.h>, <stdbool.h>, etc.)
           and other Tier 1 headers.
  Forbidden: QEMU headers (qemu/*, qapi/*, hw/*, system/*, exec/*,
             migration/*) and GLib (<glib.h>).

Tier 2 (core storage and media model files):
  Allowed: standard C, GLib, and qemuutil (qemu/osdep.h, qemu/atomic.h,
           qemu/bitops.h, qemu/bitmap.h, qemu/bswap.h, qemu/cutils.h,
           qemu/host-utils.h, qemu/queue.h, qemu/error-report.h).
  Forbidden: frontend controller headers and types (nvme.h, FemuCtrl,
             NvmeRequest, NvmeNamespace, NvmeSQueue, NvmeCQueue), QEMU
             device/system headers (hw/*, system/*, exec/*, migration/*),
             and BQL calls (bql_lock, bql_unlock, bql_locked).

Usage:
  check-model-deps.py [--repo DIR] [--audit]
  check-model-deps.py --self-test
"""

import argparse
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

TIER1_GLOBS = (
    "hw/femu/inc/femu-model.h",
    "hw/femu/inc/femu-dram.h",
    "hw/femu/inc/femu-plugin.h",
    "hw/femu/inc/femu-ppa.h",
    "hw/femu/inc/femu-cxl-fabric.h",
    "hw/femu/inc/nvme-spec.h",
    "hw/femu/bbssd/*-math.h",
    "hw/femu/bbssd/ftl-index.h",
    "hw/femu/zns/zns-math.h",
)

# Files currently enforced as Tier 2. As each engine drops nvme.h and
# frontend types, add its glob here so CI keeps it decoupled.
TIER2_ENFORCED_GLOBS = (
    "hw/femu/nand/nand.h",
    "hw/femu/nand/nand.c",
    "hw/femu/nand/nand-media.c",
    "hw/femu/nand/nand-media.h",
    "hw/femu/nand/nand-profile.c",
    "hw/femu/nand/nand-profile.h",
    "hw/femu/nand/onfi.c",
    "hw/femu/nand/onfi.h",
    "hw/femu/bbssd/ftl.h",
    "hw/femu/bbssd/ftl-internal.h",
    "hw/femu/bbssd/ftl-geometry.h",
    "hw/femu/bbssd/ftl-tier.h",
    "hw/femu/bbssd/ftl-cache-index.h",
    "hw/femu/bbssd/ftl-cache.c",
    "hw/femu/bbssd/ftl-engine.c",
    "hw/femu/bbssd/ftl-exp.c",
    "hw/femu/bbssd/ftl-map.c",
    "hw/femu/bbssd/ftl-map-cmt.c",
    "hw/femu/bbssd/ftl-map-coarse.c",
    "hw/femu/bbssd/ftl-map-fast.c",
    "hw/femu/bbssd/ftl-map-hybrid.c",
    "hw/femu/bbssd/ftl-ops.c",
    "hw/femu/bbssd/ftl-ops.h",
    "hw/femu/bbssd/ftl-rber.c",
    "hw/femu/zns/zftl-engine.c",
    "hw/femu/kvssd/kv-model.c",
    "hw/femu/kvssd/kv-model.h",
    "hw/femu/kvssd/kv-lsm.c",
    "hw/femu/kvssd/kv-lsm.h",
    "hw/femu/kvssd/kv-pack.c",
    "hw/femu/kvssd/kv-pack.h",
    "hw/femu/lib/pqueue.c",
    "hw/femu/femu-causal.c",
    "hw/femu/femu-file-lock.h",
    "hw/femu/femu-plugin-loader.h",
    "hw/femu/femu-plugin-loader.c",
)

# Candidate engine trees tracked by --audit during decoupling.
AUDIT_GLOBS = (
    "hw/femu/nand/nand.c",
    "hw/femu/bbssd/*.c",
    "hw/femu/bbssd/*.h",
    "hw/femu/zns/*.c",
    "hw/femu/zns/*.h",
    "hw/femu/kvssd/*.c",
    "hw/femu/kvssd/*.h",
)

INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]')

TIER1_FORBIDDEN_INC = re.compile(
    r"^(qemu/|qapi/|hw/|system/|exec/|migration/|glib\.h$)"
)

TIER2_FORBIDDEN_INC = re.compile(
    r"(^|/)(nvme\.h|ftl-qemu\.h)$|^(hw/|system/|exec/|migration/)"
)

TIER2_FORBIDDEN_SYM = re.compile(
    r"\b(FemuCtrl|NvmeRequest|NvmeSQueue|NvmeCQueue|bql_lock|bql_unlock|"
    r"bql_locked)\b"
)


def strip_comments(line: str, in_block: bool) -> Tuple[str, bool]:
    """Remove C block and line comments from one line."""
    out = []
    i = 0
    n = len(line)
    while i < n:
        if in_block:
            end = line.find("*/", i)
            if end == -1:
                return "".join(out), True
            i = end + 2
            in_block = False
        elif line.startswith("/*", i):
            in_block = True
            i += 2
        elif line.startswith("//", i):
            break
        else:
            out.append(line[i])
            i += 1
    return "".join(out), in_block


def expand_globs(root: Path, patterns: Sequence[str]) -> List[Path]:
    found = []
    seen = set()
    for pat in patterns:
        for path in sorted(root.glob(pat)):
            if path.is_file() and path not in seen:
                seen.add(path)
                found.append(path)
    return found


def check_tier1_file(root: Path, path: Path) -> List[str]:
    errors = []
    rel = path.relative_to(root).as_posix()
    in_block = False
    lines = path.read_text(encoding="utf-8").splitlines()
    for lineno, raw in enumerate(lines, 1):
        code, in_block = strip_comments(raw, in_block)
        m = INCLUDE_RE.match(code)
        if not m:
            continue
        inc = m.group(2)
        if TIER1_FORBIDDEN_INC.search(inc) or inc.endswith("nvme.h"):
            errors.append(f"{rel}:{lineno}: tier-1 forbidden include '{inc}'")
    return errors


def check_tier2_file(root: Path, path: Path) -> List[str]:
    errors = []
    rel = path.relative_to(root).as_posix()
    in_block = False
    lines = path.read_text(encoding="utf-8").splitlines()
    for lineno, raw in enumerate(lines, 1):
        code, in_block = strip_comments(raw, in_block)
        m = INCLUDE_RE.match(code)
        if m:
            inc = m.group(2)
            if TIER2_FORBIDDEN_INC.search(inc):
                errors.append(
                    f"{rel}:{lineno}: tier-2 forbidden include '{inc}'"
                )
            continue
        sm = TIER2_FORBIDDEN_SYM.search(code)
        if sm:
            errors.append(
                f"{rel}:{lineno}: tier-2 forbidden symbol '{sm.group(1)}'"
            )
    return errors


def check_tree(
    root: Path,
    tier1_globs: Sequence[str] = TIER1_GLOBS,
    tier2_globs: Sequence[str] = TIER2_ENFORCED_GLOBS,
) -> Tuple[List[str], int, int]:
    t1_files = expand_globs(root, tier1_globs)
    t2_files = [
        p for p in expand_globs(root, tier2_globs) if p not in set(t1_files)
    ]
    errors: List[str] = []
    for p in t1_files:
        errors.extend(check_tier1_file(root, p))
    for p in t2_files:
        errors.extend(check_tier2_file(root, p))
    return errors, len(t1_files), len(t2_files)


def audit_tree(root: Path) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for p in expand_globs(root, AUDIT_GLOBS):
        errs = check_tier2_file(root, p)
        if errs:
            counts[p.relative_to(root).as_posix()] = len(errs)
    return counts


def run_self_test() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "hw/femu/inc").mkdir(parents=True)
        (root / "hw/femu/nand").mkdir(parents=True)

        t1 = root / "hw/femu/inc/femu-model.h"
        t2 = root / "hw/femu/nand/sample.c"

        # Case 1: clean Tier 1 and Tier 2 files pass.
        t1.write_text(
            "#include <stdint.h>\n#include <stdbool.h>\n"
            "struct FemuIssue { uint64_t id; };\n",
            encoding="utf-8",
        )
        t2.write_text(
            '#include "qemu/osdep.h"\n'
            "/* FemuCtrl in a comment is ignored */\n"
            "int model_step(uint64_t now_ns) { return (int)now_ns; }\n",
            encoding="utf-8",
        )
        errs, n1, n2 = check_tree(
            root, ("hw/femu/inc/*.h",), ("hw/femu/nand/*.c",)
        )
        if errs or n1 != 1 or n2 != 1:
            print(f"self-test failed on clean fixture: {errs}", file=sys.stderr)
            return 1

        # Case 2 (planted fault): Tier 1 includes qemu/osdep.h -> must fail.
        t1.write_text('#include "qemu/osdep.h"\n', encoding="utf-8")
        errs, _, _ = check_tree(
            root, ("hw/femu/inc/*.h",), ("hw/femu/nand/*.c",)
        )
        if not errs or "tier-1 forbidden include" not in errs[0]:
            print("self-test missed planted tier-1 include", file=sys.stderr)
            return 1
        t1.write_text("#include <stdint.h>\n", encoding="utf-8")

        # Case 3 (planted fault): Tier 2 includes ../nvme.h -> must fail.
        t2.write_text('#include "../nvme.h"\n', encoding="utf-8")
        errs, _, _ = check_tree(
            root, ("hw/femu/inc/*.h",), ("hw/femu/nand/*.c",)
        )
        if not errs or "tier-2 forbidden include" not in errs[0]:
            print("self-test missed planted tier-2 include", file=sys.stderr)
            return 1

        # Case 4 (planted fault): Tier 2 references NvmeRequest or bql_lock.
        t2.write_text(
            '#include "qemu/osdep.h"\nvoid f(void) { bql_lock(); }\n',
            encoding="utf-8",
        )
        errs, _, _ = check_tree(
            root, ("hw/femu/inc/*.h",), ("hw/femu/nand/*.c",)
        )
        if not errs or "tier-2 forbidden symbol" not in errs[0]:
            print("self-test missed planted tier-2 symbol", file=sys.stderr)
            return 1

    print("check-model-deps: self-test ok (4 cases)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default=".", help="repository root directory")
    ap.add_argument(
        "--audit",
        action="store_true",
        help="print remaining coupling counts in candidate engine trees",
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="run unit self-tests with planted violations",
    )
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    root = Path(os.path.abspath(args.repo))
    errors, n1, n2 = check_tree(root)
    if args.audit:
        counts = audit_tree(root)
        total = sum(counts.values())
        print(
            f"check-model-deps: audit found {total} coupling sites across "
            f"{len(counts)} candidate files"
        )
        for rel, cnt in sorted(counts.items()):
            print(f"  {cnt:4d}  {rel}")

    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        print(
            f"check-model-deps: FAIL ({len(errors)} violations)",
            file=sys.stderr,
        )
        return 1

    if n1 + n2 == 0:
        print("check-model-deps: no files matched", file=sys.stderr)
        return 1

    print(
        f"check-model-deps: ok ({n1} tier-1 headers, {n2} tier-2 model files)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
