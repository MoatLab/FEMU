#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the commit hashes that FEMU's CHANGELOG names.

Each entry ends with the commits that made the change, as "(abc123def)" or
"(abc123def, 0123456ab)", or names them in the last cell of a table row.
Every such commit must be in the history of HEAD.
A hash from before a rebase or a squash names a commit that readers of the
public tree cannot find, so it fails here.

The check needs the full history: a shallow clone fails every hash.

Exit status: 0 when every hash is in the history of HEAD, 1 otherwise.
"""

import argparse
import re
import subprocess
import sys

DEFAULT_FILE = "hw/femu/docs/CHANGELOG.md"
HASHES = r"[0-9a-f]{7,40}(?:,\s*[0-9a-f]{7,40})*"
HASH_LIST_RE = re.compile(r"\((" + HASHES + r")\)"
                          r"|\|\s*(" + HASHES + r")\s*\|\s*$")


def reachable(commits, head):
    """Resolve unique abbreviations once, then walk all parents of head."""
    names = sorted(set(commits))
    if not names:
        return set()
    tip = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options",
         head + "^{commit}"],
        text=True).strip()
    lines = subprocess.run(
        ["git", "cat-file", "--batch-check=%(objectname) %(objecttype)"],
        input="\n".join(names) + "\n", stdout=subprocess.PIPE, text=True,
        check=True).stdout.splitlines()
    if len(lines) != len(names):
        raise ValueError("incomplete git cat-file output")

    # A missing or ambiguous abbreviation is not a commit. A branch
    # named like a hash must not stand in for an unrelated object.
    resolved = {}
    for name, line in zip(names, lines):
        oid, kind = line.split()
        if kind == "commit" and oid.startswith(name):
            resolved[name] = oid

    # Keep memory proportional to the changelog, even for QEMU history.
    pending = set(resolved.values())
    with subprocess.Popen(["git", "rev-list", tip], stdout=subprocess.PIPE,
                          text=True) as walk:
        for line in walk.stdout:
            pending.discard(line.strip())
        if walk.wait():
            raise ValueError("git rev-list failed")
    return {name for name, oid in resolved.items() if oid not in pending}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("file", nargs="?", default=DEFAULT_FILE)
    ap.add_argument("--head", default="HEAD",
                    help="the commit whose history must hold every hash")
    args = ap.parse_args()

    shallow = subprocess.run(["git", "rev-parse", "--is-shallow-repository"],
                             capture_output=True, text=True).stdout.strip()
    if shallow != "false":
        print("check-changelog-hashes: needs a full clone (fetch-depth: 0)")
        return 1

    entries = []
    with open(args.file, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            for groups in HASH_LIST_RE.findall(line):
                group = groups[0] or groups[1]
                for commit in re.split(r",\s*", group):
                    entries.append((lineno, commit))
    checked = len(entries)
    try:
        found = reachable((commit for _, commit in entries), args.head)
    except (subprocess.CalledProcessError, ValueError) as exc:
        print(f"check-changelog-hashes: {exc}", file=sys.stderr)
        return 1
    bad = [(n, c) for n, c in entries if c not in found]
    for lineno, commit in bad:
        print(f"{args.file}:{lineno}: {commit} is not in the history of "
              f"{args.head}")
    print(f"check-changelog-hashes: {checked} hashes, {len(bad)} not found")
    return 1 if bad or checked == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
