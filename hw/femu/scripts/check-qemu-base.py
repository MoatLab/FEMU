#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check that qemu-base.md lists every modified QEMU file outside hw/femu/.

hw/femu/docs/development/qemu-base.md records the QEMU base version, the count
of content-modified QEMU files, and a table entry for each modified file. As
stated on that page, the list omits hw/femu/, roms/, file mode changes, added
files, and files that FEMU removes.

When the repository is a shallow clone or does not hold the base tag, the
script prints a SKIP notice and exits 0.

Usage:
    check-qemu-base.py [--repo DIR] [--doc FILE] [--base REV] [--head REV]
    check-qemu-base.py --self-test

Exit status: 0 when the documented list matches or is skipped, 1 otherwise.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile

DEFAULT_DOC = "hw/femu/docs/development/qemu-base.md"
OMITTED_PREFIXES = ("hw/femu/", "roms/")
BASE_PROSE_RE = re.compile(r"The QEMU base is \*\*(v[0-9A-Za-z._-]+)\*\*")
BASE_TREE_RE = re.compile(r"^\s*QEMU\s+(v[0-9A-Za-z._-]+)\s+tree\s*$",
                          re.MULTILINE)
COUNT_RE = re.compile(r"^\s*\+\s+(\d+)\s+QEMU files\b", re.MULTILINE)
CODE_SPAN_RE = re.compile(r"`([^`]+)`")
SEP_COL_RE = re.compile(r"^:?-+:?$")


def run_git(repo, *args, env=None):
    """Run git in @repo and return CompletedProcess."""
    return subprocess.run(["git", "-C", repo, *args],
                          stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,
                          env=env)


def read_base_tag(repo):
    """Read VERSION in @repo and return 'v<VERSION>'."""
    version_path = os.path.join(repo, "VERSION")
    with open(version_path, encoding="utf-8") as f:
        ver = f.read().strip()
    if not ver:
        raise ValueError(f"{version_path}: empty VERSION file")
    return "v" + ver


def parse_qemu_base_doc(doc_path):
    """Return (prose_bases, doc_count, documented_files, parse_errors)."""
    with open(doc_path, encoding="utf-8") as f:
        text = f.read()

    errors = []
    prose_bases = []
    m_prose = BASE_PROSE_RE.search(text)
    if m_prose:
        prose_bases.append(("prose base", m_prose.group(1)))
    else:
        errors.append(f"{doc_path}: missing 'The QEMU base is **vX.Y.Z**'")

    m_tree = BASE_TREE_RE.search(text)
    if m_tree:
        prose_bases.append(("diagram base", m_tree.group(1)))
    else:
        errors.append(f"{doc_path}: missing 'QEMU vX.Y.Z tree' line")

    m_count = COUNT_RE.search(text)
    doc_count = int(m_count.group(1)) if m_count else None
    if doc_count is None:
        errors.append(f"{doc_path}: missing '+ N QEMU files' count line")

    documented = set()
    in_files_section = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if stripped.startswith("## "):
            in_files_section = (stripped == "## Files that FEMU changes")
            continue
        if not in_files_section or not stripped.startswith("|"):
            continue
        cols = [c.strip() for c in stripped.strip("|").split("|")]
        if not cols:
            continue
        first_col = cols[0]
        if first_col == "File" or SEP_COL_RE.match(first_col):
            continue
        paths = CODE_SPAN_RE.findall(first_col)
        if not paths:
            errors.append(
                f"{doc_path}:{lineno}: table row has no file path in column 1"
            )
            continue
        for p in paths:
            documented.add(p)

    if not documented:
        errors.append(
            f"{doc_path}: found no file entries under "
            "'## Files that FEMU changes'"
        )
    if doc_count is not None and doc_count != len(documented):
        errors.append(
            f"{doc_path}: count says {doc_count} QEMU files, "
            f"tables list {len(documented)} unique files"
        )
    return prose_bases, doc_count, documented, errors


def modified_qemu_files(repo, base_rev, head_rev):
    """Return the set of content-modified QEMU files between @base_rev and
    @head_rev, omitting hw/femu/, roms/, mode-only changes, additions, and
    removals. Uses diff-tree --no-renames so blobless clones fetch no blobs.
    """
    r = run_git(repo, "diff-tree", "-r", "-z", "--no-renames",
                base_rev, head_rev)
    if r.returncode != 0:
        err = r.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"git diff-tree failed: {err}")

    fields = r.stdout.split(b"\0")
    changed = set()
    i = 0
    while i + 1 < len(fields):
        meta = fields[i].decode("utf-8", "surrogateescape")
        if not meta:
            i += 1
            continue
        path = fields[i + 1].decode("utf-8", "surrogateescape")
        i += 2
        if not meta.startswith(":"):
            continue
        parts = meta[1:].split(" ")
        if len(parts) != 5:
            continue
        old_mode, new_mode, old_oid, new_oid, status = parts
        if old_mode == "160000" or new_mode == "160000":
            continue
        if path.startswith(OMITTED_PREFIXES):
            continue
        if status in ("M", "T") and old_oid != new_oid:
            changed.add(path)
    return changed


def check_repo(repo=".", doc=DEFAULT_DOC, base=None, head="HEAD", quiet=False):
    """Verify @doc in @repo against git diff from @base to @head.

    Returns 0 on pass or graceful skip, 1 on mismatch or error.
    """
    def say(msg):
        if not quiet:
            print(msg)

    r_shallow = run_git(repo, "rev-parse", "--is-shallow-repository")
    if r_shallow.returncode != 0:
        err = r_shallow.stderr.decode("utf-8", "replace").strip()
        say(f"check-qemu-base: git rev-parse failed: {err}")
        return 1
    is_shallow = (
        r_shallow.stdout.decode("utf-8", "replace").strip() != "false"
    )

    try:
        version_base = read_base_tag(repo)
    except OSError as exc:
        if base is None:
            say(f"check-qemu-base: {exc}")
            return 1
        version_base = None
    except ValueError as exc:
        say(f"check-qemu-base: {exc}")
        return 1

    base_rev = base if base is not None else version_base
    r_base = run_git(repo, "rev-parse", "--verify", "--quiet",
                     f"{base_rev}^{{tree}}")
    if r_base.returncode != 0:
        if is_shallow:
            say(f"check-qemu-base: SKIP shallow clone without {base_rev}")
        else:
            say(f"check-qemu-base: SKIP base revision {base_rev} is absent")
        return 0

    doc_path = doc if os.path.isabs(doc) else os.path.join(repo, doc)
    try:
        prose_bases, _, documented, errors = parse_qemu_base_doc(doc_path)
    except OSError as exc:
        say(f"check-qemu-base: {exc}")
        return 1

    if base is None and version_base is not None:
        for label, found_base in prose_bases:
            if found_base != version_base:
                errors.append(
                    f"{doc}: {label} says {found_base}, "
                    f"VERSION says {version_base}"
                )

    try:
        actual = modified_qemu_files(repo, base_rev, head)
    except RuntimeError as exc:
        say(f"check-qemu-base: {exc}")
        return 1

    for path in sorted(actual - documented):
        errors.append(f"{doc}: missing modified QEMU file: {path}")
    for path in sorted(documented - actual):
        errors.append(f"{doc}: lists unmodified or absent file: {path}")

    if errors:
        for msg in errors:
            say(msg)
        say(f"check-qemu-base: {len(actual)} modified QEMU files, "
            f"{len(errors)} findings")
        return 1

    say(f"check-qemu-base: {len(actual)} modified QEMU files match {doc}")
    return 0


def make_doc(base_tag, count, build_rows, core_rows):
    """Build a synthetic qemu-base.md document for self-testing."""
    lines = [
        "# QEMU base",
        "",
        f"FEMU is a QEMU tree. The QEMU base is **{base_tag}**.",
        "",
        "```",
        f" QEMU {base_tag} tree",
        "   + hw/femu/            FEMU devices",
        "   + roms/               firmware sources",
        f"   + {count} QEMU files       content changes, listed below",
        "```",
        "",
        "## Files that FEMU changes",
        "",
        "### Build and schema hooks (FEMU only)",
        "",
        "| File | Change |",
        "| --- | --- |",
    ]
    lines.extend(build_rows)
    lines.extend([
        "",
        "### Core hooks (upstream candidates)",
        "",
        "| File | Change | Upstream path |",
        "| --- | --- | --- |",
    ])
    lines.extend(core_rows)
    lines.extend([
        "",
        "### Changes that the base already holds",
        "",
        "FEMU no longer changes `accel/tcg/cputlb.c`.",
        "",
        "## Pinned machine types",
        "",
        "| Launcher | Machine |",
        "| --- | --- |",
        "| `run-blackbox.sh` | `pc-i440fx-10.1` |",
        "",
    ])
    return "\n".join(lines)


def write_tree_file(root, rel_path, content, executable=False):
    """Write @content to @root/@rel_path and optionally set mode 0755."""
    full = os.path.join(root, rel_path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(full, 0o755 if executable else 0o644)


def self_test():
    """Run positive and negative checks in a temporary git repo under /tmp."""
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "FEMU Self Test",
        "GIT_AUTHOR_EMAIL": "selftest@example.invalid",
        "GIT_COMMITTER_NAME": "FEMU Self Test",
        "GIT_COMMITTER_EMAIL": "selftest@example.invalid",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    })

    def git_must(repo, *args):
        r = run_git(repo, "-c", "protocol.file.allow=always", *args, env=env)
        if r.returncode != 0:
            err = r.stderr.decode("utf-8", "replace")
            raise AssertionError(f"git {' '.join(args)} failed: {err}")

    with tempfile.TemporaryDirectory(prefix="check-qemu-base-",
                                     dir="/tmp") as tmp:
        repo = os.path.join(tmp, "full")
        os.makedirs(repo)
        git_must(repo, "init", "-q")

        # Base QEMU commit tagged v11.1.3.
        write_tree_file(repo, "VERSION", "11.1.3\n")
        write_tree_file(repo, "hw/Kconfig", "source pci/Kconfig\n")
        write_tree_file(repo, "hw/pci-bridge/cxl_root_port.c", "int rp = 0;\n")
        write_tree_file(repo, "util/async.c", "int bh = 0;\n")
        write_tree_file(repo, "scripts/mode-only.sh", "#!/bin/sh\n", False)
        write_tree_file(repo, "roms/Makefile", "all:\n")
        write_tree_file(repo, "removed.txt", "drop me\n")
        git_must(repo, "add", "-A")
        git_must(repo, "commit", "-q", "-m", "QEMU 11.1.3")
        git_must(repo, "tag", "v11.1.3")

        # FEMU commit: 2 content-modified QEMU files, plus ignored changes.
        write_tree_file(repo, "hw/Kconfig",
                        "source pci/Kconfig\nsource femu/Kconfig\n")
        write_tree_file(repo, "hw/pci-bridge/cxl_root_port.c",
                        "int rp = 1;\n")
        os.chmod(os.path.join(repo, "scripts/mode-only.sh"), 0o755)
        write_tree_file(repo, "roms/Makefile", "all:\n\t@true\n")
        os.remove(os.path.join(repo, "removed.txt"))
        write_tree_file(repo, "README.md", "# FEMU\n")
        write_tree_file(repo, "qapi/femu.json", "{}\n")
        write_tree_file(repo, "hw/femu/femu.c", "/* femu */\n")

        good_build = [
            "| `hw/Kconfig` | Add `hw/femu` and `qapi/femu.json` |",
        ]
        good_core = [
            "| `hw/pci-bridge/cxl_root_port.c` | Migrate CXL root port "
            "| Upstream candidate |",
        ]
        write_tree_file(repo, DEFAULT_DOC,
                        make_doc("v11.1.3", 2, good_build, good_core))
        git_must(repo, "add", "-A")
        git_must(repo, "commit", "-q", "-m", "Add FEMU")

        # 1. Clean fixture passes.
        if check_repo(repo=repo, quiet=True) != 0:
            raise AssertionError("clean fixture should pass")

        # 2. Undocumented modified QEMU file must fail.
        write_tree_file(repo, DEFAULT_DOC,
                        make_doc("v11.1.3", 1, good_build, []))
        if check_repo(repo=repo, quiet=True) != 1:
            raise AssertionError("missing cxl_root_port.c must fail")

        # 3. Stale listed file that FEMU did not modify must fail.
        stale_core = good_core + [
            "| `util/async.c` | Unmodified file | Upstream candidate |",
        ]
        write_tree_file(repo, DEFAULT_DOC,
                        make_doc("v11.1.3", 3, good_build, stale_core))
        if check_repo(repo=repo, quiet=True) != 1:
            raise AssertionError("stale unmodified file must fail")

        # 4. Wrong '+ N QEMU files' summary count must fail.
        write_tree_file(repo, DEFAULT_DOC,
                        make_doc("v11.1.3", 9, good_build, good_core))
        if check_repo(repo=repo, quiet=True) != 1:
            raise AssertionError("wrong file count must fail")

        # 5. Wrong base tag in prose must fail.
        write_tree_file(repo, DEFAULT_DOC,
                        make_doc("v10.1.0", 2, good_build, good_core))
        if check_repo(repo=repo, quiet=True) != 1:
            raise AssertionError("mismatched prose base version must fail")

        # Restore clean doc for skip checks.
        write_tree_file(repo, DEFAULT_DOC,
                        make_doc("v11.1.3", 2, good_build, good_core))

        # 6. Missing base tag skips with status 0.
        if check_repo(repo=repo, base="v99.99.99", quiet=True) != 0:
            raise AssertionError("absent base tag should skip with status 0")

        # 7. Shallow clone skips with status 0.
        shallow = os.path.join(tmp, "shallow")
        r = subprocess.run(["git", "-c", "protocol.file.allow=always",
                            "clone", "-q", "--depth=1",
                            f"file://{repo}", shallow],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=env)
        if r.returncode != 0:
            err = r.stderr.decode("utf-8", "replace")
            raise AssertionError(f"shallow clone failed: {err}")
        if check_repo(repo=shallow, quiet=True) != 0:
            raise AssertionError("shallow clone should skip with status 0")

    print("check-qemu-base: self-test ok (7 cases)")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=".",
                    help="repository root (default: .)")
    ap.add_argument("--doc", default=DEFAULT_DOC,
                    help=f"documentation path (default: {DEFAULT_DOC})")
    ap.add_argument("--base", default=None,
                    help="override base tag or revision (default: v<VERSION>)")
    ap.add_argument("--head", default="HEAD",
                    help="target revision to compare (default: HEAD)")
    ap.add_argument("--self-test", action="store_true",
                    help="run built-in self-tests in /tmp")
    args = ap.parse_args()

    if args.self_test:
        return self_test()
    return check_repo(repo=args.repo, doc=args.doc,
                      base=args.base, head=args.head)


if __name__ == "__main__":
    sys.exit(main())
