#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Validate reproducibility and provenance-class manifests for NAND profiles.

Four profile provenance classes prevent unverified claims:
  - synthetic:  hand-constructed timing parameters with valid .nprof syntax
  - literature: parameters taken from a published paper or datasheet citation
  - calibrated: fitted to a drive dataset matching calib-matrix.json
  - validated:  calibrated on a fit split and verified on a distinct held-out
                or lockbox validation dataset, bound to commit and config

Usage:
  calib-profile-manifest.py --self-test
  calib-profile-manifest.py --verify MANIFEST.json [--matrix FILE]
"""

import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict

CLASSES = ("synthetic", "literature", "calibrated", "validated")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{7,40}$")


class ManifestError(Exception):
    """Raised when a profile manifest violates its provenance class rules."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_nprof_header(path: Path) -> Dict[str, str]:
    if not path.is_file():
        raise ManifestError(f"missing profile file: {path}")
    kv: Dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith((";", "#", "source.")):
            continue
        line = re.split(r"[;#]", line, maxsplit=1)[0].strip()
        if "=" not in line:
            raise ManifestError(f"{path}: malformed line '{raw}'")
        k, v = [x.strip() for x in line.split("=", 1)]
        kv[k] = v
    for req in (
        "femu_nand_profile",
        "name",
        "nand_type",
        "read_ns",
        "program_ns",
        "erase_ns",
    ):
        if req not in kv:
            raise ManifestError(f"{path}: missing required key '{req}'")
    return kv


def verify_manifest(
    manifest_path: Path, matrix_path: Path
) -> Dict[str, Any]:
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (not isinstance(doc, dict) or
            type(doc.get("femu_profile_manifest")) is not int or
            doc["femu_profile_manifest"] != 1):
        raise ManifestError("expected femu_profile_manifest = 1")

    cls = doc.get("profile_class")
    if not isinstance(cls, str) or cls not in CLASSES:
        raise ManifestError(f"unknown profile_class '{cls}'")

    prof_rel = doc.get("profile_path")
    if not isinstance(prof_rel, str) or not prof_rel:
        raise ManifestError("missing profile_path")
    prof_path = (manifest_path.parent / prof_rel).resolve()
    nprof = parse_nprof_header(prof_path)

    if "profile_class" in nprof and nprof["profile_class"] != cls:
        raise ManifestError(
            f"nprof profile_class '{nprof['profile_class']}' "
            f"differs from manifest '{cls}'"
        )

    want_sha = doc.get("profile_sha256", "")
    if not isinstance(want_sha, str) or not HEX64.fullmatch(want_sha):
        raise ManifestError("invalid profile_sha256")
    got_sha = sha256_file(prof_path)
    if got_sha != want_sha:
        raise ManifestError(
            f"profile_sha256 mismatch: {got_sha} != {want_sha}"
        )

    if cls in ("literature", "calibrated", "validated"):
        cit = doc.get("citation", "")
        if not isinstance(cit, str) or len(cit.strip()) < 8:
            raise ManifestError(f"{cls} profile requires non-empty citation")

    if cls in ("calibrated", "validated"):
        mat_sha = sha256_file(matrix_path)
        if doc.get("matrix_sha256") != mat_sha:
            raise ManifestError("matrix_sha256 does not match calib-matrix")
        fit_sha = doc.get("fit_dataset_sha256", "")
        if not isinstance(fit_sha, str) or not HEX64.fullmatch(fit_sha):
            raise ManifestError(f"{cls} profile requires fit_dataset_sha256")
        metrics = doc.get("fit_max_rel_error_pct")
        if type(metrics) not in (int, float) or not 0 <= metrics <= 30:
            raise ManifestError(
                "fit_max_rel_error_pct must be within [0, 30]"
            )

    if cls == "validated":
        val_sha = doc.get("validation_dataset_sha256", "")
        if not isinstance(val_sha, str) or not HEX64.fullmatch(val_sha):
            raise ManifestError(
                "validated profile requires validation_dataset_sha256"
            )
        if val_sha == doc.get("fit_dataset_sha256"):
            raise ManifestError(
                "validation_dataset_sha256 must be distinct from fit split"
            )
        commit = doc.get("commit_sha", "")
        if not isinstance(commit, str) or not HEX40.fullmatch(commit):
            raise ManifestError("validated profile requires commit_sha")
        config = doc.get("config_digest", "")
        if not isinstance(config, str) or not HEX64.fullmatch(config):
            raise ManifestError("validated profile requires config_digest")

    return {"name": nprof["name"], "profile_class": cls, "sha256": got_sha}


def run_self_test() -> int:
    default_matrix = Path(__file__).with_name("calib-matrix.json")
    mat_sha = sha256_file(default_matrix)
    fit_sha = "a" * 64
    val_sha = "b" * 64
    cfg_sha = "c" * 64

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        prof = tmp / "sample.nprof"
        prof.write_text(
            "femu_nand_profile = 2\n"
            "name = sample-tlc\n"
            "nand_type = tlc\n"
            "read_ns = 45000\n"
            "program_ns = 210000\n"
            "erase_ns = 2500000\n"
            "cmd_addr_ns = 0\n"
            "xfer_ns = 0\n"
            "status_ns = 0\n",
            encoding="utf-8",
        )
        psha = sha256_file(prof)
        mpath = tmp / "manifest.json"

        def write_and_check(doc: Dict[str, Any]) -> None:
            mpath.write_text(json.dumps(doc), encoding="utf-8")
            verify_manifest(mpath, default_matrix)

        # 1. Validated manifest passes when all evidence fields hold.
        valid_doc = {
            "femu_profile_manifest": 1,
            "profile_class": "validated",
            "profile_path": "sample.nprof",
            "profile_sha256": psha,
            "citation": "Datacenter TLC Spec rev 2.1",
            "matrix_sha256": mat_sha,
            "fit_dataset_sha256": fit_sha,
            "fit_max_rel_error_pct": 8.5,
            "validation_dataset_sha256": val_sha,
            "commit_sha": "d6a7f4e24",
            "config_digest": cfg_sha,
        }
        write_and_check(valid_doc)
        for key, value in [
            ("femu_profile_manifest", True),
            ("fit_dataset_sha256", int("1" * 64)),
            ("validation_dataset_sha256", val_sha + "\n"),
            ("commit_sha", 1234567),
            ("config_digest", int("2" * 64)),
            ("fit_max_rel_error_pct", True),
            ("fit_max_rel_error_pct", float("nan")),
        ]:
            try:
                write_and_check({**valid_doc, key: value})
            except ManifestError:
                continue
            raise AssertionError(f"accepted malformed {key}")

        # 2. Planted fault: validated reusing fit dataset as validation -> fail.
        bad_leak = dict(valid_doc, validation_dataset_sha256=fit_sha)
        caught = False
        try:
            write_and_check(bad_leak)
        except ManifestError:
            caught = True
        if not caught:
            print("self-test missed fit/validation split leak", file=sys.stderr)
            return 1

        # 3. Planted fault: literature without citation -> fail.
        bad_lit = {
            "femu_profile_manifest": 1,
            "profile_class": "literature",
            "profile_path": "sample.nprof",
            "profile_sha256": psha,
        }
        caught = False
        try:
            write_and_check(bad_lit)
        except ManifestError:
            caught = True
        if not caught:
            print("self-test missed missing citation", file=sys.stderr)
            return 1

        # 4. Planted fault: calibrated with tampered profile hash -> fail.
        bad_hash = dict(valid_doc, profile_class="calibrated",
                        profile_sha256="f" * 64)
        caught = False
        try:
            write_and_check(bad_hash)
        except ManifestError:
            caught = True
        if not caught:
            print("self-test missed profile_sha256 mismatch", file=sys.stderr)
            return 1

    print("calib-profile-manifest: self-test ok (11 cases)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--verify", type=Path, help="manifest JSON path")
    ap.add_argument(
        "--matrix",
        type=Path,
        default=Path(__file__).with_name("calib-matrix.json"),
    )
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.verify:
        ap.error("one of --self-test or --verify is required")

    try:
        res = verify_manifest(args.verify.resolve(), args.matrix.resolve())
    except (OSError, ValueError, ManifestError) as exc:
        print(f"calib-profile-manifest: FAIL: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(res, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
