#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check changelog references in a repository with two independent roots."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
CHECK = SCRIPTS / "check-changelog-hashes.py"


class ChangelogTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith("GIT_")}
        self.env.update(GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="a@test",
                        GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="a@test")
        self.git("init", "-q")
        self.tree = self.git("write-tree")
        self.left = self.git("commit-tree", self.tree, "-m", "left")
        self.right = self.git("commit-tree", self.tree, "-m", "right")
        self.tip = self.git("commit-tree", self.tree, "-p", self.left,
                            "-p", self.right, "-m", "merge")
        self.git("update-ref", "HEAD", self.tip)

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo,
                                       env=self.env, text=True).strip()

    def check(self, text, code, head="HEAD"):
        doc = self.repo / "log.md"
        doc.write_text(text)
        run = subprocess.run([sys.executable, CHECK, doc, "--head", head],
                             cwd=self.repo, env=self.env, text=True,
                             capture_output=True)
        self.assertEqual(run.returncode, code, run.stdout + run.stderr)
        return run.stdout

    def test_all_parents_and_repeats(self):
        text = (f"({self.left[:9]}, {self.right})\n"
                f"| entry | {self.tip[:8]}, {self.left[:9]} |\n")
        self.assertIn("4 hashes, 0 not found", self.check(text, 0))

    def test_unreachable_and_invalid(self):
        text = (f"({self.left}, {self.right})\n({self.right})\n"
                f"({self.tree}, deadbeef)\n")
        log = self.check(text, 1, self.left)
        self.assertIn("5 hashes, 4 not found", log)
        for line in (1, 2):
            self.assertIn(f"log.md:{line}: {self.right}", log)

    def test_empty_and_bad_head(self):
        self.check("no commits", 1)
        self.check(f"({self.left})", 1, "no-such-ref")

    def test_shallow(self):
        (self.repo / ".git/shallow").write_text(self.tip + "\n")
        self.assertIn("needs a full clone", self.check(f"({self.tip})", 1))


if __name__ == "__main__":
    unittest.main()
