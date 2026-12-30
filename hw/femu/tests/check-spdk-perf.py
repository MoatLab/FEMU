#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the SPDK comparison command without a physical device."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check-spdk-perf.py"
RUN = """VERIFIED
READY
[warmup] 1000000 IOPS, 3906.25 MiB/s
1000000 IOPS, 3906.25 MiB/s
PCIE dev NSID 1 from core 0: 1000000 3906.25 4 2 15
Total : 1000000 3906.25 4 2 15
Summary latency data for PCIE dev NSID 1 from core 0:
 99.00000% :   8.000us
DONE
GUEST-EXIT 0
"""


class CompareTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)
        self.config = dict(host="test", mode="bbssd", workload="randread",
                           placement="fixed", geometry="test", workers=1,
                           block_bytes=4096, depth=4, seconds=2, warmup=1)
        self.write("base", [RUN] * 3)

    def write(self, name, samples):
        logs = []
        for index, run in enumerate(samples):
            logs.append(f"{name}-{index}.log")
            (self.path / logs[-1]).write_text(logs[-1] + "\n" + run)
        (self.path / name).write_text(json.dumps(dict(config=self.config,
                                                     logs=logs)))

    def check(self, code):
        result = subprocess.run([sys.executable, str(SCRIPT), "base", "new",
                                 "--max-iops-drop-pct", "5",
                                 "--max-latency-rise-pct", "10"],
                                cwd=self.path, capture_output=True, text=True)
        self.assertEqual(result.returncode, code, result.stderr + result.stdout)
        return result.stdout

    def test_median_and_thresholds(self):
        slow = RUN.replace("1000000", "900000").replace("3906.25", "3515.625")
        self.write("new", [RUN, RUN, slow])
        self.check(0)
        self.write("new", [RUN, slow, slow])
        self.assertTrue(json.loads(self.check(1))["iops"]["regression"])
        self.write("new", [RUN.replace("8.000us", "9.000us")] * 3)
        result = json.loads(self.check(1))
        self.assertTrue(result["max_worker_p99_us"]["regression"])

    def test_invalid_inputs(self):
        for bad in ("VERIFIED", "GUEST-EXIT 0", "99.00000%", "Total"):
            self.write("new", [RUN, RUN, RUN.replace(bad, "")])
            self.check(2)
        self.write("new", [RUN] * 3)
        copy = (self.path / "base-1.log").read_bytes()
        (self.path / "new-0.log").write_bytes(copy)
        self.check(2)
        self.config["mode"] = "fdp"
        self.write("new", [RUN] * 3)
        self.check(2)


if __name__ == "__main__":
    unittest.main()
