# SPDX-License-Identifier: GPL-2.0-or-later
import hashlib
import os
from pathlib import Path
import runpy
import shlex
import unittest
from unittest.mock import patch


cluster = runpy.run_path(str(Path(__file__).with_name("transport-cluster.py")))


class ClusterTest(unittest.TestCase):
    @patch.dict(os.environ, {}, clear=True)
    def test_network(self):
        self.assertIsNone(cluster["placement"]())
        self.assertIn("hubport,id=nic,hubid=0", cluster["network"](1, "/tmp"))
        os.environ["FEMU_TRANSPORT_CLIENTS"] = "a b"
        with self.assertRaises(ValueError):
            cluster["placement"]()
        os.environ["FEMU_TRANSPORT_TAPS"] = "t0 t1 t2"
        self.assertEqual(cluster["placement"]()[2], ("b", "t2"))
        self.assertIn("tap,id=nic,ifname=t1,script=no,downscript=no",
                      cluster["network"](2, "/tmp", "t1"))
        for invalid in ("A a", "-t b", "a", "a b c"):
            os.environ["FEMU_TRANSPORT_CLIENTS"] = invalid
            with self.assertRaises(ValueError):
                cluster["placement"]()
        command = ["exec", "/shared/qemu", "-append", "femu_node=1 quiet"]
        self.assertEqual(shlex.split(cluster["remote"]("a", command)[-1]),
                         command)

    @patch("subprocess.check_output")
    def test_preflight(self, check):
        nodes = [(None, "t0"), ("a", "t1"), ("b", "t2")]
        digest = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        check.side_effect = ["first", digest, "second", digest]
        cluster["preflight"](nodes, [__file__])
        for replies in (["first", digest, "first"], ["first", "changed"]):
            check.side_effect = replies
            with self.assertRaises(ValueError):
                cluster["preflight"](nodes, [__file__])


if __name__ == "__main__":
    unittest.main()
