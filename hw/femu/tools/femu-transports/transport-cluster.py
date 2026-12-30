# SPDX-License-Identifier: GPL-2.0-or-later
"""Coordinate two Linux initiators and one volatile NVMe/TCP target."""

import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path


def network(node, directory):
    args = []
    if node == 1:
        args.extend(["-netdev", "hubport,id=nic,hubid=0"])
        for i in (2, 3):
            args.extend([
                "-netdev", f"stream,id=peer{i},server=on,addr.type=unix,"
                f"addr.path={directory}/{i}",
                "-netdev", f"hubport,id=hub{i},hubid=0,netdev=peer{i}",
            ])
    else:
        args.extend(["-netdev", "stream,id=nic,server=off,addr.type=unix,"
                     f"addr.path={directory}/{node}"])
    mac = f"52:54:00:01:00:0{node}"
    return args + ["-device", f"virtio-net-pci,netdev=nic,mac={mac}"]


class Guest:
    def __init__(self, stack, node, directory, qemu, kernel, work, args):
        self.log = Path(work) / f"guest{node}.log"
        self.lines = queue.Queue()
        command = [
            qemu, "-machine", "q35",
            "-accel", os.getenv("FEMU_GUEST_ACCEL", "tcg"),
            "-smp", "2", "-m", "768", "-nodefaults", "-display", "none",
            "-serial", "stdio", "-no-reboot", "-kernel", kernel,
            "-initrd", str(Path(work) / "initrd.gz"),
            "-append", f"{args} quiet net.ifnames=0 femu_node={node}",
        ] + network(node, directory)
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT,
                                     text=True, errors="replace")
        stack.callback(self.close)
        self.reader = threading.Thread(target=self.record, daemon=True)
        self.reader.start()

    def record(self):
        try:
            with self.log.open("w", buffering=1) as log:
                for line in self.proc.stdout:
                    log.write(line)
                    self.lines.put(line.strip())
        finally:
            self.lines.put(None)

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.reader.join()
        self.proc.stdout.close()
        self.proc.stdin.close()

    def expect(self, marker):
        deadline = time.monotonic() + 60
        digest = None
        while True:
            try:
                remaining = max(0, deadline - time.monotonic())
                line = self.lines.get(timeout=remaining)
            except queue.Empty:
                msg = f"Waiting for {marker} in {self.log}"
                raise TimeoutError(msg) from None
            if line == marker:
                return digest
            if line in (None, "FAILED") or line.startswith("DONE "):
                msg = f"Expected {marker}, got {line} in {self.log}"
                raise RuntimeError(msg)
            if re.match(r"^[0-9a-f]{64}  /tmp/", line):
                digest = line[:64]

    def send(self, step):
        print(step, file=self.proc.stdin, flush=True)


def run(guests, step, restart=None):
    for guest in guests:
        guest.send(step)
    if restart:
        for guest in guests:
            guest.expect("PENDING")
        run([restart], "start")
    return [guest.expect("DONE " + step) for guest in guests]


def verify(clients, writes):
    if None in writes or run(clients, "check") != writes[::-1]:
        raise RuntimeError("Peer readback mismatch")


def main(*args):
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        target = Guest(stack, 1, directory, *args)
        target.expect("READY")
        clients = [Guest(stack, i, directory, *args) for i in (2, 3)]
        for client in clients:
            client.expect("READY")
        run([target], "start")
        run(clients, "attach")
        run(clients, "ublk")
        writes = run(clients, "write")
        verify(clients, writes)
        run(clients[:1], "detach")
        if run(clients[1:], "check") != writes[:1]:
            raise RuntimeError("Peer data lost on disconnect")
        run(clients[:1], "attach")
        verify(clients, writes)
        for cycle, action in enumerate(("stop", "stop", "stop", "crash"), 1):
            run([target], action)
            verify(clients, run(clients, "outage", restart=target))
            run(clients, "ublk")
            print(f"PASS target restart {cycle} ({action})", flush=True)
        run(clients, "detach")
        run([target], "stop")
        print("PASS transport cluster")


if __name__ == "__main__":
    main(*sys.argv[1:])
