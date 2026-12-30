# SPDX-License-Identifier: GPL-2.0-or-later
"""Coordinate two Linux initiators and one volatile NVMe/TCP target."""

import hashlib
import os
import queue
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path


def placement():
    hosts = os.getenv("FEMU_TRANSPORT_CLIENTS", "").split()
    taps = os.getenv("FEMU_TRANSPORT_TAPS", "").split()
    if not hosts and not taps:
        return None
    if (len(hosts) != 2 or hosts[0].casefold() == hosts[1].casefold() or
            not all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]*", h)
                    for h in hosts)):
        raise ValueError("specify two distinct SSH client host aliases")
    if len(taps) != 3 or not all(re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", t)
                                 for t in taps):
        raise ValueError("specify a target TAP and two client TAPs")
    return [(None, taps[0]), *zip(hosts, taps[1:])]


def remote(host, command):
    return ["ssh", "-T", "-oBatchMode=yes", "-oConnectTimeout=10",
            host, shlex.join(command)]


def preflight(nodes, files):
    # All guests must boot the same artifacts from shared absolute paths.
    expected = []
    for path in files:
        digest = hashlib.sha256()
        with open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        expected.append(digest.hexdigest())
    machines = {Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    for host, _ in nodes[1:]:
        boot = subprocess.check_output(remote(host, [
            "cat", "/proc/sys/kernel/random/boot_id"]), timeout=20,
            text=True).strip()
        if not boot or boot in machines:
            raise ValueError("cluster needs three distinct running hosts")
        machines.add(boot)
        command = remote(host, ["sha256sum", "--", *files])
        sums = subprocess.check_output(command,
                                       timeout=120, text=True)
        if [line[:64] for line in sums.splitlines()] != expected:
            raise ValueError(f"guest artifacts differ on {host}")


def network(node, directory, tap=None):
    args = []
    if tap:
        args.extend(["-netdev", f"tap,id=nic,ifname={tap},"
                     "script=no,downscript=no"])
    elif node == 1:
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
    def __init__(self, stack, node, directory, nodes, qemu, kernel, work, args):
        host, tap = nodes[node - 1] if nodes else (None, None)
        self.host = host
        self.log = Path(work) / f"guest{node}.log"
        self.lines = queue.Queue()
        command = [
            qemu, "-machine", "q35",
            "-accel", os.getenv("FEMU_GUEST_ACCEL", "tcg"),
            "-smp", "2", "-m", "768", "-nodefaults", "-display", "none",
            "-serial", "stdio", "-no-reboot", "-kernel", kernel,
            "-initrd", str(Path(work) / "initrd.gz"),
            "-append", f"{args} quiet net.ifnames=0 femu_node={node}",
        ] + network(node, directory, tap)
        if host:
            command = remote(host, ["exec", "timeout", "-k", "5", "320",
                                    *command])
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
        if self.host and self.proc.poll() is None:
            try:
                self.send("shutdown")
                self.proc.wait(timeout=5)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                pass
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
    nodes = placement()
    if nodes:
        preflight(nodes, [args[0], args[1], str(Path(args[2]) / "initrd.gz")])
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        target = Guest(stack, 1, directory, nodes, *args)
        target.expect("READY")
        clients = [Guest(stack, i, directory, nodes, *args) for i in (2, 3)]
        for client in clients:
            client.expect("READY")
        run([target], "start")
        run(clients, "attach")
        run(clients, "ublk")
        writes = run(clients, "write")
        verify(clients, writes)
        for i in range(2):
            run([clients[i]], "detach")
            survivor = [clients[1 - i]]
            if run(survivor, "check") != [writes[i]]:
                raise RuntimeError("Peer data lost on disconnect")
            writes[1 - i], = run(survivor, "write")
            run([clients[i]], "attach")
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
