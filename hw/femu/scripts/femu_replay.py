#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Replay a FEMU io_trace against a fresh RAM-backed FEMU controller."""

import argparse
import hashlib
import heapq
import json
import runpy
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from collections import Counter, deque
from fractions import Fraction
from pathlib import Path

TRACE = runpy.run_path(str(Path(__file__).with_name("femu-trace2fio.py")))
BAR = 0xe0000000
PAGE = 4096
MODES = {"bbssd": 1, "nossd": 2, "znssd": 3, "csd": 4}
TIMINGS = {"pg_rd_lat", "pg_wr_lat", "blk_er_lat", "ch_xfer_lat",
           "cmd_addr_lat", "pg_xfer_lat", "status_lat", "pcie_prop_delay_ns",
           "zns_pg_rd_lat", "zns_pg_wr_lat", "zns_blk_er_lat",
           "zns_cmd_addr_lat", "zns_pg_xfer_lat", "zns_status_lat"}


def read_trace(path):
    if not path.is_file():
        raise ValueError(f"expected a regular trace file at {path}")
    try:
        with path.open(encoding="ascii") as stream:
            rows = TRACE["parse_trace"](stream)
    except TRACE["TraceError"] as exc:
        raise ValueError(f"{path}: {exc}") from exc
    if not rows:
        raise ValueError(f"empty trace in {path}")
    return sorted(rows, key=lambda r: r.t_submit)


def workload(path, args, *, allow_append=True):
    rows = read_trace(path)
    if not (1 <= args.depth <= 1023 and args.speed > 0 and args.size_mb > 0):
        raise ValueError("need depth 1..1023 and positive speed and capacity")
    namespaces = args.namespaces
    if namespaces is None:
        namespaces = max(r.nsid for r in rows)
    if not 1 <= namespaces <= 256:
        raise ValueError("expected 1..256 namespaces")
    capacity = (args.size_mb << 20) // namespaces // args.block_size
    queues = {}
    for row in rows:
        if (row.status or row.opcode not in (0, 1, 2, 8, 0x7d) or
                not 1 <= row.sqid <= 256 or not 1 <= row.nsid <= namespaces or
                (row.opcode and (not row.nlb or
                                 row.slba + row.nlb > capacity or
                                 row.nlb * args.block_size > 512 * PAGE))):
            raise ValueError(f"{path} line {row.line}: unsupported command, "
                             "status, queue, namespace or transfer range")
        if row.opcode == 0x7d:
            if not allow_append:
                raise ValueError(
                    "append conversion changes calibration groups")
            row = row._replace(opcode=1)
        due = (row.t_submit - rows[0].t_submit) * args.speed.denominator
        queues.setdefault(row.sqid, deque()).append(
            (due // args.speed.numerator, row))
    return namespaces, queues


def command(op, cid, ns, prp1, prp2, dw10, dw11, dw12=0):
    return struct.pack("<BxHI16xQQIII12x", op, cid, ns, prp1, prp2,
                       dw10, dw11, dw12)


def write(addr, data):
    return f"write {addr} {len(data)} 0x{data.hex()}"


class Controller:
    def __init__(self, sock):
        self.sock = sock
        self.next_addr = 0x100000

    def batch(self, requests):
        # Bound outstanding replies even for hundreds of full queues.
        if len(requests) > 256:
            return [r for i in range(0, len(requests), 256)
                    for r in self.batch(requests[i:i+256])]
        self.sock.sendall(("\n".join(requests) + "\n").encode())
        replies = []
        for _ in requests:
            reply = self.reader.readline().split()
            if not reply or reply[0] != b"OK":
                raise ValueError(f"qtest command failed: {reply}")
            if len(reply) == 2:
                replies.append(reply[1])
        return replies

    def alloc(self, size):
        addr = self.next_addr
        self.next_addr += (size + PAGE - 1) // PAGE * PAGE
        if self.next_addr > 127 << 20:
            raise ValueError("DMA buffers exceed guest RAM, reduce --depth")
        return addr

    def enable(self, queues, args):
        admin = Queue(self, 0, 15)
        self.batch(["outl 0xcf8 0x80002010", f"outl 0xcfc {BAR}",
                    "outl 0xcf8 0x80002004", "outw 0xcfc 6",
                    f"writel {BAR + 36} 0xf000f",
                    f"writeq {BAR + 40} {admin.sq}",
                    f"writeq {BAR + 48} {admin.cq}",
                    f"writel {BAR + 20} 0x460001"])
        deadline = time.monotonic() + 10
        while not int(self.batch([f"readl {BAR + 28}"])[0], 0) & 1:
            if time.monotonic() > deadline:
                raise ValueError("controller did not become ready")
        active = []
        for qid, schedule in queues.items():
            q = Queue(self, qid, min(args.depth, len(schedule)))
            q.schedule = schedule.copy()
            for op, addr, flags in ((5, q.cq, 1), (1, q.sq, qid << 16 | 1)):
                cmd = command(op, op, 0, addr, 0, (q.size - 1) << 16 | qid,
                              flags)
                self.batch([admin.stage(cmd), admin.ring()])
                deadline = time.monotonic() + 10
                while not admin.complete(self, 1):
                    if time.monotonic() > deadline:
                        raise ValueError("queue setup timed out")
            q.prepare(self, args.block_size)
            active.append(q)
        return active


class Queue:
    def __init__(self, ctrl, qid, depth):
        self.qid = qid
        self.size = depth + 1
        self.sq = ctrl.alloc(self.size * 64)
        self.cq = ctrl.alloc(self.size * 16)
        self.db = BAR + 4096 + 8 * qid
        self.head = self.tail = 0
        self.phase = 1
        self.free = list(range(depth))
        self.pending = {}

    def prepare(self, ctrl, block):
        # Immutable synthetic write source. Each outstanding read has its
        # own sink, including a separate PRP list for multi-page transfers.
        self.block = block
        for op in (1, 2):
            length = max((r.nlb * block for _, r in self.schedule
                          if r.opcode == op), default=0)
            if not length:
                continue
            buffers = []
            for _ in range(1 if op == 1 else len(self.free)):
                addr = ctrl.alloc(length)
                table = 0
                if op == 1:
                    ctrl.batch([f"memset {addr} {length} 165"])
                if length > 2 * PAGE:
                    table = ctrl.alloc(PAGE)
                    entries = b"".join(struct.pack("<Q", addr + i)
                                       for i in range(PAGE, length, PAGE))
                    ctrl.batch([write(table, entries)])
                buffers.append((addr, table))
            if op == 1:
                self.source = buffers[0]
            else:
                self.sinks = buffers

    def stage(self, cmd):
        addr = self.sq + self.tail * 64
        self.tail = (self.tail + 1) % self.size
        return write(addr, cmd)

    def ring(self):
        return f"writel {self.db} {self.tail}"

    def submit(self, row):
        cid = self.free.pop()
        self.pending[cid] = row
        addr = second = 0
        if row.opcode in (1, 2):
            addr, table = self.source if row.opcode == 1 else self.sinks[cid]
            length = row.nlb * self.block
            if length > PAGE:
                second = table if length > 2 * PAGE else addr + PAGE
        lba = row.slba or 0
        return self.stage(command(row.opcode, cid, row.nsid, addr, second,
                                  lba & 0xffffffff, lba >> 32,
                                  (row.nlb or 1) - 1))

    def complete(self, ctrl, limit):
        # Read a contiguous run twice. A phase bit can land before the
        # rest of its entry, so consume only a stable prefix.
        count = min(limit, self.size - self.head, 64)
        request = f"read {self.cq + self.head * 16} {16 * count}"
        first = bytes.fromhex(ctrl.batch([request])[0][2:].decode())
        if first[14] & 1 != self.phase:
            return []
        again = bytes.fromhex(ctrl.batch([request])[0][2:].decode())
        done = []
        for i in range(0, len(first), 16):
            cid, status = struct.unpack_from("<HH", first, i + 12)
            if status & 1 != self.phase or first[i:i+16] != again[i:i+16]:
                break
            if status >> 1:
                raise ValueError(f"NVMe status {status >> 1:#x} for "
                                 f"{self.pending.get(cid, 'queue setup')}")
            done.append(cid)
        if done:
            self.head = (self.head + len(done)) % self.size
            if not self.head:
                self.phase ^= 1
            ctrl.batch([f"writel {self.db + 4} {self.head}"])
        return done


def serial_drive(ctrl, active):
    """Merge SQ schedules, preserving input order for simultaneous arrivals."""
    by_id = {q.qid: q for q in active}
    events = sorted((due, row.line, row) for q in active
                    for due, row in q.schedule)
    for due, _, row in events:
        q = by_id[row.sqid]
        # The device takes max(virtual arrival, previous completion).
        if due >= (1 << 62):
            raise ValueError("arrival outside deterministic clock range")
        ctrl.batch([f"clock_set {due + 1}", q.submit(row), q.ring()])
        deadline = time.monotonic() + 30
        while True:
            completed = q.complete(ctrl, 1)
            if completed:
                cid = completed[0]
                q.pending.pop(cid)
                q.free.append(cid)
                break
            if time.monotonic() > deadline:
                raise ValueError("serial command timed out")


def qmp(proc, command, **arguments):
    request = dict(execute=command, arguments=arguments)
    proc.stdin.write(json.dumps(request).encode() + b"\n")
    proc.stdin.flush()
    while True:
        reply = json.loads(proc.stdout.readline())
        if "error" in reply:
            raise ValueError(reply["error"])
        if "return" in reply:
            return reply["return"]


def queued_drive(ctrl, active):
    """Admit in trace order among ready SQs. Drain deadline ties first."""
    due = []
    now = sequence = late = 0
    queues = {q.qid: q for q in active}
    while True:
        arrivals = [(q.schedule[0][0], q.schedule[0][1].line, q.qid)
                    for q in active if q.schedule and q.free]
        if not arrivals and not due:
            return late
        arrival, _, qid = min(arrivals, default=(1 << 63, 0, 0))
        if due and due[0][0] <= max(now, arrival + 1):
            now = max(now, due[0][0])
            ctrl.batch([f"clock_set {now}"])
            ready = Counter()
            while due and due[0][0] <= now:
                ready[heapq.heappop(due)[1]] += 1
            timeout = time.monotonic() + 30
            for queue_id, count in sorted(ready.items()):
                q = queues[queue_id]
                while count:
                    for cid in q.complete(ctrl, count):
                        q.pending.pop(cid)
                        q.free.append(cid)
                        count -= 1
                    if time.monotonic() > timeout:
                        raise ValueError("replay completion timed out")
            continue

        if arrival >= 1 << 62:
            raise ValueError("arrival outside deterministic clock range")
        q = queues[qid]
        _, row = q.schedule.popleft()
        now = max(now, arrival + 1)
        late = max(late, now - arrival - 1)
        ctrl.batch([f"clock_set {now}", q.submit(row), q.ring()])
        sequence += 1
        timeout = time.monotonic() + 30
        while True:
            booking = qmp(ctrl.proc, "qom-get",
                          path="/machine/peripheral/disk",
                          property="x-replay-booking")
            seq, end = map(int, booking.split())
            if seq == sequence:
                heapq.heappush(due, (max(now, end), qid))
                break
            if seq > sequence or time.monotonic() > timeout:
                raise ValueError("replay booking out of sequence or timed out")


def drive(ctrl, queues, args):
    active = ctrl.enable(queues, args)
    if args.deterministic:
        if args.depth > 1:
            return queued_drive(ctrl, active)
        return serial_drive(ctrl, active)
    start = time.monotonic_ns()
    deadline = start + 30_000_000_000
    late = 0
    while active:
        now = time.monotonic_ns()
        batch = []
        earliest = None
        for q in active:
            tail = q.tail
            while q.free and q.schedule and q.schedule[0][0] <= now - start:
                due, row = q.schedule.popleft()
                earliest = due if earliest is None else min(earliest, due)
                batch.append(q.submit(row))
            if tail != q.tail:
                batch.append(q.ring())
        if batch:
            ctrl.batch(batch)
            late = max(late, time.monotonic_ns() - start - earliest)
        if not any(q.pending for q in active):
            gap = min(q.schedule[0][0] for q in active) + start - now
            if gap > 100000:
                time.sleep((gap - 100000) / 1e9)
            deadline = time.monotonic_ns() + 30_000_000_000
            continue
        for q in active:
            if q.pending:
                for cid in q.complete(ctrl, len(q.pending)):
                    q.pending.pop(cid)
                    q.free.append(cid)
                    deadline = time.monotonic_ns() + 30_000_000_000
        if time.monotonic_ns() > deadline:
            raise ValueError("no completions for 30 seconds")
        active = [q for q in active if q.schedule or q.pending]
    return late


def shape(r):
    return r.sqid, r.nsid, r.opcode, r.slba, r.nlb, r.status


def fingerprint(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            digest.update(chunk)
    return digest.hexdigest()


def replay(args, plan, timings, output):
    namespaces, queues = plan
    opts = dict(femu_mode=MODES[args.mode], queues=max(queues),
                namespaces=namespaces, devsz_mb=args.size_mb,
                lba_index=args.block_size.bit_length() - 10)
    if args.deterministic:
        if args.mode not in ("bbssd", "nossd", "znssd"):
            raise ValueError("--deterministic needs bbssd/nossd/znssd")
        opts["x-replay-clock"] = "on"
        if args.depth > 1:
            opts["x-replay-queued"] = "on"
    if args.mode == "csd":
        opts["fdm_size"] = 16
    for key, value in timings.items():
        if (key not in TIMINGS or type(value) is not int or
                not 0 <= value < 2**31):
            raise ValueError(f"invalid timing {key}={value}")
        opts[key] = value
    parent = getattr(args, "from_checkpoint", None)
    child = getattr(args, "save_checkpoint", None)
    if parent or child:
        if args.mode not in ("bbssd", "nossd"):
            raise ValueError("checkpoint replay needs bbssd or nossd")
        opts["persist_file"] = "state.img"
        if args.mode == "bbssd":
            opts["persist_ftl"] = "on"
        if not child:
            opts["persist_load_only"] = "on"
        if parent and not parent.is_file():
            raise ValueError("expected a flat checkpoint file")
    device = "femu,addr=04.0," + ",".join(f"{k}={v}" for k, v in opts.items())
    queued = args.deterministic and args.depth > 1
    if queued:
        device += ",id=disk"
    host, peer = socket.socketpair()
    with host, peer, tempfile.TemporaryDirectory() as tmp:
        state = Path(tmp) / "state.img"
        previous = None
        if parent:
            # All writes and device locks stay in a private staging directory.
            shutil.copyfile(parent, state)
            previous = state.stat().st_ino
        host.settimeout(30)
        cmd = [str(args.qemu.resolve()), "-machine", "pc,accel=qtest",
               "-nodefaults", "-display", "none", "-m", "128M",
               "-chardev", f"socket,id=io,fd={peer.fileno()}",
               "-qtest", "chardev:io", "-qtest-log", "/dev/null",
               "-qmp" if queued else "-monitor", "stdio",
               "-device", device + ",io_trace=result.csv"]
        stdout = subprocess.PIPE if queued else subprocess.DEVNULL
        with subprocess.Popen(cmd, cwd=tmp, pass_fds=(peer.fileno(),),
                              stdin=subprocess.PIPE, stdout=stdout) as proc:
            peer.close()
            try:
                ctrl = Controller(host)
                if queued:
                    ctrl.proc = proc
                    if "QMP" not in json.loads(proc.stdout.readline()):
                        raise ValueError("expected QMP greeting")
                    qmp(proc, "qmp_capabilities")
                with host.makefile("rb") as ctrl.reader:
                    late = drive(ctrl, queues, args)
                quit_cmd = b'{"execute":"quit"}\n' if queued else b"quit\n"
                proc.communicate(quit_cmd, timeout=30)
                if proc.returncode:
                    raise ValueError(f"QEMU exited with {proc.returncode}")
            finally:
                if proc.poll() is None:
                    proc.kill()
        result = Path(tmp) / "result.csv"
        actual = read_trace(result)
        expected = Counter(shape(r) for q in queues.values() for _, r in q)
        if Counter(map(shape, actual)) != expected:
            raise ValueError("completed commands differ from workload")
        # Flat persistence always commits by rename. Exit status alone
        # cannot distinguish a failed save from a successful shutdown.
        if child and (not state.is_file() or state.stat().st_ino == previous):
            raise ValueError("device did not commit a new checkpoint")
        with output.open("xb") as stream, result.open("rb") as source:
            shutil.copyfileobj(source, stream)
        if child:
            with child.open("xb") as stream, state.open("rb") as source:
                shutil.copyfileobj(source, stream)
    return dict(device=opts, depth=args.depth, speed=str(args.speed),
                commands=len(actual), max_dispatch_lag_ns=late,
                requested_span_ns=max(q[-1][0] for q in queues.values()),
                actual_span_ns=actual[-1].t_submit - actual[0].t_submit)


def options(parser):
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument(
        "--deterministic", action="store_true",
        help="device-time replay with stable admission across queues")
    parser.add_argument("--mode", choices=MODES, default="bbssd")
    parser.add_argument("--size-mb", type=int, default=64)
    parser.add_argument("--namespaces", type=int)
    parser.add_argument("--block-size", type=int, choices=(512, 4096),
                        default=512)
    parser.add_argument("--depth", type=int, default=32)
    parser.add_argument("--speed", type=Fraction, default=Fraction(1))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    options(parser)
    parser.add_argument("--from-checkpoint", type=Path)
    parser.add_argument("--save-checkpoint", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("trace", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--timing", action="append", default=[],
                        metavar="KEY=NS")
    args = parser.parse_args()
    try:
        params = dict(item.split("=", 1) for item in args.timing)
        outputs = [p.resolve() for p in (args.output, args.save_checkpoint,
                                        args.manifest) if p]
        if (len(set(outputs)) != len(outputs) or
                any(p.exists() for p in outputs)):
            raise ValueError("outputs must be distinct new files")
        info = replay(args, workload(args.trace, args),
                      {k: int(v) for k, v in params.items()}, args.output)
        if args.manifest:
            files = dict(qemu=args.qemu, workload=args.trace,
                         trace=args.output, parent=args.from_checkpoint,
                         child=args.save_checkpoint)
            info["sha256"] = {k: fingerprint(v) for k, v in files.items() if v}
            info["format"] = "femu-replay-v1"
            with args.manifest.open("x", encoding="utf-8") as stream:
                json.dump(info, stream, indent=2, sort_keys=True)
                stream.write("\n")
        print(json.dumps(info, indent=2))
    except (OSError, ValueError, OverflowError,
            subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
