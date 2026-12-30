#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Benchmark multi-TiB sparse FEMU realization, I/O, TRIM, and checkpoints.

Drives QEMU over QTest + QMP UNIX sockets to measure:
  1. Realize + NVMe controller enable VmSize / VmRSS / VmHWM
  2. Spread 32 KiB writes + read-back byte verification across the full LBA span
  3. NVMe DSM Deallocate (TRIM) deterministic zero verification + post-TRIM RSS
  4. Schema 3 (PERSIST_F_SPARSE) checkpoint file size and peak restore VmHWM

Usage:
  femu-scale-bench.py --self-test
  femu-scale-bench.py --qemu QEMU --check-recovery-peer OTHER_QEMU
  femu-scale-bench.py --qemu QEMU --check-enospc
  femu-scale-bench.py --qemu QEMU --migrate-gib 1,4,8,16 --stage-ftl
  femu-scale-bench.py --qemu BUILD/qemu-system-x86_64 [--sizes-tb 8,32,100]
                      [--mappings page,coarse-iu] [--out FILE]
                      [--use-memdev | --sparse-file | --metaonly]

Set TMPDIR to a filesystem supporting the full logical file length for
--sparse-file. Both alternate backends omit checkpoint and restore metrics.
"""

import argparse
import base64
from contextlib import ExitStack
import json
import math
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

_FEMU_DIR = Path(__file__).resolve().parents[1]
if str(_FEMU_DIR) not in sys.path:
    sys.path.insert(0, str(_FEMU_DIR))

from pyfemu.qmp import QmpClient, QmpError  # noqa: E402

BAR = 0xE0000000
PAGE = 4096


def parse_proc_status_text(text: str) -> Dict[str, int]:
    info: Dict[str, int] = {}
    for line in text.splitlines():
        for key in ("VmSize", "VmRSS", "VmHWM"):
            if line.startswith(key + ":"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    info[key] = int(parts[1])
    return info


def read_proc_rss_kib(pid: int) -> Dict[str, int]:
    return parse_proc_status_text(
        Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    )


def scale_geometry(tb: int) -> Dict[str, int]:
    """Compute a 25%-overprovisioned sparse BBSSD geometry for @tb TiB."""
    if tb <= 0:
        raise ValueError("capacity in TiB must be positive")
    devsz_mb = tb * 1024 * 1024
    nchs = 16
    luns_per_ch = 8
    pls_per_lun = 4
    pgs_per_blk = 4096
    line_mb = (nchs * luns_per_ch * pls_per_lun * pgs_per_blk * PAGE) // (
        1024 * 1024
    )
    raw_target_mb = math.ceil(devsz_mb * 1.25)
    blks_per_pl = max(64, math.ceil(raw_target_mb / line_mb))
    return {
        "devsz_mb": devsz_mb,
        "nchs": nchs,
        "luns_per_ch": luns_per_ch,
        "pls_per_lun": pls_per_lun,
        "pgs_per_blk": pgs_per_blk,
        "blks_per_pl": blks_per_pl,
    }


def spread_lba_extents(
    total_lbas: int, count: int, extent_lbas: int
) -> List[int]:
    """Spread @count non-overlapping @extent_lbas ranges across [0, total)."""
    if count <= 0 or extent_lbas <= 0:
        raise ValueError("count and extent_lbas must be positive")
    if total_lbas < count * extent_lbas:
        raise ValueError("namespace too small for requested spread extents")
    if count == 1:
        return [0]
    max_start = total_lbas - extent_lbas
    align = max(extent_lbas, 64)
    out: List[int] = []
    for i in range(count):
        raw = (max_start * i) // (count - 1)
        aligned = (raw // align) * align
        if out and aligned < out[-1] + extent_lbas:
            aligned = out[-1] + align
        if aligned + extent_lbas > total_lbas:
            aligned = total_lbas - extent_lbas
        out.append(aligned)
    return out


def nvme_sqe(
    op: int,
    cid: int,
    nsid: int,
    prp1: int,
    prp2: int,
    dw10: int,
    dw11: int = 0,
    dw12: int = 0,
) -> bytes:
    return struct.pack(
        "<BxHI16xQQIII12x", op, cid, nsid, prp1, prp2, dw10, dw11, dw12
    )


def migration_payload(slba: int, retry: bool = False) -> bytes:
    """Tag every 4 KiB page by LBA, including after the CID wraps."""
    generation = (1 << 63) if retry else 0
    return b"".join(struct.pack("<Q", generation | (slba + i + 1)) * (PAGE // 8)
                    for i in range(8))


class MiniQtestNvme:
    """Minimal QTest + QMP client driving BAR0 NVMe admin and I/O queues."""

    def __init__(self, qt_conn: socket.socket, qmp_conn: socket.socket):
        self.qt = qt_conn
        self.qt_r = qt_conn.makefile("rb")
        self.qmp_client = QmpClient(qmp_conn, timeout=30.0)
        self.next_dma = 0x100000
        self.cid = 1
        self.asq = self._alloc(16 * 64)
        self.acq = self._alloc(16 * 16)
        self.at = 0
        self.ah = 0
        self.ap = 1
        self.isq = self._alloc(16 * 64)
        self.icq = self._alloc(16 * 16)
        self.it = 0
        self.ih = 0
        self.ip = 1
        self.wbuf = self._alloc(8 * PAGE)
        self.rbuf = self._alloc(8 * PAGE)
        self.prp_w = self._alloc(PAGE)
        self.prp_r = self._alloc(PAGE)
        self.dsm_buf = self._alloc(PAGE)

    def _alloc(self, size: int) -> int:
        addr = self.next_dma
        self.next_dma += ((size + PAGE - 1) // PAGE) * PAGE
        return addr

    def qmp_call(
        self, execute: str, arguments: Optional[Dict[str, object]] = None
    ) -> Dict[str, object]:
        return self.qmp_client.cmd(execute, arguments)

    def qt_batch(self, cmds: List[str]) -> List[bytes]:
        self.qt.sendall(("\n".join(cmds) + "\n").encode("ascii"))
        out: List[bytes] = []
        for c in cmds:
            line = self.qt_r.readline().split()
            if not line or line[0] != b"OK":
                raise RuntimeError(f"qtest '{c}' failed: {line}")
            out.append(line[1] if len(line) > 1 else b"")
        return out

    def qt_write(self, addr: int, data: bytes) -> None:
        # Keep short queue entries in hex. Bulk data uses QTest's shorter
        # base64 representation, including the source migration fill.
        if len(data) >= PAGE:
            encoded = base64.b64encode(data).decode("ascii")
            self.qt_batch([f"b64write {addr} {len(data)} {encoded}"])
        else:
            self.qt_batch([f"write {addr} {len(data)} 0x{data.hex()}"])

    def qt_read(self, addr: int, length: int) -> bytes:
        if length >= PAGE:
            raw = self.qt_batch([f"b64read {addr} {length}"])[0]
            data = base64.b64decode(raw, validate=True)
        else:
            raw = self.qt_batch([f"read {addr} {length}"])[0]
            if raw.startswith(b"0x"):
                raw = raw[2:]
            data = bytes.fromhex(raw.decode("ascii"))
        if len(data) != length:
            raise RuntimeError(f"QTest read {len(data)} bytes, wanted {length}")
        return data

    def enable_and_create_ioq(self, irq=False) -> None:
        # PCI slot 4 (devfn 0x20 -> 0x80002000) BAR0 + Bus Master + Memory
        self.qt_batch(
            [
                "outl 0xcf8 0x80002010",
                f"outl 0xcfc {BAR}",
                "outl 0xcf8 0x80002004",
                "outw 0xcfc 6",
                f"writel {BAR + 0x24} 0x000f000f",
                f"writeq {BAR + 0x28} {self.asq}",
                f"writeq {BAR + 0x30} {self.acq}",
                f"writel {BAR + 0x14} 0x00460001",
            ]
        )
        deadline = time.monotonic() + 20.0
        while True:
            csts = int(self.qt_batch([f"readl {BAR + 0x1c}"])[0], 0)
            if csts & 1:
                break
            if time.monotonic() > deadline:
                raise RuntimeError("timeout waiting for CSTS.RDY=1")
            time.sleep(0.005)

        # Create I/O CQ 1 and SQ 1 (size 16 -> 0-based 15)
        self._admin_cmd(nvme_sqe(0x05, self._next_cid(), 0, self.icq, 0,
                                 (15 << 16) | 1, 3 if irq else 1))
        self._admin_cmd(nvme_sqe(0x01, self._next_cid(), 0, self.isq, 0,
                                 (15 << 16) | 1, (1 << 16) | 1))

        # Populate PRP lists for 8-page (32 KiB) read/write buffers
        w_prps = b"".join(
            struct.pack("<Q", self.wbuf + i * PAGE) for i in range(1, 8)
        )
        r_prps = b"".join(
            struct.pack("<Q", self.rbuf + i * PAGE) for i in range(1, 8)
        )
        self.qt_write(self.prp_w, w_prps)
        self.qt_write(self.prp_r, r_prps)

    def disable_controller(self) -> None:
        self.qt_batch([f"writel {BAR + 0x14} 0x00460000"])
        deadline = time.monotonic() + 20.0
        while True:
            csts = int(self.qt_batch([f"readl {BAR + 0x1c}"])[0], 0)
            if (csts & 1) == 0:
                break
            if time.monotonic() > deadline:
                raise RuntimeError("timeout waiting for CSTS.RDY=0")
            time.sleep(0.005)

    def _next_cid(self) -> int:
        cid = self.cid
        self.cid = (self.cid + 1) & 0xFFFF or 1
        return cid

    def _submit_admin(self, sqe: bytes) -> None:
        slot = self.asq + self.at * 64
        self.at = (self.at + 1) % 16
        self.qt_batch(
            [
                f"write {slot} 64 0x{sqe.hex()}",
                f"writel {BAR + 0x1000} {self.at}",
            ]
        )

    def _admin_cmd(self, sqe: bytes) -> int:
        self._submit_admin(sqe)
        return self._poll_cq(self.acq, BAR + 0x1004, True)

    def _io_cmd(self, sqe: bytes) -> int:
        slot = self.isq + self.it * 64
        self.it = (self.it + 1) % 16
        self.qt_batch(
            [
                f"write {slot} 64 0x{sqe.hex()}",
                f"writel {BAR + 0x1008} {self.it}",
            ]
        )
        cid = struct.unpack_from("<H", sqe, 2)[0]
        return self._poll_cq(self.icq, BAR + 0x100C, False, cid)

    def _poll_cq(self, cq_base: int, cq_db: int, is_admin: bool,
                 expected_cid: Optional[int] = None) -> int:
        head = self.ah if is_admin else self.ih
        phase = self.ap if is_admin else self.ip
        deadline = time.monotonic() + 30.0
        while True:
            cqe = self.qt_read(cq_base + head * 16, 16)
            status_p = struct.unpack_from("<H", cqe, 14)[0]
            if (status_p & 1) == phase:
                if expected_cid is not None:
                    sqid, cid = struct.unpack_from("<HH", cqe, 10)
                    if (sqid, cid) != (1, expected_cid):
                        raise RuntimeError(
                            f"expected SQ1 CID {expected_cid}, "
                            f"got SQ{sqid} CID {cid}"
                        )
                head = (head + 1) % 16
                if head == 0:
                    phase ^= 1
                if is_admin:
                    self.ah, self.ap = head, phase
                else:
                    self.ih, self.ip = head, phase
                self.qt_batch([f"writel {cq_db} {head}"])
                sc = (status_p >> 1) & 0x7FF
                if sc != 0:
                    raise RuntimeError(
                        f"NVMe command failed with status {sc:#x}"
                    )
                return sc
            if time.monotonic() > deadline:
                raise RuntimeError("NVMe CQ completion timeout")
            time.sleep(0.0005)

    def write_32k(self, slba_4k: int, fill_byte: int,
                  nsid: int = 1) -> None:
        self.write_payload_32k(slba_4k, bytes([fill_byte]) * (8 * PAGE), nsid)

    def write_payload_32k(self, slba_4k: int, payload: bytes,
                          nsid: int = 1) -> None:
        if len(payload) != 8 * PAGE:
            raise ValueError("expected 32 KiB of NVMe data")
        self.qt_write(self.wbuf, payload)
        sqe = nvme_sqe(
            0x01,
            self._next_cid(),
            nsid,
            self.wbuf,
            self.prp_w,
            slba_4k & 0xFFFFFFFF,
            (slba_4k >> 32) & 0xFFFFFFFF,
            7,
        )
        self._io_cmd(sqe)

    def read_32k(self, slba_4k: int, nsid: int = 1) -> bytes:
        sqe = nvme_sqe(
            0x02,
            self._next_cid(),
            nsid,
            self.rbuf,
            self.prp_r,
            slba_4k & 0xFFFFFFFF,
            (slba_4k >> 32) & 0xFFFFFFFF,
            7,
        )
        self._io_cmd(sqe)
        return self.qt_read(self.rbuf, 8 * PAGE)

    def dealloc_32k(self, slba_4k: int, nsid: int = 1) -> None:
        rng = struct.pack("<IIQ", 0, 8, slba_4k)
        self.qt_write(self.dsm_buf, rng)
        # Opcode 0x09 DSM: NR=0 (1 range), AD=bit 2 (0x4)
        sqe = nvme_sqe(0x09, self._next_cid(), nsid, self.dsm_buf,
                       0, 0, 0x4, 0)
        self._io_cmd(sqe)

    def check_namespace_maps(self, counts):
        rows = self.qmp_client.execute("qom-get", {
            "path": "/machine/peripheral/scale0",
            "property": "x-ftl-check-all"})
        actual = [tuple(map(int, row.split())) for row in rows.splitlines()]
        wanted = [(nsid, count, 0, 0) for nsid, count in counts.items()]
        if (any(len(row) != 8 or row[5] for row in actual) or
                [row[:4] for row in actual] != wanted):
            raise RuntimeError(f"mappings {actual} != {wanted}")

    def ftl_check(self) -> Tuple[int, int, int]:
        rsp = self.qmp_call(
            "qom-get",
            {
                "path": "/machine/peripheral/scale0",
                "property": "x-ftl-check",
            },
        )
        if "return" not in rsp:
            raise RuntimeError(f"x-ftl-check failed: {rsp}")
        parts = str(rsp["return"]).split()
        return int(parts[0]), int(parts[1]), int(parts[2])


def launch_qemu_case(
    qemu: Path,
    tb: int,
    mapping: str,
    use_memdev: bool,
    ckpt_path: Optional[Path],
    qt_sock_path: Path,
    qmp_sock_path: Path,
    sparse_file: bool = False,
) -> Tuple[subprocess.Popen, socket.socket, socket.socket]:
    geo = scale_geometry(tb)
    dev_props = [
        "femu",
        "id=scale0",
        "bus=pci.0",
        "addr=4",
        "femu_mode=1",
        f"devsz_mb={geo['devsz_mb']}",
        "secsz=512",
        "secs_per_pg=8",
        "lba_index=3",
        f"nchs={geo['nchs']}",
        f"luns_per_ch={geo['luns_per_ch']}",
        f"pls_per_lun={geo['pls_per_lun']}",
        f"pgs_per_blk={geo['pgs_per_blk']}",
        f"blks_per_pl={geo['blks_per_pl']}",
        "sparse_maps=on",
        "oncs=0x1f",
        "dlfeat=1",
    ]
    if sparse_file:
        store = qt_sock_path.with_name("payload.bin")
        dev_props.extend(["backend_mode=sparse-file", f"backend_file={store}"])
    elif ckpt_path is None:
        dev_props.append("backend_mode=metaonly")
    else:
        dev_props.extend(["persist_ftl=on", f"persist_file={ckpt_path}"])
    if mapping == "coarse-iu":
        dev_props.extend(["mapping=coarse-iu", "iu_pages=8"])
    else:
        dev_props.append("mapping=page")

    cmd = [
        str(qemu),
        "-machine",
        "pc,accel=qtest",
        "-nodefaults",
        "-display",
        "none",
        "-m",
        "256M",
    ]
    if use_memdev:
        cmd.extend(
            [
                "-object",
                f"memory-backend-ram,id=mb0,size={geo['devsz_mb']}M,"
                "reserve=off",
            ]
        )
        dev_props.append("memdev=mb0")
    elif ckpt_path is not None:
        dev_props.append("backend_reserve=off")

    cmd.extend(["-device", ",".join(dev_props)])
    return launch_qtest(cmd, qt_sock_path, qmp_sock_path)


def launch_qtest(
    cmd: List[str], qt_sock_path: Path, qmp_sock_path: Path
) -> Tuple[subprocess.Popen, socket.socket, socket.socket]:
    qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    qmp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    qt_srv.bind(str(qt_sock_path))
    qmp_srv.bind(str(qmp_sock_path))
    qt_srv.listen(1)
    qmp_srv.listen(1)
    qt_srv.settimeout(30.0)
    qmp_srv.settimeout(30.0)

    cmd.extend(
        [
            "-qtest",
            f"unix:{qt_sock_path}",
            "-qtest-log",
            "/dev/null",
            "-qmp",
            f"unix:{qmp_sock_path}",
        ]
    )

    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        qt_conn, _ = qt_srv.accept()
        qmp_conn, _ = qmp_srv.accept()
        qt_conn.settimeout(30.0)
        qmp_conn.settimeout(30.0)
        return proc, qt_conn, qmp_conn
    except Exception:
        if proc.poll() is None:
            proc.kill()
        _, err = proc.communicate()
        raise RuntimeError(
            f"QEMU failed to start: {err.strip()}"
        )
    finally:
        qt_srv.close()
        qmp_srv.close()


def open_nvme(stack, cmd, qt_path, qmp_path):
    """Run a disposable controller and release its sockets on every exit."""
    proc, qt, qmp = launch_qtest(cmd, qt_path, qmp_path)

    def shutdown():
        # A timed-out command can also stall the controller's exit drain.
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    stack.enter_context(proc)
    stack.callback(shutdown)
    stack.enter_context(qt)
    stack.enter_context(qmp)
    drv = MiniQtestNvme(qt, qmp)
    stack.callback(drv.qt_r.close)
    stack.callback(drv.qmp_client.close)
    return proc, drv


def check_stream_v3(qemu: Path) -> None:
    """Check framing against an actual file migration from a running FTL."""
    base = [
        str(qemu), "-machine", "pc,accel=qtest", "-nodefaults", "-display",
        "none", "-m", "64M", "-device",
        "femu,id=scale0,bus=pci.0,addr=4,femu_mode=1,devsz_mb=16,"
        "secsz=512,secs_per_pg=8,lba_index=3,nchs=4,luns_per_ch=4,"
        "pls_per_lun=1,pgs_per_blk=256,blks_per_pl=80,migratable=on,"
        "mig_file_staging=on,mig_stream_v3=on",
    ]
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        image = root / "snapshot"
        with ExitStack() as stack:
            _, src = open_nvme(stack, base.copy(), root / "qt", root / "qmp")
            src.enable_and_create_ioq()
            src.write_32k(0, 0xac)
            src.qmp_client.execute("migrate", {"uri": "file:" + str(image)})
            deadline = time.monotonic() + 30
            while True:
                result = src.qmp_client.execute("query-migrate")
                if result["status"] == "completed":
                    break
                if (result["status"] in ("failed", "cancelled") or
                        time.monotonic() > deadline):
                    raise RuntimeError(f"cannot create migration file {result}")
                time.sleep(0.05)

        data = image.read_bytes()
        first = data.index(b"FEMUFTL1") - 20
        total, count, size = struct.unpack_from(">QIQ", data, first - 20)
        if count != 1 or size != total:
            raise RuntimeError("unexpected FTL envelope")
        pos = first
        frames = []
        left = size
        while left:
            idx, off, length, _ = struct.unpack_from(">IQII", data, pos)
            if idx or off != size - left or not 0 < length <= min(65536, left):
                raise RuntimeError("unexpected FTL batch")
            end = pos + 20 + length
            frames.append(data[pos:end])
            pos = end
            left -= length
        if data[pos:pos + 8] != b"FEND" + bytes(4) or len(frames) < 3:
            raise RuntimeError("missing FTL trailer or batches")

        def reject(label, changed, reason, legacy=False):
            candidate = root / "incoming"
            candidate.write_bytes(changed)
            cmd = base.copy()
            if legacy:
                cmd[-1] = cmd[-1].replace("mig_stream_v3=on",
                                          "mig_stream_v3=off")
            cmd += ["-qtest", "null", "-incoming", "file:" + str(candidate)]
            run = subprocess.run(cmd, capture_output=True, timeout=15)
            if run.returncode != 1 or reason.encode() not in run.stderr:
                raise RuntimeError(f"{label} failed {run.stderr[-512:]!r}")

        batch = "invalid FTL batch"
        reject("v2 peer", data, "incompatible migration header", True)
        reject("missing", data[:first] + data[first + len(frames[0]):], batch)
        reject("duplicate", data[:first] + frames[0] + data[first:], batch)
        swapped = frames[1] + frames[0]
        reject("reordered", data[:first] + swapped +
               data[first + len(swapped):], batch)
        reject("short", data[:pos - 1], batch)
        for label, offset, reason in (
            ("total", first - 20, "invalid VMState FTL length"),
            ("count", first - 12, "wrong FTL section count"),
            ("size", first - 8, "invalid FTL section"),
            ("index", first, batch),
            ("offset", first + 4, batch),
            ("length", first + 12, batch),
            ("crc", first + 16, batch),
            ("payload", first + 20, batch),
            ("end", pos, "incomplete FTL stream"),
            ("trailer", pos + 4, "invalid FTL trailer"),
        ):
            changed = bytearray(data)
            changed[offset] ^= 1
            reject(label, changed, reason)
        print(f"v3 framing passed, {len(frames)} batches, 15 rejections")


def reject_staged_export(proc, execute, command, args, message):
    """Check that the staging error survives unwinding the FTL encoder."""
    import errno
    import resource

    old = resource.prlimit(proc.pid, resource.RLIMIT_FSIZE)
    try:
        resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, (1024, old[1]))
        execute(command, args)
    except QmpError as error:
        if (message not in str(error) or
                os.strerror(errno.EFBIG) not in str(error)):
            raise
    else:
        raise RuntimeError("expected FTL staging rejection")
    finally:
        resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, old)


def check_enospc(qemu: Path):
    """Exercise indexed publication on an isolated 8 MiB Linux tmpfs."""
    with tempfile.TemporaryDirectory() as directory:
        subprocess.run([
            "unshare", "--user", "--map-root-user", "--mount",
            "--propagation", "private", "sh", "-ec",
            'mount -t tmpfs -o size=8m tmpfs "$1"\n'
            'exec "$2" -c "$3" "$4" "$5" "$1"',
            "checkpoint", directory, sys.executable,
            "import runpy, sys\nfrom pathlib import Path\n"
            "runpy.run_path(sys.argv[1])['check_full_index']("
            "Path(sys.argv[2]), Path(sys.argv[3]))",
            str(Path(__file__).resolve()), str(qemu), directory,
        ], check=True, env=dict(os.environ, LC_ALL="C"))


def check_full_index(qemu: Path, volume: Path):
    """Verify both the last committed generation and a retry on the live SSD."""
    path = volume / "index"
    device = ("femu,id=scale0,addr=4,femu_mode=1,devsz_mb=16,secsz=512,"
              "secs_per_pg=8,lba_index=3,nchs=4,luns_per_ch=4,pls_per_lun=1,"
              "pgs_per_blk=256,blks_per_pl=4,persist_ftl=on,"
              "persist_incremental=on,persist_file=")
    cmd = [str(qemu), "-machine", "pc,accel=qtest", "-nodefaults",
           "-display", "none", "-m", "64M", "-device"]
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        _, src = open_nvme(stack, cmd + [device + str(path)],
                           tmp / "qt", tmp / "qmp")
        src.enable_and_create_ioq()
        execute = src.qmp_client.execute
        src.write_32k(0, 0x41)
        execute("femu-save-data", {"file": str(path)})
        src.write_32k(0, 0x42)
        with tempfile.TemporaryFile(dir=volume) as ballast:
            free = shutil.disk_usage(volume).free
            if not 4096 < free <= 8 * 1024 * 1024:
                raise RuntimeError("unexpected test volume size")
            os.posix_fallocate(ballast.fileno(), 0, free - 4096)
            try:
                execute("femu-save-data", {"file": str(path)})
            except QmpError as error:
                if "No space left on device" not in str(error):
                    raise
            else:
                raise RuntimeError("checkpoint unexpectedly fit")
        for value in (b"A", b"B"):
            if value == b"B":
                execute("femu-save-data", {"file": str(path)})
            folder = tmp / value.decode()
            folder.mkdir()
            snapshot = shutil.copyfile(path, folder / "index")
            with ExitStack() as reader:
                load = device + str(snapshot) + ",persist_load_only=on"
                _, dst = open_nvme(reader, cmd + [load], folder / "qt",
                                   folder / "qmp")
                dst.enable_and_create_ioq()
                if dst.read_32k(0) != value * 32768:
                    raise RuntimeError("incorrect generation after ENOSPC")
    print("indexed checkpoint ENOSPC and live retry passed")


def check_checkpoint_staging(qemu: Path):
    """Fail the second namespace's temporary write, then export and reload."""
    # Each dense FTL section fits in 64 MiB. Together they exceed the
    # shared allowance, so a flat export must spill the second section.
    device = (
        "femu,id=scale0,bus=pci.0,addr=4,femu_mode=1,devsz_mb=16,"
        "secsz=512,secs_per_pg=8,lba_index=3,nchs=4,luns_per_ch=4,"
        "pls_per_lun=1,pgs_per_blk=256,blks_per_pl=640,namespaces=2,"
        "persist_ftl=on"
    )
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        target = tmp / "export"
        target.write_bytes(b"prior export")
        for restore in (False, True):
            path = target if restore else tmp / "source"
            cmd = [
                sys.executable, "-c",
                "import os, signal, sys;"
                "signal.signal(signal.SIGXFSZ, signal.SIG_IGN);"
                "os.execv(sys.argv[1], sys.argv[1:])",
                str(qemu), "-machine", "pc,accel=qtest", "-nodefaults",
                "-display", "none", "-m", "64M", "-device",
                f"{device},persist_file={path}" +
                (",persist_load_only=on" if restore else ""),
            ]
            with ExitStack() as stack:
                tag = "load" if restore else "save"
                proc, drv = open_nvme(stack, cmd, tmp / f"{tag}.qt",
                                      tmp / f"{tag}.qmp")
                drv.enable_and_create_ioq()
                if not restore:
                    for nsid in (1, 2):
                        drv.write_32k(0, 0x40 + nsid, nsid)
                    execute = drv.qmp_client.execute
                    args = {"file": str(target)}
                    reject_staged_export(proc, execute, "femu-save-data",
                                         args, "persist_ftl: cannot stage")
                    if target.read_bytes() != b"prior export":
                        raise RuntimeError("failed export replaced checkpoint")
                    execute("femu-save-data", args)
                for nsid in (1, 2):
                    if drv.read_32k(0, nsid) != bytes([0x40 + nsid]) * 32768:
                        raise RuntimeError(f"checkpoint mismatch on NS {nsid}")
    print("checkpoint staging retry passed")


def check_cxl_restore(qemu: Path, stage: bool, delta: bool):
    """Check CXL section rollback and retry on the same paused receiver."""
    import resource

    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        labels = tmp / "labels"
        original = b"A" * (1 << 20)
        current = b"B" * len(original)
        labels.write_bytes(original)
        cmd = [
            sys.executable, "-c",
            "import os, signal, sys;"
            "signal.signal(signal.SIGXFSZ, signal.SIG_IGN);"
            "os.execv(sys.argv[1], sys.argv[1:])",
            str(qemu), "-machine", "q35,cxl=on,accel=qtest,suppress-vmdesc=on",
            "-global", "migration.send-configuration=off", "-nodefaults",
            "-display", "none", "-m", "128M",
            "-device", "pxb-cxl,id=cxl.0,bus=pcie.0,bus_nr=52",
            "-M", "cxl-fmw.0.targets.0=cxl.0,cxl-fmw.0.size=256M",
            "-device", "cxl-rp,id=rp0,bus=cxl.0,chassis=0,slot=0",
            "-object", "memory-backend-ram,id=mem,size=256M",
            "-object", "memory-backend-file,id=labels,size=1M,"
            f"mem-path={labels},share=on",
            "-device", "femu-cxl-ssd,id=ssd,bus=rp0,volatile-memdev=mem,"
            "live-migration=on,cache-pages=16,cache-policy=s3-fifo,ftl=on,"
            f"lsa=labels,ftl-file-staging={'on' if stage else 'off'},"
            f"ftl-precopy={'on' if delta else 'off'}",
        ]
        proc, qt, qmp = launch_qtest(cmd, tmp / "qt", tmp / "qmp")
        stack.enter_context(proc)
        stack.callback(proc.terminate)
        stack.enter_context(qt)
        stack.enter_context(qmp)
        client = QmpClient(qmp)
        stack.callback(client.close)
        client.execute("stop")
        good = tmp / "good"
        bad = tmp / "bad"
        if stage and delta:
            reject_staged_export(proc, client.execute, "xen-save-devices-state",
                                 {"filename": str(bad), "live": False},
                                 "cannot stage CXL FTL snapshot")
        client.execute("xen-save-devices-state",
                       {"filename": str(good), "live": False})
        image = good.read_bytes()
        header = image.index(b"FEMUCXL\x01")
        length = struct.unpack_from("<Q", image, header + 32)[0]
        start = image.index(original, header) + len(original)
        ftl = image.index(b"FEMUFTL1", start)
        # Update the shared backing in place. A failed FTL import must
        # leave these external labels untouched even after decoding them.
        with labels.open("r+b") as backing:
            backing.write(current)

        def reject(path, message):
            try:
                client.execute("xen-load-devices-state",
                               {"filename": str(path)})
            except QmpError as error:
                if message not in str(error):
                    raise
            else:
                raise RuntimeError(f"expected CXL rejection: {message}")
            if labels.read_bytes() != current:
                raise RuntimeError("rejected restore installed CXL labels")

        if stage:
            # Fail first while staging labels, then after accepting them.
            old = resource.prlimit(proc.pid, resource.RLIMIT_FSIZE)
            try:
                for limit in (1024, len(original)):
                    resource.prlimit(proc.pid, resource.RLIMIT_FSIZE,
                                     (limit, old[1]))
                    reject(good, "cannot stage incoming CXL section")
            finally:
                resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, old)

        if delta:
            # Device-only save uses the zero baseline. The final 4 KiB
            # chunk is partial and the bitmap has unused high bits.
            chunks = (length + PAGE - 1) // PAGE
            if (not length % PAGE or not chunks % 8 or
                    ftl - start != (chunks + 7) // 8):
                raise RuntimeError("unexpected CXL delta geometry")
            changed = bytearray(image)
            changed[ftl - 1] |= 0x80
            bad.write_bytes(changed)
            reject(bad, "invalid CXL FTL delta bitmap")
            bad.write_bytes(image[:ftl - 1])
            reject(bad, "invalid CXL FTL delta bitmap")
        bad.write_bytes(image[:ftl + 1])
        reject(bad, "short CXL migration section")
        bad.write_bytes(image[:ftl] + b"X" + image[ftl + 1:])
        reject(bad, "FTL section")
        client.execute("xen-load-devices-state", {"filename": str(good)})
        if labels.read_bytes() != original:
            raise RuntimeError("CXL restore did not replace labels")
        print(f"CXL restore passed: {stage=} {delta=}")


def recovery_device(sparse, planes, plane_first, channels=4):
    return (
        "femu,id=scale0,bus=pci.0,addr=4,femu_mode=1,devsz_mb=128,"
        "secsz=512,secs_per_pg=8,lba_index=3,"
        f"nchs={channels},luns_per_ch={16 // channels},"
        f"pls_per_lun={planes},pgs_per_blk=256,blks_per_pl=10,migratable=on,"
        f"plane_first={int(plane_first)},mig_file_staging=on,"
        "backend_reserve=off,"
        f"sparse_maps={'on' if sparse else 'off'}"
    )


def check_plane_order(qemu: Path):
    """Only reject a different write order when planes can interleave."""
    for planes in (1, 2):
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            peers = []
            for order in (0, 1):
                device = recovery_device(True, planes, order)
                cmd = [str(qemu), "-machine", "pc,accel=qtest", "-nodefaults",
                       "-display", "none", "-m", "64M", "-device", device]
                _, drv = open_nvme(stack, cmd, tmp / f"qt{order}",
                                   tmp / f"qmp{order}")
                peers.append(drv.qmp_client.execute)
            caps = [cmd("query-femu-migration")["receive"] for cmd in peers]
            for i, execute in enumerate(peers):
                try:
                    execute("femu-set-migration-peer", {"peer": caps[1 - i]})
                except QmpError as error:
                    if (planes == 1 or
                            "incompatible migration" not in str(error)):
                        raise
                else:
                    if planes > 1:
                        raise RuntimeError("incompatible write orders accepted")
    print("plane order negotiation passed")


def section_crc32c(data):
    """CRC-32C for small test sections, with no optional dependencies."""
    crc = 0xffffffff
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
    return crc ^ 0xffffffff


def duplicate_page_faults(image, start):
    """Exercise equal and decreasing final keys after an ordered prefix."""
    size, = struct.unpack_from(">I", image, start - 4)
    section = bytearray(image[start:start + size])
    runs, count = struct.unpack_from("<QQ", section, 72)
    if runs or count != 8 or section_crc32c(section[:-4]) != int.from_bytes(
            section[-4:], "little"):
        raise RuntimeError("unexpected single-namespace sparse section")
    keys = struct.unpack_from("<16Q", section, 88)[1::2]
    if any(a >= b for a, b in zip(keys, keys[1:])):
        raise RuntimeError(f"expected increasing physical keys: {keys}")
    for duplicate in (keys[-2], keys[0]):
        struct.pack_into("<Q", section, 88 + 7 * 16 + 8, duplicate)
        struct.pack_into("<I", section, size - 4, section_crc32c(section[:-4]))
        yield start, bytes(section), "same physical unit"


def sparse_media(image: bytes, namespaces: int):
    """Extract schema 3 maps and block records, excluding time-based fields."""
    result = []
    pos = 0
    for _ in range(namespaces):
        start = image.index(b"FEMUFTL1", pos)
        if struct.unpack_from("<I", image, start + 8)[0] != 3:
            raise RuntimeError("expected a sparse FTL section")
        # The 56-byte header precedes mode, IU size, fill count and runs.
        coarse, _, _, runs = struct.unpack_from("<IIQQ", image, start + 56)
        pos = start + 80 + 16 * runs
        records, = struct.unpack_from("<Q", image, pos)
        pos += 8 + records * (24 if coarse else 16)
        count, = struct.unpack_from("<Q", image, pos)
        pos += 8
        pointers = {}
        for _ in range(count):
            block, wp, bitmap = struct.unpack_from("<Q12xI13xB", image, pos)
            pointers[block] = wp
            pos += 40 + ((wp + 7) // 8 if bitmap else 0)
        if pos > len(image) or len(pointers) != count:
            raise RuntimeError("unexpected sparse block records")
        result.append((image[start + 56:pos], pointers))
    return result


def check_populated_restore(qemu: Path, sparse: bool, namespaces=1,
                            coarse=False, plane_first=False):
    """Exercise FEMU rollback on a live controller using device-only images."""
    # Eight channels give the first eight pages increasing physical keys.
    device = recovery_device(sparse, 2 if plane_first else 1, plane_first,
                             channels=8 if namespaces == 1 else 4)
    device += f",namespaces={namespaces}"
    if coarse:
        device += ",mapping=coarse-iu,iu_pages=4"
    ids = range(1, namespaces + 1)
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        # Device-only images omit machine configuration and VM description.
        cmd = [str(qemu), "-machine", "pc,accel=qtest,suppress-vmdesc=on",
               "-global", "migration.send-configuration=off", "-nodefaults",
               "-display", "none", "-m", "64M", "-device", device]
        proc, drv = open_nvme(stack, cmd, tmp / "qt", tmp / "qmp")
        execute = drv.qmp_client.execute
        drv.enable_and_create_ioq()

        caps = execute("query-femu-migration")["receive"]
        if caps["sparse"] != (sparse or coarse):
            raise RuntimeError(f"unexpected FTL capabilities {caps}")

        def check_mappings(extra):
            drv.check_namespace_maps({nsid: 8 * (nsid + extra)
                                      for nsid in ids})

        # Give each namespace a distinct mapped count even before saving.
        for nsid in ids:
            for j in range(nsid):
                drv.write_32k(j * 8, 0x39 + nsid + j, nsid)
        check_mappings(0)
        saved = tmp / "saved"
        bad = tmp / "rejected"
        execute("xen-save-devices-state",
                {"filename": str(saved), "live": False})
        image = saved.read_bytes()
        # The caller, not the device stream, owns guest RAM. Preserve the
        # queue pages, completion phase and host cursor for a valid reload.
        rings = {addr: drv.qt_read(addr, PAGE) for addr in
                 (drv.asq, drv.acq, drv.isq, drv.icq)}
        cursor = drv.ip, drv.it, drv.ih, drv.cid
        ftl = image.index(b"FEMUFTL1")
        schema = struct.unpack_from("<I", image, ftl + 8)[0]
        if schema != (3 if sparse or coarse else 2):
            raise RuntimeError(f"unexpected FTL schema {schema}")
        # VMState v2 stores two arrays of 65 20-byte queues, followed by
        # the 32-bit image length. Each DMA address is the final eight bytes.
        # Multiple namespaces add a stream header and a first chunk header.
        framing = 32 if namespaces > 1 else 0
        start = ftl - framing - 4 - 2 * 65 * 20
        bar = struct.pack(">QQIIQQ", drv.asq, drv.acq, 0, 0, 0, 0)
        db = image.rindex(bar, 0, start) + 24
        missing = 0x10000000  # outside 64 MiB of guest RAM
        faults = [(0, b"X", "loading Xen device state failed")]
        slots = ((drv.asq, "SQ 0"), (drv.isq, "SQ 1"),
                 (drv.acq, "CQ 0"), (drv.icq, "CQ 1"))
        for index, (addr, label) in enumerate(slots):
            offset = start + (index // 2 * 65 + index % 2) * 20 + 12
            if struct.unpack_from(">Q", image, offset)[0] != addr:
                raise RuntimeError("unexpected VMState queue layout")
            faults.append((offset, struct.pack(">Q", missing),
                           "cannot map " + label))
        valid = drv._alloc(PAGE)
        for shadow, event in ((missing, valid), (valid, missing)):
            faults.append((db, struct.pack(">QQ", shadow, event),
                           "cannot map shadow doorbells"))
        faults.append((ftl, b"X", "FTL section"))
        if namespaces == 1 and sparse and not coarse:
            faults.extend(duplicate_page_faults(image, ftl))
        if namespaces == 2:
            second = image.index(b"FEMUFTL1", ftl + 8)
            # Reject the second section after the first has been prepared.
            # Instance follows the 16-bit type in the 16-byte chunk header.
            faults.append((second - 14, bytes(2), "FTL section 1"))
            faults.append((second, b"X", "FTL section 1"))
        for i, (offset, replacement, message) in enumerate(faults, 1):
            for nsid in ids:
                drv.write_32k((nsid + i - 1) * 8, i + nsid, nsid)
            changed = bytearray(image)
            changed[offset:offset + len(replacement)] = replacement
            bad.write_bytes(changed)
            execute("stop")
            try:
                execute("xen-load-devices-state", {"filename": str(bad)})
            except QmpError as error:
                if message not in str(error):
                    raise
            else:
                raise RuntimeError(f"accepted invalid state at {offset}")
            execute("cont")
            check_mappings(i)
            for nsid in ids:
                for j in range(nsid + i):
                    fill = 0x39 + nsid + j if j < nsid else j + 1
                    if drv.read_32k(j * 8, nsid) != bytes([fill]) * (8 * PAGE):
                        raise RuntimeError(f"NS {nsid} changed after rejection")

        def current_media():
            path = tmp / "current"
            execute("xen-save-devices-state",
                    {"filename": str(path), "live": False})
            return sparse_media(path.read_bytes(), namespaces)

        if schema == 3:
            original = sparse_media(image, namespaces)
            # Prove the fixture dirtied new blocks and advanced old ones.
            before = current_media()
            old = original[0][1]
            new = before[0][1]
            if not new.keys() - old.keys() or not any(
                    new.get(b, 0) > wp for b, wp in old.items()):
                raise RuntimeError(f"insufficient block changes {old} -> {new}")

        for attempt in range(2):
            if attempt:
                # A source with a much shorter uptime must not shift the
                # receiver's old NAND deadlines into the future. The v2
                # header ends with the source clock after two u32s and
                # three u64s. Exercise the first read and write below.
                header = struct.pack(">II", 0x46454D55, 2)
                if image.count(header) != 1:
                    raise RuntimeError("unexpected FEMU migration header")
                changed = bytearray(image)
                struct.pack_into(">Q", changed, image.index(header) + 32, 1)
                saved.write_bytes(changed)
            execute("stop")
            for addr, contents in rings.items():
                drv.qt_write(addr, contents)
            drv.ip, drv.it, drv.ih, drv.cid = cursor
            execute("xen-load-devices-state", {"filename": str(saved)})
            execute("cont")
            check_mappings(0)
            if schema == 3 and current_media() != original:
                raise RuntimeError("sparse media changed after restore")
            for nsid in ids:
                for j in range(nsid):
                    expected = bytes([0x39 + nsid + j]) * (8 * PAGE)
                    if drv.read_32k(j * 8, nsid) != expected:
                        raise RuntimeError(f"NS {nsid} changed after restore")
                fill = 0x70 + attempt + nsid
                drv.write_32k(nsid * 8, fill, nsid)
                if drv.read_32k(nsid * 8, nsid) != bytes([fill]) * (8 * PAGE):
                    raise RuntimeError(f"NS {nsid} queue failed after restore")
            check_mappings(1)
        print(f"restore passed: {sparse=} {namespaces=} {coarse=} "
              f"{plane_first=} {len(faults)} rejections")


def wait_migration(driver, expected, deadline):
    while True:
        result = driver.qmp_client.execute("query-migrate")
        status = result.get("status")
        if status == expected:
            return
        if (status in ("completed", "failed", "cancelled") or
                time.monotonic() >= deadline):
            raise RuntimeError(f"expected migration {expected}: {result}")
        time.sleep(0.01)


def check_shared_ftl_restore(qemu: Path, sparse: bool):
    """A single guest migration section spans both namespace slices."""
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        device = ("femu,id=scale0,addr=4,femu_mode=1,devsz_mb=4,secsz=512,"
                  "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,"
                  "luns_per_ch=2,nchs=2,namespaces=2,shared_ftl=on,"
                  f"nvme_live_mig=on,sparse_maps={'on' if sparse else 'off'}")
        cmd = [str(qemu), "-machine", "pc,accel=qtest", "-nodefaults",
               "-display", "none", "-m", "64M", "-device", device]
        _, drv = open_nvme(stack, cmd, tmp / "qt", tmp / "qmp")
        drv.enable_and_create_ioq()
        # Each 2 MiB slice has 4096 sectors. Touch both ends of the map.
        drv.write_32k(0, 0x41, 1)
        drv.write_32k(4088, 0x42, 2)
        capacity = 128 * 1024
        data = drv._alloc(capacity)
        prp = drv._alloc(PAGE)
        drv.qt_write(prp, b"".join(struct.pack("<Q", data + off)
                                   for off in range(PAGE, capacity, PAGE)))
        slot = drv.acq + drv.ah * 16
        drv._admin_cmd(nvme_sqe(0x42, drv._next_cid(), 0, data, prp, 0,
                                capacity // 4 - 1))
        size = struct.unpack("<I", drv.qt_read(slot, 4))[0]
        # The 56-byte controller summary precedes the clock and one FTL.
        header = drv.qt_read(data, 72)
        if (not 72 <= size <= capacity or size % 4 or
                struct.unpack_from("<Q", header, 16)[0] != 2 or
                struct.unpack_from("<I", header, 64)[0] != 2):
            raise RuntimeError("incorrect shared FTL summary or chunk count")
        drv.write_32k(8, 0x43, 1)
        if drv.ftl_check() != (3, 0, 0):
            raise RuntimeError("expected three pages before guest restore")
        # A short sparse section can fit entirely inside PRP1.
        second = data + PAGE if size <= 2 * PAGE else prp
        drv._admin_cmd(nvme_sqe(0x41, drv._next_cid(), 0, data, second,
                                2, size // 4 - 1))
        if (drv.ftl_check() != (2, 0, 0) or
                drv.read_32k(0, 1)[:PAGE] != b"A" * PAGE or
                drv.read_32k(4088, 2)[:PAGE] != b"B" * PAGE):
            raise RuntimeError("shared FTL restore lost a namespace slice")
        print(f"shared FTL recovery passed: {sparse=}")


def check_zns_restore(qemu: Path):
    """Check two indexed generations while the writer holds its file lock."""
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        path = tmp / "indexed"
        device = ("femu,id=scale0,addr=4,femu_mode=3,devsz_mb=24,secsz=512,"
                  "namespaces=2,zns_num_ch=2,zns_num_lun=1,zns_num_plane=1,"
                  "zns_num_blk=4,zns_chnls_per_zone=1,zns_luns_per_zone=1,"
                  "zns_flash_type=3,zns_num_wc=2,zns_wear_level=on,"
                  "persist_incremental=on,persist_file=")
        cmd = [str(qemu), "-machine", "pc,accel=qtest", "-nodefaults",
               "-display", "none", "-m", "64M", "-device"]
        _, src = open_nvme(stack, cmd + [device + str(path)],
                           tmp / "qt", tmp / "qmp")
        src.enable_and_create_ioq()
        # Eight 512-byte sectors transfer a single page on this geometry.
        for step in range(2):
            for ns in (1, 2):
                src.write_32k(step * 8, ns + step, ns)
            src.qmp_client.execute("femu-save-data", {"file": str(path)})
            folder = tmp / str(step)
            folder.mkdir()
            snapshot = shutil.copyfile(path, folder / "snapshot")
            with ExitStack() as reader:
                load = device + str(snapshot) + ",persist_load_only=on"
                _, dst = open_nvme(reader, cmd + [load], folder / "qt",
                                   folder / "qmp")
                dst.enable_and_create_ioq()
                for ns in (1, 2):
                    for i in range(step + 1):
                        page = dst.read_32k(i * 8, ns)[:PAGE]
                        if page != bytes([ns + i]) * PAGE:
                            raise RuntimeError("incorrect ZNS checkpoint data")
                    # Sequential writes require the restored write pointer.
                    dst.write_32k((step + 1) * 8, 0x55, ns)
                    reset = bytearray(nvme_sqe(0x79, dst._next_cid(), ns,
                                               0, 0, 0))
                    reset[52] = 4  # Zone Management Send, Reset Zone
                    dst._io_cmd(reset)
                    dst.write_32k(0, 0x41, ns)
                    if dst.read_32k(0, ns)[:PAGE] != b"A" * PAGE:
                        raise RuntimeError("incorrect ZNS reset data")
        print("indexed ZNS recovery passed")


def check_split_queues(qemu: Path):
    """Keep split rings live beside a contiguous pair through a full move."""
    sq = (0x400000, 0x402000)
    cq = (0x500000, 0x502000)
    prp, shadow, event = 0x600000, 0x601000, 0x602000

    def launch(name):
        cmd = [str(qemu), "-machine", "pc,accel=qtest", "-nodefaults",
               "-display", "none", "-m", "64M", "-device",
               recovery_device(False, 1, False) + ",cqr=0"]
        if name == "dst":
            cmd.extend(["-incoming", "defer"])
        return open_nvme(stack, cmd, tmp / (name + ".qt"),
                         tmp / (name + ".qmp"))[1]

    def admin(drv, op, addr, x, y, second=0):
        drv._admin_cmd(nvme_sqe(op, drv._next_cid(), 0, addr, second, x, y))

    def create(drv):
        # One more entry than a single page in each ring. Create SQ
        # reuses the CQ list and the guest then reclaims the list entirely.
        for page in sq + cq:
            drv.qt_write(page, bytes(PAGE))
        drv.qt_write(prp, struct.pack("<QQ", *cq))
        admin(drv, 5, prp, (256 << 16) | 2, 0)
        drv.qt_write(prp, struct.pack("<QQ", *sq))
        admin(drv, 1, prp, (64 << 16) | 2, 2 << 16)
        drv.qt_write(prp, b"X" * PAGE)

    def read(drv, index, doorbells):
        tail, head = index % 65, index % 257
        cid = index + 100
        sqe = nvme_sqe(2, cid, 1, drv.rbuf, 0, 0, 0)
        drv.qt_write(sq[tail // 64] + (tail % 64) * 64, sqe)
        new_tail = (tail + 1) % 65
        drv.qt_batch([f"writel {doorbells + 16} {new_tail}"])
        deadline = time.monotonic() + 10
        while True:
            data = drv.qt_read(cq[head // 256] + (head % 256) * 16, 16)
            phase = 1 ^ ((index // 257) & 1)
            if data[14] & 1 == phase:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"missing split CQ entry {index}")
            time.sleep(0.0005)
        if struct.unpack_from("<4H", data, 8) != (new_tail, 2, cid, phase):
            raise RuntimeError(f"unexpected split CQ entry {data.hex()}")
        drv.qt_batch([f"writel {doorbells + 20} {(head + 1) % 257}"])

    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        src, dst = launch("src"), launch("dst")
        src.enable_and_create_ioq()
        create(src)
        src.write_32k(0, 0x52)
        for i in range(256):
            read(src, i, BAR + 0x1000)
        # Make the first restored read populate the destination buffer.
        src.qt_write(src.rbuf, bytes(PAGE))
        uri = {"uri": "unix:" + str(tmp / "move")}
        dst.qmp_client.execute("migrate-incoming", uri)
        src.qmp_client.execute("migrate", uri)
        for drv in (src, dst):
            wait_migration(drv, "completed", time.monotonic() + 60)
        dst.qmp_client.execute("cont")
        dst.at, dst.ah, dst.ap, dst.cid = src.at, src.ah, src.ap, src.cid
        read(dst, 256, BAR + 0x1000)
        if (dst.qt_read(dst.rbuf, PAGE) != b"R" * PAGE or
                dst.qt_read(prp, PAGE) != b"X" * PAGE):
            raise RuntimeError("split queue read or PRP list changed")
        admin(dst, 0x7c, shadow, 0, 0, event)
        for i in range(257, 270):
            read(dst, i, shadow)
        admin(dst, 0, 0, 2, 0)
        admin(dst, 4, 0, 2, 0)
        create(dst)
        if dst.qt_read(shadow + 16, 8) != bytes(8):
            raise RuntimeError("recreated queues inherited stale doorbells")
        read(dst, 0, shadow)
        print("split queue migration and recreation passed")


def check_event_restore(qemu: Path):
    """Check held and masked completions across device-only migration."""
    tag = b"femu/async-events"
    device = recovery_device(False, 1, False) + ",namespaces=2"
    sanitize = ",sanitize_ops=on,sanitize_ns=on,sanitize_ms=1000"

    def launch(stack, options=""):
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cmd = [str(qemu), "-machine", "pc,accel=qtest,suppress-vmdesc=on",
               "-global", "migration.send-configuration=off", "-nodefaults",
               "-display", "none", "-m", "64M", "-device", device + options]
        _, drv = open_nvme(stack, cmd, tmp / "qt", tmp / "qmp")
        drv.enable_and_create_ioq()
        drv.cid = 0x4510  # Exercise both CID bytes.
        return drv

    def admin(drv, op, nsid=0, cdw10=0, cdw11=0, hold=False):
        cid = drv._next_cid()
        data = drv.rbuf if op == 2 else 0
        drv._submit_admin(nvme_sqe(op, cid, nsid, data, 0, cdw10, cdw11))
        if not hold:
            complete(drv, cid)
        return cid

    def complete(drv, cid, result=None):
        slot = drv.acq + drv.ah * 16
        drv._poll_cq(drv.acq, BAR + 0x1004, True)
        data = drv.qt_read(slot, 16)
        actual = struct.unpack_from("<II", data)
        if (struct.unpack_from("<H", data, 12)[0] != cid or
                (result is not None and actual != result)):
            raise RuntimeError(f"unexpected admin completion {data.hex()}")

    def empty(drv):
        if drv.qt_read(drv.acq + drv.ah * 16, 16)[14] & 1 == drv.ap:
            raise RuntimeError("unexpected extra admin completion")

    def save(drv):
        drv.qmp_client.execute("xen-save-devices-state",
                               {"filename": str(path), "live": False})
        return path.read_bytes()

    def load(src, dst, image, reject=None):
        path.write_bytes(image)
        execute = dst.qmp_client.execute
        execute("stop")
        for addr in (src.asq, src.acq, src.isq, src.icq):
            dst.qt_write(addr, src.qt_read(addr, PAGE))
        dst.at, dst.ah, dst.ap, dst.cid = src.at, src.ah, src.ap, src.cid
        try:
            execute("xen-load-devices-state", {"filename": str(path)})
        except QmpError as error:
            if not reject or reject not in str(error):
                raise
        else:
            if reject:
                raise RuntimeError(f"expected rejection for {reject}")
            execute("cont")

    def status(drv, nsid, retain=False):
        admin(drv, 2, nsid, 0x81 | (retain << 15) | (127 << 16))
        return struct.unpack("<HHI", drv.qt_read(drv.rbuf, 8))

    with ExitStack() as stack:
        path = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "vm"
        src, dst = launch(stack), launch(stack)
        src.write_32k(0, 0x49)
        legacy = save(src)
        if tag in legacy:
            raise RuntimeError("unexpected idle event subsection")
        load(src, dst, legacy)
        if status(dst, 0xffffffff)[1] & 0x100:
            raise RuntimeError("written media reported globally erased")
        peer = dst.qmp_client.execute("query-femu-migration")["receive"]
        src.qmp_client.execute("femu-set-migration-peer", {"peer": peer})
        if tag not in save(src):
            raise RuntimeError("missing negotiated event subsection")
        admin(src, 9, 0, 11, 3)  # Enable spare and temperature alerts.
        cid = admin(src, 12, hold=True)
        pending = [admin(src, 10, 0, 11, hold=True) for _ in range(15)]
        image = bytearray(save(src))
        # Inject a pending spare warning just before the destination BH.
        pos = image.index(tag) + len(tag) + 4
        struct.pack_into(">I", image, pos + 8, 1)
        load(src, dst, image)
        for request in pending:
            complete(dst, request)
        complete(dst, cid, (0x20201, 0))
        empty(dst)
        # A peer selected before the operation can become incompatible.
        peer.pop("sanitize-state")
        dst.qmp_client.execute("femu-set-migration-peer", {"peer": peer})
        admin(dst, 0x84, 0, 2)
        try:
            save(dst)
        except QmpError as error:
            if "cannot retain sanitize" not in str(error):
                raise
        else:
            raise RuntimeError("sent sanitize history to an older receiver")

    with ExitStack() as stack:
        path = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "vm"
        src, dst = launch(stack, sanitize), launch(stack, sanitize)
        admin(src, 0x8c, 1, 4)
        cid = admin(src, 12, hold=True)
        src.qt_batch(["clock_step 200000000"])
        image = save(src)
        # Version 1 with one hold and no queued records.
        start = image.index(tag) - 2
        pos = start + 2 + len(tag) + 4
        end = pos + 52 + 4
        if struct.unpack_from(">HHH", image, pos) != (1, 0, 0):
            raise RuntimeError("unexpected event fixture")
        load(src, dst, image[:start] + image[end:], "missing asynchronous")
        load(src, dst, image[:end] + image[start:], "unexpected asynchronous")
        for offset in (0, 7, 8, 54):
            bad = bytearray(image)
            bad[pos + offset] = 0xff
            load(src, dst, bad, "invalid or truncated asynchronous")
        san = b"femu/sanitize"
        payload = image.index(san) + len(san) + 4
        prefix = image.index(san) - 2
        load(src, dst, image[:prefix] + image[start:], "inconsistent sanitize")
        load(src, dst, image[:start] + image[prefix:],
             "invalid or truncated sanitize")
        for offset in (10, 22, 28):
            bad = bytearray(image)
            bad[payload + offset] = 0xff
            load(src, dst, bad, "invalid or truncated sanitize")
        load(src, dst, image)
        if status(dst, 1, True) != (13107, 0x502, 4):
            raise RuntimeError("lost namespace sanitize progress")
        dst.qt_batch(["clock_step 799000000"])
        empty(dst)
        dst.qt_batch(["clock_step 1000000"])
        complete(dst, cid, (0x810106, 1))
        # The second notification stays queued behind the first log mask.
        cid = admin(dst, 12, hold=True)
        admin(dst, 0x8c, 2, 4)
        dst.qt_batch(["clock_step 1000000000"])
        empty(dst)
        masked = save(dst)
        load(dst, src, masked)
        if status(src, 1, True) != (65535, 0x501, 4):
            raise RuntimeError("lost completed namespace sanitize status")
        status(src, 0xffffffff)
        empty(src)
        status(src, 1)
        complete(src, cid, (0x810106, 2))
        empty(src)
        for options in (sanitize + ",aerl=1", ",sanitize_ops=on"):
            with ExitStack() as other:
                load(dst, launch(other, options), masked,
                     "incompatible migration header")
        # Controller-wide overwrite uses the same timer. Keep its pass
        # count and write pattern when the receiving clock differs.
        status(src, 2)
        admin(src, 0x84, 0, 3 | (1 << 9), 0x11223344)
        cid = admin(src, 12, hold=True)
        src.qt_batch(["clock_step 500000000"])
        load(src, dst, save(src))
        dst.qt_batch(["clock_step 499000000"])
        empty(dst)
        dst.qt_batch(["clock_step 1000000"])
        complete(dst, cid, (0x810106, 0))
        if status(dst, 0xffffffff) != (65535, 0x181, 0x203):
            raise RuntimeError("lost controller sanitize result")
        if dst.read_32k(0) != struct.pack("<I", 0x11223344) * 8192:
            raise RuntimeError("lost overwrite pattern")
        empty(dst)
    print("asynchronous event recovery passed")


def check_controller_restore(qemu: Path, enabled: bool):
    """Restore interrupt and rate settings over an active receiver."""
    device = recovery_device(False, 1, False)
    device += ",rate_per_ns=on,controller_iops_limit=50"
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cmd = [str(qemu), "-machine", "pc,accel=qtest,suppress-vmdesc=on",
               "-global", "migration.send-configuration=off", "-nodefaults",
               "-display", "none", "-m", "64M", "-device", device]
        _, drv = open_nvme(stack, cmd, root / "qt", root / "qmp")
        execute = drv.qmp_client.execute
        snapshot = {"filename": str(root / "controller")}
        queues = (drv.asq, drv.acq, drv.isq, drv.icq)

        def read_reg(offset):
            return int(drv.qt_batch([f"readl {BAR + offset}"])[0], 0)

        def intx():
            status = drv.qt_batch(["outl 0xcf8 0x80002004", "inw 0xcfe"])
            return bool(int(status[1], 0) & 8)

        def enable():
            for addr in queues:
                drv.qt_write(addr, bytes(PAGE))
            drv.at = drv.ah = drv.it = drv.ih = 0
            drv.ap = drv.ip = 1
            drv.enable_and_create_ioq(irq=True)

        enable()
        drv.write_32k(0, 0x49)
        if not enabled:
            drv.disable_controller()
        drv.qt_batch([f"writel {BAR + 0x0c} 5"])
        execute("xen-save-devices-state", {**snapshot, "live": False})
        rings = {addr: drv.qt_read(addr, PAGE) for addr in queues}
        cursor = drv.ip, drv.it, drv.ih, drv.cid
        if not enabled:
            enable()
        drv.qt_batch([f"writel {BAR + 0x10} 5"])
        drv.write_32k(0, 0x71)
        execute("stop")
        for addr, data in rings.items():
            drv.qt_write(addr, data)
        drv.ip, drv.it, drv.ih, drv.cid = cursor
        execute("xen-load-devices-state", snapshot)
        if (read_reg(0x0c) != 5 or bool(read_reg(0x14) & 1) != enabled or
                bool(read_reg(0x1c) & 1) != enabled):
            raise RuntimeError("incorrect restored INTMS, CC or CSTS")
        if enabled:
            # The restored poller must wait for VM resume. Leave the CQ
            # entry unacknowledged until the restored mask is cleared.
            cid = drv._next_cid()
            sqe = nvme_sqe(2, cid, 1, drv.rbuf, drv.prp_r, 0, 0, 7)
            slot = drv.icq + drv.ih * 16
            drv.qt_write(drv.isq + drv.it * 64, sqe)
            drv.it = (drv.it + 1) % 16
            drv.qt_batch([f"writel {BAR + 0x1008} {drv.it}"])
            time.sleep(0.08)
            if drv.qt_read(slot, 16) != bytes(16) or intx():
                raise RuntimeError("I/O completed before VM resume")
        execute("cont")
        if enabled:
            deadline = time.monotonic() + 5
            while drv.qt_read(slot, 16)[14] & 1 != drv.ip:
                if time.monotonic() > deadline:
                    raise RuntimeError("no completion after VM resume")
                time.sleep(0.001)
            if int.from_bytes(drv.qt_read(slot + 12, 2), "little") != cid:
                raise RuntimeError("wrong CID on restored CQ")
            if intx():
                raise RuntimeError("masked interrupt asserted")
            drv.qt_batch([f"writel {BAR + 0x10} 5"])
            if not intx():
                raise RuntimeError("missing unmasked interrupt")
            drv._poll_cq(drv.icq, BAR + 0x100c, False)
            if intx():
                raise RuntimeError("interrupt still asserted after CQ ack")
        else:
            enable()

        # Device-only load does not rewind the RAMBlock backing the SSD.
        # Allow for the initial token and timer granularity at 50 IOPS.
        start = time.monotonic()
        for _ in range(30):
            if drv.read_32k(0) != bytes([0x71]) * (8 * PAGE):
                raise RuntimeError("device-only load changed backing RAM")
        if time.monotonic() - start < 0.45:
            raise RuntimeError("restored controller lost its IOPS limit")
        print(f"controller restore passed: {enabled=}")


def check_partition_recovery(qemu: Path):
    """Interrupt ownership validation after the image itself was staged."""
    import resource

    # Permute a 5 GiB namespace over 320 GiB raw. More than 1M explicit
    # records spanning over 64M physical keys require temporary partitions.
    device = (
        "femu,id=scale0,bus=pci.0,addr=4,femu_mode=1,devsz_mb=5120,"
        "secsz=512,secs_per_pg=8,lba_index=3,nchs=8,luns_per_ch=4,"
        "pls_per_lun=1,pgs_per_blk=256,blks_per_pl=10240,migratable=on,"
        "mig_file_staging=on,backend_reserve=off,sparse_maps=on"
    )
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))

        def launch(owner, name, options):
            cmd = [str(qemu), "-nodefaults", "-display", "none", "-m", "64M",
                   "-machine", "pc,accel=qtest,suppress-vmdesc=on",
                   "-global", "migration.send-configuration=off",
                   "-device", device + options]
            proc, drv = open_nvme(owner, cmd, tmp / (name + ".qt"),
                                  tmp / (name + ".qmp"))
            drv.enable_and_create_ioq()
            return proc, drv

        path = str(tmp / "state")
        with ExitStack() as source:
            _, src = launch(source, "src", ",precon_fill_pct=90,"
                            "precon_fill_pattern=permuted")
            src.qmp_client.execute("xen-save-devices-state",
                                   {"filename": path, "live": False})
            rings = {addr: src.qt_read(addr, PAGE) for addr in
                     (src.asq, src.acq, src.isq, src.icq)}
            cursor = src.ip, src.it, src.ih, src.cid

        proc, dst = launch(stack, "dst", "")
        execute = dst.qmp_client.execute
        dst.write_32k(0, 0x71)
        execute("stop")

        def resources():
            # A mapped staging file can outlive its last descriptor.
            root = Path(f"/proc/{proc.pid}")
            files = {f.name: os.readlink(f) for f in (root / "fd").iterdir()}
            maps = {line for line in (root / "maps").read_text().splitlines()
                    if line.endswith(" (deleted)")}
            return files, maps

        original = resources()
        soft, hard = resource.prlimit(proc.pid, resource.RLIMIT_NOFILE)

        def state():
            return execute("qom-get", {"path": "/machine/peripheral/scale0",
                                       "property": "x-ftl-state"})

        for extra in (4, 6, 8):
            before = state()
            # Only the disposable receiver has a reduced soft limit.
            resource.prlimit(proc.pid, resource.RLIMIT_NOFILE,
                            (len(original[0]) + extra, hard))
            try:
                execute("xen-load-devices-state", {"filename": path})
            except QmpError as error:
                if "cannot stage physical ownership" not in str(error):
                    raise
            else:
                raise RuntimeError("restore ignored partition staging failure")
            finally:
                resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, (soft, hard))
            if resources() != original or state() != before:
                raise RuntimeError("partition failure left stale state")
            execute("cont")
            if (dst.read_32k(0) != bytes([0x71]) * (8 * PAGE) or
                    dst.ftl_check() != (8, 0, 0)):
                raise RuntimeError("destination lost data during partitioning")
            execute("stop")

        # Device-only restore requires the caller to restore guest rings.
        for addr, contents in rings.items():
            dst.qt_write(addr, contents)
        dst.ip, dst.it, dst.ih, dst.cid = cursor
        execute("xen-load-devices-state", {"filename": path})
        expected = 5120 * 256 * 90 // 100
        actual = dst.ftl_check()
        if actual != (expected, 0, 0):
            raise RuntimeError(f"partition retry mappings {actual} != "
                               f"{(expected, 0, 0)}")
        files, maps = resources()
        if (files, maps) != original:
            raise RuntimeError("partition retry changed resources "
                               f"{files.items() ^ original[0].items()} "
                               f"{maps ^ original[1]}")
        execute("cont")
        dst.write_32k(0, 0x72)
        if dst.read_32k(0) != bytes([0x72]) * (8 * PAGE):
            raise RuntimeError("queue failed after partition retry")
        print(f"partition recovery passed: {expected} mappings")


def relay_sections(stream, receiver, batches, count):
    """Relay a two-namespace fixture up to the selected section boundary."""
    # Keep the prefix preceding the magic even across short socket reads.
    marker = b"FEMUFTL1"
    pending = bytearray()
    while marker not in pending:
        chunk = stream.read1(65536)
        if not chunk:
            raise RuntimeError("migration ended before the FTL sections")
        pending.extend(chunk)
        if marker not in pending and len(pending) > 64:
            receiver.sendall(pending[:-64])
            del pending[:-64]

    def forward(size):
        if len(pending) < size:
            pending.extend(stream.read(size - len(pending)))
        if len(pending) < size:
            raise RuntimeError("short migration before interruption")
        data = pending[:size]
        del pending[:size]
        receiver.sendall(data)
        return data

    prefix = pending.index(marker) - (28 if batches else 16)
    if prefix < 0:
        raise RuntimeError("missing section header")
    forward(prefix)
    for section in range(count):
        if not batches:
            kind, index, size = struct.unpack_from("<HHI", forward(16))
            if (kind, index) != (3, section) or not 0 < size <= 16 << 20:
                raise RuntimeError("unexpected v2 section header")
            forward(size)
            continue
        size, = struct.unpack(">Q", forward(8))
        if not 0 < size <= 16 << 20:
            raise RuntimeError("unexpected v3 section size")
        offset = 0
        while offset < size:
            index, pos, length = struct.unpack_from(">IQI", forward(20))
            if ((index, pos) != (section, offset) or
                    not 0 < length <= min(65536, size - offset)):
                raise RuntimeError("unexpected v3 batch")
            forward(length)
            offset += length


class RecoveryWorkload:
    """Keep an independent page oracle across failures, retry and reset."""

    def __init__(self, churn):
        # Cover both entire 4 MiB namespaces in the GC fixture, including
        # never-written and trimmed ranges. Keep the original smoke case.
        pages = 1024 if churn else 8
        self.expected = {nsid: dict.fromkeys(range(0, pages, 8))
                         for nsid in (1, 2)}

    @staticmethod
    def collection(drv):
        namespaces = drv.qmp_client.execute("query-femu")["namespaces"]
        return {ns["nsid"]: (ns["counters"]["block-erases"],
                             ns["counters"]["gc-write-pages"])
                for ns in namespaces}

    def churn(self, drv, generation):
        # A line holds eight extents. Leave one cold and overwrite the
        # other seven so GC must copy data, even at low initial occupancy.
        # Generations 1-3 fill distinct banks. Reuse bank 0 after transfer.
        before = self.collection(drv)
        bank = 40 * ((generation - 1) % 3)
        for line in range(40):
            cold = bank + line
            for nsid, expected in self.expected.items():
                for extent in (cold, *range(120, 127)):
                    lba = 8 * extent
                    tag = (generation << 48) | (nsid << 40) | (line << 32)
                    payload = migration_payload(tag | lba)
                    drv.write_payload_32k(lba, payload, nsid)
                    expected[lba] = payload
        # Leave different holes in each namespace. The fourth pass
        # rewrites bank 0, including holes left before the first failure.
        for nsid, expected in self.expected.items():
            for index in range(nsid):
                lba = 8 * (bank + nsid + index + generation)
                drv.dealloc_32k(lba, nsid)
                expected[lba] = None
        after = self.collection(drv)
        for nsid in self.expected:
            if any(b <= a for a, b in zip(before[nsid], after[nsid])):
                raise RuntimeError(f"NS {nsid} did not relocate live pages: "
                                   f"{before} -> {after}")

    def verify(self, drv):
        drv.check_namespace_maps({
            nsid: 8 * sum(v is not None for v in data.values())
            for nsid, data in self.expected.items()})
        for nsid, expected in self.expected.items():
            for lba, payload in expected.items():
                if payload is None:
                    payload = bytes(8 * PAGE)
                if drv.read_32k(lba, nsid) != payload:
                    raise RuntimeError(f"lost NS {nsid} data at LBA {lba}")


def check_section_loss(qemu: Path, sparse: bool, batches: bool, churn=False,
                       peer: Optional[Path] = None):
    """Disconnect after each FTL section, then reuse the same live source."""
    workload = RecoveryWorkload(churn)
    if churn:
        device = (
            "femu,id=scale0,bus=pci.0,addr=4,femu_mode=1,devsz_mb=8,"
            "secsz=512,secs_per_pg=8,lba_index=3,nchs=2,luns_per_ch=2,"
            "pls_per_lun=1,pgs_per_blk=16,blks_per_pl=40,migratable=on,"
            "mig_file_staging=on,backend_reserve=off,namespaces=2,"
            f"sparse_maps={'on' if sparse else 'off'}"
        )
    else:
        device = recovery_device(sparse, 1, False) + ",namespaces=2"
    if batches:
        device += ",mig_stream_v3=on"
    # Keep the machine type fixed across builds with different pc aliases.
    machine = "pc-i440fx-10.1" if peer is not None else "pc"
    base = [str(qemu), "-machine", f"{machine},accel=qtest", "-nodefaults",
            "-display", "none", "-m", "64M", "-device", device]
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))

        def launch(i):
            cmd = base.copy()
            if i:
                if peer is not None:
                    cmd[0] = str(peer)
                cmd.extend(["-incoming", "defer"])
            proc, drv = open_nvme(stack, cmd, tmp / f"qt{i}", tmp / f"qmp{i}")
            drv.qmp_client.execute("migrate-set-capabilities", {
                "capabilities": [{"capability": "return-path", "state": True}]
            })
            return proc, drv

        _, src = launch(0)
        src.enable_and_create_ioq()
        for i in (1, 2, 3):
            if churn:
                workload.churn(src, i)
            else:
                for nsid, expected in workload.expected.items():
                    expected[0] = bytes([16 * i + nsid]) * (8 * PAGE)
                    src.write_payload_32k(0, expected[0], nsid)
            proc, dst = launch(i)
            path = str(tmp / f"dst{i}")
            uri = {"uri": "unix:" + path}
            dst.qmp_client.execute("migrate-incoming", uri)
            if i == 3:
                if churn:
                    src.qmp_client.execute("stop")
                    if src.qmp_client.execute("query-status")["running"]:
                        raise RuntimeError("source did not pause before retry")
                dst.ip, dst.it = src.ip, src.it
                dst.ih, dst.cid = src.ih, src.cid
                src.qmp_client.execute("migrate", uri)
                for driver in (src, dst):
                    wait_migration(driver, "completed", time.monotonic() + 60)
                if churn and dst.qmp_client.execute("query-status")["running"]:
                    raise RuntimeError("paused source resumed on arrival")
                dst.qmp_client.execute("cont")
                workload.verify(dst)
                if churn:
                    workload.churn(dst, 4)
                    workload.verify(dst)
                    dst.disable_controller()
                    for addr in (dst.asq, dst.acq, dst.isq, dst.icq):
                        dst.qt_write(addr, bytes(PAGE))
                    dst.at = dst.ah = dst.it = dst.ih = 0
                    dst.ap = dst.ip = 1
                    dst.enable_and_create_ioq()
                    workload.verify(dst)
                break

            # QEMU holds the BQL during device serialization. Interrupt the
            # transport here instead of queueing a late QMP cancellation.
            with ExitStack() as sockets:
                def endpoint():
                    sock = sockets.enter_context(socket.socket(socket.AF_UNIX))
                    sock.settimeout(30)
                    return sock

                receiver = endpoint()
                receiver.connect(path)
                listener = endpoint()
                proxy = str(tmp / f"src{i}")
                listener.bind(proxy)
                listener.listen(1)
                src.qmp_client.execute("migrate", {"uri": "unix:" + proxy})
                sender = sockets.enter_context(listener.accept()[0])
                sender.settimeout(30)
                stream = sockets.enter_context(sender.makefile("rb"))
                relay_sections(stream, receiver, batches, i)
                receiver.shutdown(socket.SHUT_WR)
                while (reply := receiver.recv(65536)):
                    sender.sendall(reply)
                code = proc.wait(timeout=30)
                error = proc.stderr.read()
            wait_migration(src, "failed", time.monotonic() + 60)
            if batches:
                reason = ("invalid FTL section 1 length",
                          "incomplete FTL stream")
            else:
                reason = ("short staged FTL stream", "invalid FTL trailer")
            if code != 1 or reason[i - 1] not in error:
                raise RuntimeError(f"unexpected receiver exit {code}: {error}")
            if not src.qmp_client.execute("query-status")["running"]:
                src.qmp_client.execute("cont")
            workload.verify(src)
        print(f"section recovery passed: {sparse=} {batches=} {churn=}")


def check_retry(tmp, launch, source, destination, batches):
    """Exercise the same source queues across cancellation and receiver loss."""
    def capability(driver, name, enabled):
        driver.qmp_client.execute("migrate-set-capabilities", {
            "capabilities": [{"capability": name, "state": enabled}]
        })

    def resume_and_verify():
        if not source.qmp_client.execute("query-status")["running"]:
            source.qmp_client.execute("cont")
        if source.read_32k(0) != migration_payload(0):
            raise RuntimeError("source readback failed after interruption")

    capability(source, "pause-before-switchover", True)
    for attempt in range(2):
        source.qmp_client.execute("migrate", {
            "uri": "file:" + str(tmp / f"cancel-{attempt}")
        })
        wait_migration(source, "pre-switchover", time.monotonic() + 60)
        source.qmp_client.execute("migrate_cancel")
        wait_migration(source, "cancelled", time.monotonic() + 60)
        resume_and_verify()
    capability(source, "pause-before-switchover", False)

    # A short stream can fit in the socket before the receiver fails.
    # Require an acknowledgement so the sender observes delayed errors.
    proc, rejected = launch("limited")
    for driver in (source, rejected, destination):
        capability(driver, "return-path", True)
    uri = {"uri": "unix:" + str(tmp / "limited.mig")}
    rejected.qmp_client.execute("migrate-incoming", uri)
    source.qmp_client.execute("migrate", uri)
    wait_migration(source, "failed", time.monotonic() + 120)
    code = proc.wait(timeout=30)
    error = proc.stderr.read()
    reason = "cannot stage FTL batch" if batches else "cannot write staged FTL"
    if code != 1 or reason not in error:
        raise RuntimeError(f"unexpected receiver exit {code}: {error}")
    resume_and_verify()
    # Change data after the failure so stale state cannot pass the retry.
    source.write_payload_32k(0, migration_payload(0, retry=True))


def update_during_precopy(driver, extents, stride, count, deadline):
    """Mutate populated extents on the original queue during RAM transfer."""
    execute = driver.qmp_client.execute
    while True:
        info = execute("query-migrate")
        status = info.get("status")
        sent = info.get("ram", {}).get("normal-bytes", 0)
        if status == "active" and sent >= extents * 8 * PAGE // 2:
            break
        if status not in ("setup", "active") or time.monotonic() >= deadline:
            raise RuntimeError(f"missed active pre-copy window: {info}")
        time.sleep(0.01)
    for i in range(count):
        slba = i * stride
        if i % 2:
            driver.dealloc_32k(slba)
        else:
            driver.write_payload_32k(slba, migration_payload(slba, retry=True))
    info = execute("query-migrate")
    if info["status"] != "active" or not execute("query-status")["running"]:
        raise RuntimeError(f"source stopped during live updates: {info}")
    return sent


def run_migration(qemu: Path, gib: int, sparse: bool, stage: bool,
                  batches: bool = False, extents: int = 8,
                  raw_gib: int = 0, recovery: bool = False,
                  live_updates: int = 0, stage_stats: bool = False) -> dict:
    """Vary populated data, raw NAND and exported capacity independently."""
    blocks = raw_gib * 64 if raw_gib else gib * 80
    if blocks > 65536 or blocks < gib * 64:
        raise ValueError("raw geometry must cover the device and fit the PPA")
    if not 1 <= extents <= gib * 32768:
        raise ValueError("32 KiB extents must fit the device")
    if live_updates and (recovery or extents < 1024 or
                         not 2 <= live_updates <= extents):
        raise ValueError("invalid live migration workload")
    stride = min(1024, gib * 32768 // extents * 8)
    pages = extents * 8
    device = (
        "femu,id=scale0,bus=pci.0,addr=4,femu_mode=1,"
        f"devsz_mb={gib * 1024},secsz=512,secs_per_pg=8,lba_index=3,"
        "nchs=4,luns_per_ch=4,pls_per_lun=1,pgs_per_blk=256,"
        f"blks_per_pl={blocks},sparse_maps={'on' if sparse else 'off'},"
        "migratable=on,backend_reserve=off"
    )
    if stage or batches:
        device += ",mig_file_staging=on"
    if batches:
        device += ",mig_stream_v3=on"

    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))

        def launch(name):
            cmd = [
                str(qemu), "-machine", "pc,accel=qtest", "-nodefaults",
                "-display", "none", "-m", "64M", "-device", device,
            ]
            if name != "src":
                cmd.extend(["-incoming", "defer"])
            if name == "limited":
                # Set the file limit in this receiver alone. Let write()
                # report EFBIG instead of terminating QEMU on SIGXFSZ.
                cmd = [sys.executable, "-c", (
                    "import os, resource, signal, sys;"
                    "signal.signal(signal.SIGXFSZ, signal.SIG_IGN);"
                    "resource.setrlimit(resource.RLIMIT_FSIZE, (1024, 1024));"
                    "os.execv(sys.argv[1], sys.argv[1:])"
                ), *cmd]
            proc, drv = open_nvme(stack, cmd, tmp / (name + ".qt"),
                                  tmp / (name + ".qmp"))
            if batches:
                # Large sections can occupy the main thread during restore.
                drv.qmp_client.sock.settimeout(240)
            return proc, drv

        src, a = launch("src")
        dst, b = launch("dst")
        if stage_stats:
            b.qmp_client.execute("qom-set", {
                "path": "/machine/peripheral/scale0",
                "property": "x-mig-measure", "value": 1,
            })
        a.enable_and_create_ioq()
        fill_start = time.monotonic()
        for i in range(extents):
            a.write_payload_32k(i * stride, migration_payload(i * stride))
        fill_elapsed = time.monotonic() - fill_start
        if recovery:
            check_retry(tmp, launch, a, b, batches)
        if live_updates:
            # Leave time to write before stop-and-copy, even on loopback.
            estimate = fill_elapsed * live_updates / extents
            window = max(2, 2 * estimate)
            params = a.qmp_client.execute("query-migrate-parameters")
            a.qmp_client.execute("migrate-set-parameters", {
                "max-bandwidth": int(extents * PAGE * 4 / window),
                "downtime-limit": 1,
            })
        uri = {"uri": "unix:" + str(tmp / "mig")}
        b.qmp_client.execute("migrate-incoming", uri)
        before = [read_proc_rss_kib(p.pid) for p in (src, dst)]
        start = time.monotonic()
        a.qmp_client.execute("migrate", uri)
        deadline = start + (240 if batches else 120)
        if live_updates:
            deadline += 2 * window
            sent = update_during_precopy(a, extents, stride, live_updates,
                                         deadline)
            a.qmp_client.execute("migrate-set-parameters", {
                "max-bandwidth": params["max-bandwidth"],
                "downtime-limit": params["downtime-limit"],
            })
        # Include all source submissions and phase changes before resuming.
        b.ip, b.it, b.ih, b.cid = a.ip, a.it, a.ih, a.cid
        for driver in (a, b):
            wait_migration(driver, "completed", deadline)

        elapsed = time.monotonic() - start
        after = [read_proc_rss_kib(p.pid) for p in (src, dst)]
        stats = b.qmp_client.execute(
            "qom-get", {"path": "/machine/peripheral/scale0",
                        "property": "x-mig-stats"}
        ).split()
        if (len(stats) != 6 or int(stats[3]) != 1 or int(stats[4]) <= 0 or
                int(stats[5]) != gib * 1024 ** 3):
            raise RuntimeError(f"unexpected migration statistics: {stats}")
        b.qmp_client.execute("cont")
        verify_start = time.monotonic()
        for i in range(extents):
            if i < live_updates and i % 2:
                expected = bytes(8 * PAGE)
            else:
                expected = migration_payload(
                    i * stride, retry=i < live_updates or (recovery and i == 0)
                )
            if b.read_32k(i * stride) != expected:
                raise RuntimeError(f"migrated extent {i} differs")
        verify_elapsed = time.monotonic() - verify_start
        mapped = pages - (live_updates // 2) * 8
        state = b.ftl_check()
        if state != (mapped, 0, 0):
            raise RuntimeError(f"expected {mapped} mapped pages, got {state}")

        row = {
            "capacity_gib": gib, "sparse": sparse,
            "file_staging": stage or batches,
            "raw_mib": blocks * 16, "stream_version": 3 if batches else 2,
            "ftl_bytes": int(stats[4]), "elapsed_s": round(elapsed, 3),
            "fill_s": round(fill_elapsed, 6),
            "verify_s": round(verify_elapsed, 6),
            "verified_pages": pages, "backing_bytes": int(stats[5]),
        }
        if stage_stats:
            values = b.qmp_client.execute("qom-get", {
                "path": "/machine/peripheral/scale0", "property": "x-mig-stage",
            }).split()
            alloc, received, restored = map(int, values)
            page = os.sysconf("SC_PAGE_SIZE")
            limit = (int(stats[4]) + page - 1) // page * page
            if (alloc < 0 or alloc % 512 or
                    any(x < 0 or x > limit or x % page
                        for x in (received, restored))):
                raise RuntimeError(f"invalid stage measurements: {values}")
            row["stage"] = {
                "host_page_bytes": page,
                "allocated_bytes": alloc,
                "cached_received_bytes": received,
                "cached_restored_bytes": restored,
            }
        if live_updates:
            row.update(overwritten_extents=(live_updates + 1) // 2,
                       trimmed_extents=live_updates // 2, mapped_pages=mapped,
                       normal_bytes_before_updates=sent)
        for name, old, new in zip(("source", "destination"), before, after):
            row[name] = {
                "before_kib": old, "after_kib": new,
                "hwm_over_baseline_kib": max(0, new["VmHWM"] - old["VmRSS"]),
            }
        return row


def run_single_benchmark(
    qemu: Path,
    tb: int,
    mapping: str,
    use_memdev: bool,
    extents_count: int,
    metaonly: bool = False,
    sparse_file: bool = False,
) -> Dict[str, object]:
    geo = scale_geometry(tb)
    total_lbas_4k = (geo["devsz_mb"] * 1024 * 1024) // PAGE
    extents = spread_lba_extents(total_lbas_4k, extents_count, 8)
    half = len(extents) // 2

    with tempfile.TemporaryDirectory(prefix="femu-scale-") as tmpdir:
        tmp = Path(tmpdir)
        ckpt = tmp / "ckpt.img"

        # Phase A: Realize, populate spread 32 KiB extents, TRIM half, save.
        t0 = time.monotonic()
        proc, qt_conn, qmp_conn = launch_qemu_case(
            qemu,
            tb,
            mapping,
            use_memdev,
            None if metaonly or sparse_file else ckpt,
            tmp / "qt1.sock",
            tmp / "qmp1.sock",
            sparse_file,
        )
        try:
            drv = MiniQtestNvme(qt_conn, qmp_conn)
            drv.enable_and_create_ioq()
            realize_elapsed_s = round(time.monotonic() - t0, 3)
            rss_realize = read_proc_rss_kib(proc.pid)

            for idx, slba in enumerate(extents):
                fill = (0x5A ^ (idx & 0xFF)) or 0xA5
                drv.write_32k(slba, fill)

            for idx, slba in enumerate(extents):
                fill = (0x5A ^ (idx & 0xFF)) or 0xA5
                got = drv.read_32k(slba)
                if got != bytes([0 if metaonly else fill]) * (8 * PAGE):
                    raise RuntimeError(
                        f"read mismatch at slba {slba} before TRIM"
                    )

            mapped_pop, lost_pop, orph_pop = drv.ftl_check()
            if lost_pop != 0 or orph_pop != 0:
                raise RuntimeError(
                    f"x-ftl-check populated error: {lost_pop}/{orph_pop}"
                )
            rss_populated = read_proc_rss_kib(proc.pid)

            # Deallocate first half of extents across the multi-TB LBA span.
            for slba in extents[:half]:
                drv.dealloc_32k(slba)

            zero_32k = b"\x00" * (8 * PAGE)
            for idx, slba in enumerate(extents):
                got = drv.read_32k(slba)
                if idx < half:
                    if got != zero_32k:
                        raise RuntimeError(
                            f"trimmed slba {slba} did not return zeroes"
                        )
                else:
                    fill = (0x5A ^ (idx & 0xFF)) or 0xA5
                    if got != bytes([0 if metaonly else fill]) * (8 * PAGE):
                        raise RuntimeError(
                            f"surviving slba {slba} corrupted by TRIM"
                        )

            mapped_trim, lost_trim, orph_trim = drv.ftl_check()
            if lost_trim != 0 or orph_trim != 0:
                raise RuntimeError(
                    f"x-ftl-check post-TRIM error: {lost_trim}/{orph_trim}"
                )
            rss_post_trim = read_proc_rss_kib(proc.pid)

            drv.disable_controller()
            drv.qmp_call("quit")
            qt_conn.close()
            qmp_conn.close()
            rc = proc.wait(timeout=30.0)
            if rc != 0:
                _, err = proc.communicate()
                raise RuntimeError(f"QEMU save exited rc={rc}: {err}")
        except Exception as exc:
            if proc.poll() is None:
                proc.kill()
            _, err = proc.communicate()
            err_tail = err.strip()
            raise RuntimeError(
                f"{tb}TB {mapping} (memdev={use_memdev}) failed: {exc}"
                + (f" [stderr: {err_tail}]" if err_tail else "")
            ) from exc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

        if (mapped_pop != len(extents) * 8 or
                mapped_trim != (len(extents) - half) * 8):
            raise RuntimeError(
                f"unexpected map counts: {mapped_pop}/{mapped_trim}"
            )
        result = {
            "capacity_tb": tb,
            "mapping": mapping,
            "geometry": geo,
            "extents_written": len(extents),
            "extents_trimmed": half,
            "max_slba_4k": extents[-1],
            "realize_elapsed_s": realize_elapsed_s,
            "rss_realize_kib": rss_realize,
            "rss_populated_kib": rss_populated,
            "rss_post_trim_kib": rss_post_trim,
            "mapped_populated_pages": mapped_pop,
            "mapped_post_trim_pages": mapped_trim,
        }
        if metaonly or sparse_file:
            # Neither backend supports persist_file. Only sparse-file
            # preserves guest payloads, which the reads above verify.
            result["store"] = "metaonly" if metaonly else "sparse-file"
            if sparse_file:
                blocks = (tmp / "payload.bin").stat().st_blocks
                result["allocated_bytes"] = blocks * 512
            return result

        ckpt_bytes = ckpt.stat().st_size

        # Phase B: Restore from Schema 3 sparse checkpoint & measure VmHWM.
        t_rest = time.monotonic()
        proc2, qt_conn2, qmp_conn2 = launch_qemu_case(
            qemu,
            tb,
            mapping,
            use_memdev,
            ckpt,
            tmp / "qt2.sock",
            tmp / "qmp2.sock",
        )
        try:
            drv2 = MiniQtestNvme(qt_conn2, qmp_conn2)
            mapped_rst, lost_rst, orph_rst = drv2.ftl_check()
            if (
                mapped_rst != mapped_trim
                or lost_rst != 0
                or orph_rst != 0
            ):
                raise RuntimeError(
                    f"restored FTL check mismatch: {mapped_rst} vs "
                    f"{mapped_trim} (lost={lost_rst}, orphans={orph_rst})"
                )
            drv2.enable_and_create_ioq()
            restore_elapsed_s = round(time.monotonic() - t_rest, 3)
            rss_restore = read_proc_rss_kib(proc2.pid)

            zero_32k = b"\x00" * (8 * PAGE)
            for idx, slba in enumerate(extents):
                got = drv2.read_32k(slba)
                if idx < half:
                    if got != zero_32k:
                        raise RuntimeError(
                            f"restored trimmed slba {slba} non-zero"
                        )
                else:
                    fill = (0x5A ^ (idx & 0xFF)) or 0xA5
                    if got != bytes([fill]) * (8 * PAGE):
                        raise RuntimeError(
                            f"restored surviving slba {slba} mismatch"
                        )

            drv2.disable_controller()
            drv2.qmp_call("quit")
            qt_conn2.close()
            qmp_conn2.close()
            rc2 = proc2.wait(timeout=30.0)
            if rc2 != 0:
                _, err2 = proc2.communicate()
                raise RuntimeError(f"QEMU restore exited rc={rc2}: {err2}")
        finally:
            if proc2.poll() is None:
                proc2.kill()
                proc2.wait()

    return {
        **result,
        "store": "memdev" if use_memdev else "backend_reserve_off",
        "restore_elapsed_s": restore_elapsed_s,
        "rss_restore_kib": rss_restore,
        "checkpoint_bytes": ckpt_bytes,
    }


def run_self_test() -> int:
    # Repeated byte fills could hide swapped pages or extents 255 apart.
    tags = [migration_payload(0), migration_payload(255 * 8),
            migration_payload(0, retry=True)]
    pages = {buf[i:i + PAGE] for buf in tags for i in range(0, len(buf), PAGE)}
    if len(pages) != 24 or any(len(buf) != 8 * PAGE for buf in tags):
        print("migration page tags overlap", file=sys.stderr)
        return 1

    large = scale_geometry(256)
    if large["devsz_mb"] != 268435456 or large["blks_per_pl"] != 40960:
        print(f"unexpected 256 TiB geometry: {large}", file=sys.stderr)
        return 1

    # 1. Geometry calculation for 8/32/100 TiB
    g100 = scale_geometry(100)
    if g100["devsz_mb"] != 104_857_600 or g100["blks_per_pl"] != 16000:
        print(f"unexpected 100 TiB geometry: {g100}", file=sys.stderr)
        return 1

    # 2. LBA spread covers 0 up to the tail of 100 TiB without overlap
    total_4k = (g100["devsz_mb"] * 1024 * 1024) // PAGE
    spans = spread_lba_extents(total_4k, 64, 8)
    if spans[0] != 0 or spans[-1] + 8 > total_4k:
        print("bad 100 TiB LBA spread endpoints", file=sys.stderr)
        return 1
    for a, b in zip(spans, spans[1:]):
        if a + 8 > b:
            print("overlapping LBA spread extents", file=sys.stderr)
            return 1

    # 3. /proc/pid/status parser
    parsed = parse_proc_status_text(
        "Name:\tqemu\nVmSize:\t1099511627776 kB\nVmHWM:\t524288 kB\n"
        "VmRSS:\t491520 kB\n"
    )
    if (
        parsed.get("VmSize") != 1099511627776
        or parsed.get("VmHWM") != 524288
        or parsed.get("VmRSS") != 491520
    ):
        print(f"bad proc status parse: {parsed}", file=sys.stderr)
        return 1

    print("femu-scale-bench.py: self-test PASS")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--qemu", type=Path, help="path to qemu-system-x86_64")
    ap.add_argument(
        "--sizes-tb",
        default="8,32,100",
        help="comma-separated TiB capacities (default: 8,32,100)",
    )
    ap.add_argument(
        "--mappings",
        default="page,coarse-iu",
        help="comma-separated mappings (page,coarse-iu)",
    )
    ap.add_argument("--migrate-gib", help="compare dense and sparse migration "
                    "at the given comma-separated GiB capacities")
    ap.add_argument("--check-enospc", action="store_true",
                    help="test checkpoint retry on a private Linux tmpfs")
    ap.add_argument("--check-recovery", action="store_true",
                    help="test cancellation, receiver staging errors and retry")
    ap.add_argument("--check-recovery-peer", type=Path, metavar="OTHER_QEMU",
                    help="test interrupted migration in both directions "
                    "between two builds")
    ap.add_argument("--check-stream-v3", action="store_true",
                    help="check rejection of damaged file migrations")
    ap.add_argument("--stream-v3", action="store_true",
                    help="use staged FTL batches with 64-bit lengths")
    ap.add_argument("--raw-gib", type=int, default=0,
                    help="override migration raw NAND GiB (default 125%%)")
    ap.add_argument("--migration-extents", type=int, default=8,
                    help="number of 32 KiB extents written before migration")
    ap.add_argument("--live-updates", type=int, default=0,
                    help="alternate overwrites and trims during pre-copy")
    ap.add_argument("--stage-stats", action="store_true",
                    help="measure receiver temporary file allocation and "
                    "page cache residency on Linux")
    ap.add_argument("--stage-ftl", action="store_true",
                    help="use file-backed FTL staging with --migrate-gib")
    backend = ap.add_mutually_exclusive_group()
    backend.add_argument(
        "--sparse-file", action="store_true",
        help="verify payloads in a temporary sparse file, without checkpoints",
    )
    backend.add_argument(
        "--metaonly", action="store_true",
        help="measure FTL mappings and TRIM without payload or persistence",
    )
    backend.add_argument(
        "--use-memdev",
        action="store_true",
        help="also test memory-backend-ram,reserve=off via memdev=",
    )
    ap.add_argument(
        "--extents",
        type=int,
        default=128,
        help="number of spread 32 KiB extents per run (default: 128)",
    )
    ap.add_argument("--out", type=Path, help="optional JSON output file")
    args = ap.parse_args()

    if args.check_recovery_peer:
        if (args.self_test or args.check_recovery or args.check_enospc or
                args.check_stream_v3 or args.migrate_gib is not None or
                args.stage_ftl or args.stream_v3 or args.raw_gib or
                args.migration_extents != 8 or args.sparse_file or
                args.use_memdev or args.metaonly or args.out):
            ap.error("--check-recovery-peer runs a separate migration matrix")
        for path in (args.qemu, args.check_recovery_peer):
            if not path or not path.is_file() or not os.access(path, os.X_OK):
                ap.error("--check-recovery-peer needs two QEMU executables")

    if args.stage_stats and (
            not sys.platform.startswith("linux") or not args.migrate_gib or
            not (args.stage_ftl or args.stream_v3) or args.self_test or
            args.check_recovery or args.check_enospc or args.check_stream_v3):
        ap.error("--stage-stats requires a Linux --migrate-gib run with "
                 "--stage-ftl or --stream-v3")

    if args.live_updates and (
            args.migrate_gib is None or args.self_test or args.check_recovery or
            args.check_enospc or args.check_stream_v3 or
            args.migration_extents < 1024 or
            not 2 <= args.live_updates <= args.migration_extents):
        ap.error("--live-updates requires --migrate-gib, at least 1024 "
                 "extents and 2..extents updates")

    if args.self_test:
        return run_self_test()

    if not args.qemu or not args.qemu.is_file():
        print("--qemu must point to qemu-system-x86_64", file=sys.stderr)
        return 2

    if args.check_recovery_peer:
        current = args.qemu.resolve()
        other = args.check_recovery_peer.resolve()
        if current.samefile(other):
            ap.error("--check-recovery-peer requires distinct executables")
        for src, dst in ((current, other), (other, current)):
            print(f"migration source {src}, destination {dst}", flush=True)
            for batches in (False, True):
                for sparse in (False, True):
                    check_section_loss(src, sparse, batches, churn=True,
                                       peer=dst)
        return 0

    if args.check_enospc:
        if args.check_recovery or args.check_stream_v3 or args.migrate_gib:
            ap.error("--check-enospc runs separately")
        check_enospc(args.qemu.resolve())
        return 0

    if args.check_recovery:
        if not sys.platform.startswith("linux"):
            ap.error("--check-recovery requires Linux")
        if args.check_stream_v3 or args.migrate_gib is not None:
            ap.error("--check-recovery runs a separate migration matrix")
        check_checkpoint_staging(args.qemu.resolve())
        for stage in (False, True):
            for delta in (False, True):
                check_cxl_restore(args.qemu.resolve(), stage, delta)
        check_plane_order(args.qemu)
        for enabled in (False, True):
            check_controller_restore(args.qemu.resolve(), enabled)
        check_event_restore(args.qemu.resolve())
        check_zns_restore(args.qemu.resolve())
        check_split_queues(args.qemu.resolve())
        check_partition_recovery(args.qemu.resolve())
        for sparse in (False, True):
            check_shared_ftl_restore(args.qemu.resolve(), sparse)
            check_populated_restore(args.qemu, sparse)
            check_populated_restore(args.qemu, sparse, namespaces=2,
                                    plane_first=True)
            check_populated_restore(args.qemu, sparse, namespaces=2)
            check_populated_restore(args.qemu, sparse, namespaces=2,
                                    coarse=True)
        for batches in (False, True):
            for sparse in (False, True):
                for churn in (False, True):
                    check_section_loss(args.qemu.resolve(), sparse, batches,
                                       churn)
                run_migration(args.qemu.resolve(), 1, sparse, True, batches,
                              recovery=True)
                print(f"recovery passed: v{3 if batches else 2}"
                      f" sparse={sparse}")
        run_migration(args.qemu.resolve(), 1, sparse=True, stage=True,
                      batches=True, extents=1024, live_updates=65)
        print("recovery passed: live v3 overwrite and trim")
        return 0

    if args.check_stream_v3:
        check_stream_v3(args.qemu)
        return 0

    if args.migrate_gib is None and (args.stage_ftl or args.stream_v3 or
                                     args.raw_gib or
                                     args.migration_extents != 8):
        ap.error("migration options require --migrate-gib")
    if args.migrate_gib is not None:
        if args.metaonly or args.sparse_file or args.use_memdev:
            ap.error("--migrate-gib uses the RAMBlock backend")
        sizes = [int(x) for x in args.migrate_gib.split(",") if x.strip()]
        if not sizes or min(sizes) <= 0:
            ap.error("select positive GiB capacities")
        runs = [run_migration(args.qemu, gib, sparse, args.stage_ftl,
                              args.stream_v3, args.migration_extents,
                              args.raw_gib, live_updates=args.live_updates,
                              stage_stats=args.stage_stats)
                for gib in sizes for sparse in (False, True)]
    else:
        sizes = [int(x) for x in args.sizes_tb.split(",") if x.strip()]
        mappings = [x.strip() for x in args.mappings.split(",") if x.strip()]
        if not sizes or any(tb <= 0 for tb in sizes):
            ap.error("select positive TiB capacities")
        if not mappings or set(mappings) - {"page", "coarse-iu"}:
            ap.error("select page or coarse-iu mappings")
        stores = [False, True] if args.use_memdev else [False]

        runs: List[Dict[str, object]] = []
        for tb in sizes:
            for mapping in mappings:
                for memdev_flag in stores:
                    res = run_single_benchmark(
                        args.qemu, tb, mapping, memdev_flag, args.extents,
                        args.metaonly, args.sparse_file
                    )
                    runs.append(res)

    summary = {"format": "femu-scale-bench-v1", "runs": runs}
    text = json.dumps(summary, indent=2, sort_keys=True)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
