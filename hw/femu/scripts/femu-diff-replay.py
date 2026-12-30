#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Differential replay oracle between QEMU x-replay-clock and femu-model.

Drives identical deterministic workloads through QEMU (under qtest with
x-replay-clock=on and io_trace=...) and standalone femu-model across:
  1. BBSSD with foreground + background GC and victim and mapping checks
  2. BBSSD post-checkpoint save/load continuation equivalence
  3. FDP multi-RUH placement isolation and victim and mapping checks
  4. ZNS sequential write, zone append, read, and zone reset

Usage:
  femu-diff-replay.py --self-test
  femu-diff-replay.py --qemu build/qemu-system-x86_64 \
                      --femu-model build/hw/femu/tests/femu-model \
                      [--modes bbssd,fdp,znssd] [--check-checkpoint]
                      [--min-commands N] [--timings]
"""

import argparse
import hashlib
import json
import os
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

from pyfemu.qmp import QmpClient  # noqa: E402

BAR = 0xe0000000
PAGE = 4096


def serial_cid(index: int) -> int:
    """Reuse IDs only after completion, identically in QTest and CSV."""
    return index % 60000 + 1


def pack_nvme_cmd(
    op: int,
    cid: int,
    nsid: int,
    prp1: int,
    prp2: int,
    dw10: int = 0,
    dw11: int = 0,
    dw12: int = 0,
    dw13: int = 0,
) -> bytes:
    return struct.pack(
        "<BxHI16xQQIIII8x", op, cid, nsid, prp1, prp2, dw10, dw11, dw12, dw13
    )


class QtestNvme:
    def __init__(self, sock: socket.socket, qmp_sock: socket.socket):
        self.sock = sock
        self.reader = sock.makefile("rb")
        self.qmp_client = QmpClient(qmp_sock, timeout=30.0)
        self.next_addr = 0x100000

    def qtest(self, cmds: List[str]) -> List[bytes]:
        self.sock.sendall(("\n".join(cmds) + "\n").encode("ascii"))
        out: List[bytes] = []
        for _ in cmds:
            line = self.reader.readline().split()
            if not line or line[0] != b"OK":
                raise RuntimeError(f"qtest command failed: {line}")
            if len(line) == 2:
                out.append(line[1])
        return out

    def qmp(self, execute: str, **arguments) -> dict:
        resp = self.qmp_client.cmd(execute, arguments or None)
        if "error" in resp:
            raise RuntimeError(f"QMP {execute} failed: {resp['error']}")
        return resp

    def alloc(self, size: int) -> int:
        addr = self.next_addr
        self.next_addr += ((size + PAGE - 1) // PAGE) * PAGE
        return addr

    def init_ctrl_and_ioq(self, qdepth: int = 64) -> Tuple[int, int, int]:
        asq = self.alloc(PAGE)
        acq = self.alloc(PAGE)
        iosq = self.alloc(qdepth * 64)
        iocq = self.alloc(qdepth * 16)
        buf = self.alloc(64 * PAGE)

        self.qtest([
            f"memset {asq} {PAGE} 0",
            f"memset {acq} {PAGE} 0",
            f"memset {iosq} {qdepth * 64} 0",
            f"memset {iocq} {qdepth * 16} 0",
            "outl 0xcf8 0x80002010",
            f"outl 0xcfc {BAR}",
            "outl 0xcf8 0x80002004",
            "outw 0xcfc 6",
            f"writel {BAR + 36} 0xf000f",
            f"writeq {BAR + 40} {asq}",
            f"writeq {BAR + 48} {acq}",
            f"writel {BAR + 20} 0x460001",
        ])
        deadline = time.monotonic() + 10.0
        while not (int(self.qtest([f"readl {BAR + 28}"])[0], 0) & 1):
            if time.monotonic() > deadline:
                raise RuntimeError("controller CSTS.RDY timeout")

        asq_tail = 0
        acq_head = 0
        acq_phase = 1
        for op, addr, dw11 in ((5, iocq, 1), (1, iosq, (1 << 16) | 1)):
            sqe = pack_nvme_cmd(
                op, op, 0, addr, 0, ((qdepth - 1) << 16) | 1, dw11
            )
            self.qtest([
                f"write {asq + asq_tail * 64} 64 0x{sqe.hex()}",
            ])
            asq_tail = (asq_tail + 1) % 16
            self.qtest([f"writel {BAR + 0x1000} {asq_tail}"])
            t_lim = time.monotonic() + 10.0
            while True:
                dw3 = int(
                    self.qtest([f"readl {acq + acq_head * 16 + 12}"])[0], 0
                )
                if ((dw3 >> 16) & 1) == acq_phase:
                    status = dw3 >> 17
                    if status != 0:
                        raise RuntimeError(f"admin op {op} status={status:#x}")
                    acq_head = (acq_head + 1) % 16
                    if acq_head == 0:
                        acq_phase ^= 1
                    self.qtest([f"writel {BAR + 0x1004} {acq_head}"])
                    break
                if time.monotonic() > t_lim:
                    raise RuntimeError(f"admin op {op} timeout")

        return iosq, iocq, buf

    def run_serial_commands(
        self,
        iosq: int,
        iocq: int,
        dma_buf: int,
        cmds: List[dict],
        block_size: int,
        qdepth: int = 64,
    ) -> None:
        sq_tail = 0
        cq_head = 0
        cq_phase = 1
        prev_arrival = 0

        for idx, c in enumerate(cmds):
            cid = serial_cid(idx)
            op = c["opcode"]
            nsid = c.get("nsid", 1)
            slba = c.get("slba", 0)
            nlb = c.get("nlb", 0)
            dspec = c.get("dspec", 0)
            arrival = c.get("t_submit", 0)

            if arrival > prev_arrival:
                step_ns = arrival - prev_arrival
                self.qtest([f"clock_step {step_ns}"])
                prev_arrival = arrival

            prp1 = dma_buf
            prp2 = 0
            xfer = nlb * block_size
            if xfer > PAGE:
                if xfer <= 2 * PAGE:
                    prp2 = dma_buf + PAGE
                else:
                    raise ValueError("serial test transfer > 2 pages")

            dw10 = slba & 0xffffffff
            dw11 = (slba >> 32) & 0xffffffff
            dw12 = 0
            dw13 = 0
            if op in (0x01, 0x02, 0x08, 0x7d):
                dw12 = (nlb - 1) & 0xffff
                if c.get("fua"):
                    dw12 |= 1 << 30
                if "dspec" in c and op == 0x01:
                    # Data Placement Directive: DTYPE=2 in bits [23:20]
                    dw12 |= 0x2 << 20
                    dw13 = (dspec & 0xffff) << 16
            elif op == 0x09:
                # DSM Deallocate (AD = bit 2 in CDW11), 1 range in dma_buf
                dsm_entry = struct.pack("<IIQ", 0, nlb, slba)
                self.qtest([f"write {dma_buf} 16 0x{dsm_entry.hex()}"])
                dw10 = 0
                dw11 = 0x4
            elif op == 0x79:
                # Zone Management Send: ZSA = 0x04 (Reset Zone) in CDW13[7:0]
                dw13 = 0x04

            sqe = pack_nvme_cmd(
                op, cid, nsid, prp1, prp2, dw10, dw11, dw12, dw13
            )
            self.qtest([f"write {iosq + sq_tail * 64} 64 0x{sqe.hex()}"])
            sq_tail = (sq_tail + 1) % qdepth
            self.qtest([f"writel {BAR + 0x1008} {sq_tail}"])

            t_lim = time.monotonic() + 15.0
            while True:
                dw3 = int(
                    self.qtest([f"readl {iocq + cq_head * 16 + 12}"])[0], 0
                )
                if ((dw3 >> 16) & 1) == cq_phase:
                    cq_head = (cq_head + 1) % qdepth
                    if cq_head == 0:
                        cq_phase ^= 1
                    self.qtest([f"writel {BAR + 0x100c} {cq_head}"])
                    break
                if time.monotonic() > t_lim:
                    raise RuntimeError(f"I/O cid={cid} op={op:#x} timeout")


def parse_csv_rows(path: Path, extended: bool = False, *,
                   serial: bool = True) -> List[Tuple]:
    lines = path.read_text(encoding="ascii").strip().splitlines()
    if not lines or not lines[0].startswith("t_submit_ns,"):
        raise ValueError(f"{path}: missing io_trace CSV header")
    rows = []
    for lineno, line in enumerate(lines[1:], 2):
        cols = line.split(",")
        width = 12 if extended else 9
        if len(cols) != width:
            raise ValueError(f"{path}:{lineno}: expected {width} columns")
        if serial and int(cols[3]) != serial_cid(lineno - 2):
            raise ValueError(f"{path}:{lineno}: unexpected CID {cols[3]}")
        rows.append((
            int(cols[0]),
            int(cols[1]),
            int(cols[2]),
            int(cols[4]),
            int(cols[5], 0),
            int(cols[6]) if cols[6] else -1,
            int(cols[7]) if cols[7] else -1,
            int(cols[8], 0),
            *cols[9:],
        ))
    return rows


def write_input_csv(path: Path, cmds: List[dict]) -> None:
    out = ["t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status,dspec,"
           "fua,deac"]
    for idx, c in enumerate(cmds):
        op = c["opcode"]
        has_rng = op in (0x01, 0x02, 0x08, 0x09, 0x79, 0x7d)
        slba_s = str(c.get("slba", 0)) if has_rng else ""
        nlb_s = str(c.get("nlb", 0)) if has_rng else ""
        out.append(
            f"{c.get('t_submit', 0)},0,1,{serial_cid(idx)},{c.get('nsid', 1)},"
            f"0x{op:02x},{slba_s},{nlb_s},0x0000,{c.get('dspec', '')},"
            f"{int(c.get('fua', False))},0"
        )
    path.write_text("\n".join(out) + "\n", encoding="ascii")


def compare_traces_and_stats(
    qemu_rows: List[Tuple],
    model_rows: List[Tuple],
    qemu_stats: Optional[Dict[str, object]] = None,
    model_stats: Optional[Dict[str, object]] = None,
) -> List[str]:
    errs: List[str] = []
    if len(qemu_rows) != len(model_rows):
        errs.append(
            f"row count mismatch: qemu={len(qemu_rows)} "
            f"femu-model={len(model_rows)}"
        )
        return errs

    for i, (qr, mr) in enumerate(zip(qemu_rows, model_rows)):
        if qr != mr:
            errs.append(
                f"row {i} mismatch: qemu={qr} != femu-model={mr}"
            )
            if len(errs) >= 8:
                break

    if qemu_stats is not None and model_stats is not None:
        for key in (
            "host_write_pages",
            "nand_write_pages",
            "gc_write_pages",
            "total_erases",
            "victim_digest",
            "mapping_digest",
        ):
            if qemu_stats.get(key) != model_stats.get(key):
                errs.append(
                    f"stat '{key}' mismatch: qemu={qemu_stats.get(key)} "
                    f"!= femu-model={model_stats.get(key)}"
                )
    return errs


def block_mapping_digest(drv: QtestNvme, blocks: int) -> str:
    """Encode the 1 MiB block fixtures using femu-model mapping schema 1."""
    # Both fixtures use 2 channels, 2 LUNs each, one plane and 16 pages
    # per block. Only the number of blocks per plane varies.
    pages = (1 << 20) // PAGE
    digest = hashlib.sha256(struct.pack("<4Q", 1, 1, 0, pages))
    probe = {"path": "/machine/peripheral/femu0", "property": "x-ftl-probe"}
    for lpn in range(pages):
        drv.qmp("qom-set", value=str(lpn), **probe)
        value = drv.qmp("qom-get", **probe)["return"]
        index = (1 << 64) - 1
        if value != "unmapped":
            ch, lun, plane, block, page = map(int, value.split())
            if not (0 <= ch < 2 and 0 <= lun < 2 and plane == 0 and
                    0 <= block < blocks and 0 <= page < 16):
                raise RuntimeError(f"invalid placement at LPN {lpn}: {value}")
            index = ((ch * 2 + lun) * blocks + block) * 16 + page
        digest.update(struct.pack("<Q", index))
    return "sha256:" + digest.hexdigest()


def run_qemu_workload(
    qemu_bin: Path,
    extra_devices: List[str],
    femu_opts: str,
    cmds: List[dict],
    block_size: int,
    tmp_dir: Path,
    trace_name: str = "qemu.csv",
    blocks_per_plane: Optional[int] = None,
    extended: bool = False,
    timings: Optional[Dict[str, int]] = None,
) -> Tuple[List[Tuple], Optional[Dict[str, object]]]:
    host, peer = socket.socketpair()
    qmp_host, qmp_peer = socket.socketpair()
    trace_path = tmp_dir / trace_name
    cmd = [
        str(qemu_bin.resolve()),
        "-machine", "pc,accel=qtest",
        "-nodefaults",
        "-display", "none",
        "-m", "128M",
        "-chardev", f"socket,id=io,fd={peer.fileno()}",
        "-qtest", "chardev:io",
        "-qtest-log", "/dev/null",
        "-chardev", f"socket,id=qmp0,fd={qmp_peer.fileno()}",
        "-qmp", "chardev:qmp0",
    ]
    for dev in extra_devices:
        cmd.extend(["-device", dev])
    if extended:
        femu_opts += ",io_trace_extended=on,io_trace_fua=on"
    cmd.extend(["-device", f"{femu_opts},id=femu0,io_trace={trace_name}"])

    ftl_stats: Optional[Dict[str, object]] = None
    # QEMU may reject the geometry before sending the QMP greeting.
    # Keep diagnostics without a pipe that can fill during a long replay.
    with host, peer, qmp_host, qmp_peer, tempfile.TemporaryFile() as log:
        host.settimeout(30.0)
        qmp_host.settimeout(30.0)
        with subprocess.Popen(
            cmd,
            cwd=tmp_dir,
            pass_fds=(peer.fileno(), qmp_peer.fileno()),
            stdout=subprocess.DEVNULL,
            stderr=log,
        ) as proc:
            peer.close()
            qmp_peer.close()
            try:
                drv = QtestNvme(host, qmp_host)
                iosq, iocq, buf = drv.init_ctrl_and_ioq()
                start = time.monotonic_ns()
                drv.run_serial_commands(iosq, iocq, buf, cmds, block_size)
                if timings is not None:
                    timings["qtest_serial_ns"] = time.monotonic_ns() - start
                if blocks_per_plane is not None:
                    resp = drv.qmp(
                        "qom-get",
                        path="/machine/peripheral/femu0",
                        property="x-ftl-trace",
                    )
                    nums = [int(x) for x in resp["return"].split()]
                    ftl_stats = {
                        "host_write_pages": nums[2],
                        "nand_write_pages": nums[3],
                        "gc_write_pages": nums[4],
                        "total_erases": nums[5],
                        "victim_digest": nums[9],
                        "mapping_digest": block_mapping_digest(
                            drv, blocks_per_plane
                        ),
                    }
                drv.qmp("quit")
                proc.wait(timeout=15.0)
                if proc.returncode != 0:
                    raise RuntimeError(f"QEMU exited with {proc.returncode}")
            except Exception as exc:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                log.seek(max(0, log.tell() - 8192))
                err = log.read().decode("utf-8", errors="replace").strip()
                if err:
                    raise RuntimeError(f"{exc}\nQEMU: {err}") from exc
                raise
            finally:
                if proc.poll() is None:
                    proc.kill()

    return parse_csv_rows(trace_path, extended), ftl_stats


def build_bbssd_gc_cmds(steps: int = 1200, t_base: int = 0) -> List[dict]:
    cmds: List[dict] = []
    cur_t = t_base
    rng = 0x9e3779b97f4a7c15
    for s in range(steps):
        rng = (
            rng * 6364136223846793005 + 1442695040888963407
        ) & 0xffffffffffffffff
        lpn = (rng >> 32) % 180
        cur_t += 10000
        if s > 40 and s % 9 == 0:
            cmds.append({
                "t_submit": cur_t,
                "opcode": 0x02,
                "slba": ((s * 7) % 180) * 8,
                "nlb": 8,
            })
        elif s > 60 and s % 25 == 0:
            cmds.append({
                "t_submit": cur_t,
                "opcode": 0x09,
                "slba": lpn * 8,
                "nlb": 16,
            })
        elif s == steps - 1:
            cmds.append({"t_submit": cur_t, "opcode": 0x00})
        else:
            cmds.append({
                "t_submit": cur_t,
                "opcode": 0x01,
                "slba": lpn * 8,
                "nlb": 8,
            })
    return cmds


def verify_queued_replay(qemu: Path, model: Path, tmp: Path) -> List[int]:
    """Compare admission and completion times with QEMU's queued clock."""
    src = tmp / "arrivals.csv"
    rows = []
    # Three arrivals per timestamp. Put later groups first to exercise
    # completion-ordered input while preserving the order within ties.
    for i in range(64):
        submit = 1 + (i // 3) * 7000
        opcode = 2 if i % 3 == 2 else 1
        rows.append((submit, i, opcode))
    rows.sort(key=lambda row: -row[0])
    with src.open("w", encoding="ascii") as trace:
        trace.write("t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,"
                    "slba,nlb,status\n")
        for j, (submit, i, opcode) in enumerate(rows):
            trace.write(f"{submit},{200000 + j},1,{i},1,0x{opcode:02x},"
                        f"{8 * i},8,0x0000\n")

    depths = [1, 2, 3, 8]
    for depth in depths:
        captured = tmp / f"queued-{depth}.csv"
        simulated = tmp / f"model-{depth}.csv"
        opts = ["--size-mb", "64", "--block-size", "512", "--depth", str(depth)]
        subprocess.run([
            sys.executable, str(Path(__file__).with_name("femu_replay.py")),
            "--deterministic", "--qemu", str(qemu), *opts, str(src),
            str(captured),
        ], check=True, timeout=90, stdout=subprocess.DEVNULL)
        subprocess.run([
            str(model), "--mode", "bbssd", *opts, "--trace", str(src),
            "--output", str(simulated),
        ], check=True, timeout=30, stdout=subprocess.DEVNULL)
        # QEMU assigns its own CIDs. Each command has a unique LBA.
        actual = parse_csv_rows(captured, serial=False)
        expected = parse_csv_rows(simulated, serial=False)
        errors = compare_traces_and_stats(sorted(actual), sorted(expected))
        if errors or len(actual) != len(rows) or any(r[-1] for r in actual):
            raise RuntimeError(f"queued replay depth {depth}: {errors}")
    return depths


def run_model_trace(args: List[str], timings: Optional[Dict[str, int]]) -> dict:
    start = time.monotonic_ns()
    proc = subprocess.run(args, capture_output=True, text=True, check=True)
    elapsed = time.monotonic_ns() - start
    result = json.loads(proc.stdout)
    if timings is not None:
        timings["model_process_ns"] = elapsed
        timings["model_loop_ns"] = result["elapsed_wall_ns"]
    return result


def verify_bbssd(
    qemu_bin: Path, model_bin: Path, check_ckpt: bool,
    min_commands: int = 0,
    timings: Optional[Dict[str, int]] = None,
) -> Dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="femu-diff-bb-") as td:
        tmp = Path(td)
        cmds = build_bbssd_gc_cmds(max(1200, min_commands))
        in_csv = tmp / "in.csv"
        out_csv = tmp / "model.csv"
        write_input_csv(in_csv, cmds)

        femu_opts = (
            "femu,addr=04.0,femu_mode=1,devsz_mb=1,nchs=2,luns_per_ch=2,"
            "pls_per_lun=1,pgs_per_blk=16,blks_per_pl=16,"
            "pg_rd_lat=40000,pg_wr_lat=200000,blk_er_lat=2000000,"
            "gc_thres_pcent=70,gc_thres_pcent_high=85,x-replay-clock=on"
        )
        q_rows, q_stats = run_qemu_workload(
            qemu_bin, [], femu_opts, cmds, 512, tmp, blocks_per_plane=16,
            timings=timings,
        )

        m_json = run_model_trace(
            [
                str(model_bin), "--mapping-digest",
                "--mode", "bbssd",
                "--size-mb", "1",
                "--block-size", "512",
                "--nchs", "2",
                "--luns-per-ch", "2",
                "--pls-per-lun", "1",
                "--pgs-per-blk", "16",
                "--blks-per-pl", "16",
                "--pg-rd-lat", "40000",
                "--pg-wr-lat", "200000",
                "--blk-er-lat", "2000000",
                "--gc-thres-pcent", "70",
                "--gc-thres-pcent-high", "85",
                "--trace", str(in_csv),
                "--output", str(out_csv),
            ],
            timings,
        )
        m_stats = {
            "host_write_pages": m_json["host_write_pages"],
            "nand_write_pages": m_json["nand_write_pages"],
            "gc_write_pages": m_json["gc_write_pages"],
            "total_erases": m_json["total_erases"],
            "mapping_digest": m_json["mapping_digest"],
            "victim_digest": int(m_json["victim_digest"], 16),
        }
        m_rows = parse_csv_rows(out_csv)

        if q_stats["total_erases"] == 0:
            raise RuntimeError("BBSSD workload did not trigger any GC erases")
        errs = compare_traces_and_stats(q_rows, m_rows, q_stats, m_stats)
        if errs:
            raise RuntimeError(
                "BBSSD differential mismatch:\n" + "\n".join(errs)
            )

        ckpt_ok = False
        if check_ckpt:
            phase_a = build_bbssd_gc_cmds(1100)
            phase_b = build_bbssd_gc_cmds(400, t_base=0)
            in_a = tmp / "in_a.csv"
            in_b = tmp / "in_b.csv"
            write_input_csv(in_a, phase_a)
            write_input_csv(in_b, phase_b)

            # Save QEMU flat FTL checkpoint at end of Phase A, load in Phase B
            _, qa_stats = run_qemu_workload(
                qemu_bin,
                [],
                femu_opts + ",persist_file=qstate.img,persist_ftl=on",
                phase_a,
                512,
                tmp,
                trace_name="qa.csv",
                blocks_per_plane=16,
            )
            qb_rows, qb_stats = run_qemu_workload(
                qemu_bin,
                [],
                femu_opts
                + ",persist_file=qstate.img,persist_ftl=on,"
                "persist_load_only=on",
                phase_b,
                512,
                tmp,
                trace_name="qb.csv",
                blocks_per_plane=16,
            )

            m_ckpt = tmp / "mstate.ckpt"
            pa = subprocess.run(
                [
                    str(model_bin), "--mapping-digest",
                    "--mode", "bbssd",
                    "--size-mb", "1",
                    "--block-size", "512",
                    "--nchs", "2",
                    "--luns-per-ch", "2",
                    "--pls-per-lun", "1",
                    "--pgs-per-blk", "16",
                    "--blks-per-pl", "16",
                    "--pg-rd-lat", "40000",
                    "--pg-wr-lat", "200000",
                    "--blk-er-lat", "2000000",
                    "--gc-thres-pcent", "70",
                    "--gc-thres-pcent-high", "85",
                    "--trace", str(in_a),
                    "--save-checkpoint", str(m_ckpt),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            ma_json = json.loads(pa.stdout)
            if qa_stats["mapping_digest"] != ma_json["mapping_digest"]:
                raise RuntimeError("BBSSD pre-checkpoint mapping mismatch")
            mb_out = tmp / "mb.csv"
            pb = subprocess.run(
                [
                    str(model_bin), "--mapping-digest",
                    "--mode", "bbssd",
                    "--size-mb", "1",
                    "--block-size", "512",
                    "--nchs", "2",
                    "--luns-per-ch", "2",
                    "--pls-per-lun", "1",
                    "--pgs-per-blk", "16",
                    "--blks-per-pl", "16",
                    "--pg-rd-lat", "40000",
                    "--pg-wr-lat", "200000",
                    "--blk-er-lat", "2000000",
                    "--gc-thres-pcent", "70",
                    "--gc-thres-pcent-high", "85",
                    "--from-checkpoint", str(m_ckpt),
                    "--trace", str(in_b),
                    "--output", str(mb_out),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            mb_json = json.loads(pb.stdout)
            mb_stats = {
                "host_write_pages": mb_json["host_write_pages"],
                "nand_write_pages": mb_json["nand_write_pages"],
                "gc_write_pages": mb_json["gc_write_pages"],
                "total_erases": mb_json["total_erases"],
                "mapping_digest": mb_json["mapping_digest"],
                "victim_digest": int(mb_json["victim_digest"], 16),
            }
            mb_rows = parse_csv_rows(mb_out)
            cerrs = compare_traces_and_stats(
                qb_rows, mb_rows, qb_stats, mb_stats
            )
            if cerrs:
                raise RuntimeError(
                    "BBSSD checkpoint continuation mismatch:\n"
                    + "\n".join(cerrs)
                )
            ckpt_ok = True

        return {
            "mode": "bbssd",
            "commands": len(q_rows),
            "total_erases": q_stats["total_erases"],
            "gc_write_pages": q_stats["gc_write_pages"],
            "victim_digest": f"0x{q_stats['victim_digest']:016x}",
            "checkpoint_continuation_exact": ckpt_ok,
            "queued_depths": verify_queued_replay(qemu_bin, model_bin, tmp),
        }


def verify_fdp(
    qemu_bin: Path, model_bin: Path, min_commands: int = 0,
    timings: Optional[Dict[str, int]] = None,
) -> Dict[str, object]:
    cmds: List[dict] = []
    t = 0
    # Cold writes alternate explicit handle zero and no directive.
    # Hot overwrites select handle one.
    for i in range(64):
        t += 10000
        cmds.append({
            "t_submit": t,
            "opcode": 0x01,
            "slba": i * 8,
            "nlb": 8,
            "fua": i % 4 == 0,
            **({"dspec": 0} if i % 2 == 0 else {}),
        })
    for step in range(max(960, min_commands - len(cmds))):
        t += 10000
        lpn = 100 + (step % 32)
        if step % 15 == 14:
            cmds.append({
                "t_submit": t,
                "opcode": 0x02,
                "slba": lpn * 8,
                "nlb": 8,
            })
        else:
            cmds.append({
                "t_submit": t,
                "opcode": 0x01,
                "slba": lpn * 8,
                "nlb": 8,
                "dspec": 1,
            })
    result = replay_fdp(qemu_bin, model_bin, cmds, 16, 70, 85, 0, timings)

    # Nine units leave room for the namespace and its five reserved
    # units. Both collection thresholds round to one. Rewrite a hot
    # subset after filling cold pages so collection must copy live data.
    cmds = []
    for i in range(1400):
        lpn = i if i < 252 else (i * 17) % 128
        op = 2 if i % 11 == 10 else 1
        cmd = dict(t_submit=i * 10000 + 1, opcode=op, slba=lpn * 8, nlb=8)
        if op == 1:
            cmd["fua"] = i % 7 == 1
            if i % 3 != 2:
                cmd["dspec"] = i % 3
        cmds.append(cmd)
        if i % 13 == 12 or i == 1399:
            cmds.append(dict(t_submit=i * 10000 + 100, opcode=0))

    pressure = replay_fdp(qemu_bin, model_bin, cmds, 9, 80, 90, 4)
    if not pressure["gc_write_pages"]:
        raise RuntimeError("FDP workload did not move live pages")
    result["buffered_gc"] = pressure
    return result


def replay_fdp(
    qemu_bin: Path, model_bin: Path, cmds: List[dict],
    blocks: int, bg: int, high: int, buffer: int,
    timings: Optional[Dict[str, int]] = None,
) -> Dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="femu-diff-fdp-") as td:
        tmp = Path(td)
        in_csv = tmp / "fdp_in.csv"
        out_csv = tmp / "fdp_model.csv"
        write_input_csv(in_csv, cmds)

        subsys = (
            "femu-subsys,id=sub0,fdp=on,fdp.nrg=1,fdp.nruh=2,fdp.runs=262144"
        )
        femu_opts = (
            "femu,addr=04.0,subsys=sub0,femu_mode=1,devsz_mb=1,"
            "nchs=2,luns_per_ch=2,pls_per_lun=1,pgs_per_blk=16,"
            f"blks_per_pl={blocks},buffer_size={buffer},"
            "pg_rd_lat=40000,pg_wr_lat=200000,blk_er_lat=2000000,"
            f"gc_thres_pcent={bg},gc_thres_pcent_high={high},x-replay-clock=on"
        )
        q_rows, q_stats = run_qemu_workload(
            qemu_bin, [subsys], femu_opts, cmds, 512, tmp,
            blocks_per_plane=blocks, extended=True, timings=timings,
        )

        m_json = run_model_trace(
            [
                str(model_bin), "--mapping-digest",
                "--mode", "fdp", "--extended-trace",
                "--size-mb", "1",
                "--block-size", "512",
                "--nchs", "2",
                "--luns-per-ch", "2",
                "--pls-per-lun", "1",
                "--pgs-per-blk", "16",
                "--blks-per-pl", str(blocks),
                "--buffer-size", str(buffer),
                "--pg-rd-lat", "40000",
                "--pg-wr-lat", "200000",
                "--blk-er-lat", "2000000",
                "--gc-thres-pcent", str(bg),
                "--gc-thres-pcent-high", str(high),
                "--fdp-nrg", "1",
                "--fdp-nruhs", "2",
                "--fdp-lines-per-ru", "1",
                "--trace", str(in_csv),
                "--output", str(out_csv),
            ],
            timings,
        )
        m_stats = {
            "host_write_pages": m_json["host_write_pages"],
            "nand_write_pages": m_json["nand_write_pages"],
            "gc_write_pages": m_json["gc_write_pages"],
            "total_erases": m_json["total_erases"],
            "mapping_digest": m_json["mapping_digest"],
            "victim_digest": int(m_json["victim_digest"], 16),
        }
        m_rows = parse_csv_rows(out_csv, extended=True)

        if len(q_rows) != len(cmds):
            raise RuntimeError("incomplete FDP workload")
        for i, (cmd, row) in enumerate(zip(cmds, q_rows)):
            flags = (str(cmd.get("dspec", "")),
                     str(int(cmd.get("fua", 0))), "0")
            if row[7] or row[8:] != flags:
                raise RuntimeError(f"unexpected FDP completion {i}: {row}")
        if q_stats["total_erases"] == 0:
            raise RuntimeError("FDP workload did not trigger any RU erases")
        errs = compare_traces_and_stats(q_rows, m_rows, q_stats, m_stats)
        if errs:
            raise RuntimeError("FDP differential mismatch:\n" + "\n".join(errs))

        return {
            "mode": "fdp",
            "commands": len(q_rows),
            "total_erases": q_stats["total_erases"],
            "gc_write_pages": q_stats["gc_write_pages"],
            "victim_digest": f"0x{q_stats['victim_digest']:016x}",
        }


def verify_znssd(
    qemu_bin: Path, model_bin: Path, min_commands: int = 0,
    timings: Optional[Dict[str, int]] = None,
) -> Dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="femu-diff-zns-") as td:
        tmp = Path(td)
        cmds: List[dict] = []
        t = 0
        # Resetting an empty zone must leave the media timeline untouched.
        t += 5000
        cmds.append({"t_submit": t, "opcode": 0x79, "slba": 0, "nlb": 0})
        # Write 80 x 8 KB sequential chunks in zone 0 (crosses ZNS stripe cap),
        # read mapped blocks, reset zone 0, and write again.
        for i in range(80):
            t += 5000
            cmds.append({
                "t_submit": t,
                "opcode": 0x7d if (i & 1) else 0x01,
                "slba": 0 if (i & 1) else i * 2,
                "nlb": 2,
            })
        for r in range(8):
            t += 5000
            cmds.append({
                "t_submit": t,
                "opcode": 0x02,
                "slba": r * 16,
                "nlb": 2,
            })
        t += 10000
        cmds.append({"t_submit": t, "opcode": 0x79, "slba": 0, "nlb": 0})
        for i in range(8):
            t += 5000
            cmds.append({
                "t_submit": t,
                "opcode": 0x01,
                "slba": i * 2,
                "nlb": 2,
            })

        # Each cycle starts with a reset, so writes can reuse zone zero.
        if min_commands > len(cmds):
            cycle = cmds.copy()
            while len(cmds) < min_commands:
                offset = cmds[-1]["t_submit"]
                cmds.extend(dict(c, t_submit=offset + c["t_submit"])
                            for c in cycle)

        in_csv = tmp / "zns_in.csv"
        out_csv = tmp / "zns_model.csv"
        write_input_csv(in_csv, cmds)

        femu_opts = (
            "femu,addr=04.0,femu_mode=3,devsz_mb=64,lba_index=3,"
            "zns_num_ch=2,zns_num_lun=2,zns_num_plane=2,zns_num_blk=16,"
            "x-replay-clock=on"
        )
        q_rows, _ = run_qemu_workload(
            qemu_bin,
            [],
            femu_opts,
            cmds,
            4096,
            tmp,
            timings=timings,
        )

        run_model_trace(
            [
                str(model_bin),
                "--mode", "znssd",
                "--size-mb", "64",
                "--block-size", "4096",
                "--zns-num-ch", "2",
                "--zns-num-lun", "2",
                "--zns-num-plane", "2",
                "--zns-num-blk", "16",
                "--trace", str(in_csv),
                "--output", str(out_csv),
            ],
            timings,
        )
        m_rows = parse_csv_rows(out_csv)

        errs = compare_traces_and_stats(q_rows, m_rows)
        if errs:
            raise RuntimeError("ZNS differential mismatch:\n" + "\n".join(errs))

        return {
            "mode": "znssd",
            "commands": len(q_rows),
        }


def run_self_test() -> int:
    if [serial_cid(i) for i in (0, 59999, 60000)] != [1, 60000, 1]:
        print("self-test failed on CID reuse", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory() as td:
        trace = Path(td) / "serial.csv"
        write_input_csv(trace, [{"opcode": 1}, {"opcode": 2}])
        parse_csv_rows(trace, extended=True)
        trace.write_text(trace.read_text().replace(",1,2,1,", ",1,1,1,"))
        try:
            parse_csv_rows(trace, extended=True)
        except ValueError as exc:
            if "unexpected CID" not in str(exc):
                raise
        else:
            print("self-test missed duplicate CID", file=sys.stderr)
            return 1

    base_rows = [
        (0, 200000, 1, 1, 1, 0, 8, 0),
        (200000, 400000, 1, 1, 1, 8, 8, 0),
        (400000, 440000, 1, 1, 2, 0, 8, 0),
    ]
    base_stats = {
        "host_write_pages": 2,
        "nand_write_pages": 2,
        "gc_write_pages": 0,
        "total_erases": 0,
        "victim_digest": 0x12345678,
        "mapping_digest": "baseline",
    }

    # Case 1: exact match passes.
    if compare_traces_and_stats(
        base_rows, list(base_rows), base_stats, dict(base_stats)
    ):
        print("self-test failed on matching traces", file=sys.stderr)
        return 1

    # Case 2 (planted fault): 1 ns completion timestamp difference fails.
    bad_ts = list(base_rows)
    bad_ts[1] = (200000, 400001, 1, 1, 1, 8, 8, 0)
    errs = compare_traces_and_stats(base_rows, bad_ts, base_stats, base_stats)
    if not errs or "row 1 mismatch" not in errs[0]:
        print("self-test missed planted 1 ns timestamp fault", file=sys.stderr)
        return 1

    # Case 3 (planted fault): victim_digest difference fails.
    bad_st = dict(base_stats)
    bad_st["victim_digest"] ^= 1
    errs = compare_traces_and_stats(base_rows, base_rows, base_stats, bad_st)
    if not errs or "victim_digest" not in errs[0]:
        print("self-test missed planted victim_digest fault", file=sys.stderr)
        return 1

    # Case 4 (planted fault): truncated row count fails.
    errs = compare_traces_and_stats(base_rows, base_rows[:-1])
    if not errs or "row count mismatch" not in errs[0]:
        print("self-test missed planted row count fault", file=sys.stderr)
        return 1

    # Placement can diverge without changing latency or victim history.
    bad_st = dict(base_stats, mapping_digest="other")
    errs = compare_traces_and_stats(base_rows, base_rows, base_stats, bad_st)
    if not errs or "mapping_digest" not in errs[0]:
        print("self-test missed a placement mismatch", file=sys.stderr)
        return 1

    print("femu-diff-replay: self-test ok (7 cases)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--qemu", type=Path)
    ap.add_argument("--femu-model", type=Path)
    ap.add_argument(
        "--modes",
        default="bbssd,fdp,znssd",
        help="comma-separated modes to verify (bbssd,fdp,znssd)",
    )
    ap.add_argument(
        "--check-checkpoint",
        action="store_true",
        help="also verify BBSSD post-checkpoint continuation equivalence",
    )
    ap.add_argument(
        "--min-commands", type=int, default=0,
        help="extend each main trace to at least this many commands "
             "(ZNS completes whole reset cycles)",
    )
    ap.add_argument("--timings", action="store_true",
                    help="include main trace QTest and model wall times")
    args = ap.parse_args()
    if args.min_commands < 0:
        ap.error("--min-commands cannot be negative")

    if args.self_test:
        return run_self_test()

    if not args.qemu or not args.femu_model:
        ap.error("--qemu and --femu-model are required unless --self-test")

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    results = []
    for m in modes:
        timings = {} if args.timings else None
        if m == "bbssd":
            results.append(
                verify_bbssd(args.qemu, args.femu_model, args.check_checkpoint,
                             args.min_commands, timings)
            )
        elif m == "fdp":
            results.append(
                verify_fdp(args.qemu, args.femu_model,
                           args.min_commands, timings)
            )
        elif m == "znssd":
            results.append(
                verify_znssd(args.qemu, args.femu_model,
                             args.min_commands, timings)
            )
        else:
            ap.error(f"unknown mode '{m}'")
        if timings is not None:
            results[-1]["timings"] = timings

    out = {"differential_replay": "PASS", "results": results}
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
