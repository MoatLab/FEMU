#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Orchestrate FEMU AI-storage and paper-analog experiment campaigns.

Provides:
  - 14 reproducible full-stack storage & AI experiment campaigns (C01..C14)
  - WS-0 Experiment Manifest v1 generation pairing host/git metadata, seed,
    workload JSON metrics, and live QMP query-femu provenance digests
  - Level-1 deterministic verifier (CRC-32C failures == 0, lifecycle
    violations == 0, physical-digest stability across pre/post snapshots,
    and FTL/FDP/ZNS internal conservation checks)
  - Level-2 multi-run statistical confidence-interval verifier (95% CI on
    paired treatment vs. control deltas, plus negative-control equivalence)
"""

import argparse
from dataclasses import dataclass, field
import datetime
import importlib.util
import json
import math
import os
import platform
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple


SCHEMA_VERSION = "femu.experiment.manifest.v1"

# Two-sided 95% Student-t critical values for df = 1..30 (fallback 1.96).
T95_TABLE: Dict[int, float] = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
    6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
    16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    25: 2.060, 30: 2.042,
}


@dataclass(frozen=True)
class CampaignSpec:
    cid: str
    title: str
    paper_analog: str
    treatment_devices: List[str]
    control_devices: List[str]
    bench_args: List[str]
    metric: str
    hypothesis: str  # "lower", "higher", or "equivalent"
    equiv_band: float = 0.08
    notes: str = ""


CAMPAIGNS: List[CampaignSpec] = [
    CampaignSpec(
        cid="C01_warp_hot_cold_fdp",
        title="WARP 4-stream hot/cold FDP RUH isolation vs. untagged BBSSD",
        paper_analog="WARP Figs. 4a-4b (multi-lifetime stream separation)",
        treatment_devices=[
            "femu-subsys,id=fdp0,fdp=on,fdp.nruh=4,fdp.nru=128",
            "femu,id=femu0,femu_mode=1,devsz_mb=256,nchs=4,luns_per_ch=4,"
            "blks_per_pl=128,subsys=fdp0",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=256,nchs=4,luns_per_ch=4,"
            "blks_per_pl=128",
        ],
        bench_args=[
            "--engine", "kv", "--backend", "nvme-fdp",
            "--sessions", "16", "--turns", "6", "--chunk-bytes", "16384",
        ],
        metric="waf_data",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C02_warp_uniform_negative",
        title="WARP uniform-invalidation negative control across 4 FDP RUHs",
        paper_analog="WARP Fig. 5 negative control (uniform lifetime mix)",
        treatment_devices=[
            "femu-subsys,id=fdp0,fdp=on,fdp.nruh=4,fdp.nru=128",
            "femu,id=femu0,femu_mode=1,devsz_mb=256,nchs=4,luns_per_ch=4,"
            "blks_per_pl=128,subsys=fdp0",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=256,nchs=4,luns_per_ch=4,"
            "blks_per_pl=128",
        ],
        bench_args=[
            "--engine", "kv", "--backend", "posix",
            "--sessions", "16", "--turns", "1", "--chunk-bytes", "4096",
        ],
        metric="waf_data",
        hypothesis="equivalent",
        equiv_band=0.05,
    ),
    CampaignSpec(
        cid="C03_pslc_static_burst",
        title="Static pSLC cache K=1 burst absorption vs. direct TLC one-shot",
        paper_analog="Hybrid SLC/TLC cache burst latency & zero-pad flush",
        treatment_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=512,nand_cell_type=3,"
            "prog_mode=oneshot-buffered,tier_mode=static,tier_static_mb=64",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=512,nand_cell_type=3,"
            "prog_mode=oneshot-buffered",
        ],
        bench_args=[
            "--engine", "kv", "--backend", "io-uring",
            "--sessions", "8", "--turns", "4", "--chunk-bytes", "4096",
        ],
        metric="put_p99_us",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C04_pslc_dynamic_sizing",
        title="Dynamic pSLC pool adaptation under sustained session growth",
        paper_analog="Dynamic pSLC capacity-vs-write-latency Pareto frontier",
        treatment_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=512,nand_cell_type=3,"
            "prog_mode=oneshot-latched,oneshot_latch_ns=300,"
            "tier_mode=dynamic,tier_max_mb=128,tier_adaptive=on,"
            "tier_idle_ms=10",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=512,nand_cell_type=3,"
            "prog_mode=oneshot-latched,oneshot_latch_ns=300",
        ],
        bench_args=[
            "--engine", "kv", "--backend", "io-uring",
            "--sessions", "12", "--turns", "5", "--chunk-bytes", "16384",
        ],
        metric="put_mean_us",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C05_zlfs_zone_parallelism",
        title="Z-LFS narrow-zone die-group isolation vs. full-width zones",
        paper_analog="Z-LFS / ZNS zone-width vs. tail-read isolation",
        treatment_devices=[
            "femu,id=femu0,femu_mode=3,devsz_mb=512,zns_num_ch=8,"
            "zns_num_lun=4,zns_chnls_per_zone=2,zns_luns_per_zone=1",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=3,devsz_mb=512,zns_num_ch=8,"
            "zns_num_lun=4,zns_chnls_per_zone=8,zns_luns_per_zone=4",
        ],
        bench_args=[
            "--engine", "kv", "--backend", "nvme-zns",
            "--sessions", "8", "--turns", "4", "--chunk-bytes", "16384",
        ],
        metric="get_p99_us",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C06_zns_async_reset_wear",
        title="ZNS async Zone Reset + dual-heap wear pool vs. sync reset",
        paper_analog="Generation-safe ZNS async reset & wear leveling",
        treatment_devices=[
            "femu,id=femu0,femu_mode=3,devsz_mb=256,zns_num_ch=4,"
            "zns_num_lun=2,zns_chnls_per_zone=1,zns_luns_per_zone=1,"
            "zns_async_reset=on,zns_reset_cmd_ns=1500,zns_wear_level=on",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=3,devsz_mb=256,zns_num_ch=4,"
            "zns_num_lun=2,zns_chnls_per_zone=1,zns_luns_per_zone=1",
        ],
        bench_args=[
            "--engine", "kv", "--backend", "nvme-zns",
            "--sessions", "8", "--turns", "6", "--chunk-bytes", "16384",
        ],
        metric="ttft_stall_mean_us",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C07_oneshot_modes_waf_bw",
        title="One-shot buffered vs. latched TLC programming & seal padding",
        paper_analog="3D TLC full-sequence wordline grouping & bus WAF",
        treatment_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=512,nand_cell_type=3,"
            "prog_mode=oneshot-buffered,oneshot_prog_ns=650000",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=512,nand_cell_type=3,"
            "prog_mode=page,pg_wr_lat=650000",
        ],
        bench_args=[
            "--engine", "kv", "--backend", "io-uring",
            "--sessions", "8", "--turns", "4", "--chunk-bytes", "16384",
        ],
        metric="put_mean_us",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C08_causal_fw_core_scaling",
        title="Causal multi-core firmware + banked DRAM CMT contention",
        paper_analog="MQSim 2.0 multi-core HIL/FTL + controller DRAM banks",
        treatment_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=512,fw_cores=4,"
            "fw_stage=split,fw_submit_ns=800,fw_complete_ns=300,"
            "fw_gc_mode=shared,fw_gc_page_ns=250,mapping=dftl,"
            "mapping_cache_mb=2,dram_banks=8,dram_trp_ns=18,"
            "dram_trcd_ns=18,dram_tcl_ns=14",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=512,fw_cores=1,"
            "fw_stage=split,fw_submit_ns=800,fw_complete_ns=300,"
            "fw_gc_mode=shared,fw_gc_page_ns=250,mapping=dftl,"
            "mapping_cache_mb=2,dram_banks=1,dram_trp_ns=18,"
            "dram_trcd_ns=18,dram_tcl_ns=14",
        ],
        bench_args=[
            "--engine", "moe", "--backend", "io-uring",
            "--layers", "12", "--experts", "16", "--top-k", "2",
        ],
        metric="critical_stall_per_step_us",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C09_jbof_fabric_dpu",
        title="Multi-controller FemuFabric JBOF shared DPU pacing",
        paper_analog="NVMe-oF JBOF DPU ingress/egress interference",
        treatment_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=256,pcie_bandwidth_mbps=7000,"
            "pcie_fabric=1,pcie_fabric_mbps=25000,fabric_cmd_framing=on,"
            "fabric_dpu_cores=4,fabric_dpu_page_ns=400",
            "femu,id=femu1,femu_mode=1,devsz_mb=256,pcie_bandwidth_mbps=7000,"
            "pcie_fabric=1,pcie_fabric_mbps=25000,fabric_cmd_framing=on,"
            "fabric_dpu_cores=4,fabric_dpu_page_ns=400",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=256,pcie_bandwidth_mbps=7000,"
            "pcie_fabric=1,pcie_fabric_mbps=25000,fabric_cmd_framing=on,"
            "fabric_dpu_cores=1,fabric_dpu_page_ns=400",
            "femu,id=femu1,femu_mode=1,devsz_mb=256,pcie_bandwidth_mbps=7000,"
            "pcie_fabric=1,pcie_fabric_mbps=25000,fabric_cmd_framing=on,"
            "fabric_dpu_cores=1,fabric_dpu_page_ns=400",
        ],
        bench_args=[
            "--engine", "moe", "--backend", "io-uring",
            "--layers", "8", "--experts", "16", "--top-k", "2",
        ],
        metric="critical_stall_per_step_us",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C10_llm_kv_fdp_vs_bbssd",
        title="Closed-loop LLM KV-cache 4-tier lifetime steering & spec trim",
        paper_analog="LMCache / vLLM prefix + speculative KV offload on FDP",
        treatment_devices=[
            "femu-subsys,id=fdp0,fdp=on,fdp.nruh=4,fdp.nru=192",
            "femu,id=femu0,femu_mode=1,devsz_mb=384,nchs=4,luns_per_ch=4,"
            "blks_per_pl=192,subsys=fdp0,prog_mode=oneshot-latched,"
            "oneshot_latch_ns=250",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=384,nchs=4,luns_per_ch=4,"
            "blks_per_pl=192,prog_mode=oneshot-latched,oneshot_latch_ns=250",
        ],
        bench_args=[
            "--engine", "kv", "--backend", "nvme-fdp",
            "--identity", "content-hash", "--layout", "layerwise",
            "--sessions", "12", "--turns", "5", "--layers", "4",
        ],
        metric="ttft_stall_mean_us",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C11_llm_kv_zns_and_kvssd",
        title="LLM KV-cache over native KVSSD packing vs. unpacked KVSSD",
        paper_analog="Native NVMe-KV 1.3 sub-page packing vs. page-per-key",
        treatment_devices=[
            "femu,id=femu0,femu_mode=5,devsz_mb=512,kv_index=lsm,kv_pack=on",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=5,devsz_mb=512,kv_index=lsm,kv_pack=off",
        ],
        bench_args=[
            "--engine", "kv", "--backend", "nvme-kv",
            "--layout", "layerwise", "--layers", "8",
            "--chunk-bytes", "2048", "--sessions", "8", "--turns", "4",
        ],
        metric="bytes_written",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C12_moe_cxl_cca_vs_nvme",
        title="Closed-loop MoE offloading on CXL-SSD + CCA pin vs. unpinned",
        paper_analog="CXL-SSD BAR5 CCA hot-expert pinning + lookahead prefetch",
        treatment_devices=[
            "femu-cxl-ssd,id=cxl0,cca=on,cache-ways=8,cache-policy=adaptive",
        ],
        control_devices=[
            "femu-cxl-ssd,id=cxl0,cca=on,cache-ways=8,cache-policy=fifo",
        ],
        bench_args=[
            "--engine", "moe", "--backend", "cxl-mmap", "--cca-pin",
            "--dram-policy", "exclusive", "--prefetch-window", "2",
            "--layers", "12", "--experts", "16", "--top-k", "2",
        ],
        metric="critical_stall_per_step_us",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C13_events_power_cut_slow_die",
        title="Fault schedule power-cut PLP seal + slow-die active pe_suspend",
        paper_analog="Datacenter PLP durability & active-window QoS suspend",
        treatment_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=256,buffer_size=16,vwc=1,"
            "power_loss=on,plp=on,plp_health=100,prog_mode=oneshot-latched,"
            "oneshot_latch_ns=200,pe_suspend=1,read_prio=1,"
            "nand_preempt_policy=sq-priority",
        ],
        control_devices=[
            "femu,id=femu0,femu_mode=1,devsz_mb=256,buffer_size=16,vwc=1,"
            "power_loss=on,prog_mode=oneshot-latched,oneshot_latch_ns=200",
        ],
        bench_args=[
            "--engine", "moe", "--backend", "io-uring",
            "--layers", "8", "--experts", "12", "--top-k", "2",
        ],
        metric="get_p99_us",
        hypothesis="lower",
    ),
    CampaignSpec(
        cid="C14_hbf_four_tier_ai",
        title="4-tier AI inference (HBM -> CXL-DRAM -> HBF -> NVMe) vs. CXL",
        paper_analog="High Bandwidth Flash (HBF) AI weight/KV stack tiering",
        treatment_devices=[
            "femu-cxl-ssd,id=cxl0,hbf=on,hbf-stacks=8,hbf-dies-per-stack=8,"
            "hbf-planes-per-die=4,hbf-read-gbps=1600,hbf-write-gbps=200,"
            "hbf-tile-bytes=16384,hbf-pe-limit=1000,hbf-hbm-cache-mb=64,"
            "cache-pages=4096,cache-policy=clock",
        ],
        control_devices=[
            "femu-cxl-ssd,id=cxl0,hbf=off,cache-pages=4096,cache-policy=clock",
        ],
        bench_args=[
            "--engine", "moe", "--backend", "cxl-mmap",
            "--dram-policy", "exclusive", "--prefetch-window", "2",
            "--layers", "12", "--experts", "16", "--top-k", "2",
        ],
        metric="critical_stall_per_step_us",
        hypothesis="lower",
        notes="Evaluates 3D-stacked HBF read-dominant bandwidth and HBM cache.",
    ),
]


class QmpClient:
    """Minimal synchronous Unix-socket QMP client using Python stdlib only."""

    def __init__(self, sock_path: str, timeout_sec: float = 15.0) -> None:
        deadline = time.monotonic() + timeout_sec
        while True:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(timeout_sec)
            try:
                self.sock.connect(sock_path)
                break
            except (ConnectionRefusedError, FileNotFoundError):
                self.sock.close()
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        self.rfile = self.sock.makefile("r", encoding="utf-8")
        greeting = self._read_msg()
        if "QMP" not in greeting:
            raise RuntimeError(f"Expected QMP greeting, got: {greeting}")
        self.cmd("qmp_capabilities")

    def _read_msg(self) -> Dict[str, Any]:
        while True:
            line = self.rfile.readline()
            if not line:
                raise EOFError("QMP connection closed unexpectedly")
            msg = json.loads(line)
            if "event" in msg:
                continue
            return msg

    def cmd(self, execute: str,
            arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        req: Dict[str, Any] = {"execute": execute}
        if arguments is not None:
            req["arguments"] = arguments
        self.sock.sendall((json.dumps(req) + "\r\n").encode("utf-8"))
        rsp = self._read_msg()
        if "error" in rsp:
            raise RuntimeError(f"QMP {execute} error: {rsp['error']}")
        return rsp

    def close(self) -> None:
        try:
            self.rfile.close()
        finally:
            self.sock.close()


def git_head_sha(repo_dir: str) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", repo_dir, "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return out.strip()
    except Exception:
        return "unknown"


def build_manifest(
    campaign_id: str,
    repo_dir: str,
    qemu_args: Sequence[str],
    seed: int,
    qmp_before: Dict[str, Any],
    qmp_after: Dict[str, Any],
    bench_report: Dict[str, Any],
    extra_checks: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "created_utc": datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat(),
        "git_sha": git_head_sha(repo_dir),
        "seed": seed,
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "qemu_args": list(qemu_args),
        "qmp_before": qmp_before,
        "qmp_after": qmp_after,
        "workload": bench_report,
        "extra_checks": extra_checks or {},
    }


def verify_level1(manifest: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Level-1 deterministic semantic, CRC-32C, and provenance verifier."""
    errors: List[str] = []

    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append("invalid or missing schema_version")

    workload = manifest.get("workload", {})
    metrics = workload.get("metrics", {})
    lifecycle = metrics.get("lifecycle", {})
    if lifecycle.get("crc_failures", 1) != 0:
        errors.append(
            f"crc_failures={lifecycle.get('crc_failures')} (expected 0)"
        )
    if lifecycle.get("violations", 1) != 0:
        errors.append(
            f"lifecycle violations={lifecycle.get('violations')} (expected 0)"
        )
    if lifecycle.get("crc_checks", 0) <= 0:
        errors.append("crc_checks must be > 0")

    b_ret = manifest.get("qmp_before", {}).get("return", {})
    a_ret = manifest.get("qmp_after", {}).get("return", {})
    bp = b_ret.get("provenance", {})
    ap = a_ret.get("provenance", {})
    b_phys = bp.get("physical-digest", "")
    a_phys = ap.get("physical-digest", "")
    if not b_phys or not b_phys.startswith("sha256:") or len(b_phys) < 71:
        errors.append("missing sha256 provenance.physical-digest")
    elif b_phys != a_phys:
        errors.append(f"physical-digest drifted ({b_phys} -> {a_phys})")
    if not ap.get("input-digest", "").startswith("sha256:"):
        errors.append("missing sha256 provenance.input-digest")

    before_ns = b_ret.get("namespaces", [])
    after_ns = a_ret.get("namespaces", [])
    if not before_ns or not after_ns:
        errors.append("missing query-femu namespace snapshots")
    elif len(before_ns) != len(after_ns):
        errors.append("namespace count changed between snapshots")
    else:
        for a_ns in after_ns:
            if a_ns.get("wear-pools-consistent") is False:
                errors.append("ZNS wear-pools-consistent reported false")

    extra = manifest.get("extra_checks", {})
    if extra.get("ftl_lost_pages", 0) != 0:
        errors.append(f"x-ftl-check lost_pages={extra.get('ftl_lost_pages')}")
    if extra.get("ftl_orphan_pages", 0) != 0:
        errors.append(
            f"x-ftl-check orphan_pages={extra.get('ftl_orphan_pages')}"
        )
    if extra.get("fdp_bad_units", 0) != 0:
        errors.append(f"x-fdp-check bad_units={extra.get('fdp_bad_units')}")

    return (len(errors) == 0, errors)


def ci95_summary(values: Sequence[float]) -> Dict[str, float]:
    n = len(values)
    if n == 0:
        raise ValueError("ci95_summary requires at least 1 sample")
    mean = sum(values) / float(n)
    if n == 1:
        return {"n": 1, "mean": mean, "std": 0.0, "half_width": 0.0,
                "ci_low": mean, "ci_high": mean}
    var = sum((x - mean) ** 2 for x in values) / float(n - 1)
    std = math.sqrt(var)
    tcrit = T95_TABLE.get(n - 1, 1.96)
    hw = tcrit * std / math.sqrt(float(n))
    return {
        "n": n,
        "mean": mean,
        "std": std,
        "half_width": hw,
        "ci_low": mean - hw,
        "ci_high": mean + hw,
    }


def verify_level2(
    treatment: Sequence[float],
    control: Sequence[float],
    hypothesis: str,
    equiv_band: float = 0.08,
) -> Tuple[bool, Dict[str, Any]]:
    """Level-2 statistical CI95 hypothesis verifier across paired runs."""
    if len(treatment) != len(control) or len(treatment) < 3:
        return False, {"error": "need >= 3 paired runs for Level-2 CI95"}

    deltas = [t - c for t, c in zip(treatment, control)]
    t_sum = ci95_summary(treatment)
    c_sum = ci95_summary(control)
    d_sum = ci95_summary(deltas)

    if hypothesis == "lower":
        ok = d_sum["ci_high"] < 0.0
    elif hypothesis == "higher":
        ok = d_sum["ci_low"] > 0.0
    elif hypothesis == "equivalent":
        ref = max(abs(c_sum["mean"]), 1e-9)
        ok = (abs(d_sum["ci_low"]) / ref <= equiv_band and
              abs(d_sum["ci_high"]) / ref <= equiv_band)
    else:
        return False, {"error": f"unknown hypothesis {hypothesis}"}

    return ok, {
        "hypothesis": hypothesis,
        "treatment": t_sum,
        "control": c_sum,
        "delta": d_sum,
        "passed": ok,
    }


def verify_campaign_properties(repo_dir: str) -> List[str]:
    snap_path = os.path.join(
        repo_dir, "hw", "femu", "docs", "reference", "properties.snapshot"
    )
    if not os.path.exists(snap_path):
        return []
    with open(snap_path, encoding="utf-8") as f:
        snap = json.load(f)
    devices = snap.get("devices", {})
    common_qom = {"id", "bus", "addr"}
    errors: List[str] = []

    for c in CAMPAIGNS:
        for group_name, dev_list in (("treatment", c.treatment_devices),
                                     ("control", c.control_devices)):
            for dev_str in dev_list:
                toks = dev_str.split(",")
                drv = toks[0]
                if drv not in devices:
                    errors.append(f"{c.cid} ({group_name}): unknown {drv}")
                    continue
                valid_props = set(devices[drv].keys())
                for kv in toks[1:]:
                    key = kv.split("=", 1)[0]
                    if key not in valid_props and key not in common_qom:
                        errors.append(
                            f"{c.cid} ({group_name}): unknown {drv}.{key}"
                        )
    return errors


def realize_all_campaigns(qemu_bin: str) -> List[str]:
    errors: List[str] = []
    for c in CAMPAIGNS:
        for group_name, dev_list in (("treatment", c.treatment_devices),
                                     ("control", c.control_devices)):
            has_cxl = any(d.startswith("femu-cxl-ssd,") for d in dev_list)
            argv = [qemu_bin]
            if has_cxl:
                argv += [
                    "-machine", "q35,cxl=on,cxl-fmw.0.targets.0=cxl.0,"
                    "cxl-fmw.0.size=256M",
                    "-object", "memory-backend-ram,id=cxlmem,size=256M",
                    "-device", "pxb-cxl,id=cxl.0,bus=pcie.0,bus_nr=52",
                    "-device", "cxl-rp,id=rp0,bus=cxl.0,chassis=0,slot=0",
                ]
                for d in dev_list:
                    argv += [
                        "-device",
                        d + ",bus=rp0,volatile-memdev=cxlmem",
                    ]
            else:
                argv += ["-machine", "pc"]
                for d in dev_list:
                    argv += ["-device", d]
            argv += [
                "-accel", "qtest", "-qtest", "null", "-S",
                "-nodefaults", "-display", "none", "-qmp", "stdio",
            ]
            qmp_in = (
                '{"execute":"qmp_capabilities"}\n'
                '{"execute":"quit"}\n'
            )
            proc = subprocess.run(
                argv, input=qmp_in, capture_output=True, text=True,
                timeout=30.0,
            )
            if proc.returncode != 0:
                errors.append(
                    f"{c.cid} ({group_name}) failed: {proc.stderr.strip()}"
                )
    return errors


def run_qmp_smoke(qemu_bin: str, bench_bin: str, repo_dir: str,
                  out_manifest: Optional[str] = None) -> int:
    """Realize all 14 campaigns, then capture live provenance digests via QMP,
    run femu-ai-bench, emit an Experiment Manifest, and verify Level 1."""
    realize_errs = realize_all_campaigns(qemu_bin)
    if realize_errs:
        for e in realize_errs:
            sys.stderr.write(f"Campaign realize FAIL: {e}\n")
        return 1

    with tempfile.TemporaryDirectory(prefix="femu-camp-") as tmp:
        qtest_dir = os.path.join(tmp, "qt")
        os.mkdir(qtest_dir)
        store_file = os.path.join(tmp, "store.bin")

        stat_path = os.path.join(repo_dir, "hw", "femu", "scripts",
                                 "femu-stat.py")
        spec = importlib.util.spec_from_file_location("femu_stat", stat_path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Cannot load {stat_path}")
        fstat = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fstat)

        dev_arg = (
            "femu,id=femu0,femu_mode=1,devsz_mb=24,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "nand_cell_type=3,prog_mode=oneshot-latched,oneshot_latch_ns=250,"
            "dram_banks=4,dram_row_bytes=4096,fw_cores=2,fw_stage=split,"
            "fw_submit_ns=400,fw_complete_ns=200"
        )
        qemu_args = ["-machine", "pc", "-device", dev_arg]
        q = fstat.QemuUnderQtest(qemu_bin, qemu_args, qtest_dir)
        try:
            if q.exited:
                raise RuntimeError(f"QEMU exited early: {q.stderr()}")
            ctrls, _ = fstat.enable_bus0(
                q.qmp, q.qt, fstat.GuestMemory.of(q.qmp)
            )
            ctrl = ctrls["/machine/peripheral/femu0"]
            ctrl.create_io_queues()

            qmp_before = {
                "return": q.qmp.execute(
                    "query-femu", {"path": "/machine/peripheral/femu0"}
                )
            }
            if not fstat.write_pages(ctrl, 1, 0, 18, 512):
                raise RuntimeError("NVMe write_pages failed in qmp-smoke")

            bench_out = subprocess.check_output(
                [
                    bench_bin,
                    "--engine", "moe",
                    "--backend", "posix",
                    "--target", store_file,
                    "--chunk-bytes", "4096",
                    "--capacity-slots", "64",
                    "--layers", "6",
                    "--experts", "8",
                    "--top-k", "2",
                    "--steps", "8",
                    "--prefetch-window", "2",
                    "--seed", "20261224",
                    "--json",
                ],
                text=True,
            )
            bench_json = json.loads(bench_out)
            qmp_after = {
                "return": q.qmp.execute(
                    "query-femu", {"path": "/machine/peripheral/femu0"}
                )
            }
            ftl_chk = q.qmp.execute(
                "qom-get",
                {
                    "path": "/machine/peripheral/femu0",
                    "property": "x-ftl-check",
                },
            )
            parts = [int(x) for x in str(ftl_chk).split()]
            extra = {
                "ftl_mapped_pages": parts[0],
                "ftl_lost_pages": parts[1],
                "ftl_orphan_pages": parts[2],
            }
        finally:
            q.close()

        manifest = build_manifest(
            campaign_id="C08_causal_fw_core_scaling",
            repo_dir=repo_dir,
            qemu_args=qemu_args,
            seed=20261224,
            qmp_before=qmp_before,
            qmp_after=qmp_after,
            bench_report=bench_json,
            extra_checks=extra,
        )
        ok, errs = verify_level1(manifest)
        if not ok:
            sys.stderr.write(f"QMP smoke Level-1 FAIL: {errs}\n")
            return 1
        if out_manifest:
            with open(out_manifest, "w", encoding="utf-8") as f:
                json.dump(manifest, f, indent=2, sort_keys=True)
                f.write("\n")
        phys = qmp_after["return"]["provenance"]["physical-digest"]
        print(
            f"run_campaigns: qmp-smoke passed "
            f"(26/26 configs realized, physical-digest={phys[:23]}..., "
            f"ftl_mapped={extra['ftl_mapped_pages']}, crc_checks="
            f"{bench_json['metrics']['lifecycle']['crc_checks']})"
        )
        return 0


def run_selftest(repo_dir: str, bench_bin: str) -> int:
    # 1. Campaign catalog completeness check
    if len(CAMPAIGNS) != 14:
        sys.stderr.write(f"Expected 14 campaigns, found {len(CAMPAIGNS)}\n")
        return 1
    seen_ids = set()
    for c in CAMPAIGNS:
        if (c.cid in seen_ids or not c.treatment_devices
                or not c.control_devices):
            sys.stderr.write(f"Invalid campaign entry: {c.cid}\n")
            return 1
        seen_ids.add(c.cid)

    prop_errs = verify_campaign_properties(repo_dir)
    if prop_errs:
        for e in prop_errs:
            sys.stderr.write(f"Campaign property error: {e}\n")
        return 1

    # 2. Live workload JSON integration + Level-1 positive & planted faults
    with tempfile.TemporaryDirectory(prefix="femu-ai-st-") as tmp:
        target = os.path.join(tmp, "kv.bin")
        out = subprocess.check_output(
            [
                bench_bin,
                "--engine", "kv",
                "--backend", "posix",
                "--target", target,
                "--chunk-bytes", "4096",
                "--capacity-slots", "40",
                "--sessions", "4",
                "--turns", "3",
                "--seed", "42",
                "--json",
            ],
            text=True,
        )
        wjson = json.loads(out)

    snap = {
        "return": {
            "provenance": {
                "schema-version": 1,
                "config-generation": 1,
                "physical-digest": "sha256:" + ("9f3a4c10" * 8),
                "input-digest": "sha256:" + ("e82b7d11" * 8),
            },
            "namespaces": [
                {
                    "nsid": 1,
                    "mode": "bbssd",
                    "wear-pools-consistent": True,
                }
            ],
        }
    }
    manifest = build_manifest(
        campaign_id="C10_llm_kv_fdp_vs_bbssd",
        repo_dir=repo_dir,
        qemu_args=["-device", CAMPAIGNS[9].treatment_devices[1]],
        seed=42,
        qmp_before=snap,
        qmp_after=json.loads(json.dumps(snap)),
        bench_report=wjson,
        extra_checks={
            "ftl_lost_pages": 0,
            "ftl_orphan_pages": 0,
            "fdp_bad_units": 0,
        },
    )
    ok, errs = verify_level1(manifest)
    if not ok:
        sys.stderr.write(f"Valid manifest failed Level-1: {errs}\n")
        return 1

    # Planted faults: each must cause verify_level1 to fail!
    bad_crc = json.loads(json.dumps(manifest))
    bad_crc["workload"]["metrics"]["lifecycle"]["crc_failures"] = 1
    if verify_level1(bad_crc)[0]:
        sys.stderr.write("Planted CRC failure was not rejected!\n")
        return 1

    bad_dig = json.loads(json.dumps(manifest))
    bad_dig["qmp_after"]["return"]["provenance"]["physical-digest"] = (
        "sha256:" + ("00000001" * 8)
    )
    if verify_level1(bad_dig)[0]:
        sys.stderr.write("Planted physical-digest drift was not rejected!\n")
        return 1

    bad_wear = json.loads(json.dumps(manifest))
    bad_wear["qmp_after"]["return"]["namespaces"][0][
        "wear-pools-consistent"
    ] = False
    if verify_level1(bad_wear)[0]:
        sys.stderr.write("Planted ZNS wear-pool leak was not rejected!\n")
        return 1

    # 3. Level-2 CI95 verifier positive & planted negative controls
    ok_l2, _ = verify_level2(
        [1.18, 1.21, 1.19, 1.20, 1.17],
        [1.72, 1.75, 1.70, 1.74, 1.71],
        "lower",
    )
    if not ok_l2:
        sys.stderr.write("Valid lower-WAF campaign failed Level-2!\n")
        return 1

    ok_noisy, _ = verify_level2(
        [1.60, 1.90, 1.45, 1.85],
        [1.70, 1.70, 1.70, 1.70],
        "lower",
    )
    if ok_noisy:
        sys.stderr.write("Noisy overlapping CI95 should fail Level-2!\n")
        return 1

    ok_eq, _ = verify_level2(
        [2.41, 2.39, 2.40, 2.42, 2.40],
        [2.40, 2.41, 2.39, 2.40, 2.41],
        "equivalent",
        equiv_band=0.05,
    )
    if not ok_eq:
        sys.stderr.write("WARP negative-control equivalence failed Level-2!\n")
        return 1

    ok_eq_bad, _ = verify_level2(
        [2.90, 2.92, 2.91, 2.89],
        [2.40, 2.41, 2.39, 2.40],
        "equivalent",
        equiv_band=0.05,
    )
    if ok_eq_bad:
        sys.stderr.write("Biased negative control should fail equivalence!\n")
        return 1

    print("run_campaigns: self-test passed (14 campaigns, Level-1 & Level-2)")
    return 0


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    repo_dir = os.path.abspath(os.path.join(here, "..", "..", "..", ".."))
    default_bench = os.path.join(here, "femu-ai-bench")

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--self-test", action="store_true",
                    help="Run deterministic Level-1 and Level-2 self-tests")
    ap.add_argument("--list", action="store_true",
                    help="List all 14 paper-analog and AI-storage campaigns")
    ap.add_argument("--campaign", metavar="ID",
                    help="Print dry-run QEMU and femu-ai-bench plan for ID")
    ap.add_argument("--qmp-smoke", action="store_true",
                    help="Run live QEMU/QMP provenance manifest smoke check")
    ap.add_argument("--qemu", metavar="PATH",
                    help="Path to qemu-system-x86_64 for --qmp-smoke")
    ap.add_argument("--bench", default=default_bench, metavar="PATH",
                    help="Path to femu-ai-bench binary")
    ap.add_argument("--manifest-out", metavar="FILE",
                    help="Write Experiment Manifest JSON to FILE")
    args = ap.parse_args()

    if args.self_test:
        return run_selftest(repo_dir, args.bench)

    if args.list:
        for c in CAMPAIGNS:
            print(f"{c.cid:28s} [{c.hypothesis:10s} {c.metric:25s}] "
                  f"{c.title}")
        return 0

    if args.campaign:
        matches = [c for c in CAMPAIGNS if c.cid == args.campaign]
        if not matches:
            sys.stderr.write(f"Unknown campaign: {args.campaign}\n")
            return 2
        c = matches[0]
        print(json.dumps({
            "id": c.cid,
            "title": c.title,
            "paper_analog": c.paper_analog,
            "treatment_devices": c.treatment_devices,
            "control_devices": c.control_devices,
            "bench_args": c.bench_args,
            "metric": c.metric,
            "hypothesis": c.hypothesis,
        }, indent=2))
        return 0

    if args.qmp_smoke:
        if not args.qemu:
            sys.stderr.write("--qmp-smoke requires --qemu BINARY\n")
            return 2
        return run_qmp_smoke(args.qemu, args.bench, repo_dir,
                             args.manifest_out)

    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
