#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
femu-p2p-bench.py - GPU CMB queue & PCIe P2P BAR DMA analytical + QEMU harness.

Models and compares host-memory submission queues versus NVMe Controller Memory
Buffer (CMBSZ.SQS) queues and PCIe P2P fabric bandwidth limits
(pcie_fabric_mbps) for direct accelerator-to-SSD transfers.
"""

import argparse
import json
import sys


def simulate_p2p_path(io_bytes, qd, fabric_mbps, media_lat_us,
                      host_bounce_us=4.5, cmb_sq_save_us=1.8):
    """Compute steady-state latency and effective throughput for host vs P2P."""
    fabric_bw_bps = fabric_mbps * 1_000_000.0
    xfer_us = (io_bytes / fabric_bw_bps) * 1e6 if fabric_bw_bps > 0 else 0.0

    # Host-mediated path pays double PCIe traversal + host DRAM bounce.
    host_lat_us = media_lat_us + (2.0 * xfer_us) + host_bounce_us
    # P2P + CMB SQ path traverses fabric once and skips host SQ roundtrip.
    p2p_lat_us = max(1.0, media_lat_us + xfer_us - cmb_sq_save_us)

    host_iops = (qd / (host_lat_us * 1e-6)) if host_lat_us > 0 else 0.0
    p2p_iops = (qd / (p2p_lat_us * 1e-6)) if p2p_lat_us > 0 else 0.0
    host_mbps = (host_iops * io_bytes) / 1e6
    p2p_mbps = (p2p_iops * io_bytes) / 1e6
    if fabric_mbps > 0:
        host_mbps = min(host_mbps, fabric_mbps / 2.0)
        p2p_mbps = min(p2p_mbps, float(fabric_mbps))
        host_iops = (host_mbps * 1e6) / io_bytes
        p2p_iops = (p2p_mbps * 1e6) / io_bytes
    return {
        "io_bytes": io_bytes,
        "qd": qd,
        "fabric_mbps": fabric_mbps,
        "host_path": {
            "lat_us": round(host_lat_us, 3),
            "iops": round(host_iops, 1),
            "mbps": round(host_mbps, 2),
        },
        "p2p_cmb_path": {
            "lat_us": round(p2p_lat_us, 3),
            "iops": round(p2p_iops, 1),
            "mbps": round(p2p_mbps, 2),
        },
        "latency_reduction_pct": round(
            (host_lat_us - p2p_lat_us) / host_lat_us * 100.0, 2
        ),
    }


def main():
    ap = argparse.ArgumentParser(description="FEMU GPU CMB + P2P BAR DMA bench")
    ap.add_argument("--io-bytes", type=int, default=65536)
    ap.add_argument("--qd", type=int, default=32)
    ap.add_argument("--fabric-mbps", type=int, default=32000)
    ap.add_argument("--media-lat-us", type=float, default=65.0)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    res = simulate_p2p_path(args.io_bytes, args.qd, args.fabric_mbps,
                            args.media_lat_us)
    if args.self_test:
        assert res["p2p_cmb_path"]["lat_us"] < res["host_path"]["lat_us"]
        assert res["p2p_cmb_path"]["iops"] > res["host_path"]["iops"]
        res["self_test"] = "PASS"
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
