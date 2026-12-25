<!--
SPDX-License-Identifier: GPL-2.0-or-later
-->
# `femu-calib` — Automated Digital-Twin SSD Characterization & Calibration

Zero-dependency Python 3 tools that turn black-box NVMe SSD latency/throughput
curves into validated FEMU SSD-DSL `.toml` presets:

- `femu-probe.py`: collects `femu.probe.v1` JSON curves (QD1 & QD sweep 4 KiB
  random reads, QD1 random writes, SLC cache knee, 70/30 mixed R/W interference,
  and 4 KiB / 16 KiB / 64 KiB IU RMW probe) from a block device, scratch file,
  live `femu-model`, or synthetic ground truth.
- `femu-calibrate.py`: fits FEMU geometry, NAND read/program/erase timing,
  write-buffer size, and firmware submission latency, enforces a `< 5%`
  held-out p50/p99 error gate, and emits a signed SSD-DSL `.toml` preset +
  `femu.calibration.v1` provenance report.

## Quick Self-Test

```bash
python3 hw/femu/tools/femu-calib/femu-probe.py --self-test
python3 hw/femu/tools/femu-calib/femu-calibrate.py --self-test
```
