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
- `femu-calibrate.py` fits timing and buffering parameters using QD1 reads
  and writes, then emits a TOML preset and a `femu.calibration.v1` report.
  The report records the preset digest, training errors, held-out errors,
  probe source, predictor and selected read depth. Geometry and erase
  timing can remain at their defaults when QD1 does not constrain them.

## Interpreting the gate

The default limit is 5% absolute relative error for each held-out p50 and
p99, evaluated before display rounding. The mixed workload and the highest
measured random-read depth above one are held out. The predictor must
support that exact depth. A scratch file with only QD1 supplies a partial
report and cannot pass. The analytical predictor is the default. Supplying
`--model-bin` requires a working executable and complete latency samples.
The live model ranks buffered and direct timing candidates on QD1
errors only. The report includes the executable digest. The model uses
the probe's mixed workload depth when recorded.

A generated preset can accompany a failed gate. Check `gate_passed` and
the process exit status before using it. A synthetic fit exercises the
pipeline only. Physical-device accuracy still requires independent,
workload-specific measurements. Use disposable files for local probes.
The probe writes to its target.

## Quick Self-Test

```bash
make -C hw/femu/tests femu-model
python3 hw/femu/tools/femu-calib/femu-probe.py --self-test --model-bin hw/femu/tests/femu-model
python3 hw/femu/tools/femu-calib/femu-calibrate.py --self-test --model-bin hw/femu/tests/femu-model
```
