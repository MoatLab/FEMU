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

## Interpreting the probe

Use a matching build of `femu-model`. The probe and generated preset
share a 64 MiB geometry with 16 pages per block. A sequential fill maps
all 16,384 pages once, then each workload restores that checkpoint.
The sweep sets the issue gap to zero and reports completed reads per
simulated second. The probe rejects failed commands and missing latency
samples. Regenerate older model probes before comparing results.

The file and device probes measure reads per elapsed wall second and
use the model's nearest-rank percentile convention. The parallel sweep
starts the workers together, after allocating their buffers. The queue
depth labels count synchronous workers. Host scheduling can limit the
actual number of outstanding reads.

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

## Independent workload validation

Freeze the preset before collecting the held-out workloads. Do not tune it
on these traces. Keep a record of drive identity, workload generation,
block size, queue depth, timing boundaries, and the preset actually loaded
for each replay. Use comparable submission and completion timestamps.
The metric is command latency across reads and writes combined. It does
not measure application response time.

Run `python3 hw/femu/tools/femu-calib/femu-holdout.py campaign.json`.
Paths resolve relative to the campaign file. The JSON below illustrates
one entry. Supply at least three distinct physical devices in the array.
Replace each placeholder with the full TOML digest recorded at replay.
Use `toml_digest` from `femu-profile.py --target json --strict-model`.
The checker regenerates the v1 preset from the calibration report and
requires byte identity. Keep the original file, including its comments.

```json
{
  "schema": "femu.holdout.v1",
  "devices": [{
    "id": "drive-A",
    "probe": "A/probe.json",
    "calibration": "A/report.json",
    "preset": "A/profile.toml",
    "workloads": {
      "fio": {"drive": "A/fio.csv", "femu": "A/fio-replay.csv", "preset_digest": "sha256:..."},
      "rocksdb": {"drive": "A/db.csv", "femu": "A/db-replay.csv", "preset_digest": "sha256:..."},
      "ai": {"drive": "A/ai.csv", "femu": "A/ai-replay.csv", "preset_digest": "sha256:..."}
    }
  }]
}
```

Use a direct block probe and its matching calibration report and preset.
Only probe a dedicated, disposable drive. The raw probe overwrites data,
requests exclusive access and requires direct I/O. When Linux exposes the
drive serial in sysfs, the probe records its SHA-256 fingerprint and the
checker rejects repeated fingerprints, including partitions of one SSD.
A null fingerprint in the results means the operator must verify device
independence against the lab inventory. This applies to older records and
devices without a readable serial. Preserve the original probe files.
Each CSV must have this header and at least 100 successful read or write
commands so the nearest-rank p99 can differ from the maximum.

```text
t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status
```

Use block counts for nlb. The checker sorts up to 65,536 commands in memory.
Larger captures use a temporary SQLite database and disk sorting.
Provide temporary space for one capture and its sort files. Both
paths sort by submission time,
preserving ties, and compares namespace, opcode, starting LBA and count
in order. Queue IDs, command IDs and interarrival times may differ.
It rejects identical capture files and repeated command sequences under
different workload labels on one drive. Digests check file consistency.
The operator must verify hardware identity, capture provenance and
workload independence separately.

Exit 0 requires the calibration check and every device and workload to
pass. Both p50 and p99 must be within 5% of the corresponding drive
latency. Exit 1 reports a failed comparison. Both write JSON to stdout.
Exit 2 indicates missing or invalid evidence. The self-test uses temporary
fixtures only.
