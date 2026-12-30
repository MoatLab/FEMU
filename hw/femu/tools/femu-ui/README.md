<!--
SPDX-License-Identifier: GPL-2.0-or-later
-->
# `femu-ui` — Live SSD Microscope & Experiment Visualizer

Zero-dependency Python 3 stdlib HTTP/SSE dashboard (`femu-ui.py`) rendering:

- Controller counters and mean stage times from live QMP
- Submission queue timeline from `io_trace` CSV
- HBF and CCA counters from CXL guest manifests
- Side-by-side A/B `femu.experiment.manifest.v1` diffing

## Quick Start & Self-Test

```bash
python3 hw/femu/tools/femu-ui/femu-ui.py --self-test
python3 hw/femu/tools/femu-ui/femu-ui.py --port 8765
```


With no inputs the UI shows a synthetic demo, including a sample heatmap.
Use `--qmp SOCKET` for one controller with `io_stages=on`, or
`--manifest CONTROL --compare TREATMENT` for paired campaign reports.
Use `--trace CSV` alone or with an offline manifest. The timeline shows
the first 64 complete entries on up to eight submission queues. A trace
has no physical channel or die information. Missing measurements stay
blank or show n/a. A percentage change from zero is undefined.

## Profile registry and held-out workloads

```bash
python3 hw/femu/scripts/femu-profile.py --registry hw/femu/profiles
python3 hw/femu/tools/femu-ui/femu-ui.py --registry hw/femu/profiles
```

The registry indexes TOML files directly in the supplied directory at
startup. Files with identical bytes share an entry. A common name alone
does not merge presets. Expand the file hash to see the full digest.
Model omissions describe translation limits. Registry membership alone
does not establish device accuracy or successful QEMU realization.

To compare saved runs, put copies of the original calibrated TOML files
in one directory and add `--holdout CAMPAIGN.json` to the UI command.
Supply the [campaign manifest](../femu-calib/README.md), not a results
summary. The UI checks the original captures and fit reports once at
startup and requires every replay preset digest to exist in the registry.
Invalid evidence stops startup. A valid comparison outside the limit
appears as a failure. The fit column reports the calibration check and
the result column reports each workload's p50 and p99 decision.
Hardware identity and independence of the traces require separate review.

The JSON endpoint `/api/registry` returns the index and optional holdout
report, or null when disabled. Restart to reload saved evidence. With
only registry inputs, the dashboard suppresses the synthetic demo.
Adding `--qmp SOCKET` shows live controller counters separately. The QMP
physical digest describes the running configuration and cannot identify
a TOML file. The server shares one QMP sample across viewers during each
refresh interval. The event stream stays open until the client disconnects.
