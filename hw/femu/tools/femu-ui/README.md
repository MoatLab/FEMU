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
