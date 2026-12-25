<!--
SPDX-License-Identifier: GPL-2.0-or-later
-->
# `femu-ui` — Live SSD Microscope & Experiment Visualizer

Zero-dependency Python 3 stdlib HTTP/SSE dashboard (`femu-ui.py`) rendering:

- Channel / Die / Plane Gantt chart (from live QMP or `io_trace` CSV)
- Block / FDP RUH valid-page and wear heatmap
- `io_stages` causal latency waterfall
- HBF / CXL 4-tier telemetry
- Side-by-side A/B `femu.experiment.manifest.v1` diffing

## Quick Start & Self-Test

```bash
python3 hw/femu/tools/femu-ui/femu-ui.py --self-test
python3 hw/femu/tools/femu-ui/femu-ui.py --port 8765
```
