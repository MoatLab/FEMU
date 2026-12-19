#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare submission phases and in-flight activity across FEMU traces."""

import argparse
import html
import json
import math
from pathlib import Path

import femu_replay as replay


def classify(rows):
    if not rows:
        return "idle"
    reads = sum(r.opcode == 2 for r in rows)
    writes = sum(r.opcode in (1, 8, 0x7d) for r in rows)
    if reads + writes < len(rows) / 2:
        return "other"
    if reads >= 0.8 * (reads + writes):
        return "read"
    if writes >= 0.8 * (reads + writes):
        return "write"
    return "mixed"


def windows(rows, start, stop, width):
    """Integrate concurrency at every arrival/departure and window edge."""
    edges = sorted((stamp, change) for r in rows for stamp, change in
                   ((r.t_submit, 1), (r.t_cqe, -1)))
    pos = first = depth = 0
    for left in range(start, stop, width):
        right = min(left + width, stop)
        at = left
        busy = integral = 0
        peak = 0
        while pos < len(edges) and edges[pos][0] < right:
            stamp, change = edges[pos]
            if stamp > at and depth:
                busy += stamp - at
                integral += (stamp - at) * depth
                peak = max(peak, depth)
            at = stamp
            depth += change
            pos += 1
        if depth:
            busy += right - at
            integral += (right - at) * depth
            peak = max(peak, depth)
        last = first
        while last < len(rows) and rows[last].t_submit < right:
            last += 1
        group = rows[first:last]
        first = last
        times = sorted(r.t_cqe - r.t_submit for r in group)
        span = right - left
        phase = classify(group) if group or not busy else "draining"
        yield dict(offset_ns=left-start, duration_ns=span, phase=phase,
                   commands=len(group),
                   errors=sum(bool(r.status) for r in group),
                   busy=busy/span, mean_depth=integral/span, peak_depth=peak,
                   p99_ns=(times[math.ceil(.99*len(times))-1]
                           if len(times) >= 100 else None))


def compare(paths, width, aligned):
    traces = [replay.read_trace(p) for p in paths]
    base = min(t[0].t_submit for t in traces)
    origins = [t[0].t_submit if aligned else base for t in traces]
    span = max(max(max(r.t_cqe, r.t_submit+1) for r in t) - origin
               for t, origin in zip(traces, origins))
    if width <= 0 or (span + width - 1) // width > 10000:
        raise ValueError("choose a positive window covering at most 10000 bins")
    return [dict(device=i, origin_ns=o,
                 windows=list(windows(t, o, o+span, width)))
            for i, (t, o) in enumerate(zip(traces, origins), 1)]


COLORS = {"read": "#007f86", "write": "#ad521a", "mixed": "#6057ba",
          "other": "#546574", "idle": "#ced9df", "draining": "#426992"}


def dashboard(devices, width):
    yield """<!doctype html><meta charset="utf-8"><title>FEMU activity</title>
<style>
body{font:16px system-ui;color:#152c42;margin:3em auto;max-width:1100px}
article{border-top:1px solid #bccbd8;padding:1em 0}
section{display:flex;align-items:end;height:125px;background:#f1f5f8}
button{flex:1;min-width:0;padding:0;border:0;cursor:pointer}
button:hover,button:focus{outline:2px solid #16283e;z-index:1}
output{display:block;padding:1em 0;font-variant-numeric:tabular-nums}
</style><h1>FEMU in-flight activity</h1>"""
    yield (f"<p>Windows of {width:,} ns. Height shows the fraction of time "
           "with outstanding I/O. Select a bar to compare devices.</p>")
    for label, color in COLORS.items():
        yield f'<span style="color:{color}">■</span> {label} &nbsp;'
    for d in devices:
        yield f'<article><h2>Device {d["device"]}</h2><section>'
        for i, w in enumerate(d["windows"]):
            label = (f'{w["offset_ns"]:,} ns · {w["phase"]} · '
                     f'{w["busy"]:.1%} active · {w["mean_depth"]:.2f} '
                     f'mean depth · {w["peak_depth"]} peak · '
                     f'{w["commands"]} commands · {w["errors"]} errors')
            if w["p99_ns"] is not None:
                label += f' · p99 {w["p99_ns"]:,} ns'
            yield (f'<button title="{html.escape(label)}" data-i="{i}" '
                   f'style="background:{COLORS[w["phase"]]};'
                   f'height:{max(1, w["busy"]*100)}%"></button>')
        yield '</section><output></output></article>'
    yield """<script>
function show(i) {
  for (const row of document.querySelectorAll('article')) {
    row.querySelector('output').textContent =
      row.querySelectorAll('button')[i].title
  }
}
for (const event of ['mouseover','focusin','click']) {
  document.addEventListener(event, e => {
    if (e.target.matches('button')) show(e.target.dataset.i)
  })
}
show(0)
</script>"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("traces", type=Path, nargs="+")
    parser.add_argument("--window-ns", type=int, default=1000000)
    parser.add_argument("--align-start", action="store_true")
    parser.add_argument("--html", type=Path)
    args = parser.parse_args()
    try:
        data = compare(args.traces, args.window_ns, args.align_start)
        if args.html:
            with args.html.open("x", encoding="utf-8") as stream:
                for line in dashboard(data, args.window_ns):
                    print(line, file=stream)
        print(json.dumps(data, indent=2))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
