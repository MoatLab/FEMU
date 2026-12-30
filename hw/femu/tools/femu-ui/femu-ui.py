#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""femu-ui.py - Zero-dependency Live SSD Microscope & Experiment Visualizer.

Serves a single-file HTML5/SVG dashboard + JSON/SSE API over Python's stdlib
``http.server`` with zero external dependencies:
  - Live QMP polling (``--qmp PATH``) via QEMU's ``query-femu`` command
  - Offline replay of ``femu.experiment.manifest.v1`` JSON & ``io_trace`` CSV
  - Side-by-side A/B manifest diff (``--manifest A.json --compare B.json``)
  - Submission queue traces, mean I/O stage times and HBF/CXL counters
"""

from __future__ import annotations

import argparse
import csv
import http.server
import json
import os
import runpy
import socket
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_FEMU_DIR = Path(__file__).resolve().parents[2]
if str(_FEMU_DIR) not in sys.path:
    sys.path.insert(0, str(_FEMU_DIR))

from pyfemu.config import profile_registry  # noqa: E402
from pyfemu.qmp import QmpClient, QmpError  # noqa: E402


INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>FEMU Live SSD Microscope</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --border: #334155;
    --fg: #e2e8f0; --muted: #94a3b8;
    --blue: #38bdf8; --green: #4ade80; --amber: #fbbf24; --red: #f87171;
  }
  body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif;
         background: var(--bg); color: var(--fg); padding: 18px; }
  h1 { margin: 0 0 6px; font-size: 20px; }
  .sub { color: var(--muted); font-size: 13px; margin-bottom: 16px; }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 360px), 1fr));
    gap: 14px;
  }
  .card { background: var(--card); border: 1px solid var(--border);
          border-radius: 10px; padding: 14px; }
  .card h2 { margin: 0 0 10px; font-size: 14px; text-transform: uppercase;
             letter-spacing: 0.05em; color: var(--blue); }
  .kpi-row { display: flex; gap: 12px; flex-wrap: wrap; }
  .kpi { background: #0b1220; border: 1px solid var(--border);
         border-radius: 8px; padding: 8px 12px; min-width: 110px; }
  .kpi .lbl { font-size: 11px; color: var(--muted); }
  .kpi .val { font-size: 18px; font-weight: 700; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td {
    border-bottom: 1px solid var(--border);
    padding: 5px 6px;
    text-align: left;
  }
  [hidden] { display: none !important; }
  .sub { overflow-wrap: anywhere; }
  .sheet { overflow: auto; margin-bottom: 14px; }
  .sheet td { font-variant-numeric: tabular-nums; white-space: nowrap; }
  .pass { color: var(--green); }
  .fail { color: var(--red); font-weight: bold; }
  .sheet summary { cursor: pointer; color: var(--blue); }
  svg { width: 100%; height: auto; display: block; }
</style>
</head>
<body>
  <h1>FEMU Live SSD Microscope</h1>
  <div class="sub" id="status">Loading snapshot...</div>
  <section class="card sheet" id="holdout" hidden>
    <h2>Held-out command latency</h2>
    <div class="sub" id="verdict"></div>
    <table>
      <thead><tr>
        <th>Drive</th><th>Preset</th><th>Fit</th><th>Workload</th>
        <th>Commands</th><th>p50 drive / FEMU (ns)</th><th>p50 error</th>
        <th>p99 drive / FEMU (ns)</th><th>p99 error</th><th>Result</th>
      </tr></thead>
      <tbody></tbody>
    </table>
  </section>
  <div class="grid">
    <div class="card">
      <h2>Overview &amp; Provenance</h2>
      <div class="kpi-row" id="kpis"></div>
    </div>
    <div class="card">
      <h2>Mean I/O Stage Time (ns)</h2>
      <svg id="waterfall" viewBox="0 0 420 150"></svg>
    </div>
    <div class="card">
      <h2>I/O Timeline</h2>
      <svg id="gantt" viewBox="0 0 420 160"></svg>
    </div>
    <div class="card">
      <h2>Block / RUH Valid-Page &amp; Wear Heatmap</h2>
      <svg id="heatmap" viewBox="0 0 420 140"></svg>
    </div>
    <div class="card">
      <h2>HBF / CXL 4-Tier Telemetry</h2>
      <div class="kpi-row" id="tier-kpis"></div>
    </div>
    <div class="card">
      <h2>A/B Manifest Diff</h2>
      <table id="diff-tbl">
        <thead>
          <tr><th>Metric</th><th>A</th><th>B</th><th>Delta</th></tr>
        </thead>
        <tbody></tbody>
      </table>
    </div>
  </div>
  <section class="card sheet" id="registry" hidden>
    <h2>Profile registry</h2>
    <div class="sub" id="evidence"></div>
    <table>
      <thead><tr>
        <th>Preset</th><th>Files</th><th>Device</th><th>Model</th>
        <th>Model omissions</th><th>File SHA-256</th>
      </tr></thead>
      <tbody></tbody>
    </table>
  </section>
<script>
function el(tag, attrs, text) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  if (text !== undefined) e.textContent = text;
  return e;
}
function addKpi(parent, label, val) {
  const card = document.createElement("div");
  card.className = "kpi";
  const lbl = document.createElement("div");
  lbl.className = "lbl";
  lbl.textContent = String(label);
  const v = document.createElement("div");
  v.className = "val";
  v.textContent = String(val ?? "n/a");
  card.appendChild(lbl);
  card.appendChild(v);
  parent.appendChild(card);
}
function resultCell(row, passed) {
  const cell = row.insertCell();
  cell.textContent = passed ? "Pass" : "Fail";
  cell.className = passed ? "pass" : "fail";
}
function renderRegistry(data) {
  if (!data) return;
  const report = data.holdout;
  const note = document.getElementById("evidence");
  note.textContent = report
    ? "Saved campaign. Registry entries do not identify the live controller."
    : "No held-out campaign supplied. Profile names do not verify accuracy.";
  const body = document.querySelector("#registry tbody");
  body.replaceChildren();
  for (const p of Object.values(data.profiles)) {
    const row = body.insertRow();
    for (const v of [p.name, p.files.join(", "), p.device_type,
                     p.model_mode || "Unavailable",
                     p.model_omissions.join(", ") || "None"]) {
      row.insertCell().textContent = v;
    }
    const details = document.createElement("details");
    const label = document.createElement("summary");
    label.textContent = p.toml_digest.slice(7, 19);
    details.append(label, p.toml_digest);
    row.insertCell().append(details);
  }
  document.getElementById("registry").hidden = false;
  if (!report) return;
  const verdict = document.getElementById("verdict");
  verdict.className = report.passed ? "sub pass" : "sub fail";
  verdict.textContent = (report.passed ? "Pass" : "Fail") +
    " · " + report.devices.length + " declared devices · " +
    report.limit_pct + "% per percentile · Hardware identity is unverified";
  const rows = document.querySelector("#holdout tbody");
  rows.replaceChildren();
  for (const d of report.devices) {
    for (const [work, pair] of Object.entries(d.workloads)) {
      const row = rows.insertRow();
      row.insertCell().textContent = d.id;
      row.insertCell().textContent = d.preset_digest.slice(7, 19);
      resultCell(row, d.calibration_gate_passed);
      row.insertCell().textContent = work;
      row.insertCell().textContent = pair.drive.count;
      for (const pct of ["p50", "p99"]) {
        const key = pct + "_ns";
        row.insertCell().textContent = pair.drive[key] + " / " + pair.femu[key];
        const error = pair[pct + "_error_pct"];
        const cell = row.insertCell();
        const rounded = error.toFixed(3);
        cell.textContent = error > report.limit_pct &&
          Number(rounded) === report.limit_pct
          ? ">" + report.limit_pct + "%" : rounded + "%";
        if (error > report.limit_pct) cell.className = "fail";
      }
      resultCell(row, pair.passed);
    }
  }
  document.getElementById("holdout").hidden = false;
}
function render(snap) {
  document.querySelector(".grid").hidden = snap.source === "registry";
  const dig = snap.physical_digest || "n/a";
  document.getElementById("status").textContent =
    `Source: ${snap.source} | Mode: ${snap.mode} | Digest: ${dig}`;
  const kpis = document.getElementById("kpis");
  kpis.replaceChildren();
  const cards = [
    ["Host Writes (pg)", snap.host_write_pages],
    ["NAND Writes (pg)", snap.nand_write_pages],
    ["WAF", snap.waf?.toFixed(3)],
    ["Total Erases", snap.total_erases],
    ["Comp Saved", snap.comp_pages_saved],
    ["Dedup Hits", snap.dedup_hits]
  ];
  for (const [l, v] of cards) {
    addKpi(kpis, l, v);
  }
  const wf = document.getElementById("waterfall");
  wf.innerHTML = "";
  const stages = snap.io_stages_ns || {};
  const names = Object.keys(stages);
  const tot = Math.max(1, ...Object.values(stages));
  const cols = [
    "#38bdf8", "#818cf8", "#fbbf24", "#4ade80", "#f472b6", "#f87171"
  ];
  const x = 10;
  names.forEach((k, i) => {
    const w = (stages[k] / tot) * 390;
    wf.appendChild(el("rect", {
      x, y: 18 + i * 20, width: w, height: 14,
      fill: cols[i % cols.length], rx: 3
    }));
    wf.appendChild(el(
      "text",
      {x: 12, y: 29 + i * 20, fill: "#e2e8f0", "font-size": "10"},
      `${k}: ${stages[k]} ns`
    ));
  });
  const gn = document.getElementById("gantt");
  gn.innerHTML = "";
  const events = snap.gantt || [];
  const tmin = events.length ? Math.min(...events.map(e => e.start_ns)) : 0;
  const tmax = events.length ? Math.max(...events.map(e => e.end_ns)) : 1;
  const span = Math.max(1, tmax - tmin);
  const opCol = {
    read: "#38bdf8", write: "#fbbf24", erase: "#f87171", gc: "#c084fc"
  };
  const lane = ev => ev.sqid == null ? `D${ev.ch * 2 + ev.lun}` : `Q${ev.sqid}`;
  const lanes = [...new Set(events.map(lane))].slice(0, 8);
  events.slice(0, 64).forEach(ev => {
    const row = lanes.indexOf(lane(ev));
    if (row < 0) return;
    const bx = 42 + ((ev.start_ns - tmin) / span) * 365;
    const bw = Math.max(3, ((ev.end_ns - ev.start_ns) / span) * 365);
    gn.appendChild(el("rect", {
      x: bx, y: 8 + row * 18, width: bw, height: 12,
      fill: opCol[ev.op] || "#4ade80", rx: 2
    }));
  });
  for (let r = 0; r < lanes.length; r++) {
    gn.appendChild(el(
      "text",
      {x: 4, y: 18 + r * 18, fill: "#94a3b8", "font-size": "10"},
      lanes[r]
    ));
  }
  const hm = document.getElementById("heatmap");
  hm.innerHTML = "";
  (snap.blocks || []).slice(0, 64).forEach((b, i) => {
    const col = i % 16, row = Math.floor(i / 16);
    const v = Math.max(0, Math.min(1, b.valid_ratio || 0));
    const rch = Math.round(240 * (1 - v));
    const gch = Math.round(200 * v + 40);
    const fill = `rgb(${rch}, ${gch}, 90)`;
    hm.appendChild(el("rect", {
      x: 10 + col * 25, y: 10 + row * 28,
      width: 21, height: 22, fill, rx: 3
    }));
  });
  const tk = document.getElementById("tier-kpis");
  tk.replaceChildren();
  const tiers = snap.tiers || {};
  for (const [k, v] of Object.entries(tiers)) {
    addKpi(tk, k, v);
  }
}
async function refresh() {
  const s = await (await fetch("/api/snapshot")).json();
  render(s);
  if (s.source !== "registry") {
    const es = new EventSource("/api/events");
    es.onmessage = e => render(JSON.parse(e.data));
    es.onerror = () => {
      document.getElementById("status").textContent =
        "Updates interrupted. Showing last sample while reconnecting.";
    };
  }
  const d = await (await fetch("/api/diff")).json();
  const tb = document.querySelector("#diff-tbl tbody");
  tb.replaceChildren();
  for (const row of (d.rows || [])) {
    const tr = document.createElement("tr");
    const pct = row.delta_pct == null ? "n/a" : `${row.delta_pct}%`;
    for (const cell of [row.metric, row.a, row.b, pct]) {
      const td = document.createElement("td");
      td.textContent = String(cell);
      tr.appendChild(td);
    }
    tb.appendChild(tr);
  }
}
fetch("/api/registry").then(r => r.json()).then(renderRegistry)
  .catch(() => {
    document.getElementById("registry").hidden = false;
    document.getElementById("evidence").textContent = "Registry unavailable";
  });
refresh();
</script>
</body>
</html>
"""


def qmp_query_femu(sock_path: str, timeout: float = 3.0) -> Dict[str, Any]:
    with QmpClient.connect(sock_path, timeout=timeout) as client:
        femu_ret = client.execute("query-femu") or {}
        stages_ret: Any = {}
        try:
            stages_ret = client.execute("query-femu-stages") or {}
        except QmpError:
            pass
        return {
            "femu": femu_ret,
            "stages": stages_ret,
        }


def load_trace_gantt(
    trace_csv: str, max_rows: int = 128
) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    with open(trace_csv, "r", encoding="utf-8") as fp:
        reader = csv.reader(fp)
        for row in reader:
            if not row or row[0].startswith("#") or \
               row[0].startswith("t_submit"):
                continue
            if len(row) < 8:
                continue
            t_sub = int(row[0])
            if not row[1] or int(row[1]) < t_sub:
                continue
            t_cqe = int(row[1])
            opcode = int(row[5], 0)
            op = {1: "write", 2: "read"}.get(opcode, "other")
            events.append({
                "start_ns": t_sub,
                "end_ns": t_cqe,
                "sqid": int(row[2]),
                "op": op,
            })
            if len(events) >= max_rows:
                break
    return events


def make_demo_snapshot(tick: int = 0) -> Dict[str, Any]:
    hwp = 1024 + tick * 64
    nwp = 1280 + tick * 88
    blocks = []
    for i in range(64):
        vr = ((i * 17 + tick * 5) % 100) / 100.0
        blocks.append({"id": i, "valid_ratio": round(vr, 2),
                       "pe_cycles": 10 + (i % 20)})
    gantt = []
    base = 1000000 + tick * 50000
    ops = ["read", "write", "read", "gc", "read", "write", "erase", "read"]
    for i in range(24):
        st = base + i * 9000
        op = ops[i % 8]
        dur = 12000 if op == "read" else (45000 if op == "write" else 75000)
        gantt.append({
            "ch": i % 4,
            "lun": (i // 4) % 2,
            "op": ops[i % 8],
            "start_ns": st,
            "end_ns": st + dur,
        })
    return {
        "source": "demo",
        "mode": "bbssd+hbf",
        "timestamp_s": round(time.time(), 3),
        "physical_digest": "sha256:demo0000femu30microscope",
        "host_write_pages": hwp,
        "nand_write_pages": nwp,
        "waf": round(nwp / max(1, hwp), 3),
        "total_erases": 18 + tick,
        "comp_pages_saved": 128 + tick * 8,
        "dedup_hits": 42 + tick * 3,
        "io_stages_ns": {
            "submit_fw": 2400,
            "pcie_fabric": 1800,
            "dram_l2p": 600,
            "ftl_queue": 1100,
            "nand_array": 45000,
            "complete": 900,
        },
        "gantt": gantt,
        "blocks": blocks,
        "tiers": {
            "HBM Hits": 412 + tick * 12,
            "CXL Hit %": 78.4,
            "HBF Read Tiles": 890 + tick * 20,
            "HBF Wear %": 2,
        },
    }


def measured_snapshot(source: str, info: Dict[str, Any]) -> Dict[str, Any]:
    """Keep missing measurements distinct from measured zeros."""
    counters = [ns.get("counters", {}) for ns in info.get("namespaces", [])]

    def total(key: str) -> Optional[int]:
        if counters and all(key in c for c in counters):
            return sum(c[key] for c in counters)
        return None

    host = total("host-write-pages")
    nand = total("nand-write-pages")
    gc = total("gc-write-pages")
    waf = None
    if host and nand is not None and gc is not None:
        waf = (nand + gc) / host
    if len(counters) == 1:
        waf = counters[0].get("waf-data", waf)
    return {
        "source": source,
        "mode": info.get("mode", "unknown"),
        "physical_digest": info.get("provenance", {}).get("physical-digest"),
        "host_write_pages": host,
        "nand_write_pages": nand,
        "waf": waf,
        "total_erases": total("block-erases"),
        "io_stages_ns": {},
        "gantt": [],
        "blocks": [],
        "tiers": {},
    }


def numeric_fields(data: Dict[str, Any], prefix: str = "") -> Dict[str, Any]:
    result = {}
    for key, value in data.items():
        if isinstance(value, dict):
            result.update(numeric_fields(value, prefix + key + "."))
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            result[prefix + key] = value
    return result


def snapshot_from_manifest(
    path: str, trace_csv: Optional[str]
) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fp:
        m = json.load(fp)
    workload = m.get("workload", {})
    metrics = m.get("metrics", workload.get("metrics", workload))
    after = m.get("qmp_after", {})
    snap = measured_snapshot(f"manifest:{os.path.basename(path)}",
                             after.get("return", {}))
    snap["timestamp_s"] = m.get("created_utc")
    snap["mode"] = m.get("mode", snap["mode"])
    snap["physical_digest"] = (snap["physical_digest"] or
                               m.get("physical_digest") or
                               m.get("manifest_digest"))
    fields = numeric_fields(metrics)
    fields.update(numeric_fields(workload.get("backend", {}), "backend."))
    if m.get("snapshot_kind") == "cxl-qom":
        snap["mode"] = "cxl-ssd"
        snap["tiers"] = numeric_fields(after)
        fields.update(numeric_fields(after, "cxl."))
    for key in ("host_write_pages", "nand_write_pages", "total_erases",
                "comp_pages_saved", "dedup_hits", "waf_data"):
        field = "waf" if key == "waf_data" else key
        if key in fields:
            snap[field] = fields[key]
        elif snap.get(field) is not None:
            fields[key] = snap[field]
    snap["io_stages_ns"] = m.get("io_stages_ns", {})
    if trace_csv:
        snap["gantt"] = load_trace_gantt(trace_csv)
    snap["raw_metrics"] = fields
    return snap


def compute_manifest_diff(
    a_doc: Optional[Dict[str, Any]],
    b_doc: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    if not a_doc or not b_doc:
        return {"compared": False, "rows": []}
    ma = a_doc.get("raw_metrics", a_doc)
    mb = b_doc.get("raw_metrics", b_doc)
    rows: List[Dict[str, Any]] = []
    keys = sorted(set(ma.keys()) & set(mb.keys()))
    for k in keys:
        va, vb = ma[k], mb[k]
        is_num = (
            isinstance(va, (int, float))
            and isinstance(vb, (int, float))
            and not isinstance(va, bool) and not isinstance(vb, bool)
        )
        if is_num:
            delta = ((vb - va) / va * 100.0) if va != 0 else None
            rows.append({
                "metric": k,
                "a": round(float(va), 4),
                "b": round(float(vb), 4),
                "delta_pct": round(delta, 2) if delta is not None else None,
            })
    return {
        "compared": True,
        "a_digest": a_doc.get("physical_digest", ""),
        "b_digest": b_doc.get("physical_digest", ""),
        "rows": rows,
    }


def load_registry(directory: Path, campaign: Optional[Path]):
    registry = profile_registry(directory)
    if campaign:
        checker = _FEMU_DIR / "tools" / "femu-calib" / "femu-holdout.py"
        report = runpy.run_path(str(checker))["evaluate"](campaign)
        for device in report["devices"]:
            if device["preset_digest"] not in registry["profiles"]:
                raise ValueError(f"{device['id']}: preset absent from registry")
        registry["holdout"] = report
    return registry


class MicroscopeContext:
    def __init__(
        self,
        qmp_sock: Optional[str] = None,
        manifest: Optional[str] = None,
        compare: Optional[str] = None,
        trace_csv: Optional[str] = None,
        registry: Optional[Path] = None,
        holdout: Optional[Path] = None,
    ) -> None:
        if holdout and not registry:
            raise ValueError("--holdout requires --registry")
        self.registry = load_registry(registry, holdout) if registry else None
        self.qmp_sock = qmp_sock
        self.manifest = manifest
        self.compare = compare
        self.trace_csv = trace_csv
        self.tick = 0
        self._lock = threading.Lock()
        self.snap_a = (
            snapshot_from_manifest(manifest, trace_csv) if manifest else None
        )
        self.snap_b = (
            snapshot_from_manifest(compare, None) if compare else None
        )

    def current_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            self.tick += 1
            cur_tick = self.tick
        if self.qmp_sock:
            try:
                raw = qmp_query_femu(self.qmp_sock)
                info = raw["femu"]
                snap = measured_snapshot(f"qmp:{self.qmp_sock}", info)
                snap["qmp_raw"] = info
                snap["io_stages_ns"] = {
                    s["stage"]: round(s["sum-ns"] / s["count"], 2)
                    for s in raw["stages"].get("stages", []) if s["count"]
                }
            except (OSError, QmpError) as exc:
                snap = measured_snapshot(f"qmp-error:{exc}", {"mode": "error"})
            snap["timestamp_s"] = round(time.time(), 3)
            return snap
        if self.trace_csv and not self.snap_a:
            snap = measured_snapshot("io_trace", {"mode": "trace"})
            snap["gantt"] = load_trace_gantt(self.trace_csv)
            return snap
        if self.snap_a:
            return self.snap_a
        if self.registry:
            return measured_snapshot("registry", {"mode": "offline"})
        return make_demo_snapshot(cur_tick)

    def current_diff(self) -> Dict[str, Any]:
        return compute_manifest_diff(self.snap_a, self.snap_b)


def make_handler(ctx: MicroscopeContext, interval_ms: int):
    interval = max(0.05, interval_ms / 1000.0)
    poll_lock = threading.Lock()
    latest = None
    expires = 0.0

    def snapshot():
        nonlocal latest, expires
        if not ctx.qmp_sock:
            return ctx.current_snapshot()
        # Serialize QMP access across HTTP threads. Poll only on demand,
        # including during outages, so viewers share one retry interval.
        with poll_lock:
            if latest is None or time.monotonic() >= expires:
                latest = ctx.current_snapshot()
                expires = time.monotonic() + interval
            return latest

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, ctype: str, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                self._send(200, "text/html; charset=utf-8",
                           INDEX_HTML.encode("utf-8"))
                return
            if parsed.path == "/api/registry":
                body = json.dumps(ctx.registry, allow_nan=False).encode()
                self._send(200, "application/json", body)
                return
            if parsed.path == "/api/snapshot":
                body = json.dumps(snapshot()).encode("utf-8")
                self._send(200, "application/json", body)
                return
            if parsed.path == "/api/diff":
                body = json.dumps(ctx.current_diff()).encode("utf-8")
                self._send(200, "application/json", body)
                return
            if parsed.path == "/api/trace":
                snap = snapshot()
                body = json.dumps({"events": snap.get("gantt", [])}).encode()
                self._send(200, "application/json", body)
                return
            if parsed.path == "/api/events":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                try:
                    while True:
                        msg = json.dumps(snapshot())
                        self.wfile.write(f"data: {msg}\n\n".encode("utf-8"))
                        self.wfile.flush()
                        time.sleep(interval)
                except OSError:
                    pass
                return
            self._send(404, "text/plain", b"not found\n")

    return Handler


def check_campaign_view():
    checker = _FEMU_DIR / "tools" / "femu-calib" / "femu-holdout.py"
    fixture = runpy.run_path(str(checker))["test_campaign"]
    with fixture() as (campaign, devices, _, capture):
        root = campaign.parent
        first = root / devices[0]["preset"]
        alias = root / "alias.toml"
        alias.write_bytes(first.read_bytes())
        ctx = MicroscopeContext(registry=root, holdout=campaign)
        assert ctx.current_snapshot()["source"] == "registry"
        assert ctx.registry["holdout"]["passed"]
        profiles = ctx.registry["profiles"]
        assert len(profiles) == 3
        key = devices[0]["workloads"]["fio"]["preset_digest"]
        assert profiles[key]["files"] == [alias.name, first.name]
        capture(devices[-1]["workloads"]["ai"]["femu"], 2048, 2, 2101)
        report = load_registry(root, campaign)["holdout"]
        assert not report["passed"]
        assert not report["devices"][-1]["workloads"]["ai"]["passed"]
        try:
            load_registry(_FEMU_DIR / "profiles", campaign)
        except ValueError as exc:
            if "absent from registry" not in str(exc):
                raise
        else:
            raise AssertionError("accepted wrong preset directory")
        return ctx


def run_self_test() -> int:
    with tempfile.TemporaryDirectory() as td:
        ma = os.path.join(td, "a.json")
        mb = os.path.join(td, "b.json")
        tr = os.path.join(td, "trace.csv")
        with open(ma, "w", encoding="utf-8") as fp:
            json.dump({
                "mode": "bbssd",
                "physical_digest": "sha256:aaa",
                "metrics": {"host_write_pages": 1000,
                            "nand_write_pages": 2500, "waf_data": 2.5},
            }, fp)
        with open(mb, "w", encoding="utf-8") as fp:
            json.dump({
                "mode": "bbssd-fdp",
                "physical_digest": "sha256:bbb",
                "metrics": {"host_write_pages": 1000,
                            "nand_write_pages": 1100, "waf_data": 1.1},
            }, fp)
        with open(tr, "w", encoding="utf-8") as fp:
            fp.write("t_submit,t_cqe,sqid,cid,nsid,opcode,slba,nlb,status\n")
            fp.write("1000,55000,1,1,1,2,0,8,0\n")
            fp.write("60000,410000,1,2,1,1,16,8,0\n")

        sample = {
            "mode": "bbssd",
            "provenance": {"physical-digest": "sha256:test"},
            "namespaces": [{"counters": {
                "host-write-pages": 8, "nand-write-pages": 10,
                "gc-write-pages": 2, "block-erases": 3,
            }}],
        }
        trial = os.path.join(td, "trial.json")
        with open(trial, "w", encoding="utf-8") as fp:
            json.dump({"qmp_after": {"return": sample},
                       "workload": {"metrics": {"get_lat": {"p99_us": 7}}}},
                      fp)
        measured = snapshot_from_manifest(trial, None)
        assert measured["physical_digest"] == "sha256:test"
        assert measured["total_erases"] == 3 and measured["waf"] == 1.5
        assert measured["raw_metrics"]["get_lat.p99_us"] == 7
        assert not measured["gantt"]
        diff = compute_manifest_diff({"a": 0}, {"a": 2})
        assert diff["rows"][0]["delta_pct"] is None

        registry_ctx = check_campaign_view()
        ctx = MicroscopeContext(manifest=ma, compare=mb, trace_csv=tr)
        ctx.registry = registry_ctx.registry
        srv = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(ctx, interval_ms=50)
        )
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            base = f"http://127.0.0.1:{port}"
            html = urllib.request.urlopen(base + "/", timeout=5).read().decode()
            assert "FEMU Live SSD Microscope" in html
            assert "<svg" in html
            with urllib.request.urlopen(base + "/api/registry",
                                        timeout=5) as response:
                assert json.load(response) == ctx.registry

            snap = json.loads(
                urllib.request.urlopen(base + "/api/snapshot", timeout=5).read()
            )
            assert snap["waf"] == 2.5
            assert len(snap["gantt"]) == 2
            assert snap["gantt"][0]["sqid"] == 1
            assert snap["blocks"] == [] and snap["tiers"] == {}
            assert snap["total_erases"] is None
            assert not snap["io_stages_ns"]

            diff = json.loads(
                urllib.request.urlopen(base + "/api/diff", timeout=5).read()
            )
            assert diff["compared"] is True
            waf_row = [r for r in diff["rows"] if r["metric"] == "waf_data"][0]
            assert abs(waf_row["delta_pct"] - (-56.0)) < 0.1

            trace = json.loads(
                urllib.request.urlopen(base + "/api/trace", timeout=5).read()
            )
            assert len(trace["events"]) == 2
            with urllib.request.urlopen(base + "/api/events",
                                        timeout=5) as stream:
                for _ in range(5):
                    event = stream.readline()
                    assert event.startswith(b"data: ")
                    assert json.loads(event[6:])["waf"] == 2.5
                    assert stream.readline() == b"\n"
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2)

    # Two clients observing an outage should cause a single QMP attempt.
    offline = MicroscopeContext(qmp_sock=os.path.join(td, "absent.sock"))
    with http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), make_handler(offline, interval_ms=30000)
    ) as srv:
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            for _ in range(2):
                with urllib.request.urlopen(base + "/api/snapshot",
                                            timeout=5) as response:
                    assert json.load(response)["mode"] == "error"
            assert offline.tick == 1
        finally:
            srv.shutdown()
            th.join(timeout=2)
    print("femu-ui: self-test ok (registry, snapshots, events, diff, trace)")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="FEMU Live SSD Microscope & Experiment Visualizer"
    )
    ap.add_argument("--self-test", action="store_true",
                    help="Run live localhost HTTP self-test")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--qmp", help="Path to live QEMU QMP Unix socket")
    ap.add_argument("--manifest", help="Experiment manifest JSON (A)")
    ap.add_argument("--compare", help="Optional comparison manifest JSON (B)")
    ap.add_argument("--trace", help="Optional io_trace CSV for Gantt chart")
    ap.add_argument("--registry", type=Path, help="TOML profile directory")
    ap.add_argument("--holdout", type=Path, help="Holdout campaign manifest")
    ap.add_argument("--interval-ms", type=int, default=500)
    args = ap.parse_args(argv)

    if args.compare and not args.manifest:
        ap.error("--compare requires --manifest")
    if args.qmp and (args.manifest or args.trace):
        ap.error("choose live QMP or offline inputs")
    if args.self_test:
        return run_self_test()

    try:
        ctx = MicroscopeContext(
            qmp_sock=args.qmp, manifest=args.manifest, compare=args.compare,
            trace_csv=args.trace, registry=args.registry, holdout=args.holdout,
        )
    except (KeyError, OSError, OverflowError, TypeError, ValueError,
            csv.Error) as exc:
        ap.error(str(exc))
    srv = http.server.ThreadingHTTPServer(
        (args.host, args.port), make_handler(ctx, args.interval_ms)
    )
    print(f"femu-ui: serving on http://{args.host}:{args.port}/")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
