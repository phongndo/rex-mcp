"""The bench's report: report.html (charts and tables) and runs.csv, from results.jsonl files.

    python3 report.py OUT_DIR RESULTS.jsonl [RESULTS.jsonl ...] [--history .hillclimb.tsv]

bench.py writes both into its work directory when it finishes. Pass several results files to
put runs from different benches side by side (an arm's name says which build it was), and the
hill-climb log to chart what each change did.
"""

import argparse
import csv
import json
import math
import re
import statistics
from datetime import datetime, timezone
from pathlib import Path

# What the report shows per arm and per task: (key, label, unit, which way is better).
METRICS = [
    ("passed", "Pass rate", "%", "higher"),
    ("failures", "Failed Rex calls per run", "", "lower"),
    ("client_errors", "Client script errors per run", "", "lower"),
    ("input_tokens", "Input tokens per run", "tokens", "lower"),
    ("peak_context", "Peak context", "tokens", "lower"),
    ("requests", "Model requests per run", "", "lower"),
    ("calls", "Rex calls per run", "", "lower"),
    ("seconds", "Seconds per run", "s", "lower"),
    ("helper_input_tokens", "Helper agent tokens per run", "tokens", "lower"),
]

# Flat columns for runs.csv, in order.
CSV_COLUMNS = [
    "source", "arm", "arm_kind", "task", "kind", "index", "label", "passed", "failures",
    "undeclared", "client_errors", "calls", "ops", "requests", "input_tokens", "peak_context",
    "text_bytes", "seconds", "timed_out", "helper_input_tokens", "codes", "failed_checks",
]


def load(paths):
    runs = []
    for path in paths:
        path = Path(path)
        for line in path.read_text().splitlines():
            try:
                run = json.loads(line)
            except ValueError:
                continue
            run.setdefault("source", path.parent.name)
            run.setdefault("arm_kind", "cli" if run["arm"] == "cli" else "mcp")
            run.setdefault("kind", "local")
            runs.append(run)
    return runs


def read_history(path):
    if not path or not Path(path).exists():
        return []
    rows = list(csv.DictReader(Path(path).read_text().splitlines(), delimiter="\t"))
    history = []
    for row in rows:
        try:
            history.append({
                "iter": row["iter"], "arm": row["arm"], "decision": row["decision"],
                "change": row["change"],
                "failures": float(row["failures_per_run"]),
                "input_tokens": float(row["input_tokens_per_run"]),
                "peak_context": float(row["peak_context"]),
            })
        except (KeyError, ValueError):
            continue
    return history


def value(run, key):
    if key == "passed":
        return 100.0 if run.get("passed") else 0.0
    if key == "helper_input_tokens" and "helper_input_tokens" not in run:
        return None
    v = run.get(key)
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else (
        float(v) if isinstance(v, bool) else None)


def stats(runs, key):
    values = [v for v in (value(r, key) for r in runs) if v is not None]
    if not values:
        return None
    se = statistics.stdev(values) / math.sqrt(len(values)) if len(values) > 1 else 0.0
    return {"mean": statistics.mean(values), "se": se, "n": len(values)}


def paired(runs, base, arm, key):
    """The mean difference arm - base over runs of the same task and index, with its SE."""
    by_key = {}
    for r in runs:
        if r["arm"] in (base, arm):
            by_key.setdefault((r["source"], r["task"], r["index"]), {})[r["arm"]] = r
    diffs, bases = [], []
    for pair in by_key.values():
        if base in pair and arm in pair:
            a, b = value(pair[arm], key), value(pair[base], key)
            if a is not None and b is not None:
                diffs.append(a - b)
                bases.append(b)
    if len(diffs) < 2:
        return None
    mean_base = statistics.mean(bases)
    return {
        "diff": statistics.mean(diffs),
        "se": statistics.stdev(diffs) / math.sqrt(len(diffs)),
        # Against a zero baseline a relative change is undefined: the report shows the difference.
        "pct": 100 * statistics.mean(diffs) / mean_base if mean_base else None,
        "n": len(diffs),
    }


ID = re.compile(r"\b(block|session|window|layer|client):[0-9a-f-]{8,}")


def build(runs, history, base=None):
    # Runs an outside cause spoiled, such as a host going offline, aren't the agent's doing.
    infra = [r for r in runs if r.get("infra")]
    runs = [r for r in runs if not r.get("infra")]
    # The bench's own arm order (the first arm is what the others are compared with).
    first_seen = {}
    for i, r in enumerate(runs):
        first_seen.setdefault(r["arm"], (r.get("arm_index", 99), i))
    arms = sorted(first_seen, key=lambda a: first_seen[a])
    if base in arms:
        arms.remove(base)
        arms.insert(0, base)
    kinds = {
        r["arm"]: " ".join(filter(None, [r.get("harness"), r.get("arm_kind", "mcp"), r.get("mode")]))
        for r in runs
    }
    # Each arm is compared with the first arm of its own agent: tokens, requests and calls
    # count different things in Claude Code and in Codex.
    harness = {r["arm"]: r.get("harness", "codex") for r in runs}
    bases = {}
    for arm in arms:
        bases.setdefault(harness[arm], arm)
    order = {"local": 0, "remote": 1, "agents": 2, "hard": 3}
    tasks = sorted(
        {(r["task"], r.get("kind", "local")) for r in runs},
        key=lambda t: (order.get(t[1], 9), t[0]),
    )
    metrics = [m for m in METRICS if any(value(r, m[0]) is not None for r in runs)]
    summary, cells, deltas = {}, {}, {}
    for arm in arms:
        mine = [r for r in runs if r["arm"] == arm]
        summary[arm] = {m[0]: stats(mine, m[0]) for m in metrics}
        cells[arm] = {
            task: {m[0]: stats([r for r in mine if r["task"] == task], m[0]) for m in metrics}
            for task, _ in tasks
        }
        if arm != bases[harness[arm]]:
            deltas[arm] = {m[0]: paired(runs, bases[harness[arm]], arm, m[0]) for m in metrics}
    failures = []
    for r in runs:
        for f in r.get("failed", []):
            failures.append({
                "arm": r["arm"], "task": r["task"], "tool": ID.sub("<id>", f.get("name") or ""),
                "code": f.get("code"), "message": (f.get("message") or "")[:240],
            })
    failed_checks = []
    for r in runs:
        for c in r.get("checks", []):
            if not c.get("ok"):
                failed_checks.append({
                    "arm": r["arm"], "task": r["task"], "index": r["index"],
                    "check": c.get("name"), "detail": str(c.get("detail") or "")[:200],
                })
        if r.get("driver_error"):
            failed_checks.append({
                "arm": r["arm"], "task": r["task"], "index": r["index"],
                "check": "driver", "detail": r["driver_error"][:200],
            })
    return {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "sources": sorted({r["source"] for r in runs}),
        "runs": len(runs),
        "arms": [
            {"name": a, "kind": kinds[a], "base": bases[harness[a]], "runs": sum(1 for r in runs if r["arm"] == a)}
            for a in arms
        ],
        "tasks": [{"name": t, "kind": k} for t, k in tasks],
        "metrics": [{"key": k, "label": l, "unit": u, "better": b} for k, l, u, b in metrics],
        "summary": summary,
        "deltas": deltas,
        "cells": cells,
        "failures": failures,
        "failedChecks": failed_checks,
        "history": history,
        "infra": [{"arm": r["arm"], "task": r["task"], "index": r["index"], "why": r["infra"]} for r in infra],
    }


def csv_row(run):
    row = {c: run.get(c, "") for c in CSV_COLUMNS}
    row["passed"] = int(bool(run.get("passed")))
    row["codes"] = json.dumps(run.get("codes") or {})
    row["failed_checks"] = ";".join(c["name"] for c in run.get("checks", []) if not c.get("ok"))
    return row


def write(out_dir, runs, history_path=None, base=None):
    out_dir = Path(out_dir)
    with (out_dir / "runs.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for run in runs:
            writer.writerow(csv_row(run))
    data = build(runs, read_history(history_path), base)
    # `</` can't close the script element the data sits in.
    blob = json.dumps(data).replace("</", "<\\/")
    (out_dir / "report.html").write_text(PAGE.replace("/*DATA*/null", blob))
    return out_dir / "report.html"


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rex agent bench</title>
<style>
.viz-root {
  color-scheme: light;
  --page: #f9f9f9; --surface-1: #ffffff; --text-primary: #191919; --text-secondary: #666666;
  --grid: #e7e7e7; --axis: #c2c2c2; --border: rgba(11,11,11,0.10); --muted: #c2c2c2;
  --good: #006c10; --bad: #b3261e;
  --series-1: #257de0; --series-2: #f47230; --series-3: #00b894;
  --series-4: #f2a600; --series-5: #ee7fac; --series-6: #008a17;
  --seq-0: #f4f8fd; --seq-1: #cce3fd; --seq-2: #9dc8f7; --seq-3: #6aabf1; --seq-4: #338ced;
  --seq-5: #2370cd; --seq-6: #1757ac; --seq-7: #0e3d7e;
}
@media (prefers-color-scheme: dark) {
  :root:where(:not([data-theme="light"])) .viz-root {
    color-scheme: dark;
    --page: #0b0b0b; --surface-1: #191919; --text-primary: #efefef; --text-secondary: #9c9c9c;
    --grid: #303030; --axis: #474747; --border: rgba(255,255,255,0.10); --muted: #474747;
    --good: #53c556; --bad: #eb6263;
    --series-1: #338ced; --series-2: #e76624; --series-3: #00a888;
    --series-4: #d28e05; --series-5: #e24d8b; --series-6: #0aac23;
    --seq-0: #1d2733; --seq-1: #0e3d7e; --seq-2: #0f4a96; --seq-3: #1757ac; --seq-4: #1b64be;
    --seq-5: #2370cd; --seq-6: #519ced; --seq-7: #9dc8f7;
  }
}
:root[data-theme="dark"] .viz-root {
  color-scheme: dark;
  --page: #0b0b0b; --surface-1: #191919; --text-primary: #efefef; --text-secondary: #9c9c9c;
  --grid: #303030; --axis: #474747; --border: rgba(255,255,255,0.10); --muted: #474747;
  --good: #53c556; --bad: #eb6263;
  --series-1: #338ced; --series-2: #e76624; --series-3: #00a888;
  --series-4: #d28e05; --series-5: #e24d8b; --series-6: #0aac23;
  --seq-0: #1d2733; --seq-1: #0e3d7e; --seq-2: #0f4a96; --seq-3: #1757ac; --seq-4: #1b64be;
  --seq-5: #2370cd; --seq-6: #519ced; --seq-7: #9dc8f7;
}
* { box-sizing: border-box; }
body { margin: 0; }
.viz-root {
  background: var(--page); color: var(--text-primary); min-height: 100vh;
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; padding: 28px;
}
h1 { font-size: 22px; margin: 0 0 4px; font-weight: 600; }
h2 { font-size: 16px; margin: 32px 0 12px; font-weight: 600; }
.sub { color: var(--text-secondary); margin: 0 0 20px; }
.bar-row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin: 0 0 16px; }
.legend { display: flex; gap: 16px; flex-wrap: wrap; color: var(--text-secondary); }
.legend span { display: inline-flex; align-items: center; gap: 6px; }
.swatch { width: 10px; height: 10px; border-radius: 2px; display: inline-block; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(340px, 1fr)); gap: 16px; }
.card {
  background: var(--surface-1); border: 1px solid var(--border); border-radius: 10px;
  padding: 16px 18px;
}
.card h3 { font-size: 14px; margin: 0 0 2px; font-weight: 600; }
.card .note { color: var(--text-secondary); font-size: 12px; margin: 0 0 10px; }
.card-head { display: flex; justify-content: space-between; align-items: start; gap: 8px; }
button {
  font: inherit; font-size: 12px; color: var(--text-primary); background: transparent;
  border: 1px solid var(--border); border-radius: 6px; padding: 3px 9px; cursor: pointer;
}
button[aria-pressed="true"] { background: var(--text-primary); color: var(--surface-1); }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--grid); vertical-align: top; }
th { color: var(--text-secondary); font-weight: 500; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.scroll { overflow-x: auto; }
.good { color: var(--good); } .bad { color: var(--bad); }
.secondary { color: var(--text-secondary); }
svg text { fill: var(--text-secondary); font-size: 12px; }
svg .ink { fill: var(--text-primary); }
.cell-text { font-size: 11px; font-variant-numeric: tabular-nums; pointer-events: none; }
.mark:hover, .mark:focus { opacity: 0.8; outline: none; }
#tip {
  position: fixed; pointer-events: none; background: var(--surface-1); color: var(--text-primary);
  border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; font-size: 12px;
  box-shadow: 0 4px 16px rgba(0,0,0,0.12); display: none; z-index: 10; max-width: 320px;
}
#tip strong { font-size: 14px; display: block; }
details summary { cursor: pointer; color: var(--text-secondary); margin: 8px 0; }
.kind { color: var(--text-secondary); font-size: 12px; }
</style>
</head>
<body>
<div class="viz-root" id="root">
  <div class="card-head">
    <div>
      <h1>Rex agent bench</h1>
      <p class="sub" id="subtitle"></p>
    </div>
    <button id="theme" type="button">Theme</button>
  </div>
  <div class="legend" id="legend" aria-label="Arms"></div>

  <h2>By arm</h2>
  <div class="card scroll"><table id="summary-table"></table></div>
  <div class="grid" id="arm-charts" style="margin-top:16px"></div>

  <h2>By task</h2>
  <div class="bar-row" id="heat-metrics" role="group" aria-label="Metric"></div>
  <div class="card"><div class="card-head"><div><h3 id="heat-title"></h3>
    <p class="note" id="heat-note"></p></div><button type="button" id="heat-table-toggle">Table</button></div>
    <div class="scroll" id="heat"></div></div>

  <h2>Failed Rex calls</h2>
  <div class="card scroll" id="failures"></div>

  <h2>Failed checks</h2>
  <div class="card scroll" id="checks"></div>

  <div id="history-section"></div>
  <div id="tip" role="tooltip"></div>
</div>
<script id="data" type="application/json">/*DATA*/null</script>
<script>
"use strict";
const D = JSON.parse(document.getElementById("data").textContent);
const SVGNS = "http://www.w3.org/2000/svg";
const root = document.getElementById("root");
const tip = document.getElementById("tip");
const metric = Object.fromEntries(D.metrics.map((m) => [m.key, m]));
const armColor = Object.fromEntries(D.arms.map((a, i) => [a.name, `var(--series-${(i % 6) + 1})`]));

function el(tag, attrs = {}, text) {
  const node = tag.startsWith("svg:") ? document.createElementNS(SVGNS, tag.slice(4)) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}
function fmt(key, v) {
  if (v === null || v === undefined || Number.isNaN(v)) return "–";
  const m = metric[key] || {};
  if (m.unit === "%") return `${v.toFixed(0)}%`;
  if (m.unit === "tokens") return v >= 1000 ? `${(v / 1000).toFixed(v >= 100000 ? 0 : 1)}K` : v.toFixed(0);
  if (m.unit === "s") return `${v.toFixed(0)}s`;
  return v >= 100 ? v.toFixed(0) : v.toFixed(2);
}
function fmtFull(key, v) {
  if (v === null || v === undefined) return "–";
  const m = metric[key] || {};
  if (m.unit === "%") return `${v.toFixed(1)}%`;
  if (m.unit === "tokens") return Math.round(v).toLocaleString("en-US");
  return v.toFixed(m.unit === "s" ? 1 : 3);
}
function showTip(event, value, lines) {
  tip.replaceChildren(el("strong", {}, value), ...lines.map((l) => el("div", { class: "secondary" }, l)));
  tip.style.display = "block";
  const x = Math.min(event.clientX + 14, window.innerWidth - tip.offsetWidth - 8);
  const y = Math.min(event.clientY + 14, window.innerHeight - tip.offsetHeight - 8);
  tip.style.left = `${x}px`; tip.style.top = `${y}px`;
}
function hideTip() { tip.style.display = "none"; }
function hover(node, value, lines) {
  node.setAttribute("tabindex", "0");
  node.addEventListener("pointermove", (e) => showTip(e, value, lines));
  node.addEventListener("pointerleave", hideTip);
  node.addEventListener("focus", () => {
    const r = node.getBoundingClientRect();
    showTip({ clientX: r.right, clientY: r.top }, value, lines);
  });
  node.addEventListener("blur", hideTip);
}
function table(head, rows, numeric = []) {
  const t = el("table");
  const tr = el("tr");
  head.forEach((h, i) => tr.append(el("th", numeric.includes(i) ? { class: "num" } : {}, h)));
  const thead = el("thead");
  thead.append(tr);
  t.append(thead);
  const body = el("tbody");
  for (const row of rows) {
    const r = el("tr");
    row.forEach((c, i) => {
      const td = el("td", numeric.includes(i) ? { class: "num" } : {});
      if (c instanceof Node) td.append(c); else td.textContent = c;
      r.append(td);
    });
    body.append(r);
  }
  t.append(body);
  return t;
}

// Header and legend.
document.getElementById("subtitle").textContent =
  `${D.runs} runs${D.infra.length ? ` (and ${D.infra.length} left out for outside causes, such as a host or quota outage)` : ""} · ${D.arms.length} arms · ${D.tasks.length} tasks · from ${D.sources.join(", ")} · ${D.generated}`;
const legend = document.getElementById("legend");
for (const a of D.arms) {
  const s = el("span");
  s.append(el("i", { class: "swatch", style: `background:${armColor[a.name]}` }), `${a.name} (${a.kind}, ${a.runs} runs)`);
  legend.append(s);
}
document.getElementById("theme").addEventListener("click", () => {
  const html = document.documentElement;
  const dark = html.dataset.theme ? html.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  html.dataset.theme = dark ? "light" : "dark";
});

// The summary table, with each arm's paired difference from the first arm of its agent.
(function summaryTable() {
  const keys = D.metrics.map((m) => m.key);
  const baseOf = Object.fromEntries(D.arms.map((a) => [a.name, a.base || D.arms[0].name]));
  const head = ["Arm", "Kind", ...D.metrics.map((m) => m.label)];
  const rows = D.arms.map((a) => [a.name, a.kind, ...keys.map((k) => {
    const s = D.summary[a.name][k];
    const wrap = el("div");
    wrap.append(el("div", {}, s ? `${fmtFull(k, s.mean)} ± ${fmtFull(k, s.se)}` : "–"));
    const d = (D.deltas[a.name] || {})[k];
    if (d) {
      const better = metric[k].better === "lower" ? d.diff < 0 : d.diff > 0;
      const clear = Math.abs(d.diff) > 2 * d.se;
      const cls = clear ? (better ? "good" : "bad") : "secondary";
      const base = baseOf[a.name];
      const change = d.pct === null
        ? `${d.diff >= 0 ? "+" : "−"}${fmtFull(k, Math.abs(d.diff))}`
        : `${d.pct >= 0 ? "+" : ""}${d.pct.toFixed(1)}%`;
      wrap.append(el("div", { class: cls, title: `paired with ${base} over ${d.n} runs; ± is one standard error` },
        `${change} vs ${base}${clear ? "" : " (noise)"}`));
    }
    return wrap;
  })]);
  const t = table(head, rows, keys.map((_, i) => i + 2));
  document.getElementById("summary-table").replaceWith(t);
})();

// One bar chart per metric, a bar per arm.
(function armCharts() {
  const grid = document.getElementById("arm-charts");
  for (const m of D.metrics) {
    const card = el("div", { class: "card" });
    const head = el("div", { class: "card-head" });
    const titles = el("div");
    titles.append(el("h3", {}, m.label), el("p", { class: "note" }, `${m.better} is better · bars are means, whiskers ± 1 SE`));
    const toggle = el("button", { type: "button", "aria-pressed": "false" }, "Table");
    head.append(titles, toggle);
    card.append(head);
    const values = D.arms.map((a) => D.summary[a.name][m.key]);
    const max = Math.max(...values.map((s) => (s ? s.mean + s.se : 0)), m.unit === "%" ? 100 : 0) || 1;
    const rowH = 30, labelW = 96, valueW = 64, width = 340;
    const plotW = width - labelW - valueW;
    const svg = el("svg:svg", { viewBox: `0 0 ${width} ${D.arms.length * rowH + 8}`, width: "100%", role: "img", "aria-label": m.label });
    svg.append(el("svg:line", { x1: labelW, x2: labelW, y1: 0, y2: D.arms.length * rowH, stroke: "var(--axis)" }));
    D.arms.forEach((a, i) => {
      const s = values[i];
      const y = i * rowH + 8;
      svg.append(el("svg:text", { x: labelW - 8, y: y + 11, "text-anchor": "end" }, a.name));
      if (!s) return;
      const w = Math.max(2, (s.mean / max) * plotW);
      const g = el("svg:g", { class: "mark" });
      const h = 14, r = 4;
      g.append(el("svg:path", {
        d: `M${labelW},${y} h${w - r} a${r},${r} 0 0 1 ${r},${r} v${h - 2 * r} a${r},${r} 0 0 1 ${-r},${r} h${-(w - r)} z`,
        fill: armColor[a.name],
      }));
      if (s.se > 0) {
        const x1 = labelW + ((s.mean - s.se) / max) * plotW, x2 = labelW + ((s.mean + s.se) / max) * plotW;
        g.append(el("svg:line", { x1: Math.max(labelW, x1), x2, y1: y + h / 2, y2: y + h / 2, stroke: "var(--text-primary)", "stroke-width": 1 }));
      }
      g.append(el("svg:rect", { x: labelW, y: y - 6, width: plotW, height: rowH, fill: "transparent" }));
      hover(g, fmtFull(m.key, s.mean), [`${a.name} · ${m.label}`, `± ${fmtFull(m.key, s.se)} (SE) · ${s.n} runs`]);
      svg.append(g);
      svg.append(el("svg:text", { x: labelW + w + 6 + (s.se ? (s.se / max) * plotW : 0), y: y + 11, class: "ink" }, fmt(m.key, s.mean)));
    });
    const view = table(["Arm", "Mean", "SE", "Runs"], D.arms.map((a, i) => {
      const s = values[i];
      return [a.name, s ? fmtFull(m.key, s.mean) : "–", s ? fmtFull(m.key, s.se) : "–", s ? String(s.n) : "0"];
    }), [1, 2, 3]);
    view.hidden = true;
    toggle.addEventListener("click", () => {
      const show = view.hidden;
      view.hidden = !show; svg.style.display = show ? "none" : "";
      toggle.setAttribute("aria-pressed", String(show));
    });
    card.append(svg, view);
    grid.append(card);
  }
})();

// The task × arm heatmap, one metric at a time.
(function heatmap() {
  const buttons = document.getElementById("heat-metrics");
  const holder = document.getElementById("heat");
  const toggle = document.getElementById("heat-table-toggle");
  // With every run left out there is nothing to map; the failed checks below say why.
  if (!D.metrics.length) {
    holder.replaceChildren(el("p", { class: "secondary" }, "No scored runs."));
    return;
  }
  let current = D.metrics.find((m) => m.key === "input_tokens") ? "input_tokens" : D.metrics[0].key;
  let asTable = false;
  function render() {
    const m = metric[current];
    document.getElementById("heat-title").textContent = `${m.label}, by task and arm`;
    document.getElementById("heat-note").textContent =
      `Darker is ${m.better === "lower" ? "more (worse)" : "more (better)"} · tasks grouped as local, remote (another Rex host) and agents (steering other agents)`;
    const rows = D.tasks.map((t) => ({ t, s: D.arms.map((a) => (D.cells[a.name][t.name] || {})[current]) }));
    if (asTable) {
      holder.replaceChildren(table(["Task", "Group", ...D.arms.map((a) => a.name)],
        rows.map(({ t, s }) => [t.name, t.kind, ...s.map((c) => (c ? `${fmtFull(current, c.mean)} (n=${c.n})` : "–"))]),
        D.arms.map((_, i) => i + 2)));
      return;
    }
    const all = rows.flatMap((r) => r.s.filter(Boolean).map((c) => c.mean));
    const lo = Math.min(...all, 0), hi = Math.max(...all, 1e-9);
    const cellW = 96, cellH = 26, labelW = 150, top = 24;
    const width = labelW + D.arms.length * cellW;
    const svg = el("svg:svg", { viewBox: `0 0 ${width} ${top + rows.length * cellH + 4}`, width: Math.min(width, 900), role: "img", "aria-label": m.label });
    D.arms.forEach((a, j) => svg.append(el("svg:text", { x: labelW + j * cellW + cellW / 2, y: 14, "text-anchor": "middle", class: "ink" }, a.name)));
    let lastKind = null;
    rows.forEach(({ t, s }, i) => {
      const y = top + i * cellH;
      if (t.kind !== lastKind && i > 0) svg.append(el("svg:line", { x1: 0, x2: width, y1: y - 1, y2: y - 1, stroke: "var(--axis)" }));
      lastKind = t.kind;
      svg.append(el("svg:text", { x: labelW - 10, y: y + 17, "text-anchor": "end" }, t.name));
      s.forEach((c, j) => {
        const x = labelW + j * cellW;
        if (!c) { svg.append(el("svg:text", { x: x + cellW / 2, y: y + 17, "text-anchor": "middle" }, "–")); return; }
        const level = Math.round(((c.mean - lo) / (hi - lo || 1)) * 7);
        const g = el("svg:g", { class: "mark" });
        g.append(el("svg:rect", { x: x + 1, y: y + 1, width: cellW - 2, height: cellH - 2, rx: 4, fill: `var(--seq-${level})` }));
        hover(g, fmtFull(current, c.mean), [`${t.name} · ${D.arms[j].name}`, `± ${fmtFull(current, c.se)} (SE) · ${c.n} runs`]);
        svg.append(g);
        svg.append(el("svg:text", { x: x + cellW / 2, y: y + 17, "text-anchor": "middle", class: "cell-text",
          style: `fill:${level >= 4 ? "#ffffff" : "var(--text-primary)"}` }, fmt(current, c.mean)));
      });
    });
    holder.replaceChildren(svg);
  }
  for (const m of D.metrics) {
    const b = el("button", { type: "button", "aria-pressed": String(m.key === current) }, m.label);
    b.addEventListener("click", () => {
      current = m.key;
      for (const x of buttons.children) x.setAttribute("aria-pressed", String(x === b));
      render();
    });
    buttons.append(b);
  }
  toggle.addEventListener("click", () => { asTable = !asTable; toggle.setAttribute("aria-pressed", String(asTable)); render(); });
  render();
})();

// Failures and failed checks, grouped.
(function failures() {
  const groups = {};
  for (const f of D.failures) {
    const key = [f.arm, f.tool, f.code].join("\u0000");
    (groups[key] ||= { ...f, count: 0, tasks: new Set() }).count++;
    groups[key].tasks.add(f.task);
  }
  const rows = Object.values(groups).sort((a, b) => b.count - a.count)
    .map((g) => [String(g.count), g.arm, g.tool || "", g.code || "", [...g.tasks].join(", "), g.message]);
  document.getElementById("failures").replaceChildren(rows.length
    ? table(["Count", "Arm", "Tool or command", "Code", "Tasks", "Example message"], rows, [0])
    : el("p", { class: "secondary" }, "No failed calls."));
  const checks = D.failedChecks.map((c) => [c.arm, `${c.task} #${c.index}`, c.check, c.detail])
    .concat(D.infra.map((c) => [c.arm, `${c.task} #${c.index}`, "left out", c.why]));
  document.getElementById("checks").replaceChildren(checks.length
    ? table(["Arm", "Run", "Check", "Detail"], checks)
    : el("p", { class: "secondary" }, "Every check passed."));
})();

// What each hill-climb change did: kept changes in the accent, undone ones in gray.
(function history() {
  if (!D.history.length) return;
  const section = document.getElementById("history-section");
  section.append(el("h2", {}, "Hill climb, change by change"));
  const grid = el("div", { class: "grid" });
  section.append(grid);
  for (const [key, label] of [["failures", "Failed Rex calls per run"], ["input_tokens", "Input tokens per run"], ["peak_context", "Peak context"]]) {
    const card = el("div", { class: "card" });
    card.append(el("h3", {}, label), el("p", { class: "note" }, "Filled: kept · hollow: undone · the line joins kept changes"));
    const pts = D.history.map((h, i) => ({ ...h, i }));
    const vals = pts.map((p) => p[key]);
    const lo = Math.min(...vals) * 0.95, hi = Math.max(...vals) * 1.02 || 1;
    const W = 340, H = 180, L = 44, B = 24, T = 8;
    const x = (i) => L + (i / Math.max(1, pts.length - 1)) * (W - L - 10);
    const y = (v) => T + (1 - (v - lo) / (hi - lo || 1)) * (H - T - B);
    const svg = el("svg:svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": label });
    for (const f of [0, 0.5, 1]) {
      const v = lo + f * (hi - lo);
      svg.append(el("svg:line", { x1: L, x2: W - 10, y1: y(v), y2: y(v), stroke: "var(--grid)" }));
      svg.append(el("svg:text", { x: L - 6, y: y(v) + 4, "text-anchor": "end" }, fmt(key === "failures" ? "failures" : "input_tokens", v)));
    }
    const kept = pts.filter((p) => p.decision.startsWith("kept") || p.decision === "baseline");
    if (kept.length > 1) {
      svg.append(el("svg:path", { d: kept.map((p, j) => `${j ? "L" : "M"}${x(p.i)},${y(p[key])}`).join(""), fill: "none", stroke: "var(--series-1)", "stroke-width": 2, "stroke-linejoin": "round" }));
    }
    for (const p of pts) {
      const isKept = p.decision.startsWith("kept") || p.decision === "baseline";
      const g = el("svg:g", { class: "mark" });
      g.append(el("svg:circle", { cx: x(p.i), cy: y(p[key]), r: 12, fill: "transparent" }));
      g.append(el("svg:circle", { cx: x(p.i), cy: y(p[key]), r: 4.5, fill: isKept ? "var(--series-1)" : "var(--surface-1)", stroke: isKept ? "var(--surface-1)" : "var(--muted)", "stroke-width": 2 }));
      hover(g, fmtFull(key === "failures" ? "failures" : "input_tokens", p[key]), [`${p.arm} · ${p.decision}`, p.change.slice(0, 160)]);
      svg.append(g);
      svg.append(el("svg:text", { x: x(p.i), y: H - 6, "text-anchor": "middle" }, p.arm.replace(/^c0?/, "")));
    }
    card.append(svg);
    grid.append(card);
  }
  const details = el("details");
  details.append(el("summary", {}, "Every change, as logged"));
  details.append(table(["#", "Arm", "Failed/run", "Tokens/run", "Peak", "Decision", "Change"],
    D.history.map((h) => [h.iter, h.arm, h.failures.toFixed(3), Math.round(h.input_tokens).toLocaleString("en-US"), Math.round(h.peak_context).toLocaleString("en-US"), h.decision, h.change]), [0, 2, 3, 4]));
  section.append(el("div", { class: "card scroll", style: "margin-top:16px" }, undefined));
  section.lastChild.append(details);
})();
</script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out", type=Path, help="where report.html and runs.csv go")
    parser.add_argument("results", nargs="+", type=Path, help="results.jsonl files")
    parser.add_argument("--history", type=Path, help="the hill-climb log (.hillclimb.tsv)")
    parser.add_argument("--base", help="the arm the others are compared with (default: the first)")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    print(write(args.out, load(args.results), args.history, args.base))


if __name__ == "__main__":
    main()
