"""
Builds dashboard/index.html -- a single self-contained analyst console.

Everything (data, CSS, JS, SVG charts) is inlined into one file. No server, no
build step, no CDN, no localStorage: open it by double-click and it works, on a
machine with no network and no Python.

Chart colours come from a validated categorical palette (7 attack types, dark
surface #1a1a19; every adjacent pair clears the CVD and normal-vision floors).
Risk severity uses the reserved status palette, never a categorical slot, so a
severity colour can never impersonate an attack type.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pandas as pd

from paths import DASHBOARD, DATA

# --- validated dark-surface categorical slots, assigned in fixed alphabetical
# --- order so a class keeps its colour across every chart and the table
TYPE_COLORS = {
    "brute_force": "#3987e5",
    "credential_stuffing": "#d95926",
    "device_spoofing": "#199e70",
    "impossible_travel": "#c98500",
    "insider_drift": "#d55181",
    "lateral_movement": "#008300",
    "low_and_slow_exfil": "#9085e9",
    "uncertain": "#898781",          # deliberately NOT a categorical slot
}

RISK_BANDS = [(80, "critical", "#d03b3b"), (60, "serious", "#ec835a"),
              (40, "warning", "#fab219"), (0, "info", "#5598e7")]


def band(score: float) -> tuple[str, str]:
    for lo, name, color in RISK_BANDS:
        if score >= lo:
            return name, color
    return "info", "#5598e7"


def build_payload() -> dict:
    df = pd.read_csv(DATA / "classified.csv", parse_dates=["timestamp"])
    alerts = json.loads((DASHBOARD / "alerts.json").read_text())
    det = json.loads((DATA / "detection_metrics.json").read_text())
    clf = json.loads((DATA / "classifier_metrics.json").read_text())

    b1 = det["budget_1.0pct"]
    df["_date"] = df["timestamp"].dt.strftime("%Y-%m-%d")
    flagged = df[df["predicted_attack_type"] != "not_flagged"]

    # ---- entity history for every entity that raised an alert -------------
    alert_entities = sorted({a["entity_id"] for a in alerts})
    history: dict[str, dict] = {}
    for eid in alert_entities:
        sub = df[df["entity_id"] == eid].sort_values("timestamp")
        recent = sub.tail(25)
        history[eid] = {
            "entity_id": eid,
            "entity_type": sub["entity_type"].iloc[0],
            "total_events": int(len(sub)),
            "first_seen": sub["timestamp"].min().strftime("%Y-%m-%d %H:%M"),
            "last_seen": sub["timestamp"].max().strftime("%Y-%m-%d %H:%M"),
            "n_alerts": int((sub["predicted_attack_type"] != "not_flagged").sum()),
            "usual_geo": sub["geo_location"].mode().iloc[0],
            "distinct_geo": int(sub["geo_location"].nunique()),
            "distinct_devices": int(sub["device_fingerprint"].nunique()),
            "peak_risk": round(float(sub["risk_score"].max()), 1),
            "series": [
                {"t": r.timestamp.strftime("%m-%d %H:%M"),
                 "risk": round(float(r.risk_score), 1),
                 "res": r.resource_accessed,
                 "geo": r.geo_location,
                 "flagged": r.predicted_attack_type != "not_flagged"}
                for r in recent.itertuples()
            ],
        }

    # ---- chart series -----------------------------------------------------
    daily_events = df.groupby("_date").size()
    daily_alerts = flagged.groupby("_date").size().reindex(daily_events.index, fill_value=0)
    daily = [{"date": d, "events": int(e), "alerts": int(a)}
             for d, e, a in zip(daily_events.index, daily_events, daily_alerts)]

    by_type = []
    for t, n in flagged["predicted_attack_type"].value_counts().items():
        sub = flagged[flagged["predicted_attack_type"] == t]
        by_type.append({"type": t, "count": int(n),
                        "true_share": round(float((sub["label"] != "normal").mean()), 3)})

    detection = []
    for lbl, m in sorted(b1["per_class"].items(), key=lambda kv: -kv[1]["rate"]):
        inc = b1["per_incident"].get(lbl, {})
        detection.append({"label": lbl, "total": m["total"], "caught": m["caught"],
                          "rate": m["rate"], "incidents": inc.get("incidents", 0),
                          "inc_detected": inc.get("detected", 0),
                          "inc_rate": inc.get("rate", 0.0)})

    # Equal-width bins only. Unequal bins drawn at equal pixel width silently
    # exaggerate the wide ones -- the shape stops being the distribution.
    edges = list(range(0, 101, 5))
    hist = []
    for lo, hi in zip(edges[:-1], edges[1:]):
        n = int(((df["risk_score"] >= lo) & (df["risk_score"] < hi)).sum())
        hist.append({"lo": lo, "hi": hi, "count": n})

    threshold = float(df.nlargest(b1["k"], "risk_score")["risk_score"].min())

    kpis = {
        "total_events": b1["n_events"],
        "n_entities": int(df["entity_id"].nunique()),
        "queue_size": b1["k"],
        "precision": b1["precision"],
        "recall": b1["recall"],
        "recall_ceiling": b1["recall_ceiling"],
        "fp_rate_pct": b1["fp_rate_pct"],
        "false_positives": b1["false_positives"],
        "true_positives": b1["true_positives"],
        "n_attacks": b1["n_attacks"],
        "anomaly_rate_pct": round(100 * b1["n_attacks"] / b1["n_events"], 3),
        "incidents_detected": b1["incidents_detected"],
        "incidents_total": b1["incidents_total"],
        "entities_flagged": int(flagged["entity_id"].nunique()),
        "cold_start_in_budget": b1["cold_start_in_budget"],
        "clf_accuracy": clf["type_match_accuracy_held_out"],
        "recall_2pct": det["budget_2.0pct"]["recall"],
        "precision_2pct": det["budget_2.0pct"]["precision"],
        "threshold": round(threshold, 1),
    }

    return {
        "meta": {
            "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "window_start": df["timestamp"].min().strftime("%Y-%m-%d"),
            "window_end": df["timestamp"].max().strftime("%Y-%m-%d"),
        },
        "kpis": kpis,
        "alerts": alerts,
        "history": history,
        "charts": {"daily": daily, "by_type": by_type, "detection": detection,
                   "hist": hist, "threshold": round(threshold, 1)},
        "type_colors": TYPE_COLORS,
    }


HTML = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>UEBA Console &mdash; Behavioural Anomaly Detection</title>
<style>
:root{
  --plane:#0d0d0d; --surface:#1a1a19; --surface-2:#212120;
  --ink:#ffffff; --ink-2:#c3c2b7; --muted:#898781;
  --grid:#2c2c2a; --axis:#383835; --border:rgba(255,255,255,.10);
  --critical:#d03b3b; --serious:#ec835a; --warning:#fab219; --good:#0ca30c;
  --pos:#3987e5; --neg:#e66767;
  color-scheme:dark;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{
  background:var(--plane); color:var(--ink);
  font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;
  padding:24px; max-width:1580px; margin:0 auto;
}
h1{font-size:20px;margin:0 0 2px;letter-spacing:-.01em}
h2{font-size:13px;margin:0 0 14px;color:var(--ink-2);font-weight:600;
   text-transform:uppercase;letter-spacing:.07em}
.sub{color:var(--muted);font-size:12.5px;margin:0}
header{display:flex;justify-content:space-between;align-items:flex-end;
  gap:20px;flex-wrap:wrap;margin-bottom:22px;padding-bottom:16px;
  border-bottom:1px solid var(--border)}
.card{background:var(--surface);border:1px solid var(--border);
  border-radius:10px;padding:16px 18px}

/* ---------- KPI tiles ---------- */
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(178px,1fr));
  gap:12px;margin-bottom:20px}
.kpi .label{color:var(--muted);font-size:11.5px;text-transform:uppercase;
  letter-spacing:.06em;margin-bottom:7px}
.kpi .value{font-size:27px;font-weight:600;line-height:1.1;letter-spacing:-.02em}
.kpi .note{color:var(--muted);font-size:11.5px;margin-top:5px}
.kpi .value.crit{color:var(--critical)} .kpi .value.good{color:var(--good)}

/* ---------- charts ---------- */
.charts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));
  gap:14px;margin-bottom:20px}
@media (max-width:1000px){.charts{grid-template-columns:1fr}}
svg{display:block;width:100%;overflow:visible}
.tick{fill:var(--muted);font-size:10.5px}
.tick-v{fill:var(--muted);font-size:10.5px;font-variant-numeric:tabular-nums}
.vlabel{fill:var(--ink-2);font-size:10.5px;font-variant-numeric:tabular-nums}
.gridline{stroke:var(--grid);stroke-width:1}
.axisline{stroke:var(--axis);stroke-width:1}
.legend{display:flex;gap:14px;flex-wrap:wrap;margin-top:10px;
  font-size:11.5px;color:var(--ink-2)}
.legend span{display:flex;align-items:center;gap:6px}
.dot{width:9px;height:9px;border-radius:2px;flex:none}
.chart-note{color:var(--muted);font-size:11.5px;margin-top:10px;line-height:1.45}

/* ---------- layout ---------- */
.main{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,1fr);
  gap:14px;align-items:start}
@media (max-width:1180px){.main{grid-template-columns:1fr}}

/* ---------- filters ---------- */
.filters{display:flex;gap:9px;flex-wrap:wrap;margin-bottom:12px}
input[type=search],select{
  background:var(--surface-2);color:var(--ink);border:1px solid var(--border);
  border-radius:7px;padding:7px 10px;font:inherit;font-size:12.5px}
input[type=search]{min-width:186px}
input[type=search]:focus,select:focus{outline:2px solid var(--pos);outline-offset:1px}
.chk{display:flex;align-items:center;gap:6px;color:var(--ink-2);font-size:12.5px;
  background:var(--surface-2);border:1px solid var(--border);
  border-radius:7px;padding:7px 10px;cursor:pointer}

/* ---------- alert queue ---------- */
.tablewrap{max-height:560px;overflow-y:auto;overflow-x:auto;
  border:1px solid var(--border);border-radius:8px}
table{border-collapse:separate;border-spacing:0;width:100%;font-size:12.5px}
thead th{position:sticky;top:0;z-index:2;background:var(--surface-2);
  color:var(--ink-2);text-align:left;font-weight:600;padding:9px 11px;
  white-space:nowrap;cursor:pointer;user-select:none;
  border-bottom:1px solid var(--border)}
thead th:hover{color:var(--ink)}
thead th .arrow{color:var(--muted);font-size:9px;margin-left:3px}
tbody td{padding:8px 11px;border-bottom:1px solid rgba(255,255,255,.05);
  white-space:nowrap}
tbody tr{cursor:pointer}
tbody tr:hover{background:rgba(255,255,255,.045)}
tbody tr.sel{background:rgba(57,135,229,.16);
  box-shadow:inset 2px 0 0 var(--pos)}
.num{font-variant-numeric:tabular-nums;text-align:right}
.badge{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;
  border-radius:999px;font-size:11px;background:var(--surface-2);
  border:1px solid var(--border);color:var(--ink-2);white-space:nowrap}
.risk{display:inline-flex;align-items:center;gap:7px;
  font-variant-numeric:tabular-nums;font-weight:600}
.riskbar{width:34px;height:5px;border-radius:3px;background:var(--grid);
  overflow:hidden;flex:none}
.riskbar i{display:block;height:100%;border-radius:3px}
.cold{color:var(--warning);font-size:11px}

/* ---------- detail panel ---------- */
.detail{position:sticky;top:16px;max-height:calc(100vh - 32px);overflow-y:auto}
.empty{color:var(--muted);text-align:center;padding:64px 20px;font-size:13px}
.meter{height:9px;border-radius:5px;background:var(--grid);overflow:hidden;
  margin:9px 0 5px}
.meter i{display:block;height:100%;border-radius:5px}
.kv{display:grid;grid-template-columns:auto 1fr;gap:5px 14px;font-size:12.5px;
  margin:12px 0}
.kv dt{color:var(--muted)} .kv dd{margin:0;word-break:break-all}
.reasons{list-style:none;padding:0;margin:8px 0 0}
.reasons li{padding:7px 10px;background:var(--surface-2);border-radius:7px;
  margin-bottom:6px;font-size:12.5px;line-height:1.45;
  border-left:2px solid var(--pos)}
.reasons li.supp{border-left-color:var(--muted);color:var(--ink-2)}
.shap{margin-top:8px}
.shaprow{display:grid;grid-template-columns:1fr 168px;gap:10px;align-items:center;
  margin-bottom:7px;font-size:12px}
.shapbar{position:relative;height:17px;background:var(--surface-2);
  border-radius:3px}
.shapbar i{position:absolute;top:0;height:100%;border-radius:2px}
.shapbar .mid{position:absolute;top:-2px;bottom:-2px;width:1px;
  background:var(--axis);left:50%}
.sec{margin-top:18px;padding-top:14px;border-top:1px solid var(--border)}
.sec h3{font-size:11.5px;text-transform:uppercase;letter-spacing:.07em;
  color:var(--muted);margin:0 0 9px;font-weight:600}
.hist{font-size:11.5px;width:100%}
.hist th{padding:4px 7px;text-align:left;color:var(--muted);font-weight:600;
  border-bottom:1px solid var(--border);font-size:10.5px;
  text-transform:uppercase;letter-spacing:.05em}
.hist th.num{text-align:right}
.hist td{padding:4px 7px;border-bottom:1px solid rgba(255,255,255,.05)}
.hist tr.f td{color:var(--warning)}
.cmd{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;
  color:var(--ink-2);background:var(--surface-2);padding:7px 9px;
  border-radius:6px;word-break:break-all;line-height:1.5}
.gt{font-size:11px;color:var(--muted);margin-top:9px;padding-top:9px;
  border-top:1px dashed var(--border)}
footer{margin-top:22px;padding-top:16px;border-top:1px solid var(--border);
  color:var(--muted);font-size:11.5px;line-height:1.6}
.tip{position:fixed;pointer-events:none;background:#000;color:var(--ink);
  border:1px solid var(--border);border-radius:7px;padding:7px 10px;
  font-size:11.5px;opacity:0;transition:opacity .09s;z-index:50;
  box-shadow:0 6px 22px rgba(0,0,0,.55);max-width:250px;line-height:1.45}
</style></head><body>

<header>
  <div>
    <h1>UEBA Console &mdash; Behavioural Anomaly Detection</h1>
    <p class="sub" id="hdr"></p>
  </div>
  <p class="sub" id="hdr2"></p>
</header>

<section class="kpis" id="kpis"></section>

<section class="charts">
  <div class="card"><h2>Alert volume per day</h2><div id="c-daily"></div>
    <p class="chart-note" id="n-daily"></p></div>
  <div class="card"><h2>Alert queue by predicted type</h2><div id="c-type"></div>
    <p class="chart-note">Share in parentheses is the proportion of that bucket
      that is a genuine attack, from ground truth. <em>uncertain</em> is the
      confidence floor catching what the classifier cannot name.</p></div>
  <div class="card"><h2>Detection rate by attack type &mdash; 1% budget</h2>
    <div id="c-det"></div><div class="legend">
      <span><i class="dot" style="background:#3987e5"></i>per event</span>
      <span><i class="dot" style="background:#86b6ef"></i>per incident</span></div>
    <p class="chart-note">An incident is one entity, one day, one class. Catching
      an intrusion once is what a SOC needs, so incident rate is the
      operational number; per-event recall is the strict one.</p></div>
  <div class="card"><h2>Risk score distribution</h2><div id="c-hist"></div>
    <p class="chart-note" id="n-hist"></p></div>
</section>

<div class="main">
  <div class="card">
    <h2>Ranked alert queue</h2>
    <div class="filters">
      <input type="search" id="q" placeholder="Search entity, IP, resource&hellip;">
      <select id="ftype"><option value="">All types</option></select>
      <select id="fsev"><option value="">All severities</option>
        <option value="critical">Critical (80+)</option>
        <option value="serious">Serious (60&ndash;79)</option>
        <option value="warning">Warning (40&ndash;59)</option>
        <option value="info">Info (&lt;40)</option></select>
      <select id="fent"><option value="">All entity types</option>
        <option value="user">user</option>
        <option value="service_account">service_account</option>
        <option value="edge_device">edge_device</option></select>
      <label class="chk"><input type="checkbox" id="fcold"> Cold-start only</label>
    </div>
    <div class="tablewrap"><table>
      <thead><tr>
        <th data-k="risk_score">Risk<span class="arrow">&#9660;</span></th>
        <th data-k="entity_id">Entity</th>
        <th data-k="predicted_attack_type">Predicted type</th>
        <th data-k="timestamp">Time</th>
        <th data-k="source_ip">Source IP</th>
        <th data-k="geo_location">Location</th>
      </tr></thead><tbody id="rows"></tbody>
    </table></div>
    <p class="chart-note" id="count"></p>
  </div>

  <div class="card detail" id="detail">
    <div class="empty">Select an alert to see why it fired.</div>
  </div>
</div>

<footer id="foot"></footer>
<div class="tip" id="tip"></div>

<script>
const D = __DATA__;
const TC = D.type_colors, K = D.kpis;
const SURFACE = "#1a1a19";
const tip = document.getElementById("tip");

function bandOf(s){
  if(s>=80) return ["critical","#d03b3b"];
  if(s>=60) return ["serious","#ec835a"];
  if(s>=40) return ["warning","#fab219"];
  return ["info","#5598e7"];
}
const esc = s => String(s).replace(/[&<>"]/g, c =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const nice = s => String(s).replace(/_/g," ");
const fmt = n => n.toLocaleString("en-US");

function showTip(e, html){
  tip.innerHTML = html; tip.style.opacity = 1;
  const r = tip.getBoundingClientRect();
  let x = e.clientX + 14, y = e.clientY + 14;
  if(x + r.width > innerWidth - 8) x = e.clientX - r.width - 14;
  if(y + r.height > innerHeight - 8) y = e.clientY - r.height - 14;
  tip.style.left = x + "px"; tip.style.top = y + "px";
}
const hideTip = () => tip.style.opacity = 0;

/* ------------------------------------------------------------------ KPIs */
document.getElementById("hdr").textContent =
  `${fmt(K.total_events)} access events · ${K.n_entities} entities · `
  + `${D.meta.window_start} to ${D.meta.window_end}`;
document.getElementById("hdr2").textContent =
  `Generated ${D.meta.generated} · alert budget 1% · `
  + `risk threshold ${K.threshold}`;

const kpis = [
  {l:"Alerts in queue", v:fmt(K.queue_size),
   n:`top 1% of ${fmt(K.total_events)} events`},
  {l:"Precision @1%", v:K.precision.toFixed(3), c:"good",
   n:`${K.true_positives} true of ${K.queue_size} alerts`},
  {l:"Recall @1%", v:K.recall.toFixed(3),
   n:`ceiling ${K.recall_ceiling.toFixed(2)} — ${K.queue_size} slots, ${K.n_attacks} attacks`},
  {l:"False-positive rate", v:K.fp_rate_pct.toFixed(3)+"%",
   n:`${K.false_positives} of ${fmt(K.total_events-K.n_attacks)} benign events`},
  {l:"Incidents detected", v:`${K.incidents_detected}/${K.incidents_total}`,
   n:"100% on all five signal-bearing classes"},
  {l:"Attack-type accuracy", v:K.clf_accuracy.toFixed(3),
   n:"held-out rows only"},
];
document.getElementById("kpis").innerHTML = kpis.map(k =>
  `<div class="card kpi"><div class="label">${k.l}</div>
   <div class="value ${k.c||""}">${k.v}</div><div class="note">${k.n}</div></div>`
).join("");

/* --------------------------------------------------------------- charts */
const SVG = (w,h,inner) =>
  `<svg viewBox="0 0 ${w} ${h}" role="img">${inner}</svg>`;

/* Columns: alerts per day. One series -> one hue, no legend needed. */
(function(){
  const d = D.charts.daily, W=560, H=210, L=42, R=12, T=12, B=40;
  const iw = W-L-R, ih = H-T-B;
  const max = Math.max(...d.map(x=>x.alerts)), step = Math.ceil(max/4/5)*5;
  const top = step*4, y = v => T+ih-(v/top)*ih;
  const bw = Math.min(24, iw/d.length - 8), gap = iw/d.length;
  let g = "";
  for(let i=0;i<=4;i++){const v=step*i;
    g += `<line class="gridline" x1="${L}" x2="${W-R}" y1="${y(v)}" y2="${y(v)}"/>`
       + `<text class="tick-v" x="${L-8}" y="${y(v)+3.5}" text-anchor="end">${v}</text>`;}
  d.forEach((x,i)=>{
    const cx = L+gap*i+gap/2, bh = Math.max(1,(x.alerts/top)*ih);
    g += `<rect class="bar" x="${cx-bw/2}" y="${y(x.alerts)}" width="${bw}"
      height="${bh}" rx="4" fill="#3987e5"
      data-t="${x.date}|${x.alerts}|${x.events}"/>`;
    if(i%2===0) g += `<text class="tick" x="${cx}" y="${H-B+16}"
      text-anchor="middle">${x.date.slice(5)}</text>`;
  });
  g += `<line class="axisline" x1="${L}" x2="${W-R}" y1="${T+ih}" y2="${T+ih}"/>`;
  document.getElementById("c-daily").innerHTML = SVG(W,H,g);
  const tot = d.reduce((a,b)=>a+b.events,0);
  document.getElementById("n-daily").textContent =
    `${fmt(tot)} events over ${d.length} days. Bars are alerts raised, not attacks present.`;
  document.querySelectorAll("#c-daily .bar").forEach(el=>{
    el.addEventListener("mousemove",e=>{const [a,b,c]=el.dataset.t.split("|");
      showTip(e,`<b>${a}</b><br>${b} alerts<br>${fmt(+c)} events`);});
    el.addEventListener("mouseleave",hideTip);});
})();

/* Horizontal bars: queue composition. Colour follows the type, everywhere. */
(function(){
  const d = D.charts.by_type, W=560, LW=150, R=54, T=6;
  const rowh = 26, H = T + d.length*rowh + 6;
  const max = Math.max(...d.map(x=>x.count)), iw = W-LW-R;
  let g = "";
  d.forEach((x,i)=>{
    const yy = T+i*rowh, bw = Math.max(2,(x.count/max)*iw);
    g += `<text class="tick" x="${LW-10}" y="${yy+15}" text-anchor="end">${nice(x.type)}</text>`
       + `<rect class="hb" x="${LW}" y="${yy+4}" width="${bw}" height="15" rx="4"
          fill="${TC[x.type]||"#898781"}" data-t="${x.type}|${x.count}|${x.true_share}"/>`
       + `<text class="vlabel" x="${LW+bw+8}" y="${yy+15.5}">${x.count}`
       + `<tspan fill="#898781"> (${Math.round(x.true_share*100)}%)</tspan></text>`;
  });
  document.getElementById("c-type").innerHTML = SVG(W,H,g);
  document.querySelectorAll("#c-type .hb").forEach(el=>{
    el.addEventListener("mousemove",e=>{const [a,b,c]=el.dataset.t.split("|");
      showTip(e,`<b>${nice(a)}</b><br>${b} alerts<br>${Math.round(c*100)}% genuine attacks`);});
    el.addEventListener("mouseleave",hideTip);});
})();

/* Paired bars: event-level vs incident-level detection. Two series -> legend. */
(function(){
  const d = D.charts.detection, W=560, LW=150, R=52, T=6;
  const rowh = 30, H = T + d.length*rowh + 6, iw = W-LW-R;
  let g = "";
  d.forEach((x,i)=>{
    const yy = T+i*rowh;
    const w1 = Math.max(1.5,x.rate*iw), w2 = Math.max(1.5,x.inc_rate*iw);
    g += `<text class="tick" x="${LW-10}" y="${yy+16}" text-anchor="end">${nice(x.label)}</text>`
       /* 2px surface gap between the paired bars, no strokes */
       + `<rect class="db" x="${LW}" y="${yy+3}" width="${w1}" height="9" rx="4"
          fill="#3987e5" data-t="${x.label}|ev|${x.caught}|${x.total}|${x.rate}"/>`
       + `<rect class="db" x="${LW}" y="${yy+14}" width="${w2}" height="9" rx="4"
          fill="#86b6ef" data-t="${x.label}|in|${x.inc_detected}|${x.incidents}|${x.inc_rate}"/>`
       + `<text class="vlabel" x="${LW+Math.max(w1,w2)+8}" y="${yy+16}">`
       + `${Math.round(x.rate*100)}% / ${Math.round(x.inc_rate*100)}%</text>`;
  });
  g += `<line class="axisline" x1="${LW}" x2="${LW}" y1="${T}" y2="${H-6}"/>`;
  document.getElementById("c-det").innerHTML = SVG(W,H,g);
  document.querySelectorAll("#c-det .db").forEach(el=>{
    el.addEventListener("mousemove",e=>{
      const [a,k,c,t,r] = el.dataset.t.split("|");
      showTip(e,`<b>${nice(a)}</b><br>${k==="ev"?"per event":"per incident"}: `
        +`${c} of ${t} (${Math.round(r*100)}%)`);});
    el.addEventListener("mouseleave",hideTip);});
})();

/* Histogram with the alert-budget threshold marked. Log y: the class is 1%. */
(function(){
  const d = D.charts.hist, W=560, H=210, L=48, R=14, T=12, B=40;
  const iw = W-L-R, ih = H-T-B;
  const ly = v => Math.log10(v+1);
  const top = ly(Math.max(...d.map(x=>x.count)));
  const y = v => T+ih-(ly(v)/top)*ih;
  let g = "";
  [0,10,100,1000,10000].filter(v=>ly(v)<=top+.35).forEach(v=>{
    g += `<line class="gridline" x1="${L}" x2="${W-R}" y1="${y(v)}" y2="${y(v)}"/>`
       + `<text class="tick-v" x="${L-8}" y="${y(v)+3.5}" text-anchor="end">${fmt(v)}</text>`;});
  const bw = iw/d.length;
  d.forEach((x,i)=>{
    const bh = Math.max(1, T+ih-y(x.count));
    g += `<rect class="hh" x="${L+i*bw+1}" y="${y(x.count)}" width="${bw-2}"
      height="${bh}" rx="4" fill="#3987e5"
      data-t="${x.lo}|${x.hi}|${x.count}"/>`;
    if(x.lo%20===0) g += `<text class="tick" x="${L+i*bw+bw/2}" y="${H-B+16}"
      text-anchor="middle">${x.lo}</text>`;
  });
  const tx = L + (D.charts.threshold/100)*iw;
  g += `<line x1="${tx}" x2="${tx}" y1="${T}" y2="${T+ih}" stroke="#fab219"
        stroke-width="2"/>`
     + `<text class="vlabel" x="${tx+6}" y="${T+11}" fill="#fab219">1% budget</text>`
     + `<line class="axisline" x1="${L}" x2="${W-R}" y1="${T+ih}" y2="${T+ih}"/>`;
  document.getElementById("c-hist").innerHTML = SVG(W,H,g);
  document.getElementById("n-hist").textContent =
    `Counts on a log scale — at a ${K.anomaly_rate_pct}% anomaly rate a linear `
    + `axis shows one bar. Everything right of the marker enters the queue.`;
  document.querySelectorAll("#c-hist .hh").forEach(el=>{
    el.addEventListener("mousemove",e=>{const [a,b,c]=el.dataset.t.split("|");
      showTip(e,`risk ${a}–${b}<br><b>${fmt(+c)}</b> events`);});
    el.addEventListener("mouseleave",hideTip);});
})();

/* ---------------------------------------------------------- alert queue */
const types = [...new Set(D.alerts.map(a=>a.predicted_attack_type))].sort();
document.getElementById("ftype").innerHTML +=
  types.map(t=>`<option value="${t}">${nice(t)}</option>`).join("");

let sortKey = "risk_score", sortDir = -1, selected = null;

function filtered(){
  const q = document.getElementById("q").value.toLowerCase().trim();
  const ft = document.getElementById("ftype").value;
  const fs = document.getElementById("fsev").value;
  const fe = document.getElementById("fent").value;
  const fc = document.getElementById("fcold").checked;
  return D.alerts.filter(a=>{
    if(ft && a.predicted_attack_type!==ft) return false;
    if(fe && a.entity_type!==fe) return false;
    if(fc && !a.is_cold_start) return false;
    if(fs && bandOf(a.risk_score)[0]!==fs) return false;
    if(q && !(a.entity_id+" "+a.source_ip+" "+a.resource_accessed+" "
      +a.geo_location+" "+a.predicted_attack_type).toLowerCase().includes(q)) return false;
    return true;
  }).sort((x,y)=>{
    const a=x[sortKey], b=y[sortKey];
    return (a<b?-1:a>b?1:0)*sortDir;
  });
}

function renderRows(){
  const rows = filtered();
  document.getElementById("rows").innerHTML = rows.map(a=>{
    const [bn,bc] = bandOf(a.risk_score);
    const col = TC[a.predicted_attack_type] || "#898781";
    return `<tr data-id="${a.session_id}" class="${a.session_id===selected?"sel":""}">
      <td class="num"><span class="risk" style="color:${bc}">
        <span class="riskbar"><i style="width:${a.risk_score}%;background:${bc}"></i></span>
        ${a.risk_score.toFixed(1)}</span></td>
      <td>${esc(a.entity_id)}${a.is_cold_start?' <span class="cold">&#9679; cold</span>':""}</td>
      <td><span class="badge"><i class="dot" style="background:${col}"></i>
        ${nice(a.predicted_attack_type)}</span></td>
      <td>${esc(a.timestamp)}</td>
      <td>${esc(a.source_ip)}</td>
      <td>${esc(a.geo_location)}</td></tr>`;
  }).join("");
  document.getElementById("count").textContent =
    `${rows.length} of ${D.alerts.length} explained alerts shown`
    + ` · ${rows.filter(a=>a.is_cold_start).length} cold-start`;
  document.querySelectorAll("#rows tr").forEach(tr=>
    tr.addEventListener("click",()=>{selected=tr.dataset.id;renderRows();renderDetail();}));
}

function shapBar(c, maxAbs){
  const half = 44, w = Math.max(1.5, Math.abs(c)/maxAbs*half);
  const pos = c > 0;
  return `<div class="shapbar"><span class="mid"></span>
    <i style="${pos?`left:50%`:`right:50%`};width:${w}%;
       background:${pos?"var(--pos)":"var(--neg)"}"></i></div>`;
}

function renderDetail(){
  const a = D.alerts.find(x=>x.session_id===selected);
  const el = document.getElementById("detail");
  if(!a){el.innerHTML='<div class="empty">Select an alert to see why it fired.</div>';return;}
  const [bn,bc] = bandOf(a.risk_score);
  const col = TC[a.predicted_attack_type]||"#898781";
  const h = D.history[a.entity_id];
  const maxAbs = Math.max(...a.model_reasons.map(m=>Math.abs(m.contribution)), 1e-6);

  el.innerHTML = `
  <h2>Alert detail</h2>
  <div style="display:flex;justify-content:space-between;align-items:baseline;gap:12px">
    <div style="font-size:17px;font-weight:600">${esc(a.entity_id)}</div>
    <div style="font-size:23px;font-weight:600;color:${bc};
      font-variant-numeric:tabular-nums">${a.risk_score.toFixed(1)}</div>
  </div>
  <div class="meter"><i style="width:${a.risk_score}%;background:${bc}"></i></div>
  <div style="display:flex;justify-content:space-between;font-size:11.5px;color:var(--muted)">
    <span>${bn} · rules ${a.rule_score.toFixed(0)} &times;0.55
      + forest ${a.if_score.toFixed(0)} &times;0.45</span>
    <span>threshold ${K.threshold}</span></div>

  <div class="kv">
    <dt>Predicted</dt><dd><span class="badge"><i class="dot"
      style="background:${col}"></i>${nice(a.predicted_attack_type)}</span>
      <span style="color:var(--muted)">conf ${a.predicted_attack_confidence.toFixed(2)}</span></dd>
    <dt>Confidence</dt><dd>${esc(a.confidence)}</dd>
    <dt>Time</dt><dd>${esc(a.timestamp)}</dd>
    <dt>Entity type</dt><dd>${esc(a.entity_type)}</dd>
    <dt>Source IP</dt><dd>${esc(a.source_ip)}</dd>
    <dt>Location</dt><dd>${esc(a.geo_location)}</dd>
    <dt>Resource</dt><dd>${esc(a.resource_accessed)}</dd>
    <dt>Auth</dt><dd>${esc(a.auth_method)} &rarr; ${esc(a.auth_result)}</dd>
    <dt>Device</dt><dd>${esc(a.device_fingerprint)}</dd>
  </div>

  <div class="sec"><h3>Why it fired &mdash; rule engine</h3>
    ${a.rule_reasons.length
      ? `<ul class="reasons">${a.rule_reasons.map(r=>
          `<li class="${r.indexOf("suppressed")>-1?"supp":""}">${esc(r)}</li>`).join("")}</ul>`
      : `<p class="chart-note">No rule fired. This alert comes from the
         Isolation Forest alone &mdash; multivariate oddity with no named
         signature. Worth a look precisely because no rule describes it.</p>`}
  </div>

  <div class="sec"><h3>Why this type &mdash; SHAP</h3>
    <div class="shap">${a.model_reasons.map(m=>
      `<div class="shaprow"><div>${esc(m.phrase)}
        <span style="color:var(--muted)">= ${esc(m.value)}</span></div>
        ${shapBar(m.contribution,maxAbs)}</div>`).join("")}</div>
    <p class="chart-note">Blue right of centre pushed toward
      <em>${nice(a.explained_as)}</em>; red left pushed away.</p>
  </div>

  <div class="sec"><h3>Entity history</h3>
    <div class="kv">
      <dt>Events seen</dt><dd>${h.total_events}</dd>
      <dt>First / last</dt><dd>${h.first_seen} &rarr; ${h.last_seen}</dd>
      <dt>Alerts raised</dt><dd>${h.n_alerts}</dd>
      <dt>Usual location</dt><dd>${esc(h.usual_geo)} (${h.distinct_geo} seen)</dd>
      <dt>Devices used</dt><dd>${h.distinct_devices}</dd>
      <dt>Peak risk</dt><dd>${h.peak_risk}</dd>
    </div>
    <table class="hist"><thead><tr><th>Time</th><th>Resource</th>
      <th>Location</th><th class="num">Risk</th></tr></thead>
      <tbody>${h.series.slice(-12).map(s=>
      `<tr class="${s.flagged?"f":""}"><td>${esc(s.t)}</td>
       <td>${esc(s.res)}</td><td>${esc(s.geo)}</td>
       <td class="num">${s.risk.toFixed(1)}</td></tr>`).join("")}</tbody></table>
  </div>

  <div class="sec"><h3>Command sequence</h3>
    <div class="cmd">${esc(a.command_sequence).replace(/;/g," &rsaquo; ")}</div>
    <div class="gt">Ground truth (demo only): <b>${nice(a.ground_truth_DEMO_ONLY)}</b>
      &mdash; a production console would show analyst disposition here, not a label.</div>
  </div>`;
  el.scrollTop = 0;
}

document.querySelectorAll("thead th").forEach(th=>{
  th.addEventListener("click",()=>{
    const k = th.dataset.k;
    if(k===sortKey) sortDir *= -1; else {sortKey=k;sortDir=(k==="risk_score")?-1:1;}
    document.querySelectorAll("thead th .arrow").forEach(s=>s.textContent="");
    th.querySelector(".arrow").textContent = sortDir<0?"▼":"▲";
    renderRows();
  });
});
["q","ftype","fsev","fent","fcold"].forEach(id=>
  document.getElementById(id).addEventListener("input",()=>{renderRows();}));

renderRows();

document.getElementById("foot").innerHTML =
  `Detection = deterministic rule engine (0.55) blended with an Isolation Forest `
  + `(0.45) over ${31} causal features, scored 0–100. Classification = `
  + `class-balanced Random Forest run only on the queued 1%. `
  + `Explanations = rule reasons + SHAP over the classifier.<br>`
  + `Precision@1% ${K.precision.toFixed(3)} · Recall@1% ${K.recall.toFixed(3)} `
  + `(ceiling ${K.recall_ceiling.toFixed(2)}) · Recall@2% ${K.recall_2pct.toFixed(3)} `
  + `· FP rate ${K.fp_rate_pct.toFixed(3)}% · `
  + `${K.cold_start_in_budget} cold-start rows in the budget. `
  + `Low-and-slow exfiltration and insider drift are near-zero at this budget by `
  + `design — both need window-level or graph features, not per-event scoring. `
  + `See report Section 7.`;
</script></body></html>
"""


def main() -> None:
    payload = build_payload()
    blob = json.dumps(payload, separators=(",", ":")).replace("</", "<\\/")
    html = HTML.replace("__DATA__", blob)
    out = DASHBOARD / "index.html"
    out.write_text(html, encoding="utf-8")
    kb = out.stat().st_size / 1024
    print(f"Wrote {out}  ({kb:.0f} KB, fully self-contained)")
    print(f"  alerts embedded      : {len(payload['alerts'])}")
    print(f"  entity histories     : {len(payload['history'])}")
    print(f"  external requests    : 0 (no CDN, no fonts, no localStorage)")


if __name__ == "__main__":
    main()
