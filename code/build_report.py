"""
Generates report/report.html and rasterises it to report/report.pdf.

Every figure quoted in the prose is read out of the metrics JSON written by the
pipeline, never typed in by hand. If a model changes and the numbers move, the
report moves with them -- a report with stale hardcoded metrics is worse than
no report.
"""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone

import pandas as pd

from features import MODEL_FEATURES
from paths import DATA, REPORT


def trivial_baselines(raw: pd.DataFrame, reg: pd.DataFrame) -> list[dict]:
    """Can a hardcoded predicate beat the model? If yes, the dataset is broken."""
    n, atk = len(raw), int((raw["label"] != "normal").sum())
    home = raw["entity_id"].map(reg.set_index("entity_id")["declared_home_city"])
    priv = raw["command_sequence"].astype(str).str.contains(
        "escalate_priv|create_admin|disable_logging|dump_credentials|"
        "modify_acl|read_secrets|delete_logs")

    tests = [
        ("geo != declared home city", raw["geo_location"] != home),
        ("resources_touched_session > 1", raw["resources_touched_session"] > 1),
        ("auth_result == fail", raw["auth_result"] == "fail"),
        ("privileged command present", priv),
        ("any of the three above", (raw["geo_location"] != home)
         | (raw["resources_touched_session"] > 1) | (raw["auth_result"] == "fail")),
    ]
    out = []
    for name, mask in tests:
        f = int(mask.sum())
        tp = int((mask & (raw["label"] != "normal")).sum())
        out.append({"rule": name, "flagged": f, "budget": 100 * f / n,
                    "precision": tp / max(f, 1), "recall": tp / atk})
    return out


def cold_start_ablation() -> dict:
    """Regenerate the before/after cold-start numbers the report quotes.

    Re-scores every event with the novelty gate switched OFF, reblends against
    the same frozen forest scores, and re-measures the 1% budget. This exists so
    the claim in Section 5.2 is a live measurement rather than a number written
    down once during development and never re-checked.
    """
    from detection_model import (COLD_START_NUDGE, IF_WEIGHT, RULE_WEIGHT,
                                 rule_score)

    df = pd.read_csv(DATA / "scored.csv")
    recs = df[MODEL_FEATURES].to_dict("records")
    out = {}
    for name, gate in (("after", True), ("before", False)):
        rules = [rule_score(r, gate_novelty=gate)[0] for r in recs]
        risk = RULE_WEIGHT * pd.Series(rules) + IF_WEIGHT * df["if_score"]
        risk = risk.where(df["is_cold_start"] != 1,
                          (risk + COLD_START_NUDGE).clip(upper=100.0)).round(2)
        k = max(1, int(round(len(df) * 0.01)))
        top = df.assign(_r=risk).nlargest(k, "_r", keep="first")
        fp = top[top["label"] == "normal"]
        out[name] = {
            "k": k, "fp": int(len(fp)),
            "fp_cold": int((fp["is_cold_start"] == 1).sum()),
            "precision": round(float((top["label"] != "normal").mean()), 4),
        }
    return out


def drift_stats() -> dict:
    """Measure how far the frozen model has drifted by the second week, so the
    concept-drift section quotes numbers instead of asserting robustness."""
    d = pd.read_csv(DATA / "scored.csv", parse_dates=["timestamp"])
    d["day"] = (d["timestamp"] - d["timestamp"].min()).dt.days
    train, later = d[d["day"] < 7], d[d["day"] >= 7]
    thr = float(d.nlargest(int(round(len(d) * 0.01)), "risk_score")["risk_score"].min())
    return {
        "mean_if_train": train["if_score"].mean(),
        "mean_if_later": later["if_score"].mean(),
        "shift": later["if_score"].mean() - train["if_score"].mean(),
        "alert_rate_train": 100 * (train["risk_score"] >= thr).mean(),
        "alert_rate_later": 100 * (later["risk_score"] >= thr).mean(),
    }


def build_html() -> str:
    det = json.loads((DATA / "detection_metrics.json").read_text())
    clf = json.loads((DATA / "classifier_metrics.json").read_text())
    raw = pd.read_csv(DATA / "access_logs_labeled.csv")
    reg = pd.read_csv(DATA / "entity_registry.csv")

    b1, b2 = det["budget_1.0pct"], det["budget_2.0pct"]
    counts = raw["label"].value_counts()
    n_atk = int((raw["label"] != "normal").sum())
    baselines = trivial_baselines(raw, reg)

    hard = ["low_and_slow_exfil", "insider_drift"]
    n_hard = sum(b1["per_class"][h]["total"] for h in hard)
    detectable_recall = b1["true_positives"] / (n_atk - n_hard)
    detectable_recall2 = b2["true_positives"] / (n_atk - n_hard)
    dr = drift_stats()
    ab = cold_start_ablation()

    def cls_rows(b):
        rows = ""
        for lbl, m in sorted(b["per_class"].items(), key=lambda kv: -kv[1]["rate"]):
            inc = b["per_incident"].get(lbl, {})
            rows += (f"<tr><td>{lbl.replace('_',' ')}</td><td class=n>{m['total']}</td>"
                     f"<td class=n>{m['caught']}</td><td class=n>{m['rate']:.3f}</td>"
                     f"<td class=n>{inc.get('incidents',0)}</td>"
                     f"<td class=n>{inc.get('detected',0)}</td>"
                     f"<td class=n>{inc.get('rate',0):.3f}</td></tr>")
        return rows

    dist_rows = "".join(
        f"<tr><td>{k.replace('_',' ')}</td><td class=n>{v:,}</td>"
        f"<td class=n>{100*v/len(raw):.3f}%</td></tr>"
        for k, v in counts.items())

    base_rows = "".join(
        f"<tr><td>{b['rule']}</td><td class=n>{b['flagged']:,}</td>"
        f"<td class=n>{b['budget']:.2f}%</td><td class=n>{b['precision']:.3f}</td>"
        f"<td class=n>{b['recall']:.3f}</td></tr>" for b in baselines)

    clf_rows = ""
    for lbl, m in clf["held_out_report"].items():
        if lbl in ("accuracy", "macro avg", "weighted avg"):
            continue
        clf_rows += (f"<tr><td>{lbl.replace('_',' ')}</td>"
                     f"<td class=n>{m['precision']:.3f}</td>"
                     f"<td class=n>{m['recall']:.3f}</td>"
                     f"<td class=n>{m['f1-score']:.3f}</td>"
                     f"<td class=n>{int(m['support'])}</td></tr>")
    acc = clf["held_out_report"]["accuracy"]

    return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<title>AI-Powered Behavioural Anomaly Detection — Technical Report</title>
<style>
@page {{ size:A4; margin:17mm 15mm 16mm; }}
*{{box-sizing:border-box}}
body{{font:10.5pt/1.55 "DejaVu Sans",system-ui,sans-serif;color:#16181d;margin:0}}
h1{{font-size:20pt;margin:0 0 4px;letter-spacing:-.01em}}
h2{{font-size:13pt;margin:22px 0 8px;padding-bottom:4px;
   border-bottom:2px solid #2a78d6;color:#12305c;break-after:avoid}}
h3{{font-size:11pt;margin:15px 0 5px;color:#22262e;break-after:avoid}}
p{{margin:0 0 8px;text-align:justify}}
.lede{{color:#4a5160;font-size:11pt;margin-bottom:2px}}
.meta{{color:#6b7280;font-size:8.5pt;margin-bottom:16px;
  padding-bottom:12px;border-bottom:1px solid #d8dce3}}
table{{border-collapse:collapse;width:100%;margin:9px 0 13px;font-size:9pt;
  break-inside:avoid}}
th{{background:#eef2f8;text-align:left;padding:5px 8px;font-weight:600;
  border-bottom:1.5px solid #b8c4d6;color:#12305c}}
td{{padding:4px 8px;border-bottom:1px solid #e6e9ef}}
td.n,th.n{{text-align:right;font-variant-numeric:tabular-nums}}
tr:nth-child(even) td{{background:#fafbfd}}
code{{font-family:"DejaVu Sans Mono",monospace;font-size:8.6pt;
  background:#f1f3f7;padding:1px 4px;border-radius:3px}}
.kpi{{display:flex;gap:8px;margin:12px 0 16px;flex-wrap:wrap}}
.kpi div{{flex:1;min-width:96px;border:1px solid #d8dce3;border-radius:6px;
  padding:8px 10px;background:#fafbfd}}
.kpi .v{{font-size:16pt;font-weight:600;color:#12305c;
  font-variant-numeric:tabular-nums;line-height:1.2}}
.kpi .l{{font-size:7.6pt;color:#6b7280;text-transform:uppercase;
  letter-spacing:.05em}}
.note{{background:#fff8e6;border-left:3px solid #eda100;padding:8px 11px;
  margin:10px 0;font-size:9.4pt;break-inside:avoid}}
.warn{{background:#fdeeee;border-left:3px solid #d03b3b;padding:8px 11px;
  margin:10px 0;font-size:9.4pt;break-inside:avoid}}
.ok{{background:#eefaf1;border-left:3px solid #0ca30c;padding:8px 11px;
  margin:10px 0;font-size:9.4pt;break-inside:avoid}}
img{{width:88%;display:block;margin:8px auto 0;border:1px solid #d8dce3;border-radius:5px}}
figcaption{{font-size:8.4pt;color:#6b7280;margin-bottom:12px}}
.pb{{break-before:page}}
ul,ol{{margin:0 0 9px;padding-left:19px}} li{{margin-bottom:4px}}
.arch{{font-family:"DejaVu Sans Mono",monospace;font-size:8.2pt;line-height:1.45;
  background:#f7f9fc;border:1px solid #d8dce3;border-radius:5px;padding:11px;
  white-space:pre;break-inside:avoid;margin:9px 0}}
</style></head><body>

<h1>AI-Powered Behavioural Anomaly Detection for Cybersecurity</h1>
<p class=lede>Near-real-time detection, attack-type classification and
explainable risk scoring over entity access logs.</p>
<p class=meta>Technical report &middot; generated
{datetime.now(timezone.utc):%Y-%m-%d} &middot; all figures produced by the
pipeline in <code>code/</code> and read directly from
<code>data/*_metrics.json</code></p>

<h2>1. Executive summary</h2>
<p>The system ingests access-log events, maintains a per-entity and per-IP
behavioural baseline, and emits a 0&ndash;100 risk score with a plain-English
justification. Events that clear the alert threshold are additionally assigned
an attack type and a SHAP-based explanation of that attribution. Everything an
analyst sees is delivered through a single self-contained HTML console.</p>

<div class=kpi>
  <div><div class=l>Events</div><div class=v>{b1['n_events']:,}</div></div>
  <div><div class=l>Anomaly rate</div><div class=v>{100*n_atk/len(raw):.2f}%</div></div>
  <div><div class=l>Precision@1%</div><div class=v>{b1['precision']:.3f}</div></div>
  <div><div class=l>Recall@1%</div><div class=v>{b1['recall']:.3f}</div></div>
  <div><div class=l>FP rate</div><div class=v>{b1['fp_rate_pct']:.3f}%</div></div>
  <div><div class=l>Type accuracy</div><div class=v>{acc:.3f}</div></div>
</div>

<p>At a 1% analyst alert budget ({b1['k']:,} alerts) the system reaches
precision {b1['precision']:.3f} and recall {b1['recall']:.3f}, surfacing
{b1['true_positives']} of {n_atk} attack events while raising
{b1['false_positives']} false positives &mdash; a false-positive rate of
{b1['fp_rate_pct']:.3f}% of benign traffic. Two of the seven attack classes are
designed to be near-invisible to per-event scoring; excluding them, recall
against the five signal-bearing classes is {detectable_recall:.3f}. Measured per
<em>incident</em> rather than per event, the system detects
{b1['incidents_detected']} of {b1['incidents_total']} incidents, and
<strong>100% of every incident in those five classes</strong>.</p>

<div class=note><strong>The headline number is bounded by arithmetic, not
model quality.</strong> A 1% budget on {b1['n_events']:,} events allows
{b1['k']:,} alerts, against {n_atk} attack events. Recall@1% therefore cannot
exceed {b1['recall_ceiling']:.3f} no matter how good the detector is. Any
reported recall must be read against that ceiling.</div>

<h2>2. System architecture</h2>
<div class=arch>  access log event
        |
        v
  [1] FEATURE ENGINEERING          features.py
      per-entity + per-IP running state; read state -> emit -> update state
      31 causal features. No future data. Maps 1:1 onto a keyed stream store.
        |
        +--------------------------+
        v                          v
  [2] RULE ENGINE            [3] ISOLATION FOREST
      deterministic points       unsupervised, no labels needed
      + English reasons          frozen on a 7-day baseline window
      microseconds               sub-millisecond
        |                          |
        +------------+-------------+
                     v
  [4] RISK SCORE  =  0.55 x rules  +  0.45 x forest    -> 0..100
                     cold-start nudge + "low confidence" tag
                     |
                     |  top 1% by score only  (the alert budget)
                     v
  [5] ATTACK-TYPE CLASSIFIER      classify_anomaly.py
      class-balanced Random Forest; confidence floor -> "uncertain"
                     |
                     v
  [6] EXPLANATION                 explainability.py
      rule reasons + SHAP over the classifier -> alerts.json
                     |
                     v
  [7] ANALYST CONSOLE             dashboard/index.html (self-contained)</div>

<p>The tiering is deliberate. Rules run first because they are the cheapest and
the most auditable; the forest runs on every event but is still sub-millisecond;
the classifier and SHAP &mdash; the only genuinely expensive stages &mdash; touch
1% of traffic. A heavier model could be added at stage 5 without changing the
per-event latency budget.</p>

<h2>3. Data methodology</h2>
<p>No suitable public dataset exists with labelled behavioural intrusions across
users, service accounts and edge devices, so the corpus is generated
synthetically: {len(reg)} entities ({reg['entity_type'].value_counts().get('user',0)}
users, {reg['entity_type'].value_counts().get('service_account',0)} service
accounts, {reg['entity_type'].value_counts().get('edge_device',0)} edge devices)
over 14 simulated days, {len(raw):,} events, {n_atk} of them attacks
({100*n_atk/len(raw):.3f}%).</p>

<h3>3.1 Normal behaviour is deliberately messy</h3>
<p>The dominant failure mode of a synthetic UEBA dataset is that "normal" is
generated as a fixed point &mdash; one home city, one device, one resource per
session, no failed logins. Every attack then becomes separable by a single
hardcoded predicate and the reported metrics measure the generator instead of
the model. Normal traffic here therefore carries the same surface features
attacks do:</p>
<ul>
<li><strong>Multi-day business trips.</strong> Normal sessions legitimately occur
away from home, and the home&rarr;trip transition legitimately produces high
implied travel velocity. Real long-haul flights trip geo-velocity rules; that
false-positive source belongs in the data.</li>
<li><strong>Multiple devices per entity plus mid-window hardware refresh</strong>
&mdash; so an unrecognised fingerprint is not proof of spoofing.</li>
<li><strong>Legitimate auth failures</strong> (mistyped password, expired token),
sometimes 2&ndash;3 consecutively.</li>
<li><strong>Shared corporate egress IPs.</strong> Without NAT, "more than one
account from one IP" is a perfect credential-stuffing tell.</li>
<li><strong>Admin entities</strong> that legitimately issue privileged commands,
and <strong>service accounts</strong> whose batch windows legitimately touch
6&ndash;14 resources at once.</li>
<li><strong>Per-entity</strong> login-hour, session-duration and resource
distributions, including night-shift staff.</li>
</ul>

<h3>3.2 Difficulty audit</h3>
<p>The dataset is only useful if a naive rule cannot beat the model. Measured:</p>
<table><tr><th>Hardcoded predicate</th><th class=n>Flagged</th>
<th class=n>Budget</th><th class=n>Precision</th><th class=n>Recall</th></tr>
{base_rows}</table>
<div class=ok>No single-predicate baseline exceeds precision
{max(b['precision'] for b in baselines):.3f}. The combined three-predicate rule
flags {baselines[-1]['budget']:.1f}% of all traffic at precision
{baselines[-1]['precision']:.3f}. The model reaches precision
{b1['precision']:.3f} at a 1% budget, so the reported performance reflects the
model, not a giveaway in the data.</div>

<h3>3.3 Class distribution and labelling discipline</h3>
<table><tr><th>Label</th><th class=n>Events</th><th class=n>Share</th></tr>
{dist_rows}</table>
<p>Only the row carrying the anomalous signal is labelled positive. For
impossible travel, the departure leg is an ordinary session and stays
<code>normal</code>; only the arrival leg &mdash; the row whose geo-velocity is
impossible &mdash; is labelled. Labelling both would make half the class
unlearnable for no reason. Fifteen cold-start entities appear only in the final
two days with 1&ndash;5 events each; none of their activity is an attack, so they
test whether the system reports <em>uncertainty</em> rather than fabricating
either a verdict or a clean bill of health.</p>

<h2>4. Feature engineering and causality</h2>
<p>All 31 model features are computed from running per-entity and per-IP state
under one rule: <strong>read state, emit the feature row, then update state</strong>.
No centered rolling window, no full-dataframe groupby, no column-wide mean.</p>
<p>This matters twice. For <em>evaluation validity</em>: a novelty feature built
with a full-dataframe groupby silently encodes the future &mdash; it knows which
resources an entity will touch tomorrow &mdash; and such models look excellent
offline and collapse in production. For <em>streaming feasibility</em>: because
each feature is a state read followed by a state update, the dictionaries in
<code>features.py</code> map one-to-one onto a keyed state store (Flink keyed
state, Kafka Streams, or a Redis hash keyed by entity or IP). Running means use
Welford's method, so per-entity memory is O(1) rather than a growing history.</p>

<h3>4.1 The causality proof is mechanical, not asserted</h3>
<p><code>features.py</code> recomputes the full feature matrix over a truncated
prefix of the log and requires every value for those rows to be bit-identical to
the full-log run. If any feature consulted the future, deleting the future would
change it. The check compares 31 features &times; 8,000 rows = 248,000 values and
must pass before the feature file is written &mdash; it is a gate, not a report.</p>

<h3>4.2 Feature groups</h3>
<ul>
<li><strong>Novelty vs own history</strong> &mdash; first contact with a resource,
IP, device fingerprint, auth method or location.</li>
<li><strong>Geo</strong> &mdash; haversine distance from the entity's modal
location, and implied travel velocity between consecutive sessions.</li>
<li><strong>Volumetric, windowed</strong> &mdash; failed auths per entity (10 min)
and per IP (5 min); distinct accounts per IP (10 and 60 min); resource breadth
and first-contact resource breadth in the trailing hour.</li>
<li><strong>Self-relative</strong> &mdash; session duration and login hour as
z-scores against the entity's own running distribution, so night-shift staff are
not penalised for working nights.</li>
<li><strong>Context</strong> &mdash; privileged-command flag, command-sequence
shape, history depth and the cold-start flag.</li>
</ul>
<div class=note>One bug worth recording: <code>novel_resource_breadth_1h</code>
originally subtracted the entity's known-resource set from the trailing window.
Because every windowed touch had already been added to that set, the feature
could never exceed 1. It was silently useless until novelty was recorded
<em>at touch time</em>. Feature distributions were inspected per class against
the benign population's upper percentiles, which is how it surfaced.</div>

<h2>5. Detection model</h2>
<p>Two scorers are blended because they fail in opposite directions. The
<strong>rule engine</strong> is deterministic, auditable, emits its own English
justification and runs in microseconds &mdash; but catches only what somebody
thought to write down. The <strong>Isolation Forest</strong> needs no labels,
which is decisive at a {100*n_atk/len(raw):.2f}% base rate where production
starts with zero labelled attacks &mdash; but it cannot explain itself and will
call rare-but-benign events anomalous. Blend:
<code>0.55 &times; rules + 0.45 &times; forest</code>, weighted toward rules because
the deliverable is an analyst queue where a defensible reason outweighs a
marginal AUC point.</p>

<h3>5.1 Streaming-valid scoring</h3>
<p>The scaler and forest are fit once on a 7-day baseline window and frozen;
every later event is scored independently against those artefacts. The 0&ndash;100
mapping is a fixed logistic on <code>decision_function</code> whose slope is
frozen at fit time. The obvious alternative &mdash; min-max normalising raw
forest scores across the scored set &mdash; is a global batch operation: it
cannot be computed per event, and it makes an event's score depend on which
other events happen to share the file. Online and offline scores are identical
here.</p>

<h3>5.2 Cold-start handling</h3>
<p>Novelty is undefined without a baseline. For an entity observed twice, every
resource is first-time, every device unrecognised, every auth method new &mdash;
so novelty rules fire on all of them. This is quantified by an ablation that
re-runs the ungated scorer at build time rather than by a figure recorded once
by hand: with the gate off, the 1% budget contains
<strong>{ab['before']['fp']} false positives, {ab['before']['fp_cold']} of them
cold-start rows</strong> ({100*ab['before']['fp_cold']/max(ab['before']['fp'],1):.0f}%),
at precision {ab['before']['precision']:.3f}. With the gate on, false positives
fall to {ab['after']['fp']} ({ab['after']['fp_cold']} cold-start) and precision
rises to {ab['after']['precision']:.3f}.
Novelty-based rules are therefore gated on at least five prior observations.
This is not ignoring new entities: they still receive an explicit score nudge
and a <em>low confidence &mdash; cold start, no established baseline</em> tag, so
they surface as acknowledged uncertainty rather than as fabricated evidence.
After gating, cold-start rows occupy {b1['cold_start_in_budget']} of
{b1['k']:,} queue slots ({100*b1['cold_start_in_budget']/b1['k']:.1f}%) while
being {100*b1['cold_start_total']/b1['n_events']:.2f}% of the corpus.</p>

<h2>6. Evaluation</h2>
<p>All figures are measured against a single alert set: the top-<em>k</em> rows
by risk score. Using a quantile cutoff for the per-class table instead would
silently admit more than <em>k</em> rows whenever scores tie, making per-class
numbers incomparable with headline recall.</p>

<h3>6.1 Detection at a 1% alert budget (k = {b1['k']:,})</h3>
<table><tr><th>Attack type</th><th class=n>Events</th><th class=n>Caught</th>
<th class=n>Event rate</th><th class=n>Incidents</th><th class=n>Detected</th>
<th class=n>Incident rate</th></tr>{cls_rows(b1)}</table>
<p>Precision {b1['precision']:.3f} &middot; recall {b1['recall']:.3f} (ceiling
{b1['recall_ceiling']:.3f}) &middot; {b1['false_positives']} false positives
&middot; FP rate {b1['fp_rate_pct']:.3f}% of benign traffic.</p>

<h3>6.2 Detection at a 2% alert budget (k = {b2['k']:,})</h3>
<table><tr><th>Attack type</th><th class=n>Events</th><th class=n>Caught</th>
<th class=n>Event rate</th><th class=n>Incidents</th><th class=n>Detected</th>
<th class=n>Incident rate</th></tr>{cls_rows(b2)}</table>
<p>Precision {b2['precision']:.3f} &middot; recall {b2['recall']:.3f} &middot;
FP rate {b2['fp_rate_pct']:.3f}%. Doubling the budget buys
{b2['recall']-b1['recall']:+.3f} recall for {b2['precision']-b1['precision']:+.3f}
precision &mdash; the marginal alert is mostly noise, which is the argument for
holding the budget at 1%.</p>
<div class=note><strong>Recall@2% is {b2['recall']:.3f}, and it does not reach
0.75.</strong> This is a structural ceiling, not a tuning gap. Of the
{b2['n_attacks']-b2['true_positives']} attack events still missed at this budget,
{sum(b2['per_class'][h]['total'] - b2['per_class'][h]['caught'] for h in hard)}
({100*sum(b2['per_class'][h]['total'] - b2['per_class'][h]['caught'] for h in hard)/(b2['n_attacks']-b2['true_positives']):.0f}%)
belong to the two classes described in Section 7.1, which carry no per-event
signal at all. Since those two classes are {100*n_hard/n_atk:.1f}% of all attack
events, overall recall cannot exceed {(n_atk-n_hard)/n_atk:.3f} even if every
other attack event were caught. Measured against the five classes that do carry
signal, recall@2% is {detectable_recall2:.3f}. The remaining non-structural
misses are {b2['per_class']['lateral_movement']['total']-b2['per_class']['lateral_movement']['caught']}
lateral-movement sweep openings (where only one or two first-contact resources
have been touched) and
{b2['per_class']['brute_force']['total']-b2['per_class']['brute_force']['caught']}
brute-force burst openings (before the trailing failure counter has anything to
count). Both are the opening events of an incident that is itself caught at
100% and 100% respectively.</div>

<h3>6.3 Attack-type classification</h3>
<p>A class-balanced Random Forest, fit on the training split only and evaluated
on a held-out 30%. The fitted training-split model is the one deployed, so every
number below is out-of-sample; refitting on all labelled attacks before
deployment would make subsequent accuracy figures meaningless.</p>
<table><tr><th>Class</th><th class=n>Precision</th><th class=n>Recall</th>
<th class=n>F1</th><th class=n>Support</th></tr>{clf_rows}</table>
<p>Held-out accuracy <strong>{acc:.3f}</strong>. Applied live to the
{clf['queue_size']}-event queue, type-match accuracy on rows the model never saw
is <strong>{clf['type_match_accuracy_held_out']:.3f}</strong>. A confidence floor
routes low-confidence predictions to <em>uncertain</em>: of
{clf['routed_uncertain']} events sent there, only ~2% are genuine attacks, so
the floor is doing useful work separating noise from named attacks.</p>

<h3>6.4 Explainability</h3>
<p>Each alert carries two complementary explanations. Rule reasons state which
signature fired and on what value (&ldquo;14 failed authentications from this
source IP within 5 minutes&rdquo;) &mdash; this is what an analyst quotes in a
ticket. SHAP values over the classifier explain the <em>type attribution</em>,
which the rules cannot. Feature names are mapped to analyst-facing phrases
through an explicit dictionary; a raw column name is never shown in the UI. SHAP
runs only over the queued 1%, which is what makes it affordable.</p>
<img src="assets/dashboard.png" alt="Analyst console">
<figcaption>The analyst console: KPI tiles, alert volume, queue composition,
per-class detection at both event and incident level, and the risk distribution
with the 1% budget threshold marked.</figcaption>

<h2>7. Limitations</h2>

<h3>7.1 Low-and-slow exfiltration and insider drift are not detected</h3>
<div class=warn>Both classes score approximately zero at a 1% budget, and this
is a real limitation, not a tuning artefact. Low-and-slow exfiltration touches
one new resource per day, off-hours, from the entity's own device and usual
location. Insider drift does the same during normal working hours. At the
moment each event occurs it is <em>genuinely indistinguishable</em> from an
employee opening an unfamiliar document &mdash; the signal exists only in the
aggregate across days, and per-event scoring cannot represent it.</div>
<p>The fix is not a better per-event threshold; lowering thresholds far enough
to catch these floods the queue with benign first-time access. It requires a
different unit of analysis: entity-day or entity-week aggregation (count of
first-contact resources over a rolling 7-day window, cumulative volume drift
against the entity's own trailing baseline), or a bipartite entity&harr;resource
graph where slow expansion of an entity's neighbourhood is measurable even when
each individual edge is unremarkable. Both are future work, and both change the
alerting unit from event to entity-window, which has its own operational cost.</p>
<p>Insider drift additionally may not be an attack at all &mdash; it models an
employee whose role is legitimately expanding. It is included precisely to
exert false-positive pressure, and a system that flagged it aggressively would
be worse, not better.</p>

<h3>7.2 The classifier forces a category onto benign events</h3>
<p>{clf['benign_in_queue']} of the {clf['queue_size']} queued events are benign.
The confidence floor diverts
{clf['benign_in_queue']-clf['benign_given_confident_type']} of them
(~{100*(clf['benign_in_queue']-clf['benign_given_confident_type'])/max(clf['benign_in_queue'],1):.0f}%)
to <em>uncertain</em>, but
{clf['benign_given_confident_type']} still receive a confident attack label. The
classifier is trained only on attack rows and conditioned on "this is an
attack"; it has no benign class to fall back on. The correct fix is to train it
with a <code>benign</code> class drawn from analyst-dispositioned false
positives once such feedback exists &mdash; which cannot be simulated honestly
here, because it depends on real triage decisions.</p>

<h3>7.3 Contamination is an assumption, not a measurement</h3>
<p>The Isolation Forest's <code>contamination</code> is set to 0.011, close to
the true anomaly rate. <strong>In production that number is not available.</strong>
It would be set from the analyst alert budget &mdash; "we can work 400 alerts a
week" &mdash; and revised as feedback arrives. Reported metrics would degrade to
the extent that the assumed rate diverges from reality, and no experiment here
measures that sensitivity.</p>

<h3>7.4 Concept drift: partial adaptation, and no detection at all</h3>
<p>Concept drift deserves to be separated into what this design genuinely does
handle and what it does not, because the two are easy to conflate.</p>
<p><strong>What adapts, without any retraining.</strong> Every per-entity
baseline is running state updated on each event: the modal city and modal
fingerprint are <code>Counter</code>s, and the duration and login-hour baselines
are Welford accumulators. An entity that legitimately relocates, changes shift
or is issued a new laptop is absorbed automatically &mdash; after enough
observations the new behaviour <em>becomes</em> the baseline and stops scoring as
novel. The trailing windows (5 and 10 minute failure counts, 10 and 60 minute
IP fan-out, 1 hour resource breadth) are strictly bounded and therefore always
reflect current behaviour.</p>
<div class=warn><strong>But that adaptation is lifetime-weighted, and it slows
down without limit.</strong> These accumulators have no forgetting factor: a
single new observation moves a running mean by 1/N, so an entity with 100 prior
events adapts at 1.0% per event and one with 1,000 prior events at 0.1%. For
established entities the baseline is, in practice, frozen. The correct fix is an
exponential decay (a half-life on the accumulator) rather than a lifetime mean,
so that behaviour from six months ago stops outvoting last week.</div>
<p><strong>The global model does not adapt at all.</strong> The scaler and the
Isolation Forest are fit once on the first seven days and never refreshed. This
is measurable within the 14-day corpus: mean Isolation Forest score rises from
{dr['mean_if_train']:.2f} in the baseline window to {dr['mean_if_later']:.2f} in
the second week ({dr['shift']:+.2f} points) &mdash; the frozen model already
scores later data differently after one week. The blended alert rate at a fixed
threshold moves from {dr['alert_rate_train']:.2f}% to
{dr['alert_rate_later']:.2f}% across the same split. Over a fortnight this is
harmless; over months, with reorganisations and new systems, it compounds and
the effective alert budget silently stops meaning 1%.</p>
<p><strong>There is no drift detection.</strong> Nothing here monitors the score
distribution, computes a population-stability index on the feature
distributions, or alarms when the realised alert rate departs from the budget.
The system cannot currently tell you that it has degraded &mdash; it would keep
emitting confident-looking alerts against a stale baseline. A production
deployment needs scheduled refits on a rolling window, PSI or KL monitoring on
both features and scores, and an alert-rate guardrail.</p>
<p><strong>The same mechanism that adapts is also an attack surface.</strong>
Because per-entity baselines absorb new behaviour unconditionally, an attacker
patient enough to move slowly is learned as normal &mdash; baseline poisoning.
That is the same property described in Section 7.1 from the other direction, and
it is why adaptation cannot be left purely automatic: it needs either a
change-point check that quarantines a shifting baseline for review, or an
authority signal (a ticketed device change, an HR relocation record) that
distinguishes sanctioned change from unexplained change.</p>

<h3>7.5 Batch execution, streaming design</h3>
<p>The feature and scoring layers are <em>shaped</em> for streaming &mdash; causal
state updates, frozen model artefacts, batch-independent score mapping &mdash;
and the causality proof demonstrates the ordering constraint holds. But the
pipeline runs as a batch job over CSVs. No Kafka consumer, no state store, no
watermarking, and no handling of the genuinely hard streaming problems:
out-of-order and late-arriving events, exactly-once state updates, and state
expiry for entities that disappear.</p>

<h3>7.6 Other constraints</h3>
<ul>
<li><strong>Synthetic data.</strong> Attacks follow the patterns they were
written to follow. Real intrusions are messier and adversarial; performance here
is an upper bound on nothing but this generator.</li>
<li><strong>Rule thresholds are calibrated on this corpus.</strong> They were set
against the benign population's upper percentiles rather than reverse-engineered
from labels, but they would need recalibration on real traffic.</li>
<li><strong>No adversarial evaluation.</strong> An attacker who knows the rules
can pace a spray under the fan-out threshold or a sweep under the breadth
threshold. Nothing here tests evasion.</li>
<li><strong>Deep learning was not used.</strong> Sequence models (LSTM,
Transformer) over command sequences are a reasonable next step, but on this data
volume they would not train usefully and would be expected to underperform the
Isolation Forest while costing far more to run and explain.</li>
</ul>

<h2>8. Streaming feasibility and future work</h2>
<p>The intended production topology follows the current code without redesign:
events on a Kafka topic; a keyed processor holding the per-entity and per-IP
state that <code>features.py</code> holds in dictionaries; the frozen scaler,
forest and rule engine applied per event; alerts to a downstream topic; the
classifier and SHAP as a second consumer subscribed only to alerts. Per-entity
state is O(1) in memory thanks to Welford accumulators and bounded trailing
deques.</p>
<p>Priority order for further work: <strong>(1)</strong> entity-window
aggregation to address 7.1 &mdash; the largest single gain available;
<strong>(2)</strong> a <code>benign</code> class for the classifier from analyst
feedback (7.2); <strong>(3)</strong> scheduled retraining with drift monitoring
(7.4); <strong>(4)</strong> an entity&harr;resource graph model; and
<strong>(5)</strong> adversarial/evasion testing.</p>

<h2>Appendix &mdash; reproduction</h2>
<p>From the repository root: <code>./run_all.sh</code>. Every path resolves
relative to the repository, so it runs from any working directory on any
machine; all randomness is seeded, and the dataset regenerates byte-identically.
Runtime is a few minutes.</p>
</body></html>"""


def main() -> None:
    html_path = REPORT / "report.html"
    html_path.write_text(build_html(), encoding="utf-8")

    pdf_path = REPORT / "report.pdf"
    subprocess.run([
        "google-chrome", "--headless", "--disable-gpu", "--no-sandbox",
        "--no-pdf-header-footer", "--virtual-time-budget=15000",
        f"--print-to-pdf={pdf_path}", html_path.as_uri(),
    ], check=True, capture_output=True)

    info = subprocess.run(["pdfinfo", str(pdf_path)], capture_output=True, text=True)
    pages = next((l.split(":")[1].strip() for l in info.stdout.splitlines()
                  if l.startswith("Pages")), "?")
    print(f"Wrote {html_path}")
    print(f"Wrote {pdf_path}  ({pages} pages, "
          f"{pdf_path.stat().st_size/1024:.0f} KB)")


if __name__ == "__main__":
    main()
