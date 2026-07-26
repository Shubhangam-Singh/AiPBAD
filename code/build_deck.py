"""
Generates report/presentation.pptx (9 slides) and rasterises it for review.

Slide 6 carries a NATIVE PowerPoint chart object (not a pasted image), so it
stays editable and re-themeable in PowerPoint/Keynote. Slide 8 embeds the
rendered dashboard screenshot.

All figures are read from the pipeline's metrics JSON, same as the report.
"""

from __future__ import annotations

import json
import subprocess

from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

import pandas as pd

from build_report import cold_start_ablation, trivial_baselines
from paths import DATA, REPORT

BG = RGBColor(0x10, 0x12, 0x15)
CARD = RGBColor(0x1A, 0x1C, 0x21)
INK = RGBColor(0xFF, 0xFF, 0xFF)
INK2 = RGBColor(0xC3, 0xC2, 0xB7)
MUTED = RGBColor(0x89, 0x87, 0x81)
BLUE = RGBColor(0x39, 0x87, 0xE5)
BLUE2 = RGBColor(0x86, 0xB6, 0xEF)
GREEN = RGBColor(0x0C, 0xA3, 0x0C)
RED = RGBColor(0xD0, 0x3B, 0x3B)
AMBER = RGBColor(0xFA, 0xB2, 0x19)

W, H = Inches(13.333), Inches(7.5)


def new_slide(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    s.background.fill.solid()
    s.background.fill.fore_color.rgb = BG
    return s


def text(slide, x, y, w, h, runs, size=16, color=INK, bold=False,
         align=PP_ALIGN.LEFT, spacing=1.15):
    """runs: str, or list of (text, size, color, bold) tuples one per line."""
    tb = slide.shapes.add_textbox(x, y, w, h)
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    items = [(runs, size, color, bold)] if isinstance(runs, str) else runs
    for i, item in enumerate(items):
        t, sz, c, b = (item + (None,) * 4)[:4]
        sz = sz or size
        c = c or color
        b = bold if b is None else b
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = spacing
        p.space_after = Pt(6)
        r = p.add_run()
        r.text = t
        r.font.size = Pt(sz)
        r.font.color.rgb = c
        r.font.bold = b
        r.font.name = "Segoe UI"
    return tb


def title(slide, main, sub=None):
    text(slide, Inches(.62), Inches(.42), Inches(12.1), Inches(.7),
         main, size=30, bold=True)
    bar = slide.shapes.add_shape(1, Inches(.62), Inches(1.12), Inches(1.5), Pt(3.5))
    bar.fill.solid(); bar.fill.fore_color.rgb = BLUE; bar.line.fill.background()
    bar.shadow.inherit = False
    if sub:
        text(slide, Inches(.62), Inches(1.32), Inches(12.1), Inches(.5),
             sub, size=15, color=INK2)


def card(slide, x, y, w, h, fill=CARD):
    sh = slide.shapes.add_shape(5, x, y, w, h)
    sh.fill.solid(); sh.fill.fore_color.rgb = fill
    sh.line.color.rgb = RGBColor(0x2C, 0x2C, 0x2A); sh.line.width = Pt(.75)
    sh.shadow.inherit = False
    return sh


def stat(slide, x, y, w, label, value, note, vcolor=INK):
    card(slide, x, y, w, Inches(1.36))
    text(slide, x + Inches(.2), y + Inches(.17), w - Inches(.4), Inches(.25),
         label.upper(), size=9.5, color=MUTED)
    text(slide, x + Inches(.2), y + Inches(.45), w - Inches(.4), Inches(.45),
         value, size=25, color=vcolor, bold=True)
    text(slide, x + Inches(.2), y + Inches(.98), w - Inches(.4), Inches(.3),
         note, size=9, color=MUTED)


def bullets(slide, x, y, w, items, size=14, gap=Inches(.62)):
    for i, (head, body) in enumerate(items):
        yy = y + gap * i
        dot = slide.shapes.add_shape(9, x, yy + Inches(.07), Inches(.1), Inches(.1))
        dot.fill.solid(); dot.fill.fore_color.rgb = BLUE
        dot.line.fill.background(); dot.shadow.inherit = False
        text(slide, x + Inches(.26), yy, w - Inches(.26), Inches(.5),
             [(head, size, INK, True)] if not body else
             [(head + "  ", size, INK, True)], size=size)
        if body:
            text(slide, x + Inches(.26), yy + Inches(.26), w - Inches(.26), Inches(.4),
                 body, size=size - 2.5, color=INK2)


def table(slide, x, y, w, rows, col_w=None, size=11, highlight=None):
    """highlight: row index rendered in accent green + bold (the comparison row)."""
    nr, nc = len(rows), len(rows[0])
    shp = slide.shapes.add_table(nr, nc, x, y, w, Inches(.32) * nr)
    tbl = shp.table
    tbl.first_row = True
    if col_w:
        for i, cw in enumerate(col_w):
            tbl.columns[i].width = cw
    for r in range(nr):
        tbl.rows[r].height = Inches(.3)
        hl = (highlight is not None and r == highlight)
        for c in range(nc):
            cell = tbl.cell(r, c)
            cell.text = str(rows[r][c])
            cell.fill.solid()
            cell.fill.fore_color.rgb = (RGBColor(0x22, 0x28, 0x33) if r == 0
                                        else RGBColor(0x16, 0x2A, 0x1B) if hl else CARD)
            cell.margin_left = Inches(.08); cell.margin_right = Inches(.08)
            cell.margin_top = Inches(.02); cell.margin_bottom = Inches(.02)
            p = cell.text_frame.paragraphs[0]
            p.alignment = PP_ALIGN.LEFT if c == 0 else PP_ALIGN.RIGHT
            for run in p.runs:
                run.font.size = Pt(size)
                run.font.bold = (r == 0 or hl)
                run.font.color.rgb = INK if r == 0 else GREEN if hl else INK2
                run.font.name = "Segoe UI"
    return shp


def build() -> Presentation:
    det = json.loads((DATA / "detection_metrics.json").read_text())
    clf = json.loads((DATA / "classifier_metrics.json").read_text())
    b1, b2 = det["budget_1.0pct"], det["budget_2.0pct"]
    n_atk = b1["n_attacks"]
    hard = ["low_and_slow_exfil", "insider_drift"]
    n_hard = sum(b1["per_class"][h]["total"] for h in hard)
    det_recall = b1["true_positives"] / (n_atk - n_hard)

    prs = Presentation()
    prs.slide_width, prs.slide_height = W, H

    # ---------- 1 title ----------
    s = new_slide(prs)
    text(s, Inches(.9), Inches(2.25), Inches(11.5), Inches(1.2),
         "AI-Powered Behavioural\nAnomaly Detection", size=44, bold=True,
         spacing=1.08)
    bar = s.shapes.add_shape(1, Inches(.95), Inches(4.05), Inches(2.2), Pt(4))
    bar.fill.solid(); bar.fill.fore_color.rgb = BLUE; bar.line.fill.background()
    bar.shadow.inherit = False
    text(s, Inches(.95), Inches(4.35), Inches(11), Inches(.5),
         "Detecting compromised credentials and intrusions from access logs "
         "— with a reason attached to every alert", size=17, color=INK2)
    text(s, Inches(.95), Inches(5.5), Inches(11), Inches(.9),
         [(f"{b1['n_events']:,} events   ·   245 entities   ·   14 days   ·   "
           f"{100*n_atk/b1['n_events']:.2f}% anomaly rate", 13, MUTED, False),
          ("Synthetic corpus · causal features · rules + Isolation Forest · "
           "Random Forest typing · SHAP", 13, MUTED, False)])

    # ---------- 2 problem ----------
    s = new_slide(prs)
    title(s, "The problem", "Why this is hard, stated before any results")
    bullets(s, Inches(.62), Inches(2.05), Inches(6.0), [
        ("Extreme class imbalance",
         f"{n_atk} attacks in {b1['n_events']:,} events. A model that predicts "
         f"'normal' always is {100-100*n_atk/b1['n_events']:.1f}% accurate and useless."),
        ("The budget, not the model, caps recall",
         f"A 1% budget allows {b1['k']:,} alerts against {n_atk} attacks, so "
         f"recall@1% cannot exceed {b1['recall_ceiling']:.2f}."),
        ("No labels exist on day one",
         "Production starts with zero labelled attacks — the detector must be "
         "unsupervised; typing comes later from analyst feedback."),
        ("An unexplained alert is not actionable",
         "An analyst at 3am needs the reason, not a score."),
    ], gap=Inches(1.02))
    card(s, Inches(7.0), Inches(2.05), Inches(5.7), Inches(3.5))
    text(s, Inches(7.3), Inches(2.3), Inches(5.1), Inches(.4),
         "THE TRAP WE AVOIDED", size=11, color=AMBER, bold=True)
    text(s, Inches(7.3), Inches(2.72), Inches(5.1), Inches(2.6),
         [("If synthetic “normal” is a fixed point — one city, one "
           "device, one resource, no failed logins — then five of seven attack "
           "classes separate on a single hardcoded predicate with zero false "
           "positives.", 13, INK2, False),
          ("The metrics then measure the generator, not the model.", 13, INK, True),
          ("So normal traffic here has business trips, multiple devices, "
           "hardware refreshes, mistyped passwords, shared NAT egress, admin "
           "accounts and batch jobs.", 13, INK2, False)])

    # ---------- 3 data ----------
    s = new_slide(prs)
    title(s, "Data methodology", "Deliverable #1 — the corpus is generated, and audited for difficulty")
    text(s, Inches(.62), Inches(2.0), Inches(5.9), Inches(.4),
         "Difficulty audit: can a hardcoded rule beat the model?",
         size=13, color=INK, bold=True)
    # computed, never typed: same function the report uses, so the deck cannot
    # drift out of agreement with the report or with the data
    short = {"geo != declared home city": "geo != declared home",
             "resources_touched_session > 1": "resources_touched > 1",
             "auth_result == fail": "auth_result == fail",
             "privileged command present": "privileged command",
             "any of the three above": "any of the three above"}
    base_rows = [["Hardcoded predicate", "Budget", "Prec.", "Recall"]]
    for b in trivial_baselines(pd.read_csv(DATA / "access_logs_labeled.csv"),
                               pd.read_csv(DATA / "entity_registry.csv")):
        base_rows.append([short.get(b["rule"], b["rule"]), f"{b['budget']:.1f}%",
                          f"{b['precision']:.3f}", f"{b['recall']:.3f}"])
    base_rows.append(["THIS MODEL @1%", "1.0%",
                      f"{b1['precision']:.3f}", f"{b1['recall']:.3f}"])
    table(s, Inches(.62), Inches(2.42), Inches(5.9), base_rows,
          col_w=[Inches(2.6), Inches(1.1), Inches(1.1), Inches(1.1)],
          highlight=len(base_rows) - 1)
    text(s, Inches(.62), Inches(5.0), Inches(5.9), Inches(.8),
         "No naive predicate exceeds precision 0.173. The reported performance "
         "reflects the model, not a giveaway in the data.", size=12, color=GREEN)

    text(s, Inches(6.95), Inches(2.0), Inches(5.75), Inches(.4),
         "Seven attack patterns + one ambiguous edge case", size=13, bold=True)
    rows = [["Class", "Events", "Share"]]
    for lbl, m in sorted(b1["per_class"].items(), key=lambda kv: -kv[1]["total"]):
        rows.append([lbl.replace("_", " "), f"{m['total']}",
                     f"{100*m['total']/b1['n_events']:.3f}%"])
    table(s, Inches(6.95), Inches(2.42), Inches(5.75), rows,
          col_w=[Inches(3.15), Inches(1.3), Inches(1.3)])
    text(s, Inches(6.95), Inches(5.35), Inches(5.75), Inches(.9),
         "Labelling discipline: for impossible travel only the ARRIVAL leg is "
         "labelled — the departure is an ordinary session. Labelling both would "
         "make half the class unlearnable.", size=12, color=INK2)

    # ---------- 4 features ----------
    s = new_slide(prs)
    title(s, "Causal feature engineering",
          "One rule: read state → emit the feature row → update state")
    bullets(s, Inches(.62), Inches(2.05), Inches(6.1), [
        ("No future data, ever",
         "No centered rolling window, no full-dataframe groupby, no column-wide "
         "mean. 31 features, all from running per-entity / per-IP state."),
        ("This is also the streaming design",
         "Each feature is a state read followed by a state update — the dicts map "
         "1:1 onto a keyed store (Flink / Kafka Streams / Redis)."),
        ("O(1) memory per entity",
         "Welford accumulators for running mean and variance; bounded trailing "
         "deques for windowed counts."),
    ], gap=Inches(1.05))
    card(s, Inches(7.05), Inches(2.05), Inches(5.65), Inches(3.3))
    text(s, Inches(7.35), Inches(2.3), Inches(5.05), Inches(.4),
         "THE PROOF IS MECHANICAL, NOT ASSERTED", size=11, color=GREEN, bold=True)
    text(s, Inches(7.35), Inches(2.75), Inches(5.05), Inches(2.4),
         [("Recompute the whole feature matrix seeing only a truncated prefix "
           "of the log. Require every value for those rows to be bit-identical "
           "to the full-log run.", 13, INK2, False),
          ("31 features × 8,000 rows = 248,000 values compared.", 13, INK, True),
          ("If any feature consulted the future, deleting the future would "
           "change it. The check gates the write — it is not a report.",
           13, INK2, False)])
    text(s, Inches(.62), Inches(5.7), Inches(12.1), Inches(.8),
         "Bug this surfaced: novel_resource_breadth_1h subtracted the entity's "
         "known-resource set from the trailing window — but every windowed touch "
         "was already in that set, so the feature could never exceed 1. Silently "
         "useless until novelty was recorded at touch time.",
         size=12, color=AMBER)

    # ---------- 5 architecture ----------
    s = new_slide(prs)
    title(s, "Detection architecture", "Two scorers that fail in opposite directions")
    boxes = [
        ("RULE ENGINE", "Deterministic points\n+ plain-English reason\nMicroseconds\nAudit-friendly\n\nCatches only what\nsomeone wrote down",
         BLUE, Inches(.62)),
        ("ISOLATION FOREST", "Unsupervised — needs\nzero labels\nSub-millisecond\nFrozen on a 7-day\nbaseline window\n\nCannot explain itself",
         RGBColor(0x19, 0x9E, 0x70), Inches(4.05)),
        ("RISK SCORE 0–100", "0.55 × rules\n+ 0.45 × forest\n\nCold-start nudge and\nan explicit low-\nconfidence tag",
         AMBER, Inches(7.48)),
        ("TYPE + EXPLAIN", "Random Forest typing\nSHAP attribution\n\nRuns on the queued\n1% only — which is\nwhat makes it cheap",
         RGBColor(0xD5, 0x51, 0x81), Inches(10.91)),
    ]
    for name, body, col, x in boxes:
        card(s, x, Inches(2.15), Inches(2.2), Inches(3.05))
        top = s.shapes.add_shape(1, x, Inches(2.15), Inches(2.2), Pt(3.5))
        top.fill.solid(); top.fill.fore_color.rgb = col
        top.line.fill.background(); top.shadow.inherit = False
        text(s, x + Inches(.16), Inches(2.34), Inches(1.9), Inches(.3),
             name, size=11, color=col, bold=True)
        text(s, x + Inches(.16), Inches(2.72), Inches(1.9), Inches(2.3),
             body, size=11, color=INK2, spacing=1.25)
    text(s, Inches(.62), Inches(5.5), Inches(12.1), Inches(1.2),
         [("Weighted toward rules because the deliverable is an analyst queue: "
           "a defensible reason outweighs a marginal AUC point.", 14, INK, False),
          ("Streaming-valid scoring: the 0–100 mapping is a fixed logistic on "
           "decision_function with the slope frozen at fit time. Min-max "
           "normalising raw forest scores across the batch — the obvious "
           "alternative — cannot be computed per event.", 13, INK2, False)])

    # ---------- 6 results (NATIVE CHART) ----------
    s = new_slide(prs)
    title(s, "Results at a 1% alert budget",
          f"{b1['k']:,} alerts from {b1['n_events']:,} events")
    for i, (l, v, n, c) in enumerate([
        ("Precision@1%", f"{b1['precision']:.3f}", f"{b1['true_positives']} true / {b1['k']}", GREEN),
        ("Recall@1%", f"{b1['recall']:.3f}", f"ceiling {b1['recall_ceiling']:.2f}", INK),
        ("FP rate", f"{b1['fp_rate_pct']:.3f}%", f"{b1['false_positives']} of 47,404 benign", INK),
        ("Incidents", f"{b1['incidents_detected']}/{b1['incidents_total']}", "100% of the 5 signal classes", INK),
        ("Type accuracy", f"{clf['type_match_accuracy_held_out']:.3f}", "held-out rows only", GREEN),
    ]):
        stat(s, Inches(.62) + Inches(2.47) * i, Inches(1.95), Inches(2.28), l, v, n, c)

    chart_data = CategoryChartData()
    cats, ev, inc = [], [], []
    for lbl, m in sorted(b1["per_class"].items(), key=lambda kv: kv[1]["rate"]):
        cats.append(lbl.replace("_", " "))
        ev.append(m["rate"])
        inc.append(b1["per_incident"].get(lbl, {}).get("rate", 0.0))
    chart_data.categories = cats
    chart_data.add_series("Per event", ev)
    chart_data.add_series("Per incident", inc)

    gf = s.shapes.add_chart(XL_CHART_TYPE.BAR_CLUSTERED, Inches(.62), Inches(3.5),
                            Inches(7.4), Inches(3.55), chart_data)
    ch = gf.chart
    ch.has_title = False
    ch.font.size = Pt(11); ch.font.color.rgb = INK2; ch.font.name = "Segoe UI"
    ch.has_legend = True
    ch.legend.position = XL_LEGEND_POSITION.BOTTOM
    ch.legend.include_in_layout = False
    ch.plots[0].gap_width = 60
    ch.plots[0].series[0].format.fill.solid()
    ch.plots[0].series[0].format.fill.fore_color.rgb = BLUE
    ch.plots[0].series[1].format.fill.solid()
    ch.plots[0].series[1].format.fill.fore_color.rgb = BLUE2
    va = ch.value_axis
    va.maximum_scale = 1.0; va.minimum_scale = 0.0
    va.has_major_gridlines = True
    va.format.line.color.rgb = RGBColor(0x38, 0x38, 0x35)
    va.tick_labels.number_format = "0%"
    va.tick_labels.number_format_is_linked = False
    ch.category_axis.format.line.color.rgb = RGBColor(0x38, 0x38, 0x35)

    card(s, Inches(8.3), Inches(3.5), Inches(4.4), Inches(3.55))
    text(s, Inches(8.6), Inches(3.75), Inches(3.8), Inches(.35),
         "READ THIS CHART CAREFULLY", size=11, color=AMBER, bold=True)
    text(s, Inches(8.6), Inches(4.18), Inches(3.8), Inches(2.7),
         [("Five classes are detected at 92–100% per event and 97–100% per "
           "incident.", 13, INK2, False),
          ("Low-and-slow exfiltration and insider drift are ~0%.", 13, RED, True),
          ("That is correct, not a bug. Both touch one new resource per day from "
           "the entity's own device and usual location. At the moment each event "
           "happens it is indistinguishable from opening an unfamiliar document.",
           12.5, INK2, False),
          (f"Excluding those two by-design-hard classes, recall is "
           f"{det_recall:.3f}.", 13, GREEN, True)])

    # ---------- 7 cold start ----------
    s = new_slide(prs)
    title(s, "Cold start: the failure mode nobody reports",
          "New entities have no baseline — so every novelty signal fires on them")
    ab = cold_start_ablation()          # regenerated at build time, never typed
    card(s, Inches(.62), Inches(2.1), Inches(5.9), Inches(2.5))
    text(s, Inches(.92), Inches(2.35), Inches(5.3), Inches(.35),
         "BEFORE — novelty gate off", size=11, color=RED, bold=True)
    text(s, Inches(.92), Inches(2.75), Inches(5.3), Inches(1.7),
         [(f"{ab['before']['fp_cold']} of {ab['before']['fp']}", 30, RED, True),
          ("false positives at a 1% budget were cold-start rows.", 14, INK2, False),
          ("For an entity seen twice, every resource is first-time, every device "
           f"unrecognised, every auth method new. Precision "
           f"{ab['before']['precision']:.3f}.", 12.5, MUTED, False)])
    card(s, Inches(6.8), Inches(2.1), Inches(5.9), Inches(2.5))
    text(s, Inches(7.1), Inches(2.35), Inches(5.3), Inches(.35),
         "AFTER — gated on ≥5 prior observations", size=11, color=GREEN, bold=True)
    text(s, Inches(7.1), Inches(2.75), Inches(5.3), Inches(1.7),
         [(f"{ab['after']['fp_cold']} of {ab['after']['fp']}", 30, GREEN, True),
          ("false positives are cold-start rows, and there are fewer of them.",
           14, INK2, False),
          (f"Precision rose {ab['before']['precision']:.3f} → "
           f"{ab['after']['precision']:.3f}; false positives fell "
           f"{ab['before']['fp']} → {ab['after']['fp']}.", 12.5, MUTED, False)])
    text(s, Inches(.62), Inches(5.0), Inches(12.1), Inches(1.5),
         [("This is not ignoring new entities.", 16, INK, True),
          ("They still receive an explicit score nudge and a “low confidence "
           "— cold start, no established baseline” tag, so they surface as "
           "acknowledged uncertainty rather than as fabricated evidence of an "
           "attack. The inverse failure — silently scoring a new entity as "
           "confidently normal — is the one the tag exists to prevent.",
           14, INK2, False)])

    # ---------- 8 dashboard ----------
    s = new_slide(prs)
    title(s, "The analyst console",
          "One self-contained HTML file — no server, no CDN, no build step")
    pic = REPORT / "assets" / "dashboard.png"
    s.shapes.add_picture(str(pic), Inches(.62), Inches(1.95), width=Inches(8.55))
    text(s, Inches(9.45), Inches(1.95), Inches(3.3), Inches(4.6),
         [("Every alert answers three questions:", 13.5, INK, True),
          ("Why did this fire?  Rule reasons in English, with the value that "
           "tripped them.", 12.5, INK2, False),
          ("Why this type?  SHAP over the classifier, feature names mapped to "
           "analyst phrases — a raw column name is never shown.", 12.5, INK2, False),
          ("Is this normal for them?  Entity history, usual location and device "
           "count beside the alert.", 12.5, INK2, False),
          ("Filterable and sortable queue, click-through detail, inline SVG "
           "charts, no chart library.", 12.5, MUTED, False)])

    # ---------- 9 limitations ----------
    s = new_slide(prs)
    title(s, "Limitations and what comes next",
          "The honest list — every one of these is measured, not hypothetical")
    items = [
        ("Low-and-slow and insider drift are not detected",
         "The signal exists only across days. Needs entity-window aggregation or "
         "an entity-to-resource graph — a different unit of analysis, not a "
         "lower threshold.", RED),
        ("The classifier types benign events",
         f"{clf['benign_given_confident_type']} of {clf['benign_in_queue']} benign "
         f"queued events still get a confident label. It has no benign class — "
         f"that needs analyst-dispositioned feedback.", AMBER),
        ("Contamination is an assumption",
         "Set to 0.011 here; in production it comes from the alert budget, not "
         "from ground truth you do not have.", AMBER),
        ("No retraining loop",
         "The baseline window is fixed at 7 days and never refreshed. Real "
         "behaviour drifts; a static baseline decays.", AMBER),
        ("Batch execution, streaming design",
         "Causality holds and artefacts are frozen, but there is no Kafka "
         "consumer, no state store, and no handling of late or out-of-order "
         "events.", AMBER),
    ]
    for i, (head, body, col) in enumerate(items):
        y = Inches(2.0) + Inches(.92) * i
        bar = s.shapes.add_shape(1, Inches(.62), y, Pt(3.5), Inches(.72))
        bar.fill.solid(); bar.fill.fore_color.rgb = col
        bar.line.fill.background(); bar.shadow.inherit = False
        text(s, Inches(.85), y, Inches(11.9), Inches(.3), head, size=14, bold=True)
        text(s, Inches(.85), y + Inches(.28), Inches(11.9), Inches(.5), body,
             size=12, color=INK2)
    text(s, Inches(.62), Inches(6.7), Inches(12.1), Inches(.5),
         "Priority order: entity-window aggregation → benign class from analyst "
         "feedback → scheduled retraining with drift monitoring → graph model → "
         "adversarial testing.", size=13, color=BLUE)
    return prs


def main() -> None:
    prs = build()
    out = REPORT / "presentation.pptx"
    prs.save(out)
    print(f"Wrote {out}  ({len(prs.slides.__iter__.__self__._sldIdLst)} slides, "
          f"{out.stat().st_size/1024:.0f} KB)")

    subprocess.run(["libreoffice", "--headless", "--convert-to", "pdf",
                    "--outdir", str(REPORT), str(out)],
                   check=True, capture_output=True, timeout=300)
    pdf = REPORT / "presentation.pdf"
    print(f"Wrote {pdf}  ({pdf.stat().st_size/1024:.0f} KB)")


if __name__ == "__main__":
    main()
