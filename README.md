# AI-Powered Behavioural Anomaly Detection for Cybersecurity

Detects intrusions and compromised credentials from entity access logs, assigns
an attack type, and attaches a plain-English reason to every alert. No suitable
labelled dataset exists, so the corpus is generated synthetically — that is
deliverable #1, not a setup step.

## Run it

```bash
./run_all.sh
```

Creates a virtual environment, installs pinned dependencies, and runs the whole
pipeline. Works from any working directory; nothing depends on where the
repository lives. Runtime is a few minutes, and every random step is seeded, so
the numbers below reproduce exactly.

Then open **`dashboard/index.html`** by double-clicking it. It is one
self-contained file — no server, no build step, no CDN, no internet.

`./run_all.sh --no-docs` skips the PDF/PPTX build if you don't have
`google-chrome` / `libreoffice`.

## Headline results

| Metric | Value |
|---|---|
| Events / entities / window | 47,927 · 245 · 14 days |
| Anomaly rate | 1.091% (523 attack events) |
| **Precision @1% budget** | **0.743** (356 true of 479 alerts) |
| **Recall @1% budget** | **0.681** — against a ceiling of 0.916 |
| False-positive rate | 0.259% of benign traffic (123 events) |
| Recall @2% budget | 0.734 (precision 0.400) |
| Incident-level detection | 174/293 — **100% of all five signal-bearing classes** |
| Attack-type accuracy | 0.949 held-out; 0.963 on live queue rows never trained on |

Per-class detection at the 1% budget, event-level / incident-level:

| Attack type | Events | Event rate | Incident rate |
|---|---:|---:|---:|
| credential stuffing | 83 | 1.000 | 1.000 |
| impossible travel | 42 | 1.000 | 1.000 |
| device spoofing | 34 | 0.971 | 0.970 |
| brute force | 131 | 0.916 | 1.000 |
| lateral movement | 115 | 0.678 | 1.000 |
| insider drift | 35 | 0.000 | 0.000 |
| low and slow exfil | 83 | 0.000 | 0.000 |

**Low-and-slow exfiltration and insider drift are not detected, and that is the
correct result.** Both touch one new resource per day from the entity's own
device and usual location; at the moment each event occurs it is genuinely
indistinguishable from someone opening an unfamiliar document. The signal exists
only in aggregate across days, which per-event scoring cannot represent. Fixing
it needs entity-window aggregation or a graph model, not a lower threshold — see
report Section 7.1. Excluding those two classes, recall is **0.879**.

Recall@1% is bounded by arithmetic as well as by model quality: a 1% budget on
47,927 events allows 479 alerts against 523 attack events, so recall cannot
exceed 0.916 no matter how good the detector is.

## Three things worth knowing

**The dataset is audited for difficulty.** If synthetic "normal" is a fixed
point — one city, one device, one resource per session, no failed logins — then
five of seven attack classes separate on a single hardcoded predicate with zero
false positives, and the metrics measure the generator instead of the model. So
normal traffic here has business trips, multiple devices, hardware refreshes,
mistyped passwords, shared NAT egress, admin accounts and batch jobs. Measured:
no naive predicate beats precision 0.173, and the best three-predicate rule
flags 19.8% of all traffic at precision 0.041.

**Non-leakage is proved mechanically, not asserted.** `features.py` recomputes
the entire feature matrix seeing only a truncated prefix of the log and requires
every value to be bit-identical to the full-log run — 31 features × 8,000 rows =
248,000 values. If any feature consulted the future, deleting the future would
change it. The check gates the write; the pipeline refuses to emit leaky
features.

**Cold start is handled in both directions.** Novelty is undefined without a
baseline: for an entity seen twice, every resource is first-time and every
device unrecognised, so novelty rules fire on all of them. A build-time ablation
re-runs the ungated scorer to quantify this: with the gate off, 117 of 144 false
positives at a 1% budget are cold-start rows (precision 0.699); with it on,
false positives fall to 123, of which 60 are cold-start, and precision rises to
0.743. Novelty rules are gated on ≥5 prior observations, while the entity still
gets an explicit score nudge and a "low confidence — cold start" tag. New
entities surface as acknowledged uncertainty, never as fabricated evidence and
never as silently normal.

**Concept drift is only partially handled, and the report says so.** Per-entity
baselines are running state and adapt with no retraining, but they are
lifetime-weighted (a new event moves a running mean by 1/N, so an entity with
1,000 prior events adapts at 0.1% per event) and the global model is frozen on
the first 7 days. Measured: mean Isolation Forest score shifts +2.32 points
between the fit window and the second week. There is no drift detection of any
kind. See report §7.4.

## Layout

```
code/
  paths.py             repo-relative path resolution (no absolute paths anywhere)
  data_generator.py    1. synthetic corpus + ground truth  [deliverable #1]
  features.py          2. causal features + the non-leakage gate
  detection_model.py   3. rule engine x Isolation Forest -> 0-100 risk score
  classify_anomaly.py  4. attack-type Random Forest (runs on the queued 1%)
  explainability.py    5. rule reasons + SHAP -> dashboard/alerts.json
  build_dashboard.py   6. bakes everything into one self-contained HTML file
  build_report.py      7. report.html -> report.pdf
  build_deck.py        7. presentation.pptx -> presentation.pdf
data/                  generated logs, features, scores, metrics JSON
dashboard/index.html   the analyst console  <- open this
report/                report.pdf, presentation.pptx, presentation.pdf
```

Run order matters; `run_all.sh` enforces it.

## Design in one paragraph

Every feature is computed from running per-entity and per-IP state under one
rule: read state, emit the feature row, then update state. That is what makes
the evaluation honest and what makes the design a streaming blueprint — the
dictionaries in `features.py` map one-to-one onto a keyed state store, and
running means use Welford accumulators so per-entity memory is O(1). Scoring
blends a deterministic rule engine (0.55) with an Isolation Forest (0.45),
weighted toward rules because an analyst queue needs a defensible reason more
than a marginal AUC point. The scaler and forest are fit once on a 7-day
baseline window and frozen, and the 0–100 mapping is a fixed logistic on
`decision_function` — so an event's score never depends on which other events
share its batch. Classification and SHAP run only on the queued 1%, which is
what makes them affordable.

## Known limitations

Summarised here, detailed with measurements in `report/report.pdf` Section 7:
low-and-slow and insider drift need window-level or graph features; the
classifier has no benign class so 62 of 123 benign queued events still receive a
confident attack label; `contamination` is an assumption that would come from
the alert budget in production, not from ground truth; there is no retraining
loop and the baseline window never refreshes; and the pipeline runs as a batch
job — the design is streaming-shaped but there is no Kafka consumer, no state
store, and no handling of late or out-of-order events. Deep learning was
deliberately not used: on this data volume a sequence model would not train
usefully and would be expected to underperform the Isolation Forest at far
higher cost to run and explain.
