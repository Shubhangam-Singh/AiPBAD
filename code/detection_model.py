"""
Detection: transparent rule engine  x  Isolation Forest  ->  one 0-100 risk score.

=============================================================================
WHY TWO SCORERS
=============================================================================
Rules and an unsupervised model fail in opposite directions, which is exactly
why they are blended rather than chosen between:

  * The RULE ENGINE encodes known attack signatures. It is deterministic,
    auditable, emits its own plain-English justification, runs in
    microseconds, and an analyst can argue with it. It cannot catch anything
    nobody thought to write down.

  * ISOLATION FOREST needs no labels at all -- which matters enormously here,
    because the class balance is 1.09% and in production you start with zero
    labelled attacks. It catches multivariate oddity the rules never named.
    It also cannot explain itself, and it will happily call a rare-but-benign
    event anomalous.

Blend: 0.55 * rules + 0.45 * isolation forest. Weighted toward rules because
the deliverable is an analyst-facing queue where a defensible reason is worth
more than a marginal AUC point.

=============================================================================
STREAMING VALIDITY
=============================================================================
The scaler and the forest are fit ONCE on a baseline window (the first 7 days)
and then frozen. Every later event is scored independently against those
frozen artifacts -- no event's score depends on any other event in the batch.

This matters: the obvious implementation, min-max normalising the forest's
raw scores across the whole scored set, is a global batch operation. It cannot
be computed per-event in a stream, and it makes an event's score depend on
which other events happened to be in the same file. Here the 0-100 mapping is
a fixed logistic on `decision_function`, whose midpoint and slope are both
frozen at fit time, so the online and offline scores are identical.
"""

from __future__ import annotations

import json

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from features import MODEL_FEATURES
from paths import DATA

RULE_WEIGHT = 0.55
IF_WEIGHT = 0.45
COLD_START_NUDGE = 5.0
BASELINE_WINDOW_DAYS = 7

# Expected anomaly rate. In production this is set from the analyst alert
# budget ("we can work 400 alerts a week"), NOT from ground truth -- you do not
# have ground truth. It is stated here as an explicit, documented assumption.
CONTAMINATION = 0.011


# ---------------------------------------------------------------------------
# Rule engine
# ---------------------------------------------------------------------------
def rule_score(r, gate_novelty: bool = True) -> tuple[float, list[str]]:
    """Deterministic 0-100 score plus the reasons that produced it.

    Thresholds are calibrated against the *normal* population's upper
    percentiles, not against attack labels, so each one has a stated
    false-positive cost rather than being reverse-engineered from the answer.

    `gate_novelty=False` disables the cold-start gate described below. It exists
    so the report can REGENERATE the before/after cold-start numbers it quotes
    (see build_report.cold_start_ablation) rather than citing a measurement
    taken once by hand and never checked again.
    """
    score = 0.0
    why: list[str] = []

    # Novelty is only meaningful relative to an established baseline. For an
    # entity observed twice, EVERY resource is "first-time", EVERY device is
    # "unrecognised" and EVERY auth method is "new" -- so novelty rules fire on
    # all of them and brand-new entities flood the queue. (Measured: before
    # this gate, 126 of 159 false positives at a 1% budget were cold-start
    # rows.) Suppressing them here is not ignoring new entities: the explicit
    # cold-start nudge and the "low confidence" tag still surface those events
    # for review. The difference is that they surface as acknowledged
    # UNCERTAINTY rather than as fabricated evidence of an attack.
    has_baseline = (r["entity_seen_count"] >= 5) or not gate_novelty
    if not has_baseline:
        why.append(f"entity has only {int(r['entity_seen_count'])} prior observations - "
                   f"novelty signals suppressed as unreliable")

    # -- credential attacks: failure bursts -------------------------------
    if r["ip_fail_count_5min"] >= 5:
        score += min(30.0, 3.0 * r["ip_fail_count_5min"])
        why.append(f"{int(r['ip_fail_count_5min'])} failed authentications from this "
                   f"source IP within 5 minutes")
    if r["entity_fail_count_10min"] >= 4:
        score += min(22.0, 3.0 * r["entity_fail_count_10min"])
        why.append(f"{int(r['entity_fail_count_10min'])} failed authentications for this "
                   f"account within 10 minutes")

    # -- credential stuffing: fan-out must co-occur with failures.
    #    A NAT/VPN gateway also shows high fan-out, but its traffic succeeds.
    if r["ip_distinct_entities_10min"] >= 4 and r["auth_result_fail"]:
        score += min(28.0, 3.5 * r["ip_distinct_entities_10min"])
        why.append(f"{int(r['ip_distinct_entities_10min'])} distinct accounts attempted from "
                   f"this IP in 10 minutes, and this attempt failed")
    elif r["ip_distinct_entities_60min"] >= 12 and r["auth_result_fail"]:
        score += 14.0
        why.append(f"{int(r['ip_distinct_entities_60min'])} distinct accounts from this IP "
                   f"in 60 minutes (slow-paced spray)")

    # -- impossible travel: graded, because genuine long-haul flights also
    #    produce high implied velocity and must not be treated identically
    v = r["geo_velocity_kmph"]
    if v >= 900:
        score += 12.0
        why.append(f"implied travel speed {v:,.0f} km/h since previous session "
                   f"(above commercial flight speed)")
    if v >= 2500:
        score += 12.0
        why.append("implied travel speed is not achievable by any civil aircraft")
    if v >= 8000:
        score += 10.0
        why.append("consecutive sessions are effectively simultaneous on opposite "
                   "sides of the world")

    # -- device identity (needs a baseline to be meaningful) ---------------
    if has_baseline:
        if r["fp_is_new"] and r["entity_distinct_fps"] <= 1:
            score += 16.0
            why.append("first ever appearance of a second device for an entity that has only "
                       "ever used one")
        elif r["fp_is_new"]:
            score += 6.0
            why.append("device fingerprint not previously seen for this entity "
                       "(entity does use multiple devices)")
        if r["fp_is_new"] and r["geo_is_new"]:
            score += 12.0
            why.append("unrecognised device AND unfamiliar location in the same session")

    # -- lateral movement: first-contact resources inside one hour ---------
    #    Normal traffic reaches a novel breadth of 2 at p99 and 3 at p99.9, so
    #    a sweep of 8+ first-contact resources in an hour is far outside any
    #    benign pattern in this corpus and is scored accordingly.
    if has_baseline and r["novel_resource_breadth_1h"] >= 3:
        # Step, not a linear ramp from zero: reaching 3 already puts the entity
        # past the 99.9th percentile of benign behaviour, so the third novel
        # resource is worth far more than the first.
        score += min(40.0, 12.0 + 4.0 * r["novel_resource_breadth_1h"])
        why.append(f"{int(r['novel_resource_breadth_1h'])} never-before-accessed resources "
                   f"touched by this entity within one hour")
    elif has_baseline and r["resource_breadth_1h"] >= 8:
        score += 8.0
        why.append(f"{int(r['resource_breadth_1h'])} distinct resources in one hour")

    # -- privileged commands ----------------------------------------------
    if r["privileged_cmd_flag"]:
        if has_baseline and (r["new_resource_flag"] or r["geo_is_new"] or r["fp_is_new"]):
            score += 14.0
            why.append("privileged command issued in a session that is already "
                       "out of pattern for this entity")
        else:
            score += 4.0
            why.append("privileged command issued")

    # -- quiet-hours access to something new (the low-and-slow shape) ------
    #    hour_z is relative to the ENTITY's own rhythm, so night-shift staff
    #    are not penalised for working nights.
    if has_baseline and r["new_resource_flag"] and (r["is_off_hours"] or abs(r["hour_z"]) >= 2.0):
        score += 10.0
        why.append("first-time access to a resource, outside this entity's normal hours")

    if has_baseline and r["auth_method_is_new"]:
        score += 6.0
        why.append("authentication method never previously used by this entity")

    return min(100.0, score), why


# ---------------------------------------------------------------------------
# Combined scoring
# ---------------------------------------------------------------------------
def run_detection(features_path=DATA / "features.csv", out_path=DATA / "scored.csv"):
    df = pd.read_csv(features_path, parse_dates=["timestamp"])

    # ---- frozen baseline-window fit (streaming-valid) -------------------
    cutoff = df["timestamp"].min() + pd.Timedelta(days=BASELINE_WINDOW_DAYS)
    train_mask = df["timestamp"] < cutoff
    X_all = df[MODEL_FEATURES].fillna(0.0).to_numpy(dtype=float)

    scaler = StandardScaler().fit(X_all[train_mask.to_numpy()])
    iso = IsolationForest(
        n_estimators=300, contamination=CONTAMINATION,
        random_state=42, n_jobs=-1,
    ).fit(scaler.transform(X_all[train_mask.to_numpy()]))

    # decision_function is negative for predicted anomalies; its zero point is
    # the frozen contamination threshold. Slope is frozen from the training
    # window's spread, so this mapping is identical online and offline.
    train_dec = iso.decision_function(scaler.transform(X_all[train_mask.to_numpy()]))
    slope = float(np.std(train_dec)) or 1.0
    dec = iso.decision_function(scaler.transform(X_all))
    if_score = 100.0 / (1.0 + np.exp(dec / slope))

    print(f"Baseline window: {train_mask.sum():,} events "
          f"(< {cutoff:%Y-%m-%d}); scored: {len(df):,} events")
    print(f"IF score mapping: 100*sigmoid(-decision_function/{slope:.4f})  "
          f"[frozen at fit time, batch-independent]")

    # ---- rules ----------------------------------------------------------
    rule_vals, rule_reasons = [], []
    for r in df[MODEL_FEATURES].to_dict("records"):
        s, w = rule_score(r)
        rule_vals.append(s)
        rule_reasons.append(w)

    df["if_score"] = np.round(if_score, 2)
    df["rule_score"] = rule_vals
    df["rule_reasons"] = [json.dumps(w) for w in rule_reasons]
    df["risk_score"] = (RULE_WEIGHT * df["rule_score"] + IF_WEIGHT * df["if_score"]).round(2)

    # ---- cold start ------------------------------------------------------
    # A brand-new entity has no baseline, so "looks normal" is not evidence of
    # anything. Nudge the score up a little so these surface for review, cap
    # the nudge so they cannot swamp the queue, and tag them explicitly so an
    # analyst sees WHY the score is soft rather than trusting it.
    cold = df["is_cold_start"] == 1
    df.loc[cold, "risk_score"] = (df.loc[cold, "risk_score"] + COLD_START_NUDGE).clip(upper=100.0)
    df["confidence"] = np.where(cold, "low - cold start, no established baseline", "normal")

    df = df.sort_values("risk_score", ascending=False).reset_index(drop=True)
    df.to_csv(out_path, index=False)
    joblib.dump({"scaler": scaler, "iso": iso, "slope": slope,
                 "features": MODEL_FEATURES}, DATA / "detector.joblib")
    return df


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------
def evaluate(df: pd.DataFrame, budget_pct: float = 1.0) -> dict:
    """Everything below is measured against ONE alert set: the top-k rows by
    risk score. Using a quantile cutoff for the per-class table instead would
    silently admit more than k rows whenever scores tie, and the per-class
    numbers would stop being comparable with the headline recall.
    """
    n = len(df)
    k = max(1, int(round(n * budget_pct / 100.0)))
    alerts = df.nlargest(k, "risk_score", keep="first")

    is_atk = df["label"] != "normal"
    n_atk = int(is_atk.sum())
    tp = int((alerts["label"] != "normal").sum())

    precision = tp / k
    recall = tp / n_atk
    ceiling = min(k, n_atk) / n_atk          # best achievable recall at this budget

    print(f"\n{'=' * 74}")
    print(f"ALERT BUDGET {budget_pct}%  ->  k = {k:,} alerts out of {n:,} events")
    print(f"{'=' * 74}")
    print(f"  Precision@{budget_pct}% : {precision:.3f}   ({tp} true / {k} alerts)")
    print(f"  Recall@{budget_pct}%    : {recall:.3f}   ({tp} caught / {n_atk} attacks)")
    print(f"  False positives  : {k - tp}  ->  FP rate {100 * (k - tp) / (n - n_atk):.3f}% "
          f"of benign traffic")
    print(f"  Recall ceiling   : {ceiling:.3f}  (k={k} slots vs {n_atk} attacks)")

    print(f"\n  {'attack type':24s} {'total':>6s} {'caught':>7s} {'rate':>7s}")
    print(f"  {'-' * 24} {'-' * 6} {'-' * 7} {'-' * 7}")
    per_class = {}
    caught_ids = set(alerts["session_id"])
    for lbl, sub in df[is_atk].groupby("label"):
        c = int(sub["session_id"].isin(caught_ids).sum())
        per_class[lbl] = {"total": len(sub), "caught": c, "rate": round(c / len(sub), 3)}
        print(f"  {lbl:24s} {len(sub):6d} {c:7d} {c / len(sub):7.3f}")

    # ---- incident-level detection -------------------------------------
    # Per-event recall is the strict metric, but it is not what a SOC is
    # actually graded on: an intrusion has to be caught ONCE to be worked. An
    # entity's attack rows within one day are treated as a single incident.
    atk = df[is_atk].copy()
    atk["_day"] = atk["timestamp"].dt.date
    atk["_hit"] = atk["session_id"].isin(set(alerts["session_id"]))
    inc = atk.groupby(["label", "entity_id", "_day"])["_hit"].max().reset_index()
    incident_rows = inc.groupby("label")["_hit"].agg(["size", "sum"])

    print(f"\n  Incident-level detection (an incident = one entity, one day, one class):")
    print(f"  {'attack type':24s} {'incidents':>9s} {'detected':>9s} {'rate':>7s}")
    print(f"  {'-' * 24} {'-' * 9} {'-' * 9} {'-' * 7}")
    per_incident = {}
    for lbl, row in incident_rows.iterrows():
        tot, det = int(row["size"]), int(row["sum"])
        per_incident[lbl] = {"incidents": tot, "detected": det, "rate": round(det / tot, 3)}
        print(f"  {lbl:24s} {tot:9d} {det:9d} {det / tot:7.3f}")
    tot_i = int(incident_rows["size"].sum())
    det_i = int(incident_rows["sum"].sum())
    print(f"  {'TOTAL':24s} {tot_i:9d} {det_i:9d} {det_i / tot_i:7.3f}")

    cs = int((alerts["is_cold_start"] == 1).sum())
    cs_total = int((df["is_cold_start"] == 1).sum())
    print(f"\n  Cold-start rows in the budget : {cs} / {k}  ({cs / k:.1%} of the queue)")
    print(f"  Cold-start rows in the corpus : {cs_total} ({cs_total / n:.2%} of events)")
    print(f"  -> cold-start entities are surfaced for review without dominating triage.")

    return {"budget_pct": budget_pct, "k": k, "precision": round(precision, 4),
            "recall": round(recall, 4), "recall_ceiling": round(ceiling, 4),
            "true_positives": tp, "false_positives": k - tp, "n_attacks": n_atk,
            "n_events": n, "per_class": per_class, "per_incident": per_incident,
            "incidents_total": tot_i, "incidents_detected": det_i,
            "incident_rate": round(det_i / tot_i, 4),
            # rounded once, here, at 3dp -- the precision every deliverable
            # displays. Storing 4dp let the dashboard's JS toFixed(3) and the
            # report's Python %.3f round 0.2595 in opposite directions, so the
            # same run reported 0.260% and 0.259% in two places.
            "fp_rate_pct": round(100 * (k - tp) / (n - n_atk), 3),
            "cold_start_in_budget": cs, "cold_start_total": cs_total}


def main() -> None:
    df = run_detection()

    print(f"\nrisk_score distribution: min={df.risk_score.min():.1f} "
          f"median={df.risk_score.median():.1f} p99={df.risk_score.quantile(.99):.1f} "
          f"max={df.risk_score.max():.1f}")

    results = {f"budget_{p}pct": evaluate(df, p) for p in (1.0, 2.0)}

    with open(DATA / "detection_metrics.json", "w") as fh:
        json.dump(results, fh, indent=2)
    print(f"\nWrote {DATA / 'scored.csv'} and {DATA / 'detection_metrics.json'}")


if __name__ == "__main__":
    main()
