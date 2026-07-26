"""
Explainability: why is this alert on the analyst's screen?

Two sources are merged per alert, because they answer different questions:

  RULE REASONS  -- "which known signature fired, and on what value"
                   Deterministic, already in English, auditable. This is what
                   an analyst quotes in a ticket.

  SHAP VALUES   -- "given the model called this credential stuffing rather than
                   brute force, which features drove that choice"
                   Explains the type attribution, which the rules do not.

Neither alone is enough: rules cannot explain the classifier's category
choice, and SHAP cannot tell you the alert exists because 14 auths failed from
one IP in five minutes.

SHAP runs only over the ~1% of events already in the alert queue, which is what
makes an otherwise expensive method affordable.
"""

from __future__ import annotations

import json

import joblib
import numpy as np
import pandas as pd
import shap

from features import MODEL_FEATURES
from paths import DASHBOARD, DATA

# Explicit feature -> analyst-facing phrase. Never show a raw column name in
# the UI: "novel_resource_breadth_1h" means nothing at 3am during an incident.
FEATURE_PHRASES = {
    "hour_of_day": "hour of day",
    "day_of_week": "day of week",
    "is_off_hours": "activity outside normal working hours",
    "hour_z": "login hour unusual for this entity's own rhythm",
    "time_since_last_event_min": "gap since this entity's previous session",
    "entity_seen_count": "how much history exists for this entity",
    "is_cold_start": "entity has almost no observed history",
    "new_resource_flag": "resource never accessed by this entity before",
    "new_ip_for_entity": "source IP never used by this entity before",
    "geo_is_new": "login from a location outside this entity's usual pattern",
    "entity_distinct_cities": "number of locations this entity normally uses",
    "fp_is_new": "device fingerprint never seen for this entity",
    "fp_is_non_modal": "device is not this entity's primary device",
    "entity_distinct_fps": "number of devices this entity normally uses",
    "auth_method_is_new": "authentication method new for this entity",
    "geo_km_from_home": "distance from this entity's usual location",
    "geo_velocity_kmph": "implied travel speed since the previous session",
    "auth_result_fail": "the authentication failed",
    "entity_fail_count_10min": "recent failed logins for this account",
    "ip_fail_count_5min": "recent failed logins from this source IP",
    "ip_distinct_entities_10min": "distinct accounts touched from this IP (10 min)",
    "ip_distinct_entities_60min": "distinct accounts touched from this IP (60 min)",
    "ip_seen_count": "how often this source IP has been seen overall",
    "session_duration": "session length",
    "session_duration_z": "session length versus this entity's own norm",
    "resources_touched_session": "resources touched in this session",
    "resource_breadth_1h": "distinct resources touched in the past hour",
    "novel_resource_breadth_1h": "first-ever-accessed resources in the past hour",
    "privileged_cmd_flag": "a privileged command was issued",
    "cmd_seq_len": "command sequence length",
    "cmd_distinct_len": "variety of distinct commands issued",
}

TOP_SHAP_FEATURES = 4


def _shap_row(shap_values, row_idx: int, class_idx: int, n_features: int) -> np.ndarray:
    """Pull one (sample, class) vector out of whatever shape SHAP returned.

    shap changes this between versions and between model types:
      * list of per-class arrays, each (n_samples, n_features)
      * a single 3D array (n_samples, n_features, n_classes)
      * a 2D array (n_samples, n_features) for single-output models
    """
    if isinstance(shap_values, list):
        arr = np.asarray(shap_values[class_idx])
        return arr[row_idx] if arr.ndim == 2 else arr[row_idx].ravel()

    arr = np.asarray(shap_values)
    if arr.ndim == 3:
        # (samples, features, classes) is current; (classes, samples, features)
        # was emitted by older versions -- disambiguate on the axis sizes.
        if arr.shape[1] == n_features:
            return arr[row_idx, :, class_idx]
        return arr[class_idx, row_idx, :]
    if arr.ndim == 2:
        return arr[row_idx]
    raise ValueError(f"unexpected SHAP output shape {arr.shape}")


def _fmt(value: float) -> str:
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return "n/a"
    if float(value).is_integer():
        return f"{int(value):,}"
    return f"{value:,.2f}"


def build_alerts(top_n: int = 400) -> list[dict]:
    df = pd.read_csv(DATA / "classified.csv", parse_dates=["timestamp"])
    clf = joblib.load(DATA / "attack_classifier.joblib")

    flagged = (df[df["predicted_attack_type"] != "not_flagged"]
               .sort_values("risk_score", ascending=False)
               .head(top_n)
               .reset_index(drop=True))

    X = flagged[MODEL_FEATURES].fillna(0.0)
    explainer = shap.TreeExplainer(clf)
    shap_values = explainer.shap_values(X, check_additivity=False)
    classes = list(clf.classes_)

    shape_desc = (f"list[{len(shap_values)}]" if isinstance(shap_values, list)
                  else str(np.asarray(shap_values).shape))
    print(f"SHAP output shape: {shape_desc}  (handled)")

    # For 'uncertain' alerts there is no predicted class, so explain the
    # model's best guess and say so, rather than dropping the explanation.
    proba = clf.predict_proba(X)
    argmax_class = np.asarray(classes)[proba.argmax(axis=1)]

    alerts: list[dict] = []
    for i, row in flagged.iterrows():
        predicted = row["predicted_attack_type"]
        explained = predicted if predicted in classes else str(argmax_class[i])
        sv = _shap_row(shap_values, i, classes.index(explained), len(MODEL_FEATURES))

        order = np.argsort(-np.abs(sv))[:TOP_SHAP_FEATURES]
        model_reasons = []
        for j in order:
            contrib = float(sv[j])
            if abs(contrib) < 1e-6:
                continue
            feat = MODEL_FEATURES[j]
            model_reasons.append({
                "feature": feat,
                "phrase": FEATURE_PHRASES.get(feat, feat),
                "value": _fmt(row[feat]),
                "contribution": round(contrib, 4),
                "direction": "supports" if contrib > 0 else "argues against",
            })

        alerts.append({
            "session_id": row["session_id"],
            "entity_id": row["entity_id"],
            "entity_type": row["entity_type"],
            "timestamp": row["timestamp"].isoformat(sep=" ", timespec="seconds"),
            "risk_score": round(float(row["risk_score"]), 1),
            "rule_score": round(float(row["rule_score"]), 1),
            "if_score": round(float(row["if_score"]), 1),
            "confidence": row["confidence"],
            "is_cold_start": bool(row["is_cold_start"]),
            "predicted_attack_type": predicted,
            "explained_as": explained,
            "predicted_attack_confidence": float(row["predicted_attack_confidence"]),
            "rule_reasons": json.loads(row["rule_reasons"]),
            "model_reasons": model_reasons,
            "source_ip": row["source_ip"],
            "geo_location": row["geo_location"],
            "resource_accessed": row["resource_accessed"],
            "auth_method": row["auth_method"],
            "auth_result": row["auth_result"],
            "device_fingerprint": row["device_fingerprint"],
            "command_sequence": row["command_sequence"],
            # kept only so the demo dashboard can show a validation column; a
            # production console would have analyst disposition here instead
            "ground_truth_DEMO_ONLY": row["label"],
        })

    out = DASHBOARD / "alerts.json"
    out.write_text(json.dumps(alerts, indent=2))
    print(f"Wrote {len(alerts)} explained alerts -> {out}")

    n_rules = sum(1 for a in alerts if a["rule_reasons"])
    n_model = sum(1 for a in alerts if a["model_reasons"])
    print(f"  alerts carrying >=1 rule reason  : {n_rules}/{len(alerts)}")
    print(f"  alerts carrying >=1 SHAP reason  : {n_model}/{len(alerts)}")

    print("\n--- Example explanation (highest-risk alert) ---")
    a = alerts[0]
    print(f"{a['entity_id']}  risk={a['risk_score']}  "
          f"type={a['predicted_attack_type']} (conf {a['predicted_attack_confidence']})")
    for r in a["rule_reasons"]:
        print(f"  [rule] {r}")
    for m in a["model_reasons"]:
        print(f"  [model] {m['phrase']} = {m['value']}  ({m['direction']}, "
              f"shap {m['contribution']:+.3f})")
    return alerts


if __name__ == "__main__":
    build_alerts()
