"""
Second stage: what KIND of attack is this?

=============================================================================
WHERE THIS SITS
=============================================================================
This runs only on events that already cleared detection (the top ~1% by risk
score). That ordering is deliberate:

  * it is cheap -- the forest and, later, SHAP touch 1% of traffic, not 100%;
  * it never has to decide "attack or not", which is the detector's job under
    1.09% class imbalance. It only has to name a category for something already
    considered suspicious, which is a far easier and better-posed problem.

=============================================================================
HONEST EVALUATION
=============================================================================
The classifier is fit on the TRAIN split only and that same fitted model is
what gets deployed and reported on. It is tempting to refit on all labelled
attacks before deployment "to use all the data" -- but then every accuracy
number printed afterwards is measured on rows the model trained on, and is
meaningless. Every headline number below is out-of-sample.

In production you would not have attack-type labels on day one. The realistic
path is: ship the unsupervised detector, let analysts label the alert queue for
a few weeks, then train this on that growing set. The synthetic ground truth
stands in for that analyst feedback here.
"""

from __future__ import annotations

import json

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from features import MODEL_FEATURES
from paths import DATA

# Below this confidence the alert is shown as "uncertain" rather than being
# given a category it does not deserve. Partial mitigation only -- see the
# limitation noted at the bottom of this file.
MIN_CONFIDENCE = 0.45


def train_classifier(scored: pd.DataFrame):
    attacks = scored[scored["label"] != "normal"].copy()
    X = attacks[MODEL_FEATURES].fillna(0.0)
    y = attacks["label"]

    X_tr, X_te, y_tr, y_te, idx_tr, idx_te = train_test_split(
        X, y, attacks["session_id"], test_size=0.30, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=400, max_depth=10, min_samples_leaf=2,
        class_weight="balanced_subsample", random_state=42, n_jobs=-1,
    ).fit(X_tr, y_tr)

    y_pred = clf.predict(X_te)
    print("=== Attack-type classifier: HELD-OUT test set ===")
    print(f"train rows: {len(X_tr)}   test rows: {len(X_te)}\n")
    print(classification_report(y_te, y_pred, zero_division=0, digits=3))

    labels_sorted = sorted(y.unique())
    cm = confusion_matrix(y_te, y_pred, labels=labels_sorted)
    print("Confusion matrix (rows = truth, cols = predicted):")
    width = max(len(l) for l in labels_sorted)
    print(" " * (width + 2) + "  ".join(f"{l[:7]:>7s}" for l in labels_sorted))
    for name, row in zip(labels_sorted, cm):
        print(f"{name:{width}s}  " + "  ".join(f"{v:7d}" for v in row))

    top = sorted(zip(MODEL_FEATURES, clf.feature_importances_),
                 key=lambda t: -t[1])[:10]
    print("\nTop-10 features by importance:")
    for name, imp in top:
        print(f"  {name:32s} {imp:.4f}")

    return clf, set(idx_te), classification_report(
        y_te, y_pred, zero_division=0, digits=3, output_dict=True)


def apply_classifier(scored: pd.DataFrame, clf, top_pct: float = 1.0):
    """Type every event inside the alert budget. Selection uses the same
    top-k rule as the detector's evaluate(), not a quantile cutoff, so the
    flagged set is exactly the alert queue an analyst would see."""
    df = scored.copy()
    k = max(1, int(round(len(df) * top_pct / 100.0)))
    flagged_idx = df.nlargest(k, "risk_score", keep="first").index

    X = df.loc[flagged_idx, MODEL_FEATURES].fillna(0.0)
    probs = clf.predict_proba(X)
    classes = np.asarray(clf.classes_)
    best = probs.argmax(axis=1)
    conf = probs.max(axis=1)
    pred = classes[best]
    pred = np.where(conf >= MIN_CONFIDENCE, pred, "uncertain")

    df["predicted_attack_type"] = "not_flagged"
    df["predicted_attack_confidence"] = 0.0
    df.loc[flagged_idx, "predicted_attack_type"] = pred
    df.loc[flagged_idx, "predicted_attack_confidence"] = conf.round(3)
    return df, flagged_idx


def main() -> None:
    scored = pd.read_csv(DATA / "scored.csv", parse_dates=["timestamp"])
    clf, test_ids, report = train_classifier(scored)

    joblib.dump(clf, DATA / "attack_classifier.joblib")

    df, flagged_idx = apply_classifier(scored, clf, top_pct=1.0)
    flagged = df.loc[flagged_idx]

    print(f"\n=== Live application to the {len(flagged)}-event alert queue (top 1%) ===")
    true_atk = flagged[flagged["label"] != "normal"]
    held_out = true_atk[true_atk["session_id"].isin(test_ids)]

    acc_all = (true_atk["predicted_attack_type"] == true_atk["label"]).mean()
    acc_oos = (held_out["predicted_attack_type"] == held_out["label"]).mean()

    print(f"  true attacks in queue          : {len(true_atk)}")
    print(f"  type-match accuracy, ALL       : {acc_all:.3f}   "
          f"(optimistic - includes rows the model trained on)")
    print(f"  type-match accuracy, HELD-OUT  : {acc_oos:.3f}   "
          f"({len(held_out)} rows the model never saw)  <-- the honest number")

    unc = int((flagged["predicted_attack_type"] == "uncertain").sum())
    print(f"  routed to 'uncertain' (conf<{MIN_CONFIDENCE}) : {unc}")

    fp = flagged[flagged["label"] == "normal"]
    typed_fp = int((fp["predicted_attack_type"] != "uncertain").sum())
    print(f"\n  LIMITATION, measured: {len(fp)} of the {len(flagged)} queued events are "
          f"benign. The confidence\n  floor diverts {len(fp) - typed_fp} of them "
          f"({(len(fp) - typed_fp) / max(len(fp), 1):.0%}) to 'uncertain', but {typed_fp} still "
          f"receive a confident\n  attack category: the classifier is conditioned on 'this is "
          f"an attack' and has no\n  benign class to fall back to. See report Section 7.")

    print("\n  Predicted type distribution in the queue:")
    for t, n in flagged["predicted_attack_type"].value_counts().items():
        share_true = (flagged[flagged["predicted_attack_type"] == t]["label"] != "normal").mean()
        print(f"    {t:24s} {n:4d}   ({share_true:.0%} of these are genuine attacks)")

    df.to_csv(DATA / "classified.csv", index=False)
    with open(DATA / "classifier_metrics.json", "w") as fh:
        json.dump({"held_out_report": report,
                   "type_match_accuracy_held_out": round(float(acc_oos), 4),
                   "type_match_accuracy_all": round(float(acc_all), 4),
                   "queue_size": int(len(flagged)),
                   "benign_in_queue": int(len(fp)),
                   "benign_given_confident_type": typed_fp,
                   "routed_uncertain": unc}, fh, indent=2)
    print(f"\nWrote {DATA / 'classified.csv'} and {DATA / 'classifier_metrics.json'}")


if __name__ == "__main__":
    main()
