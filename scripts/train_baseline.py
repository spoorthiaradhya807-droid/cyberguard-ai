"""Train the numpy baseline on UNSW-NB15 and evaluate it on the official test file.

Usage:  python -m scripts.train_baseline

Method (written down BEFORE looking at test results):
  1. Split the TRAINING file 80/20 (stratified, fixed seed). Fit the preprocessor and model on 80%.
  2. Choose the decision threshold on the held-out 20%: the lowest cut-off that keeps the
     false-positive rate at or below TARGET_MAX_FPR.
  3. Evaluate on the official test file ONCE. The test file is never used to tune anything.

Every number is computed from your data on your machine; nothing here is a stored result.
"""
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from app.ml.baseline import (
    LogisticBaseline, binary_metrics, choose_threshold, per_category_recall, save_model,
)
from app.ml.dataset import describe, load_split, stratified_split
from app.ml.features import Preprocessor

DATA_DIR = "data/raw/unsw_nb15"
OUT_DIR = Path("data/processed")
HOLDOUT = 0.2
SEED = 42
EPOCHS = 600
# Proposed targets, fixed before tuning. The script reports honestly whether they were met.
TARGET_MAX_FPR = 0.10
TARGET_MIN_RECALL = 0.85


def main() -> None:
    train_full, test = load_split(DATA_DIR)
    fit_idx, hold_idx = stratified_split(train_full["label"].to_numpy(), HOLDOUT, SEED)
    fit, hold = train_full.iloc[fit_idx], train_full.iloc[hold_idx]

    pre = Preprocessor().fit(fit)  # statistics come from the 80% fitting part only
    X_fit, y_fit = pre.transform(fit), fit["label"].to_numpy()
    X_hold, y_hold = pre.transform(hold), hold["label"].to_numpy()
    X_test, y_test = pre.transform(test), test["label"].to_numpy()
    print(f"features: {X_fit.shape[1]}  fit rows: {len(y_fit)}  holdout rows: {len(y_hold)}  "
          f"test rows: {len(y_test)}")

    started = time.time()
    model = LogisticBaseline(epochs=EPOCHS).fit(X_fit, y_fit)
    print(f"trained in {time.time() - started:.1f}s, loss {model.history[0]} -> {model.history[-1]}")

    hold_score = model.predict_proba(X_hold)
    model.threshold = choose_threshold(y_hold, hold_score, TARGET_MAX_FPR)
    print(f"threshold chosen on holdout: {model.threshold:.4f} (default would be 0.5)")

    test_score = model.predict_proba(X_test)
    test_pred = model.predict(X_test)
    test_metrics = binary_metrics(y_test, test_pred, test_score)
    results = {
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model": "numpy logistic regression (L2, Adam, full batch)",
        "hyperparameters": {"l2": model.l2, "lr": model.lr, "epochs": model.epochs,
                            "threshold": model.threshold, "holdout": HOLDOUT, "seed": SEED},
        "targets": {"max_false_positive_rate": TARGET_MAX_FPR, "min_recall": TARGET_MIN_RECALL},
        "data": {"train_file": describe(train_full), "test_file": describe(test)},
        "holdout_metrics": binary_metrics(y_hold, model.predict(X_hold), hold_score),
        "test_metrics_at_chosen_threshold": test_metrics,
        "test_metrics_at_0.5": binary_metrics(y_test, model.predict(X_test, 0.5)),
        "test_by_category": per_category_recall(
            test["attack_cat"].to_numpy() if "attack_cat" in test.columns
            else np.where(y_test == 1, "Attack", "Normal"), test_pred),
        "always_attack_baseline": binary_metrics(y_test, np.ones_like(y_test)),
        "targets_met_on_test": bool(
            test_metrics["false_positive_rate"] <= TARGET_MAX_FPR
            and test_metrics["recall"] >= TARGET_MIN_RECALL
        ),
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    save_model(OUT_DIR / "unsw_baseline.npz", pre, model)
    (OUT_DIR / "unsw_baseline_metrics.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    for name in ("holdout_metrics", "test_metrics_at_chosen_threshold", "test_metrics_at_0.5",
                 "always_attack_baseline"):
        m = results[name]
        print(f"\n{name}:\n  accuracy {m['accuracy']}  precision {m['precision']}  recall {m['recall']}  "
              f"f1 {m['f1']}  false-positive rate {m['false_positive_rate']}  auc {m.get('roc_auc', '-')}")
    print("\nTest set by category (share flagged as attack, chosen threshold):")
    for cat, info in results["test_by_category"].items():
        print(f"    {cat:<28}{info['rows']:>7} rows   flagged {info['flagged_share']}")
    verdict = "MET" if results["targets_met_on_test"] else "NOT MET"
    print(f"\nTargets (false-positive rate <= {TARGET_MAX_FPR}, recall >= {TARGET_MIN_RECALL}) on test: {verdict}")
    print(f"Saved model and metrics in {OUT_DIR}")


if __name__ == "__main__":
    main()
