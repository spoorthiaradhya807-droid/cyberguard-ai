"""Train the numpy baseline on UNSW-NB15 and evaluate it on the official test file.

Usage:  python -m scripts.train_baseline

Writes data/processed/unsw_baseline.npz (model) and unsw_baseline_metrics.json (results).
Every number is computed from your data on your machine; nothing here is a stored result.
"""
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from app.ml.baseline import LogisticBaseline, binary_metrics, per_category_recall, save_model
from app.ml.dataset import describe, load_split
from app.ml.features import Preprocessor

DATA_DIR = "data/raw/unsw_nb15"
OUT_DIR = Path("data/processed")


def main() -> None:
    train, test = load_split(DATA_DIR)
    pre = Preprocessor().fit(train)  # statistics come from the training file only
    X_train, y_train = pre.transform(train), train["label"].to_numpy()
    X_test, y_test = pre.transform(test), test["label"].to_numpy()
    print(f"features: {X_train.shape[1]}  train rows: {len(y_train)}  test rows: {len(y_test)}")

    started = time.time()
    model = LogisticBaseline().fit(X_train, y_train)
    print(f"trained in {time.time() - started:.1f}s, loss {model.history[0]} -> {model.history[-1]}")

    test_score = model.predict_proba(X_test)
    test_pred = (test_score >= 0.5).astype(int)
    train_score = model.predict_proba(X_train)
    results = {
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model": "numpy logistic regression (L2, Adam, full batch)",
        "hyperparameters": {"l2": model.l2, "lr": model.lr, "epochs": model.epochs, "threshold": 0.5},
        "data": {"train": describe(train), "test": describe(test)},
        "train_metrics": binary_metrics(y_train, (train_score >= 0.5).astype(int), train_score),
        "test_metrics": binary_metrics(y_test, test_pred, test_score),
        "test_by_category": per_category_recall(test["attack_cat"].to_numpy()
                                                if "attack_cat" in test.columns
                                                else np.where(y_test == 1, "Attack", "Normal"), test_pred),
        # Context: what a model that ALWAYS says "attack" would score on the same test file.
        "always_attack_baseline": binary_metrics(y_test, np.ones_like(y_test)),
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    save_model(OUT_DIR / "unsw_baseline.npz", pre, model)
    (OUT_DIR / "unsw_baseline_metrics.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    for name in ("train_metrics", "test_metrics", "always_attack_baseline"):
        m = results[name]
        print(f"\n{name}: accuracy {m['accuracy']}  precision {m['precision']}  recall {m['recall']}  "
              f"f1 {m['f1']}  false-positive rate {m['false_positive_rate']}  auc {m.get('roc_auc', '-')}")
    print("\nTest set by category (share flagged as attack):")
    for cat, info in results["test_by_category"].items():
        print(f"    {cat:<28}{info['rows']:>7} rows   flagged {info['flagged_share']}")
    print(f"\nSaved model and metrics in {OUT_DIR}")


if __name__ == "__main__":
    main()
