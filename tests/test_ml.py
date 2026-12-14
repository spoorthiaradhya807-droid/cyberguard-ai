import numpy as np
import pandas as pd
import pytest

from app.ml.baseline import (
    LogisticBaseline, binary_metrics, load_model, per_category_recall, roc_auc, save_model,
)
from app.ml.dataset import DatasetError, load_split, validate
from app.ml.features import Preprocessor


def fake_frame(n=600, seed=0):
    """Synthetic table with UNSW-like columns. Used ONLY to test the code, never to report results."""
    rng = np.random.default_rng(seed)
    label = rng.integers(0, 2, n)
    return pd.DataFrame({
        "id": range(n),
        "dur": np.where(label == 1, rng.exponential(0.2, n), rng.exponential(2.0, n)),
        "sbytes": np.where(label == 1, rng.integers(1000, 90000, n), rng.integers(40, 900, n)),
        "dbytes": rng.integers(0, 5000, n),
        "sttl": np.where(label == 1, 254, 62) + rng.integers(0, 2, n),
        "proto": rng.choice(["tcp", "udp", "icmp"], n),
        "service": rng.choice(["-", "http", "dns"], n),
        "state": rng.choice(["FIN", "INT", "CON"], n),
        "attack_cat": np.where(label == 1, "Exploits", "Normal"),
        "label": label,
    })


def test_auc_and_metrics_hand_checked():
    assert roc_auc(np.array([0, 0, 1, 1]), np.array([0.1, 0.4, 0.35, 0.8])) == pytest.approx(0.75)
    assert roc_auc(np.array([0, 1]), np.array([0.5, 0.5])) == pytest.approx(0.5)  # ties
    m = binary_metrics(np.array([1, 1, 1, 0, 0, 0]), np.array([1, 1, 0, 1, 0, 0]))
    assert m["confusion"] == {"tp": 2, "tn": 2, "fp": 1, "fn": 1}
    assert m["precision"] == pytest.approx(0.6667, abs=1e-4) and m["recall"] == pytest.approx(0.6667, abs=1e-4)
    assert m["false_positive_rate"] == pytest.approx(0.3333, abs=1e-4)


def test_pipeline_learns_a_clear_signal_and_is_deterministic():
    train, test = validate(fake_frame(800, 1), "t"), validate(fake_frame(400, 2), "t")
    pre = Preprocessor().fit(train)
    a = LogisticBaseline(epochs=150).fit(pre.transform(train), train["label"].to_numpy())
    b = LogisticBaseline(epochs=150).fit(pre.transform(train), train["label"].to_numpy())
    assert np.allclose(a.w, b.w)
    m = binary_metrics(test["label"].to_numpy(), a.predict(pre.transform(test)))
    assert m["accuracy"] > 0.9


def test_preprocessor_learns_from_training_data_only():
    train, test = validate(fake_frame(300, 1), "t"), validate(fake_frame(300, 2), "t")
    pre = Preprocessor().fit(train)
    mean_before = pre.mean.copy()
    pre.transform(test)
    assert np.array_equal(mean_before, pre.mean)  # transforming test data changes nothing


def test_unseen_categories_and_missing_columns_do_not_crash():
    train = validate(fake_frame(300, 1), "t")
    pre = Preprocessor().fit(train)
    odd = validate(fake_frame(20, 3), "t")
    odd["proto"] = "never-seen"
    X = pre.transform(odd.drop(columns=["dbytes"]))
    assert X.shape == (20, len(pre.feature_names)) and np.isfinite(X).all()


def test_save_and_load_roundtrip(tmp_path):
    train = validate(fake_frame(300, 1), "t")
    pre = Preprocessor().fit(train)
    model = LogisticBaseline(epochs=50).fit(pre.transform(train), train["label"].to_numpy())
    save_model(tmp_path / "m.npz", pre, model)
    pre2, model2 = load_model(tmp_path / "m.npz")
    X = pre.transform(train)
    assert np.allclose(model.predict_proba(X), model2.predict_proba(pre2.transform(train)))


def test_dataset_validation_errors(tmp_path):
    with pytest.raises(DatasetError):
        validate(pd.DataFrame({"a": [1]}), "x")
    with pytest.raises(DatasetError):
        validate(fake_frame(10).assign(label=5), "x")
    with pytest.raises(DatasetError):
        load_split(tmp_path)


def test_per_category_recall():
    cats = np.array(["Normal", "Normal", "DoS", "DoS"])
    out = per_category_recall(cats, np.array([0, 1, 1, 1]))
    assert out["DoS"]["flagged_share"] == 1.0 and out["Normal (false alarm rate)"]["flagged_share"] == 0.5
