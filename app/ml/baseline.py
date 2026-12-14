"""A small logistic-regression classifier written with numpy only.

scikit-learn is blocked by Windows Application Control on this machine, so this is the
baseline. It is simple on purpose: easy to explain and fast to train.
"""
import json
from pathlib import Path

import numpy as np

from app.ml.features import Preprocessor


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(z, -35, 35)))


class LogisticBaseline:
    def __init__(self, l2: float = 1e-3, lr: float = 0.05, epochs: int = 300) -> None:
        self.l2, self.lr, self.epochs = l2, lr, epochs
        self.threshold: float = 0.5
        self.w: np.ndarray = np.zeros(0)
        self.b: float = 0.0
        self.history: list[float] = []

    def fit(self, X: np.ndarray, y: np.ndarray) -> "LogisticBaseline":
        """Full-batch Adam. Starts from zeros, so the same data always gives the same model."""
        n, d = X.shape
        w, b = np.zeros(d), 0.0
        m_w, v_w, m_b, v_b = np.zeros(d), np.zeros(d), 0.0, 0.0
        beta1, beta2, eps = 0.9, 0.999, 1e-8
        self.history = []
        for t in range(1, self.epochs + 1):
            p = _sigmoid(X @ w + b)
            error = p - y
            g_w = X.T @ error / n + self.l2 * w
            g_b = float(error.mean())
            m_w = beta1 * m_w + (1 - beta1) * g_w
            v_w = beta2 * v_w + (1 - beta2) * g_w**2
            m_b = beta1 * m_b + (1 - beta1) * g_b
            v_b = beta2 * v_b + (1 - beta2) * g_b**2
            w -= self.lr * (m_w / (1 - beta1**t)) / (np.sqrt(v_w / (1 - beta2**t)) + eps)
            b -= self.lr * (m_b / (1 - beta1**t)) / (np.sqrt(v_b / (1 - beta2**t)) + eps)
            if t % 10 == 0 or t == 1:
                loss = -np.mean(y * np.log(p + 1e-12) + (1 - y) * np.log(1 - p + 1e-12))
                self.history.append(round(float(loss), 5))
        self.w, self.b = w, b
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        return _sigmoid(X @ self.w + self.b)

    def predict(self, X: np.ndarray, threshold: float | None = None) -> np.ndarray:
        cut = self.threshold if threshold is None else threshold
        return (self.predict_proba(X) >= cut).astype(int)


def choose_threshold(y: np.ndarray, score: np.ndarray, max_fpr: float = 0.10) -> float:
    """Lowest cut-off that keeps the false-positive rate at or below max_fpr on THIS data.

    Use held-out training data here, never the test file. A lower cut-off catches more attacks,
    so the lowest cut-off that still meets the false-alarm limit gives the highest recall.
    """
    negatives = np.asarray(score)[np.asarray(y).astype(int) == 0]
    if len(negatives) == 0:
        return 0.5
    quantile = float(np.quantile(negatives, 1.0 - max_fpr))
    return float(np.nextafter(quantile, np.inf))  # predict attack only when score >= threshold


def roc_auc(y: np.ndarray, score: np.ndarray) -> float:
    """Area under the ROC curve from ranks (ties get average rank)."""
    y = np.asarray(y).astype(int)
    pos, neg = int(y.sum()), int((1 - y).sum())
    if pos == 0 or neg == 0:
        return float("nan")
    order = np.argsort(score, kind="mergesort")
    sorted_scores = np.asarray(score)[order]
    ranks = np.empty(len(score), dtype=float)
    i = 0
    while i < len(sorted_scores):
        j = i
        while j + 1 < len(sorted_scores) and sorted_scores[j + 1] == sorted_scores[i]:
            j += 1
        ranks[order[i : j + 1]] = (i + j) / 2 + 1
        i = j + 1
    return float((ranks[y == 1].sum() - pos * (pos + 1) / 2) / (pos * neg))


def binary_metrics(y: np.ndarray, pred: np.ndarray, score: np.ndarray | None = None) -> dict:
    y, pred = np.asarray(y).astype(int), np.asarray(pred).astype(int)
    tp = int(((y == 1) & (pred == 1)).sum())
    tn = int(((y == 0) & (pred == 0)).sum())
    fp = int(((y == 0) & (pred == 1)).sum())
    fn = int(((y == 1) & (pred == 0)).sum())

    def ratio(a: int, b: int) -> float:
        return round(a / b, 4) if b else 0.0

    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    out = {
        "accuracy": ratio(tp + tn, len(y)),
        "precision": precision,
        "recall": recall,
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
        "false_positive_rate": ratio(fp, fp + tn),
        "confusion": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
    }
    if score is not None:
        out["roc_auc"] = round(roc_auc(y, score), 4)
    return out


def per_category_recall(categories: np.ndarray, pred: np.ndarray) -> dict:
    """Share of each attack category that was flagged as an attack (Normal = share wrongly flagged)."""
    result = {}
    for cat in sorted(set(categories)):
        mask = categories == cat
        flagged = float(pred[mask].mean())
        key = f"{cat} (false alarm rate)" if cat == "Normal" else cat
        result[key] = {"rows": int(mask.sum()), "flagged_share": round(flagged, 4)}
    return result


def save_model(path: str | Path, pre: Preprocessor, model: LogisticBaseline) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    np.savez(
        path, w=model.w, b=np.array([model.b]), threshold=np.array([model.threshold]),
        preprocessor=np.array(pre.dumps()),
    )


def load_model(path: str | Path) -> tuple[Preprocessor, LogisticBaseline]:
    data = np.load(path, allow_pickle=False)  # no pickle: the file cannot run code
    pre = Preprocessor.from_dict(json.loads(str(data["preprocessor"])))
    model = LogisticBaseline()
    model.w, model.b = data["w"], float(data["b"][0])
    if "threshold" in data.files:  # models saved before Step 6b have no threshold: keep 0.5
        model.threshold = float(data["threshold"][0])
    return pre, model
