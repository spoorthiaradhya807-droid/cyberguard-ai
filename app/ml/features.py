"""Turn a UNSW-NB15 table into a numeric matrix. Everything is learned from TRAINING data only."""
import json

import numpy as np
import pandas as pd

NON_FEATURES = {"id", "label", "attack_cat"}
CATEGORICAL = ["proto", "service", "state"]
TOP_CATEGORIES = 15
Z_CLIP = 10.0


class Preprocessor:
    def __init__(self) -> None:
        self.numeric: list[str] = []
        self.log_mask: np.ndarray = np.zeros(0, dtype=bool)
        self.mean: np.ndarray = np.zeros(0)
        self.std: np.ndarray = np.ones(0)
        self.categories: dict[str, list[str]] = {}

    # ---- learning (training data only, so the test set never leaks in) ----
    def fit(self, df: pd.DataFrame) -> "Preprocessor":
        cat_cols = [c for c in CATEGORICAL if c in df.columns]
        self.numeric = [
            c for c in df.columns
            if c not in NON_FEATURES and c not in cat_cols and pd.api.types.is_numeric_dtype(df[c])
        ]
        raw = df[self.numeric].to_numpy(dtype=float)
        raw = np.nan_to_num(raw, nan=0.0, posinf=0.0, neginf=0.0)
        low = raw.min(axis=0)
        median = np.median(raw, axis=0)
        # Heavy-tailed, non-negative columns (bytes, rates, loads) are compressed with log1p.
        self.log_mask = (low >= 0) & (raw.max(axis=0) > 100 * (median + 1))
        raw = self._apply_log(raw)
        self.mean = raw.mean(axis=0)
        std = raw.std(axis=0)
        self.std = np.where(std < 1e-12, 1.0, std)
        self.categories = {
            c: [str(v) for v in df[c].astype(str).value_counts().index[:TOP_CATEGORIES]] for c in cat_cols
        }
        return self

    def _apply_log(self, raw: np.ndarray) -> np.ndarray:
        out = raw.copy()
        out[:, self.log_mask] = np.log1p(np.maximum(out[:, self.log_mask], 0.0))
        return out

    @property
    def feature_names(self) -> list[str]:
        names = list(self.numeric)
        for col, values in self.categories.items():
            names += [f"{col}={v}" for v in values]
        return names

    # ---- applying ----
    def transform(self, df: pd.DataFrame) -> np.ndarray:
        raw = np.zeros((len(df), len(self.numeric)))
        for i, col in enumerate(self.numeric):
            if col in df.columns:  # a missing column becomes 0 (the training mean after scaling)
                raw[:, i] = pd.to_numeric(df[col], errors="coerce").to_numpy(dtype=float)
        raw = np.nan_to_num(raw, nan=0.0, posinf=0.0, neginf=0.0)
        scaled = np.clip((self._apply_log(raw) - self.mean) / self.std, -Z_CLIP, Z_CLIP)
        blocks = [scaled]
        for col, values in self.categories.items():
            series = df[col].astype(str).to_numpy() if col in df.columns else np.array([""] * len(df))
            for value in values:  # an unseen value gives all zeros for that column
                blocks.append((series == value).astype(float)[:, None])
        return np.hstack(blocks)

    # ---- saving without pickle ----
    def to_dict(self) -> dict:
        return {
            "numeric": self.numeric,
            "log_mask": self.log_mask.astype(int).tolist(),
            "mean": self.mean.tolist(),
            "std": self.std.tolist(),
            "categories": self.categories,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Preprocessor":
        p = cls()
        p.numeric = list(data["numeric"])
        p.log_mask = np.array(data["log_mask"], dtype=bool)
        p.mean = np.array(data["mean"], dtype=float)
        p.std = np.array(data["std"], dtype=float)
        p.categories = {k: list(v) for k, v in data["categories"].items()}
        return p

    def dumps(self) -> str:
        return json.dumps(self.to_dict())
