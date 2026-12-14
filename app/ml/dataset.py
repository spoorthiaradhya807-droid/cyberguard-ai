"""Load and validate the UNSW-NB15 training/testing CSV files (official partition)."""
from pathlib import Path

import numpy as np
import pandas as pd

TRAIN_FILE = "UNSW_NB15_training-set.csv"
TEST_FILE = "UNSW_NB15_testing-set.csv"
REQUIRED_COLUMNS = {"dur", "proto", "service", "state", "sbytes", "dbytes", "label"}


class DatasetError(Exception):
    """The dataset files are missing or do not look like UNSW-NB15."""


def validate(df: pd.DataFrame, name: str) -> pd.DataFrame:
    df = df.copy()
    df.columns = [str(c).strip().lower() for c in df.columns]
    missing = sorted(REQUIRED_COLUMNS - set(df.columns))
    if missing:
        raise DatasetError(f"{name}: missing expected columns {missing}. Found: {list(df.columns)[:12]}...")
    labels = set(pd.to_numeric(df["label"], errors="coerce").dropna().unique())
    if not labels <= {0, 1} or not labels:
        raise DatasetError(f"{name}: 'label' must contain only 0 and 1, found {sorted(labels)[:5]}")
    df["label"] = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int)
    if "attack_cat" in df.columns:
        df["attack_cat"] = df["attack_cat"].fillna("Normal").astype(str).str.strip()
        df.loc[df["attack_cat"].isin(["", "-"]), "attack_cat"] = "Normal"
    return df


def load_split(data_dir: str | Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    folder = Path(data_dir)
    paths = {"train": folder / TRAIN_FILE, "test": folder / TEST_FILE}
    for kind, path in paths.items():
        if not path.is_file():
            raise DatasetError(f"{kind} file not found: {path}")
    return (
        validate(pd.read_csv(paths["train"], low_memory=False), TRAIN_FILE),
        validate(pd.read_csv(paths["test"], low_memory=False), TEST_FILE),
    )


def describe(df: pd.DataFrame) -> dict:
    out = {
        "rows": int(len(df)),
        "columns": int(df.shape[1]),
        "attack_rows": int(df["label"].sum()),
        "attack_share": round(float(df["label"].mean()), 4),
        "missing_cells": int(df.isna().sum().sum()),
    }
    if "attack_cat" in df.columns:
        out["categories"] = {k: int(v) for k, v in df["attack_cat"].value_counts().items()}
    return out


def stratified_split(labels: np.ndarray, holdout: float = 0.2, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Row positions for (fit, holdout). Each label keeps its share. Same seed, same split."""
    rng = np.random.default_rng(seed)
    labels = np.asarray(labels)
    fit_idx, hold_idx = [], []
    for value in np.unique(labels):
        rows = np.flatnonzero(labels == value)
        rng.shuffle(rows)
        cut = int(round(len(rows) * holdout))
        hold_idx.append(rows[:cut])
        fit_idx.append(rows[cut:])
    return np.sort(np.concatenate(fit_idx)), np.sort(np.concatenate(hold_idx))
