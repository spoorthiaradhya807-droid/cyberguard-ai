"""Dataset analysis: score a network-flow CSV (UNSW-NB15 columns) with the trained baseline model.

The output has the same shape as the log analysis (summary, detections, timeline, evidence), so the
agents, the verifier and the report work unchanged. The model is a weak linear baseline with a known
false-alarm rate, and every piece of evidence says so using the REAL numbers from its metrics file.
"""
import io
import json
import logging
from functools import lru_cache
from pathlib import Path

import numpy as np
import pandas as pd

from app.config import get_settings
from app.ml.baseline import LogisticBaseline, load_model
from app.ml.features import Preprocessor
from app.tools.log_analysis import analyze_log_bytes

logger = logging.getLogger(__name__)

FLOW_REQUIRED = {"dur", "proto", "service", "state", "sbytes", "dbytes"}
# Heuristic bands, fixed here. The measured false-alarm rate on normal traffic is about the first band.
SHARE_MEDIUM = 0.30
SHARE_HIGH = 0.60
TOP_FLOWS = 5
SHOW_FIELDS = ["proto", "service", "state", "dur", "sbytes", "dbytes", "spkts", "dpkts", "rate"]


class FlowModelError(Exception):
    """The trained model is not available."""


def looks_like_flow_csv(data: bytes, filename: str = "") -> bool:
    """True if this is a CSV whose header has the UNSW-NB15 flow columns."""
    if not filename.lower().endswith(".csv"):
        return False
    first_line = data[:4000].split(b"\n", 1)[0].decode("utf-8-sig", errors="replace")
    columns = {c.strip().strip('"').lower() for c in first_line.split(",")}
    return FLOW_REQUIRED <= columns


@lru_cache
def load_flow_model(path: str) -> tuple[Preprocessor, LogisticBaseline]:
    if not Path(path).is_file():
        raise FlowModelError(f"The ML model file {path} does not exist. Train it first: python -m scripts.train_baseline")
    return load_model(path)


def load_metrics(path: str) -> dict | None:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def severity_for(share: float) -> str:
    if share > SHARE_HIGH:
        return "high"
    if share > SHARE_MEDIUM:
        return "medium"
    return "informational"


def _model_evidence(metrics: dict | None) -> str:
    """What the model is, and how well it did on a separate test file, using the saved real numbers."""
    if not metrics:
        return ("Model: numpy logistic regression trained on UNSW-NB15. Its evaluation file was not found, "
                "so no accuracy figures are available.")
    test = metrics.get("test_metrics_at_chosen_threshold", {})
    targets = metrics.get("targets", {})
    met = metrics.get("targets_met_on_test")
    weakest = sorted(
        ((k, v["flagged_share"]) for k, v in metrics.get("test_by_category", {}).items() if "false alarm" not in k),
        key=lambda kv: kv[1])[:2]
    text = (f"Model: {metrics.get('model', 'logistic regression')} trained on UNSW-NB15 training data. "
            f"On the separate UNSW-NB15 test file it flagged {test.get('recall')} of attacks (recall) and "
            f"{test.get('false_positive_rate')} of normal flows (false-alarm rate)"
            + (f"; its targets (false-alarm rate <= {targets.get('max_false_positive_rate')}, recall >= "
               f"{targets.get('min_recall')}) were {'met' if met else 'NOT met'}" if met is not None else "")
            + ". ")
    if weakest:
        text += "Weakest attack categories: " + ", ".join(f"{k} ({v} flagged)" for k, v in weakest) + ". "
    return text + "Real traffic can differ from this dataset, so these rates may not hold on other networks."


def analyze_flow_bytes(data: bytes, filename: str = "", limit: int = 50_000,
                       model: tuple[Preprocessor, LogisticBaseline] | None = None,
                       metrics: dict | None = None) -> dict:
    settings = get_settings()
    if model is None:
        model = load_flow_model(settings.flow_model_path)
    if metrics is None:
        metrics = load_metrics(settings.flow_metrics_path)
    pre, clf = model

    frame = pd.read_csv(io.BytesIO(data), low_memory=False, nrows=limit + 1, encoding="utf-8-sig")
    frame.columns = [str(c).strip().lower() for c in frame.columns]
    truncated = len(frame) > limit
    frame = frame.iloc[:limit].reset_index(drop=True)
    total = len(frame)
    notes: list[str] = []
    missing = [c for c in pre.numeric if c not in frame.columns]
    if missing:
        notes.append(f"{len(missing)} model input column(s) missing and treated as average: {', '.join(missing[:8])}")
    if "label" in frame.columns:
        notes.append("The file has a 'label' column; it is ignored. The model scores the flows by themselves.")

    score = clf.predict_proba(pre.transform(frame)) if total else np.zeros(0)
    flagged_mask = score >= clf.threshold
    flagged = int(flagged_mask.sum())
    share = flagged / total if total else 0.0

    summary = {
        "format": "unsw_flow_csv", "total_lines": total + 1, "events_parsed": total, "truncated": truncated,
        "first_event": None, "last_event": None,
        "action_counts": {"flagged_by_model": flagged, "not_flagged": total - flagged},
        "detections": 1 if total else 0, "notes": notes,
        "flagged_share": round(share, 4), "threshold": round(float(clf.threshold), 4),
    }
    evidence = [{
        "id": "E2", "source": "ml_flow_model", "kind": "flow_summary",
        "content": (f"Scored {total} network flows from {filename or 'the upload'}"
                    + (" (the file was cut at the row limit)" if truncated else "")
                    + f". The model flagged {flagged} flows ({share:.1%}); a flow is flagged when its score is at least "
                    f"{clf.threshold:.4f}. "
                    + _model_evidence(metrics) + (" Notes: " + "; ".join(notes) + "." if notes else "")),
    }]
    detections: list[dict] = []
    if total:
        order = np.argsort(-score)[:TOP_FLOWS]
        top_lines = []
        for i in order:
            row = frame.iloc[int(i)]
            fields = ", ".join(f"{c}={row[c]}" for c in SHOW_FIELDS if c in frame.columns)
            top_lines.append(f"row {int(i) + 2}: score {float(score[i]):.3f} ({fields})")
        flagged_frame = frame[flagged_mask]
        mix = []
        for col in ("proto", "service", "state"):
            if col in flagged_frame.columns and flagged:
                counts = flagged_frame[col].astype(str).value_counts().head(3)
                mix.append(f"{col}: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
        severity = severity_for(share)
        fpr = ((metrics or {}).get("test_metrics_at_chosen_threshold") or {}).get("false_positive_rate")
        within = ""
        if share <= SHARE_MEDIUM:
            within = " This share is within what the model's normal false-alarm rate alone could produce."
        elif fpr is not None:
            within = (f" The model's measured false-alarm rate on normal test traffic was {fpr}, "
                      f"so this share is clearly higher than false alarms alone would explain.")
        detections.append({
            "id": "D1", "rule": "ml_flow_anomaly", "severity": severity,
            "title": f"Model flagged {flagged} of {total} flows ({share:.1%})",
            "description": (f"A statistical model flagged {flagged} of {total} flows as attack-like at its fixed "
                            f"threshold. This is a model score, not proof of an attack.{within}"),
            "event_count": flagged, "line_numbers": [int(i) + 2 for i in order],
            "entities": {"flagged_share": round(share, 4)}, "first_seen": None, "last_seen": None,
            "samples": top_lines[:3], "evidence_id": "E3",
        })
        evidence.append({
            "id": "E3", "source": "ml_flow_model", "kind": "ml_flow_anomaly",
            "content": (f"[D1] rule=ml_flow_anomaly severity={severity}. Flagged {flagged} of {total} flows "
                        f"({share:.1%}); per-flow score cut-off {clf.threshold:.4f}. Severity bands are heuristics "
                        f"(informational up to {SHARE_MEDIUM:.0%} flagged, medium up to {SHARE_HIGH:.0%}, then high). "
                        f"Among flagged flows - {'; '.join(mix) or 'none'}. "
                        f"Highest-scoring flows: {' | '.join(top_lines)}"),
        })
    return {"summary": summary, "detections": detections, "timeline": [], "evidence": evidence}


def analyze_upload_bytes(data: bytes, filename: str = "", limit: int = 50_000) -> dict:
    """Flow CSV -> ML analysis. Anything else -> the log analysis from Step 5."""
    if looks_like_flow_csv(data, filename):
        return analyze_flow_bytes(data, filename, limit)
    return analyze_log_bytes(data, filename, limit)
