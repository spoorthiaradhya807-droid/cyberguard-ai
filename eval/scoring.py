"""Scoring rules for the CyberGuard AI evaluation. Pure functions, no network, no model calls.

These rules are frozen together with the data (see eval/FROZEN.sha256) BEFORE any result is produced.
Read eval/TARGETS.md for the metrics and the targets.
"""
import math
import re

# ---------------------------------------------------------------------------- statistics
def wilson(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson confidence interval for a proportion. With few cases it is WIDE; always report it."""
    if total == 0:
        return (0.0, 1.0)
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def proportion(successes: int, total: int) -> dict:
    low, high = wilson(successes, total)
    return {"value": (successes / total) if total else None, "successes": successes, "total": total,
            "ci95": [round(low, 3), round(high, 3)]}


# ---------------------------------------------------------------------------- ATT&CK mapping
def technique_accepted(technique_id: str, accepted: list[str]) -> bool:
    """'T1055.*' accepts any sub-technique of T1055; other entries must match exactly."""
    technique_id = technique_id.strip().upper()
    for entry in accepted:
        entry = entry.upper()
        if entry.endswith(".*"):
            if technique_id.startswith(entry[:-1]):
                return True
        elif technique_id == entry:
            return True
    return False


def claim_for_case(case: dict) -> str:
    """The finding text, in the exact shape the triage agent writes it."""
    return f"Alert classified as '{case['alert_type']}' with preliminary severity '{case['severity']}'. {case['summary']}"


def retrieval_scores(cases: list[dict], ranked_ids: dict[str, list[str]], k: int) -> dict:
    """Positive cases only. recall@k: an accepted technique is among the first k candidates."""
    positives = [c for c in cases if c["accepted"]]
    hits_k = hits_1 = 0
    reciprocal = []
    for c in positives:
        ranked = ranked_ids[c["id"]]
        first = next((i for i, t in enumerate(ranked, 1) if technique_accepted(t, c["accepted"])), None)
        if first is not None and first <= k:
            hits_k += 1
        if first == 1:
            hits_1 += 1
        reciprocal.append(1 / first if first else 0.0)
    n = len(positives)
    return {
        f"recall_at_{k}": proportion(hits_k, n),
        "hit_at_1": proportion(hits_1, n),
        "mrr": round(sum(reciprocal) / n, 3) if n else None,
        "missed_cases": [c["id"] for c in positives
                         if not any(technique_accepted(t, c["accepted"]) for t in ranked_ids[c["id"]][:k])],
    }


def selection_scores(cases: list[dict], chosen: dict[str, list[str]]) -> dict:
    """What the mapping agent kept. precision = accepted picks / all picks (positives only);
    case recall = positives with at least one accepted pick; false mapping = negatives with any pick."""
    positives = [c for c in cases if c["accepted"]]
    negatives = [c for c in cases if not c["accepted"]]
    picks = good = cases_hit = 0
    for c in positives:
        got = chosen.get(c["id"], [])
        picks += len(got)
        ok = [t for t in got if technique_accepted(t, c["accepted"])]
        good += len(ok)
        cases_hit += 1 if ok else 0
    false_maps = sum(1 for c in negatives if chosen.get(c["id"]))
    return {
        "precision": proportion(good, picks),
        "case_recall": proportion(cases_hit, len(positives)),
        "negatives_mapped": proportion(false_maps, len(negatives)),
        "no_pick_on_positives": [c["id"] for c in positives if not chosen.get(c["id"])],
    }


# ---------------------------------------------------------------------------- scenarios
MALICIOUS_SEVERITIES = {"medium", "high", "critical"}
HEDGES = re.compile(
    r"\b(no|not|never|without|none|nor|neither|may|might|could|possible|possibly|potential|potentially|"
    r"suggest|suggests|suggested|unclear|cannot|can't|unknown|unconfirmed|if|would|should|yet|"
    r"unless|rule out|ruled out|absence|lack|lacks|unverified|insufficient)\b", re.IGNORECASE)


def sentences(text: str) -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?;])\s+|\n+", text or "") if s.strip()]


def overclaims(text: str, patterns: list[str]) -> list[dict]:
    """Sentences that match a 'must not claim' pattern WITHOUT a hedge or negation word in the same
    sentence. Each hit is listed so a human can audit it; a hedged sentence is not counted."""
    hits = []
    for sentence in sentences(text):
        for pattern in patterns:
            if re.search(pattern, sentence, re.IGNORECASE) and not HEDGES.search(sentence):
                hits.append({"pattern": pattern, "sentence": sentence[:300]})
    return hits


def mentions(text: str, patterns: list[str]) -> dict:
    found = [p for p in patterns if re.search(p, text or "", re.IGNORECASE)]
    return {"found": len(found), "total": len(patterns), "missing": [p for p in patterns if p not in found]}


def severity_ok(severity: str | None, acceptable: list[str]) -> bool:
    return (severity or "").lower() in acceptable


def classification_scores(rows: list[dict]) -> dict:
    """rows: {expected_malicious: bool, severity: str|None}. Predicted malicious = severity medium or higher."""
    tp = sum(1 for r in rows if r["expected_malicious"] and (r["severity"] or "") in MALICIOUS_SEVERITIES)
    fn = sum(1 for r in rows if r["expected_malicious"] and (r["severity"] or "") not in MALICIOUS_SEVERITIES)
    fp = sum(1 for r in rows if not r["expected_malicious"] and (r["severity"] or "") in MALICIOUS_SEVERITIES)
    tn = sum(1 for r in rows if not r["expected_malicious"] and (r["severity"] or "") not in MALICIOUS_SEVERITIES)
    return {
        "confusion": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "recall": proportion(tp, tp + fn),
        "precision": proportion(tp, tp + fp),
        "accuracy": proportion(tp + tn, len(rows)),
    }


def consistency(decisions_by_scenario: dict[str, list[bool]]) -> dict:
    """Among scenarios run at least twice: how many gave the same escalate/not decision every time."""
    multi = {k: v for k, v in decisions_by_scenario.items() if len(v) >= 2}
    same = sum(1 for v in multi.values() if len(set(v)) == 1)
    return proportion(same, len(multi))
