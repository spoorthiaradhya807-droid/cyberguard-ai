"""Descriptive check (NOT a tuning step): how many mapping cases share a word with an accepted technique name,
and how retrieval did on those that do not. Run after eval.run_retrieval. Needs the ATT&CK index.

    python -m eval.posthoc_overlap
"""
import json
import re

from app.rag.runtime import get_attack_store
from eval.common import EVAL_DIR, RESULTS_DIR, result_path

STOP = {"with", "from", "data", "file", "files", "using", "through", "system", "remote", "access", "valid", "over", "into", "other"}


def tokens(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z]{4,}", text.lower()) if w not in STOP}


def main() -> None:
    store = get_attack_store()
    cases = [c for c in json.loads((EVAL_DIR / "data/attack_mapping_eval.json").read_text(encoding="utf-8"))["cases"] if c["accepted"]]
    first = json.loads(result_path("retrieval", 1).read_text(encoding="utf-8"))
    missed = set(first["scores"]["missed_cases"])
    overlap, none = [], []
    for c in cases:
        words = tokens(c["alert_type"] + " " + c["summary"])
        names = [store.by_id[a]["name"] for a in c["accepted"] if not a.endswith(".*") and a in store.by_id]
        (overlap if any(tokens(n) & words for n in names) else none).append(c["id"])
    out = {
        "note": "Descriptive only. Cases that repeat words from the technique name are easier for keyword-style retrieval.",
        "cases_sharing_a_name_word": len(overlap), "cases_without": len(none), "without_ids": none,
        "recall_at_k_without_shared_word": f"{sum(1 for i in none if i not in missed)}/{len(none)}",
    }
    (RESULTS_DIR / "retrieval_posthoc_overlap.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
