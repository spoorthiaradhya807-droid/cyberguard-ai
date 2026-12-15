"""E2 - ATT&CK retrieval. No model call: only the search over the real ATT&CK data.

    python -m eval.run_retrieval            (attempt 1)
    python -m eval.run_retrieval --attempt 2   (only after a declared change)
"""
import argparse
import json

from app.agents.attack_mapping import CANDIDATES_PER_FINDING, build_query
from app.rag.runtime import get_attack_store
from eval.common import EVAL_DIR, write_result
from eval.scoring import claim_for_case, retrieval_scores


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--attempt", type=int, default=1)
    args = parser.parse_args()

    store = get_attack_store()
    if store is None:
        raise SystemExit("ATT&CK index not built. Run: python -m scripts.download_attack ; python -m scripts.build_attack_index")
    cases = json.loads((EVAL_DIR / "data/attack_mapping_eval.json").read_text(encoding="utf-8"))["cases"]
    k = CANDIDATES_PER_FINDING
    ranked, shown = {}, {}
    for case in cases:
        query = build_query({"claim": claim_for_case(case)})  # no detection rule: same as a model-written finding
        found = store.search(query, k)
        ranked[case["id"]] = [t["id"] for t in found]
        shown[case["id"]] = [f"{t['id']} {t['name']}" for t in found]
    scores = retrieval_scores(cases, ranked, k)
    path = write_result("retrieval", args.attempt, {
        "k": k, "backend": store.backend, "attack_version": store.meta.get("version"),
        "techniques_in_index": len(store.techniques), "scores": scores, "top_candidates": shown,
        "accepted": {c["id"]: c["accepted"] for c in cases},
    })
    r = scores[f"recall_at_{k}"]
    print(f"recall@{k}: {r['successes']}/{r['total']} = {r['value']:.3f}  (95% CI {r['ci95']})")
    print(f"hit@1: {scores['hit_at_1']['successes']}/{scores['hit_at_1']['total']}   MRR: {scores['mrr']}")
    print("missed:", scores["missed_cases"])
    print("saved", path)


if __name__ == "__main__":
    main()
