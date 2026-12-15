"""E3 - ATT&CK mapping by the agent (candidates from the real data + Gemini choosing). Uses the REAL model.

    python -m eval.run_mapping                  (attempt 1; about 34 model calls)
    python -m eval.run_mapping --dry-run        (fake model: checks the plumbing, writes NOTHING)
"""
import argparse
import json
import time

from app.agents.attack_mapping import make_attack_mapping_node
from app.rag.runtime import get_attack_store
from eval.common import EVAL_DIR, write_result
from eval.scoring import claim_for_case, selection_scores


def fake_model():
    from tests.fakes import FakeLLM

    return FakeLLM()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--sleep", type=float, default=1.0, help="seconds between model calls")
    parser.add_argument("--note", default="")
    args = parser.parse_args()

    store = get_attack_store()
    if store is None:
        raise SystemExit("ATT&CK index not built. Run: python -m scripts.download_attack ; python -m scripts.build_attack_index")
    if args.dry_run:
        llm, models = fake_model(), {"primary": "FAKE (dry run)", "fallback": ""}
    else:
        from app.config import get_settings
        from app.llm import get_agent_llm

        settings = get_settings()
        if not settings.google_api_key:
            raise SystemExit("GOOGLE_API_KEY is not set in .env")
        llm, models = get_agent_llm(), {"primary": settings.gemini_model, "fallback": settings.gemini_fallback_model}

    node = make_attack_mapping_node(llm, store_provider=lambda: store)
    cases = json.loads((EVAL_DIR / "data/attack_mapping_eval.json").read_text(encoding="utf-8"))["cases"]
    chosen: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    rationale: dict[str, list[dict]] = {}
    for i, case in enumerate(cases, 1):
        state = {
            "findings": [{"id": "F1", "agent": "alert_triage", "claim": claim_for_case(case), "evidence_ids": ["E1"]}],
            "evidence": [{"id": "E1", "source": "analyst_input", "kind": "alert_text", "content": case["summary"]}],
        }
        try:
            out = node(state)
            maps = out.get("attack_mappings", [])
            chosen[case["id"]] = [m["technique_id"] for m in maps]
            rationale[case["id"]] = [{"technique": m["technique_id"], "name": m["name"], "why": m["rationale"]} for m in maps]
        except Exception as exc:  # noqa: BLE001 - an error counts as "no pick" and is listed, never hidden
            chosen[case["id"]] = []
            errors[case["id"]] = f"{type(exc).__name__}: {str(exc)[:200]}"
        print(f"[{i}/{len(cases)}] {case['id']}: {chosen[case['id']] or 'no mapping'}" + (f"  ERROR {errors[case['id']]}" if case["id"] in errors else ""))
        if not args.dry_run:
            time.sleep(args.sleep)

    scores = selection_scores(cases, chosen)
    if args.dry_run:
        print("\nDRY RUN with a fake model. These numbers mean nothing and were NOT saved.")
        print(json.dumps(scores, indent=1))
        return
    path = write_result("mapping", args.attempt, {
        "models": models, "scores": scores, "errors": errors, "chosen": chosen, "rationale": rationale,
        "accepted": {c["id"]: c["accepted"] for c in cases}, "change_note": args.note,
    })
    p, r, n = scores["precision"], scores["case_recall"], scores["negatives_mapped"]
    print(f"\nprecision {p['successes']}/{p['total']} (CI {p['ci95']})   case recall {r['successes']}/{r['total']} (CI {r['ci95']})"
          f"   negatives mapped {n['successes']}/{n['total']}   errors {len(errors)}")
    print("saved", path)


if __name__ == "__main__":
    main()
