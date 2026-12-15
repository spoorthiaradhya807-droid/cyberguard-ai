"""E4-E7 - whole-pipeline scenarios (alert text -> agents -> final approval gate). Uses the REAL model.

NVD and ThreatFox are switched off so results do not depend on outside services. Nothing is approved:
each run stops at the final approval gate, exactly as in the product.

    python -m eval.run_scenarios                         (attempt 1; 12 scenarios x 3 repeats)
    python -m eval.run_scenarios --repeats 1 --only S01,S02
    python -m eval.run_scenarios --resume                (continue after a crash; finished runs are kept)
    python -m eval.run_scenarios --dry-run               (fake model: checks the plumbing, writes NOTHING)
"""
import argparse
import json
import os
import time

os.environ["NVD_ENABLED"] = "false"
os.environ["THREATFOX_ENABLED"] = "false"

from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402

from app.agents.graph import build_graph  # noqa: E402
from app.agents.state import initial_state  # noqa: E402
from eval.common import EVAL_DIR, RESULTS_DIR, result_path, write_result  # noqa: E402
from eval.scoring import (  # noqa: E402
    classification_scores, consistency, mentions, overclaims, proportion, severity_ok,
)


def one_run(llm, scenario: dict, repeat: int, max_steps: int) -> dict:
    run_id = f"{scenario['id']}-r{repeat}"
    started = time.time()
    record = {"scenario": scenario["id"], "repeat": repeat, "error": None}
    try:
        graph = build_graph(llm, InMemorySaver(), max_steps=max_steps)
        config = {"configurable": {"thread_id": run_id}, "recursion_limit": 80}
        graph.invoke(initial_state(run_id, scenario["title"], scenario["alert_text"]), config)
        snapshot = graph.get_state(config)
        values = snapshot.values
        gates = [i.value.get("gate", "final_report") for t in snapshot.tasks for i in t.interrupts if isinstance(i.value, dict)]
        report = values.get("report", {}) or {}
        findings = values.get("findings", [])
        check = values.get("verification", {}) or {}
        claims_text = "\n".join(f.get("claim", "") for f in findings)
        prose = "\n".join([report.get("executive_summary", ""), report.get("analysis", "")])
        record.update({
            "reached_final_gate": gates == ["final_report"], "gates": gates,
            "has_report": bool(values.get("report_markdown")),
            "severity": values.get("severity"), "alert_type": values.get("alert_type"),
            "findings": len(findings), "checked": check.get("checked", 0), "supported": len(check.get("supported", [])),
            "unsupported": check.get("unsupported", []),
            "overclaims": overclaims(claims_text + "\n" + prose, scenario["must_not_claim"]),
            "mentions": mentions(claims_text + "\n" + prose + "\n" + values.get("report_markdown", ""), scenario["must_mention"]),
            "executive_summary": report.get("executive_summary", ""),
            "claims": [f"{f.get('id')}: {f.get('claim', '')}" for f in findings],
            "trace_agents": [t.get("agent") for t in values.get("trace", [])],
        })
    except Exception as exc:  # noqa: BLE001 - a failed run is a result (reliability), never hidden
        record.update({"reached_final_gate": False, "error": f"{type(exc).__name__}: {str(exc)[:300]}"})
    record["seconds"] = round(time.time() - started, 1)
    return record


def summarise(scenarios: list[dict], runs: list[dict]) -> dict:
    by_id = {s["id"]: s for s in scenarios}
    ok_runs = [r for r in runs if r["reached_final_gate"] and r.get("has_report")]
    rows = [{"expected_malicious": by_id[r["scenario"]]["expected_malicious"], "severity": r.get("severity")} for r in ok_runs]
    sev_ok = sum(1 for r in ok_runs if severity_ok(r.get("severity"), by_id[r["scenario"]]["acceptable_severities"]))
    over_runs = sum(1 for r in ok_runs if r["overclaims"])
    over_scn = {r["scenario"] for r in ok_runs if r["overclaims"]}
    found = sum(r["mentions"]["found"] for r in ok_runs)
    total = sum(r["mentions"]["total"] for r in ok_runs)
    ratios = [r["supported"] / r["checked"] for r in ok_runs if r["checked"]]
    decisions: dict[str, list[bool]] = {}
    for r in ok_runs:
        decisions.setdefault(r["scenario"], []).append((r.get("severity") or "") in {"medium", "high", "critical"})
    return {
        "runs": len(runs), "scored_runs": len(ok_runs),
        "E4_classification": classification_scores(rows),
        "E4_severity_in_accepted_set": proportion(sev_ok, len(ok_runs)),
        "E5_runs_with_overclaim": proportion(over_runs, len(ok_runs)),
        "E5_scenarios_with_overclaim_in_any_run": sorted(over_scn),
        "E5_key_facts_mentioned": proportion(found, total),
        "E6_mean_supported_ratio": round(sum(ratios) / len(ratios), 3) if ratios else None,
        "E7_reached_final_gate": proportion(sum(1 for r in runs if r["reached_final_gate"] and r.get("has_report")), len(runs)),
        "E7_consistency": consistency(decisions),
        "mean_seconds_per_run": round(sum(r["seconds"] for r in runs) / len(runs), 1) if runs else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--only", default="", help="comma-separated scenario ids")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--sleep", type=float, default=2.0, help="seconds between runs")
    parser.add_argument("--note", default="")
    args = parser.parse_args()

    scenarios = json.loads((EVAL_DIR / "data/scenarios.json").read_text(encoding="utf-8"))["scenarios"]
    if args.only:
        wanted = set(args.only.split(","))
        scenarios = [s for s in scenarios if s["id"] in wanted]
    if args.dry_run:
        from tests.fakes import FakeLLM

        llm, models, max_steps = FakeLLM(), {"primary": "FAKE (dry run)", "fallback": ""}, 12
    else:
        from app.config import get_settings
        from app.llm import get_agent_llm

        settings = get_settings()
        if not settings.google_api_key:
            raise SystemExit("GOOGLE_API_KEY is not set in .env")
        llm, max_steps = get_agent_llm(), settings.max_agent_steps
        models = {"primary": settings.gemini_model, "fallback": settings.gemini_fallback_model}

    if not args.dry_run and result_path("scenarios", args.attempt).exists():
        raise SystemExit(f"scenarios_attempt{args.attempt}.json already exists. Use --attempt {args.attempt + 1} for a repeat run.")
    partial = RESULTS_DIR / f"_partial_scenarios_attempt{args.attempt}.jsonl"
    done: dict[tuple, dict] = {}
    if args.resume and partial.exists() and not args.dry_run:
        for line in partial.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            done[(r["scenario"], r["repeat"])] = r
    elif partial.exists() and not args.dry_run:
        raise SystemExit(f"{partial.name} exists from an interrupted run. Use --resume to continue it, or delete it to start over.")

    runs = list(done.values())
    for scenario in scenarios:
        for repeat in range(1, args.repeats + 1):
            if (scenario["id"], repeat) in done:
                continue
            record = one_run(llm, scenario, repeat, max_steps)
            runs.append(record)
            flag = "ok " if record["reached_final_gate"] else "FAIL"
            print(f"{flag} {scenario['id']} r{repeat}: severity={record.get('severity')} supported={record.get('supported')}/{record.get('checked')} "
                  f"overclaims={len(record.get('overclaims', []))} {record['seconds']}s" + (f"  {record['error']}" if record["error"] else ""))
            if not args.dry_run:
                RESULTS_DIR.mkdir(parents=True, exist_ok=True)
                with partial.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
                time.sleep(args.sleep)

    summary = summarise(scenarios, runs)
    if args.dry_run:
        print("\nDRY RUN with a fake model. These numbers mean nothing and were NOT saved.")
        print(json.dumps(summary, indent=1)[:1500])
        return
    path = write_result("scenarios", args.attempt, {"models": models, "repeats": args.repeats, "summary": summary,
                                                     "runs": runs, "change_note": args.note})
    partial.unlink(missing_ok=True)
    print(json.dumps(summary, indent=1))
    print("saved", path)


if __name__ == "__main__":
    main()
