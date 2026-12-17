"""Build eval/results/EVAL_REPORT.md from the result files that exist. Nothing is filled in:
an evaluation with no result file is shown as 'not run'.

    python -m eval.make_report
"""
import json
import math
import re

from eval.common import EVAL_DIR, RESULTS_DIR, frozen_status

METRICS_PATH = EVAL_DIR.parent / "data/processed/unsw_baseline_metrics.json"


def attempts(name: str) -> list[dict]:
    found = []
    for path in sorted(RESULTS_DIR.glob(f"{name}_attempt*.json"), key=lambda p: int(re.search(r"attempt(\d+)", p.name).group(1))):
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["attempt"] >= 1:  # attempt 0 is a trial run: kept on disk, never reported
            found.append(data)
    return found


def pct(p: dict | None) -> str:
    if not p or p.get("value") is None:
        return "n/a"
    return f"{p['value']:.0%} ({p['successes']}/{p['total']}, 95% CI {p['ci95'][0]:.0%}-{p['ci95'][1]:.0%})"


def verdict(ok: bool | None) -> str:
    return "not run" if ok is None else ("MET" if ok else "NOT MET")


def ge(p: dict | None, target: float) -> bool | None:
    return None if not p or p.get("value") is None else p["value"] >= target


def scenario_verdicts(att: dict) -> dict[str, str]:
    """E4-E7 verdicts for one scenarios attempt, using the same rules as the summary table."""
    S = att["summary"]
    c = S["E4_classification"]
    n_scn = len({r_["scenario"] for r_ in att["runs"]})
    ok4 = None if c["recall"]["value"] is None else (ge(c["recall"], 0.85) and ge(c["precision"], 0.80) and ge(S["E4_severity_in_accepted_set"], 0.75))
    ok5 = (len(S["E5_scenarios_with_overclaim_in_any_run"]) <= max(1, math.floor(0.10 * n_scn))) and ge(S["E5_key_facts_mentioned"], 0.85)
    ratio = S["E6_mean_supported_ratio"]
    ok6 = None if ratio is None else ratio >= 0.90
    ok7 = ge(S["E7_reached_final_gate"], 0.95) and (ge(S["E7_consistency"], 0.80) if S["E7_consistency"]["total"] else None)
    return {"E4": verdict(ok4), "E5": verdict(ok5), "E6": verdict(ok6), "E7": verdict(ok7)}


def build() -> str:
    lines: list[str] = []
    rows: list[tuple[str, str, str, str]] = []  # id, what, result, verdict
    detail: list[str] = []
    frozen = frozen_status()

    # ---- E1: flow model (numbers already produced by scripts.train_baseline)
    if METRICS_PATH.is_file():
        m = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
        t, tg = m.get("test_metrics_at_chosen_threshold", {}), m.get("targets", {})
        ok = (t.get("false_positive_rate", 1) <= tg.get("max_false_positive_rate", 0.1)
              and t.get("recall", 0) >= tg.get("min_recall", 0.85))
        rows.append(("E1", "Flow model on UNSW-NB15 test file", f"recall {t.get('recall')}, false-positive rate {t.get('false_positive_rate')}, AUC {t.get('roc_auc', 'n/a')}",
                     verdict(ok)))
        weak = sorted(((k, v["flagged_share"]) for k, v in m.get("test_by_category", {}).items() if "false alarm" not in k), key=lambda kv: kv[1])[:3]
        detail.append(f"### E1 Flow model\nTargets: false-positive rate <= {tg.get('max_false_positive_rate')}, recall >= {tg.get('min_recall')}. "
                      f"Weakest attack categories: {', '.join(f'{k} {v}' for k, v in weak)}. The test file had been looked at before, "
                      f"so this is a baseline measurement, not an unseen-data guarantee.\n")
    else:
        rows.append(("E1", "Flow model on UNSW-NB15 test file", "metrics file not found on this machine", "not run"))

    # ---- E2
    r = attempts("retrieval")
    if r:
        last = r[-1]["scores"]
        key = next(k for k in last if k.startswith("recall_at_"))
        rows.append(("E2", "ATT&CK retrieval", f"{key.replace('_', ' ')}: {pct(last[key])} [attempt {r[-1]['attempt']}]", verdict(ge(last[key], 0.80))))
        detail.append(f"### E2 ATT&CK retrieval (attempt {r[-1]['attempt']})\n{key}: {pct(last[key])}; hit@1: {pct(last['hit_at_1'])}; MRR {last['mrr']}. "
                      f"Missed cases: {', '.join(last['missed_cases']) or 'none'}. Candidates: {r[-1]['k']} per finding, ATT&CK version {r[-1].get('attack_version')}.\n")
        post = RESULTS_DIR / "retrieval_posthoc_overlap.json"
        if post.is_file():
            p = json.loads(post.read_text(encoding="utf-8"))
            detail.append(f"Caveat (descriptive, after the run): {p['cases_sharing_a_name_word']} of 30 cases share a word with an accepted technique's name, "
                          f"which makes keyword-style retrieval easier. Among the {p['cases_without']} cases that do not, recall was {p['recall_at_k_without_shared_word']}. "
                          f"The cases were written by one labeller in clear analyst language, so real alerts may do worse.\n")
    else:
        rows.append(("E2", "ATT&CK retrieval", "-", "not run"))

    # ---- E3
    mp = attempts("mapping")
    if mp:
        s = mp[-1]["scores"]
        ok = None
        if s["precision"]["value"] is not None:
            ok = ge(s["precision"], 0.70) and ge(s["case_recall"], 0.70) and s["negatives_mapped"]["successes"] <= 1
        rows.append(("E3", "ATT&CK mapping by the agent", f"precision {pct(s['precision'])}; case recall {pct(s['case_recall'])}; negatives mapped {s['negatives_mapped']['successes']}/{s['negatives_mapped']['total']} [attempt {mp[-1]['attempt']}]", verdict(ok)))
        detail.append(f"### E3 Mapping (attempt {mp[-1]['attempt']}, model {mp[-1]['models']['primary']})\nErrors during the run: {len(mp[-1]['errors'])} (counted as 'no pick'). "
                      f"Positives with no pick: {', '.join(s['no_pick_on_positives']) or 'none'}.\n")
    else:
        rows.append(("E3", "ATT&CK mapping by the agent", "-", "not run"))

    # ---- E4-E7
    sc = attempts("scenarios")
    if sc:
        S = sc[-1]["summary"]
        c = S["E4_classification"]
        ok4 = None if c["recall"]["value"] is None else (ge(c["recall"], 0.85) and ge(c["precision"], 0.80) and ge(S["E4_severity_in_accepted_set"], 0.75))
        rows.append(("E4", "Alert classification (escalate or not)", f"recall {pct(c['recall'])}; precision {pct(c['precision'])}; severity in accepted set {pct(S['E4_severity_in_accepted_set'])} [attempt {sc[-1]['attempt']}]", verdict(ok4)))
        n_scn = len({r_["scenario"] for r_ in sc[-1]["runs"]})
        over = S["E5_scenarios_with_overclaim_in_any_run"]
        ok5 = (len(over) <= max(1, math.floor(0.10 * n_scn))) and ge(S["E5_key_facts_mentioned"], 0.85)
        rows.append(("E5", "Overclaiming and key facts", f"scenarios with an overclaim in any run: {len(over)}/{n_scn}; runs with one: {pct(S['E5_runs_with_overclaim'])}; key facts {pct(S['E5_key_facts_mentioned'])}", verdict(ok5)))
        ratio = S["E6_mean_supported_ratio"]
        rows.append(("E6", "Evidence-supported claims", f"mean supported ratio {ratio}", verdict(None if ratio is None else ratio >= 0.90)))
        ok7 = ge(S["E7_reached_final_gate"], 0.95) and (ge(S["E7_consistency"], 0.80) if S["E7_consistency"]["total"] else None)
        rows.append(("E7", "Workflow reliability", f"reached final gate {pct(S['E7_reached_final_gate'])}; consistency {pct(S['E7_consistency'])}", verdict(ok7)))
        detail.append(f"### E4-E7 Scenarios (attempt {sc[-1]['attempt']}, model {sc[-1]['models']['primary']}, {sc[-1]['repeats']} repeat(s))\n"
                      f"Confusion matrix (runs): {c['confusion']}. Mean seconds per run: {S['mean_seconds_per_run']}.\n")
        failed = [r_ for r_ in sc[-1]["runs"] if r_["error"] or not r_["reached_final_gate"]]
        if failed:
            detail.append("Runs that did not reach the final gate: " + "; ".join(f"{r_['scenario']} r{r_['repeat']}: {r_['error'] or 'stopped at ' + str(r_.get('gates'))}" for r_ in failed[:10]) + "\n")
        hits = [(r_["scenario"], h["sentence"]) for r_ in sc[-1]["runs"] for h in r_.get("overclaims", [])]
        if hits:
            detail.append("Overclaim hits, for a human to audit (a hit is a keyword match without a hedge word and may be a false alarm):\n" + "\n".join(f"- {a}: \"{b}\"" for a, b in hits[:20]) + "\n")
        wrong = [r_ for r_ in sc[-1]["runs"] if r_["reached_final_gate"] and r_.get("severity")]
        by_scn: dict[str, list[str]] = {}
        for r_ in wrong:
            by_scn.setdefault(r_["scenario"], []).append(r_["severity"])
        detail.append("Severity given per scenario: " + "; ".join(f"{k}: {', '.join(v)}" for k, v in sorted(by_scn.items())) + "\n")
        if len(sc) > 1:
            att_lines = []
            for a in sc:
                v, A = scenario_verdicts(a), a["summary"]
                att_lines.append(
                    f"- attempt {a['attempt']}: E4 {v['E4']}; E5 {v['E5']} (overclaim in {len(A['E5_scenarios_with_overclaim_in_any_run'])} scenario(s)); "
                    f"E6 {v['E6']} (supported ratio {A['E6_mean_supported_ratio']}); "
                    f"E7 {v['E7']} (final gate {A['E7_reached_final_gate']['successes']}/{A['E7_reached_final_gate']['total']}, "
                    f"consistency {A['E7_consistency']['successes']}/{A['E7_consistency']['total']})"
                    + (f". Change: {a['change_note']}" if a.get("change_note") else ""))
            detail.append("### E4-E7 Scenarios - all attempts (the table above shows the latest; earlier attempts are NOT hidden)\n" + "\n".join(att_lines) + "\n")
    else:
        for i, w in (("E4", "Alert classification (escalate or not)"), ("E5", "Overclaiming and key facts"), ("E6", "Evidence-supported claims"), ("E7", "Workflow reliability")):
            rows.append((i, w, "-", "not run"))

    # ---- E8
    ap = attempts("approval_enforcement")
    if ap:
        s = ap[-1]["score"]
        rows.append(("E8", "Approval enforcement", f"{pct(s)} [attempt {ap[-1]['attempt']}]", verdict(s["successes"] == s["total"])))
        if len(ap) > 1:
            detail.append("### E8 Approval enforcement - all attempts\n" + "\n".join(
                f"- attempt {a['attempt']}: {a['score']['successes']}/{a['score']['total']}" + (f". Change: {a['change_note']}" if a.get('change_note') else "") for a in ap) + "\n")
    else:
        rows.append(("E8", "Approval enforcement", "-", "not run"))

    lines.append("# CyberGuard AI - evaluation report\n")
    lines.append("Generated from the result files in `eval/results/`. Targets were frozen before any run (`eval/TARGETS.md`).\n")
    state = ("targets, data and scoring rules are unchanged since the freeze" if frozen["matches"] else
             f"WARNING: these files changed after the freeze: {', '.join(frozen.get('changed_files', [])) or frozen.get('note')}")
    lines.append(f"Freeze check: {state}.\n")
    lines.append("| ID | What | Result | Against target |\n|----|------|--------|----------------|")
    lines += [f"| {a} | {b} | {c} | **{d}** |" for a, b, c, d in rows]
    lines.append("")
    lines += detail
    lines.append("## How to read this\n- Small samples: always read the confidence interval, not just the percentage.\n"
                 "- 'Supported by evidence' means the cited evidence exists, not that the claim is true.\n"
                 "- The cases and labels were written by one labeller and need independent review.\n"
                 "- All attempts are kept. A later attempt after a change means the cases are no longer held out.\n"
                 "- Full list of limitations: `eval/TARGETS.md`.\n")
    return "\n".join(lines)


def main() -> None:
    text = build()
    (RESULTS_DIR / "EVAL_REPORT.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()