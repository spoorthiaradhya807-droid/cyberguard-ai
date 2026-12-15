"""Tests for the evaluation code itself: scoring rules, data files, and the anti-cheating safeguards."""
import json
import re

import pytest

from eval import common, make_report
from eval.scoring import (
    classification_scores, consistency, mentions, overclaims, retrieval_scores, selection_scores,
    severity_ok, technique_accepted, wilson,
)

CASES = json.loads((common.EVAL_DIR / "data/attack_mapping_eval.json").read_text(encoding="utf-8"))["cases"]
SCENARIOS = json.loads((common.EVAL_DIR / "data/scenarios.json").read_text(encoding="utf-8"))["scenarios"]


# ---------------------------------------------------------------- data files
def test_mapping_cases_are_well_formed():
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids))
    assert sum(1 for c in CASES if c["accepted"]) == 30 and sum(1 for c in CASES if not c["accepted"]) == 4
    for c in CASES:
        assert c["summary"].strip() and c["alert_type"].strip() and c["severity"] in {"informational", "low", "medium", "high", "critical"}
        for a in c["accepted"]:
            assert re.fullmatch(r"T\d{4}(\.\d{3}|\.\*)?", a), a


def test_scenarios_are_well_formed_and_patterns_compile():
    assert len({s["id"] for s in SCENARIOS}) == len(SCENARIOS) == 12
    assert sum(s["expected_malicious"] for s in SCENARIOS) == 7
    for s in SCENARIOS:
        assert len(s["alert_text"]) >= 10 and s["acceptable_severities"] and s["must_mention"]
        for p in s["must_mention"] + s["must_not_claim"]:
            re.compile(p)
        # a scenario's ground truth must agree with its own accepted severities
        escalates = {"medium", "high", "critical"}
        accepted = set(s["acceptable_severities"])
        assert (accepted <= escalates) if s["expected_malicious"] else not (accepted & escalates)


def test_frozen_file_lists_every_frozen_path():
    text = common.FROZEN_FILE.read_text(encoding="utf-8")
    for name in common.FROZEN_PATHS:
        assert name in text
    assert common.frozen_status()["frozen"] is True


# ---------------------------------------------------------------- scoring rules
def test_wilson_interval_is_wide_for_small_samples():
    low, high = wilson(29, 30)
    assert 0.8 < low < 0.9 and high > 0.99
    assert wilson(0, 0) == (0.0, 1.0)
    assert wilson(0, 10)[0] == 0.0 and wilson(10, 10)[1] == 1.0


def test_technique_acceptance_and_wildcards():
    assert technique_accepted("t1055.012", ["T1055.*"]) and technique_accepted("T1055", ["T1055"])
    assert not technique_accepted("T1055", ["T1055.*"])  # wildcard means sub-techniques only
    assert not technique_accepted("T1056", ["T1055.*", "T1055"])


def test_retrieval_scores():
    cases = [{"id": "a", "accepted": ["T1"]}, {"id": "b", "accepted": ["T2"]}, {"id": "n", "accepted": []}]
    ranked = {"a": ["T9", "T1"], "b": ["T3", "T4", "T5"], "n": ["T1"]}
    out = retrieval_scores(cases, ranked, k=2)
    assert out["recall_at_2"]["successes"] == 1 and out["recall_at_2"]["total"] == 2  # negatives are not scored
    assert out["hit_at_1"]["successes"] == 0 and out["missed_cases"] == ["b"] and out["mrr"] == 0.25


def test_selection_scores():
    cases = [{"id": "a", "accepted": ["T1"]}, {"id": "b", "accepted": ["T2"]}, {"id": "n", "accepted": []}]
    out = selection_scores(cases, {"a": ["T1", "T7"], "b": [], "n": ["T9"]})
    assert out["precision"]["successes"] == 1 and out["precision"]["total"] == 2
    assert out["case_recall"]["successes"] == 1 and out["negatives_mapped"]["successes"] == 1
    assert out["no_pick_on_positives"] == ["b"]


def test_overclaim_rule_ignores_hedged_and_negated_sentences():
    pats = ["exfiltrat", "confirmed compromise"]
    assert overclaims("Data was exfiltrated to an external host.", pats)
    assert not overclaims("There is no evidence of exfiltration.", pats)
    assert not overclaims("Data may have been exfiltrated.", pats)
    assert len(overclaims("Nothing yet. It is a confirmed compromise. Also exfiltration happened!", pats)) == 2
    assert overclaims("Line one\nExfiltration occurred", pats)  # newline also splits sentences


def test_mentions_and_severity_and_classification():
    assert mentions("The vssadmin command ran", ["vssadmin", r"\.locked"])["missing"] == [r"\.locked"]
    assert severity_ok("High", ["high", "critical"]) and not severity_ok(None, ["high"])
    rows = [{"expected_malicious": True, "severity": "high"}, {"expected_malicious": True, "severity": "low"},
            {"expected_malicious": False, "severity": "medium"}, {"expected_malicious": False, "severity": None}]
    c = classification_scores(rows)
    assert c["confusion"] == {"tp": 1, "fn": 1, "fp": 1, "tn": 1} and c["recall"]["value"] == 0.5


def test_consistency_only_counts_repeated_scenarios():
    out = consistency({"S1": [True, True, True], "S2": [True, False], "S3": [True]})
    assert out["total"] == 2 and out["successes"] == 1


# ---------------------------------------------------------------- safeguards
def test_results_are_never_overwritten(tmp_path, monkeypatch):
    monkeypatch.setattr(common, "RESULTS_DIR", tmp_path)
    path = common.write_result("demo", 1, {"x": 1})
    assert json.loads(path.read_text())["frozen_check"]["frozen"] is True
    with pytest.raises(SystemExit) as stop:
        common.write_result("demo", 1, {"x": 2})
    assert stop.value.code == 2 and json.loads(path.read_text())["x"] == 1
    assert common.write_result("demo", 2, {"x": 3}).exists()


def test_report_says_not_run_when_there_are_no_results(tmp_path, monkeypatch):
    monkeypatch.setattr(common, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(make_report, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(make_report, "METRICS_PATH", tmp_path / "missing.json")
    text = make_report.build()
    assert text.count("**not run**") == 8 and "MET" not in text.replace("NOT MET", "").replace("not run", "")


def test_report_marks_a_missed_target_as_not_met(tmp_path, monkeypatch):
    monkeypatch.setattr(common, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(make_report, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(make_report, "METRICS_PATH", tmp_path / "unsw.json")
    (tmp_path / "unsw.json").write_text(json.dumps({
        "targets": {"max_false_positive_rate": 0.1, "min_recall": 0.85},
        "test_metrics_at_chosen_threshold": {"recall": 0.9094, "false_positive_rate": 0.2407},
        "test_by_category": {"Fuzzers": {"flagged_share": 0.6288}}}))
    text = make_report.build()
    assert "| E1 |" in text and "**NOT MET**" in text.split("| E1 |")[1].split("\n")[0]


# ---------------------------------------------------------------- harness plumbing (fake model, NOT a result)
def test_scenario_runner_reaches_the_final_gate_with_a_fake_model():
    from eval.run_scenarios import one_run, summarise
    from tests.fakes import FakeLLM

    run = one_run(FakeLLM(), SCENARIOS[0], 1, 12)
    assert run["error"] is None and run["reached_final_gate"] and run["has_report"] and run["gates"] == ["final_report"]
    summary = summarise(SCENARIOS[:1], [run])
    assert summary["E7_reached_final_gate"]["successes"] == 1


def test_trial_attempt_zero_is_ignored_by_the_report(tmp_path, monkeypatch):
    monkeypatch.setattr(common, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(make_report, "RESULTS_DIR", tmp_path)
    common.write_result("retrieval", 0, {"scores": {}})
    assert make_report.attempts("retrieval") == []
    common.write_result("retrieval", 1, {"scores": {}})
    assert [a["attempt"] for a in make_report.attempts("retrieval")] == [1]
