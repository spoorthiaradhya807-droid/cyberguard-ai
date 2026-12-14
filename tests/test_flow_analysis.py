import io

import numpy as np
import pandas as pd
import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.agents.graph import build_graph
from app.agents.state import initial_state
from app.ml.baseline import LogisticBaseline
from app.ml.features import Preprocessor
from app.tools import flow_analysis
from app.tools.flow_analysis import (
    FlowModelError, analyze_flow_bytes, analyze_upload_bytes, load_flow_model, looks_like_flow_csv, severity_for,
)
from tests.fakes import FakeLLM
from tests.test_investigations_api import make_user

METRICS = {
    "model": "numpy logistic regression (L2, Adam, full batch)",
    "targets": {"max_false_positive_rate": 0.1, "min_recall": 0.85},
    "targets_met_on_test": False,
    "test_metrics_at_chosen_threshold": {"recall": 0.9094, "false_positive_rate": 0.2407},
    "test_by_category": {"Normal (false alarm rate)": {"rows": 10, "flagged_share": 0.24},
                         "Fuzzers": {"rows": 5, "flagged_share": 0.6288}, "Generic": {"rows": 5, "flagged_share": 0.99}},
}


def make_frame(n_normal, n_attack, seed=0):
    """Tiny synthetic UNSW-like table: attacks have far more bytes and packets."""
    rng = np.random.default_rng(seed)
    rows = []
    for attack in [0] * n_normal + [1] * n_attack:
        rows.append({
            "id": len(rows), "dur": rng.exponential(1.0), "proto": "tcp" if rng.random() < 0.7 else "udp",
            "service": "http" if attack == 0 else "-", "state": "FIN" if attack == 0 else "INT",
            "spkts": 5 + 200 * attack + rng.integers(0, 3), "dpkts": 5 + rng.integers(0, 3),
            "sbytes": 500 + 90000 * attack + rng.integers(0, 100), "dbytes": 400 + rng.integers(0, 100),
            "rate": 10.0 + 500 * attack, "label": attack, "attack_cat": "Generic" if attack else "Normal",
        })
    return pd.DataFrame(rows)


@pytest.fixture(scope="module")
def tiny_model():
    train = make_frame(300, 300, seed=1)
    pre = Preprocessor().fit(train)
    clf = LogisticBaseline(epochs=200).fit(pre.transform(train), train["label"].to_numpy())
    clf.threshold = 0.5
    return pre, clf


def csv_bytes(frame, drop=()):
    return frame.drop(columns=list(drop)).to_csv(index=False).encode()


# ---------- recognising a flow file ----------

def test_only_csv_files_with_flow_columns_count_as_flows():
    flow = csv_bytes(make_frame(3, 3))
    assert looks_like_flow_csv(flow, "flows.csv") and looks_like_flow_csv(flow, "FLOWS.CSV")
    assert not looks_like_flow_csv(flow, "flows.txt")  # extension matters
    assert not looks_like_flow_csv(b"time,user,event\n1,a,logon\n", "events.csv")
    assert not looks_like_flow_csv(csv_bytes(make_frame(3, 3), drop=["sbytes"]), "flows.csv")
    assert not looks_like_flow_csv(b"", "empty.csv")


def test_severity_bands():
    assert severity_for(0.0) == severity_for(0.30) == "informational"
    assert severity_for(0.31) == severity_for(0.60) == "medium"
    assert severity_for(0.61) == severity_for(1.0) == "high"


# ---------- the analysis ----------

def test_attack_heavy_file_is_flagged_high_and_labels_are_ignored(tiny_model):
    result = analyze_flow_bytes(csv_bytes(make_frame(20, 180, seed=5)), "flows.csv", model=tiny_model, metrics=METRICS)
    d = result["detections"][0]
    assert d["rule"] == "ml_flow_anomaly" and d["severity"] == "high" and d["evidence_id"] == "E3"
    assert result["summary"]["events_parsed"] == 200 and result["summary"]["flagged_share"] > 0.8
    ids = [e["id"] for e in result["evidence"]]
    assert ids == ["E2", "E3"] and result["timeline"] == []
    e2 = result["evidence"][0]["content"]
    assert "'label' column; it is ignored" in e2
    assert "false-alarm rate" in e2 and "0.2407" in e2 and "NOT met" in e2  # the REAL saved numbers
    assert "Weakest attack categories: Fuzzers (0.6288 flagged)" in e2
    assert "Highest-scoring flows" in result["evidence"][1]["content"] and len(d["samples"]) == 3
    assert all(r >= 2 for r in d["line_numbers"])  # file row numbers start after the header


def test_benign_file_is_only_informational_and_the_text_says_why(tiny_model):
    result = analyze_flow_bytes(csv_bytes(make_frame(200, 4, seed=6), drop=["label", "attack_cat"]), "flows.csv",
                                model=tiny_model, metrics=METRICS)
    d = result["detections"][0]
    assert d["severity"] == "informational" and "within what the model's normal false-alarm rate" in d["description"]
    assert "ignored" not in result["evidence"][0]["content"]  # no label column this time


def test_missing_metrics_file_is_stated_not_invented(tiny_model, monkeypatch):
    monkeypatch.setattr(flow_analysis, "load_metrics", lambda path: None)
    result = analyze_flow_bytes(csv_bytes(make_frame(10, 10)), "f.csv", model=tiny_model)
    assert "evaluation file was not found" in result["evidence"][0]["content"]
    assert "false-alarm rate (" not in result["evidence"][0]["content"]


def test_row_limit_missing_columns_and_garbage_values(tiny_model):
    frame = make_frame(30, 30)
    frame["sbytes"] = frame["sbytes"].astype(object)
    frame.loc[0, "sbytes"] = "not a number"
    frame.loc[1, "dur"] = np.inf
    result = analyze_flow_bytes(csv_bytes(frame, drop=["rate"]), "f.csv", limit=20, model=tiny_model, metrics=METRICS)
    assert result["summary"]["events_parsed"] == 20 and result["summary"]["truncated"]
    assert "cut at the row limit" in result["evidence"][0]["content"]
    assert any("missing and treated as average: rate" in n for n in result["summary"]["notes"])


def test_dispatcher_sends_non_flow_files_to_the_log_analysis(tiny_model):
    log = open("data/samples/sample_alert.txt", "rb").read()
    result = analyze_upload_bytes(log, "sample_alert.txt")
    assert result["summary"]["format"] != "unsw_flow_csv" and result["detections"]
    csv_log = b"time,user,event\n2026-01-01T00:00:00Z,jdoe,failed logon\n"
    assert analyze_upload_bytes(csv_log, "events.csv")["summary"]["format"] != "unsw_flow_csv"


def test_missing_model_gives_a_clear_error(tmp_path):
    load_flow_model.cache_clear()
    with pytest.raises(FlowModelError, match="python -m scripts.train_baseline"):
        load_flow_model(str(tmp_path / "nope.npz"))


# ---------- through the agents ----------

def run_agents(result):
    graph = build_graph(FakeLLM(), InMemorySaver())
    config = {"configurable": {"thread_id": "f"}}
    graph.invoke(initial_state("f", "Flow test", "Network flows uploaded for review of unusual activity.", result), config)
    return graph.get_state(config).values


def test_agents_and_verifier_work_unchanged_on_flow_results(tiny_model):
    values = run_agents(analyze_flow_bytes(csv_bytes(make_frame(20, 180)), "f.csv", model=tiny_model, metrics=METRICS))
    flow = [f for f in values["findings"] if f.get("rule") == "ml_flow_anomaly"]
    assert len(flow) == 1 and flow[0]["agent"] == "log_investigation" and flow[0]["evidence_ids"] == ["E3"]
    assert values["severity"] in ("high", "critical")  # the severity floor from the 'high' detection
    assert not values.get("attack_mappings")  # a binary model score is never mapped to a technique
    assert "ml_flow_anomaly" not in {m.get("rule") for m in values.get("attack_mappings", [])}


def test_a_benign_flow_file_does_not_raise_severity_above_the_triage_value(tiny_model):
    values = run_agents(analyze_flow_bytes(csv_bytes(make_frame(200, 2)), "f.csv", model=tiny_model, metrics=METRICS))
    assert values["severity"] == "high"  # fake triage says high; the informational floor cannot lower or raise it


def test_upload_and_investigate_a_flow_csv_via_the_api(client, tmp_path, monkeypatch, tiny_model):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "upload_dir", str(tmp_path))
    monkeypatch.setattr(flow_analysis, "load_flow_model", lambda path: tiny_model)
    monkeypatch.setattr(flow_analysis, "load_metrics", lambda path: METRICS)
    headers = make_user(client)
    upload = client.post("/uploads", files={"file": ("flows.csv", io.BytesIO(csv_bytes(make_frame(20, 180))), "text/csv")},
                         headers=headers)
    assert upload.status_code == 201
    inv = client.post("/investigations", json={"title": "Flows", "alert_text": "Flow file uploaded for dataset analysis.",
                                               "upload_id": upload.json()["id"]}, headers=headers).json()["id"]
    detail = client.get(f"/investigations/{inv}", headers=headers).json()
    assert detail["status"] == "awaiting_approval"
    assert detail["result"]["log_summary"]["format"] == "unsw_flow_csv"
    assert detail["result"]["detections"][0]["rule"] == "ml_flow_anomaly"
    claims = [f["claim"] for f in detail["result"]["findings"] if f["agent"] == "log_investigation"]
    assert any(c.startswith("[D1] Model flagged") for c in claims)
    assert any("false-alarm rate" in e["content"] for e in detail["result"]["evidence"] if e["source"] == "ml_flow_model")


def test_attack_heavy_text_states_the_measured_false_alarm_rate_and_never_calls_the_cutoff_a_threshold_on_counts(tiny_model):
    result = analyze_flow_bytes(csv_bytes(make_frame(20, 180, seed=5)), "f.csv", model=tiny_model, metrics=METRICS)
    description = result["detections"][0]["description"]
    assert "measured false-alarm rate on normal test traffic was 0.2407" in description
    assert "clearly higher than false alarms alone would explain" in description
    for e in result["evidence"]:
        assert "per-flow" in e["content"] or "score is at least" in e["content"]
        assert "at threshold" not in e["content"]


def test_report_prompt_carries_the_final_severity_and_the_threshold_rule(tiny_model):
    llm = FakeLLM()
    graph = build_graph(llm, InMemorySaver())
    config = {"configurable": {"thread_id": "sev"}}
    result = analyze_flow_bytes(csv_bytes(make_frame(20, 180)), "f.csv", model=tiny_model, metrics=METRICS)
    graph.invoke(initial_state("sev", "Sev", "Flow file uploaded for review of unusual activity.", result), config)
    system, human = llm.messages["ReportDraft"]
    values = graph.get_state(config).values
    assert f"Final severity: {values['severity']}" in human.content
    assert "Never compare it with a count" in system.content and "do not repeat that one" in system.content
