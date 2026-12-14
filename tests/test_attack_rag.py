import json

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.agents.graph import build_graph
from app.agents.registry import default_workers
from app.agents.schemas import AttackMappingItem, AttackMappingResult
from app.agents.state import initial_state
from app.rag.attack_loader import AttackDataError, clean_text, parse_bundle
from app.rag.embeddings import HashedTfidf, tokenize
from app.rag.store import AttackStore
from app.tools.log_analysis import analyze_log_bytes
from tests.fakes import SAMPLE_ALERT, FakeLLM

SAMPLE_BYTES = open("data/samples/sample_alert.txt", "rb").read()


def technique(tid, name, desc, phase, **extra):
    return {
        "type": "attack-pattern", "name": name, "description": desc,
        "external_references": [{"source_name": "mitre-attack", "external_id": tid,
                                 "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}"}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": phase}],
        "x_mitre_platforms": ["Windows"], "x_mitre_is_subtechnique": "." in tid, **extra,
    }


@pytest.fixture()
def mini_bundle(tmp_path):
    objects = [
        {"type": "x-mitre-collection", "name": "Enterprise ATT&CK", "x_mitre_version": "99.9", "modified": "2026-01-01"},
        {"type": "x-mitre-tactic", "name": "Execution", "x_mitre_shortname": "execution"},
        {"type": "x-mitre-tactic", "name": "Credential Access", "x_mitre_shortname": "credential-access"},
        {"type": "x-mitre-tactic", "name": "Command and Control", "x_mitre_shortname": "command-and-control"},
        technique("T1059.001", "PowerShell",
                  "Adversaries may abuse PowerShell commands and scripts for execution. (Citation: Microsoft) "
                  "[Link text](https://example.com) encoded command hidden window.", "execution"),
        technique("T1110", "Brute Force",
                  "Adversaries may use brute force techniques to gain access to accounts when passwords "
                  "are unknown, guessing repeated failed logon attempts.", "credential-access"),
        technique("T1110.001", "Password Guessing", "Adversaries with no prior knowledge of legitimate "
                  "credentials may guess passwords.", "credential-access"),
        technique("T1571", "Non-Standard Port", "Adversaries may communicate using a protocol and port "
                  "pairing that are typically not associated.", "command-and-control"),
        technique("T1070.001", "Clear Windows Event Logs", "old technique", "execution", revoked=True),
        technique("T1999", "Old Thing", "gone", "execution", x_mitre_deprecated=True),
    ]
    path = tmp_path / "mini.json"
    path.write_text(json.dumps({"type": "bundle", "objects": objects}), encoding="utf-8")
    return path


@pytest.fixture()
def store(mini_bundle, tmp_path):
    meta, techniques = parse_bundle(mini_bundle)
    return AttackStore.build(techniques, meta, tmp_path / "index")


def test_loader_skips_revoked_and_cleans_text(mini_bundle):
    meta, techniques = parse_bundle(mini_bundle)
    ids = {t.id for t in techniques}
    assert ids == {"T1059.001", "T1110", "T1110.001", "T1571"}  # revoked and deprecated are gone
    assert meta["version"] == "99.9" and meta["skipped_revoked_or_deprecated"] == 2
    ps = next(t for t in techniques if t.id == "T1059.001")
    assert "Citation" not in ps.description and "https://" not in ps.description and "Link text" in ps.description
    assert ps.tactics == ["Execution"] and ps.is_subtechnique


def test_loader_errors(tmp_path):
    with pytest.raises(AttackDataError):
        parse_bundle(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    with pytest.raises(AttackDataError):
        parse_bundle(bad)
    assert clean_text("A (Citation: X) b  c") == "A b c"


def test_embedder_is_deterministic_and_serialisable():
    docs = ["PowerShell encoded command", "brute force password guessing", "scheduled task persistence"]
    fitted = HashedTfidf().fit(docs)
    restored = HashedTfidf.from_dict(json.loads(json.dumps(fitted.to_dict())))
    assert (fitted.transform_one("powershell command") == restored.transform_one("powershell command")).all()
    assert abs(float((fitted.transform_one("password guessing") ** 2).sum()) - 1.0) < 1e-9
    assert tokenize("The PowerShells") == ["powershell"]
    assert tokenize("scheduled tasks") == ["schedul", "task", "schedul_task"]


def test_search_finds_the_right_technique(store):
    assert store.search("encoded PowerShell command hidden window", 3)[0]["id"] == "T1059.001"
    assert store.search("many failed logon attempts guessing passwords", 3)[0]["id"] in {"T1110", "T1110.001"}
    assert store.search("outbound connection non-standard port", 3)[0]["id"] == "T1571"
    assert store.search("qqqq zzzz", 3) == []
    assert store.get("T1110")["name"] == "Brute Force" and store.get("T9999") is None


def test_chromadb_and_numpy_fallback_agree(store, tmp_path, monkeypatch):
    query = "brute force failed logon"
    chroma_top = [r["id"] for r in store.search(query, 3)]
    import chromadb

    def broken(*a, **k):
        raise RuntimeError("blocked")

    monkeypatch.setattr(chromadb, "PersistentClient", broken)
    fallback = AttackStore.load(tmp_path / "index")
    assert fallback.backend == "numpy"
    assert [r["id"] for r in fallback.search(query, 3)] == chroma_top


def run_graph(llm, store):
    workers = default_workers(llm, lambda: store)
    graph = build_graph(llm, InMemorySaver(), workers=workers)
    config = {"configurable": {"thread_id": "m1"}}
    graph.invoke(initial_state("m1", "Test", SAMPLE_ALERT, analyze_log_bytes(SAMPLE_BYTES, "s.txt")), config)
    return graph.get_state(config).values


def test_mapping_agent_keeps_valid_and_drops_invented_techniques(store):
    probe = run_graph(FakeLLM(), store)
    brute = next(f for f in probe["findings"] if f.get("rule") == "brute_force")
    mapping = AttackMappingResult(mappings=[
        AttackMappingItem(finding_id=brute["id"], technique_id="T1110", rationale="48 failed logons", confidence=0.99),
        AttackMappingItem(finding_id=brute["id"], technique_id="T9999", rationale="invented", confidence=0.9),
        AttackMappingItem(finding_id=brute["id"], technique_id="T1070.001", rationale="revoked id", confidence=0.9),
        AttackMappingItem(finding_id="F999", technique_id="T1110", rationale="no such finding", confidence=0.9),
        AttackMappingItem(finding_id=brute["id"], technique_id="T1110", rationale="duplicate", confidence=0.9),
    ])
    values = run_graph(FakeLLM(mapping=mapping), store)
    mapped = [f for f in values["findings"] if f["agent"] == "attack_mapping"]
    assert len(mapped) == 1 and "T1110 Brute Force" in mapped[0]["claim"]
    assert mapped[0]["confidence"] <= 0.85
    evidence = {e["id"]: e for e in values["evidence"]}
    assert evidence[mapped[0]["evidence_ids"][-1]]["source"] == "mitre_attack"
    assert mapped[0]["id"] in values["verification"]["supported"]  # its quote is found in the technique evidence
    assert [m["technique_id"] for m in values["attack_mappings"]] == ["T1110"]
    assert "## MITRE ATT&CK mapping" in values["report_markdown"] and "T1110 Brute Force" in values["report_markdown"]
    assert "attack_mapping" in values["completed_agents"]


def test_mapping_agent_skips_without_index():
    values = run_graph(FakeLLM(), None)
    assert not values.get("attack_mappings")
    assert any("not built" in t["summary"] for t in values["trace"] if t["agent"] == "attack_mapping")
    assert "## MITRE ATT&CK mapping" not in values["report_markdown"]


def test_parent_technique_is_dropped_when_its_sub_technique_is_chosen(store):
    probe = run_graph(FakeLLM(), store)
    brute = next(f for f in probe["findings"] if f.get("rule") == "brute_force")
    mapping = AttackMappingResult(mappings=[
        AttackMappingItem(finding_id=brute["id"], technique_id="T1110", rationale="repeated failed logons", confidence=0.8),
        AttackMappingItem(finding_id=brute["id"], technique_id="T1110.001", rationale="guessing passwords", confidence=0.7),
    ])
    values = run_graph(FakeLLM(mapping=mapping), store)
    assert [m["technique_id"] for m in values["attack_mappings"]] == ["T1110.001"]


def test_fallback_query_gets_an_exploitation_hint_only_when_the_claim_mentions_it():
    from app.agents.attack_mapping import build_query

    exploit = build_query({"claim": "Alert classified as Log4Shell Exploitation Attempt against CVE-2021-44228."})
    assert exploit.startswith("exploit public-facing application")
    assert build_query({"claim": "Alert classified as odd logon pattern."}) == "Alert classified as odd logon pattern."
    assert build_query({"claim": "x", "rule": "brute_force"}).startswith("brute force password guessing")
