import httpx
import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.agents.graph import build_graph
from app.agents.registry import default_workers
from app.agents.schemas import VulnAssessmentItem, VulnAssessmentResult
from app.agents.state import initial_state
from app.tools.nvd import NvdClient, NvdError, extract_targets, parse_cve
from tests.fakes import FakeLLM


def raw_cve(cid="CVE-2021-44228", score=10.0, kev=True, published="2021-12-10T10:15:09.143"):
    cve = {
        "id": cid, "vulnStatus": "Analyzed", "published": published,
        "descriptions": [{"lang": "es", "value": "otra"}, {"lang": "en", "value": "Remote code execution through JNDI lookups."}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": score, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}, {"lang": "en", "value": "NVD-CWE-Other"}]}],
    }
    if kev:
        cve.update(cisaExploitAdd="2021-12-10", cisaActionDue="2021-12-24", cisaVulnerabilityName="Log4j RCE")
    return {"cve": cve}


def make_client(handler, tmp_path=None, **kwargs):
    sleeps = []
    client = NvdClient(http=httpx.Client(transport=httpx.MockTransport(handler)), cache_dir=tmp_path,
                       sleep=sleeps.append, min_interval=0, **kwargs)
    client.sleeps = sleeps
    return client


# ---------- target extraction ----------

def test_extract_targets_is_strict_and_limited():
    text = ("Exploit of cve-2021-44228 and CVE-2021-44228 again, also CVE-2022-0001.\n"
            "software: Apache:Log4j:2.14.1\n"
            "software: apache:log4j:2.14.1\n"
            "note software: a:b:c in the middle of a line is ignored\n"
            "software: not a valid line\n")
    targets = extract_targets(text)
    assert targets["cve_ids"] == ["CVE-2021-44228", "CVE-2022-0001"]
    assert targets["software"] == [{"vendor": "apache", "product": "log4j", "version": "2.14.1"}]
    many = " ".join(f"CVE-2020-{1000 + i}" for i in range(30)) + "\n" + "\n".join(f"software: v{i}:p{i}:1.0" for i in range(9))
    limited = extract_targets(many)
    assert len(limited["cve_ids"]) == 10 and len(limited["software"]) == 5
    assert extract_targets("nothing here") == {"cve_ids": [], "software": []}


def test_parse_cve_handles_normal_and_incomplete_records():
    record = parse_cve(raw_cve()["cve"])
    assert record["id"] == "CVE-2021-44228" and record["cvss"]["score"] == 10.0 and record["cvss"]["version"] == "3.1"
    assert record["kev"]["added"] == "2021-12-10" and record["cwes"] == ["CWE-502"]
    assert record["description"].startswith("Remote code execution")  # the English text, not the Spanish one
    bare = parse_cve({"id": "CVE-2020-0001"})
    assert bare["cvss"] is None and bare["kev"] is None and bare["description"] == "" and bare["status"] == "unknown"
    assert parse_cve({"id": "not-a-cve"}) is None and parse_cve({}) is None


# ---------- client ----------

def test_get_cve_sends_key_as_header_and_uses_cache(tmp_path):
    seen = []

    def handler(request: httpx.Request):
        seen.append(request)
        return httpx.Response(200, json={"vulnerabilities": [raw_cve()]})

    client = make_client(handler, tmp_path, api_key="secret-key")
    first = client.get_cve("cve-2021-44228")
    second = client.get_cve("CVE-2021-44228")
    assert first["id"] == second["id"] == "CVE-2021-44228"
    assert len(seen) == 1  # the second call came from the cache
    assert seen[0].headers["apiKey"] == "secret-key" and "secret-key" not in str(seen[0].url)
    assert "cveId=CVE-2021-44228" in str(seen[0].url)


def test_client_retries_rate_limit_then_succeeds():
    answers = [httpx.Response(403), httpx.Response(200, json={"vulnerabilities": [raw_cve()]})]
    client = make_client(lambda request: answers.pop(0))
    assert client.get_cve("CVE-2021-44228")["id"] == "CVE-2021-44228"
    assert client.sleeps == [5]


def test_client_gives_up_cleanly_and_never_leaks_the_key():
    client = make_client(lambda request: httpx.Response(503), api_key="secret-key")
    with pytest.raises(NvdError) as error:
        client.get_cve("CVE-2021-44228")
    assert "503" in str(error.value) and "secret-key" not in str(error.value)

    def broken(request):
        raise httpx.ConnectError("no network")

    with pytest.raises(NvdError, match="network error"):
        make_client(broken).get_cve("CVE-2021-44228")
    with pytest.raises(NvdError, match="not JSON"):
        make_client(lambda r: httpx.Response(200, content=b"<html>")).get_cve("CVE-2021-44228")
    with pytest.raises(NvdError, match="HTTP 404"):
        make_client(lambda r: httpx.Response(404)).get_cve("CVE-2021-44228")


def test_get_cve_returns_none_when_nvd_has_no_such_cve():
    assert make_client(lambda r: httpx.Response(200, json={"vulnerabilities": []})).get_cve("CVE-2099-0001") is None


def test_software_lookup_builds_cpe_query_and_ranks_known_exploited_first():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        vulns = [raw_cve("CVE-2020-0001", 9.9, kev=False), raw_cve("CVE-2021-44228", 10.0, kev=True),
                 raw_cve("CVE-2019-0001", 5.0, kev=False), raw_cve("CVE-2018-0001", 7.0, kev=False)]
        return httpx.Response(200, json={"totalResults": 40, "vulnerabilities": vulns})

    records, total = make_client(handler).cves_for_software("apache", "log4j", "2.14.1", keep=3)
    assert total == 40 and [r["id"] for r in records] == ["CVE-2021-44228", "CVE-2020-0001", "CVE-2018-0001"]
    assert "cpeName=cpe:2.3:a:apache:log4j:2.14.1:" in seen[0] and "&isVulnerable" in seen[0]


# ---------- agent ----------

class FakeNvd:
    def __init__(self, fail=False):
        self.fail = fail

    def get_cve(self, cid):
        if self.fail:
            raise NvdError("NVD not available: HTTP 503.")
        return parse_cve(raw_cve(cid)["cve"]) if cid == "CVE-2021-44228" else None

    def cves_for_software(self, vendor, product, version, keep=5):
        if self.fail:
            raise NvdError("NVD not available: HTTP 503.")
        return [parse_cve(raw_cve("CVE-2021-44228")["cve"]), parse_cve(raw_cve("CVE-2021-45046", 9.0, kev=False)["cve"])], 12


ALERT = ("Suspicious JNDI strings in web logs on APP-WEB-02, possibly CVE-2021-44228.\n"
         "software: apache:log4j:2.14.1\n")


def run(llm, nvd, alert=ALERT):
    graph = build_graph(llm, InMemorySaver(), workers=default_workers(llm, None, lambda: nvd))
    config = {"configurable": {"thread_id": "v1"}}
    graph.invoke(initial_state("v1", "Vuln test", alert), config)
    return graph.get_state(config).values


def test_agent_builds_evidence_findings_and_report_from_nvd_records():
    assessment = VulnAssessmentResult(assessments=[
        VulnAssessmentItem(cve_id="CVE-2021-44228", relevance="likely_related", rationale="JNDI lookups match.", confidence=0.99),
        VulnAssessmentItem(cve_id="CVE-2099-9999", relevance="likely_related", rationale="invented", confidence=0.9),
        VulnAssessmentItem(cve_id="CVE-2021-44228", relevance="unclear", rationale="duplicate", confidence=0.9),
    ])
    values = run(FakeLLM(vuln=assessment), FakeNvd())
    vulns = {v["cve_id"]: v for v in values["vulnerabilities"]}
    assert set(vulns) == {"CVE-2021-44228", "CVE-2021-45046"}  # the invented CVE never appears
    main = vulns["CVE-2021-44228"]
    assert main["kev"] and main["mentioned_in_alert"] and main["software"] == ["apache:log4j:2.14.1"]
    assert main["relevance"] == "likely_related" and main["confidence"] <= 0.85
    assert vulns["CVE-2021-45046"]["relevance"] == "unassessed"
    claims = {f["id"]: f["claim"] for f in values["findings"] if f["agent"] == "vulnerability_research"}
    assert claims[main["finding_id"]].endswith("Agent assessment (model-made): likely_related.")
    assert claims[vulns["CVE-2021-45046"]["finding_id"]].endswith("Agent assessment (model-made): unassessed.")
    nvd_evidence = [e for e in values["evidence"] if e["source"] == "nvd"]
    assert len(nvd_evidence) == 2 and "Source: NVD https://nvd.nist.gov/vuln/detail/CVE-2021-44228" in nvd_evidence[0]["content"]
    assert all(v["finding_id"] in values["verification"]["supported"] for v in vulns.values())
    assert "## Vulnerabilities (NVD data - analyst to review)" in values["report_markdown"]
    assert "does not show that this system was exploited" in values["report_markdown"]
    trace = next(t for t in values["trace"] if t["agent"] == "vulnerability_research")
    assert "2 CVE record(s) from NVD, 1 assessed, 2 assessment(s) dropped" in trace["summary"]


def test_agent_reports_nvd_failure_without_inventing_anything():
    values = run(FakeLLM(), FakeNvd(fail=True))
    assert not values.get("vulnerabilities")
    assert not any(f["agent"] == "vulnerability_research" for f in values["findings"])
    assert values["status"] != "failed"
    trace = next(t for t in values["trace"] if t["agent"] == "vulnerability_research")
    assert "No CVE records obtained" in trace["summary"] and "503" in trace["summary"]
    assert "## Vulnerabilities" not in values["report_markdown"]


def test_agent_skips_without_targets_or_when_disabled():
    values = run(FakeLLM(), FakeNvd(), alert="Failed logons then a hidden PowerShell command on WS-01.")
    assert "skipped" in next(t["summary"] for t in values["trace"] if t["agent"] == "vulnerability_research")
    values = run(FakeLLM(), None)
    assert "disabled" in next(t["summary"] for t in values["trace"] if t["agent"] == "vulnerability_research")


def test_unknown_cve_is_reported_as_not_found():
    values = run(FakeLLM(), FakeNvd(), alert="Check CVE-2023-12345 on the server please.")
    trace = next(t["summary"] for t in values["trace"] if t["agent"] == "vulnerability_research")
    assert "CVE-2023-12345 not found in NVD" in trace and not values.get("vulnerabilities")
