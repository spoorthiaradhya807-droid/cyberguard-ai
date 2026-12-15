from tests.fakes import SAMPLE_ALERT
from tests.test_investigations_api import make_user, start
from ui.render import approval_rows, evidence_bundle, filter_investigations, verification_rate


def test_dashboard_requires_login(client):
    assert client.get("/dashboard/stats").status_code == 401


def test_dashboard_counts_only_own_investigations(client):
    mine = make_user(client)
    other = make_user(client, "other@example.com")
    a = start(client, mine).json()["id"]
    start(client, mine, "Second")
    start(client, other, "Not mine")
    client.post(f"/investigations/{a}/approval", json={"decision": "approve"}, headers=mine)

    stats = client.get("/dashboard/stats", headers=mine).json()
    assert stats["total"] == 2 and stats["truncated"] is False
    assert stats["by_status"] == {"completed": 1, "awaiting_approval": 1}
    assert sum(stats["by_severity"].values()) == 2
    assert sum(stats["per_day"].values()) == 2
    assert 0 < stats["average_confidence"] < 1
    assert stats["approvals"]["final_report"] == {"approved": 1, "pending": 1}
    assert stats["findings_checked"] >= stats["findings_supported"] > 0
    assert all(t["count"] <= 2 for t in stats["top_techniques"])
    # the other user sees only their own
    assert client.get("/dashboard/stats", headers=other).json()["total"] == 1


def test_dashboard_for_a_new_user_is_empty_not_an_error(client):
    stats = client.get("/dashboard/stats", headers=make_user(client)).json()
    assert stats["total"] == 0 and stats["average_confidence"] is None and stats["top_techniques"] == []


def test_filters_search_and_none_severity():
    rows = [{"title": "Brute force", "status": "completed", "severity": "high"},
            {"title": "Beacon", "status": "awaiting_approval", "severity": None},
            {"title": "brute again", "status": "failed", "severity": "low"}]
    assert len(filter_investigations(rows)) == 3
    assert [r["title"] for r in filter_investigations(rows, query=" BRUTE ")] == ["Brute force", "brute again"]
    assert [r["title"] for r in filter_investigations(rows, statuses=["failed"])] == ["brute again"]
    assert [r["title"] for r in filter_investigations(rows, severities=["none"])] == ["Beacon"]
    assert filter_investigations(rows, query="zzz") == []


def test_bundle_and_dashboard_text_helpers():
    import json

    bundle = json.loads(evidence_bundle({"id": "x", "title": "T", "secret_field": "no", "result": {"a": 1}}))
    assert bundle["title"] == "T" and "secret_field" not in bundle
    assert verification_rate({"findings_checked": 0}) == "n/a"
    assert verification_rate({"findings_checked": 4, "findings_supported": 3}) == "75%"
    assert approval_rows({"approvals": {"final_report": {"approved": 2}}})[0]["Approved"] == 2
