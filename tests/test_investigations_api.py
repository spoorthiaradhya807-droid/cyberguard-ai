from tests.fakes import FakeLLM, SAMPLE_ALERT


def make_user(client, email="analyst@example.com"):
    client.post("/auth/register", json={"email": email, "password": "correct-horse-1"})
    token = client.post("/auth/login", data={"username": email, "password": "correct-horse-1"}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def start(client, headers, title="Suspicious logon"):
    return client.post("/investigations", json={"title": title, "alert_text": SAMPLE_ALERT}, headers=headers)


def test_requires_authentication(client):
    assert client.get("/investigations").status_code == 401
    assert client.post("/investigations", json={"title": "x", "alert_text": SAMPLE_ALERT}).status_code == 401


def test_short_alert_is_rejected(client):
    headers = make_user(client)
    response = client.post("/investigations", json={"title": "x", "alert_text": "short"}, headers=headers)
    assert response.status_code == 422


def test_investigation_runs_and_waits_for_approval(client):
    headers = make_user(client)
    created = start(client, headers)
    assert created.status_code == 202
    detail = client.get(f"/investigations/{created.json()['id']}", headers=headers).json()
    assert detail["status"] == "awaiting_approval"
    assert detail["severity"] == "high"
    assert 0 < detail["confidence"] < 1
    assert "DRAFT" in detail["report_markdown"]
    pending = [a for a in detail["approvals"] if a["decision"] == "pending"]
    assert len(pending) == 1 and pending[0]["payload"]["unsupported_claims"]
    order = []
    for entry in detail["result"]["trace"]:
        if not order or order[-1] != entry["agent"]:
            order.append(entry["agent"])
    assert order == [
        "supervisor", "alert_triage", "supervisor", "log_investigation", "supervisor",
        "attack_mapping", "supervisor", "vulnerability_research", "supervisor", "threat_intel", "supervisor", "verification_reporting", "supervisor",
    ]


def test_history_lists_only_own_investigations(client):
    mine = make_user(client)
    other = make_user(client, "other@example.com")
    start(client, mine)
    start(client, other)
    assert len(client.get("/investigations", headers=mine).json()) == 1


def test_approve_completes_and_records_decision(client):
    headers = make_user(client)
    inv_id = start(client, headers).json()["id"]
    response = client.post(f"/investigations/{inv_id}/approval", json={"decision": "approve", "comment": "confirmed"}, headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    assert "APPROVED by analyst" in body["report_markdown"]
    decided = [a for a in body["approvals"] if a["decision"] == "approved"]
    assert len(decided) == 1 and decided[0]["comment"] == "confirmed" and decided[0]["decided_at"]


def test_reject_ends_as_rejected(client):
    headers = make_user(client)
    inv_id = start(client, headers).json()["id"]
    body = client.post(f"/investigations/{inv_id}/approval", json={"decision": "reject", "comment": "weak"}, headers=headers).json()
    assert body["status"] == "rejected"
    assert "REJECTED" in body["report_markdown"]


def test_second_decision_is_refused(client):
    headers = make_user(client)
    inv_id = start(client, headers).json()["id"]
    client.post(f"/investigations/{inv_id}/approval", json={"decision": "approve"}, headers=headers)
    again = client.post(f"/investigations/{inv_id}/approval", json={"decision": "reject"}, headers=headers)
    assert again.status_code == 409


def test_other_users_cannot_see_or_approve(client):
    owner = make_user(client)
    intruder = make_user(client, "intruder@example.com")
    inv_id = start(client, owner).json()["id"]
    assert client.get(f"/investigations/{inv_id}", headers=intruder).status_code == 404
    assert client.post(f"/investigations/{inv_id}/approval", json={"decision": "approve"}, headers=intruder).status_code == 404
    still = client.get(f"/investigations/{inv_id}", headers=owner).json()
    assert still["status"] == "awaiting_approval"  # untouched


def test_invalid_decision_value_is_rejected(client):
    headers = make_user(client)
    inv_id = start(client, headers).json()["id"]
    response = client.post(f"/investigations/{inv_id}/approval", json={"decision": "maybe"}, headers=headers)
    assert response.status_code == 422


def test_agent_failure_is_recorded_not_lost(client, fake_llm):
    fake_llm.error = RuntimeError("model unavailable")
    headers = make_user(client)
    inv_id = start(client, headers).json()["id"]
    detail = client.get(f"/investigations/{inv_id}", headers=headers).json()
    assert detail["status"] == "failed"
    assert "model unavailable" in detail["error_message"]
    cannot = client.post(f"/investigations/{inv_id}/approval", json={"decision": "approve"}, headers=headers)
    assert cannot.status_code == 409
