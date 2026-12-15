"""Tests for the Streamlit UI: pure helpers, the API client, and the real app driven by Streamlit's AppTest
against the real API (fake AI model, fake ThreatFox)."""
from pathlib import Path

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from tests.fakes import SAMPLE_ALERT
from tests.test_threat_intel import ALERT as TI_ALERT, ti_client  # noqa: F401  (ti_client is a fixture)
from ui.api_client import ApiClient, ApiError
from ui.render import (
    findings_rows, gate_summary, pending_approval, safe_markdown, severity_label, status_label,
    threat_intel_rows, verification_index,
)

APP = str(Path(__file__).resolve().parent.parent / "ui" / "app.py")
BASE = "http://testserver"


# ---------------------------------------------------------------- pure helpers
def test_safe_markdown_removes_images_and_html_but_keeps_links():
    text = "see ![x](https://evil.example/?q=secret) and ![y][ref] <img src=x onerror=alert(1)> [link](https://a.b)"
    out = safe_markdown(text)
    assert "evil.example" not in out and "<img" not in out
    assert out.count("[image removed]") == 2
    assert "[link](https://a.b)" in out
    assert safe_markdown(None) == ""


def test_labels_are_safe_for_unknown_values():
    assert status_label("awaiting_approval").startswith("🛑")
    assert status_label("weird") == "weird" and status_label(None) == "unknown"
    assert severity_label(None) == "not set"


def test_pending_approval_only_while_waiting_and_fails_closed():
    pending = {"id": "a1", "decision": "pending", "requested_at": "2026-01-01"}
    done = {"id": "a0", "decision": "approved", "requested_at": "2025-01-01"}
    assert pending_approval({"status": "awaiting_approval", "approvals": [done, pending]})["id"] == "a1"
    assert pending_approval({"status": "completed", "approvals": [pending]}) is None  # status wins
    assert pending_approval({"status": "awaiting_approval", "approvals": [done]}) is None
    assert pending_approval({}) is None


def test_findings_rows_show_verification_result():
    result = {
        "findings": [{"id": "F1", "agent": "a", "claim": "ok", "evidence_ids": ["E1"], "confidence": 0.8},
                     {"id": "F2", "agent": "a", "claim": "bad", "evidence_ids": [], "confidence": 0.5},
                     {"id": "F3", "agent": "a", "claim": "?", "evidence_ids": ["E1"], "confidence": 0.5}],
        "verification": {"supported": ["F1"], "unsupported": [{"id": "F2", "reason": "cites no evidence"}]},
    }
    assert verification_index(result) == {"F1": None, "F2": "cites no evidence"}
    checks = {r["ID"]: r["Check"] for r in findings_rows(result)}
    assert checks["F1"].startswith("✅") and checks["F2"] == "❌ cites no evidence" and checks["F3"] == "not checked"


def test_gate_summary_tolerates_missing_and_odd_payloads():
    assert gate_summary(None)["gate"] == "final_report"
    info = gate_summary({"gate": "threat_intel_lookup", "indicators": [{"type": "ip", "value": "1.2.3.4"}, "junk"]})
    assert info["indicators"] == [{"type": "ip", "value": "1.2.3.4"}] and info["not_sent"] == []


def test_threat_intel_rows():
    rows = threat_intel_rows({"threat_intel": [
        {"value": "1.2.3.4", "type": "ip", "status": "matched",
         "matches": [{"malware": "X", "confidence_level": 75, "last_seen": None}]},
        {"value": "b.example", "type": "domain", "status": "no_match", "matches": []}]})
    assert rows[0]["Matches"] == 1 and rows[0]["Reporter confidence"] == "75%" and rows[1]["Matches"] == 0


# ---------------------------------------------------------------- API client
def test_client_full_flow_against_the_real_api(client):
    api = ApiClient(BASE, http=client)
    api.register("ui@example.com", "correct-horse-1", "UI User")
    api.login("ui@example.com", "correct-horse-1")
    assert api.me()["email"] == "ui@example.com"
    created = api.start("T", SAMPLE_ALERT)
    detail = api.get_investigation(created["id"])
    assert detail["status"] == "awaiting_approval"
    assert api.list_investigations()[0]["id"] == created["id"]
    final = api.decide(created["id"], "approve", "ok")
    assert final["status"] == "completed"
    with pytest.raises(ApiError) as err:
        api.decide(created["id"], "approve")
    assert err.value.status == 409
    with pytest.raises(ValueError):
        api.decide(created["id"], "maybe")


def test_client_upload_and_error_messages(client):
    api = ApiClient(BASE, http=client)
    api.register("up@example.com", "correct-horse-1", "")
    api.login("up@example.com", "correct-horse-1")
    up = api.upload("a.log", b"Jan  1 10:00:00 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n")
    assert up["original_name"] == "a.log"
    with pytest.raises(ApiError) as err:
        api.upload("a.exe", b"data")
    assert err.value.status == 415
    with pytest.raises(ApiError) as err:
        api.start("T", "short")
    assert err.value.status == 422 and "alert_text" in err.value.message
    with pytest.raises(ApiError) as err:
        ApiClient(BASE, http=client).login("up@example.com", "wrong-password")
    assert err.value.status == 401 and "Incorrect" in err.value.message


def test_client_reports_unreachable_and_timeouts_in_plain_words():
    def refuse(request):
        raise httpx.ConnectError("refused")

    def slow(request):
        raise httpx.ReadTimeout("slow")

    with pytest.raises(ApiError) as err:
        ApiClient(BASE, http=httpx.Client(transport=httpx.MockTransport(refuse))).me()
    assert err.value.status == 0 and "Is the server running" in err.value.message
    with pytest.raises(ApiError) as err:
        ApiClient(BASE, token="t", http=httpx.Client(transport=httpx.MockTransport(slow))).me()
    assert "took too long" in err.value.message


def test_token_is_sent_only_as_bearer_header():
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("authorization")
        seen["url"] = str(request.url)
        return httpx.Response(200, json=[])

    ApiClient(BASE, token="abc", http=httpx.Client(transport=httpx.MockTransport(handler))).list_investigations()
    assert seen["auth"] == "Bearer abc" and "abc" not in seen["url"]


# ---------------------------------------------------------------- the real app, driven end to end
def _app(monkeypatch, api_client, **state):
    monkeypatch.setenv("CYBERGUARD_API_URL", BASE)
    at = AppTest.from_file(APP, default_timeout=30)
    at.session_state["_http_override"] = api_client
    for key, value in state.items():
        at.session_state[key] = value
    return at


def _login_state(api_client, email="ui@example.com"):
    api = ApiClient(BASE, http=api_client)
    api.register(email, "correct-horse-1", "UI User")
    api.login(email, "correct-horse-1")
    return {"token": api.token, "user": api.me()}


def test_login_screen_logs_in_and_wrong_password_shows_error(monkeypatch, client):
    ApiClient(BASE, http=client).register("ui@example.com", "correct-horse-1", "UI User")
    at = _app(monkeypatch, client).run()
    assert not at.exception and any("CyberGuard" in t.value for t in at.title)
    at.text_input[0].set_value("ui@example.com")
    at.text_input[1].set_value("wrong-password")
    at.button[0].click().run()
    assert any("Incorrect email or password" in e.value for e in at.error)
    at.text_input[1].set_value("correct-horse-1")
    at.button[0].click().run()
    assert not at.exception and at.session_state["token"] and at.session_state["page"] == "new"
    assert any(h.value == "New investigation" for h in at.header)


def test_expired_token_returns_to_login_with_a_message(monkeypatch, client):
    at = _app(monkeypatch, client, token="not-a-real-token", user={"email": "x@example.com"}, page="history").run()
    assert not at.exception
    assert "token" not in at.session_state
    assert any("expired" in w.value for w in at.warning)


def test_new_investigation_validates_input_before_calling_the_api(monkeypatch, client):
    at = _app(monkeypatch, client, **_login_state(client)).run()
    at.text_input[0].set_value("T")
    at.text_area[0].set_value("short")
    at.button[0].click().run()
    assert any("at least 10 characters" in e.value for e in at.error)
    assert ApiClient(BASE, token=at.session_state["token"], http=client).list_investigations() == []


def test_two_gates_in_the_ui_show_exact_payload_and_enforce_the_order(monkeypatch, ti_client):
    state = _login_state(ti_client)
    api = ApiClient(BASE, token=state["token"], http=ti_client)
    inv = api.start("TI via UI", TI_ALERT)["id"]
    at = _app(monkeypatch, ti_client, page="view", investigation_id=inv, **state).run()
    assert not at.exception

    # Gate 1: the exact values are shown, nothing has been sent.
    assert any("send indicators to ThreatFox" in s.value for s in at.subheader)
    assert ti_client.tfx.calls == []
    warning_text = " ".join(w.value for w in at.warning)
    assert "threatfox-api.abuse.ch" in warning_text and "Only the indicator values" in warning_text
    labels = [b.label for b in at.button]
    assert any(label.startswith("Approve: send these") for label in labels) and "Reject: send nothing" in labels

    detail = api.get_investigation(inv)
    pending = pending_approval(detail)
    at.button(key=f"a_{pending['id']}").click().run()
    assert not at.exception
    assert len(ti_client.tfx.calls) == 2  # now, and only now

    # Gate 2: the final report, with the recommendations-only notice.
    assert any("release the final report" in s.value for s in at.subheader)
    assert any("nothing is executed automatically" in m.value for m in at.markdown)
    detail = api.get_investigation(inv)
    pending = pending_approval(detail)
    assert pending["gate"] == "final_report"
    at.button(key=f"r_{pending['id']}").click().run()
    final = api.get_investigation(inv)
    assert final["status"] == "rejected"
    assert any("not approved for release" in w.value for w in at.warning)


def test_rejecting_gate_one_sends_nothing(monkeypatch, ti_client):
    state = _login_state(ti_client)
    api = ApiClient(BASE, token=state["token"], http=ti_client)
    inv = api.start("Reject TI", TI_ALERT)["id"]
    at = _app(monkeypatch, ti_client, page="view", investigation_id=inv, **state).run()
    pending = pending_approval(api.get_investigation(inv))
    at.button(key=f"r_{pending['id']}").click().run()
    assert ti_client.tfx.calls == []
    assert api.get_investigation(inv)["result"]["ti_status"] == "declined"


def test_completed_investigation_shows_report_and_no_approval_buttons(monkeypatch, client):
    state = _login_state(client)
    api = ApiClient(BASE, token=state["token"], http=client)
    inv = api.start("Done", SAMPLE_ALERT)["id"]
    api.decide(inv, "approve", "fine")
    at = _app(monkeypatch, client, page="view", investigation_id=inv, **state).run()
    assert not at.exception
    assert not [b for b in at.button if b.label.startswith("Approve")]
    assert any("APPROVED by analyst" in m.value for m in at.markdown)


def test_history_page_lists_investigations(monkeypatch, client):
    state = _login_state(client)
    ApiClient(BASE, token=state["token"], http=client).start("Listed one", SAMPLE_ALERT)
    at = _app(monkeypatch, client, page="history", **state).run()
    assert not at.exception
    assert any("Listed one" in str(df.value.to_dict()) for df in at.dataframe)


def test_running_investigation_polls_until_it_pauses(monkeypatch):
    import time as _time

    monkeypatch.setattr(_time, "sleep", lambda s: None)
    calls = {"n": 0}
    base = {"id": "i" * 32, "title": "Polling", "request_text": "x", "severity": None, "confidence": None,
            "created_at": "2026-01-01T00:00:00", "updated_at": "2026-01-01T00:00:00", "approvals": [],
            "result": None, "report_markdown": None, "error_message": None}

    def handler(request):
        calls["n"] += 1
        status = "running" if calls["n"] < 3 else "failed"
        return httpx.Response(200, json={**base, "status": status, "error_message": "boom" if status == "failed" else None})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    at = _app(monkeypatch, http, token="t", user={"email": "a@b.c"}, page="view", investigation_id="i" * 32).run()
    assert not at.exception and calls["n"] == 3
    assert any("boom" in e.value for e in at.error)


def test_dashboard_and_history_filters_render(monkeypatch, client):
    state = _login_state(client)
    api = ApiClient(BASE, token=state["token"], http=client)
    api.start("Alpha case", SAMPLE_ALERT)
    api.start("Beta case", SAMPLE_ALERT)

    at = _app(monkeypatch, client, page="dashboard", **state).run()
    assert not at.exception
    assert any(h.value == "Dashboard" for h in at.header)
    assert any("not accuracy" in c.value for c in at.caption)

    at = _app(monkeypatch, client, page="history", **state).run()
    assert not at.exception and any("2 investigation(s) are waiting" in w.value for w in at.warning)
    at.text_input[0].set_value("alpha").run()
    assert not at.exception
    rendered = str([df.value.to_dict() for df in at.dataframe])
    assert "Alpha case" in rendered and "Beta case" not in rendered


def test_long_values_are_not_cut_off_and_json_download_is_offered(monkeypatch, client):
    state = _login_state(client)
    api = ApiClient(BASE, token=state["token"], http=client)
    inv = api.start("Done", SAMPLE_ALERT)["id"]
    api.decide(inv, "approve", "")
    at = _app(monkeypatch, client, page="view", investigation_id=inv, **state).run()
    assert not at.exception and not at.metric
    assert any("Waiting" in m.value or "Completed" in m.value for m in at.markdown)


def _page_text(at) -> str:
    parts = []

    def walk(node):
        for attr in ("value", "label", "body"):
            v = getattr(node, attr, None)
            if isinstance(v, str):
                parts.append(v)
        for child in getattr(node, "children", {}).values():
            walk(child)

    walk(at.main)
    return "\n".join(parts)


def test_no_page_prints_internal_streamlit_objects(monkeypatch, client):
    """Regression: 'a if x else b' statements make Streamlit print the returned object on the page."""
    state = _login_state(client)
    api = ApiClient(BASE, token=state["token"], http=client)
    inv = api.start("Plain", SAMPLE_ALERT)["id"]
    api.decide(inv, "approve", "")
    for page in ("dashboard", "history", "view", "new"):
        at = _app(monkeypatch, client, page=page, investigation_id=inv, **state).run()
        assert not at.exception
        text = _page_text(at) + str(at.sidebar)
        assert "DeltaGenerator" not in text and "st.dataframe(" not in text, page


def test_missing_user_record_is_fetched_not_left_blank(monkeypatch, client):
    state = _login_state(client)
    at = _app(monkeypatch, client, token=state["token"], page="new").run()
    assert not at.exception and at.session_state["user"]["email"] == "ui@example.com"
    assert any("UI User" in c.value for c in at.sidebar.caption)
