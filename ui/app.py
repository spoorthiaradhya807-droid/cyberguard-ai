"""CyberGuard AI - Streamlit interface.

Start (from the project folder, with the API already running):
    python -m streamlit run ui/app.py

The UI only talks to the API. It decides nothing: approvals are sent to the API, which
records them and resumes the paused agents. Nothing here executes any recommended action.
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "ui" imports work from any folder

import streamlit as st  # noqa: E402

from ui.api_client import ApiClient, ApiError, api_url  # noqa: E402
from ui.render import (  # noqa: E402
    ACTIVE_STATUSES, GATE_TITLES, SEVERITY_LABELS, STATUS_LABELS, approval_rows, attack_rows, confidence_text,
    evidence_bundle, filter_investigations, findings_rows, gate_summary, pending_approval, safe_markdown,
    severity_label, status_label, threat_intel_rows, timeline_rows, trace_rows, verification_rate,
    vulnerability_rows,
)

UPLOAD_TYPES = ["log", "txt", "json", "jsonl", "ndjson", "csv"]
POLL_SECONDS = 2

st.set_page_config(page_title="CyberGuard AI", page_icon="🛡️", layout="wide")


# ---------------------------------------------------------------------------- session helpers
def client() -> ApiClient:
    # "_http_override" exists only so automated tests can point the UI at a test server.
    return ApiClient(token=st.session_state.get("token"), http=st.session_state.get("_http_override"))


def logout(message: str | None = None) -> None:
    for key in ("token", "user", "investigation_id", "page"):
        st.session_state.pop(key, None)
    if message:
        st.session_state["flash"] = message


def fail(exc: ApiError) -> None:
    """Show an API error. An expired login (401) sends the person back to the login screen."""
    if exc.status == 401 and st.session_state.get("token"):
        logout("Your login expired (tokens last 60 minutes). Please log in again.")
        st.rerun()
    st.error(exc.message)


def go(page: str, investigation_id: str | None = None) -> None:
    st.session_state["page"] = page
    if investigation_id is not None:
        st.session_state["investigation_id"] = investigation_id
    st.rerun()


def table_or_note(rows: list[dict], empty_text: str) -> None:
    """A table, or a short note when there is nothing to show. (A one-line 'a if x else b' statement is
    wrong in Streamlit: it prints the returned object on the page.)"""
    if rows:
        st.dataframe(rows, hide_index=True)
    else:
        st.caption(empty_text)


def facts(items: list[tuple[str, str]]) -> None:
    """Label/value pairs in columns. Unlike st.metric, long values wrap instead of being cut off."""
    for column, (label, value) in zip(st.columns(len(items)), items):
        column.caption(label)
        column.markdown(f"**{value}**")


# ---------------------------------------------------------------------------- login / register
def login_screen() -> None:
    st.title("🛡️ CyberGuard AI")
    st.caption("Multi-agent cybersecurity investigation. A human approves every step that leaves the system.")
    if st.session_state.get("flash"):
        st.warning(st.session_state.pop("flash"))

    login_tab, register_tab = st.tabs(["Log in", "Create account"])
    with login_tab:
        with st.form("login"):
            email = st.text_input("Email")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Log in", type="primary")
        if submitted:
            try:
                api = client()
                api.login(email.strip(), password)
                st.session_state["token"] = api.token
                st.session_state["user"] = api.me()
                st.session_state["page"] = "new"
                st.rerun()
            except ApiError as exc:
                st.error(exc.message)

    with register_tab:
        with st.form("register"):
            name = st.text_input("Full name")
            email = st.text_input("Email", key="reg_email")
            password = st.text_input("Password (at least 8 characters)", type="password", key="reg_pw")
            again = st.text_input("Repeat password", type="password")
            submitted = st.form_submit_button("Create account")
        if submitted:
            if password != again:
                st.error("The two passwords are not the same.")
            else:
                try:
                    client().register(email.strip(), password, name.strip())
                    st.success("Account created. Open the 'Log in' tab and sign in.")
                except ApiError as exc:
                    st.error(exc.message)


# ---------------------------------------------------------------------------- sidebar
def sidebar() -> None:
    user = st.session_state.get("user", {})
    with st.sidebar:
        st.markdown("### 🛡️ CyberGuard AI")
        st.caption(f"Signed in as {user.get('full_name') or user.get('email', '')}")
        if st.button("➕ New investigation", use_container_width=True):
            go("new")
        if st.button("📂 My investigations", use_container_width=True):
            go("history")
        if st.button("📊 Dashboard", use_container_width=True):
            go("dashboard")
        if st.session_state.get("investigation_id") and st.button("🔎 Current investigation", use_container_width=True):
            go("view")
        st.divider()
        if st.button("Log out", use_container_width=True):
            logout()
            st.rerun()
        st.caption(f"API: {api_url()}")


# ---------------------------------------------------------------------------- new investigation
def new_investigation_page() -> None:
    st.header("New investigation")
    st.write("Paste the alert text. You can also attach one log file or flow CSV for the agents to analyse.")
    with st.form("new_investigation"):
        title = st.text_input("Title", max_chars=255, placeholder="e.g. Suspicious logons on WS-05")
        alert_text = st.text_area(
            "Alert text", height=220, max_chars=20000,
            placeholder="Paste the alert, ticket or description here (at least 10 characters).",
        )
        uploaded = st.file_uploader(
            "Optional: log file or UNSW-NB15 flow CSV (one file)", type=UPLOAD_TYPES, accept_multiple_files=False
        )
        submitted = st.form_submit_button("Start investigation", type="primary")
    st.caption("Text in logs and alerts is treated as data, never as instructions. "
               "Nothing is sent outside the system, and no action is taken, without your approval.")
    if not submitted:
        return
    if not title.strip() or len(alert_text.strip()) < 10:
        st.error("Please give a title and an alert text of at least 10 characters.")
        return
    try:
        upload_id = None
        if uploaded is not None:
            upload_id = client().upload(uploaded.name, uploaded.getvalue())["id"]
        created = client().start(title.strip(), alert_text.strip(), upload_id)
    except ApiError as exc:
        fail(exc)
        return
    go("view", created["id"])


# ---------------------------------------------------------------------------- history
def history_page() -> None:
    st.header("My investigations")
    try:
        rows = client().list_investigations()
    except ApiError as exc:
        fail(exc)
        return
    if not rows:
        st.info("No investigations yet. Start one from 'New investigation'.")
        return

    f1, f2, f3 = st.columns([2, 2, 2])
    query = f1.text_input("Search title")
    statuses = f2.multiselect("Status", list(STATUS_LABELS), format_func=status_label)
    severities = f3.multiselect("Severity", [*SEVERITY_LABELS, "none"], format_func=lambda x: severity_label(x) if x != "none" else "none yet")
    shown = filter_investigations(rows, query, statuses, severities)
    waiting = [r for r in rows if r["status"] == "awaiting_approval"]
    if waiting:
        st.warning(f"{len(waiting)} investigation(s) are waiting for your approval.")
    st.caption(f"Showing {len(shown)} of {len(rows)} (newest first, up to 100).")
    if not shown:
        st.info("Nothing matches these filters.")
        return

    table = [
        {"Title": r["title"], "Status": status_label(r["status"]), "Severity": severity_label(r.get("severity")),
         "Confidence": confidence_text(r.get("confidence")), "Started": str(r["created_at"])[:19].replace("T", " ")}
        for r in shown
    ]
    event = st.dataframe(table, hide_index=True, on_select="rerun", selection_mode="single-row")
    selected = event.selection.rows if event and event.selection else []
    if selected:
        chosen = shown[selected[0]]
        if st.button(f"Open: {chosen['title']}", type="primary"):
            go("view", chosen["id"])
    else:
        st.caption("Click a row, then press the Open button.")


# ---------------------------------------------------------------------------- dashboard
def dashboard_page() -> None:
    import pandas as pd

    st.header("Dashboard")
    try:
        stats = client().dashboard_stats()
    except ApiError as exc:
        fail(exc)
        return
    if not stats["total"]:
        st.info("Nothing to show yet. Start an investigation first.")
        return
    if stats["truncated"]:
        st.warning("You have more investigations than the dashboard counts. Only the newest 500 are included.")

    waiting = stats["by_status"].get("awaiting_approval", 0)
    facts([("Investigations", str(stats["total"])), ("Waiting for approval", str(waiting)),
           ("Average confidence (heuristic)", confidence_text(stats["average_confidence"])),
           ("Findings with evidence found", f"{verification_rate(stats)} of {stats['findings_checked']}")])
    st.caption("'Evidence found' means the cited evidence exists in the investigation. It is not accuracy. "
               "Accuracy is measured separately in the evaluation (Step 13).")

    left, right = st.columns(2)
    with left:
        st.subheader("By status")
        st.bar_chart(pd.Series({status_label(k): v for k, v in stats["by_status"].items()}, name="count"))
    with right:
        st.subheader("By severity (heuristic)")
        if stats["by_severity"]:
            st.bar_chart(pd.Series({severity_label(k): v for k, v in stats["by_severity"].items()}, name="count"))
        else:
            st.caption("No severities yet.")

    st.subheader("Investigations started per day (UTC)")
    st.bar_chart(pd.Series(stats["per_day"], name="investigations"))

    st.subheader("Human approvals")
    rows = approval_rows(stats)
    table_or_note(rows, "None yet.")

    st.subheader("Most common ATT&CK techniques (model-picked among real candidates)")
    top = [{"Technique": t["technique_id"], "Name": t["name"], "Investigations": t["count"]} for t in stats["top_techniques"]]
    table_or_note(top, "No mappings yet.")


# ---------------------------------------------------------------------------- approval panel
def approval_panel(detail: dict, approval: dict) -> None:
    info = gate_summary(approval.get("payload"))
    gate = info["gate"]
    st.subheader(f"🛑 {GATE_TITLES.get(gate, 'Approval needed')}")
    st.write(info["question"])

    if gate == "threat_intel_lookup":
        st.warning(
            f"**Destination:** {info['destination']}\n\n**What is sent:** {info['what_is_sent']}\n\n"
            "If you reject, nothing is sent and the investigation continues without threat-intelligence data."
        )
        st.markdown("**Values that WOULD be sent (exactly these, one request each):**")
        st.dataframe(
            [{"Type": x.get("type", ""), "Value": x.get("value", "")} for x in info["indicators"]], hide_index=True
        )
        if info["not_sent"]:
            with st.expander(f"Not sent ({len(info['not_sent'])}) and why"):
                st.dataframe(
                    [{"Value": x.get("value", ""), "Reason": x.get("reason", "")} for x in info["not_sent"]],
                    hide_index=True,
                )
        approve_label = f"Approve: send these {len(info['indicators'])} value(s)"
        reject_label = "Reject: send nothing"
    else:
        facts([("Severity (heuristic)", severity_label(info["severity"])), ("Alert type", info["alert_type"] or "n/a"),
               ("Confidence (heuristic)", confidence_text(info["confidence"]))])
        st.markdown("**Verified findings** (the evidence they cite exists; this does not prove they are true):")
        for f in info["verified_findings"]:
            st.markdown(f"- **{f.get('id', '?')}** {safe_markdown(f.get('claim', ''))}")
        if info["unsupported_claims"]:
            st.markdown("**Dropped as unsupported:**")
            for u in info["unsupported_claims"]:
                st.markdown(f"- {u.get('id', '?')}: {u.get('reason', '')}")
        st.markdown("**Recommended actions** (recommendations only - nothing is executed automatically):")
        for action in info["recommended_actions"]:
            st.markdown(f"- {safe_markdown(action)}")
        with st.expander("Report preview"):
            st.markdown(safe_markdown(info["report_preview"]))
        approve_label, reject_label = "Approve report", "Reject report"

    comment = st.text_area("Comment (optional, saved in the audit trail)", max_chars=1000, key=f"c_{approval['id']}")
    left, right = st.columns(2)
    decision = None
    if left.button(approve_label, type="primary", key=f"a_{approval['id']}"):
        decision = "approve"
    if right.button(reject_label, key=f"r_{approval['id']}"):
        decision = "reject"
    if decision:
        with st.spinner("Recording your decision and resuming the agents..."):
            try:
                client().decide(detail["id"], decision, comment)
            except ApiError as exc:
                fail(exc)
                return
        st.rerun()


# ---------------------------------------------------------------------------- investigation view
def investigation_page() -> None:
    investigation_id = st.session_state.get("investigation_id")
    if not investigation_id:
        st.info("Open an investigation from 'My investigations'.")
        return
    try:
        detail = client().get_investigation(investigation_id)
    except ApiError as exc:
        fail(exc)
        return

    result = detail.get("result") or {}
    st.header(detail["title"])
    facts([("Status", status_label(detail["status"])), ("Severity (heuristic)", severity_label(detail.get("severity"))),
           ("Confidence (heuristic)", confidence_text(detail.get("confidence"))),
           ("Alert type", safe_markdown(result.get("alert_type")) or "n/a")])

    if detail["status"] in ACTIVE_STATUSES:
        st.info(f"The agents are working. This page refreshes every {POLL_SECONDS} seconds. "
                "Results appear when they reach a human approval step or finish.")
        time.sleep(POLL_SECONDS)
        st.rerun()
    if detail["status"] == "failed":
        st.error(f"The investigation failed: {detail.get('error_message') or 'no details recorded'}")

    pending = pending_approval(detail)
    if pending:
        with st.container(border=True):
            approval_panel(detail, pending)

    if detail["status"] == "rejected":
        st.warning("You rejected this report. It is kept for the record but is not approved for release.")

    tabs = st.tabs(["Report", "Findings", "Timeline", "ATT&CK / CVE / Threat intel", "Evidence",
                    "Agent trace", "Approval history"])
    with tabs[0]:
        report = detail.get("report_markdown")
        if not report:
            st.info("No report yet.")
        else:
            if detail["status"] != "completed":
                st.warning("This is a DRAFT. It is not approved for release.")
            st.markdown(safe_markdown(report))
            st.download_button(
                "Download report (.md)" if detail["status"] == "completed" else "Download DRAFT report (.md)",
                data=report, file_name=f"investigation-{detail['id'][:8]}.md", mime="text/markdown",
            )
            st.download_button(
                "Download full record (.json: alert, evidence, findings, trace, approvals)",
                data=evidence_bundle(detail), file_name=f"investigation-{detail['id'][:8]}-record.json",
                mime="application/json",
            )
    with tabs[1]:
        rows = findings_rows(result)
        if rows:
            st.caption("'Evidence found' means the cited evidence exists and any quoted value appears in it. "
                       "It does not prove the claim is true. A human must judge that.")
            st.dataframe(rows, hide_index=True)
        else:
            st.info("No findings yet.")
    with tabs[2]:
        rows = timeline_rows(result)
        if rows:
            st.dataframe(rows, hide_index=True)
        else:
            st.info("No timeline (it is built from an uploaded log file).")
    with tabs[3]:
        st.markdown("**MITRE ATT&CK mappings** (found by search over the real ATT&CK data; the model picked among candidates)")
        rows = attack_rows(result)
        table_or_note(rows, "None.")
        st.markdown("**CVEs from NVD** (CVSS = severity of the flaw, not proof that this system is affected)")
        rows = vulnerability_rows(result)
        table_or_note(rows, "None.")
        st.markdown("**ThreatFox lookups** (no match does not mean safe)")
        if result.get("ti_status") == "declined":
            st.caption("Not performed: you declined the lookup.")
        rows = threat_intel_rows(result)
        table_or_note(rows, "None.")
    with tabs[4]:
        evidence = result.get("evidence", [])
        if not evidence:
            st.info("No evidence yet.")
        for e in evidence:
            with st.expander(f"{e.get('id')} · {e.get('source')} · {e.get('kind')}"):
                st.code(str(e.get("content", ""))[:6000], language=None)
    with tabs[5]:
        plan = result.get("plan") or {}
        if plan.get("objective"):
            st.markdown(f"**Objective (model-made):** {safe_markdown(plan['objective'])}")
        rows = trace_rows(result)
        table_or_note(rows, "No trace yet.")
    with tabs[6]:
        rows = [
            {"Gate": GATE_TITLES.get(a["gate"], a["gate"]), "Decision": a["decision"],
             "Comment": a.get("comment") or "", "Requested": str(a["requested_at"])[:19],
             "Decided": str(a.get("decided_at") or "")[:19]}
            for a in detail.get("approvals", [])
        ]
        table_or_note(rows, "No approvals yet.")

    if st.button("Refresh"):
        st.rerun()


# ---------------------------------------------------------------------------- router
def main() -> None:
    if not st.session_state.get("token"):
        login_screen()
        return
    if not st.session_state.get("user"):  # token but no user record: fetch it (a bad token logs out)
        try:
            st.session_state["user"] = client().me()
        except ApiError as exc:
            fail(exc)
            return
    sidebar()
    page = st.session_state.get("page", "new")
    if page == "history":
        history_page()
    elif page == "dashboard":
        dashboard_page()
    elif page == "view":
        investigation_page()
    else:
        new_investigation_page()


main()
