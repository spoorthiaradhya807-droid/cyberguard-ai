from langgraph.types import interrupt

from app.agents.state import InvestigationState, trace_entry, utc_iso


def make_human_approval_node():
    def human_approval(state: InvestigationState) -> dict:
        findings = {f["id"]: f for f in state.get("findings", [])}
        check = state.get("verification", {})
        payload = {
            "gate": "final_report",
            "question": "Approve release of this investigation report and its recommendations?",
            "severity": state.get("severity"),
            "alert_type": state.get("alert_type"),
            "confidence": check.get("overall_confidence"),
            "verified_findings": [findings[i] for i in check.get("supported", []) if i in findings],
            "unsupported_claims": check.get("unsupported", []),
            "recommended_actions": state.get("report", {}).get("recommended_actions", []),
            "report_preview": state.get("report_markdown", ""),
        }
        # Execution STOPS here until a human resumes the workflow.
        decision = interrupt(payload)

        # Fail closed: anything other than an explicit "approve" counts as a rejection.
        data = decision if isinstance(decision, dict) else {}
        approved = data.get("decision") == "approve"
        return {
            "approval": {
                "decision": "approved" if approved else "rejected",
                "comment": str(data.get("comment", ""))[:1000],
                "decided_by": data.get("decided_by"),
                "decided_at": utc_iso(),
            },
            "trace": [
                trace_entry("human_approval", "Analyst approved." if approved else "Analyst rejected.")
            ],
        }

    return human_approval


def make_finalize_node():
    def finalize(state: InvestigationState) -> dict:
        approval = state.get("approval", {})
        approved = approval.get("decision") == "approved"
        markdown = state.get("report_markdown", "")
        if approved:
            markdown = markdown.replace(
                "**Status:** DRAFT - awaiting analyst approval", "**Status:** APPROVED by analyst", 1
            )
        else:
            markdown = markdown.replace(
                "**Status:** DRAFT - awaiting analyst approval",
                "**Status:** REJECTED - not approved for release",
                1,
            )
        markdown += (
            "\n## Analyst decision\n"
            f"- Decision: {approval.get('decision', 'unknown')}\n"
            f"- Decided at: {approval.get('decided_at', '')}\n"
            f"- Comment: {approval.get('comment') or '(none)'}\n"
        )
        return {
            "report_markdown": markdown,
            "status": "completed" if approved else "rejected",
            "trace": [trace_entry("finalize", f"Investigation {'completed' if approved else 'rejected'}.")],
        }

    return finalize
