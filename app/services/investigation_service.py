import logging
from datetime import datetime, timezone

from langgraph.types import Command
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from pathlib import Path

from app.agents.state import initial_state
from app.config import get_settings
from app.db.models import (
    Approval, ApprovalDecision, Investigation, InvestigationStatus, UploadedFile, User,
)
from app.tools.flow_analysis import analyze_upload_bytes

logger = logging.getLogger(__name__)

GATE_FINAL_REPORT = "final_report"
RUN_CONFIG_LIMIT = 80  # LangGraph step limit per run: protects against runaway loops


class ConflictError(Exception):
    """The requested action is not allowed in the investigation's current state."""


def _config(investigation_id: str) -> dict:
    return {"configurable": {"thread_id": investigation_id}, "recursion_limit": RUN_CONFIG_LIMIT}


def get_owned_upload(db: Session, user: User, upload_id: str) -> UploadedFile | None:
    upload = db.get(UploadedFile, upload_id)
    return upload if upload is not None and upload.user_id == user.id else None


def create_investigation(
    db: Session, user: User, title: str, alert_text: str, upload_id: str | None = None
) -> Investigation:
    investigation = Investigation(
        user_id=user.id,
        upload_id=upload_id,
        title=title.strip(),
        request_text=alert_text,
        status=InvestigationStatus.RUNNING,
    )
    db.add(investigation)
    db.commit()
    return investigation


def _result_json(values: dict) -> dict:
    keys = [
        "plan", "alert_type", "findings", "evidence", "verification", "report", "trace", "approval",
        "log_summary", "detections", "timeline", "attack_mappings", "vulnerabilities", "threat_intel", "ti_status", "ti_skipped", "ti_approval",
    ]
    return {k: values[k] for k in keys if k in values}


def _gate_of(payload) -> str:
    """Each pause says which gate it is (for example threat_intel_lookup); the last one is the final report."""
    return payload.get("gate", GATE_FINAL_REPORT) if isinstance(payload, dict) else GATE_FINAL_REPORT


def _sync_from_graph(db: Session, investigation: Investigation, workflow) -> None:
    """Copy the graph's current state into the database row."""
    config = _config(investigation.id)
    snapshot = workflow.get_state(config)
    values = snapshot.values
    investigation.result = _result_json(values)
    investigation.report_markdown = values.get("report_markdown")
    investigation.severity = values.get("severity")
    investigation.confidence = values.get("verification", {}).get("overall_confidence")

    interrupts = [i for task in snapshot.tasks for i in task.interrupts]
    if snapshot.next and interrupts:
        investigation.status = InvestigationStatus.AWAITING_APPROVAL
        db.add(
            Approval(
                investigation_id=investigation.id,
                gate=_gate_of(interrupts[0].value),
                payload=interrupts[0].value,
                decision=ApprovalDecision.PENDING,
            )
        )
    else:
        investigation.status = values.get("status", InvestigationStatus.FAILED)
    investigation.error_message = None
    db.commit()


def _mark_failed(db: Session, investigation_id: str, exc: Exception) -> None:
    db.rollback()
    investigation = db.get(Investigation, investigation_id)
    if investigation is not None:
        investigation.status = InvestigationStatus.FAILED
        investigation.error_message = f"{type(exc).__name__}: {str(exc)[:500]}"
        db.commit()


def run_investigation(investigation_id: str, workflow, session_factory: sessionmaker) -> None:
    """Runs in the background: executes the agents until they finish or need approval."""
    with session_factory() as db:
        investigation = db.get(Investigation, investigation_id)
        if investigation is None:
            return
        try:
            log_analysis = None
            if investigation.upload_id:
                upload = db.get(UploadedFile, investigation.upload_id)
                if upload is None or not Path(upload.stored_path).is_file():
                    raise FileNotFoundError("The uploaded log file is no longer available.")
                log_analysis = analyze_upload_bytes(
                    Path(upload.stored_path).read_bytes(),
                    upload.original_name,
                    get_settings().max_log_events,
                )
            state = initial_state(
                investigation.id, investigation.title, investigation.request_text, log_analysis
            )
            workflow.invoke(state, _config(investigation.id))
            _sync_from_graph(db, investigation, workflow)
        except Exception as exc:  # noqa: BLE001 - any failure must be recorded, not lost
            logger.exception("Investigation %s failed", investigation_id)
            _mark_failed(db, investigation_id, exc)


def decide(
    db: Session, investigation: Investigation, user: User, decision: str, comment: str, workflow
) -> Investigation:
    """Record the human decision FIRST (audit), then resume the paused workflow."""
    approval = db.scalar(
        select(Approval)
        .where(
            Approval.investigation_id == investigation.id,
            Approval.decision == ApprovalDecision.PENDING,
        )
        .with_for_update()
    )
    if approval is None or investigation.status != InvestigationStatus.AWAITING_APPROVAL:
        raise ConflictError("This investigation is not waiting for approval.")

    approval.decision = (
        ApprovalDecision.APPROVED if decision == "approve" else ApprovalDecision.REJECTED
    )
    approval.decided_by = user.id
    approval.comment = comment.strip()
    approval.decided_at = datetime.now(timezone.utc)
    investigation.status = InvestigationStatus.RUNNING
    db.commit()

    try:
        workflow.invoke(
            Command(resume={"decision": decision, "comment": comment, "decided_by": user.id}),
            _config(investigation.id),
        )
        _sync_from_graph(db, investigation, workflow)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Resuming investigation %s failed", investigation.id)
        _mark_failed(db, investigation.id, exc)
        db.refresh(investigation)
    return investigation
