from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload, sessionmaker

from app.api.deps import get_current_user, get_session_factory, get_workflow_dep
from app.db.models import Investigation, User
from app.db.session import get_db
from app.schemas.investigations import (
    ApprovalDecisionRequest,
    InvestigationCreate,
    InvestigationDetail,
    InvestigationSummary,
)
from app.services.investigation_service import (
    ConflictError,
    create_investigation,
    decide,
    get_owned_upload,
    run_investigation,
)

router = APIRouter(prefix="/investigations", tags=["investigations"])


def _owned(db: Session, user: User, investigation_id: str) -> Investigation:
    """Fetch an investigation the user owns. Others get 404, so existence is not leaked."""
    investigation = db.scalar(
        select(Investigation)
        .options(selectinload(Investigation.approvals))
        .where(Investigation.id == investigation_id, Investigation.user_id == user.id)
    )
    if investigation is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return investigation


@router.post("", response_model=InvestigationSummary, status_code=status.HTTP_202_ACCEPTED)
def start_investigation(
    payload: InvestigationCreate,
    background: BackgroundTasks,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    workflow=Depends(get_workflow_dep),
    session_factory: sessionmaker = Depends(get_session_factory),
) -> Investigation:
    if payload.upload_id and get_owned_upload(db, user, payload.upload_id) is None:
        raise HTTPException(status_code=404, detail="Upload not found.")
    investigation = create_investigation(
        db, user, payload.title, payload.alert_text, payload.upload_id
    )
    background.add_task(run_investigation, investigation.id, workflow, session_factory)
    return investigation


@router.get("", response_model=list[InvestigationSummary])
def list_investigations(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> list[Investigation]:
    rows = db.scalars(
        select(Investigation)
        .where(Investigation.user_id == user.id)
        .order_by(Investigation.created_at.desc())
        .limit(100)
    )
    return list(rows)


@router.get("/{investigation_id}", response_model=InvestigationDetail)
def get_investigation(
    investigation_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Investigation:
    return _owned(db, user, investigation_id)


@router.post("/{investigation_id}/approval", response_model=InvestigationDetail)
def submit_approval(
    investigation_id: str,
    payload: ApprovalDecisionRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    workflow=Depends(get_workflow_dep),
) -> Investigation:
    investigation = _owned(db, user, investigation_id)
    try:
        decide(db, investigation, user, payload.decision, payload.comment, workflow)
    except ConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    db.refresh(investigation)
    return investigation
