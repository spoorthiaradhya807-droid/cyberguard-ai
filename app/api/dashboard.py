"""Dashboard numbers for the signed-in user. Everything is counted from the user's own stored
investigations; nothing is estimated. Other users' data is never read."""
from collections import Counter

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import get_current_user
from app.db.models import Investigation, User
from app.db.session import get_db

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

MAX_ROWS = 500
SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]


class DashboardStats(BaseModel):
    total: int
    by_status: dict[str, int]
    by_severity: dict[str, int]
    per_day: dict[str, int]  # "YYYY-MM-DD" (UTC) -> investigations started
    average_confidence: float | None
    approvals: dict[str, dict[str, int]]  # gate -> decision -> count
    top_techniques: list[dict]  # {technique_id, name, count}
    findings_checked: int
    findings_supported: int
    truncated: bool  # True when the user has more investigations than were counted


def compute_stats(investigations: list[Investigation], truncated: bool = False) -> DashboardStats:
    by_status = Counter(i.status for i in investigations)
    by_severity = Counter(i.severity for i in investigations if i.severity)
    per_day = Counter(i.created_at.strftime("%Y-%m-%d") for i in investigations)
    confidences = [i.confidence for i in investigations if isinstance(i.confidence, (int, float))]

    approvals: dict[str, Counter] = {}
    for inv in investigations:
        for a in inv.approvals:
            approvals.setdefault(a.gate, Counter())[a.decision] += 1

    techniques: dict[str, dict] = {}
    checked = supported = 0
    for inv in investigations:
        result = inv.result or {}
        seen_here: set[str] = set()
        for m in result.get("attack_mappings", []):
            tid = m.get("technique_id")
            if tid and tid not in seen_here:  # count once per investigation
                seen_here.add(tid)
                entry = techniques.setdefault(tid, {"technique_id": tid, "name": m.get("name", ""), "count": 0})
                entry["count"] += 1
        check = result.get("verification") or {}
        checked += int(check.get("checked", 0) or 0)
        supported += len(check.get("supported", []) or [])

    top = sorted(techniques.values(), key=lambda t: (-t["count"], t["technique_id"]))[:10]
    return DashboardStats(
        total=len(investigations),
        by_status=dict(by_status),
        by_severity={s: by_severity[s] for s in SEVERITY_ORDER if by_severity[s]},
        per_day=dict(sorted(per_day.items())),
        average_confidence=round(sum(confidences) / len(confidences), 3) if confidences else None,
        approvals={g: dict(c) for g, c in approvals.items()},
        top_techniques=top,
        findings_checked=checked,
        findings_supported=supported,
        truncated=truncated,
    )


@router.get("/stats", response_model=DashboardStats)
def stats(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> DashboardStats:
    rows = list(
        db.scalars(
            select(Investigation)
            .options(selectinload(Investigation.approvals))
            .where(Investigation.user_id == user.id)
            .order_by(Investigation.created_at.desc())
            .limit(MAX_ROWS + 1)
        )
    )
    return compute_stats(rows[:MAX_ROWS], truncated=len(rows) > MAX_ROWS)
