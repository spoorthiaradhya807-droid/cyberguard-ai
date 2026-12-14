from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class InvestigationCreate(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    alert_text: str = Field(min_length=10, max_length=20000)
    upload_id: str | None = Field(default=None, max_length=32, description="ID from POST /uploads")


class ApprovalOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    gate: str
    decision: str
    comment: str
    payload: dict | None = None
    requested_at: datetime
    decided_at: datetime | None = None


class InvestigationSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    status: str
    severity: str | None = None
    confidence: float | None = None
    created_at: datetime
    updated_at: datetime


class InvestigationDetail(InvestigationSummary):
    upload_id: str | None = None
    request_text: str
    result: dict | None = None
    report_markdown: str | None = None
    error_message: str | None = None
    approvals: list[ApprovalOut] = []


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    comment: str = Field(default="", max_length=1000)
