"""Approval workflow schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str | None = Field(default=None, max_length=500)
    expected_action_hash: str | None = Field(default=None, min_length=64, max_length=64)


class ApprovalResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    request_id: str
    action_hash: str
    requested_by: str
    reviewed_by: int | None
    status: str
    expires_at: datetime
    reviewed_at: datetime | None
    review_note: str | None
    created_at: datetime
    action: str | None = None
    resource: str | None = None
    parameters: dict[str, Any] | None = None
    risk_level: str | None = None
    execution_status: str | None = None
    execution_result: dict[str, Any] | None = None
