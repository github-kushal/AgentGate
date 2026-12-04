"""Audit log and dashboard summary schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    actor_id: str
    request_id: str | None
    action: str
    decision: str
    execution_status: str
    details: dict[str, Any]
    timestamp: datetime


class DashboardSummaryResponse(BaseModel):
    total_agents: int
    active_agents: int
    total_requests: int
    permitted_actions: int
    denied_actions: int
    approval_required_actions: int
    pending_approvals: int
    high_risk_requests: int
    total_policies: int
    enabled_policies: int
