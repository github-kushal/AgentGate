"""Action request and execution result schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ActionRequestCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(..., min_length=2, max_length=60, pattern=r"^[a-z][a-z0-9_]{1,59}$")
    resource: str = Field(..., min_length=1, max_length=500)
    parameters: dict[str, Any] = Field(default_factory=dict)
    user_identity: str = Field(default="system", min_length=1, max_length=80)
    idempotency_key: str | None = Field(default=None, min_length=4, max_length=128)


class ActionRequestResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    request_id: str
    agent_id: int
    agent_name: str | None = None
    user_identity: str
    action: str
    resource: str
    parameters: dict[str, Any]
    risk_level: str
    decision: str
    reason: str
    execution_status: str
    execution_result: dict[str, Any] | None = None
    approval_status: str | None = None
    action_hash: str | None = None
    expires_at: datetime | None = None
    created_at: datetime
