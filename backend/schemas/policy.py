"""Policy management and evaluation schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
DecisionType = Literal["PERMIT", "DENY", "APPROVAL_REQUIRED"]


class PolicyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_name: str = Field(..., min_length=3, max_length=120)
    role: str = Field(..., min_length=2, max_length=60)
    action: str = Field(..., min_length=2, max_length=60, pattern=r"^[a-z][a-z0-9_*:-]{1,59}$")
    resource_scope: str = Field(default="sandbox:*", min_length=1, max_length=255)
    risk_level: RiskLevel
    decision: DecisionType
    enabled: bool = True
    description: str = Field(default="", max_length=500)


class PolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    decision: DecisionType | None = None
    risk_level: RiskLevel | None = None
    resource_scope: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=500)


class PolicyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    policy_name: str
    role: str
    action: str
    resource_scope: str
    risk_level: str
    decision: str
    enabled: bool
    description: str
    created_at: datetime


class PolicyEvaluateResponse(BaseModel):
    role: str
    action: str
    resource: str
    risk_level: str
    decision: str
    reason: str
    matched_policy: str | None = None
    rbac_allowed: bool
    abac_allowed: bool
