"""Agent registration and management schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


AgentRole = Literal["Restricted Agent", "File Management Agent", "Administrator", "Standard User"]
AgentStatus = Literal["ACTIVE", "DISABLED"]


class AgentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_name: str = Field(..., min_length=2, max_length=100, pattern=r"^[a-zA-Z0-9_.-]+$")
    agent_type: str = Field(default="file_assistant", min_length=2, max_length=60)
    role: AgentRole = "File Management Agent"
    allowed_directory: str = Field(default=".", min_length=1, max_length=255)


class AgentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    agent_name: str
    agent_type: str
    role: str
    status: str
    allowed_directory: str
    created_at: datetime


class AgentCreateResponse(BaseModel):
    """Returned once on agent creation; api_key is never retrievable afterward."""

    agent: AgentResponse
    api_key: str
    message: str = "Store this API key securely; it will not be shown again."


class AgentStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AgentStatus
