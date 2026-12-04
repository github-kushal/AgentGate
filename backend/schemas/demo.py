"""Demonstration AI agent API schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DemoPromptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    instruction: str = Field(..., min_length=2, max_length=1000)
    agent_id: int | None = None
    use_llm: bool = True


class DemoStepResult(BaseModel):
    step: int
    requested_action: str
    resource: str
    parameters: dict[str, Any]
    request_id: str
    risk_level: str
    decision: str
    reason: str
    execution_status: str
    execution_result: dict[str, Any] | None = None


class DemoPromptResponse(BaseModel):
    mode: str
    instruction: str
    agent_name: str
    summary: str
    steps: list[DemoStepResult]
