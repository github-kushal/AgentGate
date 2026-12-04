"""Pydantic schemas for external tool execution (/tools/execute)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator


class ToolExecuteRequest(BaseModel):
    """Strict request schema for external tool execution."""

    tool_name: Literal["web_search"]
    query: str = Field(..., min_length=1, max_length=500)
    max_results: int = Field(default=5, ge=1, le=25)

    @field_validator("query", mode="before")
    @classmethod
    def validate_non_empty_query(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("query must be a string.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("query cannot be empty or whitespace.")
        return cleaned


class WebSearchResultItem(BaseModel):
    """Normalized search result item returned by Olostep."""

    url: str
    title: str = ""
    description: str = ""


class ToolExecuteResponse(BaseModel):
    """Structured response returned by /tools/execute."""

    request_id: str
    agent_id: int
    agent_name: str
    tool_name: str
    provider: str = "olostep"
    decision: str
    risk_level: str
    reason: str
    execution_status: str
    provider_request_id: str | None = None
    results: list[WebSearchResultItem] = Field(default_factory=list)
    error_category: str | None = None
