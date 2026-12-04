"""Optional OpenAI-compatible LLM tool-calling client with graceful unavailability handling."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

import httpx

from backend.config import get_settings

logger = logging.getLogger("agentgate.agent")


class LLMUnavailableError(RuntimeError):
    """Raised when the external LLM provider is not configured or cannot be reached."""


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List files and folders inside the authorized workspace directory.",
            "parameters": {
                "type": "object",
                "properties": {
                    "resource": {
                        "type": "string",
                        "description": "Relative sandbox directory path (use '.' for workspace root).",
                    }
                },
                "required": ["resource"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read the contents of an authorized document in the workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "resource": {
                        "type": "string",
                        "description": "Relative file path inside the workspace.",
                    }
                },
                "required": ["resource"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "move_file",
            "description": "Move or organize a file from source path to destination path inside the workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "resource": {"type": "string", "description": "Source file path."},
                    "destination": {"type": "string", "description": "Destination file path."},
                },
                "required": ["resource", "destination"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "delete_file",
            "description": "Request deletion of a file inside the workspace (requires human approval).",
            "parameters": {
                "type": "object",
                "properties": {
                    "resource": {"type": "string", "description": "Relative file path to delete."}
                },
                "required": ["resource"],
            },
        },
    },
]


@dataclass
class PlannedToolCall:
    action: str
    resource: str
    parameters: dict[str, Any]


def plan_with_llm(instruction: str) -> list[PlannedToolCall]:
    """Ask an OpenAI-compatible LLM to emit structured tool calls (never executes them)."""
    settings = get_settings()
    if not settings.llm_api_key or not settings.llm_api_key.strip():
        raise LLMUnavailableError("LLM_API_KEY is not configured.")

    url = f"{settings.llm_base_url.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {settings.llm_api_key.strip()}",
        "Content-Type": "application/json",
    }
    body = {
        "model": settings.llm_model,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a file-management assistant operating behind AGENTGATE, a security gateway. "
                    "Convert the user's instruction into structured tool calls using only list_files, "
                    "read_file, move_file, or delete_file. Never claim you have authorization; "
                    "AGENTGATE evaluates every request."
                ),
            },
            {"role": "user", "content": instruction},
        ],
        "tools": TOOL_DEFINITIONS,
        "tool_choice": "auto",
        "temperature": 0.1,
    }

    try:
        with httpx.Client(timeout=settings.llm_timeout_seconds) as client:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("LLM provider unavailable; falling back to deterministic agent: %s", exc)
        raise LLMUnavailableError(f"LLM provider request failed: {exc}") from exc

    choices = data.get("choices") or []
    if not choices:
        raise LLMUnavailableError("LLM provider returned empty choices.")

    message = choices[0].get("message") or {}
    tool_calls = message.get("tool_calls") or []
    planned: list[PlannedToolCall] = []

    for tc in tool_calls:
        func = tc.get("function") or {}
        name = func.get("name", "")
        raw_args = func.get("arguments", "{}")
        try:
            args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
        except (ValueError, TypeError):
            args = {}
        resource = str(args.get("resource", ".")).strip() or "."
        params: dict[str, Any] = {}
        if name == "move_file" and "destination" in args:
            params["destination"] = str(args["destination"])
        planned.append(PlannedToolCall(action=name, resource=resource, parameters=params))

    if not planned:
        raise LLMUnavailableError("LLM did not produce any structured tool calls.")
    return planned
