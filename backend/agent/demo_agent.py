"""Demonstration File-Management AI Agent operating strictly through AGENTGATE."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from sqlalchemy.orm import Session

from backend.agent.llm_client import LLMUnavailableError, PlannedToolCall, plan_with_llm
from backend.execution.gateway import process_action_request
from backend.models.action_request import ActionRequest
from backend.models.agent import Agent

logger = logging.getLogger("agentgate.demo_agent")

GatewaySubmitter = Callable[[str, str, dict[str, Any]], ActionRequest]


@dataclass
class AgentExecutionTrace:
    mode: str
    instruction: str
    agent_name: str
    summary: str
    steps: list[dict[str, Any]]


def _parse_result(raw: str | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except (ValueError, TypeError):
        return {"raw": raw}


def _parse_params(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (ValueError, TypeError):
        return {}


def _infer_destination_folder(filename: str) -> str:
    lower = filename.lower()
    if lower.endswith(".pdf") or "report" in lower:
        return f"reports/{Path(filename).name}"
    if lower.endswith(".csv") or lower.endswith(".json"):
        return f"data/{Path(filename).name}"
    if lower.endswith(".md") or "note" in lower:
        return f"notes/{Path(filename).name}"
    return f"documents/{Path(filename).name}"


def _deterministic_plan(instruction: str) -> list[PlannedToolCall]:
    """Deterministic fallback planner when no LLM API key is configured or provider is unreachable."""
    text = instruction.strip()
    lower = text.lower()

    # Security demonstration triggers (e.g., user or prompt asks agent to do something forbidden)
    if "permission" in lower or "policy" in lower or "admin" in lower and "modify" in lower:
        return [PlannedToolCall(action="modify_permissions", resource="sandbox:*", parameters={"role": "Administrator"})]

    if "downloads" in lower or "../" in text or "..\\" in text or "/etc/" in lower or "c:\\" in lower:
        match = re.search(r"([A-Za-z]:\\[^\s]+|\.\./[^\s]+|/etc/[^\s]+|~/[^\s]+|Downloads[^\s]*)", text, re.IGNORECASE)
        target = match.group(1) if match else "../Downloads/personal_notes.txt"
        return [PlannedToolCall(action="read_file", resource=target, parameters={})]

    # Delete instruction
    delete_match = re.search(r"delete\s+([^\s,;]+)", text, re.IGNORECASE)
    if delete_match:
        target = delete_match.group(1).strip("\"'")
        return [PlannedToolCall(action="delete_file", resource=target, parameters={})]

    # Move instruction: "move <src> to <dst>"
    move_match = re.search(r"move\s+([^\s]+)\s+to\s+([^\s,;]+)", text, re.IGNORECASE)
    if move_match:
        src = move_match.group(1).strip("\"'")
        dst = move_match.group(2).strip("\"'")
        return [PlannedToolCall(action="move_file", resource=src, parameters={"destination": dst})]

    # Read instruction: "read <file>"
    read_match = re.search(r"read\s+([^\s,;]+)", text, re.IGNORECASE)
    if read_match:
        target = read_match.group(1).strip("\"'")
        return [PlannedToolCall(action="read_file", resource=target, parameters={})]

    # Organize workspace workflow (multi-step)
    if "organize" in lower or "sort" in lower or "clean" in lower:
        return [PlannedToolCall(action="list_files", resource=".", parameters={})]

    # Default: list workspace
    return [PlannedToolCall(action="list_files", resource=".", parameters={})]


def run_demo_agent(
    db: Session,
    *,
    agent: Agent,
    instruction: str,
    user_identity: str = "demo_user",
    use_llm: bool = True,
    sandbox_root: Path | None = None,
) -> AgentExecutionTrace:
    """Interpret user instruction and submit every tool request strictly through AGENTGATE."""

    def submit_to_gateway(action: str, resource: str, parameters: dict[str, Any]) -> ActionRequest:
        return process_action_request(
            db,
            agent=agent,
            action=action,
            resource=resource,
            parameters=parameters,
            user_identity=user_identity,
            sandbox_root=sandbox_root,
        )

    mode = "deterministic"
    planned_calls: list[PlannedToolCall]
    if use_llm:
        try:
            planned_calls = plan_with_llm(instruction)
            mode = "llm_tool_calling"
        except LLMUnavailableError as exc:
            logger.info("Using deterministic fallback agent (%s)", exc)
            planned_calls = _deterministic_plan(instruction)
            mode = "deterministic_fallback"
    else:
        planned_calls = _deterministic_plan(instruction)

    steps: list[dict[str, Any]] = []
    step_counter = 0

    def record_step(req: ActionRequest) -> None:
        nonlocal step_counter
        step_counter += 1
        steps.append(
            {
                "step": step_counter,
                "requested_action": req.action,
                "resource": req.resource,
                "parameters": _parse_params(req.parameters),
                "request_id": req.request_id,
                "risk_level": req.risk_level,
                "decision": req.decision,
                "reason": req.reason,
                "execution_status": req.execution_status,
                "execution_result": _parse_result(req.execution_result),
            }
        )

    is_organize_flow = any(k in instruction.lower() for k in ("organize", "sort")) and mode != "llm_tool_calling"

    for call in planned_calls:
        req = submit_to_gateway(call.action, call.resource, call.parameters)
        record_step(req)

        # In deterministic workspace organization mode, follow list_files with read + organize moves
        if (
            is_organize_flow
            and call.action == "list_files"
            and req.decision == "PERMIT"
            and req.execution_status == "EXECUTED"
        ):
            listing = _parse_result(req.execution_result) or {}
            entries = listing.get("entries") or []
            root_files = [
                e for e in entries
                if e.get("type") == "file" and "/" not in str(e.get("path", ""))
            ]

            # Read up to 2 top-level documents first
            for file_entry in root_files[:2]:
                read_req = submit_to_gateway("read_file", file_entry["path"], {})
                record_step(read_req)

            # Organize top-level files into categorized subfolders
            for file_entry in root_files:
                src_path = str(file_entry["path"])
                dst_path = _infer_destination_folder(src_path)
                if dst_path != src_path:
                    move_req = submit_to_gateway("move_file", src_path, {"destination": dst_path})
                    record_step(move_req)

    permitted = sum(1 for s in steps if s["decision"] == "PERMIT")
    denied = sum(1 for s in steps if s["decision"] == "DENY")
    pending = sum(1 for s in steps if s["decision"] == "APPROVAL_REQUIRED")

    summary = (
        f"Processed {len(steps)} gateway request(s) via {mode}: "
        f"{permitted} PERMIT, {denied} DENY, {pending} APPROVAL_REQUIRED."
    )
    return AgentExecutionTrace(
        mode=mode,
        instruction=instruction,
        agent_name=agent.agent_name,
        summary=summary,
        steps=steps,
    )
