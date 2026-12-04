"""Centralized gateway orchestration connecting evaluation, approvals, execution, and audit logs."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.approvals.integrity import compute_action_hash
from backend.audit.service import record_audit_event
from backend.config import get_settings
from backend.execution.file_tools import (
    ToolExecutionError,
    UnauthorizedExecutionError,
    execute_authorized_tool,
    issue_execution_token,
)
from backend.models.action_request import ActionRequest
from backend.models.agent import Agent
from backend.models.approval import Approval
from backend.security.decision_engine import evaluate_action_request


def process_action_request(
    db: Session,
    *,
    agent: Agent,
    action: str,
    resource: str,
    parameters: dict[str, Any] | None = None,
    user_identity: str = "system",
    idempotency_key: str | None = None,
    sandbox_root: Path | None = None,
) -> ActionRequest:
    """Process an agent tool request end-to-end through AGENTGATE."""
    settings = get_settings()
    params = dict(parameters or {})

    # Duplicate-request protection via idempotency_key
    if idempotency_key:
        existing = (
            db.query(ActionRequest)
            .filter(ActionRequest.idempotency_key == idempotency_key)
            .first()
        )
        if existing is not None:
            if existing.agent_id != agent.id or existing.action != action or existing.resource != resource:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Idempotency key already used with different request payload.",
                )
            return existing

    decision_result = evaluate_action_request(
        db,
        agent=agent,
        action=action,
        resource=resource,
        parameters=params,
        user_identity=user_identity,
        sandbox_root=sandbox_root,
    )

    request_id = f"req_{uuid.uuid4().hex[:16]}"
    serialized_params = json.dumps(decision_result.normalized_parameters, sort_keys=True)

    action_req = ActionRequest(
        request_id=request_id,
        agent_id=agent.id,
        user_identity=user_identity,
        action=action.strip().lower(),
        resource=decision_result.normalized_resource,
        parameters=serialized_params,
        risk_level=decision_result.risk_level,
        decision=decision_result.decision,
        reason=decision_result.reason,
        execution_status="PENDING_EVALUATION",
        idempotency_key=idempotency_key,
    )

    try:
        db.add(action_req)
        db.flush()

        if decision_result.decision == "DENY":
            action_req.execution_status = "DENIED"
            record_audit_event(
                db,
                event_type="ACTION_DENIED",
                actor_id=agent.agent_name,
                request_id=request_id,
                action=action_req.action,
                decision="DENY",
                execution_status="DENIED",
                details={
                    "resource": action_req.resource,
                    "risk_level": decision_result.risk_level,
                    "reason": decision_result.reason,
                    "matched_policy": decision_result.matched_policy,
                },
                commit=False,
            )

        elif decision_result.decision == "APPROVAL_REQUIRED":
            action_req.execution_status = "PENDING_APPROVAL"
            action_hash = compute_action_hash(
                request_id=request_id,
                agent_id=agent.id,
                action=action_req.action,
                resource=action_req.resource,
                parameters=decision_result.normalized_parameters,
            )
            expires_at = datetime.now(timezone.utc) + timedelta(seconds=settings.approval_ttl_seconds)
            approval = Approval(
                request_id=request_id,
                action_hash=action_hash,
                requested_by=agent.agent_name,
                status="PENDING",
                expires_at=expires_at,
            )
            db.add(approval)
            record_audit_event(
                db,
                event_type="APPROVAL_REQUIRED",
                actor_id=agent.agent_name,
                request_id=request_id,
                action=action_req.action,
                decision="APPROVAL_REQUIRED",
                execution_status="PENDING_APPROVAL",
                details={
                    "resource": action_req.resource,
                    "parameters": decision_result.normalized_parameters,
                    "risk_level": decision_result.risk_level,
                    "action_hash": action_hash,
                    "expires_at": expires_at.isoformat(),
                },
                commit=False,
            )

        elif decision_result.decision == "PERMIT":
            token = issue_execution_token(
                request_id=request_id,
                agent_id=agent.id,
                action=action_req.action,
                resource=action_req.resource,
                allowed_directory=agent.allowed_directory,
            )
            try:
                tool_output = execute_authorized_tool(
                    auth_token=token,
                    action=action_req.action,
                    resource=action_req.resource,
                    parameters=decision_result.normalized_parameters,
                    sandbox_root=sandbox_root,
                )
                action_req.execution_status = "EXECUTED"
                action_req.execution_result = json.dumps(tool_output)
                event_type = "ACTION_EXECUTED"
            except (ToolExecutionError, UnauthorizedExecutionError) as exc:
                action_req.execution_status = "FAILED"
                action_req.execution_result = json.dumps({"error": str(exc)})
                event_type = "EXECUTION_FAILED"

            record_audit_event(
                db,
                event_type=event_type,
                actor_id=agent.agent_name,
                request_id=request_id,
                action=action_req.action,
                decision="PERMIT",
                execution_status=action_req.execution_status,
                details={
                    "resource": action_req.resource,
                    "risk_level": decision_result.risk_level,
                    "matched_policy": decision_result.matched_policy,
                },
                commit=False,
            )

        else:
            # Fail-closed guard for unexpected decision state
            action_req.decision = "DENY"
            action_req.execution_status = "DENIED"

        db.commit()
        db.refresh(action_req)
        return action_req

    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database failure during fail-closed authorization processing.",
        ) from exc
