"""Human approval workflow service enforcing single-use, expiry, and action_hash integrity."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.approvals.integrity import compute_action_hash, ensure_utc
from backend.audit.service import record_audit_event
from backend.execution.file_tools import (
    ToolExecutionError,
    UnauthorizedExecutionError,
    execute_authorized_tool,
    issue_execution_token,
)
from backend.models.action_request import ActionRequest
from backend.models.approval import Approval
from backend.models.user import User


def _parse_params(raw: str) -> dict:
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (ValueError, TypeError):
        return {}


def expire_stale_approvals(db: Session, *, commit: bool = True) -> int:
    """Mark any pending approvals past expires_at as EXPIRED."""
    now = datetime.now(timezone.utc)
    pending = db.query(Approval).filter(Approval.status == "PENDING").all()
    expired_count = 0
    for approval in pending:
        if now > ensure_utc(approval.expires_at):
            approval.status = "EXPIRED"
            if approval.action_request and approval.action_request.execution_status == "PENDING_APPROVAL":
                approval.action_request.execution_status = "EXPIRED"
            record_audit_event(
                db,
                event_type="APPROVAL_EXPIRED",
                actor_id="system",
                request_id=approval.request_id,
                action=approval.action_request.action if approval.action_request else "unknown",
                decision="DENY",
                execution_status="EXPIRED",
                details={"reason": "Approval TTL exceeded before administrator review"},
                commit=False,
            )
            expired_count += 1
    if expired_count and commit:
        db.commit()
    return expired_count


def approve_request(
    db: Session,
    *,
    request_id: str,
    reviewer: User,
    note: str | None = None,
    expected_action_hash: str | None = None,
    sandbox_root=None,
) -> Approval:
    """Verify integrity, expiry, and single-use status, approve, and execute the action."""
    if reviewer.role != "Administrator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an authenticated Administrator can approve sensitive actions.",
        )

    approval = db.query(Approval).filter(Approval.request_id == request_id).first()
    if approval is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval record for request '{request_id}' not found.",
        )

    action_req = db.query(ActionRequest).filter(ActionRequest.request_id == request_id).first()
    if action_req is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Associated action request '{request_id}' not found.",
        )

    # Single-use guard
    if approval.status != "PENDING":
        record_audit_event(
            db,
            event_type="APPROVAL_REPLAY_BLOCKED",
            actor_id=reviewer.username,
            request_id=request_id,
            action=action_req.action,
            decision="DENY",
            execution_status="BLOCKED",
            details={"current_approval_status": approval.status},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval cannot be reused; current status is '{approval.status}'.",
        )

    # Expiration guard
    now = datetime.now(timezone.utc)
    if now > ensure_utc(approval.expires_at):
        approval.status = "EXPIRED"
        action_req.execution_status = "EXPIRED"
        record_audit_event(
            db,
            event_type="APPROVAL_EXPIRED",
            actor_id=reviewer.username,
            request_id=request_id,
            action=action_req.action,
            decision="DENY",
            execution_status="EXPIRED",
            details={"expires_at": ensure_utc(approval.expires_at).isoformat()},
            commit=False,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Approval request has expired and cannot be executed.",
        )

    # Integrity verification: ensure action/resource/parameters match stored action_hash
    params_dict = _parse_params(action_req.parameters)
    current_hash = compute_action_hash(
        request_id=action_req.request_id,
        agent_id=action_req.agent_id,
        action=action_req.action,
        resource=action_req.resource,
        parameters=params_dict,
    )
    if current_hash != approval.action_hash or (
        expected_action_hash is not None and expected_action_hash != approval.action_hash
    ):
        approval.status = "REJECTED"
        approval.reviewed_by = reviewer.id
        approval.reviewed_at = now
        approval.review_note = "Automatic rejection: action integrity hash mismatch detected."
        action_req.execution_status = "TAMPER_BLOCKED"
        record_audit_event(
            db,
            event_type="APPROVAL_INTEGRITY_VIOLATION",
            actor_id=reviewer.username,
            request_id=request_id,
            action=action_req.action,
            decision="DENY",
            execution_status="TAMPER_BLOCKED",
            details={
                "stored_hash": approval.action_hash,
                "computed_hash": current_hash,
                "expected_hash": expected_action_hash,
            },
            commit=False,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Action integrity verification failed; request parameters were modified after submission.",
        )

    # Ensure decision is genuinely APPROVAL_REQUIRED and agent is still active
    if action_req.decision != "APPROVAL_REQUIRED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Action decision '{action_req.decision}' does not accept approval execution.",
        )
    if action_req.agent.status != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requesting agent is disabled; cannot execute approved action.",
        )

    # Record human approval and consume single-use approval before executing tool
    approval.status = "APPROVED"
    approval.reviewed_by = reviewer.id
    approval.reviewed_at = now
    approval.review_note = note

    token = issue_execution_token(
        request_id=action_req.request_id,
        agent_id=action_req.agent_id,
        action=action_req.action,
        resource=action_req.resource,
        allowed_directory=action_req.agent.allowed_directory,
    )

    try:
        result = execute_authorized_tool(
            auth_token=token,
            action=action_req.action,
            resource=action_req.resource,
            parameters=params_dict,
            sandbox_root=sandbox_root,
        )
        approval.status = "EXECUTED"
        action_req.execution_status = "EXECUTED"
        action_req.execution_result = json.dumps(result)
        event_type = "APPROVAL_GRANTED_AND_EXECUTED"
    except (ToolExecutionError, UnauthorizedExecutionError) as exc:
        action_req.execution_status = "FAILED"
        action_req.execution_result = json.dumps({"error": str(exc)})
        event_type = "APPROVAL_GRANTED_EXECUTION_FAILED"

    record_audit_event(
        db,
        event_type=event_type,
        actor_id=reviewer.username,
        request_id=request_id,
        action=action_req.action,
        decision="PERMIT",
        execution_status=action_req.execution_status,
        details={
            "action_hash": approval.action_hash,
            "requested_by": approval.requested_by,
            "note": note,
            "resource": action_req.resource,
        },
        commit=False,
    )
    db.commit()
    db.refresh(approval)
    return approval


def reject_request(
    db: Session,
    *,
    request_id: str,
    reviewer: User,
    note: str | None = None,
) -> Approval:
    """Reject a pending approval request so it can never execute."""
    if reviewer.role != "Administrator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an authenticated Administrator can reject approval requests.",
        )

    approval = db.query(Approval).filter(Approval.request_id == request_id).first()
    if approval is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval record for request '{request_id}' not found.",
        )

    if approval.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval cannot be rejected; current status is '{approval.status}'.",
        )

    now = datetime.now(timezone.utc)
    approval.status = "REJECTED"
    approval.reviewed_by = reviewer.id
    approval.reviewed_at = now
    approval.review_note = note or "Rejected by administrator"
    if approval.action_request:
        approval.action_request.execution_status = "REJECTED"

    record_audit_event(
        db,
        event_type="APPROVAL_REJECTED",
        actor_id=reviewer.username,
        request_id=request_id,
        action=approval.action_request.action if approval.action_request else "unknown",
        decision="DENY",
        execution_status="REJECTED",
        details={"action_hash": approval.action_hash, "note": note},
        commit=False,
    )
    db.commit()
    db.refresh(approval)
    return approval
