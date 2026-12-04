"""Human approval endpoints (/approvals/pending, approve, reject)."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Body
from sqlalchemy.orm import Session

from backend.approvals.service import approve_request, expire_stale_approvals, reject_request
from backend.auth.dependencies import get_current_user, require_admin
from backend.database import get_db
from backend.models.approval import Approval
from backend.models.user import User
from backend.schemas.approval import ApprovalDecisionRequest, ApprovalResponse

router = APIRouter(prefix="/approvals", tags=["Approvals"])


def _safe_json(raw: str | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except (ValueError, TypeError):
        return {"raw": raw}


def to_approval_response(approval: Approval) -> ApprovalResponse:
    req = approval.action_request
    return ApprovalResponse(
        id=approval.id,
        request_id=approval.request_id,
        action_hash=approval.action_hash,
        requested_by=approval.requested_by,
        reviewed_by=approval.reviewed_by,
        status=approval.status,
        expires_at=approval.expires_at,
        reviewed_at=approval.reviewed_at,
        review_note=approval.review_note,
        created_at=approval.created_at,
        action=req.action if req else None,
        resource=req.resource if req else None,
        parameters=_safe_json(req.parameters) if req else None,
        risk_level=req.risk_level if req else None,
        execution_status=req.execution_status if req else None,
        execution_result=_safe_json(req.execution_result) if req else None,
    )


@router.get("/pending", response_model=list[ApprovalResponse])
def list_pending_approvals(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[ApprovalResponse]:
    """List pending human approvals after expiring any overdue requests."""
    expire_stale_approvals(db)
    rows = (
        db.query(Approval)
        .filter(Approval.status == "PENDING")
        .order_by(Approval.id.desc())
        .all()
    )
    return [to_approval_response(row) for row in rows]


@router.post("/{request_id}/approve", response_model=ApprovalResponse)
def approve_action(
    request_id: str,
    payload: ApprovalDecisionRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> ApprovalResponse:
    """Approve and execute a pending sensitive action (Administrator only)."""
    body = payload or ApprovalDecisionRequest()
    approval = approve_request(
        db,
        request_id=request_id,
        reviewer=admin,
        note=body.note,
        expected_action_hash=body.expected_action_hash,
    )
    return to_approval_response(approval)


@router.post("/{request_id}/reject", response_model=ApprovalResponse)
def reject_action(
    request_id: str,
    payload: ApprovalDecisionRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> ApprovalResponse:
    """Reject a pending sensitive action (Administrator only)."""
    body = payload or ApprovalDecisionRequest()
    approval = reject_request(
        db,
        request_id=request_id,
        reviewer=admin,
        note=body.note,
    )
    return to_approval_response(approval)
