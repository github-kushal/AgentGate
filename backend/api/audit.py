"""Read-only audit log endpoints (append-only enforcement)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from backend.audit.service import parse_audit_details
from backend.auth.dependencies import get_current_user
from backend.database import get_db
from backend.models.audit_log import AuditLog
from backend.models.user import User
from backend.schemas.audit import AuditLogResponse

router = APIRouter(prefix="/audit", tags=["Audit"])


def to_audit_response(entry: AuditLog) -> AuditLogResponse:
    return AuditLogResponse(
        id=entry.id,
        event_type=entry.event_type,
        actor_id=entry.actor_id,
        request_id=entry.request_id,
        action=entry.action,
        decision=entry.decision,
        execution_status=entry.execution_status,
        details=parse_audit_details(entry.details),
        timestamp=entry.timestamp,
    )


@router.get("", response_model=list[AuditLogResponse])
def list_audit_logs(
    event_type: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[AuditLogResponse]:
    """Query immutable security audit events."""
    query = db.query(AuditLog)
    if event_type:
        query = query.filter(AuditLog.event_type == event_type)
    if decision:
        query = query.filter(AuditLog.decision == decision)
    rows = query.order_by(AuditLog.id.desc()).limit(limit).all()
    return [to_audit_response(r) for r in rows]


@router.get("/{request_id}", response_model=list[AuditLogResponse])
def get_audit_by_request(
    request_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[AuditLogResponse]:
    """Retrieve all audit events associated with a specific request_id."""
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.request_id == request_id)
        .order_by(AuditLog.id.asc())
        .all()
    )
    if not rows:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No audit records found for request '{request_id}'.",
        )
    return [to_audit_response(r) for r in rows]
