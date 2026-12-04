"""Append-only audit logging service."""

from __future__ import annotations

import json
import logging
from typing import Any

from sqlalchemy.orm import Session

from backend.models.audit_log import AuditLog

security_logger = logging.getLogger("agentgate.security")


def record_audit_event(
    db: Session,
    *,
    event_type: str,
    actor_id: str,
    action: str,
    decision: str,
    execution_status: str,
    request_id: str | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = True,
) -> AuditLog:
    """Append an immutable audit event to the database and security log."""
    safe_details = details or {}
    entry = AuditLog(
        event_type=event_type,
        actor_id=actor_id,
        request_id=request_id,
        action=action,
        decision=decision,
        execution_status=execution_status,
        details=json.dumps(safe_details, sort_keys=True, default=str),
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        db.flush()

    security_logger.info(
        "event=%s actor=%s request_id=%s action=%s decision=%s status=%s",
        event_type,
        actor_id,
        request_id or "-",
        action,
        decision,
        execution_status,
    )
    return entry


def parse_audit_details(raw_details: str) -> dict[str, Any]:
    """Safely deserialize JSON details stored in an audit log entry."""
    try:
        parsed = json.loads(raw_details)
        return parsed if isinstance(parsed, dict) else {"raw": raw_details}
    except (ValueError, TypeError):
        return {"raw": raw_details}
