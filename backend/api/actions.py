"""Action request submission and inspection endpoints."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from backend.api.rate_limit import enforce_rate_limit
from backend.auth.dependencies import authenticate_agent, get_current_user
from backend.database import get_db
from backend.execution.gateway import process_action_request
from backend.models.action_request import ActionRequest
from backend.models.agent import Agent
from backend.models.user import User
from backend.schemas.action import ActionRequestCreate, ActionRequestResponse

router = APIRouter(prefix="/actions", tags=["Actions"])


def _safe_json_load(raw: str | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except (ValueError, TypeError):
        return {"raw": raw}


def to_action_response(req: ActionRequest) -> ActionRequestResponse:
    return ActionRequestResponse(
        request_id=req.request_id,
        agent_id=req.agent_id,
        agent_name=req.agent.agent_name if req.agent else None,
        user_identity=req.user_identity,
        action=req.action,
        resource=req.resource,
        parameters=_safe_json_load(req.parameters) or {},
        risk_level=req.risk_level,
        decision=req.decision,
        reason=req.reason,
        execution_status=req.execution_status,
        execution_result=_safe_json_load(req.execution_result),
        approval_status=req.approval.status if req.approval else None,
        action_hash=req.approval.action_hash if req.approval else None,
        expires_at=req.approval.expires_at if req.approval else None,
        created_at=req.created_at,
    )


@router.post("/request", response_model=ActionRequestResponse, status_code=status.HTTP_200_OK)
def submit_action_request(
    payload: ActionRequestCreate,
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
    _: None = Depends(enforce_rate_limit),
) -> ActionRequestResponse:
    """Submit a tool action request as an authenticated AI agent."""
    action_req = process_action_request(
        db,
        agent=agent,
        action=payload.action,
        resource=payload.resource,
        parameters=payload.parameters,
        user_identity=payload.user_identity,
        idempotency_key=payload.idempotency_key,
    )
    return to_action_response(action_req)


@router.get("", response_model=list[ActionRequestResponse])
def list_actions(
    decision: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[ActionRequestResponse]:
    """List submitted action requests for monitoring."""
    query = db.query(ActionRequest)
    if decision:
        query = query.filter(ActionRequest.decision == decision)
    if risk_level:
        query = query.filter(ActionRequest.risk_level == risk_level)
    rows = query.order_by(ActionRequest.id.desc()).limit(limit).all()
    return [to_action_response(r) for r in rows]


@router.get("/{request_id}", response_model=ActionRequestResponse)
def get_action(
    request_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> ActionRequestResponse:
    """Fetch a single action request by request_id."""
    row = db.query(ActionRequest).filter(ActionRequest.request_id == request_id).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Action request '{request_id}' not found.",
        )
    return to_action_response(row)
