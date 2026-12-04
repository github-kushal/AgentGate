"""External tool execution endpoint (/tools/execute) gated by AGENTGATE."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.api.rate_limit import enforce_rate_limit
from backend.audit.service import record_audit_event
from backend.auth.dependencies import authenticate_agent
from backend.database import get_db
from backend.models.agent import Agent
from backend.schemas.tool import ToolExecuteRequest, ToolExecuteResponse, WebSearchResultItem
from backend.security.decision_engine import evaluate_action_request
from backend.services.olostep_service import OlostepServiceError, execute_web_search

router = APIRouter(prefix="/tools", tags=["Tools"])


@router.post("/execute", response_model=ToolExecuteResponse, status_code=status.HTTP_200_OK)
def execute_external_tool(
    payload: ToolExecuteRequest,
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
    _: None = Depends(enforce_rate_limit),
) -> ToolExecuteResponse:
    """Authenticate agent, evaluate policy, and execute permitted external tools via Olostep."""
    request_id = str(uuid.uuid4())
    request_summary = f"{payload.tool_name}: query_len={len(payload.query)}, max_results={payload.max_results}"

    decision_result = evaluate_action_request(
        db,
        agent=agent,
        action=payload.tool_name,
        resource="external:olostep",
        parameters={"query": payload.query, "max_results": payload.max_results},
        user_identity=f"agent:{agent.agent_name}",
    )

    record_audit_event(
        db,
        event_type="ACTION_DECISION",
        actor_id=f"agent:{agent.agent_name}",
        request_id=request_id,
        action=payload.tool_name,
        decision=decision_result.decision,
        execution_status="EVALUATED",
        details={
            "agent_id": agent.id,
            "tool_name": payload.tool_name,
            "provider": "olostep",
            "request_summary": request_summary,
            "risk_level": decision_result.risk_level,
            "matched_policy": decision_result.matched_policy,
            "reason": decision_result.reason,
        },
    )

    if decision_result.decision == "DENY":
        record_audit_event(
            db,
            event_type="TOOL_EXECUTION_DENIED",
            actor_id=f"agent:{agent.agent_name}",
            request_id=request_id,
            action=payload.tool_name,
            decision="DENY",
            execution_status="DENIED",
            details={
                "agent_id": agent.id,
                "tool_name": payload.tool_name,
                "provider": "olostep",
                "request_summary": request_summary,
                "reason": decision_result.reason,
            },
        )
        return ToolExecuteResponse(
            request_id=request_id,
            agent_id=agent.id,
            agent_name=agent.agent_name,
            tool_name=payload.tool_name,
            provider="olostep",
            decision="DENY",
            risk_level=decision_result.risk_level,
            reason=decision_result.reason,
            execution_status="DENIED",
        )

    if decision_result.decision == "APPROVAL_REQUIRED":
        return ToolExecuteResponse(
            request_id=request_id,
            agent_id=agent.id,
            agent_name=agent.agent_name,
            tool_name=payload.tool_name,
            provider="olostep",
            decision="APPROVAL_REQUIRED",
            risk_level=decision_result.risk_level,
            reason=decision_result.reason,
            execution_status="PENDING_APPROVAL",
        )

    try:
        provider_data = execute_web_search(query=payload.query, max_results=payload.max_results)
    except OlostepServiceError as exc:
        record_audit_event(
            db,
            event_type="TOOL_EXECUTION_FAILED",
            actor_id=f"agent:{agent.agent_name}",
            request_id=request_id,
            action=payload.tool_name,
            decision="PERMIT",
            execution_status="FAILED",
            details={
                "agent_id": agent.id,
                "tool_name": payload.tool_name,
                "provider": "olostep",
                "request_summary": request_summary,
                "error_category": exc.error_category,
            },
        )
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    provider_request_id = provider_data.get("provider_request_id")
    results = [WebSearchResultItem(**item) for item in provider_data.get("results", [])]

    record_audit_event(
        db,
        event_type="TOOL_EXECUTION",
        actor_id=f"agent:{agent.agent_name}",
        request_id=request_id,
        action=payload.tool_name,
        decision="PERMIT",
        execution_status="EXECUTED",
        details={
            "agent_id": agent.id,
            "tool_name": payload.tool_name,
            "provider": "olostep",
            "provider_request_id": provider_request_id,
            "request_summary": request_summary,
            "result_count": len(results),
        },
    )

    return ToolExecuteResponse(
        request_id=request_id,
        agent_id=agent.id,
        agent_name=agent.agent_name,
        tool_name=payload.tool_name,
        provider="olostep",
        decision="PERMIT",
        risk_level=decision_result.risk_level,
        reason=decision_result.reason,
        execution_status="EXECUTED",
        provider_request_id=provider_request_id,
        results=results,
    )
