"""Dashboard summary metrics endpoint backed by live SQLite queries."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.approvals.service import expire_stale_approvals
from backend.auth.dependencies import get_current_user
from backend.database import get_db
from backend.models.action_request import ActionRequest
from backend.models.agent import Agent
from backend.models.approval import Approval
from backend.models.policy import Policy
from backend.models.user import User
from backend.schemas.audit import DashboardSummaryResponse

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> DashboardSummaryResponse:
    """Compute real-time gateway summary metrics from the database."""
    expire_stale_approvals(db)

    total_agents = db.query(Agent).count()
    active_agents = db.query(Agent).filter(Agent.status == "ACTIVE").count()
    total_requests = db.query(ActionRequest).count()
    permitted_actions = db.query(ActionRequest).filter(ActionRequest.decision == "PERMIT").count()
    denied_actions = db.query(ActionRequest).filter(ActionRequest.decision == "DENY").count()
    approval_required_actions = (
        db.query(ActionRequest).filter(ActionRequest.decision == "APPROVAL_REQUIRED").count()
    )
    pending_approvals = db.query(Approval).filter(Approval.status == "PENDING").count()
    high_risk_requests = (
        db.query(ActionRequest).filter(ActionRequest.risk_level.in_(["HIGH", "CRITICAL"])).count()
    )
    total_policies = db.query(Policy).count()
    enabled_policies = db.query(Policy).filter(Policy.enabled.is_(True)).count()

    return DashboardSummaryResponse(
        total_agents=total_agents,
        active_agents=active_agents,
        total_requests=total_requests,
        permitted_actions=permitted_actions,
        denied_actions=denied_actions,
        approval_required_actions=approval_required_actions,
        pending_approvals=pending_approvals,
        high_risk_requests=high_risk_requests,
        total_policies=total_policies,
        enabled_policies=enabled_policies,
    )
