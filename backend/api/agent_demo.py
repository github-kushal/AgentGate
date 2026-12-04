"""Endpoint for running the demonstration AI agent through AGENTGATE."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.agent.demo_agent import run_demo_agent
from backend.auth.dependencies import get_current_user
from backend.database import get_db
from backend.models.agent import Agent
from backend.models.user import User
from backend.schemas.demo import DemoPromptRequest, DemoPromptResponse, DemoStepResult

router = APIRouter(prefix="/agent-demo", tags=["Demonstration Agent"])


@router.post("/run", response_model=DemoPromptResponse)
def run_demonstration_agent(
    payload: DemoPromptRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DemoPromptResponse:
    """Run the demonstration agent against a user instruction; every tool call passes through AGENTGATE."""
    if payload.agent_id is not None:
        agent = db.query(Agent).filter(Agent.id == payload.agent_id).first()
    else:
        agent = (
            db.query(Agent)
            .filter(Agent.role == "File Management Agent", Agent.status == "ACTIVE")
            .order_by(Agent.id.asc())
            .first()
        )
        if agent is None:
            agent = db.query(Agent).filter(Agent.status == "ACTIVE").order_by(Agent.id.asc()).first()

    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active registered agent found. Register an agent first.",
        )

    trace = run_demo_agent(
        db,
        agent=agent,
        instruction=payload.instruction,
        user_identity=current_user.username,
        use_llm=payload.use_llm,
    )
    return DemoPromptResponse(
        mode=trace.mode,
        instruction=trace.instruction,
        agent_name=trace.agent_name,
        summary=trace.summary,
        steps=[DemoStepResult(**s) for s in trace.steps],
    )
