"""Agent registration and lifecycle management endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.audit.service import record_audit_event
from backend.auth.dependencies import get_current_user, require_admin
from backend.auth.security import generate_agent_credential
from backend.database import get_db
from backend.models.agent import Agent
from backend.models.user import User
from backend.schemas.agent import (
    AgentCreateRequest,
    AgentCreateResponse,
    AgentResponse,
    AgentStatusUpdateRequest,
)
from backend.security.path_validator import PathValidationError, validate_sandbox_path

router = APIRouter(prefix="/agents", tags=["Agents"])


@router.post("", response_model=AgentCreateResponse, status_code=status.HTTP_201_CREATED)
def create_agent(
    payload: AgentCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AgentCreateResponse:
    """Register a new AI agent owned by the current user and return its API key once."""
    if current_user.role != "Administrator" and payload.role == "Administrator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an Administrator can register an agent with the Administrator role.",
        )

    existing = db.query(Agent).filter(Agent.agent_name == payload.agent_name).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Agent '{payload.agent_name}' already exists.",
        )

    try:
        validated_dir = validate_sandbox_path(
            payload.allowed_directory,
            expect_file=False,
            allow_directory=True,
            validate_extension=False,
        )
    except PathValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid allowed_directory: {exc}",
        ) from exc

    api_key, credential_hash = generate_agent_credential(payload.agent_name)
    agent = Agent(
        agent_name=payload.agent_name,
        agent_type=payload.agent_type,
        credential_hash=credential_hash,
        role=payload.role,
        status="ACTIVE",
        allowed_directory=validated_dir.relative_path,
        owner_id=current_user.id,
    )
    db.add(agent)
    db.flush()

    record_audit_event(
        db,
        event_type="AGENT_CREATED",
        actor_id=current_user.username,
        action="create_agent",
        decision="PERMIT",
        execution_status="SUCCESS",
        details={
            "agent_id": agent.id,
            "agent_name": agent.agent_name,
            "role": agent.role,
            "allowed_directory": agent.allowed_directory,
        },
        commit=False,
    )
    db.commit()
    db.refresh(agent)

    return AgentCreateResponse(
        agent=AgentResponse.model_validate(agent),
        api_key=api_key,
    )


@router.get("", response_model=list[AgentResponse])
def list_agents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[Agent]:
    """List registered agents (Administrators see all; Standard Users see only their own agents)."""
    if current_user.role == "Administrator":
        return db.query(Agent).order_by(Agent.id.asc()).all()
    return db.query(Agent).filter(Agent.owner_id == current_user.id).order_by(Agent.id.asc()).all()


@router.get("/{agent_id}", response_model=AgentResponse)
def get_agent(
    agent_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Agent:
    """Fetch a single agent's metadata."""
    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent with id {agent_id} not found.",
        )
    if current_user.role != "Administrator" and agent.owner_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to view this agent.",
        )
    return agent


@router.patch("/{agent_id}/status", response_model=AgentResponse)
def update_agent_status(
    agent_id: int,
    payload: AgentStatusUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Agent:
    """Enable or disable an agent (Administrator or agent owner)."""
    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent with id {agent_id} not found.",
        )
    if current_user.role != "Administrator" and agent.owner_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to modify this agent.",
        )

    previous_status = agent.status
    agent.status = payload.status
    record_audit_event(
        db,
        event_type="AGENT_STATUS_UPDATED",
        actor_id=current_user.username,
        action="update_agent_status",
        decision="PERMIT",
        execution_status="SUCCESS",
        details={
            "agent_id": agent.id,
            "agent_name": agent.agent_name,
            "previous_status": previous_status,
            "new_status": payload.status,
        },
        commit=False,
    )
    db.commit()
    db.refresh(agent)
    return agent


@router.delete("/{agent_id}", status_code=status.HTTP_200_OK)
def delete_agent(
    agent_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, str]:
    """Delete an agent (Administrator or agent owner)."""
    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent with id {agent_id} not found.",
        )
    if current_user.role != "Administrator" and agent.owner_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to delete this agent.",
        )

    agent_name = agent.agent_name
    db.delete(agent)
    record_audit_event(
        db,
        event_type="AGENT_DELETED",
        actor_id=current_user.username,
        action="delete_agent",
        decision="PERMIT",
        execution_status="SUCCESS",
        details={"agent_id": agent_id, "agent_name": agent_name},
        commit=False,
    )
    db.commit()
    return {"message": f"Agent '{agent_name}' deleted."}
