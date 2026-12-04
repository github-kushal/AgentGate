"""FastAPI authentication dependencies for human users and AI agents."""

from __future__ import annotations

import jwt
from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.audit.service import record_audit_event
from backend.auth.security import decode_access_token, verify_secret
from backend.database import get_db
from backend.models.agent import Agent
from backend.models.user import User


bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate human user via Bearer JWT."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    user = db.query(User).filter(User.id == int(payload["uid"])).first()
    if user is None or user.status != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or does not exist.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def get_optional_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User | None:
    """Optionally authenticate a user when a Bearer token is present."""
    if credentials is None:
        return None
    return get_current_user(credentials=credentials, db=db)


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """Enforce Administrator role for privileged gateway operations."""
    if current_user.role != "Administrator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required for this operation.",
        )
    return current_user


def _extract_agent_name(x_agent_name: str | None, x_agent_key: str | None) -> str | None:
    if x_agent_name and x_agent_name.strip():
        return x_agent_name.strip()
    if x_agent_key and x_agent_key.startswith("agk_") and ":" in x_agent_key:
        prefix, _ = x_agent_key.split(":", 1)
        return prefix[4:]
    return None


def authenticate_agent(
    x_agent_key: str | None = Header(default=None, alias="X-Agent-Key"),
    x_agent_name: str | None = Header(default=None, alias="X-Agent-Name"),
    db: Session = Depends(get_db),
) -> Agent:
    """Authenticate an AI agent using hashed API credentials and enforce ACTIVE status."""
    if not x_agent_key:
        record_audit_event(
            db,
            event_type="AGENT_AUTH_FAILURE",
            actor_id=x_agent_name or "unknown",
            action="authenticate",
            decision="DENY",
            execution_status="REJECTED",
            details={"reason": "Missing X-Agent-Key header"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Agent authentication required (missing X-Agent-Key).",
        )

    agent_name = _extract_agent_name(x_agent_name, x_agent_key)
    if not agent_name:
        record_audit_event(
            db,
            event_type="AGENT_AUTH_FAILURE",
            actor_id="unknown",
            action="authenticate",
            decision="DENY",
            execution_status="REJECTED",
            details={"reason": "Unable to resolve agent identity"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid agent credentials.",
        )

    agent = db.query(Agent).filter(Agent.agent_name == agent_name).first()
    if agent is None or not verify_secret(x_agent_key, agent.credential_hash):
        record_audit_event(
            db,
            event_type="AGENT_AUTH_FAILURE",
            actor_id=agent_name,
            action="authenticate",
            decision="DENY",
            execution_status="REJECTED",
            details={"reason": "Invalid agent name or credential"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid agent credentials.",
        )

    if agent.status != "ACTIVE":
        record_audit_event(
            db,
            event_type="AGENT_DISABLED_BLOCK",
            actor_id=agent.agent_name,
            action="authenticate",
            decision="DENY",
            execution_status="BLOCKED",
            details={"reason": f"Agent status is {agent.status}"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Agent '{agent.agent_name}' is disabled and cannot submit requests.",
        )

    return agent
