"""Policy management and dry-run evaluation endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from backend.audit.service import record_audit_event
from backend.auth.dependencies import get_current_user, require_admin
from backend.database import get_db
from backend.models.policy import Policy
from backend.models.user import User
from backend.schemas.policy import (
    PolicyCreateRequest,
    PolicyEvaluateResponse,
    PolicyResponse,
    PolicyUpdateRequest,
)
from backend.security.path_validator import PathValidationError, validate_sandbox_path
from backend.security.policy_engine import evaluate_policy
from backend.security.risk_engine import classify_risk

router = APIRouter(prefix="/policies", tags=["Policies"])


@router.post("", response_model=PolicyResponse, status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: PolicyCreateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Policy:
    """Create a new authorization policy rule (Administrator only)."""
    existing = db.query(Policy).filter(Policy.policy_name == payload.policy_name).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Policy '{payload.policy_name}' already exists.",
        )

    dup_rule = (
        db.query(Policy)
        .filter(
            Policy.role == payload.role,
            Policy.action == payload.action,
            Policy.resource_scope == payload.resource_scope,
        )
        .first()
    )
    if dup_rule is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A policy with the same role, action, and resource_scope already exists.",
        )

    policy = Policy(
        policy_name=payload.policy_name,
        role=payload.role,
        action=payload.action,
        resource_scope=payload.resource_scope,
        risk_level=payload.risk_level,
        decision=payload.decision,
        enabled=payload.enabled,
        description=payload.description,
    )
    db.add(policy)
    db.flush()

    record_audit_event(
        db,
        event_type="POLICY_CREATED",
        actor_id=admin.username,
        action="create_policy",
        decision="PERMIT",
        execution_status="SUCCESS",
        details={
            "policy_id": policy.id,
            "policy_name": policy.policy_name,
            "role": policy.role,
            "target_action": policy.action,
            "policy_decision": policy.decision,
        },
        commit=False,
    )
    db.commit()
    db.refresh(policy)
    return policy


@router.get("", response_model=list[PolicyResponse])
def list_policies(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[Policy]:
    """List all configured policies."""
    return db.query(Policy).order_by(Policy.id.asc()).all()


@router.get("/evaluate", response_model=PolicyEvaluateResponse)
def evaluate_policy_endpoint(
    role: str = Query(..., min_length=2, max_length=60),
    action: str = Query(..., min_length=2, max_length=60),
    resource: str = Query(..., min_length=1, max_length=500),
    allowed_directory: str = Query(default=".", min_length=1, max_length=255),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> PolicyEvaluateResponse:
    """Dry-run evaluation showing how the Policy Engine decides for a given role/action/resource."""
    normalized_action = action.strip().lower()
    path_valid = True
    path_error: str | None = None
    rel_resource = resource
    res_type = "file"

    try:
        validated = validate_sandbox_path(
            resource,
            allowed_directory=allowed_directory,
            expect_file=normalized_action in {"read_file", "move_file", "delete_file"},
            allow_directory=normalized_action == "list_files" or normalized_action not in {"read_file", "move_file", "delete_file"},
            validate_extension=normalized_action in {"read_file", "move_file", "delete_file"},
        )
        rel_resource = validated.relative_path
        res_type = validated.resource_type
    except PathValidationError as exc:
        path_valid = False
        path_error = str(exc)

    risk = classify_risk(
        action=normalized_action,
        path_valid=path_valid,
        path_error=path_error,
        resource_type=res_type,
    )
    evaluation = evaluate_policy(
        db,
        role=role,
        action=normalized_action,
        relative_resource=rel_resource,
        risk_level=risk.risk_level,
        is_security_violation=risk.is_security_violation,
        abac_valid=path_valid,
        abac_error=path_error,
    )
    return PolicyEvaluateResponse(
        role=role,
        action=normalized_action,
        resource=rel_resource,
        risk_level=risk.risk_level,
        decision=evaluation.decision,
        reason=risk.reason if risk.is_security_violation else evaluation.reason,
        matched_policy=evaluation.matched_policy,
        rbac_allowed=evaluation.rbac_allowed,
        abac_allowed=evaluation.abac_allowed,
    )


@router.patch("/{policy_id}", response_model=PolicyResponse)
def update_policy(
    policy_id: int,
    payload: PolicyUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Policy:
    """Enable, disable, or update a policy rule (Administrator only)."""
    policy = db.query(Policy).filter(Policy.id == policy_id).first()
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy with id {policy_id} not found.",
        )

    changes: dict = {}
    for field in ("enabled", "decision", "risk_level", "resource_scope", "description"):
        val = getattr(payload, field)
        if val is not None:
            changes[field] = {"from": getattr(policy, field), "to": val}
            setattr(policy, field, val)

    record_audit_event(
        db,
        event_type="POLICY_UPDATED",
        actor_id=admin.username,
        action="update_policy",
        decision="PERMIT",
        execution_status="SUCCESS",
        details={"policy_id": policy.id, "policy_name": policy.policy_name, "changes": changes},
        commit=False,
    )
    db.commit()
    db.refresh(policy)
    return policy
