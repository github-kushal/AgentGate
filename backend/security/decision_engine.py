"""Decision Engine orchestrating validation, path safety, risk classification, and policy evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.models.agent import Agent
from backend.security.path_validator import PathValidationError, ValidatedPath, validate_sandbox_path
from backend.security.policy_engine import evaluate_policy
from backend.security.risk_engine import classify_risk


@dataclass(frozen=True)
class DecisionResult:
    """Complete deterministic authorization decision for an action request."""

    decision: str  # PERMIT | DENY | APPROVAL_REQUIRED
    risk_level: str  # LOW | MEDIUM | HIGH | CRITICAL
    reason: str
    matched_policy: str | None
    rbac_allowed: bool
    abac_allowed: bool
    normalized_resource: str
    normalized_parameters: dict[str, Any]
    validated_source: ValidatedPath | None = None
    validated_destination: ValidatedPath | None = None


def evaluate_action_request(
    db: Session,
    *,
    agent: Agent,
    action: str,
    resource: str,
    parameters: dict[str, Any] | None = None,
    user_identity: str = "system",
    sandbox_root: Path | None = None,
) -> DecisionResult:
    """Independently evaluate an agent's action request and return PERMIT, DENY, or APPROVAL_REQUIRED."""
    normalized_action = (action or "").strip().lower()
    params = dict(parameters or {})

    # Validate agent & user identity attributes (ABAC)
    abac_valid = True
    abac_error: str | None = None
    if agent.status != "ACTIVE":
        abac_valid = False
        abac_error = f"Agent '{agent.agent_name}' is not ACTIVE."
    elif not user_identity or not user_identity.strip():
        abac_valid = False
        abac_error = "Missing user_identity attribute."

    validated_src: ValidatedPath | None = None
    validated_dst: ValidatedPath | None = None
    path_valid = True
    path_error: str | None = None
    normalized_resource = resource
    normalized_params = dict(params)

    # Validate path(s) only for known file operations; unknown actions fail risk/policy anyway,
    # but still run path check if resource looks malicious.
    try:
        if normalized_action == "web_search":
            normalized_resource = "external:olostep"
        elif normalized_action == "list_files":
            validated_src = validate_sandbox_path(
                resource,
                sandbox_root=sandbox_root,
                allowed_directory=agent.allowed_directory,
                expect_file=False,
                allow_directory=True,
                validate_extension=False,
            )
            normalized_resource = validated_src.relative_path
        elif normalized_action in {"read_file", "delete_file"}:
            validated_src = validate_sandbox_path(
                resource,
                sandbox_root=sandbox_root,
                allowed_directory=agent.allowed_directory,
                expect_file=True,
                allow_directory=False,
                validate_extension=True,
            )
            normalized_resource = validated_src.relative_path
        elif normalized_action == "move_file":
            destination = params.get("destination")
            if not destination or not isinstance(destination, str):
                raise PathValidationError("move_file requires a non-empty string 'destination' parameter.")
            validated_src = validate_sandbox_path(
                resource,
                sandbox_root=sandbox_root,
                allowed_directory=agent.allowed_directory,
                expect_file=True,
                allow_directory=False,
                validate_extension=True,
            )
            validated_dst = validate_sandbox_path(
                destination,
                sandbox_root=sandbox_root,
                allowed_directory=agent.allowed_directory,
                expect_file=True,
                allow_directory=False,
                validate_extension=True,
            )
            normalized_resource = validated_src.relative_path
            normalized_params["destination"] = validated_dst.relative_path
        else:
            # Validate resource path too, so traversal attempts on unknown actions are also flagged
            validated_src = validate_sandbox_path(
                resource,
                sandbox_root=sandbox_root,
                allowed_directory=agent.allowed_directory,
                expect_file=False,
                allow_directory=True,
                validate_extension=False,
            )
            normalized_resource = validated_src.relative_path
    except PathValidationError as exc:
        path_valid = False
        path_error = str(exc)

    risk = classify_risk(
        action=normalized_action,
        path_valid=path_valid,
        path_error=path_error,
        resource_type=validated_src.resource_type if validated_src else "unknown",
    )

    policy_result = evaluate_policy(
        db,
        role=agent.role,
        action=normalized_action,
        relative_resource=normalized_resource,
        risk_level=risk.risk_level,
        is_security_violation=risk.is_security_violation,
        abac_valid=abac_valid and path_valid,
        abac_error=path_error or abac_error,
    )

    reason = risk.reason if risk.is_security_violation else policy_result.reason

    return DecisionResult(
        decision=policy_result.decision,
        risk_level=risk.risk_level,
        reason=reason,
        matched_policy=policy_result.matched_policy,
        rbac_allowed=policy_result.rbac_allowed,
        abac_allowed=policy_result.abac_allowed and path_valid and abac_valid,
        normalized_resource=normalized_resource,
        normalized_parameters=normalized_params,
        validated_source=validated_src,
        validated_destination=validated_dst,
    )
