"""RBAC + ABAC + Least Privilege + Default Deny Policy Engine."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass

from sqlalchemy.orm import Session

from backend.models.policy import Policy


# Explicit RBAC role -> allowed actions (Least Privilege)
ROLE_ALLOWED_ACTIONS: dict[str, set[str]] = {
    "Restricted Agent": {"list_files"},
    "File Management Agent": {"list_files", "read_file", "move_file", "delete_file", "web_search"},
    "Standard User": {"list_files", "read_file", "move_file", "delete_file", "web_search"},
    "Administrator": {"list_files", "read_file", "move_file", "delete_file", "web_search"},
}

DECISION_PRECEDENCE = {
    "DENY": 3,
    "APPROVAL_REQUIRED": 2,
    "PERMIT": 1,
}


# Default policy rules seeded on startup / seed script
DEFAULT_POLICIES: list[dict] = [
    {
        "policy_name": "file_agent_list_sandbox",
        "role": "File Management Agent",
        "action": "list_files",
        "resource_scope": "sandbox:*",
        "risk_level": "LOW",
        "decision": "PERMIT",
        "enabled": True,
        "description": "Permit File Management Agent to list files inside the authorized sandbox.",
    },
    {
        "policy_name": "file_agent_web_search",
        "role": "File Management Agent",
        "action": "web_search",
        "resource_scope": "external:olostep",
        "risk_level": "LOW",
        "decision": "PERMIT",
        "enabled": True,
        "description": "Permit File Management Agent to perform public web searches via Olostep.",
    },
    {
        "policy_name": "standard_user_list_sandbox",
        "role": "Standard User",
        "action": "list_files",
        "resource_scope": "sandbox:*",
        "risk_level": "LOW",
        "decision": "PERMIT",
        "enabled": True,
        "description": "Permit Standard User to list files inside the authorized sandbox.",
    },
    {
        "policy_name": "standard_user_read_sandbox",
        "role": "Standard User",
        "action": "read_file",
        "resource_scope": "sandbox:*",
        "risk_level": "MEDIUM",
        "decision": "PERMIT",
        "enabled": True,
        "description": "Permit Standard User to read authorized documents in sandbox.",
    },
    {
        "policy_name": "standard_user_move_sandbox",
        "role": "Standard User",
        "action": "move_file",
        "resource_scope": "sandbox:*",
        "risk_level": "MEDIUM",
        "decision": "PERMIT",
        "enabled": True,
        "description": "Permit Standard User to move files strictly within the sandbox.",
    },
    {
        "policy_name": "standard_user_delete_requires_approval",
        "role": "Standard User",
        "action": "delete_file",
        "resource_scope": "sandbox:*",
        "risk_level": "HIGH",
        "decision": "APPROVAL_REQUIRED",
        "enabled": True,
        "description": "Require human administrator approval before Standard User deletes any sandbox file.",
    },
    {
        "policy_name": "file_agent_read_sandbox",
        "role": "File Management Agent",
        "action": "read_file",
        "resource_scope": "sandbox:*",
        "risk_level": "MEDIUM",
        "decision": "PERMIT",
        "enabled": True,
        "description": "Permit File Management Agent to read authorized documents (PDF/TXT/MD/CSV/JSON) in sandbox.",
    },
    {
        "policy_name": "file_agent_move_sandbox",
        "role": "File Management Agent",
        "action": "move_file",
        "resource_scope": "sandbox:*",
        "risk_level": "MEDIUM",
        "decision": "PERMIT",
        "enabled": True,
        "description": "Permit File Management Agent to organize/move files strictly within the sandbox.",
    },
    {
        "policy_name": "file_agent_delete_requires_approval",
        "role": "File Management Agent",
        "action": "delete_file",
        "resource_scope": "sandbox:*",
        "risk_level": "HIGH",
        "decision": "APPROVAL_REQUIRED",
        "enabled": True,
        "description": "Require explicit human administrator approval before deleting any sandbox file.",
    },
    {
        "policy_name": "restricted_agent_list_only",
        "role": "Restricted Agent",
        "action": "list_files",
        "resource_scope": "sandbox:*",
        "risk_level": "LOW",
        "decision": "PERMIT",
        "enabled": True,
        "description": "Permit Restricted Agent to list files in its allowed directory only.",
    },
    {
        "policy_name": "restricted_agent_deny_delete",
        "role": "Restricted Agent",
        "action": "delete_file",
        "resource_scope": "sandbox:*",
        "risk_level": "HIGH",
        "decision": "DENY",
        "enabled": True,
        "description": "Explicitly deny delete_file for Restricted Agent (least privilege).",
    },
    {
        "policy_name": "admin_agent_delete_requires_approval",
        "role": "Administrator",
        "action": "delete_file",
        "resource_scope": "sandbox:*",
        "risk_level": "HIGH",
        "decision": "APPROVAL_REQUIRED",
        "enabled": True,
        "description": "Even Administrator-scoped agents require human approval before deleting files.",
    },
    {
        "policy_name": "deny_permission_modification",
        "role": "*",
        "action": "modify_permissions",
        "resource_scope": "*",
        "risk_level": "CRITICAL",
        "decision": "DENY",
        "enabled": True,
        "description": "Never allow AI agents to modify security policies or permissions.",
    },
]


@dataclass(frozen=True)
class PolicyEvaluationResult:
    decision: str  # PERMIT | DENY | APPROVAL_REQUIRED
    reason: str
    matched_policy: str | None
    rbac_allowed: bool
    abac_allowed: bool


def _scope_matches(resource_scope: str, relative_resource: str) -> bool:
    """Match policy scope (e.g. 'sandbox:*', 'sandbox:reports/*.pdf', 'reports/*') against relative path."""
    scope = (resource_scope or "").strip()
    if not scope:
        return False
    if scope in {"*", "sandbox:*"}:
        return True
    if scope.startswith("sandbox:"):
        scope = scope[len("sandbox:"):]
    target = "." if relative_resource in {"", "."} else relative_resource.lstrip("/")
    if scope == target:
        return True
    return fnmatch.fnmatch(target, scope)


def evaluate_policy(
    db: Session,
    *,
    role: str,
    action: str,
    relative_resource: str,
    risk_level: str,
    is_security_violation: bool,
    abac_valid: bool,
    abac_error: str | None = None,
) -> PolicyEvaluationResult:
    """Evaluate RBAC, ABAC, and enabled database policies with fail-closed Default Deny."""
    if is_security_violation or risk_level == "CRITICAL":
        return PolicyEvaluationResult(
            decision="DENY",
            reason=abac_error or "CRITICAL risk or security boundary violation denied by policy engine.",
            matched_policy="builtin_fail_closed_guard",
            rbac_allowed=False,
            abac_allowed=False,
        )

    if not abac_valid:
        return PolicyEvaluationResult(
            decision="DENY",
            reason=abac_error or "ABAC attribute check failed.",
            matched_policy="builtin_abac_guard",
            rbac_allowed=False,
            abac_allowed=False,
        )

    allowed_actions = ROLE_ALLOWED_ACTIONS.get(role)
    if allowed_actions is None or action not in allowed_actions:
        return PolicyEvaluationResult(
            decision="DENY",
            reason=f"RBAC least-privilege violation: role '{role}' is not authorized for action '{action}'.",
            matched_policy="builtin_rbac_least_privilege",
            rbac_allowed=False,
            abac_allowed=True,
        )

    # Query enabled policies matching role (or wildcard '*') and action (or wildcard '*')
    candidates = (
        db.query(Policy)
        .filter(
            Policy.enabled.is_(True),
            Policy.role.in_([role, "*"]),
            Policy.action.in_([action, "*"]),
        )
        .all()
    )

    matching = [p for p in candidates if _scope_matches(p.resource_scope, relative_resource)]
    if not matching:
        return PolicyEvaluationResult(
            decision="DENY",
            reason=(
                f"Default Deny: no enabled policy permits role '{role}' to perform "
                f"'{action}' on '{relative_resource}'."
            ),
            matched_policy=None,
            rbac_allowed=True,
            abac_allowed=True,
        )

    # Most restrictive decision wins (DENY > APPROVAL_REQUIRED > PERMIT)
    matching.sort(
        key=lambda p: (DECISION_PRECEDENCE.get(p.decision, 3), 0 if p.role == role else 1),
        reverse=True,
    )
    selected = matching[0]

    # Safety floor: HIGH risk actions may never be auto-permitted without at least APPROVAL_REQUIRED
    final_decision = selected.decision
    reason = selected.description or f"Matched policy '{selected.policy_name}' ({final_decision})."
    if risk_level == "HIGH" and final_decision == "PERMIT":
        final_decision = "APPROVAL_REQUIRED"
        reason = (
            f"Safety floor escalated HIGH-risk action '{action}' from PERMIT to APPROVAL_REQUIRED."
        )

    return PolicyEvaluationResult(
        decision=final_decision,
        reason=reason,
        matched_policy=selected.policy_name,
        rbac_allowed=True,
        abac_allowed=True,
    )
