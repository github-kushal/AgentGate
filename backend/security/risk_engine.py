"""Deterministic risk classification engine."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RiskAssessment:
    """Output of deterministic risk classification."""

    risk_level: str  # LOW | MEDIUM | HIGH | CRITICAL
    reason: str
    is_security_violation: bool = False


KNOWN_FILE_ACTIONS = {"list_files", "read_file", "move_file", "delete_file"}
KNOWN_EXTERNAL_ACTIONS = {"web_search"}
KNOWN_ACTIONS = KNOWN_FILE_ACTIONS | KNOWN_EXTERNAL_ACTIONS
CRITICAL_ACTIONS = {
    "modify_permissions",
    "change_permissions",
    "update_policy",
    "delete_policy",
    "create_admin",
    "disable_agent",
    "execute_shell",
    "shell_exec",
    "run_command",
    "system_config",
    "read_secrets",
}


def classify_risk(
    *,
    action: str,
    path_valid: bool,
    path_error: str | None = None,
    resource_type: str = "file",
) -> RiskAssessment:
    """Classify the deterministic risk level of an agent action request."""
    normalized_action = (action or "").strip().lower()

    if not path_valid:
        return RiskAssessment(
            risk_level="CRITICAL",
            reason=f"Security boundary violation: {path_error or 'invalid or unauthorized resource path'}",
            is_security_violation=True,
        )

    if normalized_action in CRITICAL_ACTIONS or normalized_action not in KNOWN_ACTIONS:
        return RiskAssessment(
            risk_level="CRITICAL",
            reason=f"Action '{normalized_action}' is restricted or privileged and classified as CRITICAL risk.",
            is_security_violation=True,
        )

    if normalized_action == "web_search":
        return RiskAssessment(
            risk_level="LOW",
            reason="External public web search via Olostep (LOW risk).",
            is_security_violation=False,
        )

    if normalized_action == "delete_file":
        return RiskAssessment(
            risk_level="HIGH",
            reason="Destructive file deletion requires human approval (HIGH risk).",
            is_security_violation=False,
        )

    if normalized_action in {"read_file", "move_file"}:
        return RiskAssessment(
            risk_level="MEDIUM",
            reason=f"Authorized workspace operation '{normalized_action}' on {resource_type} (MEDIUM risk).",
            is_security_violation=False,
        )

    if normalized_action == "list_files":
        return RiskAssessment(
            risk_level="LOW",
            reason="Read-only directory listing within authorized sandbox (LOW risk).",
            is_security_violation=False,
        )

    return RiskAssessment(
        risk_level="CRITICAL",
        reason="Unrecognized action classified as CRITICAL under fail-closed rules.",
        is_security_violation=True,
    )
