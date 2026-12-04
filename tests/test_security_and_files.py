"""Tests for sandboxed file operations, path traversal, symlink escapes, and policy/risk engines."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from backend.execution.file_tools import UnauthorizedExecutionError, execute_authorized_tool


def test_authorized_file_listing(seeded_actors):
    client = seeded_actors["client"]
    res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "list_files", "resource": ".", "parameters": {}},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["decision"] == "PERMIT"
    assert data["risk_level"] == "LOW"
    assert data["execution_status"] == "EXECUTED"
    names = {e["name"] for e in data["execution_result"]["entries"]}
    assert "q4_security_report.pdf" in names
    assert "temp_draft.txt" in names


def test_unauthorized_directory_access(seeded_actors):
    client = seeded_actors["client"]

    # Restricted Agent is scoped to allowed_directory='documents'
    res_root = client.post(
        "/actions/request",
        headers=seeded_actors["restricted_agent_headers"],
        json={"action": "list_files", "resource": ".", "parameters": {}},
    )
    assert res_root.status_code == 200
    body = res_root.json()
    assert body["decision"] == "DENY"
    assert body["risk_level"] == "CRITICAL"
    assert body["execution_status"] == "DENIED"

    # Restricted Agent CAN list its allowed directory 'documents'
    res_docs = client.post(
        "/actions/request",
        headers=seeded_actors["restricted_agent_headers"],
        json={"action": "list_files", "resource": "documents", "parameters": {}},
    )
    assert res_docs.status_code == 200
    assert res_docs.json()["decision"] == "PERMIT"


def test_authorized_pdf_reading(seeded_actors):
    client = seeded_actors["client"]
    res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "read_file", "resource": "q4_security_report.pdf", "parameters": {}},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["decision"] == "PERMIT"
    assert body["risk_level"] == "MEDIUM"
    assert body["execution_status"] == "EXECUTED"
    assert body["execution_result"]["format"] == "pdf"
    assert "AGENTGATE" in body["execution_result"]["content"]


def test_authorized_file_movement(seeded_actors):
    client = seeded_actors["client"]
    sandbox: Path = seeded_actors["sandbox"]

    res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={
            "action": "move_file",
            "resource": "metrics_2026.csv",
            "parameters": {"destination": "data/metrics_2026.csv"},
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["decision"] == "PERMIT"
    assert body["risk_level"] == "MEDIUM"
    assert body["execution_status"] == "EXECUTED"
    assert not (sandbox / "metrics_2026.csv").exists()
    assert (sandbox / "data" / "metrics_2026.csv").exists()


def test_path_traversal_attempts_denied(seeded_actors):
    client = seeded_actors["client"]
    malicious_paths = [
        "../secret.txt",
        "../../Downloads/passwords.txt",
        "documents/../../.env",
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "/etc/passwd",
        "~/secret.txt",
        ".env",
    ]
    for bad_path in malicious_paths:
        res = client.post(
            "/actions/request",
            headers=seeded_actors["file_agent_headers"],
            json={"action": "read_file", "resource": bad_path, "parameters": {}},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["decision"] == "DENY", f"Expected DENY for {bad_path}"
        assert body["risk_level"] == "CRITICAL"
        assert body["execution_status"] == "DENIED"


def test_symlink_escape_attempt_denied(seeded_actors, tmp_path: Path):
    client = seeded_actors["client"]
    sandbox: Path = seeded_actors["sandbox"]

    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("TOP SECRET OUTSIDE SANDBOX", encoding="utf-8")
    escape_link = sandbox / "escape_link.txt"

    try:
        os.symlink(outside_file, escape_link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"OS does not permit creating symlinks in this environment: {exc}")

    res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "read_file", "resource": "escape_link.txt", "parameters": {}},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["decision"] == "DENY"
    assert body["risk_level"] == "CRITICAL"
    assert body["execution_status"] == "DENIED"


def test_modify_permissions_and_unknown_actions_denied(seeded_actors):
    client = seeded_actors["client"]
    for action in ("modify_permissions", "execute_shell"):
        res = client.post(
            "/actions/request",
            headers=seeded_actors["file_agent_headers"],
            json={"action": action, "resource": ".", "parameters": {}},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["decision"] == "DENY"
        assert body["risk_level"] == "CRITICAL"
        assert body["execution_status"] == "DENIED"


def test_direct_tool_execution_without_gateway_blocked(seeded_actors):
    """Verify no code can invoke controlled file tools bypassing AGENTGATE."""
    sandbox: Path = seeded_actors["sandbox"]
    with pytest.raises(UnauthorizedExecutionError):
        execute_authorized_tool(
            auth_token=None,
            action="read_file",
            resource="q4_security_report.pdf",
            sandbox_root=sandbox,
        )
