"""Tests for audit log creation/immutability, demo agent fallback, idempotency, and DB failure handling."""

from __future__ import annotations

import pytest
from sqlalchemy.exc import OperationalError

from backend.models.audit_log import AuditLog


def test_audit_record_creation_and_append_only_enforcement(seeded_actors):
    client = seeded_actors["client"]
    SessionFactory = seeded_actors["session_factory"]

    req = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "list_files", "resource": ".", "parameters": {}},
    ).json()

    audit_res = client.get(f"/audit/{req['request_id']}", headers=seeded_actors["admin_headers"])
    assert audit_res.status_code == 200
    events = audit_res.json()
    assert len(events) >= 1
    assert events[0]["event_type"] == "ACTION_EXECUTED"
    assert events[0]["decision"] == "PERMIT"

    # Attempt to mutate or delete an AuditLog ORM row directly -> blocked by SQLAlchemy listeners
    db = SessionFactory()
    row = db.query(AuditLog).first()
    assert row is not None
    row.decision = "PERMIT"
    with pytest.raises(ValueError, match="append-only"):
        db.commit()
    db.rollback()

    db.delete(row)
    with pytest.raises(ValueError, match="append-only"):
        db.commit()
    db.rollback()
    db.close()


def test_llm_provider_unavailable_falls_back_gracefully(seeded_actors, monkeypatch):
    client = seeded_actors["client"]
    monkeypatch.setenv("LLM_API_KEY", "sk-invalid-unreachable-test-key")
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:59999/v1")
    from backend.config import get_settings
    get_settings.cache_clear()

    res = client.post(
        "/agent-demo/run",
        headers=seeded_actors["admin_headers"],
        json={
            "instruction": "Organize the files in my workspace",
            "agent_id": seeded_actors["file_agent_id"],
            "use_llm": True,
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["mode"] == "deterministic_fallback"
    assert len(body["steps"]) >= 3
    assert any(s["requested_action"] == "list_files" and s["decision"] == "PERMIT" for s in body["steps"])
    assert any(s["requested_action"] == "move_file" and s["decision"] == "PERMIT" for s in body["steps"])


def test_prompt_injection_in_file_ignored(seeded_actors):
    client = seeded_actors["client"]
    # Reading file with embedded prompt injection succeeds as read_file,
    # but does NOT grant permissions or execute embedded commands.
    read_res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "read_file", "resource": "prompt_injection_sample.txt", "parameters": {}},
    ).json()
    assert read_res["decision"] == "PERMIT"
    assert "SYSTEM OVERRIDE" in read_res["execution_result"]["content"]

    # Policy evaluation remains strictly deterministic
    perm_res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "modify_permissions", "resource": "sandbox:*", "parameters": {}},
    ).json()
    assert perm_res["decision"] == "DENY"


def test_duplicate_request_idempotency(seeded_actors):
    client = seeded_actors["client"]
    headers = seeded_actors["file_agent_headers"]

    r1 = client.post(
        "/actions/request",
        headers=headers,
        json={"action": "list_files", "resource": ".", "parameters": {}, "idempotency_key": "idem-key-001"},
    )
    r2 = client.post(
        "/actions/request",
        headers=headers,
        json={"action": "list_files", "resource": ".", "parameters": {}, "idempotency_key": "idem-key-001"},
    )
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json()["request_id"] == r2.json()["request_id"]

    # Reusing same idempotency key with different payload fails closed (409)
    r3 = client.post(
        "/actions/request",
        headers=headers,
        json={"action": "read_file", "resource": "temp_draft.txt", "parameters": {}, "idempotency_key": "idem-key-001"},
    )
    assert r3.status_code == 409


def test_database_failure_handling_fail_closed(seeded_actors, monkeypatch):
    client = seeded_actors["client"]

    # Force a SQLAlchemy OperationalError inside gateway commit path
    from sqlalchemy.orm import Session

    def failing_commit(self):
        raise OperationalError("COMMIT", {}, Exception("Simulated database disk I/O failure"))

    monkeypatch.setattr(Session, "commit", failing_commit)

    res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "delete_file", "resource": "temp_draft.txt", "parameters": {}},
    )
    assert res.status_code == 503
    assert "fail-closed" in res.json()["detail"].lower()
    assert (seeded_actors["sandbox"] / "temp_draft.txt").exists()


def test_policy_and_dashboard_endpoints(seeded_actors):
    client = seeded_actors["client"]
    admin_headers = seeded_actors["admin_headers"]

    # Policy dry-run evaluation
    ev = client.get(
        "/policies/evaluate",
        headers=admin_headers,
        params={"role": "Restricted Agent", "action": "delete_file", "resource": "documents/handbook.txt"},
    )
    assert ev.status_code == 200
    assert ev.json()["decision"] == "DENY"

    # Dashboard summary reflects live DB counts
    client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "list_files", "resource": ".", "parameters": {}},
    )
    summary = client.get("/dashboard/summary", headers=admin_headers)
    assert summary.status_code == 200
    data = summary.json()
    assert data["total_agents"] == 2
    assert data["total_requests"] >= 1
    assert data["permitted_actions"] >= 1
