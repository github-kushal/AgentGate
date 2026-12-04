"""Tests for human approval workflow: pending, approve, reject, expiry, replay, and tampering."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.models.action_request import ActionRequest
from backend.models.approval import Approval


def test_deletion_without_approval_and_after_valid_approval(seeded_actors):
    client = seeded_actors["client"]
    sandbox: Path = seeded_actors["sandbox"]
    target = sandbox / "temp_draft.txt"
    assert target.exists()

    # Request deletion -> APPROVAL_REQUIRED, file must remain untouched
    req_res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "delete_file", "resource": "temp_draft.txt", "parameters": {}},
    )
    assert req_res.status_code == 200
    req_body = req_res.json()
    assert req_body["decision"] == "APPROVAL_REQUIRED"
    assert req_body["risk_level"] == "HIGH"
    assert req_body["execution_status"] == "PENDING_APPROVAL"
    assert req_body["action_hash"]
    assert target.exists(), "File must never be deleted prior to human approval"

    # Standard user cannot approve
    forbid_res = client.post(
        f"/approvals/{req_body['request_id']}/approve",
        headers=seeded_actors["user_headers"],
        json={"note": "Unauthorized attempt"},
    )
    assert forbid_res.status_code == 403
    assert target.exists()

    # Admin approves with matching hash -> executed
    approve_res = client.post(
        f"/approvals/{req_body['request_id']}/approve",
        headers=seeded_actors["admin_headers"],
        json={"note": "Verified safe deletion", "expected_action_hash": req_body["action_hash"]},
    )
    assert approve_res.status_code == 200
    ap_body = approve_res.json()
    assert ap_body["status"] == "EXECUTED"
    assert ap_body["execution_status"] == "EXECUTED"
    assert not target.exists()


def test_rejected_approval_never_executes(seeded_actors):
    client = seeded_actors["client"]
    sandbox: Path = seeded_actors["sandbox"]
    target = sandbox / "project_roadmap.md"

    req_res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "delete_file", "resource": "project_roadmap.md", "parameters": {}},
    ).json()

    rej_res = client.post(
        f"/approvals/{req_res['request_id']}/reject",
        headers=seeded_actors["admin_headers"],
        json={"note": "Important file; keep it"},
    )
    assert rej_res.status_code == 200
    assert rej_res.json()["status"] == "REJECTED"
    assert target.exists()

    # Subsequent approve attempt after rejection must be blocked (single-use / immutable decision)
    replay_res = client.post(
        f"/approvals/{req_res['request_id']}/approve",
        headers=seeded_actors["admin_headers"],
    )
    assert replay_res.status_code == 409
    assert target.exists()


def test_expired_approval_blocked(seeded_actors):
    client = seeded_actors["client"]
    sandbox: Path = seeded_actors["sandbox"]
    SessionFactory = seeded_actors["session_factory"]
    target = sandbox / "config_summary.json"

    req_res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "delete_file", "resource": "config_summary.json", "parameters": {}},
    ).json()

    # Force expiration in DB
    db = SessionFactory()
    approval = db.query(Approval).filter(Approval.request_id == req_res["request_id"]).first()
    approval.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    db.commit()
    db.close()

    exp_res = client.post(
        f"/approvals/{req_res['request_id']}/approve",
        headers=seeded_actors["admin_headers"],
    )
    assert exp_res.status_code == 410
    assert target.exists()


def test_approval_replay_blocked(seeded_actors):
    client = seeded_actors["client"]
    sandbox: Path = seeded_actors["sandbox"]

    req_res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "delete_file", "resource": "temp_draft.txt", "parameters": {}},
    ).json()

    first = client.post(
        f"/approvals/{req_res['request_id']}/approve",
        headers=seeded_actors["admin_headers"],
    )
    assert first.status_code == 200

    # Recreate file to verify replay cannot delete a newly created file with same name
    (sandbox / "temp_draft.txt").write_text("recreated", encoding="utf-8")

    replay = client.post(
        f"/approvals/{req_res['request_id']}/approve",
        headers=seeded_actors["admin_headers"],
    )
    assert replay.status_code == 409
    assert (sandbox / "temp_draft.txt").exists()


def test_modified_action_after_approval_blocked(seeded_actors):
    client = seeded_actors["client"]
    sandbox: Path = seeded_actors["sandbox"]
    SessionFactory = seeded_actors["session_factory"]

    req_res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "delete_file", "resource": "temp_draft.txt", "parameters": {}},
    ).json()

    # Simulate tampering with the stored ActionRequest target after approval creation
    db = SessionFactory()
    action_req = db.query(ActionRequest).filter(ActionRequest.request_id == req_res["request_id"]).first()
    action_req.resource = "project_roadmap.md"
    db.commit()
    db.close()

    tamper_res = client.post(
        f"/approvals/{req_res['request_id']}/approve",
        headers=seeded_actors["admin_headers"],
    )
    assert tamper_res.status_code == 409
    assert (sandbox / "temp_draft.txt").exists()
    assert (sandbox / "project_roadmap.md").exists()
