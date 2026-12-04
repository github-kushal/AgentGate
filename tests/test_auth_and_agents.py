"""Tests for agent/user authentication, disabled agents, RBAC admin checks, and invalid payloads."""

from __future__ import annotations


def test_valid_agent_authentication(seeded_actors):
    client = seeded_actors["client"]
    res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "list_files", "resource": ".", "parameters": {}},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["decision"] == "PERMIT"
    assert body["agent_name"] == "file-agent"


def test_invalid_agent_credentials(seeded_actors):
    client = seeded_actors["client"]

    # Missing header
    res_missing = client.post(
        "/actions/request",
        json={"action": "list_files", "resource": ".", "parameters": {}},
    )
    assert res_missing.status_code == 401

    # Wrong key
    res_wrong = client.post(
        "/actions/request",
        headers={"X-Agent-Key": "agk_file-agent:wrong-secret-token"},
        json={"action": "list_files", "resource": ".", "parameters": {}},
    )
    assert res_wrong.status_code == 401


def test_disabled_agent_requests(seeded_actors):
    client = seeded_actors["client"]
    agent_id = seeded_actors["file_agent_id"]

    disable_res = client.patch(
        f"/agents/{agent_id}/status",
        headers=seeded_actors["admin_headers"],
        json={"status": "DISABLED"},
    )
    assert disable_res.status_code == 200
    assert disable_res.json()["status"] == "DISABLED"

    req_res = client.post(
        "/actions/request",
        headers=seeded_actors["file_agent_headers"],
        json={"action": "list_files", "resource": ".", "parameters": {}},
    )
    assert req_res.status_code == 403


def test_unauthorized_administrator_operations(seeded_actors):
    client = seeded_actors["client"]
    user_headers = seeded_actors["user_headers"]

    # Standard user cannot create agents
    r1 = client.post(
        "/agents",
        headers=user_headers,
        json={"agent_name": "rogue-agent", "role": "Administrator"},
    )
    assert r1.status_code == 403

    # Standard user cannot disable agents
    r2 = client.patch(
        f"/agents/{seeded_actors['file_agent_id']}/status",
        headers=user_headers,
        json={"status": "DISABLED"},
    )
    assert r2.status_code == 403

    # Standard user cannot register another Administrator
    r3 = client.post(
        "/auth/register",
        headers=user_headers,
        json={"username": "rogue_admin", "password": "Password123!", "role": "Administrator"},
    )
    assert r3.status_code == 403

    # Standard user cannot create or modify policies
    r4 = client.patch(
        "/policies/1",
        headers=user_headers,
        json={"enabled": False},
    )
    assert r4.status_code == 403


def test_invalid_request_payloads(seeded_actors):
    client = seeded_actors["client"]
    headers = seeded_actors["file_agent_headers"]

    # Missing resource
    r1 = client.post("/actions/request", headers=headers, json={"action": "list_files"})
    assert r1.status_code == 422

    # Unexpected extra field
    r2 = client.post(
        "/actions/request",
        headers=headers,
        json={"action": "list_files", "resource": ".", "bypass_policy": True},
    )
    assert r2.status_code == 422

    # Invalid parameters type
    r3 = client.post(
        "/actions/request",
        headers=headers,
        json={"action": "list_files", "resource": ".", "parameters": "not-a-dict"},
    )
    assert r3.status_code == 422


def test_agent_api_key_never_exposed_in_list_or_get(seeded_actors):
    client = seeded_actors["client"]
    res = client.get("/agents", headers=seeded_actors["admin_headers"])
    assert res.status_code == 200
    for agent in res.json():
        assert "credential_hash" not in agent
        assert "api_key" not in agent
