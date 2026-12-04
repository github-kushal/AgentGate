"""Tests for Olostep external web_search integration (/tools/execute)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx

from backend.config import get_settings
from backend.models.audit_log import AuditLog


def _mock_olostep_response(status_code: int = 200, json_data: dict | None = None) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.is_success = 200 <= status_code < 300
    resp.json.return_value = json_data or {
        "object": "search",
        "id": "search_olostep_123",
        "result": {
            "links": [
                {
                    "url": "https://example.com/agentgate",
                    "title": "AgentGate Security",
                    "description": "AI Agent Permission Gateway",
                }
            ]
        },
    }
    return resp


def test_valid_agent_web_search_success_and_audit(seeded_actors, monkeypatch):
    monkeypatch.setenv("OLOSTEP_API_KEY", "test-olostep-key-secret")
    get_settings.cache_clear()

    client = seeded_actors["client"]
    with patch("backend.services.olostep_service.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.post.return_value = _mock_olostep_response()

        res = client.post(
            "/tools/execute",
            headers=seeded_actors["file_agent_headers"],
            json={"tool_name": "web_search", "query": "AgentGate AI security", "max_results": 3},
        )

    assert res.status_code == 200
    body = res.json()
    assert body["decision"] == "PERMIT"
    assert body["execution_status"] == "EXECUTED"
    assert body["provider"] == "olostep"
    assert body["provider_request_id"] == "search_olostep_123"
    assert len(body["results"]) == 1
    assert body["results"][0]["url"] == "https://example.com/agentgate"

    # Verify audit log recorded
    SessionFactory = seeded_actors["session_factory"]
    db = SessionFactory()
    logs = db.query(AuditLog).filter(AuditLog.request_id == body["request_id"]).all()
    db.close()
    event_types = {log.event_type for log in logs}
    assert "ACTION_DECISION" in event_types
    assert "TOOL_EXECUTION" in event_types


def test_invalid_agent_key_rejected(seeded_actors):
    client = seeded_actors["client"]
    res = client.post(
        "/tools/execute",
        headers={"X-Agent-Key": "agk_fake:wrongsecret"},
        json={"tool_name": "web_search", "query": "test", "max_results": 2},
    )
    assert res.status_code == 401


def test_inactive_agent_rejected(seeded_actors):
    client = seeded_actors["client"]
    agent_id = seeded_actors["file_agent_id"]
    disable_res = client.patch(
        f"/agents/{agent_id}/status",
        headers=seeded_actors["admin_headers"],
        json={"status": "DISABLED"},
    )
    assert disable_res.status_code == 200

    res = client.post(
        "/tools/execute",
        headers=seeded_actors["file_agent_headers"],
        json={"tool_name": "web_search", "query": "test", "max_results": 2},
    )
    assert res.status_code == 403


def test_agent_without_permission_denied_and_never_calls_olostep(seeded_actors, monkeypatch):
    monkeypatch.setenv("OLOSTEP_API_KEY", "test-olostep-key-secret")
    get_settings.cache_clear()

    client = seeded_actors["client"]
    with patch("backend.services.olostep_service.httpx.Client") as mock_client_cls:
        res = client.post(
            "/tools/execute",
            headers=seeded_actors["restricted_agent_headers"],
            json={"tool_name": "web_search", "query": "test query", "max_results": 2},
        )
        mock_client_cls.assert_not_called()

    assert res.status_code == 200
    body = res.json()
    assert body["decision"] == "DENY"
    assert body["execution_status"] == "DENIED"

    SessionFactory = seeded_actors["session_factory"]
    db = SessionFactory()
    logs = db.query(AuditLog).filter(AuditLog.request_id == body["request_id"]).all()
    db.close()
    event_types = {log.event_type for log in logs}
    assert "ACTION_DECISION" in event_types
    assert "TOOL_EXECUTION_DENIED" in event_types


def test_empty_query_and_excessive_limit_rejected(seeded_actors):
    client = seeded_actors["client"]
    res_empty = client.post(
        "/tools/execute",
        headers=seeded_actors["file_agent_headers"],
        json={"tool_name": "web_search", "query": "   ", "max_results": 2},
    )
    assert res_empty.status_code == 422

    res_limit = client.post(
        "/tools/execute",
        headers=seeded_actors["file_agent_headers"],
        json={"tool_name": "web_search", "query": "valid query", "max_results": 100},
    )
    assert res_limit.status_code == 422


def test_olostep_api_failure_handled_safely(seeded_actors, monkeypatch):
    monkeypatch.setenv("OLOSTEP_API_KEY", "test-olostep-key-secret")
    get_settings.cache_clear()

    client = seeded_actors["client"]
    with patch("backend.services.olostep_service.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.post.side_effect = httpx.TimeoutException("timed out")

        res = client.post(
            "/tools/execute",
            headers=seeded_actors["file_agent_headers"],
            json={"tool_name": "web_search", "query": "timeout test", "max_results": 2},
        )

    assert res.status_code == 504
    assert "test-olostep-key-secret" not in res.text
    assert "timed out" in res.json()["detail"].lower()
