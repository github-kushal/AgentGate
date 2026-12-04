"""Cryptographic action integrity hashing for human approvals."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any


def compute_action_hash(
    *,
    request_id: str,
    agent_id: int,
    action: str,
    resource: str,
    parameters: dict[str, Any] | str,
) -> str:
    """Compute a deterministic SHA-256 digest binding an approval to exact request parameters."""
    if isinstance(parameters, str):
        try:
            params_obj = json.loads(parameters)
        except (ValueError, TypeError):
            params_obj = {"raw": parameters}
    else:
        params_obj = parameters or {}

    canonical_payload = json.dumps(
        {
            "request_id": request_id,
            "agent_id": agent_id,
            "action": action,
            "resource": resource,
            "parameters": params_obj,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()


def ensure_utc(dt: datetime) -> datetime:
    """Normalize SQLite naive datetimes to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
