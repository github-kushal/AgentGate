"""Cryptographic hashing, credential generation, and JWT helpers."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
import jwt

from backend.config import get_settings


def _prehash(secret: str) -> bytes:
    """Pre-hash secrets with SHA-256 so bcrypt never silently truncates past 72 bytes."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest().encode("ascii")


_BCRYPT_ROUNDS = int(os.environ.get("AGENTGATE_BCRYPT_ROUNDS", "12"))


def hash_secret(secret: str) -> str:
    """Hash a password or API credential using bcrypt."""
    salt = bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)
    return bcrypt.hashpw(_prehash(secret), salt).decode("utf-8")


def verify_secret(plain_secret: str, hashed_secret: str) -> bool:
    """Verify a plaintext password or API credential against its stored bcrypt hash."""
    if not plain_secret or not hashed_secret:
        return False
    try:
        return bcrypt.checkpw(_prehash(plain_secret), hashed_secret.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def generate_agent_credential(agent_name: str) -> tuple[str, str]:
    """Generate a new plaintext agent API key and its bcrypt hash.

    Format: agk_<agent_name>:<random_token>
    """
    raw_token = secrets.token_urlsafe(32)
    full_key = f"agk_{agent_name}:{raw_token}"
    return full_key, hash_secret(full_key)


def create_access_token(subject: str, role: str, user_id: int) -> tuple[str, int]:
    """Create a signed JWT access token for a human user."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires_delta = timedelta(minutes=settings.jwt_expire_minutes)
    expire = now + expires_delta
    payload: dict[str, Any] = {
        "sub": subject,
        "uid": user_id,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token, int(expires_delta.total_seconds())


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token."""
    settings = get_settings()
    return jwt.decode(
        token,
        settings.jwt_secret_key,
        algorithms=[settings.jwt_algorithm],
        options={"require": ["exp", "sub", "role", "uid"]},
    )


def constant_time_equals(a: str, b: str) -> bool:
    """Constant-time string comparison for hashes and tokens."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
