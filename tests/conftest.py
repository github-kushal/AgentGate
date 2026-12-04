"""Pytest fixtures providing isolated temporary SQLite databases and sandboxes."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT_RUNTIME", "1")
os.environ.setdefault("AGENTGATE_BCRYPT_ROUNDS", "4")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from backend.api.rate_limit import rate_limiter
from backend.auth.security import generate_agent_credential, hash_secret
from backend.config import get_settings
from backend.database import Base, get_db
from backend.main import app
from backend.models.agent import Agent
from backend.models.user import User
from backend.security.seed import seed_default_policies
from scripts.seed_data import seed_sample_workspace


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Create a fresh SQLite DB and isolated sandbox directory for each test."""
    rate_limiter.reset()
    db_path = tmp_path / "test_agentgate.db"
    sandbox = tmp_path / "sandbox"
    seed_sample_workspace(sandbox)

    monkeypatch.setenv("SANDBOX_ROOT", str(sandbox))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(32))
    monkeypatch.setenv("APPROVAL_TTL_SECONDS", "300")
    monkeypatch.setenv("LLM_API_KEY", "")
    get_settings.cache_clear()

    eng = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(eng, "connect")
    def _fk_pragma(dbapi_connection, _record):
        cur = dbapi_connection.cursor()
        cur.execute("PRAGMA foreign_keys=ON;")
        cur.close()

    TestingSessionLocal = sessionmaker(bind=eng, autocommit=False, autoflush=False, class_=Session)
    Base.metadata.create_all(bind=eng)

    db = TestingSessionLocal()
    seed_default_policies(db)
    db.commit()
    db.close()

    def override_get_db():
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield {
            "client": TestClient(app, raise_server_exceptions=False),
            "session_factory": TestingSessionLocal,
            "sandbox": sandbox,
            "engine": eng,
        }
    finally:
        app.dependency_overrides.clear()
        eng.dispose()
        get_settings.cache_clear()


@pytest.fixture()
def seeded_actors(isolated_env):
    """Create test admin user, standard user, file management agent, and restricted agent."""
    SessionFactory = isolated_env["session_factory"]
    db = SessionFactory()

    admin_pw = "AdminTest!2026"
    user_pw = "UserTest!2026"

    admin = User(username="admin_test", password_hash=hash_secret(admin_pw), role="Administrator", status="ACTIVE")
    std_user = User(username="user_test", password_hash=hash_secret(user_pw), role="Standard User", status="ACTIVE")
    db.add_all([admin, std_user])

    file_key, file_hash = generate_agent_credential("file-agent")
    restricted_key, restricted_hash = generate_agent_credential("restricted-agent")

    file_agent = Agent(
        agent_name="file-agent",
        agent_type="file_management",
        credential_hash=file_hash,
        role="File Management Agent",
        status="ACTIVE",
        allowed_directory=".",
    )
    restricted_agent = Agent(
        agent_name="restricted-agent",
        agent_type="scanner",
        credential_hash=restricted_hash,
        role="Restricted Agent",
        status="ACTIVE",
        allowed_directory="documents",
    )
    db.add_all([file_agent, restricted_agent])
    db.commit()
    db.refresh(admin)
    db.refresh(std_user)
    db.refresh(file_agent)
    db.refresh(restricted_agent)
    db.close()

    client: TestClient = isolated_env["client"]
    admin_tok = client.post("/auth/login", json={"username": "admin_test", "password": admin_pw}).json()["access_token"]
    user_tok = client.post("/auth/login", json={"username": "user_test", "password": user_pw}).json()["access_token"]

    return {
        "client": client,
        "sandbox": isolated_env["sandbox"],
        "session_factory": SessionFactory,
        "admin_headers": {"Authorization": f"Bearer {admin_tok}"},
        "user_headers": {"Authorization": f"Bearer {user_tok}"},
        "file_agent_headers": {"X-Agent-Key": file_key},
        "restricted_agent_headers": {"X-Agent-Key": restricted_key},
        "file_agent_id": file_agent.id,
        "restricted_agent_id": restricted_agent.id,
    }
