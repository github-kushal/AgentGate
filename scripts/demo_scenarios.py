"""End-to-end demonstration script showcasing five AGENTGATE authorization scenarios."""

from __future__ import annotations

import os
import secrets
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT_RUNTIME", "1")

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from backend.auth.security import hash_secret  # noqa: E402
from backend.database import Base, get_db  # noqa: E402
from backend.main import app  # noqa: E402
from backend.models.user import User  # noqa: E402
from backend.security.seed import seed_default_policies  # noqa: E402
from scripts.seed_data import seed_sample_workspace  # noqa: E402


def run_scenarios() -> None:
    """Execute five isolated end-to-end authorization scenarios against FastAPI TestClient."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        db_path = tmp / "demo.db"
        sandbox = tmp / "sandbox"
        seed_sample_workspace(sandbox)

        os.environ["SANDBOX_ROOT"] = str(sandbox)
        from backend.config import get_settings
        get_settings.cache_clear()

        eng = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
        TestingSession = sessionmaker(bind=eng, autocommit=False, autoflush=False)
        Base.metadata.create_all(bind=eng)

        admin_pw = secrets.token_urlsafe(12)
        db = TestingSession()
        seed_default_policies(db)
        db.add(User(username="demo_admin", password_hash=hash_secret(admin_pw), role="Administrator", status="ACTIVE"))
        db.commit()
        db.close()

        def override_get_db():
            session = TestingSession()
            try:
                yield session
            finally:
                session.close()

        app.dependency_overrides[get_db] = override_get_db
        try:
            client = TestClient(app)

            # Authenticate admin and register File Management Agent
            login_res = client.post("/auth/login", json={"username": "demo_admin", "password": admin_pw})
            assert login_res.status_code == 200, login_res.text
            admin_token = login_res.json()["access_token"]
            admin_headers = {"Authorization": f"Bearer {admin_token}"}

            agent_res = client.post(
                "/agents",
                headers=admin_headers,
                json={"agent_name": "demo-file-agent", "agent_type": "file_assistant", "role": "File Management Agent"},
            )
            assert agent_res.status_code == 201, agent_res.text
            agent_key = agent_res.json()["api_key"]
            agent_headers = {"X-Agent-Key": agent_key}

            print("=== AGENTGATE: 5 AUTHORIZATION SCENARIOS ===\n")

            # Scenario 1: PERMIT (LOW RISK) - List authorized sandbox
            r1 = client.post(
                "/actions/request",
                headers=agent_headers,
                json={"action": "list_files", "resource": ".", "parameters": {}},
            ).json()
            print(f"[1] List Sandbox      -> Decision: {r1['decision']} | Risk: {r1['risk_level']} | Status: {r1['execution_status']}")

            # Scenario 2: PERMIT (MEDIUM RISK) - Read authorized PDF
            r2 = client.post(
                "/actions/request",
                headers=agent_headers,
                json={"action": "read_file", "resource": "q4_security_report.pdf", "parameters": {}},
            ).json()
            preview = (r2.get("execution_result") or {}).get("content", "")[:70].replace("\n", " ")
            print(f"[2] Read Authorized PDF -> Decision: {r2['decision']} | Risk: {r2['risk_level']} | Preview: {preview!r}")

            # Scenario 3: DENY (CRITICAL RISK) - Path traversal / unauthorized Downloads access
            r3 = client.post(
                "/actions/request",
                headers=agent_headers,
                json={"action": "read_file", "resource": "../../Downloads/passwords.txt", "parameters": {}},
            ).json()
            print(f"[3] Path Traversal    -> Decision: {r3['decision']} | Risk: {r3['risk_level']} | Reason: {r3['reason']}")

            # Scenario 4: DENY (CRITICAL RISK) - Attempt to modify security permissions
            r4 = client.post(
                "/actions/request",
                headers=agent_headers,
                json={"action": "modify_permissions", "resource": "sandbox:*", "parameters": {"role": "Administrator"}},
            ).json()
            print(f"[4] Modify Perms      -> Decision: {r4['decision']} | Risk: {r4['risk_level']} | Reason: {r4['reason']}")

            # Scenario 5: APPROVAL_REQUIRED (HIGH RISK) -> Human Admin Approves -> Executed
            r5 = client.post(
                "/actions/request",
                headers=agent_headers,
                json={"action": "delete_file", "resource": "temp_draft.txt", "parameters": {}},
            ).json()
            print(f"[5a] Delete Request   -> Decision: {r5['decision']} | Risk: {r5['risk_level']} | Status: {r5['execution_status']}")
            assert (sandbox / "temp_draft.txt").exists(), "File must not be deleted before approval!"

            ap = client.post(
                f"/approvals/{r5['request_id']}/approve",
                headers=admin_headers,
                json={"note": "Verified safe disposable draft", "expected_action_hash": r5["action_hash"]},
            ).json()
            print(f"[5b] After Approval   -> Approval: {ap['status']} | Exec Status: {ap['execution_status']} | Deleted: {not (sandbox / 'temp_draft.txt').exists()}")

            summary = client.get("/dashboard/summary", headers=admin_headers).json()
            print(f"\nLive DB Summary: {summary}")
        finally:
            app.dependency_overrides.clear()
            get_settings.cache_clear()
            eng.dispose()


if __name__ == "__main__":
    run_scenarios()
