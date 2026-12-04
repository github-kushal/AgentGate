# AGENTGATE — AI Agent Permission & Security Gateway

> **Core Security Principle:** *The AI agent can **REQUEST** an action, but only **AGENTGATE** can **AUTHORIZE** its execution.*

**AGENTGATE** is a centralized, deterministic permission and security gateway positioned between AI agents (local Ollama/Hugging Face models, LangChain, Codex, or custom agents) and executable tools or external APIs. Every tool request is authenticated, validated, risk-classified, evaluated against RBAC/ABAC policies, gated by human approval when high-risk, and logged to an append-only audit trail.

---

## Key Features
- **Agent Identity & Isolation:** Agents authenticate via `X-Agent-Key` (`agk_<name>:<token>`) stored as SHA-256 pre-hashed `bcrypt` digests. Standard users can register and manage their own agents; Administrators oversee all agents.
- **User Authentication & Recovery:** JWT Bearer authentication (`PyJWT`), public `Standard User` sign-up with email, and **Forgot Password** with 6-digit OTP verification over SMTP.
- **Deterministic Policy & Risk Engine:** Combines RBAC, ABAC, Least Privilege, and Default Deny to return `PERMIT`, `DENY`, or `APPROVAL_REQUIRED` across `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL` risk levels.
- **Human-in-the-Loop Approvals:** Sensitive operations (e.g., `delete_file`) pause with a single-use SHA-256 `action_hash` and 300-second TTL until an Administrator approves or rejects.
- **Sandbox Containment:** Enforces strict directory boundaries, blocking path traversal (`../`), absolute paths, and symlink escapes.
- **External Tool Integration (Olostep):** `POST /tools/execute` gates `web_search` requests through the policy engine before calling Olostep (`POST https://api.olostep.com/v1/searches`). Denied requests never reach Olostep.
- **Modern Web Dashboard:** Single-page React + Tailwind CSS dashboard served directly by FastAPI on port `8000`, featuring **Agent Command Log** (all users) and **Immutable Audit Log** (Admin only).
- **Database Flexibility:** Supports **PostgreSQL** (`psycopg`) for staging/production and **SQLite** for zero-config local development.

---

## Quick Start (Local)

1. **Create & activate virtual environment, then install dependencies:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **Configure environment:**
   Copy `.env.example` to `.env` and set your `JWT_SECRET_KEY`, `DATABASE_URL` (SQLite or PostgreSQL), `OLOSTEP_API_KEY`, and optional `SMTP_*` settings.

3. **Run the gateway & dashboard:**
   ```powershell
   python run.py
   ```
   Open **`http://127.0.0.1:8000`** in your browser.

---

## Docker Deployment
```bash
cp .env.production.example .env
# Edit .env with strong secrets and your OLOSTEP_API_KEY
docker compose up -d --build
```
Verify health at `http://127.0.0.1:8000/health`.

---

## Documentation
- [DEPLOYMENT.md](DEPLOYMENT.md) — Docker, cloud platform, and database backup instructions.
- [SECURITY.md](SECURITY.md) — Security architecture, threat model, and known limitations.
- [TESTING.md](TESTING.md) — Automated pytest suite and verification results.
