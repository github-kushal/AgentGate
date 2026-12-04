# AGENTGATE Security Architecture & Audit

## 1. Security Architecture
AGENTGATE enforces a **Zero Trust** model: AI agents can *request* actions, but only AGENTGATE can *authorize* and *execute* them.

- **Agent Authentication:** Agents authenticate via `X-Agent-Key` (`agk_<name>:<token>`). Keys are pre-hashed with SHA-256 and stored as `bcrypt` hashes. Raw keys are returned once at registration and never stored or logged.
- **Admin/User Authentication:** Human operators authenticate via `POST /auth/login` and receive HS256-signed JWTs (`PyJWT`).
- **Authorization (RBAC + ABAC + Default Deny):** Every request is evaluated by `backend/security/decision_engine.py` and `backend/security/policy_engine.py` before any tool execution.
- **Human Approval Workflow:** High-risk actions (e.g., `delete_file`) require explicit administrator approval bound to a canonical SHA-256 `action_hash` with single-use enforcement and a 300s TTL.
- **External Tool Isolation (Olostep):** `OLOSTEP_API_KEY` is stored exclusively on the backend. Denied requests never trigger external HTTP calls. Web search results are treated as untrusted data.
- **Audit Logging:** `AuditLog` is append-only (SQLAlchemy `before_update` and `before_delete` hooks prevent modification or deletion).

## 2. Known Security Limitations
1. **In-Memory Rate Limiter:** `backend/api/rate_limit.py` uses an in-memory store; in multi-worker deployments, rate limits are per-worker unless backed by Redis.
2. **SQLite Concurrency:** SQLite is suitable for single-instance hackathon/staging deployments; high-concurrency production workloads should migrate to PostgreSQL.
3. **No Token Revocation List:** JWTs remain valid until expiration (`JWT_EXPIRE_MINUTES`).
4. **Admin Bootstrap:** Initial admin credentials should be rotated immediately after seeding.

## 3. Responsible Disclosure
If you discover a security vulnerability, please report it to the project maintainer at `<SECURITY_CONTACT_EMAIL_PLACEHOLDER>`.
