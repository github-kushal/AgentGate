# AGENTGATE Testing Guide

## 1. Test Setup
All automated tests run against an isolated temporary SQLite database and temporary sandbox directory (`tests/conftest.py`). External HTTP calls to Olostep are mocked using `unittest.mock.patch` so no real API credits are consumed.

## 2. Running the Test Suite
```powershell
$env:PYTHONPATH="AgentGate-main"
.\AgentGate-main\.venv\Scripts\python.exe -m pytest AgentGate-main\tests -v
```

## 3. Test Coverage
- `tests/test_approvals.py`: Pending approvals, admin approval/rejection, expiry, replay prevention, and tampering detection.
- `tests/test_auth_and_agents.py`: Agent registration, bcrypt credential verification, disabled agent blocking, role isolation, and key non-exposure.
- `tests/test_resilience_and_audit.py`: Append-only audit logs, LLM fallback, prompt injection immunity, idempotency, and fail-closed DB handling.
- `tests/test_security_and_files.py`: Sandbox containment, path traversal denial, authorized PDF reading, and direct tool blocking.
- `tests/test_tools_olostep.py`: Olostep `web_search` execution, invalid/inactive agent rejection, permission denial (verifying Olostep is never called), input validation, timeout/error handling, and audit logging.

## 4. Latest Results
- **Total:** 31 tests
- **Passed:** 30
- **Skipped:** 1 (`test_symlink_escape_attempt_denied` on Windows without symlink privileges)
- **Failed:** 0
