# AGENTGATE Deployment Guide

## 1. Architecture Overview
AGENTGATE is a unified FastAPI application serving both the REST API (`/auth`, `/agents`, `/actions`, `/approvals`, `/policies`, `/audit`, `/tools/execute`, `/health`) and the React/Tailwind single-page dashboard (`/`, `/static`) on a single port (`8000`).

---

## 2. Environment Variables
Copy `.env.production.example` to `.env` and configure:
- `APP_ENV=production`
- `DEBUG=false`
- `JWT_SECRET_KEY`: Strong random 32+ char secret (`python -c "import secrets; print(secrets.token_urlsafe(48))"`).
- `DATABASE_URL`: `sqlite:////app/data/agentgate.db` (or a PostgreSQL connection string).
- `OLOSTEP_API_KEY`: Your Olostep API key (kept strictly on the backend).
- `CORS_ALLOWED_ORIGINS`: Comma-separated list of explicit allowed origins (e.g., `https://agentgate.yourdomain.com`).

---

## 3. Docker Deployment (Recommended)
1. Ensure `.env` is configured (never commit `.env` to Git).
2. Build and start the container:
   ```bash
   docker compose up -d --build
   ```
3. Verify health:
   ```bash
   curl http://127.0.0.1:8000/health
   ```
   Expected response: `{"status":"healthy","service":"AGENTGATE"}`.

---

## 4. Cloud Platform Deployment (Render / Railway / Fly.io)
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `uvicorn backend.main:app --host 0.0.0.0 --port $PORT`
- **Health Check Path:** `/health`
- **Persistent Storage:** Mount a persistent volume at `/app/data` if using SQLite (`DATABASE_URL=sqlite:////app/data/agentgate.db`), or provision a managed PostgreSQL database.
- **HTTPS:** Enable platform-managed TLS/HTTPS; never expose unencrypted HTTP in production.

---

## 5. Database Backup & Recovery (SQLite)
- Back up `/app/data/agentgate.db` regularly using SQLite's online backup command:
  ```bash
  sqlite3 /app/data/agentgate.db ".backup '/app/data/agentgate.db.bak'"
  ```
- Seed initial admin/policies if starting from a fresh database:
  ```bash
  python scripts/seed_data.py
  ```
