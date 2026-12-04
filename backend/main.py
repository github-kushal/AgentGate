"""FastAPI application entrypoint for AGENTGATE."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from backend.api import actions, agent_demo, agents, approvals, audit, auth, dashboard, policies, tools
from backend.config import get_settings
from backend.database import SessionLocal, engine, init_db
from backend.logging_config import configure_logging
from backend.security.seed import seed_default_policies

logger = logging.getLogger("agentgate.api")
STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(log_level="DEBUG" if settings.debug else "INFO")
    settings.sandbox_root.mkdir(parents=True, exist_ok=True)
    init_db()
    db = SessionLocal()
    try:
        seed_default_policies(db)
    finally:
        db.close()
    logger.info("AGENTGATE gateway initialized (sandbox=%s)", settings.sandbox_root)
    yield


app = FastAPI(
    title="AGENTGATE — AI Agent Permission and Security Gateway",
    description=(
        "Centralized security gateway positioned between AI agents and executable tools. "
        "Every action request is authenticated, validated, risk-classified, policy-evaluated, "
        "human-approved when sensitive, executed in a strict sandbox, and immutably audited."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

_settings = get_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=_settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Agent-Key", "X-Agent-Name"],
)


@app.exception_handler(SQLAlchemyError)
async def sqlalchemy_exception_handler(_request: Request, exc: SQLAlchemyError) -> JSONResponse:
    logger.exception("Database error encountered: %s", exc)
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Database service unavailable. Fail-closed policy active."},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled server exception: %s", exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal gateway error. Request denied under fail-closed policy."},
    )


@app.get("/health", tags=["System"])
def health_check() -> dict[str, str]:
    """Verify gateway API and SQLite database health."""
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))
    return {"status": "healthy", "service": "AGENTGATE"}


app.include_router(auth.router)
app.include_router(agents.router)
app.include_router(policies.router)
app.include_router(actions.router)
app.include_router(approvals.router)
app.include_router(audit.router)
app.include_router(dashboard.router)
app.include_router(agent_demo.router)
app.include_router(tools.router)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_dashboard():
        index_file = STATIC_DIR / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        return {"service": "AGENTGATE", "status": "healthy"}
