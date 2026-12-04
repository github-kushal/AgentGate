"""SQLAlchemy engine, session factory, and SQLite initialization."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.config import get_settings


class Base(DeclarativeBase):
    """Declarative base for all AGENTGATE ORM models."""


def _create_engine_for_url(database_url: str):
    connect_args = {}
    if database_url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
    eng = create_engine(
        database_url,
        connect_args=connect_args,
        future=True,
        pool_pre_ping=True,
    )
    if database_url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.close()
    return eng


settings = get_settings()
engine = _create_engine_for_url(settings.database_url)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, class_=Session)


def init_db(target_engine=None) -> None:
    """Create all database tables if they do not exist and apply lightweight column migrations."""
    # Import models so metadata is populated before create_all
    from sqlalchemy import inspect, text
    from backend import models  # noqa: F401

    eng = target_engine or engine
    Base.metadata.create_all(bind=eng)

    inspector = inspect(eng)
    if "users" in inspector.get_table_names():
        cols = {c["name"] for c in inspector.get_columns("users")}
        if "email" not in cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE users ADD COLUMN email VARCHAR(255)"))

    if "agents" in inspector.get_table_names():
        agent_cols = {c["name"] for c in inspector.get_columns("agents")}
        if "owner_id" not in agent_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE agents ADD COLUMN owner_id INTEGER"))


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
