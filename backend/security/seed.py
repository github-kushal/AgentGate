"""Database policy seeding helper."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.models.policy import Policy
from backend.security.policy_engine import DEFAULT_POLICIES


def seed_default_policies(db: Session) -> int:
    """Idempotently ensure default authorization policies exist in the database."""
    created = 0
    for item in DEFAULT_POLICIES:
        existing = db.query(Policy).filter(Policy.policy_name == item["policy_name"]).first()
        if existing is None:
            db.add(Policy(**item))
            created += 1
    if created:
        db.commit()
    return created
