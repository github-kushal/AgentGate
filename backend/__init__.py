"""AGENTGATE backend package."""

import os

# Use SQLAlchemy pure-Python runtime if compiled Cython .pyd extensions are restricted by host policy.
os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT_RUNTIME", "1")
