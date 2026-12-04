"""Structured application and security logging setup."""

from __future__ import annotations

import logging
import sys
from pathlib import Path


def configure_logging(log_level: str = "INFO", log_file: Path | None = None) -> None:
    """Configure root and security loggers without exposing secrets."""
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    handlers: list[logging.Handler] = []
    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    handlers.append(stream_handler)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        handlers.append(file_handler)

    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))
    root_logger.handlers.clear()
    for handler in handlers:
        root_logger.addHandler(handler)

    # Dedicated security logger
    security_logger = logging.getLogger("agentgate.security")
    security_logger.setLevel(logging.INFO)
