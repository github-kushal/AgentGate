"""Sandbox path validation, traversal blocking, and symlink escape prevention."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from backend.config import get_settings


class PathValidationError(ValueError):
    """Raised when a requested resource path violates sandbox containment."""


@dataclass(frozen=True)
class ValidatedPath:
    """Resolved and sandbox-verified path metadata."""

    relative_path: str
    resolved_path: Path
    resource_type: str  # "directory" or "file"
    extension: str


_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:")
_SUSPICIOUS_NAMES = {".env", "agentgate.db", ".git", "..", "~"}


def _check_raw_path_safety(raw_path: str) -> str:
    if raw_path is None or not isinstance(raw_path, str):
        raise PathValidationError("Resource path must be a non-empty string.")
    cleaned = raw_path.strip()
    if not cleaned:
        raise PathValidationError("Resource path cannot be empty.")
    if "\x00" in cleaned:
        raise PathValidationError("Null bytes are forbidden in resource paths.")

    # Normalize slashes for inspection, reject UNC, drive letters, and POSIX root paths
    normalized_slashes = cleaned.replace("\\", "/")
    if normalized_slashes.startswith("//") or normalized_slashes.startswith("/"):
        raise PathValidationError("Absolute or UNC paths outside the sandbox are forbidden.")
    if _WINDOWS_DRIVE_RE.match(normalized_slashes):
        raise PathValidationError("Drive-qualified paths outside the sandbox are forbidden.")
    if normalized_slashes.startswith("~"):
        raise PathValidationError("Home directory references (~) are forbidden.")

    parts = PurePosixPath(normalized_slashes).parts
    for part in parts:
        if part == "..":
            raise PathValidationError("Path traversal ('..') is strictly forbidden.")
        if part.lower() in {".env", ".git", "agentgate.db"}:
            raise PathValidationError(f"Access to restricted artifact '{part}' is denied.")

    return normalized_slashes


def _ensure_no_symlink_escape(sandbox_real: Path, target_candidate: Path) -> Path:
    """Walk every existing component between sandbox_real and target_candidate to block symlink escapes."""
    # Check sandbox root itself
    if sandbox_real.is_symlink():
        raise PathValidationError("Sandbox root cannot be a symbolic link.")

    rel_parts = target_candidate.relative_to(sandbox_real).parts
    current = sandbox_real
    for part in rel_parts:
        current = current / part
        if current.is_symlink():
            try:
                link_target = Path(os.path.realpath(current))
                link_target.relative_to(sandbox_real)
            except ValueError as exc:
                raise PathValidationError(
                    f"Symbolic-link escape detected at '{current.name}'."
                ) from exc
            # Even internal symlinks that point to non-existent targets outside sandbox are blocked
            raw_link = os.readlink(current)
            if os.path.isabs(raw_link):
                try:
                    Path(os.path.realpath(raw_link)).relative_to(sandbox_real)
                except ValueError as exc:
                    raise PathValidationError(
                        f"Absolute symbolic-link escape detected at '{current.name}'."
                    ) from exc

    resolved = Path(os.path.realpath(target_candidate))
    try:
        resolved.relative_to(sandbox_real)
    except ValueError as exc:
        raise PathValidationError("Resolved path escapes the authorized sandbox directory.") from exc
    return resolved


def validate_sandbox_path(
    raw_path: str,
    *,
    sandbox_root: Path | None = None,
    allowed_directory: str = ".",
    expect_file: bool = False,
    allow_directory: bool = True,
    validate_extension: bool = True,
    allowed_extensions: set[str] | None = None,
) -> ValidatedPath:
    """Validate and resolve a relative path strictly inside the sandbox and agent's allowed_directory."""
    settings = get_settings()
    root = (sandbox_root or settings.sandbox_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    sandbox_real = Path(os.path.realpath(root))

    cleaned = _check_raw_path_safety(raw_path)

    # Allow "." or "sandbox" alias for sandbox root listing
    if cleaned in {".", "./", "sandbox", "sandbox/"}:
        rel_posix = "."
        candidate = sandbox_real
    else:
        if cleaned.startswith("sandbox/"):
            cleaned = cleaned[len("sandbox/"):]
        if not cleaned or cleaned == ".":
            rel_posix = "."
            candidate = sandbox_real
        else:
            candidate = sandbox_real / cleaned
            rel_posix = Path(cleaned).as_posix()

    resolved = _ensure_no_symlink_escape(sandbox_real, candidate)

    # Enforce agent's ABAC allowed_directory boundary
    allowed_dir_clean = (allowed_directory or ".").strip().replace("\\", "/").strip("/")
    if allowed_dir_clean and allowed_dir_clean != ".":
        allowed_dir_clean = _check_raw_path_safety(allowed_dir_clean)
        allowed_real = Path(os.path.realpath(sandbox_real / allowed_dir_clean))
        try:
            allowed_real.relative_to(sandbox_real)
        except ValueError as exc:
            raise PathValidationError("Configured allowed_directory escapes sandbox.") from exc
        try:
            resolved.relative_to(allowed_real)
        except ValueError as exc:
            raise PathValidationError(
                f"Path '{rel_posix}' is outside agent's allowed directory '{allowed_dir_clean}'."
            ) from exc

    # Determine canonical relative path inside sandbox
    if resolved == sandbox_real:
        canonical_rel = "."
    else:
        canonical_rel = resolved.relative_to(sandbox_real).as_posix()

    if resolved.exists() and resolved.is_dir():
        if expect_file and not allow_directory:
            raise PathValidationError(f"Expected a file path, got directory '{canonical_rel}'.")
        return ValidatedPath(
            relative_path=canonical_rel,
            resolved_path=resolved,
            resource_type="directory",
            extension="",
        )

    # File or non-existent target path
    if expect_file and canonical_rel == ".":
        raise PathValidationError("Expected a file path, got sandbox root directory.")

    ext = Path(canonical_rel).suffix.lower()
    if validate_extension and canonical_rel != ".":
        exts = allowed_extensions if allowed_extensions is not None else settings.allowed_extension_set
        if not ext or ext not in exts:
            raise PathValidationError(
                f"File extension '{ext or '<none>'}' is not permitted in sandbox (allowed: {sorted(exts)})."
            )

    resource_type = "directory" if canonical_rel == "." else "file"
    return ValidatedPath(
        relative_path=canonical_rel,
        resolved_path=resolved,
        resource_type=resource_type,
        extension=ext,
    )
