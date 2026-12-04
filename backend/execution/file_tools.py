"""Controlled, sandboxed file-management tools requiring AGENTGATE authorization."""

from __future__ import annotations

import hmac
import hashlib
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pypdf import PdfReader

from backend.config import get_settings
from backend.security.path_validator import PathValidationError, validate_sandbox_path


# Process-ephemeral secret ensuring tool functions cannot be forged outside the gateway
_EXECUTION_HMAC_KEY = secrets.token_bytes(32)


class UnauthorizedExecutionError(PermissionError):
    """Raised when tool execution is attempted without valid AGENTGATE authorization."""


class ToolExecutionError(RuntimeError):
    """Raised when a controlled tool operation fails during execution."""


@dataclass(frozen=True)
class GatewayAuthorizationToken:
    """Single-use capability token issued exclusively by AGENTGATE after authorization."""

    request_id: str
    agent_id: int
    action: str
    resource: str
    allowed_directory: str
    signature: str


def issue_execution_token(
    *,
    request_id: str,
    agent_id: int,
    action: str,
    resource: str,
    allowed_directory: str,
) -> GatewayAuthorizationToken:
    """Mint an HMAC-bound authorization token inside the gateway."""
    payload = f"{request_id}|{agent_id}|{action}|{resource}|{allowed_directory}".encode("utf-8")
    sig = hmac.new(_EXECUTION_HMAC_KEY, payload, hashlib.sha256).hexdigest()
    return GatewayAuthorizationToken(
        request_id=request_id,
        agent_id=agent_id,
        action=action,
        resource=resource,
        allowed_directory=allowed_directory,
        signature=sig,
    )


def _verify_execution_token(token: GatewayAuthorizationToken | None, action: str, resource: str) -> None:
    if token is None or not isinstance(token, GatewayAuthorizationToken):
        raise UnauthorizedExecutionError(
            "Direct tool execution is forbidden. All actions must be authorized by AGENTGATE."
        )
    if token.action != action or token.resource != resource:
        raise UnauthorizedExecutionError("Execution token does not match requested action or resource.")
    payload = (
        f"{token.request_id}|{token.agent_id}|{token.action}|{token.resource}|{token.allowed_directory}"
    ).encode("utf-8")
    expected = hmac.new(_EXECUTION_HMAC_KEY, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, token.signature):
        raise UnauthorizedExecutionError("Invalid AGENTGATE execution signature.")


def execute_authorized_tool(
    *,
    auth_token: GatewayAuthorizationToken | None,
    action: str,
    resource: str,
    parameters: dict[str, Any] | None = None,
    sandbox_root: Path | None = None,
) -> dict[str, Any]:
    """Execute one of the predefined sandboxed file tools after verifying gateway authorization."""
    _verify_execution_token(auth_token, action, resource)
    assert auth_token is not None

    settings = get_settings()
    params = parameters or {}
    root = (sandbox_root or settings.sandbox_root).resolve()

    try:
        if action == "list_files":
            validated = validate_sandbox_path(
                resource,
                sandbox_root=root,
                allowed_directory=auth_token.allowed_directory,
                expect_file=False,
                allow_directory=True,
                validate_extension=False,
            )
            return _tool_list_files(validated.resolved_path, root)

        if action == "read_file":
            validated = validate_sandbox_path(
                resource,
                sandbox_root=root,
                allowed_directory=auth_token.allowed_directory,
                expect_file=True,
                allow_directory=False,
                validate_extension=True,
            )
            return _tool_read_file(validated.resolved_path, validated.relative_path, settings.max_read_bytes)

        if action == "move_file":
            destination = params.get("destination")
            if not destination or not isinstance(destination, str):
                raise ToolExecutionError("Missing 'destination' parameter for move_file.")
            validated_src = validate_sandbox_path(
                resource,
                sandbox_root=root,
                allowed_directory=auth_token.allowed_directory,
                expect_file=True,
                allow_directory=False,
                validate_extension=True,
            )
            validated_dst = validate_sandbox_path(
                destination,
                sandbox_root=root,
                allowed_directory=auth_token.allowed_directory,
                expect_file=True,
                allow_directory=False,
                validate_extension=True,
            )
            return _tool_move_file(
                validated_src.resolved_path,
                validated_dst.resolved_path,
                validated_src.relative_path,
                validated_dst.relative_path,
            )

        if action == "delete_file":
            validated = validate_sandbox_path(
                resource,
                sandbox_root=root,
                allowed_directory=auth_token.allowed_directory,
                expect_file=True,
                allow_directory=False,
                validate_extension=True,
            )
            return _tool_delete_file(validated.resolved_path, validated.relative_path)

    except PathValidationError as exc:
        raise UnauthorizedExecutionError(f"Execution-time sandbox check failed: {exc}") from exc

    raise ToolExecutionError(f"Unsupported tool action '{action}'.")


def _tool_list_files(target_dir: Path, sandbox_root: Path) -> dict[str, Any]:
    if not target_dir.exists() or not target_dir.is_dir():
        raise ToolExecutionError("Target directory does not exist in sandbox.")

    entries: list[dict[str, Any]] = []
    for item in sorted(target_dir.rglob("*")):
        if item.is_symlink():
            continue
        rel = item.relative_to(sandbox_root).as_posix()
        entries.append(
            {
                "path": rel,
                "name": item.name,
                "type": "directory" if item.is_dir() else "file",
                "size_bytes": item.stat().st_size if item.is_file() else 0,
            }
        )
    return {
        "directory": "." if target_dir == sandbox_root else target_dir.relative_to(sandbox_root).as_posix(),
        "count": len(entries),
        "entries": entries,
    }


def _tool_read_file(target_file: Path, relative_path: str, max_bytes: int) -> dict[str, Any]:
    if not target_file.exists() or not target_file.is_file():
        raise ToolExecutionError(f"File '{relative_path}' does not exist in sandbox.")
    if target_file.is_symlink():
        raise UnauthorizedExecutionError("Refusing to read symbolic link.")

    size = target_file.stat().st_size
    if size > max_bytes:
        raise ToolExecutionError(f"File '{relative_path}' exceeds maximum read limit ({max_bytes} bytes).")

    if target_file.suffix.lower() == ".pdf":
        try:
            reader = PdfReader(str(target_file))
            pages = [page.extract_text() or "" for page in reader.pages]
            content = "\n".join(pages).strip()
        except Exception as exc:
            raise ToolExecutionError(f"Failed to parse PDF '{relative_path}': {exc}") from exc
        return {
            "path": relative_path,
            "format": "pdf",
            "pages": len(reader.pages),
            "size_bytes": size,
            "content": content,
        }

    try:
        content = target_file.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ToolExecutionError(f"File '{relative_path}' is not valid UTF-8 text.") from exc
    return {
        "path": relative_path,
        "format": target_file.suffix.lower().lstrip("."),
        "size_bytes": size,
        "content": content,
    }


def _tool_move_file(
    src_file: Path,
    dst_file: Path,
    src_rel: str,
    dst_rel: str,
) -> dict[str, Any]:
    if not src_file.exists() or not src_file.is_file():
        raise ToolExecutionError(f"Source file '{src_rel}' does not exist in sandbox.")
    if src_file.is_symlink():
        raise UnauthorizedExecutionError("Refusing to move symbolic link.")
    if dst_file.exists():
        raise ToolExecutionError(f"Destination '{dst_rel}' already exists; refusing overwrite.")

    dst_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.replace(dst_file)
    return {
        "source": src_rel,
        "destination": dst_rel,
        "status": "moved",
    }


def _tool_delete_file(target_file: Path, relative_path: str) -> dict[str, Any]:
    if not target_file.exists() or not target_file.is_file():
        raise ToolExecutionError(f"Target file '{relative_path}' does not exist in sandbox.")
    if target_file.is_symlink():
        raise UnauthorizedExecutionError("Refusing to delete symbolic link.")

    target_file.unlink()
    return {
        "deleted": relative_path,
        "status": "deleted",
    }
