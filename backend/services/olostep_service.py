"""Olostep external web search service integration."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from backend.config import get_settings

logger = logging.getLogger("agentgate.olostep")


class OlostepServiceError(Exception):
    """Structured error raised when Olostep configuration or API call fails."""

    def __init__(self, error_category: str, status_code: int, message: str) -> None:
        super().__init__(message)
        self.error_category = error_category
        self.status_code = status_code
        self.message = message


def execute_web_search(query: str, max_results: int = 5) -> dict[str, Any]:
    """Execute a web search via Olostep POST /v1/searches and normalize the response."""
    settings = get_settings()
    api_key = (settings.olostep_api_key or "").strip()
    if not api_key:
        raise OlostepServiceError(
            error_category="CONFIGURATION_ERROR",
            status_code=503,
            message="Olostep integration is not configured on the gateway.",
        )

    url = f"{settings.olostep_base_url.rstrip('/')}/searches"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "query": query,
        "limit": max_results,
        "zero_data_retention": True,
    }

    try:
        with httpx.Client(timeout=settings.olostep_timeout_seconds) as client:
            response = client.post(url, headers=headers, json=payload)
    except httpx.TimeoutException as exc:
        logger.warning("Olostep search request timed out.")
        raise OlostepServiceError(
            error_category="PROVIDER_TIMEOUT",
            status_code=504,
            message="External search provider timed out.",
        ) from exc
    except httpx.RequestError as exc:
        logger.warning("Olostep search connection error: %s", type(exc).__name__)
        raise OlostepServiceError(
            error_category="PROVIDER_CONNECTION_ERROR",
            status_code=502,
            message="Unable to reach external search provider.",
        ) from exc

    if response.status_code in (401, 403):
        logger.error("Olostep authentication failed with status %s.", response.status_code)
        raise OlostepServiceError(
            error_category="PROVIDER_AUTH_ERROR",
            status_code=502,
            message="External search provider authentication failed.",
        )

    if response.status_code == 429:
        logger.warning("Olostep rate limit exceeded.")
        raise OlostepServiceError(
            error_category="PROVIDER_RATE_LIMIT",
            status_code=429,
            message="External search provider rate limit exceeded.",
        )

    if response.status_code >= 500:
        logger.error("Olostep server error: status=%s", response.status_code)
        raise OlostepServiceError(
            error_category="PROVIDER_SERVER_ERROR",
            status_code=502,
            message="External search provider encountered an internal error.",
        )

    if not response.is_success:
        logger.warning("Olostep returned unexpected status=%s", response.status_code)
        raise OlostepServiceError(
            error_category="PROVIDER_ERROR",
            status_code=502,
            message="External search provider rejected the request.",
        )

    try:
        data = response.json()
    except ValueError as exc:
        raise OlostepServiceError(
            error_category="PROVIDER_INVALID_RESPONSE",
            status_code=502,
            message="External search provider returned invalid JSON.",
        ) from exc

    if not isinstance(data, dict):
        raise OlostepServiceError(
            error_category="PROVIDER_INVALID_RESPONSE",
            status_code=502,
            message="External search provider returned an unexpected payload.",
        )

    raw_links = (data.get("result") or {}).get("links") or []
    normalized_results = []
    for item in raw_links[:max_results]:
        if isinstance(item, dict) and item.get("url"):
            normalized_results.append(
                {
                    "url": str(item["url"]),
                    "title": str(item.get("title") or ""),
                    "description": str(item.get("description") or ""),
                }
            )

    return {
        "provider_request_id": data.get("id"),
        "results": normalized_results,
    }
