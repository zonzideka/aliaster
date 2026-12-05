"""INTERNAL addy.io HTTP transport. Not an application entry point.

Do **not** import this module from product, MCP, CLI, or operator scripts.
:class:`aliaster.addy_session.AddySession` is the only write facade.
This module exists for that session and for unit tests.

``AddyClient`` is excluded from ``__all__``. Accidental public re-export is
intentionally gone.
"""

from __future__ import annotations

from typing import Any

import httpx

from aliaster.slctl.exceptions import APIError, NetworkError, NotFoundError, SlctlError

DEFAULT_TIMEOUT = 30.0
PAGE_SIZE = 100

__all__ = ["PAGE_SIZE"]


def _error_from_response(response: httpx.Response) -> SlctlError:
    message: str | None = None
    try:
        payload = response.json()
    except ValueError:
        text = (response.text or "").strip()
        if text:
            message = text[:300]
    else:
        if isinstance(payload, dict):
            if payload.get("message"):
                message = str(payload["message"])
            elif payload.get("error"):
                message = str(payload["error"])
    if response.status_code == 401:
        return APIError(401, message or "invalid or missing API token")
    if response.status_code == 404:
        return NotFoundError(message or "resource not found")
    return APIError(response.status_code, message or f"HTTP {response.status_code}")


def _unwrap_data(payload: Any) -> Any:
    if isinstance(payload, dict) and "data" in payload:
        return payload["data"]
    return payload


def _addy_last_page(payload: Any) -> tuple[int | None, bool]:
    """Return ``(last_page, malformed)``. Missing/unparseable meta is malformed."""
    if not isinstance(payload, dict):
        return None, True
    meta = payload.get("meta")
    if not isinstance(meta, dict):
        return None, True
    raw = meta.get("last_page")
    if raw is None:
        return None, True
    try:
        last = int(raw)
    except (TypeError, ValueError):
        return None, True
    if last < 1:
        return None, True
    return last, False


class AddyClient:
    """Low-level addy.io HTTP client (unsafe for application writes).

    Auth uses ``Authorization: Bearer <token>``. The token is never logged
    or included in exception messages.

    This class does **not** enforce the domain allowlist, readonly mode, or
    audit logging. Prefer :class:`aliaster.addy_session.AddySession`.
    """

    _ADDY_BARE_HTTP_CLIENT = True

    def __init__(
        self,
        config: Any,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self._config = config
        self._client = httpx.Client(
            base_url=config.base_url.rstrip("/"),
            headers={
                "Authorization": f"Bearer {config.api_key}",
                "Accept": "application/json",
                "Content-Type": "application/json",
                "X-Requested-With": "XMLHttpRequest",
            },
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> AddyClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = self._client.request(method, path, **kwargs)
        except httpx.HTTPError:
            raise NetworkError("network error talking to addy.io") from None
        if response.status_code >= 400:
            raise _error_from_response(response)
        if response.status_code == 204 or not response.content:
            return {}
        try:
            return response.json()
        except ValueError as exc:
            raise APIError(response.status_code, "response was not JSON") from exc

    def list_aliases_page(
        self,
        page: int = 1,
        *,
        search: str | None = None,
        with_recipients: bool = True,
    ) -> tuple[list[dict[str, Any]], int]:
        params: dict[str, Any] = {
            "page[number]": page,
            "page[size]": PAGE_SIZE,
        }
        if with_recipients:
            params["with"] = "recipients"
        if search:
            params["filter[search]"] = search
        data = self.request("GET", "/api/v1/aliases", params=params)
        items = _unwrap_data(data)
        aliases = [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []
        last_page, malformed = _addy_last_page(data)
        if malformed:
            last_page = page
        return aliases, last_page

    def list_aliases_discovery_page(
        self,
        page: int = 1,
        *,
        search: str | None = None,
        with_recipients: bool = True,
    ) -> tuple[list[dict[str, Any]], int | None, bool]:
        params: dict[str, Any] = {
            "page[number]": page,
            "page[size]": PAGE_SIZE,
        }
        if with_recipients:
            params["with"] = "recipients"
        if search:
            params["filter[search]"] = search
        data = self.request("GET", "/api/v1/aliases", params=params)
        items = _unwrap_data(data)
        if not isinstance(items, list):
            return [], None, True
        aliases = [item for item in items if isinstance(item, dict)]
        malformed_items = len(aliases) != len(items)
        last_page, malformed_meta = _addy_last_page(data)
        return aliases, last_page, malformed_items or malformed_meta

    def list_aliases(self, *, search: str | None = None) -> list[dict[str, Any]]:
        page = 1
        found: list[dict[str, Any]] = []
        while True:
            batch, last_page = self.list_aliases_page(page, search=search)
            found.extend(batch)
            if page >= last_page or not batch:
                return found
            page += 1

    def get_alias(self, alias_id: str) -> dict[str, Any]:
        data = _unwrap_data(self.request("GET", f"/api/v1/aliases/{alias_id}"))
        if not isinstance(data, dict):
            raise APIError(200, "unexpected alias payload")
        return data

    def create_alias(
        self,
        *,
        domain: str,
        local_part: str,
        description: str | None = None,
        recipient_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "domain": domain,
            "format": "custom",
            "local_part": local_part,
        }
        if description:
            payload["description"] = description
        if recipient_ids:
            payload["recipient_ids"] = recipient_ids
        data = _unwrap_data(self.request("POST", "/api/v1/aliases", json=payload))
        if not isinstance(data, dict):
            raise APIError(200, "unexpected alias payload")
        return data

    def deactivate_alias(self, alias_id: str) -> None:
        self.request("DELETE", f"/api/v1/active-aliases/{alias_id}")

    def activate_alias(self, alias_id: str) -> None:
        self.request("POST", "/api/v1/active-aliases", json={"id": alias_id})

    def delete_alias(self, alias_id: str) -> None:
        self.request("DELETE", f"/api/v1/aliases/{alias_id}")

    def list_recipients_page(
        self, page: int = 1
    ) -> tuple[list[dict[str, Any]], int | None, bool]:
        data = self.request(
            "GET",
            "/api/v1/recipients",
            params={
                "filter[alias_count]": "false",
                "page[number]": page,
                "page[size]": PAGE_SIZE,
            },
        )
        items = _unwrap_data(data)
        if not isinstance(items, list):
            return [], None, True
        recipients = [item for item in items if isinstance(item, dict)]
        malformed_items = len(recipients) != len(items)
        last_page, malformed_meta = _addy_last_page(data)
        return recipients, last_page, malformed_items or malformed_meta

    def list_recipients(self) -> list[dict[str, Any]]:
        page = 1
        found: list[dict[str, Any]] = []
        while True:
            batch, last_page, malformed = self.list_recipients_page(page)
            found.extend(batch)
            if malformed or last_page is None:
                return found
            if page >= last_page or not batch:
                return found
            page += 1

    def list_domains_page(
        self, page: int = 1
    ) -> tuple[list[dict[str, Any]], int | None, bool]:
        data = self.request(
            "GET",
            "/api/v1/domains",
            params={"page[number]": page, "page[size]": PAGE_SIZE},
        )
        items = _unwrap_data(data)
        if not isinstance(items, list):
            return [], None, True
        domains = [item for item in items if isinstance(item, dict)]
        malformed_items = len(domains) != len(items)
        last_page, malformed_meta = _addy_last_page(data)
        return domains, last_page, malformed_items or malformed_meta
