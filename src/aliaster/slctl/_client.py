"""INTERNAL SimpleLogin HTTP transport. Not an application entry point.

Do **not** import this module from product, MCP, CLI, or operator scripts.
``SlctlSession`` is the only write facade. This module exists for
:class:`slctl.session.SlctlSession` internals and unit tests.

``SimpleLoginClient`` is excluded from ``__all__`` and is **not** exported
from the ``slctl`` package root. Accidental ``slctl.client`` imports are
intentionally gone.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from typing import Any, TypeVar

import httpx

from aliaster.slctl.config import Config
from aliaster.slctl.exceptions import APIError, NetworkError, NotFoundError, SlctlError

PAGE_SIZE = 20
DEFAULT_TIMEOUT = 30.0

# Pagination helper is the only public name from this private module.
# SimpleLoginClient stays importable for SlctlSession / tests, but is not
# listed so ``from aliaster.slctl._client import *`` cannot grab the bare client.
__all__ = ["PAGE_SIZE", "paginate"]

T = TypeVar("T")


def paginate(
    fetch_page: Callable[[int], Sequence[T]],
    *,
    page_size: int = PAGE_SIZE,
) -> Iterator[T]:
    """Yield items from ``fetch_page(page_id)`` until a page is empty.

    SimpleLogin pages are 20 items. A short (non-empty) page is treated as the
    last page so we do not issue an extra request.
    """
    page_id = 0
    while True:
        items = list(fetch_page(page_id))
        if not items:
            return
        yield from items
        if len(items) < page_size:
            return
        page_id += 1


def _error_from_response(response: httpx.Response) -> SlctlError:
    message: str | None = None
    try:
        payload = response.json()
    except ValueError:
        text = (response.text or "").strip()
        if text:
            message = text[:300]
    else:
        if isinstance(payload, dict) and payload.get("error"):
            message = str(payload["error"])

    if response.status_code == 401:
        return APIError(401, message or "invalid or missing API key")
    if response.status_code == 404:
        return NotFoundError(message or "resource not found")
    return APIError(response.status_code, message or f"HTTP {response.status_code}")


class SimpleLoginClient:
    """Low-level SimpleLogin HTTP client (unsafe for application writes).

    Auth uses ``Authentication: <api_key>`` (not Bearer). The key is never
    logged or included in exception messages.

    This class does **not** enforce the domain allowlist, readonly mode, or
    audit logging. ``toggle_alias`` / ``create_contact`` will happily mutate
    any alias id you pass. Prefer :class:`slctl.session.SlctlSession` for CLI
    and automation; keep this client for tests and transport mocks.

    Product code must not import this class. ``send_mail`` rejects instances
    via ``_ALIASTER_BARE_HTTP_CLIENT`` without taking an application import.
    """

    _ALIASTER_BARE_HTTP_CLIENT = True

    def __init__(
        self,
        config: Config,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self._config = config
        self._client = httpx.Client(
            base_url=config.base_url.rstrip("/"),
            headers={
                "Authentication": config.api_key,
                "Accept": "application/json",
            },
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> SimpleLoginClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = self._client.request(method, path, **kwargs)
        except httpx.HTTPError:
            # Do not chain the httpx exception: its repr can include headers.
            raise NetworkError() from None
        if response.status_code >= 400:
            raise _error_from_response(response)
        if response.status_code == 204 or not response.content:
            return {}
        try:
            return response.json()
        except ValueError as exc:
            raise APIError(response.status_code, "response was not JSON") from exc

    def user_info(self) -> dict[str, Any]:
        return self.request("GET", "/api/user_info")

    def stats(self) -> dict[str, Any]:
        return self.request("GET", "/api/stats")

    def list_aliases_page(self, page_id: int = 0) -> list[dict[str, Any]]:
        data = self.request("GET", "/api/v2/aliases", params={"page_id": page_id})
        if isinstance(data, dict):
            aliases = data.get("aliases", [])
            return list(aliases) if isinstance(aliases, list) else []
        return []

    def iter_aliases(self) -> Iterator[dict[str, Any]]:
        yield from paginate(self.list_aliases_page)

    def list_aliases(self) -> list[dict[str, Any]]:
        return list(self.iter_aliases())

    def get_alias(self, alias_id: int) -> dict[str, Any]:
        data = self.request("GET", f"/api/aliases/{alias_id}")
        if not isinstance(data, dict):
            raise APIError(200, "unexpected alias payload")
        return data

    def toggle_alias(self, alias_id: int) -> dict[str, Any]:
        data = self.request("POST", f"/api/aliases/{alias_id}/toggle")
        if not isinstance(data, dict):
            raise APIError(200, "unexpected toggle payload")
        return data

    def list_contacts_page(self, alias_id: int, page_id: int = 0) -> list[dict[str, Any]]:
        data = self.request(
            "GET",
            f"/api/aliases/{alias_id}/contacts",
            params={"page_id": page_id},
        )
        if isinstance(data, dict):
            contacts = data.get("contacts", [])
            return list(contacts) if isinstance(contacts, list) else []
        return []

    def iter_contacts(self, alias_id: int) -> Iterator[dict[str, Any]]:
        yield from paginate(lambda page_id: self.list_contacts_page(alias_id, page_id))

    def list_contacts(self, alias_id: int) -> list[dict[str, Any]]:
        return list(self.iter_contacts(alias_id))

    def create_contact(self, alias_id: int, contact: str) -> dict[str, Any]:
        data = self.request(
            "POST",
            f"/api/aliases/{alias_id}/contacts",
            json={"contact": contact},
        )
        if not isinstance(data, dict):
            raise APIError(200, "unexpected contact payload")
        return data

    def list_aliases_discovery_page(self, page_id: int = 0) -> tuple[list[dict[str, Any]], bool]:
        """Return ``(aliases, malformed)``. SimpleLogin has no last-page metadata."""
        data = self.request("GET", "/api/v2/aliases", params={"page_id": page_id})
        if not isinstance(data, dict):
            return [], True
        aliases = data.get("aliases", [])
        if not isinstance(aliases, list):
            return [], True
        items = [item for item in aliases if isinstance(item, dict)]
        malformed = len(items) != len(aliases)
        return items, malformed

    def get_alias_options(self) -> dict[str, Any]:
        data = self.request("GET", "/api/v5/alias/options")
        if not isinstance(data, dict):
            raise APIError(200, "unexpected alias options payload")
        return data

    def list_mailboxes(self) -> tuple[list[dict[str, Any]], bool]:
        """Return ``(mailboxes, malformed)``. Unpaginated SimpleLogin mailbox list."""
        data = self.request("GET", "/api/mailboxes")
        if isinstance(data, dict):
            raw = data.get("mailboxes", [])
            if not isinstance(raw, list):
                return [], True
            items = [item for item in raw if isinstance(item, dict)]
            return items, len(items) != len(raw)
        if isinstance(data, list):
            items = [item for item in data if isinstance(item, dict)]
            return items, len(items) != len(data)
        return [], True

    def create_custom_alias(
        self,
        *,
        prefix: str,
        signed_suffix: str,
        mailbox_ids: list[int],
        note: str | None = None,
        name: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "alias_prefix": prefix,
            "signed_suffix": signed_suffix,
            "mailbox_ids": mailbox_ids,
        }
        if note:
            payload["note"] = note
        if name:
            payload["name"] = name
        data = self.request("POST", "/api/v3/alias/custom/new", json=payload)
        if not isinstance(data, dict):
            raise APIError(200, "unexpected custom alias payload")
        return data
