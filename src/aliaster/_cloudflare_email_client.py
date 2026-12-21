"""INTERNAL Cloudflare Email Routing HTTP transport. Not an application entry point.

Do **not** import this module from product, MCP, CLI, or operator scripts.
:class:`aliaster.cloudflare_email_session.CloudflareEmailSession` is the
only write facade. This module exists for that session and for unit tests.
"""

from __future__ import annotations

from typing import Any

import httpx

from aliaster.slctl.exceptions import APIError, NetworkError, NotFoundError, SlctlError

DEFAULT_TIMEOUT = 30.0
PAGE_SIZE = 50


def _cloudflare_last_page(payload: Any, page: int, default_per: int) -> tuple[int | None, bool]:
    """Return ``(last_page, malformed)`` from Cloudflare ``result_info``."""
    if not isinstance(payload, dict):
        return None, True
    info = payload.get("result_info")
    if not isinstance(info, dict):
        return None, True
    total_pages = info.get("total_pages")
    if total_pages is not None:
        try:
            last = int(total_pages)
        except (TypeError, ValueError):
            return None, True
        if last < 1:
            return None, True
        return last, False
    total = info.get("total_count")
    per = info.get("per_page") if info.get("per_page") is not None else default_per
    try:
        per_n = int(per)
        if per_n < 1:
            return None, True
        if total is None:
            return None, True
        total_n = int(total)
        if total_n < 0:
            return None, True
        return max(1, (total_n + per_n - 1) // per_n) if total_n else 1, False
    except (TypeError, ValueError):
        return None, True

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
            errors = payload.get("errors")
            if isinstance(errors, list) and errors:
                first = errors[0]
                if isinstance(first, dict) and first.get("message"):
                    message = str(first["message"])
            elif payload.get("error"):
                message = str(payload["error"])
    if response.status_code == 401:
        return APIError(401, message or "invalid or missing API token")
    if response.status_code == 404:
        return NotFoundError(message or "resource not found")
    return APIError(response.status_code, message or f"HTTP {response.status_code}")


class CloudflareEmailClient:
    """Low-level Cloudflare Email Routing HTTP client (unsafe for writes).

    Auth uses ``Authorization: Bearer <token>``. Zone and account selectors
    come from config. The token is never logged or included in exceptions.

    This class does **not** enforce the domain allowlist, readonly mode, or
    audit logging. Prefer
    :class:`aliaster.cloudflare_email_session.CloudflareEmailSession`.
    """

    _CLOUDFLARE_EMAIL_BARE_HTTP_CLIENT = True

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
                "Authorization": f"Bearer {config.api_token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> CloudflareEmailClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = self._client.request(method, path, **kwargs)
        except httpx.HTTPError:
            raise NetworkError("network error talking to Cloudflare") from None
        if response.status_code >= 400:
            raise _error_from_response(response)
        if response.status_code == 204 or not response.content:
            return {}
        try:
            payload = response.json()
        except ValueError as exc:
            raise APIError(response.status_code, "response was not JSON") from exc
        if isinstance(payload, dict) and payload.get("success") is False:
            raise _error_from_response(response)
        return payload

    def _result(self, payload: Any) -> Any:
        if isinstance(payload, dict) and "result" in payload:
            return payload["result"]
        return payload

    def list_rules_page(self, page: int = 1) -> tuple[list[dict[str, Any]], int]:
        items, last_page, malformed = self.list_rules_discovery_page(page)
        if malformed or last_page is None:
            last_page = page
        return items, last_page

    def list_rules_discovery_page(
        self, page: int = 1, *, zone_id: str | None = None
    ) -> tuple[list[dict[str, Any]], int | None, bool]:
        zid = (zone_id or getattr(self._config, "zone_id", "") or "").strip()
        if not zid:
            raise APIError(400, "zone is required")
        data = self.request(
            "GET",
            f"/zones/{zid}/email/routing/rules",
            params={"page": page, "per_page": PAGE_SIZE},
        )
        result = self._result(data)
        if not isinstance(result, list):
            return [], None, True
        rules = [item for item in result if isinstance(item, dict)]
        malformed_items = len(rules) != len(result)
        last_page, malformed_meta = _cloudflare_last_page(data, page, PAGE_SIZE)
        return rules, last_page, malformed_items or malformed_meta

    def list_rules(self) -> list[dict[str, Any]]:
        page = 1
        found: list[dict[str, Any]] = []
        while True:
            batch, total_pages = self.list_rules_page(page)
            found.extend(batch)
            if page >= total_pages or not batch:
                return found
            page += 1

    def get_rule(self, rule_id: str) -> dict[str, Any]:
        data = self._result(
            self.request("GET", f"/zones/{self._config.zone_id}/email/routing/rules/{rule_id}")
        )
        if not isinstance(data, dict):
            raise APIError(200, "unexpected routing rule payload")
        return data

    def create_rule(
        self,
        *,
        match_to: str,
        destination: str,
        name: str | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "enabled": enabled,
            "name": (name or "").strip() or f"mail-identity {match_to}",
            "matchers": [{"type": "literal", "field": "to", "value": match_to}],
            "actions": [{"type": "forward", "value": [destination]}],
        }
        data = self._result(
            self.request(
                "POST",
                f"/zones/{self._config.zone_id}/email/routing/rules",
                json=payload,
            )
        )
        if not isinstance(data, dict):
            raise APIError(200, "unexpected routing rule payload")
        return data

    def update_rule(self, rule_id: str, body: dict[str, Any]) -> dict[str, Any]:
        data = self._result(
            self.request(
                "PUT",
                f"/zones/{self._config.zone_id}/email/routing/rules/{rule_id}",
                json=body,
            )
        )
        if not isinstance(data, dict):
            raise APIError(200, "unexpected routing rule payload")
        return data

    def delete_rule(self, rule_id: str) -> None:
        self.request("DELETE", f"/zones/{self._config.zone_id}/email/routing/rules/{rule_id}")

    def list_destinations(self) -> list[dict[str, Any]]:
        page = 1
        found: list[dict[str, Any]] = []
        while True:
            batch, total_pages, _malformed = self.list_destinations_discovery_page(page)
            found.extend(batch)
            last = total_pages if total_pages is not None else page
            if page >= last or not batch:
                return found
            page += 1

    def list_destinations_discovery_page(
        self, page: int = 1, *, account_id: str | None = None
    ) -> tuple[list[dict[str, Any]], int | None, bool]:
        aid = (account_id or getattr(self._config, "account_id", "") or "").strip()
        if not aid:
            raise APIError(400, "account is required")
        data = self.request(
            "GET",
            f"/accounts/{aid}/email/routing/addresses",
            params={"page": page, "per_page": PAGE_SIZE},
        )
        result = self._result(data)
        if not isinstance(result, list):
            return [], None, True
        batch = [item for item in result if isinstance(item, dict)]
        malformed_items = len(batch) != len(result)
        last_page, malformed_meta = _cloudflare_last_page(data, page, PAGE_SIZE)
        return batch, last_page, malformed_items or malformed_meta

    def list_accounts_discovery_page(
        self, page: int = 1
    ) -> tuple[list[dict[str, Any]], int | None, bool]:
        data = self.request(
            "GET",
            "/accounts",
            params={"page": page, "per_page": PAGE_SIZE},
        )
        result = self._result(data)
        if not isinstance(result, list):
            return [], None, True
        items = [item for item in result if isinstance(item, dict)]
        malformed_items = len(items) != len(result)
        last_page, malformed_meta = _cloudflare_last_page(data, page, PAGE_SIZE)
        return items, last_page, malformed_items or malformed_meta

    def list_zones_discovery_page(
        self, page: int = 1, *, account_id: str | None = None
    ) -> tuple[list[dict[str, Any]], int | None, bool]:
        params: dict[str, Any] = {"page": page, "per_page": PAGE_SIZE}
        aid = (account_id or "").strip()
        if aid:
            params["account.id"] = aid
        data = self.request("GET", "/zones", params=params)
        result = self._result(data)
        if not isinstance(result, list):
            return [], None, True
        items = [item for item in result if isinstance(item, dict)]
        malformed_items = len(items) != len(result)
        last_page, malformed_meta = _cloudflare_last_page(data, page, PAGE_SIZE)
        return items, last_page, malformed_items or malformed_meta

    def get_email_routing(self, zone_id: str) -> dict[str, Any]:
        zid = (zone_id or "").strip()
        if not zid:
            raise APIError(400, "zone is required")
        data = self._result(self.request("GET", f"/zones/{zid}/email/routing"))
        if not isinstance(data, dict):
            raise APIError(200, "unexpected email routing payload")
        return data
