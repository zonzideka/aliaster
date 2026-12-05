"""Policy-enforcing facade over the low-level SimpleLogin HTTP client.

The private ``SimpleLoginClient`` (``slctl._client``) talks to the API with
**no** allowlist, readonly, or audit checks. Application code (CLI, MCP,
product ``send_mail``) must use ``SlctlSession`` — the only write facade.
"""

from __future__ import annotations

import sys
from dataclasses import replace
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, TypeVar

import httpx

from aliaster.slctl._client import SimpleLoginClient
from aliaster.slctl.audit import AuditLog
from aliaster.slctl.config import Config
from aliaster.slctl.exceptions import APIError, NetworkError, NotFoundError, PolicyError, SlctlError
from aliaster.slctl.policy import Policy
from aliaster.slctl.resolve import resolve_alias

T = TypeVar("T")


def _hostname_from_suffix_field(raw: str) -> str | None:
    """Normalize a suffix/hostname token to a DNS hostname.

    Accepts ``example.com``, ``@example.com``, and ``.example.com``.
    Opaque signed blobs that are not a hostname return None. Never a
    substring match.
    """
    text = (raw or "").strip().lower()
    if not text:
        return None
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    text = text.strip().strip(".")
    if not text or any(ch.isspace() or ch in "/:" for ch in text):
        return None
    labels = text.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not label or label.startswith("-") or label.endswith("-"):
            return None
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return None
    return text


def _signed_suffix_for_domain(options: dict[str, Any], domain: str) -> str | None:
    """Pick the SimpleLogin signed_suffix whose hostname equals ``domain``."""
    target = _hostname_from_suffix_field(domain)
    if not target:
        return None
    suffixes = options.get("suffixes") or []
    if not isinstance(suffixes, list):
        return None
    matches: list[str] = []
    for item in suffixes:
        if not isinstance(item, dict):
            continue
        signed = str(item.get("signed_suffix") or "").strip()
        if not signed:
            continue
        hosts: list[str] = []
        for key in ("suffix", "hostname"):
            host = _hostname_from_suffix_field(str(item.get(key) or ""))
            if host:
                hosts.append(host)
        signed_host = _hostname_from_suffix_field(signed)
        if signed_host:
            hosts.append(signed_host)
        if target in hosts:
            matches.append(signed)
    unique = list(dict.fromkeys(matches))
    if len(unique) != 1:
        return None
    return unique[0]


def _normalize_mailbox_email(raw: str | None) -> str | None:
    text = (raw or "").strip().lower()
    if not text or text.count("@") != 1:
        return None
    local, _, host = text.partition("@")
    host = host.strip().strip(".")
    if not local or not host:
        return None
    return f"{local}@{host}"


def _mailbox_usable_for_create(item: Mapping[str, Any]) -> bool:
    """Skip verified=False / disabled / inactive. Omitted verified stays usable."""
    if item.get("verified") is False:
        return False
    if item.get("disabled") is True or item.get("active") is False:
        return False
    return True


def _mailbox_id_for_create(
    mailboxes: Any,
    *,
    mailbox_email: str | None,
) -> int:
    """Select the SimpleLogin forwarding mailbox by configured email.

    Never uses list index 0. Missing, unmatched, unverified, or ambiguous
    bindings fail closed.
    """
    if not isinstance(mailboxes, list) or not mailboxes:
        raise APIError(400, "no mailbox available for alias creation")
    expected = _normalize_mailbox_email(mailbox_email)
    if expected is None:
        raise PolicyError(
            "mailbox email binding is required for alias creation"
        )
    hits: list[int] = []
    for item in mailboxes:
        if not isinstance(item, dict):
            continue
        if not _mailbox_usable_for_create(item):
            continue
        try:
            mailbox_id = int(item["id"])
        except (KeyError, TypeError, ValueError):
            continue
        email = _normalize_mailbox_email(str(item.get("email") or ""))
        if email == expected:
            hits.append(mailbox_id)
    unique = list(dict.fromkeys(hits))
    if len(unique) != 1:
        raise PolicyError(
            "forwarding mailbox does not uniquely match the configured mailbox email"
        )
    return unique[0]


def _mailbox_dicts_from_alias(alias: dict[str, Any]) -> list[dict[str, Any]]:
    """Mailbox objects bound to an alias payload. Empty if omitted."""
    raw = alias.get("mailboxes")
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    single = alias.get("mailbox")
    if isinstance(single, dict):
        return [single]
    return []


def _fetch_existing_alias_detail(
    client: SimpleLoginClient,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Return GET /api/aliases/:id. List mailbox fields are never used.

    Older aliases-list payloads may expose a single-mailbox summary while
    the detail endpoint still lists multiple forwarding mailboxes. Missing
    id, a non-dict body, or any transport/API failure is fail-closed.
    """
    try:
        alias_id = int(payload.get("id"))
    except (TypeError, ValueError):
        raise PolicyError("existing alias detail is missing") from None
    try:
        detail = client.get_alias(alias_id)
    except (APIError, NetworkError, NotFoundError, httpx.HTTPError):
        raise PolicyError("existing alias detail is missing") from None
    if not isinstance(detail, dict):
        raise PolicyError("existing alias detail is missing")
    return detail


def _require_existing_alias_mailbox_match(
    alias: dict[str, Any],
    *,
    mailbox_email: str | None,
) -> None:
    """Fail closed unless the existing alias uniquely forwards to mailbox_email.

    Same rule as create: unique exact match after case-normalize. Index 0
    is never assumed. Callers must pass alias **detail** (never list-only
    mailbox fields). Missing config, missing bindings, no match, or
    multiple/ambiguous mailbox emails fail closed.
    """
    expected = _normalize_mailbox_email(mailbox_email)
    if expected is None:
        raise PolicyError(
            "mailbox email binding is required for alias reuse"
        )
    boxes = _mailbox_dicts_from_alias(alias)
    if not boxes:
        raise PolicyError("existing alias mailboxes are missing")
    emails: list[str] = []
    for item in boxes:
        email = _normalize_mailbox_email(str(item.get("email") or ""))
        if email is None:
            raise PolicyError("existing alias mailboxes are missing")
        emails.append(email)
    unique = list(dict.fromkeys(emails))
    if len(unique) != 1:
        raise PolicyError(
            "existing alias mailbox binding is ambiguous"
        )
    if unique[0] != expected:
        raise PolicyError(
            "existing alias forwarding mailbox does not uniquely match "
            "the configured mailbox email"
        )


def _default_warn(message: str) -> None:
    print(message, file=sys.stderr)


class SlctlSession:
    """Guarded client: SimpleLogin HTTP + domain allowlist + readonly + audit.

    This is the only application write facade. Do not construct
    ``SimpleLoginClient`` yourself. The bare client is a private transport
    (``slctl._client``) used by this session and by tests; its
    ``toggle_alias`` / ``create_contact`` methods do **not** enforce policy.
    """

    def __init__(
        self,
        config: Config,
        *,
        client: SimpleLoginClient | None = None,
        audit: AuditLog | None = None,
        warn: Callable[[str], None] | None = None,
        discovery: bool = False,
    ) -> None:
        if discovery:
            config = replace(config, readonly=True, domain_allowlist=())
        self.config = config
        self.policy = Policy(config)
        self._discovery = bool(discovery)
        self._owns_client = client is None
        self._client = client if client is not None else SimpleLoginClient(config)
        self.audit = audit if audit is not None else AuditLog.from_config(config)
        self._warn = warn or _default_warn

    @classmethod
    def from_env(cls, *, dotenv_path: Path | None = None, **kwargs: Any) -> SlctlSession:
        return cls(Config.from_env(dotenv_path=dotenv_path), **kwargs)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> SlctlSession:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _record(
        self,
        action: str,
        *,
        alias: str | None = None,
        contact: str | None = None,
        status: str,
        after_success: bool = False,
    ) -> None:
        try:
            self.audit.record(action, alias=alias, contact=contact, status=status)
        except OSError:
            if after_success:
                try:
                    self._warn("warning: audit log write failed after successful operation")
                except Exception:
                    pass
                return
            raise

    def _record_on_error(
        self,
        action: str,
        *,
        alias: str | None,
        contact: str | None,
        status: str,
    ) -> None:
        try:
            self._record(action, alias=alias, contact=contact, status=status)
        except OSError:
            pass

    def _call(
        self,
        action: str,
        fn: Callable[[], T],
        *,
        alias: str | None = None,
        contact: str | None = None,
        write: bool = False,
        mutation: bool = False,
        ok_status: str = "ok",
        ok_status_fn: Callable[[], str] | None = None,
    ) -> T:
        try:
            if write:
                self.policy.assert_writable(action)
            result = fn()
        except PolicyError:
            self._record_on_error(action, alias=alias, contact=contact, status="denied")
            raise
        except NotFoundError:
            self._record_on_error(action, alias=alias, contact=contact, status="not_found")
            raise
        except APIError as exc:
            self._record_on_error(
                action, alias=alias, contact=contact, status=f"error:{exc.status_code}"
            )
            raise
        except NetworkError:
            self._record_on_error(action, alias=alias, contact=contact, status="error:network")
            raise
        except httpx.HTTPError:
            self._record_on_error(action, alias=alias, contact=contact, status="error:network")
            raise NetworkError() from None
        except SlctlError:
            self._record_on_error(action, alias=alias, contact=contact, status="error")
            raise
        else:
            self._record(
                action,
                alias=alias,
                contact=contact,
                status=ok_status_fn() if ok_status_fn else ok_status,
                after_success=mutation,
            )
            return result

    def user_info(self) -> dict[str, Any]:
        return self._call("whoami", self._client.user_info)

    def stats(self) -> dict[str, Any]:
        return self._call("stats", self._client.stats)

    def list_aliases(self, *, domain: str | None = None) -> list[dict[str, Any]]:
        def _do() -> list[dict[str, Any]]:
            if domain:
                self.policy.assert_domain_allowed(domain)
            return self.policy.filter_aliases(self._client.list_aliases())

        return self._call("alias.list", _do)

    def get_alias(self, identifier: str) -> dict[str, Any]:
        return self._call(
            "alias.get",
            lambda: resolve_alias(self._client, self.policy, identifier),
            alias=identifier,
        )

    def toggle_alias(
        self,
        identifier: str,
        *,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        """Flip or set alias forwarding.

        ``enabled=None`` flips (hazardous on retry). ``True`` / ``False`` is
        idempotent: already-correct state is a no-op and is not sent to the API.
        """

        status = "ok"

        def _do() -> dict[str, Any]:
            nonlocal status
            alias = resolve_alias(self._client, self.policy, identifier)
            before = bool(alias.get("enabled"))
            if enabled is not None and before == enabled:
                status = "noop"
                return {
                    "id": alias.get("id"),
                    "email": alias.get("email"),
                    "enabled": before,
                    "changed": False,
                    "from": before,
                    "to": before,
                }
            raw = self._client.toggle_alias(int(alias["id"]))
            after = bool(raw.get("enabled"))
            return {
                **raw,
                "id": alias.get("id"),
                "email": alias.get("email"),
                "changed": True,
                "from": before,
                "to": after,
                "enabled": after,
            }

        return self._call(
            "alias.toggle",
            _do,
            alias=identifier,
            write=True,
            mutation=True,
            ok_status_fn=lambda: status,
        )

    def list_contacts(self, identifier: str) -> list[dict[str, Any]]:
        def _do() -> list[dict[str, Any]]:
            alias = resolve_alias(self._client, self.policy, identifier)
            return self._client.list_contacts(int(alias["id"]))

        return self._call("contact.list", _do, alias=identifier)

    def create_contact(self, identifier: str, contact: str) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            alias = resolve_alias(self._client, self.policy, identifier)
            created = self._client.create_contact(int(alias["id"]), contact)
            payload = dict(created)
            payload.setdefault("alias_email", alias.get("email"))
            payload.setdefault("alias_id", alias.get("id"))
            return payload

        return self._call(
            "contact.create",
            _do,
            alias=identifier,
            contact=contact,
            write=True,
            mutation=True,
        )

    def create_alias(
        self,
        email: str,
        *,
        note: str | None = None,
        mailbox_email: str | None = None,
    ) -> dict[str, Any]:
        """Create a custom alias on an allowlisted domain (idempotent).

        If the alias already exists on the account, reuse it only when it is
        enabled and its forwarding mailbox uniquely matches
        ``mailbox_email`` (case-normalized). Mailbox uniqueness is taken
        from ``GET /api/aliases/:id`` only — aliases-list mailbox fields
        are never treated as complete. A disabled vendor alias, missing
        detail, a missing/ambiguous mailbox binding, or a forwarding
        mismatch is fail-closed (never marked ACTIVE).         Domain allowlist
        and readonly apply before any write. Mailbox selection matches
        ``mailbox_email`` exactly; index 0 is never assumed. When
        ``get_alias_options()`` omits or empties ``mailboxes``, creation
        falls back to ``list_mailboxes()``. A non-empty options mailbox
        list that does not uniquely match fails closed (no list fallback).
        """

        def _do() -> dict[str, Any]:
            self.policy.assert_alias_allowed(email)
            local, _, domain = email.partition("@")
            existing = [
                item
                for item in self.policy.filter_aliases(self._client.list_aliases())
                if str(item.get("email") or "").lower() == email.lower()
            ]
            if existing:
                if len(existing) != 1:
                    raise PolicyError("existing alias match is ambiguous")
                listed = dict(existing[0])
                if listed.get("enabled") is not True:
                    raise PolicyError(
                        "existing alias is disabled; refuse to activate a disabled vendor alias"
                    )
                detail = _fetch_existing_alias_detail(self._client, listed)
                _require_existing_alias_mailbox_match(
                    detail, mailbox_email=mailbox_email
                )
                payload = dict(detail)
                payload.setdefault("email", listed.get("email"))
                payload.setdefault("id", listed.get("id"))
                payload["existed"] = True
                return payload
            options = self._client.get_alias_options()
            signed = _signed_suffix_for_domain(options, domain)
            if not signed:
                raise PolicyError(
                    f"alias domain {domain} is not available for custom alias creation"
                )
            raw_mailboxes = options.get("mailboxes") if isinstance(options, dict) else None
            if raw_mailboxes is None or (
                isinstance(raw_mailboxes, list) and not raw_mailboxes
            ):
                try:
                    listed, malformed = self._client.list_mailboxes()
                except (APIError, NetworkError, NotFoundError, httpx.HTTPError):
                    raise APIError(400, "no mailbox available for alias creation") from None
                if malformed or not isinstance(listed, list):
                    raise PolicyError("mailbox listing is malformed")
                mailbox_id = _mailbox_id_for_create(
                    listed, mailbox_email=mailbox_email
                )
            elif isinstance(raw_mailboxes, list):
                mailbox_id = _mailbox_id_for_create(
                    raw_mailboxes, mailbox_email=mailbox_email
                )
            else:
                raise PolicyError("mailbox listing is malformed")
            created = self._client.create_custom_alias(
                prefix=local,
                signed_suffix=signed,
                mailbox_ids=[mailbox_id],
                note=note,
            )
            payload = dict(created)
            payload.setdefault("email", email)
            payload["existed"] = False
            return payload

        return self._call(
            "alias.create",
            _do,
            alias=email,
            write=True,
            mutation=True,
        )

    def discover(self):
        """Read-only onboarding enumeration. Writes stay deny-all."""
        from aliaster.discovery import (
            DRIVER_SIMPLELOGIN,
            FetchedPage,
            DiscoveredAlias,
            DiscoveredDestination,
            DiscoveredDomain,
            collect_pages,
            empty_failed_document,
            finalize_document,
            normalize_domain,
            normalize_email,
            status_warning,
            WARNING_ALIAS_DETAIL_INCOMPLETE,
            WARNING_UNAUTHORIZED,
            WARNING_RATE_LIMITED,
        )
        from aliaster.slctl._client import PAGE_SIZE
        from aliaster.slctl.exceptions import APIError, NetworkError, NotFoundError

        def _mailbox_usable(item: dict[str, Any]) -> tuple[bool, str | None]:
            if item.get("verified") is False:
                return False, "unverified"
            if item.get("disabled") is True or item.get("active") is False:
                return False, "disabled"
            email = normalize_email(str(item.get("email") or ""))
            if email is None:
                return False, "unverified"
            if item.get("verified") is True:
                return True, None
            # Options payloads sometimes omit verified; email present is usable.
            if "verified" not in item:
                return True, None
            return False, "unverified"

        def _do():
            warnings: list[str] = []
            complete = True
            domains: list[DiscoveredDomain] = []
            destinations: list[DiscoveredDestination] = []
            aliases: list[DiscoveredAlias] = []

            try:
                options = self._client.get_alias_options()
            except APIError as exc:
                return empty_failed_document(DRIVER_SIMPLELOGIN, status_warning(exc))
            except NetworkError:
                return empty_failed_document(DRIVER_SIMPLELOGIN, "network_error")
            if not isinstance(options, dict):
                complete = False
                warnings.append("malformed_pagination")
                options = {}

            suffixes = options.get("suffixes") or []
            if isinstance(suffixes, list):
                for item in suffixes:
                    if not isinstance(item, dict):
                        continue
                    # Never copy signed_suffix. Hostname only.
                    host = None
                    for key in ("suffix", "hostname"):
                        host = _hostname_from_suffix_field(str(item.get(key) or ""))
                        if host:
                            break
                    if host:
                        domains.append(DiscoveredDomain(domain=host, usable=True))

            mailbox_rows: list[dict[str, Any]] = []
            raw_boxes = options.get("mailboxes")
            if isinstance(raw_boxes, list):
                mailbox_rows.extend(item for item in raw_boxes if isinstance(item, dict))
            try:
                listed, malformed = self._client.list_mailboxes()
                if malformed:
                    complete = False
                    warnings.append("malformed_pagination")
                mailbox_rows.extend(listed)
            except NotFoundError:
                pass
            except NetworkError:
                if not mailbox_rows:
                    complete = False
                    warnings.append("pagination_incomplete")
            except APIError as exc:
                if exc.status_code in {404}:
                    pass
                elif exc.status_code in {401, 403, 429}:
                    complete = False
                    warnings.append(status_warning(exc))
                else:
                    complete = False
                    warnings.append("pagination_incomplete")

            for item in mailbox_rows:
                email = normalize_email(str(item.get("email") or ""))
                if email is None:
                    continue
                usable, reason = _mailbox_usable(item)
                destinations.append(
                    DiscoveredDestination(
                        address=email,
                        usable=usable,
                        unavailable_reason=reason,
                    )
                )

            def _fetch_aliases(page: int) -> FetchedPage:
                items, malformed = self._client.list_aliases_discovery_page(page)
                return FetchedPage(
                    items=items,
                    page=page,
                    last_page=None,
                    page_size=PAGE_SIZE,
                    malformed=malformed,
                )

            walk = collect_pages(_fetch_aliases, first_page=0, require_last_page=False)
            complete = complete and walk.complete
            warnings.extend(walk.warnings)

            for listed in walk.items:
                address = normalize_email(str(listed.get("email") or ""))
                if address is None:
                    continue
                domain = normalize_domain(address)
                if domain:
                    domains.append(DiscoveredDomain(domain=domain, usable=True))
                enabled = listed.get("enabled") is True
                dest_emails: list[str] = []
                try:
                    alias_id = int(listed.get("id"))
                except (TypeError, ValueError):
                    complete = False
                    warnings.append(WARNING_ALIAS_DETAIL_INCOMPLETE)
                    aliases.append(
                        DiscoveredAlias(
                            address=address,
                            enabled=enabled,
                            destination_addresses=[],
                        )
                    )
                    continue
                try:
                    detail = self._client.get_alias(alias_id)
                except (APIError, NetworkError, NotFoundError):
                    complete = False
                    warnings.append(WARNING_ALIAS_DETAIL_INCOMPLETE)
                    aliases.append(
                        DiscoveredAlias(
                            address=address,
                            enabled=enabled,
                            destination_addresses=[],
                        )
                    )
                    continue
                if not isinstance(detail, dict):
                    complete = False
                    warnings.append(WARNING_ALIAS_DETAIL_INCOMPLETE)
                    aliases.append(
                        DiscoveredAlias(
                            address=address,
                            enabled=enabled,
                            destination_addresses=[],
                        )
                    )
                    continue
                if detail.get("enabled") is False:
                    enabled = False
                elif detail.get("enabled") is True:
                    enabled = True
                boxes = _mailbox_dicts_from_alias(detail)
                for box in boxes:
                    email = normalize_email(str(box.get("email") or ""))
                    if email:
                        dest_emails.append(email)
                aliases.append(
                    DiscoveredAlias(
                        address=address,
                        enabled=enabled,
                        destination_addresses=dest_emails,
                    )
                )

            return finalize_document(
                provider=DRIVER_SIMPLELOGIN,
                domains=domains,
                aliases=aliases,
                destinations=destinations,
                complete=complete,
                warnings=warnings,
            )

        try:
            return self._call("discover", _do)
        except APIError as exc:
            return empty_failed_document(DRIVER_SIMPLELOGIN, status_warning(exc))
        except NetworkError:
            return empty_failed_document(DRIVER_SIMPLELOGIN, "network_error")
