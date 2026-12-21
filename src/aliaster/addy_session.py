"""Policy-enforcing facade over the low-level addy.io HTTP client.

The private ``AddyClient`` (``aliaster._addy_client``) talks to the API
with **no** allowlist, readonly, or audit checks. Application code must use
``AddySession`` — the only addy.io write facade. Do not re-export the raw
client as an Agent API.
"""

from __future__ import annotations

import os
import sys
from dataclasses import replace
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

import httpx

from aliaster._addy_client import AddyClient
from aliaster.slctl.audit import AuditLog
from aliaster.slctl.config import (
    default_audit_log_path,
    load_dotenv,
    parse_allowlist,
    validate_base_url,
)
from aliaster.slctl.exceptions import APIError, ConfigError, NetworkError, NotFoundError, PolicyError, SlctlError
from aliaster.slctl.policy import Policy

T = TypeVar("T")

DEFAULT_BASE_URL = "https://app.addy.io"


def _truthy(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _lookup(name: str, dotenv: dict[str, str], default: str = "") -> str:
    if name in os.environ:
        return os.environ[name]
    return dotenv.get(name, default)


def _default_warn(message: str) -> None:
    print(message, file=sys.stderr)


def _normalize_mailbox_email(raw: str | None) -> str | None:
    text = (raw or "").strip().lower()
    if not text or text.count("@") != 1:
        return None
    local, _, host = text.partition("@")
    host = host.strip().strip(".")
    if not local or not host:
        return None
    return f"{local}@{host}"


def _recipient_id_for_create(
    recipients: Any,
    *,
    mailbox_email: str | None,
) -> str:
    """Select the addy.io forwarding recipient by configured email.

    Never uses list index 0. Missing, unmatched, or ambiguous bindings
    fail closed. Unverified recipients are ignored.
    """
    if not isinstance(recipients, list) or not recipients:
        raise APIError(400, "no recipient available for alias creation")
    expected = _normalize_mailbox_email(mailbox_email)
    if expected is None:
        raise PolicyError("mailbox email binding is required for alias creation")
    hits: list[str] = []
    for item in recipients:
        if not isinstance(item, dict):
            continue
        recipient_id = str(item.get("id") or "").strip()
        if not recipient_id:
            continue
        if not item.get("email_verified_at"):
            continue
        email = _normalize_mailbox_email(str(item.get("email") or ""))
        if email == expected:
            hits.append(recipient_id)
    unique = list(dict.fromkeys(hits))
    if len(unique) != 1:
        raise PolicyError(
            "forwarding recipient does not uniquely match the configured mailbox email"
        )
    return unique[0]


def _require_existing_alias_recipient_match(
    alias: dict[str, Any],
    *,
    mailbox_email: str | None,
) -> None:
    """Fail closed unless the existing alias uniquely forwards to mailbox_email."""
    expected = _normalize_mailbox_email(mailbox_email)
    if expected is None:
        raise PolicyError("mailbox email binding is required for alias reuse")
    raw = alias.get("recipients")
    if not isinstance(raw, list) or not raw:
        raise PolicyError("existing alias recipients are missing")
    emails: list[str] = []
    for item in raw:
        if not isinstance(item, dict):
            raise PolicyError("existing alias recipients are missing")
        email = _normalize_mailbox_email(str(item.get("email") or ""))
        if email is None:
            raise PolicyError("existing alias recipients are missing")
        emails.append(email)
    unique = list(dict.fromkeys(emails))
    if len(unique) != 1:
        raise PolicyError("existing alias recipient binding is ambiguous")
    if unique[0] != expected:
        raise PolicyError(
            "existing alias forwarding recipient does not uniquely match "
            "the configured mailbox email"
        )


@dataclass(frozen=True)
class AddyConfig:
    """Runtime addy.io credentials and policy knobs. Secrets from env only."""

    api_key: str
    base_url: str = DEFAULT_BASE_URL
    domain_allowlist: tuple[str, ...] = ()
    readonly: bool = False
    audit_log_path: Path = field(default_factory=default_audit_log_path)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "base_url",
            validate_base_url(self.base_url.rstrip("/"), env_name="ADDY_BASE_URL"),
        )

    @classmethod
    def from_env(cls, *, dotenv_path: Path | None = None) -> AddyConfig:
        dotenv = load_dotenv(dotenv_path if dotenv_path is not None else Path.cwd() / ".env")
        api_key = _lookup("ADDY_API_KEY", dotenv).strip()
        if not api_key:
            raise ConfigError(
                "ADDY_API_KEY is required for the addy.io AliasProvider. "
                "Copy .env.example to .env or export the key from addy.io "
                "Settings → API. Do not commit .env."
            )
        base = _lookup("ADDY_BASE_URL", dotenv).strip() or DEFAULT_BASE_URL
        return cls(
            api_key=api_key,
            base_url=base.rstrip("/"),
            domain_allowlist=parse_allowlist(_lookup("ADDY_DOMAIN_ALLOWLIST", dotenv)),
            readonly=_truthy(_lookup("ADDY_READONLY", dotenv)),
            audit_log_path=default_audit_log_path(dotenv=dotenv),
        )

    def __repr__(self) -> str:
        return (
            f"AddyConfig(api_key=***, base_url={self.base_url!r}, "
            f"domain_allowlist={self.domain_allowlist!r}, readonly={self.readonly}, "
            f"audit_log_path={self.audit_log_path!r})"
        )


class AddySession:
    """Guarded client: addy.io HTTP + domain allowlist + readonly + audit.

    This is the only application write facade for addy.io. Do not construct
    ``AddyClient`` yourself. Empty domain allowlist is deny-all.
    """

    _ADDY_POLICY_SESSION = True

    def __init__(
        self,
        config: AddyConfig,
        *,
        client: AddyClient | None = None,
        audit: AuditLog | None = None,
        warn: Callable[[str], None] | None = None,
        discovery: bool = False,
    ) -> None:
        if discovery:
            config = replace(config, readonly=True, domain_allowlist=())
        self.config = config
        self.policy = Policy(config)  # type: ignore[arg-type]
        self._discovery = bool(discovery)
        self._owns_client = client is None
        self._client = client if client is not None else AddyClient(config)
        self.audit = audit if audit is not None else AuditLog(
            config.audit_log_path, secrets=(config.api_key,) if config.api_key else ()
        )
        self._warn = warn or _default_warn

    @classmethod
    def from_env(cls, *, dotenv_path: Path | None = None, **kwargs: Any) -> AddySession:
        return cls(AddyConfig.from_env(dotenv_path=dotenv_path), **kwargs)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> AddySession:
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
            raise NetworkError("network error talking to addy.io") from None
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

    def _resolve_alias(self, identifier: str, *, alias_id: str | None = None) -> dict[str, Any]:
        email = (identifier or "").strip()
        if email:
            self.policy.assert_alias_allowed(email)
        if alias_id:
            detail = self._client.get_alias(alias_id)
            found_email = str(detail.get("email") or "")
            if email and found_email.lower() != email.lower():
                raise PolicyError("alias id does not match the configured alias address")
            if found_email:
                self.policy.assert_alias_allowed(found_email)
            return detail
        if not email or "@" not in email:
            raise PolicyError("alias address is required")
        listed = [
            item
            for item in self.policy.filter_aliases(self._client.list_aliases(search=email))
            if str(item.get("email") or "").lower() == email.lower()
        ]
        if not listed:
            raise NotFoundError("alias not found")
        if len(listed) != 1:
            raise PolicyError("existing alias match is ambiguous")
        listed_id = str(listed[0].get("id") or "").strip()
        if not listed_id:
            raise PolicyError("existing alias detail is missing")
        return self._client.get_alias(listed_id)

    def create_alias(
        self,
        email: str,
        *,
        note: str | None = None,
        mailbox_email: str | None = None,
    ) -> dict[str, Any]:
        """Create a custom alias on an allowlisted domain (idempotent).

        If the alias already exists on the account, reuse it only when it is
        active and its forwarding recipient uniquely matches ``mailbox_email``.
        A deactivated vendor alias, missing/ambiguous recipient, or forwarding
        mismatch is fail-closed.
        """

        def _do() -> dict[str, Any]:
            self.policy.assert_alias_allowed(email)
            local, _, domain = email.partition("@")
            existing = [
                item
                for item in self.policy.filter_aliases(self._client.list_aliases(search=email))
                if str(item.get("email") or "").lower() == email.lower()
            ]
            if existing:
                if len(existing) != 1:
                    raise PolicyError("existing alias match is ambiguous")
                listed = dict(existing[0])
                if listed.get("active") is not True:
                    raise PolicyError(
                        "existing alias is disabled; refuse to activate a disabled vendor alias"
                    )
                alias_id = str(listed.get("id") or "").strip()
                if not alias_id:
                    raise PolicyError("existing alias detail is missing")
                detail = self._client.get_alias(alias_id)
                _require_existing_alias_recipient_match(detail, mailbox_email=mailbox_email)
                payload = dict(detail)
                payload.setdefault("email", listed.get("email"))
                payload.setdefault("id", listed.get("id"))
                payload["existed"] = True
                return payload
            recipient_id = _recipient_id_for_create(
                self._client.list_recipients(), mailbox_email=mailbox_email
            )
            created = self._client.create_alias(
                domain=domain,
                local_part=local,
                description=note,
                recipient_ids=[recipient_id],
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

    def disable_alias(self, identifier: str, *, alias_id: str | None = None) -> dict[str, Any]:
        """Deactivate forwarding. Already-inactive is a no-op (idempotent)."""

        status = "ok"

        def _do() -> dict[str, Any]:
            nonlocal status
            alias = self._resolve_alias(identifier, alias_id=alias_id)
            before = bool(alias.get("active"))
            if not before:
                status = "noop"
                return {
                    "id": alias.get("id"),
                    "email": alias.get("email"),
                    "active": False,
                    "changed": False,
                }
            self._client.deactivate_alias(str(alias["id"]))
            return {
                "id": alias.get("id"),
                "email": alias.get("email"),
                "active": False,
                "changed": True,
            }

        return self._call(
            "alias.disable",
            _do,
            alias=identifier,
            write=True,
            mutation=True,
            ok_status_fn=lambda: status,
        )

    def enable_alias(self, identifier: str, *, alias_id: str | None = None) -> dict[str, Any]:
        """Reactivate forwarding. Already-active is a no-op (idempotent)."""

        status = "ok"

        def _do() -> dict[str, Any]:
            nonlocal status
            alias = self._resolve_alias(identifier, alias_id=alias_id)
            before = bool(alias.get("active"))
            if before:
                status = "noop"
                return {
                    "id": alias.get("id"),
                    "email": alias.get("email"),
                    "active": True,
                    "changed": False,
                }
            self._client.activate_alias(str(alias["id"]))
            return {
                "id": alias.get("id"),
                "email": alias.get("email"),
                "active": True,
                "changed": True,
            }

        return self._call(
            "alias.enable",
            _do,
            alias=identifier,
            write=True,
            mutation=True,
            ok_status_fn=lambda: status,
        )

    def delete_alias(self, identifier: str, *, alias_id: str | None = None) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            alias = self._resolve_alias(identifier, alias_id=alias_id)
            self._client.delete_alias(str(alias["id"]))
            return {"id": alias.get("id"), "email": alias.get("email"), "deleted": True}

        return self._call(
            "alias.delete",
            _do,
            alias=identifier,
            write=True,
            mutation=True,
        )

    def discover(self):
        """Read-only onboarding enumeration. Writes stay deny-all."""
        from aliaster.discovery import (
            DRIVER_ADDY,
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
            WARNING_DISABLED,
            WARNING_RATE_LIMITED,
            WARNING_UNAUTHORIZED,
            WARNING_UNVERIFIED,
        )
        from aliaster.slctl.exceptions import APIError, NetworkError, NotFoundError

        def _recipient_usable(item: dict[str, Any]) -> tuple[bool, str | None]:
            if not item.get("email_verified_at"):
                return False, WARNING_UNVERIFIED
            if item.get("active") is False:
                return False, WARNING_DISABLED
            return True, None

        def _domain_usable(item: dict[str, Any]) -> tuple[bool, str | None]:
            if item.get("active") is False:
                return False, WARNING_DISABLED
            if "domain_verified_at" in item and not item.get("domain_verified_at"):
                return False, WARNING_UNVERIFIED
            return True, None

        def _do():
            warnings: list[str] = []
            complete = True
            domains: list[DiscoveredDomain] = []
            destinations: list[DiscoveredDestination] = []
            aliases: list[DiscoveredAlias] = []

            def _fetch_recipients(page: int) -> FetchedPage:
                items, last_page, malformed = self._client.list_recipients_page(page)
                return FetchedPage(
                    items=items,
                    page=page,
                    last_page=last_page,
                    malformed=malformed,
                )

            rec_walk = collect_pages(_fetch_recipients, first_page=1, require_last_page=True)
            complete = complete and rec_walk.complete
            warnings.extend(rec_walk.warnings)
            if WARNING_UNAUTHORIZED in rec_walk.warnings or WARNING_RATE_LIMITED in rec_walk.warnings:
                code = (
                    WARNING_UNAUTHORIZED
                    if WARNING_UNAUTHORIZED in rec_walk.warnings
                    else WARNING_RATE_LIMITED
                )
                return empty_failed_document(DRIVER_ADDY, code, complete=False)
            for item in rec_walk.items:
                email = normalize_email(str(item.get("email") or ""))
                if email is None:
                    continue
                usable, reason = _recipient_usable(item)
                destinations.append(
                    DiscoveredDestination(
                        address=email,
                        usable=usable,
                        unavailable_reason=reason,
                    )
                )

            def _fetch_domains(page: int) -> FetchedPage:
                items, last_page, malformed = self._client.list_domains_page(page)
                return FetchedPage(
                    items=items,
                    page=page,
                    last_page=last_page,
                    malformed=malformed,
                )

            try:
                dom_walk = collect_pages(_fetch_domains, first_page=1, require_last_page=True)
                complete = complete and dom_walk.complete
                warnings.extend(dom_walk.warnings)
                for item in dom_walk.items:
                    domain = normalize_domain(str(item.get("domain") or item.get("domain_name") or ""))
                    if domain is None:
                        continue
                    usable, reason = _domain_usable(item)
                    domains.append(
                        DiscoveredDomain(domain=domain, usable=usable, unavailable_reason=reason)
                    )
            except APIError as exc:
                if exc.status_code in {401, 403, 429}:
                    return empty_failed_document(DRIVER_ADDY, status_warning(exc))
                complete = False
                warnings.append("pagination_incomplete")

            def _fetch_aliases(page: int) -> FetchedPage:
                items, last_page, malformed = self._client.list_aliases_discovery_page(page)
                return FetchedPage(
                    items=items,
                    page=page,
                    last_page=last_page,
                    malformed=malformed,
                )

            alias_walk = collect_pages(_fetch_aliases, first_page=1, require_last_page=True)
            complete = complete and alias_walk.complete
            warnings.extend(alias_walk.warnings)
            if WARNING_UNAUTHORIZED in alias_walk.warnings or WARNING_RATE_LIMITED in alias_walk.warnings:
                complete = False

            for listed in alias_walk.items:
                address = normalize_email(str(listed.get("email") or ""))
                if address is None:
                    continue
                domain = normalize_domain(address)
                if domain:
                    domains.append(DiscoveredDomain(domain=domain, usable=True))
                enabled = listed.get("active") is True
                dest_emails: list[str] = []
                detail = listed
                raw_recipients = listed.get("recipients")
                need_detail = not isinstance(raw_recipients, list)
                alias_id = str(listed.get("id") or "").strip()
                if need_detail:
                    if not alias_id:
                        complete = False
                        warnings.append(WARNING_ALIAS_DETAIL_INCOMPLETE)
                    else:
                        try:
                            detail = self._client.get_alias(alias_id)
                        except (APIError, NetworkError, NotFoundError):
                            complete = False
                            warnings.append(WARNING_ALIAS_DETAIL_INCOMPLETE)
                            detail = listed
                recs = detail.get("recipients") if isinstance(detail, dict) else None
                if isinstance(recs, list):
                    for rec in recs:
                        if not isinstance(rec, dict):
                            continue
                        email = normalize_email(str(rec.get("email") or ""))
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
                provider=DRIVER_ADDY,
                domains=domains,
                aliases=aliases,
                destinations=destinations,
                complete=complete,
                warnings=warnings,
            )

        try:
            return self._call("discover", _do)
        except APIError as exc:
            return empty_failed_document(DRIVER_ADDY, status_warning(exc))
        except NetworkError:
            return empty_failed_document(DRIVER_ADDY, "network_error")
