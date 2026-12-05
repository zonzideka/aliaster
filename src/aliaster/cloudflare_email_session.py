"""Policy-enforcing facade over Cloudflare Email Routing HTTP.

The private ``CloudflareEmailClient`` talks to the API with **no** allowlist,
readonly, or audit checks. Application code must use
``CloudflareEmailSession`` — the only Cloudflare Email Routing write facade.
Do not re-export the raw client as an Agent API.

Cloudflare Email Routing is inbound-only: it forwards a custom address to a
verified destination. There is no reverse-alias / correspondent-route API.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any, TypeVar

import httpx

from aliaster._cloudflare_email_client import CloudflareEmailClient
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

DEFAULT_BASE_URL = "https://api.cloudflare.com/client/v4"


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


def _rule_match_to(rule: dict[str, Any]) -> str | None:
    matchers = rule.get("matchers")
    if not isinstance(matchers, list):
        return None
    hits: list[str] = []
    for item in matchers:
        if not isinstance(item, dict):
            continue
        if str(item.get("type") or "") != "literal":
            continue
        if str(item.get("field") or "to") != "to":
            continue
        value = _normalize_mailbox_email(str(item.get("value") or ""))
        if value:
            hits.append(value)
    unique = list(dict.fromkeys(hits))
    return unique[0] if len(unique) == 1 else None


def _rule_forward_destinations(rule: dict[str, Any]) -> list[str]:
    actions = rule.get("actions")
    if not isinstance(actions, list):
        return []
    dests: list[str] = []
    for item in actions:
        if not isinstance(item, dict):
            continue
        if str(item.get("type") or "") != "forward":
            continue
        values = item.get("value")
        if isinstance(values, list):
            for raw in values:
                email = _normalize_mailbox_email(str(raw or ""))
                if email:
                    dests.append(email)
        elif isinstance(values, str):
            email = _normalize_mailbox_email(values)
            if email:
                dests.append(email)
    return list(dict.fromkeys(dests))


# RFC3339 date-time (RFC 3339 §5.6): YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)
_RFC3339_DATE_TIME = re.compile(
    r"\A"
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"T"
    r"[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?"
    r"(?:Z|[+-][0-9]{2}:[0-9]{2})"
    r"\Z"
)


def _destination_verified(value: object) -> bool:
    """True only when Address.verified is a strict RFC3339 date-time with timezone.

    Cloudflare's Email Routing Address schema uses ``verified`` as an optional
    date-time string (null means not verified yet), not a boolean. Boolean
    true/false, missing, empty, naive ISO, week dates, compact forms,
    non-RFC3339 separators, and other ISO-like values fail closed.
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text or _RFC3339_DATE_TIME.fullmatch(text) is None:
        return False
    # Z-suffix parsing requires Python 3.11+; requires-python >= 3.11 pins this.
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _destination_for_create(
    destinations: Any,
    *,
    mailbox_email: str | None,
) -> str:
    """Select a verified Cloudflare destination by configured email.

    Never uses list index 0. Missing, unmatched, unverified, or ambiguous
    bindings fail closed. ``verified`` must be a strict RFC3339 date-time
    with timezone.
    """
    if not isinstance(destinations, list) or not destinations:
        raise APIError(400, "no destination address available for routing rule creation")
    expected = _normalize_mailbox_email(mailbox_email)
    if expected is None:
        raise PolicyError("mailbox email binding is required for alias creation")
    hits: list[str] = []
    for item in destinations:
        if not isinstance(item, dict):
            continue
        if not _destination_verified(item.get("verified")):
            continue
        email = _normalize_mailbox_email(str(item.get("email") or ""))
        if email == expected:
            hits.append(email)
    unique = list(dict.fromkeys(hits))
    if len(unique) != 1:
        raise PolicyError(
            "forwarding destination does not uniquely match the configured mailbox email"
        )
    return unique[0]


def _require_existing_rule_destination_match(
    rule: dict[str, Any],
    *,
    mailbox_email: str | None,
) -> None:
    expected = _normalize_mailbox_email(mailbox_email)
    if expected is None:
        raise PolicyError("mailbox email binding is required for alias reuse")
    dests = _rule_forward_destinations(rule)
    if not dests:
        raise PolicyError("existing routing rule destinations are missing")
    if len(dests) != 1:
        raise PolicyError("existing routing rule destination binding is ambiguous")
    if dests[0] != expected:
        raise PolicyError(
            "existing routing rule forwarding destination does not uniquely match "
            "the configured mailbox email"
        )


def _update_body_from_rule(rule: dict[str, Any], *, enabled: bool) -> dict[str, Any]:
    body: dict[str, Any] = {
        "enabled": enabled,
        "matchers": rule.get("matchers") or [],
        "actions": rule.get("actions") or [],
    }
    name = str(rule.get("name") or "").strip()
    if name:
        body["name"] = name
    if rule.get("priority") is not None:
        body["priority"] = rule["priority"]
    return body


@dataclass(frozen=True)
class CloudflareEmailConfig:
    """Runtime Cloudflare Email Routing credentials. Secrets from env only."""

    api_token: str
    zone_id: str = ""
    account_id: str = ""
    base_url: str = DEFAULT_BASE_URL
    domain_allowlist: tuple[str, ...] = ()
    readonly: bool = False
    audit_log_path: Path = field(default_factory=default_audit_log_path)
    discovery_bootstrap: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "base_url",
            validate_base_url(
                self.base_url.rstrip("/"), env_name="CLOUDFLARE_EMAIL_BASE_URL"
            ),
        )
        if self.discovery_bootstrap:
            return
        if not (self.zone_id or "").strip():
            raise ConfigError("CLOUDFLARE_ZONE_ID is required for Cloudflare Email Routing")
        if not (self.account_id or "").strip():
            raise ConfigError(
                "CLOUDFLARE_ACCOUNT_ID is required for Cloudflare Email Routing"
            )

    @classmethod
    def from_env(cls, *, dotenv_path: Path | None = None) -> CloudflareEmailConfig:
        dotenv = load_dotenv(dotenv_path if dotenv_path is not None else Path.cwd() / ".env")
        token = _lookup("CLOUDFLARE_API_TOKEN", dotenv).strip()
        if not token:
            raise ConfigError(
                "CLOUDFLARE_API_TOKEN is required for the Cloudflare Email Routing "
                "AliasProvider. Copy .env.example to .env or export a token with "
                "Email Routing Rules Write. Do not commit .env."
            )
        zone_id = _lookup("CLOUDFLARE_ZONE_ID", dotenv).strip()
        if not zone_id:
            raise ConfigError(
                "CLOUDFLARE_ZONE_ID is required for Cloudflare Email Routing. "
                "Set it from env; do not hardcode zone ids in source."
            )
        account_id = _lookup("CLOUDFLARE_ACCOUNT_ID", dotenv).strip()
        if not account_id:
            raise ConfigError(
                "CLOUDFLARE_ACCOUNT_ID is required for Cloudflare Email Routing. "
                "Set it from env; do not hardcode account ids in source."
            )
        base = _lookup("CLOUDFLARE_EMAIL_BASE_URL", dotenv).strip() or DEFAULT_BASE_URL
        return cls(
            api_token=token,
            zone_id=zone_id,
            account_id=account_id,
            base_url=base.rstrip("/"),
            domain_allowlist=parse_allowlist(
                _lookup("CLOUDFLARE_EMAIL_DOMAIN_ALLOWLIST", dotenv)
            ),
            readonly=_truthy(_lookup("CLOUDFLARE_EMAIL_READONLY", dotenv)),
            audit_log_path=default_audit_log_path(dotenv=dotenv),
        )

    def __repr__(self) -> str:
        return (
            "CloudflareEmailConfig(api_token=***, zone_id=***, account_id=***, "
            f"base_url={self.base_url!r}, domain_allowlist={self.domain_allowlist!r}, "
            f"readonly={self.readonly}, discovery_bootstrap={self.discovery_bootstrap}, "
            f"audit_log_path={self.audit_log_path!r})"
        )

    @classmethod
    def for_discovery_from_env(
        cls, *, dotenv_path: Path | None = None
    ) -> CloudflareEmailConfig:
        """Token-only discovery bootstrap. Zone/account ids are optional hints."""
        dotenv = load_dotenv(dotenv_path if dotenv_path is not None else Path.cwd() / ".env")
        token = _lookup("CLOUDFLARE_API_TOKEN", dotenv).strip()
        if not token:
            raise ConfigError(
                "CLOUDFLARE_API_TOKEN is required for the Cloudflare Email Routing "
                "AliasProvider. Copy .env.example to .env or export a token with "
                "Email Routing Rules Read plus Account/Zone Read for enumeration. "
                "Do not commit .env."
            )
        base = _lookup("CLOUDFLARE_EMAIL_BASE_URL", dotenv).strip() or DEFAULT_BASE_URL
        return cls(
            api_token=token,
            zone_id=_lookup("CLOUDFLARE_ZONE_ID", dotenv).strip(),
            account_id=_lookup("CLOUDFLARE_ACCOUNT_ID", dotenv).strip(),
            base_url=base.rstrip("/"),
            domain_allowlist=(),
            readonly=True,
            audit_log_path=default_audit_log_path(dotenv=dotenv),
            discovery_bootstrap=True,
        )


class CloudflareEmailSession:
    """Guarded client: Cloudflare Email Routing + domain allowlist + audit.

    Empty domain allowlist is deny-all. Zone / account selectors come only
    from config. There is no reverse-alias API; ``create_contact`` does not
    exist.
    """

    _CLOUDFLARE_EMAIL_POLICY_SESSION = True

    def __init__(
        self,
        config: CloudflareEmailConfig,
        *,
        client: CloudflareEmailClient | None = None,
        audit: AuditLog | None = None,
        warn: Callable[[str], None] | None = None,
        discovery: bool = False,
    ) -> None:
        if discovery:
            config = replace(
                config,
                readonly=True,
                domain_allowlist=(),
                discovery_bootstrap=True,
            )
        self.config = config
        self.policy = Policy(config)  # type: ignore[arg-type]
        self._discovery = bool(discovery)
        self._owns_client = client is None
        self._client = client if client is not None else CloudflareEmailClient(config)
        self.audit = audit if audit is not None else AuditLog(
            config.audit_log_path,
            secrets=(config.api_token,) if config.api_token else (),
        )
        self._warn = warn or _default_warn

    @classmethod
    def from_env(
        cls, *, dotenv_path: Path | None = None, **kwargs: Any
    ) -> CloudflareEmailSession:
        return cls(CloudflareEmailConfig.from_env(dotenv_path=dotenv_path), **kwargs)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> CloudflareEmailSession:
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
            raise NetworkError("network error talking to Cloudflare") from None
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

    def _rules_for_email(self, email: str) -> list[dict[str, Any]]:
        target = _normalize_mailbox_email(email)
        if target is None:
            raise PolicyError("alias address is required")
        hits = [
            item
            for item in self._client.list_rules()
            if _rule_match_to(item) == target
        ]
        return hits

    def _resolve_rule(self, identifier: str, *, rule_id: str | None = None) -> dict[str, Any]:
        email = (identifier or "").strip()
        if email:
            self.policy.assert_alias_allowed(email)
        if rule_id:
            detail = self._client.get_rule(rule_id)
            found = _rule_match_to(detail)
            if email and found and found != _normalize_mailbox_email(email):
                raise PolicyError("routing rule id does not match the configured alias address")
            if found:
                self.policy.assert_alias_allowed(found)
            return detail
        if not email or "@" not in email:
            raise PolicyError("alias address is required")
        listed = self._rules_for_email(email)
        if not listed:
            raise NotFoundError("routing rule not found")
        if len(listed) != 1:
            raise PolicyError("existing routing rule match is ambiguous")
        rule_id = str(listed[0].get("id") or "").strip()
        if not rule_id:
            raise PolicyError("existing routing rule detail is missing")
        return self._client.get_rule(rule_id)

    def create_alias(
        self,
        email: str,
        *,
        note: str | None = None,
        mailbox_email: str | None = None,
    ) -> dict[str, Any]:
        """Create a literal-to forwarding rule (idempotent).

        Reuse an existing rule only when it is enabled and uniquely forwards
        to ``mailbox_email``. A disabled rule, missing/ambiguous destination,
        or forwarding mismatch is fail-closed.
        """

        def _do() -> dict[str, Any]:
            self.policy.assert_alias_allowed(email)
            existing = self._rules_for_email(email)
            if existing:
                if len(existing) != 1:
                    raise PolicyError("existing routing rule match is ambiguous")
                listed = dict(existing[0])
                if listed.get("enabled") is not True:
                    raise PolicyError(
                        "existing routing rule is disabled; refuse to activate a disabled vendor alias"
                    )
                rule_id = str(listed.get("id") or "").strip()
                if not rule_id:
                    raise PolicyError("existing routing rule detail is missing")
                detail = self._client.get_rule(rule_id)
                _require_existing_rule_destination_match(detail, mailbox_email=mailbox_email)
                payload = dict(detail)
                payload["email"] = email
                payload.setdefault("id", listed.get("id"))
                payload["existed"] = True
                return payload
            destination = _destination_for_create(
                self._client.list_destinations(), mailbox_email=mailbox_email
            )
            created = self._client.create_rule(
                match_to=email,
                destination=destination,
                name=note,
                enabled=True,
            )
            payload = dict(created)
            payload["email"] = email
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
        """Disable the routing rule. Already-disabled is a no-op (idempotent)."""

        status = "ok"

        def _do() -> dict[str, Any]:
            nonlocal status
            rule = self._resolve_rule(identifier, rule_id=alias_id)
            before = bool(rule.get("enabled"))
            if not before:
                status = "noop"
                return {
                    "id": rule.get("id"),
                    "email": _rule_match_to(rule) or identifier,
                    "enabled": False,
                    "changed": False,
                }
            updated = self._client.update_rule(
                str(rule["id"]), _update_body_from_rule(rule, enabled=False)
            )
            return {
                "id": updated.get("id") or rule.get("id"),
                "email": _rule_match_to(updated) or _rule_match_to(rule) or identifier,
                "enabled": False,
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
        """Enable the routing rule. Already-enabled is a no-op (idempotent)."""

        status = "ok"

        def _do() -> dict[str, Any]:
            nonlocal status
            rule = self._resolve_rule(identifier, rule_id=alias_id)
            before = bool(rule.get("enabled"))
            if before:
                status = "noop"
                return {
                    "id": rule.get("id"),
                    "email": _rule_match_to(rule) or identifier,
                    "enabled": True,
                    "changed": False,
                }
            updated = self._client.update_rule(
                str(rule["id"]), _update_body_from_rule(rule, enabled=True)
            )
            return {
                "id": updated.get("id") or rule.get("id"),
                "email": _rule_match_to(updated) or _rule_match_to(rule) or identifier,
                "enabled": True,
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
            rule = self._resolve_rule(identifier, rule_id=alias_id)
            self._client.delete_rule(str(rule["id"]))
            return {
                "id": rule.get("id"),
                "email": _rule_match_to(rule) or identifier,
                "deleted": True,
            }

        return self._call(
            "alias.delete",
            _do,
            alias=identifier,
            write=True,
            mutation=True,
        )

    def discover(self):
        """Read-only onboarding enumeration with token-only account/zone bootstrap."""
        from aliaster.discovery import (
            DRIVER_CLOUDFLARE,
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
            WARNING_CF_ENUMERATION_UNAVAILABLE,
            WARNING_RATE_LIMITED,
            WARNING_UNAUTHORIZED,
            WARNING_UNVERIFIED,
            WARNING_DISABLED,
        )
        from aliaster.slctl.exceptions import APIError, NetworkError, NotFoundError

        def _walk(fetch, *, first_page: int = 1):
            return collect_pages(fetch, first_page=first_page, require_last_page=True)

        def _do():
            warnings: list[str] = []
            complete = True
            domains: list[DiscoveredDomain] = []
            destinations: list[DiscoveredDestination] = []
            aliases: list[DiscoveredAlias] = []

            def _fetch_accounts(page: int) -> FetchedPage:
                items, last_page, malformed = self._client.list_accounts_discovery_page(page)
                return FetchedPage(
                    items=items, page=page, last_page=last_page, malformed=malformed
                )

            def _fetch_zones(page: int) -> FetchedPage:
                items, last_page, malformed = self._client.list_zones_discovery_page(page)
                return FetchedPage(
                    items=items, page=page, last_page=last_page, malformed=malformed
                )

            acc_walk = _walk(_fetch_accounts)
            zone_walk = _walk(_fetch_zones)
            listing_blocked = (
                WARNING_UNAUTHORIZED in acc_walk.warnings
                or WARNING_UNAUTHORIZED in zone_walk.warnings
                or WARNING_RATE_LIMITED in acc_walk.warnings
                or WARNING_RATE_LIMITED in zone_walk.warnings
            )
            hinted_account = (self.config.account_id or "").strip()
            hinted_zone = (self.config.zone_id or "").strip()
            # Internal selectors only — never copied into the discovery document.
            accounts: list[str] = []
            zones: list[tuple[str, str, str]] = []  # zone_id, account_id, name

            if listing_blocked:
                complete = False
                if hinted_account and hinted_zone:
                    accounts = [hinted_account]
                    zones = [(hinted_zone, hinted_account, "")]
                    warnings.append(WARNING_CF_ENUMERATION_UNAVAILABLE)
                else:
                    code = (
                        WARNING_RATE_LIMITED
                        if WARNING_RATE_LIMITED in acc_walk.warnings
                        or WARNING_RATE_LIMITED in zone_walk.warnings
                        else WARNING_UNAUTHORIZED
                    )
                    return empty_failed_document(DRIVER_CLOUDFLARE, code)
            else:
                complete = complete and acc_walk.complete and zone_walk.complete
                warnings.extend(acc_walk.warnings)
                warnings.extend(zone_walk.warnings)
                for item in acc_walk.items:
                    aid = str(item.get("id") or "").strip()
                    if aid:
                        accounts.append(aid)
                for item in zone_walk.items:
                    zid = str(item.get("id") or "").strip()
                    name = str(item.get("name") or "").strip()
                    account = item.get("account") if isinstance(item.get("account"), dict) else {}
                    aid = str(account.get("id") or "").strip()
                    if zid:
                        zones.append((zid, aid, name))
                if hinted_account and hinted_account not in accounts:
                    accounts.append(hinted_account)
                if hinted_zone and not any(z[0] == hinted_zone for z in zones):
                    zones.append((hinted_zone, hinted_account, ""))
                if not zones and not accounts:
                    complete = False
                    warnings.append(WARNING_CF_ENUMERATION_UNAVAILABLE)

            seen_accounts: set[str] = set()
            for aid in accounts:
                if not aid or aid in seen_accounts:
                    continue
                seen_accounts.add(aid)

                def _fetch_dests(page: int, account_id: str = aid) -> FetchedPage:
                    items, last_page, malformed = self._client.list_destinations_discovery_page(
                        page, account_id=account_id
                    )
                    return FetchedPage(
                        items=items, page=page, last_page=last_page, malformed=malformed
                    )

                dest_walk = _walk(_fetch_dests)
                complete = complete and dest_walk.complete
                warnings.extend(dest_walk.warnings)
                for item in dest_walk.items:
                    email = normalize_email(str(item.get("email") or ""))
                    if email is None:
                        continue
                    usable = _destination_verified(item.get("verified"))
                    destinations.append(
                        DiscoveredDestination(
                            address=email,
                            usable=usable,
                            unavailable_reason=None if usable else WARNING_UNVERIFIED,
                        )
                    )

            seen_zones: set[str] = set()
            for zid, aid, zone_name in zones:
                if not zid or zid in seen_zones:
                    continue
                seen_zones.add(zid)
                routing_name = zone_name
                routing_enabled = True
                try:
                    settings = self._client.get_email_routing(zid)
                    routing_name = str(settings.get("name") or routing_name or "").strip()
                    if settings.get("enabled") is False:
                        routing_enabled = False
                except NotFoundError:
                    routing_enabled = False
                except APIError as exc:
                    if exc.status_code in {401, 403, 429}:
                        complete = False
                        warnings.append(status_warning(exc))
                        continue
                    complete = False
                    routing_enabled = False
                    warnings.append(status_warning(exc))
                except NetworkError:
                    complete = False
                    warnings.append("network_error")
                    continue
                domain = normalize_domain(routing_name)
                if domain:
                    domains.append(
                        DiscoveredDomain(
                            domain=domain,
                            usable=routing_enabled,
                            unavailable_reason=None if routing_enabled else WARNING_DISABLED,
                        )
                    )

                def _fetch_rules(page: int, zone_id: str = zid) -> FetchedPage:
                    items, last_page, malformed = self._client.list_rules_discovery_page(
                        page, zone_id=zone_id
                    )
                    return FetchedPage(
                        items=items, page=page, last_page=last_page, malformed=malformed
                    )

                try:
                    rule_walk = _walk(_fetch_rules)
                except APIError as exc:
                    complete = False
                    warnings.append(status_warning(exc))
                    continue
                complete = complete and rule_walk.complete
                warnings.extend(rule_walk.warnings)
                for rule in rule_walk.items:
                    if not isinstance(rule, dict):
                        continue
                    address = _rule_match_to(rule)
                    if address is None:
                        continue
                    enabled = rule.get("enabled") is True
                    dests = _rule_forward_destinations(rule)
                    aliases.append(
                        DiscoveredAlias(
                            address=address,
                            enabled=enabled,
                            destination_addresses=dests,
                        )
                    )
                    alias_domain = normalize_domain(address)
                    if alias_domain:
                        domains.append(
                            DiscoveredDomain(
                                domain=alias_domain,
                                usable=routing_enabled,
                                unavailable_reason=None if routing_enabled else WARNING_DISABLED,
                            )
                        )

            return finalize_document(
                provider=DRIVER_CLOUDFLARE,
                domains=domains,
                aliases=aliases,
                destinations=destinations,
                complete=complete,
                warnings=warnings,
            )

        try:
            return self._call("discover", _do)
        except APIError as exc:
            return empty_failed_document(DRIVER_CLOUDFLARE, status_warning(exc))
        except NetworkError:
            return empty_failed_document(DRIVER_CLOUDFLARE, "network_error")
