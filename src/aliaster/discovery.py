"""Provider-neutral AliasProvider discovery (Slice 3).

Trusted onboarding/operator API implemented by the three guarded session
facades. Not an Agent or MCP tool. Output is versioned and limited to
public addresses/domains, booleans, capability names, completeness, and
sanitized warnings.

Raw HTTP clients are never imported here. Sessions open their own
transports. Discovery always runs under an explicit read-only bootstrap
policy: enumeration is allowed without a runtime domain allowlist; every
write stays denied until confirmed domains enter normal runtime policy.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from aliaster.agent import AGENT_FORBIDDEN_FIELDS
from aliaster.alias_provider import (
    ADDY_AVAILABLE,
    CLOUDFLARE_AVAILABLE,
    DRIVER_ADDY,
    DRIVER_ALIASES,
    DRIVER_CLOUDFLARE,
    DRIVER_SIMPLELOGIN,
    SIMPLELOGIN_AVAILABLE,
)
from aliaster.credential_contract import normalize_provider, provider_vault_env_key
from aliaster.errors import TemplateError, TemplateSecretError
from aliaster.exceptions import IdentityConfigError
from aliaster.redact import assert_payload_secret_free
from aliaster.slctl.exceptions import APIError, ConfigError, NetworkError, PolicyError, SlctlError

DISCOVERY_VERSION = 1
MAX_DISCOVERY_PAGES = 200

# Stable, sanitized warning/setup codes. Never raw vendor messages.
WARNING_UNAUTHORIZED = "unauthorized"
WARNING_RATE_LIMITED = "rate_limited"
WARNING_PAGINATION_INCOMPLETE = "pagination_incomplete"
WARNING_MALFORMED_PAGINATION = "malformed_pagination"
WARNING_PAGINATION_TRUNCATED = "pagination_truncated"
WARNING_ALIAS_DETAIL_INCOMPLETE = "alias_detail_incomplete"
WARNING_DUPLICATE_ADDRESS = "duplicate_address"
WARNING_AMBIGUOUS_BINDING = "ambiguous_binding"
WARNING_CF_ENUMERATION_UNAVAILABLE = "cloudflare_enumeration_unavailable"
WARNING_NO_USABLE_DESTINATIONS = "no_usable_destinations"
WARNING_NETWORK = "network_error"
WARNING_UNVERIFIED = "unverified"
WARNING_DISABLED = "disabled"
WARNING_INACTIVE = "inactive"

SANITIZED_WARNINGS: frozenset[str] = frozenset(
    {
        WARNING_UNAUTHORIZED,
        WARNING_RATE_LIMITED,
        WARNING_PAGINATION_INCOMPLETE,
        WARNING_MALFORMED_PAGINATION,
        WARNING_PAGINATION_TRUNCATED,
        WARNING_ALIAS_DETAIL_INCOMPLETE,
        WARNING_DUPLICATE_ADDRESS,
        WARNING_AMBIGUOUS_BINDING,
        WARNING_CF_ENUMERATION_UNAVAILABLE,
        WARNING_NO_USABLE_DESTINATIONS,
        WARNING_NETWORK,
        WARNING_UNVERIFIED,
        WARNING_DISABLED,
        WARNING_INACTIVE,
    }
)

SETUP_BLOCK_NO_USABLE_DESTINATIONS = "no_usable_destinations"
NEXT_ACTION_REDISCOVER = "rediscover"

NO_USABLE_DESTINATION_MESSAGES: dict[str, str] = {
    DRIVER_SIMPLELOGIN: (
        "No usable SimpleLogin mailbox is configured. Add and verify a "
        "forwarding mailbox in SimpleLogin, then re-run discovery. "
        "Free-text email entry is not available."
    ),
    DRIVER_ADDY: (
        "No usable addy.io recipient is configured. Add and verify a "
        "recipient in addy.io, then re-run discovery. Free-text email "
        "entry is not available."
    ),
    DRIVER_CLOUDFLARE: (
        "No verified Cloudflare Email Routing destination is configured. "
        "Add and verify a destination address in Cloudflare, then re-run "
        "discovery. Free-text email entry is not available."
    ),
}

PROVIDER_CAPABILITIES: dict[str, frozenset[Any]] = {
    DRIVER_SIMPLELOGIN: SIMPLELOGIN_AVAILABLE,
    DRIVER_ADDY: ADDY_AVAILABLE,
    DRIVER_CLOUDFLARE: CLOUDFLARE_AVAILABLE,
}

# Keys that must never appear at any depth of serialized discovery output,
# persisted answers, or generated config.
DISCOVERY_FORBIDDEN_FIELDS: frozenset[str] = AGENT_FORBIDDEN_FIELDS | frozenset(
    {
        "id",
        "alias_id",
        "mailbox_id",
        "mailbox_ids",
        "recipient_id",
        "recipient_ids",
        "contact_id",
        "contact_ids",
        "zone_id",
        "account_id",
        "rule_id",
        "destination_id",
        "vendor_id",
        "provider_alias_id",
        "provider_contact_id",
        "signed_suffix",
        "suffixes",
        "contacts",
        "reverse_alias",
        "reverse_alias_address",
        "api_key",
        "apikey",
        "token",
        "tokens",
        "access_token",
        "refresh_token",
        "client_secret",
        "password",
        "secret",
        "credentials",
        "raw",
        "payload",
        "response",
        "headers",
        "authorization",
        "authentication",
        "SIMPLELOGIN_API_KEY",
        "ADDY_API_KEY",
        "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_ZONE_ID",
        "CLOUDFLARE_ACCOUNT_ID",
        "GMAIL_OAUTH_TOKEN_PATH",
        "mailbox_credential",
        "oauth_token",
        "credential",
        "mailbox_account",
        "transport_to",
        "request",
        "result_info",
        "meta",
    }
)

_ALLOWED_ROOT_KEYS: frozenset[str] = frozenset(
    {
        "version",
        "provider",
        "capabilities",
        "domains",
        "aliases",
        "destinations",
        "complete",
        "warnings",
        "setup_blocked",
        "setup_block_code",
        "message",
        "next_action",
        "free_text_destination",
        "usable_destination_count",
    }
)
_ALLOWED_DOMAIN_KEYS: frozenset[str] = frozenset(
    {"domain", "usable", "unavailable_reason"}
)
_ALLOWED_ALIAS_KEYS: frozenset[str] = frozenset(
    {"address", "enabled", "destination_addresses"}
)
_ALLOWED_DESTINATION_KEYS: frozenset[str] = frozenset(
    {"address", "usable", "bound_aliases", "unavailable_reason"}
)


class DiscoveryError(TemplateError):
    """Discovery failed closed. Message is sanitized (no secrets/vendor IDs)."""

    code = "discovery_error"


@dataclass(frozen=True)
class FetchedPage:
    """One provider page. ``last_page`` is None when pagination metadata is missing."""

    items: list[Any]
    page: int
    last_page: int | None = None
    page_size: int | None = None
    malformed: bool = False


@dataclass
class PageWalk:
    items: list[Any] = field(default_factory=list)
    complete: bool = True
    warnings: list[str] = field(default_factory=list)


def _unique_warnings(values: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in values:
        text = str(item or "").strip()
        if text not in SANITIZED_WARNINGS:
            text = WARNING_PAGINATION_INCOMPLETE
        if text not in seen:
            seen.add(text)
            out.append(text)
    return out


def collect_pages(
    fetch: Callable[[int], FetchedPage],
    *,
    first_page: int = 1,
    max_pages: int = MAX_DISCOVERY_PAGES,
    require_last_page: bool = False,
) -> PageWalk:
    """Walk pages until done. Truncation or malformed metadata → complete False.

    Never treats a partial walk as an authoritative full list. ``require_last_page``
    is for APIs that publish last-page/total metadata (addy.io, Cloudflare).
    SimpleLogin-style feeds pass False and use a short/empty page as the stop.
    """
    walk = PageWalk()
    page = first_page
    seen_pages = 0
    expected_last: int | None = None
    while seen_pages < max_pages:
        try:
            batch = fetch(page)
        except APIError as exc:
            if exc.status_code in {401, 403}:
                walk.complete = False
                walk.warnings = _unique_warnings([*walk.warnings, WARNING_UNAUTHORIZED])
                return walk
            if exc.status_code == 429:
                walk.complete = False
                walk.warnings = _unique_warnings([*walk.warnings, WARNING_RATE_LIMITED])
                return walk
            walk.complete = False
            walk.warnings = _unique_warnings([*walk.warnings, WARNING_PAGINATION_INCOMPLETE])
            return walk
        except NetworkError:
            walk.complete = False
            walk.warnings = _unique_warnings([*walk.warnings, WARNING_NETWORK])
            return walk
        if batch.malformed:
            walk.complete = False
            walk.warnings = _unique_warnings([*walk.warnings, WARNING_MALFORMED_PAGINATION])
            # Keep any well-typed items already on this page.
            walk.items.extend(item for item in batch.items if isinstance(item, dict))
            return walk
        items = [item for item in batch.items if isinstance(item, dict)]
        if len(items) != len(batch.items):
            walk.complete = False
            walk.warnings = _unique_warnings([*walk.warnings, WARNING_MALFORMED_PAGINATION])
        walk.items.extend(items)
        seen_pages += 1
        if batch.last_page is not None:
            try:
                last = int(batch.last_page)
            except (TypeError, ValueError):
                walk.complete = False
                walk.warnings = _unique_warnings([*walk.warnings, WARNING_MALFORMED_PAGINATION])
                return walk
            if last < first_page:
                walk.complete = False
                walk.warnings = _unique_warnings([*walk.warnings, WARNING_MALFORMED_PAGINATION])
                return walk
            expected_last = last
        elif require_last_page:
            walk.complete = False
            walk.warnings = _unique_warnings([*walk.warnings, WARNING_MALFORMED_PAGINATION])
            return walk

        if expected_last is not None:
            if page >= expected_last:
                return walk
            if not items:
                walk.complete = False
                walk.warnings = _unique_warnings([*walk.warnings, WARNING_PAGINATION_TRUNCATED])
                return walk
            page += 1
            continue

        # No last-page metadata (SimpleLogin): empty page ends the walk.
        # A short non-empty page is the last page when page_size is known.
        if not items:
            return walk
        size = batch.page_size
        if size is not None and len(items) < size:
            return walk
        if size is None:
            # Cannot prove this was the last page.
            walk.complete = False
            walk.warnings = _unique_warnings([*walk.warnings, WARNING_PAGINATION_INCOMPLETE])
            return walk
        page += 1

    walk.complete = False
    walk.warnings = _unique_warnings([*walk.warnings, WARNING_PAGINATION_TRUNCATED])
    return walk


def normalize_email(raw: str | None) -> str | None:
    text = (raw or "").strip().lower()
    if not text or text.count("@") != 1:
        return None
    local, _, host = text.partition("@")
    host = host.strip().strip(".")
    if not local or not host:
        return None
    return f"{local}@{host}"


def normalize_domain(raw: str | None) -> str | None:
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


def capabilities_for(provider: str) -> list[str]:
    driver = DRIVER_ALIASES.get(provider.strip().lower(), provider.strip().lower())
    caps = PROVIDER_CAPABILITIES.get(driver, frozenset())
    return sorted(cap.value if hasattr(cap, "value") else str(cap) for cap in caps)


def _collect_forbidden_keys(value: Any, *, acc: list[str], path: str = "$") -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_s = str(key)
            here = f"{path}.{key_s}"
            if key_s in DISCOVERY_FORBIDDEN_FIELDS:
                acc.append(here)
            _collect_forbidden_keys(item, acc=acc, path=here)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _collect_forbidden_keys(item, acc=acc, path=f"{path}[{index}]")


def forbidden_fields_at(value: Any) -> list[str]:
    hits: list[str] = []
    _collect_forbidden_keys(value, acc=hits)
    return hits


def assert_discovery_public(value: Any, *, what: str = "discovery") -> None:
    hits = forbidden_fields_at(value)
    if hits:
        raise DiscoveryError(
            f"refusing to emit forbidden field in {what}: {hits[0]}"
        )


def _reason(code: str | None) -> str | None:
    if not code:
        return None
    return code if code in SANITIZED_WARNINGS else WARNING_PAGINATION_INCOMPLETE


@dataclass
class DiscoveredDomain:
    domain: str
    usable: bool = True
    unavailable_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "usable": bool(self.usable),
            "unavailable_reason": _reason(self.unavailable_reason) if not self.usable else None,
        }


@dataclass
class DiscoveredAlias:
    address: str
    enabled: bool = True
    destination_addresses: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        dests = list(dict.fromkeys(self.destination_addresses))
        return {
            "address": self.address,
            "enabled": bool(self.enabled),
            "destination_addresses": dests,
        }


@dataclass
class DiscoveredDestination:
    address: str
    usable: bool = True
    bound_aliases: list[str] = field(default_factory=list)
    unavailable_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "usable": bool(self.usable),
            "bound_aliases": list(dict.fromkeys(self.bound_aliases)),
            "unavailable_reason": _reason(self.unavailable_reason) if not self.usable else None,
        }


@dataclass
class DiscoveryDocument:
    """Versioned, operator-only discovery result."""

    provider: str
    capabilities: list[str]
    domains: list[DiscoveredDomain] = field(default_factory=list)
    aliases: list[DiscoveredAlias] = field(default_factory=list)
    destinations: list[DiscoveredDestination] = field(default_factory=list)
    complete: bool = True
    warnings: list[str] = field(default_factory=list)
    version: int = DISCOVERY_VERSION

    def usable_destinations(self) -> list[DiscoveredDestination]:
        return [item for item in self.destinations if item.usable]

    def to_dict(self) -> dict[str, Any]:
        warnings = _unique_warnings(self.warnings)
        usable = self.usable_destinations()
        auth_fail = WARNING_UNAUTHORIZED in warnings or WARNING_RATE_LIMITED in warnings
        setup_blocked = (not usable) and self.complete and (not auth_fail)
        if setup_blocked and WARNING_NO_USABLE_DESTINATIONS not in warnings:
            warnings.append(WARNING_NO_USABLE_DESTINATIONS)
        message = (
            NO_USABLE_DESTINATION_MESSAGES.get(self.provider)
            if setup_blocked
            else None
        )
        data: dict[str, Any] = {
            "version": int(self.version),
            "provider": self.provider,
            "capabilities": list(self.capabilities),
            "domains": [item.to_dict() for item in self.domains],
            "aliases": [item.to_dict() for item in self.aliases],
            "destinations": [item.to_dict() for item in self.destinations],
            "complete": bool(self.complete),
            "warnings": warnings,
            "setup_blocked": setup_blocked,
            "setup_block_code": SETUP_BLOCK_NO_USABLE_DESTINATIONS if setup_blocked else None,
            "message": message,
            "next_action": NEXT_ACTION_REDISCOVER if setup_blocked else None,
            "free_text_destination": False,
            "usable_destination_count": len(usable),
        }
        extra_root = set(data) - _ALLOWED_ROOT_KEYS
        if extra_root:
            raise DiscoveryError("discovery document has unexpected keys")
        for item in data["domains"]:
            if set(item) - _ALLOWED_DOMAIN_KEYS:
                raise DiscoveryError("domain entry has unexpected keys")
        for item in data["aliases"]:
            if set(item) - _ALLOWED_ALIAS_KEYS:
                raise DiscoveryError("alias entry has unexpected keys")
        for item in data["destinations"]:
            if set(item) - _ALLOWED_DESTINATION_KEYS:
                raise DiscoveryError("destination entry has unexpected keys")
        assert_discovery_public(data, what="discovery")
        return data


def merge_domains(items: Iterable[DiscoveredDomain]) -> list[DiscoveredDomain]:
    by_name: dict[str, DiscoveredDomain] = {}
    for item in items:
        domain = normalize_domain(item.domain)
        if domain is None:
            continue
        existing = by_name.get(domain)
        if existing is None:
            by_name[domain] = DiscoveredDomain(
                domain=domain,
                usable=item.usable,
                unavailable_reason=item.unavailable_reason if not item.usable else None,
            )
            continue
        # Usable wins when one copy is selectable; conflicting reasons stay on the
        # unusable copy only when every copy is unusable.
        if item.usable or existing.usable:
            by_name[domain] = DiscoveredDomain(domain=domain, usable=True)
        elif existing.unavailable_reason != item.unavailable_reason:
            by_name[domain] = DiscoveredDomain(
                domain=domain,
                usable=False,
                unavailable_reason=WARNING_AMBIGUOUS_BINDING,
            )
    return list(by_name.values())


def merge_aliases(items: Iterable[DiscoveredAlias]) -> tuple[list[DiscoveredAlias], list[str]]:
    by_addr: dict[str, DiscoveredAlias] = {}
    warnings: list[str] = []
    for item in items:
        address = normalize_email(item.address)
        if address is None:
            continue
        dests = [
            dest
            for dest in (normalize_email(d) for d in item.destination_addresses)
            if dest
        ]
        existing = by_addr.get(address)
        if existing is None:
            by_addr[address] = DiscoveredAlias(
                address=address,
                enabled=bool(item.enabled),
                destination_addresses=dests,
            )
            continue
        warnings.append(WARNING_DUPLICATE_ADDRESS)
        merged_dests = list(dict.fromkeys([*existing.destination_addresses, *dests]))
        enabled = existing.enabled and bool(item.enabled)
        by_addr[address] = DiscoveredAlias(
            address=address,
            enabled=enabled,
            destination_addresses=merged_dests,
        )
    return list(by_addr.values()), warnings


def merge_destinations(
    items: Iterable[DiscoveredDestination],
) -> tuple[list[DiscoveredDestination], list[str]]:
    by_addr: dict[str, DiscoveredDestination] = {}
    warnings: list[str] = []
    for item in items:
        address = normalize_email(item.address)
        if address is None:
            continue
        aliases = [
            alias
            for alias in (normalize_email(a) for a in item.bound_aliases)
            if alias
        ]
        existing = by_addr.get(address)
        if existing is None:
            by_addr[address] = DiscoveredDestination(
                address=address,
                usable=bool(item.usable),
                bound_aliases=aliases,
                unavailable_reason=item.unavailable_reason if not item.usable else None,
            )
            continue
        warnings.append(WARNING_DUPLICATE_ADDRESS)
        merged_aliases = list(dict.fromkeys([*existing.bound_aliases, *aliases]))
        if existing.usable != bool(item.usable):
            by_addr[address] = DiscoveredDestination(
                address=address,
                usable=False,
                bound_aliases=merged_aliases,
                unavailable_reason=WARNING_AMBIGUOUS_BINDING,
            )
            warnings.append(WARNING_AMBIGUOUS_BINDING)
            continue
        reason = existing.unavailable_reason
        if not existing.usable and item.unavailable_reason and item.unavailable_reason != reason:
            reason = WARNING_AMBIGUOUS_BINDING
        by_addr[address] = DiscoveredDestination(
            address=address,
            usable=existing.usable,
            bound_aliases=merged_aliases,
            unavailable_reason=reason if not existing.usable else None,
        )
    return list(by_addr.values()), warnings


def bind_alias_destinations(
    aliases: list[DiscoveredAlias],
    destinations: list[DiscoveredDestination],
) -> tuple[list[DiscoveredAlias], list[DiscoveredDestination]]:
    """Fill destination.bound_aliases from alias.destination_addresses."""
    dest_map = {item.address: item for item in destinations}
    for alias in aliases:
        for dest_addr in alias.destination_addresses:
            dest = dest_map.get(dest_addr)
            if dest is None:
                dest = DiscoveredDestination(
                    address=dest_addr,
                    usable=False,
                    bound_aliases=[alias.address],
                    unavailable_reason=WARNING_AMBIGUOUS_BINDING,
                )
                dest_map[dest_addr] = dest
                continue
            if alias.address not in dest.bound_aliases:
                dest.bound_aliases.append(alias.address)
    return aliases, list(dest_map.values())


def finalize_document(
    *,
    provider: str,
    domains: Iterable[DiscoveredDomain],
    aliases: Iterable[DiscoveredAlias],
    destinations: Iterable[DiscoveredDestination],
    complete: bool,
    warnings: Iterable[str],
) -> DiscoveryDocument:
    driver = DRIVER_ALIASES.get(provider.strip().lower(), provider.strip().lower())
    if driver not in PROVIDER_CAPABILITIES:
        raise DiscoveryError("provider must be simplelogin, addy, or cloudflare")
    merged_domains = merge_domains(domains)
    merged_aliases, alias_warn = merge_aliases(aliases)
    merged_destinations, dest_warn = merge_destinations(destinations)
    merged_aliases, merged_destinations = bind_alias_destinations(
        merged_aliases, merged_destinations
    )
    # Inactive/unverified destinations stay listed but not selectable.
    return DiscoveryDocument(
        provider=driver,
        capabilities=capabilities_for(driver),
        domains=merged_domains,
        aliases=merged_aliases,
        destinations=merged_destinations,
        complete=bool(complete),
        warnings=_unique_warnings([*warnings, *alias_warn, *dest_warn]),
    )


@runtime_checkable
class AliasProviderDiscovery(Protocol):
    """Sibling to AliasProvider: read-only onboarding enumeration."""

    def discover(self) -> DiscoveryDocument: ...


def status_warning(exc: APIError) -> str:
    if exc.status_code in {401, 403}:
        return WARNING_UNAUTHORIZED
    if exc.status_code == 429:
        return WARNING_RATE_LIMITED
    return WARNING_PAGINATION_INCOMPLETE


def empty_failed_document(provider: str, warning: str, *, complete: bool = False) -> DiscoveryDocument:
    driver = DRIVER_ALIASES.get(provider.strip().lower(), provider.strip().lower())
    return DiscoveryDocument(
        provider=driver if driver in PROVIDER_CAPABILITIES else DRIVER_SIMPLELOGIN,
        capabilities=capabilities_for(driver if driver in PROVIDER_CAPABILITIES else DRIVER_SIMPLELOGIN),
        complete=complete,
        warnings=_unique_warnings([warning]),
    )


def _discovery_secret_from_env(
    provider: str,
    environ: Mapping[str, str] | None,
    *,
    process_env_only: bool,
) -> str:
    name = provider_vault_env_key(provider)
    source: Mapping[str, str] = environ if environ is not None else os.environ
    value = str(source.get(name, "") or "").strip()
    if value:
        return value
    if process_env_only:
        raise TemplateSecretError(f"{name} is missing or empty")
    return ""


def open_discovery_session(
    provider: str,
    *,
    environ: Mapping[str, str] | None = None,
    dotenv_path: Path | None = None,
    process_env_only: bool = False,
    audit_log_path: Path | None = None,
) -> Any:
    """Open a read-only bootstrap session for the selected provider.

    Forces readonly + empty domain allowlist. Cloudflare does not require
    zone/account IDs (token-only bootstrap).
    """
    normalized = normalize_provider(provider)
    if process_env_only:
        _discovery_secret_from_env(normalized, environ, process_env_only=True)
    kwargs: dict[str, Any] = {}
    if audit_log_path is not None:
        kwargs["audit_log_path"] = audit_log_path
    if normalized == "simplelogin":
        from aliaster.slctl.config import Config
        from aliaster.slctl.session import SlctlSession

        if process_env_only:
            source = environ if environ is not None else os.environ
            api_key = str(source.get("SIMPLELOGIN_API_KEY", "") or "").strip()
            if not api_key:
                raise TemplateSecretError("SIMPLELOGIN_API_KEY is missing or empty")
            extra: dict[str, Any] = {
                "api_key": api_key,
                "readonly": True,
                "domain_allowlist": (),
            }
            if audit_log_path is not None:
                extra["audit_log_path"] = audit_log_path
            base = str(source.get("SIMPLELOGIN_BASE_URL", "") or "").strip()
            if base:
                extra["base_url"] = base
            return SlctlSession(Config(**extra), discovery=True)
        config = Config.from_env(dotenv_path=dotenv_path)
        object.__setattr__(config, "readonly", True)
        object.__setattr__(config, "domain_allowlist", ())
        if audit_log_path is not None:
            object.__setattr__(config, "audit_log_path", audit_log_path)
        return SlctlSession(config, discovery=True)

    if normalized == "addy":
        from aliaster.addy_session import AddyConfig, AddySession

        if process_env_only:
            source = environ if environ is not None else os.environ
            api_key = str(source.get("ADDY_API_KEY", "") or "").strip()
            if not api_key:
                raise TemplateSecretError("ADDY_API_KEY is missing or empty")
            extra = {
                "api_key": api_key,
                "readonly": True,
                "domain_allowlist": (),
            }
            if audit_log_path is not None:
                extra["audit_log_path"] = audit_log_path
            base = str(source.get("ADDY_BASE_URL", "") or "").strip()
            if base:
                extra["base_url"] = base
            return AddySession(AddyConfig(**extra), discovery=True)
        config = AddyConfig.from_env(dotenv_path=dotenv_path)
        object.__setattr__(config, "readonly", True)
        object.__setattr__(config, "domain_allowlist", ())
        if audit_log_path is not None:
            object.__setattr__(config, "audit_log_path", audit_log_path)
        return AddySession(config, discovery=True)

    if normalized == "cloudflare":
        from aliaster.cloudflare_email_session import (
            CloudflareEmailConfig,
            CloudflareEmailSession,
        )

        if process_env_only:
            source = environ if environ is not None else os.environ
            token = str(source.get("CLOUDFLARE_API_TOKEN", "") or "").strip()
            if not token:
                raise TemplateSecretError("CLOUDFLARE_API_TOKEN is missing or empty")
            extra = {
                "api_token": token,
                "zone_id": str(source.get("CLOUDFLARE_ZONE_ID", "") or "").strip(),
                "account_id": str(source.get("CLOUDFLARE_ACCOUNT_ID", "") or "").strip(),
                "readonly": True,
                "domain_allowlist": (),
                "discovery_bootstrap": True,
            }
            if audit_log_path is not None:
                extra["audit_log_path"] = audit_log_path
            base = str(source.get("CLOUDFLARE_EMAIL_BASE_URL", "") or "").strip()
            if base:
                extra["base_url"] = base
            return CloudflareEmailSession(CloudflareEmailConfig(**extra), discovery=True)
        config = CloudflareEmailConfig.for_discovery_from_env(dotenv_path=dotenv_path)
        if audit_log_path is not None:
            object.__setattr__(config, "audit_log_path", audit_log_path)
        return CloudflareEmailSession(config, discovery=True)

    raise IdentityConfigError(f"unsupported alias provider driver {provider!r}")


def discover_alias_provider(
    provider: str,
    *,
    environ: Mapping[str, str] | None = None,
    dotenv_path: Path | None = None,
    process_env_only: bool = False,
    secrets: Iterable[str] | None = None,
    audit_log_path: Path | None = None,
    session: Any | None = None,
) -> dict[str, Any]:
    """Run discovery and return the versioned public JSON document."""
    normalized = normalize_provider(provider)
    runtime = session
    owns = runtime is None
    try:
        if runtime is None:
            runtime = open_discovery_session(
                normalized,
                environ=environ,
                dotenv_path=dotenv_path,
                process_env_only=process_env_only,
                audit_log_path=audit_log_path,
            )
        if not getattr(runtime, "_discovery", False):
            # Sessions opened for discovery set this flag. A runtime session
            # must still deny writes; refuse a non-bootstrap session so the
            # empty allowlist cannot become the runtime policy by accident.
            raise DiscoveryError("discovery requires a read-only bootstrap session")
        document = runtime.discover()
        payload = document.to_dict() if isinstance(document, DiscoveryDocument) else dict(document)
        assert_discovery_public(payload, what="discovery")
        needles = tuple(s for s in (secrets or ()) if s)
        if needles:
            assert_payload_secret_free(payload, needles, what="discovery")
        return payload
    except TemplateSecretError:
        raise
    except ConfigError as exc:
        raise DiscoveryError("provider credential is missing or invalid") from exc
    except PolicyError as exc:
        raise DiscoveryError("discovery write is denied") from exc
    except DiscoveryError:
        raise
    except SlctlError as exc:
        if isinstance(exc, APIError):
            doc = empty_failed_document(normalized, status_warning(exc))
            payload = doc.to_dict()
            assert_discovery_public(payload, what="discovery")
            return payload
        if isinstance(exc, NetworkError):
            doc = empty_failed_document(normalized, WARNING_NETWORK)
            return doc.to_dict()
        raise DiscoveryError("provider discovery failed") from None
    finally:
        if owns and runtime is not None:
            close = getattr(runtime, "close", None)
            if callable(close):
                close()
