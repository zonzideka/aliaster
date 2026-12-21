"""Slice 4a: select discovered domain/alias/destination; no index or free-text.

Every API-known value must come from a complete discovery document. Selection
is by public address/domain string, never list position. Alias/destination
pairs are accepted only when discovery proves the relationship. Inactive or
unverified destinations cannot be selected.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from aliaster.policy import (
    MODE_ALLOW_ALL,
    MODE_DENY_NEW_SEND,
    RECIPIENT_MODES,
    SEND_CAPABLE_RECIPIENT_MODES,
    normalize_domain as _normalize_domain,
    normalize_email as _normalize_email,
)
from aliaster.template.errors import TemplateTransitionError
from aliaster.template.states import KNOWN_PROVIDERS, RECIPIENT_POLICY_MODES

# Formal CLI that writes per-identity send_mode into selections.
SET_IDENTITY_SEND_MODE_COMMAND = "set-identity-send-mode"
REMOVE_IDENTITY_COMMAND = "remove-identity"
RESTORE_IDENTITY_COMMAND = "restore-identity"
TEMPLATE_SEND_MODES = frozenset({"read-only", "reply-only", "new-thread", "allow"})
_SEND_MODE_CAPABILITIES: dict[str, frozenset[str]] = {
    "read-only": frozenset({"READ"}),
    "reply-only": frozenset({"READ", "REPLY"}),
    "new-thread": frozenset({"READ", "SEND"}),
    "allow": frozenset({"READ", "REPLY", "SEND"}),
}
_CAPABILITY_ORDER: tuple[str, ...] = ("READ", "REPLY", "SEND")

# AliasProvider runtime domain allowlist env names. Empty remains deny-all.
PROVIDER_DOMAIN_ALLOWLIST_ENV: dict[str, str] = {
    "simplelogin": "ALIASTER_DOMAIN_ALLOWLIST",
    "addy": "ADDY_DOMAIN_ALLOWLIST",
    "cloudflare": "CLOUDFLARE_EMAIL_DOMAIN_ALLOWLIST",
}

_INDEX_LIKE = frozenset({"0", "1", "2", "3", "4", "5", "6", "7", "8", "9"})


def _reject_position(value: Any, what: str) -> str:
    """Selection must be the public value, not a list index."""
    if isinstance(value, bool) or isinstance(value, (int, float)):
        raise TemplateTransitionError(
            f"{what} must be selected by public address or domain, not list position"
        )
    text = str(value or "").strip()
    if not text:
        raise TemplateTransitionError(f"{what} is required")
    if text.isdigit() or text in _INDEX_LIKE:
        raise TemplateTransitionError(
            f"{what} must be selected by public address or domain, not list position"
        )
    return text


def require_complete_discovery(payload: Mapping[str, Any] | None) -> dict[str, Any]:
    from aliaster.discovery import assert_discovery_public

    if not isinstance(payload, Mapping):
        raise TemplateTransitionError(
            "provider discovery is required before selecting a binding"
        )
    data = dict(payload)
    assert_discovery_public(data, what="discovery")
    if not bool(data.get("complete")):
        raise TemplateTransitionError(
            "discovery is incomplete; selections cannot be taken from a partial list"
        )
    if bool(data.get("setup_blocked")):
        raise TemplateTransitionError(
            "discovery found no usable destination; configure the provider and rediscover"
        )
    return data


def usable_domains(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in payload.get("domains") or []:
        if not isinstance(item, Mapping):
            continue
        domain = _normalize_domain(str(item.get("domain") or ""))
        if not domain:
            continue
        usable = bool(item.get("usable"))
        entry = {
            "domain": domain,
            "usable": usable,
            "unavailable_reason": item.get("unavailable_reason"),
        }
        out.append(entry)
    return out


def usable_aliases(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in payload.get("aliases") or []:
        if not isinstance(item, Mapping):
            continue
        address = _normalize_email(str(item.get("address") or ""))
        if not address:
            continue
        dests = [
            normalized
            for raw in (item.get("destination_addresses") or [])
            if (normalized := _normalize_email(str(raw or ""))) is not None
        ]
        out.append(
            {
                "address": address,
                "enabled": bool(item.get("enabled")),
                "destination_addresses": dests,
            }
        )
    return out


def usable_destinations(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every destination, with usability. Callers offer every usable item."""
    out: list[dict[str, Any]] = []
    for item in payload.get("destinations") or []:
        if not isinstance(item, Mapping):
            continue
        address = _normalize_email(str(item.get("address") or ""))
        if not address:
            continue
        bound = [
            normalized
            for raw in (item.get("bound_aliases") or [])
            if (normalized := _normalize_email(str(raw or ""))) is not None
        ]
        out.append(
            {
                "address": address,
                "usable": bool(item.get("usable")),
                "bound_aliases": bound,
                "unavailable_reason": item.get("unavailable_reason"),
            }
        )
    return out


def choice_options(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Host UI options. No item is preselected by list position."""
    domains = usable_domains(payload)
    aliases = usable_aliases(payload)
    destinations = usable_destinations(payload)
    return {
        "domains": [
            {"id": item["domain"], "label": item["domain"], "usable": item["usable"]}
            for item in domains
        ],
        "aliases": [
            {
                "id": item["address"],
                "label": item["address"],
                "enabled": item["enabled"],
            }
            for item in aliases
        ],
        "destinations": [
            {
                "id": item["address"],
                "label": item["address"],
                "usable": item["usable"],
                "unavailable_reason": item.get("unavailable_reason"),
            }
            for item in destinations
        ],
        "selected": None,
        "free_text_destination": False,
        "position_based": False,
    }


def validate_provider_binding(
    *,
    discovery: Mapping[str, Any] | None,
    domain: Any,
    alias: Any,
    destination: Any,
    identity_name: Any,
) -> dict[str, str]:
    """Return normalized public selections. Rejects indexes and unproven pairs."""
    payload = require_complete_discovery(discovery)
    domain_s = _normalize_domain(_reject_position(domain, "domain"))
    if domain_s is None:
        raise TemplateTransitionError("domain must be a DNS domain from discovery")
    alias_s = _normalize_email(_reject_position(alias, "alias"))
    if alias_s is None:
        raise TemplateTransitionError(
            "alias must be a public email address from discovery"
        )
    dest_s = _normalize_email(_reject_position(destination, "forwarding destination"))
    if dest_s is None:
        raise TemplateTransitionError(
            "forwarding destination must be a public email address from discovery"
        )
    name = str(identity_name or "").strip()
    if not name:
        raise TemplateTransitionError("identity name is required")
    if name.isdigit():
        raise TemplateTransitionError(
            "identity name must be an explicit logical name, not a list position"
        )

    domain_row = next(
        (item for item in usable_domains(payload) if item["domain"] == domain_s),
        None,
    )
    if domain_row is None:
        raise TemplateTransitionError(
            "selected domain is not in complete discovery; free-text retype is not allowed"
        )
    if not domain_row["usable"]:
        raise TemplateTransitionError("selected domain is not usable")

    alias_row = next(
        (item for item in usable_aliases(payload) if item["address"] == alias_s),
        None,
    )
    if alias_row is None:
        raise TemplateTransitionError(
            "selected alias is not in complete discovery; free-text retype is not allowed"
        )
    if not alias_row["enabled"]:
        raise TemplateTransitionError("selected alias is not enabled")
    _local, _, alias_domain = alias_s.partition("@")
    if alias_domain != domain_s:
        raise TemplateTransitionError(
            "selected alias does not belong to the selected domain"
        )

    dest_row = next(
        (item for item in usable_destinations(payload) if item["address"] == dest_s),
        None,
    )
    if dest_row is None:
        raise TemplateTransitionError(
            "selected destination is not in complete discovery; "
            "free-text email fallback is not available"
        )
    if not dest_row["usable"]:
        raise TemplateTransitionError(
            "inactive or unverified destinations cannot be selected"
        )

    proven = dest_s in alias_row["destination_addresses"] or alias_s in dest_row[
        "bound_aliases"
    ]
    if not proven:
        raise TemplateTransitionError(
            "alias and destination are not a proven discovery relationship; "
            "selection will not mutate provider forwarding"
        )
    return {
        "domain": domain_s,
        "alias": alias_s,
        "forwarding_destination": dest_s,
        "identity_name": name,
    }


def validate_additional_identity(
    *,
    discovery: Mapping[str, Any] | None,
    name: Any,
    public_alias: Any,
    forwarding_destination: Any,
    existing_names: Sequence[str],
    existing_aliases: Sequence[str],
) -> dict[str, str]:
    """Second Identity: same mailbox/transport dest, new public alias.

    The alias must be in complete discovery, enabled, and proven to the
    existing forwarding destination. Free-text / misspelled aliases are
    rejected; selection will not mutate provider forwarding.
    """
    payload = require_complete_discovery(discovery)
    name_s = str(name or "").strip()
    if not name_s:
        raise TemplateTransitionError("identity name is required")
    if name_s.isdigit():
        raise TemplateTransitionError(
            "identity name must be an explicit logical name, not a list position"
        )
    taken_names = {
        str(item).strip().lower() for item in existing_names if str(item).strip()
    }
    if name_s.lower() in taken_names:
        raise TemplateTransitionError(f"identity name {name_s!r} is already selected")
    alias_s = _normalize_email(_reject_position(public_alias, "alias"))
    if alias_s is None:
        raise TemplateTransitionError(
            "alias must be a public email address on a discovered domain"
        )
    taken_aliases = {
        normalized
        for raw in existing_aliases
        if (normalized := _normalize_email(str(raw or ""))) is not None
    }
    if alias_s in taken_aliases:
        raise TemplateTransitionError("public alias is already bound to an Identity")
    if name_s.lower() in taken_aliases:
        raise TemplateTransitionError(
            f"identity name {name_s!r} collides with alias"
        )
    if alias_s in taken_names:
        raise TemplateTransitionError(
            "public alias collides with existing identity name"
        )
    dest_s = _normalize_email(str(forwarding_destination or ""))
    if dest_s is None:
        raise TemplateTransitionError(
            "additional Identity requires the existing forwarding mailbox"
        )
    _local, _, alias_domain = alias_s.partition("@")
    domain_row = next(
        (item for item in usable_domains(payload) if item["domain"] == alias_domain),
        None,
    )
    if domain_row is None:
        raise TemplateTransitionError(
            "selected domain is not in complete discovery; free-text retype is not allowed"
        )
    if not domain_row["usable"]:
        raise TemplateTransitionError("selected domain is not usable")
    dest_row = next(
        (item for item in usable_destinations(payload) if item["address"] == dest_s),
        None,
    )
    if dest_row is None:
        raise TemplateTransitionError(
            "existing destination is not in complete discovery; "
            "free-text email fallback is not available"
        )
    if not dest_row["usable"]:
        raise TemplateTransitionError(
            "inactive or unverified destinations cannot be selected"
        )
    alias_row = next(
        (item for item in usable_aliases(payload) if item["address"] == alias_s),
        None,
    )
    if alias_row is None:
        raise TemplateTransitionError(
            "selected alias is not in complete discovery; free-text retype is not allowed"
        )
    if not alias_row["enabled"]:
        raise TemplateTransitionError("selected alias is not enabled")
    proven = dest_s in alias_row["destination_addresses"] or alias_s in dest_row[
        "bound_aliases"
    ]
    if not proven:
        raise TemplateTransitionError(
            "alias and destination are not a proven discovery relationship; "
            "selection will not mutate provider forwarding"
        )
    return {
        "name": name_s,
        "alias": alias_s,
        "domain": alias_domain,
        "forwarding_destination": dest_s,
        "mailbox": "forwarding",
    }


def validate_principal(principal: Any) -> str:
    text = str(principal or "").strip()
    if not text:
        raise TemplateTransitionError("trusted principal is required")
    if text.isdigit():
        raise TemplateTransitionError("principal must not be a list position")
    return text


def validate_recipient_policy(
    *,
    mode: Any,
    allow_all_confirmed: Any = False,
    recipients: Any = None,
    domains: Any = None,
    daily_quota: Any = None,
) -> dict[str, Any]:
    chosen = str(mode or "").strip().lower()
    if not chosen:
        chosen = MODE_DENY_NEW_SEND
    if chosen == "*":
        raise TemplateTransitionError(
            "wildcard * is not a recipient policy mode or list entry"
        )
    if chosen not in RECIPIENT_MODES or chosen not in RECIPIENT_POLICY_MODES:
        raise TemplateTransitionError(
            "recipient policy mode must be deny-new-send, allow-all, allowlist, or denylist"
        )
    confirmed = bool(allow_all_confirmed)
    rec_list = _as_normalized_emails(recipients, "recipients")
    dom_list = _as_normalized_domains(domains, "domains")
    entries = rec_list + dom_list
    if any(item == "*" for item in rec_list + dom_list):
        raise TemplateTransitionError(
            "wildcard * is not a recipient policy mode or list entry"
        )
    if chosen == MODE_DENY_NEW_SEND:
        if confirmed or entries:
            raise TemplateTransitionError(
                "deny-new-send rejects list entries and allow-all confirmation"
            )
    elif chosen == MODE_ALLOW_ALL:
        if not confirmed:
            raise TemplateTransitionError("allow-all requires a separate confirmation")
        if entries:
            raise TemplateTransitionError("allow-all rejects list entries")
    else:
        if confirmed:
            raise TemplateTransitionError(f"{chosen} rejects allow_all_confirmed")
        if not entries:
            raise TemplateTransitionError(
                f"{chosen} requires at least one user-entered recipient or domain"
            )
    quota: int | None = None
    if daily_quota is not None and daily_quota != "":
        if isinstance(daily_quota, bool) or not isinstance(daily_quota, int):
            try:
                quota = int(str(daily_quota).strip())
            except (TypeError, ValueError) as exc:
                raise TemplateTransitionError("daily quota must be a non-negative integer") from exc
        else:
            quota = daily_quota
        if quota < 0:
            raise TemplateTransitionError("daily quota must be a non-negative integer")
    result: dict[str, Any] = {
        "recipient_policy_mode": chosen,
        "allow_all_confirmed": confirmed if chosen == MODE_ALLOW_ALL else False,
        "recipient_policy_recipients": rec_list,
        "recipient_policy_domains": dom_list,
    }
    if quota is not None:
        result["daily_quota"] = quota
    return result


def derived_send_mode(recipient_mode: str, provider: str) -> str:
    """Explicit Identity send_mode compatible with recipient policy + provider."""
    driver = str(provider or "").strip().lower()
    if driver not in KNOWN_PROVIDERS:
        raise TemplateTransitionError(
            "provider must be simplelogin, addy, or cloudflare"
        )
    if recipient_mode == MODE_DENY_NEW_SEND:
        if driver == "cloudflare":
            return "read-only"
        return "reply-only"
    if recipient_mode in SEND_CAPABLE_RECIPIENT_MODES:
        if driver != "simplelogin":
            raise TemplateTransitionError(
                f"{recipient_mode} requires a send-capable AliasProvider (simplelogin)"
            )
        return "allow"
    raise TemplateTransitionError("unknown recipient policy mode")


def derived_grants(send_mode: str, recipient_mode: str) -> list[str]:
    grants = ["READ"]
    if send_mode in {"reply-only", "allow"}:
        grants.append("REPLY")
    if send_mode in {"allow", "new-thread"} and recipient_mode in SEND_CAPABLE_RECIPIENT_MODES:
        grants.append("SEND")
    return grants


def assert_send_mode_compatible(send_mode: str, recipient_mode: str) -> None:
    mode = str(send_mode or "").strip().lower()
    if not mode:
        raise TemplateTransitionError(
            "send_mode is required and missing does not imply allow"
        )
    if recipient_mode in SEND_CAPABLE_RECIPIENT_MODES and mode not in {
        "allow",
        "new-thread",
    }:
        raise TemplateTransitionError(
            f"recipient mode {recipient_mode} is incompatible with send_mode {mode}"
        )
    if recipient_mode == MODE_DENY_NEW_SEND and mode == "new-thread":
        raise TemplateTransitionError(
            "deny-new-send is incompatible with a new-thread Identity send_mode"
        )


def parse_template_send_mode(raw: Any) -> str:
    """Canonical Identity send_mode. Missing/unknown values fail closed."""
    mode = str(raw or "").strip().lower()
    if not mode:
        raise TemplateTransitionError(
            "send_mode is required and missing does not imply allow"
        )
    if mode not in TEMPLATE_SEND_MODES:
        raise TemplateTransitionError(
            "send_mode must be one of read-only, reply-only, new-thread, allow"
        )
    return mode


def send_mode_is_at_least_as_restrictive(candidate: str, ceiling: str) -> bool:
    """True when ``candidate`` grants a subset of ``ceiling`` capabilities."""
    cand = parse_template_send_mode(candidate)
    ceil = parse_template_send_mode(ceiling)
    return _SEND_MODE_CAPABILITIES[cand] <= _SEND_MODE_CAPABILITIES[ceil]


def identity_send_mode_overrides(
    selections: Mapping[str, Any] | None,
) -> dict[str, str]:
    """Explicit per-identity send_mode map from state selections.

    Missing/empty is inherit-global. Any other shape or value fails closed.
    """
    raw = dict(selections or {}).get("identity_send_modes")
    if raw is None or raw == "":
        return {}
    if not isinstance(raw, Mapping):
        raise TemplateTransitionError(
            "identity_send_modes must be a mapping of identity name to send_mode"
        )
    out: dict[str, str] = {}
    for key, value in raw.items():
        name = str(key or "").strip()
        if not name:
            raise TemplateTransitionError(
                "identity_send_modes contains an empty identity name"
            )
        out[name] = parse_template_send_mode(value)
    return out


def capabilities_for_send_mode(send_mode: str) -> frozenset[str]:
    """Capabilities granted by one Identity send_mode."""
    return _SEND_MODE_CAPABILITIES[parse_template_send_mode(send_mode)]


def union_effective_identity_capabilities(
    selections: Mapping[str, Any] | None,
) -> frozenset[str]:
    """Union of capabilities allowed by every Identity's effective send_mode."""
    selected = dict(selections or {})
    names: list[str] = []
    raw = selected.get("identities")
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, Mapping):
                continue
            name = str(item.get("name") or "").strip()
            if name:
                names.append(name)
    if not names:
        ident = str(selected.get("identity_name") or "").strip()
        if ident:
            names.append(ident)
    if not names:
        global_mode = str(selected.get("send_mode") or "").strip()
        if not global_mode:
            return frozenset()
        return capabilities_for_send_mode(global_mode)
    union: set[str] = set()
    for name in names:
        mode = effective_identity_send_mode(name, selected)
        if mode:
            union.update(capabilities_for_send_mode(mode))
    return frozenset(union)


def advertised_capabilities(
    *,
    proven: Sequence[str] | None,
    selections: Mapping[str, Any] | None,
) -> tuple[str, ...]:
    """Proven transport capabilities ∩ union of effective Identity send_modes.

    ``read-only`` → READ; ``reply-only`` → READ, REPLY; ``new-thread`` →
    READ, SEND; ``allow`` → all. Missing identity constraints leave the
    proven set unchanged.
    """
    proven_set = {
        str(item).upper()
        for item in (proven or ())
        if str(item).upper() in _SEND_MODE_CAPABILITIES["allow"]
    }
    allowed = union_effective_identity_capabilities(selections)
    if allowed:
        proven_set &= set(allowed)
    return tuple(name for name in _CAPABILITY_ORDER if name in proven_set)


def effective_identity_send_mode(
    name: Any,
    selections: Mapping[str, Any] | None,
    *,
    default: str | None = None,
) -> str | None:
    """Per-identity override if present, otherwise the workspace send_mode."""
    selected = dict(selections or {})
    ident = str(name or "").strip()
    overrides = identity_send_mode_overrides(selected)
    if ident:
        for key, mode in overrides.items():
            if key.lower() == ident.lower():
                return mode
    global_mode = str(selected.get("send_mode") or default or "").strip()
    if not global_mode:
        return None
    return parse_template_send_mode(global_mode)


def selection_identity_is_removable(state: str | None) -> bool:
    """CREATED (not yet activated) or an offline lifecycle state."""
    from aliaster.lifecycle import OFFLINE_STATES, STATE_CREATED, normalize_lifecycle_state

    token = normalize_lifecycle_state(state)
    return token == STATE_CREATED or token in OFFLINE_STATES


def selection_identity_is_restorable(state: str | None) -> bool:
    """DISABLED or COMPROMISED. ROTATED and RETIRED have no edge back to ACTIVE."""
    from aliaster.lifecycle import RESTORABLE_STATES, normalize_lifecycle_state

    return normalize_lifecycle_state(state) in RESTORABLE_STATES


def reject_reused_identity_name(store: Any, name: str) -> None:
    """Refuse a logical name that already has an ``identity_state`` row.

    ``identity_id`` is derived from the name, so a retired or otherwise
    audited name cannot be selected again.
    """
    from aliaster.registry import default_identity_id

    identity_name = str(name or "").strip()
    getter = getattr(store, "get_identity_state", None)
    if not callable(getter):
        raise TemplateTransitionError("identity store cannot prove name reuse")
    row = getter(default_identity_id(identity_name))
    if row is not None:
        raise TemplateTransitionError(
            f"identity name {identity_name!r} already has a lifecycle record "
            "and cannot be reused"
        )


def selections_without_identity(
    selections: Mapping[str, Any],
    name: Any,
) -> tuple[dict[str, Any], str]:
    """Drop one selected Identity. The last Identity cannot be removed.

    When the removed name is the primary ``identity_name``, the next
    remaining Identity becomes primary (name, alias, and alias domain).
    The returned mapping has no removal audit payload.
    """
    from aliaster.template.secrets import identity_records_from_selections

    selected = dict(selections or {})
    records = identity_records_from_selections(selected)
    resolved = resolve_selected_identity_name(
        name, records, command=REMOVE_IDENTITY_COMMAND
    )
    remaining = [
        item
        for item in records
        if str(item.get("name") or "").strip().lower() != resolved.lower()
    ]
    if not remaining:
        raise TemplateTransitionError(
            "remove-identity cannot remove the last Identity"
        )
    updated = dict(selected)
    overrides = {
        key: mode
        for key, mode in identity_send_mode_overrides(updated).items()
        if key.lower() != resolved.lower()
    }
    if overrides:
        updated["identity_send_modes"] = overrides
    else:
        updated.pop("identity_send_modes", None)
    updated["identities"] = remaining
    primary = str(updated.get("identity_name") or "").strip()
    if primary.lower() == resolved.lower():
        promoted = remaining[0]
        updated["identity_name"] = str(promoted.get("name") or "").strip()
        updated["alias"] = str(promoted.get("alias") or "").strip()
        alias = updated["alias"]
        if "@" in alias:
            updated["domain"] = alias.split("@", 1)[1]
    updated["identities"] = identity_records_from_selections(updated)
    return updated, resolved


def resolve_selected_identity_name(
    name: Any,
    records: Sequence[Mapping[str, Any]],
    *,
    command: str | None = None,
) -> str:
    """Match a selected Identity by explicit logical name, not list position."""
    text = str(name or "").strip()
    if not text:
        raise TemplateTransitionError("identity name is required")
    if text.isdigit():
        raise TemplateTransitionError(
            "identity name must be an explicit logical name, not a list position"
        )
    matches = [
        str(item.get("name") or "").strip()
        for item in records
        if str(item.get("name") or "").strip().lower() == text.lower()
    ]
    found = [item for item in matches if item]
    if not found:
        if command is None:
            raise TemplateTransitionError(
                f"unknown identity {text!r}; use {SET_IDENTITY_SEND_MODE_COMMAND} "
                "only on a selected Identity"
            )
        raise TemplateTransitionError(
            f"unknown identity {text!r}; {command} only applies to a selected Identity"
        )
    unique = list(dict.fromkeys(found))
    if len(unique) != 1:
        raise TemplateTransitionError(
            f"identity name {text!r} is ambiguous; refusing to guess"
        )
    return unique[0]


def assert_identity_send_mode_allowed(
    *,
    identity_mode: Any,
    global_mode: Any,
    recipient_mode: Any = None,
) -> str:
    """Per-identity send_mode must be equal or more restrictive than global.

    ``reply-only`` and ``new-thread`` are incomparable; that is fail-closed.
    Existing recipient-policy prohibition of deny-new-send + new-thread still
    applies. More-restrictive modes remain allowed under send-capable policy.
    """
    mode = parse_template_send_mode(identity_mode)
    ceiling = parse_template_send_mode(global_mode)
    policy = str(recipient_mode or "").strip().lower()
    if policy == MODE_DENY_NEW_SEND and mode == "new-thread":
        raise TemplateTransitionError(
            "deny-new-send is incompatible with a new-thread Identity send_mode"
        )
    if mode == ceiling:
        return mode
    if send_mode_is_at_least_as_restrictive(mode, ceiling):
        return mode
    if send_mode_is_at_least_as_restrictive(ceiling, mode):
        raise TemplateTransitionError(
            f"identity send_mode {mode!r} must be equal or more restrictive "
            f"than workspace send_mode {ceiling!r}"
        )
    raise TemplateTransitionError(
        f"identity send_mode {mode!r} is incomparable with workspace "
        f"send_mode {ceiling!r}; refusing to guess"
    )


def domain_allowlist_env(provider: str, domain: str) -> dict[str, str]:
    """Runtime AliasProvider allowlist from confirmed Identity domains only."""
    key = PROVIDER_DOMAIN_ALLOWLIST_ENV.get(str(provider or "").strip().lower())
    parts = [item.strip() for item in str(domain or "").split(",") if item.strip()]
    normalized: list[str] = []
    for part in parts:
        item = _normalize_domain(part)
        if item is None:
            raise TemplateTransitionError(
                "confirmed domain is required to derive the AliasProvider allowlist"
            )
        if item not in normalized:
            normalized.append(item)
    if not key or not normalized:
        raise TemplateTransitionError(
            "confirmed domain is required to derive the AliasProvider allowlist"
        )
    return {key: ",".join(normalized)}


def _as_normalized_emails(value: Any, what: str) -> list[str]:
    items = _as_str_list(value)
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item == "*":
            raise TemplateTransitionError(
                "wildcard * is not a recipient policy mode or list entry"
            )
        email = _normalize_email(item)
        if email is None:
            raise TemplateTransitionError(f"{what} entry must be an email address")
        if email not in seen:
            seen.add(email)
            out.append(email)
    return out


def _as_normalized_domains(value: Any, what: str) -> list[str]:
    items = _as_str_list(value)
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item == "*":
            raise TemplateTransitionError(
                "wildcard * is not a recipient policy mode or list entry"
            )
        domain = _normalize_domain(item)
        if domain is None:
            raise TemplateTransitionError(f"{what} entry must be a DNS domain")
        if domain not in seen:
            seen.add(domain)
            out.append(domain)
    return out


def _as_str_list(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            if isinstance(item, bool) or isinstance(item, (int, float)):
                raise TemplateTransitionError(
                    "recipient policy lists must be user-entered strings, not indexes"
                )
            text = str(item).strip()
            if text:
                out.append(text)
        return out
    raise TemplateTransitionError("recipient policy lists must be strings or lists")
