"""Slice 4b: one MailTransport per Identity — match, dedicated replacement, Skip.

v1 keeps the existing one-Mailbox / one-Transport cardinality. Dedicated
outbound **replaces** that single selector; it does not add a second driver.
Email domain never selects a Transport. Gmail is the Grok Bot reference
default; Graph is a full-profile driver (including native conversation
reply). IMAP+SMTP and Himalaya are bindable only in their honest bounded
modes. Address domain never implies a driver.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aliaster.alias_provider import (
    ADDY_AVAILABLE,
    CLOUDFLARE_AVAILABLE,
    SIMPLELOGIN_AVAILABLE,
    required_capabilities as required_alias_capabilities,
)
from aliaster.policy import (
    GRANT_READ,
    GRANT_REPLY,
    GRANT_SEND,
    MODE_DENY_NEW_SEND,
    SEND_CAPABLE_RECIPIENT_MODES,
    normalize_email,
)
from aliaster.template.errors import TemplateTransitionError
from aliaster.template.selection import derived_grants
from aliaster.template.states import (
    KNOWN_PROVIDERS,
    MAIL_BINDING_MODES,
    normalize_provider,
)
from aliaster.transport import (
    DRIVER_GMAIL,
    DRIVER_GRAPH,
    DRIVER_HIMALAYA,
    DRIVER_IMAP_SMTP,
    GMAIL_AVAILABLE,
    GRAPH_AVAILABLE,
    HIMALAYA_AVAILABLE,
    IMAP_SMTP_AVAILABLE,
    TransportCapability,
    required_transport_capabilities,
)

MODE_MATCH = "match-forwarding"
MODE_DEDICATED = "dedicated-outbound"
MODE_SKIPPED = "skipped"

DRIVER_GMAIL_SELECTOR = "gmail-a"
GROKBOT_UNSUPPORTED_REASON = (
    "Unsupported MailTransport; Gmail is the Grok Bot reference default "
    "and is never inferred from an email domain"
)
GMAIL_REFERENCE_REASON = (
    "Gmail is the reference/default Transport; it supports read, search, "
    "native reply, and send when the account probe proves the address"
)
GRAPH_LIMIT_REASON = (
    "Microsoft Graph supports read, search, native conversation reply, "
    "and send when the account probe proves the address"
)
IMAP_LIMIT_REASON = (
    "Bounded driver: read-only or new-thread; no native reply/thread capability"
)
HIMALAYA_LIMIT_REASON = "Bounded optional driver: read-only only"

DRIVER_COMPONENT_IDS: dict[str, str] = {
    DRIVER_GMAIL: "transport.gmail",
    DRIVER_GRAPH: "transport.graph",
    DRIVER_IMAP_SMTP: "transport.imap_smtp",
    DRIVER_HIMALAYA: "transport.himalaya",
}
DRIVER_CREDENTIAL_ENV: dict[str, str] = {
    DRIVER_GMAIL: "GMAIL_OAUTH_TOKEN_PATH",
    DRIVER_GRAPH: "ALIASTER_GRAPH_TOKEN",
    DRIVER_IMAP_SMTP: "ALIASTER_IMAP_SMTP_PASSWORD",
    DRIVER_HIMALAYA: "ALIASTER_HIMALAYA_CONFIG",
}
DRIVER_FAKE_ENV: dict[str, str] = {
    DRIVER_GMAIL: "ALIASTER_GMAIL_FAKE",
    DRIVER_GRAPH: "ALIASTER_GRAPH_FAKE",
    DRIVER_IMAP_SMTP: "ALIASTER_IMAP_SMTP_FAKE",
    DRIVER_HIMALAYA: "ALIASTER_HIMALAYA_FAKE",
}

# Agent-safe skip outcome. Doctor/MCP (Slices 5a/5b) render this; 4b records it.
SEND_UNAVAILABLE_TRANSPORT_SKIPPED = "send_unavailable"

_TRUTHY = frozenset({"1", "true", "yes", "on"})

# Dual-driver keys that v1 config must never persist or accept.
FORBIDDEN_DUAL_KEYS: frozenset[str] = frozenset(
    {
        "inbound_transport",
        "outbound_transport",
        "inbound_driver",
        "outbound_driver",
        "transports",
        "transport_in",
        "transport_out",
    }
)

TransportProbe = Callable[..., "TransportProbeResult"]


@dataclass(frozen=True)
class TransportCatalogEntry:
    """Host UI row: every driver, with an honest supported/unsupported reason."""

    id: str
    component_id: str
    label: str
    grokbot_bindable: bool
    reference_default: bool
    modes: tuple[str, ...]
    reason: str
    capabilities: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "component_id": self.component_id,
            "label": self.label,
            "grokbot_bindable": self.grokbot_bindable,
            "reference_default": self.reference_default,
            "supported": self.grokbot_bindable,
            "modes": list(self.modes),
            "reason": self.reason,
            "capabilities": list(self.capabilities),
        }


@dataclass(frozen=True)
class DedicatedProfile:
    """Operator-only dedicated outbound profile. No tokens or vendor IDs."""

    selector: str
    driver: str
    account_address: str
    credential_env: str = "GMAIL_OAUTH_TOKEN_PATH"

    def to_dict(self) -> dict[str, str]:
        return {
            "selector": self.selector,
            "driver": self.driver,
            "account_address": self.account_address,
            "credential_env": self.credential_env,
        }


@dataclass(frozen=True)
class TransportProbeResult:
    """Read-only account-binding proof. Public address only."""

    driver: str
    grokbot_bindable: bool
    credential_present: bool
    account_address: str | None = None
    capabilities: tuple[str, ...] = ()
    reason: str | None = None
    side_effects: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "driver": self.driver,
            "grokbot_bindable": self.grokbot_bindable,
            "credential_present": self.credential_present,
            "account_address": self.account_address,
            "capabilities": list(self.capabilities),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class MailBindingDecision:
    """Persisted single-Transport choice. Operator/setup only — not Agent fields."""

    mode: str
    forwarding_destination: str
    transport: str | None
    driver: str | None
    account_address: str | None
    fresh_skip: bool = False
    retain_existing: bool = False
    fallback_from: str | None = None
    fallback_reason: str | None = None
    capability_loss: tuple[str, ...] = ()
    proved_capabilities: tuple[str, ...] = ()
    send_mode: str | None = None
    grants: tuple[str, ...] = ()
    recipient_policy_mode: str | None = None
    acknowledge_fallback: bool = False
    acknowledge_capability_loss: bool = False
    confirm_skip_downgrade: bool = False
    repair_offered: bool = False
    next_action: str | None = None
    warnings: tuple[str, ...] = ()
    audit: dict[str, Any] = field(default_factory=dict)

    def to_public_dict(self) -> dict[str, Any]:
        """Host/setup shape. No tokens, vendor IDs, or OAuth profile selectors."""
        return {
            "forwarding_destination": self.forwarding_destination,
            "mode": self.mode,
            "transport": self.transport,
            "driver": self.driver,
            "account_address": self.account_address,
            "fallback_from": self.fallback_from,
            "fallback_reason": self.fallback_reason,
            "capability_loss": list(self.capability_loss),
            "proved_capabilities": list(self.proved_capabilities),
            "fresh_skip": self.fresh_skip,
            "retain_existing": self.retain_existing,
            "repair_offered": self.repair_offered,
            "next_action": self.next_action,
            "warnings": list(self.warnings),
        }

    def to_selection_updates(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "mail_binding_mode": self.mode,
            "fresh_skip": self.fresh_skip,
            "mail_binding": self.to_public_dict(),
            "capability_loss": list(self.capability_loss),
            "proved_capabilities": list(self.proved_capabilities),
        }
        if self.transport:
            data["transport"] = self.transport
        else:
            data["transport"] = None
        if self.driver:
            data["transport_driver"] = self.driver
        if self.account_address:
            data["account_address"] = self.account_address
        if self.fallback_from:
            data["fallback_from"] = self.fallback_from
            data["fallback_reason"] = self.fallback_reason
            data["acknowledge_fallback"] = True
        if self.send_mode:
            data["send_mode"] = self.send_mode
        data["grants"] = list(self.grants)
        if self.recipient_policy_mode:
            data["recipient_policy_mode"] = self.recipient_policy_mode
            if self.recipient_policy_mode == MODE_DENY_NEW_SEND:
                data["recipient_policy_recipients"] = []
                data["recipient_policy_domains"] = []
                data["allow_all_confirmed"] = False
        data["retain_existing"] = bool(self.retain_existing)
        return data


def transport_catalog_entries() -> tuple[TransportCatalogEntry, ...]:
    gmail_caps = tuple(sorted(c.value for c in GMAIL_AVAILABLE))
    graph_caps = tuple(sorted(c.value for c in GRAPH_AVAILABLE))
    imap_caps = tuple(sorted(c.value for c in IMAP_SMTP_AVAILABLE))
    himalaya_caps = tuple(sorted(c.value for c in HIMALAYA_AVAILABLE))
    return (
        TransportCatalogEntry(
            id=DRIVER_GMAIL,
            component_id="transport.gmail",
            label="Gmail",
            grokbot_bindable=True,
            reference_default=True,
            modes=("read-only", "reply-only", "new-thread", "allow"),
            reason=GMAIL_REFERENCE_REASON,
            capabilities=gmail_caps,
        ),
        TransportCatalogEntry(
            id=DRIVER_GRAPH,
            component_id="transport.graph",
            label="Microsoft Graph",
            grokbot_bindable=True,
            reference_default=False,
            modes=("read-only", "reply-only", "new-thread", "allow"),
            reason=GRAPH_LIMIT_REASON,
            capabilities=graph_caps,
        ),
        TransportCatalogEntry(
            id=DRIVER_IMAP_SMTP,
            component_id="transport.imap_smtp",
            label="IMAP + SMTP",
            grokbot_bindable=True,
            reference_default=False,
            modes=("read-only", "new-thread"),
            reason=IMAP_LIMIT_REASON,
            capabilities=imap_caps,
        ),
        TransportCatalogEntry(
            id=DRIVER_HIMALAYA,
            component_id="transport.himalaya",
            label="Himalaya",
            grokbot_bindable=True,
            reference_default=False,
            modes=("read-only",),
            reason=HIMALAYA_LIMIT_REASON,
            capabilities=himalaya_caps,
        ),
    )


def catalog_by_id() -> dict[str, TransportCatalogEntry]:
    return {item.id: item for item in transport_catalog_entries()}


def reject_dual_transport_keys(payload: Mapping[str, Any], *, what: str) -> None:
    extra = FORBIDDEN_DUAL_KEYS.intersection(payload)
    if extra:
        raise TemplateTransitionError(
            f"{what} must persist exactly one Transport selector; "
            f"v1 does not accept simultaneous inbound/outbound drivers ({sorted(extra)})"
        )


def infer_driver_from_address(_address: str) -> None:
    """Domain inference is forbidden. Callers must pass an explicit driver."""
    return None


def normalize_driver(driver: Any) -> str:
    text = str(driver or "").strip().lower()
    aliases = {
        "gmail": DRIVER_GMAIL,
        "gmail-api": DRIVER_GMAIL,
        "gmail_api": DRIVER_GMAIL,
        "graph": DRIVER_GRAPH,
        "msgraph": DRIVER_GRAPH,
        "imap_smtp": DRIVER_IMAP_SMTP,
        "imap-smtp": DRIVER_IMAP_SMTP,
        "himalaya": DRIVER_HIMALAYA,
    }
    if not text:
        # Reference default — independent of any email domain.
        return DRIVER_GMAIL
    resolved = aliases.get(text)
    if resolved is None:
        raise TemplateTransitionError(
            f"unknown MailTransport driver {text!r}; Gmail is the Grok Bot "
            "reference default and other drivers are not inferred from an address"
        )
    return resolved


def parse_dedicated_profiles(raw: Any) -> tuple[DedicatedProfile, ...]:
    if raw is None or raw == "":
        return ()
    if isinstance(raw, Mapping):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        raise TemplateTransitionError("dedicated profiles must be a list")
    out: list[DedicatedProfile] = []
    seen: set[str] = set()
    for item in raw:
        if isinstance(item, DedicatedProfile):
            if item.selector in seen:
                raise TemplateTransitionError(
                    f"duplicate dedicated profile selector {item.selector!r}"
                )
            seen.add(item.selector)
            out.append(item)
            continue
        if not isinstance(item, Mapping):
            raise TemplateTransitionError("each dedicated profile must be an object")
        reject_dual_transport_keys(item, what="dedicated profile")
        selector = str(item.get("selector") or "").strip()
        driver = normalize_driver(item.get("driver") or DRIVER_GMAIL)
        address = normalize_email(str(item.get("account_address") or ""))
        cred = str(item.get("credential_env") or "GMAIL_OAUTH_TOKEN_PATH").strip()
        if not selector or address is None:
            raise TemplateTransitionError(
                "dedicated profile requires a non-secret selector and verified account address"
            )
        if selector in seen:
            raise TemplateTransitionError(f"duplicate dedicated profile selector {selector!r}")
        seen.add(selector)
        out.append(
            DedicatedProfile(
                selector=selector,
                driver=driver,
                account_address=address,
                credential_env=cred,
            )
        )
    return tuple(out)


def alias_caps_for(provider: str) -> frozenset[Any]:
    driver = normalize_provider(provider)
    return {
        "simplelogin": SIMPLELOGIN_AVAILABLE,
        "addy": ADDY_AVAILABLE,
        "cloudflare": CLOUDFLARE_AVAILABLE,
    }[driver]


def transport_caps_for(driver: str) -> frozenset[TransportCapability]:
    return {
        DRIVER_GMAIL: GMAIL_AVAILABLE,
        DRIVER_GRAPH: GRAPH_AVAILABLE,
        DRIVER_IMAP_SMTP: IMAP_SMTP_AVAILABLE,
        DRIVER_HIMALAYA: HIMALAYA_AVAILABLE,
    }[driver]


def default_selector_for(driver: str) -> str:
    if driver == DRIVER_GMAIL:
        return DRIVER_GMAIL_SELECTOR
    return f"{driver}-a"


def sender_route_compatible(
    *,
    provider: str,
    driver: str,
    send_mode: str,
) -> tuple[bool, str | None]:
    """AliasProvider must be able to originate the Identity through this Transport.

    Ordinary SMTP/API send is not proof of a provider-private reverse route.
    addy.io / Cloudflare cannot initiate. Graph is full-profile (including
    native reply). IMAP+SMTP / Himalaya are Grok Bot-bindable only in the
    honest bounded modes they advertise.
    """
    entry = catalog_by_id().get(driver)
    if entry is None or not entry.grokbot_bindable:
        return False, GROKBOT_UNSUPPORTED_REASON
    needed_alias = required_alias_capabilities(send_mode)
    have_alias = alias_caps_for(provider)
    missing_alias = needed_alias - have_alias
    if missing_alias:
        return False, (
            "AliasProvider cannot originate the Identity through this account "
            f"(missing {', '.join(sorted(c.value for c in missing_alias))})"
        )
    needed_tr = required_transport_capabilities(send_mode)
    have_tr = transport_caps_for(driver)
    missing_tr = needed_tr - have_tr
    if missing_tr:
        return False, (
            f"MailTransport {driver} cannot satisfy send_mode {send_mode!r} "
            f"(missing {', '.join(sorted(c.value for c in missing_tr))})"
        )
    return True, None


def _credential_present(
    driver: str,
    environ: Mapping[str, str],
    *,
    workspace: Path | None = None,
) -> bool:
    from aliaster.credential_files import (
        _is_placeholder,
        gmail_token_path_from_mapping,
    )

    if driver == DRIVER_GMAIL:
        if workspace is not None:
            from aliaster.secret_store import load_declaration, resolve_gmail_seed

            if load_declaration(workspace).is_keychain_read:
                return (
                    resolve_gmail_seed(
                        workspace=workspace,
                        environ=environ,
                        dotenv={},
                        gmail_transport=True,
                    )
                    is not None
                )
        raw = gmail_token_path_from_mapping(environ, gmail_transport=True)
        return bool(raw) and not _is_placeholder(raw)
    cred = DRIVER_CREDENTIAL_ENV.get(driver)
    if not cred:
        return False
    raw = str(environ.get(cred) or "").strip()
    return bool(raw) and not _is_placeholder(raw)


def _fake_flag_set(driver: str, environ: Mapping[str, str]) -> bool:
    fake_name = DRIVER_FAKE_ENV.get(driver)
    if not fake_name:
        return False
    return str(environ.get(fake_name) or "").strip().lower() in _TRUTHY


def default_transport_probe(
    driver: str,
    environ: Mapping[str, str],
    expected_address: str | None,
    *,
    profile_fetcher: Callable[[Mapping[str, str]], str | None] | None = None,
    account: str | None = None,
    workspace: Path | None = None,
) -> TransportProbeResult:
    """Read-only, service-backed proof for the actual bound Transport account.

    Credential presence and a Fake flag are not address proof. For an explicit
    Gmail driver the probe calls injectable ``users.getProfile`` (or the live
    authorized-user fetcher) and persists match-forwarding only when the
    returned account equals the forwarding destination. Graph / IMAP / Himalaya
    never fall back to Gmail. Callers may still inject a full probe hook.
    ``expected_address`` is not used to invent an account or select a driver.
    The expected address is only compared with the returned evidence by the
    caller. It never selects the account or becomes the proof. Tests inject
    the existing hook or mock the live client; fake flags cannot activate a
    production template. No messages are sent or marked as read.
    """
    del expected_address
    resolved = normalize_driver(driver)
    entry = catalog_by_id()[resolved]
    if not entry.grokbot_bindable:
        return TransportProbeResult(
            driver=resolved,
            grokbot_bindable=False,
            credential_present=False,
            reason=entry.reason,
        )
    present = _credential_present(resolved, environ, workspace=workspace)
    fake_name = DRIVER_FAKE_ENV.get(resolved)
    if fake_name and str(environ.get(fake_name) or "").strip().lower() in _TRUTHY:
        return TransportProbeResult(
            driver=resolved,
            grokbot_bindable=True,
            credential_present=present,
            reason="fake_transport_not_allowed",
        )
    if not present:
        return TransportProbeResult(
            driver=resolved,
            grokbot_bindable=True,
            credential_present=False,
            capabilities=entry.capabilities,
            reason="missing_credential",
        )
    if resolved in {DRIVER_IMAP_SMTP, DRIVER_HIMALAYA}:
        # Neither the generic IMAP login response nor a Himalaya configured
        # account address proves the mailbox's public address. Keep these
        # drivers available via explicit verified integration hooks only.
        return TransportProbeResult(
            driver=resolved,
            grokbot_bindable=True,
            credential_present=True,
            reason="account_address_probe_unsupported",
        )
    try:
        if resolved == DRIVER_GMAIL:
            from aliaster.gmail_live import LiveGmailClient

            if profile_fetcher is not None:
                raw_address = profile_fetcher(environ)
            else:
                from aliaster.gmail_live import fetch_authorized_user_profile_email
                from aliaster.secret_store import load_declaration

                if workspace is not None and load_declaration(workspace).is_keychain_read:
                    raw_address = fetch_authorized_user_profile_email(
                        environ, workspace=workspace
                    )
                else:
                    raw_address = fetch_authorized_user_profile_email(
                        environ, workspace=None
                    )
        elif resolved == DRIVER_GRAPH:
            from aliaster.gmail import parse_account_runtime_map
            from aliaster.graph import ACCOUNT_MAP_ENV, LiveGraphClient

            if not account or not account.strip():
                return TransportProbeResult(
                    driver=resolved,
                    grokbot_bindable=True,
                    credential_present=True,
                    reason="account_binding_unproved",
                )
            runtime_map = parse_account_runtime_map(
                environ.get(ACCOUNT_MAP_ENV), env_name=ACCOUNT_MAP_ENV
            )
            runtime_account = runtime_map.get(account.strip(), account.strip())
            with LiveGraphClient.from_env(environ=environ) as graph:
                raw_address = graph.get_account_address(account=runtime_account)
        else:
            raw_address = None
        address = normalize_email(raw_address) if isinstance(raw_address, str) else None
    except Exception:
        # Provider exceptions and bad credential files can contain secrets.
        # Expose a stable reason only; never retain the exception or payload.
        return TransportProbeResult(
            driver=resolved,
            grokbot_bindable=True,
            credential_present=True,
            reason="probe_failed",
        )
    return TransportProbeResult(
        driver=resolved,
        grokbot_bindable=True,
        credential_present=True,
        account_address=address,
        capabilities=entry.capabilities if address else (),
        reason="account_address_proved" if address else "probe_failed",
    )


def run_probe(
    driver: str,
    *,
    environ: Mapping[str, str],
    expected_address: str | None,
    hook: TransportProbe | None,
    profile_fetcher: Callable[[Mapping[str, str]], str | None] | None = None,
    account: str | None = None,
    workspace: Path | None = None,
) -> TransportProbeResult:
    resolved = normalize_driver(driver)
    if hook is not None:
        result = hook(
            resolved,
            dict(environ),
            expected_address,
        )
        if not isinstance(result, TransportProbeResult):
            raise TemplateTransitionError("transport probe returned an invalid result")
        return result
    return default_transport_probe(
        resolved, environ, expected_address,
        profile_fetcher=profile_fetcher, account=account, workspace=workspace,
    )


def _require_mode(mode: Any) -> str:
    chosen = str(mode or "").strip().lower()
    if chosen not in MAIL_BINDING_MODES:
        raise TemplateTransitionError(
            "mail_binding_mode must be match-forwarding, dedicated-outbound, or skipped"
        )
    return chosen


def _normalize_required_email(value: Any, what: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise TemplateTransitionError(f"{what} is required")
    email = normalize_email(text)
    if email is None:
        raise TemplateTransitionError(f"{what} must be a public email address")
    return email


def _identity_capabilities(
    *,
    send_mode: str,
    account_matches_forwarding: bool,
    probe: TransportProbeResult,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return (proved, loss) Identity-level READ/REPLY/SEND from one Transport."""
    have = set(probe.capabilities)
    proved: list[str] = []
    loss: list[str] = []
    can_read = (
        account_matches_forwarding
        and TransportCapability.READ_MESSAGES.value in have
        and TransportCapability.SEARCH_MESSAGES.value in have
    )
    can_reply = (
        can_read
        and TransportCapability.REPLY_THREAD.value in have
        and TransportCapability.NATIVE_THREAD_REF.value in have
    )
    can_send = TransportCapability.SEND_MESSAGE.value in have
    if send_mode in {"read-only", "reply-only", "allow", "new-thread"}:
        if can_read:
            proved.append(GRANT_READ)
        else:
            loss.append(GRANT_READ)
    if send_mode in {"reply-only", "allow"}:
        if can_reply:
            proved.append(GRANT_REPLY)
        else:
            loss.append(GRANT_REPLY)
    if send_mode in {"allow", "new-thread"}:
        if can_send:
            proved.append(GRANT_SEND)
        else:
            loss.append(GRANT_SEND)
    # Unique, stable order.
    order = (GRANT_READ, GRANT_REPLY, GRANT_SEND)
    proved_t = tuple(item for item in order if item in set(proved))
    loss_t = tuple(item for item in order if item in set(loss))
    return proved_t, loss_t


def decide_mail_binding(
    *,
    mode: Any,
    forwarding_destination: Any,
    provider: str,
    send_mode: str,
    recipient_policy_mode: str,
    grants: Sequence[str],
    driver: Any = None,
    transport: Any = None,
    account_address: Any = None,
    environ: Mapping[str, str] | None = None,
    probe: TransportProbe | None = None,
    dedicated_profiles: Any = None,
    acknowledge_fallback: bool = False,
    acknowledge_capability_loss: bool = False,
    confirm_skip_downgrade: bool = False,
    repair_declined: bool = False,
    retain_existing: bool = False,
    existing_transport: str | None = None,
    existing_account_address: str | None = None,
    existing_verified: bool = False,
    existing_proved_capabilities: Sequence[str] | None = None,
    existing_driver: str | None = None,
    fallback_from: Any = None,
    workspace: Path | None = None,
) -> MailBindingDecision:
    """Validate and return the single-Transport decision. No silent Gmail."""
    env = dict(environ or {})
    chosen = _require_mode(mode)
    dest = _normalize_required_email(forwarding_destination, "forwarding destination")
    provider_id = normalize_provider(provider)
    if provider_id not in KNOWN_PROVIDERS:
        raise TemplateTransitionError("provider must be simplelogin, addy, or cloudflare")
    profiles = parse_dedicated_profiles(dedicated_profiles)
    requested_driver = normalize_driver(driver) if driver not in (None, "") else DRIVER_GMAIL

    # Explicit: domain never participates in driver selection.
    infer_driver_from_address(dest)
    if account_address:
        infer_driver_from_address(str(account_address))

    if chosen == MODE_SKIPPED:
        return _decide_skip(
            dest=dest,
            provider_id=provider_id,
            send_mode=send_mode,
            recipient_policy_mode=recipient_policy_mode,
            grants=grants,
            confirm_skip_downgrade=confirm_skip_downgrade,
            retain_existing=retain_existing,
            existing_transport=existing_transport,
            existing_account_address=existing_account_address,
            existing_verified=existing_verified,
            existing_proved_capabilities=existing_proved_capabilities,
            existing_driver=existing_driver,
        )

    entry = catalog_by_id().get(requested_driver)
    if entry is None or not entry.grokbot_bindable:
        raise TemplateTransitionError(
            f"{GROKBOT_UNSUPPORTED_REASON}. Repair the preferred path, use a "
            "validated dedicated-outbound profile, or skip. Gmail is not "
            "invented from an email domain."
        )
    needed = required_transport_capabilities(send_mode)
    missing = needed - transport_caps_for(requested_driver)
    if missing:
        raise TemplateTransitionError(
            f"{entry.label} cannot satisfy send_mode {send_mode!r}. {entry.reason}. "
            "Gmail is not invented from an email domain."
        )

    selector = str(transport or "").strip() or default_selector_for(requested_driver)
    if chosen == MODE_MATCH:
        expected = dest
    else:
        expected = _normalize_required_email(
            account_address or dest, "dedicated outbound account address"
        )

    probe_result = run_probe(
        requested_driver,
        environ=env,
        expected_address=expected,
        hook=probe,
        account=selector,
        workspace=workspace,
    )

    if chosen == MODE_MATCH:
        return _decide_match(
            dest=dest,
            selector=selector,
            driver=requested_driver,
            provider_id=provider_id,
            send_mode=send_mode,
            recipient_policy_mode=recipient_policy_mode,
            grants=grants,
            probe_result=probe_result,
            profiles=profiles,
            acknowledge_fallback=acknowledge_fallback,
            acknowledge_capability_loss=acknowledge_capability_loss,
            repair_declined=repair_declined,
            env=env,
            probe=probe,
            workspace=workspace,
        )

    return _decide_dedicated(
        dest=dest,
        selector=selector,
        driver=requested_driver,
        expected=expected,
        provider_id=provider_id,
        send_mode=send_mode,
        recipient_policy_mode=recipient_policy_mode,
        grants=grants,
        probe_result=probe_result,
        acknowledge_fallback=acknowledge_fallback,
        acknowledge_capability_loss=acknowledge_capability_loss,
        fallback_from=str(fallback_from or "").strip() or None,
        env=env,
    )


def _repair_or_fallback_error(
    *,
    dest: str,
    probe_result: TransportProbeResult,
    profiles: tuple[DedicatedProfile, ...],
    repair_declined: bool,
    acknowledge_fallback: bool,
) -> None:
    if not probe_result.credential_present:
        if not repair_declined:
            raise TemplateTransitionError(
                "preferred Transport credential is missing; repair the Gmail "
                "authorized-user token file before fallback. Tokens are never "
                "copied between profiles."
            )
        if not profiles:
            raise TemplateTransitionError(
                "preferred Transport is uncredentialed and no dedicated-outbound "
                "profile is configured. Offer repair, back-navigation, or explicit "
                "Skip; Gmail is not invented."
            )
        if not acknowledge_fallback:
            raise TemplateTransitionError(
                "preferred forwarding mailbox cannot be used (missing credential). "
                f"Dedicated replacement {profiles[0].account_address} / "
                f"{profiles[0].selector} is available only after acknowledgement. "
                "Fallback is never silent."
            )
        return
    if not probe_result.grokbot_bindable:
        if not profiles:
            raise TemplateTransitionError(
                "preferred Transport is unsupported in Grok Bot and no dedicated "
                "profile is configured. Offer repair, back-navigation, or Skip; "
                "Gmail is not invented from an email domain."
            )
        if not acknowledge_fallback:
            raise TemplateTransitionError(
                "preferred forwarding mailbox cannot be used "
                f"({probe_result.reason or 'unsupported'}). Dedicated replacement "
                f"{profiles[0].account_address} / {profiles[0].selector} requires "
                "acknowledgement before replacing the one Transport."
            )


def _decide_match(
    *,
    dest: str,
    selector: str,
    driver: str,
    provider_id: str,
    send_mode: str,
    recipient_policy_mode: str,
    grants: Sequence[str],
    probe_result: TransportProbeResult,
    profiles: tuple[DedicatedProfile, ...],
    acknowledge_fallback: bool,
    acknowledge_capability_loss: bool,
    repair_declined: bool,
    env: Mapping[str, str],
    probe: TransportProbe | None,
    workspace: Path | None = None,
) -> MailBindingDecision:
    usable = (
        probe_result.grokbot_bindable
        and probe_result.credential_present
        and probe_result.account_address is not None
        and normalize_email(probe_result.account_address) == dest
    )
    if not usable:
        _repair_or_fallback_error(
            dest=dest,
            probe_result=probe_result,
            profiles=profiles,
            repair_declined=repair_declined,
            acknowledge_fallback=acknowledge_fallback,
        )
        if acknowledge_fallback and profiles:
            return _fallback_to_dedicated(
                dest=dest,
                profile=profiles[0],
                provider_id=provider_id,
                send_mode=send_mode,
                recipient_policy_mode=recipient_policy_mode,
                grants=grants,
                acknowledge_capability_loss=acknowledge_capability_loss,
                preferred_reason=probe_result.reason or "preferred_path_failed",
                env=env,
                probe=probe,
                workspace=workspace,
            )
        proved_addr = probe_result.account_address
        if proved_addr and normalize_email(proved_addr) != dest:
            raise TemplateTransitionError(
                "match-forwarding requires the Transport account to operate the "
                "discovered forwarding destination; email domain does not select "
                "a driver and a mismatched account is unsupported"
            )
        if probe_result.account_address is None:
            raise TemplateTransitionError(
                "Transport probe did not verify the account address; credential "
                "presence is not proof of mailbox access "
                f"({probe_result.reason or 'account_address_unproved'})"
            )
        raise TemplateTransitionError(
            "match-forwarding is not available; repair, acknowledged dedicated "
            "fallback, or explicit Skip are required. Gmail is not invented."
        )

    ok, why = sender_route_compatible(
        provider=provider_id, driver=driver, send_mode=send_mode
    )
    if not ok:
        raise TemplateTransitionError(why or "AliasProvider sender route is incompatible")

    proved, loss = _identity_capabilities(
        send_mode=send_mode,
        account_matches_forwarding=True,
        probe=probe_result,
    )
    if loss and GRANT_SEND in loss and GRANT_SEND in {g.upper() for g in grants}:
        raise TemplateTransitionError(
            "neither match-forwarding nor a dedicated profile supports requested "
            "SEND. Offer repair, back-navigation, or explicit Skip."
        )
    warnings: list[str] = []
    if loss:
        if not acknowledge_capability_loss:
            raise TemplateTransitionError(
                "match-forwarding cannot prove "
                f"{', '.join(loss)}; acknowledge capability loss before persisting"
            )
        warnings.append(f"capability_loss:{','.join(loss)}")
    return MailBindingDecision(
        mode=MODE_MATCH,
        forwarding_destination=dest,
        transport=selector,
        driver=driver,
        account_address=dest,
        fresh_skip=False,
        capability_loss=loss,
        proved_capabilities=proved,
        send_mode=send_mode,
        grants=tuple(str(g).upper() for g in grants),
        recipient_policy_mode=recipient_policy_mode,
        acknowledge_capability_loss=acknowledge_capability_loss,
        warnings=tuple(warnings),
        audit={
            "mode": MODE_MATCH,
            "transport": selector,
            "fallback_from": None,
            "capability_loss": list(loss),
        },
    )


def _fallback_to_dedicated(
    *,
    dest: str,
    profile: DedicatedProfile,
    provider_id: str,
    send_mode: str,
    recipient_policy_mode: str,
    grants: Sequence[str],
    acknowledge_capability_loss: bool,
    preferred_reason: str,
    env: Mapping[str, str],
    probe: TransportProbe | None,
    workspace: Path | None = None,
) -> MailBindingDecision:
    if profile.driver != DRIVER_GMAIL:
        entry = catalog_by_id().get(profile.driver)
        if entry is None or not entry.grokbot_bindable:
            raise TemplateTransitionError(
                "dedicated fallback driver is not Grok Bot-bindable; Gmail is not invented"
            )
    result = run_probe(
        profile.driver,
        environ=env,
        expected_address=profile.account_address,
        hook=probe,
        account=profile.selector,
        workspace=workspace,
    )
    if not result.credential_present:
        raise TemplateTransitionError(
            "dedicated-outbound profile is uncredentialed; tokens are never copied "
            "from the preferred path. Offer repair or Skip."
        )
    proved_addr = normalize_email(result.account_address or "")
    if proved_addr != profile.account_address:
        raise TemplateTransitionError(
            "dedicated-outbound account probe did not verify the profile address"
        )
    return _finish_dedicated(
        dest=dest,
        selector=profile.selector,
        driver=profile.driver,
        expected=profile.account_address,
        provider_id=provider_id,
        send_mode=send_mode,
        recipient_policy_mode=recipient_policy_mode,
        grants=grants,
        probe_result=result,
        acknowledge_capability_loss=acknowledge_capability_loss,
        fallback_from=MODE_MATCH,
        fallback_reason=preferred_reason,
    )


def _decide_dedicated(
    *,
    dest: str,
    selector: str,
    driver: str,
    expected: str,
    provider_id: str,
    send_mode: str,
    recipient_policy_mode: str,
    grants: Sequence[str],
    probe_result: TransportProbeResult,
    acknowledge_fallback: bool,
    acknowledge_capability_loss: bool,
    fallback_from: str | None,
    env: Mapping[str, str],
) -> MailBindingDecision:
    del env  # credentials already reflected in probe_result; never copied.
    if fallback_from == MODE_MATCH and not acknowledge_fallback:
        raise TemplateTransitionError(
            "dedicated fallback from match-forwarding requires acknowledgement "
            "and is never silent"
        )
    if not probe_result.credential_present:
        raise TemplateTransitionError(
            "dedicated-outbound credential is missing; repair the token file. "
            "Tokens are never copied between profiles."
        )
    if not probe_result.grokbot_bindable:
        raise TemplateTransitionError(
            "dedicated-outbound driver is not Grok Bot-bindable. "
            f"{probe_result.reason or GROKBOT_UNSUPPORTED_REASON}"
        )
    proved_addr = normalize_email(probe_result.account_address or "")
    if proved_addr != expected:
        raise TemplateTransitionError(
            "dedicated-outbound Transport probe did not verify the selected "
            "sending address; email domain does not select a driver"
        )
    return _finish_dedicated(
        dest=dest,
        selector=selector,
        driver=driver,
        expected=expected,
        provider_id=provider_id,
        send_mode=send_mode,
        recipient_policy_mode=recipient_policy_mode,
        grants=grants,
        probe_result=probe_result,
        acknowledge_capability_loss=acknowledge_capability_loss,
        fallback_from=fallback_from,
        fallback_reason="preferred_path_failed" if fallback_from else None,
    )


def _finish_dedicated(
    *,
    dest: str,
    selector: str,
    driver: str,
    expected: str,
    provider_id: str,
    send_mode: str,
    recipient_policy_mode: str,
    grants: Sequence[str],
    probe_result: TransportProbeResult,
    acknowledge_capability_loss: bool,
    fallback_from: str | None,
    fallback_reason: str | None,
) -> MailBindingDecision:
    matches_forward = expected == dest
    effective_mode = send_mode
    if not matches_forward and send_mode in {"allow", "reply-only"}:
        # Different address: READ/REPLY of the forwarding mailbox are unavailable.
        if send_mode == "allow" or recipient_policy_mode in SEND_CAPABLE_RECIPIENT_MODES:
            effective_mode = "new-thread"
        else:
            effective_mode = "read-only"
    ok, why = sender_route_compatible(
        provider=provider_id, driver=driver, send_mode=effective_mode
    )
    if not ok:
        # Dedicated cannot use the AliasProvider route. Public alias stays.
        raise TemplateTransitionError(
            (why or "dedicated outbound is incompatible with the AliasProvider route")
            + "; the dedicated address never replaces the public Identity alias"
        )
    proved, loss = _identity_capabilities(
        send_mode=send_mode if matches_forward else effective_mode,
        account_matches_forwarding=matches_forward,
        probe=probe_result,
    )
    if not matches_forward:
        # Honest v1 consequence of a single replacement Transport.
        extra_loss = [GRANT_READ, GRANT_REPLY]
        loss = tuple(dict.fromkeys([*loss, *extra_loss]))
        proved = tuple(item for item in proved if item == GRANT_SEND)
        if GRANT_SEND not in proved and (
            recipient_policy_mode in SEND_CAPABLE_RECIPIENT_MODES
            or GRANT_SEND in {g.upper() for g in grants}
        ):
            raise TemplateTransitionError(
                "neither match-forwarding nor dedicated-outbound supports requested "
                "SEND. Offer repair, back-navigation, or explicit Skip; Gmail is "
                "not invented."
            )
    if loss and not acknowledge_capability_loss:
        raise TemplateTransitionError(
            "dedicated-outbound replaces the one Transport. "
            f"Capability loss: {', '.join(loss)}. "
            "Read/reply are unavailable unless this same Transport proves them. "
            "Acknowledge capability loss before persisting."
        )
    grant_list = derived_grants(effective_mode, recipient_policy_mode)
    warnings = [
        "dedicated_replaces_single_transport",
        f"capability_loss:{','.join(loss)}" if loss else "",
    ]
    return MailBindingDecision(
        mode=MODE_DEDICATED,
        forwarding_destination=dest,
        transport=selector,
        driver=driver,
        account_address=expected,
        fallback_from=fallback_from,
        fallback_reason=fallback_reason,
        capability_loss=loss,
        proved_capabilities=proved,
        send_mode=effective_mode,
        grants=tuple(grant_list),
        recipient_policy_mode=recipient_policy_mode,
        acknowledge_fallback=bool(fallback_from),
        acknowledge_capability_loss=acknowledge_capability_loss,
        warnings=tuple(item for item in warnings if item),
        audit={
            "mode": MODE_DEDICATED,
            "transport": selector,
            "fallback_from": fallback_from,
            "fallback_reason": fallback_reason,
            "replacement_account": expected,
            "preferred_destination": dest,
            "capability_loss": list(loss),
        },
    )


def _decide_skip(
    *,
    dest: str,
    provider_id: str,
    send_mode: str,
    recipient_policy_mode: str,
    grants: Sequence[str],
    confirm_skip_downgrade: bool,
    retain_existing: bool,
    existing_transport: str | None,
    existing_account_address: str | None,
    existing_verified: bool,
    existing_proved_capabilities: Sequence[str] | None,
    existing_driver: str | None = None,
) -> MailBindingDecision:
    del provider_id, send_mode, grants
    needs_downgrade = recipient_policy_mode in SEND_CAPABLE_RECIPIENT_MODES
    if needs_downgrade and not confirm_skip_downgrade:
        raise TemplateTransitionError(
            "explicit Skip while allow-all/allowlist/denylist remains is a "
            "configuration error until the user confirms the fail-closed "
            "downgrade to deny-new-send"
        )
    policy_mode = MODE_DENY_NEW_SEND
    # Skip always denies new send. Fresh skip has no Transport.
    if retain_existing:
        if not existing_verified or not existing_transport:
            raise TemplateTransitionError(
                "reconfiguration Skip may retain one existing freshly verified "
                "Transport; none is present. Fresh Skip leaves the Identity CREATED."
            )
        proved = tuple(
            str(item).upper()
            for item in (existing_proved_capabilities or ())
            if str(item).upper() in {GRANT_READ, GRANT_REPLY}
        )
        if GRANT_REPLY in proved:
            retained_mode = "reply-only"
            retained_grants = (GRANT_READ, GRANT_REPLY)
        elif GRANT_READ in proved:
            retained_mode = "read-only"
            retained_grants = (GRANT_READ,)
        else:
            raise TemplateTransitionError(
                "retained Transport does not prove READ or REPLY; cannot skip-change "
                "and keep a dishonest capability set"
            )
        addr = normalize_email(existing_account_address or dest)
        return MailBindingDecision(
            mode=MODE_SKIPPED,
            forwarding_destination=dest,
            transport=existing_transport,
            driver=normalize_driver(existing_driver) if existing_driver else DRIVER_GMAIL,
            account_address=addr,
            fresh_skip=False,
            retain_existing=True,
            proved_capabilities=retained_grants,
            capability_loss=(GRANT_SEND,),
            send_mode=retained_mode,
            grants=retained_grants,
            recipient_policy_mode=policy_mode,
            confirm_skip_downgrade=confirm_skip_downgrade or needs_downgrade,
            next_action=SEND_UNAVAILABLE_TRANSPORT_SKIPPED,
            warnings=("SEND: unavailable (transport skipped)",),
            audit={
                "mode": MODE_SKIPPED,
                "fresh_skip": False,
                "retain_existing": True,
                "transport": existing_transport,
                "decision": SEND_UNAVAILABLE_TRANSPORT_SKIPPED,
            },
        )

    return MailBindingDecision(
        mode=MODE_SKIPPED,
        forwarding_destination=dest,
        transport=None,
        driver=None,
        account_address=None,
        fresh_skip=True,
        proved_capabilities=(),
        capability_loss=(GRANT_READ, GRANT_REPLY, GRANT_SEND),
        send_mode="read-only",
        grants=(),
        recipient_policy_mode=policy_mode,
        confirm_skip_downgrade=confirm_skip_downgrade or needs_downgrade,
        next_action=SEND_UNAVAILABLE_TRANSPORT_SKIPPED,
        warnings=(
            "fresh Skip leaves the Identity CREATED; Aliaster cannot read, "
            "reply, or send without a Transport",
        ),
        audit={
            "mode": MODE_SKIPPED,
            "fresh_skip": True,
            "transport": None,
            "decision": SEND_UNAVAILABLE_TRANSPORT_SKIPPED,
        },
    )


def mail_binding_prompt_payload(
    *,
    forwarding_destination: str | None,
    send_mode: str | None,
    dedicated_profiles: Sequence[DedicatedProfile] = (),
) -> dict[str, Any]:
    options = [item.to_dict() for item in transport_catalog_entries()]
    modes = [
        {
            "id": MODE_MATCH,
            "label": "Match forwarding mailbox (recommended)",
            "recommended": True,
        },
        {
            "id": MODE_DEDICATED,
            "label": "Dedicated outbound (replaces the one Transport)",
        },
        {
            "id": MODE_SKIPPED,
            "label": "Skip Transport setup (not a hidden Gmail default)",
        },
    ]
    return {
        "kind": "select",
        "encrypted": True,
        "collects_secret": True,
        "implemented": True,
        "slice": "4c",
        "reference_default_driver": DRIVER_GMAIL,
        "infer_driver_from_domain": False,
        "single_transport": True,
        "dual_transport": False,
        "free_text_destination": False,
        "forwarding_destination": forwarding_destination,
        "send_mode": send_mode,
        "options": {
            "modes": modes,
            "transports": options,
            "dedicated_profiles": [item.to_dict() for item in dedicated_profiles],
        },
        "fields": [
            {
                "key": "mail_binding_mode",
                "kind": "select",
                "required": True,
                "options": [MODE_MATCH, MODE_DEDICATED, MODE_SKIPPED],
            },
            {
                "key": "transport",
                "kind": "select",
                "required": False,
                "note": "Exactly one selector. Gmail is the Grok Bot-bindable default.",
            },
            {
                "key": "account_address",
                "kind": "string",
                "required": False,
                "note": (
                    "Required for dedicated-outbound. Never inferred from the "
                    "forwarding address domain."
                ),
            },
            {
                "key": "GMAIL_OAUTH_TOKEN_PATH",
                "kind": "encrypted_file",
                "secret": True,
                "required": False,
                "target": "env",
                "control": "encrypted_file",
                "note": "Authorized-user JSON. Injected as GMAIL_OAUTH_TOKEN_PATH.",
            },
            {
                "key": "ALIASTER_GRAPH_TOKEN",
                "kind": "encrypted_text",
                "secret": True,
                "required": False,
                "target": "env",
                "control": "encrypted_text",
                "note": "Graph bearer token. Injected as ALIASTER_GRAPH_TOKEN.",
            },
            {
                "key": "ALIASTER_IMAP_SMTP_PASSWORD",
                "kind": "encrypted_text",
                "secret": True,
                "required": False,
                "target": "env",
                "control": "encrypted_text",
            },
            {
                "key": "ALIASTER_HIMALAYA_CONFIG",
                "kind": "encrypted_file",
                "secret": False,
                "required": False,
                "target": "env",
                "control": "encrypted_file",
                "note": "Host-managed Himalaya TOML path.",
            },
            {
                "key": "acknowledge_fallback",
                "kind": "bool",
                "required": False,
                "note": "Required to persist dedicated replacement of match-forwarding.",
            },
            {
                "key": "acknowledge_capability_loss",
                "kind": "bool",
                "required": False,
            },
            {
                "key": "confirm_skip_downgrade",
                "kind": "bool",
                "required": False,
                "note": "Required when Skip would rewrite a send-capable recipient mode.",
            },
        ],
        "unsupported_component_ids": [],
    }
