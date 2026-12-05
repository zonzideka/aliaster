"""Declarative onboarding manifest: the single source of truth for init.

This module describes the selectable components (AliasProviders, MailTransports,
policy, MCP) and, for each, the fields a user must supply — including whether a
field is a **secret** (rendered as an encrypted input and stored in a secret
vault / injected as an environment variable) versus non-secret config that may
be written to ``.env`` or ``identities.yaml``.

The standalone ``aliaster init`` CLI and optional onboarding UIs read this
manifest so component selection, secret handling, validation, and generated
config stay consistent. Adding a driver means editing this manifest, not the
UI. Host-specific phases are retained for the optional template integration.

Invariants enforced by tests:
- Every ``secret`` field targets the environment (never ``identities.yaml``),
  matching the layer's rule that tokens only enter at the runtime injection
  boundary.
- Every environment-targeted field name is documented in ``.env.example``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping

import yaml

from aliaster.alias_provider import (
    ADDY_AVAILABLE,
    CLOUDFLARE_AVAILABLE,
    SIMPLELOGIN_AVAILABLE,
    required_capabilities,
)
from aliaster.exceptions import IdentityConfigError
from aliaster.identities import IDENTITIES_SCHEMA_VERSION
from aliaster.policy import (
    MODE_ALLOWLIST,
    MODE_DENY_NEW_SEND,
    RECIPIENT_MODES,
    parse_policy_config,
)
from aliaster.transport import (
    GMAIL_AVAILABLE,
    GRAPH_AVAILABLE,
    HIMALAYA_AVAILABLE,
    IMAP_SMTP_AVAILABLE,
    required_transport_capabilities,
)

MANIFEST_VERSION = 1

# Field targets.
TARGET_ENV = "env"
TARGET_YAML = "yaml"

# Component groups (a user typically picks one per group, plus policy/mcp).
GROUP_ALIAS_PROVIDER = "alias_provider"
GROUP_TRANSPORT = "transport"


@dataclass(frozen=True)
class Field:
    """One prompt in the onboarding dialog.

    ``key`` is the environment variable name when ``target == "env"``, or a
    logical key (consumed by the config generator) when ``target == "yaml"``.
    ``secret`` fields must be ``target == "env"`` and are rendered as encrypted
    inputs; their values never touch ``identities.yaml``.
    """

    key: str
    label: str
    target: str = TARGET_ENV
    secret: bool = False
    required: bool = False
    default: Any = None
    example: str | None = None
    note: str | None = None
    is_path: bool = False
    kind: str = "string"  # string | bool | int | domains

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "key": self.key,
            "label": self.label,
            "target": self.target,
            "secret": self.secret,
            "required": self.required,
            "kind": self.kind,
        }
        if self.default is not None:
            data["default"] = self.default
        if self.example is not None:
            data["example"] = self.example
        if self.note is not None:
            data["note"] = self.note
        if self.is_path:
            data["is_path"] = True
        return data


@dataclass(frozen=True)
class Component:
    """A selectable onboarding component and the fields it needs."""

    id: str
    label: str
    description: str = ""
    group: str | None = None
    required: bool = False
    requires: tuple[str, ...] = ()
    modes: tuple[str, ...] = ()
    fields: tuple[Field, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.id,
            "label": self.label,
            "required": self.required,
            "fields": [item.to_dict() for item in self.fields],
        }
        if self.description:
            data["description"] = self.description
        if self.group:
            data["group"] = self.group
        if self.requires:
            data["requires"] = list(self.requires)
        if self.modes:
            data["modes"] = list(self.modes)
        return data


@dataclass(frozen=True)
class Rule:
    """A cross-component dependency shown/validated during selection."""

    id: str
    reason: str
    if_mode_in: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"id": self.id, "reason": self.reason}
        if self.if_mode_in:
            data["if_mode_in"] = list(self.if_mode_in)
        if self.requires:
            data["requires"] = list(self.requires)
        return data


@dataclass(frozen=True)
class Phase:
    """One ordered Grok Bot onboarding step (host UI contract).

    ``target_state`` matches :class:`aliaster.template.states.TemplateState`.
    ``collects_secret`` marks encrypted host controls; secret *values* still
    target the environment (never YAML) via the component ``Field`` list.
    """

    id: str
    label: str
    order: int
    target_state: str
    description: str = ""
    collects_secret: bool = False
    component_ids: tuple[str, ...] = ()
    unsupported_component_ids: tuple[str, ...] = ()
    unsupported_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.id,
            "label": self.label,
            "order": self.order,
            "target_state": self.target_state,
            "collects_secret": self.collects_secret,
        }
        if self.description:
            data["description"] = self.description
        if self.component_ids:
            data["component_ids"] = list(self.component_ids)
        if self.unsupported_component_ids:
            data["unsupported_component_ids"] = list(self.unsupported_component_ids)
        if self.unsupported_reason:
            data["unsupported_reason"] = self.unsupported_reason
        return data


@dataclass(frozen=True)
class OnboardingManifest:
    version: int
    components: tuple[Component, ...] = ()
    rules: tuple[Rule, ...] = ()
    phases: tuple[Phase, ...] = ()

    def component_ids(self) -> tuple[str, ...]:
        return tuple(item.id for item in self.components)

    def env_fields(self) -> tuple[Field, ...]:
        return tuple(
            f for c in self.components for f in c.fields if f.target == TARGET_ENV
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "components": [item.to_dict() for item in self.components],
            "rules": [item.to_dict() for item in self.rules],
            "phases": [item.to_dict() for item in self.phases],
        }


_SEND_MODES = ("read-only", "reply-only", "new-thread", "allow")


def build_manifest() -> OnboardingManifest:
    """Return the onboarding manifest (single source of truth)."""
    components = (
        Component(
            id="core",
            label="Core (required)",
            description="Identity registry + local case store. No API keys needed.",
            required=True,
            fields=(
                Field(
                    key="ALIASTER_CONFIG",
                    label="Path to identities.yaml",
                    target=TARGET_ENV,
                    required=False,
                    default="./identities.yaml",
                    is_path=True,
                ),
            ),
        ),
        Component(
            id="policy",
            label="Policy (recommended)",
            description="SEND/REPLY/READ grants, new-send recipient policy, daily quota. "
            "Missing policy fails closed (send/reply denied). Default recipient "
            "mode is deny-new-send.",
            requires=("core",),
            fields=(
                Field(
                    key="agent",
                    label="Trusted principal name",
                    target=TARGET_YAML,
                    required=True,
                    example="aliaster-user",
                    note="Must match policy.grants and ALIASTER_AGENT.",
                ),
                Field(
                    key="allow_domains",
                    label="Allowed recipient domains (legacy allowlist input)",
                    target=TARGET_YAML,
                    required=False,
                    example="example.com",
                    kind="domains",
                    note=(
                        "Optional. Empty or omitted defaults to deny-new-send. "
                        "Prefer policy.new_send_recipients. No vendor preset."
                    ),
                ),
                Field(
                    key="new_send_mode",
                    label="New-send recipient policy mode",
                    target=TARGET_YAML,
                    required=False,
                    default="deny-new-send",
                    example="deny-new-send",
                    note="deny-new-send (default), allow-all, allowlist, or denylist.",
                ),
                Field(
                    key="daily_quota",
                    label="Daily send quota per principal",
                    target=TARGET_YAML,
                    default=20,
                    kind="int",
                ),
            ),
        ),
        Component(
            id="alias.simplelogin",
            label="AliasProvider: SimpleLogin",
            description="Reverse-alias provider. Required for reply/new-thread sends.",
            group=GROUP_ALIAS_PROVIDER,
            modes=_SEND_MODES,
            fields=(
                Field(
                    key="SIMPLELOGIN_API_KEY",
                    label="SimpleLogin API Key",
                    secret=True,
                    required=True,
                ),
                Field(
                    key="ALIASTER_DOMAIN_ALLOWLIST",
                    label="Alias domain allowlist (comma-separated)",
                    required=True,
                    example="example.com",
                    kind="domains",
                    note="Empty = deny-all (fail-closed). No hardcoded default domain.",
                ),
            ),
        ),
        Component(
            id="alias.addy",
            label="AliasProvider: addy.io",
            description="Inbound + native-reply alias provider (no reverse alias; "
            "reply-only / read-only).",
            group=GROUP_ALIAS_PROVIDER,
            modes=("read-only", "reply-only"),
            fields=(
                Field(key="ADDY_API_KEY", label="addy.io API Key", secret=True, required=True),
                Field(
                    key="ADDY_DOMAIN_ALLOWLIST",
                    label="addy.io alias domain allowlist",
                    required=True,
                    kind="domains",
                    note="Empty = deny-all.",
                ),
            ),
        ),
        Component(
            id="alias.cloudflare",
            label="AliasProvider: Cloudflare Email Routing",
            description="Inbound-only alias provider (read-only).",
            group=GROUP_ALIAS_PROVIDER,
            modes=("read-only",),
            fields=(
                Field(key="CLOUDFLARE_API_TOKEN", label="Cloudflare API token", secret=True, required=True),
                Field(key="CLOUDFLARE_ZONE_ID", label="Cloudflare zone id", required=True),
                Field(key="CLOUDFLARE_ACCOUNT_ID", label="Cloudflare account id", required=True),
                Field(
                    key="CLOUDFLARE_EMAIL_DOMAIN_ALLOWLIST",
                    label="Cloudflare email domain allowlist",
                    required=True,
                    kind="domains",
                    note="Empty = deny-all.",
                ),
            ),
        ),
        Component(
            id="transport.gmail",
            label="MailTransport: Gmail",
            description="Reference transport. Supports all send modes.",
            group=GROUP_TRANSPORT,
            modes=_SEND_MODES,
            fields=(
                Field(
                    key="GMAIL_OAUTH_TOKEN_PATH",
                    label="Gmail OAuth token file",
                    secret=True,
                    required=True,
                    is_path=True,
                    note="Authorized-user token JSON. See docs/GMAIL.md.",
                ),
                Field(
                    key="ALIASTER_GMAIL_FAKE",
                    label="Use in-memory fake Gmail (tests/local only)",
                    kind="bool",
                    note="Set to 1 to run without real credentials. Not for production.",
                ),
            ),
        ),
        Component(
            id="transport.graph",
            label="MailTransport: Microsoft Graph",
            description="Microsoft Graph v1.0 driver. Supports all send modes.",
            group=GROUP_TRANSPORT,
            modes=_SEND_MODES,
            fields=(
                Field(
                    key="ALIASTER_GRAPH_TOKEN",
                    label="Microsoft Graph bearer token",
                    secret=True,
                    required=True,
                    note="OAuth acquisition is out of scope; provide a token.",
                ),
            ),
        ),
        Component(
            id="transport.imap_smtp",
            label="MailTransport: IMAP + SMTP",
            description="Bounded stdlib driver (read-only / new-thread).",
            group=GROUP_TRANSPORT,
            modes=("read-only", "new-thread"),
            fields=(
                Field(key="ALIASTER_IMAP_HOST", label="IMAP host", required=True),
                Field(key="ALIASTER_SMTP_HOST", label="SMTP host", required=True),
                Field(
                    key="ALIASTER_IMAP_SMTP_USERNAME",
                    label="IMAP/SMTP username",
                    required=True,
                ),
                Field(
                    key="ALIASTER_IMAP_SMTP_PASSWORD",
                    label="IMAP/SMTP password (app password recommended)",
                    secret=True,
                    required=True,
                ),
            ),
        ),
        Component(
            id="transport.himalaya",
            label="MailTransport: Himalaya (optional)",
            description="Optional bounded CLI driver (read-only only).",
            group=GROUP_TRANSPORT,
            modes=("read-only",),
            fields=(
                Field(key="ALIASTER_HIMALAYA_BIN", label="himalaya binary path", is_path=True),
                Field(key="ALIASTER_HIMALAYA_CONFIG", label="himalaya config path", is_path=True),
            ),
        ),
        Component(
            id="mcp",
            label="Agent-facing MCP server",
            description="Registers the four mail.* tools over stdio.",
            requires=("policy",),
            fields=(
                Field(
                    key="ALIASTER_AGENT",
                    label="Trusted MCP principal",
                    required=True,
                    example="aliaster-user",
                    note="Must match a key in policy.grants.",
                ),
            ),
        ),
    )
    rules = (
        Rule(
            id="reverse-alias-needs-simplelogin",
            reason="new-thread / allow start new threads via a SimpleLogin reverse "
            "alias (INITIATE_AS_ALIAS + CORRESPONDENT_ADDRESS); addy.io and "
            "Cloudflare cannot. reply-only also works with addy.io (REPLY_AS_ALIAS).",
            if_mode_in=("new-thread", "allow"),
            requires=("alias.simplelogin",),
        ),
        Rule(
            id="mcp-needs-transport",
            reason="The MCP server needs at least one MailTransport to read/send.",
            requires=("transport.gmail|transport.graph|transport.imap_smtp|transport.himalaya",),
        ),
    )
    return OnboardingManifest(
        version=MANIFEST_VERSION,
        components=components,
        rules=rules,
        phases=_build_phases(),
    )


def _build_phases() -> tuple[Phase, ...]:
    """Ordered onboarding phases for the Grok Bot template host.

    Slice 1 executes confirm + deploy. Slice 2 executes choose_provider and
    collect_provider_secret (encrypted process-env injection). Slice 3 discovers
    provider state. Slice 4a selects binding/principal/recipient policy.
    Slice 4b decides the single Identity Transport (match / dedicated / skip)
    and generates CONFIGURED. Later phases belong to Slices 5a–5b.
    """
    alias_components = ("alias.simplelogin", "alias.addy", "alias.cloudflare")
    grokbot_unsupported_transports: tuple[str, ...] = ()
    return (
        Phase(
            id="confirm",
            label="Confirm initialization",
            order=1,
            target_state="CONFIRMED",
            description="User confirms Initialize Aliaster Bot. No side effects before this.",
        ),
        Phase(
            id="deploy",
            label="Deploy Aliaster",
            order=2,
            target_state="DEPLOYED",
            description=(
                "Pinned checkout, .venv, full-send extras, and a disabled MCP "
                "registration. No clone/pull/venv/install checklist."
            ),
        ),
        Phase(
            id="choose_provider",
            label="Choose AliasProvider",
            order=3,
            target_state="PROVIDER_SELECTED",
            description="SimpleLogin is recommended for full send; addy.io and Cloudflare are bounded.",
            component_ids=alias_components,
        ),
        Phase(
            id="collect_provider_secret",
            label="Collect provider secret",
            order=4,
            target_state="PROVIDER_SECRET_BOUND",
            description=(
                "Encrypted API-key/token input. Injected as an environment "
                "variable; never written to answers.json or identities.yaml."
            ),
            collects_secret=True,
            component_ids=alias_components,
        ),
        Phase(
            id="discover_provider",
            label="Discover provider state",
            order=5,
            target_state="DISCOVERED",
            description="Normalize domains, public aliases, and forwarding destinations.",
            component_ids=alias_components,
        ),
        Phase(
            id="choose_provider_binding",
            label="Choose provider binding",
            order=6,
            target_state="PROVIDER_BINDING_SELECTED",
            description="Select domain, existing public alias, forwarding destination, and Identity name.",
            component_ids=alias_components,
        ),
        Phase(
            id="choose_principal",
            label="Trusted principal",
            order=7,
            target_state="PRINCIPAL_SELECTED",
            description="Principal must match policy.grants and ALIASTER_AGENT.",
            component_ids=("policy", "mcp"),
        ),
        Phase(
            id="choose_recipient_policy",
            label="New-send recipient policy",
            order=8,
            target_state="RECIPIENT_POLICY_SELECTED",
            description=(
                "deny-new-send (default), confirmed allow-all, allowlist, or denylist."
            ),
            component_ids=("policy",),
        ),
        Phase(
            id="choose_mail_binding",
            label="Outbound / Transport binding",
            order=9,
            target_state="MAIL_BINDING_DECIDED",
            description=(
                "match-forwarding, dedicated-outbound, or explicit skip. "
                "Gmail is the reference/default Transport; Graph, IMAP+SMTP, "
                "and Himalaya are bindable in their honest bounded modes."
            ),
            collects_secret=True,
            component_ids=(
                "transport.gmail",
                "transport.graph",
                "transport.imap_smtp",
                "transport.himalaya",
            ),
            unsupported_component_ids=grokbot_unsupported_transports,
            unsupported_reason="",
        ),
        Phase(
            id="generate_config",
            label="Generate configuration",
            order=10,
            target_state="CONFIGURED",
            description="Write identities.yaml (state CREATED) and non-secret runtime config.",
            component_ids=("core", "policy"),
        ),
        Phase(
            id="preflight",
            label="Strict preflight",
            order=11,
            target_state="PREFLIGHT_PASSED",
            description="Grok Bot doctor profile; config-fingerprint invalidation on change.",
        ),
        Phase(
            id="activate_identity",
            label="Activate Identity",
            order=12,
            target_state="IDENTITY_ACTIVATED",
            description="Audited Registry CREATED→ACTIVE. Not a YAML edit.",
        ),
        Phase(
            id="activate_connector",
            label="Activate MCP connector",
            order=13,
            target_state="ACTIVE",
            description=(
                "Enable only the proved READ/REPLY/SEND subset. Catalog stays "
                "the frozen four mail.* tools."
            ),
            component_ids=("mcp",),
        ),
    )


def manifest_dict() -> dict[str, Any]:
    return build_manifest().to_dict()


def manifest_json(*, indent: int | None = 2) -> str:
    return json.dumps(manifest_dict(), indent=indent, ensure_ascii=False, sort_keys=False)


# --- config generation (P2): answers -> .env + identities.yaml ------------

# Selected component id -> mailbox provider / catalog driver.
TRANSPORT_PROVIDER: dict[str, str] = {
    "transport.gmail": "gmail",
    "transport.graph": "graph",
    "transport.imap_smtp": "imap_smtp",
    "transport.himalaya": "himalaya",
}
ALIAS_DRIVER: dict[str, str] = {
    "alias.simplelogin": "simplelogin",
    "alias.addy": "addy",
    "alias.cloudflare": "cloudflare",
}
_ALIAS_CAPS = {
    "simplelogin": SIMPLELOGIN_AVAILABLE,
    "addy": ADDY_AVAILABLE,
    "cloudflare": CLOUDFLARE_AVAILABLE,
}
_TRANSPORT_CAPS = {
    "gmail": GMAIL_AVAILABLE,
    "himalaya": HIMALAYA_AVAILABLE,
    "imap_smtp": IMAP_SMTP_AVAILABLE,
    "graph": GRAPH_AVAILABLE,
}
_VALID_SEND_MODES = frozenset({"read-only", "reply-only", "new-thread", "allow"})
_TRUTHY = frozenset({"1", "true", "yes", "on"})
# A required credential field is satisfied when its driver's *_FAKE flag is on
# (local/test doubles need no real credential).
_FAKE_SATISFIES: dict[str, str] = {
    "GMAIL_OAUTH_TOKEN_PATH": "ALIASTER_GMAIL_FAKE",
    "ALIASTER_GRAPH_TOKEN": "ALIASTER_GRAPH_FAKE",
    "ALIASTER_IMAP_HOST": "ALIASTER_IMAP_SMTP_FAKE",
    "ALIASTER_SMTP_HOST": "ALIASTER_IMAP_SMTP_FAKE",
    "ALIASTER_IMAP_SMTP_USERNAME": "ALIASTER_IMAP_SMTP_FAKE",
    "ALIASTER_IMAP_SMTP_PASSWORD": "ALIASTER_IMAP_SMTP_FAKE",
}


@dataclass(frozen=True)
class GeneratedConfig:
    """Result of generating config from onboarding answers."""

    env_text: str
    identities: dict[str, Any]
    warnings: tuple[str, ...] = ()

    def identities_yaml(self) -> str:
        return yaml.safe_dump(self.identities, sort_keys=False, allow_unicode=True)


def _as_domain_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    raise IdentityConfigError("allow_domains must be a string or list")


def generate_config(answers: dict[str, Any]) -> GeneratedConfig:
    """Turn onboarding answers into ``.env`` text + an ``identities.yaml`` dict.

    Pure and validated against the manifest: required non-secret fields of each
    selected component must be present; missing required *secrets* are allowed
    only when ``secrets_in_vault`` is set (they are surfaced as warnings to be
    injected at runtime, never written to YAML). Enforces the reverse-alias
    rule (reply/new-thread/allow require SimpleLogin). Never emits secrets into
    the identities dict.
    """
    if not isinstance(answers, dict):
        raise IdentityConfigError("answers must be an object")
    manifest = build_manifest()
    by_id = {c.id: c for c in manifest.components}

    components = list(answers.get("components") or [])
    selected = set(components)
    if "core" not in selected:
        raise IdentityConfigError("answers.components must include 'core'")
    unknown = sorted(selected - set(by_id))
    if unknown:
        raise IdentityConfigError(f"unknown components: {unknown}")

    env_in = answers.get("env") or {}
    if not isinstance(env_in, dict):
        raise IdentityConfigError("answers.env must be an object")
    env_in = dict(env_in)
    secrets_in_vault = bool(answers.get("secrets_in_vault"))
    warnings: list[str] = []

    binding = answers.get("binding") if isinstance(answers.get("binding"), dict) else {}
    alias_preview = None
    alias_components = [c for c in components if c in ALIAS_DRIVER]
    if len(alias_components) == 1:
        alias_preview = ALIAS_DRIVER[alias_components[0]]
    _apply_confirmed_domain_allowlist(
        env_in, provider=alias_preview, binding=binding, answers=answers
    )
    _assert_principal_alignment(answers, env_in)

    for cid in components:
        for fld in by_id[cid].fields:
            if fld.target != TARGET_ENV or not fld.required:
                continue
            if str(env_in.get(fld.key, "")).strip():
                continue
            fake_flag = _FAKE_SATISFIES.get(fld.key)
            if fake_flag and str(env_in.get(fake_flag, "")).strip().lower() in _TRUTHY:
                continue
            if fld.secret and secrets_in_vault:
                warnings.append(
                    f"{fld.key}: required secret not provided; inject it at runtime "
                    "from the encrypted vault"
                )
            else:
                raise IdentityConfigError(
                    f"component {cid!r} requires field {fld.key!r}"
                )

    transports = [c for c in components if c in TRANSPORT_PROVIDER]
    aliases = [c for c in components if c in ALIAS_DRIVER]
    if len(transports) > 1:
        raise IdentityConfigError("select at most one MailTransport component")
    if len(aliases) > 1:
        raise IdentityConfigError("select at most one AliasProvider component")

    mail_binding = answers.get("mail_binding") if isinstance(answers.get("mail_binding"), dict) else {}
    if mail_binding.get("inbound_transport") or mail_binding.get("outbound_transport"):
        raise IdentityConfigError(
            "v1 persists exactly one Identity Transport selector; "
            "simultaneous inbound/outbound drivers are not allowed"
        )
    mail_mode = str(mail_binding.get("mode") or "").strip()
    skipped_fresh = mail_mode == "skipped" and not bool(mail_binding.get("retain_existing"))
    template_origin = bool(str(answers.get("template_id") or "").strip())

    binding = answers.get("binding") if isinstance(answers.get("binding"), dict) else {}
    identities_in = list(answers.get("identities") or [])
    if not identities_in and binding:
        identities_in = [
            {
                "name": binding.get("identity_name"),
                "alias": binding.get("alias"),
                "mailbox": "forwarding",
                "send_mode": answers.get("send_mode"),
            }
        ]
    mailboxes_in = dict(answers.get("mailboxes") or {})
    if binding and "forwarding" not in mailboxes_in and binding.get("forwarding_destination"):
        mailboxes_in["forwarding"] = {"email": binding.get("forwarding_destination")}

    if skipped_fresh:
        transports = []
        provider = None
        warnings.append(
            "Transport skipped; Identity remains CREATED and Aliaster mail "
            "tools are not activated"
        )
    elif identities_in and not transports:
        # Legacy answers may record identities before Transport binding.
        # Do not invent a Gmail provider.
        provider = None
        warnings.append(
            "MailTransport is not selected; identities are recorded without a "
            "Transport binding"
        )
    else:
        provider = TRANSPORT_PROVIDER[transports[0]] if transports else None
    alias_driver = ALIAS_DRIVER[aliases[0]] if aliases else "simplelogin"

    transport_selector: str | None = None
    transports_catalog: dict[str, Any] = {}
    if provider is not None:
        transport_selector = str(mail_binding.get("transport") or "").strip() or None
        if transport_selector is None:
            if provider != "gmail":
                transport_selector = f"{provider}-a"
            elif template_origin:
                transport_selector = "gmail-a"
        if transport_selector and (provider != "gmail" or template_origin):
            transports_catalog[transport_selector] = {"driver": provider}

    alias_selector: str | None = None
    alias_catalog: dict[str, Any] = {}
    if alias_driver != "simplelogin":
        alias_selector = alias_driver
        alias_catalog[alias_selector] = {"driver": alias_driver}

    identities_out: dict[str, Any] = {}
    for raw in identities_in:
        if not isinstance(raw, dict):
            raise IdentityConfigError("each identity must be an object")
        if raw.get("inbound_transport") or raw.get("outbound_transport"):
            raise IdentityConfigError(
                "each identity may name exactly one transport selector; "
                "v1 does not accept inbound/outbound driver pairs"
            )
        name = str(raw.get("name") or "").strip()
        alias = str(raw.get("alias") or "").strip()
        mailbox = str(raw.get("mailbox") or "").strip()
        if not name or "@" not in alias or not mailbox:
            raise IdentityConfigError(
                "each identity needs name, alias (email), and mailbox"
            )
        send_mode = str(raw.get("send_mode") or answers.get("send_mode") or "").strip().lower()
        if send_mode and send_mode not in _VALID_SEND_MODES:
            raise IdentityConfigError(f"unknown send_mode {send_mode!r} on {name}")
        if not send_mode:
            pol = answers.get("policy") or {}
            nsr = pol.get("new_send_recipients") if isinstance(pol, dict) else None
            if isinstance(nsr, dict) and str(nsr.get("mode") or "").strip():
                raise IdentityConfigError(
                    f"identity {name!r} send_mode is required and missing does not imply allow"
                )
        effective_mode = send_mode or "allow"
        if skipped_fresh and effective_mode in {"allow", "new-thread"}:
            raise IdentityConfigError(
                "fresh Skip cannot keep a new-thread/allow send_mode; "
                "confirm the deny-new-send downgrade"
            )
        missing_alias = required_capabilities(effective_mode) - _ALIAS_CAPS[alias_driver]
        if missing_alias:
            raise IdentityConfigError(
                f"identity {name!r} send_mode {effective_mode!r} is not supported by "
                f"AliasProvider {alias_driver!r} (missing "
                f"{', '.join(sorted(m.value for m in missing_alias))}); "
                "for new-thread/allow select SimpleLogin"
            )
        if provider is not None:
            missing_tr = (
                required_transport_capabilities(effective_mode) - _TRANSPORT_CAPS[provider]
            )
            if missing_tr:
                raise IdentityConfigError(
                    f"identity {name!r} send_mode {effective_mode!r} is not supported by "
                    f"MailTransport {provider!r} (missing "
                    f"{', '.join(sorted(m.value for m in missing_tr))})"
                )
        entry: dict[str, Any] = {"alias": alias, "mailbox": mailbox}
        if send_mode:
            entry["send_mode"] = send_mode
        if transport_selector:
            entry["transport"] = transport_selector
        if alias_selector:
            entry["alias_provider"] = alias_selector
        requested_state = str(raw.get("state") or "").strip().upper()
        if template_origin:
            if requested_state and requested_state != "CREATED":
                raise IdentityConfigError(
                    "template Identities are generated CREATED; "
                    "ACTIVE requires an audited Registry transition"
                )
            entry["state"] = "CREATED"
        elif requested_state:
            entry["state"] = requested_state
        if name in identities_out:
            raise IdentityConfigError(f"duplicate identity name {name!r}")
        identities_out[name] = entry

    mailboxes_out: dict[str, Any] = {}
    for mname, raw in mailboxes_in.items():
        raw = raw or {}
        box: dict[str, Any] = {}
        if provider:
            box["provider"] = provider
        account = str(raw.get("account") or "").strip()
        if account:
            box["account"] = account
        email = str(raw.get("email") or "").strip()
        if email:
            box["email"] = email
        mailboxes_out[str(mname).strip()] = box

    # New files record the schema version. Existing files are not rewritten on
    # load; stamping them would change the config fingerprint.
    doc: dict[str, Any] = {
        "schema_version": IDENTITIES_SCHEMA_VERSION,
        "identities": identities_out,
        "mailboxes": mailboxes_out,
    }
    if transports_catalog:
        doc["transports"] = transports_catalog
    if alias_catalog:
        doc["alias_providers"] = alias_catalog

    if "policy" in selected:
        doc["policy"] = _generate_policy_section(
            answers, env_in=env_in, alias_driver=alias_driver
        )
        # Enforce parser/mode rules at generation, not only in UI.
        parse_policy_config(doc["policy"])

    # .env: only what the caller passed (secrets, if any, go here for the local
    # CLI flow; a secret manager may inject them instead). Never in YAML.
    env_lines = [f"{key}={env_in[key]}" for key in sorted(env_in) if str(env_in[key]).strip()]
    env_text = "\n".join(env_lines) + ("\n" if env_lines else "")
    return GeneratedConfig(
        env_text=env_text, identities=doc, warnings=tuple(warnings)
    )


_DOMAIN_ALLOWLIST_ENV = {
    "simplelogin": "ALIASTER_DOMAIN_ALLOWLIST",
    "addy": "ADDY_DOMAIN_ALLOWLIST",
    "cloudflare": "CLOUDFLARE_EMAIL_DOMAIN_ALLOWLIST",
}


def _confirmed_alias_domains(
    binding: Mapping[str, Any] | None,
    answers: dict[str, Any],
) -> list[str]:
    """Union of the primary confirmed domain and each Identity alias domain."""
    domains: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        domain = str(raw or "").strip().lower().rstrip(".")
        if domain and domain not in seen:
            seen.add(domain)
            domains.append(domain)

    _add(str((binding or {}).get("domain") or ""))
    identities = answers.get("identities") or []
    if isinstance(identities, list):
        for identity in identities:
            if not isinstance(identity, Mapping):
                continue
            alias = str(identity.get("alias") or "")
            if "@" in alias:
                _add(alias.rsplit("@", 1)[1])
            _add(str(identity.get("domain") or ""))
    return domains


def _apply_confirmed_domain_allowlist(
    env_in: dict[str, Any],
    *,
    provider: str | None,
    binding: Mapping[str, Any] | None,
    answers: dict[str, Any],
) -> None:
    """Fill the provider domain allowlist from confirmed Identity domains only."""
    domains = _confirmed_alias_domains(binding, answers)
    if not domains or not provider:
        return
    key = _DOMAIN_ALLOWLIST_ENV.get(provider)
    if not key:
        return
    existing = str(env_in.get(key) or "").strip()
    confirmed = set(domains)
    if existing:
        parts = {
            item.strip().lower().rstrip(".")
            for item in existing.split(",")
            if item.strip()
        }
        if parts != confirmed:
            raise IdentityConfigError(
                "AliasProvider domain allowlist must derive only from confirmed selections"
            )
    env_in[key] = ",".join(domains)


def _assert_principal_alignment(answers: dict[str, Any], env_in: dict[str, Any]) -> None:
    principal = str(answers.get("principal") or "").strip()
    pol = answers.get("policy") if isinstance(answers.get("policy"), dict) else {}
    agent = str((pol or {}).get("agent") or "").strip()
    env_agent = str(env_in.get("ALIASTER_AGENT") or "").strip()
    present = [item for item in (principal, agent, env_agent) if item]
    norms = {item.lower() for item in present}
    if len(norms) > 1:
        raise IdentityConfigError("principal and ALIASTER_AGENT cannot diverge")
    if present:
        env_in["ALIASTER_AGENT"] = present[0]


def _generate_policy_section(
    answers: dict[str, Any],
    *,
    env_in: dict[str, Any],
    alias_driver: str,
) -> dict[str, Any]:
    pol = answers.get("policy") or {}
    if not isinstance(pol, dict):
        raise IdentityConfigError("answers.policy must be an object")
    agent = (
        str(pol.get("agent") or "").strip()
        or str(answers.get("principal") or "").strip()
        or str(env_in.get("ALIASTER_AGENT") or "").strip()
    )
    if not agent:
        raise IdentityConfigError("policy.agent is required when policy is selected")
    quota = pol.get("daily_quota", 20)
    try:
        quota_i = int(quota)
    except (TypeError, ValueError) as exc:
        raise IdentityConfigError("policy.daily_quota must be an integer") from exc
    if quota_i < 0:
        raise IdentityConfigError("policy.daily_quota must be a non-negative integer")

    nsr = pol.get("new_send_recipients")
    mode = ""
    recipients: list[str] = []
    domains: list[str] = []
    confirmed = False
    if isinstance(nsr, dict):
        mode = str(nsr.get("mode") or pol.get("new_send_mode") or "").strip().lower()
        recipients = [str(item).strip() for item in (nsr.get("recipients") or []) if str(item).strip()]
        domains = [str(item).strip() for item in (nsr.get("domains") or []) if str(item).strip()]
        confirmed = bool(nsr.get("allow_all_confirmed"))
    if not mode:
        mode = str(pol.get("new_send_mode") or "").strip().lower()
    if not mode:
        legacy_domains = _as_domain_list(pol.get("allow_domains"))
        if legacy_domains:
            mode = MODE_ALLOWLIST
            domains = legacy_domains
        else:
            mode = MODE_DENY_NEW_SEND
    if mode not in RECIPIENT_MODES:
        raise IdentityConfigError(
            "policy.new_send_recipients.mode must be deny-new-send, allow-all, "
            f"allowlist, or denylist; got {mode!r}"
        )

    send_mode = str(answers.get("send_mode") or "").strip().lower()
    identities = answers.get("identities") or []
    if not send_mode and identities and isinstance(identities[0], dict):
        send_mode = str(identities[0].get("send_mode") or "").strip().lower()
    if not send_mode:
        from aliaster.template.selection import derived_send_mode

        send_mode = derived_send_mode(mode, alias_driver)

    grants_raw = pol.get("grants")
    if grants_raw is not None:
        grants = [str(g).strip().upper() for g in grants_raw]
    else:
        from aliaster.template.selection import derived_grants

        grants = derived_grants(send_mode, mode)

    body: dict[str, Any] = {
        "timezone": "UTC",
        "grants": {agent: grants},
        "new_send_recipients": {
            "mode": mode,
            "recipients": recipients,
            "domains": domains,
            "allow_all_confirmed": confirmed,
        },
        "daily_quota": {"default": quota_i},
    }
    if mode == MODE_ALLOWLIST:
        body["allowlist"] = {"recipients": recipients, "domains": domains}
    else:
        body["allowlist"] = {"recipients": [], "domains": []}
    return body
