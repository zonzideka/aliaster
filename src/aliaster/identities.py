"""Load logical identities from YAML into the Identity Registry.

YAML is the compatibility/bootstrap source. ``identities.example.yaml`` is
a template only and is **never** loaded automatically. Resolution and
lifecycle live on :class:`~aliaster.registry.IdentityRegistry`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from aliaster.alias_provider import (
    AliasProvider,
    AliasProviderCatalog,
    parse_alias_provider_catalog,
)
from aliaster.transport import (
    DRIVER_GMAIL,
    DRIVER_GRAPH,
    DRIVER_HIMALAYA,
    DRIVER_IMAP_SMTP,
    MailTransport,
    TransportCatalog,
    parse_transport_catalog,
)
from aliaster.exceptions import IdentityConfigError
from aliaster.lifecycle import STATE_ACTIVE
from aliaster.policy import PolicyConfig, parse_policy_config
from aliaster.registry import (
    IdentityRegistry,
    RegisteredIdentity,
    default_identity_id,
    parse_correspondents,
    parse_identity_binding,
    parse_lifecycle_state,
    parse_send_mode,
    parse_version,
)
from aliaster.slctl.config import load_dotenv

CONFIG_ENV = "ALIASTER_CONFIG"

# Top-level identities.yaml schema. A missing key is this version.
# Load does not rewrite the file; stamping the key would change its fingerprint.
IDENTITIES_SCHEMA_VERSION = 1


def runtime_dotenv_path(*, dotenv_path: Path | None = None) -> Path:
    """``.env`` beside ``ALIASTER_CONFIG``, else cwd. Cursor MCP has no process cwd."""
    if dotenv_path is not None:
        return Path(dotenv_path)
    explicit = os.environ.get(CONFIG_ENV, "").strip()
    if explicit:
        return Path(explicit).expanduser().resolve().parent / ".env"
    return Path.cwd() / ".env"


# Identity-owned mailbox schema. Tokens/OAuth never belong here.
_MAILBOX_ALLOWED_FIELDS = frozenset({"provider", "account", "email"})
_MAILBOX_SECRET_FIELDS = frozenset(
    {
        "token",
        "tokens",
        "access_token",
        "refresh_token",
        "oauth",
        "oauth_token",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "client_id",
        "credentials",
        "credential",
        "password",
        "private_key",
        "json_key",
        "service_account",
        "authorization",
        "bearer",
    }
)


_IDENTITY_ALLOWED_FIELDS = frozenset(
    {
        "alias",
        "mailbox",
        "alias_provider",
        "transport",
        "correspondents",
        "send_mode",
        "send_policy",
        "policy",
        "state",
        "id",
        "version",
        "bindings",
        "linked_identity",
    }
)
_IDENTITY_POLICY_ALLOWED_FIELDS = frozenset({"send_mode"})


@dataclass(frozen=True)
class Identity:
    """Compatibility view of one Registry Identity.

    Agents use ``name``. ``mailbox`` / ``alias_provider`` / ``transport``
    are internal selectors, not Agent payload fields. Use
    :meth:`to_agent_dict` at the Agent boundary.
    """

    name: str
    alias: str
    mailbox: str
    identity_id: str = ""
    state: str = STATE_ACTIVE
    version: int = 1
    alias_provider: str | None = None
    transport: str | None = None
    correspondents: tuple[str, ...] = ()
    send_mode: str | None = None

    def to_agent_dict(self) -> dict[str, str]:
        """Agent view: stable logical name and allowed status only."""
        from aliaster.agent import assert_agent_payload

        data = {"identity": self.name, "state": self.state}
        assert_agent_payload(data)
        return data


@dataclass(frozen=True)
class Mailbox:
    """Identity-owned mailbox descriptor.

    ``account`` is a non-secret selector (``mailboxes.<name>.account``).
    The Gmail adapter maps that selector to a runtime label (Gmail MCP
    account label or local OAuth profile name). This layer only stores
    the selector. Tokens never belong here.
    """

    name: str
    provider: str
    account: str | None = None
    email: str | None = None


@dataclass(frozen=True)
class IdentityMap:
    """Loaded identity table plus optional mailbox metadata.

    ``registry`` is the Identity aggregate store. ``identities`` is the
    compatibility ``(name, alias, mailbox)`` view derived from it.
    """

    registry: IdentityRegistry
    path: Path
    mailboxes: dict[str, dict[str, Any]] = field(default_factory=dict)
    policy: PolicyConfig = field(default_factory=PolicyConfig.fail_closed)
    alias_providers: AliasProviderCatalog = field(default_factory=AliasProviderCatalog)
    transports: TransportCatalog = field(default_factory=TransportCatalog)

    @property
    def identities(self) -> tuple[Identity, ...]:
        return tuple(_identity_from_record(item) for item in self.registry.records())

    def alias_provider_for(
        self, identity: Identity | RegisteredIdentity, *, session: Any | None = None
    ) -> AliasProvider:
        """Resolve the AliasProvider driver for this Identity (fail closed)."""
        return self.alias_providers.build(identity.alias_provider, session=session)

    def transport_for(
        self,
        identity: Identity | RegisteredIdentity | None,
        *,
        injected: MailTransport | None = None,
    ) -> MailTransport:
        """Resolve Identity.transport through the catalog (fail closed).

        The injected adapter is reused only when its ``driver`` matches the
        selector. Graph / IMAP+SMTP / Himalaya never silently inherit a
        Gmail adapter.
        """
        selector = getattr(identity, "transport", None) if identity is not None else None
        injected_driver = getattr(injected, "driver", None) if injected is not None else None
        gmail = injected if injected_driver == DRIVER_GMAIL else None
        himalaya = injected if injected_driver == DRIVER_HIMALAYA else None
        imap_smtp = injected if injected_driver == DRIVER_IMAP_SMTP else None
        graph = injected if injected_driver == DRIVER_GRAPH else None
        return self.transports.bind(
            selector,
            gmail=gmail,
            himalaya=himalaya,
            imap_smtp=imap_smtp,
            graph=graph,
            mapping=self,
        )

    def ensure_overlay(self, store: Any | None = None) -> None:
        """Apply the SQLite lifecycle overlay (product path; not opt-in per call)."""
        self.registry.ensure_overlay(store)

    def bind_store(self, store: Any) -> None:
        """Overlay persisted lifecycle state from the Case/identity store."""
        self.ensure_overlay(store)

    def by_name(self) -> dict[str, Identity]:
        return {item.name.lower(): item for item in self.identities}

    def by_alias(self) -> dict[str, Identity]:
        return {item.alias.lower(): item for item in self.identities}

    def names(self) -> list[str]:
        return [item.name for item in self.identities]

    def mailbox(self, name: str) -> Mailbox:
        """Return the mailbox named ``name``. Unknown names raise IdentityConfigError."""
        raw = self.mailboxes.get(name)
        if raw is None:
            known = ", ".join(self.mailboxes) or "(none)"
            raise IdentityConfigError(
                f"unknown mailbox {name!r}. Known mailboxes: {known}."
            )
        provider = str(raw.get("provider") or "").strip()
        account = str(raw.get("account") or "").strip() or None
        email = str(raw.get("email") or "").strip() or None
        return Mailbox(name=name, provider=provider, account=account, email=email)


def _repo_root() -> Path | None:
    """Repo root when this package is checked out in-tree."""
    here = Path(__file__).resolve()
    # src/aliaster/identities.py → repo root
    candidate = here.parents[2]
    if (candidate / "pyproject.toml").is_file():
        return candidate
    return None


def _lookup_config_path(dotenv: dict[str, str]) -> str:
    if CONFIG_ENV in os.environ:
        return os.environ[CONFIG_ENV].strip()
    return (dotenv.get(CONFIG_ENV) or "").strip()


def find_identities_path(*, dotenv_path: Path | None = None) -> Path:
    """Resolve the identities YAML path (fail-closed).

    Order: ``ALIASTER_CONFIG`` → ``./identities.yaml`` → repo
    ``identities.yaml`` → **error**.

    ``identities.example.yaml`` is a template only and is **never** loaded
    automatically. Tests and operators may pass that path explicitly to
    :func:`load_identities`.
    """
    dotenv = load_dotenv(dotenv_path if dotenv_path is not None else Path.cwd() / ".env")
    explicit = _lookup_config_path(dotenv)
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise IdentityConfigError(
                f"{CONFIG_ENV} is set but is not a file: {path}. "
                "Copy identities.example.yaml to identities.yaml or fix the path."
            )
        return path

    cwd_file = Path.cwd() / "identities.yaml"
    if cwd_file.is_file():
        return cwd_file

    root = _repo_root()
    if root is not None:
        repo_yaml = root / "identities.yaml"
        if repo_yaml.is_file():
            return repo_yaml

    raise IdentityConfigError(
        "no identities.yaml found. Set ALIASTER_CONFIG or copy "
        "identities.example.yaml to ./identities.yaml. "
        "identities.example.yaml is a template only and is never loaded automatically."
    )


def _require_mapping(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise IdentityConfigError(f"{what} must be a mapping")
    return value


def _identity_from_record(record: RegisteredIdentity) -> Identity:
    return Identity(
        name=record.name,
        alias=record.alias,
        mailbox=record.mailbox,
        identity_id=record.identity_id,
        state=record.state,
        version=record.version,
        alias_provider=record.alias_provider,
        transport=record.transport,
        correspondents=record.correspondents,
        send_mode=record.send_mode,
    )


def _parse_identity_policy(name: str, raw: Any) -> str | None:
    if raw is None:
        return None
    body = _require_mapping(raw, f"identities.{name}.policy")
    _reject_identity_secrets(body, f"identities.{name}.policy")
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _IDENTITY_POLICY_ALLOWED_FIELDS
    )
    if unknown:
        raise IdentityConfigError(
            f"identities.{name}.policy has unsupported fields {unknown}. "
            "Allowed: send_mode. Grants/allowlist/quota belong on the root policy: section."
        )
    return parse_send_mode(body.get("send_mode"), identity_name=name)


def _reject_identity_secrets(body: dict[str, Any], what: str) -> None:
    lowered = {str(key).strip().lower() for key in body}
    secrets = sorted(lowered & _MAILBOX_SECRET_FIELDS)
    if secrets:
        raise IdentityConfigError(
            f"{what} must not contain secrets {secrets}. "
            "Tokens belong at the adapter runtime injection boundary, never in identities.yaml."
        )


def _parse_registered_identity(name: str, raw: Any) -> RegisteredIdentity:
    ident_name = name.strip()
    if not ident_name:
        raise IdentityConfigError("identity name must not be empty")
    body = _require_mapping(raw, f"identities.{ident_name}")
    _reject_identity_secrets(body, f"identities.{ident_name}")
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _IDENTITY_ALLOWED_FIELDS
    )
    if unknown:
        raise IdentityConfigError(
            f"identities.{ident_name} has unsupported fields {unknown}. "
            "Allowed: alias, mailbox, alias_provider, transport, correspondents, "
            "send_mode, policy, state, id, version, bindings, linked_identity."
        )
    alias = str(body.get("alias") or "").strip()
    mailbox = str(body.get("mailbox") or "").strip()
    if not alias or "@" not in alias:
        raise IdentityConfigError(
            f"identities.{ident_name}.alias must be an email address"
        )
    if not mailbox:
        raise IdentityConfigError(f"identities.{ident_name}.mailbox is required")
    explicit_id = str(body.get("id") or "").strip()
    identity_id = explicit_id or default_identity_id(ident_name)
    state = parse_lifecycle_state(body.get("state"), identity_name=ident_name)
    version = parse_version(body.get("version"), identity_name=ident_name)
    alias_provider = str(body.get("alias_provider") or "").strip() or None
    transport = str(body.get("transport") or "").strip() or None
    correspondents = parse_correspondents(
        body.get("correspondents"), identity_name=ident_name
    )
    top_mode = parse_send_mode(body.get("send_mode"), identity_name=ident_name)
    nested_mode = _parse_identity_policy(ident_name, body.get("policy"))
    send_policy_mode = parse_send_mode(body.get("send_policy"), identity_name=ident_name)
    modes = [item for item in (top_mode, nested_mode, send_policy_mode) if item]
    if len(set(modes)) > 1:
        raise IdentityConfigError(
            f"identities.{ident_name} send_mode is inconsistent across send_mode/policy/send_policy"
        )
    send_mode = modes[0] if modes else None
    bindings = parse_identity_binding(body.get("bindings"), identity_name=ident_name)
    linked = str(body.get("linked_identity") or "").strip() or None
    record = RegisteredIdentity(
        identity_id=identity_id,
        name=ident_name,
        alias=alias,
        mailbox=mailbox,
        state=state,
        version=version,
        alias_provider=alias_provider,
        transport=transport,
        correspondents=correspondents,
        send_mode=send_mode,
        bindings=bindings,
        linked_identity_id=linked,
    )
    if state == STATE_ACTIVE and not record.can_activate():
        raise IdentityConfigError(
            f"identities.{ident_name} cannot be ACTIVE without alias and mailbox bindings"
        )
    return record


def _parse_identity(name: str, raw: Any) -> Identity:
    """Compatibility wrapper used by tests that patch parse internals."""
    return _identity_from_record(_parse_registered_identity(name, raw))


def _parse_mailbox_entry(name: str, raw: Any) -> dict[str, Any]:
    """Parse one mailbox. Provider is required; secrets are rejected.

    ``account`` is required later by the Gmail adapter / outbox bind path,
    so identity listing can still load a template that has not chosen a
    selector yet. YAML may contain ``provider``, ``account``, and optional
    ``email`` (the forwarding address used to match a SimpleLogin mailbox
    on auto-provision; never a vendor mailbox id).
    """
    body = _require_mapping(raw, f"mailboxes.{name}")
    lowered = {str(key).strip().lower() for key in body}
    secrets = sorted(lowered & _MAILBOX_SECRET_FIELDS)
    if secrets:
        raise IdentityConfigError(
            f"mailboxes.{name} must not contain secrets {secrets}. "
            "Tokens belong at the Gmail adapter runtime injection boundary, "
            "never in identities.yaml."
        )
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _MAILBOX_ALLOWED_FIELDS
    )
    if unknown:
        raise IdentityConfigError(
            f"mailboxes.{name} has unsupported fields {unknown}. "
            "Allowed: provider, account (Identity-owned non-secret selector), "
            "email (optional forwarding address for AliasProvider mailbox match). "
            "Gmail MCP account labels are runtime mapping, not schema."
        )
    provider = str(body.get("provider") or "").strip()
    if not provider:
        raise IdentityConfigError(f"mailboxes.{name}.provider is required")
    account = str(body.get("account") or "").strip()
    email = str(body.get("email") or "").strip()
    if email and "@" not in email:
        raise IdentityConfigError(
            f"mailboxes.{name}.email must be an email address when set"
        )
    parsed: dict[str, Any] = {"provider": provider}
    if account:
        parsed["account"] = account
    if email:
        parsed["email"] = email
    return parsed


def _check_identities_schema_version(root: dict[str, Any]) -> None:
    """Fail closed when ``schema_version`` is newer than this aliaster.

    Only this field is checked. Other unknown top-level keys stay ignored.
    A missing key is version 1. The file is not rewritten.
    """
    if "schema_version" not in root:
        return
    found = root["schema_version"]
    if isinstance(found, bool) or not isinstance(found, int) or found < 1:
        raise IdentityConfigError(
            f"identities schema_version {found!r} is not supported "
            f"(supported: {IDENTITIES_SCHEMA_VERSION})"
        )
    if found > IDENTITIES_SCHEMA_VERSION:
        raise IdentityConfigError(
            f"identities schema_version {found} is newer than supported "
            f"{IDENTITIES_SCHEMA_VERSION}"
        )


def load_identities(
    path: Path | None = None,
    *,
    dotenv_path: Path | None = None,
) -> IdentityMap:
    """Parse identities.yaml. Rejects empty names, duplicate aliases, and
    identity.mailbox values that are not keys in the required ``mailboxes`` map.

    Top-level ``schema_version`` must be absent (treated as 1) or a supported
    integer. A newer file fails closed and is left unchanged.
    """
    resolved = path if path is not None else find_identities_path(dotenv_path=dotenv_path)
    try:
        text = resolved.read_text(encoding="utf-8")
    except OSError as exc:
        raise IdentityConfigError(f"cannot read identities file: {resolved}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise IdentityConfigError(f"invalid YAML in {resolved}") from exc
    if data is None:
        data = {}
    root = _require_mapping(data, "identities file")
    _check_identities_schema_version(root)
    raw_idents = _require_mapping(root.get("identities") or {}, "identities")
    if not raw_idents:
        raw_idents = {}

    records: list[RegisteredIdentity] = []
    seen_aliases: dict[str, str] = {}
    seen_names: dict[str, str] = {}
    for name, body in raw_idents.items():
        item = _parse_registered_identity(str(name), body)
        name_key = item.name.lower()
        if name_key in seen_names:
            raise IdentityConfigError(
                f"duplicate identity name {item.name!r} (case-insensitive)"
            )
        seen_names[name_key] = item.name
        alias_key = item.alias.lower()
        if alias_key in seen_aliases:
            raise IdentityConfigError(
                f"duplicate alias {item.alias} on {seen_aliases[alias_key]} and {item.name}"
            )
        seen_aliases[alias_key] = item.name
        records.append(item)

    for item in records:
        alias_owner = seen_aliases.get(item.name.lower())
        if alias_owner is not None and alias_owner.lower() != item.name.lower():
            raise IdentityConfigError(
                f"identity name {item.name!r} collides with alias on {alias_owner}"
            )

    if "mailboxes" not in root:
        raise IdentityConfigError(
            f"mailboxes: section is required in {resolved}. "
            "Every identity.mailbox must name a key in mailboxes."
        )
    raw_boxes = root.get("mailboxes")
    if not raw_boxes:
        raise IdentityConfigError(
            f"mailboxes must be a non-empty mapping in {resolved}. "
            "Every identity.mailbox must name a key in mailboxes."
        )
    mailboxes: dict[str, dict[str, Any]] = {}
    for box_name, box_body in _require_mapping(raw_boxes, "mailboxes").items():
        key = str(box_name).strip()
        if not key:
            raise IdentityConfigError("mailboxes keys must not be empty")
        mailboxes[key] = _parse_mailbox_entry(key, box_body)
    if not mailboxes:
        raise IdentityConfigError(
            f"mailboxes must be a non-empty mapping in {resolved}. "
            "Every identity.mailbox must name a key in mailboxes."
        )

    unknown = [
        item for item in records if item.mailbox not in mailboxes
    ]
    if unknown:
        known = ", ".join(mailboxes) or "(none)"
        details = ", ".join(f"{item.name}={item.mailbox!r}" for item in unknown)
        raise IdentityConfigError(
            f"identity mailbox is not a key in mailboxes: {details}. "
            f"Known mailboxes: {known}."
        )

    if "policy" not in root or root.get("policy") is None:
        policy_config = PolicyConfig.fail_closed()
    else:
        policy_config = parse_policy_config(root.get("policy"))

    catalog = parse_alias_provider_catalog(root.get("alias_providers"))
    if catalog:
        for item in records:
            selector = item.alias_provider
            if selector and selector not in catalog:
                raise IdentityConfigError(
                    f"identities.{item.name}.alias_provider {selector!r} is not a key "
                    f"in alias_providers. Known: {', '.join(catalog.names()) or '(none)'}."
                )
    transport_catalog = parse_transport_catalog(root.get("transports"))
    if transport_catalog:
        for item in records:
            selector = item.transport
            if selector and selector not in transport_catalog:
                raise IdentityConfigError(
                    f"identities.{item.name}.transport {selector!r} is not a key "
                    f"in transports. Known: {', '.join(transport_catalog.names()) or '(none)'}."
                )
    for item in records:
        if item.state == STATE_ACTIVE:
            caps = catalog.capabilities_for(item.alias_provider)
            transport_caps = transport_catalog.capabilities_for(item.transport)
            if not item.can_activate(capabilities=caps):
                raise IdentityConfigError(
                    f"identities.{item.name} cannot be ACTIVE: alias provider "
                    "lacks required capabilities for send_mode"
                )
            if not item.can_activate(transport_capabilities=transport_caps):
                raise IdentityConfigError(
                    f"identities.{item.name} cannot be ACTIVE: mail transport "
                    "lacks required capabilities for send_mode"
                )

    return IdentityMap(
        registry=IdentityRegistry(
            records,
            catalog=catalog,
            transports=transport_catalog,
            lifecycle=policy_config.lifecycle,
        ),
        path=resolved,
        mailboxes=mailboxes,
        policy=policy_config,
        alias_providers=catalog,
        transports=transport_catalog,
    )


def resolve_identity(
    name_or_alias: str,
    mapping: IdentityMap | None = None,
    *,
    dotenv_path: Path | None = None,
    require_usable: bool = False,
) -> Identity:
    """Resolve a logical name (``cursor``) or alias email via the Registry.

    Alias match is case-insensitive. Zero matches raise
    :class:`IdentityNotFoundError` (a :class:`UnknownIdentityError`).
    Name-of-A plus alias-of-B raises :class:`IdentityAmbiguousError`.
    ``require_usable=True`` rejects non-ACTIVE Identities.
    """
    table = mapping if mapping is not None else load_identities(dotenv_path=dotenv_path)
    table.ensure_overlay()
    record = table.registry.resolve(name_or_alias, require_usable=require_usable)
    return _identity_from_record(record)
