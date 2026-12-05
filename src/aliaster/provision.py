"""M5 Identity auto-provision (INTERNAL).

Trusted operators (and later Agent intents) call :func:`provision_identity`
with an explicit site. Untrusted mail content never triggers this path.
MCP stays the frozen four ``mail.*`` tools.

Flow::

    normalize site → registrable domain (Public Suffix List; private
      suffixes included so multi-tenant hosts stay isolated)
      → Registry lookup (name / provision_key / correspondent)
          ├─ one ACTIVE: reuse (no create-policy) unless a new
          │    correspondent bind is requested — that bind still requires
          │    PolicyGateway.provision. Fail closed if bind fails.
          ├─ one CREATED (same key): resume (create-policy + bind if needed)
          ├─ one non-ACTIVE: fail closed
          ├─ ambiguous: fail closed
          └─ miss: PolicyGateway.require_provision
               → persist CREATED (UNIQUE provision_key / name / alias)
               → AliasProvider.create_alias (CREATE_ALIAS; SlctlSession for SL)
               → bind correspondent if given (fail closed; not silently skipped)
               → CREATED → ACTIVE
               → Agent view {identity, state, reused}

``identities.example.yaml`` is never a runtime fallback. Secrets never
appear on Agent payloads. AliasProvider writes use the session facade for
the configured driver (SlctlSession / AddySession / CloudflareEmailSession).
send_mode capabilities are checked before create_alias so inbound-only
drivers cannot produce a hanging CREATED alias for allow/new-thread.
"""

from __future__ import annotations

import ipaddress
import re
import sqlite3
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlparse

from publicsuffixlist import PublicSuffixList

from aliaster.agent import assert_agent_payload
from aliaster.alias_provider import (
    AliasCapability,
    AliasSpec,
    InternalAliasRef,
    required_capabilities,
    require_capabilities,
)
from aliaster.exceptions import (
    AliasProviderError,
    IdentityAmbiguousError,
    IdentityConfigError,
    IdentityNotFoundError,
    IdentityUnusableError,
    ProvisionDeniedError,
    UnknownIdentityError,
    UnsupportedAliasCapabilityError,
)
from aliaster.gateway import PolicyGateway
from aliaster.identities import IdentityMap
from aliaster.lifecycle import STATE_ACTIVE, STATE_CREATED
from aliaster.registry import (
    SEND_MODE_ALLOW,
    IdentityBinding,
    RegisteredIdentity,
    default_identity_id,
)

# Bundled Public Suffix List (ICANN + private). accept_unknown=False is
# fail-closed for suffixes the list does not contain. No hand-maintained
# tenant / multi-label suffix table lives in this module.
_PSL = PublicSuffixList(accept_unknown=False)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# Correspondent local-part: non-empty, no spaces / leading-trailing / consecutive dots.
_CORRESPONDENT_LOCAL_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._+-]*[A-Za-z0-9])?$"
)
# Explicit per-account logical name (operator-supplied via --as). Letters,
# digits, dot, dash, underscore; must start and end alphanumeric.
_EXPLICIT_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$")


@dataclass(frozen=True)
class ProvisionResult:
    """Agent-safe provision outcome."""

    identity: str
    state: str
    reused: bool

    def to_agent_dict(self) -> dict[str, Any]:
        data = {
            "identity": self.identity,
            "state": self.state,
            "reused": self.reused,
        }
        assert_agent_payload(data)
        return data


def provision_identity(
    site: str,
    *,
    agent: str,
    reason: str,
    mapping: IdentityMap,
    store: Any,
    session: Any | None = None,
    correspondent: str | None = None,
    alias_provider: Any | None = None,
    as_identity: str | None = None,
) -> ProvisionResult:
    """Create or reuse an Identity for ``site``. INTERNAL / operator path.

    Default granularity is one Identity per registrable domain
    (``key_strategy: registrable_domain``). ``as_identity`` requests explicit
    same-domain separation (for example a second account under the same
    vendor). It is only honored when the registrable domain is listed under
    ``policy.provisioning.overrides``; otherwise it fails closed. The explicit
    name becomes both the logical name and the (distinct, unique) provision
    key, so two accounts at one domain never collapse into one Identity.
    """
    principal = (agent or "").strip()
    why = (reason or "").strip()
    if not principal:
        raise ProvisionDeniedError("agent is required to provision an identity")
    if not why:
        raise ProvisionDeniedError("reason is required to provision an identity")
    if store is None:
        raise ProvisionDeniedError("identity store is required to provision an identity")

    registrable = registrable_domain(site)
    explicit_name = _normalize_explicit_name(as_identity)
    if explicit_name is not None:
        if not mapping.policy.provisioning.allows_separation(registrable):
            raise ProvisionDeniedError(
                f"site {site!r} is not configured for per-account separation; "
                "add it under policy.provisioning.overrides",
                site=site,
            )
        identity_name = explicit_name
        provision_key = explicit_name
    else:
        identity_name = identity_name_for(registrable)
        provision_key = registrable
    correspondent_addr = _normalize_correspondent(correspondent, registrable)

    mapping.ensure_overlay(store)
    existing = _lookup_existing(
        mapping, provision_key, identity_name, correspondent_addr
    )
    if existing is not None:
        needs_bind = bool(correspondent_addr) and not _correspondent_already_bound(
            existing, correspondent_addr
        )
        # Read-only ACTIVE reuse stays lookup-first. A new correspondent
        # bind is a provisioning side effect and must still pass Gateway.
        if existing.state != STATE_ACTIVE or needs_bind:
            PolicyGateway(mapping).require_provision(
                agent=principal, site=site, registrable=registrable
            )
        return _reuse_or_resume(
            existing,
            mapping=mapping,
            store=store,
            agent=principal,
            reason=why,
            session=session,
            alias_provider=alias_provider,
            correspondent=correspondent_addr,
            site=site,
        )

    PolicyGateway(mapping).require_provision(
        agent=principal, site=site, registrable=registrable
    )
    provisioning = mapping.policy.provisioning
    mailbox = (provisioning.mailbox or "").strip()
    alias_domain = (provisioning.alias_domain or "").strip()
    send_mode = (provisioning.send_mode or SEND_MODE_ALLOW).strip().lower()
    selector = provisioning.alias_provider
    transport = provisioning.transport

    provider = alias_provider or mapping.alias_provider_for(
        _selector_identity(selector), session=session
    )
    _require_create_alias(provider)
    # Fail closed before any vendor write if the driver cannot satisfy
    # send_mode (e.g. Cloudflare inbound-only cannot INITIATE_AS_ALIAS).
    require_capabilities(provider, required_capabilities(send_mode))

    local_part = alias_local_part(provision_key)
    alias_email = f"{local_part}@{alias_domain}"
    mailbox_email = _mailbox_forwarding_email(mapping, mailbox)
    record = RegisteredIdentity(
        identity_id=default_identity_id(identity_name),
        name=identity_name,
        alias=alias_email,
        mailbox=mailbox,
        state=STATE_CREATED,
        version=1,
        alias_provider=selector,
        transport=transport,
        correspondents=(),
        send_mode=send_mode,
        provision_key=provision_key,
    )

    try:
        _assert_alias_available(mapping, alias_email, identity_id=record.identity_id)
        _persist_created(store, record, agent=principal, reason=why)
    except sqlite3.IntegrityError:
        mapping.ensure_overlay(store)
        raced = _lookup_existing(
            mapping, provision_key, identity_name, correspondent_addr
        )
        if raced is not None:
            return _reuse_or_resume(
                raced,
                mapping=mapping,
                store=store,
                agent=principal,
                reason=why,
                session=session,
                alias_provider=provider,
                correspondent=correspondent_addr,
                site=site,
            )
        owner = _alias_owner(mapping, alias_email)
        if owner is not None and owner.identity_id != record.identity_id:
            raise IdentityConfigError(
                f"duplicate alias {alias_email} already used by {owner.name}"
            )
        raise ProvisionDeniedError(
            "identity name or alias already exists but could not be loaded",
            site=site,
            identity=identity_name,
        )

    mapping.registry.register(record)
    try:
        created = provider.create_alias(
            AliasSpec(
                local_part=local_part,
                domain=alias_domain,
                note=why,
                mailbox_email=mailbox_email,
            )
        )
    except (UnsupportedAliasCapabilityError, AliasProviderError, ProvisionDeniedError):
        raise
    except Exception as exc:
        raise AliasProviderError("alias provider operation failed") from exc

    record = replace(
        record,
        alias=(created.public_address or alias_email).strip(),
        bindings=IdentityBinding(
            alias_id=str(created.provider_alias_id)
            if created.provider_alias_id
            else None
        ),
    )
    try:
        record = _bind_correspondent_if_needed(provider, record, correspondent_addr)
    except (UnsupportedAliasCapabilityError, AliasProviderError, ProvisionDeniedError):
        _persist_created(store, record, agent=principal, reason=why)
        mapping.registry.register(record)
        raise

    _persist_created(store, record, agent=principal, reason=why)
    mapping.registry.register(record)

    if not record.can_activate(
        capabilities=provider.capabilities()
    ) or not mapping.registry.capabilities_allow_active(record):
        raise ProvisionDeniedError(
            "capability mismatch cannot produce an ACTIVE identity",
            site=site,
            identity=identity_name,
        )

    activated = mapping.registry.transition(
        record.identity_id,
        STATE_ACTIVE,
        agent=principal,
        reason=why,
        store=store,
        alias_provider=provider,
    )
    return ProvisionResult(
        identity=activated.name, state=activated.state, reused=False
    )


register_site = provision_identity


def registrable_domain(site: str) -> str:
    """Normalize a URL/host to a registrable domain. Fail closed on junk.

    Uses the bundled Public Suffix List (including private / multi-tenant
    suffixes). A host that *is* a public suffix, or whose suffix is unknown
    to the list, is rejected rather than collapsed into a shared tenant key.
    """
    raw = (site or "").strip()
    if not raw:
        raise ProvisionDeniedError("site is required")
    host = raw
    if "://" in raw or raw.startswith("//"):
        parsed = urlparse(raw if "://" in raw else f"https:{raw}")
        host = parsed.hostname or ""
    else:
        host = raw.split("/")[0].split(":")[0]
    host = host.strip().lower().rstrip(".")
    if not host:
        raise ProvisionDeniedError("site has no hostname")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ProvisionDeniedError("site must be a DNS name, not an IP address")
    labels = host.split(".")
    if len(labels) < 2 or any(not _LABEL_RE.match(label) for label in labels):
        raise ProvisionDeniedError(f"site {site!r} is not a registrable domain")
    registrable = _PSL.privatesuffix(host)
    if not registrable:
        raise ProvisionDeniedError(f"site {site!r} is not a registrable domain")
    return registrable.lower()


def identity_name_for(registrable: str) -> str:
    return f"site.{registrable}"


def _normalize_explicit_name(raw: str | None) -> str | None:
    """Validate an operator-supplied ``--as`` logical name. None when absent.

    Fail closed on empty, email-like, or otherwise malformed names so an
    explicit separation request can never be ambiguous.
    """
    if raw is None:
        return None
    text = str(raw).strip().lower()
    if not text:
        return None
    if not _EXPLICIT_NAME_RE.fullmatch(text):
        raise ProvisionDeniedError(
            "explicit identity name (--as) must be a logical name like "
            "shopping.amazon.work (letters, digits, dot, dash, underscore)"
        )
    return text


def alias_local_part(registrable: str) -> str:
    """Collision-safe local-part: keep dots so example.co.uk ≠ example-co.uk."""
    text = (registrable or "").lower().strip()
    slug = re.sub(r"[^a-z0-9.-]+", "-", text).strip(".-")
    slug = re.sub(r"\.{2,}", ".", slug)
    slug = re.sub(r"-{2,}", "-", slug)
    if not slug:
        raise ProvisionDeniedError("cannot derive alias local-part from site")
    local = f"site-{slug}"
    if len(local) > 64:
        raise ProvisionDeniedError("alias local-part exceeds maximum length")
    return local


def _selector_identity(selector: str | None) -> Any:
    class _Selector:
        alias_provider = selector

    return _Selector()


def _require_create_alias(provider: Any) -> None:
    have = provider.capabilities()
    if AliasCapability.CREATE_ALIAS not in have:
        raise UnsupportedAliasCapabilityError(
            {AliasCapability.CREATE_ALIAS},
            driver=getattr(provider, "driver", None),
        )


def _normalize_correspondent(raw: str | None, registrable: str) -> str | None:
    text = (raw or "").strip().lower()
    if not text:
        return None
    if text.count("@") != 1:
        raise ProvisionDeniedError("correspondent must be an email address")
    local, _, domain = text.partition("@")
    local = local.strip()
    domain = domain.strip().rstrip(".")
    if domain.startswith("www."):
        domain = domain[4:]
    if not _correspondent_local_ok(local):
        raise ProvisionDeniedError("correspondent local-part is invalid")
    if not domain:
        raise ProvisionDeniedError("correspondent must be an email address")
    if registrable_domain(domain) != registrable:
        raise ProvisionDeniedError(
            "correspondent domain does not match the provision site"
        )
    return f"{local}@{domain}"


def _correspondent_local_ok(local: str) -> bool:
    if not local or ".." in local or any(ch.isspace() for ch in local):
        return False
    return bool(_CORRESPONDENT_LOCAL_RE.fullmatch(local))


def _lookup_existing(
    mapping: IdentityMap,
    provision_key: str,
    identity_name: str,
    correspondent: str | None,
) -> RegisteredIdentity | None:
    hits: list[RegisteredIdentity] = []
    seen: set[str] = set()

    def _add(record: RegisteredIdentity | None) -> None:
        if record is None or record.identity_id in seen:
            return
        seen.add(record.identity_id)
        hits.append(record)

    _add(mapping.registry.get_by_provision_key(provision_key))
    try:
        _add(mapping.registry.resolve(identity_name, require_usable=False))
    except (IdentityNotFoundError, UnknownIdentityError):
        pass
    for record in mapping.registry.records():
        if (record.provision_key or "").lower() == provision_key:
            _add(record)
        if record.name.lower() == identity_name.lower():
            _add(record)
        if correspondent:
            bound = {item.lower() for item in record.correspondents}
            if correspondent.lower() in bound:
                _add(record)
    if not hits:
        return None
    if len(hits) > 1:
        raise IdentityAmbiguousError(
            identity_name, names=tuple(item.name for item in hits)
        )
    return hits[0]


def _reuse_or_resume(
    existing: RegisteredIdentity,
    *,
    mapping: IdentityMap,
    store: Any,
    agent: str,
    reason: str,
    session: Any | None,
    alias_provider: Any | None,
    correspondent: str | None,
    site: str,
) -> ProvisionResult:
    if existing.state == STATE_ACTIVE:
        record = existing
        if correspondent and not _correspondent_already_bound(record, correspondent):
            provider = alias_provider or mapping.alias_provider_for(
                existing, session=session
            )
            record = _bind_correspondent_if_needed(provider, record, correspondent)
            _persist_created(
                store,
                record,
                agent=agent,
                reason=reason,
                event_type="provision_reuse",
            )
            mapping.registry.register(record)
            return ProvisionResult(
                identity=record.name, state=record.state, reused=True
            )
        store.record_identity_event(
            existing.identity_id,
            event_type="provision_reuse",
            agent=agent,
            from_state=existing.state,
            to_state=existing.state,
            reason=reason,
            affected_bindings=existing.audit_bindings(),
        )
        return ProvisionResult(
            identity=existing.name, state=existing.state, reused=True
        )
    if existing.state != STATE_CREATED:
        raise IdentityUnusableError(existing.name, existing.state)
    return _resume_created(
        existing,
        mapping=mapping,
        store=store,
        agent=agent,
        reason=reason,
        session=session,
        alias_provider=alias_provider,
        correspondent=correspondent,
        site=site,
    )


def _resume_created(
    existing: RegisteredIdentity,
    *,
    mapping: IdentityMap,
    store: Any,
    agent: str,
    reason: str,
    session: Any | None,
    alias_provider: Any | None,
    correspondent: str | None,
    site: str,
) -> ProvisionResult:
    provider = alias_provider or mapping.alias_provider_for(existing, session=session)
    _require_create_alias(provider)
    require_capabilities(provider, required_capabilities(existing.send_mode))
    record = existing
    # Always re-run create_alias (idempotent reuse). That path fetches
    # GET /api/aliases/:id and fail-closes unless the forwarding mailbox
    # uniquely matches config — including CREATED records that already
    # have alias_id from a prior attempt.
    try:
        created = provider.create_alias(
            _resume_alias_spec(existing, mapping, site=site, reason=reason)
        )
    except (UnsupportedAliasCapabilityError, AliasProviderError, ProvisionDeniedError):
        raise
    except Exception as exc:
        raise AliasProviderError("alias provider operation failed") from exc
    record = replace(
        record,
        alias=(created.public_address or existing.alias or "").strip(),
        bindings=IdentityBinding(
            alias_id=str(created.provider_alias_id)
            if created.provider_alias_id
            else existing.bindings.alias_id
        ),
    )
    try:
        record = _bind_correspondent_if_needed(provider, record, correspondent)
    except (UnsupportedAliasCapabilityError, AliasProviderError, ProvisionDeniedError):
        _persist_created(store, record, agent=agent, reason=reason)
        mapping.registry.register(record)
        raise
    _persist_created(store, record, agent=agent, reason=reason)
    mapping.registry.register(record)
    if not record.can_activate(capabilities=provider.capabilities()):
        raise ProvisionDeniedError(
            "capability mismatch cannot produce an ACTIVE identity",
            site=site,
            identity=record.name,
        )
    activated = mapping.registry.transition(
        record.identity_id,
        STATE_ACTIVE,
        agent=agent,
        reason=reason,
        store=store,
        alias_provider=provider,
    )
    return ProvisionResult(
        identity=activated.name, state=activated.state, reused=False
    )


def _resume_alias_spec(
    existing: RegisteredIdentity,
    mapping: IdentityMap,
    *,
    site: str,
    reason: str,
) -> AliasSpec:
    """AliasSpec for CREATED resume. Prefer the already-bound address."""
    alias = (existing.alias or "").strip()
    if alias and "@" in alias:
        local, _, domain = alias.partition("@")
        local, domain = local.strip(), domain.strip()
    else:
        provisioning = mapping.policy.provisioning
        domain = (provisioning.alias_domain or "").strip()
        local = alias_local_part(existing.provision_key or registrable_domain(site))
    return AliasSpec(
        local_part=local,
        domain=domain,
        note=reason,
        mailbox_email=_mailbox_forwarding_email(mapping, existing.mailbox),
    )


def _mailbox_forwarding_email(mapping: IdentityMap, mailbox_name: str) -> str | None:
    """Forwarding address from ``mailboxes.<name>.email``, if configured."""
    box = mapping.mailbox(mailbox_name)
    email = (box.email or "").strip().lower()
    return email or None


def _correspondent_already_bound(record: RegisteredIdentity, correspondent: str) -> bool:
    return correspondent.lower() in {item.lower() for item in record.correspondents}


def _bind_correspondent_if_needed(
    provider: Any,
    record: RegisteredIdentity,
    correspondent: str | None,
) -> RegisteredIdentity:
    """Bind ``correspondent`` when provided and not already bound. Fail closed."""
    if not correspondent or _correspondent_already_bound(record, correspondent):
        return record
    try:
        provider.bind_correspondent(
            InternalAliasRef.from_identity(record), correspondent
        )
    except (UnsupportedAliasCapabilityError, AliasProviderError, ProvisionDeniedError):
        raise
    except Exception as exc:
        raise AliasProviderError("alias provider operation failed") from exc
    return replace(
        record, correspondents=tuple(record.correspondents) + (correspondent,)
    )


def _alias_owner(mapping: IdentityMap, alias: str) -> RegisteredIdentity | None:
    needle = (alias or "").strip().lower()
    if not needle:
        return None
    hits = [item for item in mapping.registry.records() if item.alias.lower() == needle]
    if len(hits) > 1:
        raise IdentityAmbiguousError(alias, names=tuple(item.name for item in hits))
    return hits[0] if hits else None


def _assert_alias_available(
    mapping: IdentityMap, alias: str, *, identity_id: str
) -> None:
    owner = _alias_owner(mapping, alias)
    if owner is not None and owner.identity_id != identity_id:
        raise IdentityConfigError(
            f"duplicate alias {alias} already used by {owner.name}"
        )


def _persist_created(
    store: Any,
    record: RegisteredIdentity,
    *,
    agent: str,
    reason: str,
    event_type: str = "provision",
) -> None:
    bindings: dict[str, Any] = {}
    if record.bindings.alias_id:
        bindings["alias_id"] = record.bindings.alias_id
    if record.bindings.provider_ref:
        bindings["provider_ref"] = record.bindings.provider_ref
    if record.bindings.provider_account:
        bindings["provider_account"] = record.bindings.provider_account

    def _write() -> None:
        store.upsert_identity_record(
            record.identity_id,
            provision_key=record.provision_key or record.name.lower(),
            name=record.name,
            alias=record.alias,
            mailbox=record.mailbox,
            alias_provider=record.alias_provider,
            transport=record.transport,
            correspondents=record.correspondents,
            send_mode=record.send_mode,
            bindings=bindings or None,
        )
        store.upsert_identity_state(
            record.identity_id,
            state=record.state,
            version=record.version,
            linked_identity_id=record.linked_identity_id,
        )
        store.record_identity_event(
            record.identity_id,
            event_type=event_type,
            agent=agent,
            from_state=None,
            to_state=record.state,
            reason=reason,
            affected_bindings=record.audit_bindings(),
        )

    tx = getattr(store, "transaction", None)
    if callable(tx):
        with tx():
            _write()
    else:
        _write()
