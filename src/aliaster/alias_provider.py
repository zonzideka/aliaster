"""AliasProvider capability Protocol (M2 / M6).

Registry and Policy select by required capability set, never
``if provider == "simplelogin"``. Writes go through policy/audit session
facades (``SlctlSession``, ``AddySession``, ``CloudflareEmailSession``).
Raw HTTP clients are not Agent APIs.

The architecture matrix (``PROFILE``) describes the expected provider
shape. ``capabilities()`` / ``*_AVAILABLE`` report what this process can
actually perform. Missing reverse-alias / correspondent isolation is not
faked: addy.io and Cloudflare do not advertise ``INITIATE_AS_ALIAS`` or
``CORRESPONDENT_ADDRESS``. Unsupported operations raise before any write.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Protocol, runtime_checkable

from aliaster.exceptions import (
    AliasProviderError,
    IdentityConfigError,
    UnsupportedAliasCapabilityError,
)

DRIVER_SIMPLELOGIN = "simplelogin"
DRIVER_ADDY = "addy"
DRIVER_CLOUDFLARE = "cloudflare"

DRIVER_ALIASES: dict[str, str] = {
    "simplelogin": DRIVER_SIMPLELOGIN,
    "simple-login": DRIVER_SIMPLELOGIN,
    "sl": DRIVER_SIMPLELOGIN,
    "addy": DRIVER_ADDY,
    "addy.io": DRIVER_ADDY,
    "anonaddy": DRIVER_ADDY,
    "cloudflare": DRIVER_CLOUDFLARE,
    "cloudflare-email-routing": DRIVER_CLOUDFLARE,
    "cloudflare_email_routing": DRIVER_CLOUDFLARE,
}


class AliasCapability(str, Enum):
    """Capability flags. Registry/Policy match against this set, not names."""

    CREATE_ALIAS = "CREATE_ALIAS"
    DELETE_ALIAS = "DELETE_ALIAS"
    DISABLE_ALIAS = "DISABLE_ALIAS"
    CUSTOM_DOMAIN = "CUSTOM_DOMAIN"
    FORWARD_INBOUND = "FORWARD_INBOUND"
    REPLY_AS_ALIAS = "REPLY_AS_ALIAS"
    INITIATE_AS_ALIAS = "INITIATE_AS_ALIAS"
    CONTACT_ISOLATION = "CONTACT_ISOLATION"
    CORRESPONDENT_ADDRESS = "CORRESPONDENT_ADDRESS"


# Expected architecture matrix (not a promise that the driver is complete).
SIMPLELOGIN_PROFILE: frozenset[AliasCapability] = frozenset(AliasCapability)
ADDY_PROFILE: frozenset[AliasCapability] = frozenset(
    {
        AliasCapability.CREATE_ALIAS,
        AliasCapability.DELETE_ALIAS,
        AliasCapability.DISABLE_ALIAS,
        AliasCapability.CUSTOM_DOMAIN,
        AliasCapability.FORWARD_INBOUND,
        AliasCapability.REPLY_AS_ALIAS,
        AliasCapability.INITIATE_AS_ALIAS,
        AliasCapability.CORRESPONDENT_ADDRESS,
        # CONTACT_ISOLATION is △ — unavailable until a real driver proves it.
    }
)
CLOUDFLARE_PROFILE: frozenset[AliasCapability] = frozenset(
    {
        AliasCapability.CREATE_ALIAS,
        AliasCapability.DELETE_ALIAS,
        AliasCapability.DISABLE_ALIAS,
        AliasCapability.CUSTOM_DOMAIN,
        AliasCapability.FORWARD_INBOUND,
    }
)

# What SlctlSession can actually perform today (no delete-alias API).
SIMPLELOGIN_AVAILABLE: frozenset[AliasCapability] = frozenset(
    {
        AliasCapability.CREATE_ALIAS,
        AliasCapability.DISABLE_ALIAS,
        AliasCapability.CUSTOM_DOMAIN,
        AliasCapability.FORWARD_INBOUND,
        AliasCapability.REPLY_AS_ALIAS,
        AliasCapability.INITIATE_AS_ALIAS,
        AliasCapability.CONTACT_ISOLATION,
        AliasCapability.CORRESPONDENT_ADDRESS,
    }
)

# Honest addy.io set. PROFILE lists INITIATE_AS_ALIAS / CORRESPONDENT_ADDRESS
# as expected vendor shape; the public API has no Identity×Correspondent
# reverse-alias equivalent (plus-addressing is not a stored isolated route
# and is not CONTACT_ISOLATION). Those flags stay off so send_mail
# new-thread remains SimpleLogin-only. REPLY_AS_ALIAS is claimed because
# addy rewrites replies to forwarded mail (native transport reply).
ADDY_AVAILABLE: frozenset[AliasCapability] = frozenset(
    {
        AliasCapability.CREATE_ALIAS,
        AliasCapability.DELETE_ALIAS,
        AliasCapability.DISABLE_ALIAS,
        AliasCapability.CUSTOM_DOMAIN,
        AliasCapability.FORWARD_INBOUND,
        AliasCapability.REPLY_AS_ALIAS,
    }
)

# Honest Cloudflare Email Routing set. Inbound forwarding only: no reply /
# initiate / correspondent-address API. send_mode allow / reply-only /
# new-thread cannot become ACTIVE.
CLOUDFLARE_AVAILABLE: frozenset[AliasCapability] = frozenset(
    {
        AliasCapability.CREATE_ALIAS,
        AliasCapability.DELETE_ALIAS,
        AliasCapability.DISABLE_ALIAS,
        AliasCapability.CUSTOM_DOMAIN,
        AliasCapability.FORWARD_INBOUND,
    }
)


def required_capabilities(send_mode: str | None) -> frozenset[AliasCapability]:
    """Capabilities an Identity must have before it may become ACTIVE.

    ``read-only`` needs inbound forwarding only.
    ``reply-only`` needs inbound + reply-as-alias.
    ``new-thread`` / ``allow`` (and the default) also need initiate + a
    correspondent transport address (SimpleLogin reverse alias).
    """
    mode = (send_mode or "allow").strip().lower()
    if mode not in {"allow", "reply-only", "new-thread", "read-only"}:
        raise IdentityConfigError(
            f"unknown send_mode {send_mode!r}; expected allow, reply-only, "
            "new-thread, or read-only"
        )
    needed = {AliasCapability.FORWARD_INBOUND}
    if mode == "read-only":
        return frozenset(needed)
    if mode in ("allow", "reply-only"):
        needed.add(AliasCapability.REPLY_AS_ALIAS)
    if mode in ("allow", "new-thread"):
        needed.add(AliasCapability.INITIATE_AS_ALIAS)
        needed.add(AliasCapability.CORRESPONDENT_ADDRESS)
    return frozenset(needed)


def require_capabilities(
    provider: AliasProvider,
    needed: Iterable[AliasCapability],
    *,
    binding: Any | None = None,
) -> None:
    """Fail closed if ``provider`` lacks any of ``needed``. No writes."""
    have = provider.capabilities(binding)
    missing = frozenset(needed) - have
    if missing:
        driver = getattr(provider, "driver", None)
        raise UnsupportedAliasCapabilityError(missing, driver=driver)


@dataclass(frozen=True)
class AliasSpec:
    """Input to ``create_alias``. Unused until a driver actually creates aliases."""

    local_part: str | None = None
    domain: str | None = None
    note: str | None = None
    mailbox_email: str | None = None


@dataclass(frozen=True)
class InternalAliasRef:
    """Opaque alias handle. Never an Agent payload."""

    public_address: str
    provider_alias_id: str | None = field(default=None, repr=False)
    provider_selector: str | None = field(default=None, repr=False)

    @classmethod
    def from_identity(cls, identity: Any) -> InternalAliasRef:
        bindings = getattr(identity, "bindings", None)
        alias_id = getattr(bindings, "alias_id", None) if bindings is not None else None
        return cls(
            public_address=str(getattr(identity, "alias", "") or ""),
            provider_alias_id=str(alias_id) if alias_id else None,
            provider_selector=getattr(identity, "alias_provider", None),
        )

    def to_agent_dict(self) -> dict[str, Any]:
        raise RuntimeError("internal alias refs are not Agent-visible")


@dataclass(frozen=True)
class InternalRoute:
    """Identity×Correspondent provider-private route.

    ``transport_address`` is the Gmail ``To:`` hop (a SimpleLogin reverse
    alias). It is omitted from ``repr`` and must never be serialized for
    an Agent.
    """

    correspondent_address: str
    transport_address: str = field(repr=False)
    existed: bool
    provider_contact_id: str | None = field(default=None, repr=False)

    def to_agent_dict(self) -> dict[str, Any]:
        raise RuntimeError("internal correspondent routes are not Agent-visible")

    def to_operator_dict(self, *, include_transport: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "correspondent": self.correspondent_address,
            "existed": self.existed,
        }
        if include_transport:
            data["transport_address"] = self.transport_address
        return data


@runtime_checkable
class AliasProvider(Protocol):
    """Capability-modeled alias driver. Implementations must fail closed."""

    driver: str

    def capabilities(self, binding: Any | None = None) -> frozenset[AliasCapability]:
        """Currently available capabilities (not the expected PROFILE)."""

    def create_alias(self, spec: AliasSpec) -> InternalAliasRef: ...

    def disable_alias(self, alias_ref: InternalAliasRef) -> None: ...

    def enable_alias(self, alias_ref: InternalAliasRef) -> None: ...

    def delete_alias(self, alias_ref: InternalAliasRef) -> None: ...

    def bind_correspondent(
        self, alias_ref: InternalAliasRef, address: str
    ) -> InternalRoute: ...


class _BaseAliasProvider:
    """Shared fail-closed helpers. Subclasses override what they implement."""

    driver: str = "unknown"
    PROFILE: frozenset[AliasCapability] = frozenset()

    def capabilities(self, binding: Any | None = None) -> frozenset[AliasCapability]:
        return frozenset()

    def _require(self, *needed: AliasCapability, binding: Any | None = None) -> None:
        require_capabilities(self, needed, binding=binding)

    def create_alias(self, spec: AliasSpec) -> InternalAliasRef:
        self._require(AliasCapability.CREATE_ALIAS)
        raise AliasProviderError(f"{self.driver} create_alias is not implemented")

    def disable_alias(self, alias_ref: InternalAliasRef) -> None:
        self._require(AliasCapability.DISABLE_ALIAS)
        raise AliasProviderError(f"{self.driver} disable_alias is not implemented")

    def enable_alias(self, alias_ref: InternalAliasRef) -> None:
        """Re-enable forwarding. Same capability as disable: the driver can toggle it."""
        self._require(AliasCapability.DISABLE_ALIAS)
        raise AliasProviderError(f"{self.driver} enable_alias is not implemented")

    def delete_alias(self, alias_ref: InternalAliasRef) -> None:
        self._require(AliasCapability.DELETE_ALIAS)
        raise AliasProviderError(f"{self.driver} delete_alias is not implemented")

    def bind_correspondent(
        self, alias_ref: InternalAliasRef, address: str
    ) -> InternalRoute:
        self._require(
            AliasCapability.CORRESPONDENT_ADDRESS,
            AliasCapability.INITIATE_AS_ALIAS,
        )
        raise AliasProviderError(f"{self.driver} bind_correspondent is not implemented")


class SimpleLoginAliasProvider(_BaseAliasProvider):
    """First concrete driver. All SimpleLogin writes go through SlctlSession."""

    driver = DRIVER_SIMPLELOGIN
    PROFILE = SIMPLELOGIN_PROFILE

    def __init__(self, session: Any | None = None) -> None:
        self._session = session

    def capabilities(self, binding: Any | None = None) -> frozenset[AliasCapability]:
        return SIMPLELOGIN_AVAILABLE

    def _session_or_raise(self) -> Any:
        if self._session is None:
            raise AliasProviderError("SlctlSession is required for SimpleLogin writes")
        if getattr(self._session, "_ALIASTER_BARE_HTTP_CLIENT", False):
            raise AliasProviderError("SimpleLogin writes require SlctlSession, not SimpleLoginClient")
        return self._session

    def disable_alias(self, alias_ref: InternalAliasRef) -> None:
        self._require(AliasCapability.DISABLE_ALIAS)
        address = (alias_ref.public_address or "").strip()
        if not address or "@" not in address:
            raise AliasProviderError("alias address is required to disable")
        session = self._session_or_raise()
        session.toggle_alias(address, enabled=False)

    def enable_alias(self, alias_ref: InternalAliasRef) -> None:
        self._require(AliasCapability.DISABLE_ALIAS)
        address = (alias_ref.public_address or "").strip()
        if not address or "@" not in address:
            raise AliasProviderError("alias address is required to enable")
        session = self._session_or_raise()
        session.toggle_alias(address, enabled=True)

    def create_alias(self, spec: AliasSpec) -> InternalAliasRef:
        self._require(AliasCapability.CREATE_ALIAS)
        local = (spec.local_part or "").strip()
        domain = (spec.domain or "").strip()
        if not local or not domain:
            raise AliasProviderError("alias local_part and domain are required")
        email = f"{local}@{domain}"
        session = self._session_or_raise()
        created = session.create_alias(
            email, note=spec.note, mailbox_email=spec.mailbox_email
        )
        alias_id = created.get("id")
        address = str(created.get("email") or email)
        return InternalAliasRef(
            public_address=address,
            provider_alias_id=str(alias_id) if alias_id is not None else None,
            provider_selector=self.driver,
        )

    def bind_correspondent(
        self, alias_ref: InternalAliasRef, address: str
    ) -> InternalRoute:
        self._require(
            AliasCapability.CORRESPONDENT_ADDRESS,
            AliasCapability.INITIATE_AS_ALIAS,
            AliasCapability.CONTACT_ISOLATION,
        )
        to = (address or "").strip()
        if not to or "@" not in to:
            raise AliasProviderError("correspondent address is invalid")
        public = (alias_ref.public_address or "").strip()
        if not public or "@" not in public:
            raise AliasProviderError("alias address is required to bind a correspondent")
        session = self._session_or_raise()
        created = session.create_contact(public, to)
        contact_id = created.get("id")
        try:
            contact_id_str = str(int(contact_id)) if contact_id is not None else None
        except (TypeError, ValueError):
            contact_id_str = str(contact_id) if contact_id is not None else None
        transport = str(
            created.get("reverse_alias_address") or created.get("reverse_alias") or ""
        )
        return InternalRoute(
            correspondent_address=to,
            transport_address=transport,
            existed=bool(created.get("existed")),
            provider_contact_id=contact_id_str,
        )


class AddyIoAliasProvider(_BaseAliasProvider):
    """addy.io driver. All writes go through AddySession.

    Honest capabilities omit INITIATE_AS_ALIAS / CORRESPONDENT_ADDRESS /
    CONTACT_ISOLATION: addy has no vendor-stored reverse-alias equivalent.
    """

    driver = DRIVER_ADDY
    PROFILE = ADDY_PROFILE

    def __init__(self, session: Any | None = None) -> None:
        self._session = session

    def capabilities(self, binding: Any | None = None) -> frozenset[AliasCapability]:
        return ADDY_AVAILABLE

    def _session_or_raise(self) -> Any:
        if self._session is None:
            raise AliasProviderError("AddySession is required for addy.io writes")
        if getattr(self._session, "_ADDY_BARE_HTTP_CLIENT", False):
            raise AliasProviderError(
                "addy.io writes require AddySession, not the raw HTTP client"
            )
        if not getattr(self._session, "_ADDY_POLICY_SESSION", False):
            raise AliasProviderError(
                "addy.io writes require AddySession, not another provider session"
            )
        return self._session

    def create_alias(self, spec: AliasSpec) -> InternalAliasRef:
        self._require(AliasCapability.CREATE_ALIAS)
        local = (spec.local_part or "").strip()
        domain = (spec.domain or "").strip()
        if not local or not domain:
            raise AliasProviderError("alias local_part and domain are required")
        email = f"{local}@{domain}"
        session = self._session_or_raise()
        created = session.create_alias(
            email, note=spec.note, mailbox_email=spec.mailbox_email
        )
        alias_id = created.get("id")
        address = str(created.get("email") or email)
        return InternalAliasRef(
            public_address=address,
            provider_alias_id=str(alias_id) if alias_id is not None else None,
            provider_selector=self.driver,
        )

    def disable_alias(self, alias_ref: InternalAliasRef) -> None:
        self._require(AliasCapability.DISABLE_ALIAS)
        address = (alias_ref.public_address or "").strip()
        if not address or "@" not in address:
            raise AliasProviderError("alias address is required to disable")
        session = self._session_or_raise()
        session.disable_alias(address, alias_id=alias_ref.provider_alias_id)

    def enable_alias(self, alias_ref: InternalAliasRef) -> None:
        self._require(AliasCapability.DISABLE_ALIAS)
        address = (alias_ref.public_address or "").strip()
        if not address or "@" not in address:
            raise AliasProviderError("alias address is required to enable")
        session = self._session_or_raise()
        session.enable_alias(address, alias_id=alias_ref.provider_alias_id)

    def delete_alias(self, alias_ref: InternalAliasRef) -> None:
        self._require(AliasCapability.DELETE_ALIAS)
        address = (alias_ref.public_address or "").strip()
        if not address or "@" not in address:
            raise AliasProviderError("alias address is required to delete")
        session = self._session_or_raise()
        session.delete_alias(address, alias_id=alias_ref.provider_alias_id)


class CloudflareEmailRoutingProvider(_BaseAliasProvider):
    """Cloudflare Email Routing driver. Inbound-only; no reverse alias.

    Writes go through CloudflareEmailSession. bind_correspondent stays
    fail-closed (capability off).
    """

    driver = DRIVER_CLOUDFLARE
    PROFILE = CLOUDFLARE_PROFILE

    def __init__(self, session: Any | None = None) -> None:
        self._session = session

    def capabilities(self, binding: Any | None = None) -> frozenset[AliasCapability]:
        return CLOUDFLARE_AVAILABLE

    def _session_or_raise(self) -> Any:
        if self._session is None:
            raise AliasProviderError(
                "CloudflareEmailSession is required for Cloudflare Email Routing writes"
            )
        if getattr(self._session, "_CLOUDFLARE_EMAIL_BARE_HTTP_CLIENT", False):
            raise AliasProviderError(
                "Cloudflare Email Routing writes require CloudflareEmailSession, "
                "not the raw HTTP client"
            )
        if not getattr(self._session, "_CLOUDFLARE_EMAIL_POLICY_SESSION", False):
            raise AliasProviderError(
                "Cloudflare Email Routing writes require CloudflareEmailSession, "
                "not another provider session"
            )
        return self._session

    def create_alias(self, spec: AliasSpec) -> InternalAliasRef:
        self._require(AliasCapability.CREATE_ALIAS)
        local = (spec.local_part or "").strip()
        domain = (spec.domain or "").strip()
        if not local or not domain:
            raise AliasProviderError("alias local_part and domain are required")
        email = f"{local}@{domain}"
        session = self._session_or_raise()
        created = session.create_alias(
            email, note=spec.note, mailbox_email=spec.mailbox_email
        )
        alias_id = created.get("id")
        address = str(created.get("email") or email)
        return InternalAliasRef(
            public_address=address,
            provider_alias_id=str(alias_id) if alias_id is not None else None,
            provider_selector=self.driver,
        )

    def disable_alias(self, alias_ref: InternalAliasRef) -> None:
        self._require(AliasCapability.DISABLE_ALIAS)
        address = (alias_ref.public_address or "").strip()
        if not address or "@" not in address:
            raise AliasProviderError("alias address is required to disable")
        session = self._session_or_raise()
        session.disable_alias(address, alias_id=alias_ref.provider_alias_id)

    def enable_alias(self, alias_ref: InternalAliasRef) -> None:
        self._require(AliasCapability.DISABLE_ALIAS)
        address = (alias_ref.public_address or "").strip()
        if not address or "@" not in address:
            raise AliasProviderError("alias address is required to enable")
        session = self._session_or_raise()
        session.enable_alias(address, alias_id=alias_ref.provider_alias_id)

    def delete_alias(self, alias_ref: InternalAliasRef) -> None:
        self._require(AliasCapability.DELETE_ALIAS)
        address = (alias_ref.public_address or "").strip()
        if not address or "@" not in address:
            raise AliasProviderError("alias address is required to delete")
        session = self._session_or_raise()
        session.delete_alias(address, alias_id=alias_ref.provider_alias_id)


@dataclass(frozen=True)
class AliasProviderBinding:
    """YAML ``alias_providers.<name>`` entry. Selector → driver kind."""

    name: str
    driver: str


class AliasProviderCatalog:
    """Maps configured selectors to drivers.

    An identity with no ``alias_provider`` selector, or a descriptive M1
    label that isn't a recognized driver spelling (for example
    ``simplelogin-primary``), still defaults to SimpleLogin even with an
    empty catalog. But a selector that spells out ``addy`` / ``cloudflare``
    (see ``DRIVER_ALIASES``) resolves to that driver even without an
    ``alias_providers:`` section, so it never silently inherits
    SimpleLogin's full capability set.
    """

    def __init__(self, bindings: dict[str, AliasProviderBinding] | None = None) -> None:
        self._bindings = dict(bindings or {})

    def __bool__(self) -> bool:
        return bool(self._bindings)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._bindings

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._bindings))

    def driver_for(self, selector: str | None) -> str:
        if not selector:
            return DRIVER_SIMPLELOGIN
        binding = self._bindings.get(selector)
        if binding is not None:
            return binding.driver
        if self._bindings:
            known = ", ".join(sorted(self._bindings)) or "(none)"
            raise IdentityConfigError(
                f"unknown alias_provider {selector!r}. Known alias_providers: {known}."
            )
        # No alias_providers: catalog is configured. A descriptive M1-era
        # label (for example "simplelogin-primary") still defaults to
        # SimpleLogin for backward compatibility. But a selector that
        # spells out a *non-default* driver name (addy/cloudflare, in any
        # of DRIVER_ALIASES' recognized spellings) must still resolve to
        # that driver so it never silently inherits SimpleLogin's full
        # capability set just because no catalog entry backs it.
        driver = DRIVER_ALIASES.get(selector.strip().lower())
        if driver is not None and driver != DRIVER_SIMPLELOGIN:
            return driver
        return DRIVER_SIMPLELOGIN

    def build(self, selector: str | None, *, session: Any | None = None) -> AliasProvider:
        driver = self.driver_for(selector)
        if driver == DRIVER_SIMPLELOGIN:
            return SimpleLoginAliasProvider(session)
        if driver == DRIVER_ADDY:
            return AddyIoAliasProvider(session)
        if driver == DRIVER_CLOUDFLARE:
            return CloudflareEmailRoutingProvider(session)
        raise IdentityConfigError(f"unsupported alias provider driver {driver!r}")

    def capabilities_for(self, selector: str | None) -> frozenset[AliasCapability]:
        driver = self.driver_for(selector)
        if driver == DRIVER_SIMPLELOGIN:
            return SIMPLELOGIN_AVAILABLE
        if driver == DRIVER_ADDY:
            return ADDY_AVAILABLE
        if driver == DRIVER_CLOUDFLARE:
            return CLOUDFLARE_AVAILABLE
        raise IdentityConfigError(f"unsupported alias provider driver {driver!r}")


def parse_alias_provider_catalog(raw: Any) -> AliasProviderCatalog:
    """Parse optional YAML ``alias_providers:``. Secrets and unknown fields fail closed."""
    if raw is None:
        return AliasProviderCatalog()
    if not isinstance(raw, dict):
        raise IdentityConfigError("alias_providers must be a mapping")
    bindings: dict[str, AliasProviderBinding] = {}
    secret_keys = {
        "token",
        "tokens",
        "access_token",
        "refresh_token",
        "oauth",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "password",
        "credentials",
        "private_key",
    }
    for name, item in raw.items():
        key = str(name).strip()
        if not key:
            raise IdentityConfigError("alias_providers keys must not be empty")
        if not isinstance(item, dict):
            raise IdentityConfigError(f"alias_providers.{key} must be a mapping")
        lowered = {str(k).strip().lower() for k in item}
        secrets = sorted(lowered & secret_keys)
        if secrets:
            raise IdentityConfigError(
                f"alias_providers.{key} must not contain secrets {secrets}. "
                "Tokens belong at the driver runtime injection boundary."
            )
        unknown = sorted(
            str(k).strip()
            for k in item
            if str(k).strip().lower() not in {"driver"}
        )
        if unknown:
            raise IdentityConfigError(
                f"alias_providers.{key} has unsupported fields {unknown}. Allowed: driver."
            )
        driver_raw = str(item.get("driver") or "").strip().lower()
        driver = DRIVER_ALIASES.get(driver_raw)
        if not driver:
            raise IdentityConfigError(
                f"alias_providers.{key}.driver must be one of "
                f"simplelogin, addy, cloudflare; got {item.get('driver')!r}"
            )
        bindings[key] = AliasProviderBinding(name=key, driver=driver)
    return AliasProviderCatalog(bindings)


def open_alias_session(driver: str, **kwargs: Any) -> Any:
    """Open the policy/audit session facade for ``driver``.

    SimpleLogin → ``SlctlSession``; addy.io → ``AddySession``;
    Cloudflare Email Routing → ``CloudflareEmailSession``. Missing
    credentials fail closed. Raw HTTP clients are never returned.
    """
    kind = DRIVER_ALIASES.get((driver or "").strip().lower(), (driver or "").strip().lower())
    if kind == DRIVER_SIMPLELOGIN:
        from aliaster.slctl.session import SlctlSession

        return SlctlSession.from_env(**kwargs)
    if kind == DRIVER_ADDY:
        from aliaster.addy_session import AddySession

        return AddySession.from_env(**kwargs)
    if kind == DRIVER_CLOUDFLARE:
        from aliaster.cloudflare_email_session import CloudflareEmailSession

        return CloudflareEmailSession.from_env(**kwargs)
    raise IdentityConfigError(f"unsupported alias provider driver {driver!r}")
