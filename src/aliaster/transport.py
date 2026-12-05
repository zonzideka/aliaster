"""MailTransport capability Protocol (M3).

Registry and Policy select by required capability set, never
``if transport == "gmail"``. ``GmailAdapter`` remains the first concrete
driver; ``LiveGmailClient`` is driver plumbing behind it. Himalaya is an
optional bounded-spike driver (honest capabilities; not the default).
``ImapSmtpTransport`` is a bounded stdlib IMAP+SMTP driver (READ / SEARCH /
SEND-new-thread; no native thread reply). ``GraphTransport`` is a Microsoft
Graph driver (httpx; full profile including native ``conversationId`` reply).
A fuller multi-backend Himalaya client remains a later leftover driver.

The architecture matrix (``PROFILE``) describes the expected driver
shape. ``capabilities()`` reports what this process can actually perform
right now. Unsupported operations raise before any provider side effect.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Protocol, runtime_checkable

from aliaster.exceptions import (
    IdentityConfigError,
    MailTransportError,
    UnsupportedTransportCapabilityError,
)
from aliaster.outbox import Operation

DRIVER_GMAIL = "gmail"
DRIVER_HIMALAYA = "himalaya"
DRIVER_IMAP_SMTP = "imap_smtp"
DRIVER_GRAPH = "graph"

DRIVER_ALIASES: dict[str, str] = {
    "gmail": DRIVER_GMAIL,
    "gmail-api": DRIVER_GMAIL,
    "gmail_api": DRIVER_GMAIL,
    "himalaya": DRIVER_HIMALAYA,
    "himalaya-cli": DRIVER_HIMALAYA,
    "himalaya_cli": DRIVER_HIMALAYA,
    "imap_smtp": DRIVER_IMAP_SMTP,
    "imap-smtp": DRIVER_IMAP_SMTP,
    "imap+smtp": DRIVER_IMAP_SMTP,
    "imapsmtp": DRIVER_IMAP_SMTP,
    "imap": DRIVER_IMAP_SMTP,
    "graph": DRIVER_GRAPH,
    "msgraph": DRIVER_GRAPH,
    "ms-graph": DRIVER_GRAPH,
    "microsoft-graph": DRIVER_GRAPH,
    "microsoft_graph": DRIVER_GRAPH,
}


class TransportCapability(str, Enum):
    """Capability flags. Registry/Policy match against this set, not names."""

    READ_MESSAGES = "READ_MESSAGES"
    SEARCH_MESSAGES = "SEARCH_MESSAGES"
    SEND_MESSAGE = "SEND_MESSAGE"
    REPLY_THREAD = "REPLY_THREAD"
    NATIVE_THREAD_REF = "NATIVE_THREAD_REF"
    SET_MESSAGE_ID = "SET_MESSAGE_ID"
    RECONCILE_MESSAGE_ID = "RECONCILE_MESSAGE_ID"
    ATTACHMENTS = "ATTACHMENTS"


# Expected architecture matrix (not a promise that the driver is complete).
GMAIL_PROFILE: frozenset[TransportCapability] = frozenset(TransportCapability)
HIMALAYA_PROFILE: frozenset[TransportCapability] = frozenset(
    {
        TransportCapability.READ_MESSAGES,
        TransportCapability.SEARCH_MESSAGES,
        TransportCapability.SEND_MESSAGE,
        TransportCapability.ATTACHMENTS,
        # REPLY_THREAD / NATIVE_THREAD_REF / SET_MESSAGE_ID /
        # RECONCILE_MESSAGE_ID remain △ (PR #16): Gmail-native thread
        # assignment, deterministic Message-ID injection, and typed
        # send/reply receipts are not claimed by this spike.
    }
)

# What GmailAdapter + LiveGmailClient / FakeGmailClient can perform today.
GMAIL_AVAILABLE: frozenset[TransportCapability] = frozenset(TransportCapability)

# What a capable Himalaya client (Fake, Protocol send/read/search) can
# perform today. Live CLI omits SEND_MESSAGE (no typed receipts). Catalog
# reports this set so Himalaya is never mistaken for Gmail; Gateway still
# denies SEND/REPLY on the unclaimed △ flags.
HIMALAYA_AVAILABLE: frozenset[TransportCapability] = HIMALAYA_PROFILE

# Expected architecture matrix for a plain IMAP + SMTP pair. REPLY_THREAD /
# NATIVE_THREAD_REF are △ (no Gmail-style native threads); SET_MESSAGE_ID /
# RECONCILE_MESSAGE_ID are reliably achievable (SMTP sets Message-ID, IMAP
# searches it), so PROFILE lists the ✓ + reliably-△ set.
IMAP_SMTP_PROFILE: frozenset[TransportCapability] = frozenset(
    {
        TransportCapability.READ_MESSAGES,
        TransportCapability.SEARCH_MESSAGES,
        TransportCapability.SEND_MESSAGE,
        TransportCapability.SET_MESSAGE_ID,
        TransportCapability.RECONCILE_MESSAGE_ID,
        TransportCapability.ATTACHMENTS,
    }
)

# What the IMAP+SMTP driver (Fake double or bounded live client) can perform.
# No REPLY_THREAD / NATIVE_THREAD_REF: bare IMAP has no native thread id, so
# a Gateway keeps only read-only and new-thread ACTIVE for this driver.
IMAP_SMTP_AVAILABLE: frozenset[TransportCapability] = IMAP_SMTP_PROFILE

# Expected architecture matrix for Microsoft Graph: full (like Gmail).
GRAPH_PROFILE: frozenset[TransportCapability] = frozenset(TransportCapability)

# What the Graph driver (Fake double or httpx live client) performs today:
# the full architecture matrix, including native conversation reply
# (createReply → PATCH draft with deterministic internetMessageId → send).
GRAPH_AVAILABLE: frozenset[TransportCapability] = GRAPH_PROFILE


def required_transport_capabilities(send_mode: str | None) -> frozenset[TransportCapability]:
    """Capabilities an Identity's transport must have before it may become ACTIVE.

    ``read-only`` needs READ + SEARCH only. ``reply-only`` needs native
    thread reply. ``new-thread`` / ``allow`` (and the default) also need
    send + deterministic Message-ID + reconcile. READ/SEARCH are required
    for every usable Identity.
    """
    mode = (send_mode or "allow").strip().lower()
    if mode not in {"allow", "reply-only", "new-thread", "read-only"}:
        raise IdentityConfigError(
            f"unknown send_mode {send_mode!r}; expected allow, reply-only, "
            "new-thread, or read-only"
        )
    needed = {
        TransportCapability.READ_MESSAGES,
        TransportCapability.SEARCH_MESSAGES,
    }
    if mode == "read-only":
        return frozenset(needed)
    if mode in ("allow", "reply-only"):
        needed.add(TransportCapability.REPLY_THREAD)
        needed.add(TransportCapability.NATIVE_THREAD_REF)
    if mode in ("allow", "new-thread"):
        needed.add(TransportCapability.SEND_MESSAGE)
        needed.add(TransportCapability.SET_MESSAGE_ID)
        needed.add(TransportCapability.RECONCILE_MESSAGE_ID)
    return frozenset(needed)


def require_transport_capabilities(
    transport: MailTransport,
    needed: Iterable[TransportCapability],
    *,
    binding: Any | None = None,
) -> None:
    """Fail closed if ``transport`` lacks any of ``needed``. No side effects."""
    have = transport.capabilities(binding)
    missing = frozenset(needed) - have
    if missing:
        driver = getattr(transport, "driver", None)
        raise UnsupportedTransportCapabilityError(missing, driver=driver)


@dataclass(frozen=True)
class ProviderReceipt:
    """Normalized provider result. No reverse alias, no OAuth payload.

    Compatibility projection of :class:`InternalReceipt` for the outbox.
    Agent ``message_id`` / ``thread_id`` fields are service-owned opaque
    refs mapped from these receipts in Case/outbox; they are not vendor IDs.
    """

    message_id: str
    thread_id: str


@dataclass(frozen=True)
class InternalReceipt:
    """Opaque send/reply receipt. Never an Agent payload.

    Provider message/thread ids stay inside the driver and outbox. They
    are omitted from ``repr`` and must not be serialized for an Agent.
    """

    provider_message_id: str = field(repr=False)
    provider_thread_id: str = field(repr=False)

    def to_agent_dict(self) -> dict[str, Any]:
        raise RuntimeError("internal transport receipts are not Agent-visible")

    def to_provider_receipt(self) -> ProviderReceipt:
        """Compatibility mapping used by Case/outbox (provider ids stay internal)."""
        return ProviderReceipt(
            message_id=self.provider_message_id,
            thread_id=self.provider_thread_id,
        )

    @classmethod
    def from_provider_receipt(cls, receipt: ProviderReceipt) -> InternalReceipt:
        return cls(
            provider_message_id=receipt.message_id,
            provider_thread_id=receipt.thread_id,
        )


@runtime_checkable
class MailTransport(Protocol):
    """Capability-modeled mail driver. Implementations must fail closed.

    Product ``send`` / ``reply`` take the persisted outbox
    :class:`~aliaster.outbox.Operation` (envelope + idempotency
    marker). ``get_thread`` / ``search`` are the read/search product
    paths. ``find_by_rfc_message_id`` / ``reconcile`` search the
    persisted Message-ID marker before any retry.

    ``reply`` MUST use native thread reply and MUST NOT create a
    SimpleLogin contact.
    """

    driver: str

    def capabilities(self, binding: Any | None = None) -> frozenset[TransportCapability]:
        """Currently available capabilities (not the expected PROFILE)."""

    def send(self, operation: Operation) -> ProviderReceipt:
        """Proactive new mail. Implementation may use reverse alias internally."""

    def reply(self, operation: Operation) -> ProviderReceipt:
        """Native reply on ``operation.source_thread_id``. No contact create."""

    def find_by_rfc_message_id(self, message_id: str) -> ProviderReceipt | None:
        """Look up a previously submitted message by RFC 5322 Message-ID."""

    def get_thread(
        self,
        thread_id: str,
        *,
        identity: str | None = None,
        mailbox: str | None = None,
    ) -> Any: ...

    def search(
        self,
        query: str,
        *,
        identity: str | None = None,
        mailbox: str | None = None,
    ) -> Any: ...

    def reconcile(self, idempotency_marker: str) -> InternalReceipt | None:
        """Search-before-resend using the persisted service Message-ID marker."""


class _BaseMailTransport:
    """Shared fail-closed helpers. Subclasses override what they implement."""

    driver: str = "unknown"
    PROFILE: frozenset[TransportCapability] = frozenset()

    def capabilities(self, binding: Any | None = None) -> frozenset[TransportCapability]:
        return frozenset()

    def _require(self, *needed: TransportCapability, binding: Any | None = None) -> None:
        require_transport_capabilities(self, needed, binding=binding)

    def send(self, operation: Operation) -> ProviderReceipt:
        self._require(
            TransportCapability.SEND_MESSAGE,
            TransportCapability.SET_MESSAGE_ID,
        )
        raise MailTransportError(f"{self.driver} send is not implemented")

    def reply(self, operation: Operation) -> ProviderReceipt:
        self._require(
            TransportCapability.REPLY_THREAD,
            TransportCapability.NATIVE_THREAD_REF,
        )
        raise MailTransportError(f"{self.driver} reply is not implemented")

    def find_by_rfc_message_id(self, message_id: str) -> ProviderReceipt | None:
        self._require(TransportCapability.RECONCILE_MESSAGE_ID)
        raise MailTransportError(f"{self.driver} reconcile is not implemented")

    def get_thread(
        self,
        thread_id: str,
        *,
        identity: str | None = None,
        mailbox: str | None = None,
    ) -> Any:
        self._require(TransportCapability.READ_MESSAGES)
        raise MailTransportError(f"{self.driver} get_thread is not implemented")

    def search(
        self,
        query: str,
        *,
        identity: str | None = None,
        mailbox: str | None = None,
    ) -> Any:
        self._require(TransportCapability.SEARCH_MESSAGES)
        raise MailTransportError(f"{self.driver} search is not implemented")

    def reconcile(self, idempotency_marker: str) -> InternalReceipt | None:
        found = self.find_by_rfc_message_id(idempotency_marker)
        if found is None:
            return None
        return InternalReceipt.from_provider_receipt(found)


@dataclass(frozen=True)
class TransportBinding:
    """YAML ``transports.<name>`` entry. Selector → driver kind."""

    name: str
    driver: str


class TransportCatalog:
    """Maps configured selectors to MailTransport drivers.

    An identity with no ``transport`` selector, or a descriptive M1 label
    that isn't a recognized non-default driver spelling (for example
    ``gmail-api-a``), still defaults to Gmail even with an empty catalog.
    A selector that spells out ``himalaya`` (see ``DRIVER_ALIASES``)
    resolves to Himalaya even without a ``transports:`` section, so it
    never silently inherits Gmail's full capability set. Catalog
    capabilities are :data:`HIMALAYA_AVAILABLE`; an unconfigured instance
    still reports empty ``capabilities()`` until a client is injected.
    """

    def __init__(self, bindings: dict[str, TransportBinding] | None = None) -> None:
        self._bindings = dict(bindings or {})

    def __bool__(self) -> bool:
        return bool(self._bindings)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._bindings

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._bindings))

    def driver_for(self, selector: str | None) -> str:
        if not selector:
            return DRIVER_GMAIL
        binding = self._bindings.get(selector)
        if binding is not None:
            return binding.driver
        if self._bindings:
            known = ", ".join(sorted(self._bindings)) or "(none)"
            raise IdentityConfigError(
                f"unknown transport {selector!r}. Known transports: {known}."
            )
        driver = DRIVER_ALIASES.get(selector.strip().lower())
        if driver is not None and driver != DRIVER_GMAIL:
            return driver
        if driver == DRIVER_GMAIL:
            return DRIVER_GMAIL
        # Descriptive M1-era labels (for example "gmail-api-a") still
        # default to Gmail when no catalog is configured. Unrecognized
        # non-gmail spellings that are *not* in DRIVER_ALIASES also
        # default here, matching AliasProviderCatalog's empty-catalog
        # behavior for unknown labels — except a selector that spells a
        # non-default driver (himalaya) already returned above.
        return DRIVER_GMAIL

    def build(
        self,
        selector: str | None,
        *,
        gmail: MailTransport | None = None,
        himalaya: MailTransport | None = None,
        imap_smtp: MailTransport | None = None,
        graph: MailTransport | None = None,
        mapping: Any | None = None,
    ) -> MailTransport:
        """Resolve a selector to a driver instance.

        Gmail reuses the injected live/fake adapter. Himalaya, IMAP+SMTP, and
        Graph never silently fall back to that adapter. Unknown drivers fail
        closed.
        """
        driver = self.driver_for(selector)
        if driver == DRIVER_GMAIL:
            if gmail is None:
                raise IdentityConfigError(
                    "gmail MailTransport requires an injected adapter "
                    "(GmailAdapter with LiveGmailClient or FakeGmailClient)"
                )
            return gmail
        if driver == DRIVER_HIMALAYA:
            if himalaya is not None:
                return himalaya
            from aliaster.himalaya import HimalayaTransport

            if mapping is not None:
                return HimalayaTransport.from_env(mapping)
            return HimalayaTransport()
        if driver == DRIVER_IMAP_SMTP:
            if imap_smtp is not None:
                return imap_smtp
            from aliaster.imap_smtp import ImapSmtpTransport

            if mapping is not None:
                return ImapSmtpTransport.from_env(mapping)
            return ImapSmtpTransport()
        if driver == DRIVER_GRAPH:
            if graph is not None:
                return graph
            from aliaster.graph import GraphTransport

            if mapping is not None:
                return GraphTransport.from_env(mapping)
            return GraphTransport()
        raise IdentityConfigError(f"unsupported mail transport driver {driver!r}")

    def capabilities_for(self, selector: str | None) -> frozenset[TransportCapability]:
        driver = self.driver_for(selector)
        if driver == DRIVER_GMAIL:
            return GMAIL_AVAILABLE
        if driver == DRIVER_HIMALAYA:
            return HIMALAYA_AVAILABLE
        if driver == DRIVER_IMAP_SMTP:
            return IMAP_SMTP_AVAILABLE
        if driver == DRIVER_GRAPH:
            return GRAPH_AVAILABLE
        raise IdentityConfigError(f"unsupported mail transport driver {driver!r}")

    def bind(
        self,
        selector: str | None,
        *,
        gmail: MailTransport | None = None,
        himalaya: MailTransport | None = None,
        imap_smtp: MailTransport | None = None,
        graph: MailTransport | None = None,
        mapping: Any | None = None,
    ) -> MailTransport:
        """Alias for :meth:`build` used by Registry Identity.transport resolution."""
        return self.build(
            selector,
            gmail=gmail,
            himalaya=himalaya,
            imap_smtp=imap_smtp,
            graph=graph,
            mapping=mapping,
        )


def parse_transport_catalog(raw: Any) -> TransportCatalog:
    """Parse optional YAML ``transports:``. Secrets and unknown fields fail closed."""
    if raw is None:
        return TransportCatalog()
    if not isinstance(raw, dict):
        raise IdentityConfigError("transports must be a mapping")
    bindings: dict[str, TransportBinding] = {}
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
            raise IdentityConfigError("transports keys must not be empty")
        if not isinstance(item, dict):
            raise IdentityConfigError(f"transports.{key} must be a mapping")
        lowered = {str(k).strip().lower() for k in item}
        secrets = sorted(lowered & secret_keys)
        if secrets:
            raise IdentityConfigError(
                f"transports.{key} must not contain secrets {secrets}. "
                "Tokens belong at the driver runtime injection boundary."
            )
        unknown = sorted(
            str(k).strip()
            for k in item
            if str(k).strip().lower() not in {"driver"}
        )
        if unknown:
            raise IdentityConfigError(
                f"transports.{key} has unsupported fields {unknown}. Allowed: driver."
            )
        driver_raw = str(item.get("driver") or "").strip().lower()
        driver = DRIVER_ALIASES.get(driver_raw)
        if not driver:
            raise IdentityConfigError(
                f"transports.{key}.driver must be one of "
                f"gmail, himalaya, imap_smtp, graph; got {item.get('driver')!r}"
            )
        bindings[key] = TransportBinding(name=key, driver=driver)
    return TransportCatalog(bindings)


def __getattr__(name: str) -> Any:
    """Lazy re-export so driver classes import from ``aliaster.transport``."""
    if name == "HimalayaTransport":
        from aliaster.himalaya import HimalayaTransport

        return HimalayaTransport
    if name == "ImapSmtpTransport":
        from aliaster.imap_smtp import ImapSmtpTransport

        return ImapSmtpTransport
    if name == "GraphTransport":
        from aliaster.graph import GraphTransport

        return GraphTransport
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
