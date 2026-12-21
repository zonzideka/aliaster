"""Catalog-driven MailTransport resolution for MCP and product runtime (Slice 4c).

Each Identity has exactly one ``transport`` selector. The runtime resolves
that selector through the catalog, constructs the matching driver, and
hands the same ``MailTransport`` to every operation for that Identity.

This module never introduces separate inbound/outbound adapters. Reply
and thread inference fail closed on ambiguity and never switch to a second
driver. Missing/unknown selectors and adapter construction failures raise
before any tool side effect; Gmail is never a silent fallback.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aliaster.exceptions import IdentityConfigError, IdentityMismatchError
from aliaster.identities import IdentityMap
from aliaster.lifecycle import STATE_ACTIVE
from aliaster.transport import (
    DRIVER_GMAIL,
    DRIVER_GRAPH,
    DRIVER_HIMALAYA,
    DRIVER_IMAP_SMTP,
    DRIVER_ALIASES,
    MailTransport,
)

_FAKE_ENV = {
    DRIVER_GMAIL: "ALIASTER_GMAIL_FAKE",
    DRIVER_GRAPH: "ALIASTER_GRAPH_FAKE",
    DRIVER_IMAP_SMTP: "ALIASTER_IMAP_SMTP_FAKE",
    DRIVER_HIMALAYA: "ALIASTER_HIMALAYA_FAKE",
}


def catalog_driver_for(mapping: IdentityMap, selector: str | None) -> str:
    """Resolve a selector for runtime/MCP. Unknown names never become Gmail."""
    catalog = mapping.transports
    text = (selector or "").strip()
    if not text:
        if catalog:
            raise IdentityConfigError(
                "identity transport selector is required when transports: is configured"
            )
        return DRIVER_GMAIL
    if text in catalog:
        return catalog.driver_for(text)
    if catalog:
        known = ", ".join(catalog.names()) or "(none)"
        raise IdentityConfigError(
            f"unknown transport {text!r}. Known transports: {known}."
        )
    aliased = DRIVER_ALIASES.get(text.lower())
    if aliased is not None:
        return aliased
    # Descriptive M1 Gmail labels such as ``gmail-api-a`` remain Gmail.
    if text.lower().startswith("gmail"):
        return DRIVER_GMAIL
    raise IdentityConfigError(
        f"unknown transport {text!r}; MCP does not fall back to Gmail"
    )


def _require_constructed(transport: MailTransport, driver: str) -> MailTransport:
    """Fail closed when a non-Gmail driver was built without a usable client."""
    if driver == DRIVER_GMAIL:
        return transport
    client = getattr(transport, "_client", None)
    if client is None:
        raise IdentityConfigError(
            f"{driver} MailTransport could not be constructed; "
            "MCP does not fall back to Gmail"
        )
    return transport


def _build_gmail(
    mapping: IdentityMap,
    *,
    dotenv_path: Path | None,
    gmail_client: Any | None,
) -> MailTransport:
    from aliaster.gmail import GmailAdapter, gmail_client_from_env

    client = gmail_client if gmail_client is not None else gmail_client_from_env(
        dotenv_path=dotenv_path
    )
    return GmailAdapter(mapping, client=client)


def _build_himalaya(mapping: IdentityMap, *, dotenv_path: Path | None) -> MailTransport:
    from aliaster.himalaya import HimalayaTransport

    return _require_constructed(
        HimalayaTransport.from_env(mapping, dotenv_path=dotenv_path),
        DRIVER_HIMALAYA,
    )


def _build_imap_smtp(mapping: IdentityMap, *, dotenv_path: Path | None) -> MailTransport:
    from aliaster.imap_smtp import ImapSmtpTransport

    return _require_constructed(
        ImapSmtpTransport.from_env(mapping, dotenv_path=dotenv_path),
        DRIVER_IMAP_SMTP,
    )


def _build_graph(mapping: IdentityMap, *, dotenv_path: Path | None) -> MailTransport:
    from aliaster.graph import GraphTransport

    return _require_constructed(
        GraphTransport.from_env(mapping, dotenv_path=dotenv_path),
        DRIVER_GRAPH,
    )


def construct_adapter(
    mapping: IdentityMap,
    driver: str,
    *,
    dotenv_path: Path | None = None,
    gmail_client: Any | None = None,
) -> MailTransport:
    """Construct one driver. Construction failure never substitutes Gmail."""
    if driver == DRIVER_GMAIL:
        return _build_gmail(mapping, dotenv_path=dotenv_path, gmail_client=gmail_client)
    if driver == DRIVER_HIMALAYA:
        return _build_himalaya(mapping, dotenv_path=dotenv_path)
    if driver == DRIVER_IMAP_SMTP:
        return _build_imap_smtp(mapping, dotenv_path=dotenv_path)
    if driver == DRIVER_GRAPH:
        return _build_graph(mapping, dotenv_path=dotenv_path)
    raise IdentityConfigError(
        f"unsupported mail transport driver {driver!r}; MCP does not fall back to Gmail"
    )


def _needs_runtime_adapter(identity: Any) -> bool:
    selector = (getattr(identity, "transport", None) or "").strip()
    state = (getattr(identity, "state", None) or "").strip()
    if selector:
        return True
    return state == STATE_ACTIVE


@dataclass
class IdentityTransportPool:
    """One MailTransport per Identity selector. Never two adapters per Identity."""

    mapping: IdentityMap
    _by_identity: dict[str, MailTransport]
    _by_driver: dict[str, MailTransport]

    def adapter_for_identity(self, identity: str) -> MailTransport:
        key = (identity or "").strip().lower()
        if not key:
            raise IdentityConfigError("identity is required to resolve MailTransport")
        adapter = self._by_identity.get(key)
        if adapter is None:
            # Resolve so unknown names stay IdentityNotFound / unusable, not a
            # missing-adapter leak of catalog internals.
            from aliaster.identities import resolve_identity

            resolved = resolve_identity(identity, self.mapping, require_usable=True)
            adapter = self._by_identity.get(resolved.name.lower())
            if adapter is None:
                raise IdentityConfigError(
                    "identity has no MailTransport binding; MCP does not fall back to Gmail"
                )
        return adapter

    def unique_adapter(self, *, what: str) -> MailTransport:
        """Single adapter shared by every ACTIVE Identity, or fail closed."""
        adapters: list[MailTransport] = []
        seen: set[int] = set()
        for ident in self.mapping.identities:
            if ident.state and ident.state != STATE_ACTIVE:
                continue
            adapter = self._by_identity.get(ident.name.lower())
            if adapter is None:
                raise IdentityConfigError(
                    f"{what} identity could not be inferred; pass identity explicitly"
                )
            marker = id(adapter)
            if marker not in seen:
                seen.add(marker)
                adapters.append(adapter)
        if len(adapters) == 1:
            return adapters[0]
        raise IdentityConfigError(
            f"{what} identity could not be inferred; pass identity explicitly"
        )

    def resolve(
        self,
        *,
        identity: str | None = None,
        thread_id: str | None = None,
        store: Any | None = None,
        what: str,
    ) -> MailTransport:
        """Pick the one adapter for this call. Never try a second driver."""
        provided = (identity or "").strip() or None
        if provided:
            adapter = self.adapter_for_identity(provided)
            if thread_id and store is not None:
                self._reject_driver_switch(
                    adapter,
                    thread_id=thread_id,
                    store=store,
                    identity=provided,
                )
            return adapter
        if thread_id and store is not None:
            return self._adapter_for_thread(thread_id, store=store, what=what)
        return self.unique_adapter(what=what)

    def primary_adapter(self) -> MailTransport | None:
        """The only constructed adapter, when there is exactly one."""
        unique = {id(item): item for item in self._by_identity.values()}
        if len(unique) == 1:
            return next(iter(unique.values()))
        if len(self._by_driver) == 1:
            return next(iter(self._by_driver.values()))
        return None

    def _adapter_for_thread(self, thread_id: str, *, store: Any, what: str) -> MailTransport:
        binding = store.resolve_thread_ref(thread_id)
        provider = (getattr(binding, "provider", None) or "").strip()
        identity_id = (getattr(binding, "identity_id", None) or "").strip() or None
        if identity_id:
            record = self.mapping.registry.get(identity_id)
            if record is None:
                raise IdentityConfigError(
                    f"{what} identity could not be inferred; pass identity explicitly"
                )
            adapter = self.adapter_for_identity(record.name)
            bound_driver = getattr(adapter, "driver", None)
            if provider and bound_driver and provider != bound_driver:
                raise IdentityConfigError(
                    f"{what} thread is not bound to this Identity's MailTransport; "
                    "refusing to switch drivers"
                )
            return adapter
        matches: list[MailTransport] = []
        seen: set[int] = set()
        for ident in self.mapping.identities:
            if ident.state and ident.state != STATE_ACTIVE:
                continue
            adapter = self._by_identity.get(ident.name.lower())
            if adapter is None:
                continue
            driver = getattr(adapter, "driver", None)
            if provider and driver != provider:
                continue
            marker = id(adapter)
            if marker not in seen:
                seen.add(marker)
                matches.append(adapter)
        if len(matches) == 1:
            return matches[0]
        raise IdentityConfigError(
            f"{what} identity could not be inferred; pass identity explicitly"
        )

    def _reject_driver_switch(
        self,
        adapter: MailTransport,
        *,
        thread_id: str,
        store: Any,
        identity: str,
    ) -> None:
        try:
            binding = store.resolve_thread_ref(thread_id)
        except Exception:
            return
        provider = (getattr(binding, "provider", None) or "").strip()
        driver = getattr(adapter, "driver", None)
        if provider and driver and provider != driver:
            raise IdentityConfigError(
                "thread is not bound to the selected Identity; "
                "refusing to switch MailTransport"
            )
        identity_id = (getattr(binding, "identity_id", None) or "").strip() or None
        if not identity_id:
            return
        record = self.mapping.registry.get(identity_id)
        if record is None:
            return
        if record.name.lower() != identity.strip().lower():
            raise IdentityMismatchError(identity, record.name)

    @classmethod
    def from_injected(
        cls,
        mapping: IdentityMap,
        adapter: MailTransport,
    ) -> IdentityTransportPool:
        """Test construction: reuse the injected adapter for matching drivers."""
        by_driver: dict[str, MailTransport] = {}
        injected_driver = getattr(adapter, "driver", None) or DRIVER_GMAIL
        by_driver[injected_driver] = adapter
        by_identity: dict[str, MailTransport] = {}
        for ident in mapping.identities:
            if not _needs_runtime_adapter(ident):
                continue
            driver = catalog_driver_for(mapping, ident.transport)
            if driver in by_driver:
                by_identity[ident.name.lower()] = by_driver[driver]
                continue
            bound = mapping.transport_for(ident, injected=adapter)
            bound_driver = getattr(bound, "driver", None) or driver
            if bound_driver == DRIVER_GMAIL and driver != DRIVER_GMAIL:
                raise IdentityConfigError(
                    f"identity {ident.name!r} transport resolved to Gmail; "
                    "MCP does not fall back to Gmail"
                )
            by_driver[bound_driver] = bound
            by_identity[ident.name.lower()] = bound
        return cls(mapping=mapping, _by_identity=by_identity, _by_driver=by_driver)

    @classmethod
    def from_env(
        cls,
        mapping: IdentityMap,
        *,
        dotenv_path: Path | None = None,
        gmail_client: Any | None = None,
    ) -> IdentityTransportPool:
        """Production construction. Fail closed before any tool side effect."""
        needed: dict[str, str] = {}
        for ident in mapping.identities:
            if not _needs_runtime_adapter(ident):
                continue
            needed[ident.name.lower()] = catalog_driver_for(mapping, ident.transport)
        if not needed:
            raise IdentityConfigError(
                "MCP requires a MailTransport for at least one Identity; "
                "Gmail is not invented when no selector is bound"
            )
        by_driver: dict[str, MailTransport] = {}
        for driver in dict.fromkeys(needed.values()):
            try:
                by_driver[driver] = construct_adapter(
                    mapping,
                    driver,
                    dotenv_path=dotenv_path,
                    gmail_client=gmail_client if driver == DRIVER_GMAIL else None,
                )
            except IdentityConfigError:
                raise
            except Exception as exc:
                raise IdentityConfigError(
                    f"{driver} MailTransport could not be constructed; "
                    "MCP does not fall back to Gmail"
                ) from exc
        by_identity = {
            name: by_driver[driver] for name, driver in needed.items()
        }
        return cls(mapping=mapping, _by_identity=by_identity, _by_driver=by_driver)


def fake_env_name(driver: str) -> str | None:
    return _FAKE_ENV.get(driver)
