"""Agent-facing get_thread / search_mail (P2.1).

Read APIs sit on MailTransport + identity/mailbox resolution. Identity may
be omitted when inference is unique and safe. Several identities on one
account are not unique: the caller must pass ``identity``. Mailbox is
Identity-owned: these functions have no Agent mailbox override. They never
write SimpleLogin. MCP registration lives in :mod:`aliaster.mcp`.
READ/REPLY/SEND plus Identity ``send_mode`` are enforced by the Policy
Gateway (:mod:`aliaster.gateway`) before provider side effects.

A message is visible when the identity alias matches an original addr-spec
(a display name or comment does not count), or the provider thread is
already known for that identity. ``search_mail`` filters provider hits
before applying ``max_results``. ``get_thread`` that fails the check is
reported as not found.
"""

from __future__ import annotations

from typing import NoReturn

from aliaster.agent import (
    AgentMessageSummary,
    AgentSearchResult,
    AgentThreadResult,
    GetThreadIntent,
    SearchMailIntent,
    assert_agent_payload,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    GmailAdapterError,
    IdentityConfigError,
    MailTransportError,
    SendPolicyDenied,
)
from aliaster.gateway import PolicyGateway
from aliaster.gmail import (
    GmailBinding,
    GmailMessageRef,
    GmailThreadView,
    identity_can_see,
)
from aliaster.identities import Identity, IdentityMap, resolve_identity
from aliaster.lifecycle import STATE_ACTIVE
from aliaster.refs import KIND_THREAD
from aliaster.transport import DRIVER_GMAIL, MailTransport


def _transport_mapping(adapter: MailTransport) -> IdentityMap:
    mapping = getattr(adapter, "mapping", None)
    if mapping is None:
        raise IdentityConfigError("mail transport is missing identity mapping")
    return mapping


def _bind_read_transport(
    mapping: IdentityMap,
    identity: object,
    adapter: MailTransport,
) -> MailTransport:
    """Resolve Identity.transport; unknown/Himalaya never fall back to Gmail."""
    return mapping.transport_for(identity, injected=adapter)


def _authorize_and_bind_inferred_identity(
    intent: object,
    mapping: IdentityMap,
    name: str,
    adapter: MailTransport,
) -> tuple[object, MailTransport]:
    """Re-resolve an inferred (not Agent-provided) identity name.

    Inference by shared mailbox/account must not skip the same
    per-identity Gateway capability check or catalog transport binding
    that the explicit-identity path gets; otherwise an identity bound to
    a different (or incapable) transport could be read through whatever
    adapter happened to be injected.
    """
    resolved = resolve_identity(name, mapping, require_usable=True)
    if getattr(intent, "agent", None):
        decision = PolicyGateway(mapping).authorize_read(intent, identity=resolved)
        if not decision.allowed:
            raise SendPolicyDenied(decision.reason, policy_code=decision.code)
    return resolved, _bind_read_transport(mapping, resolved, adapter)


def _require_store(store: CaseStore | None) -> CaseStore:
    if store is None:
        raise IdentityConfigError(
            "a case store is required to persist service-owned message/thread refs"
        )
    return store


def _transport_provider(adapter: MailTransport) -> str:
    driver = getattr(adapter, "driver", None)
    text = (driver or "").strip()
    return text or "gmail"


def _known_threads(store: CaseStore, identity_id: str | None) -> frozenset[str]:
    ident = (identity_id or "").strip()
    if not ident:
        return frozenset()
    return store.provider_threads_for_identity(ident)


def _raise_thread_not_found(adapter: MailTransport) -> NoReturn:
    """Same failure as a missing thread. Does not reveal that one exists."""
    if _transport_provider(adapter) == DRIVER_GMAIL:
        raise GmailAdapterError("gmail thread not found")
    raise MailTransportError("mail transport thread not found")


def _thread_in_scope(
    view: GmailThreadView,
    *,
    alias: str,
    known_thread_ids: frozenset[str],
) -> bool:
    """A thread is in scope when any of its messages is, or its id is known.

    Messages that share that thread are returned together so a reply is
    visible on the first read of a thread the identity can already see.
    """
    thread_id = (view.thread_id or "").strip()
    if thread_id and thread_id in known_thread_ids:
        return True
    return any(
        identity_can_see(message, alias=alias, known_thread_ids=known_thread_ids)
        for message in view.messages
    )


def _return_visible_thread(
    store: CaseStore,
    view: GmailThreadView,
    *,
    resolved: Identity,
    adapter: MailTransport,
) -> AgentThreadResult:
    known = _known_threads(store, resolved.identity_id)
    if not _thread_in_scope(view, alias=resolved.alias, known_thread_ids=known):
        _raise_thread_not_found(adapter)
    return _thread_result(
        store,
        view,
        identity=resolved.name,
        adapter=adapter,
        mailbox_account=_account_for_identity(adapter, resolved.name),
        identity_id=resolved.identity_id,
    )


def _account_for_identity(adapter: MailTransport, identity: str | None) -> str | None:
    if not identity:
        return None
    resolver = getattr(adapter, "resolve_identity", None)
    if not callable(resolver):
        return None
    try:
        binding = resolver(identity)
    except IdentityConfigError:
        return None
    account = getattr(binding, "account", None)
    text = (account or "").strip()
    return text or None


def get_thread(
    intent: GetThreadIntent,
    *,
    adapter: MailTransport,
    store: CaseStore | None = None,
) -> AgentThreadResult:
    """Product get_thread: Agent-safe thread summary. No SimpleLogin writes."""
    mapping = _transport_mapping(adapter)
    mapping.ensure_overlay(store)
    if getattr(intent, "agent", None):
        decision = PolicyGateway(mapping).authorize_read(intent)
        if not decision.allowed:
            raise SendPolicyDenied(decision.reason, policy_code=decision.code)
    thread_ref = (intent.thread_id or "").strip()
    if not thread_ref:
        raise ValueError("thread_id is required for get_thread")
    provided = (intent.identity or "").strip() or None

    if provided:
        resolved = resolve_identity(provided, mapping, require_usable=True)
        if getattr(intent, "agent", None):
            decision = PolicyGateway(mapping).authorize_read(intent, identity=resolved)
            if not decision.allowed:
                raise SendPolicyDenied(decision.reason, policy_code=decision.code)
        adapter = _bind_read_transport(mapping, resolved, adapter)
        resolver = getattr(adapter, "resolve_identity", None)
        if callable(resolver):
            resolver(resolved.name)
        store = _require_store(store)
        provider_thread_id = store.resolve_thread_ref(thread_ref).provider_id
        view = adapter.get_thread(provider_thread_id, identity=resolved.name)
        return _return_visible_thread(
            store, view, resolved=resolved, adapter=adapter
        )

    bindings = _complete_bindings(adapter)
    if not bindings:
        raise IdentityConfigError(
            "get_thread requires a complete Gmail mailbox/account binding"
        )
    store = _require_store(store)
    provider_thread_id = store.resolve_thread_ref(thread_ref).provider_id
    inspector = getattr(adapter, "identities_for_thread", None)
    candidates = tuple(inspector(provider_thread_id)) if callable(inspector) else ()
    if len(candidates) == 1:
        resolved = resolve_identity(candidates[0], mapping, require_usable=True)
        if getattr(intent, "agent", None):
            decision = PolicyGateway(mapping).authorize_read(intent, identity=resolved)
            if not decision.allowed:
                raise SendPolicyDenied(decision.reason, policy_code=decision.code)
        adapter = _bind_read_transport(mapping, resolved, adapter)
        view = adapter.get_thread(provider_thread_id, identity=resolved.name)
        return _return_visible_thread(
            store, view, resolved=resolved, adapter=adapter
        )
    if len(candidates) > 1:
        raise IdentityConfigError(
            "get_thread identity could not be inferred from the thread; "
            "pass identity explicitly"
        )

    unique_names = {item.identity.lower() for item in bindings}
    if len(_accounts(bindings)) != 1 or len(unique_names) != 1:
        raise IdentityConfigError(
            "get_thread identity could not be inferred from the thread; "
            "pass identity explicitly"
        )
    resolved, bound_adapter = _authorize_and_bind_inferred_identity(
        intent, mapping, bindings[0].identity, adapter
    )
    view = bound_adapter.get_thread(provider_thread_id, identity=resolved.name)
    return _return_visible_thread(
        store, view, resolved=resolved, adapter=bound_adapter
    )


def search_mail(
    intent: SearchMailIntent,
    *,
    adapter: MailTransport,
    store: CaseStore | None = None,
) -> AgentSearchResult:
    """Product search_mail: Agent-safe message summaries. No SimpleLogin writes."""
    mapping = _transport_mapping(adapter)
    mapping.ensure_overlay(store)
    if getattr(intent, "agent", None):
        decision = PolicyGateway(mapping).authorize_read(intent)
        if not decision.allowed:
            raise SendPolicyDenied(decision.reason, policy_code=decision.code)
    query = intent.query if intent.query is not None else ""
    provided = (intent.identity or "").strip() or None

    if provided:
        resolved = resolve_identity(provided, mapping, require_usable=True)
        if getattr(intent, "agent", None):
            decision = PolicyGateway(mapping).authorize_read(intent, identity=resolved)
            if not decision.allowed:
                raise SendPolicyDenied(decision.reason, policy_code=decision.code)
        adapter = _bind_read_transport(mapping, resolved, adapter)
        resolver = getattr(adapter, "resolve_identity", None)
        if callable(resolver):
            resolver(resolved.name)
        store = _require_store(store)
        hits = adapter.search(query, identity=resolved.name)
        identity: str | None = resolved.name
        mailbox_account = _account_for_identity(adapter, resolved.name)
        identity_id = resolved.identity_id
        alias = resolved.alias
        project_adapter = adapter
    else:
        bindings = _complete_bindings(adapter)
        if not bindings:
            raise IdentityConfigError(
                "search_mail requires a complete Gmail mailbox/account binding"
            )
        unique_names = {item.identity.lower() for item in bindings}
        if len(_accounts(bindings)) != 1 or len(unique_names) != 1:
            raise IdentityConfigError(
                "search_mail identity could not be inferred; pass identity explicitly"
            )
        resolved, bound_adapter = _authorize_and_bind_inferred_identity(
            intent, mapping, bindings[0].identity, adapter
        )
        store = _require_store(store)
        hits = bound_adapter.search(query, identity=resolved.name)
        identity = resolved.name
        mailbox_account = _account_for_identity(bound_adapter, resolved.name)
        identity_id = resolved.identity_id
        alias = resolved.alias
        project_adapter = bound_adapter

    # Provider results are filtered before the cap. A later page is not
    # fetched, so the caller can receive fewer than max_results.
    known = _known_threads(store, identity_id)
    hits = [
        item
        for item in hits
        if identity_can_see(item, alias=alias, known_thread_ids=known)
    ]
    if intent.max_results is not None:
        if intent.max_results < 0:
            raise ValueError("max_results must be >= 0")
        hits = hits[: intent.max_results]
    result = AgentSearchResult(
        identity=identity,
        results=tuple(
            _message_summary(
                store,
                item,
                adapter=project_adapter,
                mailbox_account=mailbox_account,
                identity_id=identity_id,
            )
            for item in hits
        ),
    )
    assert_agent_payload(result.to_dict())
    return result


def _complete_bindings(adapter: MailTransport) -> list[GmailBinding]:
    mapping = _transport_mapping(adapter)
    resolver = getattr(adapter, "resolve_identity", None)
    if not callable(resolver):
        return []
    bindings: list[GmailBinding] = []
    for ident in mapping.identities:
        if ident.state and ident.state != STATE_ACTIVE:
            continue
        try:
            bindings.append(resolver(ident.name))
        except IdentityConfigError:
            continue
    return bindings


def _accounts(bindings: list[GmailBinding]) -> set[tuple[str, str]]:
    return {(item.mailbox, item.account) for item in bindings}


def _message_summary(
    store: CaseStore,
    item: GmailMessageRef,
    *,
    adapter: MailTransport,
    mailbox_account: str | None,
    identity_id: str | None = None,
) -> AgentMessageSummary:
    message_ref, thread_ref = store.bind_provider_receipt(
        provider=_transport_provider(adapter),
        message_id=item.message_id,
        thread_id=item.thread_id,
        mailbox_account=mailbox_account,
        identity_id=identity_id,
    )
    return AgentMessageSummary(
        message_id=message_ref,
        thread_id=thread_ref,
        subject=item.subject,
        snippet=item.snippet,
        participants=item.participants,
        labels=item.labels,
    )


def _thread_result(
    store: CaseStore,
    view: GmailThreadView,
    *,
    identity: str | None,
    adapter: MailTransport,
    mailbox_account: str | None,
    identity_id: str | None = None,
) -> AgentThreadResult:
    thread_ref = store.ensure_mail_ref(
        kind=KIND_THREAD,
        provider=_transport_provider(adapter),
        provider_id=view.thread_id,
        mailbox_account=mailbox_account,
        identity_id=identity_id,
    )
    result = AgentThreadResult(
        thread_id=thread_ref,
        identity=identity,
        subject=view.subject,
        snippet=view.snippet,
        participants=view.participants,
        labels=view.labels,
        messages=tuple(
            _message_summary(
                store,
                item,
                adapter=adapter,
                mailbox_account=mailbox_account,
                identity_id=identity_id,
            )
            for item in view.messages
        ),
    )
    assert_agent_payload(result.to_dict())
    return result
