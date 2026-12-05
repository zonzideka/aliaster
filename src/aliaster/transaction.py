"""Case transaction + outbox API (P1 contract freeze).

This module persists send/reply intent before any provider side effect.
``begin_*`` does **not** talk to Gmail or SimpleLogin.
:func:`reply_thread` is the product orchestration: it inspects the Gmail
thread, persists the outbox row, then drives native Gmail reply. It never
creates a SimpleLogin contact.
:func:`send_mail` is the product orchestration for proactive new mail: it
persists the outbox row, internally calls ``prepare_send_transport`` through
``SlctlSession`` (never a bare client), then sends via Gmail to the reverse
alias. Reverse aliases never appear on Agent results.

In-flight ``request_id`` policy
-------------------------------
There is no blocking wait. Duplicate callers observe the same outbox row.

* Same ``request_id`` with a different agent, kind, identity, recipient,
  subject, body, thread, or case raises ``RequestIdConflictError``.
  Do **not** send, and do not echo the stored content.
* ``sent`` — return the recorded ``message_id`` / ``thread_id`` / ``case_id``
  when the new intent matches. Never send again.
* ``failed`` / ``reconcile_required`` — return the existing row when the
  intent matches. Do not auto-resend. Resume only after searching the
  deterministic outbound Message-ID (Gmail adapter).
* ``pending`` — return the same row when the intent matches. A later
  ``execute_outbound`` may compare-and-set claim it (covers an abandoned
  worker that died before send).
* ``preparing`` / ``sending`` — another caller already claimed the
  provider submit. Raise ``RequestInFlightError``. Do **not** send.

Usable case
-----------
A case is usable for attaching a send/reply when its summary status is
``open`` or ``waiting`` (legacy ``None``/empty is treated as ``open``).
``resolved`` and ``archived`` (and any unknown status) always fail
closed on the Agent send/reply path. The only escape hatch is the
INTERNAL :func:`reopen_case` operator API, which requires an explicit
principal + reason, transitions the case to ``open``, and writes a
``case_events`` audit row *before* a new operation may attach.
Silent sends onto resolved/archived cases are forbidden.

Mailbox binding
---------------
Agent intents cannot override mailbox. The outbox always resolves
``identity → mailbox → mailboxes.<name>.account`` from the identities
map and fails closed if mapping, mailbox, or account is missing.
"""

from __future__ import annotations

from dataclasses import replace
import json
import uuid

from aliaster.agent import (
    AgentSendResult,
    ReplyThreadIntent,
    SendMailIntent,
)
from aliaster.transport import DRIVER_GMAIL, InternalReceipt, MailTransport, ProviderReceipt
from aliaster.cases import (
    Case,
    CaseStore,
    UNUSABLE_CASE_STATUSES,
    case_is_usable,
    normalize_case_status,
)
from aliaster.exceptions import (
    AmbiguousProviderResult,
    CaseNotFoundError,
    CaseNotUsableError,
    CaseStatusError,
    GmailAdapterError,
    IdentityConfigError,
    IdentityMismatchError,
    IdentityUnusableError,
    InvalidOperationStateError,
    MailRefNotFoundError,
    OperationNotFoundError,
    ReconcileRequiredError,
    RequestIdConflictError,
    RequestInFlightError,
    SendPolicyDenied,
    UnknownIdentityError,
)
from aliaster.gateway import (
    OPERATION_REPLY,
    OPERATION_SEND,
    PolicyGateway,
)
from aliaster.identities import IdentityMap, resolve_identity
from aliaster.outbound import prepare_send_transport
from aliaster.refs import is_thread_ref
from aliaster.outbox import (
    CLAIMED_STATES,
    Operation,
    outbound_rfc822_message_id,
)
from aliaster.policy import (
    EnforcedSendPolicy,
    PolicyConfig,
    PolicyDecision,
    SendPolicy,
)
from aliaster.slctl.session import SlctlSession


def _require_write_session(session: object) -> None:
    """Accept SlctlSession (or a duck-typed test double), never the bare client.

    Does not import ``SimpleLoginClient``. The private HTTP client is marked
    with ``_ALIASTER_BARE_HTTP_CLIENT`` so product code can reject it without
    taking an application import path.
    """
    if session is None or not hasattr(session, "create_contact"):
        raise TypeError("send_mail requires a SlctlSession")
    if getattr(session, "_ALIASTER_BARE_HTTP_CLIENT", False):
        raise TypeError("send_mail requires SlctlSession, not SimpleLoginClient")


def new_case_id() -> str:
    return "case_" + uuid.uuid4().hex


def _resolve_policy(
    policy: SendPolicy | None,
    mapping: IdentityMap | None,
    store: CaseStore,
) -> SendPolicy:
    """Product default is fail-closed EnforcedSendPolicy. AllowAllPolicy is opt-in.

    ``policy=`` is an operator/test override only. MCP Agent ingress
    (:mod:`aliaster.mcp`) must never forward a caller-supplied
    ``policy`` argument — there is no Agent-facing escape hatch.
    """
    if policy is not None:
        return policy
    config = mapping.policy if mapping is not None else PolicyConfig.fail_closed()
    return EnforcedSendPolicy(config, ledger=store)


def _resolve_gateway(
    policy: SendPolicy | None,
    mapping: IdentityMap | None,
    store: CaseStore,
) -> PolicyGateway:
    """Wrap the P2 SEND hook in the Policy Gateway (send_mode + capabilities)."""
    inner = _resolve_policy(policy, mapping, store)
    if isinstance(inner, PolicyGateway):
        return inner
    return PolicyGateway(mapping, inner)


def _canonical_identity(value: str, mapping: IdentityMap | None) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    if mapping is None:
        return text.lower()
    try:
        return resolve_identity(text, mapping, require_usable=False).name.lower()
    except UnknownIdentityError:
        return text.lower()


def _bind_registry(mapping: IdentityMap | None, store: CaseStore) -> None:
    if mapping is not None:
        mapping.ensure_overlay(store)


def _resolve_product_identity(
    identity: str, mapping: IdentityMap | None
) -> tuple[str, str | None]:
    """Resolve through the Registry. Product paths require an ACTIVE Identity."""
    text = (identity or "").strip()
    if mapping is None:
        return text, None
    resolved = resolve_identity(text, mapping, require_usable=True)
    return resolved.name, resolved.identity_id or None


def _resolve_mailbox_binding(
    identity: str, mapping: IdentityMap | None
) -> tuple[str, str]:
    """Return ``(mailbox, mailbox_account)`` from identity config only.

    No caller override. Missing mapping / mailbox / account fails closed.
    """
    if mapping is None:
        raise IdentityConfigError(
            "identities mapping is required to resolve the Identity-owned "
            "mailbox binding"
        )
    resolved = resolve_identity(identity, mapping)
    mailbox_name = (resolved.mailbox or "").strip()
    if not mailbox_name:
        raise IdentityConfigError(
            f"identity {resolved.name!r} has no mailbox binding"
        )
    box = mapping.mailbox(mailbox_name)
    account = (box.account or "").strip()
    if not account:
        raise IdentityConfigError(
            f"mailboxes.{mailbox_name}.account is required "
            "(Identity-owned non-secret selector)"
        )
    return mailbox_name, account



def reopen_case(
    store: CaseStore,
    case_id: str,
    *,
    agent: str,
    reason: str,
) -> Case:
    """INTERNAL operator reopen. Not an Agent send_mail / reply_thread field.

    Transitions ``resolved`` / ``archived`` → ``open`` with attribution and a
    ``case_events`` audit row. Agent paths never call this; they fail closed.
    Silent sends onto resolved/archived cases are forbidden. After this
    returns, :func:`begin_send_mail` / :func:`begin_reply_thread` may attach.
    """
    principal = (agent or "").strip()
    if not principal:
        raise CaseStatusError("agent is required to reopen a case")
    why = (reason or "").strip()
    if not why:
        raise CaseStatusError("reason is required to reopen a case")
    ident = (case_id or "").strip()
    if not ident:
        raise ValueError("case_id is required")
    with store.transaction():
        case = store.get(ident)
        if case is None:
            raise CaseNotFoundError(ident)
        current = normalize_case_status(case.status)
        if current not in UNUSABLE_CASE_STATUSES:
            raise CaseStatusError(
                f"case {ident} status {current} is not resolved/archived; "
                "reopen is only for unusable cases"
            )
        reopened = store.transition_status(
            ident, "open", agent=principal, allow_reopen=True
        )
        store.record_event(
            ident,
            event_type="reopen",
            from_status=current,
            to_status="open",
            agent=principal,
            reason=why,
        )
        return reopened


def begin_send_mail(
    store: CaseStore,
    intent: SendMailIntent,
    *,
    mapping: IdentityMap | None = None,
    policy: SendPolicy | None = None,
) -> Operation:
    """Persist send intent. Creates a case atomically when ``case_id`` is omitted."""
    request_id = (intent.request_id or "").strip()
    if not request_id:
        raise ValueError("request_id is required")
    agent = (intent.agent or "").strip()
    if not agent:
        raise ValueError("agent is required so the operation is attributable")
    identity = (intent.identity or "").strip()
    if not identity:
        raise ValueError("identity is required for send_mail")
    recipient = (intent.recipient or "").strip()
    if not recipient or "@" not in recipient:
        raise ValueError("recipient must be an email address")

    _bind_registry(mapping, store)
    gateway = _resolve_gateway(policy, mapping, store)
    marker = outbound_rfc822_message_id(request_id)

    with store.transaction():
        existing = store.get_operation(request_id)
        if existing is not None:
            return _replay_or_reject(
                existing,
                intent,
                identity=_identity_for_compare(identity, mapping),
            )

        resolved = None
        identity_id: str | None = None
        if mapping is not None:
            resolved = resolve_identity(identity, mapping, require_usable=True)
            identity = resolved.name
            identity_id = resolved.identity_id or None
        mailbox, mailbox_account = _resolve_mailbox_binding(identity, mapping)

        # Policy deny still creates/attaches the case so the failed
        # outbox row has an audit trail. The case stays usable; this is
        # intentional, not a silent send onto a denied recipient.
        case_id = _ensure_case_for_send(
            store, intent, identity=identity, identity_id=identity_id, agent=agent
        )
        decision = gateway.authorize(
            intent, identity=resolved, operation=OPERATION_SEND
        )
        state = "pending" if decision.allowed else "failed"
        operation = store.insert_operation(
            request_id=request_id,
            case_id=case_id,
            kind="send_mail",
            state=state,
            agent=agent,
            outbound_message_id=marker,
            identity=identity,
            identity_id=identity_id,
            mailbox=mailbox,
            mailbox_account=mailbox_account,
            recipient=recipient,
            subject=intent.subject,
            body=intent.body,
            policy_decision=_policy_json(decision),
            error_code=None if decision.allowed else "policy_denied",
            error_class=None if decision.allowed else "SendPolicyDenied",
        )
    if not decision.allowed:
        raise SendPolicyDenied(decision.reason, policy_code=decision.code)
    return operation


def begin_reply_thread(
    store: CaseStore,
    intent: ReplyThreadIntent,
    *,
    mapping: IdentityMap | None = None,
    policy: SendPolicy | None = None,
    thread_identities: tuple[str, ...] = (),
) -> Operation:
    """Persist reply intent. Never creates a SimpleLogin contact.

    ``case_id`` omitted → atomically create a case (same rule as send_mail).
    ``thread_identities`` is the Gmail-derived candidate set; empty means
    "not inspected" and identity is inferred from the case only.
    """
    request_id = (intent.request_id or "").strip()
    if not request_id:
        raise ValueError("request_id is required")
    agent = (intent.agent or "").strip()
    if not agent:
        raise ValueError("agent is required so the operation is attributable")
    source_thread_id = (intent.source_thread_id or "").strip()
    if not source_thread_id:
        raise ValueError("source_thread_id is required for reply_thread")

    gateway = _resolve_gateway(policy, mapping, store)
    marker = outbound_rfc822_message_id(request_id)
    _bind_registry(mapping, store)

    with store.transaction():
        existing = store.get_operation(request_id)
        if existing is not None:
            explicit = (intent.identity or "").strip()
            compared = _identity_for_compare(explicit, mapping) if explicit else ""
            return _replay_or_reject(existing, intent, identity=compared)

        provided_case = (intent.case_id or "").strip()
        case = store.get(provided_case) if provided_case else None
        if provided_case:
            if case is None:
                raise CaseNotFoundError(provided_case)
            if not case_is_usable(case):
                raise CaseNotUsableError(provided_case, case.status)

        identity = _resolve_reply_identity(
            case,
            intent.identity,
            mapping,
            thread_identities=thread_identities,
        )
        resolved = None
        identity_id: str | None = None
        if mapping is not None:
            resolved = resolve_identity(identity, mapping, require_usable=True)
            identity = resolved.name
            identity_id = resolved.identity_id or None
        mailbox, mailbox_account = _resolve_mailbox_binding(identity, mapping)
        case_id, recipient = _ensure_case_for_reply(
            store,
            intent,
            identity=identity,
            identity_id=identity_id,
            agent=agent,
            source_thread_id=source_thread_id,
        )

        decision = gateway.authorize(
            intent, identity=resolved, operation=OPERATION_REPLY
        )
        state = "pending" if decision.allowed else "failed"
        operation = store.insert_operation(
            request_id=request_id,
            case_id=case_id,
            kind="reply_thread",
            state=state,
            agent=agent,
            outbound_message_id=marker,
            identity=identity,
            identity_id=identity_id,
            mailbox=mailbox,
            mailbox_account=mailbox_account,
            recipient=recipient,
            source_thread_id=source_thread_id,
            body=intent.body,
            policy_decision=_policy_json(decision),
            error_code=None if decision.allowed else "policy_denied",
            error_class=None if decision.allowed else "SendPolicyDenied",
        )
    if not decision.allowed:
        raise SendPolicyDenied(decision.reason, policy_code=decision.code)
    return operation


def _replay_thread_intent(
    store: CaseStore,
    intent: ReplyThreadIntent,
    agent_thread_ref: str,
) -> ReplyThreadIntent:
    """Return the intent whose thread id can be compared to the stored row.

    An opaque service ref is resolved locally to the provider thread id.
    A value that is already that provider id, as stored by
    ``begin_reply_thread``, stays unchanged so an internal resume still
    matches. This lookup does not read the mailbox.
    """
    if is_thread_ref(agent_thread_ref):
        binding = store.resolve_thread_ref(agent_thread_ref)
        return replace(intent, source_thread_id=binding.provider_id)
    return intent


def reply_thread(
    store: CaseStore,
    intent: ReplyThreadIntent,
    *,
    mapping: IdentityMap,
    transport: MailTransport,
    policy: SendPolicy | None = None,
) -> AgentSendResult:
    """Product reply_thread: inspect thread, persist outbox, native Gmail reply.

    Never calls SimpleLogin. Agent success is
    ``{message_id, thread_id, case_id}`` with service-owned opaque refs.
    """
    request_id = (intent.request_id or "").strip()
    if not request_id:
        raise ValueError("request_id is required")
    agent_thread_ref = (intent.source_thread_id or "").strip()
    if not agent_thread_ref:
        raise ValueError("source_thread_id is required for reply_thread")

    existing = store.get_operation(request_id)
    thread_identities: tuple[str, ...] = ()
    if existing is None:
        binding = store.resolve_thread_ref(agent_thread_ref)
        persist_intent = replace(intent, source_thread_id=binding.provider_id)
        thread_identities = _require_thread_identities(transport, binding.provider_id)
    else:
        # Agent retries pass the opaque ref; resolve it locally so it
        # matches the stored provider thread id. An internal resume that
        # repeats the provider id already on the row is left as-is.
        # Neither path reads the mailbox again.
        persist_intent = _replay_thread_intent(store, intent, agent_thread_ref)

    operation = begin_reply_thread(
        store,
        persist_intent,
        mapping=mapping,
        policy=policy,
        thread_identities=thread_identities,
    )
    # Forward mapping so execute_outbound's ACTIVE re-check also covers
    # reply_thread, not only send_mail. Without this, an Identity disabled
    # between begin_reply_thread and the transport submit (or a resumed
    # abandoned "pending" reply) would fail-open on the native reply.
    return execute_outbound(store, operation.request_id, transport, mapping=mapping)


class _PreparedSendTransport:
    """INTERNAL MailTransport wrapper: prepare_send_transport then Gmail send. Never replies.

    Reverse alias is attached in-memory on the Operation as ``transport_to``
    and is never copied onto Agent serializers. ``send`` always re-runs
    INTERNAL ``prepare_send_transport`` via ``SlctlSession``, so resume /
    reconcile can reconstruct ``transport_to`` without persisting it.
    """

    prepares_send_mail = True
    allows_recipient_fallback = False
    driver = DRIVER_GMAIL

    def __init__(
        self,
        inner: MailTransport,
        *,
        session: SlctlSession,
        mapping: IdentityMap,
        store: CaseStore,
    ) -> None:
        _require_write_session(session)
        self._inner = inner
        self._session = session
        self._mapping = mapping
        self._store = store
        inner_driver = getattr(inner, "driver", None)
        if isinstance(inner_driver, str) and inner_driver.strip():
            self.driver = inner_driver

    def capabilities(self, binding: object | None = None) -> frozenset:
        inner = getattr(self._inner, "capabilities", None)
        if callable(inner):
            return inner(binding)
        return frozenset()

    def send(self, operation: Operation) -> ProviderReceipt:
        identity = (operation.identity or "").strip()
        recipient = (operation.recipient or "").strip()
        prepared = prepare_send_transport(
            identity,
            recipient,
            session=self._session,
            mapping=self._mapping,
            case_store=self._store,
            case_id=operation.case_id,
        )
        to = (prepared.reverse_alias_address or "").strip()
        if not to or "@" not in to:
            # Message intentionally omits internal transport vocabulary
            # (``prepare_send`` / reverse-alias) so it stays Agent-safe if
            # it ever reaches ``agent_error_dict`` (for example via
            # mail.send_mail over MCP).
            raise IdentityConfigError(
                "send_mail could not establish an outbound transport address"
            )
        operation.transport_to = to
        return self._inner.send(operation)

    def reply(self, operation: Operation) -> ProviderReceipt:
        raise IdentityConfigError("send_mail must not use reply_thread")

    def find_by_rfc_message_id(self, message_id: str) -> ProviderReceipt | None:
        return self._inner.find_by_rfc_message_id(message_id)

    def reconcile(self, idempotency_marker: str) -> InternalReceipt | None:
        inner = getattr(self._inner, "reconcile", None)
        if callable(inner):
            return inner(idempotency_marker)
        found = self.find_by_rfc_message_id(idempotency_marker)
        if found is None:
            return None
        return InternalReceipt.from_provider_receipt(found)

    def get_thread(
        self,
        thread_id: str,
        *,
        identity: str | None = None,
        mailbox: str | None = None,
    ) -> object:
        reader = getattr(self._inner, "get_thread", None)
        if not callable(reader):
            raise IdentityConfigError("mail transport cannot read threads")
        return reader(thread_id, identity=identity, mailbox=mailbox)

    def search(
        self,
        query: str,
        *,
        identity: str | None = None,
        mailbox: str | None = None,
    ) -> object:
        searcher = getattr(self._inner, "search", None)
        if not callable(searcher):
            raise IdentityConfigError("mail transport cannot search")
        return searcher(query, identity=identity, mailbox=mailbox)


def send_mail(
    store: CaseStore,
    intent: SendMailIntent,
    *,
    mapping: IdentityMap,
    transport: MailTransport,
    session: SlctlSession,
    policy: SendPolicy | None = None,
) -> AgentSendResult:
    """Product send_mail: persist outbox, INTERNAL prepare_send_transport, Gmail send.

    Creates/reuses a SimpleLogin contact via ``session`` (never a bare
    client). Gmail To: is the reverse alias. Agent success is
    ``{message_id, thread_id, case_id}``. Never uses ``reply_thread``.
    """
    request_id = (intent.request_id or "").strip()
    if not request_id:
        raise ValueError("request_id is required")
    _require_write_session(session)

    operation = begin_send_mail(
        store,
        intent,
        mapping=mapping,
        policy=policy,
    )
    return execute_outbound(
        store,
        operation.request_id,
        transport,
        session=session,
        mapping=mapping,
    )


def _bind_send_mail_transport(
    operation: Operation,
    transport: MailTransport,
    *,
    store: CaseStore,
    session: SlctlSession | None = None,
    mapping: IdentityMap | None = None,
    fail_closed: bool,
) -> MailTransport:
    """Ensure product ``send_mail`` send goes through INTERNAL prepare_send_transport.

    ``transport_to`` is in-memory only. Resume must re-run ``SlctlSession``
    prepare_send_transport rather than letting a recipient-fallback adapter To: the
    external recipient. ``fail_closed=False`` is only for adapter-level
    tests that explicitly opt in via ``allow_recipient_fallback=True`` on
    :func:`execute_outbound`; the default for every other caller is
    ``fail_closed=True``.
    """
    if operation.kind != "send_mail":
        return transport
    if isinstance(transport, _PreparedSendTransport):
        return transport
    if session is not None:
        if mapping is None:
            raise IdentityConfigError(
                "send_mail prepare_send_transport requires an identities mapping"
            )
        return _PreparedSendTransport(
            transport,
            session=session,
            mapping=mapping,
            store=store,
        )
    if fail_closed and getattr(transport, "allows_recipient_fallback", False):
        raise IdentityConfigError(
            "send_mail requires SlctlSession prepare_send_transport (pass session + "
            "mapping); refusing a recipient-fallback transport without a "
            "reverse-alias hop"
        )
    return transport


def _raw_transport(transport: MailTransport) -> MailTransport:
    """Unwrap INTERNAL prepare_send_transport wrapper so catalog bind sees the driver."""
    if isinstance(transport, _PreparedSendTransport):
        return transport._inner
    return transport


def execute_outbound(
    store: CaseStore,
    request_id: str,
    transport: MailTransport,
    *,
    session: SlctlSession | None = None,
    mapping: IdentityMap | None = None,
    allow_recipient_fallback: bool = False,
) -> AgentSendResult:
    """Drive pending → preparing → sending → sent against ``transport``.

    On an ambiguous provider result the row becomes ``reconcile_required``
    and no second submit is attempted. When ``session`` is provided,
    ``send_mail`` operations are wrapped so Gmail To: is the reverse alias.
    A bare ``GmailAdapter`` without ``session`` fails closed by default,
    the same as :func:`resume_after_unfound_marker` — ``execute_outbound``
    is public API and is not only reached via ``send_mail``/resume, so it
    must not silently fall back to ``operation.recipient`` for a
    ``send_mail``-kind row. Pass ``allow_recipient_fallback=True`` only
    for adapter-level tests that intentionally exercise the raw fallback
    without going through the reverse-alias hop.
    """
    operation = store.get_operation(request_id)
    if operation is None:
        raise OperationNotFoundError(request_id)
    transport = _bind_send_mail_transport(
        operation,
        transport,
        store=store,
        session=session,
        mapping=mapping,
        fail_closed=not allow_recipient_fallback,
    )
    if operation.state == "sent":
        return AgentSendResult.from_operation(operation)
    if operation.state == "reconcile_required":
        raise ReconcileRequiredError(request_id)
    if operation.state == "failed":
        raise InvalidOperationStateError(operation.state, "sending")
    if operation.state in CLAIMED_STATES:
        raise RequestInFlightError(request_id, operation.state)

    if mapping is not None:
        mapping.ensure_overlay(store)
        identity_key = (operation.identity or "").strip()
        if identity_key:
            try:
                resolved = resolve_identity(identity_key, mapping, require_usable=True)
            except IdentityUnusableError:
                if operation.state == "pending":
                    store.transition_operation(
                        request_id,
                        "failed",
                        error_code="identity_unusable",
                        error_class="IdentityUnusableError",
                    )
                raise
            op = (
                OPERATION_SEND
                if operation.kind == "send_mail"
                else OPERATION_REPLY
            )
            decision = PolicyGateway(mapping).assert_identity_policy(op, resolved)
            if not decision.allowed:
                if operation.state == "pending":
                    store.transition_operation(
                        request_id,
                        "failed",
                        error_code="policy_denied",
                        error_class="SendPolicyDenied",
                    )
                raise SendPolicyDenied(decision.reason, policy_code=decision.code)
            bound = mapping.transport_for(resolved, injected=_raw_transport(transport))
            if bound is not _raw_transport(transport):
                transport = bound

    claimed = store.claim_operation(
        request_id, from_state="pending", to_state="preparing"
    )
    if claimed is None:
        current = store.get_operation(request_id)
        state = current.state if current else "unknown"
        raise RequestInFlightError(request_id, state)

    sending = store.claim_operation(
        request_id, from_state="preparing", to_state="sending"
    )
    if sending is None:
        current = store.get_operation(request_id)
        state = current.state if current else "unknown"
        raise RequestInFlightError(request_id, state)

    return _submit_claimed(store, sending, transport)


def _submit_claimed(
    store: CaseStore,
    sending: Operation,
    transport: MailTransport,
) -> AgentSendResult:
    """Call ``transport`` for an operation already CAS-claimed into ``sending``.

    Caller must hold the exclusive claim (via ``claim_operation``) before
    calling this. It never claims on its own, so it cannot be used to
    race two callers onto the same provider submit.
    """
    request_id = sending.request_id
    try:
        if sending.kind == "reply_thread":
            receipt = transport.reply(sending)
        else:
            receipt = transport.send(sending)
    except AmbiguousProviderResult:
        store.transition_operation(
            request_id,
            "reconcile_required",
            error_code="ambiguous_provider_result",
            error_class="AmbiguousProviderResult",
        )
        raise ReconcileRequiredError(request_id) from None
    except Exception as exc:
        store.transition_operation(
            request_id,
            "failed",
            error_code="provider_error",
            error_class=type(exc).__name__,
        )
        raise

    return record_provider_success(
        store,
        request_id,
        receipt=receipt,
        provider=getattr(transport, "driver", None),
    )


def record_provider_success(
    store: CaseStore,
    request_id: str,
    *,
    receipt: ProviderReceipt,
    provider: str | None = None,
) -> AgentSendResult:
    """Mark ``sent`` and persist service-owned refs for the provider receipt."""
    current = store.get_operation(request_id)
    if current is None:
        raise OperationNotFoundError(request_id)
    vendor = (provider or "").strip() or "gmail"
    message_ref, thread_ref = store.bind_provider_receipt(
        provider=vendor,
        message_id=receipt.message_id,
        thread_id=receipt.thread_id,
        mailbox_account=current.mailbox_account,
        identity_id=current.identity_id,
    )
    operation = store.transition_operation(
        request_id,
        "sent",
        provider_message_id=receipt.message_id,
        provider_thread_id=receipt.thread_id,
        service_message_id=message_ref,
        service_thread_id=thread_ref,
    )
    store.upsert(
        operation.case_id,
        gmail_thread_id=receipt.thread_id,
        last_message_at=operation.updated_at,
    )
    return AgentSendResult.from_operation(operation)


def record_failure(
    store: CaseStore,
    request_id: str,
    *,
    error_code: str,
    error_class: str | None = None,
) -> Operation:
    return store.transition_operation(
        request_id,
        "failed",
        error_code=error_code,
        error_class=error_class,
    )


def mark_reconcile_required(
    store: CaseStore,
    request_id: str,
    *,
    error_code: str = "ambiguous_provider_result",
) -> Operation:
    """failed | sending → reconcile_required. Outbound Message-ID is already stored."""
    return store.transition_operation(
        request_id,
        "reconcile_required",
        error_code=error_code,
        error_class="ReconcileRequiredError",
    )


def complete_from_reconcile(
    store: CaseStore,
    request_id: str,
    *,
    receipt: ProviderReceipt,
) -> AgentSendResult:
    """Search hit: bind provider ids without sending again."""
    return record_provider_success(store, request_id, receipt=receipt)


def resume_after_unfound_marker(
    store: CaseStore,
    request_id: str,
    transport: MailTransport,
    *,
    session: SlctlSession | None = None,
    mapping: IdentityMap | None = None,
) -> AgentSendResult:
    """Search miss: claim ``reconcile_required`` → ``sending`` and submit once.

    The claim and the provider call happen together so two concurrent
    reconcile workers cannot both resubmit for the same ``request_id``. A
    bare ``reconcile_required`` → ``sending`` transition with no attached
    submit would strand the row in ``sending`` forever: ``execute_outbound``
    treats ``sending`` as claimed and refuses to touch it (see
    ``CLAIMED_STATES``), so nothing would ever drive it back to
    ``sent`` / ``failed`` / ``reconcile_required``.

    For ``kind == send_mail``, pass ``session`` + ``mapping`` so INTERNAL
    prepare_send_transport reconstructs in-memory ``transport_to``. A recipient-fallback
    adapter (``GmailAdapter``) without a session fails closed rather than
    To: the external recipient.

    ``mapping`` also re-checks Identity Policy (ACTIVE lifecycle, send_mode,
    capabilities) before the provider call, same as ``execute_outbound``'s
    pending re-check. Without this, an Identity disabled/compromised while
    a ``reply_thread`` sat in ``reconcile_required`` would still get a
    native reply sent on resume: ``reply_thread`` kind never routes through
    ``_PreparedSendTransport``/``prepare_send_transport``, so it has no other gateway
    checkpoint between the original ambiguous attempt and this resume. The
    row is left in ``reconcile_required`` on denial (that transition is not
    in ``ALLOWED_TRANSITIONS``); an operator can reconcile or reopen it
    explicitly.
    """
    operation = store.get_operation(request_id)
    if operation is None:
        raise OperationNotFoundError(request_id)
    if mapping is not None:
        mapping.ensure_overlay(store)
        identity_key = (operation.identity or "").strip()
        if identity_key:
            resolved = resolve_identity(identity_key, mapping, require_usable=True)
            op = (
                OPERATION_SEND
                if operation.kind == "send_mail"
                else OPERATION_REPLY
            )
            decision = PolicyGateway(mapping).assert_identity_policy(op, resolved)
            if not decision.allowed:
                raise SendPolicyDenied(decision.reason, policy_code=decision.code)
            bound = mapping.transport_for(resolved, injected=_raw_transport(transport))
            if bound is not _raw_transport(transport):
                transport = bound
    transport = _bind_send_mail_transport(
        operation,
        transport,
        store=store,
        session=session,
        mapping=mapping,
        fail_closed=True,
    )
    claimed = store.claim_operation(
        request_id, from_state="reconcile_required", to_state="sending"
    )
    if claimed is None:
        current = store.get_operation(request_id)
        state = current.state if current else "unknown"
        raise RequestInFlightError(request_id, state)
    return _submit_claimed(store, claimed, transport)


def _identity_for_compare(raw: str | None, mapping: IdentityMap | None) -> str:
    """Name this request would store, without a usability check.

    A later-disabled identity must still replay. An unknown name stays
    raw so it cannot match a previously resolved name.
    """
    text = (raw or "").strip()
    if not text or mapping is None:
        return text
    try:
        return resolve_identity(text, mapping, require_usable=False).name
    except UnknownIdentityError:
        return text


def _thread_key(intent: SendMailIntent | ReplyThreadIntent) -> str | None:
    if isinstance(intent, SendMailIntent):
        return None
    text = (intent.source_thread_id or "").strip()
    return text or None


def _subject_key(intent: SendMailIntent | ReplyThreadIntent) -> str | None:
    if isinstance(intent, SendMailIntent):
        return intent.subject
    return None


def _case_matches(existing: Operation, intent: SendMailIntent | ReplyThreadIntent) -> bool:
    """Omitted ``case_id`` matches the case this ``request_id`` already owns.

    The stored id is filled in when the caller omits it, and that generated
    value is not a separate column. A supplied ``case_id`` must equal it.
    """
    provided = (intent.case_id or "").strip()
    if not provided:
        return True
    return provided == (existing.case_id or "")


def _recipient_matches(
    existing: Operation, intent: SendMailIntent | ReplyThreadIntent
) -> bool:
    if isinstance(intent, SendMailIntent):
        return (intent.recipient or "").strip() == (existing.recipient or "")
    # Reply recipient is taken from the case, not from the agent request.
    return _case_matches(existing, intent)


def _same_stored_intent(
    existing: Operation,
    intent: SendMailIntent | ReplyThreadIntent,
    *,
    identity: str,
) -> bool:
    kind = "send_mail" if isinstance(intent, SendMailIntent) else "reply_thread"
    if kind != existing.kind:
        return False
    if (intent.agent or "").strip() != (existing.agent or ""):
        return False
    incoming_identity = (identity or "").strip()
    if incoming_identity and incoming_identity != (existing.identity or ""):
        return False
    if not _recipient_matches(existing, intent):
        return False
    # Subject and body keep the whitespace that was stored. Do not strip.
    if _subject_key(intent) != existing.subject:
        return False
    if intent.body != existing.body:
        return False
    stored_thread = (existing.source_thread_id or "").strip() or None
    if _thread_key(intent) != stored_thread:
        return False
    return _case_matches(existing, intent)


def _replay_or_reject(
    existing: Operation,
    intent: SendMailIntent | ReplyThreadIntent,
    *,
    identity: str,
) -> Operation:
    """Return ``existing`` when the stored intent matches.

    Compares agent, kind, identity, recipient, subject, body, thread, and
    case against columns already on the operation. A mismatch raises
    ``RequestIdConflictError`` and does not echo the stored content.
    """
    if not _same_stored_intent(existing, intent, identity=identity):
        raise RequestIdConflictError(existing.request_id)
    if existing.state in CLAIMED_STATES:
        raise RequestInFlightError(existing.request_id, existing.state)
    if existing.state == "failed" and existing.error_code == "policy_denied":
        reason = "send policy denied"
        code = "deny"
        if existing.policy_decision:
            try:
                payload = json.loads(existing.policy_decision)
                reason = str(payload.get("reason") or reason)
                code = str(payload.get("code") or code)
            except json.JSONDecodeError:
                pass
        raise SendPolicyDenied(reason, policy_code=code)
    return existing


def _intent_for_content_compare(
    store: CaseStore,
    intent: SendMailIntent | ReplyThreadIntent,
) -> SendMailIntent | ReplyThreadIntent:
    """Map an opaque reply ref onto the stored provider thread id.

    A missing ref stays unresolved so the compare fails closed as a
    content conflict. This lookup does not read the mailbox.
    """
    if not isinstance(intent, ReplyThreadIntent):
        return intent
    ref = (intent.source_thread_id or "").strip()
    if not is_thread_ref(ref):
        return intent
    try:
        return _replay_thread_intent(store, intent, ref)
    except MailRefNotFoundError:
        return intent


def reject_if_request_conflicts(
    store: CaseStore,
    intent: SendMailIntent | ReplyThreadIntent,
    *,
    mapping: IdentityMap | None = None,
) -> None:
    """Reject a changed (agent, request_id) before MailTransport selection.

    An unknown identity is compared as raw text. A retry that renames an
    existing request therefore raises ``RequestIdConflictError`` instead of
    ``IdentityNotFoundError``. The error does not echo the stored content.
    """
    request_id = (intent.request_id or "").strip()
    if not request_id:
        return
    existing = store.get_operation(request_id)
    if existing is None:
        return
    if (existing.agent or "").strip() != (intent.agent or "").strip():
        raise RequestIdConflictError(existing.request_id)
    compared = _intent_for_content_compare(store, intent)
    if isinstance(compared, SendMailIntent):
        identity = _identity_for_compare(compared.identity, mapping)
    else:
        explicit = (compared.identity or "").strip()
        identity = _identity_for_compare(explicit, mapping) if explicit else ""
    if not _same_stored_intent(existing, compared, identity=identity):
        raise RequestIdConflictError(existing.request_id)


def _ensure_case_for_send(
    store: CaseStore,
    intent: SendMailIntent,
    *,
    identity: str,
    agent: str,
    identity_id: str | None = None,
) -> str:
    provided = (intent.case_id or "").strip()
    if provided:
        case = store.get(provided)
        if case is None:
            raise CaseNotFoundError(provided)
        if not case_is_usable(case):
            raise CaseNotUsableError(provided, case.status)
        store.upsert(provided, agent=agent, identity_id=identity_id)
        return provided
    case_id = new_case_id()
    store.upsert(
        case_id,
        identity=identity,
        identity_id=identity_id,
        recipient=intent.recipient,
        status="open",
        agent=agent,
    )
    return case_id


def _ensure_case_for_reply(
    store: CaseStore,
    intent: ReplyThreadIntent,
    *,
    identity: str,
    agent: str,
    source_thread_id: str,
    identity_id: str | None = None,
) -> tuple[str, str | None]:
    provided = (intent.case_id or "").strip()
    if provided:
        case = store.get(provided)
        if case is None:
            raise CaseNotFoundError(provided)
        if not case_is_usable(case):
            raise CaseNotUsableError(provided, case.status)
        store.upsert(
            provided,
            agent=agent,
            identity=identity,
            identity_id=identity_id,
            gmail_thread_id=source_thread_id,
        )
        return provided, case.recipient
    case_id = new_case_id()
    store.upsert(
        case_id,
        identity=identity,
        identity_id=identity_id,
        status="open",
        agent=agent,
        gmail_thread_id=source_thread_id,
    )
    return case_id, None


def _require_thread_identities(transport: MailTransport, thread_id: str) -> tuple[str, ...]:
    inspector = getattr(transport, "identities_for_thread", None)
    if not callable(inspector):
        raise IdentityConfigError(
            "reply_thread requires a mail transport that can inspect threads"
        )
    identities = tuple(inspector(thread_id))
    if not identities:
        raise GmailAdapterError("gmail thread not found")
    return identities


def _resolve_reply_identity(
    case: Case | None,
    explicit: str | None,
    mapping: IdentityMap | None,
    *,
    thread_identities: tuple[str, ...] = (),
) -> str:
    provided = (explicit or "").strip()
    bound = (case.identity or "").strip() if case is not None else ""
    thread_set = tuple(item for item in thread_identities if (item or "").strip())
    unique_thread = thread_set[0] if len(thread_set) == 1 else ""

    if provided:
        if bound:
            if _canonical_identity(provided, mapping) != _canonical_identity(bound, mapping):
                raise IdentityMismatchError(provided, bound)
        if unique_thread:
            if _canonical_identity(provided, mapping) != _canonical_identity(
                unique_thread, mapping
            ):
                raise IdentityMismatchError(provided, unique_thread)
        elif thread_set:
            provided_canon = _canonical_identity(provided, mapping)
            thread_canons = {_canonical_identity(item, mapping) for item in thread_set}
            if provided_canon not in thread_canons:
                raise IdentityMismatchError(provided, ",".join(thread_set))
        if mapping is not None:
            return resolve_identity(provided, mapping).name
        return provided

    if bound and unique_thread:
        if _canonical_identity(bound, mapping) != _canonical_identity(
            unique_thread, mapping
        ):
            raise IdentityMismatchError(bound, unique_thread)
    if bound:
        if mapping is not None:
            return resolve_identity(bound, mapping).name
        return bound
    if unique_thread:
        if mapping is not None:
            return resolve_identity(unique_thread, mapping).name
        return unique_thread
    if len(thread_set) > 1:
        raise IdentityConfigError(
            "reply_thread identity could not be inferred from the thread; "
            "pass identity explicitly"
        )
    raise ValueError(
        "reply_thread identity could not be inferred from the case or thread; "
        "pass identity explicitly"
    )


def _policy_json(decision: PolicyDecision) -> str:
    return json.dumps(decision.to_dict(), sort_keys=True)
