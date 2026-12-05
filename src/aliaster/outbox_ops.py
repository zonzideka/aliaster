"""Operator recovery for a crashed or ambiguous outbox row.

Nothing in this module sends mail except :func:`resubmit`, and that runs
only after the operator has already reconciled and the search missed.
A lease decides whether a claimed row may be treated as stuck. It never
retries a send by itself.

Audit rows reuse ``case_events``. The first line is ``request_id=<id>``
so a case with several operations can be told apart. Each send claim
bumps a monotonic attempt count derived from ``outbox_resubmit`` audits.
An unfound reconcile records that attempt. Resubmit accepts the miss
only for the current attempt, and only by consuming it in the same
``BEGIN IMMEDIATE`` transaction that claims ``sending``. The provider
call stays outside that lock. Reconcile reads state and attempt in one
snapshot, searches outside that lock, and inserts a miss only with a
conditional write that still sees that same finished attempt. A search
that overlaps ``sending`` is not a usable miss. Quota is not
consumed: resubmit re-checks identity policy without authorizing a new
grant.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aliaster.agent import AgentSendResult
from aliaster.cases import CaseStore, _now
from aliaster.exceptions import (
    IdentityConfigError,
    IdentityError,
    OperationNotFoundError,
    RequestInFlightError,
    SendPolicyDenied,
)
from aliaster.gateway import OPERATION_REPLY, OPERATION_SEND, PolicyGateway
from aliaster.identities import IdentityMap, resolve_identity
from aliaster.outbox import OPERATION_STATES, Operation
from aliaster.transaction import (
    _bind_send_mail_transport,
    _raw_transport,
    _submit_claimed,
    complete_from_reconcile,
)
from aliaster.transport import MailTransport, ProviderReceipt

DEFAULT_LEASE = timedelta(minutes=15)
MIN_LEASE = timedelta(seconds=60)

EVENT_RECOVER = "outbox_recover"
EVENT_RECONCILE_HIT = "outbox_reconcile_hit"
EVENT_RECONCILE_UNFOUND = "outbox_reconcile_unfound"
EVENT_RESUBMIT = "outbox_resubmit"
EVENT_ABANDON = "outbox_abandon"

_STALE_STATES = frozenset({"preparing", "sending"})
_DURATION = re.compile(r"^(\d+)([smh])$")
_EMAIL_RE = re.compile(r"[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}", re.IGNORECASE)
_FREE_TEXT_FIELDS = frozenset(
    {"subject", "error_code", "error_class", "policy_decision"}
)
_OPERATOR_FIELDS = (
    "request_id",
    "case_id",
    "kind",
    "state",
    "identity",
    "identity_id",
    "agent",
    "recipient",
    "mailbox",
    "mailbox_account",
    "source_thread_id",
    "subject",
    "outbound_message_id",
    "service_message_id",
    "service_thread_id",
    "provider_message_id",
    "provider_thread_id",
    "error_code",
    "error_class",
    "policy_decision",
    "created_at",
    "updated_at",
)


class OutboxRecoveryError(IdentityError):
    """Operator recovery was refused. The message has no mail body or route."""

    code = "outbox_recovery_rejected"

    def __init__(self, message: str, *, code: str = "outbox_recovery_rejected") -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class ReconcileOutcome:
    """Search result. ``found`` means the marker was completed, not resent."""

    found: bool
    operation: Operation
    result: AgentSendResult | None = None


def parse_older_than(text: str) -> timedelta:
    """Parse ``60s``, ``15m``, or ``1h``. Below 60 seconds is an error."""
    raw = (text or "").strip().lower()
    match = _DURATION.fullmatch(raw)
    if match is None:
        raise OutboxRecoveryError(
            "older-than must look like 60s, 15m, or 1h",
            code="outbox_lease_too_short",
        )
    amount = int(match.group(1))
    if amount > 1_000_000:
        raise OutboxRecoveryError(
            "older-than is too large",
            code="outbox_lease_too_short",
        )
    unit = match.group(2)
    seconds = amount if unit == "s" else amount * 60 if unit == "m" else amount * 3600
    delta = timedelta(seconds=seconds)
    _require_lease(delta)
    return delta


def operator_view(operation: Operation) -> dict[str, Any]:
    """Operator list/show payload. Omits the body and every reverse-alias field.

    Free-text fields such as ``subject`` can quote a reverse alias. Email
    addresses in those fields are replaced. ``recipient`` stays: it is the
    external recipient column, not free text.
    """
    data: dict[str, Any] = {}
    for key in _OPERATOR_FIELDS:
        value = getattr(operation, key)
        if value is None:
            continue
        if key in _FREE_TEXT_FIELDS and isinstance(value, str):
            value = _redact_free_text(value)
        data[key] = value
    return data


def select_operations(
    store: CaseStore,
    *,
    state: str | None = None,
    stale: bool = False,
    older_than: timedelta = DEFAULT_LEASE,
    now: datetime | None = None,
) -> list[Operation]:
    """Operator listing. ``stale`` keeps only lease-expired preparing/sending rows."""
    chosen = _filter_state(state)
    rows = store.list_operations()
    if chosen is not None:
        rows = [row for row in rows if row.state == chosen]
    if stale:
        stale_ids = {
            item.request_id
            for item in stale_operations(store, older_than=older_than, now=now)
        }
        rows = [row for row in rows if row.request_id in stale_ids]
    return rows


def stale_operations(
    store: CaseStore,
    *,
    older_than: timedelta = DEFAULT_LEASE,
    now: datetime | None = None,
) -> list[Operation]:
    """``preparing`` / ``sending`` rows whose lease has elapsed. No side effects."""
    _require_lease(older_than)
    moment = _as_utc(now)
    stale: list[Operation] = []
    for operation in store.list_operations():
        if operation.state not in _STALE_STATES:
            continue
        if _lease_elapsed(operation, older_than, moment):
            stale.append(operation)
    return stale


def recover_stale(
    store: CaseStore,
    request_id: str,
    *,
    actor: str,
    reason: str,
    older_than: timedelta = DEFAULT_LEASE,
    now: datetime | None = None,
) -> Operation:
    """Judge a claimed row stuck. ``preparing`` fails; ``sending`` needs reconcile.

    The provider is not called. ``preparing`` has not reached a submit, so
    failing it cannot duplicate a message. ``sending`` may already have
    been accepted, so it stops in ``reconcile_required`` for a search.
    """
    _require_lease(older_than)
    principal = _require_text(actor, "actor")
    why = _require_text(reason, "reason")
    moment = _as_utc(now)
    ident = _require_text(request_id, "request_id")
    with store.transaction():
        operation = _require_operation(store, ident)
        if operation.state == "preparing":
            target = "failed"
            error_code = "stale_preparing"
        elif operation.state == "sending":
            target = "reconcile_required"
            error_code = "stale_sending"
        else:
            raise OutboxRecoveryError(
                f"recover only accepts preparing or sending (state={operation.state})",
                code="outbox_state",
            )
        if not _lease_elapsed(operation, older_than, moment):
            raise OutboxRecoveryError(
                "outbox lease has not elapsed",
                code="outbox_lease_active",
            )
        updated = store.transition_operation(
            ident,
            target,
            error_code=error_code,
            error_class="OutboxRecovery",
        )
        store.record_event(
            updated.case_id,
            event_type=EVENT_RECOVER,
            agent=principal,
            from_status=operation.state,
            to_status=target,
            reason=_audit_reason(ident, why),
        )
        return updated


def reconcile(
    store: CaseStore,
    request_id: str,
    transport: MailTransport,
    *,
    actor: str,
) -> ReconcileOutcome:
    """Search the stored Message-ID. A hit completes; a miss only reports.

    The transport's send/reply methods are not called. A miss leaves the
    row in ``reconcile_required`` and writes the audit a later resubmit
    requires. The row must already be ``reconcile_required``; a live
    ``sending`` claim is recovered first so this search cannot race it
    without an operator decision.

    State and attempt are one snapshot taken before the search. The search
    stays outside the database lock. A miss is inserted by one conditional
    write: the row is still ``reconcile_required`` and the attempt is still
    the one that had already finished when the search started. A miss
    observed while ``sending`` is not recorded and cannot authorize resubmit.
    """
    principal = _require_text(actor, "actor")
    ident = _require_text(request_id, "request_id")
    operation, attempt = _snapshot_finished_attempt(store, ident)
    receipt = _search_outbound_marker(transport, operation.outbound_message_id)
    with store.transaction():
        if receipt is None:
            if not _insert_unfound_if_finished(
                store, operation, attempt, actor=principal
            ):
                raise _stale_reconcile()
            current = _require_operation(store, ident)
            return ReconcileOutcome(found=False, operation=current, result=None)
        if not _finished_attempt_holds(store, ident, attempt):
            raise _stale_reconcile()
        result = complete_from_reconcile(store, ident, receipt=receipt)
        store.record_event(
            operation.case_id,
            event_type=EVENT_RECONCILE_HIT,
            agent=principal,
            from_status="reconcile_required",
            to_status="sent",
            reason=_audit_reason(ident, "marker found"),
        )
        updated = _require_operation(store, ident)
        return ReconcileOutcome(found=True, operation=updated, result=result)


def resubmit_preconditions(
    store: CaseStore,
    request_id: str,
    *,
    mapping: IdentityMap | None,
    actor: str,
) -> Operation:
    """Refuse resubmit before any provider session or transport is opened."""
    principal = _require_text(actor, "actor")
    ident = _require_text(request_id, "request_id")
    if mapping is None:
        raise IdentityConfigError("resubmit requires an identities mapping")
    operation = _require_operation(store, ident)
    if operation.state != "reconcile_required":
        raise OutboxRecoveryError(
            f"resubmit only accepts reconcile_required (state={operation.state})",
            code="outbox_state",
        )
    if not _has_matching_unfound(store, operation):
        raise OutboxRecoveryError(
            "resubmit requires a prior reconcile that did not find the outbound marker",
            code="outbox_reconcile_required",
        )
    _assert_identity_usable(operation, mapping, store)
    _assert_template_gate_open(mapping, store, principal)
    return operation


def resubmit(
    store: CaseStore,
    request_id: str,
    transport: MailTransport,
    *,
    session: Any = None,
    mapping: IdentityMap | None = None,
    actor: str,
    reason: str,
) -> AgentSendResult:
    """Send once, only after an unfound reconcile for this exact attempt.

    The miss check, the consumption audit, and the ``sending`` claim commit
    together. The provider call happens only after that commit, so a second
    caller cannot reuse the same miss once this attempt has been taken,
    including when the provider result is ambiguous and the row returns to
    ``reconcile_required``. Identity policy is re-checked before the claim
    and does not consume daily quota. A disabled identity or a closed
    template gate raises before the claim, so the row stays put.
    """
    why = _require_text(reason, "reason")
    operation = resubmit_preconditions(
        store, request_id, mapping=mapping, actor=actor
    )
    bound = _bind_resubmit_transport(
        operation,
        transport,
        session=session,
        mapping=mapping,
        store=store,
    )
    claimed = _consume_miss_and_claim(
        store,
        operation.request_id,
        actor=_require_text(actor, "actor"),
        reason=why,
        mapping=mapping,
    )
    return _submit_claimed(store, claimed, bound)


def abandon(
    store: CaseStore,
    request_id: str,
    *,
    actor: str,
    reason: str,
) -> Operation:
    """``reconcile_required`` → ``failed``. Does not search and does not send."""
    principal = _require_text(actor, "actor")
    why = _require_text(reason, "reason")
    ident = _require_text(request_id, "request_id")
    with store.transaction():
        operation = _require_operation(store, ident)
        if operation.state != "reconcile_required":
            raise OutboxRecoveryError(
                f"abandon only accepts reconcile_required (state={operation.state})",
                code="outbox_state",
            )
        updated = store.transition_operation(
            ident,
            "failed",
            error_code="operator_abandoned",
            error_class="OutboxRecovery",
        )
        store.record_event(
            updated.case_id,
            event_type=EVENT_ABANDON,
            agent=principal,
            from_status="reconcile_required",
            to_status="failed",
            reason=_audit_reason(ident, why),
        )
        return updated


def _require_lease(older_than: timedelta) -> None:
    if not isinstance(older_than, timedelta) or older_than < MIN_LEASE:
        raise OutboxRecoveryError(
            "older-than must be at least 60 seconds",
            code="outbox_lease_too_short",
        )


def _require_text(value: str, what: str) -> str:
    text = (value or "").strip()
    if not text:
        raise OutboxRecoveryError(f"{what} is required", code="outbox_state")
    if "\n" in text or "\r" in text:
        raise OutboxRecoveryError(
            f"{what} must not contain a newline",
            code="outbox_state",
        )
    return text


def _require_operation(store: CaseStore, request_id: str) -> Operation:
    operation = store.get_operation(request_id)
    if operation is None:
        raise OperationNotFoundError(request_id)
    return operation


def _as_utc(moment: datetime | None) -> datetime:
    current = moment or datetime.now(timezone.utc)
    if current.tzinfo is None:
        return current.replace(tzinfo=timezone.utc)
    return current.astimezone(timezone.utc)


def _parse_timestamp(value: str | None) -> datetime | None:
    text = (value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _lease_elapsed(operation: Operation, older_than: timedelta, now: datetime) -> bool:
    stamped = _parse_timestamp(operation.updated_at)
    if stamped is None:
        return False
    return now - stamped >= older_than


def _audit_reason(request_id: str, reason: str) -> str:
    return f"request_id={request_id}\n{reason}"


def _snapshot_finished_attempt(
    store: CaseStore, request_id: str
) -> tuple[Operation, int]:
    """Read state and attempt together. The lock is not held after return.

    ``reconcile_required`` is the proof that this attempt has finished.
    A later search may use only this pair.
    """
    with store.transaction():
        operation = _require_operation(store, request_id)
        if operation.state != "reconcile_required":
            raise OutboxRecoveryError(
                f"reconcile only accepts reconcile_required (state={operation.state})",
                code="outbox_state",
            )
        return operation, _attempt_version(store, operation)


def _stale_reconcile() -> OutboxRecoveryError:
    return OutboxRecoveryError(
        "reconcile search is stale; the send attempt changed",
        code="outbox_attempt_changed",
    )


def _attempt_predicate_sql() -> str:
    """State is still ``reconcile_required`` and the attempt count is unchanged."""
    return """
        op.request_id = ?
        AND op.state = 'reconcile_required'
        AND (
            SELECT COUNT(*)
            FROM case_events AS ev
            WHERE ev.case_id = op.case_id
              AND ev.event_type = ?
              AND CASE
                    WHEN instr(COALESCE(ev.reason, ''), char(10)) = 0
                    THEN COALESCE(ev.reason, '')
                    ELSE substr(ev.reason, 1, instr(ev.reason, char(10)) - 1)
                  END = ?
        ) = ?
    """


def _attempt_predicate_params(request_id: str, attempt: int) -> tuple[Any, ...]:
    return (request_id, EVENT_RESUBMIT, f"request_id={request_id}", attempt)


def _insert_unfound_if_finished(
    store: CaseStore,
    operation: Operation,
    attempt: int,
    *,
    actor: str,
) -> bool:
    """Insert the miss only while the finished attempt is still current.

    One statement checks the state, the attempt count, and writes the audit.
    Zero rows means a send is in progress or a newer attempt already exists.
    """
    reason = _unfound_reason(operation, attempt)
    cursor = store._conn.execute(
        f"""
        INSERT INTO case_events (
            case_id, event_type, from_status, to_status, agent, reason, created_at
        )
        SELECT op.case_id, ?, 'reconcile_required', 'reconcile_required', ?, ?, ?
        FROM operations AS op
        WHERE {_attempt_predicate_sql()}
        """,
        (
            EVENT_RECONCILE_UNFOUND,
            actor,
            reason,
            _now(),
            *_attempt_predicate_params(operation.request_id, attempt),
        ),
    )
    return cursor.rowcount == 1


def _finished_attempt_holds(store: CaseStore, request_id: str, attempt: int) -> bool:
    """Conditional update: the pre-search attempt is still finished."""
    cursor = store._conn.execute(
        f"""
        UPDATE operations AS op
        SET state = 'reconcile_required'
        WHERE {_attempt_predicate_sql()}
        """,
        _attempt_predicate_params(request_id, attempt),
    )
    return cursor.rowcount == 1


def _attempt_version(store: CaseStore, operation: Operation) -> int:
    """Monotonic send-attempt count for this ``request_id``.

    Each committed resubmit audit counts as one attempt. The value does
    not use ``updated_at``, which only has second resolution.
    """
    request_line = f"request_id={operation.request_id}"
    version = 0
    for event in store.list_events(operation.case_id):
        if event.event_type != EVENT_RESUBMIT:
            continue
        if (event.reason or "").split("\n", 1)[0] == request_line:
            version += 1
    return version


def _unfound_reason(operation: Operation, attempt: int) -> str:
    return (
        f"request_id={operation.request_id}\n"
        f"attempt={attempt}\n"
        "marker not found"
    )


def _has_matching_unfound(store: CaseStore, operation: Operation) -> bool:
    request_line = f"request_id={operation.request_id}"
    attempt_line = f"attempt={_attempt_version(store, operation)}"
    for event in store.list_events(operation.case_id):
        if event.event_type != EVENT_RECONCILE_UNFOUND:
            continue
        lines = (event.reason or "").split("\n")
        if len(lines) >= 2 and lines[0] == request_line and lines[1] == attempt_line:
            return True
    return False


def _redact_free_text(value: str) -> str:
    """Drop email addresses embedded in operator free text."""
    return _EMAIL_RE.sub("[redacted]", value)


def _assert_resubmit_policy(operation: Operation, mapping: IdentityMap) -> None:
    identity_key = (operation.identity or "").strip()
    resolved = resolve_identity(identity_key, mapping, require_usable=True)
    kind = OPERATION_SEND if operation.kind == "send_mail" else OPERATION_REPLY
    decision = PolicyGateway(mapping).assert_identity_policy(kind, resolved)
    if not decision.allowed:
        raise SendPolicyDenied(decision.reason, policy_code=decision.code)


def _bind_resubmit_transport(
    operation: Operation,
    transport: MailTransport,
    *,
    session: Any,
    mapping: IdentityMap | None,
    store: CaseStore,
) -> MailTransport:
    """Bind policy transport before the claim transaction. Does not send."""
    if mapping is not None:
        identity_key = (operation.identity or "").strip()
        if identity_key:
            resolved = resolve_identity(identity_key, mapping, require_usable=True)
            bound = mapping.transport_for(resolved, injected=_raw_transport(transport))
            if bound is not _raw_transport(transport):
                transport = bound
    return _bind_send_mail_transport(
        operation,
        transport,
        store=store,
        session=session,
        mapping=mapping,
        fail_closed=True,
    )


def _consume_miss_and_claim(
    store: CaseStore,
    request_id: str,
    *,
    actor: str,
    reason: str,
    mapping: IdentityMap | None,
) -> Operation:
    """Consume the current miss and claim ``sending`` in one transaction."""
    if mapping is None:
        raise IdentityConfigError("resubmit requires an identities mapping")
    with store.transaction():
        operation = _require_operation(store, request_id)
        if operation.state != "reconcile_required":
            raise OutboxRecoveryError(
                f"resubmit only accepts reconcile_required (state={operation.state})",
                code="outbox_state",
            )
        if not _has_matching_unfound(store, operation):
            raise OutboxRecoveryError(
                "resubmit requires a prior reconcile that did not find the outbound marker",
                code="outbox_reconcile_required",
            )
        _assert_identity_usable(operation, mapping, store)
        _assert_resubmit_policy(operation, mapping)
        store.record_event(
            operation.case_id,
            event_type=EVENT_RESUBMIT,
            agent=actor,
            from_status="reconcile_required",
            to_status="sending",
            reason=_audit_reason(request_id, reason),
        )
        claimed = store.claim_operation(
            request_id, from_state="reconcile_required", to_state="sending"
        )
        if claimed is None:
            current = store.get_operation(request_id)
            state = current.state if current else "unknown"
            raise RequestInFlightError(request_id, state)
        return claimed


def _assert_identity_usable(
    operation: Operation,
    mapping: IdentityMap,
    store: CaseStore,
) -> None:
    mapping.ensure_overlay(store)
    identity_key = (operation.identity or "").strip()
    if not identity_key:
        raise OutboxRecoveryError(
            "resubmit requires an identity on the operation",
            code="outbox_state",
        )
    resolve_identity(identity_key, mapping, require_usable=True)
    _assert_resubmit_policy(operation, mapping)


def _assert_template_gate_open(
    mapping: IdentityMap,
    store: CaseStore,
    actor: str,
) -> None:
    from aliaster.runtime_config import template_workspace

    workspace = template_workspace(mapping.path)
    if workspace is None:
        return
    from aliaster.template.runtime_gate import TemplateRuntimeGate

    fingerprint = hashlib.sha256(mapping.path.read_bytes()).hexdigest()
    TemplateRuntimeGate(
        workspace,
        mapping=mapping,
        store=store,
        agent=actor,
        dotenv_path=workspace / ".env",
        loaded_config_fingerprint=fingerprint,
    )


def _search_outbound_marker(transport: MailTransport, marker: str) -> ProviderReceipt | None:
    text = (marker or "").strip()
    if not text:
        raise OutboxRecoveryError(
            "operation has no outbound marker",
            code="outbox_state",
        )
    finder = getattr(transport, "find_by_rfc_message_id", None)
    if callable(finder):
        found = finder(text)
    else:
        reconciler = getattr(transport, "reconcile", None)
        if not callable(reconciler):
            raise OutboxRecoveryError(
                "transport cannot search the outbound marker",
                code="outbox_state",
            )
        found = reconciler(text)
    if found is None:
        return None
    if isinstance(found, ProviderReceipt):
        return found
    convert = getattr(found, "to_provider_receipt", None)
    if callable(convert):
        receipt = convert()
        if isinstance(receipt, ProviderReceipt):
            return receipt
    raise OutboxRecoveryError(
        "reconcile search returned an unexpected receipt",
        code="outbox_state",
    )


def _filter_state(state: str | None) -> str | None:
    text = (state or "").strip()
    if not text:
        return None
    if text not in OPERATION_STATES:
        raise OutboxRecoveryError(
            f"unknown outbox state {text!r}",
            code="outbox_state",
        )
    return text
