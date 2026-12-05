"""Operator outbox recovery: lease, reconcile, resubmit, and redaction."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aliaster.cases import CaseStore
from aliaster.doctor import (
    PROFILE_GROKBOT,
    STATUS_WARN,
    run_doctor,
)
from aliaster.exceptions import (
    IdentityConfigError,
    IdentityUnusableError,
    ReconcileRequiredError,
)
from aliaster.identities import load_identities
from aliaster.outbox import outbound_rfc822_message_id, validate_transition
from aliaster.outbox_ops import (
    DEFAULT_LEASE,
    EVENT_ABANDON,
    EVENT_RECONCILE_HIT,
    EVENT_RECONCILE_UNFOUND,
    EVENT_RECOVER,
    EVENT_RESUBMIT,
    MIN_LEASE,
    OutboxRecoveryError,
    abandon,
    operator_view,
    parse_older_than,
    reconcile,
    recover_stale,
    resubmit,
    select_operations,
    stale_operations,
)
from aliaster.slctl.cli import app
from aliaster.transport import ProviderReceipt

YAML = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - REPLY
      - SEND
  allowlist:
    domains:
      - cursor.com
  daily_quota:
    default: 100
"""

DISABLED_YAML = YAML.replace(
    "    alias: x@example.edu\n",
    "    alias: x@example.edu\n    state: DISABLED\n",
    1,
)

HEALTHY = """
identities:
  cursor:
    alias: cursor@example.com
    mailbox: personal
    send_mode: allow
mailboxes:
  personal:
    provider: gmail
    account: primary
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY, SEND]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 20
"""

SECRET_BODY = "SECRET-BODY-VALUE"
REVERSE_ALIAS = "reply+secret@slmails.com"
_runner = CliRunner()


class _FakeTransport:
    def __init__(self) -> None:
        self.driver = "gmail"
        self.sends: list[str] = []
        self.replies: list[str] = []
        self.ambiguous = False
        self.found: ProviderReceipt | None = None
        self._lock = threading.Lock()

    def send(self, operation):  # noqa: ANN001
        raise AssertionError("recover/reconcile/resubmit must not call send")

    def reply(self, operation):  # noqa: ANN001
        with self._lock:
            self.replies.append(operation.request_id)
        if self.ambiguous:
            from aliaster.exceptions import AmbiguousProviderResult

            raise AmbiguousProviderResult("provider result unknown")
        return ProviderReceipt(message_id="gmail-msg-1", thread_id="gmail-thread-1")

    def find_by_rfc_message_id(self, message_id: str) -> ProviderReceipt | None:
        assert message_id
        return self.found


@pytest.fixture(autouse=True)
def _isolate_outbox_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALIASTER_TEMPLATE_WORKSPACE", raising=False)
    monkeypatch.delenv("ALIASTER_GMAIL_FAKE", raising=False)
    monkeypatch.delenv("ALIASTER_CASES", raising=False)
    monkeypatch.delenv("ALIASTER_CONFIG", raising=False)
    monkeypatch.delenv("ALIASTER_AGENT", raising=False)


def _mapping(tmp_path: Path, text: str = YAML):
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return load_identities(path)


def _backdate(store: CaseStore, request_id: str, *, minutes_ago: int) -> None:
    stamp = (
        datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    ).replace(microsecond=0).isoformat()
    store._conn.execute(
        "UPDATE operations SET updated_at = ?, created_at = ? WHERE request_id = ?",
        (stamp, stamp, request_id),
    )
    store._conn.commit()


def _seed(
    store: CaseStore,
    request_id: str,
    *,
    state: str,
    kind: str = "reply_thread",
    identity: str = "cursor",
    minutes_ago: int | None = None,
    subject: str = "hello",
    error_code: str | None = None,
    error_class: str | None = None,
    policy_decision: str | None = None,
) -> str:
    case_id = f"case-{request_id}"
    store.upsert(
        case_id,
        identity=identity,
        recipient="support@cursor.com",
        status="open",
        agent="grok-bot",
        reverse_alias=REVERSE_ALIAS,
    )
    store.insert_operation(
        request_id=request_id,
        case_id=case_id,
        kind=kind,
        state=state,
        agent="grok-bot",
        identity=identity,
        mailbox="personal-gmail",
        mailbox_account="personal-primary",
        recipient="support@cursor.com",
        source_thread_id="thread-1",
        subject=subject,
        body=SECRET_BODY,
        outbound_message_id=outbound_rfc822_message_id(request_id),
        error_code=error_code,
        error_class=error_class,
        policy_decision=policy_decision,
    )
    if minutes_ago is not None:
        _backdate(store, request_id, minutes_ago=minutes_ago)
    return case_id


def _event_types(store: CaseStore, case_id: str) -> list[str]:
    return [item.event_type for item in store.list_events(case_id)]


def test_reconcile_required_can_fail() -> None:
    validate_transition("reconcile_required", "failed")


def test_parse_older_than_floor() -> None:
    assert parse_older_than("60s") == MIN_LEASE
    assert parse_older_than("1m") == MIN_LEASE
    assert parse_older_than("15m") == DEFAULT_LEASE
    assert parse_older_than("15M") == DEFAULT_LEASE
    assert parse_older_than("1h") == timedelta(hours=1)
    for text in ("59s", "30s", "15", "15min", ""):
        with pytest.raises(OutboxRecoveryError) as caught:
            parse_older_than(text)
        assert caught.value.code == "outbox_lease_too_short"
    with pytest.raises(OutboxRecoveryError) as huge:
        parse_older_than("1000001s")
    assert huge.value.code == "outbox_lease_too_short"


def test_recover_preparing_and_sending(tmp_path: Path) -> None:
    transport = _FakeTransport()
    with CaseStore(tmp_path / "cases.db") as store:
        preparing_case = _seed(
            store, "req-preparing", state="preparing", minutes_ago=20
        )
        sending_case = _seed(
            store, "req-sending", state="sending", minutes_ago=20
        )
        failed = recover_stale(
            store, "req-preparing", actor="ops", reason="worker died before submit"
        )
        parked = recover_stale(
            store, "req-sending", actor="ops", reason="worker died during submit"
        )
        assert failed.state == "failed"
        assert failed.error_code == "stale_preparing"
        assert parked.state == "reconcile_required"
        assert parked.error_code == "stale_sending"
        assert transport.sends == []
        assert transport.replies == []
        assert _event_types(store, preparing_case) == [EVENT_RECOVER]
        assert _event_types(store, sending_case) == [EVENT_RECOVER]
        reason = store.list_events(preparing_case)[0].reason or ""
        assert reason.startswith("request_id=req-preparing\n")
        assert SECRET_BODY not in reason
        assert REVERSE_ALIAS not in reason


def test_lease_not_elapsed_rejects_recover(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        _seed(store, "req-young", state="preparing")
        with pytest.raises(OutboxRecoveryError) as caught:
            recover_stale(store, "req-young", actor="ops", reason="too soon")
        assert caught.value.code == "outbox_lease_active"
        assert store.get_operation("req-young").state == "preparing"
        assert store.list_events("case-req-young") == []
        with pytest.raises(OutboxRecoveryError) as short:
            recover_stale(
                store,
                "req-young",
                actor="ops",
                reason="too short",
                older_than=timedelta(seconds=30),
            )
        assert short.value.code == "outbox_lease_too_short"
        assert store.get_operation("req-young").state == "preparing"


def test_stale_listing_ignores_fresh_and_other_states(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        _seed(store, "req-old", state="sending", minutes_ago=16)
        _seed(store, "req-fresh", state="preparing")
        _seed(store, "req-parked", state="reconcile_required", minutes_ago=60)
        _seed(store, "req-blank", state="preparing")
        store._conn.execute(
            "UPDATE operations SET updated_at = '' WHERE request_id = ?",
            ("req-blank",),
        )
        store._conn.commit()
        found = {item.request_id for item in stale_operations(store)}
        assert found == {"req-old"}
        with pytest.raises(OutboxRecoveryError) as caught:
            stale_operations(store, older_than=timedelta(seconds=59))
        assert caught.value.code == "outbox_lease_too_short"
        listed = select_operations(store, stale=True)
        assert [item.request_id for item in listed] == ["req-old"]


def test_recover_rejects_other_states(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        _seed(store, "req-pending", state="pending", minutes_ago=30)
        with pytest.raises(OutboxRecoveryError) as caught:
            recover_stale(store, "req-pending", actor="ops", reason="not claimed")
        assert caught.value.code == "outbox_state"
        assert store.get_operation("req-pending").state == "pending"


def test_operator_view_omits_body_and_reverse_alias(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        _seed(store, "req-view", state="sending", minutes_ago=20)
        view = operator_view(store.get_operation("req-view"))
    blob = json.dumps(view)
    assert "body" not in view
    assert "transport_to" not in view
    assert "reverse_alias" not in view
    assert SECRET_BODY not in blob
    assert REVERSE_ALIAS not in blob
    assert "slmails.com" not in blob
    assert view["subject"] == "hello"
    assert view["request_id"] == "req-view"


def test_operator_view_strips_addresses_from_free_text(tmp_path: Path) -> None:
    subject = "Re: reply+x@slmails.com and user@aliases.example"
    with CaseStore(tmp_path / "cases.db") as store:
        _seed(
            store,
            "req-subject",
            state="reconcile_required",
            subject=subject,
            error_code="quoted reply+x@slmails.com",
            error_class="Mailbox ops@simplelogin.co",
            policy_decision="cc user@aliases.example",
        )
        operation = store.get_operation("req-subject")
        view = operator_view(operation)
    blob = json.dumps(view)
    assert view["subject"] == "Re: [redacted] and [redacted]"
    assert view["error_code"] == "quoted [redacted]"
    assert view["error_class"] == "Mailbox [redacted]"
    assert view["policy_decision"] == "cc [redacted]"
    assert view["recipient"] == "support@cursor.com"
    assert view["outbound_message_id"] == operation.outbound_message_id
    assert "reply+x@slmails.com" not in blob
    assert "reply+" not in blob
    assert "slmails.com" not in blob
    assert "simplelogin.co" not in blob
    assert "aliases.example" not in blob
    assert "user@aliases.example" not in blob
    assert SECRET_BODY not in blob
    assert REVERSE_ALIAS not in blob
    assert "@aliaster.invalid" in view["outbound_message_id"]


def test_reconcile_hit_does_not_resend(tmp_path: Path) -> None:
    transport = _FakeTransport()
    transport.found = ProviderReceipt(message_id="gmail-msg-9", thread_id="gmail-thread-9")
    with CaseStore(tmp_path / "cases.db") as store:
        case_id = _seed(store, "req-hit", state="reconcile_required")
        outcome = reconcile(store, "req-hit", transport, actor="ops")
        assert outcome.found is True
        assert outcome.operation.state == "sent"
        assert outcome.result is not None
        assert outcome.result.case_id == case_id
        assert transport.replies == []
        assert transport.sends == []
        assert _event_types(store, case_id) == [EVENT_RECONCILE_HIT]
        with pytest.raises(OutboxRecoveryError):
            resubmit(
                store,
                "req-hit",
                transport,
                mapping=_mapping(tmp_path),
                actor="ops",
                reason="should not send",
            )
        assert transport.replies == []


def test_resubmit_requires_prior_unfound_reconcile(tmp_path: Path) -> None:
    transport = _FakeTransport()
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        case_id = _seed(store, "req-miss", state="reconcile_required")
        with pytest.raises(OutboxRecoveryError) as early:
            resubmit(
                store,
                "req-miss",
                transport,
                mapping=mapping,
                actor="ops",
                reason="no search yet",
            )
        assert early.value.code == "outbox_reconcile_required"
        assert transport.replies == []
        assert store.get_operation("req-miss").state == "reconcile_required"
        assert EVENT_RESUBMIT not in _event_types(store, case_id)

        missed = reconcile(store, "req-miss", transport, actor="ops")
        assert missed.found is False
        assert missed.operation.state == "reconcile_required"
        assert _event_types(store, case_id) == [EVENT_RECONCILE_UNFOUND]
        assert store.consume_agent_quota("grok-bot", "2026-11-03", 10) is True
        used = store.agent_quota_used("grok-bot", "2026-11-03")
        result = resubmit(
            store,
            "req-miss",
            transport,
            mapping=mapping,
            actor="ops",
            reason="search missed",
        )
        assert result.case_id == case_id
        assert transport.replies == ["req-miss"]
        assert store.get_operation("req-miss").state == "sent"
        assert store.agent_quota_used("grok-bot", "2026-11-03") == used
        assert EVENT_RESUBMIT in _event_types(store, case_id)
        for event in store.list_events(case_id):
            assert SECRET_BODY not in (event.reason or "")
            assert REVERSE_ALIAS not in (event.reason or "")

        with pytest.raises(OutboxRecoveryError):
            resubmit(
                store,
                "req-miss",
                transport,
                mapping=mapping,
                actor="ops",
                reason="already sent",
            )
        assert transport.replies == ["req-miss"]


def test_old_unfound_marker_cannot_authorize_another_resubmit(tmp_path: Path) -> None:
    transport = _FakeTransport()
    transport.ambiguous = True
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        _seed(store, "req-again", state="reconcile_required")
        assert reconcile(store, "req-again", transport, actor="ops").found is False
        with pytest.raises(ReconcileRequiredError):
            resubmit(
                store,
                "req-again",
                transport,
                mapping=mapping,
                actor="ops",
                reason="first try was ambiguous",
            )
        assert transport.replies == ["req-again"]
        assert store.get_operation("req-again").state == "reconcile_required"
        with pytest.raises(OutboxRecoveryError) as caught:
            resubmit(
                store,
                "req-again",
                transport,
                mapping=mapping,
                actor="ops",
                reason="old miss is stale",
            )
        assert caught.value.code == "outbox_reconcile_required"
        assert transport.replies == ["req-again"]
        transport.ambiguous = False
        assert reconcile(store, "req-again", transport, actor="ops").found is False
        resubmit(
            store,
            "req-again",
            transport,
            mapping=mapping,
            actor="ops",
            reason="fresh miss",
        )
        assert transport.replies == ["req-again", "req-again"]
        assert store.get_operation("req-again").state == "sent"


def test_disabled_identity_rejects_resubmit(tmp_path: Path) -> None:
    transport = _FakeTransport()
    mapping = _mapping(tmp_path, DISABLED_YAML)
    with CaseStore(tmp_path / "cases.db") as store:
        case_id = _seed(store, "req-disabled", state="reconcile_required")
        assert reconcile(store, "req-disabled", transport, actor="ops").found is False
        with pytest.raises(IdentityUnusableError):
            resubmit(
                store,
                "req-disabled",
                transport,
                mapping=mapping,
                actor="ops",
                reason="identity disabled",
            )
        assert transport.replies == []
        assert store.get_operation("req-disabled").state == "reconcile_required"
        assert EVENT_RESUBMIT not in _event_types(store, case_id)


def test_concurrent_resubmit_sends_once(tmp_path: Path) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML, encoding="utf-8")
    db = tmp_path / "cases.db"
    transport = _FakeTransport()
    with CaseStore(db) as store:
        _seed(store, "req-race", state="reconcile_required")
        assert reconcile(store, "req-race", transport, actor="ops").found is False

    start = threading.Barrier(2)
    results: list[object] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker() -> None:
        mapping = load_identities(path)
        with CaseStore(db) as store:
            start.wait(timeout=10)
            try:
                result = resubmit(
                    store,
                    "req-race",
                    transport,
                    mapping=mapping,
                    actor="ops",
                    reason="concurrent",
                )
            except BaseException as exc:  # noqa: BLE001
                with lock:
                    errors.append(exc)
            else:
                with lock:
                    results.append(result)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert all(not thread.is_alive() for thread in threads)
    assert transport.replies == ["req-race"]
    assert len(results) == 1
    assert len(errors) == 1
    with CaseStore(db) as store:
        assert store.get_operation("req-race").state == "sent"


def test_peer_cannot_resend_after_ambiguous_resubmit_returns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A and B both observe the same miss, then A finishes ambiguously.

    B is released only after A is back in ``reconcile_required``. The wait
    sits before the claim transaction: waiting inside it would hold the
    SQLite writer lock.
    """
    import aliaster.outbox_ops as outbox_ops

    path = tmp_path / "identities.yaml"
    path.write_text(YAML, encoding="utf-8")
    db = tmp_path / "cases.db"
    transport = _FakeTransport()
    transport.ambiguous = True
    with CaseStore(db) as store:
        case_id = _seed(store, "req-ab", state="reconcile_required")
        assert reconcile(store, "req-ab", transport, actor="ops").found is False

    seen = threading.Barrier(2)
    a_done = threading.Event()
    real_preconditions = outbox_ops.resubmit_preconditions
    real_bind = outbox_ops._bind_resubmit_transport

    def gated_preconditions(store, request_id, *, mapping, actor):  # noqa: ANN001
        operation = real_preconditions(
            store, request_id, mapping=mapping, actor=actor
        )
        seen.wait(timeout=10)
        return operation

    def gated_bind(operation, transport, *, session, mapping, store):  # noqa: ANN001
        if threading.current_thread().name == "resubmit-b":
            assert a_done.wait(timeout=10)
        return real_bind(
            operation,
            transport,
            session=session,
            mapping=mapping,
            store=store,
        )

    monkeypatch.setattr(outbox_ops, "resubmit_preconditions", gated_preconditions)
    monkeypatch.setattr(outbox_ops, "_bind_resubmit_transport", gated_bind)

    errors: dict[str, BaseException] = {}
    lock = threading.Lock()

    def worker(name: str) -> None:
        mapping = load_identities(path)
        with CaseStore(db) as store:
            try:
                resubmit(
                    store,
                    "req-ab",
                    transport,
                    mapping=mapping,
                    actor="ops",
                    reason=name,
                )
            except BaseException as exc:  # noqa: BLE001
                with lock:
                    errors[name] = exc
            finally:
                if name == "resubmit-a":
                    a_done.set()

    threads = [
        threading.Thread(target=worker, name=name, args=(name,))
        for name in ("resubmit-a", "resubmit-b")
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert all(not thread.is_alive() for thread in threads)
    assert isinstance(errors["resubmit-a"], ReconcileRequiredError)
    assert isinstance(errors["resubmit-b"], OutboxRecoveryError)
    assert errors["resubmit-b"].code == "outbox_reconcile_required"
    assert transport.replies == ["req-ab"]
    with CaseStore(db) as store:
        assert store.get_operation("req-ab").state == "reconcile_required"
        resubmits = [
            event
            for event in store.list_events(case_id)
            if event.event_type == EVENT_RESUBMIT
        ]
        assert len(resubmits) == 1


def test_reconcile_discards_a_search_finished_after_another_attempt(
    tmp_path: Path,
) -> None:
    transport = _FakeTransport()
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        case_id = _seed(store, "req-stale-search", state="reconcile_required")
        assert reconcile(store, "req-stale-search", transport, actor="ops").found is False
        original_find = transport.find_by_rfc_message_id
        nested = {"done": False}

        def find_then_resubmit(message_id: str) -> ProviderReceipt | None:
            assert message_id
            if nested["done"]:
                return original_find(message_id)
            nested["done"] = True
            transport.ambiguous = True
            try:
                resubmit(
                    store,
                    "req-stale-search",
                    transport,
                    mapping=mapping,
                    actor="ops",
                    reason="ambiguous during search",
                )
            except ReconcileRequiredError:
                pass
            else:
                raise AssertionError("interleaved resubmit should be ambiguous")
            transport.ambiguous = False
            return None

        transport.find_by_rfc_message_id = find_then_resubmit  # type: ignore[method-assign]
        with pytest.raises(OutboxRecoveryError) as stale:
            reconcile(store, "req-stale-search", transport, actor="ops")
        assert stale.value.code == "outbox_attempt_changed"
        assert transport.replies == ["req-stale-search"]
        events = store.list_events(case_id)
        unfound = [
            event for event in events if event.event_type == EVENT_RECONCILE_UNFOUND
        ]
        resubmits = [event for event in events if event.event_type == EVENT_RESUBMIT]
        assert len(unfound) == 1
        assert "attempt=0" in (unfound[0].reason or "")
        assert "attempt=1" not in (unfound[0].reason or "")
        assert len(resubmits) == 1
        assert store.get_operation("req-stale-search").state == "reconcile_required"
        with pytest.raises(OutboxRecoveryError) as again:
            resubmit(
                store,
                "req-stale-search",
                transport,
                mapping=mapping,
                actor="ops",
                reason="stale miss",
            )
        assert again.value.code == "outbox_reconcile_required"
        assert transport.replies == ["req-stale-search"]

        transport.find_by_rfc_message_id = original_find  # type: ignore[method-assign]
        fresh = reconcile(store, "req-stale-search", transport, actor="ops")
        assert fresh.found is False
        unfound = [
            event
            for event in store.list_events(case_id)
            if event.event_type == EVENT_RECONCILE_UNFOUND
        ]
        assert len(unfound) == 2
        assert "attempt=1" in (unfound[-1].reason or "")
        resubmit(
            store,
            "req-stale-search",
            transport,
            mapping=mapping,
            actor="ops",
            reason="fresh miss",
        )
        assert transport.replies == ["req-stale-search", "req-stale-search"]
        assert store.get_operation("req-stale-search").state == "sent"


def test_miss_during_inflight_send_cannot_authorize_resubmit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Search misses while a newer attempt is still sending.

    The peer claims ``sending`` and bumps the attempt after reconcile has
    seen ``reconcile_required``. The search observes no marker before that
    send finishes, then the send returns to ``reconcile_required``. That
    miss must not be recorded. An unlocked state read and a later attempt
    read are the torn snapshot: the peer starts there. A read inside
    ``BEGIN IMMEDIATE`` does not start the peer, or the writer lock would
    deadlock; the search hook covers that order.
    """
    import aliaster.outbox_ops as outbox_ops

    request_id = "req-inflight"
    path = tmp_path / "identities.yaml"
    path.write_text(YAML, encoding="utf-8")
    db = tmp_path / "cases.db"
    transport = _FakeTransport()
    entered = threading.Event()
    release = threading.Event()
    peer_done = threading.Event()
    started = {"flag": False}
    observed = {"sending": False}
    peer_error: dict[str, BaseException] = {}
    reconcile_thread = threading.current_thread()
    real_require = outbox_ops._require_operation

    def holding_reply(operation):  # noqa: ANN001
        with transport._lock:
            transport.replies.append(operation.request_id)
        entered.set()
        assert release.wait(timeout=10)
        from aliaster.exceptions import AmbiguousProviderResult

        raise AmbiguousProviderResult("provider result unknown")

    def begin_inflight() -> None:
        if started["flag"]:
            return
        started["flag"] = True

        def peer() -> None:
            mapping = load_identities(path)
            with CaseStore(db) as peer_store:
                try:
                    resubmit(
                        peer_store,
                        request_id,
                        transport,
                        mapping=mapping,
                        actor="ops",
                        reason="inflight",
                    )
                except ReconcileRequiredError:
                    pass
                except BaseException as exc:  # noqa: BLE001
                    peer_error["exc"] = exc
                finally:
                    peer_done.set()

        threading.Thread(target=peer, name="resubmit-inflight", daemon=True).start()
        assert entered.wait(timeout=10)

    def wrapped_require(store, request_id_arg):  # noqa: ANN001
        operation = real_require(store, request_id_arg)
        if (
            threading.current_thread() is reconcile_thread
            and store._tx_depth == 0
            and request_id_arg == request_id
            and operation.state == "reconcile_required"
        ):
            begin_inflight()
        return operation

    with CaseStore(db) as store:
        case_id = _seed(store, request_id, state="reconcile_required")
        assert reconcile(store, request_id, transport, actor="ops").found is False
        original_find = transport.find_by_rfc_message_id
        original_reply = transport.reply

        def find_during_send(message_id: str) -> None:
            assert message_id
            begin_inflight()
            assert store.get_operation(request_id).state == "sending"
            observed["sending"] = True
            release.set()
            assert peer_done.wait(timeout=10)
            assert store.get_operation(request_id).state == "reconcile_required"
            return None

        transport.reply = holding_reply  # type: ignore[method-assign]
        transport.find_by_rfc_message_id = find_during_send  # type: ignore[method-assign]
        monkeypatch.setattr(outbox_ops, "_require_operation", wrapped_require)
        try:
            with pytest.raises(OutboxRecoveryError) as stale:
                reconcile(store, request_id, transport, actor="ops")
        finally:
            release.set()
            monkeypatch.setattr(outbox_ops, "_require_operation", real_require)
            transport.reply = original_reply  # type: ignore[method-assign]
            transport.find_by_rfc_message_id = original_find  # type: ignore[method-assign]

        assert "exc" not in peer_error
        assert observed["sending"] is True
        assert stale.value.code == "outbox_attempt_changed"
        assert transport.replies == [request_id]
        unfound = [
            event
            for event in store.list_events(case_id)
            if event.event_type == EVENT_RECONCILE_UNFOUND
        ]
        assert len(unfound) == 1
        assert "attempt=0" in (unfound[0].reason or "")
        assert "attempt=1" not in (unfound[0].reason or "")
        assert store.get_operation(request_id).state == "reconcile_required"
        with pytest.raises(OutboxRecoveryError) as again:
            resubmit(
                store,
                request_id,
                transport,
                mapping=load_identities(path),
                actor="ops",
                reason="miss during send",
            )
        assert again.value.code == "outbox_reconcile_required"
        assert transport.replies == [request_id]

        fresh = reconcile(store, request_id, transport, actor="ops")
        assert fresh.found is False
        unfound = [
            event
            for event in store.list_events(case_id)
            if event.event_type == EVENT_RECONCILE_UNFOUND
        ]
        assert len(unfound) == 2
        assert "attempt=1" in (unfound[-1].reason or "")
        resubmit(
            store,
            request_id,
            transport,
            mapping=load_identities(path),
            actor="ops",
            reason="search after the attempt finished",
        )
        assert transport.replies == [request_id, request_id]
        assert store.get_operation(request_id).state == "sent"


def test_closed_template_gate_rejects_resubmit(tmp_path: Path) -> None:
    workspace = tmp_path / "template"
    workspace.mkdir()
    (workspace / ".aliaster").mkdir()
    transport = _FakeTransport()
    mapping = _mapping(workspace)
    with CaseStore(workspace / "cases.db") as store:
        _seed(store, "req-gate", state="reconcile_required")
        assert reconcile(store, "req-gate", transport, actor="ops").found is False
        with pytest.raises(IdentityConfigError, match="gate is closed"):
            resubmit(
                store,
                "req-gate",
                transport,
                mapping=mapping,
                actor="ops",
                reason="gate closed",
            )
        assert transport.replies == []
        assert store.get_operation("req-gate").state == "reconcile_required"


def test_open_template_gate_allows_one_resubmit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.test_template_runtime_gate import _template

    orch, _token = _template(tmp_path, monkeypatch, active=True)
    monkeypatch.delenv("ALIASTER_GMAIL_FAKE", raising=False)
    mapping = load_identities(
        orch.workspace / "identities.yaml",
        dotenv_path=orch.workspace / ".env",
    )
    transport = _FakeTransport()
    with CaseStore(orch.workspace / "cases.db") as store:
        case_id = _seed(
            store, "req-open", state="reconcile_required", identity="shopping"
        )
        assert reconcile(store, "req-open", transport, actor="grok-bot").found is False
        result = resubmit(
            store,
            "req-open",
            transport,
            mapping=mapping,
            actor="grok-bot",
            reason="gate open",
        )
        assert result.case_id == case_id
        assert transport.replies == ["req-open"]
        assert store.get_operation("req-open").state == "sent"


def test_abandon_requires_reconcile_required(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        case_id = _seed(store, "req-drop", state="reconcile_required")
        updated = abandon(store, "req-drop", actor="ops", reason="give up")
        assert updated.state == "failed"
        assert updated.error_code == "operator_abandoned"
        assert _event_types(store, case_id) == [EVENT_ABANDON]
        assert SECRET_BODY not in (store.list_events(case_id)[0].reason or "")


def test_doctor_warns_for_stale_outbox_without_blocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")
    config = tmp_path / "identities.yaml"
    config.write_text(HEALTHY, encoding="utf-8")
    with CaseStore(tmp_path / "cases.db") as store:
        _seed(store, "req-stale", state="preparing", minutes_ago=20)
        _seed(store, "req-fresh", state="sending")
    report = run_doctor(config_path=config, workspace=tmp_path)
    stale = next(item for item in report.checks if item.name == "outbox.stale")
    assert report.ok is True
    assert stale.status == STATUS_WARN
    assert stale.blocking is False
    assert stale.code == "stale_outbox"
    assert "req-stale" in stale.detail
    assert "req-fresh" not in stale.detail
    assert SECRET_BODY not in stale.detail
    assert REVERSE_ALIAS not in stale.detail
    assert "slmails.com" not in stale.detail


def test_doctor_ignores_fresh_outbox_and_does_not_create_a_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")
    workspace = tmp_path / "empty"
    workspace.mkdir()
    config = workspace / "identities.yaml"
    config.write_text(HEALTHY, encoding="utf-8")
    report = run_doctor(config_path=config, workspace=workspace)
    assert report.ok is True
    assert not (workspace / "cases.db").exists()
    assert all(item.name != "outbox.stale" for item in report.checks)

    with CaseStore(workspace / "cases.db") as store:
        _seed(store, "req-fresh", state="preparing")
        _seed(store, "req-parked", state="reconcile_required", minutes_ago=90)
    fresh = run_doctor(config_path=config, workspace=workspace)
    assert fresh.ok is True
    assert all(item.name != "outbox.stale" for item in fresh.checks)


def test_doctor_grokbot_stale_hint_stays_non_blocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "identities.yaml"
    config.write_text(HEALTHY, encoding="utf-8")
    with CaseStore(tmp_path / "cases.db") as store:
        _seed(store, "req-stale", state="sending", minutes_ago=30)
    report = run_doctor(
        config_path=config, workspace=tmp_path, profile=PROFILE_GROKBOT
    )
    stale = next(item for item in report.checks if item.name == "outbox.stale")
    assert stale.status == STATUS_WARN
    assert stale.blocking is False
    assert stale.code == "stale_outbox"


def _output(result) -> str:  # noqa: ANN001
    return f"{result.stdout}\n{result.stderr}"


def test_outbox_cli_lists_recovers_and_redacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    db = tmp_path / "cases.db"
    monkeypatch.setenv("ALIASTER_CASES", str(db))
    help_result = _runner.invoke(app, ["outbox", "--help"])
    assert help_result.exit_code == 0
    for name in ("list", "show", "recover", "reconcile", "resubmit", "abandon"):
        assert name in help_result.stdout

    with CaseStore(db) as store:
        _seed(store, "req-cli", state="preparing", minutes_ago=20)
        _seed(store, "req-young", state="sending")
        _seed(store, "req-drop", state="reconcile_required")

    listed = _runner.invoke(app, ["outbox", "list", "--json"])
    assert listed.exit_code == 0
    payload = json.loads(listed.stdout)
    assert {item["request_id"] for item in payload} == {
        "req-cli",
        "req-young",
        "req-drop",
    }
    blob = _output(listed)
    assert SECRET_BODY not in blob
    assert REVERSE_ALIAS not in blob
    assert "slmails.com" not in blob
    assert "reverse_alias" not in blob

    stale = _runner.invoke(app, ["outbox", "list", "--stale"])
    assert stale.exit_code == 0
    assert "req-cli" in stale.stdout
    assert "req-young" not in stale.stdout
    assert "req-drop" not in stale.stdout
    assert SECRET_BODY not in _output(stale)
    assert "slmails.com" not in _output(stale)

    shown = _runner.invoke(app, ["outbox", "show", "req-cli"])
    assert shown.exit_code == 0
    assert "req-cli" in shown.stdout
    assert "hello" in shown.stdout
    assert SECRET_BODY not in _output(shown)
    assert "slmails.com" not in _output(shown)

    missing = _runner.invoke(app, ["outbox", "show", "missing-id"])
    assert missing.exit_code == 1
    assert "operation not found" in _output(missing)

    young = _runner.invoke(
        app,
        ["outbox", "recover", "req-young", "--agent", "ops", "--reason", "too soon"],
    )
    assert young.exit_code == 1
    assert "lease has not elapsed" in _output(young)

    short = _runner.invoke(
        app,
        [
            "outbox",
            "recover",
            "req-cli",
            "--agent",
            "ops",
            "--reason",
            "too short",
            "--older-than",
            "30s",
        ],
    )
    assert short.exit_code == 2
    with CaseStore(db) as store:
        assert store.get_operation("req-cli").state == "preparing"
        assert store.get_operation("req-young").state == "sending"

    recovered = _runner.invoke(
        app,
        [
            "outbox",
            "recover",
            "req-cli",
            "--agent",
            "ops",
            "--reason",
            "worker died",
            "--json",
        ],
    )
    assert recovered.exit_code == 0
    body = json.loads(recovered.stdout)
    assert body["state"] == "failed"
    assert body["error_code"] == "stale_preparing"
    assert "body" not in body
    assert SECRET_BODY not in recovered.stdout

    dropped = _runner.invoke(
        app,
        ["outbox", "abandon", "req-drop", "--agent", "ops", "--reason", "give up"],
    )
    assert dropped.exit_code == 0
    with CaseStore(db) as store:
        assert store.get_operation("req-drop").state == "failed"
        assert store.get_operation("req-drop").error_code == "operator_abandoned"
        assert _event_types(store, "case-req-drop") == [EVENT_ABANDON]
        assert _event_types(store, "case-req-cli") == [EVENT_RECOVER]


def test_outbox_cli_reconcile_and_resubmit_do_not_touch_a_live_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    db = tmp_path / "cases.db"
    mapping = _mapping(tmp_path)
    monkeypatch.setenv("ALIASTER_CASES", str(db))
    monkeypatch.setenv("ALIASTER_CONFIG", str(mapping.path))
    transport = _FakeTransport()

    def _open(identity: str | None):  # noqa: ARG001
        return mapping, transport, None

    monkeypatch.setattr("aliaster.slctl.outbox_cli._open_transport", _open)
    with CaseStore(db) as store:
        _seed(store, "req-cli-send", state="reconcile_required")
    refused = _runner.invoke(
        app,
        [
            "outbox",
            "resubmit",
            "req-cli-send",
            "--agent",
            "ops",
            "--reason",
            "no search yet",
        ],
    )
    assert refused.exit_code == 1
    assert transport.replies == []
    with CaseStore(db) as store:
        assert reconcile(store, "req-cli-send", transport, actor="ops").found is False
    sent = _runner.invoke(
        app,
        [
            "outbox",
            "resubmit",
            "req-cli-send",
            "--agent",
            "ops",
            "--reason",
            "search missed",
        ],
    )
    assert sent.exit_code == 0, _output(sent)
    assert transport.replies == ["req-cli-send"]
    assert SECRET_BODY not in _output(sent)
    assert "slmails.com" not in _output(sent)

    transport.found = ProviderReceipt(message_id="gmail-msg-7", thread_id="gmail-thread-7")
    with CaseStore(db) as store:
        _seed(store, "req-cli-hit", state="reconcile_required")
    found = _runner.invoke(
        app, ["outbox", "reconcile", "req-cli-hit", "--agent", "ops"]
    )
    assert found.exit_code == 0, _output(found)
    assert "found: True" in found.stdout
    assert transport.replies == ["req-cli-send"]
    with CaseStore(db) as store:
        assert store.get_operation("req-cli-hit").state == "sent"


def test_outbox_cli_strips_addresses_from_subject(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    db = tmp_path / "cases.db"
    monkeypatch.setenv("ALIASTER_CASES", str(db))
    with CaseStore(db) as store:
        _seed(
            store,
            "req-subj",
            state="reconcile_required",
            subject="Re: reply+x@slmails.com and user@aliases.example",
            error_code="quoted reply+x@slmails.com",
        )
    listed = _runner.invoke(app, ["outbox", "list", "--json"])
    assert listed.exit_code == 0
    listed_blob = _output(listed)
    assert "Re: [redacted] and [redacted]" in listed_blob
    assert "support@cursor.com" in listed_blob
    assert "reply+" not in listed_blob
    assert "slmails.com" not in listed_blob
    assert "aliases.example" not in listed_blob
    assert SECRET_BODY not in listed_blob
    assert REVERSE_ALIAS not in listed_blob

    shown = _runner.invoke(app, ["outbox", "show", "req-subj"])
    assert shown.exit_code == 0
    shown_blob = _output(shown)
    assert "subject: Re: [redacted] and [redacted]" in shown_blob
    assert "recipient: support@cursor.com" in shown_blob
    assert "error_code: quoted [redacted]" in shown_blob
    assert "reply+" not in shown_blob
    assert "slmails.com" not in shown_blob
    assert "aliases.example" not in shown_blob
    assert SECRET_BODY not in shown_blob

    shown_json = _runner.invoke(app, ["outbox", "show", "req-subj", "--json"])
    assert shown_json.exit_code == 0
    payload = json.loads(shown_json.stdout)
    assert payload["subject"] == "Re: [redacted] and [redacted]"
    assert payload["recipient"] == "support@cursor.com"
    assert "reply+" not in shown_json.stdout
    assert "slmails.com" not in shown_json.stdout
    assert REVERSE_ALIAS not in shown_json.stdout
