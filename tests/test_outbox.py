"""Case/outbox state machine, idempotency, and Agent redaction."""

from __future__ import annotations

from pathlib import Path

import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    AgentSendResult,
    ReplyThreadIntent,
    SendMailIntent,
    agent_error_dict,
)
from aliaster.transport import ProviderReceipt
from aliaster.cases import CaseStore, case_is_usable
from aliaster.exceptions import (
    AmbiguousProviderResult,
    CaseNotUsableError,
    CaseStatusError,
    IdentityConfigError,
    IdentityMismatchError,
    InvalidOperationStateError,
    ReconcileRequiredError,
    RequestInFlightError,
    SendPolicyDenied,
)
from aliaster.identities import load_identities
from aliaster.outbox import (
    outbound_rfc822_message_id,
    validate_transition,
)
from aliaster.policy import AllowAllPolicy, PolicyDecision, SendPolicy
from aliaster.transaction import (
    begin_reply_thread,
    begin_send_mail,
    complete_from_reconcile,
    execute_outbound,
    mark_reconcile_required,
    record_failure,
    reopen_case,
    resume_after_unfound_marker,
)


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


class _FakeTransport:
    def __init__(self) -> None:
        self.sends: list[str] = []
        self.replies: list[str] = []
        self.fail: Exception | None = None
        self.ambiguous = False

    def send(self, operation):  # noqa: ANN001
        self.sends.append(operation.request_id)
        if self.ambiguous:
            raise AmbiguousProviderResult("provider result unknown")
        if self.fail is not None:
            raise self.fail
        return ProviderReceipt(message_id="gmail-msg-1", thread_id="gmail-thread-1")

    def reply(self, operation):  # noqa: ANN001
        self.replies.append(operation.request_id)
        if self.ambiguous:
            raise AmbiguousProviderResult("provider result unknown")
        if self.fail is not None:
            raise self.fail
        return ProviderReceipt(message_id="gmail-msg-2", thread_id="gmail-thread-2")

    def find_by_rfc_message_id(self, message_id: str) -> ProviderReceipt | None:
        return None


class _DenyPolicy:
    def decide(self, intent: object) -> PolicyDecision:
        return PolicyDecision(
            allowed=False,
            code="deny_allowlist",
            reason="recipient is not allowlisted",
            principal=getattr(intent, "agent", None),
        )


def _mapping(tmp_path: Path):
    path = tmp_path / "identities.yaml"
    path.write_text(YAML, encoding="utf-8")
    return load_identities(path)


def _send_intent(**overrides: object) -> SendMailIntent:
    data: dict[str, object] = {
        "request_id": "req-1",
        "identity": "cursor",
        "recipient": "support@cursor.com",
        "agent": "grok-bot",
    }
    data.update(overrides)
    return SendMailIntent(**data)  # type: ignore[arg-type]


def _assert_agent_clean(payload: dict) -> None:  # noqa: ANN001
    blob = str(payload).lower()
    for key in AGENT_FORBIDDEN_FIELDS:
        assert key not in payload
        assert key not in blob
    assert "reverse_alias" not in payload
    assert "simplelogin_contact_id" not in payload
    assert "alias_id" not in payload
    assert "reply+" not in blob
    assert "oauth" not in blob
    assert "api_key" not in blob
    assert "test-api-key" not in blob


def test_state_transitions_are_validated() -> None:
    validate_transition("pending", "preparing")
    validate_transition("preparing", "sending")
    validate_transition("sending", "sent")
    validate_transition("sending", "failed")
    validate_transition("sending", "reconcile_required")
    validate_transition("failed", "reconcile_required")
    validate_transition("reconcile_required", "failed")
    with pytest.raises(InvalidOperationStateError):
        validate_transition("sent", "pending")
    with pytest.raises(InvalidOperationStateError):
        validate_transition("pending", "sent")


def test_outbound_message_id_is_deterministic() -> None:
    first = outbound_rfc822_message_id("req-1")
    second = outbound_rfc822_message_id("req-1")
    other = outbound_rfc822_message_id("req-2")
    assert first == second
    assert first != other
    assert first.startswith("<mi-")
    assert first.endswith("@aliaster.invalid>")


def test_begin_send_mail_creates_case_and_pending_operation(
    tmp_path: Path,
) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(store, _send_intent(), mapping=mapping)
        assert op.state == "pending"
        assert op.kind == "send_mail"
        assert op.case_id.startswith("case_")
        assert op.mailbox == "personal-gmail"
        assert op.mailbox_account == "personal-primary"
        assert op.outbound_message_id == outbound_rfc822_message_id("req-1")
        case = store.get(op.case_id)
        assert case is not None
        assert case.status == "open"
        assert case.identity == "cursor"
        assert case.agent == "grok-bot"
        assert case_is_usable(case)


def test_begin_send_mail_attaches_to_usable_case(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "cursor-ultra-legacy",
            identity="cursor",
            recipient="support@cursor.com",
            status="waiting",
            agent="grok-bot",
        )
        op = begin_send_mail(
            store,
            _send_intent(case_id="cursor-ultra-legacy"),
            mapping=mapping,
        )
        assert op.case_id == "cursor-ultra-legacy"
        assert store.get("cursor-ultra-legacy") is not None


def test_unusable_case_attach_is_rejected(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "old",
            identity="cursor",
            recipient="support@cursor.com",
            status="resolved",
            agent="grok-bot",
        )
        with pytest.raises(CaseNotUsableError) as exc:
            begin_send_mail(
                store, _send_intent(case_id="old", request_id="req-x"), mapping=mapping
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "case_not_usable"

        store.upsert("archived-one", identity="cursor", status="archived", agent="ops")
        with pytest.raises(CaseNotUsableError):
            begin_send_mail(
                store,
                _send_intent(case_id="archived-one", request_id="req-y"),
                mapping=mapping,
            )

        with pytest.raises(TypeError):
            _send_intent(
                case_id="old", request_id="req-reopen", allow_unusable_case=True
            )
        assert store.get("old").status == "resolved"


def test_completed_request_id_is_idempotent(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    transport = _FakeTransport()
    with CaseStore(tmp_path / "cases.db") as store:
        begin_send_mail(store, _send_intent(), mapping=mapping)
        first = execute_outbound(store, "req-1", transport)
        payload = first.to_dict()
        _assert_agent_clean(payload)
        op = store.get_operation("req-1")
        assert op is not None
        assert payload["message_id"] != "gmail-msg-1"
        assert payload["thread_id"] != "gmail-thread-1"
        assert op.provider_message_id == "gmail-msg-1"
        assert op.provider_thread_id == "gmail-thread-1"
        assert payload["case_id"] == first.case_id
        replay_begin = begin_send_mail(store, _send_intent(), mapping=mapping)
        assert replay_begin.state == "sent"
        second = execute_outbound(store, "req-1", transport)
        assert second.to_dict() == first.to_dict()
        assert transport.sends == ["req-1"]


def test_in_flight_duplicate_request_id_does_not_double_send(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    transport = _FakeTransport()
    with CaseStore(tmp_path / "cases.db") as store:
        first = begin_send_mail(store, _send_intent(), mapping=mapping)
        assert first.state == "pending"
        same = begin_send_mail(store, _send_intent(), mapping=mapping)
        assert same.request_id == first.request_id
        assert same.state == "pending"
        store.claim_operation("req-1", from_state="pending", to_state="preparing")
        with pytest.raises(RequestInFlightError) as exc:
            begin_send_mail(store, _send_intent(), mapping=mapping)
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "in_flight"
        with pytest.raises(RequestInFlightError):
            execute_outbound(store, "req-1", transport)
        assert transport.sends == []


def test_failed_then_reconcile_required(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(store, _send_intent(), mapping=mapping)
        failed = record_failure(store, op.request_id, error_code="smtp_timeout")
        assert failed.state == "failed"
        marker = failed.outbound_message_id
        rec = mark_reconcile_required(store, op.request_id)
        assert rec.state == "reconcile_required"
        assert rec.outbound_message_id == marker
        # Case and operation remain; nothing is deleted.
        assert store.get(op.case_id) is not None
        assert store.get_operation(op.request_id) is not None
        replay = begin_send_mail(store, _send_intent(), mapping=mapping)
        assert replay.state == "reconcile_required"
        with pytest.raises(ReconcileRequiredError):
            execute_outbound(store, "req-1", _FakeTransport())
        result = complete_from_reconcile(
            store,
            "req-1",
            receipt=ProviderReceipt(message_id="found-1", thread_id="th-found"),
        )
        assert result.to_dict()["message_id"] != "found-1"
        op = store.get_operation("req-1")
        assert op is not None
        assert op.provider_message_id == "found-1"
        _assert_agent_clean(result.to_dict())


def test_resume_after_unfound_marker_actually_resubmits(tmp_path: Path) -> None:
    """A search-miss resume must drive the transport, not just flip state.

    Regression test: a bare ``reconcile_required -> sending`` transition
    with no attached submit would strand the row in ``sending`` forever,
    because ``execute_outbound`` treats ``sending`` as already claimed.
    """
    mapping = _mapping(tmp_path)
    transport = _FakeTransport()
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(store, _send_intent(), mapping=mapping)
        record_failure(store, op.request_id, error_code="smtp_timeout")
        mark_reconcile_required(store, op.request_id)

        result = resume_after_unfound_marker(store, op.request_id, transport)
        payload = result.to_dict()
        _assert_agent_clean(payload)
        sent = store.get_operation(op.request_id)
        assert sent is not None
        assert payload["message_id"] != "gmail-msg-1"
        assert payload["thread_id"] != "gmail-thread-1"
        assert sent.provider_message_id == "gmail-msg-1"
        assert payload["case_id"] == op.case_id
        assert transport.sends == ["req-1"]

        final = store.get_operation(op.request_id)
        assert final is not None
        assert final.state == "sent"

        # Once sent, execute_outbound must replay, never resend.
        replay = execute_outbound(store, op.request_id, transport)
        assert replay.to_dict() == result.to_dict()
        assert transport.sends == ["req-1"]


def test_resume_after_unfound_marker_rejects_concurrent_resume(
    tmp_path: Path,
) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(store, _send_intent(), mapping=mapping)
        record_failure(store, op.request_id, error_code="smtp_timeout")
        mark_reconcile_required(store, op.request_id)

        # Simulate another worker already having claimed the resume.
        store.claim_operation(
            op.request_id, from_state="reconcile_required", to_state="sending"
        )
        with pytest.raises(RequestInFlightError):
            resume_after_unfound_marker(store, op.request_id, _FakeTransport())


def test_resume_after_unfound_marker_ambiguous_goes_back_to_reconcile(
    tmp_path: Path,
) -> None:
    mapping = _mapping(tmp_path)
    transport = _FakeTransport()
    transport.ambiguous = True
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(store, _send_intent(), mapping=mapping)
        record_failure(store, op.request_id, error_code="smtp_timeout")
        mark_reconcile_required(store, op.request_id)

        with pytest.raises(ReconcileRequiredError):
            resume_after_unfound_marker(store, op.request_id, transport)
        final = store.get_operation(op.request_id)
        assert final is not None
        assert final.state == "reconcile_required"


def test_ambiguous_provider_result_marks_reconcile(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    transport = _FakeTransport()
    transport.ambiguous = True
    with CaseStore(tmp_path / "cases.db") as store:
        begin_send_mail(store, _send_intent(), mapping=mapping)
        with pytest.raises(ReconcileRequiredError):
            execute_outbound(store, "req-1", transport)
        op = store.get_operation("req-1")
        assert op is not None
        assert op.state == "reconcile_required"
        assert op.outbound_message_id
        assert transport.sends == ["req-1"]


def test_reply_thread_records_source_and_mailbox(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    transport = _FakeTransport()
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "ticket",
            identity="cursor",
            recipient="support@cursor.com",
            status="open",
            agent="grok-bot",
            gmail_thread_id="existing-thread",
        )
        op = begin_reply_thread(
            store,
            ReplyThreadIntent(
                request_id="reply-1",
                case_id="ticket",
                source_thread_id="existing-thread",
                agent="grok-bot",
            ),
            mapping=mapping,
        )
        assert op.kind == "reply_thread"
        assert op.source_thread_id == "existing-thread"
        assert op.mailbox == "personal-gmail"
        assert op.mailbox_account == "personal-primary"
        assert op.identity == "cursor"
        result = execute_outbound(store, "reply-1", transport)
        assert result.thread_id != "gmail-thread-2"
        assert transport.replies == ["reply-1"]
        assert transport.sends == []
        sent = store.get_operation("reply-1")
        assert sent is not None
        assert sent.provider_thread_id == "gmail-thread-2"


def test_reply_identity_optional_and_mismatch(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "ticket",
            identity="cursor",
            recipient="support@cursor.com",
            status="open",
            agent="grok-bot",
        )
        inferred = begin_reply_thread(
            store,
            ReplyThreadIntent(
                request_id="reply-inferred",
                case_id="ticket",
                source_thread_id="th-1",
                agent="grok-bot",
            ),
            mapping=mapping,
        )
        assert inferred.identity == "cursor"
        with pytest.raises(IdentityMismatchError) as exc:
            begin_reply_thread(
                store,
                ReplyThreadIntent(
                    request_id="reply-bad",
                    case_id="ticket",
                    source_thread_id="th-1",
                    agent="grok-bot",
                    identity="github",
                ),
                mapping=mapping,
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "identity_mismatch"


def test_reply_thread_does_not_create_simplelogin_contact(tmp_path: Path) -> None:
    """Inbound reply has no contact-create hook; only native-reply fields."""
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert("ticket", identity="cursor", status="open", agent="grok-bot")
        mapping = _mapping(tmp_path)
        op = begin_reply_thread(
            store,
            ReplyThreadIntent(
                request_id="reply-nc",
                case_id="ticket",
                source_thread_id="th-1",
                agent="grok-bot",
            ),
            mapping=mapping,
        )
        agent_view = op.to_agent_dict()
        _assert_agent_clean(agent_view)
        assert "contact" not in agent_view
        dump = op.to_dict(include_transport=True)
        assert "simplelogin_contact_id" not in dump
        assert dump["source_thread_id"] == "th-1"
        assert dump["mailbox"] == "personal-gmail"


def test_agent_case_dict_omits_transport_ids(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        case = store.upsert(
            "ticket",
            identity="cursor",
            reverse_alias="reply+secret@simplelogin.co",
            simplelogin_contact_id=99,
            agent="grok-bot",
        )
        agent = case.to_agent_dict()
        _assert_agent_clean(agent)
        assert "reverse_alias" not in agent
        assert "simplelogin_contact_id" not in agent
        operator = case.to_dict(include_reverse=False)
        assert operator["reverse_alias"] == "reply+***@simplelogin.co"
        assert operator["simplelogin_contact_id"] == 99
        raw = case.to_dict(include_transport=True)
        assert raw["reverse_alias"] == "reply+secret@simplelogin.co"


def test_case_status_requires_agent_and_rejects_illegal_transition(
    tmp_path: Path,
) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert("ticket", identity="cursor", status="open")
        with pytest.raises(CaseStatusError, match="agent"):
            store.transition_status("ticket", "waiting", agent="  ")
        waiting = store.transition_status("ticket", "waiting", agent="grok-bot")
        assert waiting.status == "waiting"
        assert waiting.agent == "grok-bot"
        resolved = store.transition_status("ticket", "resolved", agent="grok-bot")
        assert resolved.status == "resolved"
        with pytest.raises(CaseStatusError):
            store.transition_status("ticket", "open", agent="grok-bot")
        reopened = store.transition_status(
            "ticket", "open", agent="grok-bot", allow_reopen=True
        )
        assert reopened.status == "open"


def test_policy_deny_does_not_send(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    transport = _FakeTransport()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied):
            begin_send_mail(
                store, _send_intent(), mapping=mapping, policy=_DenyPolicy()
            )
        op = store.get_operation("req-1")
        assert op is not None
        assert op.state == "failed"
        assert op.error_code == "policy_denied"
        assert "deny_allowlist" in (op.policy_decision or "")
        with pytest.raises(InvalidOperationStateError):
            execute_outbound(store, "req-1", transport)
        assert transport.sends == []
        with pytest.raises(SendPolicyDenied) as replay:
            begin_send_mail(
                store, _send_intent(), mapping=mapping, policy=_DenyPolicy()
            )
        payload = agent_error_dict(replay.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "policy_denied"


def test_allow_all_policy_is_recorded(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(
            store, _send_intent(), mapping=mapping, policy=AllowAllPolicy()
        )
        assert op.policy_decision is not None
        assert "p2_policy_not_enforced" in op.policy_decision


def test_mailbox_account_is_parsed(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    box = mapping.mailbox("personal-gmail")
    assert box.provider == "gmail"
    assert box.account == "personal-primary"
    assert box.name == "personal-gmail"


def test_agent_send_result_shape() -> None:
    from aliaster.refs import mint_message_ref, mint_thread_ref

    result = AgentSendResult(
        message_id=mint_message_ref(), thread_id=mint_thread_ref(), case_id="c"
    )
    assert list(result.to_dict()) == ["message_id", "thread_id", "case_id"]
    _assert_agent_clean(result.to_dict())


def test_agent_intent_rejects_mailbox_and_unusable_flags() -> None:
    with pytest.raises(TypeError):
        SendMailIntent(
            request_id="r",
            identity="cursor",
            recipient="a@b.com",
            agent="bot",
            mailbox="work-gmail",
        )
    with pytest.raises(TypeError):
        SendMailIntent(
            request_id="r",
            identity="cursor",
            recipient="a@b.com",
            agent="bot",
            mailbox_account="other",
        )
    with pytest.raises(TypeError):
        SendMailIntent(
            request_id="r",
            identity="cursor",
            recipient="a@b.com",
            agent="bot",
            allow_unusable_case=True,
        )
    with pytest.raises(TypeError):
        ReplyThreadIntent(
            request_id="r",
            case_id="c",
            source_thread_id="t",
            agent="bot",
            mailbox="work-gmail",
        )
    assert "mailbox" not in SendMailIntent.__dataclass_fields__
    assert "mailbox_account" not in SendMailIntent.__dataclass_fields__
    assert "allow_unusable_case" not in SendMailIntent.__dataclass_fields__
    assert "mailbox" not in ReplyThreadIntent.__dataclass_fields__


def test_agent_cannot_route_cursor_through_another_mailbox(tmp_path: Path) -> None:
    yaml = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
  work:
    alias: w@example.com
    mailbox: work-gmail
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
  work-gmail:
    provider: gmail
    account: work-primary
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
    path = tmp_path / "identities.yaml"
    path.write_text(yaml, encoding="utf-8")
    mapping = load_identities(path)
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(store, _send_intent(), mapping=mapping)
        assert op.mailbox == "personal-gmail"
        assert op.mailbox_account == "personal-primary"
        assert op.identity == "cursor"


def test_missing_mailbox_account_fails_closed(tmp_path: Path) -> None:
    yaml = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
"""
    path = tmp_path / "identities.yaml"
    path.write_text(yaml, encoding="utf-8")
    mapping = load_identities(path)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityConfigError, match="account is required"):
            begin_send_mail(store, _send_intent(), mapping=mapping)


def test_missing_identities_mapping_fails_closed(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityConfigError, match="mapping is required"):
            begin_send_mail(store, _send_intent())


def test_internal_reopen_then_attach(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "old",
            identity="cursor",
            recipient="support@cursor.com",
            status="resolved",
            agent="grok-bot",
        )
        with pytest.raises(CaseNotUsableError):
            begin_send_mail(
                store, _send_intent(case_id="old", request_id="req-x"), mapping=mapping
            )
        with pytest.raises(CaseStatusError):
            reopen_case(store, "old", agent="ops", reason="  ")
        reopened = reopen_case(
            store, "old", agent="ops-console", reason="operator reopen for follow-up"
        )
        assert reopened.status == "open"
        assert reopened.agent == "ops-console"
        events = store.list_events("old")
        assert len(events) == 1
        assert events[0].event_type == "reopen"
        assert events[0].from_status == "resolved"
        assert events[0].to_status == "open"
        assert events[0].agent == "ops-console"
        assert events[0].reason == "operator reopen for follow-up"
        op = begin_send_mail(
            store, _send_intent(case_id="old", request_id="req-after"), mapping=mapping
        )
        assert op.case_id == "old"
        assert store.get("old").status == "open"


def test_attach_updates_case_agent(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "ticket",
            identity="cursor",
            recipient="support@cursor.com",
            status="open",
            agent="original-bot",
        )
        begin_send_mail(
            store,
            _send_intent(case_id="ticket", request_id="req-next", agent="new-bot"),
            mapping=mapping,
            policy=AllowAllPolicy(),
        )
        assert store.get("ticket").agent == "new-bot"

