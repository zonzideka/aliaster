"""Product send_mail: INTERNAL prepare_send via SlctlSession, Gmail To=reverse alias."""

from __future__ import annotations

from dataclasses import fields
from pathlib import Path

import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    AGENT_PRODUCT_TOOLS,
    SendMailIntent,
    agent_error_dict,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    CaseNotUsableError,
    IdentityConfigError,
    RequestInFlightError,
    SendPolicyDenied,
)
from aliaster.gmail import FakeGmailClient, GmailAdapter
from aliaster.identities import load_identities
from aliaster.outbox import outbound_rfc822_message_id
from aliaster.policy import PolicyDecision
from aliaster.refs import is_message_ref, is_thread_ref
from aliaster.transaction import (
    begin_send_mail,
    execute_outbound,
    mark_reconcile_required,
    record_failure,
    resume_after_unfound_marker,
    send_mail,
)
from aliaster.slctl._client import SimpleLoginClient
from aliaster.slctl.config import Config

YAML = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
  github:
    alias: gh@example.edu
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

REVERSE_ALIAS = "reply+secret@simplelogin.co"


class _CountingClient(FakeGmailClient):
    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.reply_calls = 0
        self.send_calls = 0

    def reply_message(self, **kwargs: object) -> dict:  # type: ignore[override]
        self.reply_calls += 1
        return super().reply_message(**kwargs)  # type: ignore[arg-type]

    def send_message(self, **kwargs: object) -> dict:  # type: ignore[override]
        self.send_calls += 1
        return super().send_message(**kwargs)  # type: ignore[arg-type]


class FakeSlctlSession:
    """Duck-typed SlctlSession: create_contact only. No HTTP, no bare client."""

    def __init__(self, reverse_alias: str = REVERSE_ALIAS) -> None:
        self.reverse_alias = reverse_alias
        self.create_contact_calls: list[tuple[str, str]] = []

    def create_contact(self, identifier: str, contact: str) -> dict[str, object]:
        self.create_contact_calls.append((identifier, contact))
        return {
            "id": 7,
            "reverse_alias_address": self.reverse_alias,
            "existed": len(self.create_contact_calls) > 1,
        }


class _DenyPolicy:
    def decide(self, intent: object) -> PolicyDecision:
        return PolicyDecision(
            allowed=False,
            code="deny_allowlist",
            reason="recipient is not allowlisted",
            principal=getattr(intent, "agent", None),
        )


def _mapping(tmp_path: Path, text: str = YAML):
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return load_identities(path)


def _setup(
    tmp_path: Path,
    *,
    leak: bool = False,
    text: str = YAML,
) -> tuple:
    mapping = _mapping(tmp_path, text)
    client = _CountingClient(leak_sensitive=leak)
    adapter = GmailAdapter(mapping, client=client)
    session = FakeSlctlSession()
    return mapping, adapter, client, session


def _intent(**overrides: object) -> SendMailIntent:
    data: dict[str, object] = {
        "request_id": "send-1",
        "identity": "cursor",
        "recipient": "support@cursor.com",
        "agent": "grok-bot",
        "subject": "hello from identity layer",
        "body": "please take a look",
    }
    data.update(overrides)
    return SendMailIntent(**data)  # type: ignore[arg-type]


def _assert_agent_clean(payload: object) -> None:
    blob = str(payload).lower()
    for key in AGENT_FORBIDDEN_FIELDS:
        if isinstance(payload, dict):
            assert key not in payload
        assert key not in blob
    assert "ya29." not in blob
    assert "simplelogin.co" not in blob
    assert REVERSE_ALIAS.lower() not in blob
    assert "refresh_token" not in blob
    assert "reverse_alias" not in blob
    assert "alias_id" not in blob
    assert "oauth" not in blob
    assert "simplelogin_contact_id" not in blob
    assert "mailbox_account" not in blob if isinstance(payload, dict) else True
    assert "reply+" not in blob
    assert "transport_to" not in blob


def _assert_agent_success(result) -> dict:  # noqa: ANN001
    payload = result.to_dict()
    assert set(payload) == {"message_id", "thread_id", "case_id"}
    assert payload["message_id"]
    assert payload["thread_id"]
    assert payload["case_id"]
    assert is_message_ref(payload["message_id"])
    assert is_thread_ref(payload["thread_id"])
    _assert_agent_clean(payload)
    return payload


def test_happy_send_uses_reverse_alias_not_external_recipient(tmp_path: Path) -> None:
    mapping, adapter, client, session = _setup(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "ticket",
            identity="cursor",
            recipient="support@cursor.com",
            status="open",
            agent="grok-bot",
        )
        result = send_mail(
            store,
            _intent(request_id="send-happy", case_id="ticket"),
            mapping=mapping,
            transport=adapter,
            session=session,
        )
        payload = _assert_agent_success(result)
        assert payload["case_id"] == "ticket"
        assert client.send_calls == 1
        assert client.reply_calls == 0
        assert session.create_contact_calls == [("x@example.edu", "support@cursor.com")]
        op = store.get_operation("send-happy")
        assert op is not None
        assert op.state == "sent"
        assert op.kind == "send_mail"
        assert op.identity == "cursor"
        assert op.mailbox == "personal-gmail"
        assert op.mailbox_account == "personal-primary"
        assert op.recipient == "support@cursor.com"
        assert op.subject == "hello from identity layer"
        assert op.body == "please take a look"
        assert op.outbound_message_id == outbound_rfc822_message_id("send-happy")
        sent = client.messages[op.provider_message_id]
        assert payload["message_id"] != op.provider_message_id
        assert payload["thread_id"] != op.provider_thread_id
        assert sent["to"] == REVERSE_ALIAS
        assert sent["to"] != "support@cursor.com"
        assert sent["subject"] == "hello from identity layer"
        assert sent["body"] == "please take a look"
        assert sent["rfc_message_id"] == op.outbound_message_id
        case = store.get("ticket")
        assert case is not None
        assert case.reverse_alias == REVERSE_ALIAS
        assert case.simplelogin_contact_id == 7
        agent_case = case.to_agent_dict()
        _assert_agent_clean(agent_case)
        _assert_agent_clean(op.to_agent_dict())
        _assert_agent_clean(op.to_dict())


def test_omit_case_id_atomically_creates_case(tmp_path: Path) -> None:
    mapping, adapter, client, session = _setup(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        result = send_mail(
            store,
            _intent(request_id="send-new-case"),
            mapping=mapping,
            transport=adapter,
            session=session,
        )
        payload = _assert_agent_success(result)
        case = store.get(payload["case_id"])
        assert case is not None
        assert case.status == "open"
        assert case.identity == "cursor"
        assert case.recipient == "support@cursor.com"
        op = store.get_operation("send-new-case")
        assert op is not None
        assert case.gmail_thread_id == op.provider_thread_id
        assert case.gmail_thread_id != payload["thread_id"]
        assert client.send_calls == 1
        assert client.reply_calls == 0
        assert op.case_id == payload["case_id"]


def test_unusable_case_fails_before_contact_or_send(tmp_path: Path) -> None:
    mapping, adapter, client, session = _setup(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "closed",
            identity="cursor",
            recipient="support@cursor.com",
            status="resolved",
            agent="grok-bot",
        )
        with pytest.raises(CaseNotUsableError) as exc:
            send_mail(
                store,
                _intent(request_id="send-resolved", case_id="closed"),
                mapping=mapping,
                transport=adapter,
                session=session,
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "case_not_usable"
        assert store.get_operation("send-resolved") is None
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        assert client.reply_calls == 0


def test_empty_reverse_alias_fails_closed_without_leaking_internal_terms(
    tmp_path: Path,
) -> None:
    """SimpleLogin returning no reverse-alias address must fail closed with a
    generic Agent-safe message. It must not name ``prepare_send`` or
    ``reverse-alias`` (regression: these leaked through ``to_agent_dict``
    because the redaction needle list only matched ``reverse_alias`` with an
    underscore, not the hyphenated form used in the error message).
    """
    mapping, adapter, client, _session = _setup(tmp_path)
    broken_session = FakeSlctlSession(reverse_alias="")
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityConfigError) as exc:
            send_mail(
                store,
                _intent(request_id="send-broken-alias"),
                mapping=mapping,
                transport=adapter,
                session=broken_session,
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        blob = str(payload).lower()
        assert "prepare_send" not in blob
        assert "reverse-alias" not in blob
        assert "reverse_alias" not in blob
        assert client.send_calls == 0


def test_request_id_idempotent_replay_does_not_resend(tmp_path: Path) -> None:
    mapping, adapter, client, session = _setup(tmp_path)
    intent = _intent(request_id="send-idem")
    with CaseStore(tmp_path / "cases.db") as store:
        first = send_mail(
            store, intent, mapping=mapping, transport=adapter, session=session
        )
        second = send_mail(
            store, intent, mapping=mapping, transport=adapter, session=session
        )
        assert first.to_dict() == second.to_dict()
        assert client.send_calls == 1
        assert client.reply_calls == 0
        assert len(session.create_contact_calls) == 1
        op = store.get_operation("send-idem")
        assert op is not None
        assert op.state == "sent"
        outbound = [
            mid
            for mid, rec in client.messages.items()
            if str(rec.get("rfc_message_id") or "").startswith("<mi-")
        ]
        assert len(outbound) == 1


def test_in_flight_duplicate_does_not_send(tmp_path: Path) -> None:
    mapping, adapter, client, session = _setup(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        begin_send_mail(
            store,
            _intent(request_id="send-inflight"),
            mapping=mapping,
        )
        claimed = store.claim_operation(
            "send-inflight", from_state="pending", to_state="preparing"
        )
        assert claimed is not None
        with pytest.raises(RequestInFlightError) as exc:
            send_mail(
                store,
                _intent(request_id="send-inflight"),
                mapping=mapping,
                transport=adapter,
                session=session,
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "in_flight"
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        assert client.reply_calls == 0
        op = store.get_operation("send-inflight")
        assert op is not None
        assert op.state == "preparing"


def test_agent_result_redacts_reverse_alias_even_when_transport_has_it(
    tmp_path: Path,
) -> None:
    mapping, adapter, client, session = _setup(tmp_path, leak=True)
    with CaseStore(tmp_path / "cases.db") as store:
        result = send_mail(
            store,
            _intent(request_id="send-redact"),
            mapping=mapping,
            transport=adapter,
            session=session,
        )
        payload = _assert_agent_success(result)
        _assert_agent_clean(result)
        op = store.get_operation("send-redact")
        assert op is not None
        sent = client.messages[op.provider_message_id]
        assert sent["to"] == REVERSE_ALIAS
        assert sent.get("reverse_alias_address") == "reply+secret@simplelogin.co"
        assert sent.get("refresh_token") == "ya29.leak-token"
        # Fake leak payload is on the client record; Agent result must not echo it.
        assert "reverse_alias_address" not in payload
        assert REVERSE_ALIAS not in str(payload)
        assert client.send_calls == 1


def test_uses_slctl_session_not_bare_simplelogin_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mapping, adapter, client, session = _setup(tmp_path)

    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("send_mail must not use SimpleLoginClient")

    monkeypatch.setattr(SimpleLoginClient, "create_contact", boom)
    monkeypatch.setattr("aliaster.slctl._client.SimpleLoginClient.create_contact", boom)

    with CaseStore(tmp_path / "cases.db") as store:
        result = send_mail(
            store,
            _intent(request_id="send-session"),
            mapping=mapping,
            transport=adapter,
            session=session,
        )
        _assert_agent_success(result)
        assert session.create_contact_calls == [("x@example.edu", "support@cursor.com")]
        assert client.send_calls == 1
        assert client.reply_calls == 0


def test_send_mail_rejects_bare_simplelogin_client(tmp_path: Path) -> None:
    mapping, adapter, client, _session = _setup(tmp_path)
    bare = SimpleLoginClient(
        Config(api_key="test-api-key-not-real", base_url="https://app.simplelogin.io")
    )
    try:
        with CaseStore(tmp_path / "cases.db") as store:
            with pytest.raises(TypeError, match="SlctlSession, not SimpleLoginClient"):
                send_mail(
                    store,
                    _intent(request_id="send-bare-client"),
                    mapping=mapping,
                    transport=adapter,
                    session=bare,  # type: ignore[arg-type]
                )
            assert store.get_operation("send-bare-client") is None
        assert client.send_calls == 0
        assert client.reply_calls == 0
    finally:
        bare.close()


def test_prepare_send_is_not_an_agent_tool() -> None:
    assert "prepare_send" not in AGENT_PRODUCT_TOOLS
    assert "prepare_send_transport" not in AGENT_PRODUCT_TOOLS
    assert "prepare-send" not in AGENT_PRODUCT_TOOLS
    assert "contact" not in AGENT_PRODUCT_TOOLS
    assert "send_mail" in AGENT_PRODUCT_TOOLS
    assert "reply_thread" in AGENT_PRODUCT_TOOLS
    import aliaster
    from aliaster.outbound import prepare_send_transport

    assert callable(send_mail)
    assert callable(prepare_send_transport)
    assert not hasattr(aliaster, "prepare_send")
    assert not hasattr(aliaster, "prepare_send_transport")


def test_incomplete_mailbox_fails_closed_before_contact_or_send(tmp_path: Path) -> None:
    yaml = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
"""
    mapping, adapter, client, session = _setup(tmp_path, text=yaml)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityConfigError):
            send_mail(
                store,
                _intent(request_id="send-incomplete"),
                mapping=mapping,
                transport=adapter,
                session=session,
            )
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        assert store.get_operation("send-incomplete") is None


def test_policy_deny_does_not_create_contact_or_send(tmp_path: Path) -> None:
    mapping, adapter, client, session = _setup(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            send_mail(
                store,
                _intent(request_id="send-denied"),
                mapping=mapping,
                transport=adapter,
                session=session,
                policy=_DenyPolicy(),
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "policy_denied"
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        assert client.reply_calls == 0
        op = store.get_operation("send-denied")
        assert op is not None
        assert op.state == "failed"
        assert op.error_code == "policy_denied"


def test_send_mail_intent_has_no_mailbox_override() -> None:
    names = {item.name for item in fields(SendMailIntent)}
    assert "mailbox" not in names
    assert "mailbox_account" not in names
    assert "account" not in names


def test_send_mail_does_not_call_reply_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mapping, adapter, client, session = _setup(tmp_path)

    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("send_mail must not use the reply_thread path")

    monkeypatch.setattr("aliaster.transaction.reply_thread", boom)
    monkeypatch.setattr("aliaster.transaction.begin_reply_thread", boom)

    with CaseStore(tmp_path / "cases.db") as store:
        result = send_mail(
            store,
            _intent(request_id="send-no-reply"),
            mapping=mapping,
            transport=adapter,
            session=session,
        )
        _assert_agent_success(result)
        assert client.reply_calls == 0
        assert client.send_calls == 1
        op = store.get_operation("send-no-reply")
        assert op is not None
        assert op.kind == "send_mail"
        assert op.source_thread_id is None


def _park_send_mail_for_resume(store: CaseStore, request_id: str) -> None:
    """Sonnet B1 setup: persist send_mail with no in-memory transport_to."""
    op = store.get_operation(request_id)
    assert op is not None
    assert op.kind == "send_mail"
    assert op.transport_to is None
    record_failure(store, request_id, error_code="ambiguous_provider_result")
    mark_reconcile_required(store, request_id)
    reloaded = store.get_operation(request_id)
    assert reloaded is not None
    assert reloaded.state == "reconcile_required"
    assert reloaded.transport_to is None
    assert reloaded.recipient == "support@cursor.com"


def test_resume_send_mail_without_session_fails_closed_not_raw_recipient(
    tmp_path: Path,
) -> None:
    """Bare GmailAdapter resume must not To: the external recipient."""
    mapping, adapter, client, session = _setup(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        begin_send_mail(
            store,
            _intent(request_id="send-resume-bare"),
            mapping=mapping,
        )
        _park_send_mail_for_resume(store, "send-resume-bare")
        with pytest.raises(IdentityConfigError) as exc:
            resume_after_unfound_marker(store, "send-resume-bare", adapter)
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        assert client.reply_calls == 0
        assert client.messages == {}
        op = store.get_operation("send-resume-bare")
        assert op is not None
        assert op.state == "reconcile_required"
        assert op.transport_to is None
        _assert_agent_clean(op.to_agent_dict())
        _assert_agent_clean(op.to_dict())
        assert "transport_to" not in op.to_dict()
        assert "transport_to" not in op.to_dict(include_transport=True)


def test_resume_send_mail_reprepares_via_session_not_raw_recipient(
    tmp_path: Path,
) -> None:
    """Resume with SlctlSession re-runs prepare_send; Gmail To: is reverse alias."""
    mapping, adapter, client, session = _setup(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        begin_send_mail(
            store,
            _intent(request_id="send-resume-prep"),
            mapping=mapping,
        )
        _park_send_mail_for_resume(store, "send-resume-prep")
        result = resume_after_unfound_marker(
            store,
            "send-resume-prep",
            adapter,
            session=session,
            mapping=mapping,
        )
        payload = _assert_agent_success(result)
        _assert_agent_clean(payload)
        assert client.send_calls == 1
        assert client.reply_calls == 0
        assert session.create_contact_calls == [("x@example.edu", "support@cursor.com")]
        op = store.get_operation("send-resume-prep")
        assert op is not None
        sent = client.messages[op.provider_message_id]
        assert sent["to"] == REVERSE_ALIAS
        assert sent["to"] != "support@cursor.com"
        op = store.get_operation("send-resume-prep")
        assert op is not None
        assert op.state == "sent"
        _assert_agent_clean(op.to_agent_dict())
        _assert_agent_clean(op.to_dict())
        assert "transport_to" not in op.to_dict()
        assert "transport_to" not in op.to_dict(include_transport=True)
        assert REVERSE_ALIAS not in str(payload)
        assert REVERSE_ALIAS not in str(op.to_agent_dict())
        assert REVERSE_ALIAS not in str(op.to_dict())


def test_execute_outbound_bare_adapter_without_session_fails_closed(
    tmp_path: Path,
) -> None:
    """Reviewer regression: execute_outbound is public API, not only reached
    via send_mail()/resume. A fresh 'pending' send_mail row driven directly
    through a bare GmailAdapter (no session) must fail closed, not silently
    To: the external recipient. Before this fix, this call sent straight to
    the external recipient, bypassing the reverse alias entirely.
    """
    mapping, adapter, client, session = _setup(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(
            store,
            _intent(request_id="send-execute-bare"),
            mapping=mapping,
        )
        assert op.transport_to is None
        with pytest.raises(IdentityConfigError) as exc:
            execute_outbound(store, "send-execute-bare", adapter)
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        assert client.messages == {}
        # Guard fires before any CAS claim: the row is untouched, not
        # stranded mid-flight, so a caller can safely retry with a session.
        stuck = store.get_operation("send-execute-bare")
        assert stuck is not None
        assert stuck.state == "pending"
