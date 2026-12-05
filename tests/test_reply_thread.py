"""Product reply_thread: native Gmail reply, identity inference, no SL writes."""

from __future__ import annotations

from dataclasses import fields
from pathlib import Path

import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    ReplyThreadIntent,
    agent_error_dict,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    CaseNotUsableError,
    IdentityConfigError,
    IdentityMismatchError,
    RequestInFlightError,
)
from aliaster.gmail import FakeGmailClient, GmailAdapter
from aliaster.identities import load_identities
from aliaster.refs import is_message_ref, is_thread_ref
from aliaster.transaction import begin_reply_thread, reply_thread
from tests.helpers import register_inbound_refs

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
    return mapping, adapter, client


def _seed_cursor(adapter: GmailAdapter, client: FakeGmailClient, **kwargs: object) -> dict:
    binding = adapter.resolve_identity("cursor")
    data = {
        "account": binding.runtime_label,
        "to": "x@example.edu",
        "body": "please look at this ticket",
        "subject": "help",
    }
    data.update(kwargs)
    return client.seed_inbound(**data)  # type: ignore[arg-type]


def _intent(**overrides: object) -> ReplyThreadIntent:
    data: dict[str, object] = {
        "request_id": "reply-1",
        "source_thread_id": "gth-1",
        "agent": "grok-bot",
        "body": "on it, thanks",
    }
    data.update(overrides)
    return ReplyThreadIntent(**data)  # type: ignore[arg-type]


def _assert_agent_clean(payload: object) -> None:
    blob = str(payload).lower()
    for key in AGENT_FORBIDDEN_FIELDS:
        if isinstance(payload, dict):
            assert key not in payload
        assert key not in blob
    assert "ya29." not in blob
    assert "simplelogin.co" not in blob
    assert "refresh_token" not in blob
    assert "reverse_alias" not in blob
    assert "alias_id" not in blob
    assert "oauth" not in blob
    assert "simplelogin_contact_id" not in blob
    assert "mailbox_account" not in blob if isinstance(payload, dict) else True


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


def test_happy_native_gmail_reply_preserves_thread(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    inbound = _seed_cursor(adapter, client)
    thread_id = inbound["threadId"]
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "ticket",
            identity="cursor",
            recipient="support@cursor.com",
            status="open",
            agent="grok-bot",
            gmail_thread_id=thread_id,
        )
        thread_ref = register_inbound_refs(store, inbound)[1]
        result = reply_thread(
            store,
            _intent(
                request_id="reply-happy",
                source_thread_id=thread_ref,
                case_id="ticket",
                identity="cursor",
                body="native reply body",
            ),
            mapping=mapping,
            transport=adapter,
        )
        payload = _assert_agent_success(result)
        assert payload["thread_id"] == thread_ref
        assert payload["thread_id"] != thread_id
        assert payload["case_id"] == "ticket"
        assert payload["message_id"] != inbound["id"]
        assert client.reply_calls == 1
        assert client.send_calls == 0
        op = store.get_operation("reply-happy")
        assert op is not None
        assert op.state == "sent"
        assert op.kind == "reply_thread"
        assert op.source_thread_id == thread_id
        assert op.mailbox == "personal-gmail"
        assert op.mailbox_account == "personal-primary"
        assert op.identity == "cursor"
        assert op.body == "native reply body"
        reply_ids = client.threads[thread_id]
        assert inbound["id"] in reply_ids
        bodies = [client.messages[mid].get("body") for mid in reply_ids]
        assert "native reply body" in bodies


def test_identity_omitted_inferred_from_case(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    inbound = _seed_cursor(adapter, client)
    thread_id = inbound["threadId"]
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "ticket",
            identity="cursor",
            status="waiting",
            agent="grok-bot",
            gmail_thread_id=thread_id,
        )
        thread_ref = register_inbound_refs(store, inbound)[1]
        result = reply_thread(
            store,
            _intent(
                request_id="reply-infer-case",
                source_thread_id=thread_ref,
                case_id="ticket",
            ),
            mapping=mapping,
            transport=adapter,
        )
        payload = _assert_agent_success(result)
        assert payload["case_id"] == "ticket"
        op = store.get_operation("reply-infer-case")
        assert op is not None
        assert op.identity == "cursor"
        assert client.reply_calls == 1


def test_identity_and_case_omitted_inferred_from_thread(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    inbound = _seed_cursor(adapter, client)
    thread_id = inbound["threadId"]
    with CaseStore(tmp_path / "cases.db") as store:
        thread_ref = register_inbound_refs(store, inbound)[1]
        result = reply_thread(
            store,
            _intent(
                request_id="reply-infer-thread",
                source_thread_id=thread_ref,
            ),
            mapping=mapping,
            transport=adapter,
        )
        payload = _assert_agent_success(result)
        assert payload["thread_id"] == thread_ref
        case = store.get(payload["case_id"])
        assert case is not None
        assert case.status == "open"
        assert case.identity == "cursor"
        assert case.gmail_thread_id == thread_id
        op = store.get_operation("reply-infer-thread")
        assert op is not None
        assert op.identity == "cursor"
        assert op.mailbox == "personal-gmail"
        assert op.case_id == payload["case_id"]
        assert client.reply_calls == 1
        assert client.send_calls == 0


def test_explicit_identity_mismatch_fails_closed(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    inbound = _seed_cursor(adapter, client)
    thread_id = inbound["threadId"]
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "ticket",
            identity="cursor",
            status="open",
            agent="grok-bot",
            gmail_thread_id=thread_id,
        )
        thread_ref = register_inbound_refs(store, inbound)[1]
        with pytest.raises(IdentityMismatchError) as exc:
            reply_thread(
                store,
                _intent(
                    request_id="reply-mismatch",
                    source_thread_id=thread_ref,
                    case_id="ticket",
                    identity="github",
                ),
                mapping=mapping,
                transport=adapter,
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "identity_mismatch"
        assert store.get_operation("reply-mismatch") is None
        assert client.reply_calls == 0
        assert client.send_calls == 0


def test_explicit_identity_mismatch_vs_thread_without_case(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    inbound = _seed_cursor(adapter, client)
    thread_id = inbound["threadId"]
    with CaseStore(tmp_path / "cases.db") as store:
        thread_ref = register_inbound_refs(store, inbound)[1]
        with pytest.raises(IdentityMismatchError) as exc:
            reply_thread(
                store,
                _intent(
                    request_id="reply-mismatch-thread",
                    source_thread_id=thread_ref,
                    identity="github",
                ),
                mapping=mapping,
                transport=adapter,
            )
        assert agent_error_dict(exc.value)["error"] == "identity_mismatch"
        assert client.reply_calls == 0


def test_reply_does_not_create_simplelogin_contact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mapping, adapter, client = _setup(tmp_path)
    inbound = _seed_cursor(adapter, client)
    thread_id = inbound["threadId"]

    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("reply_thread must not create a SimpleLogin contact")

    monkeypatch.setattr("aliaster.outbound.prepare_send_transport", boom)
    monkeypatch.setattr("aliaster.transaction.prepare_send_transport", boom)
    monkeypatch.setattr("aliaster.slctl.session.SlctlSession.create_contact", boom)
    monkeypatch.setattr("aliaster.slctl._client.SimpleLoginClient.create_contact", boom)

    with CaseStore(tmp_path / "cases.db") as store:
        thread_ref = register_inbound_refs(store, inbound)[1]
        result = reply_thread(
            store,
            _intent(request_id="reply-no-sl", source_thread_id=thread_ref),
            mapping=mapping,
            transport=adapter,
        )
        _assert_agent_success(result)
        op = store.get_operation("reply-no-sl")
        assert op is not None
        dump = op.to_dict(include_transport=True)
        assert "simplelogin_contact_id" not in dump
        assert "alias_id" not in dump
        assert "reverse_alias" not in dump
        assert client.reply_calls == 1
        assert client.send_calls == 0


def test_request_id_idempotent_replay_does_not_resend(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    inbound = _seed_cursor(adapter, client)
    thread_id = inbound["threadId"]
    with CaseStore(tmp_path / "cases.db") as store:
        thread_ref = register_inbound_refs(store, inbound)[1]
        intent = _intent(request_id="reply-idem", source_thread_id=thread_ref, body="once")
        first = reply_thread(store, intent, mapping=mapping, transport=adapter)
        second = reply_thread(store, intent, mapping=mapping, transport=adapter)
        assert first.to_dict() == second.to_dict()
        assert client.reply_calls == 1
        assert client.send_calls == 0
        op = store.get_operation("reply-idem")
        assert op is not None
        assert op.state == "sent"
        outbound = [
            mid
            for mid in client.threads[thread_id]
            if str(client.messages[mid].get("rfc_message_id") or "").startswith("<mi-")
        ]
        assert len(outbound) == 1


def test_unusable_case_fails_before_send(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    inbound = _seed_cursor(adapter, client)
    thread_id = inbound["threadId"]
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "closed",
            identity="cursor",
            status="resolved",
            agent="grok-bot",
            gmail_thread_id=thread_id,
        )
        thread_ref = register_inbound_refs(store, inbound)[1]
        with pytest.raises(CaseNotUsableError) as exc:
            reply_thread(
                store,
                _intent(
                    request_id="reply-resolved",
                    source_thread_id=thread_ref,
                    case_id="closed",
                ),
                mapping=mapping,
                transport=adapter,
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "case_not_usable"
        assert store.get_operation("reply-resolved") is None
        assert client.reply_calls == 0


def test_archived_case_fails_closed(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    inbound = _seed_cursor(adapter, client)
    thread_id = inbound["threadId"]
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "old",
            identity="cursor",
            status="archived",
            agent="grok-bot",
        )
        thread_ref = register_inbound_refs(store, inbound)[1]
        with pytest.raises(CaseNotUsableError):
            reply_thread(
                store,
                _intent(
                    request_id="reply-archived",
                    source_thread_id=thread_ref,
                    case_id="old",
                ),
                mapping=mapping,
                transport=adapter,
            )
        assert client.reply_calls == 0


def test_agent_result_redacts_provider_leaks(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path, leak=True)
    inbound = _seed_cursor(adapter, client)
    thread_id = inbound["threadId"]
    with CaseStore(tmp_path / "cases.db") as store:
        thread_ref = register_inbound_refs(store, inbound)[1]
        result = reply_thread(
            store,
            _intent(request_id="reply-redact", source_thread_id=thread_ref),
            mapping=mapping,
            transport=adapter,
        )
        payload = _assert_agent_success(result)
        _assert_agent_clean(result)
        assert "reverse_alias_address" not in payload
        assert client.reply_calls == 1


def test_in_flight_duplicate_does_not_send(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    inbound = _seed_cursor(adapter, client)
    thread_id = inbound["threadId"]
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "ticket",
            identity="cursor",
            status="open",
            agent="grok-bot",
            gmail_thread_id=thread_id,
        )
        begin_reply_thread(
            store,
            _intent(
                request_id="reply-inflight",
                source_thread_id=thread_id,
                case_id="ticket",
            ),
            mapping=mapping,
        )
        claimed = store.claim_operation(
            "reply-inflight", from_state="pending", to_state="preparing"
        )
        assert claimed is not None
        with pytest.raises(RequestInFlightError) as exc:
            reply_thread(
                store,
                _intent(
                    request_id="reply-inflight",
                    source_thread_id=thread_id,
                    case_id="ticket",
                ),
                mapping=mapping,
                transport=adapter,
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "in_flight"
        assert client.reply_calls == 0
        assert client.send_calls == 0
        op = store.get_operation("reply-inflight")
        assert op is not None
        assert op.state == "preparing"
        assert op.source_thread_id == thread_id
        assert op.mailbox == "personal-gmail"


def test_incomplete_mailbox_fails_closed(tmp_path: Path) -> None:
    yaml = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
"""
    mapping, adapter, client = _setup(tmp_path, text=yaml)
    inbound = client.seed_inbound(account="personal-primary", to="x@example.edu")
    with CaseStore(tmp_path / "cases.db") as store:
        thread_ref = register_inbound_refs(store, inbound)[1]
        with pytest.raises(IdentityConfigError):
            reply_thread(
                store,
                _intent(
                    request_id="reply-incomplete",
                    source_thread_id=thread_ref,
                ),
                mapping=mapping,
                transport=adapter,
            )
        assert client.reply_calls == 0
        assert store.get_operation("reply-incomplete") is None


def test_reply_intent_has_no_mailbox_override() -> None:
    names = {item.name for item in fields(ReplyThreadIntent)}
    assert "mailbox" not in names
    assert "mailbox_account" not in names
    assert "account" not in names
