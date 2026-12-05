"""Service-owned opaque message/thread refs (M3 leftover)."""

from __future__ import annotations

from pathlib import Path

import pytest

from aliaster.agent import (
    AgentSendResult,
    GetThreadIntent,
    ReplyThreadIntent,
    SearchMailIntent,
    SendMailIntent,
    assert_agent_payload,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    IdentityConfigError,
    InvalidMailRefError,
    MailRefAmbiguousError,
    MailRefNotFoundError,
)
from aliaster.gmail import FakeGmailClient, GmailAdapter
from aliaster.identities import load_identities
from aliaster.read import get_thread, search_mail
from aliaster.refs import (
    KIND_THREAD,
    is_message_ref,
    is_thread_ref,
    looks_like_provider_mail_id,
    mint_message_ref,
    mint_thread_ref,
    parse_message_ref,
    parse_thread_ref,
)
from aliaster.transaction import reply_thread, send_mail
from tests.helpers import register_inbound_refs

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

GMAIL_MESSAGE = "18c4e2a1b3d4f567"
GMAIL_THREAD = "18c4e2a1b3d4f568"

REVERSE_ALIAS = "reply+secret@simplelogin.co"


class FakeSlctlSession:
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


def _mapping(tmp_path: Path):
    path = tmp_path / "identities.yaml"
    path.write_text(YAML, encoding="utf-8")
    return load_identities(path)


def _setup(tmp_path: Path):
    mapping = _mapping(tmp_path)
    client = FakeGmailClient()
    adapter = GmailAdapter(mapping, client=client)
    return mapping, adapter, client


def _assert_no_gmail_shapes(payload: object) -> None:
    assert_agent_payload(payload)
    if isinstance(payload, dict):
        for key in ("message_id", "thread_id"):
            value = payload.get(key)
            if isinstance(value, str) and value:
                assert not looks_like_provider_mail_id(value)
                if key == "message_id":
                    assert is_message_ref(value)
                if key == "thread_id":
                    assert is_thread_ref(value)
        for nested in payload.values():
            _assert_no_gmail_shapes(nested)
        return
    if isinstance(payload, (list, tuple)):
        for item in payload:
            _assert_no_gmail_shapes(item)


def test_scheme_is_service_owned_not_gmail() -> None:
    message = mint_message_ref()
    thread = mint_thread_ref()
    assert is_message_ref(message)
    assert is_thread_ref(thread)
    assert message != thread
    assert not looks_like_provider_mail_id(message)
    assert not looks_like_provider_mail_id(thread)
    assert looks_like_provider_mail_id(GMAIL_MESSAGE)
    assert looks_like_provider_mail_id(GMAIL_THREAD)
    assert looks_like_provider_mail_id("gmsg-1")
    assert looks_like_provider_mail_id("gth-9")
    assert looks_like_provider_mail_id("<mi-abc@aliaster.invalid>")
    with pytest.raises(InvalidMailRefError):
        parse_thread_ref(GMAIL_THREAD)
    with pytest.raises(InvalidMailRefError):
        parse_message_ref("gmsg-1")
    with pytest.raises(InvalidMailRefError):
        parse_thread_ref(message)
    assert parse_message_ref(message) == message
    assert parse_thread_ref(thread) == thread


def test_store_bidirectional_map_reuses_and_fail_closed(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        first = store.ensure_mail_ref(
            kind=KIND_THREAD,
            provider="gmail",
            provider_id=GMAIL_THREAD,
            mailbox_account="personal-primary",
        )
        again = store.ensure_mail_ref(
            kind=KIND_THREAD,
            provider="gmail",
            provider_id=GMAIL_THREAD,
            mailbox_account="personal-primary",
        )
        assert first == again
        binding = store.resolve_thread_ref(first)
        assert binding.provider_id == GMAIL_THREAD
        assert binding.kind == KIND_THREAD
        with pytest.raises(RuntimeError, match="not Agent-visible"):
            binding.to_agent_dict()
        missing = mint_thread_ref()
        with pytest.raises(MailRefNotFoundError):
            store.resolve_thread_ref(missing)
        with pytest.raises(InvalidMailRefError):
            store.resolve_thread_ref(GMAIL_THREAD)
        store._conn.execute(
            "INSERT INTO mail_refs (service_ref, kind, provider, provider_id, "
            "mailbox_account, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                mint_thread_ref(),
                KIND_THREAD,
                "gmail",
                GMAIL_THREAD,
                "other-account",
                "2026-01-01T00:00:00+00:00",
            ),
        )
        store._conn.commit()
        with pytest.raises(MailRefAmbiguousError):
            store.lookup_mail_ref(
                kind=KIND_THREAD, provider="gmail", provider_id=GMAIL_THREAD
            )


def test_agent_payload_omits_gmail_shapes_when_map_exists(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path)
    seeded = client.seed_inbound(
        account="personal-primary",
        to="x@example.edu",
        sender="support@cursor.com",
        subject="help with ultra",
        body="please look at this ticket",
        thread_id=GMAIL_THREAD,
        message_id=GMAIL_MESSAGE,
        labels=("INBOX",),
    )
    assert seeded["id"] == GMAIL_MESSAGE
    assert seeded["threadId"] == GMAIL_THREAD
    with CaseStore(tmp_path / "cases.db") as store:
        result = search_mail(
            SearchMailIntent(query="ultra", identity="cursor"),
            adapter=adapter,
            store=store,
        )
        payload = result.to_dict()
        _assert_no_gmail_shapes(payload)
        blob = str(payload)
        assert GMAIL_MESSAGE not in blob
        assert GMAIL_THREAD not in blob
        hit = payload["results"][0]
        thread = get_thread(
            GetThreadIntent(thread_id=hit["thread_id"], identity="cursor"),
            adapter=adapter,
            store=store,
        )
        thread_payload = thread.to_dict()
        _assert_no_gmail_shapes(thread_payload)
        assert thread_payload["thread_id"] == hit["thread_id"]
        assert thread_payload["messages"][0]["message_id"] == hit["message_id"]
        assert GMAIL_MESSAGE not in str(thread_payload)
        assert GMAIL_THREAD not in str(thread_payload)


def test_reply_and_get_by_opaque_ref(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    seeded = client.seed_inbound(
        account="personal-primary",
        to="x@example.edu",
        sender="support@cursor.com",
        subject="help",
        body="please look",
        thread_id=GMAIL_THREAD,
        message_id=GMAIL_MESSAGE,
    )
    with CaseStore(tmp_path / "cases.db") as store:
        message_ref, thread_ref = register_inbound_refs(store, seeded)
        got = get_thread(
            GetThreadIntent(thread_id=thread_ref, identity="cursor"),
            adapter=adapter,
            store=store,
        )
        assert got.thread_id == thread_ref
        result = reply_thread(
            store,
            ReplyThreadIntent(
                request_id="reply-opaque",
                source_thread_id=thread_ref,
                agent="grok-bot",
                identity="cursor",
                body="on it",
            ),
            mapping=mapping,
            transport=adapter,
        )
        payload = result.to_dict()
        _assert_no_gmail_shapes(payload)
        assert payload["thread_id"] == thread_ref
        assert payload["message_id"] != message_ref
        assert is_message_ref(payload["message_id"])
        op = store.get_operation("reply-opaque")
        assert op is not None
        assert op.provider_thread_id == GMAIL_THREAD
        assert op.source_thread_id == GMAIL_THREAD
        assert GMAIL_THREAD not in str(payload)
        assert GMAIL_MESSAGE not in str(payload)


def test_unknown_ref_fail_closed(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    client.seed_inbound(
        account="personal-primary",
        to="x@example.edu",
        sender="support@cursor.com",
        body="ticket",
    )
    unknown = mint_thread_ref()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(MailRefNotFoundError) as missing:
            get_thread(
                GetThreadIntent(thread_id=unknown, identity="cursor"),
                adapter=adapter,
                store=store,
            )
        payload = missing.value.to_agent_dict()
        assert_agent_payload(payload)
        assert payload["error"] == "mail_ref_not_found"
        assert GMAIL_THREAD not in str(payload)
        with pytest.raises(InvalidMailRefError) as invalid:
            get_thread(
                GetThreadIntent(thread_id=GMAIL_THREAD, identity="cursor"),
                adapter=adapter,
                store=store,
            )
        assert invalid.value.to_agent_dict()["error"] == "invalid_mail_ref"
        with pytest.raises(InvalidMailRefError):
            reply_thread(
                store,
                ReplyThreadIntent(
                    request_id="reply-gmail-id",
                    source_thread_id="gth-1",
                    agent="grok-bot",
                    identity="cursor",
                    body="nope",
                ),
                mapping=mapping,
                transport=adapter,
            )


def test_send_mail_returns_opaque_refs_not_gmail_ids(tmp_path: Path) -> None:
    mapping, adapter, client = _setup(tmp_path)
    session = FakeSlctlSession()
    with CaseStore(tmp_path / "cases.db") as store:
        result = send_mail(
            store,
            SendMailIntent(
                request_id="send-opaque",
                identity="cursor",
                recipient="support@cursor.com",
                agent="grok-bot",
                subject="hello",
                body="body",
            ),
            mapping=mapping,
            transport=adapter,
            session=session,
        )
        payload = result.to_dict()
        _assert_no_gmail_shapes(payload)
        op = store.get_operation("send-opaque")
        assert op is not None
        assert op.provider_message_id
        assert op.provider_thread_id
        assert payload["message_id"] != op.provider_message_id
        assert payload["thread_id"] != op.provider_thread_id
        assert op.provider_message_id.startswith("gmsg-")
        replay = AgentSendResult.from_operation(op)
        assert replay.to_dict() == payload
        hits = search_mail(
            SearchMailIntent(query="hello", identity="cursor"),
            adapter=adapter,
            store=store,
        )
        assert hits.results[0].message_id == payload["message_id"]
        assert hits.results[0].thread_id == payload["thread_id"]


def test_missing_store_fail_closed_rather_than_leaking(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path)
    client.seed_inbound(
        account="personal-primary",
        to="x@example.edu",
        sender="support@cursor.com",
        body="ticket",
        subject="ultra",
    )
    with pytest.raises(IdentityConfigError, match="case store"):
        search_mail(
            SearchMailIntent(query="ultra", identity="cursor"),
            adapter=adapter,
        )
