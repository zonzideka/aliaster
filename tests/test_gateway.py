"""M4 Policy Gateway: send_mode gating, fail-closed, capability interaction."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    GetThreadIntent,
    ReplyThreadIntent,
    SearchMailIntent,
    SendMailIntent,
    agent_error_dict,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import SendPolicyDenied
from aliaster.gateway import (
    OPERATION_READ,
    OPERATION_REPLY,
    OPERATION_SEND,
    PATH_NATIVE_REPLY,
    PATH_REVERSE_ALIAS,
    PolicyGateway,
)
from aliaster.gmail import FakeGmailClient, GmailAdapter
from aliaster.identities import Identity, load_identities
from aliaster.outbound import prepare_send_transport
from aliaster.policy import (
    CODE_DENY_ALLOWLIST,
    CODE_DENY_CAPABILITY,
    CODE_DENY_GRANT,
    CODE_DENY_SEND_MODE,
    AllowAllPolicy,
)
from aliaster.transaction import (
    begin_reply_thread,
    begin_send_mail,
    reply_thread,
    send_mail,
)
from tests.helpers import register_inbound_refs

REVERSE_ALIAS = "reply+secret@simplelogin.co"

POLICY = """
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

BASE = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
    send_mode: {mode}
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
"""


class _CountingClient(FakeGmailClient):
    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.send_calls = 0
        self.reply_calls = 0

    def send_message(self, **kwargs: object) -> dict:  # type: ignore[override]
        self.send_calls += 1
        return super().send_message(**kwargs)  # type: ignore[arg-type]

    def reply_message(self, **kwargs: object) -> dict:  # type: ignore[override]
        self.reply_calls += 1
        return super().reply_message(**kwargs)  # type: ignore[arg-type]


class FakeSlctlSession:
    def __init__(self) -> None:
        self.create_contact_calls: list[tuple[str, str]] = []

    def create_contact(self, identifier: str, contact: str) -> dict[str, object]:
        self.create_contact_calls.append((identifier, contact))
        return {
            "id": 7,
            "reverse_alias_address": REVERSE_ALIAS,
            "existed": False,
        }


def _write(tmp_path: Path, mode: str, extra: str = POLICY) -> Path:
    path = tmp_path / "identities.yaml"
    path.write_text(BASE.format(mode=mode) + extra, encoding="utf-8")
    return path


def _mapping(tmp_path: Path, mode: str = "allow", extra: str = POLICY):
    return load_identities(_write(tmp_path, mode, extra))


def _send_intent(**overrides: object) -> SendMailIntent:
    data: dict[str, object] = {
        "request_id": "gw-send-1",
        "identity": "cursor",
        "recipient": "support@cursor.com",
        "agent": "grok-bot",
        "subject": "hello",
        "body": "body",
    }
    data.update(overrides)
    return SendMailIntent(**data)  # type: ignore[arg-type]


def _reply_intent(**overrides: object) -> ReplyThreadIntent:
    data: dict[str, object] = {
        "request_id": "gw-reply-1",
        "source_thread_id": "thread-1",
        "agent": "grok-bot",
        "identity": "cursor",
        "body": "thanks",
    }
    data.update(overrides)
    return ReplyThreadIntent(**data)  # type: ignore[arg-type]


def _assert_agent_clean(payload: object) -> None:
    blob = str(payload).lower()
    for key in AGENT_FORBIDDEN_FIELDS:
        if isinstance(payload, dict):
            assert key not in payload
        assert key not in blob
    assert "simplelogin.co" not in blob
    assert REVERSE_ALIAS.lower() not in blob
    assert "alias_id" not in blob
    assert "api_key" not in blob


def test_allow_permits_send_and_reply_paths() -> None:
    ident = Identity(
        name="cursor",
        alias="x@example.edu",
        mailbox="personal-gmail",
        send_mode="allow",
    )
    gw = PolicyGateway(send_policy=AllowAllPolicy())
    send = gw.authorize(_send_intent(), identity=ident, operation=OPERATION_SEND)
    assert send.allowed is True
    assert send.outbound_path == PATH_REVERSE_ALIAS
    assert send.create_contact is True
    reply = gw.authorize(_reply_intent(), identity=ident, operation=OPERATION_REPLY)
    assert reply.allowed is True
    assert reply.outbound_path == PATH_NATIVE_REPLY
    assert reply.create_contact is False


def test_reply_only_blocks_new_thread_without_quota(tmp_path: Path) -> None:
    extra = """
policy:
  timezone: UTC
  grants:
    grok-bot: [SEND, REPLY]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 1
"""
    mapping = _mapping(tmp_path, "reply-only", extra)
    session = FakeSlctlSession()
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            send_mail(
                store,
                _send_intent(),
                mapping=mapping,
                transport=adapter,
                session=session,
            )
        assert exc.value.policy_code == CODE_DENY_SEND_MODE
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        utc_date = datetime.now(timezone.utc).date().isoformat()
        assert store.agent_quota_used("grok-bot", utc_date) == 0
        op = store.get_operation("gw-send-1")
        assert op is not None
        assert op.state == "failed"
        assert "deny_send_mode" in (op.policy_decision or "")


def test_reply_only_allows_native_reply_without_contact(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, "reply-only")
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    session = FakeSlctlSession()
    seeded = client.seed_inbound(
        account="personal-primary",
        to="x@example.edu",
        sender="support@cursor.com",
        body="ticket",
        subject="help",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        thread_ref = register_inbound_refs(store, seeded)[1]
        result = reply_thread(
            store,
            _reply_intent(source_thread_id=thread_ref),
            mapping=mapping,
            transport=adapter,
        )
        assert result.thread_id == thread_ref
        assert result.thread_id != seeded["threadId"]
        assert session.create_contact_calls == []
        assert client.reply_calls == 1
        assert client.send_calls == 0


def test_new_thread_blocks_reply(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, "new-thread")
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    seeded = client.seed_inbound(
        account="personal-primary",
        to="x@example.edu",
        sender="support@cursor.com",
        body="ticket",
        subject="help",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        thread_ref = register_inbound_refs(store, seeded)[1]
        with pytest.raises(SendPolicyDenied) as exc:
            reply_thread(
                store,
                _reply_intent(source_thread_id=thread_ref),
                mapping=mapping,
                transport=adapter,
            )
        assert exc.value.policy_code == CODE_DENY_SEND_MODE
        assert client.reply_calls == 0


def test_new_thread_allows_send_mail_reverse_alias(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, "new-thread")
    session = FakeSlctlSession()
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    with CaseStore(tmp_path / "cases.db") as store:
        result = send_mail(
            store,
            _send_intent(),
            mapping=mapping,
            transport=adapter,
            session=session,
        )
        assert result.message_id
        assert session.create_contact_calls == [("x@example.edu", "support@cursor.com")]
        assert client.send_calls == 1
        assert client.reply_calls == 0


def test_created_identity_is_not_agent_usable() -> None:
    ident = Identity(
        name="cursor",
        alias="x@example.edu",
        mailbox="personal-gmail",
        send_mode="allow",
        state="CREATED",
    )
    gw = PolicyGateway(send_policy=AllowAllPolicy())
    send = gw.authorize(_send_intent(), identity=ident, operation=OPERATION_SEND)
    assert send.allowed is False
    assert send.code == "deny_binding"
    read = gw.authorize(
        SearchMailIntent(query="inbox", identity="cursor", agent="grok-bot"),
        identity=ident,
        operation=OPERATION_READ,
    )
    assert read.allowed is False
    assert read.code == "deny_binding"


def test_unknown_send_mode_fails_closed() -> None:
    ident = Identity(
        name="cursor",
        alias="x@example.edu",
        mailbox="personal-gmail",
        send_mode="telepathy",
    )
    gw = PolicyGateway(send_policy=AllowAllPolicy())
    decision = gw.authorize(_send_intent(), identity=ident, operation=OPERATION_SEND)
    assert decision.allowed is False
    assert decision.code == CODE_DENY_SEND_MODE
    assert decision.outbound_path is None


def test_missing_binding_fails_closed() -> None:
    ident = Identity(name="cursor", alias="", mailbox="")
    gw = PolicyGateway(send_policy=AllowAllPolicy())
    decision = gw.authorize(_send_intent(), identity=ident, operation=OPERATION_SEND)
    assert decision.allowed is False
    assert decision.code == "deny_binding"


def test_cloudflare_lacks_initiate_capability(tmp_path: Path) -> None:
    yaml = """
alias_providers:
  cf:
    driver: cloudflare
identities:
  inbound:
    alias: in@example.edu
    mailbox: personal-gmail
    alias_provider: cf
    send_mode: allow
    state: CREATED
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
"""
    path = tmp_path / "identities.yaml"
    path.write_text(yaml, encoding="utf-8")
    mapping = load_identities(path)
    ident = Identity(
        name="inbound",
        alias="in@example.edu",
        mailbox="personal-gmail",
        alias_provider="cf",
        send_mode="allow",
        state="ACTIVE",
    )
    gw = PolicyGateway(mapping, AllowAllPolicy())
    decision = gw.authorize(_send_intent(), identity=ident, operation=OPERATION_SEND)
    assert decision.allowed is False
    assert decision.code == CODE_DENY_CAPABILITY
    reply = gw.authorize(_reply_intent(), identity=ident, operation=OPERATION_REPLY)
    assert reply.allowed is False
    assert reply.code == CODE_DENY_CAPABILITY


def test_prepare_send_respects_reply_only(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, "reply-only")
    session = FakeSlctlSession()
    with pytest.raises(SendPolicyDenied) as exc:
        prepare_send_transport("cursor", "support@cursor.com", session=session, mapping=mapping)
    assert exc.value.policy_code == CODE_DENY_SEND_MODE
    assert session.create_contact_calls == []


def test_send_does_not_fall_back_to_another_identity(tmp_path: Path) -> None:
    yaml = """
identities:
  shopping:
    alias: shop@example.edu
    mailbox: personal-gmail
    send_mode: reply-only
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
    send_mode: allow
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
""" + POLICY
    path = tmp_path / "identities.yaml"
    path.write_text(yaml, encoding="utf-8")
    mapping = load_identities(path)
    session = FakeSlctlSession()
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            send_mail(
                store,
                _send_intent(identity="shopping"),
                mapping=mapping,
                transport=adapter,
                session=session,
            )
        assert exc.value.policy_code == CODE_DENY_SEND_MODE
        assert session.create_contact_calls == []
        assert client.send_calls == 0


def test_read_grant_required_when_agent_present(tmp_path: Path) -> None:
    extra = """
policy:
  timezone: UTC
  grants:
    grok-bot: [SEND]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 10
"""
    mapping = _mapping(tmp_path, "allow", extra)
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    seeded = client.seed_inbound(
        account="personal-primary",
        to="x@example.edu",
        sender="support@cursor.com",
        body="ticket",
        subject="help",
    )
    from aliaster.read import get_thread, search_mail

    with pytest.raises(SendPolicyDenied) as exc:
        get_thread(
            GetThreadIntent(
                thread_id=seeded["threadId"],
                identity="cursor",
                agent="grok-bot",
            ),
            adapter=adapter,
        )
    assert exc.value.policy_code == CODE_DENY_GRANT
    with pytest.raises(SendPolicyDenied) as search_exc:
        search_mail(
            SearchMailIntent(query="ultra", identity="cursor", agent="grok-bot"),
            adapter=adapter,
        )
    assert search_exc.value.policy_code == CODE_DENY_GRANT


def test_begin_send_mail_records_outbound_path(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, "allow")
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(store, _send_intent(), mapping=mapping)
        assert op.state == "pending"
        assert PATH_REVERSE_ALIAS in (op.policy_decision or "")
        assert "create_contact" in (op.policy_decision or "")


def test_begin_reply_records_native_path(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, "allow")
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_reply_thread(store, _reply_intent(), mapping=mapping)
        assert op.state == "pending"
        assert PATH_NATIVE_REPLY in (op.policy_decision or "")
        assert '"create_contact":false' in (op.policy_decision or "").replace(" ", "")


def test_send_mode_allow_still_enforces_allowlist(tmp_path: Path) -> None:
    """Gateway must not weaken existing SEND allowlist when send_mode is allow."""
    mapping = _mapping(tmp_path, "allow")
    session = FakeSlctlSession()
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            send_mail(
                store,
                _send_intent(recipient="evil@not-allowlisted.test"),
                mapping=mapping,
                transport=adapter,
                session=session,
            )
        assert exc.value.policy_code == CODE_DENY_ALLOWLIST
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert session.create_contact_calls == []
        assert client.send_calls == 0


def test_read_only_blocks_send_and_reply_without_quota(tmp_path: Path) -> None:
    extra = """
policy:
  timezone: UTC
  grants:
    grok-bot: [SEND, REPLY, READ]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 1
"""
    mapping = _mapping(tmp_path, "read-only", extra)
    session = FakeSlctlSession()
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    rec = mapping.registry.resolve("cursor")
    assert rec.state == "ACTIVE"
    assert mapping.registry.capabilities_allow_active(rec) is True
    seeded = client.seed_inbound(
        account="personal-primary",
        to="x@example.edu",
        sender="support@cursor.com",
        body="ticket",
        subject="help",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        thread_ref = register_inbound_refs(store, seeded)[1]
        with pytest.raises(SendPolicyDenied) as send_exc:
            send_mail(
                store,
                _send_intent(),
                mapping=mapping,
                transport=adapter,
                session=session,
            )
        assert send_exc.value.policy_code == CODE_DENY_SEND_MODE
        payload = agent_error_dict(send_exc.value)
        _assert_agent_clean(payload)
        with pytest.raises(SendPolicyDenied) as reply_exc:
            reply_thread(
                store,
                _reply_intent(source_thread_id=thread_ref),
                mapping=mapping,
                transport=adapter,
            )
        assert reply_exc.value.policy_code == CODE_DENY_SEND_MODE
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        assert client.reply_calls == 0
        utc_date = datetime.now(timezone.utc).date().isoformat()
        assert store.agent_quota_used("grok-bot", utc_date) == 0


def test_read_only_allows_get_thread_and_search(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, "read-only")
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    seeded = client.seed_inbound(
        account="personal-primary",
        to="x@example.edu",
        sender="support@cursor.com",
        body="ultra ticket",
        subject="help",
    )
    from aliaster.read import get_thread, search_mail

    with CaseStore(tmp_path / "cases.db") as store:
        thread_ref = register_inbound_refs(store, seeded)[1]
        thread = get_thread(
            GetThreadIntent(
                thread_id=thread_ref,
                identity="cursor",
                agent="grok-bot",
            ),
            adapter=adapter,
            store=store,
        )
        hits = search_mail(
            SearchMailIntent(query="ultra", identity="cursor", agent="grok-bot"),
            adapter=adapter,
            store=store,
        )
    assert thread.identity == "cursor"
    assert thread.thread_id == thread_ref
    assert hits.results
    _assert_agent_clean(thread.to_dict())
    _assert_agent_clean(hits.to_dict())


def test_mcp_catalog_still_four_tools() -> None:
    from aliaster.agent import MAIL_MCP_TOOLS
    from aliaster.mail_contract import TOOL_SCHEMAS

    assert MAIL_MCP_TOOLS == (
        "mail.send_mail",
        "mail.reply_thread",
        "mail.search_mail",
        "mail.get_thread",
    )
    assert tuple(TOOL_SCHEMAS) == MAIL_MCP_TOOLS
    for schema in TOOL_SCHEMAS.values():
        props = (schema.get("inputSchema") or {}).get("properties") or {}
        assert "policy" not in props
        assert "mailbox" not in props
        assert "alias_id" not in props
        assert "send_mode" not in props
