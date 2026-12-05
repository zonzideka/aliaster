"""Bounded Himalaya MailTransport spike: Fake client, live CLI mapper, fail-closed gaps."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from aliaster.agent import GetThreadIntent, SearchMailIntent, assert_agent_payload
from aliaster.cases import CaseStore
from aliaster.exceptions import IdentityConfigError, MailTransportError
from aliaster.himalaya import (
    ACCOUNT_MAP_ENV,
    BIN_ENV,
    CONFIG_ENV,
    FAKE_ENV,
    FakeHimalayaClient,
    HIMALAYA_LIVE_AVAILABLE,
    HimalayaProcResult,
    HimalayaTransport,
    LiveHimalayaClient,
    flatten_himalaya_message,
    flatten_himalaya_search,
    flatten_himalaya_thread,
)
from aliaster.identities import load_identities
from aliaster.lifecycle import STATE_ACTIVE
from aliaster.mcp import MailMcpServer
from aliaster.policy import CODE_DENY_SEND_MODE
from aliaster.read import get_thread, search_mail
from aliaster.registry import RegisteredIdentity
from aliaster.transport import (
    DRIVER_HIMALAYA,
    HIMALAYA_AVAILABLE,
    TransportCapability,
)
from tests.helpers import register_inbound_refs


def _write_yaml(
    path: Path,
    *,
    send_mode: str = "allow",
    state: str = "CREATED",
    mailbox_provider: str = "himalaya",
    transport: str | None = None,
    extra_top: str = "",
) -> None:
    transport_line = f"    transport: {transport}\n" if transport else ""
    path.write_text(
        extra_top
        + f"""
identities:
  work:
    alias: work@alias.example
    mailbox: personal-gmail
    send_mode: {send_mode}
{transport_line}    correspondents:
      - alice@client.example
    state: {state}
mailboxes:
  personal-gmail:
    provider: {mailbox_provider}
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
      - client.example
  daily_quota:
    default: 10
""",
        encoding="utf-8",
    )


class ScriptedRunner:
    def __init__(self, payload: Any, *, returncode: int = 0) -> None:
        self.payload = payload
        self.returncode = returncode
        self.calls: list[list[str]] = []
        self.stdin: list[bytes | None] = []

    def run(
        self,
        argv: list[str],
        *,
        stdin: bytes | None = None,
        timeout: float,
    ) -> HimalayaProcResult:
        self.calls.append(list(argv))
        self.stdin.append(stdin)
        body = json.dumps(self.payload).encode("utf-8") if self.returncode == 0 else b""
        return HimalayaProcResult(self.returncode, body, b"secret-token-must-not-leak")


HIMALAYA_THREAD_JSON = {
    "id": "thread-abc",
    "messages": [
        {
            "id": "msg-1",
            "thread-id": "thread-abc",
            "label-ids": ["INBOX"],
            "snippet": "hello there",
            "headers": [
                {"name": "Subject", "value": "Hello"},
                {"name": "From", "value": "Alice <alice@client.example>"},
                {"name": "To", "value": "work@alias.example"},
            ],
        }
    ],
}

HIMALAYA_SEARCH_JSON = {
    "items": [
        {
            "id": "msg-1",
            "thread-id": "thread-abc",
            "snippet": "hello there",
            "headers": [{"name": "Subject", "value": "Hello"}],
        }
    ],
    "next-page": "cursor-must-be-dropped",
}


def test_flatten_himalaya_kebab_case_and_nested_headers() -> None:
    flat = flatten_himalaya_message(
        HIMALAYA_THREAD_JSON["messages"][0], thread_id="thread-abc"
    )
    assert flat["id"] == "msg-1"
    assert flat["threadId"] == "thread-abc"
    assert flat["subject"] == "Hello"
    assert "alice@client.example" in str(flat["from"])
    assert flat["labelIds"] == ["INBOX"]
    assert "headers" not in flat
    assert "raw" not in flat
    thread = flatten_himalaya_thread(HIMALAYA_THREAD_JSON)
    assert thread["threadId"] == "thread-abc"
    assert thread["messages"][0]["threadId"] == "thread-abc"
    hits = flatten_himalaya_search(HIMALAYA_SEARCH_JSON)
    assert len(hits) == 1
    assert hits[0]["id"] == "msg-1"
    blob = json.dumps(hits)
    assert "next-page" not in blob
    assert "cursor-must-be-dropped" not in blob


def test_live_get_thread_and_search_use_argv_not_shell(tmp_path: Path) -> None:
    config = tmp_path / "himalaya.toml"
    config.write_text("[accounts.personal-primary]\n", encoding="utf-8")
    runner = ScriptedRunner(HIMALAYA_THREAD_JSON)
    client = LiveHimalayaClient(
        binary="/opt/himalaya",
        config_path=config,
        runner=runner,
        timeout=5,
    )
    assert client.capabilities() == HIMALAYA_LIVE_AVAILABLE
    payload = client.get_thread(account="personal-primary", thread_id="thread-abc")
    assert payload["threadId"] == "thread-abc"
    argv = runner.calls[0]
    assert argv[0] == "/opt/himalaya"
    assert argv[1] == "--json"
    assert "--config" in argv
    assert str(config) in argv
    assert "--account" in argv
    assert "personal-primary" in argv
    assert "gmail" in argv
    assert "threads" in argv
    assert "get" in argv
    assert "thread-abc" in argv
    assert all(isinstance(part, str) for part in argv)

    runner.payload = HIMALAYA_SEARCH_JSON
    hits = client.search(account="personal-primary", query="Hello")
    assert hits[0]["id"] == "msg-1"
    search_argv = runner.calls[1]
    assert "-q" in search_argv
    assert "Hello" in search_argv


def test_live_send_fails_closed_before_subprocess(tmp_path: Path) -> None:
    config = tmp_path / "himalaya.toml"
    config.write_text("[accounts.personal-primary]\n", encoding="utf-8")
    runner = ScriptedRunner({"id": "should-not-be-used"})
    client = LiveHimalayaClient(
        binary="/opt/himalaya", config_path=config, runner=runner
    )
    with pytest.raises(MailTransportError, match="typed message/thread receipts"):
        client.send_message(
            account="personal-primary",
            to="alice@client.example",
            rfc_message_id="<marker@aliaster.invalid>",
            subject="hi",
            body="body",
        )
    assert runner.calls == []


def test_live_nonzero_exit_does_not_leak_stderr(tmp_path: Path) -> None:
    config = tmp_path / "himalaya.toml"
    config.write_text("[accounts.personal-primary]\n", encoding="utf-8")
    runner = ScriptedRunner({}, returncode=1)
    client = LiveHimalayaClient(
        binary="/opt/himalaya", config_path=config, runner=runner
    )
    with pytest.raises(MailTransportError, match="request failed") as exc:
        client.get_thread(account="personal-primary", thread_id="thread-abc")
    assert "secret-token" not in str(exc.value)
    payload = exc.value.to_agent_dict()
    assert "himalaya" not in payload["message"]
    assert "secret-token" not in str(payload)


def test_from_env_requires_explicit_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(CONFIG_ENV, raising=False)
    monkeypatch.delenv(BIN_ENV, raising=False)
    monkeypatch.delenv(FAKE_ENV, raising=False)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(IdentityConfigError, match="himalaya"):
        LiveHimalayaClient.from_env()


def test_from_env_fake_does_not_need_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ids.yaml"
    _write_yaml(path)
    mapping = load_identities(path)
    monkeypatch.setenv(FAKE_ENV, "1")
    monkeypatch.delenv(CONFIG_ENV, raising=False)
    driver = HimalayaTransport.from_env(mapping)
    assert isinstance(driver._client, FakeHimalayaClient)
    assert driver.capabilities() == HIMALAYA_AVAILABLE


def test_account_map_env_is_himalaya_specific(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ids.yaml"
    _write_yaml(path)
    mapping = load_identities(path)
    monkeypatch.setenv(ACCOUNT_MAP_ENV, "personal-primary=himalaya-account")
    driver = HimalayaTransport(mapping, client=FakeHimalayaClient())
    binding = driver.resolve_identity("work")
    assert binding.runtime_label == "himalaya-account"
    assert binding.provider == DRIVER_HIMALAYA
    assert binding.account == "personal-primary"


def test_gmail_fake_env_does_not_select_himalaya(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ids.yaml"
    _write_yaml(path)
    mapping = load_identities(path)
    monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")
    monkeypatch.delenv(FAKE_ENV, raising=False)
    monkeypatch.delenv(CONFIG_ENV, raising=False)
    driver = HimalayaTransport.from_env(mapping)
    assert driver.capabilities() == frozenset()
    assert driver._client is None


def test_live_capabilities_omit_send_and_reply(tmp_path: Path) -> None:
    config = tmp_path / "himalaya.toml"
    config.write_text("[accounts.personal-primary]\n", encoding="utf-8")
    client = LiveHimalayaClient(binary="/opt/himalaya", config_path=config)
    have = client.capabilities()
    assert TransportCapability.READ_MESSAGES in have
    assert TransportCapability.SEARCH_MESSAGES in have
    assert TransportCapability.SEND_MESSAGE not in have
    assert TransportCapability.REPLY_THREAD not in have
    assert TransportCapability.SET_MESSAGE_ID not in have
    assert TransportCapability.RECONCILE_MESSAGE_ID not in have
    driver = HimalayaTransport(
        load_identities(_write_and_return(tmp_path)), client=client
    )
    assert driver.capabilities() == HIMALAYA_LIVE_AVAILABLE


def _write_and_return(tmp_path: Path) -> Path:
    path = tmp_path / "ids.yaml"
    _write_yaml(path)
    return path


HIMALAYA_CATALOG = """
transports:
  himalaya:
    driver: himalaya
"""


class FakeSlctlSession:
    def __init__(self) -> None:
        self.create_contact_calls: list[tuple[str, str]] = []

    def create_contact(self, identifier: str, contact: str) -> dict[str, object]:
        self.create_contact_calls.append((identifier, contact))
        return {
            "id": 7,
            "reverse_alias": "ra@sl.example",
            "reverse_alias_address": "ra@sl.example",
            "existed": False,
        }


def _himalaya_read_only_mapping(tmp_path: Path):
    path = tmp_path / "ids.yaml"
    _write_yaml(
        path,
        extra_top=HIMALAYA_CATALOG,
        transport="himalaya",
        send_mode="read-only",
        state="ACTIVE",
        mailbox_provider="himalaya",
    )
    return load_identities(path)


def test_read_only_himalaya_product_search_and_get_thread(tmp_path: Path) -> None:
    mapping = _himalaya_read_only_mapping(tmp_path)
    rec = mapping.registry.resolve("work")
    assert rec.state == STATE_ACTIVE
    assert mapping.registry.capabilities_allow_active(rec) is True
    client = FakeHimalayaClient()
    adapter = HimalayaTransport(mapping, client=client)
    seeded = client.seed_inbound(
        account="personal-primary",
        to="work@alias.example",
        sender="alice@client.example",
        body="hello from himalaya",
        subject="Hello",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        mapping.bind_store(store)
        _message_ref, thread_ref = register_inbound_refs(
            store, seeded, provider="himalaya"
        )
        thread = get_thread(
            GetThreadIntent(thread_id=thread_ref, identity="work", agent="grok-bot"),
            adapter=adapter,
            store=store,
        )
        hits = search_mail(
            SearchMailIntent(query="Hello", identity="work", agent="grok-bot"),
            adapter=adapter,
            store=store,
        )
    assert thread.identity == "work"
    assert thread.thread_id == thread_ref
    assert hits.results
    assert_agent_payload(thread.to_dict())
    assert_agent_payload(hits.to_dict())
    blob = str(thread.to_dict()) + str(hits.to_dict())
    assert "hmsg-" not in blob
    assert "hth-" not in blob


def test_read_only_himalaya_mcp_reads_succeed_send_reply_deny(tmp_path: Path) -> None:
    mapping = _himalaya_read_only_mapping(tmp_path)
    client = FakeHimalayaClient()
    adapter = HimalayaTransport(mapping, client=client)
    session = FakeSlctlSession()
    seeded = client.seed_inbound(
        account="personal-primary",
        to="work@alias.example",
        sender="alice@client.example",
        body="hello from himalaya",
        subject="Hello",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        mapping.bind_store(store)
        server = MailMcpServer.from_parts(
            mapping=mapping,
            store=store,
            adapter=adapter,
            agent="grok-bot",
            session=session,
        )
        _message_ref, thread_ref = register_inbound_refs(
            store, seeded, provider="himalaya"
        )
        search = server.call_tool(
            "mail.search_mail", {"query": "Hello", "identity": "work"}
        )
        assert search.is_error is False
        assert search.payload["results"]
        assert_agent_payload(search.payload)
        got = server.call_tool(
            "mail.get_thread", {"thread_id": thread_ref, "identity": "work"}
        )
        assert got.is_error is False
        assert got.payload["thread_id"] == thread_ref
        assert_agent_payload(got.payload)
        send = server.call_tool(
            "mail.send_mail",
            {
                "identity": "work",
                "recipient": "alice@client.example",
                "subject": "nope",
                "body": "should deny",
                "request_id": "himalaya-ro-send",
            },
        )
        assert send.is_error is True
        assert send.payload["error"] == "policy_denied"
        assert send.payload["policy_code"] == CODE_DENY_SEND_MODE
        reply = server.call_tool(
            "mail.reply_thread",
            {
                "thread_id": thread_ref,
                "identity": "work",
                "body": "should deny",
                "request_id": "himalaya-ro-reply",
            },
        )
        assert reply.is_error is True
        assert reply.payload["policy_code"] == CODE_DENY_SEND_MODE
        assert session.create_contact_calls == []
        utc_date = datetime.now(timezone.utc).date().isoformat()
        assert store.agent_quota_used("grok-bot", utc_date) == 0
        blob = json.dumps(search.payload) + json.dumps(got.payload)
        assert "hmsg-" not in blob
        assert "hth-" not in blob
        assert "ra@sl.example" not in blob


def test_himalaya_allow_cannot_become_active(tmp_path: Path) -> None:
    path = tmp_path / "ids.yaml"
    _write_yaml(
        path,
        extra_top=HIMALAYA_CATALOG,
        transport="himalaya",
        send_mode="allow",
        state="ACTIVE",
        mailbox_provider="himalaya",
    )
    with pytest.raises(IdentityConfigError, match="mail transport"):
        load_identities(path)


def test_himalaya_allow_forced_active_mcp_send_reply_still_deny(tmp_path: Path) -> None:
    path = tmp_path / "ids.yaml"
    _write_yaml(
        path,
        extra_top=HIMALAYA_CATALOG,
        transport="himalaya",
        send_mode="allow",
        state="CREATED",
        mailbox_provider="himalaya",
    )
    mapping = load_identities(path)
    ident = mapping.registry.resolve("work")
    forced = RegisteredIdentity(
        identity_id=ident.identity_id,
        name=ident.name,
        alias=ident.alias,
        mailbox=ident.mailbox,
        alias_provider=ident.alias_provider,
        transport="himalaya",
        send_mode=ident.send_mode,
        correspondents=ident.correspondents,
        state=STATE_ACTIVE,
        bindings=ident.bindings,
    )
    mapping.registry.register(forced)
    assert mapping.registry.capabilities_allow_active(forced) is False
    client = FakeHimalayaClient()
    adapter = HimalayaTransport(mapping, client=client)
    session = FakeSlctlSession()
    seeded = client.seed_inbound(
        account="personal-primary",
        to="work@alias.example",
        sender="alice@client.example",
        body="hello",
        subject="Hello",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        mapping.bind_store(store)
        server = MailMcpServer.from_parts(
            mapping=mapping,
            store=store,
            adapter=adapter,
            agent="grok-bot",
            session=session,
        )
        _message_ref, thread_ref = register_inbound_refs(
            store, seeded, provider="himalaya"
        )
        send = server.call_tool(
            "mail.send_mail",
            {
                "identity": "work",
                "recipient": "alice@client.example",
                "subject": "nope",
                "body": "should deny",
                "request_id": "himalaya-allow-send",
            },
        )
        assert send.is_error is True
        reply = server.call_tool(
            "mail.reply_thread",
            {
                "thread_id": thread_ref,
                "identity": "work",
                "body": "should deny",
                "request_id": "himalaya-allow-reply",
            },
        )
        assert reply.is_error is True
        assert session.create_contact_calls == []
        utc_date = datetime.now(timezone.utc).date().isoformat()
        assert store.agent_quota_used("grok-bot", utc_date) == 0
