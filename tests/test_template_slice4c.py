"""Slice 4c: catalog-driven MCP/runtime Transport wiring."""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

from aliaster.agent import MAIL_MCP_TOOLS
from aliaster.cases import CaseStore
from aliaster.exceptions import IdentityConfigError
from aliaster.gmail import GmailAdapter
from aliaster.graph import FakeGraphClient, GraphTransport
from aliaster.himalaya import FakeHimalayaClient, HimalayaTransport
from aliaster.identities import load_identities
from aliaster.mail_contract import AGENT_ENV, list_mail_tools
from aliaster.mcp import GMAIL_FAKE_ENV, MailMcpServer
from aliaster.runtime import IdentityTransportPool, catalog_driver_for
from aliaster.template.mail_binding import (
    MODE_MATCH,
    TransportProbeResult,
    decide_mail_binding,
)
from aliaster.transaction import execute_outbound, reply_thread, send_mail
from aliaster.transport import DRIVER_GMAIL, DRIVER_GRAPH, GRAPH_AVAILABLE, HIMALAYA_AVAILABLE
from tests.helpers import register_inbound_refs
from tests.test_mcp import FakeSlctlSession, _CountingClient, _assert_agent_clean

REVERSE_ALIAS = "reply+secret@simplelogin.co"

YAML_MIXED = """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: gmail-box
    transport: gmail-a
    send_mode: allow
    state: ACTIVE
  notes:
    alias: notes@aliases.example
    mailbox: himalaya-box
    transport: himalaya
    send_mode: read-only
    state: ACTIVE
mailboxes:
  gmail-box:
    provider: gmail
    account: personal-primary
  himalaya-box:
    provider: himalaya
    account: notes-primary
transports:
  gmail-a:
    driver: gmail
  himalaya:
    driver: himalaya
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - REPLY
      - SEND
  allowlist:
    domains:
      - aliases.example
      - cursor.com
  daily_quota:
    default: 100
"""

YAML_HIMALAYA = """
identities:
  notes:
    alias: notes@aliases.example
    mailbox: himalaya-box
    transport: himalaya
    send_mode: read-only
    state: ACTIVE
mailboxes:
  himalaya-box:
    provider: himalaya
    account: notes-primary
transports:
  himalaya:
    driver: himalaya
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
  allowlist:
    domains:
      - aliases.example
  daily_quota:
    default: 10
"""

YAML_UNKNOWN = """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: gmail-box
    transport: not-a-driver
    send_mode: allow
    state: ACTIVE
mailboxes:
  gmail-box:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - SEND
  allowlist:
    domains:
      - cursor.com
  daily_quota:
    default: 10
"""

YAML_IMAP_ALLOW = """
identities:
  notes:
    alias: notes@aliases.example
    mailbox: imap-box
    transport: imap
    send_mode: allow
    state: ACTIVE
mailboxes:
  imap-box:
    provider: imap_smtp
    account: notes-primary
transports:
  imap:
    driver: imap_smtp
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - REPLY
      - SEND
  allowlist:
    domains:
      - aliases.example
  daily_quota:
    default: 10
"""

YAML_GRAPH_ALLOW = """
identities:
  notes:
    alias: notes@aliases.example
    mailbox: graph-box
    transport: graph
    send_mode: allow
    state: ACTIVE
mailboxes:
  graph-box:
    provider: graph
    account: notes-primary
transports:
  graph:
    driver: graph
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - REPLY
      - SEND
  allowlist:
    domains:
      - aliases.example
  daily_quota:
    default: 10
"""

_HIMALAYA_CAPS = tuple(sorted(item.value for item in HIMALAYA_AVAILABLE))
_GRAPH_CAPS = tuple(sorted(item.value for item in GRAPH_AVAILABLE))


def _mixed_server(tmp_path: Path) -> tuple[MailMcpServer, _CountingClient, FakeHimalayaClient, CaseStore]:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML_MIXED, encoding="utf-8")
    mapping = load_identities(path)
    gmail_client = _CountingClient()
    himalaya_client = FakeHimalayaClient()
    gmail_adapter = GmailAdapter(mapping, client=gmail_client)
    himalaya_adapter = HimalayaTransport(mapping, client=himalaya_client)
    pool = IdentityTransportPool(
        mapping=mapping,
        _by_identity={
            "shopping": gmail_adapter,
            "notes": himalaya_adapter,
        },
        _by_driver={
            DRIVER_GMAIL: gmail_adapter,
            "himalaya": himalaya_adapter,
        },
    )
    store = CaseStore(tmp_path / "cases.db")
    server = MailMcpServer.from_parts(
        mapping=mapping,
        store=store,
        adapter=gmail_adapter,
        agent="grok-bot",
        session=FakeSlctlSession(),
        pool=pool,
    )
    return server, gmail_client, himalaya_client, store


def test_transaction_signatures_have_one_transport() -> None:
    for fn in (send_mail, reply_thread, execute_outbound):
        params = inspect.signature(fn).parameters
        assert "transport" in params
        assert "inbound_transport" not in params
        assert "outbound_transport" not in params
        assert "inbound" not in params
        assert "outbound" not in params


def test_catalog_is_still_exactly_four_tools() -> None:
    names = [item["name"] for item in list_mail_tools()]
    assert names == list(MAIL_MCP_TOOLS)
    blob = str(list_mail_tools())
    assert "prepare_send" not in blob
    assert "inbound_transport" not in blob


def test_unknown_runtime_selector_never_becomes_gmail(tmp_path: Path) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML_UNKNOWN, encoding="utf-8")
    mapping = load_identities(path)
    with pytest.raises(IdentityConfigError, match="fall back to Gmail"):
        catalog_driver_for(mapping, "not-a-driver")


def test_injected_graph_is_not_used_as_gmail(tmp_path: Path) -> None:
    path = tmp_path / "ids.yaml"
    path.write_text(
        """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: gmail-box
    transport: gmail-a
    send_mode: allow
    state: ACTIVE
mailboxes:
  gmail-box:
    provider: gmail
    account: personal-primary
transports:
  gmail-a:
    driver: gmail
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, SEND]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 10
""",
        encoding="utf-8",
    )
    mapping = load_identities(path)
    graph = GraphTransport(mapping, client=FakeGraphClient())
    rec = mapping.registry.resolve("shopping")
    with pytest.raises(IdentityConfigError, match="gmail MailTransport requires"):
        mapping.transport_for(rec, injected=graph)


def test_mixed_identities_use_one_adapter_each_and_redact(tmp_path: Path) -> None:
    server, gmail_client, himalaya_client, store = _mixed_server(tmp_path)
    try:
        send = server.call_tool(
            "mail.send_mail",
            {
                "identity": "shopping",
                "recipient": "support@cursor.com",
                "subject": "hello",
                "body": "from gmail identity",
                "request_id": "slice4c-send",
            },
        )
        assert send.is_error is False
        _assert_agent_clean(send.payload)
        assert gmail_client.send_calls == 1

        seeded = himalaya_client.seed_inbound(
            account="notes-primary",
            to="notes@aliases.example",
            sender="support@cursor.com",
            subject="himalaya note",
            body="please read",
        )
        _message_ref, thread_ref = register_inbound_refs(
            store, seeded, provider="himalaya", mailbox_account="notes-primary"
        )
        search = server.call_tool(
            "mail.search_mail",
            {"query": "himalaya note", "identity": "notes"},
        )
        assert search.is_error is False
        _assert_agent_clean(search.payload)
        assert search.payload["identity"] == "notes"
        blob = str(search.payload).lower()
        assert "hmsg-" not in blob
        assert "hth-" not in blob
        assert REVERSE_ALIAS.lower() not in blob

        got = server.call_tool(
            "mail.get_thread",
            {"thread_id": thread_ref, "identity": "notes"},
        )
        assert got.is_error is False
        assert got.payload["thread_id"] == thread_ref
        _assert_agent_clean(got.payload)

        names = [item["name"] for item in server.list_tools()]
        assert names == list(MAIL_MCP_TOOLS)
    finally:
        store.close()


def test_search_without_identity_fails_closed_across_drivers(tmp_path: Path) -> None:
    server, _gmail, _himalaya, store = _mixed_server(tmp_path)
    try:
        result = server.call_tool("mail.search_mail", {"query": "anything"})
        assert result.is_error is True
        _assert_agent_clean(result.payload)
        assert result.payload == {
            "error": "identity_config_error",
            "message": "identity configuration is not usable",
        }
    finally:
        store.close()


def test_reply_never_switches_to_a_second_driver(tmp_path: Path) -> None:
    server, gmail_client, himalaya_client, store = _mixed_server(tmp_path)
    try:
        inbound = gmail_client.seed_inbound(
            account="personal-primary",
            to="shop@aliases.example",
            sender="support@cursor.com",
            subject="gmail thread",
            body="ticket",
        )
        _message_ref, thread_ref = register_inbound_refs(
            store, inbound, provider="gmail", mailbox_account="personal-primary"
        )
        result = server.call_tool(
            "mail.reply_thread",
            {
                "thread_id": thread_ref,
                "identity": "notes",
                "body": "should not switch",
                "request_id": "slice4c-switch",
            },
        )
        assert result.is_error is True
        _assert_agent_clean(result.payload)
        assert gmail_client.reply_calls == 0
        himalaya_inbound = himalaya_client.seed_inbound(
            account="notes-primary",
            to="notes@aliases.example",
            sender="support@cursor.com",
            subject="other",
            body="nope",
        )
        _hmsg, himalaya_thread = register_inbound_refs(
            store,
            himalaya_inbound,
            provider="himalaya",
            mailbox_account="notes-primary",
        )
        reply = server.call_tool(
            "mail.reply_thread",
            {
                "thread_id": himalaya_thread,
                "identity": "notes",
                "body": "himalaya cannot reply",
                "request_id": "slice4c-himalaya-reply",
            },
        )
        assert reply.is_error is True
        _assert_agent_clean(reply.payload)
        assert gmail_client.reply_calls == 0
    finally:
        store.close()


def test_from_env_unknown_selector_does_not_use_gmail_fake(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML_UNKNOWN, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_CONFIG", str(path))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv(GMAIL_FAKE_ENV, "1")
    monkeypatch.setenv("ALIASTER_CASES", str(tmp_path / "cases.db"))
    with pytest.raises(IdentityConfigError, match="fall back to Gmail"):
        MailMcpServer.from_env()


def test_from_env_himalaya_construction_failure_does_not_use_gmail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML_HIMALAYA, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_CONFIG", str(path))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv(GMAIL_FAKE_ENV, "1")
    monkeypatch.setenv("ALIASTER_CASES", str(tmp_path / "cases.db"))
    monkeypatch.delenv("ALIASTER_HIMALAYA_FAKE", raising=False)
    monkeypatch.delenv("ALIASTER_HIMALAYA_CONFIG", raising=False)
    monkeypatch.delenv("ALIASTER_HIMALAYA_BIN", raising=False)
    with pytest.raises(IdentityConfigError, match="does not fall back to Gmail"):
        MailMcpServer.from_env()


def test_from_env_himalaya_fake_does_not_require_gmail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML_HIMALAYA, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_CONFIG", str(path))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv("ALIASTER_CASES", str(tmp_path / "cases.db"))
    monkeypatch.setenv("ALIASTER_HIMALAYA_FAKE", "1")
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setattr("aliaster.gmail_live._try_adc", lambda: None)
    server = MailMcpServer.from_env()
    try:
        assert server._adapter is not None
        assert server._adapter.driver == "himalaya"
        names = [item["name"] for item in server.list_tools()]
        assert names == list(MAIL_MCP_TOOLS)
        search = server.call_tool("mail.search_mail", {"query": "x", "identity": "notes"})
        assert search.is_error is False
        _assert_agent_clean(search.payload)
    finally:
        server.close()


def test_graph_allow_can_become_active(tmp_path: Path) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML_GRAPH_ALLOW, encoding="utf-8")
    mapping = load_identities(path)
    rec = mapping.registry.resolve("notes")
    assert rec.state == "ACTIVE"
    assert rec.send_mode == "allow"


def test_imap_smtp_allow_cannot_become_active(tmp_path: Path) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML_IMAP_ALLOW, encoding="utf-8")
    with pytest.raises(IdentityConfigError, match="mail transport"):
        load_identities(path)


def test_graph_read_only_is_template_bindable() -> None:
    def hook(driver: str, _environ: dict, expected: str | None) -> TransportProbeResult:
        return TransportProbeResult(
            driver=driver,
            grokbot_bindable=True,
            credential_present=True,
            account_address=expected,
            capabilities=_GRAPH_CAPS,
        )

    decision = decide_mail_binding(
        mode=MODE_MATCH,
        forwarding_destination="owner@example.net",
        provider="cloudflare",
        send_mode="read-only",
        recipient_policy_mode="deny-new-send",
        grants=["READ"],
        driver="graph",
        environ={"ALIASTER_GRAPH_FAKE": "1"},
        probe=hook,
    )
    assert decision.driver == DRIVER_GRAPH
    assert decision.transport == "graph-a"
    assert decision.mode == MODE_MATCH


def test_graph_reply_only_is_template_bindable() -> None:
    def hook(driver: str, _environ: dict, expected: str | None) -> TransportProbeResult:
        return TransportProbeResult(
            driver=driver,
            grokbot_bindable=True,
            credential_present=True,
            account_address=expected,
            capabilities=_GRAPH_CAPS,
        )

    decision = decide_mail_binding(
        mode=MODE_MATCH,
        forwarding_destination="owner@example.net",
        provider="simplelogin",
        send_mode="reply-only",
        recipient_policy_mode="deny-new-send",
        grants=["READ", "REPLY"],
        driver="graph",
        environ={"ALIASTER_GRAPH_FAKE": "1"},
        probe=hook,
    )
    assert decision.driver == DRIVER_GRAPH
    assert decision.transport == "graph-a"
    assert "REPLY" in decision.proved_capabilities


def test_himalaya_reply_only_is_not_template_bindable() -> None:
    def hook(driver: str, _environ: dict, expected: str | None) -> TransportProbeResult:
        return TransportProbeResult(
            driver=driver,
            grokbot_bindable=True,
            credential_present=True,
            account_address=expected,
            capabilities=_HIMALAYA_CAPS,
        )

    with pytest.raises(Exception, match="cannot satisfy send_mode"):
        decide_mail_binding(
            mode=MODE_MATCH,
            forwarding_destination="owner@example.net",
            provider="simplelogin",
            send_mode="reply-only",
            recipient_policy_mode="deny-new-send",
            grants=["READ", "REPLY"],
            driver="himalaya",
            environ={"ALIASTER_HIMALAYA_FAKE": "1"},
            probe=hook,
        )
