"""P2.3 MCP mail.* catalog: exactly four Agent tools, no policy= escape hatch."""

from __future__ import annotations

import inspect
import io
import json
from pathlib import Path

import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    MAIL_MCP_TOOLS,
    agent_error_dict,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import IdentityConfigError, SendPolicyDenied
from aliaster.gmail import FakeGmailClient, GmailAdapter
from aliaster.identities import load_identities
from aliaster.mail_contract import (
    AGENT_ENV,
    FORBIDDEN_AGENT_ARGS,
    TOOL_SCHEMAS,
    list_mail_tools,
    validate_tool_arguments,
)
from aliaster.mcp import (
    GMAIL_FAKE_ENV,
    MailMcpServer,
)
from aliaster.policy import CODE_DENY_ALLOWLIST, CODE_DENY_GRANT
from tests.helpers import register_inbound_refs

REVERSE_ALIAS = "reply+secret@simplelogin.co"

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

YAML_NO_POLICY = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
"""

YAML_SEND_ONLY = """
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
      - SEND
  allowlist:
    domains:
      - cursor.com
  daily_quota:
    default: 100
"""

YAML_DISABLED_CURSOR = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
    state: DISABLED
  shopping.amazon:
    alias: orders-7f@example.edu
    mailbox: personal-gmail
    state: ACTIVE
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
      - amazon.com
  daily_quota:
    default: 100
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


def _mapping(tmp_path: Path, text: str = YAML):
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return load_identities(path)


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
    assert "policy=" not in blob


def _server(
    tmp_path: Path,
    *,
    text: str = YAML,
    leak: bool = False,
    agent: str = "grok-bot",
) -> tuple[MailMcpServer, _CountingClient, FakeSlctlSession, CaseStore]:
    mapping = _mapping(tmp_path, text)
    client = _CountingClient(leak_sensitive=leak)
    adapter = GmailAdapter(mapping, client=client)
    session = FakeSlctlSession()
    store = CaseStore(tmp_path / "cases.db")
    server = MailMcpServer.from_parts(
        mapping=mapping,
        store=store,
        adapter=adapter,
        agent=agent,
        session=session,
    )
    return server, client, session, store


def test_catalog_is_exactly_four_prefixed_names() -> None:
    names = [item["name"] for item in list_mail_tools()]
    assert names == [
        "mail.send_mail",
        "mail.reply_thread",
        "mail.search_mail",
        "mail.get_thread",
    ]
    assert tuple(names) == MAIL_MCP_TOOLS
    assert len(set(names)) == 4
    blob = json.dumps(list_mail_tools())
    for banned in (
        "prepare_send",
        "prepare-send",
        "sl_create_contact",
        "sl_list_contacts",
        "sl_get_alias",
        "contact",
        "allow_unusable_case",
        "policy",
    ):
        assert banned not in blob


def test_schemas_forbid_transport_and_policy_fields() -> None:
    for name, spec in TOOL_SCHEMAS.items():
        schema = spec["inputSchema"]
        assert schema["additionalProperties"] is False
        properties = schema["properties"]
        leaked = set(properties) & FORBIDDEN_AGENT_ARGS
        assert not leaked, f"{name} schema leaked {sorted(leaked)}"
        assert "policy" not in properties
        assert "mailbox" not in properties
        assert "agent" not in properties
        assert "allow_unusable_case" not in properties
        validate_tool_arguments(schema, {**{k: "x" for k in schema.get("required", [])}})
        with pytest.raises(ValueError, match="forbidden fields"):
            validate_tool_arguments(
                schema,
                {**{k: "x" for k in schema.get("required", [])}, "policy": "AllowAllPolicy"},
            )
        with pytest.raises(ValueError, match="forbidden|unsupported"):
            validate_tool_arguments(
                schema,
                {
                    **{k: "x" for k in schema.get("required", [])},
                    "reverse_alias": REVERSE_ALIAS,
                },
            )
        with pytest.raises(ValueError, match="forbidden|unsupported"):
            validate_tool_arguments(
                schema,
                {
                    **{k: "x" for k in schema.get("required", [])},
                    "mailbox": "personal-gmail",
                },
            )


def test_mcp_send_mail_never_forwards_policy_kwarg() -> None:
    code_lines = [
        line
        for line in inspect.getsourcelines(MailMcpServer._send_mail)[0]
        if not line.lstrip().startswith("#")
    ]
    assert all("policy=" not in line for line in code_lines)
    reply_lines = [
        line
        for line in inspect.getsourcelines(MailMcpServer._reply_thread)[0]
        if not line.lstrip().startswith("#")
    ]
    assert all("policy=" not in line for line in reply_lines)
    params = inspect.signature(MailMcpServer.call_tool).parameters
    assert "policy" not in params


def test_send_reply_get_search_round_trip(tmp_path: Path) -> None:
    server, client, session, store = _server(tmp_path)
    try:
        send = server.call_tool(
            "mail.send_mail",
            {
                "identity": "cursor",
                "recipient": "support@cursor.com",
                "subject": "hello from identity layer",
                "body": "please take a look",
                "request_id": "mcp-send-1",
            },
        )
        assert send.is_error is False
        payload = send.payload
        _assert_agent_clean(payload)
        assert set(payload) == {"message_id", "thread_id", "case_id"}
        assert payload["message_id"]
        assert payload["thread_id"]
        assert payload["case_id"]
        assert session.create_contact_calls == [("x@example.edu", "support@cursor.com")]
        assert client.send_calls == 1
        assert client.reply_calls == 0

        search = server.call_tool(
            "mail.search_mail",
            {"query": "hello from identity layer", "identity": "cursor"},
        )
        assert search.is_error is False
        _assert_agent_clean(search.payload)
        assert search.payload["identity"] == "cursor"
        assert len(search.payload["results"]) == 1
        assert search.payload["results"][0]["message_id"] == payload["message_id"]

        inbound = client.seed_inbound(
            account="personal-primary",
            to="x@example.edu",
            sender="support@cursor.com",
            subject="help with ultra",
            body="please look at this ticket",
            labels=("INBOX",),
        )
        found = server.call_tool(
            "mail.search_mail",
            {"query": "help with ultra", "identity": "cursor"},
        )
        assert found.is_error is False
        _assert_agent_clean(found.payload)
        thread_id = found.payload["results"][0]["thread_id"]
        assert thread_id != inbound["threadId"]
        got = server.call_tool(
            "mail.get_thread",
            {"thread_id": thread_id, "identity": "cursor"},
        )
        assert got.is_error is False
        _assert_agent_clean(got.payload)
        assert got.payload["thread_id"] == thread_id
        assert got.payload["subject"] == "help with ultra"
        assert "support@cursor.com" in got.payload["participants"]
        assert "simplelogin.co" not in str(got.payload).lower()

        reply = server.call_tool(
            "mail.reply_thread",
            {
                "thread_id": thread_id,
                "identity": "cursor",
                "body": "on it, thanks",
                "request_id": "mcp-reply-1",
            },
        )
        assert reply.is_error is False
        _assert_agent_clean(reply.payload)
        assert set(reply.payload) == {"message_id", "thread_id", "case_id"}
        assert reply.payload["thread_id"] == thread_id
        assert client.reply_calls == 1
        assert session.create_contact_calls == [("x@example.edu", "support@cursor.com")]
        op = store.get_operation("mcp-send-1")
        assert op is not None
        assert op.state == "sent"
        assert op.agent == "grok-bot"
    finally:
        store.close()


def test_get_thread_redacts_leaky_provider_payload(tmp_path: Path) -> None:
    server, client, _session, store = _server(tmp_path, leak=True)
    try:
        inbound = client.seed_inbound(
            account="personal-primary",
            to="x@example.edu",
            sender="support@cursor.com",
            subject="leaky",
            body="ticket body",
        )
        _message_ref, thread_ref = register_inbound_refs(store, inbound)
        result = server.call_tool(
            "mail.get_thread",
            {"thread_id": thread_ref, "identity": "cursor"},
        )
        assert result.is_error is False
        _assert_agent_clean(result.payload)
        mcp = result.to_mcp()
        _assert_agent_clean(mcp)
        assert REVERSE_ALIAS not in json.dumps(mcp)
    finally:
        store.close()


def test_policy_deny_is_tool_error_without_reverse_alias(tmp_path: Path) -> None:
    server, client, session, store = _server(tmp_path)
    try:
        result = server.call_tool(
            "mail.send_mail",
            {
                "identity": "cursor",
                "recipient": "stranger@evil.example",
                "subject": "nope",
                "body": "should not send",
                "request_id": "mcp-deny-1",
            },
        )
        assert result.is_error is True
        _assert_agent_clean(result.payload)
        assert result.payload["error"] == "policy_denied"
        assert result.payload["policy_code"] == CODE_DENY_ALLOWLIST
        assert REVERSE_ALIAS not in str(result.payload)
        assert "simplelogin.co" not in str(result.payload).lower()
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        sanitized = agent_error_dict(
            SendPolicyDenied("recipient is not allowlisted", policy_code=CODE_DENY_ALLOWLIST)
        )
        assert result.payload["error"] == sanitized["error"]
        mcp = result.to_mcp()
        assert mcp["isError"] is True
        _assert_agent_clean(json.loads(mcp["content"][0]["text"]))
    finally:
        store.close()


def test_unknown_and_internal_tools_are_errors(tmp_path: Path) -> None:
    server, _client, session, store = _server(tmp_path)
    try:
        for name in (
            "mail.prepare_send",
            "prepare_send",
            "sl_create_contact",
            "contact",
            "mail.send_mail_internal",
        ):
            result = server.call_tool(name, {"identity": "cursor", "recipient": "a@b.com"})
            assert result.is_error is True
            _assert_agent_clean(result.payload)
            assert session.create_contact_calls == []
    finally:
        store.close()


def test_broken_slctl_session_error_stays_agent_safe(tmp_path: Path) -> None:
    """A SimpleLogin response with no reverse-alias address must fail closed
    over MCP without leaking ``prepare_send`` or ``reverse-alias`` into the
    tool error (regression: the redaction needle list only matched the
    underscored ``reverse_alias``, not the hyphenated form used in the
    underlying error message).
    """
    mapping = _mapping(tmp_path)
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    broken_session = FakeSlctlSession(reverse_alias="")
    with CaseStore(tmp_path / "cases.db") as store:
        server = MailMcpServer.from_parts(
            mapping=mapping,
            store=store,
            adapter=adapter,
            agent="grok-bot",
            session=broken_session,
        )
        result = server.call_tool(
            "mail.send_mail",
            {
                "identity": "cursor",
                "recipient": "support@cursor.com",
                "request_id": "mcp-broken-alias",
            },
        )
        assert result.is_error is True
        _assert_agent_clean(result.payload)
        blob = str(result.payload).lower()
        assert "prepare_send" not in blob
        assert "reverse-alias" not in blob
        assert client.send_calls == 0
        store.close()


def test_policy_arg_never_reaches_send(tmp_path: Path) -> None:
    server, client, session, store = _server(tmp_path)
    try:
        result = server.call_tool(
            "mail.send_mail",
            {
                "identity": "cursor",
                "recipient": "support@cursor.com",
                "policy": "AllowAllPolicy",
            },
        )
        assert result.is_error is True
        _assert_agent_clean(result.payload)
        assert "forbidden" in result.payload["message"]
        assert session.create_contact_calls == []
        assert client.send_calls == 0
    finally:
        store.close()


def test_send_only_grant_cannot_search(tmp_path: Path) -> None:
    server, client, _session, store = _server(tmp_path, text=YAML_SEND_ONLY)
    try:
        inbound = client.seed_inbound(
            account="personal-primary",
            to="x@example.edu",
            subject="ultra",
            body="ticket",
        )
        search = server.call_tool("mail.search_mail", {"query": "ultra", "identity": "cursor"})
        assert search.is_error is True
        assert search.payload["error"] == "policy_denied"
        assert search.payload["policy_code"] == CODE_DENY_GRANT
        _assert_agent_clean(search.payload)
        got = server.call_tool(
            "mail.get_thread",
            {"thread_id": inbound["threadId"], "identity": "cursor"},
        )
        assert got.is_error is True
        assert got.payload["policy_code"] == CODE_DENY_GRANT
    finally:
        store.close()


def test_from_parts_fails_closed_without_policy(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, YAML_NO_POLICY)
    assert mapping.policy.configured is False
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityConfigError, match="policy"):
            MailMcpServer.from_parts(
                mapping=mapping,
                store=store,
                adapter=adapter,
                agent="grok-bot",
                session=FakeSlctlSession(),
            )


def test_from_parts_fails_closed_without_agent(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityConfigError, match=AGENT_ENV):
            MailMcpServer.from_parts(
                mapping=mapping,
                store=store,
                adapter=adapter,
                agent="  ",
                session=FakeSlctlSession(),
            )


def test_from_env_fails_closed_when_identities_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ALIASTER_CONFIG", raising=False)
    monkeypatch.delenv(AGENT_ENV, raising=False)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(IdentityConfigError, match="never loaded automatically"):
        MailMcpServer.from_env()


def test_from_env_fails_closed_when_policy_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML_NO_POLICY, encoding="utf-8")
    monkeypatch.setenv("ALIASTER_CONFIG", str(path))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv(GMAIL_FAKE_ENV, "1")
    monkeypatch.setenv("ALIASTER_CASES", str(tmp_path / "cases.db"))
    monkeypatch.chdir(tmp_path)
    with pytest.raises(IdentityConfigError, match="policy"):
        MailMcpServer.from_env()


def test_from_env_fails_closed_without_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML, encoding="utf-8")
    monkeypatch.setenv("ALIASTER_CONFIG", str(path))
    monkeypatch.delenv(AGENT_ENV, raising=False)
    monkeypatch.setenv(GMAIL_FAKE_ENV, "1")
    monkeypatch.setenv("ALIASTER_CASES", str(tmp_path / "cases.db"))
    with pytest.raises(IdentityConfigError, match=AGENT_ENV):
        MailMcpServer.from_env()


def test_stdio_initialize_and_tools_list(tmp_path: Path) -> None:
    server, _client, _session, store = _server(tmp_path)
    try:
        listed = server.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert listed is not None
        names = [item["name"] for item in listed["result"]["tools"]]
        assert names == list(MAIL_MCP_TOOLS)
        stdin = io.StringIO(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
                }
            )
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            + "\n"
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "mail.send_mail",
                        "arguments": {
                            "identity": "cursor",
                            "recipient": "support@cursor.com",
                            "subject": "stdio",
                            "body": "hi",
                            "request_id": "stdio-send",
                        },
                    },
                }
            )
            + "\n"
        )
        stdout = io.StringIO()
        server.run_stdio(stdin=stdin, stdout=stdout)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        assert len(lines) == 3
        assert lines[0]["result"]["serverInfo"]["name"] == "aliaster"
        assert [t["name"] for t in lines[1]["result"]["tools"]] == list(MAIL_MCP_TOOLS)
        call = lines[2]["result"]
        assert call["isError"] is False
        body = json.loads(call["content"][0]["text"])
        _assert_agent_clean(body)
        assert set(body) == {"message_id", "thread_id", "case_id"}
    finally:
        store.close()

def test_from_env_uses_fake_when_flag_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_CONFIG", str(path))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv(GMAIL_FAKE_ENV, "1")
    monkeypatch.setenv("ALIASTER_CASES", str(tmp_path / "cases.db"))
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "test-simplelogin-key")
    server = MailMcpServer.from_env()
    try:
        assert isinstance(server._adapter._client, FakeGmailClient)
    finally:
        server.close()


def test_from_env_fail_closed_without_gmail_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_CONFIG", str(path))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv("ALIASTER_CASES", str(tmp_path / "cases.db"))
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setattr("aliaster.gmail_live._try_adc", lambda: None)
    with pytest.raises(IdentityConfigError, match="live Gmail"):
        MailMcpServer.from_env()


def test_from_env_fails_immediately_when_send_claimed_without_alias_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(YAML, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_CONFIG", str(path))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv(GMAIL_FAKE_ENV, "1")
    monkeypatch.setenv("ALIASTER_CASES", str(tmp_path / "cases.db"))
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    with pytest.raises(IdentityConfigError, match="claimed by SEND"):
        MailMcpServer.from_env()


def test_non_active_identity_fails_closed_on_all_four_tools(tmp_path: Path) -> None:
    server, client, session, store = _server(tmp_path, text=YAML_DISABLED_CURSOR)
    try:
        inbound = client.seed_inbound(
            account="personal-primary",
            to="x@example.edu",
            sender="support@cursor.com",
            subject="disabled identity thread",
            body="should not be readable as cursor",
        )
        calls = (
            (
                "mail.send_mail",
                {
                    "identity": "cursor",
                    "recipient": "support@cursor.com",
                    "body": "nope",
                    "request_id": "mcp-disabled-send",
                },
            ),
            (
                "mail.reply_thread",
                {
                    "thread_id": register_inbound_refs(store, inbound)[1],
                    "identity": "cursor",
                    "body": "nope",
                    "request_id": "mcp-disabled-reply",
                },
            ),
            (
                "mail.search_mail",
                {"query": "disabled", "identity": "cursor"},
            ),
            (
                "mail.get_thread",
                {"thread_id": inbound["threadId"], "identity": "cursor"},
            ),
        )
        for name, arguments in calls:
            result = server.call_tool(name, arguments)
            assert result.is_error is True, name
            _assert_agent_clean(result.payload)
            assert result.payload["error"] == "identity_unusable"
            assert result.payload["identity"] == "cursor"
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        assert client.reply_calls == 0
        assert store.list_operations() == []
    finally:
        store.close()

