from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from aliaster.mail_service import MailService
from aliaster.slctl.cli import app
from tests.test_mcp import YAML_SEND_ONLY, _assert_agent_clean, _server

runner = CliRunner()


def invoke(name, arguments):
    return runner.invoke(app, ["mail", "call", name], input=json.dumps(arguments))


def test_catalog_does_not_construct_runtime(monkeypatch):
    def forbidden():
        pytest.fail("catalog must be offline")
    monkeypatch.setattr(MailService, "from_env", forbidden)
    result = runner.invoke(app, ["mail", "tools"])
    assert result.exit_code == 0
    assert {tool["name"] for tool in json.loads(result.stdout)} == {
        "mail.search_mail", "mail.get_thread", "mail.send_mail", "mail.reply_thread"
    }


@pytest.mark.parametrize("name,raw", [
    ("mail.search_mail", "not json"),
    ("mail.search_mail", "null"),
    ("mail.search_mail", "[]"),
    ("mail.search_mail", '{"query":"x","agent":"admin"}'),
    ("mail.search_mail", '{"query":"x","policy":"allow"}'),
    ("mail.search_mail", '{"query":"x","mailbox":"other"}'),
    ("mail.search_mail", '{"query":"x","max_results":true}'),
    ("mail.search_mail", '{"query":"x","private-secret-value":"hidden"}'),
    ("mail.search_mail", "x" * 1_000_001),
    ("contact.create", "{}"),
])
def test_bad_input_rejected_before_runtime(monkeypatch, name, raw):
    def forbidden():
        pytest.fail("invalid request constructed runtime")
    monkeypatch.setattr(MailService, "from_env", forbidden)
    result = runner.invoke(app, ["mail", "call", name], input=raw)
    assert result.exit_code == 2
    assert json.loads(result.stdout)["error"] == "invalid_arguments"
    assert "private-secret-value" not in result.output
    assert result.stderr == ""


@pytest.mark.parametrize("name,args", [
    ("mail.send_mail", {"identity": "cursor", "recipient": "support@cursor.com"}),
    ("mail.reply_thread", {"thread_id": "tid_123", "request_id": "  "}),
])
def test_outbound_requires_stable_request_id(monkeypatch, name, args):
    def forbidden():
        pytest.fail("missing request id constructed runtime")
    monkeypatch.setattr(MailService, "from_env", forbidden)
    result = invoke(name, args)
    assert result.exit_code == 2
    assert json.loads(result.stdout)["error"] == "request_id_required"


def test_runtime_failure_does_not_leak_exception(monkeypatch):
    def fail():
        raise RuntimeError("private-secret-value at /private/mail/config")
    monkeypatch.setattr(MailService, "from_env", fail)
    result = invoke("mail.search_mail", {"query": ""})
    assert result.exit_code == 2
    assert json.loads(result.stdout)["error"] == "runtime_unavailable"
    assert "private" not in result.output
    assert result.stderr == ""


def test_mail_round_trip_and_retries_share_product_boundary(tmp_path, monkeypatch):
    server, client, session, store = _server(tmp_path, leak=True)
    monkeypatch.setattr(MailService, "from_env", lambda: server)
    args = {"identity": "cursor", "recipient": "support@cursor.com", "subject": "ticket", "body": "hello", "request_id": "cli-send-1"}
    try:
        sent = invoke("mail.send_mail", args)
        assert sent.exit_code == 0, sent.output
        receipt = json.loads(sent.stdout)
        _assert_agent_clean(receipt)
        repeated = invoke("mail.send_mail", args)
        assert repeated.exit_code == 0, repeated.output
        assert json.loads(repeated.stdout) == receipt
        assert client.send_calls == 1
        assert len(session.create_contact_calls) == 1

        client.seed_inbound(account="personal-primary", to="x@example.edu", sender="support@cursor.com", subject="incoming", body="please help")
        found = invoke("mail.search_mail", {"identity": "cursor", "query": "incoming"})
        assert found.exit_code == 0, found.output
        payload = json.loads(found.stdout)
        _assert_agent_clean(payload)
        thread = payload["results"][0]["thread_id"]
        got = invoke("mail.get_thread", {"identity": "cursor", "thread_id": thread})
        assert got.exit_code == 0, got.output
        _assert_agent_clean(json.loads(got.stdout))
        reply_args = {"thread_id": thread, "body": "thanks", "request_id": "cli-reply-1"}
        reply = invoke("mail.reply_thread", reply_args)
        assert reply.exit_code == 0, reply.output
        again = invoke("mail.reply_thread", reply_args)
        assert again.exit_code == 0, again.output
        assert json.loads(again.stdout) == json.loads(reply.stdout)
        _assert_agent_clean(json.loads(reply.stdout))
        assert client.reply_calls == 1
        assert len(session.create_contact_calls) == 1
    finally:
        store.close()


def test_policy_denial_has_no_provider_side_effects(tmp_path, monkeypatch):
    server, client, session, store = _server(tmp_path, text=YAML_SEND_ONLY)
    monkeypatch.setattr(MailService, "from_env", lambda: server)
    try:
        read = invoke("mail.search_mail", {"query": ""})
        assert read.exit_code == 1
        assert json.loads(read.stdout)["error"] == "policy_denied"
        send = invoke("mail.send_mail", {"identity": "cursor", "recipient": "someone@denied.example", "request_id": "denied-1"})
        assert send.exit_code == 1
        assert json.loads(send.stdout)["error"] == "policy_denied"
        assert client.send_calls == client.reply_calls == 0
        assert session.create_contact_calls == []
    finally:
        store.close()


def test_unexpected_dispatch_failure_closes_runtime_without_leaking(monkeypatch):
    class Broken:
        closed = False

        def call_tool(self, *_):
            raise RuntimeError("private-secret-value")

        def close(self):
            self.closed = True

    server = Broken()
    monkeypatch.setattr(MailService, "from_env", lambda: server)
    result = invoke("mail.search_mail", {"query": ""})
    assert result.exit_code == 1
    assert json.loads(result.stdout)["error"] == "operation_failed"
    assert "private-secret-value" not in result.output
    assert server.closed


def test_cleanup_failure_preserves_confirmed_receipt(tmp_path, monkeypatch):
    server, client, _, store = _server(tmp_path)
    monkeypatch.setattr(MailService, "from_env", lambda: server)
    def fail_close():
        raise RuntimeError("private-secret-value")
    monkeypatch.setattr(server, "close", fail_close)
    try:
        result = invoke("mail.send_mail", {"identity": "cursor", "recipient": "support@cursor.com", "request_id": "cleanup-1"})
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["message_id"].startswith("mid_")
        assert client.send_calls == 1
        assert "private-secret-value" not in result.output
    finally:
        store.close()
