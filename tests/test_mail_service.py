"""Independent mail execution, including the real env bootstrap and local state."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aliaster.cases import CaseStore
from aliaster.exceptions import IdentityConfigError
from aliaster.identities import load_identities
from aliaster.mail_contract import TOOL_SCHEMAS, validate_tool_arguments
from aliaster.mail_service import MailService
from aliaster.slctl.cli import app
from tests.test_mcp import YAML, YAML_NO_POLICY, FakeSlctlSession, _CountingClient

runner = CliRunner()


@pytest.fixture
def standalone(tmp_path, monkeypatch):
    config = tmp_path / "identities.yaml"
    config.write_text(YAML.replace("grok-bot", "aliaster-user"))
    monkeypatch.setenv("ALIASTER_CONFIG", str(config))
    monkeypatch.setenv("ALIASTER_CASES", str(tmp_path / "cases.db"))
    monkeypatch.setenv("ALIASTER_AGENT", "aliaster-user")
    monkeypatch.delenv("ALIASTER_TEMPLATE_WORKSPACE", raising=False)
    monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")
    return config


def test_undeclared_mail_service_reads_well_known_simplelogin(
    standalone, monkeypatch
) -> None:
    from aliaster.credential_files import WELL_KNOWN_FILENAMES, default_credential_dir
    from tests.secret_store_support import CANARY_SL, write_secret_file

    workspace = standalone.parent
    assert not (workspace / ".aliaster-secrets.json").exists()
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    known = default_credential_dir() / WELL_KNOWN_FILENAMES["SIMPLELOGIN_API_KEY"]
    write_secret_file(known, CANARY_SL)
    with MailService.from_env(
        gmail_client=_CountingClient(), session=FakeSlctlSession()
    ):
        pass
    assert os.environ.get("SIMPLELOGIN_API_KEY") == CANARY_SL


def test_env_bootstrap_four_operations_and_persistent_idempotency(standalone):
    client, session = _CountingClient(), FakeSlctlSession()
    original_body = '    print("keep indentation")\n\n'
    with MailService.from_env(gmail_client=client, session=session) as service:
        sent = service.call_tool("mail.send_mail", {
            "identity": "cursor", "recipient": "support@cursor.com",
            "body": original_body, "subject": "  exact subject  ", "request_id": "standalone-send",
        })
        assert not sent.is_error, sent.payload
        client.seed_inbound(account="personal-primary", to="x@example.edu", sender="support@cursor.com", subject="incoming", body="help")
        found = service.call_tool("mail.search_mail", {"query": "incoming", "identity": "cursor"})
        assert not found.is_error, found.payload
        tid = found.payload["results"][0]["thread_id"]
        thread = service.call_tool("mail.get_thread", {"thread_id": tid})
        assert not thread.is_error, thread.payload
        reply = service.call_tool("mail.reply_thread", {"thread_id": tid, "body": original_body, "request_id": "standalone-reply"})
        assert not reply.is_error, reply.payload
        operations = service._store._conn.execute("SELECT body, subject FROM operations ORDER BY created_at").fetchall()
        assert len(operations) == 2
        assert all(row["body"] == original_body for row in operations)
        assert operations[0]["subject"] == "  exact subject  "
    with MailService.from_env(gmail_client=client, session=session) as reopened:
        repeated = reopened.call_tool("mail.send_mail", {
            "identity": "cursor", "recipient": "support@cursor.com",
            "body": original_body, "subject": "  exact subject  ", "request_id": "standalone-send",
        })
        assert repeated == sent
        again = reopened.call_tool("mail.reply_thread", {"thread_id": tid, "body": original_body, "request_id": "standalone-reply"})
        assert again == reply
        assert client.send_calls == client.reply_calls == 1
        assert len(session.create_contact_calls) == 1


def test_read_only_needs_no_alias_session_or_host(standalone, monkeypatch):
    standalone.write_text(standalone.read_text().replace("      - REPLY\n      - SEND\n", ""))
    def forbidden(*a, **k):
        pytest.fail("read-only runtime constructed AliasProvider")
    monkeypatch.setattr("aliaster.mail_service.open_alias_session", forbidden)
    with MailService.from_env() as service:
        assert not service.call_tool("mail.search_mail", {"query": ""}).is_error


@pytest.mark.parametrize("marker", ["state_dir", "answers", "explicit", "broken_state_link"])
def test_standalone_rejects_legacy_host_config_before_transport(standalone, monkeypatch, marker):
    if marker == "state_dir":
        (standalone.parent / ".aliaster").mkdir()
    elif marker == "answers":
        (standalone.parent / "answers.json").write_text('{"template_id":"aliaster-bot"}')
    elif marker == "explicit":
        monkeypatch.setenv("ALIASTER_TEMPLATE_WORKSPACE", str(standalone.parent))
    else:
        (standalone.parent / ".aliaster").symlink_to(standalone.parent / "missing")
    def forbidden(*a, **k):
        pytest.fail("legacy configuration constructed a transport")
    monkeypatch.setattr("aliaster.mail_service.IdentityTransportPool.from_env", forbidden)
    with pytest.raises(
        IdentityConfigError,
        match="template managed configuration requires a separate standalone setup",
    ):
        MailService.from_env()


@pytest.mark.parametrize("name", ["ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"])
def test_never_discovers_configuration_from_cwd(standalone, monkeypatch, name):
    monkeypatch.chdir(standalone.parent)
    monkeypatch.delenv(name)
    with pytest.raises(IdentityConfigError, match="explicit"):
        MailService.from_env()


def test_read_only_import_has_no_host_dependency(standalone, tmp_path):
    standalone.write_text(standalone.read_text().replace("      - REPLY\n      - SEND\n", ""))
    env = {key: value for key, value in os.environ.items() if key in {"PATH", "HOME", "XDG_CONFIG_HOME", "ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT", "ALIASTER_GMAIL_FAKE"}}
    result = subprocess.run([sys.executable, "-I", "-c", '''
import sys
from aliaster.mail_service import MailService
with MailService.from_env() as service:
    assert not service.call_tool("mail.search_mail", {"query": ""}).is_error
assert not any(name == "aliaster.mcp" or name.startswith("aliaster.template") for name in sys.modules)
print("independent")
'''], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "independent\n"


def test_status_is_local_safe_and_does_not_claim_mailbox_verification(standalone, monkeypatch):
    monkeypatch.setattr("aliaster.mail_service.apply_credential_files_to_environ", lambda **k: pytest.fail("status read credentials"))
    monkeypatch.setattr("aliaster.mail_service.IdentityTransportPool.from_env", lambda **k: pytest.fail("status built transport"))
    result = runner.invoke(app, ["mail", "status"])
    assert result.exit_code == 0, result.output
    status = json.loads(result.stdout)
    assert status["local_configuration_ready"]
    assert status["mailbox_verified"] is status["credentials_verified"] is False
    assert status["identities"] == [{"identity": "cursor", "state": "ACTIVE", "send_mode": "allow"}]
    assert status["grants"] == ["READ", "REPLY", "SEND"]
    assert "x@example.edu" not in result.stdout
    assert "personal-primary" not in result.stdout
    assert str(standalone) not in result.stdout


def test_status_respects_persisted_disabled_identity(standalone):
    mapping = load_identities(standalone)
    record = mapping.registry.records()[0]
    with CaseStore(Path(os.environ["ALIASTER_CASES"])) as store:
        store.upsert_identity_state(record.identity_id, state="DISABLED", version=2)
    result = runner.invoke(app, ["mail", "status"])
    status = json.loads(result.stdout)
    assert result.exit_code == 2
    assert status["identities"][0]["state"] == "DISABLED"
    assert not status["local_configuration_ready"]
    with pytest.raises(IdentityConfigError, match="ACTIVE"):
        MailService.from_env()


def test_status_missing_binding_returns_safe_diagnostics(monkeypatch, tmp_path):
    for name in ("ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["mail", "status"])
    assert result.exit_code == 2
    status = json.loads(result.stdout)
    assert {issue["setting"] for issue in status["issues"]} == {"ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"}
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", ["mail.send_mail", "mail.reply_thread"])
def test_body_and_subject_whitespace_are_not_normalized(name):
    args = {"identity": " cursor ", "recipient": " support@cursor.com "} if name.endswith("send_mail") else {"thread_id": " tid_123 "}
    args.update(body="  \n\n", request_id=" stable ")
    parsed = validate_tool_arguments(TOOL_SCHEMAS[name]["inputSchema"], args)
    assert parsed["body"] == "  \n\n"
    assert parsed["request_id"] == "stable"
