"""mail call on a template workspace uses the same gate and outbox as MCP."""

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
from aliaster.mail_contract import EXIT_INPUT_OR_RUNTIME, EXIT_OPERATION_FAILED
from aliaster.mcp import MailMcpServer
from aliaster.slctl.cli import app
from aliaster.template.connector import TEMPLATE_WORKSPACE_ENV
from tests.test_mcp import YAML, FakeSlctlSession, _CountingClient, _assert_agent_clean
from tests.test_template_regate import _finalized_active
from tests.test_template_runtime_gate import _template
from tests.test_template_slice2 import CANARY_SECRET

runner = CliRunner()


def _arm(orch, env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in {
        **env,
        "ALIASTER_CONFIG": str(orch.workspace / "identities.yaml"),
        "ALIASTER_CASES": str(orch.workspace / "cases.db"),
        TEMPLATE_WORKSPACE_ENV: str(orch.workspace),
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("ALIASTER_GMAIL_FAKE", raising=False)


def _operation_count(path: Path) -> int:
    with CaseStore(path) as store:
        return len(store.list_operations())


def _forbid_side_effects(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    calls = {"transport": 0, "session": 0}

    def transport(*_args: object, **_kwargs: object) -> None:
        calls["transport"] += 1
        raise AssertionError("transport constructed")

    def session(*_args: object, **_kwargs: object) -> None:
        calls["session"] += 1
        raise AssertionError("alias session constructed")

    monkeypatch.setattr("aliaster.mcp.IdentityTransportPool.from_env", transport)
    monkeypatch.setattr("aliaster.mcp.open_alias_session", session)
    return calls


def test_open_gate_send_is_idempotent_across_cli_and_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _finalized_active(tmp_path)
    _arm(orch, env, monkeypatch)
    client = _CountingClient()
    session = FakeSlctlSession()
    original = MailMcpServer.from_env.__func__

    def wrapped(cls, **kwargs):
        kwargs.setdefault("gmail_client", client)
        kwargs.setdefault("session", session)
        return original(cls, **kwargs)

    monkeypatch.setattr(MailMcpServer, "from_env", classmethod(wrapped))
    arguments = {
        "identity": "shopping",
        "recipient": "person@example.org",
        "subject": "ticket",
        "body": "hello",
        "request_id": "mailcall-gate-send",
    }
    sent = runner.invoke(app, ["mail", "call", "mail.send_mail"], input=json.dumps(arguments))
    assert sent.exit_code == 0, sent.output
    receipt = json.loads(sent.stdout)
    _assert_agent_clean(receipt)
    blob = sent.output
    assert CANARY_SECRET not in blob
    assert str(orch.workspace) not in blob
    assert "shop@aliases.example" not in blob
    assert "simplelogin" not in blob.lower()
    with MailMcpServer.from_env() as server:
        replayed = server.call_tool("mail.send_mail", arguments)
    assert replayed.is_error is False, replayed.payload
    assert replayed.payload == receipt
    _assert_agent_clean(replayed.payload)
    assert client.send_calls == 1
    assert len(session.create_contact_calls) == 1
    assert _operation_count(orch.workspace / "cases.db") == 1


def test_closed_template_gate_has_no_side_effects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token = _template(tmp_path, monkeypatch, active=False)
    calls = _forbid_side_effects(monkeypatch)
    before = _operation_count(orch.workspace / "cases.db")
    sent = runner.invoke(
        app,
        ["mail", "call", "mail.send_mail"],
        input=json.dumps(
            {
                "identity": "shopping",
                "recipient": "person@example.org",
                "subject": "ticket",
                "body": "hello",
                "request_id": "mailcall-gate-closed",
            }
        ),
    )
    assert sent.exit_code == EXIT_INPUT_OR_RUNTIME
    payload = json.loads(sent.stdout)
    assert payload == {"error": "template_gate_closed", "message": "The template workspace gate is closed."}
    assert calls == {"transport": 0, "session": 0}
    assert _operation_count(orch.workspace / "cases.db") == before
    assert sent.stderr == ""
    blob = sent.output
    assert str(orch.workspace) not in blob
    assert CANARY_SECRET not in blob
    assert "template MCP gate is closed" not in blob
    assert "restore valid" not in blob
    assert "fingerprint" not in blob


def test_created_template_identity_is_gate_closed_without_side_effects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.test_template_regate import _gate_env
    from tests.test_template_slice5b import _preflight_passed

    orch, token = _preflight_passed(tmp_path)
    _arm(orch, _gate_env(token), monkeypatch)
    calls = _forbid_side_effects(monkeypatch)
    before = _operation_count(orch.workspace / "cases.db")
    sent = runner.invoke(
        app,
        ["mail", "call", "mail.send_mail"],
        input=json.dumps(
            {
                "identity": "shopping",
                "recipient": "person@example.org",
                "request_id": "mailcall-gate-created",
            }
        ),
    )
    assert sent.exit_code == EXIT_INPUT_OR_RUNTIME
    assert json.loads(sent.stdout) == {
        "error": "template_gate_closed",
        "message": "The template workspace gate is closed.",
    }
    assert calls == {"transport": 0, "session": 0}
    assert _operation_count(orch.workspace / "cases.db") == before
    assert str(orch.workspace) not in sent.output
    assert CANARY_SECRET not in sent.output
    assert "usable ACTIVE" not in sent.output
    assert sent.stderr == ""


@pytest.mark.parametrize("damage", ["delete", "corrupt"])
def test_config_changed_after_open_is_not_echoed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, damage: str
) -> None:
    orch, _token, env = _finalized_active(tmp_path)
    _arm(orch, env, monkeypatch)
    config = orch.workspace / "identities.yaml"
    before = _operation_count(orch.workspace / "cases.db")
    client = _CountingClient()
    session = FakeSlctlSession()
    original = MailMcpServer.from_env.__func__

    def wrapped(cls, **kwargs):
        kwargs.setdefault("gmail_client", client)
        kwargs.setdefault("session", session)
        server = original(cls, **kwargs)
        if damage == "delete":
            config.unlink()
        else:
            config.write_text(
                "identity: [\n"
                f"  {CANARY_SECRET}\n"
                f"  {config}\n"
                "  invalid YAML\n",
                encoding="utf-8",
            )
        return server

    monkeypatch.setattr(MailMcpServer, "from_env", classmethod(wrapped))
    sent = runner.invoke(
        app,
        ["mail", "call", "mail.search_mail"],
        input=json.dumps({"query": "ticket", "identity": "shopping"}),
    )
    assert sent.exit_code == EXIT_OPERATION_FAILED
    assert json.loads(sent.stdout) == {
        "error": IdentityConfigError.code,
        "message": IdentityConfigError.agent_message,
    }
    assert client.send_calls == 0
    assert session.create_contact_calls == []
    assert _operation_count(orch.workspace / "cases.db") == before
    blob = sent.stdout + sent.stderr
    assert str(orch.workspace) not in blob
    assert str(config) not in blob
    assert CANARY_SECRET not in blob
    assert "invalid YAML" not in blob
    assert "is not a file" not in blob
    assert "identities.example" not in blob
    assert "ALIASTER_CONFIG" not in blob
    assert "template MCP gate is closed" not in blob
    assert "restore valid" not in blob
    assert "fingerprint" not in blob
    assert "usable ACTIVE" not in blob
    assert sent.stderr == ""


def test_template_environment_failure_stays_runtime_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token = _template(tmp_path, monkeypatch, active=True)
    monkeypatch.setenv("ALIASTER_AGENT", "")
    calls = _forbid_side_effects(monkeypatch)
    before = _operation_count(orch.workspace / "cases.db")
    sent = runner.invoke(
        app,
        ["mail", "call", "mail.search_mail"],
        input=json.dumps({"query": "", "identity": "shopping"}),
    )
    assert sent.exit_code == EXIT_INPUT_OR_RUNTIME
    assert json.loads(sent.stdout)["error"] == "runtime_unavailable"
    assert calls == {"transport": 0, "session": 0}
    assert _operation_count(orch.workspace / "cases.db") == before
    assert str(orch.workspace) not in sent.output
    assert CANARY_SECRET not in sent.output
    assert "grok-bot" not in sent.output
    assert sent.stderr == ""


def test_status_reports_template_managed_without_probing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token = _template(tmp_path, monkeypatch, active=True)

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("status opened a mailbox runtime")

    monkeypatch.setattr("aliaster.runtime.IdentityTransportPool.from_env", forbidden)
    monkeypatch.setattr("aliaster.mail_service.apply_credential_files_to_environ", forbidden)
    result = runner.invoke(app, ["mail", "status"])
    assert result.exit_code == 0, result.output
    status = json.loads(result.stdout)
    assert status["template_managed"] is True
    assert status["local_configuration_ready"] is True
    assert status["credentials_verified"] is False
    assert status["mailbox_verified"] is False
    assert all(issue["code"] != "invalid_configuration" for issue in status["issues"])
    assert str(orch.workspace) not in result.output
    assert "shop@aliases.example" not in result.output
    assert CANARY_SECRET not in result.output
    assert result.stderr == ""


def test_standalone_process_does_not_load_template_modules(tmp_path: Path) -> None:
    config = tmp_path / "identities.yaml"
    config.write_text(YAML.replace("grok-bot", "aliaster-user").replace("      - REPLY\n      - SEND\n", ""))
    env = {
        key: value
        for key, value in os.environ.items()
        if key in {
            "PATH",
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "TMPDIR",
            "ALIASTER_AUDIT_LOG",
            "LANG",
            "LC_ALL",
        }
    }
    env.update(
        {
            "ALIASTER_CONFIG": str(config),
            "ALIASTER_CASES": str(tmp_path / "cases.db"),
            "ALIASTER_AGENT": "aliaster-user",
            "ALIASTER_GMAIL_FAKE": "1",
        }
    )
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            """
import json, sys
from typer.testing import CliRunner
from aliaster.slctl.cli import app
runner = CliRunner()
status = runner.invoke(app, ["mail", "status"])
assert status.exit_code == 0, status.output
body = json.loads(status.stdout)
assert "template_managed" not in body
assert body["local_configuration_ready"] is True
call = runner.invoke(
    app, ["mail", "call", "mail.search_mail"], input=json.dumps({"query": ""})
)
assert call.exit_code == 0, call.output
loaded = sorted(
    name
    for name in sys.modules
    if name == "aliaster.mcp" or name.startswith("aliaster.template")
)
assert loaded == [], loaded
print("independent")
""",
        ],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "independent\n"
