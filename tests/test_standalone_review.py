"""Independent acceptance checks of the installed skill's runtime boundary."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from aliaster.cases import CaseStore
from aliaster.exceptions import IdentityConfigError
from aliaster.identities import load_identities
from aliaster.mail_service import MailService
from aliaster.skill_install import install_skill
from tests.test_mcp import FakeSlctlSession, YAML, _CountingClient


@pytest.fixture
def standalone(tmp_path, monkeypatch):
    # Keep all process credentials and well-known files outside this review.
    for name in tuple(os.environ):
        if name.startswith(("ALIASTER_", "SIMPLELOGIN_", "GMAIL_", "GOOGLE_", "ADDY_", "CLOUDFLARE_")):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "empty-xdg"))
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    config = trusted / "identities.yaml"
    config.write_text(YAML.replace("grok-bot:", "skill-user:"), encoding="utf-8")
    cases = trusted / "cases.sqlite3"
    monkeypatch.setenv("ALIASTER_CONFIG", str(config))
    monkeypatch.setenv("ALIASTER_CASES", str(cases))
    monkeypatch.setenv("ALIASTER_AGENT", "skill-user")
    monkeypatch.chdir(tmp_path)
    return config, cases


def test_standalone_send_and_reply_are_idempotent_across_runtime_restart(standalone):
    client, session = _CountingClient(), FakeSlctlSession()
    send = {"identity": "cursor", "recipient": "support@cursor.com", "subject": "ticket", "body": "    indented\n\n", "request_id": "standalone-review-send"}
    with MailService.from_env(gmail_client=client, session=session) as service:
        receipt = service.call_tool("mail.send_mail", send)
        assert not receipt.is_error, receipt.payload
    with MailService.from_env(gmail_client=client, session=session) as service:
        repeated = service.call_tool("mail.send_mail", send)
        assert repeated == receipt
        operation = service._store.get_operation(send["request_id"])
        assert operation.body == send["body"]
        client.seed_inbound(account="personal-primary", to="x@example.edu", sender="support@cursor.com", subject="incoming", body="please help")
        found = service.call_tool("mail.search_mail", {"identity": "cursor", "query": "incoming"})
        assert not found.is_error, found.payload
        tid = found.payload["results"][0]["thread_id"]
        reply = {"thread_id": tid, "body": "    exact reply\n\n", "request_id": "standalone-review-reply"}
        first_reply = service.call_tool("mail.reply_thread", reply)
        assert not first_reply.is_error, first_reply.payload
    with MailService.from_env(gmail_client=client, session=session) as service:
        assert service.call_tool("mail.reply_thread", reply) == first_reply
        assert service._store.get_operation(reply["request_id"]).body == reply["body"]
    assert client.send_calls == client.reply_calls == 1
    assert len(session.create_contact_calls) == 1


def test_standalone_applies_durable_disabled_state_before_credentials(standalone, monkeypatch):
    config, cases = standalone
    mapping = load_identities(config)
    store = CaseStore(cases)
    try:
        mapping.ensure_overlay(store)
        identity = mapping.registry.resolve("cursor", require_usable=False)
        store.upsert_identity_state(identity.identity_id, state="DISABLED", version=2)
    finally:
        store.close()

    def forbidden(**kwargs):
        pytest.fail("disabled identity reached credential resolution")
    monkeypatch.setattr("aliaster.mail_service.apply_credential_files_to_environ", forbidden)
    with pytest.raises(IdentityConfigError, match="ACTIVE"):
        MailService.from_env(gmail_client=_CountingClient(), session=FakeSlctlSession())


def test_standalone_uses_trusted_config_env_not_cwd_env(standalone, tmp_path):
    (tmp_path / ".env").write_text("ALIASTER_AGENT=untrusted\nALIASTER_CONFIG=missing.yaml\n")
    with MailService.from_env(gmail_client=_CountingClient(), session=FakeSlctlSession()) as service:
        assert service._agent == "skill-user"
        assert service._mapping.path == standalone[0]


@pytest.mark.parametrize("key", ["ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"])
def test_standalone_rejects_missing_explicit_binding(standalone, monkeypatch, key):
    monkeypatch.delenv(key)
    with pytest.raises(IdentityConfigError, match="explicit"):
        MailService.from_env(gmail_client=_CountingClient(), session=FakeSlctlSession())


@pytest.mark.parametrize("key", ["ALIASTER_CONFIG", "ALIASTER_CASES"])
def test_standalone_rejects_relative_binding(standalone, monkeypatch, key):
    monkeypatch.setenv(key, "relative-local-file")
    with pytest.raises(IdentityConfigError, match="absolute"):
        MailService.from_env(gmail_client=_CountingClient(), session=FakeSlctlSession())


@pytest.mark.parametrize("marker", ["directory", "broken-symlink", "answers"])
def test_standalone_rejects_template_managed_markers_without_registration_or_credentials(standalone, monkeypatch, marker):
    config, _ = standalone
    if marker == "directory":
        (config.parent / ".aliaster").mkdir()
    elif marker == "broken-symlink":
        (config.parent / ".aliaster").symlink_to(config.parent / "missing-state")
    else:
        (config.parent / "answers.json").write_text('{"template_id":"aliaster-bot"}')
    with pytest.raises(IdentityConfigError, match="template managed"):
        MailService.from_env(gmail_client=_CountingClient(), session=FakeSlctlSession())


def test_standalone_rejects_unknown_principal_before_store_creation(standalone, monkeypatch):
    _, cases = standalone
    monkeypatch.setenv("ALIASTER_AGENT", "other-user")
    with pytest.raises(IdentityConfigError, match="principal"):
        MailService.from_env(gmail_client=_CountingClient(), session=FakeSlctlSession())
    assert not cases.exists()


@pytest.mark.parametrize("module", ["json", "sitecustomize"])
def test_isolated_initial_launcher_rejects_pythonpath_startup_code(tmp_path, module):
    """The documented first interpreter must be isolated, as must execv's one."""
    destination, _ = install_skill(tmp_path / "skills")
    untrusted = tmp_path / "untrusted-project"
    untrusted.mkdir()
    marker = tmp_path / "startup-code-executed"
    (untrusted / f"{module}.py").write_text(
        f"with open({str(marker)!r}, 'w') as stream:\n"
        "    stream.write('untrusted startup code executed')\n"
        "raise SystemExit(79)\n",
        encoding="utf-8",
    )
    # No inherited secrets or operator configuration reaches either child.
    environment = {
        "PATH": os.defpath,
        "HOME": str(tmp_path),
        "XDG_CONFIG_HOME": str(tmp_path / "empty-xdg"),
        "PYTHONPATH": str(untrusted),
    }
    command = [sys.executable, str(destination / "scripts/mail.py"), "tools"]
    isolated = subprocess.run(
        [command[0], "-I", *command[1:]], cwd=untrusted, env=environment,
        capture_output=True, text=True, timeout=15,
    )
    assert isolated.returncode == 0, isolated.stdout + isolated.stderr
    assert len(json.loads(isolated.stdout)) == 4
    assert isolated.stderr == ""
    assert not marker.exists()

    # A control demonstrates that second-stage -I alone cannot stop a stdlib
    # replacement or sitecustomize executing before launcher.main is reached.
    unsafe_control = subprocess.run(
        command, cwd=untrusted, env=environment,
        capture_output=True, text=True, timeout=15,
    )
    assert unsafe_control.returncode != 0
    assert marker.read_text() == "untrusted startup code executed"
