"""P3: slctl doctor fail-closed self-check."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from aliaster.doctor import STATUS_ERROR, STATUS_OK, STATUS_WARN, run_doctor
from aliaster.slctl.cli import app

_runner = CliRunner()

HEALTHY = """
identities:
  cursor:
    alias: cursor@example.com
    mailbox: personal
    send_mode: allow
mailboxes:
  personal:
    provider: gmail
    account: primary
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY, SEND]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 20
"""

# IMAP+SMTP identity declared ACTIVE with send_mode allow — IMAP+SMTP
# cannot reply, so this must be flagged as an error by doctor.
BROKEN = """
identities:
  cursor:
    alias: cursor@example.com
    mailbox: imap-box
    transport: imap-a
    send_mode: allow
    state: ACTIVE
mailboxes:
  imap-box:
    provider: imap_smtp
    account: primary
transports:
  imap-a:
    driver: imap_smtp
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY, SEND]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 20
"""

NO_POLICY = """
identities:
  cursor:
    alias: cursor@example.com
    mailbox: personal
    send_mode: read-only
mailboxes:
  personal:
    provider: gmail
    account: primary
"""


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _by_name(report, name):
    return next(c for c in report.checks if c.name == name)


def test_doctor_healthy_config_ok(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")  # satisfy gmail creds check
    report = run_doctor(config_path=_write(tmp_path, HEALTHY))
    assert report.ok is True
    assert _by_name(report, "identities.yaml").status == STATUS_OK
    assert _by_name(report, "policy").status == STATUS_OK
    assert _by_name(report, "identity:cursor").status == STATUS_OK


def test_doctor_flags_active_but_incapable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    # IMAP+SMTP ACTIVE + send_mode allow is impossible (no REPLY_THREAD).
    # load_identities itself rejects it, so doctor reports the parse error.
    report = run_doctor(config_path=_write(tmp_path, BROKEN))
    assert report.ok is False
    assert any(c.status == STATUS_ERROR for c in report.checks)


def test_doctor_warns_without_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")
    report = run_doctor(config_path=_write(tmp_path, NO_POLICY))
    # No policy is a warning, not a hard error (read-only identity still usable).
    assert report.ok is True
    assert _by_name(report, "policy").status == STATUS_WARN


def test_doctor_missing_credentials_warns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ALIASTER_GMAIL_FAKE", raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    report = run_doctor(config_path=_write(tmp_path, HEALTHY))
    cred = _by_name(report, "credentials:gmail")
    assert cred.status == STATUS_WARN
    assert report.ok is True  # missing creds is a warning, not an error


def test_doctor_bad_yaml_is_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "identities.yaml"
    path.write_text("identities: {cursor: {alias: not-an-email, mailbox: x}}\n", encoding="utf-8")
    report = run_doctor(config_path=path)
    assert report.ok is False
    assert _by_name(report, "identities.yaml").status == STATUS_ERROR


def test_cli_doctor_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")
    monkeypatch.setenv("ALIASTER_CONFIG", str(_write(tmp_path, HEALTHY)))
    ok = _runner.invoke(app, ["doctor"])
    assert ok.exit_code == 0, f"{ok.stdout}\n{ok.stderr}"
    assert "OK" in ok.stdout

    monkeypatch.setenv("ALIASTER_CONFIG", str(_write(tmp_path, BROKEN)))
    bad = _runner.invoke(app, ["doctor", "--json"])
    assert bad.exit_code == 1
    import json

    payload = json.loads(bad.stdout)
    assert payload["ok"] is False


def test_doctor_placeholder_is_not_a_live_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ALIASTER_GMAIL_FAKE", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv(
        "GMAIL_OAUTH_TOKEN_PATH", "${secret_file:GMAIL_OAUTH_TOKEN_PATH}"
    )
    report = run_doctor(config_path=_write(tmp_path, HEALTHY))
    cred = _by_name(report, "credentials:gmail")
    assert cred.status == STATUS_WARN
    assert report.ok is True
