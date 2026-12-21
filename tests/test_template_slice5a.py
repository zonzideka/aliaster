"""Slice 5a: strict Grok Bot doctor gate and MCP claimed-binding startup."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aliaster.doctor import (
    CHECK_ALIAS_CREDS,
    CHECK_ACCOUNT_PROBE,
    CHECK_DESTINATION,
    CHECK_FAKE,
    CHECK_FALLBACK_PREFERRED,
    CHECK_FALLBACK_REPLACEMENT,
    CHECK_POLICY,
    CHECK_POLICY_LISTS,
    CHECK_PROBE_FINGERPRINT,
    CHECK_RECIPIENT_MODE,
    CHECK_SKIP,
    CHECK_TRANSPORT_CREDS,
    CODE_ACCOUNT_UNPROVED,
    CODE_FAKE_NOT_ALLOWED,
    CODE_FRESH_SKIP,
    CODE_MISSING_ALIAS_CRED,
    CODE_MISSING_DESTINATION,
    CODE_PREFERRED_FAILED,
    CODE_PROBE_FAILED,
    CODE_SKIP_SEND,
    CODE_STALE_PROBE,
    CODE_UNKNOWN_TRANSPORT,
    CODE_UNREADABLE_CRED,
    PROFILE_GROKBOT,
    PROFILE_LOCAL,
    PROFILE_OFFLINE,
    STATUS_ERROR,
    STATUS_OK,
    STATUS_WARN,
    run_doctor,
)
from aliaster.mail_contract import AGENT_ENV
from aliaster.slctl.cli import app
from aliaster.template import TemplateState
from aliaster.template.mail_binding import (
    DRIVER_GMAIL,
    MODE_DEDICATED,
    MODE_MATCH,
    MODE_SKIPPED,
    TransportProbeResult,
)
from aliaster.template.states import CAPABILITY_READ, CAPABILITY_REPLY, CAPABILITY_SEND
from aliaster.transport import GMAIL_AVAILABLE
from tests.test_template_slice2 import CANARY_SECRET
from tests.test_template_slice4b import _matching_probe, _policy_selected

_runner = CliRunner()
_GMAIL_CAPS = tuple(sorted(item.value for item in GMAIL_AVAILABLE))

FULL_SEND = """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: forwarding
    transport: gmail-a
    send_mode: allow
    state: CREATED
mailboxes:
  forwarding:
    provider: gmail
    account: gmail-a
    email: owner@example.net
transports:
  gmail-a:
    driver: gmail
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - REPLY
      - SEND
  new_send_recipients:
    mode: allowlist
    recipients: []
    domains:
      - cursor.com
    allow_all_confirmed: false
  allowlist:
    domains:
      - cursor.com
  daily_quota:
    default: 20
"""

DENY_NEW_SEND = """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: forwarding
    transport: gmail-a
    send_mode: reply-only
    state: CREATED
mailboxes:
  forwarding:
    provider: gmail
    account: gmail-a
    email: owner@example.net
transports:
  gmail-a:
    driver: gmail
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - REPLY
  new_send_recipients:
    mode: deny-new-send
    recipients: []
    domains: []
    allow_all_confirmed: false
  daily_quota:
    default: 20
"""

MISSING_DEST = """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: forwarding
    transport: gmail-a
    send_mode: reply-only
    state: CREATED
mailboxes:
  forwarding:
    provider: gmail
    account: gmail-a
transports:
  gmail-a:
    driver: gmail
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY]
  new_send_recipients:
    mode: deny-new-send
    recipients: []
    domains: []
    allow_all_confirmed: false
  daily_quota:
    default: 20
"""

UNKNOWN_TRANSPORT = """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: forwarding
    transport: not-a-driver
    send_mode: allow
    state: CREATED
mailboxes:
  forwarding:
    provider: gmail
    account: gmail-a
    email: owner@example.net
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY, SEND]
  new_send_recipients:
    mode: allowlist
    recipients: []
    domains: [cursor.com]
    allow_all_confirmed: false
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 20
"""


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _gmail_token(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "type": "authorized_user",
                "client_id": "client",
                "client_secret": "secret",
                "refresh_token": "refresh-token",
            }
        ),
        encoding="utf-8",
    )
    path.chmod(0o600)
    return path


def _by_name(report, name: str):
    matches = [c for c in report.checks if c.name == name]
    assert matches, f"{name} not in {[c.name for c in report.checks]}"
    return matches[0]


def _probe(address: str = "owner@example.net"):
    return _matching_probe(address)


def _strict_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    sl_key: str | None = "sl-test-key",
    token: bool = True,
    agent: str = "grok-bot",
    fake: bool = False,
) -> Path | None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(AGENT_ENV, agent)
    if sl_key is None:
        monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    else:
        monkeypatch.setenv("SIMPLELOGIN_API_KEY", sl_key)
    monkeypatch.delenv("ALIASTER_GMAIL_FAKE", raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    token_path = None
    if fake:
        monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")
    elif token:
        token_path = _gmail_token(tmp_path / "gmail-token.json")
        monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(token_path))
    return token_path


def test_offline_profile_still_warns_on_missing_gmail_creds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ALIASTER_GMAIL_FAKE", raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    report = run_doctor(config_path=_write(tmp_path, FULL_SEND), profile=PROFILE_OFFLINE)
    cred = _by_name(report, "credentials:gmail")
    assert cred.status == STATUS_WARN
    assert report.ok is True


def test_empty_simplelogin_key_fails_full_send_grokbot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path, sl_key=None)
    report = run_doctor(
        config_path=_write(tmp_path, FULL_SEND),
        profile=PROFILE_GROKBOT,
        target_state="ACTIVE",
        probe=_probe(),
    )
    assert report.ok is False
    alias = _by_name(report, CHECK_ALIAS_CREDS)
    assert alias.status == STATUS_ERROR
    assert alias.code == CODE_MISSING_ALIAS_CRED
    assert report.effective_capabilities == ()
    assert report.mail_tools == ()


def test_cli_grokbot_exits_nonzero_without_simplelogin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path, sl_key=None)
    monkeypatch.setenv("ALIASTER_CONFIG", str(_write(tmp_path, FULL_SEND)))
    result = _runner.invoke(
        app, ["doctor", "--profile", "grokbot", "--target-state", "ACTIVE", "--json"]
    )
    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert payload["ok"] is False
    assert payload["profile"] == PROFILE_GROKBOT
    names = [c["name"] for c in payload["checks"]]
    assert CHECK_ALIAS_CREDS in names
    assert "effective_capabilities" in payload


def test_missing_gmail_token_file_fails_even_when_path_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path, token=False)
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(tmp_path / "missing-gmail-token.json"))
    report = run_doctor(
        config_path=_write(tmp_path, FULL_SEND),
        profile=PROFILE_GROKBOT,
        probe=_probe(),
    )
    assert report.ok is False
    cred = _by_name(report, CHECK_TRANSPORT_CREDS)
    assert cred.status == STATUS_ERROR
    assert cred.code == CODE_UNREADABLE_CRED


def test_fake_flag_rejected_on_grokbot_allowed_on_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path, token=False, fake=True)
    blocked = run_doctor(
        config_path=_write(tmp_path, FULL_SEND),
        profile=PROFILE_GROKBOT,
        probe=_probe(),
    )
    assert blocked.ok is False
    fake = _by_name(blocked, CHECK_FAKE)
    assert fake.status == STATUS_ERROR
    assert fake.code == CODE_FAKE_NOT_ALLOWED

    allowed = run_doctor(
        config_path=_write(tmp_path, FULL_SEND),
        profile=PROFILE_LOCAL,
        probe=_probe(),
        selections={
            "mail_binding_mode": MODE_MATCH,
            "account_address": "owner@example.net",
            "forwarding_destination": "owner@example.net",
            "transport": "gmail-a",
        },
    )
    assert _by_name(allowed, CHECK_FAKE).status == STATUS_OK


def test_deny_new_send_empty_lists_is_green(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path)
    report = run_doctor(
        config_path=_write(tmp_path, DENY_NEW_SEND),
        profile=PROFILE_GROKBOT,
        target_state="ACTIVE",
        probe=_probe(),
        selections={
            "mail_binding_mode": MODE_MATCH,
            "account_address": "owner@example.net",
            "forwarding_destination": "owner@example.net",
            "transport": "gmail-a",
            "proved_capabilities": ["READ", "REPLY"],
        },
    )
    assert _by_name(report, CHECK_RECIPIENT_MODE).status == STATUS_OK
    assert _by_name(report, CHECK_POLICY_LISTS).status == STATUS_OK
    assert _by_name(report, CHECK_POLICY).status == STATUS_OK
    if report.ok:
        assert CAPABILITY_SEND not in report.effective_capabilities
        assert CAPABILITY_READ in report.effective_capabilities


def test_missing_policy_blocks_grokbot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path)
    text = """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: forwarding
    send_mode: read-only
mailboxes:
  forwarding:
    provider: gmail
    email: owner@example.net
"""
    report = run_doctor(config_path=_write(tmp_path, text), profile=PROFILE_GROKBOT)
    assert report.ok is False
    assert _by_name(report, CHECK_POLICY).status == STATUS_ERROR


def test_json_check_names_are_stable_without_parsing_prose(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path, sl_key=None)
    report = run_doctor(
        config_path=_write(tmp_path, FULL_SEND),
        profile=PROFILE_GROKBOT,
        probe=_probe(),
    )
    payload = report.to_dict()
    for check in payload["checks"]:
        assert check["name"]
        assert check["status"] in {STATUS_OK, STATUS_WARN, STATUS_ERROR}
        assert "blocking" in check
        if check["status"] == STATUS_ERROR:
            assert check.get("code")
            assert check["blocking"] is True


def test_missing_destination_and_unknown_transport_are_machine_readable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path)
    dest = run_doctor(
        config_path=_write(tmp_path, MISSING_DEST),
        profile=PROFILE_GROKBOT,
        probe=_probe(),
        selections={"mail_binding_mode": MODE_MATCH, "transport": "gmail-a"},
    )
    assert dest.ok is False
    assert _by_name(dest, CHECK_DESTINATION).code == CODE_MISSING_DESTINATION

    unknown = run_doctor(
        config_path=_write(tmp_path, UNKNOWN_TRANSPORT),
        profile=PROFILE_GROKBOT,
        probe=_probe(),
        selections={
            "mail_binding_mode": MODE_MATCH,
            "transport": "not-a-driver",
            "account_address": "owner@example.net",
        },
    )
    assert unknown.ok is False
    assert any(c.code == CODE_UNKNOWN_TRANSPORT for c in unknown.checks)


def test_stale_probe_fingerprint_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path)
    report = run_doctor(
        config_path=_write(tmp_path, DENY_NEW_SEND),
        profile=PROFILE_GROKBOT,
        probe=_probe(),
        workspace=tmp_path,
        selections={
            "mail_binding_mode": MODE_MATCH,
            "account_address": "owner@example.net",
            "forwarding_destination": "owner@example.net",
            "transport": "gmail-a",
            "binding_proof_fingerprint": "stale-fingerprint",
        },
    )
    assert report.ok is False
    assert _by_name(report, CHECK_PROBE_FINGERPRINT).code == CODE_STALE_PROBE


def test_gmail_live_failure_does_not_reuse_historical_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.doctor import _current_binding_fingerprint

    _strict_env(monkeypatch, tmp_path)
    selections = {
        "mail_binding_mode": MODE_MATCH,
        "account_address": "owner@example.net",
        "forwarding_destination": "owner@example.net",
        "transport": "gmail-a",
        "proved_capabilities": ["READ", "REPLY"],
    }
    fingerprint = _current_binding_fingerprint(
        tmp_path, selections=selections, vault_revisions={}, pin_ref=None
    )
    selections["binding_proof_fingerprint"] = fingerprint

    def _failed_probe(_driver: str, _env: object, _expected: object) -> TransportProbeResult:
        return TransportProbeResult(
            driver=DRIVER_GMAIL,
            grokbot_bindable=True,
            credential_present=True,
            account_address=None,
            reason="probe_failed",
        )

    failed = run_doctor(
        config_path=_write(tmp_path, DENY_NEW_SEND),
        profile=PROFILE_GROKBOT,
        target_state="ACTIVE",
        probe=_failed_probe,
        workspace=tmp_path,
        selections=selections,
    )
    assert failed.ok is False
    assert _by_name(failed, CHECK_ACCOUNT_PROBE).code == CODE_PROBE_FAILED

    def _unproved_probe(_driver: str, _env: object, _expected: object) -> TransportProbeResult:
        return TransportProbeResult(
            driver=DRIVER_GMAIL,
            grokbot_bindable=True,
            credential_present=True,
            account_address=None,
            reason="account_address_unproved",
        )

    unproved = run_doctor(
        config_path=_write(tmp_path, DENY_NEW_SEND),
        profile=PROFILE_GROKBOT,
        target_state="ACTIVE",
        probe=_unproved_probe,
        workspace=tmp_path,
        selections=selections,
    )
    assert unproved.ok is False
    assert _by_name(unproved, CHECK_ACCOUNT_PROBE).code == CODE_ACCOUNT_UNPROVED


def test_fallback_reports_preferred_warn_and_replacement_ok(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path)
    report = run_doctor(
        config_path=_write(tmp_path, FULL_SEND),
        profile=PROFILE_GROKBOT,
        probe=_probe("dedicated@example.net"),
        selections={
            "mail_binding_mode": MODE_DEDICATED,
            "fallback_from": MODE_MATCH,
            "fallback_reason": "preferred path failed",
            "account_address": "dedicated@example.net",
            "forwarding_destination": "owner@example.net",
            "transport": "gmail-a",
            "proved_capabilities": ["SEND"],
            "acknowledge_fallback": True,
        },
    )
    preferred = _by_name(report, CHECK_FALLBACK_PREFERRED)
    assert preferred.status == STATUS_WARN
    assert preferred.blocking is False
    assert preferred.code == CODE_PREFERRED_FAILED
    assert _by_name(report, CHECK_FALLBACK_REPLACEMENT).status == STATUS_OK
    if report.ok:
        assert list(report.effective_capabilities) == [CAPABILITY_SEND]


def test_explicit_skip_warns_send_unavailable_on_reconfiguration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path)
    report = run_doctor(
        config_path=_write(tmp_path, DENY_NEW_SEND),
        profile=PROFILE_GROKBOT,
        probe=_probe(),
        selections={
            "mail_binding_mode": MODE_SKIPPED,
            "fresh_skip": False,
            "retain_existing": True,
            "transport": "gmail-a",
            "account_address": "owner@example.net",
            "forwarding_destination": "owner@example.net",
            "proved_capabilities": ["READ", "REPLY"],
        },
    )
    skip = _by_name(report, CHECK_SKIP)
    assert skip.status == STATUS_WARN
    assert skip.blocking is False
    assert skip.code == CODE_SKIP_SEND
    assert "SEND: unavailable (transport skipped)" in skip.detail
    if report.ok:
        assert CAPABILITY_SEND not in report.effective_capabilities
        assert report.ok is True


def test_fresh_skip_is_error_and_enables_no_mail_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch = _policy_selected(tmp_path)
    snap = orch.select_mail_binding(MODE_SKIPPED)
    assert snap.state is TemplateState.MAIL_BINDING_DECIDED
    orch.generate_config()
    pf = orch.run_preflight(environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET})
    assert pf.state is TemplateState.CONFIGURED
    assert pf.health is not None
    assert pf.health.ok is False
    assert pf.connector.enabled is False
    assert pf.connector.enabled_tools == ()
    assert pf.connector.effective_capabilities == ()
    assert any(
        item.get("code") == CODE_FRESH_SKIP
        for item in (pf.health.report.get("checks") or [])
        if isinstance(item, dict)
    )


def test_template_preflight_pass_does_not_enable_mail_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _gmail_token(tmp_path / "gmail-token.json")
    orch = _policy_selected(tmp_path, mode="allow-all", allow_all_confirmed=True)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(
        MODE_MATCH,
        environ={"GMAIL_OAUTH_TOKEN_PATH": str(token)},
        vault_revision="gmail-rev",
    )
    gen = orch.generate_config()
    assert gen.connector.enabled is False
    pf = orch.run_preflight(
        environ={
            "SIMPLELOGIN_API_KEY": CANARY_SECRET,
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "ALIASTER_AGENT": "grok-bot",
        }
    )
    assert pf.state is TemplateState.PREFLIGHT_PASSED
    assert pf.health is not None
    assert pf.health.ok is True
    assert pf.connector.enabled is False
    assert pf.connector.enabled_tools == ()
    assert CAPABILITY_SEND in pf.health.reported_capabilities
    names = [c["name"] for c in (pf.health.report.get("checks") or [])]
    assert CHECK_ALIAS_CREDS in names or any("alias" in n for n in names)


def test_template_does_not_enable_mail_after_blocking_warning_or_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch = _policy_selected(tmp_path, mode="allow-all", allow_all_confirmed=True)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    orch.generate_config()
    pf = orch.run_preflight(environ={"ALIASTER_GMAIL_FAKE": "1"})
    assert pf.connector.enabled is False
    assert pf.connector.enabled_tools == ()
    assert pf.health is not None
    assert pf.health.ok is False


def test_launch_spec_never_sets_fake_flags(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    spec = orch.launch_spec("doctor")
    blob = json.dumps(spec)
    assert "ALIASTER_GMAIL_FAKE" not in blob
    assert "ALIASTER_GRAPH_FAKE" not in blob
    assert spec["argv"][3] == "grokbot"


def test_service_account_gmail_json_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _strict_env(monkeypatch, tmp_path, token=False)
    sa = tmp_path / "sa.json"
    sa.write_text(
        json.dumps({"type": "service_account", "private_key": "x", "client_email": "x"}),
        encoding="utf-8",
    )
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(sa))
    report = run_doctor(
        config_path=_write(tmp_path, FULL_SEND),
        profile=PROFILE_GROKBOT,
        probe=_probe(),
    )
    assert report.ok is False
    assert _by_name(report, CHECK_TRANSPORT_CREDS).status == STATUS_ERROR


def test_checkout_dotenv_does_not_mask_process_env_for_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _strict_env(monkeypatch, tmp_path)
    assert token is not None
    (tmp_path / ".env").write_text(
        "SIMPLELOGIN_API_KEY=\n"
        "GMAIL_OAUTH_TOKEN_PATH=/does/not/exist.json\n",
        encoding="utf-8",
    )
    captured: dict[str, str] = {}

    def hook(driver: str, environ: dict, expected: str | None) -> TransportProbeResult:
        captured["SIMPLELOGIN_API_KEY"] = str(environ.get("SIMPLELOGIN_API_KEY") or "")
        captured["GMAIL_OAUTH_TOKEN_PATH"] = str(
            environ.get("GMAIL_OAUTH_TOKEN_PATH") or ""
        )
        return _probe()(driver, environ, expected)

    report = run_doctor(
        config_path=_write(tmp_path, DENY_NEW_SEND),
        dotenv_path=tmp_path / ".env",
        profile=PROFILE_GROKBOT,
        probe=hook,
        selections={
            "mail_binding_mode": MODE_MATCH,
            "account_address": "owner@example.net",
            "forwarding_destination": "owner@example.net",
            "transport": "gmail-a",
        },
    )
    assert captured["SIMPLELOGIN_API_KEY"] == "sl-test-key"
    assert captured["GMAIL_OAUTH_TOKEN_PATH"] == str(token)
    assert "/does/not/exist.json" not in captured["GMAIL_OAUTH_TOKEN_PATH"]
    assert report.ok is True or _by_name(report, CHECK_ACCOUNT_PROBE).status == STATUS_OK
