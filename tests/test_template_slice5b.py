"""Slice 5b: audited template CREATED→ACTIVE activation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from aliaster.cases import CaseStore
from aliaster.doctor import CHECK_PROVENANCE, CODE_YAML_ACTIVE, PROFILE_GROKBOT, run_doctor
from aliaster.exceptions import IdentityConfigError
from aliaster.identities import load_identities
from aliaster.lifecycle import STATE_ACTIVE, STATE_CREATED
from aliaster.mail_contract import AGENT_ENV
from aliaster.mcp import GMAIL_FAKE_ENV, MailMcpServer
from aliaster.onboarding import generate_config
from aliaster.slctl.cli import app
from aliaster.template import TemplateState, TemplateTransitionError
from aliaster.template.activation import activate_created_identities, yaml_identity_states
from aliaster.template.mail_binding import MODE_MATCH
from aliaster.template.states import CAPABILITY_READ, CAPABILITY_REPLY
from tests.test_template_slice2 import CANARY_SECRET
from tests.test_template_slice4b import _matching_probe, _policy_selected
from tests.test_template_slice5a import _gmail_token

_runner = CliRunner()

TWO_CREATED = """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: forwarding
    transport: gmail-a
    send_mode: reply-only
    state: CREATED
  work:
    alias: work@aliases.example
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


class _FailingStore:
    """Delegates to a CaseStore; fails on the Nth upsert (partial activation)."""

    def __init__(self, inner: CaseStore, fail_on: int = 2) -> None:
        self._inner = inner
        self._n = 0
        self._fail_on = fail_on

    def transaction(self):  # noqa: ANN201
        return self._inner.transaction()

    def upsert_identity_state(self, *args: object, **kwargs: object) -> None:
        self._n += 1
        if self._n >= self._fail_on:
            raise RuntimeError("injected persist failure")
        self._inner.upsert_identity_state(*args, **kwargs)  # type: ignore[misc]

    def record_identity_event(self, *args: object, **kwargs: object):  # noqa: ANN201
        return self._inner.record_identity_event(*args, **kwargs)  # type: ignore[misc]

    def get_identity_state(self, *args: object, **kwargs: object):  # noqa: ANN201
        return self._inner.get_identity_state(*args, **kwargs)  # type: ignore[misc]

    def list_identity_events(self, *args: object, **kwargs: object):  # noqa: ANN201
        return self._inner.list_identity_events(*args, **kwargs)  # type: ignore[misc]


def _preflight_passed(
    tmp_path: Path,
    *,
    mode: str = "deny-new-send",
    allow_all_confirmed: bool = False,
    domains: list[str] | None = None,
) -> tuple[object, Path]:
    token = _gmail_token(tmp_path / "gmail-token.json")
    orch = _policy_selected(
        tmp_path,
        mode=mode,
        allow_all_confirmed=allow_all_confirmed,
        domains=domains,
    )
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(
        MODE_MATCH,
        environ={"GMAIL_OAUTH_TOKEN_PATH": str(token)},
        vault_revision="gmail-rev",
    )
    gen = orch.generate_config()
    assert gen.state is TemplateState.CONFIGURED
    assert not orch.machine.selections.get("credential_proof_fingerprint")
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    pf = orch.run_preflight(environ=env)
    assert pf.state is TemplateState.PREFLIGHT_PASSED
    assert pf.connector.enabled is False
    assert pf.connector.enabled_tools == ()
    assert orch.machine.selections.get("credential_proof_fingerprint")
    return orch, token


def test_template_answers_always_generate_created(tmp_path: Path) -> None:
    answers = {
        "template_id": "aliaster-bot",
        "secrets_in_vault": True,
        "components": ["core", "policy", "alias.simplelogin", "transport.gmail"],
        "env": {
            "ALIASTER_AGENT": "grok-bot",
            "ALIASTER_DOMAIN_ALLOWLIST": "aliases.example",
        },
        "policy": {
            "agent": "grok-bot",
            "new_send_recipients": {
                "mode": "deny-new-send",
                "recipients": [],
                "domains": [],
                "allow_all_confirmed": False,
            },
            "daily_quota": 20,
        },
        "identities": [
            {
                "name": "shopping",
                "alias": "shop@aliases.example",
                "mailbox": "forwarding",
                "send_mode": "reply-only",
            }
        ],
        "mailboxes": {
            "forwarding": {"account": "gmail-a", "email": "owner@example.net"}
        },
    }
    gen = generate_config(answers)
    assert gen.identities["identities"]["shopping"]["state"] == "CREATED"
    path = tmp_path / "identities.yaml"
    path.write_text(gen.identities_yaml(), encoding="utf-8")
    mapping = load_identities(path)
    rec = mapping.registry.resolve("shopping", require_usable=False)
    assert rec.state == STATE_CREATED
    with pytest.raises(Exception, match="unusable|CREATED"):
        mapping.registry.resolve("shopping", require_usable=True)

    answers["identities"][0]["state"] = "ACTIVE"
    with pytest.raises(IdentityConfigError, match="generated CREATED"):
        generate_config(answers)


def test_preflight_does_not_change_lifecycle(tmp_path: Path) -> None:
    orch, _token = _preflight_passed(tmp_path)
    yaml_path = orch.workspace / "identities.yaml"
    states = yaml_identity_states(yaml_path)
    assert states["shopping"] == STATE_CREATED
    mapping = load_identities(yaml_path)
    mapping.ensure_overlay()
    assert mapping.registry.resolve("shopping").state == STATE_CREATED
    assert orch.snapshot().connector.enabled is False


def test_activate_then_finalize_enables_proved_tools(tmp_path: Path) -> None:
    orch, token = _preflight_passed(tmp_path)
    yaml_path = orch.workspace / "identities.yaml"
    before = yaml_path.read_text(encoding="utf-8")
    act = orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    assert act.state is TemplateState.IDENTITY_ACTIVATED
    assert act.connector.enabled is False
    assert act.connector.enabled_tools == ()
    assert yaml_path.read_text(encoding="utf-8") == before
    assert yaml_identity_states(yaml_path)["shopping"] == STATE_CREATED

    store = CaseStore(orch.workspace / "cases.db")
    try:
        mapping = load_identities(yaml_path)
        mapping.ensure_overlay(store)
        rec = mapping.registry.resolve("shopping")
        assert rec.state == STATE_ACTIVE
        events = store.list_identity_events(rec.identity_id)
        assert events
        latest = events[-1]
        assert latest.agent == "grok-bot"
        assert latest.from_state == STATE_CREATED
        assert latest.to_state == STATE_ACTIVE
        assert "config_fingerprint=" in (latest.reason or "")
        assert CANARY_SECRET not in (latest.reason or "")
    finally:
        store.close()

    fin = orch.finalize_activation(
        environ={
            "SIMPLELOGIN_API_KEY": CANARY_SECRET,
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "ALIASTER_AGENT": "grok-bot",
        }
    )
    assert fin.state is TemplateState.ACTIVE
    assert fin.connector.enabled is True
    assert CAPABILITY_READ in fin.connector.effective_capabilities
    assert CAPABILITY_REPLY in fin.connector.effective_capabilities
    assert yaml_identity_states(yaml_path)["shopping"] == STATE_CREATED


def test_hand_edited_yaml_active_fails_provenance(tmp_path: Path) -> None:
    orch, _token = _preflight_passed(tmp_path)
    yaml_path = orch.workspace / "identities.yaml"
    doc = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    doc["identities"]["shopping"]["state"] = "ACTIVE"
    yaml_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    with pytest.raises(TemplateTransitionError, match="hand-editing YAML to ACTIVE"):
        orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    assert orch.snapshot().state is TemplateState.PREFLIGHT_PASSED
    assert orch.snapshot().connector.enabled is False
    assert orch.snapshot().connector.enabled_tools == ()

    report = run_doctor(
        config_path=yaml_path,
        profile=PROFILE_GROKBOT,
        workspace=orch.workspace,
        target_state="ACTIVE",
        probe=_matching_probe("owner@example.net"),
        environ={
            "SIMPLELOGIN_API_KEY": CANARY_SECRET,
            "GMAIL_OAUTH_TOKEN_PATH": str(tmp_path / "gmail-token.json"),
            "ALIASTER_AGENT": "grok-bot",
        },
    )
    assert report.ok is False
    names = [c.name for c in report.checks]
    assert CHECK_PROVENANCE in names
    proven = [c for c in report.checks if c.name == CHECK_PROVENANCE][0]
    assert proven.code == CODE_YAML_ACTIVE


def test_partial_multi_identity_activation_rolls_back(tmp_path: Path) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(TWO_CREATED, encoding="utf-8")
    mapping = load_identities(path)
    store = CaseStore(tmp_path / "cases.db")
    failing = _FailingStore(store, fail_on=2)
    try:
        with pytest.raises(TemplateTransitionError, match="no Identity was activated"):
            activate_created_identities(
                mapping=mapping,
                store=failing,  # type: ignore[arg-type]
                actor="grok-bot",
                reason="onboarding-activation",
                config_fingerprint="abc" * 21 + "ab",
                vault_fingerprint_value="def" * 21 + "de",
                yaml_path=path,
            )
        mapping.ensure_overlay(store)
        assert mapping.registry.resolve("shopping").state == STATE_CREATED
        assert mapping.registry.resolve("work").state == STATE_CREATED
        assert store.get_identity_state(mapping.registry.resolve("shopping").identity_id) is None
        assert store.get_identity_state(mapping.registry.resolve("work").identity_id) is None
    finally:
        store.close()


def test_cli_activate_identity(tmp_path: Path) -> None:
    orch, token = _preflight_passed(tmp_path)
    del token
    result = _runner.invoke(
        app,
        [
            "template",
            "activate-identity",
            "--workspace",
            str(orch.workspace),
            "--actor",
            "grok-bot",
            "--reason",
            "onboarding-activation",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["state"] == "IDENTITY_ACTIVATED"
    assert payload["connector"]["enabled"] is False
    assert payload["connector"]["enabled_tools"] == []


def test_from_env_fails_closed_on_created_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(
        """
identities:
  cursor:
    alias: x@aliases.example
    mailbox: personal-gmail
    state: CREATED
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY, SEND]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 20
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("ALIASTER_CONFIG", str(path))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv(GMAIL_FAKE_ENV, "1")
    monkeypatch.setenv("ALIASTER_CASES", str(tmp_path / "cases.db"))
    with pytest.raises(IdentityConfigError, match="ACTIVE Identity"):
        MailMcpServer.from_env()
