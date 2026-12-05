"""Per-identity send_mode: selections source of truth, CLI, reprove, enforcement."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from typer.testing import CliRunner

from aliaster.cases import CaseStore
from aliaster.doctor import CHECK_SEND_MODE, CODE_SEND_MODE_MISMATCH, PROFILE_GROKBOT, STATUS_ERROR, run_doctor
from aliaster.exceptions import SendPolicyDenied
from aliaster.gmail import GmailAdapter
from aliaster.identities import load_identities
from aliaster.policy import CODE_DENY_SEND_MODE
from aliaster.slctl.cli import app
from aliaster.template import (
    TemplateOrchestrator,
    TemplateState,
    TemplateTransitionError,
)
from aliaster.template.mail_binding import MODE_MATCH
from aliaster.template.secrets import identity_records_from_selections
from aliaster.template.selection import (
    SET_IDENTITY_SEND_MODE_COMMAND,
    advertised_capabilities,
    assert_identity_send_mode_allowed,
    effective_identity_send_mode,
    send_mode_is_at_least_as_restrictive,
)
from aliaster.transaction import send_mail
from tests.test_gateway import FakeSlctlSession, _CountingClient, _send_intent
from tests.test_template_host_onboarding import _active, _reload
from tests.test_template_slice2 import CANARY_SECRET
from tests.test_template_slice4a import DISCOVERY
from tests.test_template_slice4b import _matching_probe, _policy_selected
from tests.helpers import advance_for_tests
from tests.test_template_slice5b import _preflight_passed

_runner = CliRunner()


def _configured(
    tmp_path: Path,
    *,
    mode: str = "deny-new-send",
    allow_all_confirmed: bool = False,
) -> TemplateOrchestrator:
    orch = _policy_selected(
        tmp_path, mode=mode, allow_all_confirmed=allow_all_confirmed
    )
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    orch.generate_config()
    orch.provider_api_calls.clear()
    orch.transport_probes.clear()
    return orch


def _yaml_identities(orch: TemplateOrchestrator) -> dict:
    return yaml.safe_load(
        (orch.workspace / "identities.yaml").read_text(encoding="utf-8")
    )["identities"]


def test_send_mode_restrictiveness_partial_order() -> None:
    assert send_mode_is_at_least_as_restrictive("read-only", "allow")
    assert send_mode_is_at_least_as_restrictive("reply-only", "allow")
    assert send_mode_is_at_least_as_restrictive("new-thread", "allow")
    assert send_mode_is_at_least_as_restrictive("read-only", "reply-only")
    assert send_mode_is_at_least_as_restrictive("read-only", "new-thread")
    assert send_mode_is_at_least_as_restrictive("allow", "allow")
    assert not send_mode_is_at_least_as_restrictive("allow", "reply-only")
    assert not send_mode_is_at_least_as_restrictive("reply-only", "new-thread")
    assert not send_mode_is_at_least_as_restrictive("new-thread", "reply-only")


def test_assert_identity_send_mode_allowed_fail_closed() -> None:
    assert (
        assert_identity_send_mode_allowed(
            identity_mode="read-only",
            global_mode="reply-only",
            recipient_mode="deny-new-send",
        )
        == "read-only"
    )
    assert (
        assert_identity_send_mode_allowed(
            identity_mode="reply-only",
            global_mode="allow",
            recipient_mode="allow-all",
        )
        == "reply-only"
    )
    with pytest.raises(TemplateTransitionError, match="more restrictive"):
        assert_identity_send_mode_allowed(
            identity_mode="allow",
            global_mode="reply-only",
            recipient_mode="deny-new-send",
        )
    with pytest.raises(TemplateTransitionError, match="incomparable|new-thread"):
        assert_identity_send_mode_allowed(
            identity_mode="new-thread",
            global_mode="reply-only",
            recipient_mode="deny-new-send",
        )
    with pytest.raises(TemplateTransitionError, match="incomparable"):
        assert_identity_send_mode_allowed(
            identity_mode="reply-only",
            global_mode="new-thread",
            recipient_mode="allow-all",
        )
    with pytest.raises(TemplateTransitionError, match="read-only, reply-only"):
        assert_identity_send_mode_allowed(
            identity_mode="telepathy",
            global_mode="allow",
            recipient_mode="allow-all",
        )


def test_identity_records_use_per_identity_override() -> None:
    records = identity_records_from_selections(
        {
            "send_mode": "allow",
            "transport": "gmail-a",
            "identity_send_modes": {"personal": "reply-only"},
            "identities": [
                {"name": "shopping", "alias": "shop@aliases.example"},
                {"name": "personal", "alias": "personal@aliases.example"},
            ],
        }
    )
    by_name = {item["name"]: item for item in records}
    assert by_name["shopping"]["send_mode"] == "allow"
    assert by_name["personal"]["send_mode"] == "reply-only"
    assert (
        effective_identity_send_mode(
            "personal",
            {
                "send_mode": "allow",
                "identity_send_modes": {"personal": "reply-only"},
            },
        )
        == "reply-only"
    )


def test_set_identity_send_mode_round_trip(tmp_path: Path) -> None:
    orch = _configured(tmp_path)
    orch.add_identity(name="personal", public_alias="personal@aliases.example")
    orch.provider_api_calls.clear()
    orch.transport_probes.clear()
    binding_before = orch.machine.selections.get("binding_proof_fingerprint")
    snap = orch.set_identity_send_mode(name="personal", send_mode="read-only")
    assert snap.state is TemplateState.CONFIGURED
    assert orch.provider_api_calls == []
    assert orch.transport_probes == []
    assert orch.machine.selections.get("binding_proof_fingerprint") == binding_before
    assert orch.machine.selections["identity_send_modes"]["personal"] == "read-only"
    assert orch.machine.selections["send_mode"] == "reply-only"
    idents = _yaml_identities(orch)
    assert idents["shopping"]["send_mode"] == "reply-only"
    assert idents["personal"]["send_mode"] == "read-only"
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    by_name = {item["name"]: item for item in answers["identities"]}
    assert by_name["personal"]["send_mode"] == "read-only"
    assert by_name["shopping"]["send_mode"] == "reply-only"
    audit = [
        item
        for item in (orch.machine.selections.get("setup_audit") or [])
        if item.get("event") == "identity_send_mode_set"
    ]
    assert len(audit) == 1
    assert audit[0]["identity"] == "personal"
    assert audit[0]["send_mode"] == "read-only"
    assert audit[0]["workspace_send_mode"] == "reply-only"
    assert CANARY_SECRET not in json.dumps(audit)


def test_set_identity_send_mode_rejects_unknown_invalid_and_less_restrictive(
    tmp_path: Path,
) -> None:
    orch = _configured(tmp_path)
    with pytest.raises(TemplateTransitionError, match="unknown identity"):
        orch.set_identity_send_mode(name="missing", send_mode="read-only")
    with pytest.raises(TemplateTransitionError, match="read-only, reply-only"):
        orch.set_identity_send_mode(name="shopping", send_mode="telepathy")
    with pytest.raises(TemplateTransitionError, match="more restrictive"):
        orch.set_identity_send_mode(name="shopping", send_mode="allow")
    with pytest.raises(TemplateTransitionError, match="new-thread|incomparable"):
        orch.set_identity_send_mode(name="shopping", send_mode="new-thread")
    assert "identity_send_modes" not in orch.machine.selections
    assert _yaml_identities(orch)["shopping"]["send_mode"] == "reply-only"


def test_add_identity_optional_send_mode(tmp_path: Path) -> None:
    orch = _configured(tmp_path, mode="allow-all", allow_all_confirmed=True)
    snap = orch.add_identity(
        name="personal",
        public_alias="personal@aliases.example",
        send_mode="reply-only",
    )
    assert snap.state is TemplateState.CONFIGURED
    assert orch.provider_api_calls == []
    assert orch.transport_probes == []
    idents = _yaml_identities(orch)
    assert idents["shopping"]["send_mode"] == "allow"
    assert idents["personal"]["send_mode"] == "reply-only"
    audit = [
        item
        for item in (orch.machine.selections.get("setup_audit") or [])
        if item.get("event") == "identity_send_mode_set"
    ]
    assert len(audit) == 1
    assert audit[0]["identity"] == "personal"
    assert audit[0]["send_mode"] == "reply-only"
    assert audit[0]["workspace_send_mode"] == "allow"
    inherited = _configured(tmp_path / "inherit")
    inherited.add_identity(name="personal", public_alias="personal@aliases.example")
    inherited_idents = _yaml_identities(inherited)
    assert inherited_idents["personal"]["send_mode"] == "reply-only"
    assert "personal" not in (inherited.machine.selections.get("identity_send_modes") or {})
    inherited_audit = [
        item
        for item in (inherited.machine.selections.get("setup_audit") or [])
        if item.get("event") == "identity_send_mode_set"
    ]
    assert inherited_audit == []


def test_apply_policy_keeps_override_and_updates_inherited(tmp_path: Path) -> None:
    orch = _configured(tmp_path)
    orch.add_identity(
        name="personal",
        public_alias="personal@aliases.example",
        send_mode="read-only",
    )
    snap = orch.apply_policy_edit(mode="allow-all", allow_all_confirmed=True)
    assert snap.state is TemplateState.CONFIGURED
    idents = _yaml_identities(orch)
    assert orch.machine.selections["send_mode"] == "allow"
    assert idents["shopping"]["send_mode"] == "allow"
    assert idents["personal"]["send_mode"] == "read-only"


def test_reprove_accepts_stored_per_identity_send_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch = _configured(tmp_path)
    orch.add_identity(name="personal", public_alias="personal@aliases.example")
    orch.set_identity_send_mode(name="personal", send_mode="read-only")
    orch.provider_api_calls.clear()
    orch.transport_probes.clear()
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    snap = orch.reprove_binding(
        environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET, "ALIASTER_GMAIL_FAKE": "1"},
        probe=_matching_probe("owner@example.net"),
    )
    assert snap.state is TemplateState.CONFIGURED
    assert _yaml_identities(orch)["personal"]["send_mode"] == "read-only"


def test_reprove_and_preflight_reject_hand_edited_send_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch = _configured(tmp_path)
    orch.set_identity_send_mode(name="shopping", send_mode="read-only")
    path = orch.workspace / "identities.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["identities"]["shopping"]["send_mode"] = "allow"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    with pytest.raises(
        TemplateTransitionError, match=SET_IDENTITY_SEND_MODE_COMMAND
    ):
        orch.reprove_binding(
            environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET, "ALIASTER_GMAIL_FAKE": "1"},
            probe=_matching_probe("owner@example.net"),
        )
    with pytest.raises(
        TemplateTransitionError, match=SET_IDENTITY_SEND_MODE_COMMAND
    ):
        orch.run_preflight(
            environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET, "ALIASTER_GMAIL_FAKE": "1"},
            probe=_matching_probe("owner@example.net"),
        )


def test_preflight_accepts_more_restrictive_identity_mode(tmp_path: Path) -> None:
    orch, token = _preflight_passed(
        tmp_path, mode="allow-all", allow_all_confirmed=True
    )
    orch.add_identity(name="personal", public_alias="personal@aliases.example")
    orch.set_identity_send_mode(name="personal", send_mode="reply-only")
    pf = orch.run_preflight(
        environ={
            "SIMPLELOGIN_API_KEY": CANARY_SECRET,
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "ALIASTER_AGENT": "grok-bot",
        },
        probe=_matching_probe("owner@example.net"),
    )
    assert pf.health is not None
    assert pf.health.ok is True
    assert pf.connector.enabled is False
    assert _yaml_identities(orch)["personal"]["send_mode"] == "reply-only"
    assert _yaml_identities(orch)["shopping"]["send_mode"] == "allow"


def test_active_set_identity_send_mode_requires_regate(tmp_path: Path) -> None:
    orch, token = _active(tmp_path)
    orch.add_identity(name="personal", public_alias="personal@aliases.example")
    orch.provider_api_calls.clear()
    orch.transport_probes.clear()
    snap = orch.set_identity_send_mode(name="personal", send_mode="read-only")
    assert snap.state is TemplateState.ACTIVE
    assert orch.machine.final_verification is False
    assert snap.connector.enabled is False
    assert orch.provider_api_calls == []
    assert orch.transport_probes == []
    loaded = _reload(orch.workspace)
    assert loaded.machine.state is TemplateState.ACTIVE
    assert loaded.machine.final_verification is False
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    pf = loaded.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert pf.health is not None and pf.health.ok is True
    loaded.activate_identity(actor="grok-bot", reason="onboarding-activation")
    recovered = loaded.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert recovered.state is TemplateState.ACTIVE
    assert loaded.machine.final_verification is True
    assert _yaml_identities(loaded)["personal"]["send_mode"] == "read-only"


def test_runtime_enforces_per_identity_send_mode(tmp_path: Path) -> None:
    orch = _configured(tmp_path, mode="allow-all", allow_all_confirmed=True)
    orch.add_identity(
        name="personal",
        public_alias="personal@aliases.example",
        send_mode="reply-only",
    )
    path = orch.workspace / "identities.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    for body in doc["identities"].values():
        body["state"] = "ACTIVE"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    mapping = load_identities(path)
    assert mapping.registry.resolve("personal").send_mode == "reply-only"
    assert mapping.registry.resolve("shopping").send_mode == "allow"
    session = FakeSlctlSession()
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            send_mail(
                store,
                _send_intent(identity="personal", request_id="ident-send-1"),
                mapping=mapping,
                transport=adapter,
                session=session,
            )
        assert exc.value.policy_code == CODE_DENY_SEND_MODE
        assert session.create_contact_calls == []
        assert client.send_calls == 0


def test_cli_set_identity_send_mode_and_add_identity_send_mode(tmp_path: Path) -> None:
    orch = _configured(tmp_path, mode="allow-all", allow_all_confirmed=True)

    def _factory(workspace: str, pin=None) -> TemplateOrchestrator:
        del workspace, pin
        return orch

    with patch("aliaster.slctl.cli._template_orchestrator", side_effect=_factory):
        added = _runner.invoke(
            app,
            [
                "template",
                "add-identity",
                "--workspace",
                str(orch.workspace),
                "--name",
                "personal",
                "--alias",
                "personal@aliases.example",
                "--send-mode",
                "read-only",
                "--json",
            ],
        )
        assert added.exit_code == 0, added.output
        result = _runner.invoke(
            app,
            [
                "template",
                "set-identity-send-mode",
                "--workspace",
                str(orch.workspace),
                "--name",
                "shopping",
                "--send-mode",
                "reply-only",
            ],
        )
        assert result.exit_code == 0, result.output
        assert "shopping" in result.output
        assert "reply-only" in result.output
        unknown = _runner.invoke(
            app,
            [
                "template",
                "set-identity-send-mode",
                "--workspace",
                str(orch.workspace),
                "--name",
                "missing",
                "--send-mode",
                "read-only",
            ],
        )
        assert unknown.exit_code != 0
        assert "unknown identity" in unknown.output
    idents = _yaml_identities(orch)
    assert idents["personal"]["send_mode"] == "read-only"
    assert idents["shopping"]["send_mode"] == "reply-only"
    assert CANARY_SECRET not in result.output


def test_edit_policy_does_not_widen_identity_send_mode_override(
    tmp_path: Path,
) -> None:
    orch, token = _active(tmp_path)
    orch.set_identity_send_mode(name="shopping", send_mode="read-only")
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    pf = orch.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert pf.health is not None and pf.health.ok is True
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    recovered = orch.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert recovered.state is TemplateState.ACTIVE
    assert orch.machine.final_verification is True
    assert orch.machine.selections["identity_send_modes"]["shopping"] == "read-only"

    snap = orch.edit_policy(mode="allow-all", allow_all_confirmed=True, environ=env)
    assert snap.state is TemplateState.ACTIVE
    assert orch.machine.selections["send_mode"] == "allow"
    assert orch.machine.selections["identity_send_modes"]["shopping"] == "read-only"
    assert _yaml_identities(orch)["shopping"]["send_mode"] == "read-only"
    mapping = load_identities(orch.workspace / "identities.yaml")
    store = CaseStore(orch.workspace / "cases.db")
    try:
        mapping.ensure_overlay(store)
        assert mapping.registry.resolve("shopping").send_mode == "read-only"
    finally:
        store.close()
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    by_name = {item["name"]: item for item in answers["identities"]}
    assert by_name["shopping"]["send_mode"] == "read-only"


def test_proof_restore_validates_identity_send_modes_fail_closed(
    tmp_path: Path,
) -> None:
    orch = _configured(tmp_path)
    with pytest.raises(TemplateTransitionError, match="send_mode must be one of"):
        advance_for_tests(orch,
            TemplateState.PREFLIGHT_PASSED,
            identity_send_modes={"shopping": "telepathy"},
        )
    assert orch.machine.state is TemplateState.CONFIGURED
    assert "identity_send_modes" not in orch.machine.selections

    with pytest.raises(TemplateTransitionError, match="must be a mapping"):
        advance_for_tests(orch,
            TemplateState.PREFLIGHT_PASSED,
            identity_send_modes="read-only",
        )
    assert orch.machine.state is TemplateState.CONFIGURED
    assert "identity_send_modes" not in orch.machine.selections

    with pytest.raises(TemplateTransitionError, match="more restrictive"):
        advance_for_tests(orch,
            TemplateState.PREFLIGHT_PASSED,
            identity_send_modes={"shopping": "allow"},
        )
    assert orch.machine.state is TemplateState.CONFIGURED
    assert "identity_send_modes" not in orch.machine.selections

    orch._restore_identity_send_modes_from_proof(
        {"identity_send_modes": {"shopping": "read-only"}}
    )
    assert orch.machine.selections["identity_send_modes"]["shopping"] == "read-only"
    assert orch.machine.state is TemplateState.CONFIGURED


_SEND_CAPABLE_REPLY_ONLY = """
identities:
  cursor:
    alias: cursor@example.com
    mailbox: personal
    send_mode: reply-only
mailboxes:
  personal:
    provider: gmail
    account: primary
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY, SEND]
  new_send_recipients:
    mode: allow-all
    recipients: []
    domains: []
    allow_all_confirmed: true
  daily_quota:
    default: 20
"""


def test_doctor_send_capable_reply_only_only_ok_for_template_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "identities.yaml"
    path.write_text(_SEND_CAPABLE_REPLY_ONLY, encoding="utf-8")
    unscoped = run_doctor(config_path=path, profile=PROFILE_GROKBOT)
    send_checks = [c for c in unscoped.checks if c.name == CHECK_SEND_MODE]
    assert send_checks
    assert send_checks[0].status == STATUS_ERROR
    assert send_checks[0].code == CODE_SEND_MODE_MISMATCH

    overridden = run_doctor(
        config_path=path,
        profile=PROFILE_GROKBOT,
        selections={
            "send_mode": "allow",
            "identity_send_modes": {"cursor": "reply-only"},
        },
    )
    override_checks = [c for c in overridden.checks if c.name == CHECK_SEND_MODE]
    assert override_checks
    assert all(c.status != STATUS_ERROR for c in override_checks)


def _allow_all_active(tmp_path: Path) -> tuple[TemplateOrchestrator, Path, dict[str, str]]:
    orch, token = _preflight_passed(
        tmp_path, mode="allow-all", allow_all_confirmed=True
    )
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    snap = orch.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert snap.state is TemplateState.ACTIVE
    assert orch.machine.final_verification is True
    return orch, token, env


def _enabled_tools(orch: TemplateOrchestrator) -> list[str]:
    snap = orch.snapshot()
    path = orch.workspace / ".aliaster" / "mcp-registration.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    return list(snap.connector.enabled_tools or payload.get("enabled_tools") or [])


def test_advertised_capabilities_is_proven_intersect_identity_union() -> None:
    proven = ("READ", "REPLY", "SEND")
    assert advertised_capabilities(
        proven=proven,
        selections={
            "send_mode": "allow",
            "identity_name": "shopping",
            "identity_send_modes": {"shopping": "read-only"},
        },
    ) == ("READ",)
    assert advertised_capabilities(
        proven=proven,
        selections={
            "send_mode": "allow",
            "identities": [
                {"name": "shopping", "alias": "shop@aliases.example"},
                {"name": "personal", "alias": "personal@aliases.example"},
            ],
            "identity_send_modes": {"personal": "reply-only"},
        },
    ) == ("READ", "REPLY", "SEND")
    assert advertised_capabilities(
        proven=proven,
        selections={"send_mode": "reply-only", "identity_name": "shopping"},
    ) == ("READ", "REPLY")


def test_sole_read_only_does_not_advertise_send_or_reply_tools(
    tmp_path: Path,
) -> None:
    orch, token, env = _allow_all_active(tmp_path)
    orch.set_identity_send_mode(name="shopping", send_mode="read-only")
    assert set(orch.machine.reported_capabilities) == {"READ"}
    assert orch.machine.final_verification is False
    pf = orch.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert pf.health is not None and pf.health.ok is True
    assert set(pf.health.reported_capabilities) == {"READ"}
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    snap = orch.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert snap.state is TemplateState.ACTIVE
    assert orch.machine.final_verification is True
    assert set(orch.machine.reported_capabilities) == {"READ"}
    assert set(snap.connector.effective_capabilities) == {"READ"}
    tools = _enabled_tools(orch)
    assert "mail.send_mail" not in tools
    assert "mail.reply_thread" not in tools
    assert "mail.search_mail" in tools
    assert "mail.get_thread" in tools
    payload = json.loads(
        (orch.workspace / ".aliaster" / "mcp-registration.json").read_text(
            encoding="utf-8"
        )
    )
    assert payload.get("enabled") is True
    assert "mail.send_mail" not in payload.get("enabled_tools", [])
    assert "mail.reply_thread" not in payload.get("enabled_tools", [])


def test_mixed_reply_only_and_allow_advertises_all_tools(tmp_path: Path) -> None:
    orch, token, env = _allow_all_active(tmp_path)
    orch.add_identity(
        name="personal",
        public_alias="personal@aliases.example",
        send_mode="reply-only",
    )
    pf = orch.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert pf.health is not None and pf.health.ok is True
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    snap = orch.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert snap.state is TemplateState.ACTIVE
    assert set(orch.machine.reported_capabilities) == {"READ", "REPLY", "SEND"}
    tools = _enabled_tools(orch)
    assert "mail.send_mail" in tools
    assert "mail.reply_thread" in tools
    mapping = load_identities(orch.workspace / "identities.yaml")
    assert mapping.registry.resolve("personal").send_mode == "reply-only"
    assert mapping.registry.resolve("shopping").send_mode == "allow"


def test_reply_only_only_does_not_advertise_send_mail(tmp_path: Path) -> None:
    orch, token = _active(tmp_path)
    assert _yaml_identities(orch)["shopping"]["send_mode"] == "reply-only"
    assert "SEND" not in set(orch.machine.reported_capabilities)
    tools = _enabled_tools(orch)
    assert "mail.send_mail" not in tools
    assert "mail.reply_thread" in tools
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    orch.set_identity_send_mode(name="shopping", send_mode="read-only")
    assert set(orch.machine.reported_capabilities) == {"READ"}
    orch.set_identity_send_mode(name="shopping", send_mode="reply-only")
    assert set(orch.machine.reported_capabilities) == {"READ", "REPLY"}
    pf = orch.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert pf.health is not None and pf.health.ok is True
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    snap = orch.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert snap.state is TemplateState.ACTIVE
    assert "mail.send_mail" not in snap.connector.enabled_tools
    assert "mail.reply_thread" in snap.connector.enabled_tools
