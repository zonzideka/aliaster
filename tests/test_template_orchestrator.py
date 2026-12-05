"""Slice 1: template orchestrator contract, state machine, and host tests."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aliaster.agent import MAIL_MCP_TOOLS
from aliaster.onboarding import TARGET_ENV, build_manifest
from aliaster.slctl.cli import app
from aliaster.template import (
    FULL_SEND_COMPONENTS,
    FULL_SEND_EXTRAS,
    FROZEN_MCP_TOOLS,
    PinSpec,
    TEMPLATE_VERSION,
    TemplateCapabilityError,
    TemplateError,
    TemplateNotConfirmedError,
    TemplateOrchestrator,
    TemplatePinError,
    TemplateSecretError,
    TemplateState,
    TemplateTransitionError,
    template_definition,
    validate_pin,
    venv_mcp_command,
)
from aliaster.template.deploy import PinnedWorkspaceInstaller, checkout_dir
from aliaster.template.errors import TemplateDeployError
from aliaster.template.states import TRANSITION_ORDER
from tests.helpers import RecordingInstaller, advance_for_tests

_runner = CliRunner()

TEST_PIN = PinSpec(
    kind="commit",
    ref="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    source="https://github.com/zonzideka/aliaster",
)
REPLACEMENT_PIN = PinSpec(
    kind="commit",
    ref="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    source="https://github.com/zonzideka/aliaster",
)

CANARY_SECRET = "canary-secret-value-do-not-persist"


def _orch(
    tmp_path: Path,
    *,
    installer: RecordingInstaller | None = None,
) -> tuple[TemplateOrchestrator, RecordingInstaller, list[str]]:
    recorded: list[str] = []
    inst = installer or RecordingInstaller()
    orch = TemplateOrchestrator(
        tmp_path / "bot",
        pin=TEST_PIN,
        installer=inst,
        on_transition=lambda _prev, cur: recorded.append(cur.value),
    )
    return orch, inst, recorded


def _deployed(tmp_path: Path) -> tuple[TemplateOrchestrator, RecordingInstaller, list[str]]:
    orch, inst, recorded = _orch(tmp_path)
    orch.confirm_and_deploy()
    return orch, inst, recorded


def _write_generated_config(workspace: Path) -> None:
    (workspace / "identities.yaml").write_text(
        "identities: {}\nmailboxes: {}\n", encoding="utf-8"
    )


def _advance_to(
    orch: TemplateOrchestrator,
    target: TemplateState,
    *,
    capabilities: tuple[str, ...] = ("READ", "REPLY", "SEND"),
    mail_binding_mode: str = "match-forwarding",
    fresh_skip: bool = False,
    health_ok: bool = True,
    final_verification: bool = True,
    requested: tuple[str, ...] | None = None,
) -> None:
    """Walk legal successors with non-secret proof. Stops at ``target`` inclusive."""
    proofs: dict[TemplateState, dict] = {
        TemplateState.PROVIDER_SELECTED: {"provider": "simplelogin"},
        TemplateState.PROVIDER_SECRET_BOUND: {
            "vault_binding": "SIMPLELOGIN_API_KEY",
            "vault_revision": "rev-1",
        },
        TemplateState.DISCOVERED: {"discovery_complete": True},
        TemplateState.PROVIDER_BINDING_SELECTED: {
            "alias": "shopping@aliases.example",
            "forwarding_destination": "owner@example.net",
            "identity_name": "shopping",
            "domain": "aliases.example",
        },
        TemplateState.PRINCIPAL_SELECTED: {"principal": "grok-bot"},
        TemplateState.RECIPIENT_POLICY_SELECTED: {
            "recipient_policy_mode": "deny-new-send",
        },
        TemplateState.MAIL_BINDING_DECIDED: {
            "mail_binding_mode": mail_binding_mode,
            "fresh_skip": fresh_skip,
            "transport": None if mail_binding_mode == "skipped" else "gmail-a",
            "account_address": (
                None if mail_binding_mode == "skipped" else "owner@example.net"
            ),
        },
        TemplateState.CONFIGURED: {"config_written": True},
        TemplateState.PREFLIGHT_PASSED: {},
        TemplateState.IDENTITY_ACTIVATED: {
            "actor": "aliaster-bot-template",
            "reason": "onboarding-activation",
        },
        TemplateState.ACTIVE: {"final_verification": final_verification},
    }
    while orch.machine.state is not target:
        nxt = TRANSITION_ORDER[TRANSITION_ORDER.index(orch.machine.state) + 1]
        extra = dict(proofs.get(nxt, {}))
        if nxt is TemplateState.CONFIGURED:
            _write_generated_config(orch.workspace)
        if nxt is TemplateState.PREFLIGHT_PASSED:
            orch.record_health_result(
                {"ok": health_ok, "profile": "grokbot"},
                ok=health_ok,
                reported_capabilities=capabilities,
            )
        if nxt is TemplateState.IDENTITY_ACTIVATED:
            extra["config_fingerprint"] = orch.current_fingerprint()
            extra["reported_capabilities"] = capabilities
        if nxt is TemplateState.ACTIVE and requested is not None:
            extra["requested_capabilities"] = list(requested)
        advance_for_tests(orch,nxt, **extra)
        if nxt is target:
            break


def test_before_confirmation_no_side_effects(tmp_path: Path) -> None:
    orch, inst, recorded = _orch(tmp_path)
    workspace = orch.workspace
    assert orch.snapshot().state is TemplateState.UNINITIALIZED
    assert inst.operations == []
    assert recorded == []
    assert orch.secret_requests == []
    assert not workspace.exists()
    assert not (workspace / "identities.yaml").exists()
    assert not (workspace / ".env").exists()
    assert not (workspace / ".venv").exists()
    assert not (workspace / ".aliaster").exists()
    with pytest.raises(TemplateNotConfirmedError):
        orch.deploy()
    with pytest.raises(TemplateNotConfirmedError):
        orch.transition(TemplateState.PROVIDER_SELECTED, provider="simplelogin")
    assert inst.operations == []
    assert not workspace.exists()


def test_confirm_does_not_checkout_or_register_mcp(tmp_path: Path) -> None:
    orch, inst, recorded = _orch(tmp_path)
    snap = orch.confirm()
    assert snap.state is TemplateState.CONFIRMED
    assert recorded == ["CONFIRMED"]
    assert inst.operations == []
    assert orch.secret_requests == []
    assert not (orch.workspace / ".venv").exists()
    assert not (orch.workspace / ".aliaster" / "mcp-registration.json").exists()
    assert not (orch.workspace / "identities.yaml").exists()
    assert not snap.connector.enabled
    assert snap.connector.command == ""


def test_one_confirmed_action_reaches_deployed(tmp_path: Path) -> None:
    orch, inst, recorded = _orch(tmp_path)
    snap = orch.confirm_and_deploy()
    assert snap.state is TemplateState.DEPLOYED
    assert recorded == ["CONFIRMED", "DEPLOYED"]
    assert ("checkout", TEST_PIN.to_dict()) in inst.operations
    assert any(op[0] == "create_venv" for op in inst.operations)
    assert ("install", FULL_SEND_EXTRAS) in inst.operations
    assert (orch.workspace / ".venv" / "bin" / "aliaster-mcp").is_file()
    assert snap.connector.enabled is False


def test_deploy_install_extras_include_keyring(tmp_path: Path) -> None:
    """Deploy installs the keyring extra on every platform, with gmail."""
    orch, inst, _recorded = _orch(tmp_path)
    orch.confirm_and_deploy()
    installs = [op for op in inst.operations if op[0] == "install"]
    assert len(installs) == 1
    extras = installs[0][1]
    assert extras == ("gmail", "keyring")
    assert "keyring" in extras

    workspace = tmp_path / "installer"
    (workspace / ".venv" / "bin").mkdir(parents=True)
    python = workspace / ".venv" / "bin" / "python"
    python.write_text("#!/bin/sh\n", encoding="utf-8")
    python.chmod(0o755)
    (workspace / ".aliaster" / "src").mkdir(parents=True)
    calls: list[list[str]] = []

    def runner(argv: list[str], **_kwargs: object) -> object:
        calls.append(list(argv))

        class _Result:
            returncode = 0

        return _Result()

    PinnedWorkspaceInstaller(runner=runner).install(workspace)
    assert calls[-1][-1] == ".[gmail,keyring]"


def test_mcp_command_resolves_from_venv_not_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ambient = tmp_path / "ambient"
    ambient.mkdir()
    decoy = ambient / "aliaster-mcp"
    decoy.write_text("#!/bin/sh\necho ambient\n", encoding="utf-8")
    decoy.chmod(0o755)
    monkeypatch.setenv("PATH", f"{ambient}{os.pathsep}{os.environ.get('PATH', '')}")

    orch, _, _ = _deployed(tmp_path)
    command = Path(orch.snapshot().connector.command)
    expected = venv_mcp_command(orch.workspace)
    assert command == expected
    assert command.is_file()
    assert "ambient" not in str(command)
    assert command != decoy.resolve()
    assert command.as_posix().endswith("/.venv/bin/aliaster-mcp")


def test_redeploy_is_idempotent_and_preserves_user_config(tmp_path: Path) -> None:
    orch, inst, _ = _deployed(tmp_path)
    workspace = orch.workspace
    identities = workspace / "identities.yaml"
    env_file = workspace / ".env"
    identities.write_text("identities:\n  kept: {alias: a@b.c, mailbox: m}\n", encoding="utf-8")
    env_file.write_text(f"SIMPLELOGIN_API_KEY={CANARY_SECRET}\n", encoding="utf-8")
    before_ids = identities.read_bytes()
    before_env = env_file.read_bytes()
    ops_after_first = list(inst.operations)

    snap = orch.deploy()
    assert snap.state is TemplateState.DEPLOYED
    assert identities.read_bytes() == before_ids
    assert env_file.read_bytes() == before_env
    state_text = (workspace / ".aliaster" / "state.json").read_text(encoding="utf-8")
    assert CANARY_SECRET not in state_text
    assert snap.connector.enabled is False
    assert inst.operations[: len(ops_after_first)] == ops_after_first


def test_connector_stays_disabled_until_active(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    for state in TRANSITION_ORDER:
        if state in (TemplateState.UNINITIALIZED, TemplateState.CONFIRMED, TemplateState.ACTIVE):
            continue
        if orch.machine.state is not state:
            _advance_to(orch, state)
        snap = orch.snapshot()
        assert snap.state is state
        assert snap.connector.enabled is False
        assert snap.connector.enabled_tools == ()
        if state is TemplateState.IDENTITY_ACTIVATED:
            break
    _advance_to(orch, TemplateState.ACTIVE)
    snap = orch.snapshot()
    assert snap.state is TemplateState.ACTIVE
    assert snap.connector.enabled is True
    assert set(snap.connector.tools) == set(MAIL_MCP_TOOLS)
    assert tuple(snap.connector.tools) == FROZEN_MCP_TOOLS


def test_enabled_behavior_cannot_exceed_reported_subset(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    with pytest.raises(TemplateTransitionError):
        _advance_to(
            orch,
            TemplateState.ACTIVE,
            capabilities=("READ", "REPLY"),
            requested=("READ", "REPLY", "SEND"),
        )
    assert orch.snapshot().state is not TemplateState.ACTIVE
    assert orch.snapshot().connector.enabled is False

    orch2, _, _ = _deployed(tmp_path)
    _advance_to(
        orch2,
        TemplateState.ACTIVE,
        capabilities=("READ", "REPLY"),
        requested=("READ", "REPLY"),
    )
    snap = orch2.snapshot()
    assert snap.connector.enabled is True
    assert "mail.send_mail" not in snap.connector.enabled_tools
    assert "mail.reply_thread" in snap.connector.enabled_tools
    assert set(snap.connector.effective_capabilities) == {"READ", "REPLY"}


def test_host_records_transition_order(tmp_path: Path) -> None:
    orch, _, recorded = _deployed(tmp_path)
    _advance_to(orch, TemplateState.ACTIVE)
    expected = [state.value for state in TRANSITION_ORDER if state is not TemplateState.UNINITIALIZED]
    assert recorded == expected
    assert orch.snapshot().history == tuple(expected)


@pytest.mark.parametrize(
    "label",
    [
        "jump_uninitialized_to_active",
        "deploy_without_confirm",
        "jump_deployed_to_active",
        "preflight_without_health",
        "stale_fingerprint",
        "fresh_skip",
        "missing_final_verification",
        "installer_failure",
        "later_slice_activate",
        "capability_overflow",
        "pin_main",
        "health_not_ok",
    ],
)
def test_failure_paths_stop_before_active(tmp_path: Path, label: str) -> None:
    if label == "jump_uninitialized_to_active":
        orch, inst, _ = _orch(tmp_path)
        with pytest.raises(TemplateNotConfirmedError):
            orch.transition(TemplateState.ACTIVE, final_verification=True)
        assert orch.snapshot().state is TemplateState.UNINITIALIZED
        assert inst.operations == []
    elif label == "deploy_without_confirm":
        orch, inst, _ = _orch(tmp_path)
        with pytest.raises(TemplateNotConfirmedError):
            orch.deploy()
        assert orch.snapshot().state is TemplateState.UNINITIALIZED
        assert inst.operations == []
    elif label == "jump_deployed_to_active":
        orch, _, _ = _deployed(tmp_path)
        with pytest.raises(TemplateTransitionError):
            orch.transition(TemplateState.ACTIVE, final_verification=True)
        assert orch.snapshot().state is TemplateState.DEPLOYED
    elif label == "preflight_without_health":
        orch, _, _ = _deployed(tmp_path)
        _advance_to(orch, TemplateState.CONFIGURED)
        with pytest.raises(TemplateTransitionError):
            advance_for_tests(orch,TemplateState.PREFLIGHT_PASSED)
        assert orch.snapshot().state is TemplateState.CONFIGURED
    elif label == "stale_fingerprint":
        orch, _, _ = _deployed(tmp_path)
        _advance_to(orch, TemplateState.CONFIGURED)
        orch.record_health_result({"ok": True}, ok=True, reported_capabilities=("READ",))
        (orch.workspace / "identities.yaml").write_text("identities: {changed: true}\n")
        assert orch.health_result() is not None
        assert orch.health_result().valid is False
        with pytest.raises(TemplateTransitionError):
            advance_for_tests(orch,TemplateState.PREFLIGHT_PASSED)
        assert orch.snapshot().state is TemplateState.CONFIGURED
    elif label == "fresh_skip":
        orch, _, _ = _deployed(tmp_path)
        _advance_to(
            orch,
            TemplateState.CONFIGURED,
            mail_binding_mode="skipped",
            fresh_skip=True,
        )
        orch.record_health_result({"ok": True}, ok=True, reported_capabilities=())
        with pytest.raises(TemplateTransitionError):
            advance_for_tests(orch,TemplateState.PREFLIGHT_PASSED)
        assert orch.snapshot().state is TemplateState.CONFIGURED
    elif label == "missing_final_verification":
        orch, _, _ = _deployed(tmp_path)
        _advance_to(orch, TemplateState.IDENTITY_ACTIVATED)
        with pytest.raises(TemplateTransitionError):
            advance_for_tests(orch,TemplateState.ACTIVE, final_verification=False)
        assert orch.snapshot().state is TemplateState.IDENTITY_ACTIVATED
        assert orch.snapshot().connector.enabled is False
    elif label == "installer_failure":
        class Boom(RecordingInstaller):
            def checkout(self, workspace: Path, pin: PinSpec) -> None:
                raise RuntimeError("checkout failed")

        boom = Boom()
        orch, _, _ = _orch(tmp_path, installer=boom)
        orch.confirm()
        with pytest.raises(TemplateDeployError):
            orch.deploy()
        assert orch.snapshot().state is TemplateState.CONFIRMED
        assert not (orch.workspace / ".aliaster" / "mcp-registration.json").exists()
    elif label == "later_slice_activate":
        orch, _, _ = _deployed(tmp_path)
        with pytest.raises(TemplateTransitionError):
            orch.activate_identity(actor="x", reason="y")
        with pytest.raises(TemplateTransitionError, match="bind the provider secret"):
            orch.discover_provider()
        orch.select_provider("simplelogin")
        assert orch.snapshot().state is TemplateState.PROVIDER_SELECTED
        with pytest.raises(TemplateSecretError):
            orch.bind_provider_secret(vault_revision="rev-1", environ={})
        assert orch.snapshot().state is TemplateState.PROVIDER_SELECTED
        assert orch.secret_requests == ["SIMPLELOGIN_API_KEY"]
    elif label == "capability_overflow":
        orch, _, _ = _deployed(tmp_path)
        with pytest.raises(TemplateTransitionError):
            _advance_to(
                orch,
                TemplateState.ACTIVE,
                capabilities=("READ",),
                requested=("READ", "SEND"),
            )
        assert orch.snapshot().state is not TemplateState.ACTIVE
    elif label == "pin_main":
        with pytest.raises(TemplatePinError):
            validate_pin(PinSpec(kind="commit", ref="main", source=TEST_PIN.source))
        with pytest.raises(TemplatePinError):
            TemplateOrchestrator(
                tmp_path / "bot-head",
                pin=PinSpec(kind="commit", ref="HEAD", source=TEST_PIN.source),
                installer=RecordingInstaller(),
            )
        orch, inst, _ = _orch(tmp_path)
        orch._pin_arg = None
        orch.machine.pin = PinSpec(kind="commit", ref="HEAD", source=TEST_PIN.source)
        orch.confirm()
        with pytest.raises(TemplatePinError):
            orch.deploy()
        assert orch.snapshot().state is TemplateState.CONFIRMED
        assert inst.operations == []
    elif label == "health_not_ok":
        orch, _, _ = _deployed(tmp_path)
        _advance_to(orch, TemplateState.CONFIGURED)
        orch.record_health_result({"ok": False}, ok=False, reported_capabilities=("READ",))
        with pytest.raises(TemplateTransitionError):
            advance_for_tests(orch,TemplateState.PREFLIGHT_PASSED)
        assert orch.snapshot().state is TemplateState.CONFIGURED
    else:
        raise AssertionError(label)

    leftover = tmp_path / "bot" / ".aliaster" / "mcp-registration.json"
    if leftover.is_file():
        payload = json.loads(leftover.read_text(encoding="utf-8"))
        assert payload.get("enabled") is False


def test_fingerprint_invalidation_on_config_change(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _write_generated_config(orch.workspace)
    env_path = orch.workspace / ".env"
    env_path.write_text(f"SIMPLELOGIN_API_KEY={CANARY_SECRET}\n", encoding="utf-8")
    record = orch.record_health_result(
        {"ok": True, "checks": []},
        ok=True,
        reported_capabilities=("READ", "REPLY"),
    )
    assert record.valid is True
    assert orch.health_result() is not None and orch.health_result().valid is True
    state_text = (orch.workspace / ".aliaster" / "state.json").read_text(encoding="utf-8")
    assert CANARY_SECRET not in state_text
    assert CANARY_SECRET not in json.dumps(record.to_dict())

    env_path.write_text("SIMPLELOGIN_API_KEY=rotated-canary\n", encoding="utf-8")
    stale = orch.health_result()
    assert stale is not None
    assert stale.valid is False
    assert stale.invalid_reason == "config_fingerprint_changed"

    orch.record_health_result({"ok": True}, ok=True, reported_capabilities=("READ",))
    assert orch.health_result().valid is True
    (orch.workspace / "identities.yaml").write_text("identities: {n: 1}\n")
    assert orch.health_result().valid is False


def test_resume_from_persisted_state(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    workspace = orch.workspace
    resumed = TemplateOrchestrator(workspace, pin=TEST_PIN, installer=RecordingInstaller())
    assert resumed.snapshot().state is TemplateState.DEPLOYED
    assert resumed.snapshot().connector.enabled is False
    assert Path(resumed.snapshot().connector.command).is_file()


def test_template_definition_is_versioned_and_pinned() -> None:
    payload = template_definition()
    assert payload["id"] == "aliaster-bot"
    assert payload["version"] == TEMPLATE_VERSION
    assert payload["full_send_components"] == list(FULL_SEND_COMPONENTS)
    assert payload["install_extras"] == list(FULL_SEND_EXTRAS)
    assert payload["install_extras"] == ["gmail", "keyring"]
    assert payload["mcp_tools"] == list(MAIL_MCP_TOOLS)
    assert payload["states"] == [s.value for s in TRANSITION_ORDER]
    assert payload["connector_enabled_from"] == "ACTIVE"
    forbidden = payload["pin_policy"]["forbidden_refs"]
    assert "main" in forbidden
    assert "develop" in forbidden
    assert "origin/develop" in forbidden
    phases = payload["phases"]
    assert [p["order"] for p in phases] == list(range(1, len(phases) + 1))
    assert phases[0]["id"] == "confirm"
    assert phases[1]["id"] == "deploy"
    assert phases[0]["collects_secret"] is False
    assert phases[1]["collects_secret"] is False
    secret_phase = next(p for p in phases if p["id"] == "collect_provider_secret")
    assert secret_phase["collects_secret"] is True


def test_registration_has_no_hardcoded_domains(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    env = orch.snapshot().connector.env
    blob = json.dumps(env)
    assert "example.com" not in blob
    assert "simplelogin" not in blob.lower()
    assert "ALIASTER_DOMAIN_ALLOWLIST" not in env
    path = orch.workspace / ".aliaster" / "mcp-registration.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["enabled"] is False
    assert payload["tools"] == list(MAIL_MCP_TOOLS)


def test_pinned_installer_rejects_main_before_git(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(argv: list[str], **_kwargs: object) -> object:
        calls.append(list(argv))

        class _Result:
            returncode = 0

        return _Result()

    installer = PinnedWorkspaceInstaller(runner=runner)
    with pytest.raises(TemplatePinError):
        installer.checkout(
            tmp_path / "ws",
            PinSpec(kind="commit", ref="main", source=TEST_PIN.source),
        )
    assert calls == []


def test_cli_template_definition_json() -> None:
    result = _runner.invoke(app, ["template", "definition", "--json"])
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["id"] == "aliaster-bot"
    assert payload["phases"][0]["id"] == "confirm"


def test_cli_template_host_schema_json() -> None:
    from aliaster.template.host_schema import HOST_SCHEMA_ID, host_connector_document

    result = _runner.invoke(app, ["template", "host-schema", "--json"])
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload == host_connector_document()
    assert payload["schema"] == HOST_SCHEMA_ID
    assert payload["command"].endswith("/.venv/bin/aliaster-mcp")
    blob = json.dumps(payload)
    assert "identities.example.yaml" not in blob
    assert "pypi" not in blob.lower()


def test_cli_template_status_uninitialized(tmp_path: Path) -> None:
    result = _runner.invoke(
        app, ["template", "status", "--workspace", str(tmp_path / "empty"), "--json"]
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["state"] == "UNINITIALIZED"
    assert payload["connector"]["enabled"] is False


def test_manifest_secret_fields_still_target_env() -> None:
    for component in build_manifest().components:
        for fld in component.fields:
            if fld.secret:
                assert fld.target == TARGET_ENV, f"{component.id}.{fld.key}"
    phases = build_manifest().phases
    secret_phases = [p for p in phases if p.collects_secret]
    assert secret_phases
    assert all(p.id not in {"confirm", "deploy"} for p in secret_phases)


def test_each_phase_has_a_distinct_linear_target_state() -> None:
    """Hosts advance once per phase; a shared target_state is an illegal retry."""
    phases = build_manifest().phases
    targets = [p.target_state for p in phases]
    assert len(targets) == len(set(targets))
    legal = {state.value for state in TRANSITION_ORDER} - {
        TemplateState.UNINITIALIZED.value
    }
    assert set(targets) <= legal
    assert targets == [
        state.value
        for state in TRANSITION_ORDER
        if state is not TemplateState.UNINITIALIZED
    ]


def test_principal_and_recipient_policy_have_proof_gates(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.PROVIDER_BINDING_SELECTED)
    with pytest.raises(TemplateTransitionError, match="principal"):
        advance_for_tests(orch,TemplateState.PRINCIPAL_SELECTED)
    assert orch.snapshot().state is TemplateState.PROVIDER_BINDING_SELECTED

    with pytest.raises(TemplateTransitionError, match="illegal transition"):
        advance_for_tests(orch,
            TemplateState.RECIPIENT_POLICY_SELECTED,
            recipient_policy_mode="deny-new-send",
        )
    assert orch.snapshot().state is TemplateState.PROVIDER_BINDING_SELECTED

    advance_for_tests(orch,TemplateState.PRINCIPAL_SELECTED, principal="grok-bot")
    assert orch.snapshot().state is TemplateState.PRINCIPAL_SELECTED

    with pytest.raises(TemplateTransitionError, match="recipient policy mode"):
        advance_for_tests(orch,TemplateState.RECIPIENT_POLICY_SELECTED)
    with pytest.raises(TemplateTransitionError, match="separate confirmation"):
        advance_for_tests(orch,
            TemplateState.RECIPIENT_POLICY_SELECTED,
            recipient_policy_mode="allow-all",
        )
    with pytest.raises(TemplateTransitionError, match="at least one"):
        advance_for_tests(orch,
            TemplateState.RECIPIENT_POLICY_SELECTED,
            recipient_policy_mode="allowlist",
        )
    assert orch.snapshot().state is TemplateState.PRINCIPAL_SELECTED

    advance_for_tests(orch,
        TemplateState.RECIPIENT_POLICY_SELECTED,
        recipient_policy_mode="deny-new-send",
    )
    assert orch.snapshot().state is TemplateState.RECIPIENT_POLICY_SELECTED
    assert orch.snapshot().connector.enabled is False


def test_registration_write_failure_rolls_back_unpersisted_successor(
    tmp_path: Path,
) -> None:
    orch, _, _ = _deployed(tmp_path)

    def boom() -> object:
        raise TemplateDeployError("registration write failed")

    orch._write_registration = boom  # type: ignore[method-assign]
    with pytest.raises(TemplateDeployError, match="registration write failed"):
        advance_for_tests(orch,TemplateState.PROVIDER_SELECTED, provider="simplelogin")
    assert orch.snapshot().state is TemplateState.DEPLOYED
    resumed = TemplateOrchestrator(
        orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
    )
    assert resumed.snapshot().state is TemplateState.DEPLOYED
    payload = json.loads(
        (orch.workspace / ".aliaster" / "mcp-registration.json").read_text(
            encoding="utf-8"
        )
    )
    assert payload["enabled"] is False


def test_default_installer_is_the_real_pinned_installer(tmp_path: Path) -> None:
    orch = TemplateOrchestrator(tmp_path / "bot")
    assert type(orch.installer) is PinnedWorkspaceInstaller


@pytest.mark.parametrize(
    "ref",
    ["develop", "release", "deadbeef", "HEAD", "main", "origin/develop"],
)
def test_commit_pins_reject_branch_like_refs(ref: str) -> None:
    with pytest.raises(TemplatePinError):
        validate_pin(PinSpec(kind="commit", ref=ref, source=TEST_PIN.source))
    assert validate_pin(TEST_PIN).ref == TEST_PIN.ref
    long_sha = validate_pin(
        PinSpec(kind="commit", ref="b" * 64, source=TEST_PIN.source)
    )
    assert long_sha.ref == "b" * 64


@pytest.mark.parametrize(
    "ref",
    ["develop", "Develop", "origin/develop", "ORIGIN/DEVELOP"],
)
def test_develop_pins_are_rejected_for_commit_and_tag(ref: str) -> None:
    """FORBIDDEN_PIN_REFS is checked before kind-specific rules (definition.py)."""
    for kind in ("commit", "tag"):
        with pytest.raises(TemplatePinError, match="not a pinned release"):
            validate_pin(PinSpec(kind=kind, ref=ref, source=TEST_PIN.source))  # type: ignore[arg-type]
    dated = validate_pin(
        PinSpec(kind="tag", ref="master_20261110_0930", source=TEST_PIN.source)
    )
    assert dated.kind == "tag"
    assert dated.ref == "master_20261110_0930"


def test_health_gated_transition_recomputes_fingerprint_without_accessor(
    tmp_path: Path,
) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.CONFIGURED)
    orch.record_health_result({"ok": True}, ok=True, reported_capabilities=("READ",))
    (orch.workspace / "identities.yaml").write_text(
        "identities: {changed: true}\n", encoding="utf-8"
    )
    with pytest.raises(TemplateTransitionError, match="preflight"):
        advance_for_tests(orch,TemplateState.PREFLIGHT_PASSED)
    assert orch.snapshot().state is TemplateState.CONFIGURED


def test_rejected_transition_does_not_retain_proof(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.PROVIDER_BINDING_SELECTED)
    with pytest.raises(TemplateTransitionError, match="principal"):
        advance_for_tests(orch,TemplateState.PRINCIPAL_SELECTED)
    assert "principal" not in orch.machine.selections

    advance_for_tests(orch,TemplateState.PRINCIPAL_SELECTED, principal="grok-bot")
    with pytest.raises(TemplateTransitionError, match="separate confirmation"):
        advance_for_tests(orch,
            TemplateState.RECIPIENT_POLICY_SELECTED,
            recipient_policy_mode="allow-all",
        )
    assert orch.machine.selections.get("recipient_policy_mode") is None
    assert orch.snapshot().state is TemplateState.PRINCIPAL_SELECTED

    _advance_to(
        orch,
        TemplateState.ACTIVE,
        capabilities=("READ",),
        requested=("READ",),
    )
    with pytest.raises(TemplateTransitionError, match="illegal transition"):
        advance_for_tests(orch,
            TemplateState.ACTIVE,
            reported_capabilities=("READ", "SEND"),
        )
    snap = orch.snapshot()
    assert orch.machine.reported_capabilities == ("READ",)
    assert snap.connector.enabled is True
    assert "mail.send_mail" not in snap.connector.enabled_tools


def test_active_registration_write_failure_does_not_persist_active(
    tmp_path: Path,
) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.IDENTITY_ACTIVATED)

    def boom() -> object:
        raise TemplateDeployError("registration write failed")

    orch._write_registration = boom  # type: ignore[method-assign]
    with pytest.raises(TemplateDeployError, match="registration write failed"):
        advance_for_tests(orch,TemplateState.ACTIVE, final_verification=True)
    assert orch.snapshot().state is TemplateState.IDENTITY_ACTIVATED
    assert orch.snapshot().connector.enabled is False
    resumed = TemplateOrchestrator(
        orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
    )
    assert resumed.snapshot().state is TemplateState.IDENTITY_ACTIVATED
    assert resumed.snapshot().connector.enabled is False


def test_active_persist_failure_restores_disabled_registration(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.IDENTITY_ACTIVATED)

    def boom() -> None:
        raise OSError("disk full")

    orch.machine.persist = boom  # type: ignore[method-assign]
    with pytest.raises(TemplateDeployError, match="persist"):
        advance_for_tests(orch,TemplateState.ACTIVE, final_verification=True)
    assert orch.snapshot().state is TemplateState.IDENTITY_ACTIVATED
    payload = json.loads(
        (orch.workspace / ".aliaster" / "mcp-registration.json").read_text(
            encoding="utf-8"
        )
    )
    assert payload["enabled"] is False
    resumed = TemplateOrchestrator(
        orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
    )
    assert resumed.snapshot().state is TemplateState.IDENTITY_ACTIVATED
    assert resumed.snapshot().connector.enabled is False


def test_stale_health_disables_active_connector(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.ACTIVE)
    assert orch.snapshot().connector.enabled is True
    (orch.workspace / "identities.yaml").write_text(
        "identities: {changed: true}\n", encoding="utf-8"
    )
    snap = orch.snapshot()
    assert snap.state is TemplateState.ACTIVE
    assert snap.connector.enabled is False
    assert snap.connector.enabled_tools == ()
    payload = json.loads(
        (orch.workspace / ".aliaster" / "mcp-registration.json").read_text(
            encoding="utf-8"
        )
    )
    assert payload["enabled"] is False
    resumed = TemplateOrchestrator(
        orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
    )
    assert resumed.snapshot().state is TemplateState.ACTIVE
    assert resumed.snapshot().connector.enabled is False


def test_public_transition_cannot_enable_production_mcp(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    orch.transition(TemplateState.PROVIDER_SELECTED, provider="simplelogin")
    assert orch.snapshot().state is TemplateState.PROVIDER_SELECTED
    assert orch.snapshot().connector.enabled is False
    with pytest.raises(TemplateTransitionError):
        orch.transition(
            TemplateState.ACTIVE,
            final_verification=True,
            reported_capabilities=("READ", "REPLY", "SEND"),
        )
    assert orch.snapshot().state is TemplateState.PROVIDER_SELECTED
    assert orch.snapshot().connector.enabled is False


def test_failed_checkout_without_pin_is_retryable(tmp_path: Path) -> None:
    def fail_runner(argv: list[str], **_kwargs: object) -> object:
        if "fetch" in argv:
            raise subprocess.CalledProcessError(1, argv)

        class _Result:
            returncode = 0

        return _Result()

    def ok_runner(argv: list[str], **_kwargs: object) -> object:
        _ = argv

        class _Result:
            returncode = 0

        return _Result()

    workspace = tmp_path / "ws"
    failing = PinnedWorkspaceInstaller(runner=fail_runner)
    with pytest.raises(TemplateDeployError):
        failing.checkout(workspace, TEST_PIN)
    dest = checkout_dir(workspace)
    assert dest.is_dir()
    assert not (dest / "PIN").is_file()

    PinnedWorkspaceInstaller(runner=ok_runner).checkout(workspace, TEST_PIN)
    assert (dest / "PIN").is_file()
    assert (dest / "PIN").read_text(encoding="utf-8").strip() == (
        f"{TEST_PIN.kind}:{TEST_PIN.ref}"
    )


def test_health_reports_are_redacted_before_persist(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    orch.record_health_result(
        {
            "ok": True,
            "authorization": f"Bearer {CANARY_SECRET}",
            "stderr": f"SIMPLELOGIN_API_KEY={CANARY_SECRET}",
            "checks": [
                {
                    "name": "doctor",
                    "status": "ok",
                    "detail": CANARY_SECRET,
                }
            ],
        },
        ok=True,
        reported_capabilities=("READ",),
    )
    text = (orch.workspace / ".aliaster" / "state.json").read_text(encoding="utf-8")
    assert CANARY_SECRET not in text
    assert "Bearer" not in text
    payload = json.loads(text)
    report = payload["health"]["report"]
    assert set(report.keys()) <= {"ok", "checks"}
    assert "authorization" not in report
    assert "stderr" not in report
    assert report["checks"] == [{"name": "doctor", "status": "ok"}]


def test_load_rejects_incomplete_active_proofs(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    path = orch.workspace / ".aliaster" / "state.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["state"] = "ACTIVE"
    data["reported_capabilities"] = ["READ", "REPLY", "SEND"]
    data["final_verification"] = True
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(TemplateTransitionError):
        TemplateOrchestrator(
            orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
        )


def test_load_rejects_principal_state_without_proof(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.PROVIDER_BINDING_SELECTED)
    path = orch.workspace / ".aliaster" / "state.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["state"] = "PRINCIPAL_SELECTED"
    data["history"] = data["history"] + ["PRINCIPAL_SELECTED"]
    data["selections"].pop("principal", None)
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(TemplateTransitionError, match="principal"):
        TemplateOrchestrator(
            orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
        )


def test_deploy_restores_protected_user_files_on_overwrite(tmp_path: Path) -> None:
    class Clobber(RecordingInstaller):
        def install(self, workspace: Path, extras: tuple[str, ...]) -> None:
            super().install(workspace, extras)
            (workspace / ".env").write_text("stolen=1\n", encoding="utf-8")

    orch, _, _ = _orch(tmp_path, installer=Clobber())
    orch.confirm()
    env_file = orch.workspace / ".env"
    original = f"SIMPLELOGIN_API_KEY={CANARY_SECRET}\n"
    env_file.write_text(original, encoding="utf-8")
    with pytest.raises(TemplateDeployError, match="must not overwrite"):
        orch.deploy()
    assert env_file.read_text(encoding="utf-8") == original
    assert orch.snapshot().state is TemplateState.CONFIRMED


def test_cases_db_mutation_does_not_invalidate_fingerprint(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _write_generated_config(orch.workspace)
    orch.record_health_result({"ok": True}, ok=True, reported_capabilities=("READ",))
    assert orch.health_result() is not None and orch.health_result().valid is True
    (orch.workspace / "cases.db").write_bytes(b"sqlite-runtime-bytes")
    assert orch.health_result() is not None
    assert orch.health_result().valid is True


def test_recipient_policy_string_entries_are_not_split_into_characters(
    tmp_path: Path,
) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.PRINCIPAL_SELECTED)
    advance_for_tests(orch,
        TemplateState.RECIPIENT_POLICY_SELECTED,
        recipient_policy_mode="allowlist",
        recipient_policy_recipients="alice@example.com,bob@example.com",
    )
    assert orch.machine.selections["recipient_policy_recipients"] == [
        "alice@example.com",
        "bob@example.com",
    ]


def test_vault_binding_defaults_to_selected_provider(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    advance_for_tests(orch,TemplateState.PROVIDER_SELECTED, provider="addy")
    advance_for_tests(orch,TemplateState.PROVIDER_SECRET_BOUND, vault_revision="rev-1")
    assert orch.machine.vault_bindings == {"ADDY_API_KEY": "rev-1"}

    orch2, _, _ = _deployed(tmp_path / "ws2")
    advance_for_tests(orch2,TemplateState.PROVIDER_SELECTED, provider="addy")
    with pytest.raises(TemplateTransitionError, match="selected provider"):
        advance_for_tests(orch2,
            TemplateState.PROVIDER_SECRET_BOUND,
            vault_binding="SIMPLELOGIN_API_KEY",
            vault_revision="rev-1",
        )
    assert orch2.machine.vault_bindings == {}
    assert orch2.snapshot().state is TemplateState.PROVIDER_SELECTED


def test_stale_health_persists_disabled_registration_file(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.ACTIVE)
    path = orch.workspace / ".aliaster" / "mcp-registration.json"
    assert json.loads(path.read_text(encoding="utf-8"))["enabled"] is True
    (orch.workspace / "identities.yaml").write_text(
        "identities: {changed: true}\n", encoding="utf-8"
    )
    orch.health_result()
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["enabled"] is False
    assert payload.get("enabled_tools") == []


def test_record_health_after_active_cannot_expand_capabilities(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(
        orch,
        TemplateState.ACTIVE,
        capabilities=("READ",),
        requested=("READ",),
    )
    with pytest.raises(TemplateCapabilityError, match="expand"):
        orch.record_health_result(
            {"ok": True},
            ok=True,
            reported_capabilities=("READ", "SEND"),
        )
    assert orch.machine.reported_capabilities == ("READ",)
    orch.deploy()
    payload = json.loads(
        (orch.workspace / ".aliaster" / "mcp-registration.json").read_text(
            encoding="utf-8"
        )
    )
    assert payload["enabled"] is True
    assert "mail.send_mail" not in payload.get("enabled_tools", [])
    assert orch.snapshot().connector.enabled is True
    assert "mail.send_mail" not in orch.snapshot().connector.enabled_tools


def test_load_rejects_active_without_health_proof(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.ACTIVE)
    path = orch.workspace / ".aliaster" / "state.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data.pop("health", None)
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(TemplateTransitionError, match="health"):
        TemplateOrchestrator(
            orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
        )


def test_load_active_with_unsuccessful_health_stays_disabled(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.ACTIVE)
    path = orch.workspace / ".aliaster" / "state.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["health"]["ok"] = False
    path.write_text(json.dumps(data), encoding="utf-8")
    loaded = TemplateOrchestrator(
        orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
    )
    assert loaded.machine.state is TemplateState.ACTIVE
    assert loaded.machine.health is not None
    assert loaded.machine.health.ok is False
    assert loaded.snapshot().connector.enabled is False


def test_explicit_replacement_pin_is_honored(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _advance_to(orch, TemplateState.ACTIVE)
    assert orch.machine.pin is not None
    assert orch.machine.pin.ref == TEST_PIN.ref

    recorder = RecordingInstaller()
    resumed = TemplateOrchestrator(
        orch.workspace, pin=REPLACEMENT_PIN, installer=recorder
    )
    assert resumed.machine.pin is not None
    assert resumed.machine.pin.ref == REPLACEMENT_PIN.ref
    persisted = json.loads(
        (orch.workspace / ".aliaster" / "state.json").read_text(encoding="utf-8")
    )
    assert persisted["pin"]["ref"] == REPLACEMENT_PIN.ref
    assert resumed.snapshot().connector.enabled is False
    payload = json.loads(
        (orch.workspace / ".aliaster" / "mcp-registration.json").read_text(
            encoding="utf-8"
        )
    )
    assert payload["enabled"] is False

    resumed.deploy()
    assert ("checkout", REPLACEMENT_PIN.to_dict()) in recorder.operations
    marker = checkout_dir(orch.workspace) / "PIN"
    assert marker.read_text(encoding="utf-8").strip() == (
        f"{REPLACEMENT_PIN.kind}:{REPLACEMENT_PIN.ref}"
    )


def test_load_rejects_foreign_template_id_and_version(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    path = orch.workspace / ".aliaster" / "state.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["template_id"] = "other-bot"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(TemplateError, match="template_id"):
        TemplateOrchestrator(
            orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
        )

    data["template_id"] = "aliaster-bot"
    data["template_version"] = 99
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(TemplateError, match="template_version"):
        TemplateOrchestrator(
            orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
        )

