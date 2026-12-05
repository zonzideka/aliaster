from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from aliaster.cases import CaseStore
from aliaster.identities import load_identities
from aliaster.slctl.cli import app
from aliaster.template import TemplateOrchestrator, TemplateState, TemplateTransitionError
from aliaster.template.activation import verify_persisted_active, vault_fingerprint
from tests.test_template_slice2 import CANARY_SECRET
from tests.test_template_slice5b import _preflight_passed


def _active(tmp_path: Path):
    orch, token = _preflight_passed(tmp_path, mode="allowlist", domains=["example.org"])
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET, "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    orch.activate_identity(actor="grok-bot", reason="test activation")
    orch.finalize_activation(environ=env)
    return orch, env


def _files(orch):
    return {name: (orch.workspace / name).read_bytes() for name in (
        "identities.yaml", ".env", "answers.json", ".aliaster/state.json",
        ".aliaster/mcp-registration.json",
    )}


def _verify(orch):
    audit = orch.machine.activation_audit
    with_store = CaseStore(orch.workspace / "cases.db")
    try:
        return verify_persisted_active(
            yaml_path=orch.workspace / "identities.yaml", store=with_store,
            actor=audit["actor"], config_fingerprint=orch.current_fingerprint(),
            vault_fingerprint_value=vault_fingerprint(orch.machine.vault_bindings),
            activation_config_fingerprint=audit.get("activation_config_fingerprint"),
        )
    finally:
        with_store.close()


def test_active_quota_edit_installs_restarts_and_preserves_activation(tmp_path, monkeypatch):
    orch, env = _active(tmp_path)
    original_activation = orch.machine.activation_audit["config_fingerprint"]
    before_probes = list(orch.transport_probes)
    from aliaster.template import policy_edit
    real_doctor = policy_edit.run_doctor
    old_yaml = (orch.workspace / "identities.yaml").read_bytes()

    def gated_doctor(**kwargs):
        assert (orch.workspace / "identities.yaml").read_bytes() == old_yaml
        assert (orch.workspace / ".aliaster/policy-edit.pending").is_file()
        assert not json.loads((orch.workspace / ".aliaster/mcp-registration.json").read_text())["enabled"]
        return real_doctor(**kwargs)

    monkeypatch.setattr(policy_edit, "run_doctor", gated_doctor)
    orch._transport_probe = lambda *args: pytest.fail("policy edit must not probe transport")
    snap = orch.edit_policy(mode="allowlist", domains=["example.org"], daily_quota=3, environ=env)
    assert snap.state is TemplateState.ACTIVE
    assert snap.connector.enabled
    assert orch.transport_probes == before_probes
    document = yaml.safe_load((orch.workspace / "identities.yaml").read_text())
    assert document["policy"]["daily_quota"]["default"] == 3
    assert document["identities"]["shopping"]["state"] == "CREATED"
    assert orch.machine.activation_audit["activation_config_fingerprint"] == original_activation
    assert _verify(orch) == ("shopping",)
    resumed = TemplateOrchestrator(orch.workspace)
    assert resumed.snapshot().connector.enabled
    monkeypatch.setattr(policy_edit, "run_doctor", real_doctor)
    resumed.edit_policy(mode="deny-new-send", daily_quota=0, principal="new-agent", environ=env)
    mapping = load_identities(orch.workspace / "identities.yaml")
    assert mapping.policy.grants_for("new-agent") == frozenset({"READ", "REPLY"})
    assert not mapping.policy.grants_for("grok-bot")
    assert yaml.safe_load((orch.workspace / "identities.yaml").read_text())["policy"]["daily_quota"]["default"] == 0
    assert resumed.snapshot().connector.env["ALIASTER_AGENT"] == "new-agent"
    assert _verify(resumed) == ("shopping",)


@pytest.mark.parametrize("failure", ["doctor", "file_install", "audit"])
def test_active_policy_edit_rolls_back_every_artifact(tmp_path, monkeypatch, failure):
    orch, env = _active(tmp_path)
    before = _files(orch)
    from aliaster.template import policy_edit

    if failure == "doctor":
        def reject(**kwargs):
            raise TemplateTransitionError("test doctor failure")
        monkeypatch.setattr(policy_edit, "run_doctor", reject)
    elif failure == "audit":
        def reject(*args, **kwargs):
            raise OSError("test audit failure")
        monkeypatch.setattr(CaseStore, "record_identity_event", reject)
    else:
        original = policy_edit._replace
        failed = False
        def reject(path, data):
            nonlocal failed
            if path == orch.workspace / ".env" and not failed:
                failed = True
                raise OSError("test file failure")
            return original(path, data)
        monkeypatch.setattr(policy_edit, "_replace", reject)
    with pytest.raises((TemplateTransitionError, OSError)):
        orch.edit_policy(mode="allowlist", domains=["other.org"], daily_quota=3, environ=env)
    assert _files(orch) == before
    assert orch.snapshot().connector.enabled
    assert not (orch.workspace / ".aliaster/policy-edit.pending").exists()
    assert _verify(orch) == ("shopping",)


def test_active_policy_edit_rejects_changed_credential_and_pending_transaction(tmp_path):
    orch, env = _active(tmp_path)
    before = _files(orch)
    with pytest.raises(TemplateTransitionError, match="credentials changed"):
        orch.edit_policy(mode="deny-new-send", environ={**env, "SIMPLELOGIN_API_KEY": "changed-test"})
    assert _files(orch) == before
    pending = orch.workspace / ".aliaster/policy-edit.pending"
    pending.write_text("another operation")
    with pytest.raises(TemplateTransitionError, match="pending"):
        orch.edit_policy(mode="deny-new-send", environ=env)
    assert pending.read_text() == "another operation"
    assert _files(orch) == before


def test_cli_active_policy_edit_resumes_persisted_workspace(tmp_path, monkeypatch):
    orch, env = _active(tmp_path)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    result = CliRunner().invoke(app, ["template", "edit-policy", "--workspace", str(orch.workspace),
        "--mode", "allowlist", "--domains", "example.org", "--daily-quota", "3", "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["state"] == "ACTIVE"


def test_policy_edit_does_not_overwrite_a_concurrent_change(tmp_path, monkeypatch):
    orch, env = _active(tmp_path)
    from aliaster.template import policy_edit
    original = policy_edit.write_answers_file
    changed = (orch.workspace / "identities.yaml").read_bytes() + b"\n# concurrent operator edit\n"

    def race(path, payload):
        original(path, payload)
        (orch.workspace / "identities.yaml").write_bytes(changed)

    monkeypatch.setattr(policy_edit, "write_answers_file", race)
    with pytest.raises(TemplateTransitionError, match="changed while staging"):
        orch.edit_policy(mode="deny-new-send", environ=env)
    assert (orch.workspace / "identities.yaml").read_bytes() == changed
    assert not (orch.workspace / ".aliaster/policy-edit.pending").exists()


def test_stale_orchestrator_cannot_edit_newer_persisted_state(tmp_path):
    orch, env = _active(tmp_path)
    state_path = orch.machine.state_path
    state = json.loads(state_path.read_text())
    state["final_verification"] = False
    state_path.write_text(json.dumps(state))
    before = _files(orch)
    with pytest.raises(TemplateTransitionError, match="state changed"):
        orch.edit_policy(mode="deny-new-send", environ=env)
    assert _files(orch) == before


@pytest.mark.parametrize("failure", ["missing_credential", "doctor_exception", "doctor_failure"])
def test_failed_finalization_remains_loadable_and_can_retry_same_proof(tmp_path, monkeypatch, failure):
    orch, env = _active(tmp_path)
    from aliaster.exceptions import IdentityConfigError
    from aliaster.template.mail_binding import TransportProbeResult
    from tests.test_template_slice4b import _matching_probe
    token = Path(env["GMAIL_OAUTH_TOKEN_PATH"])
    seed = token.read_bytes()
    probe = _matching_probe("owner@example.net")
    original_doctor = None
    if failure == "missing_credential":
        token.unlink()
    elif failure == "doctor_exception":
        from aliaster import doctor
        original_doctor = doctor.run_doctor
        def explode(**kwargs):
            raise RuntimeError("test doctor exception")
        monkeypatch.setattr(doctor, "run_doctor", explode)
    else:
        probe = lambda *args: TransportProbeResult(
            driver="gmail", grokbot_bindable=False, credential_present=True,
            reason="account_probe_failed",
        )
    with pytest.raises((IdentityConfigError, TemplateTransitionError, RuntimeError)):
        orch.finalize_activation(environ=env, probe=probe)
    assert not json.loads((orch.workspace / ".aliaster/mcp-registration.json").read_text())["enabled"]
    resumed = TemplateOrchestrator(orch.workspace)
    assert not resumed.snapshot().connector.enabled
    if original_doctor is not None:
        from aliaster import doctor

        monkeypatch.setattr(doctor, "run_doctor", original_doctor)
    token.write_bytes(seed)
    token.chmod(0o600)
    snap = resumed.finalize_activation(environ=env, probe=_matching_probe("owner@example.net"))
    assert snap.connector.enabled
    assert json.loads((orch.workspace / ".aliaster/mcp-registration.json").read_text())["enabled"]


def test_policy_edit_upgrade_requires_fresh_confirmation_and_revalidation(tmp_path):
    orch, env = _active(tmp_path)
    orch.edit_policy(mode="deny-new-send", environ=env)
    assert "SEND" not in orch.snapshot().connector.effective_capabilities
    before = _files(orch)
    with pytest.raises(TemplateTransitionError, match="confirmation"):
        orch.edit_policy(mode="allow-all", environ=env)
    assert _files(orch) == before
    snap = orch.edit_policy(mode="allow-all", allow_all_confirmed=True, environ=env)
    assert "SEND" in snap.connector.effective_capabilities
    assert _verify(orch) == ("shopping",)
