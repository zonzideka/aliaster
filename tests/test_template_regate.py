"""ACTIVE re-gate after add-identity and/or credential rotation.

Reproduces the documented operator sequence through the orchestrator with
a fake Transport probe and recorded discovery. Real mailbox addresses and
operator domains are never used.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from aliaster.cases import CaseStore
from aliaster.identities import load_identities
from aliaster.template import TemplateOrchestrator, TemplateState, TemplateTransitionError
from aliaster.template.activation import verify_persisted_active, vault_fingerprint
from aliaster.template.mail_binding import MODE_SKIPPED
from tests.test_template_host_onboarding import _reload, _rotate_gmail_token
from tests.test_template_slice2 import CANARY_SECRET
from tests.test_template_slice4a import DISCOVERY
from tests.test_template_slice4b import _matching_probe, _policy_selected
from tests.test_template_slice5b import _preflight_passed

_PROBE_ACCOUNT = "owner@example.net"
_EXTRA_IDENTITY = "personal"
_EXTRA_ALIAS = "personal@aliases.example"


def _gate_env(token: Path) -> dict[str, str]:
    return {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }


def _patch_discovery(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )


def _registration_enabled(orch: TemplateOrchestrator) -> bool:
    path = orch.workspace / ".aliaster" / "mcp-registration.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    return bool(payload.get("enabled"))


def _finalized_active(
    tmp_path: Path, *, policy_revalidated: bool = True
) -> tuple[TemplateOrchestrator, Path, dict[str, str]]:
    """ACTIVE workspace. Optional policy-only re-gate pins the original fingerprint."""
    orch, token = _preflight_passed(
        tmp_path, mode="allowlist", domains=["example.org"]
    )
    env = _gate_env(token)
    orch.activate_identity(actor="grok-bot", reason="test activation")
    final = orch.finalize_activation(
        environ=env, probe=_matching_probe(_PROBE_ACCOUNT)
    )
    assert final.state is TemplateState.ACTIVE
    assert final.connector.enabled is True
    if policy_revalidated:
        snap = orch.edit_policy(
            mode="allowlist",
            domains=["example.org"],
            daily_quota=7,
            environ=env,
        )
        assert snap.connector.enabled is True
        audit = orch.machine.activation_audit
        original = audit.get("activation_config_fingerprint")
        assert original
        assert original != audit.get("config_fingerprint")
    return orch, token, env


def _documented_regate(
    orch: TemplateOrchestrator,
    env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    *,
    reprove: bool = True,
) -> None:
    """reprove-binding (optional) → preflight → activate-identity → finalize."""
    _patch_discovery(monkeypatch)
    if reprove:
        snap = orch.reprove_binding(
            environ=env, probe=_matching_probe(_PROBE_ACCOUNT)
        )
        assert snap.connector.enabled is False
        assert _registration_enabled(orch) is False
    pf = orch.run_preflight(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    assert pf.health is not None and pf.health.ok and pf.health.valid
    assert pf.connector.enabled is False
    act = orch.activate_identity(actor="grok-bot", reason="regate")
    assert act.connector.enabled is False
    assert _registration_enabled(orch) is False
    final = orch.finalize_activation(
        environ=env, probe=_matching_probe(_PROBE_ACCOUNT)
    )
    assert final.state is TemplateState.ACTIVE
    assert final.connector.enabled is True
    assert orch.machine.final_verification is True
    assert _registration_enabled(orch) is True
    audit = orch.machine.activation_audit
    current = orch.current_fingerprint()
    assert audit.get("config_fingerprint") == current
    assert audit.get("activation_config_fingerprint") == current
    blob = json.dumps(final.to_dict())
    assert CANARY_SECRET not in blob
    assert "refresh_token" not in blob


def _verify_active(orch: TemplateOrchestrator) -> tuple[str, ...]:
    audit = orch.machine.activation_audit
    store = CaseStore(orch.workspace / "cases.db")
    try:
        return verify_persisted_active(
            yaml_path=orch.workspace / "identities.yaml",
            store=store,
            actor=audit.get("actor") or "",
            config_fingerprint=orch.current_fingerprint(),
            vault_fingerprint_value=vault_fingerprint(orch.machine.vault_bindings),
            activation_config_fingerprint=audit.get("activation_config_fingerprint"),
        )
    finally:
        store.close()


def _yaml_identity_names(orch: TemplateOrchestrator) -> set[str]:
    doc = yaml.safe_load(
        (orch.workspace / "identities.yaml").read_text(encoding="utf-8")
    )
    return set(doc["identities"])


def test_regate_after_add_identity_with_prior_policy_revalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _finalized_active(tmp_path)
    original_activation = orch.machine.activation_audit["activation_config_fingerprint"]
    orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    assert orch.machine.final_verification is False
    assert orch.snapshot().connector.enabled is False
    assert _EXTRA_IDENTITY in _yaml_identity_names(orch)
    _documented_regate(orch, env, monkeypatch, reprove=True)
    assert original_activation != orch.machine.activation_audit["config_fingerprint"]
    names = _verify_active(orch)
    assert _EXTRA_IDENTITY in names
    assert "shopping" in names


def test_regate_after_add_identity_without_reprove(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _finalized_active(tmp_path)
    orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    _documented_regate(orch, env, monkeypatch, reprove=False)
    assert _EXTRA_IDENTITY in _verify_active(orch)


def test_regate_after_credential_rotation_with_prior_policy_revalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token, env = _finalized_active(tmp_path)
    before = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert before
    _rotate_gmail_token(token, refresh_token="rotated-refresh-token")
    token.chmod(0o600)
    _documented_regate(orch, env, monkeypatch, reprove=True)
    after = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert after
    assert after != before
    assert _verify_active(orch) == ("shopping",)


def test_regate_after_add_identity_and_credential_rotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token, env = _finalized_active(tmp_path)
    orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    _rotate_gmail_token(token, refresh_token="rotated-refresh-token")
    token.chmod(0o600)
    assert orch.machine.final_verification is False
    assert orch.snapshot().connector.enabled is False
    _documented_regate(orch, env, monkeypatch, reprove=True)
    names = _verify_active(orch)
    assert set(names) == {"shopping", _EXTRA_IDENTITY}
    loaded = _reload(orch.workspace)
    assert loaded.snapshot().connector.enabled is True
    assert loaded.machine.final_verification is True


def test_finalize_without_activate_after_add_identity_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _finalized_active(tmp_path)
    orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    _patch_discovery(monkeypatch)
    orch.run_preflight(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    with pytest.raises(
        TemplateTransitionError,
        match=(
            "same config fingerprint as preflight|"
            "persisted ACTIVE overlay|"
            "audited CREATED→ACTIVE"
        ),
    ):
        orch.finalize_activation(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    assert orch.snapshot().connector.enabled is False
    assert orch.machine.final_verification is False


def test_reprove_rejects_yaml_identity_absent_from_selections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _finalized_active(tmp_path)
    path = orch.workspace / "identities.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["identities"]["intruder"] = {
        "alias": "evil@aliases.example",
        "mailbox": "forwarding",
        "transport": "gmail-a",
        "send_mode": "allow",
        "state": "CREATED",
    }
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    _patch_discovery(monkeypatch)
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        orch.reprove_binding(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    assert "intruder" not in {
        str(item.get("name") or "")
        for item in (orch.machine.selections.get("identities") or [])
        if isinstance(item, dict)
    }


def test_reprove_rejects_activated_identity_forced_created(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.lifecycle import STATE_CREATED
    from aliaster.registry import default_identity_id

    orch, _token, env = _finalized_active(tmp_path)
    orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    store = CaseStore(orch.workspace / "cases.db")
    try:
        ident = default_identity_id("shopping")
        row = store.get_identity_state(ident)
        assert row is not None
        store.upsert_identity_state(
            ident, state=STATE_CREATED, version=int(row["version"])
        )
    finally:
        store.close()
    _patch_discovery(monkeypatch)
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        orch.reprove_binding(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))


def test_reprove_rejects_account_change_after_add_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _finalized_active(tmp_path)
    orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    _patch_discovery(monkeypatch)
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        orch.reprove_binding(
            environ=env, probe=_matching_probe("someone-else@example.net")
        )
    assert orch.machine.final_verification is False


def test_edit_policy_after_credential_rotation_requires_full_gate(
    tmp_path: Path,
) -> None:
    orch, token, env = _finalized_active(tmp_path)
    _rotate_gmail_token(token, refresh_token="rotated-refresh-token")
    token.chmod(0o600)
    with pytest.raises(TemplateTransitionError, match="credentials changed"):
        orch.edit_policy(
            mode="allowlist", domains=["example.org"], daily_quota=8, environ=env
        )
    assert orch.machine.final_verification is True


def test_edit_policy_after_add_identity_requires_full_gate(tmp_path: Path) -> None:
    orch, _token, env = _finalized_active(tmp_path)
    orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    with pytest.raises(TemplateTransitionError, match="health proof|full gate"):
        orch.edit_policy(
            mode="allowlist", domains=["example.org"], daily_quota=8, environ=env
        )
    assert orch.snapshot().connector.enabled is False


def test_verify_still_requires_revalidation_without_current_activation(
    tmp_path: Path,
) -> None:
    orch, _token, _env = _finalized_active(tmp_path)
    audit = orch.machine.activation_audit
    store = CaseStore(orch.workspace / "cases.db")
    try:
        with pytest.raises(
            TemplateTransitionError, match="revalidation audit"
        ):
            verify_persisted_active(
                yaml_path=orch.workspace / "identities.yaml",
                store=store,
                actor=audit["actor"],
                config_fingerprint="0" * 64,
                vault_fingerprint_value=vault_fingerprint(orch.machine.vault_bindings),
                activation_config_fingerprint=audit["activation_config_fingerprint"],
            )
    finally:
        store.close()
    assert _verify_active(orch) == ("shopping",)


def _tamper_allowlist_domain(
    orch: TemplateOrchestrator, *, from_domain: str, to_domain: str
) -> None:
    path = orch.workspace / "identities.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    # Generated YAML aliases allowlist.domains to new_send_recipients.domains.
    # Mutate in place so the document stays a valid policy that only the
    # selections check can refuse.
    domains = doc["policy"]["new_send_recipients"]["domains"]
    assert from_domain in domains
    domains[:] = [to_domain if item == from_domain else item for item in domains]
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


@pytest.mark.parametrize("policy_revalidated", [True, False])
def test_hand_edited_policy_cannot_regate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, policy_revalidated: bool
) -> None:
    orch, _token, env = _finalized_active(
        tmp_path, policy_revalidated=policy_revalidated
    )
    _tamper_allowlist_domain(
        orch, from_domain="example.org", to_domain="other.org"
    )
    stored = list(orch.machine.selections.get("recipient_policy_domains") or [])
    assert "example.org" in stored
    assert "other.org" not in stored
    _patch_discovery(monkeypatch)
    with pytest.raises(
        TemplateTransitionError, match="recipient policy|apply-policy"
    ):
        orch.run_preflight(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    with pytest.raises(
        TemplateTransitionError,
        match="recipient policy|apply-policy|strict preflight",
    ):
        orch.activate_identity(actor="grok-bot", reason="regate")
    with pytest.raises(
        TemplateTransitionError,
        match="recipient policy|apply-policy|preflight fingerprint",
    ):
        orch.finalize_activation(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    assert orch.snapshot().connector.enabled is False
    assert _registration_enabled(orch) is False
    assert "example.org" in (
        orch.machine.selections.get("recipient_policy_domains") or []
    )


def test_reprove_fresh_skip_does_not_refresh_credential_proof_without_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch = _policy_selected(tmp_path)
    orch.select_mail_binding(MODE_SKIPPED)
    orch.generate_config()
    assert orch.machine.selections.get("mail_binding_mode") == MODE_SKIPPED
    assert not orch.machine.selections.get("retain_existing")
    planted = "a" * 64
    orch.machine.selections["credential_proof_fingerprint"] = planted
    orch.machine.persist()
    probes_before = list(orch.transport_probes)
    _patch_discovery(monkeypatch)
    snap = orch.reprove_binding(
        environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET},
        probe=_matching_probe(_PROBE_ACCOUNT),
    )
    assert snap.state is TemplateState.CONFIGURED
    assert orch.machine.selections.get("credential_proof_fingerprint") == planted
    assert orch.transport_probes == probes_before
    assert CANARY_SECRET not in json.dumps(snap.to_dict())


_ROTATED_SL_KEY = "rotated-provider-key"
_OTHER_ACCOUNT_SL_KEY = "other-account-provider-key"


def _other_account_discovery() -> dict[str, object]:
    """Discovery for a different SimpleLogin account than the stored binding."""
    return {
        "version": 1,
        "provider": "simplelogin",
        "capabilities": ["FORWARD_INBOUND", "REPLY_AS_ALIAS"],
        "complete": True,
        "setup_blocked": False,
        "free_text_destination": False,
        "warnings": [],
        "domains": [
            {"domain": "aliases.example", "usable": True, "unavailable_reason": None},
        ],
        "aliases": [
            {
                "address": "other@aliases.example",
                "enabled": True,
                "destination_addresses": ["other-owner@example.net"],
            }
        ],
        "destinations": [
            {
                "address": "other-owner@example.net",
                "usable": True,
                "bound_aliases": ["other@aliases.example"],
                "unavailable_reason": None,
            }
        ],
    }


def test_preflight_rejects_rotated_gmail_token_until_reprove(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token, env = _finalized_active(tmp_path, policy_revalidated=False)
    before = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert before
    _rotate_gmail_token(token, refresh_token="rotated-refresh-token")
    token.chmod(0o600)
    with pytest.raises(TemplateTransitionError, match="reprove-binding"):
        orch.finalize_activation(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    assert orch.machine.selections.get("credential_proof_fingerprint") == before
    with pytest.raises(
        TemplateTransitionError,
        match="credentials changed; run reprove-binding before preflight",
    ):
        orch.run_preflight(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    assert orch.machine.selections.get("credential_proof_fingerprint") == before
    _patch_discovery(monkeypatch)
    snap = orch.reprove_binding(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    assert snap.connector.enabled is False
    after = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert after
    assert after != before
    pf = orch.run_preflight(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    assert pf.health is not None and pf.health.ok and pf.health.valid
    orch.activate_identity(actor="grok-bot", reason="regate")
    final = orch.finalize_activation(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    assert final.state is TemplateState.ACTIVE
    assert final.connector.enabled is True
    assert orch.machine.selections.get("credential_proof_fingerprint") == after
    blob = json.dumps(final.to_dict())
    assert CANARY_SECRET not in blob
    assert "refresh_token" not in blob


def test_preflight_rejects_rotated_simplelogin_key_until_reprove(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _finalized_active(tmp_path, policy_revalidated=False)
    before = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert before
    rotated = {**env, "SIMPLELOGIN_API_KEY": _ROTATED_SL_KEY}
    with pytest.raises(TemplateTransitionError, match="reprove-binding"):
        orch.finalize_activation(
            environ=rotated, probe=_matching_probe(_PROBE_ACCOUNT)
        )
    assert orch.machine.selections.get("credential_proof_fingerprint") == before
    with pytest.raises(
        TemplateTransitionError,
        match="credentials changed; run reprove-binding before preflight",
    ):
        orch.run_preflight(environ=rotated, probe=_matching_probe(_PROBE_ACCOUNT))
    assert orch.machine.selections.get("credential_proof_fingerprint") == before
    _patch_discovery(monkeypatch)
    snap = orch.reprove_binding(
        environ=rotated, probe=_matching_probe(_PROBE_ACCOUNT)
    )
    assert snap.connector.enabled is False
    after = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert after
    assert after != before
    pf = orch.run_preflight(environ=rotated, probe=_matching_probe(_PROBE_ACCOUNT))
    assert pf.health is not None and pf.health.ok and pf.health.valid
    orch.activate_identity(actor="grok-bot", reason="regate")
    final = orch.finalize_activation(
        environ=rotated, probe=_matching_probe(_PROBE_ACCOUNT)
    )
    assert final.state is TemplateState.ACTIVE
    assert final.connector.enabled is True
    assert orch.machine.selections.get("credential_proof_fingerprint") == after
    blob = json.dumps(final.to_dict())
    assert _ROTATED_SL_KEY not in blob
    assert CANARY_SECRET not in blob


def test_reprove_rejects_simplelogin_key_for_a_different_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _finalized_active(tmp_path, policy_revalidated=False)
    before = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert before
    rotated = {**env, "SIMPLELOGIN_API_KEY": _OTHER_ACCOUNT_SL_KEY}
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: _other_account_discovery(),
    )
    audit_before = list(orch.machine.selections.get("setup_audit") or [])
    with pytest.raises(
        TemplateTransitionError,
        match="not in complete discovery|full reconfigure",
    ):
        orch.reprove_binding(environ=rotated, probe=_matching_probe(_PROBE_ACCOUNT))
    assert orch.machine.selections.get("credential_proof_fingerprint") == before
    assert list(orch.machine.selections.get("setup_audit") or []) == audit_before
    with pytest.raises(
        TemplateTransitionError,
        match="credentials changed; run reprove-binding before preflight",
    ):
        orch.run_preflight(environ=rotated, probe=_matching_probe(_PROBE_ACCOUNT))
    assert orch.machine.selections.get("credential_proof_fingerprint") == before
    assert orch.machine.final_verification is True


def test_first_onboarding_reaches_active_without_reprove(tmp_path: Path) -> None:
    """A new workspace records its credential baseline on the passing preflight.

    No reprove-binding call is required, and finalize does not treat the new
    baseline as a credential change.
    """
    from aliaster.template.mail_binding import MODE_MATCH
    from tests.test_template_slice5a import _gmail_token

    token = _gmail_token(tmp_path / "gmail-token.json")
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe(_PROBE_ACCOUNT)
    orch.select_mail_binding(
        MODE_MATCH,
        environ={"GMAIL_OAUTH_TOKEN_PATH": str(token)},
        vault_revision="gmail-rev",
    )
    generated = orch.generate_config()
    assert generated.state is TemplateState.CONFIGURED
    assert not orch.machine.selections.get("credential_proof_fingerprint")
    env = _gate_env(token)
    pf = orch.run_preflight(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    assert pf.state is TemplateState.PREFLIGHT_PASSED
    proof = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert proof
    assert not any(
        isinstance(item, dict) and item.get("event") == "binding_reproved"
        for item in (orch.machine.selections.get("setup_audit") or [])
    )
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    final = orch.finalize_activation(
        environ=env, probe=_matching_probe(_PROBE_ACCOUNT)
    )
    assert final.state is TemplateState.ACTIVE
    assert final.connector.enabled is True
    assert orch.machine.final_verification is True
    assert orch.machine.selections.get("credential_proof_fingerprint") == proof
    blob = json.dumps(final.to_dict())
    assert CANARY_SECRET not in blob
    assert "refresh_token" not in blob


def test_fresh_skip_preflight_without_proof_is_not_rejected(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch.select_mail_binding(MODE_SKIPPED)
    orch.generate_config()
    assert not orch.machine.selections.get("credential_proof_fingerprint")
    pf = orch.run_preflight(environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET})
    assert pf.state is TemplateState.CONFIGURED
    assert pf.health is not None and pf.health.ok is False
    assert not orch.machine.selections.get("credential_proof_fingerprint")
    assert CANARY_SECRET not in json.dumps(pf.to_dict())


def test_verify_rejects_missing_activation_audit(tmp_path: Path) -> None:
    orch, _token, _env = _finalized_active(tmp_path, policy_revalidated=False)
    mapping = load_identities(orch.workspace / "identities.yaml")
    store = CaseStore(orch.workspace / "cases.db")
    try:
        mapping.ensure_overlay(store)
        with pytest.raises(
            TemplateTransitionError, match="audited CREATED→ACTIVE"
        ):
            verify_persisted_active(
                yaml_path=orch.workspace / "identities.yaml",
                store=store,
                actor="not-the-actor",
                config_fingerprint=orch.current_fingerprint(),
                vault_fingerprint_value=vault_fingerprint(orch.machine.vault_bindings),
                activation_config_fingerprint=orch.current_fingerprint(),
            )
    finally:
        store.close()
