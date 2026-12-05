"""PR-05: offline identities do not close the workspace gate.

One audited COMPROMISED/DISABLED/ROTATED/RETIRED identity leaves the other
identities usable. Every identity offline, or a lifecycle row with no
matching audit, closes the gate. CREATED still closes it.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from unittest.mock import patch

import pytest
import yaml
from typer.testing import CliRunner

from aliaster.cases import CaseStore
from aliaster.doctor import PROFILE_GROKBOT, run_doctor
from aliaster.exceptions import IdentityUnusableError
from aliaster.gmail import FakeGmailClient
from aliaster.identities import load_identities
from aliaster.lifecycle import (
    STATE_ACTIVE,
    STATE_COMPROMISED,
    STATE_CREATED,
    STATE_DISABLED,
    STATE_RETIRED,
    STATE_ROTATED,
)
from aliaster.mcp import MailMcpServer
from aliaster.registry import IdentityRegistry, default_identity_id
from aliaster.slctl.cli import app
from aliaster.template import TemplateOrchestrator, TemplateState, TemplateTransitionError
from aliaster.template.machine import TemplateMachine
from aliaster.template.activation import (
    EVENT_ACTIVATION_REBOUND,
    EVENT_LIFECYCLE_TRANSITION,
    format_activation_reason,
    vault_fingerprint,
    verify_persisted_active,
)
from aliaster.template.connector import TEMPLATE_WORKSPACE_ENV
from tests.helpers import StubAliasProvider
from tests.test_alias_provider import RecordingSession
from tests.test_template_regate import (
    _EXTRA_ALIAS,
    _EXTRA_IDENTITY,
    _PROBE_ACCOUNT,
    _documented_regate,
    _finalized_active,
    _verify_active,
)
from tests.test_template_slice2 import CANARY_SECRET
from tests.test_template_slice4b import _matching_probe

_RUNNER = CliRunner()


def _two_active(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[TemplateOrchestrator, Path, dict[str, str]]:
    orch, token, env = _finalized_active(tmp_path)
    orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    _documented_regate(orch, env, monkeypatch, reprove=True)
    assert set(_verify_active(orch)) == {"shopping", _EXTRA_IDENTITY}
    return orch, token, env


def _arm_mcp(
    orch: TemplateOrchestrator,
    monkeypatch: pytest.MonkeyPatch,
    env: dict[str, str],
) -> None:
    for key, value in {
        **env,
        "ALIASTER_CONFIG": str(orch.workspace / "identities.yaml"),
        "ALIASTER_CASES": str(orch.workspace / "cases.db"),
        TEMPLATE_WORKSPACE_ENV: str(orch.workspace),
    }.items():
        monkeypatch.setenv(key, value)


def _start() -> MailMcpServer:
    return MailMcpServer.from_env(gmail_client=FakeGmailClient())


def _transition(orch: TemplateOrchestrator, name: str, target: str, *, reason: str) -> None:
    mapping = load_identities(orch.workspace / "identities.yaml")
    store = CaseStore(orch.workspace / "cases.db")
    try:
        mapping.ensure_overlay(store)
        record = mapping.registry.resolve(name, require_usable=False)
        mapping.registry.transition(
            record.identity_id,
            target,
            agent="ops",
            reason=reason,
            store=store,
            alias_provider=StubAliasProvider(),
        )
    finally:
        store.close()


def _retire(orch: TemplateOrchestrator, name: str) -> None:
    _transition(orch, name, STATE_DISABLED, reason="disable before retire")
    _transition(orch, name, STATE_ROTATED, reason="rotate before retire")
    _transition(orch, name, STATE_RETIRED, reason="retire")


def _doctor(orch: TemplateOrchestrator, env: dict[str, str]):
    return run_doctor(
        config_path=orch.workspace / "identities.yaml",
        dotenv_path=orch.workspace / ".env",
        profile=PROFILE_GROKBOT,
        target_state="ACTIVE",
        probe=_matching_probe(_PROBE_ACCOUNT),
        workspace=orch.workspace,
        selections=orch.machine.selections,
        vault_revisions=orch.machine.vault_bindings,
        pin_ref=orch.machine.pin.ref if orch.machine.pin is not None else None,
        environ=env,
    )


def _audit_blob(orch: TemplateOrchestrator) -> str:
    return json.dumps(orch.machine.selections.get("setup_audit") or [])


class _ContextSession(RecordingSession):
    def __enter__(self) -> _ContextSession:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


@contextmanager
def _boom_runtime() -> Iterator[object]:
    raise AssertionError("alias session must not open")
    yield  # pragma: no cover


@pytest.mark.parametrize(
    "target",
    [STATE_COMPROMISED, STATE_DISABLED, STATE_ROTATED, STATE_RETIRED],
)
def test_audited_offline_identity_keeps_the_other_identity_active(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    orch, _token, _env = _two_active(tmp_path, monkeypatch)
    if target == STATE_RETIRED:
        _retire(orch, _EXTRA_IDENTITY)
    elif target == STATE_ROTATED:
        _transition(orch, _EXTRA_IDENTITY, STATE_DISABLED, reason="disable before rotate")
        _transition(orch, _EXTRA_IDENTITY, STATE_ROTATED, reason="rotate")
    else:
        _transition(orch, _EXTRA_IDENTITY, target, reason="incident")
    names = _verify_active(orch)
    assert names == ("shopping",)
    loaded = load_identities(orch.workspace / "identities.yaml")
    store = CaseStore(orch.workspace / "cases.db")
    try:
        loaded.ensure_overlay(store)
        with pytest.raises(IdentityUnusableError) as exc:
            loaded.registry.resolve(_EXTRA_IDENTITY, require_usable=True)
        assert exc.value.code == "identity_unusable"
        assert loaded.registry.resolve("shopping", require_usable=True).state == STATE_ACTIVE
    finally:
        store.close()


def test_disabling_one_identity_keeps_mcp_open_and_send_is_unusable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token, env = _two_active(tmp_path, monkeypatch)
    _arm_mcp(orch, monkeypatch, env)
    client = FakeGmailClient()
    with MailMcpServer.from_env(gmail_client=client) as server:
        names = tuple(item["name"] for item in server.list_tools())
        assert "mail.send_mail" in names
        assert "mail.search_mail" in names
        _transition(orch, _EXTRA_IDENTITY, STATE_DISABLED, reason="operator disable")
        search = server.call_tool(
            "mail.search_mail", {"query": "", "identity": "shopping"}
        )
        assert search.is_error is False
        sent = server.call_tool(
            "mail.send_mail",
            {
                "identity": _EXTRA_IDENTITY,
                "recipient": "person@example.org",
                "subject": "hello",
                "body": "hello",
                "request_id": "req-disabled-identity",
            },
        )
        assert sent.is_error is True
        assert sent.payload.get("error") == "identity_unusable"
        blob = json.dumps(sent.payload)
        assert CANARY_SECRET not in blob
        assert "@" not in blob
        assert client.messages == {}
        assert server.call_tool(
            "mail.search_mail", {"query": "", "identity": "shopping"}
        ).is_error is False


def test_all_offline_identities_close_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _two_active(tmp_path, monkeypatch)
    _arm_mcp(orch, monkeypatch, env)
    with _start() as server:
        _transition(orch, "shopping", STATE_DISABLED, reason="disable shopping")
        _transition(orch, _EXTRA_IDENTITY, STATE_COMPROMISED, reason="compromise personal")
        with patch.object(server, "_invoke") as dispatch:
            assert server.list_tools() == []
            response = server.call_tool("mail.search_mail", {"query": ""})
            assert response.is_error is True
            assert "gate is closed" in json.dumps(response.payload)
            dispatch.assert_not_called()
    with pytest.raises(TemplateTransitionError, match="no ACTIVE Identity"):
        _verify_active(orch)


def test_unaudited_database_edit_closes_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, _env = _two_active(tmp_path, monkeypatch)
    loaded = load_identities(orch.workspace / "identities.yaml")
    store = CaseStore(orch.workspace / "cases.db")
    try:
        loaded.ensure_overlay(store)
        record = loaded.registry.resolve(_EXTRA_IDENTITY)
        store.upsert_identity_state(
            record.identity_id, state=STATE_DISABLED, version=record.version + 1
        )
    finally:
        store.close()
    with pytest.raises(TemplateTransitionError, match="offline Identity has no lifecycle audit"):
        _verify_active(orch)


def test_created_overlay_still_closes_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, _env = _two_active(tmp_path, monkeypatch)
    loaded = load_identities(orch.workspace / "identities.yaml")
    store = CaseStore(orch.workspace / "cases.db")
    try:
        loaded.ensure_overlay(store)
        record = loaded.registry.resolve(_EXTRA_IDENTITY)
        store.upsert_identity_state(
            record.identity_id, state=STATE_CREATED, version=record.version + 1
        )
    finally:
        store.close()
    with pytest.raises(TemplateTransitionError, match="CREATED Identities are not Agent-usable"):
        _verify_active(orch)


def test_doctor_active_precheck_matches_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _two_active(tmp_path, monkeypatch)
    _transition(orch, _EXTRA_IDENTITY, STATE_DISABLED, reason="operator disable")
    audited = _doctor(orch, env)
    assert audited.ok, [item.detail for item in audited.checks if item.status == "error"]
    loaded = load_identities(orch.workspace / "identities.yaml")
    store = CaseStore(orch.workspace / "cases.db")
    try:
        loaded.ensure_overlay(store)
        shopping = loaded.registry.resolve("shopping")
        store.upsert_identity_state(
            shopping.identity_id, state=STATE_DISABLED, version=shopping.version + 1
        )
    finally:
        store.close()
    blocked = _doctor(orch, env)
    assert blocked.ok is False
    details = " ".join(item.detail for item in blocked.checks)
    assert "offline Identity has no lifecycle audit" in details
    assert "final verification found no ACTIVE Identity" in details


def test_retire_then_remove_then_regate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _two_active(tmp_path, monkeypatch)
    _retire(orch, _EXTRA_IDENTITY)
    removed = orch.remove_identity(
        name=_EXTRA_IDENTITY, actor="ops", reason="retired alias left the workspace"
    )
    assert removed.connector.enabled is False
    assert orch.machine.final_verification is False
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    assert _EXTRA_IDENTITY not in doc["identities"]
    assert _EXTRA_ALIAS not in _audit_blob(orch)
    assert CANARY_SECRET not in _audit_blob(orch)
    events = [
        item
        for item in orch.machine.selections.get("setup_audit") or []
        if isinstance(item, dict) and item.get("event") == "identity_removed"
    ]
    assert events[-1]["identity"] == _EXTRA_IDENTITY
    assert "alias" not in events[-1]
    store = CaseStore(orch.workspace / "cases.db")
    try:
        assert store.get_identity_state(default_identity_id(_EXTRA_IDENTITY)) is not None
    finally:
        store.close()
    _documented_regate(orch, env, monkeypatch, reprove=True)
    assert _verify_active(orch) == ("shopping",)
    with pytest.raises(TemplateTransitionError, match="cannot be reused"):
        orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)


def test_remove_last_identity_and_active_identity_are_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, _env = _finalized_active(tmp_path, policy_revalidated=False)
    with pytest.raises(TemplateTransitionError, match="cannot remove the last Identity"):
        orch.remove_identity(name="shopping", actor="ops", reason="no")
    orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    with pytest.raises(TemplateTransitionError, match="transition it first"):
        orch.remove_identity(name="shopping", actor="ops", reason="still active")
    assert orch.machine.selections.get("identity_name") == "shopping"


def test_unactivated_add_can_be_removed_and_the_name_reused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, _env = _finalized_active(tmp_path, policy_revalidated=False)
    orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    orch.remove_identity(
        name=_EXTRA_IDENTITY, actor="ops", reason="mistaken add-identity"
    )
    store = CaseStore(orch.workspace / "cases.db")
    try:
        assert store.get_identity_state(default_identity_id(_EXTRA_IDENTITY)) is None
    finally:
        store.close()
    again = orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    names = [
        str(item.get("name") or "")
        for item in again.to_dict().get("mail_binding") or []
        if isinstance(item, dict)
    ]
    selected = [
        str(item.get("name") or "")
        for item in orch.machine.selections.get("identities") or []
        if isinstance(item, dict)
    ]
    assert _EXTRA_IDENTITY in selected
    del names


def test_remove_primary_promotes_the_next_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _two_active(tmp_path, monkeypatch)
    _retire(orch, "shopping")
    orch.remove_identity(name="shopping", actor="ops", reason="primary retired")
    assert orch.machine.selections.get("identity_name") == _EXTRA_IDENTITY
    assert orch.machine.selections.get("alias") == _EXTRA_ALIAS
    assert orch.machine.selections.get("domain") == "aliases.example"
    removed_events = [
        item
        for item in orch.machine.selections.get("setup_audit") or []
        if isinstance(item, dict) and item.get("event") == "identity_removed"
    ]
    removed_blob = json.dumps(removed_events)
    assert "shop@aliases.example" not in removed_blob
    assert CANARY_SECRET not in removed_blob
    assert "alias" not in removed_events[-1]
    _documented_regate(orch, env, monkeypatch, reprove=True)
    assert _verify_active(orch) == (_EXTRA_IDENTITY,)


def test_restore_is_unusable_until_regate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _two_active(tmp_path, monkeypatch)
    _transition(orch, _EXTRA_IDENTITY, STATE_COMPROMISED, reason="possible leak")
    unused = RecordingSession()
    with pytest.raises(TemplateTransitionError, match="confirm the alias is safe first"):
        orch.restore_identity(
            name=_EXTRA_IDENTITY,
            actor="ops",
            reason="  ",
            session=unused,
        )
    assert unused.calls == []
    assert orch.machine.final_verification is True
    session = RecordingSession()
    calls_before = list(orch.provider_api_calls)
    restored = orch.restore_identity(
        name=_EXTRA_IDENTITY,
        actor="ops",
        reason="alias checked",
        session=session,
    )
    assert restored.connector.enabled is False
    assert orch.machine.final_verification is False
    assert "Confirm the alias is safe" in orch.restore_notice
    assert "@" not in orch.restore_notice
    assert orch.provider_api_calls == calls_before
    assert session.calls
    assert session.calls[-1][2] is True
    loaded = load_identities(orch.workspace / "identities.yaml")
    store = CaseStore(orch.workspace / "cases.db")
    try:
        loaded.ensure_overlay(store)
        assert loaded.registry.resolve(_EXTRA_IDENTITY).state == STATE_ACTIVE
    finally:
        store.close()
    with pytest.raises(TemplateTransitionError, match="current config fingerprint"):
        _verify_active(orch)
    _arm_mcp(orch, monkeypatch, env)
    with pytest.raises(Exception, match="gate is closed"):
        _start()
    _documented_regate(orch, env, monkeypatch, reprove=True)
    assert set(_verify_active(orch)) == {"shopping", _EXTRA_IDENTITY}


def test_rebind_writes_activation_rebound_and_old_events_still_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _finalized_active(tmp_path, policy_revalidated=False)
    orch.add_identity(name=_EXTRA_IDENTITY, public_alias=_EXTRA_ALIAS)
    orch.run_preflight(environ=env, probe=_matching_probe(_PROBE_ACCOUNT))
    shopping_id = default_identity_id("shopping")
    store = CaseStore(orch.workspace / "cases.db")
    try:
        before = [
            event
            for event in store.list_identity_events(shopping_id)
            if event.event_type == EVENT_LIFECYCLE_TRANSITION
            and event.from_state == STATE_CREATED
            and event.to_state == STATE_ACTIVE
        ]
    finally:
        store.close()
    orch.activate_identity(actor="grok-bot", reason="regate")
    store = CaseStore(orch.workspace / "cases.db")
    try:
        events = store.list_identity_events(shopping_id)
        created = [
            event
            for event in events
            if event.event_type == EVENT_LIFECYCLE_TRANSITION
            and event.from_state == STATE_CREATED
            and event.to_state == STATE_ACTIVE
        ]
        rebound = [event for event in events if event.event_type == EVENT_ACTIVATION_REBOUND]
        assert len(created) == len(before) == 1
        assert len(rebound) == 1
        assert rebound[0].from_state == STATE_ACTIVE
        assert rebound[0].to_state == STATE_ACTIVE
        assert "config_fingerprint=" in (rebound[0].reason or "")
        store._conn.execute(
            "DELETE FROM identity_events WHERE identity_id = ? AND event_type = ?",
            (shopping_id, EVENT_ACTIVATION_REBOUND),
        )
        store._conn.commit()
        audit = orch.machine.activation_audit
        reason = format_activation_reason(
            "legacy activation",
            config_fingerprint=str(audit.get("config_fingerprint") or ""),
            vault_fingerprint_value=str(
                audit.get("vault_fingerprint") or vault_fingerprint(orch.machine.vault_bindings)
            ),
        )
        store.record_identity_event(
            shopping_id,
            event_type=EVENT_LIFECYCLE_TRANSITION,
            agent="grok-bot",
            from_state=STATE_CREATED,
            to_state=STATE_ACTIVE,
            reason=reason,
            affected_bindings={"alias": "shopping"},
        )
        legacy_id = store.list_identity_events(shopping_id)[-1].event_id
    finally:
        store.close()
    names = _verify_active(orch)
    assert "shopping" in names
    assert _EXTRA_IDENTITY in names
    store = CaseStore(orch.workspace / "cases.db")
    try:
        store._conn.execute(
            "DELETE FROM identity_events WHERE event_id = ?",
            (legacy_id,),
        )
        store._conn.commit()
    finally:
        store.close()
    with pytest.raises(TemplateTransitionError, match="current config fingerprint"):
        _verify_active(orch)


def test_template_transition_refuses_active_provision_and_new_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _two_active(tmp_path, monkeypatch)
    monkeypatch.setenv("ALIASTER_CONFIG", str(orch.workspace / "identities.yaml"))
    monkeypatch.delenv("ALIASTER_CASES", raising=False)

    def _forbidden(*_args: object, **_kwargs: object):
        raise AssertionError("provider session must not open")

    monkeypatch.setattr("aliaster.slctl.cli.alias_runtime", _forbidden)
    active = _RUNNER.invoke(
        app,
        [
            "identity", "transition", _EXTRA_IDENTITY, "ACTIVE",
            "--agent", "ops", "--reason", "bring it back",
        ],
    )
    assert active.exit_code != 0
    assert "restore-identity" in active.output
    provision = _RUNNER.invoke(
        app,
        ["identity", "provision", "example.com", "--agent", "ops", "--reason", "new"],
    )
    assert provision.exit_code != 0
    assert "add-identity" in provision.output
    rotated = _RUNNER.invoke(
        app,
        [
            "identity", "transition", _EXTRA_IDENTITY, "ROTATED",
            "--new-identity", "--new-name", "other", "--new-alias", "other@aliases.example",
            "--agent", "ops", "--reason", "rotate",
        ],
    )
    assert rotated.exit_code != 0
    assert "--new-identity" in rotated.output


def test_template_transition_writes_workspace_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _two_active(tmp_path, monkeypatch)
    monkeypatch.setenv("ALIASTER_CONFIG", str(orch.workspace / "identities.yaml"))
    monkeypatch.delenv("ALIASTER_CASES", raising=False)
    seen: list[tuple[object, ...]] = []

    @contextmanager
    def _runtime(_driver: str) -> Iterator[object]:
        class _Session:
            def toggle_alias(self, identifier: str, *, enabled: bool | None = None):
                seen.append((identifier, enabled))
                return {"enabled": enabled}

        yield _Session()

    monkeypatch.setattr("aliaster.slctl.cli.alias_runtime", _runtime)
    result = _RUNNER.invoke(
        app,
        [
            "identity", "transition", _EXTRA_IDENTITY, "COMPROMISED",
            "--agent", "ops", "--reason", "leak", "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["to_state"] == "COMPROMISED"
    assert payload["identity"] == _EXTRA_IDENTITY
    assert "@" not in result.stdout
    assert seen and seen[0][1] is False
    store = CaseStore(orch.workspace / "cases.db")
    try:
        events = store.list_identity_events(default_identity_id(_EXTRA_IDENTITY))
        assert events[-1].to_state == "COMPROMISED"
        assert events[-1].event_type == "lifecycle_transition"
    finally:
        store.close()
    assert _verify_active(orch) == ("shopping",)


def test_template_remove_and_restore_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, _env = _two_active(tmp_path, monkeypatch)

    def _factory(workspace: str, pin=None) -> TemplateOrchestrator:
        del workspace, pin
        return orch

    def _refuse_session(driver: str) -> _ContextSession:
        raise AssertionError(f"alias session must not open ({driver})")

    monkeypatch.setattr("aliaster.alias_provider.open_alias_session", _refuse_session)
    with patch("aliaster.slctl.cli._template_orchestrator", side_effect=_factory):
        active = _RUNNER.invoke(
            app,
            [
                "template", "remove-identity", _EXTRA_IDENTITY,
                "--workspace", str(orch.workspace),
                "--actor", "ops", "--reason", "still active",
            ],
        )
        assert active.exit_code != 0
        assert "transition it first" in active.output
        _transition(orch, _EXTRA_IDENTITY, STATE_COMPROMISED, reason="possible leak")
        empty = _RUNNER.invoke(
            app,
            [
                "template", "restore-identity", _EXTRA_IDENTITY,
                "--workspace", str(orch.workspace),
                "--actor", "ops", "--reason", "   ",
            ],
        )
        assert empty.exit_code != 0
        assert "confirm the alias is safe first" in empty.output
        assert empty.exception is None or not isinstance(empty.exception, AssertionError)

    sessions: list[_ContextSession] = []

    def _open_session(driver: str) -> _ContextSession:
        assert driver == "simplelogin"
        session = _ContextSession()
        sessions.append(session)
        return session

    monkeypatch.setattr("aliaster.alias_provider.open_alias_session", _open_session)
    with patch("aliaster.slctl.cli._template_orchestrator", side_effect=_factory):
        restored = _RUNNER.invoke(
            app,
            [
                "template", "restore-identity", _EXTRA_IDENTITY,
                "--workspace", str(orch.workspace),
                "--actor", "ops", "--reason", "checked",
            ],
        )
        assert restored.exit_code == 0, restored.output
        assert "Confirm the alias is safe" in restored.output
        assert "@" not in restored.output
        assert orch.restore_notice.startswith("Confirm the alias is safe")
        assert "notice" not in orch.snapshot().to_dict()
        assert orch.machine.final_verification is False
        assert sessions and sessions[-1].calls[-1][0] == "toggle_alias"
        assert sessions[-1].calls[-1][2] is True

        _transition(orch, _EXTRA_IDENTITY, STATE_COMPROMISED, reason="check json notice")
        as_json = _RUNNER.invoke(
            app,
            [
                "template", "restore-identity", _EXTRA_IDENTITY,
                "--workspace", str(orch.workspace),
                "--actor", "ops", "--reason", "checked again",
                "--json",
            ],
        )
        assert as_json.exit_code == 0, as_json.output
        payload = json.loads(as_json.stdout)
        assert payload["notice"] == orch.restore_notice
        assert "@" not in payload["notice"]
        assert "notice" not in orch.snapshot().to_dict()

        _transition(orch, _EXTRA_IDENTITY, STATE_DISABLED, reason="operator disable")
        quiet = _RUNNER.invoke(
            app,
            [
                "template", "restore-identity", _EXTRA_IDENTITY,
                "--workspace", str(orch.workspace),
                "--actor", "ops", "--reason", "bring back disabled",
            ],
        )
        assert quiet.exit_code == 0, quiet.output
        assert "Confirm the alias is safe" not in quiet.output
        assert orch.restore_notice == ""
        assert "@" not in quiet.output

        _transition(orch, _EXTRA_IDENTITY, STATE_DISABLED, reason="disable before remove")
        removed = _RUNNER.invoke(
            app,
            [
                "template", "remove-identity", _EXTRA_IDENTITY,
                "--workspace", str(orch.workspace),
                "--actor", "ops", "--reason", "leave the workspace",
            ],
        )
        assert removed.exit_code == 0, removed.output
        assert "@" not in removed.output
        assert orch.machine.final_verification is False
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    assert _EXTRA_IDENTITY not in doc["identities"]


def _lifecycle_state(orch: TemplateOrchestrator, name: str) -> str:
    loaded = load_identities(orch.workspace / "identities.yaml")
    store = CaseStore(orch.workspace / "cases.db")
    try:
        loaded.ensure_overlay(store)
        return loaded.registry.resolve(name, require_usable=False).state
    finally:
        store.close()


def _registration_enabled(orch: TemplateOrchestrator) -> bool:
    path = orch.workspace / ".aliaster" / "mcp-registration.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    return bool(payload.get("enabled"))


def test_restore_commit_rejects_concurrent_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _two_active(tmp_path, monkeypatch)
    _transition(orch, _EXTRA_IDENTITY, STATE_COMPROMISED, reason="possible leak")
    _arm_mcp(orch, monkeypatch, env)
    client = FakeGmailClient()
    seen: dict[str, object] = {}
    original = IdentityRegistry.transition

    def _wrapped(self, identity_id: str, target: str, **kwargs: object):
        updated = original(self, identity_id, target, **kwargs)
        if str(target).strip().upper() == STATE_ACTIVE:
            seen["response"] = server.call_tool(
                "mail.search_mail", {"query": "", "identity": "shopping"}
            )
            seen["tools"] = server.list_tools()
        return updated

    with MailMcpServer.from_env(gmail_client=client) as server:
        assert server.list_tools()
        monkeypatch.setattr(IdentityRegistry, "transition", _wrapped)
        orch.restore_identity(
            name=_EXTRA_IDENTITY,
            actor="ops",
            reason="alias checked",
            session=RecordingSession(),
        )
    response = seen["response"]
    assert response.is_error is True
    blob = json.dumps(response.payload)
    assert "gate is closed" in blob
    assert "@" not in blob
    assert CANARY_SECRET not in blob
    assert seen["tools"] == []
    assert client.messages == {}


def test_restore_interruption_after_commit_keeps_the_gate_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _two_active(tmp_path, monkeypatch)
    _transition(orch, _EXTRA_IDENTITY, STATE_COMPROMISED, reason="possible leak")
    original = IdentityRegistry.transition

    def _die(self, identity_id: str, target: str, **kwargs: object):
        updated = original(self, identity_id, target, **kwargs)
        if str(target).strip().upper() == STATE_ACTIVE:
            raise SystemExit("interrupted after lifecycle commit")
        return updated

    monkeypatch.setattr(IdentityRegistry, "transition", _die)
    with pytest.raises(SystemExit):
        orch.restore_identity(
            name=_EXTRA_IDENTITY,
            actor="ops",
            reason="alias checked",
            session=RecordingSession(),
        )
    reloaded = TemplateMachine.load(orch.workspace)
    assert reloaded.final_verification is False
    assert _registration_enabled(orch) is False
    assert _lifecycle_state(orch, _EXTRA_IDENTITY) == STATE_ACTIVE
    with pytest.raises(TemplateTransitionError, match="current config fingerprint"):
        _verify_active(orch)
    _arm_mcp(orch, monkeypatch, env)
    with pytest.raises(Exception, match="gate is closed"):
        _start()


def test_restore_registration_read_failure_closes_the_gate_without_activating(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _two_active(tmp_path, monkeypatch)
    _transition(orch, _EXTRA_IDENTITY, STATE_COMPROMISED, reason="possible leak")
    session = RecordingSession()

    def _unreadable(self: TemplateOrchestrator):
        raise OSError("registration unreadable")

    monkeypatch.setattr(TemplateOrchestrator, "_registration_bytes", _unreadable)
    with pytest.raises(TemplateTransitionError, match="could not read MCP registration"):
        orch.restore_identity(
            name=_EXTRA_IDENTITY,
            actor="ops",
            reason="alias checked",
            session=session,
        )
    assert session.calls == []
    reloaded = TemplateMachine.load(orch.workspace)
    assert reloaded.final_verification is False
    assert _registration_enabled(orch) is False
    assert _lifecycle_state(orch, _EXTRA_IDENTITY) == STATE_COMPROMISED
    _arm_mcp(orch, monkeypatch, env)
    with pytest.raises(Exception, match="gate is closed"):
        _start()


def test_restore_persist_failure_does_not_activate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _token, env = _two_active(tmp_path, monkeypatch)
    _transition(orch, _EXTRA_IDENTITY, STATE_COMPROMISED, reason="possible leak")
    session = RecordingSession()

    def _unwritable(self: TemplateMachine) -> None:
        raise OSError("state file unwritable")

    monkeypatch.setattr(TemplateMachine, "persist", _unwritable)
    with pytest.raises(TemplateTransitionError, match="could not close the workspace gate"):
        orch.restore_identity(
            name=_EXTRA_IDENTITY,
            actor="ops",
            reason="alias checked",
            session=session,
        )
    assert session.calls == []
    assert _lifecycle_state(orch, _EXTRA_IDENTITY) == STATE_COMPROMISED
    assert _registration_enabled(orch) is False
    _arm_mcp(orch, monkeypatch, env)
    with pytest.raises(Exception, match="gate is closed"):
        _start()
