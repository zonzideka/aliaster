"""Template MCP enforcement through the real production construction path."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from typer.testing import CliRunner

import aliaster.template.runtime_gate as runtime_gate
from aliaster.cases import CaseStore
from aliaster.exceptions import IdentityConfigError
from aliaster.gmail import FakeGmailClient
from aliaster.identities import load_identities
from aliaster.mcp import MailMcpServer
from aliaster.slctl.cli import app
from aliaster.template.connector import TEMPLATE_WORKSPACE_ENV
from aliaster.template.runtime_gate import (
    TemplateRuntimeGate,
    credential_fingerprint,
    credential_fingerprint_matches,
)
from aliaster.template.states import tools_for_capabilities
from tests.test_template_slice2 import CANARY_SECRET
from tests.test_template_slice5b import _preflight_passed

_READ_REPLY_TOOLS = ("mail.reply_thread", "mail.search_mail", "mail.get_thread")


def _template(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, active: bool = True):
    orch, token = _preflight_passed(tmp_path)
    source = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    orch.activate_identity(actor="grok-bot", reason="runtime-gate-test")
    if active:
        orch.finalize_activation(environ=source)
    for name, value in {
        **source,
        "ALIASTER_CONFIG": str(orch.workspace / "identities.yaml"),
        "ALIASTER_CASES": str(orch.workspace / "cases.db"),
        TEMPLATE_WORKSPACE_ENV: str(orch.workspace),
    }.items():
        monkeypatch.setenv(name, value)
    return orch, token


def _edit_json(path: Path, edit) -> None:
    payload = json.loads(path.read_text(encoding="utf-8"))
    edit(payload)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _start() -> MailMcpServer:
    # The production entry point and gate remain real. Only mailbox IO is fake.
    return MailMcpServer.from_env(gmail_client=FakeGmailClient())


def test_final_active_registration_exports_selected_principal_and_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch, _ = _template(tmp_path, monkeypatch)
    env = orch.snapshot().connector.env
    assert env["ALIASTER_AGENT"] == "grok-bot"
    assert env[TEMPLATE_WORKSPACE_ENV] == "${WORKDIR}"
    with _start() as server:
        names = tuple(item["name"] for item in server.list_tools())
        assert names == _READ_REPLY_TOOLS
        assert "mail.send_mail" not in names
        assert names == orch.snapshot().connector.enabled_tools
        assert server.call_tool("mail.search_mail", {"query": "", "identity": "shopping"}).is_error is False
        # Call-time gate still rejects an unproved tool that is not listed.
        assert server.call_tool("mail.send_mail", {"identity": "shopping", "recipient": "a@example.net"}).is_error is True


def test_identity_activation_alone_cannot_start_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _template(tmp_path, monkeypatch, active=False)
    with patch("aliaster.mcp.IdentityTransportPool.from_env") as construct:
        with pytest.raises(IdentityConfigError, match="gate is closed"):
            _start()
    construct.assert_not_called()


@pytest.mark.parametrize("mutation", [
    "disabled", "health", "state", "state_deleted", "state_corrupt", "registration_deleted",
    "config", "answers", "discovery", "pin", "credential", "credential_missing",
    "principal", "principal_registration", "vault_revision", "pending_policy",
    "cases_replaced", "cases_env", "config_env", "fake_transport", "provider_endpoint",
])
def test_running_mcp_rechecks_proofs_before_listing_or_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str,
) -> None:
    orch, token = _template(tmp_path, monkeypatch)
    workspace = orch.workspace
    state = workspace / ".aliaster" / "state.json"
    registration = workspace / ".aliaster" / "mcp-registration.json"
    with _start() as server:
        if mutation == "disabled":
            _edit_json(registration, lambda p: p.update(enabled=False))
        elif mutation == "health":
            _edit_json(state, lambda p: p["health"].update(valid=False))
        elif mutation == "state":
            _edit_json(state, lambda p: p.update(state="IDENTITY_ACTIVATED"))
        elif mutation == "state_deleted":
            state.unlink()
        elif mutation == "state_corrupt":
            state.write_text(CANARY_SECRET, encoding="utf-8")
        elif mutation == "registration_deleted":
            registration.unlink()
        elif mutation in {"config", "answers", "discovery"}:
            name = {"config": "identities.yaml", "answers": "answers.json", "discovery": ".aliaster/discovery.json"}[mutation]
            path = workspace / name
            path.write_bytes(path.read_bytes() + b"\n")
        elif mutation == "pin":
            (workspace / ".aliaster/src/PIN").write_text("commit:" + "b" * 40)
        elif mutation == "credential":
            _edit_json(token, lambda p: p.update(refresh_token="replacement-secret"))
        elif mutation == "credential_missing":
            token.unlink()
        elif mutation == "principal":
            monkeypatch.setenv("ALIASTER_AGENT", "another-agent")
        elif mutation == "principal_registration":
            _edit_json(registration, lambda p: p["env"].update(ALIASTER_AGENT="another-agent"))
        elif mutation == "vault_revision":
            _edit_json(state, lambda p: p["vault_bindings"].update(GMAIL_OAUTH_TOKEN_PATH="new-revision"))
        elif mutation == "pending_policy":
            (workspace / ".aliaster/policy-edit.pending").touch()
        elif mutation == "cases_replaced":
            (workspace / "cases.db").rename(workspace / "old-cases.db")
            with CaseStore(workspace / "cases.db"):
                pass
        elif mutation == "cases_env":
            monkeypatch.setenv("ALIASTER_CASES", str(workspace / "different.db"))
        elif mutation == "config_env":
            monkeypatch.setenv("ALIASTER_CONFIG", str(workspace / "different.yaml"))
        elif mutation == "fake_transport":
            monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")
        elif mutation == "provider_endpoint":
            monkeypatch.setenv("SIMPLELOGIN_BASE_URL", "https://different.example")
        with patch.object(server, "_invoke") as dispatch:
            assert server.list_tools() == []
            response = server.call_tool("mail.search_mail", {"query": ""})
            assert response.is_error
            assert CANARY_SECRET not in json.dumps(response.to_mcp())
            dispatch.assert_not_called()
        rpc = server.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert rpc["result"]["tools"] == []


def test_restart_with_rotated_seed_and_unchanged_revision_is_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, token = _template(tmp_path, monkeypatch)
    _edit_json(token, lambda p: p.update(refresh_token="replacement-secret"))
    with pytest.raises(
        IdentityConfigError, match="credentials changed.*reprove-binding"
    ):
        _start()


@pytest.mark.parametrize("new_principal", ["grok-bot", "new-agent"])
def test_policy_revalidation_refreshes_same_principal_but_requires_restart_for_new_principal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, new_principal: str,
) -> None:
    orch, _ = _template(tmp_path, monkeypatch)
    with _start() as server:
        orch.edit_policy(
            mode="deny-new-send", daily_quota=3, principal=new_principal,
        )
        assert orch.snapshot().connector.enabled
        monkeypatch.setenv("ALIASTER_AGENT", new_principal)
        if new_principal == "grok-bot":
            assert tuple(item["name"] for item in server.list_tools()) == _READ_REPLY_TOOLS
            assert not server.call_tool("mail.search_mail", {"query": ""}).is_error
        else:
            with patch.object(server, "_invoke") as dispatch:
                assert server.list_tools() == []
                assert server.call_tool("mail.search_mail", {"query": ""}).is_error
                dispatch.assert_not_called()
        with _start() as restarted:
            assert tuple(item["name"] for item in restarted.list_tools()) == _READ_REPLY_TOOLS
            assert restarted._agent == new_principal
            assert restarted._mapping.policy.grants_for(new_principal) == frozenset({"READ", "REPLY"})
            assert restarted.call_tool("mail.search_mail", {"query": "", "identity": "shopping"}).is_error is False


def test_missing_state_is_detected_without_explicit_template_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch, _ = _template(tmp_path, monkeypatch)
    monkeypatch.delenv(TEMPLATE_WORKSPACE_ENV)
    (orch.workspace / ".aliaster/state.json").unlink()
    with pytest.raises(IdentityConfigError, match="gate is closed"):
        _start()


def test_case_lifecycle_revocation_is_seen_by_existing_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch, _ = _template(tmp_path, monkeypatch)
    with _start() as server:
        record = server._mapping.registry.records()[0]
        with CaseStore(orch.workspace / "cases.db") as store:
            store.upsert_identity_state(
                record.identity_id, state="DISABLED", version=record.version + 1,
            )
        with patch.object(server, "_invoke") as dispatch:
            assert server.list_tools() == []
            assert server.call_tool("mail.search_mail", {"query": ""}).is_error
            dispatch.assert_not_called()


def test_credential_digest_ignores_derived_cache_and_never_returns_secrets(
    tmp_path: Path,
) -> None:
    seed = tmp_path / "seed.json"
    seed.write_text('{"refresh_token":"seed-canary"}', encoding="utf-8")
    seed.chmod(0o600)
    cache = tmp_path / "cache.json"
    source = {"GMAIL_OAUTH_TOKEN_PATH": str(seed), "GMAIL_OAUTH_REFRESH_CACHE_PATH": str(cache)}
    before = credential_fingerprint({"GMAIL_OAUTH_TOKEN_PATH": "rev-1"}, source)
    cache.write_text('{"access_token":"derived-canary"}', encoding="utf-8")
    assert credential_fingerprint({"GMAIL_OAUTH_TOKEN_PATH": "rev-1"}, source) == before
    assert len(before) == 64
    assert "seed-canary" not in before


def test_credential_fingerprint_rejects_world_readable_token(tmp_path: Path) -> None:
    seed = tmp_path / "seed.json"
    seed.write_text('{"refresh_token":"seed-canary"}', encoding="utf-8")
    seed.chmod(0o644)
    with pytest.raises(IdentityConfigError, match="missing or unreadable"):
        credential_fingerprint(
            {"GMAIL_OAUTH_TOKEN_PATH": "rev-1"},
            {"GMAIL_OAUTH_TOKEN_PATH": str(seed)},
        )


def test_unreadable_template_file_fails_closed_without_exposing_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch, _ = _template(tmp_path, monkeypatch)
    with _start() as server:
        original = Path.read_text

        def read_text(path, *args, **kwargs):
            if path == orch.workspace / ".aliaster/state.json":
                raise PermissionError(CANARY_SECRET)
            return original(path, *args, **kwargs)

        with patch.object(Path, "read_text", read_text):
            assert server.list_tools() == []
            response = server.call_tool("mail.search_mail", {"query": ""})
            assert response.is_error
            assert CANARY_SECRET not in json.dumps(response.to_mcp())


def test_tools_list_matches_registration_enabled_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch, _ = _template(tmp_path, monkeypatch)
    registration = json.loads(
        (orch.workspace / ".aliaster" / "mcp-registration.json").read_text(
            encoding="utf-8"
        )
    )
    enabled = tuple(registration["enabled_tools"])
    assert enabled == _READ_REPLY_TOOLS
    assert "mail.send_mail" not in enabled
    with _start() as server:
        listed = tuple(item["name"] for item in server.list_tools())
        assert listed == enabled
        rpc = server.handle_rpc({"jsonrpc": "2.0", "id": 9, "method": "tools/list"})
        assert tuple(item["name"] for item in rpc["result"]["tools"]) == enabled
        assert server.call_tool(
            "mail.send_mail",
            {"identity": "shopping", "recipient": "a@example.net"},
        ).is_error is True
    orch.edit_policy(mode="allow-all", allow_all_confirmed=True)
    registration = json.loads(
        (orch.workspace / ".aliaster" / "mcp-registration.json").read_text(
            encoding="utf-8"
        )
    )
    enabled = tuple(registration["enabled_tools"])
    assert "mail.send_mail" in enabled
    assert enabled == tools_for_capabilities(
        frozenset(registration["effective_capabilities"])
    )
    monkeypatch.setenv("ALIASTER_AGENT", "grok-bot")
    with _start() as server:
        listed = tuple(item["name"] for item in server.list_tools())
        assert listed == enabled
        assert listed[0] == "mail.send_mail"


def test_credential_fingerprint_raw_file_and_placeholder_are_equal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    key_file = tmp_path / "sl.key"
    key_file.write_text(CANARY_SECRET, encoding="utf-8")
    key_file.chmod(0o600)
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    monkeypatch.delenv("SIMPLELOGIN_API_KEY_FILE", raising=False)
    bindings = {"SIMPLELOGIN_API_KEY": "rev-1"}
    raw = credential_fingerprint(bindings, {"SIMPLELOGIN_API_KEY": CANARY_SECRET})
    file_only = credential_fingerprint(
        bindings,
        {"SIMPLELOGIN_API_KEY_FILE": str(key_file)},
        workspace=tmp_path,
    )
    placeholder = credential_fingerprint(
        bindings,
        {
            "SIMPLELOGIN_API_KEY": "${secret:SIMPLELOGIN_API_KEY}",
            "SIMPLELOGIN_API_KEY_FILE": str(key_file),
        },
        workspace=tmp_path,
    )
    (tmp_path / ".env").write_text(
        f"SIMPLELOGIN_API_KEY_FILE={key_file}\n", encoding="utf-8"
    )
    dotenv_file = credential_fingerprint(
        bindings, {}, dotenv_path=tmp_path / ".env", workspace=tmp_path,
    )
    dotenv_placeholder = credential_fingerprint(
        bindings,
        {"SIMPLELOGIN_API_KEY": "${secret:SIMPLELOGIN_API_KEY}"},
        dotenv_path=tmp_path / ".env",
        workspace=tmp_path,
    )
    assert raw == file_only == placeholder == dotenv_file == dotenv_placeholder
    assert len(raw) == 64
    assert CANARY_SECRET not in raw
    with pytest.raises(IdentityConfigError, match="missing or unreadable") as exc:
        credential_fingerprint(
            bindings,
            {
                "SIMPLELOGIN_API_KEY": "other-secret",
                "SIMPLELOGIN_API_KEY_FILE": str(key_file),
            },
            workspace=tmp_path,
        )
    err = str(exc.value)
    assert "other-secret" not in err
    assert CANARY_SECRET not in err
    assert str(key_file) not in err


def test_file_only_edit_policy_adds_send_and_keeps_mcp_gate_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch, token = _preflight_passed(tmp_path)
    sl_file = tmp_path / "sl.key"
    sl_file.write_text(CANARY_SECRET, encoding="utf-8")
    sl_file.chmod(0o600)
    token.chmod(0o600)
    file_env = {
        "SIMPLELOGIN_API_KEY_FILE": str(sl_file),
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    orch.activate_identity(actor="grok-bot", reason="file-only-edit-policy")
    orch.finalize_activation(environ=file_env)
    assert orch.machine.final_verification is True
    env_text = (orch.workspace / ".env").read_text(encoding="utf-8")
    assert CANARY_SECRET not in env_text
    assert "SIMPLELOGIN_API_KEY=" not in env_text
    proved_before = set(orch.machine.selections.get("proved_capabilities") or ())
    assert "SEND" not in proved_before

    for name, value in {
        **file_env,
        "ALIASTER_CONFIG": str(orch.workspace / "identities.yaml"),
        "ALIASTER_CASES": str(orch.workspace / "cases.db"),
        TEMPLATE_WORKSPACE_ENV: str(orch.workspace),
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)

    with _start() as server:
        names = tuple(item["name"] for item in server.list_tools())
        assert names == _READ_REPLY_TOOLS
        assert server.call_tool(
            "mail.search_mail", {"query": "", "identity": "shopping"}
        ).is_error is False

    result = CliRunner().invoke(
        app,
        [
            "template",
            "edit-policy",
            "--workspace",
            str(orch.workspace),
            "--mode",
            "allow-all",
            "--allow-all-confirmed",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["state"] == "ACTIVE"
    assert CANARY_SECRET not in result.output
    state = json.loads(
        (orch.workspace / ".aliaster" / "state.json").read_text(encoding="utf-8")
    )
    assert "SEND" in set(state.get("selections", {}).get("proved_capabilities") or ())
    assert "SEND" in set(payload["connector"]["effective_capabilities"])
    assert "mail.send_mail" in payload["connector"]["enabled_tools"]

    registration = json.loads(
        (orch.workspace / ".aliaster" / "mcp-registration.json").read_text(
            encoding="utf-8"
        )
    )
    with _start() as server:
        names = tuple(item["name"] for item in server.list_tools())
        assert names == tuple(registration["enabled_tools"])
        assert "mail.send_mail" in names
        assert server.call_tool(
            "mail.search_mail", {"query": "", "identity": "shopping"}
        ).is_error is False


def test_credential_fingerprint_unresolved_placeholder_is_missing() -> None:
    with pytest.raises(IdentityConfigError, match="missing or unreadable") as exc:
        credential_fingerprint(
            {"SIMPLELOGIN_API_KEY": "rev-1"},
            {"SIMPLELOGIN_API_KEY": "${secret:SIMPLELOGIN_API_KEY}"},
        )
    err = str(exc.value)
    assert CANARY_SECRET not in err
    assert "${secret:SIMPLELOGIN_API_KEY}" not in err


def test_credential_fingerprint_uses_gac_when_gmail_path_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = tmp_path / "gac.json"
    token.write_text('{"refresh_token":"gac-canary"}', encoding="utf-8")
    token.chmod(0o600)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    bindings = {"GMAIL_OAUTH_TOKEN_PATH": "rev-1"}
    via_path = credential_fingerprint(
        bindings, {"GMAIL_OAUTH_TOKEN_PATH": str(token)}
    )
    via_gac = credential_fingerprint(
        bindings,
        {"GOOGLE_APPLICATION_CREDENTIALS": str(token)},
        workspace=tmp_path,
    )
    assert via_path == via_gac
    assert "gac-canary" not in via_gac
    assert str(token) not in via_gac


def test_credential_fingerprint_accepts_legacy_unstripped_and_canonical_stripped() -> None:
    bindings = {"SIMPLELOGIN_API_KEY": "rev-1"}
    padded = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "ALIASTER_DOMAIN_ALLOWLIST": " aliases.example ",
    }
    trimmed = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "ALIASTER_DOMAIN_ALLOWLIST": "aliases.example",
    }
    other = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "ALIASTER_DOMAIN_ALLOWLIST": "other.example",
    }
    canonical = credential_fingerprint(bindings, padded)
    assert canonical == credential_fingerprint(bindings, trimmed)
    legacy_padded = credential_fingerprint(
        bindings, padded, strip_settings=False
    )
    assert legacy_padded != canonical
    # New stored digest (stripped) + live values with padding: gate stays open.
    assert credential_fingerprint_matches(canonical, bindings, padded)
    assert credential_fingerprint_matches(canonical, bindings, trimmed)
    # Pre-#61 stored digest (unstripped) + the same padded live values: upgrade
    # must not close an ACTIVE workspace.
    assert credential_fingerprint_matches(legacy_padded, bindings, padded)
    assert not credential_fingerprint_matches(canonical, bindings, other)
    assert not credential_fingerprint_matches(legacy_padded, bindings, other)
    assert CANARY_SECRET not in canonical
    assert "aliases.example" not in canonical
    assert " aliases.example " not in canonical


def test_credential_fingerprint_matches_reuses_supplied_canonical(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[bool] = []

    def fake(
        vault_bindings, environ=None, *, dotenv_path=None, workspace=None,
        strip_settings=True,
    ) -> str:
        calls.append(bool(strip_settings))
        return "legacy-digest" if strip_settings is False else "reread-canonical"

    monkeypatch.setattr(runtime_gate, "credential_fingerprint", fake)
    bindings = {"SIMPLELOGIN_API_KEY": "rev-1"}
    assert credential_fingerprint_matches(
        "", bindings, canonical="already-canonical",
    ) is False
    assert credential_fingerprint_matches(
        "already-canonical", bindings, canonical="already-canonical",
    )
    assert calls == []
    assert credential_fingerprint_matches(
        "legacy-digest", bindings, canonical="already-canonical",
    )
    assert calls == [False]
    assert credential_fingerprint_matches(
        "other-digest", bindings, canonical="already-canonical",
    ) is False
    assert calls == [False, False]


def _split_credential_reads(
    monkeypatch: pytest.MonkeyPatch, *, first: str, later: str, legacy: str,
) -> tuple[list[bool], list[str]]:
    """Return stripped/unstripped calls, and credential digests put in the snapshot."""
    calls: list[bool] = []
    snapshotted: list[str] = []

    def fake(
        vault_bindings, environ=None, *, dotenv_path=None, workspace=None,
        strip_settings=True,
    ) -> str:
        calls.append(bool(strip_settings))
        if strip_settings is False:
            return legacy
        return first if calls.count(True) == 1 else later

    real_compute = runtime_gate.compute_fingerprint

    def spy(material):
        if isinstance(material, dict) and "credentials" in material and "state" in material:
            snapshotted.append(material["credentials"])
        return real_compute(material)

    monkeypatch.setattr(runtime_gate, "credential_fingerprint", fake)
    monkeypatch.setattr(runtime_gate, "compute_fingerprint", spy)
    return calls, snapshotted


def _open_runtime_gate(orch) -> TemplateRuntimeGate:
    workspace = orch.workspace
    yaml_path = workspace / "identities.yaml"
    store = CaseStore(workspace / "cases.db")
    try:
        mapping = load_identities(yaml_path, dotenv_path=workspace / ".env")
        return TemplateRuntimeGate(
            workspace,
            mapping=mapping,
            store=store,
            agent="grok-bot",
            dotenv_path=workspace / ".env",
            loaded_config_fingerprint=hashlib.sha256(yaml_path.read_bytes()).hexdigest(),
        )
    finally:
        store.close()


def test_gate_rejects_when_only_a_later_canonical_read_would_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch, _ = _template(tmp_path, monkeypatch)
    stored = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert stored
    calls, snapshotted = _split_credential_reads(
        monkeypatch, first="first-canonical", later=stored, legacy="legacy-mismatch",
    )
    with pytest.raises(IdentityConfigError, match="gate is closed") as caught:
        _open_runtime_gate(orch)
    assert str(caught.value.__cause__) == "template credentials changed"
    assert calls == [True, False]
    assert snapshotted == []


def test_gate_accepts_the_first_canonical_read_when_a_later_read_would_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch, _ = _template(tmp_path, monkeypatch)
    stored = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert stored
    calls, _snapshotted = _split_credential_reads(
        monkeypatch, first=stored, later="later-canonical", legacy="legacy-mismatch",
    )
    gate = _open_runtime_gate(orch)
    assert calls == [True]
    assert gate.enabled_tools()


def test_gate_opens_after_one_canonical_read_when_legacy_digest_matches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch, _ = _template(tmp_path, monkeypatch)
    stored = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert stored
    calls, _snapshotted = _split_credential_reads(
        monkeypatch,
        first="first-canonical",
        later="later-canonical",
        legacy=stored,
    )
    gate = _open_runtime_gate(orch)
    assert calls == [True, False]
    assert calls.count(True) == 1
    assert gate.enabled_tools()
