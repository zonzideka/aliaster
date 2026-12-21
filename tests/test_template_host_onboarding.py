"""Host onboarding gaps: confirm/deploy CLI, live probe, rewrite, MCP install."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from typer.testing import CliRunner

from aliaster.cases import CaseStore
from aliaster.exceptions import IdentityConfigError
from aliaster.gmail import FakeGmailClient, GmailAdapter, live_gmail_credential_path_from_env
from aliaster.identities import load_identities
from aliaster.mail_contract import AGENT_ENV
from aliaster.mcp import (
    GMAIL_FAKE_ENV,
    MailMcpServer,
    _SESSION_CREDENTIAL_ENV,
    _digest_session_env_value,
    _identity_runtime_key,
    _live_credential_digest,
    _session_runtime_key,
)
from aliaster.policy import MODE_ALLOW_ALL, parse_policy_config
from aliaster.slctl.exceptions import PolicyError
from aliaster.slctl.cli import app
from aliaster.template import (
    TemplateOrchestrator,
    TemplateState,
    TemplateTransitionError,
)
from aliaster.template.connector import CURSOR_SERVER_NAME, cursor_mcp_registration_path
from aliaster.template.deploy import (
    PinnedWorkspaceInstaller,
    keep_venv_leaf,
    resolve_workspace,
    venv_python,
)
from aliaster.template.mail_binding import (
    DRIVER_GMAIL,
    DRIVER_GRAPH,
    MODE_DEDICATED,
    MODE_MATCH,
    TransportProbeResult,
    default_transport_probe,
    infer_driver_from_address,
)
from aliaster.template.definition import SOURCE_REPOSITORY
from aliaster.transport import GMAIL_AVAILABLE
from aliaster.template.selection import validate_additional_identity
from tests.helpers import RecordingInstaller
from tests.test_template_orchestrator import REPLACEMENT_PIN, TEST_PIN
from tests.test_template_slice2 import CANARY_SECRET
from tests.test_template_slice4a import DISCOVERY
from tests.test_template_slice4b import _matching_probe, _policy_selected, _probe_by_expected
from tests.test_template_slice5a import _gmail_token
from tests.test_template_slice5b import _preflight_passed

_runner = CliRunner()


def _recording_orch(workspace: str, pin=None) -> TemplateOrchestrator:
    return TemplateOrchestrator(
        Path(workspace), pin=pin, installer=RecordingInstaller()
    )


def test_cli_confirm_deploy_and_confirm_and_deploy(tmp_path: Path) -> None:
    workspace = tmp_path / "bot"
    with patch("aliaster.slctl.cli._template_orchestrator", side_effect=_recording_orch):
        missing = _runner.invoke(
            app, ["template", "deploy", "--workspace", str(workspace)]
        )
        assert missing.exit_code != 0
        assert "pin-kind" in missing.output.lower() or "pin-ref" in missing.output.lower()

        rejected = _runner.invoke(
            app,
            [
                "template",
                "deploy",
                "--workspace",
                str(workspace),
                "--pin-kind",
                "commit",
                "--pin-ref",
                "main",
            ],
        )
        assert rejected.exit_code != 0
        assert "main" in rejected.output.lower() or "pinned" in rejected.output.lower()

        confirm = _runner.invoke(
            app,
            ["template", "confirm", "--workspace", str(workspace), "--json"],
        )
        assert confirm.exit_code == 0, confirm.output
        assert json.loads(confirm.stdout)["state"] == "CONFIRMED"

        deploy = _runner.invoke(
            app,
            [
                "template",
                "deploy",
                "--workspace",
                str(workspace),
                "--pin-kind",
                "commit",
                "--pin-ref",
                TEST_PIN.ref,
                "--pin-source",
                SOURCE_REPOSITORY,
                "--json",
            ],
        )
        assert deploy.exit_code == 0, deploy.output
        payload = json.loads(deploy.stdout)
        assert payload["state"] == "DEPLOYED"
        assert payload["connector"]["enabled"] is False

        other = tmp_path / "bot2"
        both = _runner.invoke(
            app,
            [
                "template",
                "confirm-and-deploy",
                "--workspace",
                str(other),
                "--pin-kind",
                "tag",
                "--pin-ref",
                "v1.2.3",
                "--json",
            ],
        )
        assert both.exit_code == 0, both.output
        assert json.loads(both.stdout)["state"] == "DEPLOYED"


def test_live_probe_contract_injectable_and_fail_closed(tmp_path: Path) -> None:
    token = _gmail_token(tmp_path / "gmail-token.json")
    dest = "owner@example.net"
    environ = {"GMAIL_OAUTH_TOKEN_PATH": str(token)}

    proved = default_transport_probe(
        DRIVER_GMAIL,
        environ,
        dest,
        profile_fetcher=lambda _env: dest,
    )
    assert proved.account_address == dest
    assert proved.reason == "account_address_proved"

    unproved = default_transport_probe(DRIVER_GMAIL, environ, dest)
    assert unproved.account_address is None
    assert unproved.reason == "probe_failed"

    def _revoked(_env: object) -> str | None:
        raise RuntimeError("revoked token")

    failed = default_transport_probe(
        DRIVER_GMAIL, environ, dest, profile_fetcher=_revoked
    )
    assert failed.account_address is None
    assert failed.reason == "probe_failed"

    fake = default_transport_probe(
        DRIVER_GMAIL,
        {**environ, "ALIASTER_GMAIL_FAKE": "1"},
        dest,
        profile_fetcher=lambda _env: dest,
    )
    assert fake.account_address is None
    assert fake.reason == "fake_transport_not_allowed"

    graph = default_transport_probe(
        DRIVER_GRAPH,
        {**environ, "ALIASTER_GRAPH_TOKEN": "graph-token"},
        dest,
        profile_fetcher=lambda _env: dest,
    )
    assert graph.driver == DRIVER_GRAPH
    assert graph.account_address is None
    assert infer_driver_from_address("someone@gmail.com") is None

    orch = _policy_selected(tmp_path)
    with pytest.raises(TemplateTransitionError, match="did not verify"):
        orch.select_mail_binding(MODE_MATCH, environ=environ, vault_revision="gmail-rev")

    mismatch = _policy_selected(tmp_path / "mismatch")
    with patch(
        "aliaster.gmail_live.fetch_authorized_user_profile_email",
        return_value="other@example.net",
    ):
        with pytest.raises(TemplateTransitionError, match="forwarding destination"):
            mismatch.select_mail_binding(
                MODE_MATCH, environ=environ, vault_revision="gmail-rev"
            )

    ok = _policy_selected(tmp_path / "ok")
    with patch(
        "aliaster.gmail_live.fetch_authorized_user_profile_email",
        return_value=dest,
    ):
        snap = ok.select_mail_binding(
            MODE_MATCH, environ=environ, vault_revision="gmail-rev"
        )
    assert snap.state is TemplateState.MAIL_BINDING_DECIDED
    assert (snap.mail_binding or {}).get("account_address") == dest


def test_apply_policy_rewrites_identities_yaml(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    orch.generate_config()
    orch.provider_api_calls.clear()
    orch.transport_probes.clear()
    with pytest.raises(TemplateTransitionError, match="at least one"):
        orch.apply_policy_edit(mode="allowlist")
    snap = orch.apply_policy_edit(mode="allow-all", allow_all_confirmed=True)
    assert snap.state is TemplateState.CONFIGURED
    assert orch.provider_api_calls == []
    assert orch.transport_probes == []
    assert orch.machine.selections.get("proved_capabilities") == ["READ", "REPLY", "SEND"]
    assert orch.machine.selections.get("grants") == ["READ", "REPLY", "SEND"]
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    assert doc["identities"]["shopping"]["state"] == "CREATED"
    assert doc["identities"]["shopping"]["send_mode"] == "allow"
    nsr = doc["policy"]["new_send_recipients"]
    assert nsr["mode"] == MODE_ALLOW_ALL
    assert nsr["allow_all_confirmed"] is True
    parsed = parse_policy_config(doc["policy"])
    assert parsed.recipient_allowed("anyone@example.net")
    mapping = load_identities(orch.workspace / "identities.yaml")
    assert mapping.registry.resolve("shopping", require_usable=False).alias == (
        "shop@aliases.example"
    )


def test_add_identity_rewrites_created_yaml(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    orch.generate_config()
    orch.provider_api_calls.clear()
    orch.transport_probes.clear()
    snap = orch.add_identity(name="personal", public_alias="personal@aliases.example")
    assert snap.state is TemplateState.CONFIGURED
    assert orch.provider_api_calls == []
    assert orch.transport_probes == []
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    assert set(doc["identities"]) == {"shopping", "personal"}
    for name in ("shopping", "personal"):
        ident = doc["identities"][name]
        assert ident["state"] == "CREATED"
        assert ident["mailbox"] == "forwarding"
        assert ident["transport"] == "gmail-a"
    assert doc["identities"]["personal"]["alias"] == "personal@aliases.example"
    assert doc["mailboxes"]["forwarding"]["email"] == "owner@example.net"
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    assert answers["env"]["ALIASTER_DOMAIN_ALLOWLIST"] == "aliases.example"
    assert {item["name"] for item in answers["identities"]} == {"shopping", "personal"}
    with pytest.raises(TemplateTransitionError, match="already selected"):
        orch.add_identity(name="personal", public_alias="other@aliases.example")
    with pytest.raises(TemplateTransitionError, match="already selected"):
        orch.add_identity(name="Shopping", public_alias="personal@aliases.example")
    with pytest.raises(TemplateTransitionError, match="not enabled"):
        orch.add_identity(name="legacy", public_alias="old@aliases.example")
    with pytest.raises(TemplateTransitionError, match="proven"):
        orch.add_identity(name="work", public_alias="work@aliases.example")
    with pytest.raises(TemplateTransitionError, match="not in complete discovery"):
        orch.add_identity(name="typo", public_alias="personel@aliases.example")

    result = _runner.invoke(
        app,
        [
            "template",
            "apply-policy",
            "--workspace",
            str(orch.workspace),
            "--mode",
            "allow-all",
            "--allow-all-confirmed",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    rewritten = yaml.safe_load(
        (orch.workspace / "identities.yaml").read_text(encoding="utf-8")
    )
    assert rewritten["policy"]["new_send_recipients"]["mode"] == MODE_ALLOW_ALL
    assert "personal" in rewritten["identities"]


def test_add_identity_rejects_name_colliding_with_existing_alias(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    orch.generate_config()
    with pytest.raises(TemplateTransitionError, match="collides with alias"):
        orch.add_identity(
            name="shop@aliases.example", public_alias="personal@aliases.example"
        )
    load_identities(orch.workspace / "identities.yaml")
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    assert set(doc["identities"]) == {"shopping"}


def test_finalize_writes_secret_free_cursor_registration(tmp_path: Path) -> None:
    orch, token = _preflight_passed(tmp_path)
    cursor_path = cursor_mcp_registration_path(orch.workspace)
    assert cursor_path.is_file()
    before = json.loads(cursor_path.read_text(encoding="utf-8"))
    server = before["mcpServers"][CURSOR_SERVER_NAME]
    assert server["disabled"] is True
    assert "aliaster-mcp" in server["command"]
    env = server["env"]
    assert set(env) <= {"ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"}
    assert Path(server["cwd"]).resolve() == orch.workspace.resolve()
    blob = cursor_path.read_text(encoding="utf-8")
    assert CANARY_SECRET not in blob
    assert "GMAIL_OAUTH_TOKEN_PATH" not in blob
    assert "${secret" not in blob
    assert "aliases.example" not in blob
    assert "owner@example.net" not in blob

    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    final = orch.finalize_activation(
        environ={
            "SIMPLELOGIN_API_KEY": CANARY_SECRET,
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "ALIASTER_AGENT": "grok-bot",
        },
        probe=_matching_probe("owner@example.net"),
    )
    assert final.state is TemplateState.ACTIVE
    assert final.connector.enabled is True
    after = json.loads(cursor_path.read_text(encoding="utf-8"))
    assert after["mcpServers"][CURSOR_SERVER_NAME]["disabled"] is False
    target = tmp_path / "cursor-mcp.json"
    target.write_text(
        json.dumps({"mcpServers": {"other": {"command": "echo"}}}),
        encoding="utf-8",
    )
    install = _runner.invoke(
        app,
        [
            "template",
            "install-mcp",
            "--workspace",
            str(orch.workspace),
            "--target",
            str(target),
            "--json",
        ],
    )
    assert install.exit_code == 0, install.output
    merged = json.loads(target.read_text(encoding="utf-8"))
    assert "other" in merged["mcpServers"]
    assert merged["mcpServers"][CURSOR_SERVER_NAME]["disabled"] is False
    assert CANARY_SECRET not in target.read_text(encoding="utf-8")
    assert "GMAIL_OAUTH_TOKEN_PATH" not in target.read_text(encoding="utf-8")


def _active(tmp_path: Path) -> tuple[TemplateOrchestrator, Path]:
    orch, token = _preflight_passed(tmp_path)
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    final = orch.finalize_activation(
        environ={
            "SIMPLELOGIN_API_KEY": CANARY_SECRET,
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "ALIASTER_AGENT": "grok-bot",
        },
        probe=_matching_probe("owner@example.net"),
    )
    assert final.state is TemplateState.ACTIVE
    assert orch.machine.final_verification is True
    return orch, token


def _reload(workspace: Path) -> TemplateOrchestrator:
    return TemplateOrchestrator(workspace, installer=RecordingInstaller())


def test_active_apply_policy_reload_and_recover(tmp_path: Path) -> None:
    orch, token = _active(tmp_path)
    snap = orch.apply_policy_edit(mode="allow-all", allow_all_confirmed=True)
    assert snap.state is TemplateState.ACTIVE
    assert orch.machine.final_verification is False
    assert snap.connector.enabled is False

    loaded = _reload(orch.workspace)
    assert loaded.machine.state is TemplateState.ACTIVE
    assert loaded.machine.final_verification is False
    assert loaded.snapshot().connector.enabled is False
    status = _runner.invoke(
        app, ["template", "status", "--workspace", str(orch.workspace), "--json"]
    )
    assert status.exit_code == 0, status.output
    assert json.loads(status.stdout)["state"] == "ACTIVE"
    assert json.loads(status.stdout)["connector"]["enabled"] is False

    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    pf = loaded.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert pf.health is not None and pf.health.valid and pf.health.ok
    loaded.activate_identity(actor="grok-bot", reason="onboarding-activation")
    recovered = loaded.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert recovered.state is TemplateState.ACTIVE
    assert loaded.machine.final_verification is True
    assert recovered.connector.enabled is True
    assert "mail.send_mail" in recovered.connector.enabled_tools
    assert "SEND" in loaded.machine.reported_capabilities
    assert loaded.machine.selections.get("proved_capabilities") == [
        "READ",
        "REPLY",
        "SEND",
    ]


def test_active_tighten_policy_keeps_requested_subset(tmp_path: Path) -> None:
    orch, token = _preflight_passed(
        tmp_path, mode="allow-all", allow_all_confirmed=True
    )
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    final = orch.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert final.state is TemplateState.ACTIVE
    requested = {
        str(item).upper()
        for item in (orch.machine.selections.get("requested_capabilities") or ())
    }
    assert "SEND" in requested
    snap = orch.apply_policy_edit(mode="deny-new-send")
    assert snap.state is TemplateState.ACTIVE
    requested = {
        str(item).upper()
        for item in (orch.machine.selections.get("requested_capabilities") or ())
    }
    reported = {str(item).upper() for item in orch.machine.reported_capabilities}
    assert requested <= reported
    assert "SEND" not in reported
    assert "SEND" not in requested
    loaded = _reload(orch.workspace)
    assert loaded.machine.state is TemplateState.ACTIVE
    status = _runner.invoke(
        app, ["template", "status", "--workspace", str(orch.workspace), "--json"]
    )
    assert status.exit_code == 0, status.output
    pf = loaded.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert pf.health is not None and pf.health.ok is True


def test_gmail_probe_failure_does_not_enable_after_historical_proof(
    tmp_path: Path,
) -> None:
    orch, token = _active(tmp_path)
    loaded = _reload(orch.workspace)
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    blocked = loaded.run_preflight(environ=env)
    assert blocked.health is not None
    assert blocked.health.ok is False
    assert loaded.snapshot().connector.enabled is False


def test_active_add_identity_reload_and_recover(tmp_path: Path) -> None:
    orch, token = _active(tmp_path)
    snap = orch.add_identity(name="personal", public_alias="personal@aliases.example")
    assert snap.state is TemplateState.ACTIVE
    assert orch.machine.final_verification is False
    assert snap.connector.enabled is False

    loaded = _reload(orch.workspace)
    assert loaded.machine.state is TemplateState.ACTIVE
    assert loaded.machine.final_verification is False
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    pf = loaded.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert pf.health is not None and pf.health.valid
    loaded.activate_identity(actor="grok-bot", reason="onboarding-activation")
    recovered = loaded.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert recovered.state is TemplateState.ACTIVE
    assert loaded.machine.final_verification is True
    assert recovered.connector.enabled is True
    doc = yaml.safe_load((loaded.workspace / "identities.yaml").read_text(encoding="utf-8"))
    assert "personal" in doc["identities"]


def test_deploy_resolves_relative_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bot").mkdir()
    orch = TemplateOrchestrator(
        Path("bot"), pin=TEST_PIN, installer=RecordingInstaller()
    )
    orch.confirm_and_deploy()
    assert orch.workspace == (tmp_path / "bot").resolve()
    assert orch.workspace.is_absolute()
    assert (orch.workspace / ".venv" / "bin" / "python").is_file()
    assert (orch.workspace / ".aliaster" / "state.json").is_file()


def test_install_uses_absolute_venv_python_when_workspace_relative(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    workspace = Path("bot")
    (workspace / ".venv" / "bin").mkdir(parents=True)
    python = workspace / ".venv" / "bin" / "python"
    python.write_text("#!/bin/sh\n", encoding="utf-8")
    python.chmod(0o755)
    (workspace / ".aliaster" / "src").mkdir(parents=True)
    calls: list[tuple[list[str], str | None]] = []

    def runner(argv: list[str], *, cwd: str | None = None, **_kwargs: object) -> object:
        calls.append((list(argv), cwd))

        class _Result:
            returncode = 0

        return _Result()

    PinnedWorkspaceInstaller(runner=runner).install(workspace, ("gmail",))
    assert calls
    used = Path(calls[0][0][0])
    assert used.is_absolute()
    assert used == venv_python(resolve_workspace(workspace))
    assert Path(str(calls[0][1])).resolve() == (tmp_path / "bot" / ".aliaster" / "src").resolve()


def test_venv_python_keeps_in_venv_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    workspace = Path("bot")
    bindir = workspace / ".venv" / "bin"
    bindir.mkdir(parents=True)
    base = tmp_path / "base-python"
    base.write_text("#!/bin/sh\n", encoding="utf-8")
    base.chmod(0o755)
    leaf = bindir / "python"
    leaf.symlink_to(base)
    found = venv_python(workspace)
    assert found == keep_venv_leaf(tmp_path / "bot" / ".venv" / "bin" / "python")
    assert found.resolve() == base.resolve()
    assert found != found.resolve()
    (workspace / ".aliaster" / "src").mkdir(parents=True)
    calls: list[tuple[list[str], str | None]] = []

    def runner(argv: list[str], *, cwd: str | None = None, **_kwargs: object) -> object:
        calls.append((list(argv), cwd))

        class _Result:
            returncode = 0

        return _Result()

    PinnedWorkspaceInstaller(runner=runner).install(workspace, ("gmail",))
    used = Path(calls[0][0][0])
    assert used == found
    assert os.path.basename(str(used)) == "python"
    assert ".venv" in used.parts


def test_failed_preflight_from_active_still_reloads(tmp_path: Path) -> None:
    orch, token = _active(tmp_path)
    blocked = orch.run_preflight(
        environ={"ALIASTER_AGENT": "grok-bot"},
        probe=_matching_probe("owner@example.net"),
    )
    assert blocked.state is TemplateState.ACTIVE
    assert blocked.health is not None
    assert blocked.health.ok is False
    loaded = _reload(orch.workspace)
    assert loaded.machine.state is TemplateState.ACTIVE
    assert loaded.machine.health is not None
    assert loaded.machine.health.ok is False
    status = _runner.invoke(
        app, ["template", "status", "--workspace", str(orch.workspace), "--json"]
    )
    assert status.exit_code == 0, status.output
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
    assert recovered.connector.enabled is True


def test_install_mcp_target_tracks_workspace_disabled(tmp_path: Path) -> None:
    orch, token = _active(tmp_path)
    del token
    target = tmp_path / "cursor-mcp.json"
    target.write_text(
        json.dumps({"mcpServers": {"other": {"command": "echo"}}}),
        encoding="utf-8",
    )
    orch.install_mcp(target)
    enabled = json.loads(target.read_text(encoding="utf-8"))
    assert enabled["mcpServers"][CURSOR_SERVER_NAME]["disabled"] is False
    orch.apply_policy_edit(mode="allow-all", allow_all_confirmed=True)
    after = json.loads(target.read_text(encoding="utf-8"))
    assert after["mcpServers"][CURSOR_SERVER_NAME]["disabled"] is True
    assert after["mcpServers"][CURSOR_SERVER_NAME]["cwd"] == str(orch.workspace.resolve())
    assert "other" in after["mcpServers"]


def test_install_mcp_json_omits_other_server_secrets(tmp_path: Path) -> None:
    orch, token = _active(tmp_path)
    del token
    leak = "other-server-token-value"
    target = tmp_path / "cursor-mcp.json"
    target.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "other": {
                        "command": "echo",
                        "env": {"API_KEY": leak, "Authorization": "Bearer leaked"},
                        "headers": {"Authorization": "Bearer leaked"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    result = _runner.invoke(
        app,
        [
            "template",
            "install-mcp",
            "--workspace",
            str(orch.workspace),
            "--target",
            str(target),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    assert leak not in result.output
    assert "Bearer leaked" not in result.output
    payload = json.loads(result.stdout)
    assert set(payload["mcpServers"]) == {CURSOR_SERVER_NAME}
    on_disk = json.loads(target.read_text(encoding="utf-8"))
    assert on_disk["mcpServers"]["other"]["env"]["API_KEY"] == leak
    assert CURSOR_SERVER_NAME in on_disk["mcpServers"]


def test_mcp_refresh_does_not_overwrite_later_workspace_install(tmp_path: Path) -> None:
    first, _token_a = _active(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    second, _token_b = _active(other)
    target = tmp_path / "shared-cursor-mcp.json"
    first.install_mcp(target)
    second.install_mcp(target)
    after_second = json.loads(target.read_text(encoding="utf-8"))
    assert after_second["mcpServers"][CURSOR_SERVER_NAME]["cwd"] == str(
        second.workspace.resolve()
    )
    first.apply_policy_edit(mode="allow-all", allow_all_confirmed=True)
    after_first_refresh = json.loads(target.read_text(encoding="utf-8"))
    assert after_first_refresh["mcpServers"][CURSOR_SERVER_NAME]["cwd"] == str(
        second.workspace.resolve()
    )
    assert after_first_refresh["mcpServers"][CURSOR_SERVER_NAME]["env"][
        "ALIASTER_CONFIG"
    ] == str((second.workspace / "identities.yaml").resolve())


def test_dedicated_policy_does_not_restore_lost_read_reply(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path, mode="allow-all", allow_all_confirmed=True)
    caps = tuple(sorted(item.value for item in GMAIL_AVAILABLE))
    dest_fail = TransportProbeResult(
        driver="gmail",
        grokbot_bindable=True,
        credential_present=False,
        reason="missing_credential",
        capabilities=caps,
    )
    dedicated_ok = TransportProbeResult(
        driver="gmail",
        grokbot_bindable=True,
        credential_present=True,
        account_address="send@other.example",
        capabilities=caps,
    )
    orch._transport_probe = _probe_by_expected(
        {"owner@example.net": dest_fail, "send@other.example": dedicated_ok}
    )
    orch.select_mail_binding(
        MODE_MATCH,
        dedicated_profiles=[
            {
                "selector": "gmail-dedicated",
                "driver": "gmail",
                "account_address": "send@other.example",
            }
        ],
        repair_declined=True,
        acknowledge_fallback=True,
        acknowledge_capability_loss=True,
        environ={"ALIASTER_GMAIL_FAKE": "1"},
    )
    orch.generate_config()
    assert orch.machine.selections.get("proved_capabilities") == ["SEND"]
    snap = orch.apply_policy_edit(mode="allowlist", domains=["cursor.com"])
    assert snap.mail_binding is not None
    assert snap.mail_binding["mode"] == MODE_DEDICATED
    assert orch.machine.selections.get("proved_capabilities") == ["SEND"]
    assert "READ" not in (orch.machine.selections.get("grants") or [])
    assert "REPLY" not in (orch.machine.selections.get("grants") or [])
    assert orch.machine.selections.get("send_mode") == "new-thread"
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    assert doc["identities"]["shopping"]["send_mode"] == "new-thread"
    assert doc["policy"]["grants"]["grok-bot"] == ["SEND"]


def test_mcp_from_env_loads_dotenv_beside_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "bot"
    elsewhere = tmp_path / "elsewhere"
    workspace.mkdir()
    elsewhere.mkdir()
    (workspace / "identities.yaml").write_text(
        """
identities:
  cursor:
    alias: x@aliases.example
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    grok-bot: [SEND]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 100
""",
        encoding="utf-8",
    )
    (workspace / ".env").write_text(
        "ALIASTER_DOMAIN_ALLOWLIST=aliases.example\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("ALIASTER_CONFIG", str(workspace / "identities.yaml"))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.setattr("aliaster.gmail.gmail_client_from_env", lambda **_: FakeGmailClient())
    monkeypatch.setenv("ALIASTER_CASES", str(workspace / "cases.db"))
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "sl-from-cursor-env")
    monkeypatch.delenv("ALIASTER_DOMAIN_ALLOWLIST", raising=False)
    monkeypatch.chdir(elsewhere)
    server = MailMcpServer.from_env()
    try:
        assert server._session is not None
        assert server._session.config.domain_allowlist == ("aliases.example",)
    finally:
        server.close()


def test_mcp_from_env_fail_closed_without_template_final_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _active(tmp_path)
    orch.apply_policy_edit(mode="allow-all", allow_all_confirmed=True)
    monkeypatch.setenv("ALIASTER_CONFIG", str(orch.workspace / "identities.yaml"))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.setattr("aliaster.gmail.gmail_client_from_env", lambda **_: FakeGmailClient())
    monkeypatch.setenv("ALIASTER_CASES", str(orch.workspace / "cases.db"))
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(token))
    monkeypatch.chdir(tmp_path)
    with pytest.raises(IdentityConfigError, match="final verification"):
        MailMcpServer.from_env()


def _mcp_env(
    monkeypatch: pytest.MonkeyPatch,
    orch: TemplateOrchestrator,
    token: Path,
    *,
    alias_api_key: str | None = CANARY_SECRET,
) -> None:
    monkeypatch.setenv("ALIASTER_CONFIG", str(orch.workspace / "identities.yaml"))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.setattr("aliaster.gmail.gmail_client_from_env", lambda **_: FakeGmailClient())
    monkeypatch.setenv("ALIASTER_CASES", str(orch.workspace / "cases.db"))
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(token))
    monkeypatch.delenv("ALIASTER_DOMAIN_ALLOWLIST", raising=False)
    if alias_api_key is None:
        monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    else:
        monkeypatch.setenv("SIMPLELOGIN_API_KEY", alias_api_key)


def test_mcp_from_env_binds_live_token_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _active(tmp_path)
    _mcp_env(monkeypatch, orch, token)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    server.close()
    token.write_text(
        json.dumps(
            {
                "type": "authorized_user",
                "client_id": "client",
                "client_secret": "secret",
                "refresh_token": "rotated-refresh-token",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(
        IdentityConfigError, match="credentials changed.*reprove-binding"
    ):
        MailMcpServer.from_env()
    other = tmp_path / "other-gmail-token.json"
    other.write_text(
        json.dumps(
            {
                "type": "authorized_user",
                "client_id": "client",
                "client_secret": "secret",
                "refresh_token": "other-mailbox-refresh-token",
            }
        ),
        encoding="utf-8",
    )
    other.chmod(0o600)
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(other))
    with pytest.raises(
        IdentityConfigError, match="credentials changed.*reprove-binding"
    ):
        MailMcpServer.from_env()


def test_running_mcp_refuses_tools_after_policy_tighten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _preflight_passed(
        tmp_path, mode="allow-all", allow_all_confirmed=True
    )
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    orch.finalize_activation(
        environ={
            "SIMPLELOGIN_API_KEY": CANARY_SECRET,
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "ALIASTER_AGENT": "grok-bot",
        },
        probe=_matching_probe("owner@example.net"),
    )
    _mcp_env(monkeypatch, orch, token)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    try:
        orch.apply_policy_edit(mode="deny-new-send")
        blocked = server.call_tool("mail.search_mail", {"query": "x"})
        assert blocked.is_error is True
        assert blocked.payload == {
            "error": "template_gate_closed",
            "message": "template workspace gate is closed",
        }
        blob = json.dumps(blocked.payload)
        assert "final verification" not in blob
        assert "health fingerprint" not in blob
        assert str(orch.workspace) not in blob
    finally:
        server.close()


def test_install_mcp_preserves_target_mode(tmp_path: Path) -> None:
    orch, token = _active(tmp_path)
    del token
    target = tmp_path / "cursor-mcp.json"
    target.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "other": {
                        "command": "echo",
                        "env": {"API_KEY": "other-secret"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    os.chmod(target, 0o600)
    orch.install_mcp(target)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    on_disk = json.loads(target.read_text(encoding="utf-8"))
    assert on_disk["mcpServers"]["other"]["env"]["API_KEY"] == "other-secret"
    assert CURSOR_SERVER_NAME in on_disk["mcpServers"]
    created = tmp_path / "new-cursor-mcp.json"
    orch.install_mcp(created)
    assert created.is_file()
    assert stat.S_IMODE(created.stat().st_mode) == 0o600


def test_validate_additional_identity_rejects_alias_matching_existing_name() -> None:
    with pytest.raises(TemplateTransitionError, match="existing identity name"):
        validate_additional_identity(
            discovery=DISCOVERY,
            name="notes",
            public_alias="personal@aliases.example",
            forwarding_destination="owner@example.net",
            existing_names=["shopping", "personal@aliases.example"],
            existing_aliases=["shop@aliases.example"],
        )


def test_finalize_rejects_rotated_token_until_reprove(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _preflight_passed(tmp_path)
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    token.write_text(
        json.dumps(
            {
                "type": "authorized_user",
                "client_id": "client",
                "client_secret": "secret",
                "refresh_token": "same-account-rotated-refresh-token",
            }
        ),
        encoding="utf-8",
    )
    token.chmod(0o600)
    with pytest.raises(TemplateTransitionError, match="credential fingerprint"):
        orch.finalize_activation(
            environ=env, probe=_matching_probe("owner@example.net")
        )
    assert orch.machine.final_verification is False
    before = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    with pytest.raises(
        TemplateTransitionError,
        match="credentials changed; run reprove-binding before preflight",
    ):
        orch.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert orch.machine.selections.get("credential_proof_fingerprint") == before
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: json.loads(
            json.dumps(orch._load_discovery() or DISCOVERY)
        ),
    )
    orch.reprove_binding(environ=env, probe=_matching_probe("owner@example.net"))
    after = str(orch.machine.selections.get("credential_proof_fingerprint") or "")
    assert after and after != before
    pf = orch.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert pf.health is not None and pf.health.valid
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    recovered = orch.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert recovered.state is TemplateState.ACTIVE
    assert orch.machine.final_verification is True
    assert recovered.connector.enabled is True


def test_running_mcp_rebuilds_pool_after_add_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _active(tmp_path)
    _mcp_env(monkeypatch, orch, token)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    try:
        orch.add_identity(name="personal", public_alias="personal@aliases.example")
        env = {
            "SIMPLELOGIN_API_KEY": CANARY_SECRET,
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "ALIASTER_AGENT": "grok-bot",
        }
        monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
        loaded = _reload(orch.workspace)
        pf = loaded.run_preflight(
            environ=env, probe=_matching_probe("owner@example.net")
        )
        assert pf.health is not None and pf.health.ok and pf.health.valid
        loaded.activate_identity(actor="grok-bot", reason="onboarding-activation")
        recovered = loaded.finalize_activation(
            environ=env, probe=_matching_probe("owner@example.net")
        )
        assert recovered.connector.enabled is True
        monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
        found = server.call_tool(
            "mail.search_mail", {"query": "x", "identity": "personal"}
        )
        assert found.is_error is False
        assert "personal" in {ident.name for ident in server._pool.mapping.identities}
    finally:
        server.close()


def _rotate_gmail_token(token: Path, *, refresh_token: str) -> None:
    token.write_text(
        json.dumps(
            {
                "type": "authorized_user",
                "client_id": "client",
                "client_secret": "secret",
                "refresh_token": refresh_token,
            }
        ),
        encoding="utf-8",
    )


def _re_preflight_activate_finalize(
    workspace: Path, token: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    loaded = _reload(workspace)
    try:
        pf = loaded.run_preflight(
            environ=env, probe=_matching_probe("owner@example.net")
        )
    except TemplateTransitionError as exc:
        if "reprove-binding before preflight" not in str(exc):
            raise
        # Secret rotation is no longer blessed by preflight. Re-prove the
        # stored discovery, then continue the same re-gate.
        discovery = loaded._load_discovery() or DISCOVERY
        monkeypatch.setattr(
            "aliaster.discovery.discover_alias_provider",
            lambda *args, **kwargs: json.loads(json.dumps(discovery)),
        )
        loaded.reprove_binding(
            environ=env, probe=_matching_probe("owner@example.net")
        )
        pf = loaded.run_preflight(
            environ=env, probe=_matching_probe("owner@example.net")
        )
    assert pf.health is not None and pf.health.ok and pf.health.valid
    loaded.activate_identity(actor="grok-bot", reason="onboarding-activation")
    recovered = loaded.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert recovered.connector.enabled is True


def test_running_mcp_rebuilds_clients_after_credential_rotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same-path token replace + re-finalize must drop the cached Gmail client."""
    orch, token = _active(tmp_path)
    constructed: list[str] = []

    def _tracking_gmail_client(*, dotenv_path: Path | None = None) -> FakeGmailClient:
        path = live_gmail_credential_path_from_env(dotenv_path=dotenv_path)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        constructed.append(digest)
        client = FakeGmailClient()
        client.credential_digest = digest  # type: ignore[attr-defined]
        return client

    monkeypatch.setenv("ALIASTER_CONFIG", str(orch.workspace / "identities.yaml"))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv("ALIASTER_CASES", str(orch.workspace / "cases.db"))
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(token))
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.setattr("aliaster.gmail.gmail_client_from_env", _tracking_gmail_client)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    try:
        assert constructed
        startup_digest = constructed[-1]
        startup_client = server._pool.primary_adapter()._client
        startup_identities = _identity_runtime_key(server._mapping)
        _rotate_gmail_token(token, refresh_token="same-account-rotated-refresh-token")
        _re_preflight_activate_finalize(orch.workspace, token, monkeypatch)
        monkeypatch.setattr(
            "aliaster.gmail.gmail_client_from_env", _tracking_gmail_client
        )
        found = server.call_tool(
            "mail.search_mail", {"query": "x", "identity": "shopping"}
        )
        assert found.is_error is False
        assert _identity_runtime_key(server._mapping) == startup_identities
        assert constructed[-1] != startup_digest
        rebuilt = server._pool.primary_adapter()._client
        assert rebuilt is not startup_client
        assert rebuilt.credential_digest != startup_digest  # type: ignore[attr-defined]
    finally:
        server.close()


def _enable_second_alias_domain(orch: TemplateOrchestrator) -> None:
    data = json.loads(json.dumps(orch._load_discovery() or DISCOVERY))
    domains = list(data.get("domains") or [])
    if not any(item.get("domain") == "notes.example" for item in domains):
        domains.append(
            {"domain": "notes.example", "usable": True, "unavailable_reason": None}
        )
    data["domains"] = domains
    aliases = list(data.get("aliases") or [])
    aliases.append(
        {
            "address": "notes@notes.example",
            "enabled": True,
            "destination_addresses": ["owner@example.net"],
        }
    )
    data["aliases"] = aliases
    destinations = []
    for dest in data.get("destinations") or []:
        row = dict(dest)
        if row.get("address") == "owner@example.net":
            bound = list(row.get("bound_aliases") or [])
            if "notes@notes.example" not in bound:
                bound.append("notes@notes.example")
            row["bound_aliases"] = bound
        destinations.append(row)
    data["destinations"] = destinations
    orch._write_discovery(data)


def test_running_mcp_refreshes_session_allowlist_after_add_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Expanded generated allowlist must rebuild session policy, not just the pool."""
    orch, token = _active(tmp_path)
    _mcp_env(monkeypatch, orch, token)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    try:
        assert server._session is not None
        startup_session = server._session
        assert "notes.example" not in startup_session.policy.allowlist
        with pytest.raises(PolicyError, match="allowlist"):
            startup_session.policy.assert_alias_allowed("notes@notes.example")
        _enable_second_alias_domain(orch)
        orch.add_identity(name="notes", public_alias="notes@notes.example")
        env_text = (orch.workspace / ".env").read_text(encoding="utf-8")
        assert "notes.example" in env_text
        _re_preflight_activate_finalize(orch.workspace, token, monkeypatch)
        monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
        found = server.call_tool(
            "mail.search_mail", {"query": "x", "identity": "notes"}
        )
        assert found.is_error is False
        assert server._session is not None
        assert server._session is not startup_session
        assert "notes.example" in server._session.policy.allowlist
        server._session.policy.assert_alias_allowed("notes@notes.example")
        # create_contact rejects the alias domain before any provider HTTP.
        with pytest.raises(PolicyError, match="allowlist"):
            startup_session.policy.assert_alias_allowed("notes@notes.example")
    finally:
        server.close()


def test_running_mcp_persists_sync_state_when_session_replace_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep the new transport, but deny requests until session replacement succeeds."""
    orch, token = _active(tmp_path)
    constructed: list[str] = []

    def _tracking_gmail_client(*, dotenv_path: Path | None = None) -> FakeGmailClient:
        path = live_gmail_credential_path_from_env(dotenv_path=dotenv_path)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        constructed.append(digest)
        client = FakeGmailClient()
        client.credential_digest = digest  # type: ignore[attr-defined]
        return client

    monkeypatch.setenv("ALIASTER_CONFIG", str(orch.workspace / "identities.yaml"))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv("ALIASTER_CASES", str(orch.workspace / "cases.db"))
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(token))
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.setattr("aliaster.gmail.gmail_client_from_env", _tracking_gmail_client)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    try:
        startup_digest = server._live_credential_digest
        startup_session_key = server._session_runtime_key
        startup_client = server._pool.primary_adapter()._client
        startup_builds = len(constructed)
        _rotate_gmail_token(token, refresh_token="same-account-rotated-refresh-token")
        _enable_second_alias_domain(orch)
        orch.add_identity(name="notes", public_alias="notes@notes.example")
        _re_preflight_activate_finalize(orch.workspace, token, monkeypatch)
        monkeypatch.setattr(
            "aliaster.gmail.gmail_client_from_env", _tracking_gmail_client
        )
        session_attempts = 0

        def _boom(_mapping: object) -> None:
            nonlocal session_attempts
            session_attempts += 1
            raise IdentityConfigError(
                "AliasProvider binding claimed by SEND cannot be constructed; "
                "MCP does not defer failure until mail.send_mail or fall back to Gmail"
            )

        real_replace = server._replace_owned_session
        monkeypatch.setattr(server, "_replace_owned_session", _boom)
        with pytest.raises(IdentityConfigError, match="AliasProvider"):
            server._sync_live_workspace()
        assert session_attempts == 1
        expected_digest = _live_credential_digest(server._live_dotenv_path)
        expected_key = _session_runtime_key(
            server._mapping, dotenv_path=server._live_dotenv_path
        )
        assert server._live_credential_digest == expected_digest
        assert server._live_credential_digest != startup_digest
        assert server._session_runtime_key == startup_session_key
        assert server._session_runtime_key != expected_key
        assert "notes" in {ident.name for ident in server._mapping.identities}
        rebuilt = server._pool.primary_adapter()._client
        assert rebuilt is not startup_client
        builds_after_failure = len(constructed)
        assert builds_after_failure > startup_builds
        found = server.call_tool(
            "mail.search_mail", {"query": "x", "identity": "notes"}
        )
        assert found.is_error is True
        assert session_attempts == 2
        assert len(constructed) == builds_after_failure
        assert server._pool.primary_adapter()._client is rebuilt
        monkeypatch.setattr(server, "_replace_owned_session", real_replace)
        recovered = server.call_tool("mail.search_mail", {"query": "x", "identity": "notes"})
        assert recovered.is_error is False
        assert server._session_runtime_key == expected_key
        assert len(constructed) == builds_after_failure
    finally:
        server.close()


class _InjectedSession:
    """Marker session for from_parts / injected-live regression tests."""

    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


def test_running_mcp_late_constructs_optional_session_after_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live dotenv MCP that started session-less must own a session after refresh."""
    # Isolate non-template session lifecycle from template proof requirements.
    monkeypatch.setattr("aliaster.mcp.template_workspace", lambda _: None)
    orch, token = _active(tmp_path)
    env_text = (orch.workspace / ".env").read_text(encoding="utf-8")
    assert "SIMPLELOGIN_API_KEY" not in env_text
    _mcp_env(monkeypatch, orch, token, alias_api_key=None)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    try:
        assert server._live_dotenv_path is not None
        assert server._owns_session is False
        assert server._session is None
        _enable_second_alias_domain(orch)
        orch.add_identity(name="notes", public_alias="notes@notes.example")
        env_text = (orch.workspace / ".env").read_text(encoding="utf-8")
        assert "notes.example" in env_text
        _re_preflight_activate_finalize(orch.workspace, token, monkeypatch)
        monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
        monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
        found = server.call_tool(
            "mail.search_mail", {"query": "x", "identity": "notes"}
        )
        assert found.is_error is False
        assert server._owns_session is True
        assert server._session is not None
        assert "notes.example" in server._session.policy.allowlist
        server._session.policy.assert_alias_allowed("notes@notes.example")
    finally:
        server.close()


def test_from_parts_injected_session_is_not_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Injected from_parts sessions stay put; live dotenv sync is skipped."""
    orch, _token = _active(tmp_path)
    store = CaseStore(orch.workspace / "cases.db")
    mapping = load_identities(orch.workspace / "identities.yaml")
    mapping.ensure_overlay(store)
    adapter = GmailAdapter(mapping, client=FakeGmailClient())
    injected = _InjectedSession()
    server = MailMcpServer.from_parts(
        mapping=mapping,
        store=store,
        adapter=adapter,
        agent="grok-bot",
        session=injected,
    )
    try:
        assert server._live_dotenv_path is None
        assert server._owns_session is False
        assert server._session is injected
        _enable_second_alias_domain(orch)
        orch.add_identity(name="notes", public_alias="notes@notes.example")
        found = server.call_tool(
            "mail.search_mail", {"query": "x", "identity": "shopping"}
        )
        assert found.is_error is False
        assert server._session is injected
        assert server._owns_session is False
        assert injected.closed is False
    finally:
        server.close()


def test_injected_live_session_is_not_replaced_when_allowlist_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """from_env(session=...) must not late-construct over the injected session."""
    # Injected-session ownership is independent of template credential proof.
    monkeypatch.setattr("aliaster.mcp.template_workspace", lambda _: None)
    orch, token = _active(tmp_path)
    _mcp_env(monkeypatch, orch, token, alias_api_key=None)
    monkeypatch.chdir(tmp_path)
    injected = _InjectedSession()
    server = MailMcpServer.from_env(session=injected)
    try:
        assert server._live_dotenv_path is not None
        assert server._owns_session is False
        assert server._session is injected
        _enable_second_alias_domain(orch)
        orch.add_identity(name="notes", public_alias="notes@notes.example")
        _re_preflight_activate_finalize(orch.workspace, token, monkeypatch)
        monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
        monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
        found = server.call_tool(
            "mail.search_mail", {"query": "x", "identity": "notes"}
        )
        assert found.is_error is False
        assert server._session is injected
        assert server._owns_session is False
        assert injected.closed is False
    finally:
        server.close()


def test_session_runtime_key_digests_alias_provider_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Session key hashes constructor creds; process env wins; raw secrets stay out."""
    from aliaster.template.fingerprint import live_credential_material

    orch, _token = _active(tmp_path)
    mapping = load_identities(orch.workspace / "identities.yaml")
    dotenv_path = orch.workspace / ".env"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-empty"))
    for name in _SESSION_CREDENTIAL_ENV:
        monkeypatch.delenv(name, raising=False)
    missing = _session_runtime_key(mapping, dotenv_path=dotenv_path)
    assert dict(missing[2]) == {name: "" for name in _SESSION_CREDENTIAL_ENV}

    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("ADDY_API_KEY", "   ")
    present = _session_runtime_key(mapping, dotenv_path=dotenv_path)
    assert present != missing
    present_creds = dict(present[2])
    sl_digest = _digest_session_env_value(CANARY_SECRET)
    assert present_creds["SIMPLELOGIN_API_KEY"] == sl_digest
    assert present_creds["ADDY_API_KEY"] == ""
    assert CANARY_SECRET not in repr(present)
    assert sl_digest in {digest for _name, digest in present[2]}

    dotenv_path.write_text(
        dotenv_path.read_text(encoding="utf-8") + "SIMPLELOGIN_API_KEY=from-dotenv-file\n",
        encoding="utf-8",
    )
    still_process = _session_runtime_key(mapping, dotenv_path=dotenv_path)
    assert dict(still_process[2])["SIMPLELOGIN_API_KEY"] == sl_digest
    monkeypatch.delenv("SIMPLELOGIN_API_KEY")
    from_file = _session_runtime_key(mapping, dotenv_path=dotenv_path)
    file_digest = _digest_session_env_value("from-dotenv-file")
    assert dict(from_file[2])["SIMPLELOGIN_API_KEY"] == file_digest
    assert "from-dotenv-file" not in repr(from_file)

    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "cf-token-not-real")
    monkeypatch.setenv("CLOUDFLARE_ACCOUNT_ID", "cf-account-test")
    monkeypatch.setenv("CLOUDFLARE_ZONE_ID", "cf-zone-test")
    with_cf = _session_runtime_key(mapping, dotenv_path=dotenv_path)
    assert with_cf != from_file
    cf_creds = dict(with_cf[2])
    assert cf_creds["CLOUDFLARE_API_TOKEN"] == _digest_session_env_value(
        "cf-token-not-real"
    )
    assert cf_creds["CLOUDFLARE_ACCOUNT_ID"] == _digest_session_env_value(
        "cf-account-test"
    )
    assert cf_creds["CLOUDFLARE_ZONE_ID"] == _digest_session_env_value("cf-zone-test")
    assert "cf-token-not-real" not in repr(with_cf)
    assert "cf-account-test" not in repr(with_cf)
    assert "cf-zone-test" not in repr(with_cf)

    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    material = live_credential_material(orch.workspace)
    blob = json.dumps(material)
    digest = hashlib.sha256(CANARY_SECRET.encode("utf-8")).hexdigest()
    assert material["alias_values"]["SIMPLELOGIN_API_KEY"] == digest
    assert CANARY_SECRET not in blob


def test_running_mcp_config_error_during_late_construct_stays_sessionless(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Allowlist change without API key: ConfigError, key advances, READ still works."""
    # Isolate non-template session lifecycle from template proof requirements.
    monkeypatch.setattr("aliaster.mcp.template_workspace", lambda _: None)
    orch, token = _active(tmp_path)
    env_text = (orch.workspace / ".env").read_text(encoding="utf-8")
    assert "SIMPLELOGIN_API_KEY" not in env_text
    _mcp_env(monkeypatch, orch, token, alias_api_key=None)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    try:
        assert server._live_dotenv_path is not None
        assert server._owns_session is False
        assert server._session is None
        startup_key = server._session_runtime_key
        _enable_second_alias_domain(orch)
        orch.add_identity(name="notes", public_alias="notes@notes.example")
        env_text = (orch.workspace / ".env").read_text(encoding="utf-8")
        assert "notes.example" in env_text
        _re_preflight_activate_finalize(orch.workspace, token, monkeypatch)
        monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
        server._sync_live_workspace()
        assert server._session is None
        assert server._owns_session is False
        assert server._session_runtime_key != startup_key
        found = server.call_tool(
            "mail.search_mail", {"query": "x", "identity": "notes"}
        )
        assert found.is_error is False
        assert server._session is None
        assert server._owns_session is False
        assert CANARY_SECRET not in repr(server._session_runtime_key)
    finally:
        server.close()


def test_running_mcp_late_constructs_after_credential_only_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """API-key-only change must late-construct after a failed allowlist adopt."""
    # Isolate non-template session lifecycle from template proof requirements.
    monkeypatch.setattr("aliaster.mcp.template_workspace", lambda _: None)
    orch, token = _active(tmp_path)
    env_text = (orch.workspace / ".env").read_text(encoding="utf-8")
    assert "SIMPLELOGIN_API_KEY" not in env_text
    _mcp_env(monkeypatch, orch, token, alias_api_key=None)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    try:
        assert server._live_dotenv_path is not None
        assert server._owns_session is False
        assert server._session is None
        startup_key = server._session_runtime_key
        _enable_second_alias_domain(orch)
        orch.add_identity(name="notes", public_alias="notes@notes.example")
        _re_preflight_activate_finalize(orch.workspace, token, monkeypatch)
        monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
        server._sync_live_workspace()
        assert server._session is None
        assert server._owns_session is False
        allowlist_key = server._session_runtime_key
        assert allowlist_key != startup_key
        gmail_digest = server._live_credential_digest
        monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
        found = server.call_tool(
            "mail.search_mail", {"query": "x", "identity": "notes"}
        )
        assert found.is_error is False
        assert server._owns_session is True
        assert server._session is not None
        assert server._session_runtime_key != allowlist_key
        assert server._live_credential_digest == gmail_digest
        sl_digest = _digest_session_env_value(CANARY_SECRET)
        assert dict(server._session_runtime_key[2])["SIMPLELOGIN_API_KEY"] == sl_digest
        assert CANARY_SECRET not in repr(server._session_runtime_key)
        assert "notes.example" in server._session.policy.allowlist
        server._session.policy.assert_alias_allowed("notes@notes.example")
    finally:
        server.close()


def _pin_changed_active(
    tmp_path: Path,
) -> tuple[TemplateOrchestrator, Path, str]:
    orch, token = _active(tmp_path)
    old_fp = str(orch.machine.selections.get("binding_proof_fingerprint") or "")
    assert old_fp
    recorder = RecordingInstaller()
    resumed = TemplateOrchestrator(
        orch.workspace, pin=REPLACEMENT_PIN, installer=recorder
    )
    snap = resumed.deploy()
    assert snap.state is TemplateState.ACTIVE
    assert snap.connector.enabled is False
    if resumed.machine.health is not None:
        assert resumed.machine.health.valid is False
    return resumed, token, old_fp


def test_active_pin_change_reprove_then_finalize(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    resumed, token, old_fp = _pin_changed_active(tmp_path)
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    pre = resumed.run_preflight(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert pre.connector.enabled is False
    health = pre.health
    assert health is None or health.ok is False or not health.valid

    snap = resumed.reprove_binding(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert snap.state is TemplateState.ACTIVE
    assert snap.connector.enabled is False
    assert resumed.machine.final_verification is False
    new_fp = str(resumed.machine.selections.get("binding_proof_fingerprint") or "")
    assert new_fp
    assert new_fp != old_fp
    assert new_fp == resumed._binding_fingerprint()
    audit = list(resumed.machine.selections.get("setup_audit") or [])
    reproved = [item for item in audit if item.get("event") == "binding_reproved"]
    pin_events = [
        item for item in reproved if item.get("pin_ref") == REPLACEMENT_PIN.ref
    ]
    assert len(pin_events) == 1
    blob = json.dumps(audit)
    assert CANARY_SECRET not in blob
    assert "refresh_token" not in blob

    pf = resumed.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert pf.state is TemplateState.ACTIVE
    assert pf.health is not None
    assert pf.health.ok is True
    assert pf.connector.enabled is False
    act = resumed.activate_identity(actor="grok-bot", reason="pin-upgrade")
    assert act.connector.enabled is False
    final = resumed.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert final.state is TemplateState.ACTIVE
    assert final.connector.enabled is True
    with pytest.raises(TemplateTransitionError, match="cannot select mail binding"):
        resumed.select_mail_binding(
            MODE_MATCH,
            environ={"GMAIL_OAUTH_TOKEN_PATH": str(token)},
        )


def test_reprove_binding_fails_closed_when_account_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    resumed, token, old_fp = _pin_changed_active(tmp_path)
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    audit_before = list(resumed.machine.selections.get("setup_audit") or [])
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        resumed.reprove_binding(
            environ=env, probe=_matching_probe("someone-else@example.net")
        )
    assert resumed.machine.state is TemplateState.ACTIVE
    assert resumed.machine.selections.get("binding_proof_fingerprint") == old_fp
    assert list(resumed.machine.selections.get("setup_audit") or []) == audit_before
    assert resumed.snapshot().connector.enabled is False


def test_reprove_binding_fails_closed_when_discovery_binding_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    resumed, token, old_fp = _pin_changed_active(tmp_path)
    changed = dict(DISCOVERY)
    changed["aliases"] = [
        {
            "address": "shop@aliases.example",
            "enabled": True,
            "destination_addresses": ["other@example.net"],
        }
    ]
    changed["destinations"] = [
        {
            "address": "other@example.net",
            "usable": True,
            "bound_aliases": ["shop@aliases.example"],
            "unavailable_reason": None,
        }
    ]
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: changed,
    )
    audit_before = list(resumed.machine.selections.get("setup_audit") or [])
    with pytest.raises(
        TemplateTransitionError,
        match="full reconfigure|proven|not in complete discovery",
    ):
        resumed.reprove_binding(
            environ={
                "SIMPLELOGIN_API_KEY": CANARY_SECRET,
                "GMAIL_OAUTH_TOKEN_PATH": str(token),
            },
            probe=_matching_probe("owner@example.net"),
        )
    assert resumed.machine.selections.get("binding_proof_fingerprint") == old_fp
    assert list(resumed.machine.selections.get("setup_audit") or []) == audit_before


def test_cli_reprove_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token, _old_fp = _pin_changed_active(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(token))
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )

    def _factory(workspace: str, pin=None) -> TemplateOrchestrator:
        del workspace, pin
        return orch

    with patch("aliaster.slctl.cli._template_orchestrator", side_effect=_factory):
        result = _runner.invoke(
            app,
            [
                "template",
                "reprove-binding",
                "--workspace",
                str(orch.workspace),
                "--json",
            ],
        )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["state"] == "ACTIVE"
    assert payload["connector"]["enabled"] is False
    assert CANARY_SECRET not in result.output


def test_mcp_from_install_mcp_env_resolves_credential_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _preflight_passed(
        tmp_path, mode="allow-all", allow_all_confirmed=True
    )
    orch.activate_identity(actor="grok-bot", reason="onboarding-activation")
    sl_file = tmp_path / "sl.key"
    sl_file.write_text(CANARY_SECRET, encoding="utf-8")
    sl_file.chmod(0o600)
    orch.finalize_activation(
        environ={
            "SIMPLELOGIN_API_KEY": CANARY_SECRET,
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "ALIASTER_AGENT": "grok-bot",
            "SIMPLELOGIN_API_KEY_FILE": str(sl_file),
        },
        probe=_matching_probe("owner@example.net"),
    )
    token.chmod(0o600)
    orch._capture_credential_files(
        {
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "SIMPLELOGIN_API_KEY_FILE": str(sl_file),
        }
    )
    orch._write_registration()
    orch.machine.persist()

    target = tmp_path / "cursor-mcp.json"
    orch.install_mcp(target)
    installed = json.loads(target.read_text(encoding="utf-8"))
    server_env = installed["mcpServers"][CURSOR_SERVER_NAME]["env"]
    assert set(server_env) <= {"ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"}
    blob = target.read_text(encoding="utf-8")
    assert CANARY_SECRET not in blob
    assert "credential_files" not in blob
    assert "SIMPLELOGIN_API_KEY" not in blob
    assert "GMAIL_OAUTH_TOKEN_PATH" not in blob

    registration = json.loads(
        (orch.workspace / ".aliaster" / "mcp-registration.json").read_text(
            encoding="utf-8"
        )
    )
    files = registration.get("credential_files") or {}
    assert files.get("GMAIL_OAUTH_TOKEN_PATH") == str(token)
    assert files.get("SIMPLELOGIN_API_KEY") == str(sl_file)
    assert CANARY_SECRET not in json.dumps(registration)

    monkeypatch.setenv("ALIASTER_CONFIG", str(orch.workspace / "identities.yaml"))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv("ALIASTER_CASES", str(orch.workspace / "cases.db"))
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "__absent__")
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", "__absent__")
    monkeypatch.delenv("SIMPLELOGIN_API_KEY")
    monkeypatch.delenv("SIMPLELOGIN_API_KEY_FILE", raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH")
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env(gmail_client=FakeGmailClient())
    try:
        assert server._session is not None
        assert CANARY_SECRET not in repr(server)
        assert CANARY_SECRET not in repr(server._session)
    finally:
        server.close()

    os.environ.pop("SIMPLELOGIN_API_KEY", None)
    os.environ.pop("GMAIL_OAUTH_TOKEN_PATH", None)
    sl_file.chmod(0o644)
    with pytest.raises(IdentityConfigError, match="group- or world-readable") as exc:
        MailMcpServer.from_env(gmail_client=FakeGmailClient())
    err = str(exc.value)
    assert CANARY_SECRET not in err
    assert "refresh_token" not in err
    assert str(sl_file) not in err


def test_captured_gmail_symlink_resolves_from_registration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#59 host symlink captured into registration must still resolve at MCP."""
    orch, token = _active(tmp_path)
    sl_file = tmp_path / "sl.key"
    sl_file.write_text(CANARY_SECRET, encoding="utf-8")
    sl_file.chmod(0o600)
    token.chmod(0o600)
    link = tmp_path / "injected-gmail.json"
    link.symlink_to(token)
    orch._capture_credential_files(
        {
            "GMAIL_OAUTH_TOKEN_PATH": str(link),
            "SIMPLELOGIN_API_KEY_FILE": str(sl_file),
        }
    )
    orch._write_registration()
    orch.machine.persist()
    registration = json.loads(
        (orch.workspace / ".aliaster" / "mcp-registration.json").read_text(
            encoding="utf-8"
        )
    )
    files = registration.get("credential_files") or {}
    assert files.get("GMAIL_OAUTH_TOKEN_PATH") == str(link)
    assert Path(files["GMAIL_OAUTH_TOKEN_PATH"]).is_symlink()

    monkeypatch.setenv("ALIASTER_CONFIG", str(orch.workspace / "identities.yaml"))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv("ALIASTER_CASES", str(orch.workspace / "cases.db"))
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    monkeypatch.delenv("SIMPLELOGIN_API_KEY_FILE", raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env(gmail_client=FakeGmailClient())
    try:
        assert os.environ.get("GMAIL_OAUTH_TOKEN_PATH") == str(link)
        assert server._session is not None
    finally:
        server.close()


def _tamper_identities(workspace: Path, mutate) -> None:
    path = workspace / "identities.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    mutate(doc)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def _reprove_env(token: Path) -> dict[str, str]:
    return {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }


def test_mcp_from_env_well_known_gmail_without_cache_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import well_known_credential_path

    orch, token = _active(tmp_path)
    orch.machine.selections.pop("gmail_account_binding", None)
    orch.machine.persist()
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    known = well_known_credential_path("GMAIL_OAUTH_TOKEN_PATH")
    assert known is not None
    known.parent.mkdir(parents=True)
    known.write_bytes(token.read_bytes())
    known.chmod(0o600)
    _mcp_env(monkeypatch, orch, known)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(IdentityConfigError, match="not bound"):
        MailMcpServer.from_env()


def test_refresh_file_credentials_uses_remembered_gmail_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _active(tmp_path)
    _mcp_env(monkeypatch, orch, token)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    try:
        startup = server._gmail_token_digest
        assert startup
        seen: list[str] = []

        def _profile(_environ, **_kwargs):
            seen.append("live")
            return "owner@example.net"

        monkeypatch.setattr(
            "aliaster.gmail_live.fetch_authorized_user_profile_email", _profile
        )
        server._refresh_file_credentials()
        assert seen == []
        _rotate_gmail_token(token, refresh_token="same-account-rotated-refresh-token")
        token.chmod(0o600)
        server._refresh_file_credentials()
        assert seen == ["live"]
        assert server._gmail_token_digest != startup
        server._refresh_file_credentials()
        assert seen == ["live"]
    finally:
        server.close()


def test_refresh_retries_gmail_recheck_after_failed_live_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _active(tmp_path)
    _mcp_env(monkeypatch, orch, token)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    try:
        startup = server._gmail_token_digest
        assert startup
        seen: list[str] = []

        def _profile(_environ, **_kwargs):
            seen.append("live")
            if len(seen) == 1:
                return "other@example.net"
            return "owner@example.net"

        monkeypatch.setattr(
            "aliaster.gmail_live.fetch_authorized_user_profile_email", _profile
        )
        _rotate_gmail_token(token, refresh_token="same-account-rotated-refresh-token")
        token.chmod(0o600)
        with pytest.raises(IdentityConfigError, match="does not match"):
            server._refresh_file_credentials()
        assert seen == ["live"]
        assert server._gmail_token_digest == startup
        server._refresh_file_credentials()
        assert seen == ["live", "live"]
        assert server._gmail_token_digest != startup
    finally:
        server.close()


def test_reprove_binding_fails_closed_when_registry_state_diverges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.lifecycle import STATE_CREATED
    from aliaster.registry import default_identity_id

    resumed, token, old_fp = _pin_changed_active(tmp_path)
    store = CaseStore(resumed.workspace / "cases.db")
    try:
        ident = default_identity_id("shopping")
        row = store.get_identity_state(ident)
        assert row is not None
        store.upsert_identity_state(
            ident, state=STATE_CREATED, version=int(row["version"])
        )
    finally:
        store.close()
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        resumed.reprove_binding(
            environ=_reprove_env(token),
            probe=_matching_probe("owner@example.net"),
        )
    assert resumed.machine.selections.get("binding_proof_fingerprint") == old_fp


def test_reprove_binding_fails_closed_on_extra_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    resumed, token, old_fp = _pin_changed_active(tmp_path)

    def _extra(doc: dict) -> None:
        doc["identities"]["intruder"] = {
            "alias": "evil@aliases.example",
            "mailbox": "forwarding",
            "transport": "gmail-a",
            "send_mode": "allow",
            "state": "CREATED",
        }

    _tamper_identities(resumed.workspace, _extra)
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        resumed.reprove_binding(
            environ=_reprove_env(token),
            probe=_matching_probe("owner@example.net"),
        )
    assert resumed.machine.selections.get("binding_proof_fingerprint") == old_fp


def test_reprove_binding_fails_closed_when_transport_or_forwarding_cleared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    resumed, token, old_fp = _pin_changed_active(tmp_path)

    def _clear_transport(doc: dict) -> None:
        doc["identities"]["shopping"]["transport"] = ""

    _tamper_identities(resumed.workspace, _clear_transport)
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        resumed.reprove_binding(
            environ=_reprove_env(token),
            probe=_matching_probe("owner@example.net"),
        )
    assert resumed.machine.selections.get("binding_proof_fingerprint") == old_fp

    resumed2, token2, old_fp2 = _pin_changed_active(tmp_path / "fwd")

    def _clear_dest(doc: dict) -> None:
        doc["mailboxes"]["forwarding"]["email"] = ""

    _tamper_identities(resumed2.workspace, _clear_dest)
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        resumed2.reprove_binding(
            environ=_reprove_env(token2),
            probe=_matching_probe("owner@example.net"),
        )
    assert resumed2.machine.selections.get("binding_proof_fingerprint") == old_fp2


def test_reprove_binding_fails_closed_on_policy_and_grant_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    resumed, token, old_fp = _pin_changed_active(tmp_path)

    def _quota(doc: dict) -> None:
        doc["policy"]["daily_quota"]["default"] = 99

    _tamper_identities(resumed.workspace, _quota)
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        resumed.reprove_binding(
            environ=_reprove_env(token),
            probe=_matching_probe("owner@example.net"),
        )
    assert resumed.machine.selections.get("binding_proof_fingerprint") == old_fp

    resumed2, token2, old_fp2 = _pin_changed_active(tmp_path / "grants")

    def _grants(doc: dict) -> None:
        grants = doc["policy"]["grants"]["grok-bot"]
        if "SEND" not in grants:
            grants.append("SEND")

    _tamper_identities(resumed2.workspace, _grants)
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        resumed2.reprove_binding(
            environ=_reprove_env(token2),
            probe=_matching_probe("owner@example.net"),
        )
    assert resumed2.machine.selections.get("binding_proof_fingerprint") == old_fp2

    resumed3, token3, old_fp3 = _pin_changed_active(tmp_path / "send")

    def _send_mode(doc: dict) -> None:
        doc["identities"]["shopping"]["send_mode"] = "allow"

    _tamper_identities(resumed3.workspace, _send_mode)
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        resumed3.reprove_binding(
            environ=_reprove_env(token3),
            probe=_matching_probe("owner@example.net"),
        )
    assert resumed3.machine.selections.get("binding_proof_fingerprint") == old_fp3


def test_reprove_binding_fails_closed_when_fake_flag_cannot_prove(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    resumed, token, old_fp = _pin_changed_active(tmp_path)
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    env = _reprove_env(token)
    env["ALIASTER_GMAIL_FAKE"] = "1"
    audit_before = list(resumed.machine.selections.get("setup_audit") or [])
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        resumed.reprove_binding(environ=env)
    assert resumed.machine.selections.get("binding_proof_fingerprint") == old_fp
    assert list(resumed.machine.selections.get("setup_audit") or []) == audit_before


def test_reprove_binding_resets_intermediate_gate_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _preflight_passed(tmp_path)
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    snap = orch.reprove_binding(
        environ=_reprove_env(token),
        probe=_matching_probe("owner@example.net"),
    )
    assert snap.state is TemplateState.CONFIGURED
    assert orch.machine.final_verification is False
    assert snap.connector.enabled is False

    orch2, token2 = _preflight_passed(tmp_path / "activated")
    orch2.activate_identity(actor="grok-bot", reason="onboarding-activation")
    assert orch2.machine.state is TemplateState.IDENTITY_ACTIVATED
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    snap2 = orch2.reprove_binding(
        environ=_reprove_env(token2),
        probe=_matching_probe("owner@example.net"),
    )
    assert snap2.state is TemplateState.CONFIGURED
    assert orch2.machine.final_verification is False


def test_preflight_finalize_doctor_resolve_credential_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.doctor import PROFILE_GROKBOT, run_doctor

    resumed, token, _old_fp = _pin_changed_active(tmp_path)
    sl_file = tmp_path / "sl.key"
    sl_file.write_text(CANARY_SECRET, encoding="utf-8")
    sl_file.chmod(0o600)
    token.chmod(0o600)
    env = {
        "SIMPLELOGIN_API_KEY_FILE": str(sl_file),
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    snap = resumed.reprove_binding(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert snap.connector.enabled is False
    report = run_doctor(
        config_path=resumed.workspace / "identities.yaml",
        dotenv_path=resumed.workspace / ".env",
        profile=PROFILE_GROKBOT,
        target_state="ACTIVE",
        probe=_matching_probe("owner@example.net"),
        workspace=resumed.workspace,
        selections=resumed.machine.selections,
        vault_revisions=resumed.machine.vault_bindings,
        pin_ref=resumed.machine.pin.ref if resumed.machine.pin is not None else None,
        environ=env,
    )
    assert report.ok is True
    pf = resumed.run_preflight(environ=env, probe=_matching_probe("owner@example.net"))
    assert pf.health is not None and pf.health.ok is True
    resumed.activate_identity(actor="grok-bot", reason="pin-upgrade")
    final = resumed.finalize_activation(
        environ=env, probe=_matching_probe("owner@example.net")
    )
    assert final.connector.enabled is True
    blob = json.dumps(final.to_dict())
    assert CANARY_SECRET not in blob


def test_running_mcp_rebuilds_session_after_file_credential_rotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _active(tmp_path)
    sl_file = tmp_path / "sl.key"
    sl_file.write_text(CANARY_SECRET, encoding="utf-8")
    sl_file.chmod(0o600)
    token.chmod(0o600)
    orch._capture_credential_files(
        {
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "SIMPLELOGIN_API_KEY_FILE": str(sl_file),
        }
    )
    orch._write_registration()
    orch.machine.persist()
    monkeypatch.setenv("ALIASTER_CONFIG", str(orch.workspace / "identities.yaml"))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv("ALIASTER_CASES", str(orch.workspace / "cases.db"))
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    monkeypatch.delenv("SIMPLELOGIN_API_KEY_FILE", raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env(gmail_client=FakeGmailClient())
    try:
        assert server._session is not None
        startup_key = server._session_runtime_key
        sl_digest = dict(startup_key[2])["SIMPLELOGIN_API_KEY"]
        assert sl_digest == _digest_session_env_value(CANARY_SECRET)
        sl_file.write_text("rotated-file-secret", encoding="utf-8")
        sl_file.chmod(0o600)
        with pytest.raises(IdentityConfigError, match="gate is closed"):
            server._sync_live_workspace()
        assert CANARY_SECRET not in repr(startup_key)
        assert "rotated-file-secret" not in repr(startup_key)
    finally:
        server.close()


def test_running_mcp_late_constructs_after_file_credential_appears(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _active(tmp_path)
    token.chmod(0o600)
    orch._capture_credential_files({"GMAIL_OAUTH_TOKEN_PATH": str(token)})
    orch._write_registration()
    orch.machine.persist()
    _mcp_env(monkeypatch, orch, token, alias_api_key=None)
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.chdir(tmp_path)
    sl_file = tmp_path / "late.key"
    with pytest.raises(IdentityConfigError, match="gate is closed"):
        MailMcpServer.from_env(gmail_client=FakeGmailClient())
    sl_file.write_text(CANARY_SECRET, encoding="utf-8")
    sl_file.chmod(0o600)
    orch._capture_credential_files(
        {
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "SIMPLELOGIN_API_KEY_FILE": str(sl_file),
        }
    )
    orch._write_registration()
    orch.machine.persist()
    server = MailMcpServer.from_env(gmail_client=FakeGmailClient())
    try:
        found = server.call_tool(
            "mail.search_mail", {"query": "x", "identity": "shopping"}
        )
        assert found.is_error is False
        assert server._owns_session is True
        assert server._session is not None
        assert dict(server._session_runtime_key[2])[
            "SIMPLELOGIN_API_KEY"
        ] == _digest_session_env_value(CANARY_SECRET)
        assert CANARY_SECRET not in repr(server._session_runtime_key)
    finally:
        server.close()


def test_workspace_fingerprint_empty_quoted_env_is_unset(tmp_path: Path) -> None:
    from aliaster.template.fingerprint import workspace_fingerprint_material

    (tmp_path / ".env").write_text('SIMPLELOGIN_API_KEY=""\n', encoding="utf-8")
    material = workspace_fingerprint_material(tmp_path, pin_ref="abc")
    assert material["secret_presence"].get("SIMPLELOGIN_API_KEY") is not True
    assert CANARY_SECRET not in json.dumps(material)


def test_reprove_binding_fails_closed_on_catalog_and_forwarding_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    resumed, token, old_fp = _pin_changed_active(tmp_path)

    def _empty_driver(doc: dict) -> None:
        transports = doc.get("transports") or {}
        for body in transports.values():
            if isinstance(body, dict):
                body["driver"] = ""

    _tamper_identities(resumed.workspace, _empty_driver)
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        resumed.reprove_binding(
            environ=_reprove_env(token),
            probe=_matching_probe("owner@example.net"),
        )
    assert resumed.machine.selections.get("binding_proof_fingerprint") == old_fp

    resumed2, token2, old_fp2 = _pin_changed_active(tmp_path / "fwd-provider")

    def _clear_provider(doc: dict) -> None:
        doc["mailboxes"]["forwarding"]["provider"] = ""

    _tamper_identities(resumed2.workspace, _clear_provider)
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )
    with pytest.raises(TemplateTransitionError, match="full reconfigure"):
        resumed2.reprove_binding(
            environ=_reprove_env(token2),
            probe=_matching_probe("owner@example.net"),
        )
    assert resumed2.machine.selections.get("binding_proof_fingerprint") == old_fp2


def test_reprove_binding_rolls_back_on_registration_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    resumed, token, old_fp = _pin_changed_active(tmp_path)
    monkeypatch.setattr(
        "aliaster.discovery.discover_alias_provider",
        lambda *args, **kwargs: dict(DISCOVERY),
    )

    def _boom() -> None:
        raise RuntimeError("registration failed")

    monkeypatch.setattr(resumed, "_write_registration", _boom)
    audit_before = list(resumed.machine.selections.get("setup_audit") or [])
    with pytest.raises(RuntimeError, match="registration failed"):
        resumed.reprove_binding(
            environ=_reprove_env(token),
            probe=_matching_probe("owner@example.net"),
        )
    assert resumed.machine.selections.get("binding_proof_fingerprint") == old_fp
    assert list(resumed.machine.selections.get("setup_audit") or []) == audit_before


def test_live_credential_material_includes_alias_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.template.fingerprint import live_credential_material

    workspace = tmp_path / "bot"
    workspace.mkdir()
    key = tmp_path / "sl.key"
    key.write_text(CANARY_SECRET, encoding="utf-8")
    key.chmod(0o600)
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    material = live_credential_material(
        workspace,
        environ={"SIMPLELOGIN_API_KEY_FILE": str(key)},
    )
    digest = hashlib.sha256(CANARY_SECRET.encode("utf-8")).hexdigest()
    assert material["alias_values"]["SIMPLELOGIN_API_KEY"] == digest
    assert CANARY_SECRET not in json.dumps(material)


def test_health_is_valid_checks_alias_provider_fingerprint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _active(tmp_path)
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(token))
    assert orch.machine.health_is_valid() is True
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "rotated-alias-key")
    assert orch.machine.health_is_valid() is False


def test_credential_environ_merges_dotenv_gmail_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _active(tmp_path)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    env_path = orch.workspace / ".env"
    existing = env_path.read_text(encoding="utf-8") if env_path.is_file() else ""
    env_path.write_text(
        existing
        + f"\nGMAIL_OAUTH_TOKEN_PATH={token}\nSIMPLELOGIN_API_KEY=dotenv-secret\n",
        encoding="utf-8",
    )
    source = orch._credential_environ({}, merge_process=False)
    assert source["GMAIL_OAUTH_TOKEN_PATH"] == str(token)
    assert source.get("SIMPLELOGIN_API_KEY") != "dotenv-secret"
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", "")
    denied = orch._credential_environ({}, merge_process=True)
    assert not str(denied.get("GMAIL_OAUTH_TOKEN_PATH") or "").strip()


def test_refresh_file_credentials_falls_back_to_google_application_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, token = _active(tmp_path)
    monkeypatch.setenv("ALIASTER_CONFIG", str(orch.workspace / "identities.yaml"))
    monkeypatch.setenv(AGENT_ENV, "grok-bot")
    monkeypatch.setenv("ALIASTER_CASES", str(orch.workspace / "cases.db"))
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(token))
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv(GMAIL_FAKE_ENV, raising=False)
    monkeypatch.setattr(
        "aliaster.gmail.gmail_client_from_env", lambda **_: FakeGmailClient()
    )
    monkeypatch.chdir(tmp_path)
    server = MailMcpServer.from_env()
    try:
        startup = server._gmail_token_digest
        assert startup
        monkeypatch.setattr(
            "aliaster.gmail_live.fetch_authorized_user_profile_email",
            lambda _environ, **_kwargs: "owner@example.net",
        )
        _rotate_gmail_token(token, refresh_token="same-account-rotated-refresh-token")
        token.chmod(0o600)
        server._refresh_file_credentials()
        assert server._gmail_token_digest != startup
    finally:
        server.close()


