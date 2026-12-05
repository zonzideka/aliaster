"""Slice 2: provider-first flow, encrypted secret handoff, redaction canaries."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from aliaster.agent import MAIL_MCP_TOOLS
from aliaster.slctl.cli import app
from aliaster.template import (
    TemplateError,
    TemplateNotConfirmedError,
    TemplateOrchestrator,
    TemplateSecretError,
    TemplateState,
    TemplateTransitionError,
    template_definition,
)
from aliaster.template.prompt import EARLY_QUESTION_NEEDLES, early_question_keys
from aliaster.template.redact import HostLog, exception_message, raise_secret_free, run_redacted
from aliaster.template.secrets import read_process_secret, vault_placeholder
from aliaster.template.states import (
    PROVIDER_VAULT_ENV_KEYS,
    VAULT_CONSUMERS,
    provider_vault_env_key,
)
from tests.helpers import RecordingInstaller
from tests.test_template_orchestrator import TEST_PIN, _deployed, _orch

_runner = CliRunner()

CANARY_SECRET = "canary-secret-value-do-not-persist"
CANARY_OTHER = "other-provider-canary-do-not-persist"

_PROVIDER_IDS = ("simplelogin", "addy", "cloudflare")


def _scan_workspace_for_canary(workspace: Path, canary: str) -> list[str]:
    hits: list[str] = []
    if not workspace.exists():
        return hits
    for path in workspace.rglob("*"):
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            try:
                raw = path.read_bytes()
            except OSError:
                continue
            if canary.encode("utf-8") in raw:
                hits.append(str(path))
            continue
        if canary in text:
            hits.append(str(path))
    return hits


def _bind(
    orch: TemplateOrchestrator,
    *,
    provider: str = "simplelogin",
    canary: str = CANARY_SECRET,
    revision: str = "rev-1",
    environ: dict[str, str] | None = None,
) -> None:
    if orch.machine.state is TemplateState.DEPLOYED:
        orch.select_provider(provider)
    env_name = provider_vault_env_key(provider)
    env = {env_name: canary} if environ is None else environ
    orch.bind_provider_secret(vault_revision=revision, environ=env)


def test_first_post_deploy_prompt_is_provider_not_later_questions(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    prompt = orch.next_prompt()
    assert prompt is not None
    assert prompt["id"] == "choose_provider"
    assert prompt["kind"] == "select"
    assert prompt["encrypted"] is False
    assert prompt["target_state"] == "PROVIDER_SELECTED"
    assert prompt["fields"] == []
    option_ids = [item["id"] for item in prompt["options"]]
    assert option_ids == ["simplelogin", "addy", "cloudflare"]
    assert early_question_keys(prompt) == []
    blob = json.dumps(prompt)
    for needle in (
        "CLOUDFLARE_ZONE_ID",
        "CLOUDFLARE_ACCOUNT_ID",
        "ALIASTER_DOMAIN_ALLOWLIST",
        "identity_name",
        "forwarding_destination",
    ):
        assert needle not in blob
    assert orch.snapshot().connector.enabled is False


def test_no_later_questions_before_provider_and_secret(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    assert early_question_keys(orch.next_prompt()) == []
    orch.select_provider("simplelogin")
    prompt = orch.next_prompt()
    assert prompt is not None
    assert prompt["kind"] == "encrypted_text"
    assert prompt["env_name"] == "SIMPLELOGIN_API_KEY"
    assert [fld["key"] for fld in prompt["fields"]] == ["SIMPLELOGIN_API_KEY"]
    assert all(fld.get("secret") is True for fld in prompt["fields"])
    assert early_question_keys(prompt) == []
    _ = EARLY_QUESTION_NEEDLES
    assert orch.snapshot().state is TemplateState.PROVIDER_SELECTED
    assert "alias" not in orch.machine.selections
    assert "forwarding_destination" not in orch.machine.selections
    assert "identity_name" not in orch.machine.selections
    assert "principal" not in orch.machine.selections
    assert "recipient_policy_mode" not in orch.machine.selections


@pytest.mark.parametrize("provider", _PROVIDER_IDS)
def test_only_selected_provider_credential_is_requested(
    tmp_path: Path, provider: str
) -> None:
    orch, _, _ = _deployed(tmp_path)
    orch.select_provider(provider)
    expected = provider_vault_env_key(provider)
    prompt = orch.next_prompt()
    assert prompt is not None
    assert prompt["env_name"] == expected
    assert [fld["key"] for fld in prompt["fields"]] == [expected]
    others = set(PROVIDER_VAULT_ENV_KEYS.values()) - {expected}
    blob = json.dumps(prompt)
    for name in others:
        assert name not in blob
    assert orch.secret_requests == [expected]


@pytest.mark.parametrize("provider", _PROVIDER_IDS)
def test_only_selected_provider_secret_is_injected(
    tmp_path: Path, provider: str
) -> None:
    orch, _, _ = _deployed(tmp_path)
    expected = provider_vault_env_key(provider)
    host_vault = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "ADDY_API_KEY": CANARY_OTHER,
        "CLOUDFLARE_API_TOKEN": CANARY_OTHER,
    }
    _bind(orch, provider=provider, canary=host_vault[expected])
    for consumer in VAULT_CONSUMERS:
        env = orch.consumer_env(consumer, host_vault=host_vault)
        assert env[expected] == host_vault[expected]
        for name in set(PROVIDER_VAULT_ENV_KEYS.values()) - {expected}:
            assert name not in env


def test_missing_and_empty_secret_fail_before_provider_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("provider API must not be called")

    monkeypatch.setattr(httpx.Client, "request", boom)
    monkeypatch.setattr(httpx.Client, "send", boom)

    orch, _, _ = _deployed(tmp_path)
    orch.select_provider("simplelogin")
    env_file = orch.workspace / ".env"
    env_file.write_text(f"SIMPLELOGIN_API_KEY={CANARY_SECRET}\n", encoding="utf-8")

    with pytest.raises(TemplateSecretError, match="missing or empty"):
        orch.bind_provider_secret(vault_revision="rev-1", environ={})
    with pytest.raises(TemplateSecretError, match="missing or empty"):
        orch.bind_provider_secret(
            vault_revision="rev-1", environ={"SIMPLELOGIN_API_KEY": ""}
        )
    with pytest.raises(TemplateSecretError, match="missing or empty"):
        orch.bind_provider_secret(
            vault_revision="rev-1", environ={"SIMPLELOGIN_API_KEY": "   "}
        )
    assert orch.snapshot().state is TemplateState.PROVIDER_SELECTED
    assert orch.provider_api_calls == []
    assert orch.machine.vault_bindings == {}
    answers = orch.workspace / "answers.json"
    if answers.is_file():
        assert CANARY_SECRET not in answers.read_text(encoding="utf-8")
        payload = json.loads(answers.read_text(encoding="utf-8"))
        assert payload.get("secrets_in_vault") is False
        assert payload.get("vault_bindings") == {}


def test_successful_bind_still_does_not_call_provider_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("provider API must not be called")

    monkeypatch.setattr(httpx.Client, "request", boom)
    monkeypatch.setattr(httpx.Client, "send", boom)
    orch, _, _ = _deployed(tmp_path)
    _bind(orch)
    assert orch.snapshot().state is TemplateState.PROVIDER_SECRET_BOUND
    assert orch.provider_api_calls == []
    assert orch.snapshot().state is TemplateState.PROVIDER_SECRET_BOUND


def test_wrong_provider_vault_binding_is_rejected(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    orch.select_provider("addy")
    with pytest.raises(TemplateSecretError, match="selected provider"):
        orch.bind_provider_secret(
            vault_revision="rev-1",
            vault_binding="SIMPLELOGIN_API_KEY",
            environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET, "ADDY_API_KEY": CANARY_OTHER},
        )
    assert orch.snapshot().state is TemplateState.PROVIDER_SELECTED
    assert orch.machine.vault_bindings == {}


def test_secret_argument_is_rejected_and_redacted(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    orch.select_provider("simplelogin")
    with pytest.raises(TemplateSecretError, match="process environment") as excinfo:
        orch.bind_provider_secret(
            vault_revision="rev-1",
            secret=CANARY_SECRET,  # type: ignore[call-arg]
        )
    assert CANARY_SECRET not in str(excinfo.value)
    assert CANARY_SECRET not in repr(excinfo.value)
    assert orch.snapshot().state is TemplateState.PROVIDER_SELECTED


def test_canary_absent_from_argv_files_logs_json_exceptions_and_git(
    tmp_path: Path,
) -> None:
    orch, _, _ = _deployed(tmp_path)
    _bind(orch, revision="rev-canary")
    workspace = orch.workspace

    hits = _scan_workspace_for_canary(workspace, CANARY_SECRET)
    assert hits == [], hits

    snap = orch.snapshot()
    blob = json.dumps(snap.to_dict())
    assert CANARY_SECRET not in blob
    assert snap.vault_bindings == {"SIMPLELOGIN_API_KEY": "rev-canary"}
    assert snap.next_prompt is not None
    assert snap.next_prompt["kind"] == "action"
    assert snap.next_prompt["id"] == "discover_provider"
    assert snap.next_prompt.get("free_text_destination") is False

    answers = json.loads((workspace / "answers.json").read_text(encoding="utf-8"))
    assert answers["secrets_in_vault"] is True
    assert answers["env"] == {}
    assert answers["vault_bindings"] == {"SIMPLELOGIN_API_KEY": "rev-canary"}
    assert CANARY_SECRET not in json.dumps(answers)

    state_text = (workspace / ".aliaster" / "state.json").read_text(encoding="utf-8")
    assert CANARY_SECRET not in state_text
    reg = json.loads(
        (workspace / ".aliaster" / "mcp-registration.json").read_text(encoding="utf-8")
    )
    assert reg["env"]["SIMPLELOGIN_API_KEY"] == vault_placeholder("SIMPLELOGIN_API_KEY")
    assert CANARY_SECRET not in json.dumps(reg)
    assert not (workspace / "identities.yaml").exists()
    env_path = workspace / ".env"
    assert not env_path.exists()

    for line in orch.host_log.lines:
        assert CANARY_SECRET not in line

    specs = [orch.launch_spec(consumer) for consumer in VAULT_CONSUMERS]
    names = [tuple(spec["env_names"]) for spec in specs]
    assert names[0] == ("SIMPLELOGIN_API_KEY",)
    assert names[1] == names[0] == names[2]
    for spec in specs:
        joined = " ".join(spec["argv"])
        assert CANARY_SECRET not in joined
        assert CANARY_SECRET not in json.dumps(spec)

    host_vault = {"SIMPLELOGIN_API_KEY": CANARY_SECRET}
    injected = [orch.consumer_env(c, host_vault=host_vault) for c in VAULT_CONSUMERS]
    assert injected[0]["SIMPLELOGIN_API_KEY"] == CANARY_SECRET
    assert injected[1]["SIMPLELOGIN_API_KEY"] == injected[0]["SIMPLELOGIN_API_KEY"]
    assert injected[2]["SIMPLELOGIN_API_KEY"] == injected[0]["SIMPLELOGIN_API_KEY"]
    assert not env_path.exists()

    log = HostLog(secrets=[CANARY_SECRET])
    result = run_redacted(
        [
            sys.executable,
            "-c",
            "import os; print(os.environ['SIMPLELOGIN_API_KEY'])",
        ],
        env={**os.environ, "SIMPLELOGIN_API_KEY": CANARY_SECRET},
        secrets=[CANARY_SECRET],
        log=log,
    )
    assert CANARY_SECRET not in result.stdout
    assert "***" in result.stdout
    assert CANARY_SECRET not in " ".join(result.argv)
    assert all(CANARY_SECRET not in line for line in log.lines)

    with pytest.raises(TemplateSecretError, match="argv"):
        run_redacted(
            [sys.executable, "-c", f"print({CANARY_SECRET!r})"],
            secrets=[CANARY_SECRET],
        )

    try:
        raise RuntimeError(f"auth failed: {CANARY_SECRET}")
    except RuntimeError as exc:
        assert CANARY_SECRET not in exception_message(exc, [CANARY_SECRET])
        with pytest.raises(Exception) as wrapped:
            raise_secret_free(exc, [CANARY_SECRET])
        assert CANARY_SECRET not in str(wrapped.value)
        assert wrapped.value.__cause__ is None

    subprocess.run(
        ["git", "init"], cwd=workspace, check=True, capture_output=True, text=True
    )
    subprocess.run(
        ["git", "add", "-A"], cwd=workspace, check=True, capture_output=True, text=True
    )
    status = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=workspace,
        check=True,
        capture_output=True,
        text=True,
    )
    diff = subprocess.run(
        ["git", "diff", "--cached"],
        cwd=workspace,
        check=True,
        capture_output=True,
        text=True,
    )
    assert CANARY_SECRET not in status.stdout
    assert CANARY_SECRET not in status.stderr
    assert CANARY_SECRET not in diff.stdout
    assert CANARY_SECRET not in diff.stderr


def test_process_env_wins_and_is_not_copied_into_dotenv(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    env_file = orch.workspace / ".env"
    env_file.write_text("SIMPLELOGIN_API_KEY=from-dotenv-file\n", encoding="utf-8")
    before = env_file.read_bytes()
    _bind(orch, canary=CANARY_SECRET)
    assert env_file.read_bytes() == before
    env = orch.consumer_env(
        "mcp",
        host_vault={"SIMPLELOGIN_API_KEY": CANARY_SECRET},
    )
    assert env["SIMPLELOGIN_API_KEY"] == CANARY_SECRET
    assert "from-dotenv-file" not in env["SIMPLELOGIN_API_KEY"]


def test_vault_revision_cannot_be_the_secret(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    orch.select_provider("simplelogin")
    with pytest.raises(TemplateSecretError, match="revision"):
        orch.bind_provider_secret(
            vault_revision=CANARY_SECRET,
            environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET},
        )
    assert orch.snapshot().state is TemplateState.PROVIDER_SELECTED
    hits = _scan_workspace_for_canary(orch.workspace, CANARY_SECRET)
    generated = [
        h
        for h in hits
        if h.endswith("answers.json")
        or h.endswith("state.json")
        or "mcp-registration" in h
    ]
    assert generated == []


def test_select_provider_before_deploy_is_rejected(tmp_path: Path) -> None:
    orch, inst, _ = _orch(tmp_path)
    with pytest.raises(TemplateNotConfirmedError):
        orch.select_provider("simplelogin")
    orch.confirm()
    with pytest.raises(TemplateTransitionError, match="deploy"):
        orch.select_provider("simplelogin")
    assert inst.operations == []
    assert orch.secret_requests == []


def test_mcp_catalog_unchanged_and_no_discovery_tool(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _bind(orch)
    snap = orch.snapshot()
    assert tuple(snap.connector.tools) == MAIL_MCP_TOOLS
    assert snap.connector.enabled is False
    definition = template_definition()
    assert definition["mcp_tools"] == list(MAIL_MCP_TOOLS)
    assert "discover" not in json.dumps(definition["mcp_tools"])
    from aliaster.mail_contract import list_mail_tools

    assert [tool["name"] for tool in list_mail_tools()] == list(MAIL_MCP_TOOLS)


def test_template_definition_lists_encrypted_provider_inputs() -> None:
    payload = template_definition()
    inputs = payload["provider_secret_inputs"]
    assert inputs["simplelogin"]["env_name"] == "SIMPLELOGIN_API_KEY"
    assert inputs["simplelogin"]["control"] == "encrypted_text"
    assert inputs["addy"]["env_name"] == "ADDY_API_KEY"
    assert inputs["cloudflare"]["env_name"] == "CLOUDFLARE_API_TOKEN"
    assert payload["vault_consumers"] == ["discovery", "doctor", "mcp"]
    assert "integrations/grokbot/connector.json" in payload["extension_points"]["later_slices"]


def test_cli_next_prompt_human_prints_when_prompt_exists(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    workspace = str(orch.workspace)
    human = _runner.invoke(
        app, ["template", "next-prompt", "--workspace", workspace, "--human"]
    )
    assert human.exit_code == 0, human.stdout
    assert "choose_provider -> PROVIDER_SELECTED" in human.stdout
    assert '"id"' not in human.stdout
    as_json = _runner.invoke(
        app, ["template", "next-prompt", "--workspace", workspace, "--json"]
    )
    assert as_json.exit_code == 0, as_json.stdout
    payload = json.loads(as_json.stdout)
    assert payload["id"] == "choose_provider"
    assert payload["target_state"] == "PROVIDER_SELECTED"


def test_launch_spec_does_not_invent_a_provider_before_selection(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    doctor = orch.launch_spec("doctor")
    assert "--provider" not in doctor["argv"]
    assert "simplelogin" not in doctor["argv"]
    assert doctor["argv"][1:6] == [
        "doctor",
        "--profile",
        "grokbot",
        "--target-state",
        "ACTIVE",
    ]
    mcp = orch.launch_spec("mcp")
    assert "--provider" not in mcp["argv"]
    with pytest.raises(TemplateError, match="provider must be selected"):
        orch.launch_spec("discovery")
    orch.select_provider("addy")
    spec = orch.launch_spec("discovery")
    assert spec["argv"][-3:] == ["--provider", "addy", "--json"]
    assert "simplelogin" not in spec["argv"]


def test_cli_select_and_bind_do_not_put_secret_on_argv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _, _ = _deployed(tmp_path)
    workspace = str(orch.workspace)
    select = _runner.invoke(
        app,
        [
            "template",
            "select-provider",
            "simplelogin",
            "--workspace",
            workspace,
            "--json",
        ],
    )
    assert select.exit_code == 0, select.stdout
    payload = json.loads(select.stdout)
    assert payload["state"] == "PROVIDER_SELECTED"
    assert payload["next_prompt"]["env_name"] == "SIMPLELOGIN_API_KEY"
    assert CANARY_SECRET not in select.stdout

    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    bind = _runner.invoke(
        app,
        [
            "template",
            "bind-provider-secret",
            "--workspace",
            workspace,
            "--vault-revision",
            "rev-cli",
            "--json",
        ],
    )
    assert bind.exit_code == 0, bind.stdout
    bound = json.loads(bind.stdout)
    assert bound["state"] == "PROVIDER_SECRET_BOUND"
    assert CANARY_SECRET not in bind.stdout
    assert CANARY_SECRET not in (bind.stderr or "")
    help_result = _runner.invoke(app, ["template", "bind-provider-secret", "--help"])
    assert help_result.exit_code == 0
    # Actual option names: workspace, vault-revision, vault-binding, json.
    assert "--api-key" not in help_result.stdout
    assert "--token" not in help_result.stdout


def test_cli_bind_missing_env_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _, _ = _deployed(tmp_path)
    orch.select_provider("simplelogin")
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    result = _runner.invoke(
        app,
        [
            "template",
            "bind-provider-secret",
            "--workspace",
            str(orch.workspace),
            "--vault-revision",
            "rev-1",
        ],
    )
    assert result.exit_code != 0
    combined = f"{result.stdout}\n{result.stderr}"
    assert "missing or empty" in combined
    resumed = TemplateOrchestrator(
        orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
    )
    assert resumed.snapshot().state is TemplateState.PROVIDER_SELECTED


def test_resume_secret_bound_workspace_keeps_named_binding(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    _bind(orch, revision="rev-resume")
    resumed = TemplateOrchestrator(
        orch.workspace, pin=TEST_PIN, installer=RecordingInstaller()
    )
    assert resumed.snapshot().state is TemplateState.PROVIDER_SECRET_BOUND
    assert resumed.machine.vault_bindings == {"SIMPLELOGIN_API_KEY": "rev-resume"}
    specs = [resumed.launch_spec(c) for c in VAULT_CONSUMERS]
    assert all(spec["env_names"] == ["SIMPLELOGIN_API_KEY"] for spec in specs)
    assert resumed.secret_requests == ["SIMPLELOGIN_API_KEY"]
    assert CANARY_SECRET not in json.dumps(resumed.snapshot().to_dict())


def test_transition_provider_states_are_public(tmp_path: Path) -> None:
    orch, _, _ = _deployed(tmp_path)
    orch.transition(TemplateState.PROVIDER_SELECTED, provider="cloudflare")
    assert orch.snapshot().state is TemplateState.PROVIDER_SELECTED
    orch.bind_provider_secret(
        vault_revision="rev-cf",
        environ={"CLOUDFLARE_API_TOKEN": CANARY_SECRET},
    )
    assert orch.snapshot().state is TemplateState.PROVIDER_SECRET_BOUND
    assert orch.snapshot().connector.enabled is False


def test_read_process_secret_treats_placeholder_as_missing() -> None:
    with pytest.raises(TemplateSecretError, match="missing or empty") as exc:
        read_process_secret(
            "SIMPLELOGIN_API_KEY",
            {"SIMPLELOGIN_API_KEY": "${secret:SIMPLELOGIN_API_KEY}"},
        )
    err = str(exc.value)
    assert CANARY_SECRET not in err
    assert "${secret:SIMPLELOGIN_API_KEY}" not in err
    with pytest.raises(TemplateSecretError, match="missing or empty"):
        read_process_secret(
            "GMAIL_OAUTH_TOKEN_PATH",
            {"GMAIL_OAUTH_TOKEN_PATH": "${secret_file:GMAIL_OAUTH_TOKEN_PATH}"},
        )
    assert read_process_secret(
        "SIMPLELOGIN_API_KEY", {"SIMPLELOGIN_API_KEY": CANARY_SECRET}
    ) == CANARY_SECRET
