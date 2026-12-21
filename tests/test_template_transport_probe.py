"""Default account proof uses read-only live seams, with all I/O mocked."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import respx
from typer.testing import CliRunner

from aliaster.exceptions import IdentityConfigError
from aliaster.graph import LiveGraphClient
from aliaster.slctl.cli import app
from aliaster.template import TemplateState, TemplateTransitionError
from aliaster.template.mail_binding import (
    MODE_MATCH,
    TransportProbeResult,
    decide_mail_binding,
    default_transport_probe,
    run_probe,
)
from tests.test_template_slice2 import CANARY_SECRET
from tests.test_template_slice4b import _policy_selected
from tests.test_template_slice5a import _gmail_token

BASE = "https://graph.microsoft.com/v1.0"
ADDRESS = "owner@example.net"


def _gmail_client(monkeypatch: pytest.MonkeyPatch, address: str = ADDRESS):
    """Mock only client construction; no production TransportProbe hook."""
    snapshots: list[dict[str, str]] = []

    def from_env(*, environ, workspace=None, **_kwargs):
        snapshots.append(dict(environ))
        return SimpleNamespace(get_account_address=lambda: address)

    monkeypatch.setattr("aliaster.gmail_live.LiveGmailClient.from_env", from_env)
    return snapshots


@pytest.mark.parametrize("credential", ["GMAIL_OAUTH_TOKEN_PATH", "GOOGLE_APPLICATION_CREDENTIALS"])
def test_gmail_default_uses_injected_client_and_server_address(
    monkeypatch: pytest.MonkeyPatch, credential: str
) -> None:
    snapshots = _gmail_client(monkeypatch, "OWNER@EXAMPLE.NET")
    env = {credential: "/injected/user-token.json"}
    result = default_transport_probe("gmail", env, "someone-else@example.net")
    assert result.account_address == ADDRESS
    assert result.credential_present
    assert result.reason == "account_address_proved"
    assert result.side_effects == ()
    assert snapshots == [env]


@pytest.mark.parametrize("driver", ["gmail", "graph", "imap_smtp", "himalaya"])
def test_missing_credentials_never_infer_expected_address(driver: str) -> None:
    result = default_transport_probe(driver, {}, ADDRESS)
    assert result.account_address is None
    assert not result.credential_present
    assert result.reason == "missing_credential"


@pytest.mark.parametrize("real_credential", [False, True])
def test_fake_gmail_never_proves_production_binding(
    monkeypatch: pytest.MonkeyPatch, real_credential: bool
) -> None:
    snapshots = _gmail_client(monkeypatch)
    env = {"ALIASTER_GMAIL_FAKE": "1"}
    if real_credential:
        env["GMAIL_OAUTH_TOKEN_PATH"] = "/injected/user-token.json"
    result = default_transport_probe("gmail", env, ADDRESS)
    assert result.account_address is None
    assert result.reason == "fake_transport_not_allowed"
    assert snapshots == []


def test_gmail_probe_error_is_sanitized(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(**kwargs):
        raise RuntimeError("credential: super-secret; raw provider body")

    monkeypatch.setattr("aliaster.gmail_live.LiveGmailClient.from_env", fail)
    result = default_transport_probe("gmail", {"GMAIL_OAUTH_TOKEN_PATH": "/token"}, ADDRESS)
    assert result.reason == "probe_failed"
    assert result.account_address is None
    assert result.capabilities == ()
    assert "super-secret" not in str(result.to_dict())


@pytest.mark.parametrize("address", [None, "not-an-address", {"mail": ADDRESS}])
def test_invalid_live_address_is_not_proof(monkeypatch: pytest.MonkeyPatch, address) -> None:
    _gmail_client(monkeypatch, address)
    result = default_transport_probe("gmail", {"GMAIL_OAUTH_TOKEN_PATH": "/token"}, ADDRESS)
    assert result.account_address is None
    assert result.capabilities == ()
    assert result.reason == "probe_failed"


@pytest.mark.parametrize(
    ("driver", "env"),
    [
        ("imap_smtp", {"ALIASTER_IMAP_SMTP_PASSWORD": "test-password", "ALIASTER_IMAP_SMTP_USERNAME": ADDRESS}),
        ("himalaya", {"ALIASTER_HIMALAYA_CONFIG": "/configured-account.toml"}),
    ],
)
def test_generic_driver_configuration_is_not_address_evidence(driver, env) -> None:
    result = default_transport_probe(driver, env, ADDRESS)
    assert result.account_address is None
    assert result.capabilities == ()
    assert result.reason == "account_address_probe_unsupported"


@respx.mock
def test_graph_probe_follows_runtime_account_map_and_reads_same_mailbox() -> None:
    account = "actual-user-id"
    profile = respx.get(f"{BASE}/users/{account}", params={"$select": "mail"}).respond(
        200, json={"mail": "OWNER@EXAMPLE.NET"}
    )
    mailbox = respx.get(
        f"{BASE}/users/{account}/messages", params={"$top": "1", "$select": "id"}
    ).respond(200, json={"value": []})
    result = run_probe(
        "graph",
        environ={"ALIASTER_GRAPH_TOKEN": "test-token", "ALIASTER_GRAPH_ACCOUNT_MAP": f"graph-a={account},other=unrelated"},
        expected_address="different@example.net",
        account="graph-a",
        hook=None,
    )
    assert result.account_address == ADDRESS
    assert profile.called and mailbox.called
    assert all(call.request.method == "GET" for call in respx.calls)
    assert len(respx.calls) == 2


@respx.mock
def test_graph_account_probe_and_runtime_use_me_consistently() -> None:
    respx.get(f"{BASE}/me", params={"$select": "mail"}).respond(200, json={"mail": ADDRESS})
    mailbox = respx.get(f"{BASE}/me/messages").respond(200, json={"value": []})
    with LiveGraphClient(token="test-token") as client:
        assert client.get_account_address(account="me") == ADDRESS
        assert client.search(account="me", query="") == []
    assert mailbox.call_count == 2


@respx.mock
@pytest.mark.parametrize("profile", [{"userPrincipalName": ADDRESS}, {"mail": None}, [], {"mail": "invalid"}])
def test_graph_never_substitutes_upn_or_expected_address(profile) -> None:
    respx.get(f"{BASE}/users/graph-a").respond(200, json=profile)
    result = default_transport_probe("graph", {"ALIASTER_GRAPH_TOKEN": "test-token"}, ADDRESS, account="graph-a")
    assert result.account_address is None
    assert result.reason == "probe_failed"
    assert len(respx.calls) == 1


@respx.mock
def test_graph_profile_without_mailbox_access_cannot_activate() -> None:
    respx.get(f"{BASE}/users/graph-a").respond(200, json={"mail": ADDRESS})
    respx.get(f"{BASE}/users/graph-a/messages").respond(403, json={"error": {"message": "secret provider body"}})
    result = default_transport_probe("graph", {"ALIASTER_GRAPH_TOKEN": "test-token"}, ADDRESS, account="graph-a")
    assert result.account_address is None
    assert result.reason == "probe_failed"
    assert "secret provider body" not in str(result.to_dict())


def test_graph_needs_bound_account_even_when_expected_address_is_supplied() -> None:
    result = default_transport_probe("graph", {"ALIASTER_GRAPH_TOKEN": "test-token"}, ADDRESS)
    assert result.account_address is None
    assert result.reason == "account_binding_unproved"


def test_graph_environment_snapshot_does_not_fall_back_to_process_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("ALIASTER_GRAPH_TOKEN", "process-token")
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("ALIASTER_GRAPH_TOKEN=dotenv-token\n")
    with pytest.raises(IdentityConfigError, match="bearer token"):
        LiveGraphClient.from_env(environ={})


@pytest.mark.parametrize("base_url", ["http://localhost.attacker.invalid", "http://127.0.0.1.attacker.invalid", "https://user:secret@graph.microsoft.com", "https://"])
def test_graph_rejects_malformed_or_nonloopback_plain_http(base_url: str) -> None:
    with pytest.raises(IdentityConfigError, match="https"):
        LiveGraphClient.from_env(environ={"ALIASTER_GRAPH_TOKEN": "test-token", "ALIASTER_GRAPH_BASE_URL": base_url})


@pytest.mark.parametrize("timeout", ["nan", "inf", "0", "-1"])
def test_graph_requires_finite_positive_probe_timeout(timeout: str) -> None:
    with pytest.raises(IdentityConfigError, match="positive"):
        LiveGraphClient.from_env(environ={"ALIASTER_GRAPH_TOKEN": "test-token", "ALIASTER_GRAPH_TIMEOUT": timeout})


@respx.mock
def test_graph_select_binding_passes_actual_selector() -> None:
    respx.get(f"{BASE}/users/runtime-user").respond(200, json={"mail": ADDRESS})
    respx.get(f"{BASE}/users/runtime-user/messages").respond(200, json={"value": []})
    decision = decide_mail_binding(
        mode=MODE_MATCH,
        forwarding_destination=ADDRESS,
        provider="cloudflare",
        send_mode="read-only",
        recipient_policy_mode="deny-new-send",
        grants=["READ"],
        driver="graph",
        transport="chosen-graph",
        environ={"ALIASTER_GRAPH_TOKEN": "test-token", "ALIASTER_GRAPH_ACCOUNT_MAP": "chosen-graph=runtime-user"},
    )
    assert decision.account_address == ADDRESS
    assert decision.transport == "chosen-graph"
    assert decision.proved_capabilities == ("READ",)


def test_existing_probe_hook_signature_remains_compatible() -> None:
    def hook(driver, environ, expected):
        return TransportProbeResult(driver=driver, credential_present=True, grokbot_bindable=True, account_address=expected)

    result = run_probe("gmail", environ={}, expected_address=ADDRESS, hook=hook, account="gmail-a")
    assert result.account_address == ADDRESS


def test_gmail_normal_selection_doctor_finalize_without_probe_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _gmail_token(tmp_path / "gmail-token.json")
    env = {"SIMPLELOGIN_API_KEY": CANARY_SECRET, "GMAIL_OAUTH_TOKEN_PATH": str(token), "ALIASTER_AGENT": "grok-bot"}
    snapshots = _gmail_client(monkeypatch)
    orch = _policy_selected(tmp_path)
    selected = orch.select_mail_binding(MODE_MATCH, environ=env, vault_revision="gmail-rev")
    assert selected.state is TemplateState.MAIL_BINDING_DECIDED
    orch.generate_config()
    assert orch.run_preflight(environ=env).state is TemplateState.PREFLIGHT_PASSED
    orch.activate_identity()
    final = orch.finalize_activation(environ=env)
    assert final.state is TemplateState.ACTIVE
    assert final.connector.enabled
    assert len(snapshots) >= 2


def test_gmail_wrong_account_rejects_normal_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _gmail_token(tmp_path / "gmail-token.json")
    _gmail_client(monkeypatch, "someone-else@example.net")
    orch = _policy_selected(tmp_path)
    with pytest.raises(TemplateTransitionError, match="mismatched"):
        orch.select_mail_binding(
            MODE_MATCH, environ={"GMAIL_OAUTH_TOKEN_PATH": str(token)}
        )
    assert orch.snapshot().state is TemplateState.RECIPIENT_POLICY_SELECTED


def test_cli_completes_gmail_binding_through_finalize_with_mocked_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.gmail_live import LiveGmailClient

    token = _gmail_token(tmp_path / "gmail-token.json")
    for key, value in {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": "grok-bot",
    }.items():
        monkeypatch.setenv(key, value)
    calls: list[dict] = []

    def profile(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(execute=lambda: {"emailAddress": ADDRESS})

    service = SimpleNamespace(users=lambda: SimpleNamespace(getProfile=profile))
    monkeypatch.setattr(
        LiveGmailClient,
        "from_env",
        lambda **kwargs: LiveGmailClient(service=service),
    )
    orch = _policy_selected(tmp_path)
    runner = CliRunner()
    steps = [
        ("select-mail-binding", ["--mode", MODE_MATCH, "--vault-revision", "host-gmail-rev"], "MAIL_BINDING_DECIDED"),
        ("generate-config", [], "CONFIGURED"),
        ("preflight", [], "PREFLIGHT_PASSED"),
        ("activate-identity", [], "IDENTITY_ACTIVATED"),
        ("finalize", [], "ACTIVE"),
    ]
    for command, flags, state in steps:
        result = runner.invoke(app, ["template", command, "--workspace", str(orch.workspace), *flags, "--json"])
        assert result.exit_code == 0, f"{command}: {result.output}"
        assert json.loads(result.stdout)["state"] == state
    assert json.loads(result.stdout)["connector"]["enabled"] is True
    assert len(calls) >= 3
    assert all(call == {"userId": "me"} for call in calls)
