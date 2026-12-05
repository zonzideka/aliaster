from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from aliaster.slctl.cli import app
from tests.helpers import sample_alias, sample_contact

BASE = "https://app.simplelogin.io"
runner = CliRunner()


def _output(result) -> str:  # noqa: ANN001
    return f"{result.stdout}\n{result.stderr}"


def test_help_lists_mvp_commands() -> None:
    root = runner.invoke(app, ["--help"])
    assert root.exit_code == 0
    for name in ("whoami", "stats", "alias", "contact", "identity", "prepare-send", "case"):
        assert name in root.stdout

    alias_help = runner.invoke(app, ["alias", "--help"])
    assert alias_help.exit_code == 0
    for name in ("list", "get", "toggle"):
        assert name in alias_help.stdout

    contact_help = runner.invoke(app, ["contact", "--help"])
    assert contact_help.exit_code == 0
    assert "list" in contact_help.stdout
    assert "create" in contact_help.stdout
    assert "INTERNAL" in contact_help.stdout

    identity_help = runner.invoke(app, ["identity", "--help"])
    assert identity_help.exit_code == 0
    assert "list" in identity_help.stdout
    assert "resolve" in identity_help.stdout
    assert "transition" in identity_help.stdout
    assert "provision" in identity_help.stdout
    assert "INTERNAL" in identity_help.stdout

    case_help = runner.invoke(app, ["case", "--help"])
    assert case_help.exit_code == 0
    for name in ("upsert", "get", "list"):
        assert name in case_help.stdout


def test_cli_unset_allowlist_denies_former_default_domain(
    slctl_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ALIASTER_DOMAIN_ALLOWLIST", raising=False)
    with respx.mock(assert_all_called=False) as router:
        result = runner.invoke(app, ["alias", "get", "x@example.edu"])
    assert result.exit_code == 1
    assert "allowlist" in _output(result).lower()
    assert router.calls.call_count == 0
    log = slctl_env.read_text(encoding="utf-8")
    assert "denied" in log


def test_cli_allowlist_rejects_email_without_http(slctl_env: Path) -> None:
    with respx.mock(assert_all_called=False) as router:
        result = runner.invoke(app, ["alias", "get", "someone@gmail.com"])
    assert result.exit_code == 1
    assert "allowlist" in _output(result).lower()
    assert router.calls.call_count == 0
    log = slctl_env.read_text(encoding="utf-8")
    assert "denied" in log
    assert "test-api-key-not-real" not in log


@respx.mock
def test_cli_toggle_rejects_non_allowlisted_id(slctl_env: Path) -> None:
    respx.get(f"{BASE}/api/aliases/99").mock(
        return_value=httpx.Response(200, json=sample_alias(id=99, email="leak@gmail.com"))
    )
    toggle = respx.post(f"{BASE}/api/aliases/99/toggle").mock(
        return_value=httpx.Response(200, json={"enabled": False})
    )
    result = runner.invoke(app, ["alias", "toggle", "99"])
    assert result.exit_code == 1
    assert "allowlist" in _output(result).lower()
    assert toggle.call_count == 0


def test_cli_readonly_blocks_contact_create(slctl_env: Path, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("ALIASTER_READONLY", "1")
    with respx.mock(assert_all_called=False) as router:
        create = router.post(f"{BASE}/api/aliases/1/contacts").mock(
            return_value=httpx.Response(201, json=sample_contact())
        )
        result = runner.invoke(app, ["contact", "create", "x@example.edu", "hi@cursor.com"])
    assert result.exit_code == 1
    assert "readonly" in _output(result).lower()
    assert create.call_count == 0


@respx.mock
def test_cli_contact_create_redacts_reverse_alias_by_default(slctl_env: Path) -> None:
    alias = sample_alias()
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact())
    )
    result = runner.invoke(app, ["contact", "create", "X@example.edu", "hi@cursor.com"])
    assert result.exit_code == 0, _output(result)
    assert "reply+abc@simplelogin.co" not in _output(result)
    assert "REVERSE_ALIAS_ADDRESS" not in result.stdout
    assert "created contact" in result.stdout.lower() or "created contact on" in result.stdout.lower()
    assert "hi@cursor.com" in result.stdout
    assert "transport omitted" in result.stdout.lower()
    assert "INTERNAL" in result.stderr
    log = slctl_env.read_text(encoding="utf-8")
    assert "contact.create" in log
    assert "test-api-key-not-real" not in log
    assert "hi@cursor.com" in log


@respx.mock
def test_cli_contact_create_json_omits_transport_by_default(slctl_env: Path) -> None:
    alias = sample_alias()
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact())
    )
    result = runner.invoke(
        app, ["contact", "create", "x@example.edu", "hi@cursor.com", "--json"]
    )
    assert result.exit_code == 0, _output(result)
    payload = json.loads(result.stdout)
    assert "reverse_alias_address" not in payload
    assert "reverse_alias" not in payload
    assert "alias_id" not in payload
    assert "reply+abc@simplelogin.co" not in _output(result)
    assert payload["contact"] == "hi@cursor.com"
    assert payload["reverse_alias_internal"] is True
    assert "INTERNAL" in result.stderr


@respx.mock
def test_cli_contact_create_include_transport_human_and_json(slctl_env: Path) -> None:
    alias = sample_alias()
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact())
    )
    human = runner.invoke(
        app,
        ["contact", "create", "x@example.edu", "hi@cursor.com", "--include-transport"],
    )
    assert human.exit_code == 0, _output(human)
    assert "reply+abc@simplelogin.co" in human.stdout
    assert "INTERNAL" in human.stderr

    dumped = runner.invoke(
        app,
        [
            "contact",
            "create",
            "x@example.edu",
            "hi@cursor.com",
            "--json",
            "--include-transport",
        ],
    )
    assert dumped.exit_code == 0, _output(dumped)
    payload = json.loads(dumped.stdout)
    assert payload["reverse_alias_address"] == "reply+abc@simplelogin.co"
    assert payload["alias_id"] == 1


def _mock_alias_contacts() -> None:
    alias = sample_alias()
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.get(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(200, json={"contacts": [sample_contact()]})
    )


@respx.mock
def test_cli_contact_list_redacts_by_default(slctl_env: Path) -> None:
    _mock_alias_contacts()
    result = runner.invoke(app, ["contact", "list", "x@example.edu"])
    assert result.exit_code == 0, _output(result)
    assert "REVERSE_ALIAS_ADDRESS" not in result.stdout
    assert "reply+abc@simplelogin.co" not in _output(result)
    assert "hi@cursor.com" in result.stdout
    assert "transport omitted" in result.stdout.lower()
    assert "INTERNAL" in result.stderr


@respx.mock
def test_cli_contact_list_json_omits_transport_by_default(slctl_env: Path) -> None:
    _mock_alias_contacts()
    result = runner.invoke(app, ["contact", "list", "x@example.edu", "--json"])
    assert result.exit_code == 0, _output(result)
    payload = json.loads(result.stdout)
    assert isinstance(payload, list) and payload
    assert "reverse_alias_address" not in payload[0]
    assert "reverse_alias" not in payload[0]
    assert "alias_id" not in payload[0]
    assert "reply+abc@simplelogin.co" not in _output(result)
    assert payload[0]["contact"] == "hi@cursor.com"
    assert payload[0]["reverse_alias_internal"] is True


@respx.mock
def test_cli_contact_list_include_transport(slctl_env: Path) -> None:
    _mock_alias_contacts()
    human = runner.invoke(
        app, ["contact", "list", "x@example.edu", "--include-transport"]
    )
    assert human.exit_code == 0, _output(human)
    assert "REVERSE_ALIAS_ADDRESS" in human.stdout
    assert "reply+abc@simplelogin.co" in human.stdout

    dumped = runner.invoke(
        app, ["contact", "list", "x@example.edu", "--json", "--include-transport"]
    )
    assert dumped.exit_code == 0, _output(dumped)
    payload = json.loads(dumped.stdout)
    assert payload[0]["reverse_alias_address"] == "reply+abc@simplelogin.co"


@respx.mock
def test_cli_contact_list_readonly_still_redacts(
    slctl_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ALIASTER_READONLY", "1")
    _mock_alias_contacts()
    result = runner.invoke(app, ["contact", "list", "x@example.edu", "--json"])
    assert result.exit_code == 0, _output(result)
    payload = json.loads(result.stdout)
    assert "reverse_alias_address" not in payload[0]
    assert "reply+abc@simplelogin.co" not in _output(result)


@respx.mock
def test_cli_toggle_enable_noop_when_already_enabled(slctl_env: Path) -> None:
    alias = sample_alias(enabled=True)
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    toggle = respx.post(f"{BASE}/api/aliases/1/toggle").mock(
        return_value=httpx.Response(200, json={"enabled": False})
    )
    result = runner.invoke(app, ["alias", "toggle", "x@example.edu", "--enable"])
    assert result.exit_code == 0, _output(result)
    assert "already enabled" in result.stdout.lower()
    assert toggle.call_count == 0


@respx.mock
def test_audit_failure_after_toggle_does_not_fail_cli(
    slctl_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    alias = sample_alias(enabled=True)
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    toggle = respx.post(f"{BASE}/api/aliases/1/toggle").mock(
        return_value=httpx.Response(200, json={"enabled": False})
    )

    def boom(*_args: object, **_kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("aliaster.slctl.audit.AuditLog.record", boom)
    result = runner.invoke(app, ["alias", "toggle", "x@example.edu"])
    assert result.exit_code == 0, _output(result)
    assert toggle.call_count == 1
    assert "toggled" in result.stdout
    assert "audit" in result.stderr.lower()


@respx.mock
def test_cli_network_error_is_mapped_without_leaking_key(slctl_env: Path) -> None:
    respx.get(f"{BASE}/api/user_info").mock(side_effect=httpx.ConnectError("refused"))
    result = runner.invoke(app, ["whoami"])
    assert result.exit_code == 1
    out = _output(result).lower()
    assert "network" in out
    assert "test-api-key-not-real" not in _output(result)
    assert "authentication" not in out
    log = slctl_env.read_text(encoding="utf-8")
    assert "error:network" in log
    assert "test-api-key-not-real" not in log


@respx.mock
def test_cli_whoami_json(slctl_env: Path) -> None:
    respx.get(f"{BASE}/api/user_info").mock(
        return_value=httpx.Response(
            200,
            json={"name": "Quazi", "is_premium": True, "email": "mailbox@example.com", "in_trial": False},
        )
    )
    result = runner.invoke(app, ["whoami", "--json"])
    assert result.exit_code == 0, _output(result)
    assert '"is_premium": true' in result.stdout
    assert "test-api-key-not-real" not in result.stdout


def test_cli_identity_list_and_resolve_without_api_key(
    slctl_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    listed = runner.invoke(app, ["identity", "list", "--json"])
    assert listed.exit_code == 0, _output(listed)
    payload = json.loads(listed.stdout)
    assert payload["identities"][0]["name"] == "cursor"
    assert payload["identities"][0]["alias"] == "x@example.edu"

    resolved = runner.invoke(app, ["identity", "resolve", "cursor"])
    assert resolved.exit_code == 0, _output(resolved)
    assert "x@example.edu" in resolved.stdout
    assert "personal-gmail" in resolved.stdout

    missing = runner.invoke(app, ["identity", "resolve", "nope"])
    assert missing.exit_code == 1
    detail = _output(missing)
    assert "unknown identity" in detail.lower()
    assert "cursor" in detail
    assert "x@example.edu" in detail


def _mock_alias_disable(*, enabled: bool = True):  # noqa: ANN202
    """Mock SimpleLogin resolve + toggle for ``x@example.edu`` (sample identities)."""
    alias = sample_alias(enabled=enabled)
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    return respx.post(f"{BASE}/api/aliases/1/toggle").mock(
        return_value=httpx.Response(200, json={"enabled": False})
    )


def test_cli_identity_transition_requires_agent_and_reason(slctl_env: Path) -> None:
    missing = runner.invoke(app, ["identity", "transition", "cursor", "DISABLED"])
    assert missing.exit_code != 0

    empty_agent = runner.invoke(
        app,
        [
            "identity",
            "transition",
            "cursor",
            "DISABLED",
            "--agent",
            "  ",
            "--reason",
            "pause routing",
        ],
    )
    assert empty_agent.exit_code != 0
    assert "agent is required" in _output(empty_agent).lower()


@respx.mock
def test_cli_identity_transition_is_attributed_and_redacted(slctl_env: Path) -> None:
    toggle = _mock_alias_disable()
    result = runner.invoke(
        app,
        [
            "identity",
            "transition",
            "cursor",
            "DISABLED",
            "--agent",
            "ops",
            "--reason",
            "pause routing",
            "--json",
        ],
    )
    assert result.exit_code == 0, _output(result)
    assert toggle.call_count == 1
    payload = json.loads(result.stdout)
    assert payload == {
        "identity": "cursor",
        "from_state": "ACTIVE",
        "to_state": "DISABLED",
        "version": 2,
        "agent": "ops",
        "reason": "pause routing",
    }
    blob = result.stdout.lower()
    assert "x@example.edu" not in blob
    assert "alias_id" not in blob
    assert "identity_id" not in blob
    assert "mailbox" not in blob
    assert "reverse_alias" not in blob
    assert "personal-gmail" not in blob
    assert "reply+" not in blob

    listed = runner.invoke(app, ["identity", "list", "--json"])
    assert listed.exit_code == 0, _output(listed)
    assert json.loads(listed.stdout)["identities"][0]["state"] == "DISABLED"

    illegal = runner.invoke(
        app,
        [
            "identity",
            "transition",
            "cursor",
            "CREATED",
            "--agent",
            "ops",
            "--reason",
            "undo",
        ],
    )
    assert illegal.exit_code != 0
    assert "cannot transition identity disabled" in _output(illegal).lower()


@respx.mock
def test_cli_identity_transition_compromised_disables_alias(slctl_env: Path) -> None:
    toggle = _mock_alias_disable()
    result = runner.invoke(
        app,
        [
            "identity",
            "transition",
            "cursor",
            "COMPROMISED",
            "--agent",
            "ops",
            "--reason",
            "alias leaked",
            "--json",
        ],
    )
    assert result.exit_code == 0, _output(result)
    assert toggle.call_count == 1
    payload = json.loads(result.stdout)
    assert payload["identity"] == "cursor"
    assert payload["from_state"] == "ACTIVE"
    assert payload["to_state"] == "COMPROMISED"
    blob = (result.stdout + result.stderr).lower()
    assert "reverse_alias" not in blob
    assert "reply+" not in blob
    assert "x@example.edu" not in blob

    listed = runner.invoke(app, ["identity", "list", "--json"])
    assert listed.exit_code == 0, _output(listed)
    assert json.loads(listed.stdout)["identities"][0]["state"] == "COMPROMISED"


@respx.mock
def test_cli_identity_transition_compromised_fail_closed_if_disable_fails(
    slctl_env: Path,
) -> None:
    alias = sample_alias(enabled=True)
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.post(f"{BASE}/api/aliases/1/toggle").mock(
        return_value=httpx.Response(500, json={"error": "upstream failed"})
    )
    result = runner.invoke(
        app,
        [
            "identity",
            "transition",
            "cursor",
            "COMPROMISED",
            "--agent",
            "ops",
            "--reason",
            "alias leaked",
            "--json",
        ],
    )
    assert result.exit_code != 0
    blob = _output(result).lower()
    assert "x@example.edu" not in blob
    assert "reverse_alias" not in blob
    listed = runner.invoke(app, ["identity", "list", "--json"])
    assert listed.exit_code == 0, _output(listed)
    assert json.loads(listed.stdout)["identities"][0]["state"] == "ACTIVE"


def test_cli_identity_transition_compromised_fail_closed_without_api_key(
    slctl_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    result = runner.invoke(
        app,
        [
            "identity",
            "transition",
            "cursor",
            "COMPROMISED",
            "--agent",
            "ops",
            "--reason",
            "alias leaked",
        ],
    )
    assert result.exit_code != 0
    listed = runner.invoke(app, ["identity", "list", "--json"])
    assert listed.exit_code == 0, _output(listed)
    assert json.loads(listed.stdout)["identities"][0]["state"] == "ACTIVE"


@respx.mock
def test_cli_prepare_send_human_omits_reverse_alias(slctl_env: Path) -> None:
    alias = sample_alias()
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact(existed=False))
    )
    result = runner.invoke(app, ["prepare-send", "cursor", "support@cursor.com"])
    assert result.exit_code == 0, _output(result)
    assert "reply+abc@simplelogin.co" not in _output(result)
    assert "Gmail To:" not in result.stdout
    assert "transport omitted" in result.stdout.lower()
    assert "cursor" in result.stdout
    assert "support@cursor.com" in result.stdout
    assert "INTERNAL" in result.stderr
    assert "LLM" in result.stderr or "Agent" in result.stderr


@respx.mock
def test_cli_prepare_send_include_transport_without_json(slctl_env: Path) -> None:
    alias = sample_alias()
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact(existed=False))
    )
    result = runner.invoke(
        app, ["prepare-send", "cursor", "support@cursor.com", "--include-transport"]
    )
    assert result.exit_code == 0, _output(result)
    assert "reply+abc@simplelogin.co" in result.stdout
    assert "Gmail To:" in result.stdout
    assert "INTERNAL" in result.stderr
    alias = sample_alias()
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact(existed=False))
    )
    result = runner.invoke(
        app, ["prepare-send", "cursor", "support@cursor.com", "--json"]
    )
    assert result.exit_code == 0, _output(result)
    payload = json.loads(result.stdout)
    assert payload["identity"] == "cursor"
    assert payload["alias"] == "x@example.edu"
    assert payload["recipient"] == "support@cursor.com"
    assert "reverse_alias_address" not in payload
    assert "reply+abc@simplelogin.co" not in result.stdout
    assert payload["reverse_alias_internal"] is True
    assert payload["mailbox"] == "personal-gmail"
    assert payload["existed"] is False
    assert payload["contact_id"] == 9
    assert "test-api-key-not-real" not in result.stdout
    assert "INTERNAL" in result.stderr
    assert "LLM" in result.stderr or "Agent" in result.stderr


@respx.mock
def test_cli_prepare_send_json_include_transport(slctl_env: Path) -> None:
    alias = sample_alias()
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact(existed=False))
    )
    result = runner.invoke(
        app,
        ["prepare-send", "cursor", "support@cursor.com", "--json", "--include-transport"],
    )
    assert result.exit_code == 0, _output(result)
    payload = json.loads(result.stdout)
    assert payload["reverse_alias_address"] == "reply+abc@simplelogin.co"
    assert "INTERNAL" in result.stderr


@respx.mock
def test_cli_prepare_send_case_id_upserts(slctl_env: Path) -> None:
    alias = sample_alias()
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact())
    )
    result = runner.invoke(
        app,
        [
            "prepare-send",
            "cursor",
            "support@cursor.com",
            "--case-id",
            "cursor-ultra-legacy",
        ],
    )
    assert result.exit_code == 0, _output(result)
    assert "Gmail To:" not in result.stdout
    assert "reply+abc@simplelogin.co" not in result.stdout
    assert "transport omitted" in result.stdout.lower()
    got = runner.invoke(app, ["case", "get", "cursor-ultra-legacy", "--json"])
    assert got.exit_code == 0, _output(got)
    payload = json.loads(got.stdout)
    assert payload["identity"] == "cursor"
    assert payload["recipient"] == "support@cursor.com"
    assert payload["reverse_alias"] == "reply+***@simplelogin.co"
    assert payload["simplelogin_contact_id"] == 9
    assert "reply+abc@simplelogin.co" not in got.stdout

    raw = runner.invoke(
        app, ["case", "get", "cursor-ultra-legacy", "--json", "--include-transport"]
    )
    assert raw.exit_code == 0, _output(raw)
    transported = json.loads(raw.stdout)
    assert transported["reverse_alias"] == "reply+abc@simplelogin.co"
    assert transported["simplelogin_contact_id"] == 9


def test_cli_case_upsert_get_list(slctl_env: Path) -> None:
    upsert = runner.invoke(
        app,
        [
            "case",
            "upsert",
            "ticket-1",
            "--provider",
            "Cursor",
            "--identity",
            "cursor",
            "--recipient",
            "support@cursor.com",
            "--reverse-alias",
            "reply+secret@simplelogin.co",
            "--agent",
            "grok-bot",
        ],
    )
    assert upsert.exit_code == 0, _output(upsert)
    assert "reply+***@simplelogin.co" in upsert.stdout
    assert "reply+secret@simplelogin.co" not in upsert.stdout

    listed = runner.invoke(app, ["case", "list"])
    assert listed.exit_code == 0, _output(listed)
    assert "ticket-1" in listed.stdout
    assert "reply+secret@simplelogin.co" not in listed.stdout

    missing = runner.invoke(app, ["case", "get", "no-such-case"])
    assert missing.exit_code == 1
    assert "not found" in _output(missing).lower()



PROVISION_CLI_YAML = """
identities: {}
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
    email: mailbox@example.com
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - REPLY
      - SEND
  allowlist:
    domains:
      - amazon.com
  daily_quota:
    default: 10
  provisioning:
    enabled: true
    agents:
      - grok-bot
    mailbox: personal-gmail
    alias_domain: example.edu
    send_mode: allow
"""


def _mock_alias_create() -> None:
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": []})
    )
    respx.get(f"{BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200,
            json={
                "suffixes": [
                    {"suffix": "@example.edu", "signed_suffix": ".example.edu.signed"}
                ],
                "mailboxes": [{"id": 1, "email": "mailbox@example.com"}],
            },
        )
    )
    respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201,
            json={"id": 42, "email": "site-amazon.com@example.edu"},
        )
    )


@respx.mock
def test_cli_identity_provision_json_and_redaction(
    slctl_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.identities import CONFIG_ENV

    path = Path(__import__("os").environ[CONFIG_ENV])
    path.write_text(PROVISION_CLI_YAML, encoding="utf-8")
    _mock_alias_create()
    result = runner.invoke(
        app,
        [
            "identity",
            "provision",
            "https://www.amazon.com/",
            "--agent",
            "grok-bot",
            "--reason",
            "register amazon",
            "--json",
        ],
    )
    assert result.exit_code == 0, _output(result)
    payload = json.loads(result.stdout)
    assert payload["identity"] == "site.amazon.com"
    assert payload["state"] == "ACTIVE"
    assert payload["reused"] is False
    blob = result.stdout.lower()
    assert "alias_id" not in blob
    assert "42" not in blob
    assert "reverse" not in blob
    assert "example.edu" not in blob
    assert "simplelogin" not in blob

    again = runner.invoke(
        app,
        [
            "identity",
            "provision",
            "amazon.com",
            "--agent",
            "grok-bot",
            "--reason",
            "register amazon again",
            "--json",
        ],
    )
    assert again.exit_code == 0, _output(again)
    reused = json.loads(again.stdout)
    assert reused["reused"] is True
    assert reused["identity"] == "site.amazon.com"


def test_cli_identity_provision_is_internal(slctl_env: Path) -> None:
    help_text = runner.invoke(app, ["identity", "provision", "--help"])
    assert help_text.exit_code == 0
    assert "INTERNAL" in help_text.stdout

@respx.mock(assert_all_called=False)
def test_cli_identity_provision_deny_does_not_create_alias(
    slctl_env: Path,
) -> None:
    from aliaster.identities import CONFIG_ENV

    path = Path(__import__("os").environ[CONFIG_ENV])
    path.write_text(
        PROVISION_CLI_YAML.replace("enabled: true", "enabled: false"),
        encoding="utf-8",
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 42, "email": "site-amazon.com@example.edu"}
        )
    )
    result = runner.invoke(
        app,
        [
            "identity",
            "provision",
            "amazon.com",
            "--agent",
            "grok-bot",
            "--reason",
            "should be denied",
            "--json",
        ],
    )
    assert result.exit_code != 0, _output(result)
    assert create.call_count == 0
    blob = _output(result).lower()
    assert "alias_id" not in blob
    assert "reverse" not in blob


ADDY_CLI_YAML = """
alias_providers:
  addy:
    driver: addy
identities:
  inbound:
    alias: shop@alias.example
    mailbox: personal-gmail
    alias_provider: addy
    send_mode: reply-only
    state: ACTIVE
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
  allowlist:
    domains: []
  daily_quota:
    default: 1
"""

ADDY_BASE = "https://app.addy.io"
ADDY_ALIAS_ID = "50c9e585-e7f5-41c4-9016-9014c15454bc"


@respx.mock
def test_cli_identity_transition_addy_disables_via_addy_session(
    slctl_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.identities import CONFIG_ENV

    monkeypatch.setenv("ADDY_API_KEY", "addy-test-token-not-real")
    monkeypatch.setenv("ADDY_BASE_URL", ADDY_BASE)
    monkeypatch.setenv("ADDY_DOMAIN_ALLOWLIST", "alias.example")
    path = Path(__import__("os").environ[CONFIG_ENV])
    path.write_text(ADDY_CLI_YAML, encoding="utf-8")
    sl_toggle = respx.post(f"{BASE}/api/aliases/1/toggle").mock(
        return_value=httpx.Response(200, json={"enabled": False})
    )
    respx.get(f"{ADDY_BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {
                        "id": ADDY_ALIAS_ID,
                        "email": "shop@alias.example",
                        "active": True,
                        "recipients": [],
                    }
                ],
                "meta": {"last_page": 1},
            },
        )
    )
    respx.get(f"{ADDY_BASE}/api/v1/aliases/{ADDY_ALIAS_ID}").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "id": ADDY_ALIAS_ID,
                    "email": "shop@alias.example",
                    "active": True,
                    "recipients": [],
                }
            },
        )
    )
    deactivate = respx.delete(f"{ADDY_BASE}/api/v1/active-aliases/{ADDY_ALIAS_ID}").mock(
        return_value=httpx.Response(204)
    )
    result = runner.invoke(
        app,
        [
            "identity",
            "transition",
            "inbound",
            "DISABLED",
            "--agent",
            "ops",
            "--reason",
            "pause addy inbound",
            "--json",
        ],
    )
    assert result.exit_code == 0, _output(result)
    assert deactivate.call_count == 1
    assert sl_toggle.call_count == 0
    payload = json.loads(result.stdout)
    assert payload["identity"] == "inbound"
    assert payload["to_state"] == "DISABLED"
    blob = (result.stdout + result.stderr).lower()
    assert "alias_id" not in blob
    assert ADDY_ALIAS_ID not in blob
    assert "addy-test-token-not-real" not in blob
    assert "shop@alias.example" not in blob


def test_cli_identity_transition_addy_missing_creds_fail_closed(
    slctl_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.identities import CONFIG_ENV

    monkeypatch.delenv("ADDY_API_KEY", raising=False)
    path = Path(__import__("os").environ[CONFIG_ENV])
    path.write_text(ADDY_CLI_YAML, encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "identity",
            "transition",
            "inbound",
            "DISABLED",
            "--agent",
            "ops",
            "--reason",
            "pause addy inbound",
        ],
    )
    assert result.exit_code != 0
    assert "ADDY_API_KEY" in _output(result)
    listed = runner.invoke(app, ["identity", "list", "--json"])
    assert listed.exit_code == 0, _output(listed)
    assert json.loads(listed.stdout)["identities"][0]["state"] == "ACTIVE"

