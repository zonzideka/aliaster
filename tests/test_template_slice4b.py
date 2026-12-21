"""Slice 4b: single-Transport match, dedicated fallback, and Skip."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from types import SimpleNamespace

from aliaster.agent import MAIL_MCP_TOOLS
from aliaster.discovery import forbidden_fields_at
from aliaster.mail_contract import list_mail_tools
from aliaster.identities import IDENTITIES_SCHEMA_VERSION, load_identities
from aliaster.onboarding import generate_config
from aliaster.exceptions import IdentityConfigError
from aliaster.policy import (
    CODE_DENY_GRANT,
    MODE_DENY_NEW_SEND,
    EnforcedSendPolicy,
    parse_policy_config,
)
from aliaster.slctl.cli import app
from aliaster.template import (
    TemplateOrchestrator,
    TemplateSecretError,
    TemplateState,
    TemplateTransitionError,
)
from aliaster.template.mail_binding import (
    DRIVER_GMAIL_SELECTOR,
    MODE_DEDICATED,
    MODE_MATCH,
    MODE_SKIPPED,
    SEND_UNAVAILABLE_TRANSPORT_SKIPPED,
    TransportProbeResult,
)
from aliaster.transport import GMAIL_AVAILABLE
from tests.helpers import advance_for_tests
from tests.test_template_orchestrator import _deployed
from tests.test_template_slice2 import CANARY_SECRET, _bind
from tests.test_template_slice4a import DISCOVERY, _assert_secret_free, _discovered

_runner = CliRunner()
_GMAIL_CAPS = tuple(sorted(item.value for item in GMAIL_AVAILABLE))


def _matching_probe(address: str, *, present: bool = True) -> object:
    def hook(driver: str, _environ: dict, expected: str | None) -> TransportProbeResult:
        if not present:
            return TransportProbeResult(
                driver=driver,
                grokbot_bindable=True,
                credential_present=False,
                capabilities=_GMAIL_CAPS,
                reason="missing_credential",
            )
        proved = expected or address
        return TransportProbeResult(
            driver=driver,
            grokbot_bindable=True,
            credential_present=True,
            account_address=proved if proved == address or expected == address else address,
            capabilities=_GMAIL_CAPS,
        )

    return hook


def _probe_by_expected(mapping: dict[str, TransportProbeResult]) -> object:
    def hook(driver: str, _environ: dict, expected: str | None) -> TransportProbeResult:
        key = expected or ""
        if key in mapping:
            return mapping[key]
        return TransportProbeResult(
            driver=driver,
            grokbot_bindable=True,
            credential_present=False,
            reason="missing_credential",
            capabilities=_GMAIL_CAPS,
        )

    return hook


def _policy_selected(
    tmp_path: Path,
    *,
    mode: str = "deny-new-send",
    allow_all_confirmed: bool = False,
    domains: list[str] | None = None,
) -> TemplateOrchestrator:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    orch.select_principal("grok-bot")
    orch.select_recipient_policy(
        mode,
        allow_all_confirmed=allow_all_confirmed,
        domains=domains,
    )
    return orch


def test_generated_yaml_schema_version_matches_selections(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    orch.generate_config()
    path = orch.workspace / "identities.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert doc["schema_version"] == IDENTITIES_SCHEMA_VERSION
    orch._assert_generated_config_matches_selections()

    # A pre-version file still matches selections, and nothing stamps the key.
    doc.pop("schema_version")
    path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8")
    before = path.read_bytes()
    load_identities(path)
    orch._assert_generated_config_matches_selections()
    assert path.read_bytes() == before


def test_match_forwarding_proves_account_and_persists_one_selector(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    snap = orch.select_mail_binding(
        MODE_MATCH,
        environ={"ALIASTER_GMAIL_FAKE": "1"},
    )
    assert snap.state is TemplateState.MAIL_BINDING_DECIDED
    state = json.loads(
        (orch.workspace / ".aliaster" / "state.json").read_text(encoding="utf-8")
    )
    stored = state["selections"].get("binding_proof_fingerprint")
    assert stored
    assert stored == orch._binding_fingerprint()
    assert state["state"] == TemplateState.MAIL_BINDING_DECIDED.value
    binding = snap.mail_binding or {}
    assert binding["mode"] == MODE_MATCH
    assert binding["transport"] == DRIVER_GMAIL_SELECTOR
    assert binding["account_address"] == "owner@example.net"
    assert binding["fallback_from"] is None
    assert orch.machine.selections["transport"] == DRIVER_GMAIL_SELECTOR
    assert orch.machine.selections.get("inbound_transport") is None
    assert orch.machine.selections.get("outbound_transport") is None
    gen = orch.generate_config()
    assert gen.state is TemplateState.CONFIGURED
    assert gen.connector.enabled is False
    state = json.loads(
        (orch.workspace / ".aliaster" / "state.json").read_text(encoding="utf-8")
    )
    assert state["state"] == TemplateState.CONFIGURED.value
    assert state["selections"].get("binding_proof_fingerprint") == orch._binding_fingerprint()
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    ident = doc["identities"]["shopping"]
    assert ident["state"] == "CREATED"
    assert ident["transport"] == DRIVER_GMAIL_SELECTOR
    assert ident["alias"] == "shop@aliases.example"
    assert "inbound_transport" not in ident
    assert doc["transports"] == {DRIVER_GMAIL_SELECTOR: {"driver": "gmail"}}
    assert doc["mailboxes"]["forwarding"]["provider"] == "gmail"
    assert doc["mailboxes"]["forwarding"]["email"] == "owner@example.net"
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    _assert_secret_free(answers)
    _assert_secret_free(doc)
    leaked = [
        hit
        for hit in forbidden_fields_at(answers)
        if "vault_bindings" not in hit and "GMAIL_OAUTH_TOKEN_PATH" not in hit
    ]
    assert leaked == [], leaked
    assert CANARY_SECRET not in (orch.workspace / "identities.yaml").read_text(encoding="utf-8")


def test_simplelogin_gmail_full_send_match(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path, mode="allow-all", allow_all_confirmed=True)
    orch._transport_probe = _matching_probe("owner@example.net")
    snap = orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    assert orch.machine.selections["send_mode"] == "allow"
    assert "SEND" in orch.machine.selections["grants"]
    orch.generate_config()
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    assert doc["identities"]["shopping"]["send_mode"] == "allow"
    assert doc["identities"]["shopping"]["state"] == "CREATED"
    assert doc["identities"]["shopping"]["transport"] == DRIVER_GMAIL_SELECTOR
    assert snap.mail_binding["capability_loss"] == []


def test_gmail_looking_domain_does_not_infer_driver(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch.machine.selections["forwarding_destination"] = "owner@gmail.com"
    orch._transport_probe = _matching_probe("someone-else@gmail.com")
    api_before = list(orch.provider_api_calls)
    with pytest.raises(TemplateTransitionError, match="domain does not select"):
        orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    assert orch.snapshot().state is TemplateState.RECIPIENT_POLICY_SELECTED
    assert orch.provider_api_calls == api_before


def test_graph_reply_only_is_accepted_with_native_reply(
    tmp_path: Path,
) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    snap = orch.select_mail_binding(
        MODE_MATCH,
        driver="graph",
        environ={"ALIASTER_GRAPH_FAKE": "1"},
    )
    assert snap.state is TemplateState.MAIL_BINDING_DECIDED
    assert orch.machine.selections["transport"] == "graph-a"
    assert orch.machine.selections["send_mode"] == "reply-only"


def test_imap_smtp_reply_only_is_rejected_for_capability_not_gmail_fallback(
    tmp_path: Path,
) -> None:
    orch = _policy_selected(tmp_path)
    with pytest.raises(TemplateTransitionError, match="cannot satisfy send_mode"):
        orch.select_mail_binding(
            MODE_MATCH,
            driver="imap_smtp",
            environ={"ALIASTER_IMAP_SMTP_FAKE": "1"},
        )
    assert orch.machine.selections.get("transport") in (None, "")


def test_missing_credentials_offer_repair_first(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net", present=False)
    api_before = list(orch.provider_api_calls)
    with pytest.raises(TemplateTransitionError, match="repair"):
        orch.select_mail_binding(MODE_MATCH, environ={})
    with pytest.raises(TemplateTransitionError, match="never copied"):
        orch.select_mail_binding(MODE_MATCH, environ={})
    assert orch.snapshot().state is TemplateState.RECIPIENT_POLICY_SELECTED
    assert orch.provider_api_calls == api_before


def test_fallback_requires_acknowledgement_and_records_reason(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path, mode="allow-all", allow_all_confirmed=True)
    dest_fail = TransportProbeResult(
        driver="gmail",
        grokbot_bindable=True,
        credential_present=False,
        reason="missing_credential",
        capabilities=_GMAIL_CAPS,
    )
    dedicated_ok = TransportProbeResult(
        driver="gmail",
        grokbot_bindable=True,
        credential_present=True,
        account_address="send@other.example",
        capabilities=_GMAIL_CAPS,
    )
    orch._transport_probe = _probe_by_expected(
        {"owner@example.net": dest_fail, "send@other.example": dedicated_ok}
    )
    profiles = [
        {
            "selector": "gmail-dedicated",
            "driver": "gmail",
            "account_address": "send@other.example",
        }
    ]
    with pytest.raises(TemplateTransitionError, match="repair"):
        orch.select_mail_binding(MODE_MATCH, dedicated_profiles=profiles, environ={})
    with pytest.raises(TemplateTransitionError, match="acknowledgement"):
        orch.select_mail_binding(
            MODE_MATCH,
            dedicated_profiles=profiles,
            repair_declined=True,
            environ={"ALIASTER_GMAIL_FAKE": "1"},
        )
    with pytest.raises(TemplateTransitionError, match="Capability loss"):
        orch.select_mail_binding(
            MODE_MATCH,
            dedicated_profiles=profiles,
            repair_declined=True,
            acknowledge_fallback=True,
            environ={"ALIASTER_GMAIL_FAKE": "1"},
        )
    snap = orch.select_mail_binding(
        MODE_MATCH,
        dedicated_profiles=profiles,
        repair_declined=True,
        acknowledge_fallback=True,
        acknowledge_capability_loss=True,
        environ={"ALIASTER_GMAIL_FAKE": "1"},
    )
    binding = snap.mail_binding or {}
    assert binding["mode"] == MODE_DEDICATED
    assert binding["fallback_from"] == MODE_MATCH
    assert binding["transport"] == "gmail-dedicated"
    assert binding["account_address"] == "send@other.example"
    assert "READ" in binding["capability_loss"]
    assert "REPLY" in binding["capability_loss"]
    audit = orch.machine.selections["setup_audit"][-1]
    assert audit["fallback_from"] == MODE_MATCH
    assert audit["replacement_account"] == "send@other.example"
    assert orch.machine.selections.get("inbound_transport") is None
    gen = orch.generate_config()
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    ident = doc["identities"]["shopping"]
    assert ident["alias"] == "shop@aliases.example"
    assert ident["transport"] == "gmail-dedicated"
    assert ident["send_mode"] == "new-thread"
    assert ident["state"] == "CREATED"
    assert doc["mailboxes"]["forwarding"]["email"] == "owner@example.net"


def test_invalid_sender_route_rejected(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch.machine.selections["provider"] = "cloudflare"
    orch.machine.selections["send_mode"] = "allow"
    orch.machine.selections["grants"] = ["READ", "REPLY", "SEND"]
    orch._transport_probe = _matching_probe("send@other.example")
    with pytest.raises(TemplateTransitionError, match="AliasProvider"):
        orch.select_mail_binding(
            MODE_DEDICATED,
            account_address="send@other.example",
            acknowledge_capability_loss=True,
            environ={"ALIASTER_GMAIL_FAKE": "1"},
        )
    assert orch.snapshot().state is TemplateState.RECIPIENT_POLICY_SELECTED


def test_neither_path_does_not_invent_gmail(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path, mode="allow-all", allow_all_confirmed=True)
    orch._transport_probe = _matching_probe("owner@example.net", present=False)
    with pytest.raises(TemplateTransitionError, match="Skip"):
        orch.select_mail_binding(
            MODE_MATCH,
            repair_declined=True,
            dedicated_profiles=[],
            environ={},
        )
    assert orch.machine.selections.get("transport") in (None, "")


def test_fresh_skip_leaves_created_and_activates_no_tools(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    api_before = list(orch.provider_api_calls)
    probes_before = list(orch.transport_probes)
    snap = orch.select_mail_binding(MODE_SKIPPED)
    assert snap.state is TemplateState.MAIL_BINDING_DECIDED
    binding = snap.mail_binding or {}
    assert binding["mode"] == MODE_SKIPPED
    assert binding["fresh_skip"] is True
    assert binding["transport"] is None
    assert binding["next_action"] == SEND_UNAVAILABLE_TRANSPORT_SKIPPED
    gen = orch.generate_config()
    assert gen.state is TemplateState.CONFIGURED
    assert gen.connector.enabled is False
    assert gen.connector.enabled_tools == ()
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    ident = doc["identities"]["shopping"]
    assert ident["state"] == "CREATED"
    assert "transport" not in ident
    assert "provider" not in doc["mailboxes"]["forwarding"]
    assert "transports" not in doc
    assert orch.machine.selections["grants"] == []
    assert doc["policy"]["grants"]["grok-bot"] == []
    assert orch.provider_api_calls == api_before
    assert orch.transport_probes == probes_before + [MODE_SKIPPED]
    with pytest.raises(TemplateTransitionError, match="fresh skip"):
        advance_for_tests(orch, TemplateState.PREFLIGHT_PASSED)
    snap_pf = orch.run_preflight()
    assert snap_pf.state is TemplateState.CONFIGURED
    assert snap_pf.health is not None
    assert snap_pf.health.ok is False
    assert snap_pf.connector.enabled is False
    assert snap_pf.connector.enabled_tools == ()
    policy = parse_policy_config(doc["policy"])
    enforced = EnforcedSendPolicy(policy)
    decision = enforced.decide(
        SimpleNamespace(agent="grok-bot", recipient="anyone@example.com")
    )
    assert decision.allowed is False
    assert decision.code in {CODE_DENY_GRANT, "deny_new_send"}


def test_skip_send_capable_policy_requires_downgrade_confirmation(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path, mode="allowlist", domains=["cursor.com"])
    with pytest.raises(TemplateTransitionError, match="deny-new-send"):
        orch.select_mail_binding(MODE_SKIPPED)
    snap = orch.select_mail_binding(MODE_SKIPPED, confirm_skip_downgrade=True)
    assert orch.machine.selections["recipient_policy_mode"] == MODE_DENY_NEW_SEND
    orch.generate_config()
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    assert answers["policy"]["new_send_recipients"]["mode"] == MODE_DENY_NEW_SEND
    assert snap.mail_binding["fresh_skip"] is True


def test_failed_mail_binding_probe_does_not_block_policy_change(tmp_path: Path) -> None:
    """Failed probe must not persist mail_binding_mode; policy change stays allowed."""
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net", present=False)
    with pytest.raises(TemplateTransitionError):
        orch.select_mail_binding(MODE_MATCH, environ={})
    assert orch.snapshot().state is TemplateState.RECIPIENT_POLICY_SELECTED
    assert not orch.machine.selections.get("mail_binding_mode")
    assert not orch.machine.selections.get("transport_driver")
    snap = orch.select_recipient_policy("allow-all", allow_all_confirmed=True)
    assert snap.state is TemplateState.RECIPIENT_POLICY_SELECTED
    assert orch.machine.selections["recipient_policy_mode"] == "allow-all"


def test_failed_probe_then_skip_does_not_persist_transport_driver(tmp_path: Path) -> None:
    """confirm_skip_downgrade must not keep an unproven transport_driver=gmail."""
    orch = _policy_selected(tmp_path, mode="allowlist", domains=["cursor.com"])
    orch._transport_probe = _matching_probe("owner@example.net", present=False)
    with pytest.raises(TemplateTransitionError):
        orch.select_mail_binding(MODE_MATCH, environ={})
    snap = orch.select_mail_binding(MODE_SKIPPED, confirm_skip_downgrade=True)
    assert snap.state is TemplateState.MAIL_BINDING_DECIDED
    assert (snap.mail_binding or {}).get("fresh_skip") is True
    assert "transport_driver" not in orch.machine.selections
    state = json.loads(
        (orch.workspace / ".aliaster" / "state.json").read_text(encoding="utf-8")
    )
    assert "transport_driver" not in (state.get("selections") or {})


def test_retain_existing_skip_is_not_fresh_skip(tmp_path: Path) -> None:
    from aliaster.credential_files import configured_credential_env_names

    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    snap = orch.select_mail_binding(
        MODE_SKIPPED,
        retain_existing=True,
        confirm_skip_downgrade=True,
    )
    binding = snap.mail_binding or {}
    assert binding["fresh_skip"] is False
    assert binding["retain_existing"] is True
    assert orch.machine.selections.get("fresh_skip") is False
    assert orch.machine.selections.get("retain_existing") is True
    assert orch.machine.selections.get("transport_driver") == "gmail"
    names = configured_credential_env_names(
        orch.workspace, selections=orch.machine.selections
    )
    assert "GMAIL_OAUTH_TOKEN_PATH" in names


def test_reconfiguration_skip_retains_verified_transport(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    snap = orch.select_mail_binding(
        MODE_SKIPPED,
        retain_existing=True,
        confirm_skip_downgrade=True,
    )
    binding = snap.mail_binding or {}
    assert binding["fresh_skip"] is False
    assert binding["retain_existing"] is True
    assert binding["transport"] == DRIVER_GMAIL_SELECTOR
    assert binding["account_address"] == "owner@example.net"
    assert GRANT_SEND_UNAVAILABLE(binding)
    assert orch.machine.selections["send_mode"] in {"reply-only", "read-only"}
    assert "SEND" not in orch.machine.selections["grants"]
    orch.generate_config()
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    assert doc["identities"]["shopping"]["transport"] == DRIVER_GMAIL_SELECTOR
    assert doc["identities"]["shopping"]["state"] == "CREATED"
    assert doc["identities"]["shopping"]["send_mode"] != "allow"


def GRANT_SEND_UNAVAILABLE(binding: dict) -> bool:
    return "SEND" in (binding.get("capability_loss") or []) and (
        binding.get("next_action") == SEND_UNAVAILABLE_TRANSPORT_SKIPPED
        or "transport skipped" in " ".join(binding.get("warnings") or [])
    )


def test_two_transport_selectors_rejected(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch.machine.selections["inbound_transport"] = "gmail-in"
    orch.machine.selections["outbound_transport"] = "gmail-out"
    with pytest.raises(TemplateTransitionError, match="inbound/outbound"):
        orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    answers = {
        "template_id": "aliaster-bot",
        "components": ["core", "policy", "alias.simplelogin", "transport.gmail"],
        "secrets_in_vault": True,
        "env": {"ALIASTER_AGENT": "grok-bot", "ALIASTER_DOMAIN_ALLOWLIST": "aliases.example"},
        "binding": {
            "domain": "aliases.example",
            "alias": "shop@aliases.example",
            "forwarding_destination": "owner@example.net",
            "identity_name": "shopping",
        },
        "principal": "grok-bot",
        "send_mode": "reply-only",
        "policy": {
            "agent": "grok-bot",
            "new_send_recipients": {
                "mode": "deny-new-send",
                "recipients": [],
                "domains": [],
                "allow_all_confirmed": False,
            },
            "daily_quota": 20,
            "grants": ["READ", "REPLY"],
        },
        "identities": [
            {
                "name": "shopping",
                "alias": "shop@aliases.example",
                "mailbox": "forwarding",
                "send_mode": "reply-only",
                "inbound_transport": "gmail-in",
                "outbound_transport": "gmail-out",
            }
        ],
        "mailboxes": {"forwarding": {"email": "owner@example.net"}},
    }
    with pytest.raises(IdentityConfigError, match="exactly one"):
        generate_config(answers)


def test_mail_binding_never_becomes_agent_fields(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    snap = orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    payload = snap.to_dict()
    assert "account_address" not in payload
    binding = payload.get("mail_binding") or {}
    assert binding["account_address"] == "owner@example.net"
    orch.generate_config()
    doc = yaml.safe_load((orch.workspace / "identities.yaml").read_text(encoding="utf-8"))
    ident = doc["identities"]["shopping"]
    assert ident["alias"] == "shop@aliases.example"
    assert "account_address" not in ident
    assert "mail_binding" not in ident
    tools = list_mail_tools()
    for tool in tools:
        schema = json.dumps(tool.get("inputSchema") or tool.get("parameters") or {})
        assert "account_address" not in schema
        assert "mail_binding" not in schema
        assert "transport" not in schema.lower() or "identity" in schema.lower()


def test_mcp_catalog_remains_four_tools() -> None:
    assert [tool["name"] for tool in list_mail_tools()] == list(MAIL_MCP_TOOLS)
    assert list(MAIL_MCP_TOOLS) == [
        "mail.send_mail",
        "mail.reply_thread",
        "mail.search_mail",
        "mail.get_thread",
    ]


def test_policy_only_regate_still_skips_transport_probe(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    orch.generate_config()
    orch.provider_api_calls.clear()
    orch.transport_probes.clear()
    orch.apply_policy_edit(mode="deny-new-send")
    assert orch.provider_api_calls == []
    assert orch.transport_probes == []


def test_cli_select_mail_binding_and_generate(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    result = _runner.invoke(
        app,
        ["template", "generate-config", "--workspace", str(orch.workspace), "--json"],
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["state"] == "CONFIGURED"
    skip = _policy_selected(tmp_path / "skip")
    result = _runner.invoke(
        app,
        [
            "template",
            "select-mail-binding",
            "--workspace",
            str(skip.workspace),
            "--mode",
            "skipped",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["state"] == "MAIL_BINDING_DECIDED"
    assert (payload.get("mail_binding") or {}).get("mode") == MODE_SKIPPED


def test_later_slices_remain_fail_closed(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    orch.generate_config()
    snap_pf = orch.run_preflight()
    assert snap_pf.connector.enabled is False
    assert snap_pf.connector.enabled_tools == ()
    with pytest.raises(TemplateTransitionError):
        orch.activate_identity(actor="grok-bot", reason="too-early")
    assert orch.snapshot().connector.enabled is False
    assert orch.snapshot().connector.enabled_tools == ()


def test_reselect_skip_clears_retain_existing(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    orch.select_mail_binding(MODE_MATCH, environ={"ALIASTER_GMAIL_FAKE": "1"})
    orch.select_mail_binding(
        MODE_SKIPPED,
        retain_existing=True,
        confirm_skip_downgrade=True,
    )
    assert orch.machine.selections.get("retain_existing") is True
    snap = orch.select_mail_binding(
        MODE_SKIPPED,
        retain_existing=False,
        confirm_skip_downgrade=True,
    )
    binding = snap.mail_binding or {}
    assert binding.get("retain_existing") is False
    assert orch.machine.selections.get("retain_existing") is False
    assert orch.machine.selections.get("fresh_skip") is True
    assert "transport_driver" not in orch.machine.selections


def test_to_selection_updates_always_sets_retain_existing() -> None:
    from aliaster.template.mail_binding import MailBindingDecision

    kept = MailBindingDecision(
        mode=MODE_SKIPPED,
        forwarding_destination="owner@example.net",
        transport=DRIVER_GMAIL_SELECTOR,
        driver="gmail",
        account_address="owner@example.net",
        retain_existing=True,
    )
    assert kept.to_selection_updates()["retain_existing"] is True
    cleared = MailBindingDecision(
        mode=MODE_SKIPPED,
        forwarding_destination="owner@example.net",
        transport=None,
        driver=None,
        account_address=None,
        retain_existing=False,
        fresh_skip=True,
    )
    assert cleared.to_selection_updates()["retain_existing"] is False


def test_failed_vault_bind_does_not_capture_credential_files(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch._transport_probe = _matching_probe("owner@example.net")
    token = tmp_path / "gmail-token.json"
    token.write_text('{"refresh_token":"x"}', encoding="utf-8")
    token.chmod(0o600)
    before_sel = dict(orch.machine.selections)
    before_vault = dict(orch.machine.vault_bindings)
    with pytest.raises(TemplateSecretError, match="vault binding revision"):
        orch.select_mail_binding(
            MODE_MATCH,
            environ={"GMAIL_OAUTH_TOKEN_PATH": str(token)},
        )
    assert orch.machine.selections == before_sel
    assert orch.machine.vault_bindings == before_vault
    assert "credential_files" not in orch.machine.selections
