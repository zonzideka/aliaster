"""Slice 4a: discovery selection, principal, recipient policy, re-gate."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from aliaster.agent import MAIL_MCP_TOOLS
from aliaster.discovery import forbidden_fields_at
from aliaster.mail_contract import list_mail_tools
from aliaster.onboarding import generate_config
from aliaster.exceptions import IdentityConfigError
from aliaster.policy import (
    MODE_ALLOW_ALL,
    MODE_ALLOWLIST,
    MODE_DENY_NEW_SEND,
    MODE_DENYLIST,
    parse_policy_config,
)
from aliaster.slctl.cli import app
from aliaster.template import (
    TemplateOrchestrator,
    TemplateState,
    TemplateTransitionError,
)
from aliaster.template.selection import validate_provider_binding
from tests.test_template_orchestrator import REPLACEMENT_PIN, _deployed
from tests.helpers import advance_for_tests
from tests.test_template_slice2 import CANARY_SECRET, _bind

_runner = CliRunner()

DISCOVERY = {
    "version": 1,
    "provider": "simplelogin",
    "capabilities": ["FORWARD_INBOUND", "REPLY_AS_ALIAS"],
    "complete": True,
    "setup_blocked": False,
    "free_text_destination": False,
    "warnings": [],
    "domains": [
        {"domain": "aliases.example", "usable": True, "unavailable_reason": None},
        {"domain": "other.example", "usable": False, "unavailable_reason": "disabled"},
    ],
    "aliases": [
        {
            "address": "shop@aliases.example",
            "enabled": True,
            "destination_addresses": ["owner@example.net"],
        },
        {
            "address": "old@aliases.example",
            "enabled": False,
            "destination_addresses": ["owner@example.net"],
        },
        {
            "address": "work@aliases.example",
            "enabled": True,
            "destination_addresses": ["other@example.net"],
        },
        {
            "address": "personal@aliases.example",
            "enabled": True,
            "destination_addresses": ["owner@example.net"],
        },
    ],
    "destinations": [
        {
            "address": "owner@example.net",
            "usable": True,
            "bound_aliases": ["shop@aliases.example", "personal@aliases.example"],
            "unavailable_reason": None,
        },
        {
            "address": "second@example.net",
            "usable": True,
            "bound_aliases": [],
            "unavailable_reason": None,
        },
        {
            "address": "unverified@example.net",
            "usable": False,
            "bound_aliases": [],
            "unavailable_reason": "unverified",
        },
    ],
}


def _discovered(tmp_path: Path) -> TemplateOrchestrator:
    orch, _, _ = _deployed(tmp_path)
    _bind(orch)
    orch.workspace.joinpath(".aliaster").mkdir(parents=True, exist_ok=True)
    orch._write_discovery(DISCOVERY)
    advance_for_tests(orch, TemplateState.DISCOVERED, discovery_complete=True)
    return orch


def _policy_selected(tmp_path: Path) -> TemplateOrchestrator:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    orch.select_principal("grok-bot")
    orch.select_recipient_policy("deny-new-send")
    return orch


def _assert_secret_free(payload: object) -> None:
    blob = json.dumps(payload) if not isinstance(payload, str) else payload
    assert CANARY_SECRET not in blob
    hits = forbidden_fields_at(payload) if not isinstance(payload, str) else []
    leaked = [
        h
        for h in hits
        if not h.startswith("$.vault_bindings.")
        and h.split(".")[-1]
        not in {"SIMPLELOGIN_API_KEY", "ADDY_API_KEY", "CLOUDFLARE_API_TOKEN"}
    ]
    assert leaked == [], leaked


def test_binding_prompt_lists_every_usable_destination_without_position_default(
    tmp_path: Path,
) -> None:
    orch = _discovered(tmp_path)
    prompt = orch.next_prompt()
    assert prompt is not None
    assert prompt["implemented"] is True
    assert prompt["free_text_destination"] is False
    assert prompt["position_based"] is False
    assert prompt["selected"] is None
    dest_ids = [item["id"] for item in prompt["options"]["destinations"]]
    assert dest_ids == ["owner@example.net", "second@example.net"]
    assert "unverified@example.net" not in dest_ids
    assert all(item.get("usable") for item in prompt["options"]["destinations"])


def test_selection_from_complete_discovery_not_retyped_or_indexed(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    with pytest.raises(TemplateTransitionError, match="list position"):
        orch.select_provider_binding(
            domain="0",
            alias="shop@aliases.example",
            forwarding_destination="owner@example.net",
            identity_name="shopping",
        )
    with pytest.raises(TemplateTransitionError, match="list position"):
        orch.select_provider_binding(
            domain="aliases.example",
            alias="1",
            forwarding_destination="owner@example.net",
            identity_name="shopping",
        )
    with pytest.raises(TemplateTransitionError, match="free-text"):
        orch.select_provider_binding(
            domain="aliases.example",
            alias="shop@aliases.example",
            forwarding_destination="typed-in@example.net",
            identity_name="shopping",
        )
    snap = orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    assert snap.state is TemplateState.PROVIDER_BINDING_SELECTED
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    _assert_secret_free(answers)
    assert answers["binding"]["alias"] == "shop@aliases.example"
    assert "alias_id" not in answers["binding"]
    assert set(answers["binding"]) == {
        "domain",
        "alias",
        "forwarding_destination",
        "identity_name",
    }
    assert answers["env"]["ALIASTER_DOMAIN_ALLOWLIST"] == "aliases.example"


def test_identity_is_named_and_raw_discovery_absent_from_answers(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    assert answers["identities"][0]["name"] == "shopping"
    assert answers["identities"][0]["alias"] == "shop@aliases.example"
    blob = json.dumps(answers)
    assert "signed_suffix" not in blob
    assert "mailbox_id" not in blob
    assert "destination_addresses" not in blob


def test_unproven_relationship_and_unusable_destination_rejected(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    with pytest.raises(TemplateTransitionError, match="proven discovery relationship"):
        orch.select_provider_binding(
            domain="aliases.example",
            alias="shop@aliases.example",
            forwarding_destination="second@example.net",
            identity_name="shopping",
        )
    with pytest.raises(TemplateTransitionError, match="inactive or unverified"):
        orch.select_provider_binding(
            domain="aliases.example",
            alias="shop@aliases.example",
            forwarding_destination="unverified@example.net",
            identity_name="shopping",
        )
    with pytest.raises(TemplateTransitionError, match="not enabled"):
        orch.select_provider_binding(
            domain="aliases.example",
            alias="old@aliases.example",
            forwarding_destination="owner@example.net",
            identity_name="shopping",
        )


def test_incomplete_discovery_cannot_select() -> None:
    incomplete = dict(DISCOVERY, complete=False)
    with pytest.raises(TemplateTransitionError, match="incomplete"):
        validate_provider_binding(
            discovery=incomplete,
            domain="aliases.example",
            alias="shop@aliases.example",
            destination="owner@example.net",
            identity_name="shopping",
        )


def test_principal_and_agent_cannot_diverge(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    orch.select_principal("grok-bot")
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    assert answers["principal"] == "grok-bot"
    assert answers["env"]["ALIASTER_AGENT"] == "grok-bot"
    with pytest.raises(IdentityConfigError, match="cannot diverge"):
        generate_config(
            {
                **answers,
                "env": {**answers["env"], "ALIASTER_AGENT": "other-bot"},
                "secrets_in_vault": True,
            }
        )


def test_principal_alignment_is_case_insensitive(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    orch.select_principal("grok-bot")
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    policy = dict(answers.get("policy") or {})
    policy["agent"] = "GROK-BOT"
    gen = generate_config(
        {
            **answers,
            "principal": "Grok-Bot",
            "policy": policy,
            "env": {**answers["env"], "ALIASTER_AGENT": "grok-bot"},
            "secrets_in_vault": True,
        }
    )
    assert gen.identities["policy"]["grants"]


def test_missing_send_mode_does_not_imply_allow(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    orch.select_principal("grok-bot")
    orch.select_recipient_policy()
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    identities = list(answers["identities"])
    identities[0] = {k: v for k, v in identities[0].items() if k != "send_mode"}
    with pytest.raises(IdentityConfigError, match="missing does not imply allow"):
        generate_config(
            {
                **answers,
                "identities": identities,
                "send_mode": "",
                "secrets_in_vault": True,
            }
        )


def test_recipient_policy_defaults_to_deny_new_send(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    orch.select_principal("grok-bot")
    prompt = orch.next_prompt()
    assert prompt is not None
    assert prompt["default"] == MODE_DENY_NEW_SEND
    assert prompt["recommended"] == MODE_DENY_NEW_SEND
    assert prompt["preset_lists"] is False
    assert prompt["wildcard"] is False
    snap = orch.select_recipient_policy()
    assert snap.state is TemplateState.RECIPIENT_POLICY_SELECTED
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    nsr = answers["policy"]["new_send_recipients"]
    assert nsr["mode"] == MODE_DENY_NEW_SEND
    assert nsr["recipients"] == []
    assert nsr["domains"] == []
    assert nsr["allow_all_confirmed"] is False
    assert answers["send_mode"] == "reply-only"
    assert answers["policy"]["grants"] == ["READ", "REPLY"]
    audit = orch.machine.selections.get("policy_audit") or []
    assert audit
    assert audit[-1]["mode"] == MODE_DENY_NEW_SEND
    assert "config_fingerprint" in audit[-1]
    assert "recipients" not in audit[-1]
    assert "allowed" not in audit[-1]


def test_allow_all_requires_separate_confirmation(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    orch.select_principal("grok-bot")
    with pytest.raises(TemplateTransitionError, match="separate confirmation"):
        orch.select_recipient_policy("allow-all")
    with pytest.raises(TemplateTransitionError, match="wildcard"):
        orch.select_recipient_policy("*")
    snap = orch.select_recipient_policy("allow-all", allow_all_confirmed=True)
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    nsr = answers["policy"]["new_send_recipients"]
    assert nsr["mode"] == MODE_ALLOW_ALL
    assert nsr["allow_all_confirmed"] is True
    assert answers["send_mode"] == "allow"
    audit = orch.machine.selections["policy_audit"][-1]
    assert audit["allow_all_confirmed"] is True
    assert "allowed" not in audit
    gen = generate_config({**answers, "secrets_in_vault": True, "components": answers["components"] + ["transport.gmail"]})
    parsed = parse_policy_config(gen.identities["policy"])
    assert parsed.recipient_mode == MODE_ALLOW_ALL
    assert parsed.allow_all_confirmed is True


def test_allowlist_and_denylist_are_user_entered_without_preset(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    orch.select_principal("grok-bot")
    with pytest.raises(TemplateTransitionError, match="at least one"):
        orch.select_recipient_policy("allowlist")
    orch.select_recipient_policy(
        "allowlist", domains=["cursor.com"], recipients=["partner@openai.com"]
    )
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    nsr = answers["policy"]["new_send_recipients"]
    assert nsr["mode"] == MODE_ALLOWLIST
    assert nsr["domains"] == ["cursor.com"]
    assert nsr["recipients"] == ["partner@openai.com"]
    gen = generate_config({**answers, "secrets_in_vault": True, "components": answers["components"] + ["transport.gmail"]})
    parsed = parse_policy_config(gen.identities["policy"])
    assert parsed.recipient_allowed("help@cursor.com")
    assert not parsed.recipient_allowed("evil@evil.com")

    orch.select_recipient_policy("denylist", domains=["evil.com"])
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    assert answers["policy"]["new_send_recipients"]["mode"] == MODE_DENYLIST


def test_domain_allowlist_from_confirmed_selection_only(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    with pytest.raises(IdentityConfigError, match="confirmed selections"):
        generate_config(
            {
                **answers,
                "env": {**answers["env"], "ALIASTER_DOMAIN_ALLOWLIST": "other.example"},
                "secrets_in_vault": True,
            }
        )


def test_policy_only_regate_skips_discovery_and_transport_probe(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    orch.select_principal("grok-bot")
    orch.select_recipient_policy("deny-new-send")
    orch.provider_api_calls.clear()
    orch.transport_probes.clear()
    snap = orch.apply_policy_edit(
        mode="allowlist",
        domains=["cursor.com"],
        daily_quota=5,
    )
    assert snap.state is TemplateState.RECIPIENT_POLICY_SELECTED
    assert orch.provider_api_calls == []
    assert orch.transport_probes == []
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    assert answers["policy"]["new_send_recipients"]["mode"] == MODE_ALLOWLIST
    assert "allowed" not in orch.machine.selections["policy_audit"][-1]


def test_first_binding_persist_includes_proof_fingerprint(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    state = json.loads(
        (orch.workspace / ".aliaster" / "state.json").read_text(encoding="utf-8")
    )
    stored = state["selections"].get("binding_proof_fingerprint")
    assert stored
    assert stored == orch._binding_fingerprint()
    assert state["state"] == TemplateState.PROVIDER_BINDING_SELECTED.value


def test_binding_fingerprint_error_restores_selections(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    before = dict(orch.machine.selections)
    with patch.object(
        type(orch), "_binding_fingerprint", side_effect=OSError("disk")
    ):
        with pytest.raises(OSError, match="disk"):
            orch.select_provider_binding(
                domain="aliases.example",
                alias="shop@aliases.example",
                forwarding_destination="owner@example.net",
                identity_name="shopping",
            )
    assert orch.machine.selections == before
    assert orch.machine.state is TemplateState.DISCOVERED


def _reject_regate_after(orch: TemplateOrchestrator) -> None:
    with pytest.raises(TemplateTransitionError, match="full gate"):
        orch.apply_policy_edit(mode="deny-new-send")


def test_binding_change_rejects_lightweight_regate(tmp_path: Path) -> None:
    orch = _policy_selected(tmp_path)
    orch.machine.selections["alias"] = "work@aliases.example"
    _reject_regate_after(orch)


@pytest.mark.parametrize(
    "factor",
    [
        "provider",
        "alias",
        "destination",
        "secret",
        "transport",
        "version",
        "lifecycle",
        "identities_yaml",
    ],
)
def test_binding_factor_changes_reject_lightweight_regate(
    tmp_path: Path, factor: str
) -> None:
    orch = _policy_selected(tmp_path)
    if factor == "alias":
        orch.machine.selections["alias"] = "work@aliases.example"
    elif factor == "destination":
        orch.machine.selections["forwarding_destination"] = "second@example.net"
    elif factor == "provider":
        orch.machine.selections["provider"] = "addy"
    elif factor == "secret":
        key = next(iter(orch.machine.vault_bindings))
        orch.machine.vault_bindings[key] = "rotated-new-rev-xyz"
        orch.machine.persist()
    elif factor == "version":
        orch.machine.pin = REPLACEMENT_PIN
        orch.machine.persist()
    elif factor == "transport":
        orch.machine.selections["transport"] = "gmail-api-a"
    elif factor == "lifecycle":
        orch.machine.selections["mail_binding_mode"] = "dedicated-outbound"
    elif factor == "identities_yaml":
        (orch.workspace / "identities.yaml").write_text(
            "identities: {}\nmailboxes: {}\n", encoding="utf-8"
        )
    else:
        raise AssertionError(factor)
    _reject_regate_after(orch)


def test_mail_binding_prompt_is_implemented(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    orch.select_provider_binding(
        domain="aliases.example",
        alias="shop@aliases.example",
        forwarding_destination="owner@example.net",
        identity_name="shopping",
    )
    orch.select_principal("grok-bot")
    orch.select_recipient_policy("deny-new-send")
    prompt = orch.next_prompt()
    assert prompt is not None
    assert prompt["target_state"] == "MAIL_BINDING_DECIDED"
    assert prompt.get("implemented") is True
    assert prompt.get("slice") == "4c"
    assert prompt.get("infer_driver_from_domain") is False
    assert prompt.get("single_transport") is True
    assert prompt.get("dual_transport") is False
    assert prompt.get("reference_default_driver") == "gmail"
    drivers = {item["id"]: item for item in prompt["options"]["transports"]}
    assert drivers["gmail"]["grokbot_bindable"] is True
    assert drivers["gmail"]["reference_default"] is True
    assert drivers["graph"]["grokbot_bindable"] is True
    assert drivers["graph"]["modes"] == ["read-only", "reply-only", "new-thread", "allow"]
    assert "native conversation reply" in drivers["graph"]["reason"]
    assert "native reply is not implemented" not in drivers["graph"]["reason"]
    assert "Slice 4c" not in drivers["graph"]["reason"]
    assert drivers["imap_smtp"]["grokbot_bindable"] is True
    assert drivers["himalaya"]["grokbot_bindable"] is True
    assert drivers["himalaya"]["modes"] == ["read-only"]


def test_mcp_catalog_remains_four_tools() -> None:
    assert [tool["name"] for tool in list_mail_tools()] == list(MAIL_MCP_TOOLS)


def test_cli_select_binding_and_policy(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    result = _runner.invoke(
        app,
        [
            "template",
            "select-binding",
            "--workspace",
            str(orch.workspace),
            "--domain",
            "aliases.example",
            "--alias",
            "shop@aliases.example",
            "--destination",
            "owner@example.net",
            "--identity-name",
            "shopping",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["state"] == "PROVIDER_BINDING_SELECTED"
    result = _runner.invoke(
        app,
        [
            "template",
            "select-principal",
            "grok-bot",
            "--workspace",
            str(orch.workspace),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.stdout
    result = _runner.invoke(
        app,
        [
            "template",
            "select-recipient-policy",
            "--workspace",
            str(orch.workspace),
            "--mode",
            "deny-new-send",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["state"] == "RECIPIENT_POLICY_SELECTED"


def test_atomic_answers_write_on_failed_binding(tmp_path: Path) -> None:
    orch = _discovered(tmp_path)
    before = (orch.workspace / "answers.json").read_text(encoding="utf-8")
    with pytest.raises(TemplateTransitionError):
        orch.select_provider_binding(
            domain="aliases.example",
            alias="shop@aliases.example",
            forwarding_destination="second@example.net",
            identity_name="shopping",
        )
    after = (orch.workspace / "answers.json").read_text(encoding="utf-8")
    assert after == before
    assert orch.snapshot().state is TemplateState.DISCOVERED
