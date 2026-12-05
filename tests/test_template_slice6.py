"""Slice 6: template docs, host schema, answers example, clean-room fixture."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import respx
import yaml

from aliaster.cases import CaseStore
from aliaster.discovery import forbidden_fields_at
from aliaster.identities import load_identities
from aliaster.lifecycle import STATE_ACTIVE, STATE_CREATED
from aliaster.onboarding import generate_config
from aliaster.template import TemplateState, template_definition
from aliaster.template.activation import yaml_identity_states
from aliaster.template.errors import TemplateError
from aliaster.template.host_schema import (
    DOC_ALIAS,
    DOC_DOMAIN,
    DOC_FORWARDING,
    DOC_IDENTITY,
    DOC_PRINCIPAL,
    HOST_SCHEMA_ID,
    VENV_MCP_COMMAND,
    answers_example_path,
    connector_path,
    packaged_grokbot_dir,
    validate_answers_example,
    validate_committed_artifacts,
    validate_connector,
)
from aliaster.template.mail_binding import MODE_MATCH
from aliaster.template.secrets import vault_placeholder
from aliaster.template.states import (
    CAPABILITY_READ,
    CAPABILITY_REPLY,
    ENCRYPTED_FILE_VAULT_ENV_NAMES,
    PROVIDER_VAULT_ENV_KEYS,
    TRANSPORT_VAULT_ENV_KEYS,
)
from tests.test_discovery import SL_BASE, _mock_sl_happy
from tests.test_template_orchestrator import _deployed
from tests.test_template_slice2 import CANARY_SECRET, _bind
from tests.test_template_slice4b import _matching_probe
from tests.test_template_slice5a import _gmail_token

_UNSAFE_TROUBLESHOOTING = (
    "paste your token in chat",
    "paste the api key into chat",
    "type the destination into chat",
    "type an api-known destination as fallback",
    "you can silently weaken",
    "set mode to allow-all without confirmation",
    "pick any transport even if the probe fails",
)


def _load_connector() -> dict:
    return json.loads(connector_path().read_text(encoding="utf-8"))


def _load_answers() -> dict:
    return json.loads(answers_example_path().read_text(encoding="utf-8"))


def test_committed_artifacts_match_host_schema_contract() -> None:
    validate_committed_artifacts()
    connector = _load_connector()
    answers = _load_answers()
    validate_connector(connector)
    validate_answers_example(answers)
    assert connector["schema"] == HOST_SCHEMA_ID
    assert connector["command"] == VENV_MCP_COMMAND
    assert connector["command"] != "aliaster-mcp"
    assert "mcpServers" not in connector
    definition = template_definition()
    assert connector["id"] == definition["id"]
    assert connector["tools"] == definition["mcp_tools"]
    assert connector["enabled"] is False
    assert connector["enabled_from"] == "ACTIVE"


def test_packaged_json_matches_integrations_grokbot_bytes() -> None:
    repo = Path(__file__).resolve().parents[1] / "integrations" / "grokbot"
    packaged = packaged_grokbot_dir()
    assert packaged.is_dir()
    assert "integrations" not in packaged.parts[-3:]
    assert (packaged / "connector.json").read_bytes() == (repo / "connector.json").read_bytes()
    assert (packaged / "onboarding.answers.example.json").read_bytes() == (
        repo / "onboarding.answers.example.json"
    ).read_bytes()


def test_packaged_grokbot_dir_missing_resources_are_template_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Missing:
        def joinpath(self, *parts: object) -> "_Missing":
            return self

        def is_file(self) -> bool:
            return False

        def is_dir(self) -> bool:
            return False

        def __str__(self) -> str:
            return "/nonexistent/packaged/grokbot"

    from aliaster.template import host_schema as host_schema_mod

    monkeypatch.setattr(host_schema_mod, "package_files", lambda _name: _Missing())
    with pytest.raises(TemplateError, match="identities.example.yaml is never a runtime fallback"):
        packaged_grokbot_dir()


def test_host_schema_never_loads_identities_example(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    example = tmp_path / "identities.example.yaml"
    example.write_text("identities: {injected: true}\nmailboxes: {}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    path = connector_path()
    assert path.name == "connector.json"
    assert "identities.example.yaml" not in str(path)
    assert json.loads(path.read_text(encoding="utf-8"))["schema"] == HOST_SCHEMA_ID


def test_secret_and_encrypted_file_syntax_match_template_schema() -> None:
    connector = _load_connector()
    vault_env = connector["vault_env"]
    for env_name in PROVIDER_VAULT_ENV_KEYS.values():
        assert vault_env[env_name] == vault_placeholder(env_name)
        assert vault_env[env_name] == f"${{secret:{env_name}}}"
    for env_name in ENCRYPTED_FILE_VAULT_ENV_NAMES:
        assert vault_env[env_name] == vault_placeholder(env_name)
        assert vault_env[env_name] == f"${{secret_file:{env_name}}}"
    assert vault_env["GMAIL_OAUTH_TOKEN_PATH"].startswith("${secret_file:")
    assert vault_env["SIMPLELOGIN_API_KEY"].startswith("${secret:")
    assert "GMAIL_OAUTH_TOKEN" not in vault_env
    file_names = {
        item["env_name"] for item in connector["encrypted_inputs"]["encrypted_file"]
    }
    assert file_names == set(ENCRYPTED_FILE_VAULT_ENV_NAMES)
    text_names = {
        item["env_name"] for item in connector["encrypted_inputs"]["encrypted_text"]
    }
    assert "SIMPLELOGIN_API_KEY" in text_names
    assert "GMAIL_OAUTH_TOKEN_PATH" not in text_names


def test_validate_connector_requires_encrypted_input_arrays() -> None:
    connector = _load_connector()
    missing_files = copy.deepcopy(connector)
    del missing_files["encrypted_inputs"]["encrypted_file"]
    with pytest.raises(TemplateError, match="arrays are required"):
        validate_connector(missing_files)
    missing_text = copy.deepcopy(connector)
    missing_text["encrypted_inputs"]["encrypted_text"] = None
    with pytest.raises(TemplateError, match="arrays are required"):
        validate_connector(missing_text)


def test_validate_connector_rejects_duplicate_and_overlapping_env_names() -> None:
    connector = _load_connector()
    dup_file = copy.deepcopy(connector)
    dup_file["encrypted_inputs"]["encrypted_file"].append(
        dict(dup_file["encrypted_inputs"]["encrypted_file"][0])
    )
    with pytest.raises(TemplateError, match="duplicate encrypted_file"):
        validate_connector(dup_file)
    dup_text = copy.deepcopy(connector)
    dup_text["encrypted_inputs"]["encrypted_text"].append(
        dict(dup_text["encrypted_inputs"]["encrypted_text"][0])
    )
    with pytest.raises(TemplateError, match="duplicate encrypted_text"):
        validate_connector(dup_text)
    overlap = copy.deepcopy(connector)
    overlap["encrypted_inputs"]["encrypted_text"].append(
        dict(overlap["encrypted_inputs"]["encrypted_file"][0])
    )
    with pytest.raises(TemplateError, match="cannot appear in both"):
        validate_connector(overlap)


def test_connector_has_no_hardcoded_operator_domain_or_account() -> None:
    connector = _load_connector()
    blob = json.dumps(connector)
    assert "ALIASTER_DOMAIN_ALLOWLIST" not in connector["env"]
    assert "example.com" not in blob
    assert "aliases.example" not in blob
    assert "@" not in blob or "${" in blob
    for needle in (bytes((113, 117, 97, 99, 105, 122, 46, 99, 111, 109)).decode("ascii"), "cursor.com", "gmail.com"):
        assert needle not in blob.lower()
    assert connector["notes"]["no_hardcoded_operator_domain_or_account"] is True


def test_answers_example_is_versioned_secret_free_created_single_transport() -> None:
    answers = _load_answers()
    assert answers["version"] == 1
    assert answers["secrets_in_vault"] is True
    assert answers["binding"]["domain"] == DOC_DOMAIN
    assert answers["binding"]["alias"] == DOC_ALIAS
    assert answers["binding"]["forwarding_destination"] == DOC_FORWARDING
    assert answers["mail_binding"]["mode"] == "match-forwarding"
    assert answers["mail_binding"]["transport"] == "gmail-a"
    assert answers["mail_binding"].get("inbound_transport") is None
    assert answers["mail_binding"].get("outbound_transport") is None
    assert answers["identities"][0]["state"] == "CREATED"
    assert answers["identities"][0]["transport"] == "gmail-a"
    assert answers["policy"]["new_send_recipients"]["mode"] == "deny-new-send"
    for key in set(PROVIDER_VAULT_ENV_KEYS.values()) | set(TRANSPORT_VAULT_ENV_KEYS.values()):
        assert key not in answers["env"]
    gen = generate_config(answers)
    ident = gen.identities["identities"][DOC_IDENTITY]
    assert ident["state"] == "CREATED"
    assert ident["transport"] == "gmail-a"
    assert "inbound_transport" not in ident
    assert CANARY_SECRET not in gen.identities_yaml()
    assert "SIMPLELOGIN_API_KEY" not in gen.env_text
    hits = [
        hit
        for hit in forbidden_fields_at(answers)
        if not hit.startswith("$.vault_bindings.")
        and hit.split(".")[-1]
        not in set(PROVIDER_VAULT_ENV_KEYS.values()) | set(TRANSPORT_VAULT_ENV_KEYS.values())
    ]
    assert hits == [], hits


def test_answers_example_replaced_pre_discovery_placeholder() -> None:
    answers = _load_answers()
    blob = json.dumps(answers)
    assert "cursor@example.com" not in blob
    assert "allow_domains" not in blob
    assert answers["identities"][0]["name"] == DOC_IDENTITY
    assert "mailbox" in answers["identities"][0]
    assert answers["mailboxes"]["forwarding"]["email"] == DOC_FORWARDING


def _repo_grokbot_readme() -> Path:
    return Path(__file__).resolve().parents[1] / "integrations" / "grokbot" / "README.md"


def test_troubleshooting_never_recommends_unsafe_repairs() -> None:
    readme = _repo_grokbot_readme().read_text(encoding="utf-8")
    lower = readme.lower()
    for phrase in _UNSAFE_TROUBLESHOOTING:
        assert phrase not in lower, phrase
    assert "never paste" in lower
    assert "never type" in lower or "do not type" in lower
    assert "never silently" in lower or "do not silently" in lower
    assert "cannot prove" in lower
    assert "policy-only" in lower
    assert "re-gate" in lower or "re-gating" in lower


def test_docs_cover_slice6_architecture_policy_and_lifecycle() -> None:
    root = Path(__file__).resolve().parents[1] / "docs"
    architecture = (root / "ARCHITECTURE.md").read_text(encoding="utf-8")
    plan = (root / "PLAN_REVIEW.md").read_text(encoding="utf-8")
    mcp = (root / "MCP.md").read_text(encoding="utf-8")
    gmail = (root / "GMAIL.md").read_text(encoding="utf-8")
    grokbot = _repo_grokbot_readme().read_text(encoding="utf-8")
    combined = "\n".join([architecture, plan, mcp, gmail, grokbot])
    assert "one Mailbox" in architecture and "one MailTransport" in architecture
    assert "post-v1" in architecture.lower() or "deferred" in architecture.lower()
    assert "allow-all" in architecture
    assert "denylist" in architecture
    assert "fail-closed" in architecture.lower() or "fail closed" in architecture.lower()
    assert "CREATED" in architecture and "audited" in architecture.lower()
    assert "Architecture/Policy review" in plan or "Architecture/Policy review" in architecture
    assert "aliaster gmail authorize" in gmail
    assert "GMAIL_OAUTH_REFRESH_CACHE_PATH" in gmail
    assert "real-user authorization" in gmail and "on-site acceptance" in gmail
    assert "read-only host injection" in gmail and "real-user authorization" in gmail
    assert "forwarding destination" in grokbot.lower()
    assert "match-forwarding" in grokbot
    assert "dedicated-outbound" in grokbot
    assert "Identity" in mcp
    assert "CREATED" in grokbot and "ACTIVE" in grokbot
    assert "dual" in combined.lower()


@respx.mock
def test_clean_room_confirm_deploy_discover_choose_policy_bind_doctor_activate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC1: full template path without hand-editing .env."""
    orch, _, recorded = _deployed(tmp_path)
    workspace = orch.workspace
    assert recorded[:2] == ["CONFIRMED", "DEPLOYED"]
    assert orch.snapshot().connector.enabled is False
    command = orch.snapshot().connector.command
    assert str(workspace / ".venv" / "bin" / "aliaster-mcp") == command

    _bind(orch, canary=CANARY_SECRET, revision="rev-provider")
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("SIMPLELOGIN_BASE_URL", SL_BASE)
    _mock_sl_happy()
    discovered = orch.discover_provider(environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET})
    assert discovered.state is TemplateState.DISCOVERED
    destinations = [item["address"] for item in discovered.discovery["destinations"]]
    assert DOC_FORWARDING in destinations

    orch.select_provider_binding(
        domain=DOC_DOMAIN,
        alias=DOC_ALIAS,
        forwarding_destination=DOC_FORWARDING,
        identity_name=DOC_IDENTITY,
    )
    orch.select_principal(DOC_PRINCIPAL)
    orch.select_recipient_policy("deny-new-send")

    token = _gmail_token(workspace / "gmail-token.json")
    orch._transport_probe = _matching_probe(DOC_FORWARDING)
    orch.select_mail_binding(
        MODE_MATCH,
        environ={"GMAIL_OAUTH_TOKEN_PATH": str(token)},
        vault_revision="rev-gmail",
    )
    configured = orch.generate_config()
    assert configured.state is TemplateState.CONFIGURED

    env_path = workspace / ".env"
    env_text = env_path.read_text(encoding="utf-8") if env_path.is_file() else ""
    assert CANARY_SECRET not in env_text
    assert "refresh-token" not in env_text
    assert "SIMPLELOGIN_API_KEY" not in env_text
    assert "GMAIL_OAUTH_TOKEN_PATH" not in env_text
    yaml_text = (workspace / "identities.yaml").read_text(encoding="utf-8")
    assert CANARY_SECRET not in yaml_text
    assert yaml.safe_load(yaml_text)["identities"][DOC_IDENTITY]["state"] == "CREATED"

    launch = {
        "SIMPLELOGIN_API_KEY": CANARY_SECRET,
        "GMAIL_OAUTH_TOKEN_PATH": str(token),
        "ALIASTER_AGENT": DOC_PRINCIPAL,
    }
    preflight = orch.run_preflight(environ=launch)
    assert preflight.state is TemplateState.PREFLIGHT_PASSED
    assert preflight.connector.enabled is False

    activated = orch.activate_identity(
        actor=DOC_PRINCIPAL, reason="onboarding-activation"
    )
    assert activated.state is TemplateState.IDENTITY_ACTIVATED
    assert yaml_identity_states(workspace / "identities.yaml")[DOC_IDENTITY] == STATE_CREATED
    assert activated.connector.enabled is False

    final = orch.finalize_activation(environ=launch)
    assert final.state is TemplateState.ACTIVE
    assert final.connector.enabled is True
    assert CAPABILITY_READ in final.connector.effective_capabilities
    assert CAPABILITY_REPLY in final.connector.effective_capabilities
    assert "mail.send_mail" not in final.connector.enabled_tools
    mapping = load_identities(workspace / "identities.yaml")
    store = CaseStore(workspace / "cases.db")
    try:
        mapping.ensure_overlay(store)
        rec = mapping.registry.resolve(DOC_IDENTITY)
        assert rec.state == STATE_ACTIVE
    finally:
        store.close()
    assert CANARY_SECRET not in env_text
    answers = json.loads((workspace / "answers.json").read_text(encoding="utf-8"))
    assert CANARY_SECRET not in json.dumps(answers)
    assert answers["identities"][0]["state"] == "CREATED"
    assert answers["mail_binding"]["mode"] == "match-forwarding"
    assert str(token) not in json.dumps(answers)
