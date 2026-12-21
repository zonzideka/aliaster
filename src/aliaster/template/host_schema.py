"""Slice 6: validated Grok Bot host schema and secret-free answers example.

The Grok Bot vendor template schema is not checked in. This module is the
Aliaster-side contract: venv-local MCP command, encrypted-text /
encrypted-file vault substitution, no hardcoded operator domain or account,
and a versioned discovery / recipient-policy / single-Transport / CREATED
answers document.

Runtime artifacts ship as package data and are read via
``importlib.resources`` (source checkout and wheel install):

- ``aliaster/template/data/grokbot/connector.json``
- ``aliaster/template/data/grokbot/onboarding.answers.example.json``

The repository copies under ``integrations/grokbot/`` must stay byte-identical
(enforced by tests). ``identities.example.yaml`` is never a runtime fallback.
"""

from __future__ import annotations

import json
import re
from importlib.resources import files as package_files
from pathlib import Path
from typing import Any, Mapping

from aliaster.agent import MAIL_MCP_TOOLS
from aliaster.discovery import forbidden_fields_at
from aliaster.onboarding import generate_config
from aliaster.template.definition import (
    TEMPLATE_ID,
    TEMPLATE_NAME,
    TEMPLATE_VERSION,
    pin_policy_dict,
    template_definition,
)
from aliaster.template.errors import TemplateError
from aliaster.template.secrets import (
    VAULT_FILE_PLACEHOLDER_PREFIX,
    VAULT_PLACEHOLDER_PREFIX,
    VAULT_PLACEHOLDER_SUFFIX,
    vault_placeholder,
)
from aliaster.template.states import (
    ENCRYPTED_FILE_VAULT_ENV_NAMES,
    ENCRYPTED_TEXT_VAULT_ENV_NAMES,
    FROZEN_MCP_TOOLS,
    PROVIDER_SECRET_CONTROL,
    PROVIDER_VAULT_ENV_KEYS,
    TRANSPORT_VAULT_ENV_KEYS,
    TemplateState,
)

HOST_SCHEMA_ID = "aliaster-grokbot-host/v1"
WORKDIR_TOKEN = "${WORKDIR}"
PRINCIPAL_TOKEN = "${principal}"
VENV_MCP_COMMAND = f"{WORKDIR_TOKEN}/.venv/bin/aliaster-mcp"

# Documentation-only public addresses. Never real operator values or secrets.
DOC_DOMAIN = "aliases.example"
DOC_ALIAS = "shop@aliases.example"
DOC_FORWARDING = "owner@example.net"
DOC_PRINCIPAL = "grok-bot"
DOC_IDENTITY = "shopping"
DOC_VAULT_REVISION = "<vault-revision>"

_EMAIL_RE = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.IGNORECASE)
# Concrete domains that must not appear in the host schema (documentation
# fixtures belong in the answers example, never here).
_OPERATOR_DOMAIN_NEEDLES = (
    "gmail.com",
    "google.com",
    "simplelogin.com",
    "addy.io",
    "cloudflare.com",
)


PACKAGED_GROKBOT_RESOURCE = ("data", "grokbot")
PACKAGED_GROKBOT_FILES = (
    "connector.json",
    "onboarding.answers.example.json",
)
_MISSING_PACKAGED_TEMPLATES = (
    "packaged Grok Bot template resources are missing from the installed "
    "aliaster distribution; reinstall from the private git repository "
    "(source checkout or pipx). identities.example.yaml is never a runtime fallback"
)


def packaged_grokbot_dir() -> Path:
    """Installed ``aliaster/template/data/grokbot`` directory.

    Resources ship as package data and are located with
    ``importlib.resources``, so a source checkout and a wheel install both
    resolve the same files. Missing resources fail closed with
    :class:`TemplateError`. This never walks to the repository root, never
    falls back to ``integrations/``, and never loads ``identities.example.yaml``.
    """
    try:
        root = package_files("aliaster.template").joinpath(*PACKAGED_GROKBOT_RESOURCE)
    except (ModuleNotFoundError, FileNotFoundError) as exc:
        raise TemplateError(_MISSING_PACKAGED_TEMPLATES) from exc

    missing = [name for name in PACKAGED_GROKBOT_FILES if not root.joinpath(name).is_file()]
    if missing:
        raise TemplateError(f"{_MISSING_PACKAGED_TEMPLATES}: missing {', '.join(missing)}")

    directory = _durable_resource_dir(root)
    for name in PACKAGED_GROKBOT_FILES:
        if not (directory / name).is_file():
            raise TemplateError(f"{_MISSING_PACKAGED_TEMPLATES}: missing {name}")
    return directory


def _durable_resource_dir(root: Any) -> Path:
    """Map an importlib Traversable directory to a real Path, or fail closed."""
    candidates: list[Path] = []
    if isinstance(root, Path):
        candidates.append(root)
    else:
        to_path = getattr(root, "__fspath__", None)
        if callable(to_path):
            candidates.append(Path(to_path()))
        text = str(root)
        if text and not text.startswith("<"):
            candidates.append(Path(text))
        paths = getattr(root, "_paths", None) or getattr(root, "_path", None)
        if isinstance(paths, (list, tuple)):
            candidates.extend(Path(item) for item in paths)
        elif paths is not None:
            candidates.append(Path(paths))
    seen: set[Path] = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.is_dir() and all(
            (resolved / name).is_file() for name in PACKAGED_GROKBOT_FILES
        ):
            return resolved
    raise TemplateError(_MISSING_PACKAGED_TEMPLATES)


def connector_path() -> Path:
    path = packaged_grokbot_dir() / "connector.json"
    if not path.is_file():
        raise TemplateError(
            "packaged Grok Bot connector.json is missing from the installed "
            "distribution; identities.example.yaml is never a runtime fallback"
        )
    return path


def answers_example_path() -> Path:
    path = packaged_grokbot_dir() / "onboarding.answers.example.json"
    if not path.is_file():
        raise TemplateError(
            "packaged onboarding.answers.example.json is missing from the "
            "installed distribution; identities.example.yaml is never a runtime fallback"
        )
    return path


def _encrypted_inputs() -> dict[str, list[dict[str, str]]]:
    text: list[dict[str, str]] = [
        {
            "env_name": env_name,
            "control": PROVIDER_SECRET_CONTROL,
            "placeholder": vault_placeholder(env_name),
            "provider": provider,
        }
        for provider, env_name in PROVIDER_VAULT_ENV_KEYS.items()
    ]
    text.extend(
        {
            "env_name": env_name,
            "control": "encrypted_text",
            "placeholder": vault_placeholder(env_name),
        }
        for env_name in sorted(ENCRYPTED_TEXT_VAULT_ENV_NAMES - set(PROVIDER_VAULT_ENV_KEYS.values()))
    )
    files = [
        {
            "env_name": env_name,
            "control": "encrypted_file",
            "placeholder": vault_placeholder(env_name),
        }
        for env_name in sorted(ENCRYPTED_FILE_VAULT_ENV_NAMES)
    ]
    return {"encrypted_text": text, "encrypted_file": files}


def host_connector_document() -> dict[str, Any]:
    """Deployable Aliaster-side Grok Bot host schema (no secrets, no operator values)."""
    definition = template_definition()
    vault_env = {
        env_name: vault_placeholder(env_name)
        for env_name in sorted(
            set(PROVIDER_VAULT_ENV_KEYS.values()) | set(TRANSPORT_VAULT_ENV_KEYS.values())
        )
    }
    return {
        "schema": HOST_SCHEMA_ID,
        "id": TEMPLATE_ID,
        "name": TEMPLATE_NAME,
        "version": TEMPLATE_VERSION,
        "enabled": False,
        "enabled_from": TemplateState.ACTIVE.value,
        "command": VENV_MCP_COMMAND,
        "args": [],
        "tools": list(MAIL_MCP_TOOLS),
        "mcp_tools": list(FROZEN_MCP_TOOLS),
        "env": {
            "ALIASTER_CONFIG": f"{WORKDIR_TOKEN}/identities.yaml",
            "ALIASTER_CASES": f"{WORKDIR_TOKEN}/cases.db",
            "ALIASTER_AGENT": PRINCIPAL_TOKEN,
        },
        "vault_env": vault_env,
        "encrypted_inputs": _encrypted_inputs(),
        "pin_policy": pin_policy_dict(),
        "full_send_components": list(definition["full_send_components"]),
        "install_extras": list(definition["install_extras"]),
        "vault_consumers": list(definition["vault_consumers"]),
        "notes": {
            "venv_local_command": True,
            "no_hardcoded_operator_domain_or_account": True,
            "domain_allowlist_from_confirmed_discovery_only": True,
            "secrets_injected_at_process_launch": True,
            "secrets_never_copied_to_dotenv": True,
            "connector_disabled_until_audited_active": True,
            "empty_allowlist_is_deny_all": True,
            "host_vendor_schema_not_checked_in": True,
        },
    }


def example_answers_document() -> dict[str, Any]:
    """Versioned secret-free recommended-default answers (CREATED, match-forwarding)."""
    return {
        "version": 1,
        "template_id": TEMPLATE_ID,
        "template_version": TEMPLATE_VERSION,
        "secrets_in_vault": True,
        "provider": "simplelogin",
        "components": [
            "core",
            "alias.simplelogin",
            "policy",
            "transport.gmail",
        ],
        "env": {
            "ALIASTER_DOMAIN_ALLOWLIST": DOC_DOMAIN,
            "ALIASTER_AGENT": DOC_PRINCIPAL,
        },
        "vault_bindings": {
            "SIMPLELOGIN_API_KEY": DOC_VAULT_REVISION,
            "GMAIL_OAUTH_TOKEN_PATH": DOC_VAULT_REVISION,
        },
        "principal": DOC_PRINCIPAL,
        "send_mode": "reply-only",
        "binding": {
            "domain": DOC_DOMAIN,
            "alias": DOC_ALIAS,
            "forwarding_destination": DOC_FORWARDING,
            "identity_name": DOC_IDENTITY,
        },
        "policy": {
            "agent": DOC_PRINCIPAL,
            "new_send_recipients": {
                "mode": "deny-new-send",
                "recipients": [],
                "domains": [],
                "allow_all_confirmed": False,
            },
            "daily_quota": 20,
            "grants": ["READ", "REPLY"],
        },
        "mail_binding": {
            "forwarding_destination": DOC_FORWARDING,
            "mode": "match-forwarding",
            "transport": "gmail-a",
            "driver": "gmail",
            "account_address": DOC_FORWARDING,
            "fallback_from": None,
            "fallback_reason": None,
            "capability_loss": [],
            "fresh_skip": False,
            "retain_existing": False,
        },
        "identities": [
            {
                "name": DOC_IDENTITY,
                "alias": DOC_ALIAS,
                "mailbox": "forwarding",
                "state": "CREATED",
                "send_mode": "reply-only",
                "transport": "gmail-a",
            }
        ],
        "mailboxes": {
            "forwarding": {
                "email": DOC_FORWARDING,
                "account": "gmail-a",
            }
        },
    }


def load_json(path: Path) -> dict[str, Any]:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise TemplateError(
            f"packaged template resource {path.name} is missing; "
            "identities.example.yaml is never a runtime fallback"
        ) from exc
    except OSError as exc:
        raise TemplateError(f"could not read packaged template resource {path.name}") from exc
    if not isinstance(loaded, dict):
        raise TemplateError(f"{path.name} must be a JSON object")
    return loaded


def _walk_strings(value: Any) -> list[str]:
    found: list[str] = []
    if isinstance(value, str):
        found.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            found.extend(_walk_strings(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_walk_strings(item))
    return found


def _assert_placeholder(env_name: str, value: str) -> None:
    expected = vault_placeholder(env_name)
    if value != expected:
        raise TemplateError(
            f"vault placeholder for {env_name} must be {expected!r}, got {value!r}"
        )
    if env_name in ENCRYPTED_FILE_VAULT_ENV_NAMES:
        if not value.startswith(VAULT_FILE_PLACEHOLDER_PREFIX):
            raise TemplateError(f"{env_name} must use encrypted-file substitution")
    else:
        if not value.startswith(VAULT_PLACEHOLDER_PREFIX):
            raise TemplateError(f"{env_name} must use encrypted-text substitution")
        if value.startswith(VAULT_FILE_PLACEHOLDER_PREFIX):
            raise TemplateError(f"{env_name} must not use secret_file substitution")
    if not value.endswith(VAULT_PLACEHOLDER_SUFFIX):
        raise TemplateError(f"{env_name} placeholder is missing closing brace")


def validate_connector(doc: Mapping[str, Any]) -> None:
    """Fail closed if the host schema is not deployable against this contract."""
    if doc.get("schema") != HOST_SCHEMA_ID:
        raise TemplateError("connector schema id mismatch")
    if doc.get("id") != TEMPLATE_ID or doc.get("name") != TEMPLATE_NAME:
        raise TemplateError("connector template id/name mismatch")
    if doc.get("version") != TEMPLATE_VERSION:
        raise TemplateError("connector template version mismatch")
    if doc.get("enabled") is not False:
        raise TemplateError("connector must ship disabled until audited ACTIVE")
    if doc.get("enabled_from") != TemplateState.ACTIVE.value:
        raise TemplateError("connector enabled_from must be ACTIVE")
    command = str(doc.get("command") or "")
    if command != VENV_MCP_COMMAND:
        raise TemplateError(
            "MCP command must be the workspace venv-local aliaster-mcp, not PATH"
        )
    if "aliaster-mcp" == command or command == "aliaster-mcp":
        raise TemplateError("ambient PATH aliaster-mcp is not allowed")
    if WORKDIR_TOKEN not in command or "/.venv/" not in command:
        raise TemplateError("MCP command must resolve from ${WORKDIR}/.venv")
    args = doc.get("args")
    if args not in ([], None):
        raise TemplateError("MCP args must be empty")
    tools = list(doc.get("tools") or [])
    if tools != list(MAIL_MCP_TOOLS):
        raise TemplateError("connector tools must equal the frozen four-tool catalog")

    env = doc.get("env")
    if not isinstance(env, dict):
        raise TemplateError("connector.env must be an object")
    if "ALIASTER_DOMAIN_ALLOWLIST" in env:
        raise TemplateError(
            "connector must not hardcode ALIASTER_DOMAIN_ALLOWLIST; "
            "the allowlist comes from confirmed discovery"
        )
    if env.get("ALIASTER_CONFIG") != f"{WORKDIR_TOKEN}/identities.yaml":
        raise TemplateError("ALIASTER_CONFIG must be workspace-relative")
    if env.get("ALIASTER_CASES") != f"{WORKDIR_TOKEN}/cases.db":
        raise TemplateError("ALIASTER_CASES must be workspace-relative")
    if env.get("ALIASTER_AGENT") != PRINCIPAL_TOKEN:
        raise TemplateError("ALIASTER_AGENT must be the selected principal token")

    vault_env = doc.get("vault_env")
    if not isinstance(vault_env, dict):
        raise TemplateError("connector.vault_env must be an object")
    expected_names = set(PROVIDER_VAULT_ENV_KEYS.values()) | set(
        TRANSPORT_VAULT_ENV_KEYS.values()
    )
    if set(vault_env) != expected_names:
        raise TemplateError("connector.vault_env must name every known vault binding")
    for env_name, placeholder in vault_env.items():
        _assert_placeholder(str(env_name), str(placeholder))

    inputs = doc.get("encrypted_inputs")
    if not isinstance(inputs, dict):
        raise TemplateError("connector.encrypted_inputs is required")
    files = inputs.get("encrypted_file")
    texts = inputs.get("encrypted_text")
    if not isinstance(files, list) or not isinstance(texts, list):
        raise TemplateError("encrypted_file and encrypted_text arrays are required")
    file_items: list[dict[str, Any]] = []
    file_names: list[str] = []
    for item in files:
        if not isinstance(item, dict):
            raise TemplateError("encrypted_file input must be an object")
        env_name = str(item.get("env_name") or "")
        if not env_name:
            raise TemplateError("encrypted_file env_name is required")
        if env_name in file_names:
            raise TemplateError(f"duplicate encrypted_file env_name {env_name}")
        file_names.append(env_name)
        file_items.append(item)
    text_items: list[dict[str, Any]] = []
    text_names: list[str] = []
    for item in texts:
        if not isinstance(item, dict):
            raise TemplateError("encrypted_text input must be an object")
        env_name = str(item.get("env_name") or "")
        if not env_name:
            raise TemplateError("encrypted_text env_name is required")
        if env_name in text_names:
            raise TemplateError(f"duplicate encrypted_text env_name {env_name}")
        text_names.append(env_name)
        text_items.append(item)
    overlap = sorted(set(file_names) & set(text_names))
    if overlap:
        raise TemplateError(
            "env_name cannot appear in both encrypted_file and encrypted_text: "
            + ", ".join(overlap)
        )
    if set(file_names) != set(ENCRYPTED_FILE_VAULT_ENV_NAMES):
        raise TemplateError("encrypted_file inputs must match the template contract")
    for item in file_items:
        env_name = str(item["env_name"])
        _assert_placeholder(env_name, str(item.get("placeholder") or ""))
        if item.get("control") != "encrypted_file":
            raise TemplateError("encrypted_file control mismatch")
    for item in text_items:
        env_name = str(item["env_name"])
        _assert_placeholder(env_name, str(item.get("placeholder") or ""))
        if str(item.get("control") or "") not in {"encrypted_text"}:
            raise TemplateError("encrypted_text control mismatch")

    blob = json.dumps(doc)
    for needle in _OPERATOR_DOMAIN_NEEDLES:
        if needle in blob.lower():
            raise TemplateError(f"connector must not hardcode operator domain {needle}")
    for text in _walk_strings(doc):
        if _EMAIL_RE.search(text) and not text.startswith("${"):
            raise TemplateError("connector must not hardcode an email account")

    notes = doc.get("notes")
    if not isinstance(notes, dict) or not notes.get("no_hardcoded_operator_domain_or_account"):
        raise TemplateError("connector notes must record the no-hardcoded-operator rule")


def validate_answers_example(doc: Mapping[str, Any]) -> None:
    """Fail closed if the answers example is not the versioned secret-free schema."""
    if doc.get("version") != 1:
        raise TemplateError("answers example version must be 1")
    if doc.get("template_id") != TEMPLATE_ID:
        raise TemplateError("answers example template_id mismatch")
    if doc.get("template_version") != TEMPLATE_VERSION:
        raise TemplateError("answers example template_version mismatch")
    if doc.get("secrets_in_vault") is not True:
        raise TemplateError("answers example must set secrets_in_vault")
    env = doc.get("env")
    if not isinstance(env, dict):
        raise TemplateError("answers.env must be an object")
    secret_env = set(PROVIDER_VAULT_ENV_KEYS.values()) | set(TRANSPORT_VAULT_ENV_KEYS.values())
    leaked_env = secret_env.intersection(env)
    if leaked_env:
        raise TemplateError(f"answers.env must not contain secret keys {sorted(leaked_env)}")

    vault = doc.get("vault_bindings")
    if not isinstance(vault, dict) or not vault:
        raise TemplateError("answers.vault_bindings must name vault revisions")
    for value in vault.values():
        if str(value) in {"", "null"} or str(value).startswith("${"):
            continue
        if any(token in str(value).lower() for token in ("sk-", "token", "secret", "api_key")):
            raise TemplateError("vault_bindings values must be revisions, not secrets")

    binding = doc.get("binding")
    if not isinstance(binding, dict):
        raise TemplateError("answers.binding is required")
    if binding.get("domain") != DOC_DOMAIN:
        raise TemplateError("answers example must use documentation domain aliases.example")
    if binding.get("alias") != DOC_ALIAS:
        raise TemplateError("answers example alias must be the documentation fixture")
    if binding.get("forwarding_destination") != DOC_FORWARDING:
        raise TemplateError(
            "answers must distinguish the public forwarding destination from Transport"
        )

    policy = doc.get("policy")
    if not isinstance(policy, dict):
        raise TemplateError("answers.policy is required")
    nsr = policy.get("new_send_recipients")
    if not isinstance(nsr, dict) or nsr.get("mode") != "deny-new-send":
        raise TemplateError("answers example must use explicit deny-new-send")
    if nsr.get("allow_all_confirmed"):
        raise TemplateError("deny-new-send must not set allow_all_confirmed")
    if nsr.get("recipients") not in ([], None) or nsr.get("domains") not in ([], None):
        raise TemplateError("deny-new-send rejects recipient/domain list entries")

    mail = doc.get("mail_binding")
    if not isinstance(mail, dict):
        raise TemplateError("answers.mail_binding is required")
    if mail.get("inbound_transport") or mail.get("outbound_transport"):
        raise TemplateError("v1 answers must not persist dual Transport selectors")
    if mail.get("mode") != "match-forwarding":
        raise TemplateError("answers example uses match-forwarding for the one Transport")
    if mail.get("transport") != "gmail-a":
        raise TemplateError("answers example must persist exactly one Transport selector")
    if mail.get("forwarding_destination") != DOC_FORWARDING:
        raise TemplateError("mail_binding.forwarding_destination is the provider mailbox")
    if mail.get("account_address") != DOC_FORWARDING:
        raise TemplateError("match-forwarding account_address must prove the destination")

    identities = doc.get("identities")
    if not isinstance(identities, list) or not identities:
        raise TemplateError("answers.identities is required")
    ident = identities[0]
    if ident.get("state") != "CREATED":
        raise TemplateError("template Identities are generated CREATED")
    if ident.get("inbound_transport") or ident.get("outbound_transport"):
        raise TemplateError("identities may name exactly one transport selector")
    if ident.get("transport") != mail.get("transport"):
        raise TemplateError("identity transport must match the one mail_binding selector")

    hits = [
        hit
        for hit in forbidden_fields_at(doc)
        if not hit.startswith("$.vault_bindings.")
        and hit.split(".")[-1]
        not in set(PROVIDER_VAULT_ENV_KEYS.values()) | set(TRANSPORT_VAULT_ENV_KEYS.values())
    ]
    if hits:
        raise TemplateError(f"answers example contains forbidden field {hits[0]}")

    generated = generate_config(dict(doc))
    shopping = generated.identities["identities"][DOC_IDENTITY]
    if shopping.get("state") != "CREATED":
        raise TemplateError("generate_config must emit CREATED for template answers")
    if shopping.get("transport") != "gmail-a":
        raise TemplateError("generated Identity must keep one Transport selector")
    yaml_text = generated.identities_yaml()
    if "SIMPLELOGIN_API_KEY" in yaml_text or "refresh_token" in yaml_text:
        raise TemplateError("generated YAML must stay secret-free")
    if any(secret and secret in generated.env_text for secret in ("sk-", "token")):
        raise TemplateError("generated .env must not contain secrets")


def validate_committed_artifacts() -> None:
    """Load the committed files and validate them against this contract."""
    connector = load_json(connector_path())
    answers = load_json(answers_example_path())
    expected_connector = host_connector_document()
    expected_answers = example_answers_document()
    if connector != expected_connector:
        raise TemplateError("committed connector.json drifted from host_connector_document()")
    if answers != expected_answers:
        raise TemplateError(
            "committed onboarding.answers.example.json drifted from example_answers_document()"
        )
    validate_connector(connector)
    validate_answers_example(answers)
