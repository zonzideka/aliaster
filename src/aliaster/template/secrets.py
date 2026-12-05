"""Encrypted provider-secret handoff and process-environment injection.

Secrets are accepted only from the process environment (host vault injection).
They are never function arguments, CLI flags, answers JSON, ``identities.yaml``,
``.env``, command argv, or MCP registration values.

The same named vault binding is handed to discovery, strict doctor, and MCP.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aliaster.template.errors import TemplateError, TemplateSecretError
from aliaster.template.redact import assert_payload_secret_free, redact_text
from aliaster.template.states import (
    ENCRYPTED_FILE_VAULT_ENV_NAMES,
    PROVIDER_COMPONENT_IDS,
    PROVIDER_SECRET_CONTROL,
    PROVIDER_VAULT_ENV_KEYS,
    TRANSPORT_VAULT_ENV_KEYS,
    VAULT_CONSUMERS,
    normalize_provider,
    other_provider_vault_env_keys,
    provider_vault_env_key,
)

ANSWERS_FILENAME = "answers.json"


def _confirmed_alias_domains(
    *,
    domain: str,
    identities: Iterable[Mapping[str, Any]],
) -> list[str]:
    """Union of the primary confirmed domain and each Identity alias domain."""
    domains: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        text = str(raw or "").strip().lower().rstrip(".")
        if text and text not in seen:
            seen.add(text)
            domains.append(text)

    _add(domain)
    for identity in identities:
        alias = str(identity.get("alias") or "")
        if "@" in alias:
            _add(alias.rsplit("@", 1)[1])
        _add(str(identity.get("domain") or ""))
    return domains


def identity_records_from_selections(
    selections: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    """Secret-free Identity rows for answers / identities.yaml generation.

    YAML lifecycle is always CREATED. ACTIVE is a Registry transition only.
    """
    selected = dict(selections or {})
    send_mode = str(selected.get("send_mode") or "").strip()
    transport = str(selected.get("transport") or "").strip()
    from aliaster.template.selection import effective_identity_send_mode

    records: list[dict[str, Any]] = []
    raw = selected.get("identities")
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, Mapping):
                continue
            name = str(item.get("name") or "").strip()
            alias = str(item.get("alias") or "").strip()
            if not name or not alias:
                continue
            entry: dict[str, Any] = {
                "name": name,
                "alias": alias,
                "mailbox": str(item.get("mailbox") or "forwarding").strip()
                or "forwarding",
                "state": "CREATED",
            }
            ident_mode = effective_identity_send_mode(
                name, selected, default=send_mode
            )
            if ident_mode:
                entry["send_mode"] = ident_mode
            ident_transport = str(item.get("transport") or transport).strip()
            if ident_transport:
                entry["transport"] = ident_transport
            records.append(entry)
    if records:
        return records
    identity_name = str(selected.get("identity_name") or "").strip()
    alias = str(selected.get("alias") or "").strip()
    if not identity_name or not alias:
        return []
    entry = {
        "name": identity_name,
        "alias": alias,
        "mailbox": "forwarding",
        "state": "CREATED",
    }
    ident_mode = effective_identity_send_mode(
        identity_name, selected, default=send_mode
    )
    if ident_mode:
        entry["send_mode"] = ident_mode
    if transport:
        entry["transport"] = transport
    return [entry]
VAULT_PLACEHOLDER_PREFIX = "${secret:"
VAULT_FILE_PLACEHOLDER_PREFIX = "${secret_file:"
VAULT_PLACEHOLDER_SUFFIX = "}"

# Names that must never appear as bind_provider_secret kwargs (the secret
# itself must come from the process environment).
FORBIDDEN_SECRET_KWARGS = frozenset(
    {
        "secret",
        "api_key",
        "token",
        "password",
        "value",
        "credential",
        "SIMPLELOGIN_API_KEY",
        "ADDY_API_KEY",
        "CLOUDFLARE_API_TOKEN",
        "GMAIL_OAUTH_TOKEN_PATH",
        "ALIASTER_GRAPH_TOKEN",
        "ALIASTER_IMAP_SMTP_PASSWORD",
        "ALIASTER_HIMALAYA_CONFIG",
    }
)

_ALLOWED_VAULT_ENV_NAMES = frozenset(PROVIDER_VAULT_ENV_KEYS.values()) | frozenset(
    TRANSPORT_VAULT_ENV_KEYS.values()
)


def vault_placeholder(env_name: str) -> str:
    """Host vault substitution. Not a secret value.

    Encrypted-text bindings use ``${secret:ENV}``. Encrypted-file bindings
    (Gmail authorized-user JSON, Himalaya config) use ``${secret_file:ENV}``:
    the host materializes the file and injects the path under that env name.
    """
    name = str(env_name or "").strip()
    if name not in _ALLOWED_VAULT_ENV_NAMES:
        raise TemplateError("unknown vault env name")
    prefix = (
        VAULT_FILE_PLACEHOLDER_PREFIX
        if name in ENCRYPTED_FILE_VAULT_ENV_NAMES
        else VAULT_PLACEHOLDER_PREFIX
    )
    return f"{prefix}{name}{VAULT_PLACEHOLDER_SUFFIX}"


def is_vault_placeholder(value: str, env_name: str) -> bool:
    return str(value) == vault_placeholder(env_name)


@dataclass(frozen=True)
class EncryptedSecretInput:
    """Host control that collects one provider credential."""

    provider: str
    env_name: str
    control: str = PROVIDER_SECRET_CONTROL
    label: str = ""

    def to_dict(self) -> dict[str, str]:
        data = {
            "provider": self.provider,
            "env_name": self.env_name,
            "control": self.control,
        }
        if self.label:
            data["label"] = self.label
        return data


def encrypted_input_for(provider: str, *, label: str = "") -> EncryptedSecretInput:
    normalized = normalize_provider(provider)
    return EncryptedSecretInput(
        provider=normalized,
        env_name=provider_vault_env_key(normalized),
        control=PROVIDER_SECRET_CONTROL,
        label=label,
    )


def provider_secret_inputs() -> dict[str, dict[str, str]]:
    return {
        name: encrypted_input_for(name).to_dict() for name in PROVIDER_VAULT_ENV_KEYS
    }


def reject_secret_kwargs(kwargs: Mapping[str, Any]) -> None:
    """Fail closed if a caller tries to pass the credential as an argument."""
    leaked = FORBIDDEN_SECRET_KWARGS.intersection(kwargs)
    if leaked:
        raise TemplateSecretError(
            "provider secrets must be injected via the process environment, "
            "not function arguments"
        )


def read_process_secret(
    env_name: str,
    environ: Mapping[str, str] | None,
) -> str:
    """Read a vault-injected secret from the process environment.

    Does **not** fall back to ``.env``. Missing or whitespace-only values fail
    before any provider API request. The returned value is for presence
    validation and child-env injection only; callers must not persist it.
    """
    name = str(env_name or "").strip()
    if not name:
        raise TemplateSecretError("vault binding name is required")
    source: Mapping[str, str] = environ if environ is not None else os.environ
    raw = source.get(name, "")
    value = str(raw or "").strip()
    from aliaster.credential_files import _is_placeholder

    if not value or _is_placeholder(value):
        raise TemplateSecretError(f"{name} is missing or empty")
    return value


def assert_revision_is_not_secret(revision: str, secret: str) -> None:
    """A vault revision id must not be the credential value."""
    rev = str(revision or "").strip()
    if not rev:
        raise TemplateSecretError("vault binding revision must be non-empty")
    if secret and rev == secret:
        raise TemplateSecretError("vault revision must not be the secret value")


def selected_vault_env_names(
    provider: str | None,
    vault_bindings: Mapping[str, str],
    *,
    include_transport: bool = True,
) -> tuple[str, ...]:
    """Env names bound for the selected provider (and Transport, when bound)."""
    names: list[str] = []
    if provider:
        try:
            expected = provider_vault_env_key(provider)
        except TemplateError:
            expected = ""
        if expected and expected in vault_bindings and str(vault_bindings[expected]).strip():
            names.append(expected)
    if include_transport:
        for env_name in TRANSPORT_VAULT_ENV_KEYS.values():
            if env_name in vault_bindings and str(vault_bindings[env_name]).strip():
                if env_name not in names:
                    names.append(env_name)
    return tuple(names)


def assert_only_selected_provider_secret(
    provider: str, vault_bindings: Mapping[str, str]
) -> None:
    extra = other_provider_vault_env_keys(provider) & set(vault_bindings)
    if extra:
        raise TemplateSecretError(
            "only the selected provider's credential may be bound"
        )


def inject_consumer_env(
    *,
    consumer: str,
    provider: str,
    vault_bindings: Mapping[str, str],
    host_vault: Mapping[str, str],
    base: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a child-process env for discovery, doctor, or MCP.

    Copies only the selected provider's named vault binding from ``host_vault``.
    Other providers' credentials in ``host_vault`` are ignored. Nothing is
    written to ``.env``.
    """
    if consumer not in VAULT_CONSUMERS:
        raise TemplateError(f"unknown vault consumer {consumer!r}")
    normalize_provider(provider)
    expected = provider_vault_env_key(provider)
    if expected not in vault_bindings or not str(vault_bindings[expected]).strip():
        raise TemplateSecretError(
            "provider secret vault binding (name + revision, not the secret) is required"
        )
    assert_only_selected_provider_secret(provider, vault_bindings)
    value = read_process_secret(expected, host_vault)
    out = dict(base or {})
    for key in list(out):
        if key in other_provider_vault_env_keys(provider):
            del out[key]
    out[expected] = value
    if consumer in ("doctor", "mcp"):
        for env_name in TRANSPORT_VAULT_ENV_KEYS.values():
            if env_name not in vault_bindings or not str(vault_bindings[env_name]).strip():
                continue
            out[env_name] = read_process_secret(env_name, host_vault)
    return out


def launch_argv(
    consumer: str,
    *,
    provider: str | None,
    mcp_command: str,
    aliaster_command: str,
) -> tuple[str, ...]:
    """Secret-free argv for a vault consumer. Host prefixes venv as needed."""
    if consumer not in VAULT_CONSUMERS:
        raise TemplateError(f"unknown vault consumer {consumer!r}")
    if consumer == "mcp":
        return (mcp_command,)
    if consumer == "doctor":
        return (
            aliaster_command,
            "doctor",
            "--profile",
            "grokbot",
            "--target-state",
            "ACTIVE",
            "--json",
        )
    if not str(provider or "").strip():
        raise TemplateError(
            "provider must be selected before a discovery launch spec"
        )
    normalized = normalize_provider(provider)
    return (
        aliaster_command,
        "discover",
        "alias-provider",
        "--provider",
        normalized,
        "--json",
    )


def answers_payload(
    *,
    provider: str | None,
    vault_bindings: Mapping[str, str],
    secrets: Iterable[str] | None = None,
    selections: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Secret-free persisted answers for the template workspace (Slice 4a schema)."""
    from aliaster.discovery import forbidden_fields_at
    from aliaster.template.definition import TEMPLATE_ID, TEMPLATE_VERSION
    from aliaster.template.mail_binding import DRIVER_GMAIL_SELECTOR
    from aliaster.template.selection import (
        PROVIDER_DOMAIN_ALLOWLIST_ENV,
        derived_grants,
        derived_send_mode,
        domain_allowlist_env,
    )

    selected = dict(selections or {})
    payload: dict[str, Any] = {
        "version": 1,
        "template_id": TEMPLATE_ID,
        "template_version": TEMPLATE_VERSION,
        "secrets_in_vault": bool(vault_bindings),
        "env": {},
        "vault_bindings": {
            str(k): str(v) for k, v in dict(vault_bindings).items() if str(v).strip()
        },
    }
    if provider:
        normalized = normalize_provider(provider)
        payload["provider"] = normalized
        components = ["core", PROVIDER_COMPONENT_IDS[normalized], "policy"]
        payload["components"] = components
    else:
        payload["components"] = ["core"]

    domain = str(selected.get("domain") or "").strip()
    alias = str(selected.get("alias") or "").strip()
    dest = str(selected.get("forwarding_destination") or "").strip()
    identity_name = str(selected.get("identity_name") or "").strip()
    identity_records = identity_records_from_selections(selected)
    if domain or alias or dest or identity_name or identity_records:
        payload["binding"] = {
            "domain": domain,
            "alias": alias,
            "forwarding_destination": dest,
            "identity_name": identity_name,
        }
        allowlist_domains = _confirmed_alias_domains(
            domain=domain, identities=identity_records
        )
        if provider and allowlist_domains:
            payload["env"].update(
                domain_allowlist_env(provider, ",".join(allowlist_domains))
            )

    principal = str(selected.get("principal") or "").strip()
    if principal:
        payload["principal"] = principal
        payload["env"]["ALIASTER_AGENT"] = principal

    mode = str(selected.get("recipient_policy_mode") or "").strip()
    if mode:
        recipients = list(selected.get("recipient_policy_recipients") or [])
        domains = list(selected.get("recipient_policy_domains") or [])
        confirmed = bool(selected.get("allow_all_confirmed"))
        quota = selected.get("daily_quota", 20)
        send_mode = str(selected.get("send_mode") or "").strip()
        if not send_mode and provider:
            send_mode = derived_send_mode(mode, provider)
        if "grants" in selected:
            grants = list(selected.get("grants") or [])
        elif send_mode:
            grants = derived_grants(send_mode, mode)
        else:
            grants = None
        policy_body: dict[str, Any] = {
            "agent": principal,
            "new_send_recipients": {
                "mode": mode,
                "recipients": recipients,
                "domains": domains,
                "allow_all_confirmed": confirmed,
            },
            "daily_quota": quota,
        }
        if grants is not None:
            policy_body["grants"] = list(grants)
        payload["policy"] = policy_body
        if send_mode:
            payload["send_mode"] = send_mode

    mail_mode = str(selected.get("mail_binding_mode") or "").strip()
    mail_binding = selected.get("mail_binding")
    if mail_mode or isinstance(mail_binding, dict):
        from aliaster.template.mail_binding import (
            DRIVER_COMPONENT_IDS,
            MODE_SKIPPED,
            reject_dual_transport_keys,
        )

        public = dict(mail_binding) if isinstance(mail_binding, dict) else {}
        reject_dual_transport_keys(public, what="mail_binding")
        payload["mail_binding"] = {
            "forwarding_destination": str(
                public.get("forwarding_destination") or dest or ""
            ).strip(),
            "mode": mail_mode or str(public.get("mode") or "").strip(),
            "transport": public.get("transport", selected.get("transport")),
            "driver": public.get("driver", selected.get("transport_driver")),
            "account_address": public.get(
                "account_address", selected.get("account_address")
            ),
            "fallback_from": public.get("fallback_from", selected.get("fallback_from")),
            "fallback_reason": public.get(
                "fallback_reason", selected.get("fallback_reason")
            ),
            "capability_loss": list(
                public.get("capability_loss") or selected.get("capability_loss") or []
            ),
            "fresh_skip": bool(public.get("fresh_skip", selected.get("fresh_skip"))),
            "retain_existing": bool(
                public.get("retain_existing", selected.get("retain_existing"))
            ),
        }
        if payload["mail_binding"]["mode"] != MODE_SKIPPED or payload["mail_binding"].get(
            "retain_existing"
        ):
            driver = str(payload["mail_binding"].get("driver") or "gmail").strip()
            component = DRIVER_COMPONENT_IDS.get(driver, "transport.gmail")
            if component not in payload["components"] and payload["mail_binding"].get(
                "transport"
            ):
                payload["components"] = [*payload["components"], component]

    if identity_records:
        payload["identities"] = identity_records
        mailbox: dict[str, Any] = {}
        if dest:
            mailbox["email"] = dest
        transport_sel = str(selected.get("transport") or "").strip()
        account_sel = transport_sel or DRIVER_GMAIL_SELECTOR
        mail_mode_now = str(selected.get("mail_binding_mode") or "").strip()
        if mail_mode_now and mail_mode_now != "skipped":
            mailbox["account"] = account_sel
        elif mail_mode_now == "skipped" and selected.get("retain_existing") and transport_sel:
            mailbox["account"] = transport_sel
        payload["mailboxes"] = {"forwarding": mailbox}

    needles = tuple(s for s in (secrets or ()) if s)
    assert_payload_secret_free(payload, needles, what="answers.json")
    allowed_env = set(PROVIDER_VAULT_ENV_KEYS.values()) | set(
        TRANSPORT_VAULT_ENV_KEYS.values()
    ) | set(PROVIDER_DOMAIN_ALLOWLIST_ENV.values())
    leaked = [
        hit
        for hit in forbidden_fields_at(payload)
        if not hit.startswith("$.vault_bindings.")
        and hit.split(".")[-1] not in allowed_env
        and not hit.endswith(".SIMPLELOGIN_API_KEY")
        and not hit.endswith(".ADDY_API_KEY")
        and not hit.endswith(".CLOUDFLARE_API_TOKEN")
        and not hit.endswith(".GMAIL_OAUTH_TOKEN_PATH")
        and not hit.endswith(".ALIASTER_GRAPH_TOKEN")
        and not hit.endswith(".ALIASTER_IMAP_SMTP_PASSWORD")
        and not hit.endswith(".ALIASTER_HIMALAYA_CONFIG")
    ]
    # Vault binding *names* are allowed; values are revisions.
    if leaked:
        raise TemplateError(f"refusing to persist forbidden field {leaked[0]}")
    return payload


def write_answers_file(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(
        json.dumps(dict(payload), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    tmp.replace(path)


def redact_known_env_secrets(
    text: str, environ: Mapping[str, str], names: Iterable[str]
) -> str:
    secrets = []
    for name in names:
        value = str(environ.get(name, "") or "").strip()
        if value:
            secrets.append(value)
    return redact_text(text, secrets)
