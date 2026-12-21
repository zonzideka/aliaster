"""Host-facing next-prompt contract (Slices 2–4a).

Until the selected provider's encrypted credential is bound, the prompt
must not include domain, alias, Identity, mailbox, recipient, principal,
or other later-slice fields. After the secret is bound, discovery is an
action (not a free-text destination form). Slice 4a then offers discovered
domain/alias/destination choices (never by list position), principal, and
the four-mode recipient policy. Cloudflare zone/account ids are never
prompted; token-only bootstrap enumerates them internally.
"""

from __future__ import annotations

import json
from typing import Any, Mapping

from aliaster.onboarding import GROUP_ALIAS_PROVIDER, build_manifest
from aliaster.policy import MODE_DENY_NEW_SEND, RECIPIENT_MODES
from aliaster.template.secrets import encrypted_input_for
from aliaster.template.selection import choice_options
from aliaster.template.states import (
    PROVIDER_COMPONENT_IDS,
    TemplateState,
    normalize_provider,
    successor,
)

# Fields/questions that Slice 2 must not ask before provider + secret.
EARLY_QUESTION_NEEDLES: frozenset[str] = frozenset(
    {
        "domain",
        "domains",
        "alias",
        "aliases",
        "identity",
        "identity_name",
        "mailbox",
        "mailboxes",
        "recipient",
        "recipients",
        "forwarding",
        "forwarding_destination",
        "principal",
        "allowlist",
        "denylist",
        "allow_all",
        "quota",
        "transport",
        "gmail",
        "CLOUDFLARE_ZONE_ID",
        "CLOUDFLARE_ACCOUNT_ID",
        "ALIASTER_DOMAIN_ALLOWLIST",
        "ADDY_DOMAIN_ALLOWLIST",
        "CLOUDFLARE_EMAIL_DOMAIN_ALLOWLIST",
    }
)


def _phase_for_target(target: TemplateState) -> dict[str, Any] | None:
    for phase in build_manifest().phases:
        if phase.target_state == target.value:
            return phase.to_dict()
    return None


def _provider_options() -> list[dict[str, Any]]:
    manifest = build_manifest()
    options: list[dict[str, Any]] = []
    by_id = {item.id: item for item in manifest.components}
    for provider, component_id in PROVIDER_COMPONENT_IDS.items():
        component = by_id[component_id]
        options.append(
            {
                "id": provider,
                "component_id": component_id,
                "label": component.label,
                "description": component.description,
                "modes": list(component.modes),
                "recommended": provider == "simplelogin",
            }
        )
    return options


def _encrypted_field(provider: str) -> dict[str, Any]:
    spec = encrypted_input_for(provider)
    manifest = build_manifest()
    component = next(
        item
        for item in manifest.components
        if item.id == PROVIDER_COMPONENT_IDS[provider]
    )
    field = next(fld for fld in component.fields if fld.key == spec.env_name)
    return {
        "key": field.key,
        "label": field.label,
        "secret": True,
        "required": True,
        "control": spec.control,
        "target": "env",
    }


def provider_choice_prompt() -> dict[str, Any]:
    phase = _phase_for_target(TemplateState.PROVIDER_SELECTED) or {}
    return {
        "id": phase.get("id", "choose_provider"),
        "kind": "select",
        "encrypted": False,
        "collects_secret": False,
        "target_state": TemplateState.PROVIDER_SELECTED.value,
        "label": phase.get("label", "Choose AliasProvider"),
        "description": phase.get("description", ""),
        "group": GROUP_ALIAS_PROVIDER,
        "options": _provider_options(),
        "fields": [],
    }


def encrypted_secret_prompt(provider: str) -> dict[str, Any]:
    normalized = normalize_provider(provider)
    phase = _phase_for_target(TemplateState.PROVIDER_SECRET_BOUND) or {}
    field = _encrypted_field(normalized)
    spec = encrypted_input_for(normalized, label=str(field.get("label") or ""))
    return {
        "id": phase.get("id", "collect_provider_secret"),
        "kind": spec.control,
        "encrypted": True,
        "collects_secret": True,
        "target_state": TemplateState.PROVIDER_SECRET_BOUND.value,
        "label": phase.get("label", "Collect provider secret"),
        "description": phase.get("description", ""),
        "provider": normalized,
        "env_name": spec.env_name,
        "control": spec.control,
        "fields": [field],
    }


def discover_action_prompt(provider: str) -> dict[str, Any]:
    normalized = normalize_provider(provider)
    phase = _phase_for_target(TemplateState.DISCOVERED) or {}
    return {
        "id": phase.get("id", "discover_provider"),
        "kind": "action",
        "encrypted": False,
        "collects_secret": False,
        "target_state": TemplateState.DISCOVERED.value,
        "label": phase.get("label", "Discover provider state"),
        "description": phase.get("description", ""),
        "implemented": True,
        "slice": 3,
        "provider": normalized,
        "command": [
            "discover",
            "alias-provider",
            "--provider",
            normalized,
            "--json",
        ],
        "free_text_destination": False,
        "fields": [],
    }


def provider_binding_prompt(discovery: Mapping[str, Any] | None) -> dict[str, Any]:
    phase = _phase_for_target(TemplateState.PROVIDER_BINDING_SELECTED) or {}
    options = choice_options(discovery or {})
    dest_options = [
        item for item in options["destinations"] if item.get("usable")
    ]
    unavailable = [
        item for item in options["destinations"] if not item.get("usable")
    ]
    domain_options = [item for item in options["domains"] if item.get("usable")]
    alias_options = [item for item in options["aliases"] if item.get("enabled")]
    return {
        "id": phase.get("id", "choose_provider_binding"),
        "kind": "select",
        "encrypted": False,
        "collects_secret": False,
        "target_state": TemplateState.PROVIDER_BINDING_SELECTED.value,
        "label": phase.get("label", "Choose provider binding"),
        "description": phase.get("description", ""),
        "implemented": True,
        "slice": "4a",
        "free_text_destination": False,
        "position_based": False,
        "selected": None,
        "options": {
            "domains": domain_options,
            "aliases": alias_options,
            "destinations": dest_options,
            "unavailable_destinations": unavailable,
        },
        "fields": [
            {
                "key": "domain",
                "kind": "select",
                "required": True,
                "options": domain_options,
                "note": "Select a discovered domain; do not retype it.",
            },
            {
                "key": "alias",
                "kind": "select",
                "required": True,
                "options": alias_options,
                "note": "Select a discovered public alias; do not retype it.",
            },
            {
                "key": "forwarding_destination",
                "kind": "select",
                "required": True,
                "options": dest_options,
                "note": "Every usable destination is listed. None is preselected.",
            },
            {
                "key": "identity_name",
                "kind": "string",
                "required": True,
                "note": "Explicit logical Identity name for the chosen public alias.",
            },
        ],
    }


def principal_prompt() -> dict[str, Any]:
    phase = _phase_for_target(TemplateState.PRINCIPAL_SELECTED) or {}
    return {
        "id": phase.get("id", "choose_principal"),
        "kind": "string",
        "encrypted": False,
        "collects_secret": False,
        "target_state": TemplateState.PRINCIPAL_SELECTED.value,
        "label": phase.get("label", "Trusted principal"),
        "description": phase.get("description", ""),
        "implemented": True,
        "slice": "4a",
        "fields": [
            {
                "key": "principal",
                "kind": "string",
                "required": True,
                "example": "grok-bot",
                "note": "Must match policy.grants and ALIASTER_AGENT.",
            }
        ],
    }


def recipient_policy_prompt() -> dict[str, Any]:
    phase = _phase_for_target(TemplateState.RECIPIENT_POLICY_SELECTED) or {}
    modes = [
        {
            "id": "deny-new-send",
            "label": "Deny new send (recommended default)",
            "recommended": True,
        },
        {
            "id": "allow-all",
            "label": "Allow all (high risk; separate confirmation required)",
            "requires_confirmation": True,
        },
        {
            "id": "allowlist",
            "label": "Allowlist (user-entered emails/domains; no preset)",
        },
        {
            "id": "denylist",
            "label": "Denylist (user-entered emails/domains; unlisted are allowed)",
        },
    ]
    return {
        "id": phase.get("id", "choose_recipient_policy"),
        "kind": "select",
        "encrypted": False,
        "collects_secret": False,
        "target_state": TemplateState.RECIPIENT_POLICY_SELECTED.value,
        "label": phase.get("label", "New-send recipient policy"),
        "description": phase.get("description", ""),
        "implemented": True,
        "slice": "4a",
        "default": MODE_DENY_NEW_SEND,
        "recommended": MODE_DENY_NEW_SEND,
        "preset_lists": False,
        "wildcard": False,
        "allow_all_requires_confirmation": True,
        "options": modes,
        "fields": [
            {
                "key": "recipient_policy_mode",
                "kind": "select",
                "required": True,
                "default": MODE_DENY_NEW_SEND,
                "options": list(RECIPIENT_MODES),
            },
            {
                "key": "allow_all_confirmed",
                "kind": "bool",
                "required": False,
                "note": "Required only for allow-all; selecting the option is not confirmation.",
            },
            {
                "key": "recipient_policy_recipients",
                "kind": "list",
                "required": False,
                "note": "User-entered exact emails for allowlist/denylist. No vendor preset.",
            },
            {
                "key": "recipient_policy_domains",
                "kind": "list",
                "required": False,
                "note": "User-entered domains for allowlist/denylist. No * wildcard.",
            },
            {
                "key": "daily_quota",
                "kind": "int",
                "required": False,
                "default": 20,
            },
        ],
    }


def mail_binding_prompt(selections: Mapping[str, Any] | None = None) -> dict[str, Any]:
    from aliaster.template.mail_binding import (
        mail_binding_prompt_payload,
        parse_dedicated_profiles,
    )

    selected = dict(selections or {})
    phase = _phase_for_target(TemplateState.MAIL_BINDING_DECIDED) or {}
    payload = mail_binding_prompt_payload(
        forwarding_destination=str(selected.get("forwarding_destination") or "") or None,
        send_mode=str(selected.get("send_mode") or "") or None,
        dedicated_profiles=parse_dedicated_profiles(selected.get("dedicated_profiles")),
    )
    payload.update(
        {
            "id": phase.get("id", "choose_mail_binding"),
            "target_state": TemplateState.MAIL_BINDING_DECIDED.value,
            "label": phase.get("label", "Outbound / Transport binding"),
            "description": phase.get("description", ""),
        }
    )
    return payload


def generate_config_prompt() -> dict[str, Any]:
    phase = _phase_for_target(TemplateState.CONFIGURED) or {}
    return {
        "id": phase.get("id", "generate_config"),
        "kind": "action",
        "encrypted": False,
        "collects_secret": False,
        "target_state": TemplateState.CONFIGURED.value,
        "label": phase.get("label", "Generate configuration"),
        "description": phase.get("description", ""),
        "implemented": True,
        "slice": "4b",
        "fields": [],
    }


def preflight_prompt() -> dict[str, Any]:
    phase = _phase_for_target(TemplateState.PREFLIGHT_PASSED) or {}
    return {
        "id": phase.get("id", "preflight"),
        "kind": "action",
        "encrypted": False,
        "collects_secret": False,
        "target_state": TemplateState.PREFLIGHT_PASSED.value,
        "label": phase.get("label", "Strict preflight"),
        "description": phase.get("description", ""),
        "implemented": True,
        "slice": "5a",
        "fields": [],
    }


def activate_identity_prompt() -> dict[str, Any]:
    phase = _phase_for_target(TemplateState.IDENTITY_ACTIVATED) or {}
    return {
        "id": phase.get("id", "activate_identity"),
        "kind": "action",
        "encrypted": False,
        "collects_secret": False,
        "target_state": TemplateState.IDENTITY_ACTIVATED.value,
        "label": phase.get("label", "Activate Identity"),
        "description": phase.get("description", ""),
        "implemented": True,
        "slice": "5b",
        "fields": [],
    }


def finalize_activation_prompt() -> dict[str, Any]:
    phase = _phase_for_target(TemplateState.ACTIVE) or {}
    return {
        "id": phase.get("id", "activate_connector"),
        "kind": "action",
        "encrypted": False,
        "collects_secret": False,
        "target_state": TemplateState.ACTIVE.value,
        "label": phase.get("label", "Activate MCP connector"),
        "description": phase.get("description", ""),
        "implemented": True,
        "slice": "5b",
        "fields": [],
    }


def deferred_prompt(target: TemplateState) -> dict[str, Any]:
    phase = _phase_for_target(target) or {}
    slice_owner: int | str = 5
    if target.value == TemplateState.PREFLIGHT_PASSED.value:
        slice_owner = "5a"
    elif target.value in {
        TemplateState.IDENTITY_ACTIVATED.value,
        TemplateState.ACTIVE.value,
    }:
        slice_owner = "5b"
    return {
        "id": phase.get("id") or target.value.lower(),
        "kind": "deferred",
        "encrypted": False,
        "collects_secret": bool(phase.get("collects_secret")),
        "target_state": target.value,
        "label": phase.get("label", target.value),
        "description": phase.get("description", ""),
        "implemented": False,
        "slice": slice_owner,
        "fields": [],
    }


def next_prompt_for(
    state: TemplateState,
    *,
    provider: str | None = None,
    discovery: Mapping[str, Any] | None = None,
    selections: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    nxt = successor(state)
    if nxt is None:
        return None
    if nxt is TemplateState.CONFIRMED:
        phase = _phase_for_target(nxt) or {}
        return {
            "id": phase.get("id", "confirm"),
            "kind": "confirm",
            "encrypted": False,
            "collects_secret": False,
            "target_state": nxt.value,
            "label": phase.get("label", "Confirm"),
            "description": phase.get("description", ""),
            "fields": [],
        }
    if nxt is TemplateState.DEPLOYED:
        phase = _phase_for_target(nxt) or {}
        return {
            "id": phase.get("id", "deploy"),
            "kind": "action",
            "encrypted": False,
            "collects_secret": False,
            "target_state": nxt.value,
            "label": phase.get("label", "Deploy"),
            "description": phase.get("description", ""),
            "fields": [],
        }
    if nxt is TemplateState.PROVIDER_SELECTED:
        return provider_choice_prompt()
    if nxt is TemplateState.PROVIDER_SECRET_BOUND:
        if not provider:
            raise ValueError("provider is required for the encrypted secret prompt")
        return encrypted_secret_prompt(provider)
    if nxt is TemplateState.DISCOVERED:
        if not provider:
            raise ValueError("provider is required for discovery")
        return discover_action_prompt(provider)
    if nxt is TemplateState.PROVIDER_BINDING_SELECTED:
        return provider_binding_prompt(discovery)
    if nxt is TemplateState.PRINCIPAL_SELECTED:
        return principal_prompt()
    if nxt is TemplateState.RECIPIENT_POLICY_SELECTED:
        return recipient_policy_prompt()
    if nxt is TemplateState.MAIL_BINDING_DECIDED:
        return mail_binding_prompt(selections)
    if nxt is TemplateState.CONFIGURED:
        return generate_config_prompt()
    if nxt is TemplateState.PREFLIGHT_PASSED:
        return preflight_prompt()
    if nxt is TemplateState.IDENTITY_ACTIVATED:
        return activate_identity_prompt()
    if nxt is TemplateState.ACTIVE:
        return finalize_activation_prompt()
    return deferred_prompt(nxt)


def prompt_blob(prompt: Mapping[str, Any] | None) -> str:
    if not prompt:
        return ""
    return json.dumps(dict(prompt), ensure_ascii=False, default=str)


def collect_prompt_keys(value: Any, acc: set[str] | None = None) -> set[str]:
    found = acc if acc is not None else set()
    if isinstance(value, Mapping):
        for key, item in value.items():
            found.add(str(key))
            collect_prompt_keys(item, found)
    elif isinstance(value, (list, tuple)):
        for item in value:
            collect_prompt_keys(item, found)
    return found


def early_question_keys(prompt: Mapping[str, Any] | None) -> list[str]:
    """JSON keys that would be domain/alias/Identity/mailbox/recipient questions."""
    if not prompt:
        return []
    keys = collect_prompt_keys(prompt)
    forbidden = {item.lower() for item in EARLY_QUESTION_NEEDLES}
    return sorted(k for k in keys if k.lower() in forbidden)
