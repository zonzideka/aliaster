"""Versioned Aliaster Bot Grok Bot template definition (Slice 1).

Python is the source of truth for the Aliaster-side contract. Hosts should
render ``template_definition()`` (also available as ``aliaster template
definition``). Slice 6's deployable host schema in
``integrations/grokbot/connector.json`` is validated against this definition
and the vault placeholder syntax; the Grok Bot vendor schema is still not
checked in, so this repository fails closed rather than inventing host
behavior.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

from aliaster.agent import MAIL_MCP_TOOLS
from aliaster.onboarding import MANIFEST_VERSION, build_manifest
from aliaster.template.errors import TemplatePinError
from aliaster.template.states import TRANSITION_ORDER, TemplateState

TEMPLATE_ID = "aliaster-bot"
TEMPLATE_NAME = "Aliaster Bot"
TEMPLATE_VERSION = 1

# Default full-send composition from docs/GROKBOT_TEMPLATE.md.
FULL_SEND_COMPONENTS: tuple[str, ...] = (
    "core",
    "policy",
    "alias.simplelogin",
    "transport.gmail",
    "mcp",
)
# pip extras installed at deploy. Core deps come with the package.
# keyring is required on every platform that uses the system keychain.
FULL_SEND_EXTRAS: tuple[str, ...] = ("gmail", "keyring")

SOURCE_REPOSITORY = "https://github.com/zonzideka/aliaster"
PIN_KINDS: frozenset[str] = frozenset({"commit", "tag"})
FORBIDDEN_PIN_REFS: frozenset[str] = frozenset(
    {
        "",
        "main",
        "master",
        "head",
        "develop",
        "origin/main",
        "origin/master",
        "origin/develop",
    }
)

USER_CONFIG_FILENAMES: tuple[str, ...] = (
    "identities.yaml",
    ".env",
    "answers.json",
    "cases.db",
)
# Runtime case store mutates independently of onboarding config.
FINGERPRINT_FILENAMES: tuple[str, ...] = (
    "identities.yaml",
    ".env",
    "answers.json",
)

_COMMIT_OID = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$", re.IGNORECASE)


@dataclass(frozen=True)
class PinSpec:
    """Pinned checkout/install. Unpinned ``main`` is rejected."""

    kind: Literal["commit", "tag"]
    ref: str
    source: str = SOURCE_REPOSITORY

    def to_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "ref": self.ref, "source": self.source}


def validate_pin(pin: PinSpec) -> PinSpec:
    """Reject moving-branch / empty pins. Production must pass a reviewed ref.

    ``kind="commit"`` accepts only a full Git commit OID (40-char SHA-1 or
    64-char SHA-256 hex). Branch-like names such as ``release`` are not
    commit pins. Every ref in ``FORBIDDEN_PIN_REFS`` (including ``develop``
    and ``origin/develop``) is rejected for both commit and tag pins.
    """
    kind = str(pin.kind).strip().lower()
    if kind not in PIN_KINDS:
        raise TemplatePinError(f"unsupported pin kind {pin.kind!r}")
    ref = str(pin.ref).strip()
    if ref.lower() in FORBIDDEN_PIN_REFS:
        raise TemplatePinError(
            f"ref {pin.ref!r} is not a pinned release; pass a commit SHA or tag"
        )
    source = str(pin.source).strip()
    if not source:
        raise TemplatePinError("pin source is required")
    if kind == "tag":
        return PinSpec(kind="tag", ref=ref, source=source)
    if _COMMIT_OID.fullmatch(ref) is None:
        raise TemplatePinError(
            f"commit pin {pin.ref!r} is not a full commit OID; "
            "pass a 40- or 64-character hex SHA"
        )
    return PinSpec(kind="commit", ref=ref.lower(), source=source)


def pin_policy_dict() -> dict[str, Any]:
    return {
        "allowed_kinds": sorted(PIN_KINDS),
        "forbidden_refs": sorted(FORBIDDEN_PIN_REFS),
        "source": SOURCE_REPOSITORY,
        "notes": (
            "Host must supply a reviewed full commit SHA (40- or 64-hex) or "
            "release tag at deploy. Refs main, master, head, develop, "
            "origin/main, origin/master, and origin/develop are rejected "
            "for every pin kind."
        ),
    }


def template_definition() -> dict[str, Any]:
    """Host-readable, versioned template contract (no secrets)."""
    from aliaster.template.secrets import provider_secret_inputs
    from aliaster.template.states import VAULT_CONSUMERS

    manifest = build_manifest()
    return {
        "id": TEMPLATE_ID,
        "name": TEMPLATE_NAME,
        "version": TEMPLATE_VERSION,
        "pin_policy": pin_policy_dict(),
        "full_send_components": list(FULL_SEND_COMPONENTS),
        "install_extras": list(FULL_SEND_EXTRAS),
        "mcp_tools": list(MAIL_MCP_TOOLS),
        "states": [state.value for state in TRANSITION_ORDER],
        "terminal_active_state": TemplateState.ACTIVE.value,
        "connector_enabled_from": TemplateState.ACTIVE.value,
        "onboarding_manifest_version": MANIFEST_VERSION,
        "phases": [phase.to_dict() for phase in manifest.phases],
        "components": [item.to_dict() for item in manifest.components],
        "rules": [item.to_dict() for item in manifest.rules],
        "user_config_filenames": list(USER_CONFIG_FILENAMES),
        "provider_secret_inputs": provider_secret_inputs(),
        "vault_consumers": list(VAULT_CONSUMERS),
        "extension_points": {
            "host_schema": (
                "Grok Bot template/vault/tool-enable schema is not checked in; "
                "this definition is the Aliaster-side contract."
            ),
            "later_slices": (
                "Slices 1–6 are implemented. The deployable host schema is "
                "integrations/grokbot/connector.json; answers example is "
                "integrations/grokbot/onboarding.answers.example.json. "
                "The same JSON ships as package data under "
                "aliaster/template/data/grokbot/."
            ),
        },
    }
