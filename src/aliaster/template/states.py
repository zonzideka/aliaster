"""Resumable template onboarding states (Host-to-Aliaster contract).

A transition failure leaves the template at the previous non-active state.
``ACTIVE`` is reachable only after audited Identity activation and final
verification (Slice 5b).
"""

from __future__ import annotations

from enum import StrEnum

from aliaster.agent import MAIL_MCP_TOOLS
from aliaster.credential_contract import (
    PROVIDER_VAULT_ENV_KEYS, TRANSPORT_VAULT_ENV_KEYS,
    ENCRYPTED_FILE_VAULT_ENV_NAMES, ENCRYPTED_TEXT_VAULT_ENV_NAMES,
    normalize_provider,
    provider_vault_env_key,
)
from aliaster.template.errors import TemplateTransitionError

# Frozen MCP catalog. The template must not expand this set.
FROZEN_MCP_TOOLS: tuple[str, ...] = MAIL_MCP_TOOLS

CAPABILITY_READ = "READ"
CAPABILITY_REPLY = "REPLY"
CAPABILITY_SEND = "SEND"
KNOWN_CAPABILITIES: frozenset[str] = frozenset(
    {CAPABILITY_READ, CAPABILITY_REPLY, CAPABILITY_SEND}
)

MAIL_BINDING_MODES: frozenset[str] = frozenset(
    {"match-forwarding", "dedicated-outbound", "skipped"}
)
KNOWN_PROVIDERS: frozenset[str] = frozenset({"simplelogin", "addy", "cloudflare"})
TRANSPORT_SECRET_CONTROL = "encrypted_file"
DEFAULT_TRANSPORT_SELECTOR = "gmail-a"
PROVIDER_COMPONENT_IDS: dict[str, str] = {
    "simplelogin": "alias.simplelogin",
    "addy": "alias.addy",
    "cloudflare": "alias.cloudflare",
}
VAULT_CONSUMERS: tuple[str, ...] = ("discovery", "doctor", "mcp")
PROVIDER_SECRET_CONTROL = "encrypted_text"


def other_provider_vault_env_keys(provider: str) -> frozenset[str]:
    selected = provider_vault_env_key(provider)
    return frozenset(PROVIDER_VAULT_ENV_KEYS.values()) - {selected}
RECIPIENT_POLICY_MODES: frozenset[str] = frozenset(
    {"deny-new-send", "allow-all", "allowlist", "denylist"}
)


class TemplateState(StrEnum):
    """Explicit, resumable template states from ``docs/GROKBOT_TEMPLATE.md``.

    Each ordered onboarding phase has a distinct successor. Principal and
    recipient-policy are not sub-steps of ``PROVIDER_BINDING_SELECTED``.
    """

    UNINITIALIZED = "UNINITIALIZED"
    CONFIRMED = "CONFIRMED"
    DEPLOYED = "DEPLOYED"
    PROVIDER_SELECTED = "PROVIDER_SELECTED"
    PROVIDER_SECRET_BOUND = "PROVIDER_SECRET_BOUND"
    DISCOVERED = "DISCOVERED"
    PROVIDER_BINDING_SELECTED = "PROVIDER_BINDING_SELECTED"
    PRINCIPAL_SELECTED = "PRINCIPAL_SELECTED"
    RECIPIENT_POLICY_SELECTED = "RECIPIENT_POLICY_SELECTED"
    MAIL_BINDING_DECIDED = "MAIL_BINDING_DECIDED"
    CONFIGURED = "CONFIGURED"
    PREFLIGHT_PASSED = "PREFLIGHT_PASSED"
    IDENTITY_ACTIVATED = "IDENTITY_ACTIVATED"
    ACTIVE = "ACTIVE"


# Linear successor. There is no skip; failure does not advance.
TRANSITION_ORDER: tuple[TemplateState, ...] = (
    TemplateState.UNINITIALIZED,
    TemplateState.CONFIRMED,
    TemplateState.DEPLOYED,
    TemplateState.PROVIDER_SELECTED,
    TemplateState.PROVIDER_SECRET_BOUND,
    TemplateState.DISCOVERED,
    TemplateState.PROVIDER_BINDING_SELECTED,
    TemplateState.PRINCIPAL_SELECTED,
    TemplateState.RECIPIENT_POLICY_SELECTED,
    TemplateState.MAIL_BINDING_DECIDED,
    TemplateState.CONFIGURED,
    TemplateState.PREFLIGHT_PASSED,
    TemplateState.IDENTITY_ACTIVATED,
    TemplateState.ACTIVE,
)

HEALTH_GATED_STATES: frozenset[TemplateState] = frozenset(
    {
        TemplateState.PREFLIGHT_PASSED,
        TemplateState.IDENTITY_ACTIVATED,
        TemplateState.ACTIVE,
    }
)

STATES_REQUIRING_PROOF: frozenset[TemplateState] = frozenset(
    TRANSITION_ORDER[TRANSITION_ORDER.index(TemplateState.PROVIDER_SELECTED) :]
)

_SUCCESSORS: dict[TemplateState, TemplateState] = {
    TRANSITION_ORDER[i]: TRANSITION_ORDER[i + 1]
    for i in range(len(TRANSITION_ORDER) - 1)
}


def successor(state: TemplateState) -> TemplateState | None:
    """Return the only legal next state, or ``None`` at ``ACTIVE``."""
    return _SUCCESSORS.get(state)


def is_before(left: TemplateState, right: TemplateState) -> bool:
    return TRANSITION_ORDER.index(left) < TRANSITION_ORDER.index(right)


def require_next_state(current: TemplateState, target: TemplateState) -> None:
    """Reject any jump that is not the single legal successor."""
    nxt = successor(current)
    if nxt is None or target != nxt:
        raise TemplateTransitionError(
            f"illegal transition {current.value} -> {target.value}"
        )


def tools_for_capabilities(capabilities: frozenset[str]) -> tuple[str, ...]:
    """Map a proved READ/REPLY/SEND subset onto the frozen catalog order.

    The catalog itself stays four tools; this only names which of those
    four the host may enable. Anything not proved stays disabled.
    """
    unknown = capabilities - KNOWN_CAPABILITIES
    if unknown:
        raise TemplateTransitionError(
            f"unknown capabilities: {sorted(unknown)}"
        )
    wanted: set[str] = set()
    if CAPABILITY_READ in capabilities:
        wanted.update({"mail.search_mail", "mail.get_thread"})
    if CAPABILITY_REPLY in capabilities:
        wanted.add("mail.reply_thread")
    if CAPABILITY_SEND in capabilities:
        wanted.add("mail.send_mail")
    return tuple(name for name in FROZEN_MCP_TOOLS if name in wanted)
