"""Identity lifecycle state machine (ARCHITECTURE §8).

Vocabulary (exact):

```text
CREATED → ACTIVE → COMPROMISED → DISABLED → ROTATED → RETIRED
```

Every transition is an explicit Registry operation. Safe recovery edges
(``COMPROMISED → ACTIVE``, ``DISABLED → ACTIVE``) and an operator disable
(``ACTIVE → DISABLED``) are allowed; ``RETIRED`` is terminal. Irreversible
provider delete is not performed here (M2 / administrative grant).
"""

from __future__ import annotations

from typing import Final

STATE_CREATED = "CREATED"
STATE_ACTIVE = "ACTIVE"
STATE_COMPROMISED = "COMPROMISED"
STATE_DISABLED = "DISABLED"
STATE_ROTATED = "ROTATED"
STATE_RETIRED = "RETIRED"

LIFECYCLE_STATES: frozenset[str] = frozenset(
    {
        STATE_CREATED,
        STATE_ACTIVE,
        STATE_COMPROMISED,
        STATE_DISABLED,
        STATE_ROTATED,
        STATE_RETIRED,
    }
)

# Agent-usable state. CREATED/COMPROMISED/DISABLED/ROTATED/RETIRED fail closed.
USABLE_LIFECYCLE_STATES: frozenset[str] = frozenset({STATE_ACTIVE})

# Primary incident path plus documented recovery / operator-disable edges.
ALLOWED_LIFECYCLE_TRANSITIONS: frozenset[tuple[str, str]] = frozenset(
    {
        (STATE_CREATED, STATE_ACTIVE),
        (STATE_CREATED, STATE_RETIRED),
        (STATE_ACTIVE, STATE_COMPROMISED),
        (STATE_ACTIVE, STATE_DISABLED),
        (STATE_COMPROMISED, STATE_ACTIVE),
        (STATE_COMPROMISED, STATE_DISABLED),
        (STATE_DISABLED, STATE_ACTIVE),
        (STATE_DISABLED, STATE_ROTATED),
        (STATE_ROTATED, STATE_RETIRED),
    }
)

# Binding keys that may appear on an audit event. Values are Registry
# selectors (mailbox name, alias_provider name), never vendor ids/tokens.
AUDIT_BINDING_KEYS: Final[tuple[str, ...]] = (
    "alias",
    "alias_provider",
    "mailbox",
    "transport",
)

# Entering these states must disable the bound alias when the driver
# advertises DISABLE_ALIAS. Incident response (COMPROMISED) and operator
# disable (DISABLED) both cut forwarding; RETIRED still does not delete.
STATES_REQUIRING_ALIAS_DISABLE: Final[frozenset[str]] = frozenset(
    {STATE_COMPROMISED, STATE_DISABLED}
)

# Not Agent-usable. An audited identity in one of these states does not
# close a workspace gate while another identity stays ACTIVE.
OFFLINE_STATES: Final[frozenset[str]] = frozenset(
    {STATE_COMPROMISED, STATE_DISABLED, STATE_ROTATED, STATE_RETIRED}
)

# Overlay states restore-identity may return to ACTIVE. ROTATED and
# RETIRED have no edge back.
RESTORABLE_STATES: Final[frozenset[str]] = frozenset(
    {STATE_COMPROMISED, STATE_DISABLED}
)


def normalize_lifecycle_state(value: str | None) -> str:
    """Uppercase a lifecycle token. Empty/None is invalid (caller must default)."""
    return (value or "").strip().upper()


def is_usable_state(state: str | None) -> bool:
    return normalize_lifecycle_state(state) in USABLE_LIFECYCLE_STATES


def requires_alias_disable(target: str | None) -> bool:
    """True when ``target`` is a state that must disable the provider alias."""
    return normalize_lifecycle_state(target) in STATES_REQUIRING_ALIAS_DISABLE


def validate_lifecycle_transition(current: str, target: str) -> None:
    """Raise if ``current → target`` is not an allowed lifecycle edge."""
    src = normalize_lifecycle_state(current)
    dst = normalize_lifecycle_state(target)
    if src not in LIFECYCLE_STATES:
        from aliaster.exceptions import InvalidLifecycleTransitionError

        raise InvalidLifecycleTransitionError(src or "(empty)", dst or "(empty)")
    if dst not in LIFECYCLE_STATES:
        from aliaster.exceptions import InvalidLifecycleTransitionError

        raise InvalidLifecycleTransitionError(src, dst or "(empty)")
    if (src, dst) not in ALLOWED_LIFECYCLE_TRANSITIONS:
        from aliaster.exceptions import InvalidLifecycleTransitionError

        raise InvalidLifecycleTransitionError(src, dst)
