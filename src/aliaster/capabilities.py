"""Effective mail capabilities shared by runtime and operator diagnostics."""

from aliaster.identities import IdentityMap
from aliaster.lifecycle import STATE_ACTIVE
from aliaster.policy import GRANT_READ, GRANT_REPLY, GRANT_SEND
from aliaster.registry import (
    SEND_MODE_ALLOW, SEND_MODE_NEW_THREAD, SEND_MODE_READ_ONLY,
    SEND_MODE_REPLY_ONLY, coerce_send_mode,
)


def claimed_capabilities(mapping: IdentityMap, agent: str) -> tuple[str, ...]:
    """READ/REPLY/SEND claimed by grants ∩ Identity send_mode.

    Used by mail service and optional host startup: a claimed capability whose binding cannot be
    constructed must fail immediately (no deferred first-tool failure, no
    Gmail fallback).
    """
    grants = mapping.policy.grants_for(agent)
    have: set[str] = set()
    for record in mapping.registry.records():
        if record.state != STATE_ACTIVE:
            continue
        mode = coerce_send_mode(record.send_mode)
        if mode is None:
            continue
        if GRANT_READ in grants and mode in {SEND_MODE_ALLOW, SEND_MODE_NEW_THREAD, SEND_MODE_REPLY_ONLY, SEND_MODE_READ_ONLY}:
            have.add(GRANT_READ)
        if GRANT_REPLY in grants and mode in {SEND_MODE_REPLY_ONLY, SEND_MODE_ALLOW}:
            have.add(GRANT_REPLY)
        if GRANT_SEND in grants and mode in {SEND_MODE_ALLOW, SEND_MODE_NEW_THREAD}:
            have.add(GRANT_SEND)
    return tuple(name for name in (GRANT_READ, GRANT_REPLY, GRANT_SEND) if name in have)
