"""Durable send/reply operations keyed by ``request_id``.

Case summary ``status`` (open / waiting / resolved / …) stays on the
``cases`` row. Send-attempt state lives here so the two are never mixed.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Literal

OperationKind = Literal["send_mail", "reply_thread"]
OperationState = Literal[
    "pending",
    "preparing",
    "sending",
    "sent",
    "failed",
    "reconcile_required",
]

OPERATION_STATES: frozenset[str] = frozenset(
    {
        "pending",
        "preparing",
        "sending",
        "sent",
        "failed",
        "reconcile_required",
    }
)
IN_FLIGHT_STATES: frozenset[str] = frozenset({"pending", "preparing", "sending"})
CLAIMED_STATES: frozenset[str] = frozenset({"preparing", "sending"})
TERMINAL_STATES: frozenset[str] = frozenset({"sent", "failed", "reconcile_required"})

# pending → preparing → sending → sent
# sending → failed | reconcile_required
# pending | preparing → failed
# failed → reconcile_required
# reconcile_required → sent (marker found)
# reconcile_required → sending (explicit resubmit after a search miss)
# reconcile_required → failed (explicit abandon; never a send)
ALLOWED_TRANSITIONS: frozenset[tuple[str, str]] = frozenset(
    {
        ("pending", "preparing"),
        ("preparing", "sending"),
        ("sending", "sent"),
        ("pending", "failed"),
        ("preparing", "failed"),
        ("sending", "failed"),
        ("sending", "reconcile_required"),
        ("failed", "reconcile_required"),
        ("reconcile_required", "sent"),
        ("reconcile_required", "sending"),
        ("reconcile_required", "failed"),
    }
)


def outbound_rfc822_message_id(request_id: str) -> str:
    """Deterministic RFC 5322 Message-ID for search-before-resend.

    Derived only from ``request_id``. The Gmail adapter can search Sent
    for this marker instead of blindly resending. The domain is the
    reserved ``invalid`` TLD so the value cannot collide with a real host.
    """
    text = (request_id or "").strip()
    if not text:
        raise ValueError("request_id is required")
    digest = hashlib.sha256(f"mail-identity:outbound:{text}".encode("utf-8")).hexdigest()
    return f"<mi-{digest[:32]}@aliaster.invalid>"


def validate_transition(current: str, target: str) -> None:
    if (current, target) not in ALLOWED_TRANSITIONS:
        from aliaster.exceptions import InvalidOperationStateError

        raise InvalidOperationStateError(current, target)


@dataclass
class Operation:
    """One durable outbox row. Transport internals are not Agent-visible."""

    request_id: str
    case_id: str
    kind: str
    state: str
    agent: str
    outbound_message_id: str
    identity: str | None = None
    identity_id: str | None = None
    mailbox: str | None = None
    mailbox_account: str | None = None
    recipient: str | None = None
    source_thread_id: str | None = None
    subject: str | None = None
    body: str | None = None
    # In-memory only: reverse-alias To: for Gmail. Never Agent-visible.
    transport_to: str | None = None
    provider_message_id: str | None = None
    provider_thread_id: str | None = None
    service_message_id: str | None = None
    service_thread_id: str | None = None
    policy_decision: str | None = None
    error_code: str | None = None
    error_class: str | None = None
    created_at: str | None = None
    updated_at: str | None = None

    def to_agent_result(self) -> dict[str, str]:
        """Agent success shape. Only valid after ``sent``."""
        if self.state != "sent" or not self.service_message_id or not self.service_thread_id:
            raise ValueError("operation is missing service message/thread refs")
        return {
            "message_id": self.service_message_id,
            "thread_id": self.service_thread_id,
            "case_id": self.case_id,
        }

    def to_agent_dict(self) -> dict[str, Any]:
        """Progress view for Agents: no Message-ID marker, no transport ids."""
        data: dict[str, Any] = {
            "request_id": self.request_id,
            "case_id": self.case_id,
            "kind": self.kind,
            "state": self.state,
            "identity": self.identity,
            "recipient": self.recipient,
            "agent": self.agent,
            "error_code": self.error_code,
        }
        if self.state == "sent":
            data["message_id"] = self.service_message_id
            data["thread_id"] = self.service_thread_id
        data = {key: value for key, value in data.items() if value is not None}
        from aliaster.agent import assert_agent_payload

        assert_agent_payload(data)
        return data

    def to_dict(self, *, include_transport: bool = False) -> dict[str, Any]:
        """Operator dump. ``include_transport`` adds the outbound Message-ID marker."""
        data = self.to_agent_dict()
        if include_transport:
            data["outbound_message_id"] = self.outbound_message_id
            data["mailbox"] = self.mailbox
            data["mailbox_account"] = self.mailbox_account
            data["identity_id"] = self.identity_id
            data["policy_decision"] = self.policy_decision
            data["error_class"] = self.error_class
            data["provider_message_id"] = self.provider_message_id
            data["provider_thread_id"] = self.provider_thread_id
            data["service_message_id"] = self.service_message_id
            data["service_thread_id"] = self.service_thread_id
            data["source_thread_id"] = self.source_thread_id
            data["subject"] = self.subject
            # reverse-alias To: stays off even this dump; cases hold it
            # behind include_transport on the Case row.
        return data
