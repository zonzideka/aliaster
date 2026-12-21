"""Agent-facing types for send_mail / reply_thread / get_thread / search_mail.

GmailAdapter implements MailTransport (M3). These types freeze the
success shape and mailbox/identity fields so the outbox does not churn.
Read payloads are summaries: service-owned ids, subject, snippet,
participants the Agent already knows, and labels as needed.
``message_id`` / ``thread_id`` are compatibility names whose values are
Identity-layer opaque refs, never Gmail/provider ids.
Mailbox is Identity-owned.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from aliaster.outbox import Operation
from aliaster.refs import assert_agent_ref_values

# Keys that must never appear on an Agent success or error payload.
AGENT_FORBIDDEN_FIELDS = frozenset(
    {
        "reverse_alias",
        "reverse_alias_address",
        "alias_id",
        "contact_id",
        "simplelogin_contact_id",
        "mailbox_credential",
        "oauth_token",
        "refresh_token",
        "api_key",
        "transport_to",
        "mailbox_id",
        "identity_id",
        "alias_provider",
        "provider_ref",
        "provider_account",
        "bindings",
        "linked_identity_id",
        "vendor_id",
        "correspondent_route",
        "internal_route",
        "transport_address",
        "provider_message_id",
        "provider_thread_id",
        "internal_receipt",
        "gmail_message_id",
        "gmail_thread_id",
    }
)

# SimpleLogin-owned mail relay domains. A reverse alias on any of these
# domains must never reach an Agent payload, in any field (participants,
# subject, snippet, labels). Single source of truth: gmail.py imports this
# instead of redefining its own domain list, so the two never drift apart.
SIMPLELOGIN_RELAY_DOMAINS = (
    "simplelogin.co",
    "simplelogin.net",
    "simplelogin.io",
    "simplelogin.com",
    "slmails.com",
)

_LEAK_NEEDLES = (
    "refresh_token",
    "access_token",
    "oauth",
    "ya29.",
    "reverse_alias",
    "reverse-alias",
    "prepare_send",
    "alias_id",
    "client_secret",
    "begin private",
) + SIMPLELOGIN_RELAY_DOMAINS

# Locked Agent tool catalog. MCP registers these as ``mail.<name>`` only.
# INTERNAL primitives (prepare_send, contact, sl_*) are not Agent tools.
AGENT_PRODUCT_TOOLS = frozenset(
    {
        "send_mail",
        "reply_thread",
        "search_mail",
        "get_thread",
    }
)

# Frozen MCP catalog (order is part of the contract). No fifth tool.
MAIL_MCP_TOOLS = (
    "mail.send_mail",
    "mail.reply_thread",
    "mail.search_mail",
    "mail.get_thread",
)


@dataclass(frozen=True)
class AgentSendResult:
    """Frozen Agent success payload for send_mail / reply_thread."""

    message_id: str
    thread_id: str
    case_id: str

    def to_dict(self) -> dict[str, str]:
        data = {
            "message_id": self.message_id,
            "thread_id": self.thread_id,
            "case_id": self.case_id,
        }
        leaked = AGENT_FORBIDDEN_FIELDS.intersection(data)
        if leaked:
            raise RuntimeError(f"agent payload leaked transport fields: {sorted(leaked)}")
        assert_agent_ref_values(data)
        return data

    @classmethod
    def from_operation(cls, operation: Operation) -> AgentSendResult:
        if not operation.service_message_id or not operation.service_thread_id:
            raise ValueError("operation is missing service message/thread refs")
        return cls(
            message_id=operation.service_message_id,
            thread_id=operation.service_thread_id,
            case_id=operation.case_id,
        )


@dataclass(frozen=True)
class SendMailIntent:
    """Agent send_mail request. ``request_id`` is attached by trusted ingress.

    Mailbox is Identity-owned: this type has no mailbox / mailbox_account
    override. ``allow_unusable_case`` is not an Agent field; operators
    must call :func:`aliaster.transaction.reopen_case` first.
    """

    request_id: str
    identity: str
    recipient: str
    agent: str
    subject: str | None = None
    body: str | None = None
    case_id: str | None = None


@dataclass(frozen=True)
class ReplyThreadIntent:
    """Agent reply_thread request.

    ``identity`` omitted → infer from thread and/or case binding.
    ``case_id`` omitted → atomically create a case (same rule as send_mail).
    Mailbox is Identity-owned: this type has no mailbox override.
    """

    request_id: str
    source_thread_id: str
    agent: str
    case_id: str | None = None
    identity: str | None = None
    body: str | None = None


@dataclass(frozen=True)
class GetThreadIntent:
    """Agent get_thread request.

    ``identity`` omitted → infer from the thread when unique, or from a
    single complete Gmail mailbox/account. Mailbox is Identity-owned:
    this type has no mailbox override.
    """

    thread_id: str
    identity: str | None = None
    agent: str | None = None


@dataclass(frozen=True)
class SearchMailIntent:
    """Agent search_mail request.

    ``identity`` omitted → infer only when every complete Gmail identity
    shares one mailbox/account. Mailbox is Identity-owned: no override.
    """

    query: str
    identity: str | None = None
    max_results: int | None = None
    agent: str | None = None


@dataclass(frozen=True)
class AgentMessageSummary:
    """Normalized Agent-safe message summary. No reverse alias, no tokens."""

    message_id: str
    thread_id: str
    subject: str | None = None
    snippet: str | None = None
    participants: tuple[str, ...] = ()
    labels: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "message_id": self.message_id,
            "thread_id": self.thread_id,
            "subject": self.subject,
            "snippet": self.snippet,
            "participants": list(self.participants),
            "labels": list(self.labels),
        }
        assert_agent_payload(data)
        return data


@dataclass(frozen=True)
class AgentThreadResult:
    """Agent get_thread success payload."""

    thread_id: str
    identity: str | None
    subject: str | None
    snippet: str | None
    participants: tuple[str, ...]
    labels: tuple[str, ...]
    messages: tuple[AgentMessageSummary, ...]

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "thread_id": self.thread_id,
            "identity": self.identity,
            "subject": self.subject,
            "snippet": self.snippet,
            "participants": list(self.participants),
            "labels": list(self.labels),
            "messages": [item.to_dict() for item in self.messages],
        }
        assert_agent_payload(data)
        return data


@dataclass(frozen=True)
class AgentSearchResult:
    """Agent search_mail success payload."""

    identity: str | None
    results: tuple[AgentMessageSummary, ...]

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "identity": self.identity,
            "results": [item.to_dict() for item in self.results],
        }
        assert_agent_payload(data)
        return data


def assert_agent_payload(payload: Any) -> None:
    """Fail closed if an Agent payload contains transport internals or secrets."""
    if isinstance(payload, dict):
        leaked = set(payload) & AGENT_FORBIDDEN_FIELDS
        if leaked:
            raise RuntimeError(f"agent payload leaked transport fields: {sorted(leaked)}")
        blob = str(payload).lower()
        if any(needle in blob for needle in _LEAK_NEEDLES):
            raise RuntimeError("agent payload leaked transport secrets")
        assert_agent_ref_values(payload)
        for value in payload.values():
            assert_agent_payload(value)
        return
    if isinstance(payload, (list, tuple)):
        for item in payload:
            assert_agent_payload(item)
        return
    blob = str(payload).lower()
    if any(needle in blob for needle in _LEAK_NEEDLES):
        raise RuntimeError("agent payload leaked transport secrets")


def agent_error_dict(exc: BaseException) -> dict[str, Any]:
    """Serialize an error for Agent callers. Never includes transport internals."""
    to_agent = getattr(exc, "to_agent_dict", None)
    if callable(to_agent):
        data = to_agent()
    else:
        data = {"error": "internal_error", "message": "operation failed"}
    if not isinstance(data, dict):
        data = {"error": "internal_error", "message": "operation failed"}
    return {key: value for key, value in data.items() if key not in AGENT_FORBIDDEN_FIELDS}
