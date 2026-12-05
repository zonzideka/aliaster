"""Shared, transport-neutral contract for the four Agent mail operations."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from aliaster.agent import AGENT_FORBIDDEN_FIELDS, AGENT_PRODUCT_TOOLS, MAIL_MCP_TOOLS

AGENT_ENV = "ALIASTER_AGENT"

# Agent-callable tool args that must never appear on any schema, even if
# a later contributor tries to thread them through to product functions.
FORBIDDEN_AGENT_ARGS = AGENT_FORBIDDEN_FIELDS | frozenset(
    {
        "policy",
        "allow_unusable_case",
        "mailbox",
        "mailbox_account",
        "mailbox_override",
        "include_transport",
        "transport_to",
        "session",
        "client",
        "mapping",
        "store",
        "adapter",
        "transport",
        "gmail_client",
        "agent",
        "principal",
        "prepare_send",
        "prepare_send_transport",
        "slctl",
        "simplelogin_client",
        "oauth_token",
        "api_key",
        "credentials",
        "identity_id",
        "alias_provider",
        "bindings",
        "confirm",
        "confirmed",
        "confirmation",
        "confirmation_id",
        "approve",
        "approval",
        "approval_code",
        "approved_by",
        "human_confirmed",
        "user_confirmed",
    }
)

# Process exit codes for ``aliaster mail``. Exit 3 is reserved for a future
# confirmation flow and is not returned in 1.0.
EXIT_OK = 0
EXIT_OPERATION_FAILED = 1
EXIT_INPUT_OR_RUNTIME = 2
EXIT_RESERVED_CONFIRMATION = 3

# Named for 1.1. 1.0 does not raise or return these codes.
RESERVED_AGENT_ERROR_CODES = frozenset(
    {
        "needs_confirmation",
        "confirmation_denied",
        "confirmation_expired",
        "confirmation_intent_mismatch",
        "alias_unavailable",
        "provider_capability_unavailable",
    }
)

_SEND_PROPERTIES = {
    "identity": {
        "type": "string",
        "description": "Logical identity name or public alias address.",
    },
    "recipient": {
        "type": "string",
        "description": "External recipient email.",
    },
    "subject": {"type": "string", "description": "Subject line."},
    "body": {"type": "string", "description": "Message body."},
    "case_id": {
        "type": "string",
        "description": "Optional existing usable case id. Omitted: create a case.",
    },
    "request_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "description": (
            "Required idempotency key. Reuse the same value when retrying this send. "
            "1 to 128 characters."
        ),
    },
}

_REPLY_PROPERTIES = {
    "thread_id": {
        "type": "string",
        "description": "Opaque service-owned thread ref from get_thread, search_mail, or send/reply.",
    },
    "body": {"type": "string", "description": "Reply body."},
    "case_id": {
        "type": "string",
        "description": "Optional existing usable case id. Omitted: create a case.",
    },
    "identity": {
        "type": "string",
        "description": (
            "Optional logical identity name or public alias address. "
            "Omitted: infer from thread or case."
        ),
    },
    "request_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "description": (
            "Required idempotency key. Reuse the same value when retrying this reply. "
            "1 to 128 characters."
        ),
    },
}

_SEARCH_PROPERTIES = {
    "query": {"type": "string", "description": "Mailbox search query."},
    "identity": {
        "type": "string",
        "description": (
            "Optional logical identity name or public alias address. "
            "Omitted only when a single identity is bound to the account. "
            "Required when several identities share an account."
        ),
    },
    "max_results": {
        "type": "integer",
        "minimum": 0,
        "description": (
            "Optional cap applied after identity filtering. "
            "The response can contain fewer items than this cap."
        ),
    },
}

_GET_PROPERTIES = {
    "thread_id": {
        "type": "string",
        "description": "Opaque service-owned thread ref from search_mail or a prior get_thread.",
    },
    "identity": {
        "type": "string",
        "description": (
            "Optional logical identity name or public alias address. "
            "Omitted: infer from the thread when unique."
        ),
    },
}

TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "mail.send_mail": {
        "name": "mail.send_mail",
        "description": (
            "Send new mail from a logical identity to an external recipient. "
            "Success returns only message_id, thread_id, and case_id "
            "(service-owned opaque refs, not provider ids)."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["identity", "recipient", "request_id"],
            "properties": _SEND_PROPERTIES,
        },
    },
    "mail.reply_thread": {
        "name": "mail.reply_thread",
        "description": (
            "Reply on an existing thread using native transport reply. "
            "thread_id is a service-owned opaque ref. "
            "Success returns only message_id, thread_id, and case_id."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["thread_id", "request_id"],
            "properties": _REPLY_PROPERTIES,
        },
    },
    "mail.search_mail": {
        "name": "mail.search_mail",
        "description": (
            "Search one identity's mail. Returns sanitized summaries with opaque "
            "message_id and thread_id refs. Results are filtered to that identity "
            "before max_results is applied, so fewer than max_results may be returned."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["query"],
            "properties": _SEARCH_PROPERTIES,
        },
    },
    "mail.get_thread": {
        "name": "mail.get_thread",
        "description": (
            "Read a thread by opaque service-owned thread ref. Returns a sanitized "
            "thread summary. A thread this identity cannot see is reported as not found."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["thread_id"],
            "properties": _GET_PROPERTIES,
        },
    },
}

assert tuple(TOOL_SCHEMAS) == MAIL_MCP_TOOLS
assert {name.removeprefix("mail.") for name in MAIL_MCP_TOOLS} == set(AGENT_PRODUCT_TOOLS)


def _empty_string_ok(name: str) -> bool:
    return name in {"query", "subject", "body"}


def validate_tool_arguments(schema: dict[str, Any], arguments: Any) -> dict[str, Any]:
    """Reject unknown / transport / policy fields. ``additionalProperties: false``."""
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ValueError("tool arguments must be an object")

    leaked = set(arguments) & FORBIDDEN_AGENT_ARGS
    if leaked:
        raise ValueError(f"forbidden fields: {sorted(leaked)}")

    properties = schema.get("properties") or {}
    extra = sorted(key for key in arguments if key not in properties)
    if extra:
        raise ValueError(f"unsupported fields: {extra}")

    for key in schema.get("required") or []:
        if key not in arguments:
            raise ValueError(f"{key} is required")
        value = arguments[key]
        if value is None or (isinstance(value, str) and not value.strip() and not _empty_string_ok(key)):
            raise ValueError(f"{key} is required")

    parsed: dict[str, Any] = {}
    for key, value in arguments.items():
        spec = properties[key]
        expected = spec.get("type")
        if expected == "string":
            if not isinstance(value, str):
                raise ValueError(f"{key} must be a string")
            min_length = spec.get("minLength")
            max_length = spec.get("maxLength")
            if isinstance(min_length, int) and len(value) < min_length:
                raise ValueError(f"{key} must be at least {min_length} characters")
            if isinstance(max_length, int) and len(value) > max_length:
                raise ValueError(f"{key} must be at most {max_length} characters")
            text = value.strip()
            if not text and not _empty_string_ok(key):
                continue
            parsed[key] = value if _empty_string_ok(key) else text
        elif expected == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{key} must be an integer")
            minimum = spec.get("minimum")
            if minimum is not None and value < minimum:
                raise ValueError(f"{key} must be >= {minimum}")
            parsed[key] = value
        else:
            raise ValueError(f"{key} has an unsupported schema type")
    return parsed


def agent_error_exit_code(code: str) -> int:
    """Map an agent error code to a process exit code.

    Every error code is an operation failure, including codes this version
    does not know. Reserved confirmation codes are not produced in 1.0;
    if one appears it is still exit 1, not exit 3.
    """
    del code
    return EXIT_OPERATION_FAILED


@dataclass(frozen=True)
class ToolCallResult:
    """Agent-safe operation result, optionally serialized by the MCP adapter."""

    payload: dict[str, Any]
    is_error: bool = False

    def to_mcp(self) -> dict[str, Any]:
        text = json.dumps(self.payload, ensure_ascii=False, sort_keys=True)
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": self.payload,
            "isError": self.is_error,
        }


def list_mail_tools() -> list[dict[str, Any]]:
    """Catalog helper for tests: exactly the frozen four schemas."""
    return [dict(TOOL_SCHEMAS[name]) for name in MAIL_MCP_TOOLS]
