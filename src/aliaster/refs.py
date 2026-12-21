"""Service-owned opaque message/thread references (M3 leftover).

Agent payloads use Identity-layer handles that can be passed back into
``get_thread`` / ``reply_thread`` / ``search_mail``. Provider receipts
(Gmail message id, Gmail thread id, RFC Message-ID) stay in Case/outbox
and the ``mail_refs`` map. The Agent-facing field names ``message_id``
and ``thread_id`` are compatibility spellings; their values are never
vendor IDs.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import Any

KIND_MESSAGE = "message"
KIND_THREAD = "thread"

MESSAGE_REF_PREFIX = "mid_"
THREAD_REF_PREFIX = "tid_"
REF_TOKEN_BYTES = 16
REF_TOKEN_HEX_LEN = REF_TOKEN_BYTES * 2

# Typical Gmail API resource ids are 16-char hex. FakeGmail uses gmsg-/gth-.
# FakeHimalaya uses hmsg-/hth-. RFC 5322 Message-IDs are angle-bracketed
# addr-spec. None of these may appear as Agent ``message_id`` / ``thread_id``.
_GMAIL_HEX_ID = re.compile(r"^[0-9a-fA-F]{16}$")
_FAKE_GMAIL_ID = re.compile(r"^g(?:msg|th)-\d+$")
_FAKE_HIMALAYA_ID = re.compile(r"^h(?:msg|th)-\d+$")
_RFC_MESSAGE_ID = re.compile(r"^<[^<>\s]+@[^<>\s]+>$")
_SERVICE_MESSAGE_REF = re.compile(
    rf"^{re.escape(MESSAGE_REF_PREFIX)}[0-9a-f]{{{REF_TOKEN_HEX_LEN}}}$"
)
_SERVICE_THREAD_REF = re.compile(
    rf"^{re.escape(THREAD_REF_PREFIX)}[0-9a-f]{{{REF_TOKEN_HEX_LEN}}}$"
)

AGENT_REF_KEYS = frozenset({"message_id", "thread_id"})


@dataclass(frozen=True)
class MessageRef:
    """Opaque service-owned message handle. Never a Gmail/provider id."""

    value: str

    def __post_init__(self) -> None:
        if not is_message_ref(self.value):
            raise ValueError("invalid service message ref")

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class ThreadRef:
    """Opaque service-owned thread handle. Never a Gmail/provider id."""

    value: str

    def __post_init__(self) -> None:
        if not is_thread_ref(self.value):
            raise ValueError("invalid service thread ref")

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class MailRefBinding:
    """INTERNAL map row. Not serializable as an Agent payload."""

    service_ref: str
    kind: str
    provider: str
    provider_id: str
    mailbox_account: str | None = None
    identity_id: str | None = None

    def to_agent_dict(self) -> dict[str, Any]:
        raise RuntimeError("mail ref bindings are not Agent-visible")


def mint_message_ref() -> str:
    return f"{MESSAGE_REF_PREFIX}{secrets.token_hex(REF_TOKEN_BYTES)}"


def mint_thread_ref() -> str:
    return f"{THREAD_REF_PREFIX}{secrets.token_hex(REF_TOKEN_BYTES)}"


def is_message_ref(value: str | None) -> bool:
    text = (value or "").strip()
    return bool(_SERVICE_MESSAGE_REF.fullmatch(text))


def is_thread_ref(value: str | None) -> bool:
    text = (value or "").strip()
    return bool(_SERVICE_THREAD_REF.fullmatch(text))


def is_service_mail_ref(value: str | None) -> bool:
    return is_message_ref(value) or is_thread_ref(value)


def looks_like_provider_mail_id(value: str | None) -> bool:
    """True for typical Gmail / FakeGmail / FakeHimalaya / RFC Message-ID shapes."""
    text = (value or "").strip()
    if not text:
        return False
    if is_service_mail_ref(text):
        return False
    if _GMAIL_HEX_ID.fullmatch(text):
        return True
    if _FAKE_GMAIL_ID.fullmatch(text):
        return True
    if _FAKE_HIMALAYA_ID.fullmatch(text):
        return True
    if _RFC_MESSAGE_ID.fullmatch(text):
        return True
    return False


def parse_message_ref(value: str | None) -> str:
    from aliaster.exceptions import InvalidMailRefError

    text = (value or "").strip()
    if not text:
        raise InvalidMailRefError("message ref is required")
    if is_message_ref(text):
        return text
    raise InvalidMailRefError("unknown or invalid message ref")


def parse_thread_ref(value: str | None) -> str:
    from aliaster.exceptions import InvalidMailRefError

    text = (value or "").strip()
    if not text:
        raise InvalidMailRefError("thread ref is required")
    if is_thread_ref(text):
        return text
    raise InvalidMailRefError("unknown or invalid thread ref")


def assert_agent_ref_values(payload: Any) -> None:
    """Fail closed if Agent id fields are missing the service-owned scheme."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key in AGENT_REF_KEYS and isinstance(value, str) and value:
                if key == "message_id" and not is_message_ref(value):
                    raise RuntimeError(
                        "agent payload leaked a provider message id"
                    )
                if key == "thread_id" and not is_thread_ref(value):
                    raise RuntimeError(
                        "agent payload leaked a provider thread id"
                    )
                if looks_like_provider_mail_id(value):
                    raise RuntimeError(
                        "agent payload leaked a provider mail id"
                    )
            assert_agent_ref_values(value)
        return
    if isinstance(payload, (list, tuple)):
        for item in payload:
            assert_agent_ref_values(item)
