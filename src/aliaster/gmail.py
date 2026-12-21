"""Gmail adapter foundation (P1.2).

Maps Identity-owned ``mailboxes.<name>.account`` selectors to a runtime
Gmail binding and implements the ``MailTransport`` seam the outbox already
calls. Product ``reply_thread`` orchestration lives in
:func:`aliaster.transaction.reply_thread` and uses this adapter for
native Gmail reply. Product ``send_mail`` uses :meth:`GmailAdapter.send`
with an internal reverse-alias ``To:`` set by the transaction layer.
Product ``get_thread`` / ``search_mail`` live in
:mod:`aliaster.read` and call this adapter. This module does not
register MCP tools or write to SimpleLogin. Agent MCP registration lives
in :mod:`aliaster.mcp`.

Account selector → runtime mapping
----------------------------------
``mailboxes.<name>.account`` is a non-secret Identity-layer selector
(for example ``personal-primary``). It is **not** a Gmail MCP term and
**not** a credential.

The adapter resolves it to a runtime label the Gmail client uses:

1. Constructor ``account_runtime_map``: ``{selector: runtime_label}``.
2. Else env ``ALIASTER_GMAIL_ACCOUNT_MAP``
   (``selector=label,selector2=label2``).
3. Else the selector itself is the runtime label (Gmail MCP account
   label *or* local OAuth profile name — adapter-private vocabulary).

OAuth tokens never appear in YAML. They enter only through an injected
``GmailClient`` or the explicit factory :func:`gmail_client_from_env`.
CI and local doubles use :class:`FakeGmailClient` when
``ALIASTER_GMAIL_FAKE=1``. Product / MCP entrypoints require a live
client otherwise and fail closed if credentials are missing — they never
silently fall back to Fake. See :mod:`aliaster.gmail_live` and
:func:`live_gmail_credential_path_from_env`.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from email.utils import getaddresses
from pathlib import Path
from typing import Any, Protocol

from aliaster.slctl.config import load_dotenv

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    SIMPLELOGIN_RELAY_DOMAINS,
)
from aliaster.transport import (
    DRIVER_GMAIL,
    GMAIL_AVAILABLE,
    InternalReceipt,
    MailTransport,
    ProviderReceipt,
    TransportCapability,
    require_transport_capabilities,
)
from aliaster.exceptions import (
    AmbiguousProviderResult,
    GmailAdapterError,
    IdentityConfigError,
    IdentityError,
    IdentityUnusableError,
)
from aliaster.identities import IdentityMap, Mailbox, resolve_identity
from aliaster.lifecycle import STATE_ACTIVE
from aliaster.outbox import Operation

GMAIL_PROVIDER = "gmail"
ACCOUNT_MAP_ENV = "ALIASTER_GMAIL_ACCOUNT_MAP"
FAKE_ENV = "ALIASTER_GMAIL_FAKE"
LIVE_FLAG_ENV = "ALIASTER_GMAIL_LIVE"
LIVE_TOKEN_ENV = "GMAIL_OAUTH_TOKEN_PATH"
LIVE_GOOGLE_CREDS_ENV = "GOOGLE_APPLICATION_CREDENTIALS"
_HEADER_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

_PROVIDER_LEAK_KEYS = AGENT_FORBIDDEN_FIELDS | frozenset(
    {
        "access_token",
        "refresh_token",
        "oauth_token",
        "id_token",
        "client_secret",
        "client_id",
        "credentials",
        "authorization",
        "raw",
        "exception",
        "traceback",
        "reverse_alias",
        "reverse_alias_address",
        "alias_id",
        "contact_id",
        "simplelogin_contact_id",
        "rfc822",
        "raw_rfc822",
        "payload",
        "headers",
    }
)


@dataclass(frozen=True)
class GmailBinding:
    """Resolved identity → mailbox → account selector → runtime label."""

    identity: str
    mailbox: str
    account: str
    runtime_label: str
    provider: str = GMAIL_PROVIDER


@dataclass(frozen=True)
class GmailMessageRef:
    """Normalized Gmail handle plus Agent-safe summary fields.

    ``case_id`` stays on the outbox. Reverse aliases, tokens, and raw
    provider payloads are stripped before this object is built.
    """

    message_id: str
    thread_id: str
    subject: str | None = None
    snippet: str | None = None
    participants: tuple[str, ...] = ()
    labels: tuple[str, ...] = ()
    # Original addresses for identity scope, including transport addresses.
    # Internal only: never copy this into an Agent payload.
    scope_addresses: tuple[str, ...] = ()

    def to_agent_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.message_id,
            "thread_id": self.thread_id,
            "subject": self.subject,
            "snippet": self.snippet,
            "participants": list(self.participants),
            "labels": list(self.labels),
        }

    def to_receipt(self) -> ProviderReceipt:
        return ProviderReceipt(message_id=self.message_id, thread_id=self.thread_id)


@dataclass(frozen=True)
class GmailThreadView:
    """Agent-safe thread view: ids plus redacted summaries."""

    thread_id: str
    messages: tuple[GmailMessageRef, ...] = ()
    subject: str | None = None
    snippet: str | None = None
    participants: tuple[str, ...] = ()
    labels: tuple[str, ...] = ()

    def to_agent_dict(self) -> dict[str, Any]:
        return {
            "thread_id": self.thread_id,
            "subject": self.subject,
            "snippet": self.snippet,
            "participants": list(self.participants),
            "labels": list(self.labels),
            "messages": [item.to_agent_dict() for item in self.messages],
        }


class GmailClient(Protocol):
    """Low-level Gmail operations. Fakes implement this; live clients are injected."""

    def send_message(
        self,
        *,
        account: str,
        to: str,
        rfc_message_id: str,
        subject: str | None = None,
        body: str | None = None,
    ) -> dict[str, Any]: ...

    def reply_message(
        self,
        *,
        account: str,
        thread_id: str,
        rfc_message_id: str,
        body: str | None = None,
    ) -> dict[str, Any]: ...

    def get_thread(self, *, account: str, thread_id: str) -> dict[str, Any]: ...

    def search(self, *, account: str, query: str) -> list[dict[str, Any]]: ...


def parse_account_runtime_map(
    raw: str | None, *, env_name: str = ACCOUNT_MAP_ENV
) -> dict[str, str]:
    """Parse ``selector=label,selector2=label2``. Empty values fail closed."""
    mapping: dict[str, str] = {}
    text = (raw or "").strip()
    if not text:
        return mapping
    chunks = [part.strip() for part in text.replace(";", ",").split(",") if part.strip()]
    for chunk in chunks:
        if "=" not in chunk:
            raise IdentityConfigError(f"{env_name} entries must be selector=label")
        selector, _, label = chunk.partition("=")
        selector = selector.strip()
        label = label.strip()
        if not selector or not label:
            raise IdentityConfigError(
                f"{env_name} entries must be non-empty selector=label"
            )
        mapping[selector] = label
    return mapping


def load_account_runtime_map_from_env() -> dict[str, str]:
    return parse_account_runtime_map(os.environ.get(ACCOUNT_MAP_ENV))


def _flag_enabled(raw: str | None) -> bool:
    return (raw or "").strip().lower() in {"1", "true", "yes", "on"}


def _env_lookup(name: str, dotenv: dict[str, str]) -> str:
    if name in os.environ:
        return os.environ[name]
    return dotenv.get(name, "")


def _load_dotenv(dotenv_path: Path | None) -> dict[str, str]:
    return load_dotenv(dotenv_path if dotenv_path is not None else Path.cwd() / ".env")


def sanitize_rfc822_header(value: str | None) -> str:
    """Strip CR/LF/NUL/control chars so subject cannot inject MIME headers."""
    text = "" if value is None else str(value)
    text = _HEADER_CTRL.sub(" ", text)
    return " ".join(text.split())


def sanitize_rfc822_body(value: str | None) -> str:
    """Strip NUL from a text body. Newlines are allowed in the MIME body."""
    text = "" if value is None else str(value)
    return text.replace("\x00", "")


def live_gmail_enabled() -> bool:
    return _flag_enabled(os.environ.get(LIVE_FLAG_ENV))


def gmail_fake_requested(*, dotenv_path: Path | None = None) -> bool:
    """True only when ``ALIASTER_GMAIL_FAKE`` is explicitly enabled.

    Tests inject :class:`FakeGmailClient` directly. Product / MCP must not
    treat pytest as an implicit fake switch.
    """
    dotenv = _load_dotenv(dotenv_path)
    return _flag_enabled(_env_lookup(FAKE_ENV, dotenv))


def live_gmail_credential_path_from_env(*, dotenv_path: Path | None = None) -> Path:
    """Resolve an injected live-credential *file* path. Never reads identities.yaml.

    Env (none of these are YAML keys):

    * ``ALIASTER_GMAIL_LIVE=1`` to opt into live tests
    * ``GMAIL_OAUTH_TOKEN_PATH`` local OAuth token file, or
    * ``GOOGLE_APPLICATION_CREDENTIALS`` Google-style credentials file

    Application-default credentials without a file are handled by
    :mod:`aliaster.gmail_live` for product use, not by this helper.
    """
    dotenv = _load_dotenv(dotenv_path)
    raw = (
        _env_lookup(LIVE_TOKEN_ENV, dotenv).strip()
        or _env_lookup(LIVE_GOOGLE_CREDS_ENV, dotenv).strip()
    )
    if not raw:
        raise IdentityConfigError(
            "live Gmail credentials are missing at the runtime injection "
            "boundary; set GMAIL_OAUTH_TOKEN_PATH or GOOGLE_APPLICATION_CREDENTIALS"
        )
    path = Path(raw).expanduser()
    if not path.is_file():
        raise IdentityConfigError("live Gmail credential path is not a file")
    return path


def live_gmail_integration_ready(*, dotenv_path: Path | None = None) -> bool:
    """Opt-in live network tests: LIVE flag plus an explicit credential file."""
    if not live_gmail_enabled():
        return False
    try:
        live_gmail_credential_path_from_env(dotenv_path=dotenv_path)
        return True
    except IdentityConfigError:
        return False


def gmail_client_from_env(*, dotenv_path: Path | None = None) -> GmailClient:
    """Select Fake only when ``ALIASTER_GMAIL_FAKE=1``; otherwise live.

    Never falls back to Fake when live credentials are missing.
    """
    if gmail_fake_requested(dotenv_path=dotenv_path):
        return FakeGmailClient()
    from aliaster.gmail_live import LiveGmailClient

    workspace = Path(dotenv_path).expanduser().resolve().parent if dotenv_path is not None else None
    return LiveGmailClient.from_env(dotenv_path=dotenv_path, workspace=workspace)


def _first(payload: Any, *keys: str) -> str | None:
    if not isinstance(payload, dict):
        return None
    for key in keys:
        value = payload.get(key)
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return None


_EMAIL_RE = re.compile(r"[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}", re.IGNORECASE)
# Single source of truth in agent.py so the redaction needle list (used for
# subject/snippet/labels and the defense-in-depth assertions) can never drift
# from the domain list used to filter participants.
_TRANSPORT_DOMAINS = SIMPLELOGIN_RELAY_DOMAINS
_SNIPPET_LEN = 160


def _contains_leak(value: Any) -> bool:
    blob = str(value).lower()
    needles = (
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
    ) + _TRANSPORT_DOMAINS
    return any(item in blob for item in needles)


def _safe_text(value: str | None) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or _contains_leak(text):
        return None
    return text


def _extract_emails(*values: Any) -> list[str]:
    found: list[str] = []
    for value in values:
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            for item in value:
                found.extend(_extract_emails(item))
            continue
        found.extend(match.group(0) for match in _EMAIL_RE.finditer(str(value)))
    return found


def _is_transport_address(addr: str) -> bool:
    lower = addr.strip().lower()
    if _contains_leak(lower) or "@" not in lower:
        return True
    domain = lower.rsplit("@", 1)[-1]
    return any(
        domain == transport_domain or domain.endswith(f".{transport_domain}")
        for transport_domain in _TRANSPORT_DOMAINS
    )


def _header_values(*values: Any) -> list[str]:
    """Flatten header values and strip controls so a value cannot inject another."""
    found: list[str] = []
    for value in values:
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            found.extend(_header_values(*value))
            continue
        text = _HEADER_CTRL.sub(" ", str(value)).strip()
        if text:
            found.append(text)
    return found


def _addr_spec(value: str) -> str | None:
    """Keep a single plain addr-spec. Display names and comments are not specs."""
    text = value.strip()
    if len(text) >= 2 and text[0] == "<" and text[-1] == ">":
        text = text[1:-1].strip()
    if text.count("@") != 1:
        return None
    local, _, domain = text.partition("@")
    if not local or not domain:
        return None
    if any(ch.isspace() or ord(ch) < 32 or ch in '<>"(),;:\\[]' for ch in text):
        return None
    return text


def _addr_specs(*values: Any) -> list[str]:
    headers = _header_values(*values)
    if not headers:
        return []
    specs: list[str] = []
    for _display_name, addr in getaddresses(headers):
        text = _addr_spec(addr or "")
        if text:
            specs.append(text)
    return specs


def _scope_addresses(item: Any) -> tuple[str, ...]:
    """Addr-specs from From/To/Cc/sender, before transport redaction.

    ``email.utils.getaddresses`` supplies the addr-spec. A display name or
    comment such as ``"alias@example.com" <attacker@example.org>`` contributes
    only ``attacker@example.org``. The replacement alias added to
    participants is not an original address.
    """
    if not isinstance(item, dict):
        return ()
    raw = _addr_specs(
        item.get("from"),
        item.get("From"),
        item.get("sender"),
        item.get("to"),
        item.get("To"),
        item.get("cc"),
        item.get("Cc"),
    )
    ordered: list[str] = []
    seen: set[str] = set()
    for addr in raw:
        key = addr.lower()
        if key in seen:
            continue
        seen.add(key)
        ordered.append(addr)
    return tuple(ordered)


def identity_can_see(
    message: GmailMessageRef,
    *,
    alias: str,
    known_thread_ids: frozenset[str],
) -> bool:
    """True when the alias is an original address, or the thread is already known."""
    alias_key = alias.strip().lower()
    if alias_key and any(addr.strip().lower() == alias_key for addr in message.scope_addresses):
        return True
    thread_id = (message.thread_id or "").strip()
    return bool(thread_id) and thread_id in known_thread_ids


def _participants(
    item: Any,
    *,
    identity_alias: str | None,
    mailbox_aliases: tuple[str, ...],
) -> tuple[str, ...]:
    if not isinstance(item, dict):
        return ()
    raw = _extract_emails(
        item.get("from"),
        item.get("From"),
        item.get("sender"),
        item.get("to"),
        item.get("To"),
        item.get("cc"),
        item.get("Cc"),
    )
    ordered: list[str] = []
    seen: set[str] = set()
    saw_transport = False
    for addr in raw:
        if _is_transport_address(addr):
            saw_transport = True
            continue
        key = addr.lower()
        if key in seen:
            continue
        seen.add(key)
        ordered.append(addr)
    replacement = None
    if saw_transport:
        if identity_alias:
            replacement = identity_alias
        elif len(mailbox_aliases) == 1:
            replacement = mailbox_aliases[0]
    if replacement and replacement.lower() not in seen:
        ordered.append(replacement)
    return tuple(ordered)


def _labels(item: Any) -> tuple[str, ...]:
    if not isinstance(item, dict):
        return ()
    raw = item.get("labels")
    if raw is None:
        raw = item.get("labelIds")
    if raw is None:
        raw = item.get("label")
    if raw is None:
        return ()
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return ()
    labels: list[str] = []
    seen: set[str] = set()
    for entry in raw:
        text = str(entry).strip()
        if not text or _contains_leak(text):
            continue
        lowered = text.lower()
        if lowered in AGENT_FORBIDDEN_FIELDS or lowered in _PROVIDER_LEAK_KEYS:
            continue
        if lowered in seen:
            continue
        seen.add(lowered)
        labels.append(text)
    return tuple(labels)


def _snippet(item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    text = _first(item, "snippet", "body", "Body")
    if text and len(text) > _SNIPPET_LEN:
        text = text[:_SNIPPET_LEN]
    return _safe_text(text)


def _normalize_message(
    item: Any,
    *,
    identity_alias: str | None = None,
    mailbox_aliases: tuple[str, ...] = (),
) -> GmailMessageRef:
    receipt = normalize_gmail_receipt(item)
    subject = _safe_text(_first(item, "subject", "Subject") if isinstance(item, dict) else None)
    return GmailMessageRef(
        message_id=receipt.message_id,
        thread_id=receipt.thread_id,
        subject=subject,
        snippet=_snippet(item),
        participants=_participants(
            item, identity_alias=identity_alias, mailbox_aliases=mailbox_aliases
        ),
        labels=_labels(item),
        scope_addresses=_scope_addresses(item),
    )


def _rollup(
    messages: tuple[GmailMessageRef, ...],
) -> tuple[str | None, str | None, tuple[str, ...], tuple[str, ...]]:
    subject = next((item.subject for item in messages if item.subject), None)
    snippet = next((item.snippet for item in messages if item.snippet), None)
    participants: list[str] = []
    seen_p: set[str] = set()
    labels: list[str] = []
    seen_l: set[str] = set()
    for message in messages:
        for addr in message.participants:
            key = addr.lower()
            if key not in seen_p:
                seen_p.add(key)
                participants.append(addr)
        for label in message.labels:
            key = label.lower()
            if key not in seen_l:
                seen_l.add(key)
                labels.append(label)
    return subject, snippet, tuple(participants), tuple(labels)


def _assert_agent_clean(payload: Any) -> None:
    if isinstance(payload, dict):
        leaked = set(payload) & _PROVIDER_LEAK_KEYS
        if leaked:
            raise GmailAdapterError("gmail result failed redaction")
        if _contains_leak(payload):
            raise GmailAdapterError("gmail result failed redaction")
        for value in payload.values():
            _assert_agent_clean(value)
    elif isinstance(payload, list):
        for item in payload:
            _assert_agent_clean(item)
    elif _contains_leak(payload):
        raise GmailAdapterError("gmail result failed redaction")


def normalize_gmail_receipt(payload: Any) -> ProviderReceipt:
    """Collapse a provider payload to ``{message_id, thread_id}``."""
    if not isinstance(payload, dict):
        raise GmailAdapterError("gmail returned an invalid payload")
    message_id = _first(payload, "message_id", "id", "gmail_message_id")
    thread_id = _first(payload, "thread_id", "threadId", "gmail_thread_id")
    if not message_id or not thread_id:
        raise GmailAdapterError("gmail result was missing message_id or thread_id")
    internal = InternalReceipt(
        provider_message_id=message_id, provider_thread_id=thread_id
    )
    receipt = internal.to_provider_receipt()
    _assert_agent_clean(receipt.__dict__)
    return receipt


def _normalize_thread(
    payload: Any,
    *,
    identity_alias: str | None = None,
    mailbox_aliases: tuple[str, ...] = (),
) -> GmailThreadView:
    if not isinstance(payload, dict):
        raise GmailAdapterError("gmail returned an invalid thread")
    thread_id = _first(payload, "thread_id", "threadId", "id")
    if not thread_id:
        raise GmailAdapterError("gmail thread was missing thread_id")
    raw_messages = payload.get("messages")
    kwargs = {"identity_alias": identity_alias, "mailbox_aliases": mailbox_aliases}
    if raw_messages is None:
        refs = (_normalize_message(payload, **kwargs),)
        subject, snippet, participants, labels = _rollup(refs)
        return GmailThreadView(
            thread_id=thread_id,
            messages=refs,
            subject=subject,
            snippet=snippet,
            participants=participants,
            labels=labels,
        )
    if not isinstance(raw_messages, list):
        raise GmailAdapterError("gmail thread messages were invalid")
    messages: list[GmailMessageRef] = []
    for item in raw_messages:
        messages.append(_normalize_message(item, **kwargs))
    if not messages:
        raise GmailAdapterError("gmail thread contained no messages")
    packed = tuple(messages)
    subject, snippet, participants, labels = _rollup(packed)
    return GmailThreadView(
        thread_id=thread_id,
        messages=packed,
        subject=subject,
        snippet=snippet,
        participants=participants,
        labels=labels,
    )


def _call_client(action: str, fn: Any, **kwargs: Any) -> Any:
    try:
        return fn(**kwargs)
    except (AmbiguousProviderResult, IdentityError):
        raise
    except Exception:
        raise GmailAdapterError(f"gmail {action} failed") from None


def _rfc_key(value: str | None) -> str | None:
    text = (value or "").strip()
    if not text:
        return None
    return text.strip("<>").lower()


def _rfc_from_query(query: str) -> str | None:
    text = (query or "").strip()
    lowered = text.lower()
    for prefix in ("rfc822msgid:", "rfc-message-id:", "message-id:"):
        if lowered.startswith(prefix):
            return text[len(prefix) :].strip().strip("<>")
    if text.startswith("<") and text.endswith(">"):
        return text
    return None


@dataclass
class FakeGmailClient:
    """In-memory Gmail double. Never talks to the network.

    When ``leak_sensitive`` is true, payloads include forbidden fields so
    adapter redaction can be tested.
    """

    leak_sensitive: bool = False
    _seq: int = 0
    messages: dict[str, dict[str, Any]] = field(default_factory=dict)
    threads: dict[str, list[str]] = field(default_factory=dict)
    by_rfc: dict[str, str] = field(default_factory=dict)

    def _next_ids(self, thread_id: str | None = None) -> tuple[str, str]:
        self._seq += 1
        message_id = f"gmsg-{self._seq}"
        resolved_thread = thread_id or f"gth-{self._seq}"
        return message_id, resolved_thread

    def _store(
        self,
        *,
        account: str,
        to: str | None,
        rfc_message_id: str,
        thread_id: str,
        message_id: str,
        subject: str | None,
        body: str | None,
        sender: str | None = None,
        labels: tuple[str, ...] | list[str] | None = None,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "id": message_id,
            "threadId": thread_id,
            "account": account,
            "to": to,
            "from": sender,
            "rfc_message_id": rfc_message_id,
            "subject": subject,
            "body": body,
            "snippet": (body or "")[:160] or None,
            "labels": list(labels or ()),
        }
        if self.leak_sensitive:
            record.update(
                {
                    "refresh_token": "ya29.leak-token",
                    "reverse_alias_address": "reply+secret@simplelogin.co",
                    "alias_id": 99,
                    "raw": "RFC822 leak",
                }
            )
        self.messages[message_id] = record
        self.threads.setdefault(thread_id, []).append(message_id)
        key = _rfc_key(rfc_message_id)
        if key:
            self.by_rfc[key] = message_id
        return dict(record)

    def send_message(
        self,
        *,
        account: str,
        to: str,
        rfc_message_id: str,
        subject: str | None = None,
        body: str | None = None,
    ) -> dict[str, Any]:
        message_id, thread_id = self._next_ids()
        return self._store(
            account=account,
            to=to,
            rfc_message_id=rfc_message_id,
            thread_id=thread_id,
            message_id=message_id,
            subject=subject,
            body=body,
        )

    def reply_message(
        self,
        *,
        account: str,
        thread_id: str,
        rfc_message_id: str,
        body: str | None = None,
    ) -> dict[str, Any]:
        if thread_id not in self.threads:
            raise GmailAdapterError("gmail thread not found")
        ids = self.threads[thread_id]
        if not any(self.messages[message_id].get("account") == account for message_id in ids):
            raise GmailAdapterError("gmail thread not found")
        message_id, thread_id = self._next_ids(thread_id)
        return self._store(
            account=account,
            to=None,
            rfc_message_id=rfc_message_id,
            thread_id=thread_id,
            message_id=message_id,
            subject=None,
            body=body,
        )

    def seed_inbound(
        self,
        *,
        account: str,
        to: str,
        thread_id: str | None = None,
        message_id: str | None = None,
        rfc_message_id: str = "<inbound@mail-identity.test>",
        body: str | None = None,
        subject: str | None = None,
        sender: str | None = None,
        labels: tuple[str, ...] | list[str] | None = None,
    ) -> dict[str, Any]:
        """Create an inbound thread for tests. Not a SimpleLogin write."""
        generated_message, resolved_thread = self._next_ids(thread_id)
        return self._store(
            account=account,
            to=to,
            rfc_message_id=rfc_message_id,
            thread_id=resolved_thread,
            message_id=(message_id or "").strip() or generated_message,
            subject=subject,
            body=body,
            sender=sender,
            labels=labels if labels is not None else ("INBOX",),
        )

    def get_thread(self, *, account: str, thread_id: str) -> dict[str, Any]:
        ids = self.threads.get(thread_id)
        if not ids:
            raise GmailAdapterError("gmail thread not found")
        messages = [dict(self.messages[message_id]) for message_id in ids]
        if not any(item.get("account") == account for item in messages):
            raise GmailAdapterError("gmail thread not found")
        return {"id": thread_id, "threadId": thread_id, "messages": messages}

    def search(self, *, account: str, query: str) -> list[dict[str, Any]]:
        rfc = _rfc_from_query(query)
        if rfc:
            message_id = self.by_rfc.get(_rfc_key(rfc) or "")
            if not message_id:
                return []
            record = self.messages[message_id]
            if record.get("account") != account:
                return []
            return [dict(record)]
        needle = (query or "").strip().lower()
        hits: list[dict[str, Any]] = []
        for record in self.messages.values():
            if record.get("account") != account:
                continue
            blob = " ".join(
                str(record.get(key) or "")
                for key in ("subject", "body", "to", "from", "id", "threadId")
            ).lower()
            if needle in blob or not needle:
                hits.append(dict(record))
        return hits


class GmailAdapter:
    """Mailbox binding + normalized Gmail operations. Implements ``MailTransport``.

    First concrete MailTransport driver (M3). Adapter-level ``send`` may
    use ``operation.recipient`` when ``transport_to`` is unset (P1.2 unit
    tests). Product ``send_mail`` must wrap with
    ``_PreparedSendTransport`` so resume cannot skip SimpleLogin.
    Orchestration inspects ``allows_recipient_fallback``.
    """

    driver = DRIVER_GMAIL
    allows_recipient_fallback: bool = True
    PROFILE = GMAIL_AVAILABLE

    def __init__(
        self,
        mapping: IdentityMap,
        *,
        client: GmailClient,
        account_runtime_map: dict[str, str] | None = None,
    ) -> None:
        self._mapping = mapping
        self._client = client
        env_map = load_account_runtime_map_from_env()
        env_map.update(account_runtime_map or {})
        self._account_map = env_map

    def capabilities(self, binding: Any | None = None) -> frozenset[TransportCapability]:
        return GMAIL_AVAILABLE

    def _require(self, *needed: TransportCapability, binding: Any | None = None) -> None:
        require_transport_capabilities(self, needed, binding=binding)

    @property
    def mapping(self) -> IdentityMap:
        return self._mapping

    def _aliases_for_binding(self, binding: GmailBinding) -> tuple[str, ...]:
        return tuple(
            ident.alias
            for ident in self._mapping.identities
            if ident.mailbox == binding.mailbox
        )

    def _identity_alias(self, identity: str | None) -> str | None:
        ident = (identity or "").strip()
        if not ident:
            return None
        return resolve_identity(ident, self._mapping).alias

    def resolve_identity(self, identity: str) -> GmailBinding:
        resolved = resolve_identity(identity, self._mapping)
        return self._binding_from_mailbox(resolved.mailbox, identity=resolved.name)

    def resolve_mailbox(self, mailbox_name: str) -> GmailBinding:
        return self._binding_from_mailbox(mailbox_name, identity="")

    def _binding_from_mailbox(self, mailbox_name: str, *, identity: str) -> GmailBinding:
        name = (mailbox_name or "").strip()
        if not name:
            raise IdentityConfigError("mailbox is required for gmail binding")
        box: Mailbox = self._mapping.mailbox(name)
        provider = (box.provider or "").strip().lower()
        if provider != GMAIL_PROVIDER:
            raise IdentityConfigError(
                f"mailboxes.{name}.provider {box.provider!r} is not supported by the Gmail adapter"
            )
        account = (box.account or "").strip()
        if not account:
            raise IdentityConfigError(
                f"mailboxes.{name}.account is required "
                "(Identity-owned non-secret selector)"
            )
        runtime = (self._account_map.get(account) or account).strip()
        if not runtime:
            raise IdentityConfigError(
                f"gmail runtime mapping for account {account!r} is empty"
            )
        return GmailBinding(
            identity=identity,
            mailbox=name,
            account=account,
            runtime_label=runtime,
        )

    def _binding_for_operation(self, operation: Operation) -> GmailBinding:
        if operation.identity:
            binding = self.resolve_identity(operation.identity)
        elif operation.mailbox:
            binding = self.resolve_mailbox(operation.mailbox)
        else:
            raise IdentityConfigError(
                "gmail send/reply requires an identity or mailbox binding"
            )
        if operation.mailbox and operation.mailbox != binding.mailbox:
            raise IdentityConfigError("operation mailbox does not match identity binding")
        if operation.mailbox_account and operation.mailbox_account != binding.account:
            raise IdentityConfigError(
                "operation mailbox account does not match identity binding"
            )
        return binding

    def _rfc_id(self, operation: Operation) -> str:
        marker = (operation.outbound_message_id or "").strip()
        if not marker:
            raise IdentityConfigError(
                "outbound Message-ID marker is required before gmail submit"
            )
        return marker

    def send(self, operation: Operation) -> ProviderReceipt:
        self._require(
            TransportCapability.SEND_MESSAGE,
            TransportCapability.SET_MESSAGE_ID,
        )
        binding = self._binding_for_operation(operation)
        # Product send_mail sets transport_to to the reverse alias. Adapter-level
        # tests without prepare_send still send to operation.recipient.
        to = (operation.transport_to or operation.recipient or "").strip()
        if not to or "@" not in to:
            raise IdentityConfigError("gmail send requires a recipient address")
        payload = _call_client(
            "send",
            self._client.send_message,
            account=binding.runtime_label,
            to=to,
            rfc_message_id=self._rfc_id(operation),
            subject=operation.subject,
            body=operation.body,
        )
        receipt = normalize_gmail_receipt(payload)
        _assert_agent_clean({"message_id": receipt.message_id, "thread_id": receipt.thread_id})
        return receipt

    def reply(self, operation: Operation) -> ProviderReceipt:
        self._require(
            TransportCapability.REPLY_THREAD,
            TransportCapability.NATIVE_THREAD_REF,
        )
        binding = self._binding_for_operation(operation)
        thread_id = (operation.source_thread_id or "").strip()
        if not thread_id:
            raise IdentityConfigError("gmail reply requires source_thread_id")
        payload = _call_client(
            "reply",
            self._client.reply_message,
            account=binding.runtime_label,
            thread_id=thread_id,
            rfc_message_id=self._rfc_id(operation),
            body=operation.body,
        )
        receipt = normalize_gmail_receipt(payload)
        _assert_agent_clean({"message_id": receipt.message_id, "thread_id": receipt.thread_id})
        return receipt

    def identities_for_thread(self, thread_id: str) -> tuple[str, ...]:
        """Logical identities that can own ``thread_id``. Not Agent-facing.

        Matches the thread's Gmail account to Identity mailboxes, then
        narrows by alias when a message ``to`` equals an identity alias.
        Never returns reverse aliases, tokens, or raw provider payloads.
        """
        tid = (thread_id or "").strip()
        if not tid:
            raise IdentityConfigError("thread_id is required")
        hits: list[str] = []
        to_addrs: set[str] = set()
        inspected = 0
        for ident in self._mapping.identities:
            try:
                binding = self.resolve_identity(ident.name)
            except IdentityConfigError:
                continue
            inspected += 1
            try:
                payload = _call_client(
                    "get_thread",
                    self._client.get_thread,
                    account=binding.runtime_label,
                    thread_id=tid,
                )
            except GmailAdapterError:
                continue
            if not ident.state or ident.state == STATE_ACTIVE:
                hits.append(ident.name)
            if isinstance(payload, dict):
                raw_messages = payload.get("messages")
                if isinstance(raw_messages, list):
                    for item in raw_messages:
                        addr = _first(item, "to", "To") if isinstance(item, dict) else None
                        if addr and "@" in addr:
                            to_addrs.add(addr.strip().lower())
        if inspected == 0:
            raise IdentityConfigError(
                "no identity has a complete Gmail mailbox/account binding"
            )
        alias_hits_all = [
            ident
            for ident in self._mapping.identities
            if ident.alias.lower() in to_addrs
        ]
        alias_hits_active = [
            ident.name
            for ident in alias_hits_all
            if not ident.state or ident.state == STATE_ACTIVE
        ]
        if len(alias_hits_active) == 1:
            return (alias_hits_active[0],)
        if len(alias_hits_all) == 1:
            owner = alias_hits_all[0]
            if owner.state and owner.state != STATE_ACTIVE:
                raise IdentityUnusableError(owner.name, owner.state)
            return (owner.name,)
        unique: list[str] = []
        seen: set[str] = set()
        for name in hits:
            key = name.lower()
            if key not in seen:
                seen.add(key)
                unique.append(name)
        return tuple(unique)

    def find_by_rfc_message_id(self, message_id: str) -> ProviderReceipt | None:
        self._require(TransportCapability.RECONCILE_MESSAGE_ID)
        marker = (message_id or "").strip()
        if not marker:
            return None
        query = f"rfc822msgid:{marker.strip('<>')}"
        for box_name in self._mapping.mailboxes:
            try:
                binding = self.resolve_mailbox(box_name)
            except IdentityConfigError:
                continue
            hits = _call_client(
                "search",
                self._client.search,
                account=binding.runtime_label,
                query=query,
            )
            if not hits:
                continue
            if not isinstance(hits, list):
                raise GmailAdapterError("gmail search returned an invalid payload")
            return normalize_gmail_receipt(hits[0])
        return None

    def get_thread(
        self,
        thread_id: str,
        *,
        identity: str | None = None,
        mailbox: str | None = None,
    ) -> GmailThreadView:
        self._require(TransportCapability.READ_MESSAGES)
        binding = self._resolve_optional(identity=identity, mailbox=mailbox)
        payload = _call_client(
            "get_thread",
            self._client.get_thread,
            account=binding.runtime_label,
            thread_id=(thread_id or "").strip(),
        )
        identity_alias = self._identity_alias(identity)
        if identity_alias is None and binding.identity:
            identity_alias = resolve_identity(binding.identity, self._mapping).alias
        view = _normalize_thread(
            payload,
            identity_alias=identity_alias,
            mailbox_aliases=self._aliases_for_binding(binding),
        )
        _assert_agent_clean(view.to_agent_dict())
        return view

    def search(
        self,
        query: str,
        *,
        identity: str | None = None,
        mailbox: str | None = None,
    ) -> list[GmailMessageRef]:
        self._require(TransportCapability.SEARCH_MESSAGES)
        binding = self._resolve_optional(identity=identity, mailbox=mailbox)
        payload = _call_client(
            "search",
            self._client.search,
            account=binding.runtime_label,
            query=query,
        )
        if not isinstance(payload, list):
            raise GmailAdapterError("gmail search returned an invalid payload")
        identity_alias = self._identity_alias(identity)
        if identity_alias is None and binding.identity:
            identity_alias = resolve_identity(binding.identity, self._mapping).alias
        mailbox_aliases = self._aliases_for_binding(binding)
        results = [
            _normalize_message(
                raw,
                identity_alias=identity_alias,
                mailbox_aliases=mailbox_aliases,
            )
            for raw in payload
        ]
        _assert_agent_clean([item.to_agent_dict() for item in results])
        return results

    def _resolve_optional(
        self, *, identity: str | None, mailbox: str | None
    ) -> GmailBinding:
        ident = (identity or "").strip()
        box = (mailbox or "").strip()
        if ident:
            return self.resolve_identity(ident)
        if box:
            return self.resolve_mailbox(box)
        gmail_boxes: list[GmailBinding] = []
        for name in self._mapping.mailboxes:
            try:
                gmail_boxes.append(self.resolve_mailbox(name))
            except IdentityConfigError:
                continue
        if len(gmail_boxes) == 1:
            return gmail_boxes[0]
        raise IdentityConfigError(
            "gmail get_thread/search requires identity or mailbox to resolve account"
        )

    def reconcile(self, idempotency_marker: str) -> InternalReceipt | None:
        """Search-before-resend using the persisted RFC 5322 Message-ID marker."""
        self._require(TransportCapability.RECONCILE_MESSAGE_ID)
        found = self.find_by_rfc_message_id(idempotency_marker)
        if found is None:
            return None
        return InternalReceipt.from_provider_receipt(found)


def _mailtransport_contract() -> type[MailTransport]:
    """Anchor the Protocol import; GmailAdapter matches it structurally."""
    return MailTransport
