"""Optional IMAP + SMTP MailTransport driver (bounded, stdlib-only).

Like the Himalaya spike, this is not the product and not the default
transport. It implements the ``MailTransport`` Protocol only as far as a
plain IMAP + SMTP pair can honestly satisfy it:

* ``READ_MESSAGES`` / ``SEARCH_MESSAGES`` — IMAP fetch / SEARCH.
* ``SEND_MESSAGE`` / ``SET_MESSAGE_ID`` — SMTP send with a deterministic
  RFC 5322 ``Message-ID`` (the outbox idempotency marker). A new send is a
  new thread whose root ref is that Message-ID.
* ``RECONCILE_MESSAGE_ID`` — IMAP search on the ``Message-ID`` header, so an
  ambiguous send can be found before any resend.
* ``ATTACHMENTS``.

``REPLY_THREAD`` and ``NATIVE_THREAD_REF`` stay **unclaimed**: bare IMAP has
no Gmail-style native thread id, so this driver cannot guarantee native
thread assignment. Missing capabilities fail closed before side effects.
The Policy Gateway therefore lets an IMAP+SMTP Identity be ACTIVE only for
``send_mode: read-only`` (READ + SEARCH) or ``new-thread`` (READ + SEARCH +
SEND + SET_MESSAGE_ID + RECONCILE_MESSAGE_ID); ``reply-only`` / ``allow``
still need SimpleLogin + Gmail.

Config is YAML catalog ``driver: imap_smtp`` plus env (hosts, ports,
username, password, account map). No hardcoded hosts, accounts, or
credentials. Tokens/passwords never belong in YAML. Agent/MCP never branch
on the transport name. ``FakeImapSmtpClient`` is the tested conformance
double; ``LiveImapSmtpClient`` is a bounded stdlib client (not exercised by
unit tests, same as the live Gmail / Himalaya clients).
"""

from __future__ import annotations

import email
import imaplib
import os
import smtplib
from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Protocol

from aliaster.slctl.config import load_dotenv

from aliaster.exceptions import (
    GmailAdapterError,
    IdentityConfigError,
    MailTransportError,
)
from aliaster.gmail import (
    GmailBinding,
    GmailMessageRef,
    GmailThreadView,
    _assert_agent_clean,
    _normalize_message,
    _normalize_thread,
    normalize_gmail_receipt,
    parse_account_runtime_map,
)
from aliaster.identities import IdentityMap, Mailbox, resolve_identity
from aliaster.outbox import Operation
from aliaster.transport import (
    DRIVER_IMAP_SMTP,
    IMAP_SMTP_AVAILABLE,
    IMAP_SMTP_PROFILE,
    MailTransport,
    ProviderReceipt,
    TransportCapability,
    _BaseMailTransport,
    require_transport_capabilities,
)

FAKE_ENV = "ALIASTER_IMAP_SMTP_FAKE"
IMAP_HOST_ENV = "ALIASTER_IMAP_HOST"
IMAP_PORT_ENV = "ALIASTER_IMAP_PORT"
SMTP_HOST_ENV = "ALIASTER_SMTP_HOST"
SMTP_PORT_ENV = "ALIASTER_SMTP_PORT"
USERNAME_ENV = "ALIASTER_IMAP_SMTP_USERNAME"
PASSWORD_ENV = "ALIASTER_IMAP_SMTP_PASSWORD"
ACCOUNT_MAP_ENV = "ALIASTER_IMAP_SMTP_ACCOUNT_MAP"
TIMEOUT_ENV = "ALIASTER_IMAP_SMTP_TIMEOUT"
DEFAULT_TIMEOUT_SEC = 30.0


def _flag_enabled(raw: str | None) -> bool:
    return (raw or "").strip().lower() in {"1", "true", "yes", "on"}


def _load_dotenv(dotenv_path: Path | None) -> dict[str, str]:
    return load_dotenv(dotenv_path if dotenv_path is not None else Path.cwd() / ".env")


def _env_lookup(name: str, dotenv: dict[str, str]) -> str:
    if name in os.environ:
        return os.environ[name]
    return dotenv.get(name, "")


def imap_smtp_fake_requested(*, dotenv_path: Path | None = None) -> bool:
    """True only when ``ALIASTER_IMAP_SMTP_FAKE`` is explicitly enabled."""
    dotenv = _load_dotenv(dotenv_path)
    return _flag_enabled(_env_lookup(FAKE_ENV, dotenv))


def load_imap_smtp_account_map_from_env(*, dotenv_path: Path | None = None) -> dict[str, str]:
    dotenv = _load_dotenv(dotenv_path)
    return parse_account_runtime_map(
        _env_lookup(ACCOUNT_MAP_ENV, dotenv) or None, env_name=ACCOUNT_MAP_ENV
    )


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
        return text.strip("<>")
    return None


class ImapSmtpClient(Protocol):
    """Low-level IMAP/SMTP operations. Fakes implement this; live is injected."""

    def capabilities(self) -> frozenset[TransportCapability]: ...

    def send_message(
        self,
        *,
        account: str,
        to: str,
        rfc_message_id: str,
        subject: str | None = None,
        body: str | None = None,
    ) -> dict[str, Any]: ...

    def get_thread(self, *, account: str, thread_id: str) -> dict[str, Any]: ...

    def search(self, *, account: str, query: str) -> list[dict[str, Any]]: ...

    def find_by_rfc_message_id(
        self, *, account: str, rfc_message_id: str
    ) -> dict[str, Any] | None: ...


@dataclass
class FakeImapSmtpClient:
    """In-memory IMAP+SMTP double. Never touches the network.

    New sends are new threads whose root ref is the deterministic
    ``Message-ID``. Reply is not implemented (no native thread ref).
    """

    _seq: int = 0
    messages: dict[str, dict[str, Any]] = field(default_factory=dict)
    threads: dict[str, list[str]] = field(default_factory=dict)
    by_rfc: dict[str, str] = field(default_factory=dict)

    def capabilities(self) -> frozenset[TransportCapability]:
        return IMAP_SMTP_AVAILABLE

    def _next_ids(self, thread_id: str | None = None) -> tuple[str, str]:
        self._seq += 1
        message_id = f"imsg-{self._seq}"
        resolved_thread = thread_id or f"ith-{self._seq}"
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
        # A new send is a new thread; its root ref is the Message-ID marker.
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
            raise MailTransportError("mail transport thread not found")
        messages = [dict(self.messages[message_id]) for message_id in ids]
        if not any(item.get("account") == account for item in messages):
            raise MailTransportError("mail transport thread not found")
        return {"id": thread_id, "threadId": thread_id, "messages": messages}

    def find_by_rfc_message_id(
        self, *, account: str, rfc_message_id: str
    ) -> dict[str, Any] | None:
        message_id = self.by_rfc.get(_rfc_key(rfc_message_id) or "")
        if not message_id:
            return None
        record = self.messages[message_id]
        if record.get("account") != account:
            return None
        return dict(record)

    def search(self, *, account: str, query: str) -> list[dict[str, Any]]:
        rfc = _rfc_from_query(query)
        if rfc:
            found = self.find_by_rfc_message_id(account=account, rfc_message_id=rfc)
            return [found] if found else []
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


def _message_to_record(raw: bytes, *, fallback_thread: str | None = None) -> dict[str, Any]:
    """Parse an RFC822 message into a Fake-shaped dict (headers only for Agent)."""
    parsed = email.message_from_bytes(raw)
    message_id = (parsed.get("Message-ID") or "").strip().strip("<>")
    # Thread root: the References/In-Reply-To root, else this Message-ID.
    references = (parsed.get("References") or parsed.get("In-Reply-To") or "").split()
    thread_id = (references[0].strip("<>") if references else message_id) or fallback_thread
    body_snippet = None
    if not parsed.is_multipart():
        try:
            body_snippet = (parsed.get_content() or "")[:160] or None
        except Exception:  # pragma: no cover - defensive
            body_snippet = None
    return {
        "id": message_id or None,
        "threadId": thread_id or None,
        "subject": (parsed.get("Subject") or "").strip() or None,
        "from": (parsed.get("From") or "").strip() or None,
        "to": (parsed.get("To") or "").strip() or None,
        "cc": (parsed.get("Cc") or "").strip() or None,
        "snippet": body_snippet,
        "labelIds": [],
    }


class LiveImapSmtpClient:
    """Bounded stdlib IMAP+SMTP client (imaplib / smtplib over TLS).

    SMTP send sets a deterministic ``Message-ID`` and treats a new send as a
    new thread (root ref = that Message-ID). IMAP search / get_thread /
    reconcile fetch by ``Message-ID``. Not exercised by unit tests (no live
    server), the same posture as the live Gmail / Himalaya clients. Errors
    never leak provider payloads.
    """

    def __init__(
        self,
        *,
        imap_host: str,
        imap_port: int,
        smtp_host: str,
        smtp_port: int,
        username: str,
        password: str,
        timeout: float = DEFAULT_TIMEOUT_SEC,
    ) -> None:
        self._imap_host = imap_host
        self._imap_port = imap_port
        self._smtp_host = smtp_host
        self._smtp_port = smtp_port
        self._username = username
        self._password = password
        self._timeout = timeout

    def capabilities(self) -> frozenset[TransportCapability]:
        return IMAP_SMTP_AVAILABLE

    @classmethod
    def from_env(cls, *, dotenv_path: Path | None = None) -> LiveImapSmtpClient:
        dotenv = _load_dotenv(dotenv_path)
        imap_host = _env_lookup(IMAP_HOST_ENV, dotenv).strip()
        smtp_host = _env_lookup(SMTP_HOST_ENV, dotenv).strip()
        username = _env_lookup(USERNAME_ENV, dotenv).strip()
        password = _env_lookup(PASSWORD_ENV, dotenv)
        if not imap_host or not smtp_host or not username or not password:
            raise IdentityConfigError(
                "IMAP+SMTP transport is missing credentials at the runtime "
                f"injection boundary; set {IMAP_HOST_ENV}, {SMTP_HOST_ENV}, "
                f"{USERNAME_ENV}, and {PASSWORD_ENV}"
            )
        imap_port = _port(_env_lookup(IMAP_PORT_ENV, dotenv), 993, IMAP_PORT_ENV)
        smtp_port = _port(_env_lookup(SMTP_PORT_ENV, dotenv), 465, SMTP_PORT_ENV)
        raw_timeout = _env_lookup(TIMEOUT_ENV, dotenv).strip()
        timeout = DEFAULT_TIMEOUT_SEC
        if raw_timeout:
            try:
                timeout = float(raw_timeout)
            except ValueError as exc:
                raise IdentityConfigError(
                    f"{TIMEOUT_ENV} must be a positive number of seconds"
                ) from exc
            if timeout <= 0:
                raise IdentityConfigError(
                    f"{TIMEOUT_ENV} must be a positive number of seconds"
                )
        return cls(
            imap_host=imap_host,
            imap_port=imap_port,
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            username=username,
            password=password,
            timeout=timeout,
        )

    def send_message(
        self,
        *,
        account: str,
        to: str,
        rfc_message_id: str,
        subject: str | None = None,
        body: str | None = None,
    ) -> dict[str, Any]:
        marker = (rfc_message_id or "").strip()
        if not marker:
            raise IdentityConfigError("a deterministic Message-ID is required to send")
        message = EmailMessage()
        message["From"] = account
        message["To"] = to
        message["Subject"] = subject or ""
        message["Message-ID"] = marker if marker.startswith("<") else f"<{marker}>"
        message.set_content(body or "")
        try:
            with smtplib.SMTP_SSL(
                self._smtp_host, self._smtp_port, timeout=self._timeout
            ) as smtp:
                smtp.login(self._username, self._password)
                smtp.send_message(message)
        except (IdentityConfigError, MailTransportError):
            raise
        except Exception:
            raise MailTransportError("mail transport send failed") from None
        root = marker.strip("<>")
        return {"id": root, "threadId": root, "to": to, "subject": subject}

    def _imap(self) -> imaplib.IMAP4_SSL:
        try:
            conn = imaplib.IMAP4_SSL(
                self._imap_host, self._imap_port, timeout=self._timeout
            )
            conn.login(self._username, self._password)
            return conn
        except (IdentityConfigError, MailTransportError):
            raise
        except Exception:
            raise MailTransportError("mail transport connection failed") from None

    def find_by_rfc_message_id(
        self, *, account: str, rfc_message_id: str
    ) -> dict[str, Any] | None:
        marker = _rfc_key(rfc_message_id)
        if not marker:
            return None
        conn = self._imap()
        try:
            conn.select("INBOX", readonly=True)
            typ, data = conn.search(None, "HEADER", "Message-ID", marker)
            if typ != "OK" or not data or not data[0]:
                return None
            first = data[0].split()[0]
            typ, msg = conn.fetch(first, "(RFC822)")
            if typ != "OK" or not msg or not isinstance(msg[0], tuple):
                return None
            return _message_to_record(msg[0][1])
        except (IdentityConfigError, MailTransportError):
            raise
        except Exception:
            raise MailTransportError("mail transport search failed") from None
        finally:
            try:
                conn.logout()
            except Exception:  # pragma: no cover - defensive
                pass

    def get_thread(self, *, account: str, thread_id: str) -> dict[str, Any]:
        tid = (thread_id or "").strip()
        if not tid:
            raise IdentityConfigError("thread_id is required")
        found = self.find_by_rfc_message_id(account=account, rfc_message_id=tid)
        if found is None:
            raise MailTransportError("mail transport thread not found")
        found["threadId"] = tid
        return {"id": tid, "threadId": tid, "messages": [found]}

    def search(self, *, account: str, query: str) -> list[dict[str, Any]]:
        rfc = _rfc_from_query(query)
        if rfc:
            found = self.find_by_rfc_message_id(account=account, rfc_message_id=rfc)
            return [found] if found else []
        conn = self._imap()
        try:
            conn.select("INBOX", readonly=True)
            typ, data = conn.search(None, "TEXT", (query or "").strip() or "ALL")
            if typ != "OK" or not data or not data[0]:
                return []
            records: list[dict[str, Any]] = []
            for num in data[0].split()[:50]:
                typ, msg = conn.fetch(num, "(RFC822)")
                if typ == "OK" and msg and isinstance(msg[0], tuple):
                    records.append(_message_to_record(msg[0][1]))
            return records
        except (IdentityConfigError, MailTransportError):
            raise
        except Exception:
            raise MailTransportError("mail transport search failed") from None
        finally:
            try:
                conn.logout()
            except Exception:  # pragma: no cover - defensive
                pass


def _port(raw: str, default: int, env_name: str) -> int:
    text = (raw or "").strip()
    if not text:
        return default
    try:
        value = int(text)
    except ValueError as exc:
        raise IdentityConfigError(f"{env_name} must be an integer port") from exc
    if not (0 < value < 65536):
        raise IdentityConfigError(f"{env_name} must be a valid TCP port")
    return value


def _call_client(action: str, fn: Any, **kwargs: Any) -> Any:
    try:
        return fn(**kwargs)
    except (IdentityConfigError, MailTransportError):
        raise
    except Exception:
        raise MailTransportError(f"mail transport {action} failed") from None


class ImapSmtpTransport(_BaseMailTransport):
    """Optional IMAP+SMTP MailTransport driver. Honest capabilities.

    Unconfigured (no client) reports empty ``capabilities()`` and fails
    closed. A configured client advertises :data:`IMAP_SMTP_AVAILABLE`
    (READ / SEARCH / SEND / SET_MESSAGE_ID / RECONCILE_MESSAGE_ID /
    ATTACHMENTS). ``reply`` stays unimplemented — REPLY_THREAD /
    NATIVE_THREAD_REF are not claimed — so the Gateway keeps SEND-new-thread
    and READ paths only.
    """

    driver = DRIVER_IMAP_SMTP
    PROFILE = IMAP_SMTP_PROFILE

    def __init__(
        self,
        mapping: IdentityMap | None = None,
        *,
        client: ImapSmtpClient | None = None,
        account_runtime_map: dict[str, str] | None = None,
    ) -> None:
        self._mapping = mapping
        self._client = client
        env_map = load_imap_smtp_account_map_from_env()
        env_map.update(account_runtime_map or {})
        self._account_map = env_map

    @classmethod
    def from_env(
        cls,
        mapping: IdentityMap | None = None,
        *,
        dotenv_path: Path | None = None,
    ) -> ImapSmtpTransport:
        if imap_smtp_fake_requested(dotenv_path=dotenv_path):
            return cls(mapping, client=FakeImapSmtpClient())
        try:
            client = LiveImapSmtpClient.from_env(dotenv_path=dotenv_path)
        except IdentityConfigError:
            return cls(mapping)
        return cls(mapping, client=client)

    @property
    def mapping(self) -> IdentityMap:
        if self._mapping is None:
            raise IdentityConfigError("imap_smtp transport is missing identity mapping")
        return self._mapping

    def capabilities(self, binding: Any | None = None) -> frozenset[TransportCapability]:
        if self._client is None:
            return frozenset()
        reporter = getattr(self._client, "capabilities", None)
        if callable(reporter):
            return reporter()
        return IMAP_SMTP_AVAILABLE

    def _require(self, *needed: TransportCapability, binding: Any | None = None) -> None:
        require_transport_capabilities(self, needed, binding=binding)

    def _require_client(self) -> ImapSmtpClient:
        if self._client is None:
            raise IdentityConfigError(
                "imap_smtp MailTransport is not configured; inject a client or set "
                f"{FAKE_ENV}=1 / {IMAP_HOST_ENV} + {SMTP_HOST_ENV} + "
                f"{USERNAME_ENV} + {PASSWORD_ENV}"
            )
        return self._client

    def resolve_identity(self, identity: str) -> GmailBinding:
        resolved = resolve_identity(identity, self.mapping)
        return self._binding_from_mailbox(resolved.mailbox, identity=resolved.name)

    def resolve_mailbox(self, mailbox_name: str) -> GmailBinding:
        return self._binding_from_mailbox(mailbox_name, identity="")

    def _binding_from_mailbox(self, mailbox_name: str, *, identity: str) -> GmailBinding:
        name = (mailbox_name or "").strip()
        if not name:
            raise IdentityConfigError("mailbox is required for imap_smtp binding")
        box: Mailbox = self.mapping.mailbox(name)
        provider = (box.provider or "").strip().lower()
        if provider != DRIVER_IMAP_SMTP:
            raise IdentityConfigError(
                f"mailboxes.{name}.provider {box.provider!r} is not supported "
                "by the IMAP+SMTP adapter"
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
                f"imap_smtp runtime mapping for account {account!r} is empty"
            )
        return GmailBinding(
            identity=identity,
            mailbox=name,
            account=account,
            runtime_label=runtime,
            provider=DRIVER_IMAP_SMTP,
        )

    def _binding_for_operation(self, operation: Operation) -> GmailBinding:
        if operation.identity:
            binding = self.resolve_identity(operation.identity)
        elif operation.mailbox:
            binding = self.resolve_mailbox(operation.mailbox)
        else:
            raise IdentityConfigError(
                "imap_smtp send requires an identity or mailbox binding"
            )
        if operation.mailbox and operation.mailbox != binding.mailbox:
            raise IdentityConfigError("operation mailbox does not match identity binding")
        if operation.mailbox_account and operation.mailbox_account != binding.account:
            raise IdentityConfigError(
                "operation mailbox account does not match identity binding"
            )
        return binding

    def _aliases_for_binding(self, binding: GmailBinding) -> tuple[str, ...]:
        return tuple(
            ident.alias
            for ident in self.mapping.identities
            if ident.mailbox == binding.mailbox
        )

    def _identity_alias(self, identity: str | None) -> str | None:
        ident = (identity or "").strip()
        if not ident:
            return None
        return resolve_identity(ident, self.mapping).alias

    def _resolve_optional(
        self, *, identity: str | None, mailbox: str | None
    ) -> GmailBinding:
        ident = (identity or "").strip()
        box = (mailbox or "").strip()
        if ident:
            return self.resolve_identity(ident)
        if box:
            return self.resolve_mailbox(box)
        boxes: list[GmailBinding] = []
        for name in self.mapping.mailboxes:
            try:
                boxes.append(self.resolve_mailbox(name))
            except IdentityConfigError:
                continue
        if len(boxes) == 1:
            return boxes[0]
        raise IdentityConfigError(
            "imap_smtp get_thread/search requires identity or mailbox to resolve account"
        )

    def send(self, operation: Operation) -> ProviderReceipt:
        self._require(
            TransportCapability.SEND_MESSAGE, TransportCapability.SET_MESSAGE_ID
        )
        client = self._require_client()
        binding = self._binding_for_operation(operation)
        to = (operation.transport_to or operation.recipient or "").strip()
        if not to or "@" not in to:
            raise IdentityConfigError("imap_smtp send requires a recipient address")
        marker = (operation.outbound_message_id or "").strip()
        if not marker:
            raise IdentityConfigError("imap_smtp send requires a Message-ID marker")
        payload = _call_client(
            "send",
            client.send_message,
            account=binding.runtime_label,
            to=to,
            rfc_message_id=marker,
            subject=operation.subject,
            body=operation.body,
        )
        try:
            receipt = normalize_gmail_receipt(payload)
            _assert_agent_clean(
                {"message_id": receipt.message_id, "thread_id": receipt.thread_id}
            )
        except GmailAdapterError:
            raise MailTransportError(
                "mail transport result was missing message_id or thread_id"
            ) from None
        return receipt

    def find_by_rfc_message_id(self, message_id: str) -> ProviderReceipt | None:
        self._require(TransportCapability.RECONCILE_MESSAGE_ID)
        client = self._require_client()
        finder = getattr(client, "find_by_rfc_message_id", None)
        if not callable(finder):
            return None
        boxes = list(self.mapping.mailboxes)
        for name in boxes:
            try:
                binding = self.resolve_mailbox(name)
            except IdentityConfigError:
                continue
            payload = _call_client(
                "reconcile",
                finder,
                account=binding.runtime_label,
                rfc_message_id=message_id,
            )
            if payload:
                try:
                    return normalize_gmail_receipt(payload)
                except GmailAdapterError:
                    raise MailTransportError(
                        "mail transport reconcile result was invalid"
                    ) from None
        return None

    def get_thread(
        self,
        thread_id: str,
        *,
        identity: str | None = None,
        mailbox: str | None = None,
    ) -> GmailThreadView:
        self._require(TransportCapability.READ_MESSAGES)
        client = self._require_client()
        binding = self._resolve_optional(identity=identity, mailbox=mailbox)
        payload = _call_client(
            "get_thread",
            client.get_thread,
            account=binding.runtime_label,
            thread_id=(thread_id or "").strip(),
        )
        identity_alias = self._identity_alias(identity)
        if identity_alias is None and binding.identity:
            identity_alias = resolve_identity(binding.identity, self.mapping).alias
        try:
            view = _normalize_thread(
                payload,
                identity_alias=identity_alias,
                mailbox_aliases=self._aliases_for_binding(binding),
            )
            _assert_agent_clean(view.to_agent_dict())
        except GmailAdapterError:
            raise MailTransportError("mail transport result failed redaction") from None
        return view

    def search(
        self,
        query: str,
        *,
        identity: str | None = None,
        mailbox: str | None = None,
    ) -> list[GmailMessageRef]:
        self._require(TransportCapability.SEARCH_MESSAGES)
        client = self._require_client()
        binding = self._resolve_optional(identity=identity, mailbox=mailbox)
        payload = _call_client(
            "search",
            client.search,
            account=binding.runtime_label,
            query=query,
        )
        if not isinstance(payload, list):
            raise MailTransportError("mail transport search returned an invalid payload")
        identity_alias = self._identity_alias(identity)
        if identity_alias is None and binding.identity:
            identity_alias = resolve_identity(binding.identity, self.mapping).alias
        mailbox_aliases = self._aliases_for_binding(binding)
        try:
            results = [
                _normalize_message(
                    raw,
                    identity_alias=identity_alias,
                    mailbox_aliases=mailbox_aliases,
                )
                for raw in payload
            ]
            _assert_agent_clean([item.to_agent_dict() for item in results])
        except GmailAdapterError:
            raise MailTransportError("mail transport result failed redaction") from None
        return results


def _mailtransport_contract() -> type[MailTransport]:
    """Anchor the Protocol import; ImapSmtpTransport matches it structurally."""
    return MailTransport
