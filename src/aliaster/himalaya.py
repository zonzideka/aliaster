"""Optional Himalaya MailTransport driver (bounded spike).

Himalaya is not the product and is not the default transport. This module
implements the existing ``MailTransport`` Protocol only as far as Himalaya
can honestly satisfy it (PR #16 / v2.1.x Gmail REST JSON):

* ``READ_MESSAGES`` / ``SEARCH_MESSAGES`` / ``SEND_MESSAGE`` / ``ATTACHMENTS``
  when a capable client is injected (Fake for tests; live CLI for read/search).
* ``REPLY_THREAD``, ``NATIVE_THREAD_REF``, ``SET_MESSAGE_ID``, and
  ``RECONCILE_MESSAGE_ID`` stay unclaimed. Missing capabilities fail closed
  before side effects. Product Gateway already requires the unclaimed flags
  for SEND/REPLY, so Agent send/reply never silently use Himalaya.
* A Himalaya-bound Identity with ``send_mode: read-only`` can become
  ``ACTIVE`` so Agent/MCP ``get_thread`` / ``search_mail`` work.
  ``allow`` / ``new-thread`` / ``reply-only`` still cannot.

Live CLI send does not return typed ``{message_id, thread_id}`` receipts, so
the live subprocess client does not advertise ``SEND_MESSAGE``. Fake does,
because the in-memory double can return receipts for Protocol tests.

Config is YAML catalog ``driver: himalaya`` plus env (binary, config path,
account map). No hardcoded accounts, domains, or mailbox emails. Tokens never
belong in YAML. Agent/MCP do not branch on the transport name.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from aliaster.slctl.config import load_dotenv

from aliaster.exceptions import GmailAdapterError, IdentityConfigError, MailTransportError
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
from aliaster.lifecycle import STATE_ACTIVE
from aliaster.outbox import Operation
from aliaster.transport import (
    DRIVER_HIMALAYA,
    HIMALAYA_AVAILABLE,
    HIMALAYA_PROFILE,
    MailTransport,
    ProviderReceipt,
    TransportCapability,
    _BaseMailTransport,
    require_transport_capabilities,
)

BIN_ENV = "ALIASTER_HIMALAYA_BIN"
CONFIG_ENV = "ALIASTER_HIMALAYA_CONFIG"
FAKE_ENV = "ALIASTER_HIMALAYA_FAKE"
ACCOUNT_MAP_ENV = "ALIASTER_HIMALAYA_ACCOUNT_MAP"
TIMEOUT_ENV = "ALIASTER_HIMALAYA_TIMEOUT"
DEFAULT_TIMEOUT_SEC = 30.0

# Honest live-CLI set: read/search JSON exists; typed send/reply receipts do not.
HIMALAYA_LIVE_AVAILABLE: frozenset[TransportCapability] = frozenset(
    {
        TransportCapability.READ_MESSAGES,
        TransportCapability.SEARCH_MESSAGES,
        TransportCapability.ATTACHMENTS,
    }
)


def _flag_enabled(raw: str | None) -> bool:
    return (raw or "").strip().lower() in {"1", "true", "yes", "on"}


def _load_dotenv(dotenv_path: Path | None) -> dict[str, str]:
    return load_dotenv(dotenv_path if dotenv_path is not None else Path.cwd() / ".env")


def _env_lookup(name: str, dotenv: dict[str, str]) -> str:
    if name in os.environ:
        return os.environ[name]
    return dotenv.get(name, "")


def himalaya_fake_requested(*, dotenv_path: Path | None = None) -> bool:
    """True only when ``ALIASTER_HIMALAYA_FAKE`` is explicitly enabled."""
    dotenv = _load_dotenv(dotenv_path)
    return _flag_enabled(_env_lookup(FAKE_ENV, dotenv))


def load_himalaya_account_map_from_env(*, dotenv_path: Path | None = None) -> dict[str, str]:
    dotenv = _load_dotenv(dotenv_path)
    return parse_account_runtime_map(
        _env_lookup(ACCOUNT_MAP_ENV, dotenv) or None, env_name=ACCOUNT_MAP_ENV
    )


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


def _header_map(item: Any) -> dict[str, str]:
    headers: dict[str, str] = {}
    if not isinstance(item, dict):
        return headers
    raw = item.get("headers")
    if raw is None:
        raw = item.get("header")
    if not isinstance(raw, list):
        return headers
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or entry.get("key") or "").strip().lower()
        value = str(entry.get("value") or "").strip()
        if name:
            headers[name] = value
    return headers


def flatten_himalaya_message(item: Any, *, thread_id: str | None = None) -> dict[str, Any]:
    """Map Himalaya v2 JSON (kebab-case / nested headers) to Fake-shaped dicts.

    Drops raw MIME, payload, and pagination cursors so Agent redaction never
    sees them. Provider ids stay in the dict for the driver/outbox only.
    """
    if not isinstance(item, dict):
        raise MailTransportError("mail transport returned an invalid message")
    headers = _header_map(item)
    message_id = _first(item, "id", "message_id", "message-id")
    resolved_thread = (
        thread_id
        or _first(item, "thread_id", "threadId", "thread-id", "gmail_thread_id")
    )
    labels = item.get("label-ids")
    if labels is None:
        labels = item.get("labelIds")
    if labels is None:
        labels = item.get("labels")
    if labels is None:
        labels = []
    return {
        "id": message_id,
        "threadId": resolved_thread,
        "snippet": item.get("snippet") or item.get("preview"),
        "subject": headers.get("subject") or item.get("subject"),
        "from": headers.get("from") or item.get("from") or item.get("sender"),
        "to": headers.get("to") or item.get("to"),
        "cc": headers.get("cc") or item.get("cc"),
        "labelIds": labels,
    }


def flatten_himalaya_thread(payload: Any) -> dict[str, Any]:
    """Collapse a Himalaya thread object; inject enclosing thread id into children."""
    if not isinstance(payload, dict):
        raise MailTransportError("mail transport returned an invalid thread")
    thread_id = _first(payload, "id", "thread_id", "threadId", "thread-id")
    raw_messages = payload.get("messages")
    if raw_messages is None:
        raw_messages = payload.get("items")
    if raw_messages is None:
        flat = flatten_himalaya_message(payload, thread_id=thread_id)
        tid = thread_id or str(flat.get("threadId") or "")
        if not tid:
            raise MailTransportError("mail transport thread was missing thread_id")
        return {"id": tid, "threadId": tid, "messages": [flat]}
    if not isinstance(raw_messages, list):
        raise MailTransportError("mail transport thread messages were invalid")
    messages = [
        flatten_himalaya_message(item, thread_id=thread_id) for item in raw_messages
    ]
    if not messages:
        raise MailTransportError("mail transport thread contained no messages")
    tid = thread_id or str(messages[0].get("threadId") or "")
    if not tid:
        raise MailTransportError("mail transport thread was missing thread_id")
    return {"id": tid, "threadId": tid, "messages": messages}


def flatten_himalaya_search(payload: Any) -> list[dict[str, Any]]:
    """Accept a list or ``{items|messages|envelopes: [...]}`` search payload."""
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        items = (
            payload.get("items")
            or payload.get("messages")
            or payload.get("envelopes")
        )
        if items is None and _first(payload, "id", "message_id", "message-id"):
            items = [payload]
        if items is None:
            items = []
    else:
        raise MailTransportError("mail transport search returned an invalid payload")
    if not isinstance(items, list):
        raise MailTransportError("mail transport search returned an invalid payload")
    return [flatten_himalaya_message(item) for item in items]


class HimalayaClient(Protocol):
    """Low-level Himalaya operations. Fakes implement this; live CLI is injected."""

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


@dataclass(frozen=True)
class HimalayaProcResult:
    returncode: int
    stdout: bytes
    stderr: bytes


class HimalayaRunner(Protocol):
    def run(
        self,
        argv: list[str],
        *,
        stdin: bytes | None = None,
        timeout: float,
    ) -> HimalayaProcResult: ...


class SubprocessHimalayaRunner:
    """Default runner. Argument arrays only — never ``shell=True``."""

    def run(
        self,
        argv: list[str],
        *,
        stdin: bytes | None = None,
        timeout: float,
    ) -> HimalayaProcResult:
        try:
            completed = subprocess.run(
                argv,
                input=stdin,
                capture_output=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except FileNotFoundError:
            raise IdentityConfigError(
                "himalaya binary is not configured at the runtime injection boundary"
            ) from None
        except subprocess.TimeoutExpired:
            raise MailTransportError("mail transport request timed out") from None
        except (IdentityConfigError, MailTransportError):
            raise
        except Exception:
            raise MailTransportError("mail transport request failed") from None
        return HimalayaProcResult(
            returncode=int(completed.returncode),
            stdout=completed.stdout or b"",
            stderr=completed.stderr or b"",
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
        return text
    return None


@dataclass
class FakeHimalayaClient:
    """In-memory Himalaya double. Never talks to the network or a CLI.

    Implements typed send receipts so Protocol send tests can run. Does not
    implement native thread reply (Himalaya cannot set Gmail ``threadId``).
    """

    _seq: int = 0
    messages: dict[str, dict[str, Any]] = field(default_factory=dict)
    threads: dict[str, list[str]] = field(default_factory=dict)
    by_rfc: dict[str, str] = field(default_factory=dict)

    def capabilities(self) -> frozenset[TransportCapability]:
        return HIMALAYA_AVAILABLE

    def _next_ids(self, thread_id: str | None = None) -> tuple[str, str]:
        self._seq += 1
        message_id = f"hmsg-{self._seq}"
        resolved_thread = thread_id or f"hth-{self._seq}"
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


class LiveHimalayaClient:
    """Subprocess client for Himalaya v2.1.x native Gmail REST commands.

    Read/search parse structured ``--json`` output. Send is fail-closed: the
    CLI does not return typed message/thread receipts (PR #16). Reply is not
    implemented. Stderr/stdout never appear in raised errors.
    """

    def __init__(
        self,
        *,
        binary: str,
        config_path: Path,
        runner: HimalayaRunner | None = None,
        timeout: float = DEFAULT_TIMEOUT_SEC,
    ) -> None:
        self._binary = binary
        self._config = config_path
        self._runner = runner if runner is not None else SubprocessHimalayaRunner()
        self._timeout = timeout

    def capabilities(self) -> frozenset[TransportCapability]:
        return HIMALAYA_LIVE_AVAILABLE

    @classmethod
    def from_env(cls, *, dotenv_path: Path | None = None) -> LiveHimalayaClient:
        dotenv = _load_dotenv(dotenv_path)
        raw_bin = _env_lookup(BIN_ENV, dotenv).strip()
        binary = raw_bin or shutil.which("himalaya") or ""
        if not binary:
            raise IdentityConfigError(
                "himalaya binary is missing at the runtime injection boundary; "
                f"set {BIN_ENV} or install himalaya on PATH"
            )
        raw_config = _env_lookup(CONFIG_ENV, dotenv).strip()
        if not raw_config:
            raise IdentityConfigError(
                "himalaya config is missing at the runtime injection boundary; "
                f"set {CONFIG_ENV} to an explicit TOML path (never rely on discovery)"
            )
        config_path = Path(raw_config).expanduser()
        if not config_path.is_file():
            raise IdentityConfigError("himalaya config path is not a file")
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
        return cls(binary=binary, config_path=config_path, timeout=timeout)

    def _argv(self, account: str, *parts: str) -> list[str]:
        argv = [
            self._binary,
            "--json",
            "--config",
            str(self._config),
            "--account",
            account,
        ]
        argv.extend(parts)
        return argv

    def _invoke(self, argv: list[str], *, stdin: bytes | None = None) -> Any:
        result = self._runner.run(argv, stdin=stdin, timeout=self._timeout)
        if result.returncode != 0:
            raise MailTransportError("mail transport request failed")
        text = (result.stdout or b"").decode("utf-8", errors="replace").strip()
        if not text:
            raise MailTransportError("mail transport returned empty output")
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            raise MailTransportError("mail transport returned invalid output") from None

    def send_message(
        self,
        *,
        account: str,
        to: str,
        rfc_message_id: str,
        subject: str | None = None,
        body: str | None = None,
    ) -> dict[str, Any]:
        raise MailTransportError(
            "himalaya send does not return typed message/thread receipts"
        )

    def get_thread(self, *, account: str, thread_id: str) -> dict[str, Any]:
        tid = (thread_id or "").strip()
        if not tid:
            raise IdentityConfigError("thread_id is required")
        payload = self._invoke(
            self._argv(account, "gmail", "threads", "get", tid, "--format", "metadata")
        )
        return flatten_himalaya_thread(payload)

    def search(self, *, account: str, query: str) -> list[dict[str, Any]]:
        payload = self._invoke(
            self._argv(account, "gmail", "messages", "list", "-q", query or "")
        )
        return flatten_himalaya_search(payload)


def _call_client(action: str, fn: Any, **kwargs: Any) -> Any:
    try:
        return fn(**kwargs)
    except (IdentityConfigError, MailTransportError):
        raise
    except Exception:
        raise MailTransportError(f"mail transport {action} failed") from None


class HimalayaTransport(_BaseMailTransport):
    """Optional MailTransport driver. Honest capabilities; Gmail stays default.

    Unconfigured (no client) reports empty ``capabilities()`` and fails closed.
    A Fake client advertises :data:`HIMALAYA_AVAILABLE`. A live CLI client
    advertises :data:`HIMALAYA_LIVE_AVAILABLE`. Catalog-level reporting uses
    :data:`HIMALAYA_AVAILABLE` so Registry/Gateway see the driver kind, not
    Gmail, and still deny SEND/REPLY on the unclaimed △ flags.
    ``send_mode: read-only`` is the product path that can mark a Himalaya
    Identity ACTIVE for READ/SEARCH.
    """

    driver = DRIVER_HIMALAYA
    PROFILE = HIMALAYA_PROFILE
    allows_recipient_fallback: bool = True

    def __init__(
        self,
        mapping: IdentityMap | None = None,
        *,
        client: HimalayaClient | None = None,
        account_runtime_map: dict[str, str] | None = None,
    ) -> None:
        self._mapping = mapping
        self._client = client
        env_map = load_himalaya_account_map_from_env()
        env_map.update(account_runtime_map or {})
        self._account_map = env_map

    @classmethod
    def from_env(
        cls,
        mapping: IdentityMap | None = None,
        *,
        dotenv_path: Path | None = None,
    ) -> HimalayaTransport:
        if himalaya_fake_requested(dotenv_path=dotenv_path):
            return cls(mapping, client=FakeHimalayaClient())
        try:
            client = LiveHimalayaClient.from_env(dotenv_path=dotenv_path)
        except IdentityConfigError:
            return cls(mapping)
        return cls(mapping, client=client)

    @property
    def mapping(self) -> IdentityMap:
        if self._mapping is None:
            raise IdentityConfigError("himalaya transport is missing identity mapping")
        return self._mapping

    def capabilities(self, binding: Any | None = None) -> frozenset[TransportCapability]:
        if self._client is None:
            return frozenset()
        reporter = getattr(self._client, "capabilities", None)
        if callable(reporter):
            return reporter()
        return HIMALAYA_AVAILABLE

    def _require(self, *needed: TransportCapability, binding: Any | None = None) -> None:
        require_transport_capabilities(self, needed, binding=binding)

    def _require_client(self) -> HimalayaClient:
        if self._client is None:
            raise IdentityConfigError(
                "himalaya MailTransport is not configured; inject a client or set "
                f"{FAKE_ENV}=1 / {BIN_ENV} + {CONFIG_ENV}"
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
            raise IdentityConfigError("mailbox is required for himalaya binding")
        box: Mailbox = self.mapping.mailbox(name)
        provider = (box.provider or "").strip().lower()
        if provider != DRIVER_HIMALAYA:
            raise IdentityConfigError(
                f"mailboxes.{name}.provider {box.provider!r} is not supported "
                "by the Himalaya adapter"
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
                f"himalaya runtime mapping for account {account!r} is empty"
            )
        return GmailBinding(
            identity=identity,
            mailbox=name,
            account=account,
            runtime_label=runtime,
            provider=DRIVER_HIMALAYA,
        )

    def _binding_for_operation(self, operation: Operation) -> GmailBinding:
        if operation.identity:
            binding = self.resolve_identity(operation.identity)
        elif operation.mailbox:
            binding = self.resolve_mailbox(operation.mailbox)
        else:
            raise IdentityConfigError(
                "himalaya send requires an identity or mailbox binding"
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
            "himalaya get_thread/search requires identity or mailbox to resolve account"
        )

    def send(self, operation: Operation) -> ProviderReceipt:
        self._require(TransportCapability.SEND_MESSAGE)
        client = self._require_client()
        binding = self._binding_for_operation(operation)
        to = (operation.transport_to or operation.recipient or "").strip()
        if not to or "@" not in to:
            raise IdentityConfigError("himalaya send requires a recipient address")
        marker = (operation.outbound_message_id or "").strip()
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

    def identities_for_thread(self, thread_id: str) -> tuple[str, ...]:
        """Logical identities that can own ``thread_id``. Not Agent-facing."""
        tid = (thread_id or "").strip()
        if not tid:
            raise IdentityConfigError("thread_id is required")
        client = self._require_client()
        hits: list[str] = []
        to_addrs: set[str] = set()
        inspected = 0
        for ident in self.mapping.identities:
            try:
                binding = self.resolve_identity(ident.name)
            except IdentityConfigError:
                continue
            inspected += 1
            try:
                payload = _call_client(
                    "get_thread",
                    client.get_thread,
                    account=binding.runtime_label,
                    thread_id=tid,
                )
            except MailTransportError:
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
                "no identity has a complete mailbox/account binding"
            )
        alias_hits_all = [
            ident
            for ident in self.mapping.identities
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
                from aliaster.exceptions import IdentityUnusableError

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
    """Anchor the Protocol import; HimalayaTransport matches it structurally."""
    return MailTransport
