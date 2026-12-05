"""Optional Microsoft Graph MailTransport driver (httpx).

Like the Himalaya and IMAP+SMTP drivers, this is not the product and not the
default transport. It implements the ``MailTransport`` Protocol against
Microsoft Graph v1.0 mail endpoints and claims the full transport profile:

* ``READ_MESSAGES`` / ``SEARCH_MESSAGES`` — Graph ``/messages`` list + ``$search``.
* ``SEND_MESSAGE`` / ``SET_MESSAGE_ID`` — create a draft with a deterministic
  ``internetMessageId`` (the outbox marker), then send it. A new send is a new
  conversation whose thread ref is Graph's ``conversationId``.
* ``REPLY_THREAD`` / ``NATIVE_THREAD_REF`` — find the latest *sent* message in
  the conversation (``isDraft eq false``), ``createReply``, PATCH the draft
  (body + deterministic ``internetMessageId``), then send. The thread ref
  stays the Graph ``conversationId``. A leftover unsent draft is not the
  createReply source.
* ``RECONCILE_MESSAGE_ID`` — ``$filter=internetMessageId eq '...' and isDraft eq false``.
  Unsent drafts that still carry the Message-ID marker are not treated as sent.
* ``ATTACHMENTS``.

Auth is a caller-provided bearer token injected at the runtime boundary
(``ALIASTER_GRAPH_TOKEN``); OAuth acquisition (device / client-credentials
flow) is leftover, mirroring the Gmail token posture. Tokens never appear in
YAML, logs, or error messages. ``FakeGraphClient`` is the fast conformance
double; ``LiveGraphClient`` is exercised against mocked Graph HTTP (respx).
"""

from __future__ import annotations

import math
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

import httpx

from aliaster.slctl.config import load_dotenv
from aliaster.slctl.exceptions import APIError, NetworkError, NotFoundError, SlctlError

from aliaster.exceptions import (
    GmailAdapterError,
    IdentityConfigError,
    IdentityUnusableError,
    MailTransportError,
)
from aliaster.gmail import (
    GmailBinding,
    GmailMessageRef,
    GmailThreadView,
    _assert_agent_clean,
    _first,
    _normalize_message,
    _normalize_thread,
    normalize_gmail_receipt,
    parse_account_runtime_map,
)
from aliaster.identities import IdentityMap, Mailbox, resolve_identity
from aliaster.lifecycle import STATE_ACTIVE
from aliaster.outbox import Operation
from aliaster.policy import normalize_email
from aliaster.transport import (
    DRIVER_GRAPH,
    GRAPH_AVAILABLE,
    GRAPH_PROFILE,
    MailTransport,
    ProviderReceipt,
    TransportCapability,
    _BaseMailTransport,
    require_transport_capabilities,
)

FAKE_ENV = "ALIASTER_GRAPH_FAKE"
TOKEN_ENV = "ALIASTER_GRAPH_TOKEN"
BASE_URL_ENV = "ALIASTER_GRAPH_BASE_URL"
ACCOUNT_MAP_ENV = "ALIASTER_GRAPH_ACCOUNT_MAP"
TIMEOUT_ENV = "ALIASTER_GRAPH_TIMEOUT"
DEFAULT_BASE_URL = "https://graph.microsoft.com/v1.0"
DEFAULT_TIMEOUT_SEC = 30.0
# Graph InefficientFilter: $orderby fields must appear first in $filter.
# A date floor lets receivedDateTime lead the filter so conversationId
# queries may still sort by receivedDateTime.
GRAPH_DATETIME_FLOOR = "1970-01-01T00:00:00Z"


def _flag_enabled(raw: str | None) -> bool:
    return (raw or "").strip().lower() in {"1", "true", "yes", "on"}


def _load_dotenv(dotenv_path: Path | None) -> dict[str, str]:
    return load_dotenv(dotenv_path if dotenv_path is not None else Path.cwd() / ".env")


def _env_lookup(name: str, dotenv: dict[str, str]) -> str:
    if name in os.environ:
        return os.environ[name]
    return dotenv.get(name, "")


def graph_fake_requested(*, dotenv_path: Path | None = None) -> bool:
    """True only when ``ALIASTER_GRAPH_FAKE`` is explicitly enabled."""
    dotenv = _load_dotenv(dotenv_path)
    return _flag_enabled(_env_lookup(FAKE_ENV, dotenv))


def load_graph_account_map_from_env(*, dotenv_path: Path | None = None) -> dict[str, str]:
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


def _bracket(message_id: str) -> str:
    text = (message_id or "").strip()
    if not text:
        return text
    if text.startswith("<") and text.endswith(">"):
        return text
    return f"<{text}>"


def _conversation_messages_params(
    thread_id: str,
    *,
    newest_first: bool,
    top: int | None = None,
    exclude_drafts: bool = False,
) -> dict[str, str]:
    """List-messages params that satisfy Graph filter+orderby (InefficientFilter).

    ``receivedDateTime`` leads ``$filter`` so ``$orderby`` is legal. Reply
    source selection also adds ``isDraft eq false`` after that so a leftover
    unsent draft is not the ``$top=1`` createReply target.
    """
    clauses = [f"receivedDateTime ge {GRAPH_DATETIME_FLOOR}"]
    if exclude_drafts:
        clauses.append("isDraft eq false")
    clauses.append(f"conversationId eq '{thread_id}'")
    params: dict[str, str] = {
        "$filter": " and ".join(clauses),
        "$orderby": (
            "receivedDateTime desc" if newest_first else "receivedDateTime asc"
        ),
    }
    if top is not None:
        params["$top"] = str(top)
    return params


class GraphClient(Protocol):
    """Low-level Graph mail operations. Fakes implement this; live is injected."""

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

    def find_by_rfc_message_id(
        self, *, account: str, rfc_message_id: str
    ) -> dict[str, Any] | None: ...


@dataclass
class FakeGraphClient:
    """In-memory Graph double. Never touches the network.

    A new send is a new conversation whose thread ref is the assigned
    ``conversationId``. Reply appends to that conversation (native thread
    stay-in-conversation behavior).
    """

    _seq: int = 0
    messages: dict[str, dict[str, Any]] = field(default_factory=dict)
    threads: dict[str, list[str]] = field(default_factory=dict)
    by_rfc: dict[str, str] = field(default_factory=dict)

    def capabilities(self) -> frozenset[TransportCapability]:
        return GRAPH_AVAILABLE

    def _next_ids(self, thread_id: str | None = None) -> tuple[str, str]:
        self._seq += 1
        message_id = f"gmsg-{self._seq}"
        resolved_thread = thread_id or f"gconv-{self._seq}"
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
        is_draft: bool = False,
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
            "is_draft": bool(is_draft),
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
        record = self._store(
            account=account,
            to=to,
            rfc_message_id=rfc_message_id,
            thread_id=thread_id,
            message_id=message_id,
            subject=subject,
            body=body,
        )
        # Receipt keys the outbox on the deterministic Message-ID marker and
        # the native conversation ref.
        record["id"] = rfc_message_id or message_id
        return record

    def reply_message(
        self,
        *,
        account: str,
        thread_id: str,
        rfc_message_id: str,
        body: str | None = None,
    ) -> dict[str, Any]:
        tid = (thread_id or "").strip()
        ids = self.threads.get(tid)
        if not ids:
            raise MailTransportError("mail transport thread not found")
        messages = [self.messages[message_id] for message_id in ids]
        if not any(item.get("account") == account for item in messages):
            raise MailTransportError("mail transport thread not found")
        replyable = [item for item in messages if not item.get("is_draft")]
        if not replyable:
            raise MailTransportError(
                "mail transport thread has no sent message to reply to"
            )
        last = replyable[-1]
        message_id, resolved_thread = self._next_ids(tid)
        record = self._store(
            account=account,
            to=last.get("from") or last.get("to"),
            rfc_message_id=rfc_message_id,
            thread_id=resolved_thread,
            message_id=message_id,
            subject=last.get("subject"),
            body=body,
        )
        record["id"] = rfc_message_id or message_id
        return record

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
            labels=labels if labels is not None else ("Inbox",),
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
        if record.get("is_draft"):
            return None
        return dict(record)

    def seed_draft(
        self,
        *,
        account: str,
        rfc_message_id: str,
        thread_id: str | None = None,
        to: str | None = None,
        body: str | None = None,
        subject: str | None = None,
    ) -> dict[str, Any]:
        """Store an unsent draft keyed by Message-ID. Not a sent receipt."""
        message_id, resolved_thread = self._next_ids(thread_id)
        return self._store(
            account=account,
            to=to,
            rfc_message_id=rfc_message_id,
            thread_id=resolved_thread,
            message_id=message_id,
            subject=subject,
            body=body,
            is_draft=True,
        )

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


def _flatten_graph_message(item: Any) -> dict[str, Any]:
    """Map a Graph message resource to a Fake-shaped dict (Agent-safe fields)."""
    if not isinstance(item, dict):
        raise MailTransportError("mail transport returned an invalid message")
    sender = None
    from_obj = item.get("from") or item.get("sender")
    if isinstance(from_obj, dict):
        addr = (from_obj.get("emailAddress") or {})
        if isinstance(addr, dict):
            sender = addr.get("address")
    to_addr = None
    recipients = item.get("toRecipients")
    if isinstance(recipients, list) and recipients:
        first = recipients[0]
        if isinstance(first, dict):
            addr = first.get("emailAddress") or {}
            if isinstance(addr, dict):
                to_addr = addr.get("address")
    return {
        "id": item.get("internetMessageId") or item.get("id"),
        "threadId": item.get("conversationId"),
        "subject": item.get("subject"),
        "from": sender,
        "to": to_addr,
        "snippet": item.get("bodyPreview"),
        "labelIds": [],
    }


def _graph_error(response: httpx.Response) -> SlctlError:
    if response.status_code == 401:
        return APIError(401, "invalid or missing Graph token")
    if response.status_code == 404:
        return NotFoundError("Graph resource not found")
    return APIError(response.status_code, f"HTTP {response.status_code}")


class LiveGraphClient:
    """Microsoft Graph v1.0 mail client (httpx, bearer token).

    Send creates a draft with a deterministic ``internetMessageId`` and sends
    it (a new conversation). Reply finds the latest message in the
    conversation, ``createReply``s a draft, PATCHes body + ``internetMessageId``,
    then sends. Read/search/reconcile map Graph JSON to the Fake-shaped dicts
    the transport normalizes. Not the product; token acquisition is out of
    scope. Errors never leak Graph payloads.
    """

    def __init__(
        self,
        *,
        token: str,
        base_url: str = DEFAULT_BASE_URL,
        transport: httpx.BaseTransport | None = None,
        timeout: float = DEFAULT_TIMEOUT_SEC,
    ) -> None:
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> LiveGraphClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def capabilities(self) -> frozenset[TransportCapability]:
        return GRAPH_AVAILABLE

    @classmethod
    def from_env(
        cls,
        *,
        dotenv_path: Path | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> LiveGraphClient:
        # An explicit snapshot is the complete injection boundary; never use
        # a different process token while doctor fingerprints this snapshot.
        if environ is None:
            dotenv = _load_dotenv(dotenv_path)
            lookup = lambda name: _env_lookup(name, dotenv)
        else:
            lookup = lambda name: str(environ.get(name) or "")
        token = lookup(TOKEN_ENV).strip()
        if not token:
            raise IdentityConfigError(
                "Microsoft Graph transport is missing a bearer token at the "
                f"runtime injection boundary; set {TOKEN_ENV} (OAuth acquisition "
                "is out of scope)"
            )
        base_url = lookup(BASE_URL_ENV).strip() or DEFAULT_BASE_URL
        try:
            parsed_url = urlsplit(base_url)
            valid_url = (
                parsed_url.hostname is not None
                and parsed_url.username is None
                and parsed_url.password is None
                and not parsed_url.query
                and not parsed_url.fragment
                and (
                    parsed_url.scheme == "https"
                    or (
                        parsed_url.scheme == "http"
                        and parsed_url.hostname in {"127.0.0.1", "localhost", "::1"}
                    )
                )
            )
        except ValueError:
            valid_url = False
        if not valid_url:
            raise IdentityConfigError(
                f"{BASE_URL_ENV} must be https:// (loopback http allowed for mocks)"
            )
        raw_timeout = lookup(TIMEOUT_ENV).strip()
        timeout = DEFAULT_TIMEOUT_SEC
        if raw_timeout:
            try:
                timeout = float(raw_timeout)
            except ValueError as exc:
                raise IdentityConfigError(
                    f"{TIMEOUT_ENV} must be a positive number of seconds"
                ) from exc
            if not math.isfinite(timeout) or timeout <= 0:
                raise IdentityConfigError(
                    f"{TIMEOUT_ENV} must be a positive number of seconds"
                )
        return cls(token=token, base_url=base_url, timeout=timeout)

    @staticmethod
    def _account_path(account: str) -> str:
        label = (account or "").strip()
        if not label:
            raise IdentityConfigError("Microsoft Graph account selector is required")
        return "/me" if label == "me" else f"/users/{quote(label, safe='')}"

    def get_account_address(self, *, account: str) -> str:
        """Read the bound user's mail address and verify mailbox read access.

        ``mail`` is server evidence; a UPN or the requested selector is not a
        substitute. The minimal messages read checks the same account that
        actual operations use, without reading bodies or changing read state.
        """
        path = self._account_path(account)
        profile = self._request("GET", path, params={"$select": "mail"})
        raw_address = profile.get("mail") if isinstance(profile, dict) else None
        address = normalize_email(raw_address) if isinstance(raw_address, str) else None
        if address is None:
            raise MailTransportError("Microsoft Graph account address was not verified")
        messages = self._request(
            "GET", f"{path}/messages", params={"$top": 1, "$select": "id"}
        )
        if not isinstance(messages, dict) or not isinstance(messages.get("value"), list):
            raise MailTransportError("Microsoft Graph mailbox access was not verified")
        return address

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = self._client.request(method, path, **kwargs)
        except httpx.HTTPError:
            raise NetworkError("network error talking to Microsoft Graph") from None
        if response.status_code >= 400:
            raise _graph_error(response)
        if response.status_code == 204 or not response.content:
            return {}
        try:
            return response.json()
        except ValueError:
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
        marker = _bracket(rfc_message_id)
        if not marker:
            raise IdentityConfigError("a deterministic Message-ID is required to send")
        draft = self._request(
            "POST",
            f"{self._account_path(account)}/messages",
            json={
                "subject": subject or "",
                "body": {"contentType": "Text", "content": body or ""},
                "toRecipients": [{"emailAddress": {"address": to}}],
                "internetMessageId": marker,
            },
        )
        if not isinstance(draft, dict) or not draft.get("id"):
            raise MailTransportError("mail transport send did not return a draft id")
        draft_id = str(draft["id"])
        self._request("POST", f"{self._account_path(account)}/messages/{draft_id}/send")
        conversation = draft.get("conversationId")
        internet_id = draft.get("internetMessageId") or marker
        if not conversation:
            raise MailTransportError("mail transport send did not return a conversation id")
        return {
            "id": internet_id,
            "threadId": conversation,
            "to": to,
            "subject": subject,
        }

    def reply_message(
        self,
        *,
        account: str,
        thread_id: str,
        rfc_message_id: str,
        body: str | None = None,
    ) -> dict[str, Any]:
        marker = _bracket(rfc_message_id)
        if not marker:
            raise IdentityConfigError("a deterministic Message-ID is required to send")
        tid = (thread_id or "").strip()
        if not tid:
            raise IdentityConfigError("thread_id is required")
        latest = self._latest_conversation_message(account, tid)
        if latest.get("isDraft") is True:
            raise MailTransportError(
                "mail transport thread has no sent message to reply to"
            )
        graph_id = str(latest.get("id") or "").strip()
        if not graph_id:
            raise MailTransportError("mail transport thread not found")
        draft = self._request(
            "POST",
            f"{self._account_path(account)}/messages/{graph_id}/createReply",
            json={},
        )
        if not isinstance(draft, dict) or not draft.get("id"):
            raise MailTransportError("mail transport reply did not return a draft id")
        draft_id = str(draft["id"])
        patched = self._request(
            "PATCH",
            f"{self._account_path(account)}/messages/{draft_id}",
            json={
                "body": {"contentType": "Text", "content": body or ""},
                "internetMessageId": marker,
            },
        )
        try:
            self._request("POST", f"{self._account_path(account)}/messages/{draft_id}/send")
        except (MailTransportError, IdentityConfigError, SlctlError):
            # Draft keeps the Message-ID marker; reconcile must not treat it
            # as sent. Leave the unsent draft in place and fail closed.
            raise
        conversation = None
        internet_id = marker
        if isinstance(patched, dict):
            conversation = patched.get("conversationId") or conversation
            internet_id = patched.get("internetMessageId") or internet_id
        if not conversation:
            conversation = draft.get("conversationId") or tid
        if not conversation:
            raise MailTransportError("mail transport reply did not return a conversation id")
        return {
            "id": internet_id,
            "threadId": conversation,
        }

    def _latest_conversation_message(self, account: str, thread_id: str) -> dict[str, Any]:
        """Return the newest sent Graph message resource in ``thread_id``.

        Uses the native Graph ``id`` (needed by createReply), not the
        flattened Agent-shaped dict. The list query puts ``receivedDateTime``
        first in ``$filter`` so ``$orderby`` does not trip InefficientFilter,
        then ``isDraft eq false`` so a leftover unsent draft is not the
        createReply source.
        """
        payload = self._request(
            "GET",
            f"{self._account_path(account)}/messages",
            params=_conversation_messages_params(
                thread_id, newest_first=True, top=1, exclude_drafts=True
            ),
        )
        if not isinstance(payload, dict):
            raise MailTransportError("mail transport returned an invalid payload")
        value = payload.get("value")
        if not isinstance(value, list):
            raise MailTransportError("mail transport thread not found")
        for item in value:
            if not isinstance(item, dict):
                continue
            if item.get("isDraft") is True:
                continue
            return item
        raise MailTransportError(
            "mail transport thread has no sent message to reply to"
        )

    def _list_raw(self, account: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        payload = self._request("GET", f"{self._account_path(account)}/messages", params=params)
        if not isinstance(payload, dict):
            raise MailTransportError("mail transport returned an invalid payload")
        value = payload.get("value")
        if not isinstance(value, list):
            return []
        return [item for item in value if isinstance(item, dict)]

    def _list(self, account: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            _flatten_graph_message(item) for item in self._list_raw(account, params)
        ]

    def get_thread(self, *, account: str, thread_id: str) -> dict[str, Any]:
        tid = (thread_id or "").strip()
        if not tid:
            raise IdentityConfigError("thread_id is required")
        messages = self._list(
            account,
            _conversation_messages_params(tid, newest_first=False),
        )
        if not messages:
            raise MailTransportError("mail transport thread not found")
        for item in messages:
            item["threadId"] = tid
        return {"id": tid, "threadId": tid, "messages": messages}

    def search(self, *, account: str, query: str) -> list[dict[str, Any]]:
        rfc = _rfc_from_query(query)
        if rfc:
            found = self.find_by_rfc_message_id(account=account, rfc_message_id=rfc)
            return [found] if found else []
        text = (query or "").strip()
        return self._list(account, {"$search": f'"{text}"'} if text else {})

    def find_by_rfc_message_id(
        self, *, account: str, rfc_message_id: str
    ) -> dict[str, Any] | None:
        marker = _bracket(rfc_message_id)
        if not marker:
            return None
        items = self._list_raw(
            account,
            {
                "$filter": (
                    f"internetMessageId eq '{marker}' and isDraft eq false"
                )
            },
        )
        for item in items:
            if item.get("isDraft") is True:
                continue
            return _flatten_graph_message(item)
        return None


def _call_client(action: str, fn: Any, **kwargs: Any) -> Any:
    try:
        return fn(**kwargs)
    except (IdentityConfigError, MailTransportError):
        raise
    except SlctlError:
        raise MailTransportError(f"mail transport {action} failed") from None
    except Exception:
        raise MailTransportError(f"mail transport {action} failed") from None


class GraphTransport(_BaseMailTransport):
    """Optional Microsoft Graph MailTransport driver. Honest capabilities.

    Unconfigured (no client) reports empty ``capabilities()`` and fails
    closed. A configured client advertises :data:`GRAPH_AVAILABLE`, which
    equals :data:`GRAPH_PROFILE` (READ / SEARCH / SEND / REPLY_THREAD /
    SET_MESSAGE_ID / RECONCILE_MESSAGE_ID / NATIVE_THREAD_REF / ATTACHMENTS).
    """

    driver = DRIVER_GRAPH
    PROFILE = GRAPH_PROFILE

    def __init__(
        self,
        mapping: IdentityMap | None = None,
        *,
        client: GraphClient | None = None,
        account_runtime_map: dict[str, str] | None = None,
    ) -> None:
        self._mapping = mapping
        self._client = client
        env_map = load_graph_account_map_from_env()
        env_map.update(account_runtime_map or {})
        self._account_map = env_map

    @classmethod
    def from_env(
        cls,
        mapping: IdentityMap | None = None,
        *,
        dotenv_path: Path | None = None,
    ) -> GraphTransport:
        if graph_fake_requested(dotenv_path=dotenv_path):
            return cls(mapping, client=FakeGraphClient())
        try:
            client = LiveGraphClient.from_env(dotenv_path=dotenv_path)
        except IdentityConfigError:
            return cls(mapping)
        return cls(mapping, client=client)

    @property
    def mapping(self) -> IdentityMap:
        if self._mapping is None:
            raise IdentityConfigError("graph transport is missing identity mapping")
        return self._mapping

    def capabilities(self, binding: Any | None = None) -> frozenset[TransportCapability]:
        if self._client is None:
            return frozenset()
        reporter = getattr(self._client, "capabilities", None)
        if callable(reporter):
            return reporter()
        return GRAPH_AVAILABLE

    def _require(self, *needed: TransportCapability, binding: Any | None = None) -> None:
        require_transport_capabilities(self, needed, binding=binding)

    def _require_client(self) -> GraphClient:
        if self._client is None:
            raise IdentityConfigError(
                "graph MailTransport is not configured; inject a client or set "
                f"{FAKE_ENV}=1 / {TOKEN_ENV}"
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
            raise IdentityConfigError("mailbox is required for graph binding")
        box: Mailbox = self.mapping.mailbox(name)
        provider = (box.provider or "").strip().lower()
        if provider != DRIVER_GRAPH:
            raise IdentityConfigError(
                f"mailboxes.{name}.provider {box.provider!r} is not supported "
                "by the Microsoft Graph adapter"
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
                f"graph runtime mapping for account {account!r} is empty"
            )
        return GmailBinding(
            identity=identity,
            mailbox=name,
            account=account,
            runtime_label=runtime,
            provider=DRIVER_GRAPH,
        )

    def _binding_for_operation(self, operation: Operation) -> GmailBinding:
        if operation.identity:
            binding = self.resolve_identity(operation.identity)
        elif operation.mailbox:
            binding = self.resolve_mailbox(operation.mailbox)
        else:
            raise IdentityConfigError(
                "graph send requires an identity or mailbox binding"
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
            "graph get_thread/search requires identity or mailbox to resolve account"
        )

    def send(self, operation: Operation) -> ProviderReceipt:
        self._require(
            TransportCapability.SEND_MESSAGE, TransportCapability.SET_MESSAGE_ID
        )
        client = self._require_client()
        binding = self._binding_for_operation(operation)
        to = (operation.transport_to or operation.recipient or "").strip()
        if not to or "@" not in to:
            raise IdentityConfigError("graph send requires a recipient address")
        marker = (operation.outbound_message_id or "").strip()
        if not marker:
            raise IdentityConfigError("graph send requires a Message-ID marker")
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

    def reply(self, operation: Operation) -> ProviderReceipt:
        self._require(
            TransportCapability.REPLY_THREAD,
            TransportCapability.NATIVE_THREAD_REF,
            TransportCapability.SET_MESSAGE_ID,
        )
        client = self._require_client()
        binding = self._binding_for_operation(operation)
        thread_id = (operation.source_thread_id or "").strip()
        if not thread_id:
            raise IdentityConfigError("graph reply requires source_thread_id")
        marker = (operation.outbound_message_id or "").strip()
        if not marker:
            raise IdentityConfigError("graph reply requires a Message-ID marker")
        payload = _call_client(
            "reply",
            client.reply_message,
            account=binding.runtime_label,
            thread_id=thread_id,
            rfc_message_id=marker,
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
        """Logical identities that can own ``thread_id``. Not Agent-facing.

        Matches the thread's Graph account to Identity mailboxes, then
        narrows by alias when a message ``to`` equals an identity alias.
        Never returns reverse aliases, tokens, or raw provider payloads.
        """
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
        client = self._require_client()
        finder = getattr(client, "find_by_rfc_message_id", None)
        if not callable(finder):
            return None
        for name in list(self.mapping.mailboxes):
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
    """Anchor the Protocol import; GraphTransport matches it structurally."""
    return MailTransport
