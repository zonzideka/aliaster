"""Live Gmail API client behind :class:`aliaster.gmail.GmailClient`.

Credentials are injected at the runtime boundary (OAuth token file,
``GOOGLE_APPLICATION_CREDENTIALS``, or application-default credentials).
This module never reads identities.yaml and never falls back to Fake.
Google libraries are imported lazily so the default test extra need not
install them.

First consent is an explicit ``aliaster gmail authorize`` desktop command.
This runtime never opens a browser. An explicitly configured refresh cache
persists renewals while keeping injected seed files and their proofs intact.
"""

from __future__ import annotations

import base64
import json
import os
from email.message import EmailMessage
from email.utils import parseaddr
from pathlib import Path
from collections.abc import Callable, Mapping
from typing import Any

from aliaster.slctl.config import load_dotenv

from aliaster.exceptions import GmailAdapterError, IdentityConfigError, IdentityError
from aliaster.gmail import (
    sanitize_rfc822_body,
    sanitize_rfc822_header,
)

GMAIL_SCOPES = (
    "https://www.googleapis.com/auth/gmail.send",
    "https://www.googleapis.com/auth/gmail.readonly",
)
SEARCH_MAX_RESULTS = 25
MISSING_CREDS_MESSAGE = (
    "live Gmail credentials are missing at the runtime injection "
    "boundary; set GMAIL_OAUTH_TOKEN_PATH or GOOGLE_APPLICATION_CREDENTIALS, "
    "or configure application-default credentials. "
    "Set ALIASTER_GMAIL_FAKE=1 only for tests and local doubles."
)
MISSING_LIBS_MESSAGE = (
    "live Gmail requires the Google API, auth, and OAuth libraries; "
    "install the gmail extra from the private git repository with pipx "
    "(pipx install --force 'aliaster[gmail] @ git+<repository-url>' "
    "or pipx inject aliaster 'aliaster[gmail] @ git+<repository-url>'). "
    "From a source checkout: pip install -e '.[gmail]'."
)


def _status_code(exc: BaseException) -> int | None:
    resp = getattr(exc, "resp", None)
    if resp is not None:
        status = getattr(resp, "status", None)
        if status is not None:
            try:
                return int(status)
            except (TypeError, ValueError):
                return None
    status = getattr(exc, "status_code", None)
    if status is None:
        return None
    try:
        return int(status)
    except (TypeError, ValueError):
        return None


def _execute(request: Any) -> Any:
    try:
        return request.execute()
    except (GmailAdapterError, IdentityConfigError, IdentityError):
        raise
    except Exception as exc:
        if _status_code(exc) == 404:
            raise GmailAdapterError("gmail thread not found") from None
        raise GmailAdapterError("gmail request failed") from None


def _header_map(resource: Any) -> dict[str, str]:
    headers: dict[str, str] = {}
    if not isinstance(resource, dict):
        return headers
    payload = resource.get("payload")
    if not isinstance(payload, dict):
        return headers
    raw = payload.get("headers")
    if not isinstance(raw, list):
        return headers
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip().lower()
        value = str(item.get("value") or "").strip()
        if name:
            headers[name] = value
    return headers


def flatten_gmail_message(resource: Any) -> dict[str, Any]:
    """Map a Gmail API message resource to the adapter's Fake-shaped dict.

    Drops ``payload``, ``headers``, and ``raw`` so Agent redaction never
    sees MIME structure.
    """
    if not isinstance(resource, dict):
        raise GmailAdapterError("gmail returned an invalid message")
    headers = _header_map(resource)
    return {
        "id": resource.get("id"),
        "threadId": resource.get("threadId") or resource.get("thread_id"),
        "snippet": resource.get("snippet"),
        "subject": headers.get("subject") or resource.get("subject"),
        "from": headers.get("from") or resource.get("from"),
        "to": headers.get("to") or resource.get("to"),
        "cc": headers.get("cc") or resource.get("cc"),
        "labelIds": resource.get("labelIds") or resource.get("labels") or [],
    }


def encode_rfc822_raw(
    *,
    to: str,
    subject: str | None,
    body: str | None,
    rfc_message_id: str,
    extra_headers: dict[str, str] | None = None,
) -> str:
    msg = EmailMessage()
    msg["To"] = sanitize_rfc822_header(to)
    cleaned_subject = sanitize_rfc822_header(subject)
    if cleaned_subject:
        msg["Subject"] = cleaned_subject
    mid = sanitize_rfc822_header(rfc_message_id)
    if mid and not mid.startswith("<"):
        mid = f"<{mid}>"
    if mid:
        msg["Message-ID"] = mid
    for key, value in (extra_headers or {}).items():
        cleaned = sanitize_rfc822_header(value)
        if cleaned:
            msg[key] = cleaned
    msg.set_content(sanitize_rfc822_body(body))
    return base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii").rstrip("=")


def _address_email(value: str) -> str:
    _name, addr = parseaddr(value)
    return (addr or value).strip()


SERVICE_ACCOUNT_REJECTED_MESSAGE = (
    "live Gmail expects a user OAuth token file "
    "(authorized_user with refresh_token); "
    "service-account domain-wide delegation is leftover"
)


def _reject_service_account_creds(creds: Any) -> None:
    """Fail closed if a credential object is a service account, even via ADC.

    The file-based path (:func:`_credentials_from_file`) already rejects
    ``type: service_account`` JSON. Application-default credentials can
    resolve to a service account too (for example on GCE/GKE metadata
    servers, or a service-account ADC file with no explicit env var), which
    would silently bypass that check. Inspect the resolved credential
    object itself so the "no service-account DWD" guarantee holds
    regardless of how the credential was obtained.
    """
    if getattr(creds, "service_account_email", None):
        raise IdentityConfigError(SERVICE_ACCOUNT_REJECTED_MESSAGE)


def _try_adc() -> Any:
    """Load application-default credentials. Patchable in unit tests."""
    try:
        from google.auth import default
    except ImportError:
        raise IdentityConfigError(MISSING_LIBS_MESSAGE) from None
    try:
        creds, _project = default(scopes=list(GMAIL_SCOPES))
    except Exception:
        raise IdentityConfigError(MISSING_CREDS_MESSAGE) from None
    if creds is None:
        raise IdentityConfigError(MISSING_CREDS_MESSAGE)
    _reject_service_account_creds(creds)
    return creds


def _credentials_from_bytes(seed_bytes: bytes, *, sink: Any | None = None) -> Any:
    try:
        data = json.loads(seed_bytes)
    except (ValueError, UnicodeError):
        raise IdentityConfigError("live Gmail credential file is invalid") from None
    if not isinstance(data, dict):
        raise IdentityConfigError("live Gmail credential file is invalid")
    if data.get("type") == "service_account":
        raise IdentityConfigError(SERVICE_ACCOUNT_REJECTED_MESSAGE)
    if not data.get("refresh_token"):
        raise IdentityConfigError("live Gmail credential file is invalid")
    try:
        from google.oauth2.credentials import Credentials
    except ImportError:
        raise IdentityConfigError(MISSING_LIBS_MESSAGE) from None
    credential_type = Credentials
    if sink is not None:
        from aliaster.gmail_oauth import cached_credentials_type

        data = sink.load(data)
        credential_type = cached_credentials_type(Credentials, sink)
    try:
        return credential_type.from_authorized_user_info(data, scopes=list(GMAIL_SCOPES))
    except Exception:
        raise IdentityConfigError("live Gmail credential file is invalid") from None


def _credentials_from_file(path: Path, *, refresh_cache_path: Path | None = None) -> Any:
    from aliaster.credential_files import (
        _read_secret_file_bytes,
        gmail_token_policy_env_name,
    )

    seed_bytes = _read_secret_file_bytes(
        path, env_name=gmail_token_policy_env_name("GMAIL_OAUTH_TOKEN_PATH")
    )
    sink = None
    if refresh_cache_path is not None:
        from aliaster.gmail_oauth import RefreshCache

        sink = RefreshCache(path=refresh_cache_path, seed_path=path, seed_bytes=seed_bytes)
    return _credentials_from_bytes(seed_bytes, sink=sink)


def load_live_gmail_credentials(
    *,
    workspace: Path | None,
    dotenv_path: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> Any:
    """Resolve user OAuth / ADC credentials. Fail closed. Never Fake.

    ``workspace`` is a required keyword. Pass ``None`` for main file/ADC
    semantics (no keychain dispatch).
    """
    from aliaster.gmail_oauth import REFRESH_CACHE_ENV
    from aliaster.secret_store import load_declaration, resolve_gmail_seed

    if environ is None:
        settings = load_dotenv(dotenv_path if dotenv_path is not None else Path.cwd() / ".env")
        settings.update(os.environ)
    else:
        # A template probe's snapshot is the whole credential boundary.
        # Never substitute ambient .env, process credentials, or ADC.
        settings = dict(environ)
    if workspace is not None and load_declaration(workspace).is_keychain_read:
        dotenv = (
            {}
            if environ is not None
            else load_dotenv(dotenv_path if dotenv_path is not None else Path(workspace) / ".env")
        )
        seed = resolve_gmail_seed(
            workspace=workspace,
            environ=environ,
            dotenv=dotenv,
            gmail_transport=True,
        )
        if seed is None:
            raise IdentityConfigError(MISSING_CREDS_MESSAGE)
        return _credentials_from_bytes(seed.data, sink=seed.sink)
    from aliaster.credential_files import gmail_token_path_from_mapping

    token = gmail_token_path_from_mapping(settings, gmail_transport=True)
    cache_raw = settings.get(REFRESH_CACHE_ENV, "").strip()
    if token:
        path = Path(token).expanduser()
        cache_path = Path(cache_raw).expanduser() if cache_raw else None
        return _credentials_from_file(path, refresh_cache_path=cache_path)
    if environ is not None or cache_raw:
        raise IdentityConfigError(MISSING_CREDS_MESSAGE)
    try:
        creds = _try_adc()
    except IdentityConfigError:
        raise
    except Exception:
        raise IdentityConfigError(MISSING_CREDS_MESSAGE) from None
    if creds is None:
        raise IdentityConfigError(MISSING_CREDS_MESSAGE)
    return creds


def _refresh_if_needed(creds: Any) -> None:
    if not getattr(creds, "expired", False) and getattr(creds, "token", True):
        return
    if not getattr(creds, "refresh_token", None):
        return
    try:
        from google.auth.transport.requests import Request
    except ImportError:
        raise IdentityConfigError(MISSING_LIBS_MESSAGE) from None
    try:
        creds.refresh(Request())
    except IdentityConfigError:
        raise
    except Exception:
        raise IdentityConfigError(
            "live Gmail OAuth token refresh failed; run aliaster gmail authorize again"
        ) from None


def fetch_authorized_user_profile_email(
    environ: Mapping[str, str] | None = None,
    *,
    workspace: Path | None,
    credentials_from_file: Callable[[Path], Any] | None = None,
    build_service: Callable[[Any], Any] | None = None,
) -> str | None:
    """Return ``users.getProfile`` ``emailAddress`` from the resolved Gmail seed.

    ``workspace`` is a required keyword with no default. Pass ``None`` for
    main file/ADC semantics. Does not use application-default credentials
    on a keychain workspace, does not infer a driver from an email domain,
    and does not open a browser. Fail-closed: missing seed, service
    account, invalid token, or RPC error returns ``None``.
    """
    from aliaster.credential_files import gmail_token_path_from_mapping
    from aliaster.secret_store import load_declaration, resolve_gmail_seed

    env = environ if environ is not None else os.environ
    declaration = (
        load_declaration(workspace) if workspace is not None else None
    )
    if declaration is not None and declaration.is_keychain_read:
        try:
            seed = resolve_gmail_seed(
                workspace=workspace, environ=env, dotenv={}, gmail_transport=True
            )
        except Exception:
            return None
        if seed is None:
            return None
        if credentials_from_file is None and build_service is None:
            try:
                return LiveGmailClient.from_env(
                    environ=env, workspace=workspace
                ).get_account_address()
            except Exception:
                return None
        try:
            creds = _credentials_from_bytes(seed.data)
        except Exception:
            return None
    else:
        token = gmail_token_path_from_mapping(env, gmail_transport=True)
        if not token:
            return None
        if credentials_from_file is None and build_service is None:
            try:
                return LiveGmailClient.from_env(
                    environ=env, workspace=None
                ).get_account_address()
            except Exception:
                return None
        path = Path(token).expanduser()
        if not path.is_file():
            return None
        try:
            loader = credentials_from_file or _credentials_from_file
            creds = loader(path)
        except Exception:
            return None
    if creds is None:
        return None
    try:
        _reject_service_account_creds(creds)
    except Exception:
        return None
    try:
        builder = build_service or _build_service
        service = builder(creds)
        profile = service.users().getProfile(userId="me").execute()
    except Exception:
        return None
    if not isinstance(profile, dict):
        return None
    email = str(profile.get("emailAddress") or "").strip()
    return email or None


def _build_service(creds: Any) -> Any:
    try:
        from googleapiclient.discovery import build
    except ImportError:
        raise IdentityConfigError(MISSING_LIBS_MESSAGE) from None
    _refresh_if_needed(creds)
    try:
        return build("gmail", "v1", credentials=creds, cache_discovery=False)
    except Exception:
        raise IdentityConfigError("live Gmail API client could not be constructed") from None


class LiveGmailClient:
    """Gmail API v1 client. ``account`` is accepted but unused (single ``me``)."""

    def __init__(self, *, service: Any, user_id: str = "me") -> None:
        self._service = service
        self._user_id = user_id or "me"

    @classmethod
    def from_env(
        cls,
        *,
        workspace: Path | None,
        dotenv_path: Path | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> LiveGmailClient:
        """Load live credentials. ``workspace`` is a required keyword.

        Pass ``None`` for main file/ADC semantics.
        """
        creds = load_live_gmail_credentials(
            workspace=workspace, dotenv_path=dotenv_path, environ=environ
        )
        return cls(service=_build_service(creds))

    def get_account_address(self) -> str:
        """Read the authenticated mailbox address from Gmail itself."""
        try:
            result = self._service.users().getProfile(userId=self._user_id).execute()
        except Exception:
            raise GmailAdapterError("gmail account profile request failed") from None
        address = result.get("emailAddress") if isinstance(result, dict) else None
        if (
            not isinstance(address, str)
            or address.count("@") != 1
            or any(char.isspace() or ord(char) < 33 or ord(char) == 127 for char in address)
            or not all(address.split("@"))
            or parseaddr(address)[1] != address
        ):
            raise GmailAdapterError("gmail account profile returned an invalid address")
        return address

    def send_message(
        self,
        *,
        account: str,
        to: str,
        rfc_message_id: str,
        subject: str | None = None,
        body: str | None = None,
    ) -> dict[str, Any]:
        raw = encode_rfc822_raw(
            to=to,
            subject=subject,
            body=body,
            rfc_message_id=rfc_message_id,
        )
        result = _execute(
            self._service.users().messages().send(
                userId=self._user_id,
                body={"raw": raw},
            )
        )
        if not isinstance(result, dict):
            raise GmailAdapterError("gmail send returned an invalid payload")
        return {"id": result.get("id"), "threadId": result.get("threadId")}

    def reply_message(
        self,
        *,
        account: str,
        thread_id: str,
        rfc_message_id: str,
        body: str | None = None,
    ) -> dict[str, Any]:
        tid = (thread_id or "").strip()
        if not tid:
            raise GmailAdapterError("gmail thread not found")
        resource = _execute(
            self._service.users().threads().get(
                userId=self._user_id,
                id=tid,
                format="metadata",
                metadataHeaders=["From", "To", "Subject", "Message-ID", "References"],
            )
        )
        if not isinstance(resource, dict):
            raise GmailAdapterError("gmail returned an invalid thread")
        messages = resource.get("messages")
        if not isinstance(messages, list) or not messages:
            raise GmailAdapterError("gmail thread not found")
        last = messages[-1]
        headers = _header_map(last)
        reply_to = _address_email(headers.get("from") or "")
        if not reply_to or "@" not in reply_to:
            raise GmailAdapterError("gmail reply failed")
        extra: dict[str, str] = {}
        in_reply_to = headers.get("message-id") or ""
        references = headers.get("references") or ""
        if in_reply_to:
            extra["In-Reply-To"] = in_reply_to
            extra["References"] = (
                f"{references} {in_reply_to}".strip() if references else in_reply_to
            )
        elif references:
            extra["References"] = references
        raw = encode_rfc822_raw(
            to=reply_to,
            subject=headers.get("subject"),
            body=body,
            rfc_message_id=rfc_message_id,
            extra_headers=extra,
        )
        result = _execute(
            self._service.users().messages().send(
                userId=self._user_id,
                body={"raw": raw, "threadId": tid},
            )
        )
        if not isinstance(result, dict):
            raise GmailAdapterError("gmail reply returned an invalid payload")
        return {"id": result.get("id"), "threadId": result.get("threadId") or tid}

    def get_thread(self, *, account: str, thread_id: str) -> dict[str, Any]:
        tid = (thread_id or "").strip()
        if not tid:
            raise GmailAdapterError("gmail thread not found")
        resource = _execute(
            self._service.users().threads().get(
                userId=self._user_id,
                id=tid,
                format="metadata",
                metadataHeaders=["From", "To", "Cc", "Subject"],
            )
        )
        if not isinstance(resource, dict):
            raise GmailAdapterError("gmail returned an invalid thread")
        raw_messages = resource.get("messages")
        if not isinstance(raw_messages, list) or not raw_messages:
            raise GmailAdapterError("gmail thread not found")
        messages = [flatten_gmail_message(item) for item in raw_messages]
        resolved = str(resource.get("id") or tid)
        return {"id": resolved, "threadId": resolved, "messages": messages}

    def search(self, *, account: str, query: str) -> list[dict[str, Any]]:
        listed = _execute(
            self._service.users().messages().list(
                userId=self._user_id,
                q=query or "",
                maxResults=SEARCH_MAX_RESULTS,
            )
        )
        if not isinstance(listed, dict):
            raise GmailAdapterError("gmail search returned an invalid payload")
        refs = listed.get("messages") or []
        if not refs:
            return []
        if not isinstance(refs, list):
            raise GmailAdapterError("gmail search returned an invalid payload")
        results: list[dict[str, Any]] = []
        for ref in refs:
            if not isinstance(ref, dict):
                continue
            mid = str(ref.get("id") or "").strip()
            if not mid:
                continue
            raw = _execute(
                self._service.users().messages().get(
                    userId=self._user_id,
                    id=mid,
                    format="metadata",
                    metadataHeaders=["From", "To", "Cc", "Subject", "Message-ID"],
                )
            )
            results.append(flatten_gmail_message(raw))
        return results
