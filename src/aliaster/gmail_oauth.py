"""Explicit desktop OAuth and private, separate Gmail refresh storage.

The injected authorization seed is immutable during runtime. An opt-in cache
stores renewals without changing the seed's template activation fingerprint.
Google dependencies are lazy so ordinary offline tests need no Gmail extra.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from aliaster.exceptions import IdentityConfigError

REFRESH_CACHE_ENV = "GMAIL_OAUTH_REFRESH_CACHE_PATH"
CREDENTIAL_FILE_MAX_BYTES = 1024 * 1024
_STORAGE_ERROR = "Gmail OAuth storage requires a private directory and regular 0600 files outside a project"
_REFRESH_ERROR = "live Gmail OAuth token refresh failed; run aliaster gmail authorize again"
_CREDENTIAL_READ_ERROR = "credential file must be a readable regular file no larger than 1 MiB"


def read_credential_file(path: Path, *, require_private: bool = False) -> bytes:
    """Read a bounded runtime credential file without blocking on a FIFO.

    Host-injected symlinks remain supported, but their opened target must be a
    regular file. Validate the same descriptor used for reading so replacing
    the path between a preliminary stat and open cannot bypass the check.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > CREDENTIAL_FILE_MAX_BYTES:
                raise IdentityConfigError(_CREDENTIAL_READ_ERROR)
            if require_private and stat.S_IMODE(info.st_mode) & 0o077:
                raise IdentityConfigError(_CREDENTIAL_READ_ERROR)
            data = stream.read(CREDENTIAL_FILE_MAX_BYTES + 1)
        if len(data) > CREDENTIAL_FILE_MAX_BYTES:
            raise IdentityConfigError(_CREDENTIAL_READ_ERROR)
        return data
    except (OSError, ValueError):
        raise IdentityConfigError(_CREDENTIAL_READ_ERROR) from None


def _resolve_storage_path(path: Path) -> Path:
    try:
        return path.resolve()
    except (OSError, ValueError, RuntimeError):
        raise IdentityConfigError(_STORAGE_ERROR) from None


@contextmanager
def _quiet_oauth_logs() -> Iterator[None]:
    # oauthlib DEBUG and the loopback request logger can contain credentials or
    # callback codes. This explicit, interactive CLI flow owns this short scope.
    previous = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        yield
    finally:
        logging.disable(previous)


@contextmanager
def _private_directory(path: Path) -> Iterator[int]:
    fd = None
    try:
        if os.name != "posix":
            raise IdentityConfigError("Gmail OAuth private storage currently requires macOS or Linux")
        if not path.is_absolute() or path.name in ("", ".", ".."):
            raise IdentityConfigError(_STORAGE_ERROR)
        parent = _resolve_storage_path(path.parent)
        if any((part / ".git").exists() for part in (parent, *parent.parents)):
            raise IdentityConfigError(_STORAGE_ERROR)
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise IdentityConfigError(_STORAGE_ERROR)
        yield fd
    except OSError:
        raise IdentityConfigError(_STORAGE_ERROR) from None
    finally:
        if fd is not None:
            os.close(fd)


def _check_regular(info: os.stat_result) -> None:
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise IdentityConfigError(_STORAGE_ERROR)


def _read_at(directory: int, name: str) -> bytes | None:
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None
    _check_regular(info)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        _check_regular(os.fstat(stream.fileno()))
        data = stream.read(CREDENTIAL_FILE_MAX_BYTES + 1)
    if len(data) > CREDENTIAL_FILE_MAX_BYTES:
        raise IdentityConfigError(_STORAGE_ERROR)
    return data


@contextmanager
def _locked(directory: int, name: str) -> Iterator[None]:
    import fcntl

    fd = os.open(
        f".{name}.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
        0o600, dir_fd=directory,
    )
    try:
        _check_regular(os.fstat(fd))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise IdentityConfigError("Gmail OAuth storage is busy; retry after the other operation") from None
        yield
    finally:
        os.close(fd)


def _write_at(directory: int, name: str, data: bytes, *, overwrite: bool) -> None:
    if _read_at(directory, name) is not None and not overwrite:
        raise IdentityConfigError("Gmail OAuth token already exists; use --overwrite to replace it")
    temporary = f".{name}.{secrets.token_hex(12)}.tmp"
    fd = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600, dir_fd=directory,
    )
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        else:
            # Atomic no-clobber publication, including a target created while
            # consent was pending. Never open/truncate the destination.
            os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


class RefreshCache:
    """Opt-in cache bound to exact immutable seed bytes, with stale-write checks."""

    def __init__(self, *, path: Path, seed_path: Path, seed_bytes: bytes) -> None:
        self.path = path
        self.seed_path = seed_path
        self.seed_digest = hashlib.sha256(seed_bytes).hexdigest()
        self._observed: bytes | None = None
        if _resolve_storage_path(path) == _resolve_storage_path(seed_path):
            raise IdentityConfigError("Gmail OAuth refresh cache must differ from the injected token file")

    def load(self, seed: dict[str, Any]) -> dict[str, Any]:
        with _private_directory(self.path) as directory, _locked(directory, self.path.name):
            self._observed = _read_at(directory, self.path.name)
        if self._observed is None:
            return seed
        try:
            cached = json.loads(self._observed)
            if cached.get("seed_sha256") != self.seed_digest:
                return seed
            data = cached["credentials"]
            if not isinstance(data, dict) or not data.get("refresh_token"):
                raise ValueError
            if any(data.get(key) != seed.get(key) for key in ("client_id", "client_secret")):
                raise ValueError
            return data
        except (ValueError, KeyError, AttributeError):
            raise IdentityConfigError("Gmail OAuth refresh cache is invalid") from None

    def refresh(self, credentials: Any, refresh: Any, request: Any) -> None:
        with _private_directory(self.path) as directory, _locked(directory, self.path.name):
            current = _read_at(directory, self.path.name)
            if current != self._observed:
                raise IdentityConfigError("Gmail OAuth refresh cache changed; reload the client before retrying")
            try:
                if hashlib.sha256(read_credential_file(self.seed_path)).hexdigest() != self.seed_digest:
                    raise IdentityConfigError("Gmail OAuth authorization seed changed; reload the client")
                refresh(request)
                data = _json_bytes({
                    "seed_sha256": self.seed_digest,
                    "credentials": json.loads(credentials.to_json()),
                })
            except IdentityConfigError:
                raise
            except Exception:
                raise IdentityConfigError(_REFRESH_ERROR) from None
            _write_at(directory, self.path.name, data, overwrite=current is not None)
            self._observed = data


def _load_desktop_client_config(client_secrets_path: Path) -> dict[str, Any]:
    try:
        config = json.loads(read_credential_file(client_secrets_path))
        installed = config.get("installed")
        if not isinstance(installed, dict) or "web" in config:
            raise ValueError
        if not all(isinstance(installed.get(key), str) and installed[key] for key in ("client_id", "client_secret")):
            raise ValueError
        if installed.get("auth_uri") not in (
            "https://accounts.google.com/o/oauth2/auth",
            "https://accounts.google.com/o/oauth2/v2/auth",
        ) or installed.get("token_uri") != "https://oauth2.googleapis.com/token":
            raise ValueError
    except (OSError, ValueError, AttributeError):
        raise IdentityConfigError("Gmail OAuth requires a valid Google Desktop app client JSON") from None
    return config


def _run_desktop_consent(config: dict[str, Any], *, timeout_seconds: int) -> dict[str, Any]:
    from aliaster.gmail_live import GMAIL_SCOPES, MISSING_LIBS_MESSAGE

    try:
        from google_auth_oauthlib.flow import InstalledAppFlow
    except ImportError:
        raise IdentityConfigError(MISSING_LIBS_MESSAGE) from None
    try:
        with _quiet_oauth_logs():
            flow = InstalledAppFlow.from_client_config(
                config, scopes=list(GMAIL_SCOPES), autogenerate_code_verifier=True,
            )
            credentials = flow.run_local_server(
                host="127.0.0.1", bind_addr="127.0.0.1", port=0,
                open_browser=True, authorization_prompt_message=None,
                success_message="Authorization response received. Return to the terminal.",
                timeout_seconds=timeout_seconds, access_type="offline", prompt="consent",
            )
        granted = getattr(credentials, "granted_scopes", None)
        if not credentials.refresh_token or not credentials.has_scopes(GMAIL_SCOPES):
            raise ValueError
        if granted is not None and not set(GMAIL_SCOPES).issubset(granted):
            raise ValueError
        data = json.loads(credentials.to_json())
        data["type"] = "authorized_user"
    except Exception:
        raise IdentityConfigError("Gmail OAuth authorization did not complete with the required scopes and offline access") from None
    return data


def authorize_gmail(
    *, client_secrets_path: Path, token_path: Path | None = None,
    overwrite: bool = False, timeout_seconds: int = 180,
    workspace: Path | None = None,
) -> None:
    """Run Google desktop loopback consent only when explicitly invoked."""
    if not 1 <= timeout_seconds <= 600:
        raise IdentityConfigError("Gmail OAuth timeout must be between 1 and 600 seconds")
    config = _load_desktop_client_config(client_secrets_path)
    if workspace is None:
        if token_path is None:
            raise IdentityConfigError("Gmail OAuth token path is required without --workspace")
        _maybe_hint_keychain_cwd()
        _authorize_gmail_file(
            config=config,
            client_secrets_path=client_secrets_path,
            token_path=token_path,
            overwrite=overwrite,
            timeout_seconds=timeout_seconds,
        )
        return
    from aliaster.secret_store import (
        TOKEN_EXISTS,
        TOKEN_WITH_WORKSPACE_KEYCHAIN,
        UNDECLARED_WRITE,
        MIGRATION_PENDING,
        SecretStoreError,
        keychain_has_gmail_seed,
        load_declaration,
        write_authorized_user_to_keychain,
    )
    from aliaster.credential_files import (
        _merge_registration_paths,
        _same_path,
        stored_credential_files_from_workspace,
    )

    declaration = load_declaration(workspace)
    if declaration.pending is not None:
        raise SecretStoreError(MIGRATION_PENDING)
    if declaration.is_undeclared:
        raise SecretStoreError(UNDECLARED_WRITE)
    if declaration.is_keychain_read:
        if token_path is not None:
            raise SecretStoreError(TOKEN_WITH_WORKSPACE_KEYCHAIN)
        if keychain_has_gmail_seed(workspace) and not overwrite:
            raise IdentityConfigError(TOKEN_EXISTS)
        data = _run_desktop_consent(config, timeout_seconds=timeout_seconds)
        write_authorized_user_to_keychain(workspace, _json_bytes(data), overwrite=True)
        return
    recorded = _merge_registration_paths(
        workspace, stored_credential_files_from_workspace(workspace)
    )
    raw = str(recorded.get("GMAIL_OAUTH_TOKEN_PATH") or "").strip()
    if not raw:
        raise SecretStoreError(
            "SECRET_BACKEND_UNRECORDED_SOURCE: recorded credential paths are required"
        )
    target = Path(raw).expanduser()
    if token_path is not None and not _same_path(token_path.expanduser(), target):
        raise SecretStoreError(
            "SECRET_BACKEND_CONFLICTING_SOURCE: conflicting credential sources: GMAIL_OAUTH_TOKEN_PATH"
        )
    _authorize_gmail_file(
        config=config,
        client_secrets_path=client_secrets_path,
        token_path=target,
        overwrite=overwrite,
        timeout_seconds=timeout_seconds,
    )


def _maybe_hint_keychain_cwd() -> None:
    from aliaster.secret_store import AUTHORIZE_HINT_KEYCHAIN, load_declaration

    try:
        if load_declaration(Path.cwd()).is_keychain_read:
            print(AUTHORIZE_HINT_KEYCHAIN, file=__import__("sys").stderr)
    except Exception:
        return


def _authorize_gmail_file(
    *,
    config: dict[str, Any],
    client_secrets_path: Path,
    token_path: Path,
    overwrite: bool,
    timeout_seconds: int,
) -> None:
    if _resolve_storage_path(token_path.expanduser()) == _resolve_storage_path(client_secrets_path.expanduser()):
        raise IdentityConfigError("Gmail OAuth client and token paths must be different")
    with _private_directory(token_path) as directory, _locked(directory, token_path.name):
        if _read_at(directory, token_path.name) is not None and not overwrite:
            raise IdentityConfigError("Gmail OAuth token already exists; use --overwrite to replace it")
        data = _run_desktop_consent(config, timeout_seconds=timeout_seconds)
        _write_at(directory, token_path.name, _json_bytes(data), overwrite=overwrite)


def cached_credentials_type(base: type, cache: Any) -> type:
    class CachedCredentials(base):
        def refresh(self, request: Any) -> None:
            cache.refresh(self, super().refresh, request)

    return CachedCredentials
