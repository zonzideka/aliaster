"""Workspace-scoped SecretStore v1.

Backend choice has one source of truth: ``W/.aliaster-secrets.json``.
An absent declaration is undeclared: read paths stay identical to main.
Only ``simplelogin-api-key`` and ``gmail-oauth-token`` (plus the derived
Gmail refresh cache) are keychain-managed. Messages never include secret
values or filesystem paths. This module does not read or write
template state or the case store.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

from aliaster.exceptions import IdentityConfigError

DECLARATION_FILENAME = ".aliaster-secrets.json"
LOCK_FILENAME = ".aliaster-secrets.lock"
DECLARATION_VERSION = 1
BACKEND_FILE = "file"
BACKEND_KEYCHAIN = "keychain"
ALLOWED_BACKENDS = frozenset({BACKEND_FILE, BACKEND_KEYCHAIN})
KEYRING_SERVICE = "aliaster"
CREDENTIAL_FILE_MAX_BYTES = 1024 * 1024
LOCK_TIMEOUT_SECONDS = 30.0

SECRET_SIMPLELOGIN_API_KEY = "simplelogin-api-key"
SECRET_GMAIL_OAUTH_TOKEN = "gmail-oauth-token"
SECRET_GMAIL_REFRESH_CACHE = "gmail-oauth-refresh-cache"
MANAGED_SECRETS: tuple[str, ...] = (
    SECRET_GMAIL_OAUTH_TOKEN,
    SECRET_SIMPLELOGIN_API_KEY,
)
KNOWN_SET_NAMES: frozenset[str] = frozenset(MANAGED_SECRETS)

ENV_SIMPLELOGIN = "SIMPLELOGIN_API_KEY"
ENV_SIMPLELOGIN_FILE = "SIMPLELOGIN_API_KEY_FILE"
ENV_GMAIL_TOKEN = "GMAIL_OAUTH_TOKEN_PATH"
ENV_GMAIL_CACHE = "GMAIL_OAUTH_REFRESH_CACHE_PATH"
ENV_GAC = "GOOGLE_APPLICATION_CREDENTIALS"

PR64_KEYCHAIN_POINTER_ENV: frozenset[str] = frozenset(
    {
        "SIMPLELOGIN_API_KEY_KEYCHAIN",
        "ADDY_API_KEY_KEYCHAIN",
        "CLOUDFLARE_API_TOKEN_KEYCHAIN",
        "GMAIL_OAUTH_TOKEN_KEYCHAIN",
        "GMAIL_CLIENT_SECRETS_KEYCHAIN",
        "ALIASTER_GRAPH_TOKEN_KEYCHAIN",
        "ALIASTER_IMAP_SMTP_PASSWORD_KEYCHAIN",
        "ALIASTER_HIMALAYA_CONFIG_KEYCHAIN",
    }
)
PR64_WORKSPACE_RELATIVE = Path(".aliaster") / "secret-store.json"

_ALLOWED_KEYRING_TYPES = frozenset(
    {
        "keyring.backends.macOS.Keyring",
        "keyring.backends.SecretService.Keyring",
    }
)

_STORAGE_ERROR = "secret store requires a private directory and regular 0600 files"
KEYCHAIN_OPERATION_FAILED = "system keychain operation failed"
KEYCHAIN_UNAVAILABLE = (
    "SECRET_BACKEND_KEYCHAIN_UNAVAILABLE: system keychain is unavailable"
)
KEYCHAIN_EXTRA_MISSING = (
    "SECRET_BACKEND_KEYCHAIN_UNAVAILABLE: the keyring extra is not installed"
)
KEYCHAIN_REJECTED_BACKEND = (
    "SECRET_BACKEND_KEYCHAIN_UNAVAILABLE: keyring backend is not a usable "
    "system keychain (macOS Keychain or Linux Secret Service)"
)
DECLARATION_INVALID = (
    "SECRET_BACKEND_DECLARATION_INVALID: secret backend declaration is invalid"
)
UNDECLARED_WRITE = (
    "SECRET_BACKEND_UNDECLARED_WRITE: run aliaster secrets migrate or "
    "secrets init --backend file first"
)
ALREADY_DECLARED = "SECRET_BACKEND_ALREADY_DECLARED: secret backend is already declared"
USE_MIGRATE = (
    "SECRET_BACKEND_USE_MIGRATE: existing credential sources require "
    "aliaster secrets migrate"
)
CONFLICTING_SOURCE_PREFIX = "SECRET_BACKEND_CONFLICTING_SOURCE: conflicting credential sources"
MIGRATION_PENDING = (
    "SECRET_BACKEND_MIGRATION_PENDING: migration is pending; "
    "rerun aliaster secrets migrate or pass --abort"
)
WORKSPACE_REQUIRED = "SECRET_BACKEND_WORKSPACE_REQUIRED: --workspace is required"
PR64_ARTIFACT = (
    "SECRET_BACKEND_PR64_ARTIFACT: leftover PR64 secret-store artifact; "
    "remove it before continuing"
)
AMBIGUOUS_WORKSPACE = (
    "SECRET_BACKEND_AMBIGUOUS_WORKSPACE: template workspace and dotenv "
    "parent declarations disagree"
)
ALREADY_KEYCHAIN = "SECRET_BACKEND_ALREADY_KEYCHAIN: workspace is already keychain"
ALREADY_FILE = "SECRET_BACKEND_ALREADY_FILE: workspace is already file"
IDENTITIES_REQUIRED = (
    "SECRET_BACKEND_IDENTITIES_REQUIRED: identities.yaml is required"
)
UNRECORDED_SOURCE = (
    "SECRET_BACKEND_UNRECORDED_SOURCE: recorded credential paths are required"
)
EMPTY_MIGRATE = (
    "SECRET_BACKEND_EMPTY_MIGRATE: no in-scope credentials; "
    "use aliaster secrets init"
)
UNKNOWN_SECRET = "SECRET_BACKEND_UNKNOWN_SECRET: unknown secret name"
SET_UNSUPPORTED_FILE = (
    "SECRET_BACKEND_SET_UNSUPPORTED: file-backend secrets stay on the main file path"
)
MISSING_MIGRATED_FROM = (
    "SECRET_BACKEND_MISSING_MIGRATED_FROM: keychain-born workspace cannot "
    "migrate to file without recorded source paths"
)
LOCK_BUSY = "SECRET_BACKEND_BUSY: secret store is busy"
BACKEND_CHANGED = "Gmail OAuth backend changed; reload the client"
SEED_CHANGED = "Gmail OAuth authorization seed changed; reload the client"
REFRESH_CACHE_INVALID = "Gmail OAuth refresh cache is invalid"
KEYCHAIN_MISSING_SL = "SIMPLELOGIN_API_KEY is not in the keychain"
TOKEN_EXISTS = "Gmail OAuth token already exists; use --overwrite to replace it"
TOKEN_WITH_WORKSPACE_KEYCHAIN = (
    "SECRET_BACKEND_CONFLICTING_SOURCE: conflicting credential sources: "
    "GMAIL_OAUTH_TOKEN_PATH"
)
AUTHORIZE_HINT_KEYCHAIN = (
    "note: this directory is a keychain workspace; a token file written "
    "without --workspace is ignored at runtime"
)

_STORE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_REFRESH_WARN = "warning: Gmail refresh cache could not be persisted\n"


class SecretStoreError(IdentityConfigError):
    """Secret-store failure. Messages never include secret values or paths."""

    code = "secret_store_error"


class KeychainBackend(Protocol):
    """Minimal keyring-compatible backend used by tests and the keyring extra."""

    def get_password(self, service: str, username: str) -> str | None: ...

    def set_password(self, service: str, username: str, password: str) -> None: ...

    def delete_password(self, service: str, username: str) -> None: ...


_injected_keyring: ContextVar[KeychainBackend | None] = ContextVar(
    "aliaster_secret_store_keyring", default=None
)
_injected_keychain_available: ContextVar[bool | None] = ContextVar(
    "aliaster_secret_store_keychain_available", default=None
)


@contextmanager
def inject_keychain(
    backend: KeychainBackend | None = None,
    *,
    available: bool | None = None,
) -> Iterator[None]:
    """Test hook. Never used to smuggle secret values into production."""
    token_backend = _injected_keyring.set(backend)
    token_available = _injected_keychain_available.set(available)
    try:
        yield
    finally:
        _injected_keyring.reset(token_backend)
        _injected_keychain_available.reset(token_available)


@dataclass(frozen=True)
class KeychainProbe:
    available: bool
    backend: str
    reason: str = ""


@dataclass(frozen=True)
class MigratedSource:
    recorded_key: str
    path: str
    sha256: str

    def to_dict(self) -> dict[str, str]:
        return {
            "recorded_key": self.recorded_key,
            "path": self.path,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> MigratedSource:
        recorded = str(raw.get("recorded_key") or "").strip()
        path = str(raw.get("path") or "").strip()
        digest = str(raw.get("sha256") or "").strip()
        if not recorded or not path or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise SecretStoreError(DECLARATION_INVALID)
        return cls(recorded_key=recorded, path=path, sha256=digest)


@dataclass(frozen=True)
class PendingMigration:
    to: str
    store_id: str
    prior_backend: str
    sources: dict[str, MigratedSource] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "to": self.to,
            "store_id": self.store_id,
            "prior_backend": self.prior_backend,
            "sources": {name: src.to_dict() for name, src in sorted(self.sources.items())},
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> PendingMigration:
        dest = str(raw.get("to") or "").strip()
        store_id = str(raw.get("store_id") or "").strip()
        prior = str(raw.get("prior_backend") or "").strip()
        if dest not in ALLOWED_BACKENDS or prior not in {"U", "F", "K"}:
            raise SecretStoreError(DECLARATION_INVALID)
        if dest == BACKEND_KEYCHAIN and not _STORE_ID_RE.fullmatch(store_id):
            raise SecretStoreError(DECLARATION_INVALID)
        if dest == BACKEND_FILE and store_id and not _STORE_ID_RE.fullmatch(store_id):
            raise SecretStoreError(DECLARATION_INVALID)
        sources_raw = raw.get("sources") or {}
        if not isinstance(sources_raw, Mapping):
            raise SecretStoreError(DECLARATION_INVALID)
        sources = {str(k): MigratedSource.from_dict(v) for k, v in sources_raw.items()}
        return cls(to=dest, store_id=store_id, prior_backend=prior, sources=sources)


@dataclass(frozen=True)
class Declaration:
    workspace: Path
    backend: str | None
    store_id: str | None
    managed: tuple[str, ...]
    migrated_from: dict[str, MigratedSource]
    pending: PendingMigration | None
    created_for_realpath_sha256: str | None

    @property
    def path(self) -> Path:
        return declaration_path(self.workspace)

    @property
    def is_undeclared(self) -> bool:
        return self.backend is None and self.pending is None

    @property
    def state(self) -> str:
        if self.pending is not None:
            if self.pending.to == BACKEND_KEYCHAIN:
                return "pending_keychain"
            return "pending_file"
        if self.backend == BACKEND_KEYCHAIN:
            return BACKEND_KEYCHAIN
        if self.backend == BACKEND_FILE:
            return BACKEND_FILE
        return "undeclared"

    @property
    def is_keychain_read(self) -> bool:
        if self.pending is not None:
            return self.pending.prior_backend == "K"
        return self.backend == BACKEND_KEYCHAIN

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "version": DECLARATION_VERSION,
            "backend": self.backend,
            "store_id": self.store_id,
            "managed": list(self.managed),
            "migrated_from": {
                name: src.to_dict() for name, src in sorted(self.migrated_from.items())
            },
            "pending": None if self.pending is None else self.pending.to_dict(),
        }
        if self.created_for_realpath_sha256:
            payload["created_for_realpath_sha256"] = self.created_for_realpath_sha256
        return payload


@dataclass(frozen=True)
class GmailSeed:
    data: bytes
    origin: Literal["file", "keychain"]
    sink: Any | None = None


@dataclass(frozen=True)
class MigrationResult:
    backend: str
    migrated: tuple[str, ...]
    unchanged: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "migrated": list(self.migrated),
            "unchanged": list(self.unchanged),
        }


@dataclass(frozen=True)
class SecretStoreDescription:
    backend: str
    keychain_available: bool
    keychain_backend: str
    pending: str | None
    managed: tuple[str, ...]
    stale_sources: tuple[str, ...]
    store_id_mismatch: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "keychain_available": self.keychain_available,
            "keychain_backend": self.keychain_backend,
            "pending": self.pending,
            "managed": list(self.managed),
            "stale_sources": list(self.stale_sources),
            "store_id_mismatch": self.store_id_mismatch,
        }


def _resolve_path(path: Path) -> Path:
    try:
        return path.expanduser().resolve()
    except (OSError, ValueError, RuntimeError):
        raise SecretStoreError(_STORAGE_ERROR) from None


def _valid_secret_filename(name: str) -> bool:
    text = str(name or "")
    return bool(text) and text not in {".", ".."} and "/" not in text and "\\" not in text


def _check_owned_private_file(info: os.stat_result, *, exact_mode: bool) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise SecretStoreError(_STORAGE_ERROR)
    if info.st_uid != os.getuid():
        raise SecretStoreError("secret file is not owned by the current user")
    mode = stat.S_IMODE(info.st_mode)
    if exact_mode:
        if info.st_nlink != 1 or mode != 0o600:
            raise SecretStoreError(_STORAGE_ERROR)
        return
    if mode & 0o077:
        raise SecretStoreError(
            "secret file is group- or world-readable; mode must be 0600 or stricter"
        )


@contextmanager
def private_directory(
    path: Path,
    *,
    reject_git: bool = False,
    require_closed_mode: bool = True,
    create: bool = True,
) -> Iterator[int]:
    """Open the parent directory as a private credential directory.

    Newly created directories are mode 0700. An existing parent that is only
    group/world-readable (0755) is accepted when ``require_closed_mode`` is
    false. Group/world *write* is always rejected.
    """
    fd = None
    try:
        if os.name != "posix":
            raise SecretStoreError("secret store private storage requires macOS or Linux")
        if not path.is_absolute() or not _valid_secret_filename(path.name):
            raise SecretStoreError(_STORAGE_ERROR)
        parent = _resolve_path(path.parent)
        if reject_git and any((part / ".git").exists() for part in (parent, *parent.parents)):
            raise SecretStoreError(_STORAGE_ERROR)
        if create:
            if not parent.exists():
                parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                try:
                    os.chmod(parent, 0o700)
                except OSError:
                    pass
            elif not parent.is_dir():
                raise SecretStoreError(_STORAGE_ERROR)
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(fd)
        if info.st_uid != os.getuid():
            raise SecretStoreError("secret directory is not owned by the current user")
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o022:
            raise SecretStoreError("secret directory is group- or world-writable")
        if require_closed_mode and (mode & 0o077):
            raise SecretStoreError(_STORAGE_ERROR)
        yield fd
    except SecretStoreError:
        raise
    except OSError:
        raise SecretStoreError(_STORAGE_ERROR) from None
    finally:
        if fd is not None:
            os.close(fd)


def write_private_at(
    directory: int,
    name: str,
    data: bytes,
    *,
    overwrite: bool,
    exists_message: str | None = None,
) -> None:
    """Atomically publish ``data`` as a 0600 file (temp + fsync + rename/link)."""
    if not _valid_secret_filename(name):
        raise SecretStoreError(_STORAGE_ERROR)
    if not isinstance(data, (bytes, bytearray)):
        raise SecretStoreError(_STORAGE_ERROR)
    if len(data) > CREDENTIAL_FILE_MAX_BYTES:
        raise SecretStoreError(_STORAGE_ERROR)
    current = read_private_at(directory, name)
    if current is not None and not overwrite:
        raise SecretStoreError(
            exists_message or "secret already exists; pass overwrite to replace it"
        )
    temporary = f".{name}.{secrets.token_hex(12)}.tmp"
    fd = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=directory,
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
            os.link(
                temporary,
                name,
                src_dir_fd=directory,
                dst_dir_fd=directory,
                follow_symlinks=False,
            )
        os.fsync(directory)
    except OSError:
        raise SecretStoreError(_STORAGE_ERROR) from None
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass
        except OSError:
            pass


def read_private_at(
    directory: int,
    name: str,
    *,
    exact_mode: bool = False,
) -> bytes | None:
    """Read a regular private file via ``dir_fd``. Rejects overly-open modes."""
    if not _valid_secret_filename(name):
        raise SecretStoreError(_STORAGE_ERROR)
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError:
        raise SecretStoreError(_STORAGE_ERROR) from None
    _check_owned_private_file(info, exact_mode=exact_mode)
    try:
        fd = os.open(
            name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory,
        )
    except OSError:
        raise SecretStoreError(_STORAGE_ERROR) from None
    try:
        with os.fdopen(fd, "rb") as stream:
            _check_owned_private_file(os.fstat(stream.fileno()), exact_mode=exact_mode)
            data = stream.read(CREDENTIAL_FILE_MAX_BYTES + 1)
    except SecretStoreError:
        raise
    except OSError:
        raise SecretStoreError(_STORAGE_ERROR) from None
    if len(data) > CREDENTIAL_FILE_MAX_BYTES:
        raise SecretStoreError(_STORAGE_ERROR)
    return data


def write_private_file(
    path: Path,
    data: bytes,
    *,
    overwrite: bool = False,
    reject_git: bool = False,
    require_closed_dir: bool = False,
    exists_message: str | None = None,
) -> None:
    """Create or replace ``path`` as a 0600 file using temp + fsync + rename."""
    target = path if path.is_absolute() else _resolve_path(path)
    with private_directory(
        target,
        reject_git=reject_git,
        require_closed_mode=require_closed_dir,
        create=True,
    ) as directory:
        write_private_at(
            directory,
            target.name,
            data,
            overwrite=overwrite,
            exists_message=exists_message,
        )


def read_private_file(
    path: Path,
    *,
    exact_mode: bool = False,
    require_closed_dir: bool = False,
    reject_git: bool = False,
) -> bytes | None:
    """Read ``path`` if present. Rejects group/world file bits."""
    target = path if path.is_absolute() else _resolve_path(path)
    try:
        if not target.parent.is_dir():
            return None
    except OSError:
        return None
    with private_directory(
        target,
        reject_git=reject_git,
        require_closed_mode=require_closed_dir,
        create=False,
    ) as directory:
        return read_private_at(directory, target.name, exact_mode=exact_mode)


def _backend_type_name(backend: object) -> str:
    cls = type(backend)
    return f"{cls.__module__}.{cls.__name__}"


def _is_allowed_keyring_backend(backend: object) -> bool:
    name = _backend_type_name(backend)
    if name in _ALLOWED_KEYRING_TYPES:
        return True
    module = str(getattr(type(backend), "__module__", "") or "")
    if module.startswith("keyring."):
        return False
    return hasattr(backend, "get_password") and hasattr(backend, "set_password")


def probe_keychain(
    *,
    backend: KeychainBackend | None = None,
    available: bool | None = None,
) -> KeychainProbe:
    """Return whether a usable system keychain (or injected backend) exists."""
    if backend is None:
        backend = _injected_keyring.get()
    if available is None:
        available = _injected_keychain_available.get()
    if available is False:
        return KeychainProbe(False, "", KEYCHAIN_REJECTED_BACKEND)
    if backend is not None:
        if not _is_allowed_keyring_backend(backend):
            return KeychainProbe(False, _backend_type_name(backend), KEYCHAIN_REJECTED_BACKEND)
        return KeychainProbe(True, _backend_type_name(backend))
    if available is True:
        return KeychainProbe(True, "injected")
    try:
        import keyring
    except ImportError:
        return KeychainProbe(False, "", KEYCHAIN_EXTRA_MISSING)
    try:
        current = keyring.get_keyring()
    except Exception:
        return KeychainProbe(False, "", KEYCHAIN_REJECTED_BACKEND)
    name = _backend_type_name(current)
    if name not in _ALLOWED_KEYRING_TYPES:
        return KeychainProbe(False, name, KEYCHAIN_REJECTED_BACKEND)
    return KeychainProbe(True, name)


def open_keychain() -> KeychainBackend:
    probe = probe_keychain()
    if not probe.available:
        raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
    injected = _injected_keyring.get()
    if injected is not None:
        if not _is_allowed_keyring_backend(injected):
            raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
        return injected
    try:
        import keyring
    except ImportError:
        raise SecretStoreError(KEYCHAIN_UNAVAILABLE) from None
    try:
        current = keyring.get_keyring()
    except Exception:
        raise SecretStoreError(KEYCHAIN_UNAVAILABLE) from None
    if not _is_allowed_keyring_backend(current):
        raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
    return current


def keychain_self_test(backend: KeychainBackend | None = None) -> None:
    """Write / read / delete a throwaway probe item to catch a locked keychain."""
    ring = backend if backend is not None else open_keychain()
    token = secrets.token_hex(8)
    username = f"__aliaster_probe__/{token}"
    try:
        ring.set_password(KEYRING_SERVICE, username, "probe")
        got = ring.get_password(KEYRING_SERVICE, username)
        if got != "probe":
            raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
    except SecretStoreError:
        raise
    except Exception:
        raise SecretStoreError(KEYCHAIN_UNAVAILABLE) from None
    finally:
        try:
            ring.delete_password(KEYRING_SERVICE, username)
        except Exception:
            pass


def new_store_id() -> str:
    return secrets.token_hex(16)


def keychain_username(store_id: str, name: str) -> str:
    return f"{store_id}/{name}"


class KeychainAdapter:
    """Two managed secrets plus the derived Gmail refresh cache. No custom refs."""

    def __init__(self, backend: KeychainBackend, *, store_id: str) -> None:
        self._backend = backend
        self.store_id = store_id

    def _call(self, method: str, name: str, *extra: str) -> Any:
        func = getattr(self._backend, method)
        try:
            return func(KEYRING_SERVICE, keychain_username(self.store_id, name), *extra)
        except Exception:
            raise SecretStoreError(KEYCHAIN_OPERATION_FAILED) from None

    def get(self, name: str) -> bytes | None:
        raw = self._call("get_password", name)
        if raw is None:
            return None
        if isinstance(raw, bytes):
            return raw
        return str(raw).encode("utf-8")

    def put(self, name: str, value: bytes, *, overwrite: bool = False) -> None:
        if not isinstance(value, (bytes, bytearray)):
            raise SecretStoreError(_STORAGE_ERROR)
        current = self.get(name)
        if current is not None and not overwrite:
            raise SecretStoreError("secret already exists; pass overwrite to replace it")
        try:
            password = bytes(value).decode("utf-8")
        except UnicodeError:
            raise SecretStoreError("keychain secrets must be UTF-8 text") from None
        self._call("set_password", name, password)
        verify = self.get(name)
        if verify != bytes(value):
            raise SecretStoreError(KEYCHAIN_OPERATION_FAILED)

    def delete(self, name: str) -> None:
        current = self.get(name)
        if current is None:
            return
        try:
            self._call("delete_password", name)
        except SecretStoreError:
            if self.get(name) is not None:
                raise


def credential_workspace(*, dotenv_path: Path | None, workspace: Path | None) -> Path | None:
    """Resolve the credential workspace. Both arguments are required keywords."""
    if workspace is not None:
        return _resolve_path(Path(workspace))
    if dotenv_path is not None:
        return _resolve_path(Path(dotenv_path)).parent
    return None


def declaration_path(workspace: Path) -> Path:
    return _resolve_path(Path(workspace)) / DECLARATION_FILENAME


def lock_path(workspace: Path) -> Path:
    return _resolve_path(Path(workspace)) / LOCK_FILENAME


def workspace_identity_digest(workspace: Path) -> str:
    return hashlib.sha256(os.fsencode(str(_resolve_path(Path(workspace))))).hexdigest()


def undeclared_declaration(workspace: Path | None) -> Declaration:
    ws = _resolve_path(Path(workspace)) if workspace is not None else Path(".")
    return Declaration(
        workspace=ws,
        backend=None,
        store_id=None,
        managed=(),
        migrated_from={},
        pending=None,
        created_for_realpath_sha256=None,
    )


def pr64_global_config_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "aliaster" / "secret-store.json"
    return Path.home() / ".config" / "aliaster" / "secret-store.json"


def _mapping_has_pr64_keys(source: Mapping[str, Any] | None) -> bool:
    if not source:
        return False
    return any(str(key) in PR64_KEYCHAIN_POINTER_ENV for key in source)


def _state_has_pr64_keys(workspace: Path) -> bool:
    from aliaster.credential_files import selections_from_workspace

    selected = selections_from_workspace(workspace)
    if _mapping_has_pr64_keys(selected):
        return True
    files = selected.get("credential_files")
    return isinstance(files, Mapping) and _mapping_has_pr64_keys(files)


def detect_pr64_artifacts(
    workspace: Path | None,
    *,
    environ: Mapping[str, str] | None = None,
    dotenv: Mapping[str, str] | None = None,
    include_global: bool = False,
) -> bool:
    """True when a leftover PR64 pointer or config file is present."""
    source: Mapping[str, str] = environ if environ is not None else os.environ
    if _mapping_has_pr64_keys(source) or _mapping_has_pr64_keys(dotenv):
        return True
    if workspace is not None:
        ws = _resolve_path(Path(workspace))
        leftover = ws / PR64_WORKSPACE_RELATIVE
        try:
            os.lstat(leftover)
            return True
        except FileNotFoundError:
            pass
        except OSError:
            return True
        if _state_has_pr64_keys(ws):
            return True
    if include_global:
        try:
            os.lstat(pr64_global_config_path())
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return True
    return False


def assert_no_pr64_artifacts(
    workspace: Path | None,
    *,
    environ: Mapping[str, str] | None = None,
    dotenv: Mapping[str, str] | None = None,
    include_global: bool = False,
) -> None:
    if detect_pr64_artifacts(
        workspace, environ=environ, dotenv=dotenv, include_global=include_global
    ):
        raise SecretStoreError(PR64_ARTIFACT)


def _declaration_stat(path: Path) -> os.stat_result:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise
    except OSError:
        raise SecretStoreError(DECLARATION_INVALID) from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise SecretStoreError(DECLARATION_INVALID)
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise SecretStoreError(DECLARATION_INVALID)
    try:
        parent = os.lstat(path.parent)
    except OSError:
        raise SecretStoreError(DECLARATION_INVALID) from None
    if stat.S_ISLNK(parent.st_mode) or not stat.S_ISDIR(parent.st_mode):
        raise SecretStoreError(DECLARATION_INVALID)
    if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) & 0o022:
        raise SecretStoreError(DECLARATION_INVALID)
    return info


def _parse_declaration(workspace: Path, raw: bytes) -> Declaration:
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError, TypeError, ValueError):
        raise SecretStoreError(DECLARATION_INVALID) from None
    if not isinstance(payload, dict) or payload.get("version") != DECLARATION_VERSION:
        raise SecretStoreError(DECLARATION_INVALID)
    backend = payload.get("backend")
    if backend is not None and backend not in ALLOWED_BACKENDS:
        raise SecretStoreError(DECLARATION_INVALID)
    store_id = payload.get("store_id")
    if store_id is not None:
        store_id = str(store_id).strip()
        if store_id == "":
            store_id = None
        elif not _STORE_ID_RE.fullmatch(store_id):
            raise SecretStoreError(DECLARATION_INVALID)
    if backend == BACKEND_KEYCHAIN and not store_id:
        raise SecretStoreError(DECLARATION_INVALID)
    if backend == BACKEND_FILE and store_id:
        raise SecretStoreError(DECLARATION_INVALID)
    managed_raw = payload.get("managed")
    if managed_raw is None:
        managed: tuple[str, ...] = MANAGED_SECRETS if backend == BACKEND_KEYCHAIN else ()
    else:
        if not isinstance(managed_raw, list) or any(
            str(item) not in KNOWN_SET_NAMES for item in managed_raw
        ):
            raise SecretStoreError(DECLARATION_INVALID)
        managed = tuple(str(item) for item in managed_raw)
    migrated_raw = payload.get("migrated_from") or {}
    if migrated_raw is None:
        migrated_raw = {}
    if not isinstance(migrated_raw, Mapping):
        raise SecretStoreError(DECLARATION_INVALID)
    migrated = {
        str(name): MigratedSource.from_dict(value) for name, value in migrated_raw.items()
    }
    pending_raw = payload.get("pending")
    pending = None if pending_raw in (None, {}) else PendingMigration.from_dict(pending_raw)
    digest = payload.get("created_for_realpath_sha256")
    if digest is not None:
        digest = str(digest).strip()
        if digest and not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise SecretStoreError(DECLARATION_INVALID)
        if not digest:
            digest = None
    return Declaration(
        workspace=workspace,
        backend=backend,
        store_id=store_id,
        managed=managed,
        migrated_from=migrated,
        pending=pending,
        created_for_realpath_sha256=digest,
    )


def load_declaration(workspace: Path) -> Declaration:
    """Load U/F/K/pending. Invalid files fail closed and are never treated as U."""
    ws = _resolve_path(Path(workspace))
    leftover = ws / PR64_WORKSPACE_RELATIVE
    try:
        os.lstat(leftover)
    except FileNotFoundError:
        pass
    except OSError:
        raise SecretStoreError(PR64_ARTIFACT) from None
    else:
        raise SecretStoreError(PR64_ARTIFACT)
    path = ws / DECLARATION_FILENAME
    try:
        _declaration_stat(path)
    except FileNotFoundError:
        return undeclared_declaration(ws)
    raw = read_private_file(path, exact_mode=True, require_closed_dir=False)
    if raw is None:
        raise SecretStoreError(DECLARATION_INVALID)
    return _parse_declaration(ws, raw)


def save_declaration(declaration: Declaration) -> None:
    """Atomically replace the declaration. Caller must hold the workspace lock."""
    ws = _resolve_path(declaration.workspace)
    path = ws / DECLARATION_FILENAME
    data = (json.dumps(declaration.to_payload(), indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    write_private_file(path, data, overwrite=True, require_closed_dir=False)


def delete_declaration(workspace: Path) -> None:
    path = declaration_path(workspace)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise SecretStoreError(DECLARATION_INVALID)
    try:
        os.unlink(path)
    except OSError:
        raise SecretStoreError(DECLARATION_INVALID) from None


@contextmanager
def declaration_lock(workspace: Path, *, timeout: float = LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Exclusive ``fcntl`` lock on ``W/.aliaster-secrets.lock`` (mode 0600)."""
    import fcntl

    ws = _resolve_path(Path(workspace))
    if not ws.is_dir():
        raise SecretStoreError(_STORAGE_ERROR)
    path = ws / LOCK_FILENAME
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
    except OSError:
        raise SecretStoreError(_STORAGE_ERROR) from None
    try:
        os.fchmod(fd, 0o600)
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise SecretStoreError(_STORAGE_ERROR)
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise SecretStoreError(LOCK_BUSY) from None
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)


def require_identities_yaml(workspace: Path) -> Path:
    path = _resolve_path(Path(workspace)) / "identities.yaml"
    if not path.is_file():
        raise SecretStoreError(IDENTITIES_REQUIRED)
    return path


def require_workspace_arg(workspace: Path | None) -> Path:
    if workspace is None:
        raise SecretStoreError(WORKSPACE_REQUIRED)
    return _resolve_path(Path(workspace))


def assert_unambiguous_workspace(*, dotenv_path: Path | None, workspace: Path | None) -> None:
    explicit = os.environ.get("ALIASTER_TEMPLATE_WORKSPACE")
    if explicit is None or not str(explicit).strip():
        return
    try:
        template = Path(explicit).expanduser().resolve(strict=True)
    except OSError:
        return
    env_parent: Path | None = None
    if dotenv_path is not None:
        env_parent = _resolve_path(Path(dotenv_path)).parent
    elif workspace is not None:
        env_parent = _resolve_path(Path(workspace))
    if env_parent is None or template == env_parent:
        return
    left = load_declaration(template)
    right = load_declaration(env_parent)
    if (
        left.backend != right.backend
        or left.store_id != right.store_id
        or (left.pending is None) != (right.pending is None)
    ):
        raise SecretStoreError(AMBIGUOUS_WORKSPACE)


def conflicting_source(names: Iterable[str] | str) -> SecretStoreError:
    if isinstance(names, str):
        listed = names
    else:
        listed = ",".join(sorted({str(name) for name in names if str(name).strip()}))
    suffix = f": {listed}" if listed else ""
    return SecretStoreError(f"{CONFLICTING_SOURCE_PREFIX}{suffix}")


def _declared_name(
    name: str,
    environ: Mapping[str, str] | None,
    dotenv: Mapping[str, str] | None,
) -> tuple[bool, str]:
    from aliaster.credential_files import _declared_env, _is_placeholder, _process_empty_deny

    declared, current = _declared_env(name, environ)
    if declared and not _is_placeholder(current):
        return True, current
    if environ is not None and _process_empty_deny(name):
        return True, ""
    if dotenv is not None and name in dotenv:
        raw = str(dotenv.get(name) or "")
        if not _is_placeholder(raw):
            return True, raw
    return False, ""


def _same_recorded_path(left: str, right: str) -> bool:
    from aliaster.credential_files import _same_path

    try:
        return _same_path(Path(left).expanduser(), Path(right).expanduser())
    except (OSError, ValueError):
        return False


def _migrated_path_matches(declaration: Declaration, secret: str, raw: str) -> bool:
    source = declaration.migrated_from.get(secret)
    if source is None or not raw.strip():
        return False
    return _same_recorded_path(raw, source.path)


def _require_keychain_declaration(declaration: Declaration) -> KeychainAdapter:
    if not declaration.is_keychain_read or not declaration.store_id:
        raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
    if not probe_keychain().available:
        raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
    return KeychainAdapter(open_keychain(), store_id=declaration.store_id)


def resolve_simplelogin_key(
    *,
    workspace: Path | None,
    environ: Mapping[str, str] | None,
    dotenv: Mapping[str, str] | None,
) -> str | None:
    """Return the SimpleLogin key in K; ``None`` means the caller uses main."""
    assert_no_pr64_artifacts(workspace, environ=environ, dotenv=dotenv)
    assert_unambiguous_workspace(dotenv_path=None, workspace=workspace)
    if workspace is None:
        return None
    declaration = load_declaration(workspace)
    if not declaration.is_keychain_read:
        return None
    declared, current = _declared_name(ENV_SIMPLELOGIN, environ, dotenv)
    if declared and not str(current).strip():
        return None
    file_declared, file_raw = _declared_name(ENV_SIMPLELOGIN_FILE, environ, dotenv)
    if file_declared:
        if not str(file_raw).strip():
            raise conflicting_source(ENV_SIMPLELOGIN_FILE)
        if not _migrated_path_matches(declaration, SECRET_SIMPLELOGIN_API_KEY, file_raw):
            raise conflicting_source(ENV_SIMPLELOGIN_FILE)
    adapter = _require_keychain_declaration(declaration)
    data = adapter.get(SECRET_SIMPLELOGIN_API_KEY)
    if data is None:
        raise SecretStoreError(KEYCHAIN_MISSING_SL)
    try:
        text = data.decode("utf-8").strip()
    except UnicodeError:
        raise SecretStoreError(KEYCHAIN_MISSING_SL) from None
    if not text:
        raise SecretStoreError(KEYCHAIN_MISSING_SL)
    if declared and str(current).strip() and str(current).strip() != text:
        raise conflicting_source(ENV_SIMPLELOGIN)
    return text


class KeychainRefreshSink:
    """Keychain refresh cache bound to one seed, with a shared workspace lock."""

    def __init__(self, *, workspace: Path, store_id: str, seed_bytes: bytes) -> None:
        self.workspace = _resolve_path(Path(workspace))
        self.store_id = store_id
        self.seed_digest = hashlib.sha256(seed_bytes).hexdigest()
        self._observed: bytes | None = None
        self.unpersisted = False

    def _adapter(self) -> KeychainAdapter:
        return KeychainAdapter(open_keychain(), store_id=self.store_id)

    def _parse(self, raw: bytes | None, seed: dict[str, Any]) -> dict[str, Any] | None:
        if raw is None:
            return None
        try:
            cached = json.loads(raw)
            if cached.get("seed_sha256") != self.seed_digest:
                return None
            data = cached["credentials"]
            if not isinstance(data, dict) or not data.get("refresh_token"):
                raise ValueError
            if any(data.get(key) != seed.get(key) for key in ("client_id", "client_secret")):
                raise ValueError
            return data
        except (ValueError, KeyError, AttributeError, UnicodeError, json.JSONDecodeError):
            raise IdentityConfigError(REFRESH_CACHE_INVALID) from None

    def load(self, seed: dict[str, Any]) -> dict[str, Any]:
        if not probe_keychain().available:
            raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
        self._observed = self._adapter().get(SECRET_GMAIL_REFRESH_CACHE)
        parsed = self._parse(self._observed, seed)
        return parsed if parsed is not None else seed

    def _apply(self, credentials: Any, data: dict[str, Any]) -> None:
        """Copy adopted cache fields onto the same credentials instance.

        ``google.oauth2.credentials.Credentials.refresh_token`` is a
        read-only property over ``_refresh_token``. Callers keep this
        instance (including CachedCredentials wrappers), so the cache
        must be applied in place.
        """
        rebuilt = self._rebuild_google_credentials(credentials, data)
        if rebuilt is not None:
            # Public API: Credentials.from_authorized_user_info. Callers
            # keep this instance (CachedCredentials wrappers), and
            # google-auth exposes no setter for refresh_token — only the
            # read-only property over _refresh_token. Copy public token
            # and expiry, then the storage attribute. Locked by N7.
            credentials.token = rebuilt.token
            credentials._refresh_token = rebuilt.refresh_token
            if hasattr(credentials, "expiry"):
                credentials.expiry = rebuilt.expiry
        else:
            token = data.get("token")
            if token:
                credentials.token = token
            refresh = data.get("refresh_token")
            if refresh:
                if hasattr(credentials, "_refresh_token"):
                    credentials._refresh_token = refresh
                else:
                    try:
                        credentials.refresh_token = refresh
                    except AttributeError:
                        pass
            expiry = data.get("expiry")
            if expiry and hasattr(credentials, "expiry"):
                try:
                    from datetime import datetime

                    credentials.expiry = datetime.fromisoformat(
                        str(expiry).replace("Z", "+00:00")
                    )
                except (TypeError, ValueError):
                    pass
        payload = getattr(credentials, "data", None)
        if isinstance(payload, dict):
            payload.update(data)

    def _rebuild_google_credentials(
        self, credentials: Any, data: dict[str, Any]
    ) -> Any | None:
        try:
            from google.oauth2.credentials import Credentials
        except ImportError:
            return None
        if not isinstance(credentials, Credentials):
            return None
        try:
            info = json.loads(credentials.to_json())
        except Exception:
            info = {}
        if not isinstance(info, dict):
            info = {}
        info.update({key: value for key, value in data.items() if value is not None})
        try:
            return Credentials.from_authorized_user_info(info)
        except Exception:
            return None

    def _unexpired(self, data: dict[str, Any]) -> bool:
        expiry = data.get("expiry")
        if not expiry:
            return bool(data.get("token"))
        try:
            from datetime import datetime, timezone

            parsed = datetime.fromisoformat(str(expiry).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed > datetime.now(timezone.utc)
        except (TypeError, ValueError):
            return bool(data.get("token"))

    def refresh(self, credentials: Any, refresh: Any, request: Any) -> None:
        from aliaster.gmail_oauth import _REFRESH_ERROR, _json_bytes

        if not probe_keychain().available:
            raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
        with declaration_lock(self.workspace):
            declaration = load_declaration(self.workspace)
            if (
                not declaration.is_keychain_read
                or declaration.store_id != self.store_id
            ):
                raise IdentityConfigError(BACKEND_CHANGED)
            adapter = self._adapter()
            seed_now = adapter.get(SECRET_GMAIL_OAUTH_TOKEN)
            if seed_now is None or hashlib.sha256(seed_now).hexdigest() != self.seed_digest:
                raise IdentityConfigError(SEED_CHANGED)
            current = adapter.get(SECRET_GMAIL_REFRESH_CACHE)
            if current != self._observed:
                try:
                    seed = json.loads(seed_now.decode("utf-8"))
                except (UnicodeError, json.JSONDecodeError, ValueError):
                    seed = {}
                adopted = self._parse(current, seed if isinstance(seed, dict) else {})
                if adopted is not None and self._unexpired(adopted):
                    self._apply(credentials, adopted)
                    self._observed = current
                    return
            try:
                refresh(request)
                payload = _json_bytes(
                    {
                        "seed_sha256": self.seed_digest,
                        "credentials": json.loads(credentials.to_json()),
                    }
                )
            except IdentityConfigError:
                raise
            except Exception:
                raise IdentityConfigError(_REFRESH_ERROR) from None
            try:
                adapter.put(SECRET_GMAIL_REFRESH_CACHE, payload, overwrite=True)
                verify = adapter.get(SECRET_GMAIL_REFRESH_CACHE)
                if verify != payload:
                    raise SecretStoreError(KEYCHAIN_OPERATION_FAILED)
                self._observed = payload
                self.unpersisted = False
            except SecretStoreError:
                self.unpersisted = True
                sys.stderr.write(_REFRESH_WARN)


def resolve_gmail_seed(
    *,
    workspace: Path | None,
    environ: Mapping[str, str] | None,
    dotenv: Mapping[str, str] | None,
    gmail_transport: bool | None = None,
) -> GmailSeed | None:
    """Return seed bytes and the matching refresh sink. ``workspace`` is required."""
    from aliaster.credential_files import (
        _read_secret_file_bytes,
        gmail_token_path_from_mapping,
        gmail_token_policy_env_name,
    )

    assert_no_pr64_artifacts(workspace, environ=environ, dotenv=dotenv)
    assert_unambiguous_workspace(dotenv_path=None, workspace=workspace)
    declaration = (
        load_declaration(workspace) if workspace is not None else undeclared_declaration(None)
    )
    if declaration.is_keychain_read:
        declared, current = _declared_name(ENV_GMAIL_TOKEN, environ, dotenv)
        if declared and not str(current).strip():
            return None
        if declared and str(current).strip():
            if not _migrated_path_matches(declaration, SECRET_GMAIL_OAUTH_TOKEN, current):
                raise conflicting_source(ENV_GMAIL_TOKEN)
        cache_declared, cache_raw = _declared_name(ENV_GMAIL_CACHE, environ, dotenv)
        if cache_declared and str(cache_raw).strip():
            raise conflicting_source(ENV_GMAIL_CACHE)
        gac_declared, gac_raw = _declared_name(ENV_GAC, environ, dotenv)
        if gac_declared and str(gac_raw).strip():
            raise conflicting_source(ENV_GAC)
        adapter = _require_keychain_declaration(declaration)
        data = adapter.get(SECRET_GMAIL_OAUTH_TOKEN)
        if data is None:
            return None
        sink = KeychainRefreshSink(
            workspace=declaration.workspace,
            store_id=declaration.store_id or "",
            seed_bytes=data,
        )
        return GmailSeed(data=data, origin="keychain", sink=sink)

    source: Mapping[str, str] = environ if environ is not None else os.environ
    raw = gmail_token_path_from_mapping(
        source,
        workspace=workspace,
        dotenv=dotenv,
        gmail_transport=gmail_transport,
    )
    if not raw:
        return None
    data = _read_secret_file_bytes(
        Path(raw).expanduser(),
        env_name=gmail_token_policy_env_name(ENV_GMAIL_TOKEN),
    )
    cache_declared, cache_raw = _declared_name(ENV_GMAIL_CACHE, environ, dotenv)
    sink = None
    if cache_declared and str(cache_raw).strip():
        from aliaster.gmail_oauth import RefreshCache

        sink = RefreshCache(
            path=Path(cache_raw).expanduser(),
            seed_path=Path(raw).expanduser(),
            seed_bytes=data,
        )
    return GmailSeed(data=data, origin="file", sink=sink)


def gmail_token_bytes_status(data: bytes) -> str | None:
    """Return a doctor-stable error code, or ``None`` when the shape is ok."""
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError, ValueError):
        return "invalid_credential_shape"
    if not isinstance(payload, dict):
        return "invalid_credential_shape"
    if payload.get("type") == "service_account":
        return "service_account_rejected"
    if not str(payload.get("refresh_token") or "").strip():
        return "invalid_credential_shape"
    if payload.get("type") not in (None, "authorized_user"):
        return "invalid_credential_shape"
    return None


def _workspace_has_in_scope_sources(
    workspace: Path,
    *,
    environ: Mapping[str, str] | None,
    dotenv: Mapping[str, str] | None,
) -> bool:
    from aliaster.credential_files import (
        _merge_registration_paths,
        configured_credential_env_names,
        stored_credential_files_from_workspace,
    )

    configured = configured_credential_env_names(workspace) & {
        ENV_SIMPLELOGIN,
        ENV_GMAIL_TOKEN,
    }
    persisted = stored_credential_files_from_workspace(workspace)
    try:
        recorded = _merge_registration_paths(workspace, persisted)
    except IdentityConfigError:
        recorded = {}
    if any(name in recorded for name in (ENV_SIMPLELOGIN, ENV_GMAIL_TOKEN)):
        return True
    for name in (
        ENV_SIMPLELOGIN,
        ENV_SIMPLELOGIN_FILE,
        ENV_GMAIL_TOKEN,
        ENV_GMAIL_CACHE,
        ENV_GAC,
    ):
        declared, current = _declared_name(name, environ, dotenv)
        if declared and str(current).strip():
            return True
    return False


def secrets_init(
    workspace: Path,
    *,
    backend: str,
    environ: Mapping[str, str] | None = None,
    dotenv: Mapping[str, str] | None = None,
) -> Declaration:
    ws = require_workspace_arg(workspace)
    require_identities_yaml(ws)
    assert_no_pr64_artifacts(ws, environ=environ, dotenv=dotenv, include_global=True)
    if backend not in ALLOWED_BACKENDS:
        raise SecretStoreError("SECRET_BACKEND_UNSUPPORTED: backend must be file or keychain")
    with declaration_lock(ws):
        declaration = load_declaration(ws)
        if not declaration.is_undeclared:
            raise SecretStoreError(ALREADY_DECLARED)
        if declaration.pending is not None:
            raise SecretStoreError(MIGRATION_PENDING)
        if backend == BACKEND_KEYCHAIN:
            if not probe_keychain().available:
                raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
            keychain_self_test()
            env_file = dotenv if dotenv is not None else _load_workspace_dotenv(ws)
            if _workspace_has_in_scope_sources(ws, environ=environ, dotenv=env_file):
                raise SecretStoreError(USE_MIGRATE)
            store_id = new_store_id()
            out = Declaration(
                workspace=ws,
                backend=BACKEND_KEYCHAIN,
                store_id=store_id,
                managed=MANAGED_SECRETS,
                migrated_from={},
                pending=None,
                created_for_realpath_sha256=workspace_identity_digest(ws),
            )
        else:
            out = Declaration(
                workspace=ws,
                backend=BACKEND_FILE,
                store_id=None,
                managed=(),
                migrated_from={},
                pending=None,
                created_for_realpath_sha256=workspace_identity_digest(ws),
            )
        save_declaration(out)
        return out


def _load_workspace_dotenv(workspace: Path) -> dict[str, str]:
    from aliaster.slctl.config import load_dotenv

    return load_dotenv(Path(workspace) / ".env")


def secrets_set(
    workspace: Path,
    name: str,
    value: bytes,
    *,
    overwrite: bool = False,
    environ: Mapping[str, str] | None = None,
    dotenv: Mapping[str, str] | None = None,
) -> None:
    ws = require_workspace_arg(workspace)
    require_identities_yaml(ws)
    assert_no_pr64_artifacts(ws, environ=environ, dotenv=dotenv, include_global=True)
    if name not in KNOWN_SET_NAMES:
        raise SecretStoreError(UNKNOWN_SECRET)
    if not isinstance(value, (bytes, bytearray)) or not bytes(value).strip():
        raise SecretStoreError("SECRET_BACKEND_EMPTY_VALUE: secret value is empty")
    with declaration_lock(ws):
        declaration = load_declaration(ws)
        if declaration.pending is not None:
            raise SecretStoreError(MIGRATION_PENDING)
        if declaration.is_undeclared:
            raise SecretStoreError(UNDECLARED_WRITE)
        if declaration.backend == BACKEND_FILE:
            raise SecretStoreError(SET_UNSUPPORTED_FILE)
        adapter = _require_keychain_declaration(declaration)
        payload = bytes(value)
        if name == SECRET_SIMPLELOGIN_API_KEY:
            payload = payload.decode("utf-8").strip().encode("utf-8")
        elif name == SECRET_GMAIL_OAUTH_TOKEN:
            status = gmail_token_bytes_status(payload)
            if status:
                raise SecretStoreError(
                    "SECRET_BACKEND_INVALID_GMAIL: Gmail credential is not a usable authorized-user token"
                )
        adapter.put(name, payload, overwrite=overwrite)
        if name == SECRET_GMAIL_OAUTH_TOKEN:
            adapter.delete(SECRET_GMAIL_REFRESH_CACHE)


def _in_scope_recorded(
    workspace: Path,
) -> dict[str, tuple[str, Path]]:
    from aliaster.credential_files import (
        _merge_registration_paths,
        configured_credential_env_names,
        stored_credential_files_from_workspace,
    )

    configured = configured_credential_env_names(workspace) & {
        ENV_SIMPLELOGIN,
        ENV_GMAIL_TOKEN,
    }
    persisted = stored_credential_files_from_workspace(workspace)
    recorded = _merge_registration_paths(workspace, persisted)
    found: dict[str, tuple[str, Path]] = {}
    for env_name in configured:
        raw = str(recorded.get(env_name) or "").strip()
        secret = (
            SECRET_SIMPLELOGIN_API_KEY
            if env_name == ENV_SIMPLELOGIN
            else SECRET_GMAIL_OAUTH_TOKEN
        )
        recorded_key = ENV_SIMPLELOGIN_FILE if env_name == ENV_SIMPLELOGIN else ENV_GMAIL_TOKEN
        if env_name == ENV_SIMPLELOGIN and ENV_SIMPLELOGIN_FILE in recorded:
            raw = str(recorded[ENV_SIMPLELOGIN_FILE]).strip() or raw
            recorded_key = ENV_SIMPLELOGIN_FILE
        if not raw:
            raise SecretStoreError(UNRECORDED_SOURCE)
        found[secret] = (recorded_key, Path(raw).expanduser())
    return found


def _cross_check_migrate_channels(
    workspace: Path,
    recorded: dict[str, tuple[str, Path]],
    *,
    environ: Mapping[str, str] | None,
    dotenv: Mapping[str, str] | None,
) -> None:
    from aliaster.credential_files import consider_google_application_credentials

    conflicts: list[str] = []
    sl_path = recorded.get(SECRET_SIMPLELOGIN_API_KEY)
    gmail_path = recorded.get(SECRET_GMAIL_OAUTH_TOKEN)
    declared, current = _declared_name(ENV_SIMPLELOGIN, environ, dotenv)
    if declared:
        conflicts.append(ENV_SIMPLELOGIN)
    declared, current = _declared_name(ENV_SIMPLELOGIN_FILE, environ, dotenv)
    if declared:
        if not str(current).strip():
            conflicts.append(ENV_SIMPLELOGIN_FILE)
        elif sl_path is None or not _same_recorded_path(current, str(sl_path[1])):
            conflicts.append(ENV_SIMPLELOGIN_FILE)
    declared, current = _declared_name(ENV_GMAIL_TOKEN, environ, dotenv)
    if declared:
        if not str(current).strip():
            conflicts.append(ENV_GMAIL_TOKEN)
        elif gmail_path is None or not _same_recorded_path(current, str(gmail_path[1])):
            conflicts.append(ENV_GMAIL_TOKEN)
    declared, current = _declared_name(ENV_GMAIL_CACHE, environ, dotenv)
    if declared and str(current).strip():
        conflicts.append(ENV_GMAIL_CACHE)
    if consider_google_application_credentials(
        workspace=workspace, environ=environ, dotenv=dotenv, gmail_transport=True
    ):
        declared, current = _declared_name(ENV_GAC, environ, dotenv)
        if declared and str(current).strip():
            conflicts.append(ENV_GAC)
    if conflicts:
        raise conflicting_source(conflicts)


def _read_migrate_source(secret: str, path: Path) -> bytes:
    from aliaster.credential_files import _read_secret_file, _read_secret_file_bytes

    if secret == SECRET_SIMPLELOGIN_API_KEY:
        text = _read_secret_file(path, env_name=ENV_SIMPLELOGIN)
        return text.encode("utf-8")
    data = _read_secret_file_bytes(path, env_name=ENV_GMAIL_TOKEN)
    status = gmail_token_bytes_status(data)
    if status:
        raise SecretStoreError(
            "SECRET_BACKEND_INVALID_GMAIL: Gmail credential is not a usable authorized-user token"
        )
    return data


def _sources_from_recorded(recorded: dict[str, tuple[str, Path]], payloads: dict[str, bytes]) -> dict[str, MigratedSource]:
    sources: dict[str, MigratedSource] = {}
    for secret, (recorded_key, path) in recorded.items():
        sources[secret] = MigratedSource(
            recorded_key=recorded_key,
            path=str(path.expanduser().resolve()),
            sha256=hashlib.sha256(payloads[secret]).hexdigest(),
        )
    return sources


def _delete_store_secrets(store_id: str) -> None:
    if not store_id or not probe_keychain().available:
        return
    adapter = KeychainAdapter(open_keychain(), store_id=store_id)
    for name in (SECRET_SIMPLELOGIN_API_KEY, SECRET_GMAIL_OAUTH_TOKEN, SECRET_GMAIL_REFRESH_CACHE):
        try:
            adapter.delete(name)
        except SecretStoreError:
            pass


def migrate_to_keychain(
    workspace: Path,
    *,
    environ: Mapping[str, str] | None = None,
    dotenv: Mapping[str, str] | None = None,
) -> MigrationResult:
    ws = require_workspace_arg(workspace)
    require_identities_yaml(ws)
    env_file = dotenv if dotenv is not None else _load_workspace_dotenv(ws)
    assert_no_pr64_artifacts(ws, environ=environ, dotenv=env_file, include_global=True)
    if not probe_keychain().available:
        raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
    keychain_self_test()
    with declaration_lock(ws):
        declaration = load_declaration(ws)
        if declaration.pending is not None and declaration.pending.to != BACKEND_KEYCHAIN:
            raise SecretStoreError(MIGRATION_PENDING)
        if declaration.backend == BACKEND_KEYCHAIN and declaration.pending is None:
            raise SecretStoreError(ALREADY_KEYCHAIN)
        if declaration.is_keychain_read and declaration.pending is None:
            raise SecretStoreError(ALREADY_KEYCHAIN)
        recorded = _in_scope_recorded(ws)
        if not recorded:
            raise SecretStoreError(EMPTY_MIGRATE)
        _cross_check_migrate_channels(ws, recorded, environ=environ, dotenv=env_file)
        payloads = {secret: _read_migrate_source(secret, path) for secret, (_key, path) in recorded.items()}
        sources = _sources_from_recorded(recorded, payloads)
        if declaration.pending is not None:
            store_id = declaration.pending.store_id or new_store_id()
            prior = declaration.pending.prior_backend
        else:
            store_id = new_store_id()
            prior = "F" if declaration.backend == BACKEND_FILE else "U"
        journal = Declaration(
            workspace=ws,
            backend=declaration.backend,
            store_id=declaration.store_id,
            managed=declaration.managed,
            migrated_from=declaration.migrated_from,
            pending=PendingMigration(
                to=BACKEND_KEYCHAIN,
                store_id=store_id,
                prior_backend=prior,
                sources=sources,
            ),
            created_for_realpath_sha256=declaration.created_for_realpath_sha256
            or workspace_identity_digest(ws),
        )
        save_declaration(journal)
        adapter = KeychainAdapter(open_keychain(), store_id=store_id)
        migrated: list[str] = []
        unchanged: list[str] = []
        for secret, payload in payloads.items():
            current = adapter.get(secret)
            if current == payload:
                unchanged.append(secret)
                continue
            adapter.put(secret, payload, overwrite=True)
            migrated.append(secret)
        for secret, (_key, path) in recorded.items():
            again = _read_migrate_source(secret, path)
            if hashlib.sha256(again).hexdigest() != sources[secret].sha256:
                raise SecretStoreError("SECRET_BACKEND_SOURCE_CHANGED: source changed during migrate")
        committed = Declaration(
            workspace=ws,
            backend=BACKEND_KEYCHAIN,
            store_id=store_id,
            managed=MANAGED_SECRETS,
            migrated_from=sources,
            pending=None,
            created_for_realpath_sha256=journal.created_for_realpath_sha256,
        )
        save_declaration(committed)
        return MigrationResult(
            backend=BACKEND_KEYCHAIN,
            migrated=tuple(migrated),
            unchanged=tuple(unchanged),
        )


def migrate_to_file(
    workspace: Path,
    *,
    overwrite: bool = False,
    environ: Mapping[str, str] | None = None,
    dotenv: Mapping[str, str] | None = None,
) -> MigrationResult:
    ws = require_workspace_arg(workspace)
    require_identities_yaml(ws)
    env_file = dotenv if dotenv is not None else _load_workspace_dotenv(ws)
    assert_no_pr64_artifacts(ws, environ=environ, dotenv=env_file, include_global=True)
    if not probe_keychain().available:
        raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
    with declaration_lock(ws):
        declaration = load_declaration(ws)
        if declaration.pending is not None and declaration.pending.to != BACKEND_FILE:
            raise SecretStoreError(MIGRATION_PENDING)
        if declaration.backend != BACKEND_KEYCHAIN and (
            declaration.pending is None or declaration.pending.prior_backend != "K"
        ):
            raise SecretStoreError(
                "SECRET_BACKEND_NOT_KEYCHAIN: workspace is not a keychain backend"
            )
        store_id = declaration.store_id or (
            declaration.pending.store_id if declaration.pending else ""
        )
        if not store_id:
            raise SecretStoreError(DECLARATION_INVALID)
        sources = declaration.migrated_from or (
            declaration.pending.sources if declaration.pending else {}
        )
        if not sources:
            raise SecretStoreError(MISSING_MIGRATED_FROM)
        from aliaster.credential_files import (
            _merge_registration_paths,
            stored_credential_files_from_workspace,
        )

        recorded = _merge_registration_paths(ws, stored_credential_files_from_workspace(ws))
        adapter = KeychainAdapter(open_keychain(), store_id=store_id)
        journal = Declaration(
            workspace=ws,
            backend=BACKEND_KEYCHAIN,
            store_id=store_id,
            managed=declaration.managed,
            migrated_from=dict(sources),
            pending=PendingMigration(
                to=BACKEND_FILE,
                store_id=store_id,
                prior_backend="K",
                sources=dict(sources),
            ),
            created_for_realpath_sha256=declaration.created_for_realpath_sha256
            or workspace_identity_digest(ws),
        )
        save_declaration(journal)
        migrated: list[str] = []
        unchanged: list[str] = []
        for secret, source in sources.items():
            expected_key = (
                ENV_SIMPLELOGIN if secret == SECRET_SIMPLELOGIN_API_KEY else ENV_GMAIL_TOKEN
            )
            raw = str(recorded.get(expected_key) or "").strip()
            if secret == SECRET_SIMPLELOGIN_API_KEY and not raw:
                raw = str(recorded.get(ENV_SIMPLELOGIN_FILE) or "").strip()
            if not raw or not _same_recorded_path(raw, source.path):
                raise SecretStoreError(UNRECORDED_SOURCE)
            payload = adapter.get(secret)
            if payload is None:
                raise SecretStoreError(KEYCHAIN_OPERATION_FAILED)
            target = Path(source.path).expanduser()
            existing = read_private_file(target, exact_mode=True, require_closed_dir=False)
            if existing is not None:
                if existing == payload:
                    unchanged.append(secret)
                    continue
                if not overwrite:
                    raise SecretStoreError(
                        "SECRET_BACKEND_EXISTS: target file differs; pass --overwrite"
                    )
            write_private_file(
                target,
                payload,
                overwrite=existing is not None,
                require_closed_dir=False,
            )
            verify = read_private_file(target, exact_mode=True, require_closed_dir=False)
            if verify != payload:
                raise SecretStoreError(_STORAGE_ERROR)
            migrated.append(secret)
        committed = Declaration(
            workspace=ws,
            backend=BACKEND_FILE,
            store_id=None,
            managed=(),
            migrated_from=dict(sources),
            pending=None,
            created_for_realpath_sha256=journal.created_for_realpath_sha256,
        )
        save_declaration(committed)
        return MigrationResult(
            backend=BACKEND_FILE,
            migrated=tuple(migrated),
            unchanged=tuple(unchanged),
        )


def migrate_abort(
    workspace: Path,
    *,
    environ: Mapping[str, str] | None = None,
    dotenv: Mapping[str, str] | None = None,
) -> Declaration:
    ws = require_workspace_arg(workspace)
    require_identities_yaml(ws)
    env_file = dotenv if dotenv is not None else _load_workspace_dotenv(ws)
    assert_no_pr64_artifacts(ws, environ=environ, dotenv=env_file, include_global=True)
    with declaration_lock(ws):
        declaration = load_declaration(ws)
        if declaration.pending is None:
            raise SecretStoreError(
                "SECRET_BACKEND_NO_PENDING: no migration is pending"
            )
        pending = declaration.pending
        if pending.to == BACKEND_KEYCHAIN and pending.store_id:
            _delete_store_secrets(pending.store_id)
        if pending.prior_backend == "U":
            delete_declaration(ws)
            return undeclared_declaration(ws)
        if pending.prior_backend == "F":
            restored = Declaration(
                workspace=ws,
                backend=BACKEND_FILE,
                store_id=None,
                managed=(),
                migrated_from=declaration.migrated_from,
                pending=None,
                created_for_realpath_sha256=declaration.created_for_realpath_sha256,
            )
            save_declaration(restored)
            return restored
        restored = Declaration(
            workspace=ws,
            backend=BACKEND_KEYCHAIN,
            store_id=declaration.store_id or pending.store_id,
            managed=MANAGED_SECRETS,
            migrated_from=declaration.migrated_from,
            pending=None,
            created_for_realpath_sha256=declaration.created_for_realpath_sha256,
        )
        save_declaration(restored)
        return restored


def describe_secret_store(
    workspace: Path,
    *,
    environ: Mapping[str, str] | None = None,
    dotenv: Mapping[str, str] | None = None,
) -> SecretStoreDescription:
    ws = require_workspace_arg(workspace)
    require_identities_yaml(ws)
    env_file = dotenv if dotenv is not None else _load_workspace_dotenv(ws)
    assert_no_pr64_artifacts(ws, environ=environ, dotenv=env_file, include_global=True)
    declaration = load_declaration(ws)
    probe = probe_keychain()
    stale = tuple(sorted(declaration.migrated_from)) if declaration.backend == BACKEND_KEYCHAIN else ()
    mismatch = bool(
        declaration.created_for_realpath_sha256
        and declaration.created_for_realpath_sha256 != workspace_identity_digest(ws)
    )
    pending = None
    if declaration.pending is not None:
        pending = f"{declaration.pending.prior_backend}->{declaration.pending.to}"
    return SecretStoreDescription(
        backend=declaration.state,
        keychain_available=probe.available,
        keychain_backend=probe.backend,
        pending=pending,
        managed=declaration.managed,
        stale_sources=stale,
        store_id_mismatch=mismatch,
    )


def _simplelogin_process_conflicts(declaration: Declaration, current: object) -> bool:
    """True when a process/.env SimpleLogin value differs from the keychain.

    A matching value is the MCP/runtime injection, not a second source —
    the same rule as ``resolve_simplelogin_key``.
    """
    try:
        adapter = KeychainAdapter(open_keychain(), store_id=declaration.store_id or "")
        data = adapter.get(SECRET_SIMPLELOGIN_API_KEY)
    except SecretStoreError:
        return True
    if data is None:
        return True
    try:
        text = data.decode("utf-8").strip()
    except UnicodeError:
        return True
    return text != str(current).strip()


def inspect_secret_backend(
    workspace: Path | None,
    *,
    environ: Mapping[str, str] | None = None,
    dotenv: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Doctor-facing summary. Names only — never values or paths."""
    if workspace is None:
        return {"state": "undeclared", "keychain_available": probe_keychain().available}
    try:
        declaration = load_declaration(workspace)
    except SecretStoreError as exc:
        return {
            "state": "invalid",
            "error": exc.code,
            "keychain_available": probe_keychain().available,
        }
    probe = probe_keychain()
    conflicts: list[str] = []
    if declaration.is_keychain_read:
        for name in (ENV_SIMPLELOGIN, ENV_SIMPLELOGIN_FILE, ENV_GMAIL_TOKEN, ENV_GMAIL_CACHE, ENV_GAC):
            declared, current = _declared_name(name, environ, dotenv)
            if not declared or not str(current).strip():
                if declared and name in {ENV_SIMPLELOGIN, ENV_GMAIL_TOKEN} and not str(current).strip():
                    continue
                if declared and not str(current).strip():
                    continue
            if name == ENV_SIMPLELOGIN and declared and str(current).strip():
                if _simplelogin_process_conflicts(declaration, current):
                    conflicts.append(name)
            elif name == ENV_SIMPLELOGIN_FILE and declared and str(current).strip():
                if not _migrated_path_matches(declaration, SECRET_SIMPLELOGIN_API_KEY, current):
                    conflicts.append(name)
            elif name == ENV_GMAIL_TOKEN and declared and str(current).strip():
                if not _migrated_path_matches(declaration, SECRET_GMAIL_OAUTH_TOKEN, current):
                    conflicts.append(name)
            elif name in {ENV_GMAIL_CACHE, ENV_GAC} and declared and str(current).strip():
                conflicts.append(name)
    return {
        "state": declaration.state,
        "pending": None
        if declaration.pending is None
        else f"{declaration.pending.prior_backend}->{declaration.pending.to}",
        "keychain_available": probe.available,
        "stale_sources": sorted(declaration.migrated_from)
        if declaration.backend == BACKEND_KEYCHAIN
        else [],
        "conflicts": conflicts,
        "store_id_mismatch": bool(
            declaration.created_for_realpath_sha256
            and declaration.created_for_realpath_sha256 != workspace_identity_digest(workspace)
        ),
        "refresh_cache_unpersisted": False,
    }


def maybe_git_declaration_hint(workspace: Path) -> str | None:
    current = _resolve_path(Path(workspace))
    for part in (current, *current.parents):
        if (part / ".git").exists():
            return (
                "note: .aliaster-secrets.json is inside a git work tree; "
                "the file has no secret values but includes path digests — "
                "consider adding it to .gitignore"
            )
    return None


def write_authorized_user_to_keychain(
    workspace: Path,
    data: bytes,
    *,
    overwrite: bool = False,
) -> None:
    """Replace the Gmail seed and drop the derived cache. Caller holds no lock."""
    with declaration_lock(workspace):
        declaration = load_declaration(workspace)
        if not declaration.is_keychain_read or not declaration.store_id:
            raise SecretStoreError(UNDECLARED_WRITE)
        adapter = _require_keychain_declaration(declaration)
        adapter.put(SECRET_GMAIL_OAUTH_TOKEN, data, overwrite=overwrite)
        adapter.delete(SECRET_GMAIL_REFRESH_CACHE)


def keychain_has_gmail_seed(workspace: Path) -> bool:
    declaration = load_declaration(workspace)
    if not declaration.is_keychain_read or not declaration.store_id:
        return False
    if not probe_keychain().available:
        raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
    adapter = KeychainAdapter(open_keychain(), store_id=declaration.store_id)
    return adapter.get(SECRET_GMAIL_OAUTH_TOKEN) is not None
