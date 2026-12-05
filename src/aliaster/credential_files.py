"""Secret-safe credential file resolution for local MCP / stdio hosts.

Cursor ``install-mcp`` writes only ``ALIASTER_CONFIG`` / ``ALIASTER_CASES`` /
``ALIASTER_AGENT``. Vault hosts inject ``${secret:ENV}`` / ``${secret_file:ENV}``
at process launch. A local stdio host does neither, so credentials are
resolved from non-secret *file paths*.

Precedence (first match wins; conflicting paths fail closed):

1. Explicit process environment values, including an empty value (deny /
   do not fill from files).
2. Workspace ``.env`` non-empty values. Empty ``KEY=`` / ``KEY=""`` are
   omitted by :func:`load_dotenv` and do not mask process env.
3. Explicit ``*_FILE`` / path-env pointer.
4. Template ``state.json`` ``selections.credential_files`` and workspace
   ``.aliaster/mcp-registration.json`` ``credential_files``. Conflicting
   paths for the same env name fail closed. Matching paths are accepted.
   A raw secret value and a readable ``*_FILE`` that contain different
   secrets also fail closed. Matching values are accepted.
5. Well-known files under ``$XDG_CONFIG_HOME/aliaster`` (or
   ``~/.config/aliaster``), **only** for Transport *path* credentials
   (``GMAIL_OAUTH_TOKEN_PATH`` and friends) that this workspace actually
   configures. AliasProvider secret-value files such as
   ``simplelogin-api-key`` are **not** read from the well-known directory
   because they are not bound to an account. Unused well-known files are
   ignored so a world-readable addy key cannot abort a SimpleLogin+Gmail
   deployment. The global well-known Gmail token path is never persisted
   into ``state.json`` or MCP registration.

Every credential file is opened with ``O_NOFOLLOW`` and checked via
``fstat`` on that fd: regular file, owner ``== os.getuid()``, and no
group/world bits (0600 or stricter). The parent directory must be a
non-symlink directory owned by the current user with no group/world write.
Ancestor directories must not be world-writable unless the sticky bit is
set. Well-known and fallback files must not be symlinks. An explicit
operator-set ``GMAIL_OAUTH_TOKEN_PATH`` (or ``GOOGLE_APPLICATION_CREDENTIALS``
when it is the Gmail-token fallback) may be a host-injected symlink:
Aliaster resolves the last hop, then applies the same owner/mode/ancestor
checks on the target and reads that file via its fd. ``GOOGLE_APPLICATION_CREDENTIALS``
is a Gmail-token fallback only: known Gmail identity, ``GMAIL_OAUTH_TOKEN_PATH``
absent from env/dotenv/registration/state (empty is deny), and (for resolve)
no well-known ``gmail-token.json``. Standalone callers without a workspace
never touch GAC. Error text names the
environment variable and never includes file contents or paths. When an
explicit ``environ`` mapping is passed (even ``{}``), resolution never
reads ``os.environ`` for values or ``*_FILE`` pointers. An explicit empty
process value still denies file fill.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from aliaster.exceptions import IdentityConfigError
from aliaster.slctl.config import load_dotenv
from aliaster.credential_contract import (
    ENCRYPTED_FILE_VAULT_ENV_NAMES,
    ENCRYPTED_TEXT_VAULT_ENV_NAMES,
    PROVIDER_VAULT_ENV_KEYS,
    TRANSPORT_VAULT_ENV_KEYS,
)

REGISTRATION_RELATIVE = Path(".aliaster") / "mcp-registration.json"

# Env names whose process value *is* the secret (read from a file).
SECRET_VALUE_ENV: frozenset[str] = frozenset(ENCRYPTED_TEXT_VAULT_ENV_NAMES)

GMAIL_TOKEN_PATH_ENV = "GMAIL_OAUTH_TOKEN_PATH"
GOOGLE_APPLICATION_CREDENTIALS_ENV = "GOOGLE_APPLICATION_CREDENTIALS"

# Env names whose process value is a path to a secret-bearing file.
SECRET_PATH_ENV: frozenset[str] = frozenset(ENCRYPTED_FILE_VAULT_ENV_NAMES) | frozenset(
    {GOOGLE_APPLICATION_CREDENTIALS_ENV}
)

GMAIL_CREDENTIALS_CHANGED_MESSAGE = (
    "Gmail credentials changed; reprove-binding (or preflight/finalize) is required"
)
GMAIL_ACCOUNT_MISMATCH_MESSAGE = (
    "Gmail credential does not match the bound mailbox account"
)
GMAIL_CREDENTIAL_UNRESOLVED_MESSAGE = (
    "Gmail credential is configured but the token path could not be resolved"
)

RESOLVABLE_ENV: frozenset[str] = SECRET_VALUE_ENV | SECRET_PATH_ENV

# Non-secret path env that points at a file containing SECRET_VALUE_ENV material.
FILE_POINTER_ENV: dict[str, str] = {
    "SIMPLELOGIN_API_KEY": "SIMPLELOGIN_API_KEY_FILE",
    "ADDY_API_KEY": "ADDY_API_KEY_FILE",
    "CLOUDFLARE_API_TOKEN": "CLOUDFLARE_API_TOKEN_FILE",
    "ALIASTER_GRAPH_TOKEN": "ALIASTER_GRAPH_TOKEN_FILE",
    "ALIASTER_IMAP_SMTP_PASSWORD": "ALIASTER_IMAP_SMTP_PASSWORD_FILE",
}

WELL_KNOWN_FILENAMES: dict[str, str] = {
    "SIMPLELOGIN_API_KEY": "simplelogin-api-key",
    "ADDY_API_KEY": "addy-api-key",
    "CLOUDFLARE_API_TOKEN": "cloudflare-api-token",
    "GMAIL_OAUTH_TOKEN_PATH": "gmail-token.json",
    "ALIASTER_GRAPH_TOKEN": "graph-token",
    "ALIASTER_IMAP_SMTP_PASSWORD": "imap-smtp-password",
    "ALIASTER_HIMALAYA_CONFIG": "himalaya.toml",
}

# Keys allowed in persisted template state (SIMPLELOGIN_API_KEY itself is forbidden).
STATE_FILE_KEYS: dict[str, str] = {
    "SIMPLELOGIN_API_KEY_FILE": "SIMPLELOGIN_API_KEY",
    "ADDY_API_KEY_FILE": "ADDY_API_KEY",
    "CLOUDFLARE_API_TOKEN_FILE": "CLOUDFLARE_API_TOKEN",
    "ALIASTER_GRAPH_TOKEN_FILE": "ALIASTER_GRAPH_TOKEN",
    "ALIASTER_IMAP_SMTP_PASSWORD_FILE": "ALIASTER_IMAP_SMTP_PASSWORD",
    "GMAIL_OAUTH_TOKEN_PATH": "GMAIL_OAUTH_TOKEN_PATH",
    "GOOGLE_APPLICATION_CREDENTIALS": "GOOGLE_APPLICATION_CREDENTIALS",
    "ALIASTER_HIMALAYA_CONFIG": "ALIASTER_HIMALAYA_CONFIG",
}

_CAPTURE_PATH_ENV: tuple[str, ...] = (
    "GMAIL_OAUTH_TOKEN_PATH",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "ALIASTER_HIMALAYA_CONFIG",
    "SIMPLELOGIN_API_KEY_FILE",
    "ADDY_API_KEY_FILE",
    "CLOUDFLARE_API_TOKEN_FILE",
    "ALIASTER_GRAPH_TOKEN_FILE",
    "ALIASTER_IMAP_SMTP_PASSWORD_FILE",
)

_TRUTHY = frozenset({"1", "true", "yes", "on"})


def default_credential_dir() -> Path:
    """``$XDG_CONFIG_HOME/aliaster`` or ``~/.config/aliaster``."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "aliaster"
    return Path.home() / ".config" / "aliaster"


def well_known_credential_path(env_name: str) -> Path | None:
    filename = WELL_KNOWN_FILENAMES.get(env_name)
    if not filename:
        return None
    return default_credential_dir() / filename


def _expand_path(raw: str) -> Path:
    return Path(str(raw).strip()).expanduser()


def _is_placeholder(raw: str) -> bool:
    text = str(raw or "").strip()
    return text.startswith("${secret:") or text.startswith("${secret_file:")


def _file_pointer_raw(
    env_name: str,
    *,
    environ: Mapping[str, str] | None,
    dotenv: Mapping[str, str],
) -> str:
    """Non-secret ``*_FILE`` path from environ, else dotenv. Empty when absent."""
    pointer = FILE_POINTER_ENV.get(env_name)
    if not pointer:
        return ""
    pointer_declared, pointer_raw = _declared_env(pointer, environ)
    if not pointer_declared:
        pointer_raw = str(dotenv.get(pointer) or "")
    return str(pointer_raw or "").strip()


def _assert_raw_matches_file_pointer(
    env_name: str,
    raw_value: str,
    *,
    environ: Mapping[str, str] | None,
    dotenv: Mapping[str, str],
) -> None:
    """Fail closed when a raw secret and ``*_FILE`` resolve to different values.

    A missing pointer file is not a conflict (raw remains the live source).
    A present file still has to pass owner/mode/ancestor checks. Error text
    names the env var and never includes secret values or paths.
    """
    if env_name not in FILE_POINTER_ENV:
        return
    pointer_raw = _file_pointer_raw(env_name, environ=environ, dotenv=dotenv)
    if not pointer_raw or _is_placeholder(pointer_raw):
        return
    path = _expand_path(pointer_raw)
    try:
        os.lstat(path)
    except OSError:
        return
    file_value = _read_secret_file(path, env_name=env_name)
    if file_value != str(raw_value or "").strip():
        raise IdentityConfigError(f"{env_name} credential file sources conflict")


def _same_path(left: Path, right: Path) -> bool:
    try:
        return left.resolve() == right.resolve()
    except OSError:
        return os.path.normcase(os.path.normpath(str(left))) == os.path.normcase(
            os.path.normpath(str(right))
        )


def _assert_secret_ancestors(path: Path, *, env_name: str) -> None:
    """Reject an unsafe parent and world-writable-unsticky ancestors."""
    parent = path.parent
    current = parent
    first = True
    for _ in range(64):
        try:
            info = os.lstat(current)
        except OSError as exc:
            raise IdentityConfigError(
                f"{env_name} credential file is missing or unreadable"
            ) from exc
        mode = stat.S_IMODE(info.st_mode)
        if first:
            if stat.S_ISLNK(info.st_mode):
                raise IdentityConfigError(
                    f"{env_name} credential directory must not be a symlink"
                )
            if not stat.S_ISDIR(info.st_mode):
                raise IdentityConfigError(f"{env_name} credential directory is invalid")
            if info.st_uid != os.getuid():
                raise IdentityConfigError(
                    f"{env_name} credential directory is not owned by the current user"
                )
            if mode & 0o022:
                raise IdentityConfigError(
                    f"{env_name} credential directory is group- or world-writable"
                )
            first = False
        elif stat.S_ISDIR(info.st_mode) and (mode & 0o002) and not (mode & stat.S_ISVTX):
            raise IdentityConfigError(
                f"{env_name} credential directory is group- or world-writable"
            )
        if current.parent == current:
            return
        current = current.parent


def gmail_token_policy_env_name(env_name: str) -> str:
    """GAC-sourced Gmail tokens use the Gmail symlink and error-name policy."""
    if env_name == GOOGLE_APPLICATION_CREDENTIALS_ENV:
        return GMAIL_TOKEN_PATH_ENV
    return env_name


def _gmail_oauth_token_key_present(
    environ: Mapping[str, str] | None,
    dotenv: Mapping[str, str] | None = None,
    registration: Mapping[str, str] | None = None,
) -> bool:
    """True when a Gmail token is already declared (including empty deny).

    Registration / template-state ``credential_files`` count as declared so
    post-``install-mcp`` startup does not fall through to leftover ADC.
    """
    declared, current = _declared_env(GMAIL_TOKEN_PATH_ENV, environ)
    if declared and not _is_placeholder(current):
        return True
    if dotenv is not None and GMAIL_TOKEN_PATH_ENV in dotenv:
        dotenv_val = str(dotenv.get(GMAIL_TOKEN_PATH_ENV) or "")
        if not _is_placeholder(dotenv_val):
            return True
    if environ is not None and _process_empty_deny(GMAIL_TOKEN_PATH_ENV):
        return True
    if registration:
        raw = str(registration.get(GMAIL_TOKEN_PATH_ENV) or "").strip()
        if raw and not _is_placeholder(raw):
            return True
    return False


def _well_known_gmail_token_exists() -> bool:
    known = well_known_credential_path(GMAIL_TOKEN_PATH_ENV)
    if known is None:
        return False
    try:
        os.lstat(known)
    except OSError:
        return False
    return True


def consider_google_application_credentials(
    *,
    workspace: Path | None,
    environ: Mapping[str, str] | None = None,
    dotenv: Mapping[str, str] | None = None,
    selections: Mapping[str, Any] | None = None,
    gmail_transport: bool | None = None,
    registration: Mapping[str, str] | None = None,
) -> bool:
    """Whether ``GOOGLE_APPLICATION_CREDENTIALS`` may be a Gmail-token fallback.

    1. The effective transport is Gmail. A known workspace must configure
       Gmail for at least one identity (absent transport + no ``transports:``
       catalog defaults to Gmail; an explicit ``imap_smtp`` selector does
       not). ``workspace is None`` never considers GAC unless the caller
       already knows the driver is Gmail (``gmail_transport=True``).
    2. No Gmail token is already declared: process/``.env`` key (including
       empty deny), or a registration/state ``GMAIL_OAUTH_TOKEN_PATH``.
       An unexpanded ``${secret:…}`` / ``${secret_file:…}`` placeholder
       is absent, not an explicit-empty deny.
    3. For resolve/capture (not live mapping reads), the well-known
       ``gmail-token.json`` file does not exist.
    """
    if gmail_transport is False:
        return False
    if workspace is not None:
        from aliaster.secret_store import load_declaration

        if load_declaration(workspace).is_keychain_read:
            return False
    if workspace is None:
        if gmail_transport is not True:
            return False
    elif gmail_transport is not True and not workspace_configures_gmail_transport(
        workspace, selections=selections
    ):
        return False
    recorded = registration
    if recorded is None and workspace is not None:
        recorded = _recorded_credential_files(workspace)
    if _gmail_oauth_token_key_present(environ, dotenv, registration=recorded):
        return False
    if gmail_transport is not True and _well_known_gmail_token_exists():
        return False
    return True


def _non_placeholder_from_maps(
    name: str,
    source: Mapping[str, str],
    dotenv: Mapping[str, str] | None,
) -> str | None:
    """Stripped value from ``source`` then ``dotenv``.

    An unexpanded ``${secret:}`` / ``${secret_file:}`` placeholder in
    ``source`` is absent, not an explicit-empty deny: keep looking in
    ``dotenv``. ``None`` means absent after both maps (a later fallback
    such as GAC may still apply). ``""`` is an explicit empty deny on
    that map and must not fall through.
    """
    if name in source:
        raw = str(source.get(name) or "")
        if not _is_placeholder(raw):
            return raw.strip()
    if dotenv is not None and name in dotenv:
        raw = str(dotenv.get(name) or "")
        if not _is_placeholder(raw):
            return raw.strip()
    return None


def _workspace_dotenv(workspace: Path | None) -> dict[str, str]:
    """Load workspace ``.env`` when a workspace is given. Missing file is empty."""
    if workspace is None:
        return {}
    return load_dotenv(Path(workspace) / ".env")


def gmail_token_path_from_mapping(
    source: Mapping[str, str],
    *,
    workspace: Path | None = None,
    dotenv: Mapping[str, str] | None = None,
    selections: Mapping[str, Any] | None = None,
    gmail_transport: bool | None = None,
    registration: Mapping[str, str] | None = None,
) -> str:
    """Gmail token path from ``source``, then ``dotenv``. Never invents a well-known path.

    An unexpanded vault placeholder is absent, not an explicit-empty deny.
    """
    gmail = _non_placeholder_from_maps(GMAIL_TOKEN_PATH_ENV, source, dotenv)
    if gmail is not None:
        return gmail
    if not consider_google_application_credentials(
        workspace=workspace,
        environ=source,
        dotenv=dotenv,
        selections=selections,
        gmail_transport=gmail_transport,
        registration=registration,
    ):
        return ""
    gac = _non_placeholder_from_maps(
        GOOGLE_APPLICATION_CREDENTIALS_ENV, source, dotenv
    )
    return gac or ""


def _allow_gmail_symlink(path: Path, env_name: str) -> bool:
    """Host-injected Gmail token symlink: explicit path, not the well-known file.

    ``GOOGLE_APPLICATION_CREDENTIALS`` uses the same policy when it is the
    Gmail-token fallback (Gmail transport and ``GMAIL_OAUTH_TOKEN_PATH`` unset).
    """
    if gmail_token_policy_env_name(env_name) != GMAIL_TOKEN_PATH_ENV:
        return False
    known = well_known_credential_path(GMAIL_TOKEN_PATH_ENV)
    return known is None or not _same_path(path, known)


def _open_secret_fd(
    path: Path, *, env_name: str, allow_symlink: bool = False
) -> int:
    """Open ``path`` without following the final symlink; validate owner/mode.

    Checks ancestor directories via ``lstat`` then ``os.open`` with
    ``O_NOFOLLOW`` and ``fstat`` on that fd. When ``allow_symlink`` is set
    and ``path`` is a symlink, resolve the last hop and apply those checks
    to the target, then open the target with ``O_NOFOLLOW``.
    """
    open_path = path
    if allow_symlink:
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise IdentityConfigError(
                f"{env_name} credential file is missing or unreadable"
            ) from exc
        if stat.S_ISLNK(info.st_mode):
            try:
                open_path = path.resolve(strict=True)
            except OSError as exc:
                raise IdentityConfigError(
                    f"{env_name} credential file is missing or unreadable"
                ) from exc
    _assert_secret_ancestors(open_path, env_name=env_name)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(open_path, flags)
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.ELOOP:
            raise IdentityConfigError(
                f"{env_name} credential path must not be a symlink"
            ) from exc
        raise IdentityConfigError(
            f"{env_name} credential file is missing or unreadable"
        ) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise IdentityConfigError(
                f"{env_name} credential path is not a regular file"
            )
        if info.st_uid != os.getuid():
            raise IdentityConfigError(
                f"{env_name} credential file is not owned by the current user"
            )
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise IdentityConfigError(
                f"{env_name} credential file is group- or world-readable; "
                "mode must be 0600 or stricter"
            )
        return fd
    except Exception:
        os.close(fd)
        raise


def assert_secret_file_perms(
    path: Path, *, env_name: str, allow_symlink: bool | None = None
) -> None:
    """Reject missing, symlink, non-file, wrong-owner, or group/world-readable files.

    The error names ``env_name`` and never includes file contents. The path
    itself is omitted so host logs cannot leak operator home layout next to a
    secret-bearing filename. An explicit operator-set
    ``GMAIL_OAUTH_TOKEN_PATH`` may be a host-injected symlink; the resolved
    target still has to pass owner, mode, and ancestor checks.
    """
    follow = (
        _allow_gmail_symlink(path, env_name)
        if allow_symlink is None
        else allow_symlink
    )
    fd = _open_secret_fd(path, env_name=env_name, allow_symlink=follow)
    os.close(fd)


def _read_secret_file_bytes(
    path: Path, *, env_name: str, allow_symlink: bool | None = None
) -> bytes:
    """Read bounded bytes from the validated ``O_NOFOLLOW`` descriptor."""
    from aliaster.gmail_oauth import CREDENTIAL_FILE_MAX_BYTES

    follow = (
        _allow_gmail_symlink(path, env_name)
        if allow_symlink is None
        else allow_symlink
    )
    fd = _open_secret_fd(path, env_name=env_name, allow_symlink=follow)
    try:
        info = os.fstat(fd)
        if info.st_size > CREDENTIAL_FILE_MAX_BYTES:
            os.close(fd)
            raise IdentityConfigError(
                f"{env_name} credential file must be a readable regular file "
                "no larger than 1 MiB"
            )
        with os.fdopen(fd, "rb", closefd=True) as handle:
            data = handle.read(CREDENTIAL_FILE_MAX_BYTES + 1)
    except IdentityConfigError:
        raise
    except OSError as exc:
        raise IdentityConfigError(
            f"{env_name} credential file is missing or unreadable"
        ) from exc
    if len(data) > CREDENTIAL_FILE_MAX_BYTES:
        raise IdentityConfigError(
            f"{env_name} credential file must be a readable regular file "
            "no larger than 1 MiB"
        )
    return data


def _read_secret_file(path: Path, *, env_name: str) -> str:
    try:
        text = _read_secret_file_bytes(path, env_name=env_name).decode("utf-8")
    except UnicodeError as exc:
        raise IdentityConfigError(
            f"{env_name} credential file is missing or unreadable"
        ) from exc
    value = text.strip()
    if not value:
        raise IdentityConfigError(f"{env_name} credential file is empty")
    return value


def digest_secret_file(
    path: Path, *, env_name: str, allow_symlink: bool | None = None
) -> str:
    """SHA-256 hex of credential file bytes. Never returns file contents."""
    follow = (
        _allow_gmail_symlink(path, env_name)
        if allow_symlink is None
        else allow_symlink
    )
    fd = _open_secret_fd(path, env_name=env_name, allow_symlink=follow)
    try:
        with os.fdopen(fd, "rb", closefd=True) as handle:
            data = handle.read()
    except OSError as exc:
        raise IdentityConfigError(
            f"{env_name} credential file is missing or unreadable"
        ) from exc
    return hashlib.sha256(data).hexdigest()


def registration_credential_files(workspace: Path | None) -> dict[str, str]:
    """Env name → file path from the Aliaster MCP registration. Paths only."""
    if workspace is None:
        return {}
    path = Path(workspace) / REGISTRATION_RELATIVE
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError, UnicodeError):
        return {}
    if not isinstance(payload, dict):
        return {}
    raw = payload.get("credential_files")
    if not isinstance(raw, Mapping):
        return {}
    out: dict[str, str] = {}
    for key, value in raw.items():
        name = str(key or "").strip()
        text = str(value or "").strip()
        env_name = STATE_FILE_KEYS.get(name, name)
        if env_name not in RESOLVABLE_ENV or not text or _is_placeholder(text):
            continue
        out[env_name] = text
    return out


def stored_credential_files_from_workspace(workspace: Path | None) -> dict[str, str]:
    """Non-secret paths persisted on template state. Never secret values."""
    if workspace is None:
        return {}
    path = Path(workspace) / ".aliaster" / "state.json"
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError, UnicodeError):
        return {}
    if not isinstance(payload, dict):
        return {}
    selections = payload.get("selections")
    if not isinstance(selections, Mapping):
        return {}
    raw = selections.get("credential_files")
    if not isinstance(raw, Mapping):
        return {}
    return {
        str(k): str(v)
        for k, v in raw.items()
        if str(k).strip() and str(v).strip() and not _is_placeholder(str(v))
    }


def selections_from_workspace(workspace: Path | None) -> dict[str, Any]:
    """Template selections from ``state.json``. Empty when absent or unreadable."""
    if workspace is None:
        return {}
    path = Path(workspace) / ".aliaster" / "state.json"
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError, UnicodeError):
        return {}
    if not isinstance(payload, dict):
        return {}
    selections = payload.get("selections")
    if not isinstance(selections, Mapping):
        return {}
    return dict(selections)


def state_paths_to_env_files(stored: Mapping[str, Any] | None) -> dict[str, str]:
    """Map template-state credential_files keys onto resolvable env names."""
    out: dict[str, str] = {}
    for key, value in dict(stored or {}).items():
        env_name = STATE_FILE_KEYS.get(str(key).strip())
        text = str(value or "").strip()
        if not env_name or not text or _is_placeholder(text):
            continue
        out[env_name] = text
    return out


def capture_credential_file_paths(
    environ: Mapping[str, str] | None,
    *,
    existing: Mapping[str, str] | None = None,
    dotenv_path: Path | None = None,
    workspace: Path | None = None,
    selections: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    """Record non-secret credential *paths* from environ and workspace ``.env``.

    Explicit empty values (process or the given mapping) deny capture from
    ``.env``. The global well-known Gmail token path is never persisted.
    """
    source: Mapping[str, str] = environ if environ is not None else os.environ
    stored = {
        str(k): str(v)
        for k, v in dict(existing or {}).items()
        if str(k).strip() and str(v).strip() and not _is_placeholder(str(v))
    }
    env_file = (
        Path(dotenv_path)
        if dotenv_path is not None
        else (Path(workspace) / ".env" if workspace is not None else None)
    )
    dotenv = load_dotenv(env_file) if env_file is not None else {}
    consider_gac = consider_google_application_credentials(
        workspace=workspace,
        environ=source,
        dotenv=dotenv,
        selections=selections,
    )
    if not consider_gac:
        stored.pop(GOOGLE_APPLICATION_CREDENTIALS_ENV, None)
    for env_name in _CAPTURE_PATH_ENV:
        if _process_empty_deny(env_name):
            continue
        declared = env_name in source
        raw = str(source.get(env_name) or "").strip()
        if declared and not raw:
            continue
        if not raw:
            raw = str(dotenv.get(env_name) or "").strip()
        if not raw or _is_placeholder(raw):
            continue
        if env_name == GOOGLE_APPLICATION_CREDENTIALS_ENV and not consider_gac:
            continue
        path = _expand_path(raw)
        # Never persist the global well-known Gmail token into state/registration.
        known = well_known_credential_path(env_name)
        if known is not None and _same_path(path, known):
            continue
        stored[env_name] = str(path)
    return stored


def merge_dotenv_path_vars(
    target: dict[str, str],
    dotenv: Mapping[str, str],
    *,
    workspace: Path | None = None,
    selections: Mapping[str, Any] | None = None,
) -> None:
    """Copy non-secret path / ``*_FILE`` vars from ``dotenv`` into ``target``.

    Process-empty deny and a key already present on ``target`` (including
    an explicit empty value) win. Secret *values* are not copied.
    ``GOOGLE_APPLICATION_CREDENTIALS`` follows
    :func:`consider_google_application_credentials`, including ``selections``
    so first ``select_mail_binding`` (no ``identities.yaml`` yet) can still
    merge GAC from ``.env``.
    """
    for env_name in _CAPTURE_PATH_ENV:
        if _process_empty_deny(env_name):
            continue
        if env_name in target:
            continue
        raw = str(dotenv.get(env_name) or "").strip()
        if not raw or _is_placeholder(raw):
            continue
        if env_name == GOOGLE_APPLICATION_CREDENTIALS_ENV:
            if not consider_google_application_credentials(
                workspace=workspace,
                environ=target,
                dotenv=dotenv,
                selections=selections,
            ):
                continue
        target[env_name] = raw


def registration_files_from_state(stored: Mapping[str, str] | None) -> dict[str, str]:
    """Workspace registration shape: secret env name → path."""
    return state_paths_to_env_files(stored)


def _required_file(path: Path, *, env_name: str, required: bool) -> Path | None:
    try:
        info = os.lstat(path)
    except OSError:
        if required:
            raise IdentityConfigError(
                f"{env_name} credential file is missing or unreadable"
            )
        return None
    if stat.S_ISLNK(info.st_mode):
        if _allow_gmail_symlink(path, env_name):
            return path
        raise IdentityConfigError(f"{env_name} credential path must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        if required:
            raise IdentityConfigError(
                f"{env_name} credential path is not a regular file"
            )
        return None
    return path


def _declared_env(
    name: str, environ: Mapping[str, str] | None
) -> tuple[bool, str]:
    """Whether the *given* environ has ``name``, even when the value is empty.

    ``environ is None`` means the process environment. An explicit mapping
    (including ``{}``) never falls through to ``os.environ``.
    """
    if environ is not None:
        if name in environ:
            return True, str(environ.get(name) or "")
        return False, ""
    if name in os.environ:
        return True, os.environ[name]
    return False, ""


def _process_empty_deny(name: str) -> bool:
    """Explicit empty process values deny file fill even for other environ maps."""
    return name in os.environ and not str(os.environ.get(name) or "").strip()


def _driver_to_provider_env(driver: str) -> str | None:
    key = str(driver or "").strip().lower()
    if key in PROVIDER_VAULT_ENV_KEYS:
        return PROVIDER_VAULT_ENV_KEYS[key]
    from aliaster.alias_provider import DRIVER_ALIASES

    mapped = DRIVER_ALIASES.get(key)
    if mapped and mapped in PROVIDER_VAULT_ENV_KEYS:
        return PROVIDER_VAULT_ENV_KEYS[mapped]
    return None


def _driver_to_transport_env(driver: str) -> str | None:
    key = str(driver or "").strip().lower()
    if key in TRANSPORT_VAULT_ENV_KEYS:
        return TRANSPORT_VAULT_ENV_KEYS[key]
    from aliaster.transport import DRIVER_ALIASES

    mapped = DRIVER_ALIASES.get(key)
    if mapped and mapped in TRANSPORT_VAULT_ENV_KEYS:
        return TRANSPORT_VAULT_ENV_KEYS[mapped]
    return None


def _effective_transport_env_name(
    transport_sel: str,
    *,
    catalog: Mapping[str, Any] | None,
) -> str | None:
    """Env name for one identity, matching :func:`aliaster.runtime.catalog_driver_for`.

    Absent selector + empty catalog defaults to Gmail. An explicit
    ``imap_smtp`` (or other non-Gmail) selector never becomes Gmail.
    """
    text = str(transport_sel or "").strip()
    catalog_map = catalog if isinstance(catalog, Mapping) else {}
    if not text:
        if catalog_map:
            return None
        return GMAIL_TOKEN_PATH_ENV
    if text in catalog_map:
        entry = catalog_map[text]
        if isinstance(entry, Mapping):
            return _driver_to_transport_env(str(entry.get("driver") or ""))
        return None
    if catalog_map:
        return None
    env_name = _driver_to_transport_env(text)
    if env_name:
        return env_name
    if text.lower().startswith("gmail"):
        return GMAIL_TOKEN_PATH_ENV
    return None


def _selections_fresh_skip(selected: Mapping[str, Any]) -> bool:
    """Template ``mode=skipped`` without retain: no Transport credentials."""
    mail_mode = str(selected.get("mail_binding_mode") or "").strip().lower()
    if mail_mode != "skipped":
        return False
    return not bool(selected.get("retain_existing"))


def _env_names_from_identities_yaml(
    workspace: Path | None,
    *,
    include_transport: bool = True,
) -> set[str]:
    """Infer resolvable env names from identities.yaml catalogs / selectors."""
    if workspace is None:
        return set()
    path = Path(workspace) / "identities.yaml"
    if not path.is_file():
        return set()
    try:
        import yaml
    except ImportError:
        return set()
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError, TypeError):
        return set()
    if not isinstance(doc, dict):
        return set()
    names: set[str] = set()
    raw_ap = doc.get("alias_providers")
    if isinstance(raw_ap, dict):
        for body in raw_ap.values():
            if isinstance(body, Mapping):
                env_name = _driver_to_provider_env(str(body.get("driver") or ""))
                if env_name:
                    names.add(env_name)
    raw_tr = doc.get("transports") if isinstance(doc.get("transports"), dict) else {}
    raw_mb = doc.get("mailboxes")

    def _add_identity(body: Mapping[str, Any]) -> None:
        alias_sel = str(body.get("alias_provider") or "").strip()
        if alias_sel:
            env_name = _driver_to_provider_env(alias_sel)
            if env_name:
                names.add(env_name)
            raw_ap_local = doc.get("alias_providers")
            if isinstance(raw_ap_local, dict) and alias_sel in raw_ap_local:
                entry = raw_ap_local[alias_sel]
                if isinstance(entry, Mapping):
                    env_name = _driver_to_provider_env(str(entry.get("driver") or ""))
                    if env_name:
                        names.add(env_name)
        if not include_transport:
            return
        env_name = _effective_transport_env_name(
            str(body.get("transport") or ""),
            catalog=raw_tr if isinstance(raw_tr, Mapping) else {},
        )
        if env_name:
            names.add(env_name)

    identities = doc.get("identities")
    if isinstance(identities, dict):
        for body in identities.values():
            if isinstance(body, Mapping):
                _add_identity(body)
    elif isinstance(identities, list):
        for item in identities:
            if isinstance(item, Mapping):
                _add_identity(item)
    elif identities is None and (raw_ap or raw_tr or raw_mb):
        pass
    return names


def configured_credential_env_names(
    workspace: Path | None,
    *,
    selections: Mapping[str, Any] | None = None,
    required_env: Iterable[str] | None = None,
) -> frozenset[str]:
    """Env names needed by the configured AliasProvider / Transport.

    Well-known fallback is limited to this set. When ``required_env`` is
    provided it is the sole source. Otherwise selections + identities.yaml
    are consulted. An empty result means no well-known scan.
    """
    if required_env is not None:
        return frozenset(
            str(name).strip()
            for name in required_env
            if str(name).strip() in RESOLVABLE_ENV
        )
    names: set[str] = set()
    selected = dict(selections or {})
    if not selected:
        selected = selections_from_workspace(workspace)
    provider = str(selected.get("provider") or "").strip()
    env_name = _driver_to_provider_env(provider)
    if env_name:
        names.add(env_name)
    fresh_skip = _selections_fresh_skip(selected)
    if not fresh_skip:
        driver = str(selected.get("transport_driver") or "").strip()
        if not driver:
            driver = str(selected.get("transport") or "").strip()
        env_name = _driver_to_transport_env(driver)
        if env_name:
            names.add(env_name)
    names.update(
        _env_names_from_identities_yaml(
            workspace, include_transport=not fresh_skip
        )
    )
    return frozenset(name for name in names if name in RESOLVABLE_ENV)


def workspace_configures_gmail_transport(
    workspace: Path | None,
    *,
    selections: Mapping[str, Any] | None = None,
    required_env: Iterable[str] | None = None,
) -> bool:
    """True when this workspace's AliasProvider/Transport catalog needs Gmail."""
    return GMAIL_TOKEN_PATH_ENV in configured_credential_env_names(
        workspace, selections=selections, required_env=required_env
    )


def explicit_process_credential_names(
    environ: Mapping[str, str] | None = None,
) -> frozenset[str]:
    """Resolvable env names present on the process/explicit environ (even empty)."""
    source: Mapping[str, str] = environ if environ is not None else os.environ
    return frozenset(name for name in RESOLVABLE_ENV if name in source)


def _candidate_env_names(
    *,
    required: frozenset[str],
    registration: Mapping[str, str],
    dotenv: Mapping[str, str],
    environ: Mapping[str, str] | None,
    workspace: Path | None = None,
    selections: Mapping[str, Any] | None = None,
) -> set[str]:
    candidates = set(required)
    for env_name, pointer in FILE_POINTER_ENV.items():
        declared, raw = _declared_env(pointer, environ)
        if declared or str(dotenv.get(pointer) or "").strip():
            candidates.add(env_name)
        elif raw.strip():
            candidates.add(env_name)
    for env_name in registration:
        if env_name in RESOLVABLE_ENV:
            candidates.add(env_name)
    for env_name in SECRET_PATH_ENV:
        if env_name == GOOGLE_APPLICATION_CREDENTIALS_ENV:
            continue
        if required and env_name not in required:
            continue
        declared, current = _declared_env(env_name, environ)
        if declared and current.strip() and not _is_placeholder(current):
            candidates.add(env_name)
        elif str(dotenv.get(env_name) or "").strip():
            candidates.add(env_name)
    consider_gac = consider_google_application_credentials(
        workspace=workspace,
        environ=environ,
        dotenv=dotenv,
        selections=selections,
        registration=registration,
    )
    if consider_gac:
        declared, current = _declared_env(GOOGLE_APPLICATION_CREDENTIALS_ENV, environ)
        if declared and current.strip() and not _is_placeholder(current):
            candidates.add(GOOGLE_APPLICATION_CREDENTIALS_ENV)
        elif str(dotenv.get(GOOGLE_APPLICATION_CREDENTIALS_ENV) or "").strip():
            candidates.add(GOOGLE_APPLICATION_CREDENTIALS_ENV)
        elif GOOGLE_APPLICATION_CREDENTIALS_ENV in registration:
            candidates.add(GOOGLE_APPLICATION_CREDENTIALS_ENV)
    else:
        candidates.discard(GOOGLE_APPLICATION_CREDENTIALS_ENV)
    if required:
        for name in list(candidates):
            if name not in SECRET_PATH_ENV:
                continue
            if name == GOOGLE_APPLICATION_CREDENTIALS_ENV and consider_gac:
                continue
            if name not in required:
                candidates.discard(name)
    return candidates


def _recorded_credential_files(workspace: Path | None) -> dict[str, str]:
    """Registration + state credential paths. Empty when unbound or unreadable."""
    if workspace is None:
        return {}
    persisted = stored_credential_files_from_workspace(workspace)
    try:
        return _merge_registration_paths(workspace, persisted)
    except IdentityConfigError:
        merged = dict(registration_credential_files(workspace))
        merged.update(state_paths_to_env_files(persisted))
        return merged


def _merge_registration_paths(
    workspace: Path | None,
    persisted: Mapping[str, str],
) -> dict[str, str]:
    """Combine registration + state paths; conflicting paths fail closed."""
    registration = registration_credential_files(workspace)
    state_files = state_paths_to_env_files(persisted)
    for env_name in sorted(set(registration) & set(state_files)):
        left = _expand_path(registration[env_name])
        right = _expand_path(state_files[env_name])
        if not _same_path(left, right):
            raise IdentityConfigError(f"{env_name} credential file sources conflict")
    merged = dict(registration)
    merged.update(state_files)
    return merged


def resolve_credential_environ(
    *,
    workspace: Path | None = None,
    dotenv_path: Path | None = None,
    environ: Mapping[str, str] | None = None,
    stored_paths: Mapping[str, str] | None = None,
    selections: Mapping[str, Any] | None = None,
    required_env: Iterable[str] | None = None,
    errors: dict[str, str] | None = None,
) -> dict[str, str]:
    """Resolve file-backed credentials for env names that are not declared.

    An explicit process/``environ`` key — including an empty string — wins
    and is never filled from a file. When ``environ`` is an explicit mapping
    (including ``{}``) this never reads ``os.environ`` for values or
    ``*_FILE`` pointers. An explicit empty process value still denies file
    fill. ``SECRET_PATH_ENV`` values that are already set are still
    permission-checked. Secret *values* are present only for
    ``SECRET_VALUE_ENV`` names and must not be logged.

    When ``errors`` is provided, per-env failures are recorded there and
    other names keep resolving. Otherwise the first failure is raised.
    """
    env_file = (
        Path(dotenv_path)
        if dotenv_path is not None
        else (Path(workspace) / ".env" if workspace is not None else Path.cwd() / ".env")
    )
    dotenv = load_dotenv(env_file)
    from aliaster.secret_store import (
        KEYCHAIN_UNAVAILABLE,
        SecretStoreError,
        load_declaration,
        probe_keychain,
        resolve_simplelogin_key,
    )

    if workspace is None and required_env is None:
        required = frozenset(RESOLVABLE_ENV)
    else:
        required = configured_credential_env_names(
            workspace, selections=selections, required_env=required_env
        )
    keychain_names: set[str] = set()
    resolved: dict[str, str] = {}
    if workspace is not None:
        declaration = load_declaration(workspace)
        if declaration.is_keychain_read:
            if not probe_keychain().available:
                if errors is None:
                    raise SecretStoreError(KEYCHAIN_UNAVAILABLE)
                errors["secret_store"] = KEYCHAIN_UNAVAILABLE
                return {}
            keychain_names = {
                "SIMPLELOGIN_API_KEY",
                GMAIL_TOKEN_PATH_ENV,
                GOOGLE_APPLICATION_CREDENTIALS_ENV,
            }
            try:
                sl_key = (
                    resolve_simplelogin_key(
                        workspace=workspace, environ=environ, dotenv=dotenv
                    )
                    if "SIMPLELOGIN_API_KEY" in required
                    else None
                )
            except IdentityConfigError as exc:
                if errors is None:
                    raise
                errors["SIMPLELOGIN_API_KEY"] = str(exc)
                sl_key = None
            if sl_key is not None:
                resolved["SIMPLELOGIN_API_KEY"] = sl_key
    persisted = (
        dict(stored_paths)
        if stored_paths is not None
        else stored_credential_files_from_workspace(workspace)
    )
    try:
        registration = _merge_registration_paths(workspace, persisted)
    except IdentityConfigError as exc:
        if errors is None:
            raise
        errors["credential_files"] = str(exc)
        registration = {}
    candidates = _candidate_env_names(
        required=required,
        registration=registration,
        dotenv=dotenv,
        environ=environ,
        workspace=workspace,
        selections=selections,
    )
    for env_name in sorted(candidates):
        if env_name in keychain_names:
            continue
        try:
            chosen = _resolve_one_credential(
                env_name,
                environ=environ,
                dotenv=dotenv,
                registration=registration,
                required=required,
                workspace=workspace,
            )
        except IdentityConfigError as exc:
            if errors is None:
                raise
            errors[env_name] = str(exc)
            continue
        if chosen is None:
            continue
        try:
            if env_name in SECRET_PATH_ENV:
                assert_secret_file_perms(
                    chosen, env_name=gmail_token_policy_env_name(env_name)
                )
                resolved[env_name] = str(chosen)
            else:
                resolved[env_name] = _read_secret_file(chosen, env_name=env_name)
        except IdentityConfigError as exc:
            if errors is None:
                raise
            errors[env_name] = str(exc)
    return resolved


def resolved_credential_source(
    *,
    workspace: Path | None = None,
    dotenv_path: Path | None = None,
    environ: Mapping[str, str] | None = None,
    stored_paths: Mapping[str, str] | None = None,
    selections: Mapping[str, Any] | None = None,
    required_env: Iterable[str] | None = None,
    errors: dict[str, str] | None = None,
) -> dict[str, str]:
    """Compose dotenv + environ + file-backed credentials for gating.

    Same precedence and placeholder handling as
    :func:`resolve_credential_environ` / :func:`apply_credential_files_to_environ`.
    An explicit ``environ`` mapping (including ``{}``) is the injection
    boundary and does not read ``os.environ`` for values or ``*_FILE``
    pointers. ``environ is None`` uses the process environment over dotenv.
    When neither ``dotenv_path`` nor ``workspace`` is given, dotenv is not
    loaded (cwd ``.env`` is not consulted). Secret *values* are present
    only for ``SECRET_VALUE_ENV`` names and must not be logged.
    """
    from aliaster.slctl.config import merge_runtime_environ

    if dotenv_path is not None:
        env_file: Path | None = Path(dotenv_path)
    elif workspace is not None:
        env_file = Path(workspace) / ".env"
    else:
        env_file = None
    dotenv = load_dotenv(env_file) if env_file is not None else {}
    if environ is not None:
        source = {str(k): str(v) for k, v in dict(dotenv).items()}
        source.update({str(k): str(v) for k, v in dict(environ).items()})
        for key in RESOLVABLE_ENV:
            if _process_empty_deny(key):
                source[key] = ""
    else:
        source = merge_runtime_environ(dotenv, None)
    apply_dotenv = env_file if env_file is not None else Path("/.__aliaster_absent_dotenv__")
    apply_credential_files_to_environ(
        workspace=workspace,
        dotenv_path=apply_dotenv,
        environ=source,
        stored_paths=stored_paths if stored_paths is not None or workspace is not None else {},
        selections=selections,
        required_env=required_env,
        errors=errors,
    )
    return source


def _resolve_one_credential(
    env_name: str,
    *,
    environ: Mapping[str, str] | None,
    dotenv: Mapping[str, str],
    registration: Mapping[str, str],
    required: frozenset[str],
    workspace: Path | None,
) -> Path | None:
    policy_name = gmail_token_policy_env_name(env_name)
    declared, current = _declared_env(env_name, environ)
    if declared:
        if current.strip() and not _is_placeholder(current):
            if env_name in SECRET_PATH_ENV:
                assert_secret_file_perms(_expand_path(current), env_name=policy_name)
            else:
                _assert_raw_matches_file_pointer(
                    env_name, current, environ=environ, dotenv=dotenv
                )
            return None
        if not _is_placeholder(current):
            return None
    if environ is not None and _process_empty_deny(env_name):
        return None
    dotenv_val = str(dotenv.get(env_name) or "")
    if dotenv_val.strip() and not _is_placeholder(dotenv_val):
        if env_name in SECRET_PATH_ENV:
            assert_secret_file_perms(_expand_path(dotenv_val), env_name=policy_name)
        else:
            _assert_raw_matches_file_pointer(
                env_name, dotenv_val, environ=environ, dotenv=dotenv
            )
        return None
    pointer_path: Path | None = None
    pointer = FILE_POINTER_ENV.get(env_name)
    if pointer:
        pointer_declared, pointer_raw = _declared_env(pointer, environ)
        if not pointer_declared:
            pointer_raw = str(dotenv.get(pointer) or "")
        pointer_raw = str(pointer_raw or "").strip()
        if pointer_raw and not _is_placeholder(pointer_raw):
            pointer_path = _required_file(
                _expand_path(pointer_raw), env_name=policy_name, required=True
            )
        elif pointer_declared and not pointer_raw:
            return None
    registration_path: Path | None = None
    if env_name in registration:
        registration_path = _required_file(
            _expand_path(registration[env_name]),
            env_name=policy_name,
            required=True,
        )
    if pointer_path is not None and registration_path is not None:
        if not _same_path(pointer_path, registration_path):
            raise IdentityConfigError(
                f"{env_name} credential file sources conflict"
            )
        return pointer_path
    if pointer_path is not None:
        return pointer_path
    if registration_path is not None:
        return registration_path
    # AliasProvider secret-value files are not bound to an account. Template
    # workspaces must not adopt a global well-known key. Standalone skill
    # (no workspace) may still use the operator well-known files.
    allow_well_known = env_name in required and (
        env_name in SECRET_PATH_ENV or workspace is None
    )
    if allow_well_known:
        well_known = well_known_credential_path(env_name)
        if well_known is not None:
            return _required_file(well_known, env_name=policy_name, required=False)
    return None


def apply_credential_files_to_environ(
    *,
    workspace: Path | None = None,
    dotenv_path: Path | None = None,
    environ: dict[str, str] | None = None,
    stored_paths: Mapping[str, str] | None = None,
    selections: Mapping[str, Any] | None = None,
    required_env: Iterable[str] | None = None,
    refresh: bool = False,
    preserve: Iterable[str] | None = None,
    errors: dict[str, str] | None = None,
) -> tuple[str, ...]:
    """Fill undeclared credential env names from files. Returns names that were set.

    When ``environ`` is provided it is updated in place (tests / injected
    maps). Otherwise ``os.environ`` is updated. Keys present on the target
    (including explicit empty strings) are never overwritten unless
    ``refresh`` is set, in which case names outside ``preserve`` are
    dropped and re-resolved so in-place file rotation is visible.
    """
    target: dict[str, str] = environ if environ is not None else os.environ  # type: ignore[assignment]
    if refresh:
        keep = {str(name).strip() for name in (preserve or ()) if str(name).strip()}
        for name in list(RESOLVABLE_ENV):
            if name not in keep:
                target.pop(name, None)
    overlay = resolve_credential_environ(
        workspace=workspace,
        dotenv_path=dotenv_path,
        environ=target,
        stored_paths=stored_paths,
        selections=selections,
        required_env=required_env,
        errors=errors,
    )
    applied: list[str] = []
    for name, value in overlay.items():
        declared, current = _declared_env(name, target)
        if declared and not _is_placeholder(current):
            continue
        target[name] = value
        applied.append(name)
    # Unexpanded vault placeholders are not credentials. Drop them when no
    # file overlay replaced them so downstream lookups fail closed.
    clean_names = RESOLVABLE_ENV | frozenset(FILE_POINTER_ENV.values()) | frozenset(
        _CAPTURE_PATH_ENV
    )
    for name in clean_names:
        declared, current = _declared_env(name, target)
        if declared and _is_placeholder(current) and name not in overlay:
            target.pop(name, None)
    return tuple(applied)


def bound_account_address(workspace: Path | None) -> str:
    """Persisted Transport account from template state. Empty when unbound."""
    selected = selections_from_workspace(workspace)
    return str(selected.get("account_address") or "").strip()


def gmail_account_binding_record(
    environ: Mapping[str, str] | None,
    account: str,
    *,
    workspace: Path | None = None,
    selections: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    """Non-secret cache of the proved Gmail account + token digest.

    Only Gmail transports are recorded. ``GOOGLE_APPLICATION_CREDENTIALS``
    follows :func:`consider_google_application_credentials`.
    """
    if not workspace_configures_gmail_transport(
        workspace, selections=selections
    ):
        return {}
    source: Mapping[str, str] = environ if environ is not None else os.environ
    account_text = str(account or "").strip()
    if not account_text or "@" not in account_text:
        return {}
    if workspace is not None:
        from aliaster.secret_store import load_declaration, resolve_gmail_seed

        if load_declaration(workspace).is_keychain_read:
            seed = resolve_gmail_seed(
                workspace=workspace,
                environ=source,
                dotenv=_workspace_dotenv(workspace),
                gmail_transport=True,
            )
            if seed is None:
                return {}
            return {
                "account": account_text,
                "token_digest": hashlib.sha256(seed.data).hexdigest(),
            }
    raw = gmail_token_path_from_mapping(
        source, workspace=workspace, selections=selections
    )
    if not raw:
        return {}
    digest = digest_secret_file(
        _expand_path(raw), env_name=gmail_token_policy_env_name(GMAIL_TOKEN_PATH_ENV)
    )
    return {"account": account_text, "token_digest": digest}


def cached_gmail_account_binding(workspace: Path | None) -> dict[str, str]:
    selected = selections_from_workspace(workspace)
    raw = selected.get("gmail_account_binding")
    if not isinstance(raw, Mapping):
        return {}
    account = str(raw.get("account") or "").strip()
    digest = str(raw.get("token_digest") or "").strip()
    if not account or not digest:
        return {}
    return {"account": account, "token_digest": digest}


def assert_gmail_account_matches_binding(
    workspace: Path | None,
    environ: Mapping[str, str] | None = None,
    *,
    gmail_client: Any | None = None,
    live: bool = False,
) -> None:
    """Fail closed when a Gmail token is not the bound mailbox account.

    Startup and cache hits never call the network. A cached digest that
    does not match the current token fails closed without a network call.
    Live ``users.getProfile`` runs only when ``live=True`` (reprove/finalize,
    or MCP sync after the token digest changes). Injected Fake clients and
    ``ALIASTER_GMAIL_FAKE`` skip the live network path.
    """
    from aliaster.policy import normalize_email

    if not workspace_configures_gmail_transport(workspace):
        return
    wanted = bound_account_address(workspace)
    if not wanted or "@" not in wanted:
        return
    source: Mapping[str, str] = environ if environ is not None else os.environ
    dotenv = _workspace_dotenv(workspace)
    if workspace is not None:
        from aliaster.secret_store import load_declaration, resolve_gmail_seed

        if load_declaration(workspace).is_keychain_read:
            seed = resolve_gmail_seed(
                workspace=workspace,
                environ=source,
                dotenv=dotenv,
                gmail_transport=True,
            )
            if seed is None:
                declared, _current = _declared_env(GMAIL_TOKEN_PATH_ENV, source)
                if declared or GMAIL_TOKEN_PATH_ENV in dotenv:
                    raise IdentityConfigError(GMAIL_CREDENTIAL_UNRESOLVED_MESSAGE)
                return
            digest = hashlib.sha256(seed.data).hexdigest()
            cache = cached_gmail_account_binding(workspace)
            if (
                cache.get("token_digest") == digest
                and normalize_email(cache.get("account") or "") == normalize_email(wanted)
            ):
                return
            if not live:
                if cache:
                    raise IdentityConfigError(GMAIL_CREDENTIALS_CHANGED_MESSAGE)
                return
            fake = str(source.get("ALIASTER_GMAIL_FAKE") or "").strip().lower()
            if fake in _TRUTHY:
                return
            if gmail_client is not None and gmail_client.__class__.__name__ == "FakeGmailClient":
                return
            from aliaster.gmail_live import fetch_authorized_user_profile_email

            proved = str(
                fetch_authorized_user_profile_email(source, workspace=workspace) or ""
            ).strip()
            if not proved or normalize_email(proved) != normalize_email(wanted):
                raise IdentityConfigError(GMAIL_ACCOUNT_MISMATCH_MESSAGE)
            return
    raw = gmail_token_path_from_mapping(
        source, workspace=workspace, dotenv=dotenv
    )
    if not raw:
        gmail_declared = GMAIL_TOKEN_PATH_ENV in source or (
            dotenv is not None and GMAIL_TOKEN_PATH_ENV in dotenv
        )
        gac_usable = consider_google_application_credentials(
            workspace=workspace, environ=source, dotenv=dotenv
        ) and (
            GOOGLE_APPLICATION_CREDENTIALS_ENV in source
            or (
                dotenv is not None
                and GOOGLE_APPLICATION_CREDENTIALS_ENV in dotenv
            )
        )
        if gmail_declared or gac_usable:
            raise IdentityConfigError(GMAIL_CREDENTIAL_UNRESOLVED_MESSAGE)
        return
    digest = digest_secret_file(
        _expand_path(raw), env_name=gmail_token_policy_env_name(GMAIL_TOKEN_PATH_ENV)
    )
    cache = cached_gmail_account_binding(workspace)
    if (
        cache.get("token_digest") == digest
        and normalize_email(cache.get("account") or "") == normalize_email(wanted)
    ):
        return
    well_known = well_known_credential_path(GMAIL_TOKEN_PATH_ENV)
    is_well_known = well_known is not None and _same_path(_expand_path(raw), well_known)
    if not live:
        if cache:
            raise IdentityConfigError(GMAIL_CREDENTIALS_CHANGED_MESSAGE)
        if is_well_known:
            raise IdentityConfigError(
                "Gmail well-known credential is not bound to this workspace; "
                "reprove-binding is required"
            )
        return
    profile_env = {str(k): str(v) for k, v in dict(dotenv).items()}
    for key, value in dict(source).items():
        text = str(value or "")
        if _is_placeholder(text):
            continue
        profile_env[str(key)] = text
    profile_env[GMAIL_TOKEN_PATH_ENV] = raw
    fake = str(profile_env.get("ALIASTER_GMAIL_FAKE") or "").strip().lower()
    if fake in _TRUTHY:
        return
    if gmail_client is not None and gmail_client.__class__.__name__ == "FakeGmailClient":
        return
    from aliaster.gmail_live import fetch_authorized_user_profile_email

    proved = str(
        fetch_authorized_user_profile_email(profile_env, workspace=None) or ""
    ).strip()
    if not proved or normalize_email(proved) != normalize_email(wanted):
        raise IdentityConfigError(GMAIL_ACCOUNT_MISMATCH_MESSAGE)


def provider_file_pointer_env(provider: str) -> str | None:
    env_name = PROVIDER_VAULT_ENV_KEYS.get(provider)
    if not env_name:
        return None
    return FILE_POINTER_ENV.get(env_name)


def transport_path_env(driver: str) -> str | None:
    return TRANSPORT_VAULT_ENV_KEYS.get(driver)
