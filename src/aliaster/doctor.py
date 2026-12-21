"""``aliaster doctor``: fail-closed configuration self-check.

The default ``offline`` profile is a local diagnostic: parse
``identities.yaml``, confirm policy/allowlist, verify each Identity's bound
drivers satisfy ``send_mode``, and **warn** about missing credentials. No
network calls.

``--profile grokbot`` is the Grok Bot activation gate (Slice 5a). It turns
missing AliasProvider/Transport credentials, unreadable credential files,
policy/principal mismatches, destination/account-probe failures, and
fresh Skip into blocking errors. Fake flags satisfy only the explicit
``local`` test profile; the production template never sets them.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping

import yaml

from aliaster.alias_provider import (
    DRIVER_ADDY,
    DRIVER_CLOUDFLARE,
    DRIVER_SIMPLELOGIN,
    required_capabilities,
)
from aliaster.exceptions import IdentityConfigError
from aliaster.identities import IdentityMap, load_identities
from aliaster.lifecycle import OFFLINE_STATES, STATE_ACTIVE, STATE_CREATED
from aliaster.policy import (
    GRANT_READ,
    GRANT_REPLY,
    GRANT_SEND,
    MODE_ALLOW_ALL,
    MODE_ALLOWLIST,
    MODE_DENY_NEW_SEND,
    MODE_DENYLIST,
    RECIPIENT_MODES,
    SEND_CAPABLE_RECIPIENT_MODES,
)
from aliaster.registry import (
    SEND_MODE_ALLOW,
    SEND_MODE_NEW_THREAD,
    SEND_MODE_READ_ONLY,
    SEND_MODE_REPLY_ONLY,
    coerce_send_mode,
)
from aliaster.runtime import catalog_driver_for
from aliaster.capabilities import claimed_capabilities
from aliaster.slctl.config import load_dotenv, merge_runtime_environ
from aliaster.transport import (
    DRIVER_GMAIL,
    DRIVER_GRAPH,
    DRIVER_HIMALAYA,
    DRIVER_IMAP_SMTP,
    required_transport_capabilities,
)

if TYPE_CHECKING:
    from aliaster.template.mail_binding import TransportProbe

STATUS_OK = "ok"
STATUS_WARN = "warn"
STATUS_ERROR = "error"

PROFILE_OFFLINE = "offline"
PROFILE_GROKBOT = "grokbot"
PROFILE_LOCAL = "local"
KNOWN_PROFILES = frozenset({PROFILE_OFFLINE, PROFILE_GROKBOT, PROFILE_LOCAL})
TARGET_ACTIVE = "ACTIVE"

# AliasProvider env vars (any group present = configured).
_ALIAS_CREDS: dict[str, tuple[tuple[str, ...], ...]] = {
    DRIVER_SIMPLELOGIN: (("SIMPLELOGIN_API_KEY",),),
    DRIVER_ADDY: (("ADDY_API_KEY",),),
    DRIVER_CLOUDFLARE: (("CLOUDFLARE_API_TOKEN",),),
}

# Transport env vars. Fake flags are intentionally separate.
_PROVIDER_CREDS: dict[str, tuple[tuple[str, ...], ...]] = {
    DRIVER_GMAIL: (
        ("GMAIL_OAUTH_TOKEN_PATH",),
        ("GOOGLE_APPLICATION_CREDENTIALS",),
        ("ALIASTER_GMAIL_FAKE",),
    ),
    DRIVER_GRAPH: (("ALIASTER_GRAPH_TOKEN",), ("ALIASTER_GRAPH_FAKE",)),
    DRIVER_IMAP_SMTP: (
        (
            "ALIASTER_IMAP_HOST",
            "ALIASTER_SMTP_HOST",
            "ALIASTER_IMAP_SMTP_USERNAME",
            "ALIASTER_IMAP_SMTP_PASSWORD",
        ),
        ("ALIASTER_IMAP_SMTP_FAKE",),
    ),
    DRIVER_HIMALAYA: (
        ("ALIASTER_HIMALAYA_BIN", "ALIASTER_HIMALAYA_CONFIG"),
        ("ALIASTER_HIMALAYA_FAKE",),
    ),
}

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_CAP_ORDER = (GRANT_READ, GRANT_REPLY, GRANT_SEND)
_KNOWN_CAPABILITIES = frozenset(_CAP_ORDER)
_SEND_MODES = frozenset(
    {SEND_MODE_ALLOW, SEND_MODE_NEW_THREAD, SEND_MODE_REPLY_ONLY, SEND_MODE_READ_ONLY}
)

# Stable grokbot check names (host renders these; do not parse ``detail``).
CHECK_IDENTITIES = "identities.yaml"
CHECK_LIFECYCLE = "lifecycle.overlay"
CHECK_POLICY = "policy"
CHECK_RECIPIENT_MODE = "policy.recipient_mode"
CHECK_POLICY_LISTS = "policy.lists"
CHECK_ALLOW_ALL = "policy.allow_all"
CHECK_GRANTS = "policy.grants"
CHECK_SEND_MODE = "policy.send_mode"
CHECK_ALIAS_CREDS = "credentials.alias_provider"
CHECK_TRANSPORT_CREDS = "credentials.transport"
CHECK_FAKE = "credentials.fake"
CHECK_DESTINATION = "binding.destination"
CHECK_TRANSPORT = "binding.transport"
CHECK_ACCOUNT_PROBE = "binding.account_probe"
CHECK_PROBE_FINGERPRINT = "binding.probe_fingerprint"
CHECK_SKIP = "skip"
CHECK_FALLBACK_PREFERRED = "fallback.preferred"
CHECK_FALLBACK_REPLACEMENT = "fallback.replacement"
CHECK_PRINCIPAL = "mcp.principal"
CHECK_PROVENANCE = "lifecycle.template_provenance"
CHECK_SECRET_BACKEND = "secret_backend"
CHECK_OUTBOX = "outbox.stale"
CODE_STALE_OUTBOX = "stale_outbox"
CODE_OUTBOX_UNREADABLE = "outbox_unreadable"

CODE_MISSING_ALIAS_CRED = "missing_alias_provider_credential"
CODE_MISSING_TRANSPORT_CRED = "missing_transport_credential"
CODE_UNREADABLE_CRED = "unreadable_credential_file"
CODE_INVALID_CRED_SHAPE = "invalid_credential_shape"
CODE_SERVICE_ACCOUNT = "service_account_rejected"
CODE_FAKE_NOT_ALLOWED = "fake_flag_not_allowed"
CODE_MISSING_POLICY = "missing_policy"
CODE_MISSING_RECIPIENT_MODE = "missing_recipient_mode"
CODE_UNKNOWN_RECIPIENT_MODE = "unknown_recipient_mode"
CODE_EMPTY_ALLOWLIST = "empty_allowlist"
CODE_EMPTY_DENYLIST = "empty_denylist"
CODE_UNCONFIRMED_ALLOW_ALL = "unconfirmed_allow_all"
CODE_MODE_LIST_MISMATCH = "mode_list_mismatch"
CODE_SEND_MODE_MISMATCH = "send_mode_mismatch"
CODE_GRANT_MISMATCH = "principal_grant_mismatch"
CODE_CAPABILITY_MISMATCH = "capability_mismatch"
CODE_MISSING_DESTINATION = "missing_destination"
CODE_UNKNOWN_TRANSPORT = "unknown_transport"
CODE_ACCOUNT_MISMATCH = "account_address_mismatch"
CODE_STALE_PROBE = "stale_probe_fingerprint"
CODE_INSUFFICIENT_TRANSPORT = "insufficient_transport_capabilities"
CODE_FRESH_SKIP = "fresh_skip"
# Same token mail binding records when Skip leaves SEND unavailable.
CODE_SKIP_SEND = "send_unavailable"
CODE_SKIP_INCOMPATIBLE = "skip_incompatible_policy"
CODE_PREFERRED_FAILED = "preferred_path_failed"
CODE_ACCOUNT_UNPROVED = "account_address_unproved"
CODE_PROBE_FAILED = "account_probe_failed"
CODE_YAML_ACTIVE = "yaml_active_not_template_path"
CODE_YAML_OMITTED_STATE = "yaml_state_omitted_inherits_active"
CODE_YAML_NOT_CREATED = "yaml_state_not_created"
CODE_OFFLINE_UNAUDITED = "offline_identity_unaudited"
CODE_NO_ACTIVE_IDENTITY = "no_active_identity"

SEND_UNAVAILABLE_DETAIL = "SEND: unavailable (transport skipped)"


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str
    code: str = ""
    blocking: bool = False

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
        }
        if self.code:
            data["code"] = self.code
        data["blocking"] = bool(self.blocking or self.status == STATUS_ERROR)
        return data


@dataclass(frozen=True)
class DoctorReport:
    checks: tuple[Check, ...] = ()
    ok: bool = True
    profile: str = PROFILE_OFFLINE
    target_state: str | None = None
    effective_capabilities: tuple[str, ...] = ()
    mail_tools: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "ok": self.ok,
            "profile": self.profile,
            "checks": [c.to_dict() for c in self.checks],
            "effective_capabilities": list(self.effective_capabilities),
            "mail_tools": list(self.mail_tools),
        }
        if self.target_state:
            data["target_state"] = self.target_state
        return data


def normalize_profile(raw: str | None) -> str:
    text = str(raw or PROFILE_OFFLINE).strip().lower() or PROFILE_OFFLINE
    if text not in KNOWN_PROFILES:
        raise IdentityConfigError(
            f"unknown doctor profile {raw!r}; use offline, grokbot, or local"
        )
    return text


def fake_allowed_for_profile(profile: str) -> bool:
    """Fake flags satisfy only offline diagnostics and the local test profile."""
    return profile in {PROFILE_OFFLINE, PROFILE_LOCAL}


def _env_lookup(
    name: str, dotenv: dict[str, str], environ: Mapping[str, str] | None = None
) -> str:
    from aliaster.credential_files import _is_placeholder

    if environ is not None and name in environ:
        value = str(environ.get(name) or "").strip()
    elif name in os.environ:
        value = str(os.environ.get(name) or "").strip()
    else:
        value = str((dotenv.get(name) or "")).strip()
    if _is_placeholder(value):
        return ""
    return value


def _env_present(
    name: str, dotenv: dict[str, str], environ: Mapping[str, str] | None = None
) -> bool:
    return bool(_env_lookup(name, dotenv, environ))


def _creds_configured(
    provider: str,
    dotenv: dict[str, str],
    environ: Mapping[str, str] | None = None,
    *,
    workspace: Path | None = None,
) -> bool:
    if provider == DRIVER_GMAIL and workspace is not None:
        from aliaster.secret_store import load_declaration, resolve_gmail_seed

        if load_declaration(workspace).is_keychain_read:
            try:
                return (
                    resolve_gmail_seed(
                        workspace=workspace,
                        environ=environ,
                        dotenv=dotenv,
                        gmail_transport=True,
                    )
                    is not None
                )
            except IdentityConfigError:
                return False
    groups = _PROVIDER_CREDS.get(provider)
    if not groups:
        return True
    return any(
        all(_env_present(var, dotenv, environ) for var in group) for group in groups
    )


def _flag_on(
    name: str, dotenv: dict[str, str], environ: Mapping[str, str] | None = None
) -> bool:
    return _env_lookup(name, dotenv, environ).lower() in _TRUTHY


def _gmail_token_file_status(path: Path) -> str | None:
    """Return a stable error code, or ``None`` when the authorized-user shape is ok."""
    try:
        from aliaster.credential_files import _read_secret_file_bytes
        from aliaster.secret_store import gmail_token_bytes_status

        raw = _read_secret_file_bytes(path, env_name="GMAIL_OAUTH_TOKEN_PATH")
    except (OSError, UnicodeError, IdentityConfigError):
        return CODE_UNREADABLE_CRED
    return gmail_token_bytes_status(raw) or None


def _check_secret_backend(
    checks: list[Check],
    workspace: Path | None,
    *,
    environ: Mapping[str, str] | None,
    dotenv: Mapping[str, str],
    strict: bool,
) -> None:
    from aliaster.secret_store import inspect_secret_backend

    info = inspect_secret_backend(workspace, environ=environ, dotenv=dotenv)
    state = str(info.get("state") or "undeclared")
    parts = [f"state={state}"]
    if info.get("pending"):
        parts.append(f"pending={info['pending']}")
    if info.get("stale_sources"):
        parts.append("stale_sources=" + ",".join(info["stale_sources"]))
    if info.get("conflicts"):
        parts.append("conflicts=" + ",".join(info["conflicts"]))
    if info.get("store_id_mismatch"):
        parts.append("store_id may be shared by copied workspaces")
    if info.get("keychain_available") is False and state in {"keychain", "pending_file"}:
        parts.append("keychain_unavailable")
    detail = "; ".join(parts)
    status = STATUS_OK
    code = ""
    blocking = False
    if state == "invalid":
        status = STATUS_ERROR
        code = "secret_backend_invalid"
        blocking = True
    elif info.get("conflicts"):
        status = STATUS_ERROR
        code = "secret_backend_conflict"
        blocking = True
    elif state == "keychain" and info.get("keychain_available") is False:
        status = STATUS_ERROR
        code = "secret_backend_keychain_unavailable"
        blocking = True
    elif info.get("pending") or info.get("stale_sources") or info.get("store_id_mismatch"):
        status = STATUS_WARN
        blocking = False
    _append(
        checks,
        CHECK_SECRET_BACKEND,
        status,
        detail,
        code=code,
        blocking=blocking if status == STATUS_ERROR else False,
    )
    del strict


def _append(
    checks: list[Check],
    name: str,
    status: str,
    detail: str,
    *,
    code: str = "",
    blocking: bool | None = None,
) -> None:
    is_blocking = bool(status == STATUS_ERROR if blocking is None else blocking)
    checks.append(
        Check(
            name=name,
            status=status,
            detail=detail,
            code=code,
            blocking=is_blocking,
        )
    )


def _identity_check_name(label: str, *, strict: bool) -> str:
    return f"identity.{label}" if strict else f"identity:{label}"


def _load_raw_doc(path: Path) -> dict[str, Any]:
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _explicit_recipient_mode(raw_doc: Mapping[str, Any]) -> str | None:
    policy = raw_doc.get("policy")
    if not isinstance(policy, dict):
        return None
    nsr = policy.get("new_send_recipients")
    if not isinstance(nsr, dict):
        return None
    mode = str(nsr.get("mode") or "").strip().lower()
    return mode or None


def _list_values(raw_doc: Mapping[str, Any]) -> tuple[list[str], list[str], bool]:
    policy = raw_doc.get("policy")
    if not isinstance(policy, dict):
        return [], [], False
    nsr = policy.get("new_send_recipients")
    if not isinstance(nsr, dict):
        legacy = policy.get("allowlist")
        if not isinstance(legacy, dict):
            return [], [], False
        rec = [str(x) for x in (legacy.get("recipients") or [])]
        dom = [str(x) for x in (legacy.get("domains") or [])]
        return rec, dom, False
    rec = [str(x) for x in (nsr.get("recipients") or [])]
    dom = [str(x) for x in (nsr.get("domains") or [])]
    confirmed = bool(nsr.get("allow_all_confirmed"))
    return rec, dom, confirmed


def _check_template_provenance(checks: list[Check], config_path: Path) -> None:
    """Hand-edited YAML ACTIVE / omitted state is not the template activation path."""
    from aliaster.template.activation import yaml_identity_states
    from aliaster.template.errors import TemplateTransitionError

    try:
        states = yaml_identity_states(config_path)
    except TemplateTransitionError as exc:
        _append(
            checks,
            CHECK_PROVENANCE,
            STATUS_ERROR,
            str(exc),
            code=CODE_YAML_NOT_CREATED,
        )
        return
    if not states:
        return
    for name, state in states.items():
        del name
        if state is None:
            _append(
                checks,
                CHECK_PROVENANCE,
                STATUS_ERROR,
                "omitted YAML state would inherit the legacy ACTIVE default",
                code=CODE_YAML_OMITTED_STATE,
            )
            return
        if state == STATE_ACTIVE:
            _append(
                checks,
                CHECK_PROVENANCE,
                STATUS_ERROR,
                "hand-editing YAML to ACTIVE is not the template activation path",
                code=CODE_YAML_ACTIVE,
            )
            return
        if state != STATE_CREATED:
            _append(
                checks,
                CHECK_PROVENANCE,
                STATUS_ERROR,
                f"template YAML state must be CREATED (found {state})",
                code=CODE_YAML_NOT_CREATED,
            )
            return
    _append(
        checks,
        CHECK_PROVENANCE,
        STATUS_OK,
        "template YAML Identities are explicit CREATED",
    )


def _template_context(workspace: Path | None) -> dict[str, Any]:
    if workspace is None:
        return {}
    path = workspace / ".aliaster" / "state.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def _current_binding_fingerprint(
    workspace: Path | None,
    *,
    selections: Mapping[str, Any],
    vault_revisions: Mapping[str, str] | None,
    pin_ref: str | None,
) -> str | None:
    if workspace is None:
        return None
    from aliaster.template.fingerprint import (
        binding_fingerprint_material,
        compute_fingerprint,
    )

    discovery = workspace / ".aliaster" / "discovery.json"
    digest = ""
    if discovery.is_file():
        import hashlib

        digest = hashlib.sha256(discovery.read_bytes()).hexdigest()
    material = binding_fingerprint_material(
        workspace,
        pin_ref=pin_ref or "",
        vault_revisions=vault_revisions,
        selections=selections,
        discovery_digest=digest,
    )
    return compute_fingerprint(material)


def _alias_driver_for(mapping: IdentityMap, selector: str | None) -> str:
    return mapping.alias_providers.driver_for(selector)


def _transport_driver_for(mapping: IdentityMap, selector: str | None) -> str:
    try:
        return catalog_driver_for(mapping, selector)
    except IdentityConfigError:
        raise


def _live_transport_creds_ok(
    driver: str,
    dotenv: dict[str, str],
    environ: Mapping[str, str] | None,
    *,
    workspace: Path | None = None,
) -> tuple[bool, str, str]:
    """Return ``(ok, code, detail)`` for live Transport credentials (no Fake)."""
    if driver == DRIVER_GMAIL:
        from aliaster.credential_files import (
            assert_secret_file_perms,
            gmail_token_path_from_mapping,
            gmail_token_policy_env_name,
        )
        from aliaster.secret_store import gmail_token_bytes_status, load_declaration, resolve_gmail_seed

        source: dict[str, str] = dict(dotenv)
        if environ is not None:
            source.update({str(k): str(v) for k, v in dict(environ).items()})
        else:
            for name in ("GMAIL_OAUTH_TOKEN_PATH", "GOOGLE_APPLICATION_CREDENTIALS"):
                if name in os.environ:
                    source[name] = os.environ[name]
        if workspace is not None and load_declaration(workspace).is_keychain_read:
            seed = resolve_gmail_seed(
                workspace=workspace,
                environ=environ,
                dotenv=dotenv,
                gmail_transport=True,
            )
            if seed is None:
                return (
                    False,
                    CODE_MISSING_TRANSPORT_CRED,
                    "no live Gmail credential (keychain seed)",
                )
            shape = gmail_token_bytes_status(seed.data)
            if shape == CODE_SERVICE_ACCOUNT:
                return False, shape, "Gmail credential must be authorized_user, not service_account"
            if shape:
                return False, shape, "Gmail credential is not a usable authorized-user token"
            return True, "", "Gmail authorized-user credential is present"
        raw = gmail_token_path_from_mapping(
            source, dotenv=dotenv, gmail_transport=True, workspace=workspace
        )
        if not raw:
            return (
                False,
                CODE_MISSING_TRANSPORT_CRED,
                "no live Gmail credential path (GMAIL_OAUTH_TOKEN_PATH)",
            )
        path = Path(raw).expanduser()

        try:
            assert_secret_file_perms(
                path, env_name=gmail_token_policy_env_name("GMAIL_OAUTH_TOKEN_PATH")
            )
        except IdentityConfigError:
            return (
                False,
                CODE_UNREADABLE_CRED,
                "Gmail credential path is missing or unreadable",
            )
        shape = _gmail_token_file_status(path)
        if shape == CODE_SERVICE_ACCOUNT:
            return False, shape, "Gmail credential must be authorized_user, not service_account"
        if shape:
            return False, shape, "Gmail credential file is not a usable authorized-user token"
        return True, "", "Gmail authorized-user credential file is present"
    if driver == DRIVER_GRAPH:
        if _env_present("ALIASTER_GRAPH_TOKEN", dotenv, environ):
            return True, "", "Graph bearer token is present"
        return False, CODE_MISSING_TRANSPORT_CRED, "ALIASTER_GRAPH_TOKEN is missing or empty"
    if driver == DRIVER_IMAP_SMTP:
        needed = (
            "ALIASTER_IMAP_HOST",
            "ALIASTER_SMTP_HOST",
            "ALIASTER_IMAP_SMTP_USERNAME",
            "ALIASTER_IMAP_SMTP_PASSWORD",
        )
        if all(_env_present(name, dotenv, environ) for name in needed):
            return True, "", "IMAP+SMTP credentials are present"
        return (
            False,
            CODE_MISSING_TRANSPORT_CRED,
            "IMAP+SMTP live credentials are missing",
        )
    if driver == DRIVER_HIMALAYA:
        raw = _env_lookup("ALIASTER_HIMALAYA_CONFIG", dotenv, environ)
        if not raw:
            return (
                False,
                CODE_MISSING_TRANSPORT_CRED,
                "ALIASTER_HIMALAYA_CONFIG is missing or empty",
            )
        path = Path(raw).expanduser()
        if not path.is_file():
            return (
                False,
                CODE_UNREADABLE_CRED,
                "Himalaya config path is missing or unreadable",
            )
        return True, "", "Himalaya config file is present"
    return False, CODE_UNKNOWN_TRANSPORT, f"unknown transport driver {driver!r}"


def _fake_flag_for(driver: str) -> str | None:
    from aliaster.template.mail_binding import DRIVER_FAKE_ENV

    return DRIVER_FAKE_ENV.get(driver)


def _prospective_offline_audited(workspace: Path | None, record: Any) -> bool:
    """Re-open the workspace case store. The caller's overlay store is already closed."""
    if workspace is None:
        return False
    cases = Path(workspace) / "cases.db"
    if not cases.is_file():
        return False
    from aliaster.cases import CaseStore
    from aliaster.template.activation import _offline_is_audited

    store = CaseStore(cases)
    try:
        return _offline_is_audited(store, record)
    finally:
        store.close()


def _note_stale_outbox(checks: list[Check], workspace: Path | None) -> None:
    """Warn when preparing/sending rows are past the lease. Never blocking.

    A missing store is silent. Opening a store never creates one. The
    detail lists request ids only, never a body or reverse alias.
    """
    from aliaster.cases import CaseStore, default_cases_path
    from aliaster.outbox_ops import stale_operations

    if workspace is not None:
        path = Path(workspace) / "cases.db"
        if not path.is_file():
            return
    else:
        path = default_cases_path()
        if not path.is_file():
            return
    try:
        store = CaseStore(path)
    except Exception:
        _append(
            checks,
            CHECK_OUTBOX,
            STATUS_WARN,
            "outbox store could not be read",
            code=CODE_OUTBOX_UNREADABLE,
            blocking=False,
        )
        return
    try:
        stale = stale_operations(store)
    except Exception:
        _append(
            checks,
            CHECK_OUTBOX,
            STATUS_WARN,
            "outbox store could not be read",
            code=CODE_OUTBOX_UNREADABLE,
            blocking=False,
        )
        return
    finally:
        store.close()
    if not stale:
        return
    shown = [item.request_id for item in stale[:8]]
    extra = "" if len(stale) <= 8 else f" (+{len(stale) - 8} more)"
    _append(
        checks,
        CHECK_OUTBOX,
        STATUS_WARN,
        (
            f"{len(stale)} outbox operation(s) are past the 15 minute lease "
            "(preparing or sending). Recover them explicitly; nothing is "
            f"resent automatically. request_id={', '.join(shown)}{extra}"
        ),
        code=CODE_STALE_OUTBOX,
        blocking=False,
    )


def run_doctor(
    *,
    config_path: Path | None = None,
    dotenv_path: Path | None = None,
    profile: str = PROFILE_OFFLINE,
    target_state: str | None = None,
    probe: TransportProbe | None = None,
    workspace: Path | None = None,
    selections: Mapping[str, Any] | None = None,
    vault_revisions: Mapping[str, str] | None = None,
    pin_ref: str | None = None,
    environ: Mapping[str, str] | None = None,
    allow_fake: bool | None = None,
) -> DoctorReport:
    """Run configuration checks and return a report (never raises)."""
    try:
        normalized = normalize_profile(profile)
    except IdentityConfigError as exc:
        check = Check(
            CHECK_IDENTITIES,
            STATUS_ERROR,
            str(exc),
            code="unknown_profile",
            blocking=True,
        )
        return DoctorReport(
            checks=(check,),
            ok=False,
            profile=str(profile or ""),
            target_state=target_state,
        )

    strict = normalized in {PROFILE_GROKBOT, PROFILE_LOCAL}
    fakes_ok = fake_allowed_for_profile(normalized) if allow_fake is None else bool(allow_fake)
    if normalized == PROFILE_GROKBOT:
        fakes_ok = False
    prospective_active = str(target_state or "").strip().upper() == TARGET_ACTIVE

    checks: list[Check] = []
    dotenv = load_dotenv(dotenv_path if dotenv_path is not None else Path.cwd() / ".env")
    selected = dict(selections or {})
    ctx = _template_context(workspace)
    if not selected:
        selected = dict(ctx.get("selections") or {})
    pin = pin_ref
    if pin is None:
        pin_obj = ctx.get("pin")
        if isinstance(pin_obj, dict):
            pin = str(pin_obj.get("ref") or "") or None
    revisions = dict(vault_revisions or {})
    if not revisions:
        revisions = {
            str(k): str(v)
            for k, v in dict(ctx.get("vault_bindings") or {}).items()
            if str(v).strip()
        }

    from aliaster.credential_files import (
        PROVIDER_VAULT_ENV_KEYS,
        apply_credential_files_to_environ,
    )

    source = dict(os.environ)
    if environ:
        source.update({str(k): str(v) for k, v in dict(environ).items()})
    ws = workspace
    if ws is None and config_path is not None:
        ws = Path(config_path).expanduser().resolve().parent
    if ws is None and dotenv_path is not None:
        ws = Path(dotenv_path).expanduser().resolve().parent
    stored = selected.get("credential_files")
    issues: dict[str, str] = {}
    inspect_environ = dict(source)
    apply_credential_files_to_environ(
        workspace=ws,
        dotenv_path=dotenv_path,
        environ=source,
        stored_paths=stored if isinstance(stored, Mapping) else None,
        selections=selected,
        errors=issues,
    )
    alias_envs = frozenset(PROVIDER_VAULT_ENV_KEYS.values())
    for env_name, message in issues.items():
        check_name = (
            CHECK_ALIAS_CREDS if env_name in alias_envs else CHECK_TRANSPORT_CREDS
        )
        checks.append(
            Check(
                check_name,
                STATUS_ERROR,
                message,
                code=CODE_UNREADABLE_CRED,
                blocking=strict,
            )
        )
    environ = source
    _check_secret_backend(
        checks, ws, environ=inspect_environ, dotenv=dotenv, strict=strict
    )

    from aliaster.template.mail_binding import MODE_SKIPPED

    mail_mode = str(selected.get("mail_binding_mode") or "").strip().lower()
    fresh_skip = bool(selected.get("fresh_skip", mail_mode == MODE_SKIPPED))
    if selected.get("retain_existing"):
        fresh_skip = False
    if mail_mode != MODE_SKIPPED:
        fresh_skip = False
    if mail_mode == MODE_SKIPPED and not selected.get("retain_existing"):
        fresh_skip = True

    try:
        mapping: IdentityMap = load_identities(config_path, dotenv_path=dotenv_path)
    except IdentityConfigError as exc:
        checks.append(Check(CHECK_IDENTITIES, STATUS_ERROR, str(exc), blocking=True))
        if strict and (fresh_skip or mail_mode == MODE_SKIPPED):
            _append(
                checks,
                CHECK_SKIP,
                STATUS_ERROR,
                "fresh Skip has no single Transport; mail.* stays disabled",
                code=CODE_FRESH_SKIP,
            )
        _note_stale_outbox(checks, workspace)
        return _finish(
            checks,
            profile=normalized,
            target_state=target_state,
            capabilities=(),
        )
    checks.append(Check(CHECK_IDENTITIES, STATUS_OK, f"parsed {mapping.path}"))
    raw_doc = _load_raw_doc(mapping.path)
    if strict and ctx.get("template_id"):
        _check_template_provenance(checks, mapping.path)

    overlay_store = None
    if workspace is not None:
        cases_path = workspace / "cases.db"
        if cases_path.is_file():
            from aliaster.cases import CaseStore

            overlay_store = CaseStore(cases_path)
    try:
        mapping.ensure_overlay(overlay_store)
    except IdentityConfigError as exc:
        name = CHECK_LIFECYCLE if strict else "lifecycle overlay"
        checks.append(Check(name, STATUS_ERROR, str(exc), blocking=True))
        _note_stale_outbox(checks, workspace)
        return _finish(
            checks,
            profile=normalized,
            target_state=target_state,
            capabilities=(),
        )
    finally:
        if overlay_store is not None:
            overlay_store.close()

    _check_policy(
        checks,
        mapping,
        raw_doc,
        dotenv,
        environ,
        strict=strict,
    )

    agent = _env_lookup("ALIASTER_AGENT", dotenv, environ)

    seen_alias: set[str] = set()
    seen_transport: set[str] = set()
    proved_union: set[str] = set()
    any_identity = False
    first_record = None
    first_box = None
    first_transport_driver = ""

    for record in mapping.registry.records():
        any_identity = True
        if first_record is None:
            first_record = record
        label = record.name
        mode = coerce_send_mode(record.send_mode)
        ident_name = _identity_check_name(label, strict=strict)
        if mode is None:
            _append(
                checks,
                ident_name,
                STATUS_ERROR,
                f"unknown send_mode {record.send_mode!r}",
                code=CODE_CAPABILITY_MISMATCH,
            )
            continue
        try:
            alias_caps = mapping.alias_providers.capabilities_for(record.alias_provider)
            transport_caps = mapping.transports.capabilities_for(record.transport)
        except IdentityConfigError as exc:
            _append(checks, ident_name, STATUS_ERROR, str(exc), code=CODE_UNKNOWN_TRANSPORT)
            continue
        missing = (required_capabilities(mode) - alias_caps) | (
            required_transport_capabilities(mode) - transport_caps
        )
        bound = f"{record.alias_provider or 'simplelogin'}/{record.transport or 'gmail'}"
        treat_active = record.state == STATE_ACTIVE or (
            prospective_active and record.state == STATE_CREATED
        )
        offline_for_gate = prospective_active and record.state in OFFLINE_STATES
        if offline_for_gate:
            if _prospective_offline_audited(ws, record):
                _append(
                    checks,
                    ident_name,
                    STATUS_OK,
                    f"offline state {record.state} is audited and does not close the workspace gate",
                )
            else:
                _append(
                    checks,
                    ident_name,
                    STATUS_ERROR,
                    "offline Identity has no lifecycle audit",
                    code=CODE_OFFLINE_UNAUDITED,
                )
        if missing and not offline_for_gate:
            names = ", ".join(sorted(str(m).split(".")[-1] for m in missing))
            if treat_active:
                _append(
                    checks,
                    ident_name,
                    STATUS_ERROR,
                    f"ACTIVE but bound drivers ({bound}) miss {names} for send_mode {mode}",
                    code=CODE_CAPABILITY_MISMATCH,
                )
            else:
                status = STATUS_ERROR if strict else STATUS_WARN
                _append(
                    checks,
                    ident_name,
                    status,
                    f"send_mode {mode} not fully supported by {bound} "
                    f"(missing {names}); cannot become ACTIVE",
                    code=CODE_CAPABILITY_MISMATCH,
                )
        elif not offline_for_gate:
            _append(
                checks,
                ident_name,
                STATUS_OK,
                f"send_mode {mode} supported by {bound} (state {record.state})",
            )
            if GRANT_READ in mapping.policy.grants_for(agent) or not strict:
                proved_union.add(GRANT_READ)
            if mode in {SEND_MODE_REPLY_ONLY, SEND_MODE_ALLOW}:
                proved_union.add(GRANT_REPLY)
            if mode in {SEND_MODE_ALLOW, SEND_MODE_NEW_THREAD}:
                proved_union.add(GRANT_SEND)

        alias_driver = _alias_driver_for(mapping, record.alias_provider)
        if alias_driver not in seen_alias:
            seen_alias.add(alias_driver)
            _check_alias_credentials(
                checks,
                alias_driver,
                dotenv,
                environ,
                strict=strict,
                fakes_ok=fakes_ok,
            )

        try:
            box = mapping.mailbox(record.mailbox)
        except IdentityConfigError:
            box = None
        if first_box is None:
            first_box = box
        provider = (box.provider or "").strip().lower() if box is not None else ""

        transport_selector = (record.transport or "").strip()
        transport_driver = ""
        if transport_selector:
            try:
                transport_driver = _transport_driver_for(mapping, transport_selector)
            except IdentityConfigError as exc:
                _append(
                    checks,
                    CHECK_TRANSPORT if strict else ident_name,
                    STATUS_ERROR,
                    str(exc),
                    code=CODE_UNKNOWN_TRANSPORT,
                )
        elif mapping.transports and strict and not fresh_skip:
            transport_driver = ""
        elif provider:
            transport_driver = provider
        if not first_transport_driver:
            first_transport_driver = transport_driver

        if transport_driver and transport_driver not in seen_transport:
            seen_transport.add(transport_driver)
            if strict:
                _check_transport_credentials(
                    checks,
                    transport_driver,
                    dotenv,
                    environ,
                    strict=True,
                    fakes_ok=fakes_ok,
                    workspace=ws,
                )
            elif not _creds_configured(
                transport_driver, dotenv, environ, workspace=ws
            ):
                _append(
                    checks,
                    f"credentials:{transport_driver}",
                    STATUS_WARN,
                    f"no credentials found for provider {transport_driver!r} "
                    "(set its env vars or the *_FAKE flag)",
                )
        elif not strict and provider and provider not in seen_transport:
            seen_transport.add(provider)
            if not _creds_configured(provider, dotenv, environ):
                _append(
                    checks,
                    f"credentials:{provider}",
                    STATUS_WARN,
                    f"no credentials found for provider {provider!r} "
                    "(set its env vars or the *_FAKE flag)",
                )

        if strict:
            _check_send_mode_vs_policy(
                checks,
                mode=mode,
                recipient_mode=mapping.policy.recipient_mode
                if mapping.policy.configured
                else "",
                ident_name=ident_name,
                identity_label=label,
                selections=selected,
            )

    if prospective_active and any_identity:
        carriers = [
            item
            for item in mapping.registry.records()
            if item.state in {STATE_ACTIVE, STATE_CREATED}
        ]
        if not carriers:
            _append(
                checks,
                "lifecycle.active_identity",
                STATUS_ERROR,
                "final verification found no ACTIVE Identity",
                code=CODE_NO_ACTIVE_IDENTITY,
            )

    if strict and first_record is not None:
        _check_strict_binding(
            checks,
            mapping=mapping,
            record=first_record,
            box=first_box,
            selected=selected,
            mail_mode=mail_mode,
            fresh_skip=fresh_skip,
            transport_driver=first_transport_driver,
            dotenv=dotenv,
            environ=environ,
            probe=probe,
            workspace=workspace,
            vault_revisions=revisions,
            pin_ref=pin,
            fakes_ok=fakes_ok,
        )

    if strict:
        _check_skip_and_fallback(
            checks,
            mapping=mapping,
            selected=selected,
            mail_mode=mail_mode,
            fresh_skip=fresh_skip,
            agent=agent,
            any_identity=any_identity,
        )
        _check_principal_grants(
            checks,
            mapping=mapping,
            agent=agent,
            mail_mode=mail_mode,
            fresh_skip=fresh_skip,
        )
    else:
        if agent:
            grants = mapping.policy.grants_for(agent)
            if grants:
                checks.append(
                    Check(
                        "mcp principal",
                        STATUS_OK,
                        f"ALIASTER_AGENT {agent!r} has grants",
                    )
                )
            else:
                checks.append(
                    Check(
                        "mcp principal",
                        STATUS_WARN,
                        f"ALIASTER_AGENT {agent!r} has no policy.grants entry — MCP calls deny",
                    )
                )

    stored_proved = [
        str(item)
        for item in (selected.get("proved_capabilities") or ())
        if str(item) in _KNOWN_CAPABILITIES
    ]
    grants = mapping.policy.grants_for(agent) if agent else frozenset()
    effective = _effective_from_state(
        stored_proved=stored_proved,
        derived=proved_union,
        grants=grants,
        mail_mode=mail_mode,
        fresh_skip=fresh_skip,
        strict=strict,
        agent=agent,
        mapping=mapping,
        selected=selected,
    )
    _note_stale_outbox(checks, workspace)
    return _finish(
        checks,
        profile=normalized,
        target_state=target_state,
        capabilities=effective,
    )


def _check_policy(
    checks: list[Check],
    mapping: IdentityMap,
    raw_doc: Mapping[str, Any],
    dotenv: dict[str, str],
    environ: Mapping[str, str] | None,
    *,
    strict: bool,
) -> None:
    del dotenv, environ
    if mapping.policy.configured:
        _append(checks, CHECK_POLICY if strict else "policy", STATUS_OK, "policy section is configured")
    else:
        _append(
            checks,
            CHECK_POLICY if strict else "policy",
            STATUS_ERROR if strict else STATUS_WARN,
            "no policy: section — send/reply fail closed until configured",
            code=CODE_MISSING_POLICY,
        )
        if strict:
            return

    if not mapping.policy.allowed_domains and not mapping.policy.allowed_recipients:
        if mapping.policy.configured and mapping.policy.recipient_mode == MODE_ALLOWLIST:
            _append(
                checks,
                "recipient allowlist" if not strict else CHECK_POLICY_LISTS,
                STATUS_ERROR if strict else STATUS_WARN,
                "recipient allowlist is empty — new send_mail recipients are denied",
                code=CODE_EMPTY_ALLOWLIST,
            )
        elif mapping.policy.configured and not strict:
            pass
        elif not strict and mapping.policy.configured:
            _append(
                checks,
                "recipient allowlist",
                STATUS_WARN,
                "recipient allowlist is empty — new send_mail recipients are denied",
            )
    elif not strict:
        _append(checks, "recipient allowlist", STATUS_OK, "allowlist is non-empty")

    if not strict:
        return

    explicit = _explicit_recipient_mode(raw_doc)
    recipients, domains, confirmed = _list_values(raw_doc)
    if not mapping.policy.configured:
        return
    if not explicit:
        _append(
            checks,
            CHECK_RECIPIENT_MODE,
            STATUS_ERROR,
            "Grok Bot requires an explicit new_send_recipients.mode",
            code=CODE_MISSING_RECIPIENT_MODE,
        )
        return
    if explicit not in RECIPIENT_MODES:
        _append(
            checks,
            CHECK_RECIPIENT_MODE,
            STATUS_ERROR,
            f"unknown recipient mode {explicit!r}",
            code=CODE_UNKNOWN_RECIPIENT_MODE,
        )
        return
    _append(checks, CHECK_RECIPIENT_MODE, STATUS_OK, f"recipient mode {explicit}")

    has_lists = bool(recipients or domains)
    wildcard = any(str(item).strip() == "*" for item in [*recipients, *domains])
    if wildcard:
        _append(
            checks,
            CHECK_POLICY_LISTS,
            STATUS_ERROR,
            "wildcard * is not a recipient policy mode or list entry",
            code=CODE_MODE_LIST_MISMATCH,
        )
    elif explicit == MODE_DENY_NEW_SEND:
        if has_lists or confirmed:
            _append(
                checks,
                CHECK_POLICY_LISTS,
                STATUS_ERROR,
                "deny-new-send rejects list entries and allow_all_confirmed",
                code=CODE_MODE_LIST_MISMATCH,
            )
        else:
            _append(
                checks,
                CHECK_POLICY_LISTS,
                STATUS_OK,
                "deny-new-send with empty lists",
            )
    elif explicit == MODE_ALLOW_ALL:
        if not confirmed:
            _append(
                checks,
                CHECK_ALLOW_ALL,
                STATUS_ERROR,
                "allow-all requires allow_all_confirmed: true",
                code=CODE_UNCONFIRMED_ALLOW_ALL,
            )
        elif has_lists:
            _append(
                checks,
                CHECK_POLICY_LISTS,
                STATUS_ERROR,
                "allow-all rejects list entries",
                code=CODE_MODE_LIST_MISMATCH,
            )
        else:
            _append(checks, CHECK_ALLOW_ALL, STATUS_OK, "allow-all is confirmed")
            _append(checks, CHECK_POLICY_LISTS, STATUS_OK, "allow-all has no list entries")
    elif explicit == MODE_ALLOWLIST:
        if confirmed:
            _append(
                checks,
                CHECK_ALLOW_ALL,
                STATUS_ERROR,
                "allowlist rejects allow_all_confirmed",
                code=CODE_MODE_LIST_MISMATCH,
            )
        if not has_lists:
            _append(
                checks,
                CHECK_POLICY_LISTS,
                STATUS_ERROR,
                "allowlist requires at least one recipient or domain",
                code=CODE_EMPTY_ALLOWLIST,
            )
        else:
            _append(checks, CHECK_POLICY_LISTS, STATUS_OK, "allowlist is non-empty")
    elif explicit == MODE_DENYLIST:
        if confirmed:
            _append(
                checks,
                CHECK_ALLOW_ALL,
                STATUS_ERROR,
                "denylist rejects allow_all_confirmed",
                code=CODE_MODE_LIST_MISMATCH,
            )
        if not has_lists:
            _append(
                checks,
                CHECK_POLICY_LISTS,
                STATUS_ERROR,
                "denylist requires at least one recipient or domain",
                code=CODE_EMPTY_DENYLIST,
            )
        else:
            _append(checks, CHECK_POLICY_LISTS, STATUS_OK, "denylist is non-empty")


def _check_alias_credentials(
    checks: list[Check],
    driver: str,
    dotenv: dict[str, str],
    environ: Mapping[str, str] | None,
    *,
    strict: bool,
    fakes_ok: bool,
) -> None:
    groups = _ALIAS_CREDS.get(driver)
    if not groups:
        return
    present = any(
        all(_env_present(var, dotenv, environ) for var in group) for group in groups
    )
    if present:
        if strict:
            _append(
                checks,
                CHECK_ALIAS_CREDS,
                STATUS_OK,
                f"AliasProvider {driver} credential is present",
            )
        return
    if strict:
        _append(
            checks,
            CHECK_ALIAS_CREDS,
            STATUS_ERROR,
            f"AliasProvider {driver} credential is missing or empty",
            code=CODE_MISSING_ALIAS_CRED,
        )


def _check_transport_credentials(
    checks: list[Check],
    driver: str,
    dotenv: dict[str, str],
    environ: Mapping[str, str] | None,
    *,
    strict: bool,
    fakes_ok: bool,
    workspace: Path | None = None,
) -> None:
    fake_name = _fake_flag_for(driver)
    fake_on = bool(fake_name and _flag_on(fake_name, dotenv, environ))
    if fake_on:
        if fakes_ok:
            if strict:
                _append(
                    checks,
                    CHECK_FAKE,
                    STATUS_OK,
                    f"{fake_name} allowed for local/test profile",
                )
                _append(
                    checks,
                    CHECK_TRANSPORT_CREDS,
                    STATUS_OK,
                    f"Transport {driver} satisfied by allowed Fake flag",
                )
            return
        _append(
            checks,
            CHECK_FAKE,
            STATUS_ERROR,
            f"{fake_name} is not allowed on the production Grok Bot profile",
            code=CODE_FAKE_NOT_ALLOWED,
        )
        return
    ok, code, detail = _live_transport_creds_ok(
        driver, dotenv, environ, workspace=workspace
    )  # workspace from caller
    if ok:
        if strict:
            _append(checks, CHECK_TRANSPORT_CREDS, STATUS_OK, detail)
        return
    if strict:
        _append(
            checks,
            CHECK_TRANSPORT_CREDS,
            STATUS_ERROR,
            detail,
            code=code,
        )
        return
    _append(
        checks,
        f"credentials:{driver}",
        STATUS_WARN,
        f"no credentials found for provider {driver!r} "
        "(set its env vars or the *_FAKE flag)",
    )


def _template_override_allows_restrictive_send_mode(
    *,
    mode: str,
    identity_label: str,
    selections: Mapping[str, Any] | None,
) -> bool:
    """Allow reply-only/read-only under send-capable policy only as a declared override."""
    if mode not in {SEND_MODE_REPLY_ONLY, SEND_MODE_READ_ONLY}:
        return False
    from aliaster.template.errors import TemplateTransitionError
    from aliaster.template.selection import identity_send_mode_overrides

    try:
        overrides = identity_send_mode_overrides(selections)
    except TemplateTransitionError:
        return False
    label = str(identity_label or "").strip().lower()
    if not label:
        return False
    for key, value in overrides.items():
        if key.lower() == label and value == mode:
            return True
    return False


def _check_send_mode_vs_policy(
    checks: list[Check],
    *,
    mode: str,
    recipient_mode: str,
    ident_name: str,
    identity_label: str = "",
    selections: Mapping[str, Any] | None = None,
) -> None:
    if not recipient_mode:
        return
    send_capable_modes = {SEND_MODE_ALLOW, SEND_MODE_NEW_THREAD}
    if recipient_mode in SEND_CAPABLE_RECIPIENT_MODES and mode not in send_capable_modes:
        if not _template_override_allows_restrictive_send_mode(
            mode=mode,
            identity_label=identity_label,
            selections=selections,
        ):
            _append(
                checks,
                CHECK_SEND_MODE,
                STATUS_ERROR,
                f"{ident_name} send_mode {mode} is incompatible with {recipient_mode}",
                code=CODE_SEND_MODE_MISMATCH,
            )
            return
    if recipient_mode == MODE_DENY_NEW_SEND and mode == SEND_MODE_NEW_THREAD:
        _append(
            checks,
            CHECK_SEND_MODE,
            STATUS_ERROR,
            "deny-new-send is incompatible with a new-thread Identity send_mode",
            code=CODE_SEND_MODE_MISMATCH,
        )
        return
    if not any(c.name == CHECK_SEND_MODE for c in checks):
        _append(
            checks,
            CHECK_SEND_MODE,
            STATUS_OK,
            f"send_mode {mode} is compatible with {recipient_mode}",
        )


def _check_strict_binding(
    checks: list[Check],
    *,
    mapping: IdentityMap,
    record: Any,
    box: Any,
    selected: Mapping[str, Any],
    mail_mode: str,
    fresh_skip: bool,
    transport_driver: str,
    dotenv: dict[str, str],
    environ: Mapping[str, str] | None,
    probe: TransportProbe | None,
    workspace: Path | None,
    vault_revisions: Mapping[str, str],
    pin_ref: str | None,
    fakes_ok: bool,
) -> None:
    from aliaster.template.mail_binding import (
        MODE_DEDICATED,
        MODE_MATCH,
        MODE_SKIPPED,
        TransportProbeResult,
        run_probe,
        sender_route_compatible,
    )

    dest = ""
    if box is not None:
        dest = str(getattr(box, "email", None) or "").strip()
    if not dest:
        dest = str(selected.get("forwarding_destination") or "").strip()
    if not dest:
        _append(
            checks,
            CHECK_DESTINATION,
            STATUS_ERROR,
            "Identity is missing a public forwarding destination",
            code=CODE_MISSING_DESTINATION,
        )
    else:
        _append(
            checks,
            CHECK_DESTINATION,
            STATUS_OK,
            "forwarding destination is bound",
        )

    if fresh_skip:
        return

    selector = (record.transport or "").strip() or str(selected.get("transport") or "").strip()
    if mail_mode == MODE_SKIPPED and not selected.get("retain_existing"):
        return
    if not selector:
        _append(
            checks,
            CHECK_TRANSPORT,
            STATUS_ERROR,
            "Identity has no Transport selector; Gmail is not invented",
            code=CODE_UNKNOWN_TRANSPORT,
        )
        return
    try:
        driver = transport_driver or _transport_driver_for(mapping, selector)
    except IdentityConfigError as exc:
        _append(
            checks,
            CHECK_TRANSPORT,
            STATUS_ERROR,
            str(exc),
            code=CODE_UNKNOWN_TRANSPORT,
        )
        return
    _append(
        checks,
        CHECK_TRANSPORT,
        STATUS_OK,
        f"transport selector {selector} resolves to {driver}",
    )

    expected = str(selected.get("account_address") or "").strip() or dest
    if mail_mode == MODE_MATCH and dest:
        expected = dest
    fake_name = _fake_flag_for(driver)
    fake_on = bool(fake_name and _flag_on(fake_name, dotenv, environ))
    env_map = merge_runtime_environ(dotenv, environ)
    try:
        result = run_probe(
            driver,
            environ=env_map,
            expected_address=expected or None,
            hook=probe,
            account=getattr(box, "account", None),
            workspace=workspace,
        )
    except Exception as exc:
        _append(
            checks,
            CHECK_ACCOUNT_PROBE,
            STATUS_ERROR,
            "transport account probe failed",
            code=CODE_PROBE_FAILED,
        )
        del exc
        return
    if not isinstance(result, TransportProbeResult):
        _append(
            checks,
            CHECK_ACCOUNT_PROBE,
            STATUS_ERROR,
            "transport account probe returned an invalid result",
            code=CODE_PROBE_FAILED,
        )
        return

    mode = coerce_send_mode(record.send_mode) or SEND_MODE_ALLOW
    alias_driver = _alias_driver_for(mapping, record.alias_provider)
    compatible, reason = sender_route_compatible(
        provider=alias_driver,
        driver=driver,
        send_mode=mode,
    )
    if not compatible:
        _append(
            checks,
            CHECK_ACCOUNT_PROBE,
            STATUS_ERROR,
            reason or "AliasProvider route is incompatible with this Transport",
            code=CODE_INSUFFICIENT_TRANSPORT,
        )

    if result.reason == "missing_credential" or not result.credential_present:
        if fake_on and fakes_ok:
            pass
        elif not any(c.name == CHECK_TRANSPORT_CREDS and c.status == STATUS_ERROR for c in checks):
            _append(
                checks,
                CHECK_ACCOUNT_PROBE,
                STATUS_ERROR,
                "transport account probe found no live credentials",
                code=CODE_MISSING_TRANSPORT_CRED,
            )
            return
    stored_fp = str(selected.get("binding_proof_fingerprint") or "").strip()
    current_fp = _current_binding_fingerprint(
        workspace,
        selections=selected,
        vault_revisions=vault_revisions,
        pin_ref=pin_ref,
    )
    proved_addr = str(result.account_address or "").strip()
    if result.reason == "probe_failed":
        _append(
            checks,
            CHECK_ACCOUNT_PROBE,
            STATUS_ERROR,
            "transport account probe failed",
            code=CODE_PROBE_FAILED,
        )
        return
    if result.reason == "account_address_unproved" and not proved_addr:
        _append(
            checks,
            CHECK_ACCOUNT_PROBE,
            STATUS_ERROR,
            "credential presence does not prove the Transport account address",
            code=CODE_ACCOUNT_UNPROVED,
        )
        return
    proved = proved_addr.lower()
    want = str(expected or "").strip().lower()
    if want and proved and proved != want:
        _append(
            checks,
            CHECK_ACCOUNT_PROBE,
            STATUS_ERROR,
            "transport account probe did not verify the selected address",
            code=CODE_ACCOUNT_MISMATCH,
        )
        return
    if want and not proved:
        _append(
            checks,
            CHECK_ACCOUNT_PROBE,
            STATUS_ERROR,
            "transport account probe did not verify the selected address",
            code=CODE_ACCOUNT_MISMATCH,
        )
        return
    if result.reason and result.reason not in {
        None,
        "",
        "account_address_unproved",
        "missing_credential",
    } and not result.grokbot_bindable:
        _append(
            checks,
            CHECK_ACCOUNT_PROBE,
            STATUS_ERROR,
            result.reason,
            code=CODE_PROBE_FAILED,
        )
        return
    _append(
        checks,
        CHECK_ACCOUNT_PROBE,
        STATUS_OK,
        "transport account probe verified the selected address",
    )

    if workspace is not None and mail_mode in {MODE_MATCH, MODE_DEDICATED}:
        if not stored_fp or not current_fp or stored_fp != current_fp:
            _append(
                checks,
                CHECK_PROBE_FINGERPRINT,
                STATUS_ERROR,
                "transport probe fingerprint is stale for the current binding",
                code=CODE_STALE_PROBE,
            )
        else:
            _append(
                checks,
                CHECK_PROBE_FINGERPRINT,
                STATUS_OK,
                "transport probe fingerprint matches the current binding",
            )


def _check_skip_and_fallback(
    checks: list[Check],
    *,
    mapping: IdentityMap,
    selected: Mapping[str, Any],
    mail_mode: str,
    fresh_skip: bool,
    agent: str,
    any_identity: bool,
) -> None:
    from aliaster.template.mail_binding import MODE_DEDICATED, MODE_SKIPPED

    grants = mapping.policy.grants_for(agent) if agent else frozenset()
    recipient_mode = mapping.policy.recipient_mode if mapping.policy.configured else ""
    if mail_mode == MODE_SKIPPED or fresh_skip:
        if fresh_skip:
            _append(
                checks,
                CHECK_SKIP,
                STATUS_ERROR,
                "fresh Skip has no single Transport; mail.* stays disabled",
                code=CODE_FRESH_SKIP,
            )
            return
        send_modes = [
            coerce_send_mode(record.send_mode)
            for record in mapping.registry.records()
        ]
        incompatible = GRANT_SEND in grants or any(
            m in {SEND_MODE_ALLOW, SEND_MODE_NEW_THREAD} for m in send_modes
        ) or recipient_mode in SEND_CAPABLE_RECIPIENT_MODES
        if incompatible:
            _append(
                checks,
                CHECK_SKIP,
                STATUS_ERROR,
                "Skip with SEND grant, new-thread mode, or allow-all/allowlist/denylist "
                "is blocked until the fail-closed downgrade is confirmed",
                code=CODE_SKIP_INCOMPATIBLE,
            )
            return
        _append(
            checks,
            CHECK_SKIP,
            STATUS_WARN,
            SEND_UNAVAILABLE_DETAIL,
            code=CODE_SKIP_SEND,
            blocking=False,
        )
        return

    if not any_identity:
        _append(
            checks,
            CHECK_TRANSPORT,
            STATUS_ERROR,
            "no Identity Transport is bound; Gmail is not invented",
            code=CODE_UNKNOWN_TRANSPORT,
        )

    fallback_from = str(selected.get("fallback_from") or "").strip()
    if mail_mode == MODE_DEDICATED and fallback_from:
        _append(
            checks,
            CHECK_FALLBACK_PREFERRED,
            STATUS_WARN,
            str(selected.get("fallback_reason") or "preferred path failed"),
            code=CODE_PREFERRED_FAILED,
            blocking=False,
        )
        _append(
            checks,
            CHECK_FALLBACK_REPLACEMENT,
            STATUS_OK,
            "replacement single Transport is bound",
        )


def _check_principal_grants(
    checks: list[Check],
    *,
    mapping: IdentityMap,
    agent: str,
    mail_mode: str,
    fresh_skip: bool,
) -> None:
    if not agent:
        _append(
            checks,
            CHECK_PRINCIPAL,
            STATUS_ERROR,
            "ALIASTER_AGENT is missing or empty",
            code=CODE_GRANT_MISMATCH,
        )
        return
    grants = mapping.policy.grants_for(agent)
    if fresh_skip:
        _append(
            checks,
            CHECK_PRINCIPAL,
            STATUS_OK if not grants else STATUS_ERROR,
            f"ALIASTER_AGENT {agent!r} grants {sorted(grants) or '[]'}",
            code="" if not grants else CODE_GRANT_MISMATCH,
        )
        return
    if not grants:
        _append(
            checks,
            CHECK_GRANTS,
            STATUS_ERROR,
            f"ALIASTER_AGENT {agent!r} has no policy.grants entry",
            code=CODE_GRANT_MISMATCH,
        )
        return
    _append(
        checks,
        CHECK_GRANTS,
        STATUS_OK,
        f"ALIASTER_AGENT {agent!r} has grants",
    )
    _append(
        checks,
        CHECK_PRINCIPAL,
        STATUS_OK,
        f"ALIASTER_AGENT {agent!r} matches policy.grants",
    )


def _effective_from_state(
    *,
    stored_proved: list[str],
    derived: set[str],
    grants: frozenset[str],
    mail_mode: str,
    fresh_skip: bool,
    strict: bool,
    agent: str,
    mapping: IdentityMap,
    selected: Mapping[str, Any] | None = None,
) -> tuple[str, ...]:
    del mapping, agent
    from aliaster.template.mail_binding import MODE_SKIPPED

    if fresh_skip:
        return ()
    base: set[str] = set(stored_proved) if stored_proved else set(derived)
    if grants:
        if GRANT_READ not in grants:
            base.discard(GRANT_READ)
        if GRANT_REPLY not in grants:
            base.discard(GRANT_REPLY)
        if GRANT_SEND not in grants:
            base.discard(GRANT_SEND)
    if mail_mode == MODE_SKIPPED:
        base.discard(GRANT_SEND)
    # Stored mail-binding proofs follow the workspace send_mode. Advertised
    # tools cannot exceed the union of each Identity's effective send_mode.
    if derived:
        base &= derived
    from aliaster.template.errors import TemplateTransitionError
    from aliaster.template.selection import union_effective_identity_capabilities

    try:
        sel_union = union_effective_identity_capabilities(selected)
    except TemplateTransitionError:
        sel_union = frozenset()
    if sel_union:
        base &= set(sel_union)
    if not strict and not base:
        return ()
    return tuple(name for name in _CAP_ORDER if name in base)


def _finish(
    checks: list[Check],
    *,
    profile: str,
    target_state: str | None,
    capabilities: tuple[str, ...],
) -> DoctorReport:
    blocking = any(c.status == STATUS_ERROR or c.blocking for c in checks)
    ok = not blocking
    caps = capabilities if ok else ()
    tools: tuple[str, ...] = ()
    if ok and caps:
        from aliaster.template.states import tools_for_capabilities

        tools = tools_for_capabilities(frozenset(caps))
    return DoctorReport(
        checks=tuple(checks),
        ok=ok,
        profile=profile,
        target_state=target_state,
        effective_capabilities=caps,
        mail_tools=tools,
    )
