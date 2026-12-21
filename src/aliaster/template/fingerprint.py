"""Config fingerprint and health-result invalidation (Slice 1).

A stored doctor/health result is valid only for the fingerprint it was
recorded against. Changing a secret vault revision, selected
alias/destination, mail-binding mode, Transport, policy, generated file,
or deployed Aliaster version invalidates the gate result.

The digest is stored; secret *values* are never persisted. Hashing
workspace file bytes is used only to detect change.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import yaml

from aliaster.onboarding import TARGET_ENV, build_manifest
from aliaster.template.definition import (
    FINGERPRINT_FILENAMES,
    TEMPLATE_VERSION,
)
from aliaster.template.states import KNOWN_CAPABILITIES

HEALTH_INVALID_REASON_STALE = "config_fingerprint_changed"
_SAFE_CHECK_STATUSES = frozenset({"ok", "warn", "error", "fail"})
BINDING_SELECTION_KEYS: frozenset[str] = frozenset(
    {
        "provider",
        "domain",
        "alias",
        "forwarding_destination",
        "identity_name",
        "mail_binding_mode",
        "transport",
        "account_address",
        "fallback_from",
        "fallback_reason",
        "fresh_skip",
        "retain_existing",
    }
)
POLICY_SELECTION_KEYS: frozenset[str] = frozenset(
    {
        "principal",
        "recipient_policy_mode",
        "recipient_policy_recipients",
        "recipient_policy_domains",
        "allow_all_confirmed",
        "daily_quota",
        "grants",
        "send_mode",
        "identity_send_modes",
    }
)
_FINGERPRINT_SKIP_SELECTION_KEYS = frozenset(
    {
        "requested_capabilities",
        "credential_files",
        "gmail_account_binding",
        "setup_audit",
        "policy_audit",
    }
)
_LIVE_CREDENTIAL_FILE_ENV = (
    "GMAIL_OAUTH_TOKEN_PATH",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "ALIASTER_HIMALAYA_CONFIG",
)
_LIVE_TRANSPORT_VALUE_ENV = (
    "ALIASTER_GRAPH_TOKEN",
    "ALIASTER_IMAP_SMTP_PASSWORD",
)
_LIVE_ALIAS_VALUE_ENV = (
    "SIMPLELOGIN_API_KEY",
    "ADDY_API_KEY",
    "CLOUDFLARE_API_TOKEN",
)
_LIVE_CREDENTIAL_VALUE_ENV = _LIVE_TRANSPORT_VALUE_ENV + _LIVE_ALIAS_VALUE_ENV
_REPORT_SECRET_NEEDLES = (
    "refresh_token",
    "access_token",
    "ya29.",
    "begin private",
    "api_key",
    "client_secret",
    "simplelogin_api_key",
    "addy_api_key",
    "cloudflare_api_token",
    "authorization",
    "bearer ",
    "password",
)


def sanitize_health_report(report: Mapping[str, Any] | None) -> dict[str, Any]:
    """Persist only non-secret doctor summary fields.

    Caller-supplied details, env values, tokens, and unknown keys are dropped.
    """
    if not isinstance(report, Mapping):
        return {}
    out: dict[str, Any] = {}
    if "ok" in report:
        out["ok"] = bool(report["ok"])
    checks = report.get("checks")
    if isinstance(checks, list):
        cleaned: list[dict[str, Any]] = []
        for item in checks:
            if not isinstance(item, Mapping):
                continue
            name = str(item.get("name") or "")[:80]
            status = str(item.get("status") or "").strip().lower()
            if status not in _SAFE_CHECK_STATUSES:
                continue
            lowered = name.lower()
            if any(needle in lowered for needle in _REPORT_SECRET_NEEDLES):
                name = "[redacted]"
            row: dict[str, Any] = {"name": name, "status": status}
            code = str(item.get("code") or "").strip()
            if code and all(needle not in code.lower() for needle in _REPORT_SECRET_NEEDLES):
                row["code"] = code[:80]
            if "blocking" in item:
                row["blocking"] = bool(item.get("blocking"))
            cleaned.append(row)
        out["checks"] = cleaned
    caps = report.get("effective_capabilities")
    if isinstance(caps, list):
        out["effective_capabilities"] = [
            str(item)
            for item in caps
            if str(item) in KNOWN_CAPABILITIES
        ]
    if "profile" in report:
        out["profile"] = str(report.get("profile") or "")[:40]
    return out


def _secret_env_keys() -> frozenset[str]:
    return frozenset(
        fld.key
        for component in build_manifest().components
        for fld in component.fields
        if fld.secret and fld.target == TARGET_ENV
    )


def _canonicalize(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _canonicalize(value[k]) for k in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [_canonicalize(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def compute_fingerprint(material: Mapping[str, Any]) -> str:
    """Stable SHA-256 hex digest of canonicalized non-secret material."""
    payload = json.dumps(
        _canonicalize(dict(material)),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _file_digest(path: Path) -> str:
    if not path.is_file():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def live_credential_material(
    workspace: Path,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Non-secret digests of Transport credentials the runtime will actually use.

    An explicit ``environ`` mapping (including ``{}``) is the injection
    boundary and does not read ``os.environ`` for values. An explicit
    empty process value still denies dotenv / file fill when ``environ``
    is passed. ``environ is None`` uses process environment over
    workspace ``.env``. File-backed credentials from
    ``credential_files`` / ``*_FILE`` / scoped well-known paths are
    resolved with the same precedence as MCP so health stays valid when
    the path is not in the process environment. File contents are hashed;
    secret *values* are not stored.
    """
    from aliaster.credential_files import (
        _is_placeholder,
        configured_credential_env_names,
        consider_google_application_credentials,
        digest_secret_file,
        gmail_token_policy_env_name,
        resolved_credential_source,
    )
    from aliaster.slctl.config import load_dotenv

    env_path = Path(workspace) / ".env"
    dotenv = load_dotenv(env_path) if env_path.is_file() else {}
    merged = resolved_credential_source(
        workspace=workspace,
        dotenv_path=env_path if env_path.is_file() else None,
        environ=environ,
    )
    configured = configured_credential_env_names(workspace)
    files: dict[str, str] = {}
    for key in _LIVE_CREDENTIAL_FILE_ENV:
        raw = str(merged.get(key) or "").strip()
        if _is_placeholder(raw):
            raw = ""
        if key == "GOOGLE_APPLICATION_CREDENTIALS":
            files[key] = ""
            continue
        if key == "GMAIL_OAUTH_TOKEN_PATH":
            from aliaster.secret_store import load_declaration, resolve_gmail_seed

            if load_declaration(workspace).is_keychain_read:
                seed = resolve_gmail_seed(
                    workspace=workspace,
                    environ=environ,
                    dotenv=dotenv,
                    gmail_transport=True,
                )
                files[key] = hashlib.sha256(seed.data).hexdigest() if seed is not None else ""
                continue
        if key == "GMAIL_OAUTH_TOKEN_PATH" and not raw:
            if consider_google_application_credentials(
                workspace=workspace, environ=merged, dotenv=dotenv
            ):
                gac = str(merged.get("GOOGLE_APPLICATION_CREDENTIALS") or "").strip()
                if gac and not _is_placeholder(gac):
                    raw = gac
        if (configured and key not in configured) or not raw or _is_placeholder(raw):
            files[key] = ""
            continue
        files[key] = digest_secret_file(
            Path(raw).expanduser(),
            env_name=gmail_token_policy_env_name(key),
        )
    values: dict[str, str] = {}
    for key in _LIVE_CREDENTIAL_VALUE_ENV:
        raw = str(merged.get(key) or "").strip()
        if _is_placeholder(raw):
            raw = ""
        if configured and key not in configured:
            values[key] = ""
        else:
            values[key] = hashlib.sha256(raw.encode("utf-8")).hexdigest() if raw else ""
    return {
        "files": files,
        "values": {key: values[key] for key in _LIVE_TRANSPORT_VALUE_ENV},
        "alias_values": {key: values[key] for key in _LIVE_ALIAS_VALUE_ENV},
    }


def live_credential_fingerprint(
    workspace: Path,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """SHA-256 of :func:`live_credential_material`. Never a raw secret."""
    return compute_fingerprint(live_credential_material(workspace, environ=environ))


def live_transport_credential_fingerprint(
    workspace: Path,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Digest of Transport files/values only. Alias keys do not rebuild the pool."""
    material = live_credential_material(workspace, environ=environ)
    return compute_fingerprint(
        {"files": material.get("files") or {}, "values": material.get("values") or {}}
    )


def live_credential_health_pair(
    workspace: Path,
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Full health digest (includes alias keys) and transport-only digest."""
    material = live_credential_material(workspace, environ=environ)
    full = compute_fingerprint(material)
    transport = compute_fingerprint(
        {"files": material.get("files") or {}, "values": material.get("values") or {}}
    )
    return full, transport


def workspace_fingerprint_material(
    workspace: Path,
    *,
    pin_ref: str | None,
    vault_revisions: Mapping[str, str] | None = None,
    selections: Mapping[str, Any] | None = None,
    reported_capabilities: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Build fingerprint inputs from the workspace. Secret values are not copied."""
    from aliaster.slctl.config import load_dotenv

    secret_keys = _secret_env_keys()
    env_path = workspace / ".env"
    dotenv = load_dotenv(env_path) if env_path.is_file() else {}
    # Same quote-stripping / empty-omit rule as load_dotenv: KEY="" is unset.
    secret_presence = {key: True for key in secret_keys if key in dotenv}
    file_digests = {
        name: _file_digest(workspace / name) for name in FINGERPRINT_FILENAMES
    }
    return {
        "template_version": TEMPLATE_VERSION,
        "pin_ref": pin_ref or "",
        "files": file_digests,
        "secret_presence": secret_presence,
        "vault_revisions": dict(vault_revisions or {}),
        "selections": {
            key: value
            for key, value in dict(selections or {}).items()
            if key not in _FINGERPRINT_SKIP_SELECTION_KEYS
        },
        "reported_capabilities": list(reported_capabilities),
        # Include raw .env bytes digest so a secret *value* change invalidates
        # even when presence and vault revisions stay the same. The digest is
        # not the secret.
        "env_bytes": _file_digest(env_path),
    }


def _binding_identity_fields(name: str, body: Mapping[str, Any]) -> dict[str, Any]:
    """Structural Identity fields that bind provider/mailbox/transport.

    Policy, send_mode (policy-derived), and YAML lifecycle are excluded so a
    confirmed recipient-policy rewrite does not look like a binding change.
    """
    return {
        "name": name,
        "alias": body.get("alias"),
        "mailbox": body.get("mailbox"),
        "transport": body.get("transport"),
        "alias_provider": body.get("alias_provider"),
    }


def identities_binding_structure(workspace: Path) -> dict[str, Any]:
    """Binding-relevant identities.yaml view. Missing file is not empty-present."""
    path = workspace / "identities.yaml"
    if not path.is_file():
        return {"present": False}
    try:
        payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError, UnicodeError):
        return {"present": True, "unreadable": True}
    if not isinstance(payload, dict):
        return {"present": True, "unreadable": True}
    identities = payload.get("identities")
    binding_identities: list[Any] = []
    if isinstance(identities, dict):
        for name in sorted(identities, key=str):
            body = identities[name]
            if isinstance(body, Mapping):
                binding_identities.append(_binding_identity_fields(str(name), body))
            else:
                binding_identities.append({"name": str(name), "invalid": True})
    elif isinstance(identities, list):
        for item in identities:
            if isinstance(item, Mapping):
                binding_identities.append(
                    _binding_identity_fields(str(item.get("name") or ""), item)
                )
            else:
                binding_identities.append({"invalid": True})
    elif identities is not None:
        return {"present": True, "unreadable": True}
    return {
        "present": True,
        "identities": binding_identities,
        "mailboxes": payload.get("mailboxes"),
        "transports": payload.get("transports"),
    }


def binding_fingerprint_material(
    workspace: Path,
    *,
    pin_ref: str | None,
    vault_revisions: Mapping[str, str] | None = None,
    selections: Mapping[str, Any] | None = None,
    discovery_digest: str = "",
) -> dict[str, Any]:
    """Provider/binding/proof material. Policy-only edits must not change this."""
    selected = dict(selections or {})
    return {
        "template_version": TEMPLATE_VERSION,
        "pin_ref": pin_ref or "",
        "vault_revisions": dict(vault_revisions or {}),
        "discovery_digest": discovery_digest,
        "binding": {
            key: selected.get(key)
            for key in sorted(BINDING_SELECTION_KEYS)
            if key in selected
        },
        "files": {
            "identities.yaml": identities_binding_structure(workspace),
        },
    }


def policy_fingerprint_material(
    *,
    selections: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    selected = dict(selections or {})
    return {
        "policy": {
            key: selected.get(key)
            for key in sorted(POLICY_SELECTION_KEYS)
            if key in selected
        }
    }


@dataclass(frozen=True)
class HealthRecord:
    """Last doctor/health result, keyed by config fingerprint."""

    fingerprint: str
    ok: bool
    report: dict[str, Any]
    valid: bool
    invalid_reason: str | None = None
    reported_capabilities: tuple[str, ...] = ()
    credential_fingerprint: str = ""
    transport_credential_fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "fingerprint": self.fingerprint,
            "ok": self.ok,
            "report": sanitize_health_report(self.report),
            "valid": self.valid,
            "reported_capabilities": list(self.reported_capabilities),
            "credential_fingerprint": self.credential_fingerprint,
            "transport_credential_fingerprint": self.transport_credential_fingerprint,
        }
        if self.invalid_reason:
            data["invalid_reason"] = self.invalid_reason
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HealthRecord:
        caps = tuple(
            str(item)
            for item in (data.get("reported_capabilities") or ())
            if str(item) in KNOWN_CAPABILITIES
        )
        return cls(
            fingerprint=str(data.get("fingerprint") or ""),
            ok=bool(data.get("ok")),
            report=sanitize_health_report(data.get("report") or {}),
            valid=bool(data.get("valid", True)),
            invalid_reason=(
                str(data["invalid_reason"]) if data.get("invalid_reason") else None
            ),
            reported_capabilities=caps,
            credential_fingerprint=str(data.get("credential_fingerprint") or ""),
            transport_credential_fingerprint=str(
                data.get("transport_credential_fingerprint") or ""
            ),
        )


def invalidate_health(record: HealthRecord | None, current_fingerprint: str) -> HealthRecord | None:
    """Return a valid record only when the fingerprint still matches."""
    if record is None:
        return None
    if record.fingerprint == current_fingerprint:
        return record
    return HealthRecord(
        fingerprint=record.fingerprint,
        ok=record.ok,
        report=record.report,
        valid=False,
        invalid_reason=HEALTH_INVALID_REASON_STALE,
        reported_capabilities=record.reported_capabilities,
        credential_fingerprint=record.credential_fingerprint,
        transport_credential_fingerprint=record.transport_credential_fingerprint,
    )
