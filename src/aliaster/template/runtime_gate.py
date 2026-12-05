"""Read-only, per-request enforcement of a template's persisted MCP gate."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Mapping

from aliaster.cases import CaseStore, default_cases_path
from aliaster.credential_files import (
    _is_placeholder,
    _read_secret_file_bytes,
    gmail_token_path_from_mapping,
    resolved_credential_source,
)
from aliaster.exceptions import IdentityConfigError, TemplateGateClosedError
from aliaster.identities import IdentityMap
from aliaster.slctl.config import load_dotenv
from aliaster.runtime_config import template_workspace
from aliaster.template.activation import vault_fingerprint, verify_persisted_active
from aliaster.template.connector import (
    REGISTRATION_FILENAME,
    TEMPLATE_WORKSPACE_ENV,
    McpRegistration,
    assert_enabled_within_subset,
    venv_mcp_command,
)
from aliaster.template.deploy import checkout_dir
from aliaster.template.fingerprint import binding_fingerprint_material, compute_fingerprint
from aliaster.template.machine import STATE_DIRNAME, STATE_FILENAME, TemplateMachine
from aliaster.template.secrets import vault_placeholder
from aliaster.template.states import (
    ENCRYPTED_FILE_VAULT_ENV_NAMES,
    FROZEN_MCP_TOOLS,
    TemplateState,
    tools_for_capabilities,
)


def credential_fingerprint(
    vault_bindings: Mapping[str, str], environ: Mapping[str, str] | None = None,
    *, dotenv_path: Path | None = None, workspace: Path | None = None,
    strip_settings: bool = True,
) -> str:
    """Hash injected credentials/immutable seed files, never derived OAuth caches.

    Resolves raw env, workspace ``.env``, and ``*_FILE`` / registration paths
    with the same precedence as preflight, finalize, doctor, and MCP start.
    Values and file paths are never persisted or included in error messages.
    The caller records the digest when validating the binding/health result.

    Binding *settings* (allowlists, endpoints) are stripped before hashing
    so ``.env`` / process padding does not mint a distinct digest. Pass
    ``strip_settings=False`` only to reconstruct a pre-#61 stored digest.
    """
    material: dict[str, str] = {}
    ws = Path(workspace) if workspace is not None else None
    if ws is None and dotenv_path is not None:
        ws = Path(dotenv_path).expanduser().resolve().parent
    binding_env = {
        "SIMPLELOGIN_API_KEY": ("SIMPLELOGIN_BASE_URL", "ALIASTER_DOMAIN_ALLOWLIST"),
        "ADDY_API_KEY": ("ADDY_BASE_URL", "ADDY_DOMAIN_ALLOWLIST"),
        "CLOUDFLARE_API_TOKEN": ("CLOUDFLARE_EMAIL_BASE_URL", "CLOUDFLARE_ZONE_ID", "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_EMAIL_DOMAIN_ALLOWLIST"),
        "ALIASTER_GRAPH_TOKEN": ("ALIASTER_GRAPH_BASE_URL", "ALIASTER_GRAPH_ACCOUNT_MAP"),
        "GMAIL_OAUTH_TOKEN_PATH": ("ALIASTER_GMAIL_ACCOUNT_MAP",),
        "ALIASTER_IMAP_SMTP_PASSWORD": ("ALIASTER_IMAP_HOST", "ALIASTER_IMAP_PORT", "ALIASTER_SMTP_HOST", "ALIASTER_SMTP_PORT", "ALIASTER_IMAP_SMTP_USERNAME", "ALIASTER_IMAP_SMTP_ACCOUNT_MAP"),
        "ALIASTER_HIMALAYA_CONFIG": ("ALIASTER_HIMALAYA_ACCOUNT_MAP", "ALIASTER_HIMALAYA_BIN"),
    }
    try:
        source = resolved_credential_source(
            workspace=ws,
            dotenv_path=dotenv_path,
            environ=environ,
            required_env=tuple(str(name) for name in vault_bindings),
        )
        for name in sorted(vault_bindings):
            vault_placeholder(name)  # Reject unknown bindings before file reads.
            if name == "GMAIL_OAUTH_TOKEN_PATH":
                from aliaster.secret_store import load_declaration, resolve_gmail_seed

                if ws is not None and load_declaration(ws).is_keychain_read:
                    seed = resolve_gmail_seed(
                        workspace=ws,
                        environ=source,
                        dotenv=None,
                        gmail_transport=True,
                    )
                    if seed is None or not seed.data:
                        raise ValueError("empty credential")
                    raw = seed.data
                    material[name] = hashlib.sha256(raw).hexdigest()
                    for setting in binding_env.get(name, ()):
                        setting_val = str(source.get(setting) or "")
                        if strip_settings:
                            setting_val = setting_val.strip()
                        material[setting] = hashlib.sha256(setting_val.encode("utf-8")).hexdigest()
                    continue
                value = gmail_token_path_from_mapping(
                    source, workspace=ws, gmail_transport=True
                )
            else:
                value = str(source.get(name) or "").strip()
            if _is_placeholder(value):
                value = ""
            if not value:
                raise ValueError("empty credential")
            raw = (
                _read_secret_file_bytes(Path(value).expanduser(), env_name=name)
                if name in ENCRYPTED_FILE_VAULT_ENV_NAMES
                else value.encode("utf-8")
            )
            if not raw:
                raise ValueError("empty credential")
            material[name] = hashlib.sha256(raw).hexdigest()
            for setting in binding_env.get(name, ()):
                setting_val = str(source.get(setting) or "")
                if strip_settings:
                    setting_val = setting_val.strip()
                material[setting] = hashlib.sha256(setting_val.encode("utf-8")).hexdigest()
    except Exception:
        raise IdentityConfigError("template credential proof is missing or unreadable") from None
    if not material:
        raise IdentityConfigError("template credential proof is missing")
    return compute_fingerprint(material)


def credential_fingerprint_matches(
    stored: str,
    vault_bindings: Mapping[str, str],
    environ: Mapping[str, str] | None = None,
    *,
    dotenv_path: Path | None = None,
    workspace: Path | None = None,
    canonical: str | None = None,
) -> bool:
    """True when ``stored`` is the canonical (stripped) or pre-#61 digest.

    Recording always uses stripped settings. Verification accepts the
    unstripped digest so an ACTIVE workspace whose ``.env`` / process
    values have leading or trailing whitespace does not close the MCP
    gate after upgrading onto the strip rule.

    ``canonical``, when given, is that stripped digest already read for
    the same bindings and environment. It is the only stripped value
    compared. The legacy fallback still reads once, with
    ``strip_settings=False``, only when the stripped digest does not match.
    """
    expected = str(stored or "")
    if not expected:
        return False
    kwargs = {
        "dotenv_path": dotenv_path,
        "workspace": workspace,
    }
    if canonical is None:
        stripped = credential_fingerprint(
            vault_bindings, environ, strip_settings=True, **kwargs
        )
    else:
        stripped = canonical
    if expected == stripped:
        return True
    legacy = credential_fingerprint(
        vault_bindings, environ, strip_settings=False, **kwargs
    )
    return expected == legacy


def _json_object(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("expected object")
    return payload


class TemplateRuntimeGate:
    """Verify a loaded mapping against persisted proofs before use.

    MCP may replace this gate only together with a reloaded mapping and
    refreshed adapters. The open case-store identity survives such reloads.
    """

    def __init__(
        self, workspace: Path, *, mapping: IdentityMap, store: CaseStore,
        agent: str, dotenv_path: Path, loaded_config_fingerprint: str,
        store_identity: tuple[int, int] | None = None,
    ) -> None:
        self.workspace = workspace.resolve(strict=True)
        self.mapping = mapping
        self.store = store
        self.agent = agent
        self.dotenv_path = dotenv_path
        self._loaded_config_fingerprint = loaded_config_fingerprint
        self._store_identity = store_identity
        self._enabled_tools: tuple[str, ...] = ()
        self.verify()

    def enabled_tools(self) -> tuple[str, ...]:
        """Last-verified registration ``enabled_tools``, in catalog order."""
        return self._enabled_tools

    def verify(self, tool: str | None = None) -> None:
        try:
            self._verify(tool)
        except Exception as exc:
            # Parse errors and injected exceptions may contain credential bytes.
            raise TemplateGateClosedError() from exc

    def _verify(self, tool: str | None) -> None:
        workspace = self.workspace
        try:
            (workspace / STATE_DIRNAME / "policy-edit.pending").lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError("template policy transaction is incomplete")
        yaml_path = workspace / "identities.yaml"
        if self.mapping.path.resolve(strict=True) != yaml_path.resolve(strict=True):
            raise ValueError("template config path mismatch")
        if hashlib.sha256(yaml_path.read_bytes()).hexdigest() != self._loaded_config_fingerprint:
            raise ValueError("template configuration no longer matches the loaded mapping")
        if self.dotenv_path.resolve() != (workspace / ".env").resolve():
            raise ValueError("template dotenv path mismatch")
        dotenv = load_dotenv(self.dotenv_path)
        for name in (
            "ALIASTER_GMAIL_FAKE", "ALIASTER_GRAPH_FAKE",
            "ALIASTER_IMAP_SMTP_FAKE", "ALIASTER_HIMALAYA_FAKE",
        ):
            if os.environ.get(name, dotenv.get(name, "")).strip().lower() in {"1", "true", "yes", "on"}:
                raise ValueError("template production gate cannot use a fake transport")
        cases_path = workspace / "cases.db"
        if self.store.path.resolve(strict=True) != cases_path.resolve(strict=True):
            raise ValueError("template cases path mismatch")
        if default_cases_path(dotenv_path=self.dotenv_path).resolve(strict=True) != cases_path.resolve(strict=True):
            raise ValueError("template cases environment changed")
        stat = cases_path.stat()
        store_identity = (stat.st_dev, stat.st_ino)
        if self._store_identity is not None and self._store_identity != store_identity:
            raise ValueError("template case store replaced")

        state_path = workspace / STATE_DIRNAME / STATE_FILENAME
        raw_state = _json_object(state_path)
        health = raw_state.get("health")
        if (
            raw_state.get("state") != TemplateState.ACTIVE.value
            or raw_state.get("final_verification") is not True
            or not isinstance(health, dict)
            or health.get("ok") is not True
            or health.get("valid") is not True
        ):
            raise ValueError("template is not finally ACTIVE")
        machine = TemplateMachine.load(workspace)
        if not machine.health_is_valid() or machine.pin is None:
            raise ValueError("template health or pin is invalid")
        pin_text = (checkout_dir(workspace) / "PIN").read_text(encoding="utf-8").strip()
        if pin_text != f"{machine.pin.kind}:{machine.pin.ref}":
            raise ValueError("template checkout pin changed")

        selected = str(machine.selections.get("principal") or "").strip()
        current = os.environ.get("ALIASTER_AGENT", "").strip()
        if (
            not selected
            or self.agent.casefold() != selected.casefold()
            or current.casefold() != selected.casefold()
        ):
            raise ValueError("template principal changed")
        config_env = os.environ.get("ALIASTER_CONFIG")
        if config_env is not None and Path(config_env).expanduser().resolve(strict=True) != yaml_path.resolve(strict=True):
            raise ValueError("template config environment changed")
        explicit = os.environ.get(TEMPLATE_WORKSPACE_ENV)
        if explicit is not None and Path(explicit).expanduser().resolve(strict=True) != workspace:
            raise ValueError("template workspace environment changed")

        discovery_path = workspace / STATE_DIRNAME / "discovery.json"
        discovery_digest = hashlib.sha256(discovery_path.read_bytes()).hexdigest()
        binding_fp = compute_fingerprint(binding_fingerprint_material(
            workspace, pin_ref=machine.pin.ref,
            vault_revisions=machine.vault_bindings, selections=machine.selections,
            discovery_digest=discovery_digest,
        ))
        if machine.selections.get("binding_proof_fingerprint") != binding_fp:
            raise ValueError("template binding proof changed")
        live_credentials = credential_fingerprint(
            machine.vault_bindings, dotenv_path=self.dotenv_path, workspace=workspace,
        )
        stored_credentials = str(
            machine.selections.get("credential_proof_fingerprint") or ""
        )
        if not credential_fingerprint_matches(
            stored_credentials,
            machine.vault_bindings,
            dotenv_path=self.dotenv_path,
            workspace=workspace,
            canonical=live_credentials,
        ):
            raise ValueError("template credentials changed")
        vault_fp = vault_fingerprint(machine.vault_bindings)
        audit = machine.activation_audit
        if audit.get("vault_fingerprint") != vault_fp:
            raise ValueError("template activation vault proof changed")
        assert machine.health is not None
        config_fp = machine.health.fingerprint
        if audit.get("config_fingerprint") != config_fp:
            raise ValueError("template activation config proof changed")
        verify_persisted_active(
            yaml_path=yaml_path, store=self.store, actor=str(audit.get("actor") or ""),
            config_fingerprint=str(audit.get("config_fingerprint") or ""),
            vault_fingerprint_value=vault_fp,
            activation_config_fingerprint=audit.get("activation_config_fingerprint"),
        )

        raw_registration = _json_object(workspace / STATE_DIRNAME / REGISTRATION_FILENAME)
        if raw_registration.get("enabled") is not True:
            raise ValueError("template registration is disabled")
        registration = McpRegistration.from_dict(raw_registration)
        caps = tuple(name for name in machine.reported_capabilities if name in machine.health.reported_capabilities)
        assert_enabled_within_subset(registration, caps)
        if registration.tools != FROZEN_MCP_TOOLS:
            raise ValueError("template catalog changed")
        if registration.enabled_tools != tools_for_capabilities(frozenset(registration.effective_capabilities)):
            raise ValueError("template tools and capabilities differ")
        if registration.command != str(venv_mcp_command(workspace)) or registration.args:
            raise ValueError("template command changed")
        env = registration.env or {}
        expected = {
            "ALIASTER_CONFIG": "${WORKDIR}/identities.yaml",
            "ALIASTER_CASES": "${WORKDIR}/cases.db",
            TEMPLATE_WORKSPACE_ENV: "${WORKDIR}",
            "ALIASTER_AGENT": selected,
            **{name: vault_placeholder(name) for name in machine.vault_bindings},
        }
        if env != expected:
            raise ValueError("template registration environment changed")
        self._enabled_tools = tuple(
            name for name in FROZEN_MCP_TOOLS if name in registration.enabled_tools
        )
        if tool is not None and tool not in self._enabled_tools:
            raise ValueError("template tool not proved")

        # Reject an onboarding transaction that began while proof files were
        # being read, instead of joining evidence from two different versions.
        if _json_object(state_path) != raw_state:
            raise ValueError("template state changed during verification")
        if _json_object(workspace / STATE_DIRNAME / REGISTRATION_FILENAME) != raw_registration:
            raise ValueError("template registration changed during verification")
        if hashlib.sha256(yaml_path.read_bytes()).hexdigest() != self._loaded_config_fingerprint:
            raise ValueError("template config changed during verification")
        try:
            (workspace / STATE_DIRNAME / "policy-edit.pending").lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError("template policy transaction began during verification")

        self._store_identity = store_identity
