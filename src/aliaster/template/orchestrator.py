"""Host-facing Grok Bot template orchestrator (Slices 1–6).

Confirmation is the first side effect. One confirmed action reaches
``DEPLOYED`` (pinned checkout/install, ``.venv``, disabled MCP). Slice 2
then asks for AliasProvider first and binds the selected provider's
encrypted secret through process-environment injection. Slice 3 discovers
provider domains/aliases/destinations behind session facades. Slice 4a
selects a proven binding, principal, and four-mode recipient policy.
Slice 4b decides the single Identity Transport (match-forwarding,
dedicated-outbound replacement, or explicit Skip) and generates
``CONFIGURED``. Slice 4c resolves that one Transport through the catalog at
MCP/runtime. Slice 5a runs the strict Grok Bot doctor gate. Slice 5b
performs audited CREATED→ACTIVE activation, provenance checks, and final
verification before MCP starts.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from aliaster.template.connector import (
    McpRegistration,
    REGISTRATION_FILENAME,
    assert_enabled_within_subset,
    cursor_mcp_registration_path,
    disabled_registration,
    install_cursor_mcp,
    refresh_installed_cursor_mcp,
    registration_for_state,
    venv_mcp_command,
    write_cursor_mcp_registration,
)
from aliaster.template.definition import (
    FULL_SEND_EXTRAS,
    PinSpec,
    validate_pin,
)
from aliaster.template.deploy import (
    PinnedWorkspaceInstaller,
    WorkspaceInstaller,
    checkout_dir,
    protected_user_paths,
    resolve_workspace,
    venv_dir,
)
from aliaster.template.errors import (
    TemplateCapabilityError,
    TemplateDeployError,
    TemplateError,
    TemplateNotConfirmedError,
    TemplateSecretError,
    TemplateTransitionError,
    TemplateDiscoveryError,
)
from aliaster.template.fingerprint import (
    HealthRecord,
    compute_fingerprint,
    live_credential_health_pair,
    sanitize_health_report,
    workspace_fingerprint_material,
)
from aliaster.template.machine import TemplateMachine, _as_str_list
from aliaster.template.prompt import next_prompt_for
from aliaster.template.redact import (
    HostLog,
    assert_argv_secret_free,
    assert_payload_secret_free,
)
from aliaster.template.secrets import (
    ANSWERS_FILENAME,
    answers_payload,
    assert_only_selected_provider_secret,
    assert_revision_is_not_secret,
    identity_records_from_selections,
    inject_consumer_env,
    launch_argv,
    read_process_secret,
    reject_secret_kwargs,
    selected_vault_env_names,
    vault_placeholder,
    write_answers_file,
)
from aliaster.template.states import (
    FROZEN_MCP_TOOLS,
    KNOWN_CAPABILITIES,
    PROVIDER_VAULT_ENV_KEYS,
    VAULT_CONSUMERS,
    TemplateState,
    normalize_provider,
    provider_vault_env_key,
    successor,
)

DISCOVERY_FILENAME = "discovery.json"
COMPROMISED_RESTORE_NOTICE = (
    "Confirm the alias is safe before reuse. "
    "This identity stays unusable until the workspace gate is passed again."
)

TransitionHook = Callable[[TemplateState, TemplateState], None]


def _restore_protected(existing: Mapping[Path, bytes]) -> None:
    for path, before in existing.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(before)


@dataclass(frozen=True)
class TemplateSnapshot:
    state: TemplateState
    history: tuple[str, ...]
    connector: McpRegistration
    health: HealthRecord | None
    pin: PinSpec | None
    workspace: Path
    provider: str | None = None
    vault_bindings: dict[str, str] | None = None
    next_prompt: dict[str, Any] | None = None
    discovery: dict[str, Any] | None = None
    mail_binding: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "state": self.state.value,
            "history": list(self.history),
            "connector": self.connector.to_dict(),
            "workspace": str(self.workspace),
            "provider": self.provider,
            "vault_bindings": dict(self.vault_bindings or {}),
            "next_prompt": self.next_prompt,
            "discovery": self.discovery,
            "mail_binding": self.mail_binding,
        }
        if self.pin is not None:
            data["pin"] = self.pin.to_dict()
        if self.health is not None:
            data["health"] = self.health.to_dict()
        return data


class TemplateOrchestrator:
    """Resumable host orchestrator.

    Constructing it does not checkout, install, or request secrets. Observing a
    previously ``ACTIVE`` workspace whose health fingerprint is stale may
    persist a disabled MCP registration so hosts that read the file stay
    fail-closed.
    """

    def __init__(
        self,
        workspace: Path,
        *,
        pin: PinSpec | None = None,
        installer: WorkspaceInstaller | None = None,
        on_transition: TransitionHook | None = None,
        host_log: Callable[[str], None] | None = None,
    ) -> None:
        self.workspace = resolve_workspace(workspace)
        self._pin_arg = pin
        self.installer: WorkspaceInstaller = installer or PinnedWorkspaceInstaller()
        self._on_transition = on_transition
        self.machine = TemplateMachine.load(self.workspace)
        self._apply_explicit_pin(pin)
        self.secret_requests: list[str] = []
        self.provider_api_calls: list[str] = []
        self.transport_probes: list[str] = []
        self._redaction_secrets: tuple[str, ...] = ()
        self.host_log = HostLog(sink=host_log)
        self._last_discovery: dict[str, Any] | None = None
        self._fingerprint_environ: dict[str, str] | None = None
        self.restore_notice = ""
        self._restore_secret_request_names()
        self._refresh_health_validity()
        self._sync_disabled_registration()

    def _apply_explicit_pin(self, pin: PinSpec | None) -> None:
        """Honor a caller-supplied pin. Do not silently keep a persisted older pin."""
        if pin is None:
            return
        incoming = validate_pin(pin)
        current = self.machine.pin
        if current is None:
            self.machine.pin = incoming
            return
        if current.to_dict() == incoming.to_dict():
            return
        self.machine.pin = incoming
        self.machine.refresh_health()
        if self.machine.state is not TemplateState.UNINITIALIZED:
            self.machine.persist()

    def _refresh_health_validity(self) -> None:
        self.machine.refresh_health()

    def _restore_secret_request_names(self) -> None:
        provider = str(self.machine.selections.get("provider") or "").strip()
        if not provider:
            self.secret_requests = []
            return
        try:
            name = provider_vault_env_key(provider)
        except TemplateError:
            self.secret_requests = []
            return
        self.secret_requests = [name]

    def _log(self, message: str) -> None:
        self.host_log.set_secrets(self._redaction_secrets)
        self.host_log.emit(message)

    def _vault_env_names(self) -> tuple[str, ...]:
        provider = str(self.machine.selections.get("provider") or "").strip()
        return selected_vault_env_names(provider, self.machine.vault_bindings)

    def _discovery_path(self) -> Path:
        return self.workspace / ".aliaster" / DISCOVERY_FILENAME

    def _load_discovery(self) -> dict[str, Any] | None:
        if self._last_discovery is not None:
            return self._last_discovery
        path = self._discovery_path()
        if not path.is_file():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, TypeError):
            return None
        if not isinstance(payload, dict):
            return None
        return payload

    def _write_discovery(self, payload: Mapping[str, Any]) -> None:
        from aliaster.discovery import assert_discovery_public

        data = dict(payload)
        assert_discovery_public(data, what="discovery.json")
        assert_payload_secret_free(data, self._redaction_secrets, what="discovery.json")
        path = self._discovery_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        tmp.replace(path)
        self._last_discovery = data

    def _answers_path(self) -> Path:
        return self.workspace / ANSWERS_FILENAME

    def _answers_bytes(self) -> bytes | None:
        path = self._answers_path()
        if path.is_file():
            return path.read_bytes()
        return None

    def _restore_answers_bytes(self, previous: bytes | None) -> None:
        path = self._answers_path()
        if previous is None:
            if path.is_file():
                path.unlink()
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(previous)

    def _identities_bytes(self) -> bytes | None:
        path = self.workspace / "identities.yaml"
        if path.is_file():
            return path.read_bytes()
        return None

    def _restore_identities_bytes(self, previous: bytes | None) -> None:
        path = self.workspace / "identities.yaml"
        if previous is None:
            if path.is_file():
                path.unlink()
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(previous)

    def _env_bytes(self) -> bytes | None:
        path = self.workspace / ".env"
        if path.is_file():
            return path.read_bytes()
        return None

    def _restore_env_bytes(self, previous: bytes | None) -> None:
        path = self.workspace / ".env"
        if previous is None:
            if path.is_file():
                path.unlink()
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(previous)

    def _discovery_bytes(self) -> bytes | None:
        path = self._discovery_path()
        if path.is_file():
            return path.read_bytes()
        return None

    def _restore_discovery_bytes(self, previous: bytes | None) -> None:
        path = self._discovery_path()
        if previous is None:
            if path.is_file():
                path.unlink()
            self._last_discovery = None
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(previous)
        self._last_discovery = None

    def _stored_credential_files(self) -> dict[str, str]:
        raw = self.machine.selections.get("credential_files")
        if not isinstance(raw, dict):
            return {}
        return {
            str(k): str(v)
            for k, v in raw.items()
            if str(k).strip() and str(v).strip()
        }

    def _registration_credential_files(self) -> dict[str, str]:
        from aliaster.credential_files import registration_files_from_state

        return registration_files_from_state(self._stored_credential_files())

    def _capture_credential_files(
        self,
        environ: Mapping[str, str] | None,
        *,
        selections: Mapping[str, Any] | None = None,
    ) -> dict[str, str]:
        from aliaster.credential_files import capture_credential_file_paths

        stored = capture_credential_file_paths(
            environ,
            existing=self._stored_credential_files(),
            dotenv_path=self.workspace / ".env",
            workspace=self.workspace,
            selections=selections if selections is not None else self.machine.selections,
        )
        if stored:
            self.machine.selections["credential_files"] = stored
        return stored

    def _credential_proof_matches(self, source: Mapping[str, str], stored: str) -> bool | None:
        """Return whether ``stored`` matches, or None when credentials are unreadable."""
        from aliaster.exceptions import IdentityConfigError
        from aliaster.template.runtime_gate import credential_fingerprint_matches

        try:
            return credential_fingerprint_matches(
                stored,
                self.machine.vault_bindings,
                source,
                dotenv_path=self.workspace / ".env",
                workspace=self.workspace,
            )
        except IdentityConfigError:
            return None

    def _assert_credentials_match_proof(self, source: Mapping[str, str]) -> None:
        """Reject preflight when the live credential digest differs from the stored proof.

        First onboarding has no baseline yet and is allowed through. A passing
        preflight records that baseline once. An existing proof is never
        rewritten here; a changed digest requires ``reprove-binding``.
        Unreadable credentials stay a doctor failure so a blocked preflight
        still records health without dropping the stored proof.
        """
        stored = str(self.machine.selections.get("credential_proof_fingerprint") or "")
        if not stored:
            return
        matches = self._credential_proof_matches(source, stored)
        if matches is None or matches:
            return
        raise TemplateTransitionError(
            "credentials changed; run reprove-binding before preflight"
        )

    def _store_credential_proof_fingerprint(
        self,
        source: Mapping[str, str],
        *,
        required: bool,
    ) -> None:
        """Record a non-secret digest of injected credentials. Never logs values."""
        from aliaster.exceptions import IdentityConfigError
        from aliaster.template.runtime_gate import credential_fingerprint

        dotenv_path = self.workspace / ".env"
        try:
            self.machine.selections["credential_proof_fingerprint"] = (
                credential_fingerprint(
                    self.machine.vault_bindings,
                    source,
                    dotenv_path=dotenv_path,
                    workspace=self.workspace,
                )
            )
        except IdentityConfigError:
            self.machine.selections.pop("credential_proof_fingerprint", None)
            if required:
                raise TemplateTransitionError(
                    "credentials are missing or unreadable; binding cannot be re-proved"
                ) from None

    def _credential_environ(
        self,
        environ: Mapping[str, str] | None,
        *,
        merge_process: bool = False,
        selections: Mapping[str, Any] | None = None,
    ) -> dict[str, str]:
        """Resolve file-backed credentials into a mutable environ map.

        Shared by reprove, preflight, finalize, bind, discover, and
        select-mail-binding so ``*_FILE`` / registration / scoped well-known
        paths work on every gate command.         An explicit ``environ`` mapping
        (including ``{}``) is the injection boundary; it is not replaced by
        process env. ``merge_process=True`` overlays that mapping on
        ``os.environ`` for CLI gate commands. Non-secret path vars
        (``GMAIL_OAUTH_TOKEN_PATH``, ``GOOGLE_APPLICATION_CREDENTIALS``,
        ``*_FILE``) are filled from workspace ``.env`` when unset; process
        env and explicit empty deny win. Secret *values* stay process-env
        only.
        """
        from aliaster.credential_files import (
            apply_credential_files_to_environ,
            merge_dotenv_path_vars,
        )
        from aliaster.exceptions import IdentityConfigError
        from aliaster.slctl.config import load_dotenv

        if environ is None:
            source = dict(os.environ)
        elif merge_process:
            source = dict(os.environ)
            source.update({str(k): str(v) for k, v in dict(environ).items()})
        else:
            source = {str(k): str(v) for k, v in dict(environ).items()}
        selected = (
            selections if selections is not None else self.machine.selections
        )
        merge_dotenv_path_vars(
            source,
            load_dotenv(self.workspace / ".env"),
            workspace=self.workspace,
            selections=selected,
        )
        try:
            apply_credential_files_to_environ(
                workspace=self.workspace,
                dotenv_path=self.workspace / ".env",
                environ=source,
                stored_paths=self._stored_credential_files(),
                selections=selected,
            )
        except IdentityConfigError as exc:
            raise TemplateTransitionError(str(exc)) from exc
        return source

    def _external_cursor_snapshot(self) -> tuple[Path | None, bytes | None]:
        from aliaster.template.connector import remembered_cursor_mcp_target

        target = remembered_cursor_mcp_target(self.workspace)
        if target is None:
            return None, None
        path = Path(target).expanduser()
        if not path.is_file():
            return path, None
        try:
            return path, path.read_bytes()
        except OSError:
            return path, None

    def _restore_external_cursor(
        self, target: Path | None, previous: bytes | None
    ) -> None:
        if target is None or previous is None:
            return
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(previous)
        except OSError:
            pass

    def _rewrite_runtime_config(self) -> None:
        """Regenerate identities.yaml from current selections. Always CREATED."""
        from aliaster.onboarding import generate_config as _generate

        payload = answers_payload(
            provider=str(self.machine.selections.get("provider") or "").strip() or None,
            vault_bindings=self.machine.vault_bindings,
            secrets=self._redaction_secrets,
            selections=self.machine.selections,
        )
        gen = _generate(payload)
        yaml_text = gen.identities_yaml()
        if any(secret and secret in yaml_text for secret in self._redaction_secrets):
            raise TemplateSecretError("refusing to write secret into identities.yaml")
        ids_path = self.workspace / "identities.yaml"
        tmp_ids = ids_path.with_suffix(".tmp")
        tmp_ids.write_text(yaml_text, encoding="utf-8")
        tmp_ids.replace(ids_path)
        env_text = gen.env_text
        for secret in self._redaction_secrets:
            if secret and secret in env_text:
                raise TemplateSecretError("refusing to copy a secret into .env")
        if env_text:
            env_path = self.workspace / ".env"
            tmp_env = env_path.with_suffix(".tmp")
            tmp_env.write_text(env_text, encoding="utf-8")
            tmp_env.replace(env_path)

    def _write_answers(self) -> None:
        provider = str(self.machine.selections.get("provider") or "").strip() or None
        payload = answers_payload(
            provider=provider,
            vault_bindings=self.machine.vault_bindings,
            secrets=self._redaction_secrets,
            selections=self.machine.selections,
        )
        write_answers_file(self._answers_path(), payload)

    def _venv_aliaster(self) -> str:
        from aliaster.template.deploy import keep_venv_leaf

        unix = venv_dir(self.workspace) / "bin" / "aliaster"
        if unix.is_file():
            return str(keep_venv_leaf(unix))
        windows = venv_dir(self.workspace) / "Scripts" / "aliaster.exe"
        if windows.is_file():
            return str(keep_venv_leaf(windows))
        return str(unix)

    def next_prompt(self) -> dict[str, Any] | None:
        """First post-deploy question is AliasProvider, then encrypted secret."""
        provider = str(self.machine.selections.get("provider") or "").strip() or None
        prompt = next_prompt_for(
            self.machine.state,
            provider=provider,
            discovery=self._load_discovery(),
            selections=self.machine.selections,
        )
        if prompt is not None:
            assert_payload_secret_free(prompt, self._redaction_secrets, what="next_prompt")
        return prompt

    def _pin_checkout_matches(self) -> bool:
        pin = self.machine.pin
        if pin is None:
            return True
        marker = checkout_dir(self.workspace) / "PIN"
        if not marker.is_file():
            return False
        expected = f"{pin.kind}:{pin.ref}"
        return marker.read_text(encoding="utf-8").strip() == expected

    def _effective_capabilities(self) -> tuple[str, ...]:
        from aliaster.template.selection import advertised_capabilities

        granted = self.machine.reported_capabilities
        if self.machine.state is TemplateState.ACTIVE:
            if self.machine.health is not None and self.machine.health.reported_capabilities:
                proved = set(self.machine.health.reported_capabilities)
                granted = tuple(name for name in granted if name in proved)
        return advertised_capabilities(
            proven=granted, selections=self.machine.selections
        )

    def _clip_requested_capabilities(self, caps: Sequence[str]) -> None:
        allowed = {str(item).upper() for item in caps}
        raw = self.machine.selections.get("requested_capabilities")
        if raw is None:
            return
        self.machine.selections["requested_capabilities"] = [
            str(item).upper() for item in raw if str(item).upper() in allowed
        ]

    def _rederive_advertised_capabilities(
        self, *, proven: Sequence[str] | None = None
    ) -> tuple[str, ...]:
        """Recompute reported capabilities from proven ∩ identity send_modes."""
        from aliaster.template.selection import advertised_capabilities

        source = proven
        if source is None:
            source = self.machine.selections.get("proved_capabilities") or (
                self.machine.reported_capabilities
            )
        caps = advertised_capabilities(
            proven=source, selections=self.machine.selections
        )
        self.machine.reported_capabilities = caps
        self._clip_requested_capabilities(caps)
        return caps

    def current_fingerprint(self) -> str:
        pin_ref = self.machine.pin.ref if self.machine.pin is not None else None
        material = workspace_fingerprint_material(
            self.workspace,
            pin_ref=pin_ref,
            vault_revisions=self.machine.vault_bindings,
            selections=self.machine.selections,
            reported_capabilities=self.machine.reported_capabilities,
        )
        return compute_fingerprint(material)

    def snapshot(self) -> TemplateSnapshot:
        connector = self._connector_view()
        provider = str(self.machine.selections.get("provider") or "").strip() or None
        discovery = self._load_discovery()
        mail_binding = self.machine.selections.get("mail_binding")
        if mail_binding is not None and not isinstance(mail_binding, dict):
            mail_binding = None
        data = TemplateSnapshot(
            state=self.machine.state,
            history=tuple(self.machine.history),
            connector=connector,
            health=self.machine.health,
            pin=self.machine.pin,
            workspace=self.workspace,
            provider=provider,
            vault_bindings=dict(self.machine.vault_bindings),
            next_prompt=self.next_prompt(),
            discovery=discovery,
            mail_binding=dict(mail_binding) if mail_binding else None,
        )
        assert_payload_secret_free(
            data.to_dict(), self._redaction_secrets, what="snapshot"
        )
        return data

    def _health_record_current(self) -> bool:
        self._refresh_health_validity()
        if (
            self.machine.health is None
            or not self.machine.health.valid
            or not self.machine.health.ok
        ):
            return False
        return self._pin_checkout_matches()

    def _health_valid_for_enablement(self) -> bool:
        if not self._health_record_current():
            return False
        if (
            self.machine.state is TemplateState.ACTIVE
            and not self.machine.final_verification
        ):
            return False
        return True

    def _sync_disabled_registration(self) -> None:
        """Persist a disabled registration when ACTIVE enablement is no longer legal."""
        if self.machine.state is not TemplateState.ACTIVE:
            return
        if self._health_valid_for_enablement():
            return
        path = self._registration_path()
        already_disabled = False
        if path.is_file():
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                already_disabled = not bool(payload.get("enabled"))
            except (OSError, json.JSONDecodeError, TypeError, AttributeError):
                already_disabled = False
        if not already_disabled:
            try:
                self._write_registration()
            except TemplateError:
                pass
        try:
            if self.machine.state is not TemplateState.UNINITIALIZED:
                self.machine.persist()
        except OSError:
            pass

    def _connector_view(self) -> McpRegistration:
        if self.machine.state == TemplateState.UNINITIALIZED:
            return McpRegistration(
                enabled=False,
                command="",
                tools=FROZEN_MCP_TOOLS,
            )
        health_valid = self._health_valid_for_enablement()
        if not health_valid:
            self._sync_disabled_registration()
        try:
            registration = registration_for_state(
                self.workspace,
                self.machine.state,
                reported_capabilities=self._effective_capabilities(),
                health_valid=health_valid,
                vault_env_names=self._vault_env_names(),
                credential_files=self._registration_credential_files(),
                principal=str(self.machine.selections.get("principal") or "").strip(),
            )
        except TemplateDeployError:
            return McpRegistration(enabled=False, command="")
        if not health_valid and registration.enabled:
            registration = disabled_registration(
                self.workspace,
                vault_env_names=self._vault_env_names(),
                credential_files=self._registration_credential_files(),
                principal=str(self.machine.selections.get("principal") or "").strip(),
            )
        assert_enabled_within_subset(
            registration, self.machine.reported_capabilities
        )
        return registration

    def _registration_path(self) -> Path:
        return self.workspace / ".aliaster" / REGISTRATION_FILENAME

    def _cursor_registration_path(self) -> Path:
        return cursor_mcp_registration_path(self.workspace)

    def _registration_bytes(self) -> tuple[bytes | None, bytes | None]:
        mcp = self._registration_path()
        cursor = self._cursor_registration_path()
        return (
            mcp.read_bytes() if mcp.is_file() else None,
            cursor.read_bytes() if cursor.is_file() else None,
        )

    def _restore_registration_bytes(
        self, previous: bytes | None | tuple[bytes | None, bytes | None]
    ) -> None:
        if isinstance(previous, tuple):
            mcp_bytes, cursor_bytes = previous
        else:
            mcp_bytes, cursor_bytes = previous, None
        path = self._registration_path()
        if mcp_bytes is None:
            if path.is_file():
                path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(mcp_bytes)
        cursor = self._cursor_registration_path()
        if cursor_bytes is None:
            if cursor.is_file():
                cursor.unlink()
            return
        cursor.parent.mkdir(parents=True, exist_ok=True)
        cursor.write_bytes(cursor_bytes)

    def _write_registration(self) -> McpRegistration:
        health_valid = self._health_valid_for_enablement()
        registration = registration_for_state(
            self.workspace,
            self.machine.state,
            reported_capabilities=self._effective_capabilities(),
            health_valid=health_valid,
            vault_env_names=self._vault_env_names(),
            credential_files=self._registration_credential_files(),
            principal=str(self.machine.selections.get("principal") or "").strip(),
        )
        assert_enabled_within_subset(
            registration, self.machine.reported_capabilities
        )
        path = self._registration_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        payload = json.dumps(registration.to_dict(), indent=2, ensure_ascii=False) + "\n"
        try:
            tmp.write_text(payload, encoding="utf-8")
            tmp.replace(path)
        except OSError as exc:
            raise TemplateDeployError("MCP registration write failed") from exc
        write_cursor_mcp_registration(
            self.workspace,
            registration=registration,
            agent=str(self.machine.selections.get("principal") or "").strip() or None,
        )
        try:
            refresh_installed_cursor_mcp(self.workspace)
        except TemplateDeployError:
            pass
        return registration

    def _emit(self, previous: TemplateState, current: TemplateState) -> None:
        if self._on_transition is not None:
            self._on_transition(previous, current)

    def confirm(self) -> TemplateSnapshot:
        """Record confirmation and allocate the work directory. No deploy yet."""
        if self.machine.state is TemplateState.UNINITIALIZED:
            previous = self.machine.state
            self.workspace.mkdir(parents=True, exist_ok=True)
            self.machine.advance(TemplateState.CONFIRMED)
            self._emit(previous, self.machine.state)
        elif self.machine.state is TemplateState.CONFIRMED:
            pass
        else:
            # Already past confirm; do not walk backwards.
            pass
        return self.snapshot()

    def deploy(self) -> TemplateSnapshot:
        """Pinned checkout, venv, full-send extras, disabled MCP registration."""
        if self.machine.state is TemplateState.UNINITIALIZED:
            raise TemplateNotConfirmedError(
                "no checkout, install, secret request, config write, or MCP "
                "registration occurs before confirmation"
            )
        pin = self._pin_arg or self.machine.pin
        if pin is None:
            raise TemplateDeployError("deploy requires a pinned commit or tag")
        pin = validate_pin(pin)
        self.machine.pin = pin

        existing_config = {
            path: path.read_bytes()
            for path in protected_user_paths(self.workspace)
            if path.is_file()
        }

        previous = self.machine.state
        try:
            self.installer.checkout(self.workspace, pin)
            self.installer.create_venv(self.workspace)
            self.installer.install(self.workspace, FULL_SEND_EXTRAS)
        except TemplateError:
            _restore_protected(existing_config)
            raise
        except Exception as exc:
            _restore_protected(existing_config)
            raise TemplateDeployError("deploy failed; template stays pre-DEPLOYED") from exc

        for path, before in existing_config.items():
            after = path.read_bytes() if path.is_file() else b""
            if after != before:
                path.write_bytes(before)
                raise TemplateDeployError(
                    f"deploy must not overwrite user config {path.name}"
                )

        if self.machine.state is TemplateState.CONFIRMED:
            # Resolve the venv command before flipping state so a missing
            # binary cannot land us in DEPLOYED without a registration.
            disabled_registration(
                self.workspace, vault_env_names=self._vault_env_names()
            )
            previous_reg = self._registration_bytes()
            history_len = len(self.machine.history)
            try:
                self.machine.advance(TemplateState.DEPLOYED, persist=False)
                self._write_registration()
                self.machine.persist()
            except OSError as exc:
                self.machine.state = previous
                self.machine.history = self.machine.history[:history_len]
                self._restore_registration_bytes(previous_reg)
                raise TemplateDeployError("failed to persist DEPLOYED state") from exc
            except TemplateError:
                self.machine.state = previous
                self.machine.history = self.machine.history[:history_len]
                self._restore_registration_bytes(previous_reg)
                raise
            self._emit(previous, self.machine.state)
        else:
            # Idempotent re-deploy from DEPLOYED or later: refresh the venv
            # command but never enable the connector early.
            self._write_registration()
            self.machine.persist()
        return self.snapshot()

    def confirm_and_deploy(self) -> TemplateSnapshot:
        """One confirmed template action: UNINITIALIZED -> DEPLOYED."""
        self.confirm()
        return self.deploy()

    def record_health_result(
        self,
        report: Mapping[str, Any],
        *,
        ok: bool,
        reported_capabilities: tuple[str, ...] = (),
    ) -> HealthRecord:
        """Store a doctor/health result under the current config fingerprint."""
        from aliaster.template.selection import advertised_capabilities

        new_caps = advertised_capabilities(
            proven=tuple(str(item) for item in reported_capabilities),
            selections=self.machine.selections,
        )
        extra = [name for name in new_caps if name not in KNOWN_CAPABILITIES]
        if extra:
            raise TemplateCapabilityError(
                f"unknown capabilities cannot be recorded: {extra}"
            )
        if self.machine.state is TemplateState.ACTIVE and self.machine.final_verification:
            granted = set(self.machine.reported_capabilities)
            overflow = [name for name in new_caps if name not in granted]
            if overflow:
                raise TemplateCapabilityError(
                    "cannot expand ACTIVE capabilities without audited re-activation"
                )
        else:
            self.machine.reported_capabilities = new_caps
            self._clip_requested_capabilities(new_caps)
        fingerprint = self.current_fingerprint()
        sanitized = sanitize_health_report(report)
        cred_fp, transport_fp = live_credential_health_pair(
            self.workspace, environ=self._fingerprint_environ
        )
        record = HealthRecord(
            fingerprint=fingerprint,
            ok=bool(ok),
            report=sanitized,
            valid=True,
            reported_capabilities=new_caps,
            credential_fingerprint=cred_fp,
            transport_credential_fingerprint=transport_fp,
        )
        self.machine.health = record
        if self.machine.state is not TemplateState.UNINITIALIZED:
            self.machine.persist()
        if self.machine.state is TemplateState.ACTIVE:
            self._write_registration()
        return record

    def health_result(self) -> HealthRecord | None:
        """Last health result, or an invalidated copy when config changed."""
        self._refresh_health_validity()
        self._sync_disabled_registration()
        return self.machine.health

    def transition(self, target: TemplateState, **proof: Any) -> TemplateSnapshot:
        """Host-facing advance. Slices 1–5b implement confirm through ACTIVE."""
        if target is TemplateState.CONFIRMED:
            return self.confirm()
        if self.machine.state is TemplateState.UNINITIALIZED:
            raise TemplateNotConfirmedError(
                "no checkout, install, secret request, config write, or MCP "
                "registration occurs before confirmation"
            )
        if target is TemplateState.DEPLOYED:
            return self.deploy()
        if target is TemplateState.PROVIDER_SELECTED:
            return self.select_provider(str(proof.get("provider") or ""))
        if target is TemplateState.PROVIDER_SECRET_BOUND:
            reject_secret_kwargs(proof)
            return self.bind_provider_secret(
                vault_revision=str(proof.get("vault_revision") or ""),
                vault_binding=proof.get("vault_binding"),
            )
        if target is TemplateState.DISCOVERED:
            reject_secret_kwargs(proof)
            return self.discover_provider(provider=proof.get("provider"))
        if target is TemplateState.PROVIDER_BINDING_SELECTED:
            reject_secret_kwargs(proof)
            return self.select_provider_binding(
                domain=str(proof.get("domain") or ""),
                alias=str(proof.get("alias") or ""),
                forwarding_destination=str(proof.get("forwarding_destination") or ""),
                identity_name=str(proof.get("identity_name") or ""),
            )
        if target is TemplateState.PRINCIPAL_SELECTED:
            reject_secret_kwargs(proof)
            return self.select_principal(str(proof.get("principal") or ""))
        if target is TemplateState.RECIPIENT_POLICY_SELECTED:
            reject_secret_kwargs(proof)
            return self.select_recipient_policy(
                str(proof.get("recipient_policy_mode") or ""),
                allow_all_confirmed=bool(proof.get("allow_all_confirmed")),
                recipients=proof.get("recipient_policy_recipients"),
                domains=proof.get("recipient_policy_domains"),
                daily_quota=proof.get("daily_quota"),
            )
        if target is TemplateState.MAIL_BINDING_DECIDED:
            reject_secret_kwargs(proof)
            return self.select_mail_binding(
                str(proof.get("mail_binding_mode") or proof.get("mode") or ""),
                transport=proof.get("transport"),
                driver=proof.get("driver"),
                account_address=proof.get("account_address"),
                acknowledge_fallback=bool(proof.get("acknowledge_fallback")),
                acknowledge_capability_loss=bool(proof.get("acknowledge_capability_loss")),
                confirm_skip_downgrade=bool(proof.get("confirm_skip_downgrade")),
                repair_declined=bool(proof.get("repair_declined")),
                retain_existing=bool(proof.get("retain_existing")),
                dedicated_profiles=proof.get("dedicated_profiles"),
                fallback_from=proof.get("fallback_from"),
                vault_revision=proof.get("vault_revision"),
                environ=proof.get("environ"),
            )
        if target is TemplateState.CONFIGURED:
            reject_secret_kwargs(proof)
            return self.generate_config()
        if target is TemplateState.PREFLIGHT_PASSED:
            reject_secret_kwargs(proof)
            return self.run_preflight(
                environ=proof.get("environ"),
                probe=proof.get("probe"),
            )
        if target is TemplateState.IDENTITY_ACTIVATED:
            reject_secret_kwargs(proof)
            return self.activate_identity(
                actor=str(proof.get("actor") or ""),
                reason=str(proof.get("reason") or ""),
            )
        if target is TemplateState.ACTIVE:
            reject_secret_kwargs(proof)
            return self.finalize_activation(
                environ=proof.get("environ"),
                probe=proof.get("probe"),
            )
        raise TemplateTransitionError(
            f"illegal transition {self.machine.state.value} -> {target.value}"
        )

    def _advance_state_machine(self, target: TemplateState, **proof: Any) -> TemplateSnapshot:
        """Linear, proof-gated advance with rollback.

        Used by Slice 2–3 host APIs (``select_provider`` /
        ``bind_provider_secret`` / ``discover_provider``) and by later-slice
        tests that walk the machine without implementing those slices. Not a
        public host ``transition()`` path into ACTIVE.
        """
        if target is TemplateState.CONFIRMED:
            return self.confirm()
        if target is TemplateState.DEPLOYED:
            return self.deploy()
        if self.machine.state is TemplateState.UNINITIALIZED:
            raise TemplateNotConfirmedError(
                "no checkout, install, secret request, config write, or MCP "
                "registration occurs before confirmation"
            )
        nxt = successor(self.machine.state)
        if nxt is None or target is not nxt:
            raise TemplateTransitionError(
                f"illegal transition {self.machine.state.value} -> {target.value}"
            )

        backup = self.machine.proof_backup()
        previous_reg = self._registration_bytes()
        previous_answers = self._answers_bytes()
        try:
            return self._advance_with_proof(target, proof)
        except Exception:
            self.machine.restore_proof(backup)
            self._restore_registration_bytes(previous_reg)
            self._restore_answers_bytes(previous_answers)
            raise

    def _advance_with_proof(
        self, target: TemplateState, proof: Mapping[str, Any]
    ) -> TemplateSnapshot:
        if "provider" in proof:
            self.machine.selections["provider"] = normalize_provider(proof["provider"])
        if "vault_binding" in proof or "vault_revision" in proof:
            provider = str(self.machine.selections.get("provider") or "").strip().lower()
            default_name = PROVIDER_VAULT_ENV_KEYS.get(provider, "")
            name = str(proof.get("vault_binding") or default_name)
            if not name.strip():
                raise TemplateTransitionError(
                    "vault binding name is required for the selected provider"
                )
            revision = str(proof.get("vault_revision") or "")
            self.machine.vault_bindings[name] = revision
        if proof.get("discovery_complete"):
            self.machine.discovery_complete = True
        for key in (
            "alias",
            "forwarding_destination",
            "identity_name",
            "domain",
            "mail_binding_mode",
            "principal",
            "recipient_policy_mode",
            "send_mode",
            "transport",
            "account_address",
            "fallback_from",
            "fallback_reason",
            "transport_driver",
        ):
            if key in proof:
                self.machine.selections[key] = proof[key]
        if "allow_all_confirmed" in proof:
            self.machine.selections["allow_all_confirmed"] = bool(
                proof["allow_all_confirmed"]
            )
        if "recipient_policy_recipients" in proof:
            self.machine.selections["recipient_policy_recipients"] = _as_str_list(
                proof["recipient_policy_recipients"]
            )
        if "recipient_policy_domains" in proof:
            self.machine.selections["recipient_policy_domains"] = _as_str_list(
                proof["recipient_policy_domains"]
            )
        if "daily_quota" in proof:
            self.machine.selections["daily_quota"] = proof["daily_quota"]
        if "grants" in proof:
            self.machine.selections["grants"] = list(proof["grants"])
        if "binding_proof_fingerprint" in proof:
            self.machine.selections["binding_proof_fingerprint"] = str(
                proof["binding_proof_fingerprint"]
            )
        if "policy_audit" in proof:
            self.machine.selections["policy_audit"] = [
                dict(item) if isinstance(item, Mapping) else item
                for item in list(proof["policy_audit"] or [])
            ]
        if "fresh_skip" in proof:
            self.machine.selections["fresh_skip"] = bool(proof["fresh_skip"])
        if "retain_existing" in proof:
            self.machine.selections["retain_existing"] = bool(proof["retain_existing"])
        if "mail_binding" in proof and isinstance(proof["mail_binding"], dict):
            self.machine.selections["mail_binding"] = dict(proof["mail_binding"])
        if "capability_loss" in proof:
            self.machine.selections["capability_loss"] = list(proof["capability_loss"])
        if "proved_capabilities" in proof:
            self.machine.selections["proved_capabilities"] = list(
                proof["proved_capabilities"]
            )
        if "dedicated_profiles" in proof:
            self.machine.selections["dedicated_profiles"] = proof["dedicated_profiles"]
        if "setup_audit" in proof:
            self.machine.selections["setup_audit"] = list(proof["setup_audit"])
        if "identity_send_modes" in proof:
            self._restore_identity_send_modes_from_proof(proof)
        if "transport_verified" in proof:
            self.machine.selections["transport_verified"] = bool(proof["transport_verified"])
        if proof.get("config_written"):
            self.machine.config_written = True
        if "actor" in proof or "reason" in proof or "config_fingerprint" in proof or "vault_fingerprint" in proof:
            if "actor" in proof:
                self.machine.activation_audit["actor"] = str(proof["actor"])
            if "reason" in proof:
                self.machine.activation_audit["reason"] = str(proof["reason"])
            if "config_fingerprint" in proof:
                self.machine.activation_audit["config_fingerprint"] = str(
                    proof["config_fingerprint"]
                )
            if "vault_fingerprint" in proof:
                self.machine.activation_audit["vault_fingerprint"] = str(
                    proof["vault_fingerprint"]
                )
        if "reported_capabilities" in proof:
            self.machine.reported_capabilities = tuple(proof["reported_capabilities"])
            if self.machine.health is not None:
                self.machine.health = HealthRecord(
                    fingerprint=self.machine.health.fingerprint,
                    ok=self.machine.health.ok,
                    report=self.machine.health.report,
                    valid=self.machine.health.valid,
                    invalid_reason=self.machine.health.invalid_reason,
                    reported_capabilities=self.machine.reported_capabilities,
                    credential_fingerprint=self.machine.health.credential_fingerprint,
                    transport_credential_fingerprint=(
                        self.machine.health.transport_credential_fingerprint
                    ),
                )
        if "requested_capabilities" in proof:
            self.machine.selections["requested_capabilities"] = list(
                proof["requested_capabilities"]
            )
        if proof.get("final_verification"):
            self.machine.final_verification = True

        # Recompute before any health-gated successor so callers cannot skip
        # health_result() and advance on a stale valid=True record.
        self._refresh_health_validity()
        previous = self.machine.state
        history_len = len(self.machine.history)
        previous_reg = self._registration_bytes()
        previous_answers = self._answers_bytes()
        try:
            registration_for_state(
                self.workspace,
                target,
                reported_capabilities=tuple(
                    proof.get("reported_capabilities")
                    or self.machine.reported_capabilities
                ),
                health_valid=self._health_valid_for_enablement()
                if target is TemplateState.ACTIVE
                else True,
                vault_env_names=self._vault_env_names(),
                credential_files=self._registration_credential_files(),
            )
            self.machine.advance(target, persist=False)
            if self.machine.selections.get("provider"):
                self._write_answers()
            self._write_registration()
            if target is TemplateState.ACTIVE and not self._health_valid_for_enablement():
                raise TemplateTransitionError(
                    "ACTIVE requires a still-valid preflight fingerprint"
                )
            assert_payload_secret_free(
                self.machine.to_dict(), self._redaction_secrets, what="state.json"
            )
            self.machine.persist()
        except OSError as exc:
            self.machine.state = previous
            self.machine.history = self.machine.history[:history_len]
            self._restore_registration_bytes(previous_reg)
            self._restore_answers_bytes(previous_answers)
            raise TemplateDeployError("failed to persist template state") from exc
        except TemplateError:
            self.machine.state = previous
            self.machine.history = self.machine.history[:history_len]
            self._restore_registration_bytes(previous_reg)
            self._restore_answers_bytes(previous_answers)
            raise
        self._emit(previous, self.machine.state)
        return self.snapshot()

    def _restore_identity_send_modes_from_proof(self, proof: Mapping[str, Any]) -> None:
        """Copy identity_send_modes from proof; unknown values fail closed."""
        from aliaster.template.selection import (
            assert_identity_send_mode_allowed,
            identity_send_mode_overrides,
        )

        overrides = identity_send_mode_overrides(
            {"identity_send_modes": proof["identity_send_modes"]}
        )
        global_mode = str(
            proof.get("send_mode") or self.machine.selections.get("send_mode") or ""
        ).strip()
        recipient_mode = str(
            proof.get("recipient_policy_mode")
            or self.machine.selections.get("recipient_policy_mode")
            or ""
        ).strip()
        if global_mode:
            for ident_name, ident_mode in overrides.items():
                assert_identity_send_mode_allowed(
                    identity_mode=ident_mode,
                    global_mode=global_mode,
                    recipient_mode=recipient_mode,
                )
        self.machine.selections["identity_send_modes"] = overrides

    def select_provider(self, provider: str) -> TemplateSnapshot:
        """First post-deploy question: choose AliasProvider, then request its secret."""
        if self.machine.state is TemplateState.UNINITIALIZED:
            raise TemplateNotConfirmedError(
                "no checkout, install, secret request, config write, or MCP "
                "registration occurs before confirmation"
            )
        if self.machine.state is TemplateState.CONFIRMED:
            raise TemplateTransitionError("deploy before selecting a provider")
        normalized = normalize_provider(provider)
        env_name = provider_vault_env_key(normalized)
        current = str(self.machine.selections.get("provider") or "").strip().lower()

        if self.machine.state is TemplateState.DEPLOYED:
            snap = self._advance_state_machine(
                TemplateState.PROVIDER_SELECTED, provider=normalized
            )
            if env_name not in self.secret_requests:
                self.secret_requests.append(env_name)
            self._log(f"provider selected; encrypted input {env_name}")
            return snap

        if current == normalized:
            if env_name not in self.secret_requests:
                self.secret_requests.append(env_name)
            return self.snapshot()

        if self.machine.state is TemplateState.PROVIDER_SELECTED:
            previous_answers = self._answers_bytes()
            previous_provider = current
            previous_requests = list(self.secret_requests)
            try:
                self.machine.selections["provider"] = normalized
                self.machine.vault_bindings = {}
                self.secret_requests = [env_name]
                self._write_answers()
                self.machine.persist()
            except Exception:
                self.machine.selections["provider"] = previous_provider
                self.secret_requests = previous_requests
                self._restore_answers_bytes(previous_answers)
                raise
            self._log(f"provider selected; encrypted input {env_name}")
            return self.snapshot()

        raise TemplateTransitionError(
            f"cannot change provider from {self.machine.state.value}"
        )

    def bind_provider_secret(
        self,
        *,
        vault_revision: str,
        vault_binding: str | None = None,
        environ: Mapping[str, str] | None = None,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Bind the selected provider's host-vault credential via process env.

        The secret value must already be in ``environ`` (default ``os.environ``).
        It is never accepted as an argument, written to answers/``.env``, or
        copied into MCP registration. Missing/empty input fails before any
        provider API request.
        """
        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state is TemplateState.UNINITIALIZED:
            raise TemplateNotConfirmedError(
                "no checkout, install, secret request, config write, or MCP "
                "registration occurs before confirmation"
            )
        if self.machine.state is TemplateState.DEPLOYED:
            raise TemplateTransitionError(
                "select a provider before binding a secret"
            )
        if self.machine.state not in (
            TemplateState.PROVIDER_SELECTED,
            TemplateState.PROVIDER_SECRET_BOUND,
        ):
            raise TemplateTransitionError(
                f"cannot bind provider secret from {self.machine.state.value}"
            )

        provider = str(self.machine.selections.get("provider") or "").strip()
        if not provider:
            raise TemplateTransitionError(
                "provider must be simplelogin, addy, or cloudflare"
            )
        expected = provider_vault_env_key(provider)
        name = str(vault_binding or expected).strip() or expected
        if name != expected:
            raise TemplateSecretError(
                "only the selected provider's credential may be requested and injected"
            )

        source = self._credential_environ(environ)
        try:
            secret = read_process_secret(name, source)
        except TemplateSecretError:
            # Fail closed before any provider API request.
            assert self.provider_api_calls == []
            raise

        revision = str(vault_revision or "").strip()
        try:
            assert_revision_is_not_secret(revision, secret)
        except TemplateSecretError:
            assert self.provider_api_calls == []
            raise

        self._redaction_secrets = tuple(
            dict.fromkeys([*self._redaction_secrets, secret])
        )
        self.host_log.set_secrets(self._redaction_secrets)
        self._capture_credential_files(source)

        if self.machine.state is TemplateState.PROVIDER_SECRET_BOUND:
            if self.machine.vault_bindings.get(name) == revision:
                self._log(f"vault binding unchanged {name}")
                return self.snapshot()
            previous = dict(self.machine.vault_bindings)
            previous_answers = self._answers_bytes()
            try:
                self.machine.vault_bindings = {name: revision}
                assert_only_selected_provider_secret(
                    provider, self.machine.vault_bindings
                )
                self._write_answers()
                self._write_registration()
                self.machine.persist()
            except Exception:
                self.machine.vault_bindings = previous
                self._restore_answers_bytes(previous_answers)
                raise
            self._log(f"vault binding updated {name}")
            return self.snapshot()

        snap = self._advance_state_machine(
            TemplateState.PROVIDER_SECRET_BOUND,
            vault_binding=name,
            vault_revision=revision,
        )
        # Slice 2 never calls a provider API; discovery is Slice 3.
        assert self.provider_api_calls == []
        self._log(f"vault binding recorded {name}")
        return snap

    def consumer_env(
        self,
        consumer: str,
        *,
        host_vault: Mapping[str, str],
        base: Mapping[str, str] | None = None,
    ) -> dict[str, str]:
        """Process env for discovery, doctor, and MCP. Same named vault binding.

        Values come from the host vault argument (test double / launcher). They
        are not written to ``.env``.
        """
        provider = str(self.machine.selections.get("provider") or "").strip()
        env = inject_consumer_env(
            consumer=consumer,
            provider=provider,
            vault_bindings=self.machine.vault_bindings,
            host_vault=host_vault,
            base=base,
        )
        return env

    def launch_spec(self, consumer: str) -> dict[str, Any]:
        """Secret-free argv + named vault placeholders for one consumer."""
        if consumer not in VAULT_CONSUMERS:
            raise TemplateError(f"unknown vault consumer {consumer!r}")
        provider = str(self.machine.selections.get("provider") or "").strip()
        names = self._vault_env_names()
        try:
            mcp_command = str(venv_mcp_command(self.workspace))
        except TemplateDeployError:
            mcp_command = str(
                self.workspace / ".venv" / "bin" / "aliaster-mcp"
            )
        argv = launch_argv(
            consumer,
            provider=provider or None,
            mcp_command=mcp_command,
            aliaster_command=self._venv_aliaster(),
        )
        assert_argv_secret_free(argv, self._redaction_secrets)
        spec = {
            "consumer": consumer,
            "argv": list(argv),
            "env_names": list(names),
            "env_placeholders": {name: vault_placeholder(name) for name in names},
        }
        assert_payload_secret_free(spec, self._redaction_secrets, what="launch_spec")
        return spec

    def _fail_closed_discovery(self) -> TemplateSnapshot:
        """Stay at or revert to ``PROVIDER_SECRET_BOUND`` after incomplete discovery.

        A re-run from ``DISCOVERED`` that is incomplete, blocked, or has zero
        usable destinations must not persist ``DISCOVERED`` with
        ``discovery_complete=False`` — that artifact fails proof restore.
        """
        if self.machine.state is TemplateState.DISCOVERED:
            self.machine.state = TemplateState.PROVIDER_SECRET_BOUND
            if (
                self.machine.history
                and self.machine.history[-1] == TemplateState.DISCOVERED.value
            ):
                self.machine.history.pop()
        self.machine.discovery_complete = False
        if self.machine.state is not TemplateState.UNINITIALIZED:
            assert_payload_secret_free(
                self.machine.to_dict(), self._redaction_secrets, what="state.json"
            )
            self.machine.persist()
        return self.snapshot()

    def _fetch_discovery_payload(
        self,
        *,
        provider: str,
        environ: Mapping[str, str] | None,
        session: Any | None,
    ) -> dict[str, Any]:
        """Run live provider discovery. Does not change template state."""
        from aliaster.discovery import (
            WARNING_RATE_LIMITED,
            WARNING_UNAUTHORIZED,
            assert_discovery_public,
            discover_alias_provider,
        )
        from aliaster.template.errors import TemplateDiscoveryError

        source = self._credential_environ(environ)
        self.provider_api_calls.append("discover")
        try:
            payload = discover_alias_provider(
                provider,
                environ=source,
                process_env_only=True,
                secrets=self._redaction_secrets,
                session=session,
            )
        except TemplateSecretError:
            self.provider_api_calls.pop()
            raise
        except Exception as exc:
            from aliaster.discovery import DiscoveryError

            if isinstance(exc, DiscoveryError):
                raise TemplateDiscoveryError(str(exc)) from None
            raise TemplateDiscoveryError("provider discovery failed") from None

        assert_discovery_public(payload, what="discovery")
        assert_payload_secret_free(payload, self._redaction_secrets, what="discovery")
        return payload

    def discover_provider(
        self,
        *,
        provider: str | None = None,
        environ: Mapping[str, str] | None = None,
        session: Any | None = None,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Run AliasProvider discovery through the session facade.

        Advances to ``DISCOVERED`` only when pagination is complete and at
        least one destination is usable. Zero usable destinations, incomplete
        pagination, or auth/rate-limit blocks stay fail-closed at
        ``PROVIDER_SECRET_BOUND`` with a rediscovery action and no free-text
        email fallback. A failed rediscover from ``DISCOVERED`` reverts to
        ``PROVIDER_SECRET_BOUND`` rather than persisting ``DISCOVERED`` with
        ``discovery_complete=False``. Incomplete pagination never becomes an
        authoritative list.
        """
        from aliaster.discovery import (
            WARNING_RATE_LIMITED,
            WARNING_UNAUTHORIZED,
            assert_discovery_public,
        )

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state is TemplateState.UNINITIALIZED:
            raise TemplateNotConfirmedError(
                "no checkout, install, secret request, config write, or MCP "
                "registration occurs before confirmation"
            )
        if self.machine.state in (
            TemplateState.DEPLOYED,
            TemplateState.CONFIRMED,
            TemplateState.PROVIDER_SELECTED,
        ):
            raise TemplateTransitionError(
                "bind the provider secret before discovery"
            )
        if self.machine.state not in (
            TemplateState.PROVIDER_SECRET_BOUND,
            TemplateState.DISCOVERED,
        ):
            raise TemplateTransitionError(
                f"cannot discover provider state from {self.machine.state.value}"
            )

        selected = str(self.machine.selections.get("provider") or "").strip()
        if not selected:
            raise TemplateTransitionError(
                "provider must be simplelogin, addy, or cloudflare"
            )
        requested = str(provider or selected).strip()
        normalized = normalize_provider(requested)
        if normalize_provider(selected) != normalized:
            raise TemplateTransitionError(
                "discovery provider must match the selected AliasProvider"
            )

        payload = self._fetch_discovery_payload(
            provider=normalized, environ=environ, session=session
        )
        assert_discovery_public(payload, what="discovery")
        self._write_discovery(payload)
        self._log("provider discovery completed")

        complete = bool(payload.get("complete"))
        setup_blocked = bool(payload.get("setup_blocked"))
        warnings = [str(item) for item in (payload.get("warnings") or [])]
        auth_blocked = WARNING_UNAUTHORIZED in warnings or WARNING_RATE_LIMITED in warnings
        can_advance = complete and not setup_blocked and not auth_blocked

        if not can_advance:
            return self._fail_closed_discovery()

        if self.machine.state is TemplateState.DISCOVERED:
            self.machine.discovery_complete = True
            self.machine.persist()
            return self.snapshot()

        snap = self._advance_state_machine(
            TemplateState.DISCOVERED, discovery_complete=True
        )
        return snap

    def _binding_fingerprint(self) -> str:
        from aliaster.template.fingerprint import (
            binding_fingerprint_material,
            compute_fingerprint,
        )

        pin_ref = self.machine.pin.ref if self.machine.pin is not None else None
        discovery_path = self._discovery_path()
        digest = ""
        if discovery_path.is_file():
            import hashlib

            digest = hashlib.sha256(discovery_path.read_bytes()).hexdigest()
        material = binding_fingerprint_material(
            self.workspace,
            pin_ref=pin_ref,
            vault_revisions=self.machine.vault_bindings,
            selections=self.machine.selections,
            discovery_digest=digest,
        )
        return compute_fingerprint(material)

    def _refresh_proved_capabilities_for_policy(
        self, grants: Sequence[str]
    ) -> list[str]:
        """Refresh Identity proofs for a policy rewrite without re-probing.

        Mail-binding under deny-new-send only stores READ/REPLY even when the
        Transport can SEND. Doctor uses stored proofs as the ceiling, so
        allow-all/allowlist may raise SEND when the catalog driver advertises
        it. SEND is dropped when the new policy is deny-new-send.

        READ/REPLY are never invented from the driver catalog. A dedicated
        account that is not the forwarding mailbox only proved SEND; restoring
        READ/REPLY here would later enable read/reply against that account.
        """
        from aliaster.template.mail_binding import catalog_by_id, normalize_driver
        from aliaster.transport import TransportCapability

        wanted = {
            str(item).upper()
            for item in grants
            if str(item).upper() in KNOWN_CAPABILITIES
        }
        existing = {
            str(item).upper()
            for item in (self.machine.selections.get("proved_capabilities") or ())
            if str(item).upper() in KNOWN_CAPABILITIES
        }
        lost = {
            str(item).upper()
            for item in (self.machine.selections.get("capability_loss") or ())
            if str(item).upper() in KNOWN_CAPABILITIES
        }
        driver = str(self.machine.selections.get("transport_driver") or "").strip()
        catalog_caps: set[str] = set()
        if driver:
            try:
                entry = catalog_by_id().get(normalize_driver(driver))
            except TemplateTransitionError:
                entry = None
            if entry is not None:
                catalog_caps = {str(item) for item in entry.capabilities}
        available = set(existing)
        if TransportCapability.SEND_MESSAGE.value in catalog_caps:
            available.add("SEND")
        available -= lost
        return [
            name for name in ("READ", "REPLY", "SEND") if name in wanted and name in available
        ]

    def _append_policy_audit(self, record: Mapping[str, Any]) -> None:
        existing = list(self.machine.selections.get("policy_audit") or [])
        existing.append(dict(record))
        self.machine.selections["policy_audit"] = existing

    def select_provider_binding(
        self,
        *,
        domain: str,
        alias: str,
        forwarding_destination: str,
        identity_name: str,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Select domain/alias/destination from complete discovery. No indexes."""
        from aliaster.template.selection import validate_provider_binding

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state is TemplateState.UNINITIALIZED:
            raise TemplateNotConfirmedError(
                "no checkout, install, secret request, config write, or MCP "
                "registration occurs before confirmation"
            )
        if self.machine.state not in (
            TemplateState.DISCOVERED,
            TemplateState.PROVIDER_BINDING_SELECTED,
        ):
            raise TemplateTransitionError(
                f"cannot select provider binding from {self.machine.state.value}"
            )
        chosen = validate_provider_binding(
            discovery=self._load_discovery(),
            domain=domain,
            alias=alias,
            destination=forwarding_destination,
            identity_name=identity_name,
        )
        if self.machine.state is TemplateState.PROVIDER_BINDING_SELECTED:
            previous = dict(self.machine.selections)
            previous_answers = self._answers_bytes()
            try:
                self.machine.selections.update(chosen)
                self.machine.selections["binding_proof_fingerprint"] = (
                    self._binding_fingerprint()
                )
                self._write_answers()
                self.machine.persist()
            except Exception:
                self.machine.selections = previous
                self._restore_answers_bytes(previous_answers)
                raise
            self._log("provider binding updated")
            return self.snapshot()
        previous_selections = dict(self.machine.selections)
        try:
            self.machine.selections.update(chosen)
            fingerprint = self._binding_fingerprint()
        finally:
            self.machine.selections = previous_selections
        self._advance_state_machine(
            TemplateState.PROVIDER_BINDING_SELECTED,
            **chosen,
            binding_proof_fingerprint=fingerprint,
        )
        self._log("provider binding selected")
        return self.snapshot()

    def select_principal(self, principal: str, **kwargs: Any) -> TemplateSnapshot:
        """Record the trusted principal. Must match ALIASTER_AGENT at generation."""
        from aliaster.template.selection import validate_principal

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state not in (
            TemplateState.PROVIDER_BINDING_SELECTED,
            TemplateState.PRINCIPAL_SELECTED,
        ):
            raise TemplateTransitionError(
                f"cannot select principal from {self.machine.state.value}"
            )
        name = validate_principal(principal)
        if self.machine.state is TemplateState.PRINCIPAL_SELECTED:
            previous = dict(self.machine.selections)
            previous_answers = self._answers_bytes()
            try:
                self.machine.selections["principal"] = name
                self._write_answers()
                self.machine.persist()
            except Exception:
                self.machine.selections = previous
                self._restore_answers_bytes(previous_answers)
                raise
            self._log("principal updated")
            return self.snapshot()
        snap = self._advance_state_machine(
            TemplateState.PRINCIPAL_SELECTED, principal=name
        )
        self._log("principal selected")
        return snap

    def select_recipient_policy(
        self,
        mode: str | None = None,
        *,
        allow_all_confirmed: bool = False,
        recipients: Any = None,
        domains: Any = None,
        daily_quota: Any = None,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Four-mode new-send recipient policy. Default is deny-new-send."""
        from aliaster.policy import MODE_DENY_NEW_SEND
        from aliaster.template.selection import (
            derived_grants,
            derived_send_mode,
            validate_recipient_policy,
        )

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state not in (
            TemplateState.PRINCIPAL_SELECTED,
            TemplateState.RECIPIENT_POLICY_SELECTED,
            TemplateState.MAIL_BINDING_DECIDED,
            TemplateState.CONFIGURED,
            TemplateState.PREFLIGHT_PASSED,
            TemplateState.IDENTITY_ACTIVATED,
            TemplateState.ACTIVE,
        ):
            raise TemplateTransitionError(
                f"cannot select recipient policy from {self.machine.state.value}"
            )
        chosen_mode = MODE_DENY_NEW_SEND if mode is None or str(mode).strip() == "" else mode
        parsed = validate_recipient_policy(
            mode=chosen_mode,
            allow_all_confirmed=allow_all_confirmed,
            recipients=recipients,
            domains=domains,
            daily_quota=daily_quota,
        )
        provider = str(self.machine.selections.get("provider") or "").strip()
        send_mode = derived_send_mode(parsed["recipient_policy_mode"], provider)
        grants = derived_grants(send_mode, parsed["recipient_policy_mode"])
        parsed["send_mode"] = send_mode
        parsed["grants"] = grants
        if daily_quota is None:
            parsed.setdefault("daily_quota", 20)

        if self.machine.state is not TemplateState.PRINCIPAL_SELECTED:
            return self.apply_policy_edit(
                mode=parsed["recipient_policy_mode"],
                allow_all_confirmed=parsed["allow_all_confirmed"],
                recipients=parsed["recipient_policy_recipients"],
                domains=parsed["recipient_policy_domains"],
                daily_quota=parsed.get("daily_quota"),
            )

        from aliaster.policy import parse_policy_config

        principal = str(self.machine.selections.get("principal") or "").strip()
        policy_cfg = parse_policy_config(
            {
                "timezone": "UTC",
                "grants": {principal: grants},
                "new_send_recipients": {
                    "mode": parsed["recipient_policy_mode"],
                    "recipients": parsed["recipient_policy_recipients"],
                    "domains": parsed["recipient_policy_domains"],
                    "allow_all_confirmed": parsed["allow_all_confirmed"],
                },
                "daily_quota": {"default": int(parsed.get("daily_quota") or 0)},
            }
        )
        audit = list(self.machine.selections.get("policy_audit") or [])
        audit.append(
            policy_cfg.agent_safe_audit(
                outcome="policy_selected",
                principal=principal,
            )
        )
        snap = self._advance_state_machine(
            TemplateState.RECIPIENT_POLICY_SELECTED,
            **parsed,
            policy_audit=audit,
        )
        self._log("recipient policy selected")
        return snap

    def edit_policy(self, **kwargs: Any) -> TemplateSnapshot:
        """Atomically revalidate and install a policy change."""
        return self.apply_policy_edit(revalidate=True, **kwargs)

    def apply_policy_edit(
        self,
        *,
        mode: str,
        allow_all_confirmed: bool = False,
        recipients: Any = None,
        domains: Any = None,
        daily_quota: Any = None,
        principal: str | None = None,
        revalidate: bool = False,
        environ: Mapping[str, str] | None = None,
    ) -> TemplateSnapshot:
        """Lightweight policy-only re-gate. Binding/proof changes require the full gate."""
        from aliaster.policy import SEND_CAPABLE_RECIPIENT_MODES, parse_policy_config
        from aliaster.template.selection import (
            assert_identity_send_mode_allowed,
            derived_grants,
            derived_send_mode,
            identity_send_mode_overrides,
            validate_principal,
            validate_recipient_policy,
        )

        if self.machine.state not in (
            TemplateState.RECIPIENT_POLICY_SELECTED,
            TemplateState.MAIL_BINDING_DECIDED,
            TemplateState.CONFIGURED,
            TemplateState.PREFLIGHT_PASSED,
            TemplateState.IDENTITY_ACTIVATED,
            TemplateState.ACTIVE,
        ):
            raise TemplateTransitionError(
                "policy-only re-gate requires a selected recipient policy"
            )

        probes_before = list(self.transport_probes)
        api_before = list(self.provider_api_calls)
        stored = str(self.machine.selections.get("binding_proof_fingerprint") or "")
        binding_now = self._binding_fingerprint()
        if not stored or binding_now != stored:
            raise TemplateTransitionError(
                "provider, alias, destination, secret, Transport, version, or "
                "lifecycle changed; policy-only re-gate is rejected; full gate required"
            )

        parsed = validate_recipient_policy(
            mode=mode,
            allow_all_confirmed=allow_all_confirmed,
            recipients=recipients,
            domains=domains,
            daily_quota=daily_quota,
        )
        provider = str(self.machine.selections.get("provider") or "").strip()
        send_mode = derived_send_mode(parsed["recipient_policy_mode"], provider)
        lost = {
            str(item).upper()
            for item in (self.machine.selections.get("capability_loss") or ())
            if str(item).upper() in KNOWN_CAPABILITIES
        }
        dest = str(self.machine.selections.get("forwarding_destination") or "").strip().lower()
        account = str(self.machine.selections.get("account_address") or "").strip().lower()
        if (
            str(self.machine.selections.get("mail_binding_mode") or "") == "dedicated-outbound"
            and dest
            and account
            and dest != account
        ):
            lost.update({"READ", "REPLY"})
        if {"READ", "REPLY"} & lost:
            if parsed["recipient_policy_mode"] in SEND_CAPABLE_RECIPIENT_MODES:
                send_mode = "new-thread"
            elif send_mode in {"allow", "reply-only"}:
                send_mode = "read-only"
        grants = [
            item
            for item in derived_grants(send_mode, parsed["recipient_policy_mode"])
            if item not in lost
        ]
        parsed["send_mode"] = send_mode
        parsed["grants"] = grants
        for ident_name, ident_mode in identity_send_mode_overrides(
            self.machine.selections
        ).items():
            assert_identity_send_mode_allowed(
                identity_mode=ident_mode,
                global_mode=send_mode,
                recipient_mode=parsed["recipient_policy_mode"],
            )
        if principal is not None:
            parsed["principal"] = validate_principal(principal)
        if self.machine.selections.get("mail_binding_mode"):
            parsed["proved_capabilities"] = self._refresh_proved_capabilities_for_policy(
                grants
            )

        if revalidate and self.machine.config_written:
            from aliaster.template.policy_edit import install_policy_edit

            return install_policy_edit(self, parsed, environ=environ)

        previous = dict(self.machine.selections)
        previous_answers = self._answers_bytes()
        previous_audit = list(self.machine.selections.get("policy_audit") or [])
        previous_ids = self._identities_bytes()
        previous_env = self._env_bytes()
        previous_final = self.machine.final_verification
        previous_caps = self.machine.reported_capabilities
        previous_health = self.machine.health
        previous_reg = self._registration_bytes()
        try:
            self.machine.selections.update(parsed)
            if "proved_capabilities" in parsed:
                proved = tuple(
                    str(item).upper()
                    for item in parsed["proved_capabilities"]
                    if str(item).upper() in KNOWN_CAPABILITIES
                )
                proved_set = set(proved)
                requested_raw = (
                    self.machine.selections.get("requested_capabilities") or proved
                )
                self.machine.selections["requested_capabilities"] = [
                    cap
                    for cap in (str(item).upper() for item in requested_raw)
                    if cap in proved_set
                ]
                if self.machine.state in (
                    TemplateState.PREFLIGHT_PASSED,
                    TemplateState.IDENTITY_ACTIVATED,
                    TemplateState.ACTIVE,
                ):
                    self._rederive_advertised_capabilities(proven=proved)
            binding_after = self._binding_fingerprint()
            if binding_after != stored:
                raise TemplateTransitionError(
                    "provider, alias, destination, secret, Transport, version, or "
                    "lifecycle changed; policy-only re-gate is rejected; full gate required"
                )
            self._write_answers()
            if (self.workspace / "identities.yaml").is_file():
                self._rewrite_runtime_config()
            principal_name = str(
                self.machine.selections.get("principal") or ""
            ).strip()
            policy_cfg = parse_policy_config(
                {
                    "timezone": "UTC",
                    "grants": {principal_name: grants},
                    "new_send_recipients": {
                        "mode": parsed["recipient_policy_mode"],
                        "recipients": parsed["recipient_policy_recipients"],
                        "domains": parsed["recipient_policy_domains"],
                        "allow_all_confirmed": parsed["allow_all_confirmed"],
                    },
                    "daily_quota": {
                        "default": int(parsed.get("daily_quota", previous.get("daily_quota", 0)))
                    },
                }
            )
            self._append_policy_audit(
                policy_cfg.agent_safe_audit(
                    outcome="policy_updated",
                    principal=principal_name,
                )
            )
            if self.machine.state is TemplateState.ACTIVE:
                self.machine.final_verification = False
            self.machine.refresh_health()
            self._write_registration()
            self.machine.persist()
        except Exception:
            self.machine.selections = previous
            self.machine.selections["policy_audit"] = previous_audit
            self.machine.final_verification = previous_final
            self.machine.reported_capabilities = previous_caps
            self.machine.health = previous_health
            self._restore_answers_bytes(previous_answers)
            self._restore_identities_bytes(previous_ids)
            self._restore_env_bytes(previous_env)
            self._restore_registration_bytes(previous_reg)
            raise
        if self.provider_api_calls != api_before or self.transport_probes != probes_before:
            raise TemplateTransitionError(
                "policy-only re-gate must not rediscover or probe Transport"
            )
        self._log("recipient policy updated")
        return self.snapshot()

    def _bind_transport_vault(
        self,
        *,
        vault_revision: str | None,
        environ: Mapping[str, str] | None,
        required: bool,
        driver: str | None = None,
    ) -> None:
        from aliaster.template.states import ENCRYPTED_FILE_VAULT_ENV_NAMES, TRANSPORT_VAULT_ENV_KEYS

        resolved = str(driver or "gmail").strip().lower() or "gmail"
        name = TRANSPORT_VAULT_ENV_KEYS.get(resolved) or TRANSPORT_VAULT_ENV_KEYS["gmail"]
        source: Mapping[str, str] = environ if environ is not None else os.environ
        if resolved == "gmail":
            from aliaster.credential_files import gmail_token_path_from_mapping
            from aliaster.slctl.config import load_dotenv

            mapped = gmail_token_path_from_mapping(
                source,
                workspace=self.workspace,
                dotenv=load_dotenv(self.workspace / ".env"),
                gmail_transport=True,
            )
            if mapped:
                source = {**dict(source), name: mapped}
        if not required and not str(source.get(name) or "").strip():
            return
        try:
            secret = read_process_secret(name, source)
        except TemplateSecretError:
            if not required:
                return
            raise
        revision = str(vault_revision or "").strip()
        if not revision:
            raise TemplateSecretError("vault binding revision must be non-empty")
        assert_revision_is_not_secret(revision, secret)
        # Encrypted-file controls inject a filesystem path, not secret bytes.
        # Paths are recorded in credential_files and must remain persistable.
        if name not in ENCRYPTED_FILE_VAULT_ENV_NAMES:
            self._redaction_secrets = tuple(
                dict.fromkeys([*self._redaction_secrets, secret])
            )
            self.host_log.set_secrets(self._redaction_secrets)
        self.machine.vault_bindings[name] = revision

    def select_mail_binding(
        self,
        mode: str,
        *,
        transport: str | None = None,
        driver: str | None = None,
        account_address: str | None = None,
        acknowledge_fallback: bool = False,
        acknowledge_capability_loss: bool = False,
        confirm_skip_downgrade: bool = False,
        repair_declined: bool = False,
        retain_existing: bool = False,
        dedicated_profiles: Any = None,
        fallback_from: str | None = None,
        vault_revision: str | None = None,
        environ: Mapping[str, str] | None = None,
        probe: Any | None = None,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Choose match-forwarding, dedicated-outbound replacement, or Skip.

        Persists exactly one Identity Transport. Fallback replaces that
        selector and is never silent. Fresh Skip leaves the Identity CREATED.
        """
        from aliaster.template.mail_binding import (
            MODE_SKIPPED,
            decide_mail_binding,
            normalize_driver,
            parse_dedicated_profiles,
            reject_dual_transport_keys,
        )

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state not in (
            TemplateState.RECIPIENT_POLICY_SELECTED,
            TemplateState.MAIL_BINDING_DECIDED,
        ):
            raise TemplateTransitionError(
                f"cannot select mail binding from {self.machine.state.value}"
            )
        reject_dual_transport_keys(self.machine.selections, what="selections")
        profiles = dedicated_profiles
        if profiles is None:
            profiles = self.machine.selections.get("dedicated_profiles")
        parsed_profiles = parse_dedicated_profiles(profiles)
        if parsed_profiles:
            self.machine.selections["dedicated_profiles"] = [
                item.to_dict() for item in parsed_profiles
            ]
        dest = str(self.machine.selections.get("forwarding_destination") or "").strip()
        provider = str(self.machine.selections.get("provider") or "").strip()
        send_mode = str(self.machine.selections.get("send_mode") or "").strip()
        recipient_mode = str(
            self.machine.selections.get("recipient_policy_mode") or ""
        ).strip()
        grants = list(self.machine.selections.get("grants") or [])
        existing_transport = str(self.machine.selections.get("transport") or "").strip() or None
        existing_account = str(
            self.machine.selections.get("account_address") or ""
        ).strip() or None
        existing_verified = bool(self.machine.selections.get("transport_verified"))
        existing_proved = list(self.machine.selections.get("proved_capabilities") or [])
        existing_driver = str(
            self.machine.selections.get("transport_driver") or ""
        ).strip() or None
        # Before identities.yaml exists, configured env names come only from
        # selections. Merge the selected driver/mode on a local copy so a
        # well-known Gmail token resolves without mutating persistent
        # selections before the probe succeeds.
        selected_mode = str(mode or "").strip().lower()
        candidate_selections = dict(self.machine.selections)
        candidate_selections["mail_binding_mode"] = selected_mode
        candidate_selections["retain_existing"] = bool(retain_existing)
        if selected_mode == MODE_SKIPPED and not retain_existing:
            candidate_selections.pop("transport_driver", None)
            candidate_selections["fresh_skip"] = True
        elif selected_mode != MODE_SKIPPED:
            candidate_selections["transport_driver"] = normalize_driver(driver)
        source = self._credential_environ(environ, selections=candidate_selections)
        hook = probe if probe is not None else getattr(self, "_transport_probe", None)
        decision = decide_mail_binding(
            mode=mode,
            forwarding_destination=dest,
            provider=provider,
            send_mode=send_mode,
            recipient_policy_mode=recipient_mode,
            grants=grants,
            driver=driver,
            transport=transport,
            account_address=account_address,
            environ=source,
            probe=hook,
            dedicated_profiles=parsed_profiles or None,
            acknowledge_fallback=acknowledge_fallback,
            acknowledge_capability_loss=acknowledge_capability_loss,
            confirm_skip_downgrade=confirm_skip_downgrade,
            repair_declined=repair_declined,
            retain_existing=retain_existing,
            existing_transport=existing_transport,
            existing_account_address=existing_account,
            workspace=self.workspace,
            existing_verified=existing_verified,
            existing_proved_capabilities=existing_proved,
            existing_driver=existing_driver,
            fallback_from=fallback_from,
        )
        self.transport_probes.append(decision.mode)
        from aliaster.template.mail_binding import DRIVER_FAKE_ENV

        fake_env = DRIVER_FAKE_ENV.get(decision.driver or "gmail", "ALIASTER_GMAIL_FAKE")
        fake = str(source.get(fake_env) or "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        if decision.mode != MODE_SKIPPED:
            self._bind_transport_vault(
                vault_revision=vault_revision or ("fake-rev" if fake else None),
                environ=source,
                required=not fake,
                driver=decision.driver,
            )
        self._capture_credential_files(source, selections=candidate_selections)
        updates = decision.to_selection_updates()
        if decision.mode == MODE_SKIPPED and not decision.retain_existing:
            updates.pop("transport_driver", None)
        updates["transport_verified"] = bool(
            decision.account_address and decision.mode != MODE_SKIPPED
        ) or bool(decision.retain_existing)
        setup_audit = list(self.machine.selections.get("setup_audit") or [])
        record = dict(decision.audit)
        record["config_fingerprint"] = self.current_fingerprint()
        setup_audit.append(record)
        updates["setup_audit"] = setup_audit

        if self.machine.state is TemplateState.MAIL_BINDING_DECIDED:
            previous = dict(self.machine.selections)
            previous_answers = self._answers_bytes()
            previous_vault = dict(self.machine.vault_bindings)
            try:
                self.machine.selections.update(updates)
                if decision.mode == MODE_SKIPPED and not decision.retain_existing:
                    self.machine.selections.pop("transport_driver", None)
                self.machine.selections["binding_proof_fingerprint"] = (
                    self._binding_fingerprint()
                )
                self._write_answers()
                self._write_registration()
                self.machine.persist()
            except Exception:
                self.machine.selections = previous
                self.machine.vault_bindings = previous_vault
                self._restore_answers_bytes(previous_answers)
                raise
            self._log("mail binding updated")
            return self.snapshot()

        previous_selections = dict(self.machine.selections)
        self.machine.selections.update(updates)
        if decision.mode == MODE_SKIPPED and not decision.retain_existing:
            self.machine.selections.pop("transport_driver", None)
        fingerprint = self._binding_fingerprint()
        self.machine.selections = previous_selections
        snap = self._advance_state_machine(
            TemplateState.MAIL_BINDING_DECIDED,
            **updates,
            binding_proof_fingerprint=fingerprint,
        )
        if decision.mode == MODE_SKIPPED and not decision.retain_existing:
            self.machine.selections.pop("transport_driver", None)
            self.machine.persist()
        self._log("mail binding decided")
        return snap

    def generate_config(self, **kwargs: Any) -> TemplateSnapshot:
        """Atomically write secret-free identities.yaml (CREATED) and answers."""
        from aliaster.template.mail_binding import reject_dual_transport_keys

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state not in (
            TemplateState.MAIL_BINDING_DECIDED,
            TemplateState.CONFIGURED,
        ):
            raise TemplateTransitionError(
                f"cannot generate config from {self.machine.state.value}"
            )
        reject_dual_transport_keys(self.machine.selections, what="selections")
        previous_ids = self._identities_bytes()
        previous_env = self._env_bytes()
        previous_answers = self._answers_bytes()
        previous_selections = dict(self.machine.selections)
        try:
            self.machine.selections["identities"] = identity_records_from_selections(
                self.machine.selections
            )
            self._rewrite_runtime_config()
            payload = answers_payload(
                provider=str(self.machine.selections.get("provider") or "").strip()
                or None,
                vault_bindings=self.machine.vault_bindings,
                secrets=self._redaction_secrets,
                selections=self.machine.selections,
            )
            write_answers_file(self._answers_path(), payload)
            fingerprint = self._binding_fingerprint()
            if self.machine.state is TemplateState.MAIL_BINDING_DECIDED:
                snap = self._advance_state_machine(
                    TemplateState.CONFIGURED,
                    config_written=True,
                    binding_proof_fingerprint=fingerprint,
                )
            else:
                self.machine.selections["binding_proof_fingerprint"] = fingerprint
                self.machine.config_written = True
                self.machine.persist()
                snap = self.snapshot()
        except Exception:
            self.machine.selections = previous_selections
            self._restore_identities_bytes(previous_ids)
            self._restore_env_bytes(previous_env)
            self._restore_answers_bytes(previous_answers)
            raise
        assert snap.connector.enabled is False
        self._log("configuration generated")
        return snap

    def add_identity(
        self,
        *,
        name: str,
        public_alias: str,
        send_mode: str | None = None,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Add a second Identity: same mailbox/transport, new public alias.

        Rewrites ``identities.yaml`` (CREATED) so ``send_mail`` loads both
        Identities. Does not probe Transport or rediscover. Binding fingerprint
        is updated. ACTIVE host path must re-gate with preflight,
        ``activate-identity``, and ``finalize`` (run ``reprove-binding`` first
        when the pin or Transport credential also changed). Optional
        ``send_mode`` records a per-identity override no more permissive than
        the workspace send_mode.
        """
        from aliaster.template.selection import (
            assert_identity_send_mode_allowed,
            identity_send_mode_overrides,
            reject_reused_identity_name,
            validate_additional_identity,
        )

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state not in (
            TemplateState.CONFIGURED,
            TemplateState.PREFLIGHT_PASSED,
            TemplateState.IDENTITY_ACTIVATED,
            TemplateState.ACTIVE,
        ):
            raise TemplateTransitionError(
                f"cannot add Identity from {self.machine.state.value}"
            )
        if not (self.workspace / "identities.yaml").is_file():
            raise TemplateTransitionError(
                "identities.yaml is required before adding another Identity"
            )
        probes_before = list(self.transport_probes)
        api_before = list(self.provider_api_calls)
        dest = str(self.machine.selections.get("forwarding_destination") or "").strip()
        transport = str(self.machine.selections.get("transport") or "").strip()
        if not dest or not transport:
            raise TemplateTransitionError(
                "additional Identity requires the existing mailbox and Transport"
            )
        existing = identity_records_from_selections(self.machine.selections)
        chosen = validate_additional_identity(
            discovery=self._load_discovery(),
            name=name,
            public_alias=public_alias,
            forwarding_destination=dest,
            existing_names=[str(item.get("name") or "") for item in existing],
            existing_aliases=[str(item.get("alias") or "") for item in existing],
        )
        from aliaster.template.activation import cases_path_for_workspace

        cases = cases_path_for_workspace(self.workspace)
        if cases.is_file():
            reuse_store = self._cases_store()
            try:
                reject_reused_identity_name(reuse_store, chosen["name"])
            finally:
                reuse_store.close()
        workspace_mode = str(self.machine.selections.get("send_mode") or "").strip()
        override_mode = None
        if send_mode is not None:
            override_mode = assert_identity_send_mode_allowed(
                identity_mode=send_mode,
                global_mode=workspace_mode,
                recipient_mode=str(
                    self.machine.selections.get("recipient_policy_mode") or ""
                ).strip(),
            )
        new_record: dict[str, Any] = {
            "name": chosen["name"],
            "alias": chosen["alias"],
            "mailbox": "forwarding",
            "transport": transport,
            "state": "CREATED",
        }
        if override_mode:
            new_record["send_mode"] = override_mode
        elif workspace_mode:
            new_record["send_mode"] = workspace_mode
        previous = dict(self.machine.selections)
        previous_answers = self._answers_bytes()
        previous_ids = self._identities_bytes()
        previous_env = self._env_bytes()
        previous_final = self.machine.final_verification
        previous_reg = self._registration_bytes()
        previous_caps = self.machine.reported_capabilities
        try:
            self.machine.selections["identities"] = [*existing, new_record]
            if override_mode:
                overrides = dict(identity_send_mode_overrides(self.machine.selections))
                overrides[chosen["name"]] = override_mode
                self.machine.selections["identity_send_modes"] = overrides
            if self.machine.state is TemplateState.ACTIVE:
                self.machine.final_verification = False
            self._write_answers()
            self._rewrite_runtime_config()
            self.machine.selections["binding_proof_fingerprint"] = (
                self._binding_fingerprint()
            )
            self._rederive_advertised_capabilities()
            if override_mode:
                audit = list(self.machine.selections.get("setup_audit") or [])
                audit.append(
                    {
                        "event": "identity_send_mode_set",
                        "identity": chosen["name"],
                        "send_mode": override_mode,
                        "previous_send_mode": workspace_mode,
                        "workspace_send_mode": workspace_mode,
                        "config_fingerprint": self.current_fingerprint(),
                    }
                )
                self.machine.selections["setup_audit"] = audit
            self.machine.refresh_health()
            self._write_registration()
            self.machine.persist()
        except Exception:
            self.machine.selections = previous
            self.machine.final_verification = previous_final
            self.machine.reported_capabilities = previous_caps
            self._restore_answers_bytes(previous_answers)
            self._restore_identities_bytes(previous_ids)
            self._restore_env_bytes(previous_env)
            self._restore_registration_bytes(previous_reg)
            raise
        if self.provider_api_calls != api_before or self.transport_probes != probes_before:
            raise TemplateTransitionError(
                "add-identity must not rediscover or probe Transport"
            )
        self._log("identity added")
        return self.snapshot()

    def set_identity_send_mode(
        self,
        *,
        name: str,
        send_mode: str,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Record a per-identity send_mode in selections and rewrite YAML.

        Source of truth is state selections (``identity_send_modes`` plus the
        generated Identity rows). Does not probe Transport or call the alias
        provider. ACTIVE workspaces drop final verification so preflight,
        activate-identity, and finalize must run again.
        """
        from aliaster.template.selection import (
            SET_IDENTITY_SEND_MODE_COMMAND,
            assert_identity_send_mode_allowed,
            effective_identity_send_mode,
            identity_send_mode_overrides,
            resolve_selected_identity_name,
        )

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state not in (
            TemplateState.CONFIGURED,
            TemplateState.PREFLIGHT_PASSED,
            TemplateState.IDENTITY_ACTIVATED,
            TemplateState.ACTIVE,
        ):
            raise TemplateTransitionError(
                f"cannot set identity send_mode from {self.machine.state.value}"
            )
        if not (self.workspace / "identities.yaml").is_file():
            raise TemplateTransitionError(
                "identities.yaml is required before setting an Identity send_mode"
            )
        probes_before = list(self.transport_probes)
        api_before = list(self.provider_api_calls)
        existing = identity_records_from_selections(self.machine.selections)
        if not existing:
            raise TemplateTransitionError(
                "stored Identity selections are incomplete; full reconfigure is required"
            )
        resolved = resolve_selected_identity_name(name, existing)
        workspace_mode = str(self.machine.selections.get("send_mode") or "").strip()
        chosen_mode = assert_identity_send_mode_allowed(
            identity_mode=send_mode,
            global_mode=workspace_mode,
            recipient_mode=str(
                self.machine.selections.get("recipient_policy_mode") or ""
            ).strip(),
        )
        previous_mode = effective_identity_send_mode(resolved, self.machine.selections)
        previous = dict(self.machine.selections)
        previous_answers = self._answers_bytes()
        previous_ids = self._identities_bytes()
        previous_env = self._env_bytes()
        previous_final = self.machine.final_verification
        previous_reg = self._registration_bytes()
        previous_caps = self.machine.reported_capabilities
        try:
            overrides = dict(identity_send_mode_overrides(self.machine.selections))
            overrides[resolved] = chosen_mode
            self.machine.selections["identity_send_modes"] = overrides
            self.machine.selections["identities"] = identity_records_from_selections(
                self.machine.selections
            )
            if self.machine.state is TemplateState.ACTIVE:
                self.machine.final_verification = False
            self._write_answers()
            self._rewrite_runtime_config()
            self._rederive_advertised_capabilities()
            audit = list(self.machine.selections.get("setup_audit") or [])
            audit.append(
                {
                    "event": "identity_send_mode_set",
                    "identity": resolved,
                    "send_mode": chosen_mode,
                    "previous_send_mode": previous_mode,
                    "workspace_send_mode": workspace_mode,
                    "config_fingerprint": self.current_fingerprint(),
                }
            )
            self.machine.selections["setup_audit"] = audit
            self.machine.refresh_health()
            self._write_registration()
            self.machine.persist()
        except Exception:
            self.machine.selections = previous
            self.machine.final_verification = previous_final
            self.machine.reported_capabilities = previous_caps
            self._restore_answers_bytes(previous_answers)
            self._restore_identities_bytes(previous_ids)
            self._restore_env_bytes(previous_env)
            self._restore_registration_bytes(previous_reg)
            raise
        if self.provider_api_calls != api_before or self.transport_probes != probes_before:
            raise TemplateTransitionError(
                f"{SET_IDENTITY_SEND_MODE_COMMAND} must not rediscover or probe Transport"
            )
        self._log(f"identity send_mode set {resolved} {chosen_mode}")
        return self.snapshot()

    def _require_identity_mutation_state(self, what: str) -> None:
        if self.machine.state not in (
            TemplateState.CONFIGURED,
            TemplateState.PREFLIGHT_PASSED,
            TemplateState.IDENTITY_ACTIVATED,
            TemplateState.ACTIVE,
        ):
            raise TemplateTransitionError(
                f"cannot {what} from {self.machine.state.value}"
            )
        if not (self.workspace / "identities.yaml").is_file():
            raise TemplateTransitionError(
                f"identities.yaml is required before {what}"
            )

    def _load_workspace_identity(self, name: str) -> tuple[Any, Any, Any | None]:
        """Return ``(record, mapping, store)``. Caller closes ``store`` when set."""
        from aliaster.exceptions import IdentityNotFoundError
        from aliaster.identities import load_identities
        from aliaster.template.activation import cases_path_for_workspace

        mapping = load_identities(self.workspace / "identities.yaml")
        cases = cases_path_for_workspace(self.workspace)
        store = self._cases_store() if cases.is_file() else None
        try:
            if store is not None:
                mapping.ensure_overlay(store)
            record = mapping.registry.resolve(name, require_usable=False)
        except IdentityNotFoundError as exc:
            if store is not None:
                store.close()
            raise TemplateTransitionError(
                "generated Identities no longer match stored selections; "
                "use the full reconfigure flow"
            ) from exc
        except Exception:
            if store is not None:
                store.close()
            raise
        return record, mapping, store

    def _enable_restored_alias(
        self,
        mapping: Any,
        record: Any,
        session: Any | None,
    ) -> None:
        """Re-enable forwarding when the driver can toggle it. No network if ``session`` is passed."""
        from aliaster.alias_provider import (
            AliasCapability,
            InternalAliasRef,
            open_alias_session,
        )

        caps = mapping.alias_providers.capabilities_for(record.alias_provider)
        if AliasCapability.DISABLE_ALIAS not in caps:
            return
        ref = InternalAliasRef.from_identity(record)
        if session is not None:
            mapping.alias_provider_for(record, session=session).enable_alias(ref)
            return
        driver = mapping.alias_providers.driver_for(record.alias_provider)
        runtime = open_alias_session(driver)
        with runtime:
            mapping.alias_provider_for(record, session=runtime).enable_alias(ref)

    def remove_identity(
        self,
        *,
        name: str,
        actor: str,
        reason: str,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Move one Identity out of selections and YAML. The gate must be passed again.

        Allowed for CREATED (a mistaken add-identity that was never activated)
        and for offline states. ACTIVE must be transitioned first. The last
        selected Identity cannot be removed. ``identity_state`` is kept, so
        a name that already has a lifecycle row cannot be selected again.
        """
        from aliaster.lifecycle import STATE_ACTIVE, normalize_lifecycle_state
        from aliaster.template.selection import (
            selection_identity_is_removable,
            selections_without_identity,
        )

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        principal = (actor or "").strip()
        why = (reason or "").strip()
        if not principal:
            raise TemplateTransitionError("actor is required")
        if not why:
            raise TemplateTransitionError("reason is required")
        self._require_identity_mutation_state("remove-identity")
        probes_before = list(self.transport_probes)
        api_before = list(self.provider_api_calls)
        updated, resolved = selections_without_identity(self.machine.selections, name)
        record, _mapping, store = self._load_workspace_identity(resolved)
        try:
            if not selection_identity_is_removable(record.state):
                if normalize_lifecycle_state(record.state) == STATE_ACTIVE:
                    raise TemplateTransitionError(
                        "remove-identity cannot remove an ACTIVE Identity; "
                        "transition it first"
                    )
                raise TemplateTransitionError(
                    f"remove-identity cannot remove identity {resolved!r} "
                    f"in state {record.state}"
                )
            from_state = str(record.state or "")
        finally:
            if store is not None:
                store.close()
        previous = dict(self.machine.selections)
        previous_answers = self._answers_bytes()
        previous_ids = self._identities_bytes()
        previous_env = self._env_bytes()
        previous_final = self.machine.final_verification
        previous_reg = self._registration_bytes()
        previous_caps = self.machine.reported_capabilities
        try:
            self.machine.selections = updated
            if self.machine.state is TemplateState.ACTIVE:
                self.machine.final_verification = False
            self._write_answers()
            self._rewrite_runtime_config()
            self.machine.selections["binding_proof_fingerprint"] = (
                self._binding_fingerprint()
            )
            self._rederive_advertised_capabilities()
            audit = list(self.machine.selections.get("setup_audit") or [])
            audit.append(
                {
                    "event": "identity_removed",
                    "identity": resolved,
                    "actor": principal,
                    "reason": why,
                    "from_state": from_state,
                    "config_fingerprint": self.current_fingerprint(),
                }
            )
            self.machine.selections["setup_audit"] = audit
            self.machine.refresh_health()
            self._write_registration()
            self.machine.persist()
        except Exception:
            self.machine.selections = previous
            self.machine.final_verification = previous_final
            self.machine.reported_capabilities = previous_caps
            self._restore_answers_bytes(previous_answers)
            self._restore_identities_bytes(previous_ids)
            self._restore_env_bytes(previous_env)
            self._restore_registration_bytes(previous_reg)
            raise
        if self.provider_api_calls != api_before or self.transport_probes != probes_before:
            raise TemplateTransitionError(
                "remove-identity must not rediscover or probe Transport"
            )
        self._log(f"identity removed {resolved}")
        return self.snapshot()

    def _persist_closed_workspace_gate(self) -> None:
        """Persist a closed gate before a restore side effect.

        ``final_verification`` is cleared and the MCP registration is
        disabled. A failed registration snapshot still closes the gate and
        never restores the previous open registration. The lifecycle
        transition must not run unless this returns.
        """
        snapshot_error: BaseException | None = None
        try:
            self._registration_bytes()
        except Exception as exc:
            snapshot_error = exc
        self.machine.final_verification = False
        write_error: BaseException | None = None
        try:
            self._write_registration()
        except Exception as exc:
            write_error = exc
        persist_error: BaseException | None = None
        try:
            self.machine.persist()
        except Exception as exc:
            persist_error = exc
        if snapshot_error is None and write_error is None and persist_error is None:
            return
        cause = persist_error or write_error or snapshot_error
        if persist_error is None and write_error is None:
            raise TemplateTransitionError(
                "restore-identity could not read MCP registration; "
                "the workspace gate is closed"
            ) from snapshot_error
        raise TemplateTransitionError(
            "restore-identity could not close the workspace gate"
        ) from cause

    def restore_identity(
        self,
        *,
        name: str,
        actor: str,
        reason: str,
        session: Any | None = None,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Return DISABLED or COMPROMISED to ACTIVE, re-enable the alias, and close the gate.

        The workspace gate is persisted closed (``final_verification`` cleared
        and MCP registration disabled) before the alias is enabled or the
        lifecycle row is committed. A crash or a failed registration read
        after that point cannot leave the identity ACTIVE behind the previous
        open gate. The identity stays unusable through MCP until preflight,
        activate-identity, and finalize run again. Restoring COMPROMISED
        requires a non-empty reason and sets ``restore_notice`` so the
        operator confirms the alias is safe. ``session`` is the AliasProvider
        session. When it is omitted and the driver advertises DISABLE_ALIAS,
        a session is opened for the enable call. Tests pass a stub and do
        not touch the network.
        """
        from aliaster.lifecycle import (
            STATE_ACTIVE,
            STATE_COMPROMISED,
            normalize_lifecycle_state,
        )
        from aliaster.template.selection import (
            resolve_selected_identity_name,
            selection_identity_is_restorable,
        )

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        self.restore_notice = ""
        principal = (actor or "").strip()
        why = (reason or "").strip()
        if not principal:
            raise TemplateTransitionError("actor is required")
        self._require_identity_mutation_state("restore-identity")
        probes_before = list(self.transport_probes)
        api_before = list(self.provider_api_calls)
        existing = identity_records_from_selections(self.machine.selections)
        resolved = resolve_selected_identity_name(
            name, existing, command="restore-identity"
        )
        record, mapping, store = self._load_workspace_identity(resolved)
        if store is None:
            raise TemplateTransitionError(
                "restore-identity requires the workspace case store"
            )
        try:
            state = normalize_lifecycle_state(record.state)
            if not selection_identity_is_restorable(state):
                raise TemplateTransitionError(
                    "restore-identity only restores DISABLED or COMPROMISED "
                    f"(found {state or 'unknown'})"
                )
            if not why:
                if state == STATE_COMPROMISED:
                    raise TemplateTransitionError(
                        "reason is required to restore a COMPROMISED identity; "
                        "confirm the alias is safe first"
                    )
                raise TemplateTransitionError("reason is required")
            from_state = state
            identity_id = record.identity_id
        finally:
            store.close()

        # Close the gate before any provider write or lifecycle commit.
        # Concurrent MCP must not observe ACTIVE plus the previous open proof.
        self._persist_closed_workspace_gate()

        record, mapping, store = self._load_workspace_identity(resolved)
        if store is None:
            raise TemplateTransitionError(
                "restore-identity requires the workspace case store"
            )
        try:
            state = normalize_lifecycle_state(record.state)
            if state != from_state or not selection_identity_is_restorable(state):
                raise TemplateTransitionError(
                    "restore-identity only restores DISABLED or COMPROMISED "
                    f"(found {state or 'unknown'})"
                )
            self._enable_restored_alias(mapping, record, session)
            mapping.registry.transition(
                identity_id,
                STATE_ACTIVE,
                agent=principal,
                reason=why,
                store=store,
            )
        finally:
            store.close()

        previous = dict(self.machine.selections)
        previous_caps = self.machine.reported_capabilities
        try:
            self.machine.final_verification = False
            audit = list(self.machine.selections.get("setup_audit") or [])
            audit.append(
                {
                    "event": "identity_restored",
                    "identity": resolved,
                    "actor": principal,
                    "reason": why,
                    "from_state": from_state,
                    "config_fingerprint": self.current_fingerprint(),
                }
            )
            self.machine.selections["setup_audit"] = audit
            self.machine.refresh_health()
            self._write_registration()
            self.machine.persist()
        except Exception as exc:
            self.machine.selections = previous
            self.machine.reported_capabilities = previous_caps
            self.machine.final_verification = False
            try:
                self._write_registration()
                self.machine.persist()
            except Exception as persist_exc:
                raise TemplateTransitionError(
                    "identity was restored to ACTIVE but the workspace gate "
                    "could not be closed"
                ) from persist_exc
            raise exc
        if self.provider_api_calls != api_before or self.transport_probes != probes_before:
            raise TemplateTransitionError(
                "restore-identity must not rediscover or probe Transport"
            )
        if from_state == STATE_COMPROMISED:
            self.restore_notice = COMPROMISED_RESTORE_NOTICE
        self._log(f"identity restored {resolved}")
        return self.snapshot()

    def install_mcp(self, target: str | Path) -> dict[str, Any]:
        """Merge the workspace Cursor registration into ``target``. No secrets."""
        return install_cursor_mcp(
            workspace=self.workspace,
            target=resolve_workspace(target),
        )

    def _require_complete_discovery_payload(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        from aliaster.discovery import WARNING_RATE_LIMITED, WARNING_UNAUTHORIZED
        from aliaster.template.errors import TemplateDiscoveryError
        from aliaster.template.selection import require_complete_discovery

        warnings = [str(item) for item in (payload.get("warnings") or [])]
        if WARNING_UNAUTHORIZED in warnings or WARNING_RATE_LIMITED in warnings:
            raise TemplateDiscoveryError(
                "provider discovery is incomplete, blocked, or unauthorized; "
                "binding cannot be re-proved from a partial list"
            )
        return require_complete_discovery(payload)

    def _assert_stored_binding_matches_discovery(
        self, payload: Mapping[str, Any]
    ) -> None:
        from aliaster.template.selection import validate_additional_identity, validate_provider_binding

        domain = str(self.machine.selections.get("domain") or "").strip()
        alias = str(self.machine.selections.get("alias") or "").strip()
        dest = str(self.machine.selections.get("forwarding_destination") or "").strip()
        identity_name = str(self.machine.selections.get("identity_name") or "").strip()
        if not domain or not alias or not dest or not identity_name:
            raise TemplateTransitionError(
                "stored provider binding is incomplete; full reconfigure is required"
            )
        chosen = validate_provider_binding(
            discovery=payload,
            domain=domain,
            alias=alias,
            destination=dest,
            identity_name=identity_name,
        )
        if (
            chosen["domain"] != domain
            or chosen["alias"] != alias
            or chosen["forwarding_destination"] != dest
        ):
            raise TemplateTransitionError(
                "live discovery no longer proves the stored alias and forwarding "
                "destination; use the full reconfigure flow"
            )
        records = identity_records_from_selections(self.machine.selections)
        existing_names = [str(item.get("name") or "") for item in records]
        existing_aliases = [str(item.get("alias") or "") for item in records]
        for item in records:
            name = str(item.get("name") or "").strip()
            public_alias = str(item.get("alias") or "").strip()
            if not name or not public_alias:
                continue
            if name == identity_name and public_alias == alias:
                continue
            others_names = [n for n in existing_names if n != name]
            others_aliases = [a for a in existing_aliases if a != public_alias]
            extra = validate_additional_identity(
                discovery=payload,
                name=name,
                public_alias=public_alias,
                forwarding_destination=dest,
                existing_names=others_names,
                existing_aliases=others_aliases,
            )
            if extra["alias"] != public_alias:
                raise TemplateTransitionError(
                    "live discovery no longer proves a stored Identity alias; "
                    "use the full reconfigure flow"
                )

    def _assert_generated_config_matches_selections(self) -> None:
        import yaml

        path = self.workspace / "identities.yaml"
        if not path.is_file():
            raise TemplateTransitionError(
                "identities.yaml is required before re-proving a binding"
            )
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError, UnicodeError) as exc:
            raise TemplateTransitionError(
                "identities.yaml is unreadable; use the full reconfigure flow"
            ) from exc
        if not isinstance(doc, dict):
            raise TemplateTransitionError(
                "identities.yaml is invalid; use the full reconfigure flow"
            )
        identities = doc.get("identities")
        if not isinstance(identities, dict):
            raise TemplateTransitionError(
                "identities.yaml is invalid; use the full reconfigure flow"
            )
        records = identity_records_from_selections(self.machine.selections)
        if not records:
            raise TemplateTransitionError(
                "stored Identity selections are incomplete; full reconfigure is required"
            )
        expected_names = {
            str(item.get("name") or "").strip()
            for item in records
            if str(item.get("name") or "").strip()
        }
        actual_names = {str(key).strip() for key in identities if str(key).strip()}
        if actual_names != expected_names:
            raise TemplateTransitionError(
                "generated Identities no longer match stored selections; "
                "use set-identity-send-mode or the full reconfigure flow"
            )
        dest = str(self.machine.selections.get("forwarding_destination") or "").strip().lower()
        transport = str(self.machine.selections.get("transport") or "").strip()
        stored_send = str(self.machine.selections.get("send_mode") or "").strip()
        stored_provider = str(self.machine.selections.get("provider") or "").strip()
        stored_driver = str(self.machine.selections.get("transport_driver") or "").strip()
        alias_catalog = (
            doc.get("alias_providers")
            if isinstance(doc.get("alias_providers"), dict)
            else {}
        )
        transport_catalog = (
            doc.get("transports") if isinstance(doc.get("transports"), dict) else {}
        )
        for item in records:
            name = str(item.get("name") or "").strip()
            alias = str(item.get("alias") or "").strip().lower()
            body = identities.get(name)
            if not isinstance(body, dict):
                raise TemplateTransitionError(
                    "generated Identities no longer match stored selections; "
                    "use set-identity-send-mode or the full reconfigure flow"
                )
            yaml_alias = str(body.get("alias") or "").strip().lower()
            item_transport = str(item.get("transport") or transport).strip()
            yaml_transport = str(body.get("transport") or "").strip()
            if yaml_alias != alias or yaml_transport != item_transport:
                raise TemplateTransitionError(
                    "generated alias or Transport no longer matches the stored binding; "
                    "use the full reconfigure flow"
                )
            item_mailbox = str(item.get("mailbox") or "forwarding").strip() or "forwarding"
            yaml_mailbox = str(body.get("mailbox") or "").strip()
            if yaml_mailbox != item_mailbox:
                raise TemplateTransitionError(
                    "generated Identities no longer match stored selections; "
                    "use set-identity-send-mode or the full reconfigure flow"
                )
            item_send = str(item.get("send_mode") or stored_send).strip().lower()
            yaml_send = str(body.get("send_mode") or "").strip().lower()
            if item_send != yaml_send:
                raise TemplateTransitionError(
                    "generated Identity send_mode no longer matches stored selections; "
                    "use set-identity-send-mode or the full reconfigure flow"
                )
            yaml_alias_provider = str(body.get("alias_provider") or "").strip()
            if yaml_alias_provider:
                entry = (
                    alias_catalog.get(yaml_alias_provider)
                    if isinstance(alias_catalog, dict)
                    else None
                )
                yaml_driver = (
                    str(entry.get("driver") or "").strip()
                    if isinstance(entry, dict)
                    else ""
                )
                if yaml_driver != stored_provider:
                    raise TemplateTransitionError(
                        "generated AliasProvider no longer matches stored selections; "
                        "use the full reconfigure flow"
                    )
                if isinstance(entry, dict) and dict(entry) != {"driver": stored_provider}:
                    raise TemplateTransitionError(
                        "generated AliasProvider no longer matches stored selections; "
                        "use the full reconfigure flow"
                    )
            elif stored_provider and stored_provider != "simplelogin":
                raise TemplateTransitionError(
                    "generated AliasProvider no longer matches stored selections; "
                    "use the full reconfigure flow"
                )
            if item_transport:
                if not isinstance(transport_catalog, dict) or item_transport not in transport_catalog:
                    raise TemplateTransitionError(
                        "generated Transport catalog no longer matches stored selections; "
                        "use the full reconfigure flow"
                    )
                entry = transport_catalog.get(item_transport)
                if not isinstance(entry, dict):
                    raise TemplateTransitionError(
                        "generated Transport catalog no longer matches stored selections; "
                        "use the full reconfigure flow"
                    )
                if dict(entry) != {"driver": stored_driver}:
                    raise TemplateTransitionError(
                        "generated Transport catalog no longer matches stored selections; "
                        "use the full reconfigure flow"
                    )
            elif stored_driver or transport:
                raise TemplateTransitionError(
                    "generated Transport catalog no longer matches stored selections; "
                    "use the full reconfigure flow"
                )
        extra_transports = set(transport_catalog) - {
            str(item.get("transport") or transport).strip()
            for item in records
            if str(item.get("transport") or transport).strip()
        }
        if extra_transports:
            raise TemplateTransitionError(
                "generated Transport catalog no longer matches stored selections; "
                "use the full reconfigure flow"
            )
        mailboxes = doc.get("mailboxes") if isinstance(doc.get("mailboxes"), dict) else {}
        forwarding = mailboxes.get("forwarding") if isinstance(mailboxes, dict) else None
        yaml_dest = ""
        yaml_fwd_provider = ""
        if isinstance(forwarding, dict):
            yaml_dest = str(forwarding.get("email") or "").strip().lower()
            yaml_fwd_provider = str(forwarding.get("provider") or "").strip()
        if yaml_dest != dest:
            raise TemplateTransitionError(
                "generated forwarding destination no longer matches the stored binding; "
                "use the full reconfigure flow"
            )
        expected_fwd_provider = stored_driver
        if yaml_fwd_provider != expected_fwd_provider:
            raise TemplateTransitionError(
                "generated forwarding destination no longer matches the stored binding; "
                "use the full reconfigure flow"
            )
        self._assert_registry_matches_selections(expected_names, records, transport)
        self._assert_generated_policy_matches_selections(document=doc)

    def _assert_generated_policy_matches_selections(
        self, *, document: Mapping[str, Any] | None = None
    ) -> None:
        """Fail closed when identities.yaml policy/grants diverge from selections.

        Recipient policy and grants change only through ``edit-policy`` /
        ``apply-policy``, which rewrite selections and YAML together. A
        hand-edit of YAML (or of selections alone) cannot be finalized.
        """
        import yaml
        from aliaster.policy import normalize_email, parse_policy_config

        if document is None:
            path = self.workspace / "identities.yaml"
            if not path.is_file():
                raise TemplateTransitionError(
                    "identities.yaml is required before comparing generated policy"
                )
            try:
                loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError, UnicodeError) as exc:
                raise TemplateTransitionError(
                    "identities.yaml is unreadable; use the full reconfigure flow"
                ) from exc
            if not isinstance(loaded, dict):
                raise TemplateTransitionError(
                    "identities.yaml is invalid; use the full reconfigure flow"
                )
            document = loaded
        try:
            policy_cfg = parse_policy_config(document.get("policy"))
        except Exception as exc:
            raise TemplateTransitionError(
                "generated policy is invalid; use the full reconfigure flow"
            ) from exc
        stored_mode = str(self.machine.selections.get("recipient_policy_mode") or "").strip()
        if stored_mode and policy_cfg.recipient_mode != stored_mode:
            raise TemplateTransitionError(
                "generated recipient policy no longer matches stored selections; "
                "use apply-policy or the full reconfigure flow"
            )
        stored_confirmed = bool(self.machine.selections.get("allow_all_confirmed"))
        if stored_mode == "allow-all" and policy_cfg.allow_all_confirmed != stored_confirmed:
            raise TemplateTransitionError(
                "generated recipient policy no longer matches stored selections; "
                "use apply-policy or the full reconfigure flow"
            )
        stored_recipients = {
            normalize_email(str(item))
            for item in (self.machine.selections.get("recipient_policy_recipients") or [])
            if normalize_email(str(item))
        }
        stored_domains = {
            str(item).strip().lower().rstrip(".")
            for item in (self.machine.selections.get("recipient_policy_domains") or [])
            if str(item).strip()
        }
        yaml_recipients = set(policy_cfg.allowed_recipients)
        yaml_domains = set(policy_cfg.allowed_domains)
        if stored_mode in {"allowlist", "denylist"}:
            if stored_recipients != yaml_recipients or stored_domains != yaml_domains:
                raise TemplateTransitionError(
                    "generated recipient policy no longer matches stored selections; "
                    "use apply-policy or the full reconfigure flow"
                )
        if "daily_quota" in self.machine.selections:
            try:
                stored_quota = int(self.machine.selections.get("daily_quota"))
            except (TypeError, ValueError):
                stored_quota = None
            if (
                stored_quota is not None
                and policy_cfg.default_daily_quota != stored_quota
            ):
                raise TemplateTransitionError(
                    "generated daily quota no longer matches stored selections; "
                    "use apply-policy or the full reconfigure flow"
                )
        principal = str(self.machine.selections.get("principal") or "").strip()
        stored_grants = {
            str(item).upper()
            for item in (self.machine.selections.get("grants") or [])
            if str(item).strip()
        }
        if principal:
            yaml_grants = {str(item).upper() for item in policy_cfg.grants_for(principal)}
            if yaml_grants != stored_grants:
                raise TemplateTransitionError(
                    "generated grants no longer match stored selections; "
                    "use apply-policy or the full reconfigure flow"
                )

    def _assert_generated_send_modes_match_selections(self) -> None:
        """Compare identities.yaml send_mode to stored per-identity selections.

        Used by preflight so a formal ``set-identity-send-mode`` rewrite is
        accepted without re-checking Registry lifecycle (ACTIVE recovery
        rewrites YAML to CREATED).
        """
        import yaml
        from aliaster.template.selection import SET_IDENTITY_SEND_MODE_COMMAND

        path = self.workspace / "identities.yaml"
        if not path.is_file():
            return
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError, UnicodeError) as exc:
            raise TemplateTransitionError(
                "identities.yaml is unreadable; use the full reconfigure flow"
            ) from exc
        if not isinstance(doc, dict):
            raise TemplateTransitionError(
                "identities.yaml is invalid; use the full reconfigure flow"
            )
        identities = doc.get("identities")
        if not isinstance(identities, dict):
            raise TemplateTransitionError(
                "identities.yaml is invalid; use the full reconfigure flow"
            )
        records = identity_records_from_selections(self.machine.selections)
        stored_send = str(self.machine.selections.get("send_mode") or "").strip().lower()
        for item in records:
            name = str(item.get("name") or "").strip()
            body = identities.get(name)
            if not isinstance(body, dict):
                raise TemplateTransitionError(
                    "generated Identities no longer match stored selections; "
                    f"use {SET_IDENTITY_SEND_MODE_COMMAND} or the full reconfigure flow"
                )
            expected = str(item.get("send_mode") or stored_send).strip().lower()
            actual = str(body.get("send_mode") or "").strip().lower()
            if expected != actual:
                raise TemplateTransitionError(
                    "generated Identity send_mode no longer matches stored selections; "
                    f"use {SET_IDENTITY_SEND_MODE_COMMAND} or the full reconfigure flow"
                )

    def _assert_registry_matches_selections(
        self,
        expected_names: set[str],
        records: list[dict[str, Any]],
        transport: str,
    ) -> None:
        from aliaster.identities import load_identities
        from aliaster.lifecycle import OFFLINE_STATES, STATE_ACTIVE, STATE_CREATED
        from aliaster.template.activation import (
            _offline_is_audited,
            cases_path_for_workspace,
            has_audited_created_to_active,
        )
        from aliaster.template.states import TemplateState

        cases = cases_path_for_workspace(self.workspace)
        if not cases.is_file():
            return
        yaml_path = self.workspace / "identities.yaml"
        store = self._cases_store()
        try:
            mapping = load_identities(yaml_path)
            mapping.ensure_overlay(store)
            by_name = {
                str(item.get("name") or "").strip(): item
                for item in records
                if str(item.get("name") or "").strip()
            }
            reg_names = {record.name for record in mapping.registry.records()}
            if reg_names != expected_names:
                raise TemplateTransitionError(
                    "persisted Registry Identities no longer match stored selections; "
                    "use the full reconfigure flow"
                )
            stored_send = str(self.machine.selections.get("send_mode") or "").strip()
            stored_provider = str(self.machine.selections.get("provider") or "").strip()

            if self.machine.state in (
                TemplateState.IDENTITY_ACTIVATED,
                TemplateState.ACTIVE,
            ):
                expected_state = STATE_ACTIVE
            else:
                expected_state = STATE_CREATED
            for record in mapping.registry.records():
                item = by_name.get(record.name) or {}
                alias = str(item.get("alias") or "").strip().lower()
                item_transport = str(item.get("transport") or transport).strip()
                item_mailbox = str(item.get("mailbox") or "forwarding").strip() or "forwarding"
                item_send = str(item.get("send_mode") or stored_send).strip().lower()
                item_alias_provider = str(item.get("alias_provider") or "").strip()
                rec_alias_provider = str(record.alias_provider or "").strip()
                if (record.alias or "").strip().lower() != alias:
                    raise TemplateTransitionError(
                        "persisted Registry Identities no longer match stored selections; "
                        "use the full reconfigure flow"
                    )
                if (record.mailbox or "").strip() != item_mailbox:
                    raise TemplateTransitionError(
                        "persisted Registry Identities no longer match stored selections; "
                        "use the full reconfigure flow"
                    )
                if (record.transport or "").strip() != item_transport:
                    raise TemplateTransitionError(
                        "persisted Registry Identities no longer match stored selections; "
                        "use the full reconfigure flow"
                    )
                record_state = str(record.state or "").strip()
                if record_state != expected_state:
                    # Sanctioned add-identity rewrites YAML CREATED and updates
                    # selections. The new Identity has no CREATED→ACTIVE audit
                    # yet; require ACTIVE only for Identities that were already
                    # activated. Audited offline identities stay in the workspace
                    # and must not brick credential reprove. YAML-only extras
                    # are rejected above.
                    created_pending = (
                        expected_state == STATE_ACTIVE
                        and record_state == STATE_CREATED
                        and not has_audited_created_to_active(
                            store, record.identity_id
                        )
                    )
                    audited_offline = (
                        expected_state == STATE_ACTIVE
                        and record_state in OFFLINE_STATES
                        and _offline_is_audited(store, record)
                    )
                    if not (created_pending or audited_offline):
                        raise TemplateTransitionError(
                            "persisted Registry Identities no longer match stored selections; "
                            "use the full reconfigure flow"
                        )
                if item_send != str(record.send_mode or "").strip().lower():
                    raise TemplateTransitionError(
                        "persisted Registry Identity send_mode no longer matches stored selections; "
                        "use set-identity-send-mode or the full reconfigure flow"
                    )
                if item_alias_provider:
                    if rec_alias_provider != item_alias_provider:
                        raise TemplateTransitionError(
                            "persisted Registry Identities no longer match stored selections; "
                            "use the full reconfigure flow"
                        )
                elif stored_provider:
                    driver = mapping.alias_providers.driver_for(
                        rec_alias_provider or None
                    )
                    if driver != stored_provider:
                        raise TemplateTransitionError(
                            "persisted Registry Identities no longer match stored selections; "
                            "use the full reconfigure flow"
                        )
        except TemplateTransitionError:
            raise
        except Exception as exc:
            raise TemplateTransitionError(
                "persisted Registry Identities no longer match stored selections; "
                "use the full reconfigure flow"
            ) from exc
        finally:
            store.close()

    def _cache_gmail_account_binding(self, environ: Mapping[str, str]) -> None:
        """Persist proved account + token digest. Not part of the config fingerprint.

        Only Gmail transports are cached. Ambient ADC is ignored.
        """
        account = str(self.machine.selections.get("account_address") or "").strip()
        if not account:
            return
        try:
            from aliaster.credential_files import (
                gmail_account_binding_record,
                workspace_configures_gmail_transport,
            )

            if not workspace_configures_gmail_transport(
                self.workspace, selections=self.machine.selections
            ):
                return
            record = gmail_account_binding_record(
                environ,
                account,
                workspace=self.workspace,
                selections=self.machine.selections,
            )
        except Exception:
            return
        if record and self.machine.selections.get("gmail_account_binding") != record:
            self.machine.selections["gmail_account_binding"] = record

    def _reprobe_stored_transport(
        self,
        *,
        environ: Mapping[str, str],
        probe: Any | None,
    ) -> str | None:
        from aliaster.policy import normalize_email
        from aliaster.template.mail_binding import (
            MODE_MATCH,
            MODE_SKIPPED,
            run_probe,
        )

        mail_mode = str(self.machine.selections.get("mail_binding_mode") or "").strip()
        dest = str(self.machine.selections.get("forwarding_destination") or "").strip()
        stored_account = str(self.machine.selections.get("account_address") or "").strip()
        driver = str(self.machine.selections.get("transport_driver") or "gmail").strip() or "gmail"
        retain = bool(self.machine.selections.get("retain_existing"))
        if mail_mode == MODE_SKIPPED and not retain:
            return None
        expected = dest if mail_mode == MODE_MATCH and dest else stored_account or dest
        hook = probe if probe is not None else getattr(self, "_transport_probe", None)
        result = run_probe(
            driver,
            environ=environ,
            expected_address=expected or None,
            hook=hook,
            account=str(self.machine.selections.get("transport") or "") or None,
            workspace=self.workspace,
        )
        self.transport_probes.append("reprove")
        proved = normalize_email(str(result.account_address or "")) or ""
        want = normalize_email(expected) or ""
        if mail_mode == MODE_SKIPPED and retain:
            want = normalize_email(stored_account) or want
        if want and proved and proved != want:
            raise TemplateTransitionError(
                "transport account probe did not prove the stored binding; "
                "use the full reconfigure flow"
            )
        if want and not proved:
            raise TemplateTransitionError(
                "transport account probe did not prove the stored binding; "
                "use the full reconfigure flow"
            )
        if stored_account and proved and normalize_email(stored_account) != proved:
            raise TemplateTransitionError(
                "transport account probe did not prove the stored binding; "
                "use the full reconfigure flow"
            )
        return proved or stored_account or None

    def reprove_binding(
        self,
        *,
        environ: Mapping[str, str] | None = None,
        session: Any | None = None,
        probe: Any | None = None,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Re-run discovery + live probe after a pin/version change.

        Allowed from CONFIGURED, PREFLIGHT_PASSED, IDENTITY_ACTIVATED, and
        ACTIVE. Intermediate gate states reset to CONFIGURED before persist
        so a stale health record cannot linger as a passed preflight.
        User choices are not re-asked. The stored alias, forwarding
        destination, Transport account, and recipient policy must still be
        what live discovery/probe prove; otherwise this fails closed and
        the existing reconfigure flow is required. Extra Identities that
        are already in stored selections (sanctioned ``add-identity``) and
        still CREATED pending re-activation are accepted. YAML or Registry
        extras that are not in selections still fail closed. Production
        never honors ``ALIASTER_GMAIL_FAKE``. On success the binding-proof
        fingerprint is rewritten for the current pin. The credential-proof
        fingerprint is rewritten after a live Transport probe. A passing
        preflight records that fingerprint once, when no baseline exists,
        and does not rewrite it afterwards. A fresh Skip (no retained
        binding) does not mint one. MCP stays disabled until preflight →
        activate-identity → finalize.
        """
        from aliaster.discovery import WARNING_RATE_LIMITED, WARNING_UNAUTHORIZED
        from aliaster.template.definition import TEMPLATE_VERSION
        from aliaster.template.errors import TemplateDiscoveryError
        from aliaster.template.mail_binding import MODE_SKIPPED

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state is TemplateState.UNINITIALIZED:
            raise TemplateNotConfirmedError(
                "no checkout, install, secret request, config write, or MCP "
                "registration occurs before confirmation"
            )
        if self.machine.state not in (
            TemplateState.CONFIGURED,
            TemplateState.PREFLIGHT_PASSED,
            TemplateState.IDENTITY_ACTIVATED,
            TemplateState.ACTIVE,
        ):
            raise TemplateTransitionError(
                f"cannot re-prove binding from {self.machine.state.value}"
            )
        provider = str(self.machine.selections.get("provider") or "").strip()
        if not provider:
            raise TemplateTransitionError(
                "provider must be selected before re-proving the binding"
            )
        normalized = normalize_provider(provider)
        mail_mode = str(self.machine.selections.get("mail_binding_mode") or "").strip()
        if not mail_mode:
            raise TemplateTransitionError(
                "mail binding must be decided before re-proving"
            )

        source = self._credential_environ(environ, merge_process=True)
        previous_discovery = self._discovery_bytes()
        previous_selections = dict(self.machine.selections)
        previous_state = self.machine.state
        previous_history = list(self.machine.history)
        previous_final = self.machine.final_verification
        previous_health = self.machine.health
        previous_reg = self._registration_bytes()
        previous_external = self._external_cursor_snapshot()
        state_path = self.machine.state_path
        previous_state_bytes = state_path.read_bytes() if state_path.is_file() else None
        previous_last = self._last_discovery
        try:
            payload = self._fetch_discovery_payload(
                provider=normalized, environ=source, session=session
            )
            warnings = [str(item) for item in (payload.get("warnings") or [])]
            if (
                not bool(payload.get("complete"))
                or bool(payload.get("setup_blocked"))
                or WARNING_UNAUTHORIZED in warnings
                or WARNING_RATE_LIMITED in warnings
            ):
                raise TemplateDiscoveryError(
                    "provider discovery is incomplete, blocked, or unauthorized; "
                    "binding cannot be re-proved from a partial list"
                )
            self._require_complete_discovery_payload(payload)
            self._assert_stored_binding_matches_discovery(payload)
            self._assert_generated_config_matches_selections()
            probed_transport = False
            if mail_mode != MODE_SKIPPED or self.machine.selections.get("retain_existing"):
                self._reprobe_stored_transport(environ=source, probe=probe)
                probed_transport = True
            if self.machine.state in (
                TemplateState.PREFLIGHT_PASSED,
                TemplateState.IDENTITY_ACTIVATED,
            ):
                gated = {
                    TemplateState.PREFLIGHT_PASSED.value,
                    TemplateState.IDENTITY_ACTIVATED.value,
                }
                while self.machine.history and self.machine.history[-1] in gated:
                    self.machine.history.pop()
                self.machine.state = TemplateState.CONFIGURED
                self.machine.final_verification = False
            self._write_discovery(payload)
            self._capture_credential_files(source)
            self._cache_gmail_account_binding(source)
            if probed_transport:
                self._store_credential_proof_fingerprint(source, required=True)
            fingerprint = self._binding_fingerprint()
            self.machine.selections["binding_proof_fingerprint"] = fingerprint
            audit = list(self.machine.selections.get("setup_audit") or [])
            pin_ref = self.machine.pin.ref if self.machine.pin is not None else ""
            audit.append(
                {
                    "event": "binding_reproved",
                    "pin_ref": pin_ref,
                    "template_version": TEMPLATE_VERSION,
                    "alias": str(self.machine.selections.get("alias") or ""),
                    "forwarding_destination": str(
                        self.machine.selections.get("forwarding_destination") or ""
                    ),
                    "account_address": str(
                        self.machine.selections.get("account_address") or ""
                    ),
                    "recipient_policy_mode": str(
                        self.machine.selections.get("recipient_policy_mode") or ""
                    ),
                    "transport": str(self.machine.selections.get("transport") or ""),
                    "config_fingerprint": self.current_fingerprint(),
                    "binding_proof_fingerprint": fingerprint,
                }
            )
            self.machine.selections["setup_audit"] = audit
            if self.machine.state is TemplateState.ACTIVE:
                self.machine.final_verification = False
            self.machine.refresh_health()
            prospective = registration_for_state(
                self.workspace,
                self.machine.state,
                reported_capabilities=self._effective_capabilities(),
                health_valid=self._health_valid_for_enablement(),
                vault_env_names=self._vault_env_names(),
                credential_files=self._registration_credential_files(),
            )
            if prospective.enabled or prospective.enabled_tools:
                raise TemplateCapabilityError(
                    "mail.* must stay disabled until preflight, activation, and finalize"
                )
            self.machine.persist()
            self._write_registration()
            connector = self._connector_view()
            if connector.enabled or connector.enabled_tools:
                raise TemplateCapabilityError(
                    "mail.* must stay disabled until preflight, activation, and finalize"
                )
        except Exception:
            self.machine.selections = previous_selections
            self.machine.state = previous_state
            self.machine.history = previous_history
            self.machine.final_verification = previous_final
            self.machine.health = previous_health
            self._last_discovery = previous_last
            self._restore_discovery_bytes(previous_discovery)
            self._restore_registration_bytes(previous_reg)
            self._restore_external_cursor(*previous_external)
            if previous_state_bytes is None:
                if state_path.is_file():
                    state_path.unlink()
            else:
                state_path.parent.mkdir(parents=True, exist_ok=True)
                state_path.write_bytes(previous_state_bytes)
            raise
        self._log("binding re-proved under the current pin; preflight required")
        return self.snapshot()

    def run_preflight(
        self,
        *,
        environ: Mapping[str, str] | None = None,
        probe: Any = None,
    ) -> TemplateSnapshot:
        """Strict Grok Bot doctor gate. Prospective ACTIVE; does not activate.

        Records a health result under the current config fingerprint. Gate-
        blocking warnings and errors leave ``mail.*`` disabled. Fresh Skip
        cannot pass. Reconfiguration Skip may pass as a restricted profile.
        A stored credential proof that does not match the live credential
        digest, including binding settings hashed with those secrets, is
        refused until ``reprove-binding``. The first passing preflight
        records a baseline when none exists and never rewrites an existing
        proof. Fresh Skip and a failing doctor result do not mint one.
        """
        from aliaster.doctor import PROFILE_GROKBOT, run_doctor
        from aliaster.template.mail_binding import MODE_SKIPPED

        if self.machine.state is TemplateState.UNINITIALIZED:
            raise TemplateNotConfirmedError(
                "no checkout, install, secret request, config write, or MCP "
                "registration occurs before confirmation"
            )
        if self.machine.state not in (
            TemplateState.CONFIGURED,
            TemplateState.PREFLIGHT_PASSED,
            TemplateState.IDENTITY_ACTIVATED,
            TemplateState.ACTIVE,
        ):
            raise TemplateTransitionError(
                f"cannot run preflight from {self.machine.state.value}"
            )
        self._assert_generated_send_modes_match_selections()
        self._assert_generated_policy_matches_selections()

        config_path = self.workspace / "identities.yaml"
        dotenv_path = self.workspace / ".env"
        source = self._credential_environ(environ, merge_process=True)
        self._assert_credentials_match_proof(source)
        self._fingerprint_environ = source
        self._capture_credential_files(source)
        hook = probe if probe is not None else getattr(self, "_transport_probe", None)
        report = run_doctor(
            config_path=config_path if config_path.is_file() else None,
            dotenv_path=dotenv_path if dotenv_path.is_file() else None,
            profile=PROFILE_GROKBOT,
            target_state="ACTIVE",
            probe=hook,
            workspace=self.workspace,
            selections=self.machine.selections,
            vault_revisions=self.machine.vault_bindings,
            pin_ref=self.machine.pin.ref if self.machine.pin is not None else None,
            environ=source,
        )
        payload = report.to_dict()
        blocking = (not report.ok) or any(
            bool(item.get("blocking")) or item.get("status") == "error"
            for item in payload.get("checks") or []
            if isinstance(item, dict)
        )
        mail_mode = str(self.machine.selections.get("mail_binding_mode") or "").strip()
        fresh_skip = bool(
            self.machine.selections.get("fresh_skip", mail_mode == MODE_SKIPPED)
        )
        if self.machine.selections.get("retain_existing"):
            fresh_skip = False
        if mail_mode == MODE_SKIPPED and not self.machine.selections.get("retain_existing"):
            fresh_skip = True
        caps = tuple(report.effective_capabilities) if report.ok and not blocking else ()
        if fresh_skip:
            caps = ()
        if (
            report.ok
            and not blocking
            and not fresh_skip
            and not str(self.machine.selections.get("credential_proof_fingerprint") or "")
        ):
            # The digest is part of the config fingerprint, so the baseline
            # has to land before the health record. An existing proof is
            # left untouched; only reprove-binding rewrites it.
            self._store_credential_proof_fingerprint(source, required=False)
        if self.machine.state in (
            TemplateState.IDENTITY_ACTIVATED,
            TemplateState.ACTIVE,
        ):
            self.machine.final_verification = False
        self.record_health_result(payload, ok=report.ok and not blocking, reported_capabilities=caps)
        self._write_registration()
        if self.machine.state is not TemplateState.UNINITIALIZED:
            self.machine.persist()

        connector = self._connector_view()
        if connector.enabled or connector.enabled_tools:
            raise TemplateCapabilityError(
                "mail.* must stay disabled after a blocking preflight result"
                if blocking or not report.ok
                else "mail.* must stay disabled until audited ACTIVE"
            )

        if blocking or not report.ok or fresh_skip:
            if self.machine.state is TemplateState.PREFLIGHT_PASSED:
                self.machine.state = TemplateState.CONFIGURED
                if (
                    self.machine.history
                    and self.machine.history[-1] == TemplateState.PREFLIGHT_PASSED.value
                ):
                    self.machine.history.pop()
                self._write_registration()
                self.machine.persist()
            self._log("strict preflight blocked; mail.* stays disabled")
            return self.snapshot()

        self._cache_gmail_account_binding(source)
        if self.machine.state is TemplateState.CONFIGURED:
            snap = self._advance_state_machine(TemplateState.PREFLIGHT_PASSED)
        else:
            self.machine.persist()
            snap = self.snapshot()
        assert snap.connector.enabled is False
        assert snap.connector.enabled_tools == ()
        self._log("strict preflight passed")
        return snap

    def _cases_store(self) -> Any:
        from aliaster.cases import CaseStore
        from aliaster.template.activation import cases_path_for_workspace

        return CaseStore(cases_path_for_workspace(self.workspace))

    def _activation_actor(self, actor: str) -> str:
        text = (actor or "").strip()
        if text:
            return text
        selected = str(self.machine.selections.get("principal") or "").strip()
        if selected:
            return selected
        raise TemplateTransitionError(
            "identity activation requires an actor (trusted principal / template host)"
        )

    def activate_identity(
        self,
        actor: str = "",
        reason: str = "",
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Audited Registry CREATED→ACTIVE. Does not enable MCP tools."""
        from aliaster.identities import load_identities
        from aliaster.template.activation import (
            activate_created_identities,
            assert_template_yaml_created,
            vault_fingerprint,
        )

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state is TemplateState.UNINITIALIZED:
            raise TemplateNotConfirmedError(
                "no checkout, install, secret request, config write, or MCP "
                "registration occurs before confirmation"
            )
        if self.machine.state not in (
            TemplateState.PREFLIGHT_PASSED,
            TemplateState.IDENTITY_ACTIVATED,
            TemplateState.ACTIVE,
        ):
            raise TemplateTransitionError(
                f"cannot activate Identities from {self.machine.state.value}"
            )

        yaml_path = self.workspace / "identities.yaml"
        assert_template_yaml_created(yaml_path)
        self._assert_generated_policy_matches_selections()
        if not self._health_record_current():
            raise TemplateTransitionError(
                "strict preflight has not passed for the current config fingerprint"
            )

        principal = self._activation_actor(actor)
        why = (reason or "").strip() or "template-onboarding CREATED→ACTIVE"
        config_fp = self.current_fingerprint()
        vault_fp = vault_fingerprint(self.machine.vault_bindings)
        store = self._cases_store()
        try:
            mapping = load_identities(yaml_path)
            result = activate_created_identities(
                mapping=mapping,
                store=store,
                actor=principal,
                reason=why,
                config_fingerprint=config_fp,
                vault_fingerprint_value=vault_fp,
                yaml_path=yaml_path,
            )
        except Exception:
            self._write_registration()
            raise
        finally:
            store.close()

        connector = self._connector_view()
        if connector.enabled or connector.enabled_tools:
            raise TemplateCapabilityError(
                "mail.* must stay disabled until final verification reaches ACTIVE"
            )

        if self.machine.state is TemplateState.PREFLIGHT_PASSED:
            snap = self._advance_state_machine(
                TemplateState.IDENTITY_ACTIVATED,
                actor=result.actor,
                reason=result.reason,
                config_fingerprint=result.config_fingerprint,
                vault_fingerprint=result.vault_fingerprint,
                reported_capabilities=self.machine.reported_capabilities,
            )
        else:
            self.machine.activation_audit["actor"] = result.actor
            self.machine.activation_audit["reason"] = result.reason
            self.machine.activation_audit["config_fingerprint"] = result.config_fingerprint
            self.machine.activation_audit["vault_fingerprint"] = result.vault_fingerprint
            self.machine.persist()
            snap = self.snapshot()
        self.machine.activation_audit["vault_fingerprint"] = result.vault_fingerprint
        self.machine.activation_audit["config_fingerprint"] = result.config_fingerprint
        # A full activate-identity is a new activation root. Policy-only
        # edit-policy keeps the previous fingerprint and writes revalidation;
        # add-identity / credential / pin re-gates must not stay bound to it.
        self.machine.activation_audit["activation_config_fingerprint"] = (
            result.config_fingerprint
        )
        self.machine.persist()
        assert snap.connector.enabled is False
        assert snap.connector.enabled_tools == ()
        self._log("identity activated CREATED→ACTIVE")
        return self.snapshot()

    def finalize_activation(
        self,
        *,
        environ: Mapping[str, str] | None = None,
        probe: Any = None,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Keep failed final verification disabled and the persisted state loadable."""
        from dataclasses import replace

        try:
            return self._finalize_activation(environ=environ, probe=probe, **kwargs)
        except Exception:
            if self.machine.state in (TemplateState.IDENTITY_ACTIVATED, TemplateState.ACTIVE):
                if self.machine.health is not None:
                    self.machine.health = replace(
                        self.machine.health, valid=False, invalid_reason="final_verification_failed"
                    )
                self.machine.persist()
                self._write_registration()
            raise

    def _finalize_activation(
        self,
        *,
        environ: Mapping[str, str] | None = None,
        probe: Any = None,
        **kwargs: Any,
    ) -> TemplateSnapshot:
        """Verify persisted ACTIVE + fingerprints, then enable the proved MCP subset."""
        from aliaster.doctor import PROFILE_GROKBOT, run_doctor
        from aliaster.identities import load_identities
        from aliaster.template.activation import (
            verify_persisted_active,
            vault_fingerprint,
        )

        reject_secret_kwargs(kwargs)
        if kwargs:
            raise TemplateSecretError(
                "provider secrets must be injected via the process environment, "
                "not function arguments"
            )
        if self.machine.state is TemplateState.UNINITIALIZED:
            raise TemplateNotConfirmedError(
                "no checkout, install, secret request, config write, or MCP "
                "registration occurs before confirmation"
            )
        if self.machine.state not in (
            TemplateState.IDENTITY_ACTIVATED,
            TemplateState.ACTIVE,
        ):
            raise TemplateTransitionError(
                f"cannot finalize activation from {self.machine.state.value}"
            )
        self._assert_generated_policy_matches_selections()
        retry_same_proof = (
            self.machine.health is not None
            and self.machine.health.ok
            and self.machine.health.invalid_reason == "final_verification_failed"
            and self.machine.health.fingerprint == self.current_fingerprint()
            and self._pin_checkout_matches()
        )
        if not retry_same_proof and not self._health_record_current():
            raise TemplateTransitionError(
                "ACTIVE requires a still-valid preflight fingerprint"
            )

        yaml_path = self.workspace / "identities.yaml"
        config_fp = self.current_fingerprint()
        health_fp = str(
            (self.machine.health.fingerprint if self.machine.health else "") or ""
        )
        audit_fp = str(self.machine.activation_audit.get("config_fingerprint") or "")
        if config_fp != health_fp or (audit_fp and audit_fp != config_fp):
            raise TemplateTransitionError(
                "final verification requires the same config fingerprint as preflight"
            )
        vault_fp = vault_fingerprint(self.machine.vault_bindings)
        audit_vault = str(self.machine.activation_audit.get("vault_fingerprint") or "")
        if audit_vault and audit_vault != vault_fp:
            raise TemplateTransitionError(
                "final verification requires the same vault fingerprint as activation"
            )
        actor = self._activation_actor(
            str(self.machine.activation_audit.get("actor") or "")
        )
        store = self._cases_store()
        try:
            mapping = load_identities(yaml_path)
            verify_persisted_active(
                yaml_path=yaml_path,
                store=store,
                actor=actor,
                config_fingerprint=audit_fp or config_fp,
                vault_fingerprint_value=vault_fp,
                mapping=mapping,
                activation_config_fingerprint=self.machine.activation_audit.get(
                    "activation_config_fingerprint"
                ),
            )
        finally:
            store.close()

        source = self._credential_environ(environ, merge_process=True)
        self._fingerprint_environ = source
        self._capture_credential_files(source)
        stored_cred = str(
            (self.machine.health.credential_fingerprint if self.machine.health else "")
            or ""
        )
        live_cred, live_transport = live_credential_health_pair(
            self.workspace, environ=source
        )
        if not stored_cred or stored_cred != live_cred:
            raise TemplateTransitionError(
                "final verification requires the same credential fingerprint as preflight; "
                "run reprove-binding"
            )
        from aliaster.template.runtime_gate import credential_fingerprint_matches

        if not credential_fingerprint_matches(
            str(self.machine.selections.get("credential_proof_fingerprint") or ""),
            self.machine.vault_bindings,
            source,
            dotenv_path=self.workspace / ".env",
            workspace=self.workspace,
        ):
            raise TemplateTransitionError(
                "credentials changed since preflight; run reprove-binding before the full gate"
            )
        hook = probe if probe is not None else getattr(self, "_transport_probe", None)
        dotenv_path = self.workspace / ".env"
        report = run_doctor(
            config_path=yaml_path if yaml_path.is_file() else None,
            dotenv_path=dotenv_path if dotenv_path.is_file() else None,
            profile=PROFILE_GROKBOT,
            target_state="ACTIVE",
            probe=hook,
            workspace=self.workspace,
            selections=self.machine.selections,
            vault_revisions=self.machine.vault_bindings,
            pin_ref=self.machine.pin.ref if self.machine.pin is not None else None,
            environ=source,
        )
        blocking = (not report.ok) or any(
            bool(item.blocking) or item.status == "error" for item in report.checks
        )
        if blocking:
            raise TemplateTransitionError(
                "final verification gate failed; mail.* stays disabled"
            )
        self._cache_gmail_account_binding(source)

        self.machine.health = HealthRecord(
            fingerprint=config_fp, ok=True, valid=True,
            report=sanitize_health_report(report.to_dict()),
            reported_capabilities=tuple(report.effective_capabilities),
            credential_fingerprint=live_cred,
            transport_credential_fingerprint=live_transport,
        )

        if self.machine.state is TemplateState.ACTIVE:
            self.machine.final_verification = True
            self._write_registration()
            self.machine.persist()
            self._write_registration()
            snap = self.snapshot()
        else:
            snap = self._advance_state_machine(
                TemplateState.ACTIVE,
                final_verification=True,
                reported_capabilities=self.machine.reported_capabilities,
                requested_capabilities=list(
                    self.machine.selections.get("requested_capabilities")
                    or self.machine.reported_capabilities
                ),
            )
        if not snap.connector.enabled:
            raise TemplateTransitionError(
                "final verification passed but MCP registration stayed disabled"
            )
        self._log("final verification passed; MCP enabled within proved subset")
        return snap


__all__ = [
    "TemplateOrchestrator",
    "TemplateSnapshot",
]
