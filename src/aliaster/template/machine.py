"""Persisted, resumable template state machine."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from aliaster.agent import AGENT_FORBIDDEN_FIELDS
from aliaster.template.definition import TEMPLATE_ID, TEMPLATE_VERSION, PinSpec, validate_pin
from aliaster.template.errors import TemplateError, TemplateTransitionError
from aliaster.template.fingerprint import (
    HealthRecord,
    compute_fingerprint,
    invalidate_health,
    live_credential_fingerprint,
    live_transport_credential_fingerprint,
    workspace_fingerprint_material,
)
from aliaster.template.states import (
    HEALTH_GATED_STATES,
    KNOWN_CAPABILITIES,
    KNOWN_PROVIDERS,
    MAIL_BINDING_MODES,
    PROVIDER_VAULT_ENV_KEYS,
    RECIPIENT_POLICY_MODES,
    other_provider_vault_env_keys,
    STATES_REQUIRING_PROOF,
    TRANSITION_ORDER,
    TemplateState,
    require_next_state,
)

STATE_DIRNAME = ".aliaster"
STATE_FILENAME = "state.json"

# Keys that must never appear in persisted template state (secrets, vendor IDs,
# reverse aliases, mailbox/credential selectors).
_FORBIDDEN_STATE_KEYS = AGENT_FORBIDDEN_FIELDS | frozenset(
    {
        "SIMPLELOGIN_API_KEY",
        "ADDY_API_KEY",
        "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_ZONE_ID",
        "CLOUDFLARE_ACCOUNT_ID",
        "ALIASTER_GRAPH_TOKEN",
        "ALIASTER_IMAP_SMTP_PASSWORD",
        "api_key",
        "token",
        "password",
        "secret",
        "refresh_token",
        "access_token",
        "client_secret",
        "zone_id",
        "account_id",
        "signed_suffix",
        "recipient_id",
        "rule_id",
        "mailbox_id",
        "alias_id",
    }
)


def _reject_forbidden(value: Any, *, path: str = "$") -> None:
    if isinstance(value, Mapping):
        # Vault bindings are env *names* plus revision ids, never secret values.
        if path == "$.vault_bindings":
            for key, item in value.items():
                if not isinstance(item, str) or not str(item).strip():
                    raise TemplateError("vault binding revision must be a non-empty string")
                _reject_forbidden(item, path=f"{path}.{key}")
            return
        for key, item in value.items():
            key_s = str(key)
            here = f"{path}.{key_s}"
            if key_s in _FORBIDDEN_STATE_KEYS:
                raise TemplateError(f"refusing to persist forbidden field {here}")
            _reject_forbidden(item, path=here)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _reject_forbidden(item, path=f"{path}[{index}]")
    elif isinstance(value, str):
        lowered = value.lower()
        for needle in ("refresh_token", "ya29.", "begin private"):
            if needle in lowered:
                raise TemplateError("refusing to persist secret-like value")


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    raise TemplateTransitionError("recipient policy lists must be strings or lists")


def _assert_recipient_policy_proof(selections: Mapping[str, Any]) -> None:
    """Slice 1 proof gate. Full Policy Gateway evaluation is Slice 4a."""
    mode = str(selections.get("recipient_policy_mode") or "").strip()
    if mode not in RECIPIENT_POLICY_MODES:
        raise TemplateTransitionError(
            "recipient policy mode must be deny-new-send, allow-all, allowlist, or denylist"
        )
    confirmed = bool(selections.get("allow_all_confirmed"))
    recipients = _as_str_list(selections.get("recipient_policy_recipients"))
    domains = _as_str_list(selections.get("recipient_policy_domains"))
    entries = recipients + domains
    if any(item == "*" for item in entries):
        raise TemplateTransitionError(
            "wildcard * is not a recipient policy mode or list entry"
        )
    if mode == "deny-new-send":
        if confirmed or entries:
            raise TemplateTransitionError(
                "deny-new-send rejects list entries and allow-all confirmation"
            )
        return
    if mode == "allow-all":
        if not confirmed:
            raise TemplateTransitionError(
                "allow-all requires a separate confirmation"
            )
        if entries:
            raise TemplateTransitionError("allow-all rejects list entries")
        return
    if confirmed:
        raise TemplateTransitionError(f"{mode} rejects allow_all_confirmed")
    if not entries:
        raise TemplateTransitionError(
            f"{mode} requires at least one recipient or domain"
        )


@dataclass
class TemplateMachine:
    """Linear, resumable state with an append-only transition history."""

    workspace: Path
    state: TemplateState = TemplateState.UNINITIALIZED
    history: list[str] = field(default_factory=list)
    pin: PinSpec | None = None
    selections: dict[str, Any] = field(default_factory=dict)
    vault_bindings: dict[str, str] = field(default_factory=dict)
    health: HealthRecord | None = None
    reported_capabilities: tuple[str, ...] = ()
    activation_audit: dict[str, str] = field(default_factory=dict)
    final_verification: bool = False
    discovery_complete: bool = False
    config_written: bool = False

    @property
    def state_path(self) -> Path:
        return self.workspace / STATE_DIRNAME / STATE_FILENAME

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "template_id": TEMPLATE_ID,
            "template_version": TEMPLATE_VERSION,
            "state": self.state.value,
            "history": list(self.history),
            "selections": dict(self.selections),
            "vault_bindings": dict(self.vault_bindings),
            "reported_capabilities": list(self.reported_capabilities),
            "activation_audit": dict(self.activation_audit),
            "final_verification": self.final_verification,
            "discovery_complete": self.discovery_complete,
            "config_written": self.config_written,
        }
        if self.pin is not None:
            data["pin"] = self.pin.to_dict()
        if self.health is not None:
            data["health"] = self.health.to_dict()
        return data

    def persist(self) -> None:
        payload = self.to_dict()
        _reject_forbidden(payload)
        path = self.state_path
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        tmp.replace(path)

    @classmethod
    def load(cls, workspace: Path) -> TemplateMachine:
        path = workspace / STATE_DIRNAME / STATE_FILENAME
        if not path.is_file():
            return cls(workspace=workspace)
        raw = json.loads(path.read_text(encoding="utf-8"))
        persisted_id = str(raw.get("template_id") or "")
        if persisted_id != TEMPLATE_ID:
            raise TemplateError(
                f"persisted template_id {persisted_id!r} is not {TEMPLATE_ID}"
            )
        try:
            persisted_version = int(raw.get("template_version"))
        except (TypeError, ValueError) as exc:
            raise TemplateError(
                "persisted template_version is missing or invalid"
            ) from exc
        if persisted_version != TEMPLATE_VERSION:
            raise TemplateError(
                f"persisted template_version {persisted_version} is incompatible "
                f"with {TEMPLATE_VERSION}"
            )
        pin_raw = raw.get("pin")
        pin = None
        if isinstance(pin_raw, dict) and pin_raw.get("ref"):
            kind = str(pin_raw.get("kind") or "commit").strip().lower()
            pin = PinSpec(
                kind="tag" if kind == "tag" else "commit",
                ref=str(pin_raw["ref"]),
                source=str(pin_raw.get("source") or ""),
            )
        health_raw = raw.get("health")
        health = HealthRecord.from_dict(health_raw) if isinstance(health_raw, dict) else None
        state_name = str(raw.get("state") or TemplateState.UNINITIALIZED.value)
        try:
            state = TemplateState(state_name)
        except ValueError as exc:
            raise TemplateTransitionError(f"unknown persisted state {state_name!r}") from exc
        if pin is not None:
            pin = validate_pin(pin)
        loaded = cls(
            workspace=workspace,
            state=state,
            history=[str(item) for item in (raw.get("history") or [])],
            pin=pin,
            selections=dict(raw.get("selections") or {}),
            vault_bindings={
                str(k): str(v) for k, v in dict(raw.get("vault_bindings") or {}).items()
            },
            health=health,
            reported_capabilities=tuple(
                str(item) for item in (raw.get("reported_capabilities") or ())
            ),
            activation_audit={
                str(k): str(v) for k, v in dict(raw.get("activation_audit") or {}).items()
            },
            final_verification=bool(raw.get("final_verification")),
            discovery_complete=bool(raw.get("discovery_complete")),
            config_written=bool(raw.get("config_written")),
        )
        loaded.validate_restored_proofs()
        return loaded

    def proof_backup(self) -> dict[str, Any]:
        health = None
        if self.health is not None:
            health = HealthRecord.from_dict(self.health.to_dict())
        return {
            "selections": dict(self.selections),
            "vault_bindings": dict(self.vault_bindings),
            "discovery_complete": self.discovery_complete,
            "config_written": self.config_written,
            "activation_audit": dict(self.activation_audit),
            "reported_capabilities": self.reported_capabilities,
            "final_verification": self.final_verification,
            "health": health,
            "state": self.state,
            "history": list(self.history),
        }

    def restore_proof(self, backup: Mapping[str, Any]) -> None:
        self.selections = dict(backup["selections"])
        self.vault_bindings = dict(backup["vault_bindings"])
        self.discovery_complete = bool(backup["discovery_complete"])
        self.config_written = bool(backup["config_written"])
        self.activation_audit = dict(backup["activation_audit"])
        self.reported_capabilities = tuple(backup["reported_capabilities"])
        self.final_verification = bool(backup["final_verification"])
        self.health = backup["health"]
        self.state = backup["state"]
        self.history = list(backup["history"])

    def refresh_health(self) -> None:
        pin_ref = self.pin.ref if self.pin is not None else None
        current = compute_fingerprint(
            workspace_fingerprint_material(
                self.workspace,
                pin_ref=pin_ref,
                vault_revisions=self.vault_bindings,
                selections=self.selections,
                reported_capabilities=self.reported_capabilities,
            )
        )
        self.health = invalidate_health(self.health, current)

    def health_is_valid(self) -> bool:
        self.refresh_health()
        if self.health is None or not self.health.valid or not self.health.ok:
            return False
        stored_transport = str(self.health.transport_credential_fingerprint or "")
        stored = str(self.health.credential_fingerprint or "")
        try:
            current_transport = live_transport_credential_fingerprint(self.workspace)
            current = live_credential_fingerprint(self.workspace)
        except Exception:
            return False
        if stored_transport and stored_transport != current_transport:
            return False
        if stored and stored != current:
            return False
        return bool(stored_transport or stored)

    def validate_restored_proofs(self) -> None:
        """Fail closed if a persisted state is missing the proofs that entered it.

        ``ACTIVE`` / ``IDENTITY_ACTIVATED`` require a health record to have
        existed. A stale fingerprint or a failed re-preflight (``health.ok``
        false) does not refuse construction: the connector stays disabled
        until a fresh preflight matches the current pin and checkout.
        ``PREFLIGHT_PASSED`` still requires a successful health record.
        """
        if self.state is TemplateState.UNINITIALIZED:
            return
        expected = [
            state.value
            for state in TRANSITION_ORDER[1 : TRANSITION_ORDER.index(self.state) + 1]
        ]
        if list(self.history) != expected:
            raise TemplateTransitionError(
                "persisted history does not match the linear state contract"
            )
        if self.state not in STATES_REQUIRING_PROOF:
            self.refresh_health()
            return
        start = TRANSITION_ORDER.index(TemplateState.PROVIDER_SELECTED)
        end = TRANSITION_ORDER.index(self.state)
        for state in TRANSITION_ORDER[start : end + 1]:
            self._assert_structural_proof(state, restoring=True)
        if self.state in HEALTH_GATED_STATES:
            if self.health is None:
                raise TemplateTransitionError(
                    f"persisted {self.state.value} requires a health/preflight proof"
                )
            if self.state is TemplateState.PREFLIGHT_PASSED and not self.health.ok:
                raise TemplateTransitionError(
                    f"persisted {self.state.value} requires a successful health/preflight proof"
                )
        self.refresh_health()

    def advance(self, target: TemplateState, *, persist: bool = True) -> None:
        """Move to the sole legal successor. Failure does not mutate state."""
        require_next_state(self.state, target)
        if target in HEALTH_GATED_STATES:
            self.refresh_health()
        self._assert_structural_proof(target)
        if target in HEALTH_GATED_STATES:
            self._assert_health_gate(target)
        if target == TemplateState.PREFLIGHT_PASSED and self.health is not None:
            self.reported_capabilities = tuple(
                self.health.reported_capabilities or self.reported_capabilities
            )
        self.state = target
        self.history.append(target.value)
        if persist:
            self.persist()

    def _assert_health_gate(self, target: TemplateState) -> None:
        if self.health is None or not self.health.valid or not self.health.ok:
            raise TemplateTransitionError(
                "strict preflight has not passed for the current config fingerprint"
            )
        if target in (TemplateState.IDENTITY_ACTIVATED, TemplateState.ACTIVE):
            fingerprint = str(self.activation_audit.get("config_fingerprint") or "").strip()
            if target == TemplateState.IDENTITY_ACTIVATED:
                if fingerprint != self.health.fingerprint:
                    raise TemplateTransitionError(
                        "activation fingerprint does not match the preflight result"
                    )
            elif fingerprint and fingerprint != self.health.fingerprint:
                raise TemplateTransitionError(
                    "ACTIVE requires a still-valid preflight result"
                )

    def _assert_structural_proof(
        self, target: TemplateState, *, restoring: bool = False
    ) -> None:
        """Slice 1 contract: later states exist but cannot skip ACTIVE guards.

        ``restoring=True`` allows persisted ``ACTIVE`` after a policy,
        add-identity, or set-identity-send-mode rewrite that cleared
        ``final_verification``. Load must succeed so preflight/activate/finalize
        can recover; MCP stays disabled until verification is restored.
        Advancing *into* ACTIVE still requires final verification.
        """
        if target == TemplateState.PROVIDER_SELECTED:
            provider = str(self.selections.get("provider") or "").strip().lower()
            if provider not in KNOWN_PROVIDERS:
                raise TemplateTransitionError(
                    "provider must be simplelogin, addy, or cloudflare"
                )
        elif target == TemplateState.PROVIDER_SECRET_BOUND:
            if not self.vault_bindings:
                raise TemplateTransitionError(
                    "provider secret vault binding (name + revision, not the secret) is required"
                )
            if any(not str(v).strip() for v in self.vault_bindings.values()):
                raise TemplateTransitionError("vault binding revision must be non-empty")
            provider = str(self.selections.get("provider") or "").strip().lower()
            expected = PROVIDER_VAULT_ENV_KEYS.get(provider)
            if expected and expected not in self.vault_bindings:
                raise TemplateTransitionError(
                    "provider secret vault binding must match the selected provider"
                )
            extra = other_provider_vault_env_keys(provider) & set(self.vault_bindings)
            if extra:
                raise TemplateTransitionError(
                    "only the selected provider's credential may be bound"
                )
        elif target == TemplateState.DISCOVERED:
            if not self.discovery_complete:
                raise TemplateTransitionError("discovery is not complete")
        elif target == TemplateState.PROVIDER_BINDING_SELECTED:
            alias = str(self.selections.get("alias") or "").strip()
            dest = str(self.selections.get("forwarding_destination") or "").strip()
            name = str(self.selections.get("identity_name") or "").strip()
            domain = str(self.selections.get("domain") or "").strip()
            if "@" not in alias or not dest or not name or not domain:
                raise TemplateTransitionError(
                    "public alias, forwarding destination, domain, and identity name are required"
                )
        elif target == TemplateState.PRINCIPAL_SELECTED:
            principal = str(self.selections.get("principal") or "").strip()
            if not principal:
                raise TemplateTransitionError("trusted principal is required")
        elif target == TemplateState.RECIPIENT_POLICY_SELECTED:
            _assert_recipient_policy_proof(self.selections)
        elif target == TemplateState.MAIL_BINDING_DECIDED:
            mode = str(self.selections.get("mail_binding_mode") or "").strip()
            if mode not in MAIL_BINDING_MODES:
                raise TemplateTransitionError(
                    "mail_binding_mode must be match-forwarding, dedicated-outbound, or skipped"
                )
            if self.selections.get("inbound_transport") or self.selections.get(
                "outbound_transport"
            ):
                raise TemplateTransitionError(
                    "v1 persists exactly one Identity Transport selector; "
                    "simultaneous inbound/outbound drivers are not allowed"
                )
            if mode == "skipped":
                self.selections["fresh_skip"] = bool(
                    self.selections.get("fresh_skip", True)
                )
                if self.selections.get("retain_existing"):
                    self.selections["fresh_skip"] = False
                if self.selections.get("fresh_skip", True):
                    self.selections["transport"] = None
            else:
                transport = str(self.selections.get("transport") or "").strip()
                account = str(self.selections.get("account_address") or "").strip()
                if not transport or "@" not in account:
                    raise TemplateTransitionError(
                        "match-forwarding and dedicated-outbound require exactly one "
                        "Transport selector and a verified account address"
                    )
        elif target == TemplateState.CONFIGURED:
            if not self.config_written:
                raise TemplateTransitionError("configuration has not been generated")
        elif target == TemplateState.PREFLIGHT_PASSED:
            if self.selections.get("mail_binding_mode") == "skipped" and self.selections.get(
                "fresh_skip", True
            ):
                raise TemplateTransitionError(
                    "fresh skip has no Transport and cannot pass preflight"
                )
            caps = tuple(
                (self.health.reported_capabilities if self.health else ())
                or self.reported_capabilities
            )
            extra = [c for c in caps if c not in KNOWN_CAPABILITIES]
            if extra:
                raise TemplateTransitionError(f"unknown reported capabilities: {extra}")
        elif target == TemplateState.IDENTITY_ACTIVATED:
            actor = str(self.activation_audit.get("actor") or "").strip()
            reason = str(self.activation_audit.get("reason") or "").strip()
            fingerprint = str(self.activation_audit.get("config_fingerprint") or "").strip()
            if not actor or not reason or not fingerprint:
                raise TemplateTransitionError(
                    "identity activation requires actor, reason, and config fingerprint"
                )
        elif target == TemplateState.ACTIVE:
            if not self.final_verification and not restoring:
                raise TemplateTransitionError("final verification has not passed")
            extra = set(self.reported_capabilities) - KNOWN_CAPABILITIES
            if extra:
                raise TemplateTransitionError(
                    "ACTIVE capabilities exceed the known READ/REPLY/SEND set"
                )
            if self.selections.get("mail_binding_mode") == "skipped" and self.selections.get(
                "fresh_skip", True
            ):
                raise TemplateTransitionError("fresh skip cannot reach ACTIVE")
            requested = set(
                self.selections.get("requested_capabilities") or self.reported_capabilities
            )
            extra_req = requested - set(self.reported_capabilities)
            if extra_req:
                raise TemplateTransitionError(
                    "requested capabilities exceed the reported subset"
                )
