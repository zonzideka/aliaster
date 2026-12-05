"""Slice 5b: audited template CREATED→ACTIVE activation.

Template Identities are generated ``CREATED``. Prospective preflight does
not change lifecycle. A trusted onboarding API calls
``IdentityRegistry.transition(CREATED, ACTIVE)`` with actor, reason,
config fingerprint, and a durable Case store. Hand-editing YAML to
``ACTIVE`` is not the activation path. Partial multi-Identity failure
rolls back and enables no tools.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import yaml

from aliaster.cases import CaseStore
from aliaster.identities import IdentityMap, load_identities
from aliaster.lifecycle import (
    OFFLINE_STATES,
    STATE_ACTIVE,
    STATE_CREATED,
    normalize_lifecycle_state,
)
from aliaster.registry import IdentityRegistry, RegisteredIdentity
from aliaster.template.errors import TemplateTransitionError
from aliaster.template.fingerprint import compute_fingerprint

EVENT_LIFECYCLE_TRANSITION = "lifecycle_transition"
EVENT_ACTIVATION_REBOUND = "activation_rebound"
CASES_FILENAME = "cases.db"
CONFIG_FP_KEY = "config_fingerprint="
VAULT_FP_KEY = "vault_fingerprint="


def cases_path_for_workspace(workspace: Path) -> Path:
    """Template Case store lives next to generated config (MCP ``ALIASTER_CASES``)."""
    return workspace / CASES_FILENAME


def vault_fingerprint(vault_revisions: Mapping[str, str] | None) -> str:
    """Non-secret digest of named vault revisions (never secret values)."""
    return compute_fingerprint({"vault_revisions": dict(vault_revisions or {})})


def format_activation_reason(
    reason: str,
    *,
    config_fingerprint: str,
    vault_fingerprint_value: str,
) -> str:
    """Durable transition reason: operator text plus fingerprints, no secrets."""
    text = (reason or "").strip() or "template-onboarding CREATED→ACTIVE"
    cfg = (config_fingerprint or "").strip()
    vault = (vault_fingerprint_value or "").strip()
    if not cfg:
        raise TemplateTransitionError(
            "identity activation requires a config fingerprint"
        )
    parts = [text]
    if CONFIG_FP_KEY not in text:
        parts.append(f"{CONFIG_FP_KEY}{cfg}")
    if vault and VAULT_FP_KEY not in text:
        parts.append(f"{VAULT_FP_KEY}{vault}")
    return "; ".join(parts)


def fingerprints_in_reason(reason: str | None) -> tuple[str, str]:
    """Extract config/vault fingerprints from a durable audit reason."""
    config = ""
    vault = ""
    for part in str(reason or "").split(";"):
        token = part.strip()
        if token.startswith(CONFIG_FP_KEY):
            config = token[len(CONFIG_FP_KEY) :].strip()
        elif token.startswith(VAULT_FP_KEY):
            vault = token[len(VAULT_FP_KEY) :].strip()
    return config, vault


def yaml_identity_states(path: Path) -> dict[str, str | None]:
    """Raw YAML lifecycle tokens. ``None`` means omitted (legacy ACTIVE default)."""
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise TemplateTransitionError("cannot read identities.yaml for provenance") from exc
    if not isinstance(loaded, dict):
        return {}
    raw = loaded.get("identities") or {}
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str | None] = {}
    for name, body in raw.items():
        key = str(name).strip()
        if not key:
            continue
        if not isinstance(body, dict) or "state" not in body:
            out[key] = None
            continue
        token = body.get("state")
        if token is None or str(token).strip() == "":
            out[key] = None
        else:
            out[key] = normalize_lifecycle_state(str(token))
    return out


def assert_template_yaml_created(path: Path) -> dict[str, str | None]:
    """Template YAML must keep explicit ``CREATED``. Hand-edited ACTIVE fails.

    Omitted state would inherit the legacy loader ACTIVE default and is
    rejected on the first-party template path.
    """
    if not path.is_file():
        raise TemplateTransitionError("identities.yaml is required for activation")
    states = yaml_identity_states(path)
    if not states:
        raise TemplateTransitionError("template activation requires at least one Identity")
    for name, state in states.items():
        if state is None:
            raise TemplateTransitionError(
                "template Identities must write explicit state: CREATED; "
                "omission would inherit the legacy YAML ACTIVE default"
            )
        if state == STATE_ACTIVE:
            raise TemplateTransitionError(
                "hand-editing YAML to ACTIVE is not the template activation path"
            )
        if state != STATE_CREATED:
            raise TemplateTransitionError(
                f"template Identity {name!r} must remain CREATED in YAML "
                f"until an audited Registry transition (found {state})"
            )
    return states


def _has_any_created_to_active(
    store: CaseStore,
    identity_id: str,
    *,
    actor: str,
) -> bool:
    """True when this Identity already has an audited CREATED→ACTIVE event."""
    principal = (actor or "").strip()
    for event in store.list_identity_events(identity_id):
        if event.event_type != EVENT_LIFECYCLE_TRANSITION:
            continue
        if event.from_state != STATE_CREATED or event.to_state != STATE_ACTIVE:
            continue
        if principal and (event.agent or "").strip() != principal:
            continue
        return True
    return False


def has_audited_created_to_active(
    store: CaseStore,
    identity_id: str,
    *,
    actor: str = "",
) -> bool:
    """True when this Identity already has an audited CREATED→ACTIVE event."""
    return _has_any_created_to_active(store, identity_id, actor=actor)


def _activation_event_matches(
    event: Any,
    *,
    actor: str,
    config_fingerprint: str,
    vault_fingerprint_value: str,
) -> bool:
    """True for a current-fingerprint activation proof.

    Accepts the historical CREATED→ACTIVE ``lifecycle_transition`` and the
    honest ``activation_rebound`` (ACTIVE→ACTIVE) written on fingerprint rebind.
    """
    principal = (actor or "").strip()
    if principal and (getattr(event, "agent", None) or "").strip() != principal:
        return False
    kind = getattr(event, "event_type", None)
    to_state = normalize_lifecycle_state(getattr(event, "to_state", None))
    from_state = normalize_lifecycle_state(getattr(event, "from_state", None))
    if kind == EVENT_LIFECYCLE_TRANSITION:
        if from_state != STATE_CREATED or to_state != STATE_ACTIVE:
            return False
    elif kind == EVENT_ACTIVATION_REBOUND:
        if to_state != STATE_ACTIVE or from_state != STATE_ACTIVE:
            return False
    else:
        return False
    cfg, vault = fingerprints_in_reason(getattr(event, "reason", None))
    if cfg != config_fingerprint:
        return False
    if vault_fingerprint_value and vault != vault_fingerprint_value:
        return False
    return True


def _restore_hides_prior_activation(events: list[Any]) -> int:
    """Index of the latest offline→ACTIVE lifecycle return, or -1.

    ``restore-identity`` commits that edge. It is not a template activation
    proof. CREATED→ACTIVE and ``activation_rebound`` events at or before this
    index no longer satisfy final verification.
    """
    hidden = -1
    for index, event in enumerate(events):
        if getattr(event, "event_type", None) != EVENT_LIFECYCLE_TRANSITION:
            continue
        to_state = normalize_lifecycle_state(getattr(event, "to_state", None))
        from_state = normalize_lifecycle_state(getattr(event, "from_state", None))
        if to_state == STATE_ACTIVE and from_state in OFFLINE_STATES:
            hidden = index
    return hidden


def _has_matching_activation_event(
    store: CaseStore,
    identity_id: str,
    *,
    actor: str,
    config_fingerprint: str,
    vault_fingerprint_value: str,
) -> bool:
    events = store.list_identity_events(identity_id)
    hidden = _restore_hides_prior_activation(events)
    for event in events[hidden + 1 :]:
        if _activation_event_matches(
            event,
            actor=actor,
            config_fingerprint=config_fingerprint,
            vault_fingerprint_value=vault_fingerprint_value,
        ):
            return True
    return False


def _offline_is_audited(store: CaseStore, record: RegisteredIdentity) -> bool:
    """Latest event must be a lifecycle_transition into the current state.

    The audit actor does not have to match the activation actor, and
    ``from_state`` is not checked. ``list_identity_events`` is oldest-first.
    """
    events = store.list_identity_events(record.identity_id)
    if not events:
        return False
    latest = events[-1]
    if latest.event_type != EVENT_LIFECYCLE_TRANSITION:
        return False
    return normalize_lifecycle_state(latest.to_state) == normalize_lifecycle_state(
        record.state
    )


def _require_created_or_matching_active(
    record: RegisteredIdentity,
    yaml_state: str | None,
    store: CaseStore,
    *,
    actor: str,
    config_fingerprint: str,
    vault_fingerprint_value: str,
) -> str:
    """Return ``transition``, ``already_active``, ``rebind_fingerprint``, or ``skip``."""
    del yaml_state
    if record.state in OFFLINE_STATES:
        return "skip"
    if record.state == STATE_CREATED:
        return "transition"
    if record.state == STATE_ACTIVE:
        if _has_matching_activation_event(
            store,
            record.identity_id,
            actor=actor,
            config_fingerprint=config_fingerprint,
            vault_fingerprint_value=vault_fingerprint_value,
        ):
            return "already_active"
        if _has_any_created_to_active(store, record.identity_id, actor=actor):
            return "rebind_fingerprint"
        raise TemplateTransitionError(
            "ACTIVE overlay without audited CREATED→ACTIVE is not template activation"
        )
    raise TemplateTransitionError(
        f"identity {record.name!r} is {record.state}; template activation "
        "only transitions CREATED→ACTIVE"
    )


@dataclass(frozen=True)
class ActivationResult:
    """Outcome of template Registry activation. Never includes secrets or vendor IDs."""

    identities: tuple[str, ...]
    transitioned: tuple[str, ...]
    already_active: tuple[str, ...]
    actor: str
    reason: str
    config_fingerprint: str
    vault_fingerprint: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "identities": list(self.identities),
            "transitioned": list(self.transitioned),
            "already_active": list(self.already_active),
            "actor": self.actor,
            "reason": self.reason,
            "config_fingerprint": self.config_fingerprint,
            "vault_fingerprint": self.vault_fingerprint,
        }


def activate_created_identities(
    *,
    mapping: IdentityMap,
    store: CaseStore,
    actor: str,
    reason: str,
    config_fingerprint: str,
    vault_fingerprint_value: str,
    yaml_path: Path,
) -> ActivationResult:
    """Transactional CREATED→ACTIVE via Registry. Partial failure enables nothing.

    YAML provenance is checked first. Every attempted transition is audited.
    SQLite writes share one Case-store transaction so a mid-batch failure
    rolls back; in-memory Registry state is restored from a checkpoint.
    """
    principal = (actor or "").strip()
    if not principal:
        raise TemplateTransitionError(
            "identity activation requires an actor (trusted principal / template host)"
        )
    why = format_activation_reason(
        reason,
        config_fingerprint=config_fingerprint,
        vault_fingerprint_value=vault_fingerprint_value,
    )
    yaml_states = assert_template_yaml_created(yaml_path)
    mapping.ensure_overlay(store)
    records = list(mapping.registry.records())
    if not records:
        raise TemplateTransitionError("template activation requires at least one Identity")
    missing = [name for name in yaml_states if name not in {item.name for item in records}]
    if missing:
        raise TemplateTransitionError("YAML Identities and Registry records diverged")

    plans: list[tuple[RegisteredIdentity, str]] = []
    for record in records:
        action = _require_created_or_matching_active(
            record,
            yaml_states.get(record.name),
            store,
            actor=principal,
            config_fingerprint=config_fingerprint,
            vault_fingerprint_value=vault_fingerprint_value,
        )
        plans.append((record, action))

    checkpoint = mapping.registry.checkpoint()
    transitioned: list[str] = []
    already: list[str] = []
    try:
        with store.transaction():
            active_planned = 0
            for record, action in plans:
                if action == "skip":
                    if not _offline_is_audited(store, record):
                        raise TemplateTransitionError(
                            "offline Identity has no lifecycle audit"
                        )
                    continue
                active_planned += 1
                if action == "already_active":
                    already.append(record.name)
                    continue
                if action == "rebind_fingerprint":
                    store.record_identity_event(
                        record.identity_id,
                        event_type=EVENT_ACTIVATION_REBOUND,
                        agent=principal,
                        from_state=STATE_ACTIVE,
                        to_state=STATE_ACTIVE,
                        reason=why,
                        affected_bindings=record.audit_bindings(),
                    )
                    already.append(record.name)
                    continue
                mapping.registry.transition(
                    record.identity_id,
                    STATE_ACTIVE,
                    agent=principal,
                    reason=why,
                    store=store,
                )
                transitioned.append(record.name)
            if active_planned == 0:
                raise TemplateTransitionError(
                    "final verification found no ACTIVE Identity"
                )
    except TemplateTransitionError:
        mapping.registry.restore_checkpoint(checkpoint)
        raise
    except Exception as exc:
        mapping.registry.restore_checkpoint(checkpoint)
        raise TemplateTransitionError(
            "CREATED→ACTIVE transition failed; no Identity was activated"
        ) from exc

    mapping.ensure_overlay(store)
    active_names: list[str] = []
    for record in mapping.registry.records():
        if record.state in OFFLINE_STATES:
            if not _offline_is_audited(store, record):
                mapping.registry.restore_checkpoint(checkpoint)
                raise TemplateTransitionError(
                    "offline Identity has no lifecycle audit"
                )
            continue
        if record.state != STATE_ACTIVE:
            mapping.registry.restore_checkpoint(checkpoint)
            raise TemplateTransitionError(
                "CREATED→ACTIVE did not persist ACTIVE for every Identity"
            )
        active_names.append(record.name)
    if not active_names:
        mapping.registry.restore_checkpoint(checkpoint)
        raise TemplateTransitionError("final verification found no ACTIVE Identity")

    return ActivationResult(
        identities=tuple(item.name for item in records),
        transitioned=tuple(transitioned),
        already_active=tuple(already),
        actor=principal,
        reason=why,
        config_fingerprint=config_fingerprint,
        vault_fingerprint=vault_fingerprint_value,
    )


def verify_persisted_active(
    *,
    yaml_path: Path,
    store: CaseStore,
    actor: str,
    config_fingerprint: str,
    vault_fingerprint_value: str,
    mapping: IdentityMap | None = None,
    activation_config_fingerprint: str | None = None,
) -> tuple[str, ...]:
    """Read YAML CREATED + overlay ACTIVE + matching audit before MCP starts.

    Two audited proofs are accepted, in order:

    1. A CREATED→ACTIVE event whose reason carries the *current*
       ``config_fingerprint`` (a full ``activate-identity``). This is the
       reference after add-identity, credential rotation, or pin upgrade.
    2. Otherwise the original ``activation_config_fingerprint`` CREATED→ACTIVE
       plus a matching ``policy_revalidation`` (policy-only ``edit-policy``).

    A stale original fingerprint without either current activation events or
    a matching revalidation still fails closed.

    An audited offline identity (COMPROMISED, DISABLED, ROTATED, RETIRED)
    is skipped. CREATED still closes the gate. At least one ACTIVE identity
    is required. An offline identity whose latest event is not a
    lifecycle_transition into that state closes the gate.

    An offline→ACTIVE lifecycle return (``restore-identity``) invalidates
    earlier activation proofs. Final verification stays closed until a later
    ``activate-identity`` writes a matching ``activation_rebound`` or
    CREATED→ACTIVE event.
    """
    assert_template_yaml_created(yaml_path)
    loaded = mapping if mapping is not None else load_identities(yaml_path)
    loaded.ensure_overlay(store)
    names: list[str] = []
    original = (activation_config_fingerprint or "").strip()
    for record in loaded.registry.records():
        if record.state in OFFLINE_STATES:
            if not _offline_is_audited(store, record):
                raise TemplateTransitionError(
                    "offline Identity has no lifecycle audit"
                )
            continue
        if record.state != STATE_ACTIVE:
            raise TemplateTransitionError(
                "final verification requires persisted ACTIVE overlay; "
                "CREATED Identities are not Agent-usable"
            )
        if _has_matching_activation_event(
            store,
            record.identity_id,
            actor=actor,
            config_fingerprint=config_fingerprint,
            vault_fingerprint_value=vault_fingerprint_value,
        ):
            names.append(record.name)
            continue
        if not original or original == config_fingerprint:
            raise TemplateTransitionError(
                "final verification requires an audited CREATED→ACTIVE "
                "event with the current config fingerprint"
            )
        if not _has_matching_activation_event(
            store,
            record.identity_id,
            actor=actor,
            config_fingerprint=original,
            vault_fingerprint_value=vault_fingerprint_value,
        ):
            raise TemplateTransitionError(
                "final verification requires an audited CREATED→ACTIVE "
                "event with the current config fingerprint"
            )
        matching = any(
            event.event_type == "policy_revalidation"
            and event.from_state == STATE_ACTIVE
            and event.to_state == STATE_ACTIVE
            and event.agent == actor
            and fingerprints_in_reason(event.reason) == (
                config_fingerprint, vault_fingerprint_value
            )
            and f"activation_config_fingerprint={original}"
            in [part.strip() for part in str(event.reason or "").split(";")]
            for event in store.list_identity_events(record.identity_id)
        )
        if not matching:
            raise TemplateTransitionError("policy update requires a matching revalidation audit")
        names.append(record.name)
    if not names:
        raise TemplateTransitionError("final verification found no ACTIVE Identity")
    return tuple(names)
