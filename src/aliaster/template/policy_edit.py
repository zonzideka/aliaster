"""Local, transactional policy revalidation using unchanged mailbox proof."""

from __future__ import annotations

import copy
import json
import os
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping

import yaml

from aliaster.doctor import PROFILE_GROKBOT, _current_binding_fingerprint, run_doctor
from aliaster.identities import load_identities
from aliaster.onboarding import generate_config
from aliaster.template.activation import verify_persisted_active, vault_fingerprint
from aliaster.template.errors import TemplateTransitionError
from aliaster.template.fingerprint import HealthRecord, sanitize_health_report
from aliaster.template.mail_binding import TransportProbeResult
from aliaster.template.secrets import answers_payload, write_answers_file
from aliaster.template.states import TemplateState

if TYPE_CHECKING:
    from aliaster.template.orchestrator import TemplateOrchestrator, TemplateSnapshot


def _replace(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _verify_activation(orch: TemplateOrchestrator, store: Any) -> None:
    audit = orch.machine.activation_audit
    verify_persisted_active(
        yaml_path=orch.workspace / "identities.yaml",
        store=store,
        actor=audit.get("actor", ""),
        config_fingerprint=audit.get("config_fingerprint", ""),
        vault_fingerprint_value=vault_fingerprint(orch.machine.vault_bindings),
        activation_config_fingerprint=audit.get("activation_config_fingerprint"),
    )


def install_policy_edit(
    orch: TemplateOrchestrator,
    updates: Mapping[str, Any],
    *,
    environ: Mapping[str, str] | None = None,
) -> TemplateSnapshot:
    """Stage first; gate before installation; roll back files and audit together.

    The pending marker makes partial file replacement unusable, including
    after process death. An interrupted transaction requires operator recovery;
    a new edit must never silently clear someone else's marker.
    """
    from aliaster.template.runtime_gate import credential_fingerprint_matches

    machine = orch.machine
    gated = machine.state in {
        TemplateState.PREFLIGHT_PASSED,
        TemplateState.IDENTITY_ACTIVATED,
        TemplateState.ACTIVE,
    }
    activated = machine.state in {TemplateState.IDENTITY_ACTIVATED, TemplateState.ACTIVE}
    if gated and not orch._health_valid_for_enablement():
        raise TemplateTransitionError("policy-only re-gate requires current health proof; full gate required")
    source = orch._credential_environ(environ, merge_process=environ is None)
    if gated and not credential_fingerprint_matches(
        str(machine.selections.get("credential_proof_fingerprint") or ""),
        machine.vault_bindings,
        source,
        dotenv_path=orch.workspace / ".env",
        workspace=orch.workspace,
    ):
        raise TemplateTransitionError("credentials changed; policy-only re-gate requires the full gate")
    old = copy.deepcopy(machine)
    if json.loads(machine.state_path.read_text(encoding="utf-8")) != old.to_dict():
        raise TemplateTransitionError("template state changed; reload before editing policy")
    selections = copy.deepcopy(machine.selections)
    selections.update(updates)
    principal = str(selections.get("principal") or "")
    # A principal change is an explicit part of this policy transaction.
    source["ALIASTER_AGENT"] = principal
    payload = answers_payload(
        provider=selections.get("provider"),
        vault_bindings=machine.vault_bindings,
        secrets=orch._redaction_secrets,
        selections=selections,
    )
    generated = generate_config(payload)
    live_yaml = orch.workspace / "identities.yaml"
    document = yaml.safe_load(live_yaml.read_text(encoding="utf-8"))
    name = str(selections.get("identity_name") or "")
    identities = document.get("identities")
    if not isinstance(identities, dict) or name not in identities:
        raise TemplateTransitionError("selected Identity is absent; full gate required")
    from aliaster.template.selection import effective_identity_send_mode

    # Preserve every binding and user extension; only the policy is replaced.
    # Each Identity keeps its effective send_mode (per-identity override if
    # present, otherwise the workspace mode). Never stamp the global mode onto
    # every row — that silently widens a more-restrictive override.
    document["policy"] = generated.identities["policy"]
    for ident_name, body in identities.items():
        if not isinstance(body, dict):
            continue
        ident_mode = effective_identity_send_mode(ident_name, selections)
        if ident_mode:
            body["send_mode"] = ident_mode
    env_path = orch.workspace / ".env"
    env_lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.is_file() else []
    env_lines = [line for line in env_lines if line.partition("=")[0].strip() != "ALIASTER_AGENT"]
    env_text = "\n".join([*env_lines, f"ALIASTER_AGENT={principal}"]) + "\n"
    audit = copy.deepcopy(selections.get("policy_audit") or [])
    from aliaster.policy import parse_policy_config

    audit.append(parse_policy_config(document["policy"]).agent_safe_audit(
        outcome="policy_updated", principal=principal
    ))
    selections["policy_audit"] = audit
    marker = orch.workspace / ".aliaster" / "policy-edit.pending"
    paths = [live_yaml, env_path, orch._answers_path(), machine.state_path, orch._registration_path()]
    previous = {path: path.read_bytes() if path.exists() else None for path in paths}
    store = orch._cases_store()
    owns_marker = False
    mutated = False
    try:
        if activated:
            _verify_activation(orch, store)
        with tempfile.TemporaryDirectory(prefix="policy-candidate-", dir=marker.parent) as tmp:
            candidate = Path(tmp)
            candidate_yaml = candidate / "identities.yaml"
            candidate_yaml.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
            (candidate / ".env").write_text(env_text, encoding="utf-8")
            write_answers_file(candidate / "answers.json", payload)
            (candidate / ".aliaster").mkdir()
            (candidate / ".aliaster" / "state.json").write_bytes(previous[machine.state_path] or b"{}")
            discovery = orch._discovery_path()
            if discovery.is_file():
                (candidate / ".aliaster" / "discovery.json").write_bytes(discovery.read_bytes())
            selections["binding_proof_fingerprint"] = _current_binding_fingerprint(
                candidate, selections=selections, vault_revisions=machine.vault_bindings,
                pin_ref=machine.pin.ref if machine.pin else None,
            )

            try:
                with marker.open("x", encoding="utf-8") as stream:
                    stream.write("policy revalidation in progress\n")
                owns_marker = True
            except FileExistsError:
                raise TemplateTransitionError("a policy transaction is pending; recover it before retrying") from None
            for path, data in previous.items():
                current = path.read_bytes() if path.exists() else None
                if current != data:
                    raise TemplateTransitionError("template changed while staging policy; reload before retrying")
            # Do not change live config until the strict candidate gate succeeds.
            mutated = True
            machine.health = replace(old.health, valid=False, invalid_reason="policy_revalidation_pending") if old.health else None
            machine.persist()
            orch._write_registration()

            report = None
            if gated:
                # Old health and full credential/binding fingerprints were checked
                # above. Reuse that evidence, never manufacture a fresh live probe.
                def retained_proof(driver: str, _env: Mapping[str, str], expected: str | None) -> TransportProbeResult:
                    address = str(old.selections.get("account_address") or "")
                    if (
                        driver != old.selections.get("transport_driver")
                        or not address
                        or address.casefold() != str(expected or "").casefold()
                    ):
                        raise TemplateTransitionError("candidate no longer matches retained mailbox proof")
                    return TransportProbeResult(
                        driver=driver, grokbot_bindable=True, credential_present=True,
                        account_address=address,
                        capabilities=tuple(old.selections.get("proved_capabilities") or ()),
                    )

                report = run_doctor(
                    config_path=candidate_yaml, dotenv_path=candidate / ".env",
                    profile=PROFILE_GROKBOT, target_state="ACTIVE", probe=retained_proof,
                    workspace=candidate, selections=selections,
                    vault_revisions=machine.vault_bindings,
                    pin_ref=machine.pin.ref if machine.pin else None, environ=source,
                )
                if not report.ok or any(c.blocking or c.status == "error" for c in report.checks):
                    raise TemplateTransitionError("policy candidate failed strict doctor; previous policy restored")

            with store.transaction():
                if activated:
                    _verify_activation(orch, store)
                for name_in_workspace in ("identities.yaml", ".env", "answers.json"):
                    _replace(orch.workspace / name_in_workspace, (candidate / name_in_workspace).read_bytes())
                machine.selections = selections
                if report is not None:
                    machine.reported_capabilities = tuple(report.effective_capabilities)
                    orch._clip_requested_capabilities(machine.reported_capabilities)
                    machine.health = HealthRecord(
                        credential_fingerprint=old.health.credential_fingerprint,
                        transport_credential_fingerprint=(
                            old.health.transport_credential_fingerprint
                        ),
                        fingerprint=orch.current_fingerprint(), ok=True, valid=True,
                        report=sanitize_health_report(report.to_dict()),
                        reported_capabilities=machine.reported_capabilities,
                    )
                else:
                    machine.state = TemplateState.CONFIGURED
                if activated:
                    original_fp = old.activation_audit.get(
                        "activation_config_fingerprint", old.activation_audit["config_fingerprint"]
                    )
                    current_fp = orch.current_fingerprint()
                    machine.activation_audit["activation_config_fingerprint"] = original_fp
                    machine.activation_audit["config_fingerprint"] = current_fp
                    reason = (
                        f"policy-only revalidation; config_fingerprint={current_fp}; "
                        f"vault_fingerprint={vault_fingerprint(machine.vault_bindings)}; "
                        f"activation_config_fingerprint={original_fp}"
                    )
                    mapping = load_identities(live_yaml)
                    mapping.ensure_overlay(store)
                    for record in mapping.registry.records():
                        store.record_identity_event(
                            record.identity_id, event_type="policy_revalidation",
                            agent=old.activation_audit["actor"], from_state="ACTIVE", to_state="ACTIVE",
                            reason=reason,
                        )
                machine.final_verification = old.final_verification
                machine.persist()
                orch._write_registration()
        marker.unlink()
        owns_marker = False
    except Exception:
        if owns_marker:
            # Keep the marker if restoration itself fails; MCP remains disabled.
            if mutated:
                for path, data in previous.items():
                    if data is None:
                        path.unlink(missing_ok=True)
                    else:
                        _replace(path, data)
                orch.machine = old
            marker.unlink()
        raise
    finally:
        store.close()
    orch._log("policy candidate passed and was installed")
    return orch.snapshot()
