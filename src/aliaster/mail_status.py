"""Safe local configuration summary for skill discovery; never probes a mailbox."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from aliaster.agent import assert_agent_payload
from aliaster.capabilities import claimed_capabilities
from aliaster.cases import CaseStore
from aliaster.identities import load_identities
from aliaster.registry import coerce_send_mode
from aliaster.runtime_config import template_workspace


def _explicit_binding() -> tuple[Path, Path, str]:
    """Resolve the three explicit settings without rejecting a template workspace."""
    config = os.environ.get("ALIASTER_CONFIG", "").strip()
    cases = os.environ.get("ALIASTER_CASES", "").strip()
    principal = os.environ.get("ALIASTER_AGENT", "").strip()
    if not config or not cases or not principal:
        raise ValueError("explicit binding is incomplete")
    config_path, cases_path = Path(config).expanduser(), Path(cases).expanduser()
    if not config_path.is_absolute() or not cases_path.is_absolute():
        raise ValueError("explicit binding paths must be absolute")
    return config_path.resolve(strict=True), cases_path, principal


def local_configuration_status() -> dict[str, Any]:
    result: dict[str, Any] = {
        "local_configuration_ready": False,
        "credentials_verified": False,
        "mailbox_verified": False,
        "issues": [], "identities": [], "grants": [], "capabilities": [],
    }
    issues = result["issues"]
    for name in ("ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"):
        if not os.environ.get(name, "").strip():
            issues.append({"code": "missing_setting", "setting": name})
    if issues:
        return result
    try:
        config, cases, principal = _explicit_binding()
        if template_workspace(config) is not None:
            result["template_managed"] = True
        mapping = load_identities(config, dotenv_path=config.parent / ".env")
    except Exception:
        issues.append({"code": "invalid_configuration"})
        return result
    if not mapping.policy.configured:
        issues.append({"code": "policy_missing"})
    grants = mapping.policy.grants_for(principal)
    if not grants:
        issues.append({"code": "principal_not_granted"})
    result["grants"] = sorted(grants)
    try:
        # Use the same persistent lifecycle overlay as execution, including
        # identities disabled after YAML was written. Only local SQLite is opened.
        with CaseStore(cases) as store:
            mapping.ensure_overlay(store)
            result["identities"] = [
                {"identity": record.name, "state": record.state, "send_mode": coerce_send_mode(record.send_mode)}
                for record in mapping.registry.records()
            ]
            result["capabilities"] = list(claimed_capabilities(mapping, principal))
            if not mapping.registry.usable_records():
                issues.append({"code": "active_identity_required"})
        if not result["capabilities"] and not issues:
            issues.append({"code": "usable_capability_required"})
        assert_agent_payload(result)
    except Exception:
        result["identities"], result["capabilities"] = [], []
        issues.append({"code": "local_state_unavailable"})
    result["local_configuration_ready"] = not issues
    return result
