"""Onboarding manifest: single source of truth for init + GrokBot dialog."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from aliaster.onboarding import (
    MANIFEST_VERSION,
    TARGET_ENV,
    TARGET_YAML,
    build_manifest,
    manifest_dict,
    manifest_json,
)
from aliaster.slctl.cli import app

_runner = CliRunner()

_ENV_EXAMPLE = Path(__file__).resolve().parents[1] / ".env.example"

EXPECTED_COMPONENTS = {
    "core",
    "policy",
    "alias.simplelogin",
    "alias.addy",
    "alias.cloudflare",
    "transport.gmail",
    "transport.graph",
    "transport.imap_smtp",
    "transport.himalaya",
    "mcp",
}


def test_manifest_has_expected_components() -> None:
    manifest = build_manifest()
    assert manifest.version == MANIFEST_VERSION
    assert set(manifest.component_ids()) == EXPECTED_COMPONENTS
    assert all(c.label for c in manifest.components)
    core = next(c for c in manifest.components if c.id == "core")
    assert core.required is True


def test_secret_fields_never_target_yaml() -> None:
    # Secrets only enter at the runtime injection boundary (env / vault),
    # never identities.yaml.
    for component in build_manifest().components:
        for fld in component.fields:
            if fld.secret:
                assert fld.target == TARGET_ENV, f"{component.id}.{fld.key}"


def test_yaml_fields_are_only_policy() -> None:
    for component in build_manifest().components:
        for fld in component.fields:
            if fld.target == TARGET_YAML:
                assert component.id == "policy", f"{component.id}.{fld.key}"


def test_every_env_field_is_documented_in_env_example() -> None:
    text = _ENV_EXAMPLE.read_text(encoding="utf-8")
    missing = sorted(
        {fld.key for fld in build_manifest().env_fields() if fld.key not in text}
    )
    assert missing == [], f".env.example is missing manifest env vars: {missing}"


def test_reverse_alias_rule_requires_simplelogin() -> None:
    rule = next(
        r for r in build_manifest().rules if r.id == "reverse-alias-needs-simplelogin"
    )
    assert set(rule.if_mode_in) == {"new-thread", "allow"}
    assert rule.requires == ("alias.simplelogin",)


def test_manifest_is_json_serializable_and_round_trips() -> None:
    payload = manifest_dict()
    dumped = manifest_json()
    assert json.loads(dumped) == payload
    # Shape a UI relies on.
    assert payload["version"] == MANIFEST_VERSION
    assert isinstance(payload["components"], list)
    simplelogin = next(c for c in payload["components"] if c["id"] == "alias.simplelogin")
    key_field = next(f for f in simplelogin["fields"] if f["key"] == "SIMPLELOGIN_API_KEY")
    assert key_field["secret"] is True
    assert key_field["required"] is True


def test_manifest_includes_ordered_onboarding_phases() -> None:
    manifest = build_manifest()
    phases = manifest.phases
    assert phases
    assert [p.order for p in phases] == list(range(1, len(phases) + 1))
    assert [p.id for p in phases[:2]] == ["confirm", "deploy"]
    assert phases[0].collects_secret is False
    assert phases[1].collects_secret is False
    assert phases[0].target_state == "CONFIRMED"
    assert phases[1].target_state == "DEPLOYED"
    by_id = {p.id: p for p in phases}
    assert by_id["choose_provider_binding"].target_state == "PROVIDER_BINDING_SELECTED"
    assert by_id["choose_principal"].target_state == "PRINCIPAL_SELECTED"
    assert by_id["choose_recipient_policy"].target_state == "RECIPIENT_POLICY_SELECTED"
    targets = [p.target_state for p in phases]
    assert len(targets) == len(set(targets)), targets
    payload = manifest_dict()
    assert payload["phases"][0]["id"] == "confirm"
    secret_ids = {p.id for p in phases if p.collects_secret}
    assert "collect_provider_secret" in secret_ids
    assert "choose_mail_binding" in secret_ids
    mail = by_id["choose_mail_binding"]
    assert mail.component_ids == (
        "transport.gmail",
        "transport.graph",
        "transport.imap_smtp",
        "transport.himalaya",
    )
    assert mail.unsupported_component_ids == ()
    mail_payload = next(p for p in payload["phases"] if p["id"] == "choose_mail_binding")
    assert "transport.gmail" in mail_payload["component_ids"]
    assert "transport.graph" in mail_payload["component_ids"]
    graph = next(c for c in build_manifest().components if c.id == "transport.graph")
    assert graph.modes == ("read-only", "reply-only", "new-thread", "allow")
    imap = next(c for c in build_manifest().components if c.id == "transport.imap_smtp")
    assert imap.modes == ("read-only", "new-thread")
    assert "unsupported_component_ids" not in mail_payload


# --- CLI ------------------------------------------------------------------


def test_cli_init_print_manifest_json() -> None:
    result = _runner.invoke(app, ["init", "--print-manifest", "--json"])
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["version"] == MANIFEST_VERSION
    assert {c["id"] for c in payload["components"]} == EXPECTED_COMPONENTS


def test_cli_init_print_manifest_human() -> None:
    result = _runner.invoke(app, ["init", "--print-manifest"])
    assert result.exit_code == 0, result.stdout
    assert "alias.simplelogin" in result.stdout
    assert "secret/encrypted" in result.stdout
    assert "Ordered phases:" in result.stdout
    assert "confirm -> CONFIRMED" in result.stdout


def test_cli_init_bare_launches_interactive() -> None:
    # No flags → interactive picker; with no input it aborts, but the first
    # prompt proves the interactive flow started.
    result = _runner.invoke(app, ["init"], input="")
    assert "AliasProvider" in result.stdout
