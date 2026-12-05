"""Grok Bot template orchestrator contract (Slices 1–6).

The existing :mod:`aliaster.onboarding` module remains the field manifest
(secrets → env). This package is the resumable host orchestrator that
consumes that manifest: confirmation-triggered deploy, provider-first
encrypted secret handoff, discovery, binding/principal/recipient-policy
selection, single-Transport mail binding, CONFIGURED generation, strict
Grok Bot doctor preflight, audited CREATED→ACTIVE activation, disabled
MCP until final verification, ordered phases, config-fingerprint
invalidation, and the Slice 6 host schema / answers examples.

Public names are loaded on first access so importing a submodule does
not import :mod:`aliaster.template.orchestrator`.
"""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "FULL_SEND_COMPONENTS": ("aliaster.template.definition", "FULL_SEND_COMPONENTS"),
    "FULL_SEND_EXTRAS": ("aliaster.template.definition", "FULL_SEND_EXTRAS"),
    "FROZEN_MCP_TOOLS": ("aliaster.template.states", "FROZEN_MCP_TOOLS"),
    "HealthRecord": ("aliaster.template.fingerprint", "HealthRecord"),
    "McpRegistration": ("aliaster.template.connector", "McpRegistration"),
    "PinSpec": ("aliaster.template.definition", "PinSpec"),
    "TEMPLATE_ID": ("aliaster.template.definition", "TEMPLATE_ID"),
    "TEMPLATE_NAME": ("aliaster.template.definition", "TEMPLATE_NAME"),
    "TEMPLATE_VERSION": ("aliaster.template.definition", "TEMPLATE_VERSION"),
    "TRANSITION_ORDER": ("aliaster.template.states", "TRANSITION_ORDER"),
    "TemplateCapabilityError": ("aliaster.template.errors", "TemplateCapabilityError"),
    "TemplateDeployError": ("aliaster.template.errors", "TemplateDeployError"),
    "TemplateDiscoveryError": ("aliaster.template.errors", "TemplateDiscoveryError"),
    "TemplateError": ("aliaster.template.errors", "TemplateError"),
    "TemplateNotConfirmedError": (
        "aliaster.template.errors",
        "TemplateNotConfirmedError",
    ),
    "TemplateOrchestrator": ("aliaster.template.orchestrator", "TemplateOrchestrator"),
    "TemplatePinError": ("aliaster.template.errors", "TemplatePinError"),
    "TemplateSecretError": ("aliaster.template.errors", "TemplateSecretError"),
    "TemplateSnapshot": ("aliaster.template.orchestrator", "TemplateSnapshot"),
    "TemplateState": ("aliaster.template.states", "TemplateState"),
    "TemplateTransitionError": ("aliaster.template.errors", "TemplateTransitionError"),
    "compute_fingerprint": ("aliaster.template.fingerprint", "compute_fingerprint"),
    "template_definition": ("aliaster.template.definition", "template_definition"),
    "tools_for_capabilities": ("aliaster.template.states", "tools_for_capabilities"),
    "validate_pin": ("aliaster.template.definition", "validate_pin"),
    "venv_mcp_command": ("aliaster.template.connector", "venv_mcp_command"),
}

__all__ = [
    "FULL_SEND_COMPONENTS",
    "FULL_SEND_EXTRAS",
    "FROZEN_MCP_TOOLS",
    "HealthRecord",
    "McpRegistration",
    "PinSpec",
    "TEMPLATE_ID",
    "TEMPLATE_NAME",
    "TEMPLATE_VERSION",
    "TRANSITION_ORDER",
    "TemplateCapabilityError",
    "TemplateDeployError",
    "TemplateDiscoveryError",
    "TemplateError",
    "TemplateNotConfirmedError",
    "TemplateOrchestrator",
    "TemplatePinError",
    "TemplateSecretError",
    "TemplateSnapshot",
    "TemplateState",
    "TemplateTransitionError",
    "compute_fingerprint",
    "template_definition",
    "tools_for_capabilities",
    "validate_pin",
    "venv_mcp_command",
]


def __getattr__(name: str) -> Any:
    spec = _LAZY_EXPORTS.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr = spec
    module = importlib.import_module(module_name)
    value = getattr(module, attr)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
