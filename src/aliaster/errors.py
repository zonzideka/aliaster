"""Errors for template onboarding and the core modules that share them.

Messages must never include secrets, reverse aliases, vendor IDs, or
raw provider payloads. :mod:`aliaster.template.errors` re-exports these
classes so existing imports keep working without loading the template
package from discovery or doctor.
"""

from __future__ import annotations


class TemplateError(Exception):
    """Template onboarding failure. Fail closed; do not skip ahead."""

    code = "template_error"


class TemplateNotConfirmedError(TemplateError):
    """Checkout/install/config/MCP are forbidden before confirmation."""

    code = "template_not_confirmed"


class TemplateTransitionError(TemplateError):
    """Illegal or incomplete state transition. Previous state is kept."""

    code = "template_transition_error"


class TemplateDeployError(TemplateError):
    """Pinned checkout, venv, or install failed. State stays pre-DEPLOYED."""

    code = "template_deploy_error"


class TemplatePinError(TemplateError):
    """Unpinned or forbidden ref (for example ``main``)."""

    code = "template_pin_error"


class TemplateCapabilityError(TemplateError):
    """Enabled MCP behavior would exceed the reported capability subset."""

    code = "template_capability_error"


class TemplateSecretError(TemplateError):
    """Missing, empty, or illegally passed provider secret. No provider API."""

    code = "template_secret_error"


class TemplateDiscoveryError(TemplateError):
    """Provider discovery failed closed. No incomplete authoritative list."""

    code = "template_discovery_error"
