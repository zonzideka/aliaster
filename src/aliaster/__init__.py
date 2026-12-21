"""Mail Identity Layer.

The package root exports ``__version__``, identity-layer exception types,
and :func:`aliaster.mail_contract.list_mail_tools`. CLI and MCP are the
public product contract. Import other symbols from their submodules.

``prepare_send_transport`` is an internal orchestration primitive in
:mod:`aliaster.outbound`. It is not an Agent tool and is not exported
here. Product ``send_mail`` calls it through ``SlctlSession`` and never
returns a reverse alias on the Agent result. MCP registers only the four
``mail.*`` tools (:mod:`aliaster.mcp`).
"""

from aliaster.exceptions import (
    AliasProviderError,
    AmbiguousProviderResult,
    CaseError,
    CaseNotFoundError,
    CaseNotUsableError,
    CaseStatusError,
    GmailAdapterError,
    IdentityAmbiguousError,
    IdentityConfigError,
    IdentityError,
    IdentityMismatchError,
    IdentityNotFoundError,
    IdentityUnusableError,
    InvalidLifecycleTransitionError,
    InvalidMailRefError,
    InvalidOperationStateError,
    MailRefAmbiguousError,
    MailRefError,
    MailRefNotFoundError,
    MailTransportError,
    OperationNotFoundError,
    ProviderDeleteDeniedError,
    ProvisionDeniedError,
    ReconcileRequiredError,
    RequestIdConflictError,
    RequestInFlightError,
    SendPolicyDenied,
    TemplateGateClosedError,
    UnknownIdentityError,
    UnsupportedAliasCapabilityError,
    UnsupportedTransportCapabilityError,
)
from aliaster.mail_contract import list_mail_tools

try:
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as _package_version

    # Single source of truth: the installed distribution version (pyproject).
    __version__ = _package_version("aliaster")
except PackageNotFoundError:  # pragma: no cover - source checkout without install
    # pyproject.toml is the only release version. This fallback is not one.
    __version__ = "0+unknown"

__all__ = [
    "AliasProviderError",
    "AmbiguousProviderResult",
    "CaseError",
    "CaseNotFoundError",
    "CaseNotUsableError",
    "CaseStatusError",
    "GmailAdapterError",
    "IdentityAmbiguousError",
    "IdentityConfigError",
    "IdentityError",
    "IdentityMismatchError",
    "IdentityNotFoundError",
    "IdentityUnusableError",
    "InvalidLifecycleTransitionError",
    "InvalidMailRefError",
    "InvalidOperationStateError",
    "MailRefAmbiguousError",
    "MailRefError",
    "MailRefNotFoundError",
    "MailTransportError",
    "OperationNotFoundError",
    "ProviderDeleteDeniedError",
    "ProvisionDeniedError",
    "ReconcileRequiredError",
    "RequestIdConflictError",
    "RequestInFlightError",
    "SendPolicyDenied",
    "TemplateGateClosedError",
    "UnknownIdentityError",
    "UnsupportedAliasCapabilityError",
    "UnsupportedTransportCapabilityError",
    "__version__",
    "list_mail_tools",
]
