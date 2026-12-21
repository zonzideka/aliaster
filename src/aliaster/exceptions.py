"""Errors for the identity resolver, INTERNAL prepare-send path, and outbox.

Messages must never include the SimpleLogin API key, a reverse alias,
OAuth material, or a raw provider exception.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from aliaster.slctl.exceptions import ConfigError, SlctlError


class IdentityError(SlctlError):
    """Identity-layer failure (config, unknown name, prepare-send, or outbox)."""

    code = "identity_error"

    def to_agent_dict(self) -> dict[str, Any]:
        return {"error": self.code, "message": str(self)}


class IdentityConfigError(ConfigError, IdentityError):
    """Missing or invalid identities.yaml.

    ``str(self)`` may include a path for operators. Agent callers only
    receive :attr:`agent_message`.
    """

    code = "identity_config_error"
    agent_message = "identity configuration is not usable"

    def to_agent_dict(self) -> dict[str, Any]:
        return {"error": self.code, "message": self.agent_message}


class TemplateGateClosedError(IdentityConfigError):
    """Template workspace gate refused the runtime or a later call.

    This is a distinct type so callers do not inspect exception text.
    ``str(self)`` stays the operator detail. Agents get neither that
    detail nor a path.
    """

    code = "template_gate_closed"
    agent_message = "template workspace gate is closed"

    def __init__(self) -> None:
        super().__init__(
            "template MCP gate is closed; restore valid ACTIVE proofs and final verification"
        )


class UnknownIdentityError(IdentityError):
    """Logical identity or alias is not in the config."""

    code = "unknown_identity"


class IdentityNotFoundError(UnknownIdentityError):
    """Zero Registry matches. Typed ``identity_not_found`` (fail closed).

    ``str(self)`` keeps the operator detail, including known names and
    aliases. :meth:`to_agent_dict` does not list them.
    """

    code = "identity_not_found"

    def to_agent_dict(self) -> dict[str, Any]:
        return {"error": self.code, "message": "identity is not available"}


class IdentityAmbiguousError(IdentityError):
    """More than one viable Registry match. Fail closed; never pick one."""

    code = "identity_ambiguous"

    def __init__(self, needle: str, *, names: tuple[str, ...] = ()) -> None:
        self.needle = needle
        self.names = names
        super().__init__(f"identity {needle!r} is ambiguous")

    def to_agent_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"error": self.code, "message": str(self)}
        if self.names:
            data["identities"] = list(self.names)
        return data


class IdentityUnusableError(IdentityError):
    """Identity exists but is not ACTIVE (or bindings are incomplete)."""

    code = "identity_unusable"

    def __init__(self, name: str, state: str) -> None:
        self.identity = name
        self.state = state
        super().__init__(f"identity {name!r} is not usable (state={state})")

    def to_agent_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": str(self),
            "identity": self.identity,
            "state": self.state,
        }


class UnsupportedAliasCapabilityError(IdentityError):
    """AliasProvider lacks a required capability. Raised before any write."""

    code = "unsupported_alias_capability"

    def __init__(
        self,
        missing: Iterable[object],
        *,
        driver: str | None = None,
    ) -> None:
        self.missing = tuple(sorted(str(item) for item in missing))
        self.driver = driver
        extra = f" ({driver})" if driver else ""
        super().__init__(
            "alias provider"
            + extra
            + " does not support required capabilities: "
            + ", ".join(self.missing)
        )

    def to_agent_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": "alias provider does not support this operation",
        }


class AliasProviderError(IdentityError):
    """Internal AliasProvider failure. Never includes reverse aliases or secrets."""

    code = "alias_provider_error"

    def to_agent_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": "alias provider operation failed",
        }


class UnsupportedTransportCapabilityError(IdentityError):
    """MailTransport lacks a required capability. Raised before any send/read."""

    code = "unsupported_transport_capability"

    def __init__(
        self,
        missing: Iterable[object],
        *,
        driver: str | None = None,
    ) -> None:
        self.missing = tuple(sorted(str(item) for item in missing))
        self.driver = driver
        extra = f" ({driver})" if driver else ""
        super().__init__(
            "mail transport"
            + extra
            + " does not support required capabilities: "
            + ", ".join(self.missing)
        )

    def to_agent_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": "mail transport does not support this operation",
        }


class MailTransportError(IdentityError):
    """Internal MailTransport failure. Never includes vendor payloads or secrets."""

    code = "mail_transport_error"

    def to_agent_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": "mail transport operation failed",
        }


class InvalidLifecycleTransitionError(IdentityError):
    """Illegal Identity lifecycle transition."""

    code = "invalid_lifecycle_transition"

    def __init__(self, current: str, target: str, *, detail: str | None = None) -> None:
        self.current = current
        self.target = target
        self.detail = detail
        if detail:
            message = detail
        else:
            message = f"cannot transition identity {current} → {target}"
        super().__init__(message)


class CaseError(IdentityError):
    """Case store / transaction failure."""

    code = "case_error"


class CaseNotFoundError(CaseError):
    """``case_id`` does not exist."""

    code = "case_not_found"

    def __init__(self, case_id: str) -> None:
        self.case_id = case_id
        super().__init__(f"case not found: {case_id}")


class CaseNotUsableError(CaseError):
    """Case exists but is not usable for a new send/reply attach."""

    code = "case_not_usable"

    def __init__(self, case_id: str, status: str | None) -> None:
        self.case_id = case_id
        self.status = status
        super().__init__(
            f"case {case_id} is not usable for send/reply (status={status or 'unknown'}). "
            "Resolved and archived cases require an explicit reopen."
        )


class CaseStatusError(CaseError):
    """Invalid or unattributed case summary status change."""

    code = "case_status_error"


class RequestIdConflictError(IdentityError):
    """``request_id`` was reused with a different stored intent.

    The message and the agent payload do not echo subject, body, recipient,
    or any other original content. The caller already knows ``request_id``.
    """

    code = "request_id_conflict"

    def __init__(self, request_id: str) -> None:
        self.request_id = request_id
        super().__init__("request_id was already used with different content")

    def to_agent_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": "request_id was already used with different content",
            "request_id": self.request_id,
        }


class RequestInFlightError(IdentityError):
    """Duplicate ``request_id`` while another caller has claimed the send.

    The second caller must not send. Inspect ``operation`` / poll
    ``get_operation``; do not start a second provider submit.
    """

    code = "in_flight"

    def __init__(self, request_id: str, state: str) -> None:
        self.request_id = request_id
        self.state = state
        super().__init__(
            f"request_id {request_id} is already in flight (state={state})"
        )

    def to_agent_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": str(self),
            "request_id": self.request_id,
            "state": self.state,
        }


class IdentityMismatchError(IdentityError):
    """Explicit reply identity does not match the case/thread binding."""

    code = "identity_mismatch"

    def __init__(self, provided: str, bound: str) -> None:
        self.provided = provided
        self.bound = bound
        super().__init__(
            f"identity_mismatch: explicit identity {provided!r} "
            f"does not match case/thread binding {bound!r}"
        )


class InvalidOperationStateError(IdentityError):
    """Illegal outbox state transition."""

    code = "invalid_operation_state"

    def __init__(self, current: str, target: str) -> None:
        self.current = current
        self.target = target
        super().__init__(f"cannot transition operation {current} → {target}")


class SendPolicyDenied(IdentityError):
    """SEND policy rejected the intent. No provider side effect is performed."""

    code = "policy_denied"

    def __init__(self, reason: str, *, policy_code: str = "deny") -> None:
        self.policy_code = policy_code
        super().__init__(reason)

    def to_agent_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": str(self),
            "policy_code": self.policy_code,
        }


class ProvisionDeniedError(IdentityError):
    """Fail-closed Identity auto-provision. Agent-safe: no alias, vendor ids, or secrets."""

    code = "provision_denied"

    def __init__(
        self,
        message: str,
        *,
        site: str | None = None,
        identity: str | None = None,
        policy_code: str = "deny_provision",
    ) -> None:
        self.site = site
        self.identity = identity
        self.policy_code = policy_code
        super().__init__(message)

    def to_agent_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "error": self.code,
            "message": str(self),
            "policy_code": self.policy_code,
        }
        if self.identity:
            data["identity"] = self.identity
        if self.site:
            data["site"] = self.site
        return data


class ProviderDeleteDeniedError(IdentityError):
    """Fail-closed provider-side alias delete (admin- and retention-gated).

    Agent-safe: no alias, vendor ids, or secrets. Raised before any provider
    side effect when policy, admin grant, lifecycle state, retention window,
    or outstanding-operation checks reject an irreversible delete.
    """

    code = "provider_delete_denied"

    def __init__(self, reason: str, *, policy_code: str = "deny_provider_delete") -> None:
        self.policy_code = policy_code
        super().__init__(reason)

    def to_agent_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": str(self),
            "policy_code": self.policy_code,
        }


class ReconcileRequiredError(IdentityError):
    """Provider result was ambiguous; search the outbound Message-ID before resend."""

    code = "reconcile_required"

    def __init__(self, request_id: str) -> None:
        self.request_id = request_id
        super().__init__(
            f"request_id {request_id} requires reconcile; "
            "search the outbound Message-ID before another send"
        )


class AmbiguousProviderResult(IdentityError):
    """Transport submitted (or may have submitted) mail but the result is unknown."""

    code = "ambiguous_provider_result"


class OperationNotFoundError(IdentityError):
    """No outbox row for this ``request_id``."""

    code = "operation_not_found"

    def __init__(self, request_id: str) -> None:
        self.request_id = request_id
        super().__init__(f"operation not found: {request_id}")


class GmailAdapterError(IdentityError):
    """Sanitized Gmail adapter failure. Never includes raw provider exceptions."""

    code = "gmail_adapter_error"

    def to_agent_dict(self) -> dict[str, object]:
        return {"error": self.code, "message": "gmail operation failed"}


class MailRefError(IdentityError):
    """Service-owned message/thread ref failure. Never includes vendor ids."""

    code = "mail_ref_error"

    def to_agent_dict(self) -> dict[str, Any]:
        return {"error": self.code, "message": "mail reference is not usable"}


class InvalidMailRefError(MailRefError):
    """Agent handle is missing, malformed, or a raw provider id."""

    code = "invalid_mail_ref"

    def to_agent_dict(self) -> dict[str, Any]:
        return {"error": self.code, "message": "mail reference is not usable"}


class MailRefNotFoundError(MailRefError):
    """Valid service ref with no persisted provider mapping. Fail closed."""

    code = "mail_ref_not_found"

    def to_agent_dict(self) -> dict[str, Any]:
        return {"error": self.code, "message": "mail reference is not usable"}


class MailRefAmbiguousError(MailRefError):
    """More than one provider mapping for a ref or receipt. Fail closed."""

    code = "mail_ref_ambiguous"

    def to_agent_dict(self) -> dict[str, Any]:
        return {"error": self.code, "message": "mail reference is not usable"}

