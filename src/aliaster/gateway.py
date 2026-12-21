"""Policy Gateway: Identity send_mode + lifecycle + capabilities on top of SEND policy.

Product ``send_mail`` / ``reply_thread`` (and ``prepare_send`` /
``execute_outbound``) consult this module *before* AliasProvider or
MailTransport side effects. Existing grants, recipient/domain allowlist,
and per-Agent UTC quota stay in
:class:`~aliaster.policy.EnforcedSendPolicy`; this gateway does not
reimplement or weaken them.

``send_mode`` chooses *whether* an Identity may start a new thread, reply,
read only, or do both. The gateway then chooses *how* to send:

* new ``send_mail`` → ``reverse-alias`` (correspondent route; may create contact)
* ``reply_thread`` on an existing thread → ``native-reply`` (never create contact)
* ``read-only`` → READ allowed; SEND/REPLY denied before quota consume

Unknown or ambiguous send_mode fails closed. Missing Identity binding
fails closed. The gateway never silently substitutes another Identity or
mailbox. Body, subject, and quoted mail are not authority inputs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from aliaster.alias_provider import AliasCapability
from aliaster.transport import (
    TransportCapability,
    required_transport_capabilities,
)
from aliaster.exceptions import SendPolicyDenied
from aliaster.identities import Identity, IdentityMap
from aliaster.lifecycle import STATE_ACTIVE
from aliaster.policy import (
    CODE_ALLOW,
    CODE_DENY_BINDING,
    CODE_DENY_CAPABILITY,
    CODE_DENY_GRANT,
    CODE_DENY_PROVISION,
    CODE_DENY_SEND_MODE,
    CODE_DENY_UNCONFIGURED,
    GRANT_READ,
    PolicyConfig,
    PolicyDecision,
    SendPolicy,
    _outbound_kind,
    _principal_key,
)
from aliaster.registry import (
    SEND_MODE_ALLOW,
    SEND_MODE_NEW_THREAD,
    SEND_MODE_REPLY_ONLY,
    SEND_MODES,
    RegisteredIdentity,
    coerce_send_mode,
)

OPERATION_READ = "read"
OPERATION_REPLY = "reply"
OPERATION_SEND = "send"
OPERATION_PROVISION = "provision"

PATH_REVERSE_ALIAS = "reverse-alias"
PATH_NATIVE_REPLY = "native-reply"

_NEW_THREAD_MODES = frozenset({SEND_MODE_ALLOW, SEND_MODE_NEW_THREAD})
_REPLY_MODES = frozenset({SEND_MODE_ALLOW, SEND_MODE_REPLY_ONLY})
# read-only is intentionally in neither set: SEND/REPLY deny with
# deny_send_mode before quota. READ does not consult these sets.


@dataclass(frozen=True)
class GatewayDecision(PolicyDecision):
    """Policy Gateway decision. Agent-safe: no reverse alias, vendor ids, or secrets."""

    operation: str = ""
    send_mode: str | None = None
    outbound_path: str | None = None
    identity: str | None = None
    create_contact: bool = False


class PolicyGateway:
    """Trusted ingress for READ / REPLY / SEND plus Identity send_mode.

    ``send_policy`` is the existing P2 SEND/REPLY hook (grants, allowlist,
    quota). Identity checks run *before* that hook so a send_mode denial
    does not consume daily quota.
    """

    def __init__(
        self,
        mapping: IdentityMap | None = None,
        send_policy: SendPolicy | None = None,
    ) -> None:
        self._mapping = mapping
        self._send_policy = send_policy

    def authorize(
        self,
        intent: Any,
        *,
        identity: Identity | RegisteredIdentity | None = None,
        operation: str | None = None,
    ) -> GatewayDecision:
        """Return a durable decision. Does not talk to SimpleLogin or Gmail."""
        op = operation or classify_operation(intent)
        if op == OPERATION_READ:
            return self.authorize_read(intent, identity=identity)

        ident_deny = self._identity_policy(op, identity)
        if ident_deny is not None:
            return ident_deny

        if self._send_policy is None:
            return self._deny(
                CODE_DENY_UNCONFIGURED,
                "send policy is not configured",
                intent=intent,
                identity=identity,
                operation=op,
            )
        send_decision = self._send_policy.decide(intent)
        path, create = path_for(op)
        if not send_decision.allowed:
            return GatewayDecision(
                allowed=False,
                code=send_decision.code,
                reason=send_decision.reason,
                principal=send_decision.principal,
                operation=op,
                send_mode=_mode_of(identity),
                outbound_path=None,
                identity=_identity_name(identity),
                create_contact=False,
            )
        return GatewayDecision(
            allowed=True,
            code=send_decision.code,
            reason=send_decision.reason,
            principal=send_decision.principal,
            operation=op,
            send_mode=_mode_of(identity),
            outbound_path=path,
            identity=_identity_name(identity),
            create_contact=create,
        )

    def authorize_read(
        self,
        intent: Any,
        *,
        identity: Identity | RegisteredIdentity | None = None,
    ) -> GatewayDecision:
        """READ grant only. No quota. Missing agent skips (library path)."""
        if identity is not None:
            ident_deny = self._identity_policy(OPERATION_READ, identity)
            if ident_deny is not None:
                return ident_deny
        principal = _principal_key(getattr(intent, "agent", None) or "")
        if not principal:
            return GatewayDecision(
                allowed=True,
                code=CODE_ALLOW,
                reason="read_without_principal",
                principal=None,
                operation=OPERATION_READ,
                send_mode=_mode_of(identity),
                outbound_path=None,
                identity=_identity_name(identity),
                create_contact=False,
            )
        config = self._policy_config()
        if config is None or not config.configured:
            return self._deny(
                CODE_DENY_UNCONFIGURED,
                "send policy is not configured",
                intent=intent,
                identity=identity,
                operation=OPERATION_READ,
                principal=principal,
            )
        grants = config.grants_for(principal)
        if GRANT_READ not in grants:
            return self._deny(
                CODE_DENY_GRANT,
                "agent is not granted READ",
                intent=intent,
                identity=identity,
                operation=OPERATION_READ,
                principal=principal,
            )
        return GatewayDecision(
            allowed=True,
            code=CODE_ALLOW,
            reason="allow",
            principal=principal,
            operation=OPERATION_READ,
            send_mode=_mode_of(identity),
            outbound_path=None,
            identity=_identity_name(identity),
            create_contact=False,
        )

    def assert_identity_policy(
        self,
        operation: str,
        identity: Identity | RegisteredIdentity | None,
    ) -> GatewayDecision:
        """Lifecycle + send_mode + capabilities. No grants or quota (re-check)."""
        ident_deny = self._identity_policy(operation, identity)
        if ident_deny is not None:
            return ident_deny
        path, create = path_for(operation)
        return GatewayDecision(
            allowed=True,
            code=CODE_ALLOW,
            reason="allow",
            principal=None,
            operation=operation,
            send_mode=_mode_of(identity),
            outbound_path=path,
            identity=_identity_name(identity),
            create_contact=create,
        )

    def require(
        self,
        intent: Any,
        *,
        identity: Identity | RegisteredIdentity | None = None,
        operation: str | None = None,
    ) -> GatewayDecision:
        """authorize() or raise :class:`SendPolicyDenied`."""
        decision = self.authorize(intent, identity=identity, operation=operation)
        if not decision.allowed:
            raise SendPolicyDenied(decision.reason, policy_code=decision.code)
        return decision

    def authorize_provision(
        self,
        *,
        agent: str,
        site: str,
        registrable: str,
    ) -> GatewayDecision:
        """Policy check for Identity auto-provision. Does not consume send quota."""
        principal = _principal_key(agent)
        if not principal:
            return self._deny(
                CODE_DENY_GRANT,
                "agent is required for provision",
                operation=OPERATION_PROVISION,
            )
        config = self._policy_config()
        if config is None or not config.configured:
            return self._deny(
                CODE_DENY_UNCONFIGURED,
                "send policy is not configured",
                operation=OPERATION_PROVISION,
                principal=principal,
            )
        provisioning = config.provisioning
        if not provisioning.enabled:
            return self._deny(
                CODE_DENY_PROVISION,
                "identity auto-provision is disabled",
                operation=OPERATION_PROVISION,
                principal=principal,
            )
        if not provisioning.agent_allowed(principal):
            return self._deny(
                CODE_DENY_GRANT,
                "agent is not allowed to provision identities",
                operation=OPERATION_PROVISION,
                principal=principal,
            )
        if not provisioning.site_allowed(registrable):
            return self._deny(
                CODE_DENY_PROVISION,
                f"site {site!r} is not in policy.provisioning.allowed_sites",
                operation=OPERATION_PROVISION,
                principal=principal,
            )
        mailbox = (provisioning.mailbox or "").strip()
        if not mailbox:
            return self._deny(
                CODE_DENY_BINDING,
                "policy.provisioning.mailbox is required",
                operation=OPERATION_PROVISION,
                principal=principal,
            )
        if self._mapping is not None and mailbox not in self._mapping.mailboxes:
            return self._deny(
                CODE_DENY_BINDING,
                f"provisioning mailbox {mailbox!r} is not a configured mailbox",
                operation=OPERATION_PROVISION,
                principal=principal,
            )
        alias_domain = (provisioning.alias_domain or "").strip()
        if not alias_domain:
            return self._deny(
                CODE_DENY_BINDING,
                "policy.provisioning.alias_domain is required",
                operation=OPERATION_PROVISION,
                principal=principal,
            )
        selector = provisioning.alias_provider
        if self._mapping is not None:
            try:
                have = self._mapping.alias_providers.capabilities_for(selector)
            except Exception:
                return self._deny(
                    CODE_DENY_CAPABILITY,
                    "alias provider capabilities could not be resolved",
                    operation=OPERATION_PROVISION,
                    principal=principal,
                )
            if AliasCapability.CREATE_ALIAS not in have:
                return self._deny(
                    CODE_DENY_CAPABILITY,
                    "alias provider cannot create aliases",
                    operation=OPERATION_PROVISION,
                    principal=principal,
                )
            try:
                transport_have = self._mapping.transports.capabilities_for(
                    provisioning.transport
                )
            except Exception:
                return self._deny(
                    CODE_DENY_CAPABILITY,
                    "mail transport capabilities could not be resolved",
                    operation=OPERATION_PROVISION,
                    principal=principal,
                )
            needed_transport = required_transport_capabilities(provisioning.send_mode)
            if not needed_transport <= transport_have:
                return self._deny(
                    CODE_DENY_CAPABILITY,
                    "mail transport cannot support this send_mode",
                    operation=OPERATION_PROVISION,
                    principal=principal,
                )
        return GatewayDecision(
            allowed=True,
            code=CODE_ALLOW,
            reason="allow",
            principal=principal,
            operation=OPERATION_PROVISION,
            send_mode=provisioning.send_mode,
            outbound_path=None,
            identity=None,
            create_contact=False,
        )

    def require_provision(
        self,
        *,
        agent: str,
        site: str,
        registrable: str,
    ) -> GatewayDecision:
        from aliaster.exceptions import ProvisionDeniedError

        decision = self.authorize_provision(
            agent=agent, site=site, registrable=registrable
        )
        if not decision.allowed:
            raise ProvisionDeniedError(
                decision.reason,
                site=site,
                policy_code=decision.code,
            )
        return decision

    def _identity_policy(
        self,
        operation: str,
        identity: Identity | RegisteredIdentity | None,
    ) -> GatewayDecision | None:
        if identity is None:
            if self._mapping is None:
                return None
            return self._deny(
                CODE_DENY_BINDING,
                "identity binding is required",
                identity=None,
                operation=operation,
            )
        name = _identity_name(identity)
        alias = str(getattr(identity, "alias", "") or "").strip()
        mailbox = str(getattr(identity, "mailbox", "") or "").strip()
        if not name or not alias or "@" not in alias or not mailbox:
            return self._deny(
                CODE_DENY_BINDING,
                "identity binding is incomplete",
                identity=identity,
                operation=operation,
            )
        state = str(getattr(identity, "state", "") or "").strip() or STATE_ACTIVE
        if state != STATE_ACTIVE:
            return self._deny(
                CODE_DENY_BINDING,
                f"identity {name!r} is not usable (state={state})",
                identity=identity,
                operation=operation,
            )
        if operation == OPERATION_READ:
            if self._mapping is not None:
                deny = self._transport_capability_deny(operation, identity)
                if deny is not None:
                    return deny
            return None

        raw_mode = getattr(identity, "send_mode", None)
        mode = coerce_send_mode(
            raw_mode if isinstance(raw_mode, str) or raw_mode is None else str(raw_mode)
        )
        if mode is None:
            return self._deny(
                CODE_DENY_SEND_MODE,
                f"unknown send_mode {raw_mode!r}; expected {sorted(SEND_MODES)}",
                identity=identity,
                operation=operation,
            )
        if operation == OPERATION_SEND and mode not in _NEW_THREAD_MODES:
            return self._deny(
                CODE_DENY_SEND_MODE,
                f"identity send_mode {mode!r} does not allow new threads",
                identity=identity,
                operation=operation,
            )
        if operation == OPERATION_REPLY and mode not in _REPLY_MODES:
            return self._deny(
                CODE_DENY_SEND_MODE,
                f"identity send_mode {mode!r} does not allow replies",
                identity=identity,
                operation=operation,
            )

        if self._mapping is not None:
            selector = getattr(identity, "alias_provider", None)
            try:
                have = self._mapping.alias_providers.capabilities_for(selector)
            except Exception:
                return self._deny(
                    CODE_DENY_CAPABILITY,
                    "alias provider capabilities could not be resolved",
                    identity=identity,
                    operation=operation,
                )
            needed = capabilities_for_operation(operation)
            missing = needed - have
            if missing:
                labels = ", ".join(sorted(item.value for item in missing))
                return self._deny(
                    CODE_DENY_CAPABILITY,
                    f"alias provider cannot support this send_mode ({labels})",
                    identity=identity,
                    operation=operation,
                )
            deny = self._transport_capability_deny(operation, identity)
            if deny is not None:
                return deny
        return None

    def _transport_capability_deny(
        self,
        operation: str,
        identity: Identity | RegisteredIdentity | None,
    ) -> GatewayDecision | None:
        """Fail closed when the bound MailTransport lacks required capabilities."""
        if self._mapping is None:
            return None
        selector = getattr(identity, "transport", None)
        try:
            have = self._mapping.transports.capabilities_for(selector)
        except Exception:
            return self._deny(
                CODE_DENY_CAPABILITY,
                "mail transport capabilities could not be resolved",
                identity=identity,
                operation=operation,
            )
        needed = transport_capabilities_for_operation(operation)
        missing = needed - have
        if missing:
            labels = ", ".join(sorted(item.value for item in missing))
            return self._deny(
                CODE_DENY_CAPABILITY,
                f"mail transport cannot support this operation ({labels})",
                identity=identity,
                operation=operation,
            )
        return None

    def _policy_config(self) -> PolicyConfig | None:
        if self._mapping is None:
            return None
        config = getattr(self._mapping, "policy", None)
        return config if isinstance(config, PolicyConfig) else None

    def _deny(
        self,
        code: str,
        reason: str,
        *,
        intent: Any = None,
        identity: Identity | RegisteredIdentity | None = None,
        operation: str = "",
        principal: str | None = None,
    ) -> GatewayDecision:
        if principal is None and intent is not None:
            principal = _principal_key(getattr(intent, "agent", None) or "") or None
        return GatewayDecision(
            allowed=False,
            code=code,
            reason=reason,
            principal=principal,
            operation=operation,
            send_mode=_mode_of(identity),
            outbound_path=None,
            identity=_identity_name(identity),
            create_contact=False,
        )


def classify_operation(intent: Any) -> str:
    if getattr(intent, "query", None) is not None and not getattr(intent, "recipient", None):
        return OPERATION_READ
    if (
        getattr(intent, "thread_id", None)
        and not getattr(intent, "source_thread_id", None)
        and not getattr(intent, "recipient", None)
        and not getattr(intent, "request_id", None)
    ):
        return OPERATION_READ
    kind = _outbound_kind(intent)
    if kind == "send_mail":
        return OPERATION_SEND
    return OPERATION_REPLY


def path_for(operation: str) -> tuple[str | None, bool]:
    """Return ``(outbound_path, create_contact)`` for a classified operation."""
    if operation == OPERATION_SEND:
        return PATH_REVERSE_ALIAS, True
    if operation == OPERATION_REPLY:
        return PATH_NATIVE_REPLY, False
    return None, False


def capabilities_for_operation(operation: str) -> frozenset[AliasCapability]:
    if operation == OPERATION_SEND:
        return frozenset(
            {
                AliasCapability.INITIATE_AS_ALIAS,
                AliasCapability.CORRESPONDENT_ADDRESS,
            }
        )
    if operation == OPERATION_REPLY:
        return frozenset({AliasCapability.REPLY_AS_ALIAS})
    return frozenset()


def transport_capabilities_for_operation(operation: str) -> frozenset[TransportCapability]:
    """MailTransport capabilities required before side effects for ``operation``."""
    if operation == OPERATION_READ:
        return frozenset(
            {
                TransportCapability.READ_MESSAGES,
                TransportCapability.SEARCH_MESSAGES,
            }
        )
    if operation == OPERATION_SEND:
        return frozenset(
            {
                TransportCapability.SEND_MESSAGE,
                TransportCapability.SET_MESSAGE_ID,
                TransportCapability.RECONCILE_MESSAGE_ID,
            }
        )
    if operation == OPERATION_REPLY:
        return frozenset(
            {
                TransportCapability.REPLY_THREAD,
                TransportCapability.NATIVE_THREAD_REF,
            }
        )
    return frozenset()


def _identity_name(identity: object | None) -> str | None:
    if identity is None:
        return None
    name = getattr(identity, "name", None)
    text = str(name or "").strip()
    return text or None


def _mode_of(identity: object | None) -> str | None:
    if identity is None:
        return None
    raw = getattr(identity, "send_mode", None)
    if raw is None:
        return SEND_MODE_ALLOW
    if not isinstance(raw, str):
        raw = str(raw)
    return coerce_send_mode(raw)
