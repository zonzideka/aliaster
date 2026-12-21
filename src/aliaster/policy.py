"""SEND/REPLY policy: recipient modes + grants + per-Agent daily quota.

P1 recorded a decision on the outbox row. This module enforces the locked
P2 contract, extended in Slice 4a with an explicit new-send recipient mode:

* READ, REPLY, and SEND are separate grants. SEND is not inferred from
  READ. REPLY is not inferred from READ. SEND also permits ``reply_thread``
  (existing-thread reply); REPLY does not permit proactive ``send_mail``.
* ``send_mail`` requires SEND, then the new-send recipient mode, then quota.
* Canonical modes: ``deny-new-send`` (default), confirmed ``allow-all``,
  ``allowlist``, and ``denylist``. ``*``, a missing mode, or an empty
  denylist never means allow-all.
* ``reply_thread`` requires REPLY or SEND. The new-send filter is **not**
  applied to the existing thread counterpart. If a future extra-recipient
  field appears, the new-send mode must apply to that address.
* Daily quota is per Agent/principal, UTC calendar day (00:00–24:00 UTC).
  Asia/Shanghai is not used in v1 so day-boundary tests stay deterministic.
* Missing policy config is fail-closed deny. Legacy empty ``policy.allowlist``
  migrates to ``deny-new-send``; a non-empty legacy allowlist migrates to
  ``allowlist``. Legacy input cannot infer ``allow-all`` or ``denylist``.
* Agent-visible errors are typed and contain no transport internals, list
  contents, or private matching rules.

``AllowAllPolicy`` remains an explicit operator/test override only. Product
``send_mail`` / ``reply_thread`` default to :class:`EnforcedSendPolicy`
inside :class:`~aliaster.gateway.PolicyGateway`. MCP Agent ingress
never accepts ``policy=`` as a tool argument.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Protocol

from aliaster.exceptions import IdentityConfigError

GRANT_READ = "READ"
GRANT_REPLY = "REPLY"
GRANT_SEND = "SEND"
KNOWN_GRANTS = frozenset({GRANT_READ, GRANT_REPLY, GRANT_SEND})

MODE_DENY_NEW_SEND = "deny-new-send"
MODE_ALLOW_ALL = "allow-all"
MODE_ALLOWLIST = "allowlist"
MODE_DENYLIST = "denylist"
RECIPIENT_MODES = frozenset(
    {MODE_DENY_NEW_SEND, MODE_ALLOW_ALL, MODE_ALLOWLIST, MODE_DENYLIST}
)
SEND_CAPABLE_RECIPIENT_MODES = frozenset(
    {MODE_ALLOW_ALL, MODE_ALLOWLIST, MODE_DENYLIST}
)

CODE_ALLOW = "allow"
CODE_DENY_ALLOWLIST = "deny_allowlist"
CODE_DENY_NEW_SEND = "deny_new_send"
CODE_DENY_DENYLIST = "deny_denylist"
CODE_DENY_QUOTA = "deny_quota"
CODE_DENY_GRANT = "deny_grant"
CODE_DENY_UNCONFIGURED = "deny_unconfigured"
CODE_DENY_SEND_MODE = "deny_send_mode"
CODE_DENY_CAPABILITY = "deny_capability"
CODE_DENY_BINDING = "deny_binding"
CODE_DENY_PROVISION = "deny_provision"

POLICY_TIMEZONE = "UTC"

# ``identity_discovery`` is reserved for 1.1. Leaving it out of this set
# makes a 1.0 config that sets ``policy.identity_discovery`` fail closed.
_POLICY_ALLOWED_KEYS = frozenset(
    {
        "timezone",
        "grants",
        "allowlist",
        "new_send_recipients",
        "daily_quota",
        "provisioning",
        "lifecycle",
    }
)
_NEW_SEND_ALLOWED_KEYS = frozenset(
    {"mode", "recipients", "domains", "allow_all_confirmed"}
)
_LIFECYCLE_ALLOWED_KEYS = frozenset({"rotation", "retention", "provider_delete"})
_ROTATION_ALLOWED_KEYS = frozenset({"new_identity_on_rotate", "link_history"})
_RETENTION_ALLOWED_KEYS = frozenset({"min_days", "disable_on_retire"})
_PROVIDER_DELETE_ALLOWED_KEYS = frozenset(
    {"enabled", "require_admin_grant", "block_if_unreconciled", "min_retention_elapsed"}
)
_DEFAULT_RETENTION_MIN_DAYS = 30
_PROVISIONING_ALLOWED_KEYS = frozenset(
    {
        "enabled",
        "agents",
        "mailbox",
        "alias_domain",
        "alias_provider",
        "transport",
        "send_mode",
        "allowed_sites",
        "key_strategy",
        "overrides",
    }
)
_OVERRIDE_ALLOWED_KEYS = frozenset({"site", "separation"})
_ALLOWLIST_ALLOWED_KEYS = frozenset({"recipients", "domains"})
_QUOTA_ALLOWED_KEYS = frozenset({"default", "agents"})
_POLICY_SECRET_FIELDS = frozenset(
    {
        "token",
        "tokens",
        "access_token",
        "refresh_token",
        "oauth",
        "oauth_token",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "client_id",
        "credentials",
        "credential",
        "password",
        "private_key",
        "json_key",
        "service_account",
        "authorization",
        "bearer",
    }
)


@dataclass(frozen=True)
class PolicyDecision:
    """Result of a SEND/REPLY policy check.

    ``allowed`` is the only gate the outbox consults. ``code`` is a stable
    machine id (``allow``, ``deny_allowlist``, ``deny_quota``, …).
    """

    allowed: bool
    code: str
    reason: str
    principal: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SendPolicy(Protocol):
    """Hook the send/reply path calls before any provider side effect."""

    def decide(self, intent: Any) -> PolicyDecision:
        """Return a decision for ``intent`` (send_mail or reply_thread)."""


class AllowAllPolicy:
    """Explicit opt-in: allow every send. Not the product default."""

    def decide(self, intent: Any) -> PolicyDecision:
        principal = getattr(intent, "agent", None)
        return PolicyDecision(
            allowed=True,
            code=CODE_ALLOW,
            reason="p2_policy_not_enforced",
            principal=principal,
        )


PROVISION_KEY_REGISTRABLE_DOMAIN = "registrable_domain"
PROVISION_SEPARATION_PER_ACCOUNT = "per_account"


@dataclass(frozen=True)
class ProvisioningConfig:
    """Fail-closed auto-provision knobs. Missing section disables creation."""

    enabled: bool = False
    agents: frozenset[str] = field(default_factory=frozenset)
    mailbox: str | None = None
    alias_domain: str | None = None
    alias_provider: str | None = None
    transport: str | None = None
    send_mode: str = "allow"
    allowed_sites: frozenset[str] = field(default_factory=frozenset)
    key_strategy: str = PROVISION_KEY_REGISTRABLE_DOMAIN
    separation_sites: frozenset[str] = field(default_factory=frozenset)

    def agent_allowed(self, agent: str) -> bool:
        key = _principal_key(agent)
        return bool(key) and key in self.agents

    def site_allowed(self, registrable: str) -> bool:
        if not self.allowed_sites:
            return True
        return (registrable or "").strip().lower() in self.allowed_sites

    def allows_separation(self, registrable: str) -> bool:
        """True when ``registrable`` is explicitly allowed same-domain separation."""
        return (registrable or "").strip().lower() in self.separation_sites


@dataclass(frozen=True)
class RotationConfig:
    """Rotation policy (decided 2026-09-05).

    Default keeps the logical name / ``identity_id`` stable across rotation;
    only bindings change and ``ROTATED`` links history. When
    ``new_identity_on_rotate`` is true, an operator may explicitly mint a
    brand-new linked Identity on rotation (the ``--new-identity`` transition);
    plain rotation still keeps the name stable. When false, that explicit
    action fails closed.
    """

    new_identity_on_rotate: bool = False
    link_history: bool = True


@dataclass(frozen=True)
class RetentionConfig:
    """RETIRED retention window before a provider-side alias delete is allowed."""

    min_days: int = _DEFAULT_RETENTION_MIN_DAYS
    disable_on_retire: bool = True


@dataclass(frozen=True)
class ProviderDeleteConfig:
    """Irreversible provider-side alias delete. Off + fail-closed by default."""

    enabled: bool = False
    require_admin_grant: bool = True
    block_if_unreconciled: bool = True
    min_retention_elapsed: bool = True


@dataclass(frozen=True)
class LifecycleConfig:
    """Identity lifecycle policy: rotation, retention, and provider delete."""

    rotation: RotationConfig = field(default_factory=RotationConfig)
    retention: RetentionConfig = field(default_factory=RetentionConfig)
    provider_delete: ProviderDeleteConfig = field(default_factory=ProviderDeleteConfig)


@dataclass(frozen=True)
class PolicyConfig:
    """Identity-owned SEND/REPLY policy. No secrets. Fail-closed defaults."""

    timezone: str = POLICY_TIMEZONE
    grants: dict[str, frozenset[str]] = field(default_factory=dict)
    allowed_recipients: frozenset[str] = field(default_factory=frozenset)
    allowed_domains: frozenset[str] = field(default_factory=frozenset)
    default_daily_quota: int = 0
    agent_quotas: dict[str, int] = field(default_factory=dict)
    configured: bool = False
    provisioning: ProvisioningConfig = field(default_factory=ProvisioningConfig)
    lifecycle: LifecycleConfig = field(default_factory=LifecycleConfig)
    recipient_mode: str = MODE_DENY_NEW_SEND
    allow_all_confirmed: bool = False
    fingerprint: str = ""

    @classmethod
    def fail_closed(cls) -> PolicyConfig:
        """Missing ``policy:`` section: deny all outbound."""
        return cls(configured=False, recipient_mode=MODE_DENY_NEW_SEND)

    def grants_for(self, agent: str) -> frozenset[str]:
        return self.grants.get(_principal_key(agent), frozenset())

    def quota_for(self, agent: str) -> int:
        key = _principal_key(agent)
        if key in self.agent_quotas:
            return self.agent_quotas[key]
        return self.default_daily_quota

    def list_matches(self, email: str) -> bool:
        """True when the normalized address hits the configured email/domain lists."""
        normalized = _normalize_email(email)
        if normalized is None:
            return False
        if normalized in self.allowed_recipients:
            return True
        _local, _, domain = normalized.partition("@")
        if domain in self.allowed_domains:
            return True
        return any(
            domain.endswith("." + allowed) for allowed in self.allowed_domains if allowed
        )

    def recipient_allowed(self, email: str) -> bool:
        """Whether a proactive ``send_mail`` recipient is permitted by the mode."""
        allowed, _code, _reason = self.new_send_decision(email)
        return allowed

    def new_send_decision(self, email: str) -> tuple[bool, str, str]:
        """Return ``(allowed, code, agent-safe reason)`` for a new-send recipient.

        Reasons never include list contents or which private rule matched.
        """
        if not self.configured:
            return (
                False,
                CODE_DENY_UNCONFIGURED,
                "send policy is not configured",
            )
        normalized = _normalize_email(email)
        if normalized is None:
            return (
                False,
                CODE_DENY_ALLOWLIST,
                "recipient is not permitted",
            )
        mode = self.recipient_mode
        if mode == MODE_DENY_NEW_SEND:
            return (
                False,
                CODE_DENY_NEW_SEND,
                "new send is denied by policy",
            )
        if mode == MODE_ALLOW_ALL:
            if not self.allow_all_confirmed:
                return (
                    False,
                    CODE_DENY_UNCONFIGURED,
                    "send policy is not configured",
                )
            return True, CODE_ALLOW, "allow"
        if mode == MODE_ALLOWLIST:
            if self.list_matches(normalized):
                return True, CODE_ALLOW, "allow"
            return (
                False,
                CODE_DENY_ALLOWLIST,
                "recipient is not allowlisted",
            )
        if mode == MODE_DENYLIST:
            if self.list_matches(normalized):
                return (
                    False,
                    CODE_DENY_DENYLIST,
                    "recipient is not permitted",
                )
            return True, CODE_ALLOW, "allow"
        return (
            False,
            CODE_DENY_UNCONFIGURED,
            "send policy is not configured",
        )

    def agent_safe_audit(
        self,
        *,
        outcome: str,
        principal: str | None,
        allowed: bool | None = None,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        """Activation/decision audit: mode, fingerprint, acknowledgement, outcome.

        Send-decision records pass ``allowed``. Configuration-selection events
        omit it so consumers do not treat a policy edit as a mail grant.
        """
        record: dict[str, Any] = {
            "mode": self.recipient_mode,
            "config_fingerprint": self.fingerprint,
            "outcome": outcome,
            "principal": principal,
            "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        }
        if allowed is not None:
            record["allowed"] = bool(allowed)
        if self.recipient_mode == MODE_ALLOW_ALL:
            record["allow_all_confirmed"] = bool(self.allow_all_confirmed)
        return record


class QuotaLedger(Protocol):
    """Durable per-principal UTC-day send counter. Implemented by CaseStore."""

    def consume_agent_quota(self, agent: str, utc_date: str, limit: int) -> bool:
        """Consume one slot. ``False`` if the agent is already at ``limit``."""

    def agent_quota_used(self, agent: str, utc_date: str) -> int:
        """Slots already consumed for ``agent`` on ``utc_date`` (YYYY-MM-DD)."""


class EnforcedSendPolicy:
    """Product SEND/REPLY policy. Deny by default; never talks to SL/Gmail."""

    def __init__(
        self,
        config: PolicyConfig,
        *,
        ledger: QuotaLedger | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._config = config
        self._ledger = ledger
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.last_audit: dict[str, Any] | None = None

    @classmethod
    def from_mapping(
        cls,
        mapping: Any,
        *,
        ledger: QuotaLedger | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> EnforcedSendPolicy:
        config = getattr(mapping, "policy", None)
        if not isinstance(config, PolicyConfig):
            config = PolicyConfig.fail_closed()
        return cls(config, ledger=ledger, clock=clock)

    def decide(self, intent: Any) -> PolicyDecision:
        principal = _principal_key(getattr(intent, "agent", None) or "")
        if not principal:
            decision = PolicyDecision(
                allowed=False,
                code=CODE_DENY_GRANT,
                reason="agent is required for send policy",
                principal=None,
            )
            self._record_audit(decision)
            return decision
        if not self._config.configured:
            decision = PolicyDecision(
                allowed=False,
                code=CODE_DENY_UNCONFIGURED,
                reason="send policy is not configured",
                principal=principal,
            )
            self._record_audit(decision)
            return decision

        kind = _outbound_kind(intent)
        grants = self._config.grants_for(principal)
        if kind == "send_mail":
            if GRANT_SEND not in grants:
                decision = PolicyDecision(
                    allowed=False,
                    code=CODE_DENY_GRANT,
                    reason="agent is not granted SEND",
                    principal=principal,
                )
                self._record_audit(decision)
                return decision
            recipient = str(getattr(intent, "recipient", "") or "").strip()
            allowed, code, reason = self._config.new_send_decision(recipient)
            if not allowed:
                decision = PolicyDecision(
                    allowed=False,
                    code=code,
                    reason=reason,
                    principal=principal,
                )
                self._record_audit(decision)
                return decision
        else:
            if GRANT_REPLY not in grants and GRANT_SEND not in grants:
                decision = PolicyDecision(
                    allowed=False,
                    code=CODE_DENY_GRANT,
                    reason="agent is not granted REPLY or SEND",
                    principal=principal,
                )
                self._record_audit(decision)
                return decision
            extra = getattr(intent, "recipient", None)
            if isinstance(extra, str) and extra.strip():
                # Future extra-recipient / CC/BCC: new-send mode still applies.
                allowed, code, reason = self._config.new_send_decision(extra)
                if not allowed:
                    decision = PolicyDecision(
                        allowed=False,
                        code=code,
                        reason=reason,
                        principal=principal,
                    )
                    self._record_audit(decision)
                    return decision

        if self._ledger is None:
            decision = PolicyDecision(
                allowed=False,
                code=CODE_DENY_UNCONFIGURED,
                reason="send policy quota ledger is not configured",
                principal=principal,
            )
            self._record_audit(decision)
            return decision
        limit = self._config.quota_for(principal)
        utc_date = self._utc_date()
        if not self._ledger.consume_agent_quota(principal, utc_date, limit):
            decision = PolicyDecision(
                allowed=False,
                code=CODE_DENY_QUOTA,
                reason="daily send quota exceeded",
                principal=principal,
            )
            self._record_audit(decision)
            return decision
        decision = PolicyDecision(
            allowed=True,
            code=CODE_ALLOW,
            reason="allow",
            principal=principal,
        )
        self._record_audit(decision)
        return decision

    def _record_audit(self, decision: PolicyDecision) -> None:
        self.last_audit = self._config.agent_safe_audit(
            outcome=decision.code,
            principal=decision.principal,
            allowed=decision.allowed,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    def _utc_date(self) -> str:
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        return now.astimezone(timezone.utc).date().isoformat()


def parse_policy_config(raw: Any) -> PolicyConfig:
    """Parse the Identity-owned ``policy:`` mapping. Fail-closed on junk."""
    if raw is None:
        return PolicyConfig.fail_closed()
    body = _require_mapping(raw, "policy")
    _reject_secrets(body, "policy")
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _POLICY_ALLOWED_KEYS
    )
    if unknown:
        raise IdentityConfigError(
            f"policy has unsupported fields {unknown}. "
            "Allowed: timezone, grants, allowlist, new_send_recipients, "
            "daily_quota, provisioning."
        )

    timezone_name = str(body.get("timezone") or POLICY_TIMEZONE).strip() or POLICY_TIMEZONE
    if timezone_name.upper() != POLICY_TIMEZONE:
        raise IdentityConfigError(
            f"policy.timezone must be {POLICY_TIMEZONE} (v1); got {timezone_name!r}. "
            "Asia/Shanghai is not used so daily quota resets at 00:00 UTC."
        )

    grants = _parse_grants(body.get("grants"))
    (
        recipient_mode,
        recipients,
        domains,
        allow_all_confirmed,
    ) = _resolve_recipient_policy(body)
    default_quota, agent_quotas = _parse_daily_quota(body.get("daily_quota"))
    provisioning = _parse_provisioning(body.get("provisioning"))
    lifecycle = _parse_lifecycle(body.get("lifecycle"))
    fingerprint = recipient_policy_fingerprint(
        mode=recipient_mode,
        recipients=recipients,
        domains=domains,
        allow_all_confirmed=allow_all_confirmed,
        grants=grants,
        default_daily_quota=default_quota,
        agent_quotas=agent_quotas,
    )
    return PolicyConfig(
        timezone=POLICY_TIMEZONE,
        grants=grants,
        allowed_recipients=recipients,
        allowed_domains=domains,
        default_daily_quota=default_quota,
        agent_quotas=agent_quotas,
        configured=True,
        provisioning=provisioning,
        lifecycle=lifecycle,
        recipient_mode=recipient_mode,
        allow_all_confirmed=allow_all_confirmed,
        fingerprint=fingerprint,
    )


def _parse_lifecycle(raw: Any) -> LifecycleConfig:
    """Parse ``policy.lifecycle``. Missing section keeps fail-closed defaults."""
    if raw is None:
        return LifecycleConfig()
    body = _require_mapping(raw, "policy.lifecycle")
    _reject_secrets(body, "policy.lifecycle")
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _LIFECYCLE_ALLOWED_KEYS
    )
    if unknown:
        raise IdentityConfigError(
            f"policy.lifecycle has unsupported fields {unknown}. "
            "Allowed: rotation, retention, provider_delete."
        )
    return LifecycleConfig(
        rotation=_parse_rotation(body.get("rotation")),
        retention=_parse_retention(body.get("retention")),
        provider_delete=_parse_provider_delete(body.get("provider_delete")),
    )


def _parse_rotation(raw: Any) -> RotationConfig:
    if raw is None:
        return RotationConfig()
    body = _require_mapping(raw, "policy.lifecycle.rotation")
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _ROTATION_ALLOWED_KEYS
    )
    if unknown:
        raise IdentityConfigError(
            f"policy.lifecycle.rotation has unsupported fields {unknown}. "
            "Allowed: new_identity_on_rotate, link_history."
        )
    new_identity = _bool_field(
        body.get("new_identity_on_rotate"),
        "policy.lifecycle.rotation.new_identity_on_rotate",
        default=False,
    )
    link_history = _bool_field(
        body.get("link_history"),
        "policy.lifecycle.rotation.link_history",
        default=True,
    )
    return RotationConfig(new_identity_on_rotate=new_identity, link_history=link_history)


def _parse_retention(raw: Any) -> RetentionConfig:
    if raw is None:
        return RetentionConfig()
    body = _require_mapping(raw, "policy.lifecycle.retention")
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _RETENTION_ALLOWED_KEYS
    )
    if unknown:
        raise IdentityConfigError(
            f"policy.lifecycle.retention has unsupported fields {unknown}. "
            "Allowed: min_days, disable_on_retire."
        )
    if body.get("min_days") is None:
        min_days = _DEFAULT_RETENTION_MIN_DAYS
    else:
        min_days = _non_negative_int(
            body.get("min_days"), "policy.lifecycle.retention.min_days"
        )
    disable_on_retire = _bool_field(
        body.get("disable_on_retire"),
        "policy.lifecycle.retention.disable_on_retire",
        default=True,
    )
    return RetentionConfig(min_days=min_days, disable_on_retire=disable_on_retire)


def _parse_provider_delete(raw: Any) -> ProviderDeleteConfig:
    if raw is None:
        return ProviderDeleteConfig()
    body = _require_mapping(raw, "policy.lifecycle.provider_delete")
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _PROVIDER_DELETE_ALLOWED_KEYS
    )
    if unknown:
        raise IdentityConfigError(
            f"policy.lifecycle.provider_delete has unsupported fields {unknown}. "
            "Allowed: enabled, require_admin_grant, block_if_unreconciled, "
            "min_retention_elapsed."
        )
    return ProviderDeleteConfig(
        enabled=_bool_field(
            body.get("enabled"), "policy.lifecycle.provider_delete.enabled", default=False
        ),
        require_admin_grant=_bool_field(
            body.get("require_admin_grant"),
            "policy.lifecycle.provider_delete.require_admin_grant",
            default=True,
        ),
        block_if_unreconciled=_bool_field(
            body.get("block_if_unreconciled"),
            "policy.lifecycle.provider_delete.block_if_unreconciled",
            default=True,
        ),
        min_retention_elapsed=_bool_field(
            body.get("min_retention_elapsed"),
            "policy.lifecycle.provider_delete.min_retention_elapsed",
            default=True,
        ),
    )


def _bool_field(value: Any, what: str, *, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise IdentityConfigError(f"{what} must be a boolean")
    return value


def _outbound_kind(intent: Any) -> str:
    source = getattr(intent, "source_thread_id", None)
    if isinstance(source, str) and source.strip():
        # Existing-thread reply, including a future extra CC/BCC recipient field.
        return "reply_thread"
    recipient = getattr(intent, "recipient", None)
    if isinstance(recipient, str) and recipient.strip():
        return "send_mail"
    return "send_mail"


def _principal_key(agent: str) -> str:
    return (agent or "").strip().lower()


def _require_mapping(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise IdentityConfigError(f"{what} must be a mapping")
    return value


def _reject_secrets(body: dict[str, Any], what: str) -> None:
    lowered = {str(key).strip().lower() for key in body}
    secrets = sorted(lowered & _POLICY_SECRET_FIELDS)
    if secrets:
        raise IdentityConfigError(
            f"{what} must not contain secrets {secrets}. "
            "Tokens belong at the adapter runtime injection boundary, never in identities.yaml."
        )


def _parse_grants(raw: Any) -> dict[str, frozenset[str]]:
    if raw is None:
        return {}
    body = _require_mapping(raw, "policy.grants")
    grants: dict[str, frozenset[str]] = {}
    for name, value in body.items():
        principal = _principal_key(str(name))
        if not principal:
            raise IdentityConfigError("policy.grants keys must not be empty")
        if not isinstance(value, list):
            raise IdentityConfigError(
                f"policy.grants.{name} must be a list of READ, REPLY, and/or SEND"
            )
        parsed: set[str] = set()
        for item in value:
            grant = str(item or "").strip().upper()
            if grant not in KNOWN_GRANTS:
                raise IdentityConfigError(
                    f"policy.grants.{name} has unknown grant {item!r}. "
                    "Allowed: READ, REPLY, SEND."
                )
            parsed.add(grant)
        grants[principal] = frozenset(parsed)
    return grants


def recipient_policy_fingerprint(
    *,
    mode: str,
    recipients: frozenset[str],
    domains: frozenset[str],
    allow_all_confirmed: bool,
    grants: dict[str, frozenset[str]],
    default_daily_quota: int,
    agent_quotas: dict[str, int],
) -> str:
    """Stable digest of recipient-policy material. Not Agent-visible lists."""
    material = {
        "mode": mode,
        "allow_all_confirmed": bool(allow_all_confirmed),
        "recipients": sorted(recipients),
        "domains": sorted(domains),
        "grants": {key: sorted(value) for key, value in sorted(grants.items())},
        "default_daily_quota": int(default_daily_quota),
        "agent_quotas": {key: int(value) for key, value in sorted(agent_quotas.items())},
    }
    payload = json.dumps(material, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _resolve_recipient_policy(
    body: dict[str, Any],
) -> tuple[str, frozenset[str], frozenset[str], bool]:
    """Parse ``new_send_recipients`` or fail-closed-migrate legacy ``allowlist``."""
    raw_new = body.get("new_send_recipients")
    if raw_new is not None:
        return _parse_new_send_recipients(raw_new, legacy_allowlist=body.get("allowlist"))
    recipients, domains = _parse_allowlist(body.get("allowlist"))
    if recipients or domains:
        return MODE_ALLOWLIST, recipients, domains, False
    return MODE_DENY_NEW_SEND, frozenset(), frozenset(), False


def _parse_new_send_recipients(
    raw: Any,
    *,
    legacy_allowlist: Any = None,
) -> tuple[str, frozenset[str], frozenset[str], bool]:
    body = _require_mapping(raw, "policy.new_send_recipients")
    _reject_secrets(body, "policy.new_send_recipients")
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _NEW_SEND_ALLOWED_KEYS
    )
    if unknown:
        raise IdentityConfigError(
            f"policy.new_send_recipients has unsupported fields {unknown}. "
            "Allowed: mode, recipients, domains, allow_all_confirmed."
        )
    mode_raw = body.get("mode")
    if mode_raw is None or str(mode_raw).strip() == "":
        raise IdentityConfigError(
            "policy.new_send_recipients.mode is required; missing mode is not allow-all"
        )
    mode = str(mode_raw).strip().lower()
    if mode == "*":
        raise IdentityConfigError(
            "wildcard * is not a recipient policy mode or list entry"
        )
    if mode not in RECIPIENT_MODES:
        raise IdentityConfigError(
            "policy.new_send_recipients.mode must be deny-new-send, allow-all, "
            f"allowlist, or denylist; got {mode_raw!r}"
        )
    confirmed = _bool_field(
        body.get("allow_all_confirmed"),
        "policy.new_send_recipients.allow_all_confirmed",
        default=False,
    )
    recipients, domains = _parse_recipient_lists(
        body.get("recipients"),
        body.get("domains"),
        what="policy.new_send_recipients",
    )
    entries = recipients | domains
    if mode == MODE_DENY_NEW_SEND:
        if confirmed or entries:
            raise IdentityConfigError(
                "deny-new-send rejects list entries and allow_all_confirmed"
            )
        _assert_legacy_allowlist_empty_or_absent(legacy_allowlist, mode)
        return mode, frozenset(), frozenset(), False
    if mode == MODE_ALLOW_ALL:
        if not confirmed:
            raise IdentityConfigError(
                "allow-all requires allow_all_confirmed: true"
            )
        if entries:
            raise IdentityConfigError("allow-all rejects list entries")
        _assert_legacy_allowlist_empty_or_absent(legacy_allowlist, mode)
        return mode, frozenset(), frozenset(), True
    if confirmed:
        raise IdentityConfigError(f"{mode} rejects allow_all_confirmed")
    if not entries:
        raise IdentityConfigError(
            f"{mode} requires at least one recipient or domain; empty is not allow-all"
        )
    if mode == MODE_ALLOWLIST:
        _assert_legacy_allowlist_matches(legacy_allowlist, recipients, domains)
        return mode, recipients, domains, False
    _assert_legacy_allowlist_empty_or_absent(legacy_allowlist, mode)
    return mode, recipients, domains, False


def _assert_legacy_allowlist_empty_or_absent(raw: Any, mode: str) -> None:
    if raw is None:
        return
    legacy_recipients, legacy_domains = _parse_allowlist(raw)
    if legacy_recipients or legacy_domains:
        raise IdentityConfigError(
            f"policy.allowlist must be empty when new_send_recipients.mode is {mode}"
        )


def _assert_legacy_allowlist_matches(
    raw: Any,
    recipients: frozenset[str],
    domains: frozenset[str],
) -> None:
    if raw is None:
        return
    legacy_recipients, legacy_domains = _parse_allowlist(raw)
    if not legacy_recipients and not legacy_domains:
        return
    if legacy_recipients != recipients or legacy_domains != domains:
        raise IdentityConfigError(
            "policy.allowlist does not match policy.new_send_recipients lists"
        )


def _parse_recipient_lists(
    recipients_raw: Any,
    domains_raw: Any,
    *,
    what: str,
) -> tuple[frozenset[str], frozenset[str]]:
    recipients: set[str] = set()
    for item in _string_list(recipients_raw, f"{what}.recipients"):
        if item == "*":
            raise IdentityConfigError(
                "wildcard * is not a recipient policy mode or list entry"
            )
        email = _normalize_email(item)
        if email is None:
            raise IdentityConfigError(
                f"{what}.recipients entry {item!r} must be an email address"
            )
        recipients.add(email)
    domains: set[str] = set()
    for item in _string_list(domains_raw, f"{what}.domains"):
        if item == "*":
            raise IdentityConfigError(
                "wildcard * is not a recipient policy mode or list entry"
            )
        domain = _normalize_domain(item)
        if domain is None:
            raise IdentityConfigError(
                f"{what}.domains entry {item!r} must be a DNS domain"
            )
        domains.add(domain)
    return frozenset(recipients), frozenset(domains)


def _parse_allowlist(raw: Any) -> tuple[frozenset[str], frozenset[str]]:
    if raw is None:
        return frozenset(), frozenset()
    body = _require_mapping(raw, "policy.allowlist")
    _reject_secrets(body, "policy.allowlist")
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _ALLOWLIST_ALLOWED_KEYS
    )
    if unknown:
        raise IdentityConfigError(
            f"policy.allowlist has unsupported fields {unknown}. "
            "Allowed: recipients, domains."
        )
    recipients: set[str] = set()
    for item in _string_list(body.get("recipients"), "policy.allowlist.recipients"):
        if item == "*":
            raise IdentityConfigError(
                "wildcard * is not a recipient policy mode or list entry"
            )
        email = _normalize_email(item)
        if email is None:
            raise IdentityConfigError(
                f"policy.allowlist.recipients entry {item!r} must be an email address"
            )
        recipients.add(email)
    domains: set[str] = set()
    for item in _string_list(body.get("domains"), "policy.allowlist.domains"):
        if item == "*":
            raise IdentityConfigError(
                "wildcard * is not a recipient policy mode or list entry"
            )
        domain = _normalize_domain(item)
        if domain is None:
            raise IdentityConfigError(
                f"policy.allowlist.domains entry {item!r} must be a DNS domain"
            )
        domains.add(domain)
    return frozenset(recipients), frozenset(domains)


def _parse_daily_quota(raw: Any) -> tuple[int, dict[str, int]]:
    if raw is None:
        return 0, {}
    body = _require_mapping(raw, "policy.daily_quota")
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _QUOTA_ALLOWED_KEYS
    )
    if unknown:
        raise IdentityConfigError(
            f"policy.daily_quota has unsupported fields {unknown}. "
            "Allowed: default, agents."
        )
    default = _non_negative_int(body.get("default"), "policy.daily_quota.default")
    agents_raw = body.get("agents")
    agent_quotas: dict[str, int] = {}
    if agents_raw is None:
        return default, agent_quotas
    agents_body = _require_mapping(agents_raw, "policy.daily_quota.agents")
    for name, value in agents_body.items():
        principal = _principal_key(str(name))
        if not principal:
            raise IdentityConfigError("policy.daily_quota.agents keys must not be empty")
        agent_quotas[principal] = _non_negative_int(
            value, f"policy.daily_quota.agents.{name}"
        )
    return default, agent_quotas


def _parse_provisioning(raw: Any) -> ProvisioningConfig:
    """Parse ``policy.provisioning``. Missing section stays disabled (fail-closed)."""
    if raw is None:
        return ProvisioningConfig()
    body = _require_mapping(raw, "policy.provisioning")
    _reject_secrets(body, "policy.provisioning")
    unknown = sorted(
        str(key).strip()
        for key in body
        if str(key).strip().lower() not in _PROVISIONING_ALLOWED_KEYS
    )
    if unknown:
        raise IdentityConfigError(
            f"policy.provisioning has unsupported fields {unknown}. "
            "Allowed: enabled, agents, mailbox, alias_domain, alias_provider, "
            "transport, send_mode, allowed_sites."
        )
    enabled = body.get("enabled", False)
    if not isinstance(enabled, bool):
        raise IdentityConfigError("policy.provisioning.enabled must be a boolean")
    agents = frozenset(
        _principal_key(item)
        for item in _string_list(body.get("agents"), "policy.provisioning.agents")
    )
    mailbox = _optional_name(body.get("mailbox"), "policy.provisioning.mailbox")
    alias_domain = _optional_name(body.get("alias_domain"), "policy.provisioning.alias_domain")
    if alias_domain is not None:
        domain = _normalize_domain(alias_domain)
        if domain is None:
            raise IdentityConfigError(
                f"policy.provisioning.alias_domain {alias_domain!r} must be a DNS domain"
            )
        alias_domain = domain
    alias_provider = _optional_name(
        body.get("alias_provider"), "policy.provisioning.alias_provider"
    )
    transport = _optional_name(body.get("transport"), "policy.provisioning.transport")
    send_mode_raw = body.get("send_mode")
    if send_mode_raw is None or send_mode_raw == "":
        send_mode = "allow"
    else:
        send_mode = str(send_mode_raw).strip().lower()
        if send_mode not in {"allow", "reply-only", "new-thread", "read-only"}:
            raise IdentityConfigError(
                "policy.provisioning.send_mode must be one of allow, reply-only, "
                f"new-thread, read-only; got {send_mode_raw!r}"
            )
    sites: set[str] = set()
    for item in _string_list(body.get("allowed_sites"), "policy.provisioning.allowed_sites"):
        domain = _normalize_domain(item)
        if domain is None:
            raise IdentityConfigError(
                f"policy.provisioning.allowed_sites entry {item!r} must be a DNS domain"
            )
        sites.add(domain)
    key_strategy_raw = body.get("key_strategy")
    if key_strategy_raw is None or key_strategy_raw == "":
        key_strategy = PROVISION_KEY_REGISTRABLE_DOMAIN
    else:
        key_strategy = str(key_strategy_raw).strip().lower()
        if key_strategy != PROVISION_KEY_REGISTRABLE_DOMAIN:
            raise IdentityConfigError(
                "policy.provisioning.key_strategy must be "
                f"{PROVISION_KEY_REGISTRABLE_DOMAIN!r}; got {key_strategy_raw!r}"
            )
    separation_sites = _parse_provision_overrides(body.get("overrides"))
    if enabled:
        if not mailbox:
            raise IdentityConfigError(
                "policy.provisioning.mailbox is required when provisioning.enabled is true"
            )
        if not alias_domain:
            raise IdentityConfigError(
                "policy.provisioning.alias_domain is required when provisioning.enabled is true"
            )
    return ProvisioningConfig(
        enabled=enabled,
        agents=agents,
        mailbox=mailbox,
        alias_domain=alias_domain,
        alias_provider=alias_provider,
        transport=transport,
        send_mode=send_mode,
        allowed_sites=frozenset(sites),
        key_strategy=key_strategy,
        separation_sites=separation_sites,
    )


def _parse_provision_overrides(raw: Any) -> frozenset[str]:
    """Parse ``policy.provisioning.overrides``: registrable domains that permit
    explicit same-domain separation. Missing/empty means no exceptions."""
    if raw is None:
        return frozenset()
    if not isinstance(raw, list):
        raise IdentityConfigError("policy.provisioning.overrides must be a list")
    sites: set[str] = set()
    for item in raw:
        body = _require_mapping(item, "policy.provisioning.overrides entry")
        unknown = sorted(
            str(key).strip()
            for key in body
            if str(key).strip().lower() not in _OVERRIDE_ALLOWED_KEYS
        )
        if unknown:
            raise IdentityConfigError(
                f"policy.provisioning.overrides entry has unsupported fields {unknown}. "
                "Allowed: site, separation."
            )
        domain = _normalize_domain(str(body.get("site") or ""))
        if domain is None:
            raise IdentityConfigError(
                "policy.provisioning.overrides entry site must be a DNS domain"
            )
        separation = str(body.get("separation") or "").strip().lower()
        if separation != PROVISION_SEPARATION_PER_ACCOUNT:
            raise IdentityConfigError(
                "policy.provisioning.overrides entry separation must be "
                f"{PROVISION_SEPARATION_PER_ACCOUNT!r}; got {body.get('separation')!r}"
            )
        sites.add(domain)
    return frozenset(sites)


def _optional_name(raw: Any, what: str) -> str | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, (bool, int, float, dict, list)):
        raise IdentityConfigError(f"{what} must be a string")
    text = str(raw).strip()
    return text or None


def _string_list(raw: Any, what: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise IdentityConfigError(f"{what} must be a list of strings")
    items: list[str] = []
    for item in raw:
        if item is None or isinstance(item, (bool, int, float, dict, list)):
            raise IdentityConfigError(f"{what} entries must be strings")
        text = str(item).strip()
        if not text:
            raise IdentityConfigError(f"{what} entries must not be empty")
        items.append(text)
    return items


def _non_negative_int(value: Any, what: str) -> int:
    if value is None:
        return 0
    if isinstance(value, bool) or not isinstance(value, int):
        raise IdentityConfigError(f"{what} must be a non-negative integer")
    if value < 0:
        raise IdentityConfigError(f"{what} must be a non-negative integer")
    return value


def normalize_email(value: str) -> str | None:
    """Public email normalization used by selection and generation."""
    return _normalize_email(value)


def normalize_domain(value: str) -> str | None:
    """Public DNS-domain normalization used by selection and generation."""
    return _normalize_domain(value)


def _normalize_email(value: str) -> str | None:
    text = (value or "").strip().lower()
    if text.count("@") != 1:
        return None
    local, _, domain = text.partition("@")
    if not local or _normalize_domain(domain) is None:
        return None
    return f"{local}@{_normalize_domain(domain)}"


def _normalize_domain(value: str) -> str | None:
    text = (value or "").strip().lower().lstrip("@").rstrip(".")
    if not text or " " in text or "/" in text or "@" in text:
        return None
    labels = text.split(".")
    if any(not label or label.startswith("-") or label.endswith("-") for label in labels):
        return None
    return text
