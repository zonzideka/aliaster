"""Identity Registry: service-owned Identity aggregates and resolution.

YAML ``identities:`` is the compatibility/bootstrap source. Runtime
lifecycle overlay (state/version/link) lives in the Case SQLite store so
transitions survive process restart. ``identities.example.yaml`` is never
a runtime fallback.

Agent-facing views expose only the stable logical name and lifecycle
status. AliasProvider / mailbox / transport selectors, correspondent
routes, vendor ids, reverse aliases, and tokens stay internal.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Iterator, Mapping

from aliaster.agent import assert_agent_payload
from aliaster.exceptions import (
    AliasProviderError,
    IdentityAmbiguousError,
    IdentityConfigError,
    IdentityNotFoundError,
    IdentityUnusableError,
    InvalidLifecycleTransitionError,
    ProviderDeleteDeniedError,
    UnknownIdentityError,
    UnsupportedAliasCapabilityError,
)
from aliaster.alias_provider import (
    AliasCapability,
    AliasProvider,
    AliasProviderCatalog,
    InternalAliasRef,
    required_capabilities,
)
from aliaster.transport import (
    TransportCapability,
    TransportCatalog,
    required_transport_capabilities,
)
from aliaster.lifecycle import (
    AUDIT_BINDING_KEYS,
    LIFECYCLE_STATES,
    STATE_ACTIVE,
    STATE_CREATED,
    STATE_RETIRED,
    STATE_ROTATED,
    is_usable_state,
    normalize_lifecycle_state,
    requires_alias_disable,
    validate_lifecycle_transition,
)
from aliaster.policy import LifecycleConfig

SEND_MODE_REPLY_ONLY = "reply-only"
SEND_MODE_NEW_THREAD = "new-thread"
SEND_MODE_ALLOW = "allow"
SEND_MODE_READ_ONLY = "read-only"
SEND_MODES = frozenset(
    {
        SEND_MODE_REPLY_ONLY,
        SEND_MODE_NEW_THREAD,
        SEND_MODE_ALLOW,
        SEND_MODE_READ_ONLY,
    }
)

# Private provider refs. Never Agent-serializable.
_BINDING_ALLOWED_FIELDS = frozenset({"alias_id", "provider_ref", "provider_account"})
_BINDING_FORBIDDEN_FIELDS = frozenset(
    {
        "reverse_alias",
        "reverse_alias_address",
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
        "contact_id",
        "mailbox_id",
    }
)


def default_identity_id(name: str) -> str:
    """Service-owned id derived from the logical name. Stable across alias rotation."""
    text = (name or "").strip().lower()
    if not text:
        raise IdentityConfigError("identity name must not be empty")
    return f"idn:{text}"


@dataclass(frozen=True)
class IdentityBinding:
    """Private AliasProvider/vendor refs. Never an Agent payload."""

    alias_id: str | None = None
    provider_ref: str | None = None
    provider_account: str | None = None

    def to_agent_dict(self) -> dict[str, Any]:
        raise RuntimeError("identity bindings are not Agent-visible")

    def redacted_keys(self) -> dict[str, str]:
        """Audit-safe: which private refs exist, not their values."""
        present: dict[str, str] = {}
        if self.alias_id:
            present["alias_id"] = "(redacted)"
        if self.provider_ref:
            present["provider_ref"] = "(redacted)"
        if self.provider_account:
            present["provider_account"] = "(redacted)"
        return present


@dataclass(frozen=True)
class RegisteredIdentity:
    """Identity aggregate: logical name, lifecycle, and internal bindings."""

    identity_id: str
    name: str
    alias: str
    mailbox: str
    state: str = STATE_ACTIVE
    version: int = 1
    alias_provider: str | None = None
    transport: str | None = None
    correspondents: tuple[str, ...] = ()
    send_mode: str | None = None
    bindings: IdentityBinding = field(default_factory=IdentityBinding)
    linked_identity_id: str | None = None
    provision_key: str | None = None

    def is_usable(self) -> bool:
        return is_usable_state(self.state) and self.can_activate()

    def can_activate(
        self,
        *,
        capabilities: frozenset[AliasCapability] | None = None,
        transport_capabilities: frozenset[TransportCapability] | None = None,
    ) -> bool:
        """ACTIVE requires alias + mailbox, plus driver capabilities when given."""
        if not (self.alias or "").strip() or "@" not in self.alias:
            return False
        if not (self.mailbox or "").strip():
            return False
        if capabilities is not None:
            if not required_capabilities(self.send_mode) <= capabilities:
                return False
        if transport_capabilities is not None:
            if not required_transport_capabilities(self.send_mode) <= transport_capabilities:
                return False
        return True

    def audit_bindings(self) -> dict[str, Any]:
        """Selectors only — no vendor ids, tokens, or reverse aliases."""
        data: dict[str, Any] = {}
        if self.alias:
            data["alias"] = self.alias
        if self.alias_provider:
            data["alias_provider"] = self.alias_provider
        if self.mailbox:
            data["mailbox"] = self.mailbox
        if self.transport:
            data["transport"] = self.transport
        extra = self.bindings.redacted_keys()
        if extra:
            data["private_refs"] = extra
        leaked = set(data) - set(AUDIT_BINDING_KEYS) - {"private_refs"}
        if leaked:
            raise RuntimeError(f"audit bindings leaked unexpected keys: {sorted(leaked)}")
        return data

    def to_agent_dict(self) -> dict[str, Any]:
        """Agent view: stable logical name and allowed status only."""
        data = {"identity": self.name, "state": self.state}
        assert_agent_payload(data)
        return data

    def with_lifecycle(
        self,
        state: str,
        *,
        version: int | None = None,
        linked_identity_id: str | None = None,
    ) -> RegisteredIdentity:
        kwargs: dict[str, Any] = {"state": state}
        if version is not None:
            kwargs["version"] = version
        if linked_identity_id is not None:
            kwargs["linked_identity_id"] = linked_identity_id
        return replace(self, **kwargs)


class IdentityRegistry:
    """In-process Identity store. YAML bootstrap + optional SQLite overlay."""

    def __init__(
        self,
        records: Iterable[RegisteredIdentity],
        *,
        catalog: AliasProviderCatalog | None = None,
        transports: TransportCatalog | None = None,
        lifecycle: LifecycleConfig | None = None,
    ) -> None:
        items = tuple(records)
        by_id: dict[str, RegisteredIdentity] = {}
        for record in items:
            if record.identity_id in by_id:
                raise IdentityConfigError(
                    f"duplicate identity id {record.identity_id!r} on "
                    f"{by_id[record.identity_id].name} and {record.name}"
                )
            by_id[record.identity_id] = record
        self._by_id = by_id
        self._overlay_applied = False
        self._catalog = catalog if catalog is not None else AliasProviderCatalog()
        self._transports = transports if transports is not None else TransportCatalog()
        self._lifecycle = lifecycle if lifecycle is not None else LifecycleConfig()

    def capabilities_allow_active(self, record: RegisteredIdentity) -> bool:
        """True when bound AliasProvider and MailTransport satisfy send_mode."""
        have = self._catalog.capabilities_for(record.alias_provider)
        have_transport = self._transports.capabilities_for(record.transport)
        return record.can_activate(
            capabilities=have, transport_capabilities=have_transport
        )

    def alias_disable_required(
        self,
        record: RegisteredIdentity,
        target: str,
        *,
        alias_provider: AliasProvider | None = None,
    ) -> bool:
        """True when this transition must call ``disable_alias`` successfully."""
        if not requires_alias_disable(target):
            return False
        have = (
            alias_provider.capabilities()
            if alias_provider is not None
            else self._catalog.capabilities_for(record.alias_provider)
        )
        return AliasCapability.DISABLE_ALIAS in have

    def __iter__(self) -> Iterator[RegisteredIdentity]:
        return iter(self.records())

    def records(self) -> tuple[RegisteredIdentity, ...]:
        return tuple(self._by_id.values())

    def usable_records(self) -> tuple[RegisteredIdentity, ...]:
        return tuple(item for item in self.records() if item.is_usable())

    def get(self, identity_id: str) -> RegisteredIdentity | None:
        return self._by_id.get(identity_id)

    def checkpoint(self) -> dict[str, RegisteredIdentity]:
        """Snapshot in-memory records for compensating a failed multi-transition."""
        return dict(self._by_id)

    def restore_checkpoint(self, snapshot: Mapping[str, RegisteredIdentity]) -> None:
        """Restore in-memory records after a rolled-back Case-store transaction."""
        self._by_id = dict(snapshot)

    def get_by_provision_key(self, provision_key: str) -> RegisteredIdentity | None:
        key = (provision_key or "").strip().lower()
        if not key:
            return None
        hits = [item for item in self._by_id.values() if (item.provision_key or "").lower() == key]
        if len(hits) > 1:
            raise IdentityAmbiguousError(key, names=tuple(item.name for item in hits))
        return hits[0] if hits else None

    def register(self, record: RegisteredIdentity) -> RegisteredIdentity:
        """Insert or replace a runtime Identity. Name/alias collisions fail closed."""
        for other in self._by_id.values():
            if other.identity_id == record.identity_id:
                continue
            if other.name.lower() == record.name.lower():
                raise IdentityAmbiguousError(
                    record.name, names=(other.name, record.name)
                )
            if other.alias.lower() == record.alias.lower():
                raise IdentityConfigError(
                    f"duplicate alias {record.alias} on {other.name} and {record.name}"
                )
            if (
                record.provision_key
                and other.provision_key
                and other.provision_key == record.provision_key
            ):
                raise IdentityAmbiguousError(
                    record.provision_key, names=(other.name, record.name)
                )
        self._by_id[record.identity_id] = record
        return record

    def overlay_from_store(self, store: Any) -> None:
        """Apply persisted lifecycle overlay. Missing rows keep YAML bootstrap state.

        Same ``identity_id`` is the same Identity: YAML fields stay, SQLite
        lifecycle state overlays. Persisted rows with a new ``identity_id``
        go through :meth:`register` so alias / name / provision_key
        collisions with YAML (or other persisted) Identities fail closed
        instead of producing two ACTIVE records that share an alias.
        """
        loader = getattr(store, "list_identity_records", None)
        if callable(loader):
            for row in loader():
                record = identity_record_from_row(row)
                if record.identity_id in self._by_id:
                    continue
                try:
                    self.register(record)
                except (IdentityAmbiguousError, IdentityConfigError) as exc:
                    raise IdentityConfigError(
                        f"persisted identity {record.name!r} collides with a "
                        "YAML or already-loaded Identity (alias, name, "
                        "provision_key, or identity_id)"
                    ) from exc
        getter = getattr(store, "get_identity_state", None)
        if not callable(getter):
            self._overlay_applied = True
            return
        for record in list(self._by_id.values()):
            row = getter(record.identity_id)
            if not row:
                continue
            state = normalize_lifecycle_state(row.get("state"))
            if state not in LIFECYCLE_STATES:
                raise IdentityConfigError(
                    f"persisted lifecycle state for {record.name!r} is invalid"
                )
            try:
                version = int(row.get("version") or record.version)
            except (TypeError, ValueError) as exc:
                raise IdentityConfigError(
                    f"persisted identity version for {record.name!r} is invalid"
                ) from exc
            linked = row.get("linked_identity_id") or None
            self._by_id[record.identity_id] = record.with_lifecycle(
                state, version=version, linked_identity_id=linked
            )
        self._overlay_applied = True

    def ensure_overlay(self, store: Any | None = None) -> None:
        """Apply the lifecycle overlay so ACTIVE checks cannot skip SQLite state.

        If ``store`` is passed, always re-read it. Otherwise overlay the default
        cases DB when that file already exists. Missing default DB is YAML-only
        (this method never creates a cases file just to overlay).
        """
        if store is not None:
            self.overlay_from_store(store)
            return
        if self._overlay_applied:
            return
        from aliaster.cases import CaseStore, default_cases_path

        path = default_cases_path()
        if path.is_file():
            with CaseStore(path) as overlay_store:
                self.overlay_from_store(overlay_store)
            return
        self._overlay_applied = True

    def resolve(
        self,
        name_or_alias: str,
        *,
        require_usable: bool = False,
    ) -> RegisteredIdentity:
        """Return exactly one Identity or fail closed.

        Logical name is preferred. Alias match is accepted for operator /
        migration paths. Zero hits → ``identity_not_found``. Name of A plus
        alias of B → ``identity_ambiguous``. Unusable + ``require_usable``
        → ``identity_unusable`` (never silently replaced).
        """
        if require_usable:
            self.ensure_overlay()
        needle = (name_or_alias or "").strip()
        if not needle:
            raise UnknownIdentityError("identity name is empty")
        key = needle.lower()
        hits: list[RegisteredIdentity] = []
        seen: set[str] = set()
        for record in self.records():
            matched = record.name.lower() == key or record.alias.lower() == key
            if matched and record.identity_id not in seen:
                seen.add(record.identity_id)
                hits.append(record)
        if not hits:
            known = ", ".join(item.name for item in self.records()) or "(none)"
            aliases = ", ".join(item.alias for item in self.records()) or "(none)"
            raise IdentityNotFoundError(
                f"unknown identity {needle!r}. Known names: {known}. Known aliases: {aliases}."
            )
        if len(hits) > 1:
            raise IdentityAmbiguousError(
                needle, names=tuple(item.name for item in hits)
            )
        found = hits[0]
        if require_usable and (
            not found.is_usable() or not self.capabilities_allow_active(found)
        ):
            raise IdentityUnusableError(found.name, found.state)
        return found

    def transition(
        self,
        identity_id: str,
        target: str,
        *,
        agent: str,
        reason: str,
        store: Any,
        linked_identity_id: str | None = None,
        alias_provider: AliasProvider | None = None,
    ) -> RegisteredIdentity:
        """Validated, attributed lifecycle change. Requires a durable store.

        State write and audit event are one transaction. In-memory state is
        updated only after that commit, so a partial failure cannot leave
        SQLite and the Registry diverged. ACTIVE requires alias-provider
        and mail-transport capabilities.

        COMPROMISED / DISABLED are fail-closed on alias disable: when the
        bound driver advertises DISABLE_ALIAS, ``alias_provider`` must be
        supplied and ``disable_alias`` must succeed *before* persist. A
        missing provider or a failed disable does not claim the transition
        succeeded. Disable-then-persist leaves a narrow window if persist
        later fails (vendor alias already off, Registry still prior state);
        retry is safe because disable is idempotent. ROTATED replacement
        bindings are still not verified here.
        """
        principal = (agent or "").strip()
        if not principal:
            raise InvalidLifecycleTransitionError(
                "(unknown)", target, detail="agent is required for a lifecycle transition"
            )
        why = (reason or "").strip()
        if not why:
            raise InvalidLifecycleTransitionError(
                "(unknown)", target, detail="reason is required for a lifecycle transition"
            )
        if store is None or not hasattr(store, "record_identity_event"):
            raise InvalidLifecycleTransitionError(
                "(unknown)", target, detail="identity store is required for a lifecycle transition"
            )
        current = self._by_id.get(identity_id)
        if current is None:
            raise IdentityNotFoundError(f"unknown identity id {identity_id!r}")
        dst = normalize_lifecycle_state(target)
        validate_lifecycle_transition(current.state, dst)
        if dst == STATE_ACTIVE:
            if not current.can_activate():
                raise IdentityConfigError(
                    f"identity {current.name!r} cannot become ACTIVE without alias and mailbox bindings"
                )
            if not self.capabilities_allow_active(current):
                raise IdentityConfigError(
                    f"identity {current.name!r} cannot become ACTIVE: "
                    "lacks required capabilities"
                )
        if requires_alias_disable(dst):
            self._disable_alias_for_transition(current, alias_provider)
        linked = (linked_identity_id or current.linked_identity_id or "").strip() or None
        updated = current.with_lifecycle(
            dst, version=current.version + 1, linked_identity_id=linked
        )
        upsert = getattr(store, "upsert_identity_state", None)

        def _persist() -> None:
            if callable(upsert):
                upsert(
                    identity_id,
                    state=updated.state,
                    version=updated.version,
                    linked_identity_id=updated.linked_identity_id,
                )
            store.record_identity_event(
                identity_id,
                event_type="lifecycle_transition",
                agent=principal,
                from_state=current.state,
                to_state=updated.state,
                reason=why,
                affected_bindings=updated.audit_bindings(),
            )

        tx = getattr(store, "transaction", None)
        if callable(tx):
            with tx():
                _persist()
        else:
            _persist()
        self._by_id[identity_id] = updated
        self._overlay_applied = True
        return updated

    def _disable_alias_for_transition(
        self,
        current: RegisteredIdentity,
        alias_provider: AliasProvider | None,
    ) -> None:
        """Cut forwarding before persist. Skip only when DISABLE_ALIAS is absent.

        If the catalog (or the passed driver) advertises DISABLE_ALIAS, a
        missing driver is fail-closed: we must not mark COMPROMISED/DISABLED
        while the alias can still receive mail.
        """
        if alias_provider is not None:
            have = alias_provider.capabilities()
        else:
            have = self._catalog.capabilities_for(current.alias_provider)
        if AliasCapability.DISABLE_ALIAS not in have:
            return
        if alias_provider is None:
            raise AliasProviderError(
                "alias provider is required to disable the alias for "
                "COMPROMISED/DISABLED; transition did not run"
            )
        alias_provider.disable_alias(InternalAliasRef.from_identity(current))

    def rotate_to_new_identity(
        self,
        identity_id: str,
        *,
        new_name: str,
        new_alias: str,
        agent: str,
        reason: str,
        store: Any,
    ) -> tuple[RegisteredIdentity, RegisteredIdentity]:
        """Rotate ``identity_id`` to a brand-new linked Identity (decision 1).

        Gated by ``policy.lifecycle.rotation.new_identity_on_rotate``. The old
        Identity moves to ROTATED (same edge rules: reachable from DISABLED)
        and links to the new one; the new Identity is CREATED, inherits the
        old mailbox/provider/transport/send_mode, takes the operator-supplied
        fresh logical name and alias, and links back. Correspondents are not
        carried over (a fresh, unlinkable Identity). The new alias is
        activated/provisioned separately. Both writes and both audit events
        (``rotate_new_identity`` on the old, ``rotate_created`` on the new)
        commit in one transaction; in-memory state updates only after commit.

        Returns ``(old_rotated, new_created)``.
        """
        principal = (agent or "").strip()
        why = (reason or "").strip()
        if not principal:
            raise InvalidLifecycleTransitionError(
                "(unknown)", STATE_ROTATED,
                detail="agent is required for a lifecycle transition",
            )
        if not why:
            raise InvalidLifecycleTransitionError(
                "(unknown)", STATE_ROTATED,
                detail="reason is required for a lifecycle transition",
            )
        if store is None or not hasattr(store, "record_identity_event"):
            raise InvalidLifecycleTransitionError(
                "(unknown)", STATE_ROTATED,
                detail="identity store is required for a lifecycle transition",
            )
        if not self._lifecycle.rotation.new_identity_on_rotate:
            raise InvalidLifecycleTransitionError(
                "(unknown)", STATE_ROTATED,
                detail=(
                    "new-identity rotation is disabled "
                    "(policy.lifecycle.rotation.new_identity_on_rotate is false)"
                ),
            )
        current = self._by_id.get(identity_id)
        if current is None:
            raise IdentityNotFoundError(f"unknown identity id {identity_id!r}")
        validate_lifecycle_transition(current.state, STATE_ROTATED)
        name = (new_name or "").strip()
        alias = (new_alias or "").strip()
        if not name:
            raise IdentityConfigError("new identity name is required for rotation")
        if not alias or "@" not in alias:
            raise IdentityConfigError("new identity alias must be an email address")
        new_id = default_identity_id(name)
        new_record = RegisteredIdentity(
            identity_id=new_id,
            name=name,
            alias=alias,
            mailbox=current.mailbox,
            state=STATE_CREATED,
            version=1,
            alias_provider=current.alias_provider,
            transport=current.transport,
            correspondents=(),
            send_mode=current.send_mode,
            linked_identity_id=current.identity_id,
        )
        self._assert_new_identity_available(new_record)

        rotated = current.with_lifecycle(
            STATE_ROTATED,
            version=current.version + 1,
            linked_identity_id=new_id,
        )

        def _persist() -> None:
            upsert_record = getattr(store, "upsert_identity_record", None)
            if callable(upsert_record):
                upsert_record(
                    new_id,
                    provision_key=new_id,
                    name=new_record.name,
                    alias=new_record.alias,
                    mailbox=new_record.mailbox,
                    alias_provider=new_record.alias_provider,
                    transport=new_record.transport,
                    correspondents=new_record.correspondents,
                    send_mode=new_record.send_mode,
                )
            upsert_state = getattr(store, "upsert_identity_state", None)
            if callable(upsert_state):
                upsert_state(
                    new_id,
                    state=new_record.state,
                    version=new_record.version,
                    linked_identity_id=new_record.linked_identity_id,
                )
                upsert_state(
                    identity_id,
                    state=rotated.state,
                    version=rotated.version,
                    linked_identity_id=rotated.linked_identity_id,
                )
            store.record_identity_event(
                new_id,
                event_type="rotate_created",
                agent=principal,
                from_state=None,
                to_state=new_record.state,
                reason=why,
                affected_bindings=new_record.audit_bindings(),
            )
            store.record_identity_event(
                identity_id,
                event_type="rotate_new_identity",
                agent=principal,
                from_state=current.state,
                to_state=rotated.state,
                reason=why,
                affected_bindings=rotated.audit_bindings(),
            )

        tx = getattr(store, "transaction", None)
        if callable(tx):
            with tx():
                _persist()
        else:
            _persist()
        self._by_id[new_id] = new_record
        self._by_id[identity_id] = rotated
        self._overlay_applied = True
        return rotated, new_record

    def _assert_new_identity_available(self, record: RegisteredIdentity) -> None:
        """Fail closed if the rotated Identity's id / name / alias collide."""
        for other in self._by_id.values():
            if other.identity_id == record.identity_id:
                raise IdentityConfigError(
                    f"rotation target id {record.identity_id!r} already exists"
                )
            if other.name.lower() == record.name.lower():
                raise IdentityAmbiguousError(
                    record.name, names=(other.name, record.name)
                )
            if other.alias.lower() == record.alias.lower():
                raise IdentityConfigError(
                    f"duplicate alias {record.alias} on {other.name} and {record.name}"
                )

    def ensure_provider_delete_allowed(
        self,
        record: RegisteredIdentity,
        *,
        admin: bool,
        alias_provider: AliasProvider | None = None,
    ) -> None:
        """Session-free preconditions for an irreversible provider alias delete.

        Fails closed unless provider delete is enabled, an administrative
        grant is present (when required), the Identity is RETIRED, and the
        bound driver advertises ``DELETE_ALIAS``. Retention-window and
        unreconciled-operation checks need the store and run in
        :meth:`delete_provider_alias`. Callers may run this first to avoid
        opening a provider session for a request that will be denied anyway.
        """
        cfg = self._lifecycle.provider_delete
        if not cfg.enabled:
            raise ProviderDeleteDeniedError(
                "provider alias delete is disabled "
                "(policy.lifecycle.provider_delete.enabled is false)"
            )
        if cfg.require_admin_grant and not admin:
            raise ProviderDeleteDeniedError(
                "provider alias delete requires an administrative grant"
            )
        if normalize_lifecycle_state(record.state) != STATE_RETIRED:
            raise ProviderDeleteDeniedError(
                "provider alias delete requires the identity to be RETIRED first"
            )
        have = (
            alias_provider.capabilities()
            if alias_provider is not None
            else self._catalog.capabilities_for(record.alias_provider)
        )
        if AliasCapability.DELETE_ALIAS not in have:
            driver = getattr(alias_provider, "driver", None) or record.alias_provider
            raise UnsupportedAliasCapabilityError(
                [AliasCapability.DELETE_ALIAS], driver=driver
            )

    def delete_provider_alias(
        self,
        identity_id: str,
        *,
        agent: str,
        reason: str,
        store: Any,
        alias_provider: AliasProvider,
        admin: bool = False,
        clock: Callable[[], datetime] | None = None,
    ) -> RegisteredIdentity:
        """Irreversibly delete the RETIRED Identity's provider-side alias.

        Fail-closed and administrative. Order of checks (all before any
        provider side effect): attribution, ``provider_delete.enabled``,
        admin grant, RETIRED state, ``DELETE_ALIAS`` capability,
        no-unreconciled-operations, and elapsed retention window. Only then
        is ``delete_alias`` called, followed by a durable ``provider_delete``
        audit event in one transaction. Lifecycle state stays RETIRED; the
        Identity record and its audit trail remain. Provider delete is
        idempotent, so a retry after a persist failure converges.
        """
        principal = (agent or "").strip()
        if not principal:
            raise ProviderDeleteDeniedError(
                "agent is required for a provider alias delete"
            )
        why = (reason or "").strip()
        if not why:
            raise ProviderDeleteDeniedError(
                "reason is required for a provider alias delete"
            )
        if store is None or not hasattr(store, "record_identity_event"):
            raise ProviderDeleteDeniedError(
                "identity store is required for a provider alias delete"
            )
        current = self._by_id.get(identity_id)
        if current is None:
            raise IdentityNotFoundError(f"unknown identity id {identity_id!r}")
        if alias_provider is None:
            raise ProviderDeleteDeniedError(
                "alias provider is required to delete the alias"
            )
        self.ensure_provider_delete_allowed(
            current, admin=admin, alias_provider=alias_provider
        )
        cfg = self._lifecycle.provider_delete
        if cfg.block_if_unreconciled:
            checker = getattr(store, "has_unreconciled_operations", None)
            if callable(checker) and checker(identity_id):
                raise ProviderDeleteDeniedError(
                    "provider alias delete blocked: unreconciled outbox "
                    "operations still reference this identity"
                )
        min_days = self._lifecycle.retention.min_days
        if cfg.min_retention_elapsed and min_days > 0:
            retired_at = None
            getter = getattr(store, "retired_at", None)
            if callable(getter):
                retired_at = getter(identity_id)
            if not self._retention_elapsed(retired_at, min_days, clock):
                raise ProviderDeleteDeniedError(
                    "provider alias delete blocked: the retention window of "
                    f"{min_days} day(s) since RETIRED has not elapsed"
                )
        alias_provider.delete_alias(InternalAliasRef.from_identity(current))

        def _persist() -> None:
            store.record_identity_event(
                identity_id,
                event_type="provider_delete",
                agent=principal,
                from_state=current.state,
                to_state=current.state,
                reason=why,
                affected_bindings=current.audit_bindings(),
            )

        tx = getattr(store, "transaction", None)
        if callable(tx):
            with tx():
                _persist()
        else:
            _persist()
        return current

    @staticmethod
    def _retention_elapsed(
        retired_at: str | None,
        min_days: int,
        clock: Callable[[], datetime] | None,
    ) -> bool:
        """True only when at least ``min_days`` passed since ``retired_at``.

        A missing or unparseable timestamp fails closed (returns ``False``):
        we cannot prove the window elapsed, so the delete is denied.
        """
        if not retired_at:
            return False
        try:
            retired_dt = datetime.fromisoformat(retired_at)
        except (TypeError, ValueError):
            return False
        if retired_dt.tzinfo is None:
            retired_dt = retired_dt.replace(tzinfo=timezone.utc)
        now = (clock or (lambda: datetime.now(timezone.utc)))()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        return (now - retired_dt) >= timedelta(days=min_days)


def parse_identity_binding(raw: Any, *, identity_name: str) -> IdentityBinding:
    """Parse private ``bindings:`` mapping. Secrets and reverse aliases fail closed."""
    if raw is None:
        return IdentityBinding()
    if not isinstance(raw, dict):
        raise IdentityConfigError(f"identities.{identity_name}.bindings must be a mapping")
    lowered = {str(key).strip().lower() for key in raw}
    secrets = sorted(lowered & _BINDING_FORBIDDEN_FIELDS)
    if secrets:
        raise IdentityConfigError(
            f"identities.{identity_name}.bindings must not contain {secrets}. "
            "Vendor ids belong under alias_id/provider_ref; tokens never belong in YAML."
        )
    unknown = sorted(
        str(key).strip()
        for key in raw
        if str(key).strip().lower() not in _BINDING_ALLOWED_FIELDS
    )
    if unknown:
        raise IdentityConfigError(
            f"identities.{identity_name}.bindings has unsupported fields {unknown}. "
            "Allowed: alias_id, provider_ref, provider_account."
        )
    alias_id = _optional_scalar(raw.get("alias_id"), f"identities.{identity_name}.bindings.alias_id")
    provider_ref = _optional_scalar(
        raw.get("provider_ref"), f"identities.{identity_name}.bindings.provider_ref"
    )
    provider_account = _optional_scalar(
        raw.get("provider_account"),
        f"identities.{identity_name}.bindings.provider_account",
    )
    return IdentityBinding(
        alias_id=alias_id,
        provider_ref=provider_ref,
        provider_account=provider_account,
    )


def parse_send_mode(raw: Any, *, identity_name: str) -> str | None:
    if raw is None:
        return None
    mode = str(raw).strip().lower()
    if mode not in SEND_MODES:
        raise IdentityConfigError(
            f"identities.{identity_name}.send_mode must be one of "
            f"{sorted(SEND_MODES)}; got {raw!r}"
        )
    return mode


def coerce_send_mode(raw: str | None) -> str | None:
    """Canonical send_mode for runtime decisions.

    Missing/empty defaults to ``allow`` (same as capability checks).
    Unknown values return ``None`` so the Policy Gateway can fail closed
    instead of guessing another mode. ``read-only`` is a first-class mode:
    READ is allowed, SEND/REPLY are denied.
    """
    if raw is None or not str(raw).strip():
        return SEND_MODE_ALLOW
    mode = str(raw).strip().lower()
    if mode not in SEND_MODES:
        return None
    return mode


def parse_correspondents(raw: Any, *, identity_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise IdentityConfigError(
            f"identities.{identity_name}.correspondents must be a list of email addresses"
        )
    seen: dict[str, str] = {}
    items: list[str] = []
    for item in raw:
        if item is None or isinstance(item, (bool, int, float, dict, list)):
            raise IdentityConfigError(
                f"identities.{identity_name}.correspondents entries must be strings"
            )
        text = str(item).strip()
        if not text or "@" not in text:
            raise IdentityConfigError(
                f"identities.{identity_name}.correspondents entry {item!r} must be an email address"
            )
        key = text.lower()
        if key in seen:
            raise IdentityConfigError(
                f"identities.{identity_name}.correspondents duplicate {text}"
            )
        seen[key] = text
        items.append(text)
    return tuple(items)


def parse_lifecycle_state(raw: Any, *, identity_name: str) -> str:
    if raw is None or raw == "":
        return STATE_ACTIVE
    state = normalize_lifecycle_state(str(raw))
    if state not in LIFECYCLE_STATES:
        raise IdentityConfigError(
            f"identities.{identity_name}.state must be one of "
            f"{sorted(LIFECYCLE_STATES)}; got {raw!r}"
        )
    return state


def parse_version(raw: Any, *, identity_name: str) -> int:
    if raw is None or raw == "":
        return 1
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        raise IdentityConfigError(
            f"identities.{identity_name}.version must be a positive integer"
        )
    return raw


def _optional_scalar(value: Any, what: str) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, (dict, list, bool)):
        raise IdentityConfigError(f"{what} must be a string or number")
    text = str(value).strip()
    return text or None


def identity_record_from_row(row: dict[str, Any]) -> RegisteredIdentity:
    """Rebuild a Registry Identity from a persisted identity_records row."""
    name = str(row.get("name") or "").strip()
    if not name:
        raise IdentityConfigError("persisted identity record is missing name")
    identity_id = str(row.get("identity_id") or default_identity_id(name)).strip()
    alias = str(row.get("alias") or "").strip()
    mailbox = str(row.get("mailbox") or "").strip()
    correspondents = tuple(row.get("correspondents") or ())
    bindings_raw = row.get("bindings") if isinstance(row.get("bindings"), dict) else None
    bindings = parse_identity_binding(bindings_raw, identity_name=name)
    send_mode = row.get("send_mode")
    if send_mode:
        send_mode = parse_send_mode(send_mode, identity_name=name)
    else:
        send_mode = None
    return RegisteredIdentity(
        identity_id=identity_id,
        name=name,
        alias=alias,
        mailbox=mailbox,
        state=STATE_CREATED,
        version=1,
        alias_provider=str(row.get("alias_provider") or "").strip() or None,
        transport=str(row.get("transport") or "").strip() or None,
        correspondents=tuple(str(item) for item in correspondents),
        send_mode=send_mode,
        bindings=bindings,
        provision_key=str(row.get("provision_key") or "").strip() or None,
    )
