"""INTERNAL orchestration: prepare_send_transport.

Not an Agent API. Reverse-alias addresses must not leak into tool results
or model context. The Agent-facing contract is ``send_mail`` /
``reply_thread``. ``send_mail`` internalizes this function (SlctlSession
contact create/reuse) and never returns the reverse alias on the Agent
result. The Agent → prepare-send → Gmail path is a **deprecated
transitional** operator hook, not the product contract.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aliaster.alias_provider import InternalAliasRef
from aliaster.cases import CaseStore
from aliaster.exceptions import SendPolicyDenied
from aliaster.gateway import OPERATION_SEND, PolicyGateway
from aliaster.identities import Identity, IdentityMap, load_identities, resolve_identity
from aliaster.slctl.session import SlctlSession

# Reverse-alias addresses are the SimpleLogin hop Gmail must To:.
# Agents should keep speaking identity + recipient, not this address.
REVERSE_ALIAS_IS_INTERNAL = True


@dataclass
class PrepareSendResult:
    """INTERNAL handoff after ensuring a reverse-alias channel exists.

    ``reverse_alias_address`` is an **internal transport detail** for the
    Gmail ``To:`` field on a trusted operator machine. Default
    :meth:`to_dict` **omits** it so the value cannot leak into Agent /
    LLM tool results. ``repr`` / ``str`` also omit the address; the
    attribute stays available for trusted in-process callers.
    """

    identity: str
    alias: str
    recipient: str
    reverse_alias_address: str = field(repr=False)
    existed: bool
    mailbox: str
    contact_id: int | None = None
    case_id: str | None = None

    def to_dict(self, *, include_transport: bool = False) -> dict[str, Any]:
        """Serialize for operators / scripts.

        Default omits ``reverse_alias_address``. Pass
        ``include_transport=True`` only on a trusted machine that will
        feed Gmail; never wire that payload as an LLM tool result.
        """
        data: dict[str, Any] = {
            "identity": self.identity,
            "alias": self.alias,
            "recipient": self.recipient,
            "existed": self.existed,
            "mailbox": self.mailbox,
            "contact_id": self.contact_id,
            "case_id": self.case_id,
            "reverse_alias_internal": REVERSE_ALIAS_IS_INTERNAL,
        }
        if include_transport:
            data["reverse_alias_address"] = self.reverse_alias_address
        return data


def prepare_send_transport(
    identity: str,
    recipient: str,
    *,
    session: SlctlSession,
    mapping: IdentityMap | None = None,
    case_store: CaseStore | None = None,
    case_id: str | None = None,
    dotenv_path: Path | None = None,
) -> PrepareSendResult:
    """INTERNAL: resolve ``identity``, create/reuse the SL contact.

    SimpleLogin writes go through ``session.create_contact`` (never a bare
    client). Gmail OAuth send is **not** performed here. Do not expose
    this function as an Agent tool; the Agent-facing API is ``send_mail``.
    """
    to = (recipient or "").strip()
    if not to or "@" not in to:
        raise ValueError("recipient must be an email address")

    table = mapping if mapping is not None else load_identities(dotenv_path=dotenv_path)
    table.ensure_overlay(case_store)
    resolved: Identity = resolve_identity(identity, table, require_usable=True)
    decision = PolicyGateway(table).assert_identity_policy(OPERATION_SEND, resolved)
    if not decision.allowed:
        raise SendPolicyDenied(decision.reason, policy_code=decision.code)
    provider = table.alias_provider_for(resolved, session=session)
    route = provider.bind_correspondent(InternalAliasRef.from_identity(resolved), to)
    try:
        contact_id_int = int(route.provider_contact_id) if route.provider_contact_id is not None else None
    except (TypeError, ValueError):
        contact_id_int = None

    result = PrepareSendResult(
        identity=resolved.name,
        alias=resolved.alias,
        recipient=to,
        reverse_alias_address=str(route.transport_address or ""),
        existed=bool(route.existed),
        mailbox=resolved.mailbox,
        contact_id=contact_id_int,
        case_id=(case_id.strip() if case_id else None) or None,
    )
    if result.case_id and case_store is not None:
        case_store.upsert(
            result.case_id,
            identity=result.identity,
            recipient=result.recipient,
            reverse_alias=result.reverse_alias_address or None,
            simplelogin_contact_id=result.contact_id,
        )
    return result
