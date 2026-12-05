"""Independent one-shot mail execution using Aliaster's policy and outbox.

MCP is an optional adapter over these same operations. No host registration,
health record, or template onboarding is needed for standalone configuration.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from aliaster.agent import (
    GetThreadIntent, ReplyThreadIntent, SearchMailIntent, SendMailIntent,
    agent_error_dict, assert_agent_payload,
)
from aliaster.alias_provider import open_alias_session
from aliaster.capabilities import claimed_capabilities
from aliaster.cases import CaseStore
from aliaster.credential_files import apply_credential_files_to_environ
from aliaster.exceptions import IdentityConfigError, IdentityError, SendPolicyDenied
from aliaster.gmail import GmailClient
from aliaster.identities import IdentityMap, load_identities
from aliaster.mail_contract import (
    AGENT_ENV, TOOL_SCHEMAS, ToolCallResult,
    list_mail_tools, validate_tool_arguments,
)
from aliaster.policy import CODE_DENY_GRANT, GRANT_READ, GRANT_SEND
from aliaster.read import get_thread, search_mail
from aliaster.runtime import IdentityTransportPool
from aliaster.runtime_config import template_workspace
from aliaster.slctl.session import SlctlSession
from aliaster.transaction import reject_if_request_conflicts, reply_thread, send_mail
from aliaster.transport import MailTransport


def _alias_driver_for_send(mapping: IdentityMap) -> str:
    """Resolve a SEND-capable Identity's alias driver, never invent one."""
    from aliaster.registry import SEND_MODE_ALLOW, SEND_MODE_NEW_THREAD, coerce_send_mode

    for record in mapping.registry.usable_records():
        if coerce_send_mode(record.send_mode) in {SEND_MODE_ALLOW, SEND_MODE_NEW_THREAD}:
            return mapping.alias_providers.driver_for(record.alias_provider)
    return mapping.alias_providers.driver_for(None)


def _settings() -> tuple[Path, Path, str]:
    # A skill can run from any repository. Never discover config or a .env in cwd.
    config = os.environ.get("ALIASTER_CONFIG", "").strip()
    cases = os.environ.get("ALIASTER_CASES", "").strip()
    principal = os.environ.get(AGENT_ENV, "").strip()
    if not config or not cases or not principal:
        raise IdentityConfigError("standalone mail requires explicit config, cases and principal")
    config_path, cases_path = Path(config).expanduser(), Path(cases).expanduser()
    if not config_path.is_absolute() or not cases_path.is_absolute():
        raise IdentityConfigError("standalone configuration and cases paths must be absolute")
    config_path = config_path.resolve(strict=True)
    if template_workspace(config_path) is not None:
        raise IdentityConfigError(
            "template managed configuration requires a separate standalone setup"
        )
    return config_path, cases_path, principal


class MailService:
    """Four mail operations; all calls use the same identity/policy/receipt boundary."""

    def __init__(
        self, *, mapping: IdentityMap, store: CaseStore, agent: str,
        adapter: MailTransport | None = None, pool: IdentityTransportPool | None = None,
        session: SlctlSession | None = None, owns_store: bool = False,
        owns_session: bool = False,
    ) -> None:
        if not agent.strip() or not mapping.policy.configured:
            raise IdentityConfigError("mail requires configured policy and a trusted principal")
        mapping.ensure_overlay(store)
        if pool is None:
            if adapter is None:
                raise IdentityConfigError("mail requires a selected MailTransport")
            pool = IdentityTransportPool.from_injected(mapping, adapter)
        self._mapping, self._store, self._pool = mapping, store, pool
        self._adapter = adapter if adapter is not None else pool.primary_adapter()
        self._agent, self._session = agent.strip(), session
        self._owns_store, self._owns_session = owns_store, owns_session

    @classmethod
    def from_parts(cls, **parts: Any) -> MailService:
        """Trusted injected construction for integration and offline tests."""
        return cls(**parts)

    @classmethod
    def from_env(
        cls, *, gmail_client: GmailClient | None = None,
        session: SlctlSession | None = None,
    ) -> MailService:
        """Build the independent runtime from explicit local configuration."""
        config_path, cases_path, principal = _settings()
        dotenv_path = config_path.parent / ".env"
        mapping = load_identities(config_path, dotenv_path=dotenv_path)
        if not mapping.policy.configured or not mapping.policy.grants_for(principal):
            raise IdentityConfigError("mail requires an explicitly granted principal")
        store = CaseStore(cases_path)
        owns_session = False
        try:
            mapping.ensure_overlay(store)
            if not mapping.registry.usable_records():
                raise IdentityConfigError("mail requires a usable ACTIVE Identity")
            # Undeclared/file standalone must match main: well-known
            # SimpleLogin/addy/Cloudflare files are only read when
            # workspace is None. Pass the workspace only for keychain.
            from aliaster.secret_store import load_declaration

            cred_workspace = Path(dotenv_path).expanduser().resolve().parent
            apply_credential_files_to_environ(
                workspace=(
                    cred_workspace
                    if load_declaration(cred_workspace).is_keychain_read
                    else None
                ),
                dotenv_path=dotenv_path,
            )
            pool = IdentityTransportPool.from_env(
                mapping, dotenv_path=dotenv_path, gmail_client=gmail_client,
            )
            if session is None and GRANT_SEND in claimed_capabilities(mapping, principal):
                session = open_alias_session(_alias_driver_for_send(mapping), dotenv_path=dotenv_path)
                owns_session = True
            return cls(
                mapping=mapping, store=store, agent=principal, pool=pool,
                session=session, owns_store=True, owns_session=owns_session,
            )
        except Exception:
            try:
                if owns_session and session is not None:
                    session.close()
            finally:
                store.close()
            raise

    def close(self) -> None:
        try:
            if self._owns_session and self._session is not None:
                self._session.close()
        finally:
            if self._owns_store:
                self._store.close()

    def __enter__(self) -> MailService:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def list_tools(self) -> list[dict[str, Any]]:
        return list_mail_tools()

    def call_tool(self, name: str, arguments: Any = None) -> ToolCallResult:
        try:
            payload = self._invoke(name, arguments)
            assert_agent_payload(payload)
            return ToolCallResult(payload)
        except Exception as exc:
            return ToolCallResult(self._safe_error(exc), is_error=True)

    def _invoke(self, name: str, arguments: Any) -> dict[str, Any]:
        if name not in TOOL_SCHEMAS:
            raise IdentityError(f"unknown tool: {name or '(empty)'}")
        schema = TOOL_SCHEMAS[name]["inputSchema"]
        try:
            args = validate_tool_arguments(schema, arguments)
        except ValueError as exc:
            raise IdentityError(str(exc)) from exc
        if name == "mail.send_mail":
            return self._send_mail(args)
        if name == "mail.reply_thread":
            return self._reply_thread(args)
        if name == "mail.search_mail":
            self._require_read()
            return self._search_mail(args)
        if name == "mail.get_thread":
            self._require_read()
            return self._get_thread(args)
        raise IdentityError(f"unknown tool: {name}")

    def _require_read(self) -> None:
        grants = self._mapping.policy.grants_for(self._agent)
        if GRANT_READ not in grants:
            raise SendPolicyDenied(
                "agent is not granted READ",
                policy_code=CODE_DENY_GRANT,
            )

    def _transport(
        self,
        *,
        identity: str | None = None,
        thread_id: str | None = None,
        what: str,
    ) -> MailTransport:
        """Resolve the selected Identity's one adapter. Never a second driver."""
        return self._pool.resolve(
            identity=identity,
            thread_id=thread_id,
            store=self._store,
            what=what,
        )

    def _send_mail(self, args: dict[str, Any]) -> dict[str, Any]:
        if self._session is None:
            raise IdentityConfigError(
                "AliasProvider session is required for mail.send_mail"
            )
        request_id = args.get("request_id")
        if not isinstance(request_id, str) or not request_id.strip():
            raise IdentityError("request_id is required")
        intent = SendMailIntent(
            request_id=request_id,
            identity=args["identity"],
            recipient=args["recipient"],
            agent=self._agent,
            subject=args.get("subject"),
            body=args.get("body"),
            case_id=args.get("case_id"),
        )
        # Compare before IdentityTransportPool resolves the name. A retry that
        # changes identity to an unknown name is a conflict, not identity_not_found.
        reject_if_request_conflicts(self._store, intent, mapping=self._mapping)
        transport = self._transport(identity=args["identity"], what="mail.send_mail")
        # Do not pass policy= — product default is EnforcedSendPolicy from
        # identities.yaml. Agent input must never override that hook.
        result = send_mail(
            self._store,
            intent,
            mapping=self._mapping,
            transport=transport,
            session=self._session,
        )
        return result.to_dict()

    def _reply_thread(self, args: dict[str, Any]) -> dict[str, Any]:
        request_id = args.get("request_id")
        if not isinstance(request_id, str) or not request_id.strip():
            raise IdentityError("request_id is required")
        intent = ReplyThreadIntent(
            request_id=request_id,
            source_thread_id=args["thread_id"],
            agent=self._agent,
            case_id=args.get("case_id"),
            identity=args.get("identity"),
            body=args.get("body"),
        )
        # Compare before IdentityTransportPool resolves the name. A retry that
        # changes identity to an unknown name is a conflict, not identity_not_found.
        reject_if_request_conflicts(self._store, intent, mapping=self._mapping)
        transport = self._transport(
            identity=args.get("identity"),
            thread_id=args["thread_id"],
            what="mail.reply_thread",
        )
        result = reply_thread(
            self._store,
            intent,
            mapping=self._mapping,
            transport=transport,
        )
        return result.to_dict()

    def _search_mail(self, args: dict[str, Any]) -> dict[str, Any]:
        intent = SearchMailIntent(
            query=args.get("query", ""),
            identity=args.get("identity"),
            max_results=args.get("max_results"),
            agent=self._agent,
        )
        transport = self._transport(
            identity=args.get("identity"),
            what="mail.search_mail",
        )
        return search_mail(intent, adapter=transport, store=self._store).to_dict()

    def _get_thread(self, args: dict[str, Any]) -> dict[str, Any]:
        intent = GetThreadIntent(
            thread_id=args["thread_id"],
            identity=args.get("identity"),
            agent=self._agent,
        )
        transport = self._transport(
            identity=args.get("identity"),
            thread_id=args["thread_id"],
            what="mail.get_thread",
        )
        return get_thread(intent, adapter=transport, store=self._store).to_dict()

    def _safe_error(self, exc: BaseException) -> dict[str, Any]:
        payload = agent_error_dict(exc)
        try:
            assert_agent_payload(payload)
        except RuntimeError:
            payload = {"error": "internal_error", "message": "operation failed"}
        return payload
