"""Agent-facing MCP server: exactly four ``mail.*`` tools over stdio.

This is the P2.3 exposure gate. It wraps existing product functions
(``send_mail`` / ``reply_thread`` / ``get_thread`` / ``search_mail``)
and never registers INTERNAL operator primitives (``prepare_send``,
contact, ``sl_*``, mailbox override, ``allow_unusable_case``, or a
``policy=`` escape hatch).

FastMCP/stdio pattern: JSON-RPC 2.0, newline-delimited, stdout = RPC
only. Cursor / Grok Bot client wiring is out of band (see docs/MCP.md).

Startup is fail-closed: identities.yaml, a configured ``policy:``
section, and ``ALIASTER_AGENT`` are required. Missing config does
not fall back to ``identities.example.yaml``. Each Identity's one
``transport`` selector is resolved through the catalog; live credentials
for that driver are required unless the matching Fake flag is set. There
is no silent Gmail fallback.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, TextIO

from aliaster.agent import (
    MAIL_MCP_TOOLS,
    assert_agent_payload,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import IdentityConfigError, TemplateGateClosedError
from aliaster.gmail import GmailClient
from aliaster.identities import IdentityMap, find_identities_path, load_identities, runtime_dotenv_path
from aliaster.runtime import IdentityTransportPool
from aliaster.transport import MailTransport
from aliaster.alias_provider import open_alias_session
from aliaster.capabilities import claimed_capabilities
from aliaster.template.states import CAPABILITY_SEND
from aliaster.template.runtime_gate import TemplateRuntimeGate, template_workspace
from aliaster.slctl.exceptions import ConfigError
from aliaster.slctl.session import SlctlSession

from aliaster.mail_contract import (
    AGENT_ENV as _AGENT_ENV,
    TOOL_SCHEMAS as _TOOL_SCHEMAS,
    ToolCallResult as _ToolCallResult,
)
from aliaster.mail_service import MailService, _alias_driver_for_send


GMAIL_FAKE_ENV = "ALIASTER_GMAIL_FAKE"
SERVER_NAME = "aliaster"
PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")
DEFAULT_PROTOCOL = "2024-11-05"

class MailMcpServer(MailService):
    """Stdio MCP server exposing ONLY the frozen four ``mail.*`` tools.

    Construct with :meth:`from_parts` in tests (injected ``MailTransport`` +
    fake Slctl + policy fixture). :meth:`from_env` is the production entry:
    fail-closed without identities, policy, or ``ALIASTER_AGENT``. Runtime
    resolves each Identity's one catalog Transport and passes that same
    adapter into every operation; transaction signatures stay single-transport.
    """

    def __init__(
        self,
        *,
        mapping: IdentityMap,
        store: CaseStore,
        adapter: MailTransport | None = None,
        agent: str,
        session: SlctlSession | None = None,
        owns_store: bool = False,
        owns_session: bool = False,
        pool: IdentityTransportPool | None = None,
        live_dotenv_path: Path | None = None,
        live_gmail_client: GmailClient | None = None,
        runtime_gate: TemplateRuntimeGate | None = None,
        file_credential_values: dict[str, str] | None = None,
        explicit_credential_env: frozenset[str] | None = None,
        file_injected_env: frozenset[str] | None = None,
    ) -> None:
        principal = (agent or "").strip()
        if not principal:
            raise IdentityConfigError(
                f"{_AGENT_ENV} is required so MCP calls are attributable to one principal"
            )
        if not mapping.policy.configured:
            raise IdentityConfigError(
                "identities.yaml is missing a policy: section. "
                "MCP fails closed until SEND/REPLY/READ policy is configured. "
                "identities.example.yaml is a template only and is never loaded automatically."
            )
        if pool is None and adapter is None:
            raise IdentityConfigError(
                "MCP requires a MailTransport; Gmail is not invented"
            )
        super().__init__(
            mapping=mapping,
            store=store,
            agent=principal,
            adapter=adapter,
            pool=pool,
            session=session,
            owns_store=owns_store,
            owns_session=owns_session,
        )
        self._live_dotenv_path = live_dotenv_path
        self._live_gmail_client = live_gmail_client
        self._explicit_credential_env = frozenset(explicit_credential_env or ())
        self._file_injected_env = frozenset(file_injected_env or ())
        self._live_credential_digest = (
            _live_credential_digest(live_dotenv_path)
            if live_dotenv_path is not None
            else ""
        )
        self._session_runtime_key = (
            _session_runtime_key(mapping, dotenv_path=live_dotenv_path)
            if live_dotenv_path is not None
            else ()
        )
        self._runtime_gate = runtime_gate
        self._file_credential_values = dict(file_credential_values or {})
        self._gmail_token_digest = _gmail_token_digest_from_env(
            workspace=Path(live_dotenv_path).expanduser().resolve().parent
            if live_dotenv_path is not None
            else None
        )

    @classmethod
    def from_parts(
        cls,
        *,
        mapping: IdentityMap,
        store: CaseStore,
        adapter: MailTransport,
        agent: str,
        session: SlctlSession | None = None,
        pool: IdentityTransportPool | None = None,
    ) -> MailMcpServer:
        """Test / injected construction. Still fail-closed on missing policy/agent."""
        return cls(
            mapping=mapping,
            store=store,
            adapter=adapter,
            agent=agent,
            session=session,
            pool=pool,
        )

    @classmethod
    def from_env(
        cls,
        *,
        gmail_client: GmailClient | None = None,
        session: SlctlSession | None = None,
        dotenv_path: Path | None = None,
    ) -> MailMcpServer:
        """Load identities + policy + agent from the environment. Fail closed.

        Constructs only the catalog drivers named by Identity selectors.
        Missing Gmail credentials fail only when an Identity selects Gmail.
        When SEND is in the claimed capability set, the AliasProvider session
        is constructed immediately; missing credentials do not wait for
        ``mail.send_mail`` and never fall back to Gmail.

        ``dotenv_path`` defaults to the ``.env`` next to ``ALIASTER_CONFIG``
        so Cursor (launched from another cwd) still loads the generated
        domain allowlist. Local stdio hosts that only inject
        ``ALIASTER_CONFIG`` / ``ALIASTER_CASES`` / ``ALIASTER_AGENT`` resolve
        AliasProvider/Transport credentials from registration
        ``credential_files`` or well-known secret files (mode 0600, current
        owner) for the providers this workspace actually configures.
        Well-known and fallback files reject symlinks; an explicit
        operator-set ``GMAIL_OAUTH_TOKEN_PATH`` may be a host-injected
        symlink whose target still has to pass owner/mode/ancestor checks.
        File-backed credentials are re-read on each live workspace sync.
        A well-known Gmail token without a cached account binding fails
        closed. A Grok Bot template workspace additionally requires
        ACTIVE + final verification + a still-valid health record.
        """
        dotenv_path = runtime_dotenv_path(dotenv_path=dotenv_path)
        from aliaster.credential_files import (
            apply_credential_files_to_environ,
            assert_gmail_account_matches_binding,
            explicit_process_credential_names,
        )

        cred_workspace = Path(dotenv_path).expanduser().resolve().parent
        explicit_credential_env = explicit_process_credential_names()
        file_names = apply_credential_files_to_environ(
            workspace=cred_workspace,
            dotenv_path=dotenv_path,
        )
        assert_gmail_account_matches_binding(
            cred_workspace,
            os.environ,
            gmail_client=gmail_client,
            live=False,
        )
        config_path = find_identities_path(dotenv_path=dotenv_path)
        try:
            loaded_config_fingerprint = hashlib.sha256(config_path.read_bytes()).hexdigest()
        except OSError as exc:
            raise IdentityConfigError("cannot read MCP identities configuration") from exc
        mapping = load_identities(config_path, dotenv_path=dotenv_path)
        if not mapping.policy.configured:
            raise IdentityConfigError(
                "identities.yaml is missing a policy: section. "
                "MCP fails closed until SEND/REPLY/READ policy is configured."
            )
        agent = os.environ.get(_AGENT_ENV, "").strip()
        if not agent:
            raise IdentityConfigError(
                f"{_AGENT_ENV} is required for the MCP server (trusted principal, "
                "not an Agent tool argument)"
            )
        workspace = template_workspace(mapping.path)
        if workspace is not None and dotenv_path is None:
            dotenv_path = workspace / ".env"
        store = CaseStore.open_default(dotenv_path=dotenv_path)
        owns_session = False
        try:
            mapping.ensure_overlay(store)
            if mapping.identities and not mapping.registry.usable_records():
                if workspace is not None:
                    raise TemplateGateClosedError()
                raise IdentityConfigError(
                    "MCP requires a usable ACTIVE Identity; CREATED Identities "
                    "are not Agent-usable and no tool is activated before an "
                    "audited Registry transition"
                )
            runtime_gate = (
                TemplateRuntimeGate(
                    workspace, mapping=mapping, store=store, agent=agent,
                    dotenv_path=dotenv_path,
                    loaded_config_fingerprint=loaded_config_fingerprint,
                )
                if workspace is not None else None
            )
            pool = IdentityTransportPool.from_env(
                mapping, dotenv_path=dotenv_path, gmail_client=gmail_client,
            )
            claimed = claimed_capabilities(mapping, agent)
            if session is None:
                if CAPABILITY_SEND in claimed:
                    driver = _alias_driver_for_send(mapping)
                    try:
                        session = open_alias_session(driver, dotenv_path=dotenv_path)
                        owns_session = True
                    except Exception as exc:
                        raise IdentityConfigError(
                            "AliasProvider binding claimed by SEND cannot be constructed; "
                            "MCP does not defer failure until mail.send_mail or fall back to Gmail"
                        ) from exc
                else:
                    try:
                        session = SlctlSession.from_env(dotenv_path=dotenv_path)
                        owns_session = True
                    except ConfigError:
                        session = None
            if runtime_gate is not None:
                runtime_gate.verify()
            return cls(
                mapping=mapping, store=store, adapter=pool.primary_adapter(),
                agent=agent, session=session, owns_store=True,
                owns_session=owns_session, pool=pool, runtime_gate=runtime_gate,
                live_dotenv_path=dotenv_path, live_gmail_client=gmail_client,
                file_credential_values={name: os.environ[name] for name in file_names},
                explicit_credential_env=explicit_credential_env,
                file_injected_env=frozenset(file_names),
            )
        except Exception:
            if owns_session and session is not None:
                session.close()
            store.close()
            raise

    def close(self) -> None:
        if self._owns_session and self._session is not None:
            self._session.close()
        if self._owns_store:
            self._store.close()

    def __enter__(self) -> MailMcpServer:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def list_tools(self) -> list[dict[str, Any]]:
        """Return tools the host may call. Template workspaces use registration.

        Standalone MCP keeps the frozen four-tool catalog. A Grok Bot
        template gate lists only ``enabled_tools`` from the same
        registration ``verify`` uses for call-time denial. Order stays
        the catalog order.
        """
        try:
            self._sync_live_workspace()
            if self._runtime_gate is not None:
                self._runtime_gate.verify()
                names = self._runtime_gate.enabled_tools()
            else:
                names = MAIL_MCP_TOOLS
        except Exception:
            return []
        return [dict(_TOOL_SCHEMAS[name]) for name in names if name in _TOOL_SCHEMAS]

    def call_tool(self, name: str, arguments: Any = None) -> _ToolCallResult:
        """Dispatch one tool. Never forwards ``policy=`` or transport fields."""
        try:
            self._sync_live_workspace()
            if self._runtime_gate is not None:
                self._runtime_gate.verify(name)
            payload = self._invoke(name, arguments)
            assert_agent_payload(payload)
            return _ToolCallResult(payload=payload, is_error=False)
        except Exception as exc:
            payload = self._safe_error(exc)
            return _ToolCallResult(payload=payload, is_error=True)

    def handle_rpc(self, message: Any) -> dict[str, Any] | None:
        """Handle one JSON-RPC message. Notifications return ``None``."""
        if not isinstance(message, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "invalid request"},
            }
        rpc_id = message.get("id", None)
        method = str(message.get("method") or "")
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        if rpc_id is None and method:
            return None
        if method == "initialize":
            requested = str((params or {}).get("protocolVersion") or DEFAULT_PROTOCOL)
            version = requested if requested in PROTOCOL_VERSIONS else DEFAULT_PROTOCOL
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": _package_version()},
                    "instructions": (
                        "Mail Identity Agent tools. Catalog is exactly mail.send_mail, "
                        "mail.reply_thread, mail.search_mail, mail.get_thread. "
                        "Do not request prepare_send, contact, or sl_* tools."
                    ),
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": rpc_id, "result": {}}
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {"tools": self.list_tools()},
            }
        if method == "tools/call":
            name = str((params or {}).get("name") or "")
            arguments = (params or {}).get("arguments")
            result = self.call_tool(name, arguments)
            return {"jsonrpc": "2.0", "id": rpc_id, "result": result.to_mcp()}
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {"code": -32601, "message": f"method not found: {method}"},
        }

    def run_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        """Newline-delimited JSON-RPC on stdio. Logs must not go to stdout."""
        inf = stdin if stdin is not None else sys.stdin
        out = stdout if stdout is not None else sys.stdout
        while True:
            line = inf.readline()
            if line == "":
                break
            stripped = line.strip()
            if not stripped:
                continue
            try:
                message = json.loads(stripped)
            except json.JSONDecodeError:
                _write_rpc(
                    out,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "parse error"},
                    },
                )
                continue
            response = self.handle_rpc(message)
            if response is not None:
                _write_rpc(out, response)

    def _sync_live_workspace(self) -> None:
        """Refuse tools when template health/policy on disk is no longer current.

        Reloads identities and rebuilds the transport pool when the identity
        set *or* live credential digest changes so add-identity and same-path
        token rotation after finalize are usable without restart. A running
        stdio process otherwise keeps the startup ``IdentityMap`` / cached
        ``LiveGmailClient`` (old auth) until restart even after the gate
        accepts the new file digest. The credential digest is read once per
        sync and reused for the change check and stored value.

        Rebuilds the owned AliasProvider session when generated domain
        allowlist, AliasProvider credential digests, or other
        session-relevant config changes. Otherwise ``create_contact``
        keeps the startup ``SlctlSession.policy`` and rejects a newly
        allowlisted alias domain until restart. After a successful
        pool/mapping update the mapping and transport digest are stored even
        if the session rebuild fails. The session key advances only after
        success, so later calls retry it without rebuilding the transport.

        Injected :meth:`from_parts` servers have no live dotenv and skip this.
        """
        if self._live_dotenv_path is None:
            return
        self._refresh_file_credentials()
        config_path = find_identities_path(dotenv_path=self._live_dotenv_path)
        config_digest = hashlib.sha256(config_path.read_bytes()).hexdigest()
        mapping = load_identities(config_path, dotenv_path=self._live_dotenv_path)
        if not mapping.policy.configured:
            raise IdentityConfigError(
                "identities.yaml is missing a policy: section. "
                "MCP fails closed until SEND/REPLY/READ policy is configured."
            )
        mapping.ensure_overlay(self._store)
        workspace = (
            self._runtime_gate.workspace if self._runtime_gate is not None
            else template_workspace(mapping.path)
        )
        gate = None
        if workspace is not None:
            gate = TemplateRuntimeGate(
                workspace, mapping=mapping, store=self._store, agent=self._agent,
                dotenv_path=self._live_dotenv_path,
                loaded_config_fingerprint=config_digest,
                store_identity=(self._runtime_gate._store_identity if self._runtime_gate else None),
            )
        current_cred_digest = _live_credential_digest(self._live_dotenv_path)
        next_session_key = _session_runtime_key(
            mapping, dotenv_path=self._live_dotenv_path
        )
        identity_changed = _identity_runtime_key(mapping) != _identity_runtime_key(
            self._mapping
        )
        credential_changed = current_cred_digest != self._live_credential_digest
        session_changed = next_session_key != self._session_runtime_key
        if identity_changed or credential_changed:
            pool = IdentityTransportPool.from_env(
                mapping,
                dotenv_path=self._live_dotenv_path,
                # Credential rotation must not reuse a client built from the
                # previous token bytes. Injected clients stay for identity-only
                # rebuilds (tests).
                gmail_client=None if credential_changed else self._live_gmail_client,
            )
            self._pool = pool
            primary = pool.primary_adapter()
            if primary is not None:
                self._adapter = primary
        else:
            self._pool.mapping = mapping
        # Persist the transport update, but never bless an old provider session
        # with the replacement's key when construction fails.
        try:
            if session_changed:
                self._replace_owned_session(mapping)
        finally:
            self._mapping = mapping
            self._live_credential_digest = current_cred_digest
        self._session_runtime_key = next_session_key
        self._runtime_gate = gate

    def _refresh_file_credentials(self) -> None:
        """Re-read file-backed credentials so in-place rotation is visible.

        Explicit host environment values (including empty deny) stay
        untouched. File-injected names are dropped and resolved again so a
        rotated SimpleLogin key file or a late-added registration file
        updates ``os.environ`` before session/transport rebuild. When a
        Gmail token digest changes, the bound account is re-checked live.
        """
        if self._live_dotenv_path is None:
            return
        from aliaster.credential_files import (
            resolve_credential_environ,
            assert_gmail_account_matches_binding,
        )

        workspace = Path(self._live_dotenv_path).expanduser().resolve().parent
        previous_digest = self._gmail_token_digest
        source = dict(os.environ)
        owned = {
            name
            for name, value in self._file_credential_values.items()
            if source.get(name) == value
        }
        for name in self._file_injected_env:
            if source.get(name) == self._file_credential_values.get(name, source.get(name)):
                owned.add(name)
        view = dict(source)
        for name in owned:
            view.pop(name, None)
        overlay = resolve_credential_environ(
            workspace=workspace,
            dotenv_path=self._live_dotenv_path,
            environ=view,
        )
        if owned - overlay.keys():
            raise IdentityConfigError("file-backed credential binding is no longer available")
        for name, value in overlay.items():
            os.environ[name] = value
        self._file_injected_env = frozenset(overlay)
        self._file_credential_values = dict(overlay)
        new_digest = _gmail_token_digest_from_env(workspace=workspace)
        if new_digest and new_digest != previous_digest:
            assert_gmail_account_matches_binding(
                workspace,
                os.environ,
                gmail_client=self._live_gmail_client,
                live=True,
            )
        self._gmail_token_digest = new_digest

    def _replace_owned_session(self, mapping: IdentityMap) -> None:
        """Rebuild or late-construct the AliasProvider session from dotenv/allowlist.

        Injected sessions (``owns_session=False`` and ``session is not None``,
        typically :meth:`from_parts`) are left untouched. Live dotenv MCP that
        started without an optional READ session (``live_dotenv_path`` set,
        ``owns_session=False``, ``session is None``) attempts the same
        construction as :meth:`from_env`:

        * SEND claimed: :func:`open_alias_session`. Failure raises
          :class:`IdentityConfigError` (fail-closed; no Gmail fallback).
        * Else: :meth:`SlctlSession.from_env`. :class:`ConfigError` leaves
          ``session=None`` (optional).

        Successful construction from that previously-unowned empty state sets
        ``owns_session=True`` so later rebuilds and :meth:`close` behave like a
        normal owned session. ``owns_session`` is never flipped for a
        still-injected non-None session. The previous owned session is closed
        only after the replacement constructs successfully.

        Servers with no live dotenv skip this (injected :meth:`from_parts`).
        """
        if self._live_dotenv_path is None:
            return
        if not self._owns_session and self._session is not None:
            return
        claimed = claimed_capabilities(mapping, self._agent)
        if CAPABILITY_SEND in claimed:
            driver = _alias_driver_for_send(mapping)
            try:
                session = open_alias_session(
                    driver, dotenv_path=self._live_dotenv_path
                )
            except Exception as exc:
                raise IdentityConfigError(
                    "AliasProvider binding claimed by SEND cannot be constructed; "
                    "MCP does not defer failure until mail.send_mail or fall back to Gmail"
                ) from exc
        else:
            try:
                session = SlctlSession.from_env(dotenv_path=self._live_dotenv_path)
            except ConfigError:
                session = None
        previous = self._session
        self._session = session
        if previous is not None and previous is not session:
            previous.close()
        if session is not None and not self._owns_session:
            self._owns_session = True


def _identity_runtime_key(mapping: IdentityMap) -> tuple[tuple[str, str, str, str], ...]:
    """Identity name/alias/mailbox/transport set that the transport pool binds."""
    return tuple(
        sorted(
            (
                ident.name.lower(),
                (ident.alias or "").lower(),
                (ident.mailbox or "").strip().lower(),
                (ident.transport or "").strip(),
            )
            for ident in mapping.identities
        )
    )


def _gmail_token_digest_from_env(workspace: Path | None = None) -> str:
    """SHA-256 of the current Gmail seed. Empty when absent or unreadable."""
    from aliaster.credential_files import (
        digest_secret_file,
        gmail_token_path_from_mapping,
        gmail_token_policy_env_name,
    )
    from aliaster.secret_store import load_declaration, resolve_gmail_seed
    from aliaster.slctl.config import load_dotenv

    dotenv = load_dotenv(Path(workspace) / ".env") if workspace is not None else {}
    if workspace is not None and load_declaration(workspace).is_keychain_read:
        try:
            seed = resolve_gmail_seed(
                workspace=workspace,
                environ=os.environ,
                dotenv=dotenv,
                gmail_transport=True,
            )
        except IdentityConfigError:
            return ""
        if seed is None:
            return ""
        return hashlib.sha256(seed.data).hexdigest()
    raw = gmail_token_path_from_mapping(
        os.environ, workspace=workspace, dotenv=dotenv
    )
    if not raw:
        return ""
    try:
        return digest_secret_file(
            Path(raw).expanduser(),
            env_name=gmail_token_policy_env_name("GMAIL_OAUTH_TOKEN_PATH"),
        )
    except IdentityConfigError:
        return ""


def _live_credential_digest(dotenv_path: Path) -> str:
    """Non-secret digest of Transport credential files/values the runtime uses.

    Same-path token replacement changes this even when identity keys do not.
    Secret *values* are never returned — only hashes from
    :func:`live_credential_fingerprint`.
    """
    from aliaster.template.fingerprint import live_transport_credential_fingerprint

    return live_transport_credential_fingerprint(
        Path(dotenv_path).expanduser().resolve().parent
    )


# Constructor-required AliasProvider material. Secrets are digested; never
# stored raw. Cloudflare zone/account ids are non-secret but bind the session.
_SESSION_CREDENTIAL_ENV: tuple[str, ...] = (
    "ADDY_API_KEY",
    "CLOUDFLARE_ACCOUNT_ID",
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_ZONE_ID",
    "SIMPLELOGIN_API_KEY",
)


def _digest_session_env_value(raw: str) -> str:
    """SHA-256 hex of constructor env material. Blank/absent → empty string."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return ""
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def _session_runtime_key(
    mapping: IdentityMap, *, dotenv_path: Path
) -> tuple[str, tuple[tuple[str, tuple[str, ...]], ...], tuple[tuple[str, str], ...]]:
    """Alias driver, generated allowlists, and AliasProvider credential digests.

    Process environment overrides workspace ``.env``, matching
    ``Config.from_env``. Allowlist values are domains, not secrets.
    API keys and Cloudflare zone/account identifiers are stored as
    SHA-256 hex (empty string when absent). Raw secret values are never
    stored in the key.
    """
    from aliaster.credential_files import apply_credential_files_to_environ
    from aliaster.slctl.config import load_dotenv, lookup_env, parse_allowlist
    from aliaster.template.selection import PROVIDER_DOMAIN_ALLOWLIST_ENV

    dotenv = load_dotenv(Path(dotenv_path))
    view = {str(k): str(v) for k, v in os.environ.items()}
    workspace = Path(dotenv_path).expanduser().resolve().parent
    apply_credential_files_to_environ(
        workspace=workspace,
        dotenv_path=dotenv_path,
        environ=view,
    )
    allowlists: list[tuple[str, tuple[str, ...]]] = []
    for env_name in sorted(set(PROVIDER_DOMAIN_ALLOWLIST_ENV.values())):
        allowlists.append(
            (env_name, parse_allowlist(lookup_env(env_name, dotenv, environ=view)))
        )
    credentials: list[tuple[str, str]] = []
    for env_name in _SESSION_CREDENTIAL_ENV:
        digest = _digest_session_env_value(
            lookup_env(env_name, dotenv, environ=view)
        )
        credentials.append((env_name, digest))
    return (_alias_driver_for_send(mapping), tuple(allowlists), tuple(credentials))


def _package_version() -> str:
    from aliaster import __version__

    return __version__


def _write_rpc(out: TextIO, message: dict[str, Any]) -> None:
    out.write(json.dumps(message, ensure_ascii=False) + "\n")
    out.flush()


def main() -> None:
    """``python -m aliaster.mcp`` — fail closed, then serve stdio."""
    try:
        server = MailMcpServer.from_env()
    except (IdentityConfigError, ConfigError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2) from exc
    try:
        server.run_stdio()
    finally:
        server.close()


if __name__ == "__main__":
    main()
