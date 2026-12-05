"""PR-07 locks: required request_id, content conflict, reserved agent contract."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aliaster.agent import MAIL_MCP_TOOLS, ReplyThreadIntent, assert_agent_payload
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    IdentityConfigError,
    IdentityNotFoundError,
    RequestIdConflictError,
    RequestInFlightError,
)
from aliaster.identities import resolve_identity
from aliaster.mail_service import MailService
from aliaster.mail_contract import (
    EXIT_INPUT_OR_RUNTIME,
    EXIT_OK,
    EXIT_OPERATION_FAILED,
    EXIT_RESERVED_CONFIRMATION,
    FORBIDDEN_AGENT_ARGS,
    RESERVED_AGENT_ERROR_CODES,
    TOOL_SCHEMAS,
    ToolCallResult,
    agent_error_exit_code,
    validate_tool_arguments,
)
from aliaster.policy import _POLICY_ALLOWED_KEYS, parse_policy_config
from aliaster.slctl.cli import app
from aliaster.template.fingerprint import POLICY_SELECTION_KEYS
from aliaster.transaction import begin_reply_thread, begin_send_mail, reply_thread, send_mail
from tests.helpers import register_inbound_refs
from tests.test_reply_thread import _seed_cursor
from tests.test_reply_thread import _setup as _reply_setup
from tests.test_send_mail import YAML as SEND_YAML
from tests.test_send_mail import _intent as _send_intent
from tests.test_send_mail import _setup as _send_setup

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "aliaster"
RUNNER = CliRunner()
CONFIRMATION_ARGS = (
    "confirm",
    "confirmed",
    "confirmation",
    "confirmation_id",
    "approve",
    "approval",
    "approval_code",
    "approved_by",
    "human_confirmed",
    "user_confirmed",
)
RESERVED_TABLES = (
    "alias_inventory_meta",
    "alias_inventory",
    "provider_capabilities",
    "identity_confirmations",
)
KNOWN_NAMES = ("cursor", "github", "x@example.edu", "gh@example.edu")


def _assert_no_echo(exc: RequestIdConflictError, *needles: str) -> None:
    assert exc.code == "request_id_conflict"
    payload = exc.to_agent_dict()
    assert payload["error"] == "request_id_conflict"
    assert payload["message"] == "request_id was already used with different content"
    assert "request_id" in payload
    assert_agent_payload(payload)
    blob = f"{exc} {json.dumps(payload, ensure_ascii=False)}"
    for needle in needles:
        assert needle not in blob


def _required_arguments(schema: dict) -> dict[str, str]:
    values = {key: "x" for key in schema.get("required") or []}
    if "request_id" in values:
        values["request_id"] = "req-1"
    return values


def test_schemas_require_request_id_and_hide_confirmation() -> None:
    assert MAIL_MCP_TOOLS == (
        "mail.send_mail",
        "mail.reply_thread",
        "mail.search_mail",
        "mail.get_thread",
    )
    assert len(MAIL_MCP_TOOLS) == 4
    send = TOOL_SCHEMAS["mail.send_mail"]["inputSchema"]
    reply = TOOL_SCHEMAS["mail.reply_thread"]["inputSchema"]
    assert send["required"] == ["identity", "recipient", "request_id"]
    assert reply["required"] == ["thread_id", "request_id"]
    for schema in (send, reply):
        field = schema["properties"]["request_id"]
        assert field["type"] == "string"
        assert field["minLength"] == 1
        assert field["maxLength"] == 128
    for name in MAIL_MCP_TOOLS:
        properties = TOOL_SCHEMAS[name]["inputSchema"]["properties"]
        for key in CONFIRMATION_ARGS:
            assert key not in properties
            assert key in FORBIDDEN_AGENT_ARGS
        identity = properties.get("identity")
        if identity is None:
            continue
        description = identity["description"].lower()
        assert "operator" not in description
        assert "migration" not in description
        assert "public alias" in description
        with pytest.raises(ValueError, match="forbidden fields"):
            validate_tool_arguments(
                TOOL_SCHEMAS[name]["inputSchema"],
                {**_required_arguments(TOOL_SCHEMAS[name]["inputSchema"]), "confirm": "yes"},
            )


def test_validate_tool_arguments_enforces_request_id_length() -> None:
    schema = TOOL_SCHEMAS["mail.send_mail"]["inputSchema"]
    base = {"identity": "cursor", "recipient": "support@cursor.com"}
    parsed = validate_tool_arguments(schema, {**base, "request_id": "a" * 128})
    assert parsed["request_id"] == "a" * 128
    with pytest.raises(ValueError, match="at most 128"):
        validate_tool_arguments(schema, {**base, "request_id": "a" * 129})
    with pytest.raises(ValueError, match="at most 128"):
        validate_tool_arguments(schema, {**base, "request_id": " " + ("a" * 128)})
    with pytest.raises(ValueError, match="request_id is required"):
        validate_tool_arguments(schema, {**base, "request_id": "   "})
    with pytest.raises(ValueError, match="request_id is required"):
        validate_tool_arguments(schema, base)
    length_schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["note"],
        "properties": {"note": {"type": "string", "minLength": 3, "maxLength": 5}},
    }
    with pytest.raises(ValueError, match="at least 3"):
        validate_tool_arguments(length_schema, {"note": "ab"})
    assert validate_tool_arguments(length_schema, {"note": "abcd"})["note"] == "abcd"


def test_mail_call_rejects_missing_and_overlong_request_id(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden() -> None:
        pytest.fail("request_id rejection constructed a runtime")

    monkeypatch.setattr("aliaster.mail_service.MailService.from_env", forbidden)
    missing = RUNNER.invoke(
        app,
        ["mail", "call", "mail.send_mail"],
        input=json.dumps({"identity": "cursor", "recipient": "support@cursor.com"}),
    )
    assert missing.exit_code == EXIT_INPUT_OR_RUNTIME
    assert json.loads(missing.stdout)["error"] == "request_id_required"
    overlong = RUNNER.invoke(
        app,
        ["mail", "call", "mail.send_mail"],
        input=json.dumps(
            {
                "identity": "cursor",
                "recipient": "support@cursor.com",
                "request_id": "a" * 129,
            }
        ),
    )
    assert overlong.exit_code == EXIT_INPUT_OR_RUNTIME
    assert json.loads(overlong.stdout)["error"] == "invalid_arguments"


def test_mcp_send_without_request_id_does_not_send(tmp_path: Path) -> None:
    from tests.test_mcp import _server

    server, client, session, store = _server(tmp_path)
    try:
        result = server.call_tool(
            "mail.send_mail",
            {
                "identity": "cursor",
                "recipient": "support@cursor.com",
                "subject": "no id",
                "body": "nope",
            },
        )
        assert result.is_error is True
        assert client.send_calls == 0
        assert session.create_contact_calls == []
        assert result.payload["error"] == "identity_error"
        assert "request_id" in result.payload["message"]
    finally:
        store.close()


def test_same_content_send_replays_once_for_alias_or_name(tmp_path: Path) -> None:
    mapping, adapter, client, session = _send_setup(tmp_path)
    by_alias = _send_intent(
        request_id="alias-name",
        identity="x@example.edu",
        subject="same",
        body="same",
    )
    by_name = _send_intent(
        request_id="alias-name",
        identity="cursor",
        subject="same",
        body="same",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        first = send_mail(
            store, by_alias, mapping=mapping, transport=adapter, session=session
        )
        second = send_mail(
            store, by_name, mapping=mapping, transport=adapter, session=session
        )
        assert first.to_dict() == second.to_dict()
        assert client.send_calls == 1
        assert len(session.create_contact_calls) == 1
        stored = store.get_operation("alias-name")
        assert stored is not None
        assert stored.identity == "cursor"
        assert stored.state == "sent"


def test_subject_and_body_whitespace_is_part_of_the_intent(tmp_path: Path) -> None:
    mapping, adapter, client, session = _send_setup(tmp_path)
    subject = " hello "
    body = "line\n"
    intent = _send_intent(request_id="ws-1", subject=subject, body=body)
    with CaseStore(tmp_path / "cases.db") as store:
        first = send_mail(
            store, intent, mapping=mapping, transport=adapter, session=session
        )
        stored = store.get_operation("ws-1")
        assert stored is not None
        assert stored.subject == subject
        assert stored.body == body
        second = send_mail(
            store, intent, mapping=mapping, transport=adapter, session=session
        )
        assert second.to_dict() == first.to_dict()
        assert client.send_calls == 1
        with pytest.raises(RequestIdConflictError) as exc:
            send_mail(
                store,
                _send_intent(request_id="ws-1", subject="hello", body=body),
                mapping=mapping,
                transport=adapter,
                session=session,
            )
        _assert_no_echo(exc.value, subject, body)
        assert client.send_calls == 1
        assert store.get_operation("ws-1").subject == subject


def test_each_changed_send_field_conflicts_and_does_not_send(tmp_path: Path) -> None:
    mapping, adapter, client, session = _send_setup(tmp_path)
    subject = "original subject"
    body = "original body"
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "case-a",
            identity="cursor",
            recipient="support@cursor.com",
            status="open",
            agent="grok-bot",
        )
        intent = _send_intent(
            request_id="send-lock",
            subject=subject,
            body=body,
            case_id="case-a",
        )
        first = send_mail(
            store, intent, mapping=mapping, transport=adapter, session=session
        )
        variants = (
            {"agent": "other-bot"},
            {"identity": "github"},
            {"identity": "no-such-identity"},
            {"recipient": "other@cursor.com"},
            {"subject": "other subject"},
            {"body": "other body"},
            {"case_id": "case-b"},
        )
        for overrides in variants:
            fields = {
                "request_id": "send-lock",
                "subject": subject,
                "body": body,
                "case_id": "case-a",
            }
            fields.update(overrides)
            with pytest.raises(RequestIdConflictError) as exc:
                begin_send_mail(store, _send_intent(**fields), mapping=mapping)
            _assert_no_echo(exc.value, subject, body)
            assert not isinstance(exc.value, IdentityNotFoundError)
        with pytest.raises(RequestIdConflictError) as kind_exc:
            begin_reply_thread(
                store,
                ReplyThreadIntent(
                    request_id="send-lock",
                    source_thread_id="thread-other",
                    agent="grok-bot",
                    identity="cursor",
                    body=body,
                    case_id="case-a",
                ),
                mapping=mapping,
            )
        _assert_no_echo(kind_exc.value, subject, body)
        again = send_mail(
            store, intent, mapping=mapping, transport=adapter, session=session
        )
        assert again.to_dict() == first.to_dict()
        assert client.send_calls == 1
        assert len(session.create_contact_calls) == 1
        stored = store.get_operation("send-lock")
        assert stored is not None
        assert stored.state == "sent"
        assert stored.subject == subject
        assert stored.body == body


def test_omitted_case_id_replays_the_case_already_owned(tmp_path: Path) -> None:
    mapping, adapter, client, session = _send_setup(tmp_path)
    intent = _send_intent(request_id="omit-case", subject="hello", body="body")
    with CaseStore(tmp_path / "cases.db") as store:
        first = send_mail(
            store, intent, mapping=mapping, transport=adapter, session=session
        )
        second = send_mail(
            store, intent, mapping=mapping, transport=adapter, session=session
        )
        assert first.to_dict() == second.to_dict()
        assert client.send_calls == 1
        assert store.get_operation("omit-case").case_id == first.to_dict()["case_id"]


def test_in_flight_difference_is_conflict_before_in_flight(tmp_path: Path) -> None:
    mapping, _adapter, _client, _session = _send_setup(tmp_path)
    intent = _send_intent(request_id="inflight-diff", subject="keep-subject", body="keep-body")
    with CaseStore(tmp_path / "cases.db") as store:
        begin_send_mail(store, intent, mapping=mapping)
        claimed = store.claim_operation(
            "inflight-diff", from_state="pending", to_state="preparing"
        )
        assert claimed is not None
        with pytest.raises(RequestInFlightError):
            begin_send_mail(store, intent, mapping=mapping)
        with pytest.raises(RequestIdConflictError) as exc:
            begin_send_mail(
                store,
                _send_intent(
                    request_id="inflight-diff",
                    subject="other-subject",
                    body="keep-body",
                ),
                mapping=mapping,
            )
        _assert_no_echo(exc.value, "keep-subject", "keep-body", "other-subject")
        assert store.get_operation("inflight-diff").state == "preparing"


def test_reply_field_changes_conflict_and_same_content_sends_once(tmp_path: Path) -> None:
    mapping, adapter, client = _reply_setup(tmp_path)
    first_in = _seed_cursor(adapter, client, subject="one", body="first inbound")
    second_in = _seed_cursor(
        adapter,
        client,
        subject="two",
        body="second inbound",
        rfc_message_id="<other-inbound@mail-identity.test>",
    )
    body = "original reply body"
    with CaseStore(tmp_path / "cases.db") as store:
        thread_a = register_inbound_refs(store, first_in)[1]
        thread_b = register_inbound_refs(store, second_in)[1]
        intent = ReplyThreadIntent(
            request_id="reply-lock",
            source_thread_id=thread_a,
            agent="grok-bot",
            identity="cursor",
            body=body,
        )
        first = reply_thread(store, intent, mapping=mapping, transport=adapter)
        omitted = reply_thread(
            store,
            ReplyThreadIntent(
                request_id="reply-lock",
                source_thread_id=thread_a,
                agent="grok-bot",
                body=body,
            ),
            mapping=mapping,
            transport=adapter,
        )
        assert omitted.to_dict() == first.to_dict()
        assert client.reply_calls == 1
        assert client.send_calls == 0
        changes = (
            ReplyThreadIntent(
                request_id="reply-lock",
                source_thread_id=thread_b,
                agent="grok-bot",
                identity="cursor",
                body=body,
            ),
            ReplyThreadIntent(
                request_id="reply-lock",
                source_thread_id=thread_a,
                agent="other-bot",
                identity="cursor",
                body=body,
            ),
            ReplyThreadIntent(
                request_id="reply-lock",
                source_thread_id=thread_a,
                agent="grok-bot",
                identity="github",
                body=body,
            ),
            ReplyThreadIntent(
                request_id="reply-lock",
                source_thread_id=thread_a,
                agent="grok-bot",
                identity="cursor",
                body="other reply body",
                case_id="case-b",
            ),
        )
        for changed in changes:
            with pytest.raises(RequestIdConflictError) as exc:
                reply_thread(store, changed, mapping=mapping, transport=adapter)
            _assert_no_echo(exc.value, body)
        assert client.reply_calls == 1
        stored = store.get_operation("reply-lock")
        assert stored is not None
        assert stored.state == "sent"
        assert stored.body == body
        assert stored.source_thread_id == first_in["threadId"]


def test_agent_unknown_identity_lists_no_names(tmp_path: Path) -> None:
    from aliaster.identities import load_identities

    path = tmp_path / "identities.yaml"
    path.write_text(SEND_YAML, encoding="utf-8")
    mapping = load_identities(path)
    with pytest.raises(IdentityNotFoundError) as exc:
        resolve_identity("nope", mapping)
    assert exc.value.to_agent_dict() == {
        "error": "identity_not_found",
        "message": "identity is not available",
    }
    detail = str(exc.value)
    for name in KNOWN_NAMES:
        assert name in detail
        assert name not in json.dumps(exc.value.to_agent_dict())
    assert_agent_payload(exc.value.to_agent_dict())

    from tests.test_mcp import _server

    agent_root = tmp_path / "agent"
    agent_root.mkdir()
    server, client, session, store = _server(agent_root)
    try:
        result = server.call_tool(
            "mail.send_mail",
            {
                "identity": "nope",
                "recipient": "support@cursor.com",
                "request_id": "missing-ident",
            },
        )
        assert result.is_error is True
        assert result.payload == {
            "error": "identity_not_found",
            "message": "identity is not available",
        }
        blob = json.dumps(result.payload)
        for name in KNOWN_NAMES:
            assert name not in blob
        assert client.send_calls == 0
        assert session.create_contact_calls == []
    finally:
        store.close()


def test_reserved_confirmation_payload_passes_agent_check() -> None:
    sample = {
        "error": "needs_confirmation",
        "message": "send needs confirmation before it can proceed",
        "confirmation": {
            "id": "cfm_sample_1",
            "kind": "send_mail",
            "identity": "cursor",
            "request_id": "req-sample",
            "expires_at": "2026-12-01T00:00:00+00:00",
            "status": "pending",
        },
    }
    assert_agent_payload(sample)
    wrapped = ToolCallResult(sample, is_error=True)
    assert wrapped.is_error is True
    assert wrapped.to_mcp()["isError"] is True
    assert_agent_payload(wrapped.to_mcp()["structuredContent"])
    for reason in (
        "domain_not_allowed",
        "disabled",
        "binding_ambiguous",
        "inventory_incomplete",
        "create_not_allowed",
    ):
        assert_agent_payload(
            {
                "error": "alias_unavailable",
                "message": "alias is not available",
                "reason": reason,
            }
        )
    assert_agent_payload(
        {
            "error": "provider_capability_unavailable",
            "message": "provider capability is not available",
            "capability": "create_alias",
        }
    )
    for code in (
        "confirmation_denied",
        "confirmation_expired",
        "confirmation_intent_mismatch",
    ):
        assert_agent_payload({"error": code, "message": "confirmation was not accepted"})
    for code in ("needs_confirmation", "not_a_real_code", "request_id_conflict", ""):
        assert agent_error_exit_code(code) == EXIT_OPERATION_FAILED
        assert agent_error_exit_code(code) != EXIT_RESERVED_CONFIRMATION
    assert EXIT_OK == 0
    assert EXIT_OPERATION_FAILED == 1
    assert EXIT_INPUT_OR_RUNTIME == 2
    assert EXIT_RESERVED_CONFIRMATION == 3


def test_reserved_codes_and_tables_are_not_occupied() -> None:
    assigned = re.compile(r"""code\s*=\s*["']([^"']+)["']""")
    for path in SRC.rglob("*.py"):
        for match in assigned.finditer(path.read_text(encoding="utf-8")):
            assert match.group(1) not in RESERVED_AGENT_ERROR_CODES
    cli = (SRC / "mail_cli.py").read_text(encoding="utf-8")
    assert "EXIT_RESERVED_CONFIRMATION" not in cli
    assert "Exit(3)" not in cli
    blob = "\n".join(path.read_text(encoding="utf-8") for path in SRC.rglob("*.py"))
    assert "_new_request_id" not in blob
    schema = (SRC / "cases.py").read_text(encoding="utf-8")
    for name in RESERVED_TABLES:
        assert name not in schema
    assert "confirmation_id" not in schema
    assert re.search(r"\borigin\s+TEXT\b", schema) is None


def _assert_redacted_conflict(payload: dict, *needles: str) -> None:
    assert payload["error"] == "request_id_conflict"
    assert payload["message"] == "request_id was already used with different content"
    blob = json.dumps(payload, ensure_ascii=False)
    for needle in (*needles, *KNOWN_NAMES):
        assert needle not in blob


def _watch_resolve(service: MailService) -> list[str | None]:
    seen: list[str | None] = []
    real = service._pool.resolve

    def wrapped(**kwargs: object) -> object:
        identity = kwargs.get("identity")
        seen.append(identity if isinstance(identity, str) else None)
        return real(**kwargs)

    service._pool.resolve = wrapped  # type: ignore[method-assign]
    return seen


def test_send_call_tool_unknown_identity_conflicts_before_transport(tmp_path: Path) -> None:
    mapping, adapter, client, session = _send_setup(tmp_path)
    subject = "original subject"
    body = "original body"
    store = CaseStore(tmp_path / "cases.db")
    service = MailService.from_parts(
        mapping=mapping,
        store=store,
        adapter=adapter,
        agent="grok-bot",
        session=session,
    )
    try:
        first = service.call_tool(
            "mail.send_mail",
            {
                "identity": "cursor",
                "recipient": "support@cursor.com",
                "subject": subject,
                "body": body,
                "request_id": "send-entry",
            },
        )
        assert first.is_error is False
        again = service.call_tool(
            "mail.send_mail",
            {
                "identity": "cursor",
                "recipient": "support@cursor.com",
                "subject": subject,
                "body": body,
                "request_id": "send-entry",
            },
        )
        assert again.payload == first.payload
        assert client.send_calls == 1
        seen = _watch_resolve(service)
        conflict = service.call_tool(
            "mail.send_mail",
            {
                "identity": "no-such-name",
                "recipient": "support@cursor.com",
                "subject": subject,
                "body": body,
                "request_id": "send-entry",
            },
        )
        assert conflict.is_error is True
        _assert_redacted_conflict(conflict.payload, subject, body)
        assert "no-such-name" not in seen
        assert client.send_calls == 1
        assert len(session.create_contact_calls) == 1
        fresh = service.call_tool(
            "mail.send_mail",
            {
                "identity": "no-such-name",
                "recipient": "support@cursor.com",
                "subject": subject,
                "body": body,
                "request_id": "send-fresh",
            },
        )
        assert fresh.is_error is True
        assert fresh.payload == {
            "error": "identity_not_found",
            "message": "identity is not available",
        }
        fresh_blob = json.dumps(fresh.payload)
        for name in KNOWN_NAMES:
            assert name not in fresh_blob
        assert client.send_calls == 1
    finally:
        store.close()


def test_reply_call_tool_unknown_identity_conflicts_before_transport(tmp_path: Path) -> None:
    mapping, adapter, client = _reply_setup(tmp_path)
    inbound = _seed_cursor(adapter, client, subject="one", body="inbound")
    body = "original reply body"
    store = CaseStore(tmp_path / "cases.db")
    thread_ref = register_inbound_refs(store, inbound)[1]
    service = MailService.from_parts(
        mapping=mapping,
        store=store,
        adapter=adapter,
        agent="grok-bot",
    )
    try:
        first = service.call_tool(
            "mail.reply_thread",
            {
                "thread_id": thread_ref,
                "identity": "cursor",
                "body": body,
                "request_id": "reply-entry",
            },
        )
        assert first.is_error is False, first.payload
        again = service.call_tool(
            "mail.reply_thread",
            {
                "thread_id": thread_ref,
                "identity": "cursor",
                "body": body,
                "request_id": "reply-entry",
            },
        )
        assert again.payload == first.payload
        assert client.reply_calls == 1
        seen = _watch_resolve(service)
        conflict = service.call_tool(
            "mail.reply_thread",
            {
                "thread_id": thread_ref,
                "identity": "no-such-name",
                "body": body,
                "request_id": "reply-entry",
            },
        )
        assert conflict.is_error is True
        _assert_redacted_conflict(conflict.payload, body)
        assert "no-such-name" not in seen
        assert client.reply_calls == 1
        fresh = service.call_tool(
            "mail.reply_thread",
            {
                "thread_id": thread_ref,
                "identity": "no-such-name",
                "body": "another body",
                "request_id": "reply-fresh",
            },
        )
        assert fresh.is_error is True
        assert fresh.payload == {
            "error": "identity_not_found",
            "message": "identity is not available",
        }
        fresh_blob = json.dumps(fresh.payload)
        for name in KNOWN_NAMES:
            assert name not in fresh_blob
        assert client.reply_calls == 1
    finally:
        store.close()


def test_identity_discovery_fails_closed() -> None:
    assert "identity_discovery" not in _POLICY_ALLOWED_KEYS
    assert "identity_discovery" not in POLICY_SELECTION_KEYS
    with pytest.raises(IdentityConfigError, match="unsupported fields"):
        parse_policy_config({"timezone": "UTC", "identity_discovery": {"enabled": True}})
    example = (ROOT / "identities.example.yaml").read_text(encoding="utf-8")
    assert "identity_discovery" not in example
