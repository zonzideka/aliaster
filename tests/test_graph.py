"""Microsoft Graph MailTransport driver: capabilities + Fake + live HTTP (respx)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx
import pytest
import respx

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    ReplyThreadIntent,
    assert_agent_payload,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    IdentityConfigError,
    MailTransportError,
    UnsupportedTransportCapabilityError,
)
from aliaster.graph import (
    GRAPH_DATETIME_FLOOR,
    FakeGraphClient,
    GraphTransport,
    LiveGraphClient,
    _conversation_messages_params,
)
from aliaster.identities import load_identities
from aliaster.mcp import MailMcpServer
from aliaster.outbox import Operation
from aliaster.refs import is_message_ref, is_thread_ref
from aliaster.transaction import reply_thread
from aliaster.transport import (
    DRIVER_GRAPH,
    GRAPH_AVAILABLE,
    GRAPH_PROFILE,
    TransportCapability,
    TransportCatalog,
    parse_transport_catalog,
    required_transport_capabilities,
)
from tests.helpers import register_inbound_refs

BASE = "https://graph.microsoft.com/v1.0"

YAML = """
identities:
  m365.example:
    alias: m365@example.edu
    mailbox: graph-box
    transport: graph-a
    send_mode: new-thread
    state: CREATED
mailboxes:
  graph-box:
    provider: graph
    account: user
transports:
  graph-a:
    driver: graph
"""


YAML_ACTIVE_REPLY = """
identities:
  m365.example:
    alias: m365@example.edu
    mailbox: graph-box
    transport: graph-a
    send_mode: reply-only
    state: ACTIVE
mailboxes:
  graph-box:
    provider: graph
    account: user
transports:
  graph-a:
    driver: graph
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - REPLY
  allowlist:
    domains:
      - example.com
  daily_quota:
    default: 100
"""


def _mapping(tmp_path: Path, text: str = YAML):
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return load_identities(path)


def _orderby_property(orderby: str | None) -> str | None:
    text = (orderby or "").strip()
    if not text:
        return None
    return text.split()[0]


def _filter_clauses(filter_text: str | None) -> list[str]:
    text = (filter_text or "").strip()
    if not text:
        return []
    return [part.strip() for part in re.split(r"\s+and\s+", text, flags=re.IGNORECASE)]


def _filter_excludes_drafts(filter_text: str | None) -> bool:
    return "isdraft eq false" in (filter_text or "").lower()


def graph_list_messages_enforcing_inefficient_filter(
    request: httpx.Request,
    *,
    payload: dict[str, object],
) -> httpx.Response:
    """Mock Graph List messages InefficientFilter (filter + orderby contract).

    ``$orderby`` properties must appear first in ``$filter``. The previous
    conversation query (``conversationId`` filter + ``receivedDateTime``
    orderby) must 400 here; an unconditional 200 would hide the bug.
    """
    params = request.url.params
    field = _orderby_property(params.get("$orderby"))
    if field:
        clauses = _filter_clauses(params.get("$filter"))
        if not clauses or not clauses[0].lower().startswith(field.lower()):
            return httpx.Response(
                400,
                json={
                    "error": {
                        "code": "InefficientFilter",
                        "message": (
                            "The restriction or sort order is too complex "
                            "for this operation."
                        ),
                    }
                },
            )
    return httpx.Response(200, json=payload)


_CONVERSATION_MESSAGE = {
    "id": "MSG-LATEST",
    "conversationId": "conv-1",
    "receivedDateTime": "2026-09-10T12:00:00Z",
    "internetMessageId": "<inbound@mail-identity.test>",
    "isDraft": False,
    "subject": "Invoice 42",
    "from": {"emailAddress": {"address": "billing@example.com"}},
    "toRecipients": [{"emailAddress": {"address": "m365@example.edu"}}],
    "bodyPreview": "please pay",
}

_UNSENT_REPLY_DRAFT = {
    "id": "DRAFT-1",
    "conversationId": "conv-1",
    "receivedDateTime": "2026-09-10T12:05:00Z",
    "internetMessageId": "<mi-first@aliaster.invalid>",
    "isDraft": True,
    "subject": "Invoice 42",
    "bodyPreview": "Reply body",
}


def _op(**kw) -> Operation:
    base = dict(
        request_id="req-1",
        case_id="case-1",
        kind="send_mail",
        state="sending",
        agent="ops",
        outbound_message_id="<mi-abc@aliaster.invalid>",
        identity="m365.example",
        recipient="them@example.com",
        subject="Hello",
        body="Body text",
    )
    base.update(kw)
    return Operation(**base)


# --- capabilities honesty -------------------------------------------------


def test_capabilities_are_honest(tmp_path: Path) -> None:
    transport = GraphTransport(_mapping(tmp_path), client=FakeGraphClient())
    caps = transport.capabilities()
    assert caps == GRAPH_AVAILABLE
    assert GRAPH_AVAILABLE == GRAPH_PROFILE
    assert TransportCapability.SEND_MESSAGE in caps
    assert TransportCapability.NATIVE_THREAD_REF in caps
    assert TransportCapability.RECONCILE_MESSAGE_ID in caps
    assert TransportCapability.REPLY_THREAD in caps
    assert TransportCapability.SET_MESSAGE_ID in caps


def test_send_mode_gating_matches_capabilities() -> None:
    assert GRAPH_AVAILABLE == GRAPH_PROFILE
    assert required_transport_capabilities("read-only") <= GRAPH_AVAILABLE
    assert required_transport_capabilities("new-thread") <= GRAPH_AVAILABLE
    assert required_transport_capabilities("reply-only") <= GRAPH_AVAILABLE
    assert required_transport_capabilities("allow") <= GRAPH_AVAILABLE


def test_unconfigured_fails_closed(tmp_path: Path) -> None:
    transport = GraphTransport(_mapping(tmp_path))  # no client
    assert transport.capabilities() == frozenset()
    with pytest.raises(UnsupportedTransportCapabilityError):
        transport.send(_op())
    with pytest.raises(UnsupportedTransportCapabilityError):
        transport.reply(_op(kind="reply_thread", source_thread_id="gconv-1"))
    with pytest.raises(UnsupportedTransportCapabilityError):
        transport.get_thread("gconv-1", identity="m365.example")


# --- Fake conformance -----------------------------------------------------


def test_fake_send_reconcile_read_search(tmp_path: Path) -> None:
    client = FakeGraphClient()
    transport = GraphTransport(_mapping(tmp_path), client=client)
    receipt = transport.send(_op())
    assert receipt.message_id
    assert receipt.thread_id
    reconciled = transport.reconcile("<mi-abc@aliaster.invalid>")
    assert reconciled is not None
    assert reconciled.provider_thread_id == receipt.thread_id
    assert transport.reconcile("<mi-missing@aliaster.invalid>") is None

    view = transport.get_thread(receipt.thread_id, identity="m365.example")
    assert view.thread_id == receipt.thread_id

    client.seed_inbound(
        account="user",
        to="m365@example.edu",
        subject="Invoice 42",
        body="please pay",
        sender="billing@example.com",
    )
    results = transport.search("Invoice", identity="m365.example")
    assert any("Invoice" in (item.subject or "") for item in results)


def test_fake_reply_stays_in_native_conversation(tmp_path: Path) -> None:
    client = FakeGraphClient()
    transport = GraphTransport(_mapping(tmp_path), client=client)
    inbound = client.seed_inbound(
        account="user",
        to="m365@example.edu",
        thread_id="gconv-in",
        subject="Invoice 42",
        body="please pay",
        sender="billing@example.com",
    )
    receipt = transport.reply(
        _op(
            kind="reply_thread",
            source_thread_id=inbound["threadId"],
            outbound_message_id="<mi-reply@aliaster.invalid>",
            body="paid, thanks",
        )
    )
    assert receipt.message_id == "<mi-reply@aliaster.invalid>"
    assert receipt.thread_id == inbound["threadId"]
    view = transport.get_thread(receipt.thread_id, identity="m365.example")
    assert view.thread_id == inbound["threadId"]
    assert len(view.messages) == 2
    assert receipt.message_id == "<mi-reply@aliaster.invalid>"
    # Agent-facing receipt is only message_id / thread_id.
    assert set(receipt.__dict__) == {"message_id", "thread_id"}


def test_reply_requires_source_thread_id_and_message_id_marker(tmp_path: Path) -> None:
    transport = GraphTransport(_mapping(tmp_path), client=FakeGraphClient())
    with pytest.raises(IdentityConfigError, match="source_thread_id"):
        transport.reply(_op(kind="reply_thread", source_thread_id=""))
    with pytest.raises(IdentityConfigError, match="Message-ID marker"):
        transport.reply(
            _op(
                kind="reply_thread",
                source_thread_id="gconv-1",
                outbound_message_id="",
            )
        )


def test_fake_reply_missing_thread_fails_closed(tmp_path: Path) -> None:
    transport = GraphTransport(_mapping(tmp_path), client=FakeGraphClient())
    with pytest.raises(MailTransportError, match="thread not found"):
        transport.reply(_op(kind="reply_thread", source_thread_id="gconv-missing"))


def test_provider_mismatch_fails_closed(tmp_path: Path) -> None:
    text = YAML.replace("provider: graph", "provider: gmail")
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    mapping = load_identities(path)
    transport = GraphTransport(mapping, client=FakeGraphClient())
    with pytest.raises(IdentityConfigError, match="not supported"):
        transport.send(_op())


def test_fake_unsent_draft_does_not_reconcile_as_sent(tmp_path: Path) -> None:
    client = FakeGraphClient()
    transport = GraphTransport(_mapping(tmp_path), client=client)
    client.seed_draft(
        account="user",
        rfc_message_id="<mi-draft@aliaster.invalid>",
        thread_id="gconv-draft",
    )
    assert transport.find_by_rfc_message_id("<mi-draft@aliaster.invalid>") is None
    assert transport.reconcile("<mi-draft@aliaster.invalid>") is None


def test_fake_reply_skips_unsent_draft_as_create_reply_source(tmp_path: Path) -> None:
    client = FakeGraphClient()
    transport = GraphTransport(_mapping(tmp_path), client=client)
    inbound = client.seed_inbound(
        account="user",
        to="m365@example.edu",
        thread_id="gconv-in",
        subject="Invoice 42",
        body="please pay",
        sender="billing@example.com",
    )
    client.seed_draft(
        account="user",
        rfc_message_id="<mi-stuck@aliaster.invalid>",
        thread_id=inbound["threadId"],
        to="wrong-draft@example.com",
        body="partial reply",
    )
    receipt = transport.reply(
        _op(
            kind="reply_thread",
            source_thread_id=inbound["threadId"],
            outbound_message_id="<mi-retry@aliaster.invalid>",
            body="paid, thanks",
        )
    )
    assert receipt.thread_id == inbound["threadId"]
    assert receipt.message_id == "<mi-retry@aliaster.invalid>"
    assert set(receipt.__dict__) == {"message_id", "thread_id"}
    sent = [
        item
        for item in client.messages.values()
        if item.get("rfc_message_id") == "<mi-retry@aliaster.invalid>"
    ]
    assert len(sent) == 1
    assert sent[0].get("is_draft") is False
    assert sent[0].get("to") == "billing@example.com"
    assert transport.reconcile("<mi-stuck@aliaster.invalid>") is None


def test_identities_for_thread_and_product_reply_thread(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, YAML_ACTIVE_REPLY)
    client = FakeGraphClient()
    transport = GraphTransport(mapping, client=client)
    inbound = client.seed_inbound(
        account="user",
        to="m365@example.edu",
        thread_id="gconv-in",
        subject="Invoice 42",
        body="please pay",
        sender="billing@example.com",
    )
    assert transport.identities_for_thread(inbound["threadId"]) == ("m365.example",)

    with CaseStore(tmp_path / "cases.db") as store:
        mapping.bind_store(store)
        store.upsert(
            "ticket",
            identity="m365.example",
            recipient="billing@example.com",
            status="open",
            agent="grok-bot",
            gmail_thread_id=inbound["threadId"],
        )
        thread_ref = register_inbound_refs(
            store, inbound, mailbox_account="user", provider="graph"
        )[1]
        result = reply_thread(
            store,
            ReplyThreadIntent(
                request_id="graph-reply-p1",
                source_thread_id=thread_ref,
                case_id="ticket",
                identity="m365.example",
                agent="grok-bot",
                body="paid, thanks",
            ),
            mapping=mapping,
            transport=transport,
        )
        payload = result.to_dict()
        assert set(payload) == {"message_id", "thread_id", "case_id"}
        assert payload["thread_id"] == thread_ref
        assert payload["case_id"] == "ticket"
        assert is_message_ref(payload["message_id"])
        assert is_thread_ref(payload["thread_id"])
        blob = str(payload).lower()
        for key in AGENT_FORBIDDEN_FIELDS:
            assert key not in payload
            assert key not in blob
        op = store.get_operation("graph-reply-p1")
        assert op is not None
        assert op.state == "sent"
        assert op.kind == "reply_thread"
        assert op.source_thread_id == inbound["threadId"]

        server = MailMcpServer.from_parts(
            mapping=mapping,
            store=store,
            adapter=transport,
            agent="grok-bot",
        )
        search = server.call_tool(
            "mail.search_mail",
            {"query": "Invoice", "identity": "m365.example"},
        )
        assert search.is_error is False
        assert search.payload["results"]
        assert_agent_payload(search.payload)

        inbound2 = client.seed_inbound(
            account="user",
            to="m365@example.edu",
            thread_id="gconv-mcp",
            subject="Follow-up",
            body="second thread",
            sender="billing@example.com",
        )
        thread_ref2 = register_inbound_refs(
            store, inbound2, mailbox_account="user", provider="graph"
        )[1]
        reply = server.call_tool(
            "mail.reply_thread",
            {
                "thread_id": thread_ref2,
                "identity": "m365.example",
                "body": "on it",
                "request_id": "graph-mcp-reply",
            },
        )
        assert reply.is_error is False
        mcp_payload = reply.payload
        assert set(mcp_payload) == {"message_id", "thread_id", "case_id"}
        assert mcp_payload["thread_id"] == thread_ref2
        assert is_message_ref(mcp_payload["message_id"])
        assert_agent_payload(mcp_payload)


# --- live client over mocked Graph HTTP (respx) ---------------------------


def _live_transport(tmp_path: Path) -> GraphTransport:
    return GraphTransport(
        _mapping(tmp_path), client=LiveGraphClient(token="test-token", base_url=BASE)
    )


@respx.mock
def test_live_send_maps_graph_http(tmp_path: Path) -> None:
    create = respx.post(f"{BASE}/users/user/messages").mock(
        return_value=httpx.Response(
            201,
            json={
                "id": "AAA",
                "conversationId": "conv-1",
                "internetMessageId": "<mi-abc@aliaster.invalid>",
            },
        )
    )
    send = respx.post(f"{BASE}/users/user/messages/AAA/send").mock(
        return_value=httpx.Response(202)
    )
    transport = _live_transport(tmp_path)
    receipt = transport.send(_op())
    assert create.called and send.called
    assert receipt.message_id == "<mi-abc@aliaster.invalid>"
    assert receipt.thread_id == "conv-1"


@respx.mock
def test_live_reconcile_filters_by_internet_message_id(tmp_path: Path) -> None:
    route = respx.get(url__startswith=f"{BASE}/users/user/messages").mock(
        return_value=httpx.Response(
            200,
            json={
                "value": [
                    {
                        "internetMessageId": "<mi-abc@aliaster.invalid>",
                        "conversationId": "conv-1",
                        "subject": "Hi",
                        "isDraft": False,
                    }
                ]
            },
        )
    )
    transport = _live_transport(tmp_path)
    receipt = transport.find_by_rfc_message_id("<mi-abc@aliaster.invalid>")
    assert route.called
    filt = route.calls.last.request.url.params.get("$filter") or ""
    assert "internetMessageId eq '<mi-abc@aliaster.invalid>'" in filt
    assert "isDraft eq false" in filt
    assert receipt is not None
    assert receipt.thread_id == "conv-1"


@respx.mock
def test_live_reconcile_skips_unsent_draft(tmp_path: Path) -> None:
    respx.get(url__startswith=f"{BASE}/users/user/messages").mock(
        return_value=httpx.Response(
            200,
            json={
                "value": [
                    {
                        "id": "DRAFT-1",
                        "internetMessageId": "<mi-abc@aliaster.invalid>",
                        "conversationId": "conv-1",
                        "isDraft": True,
                    }
                ]
            },
        )
    )
    transport = _live_transport(tmp_path)
    assert transport.find_by_rfc_message_id("<mi-abc@aliaster.invalid>") is None
    assert transport.reconcile("<mi-abc@aliaster.invalid>") is None


@respx.mock
def test_live_get_thread_and_search(tmp_path: Path) -> None:
    respx.get(url__startswith=f"{BASE}/users/user/messages").mock(
        side_effect=lambda request: graph_list_messages_enforcing_inefficient_filter(
            request, payload={"value": [_CONVERSATION_MESSAGE]}
        )
    )
    transport = _live_transport(tmp_path)
    view = transport.get_thread("conv-1", identity="m365.example")
    assert view.thread_id == "conv-1"
    results = transport.search("Invoice", identity="m365.example")
    assert any("Invoice" in (item.subject or "") for item in results)


def test_conversation_messages_params_lead_filter_with_orderby_field() -> None:
    params = _conversation_messages_params("conv-1", newest_first=True, top=1)
    assert params["$orderby"] == "receivedDateTime desc"
    assert params["$filter"].startswith(f"receivedDateTime ge {GRAPH_DATETIME_FLOOR}")
    assert "conversationId eq 'conv-1'" in params["$filter"]
    assert params["$top"] == "1"
    oldest = _conversation_messages_params("conv-1", newest_first=False)
    assert oldest["$orderby"] == "receivedDateTime asc"
    assert oldest["$filter"].startswith("receivedDateTime ge ")
    reply_src = _conversation_messages_params(
        "conv-1", newest_first=True, top=1, exclude_drafts=True
    )
    assert reply_src["$filter"].startswith(f"receivedDateTime ge {GRAPH_DATETIME_FLOOR}")
    assert "isDraft eq false" in reply_src["$filter"]
    assert reply_src["$filter"].index("receivedDateTime") < reply_src["$filter"].index(
        "isDraft"
    )


@respx.mock
def test_graph_list_messages_mock_enforces_inefficient_filter() -> None:
    respx.get(url__startswith=f"{BASE}/users/user/messages").mock(
        side_effect=lambda request: graph_list_messages_enforcing_inefficient_filter(
            request, payload={"value": [_CONVERSATION_MESSAGE]}
        )
    )
    with httpx.Client(base_url=BASE) as client:
        illegal = client.get(
            "/users/user/messages",
            params={
                "$filter": "conversationId eq 'conv-1'",
                "$orderby": "receivedDateTime desc",
                "$top": "1",
            },
        )
        assert illegal.status_code == 400
        assert illegal.json()["error"]["code"] == "InefficientFilter"
        legal = client.get(
            "/users/user/messages",
            params=_conversation_messages_params("conv-1", newest_first=True, top=1),
        )
        assert legal.status_code == 200
        assert legal.json()["value"][0]["id"] == "MSG-LATEST"
        legal_reply_src = client.get(
            "/users/user/messages",
            params=_conversation_messages_params(
                "conv-1", newest_first=True, top=1, exclude_drafts=True
            ),
        )
        assert legal_reply_src.status_code == 200


@respx.mock
def test_live_reply_maps_create_update_send(tmp_path: Path) -> None:
    listed = respx.get(url__startswith=f"{BASE}/users/user/messages").mock(
        side_effect=lambda request: graph_list_messages_enforcing_inefficient_filter(
            request, payload={"value": [_CONVERSATION_MESSAGE]}
        )
    )
    create = respx.post(f"{BASE}/users/user/messages/MSG-LATEST/createReply").mock(
        return_value=httpx.Response(
            201,
            json={"id": "DRAFT-1", "conversationId": "conv-1"},
        )
    )
    update = respx.patch(f"{BASE}/users/user/messages/DRAFT-1").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "DRAFT-1",
                "conversationId": "conv-1",
                "internetMessageId": "<mi-abc@aliaster.invalid>",
            },
        )
    )
    send = respx.post(f"{BASE}/users/user/messages/DRAFT-1/send").mock(
        return_value=httpx.Response(202)
    )
    transport = _live_transport(tmp_path)
    receipt = transport.reply(
        _op(
            kind="reply_thread",
            source_thread_id="conv-1",
            outbound_message_id="<mi-abc@aliaster.invalid>",
            body="Reply body",
        )
    )
    assert listed.called and create.called and update.called and send.called
    listed_req = listed.calls.last.request
    filt = listed_req.url.params.get("$filter") or ""
    orderby = listed_req.url.params.get("$orderby") or ""
    assert orderby == "receivedDateTime desc"
    assert filt.lower().startswith("receiveddatetime ge ")
    assert "conversationId eq 'conv-1'" in filt
    assert "isDraft eq false" in filt
    assert listed_req.url.params.get("$top") == "1"
    patched = update.calls.last.request
    assert patched.content
    payload = json.loads(patched.content.decode("utf-8"))
    assert payload["internetMessageId"] == "<mi-abc@aliaster.invalid>"
    assert payload["body"]["content"] == "Reply body"
    assert receipt.message_id == "<mi-abc@aliaster.invalid>"
    assert receipt.thread_id == "conv-1"
    assert set(receipt.__dict__) == {"message_id", "thread_id"}


@respx.mock
def test_live_reply_send_failure_does_not_reconcile_unsent_draft(tmp_path: Path) -> None:
    def list_messages(request: httpx.Request) -> httpx.Response:
        filt = request.url.params.get("$filter") or ""
        if "internetMessageId" in filt:
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "DRAFT-1",
                            "conversationId": "conv-1",
                            "internetMessageId": "<mi-abc@aliaster.invalid>",
                            "isDraft": True,
                        }
                    ]
                },
            )
        return graph_list_messages_enforcing_inefficient_filter(
            request, payload={"value": [_CONVERSATION_MESSAGE]}
        )

    listed = respx.get(url__startswith=f"{BASE}/users/user/messages").mock(
        side_effect=list_messages
    )
    create = respx.post(f"{BASE}/users/user/messages/MSG-LATEST/createReply").mock(
        return_value=httpx.Response(
            201,
            json={"id": "DRAFT-1", "conversationId": "conv-1"},
        )
    )
    update = respx.patch(f"{BASE}/users/user/messages/DRAFT-1").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "DRAFT-1",
                "conversationId": "conv-1",
                "internetMessageId": "<mi-abc@aliaster.invalid>",
                "isDraft": True,
            },
        )
    )
    send = respx.post(f"{BASE}/users/user/messages/DRAFT-1/send").mock(
        return_value=httpx.Response(503, json={"error": {"message": "unavailable"}})
    )
    transport = _live_transport(tmp_path)
    with pytest.raises(MailTransportError):
        transport.reply(
            _op(
                kind="reply_thread",
                source_thread_id="conv-1",
                outbound_message_id="<mi-abc@aliaster.invalid>",
                body="Reply body",
            )
        )
    assert listed.called and create.called and update.called and send.called
    assert transport.find_by_rfc_message_id("<mi-abc@aliaster.invalid>") is None
    assert transport.reconcile("<mi-abc@aliaster.invalid>") is None


@respx.mock
def test_live_reply_after_send_failure_does_not_create_reply_on_draft(
    tmp_path: Path,
) -> None:
    state = {"leftover_draft": False, "sends": 0}

    def list_messages(request: httpx.Request) -> httpx.Response:
        blocked = graph_list_messages_enforcing_inefficient_filter(
            request, payload={"value": []}
        )
        if blocked.status_code == 400:
            return blocked
        filt = request.url.params.get("$filter") or ""
        if "internetMessageId" in filt:
            items: list[dict[str, object]] = (
                [dict(_UNSENT_REPLY_DRAFT)] if state["leftover_draft"] else []
            )
            if _filter_excludes_drafts(filt):
                items = [item for item in items if item.get("isDraft") is not True]
            return httpx.Response(200, json={"value": items})
        items = [dict(_CONVERSATION_MESSAGE)]
        if state["leftover_draft"]:
            items = [dict(_UNSENT_REPLY_DRAFT), dict(_CONVERSATION_MESSAGE)]
        if _filter_excludes_drafts(filt):
            items = [item for item in items if item.get("isDraft") is not True]
        top = request.url.params.get("$top")
        if top:
            items = items[: int(top)]
        return httpx.Response(200, json={"value": items})

    def create_reply(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/messages/DRAFT-1/createReply" in url:
            return httpx.Response(
                400,
                json={
                    "error": {
                        "code": "ErrorInvalidReferenceItem",
                        "message": "Cannot reply to a draft",
                    }
                },
            )
        if "/messages/MSG-LATEST/createReply" in url:
            draft_id = "DRAFT-2" if state["leftover_draft"] else "DRAFT-1"
            return httpx.Response(
                201, json={"id": draft_id, "conversationId": "conv-1"}
            )
        return httpx.Response(404, json={"error": {"message": "not found"}})

    def send_draft(request: httpx.Request) -> httpx.Response:
        state["sends"] += 1
        if state["sends"] == 1:
            state["leftover_draft"] = True
            return httpx.Response(
                503, json={"error": {"message": "unavailable"}}
            )
        return httpx.Response(202)

    listed = respx.get(url__startswith=f"{BASE}/users/user/messages").mock(
        side_effect=list_messages
    )
    create = respx.post(
        url__regex=rf"{re.escape(BASE)}/users/user/messages/[^/]+/createReply$"
    ).mock(side_effect=create_reply)
    update = respx.patch(
        url__regex=rf"{re.escape(BASE)}/users/user/messages/[^/]+$"
    ).mock(
        return_value=httpx.Response(
            200,
            json={"id": "DRAFT-2", "conversationId": "conv-1", "isDraft": True},
        )
    )
    send = respx.post(
        url__regex=rf"{re.escape(BASE)}/users/user/messages/[^/]+/send$"
    ).mock(side_effect=send_draft)
    transport = _live_transport(tmp_path)
    with pytest.raises(MailTransportError):
        transport.reply(
            _op(
                kind="reply_thread",
                source_thread_id="conv-1",
                outbound_message_id="<mi-first@aliaster.invalid>",
                body="Reply body",
            )
        )
    assert transport.find_by_rfc_message_id("<mi-first@aliaster.invalid>") is None
    assert transport.reconcile("<mi-first@aliaster.invalid>") is None
    receipt = transport.reply(
        _op(
            kind="reply_thread",
            source_thread_id="conv-1",
            outbound_message_id="<mi-retry@aliaster.invalid>",
            body="Retry body",
        )
    )
    create_urls = [str(call.request.url) for call in create.calls]
    assert create_urls
    assert all("/messages/MSG-LATEST/createReply" in url for url in create_urls)
    assert not any("/messages/DRAFT-1/createReply" in url for url in create_urls)
    assert listed.called and update.called and send.called
    assert state["sends"] == 2
    assert receipt.message_id == "<mi-retry@aliaster.invalid>"
    assert receipt.thread_id == "conv-1"
    assert set(receipt.__dict__) == {"message_id", "thread_id"}


@respx.mock
def test_live_send_maps_http_errors(tmp_path: Path) -> None:
    respx.post(f"{BASE}/users/user/messages").mock(
        return_value=httpx.Response(401, json={"error": {"message": "unauthorized"}})
    )
    transport = _live_transport(tmp_path)
    with pytest.raises(MailTransportError):
        transport.send(_op())


def test_live_from_env_requires_token(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("ALIASTER_GRAPH_TOKEN", raising=False)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(IdentityConfigError, match="bearer token"):
        LiveGraphClient.from_env()


# --- catalog wiring -------------------------------------------------------


def test_catalog_resolves_and_reports_capabilities() -> None:
    catalog = parse_transport_catalog({"graph-a": {"driver": "graph"}})
    assert catalog.driver_for("graph-a") == DRIVER_GRAPH
    assert catalog.capabilities_for("graph-a") == GRAPH_AVAILABLE


def test_bare_graph_spelling_resolves_without_catalog() -> None:
    empty = TransportCatalog()
    assert empty.driver_for("graph") == DRIVER_GRAPH
    assert empty.driver_for("ms-graph") == DRIVER_GRAPH
    assert empty.driver_for("gmail-api-a") != DRIVER_GRAPH


def test_build_constructs_driver_from_mapping(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    transport = mapping.transports.build("graph-a", mapping=mapping)
    assert isinstance(transport, GraphTransport)
    # No FAKE env and no token -> fail-closed (empty capabilities).
    assert transport.capabilities() == frozenset()
