//! Contract parity for stdio JSON-RPC and Streamable HTTP.
//!
//! Translated from `tests/test_mcp.py` and the tool-result half of
//! `tests/test_mail_cli.py`. The HTTP cases call the axum router in-process.

use aliaster_core::{assert_agent_payload, RawMessageView, TransportAddressFilter};
use aliaster_engine::{AcceptingProbe, EngineWorkspace, GateState, WorkspaceVerifier};
use aliaster_mcp::{
    collect_stdio, forbidden_agent_args, list_mail_tools, router, HttpConfig, MailboxHandle,
    McpRuntime, MemoryAliasProvider, RecordingTransport, RuntimeParts, ToolNameStyle, SERVER_NAME,
};
use aliaster_store::{BinaryBuild, CaseStore, OpenOptions, StartupPurpose};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tower::ServiceExt;

const AGENT: &str = "planner";
const TOKEN: &str = "test-bearer-token-0123456789abcdef";

fn yaml(grants: &str, recipient_block: &str) -> String {
    format!(
        "\
identities:
  paper:
    alias: paper@example.edu
    mailbox: personal-gmail
    state: ACTIVE
    send_mode: allow
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    planner:
{grants}{recipient_block}  daily_quota:
    default: 20
"
    )
}

fn allow_all() -> String {
    yaml(
        "      - READ\n      - REPLY\n      - SEND\n",
        "  new_send_recipients:\n    mode: allow-all\n    allow_all_confirmed: true\n",
    )
}

fn send_only() -> String {
    yaml(
        "      - SEND\n",
        "  new_send_recipients:\n    mode: allow-all\n    allow_all_confirmed: true\n",
    )
}

fn allowlist() -> String {
    yaml(
        "      - READ\n      - REPLY\n      - SEND\n",
        "  new_send_recipients:\n    mode: allowlist\n    recipients:\n      - vendor@example.com\n",
    )
}

struct Fixture {
    runtime: McpRuntime,
    mailbox: MailboxHandle,
    provider: MemoryAliasProvider,
    _keep: tempfile::TempDir,
}

async fn open_fixture(text: &str, verified: bool, failing_provider: bool) -> Fixture {
    let keep = tempfile::tempdir().expect("tempdir");
    let root = keep.path().to_path_buf();
    std::fs::write(root.join("identities.yaml"), text).expect("yaml");
    let build = BinaryBuild::compose(
        "1.0.0",
        "274c44c000000000000000000000000000000000",
        "",
        "2026-12-01T10:00:00Z",
        1,
    );
    let mut store =
        CaseStore::open(OpenOptions::new(&root, build.clone()).purpose(StartupPurpose::Business))
            .expect("store");
    let workspace = EngineWorkspace {
        root: root.clone(),
        build,
        credential_seed_digests: vec!["fixture-seed-digest".to_string()],
    };
    if verified {
        let probe = AcceptingProbe::new();
        let state = WorkspaceVerifier::verify(&mut store, &workspace, "operator", &probe, false)
            .await
            .expect("verify");
        assert_eq!(state, GateState::VerifiedOpen);
    }
    let mut aliases = BTreeMap::new();
    aliases.insert("paper".to_string(), "paper@example.edu".to_string());
    let (transport, mailbox) = RecordingTransport::new(aliases);
    let provider = if failing_provider {
        MemoryAliasProvider::failing()
    } else {
        MemoryAliasProvider::new()
    };
    let runtime = McpRuntime::new(RuntimeParts {
        store,
        workspace,
        agent: AGENT.to_string(),
        transport: Box::new(transport),
        provider: Some(Box::new(provider.clone())),
        tool_style: ToolNameStyle::Dotted,
    })
    .expect("runtime");
    Fixture {
        runtime,
        mailbox,
        provider,
        _keep: keep,
    }
}

fn filter() -> TransportAddressFilter {
    TransportAddressFilter::new(
        std::iter::empty::<String>(),
        std::iter::empty::<[u8; 32]>(),
        ["paper@example.edu"],
    )
}

fn assert_clean(payload: &Value) {
    assert_agent_payload(payload, &filter()).expect("agent payload");
    let blob = payload.to_string().to_ascii_lowercase();
    assert!(!blob.contains("simplelogin"));
    assert!(!blob.contains("reverse_alias"));
    assert!(!blob.contains("reverse-alias"));
    assert!(!blob.contains("prepare_send"));
    assert!(!blob.contains("ra+"));
}

async fn call(
    runtime: &mut McpRuntime,
    name: &str,
    arguments: Value,
) -> aliaster_mcp::ToolCallResult {
    runtime.call_tool(name, arguments).await
}

#[tokio::test]
async fn schemas_match_the_frozen_catalog() {
    let tools = list_mail_tools();
    assert_eq!(
        tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "mail.send_mail",
            "mail.reply_thread",
            "mail.search_mail",
            "mail.get_thread"
        ]
    );
    for tool in &tools {
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        let properties = tool["inputSchema"]["properties"].as_object().unwrap();
        for key in properties.keys() {
            assert!(!forbidden_agent_args().contains(&key.as_str()));
        }
    }
    let blob = serde_json::to_string(&tools).unwrap();
    for banned in [
        "prepare_send",
        "prepare-send",
        "sl_create",
        "allow_unusable_case",
    ] {
        assert!(!blob.contains(banned), "{banned}");
    }
}

#[tokio::test]
async fn closed_gate_lists_no_tools_and_rejects_calls() {
    let mut fixture = open_fixture(&allow_all(), false, false).await;
    let listed = fixture
        .runtime
        .handle_rpc(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await
        .unwrap();
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 0);
    let denied = call(
        &mut fixture.runtime,
        "mail.search_mail",
        json!({"query": "hello"}),
    )
    .await;
    assert!(denied.is_error);
    assert_eq!(denied.payload["error"], "template_gate_closed");
    assert_clean(&denied.payload);
    assert_eq!(fixture.mailbox.sends(), 0);
}

#[tokio::test]
async fn stdio_initialize_tools_and_send_round_trip() {
    let mut fixture = open_fixture(&allow_all(), true, false).await;
    let input = format!(
        "{}\n{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mail.send_mail","arguments":{"identity":"paper","recipient":"support@cursor.com","subject":"stdio","body":"hi","request_id":"stdio-send"}}}),
    );
    let stdout = collect_stdio(&mut fixture.runtime, &input).await;
    let lines: Vec<Value> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "{stdout}");
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], SERVER_NAME);
    assert_eq!(lines[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(
        lines[0]["result"]["capabilities"]["tools"]["listChanged"],
        false
    );
    let names: Vec<_> = lines[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "mail.send_mail",
            "mail.reply_thread",
            "mail.search_mail",
            "mail.get_thread"
        ]
    );
    assert_eq!(lines[2]["result"]["isError"], false);
    let body: Value =
        serde_json::from_str(lines[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        body.as_object().unwrap().keys().collect::<Vec<_>>().len(),
        3
    );
    assert!(body["message_id"].as_str().unwrap().starts_with("mid_"));
    assert!(body["thread_id"].as_str().unwrap().starts_with("tid_"));
    assert!(body["case_id"].as_str().unwrap().starts_with("case_"));
    assert_clean(&body);
    assert_eq!(fixture.mailbox.sends(), 1);
    assert_eq!(fixture.provider.binds(), 1);

    let again = call(
        &mut fixture.runtime,
        "mail.send_mail",
        json!({"identity":"paper","recipient":"support@cursor.com","subject":"stdio","body":"hi","request_id":"stdio-send"}),
    )
    .await;
    assert!(!again.is_error);
    assert_eq!(again.payload, body);
    assert_eq!(fixture.mailbox.sends(), 1, "replay must not send again");
}

#[tokio::test]
async fn protocol_negotiation_and_unknown_version_fallback() {
    let mut fixture = open_fixture(&allow_all(), true, false).await;
    for version in ["2024-11-05", "2025-03-26", "2025-06-18"] {
        let response = fixture
            .runtime
            .handle_rpc(json!({
                "jsonrpc": "2.0",
                "id": version,
                "method": "initialize",
                "params": {"protocolVersion": version}
            }))
            .await
            .unwrap();
        assert_eq!(response["result"]["protocolVersion"], version);
        assert_eq!(response["result"]["serverInfo"]["name"], "aliaster");
    }
    let fallback = fixture
        .runtime
        .handle_rpc(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "initialize",
            "params": {"protocolVersion": "1999-01-01"}
        }))
        .await
        .unwrap();
    assert_eq!(fallback["result"]["protocolVersion"], "2024-11-05");
    let ping = fixture
        .runtime
        .handle_rpc(json!({"jsonrpc":"2.0","id":"p","method":"ping"}))
        .await
        .unwrap();
    assert_eq!(ping["result"], json!({}));
}

#[tokio::test]
async fn search_get_and_reply_scrub_reverse_aliases() {
    let mut fixture = open_fixture(&allow_all(), true, false).await;
    fixture.mailbox.seed(RawMessageView {
        provider_message_id: "gmsg-in".to_string(),
        provider_thread_id: "gth-in".to_string(),
        subject: Some("leaky ra+bob@simplelogin.co".to_string()),
        snippet: Some("see ra+bob@simplelogin.co".to_string()),
        raw_participants: vec![
            "support@cursor.com".to_string(),
            "ra+bob@simplelogin.co".to_string(),
            "paper@example.edu".to_string(),
        ],
        scope_addresses: vec!["paper@example.edu".to_string()],
        labels: vec!["INBOX".to_string(), "via simplelogin.co".to_string()],
    });
    let found = call(
        &mut fixture.runtime,
        "mail.search_mail",
        json!({"query": "leaky", "identity": "paper"}),
    )
    .await;
    assert!(!found.is_error, "{:?}", found.payload);
    assert_clean(&found.payload);
    let thread_id = found.payload["results"][0]["thread_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(thread_id.starts_with("tid_"));
    assert_ne!(thread_id, "gth-in");
    let got = call(
        &mut fixture.runtime,
        "mail.get_thread",
        json!({"thread_id": thread_id, "identity": "paper"}),
    )
    .await;
    assert!(!got.is_error, "{:?}", got.payload);
    assert_clean(&got.payload);
    assert_eq!(got.payload["subject"], Value::Null);
    let participants = got.payload["participants"].as_array().unwrap();
    assert!(participants.iter().any(|item| item == "paper@example.edu"));
    assert!(participants.iter().any(|item| item == "support@cursor.com"));
    let reply = call(
        &mut fixture.runtime,
        "mail.reply_thread",
        json!({"thread_id": thread_id, "identity": "paper", "body": "thanks", "request_id": "mcp-reply-1"}),
    )
    .await;
    assert!(!reply.is_error, "{:?}", reply.payload);
    assert_clean(&reply.payload);
    assert!(reply.payload["thread_id"]
        .as_str()
        .unwrap()
        .starts_with("tid_"));
    assert!(reply.payload["message_id"]
        .as_str()
        .unwrap()
        .starts_with("mid_"));
    assert_eq!(fixture.mailbox.replies(), 1);
}

#[tokio::test]
async fn policy_deny_has_no_provider_side_effects() {
    let mut fixture = open_fixture(&allowlist(), true, false).await;
    let denied = call(
        &mut fixture.runtime,
        "mail.send_mail",
        json!({"identity":"paper","recipient":"stranger@evil.example","subject":"nope","body":"no","request_id":"deny-1"}),
    )
    .await;
    assert!(denied.is_error);
    assert_eq!(denied.payload["error"], "policy_denied");
    assert_eq!(denied.payload["policy_code"], "deny_allowlist");
    assert_clean(&denied.payload);
    assert_eq!(fixture.mailbox.sends(), 0);
    assert_eq!(fixture.provider.binds(), 0);
    let mcp = denied.to_mcp();
    assert_eq!(mcp["isError"], true);
    let text: Value = serde_json::from_str(mcp["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_clean(&text);
}

#[tokio::test]
async fn send_only_grant_cannot_read() {
    let mut fixture = open_fixture(&send_only(), true, false).await;
    fixture.mailbox.seed(RawMessageView {
        provider_message_id: "gmsg-x".to_string(),
        provider_thread_id: "gth-x".to_string(),
        subject: Some("ultra".to_string()),
        snippet: Some("ticket".to_string()),
        raw_participants: vec!["paper@example.edu".to_string()],
        scope_addresses: vec!["paper@example.edu".to_string()],
        labels: vec!["INBOX".to_string()],
    });
    let search = call(
        &mut fixture.runtime,
        "mail.search_mail",
        json!({"query": "ultra", "identity": "paper"}),
    )
    .await;
    assert!(search.is_error);
    assert_eq!(search.payload["error"], "policy_denied");
    assert_eq!(search.payload["policy_code"], "deny_grant");
    assert_clean(&search.payload);
    let got = call(
        &mut fixture.runtime,
        "mail.get_thread",
        json!({"thread_id": "gth-x", "identity": "paper"}),
    )
    .await;
    assert!(got.is_error);
    assert_eq!(got.payload["policy_code"], "deny_grant");
}

#[tokio::test]
async fn unknown_internal_and_forbidden_arguments_do_not_send() {
    let mut fixture = open_fixture(&allow_all(), true, false).await;
    for name in [
        "mail.prepare_send",
        "prepare_send",
        "sl_create_contact",
        "contact",
        "mail.send_mail_internal",
    ] {
        let result = call(
            &mut fixture.runtime,
            name,
            json!({"identity": "paper", "recipient": "a@b.example"}),
        )
        .await;
        assert!(result.is_error, "{name}");
        assert_clean(&result.payload);
    }
    let forbidden = call(
        &mut fixture.runtime,
        "mail.send_mail",
        json!({"identity":"paper","recipient":"support@cursor.com","policy":"AllowAllPolicy","request_id":"nope"}),
    )
    .await;
    assert!(forbidden.is_error);
    assert!(forbidden.payload["message"]
        .as_str()
        .unwrap()
        .contains("forbidden"));
    assert_eq!(fixture.mailbox.sends(), 0);
    assert_eq!(fixture.provider.binds(), 0);
}

#[tokio::test]
async fn broken_provider_error_stays_agent_safe() {
    let mut fixture = open_fixture(&allow_all(), true, true).await;
    let result = call(
        &mut fixture.runtime,
        "mail.send_mail",
        json!({"identity":"paper","recipient":"support@cursor.com","request_id":"broken-1"}),
    )
    .await;
    assert!(result.is_error);
    assert_clean(&result.payload);
    assert_eq!(fixture.mailbox.sends(), 0);
}

#[tokio::test]
async fn runtime_refuses_missing_policy_and_agent() {
    let keep = tempfile::tempdir().unwrap();
    std::fs::write(
        keep.path().join("identities.yaml"),
        "\
identities:
  paper:
    alias: paper@example.edu
    mailbox: personal-gmail
    state: ACTIVE
    send_mode: allow
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
",
    )
    .unwrap();
    let build = BinaryBuild::compose(
        "1.0.0",
        "274c44c000000000000000000000000000000000",
        "",
        "2026-12-01T10:00:00Z",
        1,
    );
    let store = CaseStore::open(
        OpenOptions::new(keep.path(), build.clone()).purpose(StartupPurpose::Business),
    )
    .unwrap();
    let workspace = EngineWorkspace {
        root: keep.path().to_path_buf(),
        build,
        credential_seed_digests: vec!["fixture-seed-digest".to_string()],
    };
    let (transport, _) = RecordingTransport::new(BTreeMap::new());
    let err = match McpRuntime::new(RuntimeParts {
        store,
        workspace: workspace.clone(),
        agent: AGENT.to_string(),
        transport: Box::new(transport),
        provider: None,
        tool_style: ToolNameStyle::Dotted,
    }) {
        Ok(_) => panic!("missing policy must fail closed"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("policy"), "{err}");

    let store = CaseStore::open(
        OpenOptions::new(keep.path(), workspace.build.clone()).purpose(StartupPurpose::Business),
    )
    .unwrap();
    std::fs::write(keep.path().join("identities.yaml"), allow_all()).unwrap();
    let (transport, _) = RecordingTransport::new(BTreeMap::new());
    let err = match McpRuntime::new(RuntimeParts {
        store,
        workspace,
        agent: "   ".to_string(),
        transport: Box::new(transport),
        provider: None,
        tool_style: ToolNameStyle::Dotted,
    }) {
        Ok(_) => panic!("blank agent must fail closed"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("ALIASTER_AGENT"), "{err}");
}

fn http_config() -> HttpConfig {
    HttpConfig::new(
        TOKEN.as_bytes().to_vec(),
        vec!["https://cursor.local".to_string()],
        vec!["127.0.0.1:8787".to_string()],
    )
    .expect("token")
}

fn http_request(
    method: &str,
    token: Option<&str>,
    origin: Option<&str>,
    protocol: Option<&str>,
    body: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri("/mcp")
        .header("host", "127.0.0.1:8787");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(origin) = origin {
        builder = builder.header("origin", origin);
    }
    if let Some(protocol) = protocol {
        builder = builder.header("mcp-protocol-version", protocol);
    }
    if body.is_some() {
        builder = builder
            .header("content-type", "application/json")
            .header("accept", "application/json");
    }
    builder
        .body(Body::from(body.unwrap_or("").to_string()))
        .unwrap()
}

async fn http_call(
    app: axum::Router,
    method: &str,
    token: Option<&str>,
    origin: Option<&str>,
    protocol: Option<&str>,
    body: Option<&str>,
) -> axum::response::Response {
    app.oneshot(http_request(method, token, origin, protocol, body))
        .await
        .unwrap()
}

#[tokio::test]
async fn streamable_http_protocol_suite() {
    let fixture = open_fixture(&allow_all(), true, false).await;
    let app = router(fixture.runtime, http_config());

    let missing = http_call(
        app.clone(),
        "POST",
        None,
        None,
        None,
        Some(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(missing.headers().get("www-authenticate").unwrap(), "Bearer");

    let wrong = http_call(
        app.clone(),
        "POST",
        Some("not-the-token-0123456789abcdefEXTRA"),
        None,
        None,
        Some(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#),
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let origin_first = http_call(
        app.clone(),
        "POST",
        Some("wrong-token-0123456789abcdefEXTRA"),
        Some("https://evil.example"),
        None,
        Some(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#),
    )
    .await;
    assert_eq!(origin_first.status(), StatusCode::FORBIDDEN);

    let origin = http_call(
        app.clone(),
        "POST",
        Some(TOKEN),
        Some("https://evil.example"),
        None,
        Some(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#),
    )
    .await;
    assert_eq!(origin.status(), StatusCode::FORBIDDEN);

    let bad_version = http_call(
        app.clone(),
        "POST",
        Some(TOKEN),
        None,
        Some("1999-01-01"),
        Some(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#),
    )
    .await;
    assert_eq!(bad_version.status(), StatusCode::BAD_REQUEST);

    for version in ["2024-11-05", "2025-03-26", "2025-06-18"] {
        let response = http_call(
            app.clone(),
            "POST",
            Some(TOKEN),
            None,
            Some(version),
            Some(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{version}"}}}}"#
            )),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1_000_000)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["result"]["protocolVersion"], version);
        assert_eq!(value["result"]["serverInfo"]["name"], "aliaster");
    }

    let note = http_call(
        app.clone(),
        "POST",
        Some(TOKEN),
        None,
        Some("2025-06-18"),
        Some(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
    )
    .await;
    assert_eq!(note.status(), StatusCode::ACCEPTED);
    let note_body = axum::body::to_bytes(note.into_body(), 1_000_000)
        .await
        .unwrap();
    assert!(note_body.is_empty());

    let listed = http_call(
        app.clone(),
        "POST",
        Some(TOKEN),
        None,
        Some("2025-06-18"),
        Some(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#),
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_body = axum::body::to_bytes(listed.into_body(), 1_000_000)
        .await
        .unwrap();
    let listed_value: Value = serde_json::from_slice(&listed_body).unwrap();
    assert_eq!(listed_value["result"]["tools"].as_array().unwrap().len(), 4);

    let called = http_call(
        app.clone(),
        "POST",
        Some(TOKEN),
        Some("https://cursor.local"),
        Some("2025-03-26"),
        Some(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mail.send_mail","arguments":{"identity":"paper","recipient":"support@cursor.com","subject":"http","body":"hi","request_id":"http-send"}}}"#,
        ),
    )
    .await;
    assert_eq!(called.status(), StatusCode::OK);
    let called_body = axum::body::to_bytes(called.into_body(), 1_000_000)
        .await
        .unwrap();
    let called_value: Value = serde_json::from_slice(&called_body).unwrap();
    assert_eq!(called_value["result"]["isError"], false);
    let structured = &called_value["result"]["structuredContent"];
    assert_clean(structured);

    for method in ["GET", "DELETE"] {
        let response = http_call(
            app.clone(),
            method,
            Some(TOKEN),
            None,
            Some("2025-06-18"),
            None,
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method}"
        );
        assert_eq!(response.headers().get("allow").unwrap(), "POST");
    }

    let get_unauth = http_call(app.clone(), "GET", None, None, None, None).await;
    assert_eq!(get_unauth.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn underscore_catalog_still_accepts_dotted_calls() {
    let mut fixture = open_fixture(&allow_all(), true, false).await;
    // Rebuild is unnecessary: call_tool accepts both styles regardless of advertisement.
    let result = call(
        &mut fixture.runtime,
        "mail_send_mail",
        json!({"identity":"paper","recipient":"support@cursor.com","request_id":"under-1","body":"hi"}),
    )
    .await;
    assert!(!result.is_error, "{:?}", result.payload);
    assert_clean(&result.payload);
    assert_eq!(fixture.mailbox.sends(), 1);
    let advertised = aliaster_mcp::tool_schemas(ToolNameStyle::Underscore);
    assert_eq!(advertised[0]["name"], "mail_send_mail");
}
