//! Read isolation, scrubbing, REST, and loopback OAuth tests.
//!
//! Token and API calls stay on wiremock. The desktop consent listener binds
//! 127.0.0.1. No test contacts Google.

use aliaster_core::{
    address_digest, assert_agent_payload, outbound_rfc822_message_id, ErrorCode,
    HiddenTransportAddress, Identity, IdentityId, IdentityState, InternalIdentityBindings,
    MailTransport, OperationKind, OperationState, OutboxEntry, SecretKey, SecretSource, SendMode,
    TransportAddressFilter,
};
use aliaster_secrets::{Declaration, RankedSecretSource, ResolveEnv};
use aliaster_transport_gmail::{
    agent_message_fields, authorize_gmail, identity_can_see, scope_addresses, select_reply_address,
    AuthorizeOptions, GmailSettings, GmailTransport, MailHeaders, ReplyCandidate,
    GMAIL_READONLY_SCOPE, GMAIL_SEND_SCOPE,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use wiremock::matchers::{body_string_contains, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ACCESS: &str = "fixture-access-token";
const ACCESS_NEXT: &str = "fixture-access-token-2";
const REFRESH: &str = "fixture-refresh-token";
const CLIENT_ID: &str = "fixture-client-id";
const CLIENT_SECRET: &str = "fixture-client-secret";
const AUTH_CODE: &str = "fixture-auth-code";
const ALIAS: &str = "paper@example.test";
const RELAY_PUBLIC: &str = "mybot@simplelogin.co";
const REVERSE: &str = "ra-fixture@simplelogin.co";
const LEARNED: &str = "ra-new@fixture-relay.example";
const DIGEST_ADDR: &str = "hop@custom.example";

struct EnvSecret {
    declaration: Declaration,
    environ: BTreeMap<String, String>,
    dotenv: BTreeMap<String, String>,
}

impl EnvSecret {
    fn token_file(path: &Path) -> Self {
        let mut environ = BTreeMap::new();
        environ.insert(
            "GMAIL_OAUTH_TOKEN_PATH".to_string(),
            path.to_string_lossy().into_owned(),
        );
        Self {
            declaration: Declaration {
                workspace: path.to_path_buf(),
                backend: None,
                store_id: None,
                managed: Vec::new(),
                migrated_from: BTreeMap::new(),
                pending: None,
                created_for_realpath_sha256: None,
            },
            environ,
            dotenv: BTreeMap::new(),
        }
    }

    fn source(&self) -> RankedSecretSource<'_> {
        RankedSecretSource {
            declaration: &self.declaration,
            keychain: None,
            env: ResolveEnv {
                environ: &self.environ,
                dotenv: &self.dotenv,
                op: None,
            },
        }
    }
}

fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let mut permissions = fs::metadata(dir).unwrap().permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(dir, permissions).unwrap();
    let path = dir.join(name);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    use std::io::Write;
    file.write_all(bytes).unwrap();
    path
}

fn paper() -> Identity {
    Identity {
        id: IdentityId::from_name("paper").unwrap(),
        name: "paper".to_string(),
        public_alias: ALIAS.to_string(),
        mailbox_selector: "gmail".to_string(),
        alias_provider_selector: None,
        transport_selector: None,
        correspondents: Vec::new(),
        send_mode: SendMode::Allow,
        state: IdentityState::Active,
        version: 1,
        linked_identity_id: None,
        bindings: InternalIdentityBindings::default(),
    }
}

fn seed_json(token: &str, expiry: &str) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&json!({
        "type": "authorized_user",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "refresh_token": REFRESH,
        "token": token,
        "expiry": expiry,
    }))
    .unwrap();
    bytes.push(b'\n');
    bytes
}

fn settings(server: &MockServer, cache: Option<PathBuf>) -> GmailSettings {
    let mut extra = std::collections::BTreeSet::new();
    extra.insert(RELAY_PUBLIC.to_string());
    GmailSettings {
        api_base: server.uri(),
        token_endpoint: format!("{}/token", server.uri()),
        learned_domains: std::collections::BTreeSet::from(["fixture-relay.example".to_string()]),
        address_digests: std::collections::BTreeSet::from([address_digest(DIGEST_ADDR)]),
        extra_identity_aliases: extra,
        known_thread_ids: std::collections::BTreeSet::new(),
        refresh_cache_path: cache,
    }
}

fn message(
    id: &str,
    thread: &str,
    from: &str,
    to: &str,
    subject: &str,
    snippet: &str,
    label: &str,
) -> Value {
    json!({
        "id": id,
        "threadId": thread,
        "snippet": snippet,
        "labelIds": [label],
        "payload": {
            "headers": [
                {"name": "From", "value": from},
                {"name": "To", "value": to},
                {"name": "Subject", "value": subject}
            ]
        }
    })
}

fn entry(kind: OperationKind, thread: Option<&str>) -> OutboxEntry {
    let request_id = "paper-send-1";
    OutboxEntry {
        request_id: request_id.to_string(),
        case_id: "case-1".to_string(),
        kind,
        state: OperationState::Sending,
        agent: "test".to_string(),
        outbound_message_id: outbound_rfc822_message_id(request_id).unwrap(),
        identity: Some("paper".to_string()),
        identity_id: None,
        mailbox: None,
        mailbox_account: None,
        recipient: Some("person@vendor.example".to_string()),
        source_thread_id: thread.map(str::to_string),
        subject: Some("Hello".to_string()),
        body: Some("Body".to_string()),
        transport_to: Some(HiddenTransportAddress::new(REVERSE)),
        authorized_reply_to: None,
        provider_message_id: None,
        provider_thread_id: thread.map(str::to_string),
        service_message_id: None,
        service_thread_id: None,
        policy_decision: None,
        error_code: None,
        error_class: None,
        created_at: "2026-11-25T00:00:00Z".to_string(),
        updated_at: "2026-11-25T00:00:00Z".to_string(),
    }
}

fn decode_raw(body: &[u8]) -> String {
    let payload: Value = serde_json::from_slice(body).unwrap();
    let raw = payload.get("raw").and_then(Value::as_str).unwrap();
    let bytes = URL_SAFE_NO_PAD.decode(raw).unwrap();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn display_name_spoof_is_rejected_by_identity_can_see() {
    for from in [
        "\"victim@alias.com\" <attacker@evil.com>",
        "victim@alias.com <attacker@evil.com>",
        "(victim@alias.com) attacker@evil.com",
    ] {
        let headers = MailHeaders {
            from: vec![from.to_string()],
            ..MailHeaders::default()
        };
        let scope = scope_addresses(&headers);
        assert_eq!(scope, vec!["attacker@evil.com".to_string()], "{from}");
        assert!(!identity_can_see(
            &scope,
            "t-spoof",
            "victim@alias.com",
            &std::collections::BTreeSet::new(),
        ));
    }
    let headers = MailHeaders {
        to: vec![ALIAS.to_string()],
        ..MailHeaders::default()
    };
    assert!(identity_can_see(
        &scope_addresses(&headers),
        "t1",
        ALIAS,
        &std::collections::BTreeSet::new(),
    ));
}

#[test]
fn scrubbing_strips_sent_and_first_seen_reverse_aliases() {
    let filter = TransportAddressFilter::new(
        ["fixture-relay.example"],
        [address_digest(DIGEST_ADDR)],
        [ALIAS, RELAY_PUBLIC],
    );
    let headers = MailHeaders {
        from: vec![format!("Sender <{REVERSE}>")],
        to: vec![ALIAS.to_string()],
        subject: Some(format!("Mail to {RELAY_PUBLIC}")),
        snippet: Some(format!("first saw {LEARNED}")),
        labels: vec![DIGEST_ADDR.to_string(), "INBOX".to_string()],
        ..MailHeaders::default()
    };
    let (full, view) =
        aliaster_transport_gmail::project_message("m-sent", "t-sent", &headers, &filter, None);
    assert!(full.iter().any(|addr| addr == REVERSE));
    assert!(!view.scope_addresses.iter().any(|addr| addr == REVERSE));
    assert_eq!(
        view.subject.as_deref(),
        Some(format!("Mail to {RELAY_PUBLIC}").as_str())
    );
    assert!(view.snippet.is_none());
    assert_eq!(view.raw_participants, vec![ALIAS.to_string()]);
    assert_eq!(view.labels, vec!["INBOX".to_string()]);
    let agent = agent_message_fields(&view);
    let rendered = agent.to_string();
    assert!(!rendered.contains(REVERSE));
    assert!(!rendered.contains(LEARNED));
    assert!(!rendered.contains(DIGEST_ADDR));
    assert!(!rendered.contains("simplelogin.co") || rendered.contains(RELAY_PUBLIC));
    assert!(rendered.contains(RELAY_PUBLIC));
    assert_agent_payload(&agent, &filter).unwrap();
    let debug = format!("{view:?}");
    assert!(!debug.contains(REVERSE));
    assert!(!debug.contains(LEARNED));
}

#[tokio::test]
async fn search_mail_filters_each_message_get_thread_returns_follow_up() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let seed = write_private(
        dir.path(),
        "seed.json",
        &seed_json(ACCESS, "2099-01-01T00:00:00Z"),
    );
    let holder = EnvSecret::token_file(&seed);
    let transport = GmailTransport::connect(&holder.source(), settings(&server, None)).unwrap();
    let identity = paper();

    Mock::given(method("GET"))
        .and(path("/gmail/v1/users/me/messages"))
        .and(query_param("q", "in:inbox"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "messages": [
                {"id": "m1", "threadId": "t-in"},
                {"id": "m2", "threadId": "t-in"}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gmail/v1/users/me/messages/m1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(message(
            "m1",
            "t-in",
            "Person <person@vendor.example>",
            ALIAS,
            "Hello",
            "alias is here",
            "INBOX",
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gmail/v1/users/me/messages/m2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(message(
            "m2",
            "t-in",
            "Person <person@vendor.example>",
            "someone-else@vendor.example",
            "Follow up",
            "no alias header",
            "INBOX",
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gmail/v1/users/me/threads/t-in"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "t-in",
            "messages": [
                message("m1", "t-in", "Person <person@vendor.example>", ALIAS, "Hello", "alias is here", "INBOX"),
                message("m2", "t-in", "Person <person@vendor.example>", "someone-else@vendor.example", "Follow up", "no alias header", "INBOX")
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gmail/v1/users/me/threads/t-spoof"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "t-spoof",
            "messages": [
                message(
                    "m-spoof",
                    "t-spoof",
                    "\"paper@example.test\" <attacker@evil.com>",
                    "attacker@evil.com",
                    "Spoof",
                    "nope",
                    "INBOX",
                )
            ]
        })))
        .mount(&server)
        .await;

    let found = transport.search("in:inbox", &identity).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].provider_message_id, "m1");
    let thread = transport.get_thread("t-in", &identity).await.unwrap();
    assert_eq!(thread.messages.len(), 2);
    assert_eq!(thread.messages[1].provider_message_id, "m2");
    assert!(thread.messages[1]
        .scope_addresses
        .iter()
        .all(|addr| addr != ALIAS));
    let error = transport
        .get_thread("t-spoof", &identity)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::GmailAdapterError);
    assert_eq!(error.message, "gmail thread not found");
}

#[tokio::test]
async fn send_reply_and_rfc_message_id_stay_on_gmail() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let seed = write_private(
        dir.path(),
        "seed.json",
        &seed_json(ACCESS, "2099-01-01T00:00:00Z"),
    );
    let holder = EnvSecret::token_file(&seed);
    let transport = GmailTransport::connect(&holder.source(), settings(&server, None)).unwrap();
    let expected_id = outbound_rfc822_message_id("paper-send-1").unwrap();

    Mock::given(method("POST"))
        .and(path("/gmail/v1/users/me/messages/send"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"id": "m-new", "threadId": "t-new"})),
        )
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gmail/v1/users/me/threads/t-old"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "t-old",
            "messages": [{
                "id": "m-old",
                "threadId": "t-old",
                "payload": {"headers": [
                    {"name": "From", "value": "Person <person@vendor.example>"},
                    {"name": "Subject", "value": "Hello"},
                    {"name": "Message-ID", "value": "<prior@vendor.example>"},
                    {"name": "References", "value": "<root@vendor.example>"}
                ]}
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gmail/v1/users/me/messages"))
        .and(query_param(
            "q",
            format!(
                "rfc822msgid:{}",
                expected_id.trim_matches(|ch| ch == '<' || ch == '>')
            ),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "messages": [{"id": "m-found", "threadId": "t-found"}]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let receipt = transport
        .send(&entry(OperationKind::SendMail, None))
        .await
        .unwrap();
    assert_eq!(receipt.provider_message_id, "m-new");
    let reply = transport
        .reply(&entry(OperationKind::ReplyThread, Some("t-old")))
        .await
        .unwrap();
    assert_eq!(reply.provider_thread_id, "t-new");
    let found = transport
        .find_by_rfc_message_id(&expected_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.provider_message_id, "m-found");

    let requests = server.received_requests().await.unwrap();
    let sends: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path().ends_with("/messages/send"))
        .collect();
    assert_eq!(sends.len(), 2);
    let first = decode_raw(&sends[0].body);
    assert!(first.contains(&expected_id));
    assert!(first.contains(REVERSE));
    assert!(!first.contains("person@vendor.example"));
    let second = decode_raw(&sends[1].body);
    assert!(second.contains("person@vendor.example"));
    assert!(second.contains("<prior@vendor.example>"));
    assert!(second.contains(&expected_id));
    let reply_body: Value = serde_json::from_slice(&sends[1].body).unwrap();
    assert_eq!(
        reply_body.get("threadId").and_then(Value::as_str),
        Some("t-old")
    );
    assert!(requests.iter().all(|request| {
        !request.url.path().contains("simplelogin")
            && request.url.host_str() != Some("gmail.googleapis.com")
    }));
}

#[tokio::test]
async fn loopback_authorize_writes_0600_token_and_refresh_cache_does_not_touch_seed() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let secrets = write_private(
        dir.path(),
        "client.json",
        serde_json::to_string(&json!({
            "installed": {
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token"
            }
        }))
        .unwrap()
        .as_bytes(),
    );
    let token_path = dir.path().join("token.json");
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .and(body_string_contains(format!("code={AUTH_CODE}")))
        .and(body_string_contains("code_verifier="))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": ACCESS,
            "refresh_token": REFRESH,
            "expires_in": 3600,
            "scope": format!("{GMAIL_SEND_SCOPE} {GMAIL_READONLY_SCOPE}"),
            "token_type": "Bearer"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let endpoint = format!("{}/token", server.uri());
    let options = AuthorizeOptions {
        client_secrets_path: secrets.clone(),
        token_path: token_path.clone(),
        overwrite: false,
        timeout: Duration::from_secs(10),
        token_endpoint: Some(endpoint.clone()),
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        authorize_gmail(options, move |ready| {
            let _ = tx.send(ready);
        })
        .await
    });
    let ready = rx.await.unwrap();
    assert!(ready
        .authorization_url
        .contains("code_challenge_method=S256"));
    assert!(ready.authorization_url.contains("access_type=offline"));
    assert!(ready.authorization_url.contains("prompt=consent"));
    assert!(ready.redirect_uri.starts_with("http://127.0.0.1:"));
    let state = ready
        .authorization_url
        .split('&')
        .find_map(|part| part.strip_prefix("state="))
        .unwrap()
        .to_string();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = client
        .get(format!(
            "{}?code={AUTH_CODE}&state={state}",
            ready.redirect_uri
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    task.await.unwrap().unwrap();
    let mode = fs::metadata(&token_path).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let saved: Value = serde_json::from_slice(&fs::read(&token_path).unwrap()).unwrap();
    assert_eq!(
        saved.get("type").and_then(Value::as_str),
        Some("authorized_user")
    );
    assert!(saved.get("refresh_token").and_then(Value::as_str).is_some());

    let opened = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&opened);
    let again = AuthorizeOptions {
        client_secrets_path: secrets,
        token_path: token_path.clone(),
        overwrite: false,
        timeout: Duration::from_secs(10),
        token_endpoint: Some(endpoint),
    };
    let error = authorize_gmail(again, move |_| {
        *flag.lock().unwrap() = true;
    })
    .await
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityConfigError);
    assert!(error.message.contains("--overwrite"));
    assert!(!*opened.lock().unwrap());

    let cache = dir.path().join("cache.json");
    let original = fs::read(&token_path).unwrap();
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": ACCESS_NEXT,
            "expires_in": 3600,
            "token_type": "Bearer"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gmail/v1/users/me/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"messages": []})))
        .expect(2)
        .mount(&server)
        .await;
    let expired = write_private(
        dir.path(),
        "expired.json",
        &seed_json(ACCESS, "2000-01-01T00:00:00Z"),
    );
    let holder = EnvSecret::token_file(&expired);
    let first =
        GmailTransport::connect(&holder.source(), settings(&server, Some(cache.clone()))).unwrap();
    assert!(first.search("in:inbox", &paper()).await.unwrap().is_empty());
    assert_eq!(
        fs::read(&expired).unwrap(),
        seed_json(ACCESS, "2000-01-01T00:00:00Z")
    );
    assert_eq!(fs::metadata(&cache).unwrap().mode() & 0o777, 0o600);
    let second =
        GmailTransport::connect(&holder.source(), settings(&server, Some(cache.clone()))).unwrap();
    assert!(second
        .search("in:inbox", &paper())
        .await
        .unwrap()
        .is_empty());
    assert_eq!(fs::read(&token_path).unwrap(), original);
    let _ = holder
        .source()
        .resolve_secret(SecretKey::GmailOAuthSeed)
        .unwrap();
}

#[tokio::test]
async fn stale_refresh_cache_is_replaced_when_the_seed_digest_differs() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let seed = write_private(
        dir.path(),
        "expired.json",
        &seed_json(ACCESS, "2000-01-01T00:00:00Z"),
    );
    let cache = write_private(
        dir.path(),
        "cache.json",
        br#"{"seed_sha256":"different-seed","credentials":{"type":"authorized_user"}}"#,
    );
    let original = fs::read(&seed).unwrap();
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": ACCESS_NEXT,
            "expires_in": 3600,
            "token_type": "Bearer"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gmail/v1/users/me/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"messages": []})))
        .expect(2)
        .mount(&server)
        .await;
    let holder = EnvSecret::token_file(&seed);
    let first =
        GmailTransport::connect(&holder.source(), settings(&server, Some(cache.clone()))).unwrap();
    assert!(first.search("in:inbox", &paper()).await.unwrap().is_empty());
    assert_eq!(fs::read(&seed).unwrap(), original);
    let second =
        GmailTransport::connect(&holder.source(), settings(&server, Some(cache.clone()))).unwrap();
    assert!(second
        .search("in:inbox", &paper())
        .await
        .unwrap()
        .is_empty());
    let saved: Value = serde_json::from_slice(&fs::read(&cache).unwrap()).unwrap();
    assert_ne!(
        saved.get("seed_sha256").and_then(Value::as_str),
        Some("different-seed")
    );
}

#[tokio::test]
async fn reply_after_outbound_uses_the_transport_address() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let seed = write_private(
        dir.path(),
        "seed.json",
        &seed_json(ACCESS, "2099-01-01T00:00:00Z"),
    );
    let holder = EnvSecret::token_file(&seed);
    let transport = GmailTransport::connect(&holder.source(), settings(&server, None)).unwrap();
    Mock::given(method("GET"))
        .and(path("/gmail/v1/users/me/threads/t-follow"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "t-follow",
            "messages": [
                message(
                    "m-in",
                    "t-follow",
                    "Person <person@vendor.example>",
                    ALIAS,
                    "Hello",
                    "inbound",
                    "INBOX",
                ),
                {
                    "id": "m-out",
                    "threadId": "t-follow",
                    "labelIds": ["SENT"],
                    "payload": {"headers": [
                        {"name": "From", "value": "Mailbox <mailbox@example.test>"},
                        {"name": "To", "value": format!("<{REVERSE}>")},
                        {"name": "Subject", "value": "Hello"},
                        {"name": "Message-ID", "value": "<outbound@example.test>"}
                    ]}
                }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/gmail/v1/users/me/messages/send"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "m-next",
            "threadId": "t-follow"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let receipt = transport
        .reply(&entry(OperationKind::ReplyThread, Some("t-follow")))
        .await
        .unwrap();
    assert_eq!(receipt.provider_thread_id, "t-follow");
    let requests = server.received_requests().await.unwrap();
    let send = requests
        .iter()
        .find(|request| request.url.path().ends_with("/messages/send"))
        .unwrap();
    let raw = decode_raw(&send.body);
    assert!(raw.contains(REVERSE));
    assert!(raw.contains("<outbound@example.test>"));
    assert!(!raw.contains("mailbox@example.test"));
}

#[test]
fn select_reply_address_uses_inbound_from_or_the_stored_hop() {
    let inbound = ReplyCandidate {
        outbound: false,
        from: Some("person@vendor.example".to_string()),
        to: Some(ALIAS.to_string()),
    };
    let outbound = ReplyCandidate {
        outbound: true,
        from: Some("mailbox@example.test".to_string()),
        to: Some(REVERSE.to_string()),
    };
    assert_eq!(
        select_reply_address(std::slice::from_ref(&inbound), Some(REVERSE)).unwrap(),
        "person@vendor.example"
    );
    assert_eq!(
        select_reply_address(&[inbound, outbound], Some(REVERSE)).unwrap(),
        REVERSE
    );
}

#[tokio::test]
async fn reply_sends_to_the_authorized_address_not_a_later_sender() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let seed = write_private(
        dir.path(),
        "seed.json",
        &seed_json(ACCESS, "2099-01-01T00:00:00Z"),
    );
    let holder = EnvSecret::token_file(&seed);
    let transport = GmailTransport::connect(&holder.source(), settings(&server, None)).unwrap();
    Mock::given(method("GET"))
        .and(path("/gmail/v1/users/me/threads/t-race"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "t-race",
            "messages": [message(
                "m-new",
                "t-race",
                "Stranger <stranger@evil.example>",
                ALIAS,
                "Hello",
                "later",
                "INBOX",
            )]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/gmail/v1/users/me/messages/send"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "m-next",
            "threadId": "t-race"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let mut pinned = entry(OperationKind::ReplyThread, Some("t-race"));
    pinned.authorized_reply_to = Some(HiddenTransportAddress::new("person@vendor.example"));
    transport.reply(&pinned).await.unwrap();
    let requests = server.received_requests().await.unwrap();
    let send = requests
        .iter()
        .find(|request| request.url.path().ends_with("/messages/send"))
        .unwrap();
    let raw = decode_raw(&send.body);
    assert!(raw.contains("person@vendor.example"));
    assert!(!raw.contains("stranger@evil.example"));
}
