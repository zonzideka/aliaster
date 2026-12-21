//! Mock-server tests for the SimpleLogin session facade.
//!
//! Every case talks to wiremock on loopback. No test uses a public host.

use aliaster_core::{
    AliasProvider, AliasSpec, ErrorCode, InternalAliasRef, SecretKey, SecretSource,
};
use aliaster_provider_sl::{SessionSettings, SimpleLoginProvider, PAGE_SIZE};
use aliaster_secrets::{Declaration, RankedSecretSource, ResolveEnv};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt as _};
use std::path::Path;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const API_KEY: &str = "sl-fixture-key-9f3a";
const ALIAS: &str = "paper@example.test";
const CONTACT: &str = "person@vendor.example";
const REVERSE: &str = "ra-fixture@simplelogin.co";

struct EnvSecret {
    declaration: Declaration,
    environ: BTreeMap<String, String>,
    dotenv: BTreeMap<String, String>,
}

impl EnvSecret {
    fn file(path: &Path) -> Self {
        let mut environ = BTreeMap::new();
        environ.insert(
            "SIMPLELOGIN_API_KEY_FILE".to_string(),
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

fn write_secret(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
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

fn settings(server: &MockServer, dir: &Path, readonly: bool) -> SessionSettings {
    SessionSettings {
        base_url: server.uri(),
        domain_allowlist: vec!["example.test".to_string()],
        readonly,
        discovery: false,
        audit_log_path: dir.join("audit.jsonl"),
    }
}

fn alias_row(id: i64, email: &str) -> Value {
    json!({"id": id, "email": email, "enabled": true})
}

async fn mount_alias_pages(server: &MockServer) {
    let full: Vec<Value> = (0..PAGE_SIZE)
        .map(|index| alias_row(index as i64, &format!("n{index}@example.test")))
        .collect();
    Mock::given(method("GET"))
        .and(path("/api/v2/aliases"))
        .and(query_param("page_id", "0"))
        .and(header("authentication", API_KEY))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"aliases": full})))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/aliases"))
        .and(query_param("page_id", "1"))
        .and(header("authentication", API_KEY))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"aliases": [alias_row(20, ALIAS)]})),
        )
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn pagination_stops_on_short_page() {
    let server = MockServer::start().await;
    mount_alias_pages(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let secret_path = write_secret(dir.path(), "sl.key", API_KEY.as_bytes());
    let holder = EnvSecret::file(&secret_path);
    let provider =
        SimpleLoginProvider::connect(&holder.source(), settings(&server, dir.path(), false))
            .unwrap();
    let aliases = provider.session().list_aliases().await.unwrap();
    assert_eq!(aliases.len(), PAGE_SIZE + 1);
    let requests = server.received_requests().await.unwrap();
    assert!(requests.iter().all(|request| {
        request.url.query().unwrap_or("").contains("page_id=0")
            || request.url.query().unwrap_or("").contains("page_id=1")
    }));
    assert!(!requests.iter().any(|request| request
        .url
        .query()
        .unwrap_or("")
        .contains("page_id=2")));
}

#[tokio::test]
async fn discover_records_unauthorized_and_rate_limit_warnings() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v5/alias/options"))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(json!({"error": "VENDOR-BODY-SENTINEL"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let secret_path = write_secret(dir.path(), "sl.key", API_KEY.as_bytes());
    let holder = EnvSecret::file(&secret_path);
    let provider =
        SimpleLoginProvider::connect(&holder.source(), settings(&server, dir.path(), false))
            .unwrap();
    let document = provider.session().discover().await.unwrap();
    let rendered = document.to_value().to_string();
    assert!(document
        .warnings
        .iter()
        .any(|warning| warning == "unauthorized"));
    assert!(!document.complete);
    assert!(!rendered.contains("VENDOR-BODY-SENTINEL"));
    assert!(!rendered.contains(API_KEY));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);

    let limited = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v5/alias/options"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "suffixes": [{"suffix": ".example.test", "signed_suffix": "sig$not-a-host"}],
            "mailboxes": [{"email": "box@example.test", "verified": true}]
        })))
        .expect(1)
        .mount(&limited)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/mailboxes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "mailboxes": [{"email": "box@example.test", "verified": true}]
        })))
        .expect(1)
        .mount(&limited)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/aliases"))
        .respond_with(
            ResponseTemplate::new(429)
                .set_body_json(json!({"error": "slow down VENDOR-BODY-SENTINEL"})),
        )
        .expect(1)
        .mount(&limited)
        .await;
    let provider =
        SimpleLoginProvider::connect(&holder.source(), settings(&limited, dir.path(), false))
            .unwrap();
    let document = provider.session().discover().await.unwrap();
    let rendered = document.to_value().to_string();
    assert!(document
        .warnings
        .iter()
        .any(|warning| warning == "rate_limited"));
    assert!(!rendered.contains("VENDOR-BODY-SENTINEL"));
    assert!(!rendered.contains("sig$not-a-host"));
    assert!(!rendered.contains("signed_suffix"));
    assert!(rendered.contains("example.test"));
}

async fn mount_alias_lookup(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/api/v2/aliases"))
        .and(query_param("page_id", "0"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"aliases": [alias_row(7, ALIAS)]})),
        )
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/aliases/7"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"id": 7, "email": ALIAS, "enabled": true})),
        )
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn contact_reuses_existing_and_creates_when_missing() {
    let dir = tempfile::tempdir().unwrap();
    let secret_path = write_secret(dir.path(), "sl.key", API_KEY.as_bytes());
    let holder = EnvSecret::file(&secret_path);
    let alias = InternalAliasRef {
        public_address: ALIAS.to_string(),
        provider_alias_id: Some("7".to_string()),
        provider_selector: None,
    };

    let reuse = MockServer::start().await;
    mount_alias_lookup(&reuse).await;
    Mock::given(method("GET"))
        .and(path("/api/aliases/7/contacts"))
        .and(query_param("page_id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "contacts": [{
                "id": 9,
                "contact": CONTACT,
                "reverse_alias_address": REVERSE
            }]
        })))
        .expect(1)
        .mount(&reuse)
        .await;
    let provider =
        SimpleLoginProvider::connect(&holder.source(), settings(&reuse, dir.path(), false))
            .unwrap();
    let reused = provider.bind_correspondent(&alias, CONTACT).await.unwrap();
    assert!(reused.existed);
    assert_eq!(reused.transport_address.expose(), REVERSE);
    assert_eq!(reused.provider_contact_id.as_deref(), Some("9"));
    let rendered = format!("{reused:?}");
    assert!(!rendered.contains(REVERSE));
    assert!(!rendered.contains("simplelogin"));
    assert!(reuse
        .received_requests()
        .await
        .unwrap()
        .iter()
        .all(|request| request.method.as_str() != "POST"));

    let create = MockServer::start().await;
    mount_alias_lookup(&create).await;
    Mock::given(method("GET"))
        .and(path("/api/aliases/7/contacts"))
        .and(query_param("page_id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"contacts": []})))
        .expect(1)
        .mount(&create)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/aliases/7/contacts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 11,
            "contact": CONTACT,
            "existed": false,
            "reverse_alias_address": REVERSE
        })))
        .expect(1)
        .mount(&create)
        .await;
    let provider =
        SimpleLoginProvider::connect(&holder.source(), settings(&create, dir.path(), false))
            .unwrap();
    let created = provider.bind_correspondent(&alias, CONTACT).await.unwrap();
    assert!(!created.existed);
    assert_eq!(created.provider_contact_id.as_deref(), Some("11"));
    assert_eq!(created.transport_address.expose(), REVERSE);

    let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    assert!(!audit.contains(API_KEY));
    assert!(!audit.contains(REVERSE));
    assert!(audit.contains("\"status\":\"ok\""));
    let mode = fs::metadata(dir.path().join("audit.jsonl")).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[tokio::test]
async fn readonly_blocks_contact_create_before_http() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let secret_path = write_secret(dir.path(), "sl.key", API_KEY.as_bytes());
    let holder = EnvSecret::file(&secret_path);
    let mut config = settings(&server, dir.path(), false);
    config.readonly = true;
    let provider = SimpleLoginProvider::connect(&holder.source(), config).unwrap();
    let alias = InternalAliasRef {
        public_address: ALIAS.to_string(),
        provider_alias_id: Some("7".to_string()),
        provider_selector: None,
    };
    let error = provider
        .bind_correspondent(&alias, CONTACT)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyDenied);
    assert!(server.received_requests().await.unwrap().is_empty());
    let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"status\":\"denied\""));
    assert!(!audit.contains(API_KEY));
    assert!(!audit.contains(REVERSE));
}

#[tokio::test]
async fn delete_alias_and_disallowed_domain_make_no_http_call() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let secret_path = write_secret(dir.path(), "sl.key", API_KEY.as_bytes());
    let holder = EnvSecret::file(&secret_path);
    let provider =
        SimpleLoginProvider::connect(&holder.source(), settings(&server, dir.path(), false))
            .unwrap();
    let alias = InternalAliasRef {
        public_address: ALIAS.to_string(),
        provider_alias_id: Some("7".to_string()),
        provider_selector: None,
    };
    let error = provider.delete_alias(&alias).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsupportedAliasCapability);
    let error = provider
        .create_alias(&AliasSpec {
            local_part: Some("other".to_string()),
            domain: "outside.test".to_string(),
            note: None,
            mailbox_email: Some("box@example.test".to_string()),
        })
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyDenied);
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[test]
fn ranked_secret_source_is_the_only_key_reader() {
    fn assert_source(_: &dyn SecretSource) {}
    let dir = tempfile::tempdir().unwrap();
    let secret_path = write_secret(dir.path(), "sl.key", API_KEY.as_bytes());
    let holder = EnvSecret::file(&secret_path);
    assert_source(&holder.source());
    let loaded = holder
        .source()
        .resolve_secret(SecretKey::SimpleLoginApiKey)
        .unwrap();
    assert_eq!(loaded.as_slice(), API_KEY.as_bytes());
}
