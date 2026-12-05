//! Desktop loopback OAuth and the refresh-token cache.
//!
//! The listener binds `127.0.0.1` only. The seed file is never rewritten.
//! Cache bytes are mode 0600 and are ignored when their seed digest does
//! not match. Token values are not written to errors or logs.

use crate::storage;
use crate::{GMAIL_READONLY_SCOPE, GMAIL_SEND_SCOPE};
use aliaster_core::{AliasterError, ErrorCode};
use aliaster_secrets::read_credential_file;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use reqwest::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const AUTH_URI_V1: &str = "https://accounts.google.com/o/oauth2/auth";
const AUTH_URI_V2: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

/// Where the browser should be sent, and where it will be redirected.
pub struct LoopbackReady {
    pub authorization_url: String,
    pub redirect_uri: String,
}

/// Inputs for one explicit `gmail authorize` run.
pub struct AuthorizeOptions {
    pub client_secrets_path: std::path::PathBuf,
    pub token_path: std::path::PathBuf,
    pub overwrite: bool,
    pub timeout: Duration,
    /// Test double for the token endpoint. Production leaves this unset and
    /// posts to the desktop client's `token_uri`.
    pub token_endpoint: Option<String>,
}

struct DesktopClient {
    client_id: String,
    client_secret: Zeroizing<String>,
    auth_uri: String,
    token_uri: String,
}

pub(crate) struct UserCredentials {
    pub client_id: String,
    pub client_secret: Zeroizing<String>,
    pub refresh_token: Zeroizing<String>,
    pub access_token: Zeroizing<String>,
    pub expiry: Option<DateTime<Utc>>,
}

/// Run desktop consent. `on_listen` receives the authorization URL before
/// the function waits for the loopback redirect. It does not open a browser;
/// the CLI does that in a later milestone.
pub async fn authorize_gmail<F>(
    options: AuthorizeOptions,
    on_listen: F,
) -> Result<(), AliasterError>
where
    F: FnOnce(LoopbackReady) + Send,
{
    let timeout_secs = options.timeout.as_secs();
    if !(1..=600).contains(&timeout_secs) {
        return Err(config_error(
            "Gmail OAuth timeout must be between 1 and 600 seconds",
        ));
    }
    let desktop = load_desktop_client(&options.client_secrets_path)?;
    if same_file(&options.client_secrets_path, &options.token_path) {
        return Err(config_error(
            "Gmail OAuth client and token paths must be different",
        ));
    }
    if options.token_path.exists() && !options.overwrite {
        return Err(config_error(
            "Gmail OAuth token already exists; use --overwrite to replace it",
        ));
    }
    let token_endpoint = match options.token_endpoint.as_deref() {
        Some(endpoint) => {
            validate_http_target(endpoint)?;
            endpoint.to_string()
        }
        None => desktop.token_uri.clone(),
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| config_error("Gmail OAuth loopback listener failed"))?;
    let port = listener
        .local_addr()
        .map_err(|_| config_error("Gmail OAuth loopback listener failed"))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/oauth/callback");
    let verifier = random_verifier()?;
    let challenge = pkce_challenge(&verifier);
    let state = random_state()?;
    let authorization_url = auth_url(
        &desktop.auth_uri,
        &desktop.client_id,
        &redirect_uri,
        &state,
        &challenge,
    );
    on_listen(LoopbackReady {
        authorization_url,
        redirect_uri: redirect_uri.clone(),
    });

    let code = wait_for_code(&listener, &state, options.timeout).await?;
    let granted = exchange_code(&token_endpoint, &desktop, &redirect_uri, &verifier, &code).await?;
    let bytes = credential_json(&granted)?;
    storage::write_private(&options.token_path, &bytes, options.overwrite)
}

pub(crate) fn parse_credentials(bytes: &[u8]) -> Result<UserCredentials, AliasterError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| config_error("Gmail OAuth token file is invalid"))?;
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    if kind == "service_account" || value.get("private_key").is_some() {
        return Err(config_error(
            "live Gmail expects a user OAuth token file (authorized_user with refresh_token); service-account domain-wide delegation is leftover",
        ));
    }
    if !kind.is_empty() && kind != "authorized_user" {
        return Err(config_error("Gmail OAuth token file is invalid"));
    }
    let client_id = required_string(&value, "client_id")?;
    let client_secret = required_string(&value, "client_secret")?;
    let refresh_token = required_string(&value, "refresh_token")?;
    let access_token = value
        .get("token")
        .or_else(|| value.get("access_token"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let expiry = value
        .get("expiry")
        .and_then(Value::as_str)
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|time| time.with_timezone(&Utc));
    Ok(UserCredentials {
        client_id,
        client_secret: Zeroizing::new(client_secret),
        refresh_token: Zeroizing::new(refresh_token),
        access_token: Zeroizing::new(access_token),
        expiry,
    })
}

/// Bytes already on disk, plus credentials when they belong to this seed.
///
/// A mismatched seed digest does not discard the observed bytes. The next
/// refresh must be able to replace that unchanged file.
pub(crate) struct CacheSnapshot {
    pub credentials: Option<UserCredentials>,
    pub observed: Vec<u8>,
}

pub(crate) fn load_cached(
    path: &Path,
    seed_sha256: &str,
    seed: &UserCredentials,
) -> Result<Option<CacheSnapshot>, AliasterError> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = read_credential_file(path, "GMAIL_OAUTH_REFRESH_CACHE_PATH")?;
    let observed = bytes.to_vec();
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| config_error("Gmail OAuth refresh cache is invalid"))?;
    if value.get("seed_sha256").and_then(Value::as_str) != Some(seed_sha256) {
        return Ok(Some(CacheSnapshot {
            credentials: None,
            observed,
        }));
    }
    let data = value
        .get("credentials")
        .cloned()
        .ok_or_else(|| config_error("Gmail OAuth refresh cache is invalid"))?;
    let cached = parse_credentials(&serde_json::to_vec(&data).unwrap_or_default())
        .map_err(|_| config_error("Gmail OAuth refresh cache is invalid"))?;
    if cached.client_id != seed.client_id
        || cached.client_secret.as_str() != seed.client_secret.as_str()
        || cached.refresh_token.is_empty()
    {
        return Err(config_error("Gmail OAuth refresh cache is invalid"));
    }
    Ok(Some(CacheSnapshot {
        credentials: Some(cached),
        observed,
    }))
}

pub(crate) fn cache_bytes(
    seed_sha256: &str,
    creds: &UserCredentials,
) -> Result<Vec<u8>, AliasterError> {
    let mut credentials = json!({
        "type": "authorized_user",
        "client_id": creds.client_id,
        "client_secret": creds.client_secret.as_str(),
        "refresh_token": creds.refresh_token.as_str(),
        "token": creds.access_token.as_str(),
    });
    if let Some(expiry) = creds.expiry {
        credentials["expiry"] =
            Value::String(expiry.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    }
    let document = json!({
        "seed_sha256": seed_sha256,
        "credentials": credentials,
    });
    serde_json::to_vec(&document).map_err(|_| config_error("Gmail OAuth refresh cache is invalid"))
}

pub(crate) async fn refresh_access_token(
    endpoint: &str,
    creds: &mut UserCredentials,
) -> Result<(), AliasterError> {
    validate_http_target(endpoint)?;
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .user_agent("aliaster")
        .no_proxy()
        .build()
        .map_err(|_| gmail_refresh_error())?;
    let response = client
        .post(endpoint)
        .form(&[
            ("client_id", creds.client_id.as_str()),
            ("client_secret", creds.client_secret.as_str()),
            ("refresh_token", creds.refresh_token.as_str()),
            ("grant_type", "refresh_token"),
        ])
        .send()
        .await
        .map_err(|_| gmail_refresh_error())?;
    if !response.status().is_success() {
        return Err(gmail_refresh_error());
    }
    let payload: Value = response.json().await.map_err(|_| gmail_refresh_error())?;
    apply_token_payload(creds, &payload, false)
}

pub(crate) fn access_token_fresh(creds: &UserCredentials) -> bool {
    let Some(expiry) = creds.expiry else {
        return false;
    };
    expiry > Utc::now() + ChronoDuration::seconds(60)
}

fn apply_token_payload(
    creds: &mut UserCredentials,
    payload: &Value,
    require_refresh: bool,
) -> Result<(), AliasterError> {
    let access = payload
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            config_error(
                "Gmail OAuth authorization did not complete with the required scopes and offline access",
            )
        })?;
    if require_refresh {
        let refresh = payload
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| {
                config_error(
                    "Gmail OAuth authorization did not complete with the required scopes and offline access",
                )
            })?;
        let scope = payload.get("scope").and_then(Value::as_str).unwrap_or("");
        if !scope
            .split_whitespace()
            .any(|item| item == GMAIL_SEND_SCOPE)
            || !scope
                .split_whitespace()
                .any(|item| item == GMAIL_READONLY_SCOPE)
        {
            return Err(config_error(
                "Gmail OAuth authorization did not complete with the required scopes and offline access",
            ));
        }
        creds.refresh_token = Zeroizing::new(refresh.to_string());
    }
    let expires_in = payload
        .get("expires_in")
        .and_then(Value::as_i64)
        .unwrap_or(3600);
    creds.access_token = Zeroizing::new(access.to_string());
    creds.expiry = Some(Utc::now() + ChronoDuration::seconds(expires_in.max(0)));
    Ok(())
}

async fn exchange_code(
    endpoint: &str,
    desktop: &DesktopClient,
    redirect_uri: &str,
    verifier: &str,
    code: &str,
) -> Result<UserCredentials, AliasterError> {
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .user_agent("aliaster")
        .no_proxy()
        .build()
        .map_err(|_| {
            config_error(
                "Gmail OAuth authorization did not complete with the required scopes and offline access",
            )
        })?;
    let response = client
        .post(endpoint)
        .form(&[
            ("client_id", desktop.client_id.as_str()),
            ("client_secret", desktop.client_secret.as_str()),
            ("code", code),
            ("code_verifier", verifier),
            ("grant_type", "authorization_code"),
            ("redirect_uri", redirect_uri),
        ])
        .send()
        .await
        .map_err(|_| {
            config_error(
                "Gmail OAuth authorization did not complete with the required scopes and offline access",
            )
        })?;
    if !response.status().is_success() {
        return Err(config_error(
            "Gmail OAuth authorization did not complete with the required scopes and offline access",
        ));
    }
    let payload: Value = response.json().await.map_err(|_| {
        config_error(
            "Gmail OAuth authorization did not complete with the required scopes and offline access",
        )
    })?;
    let mut creds = UserCredentials {
        client_id: desktop.client_id.clone(),
        client_secret: Zeroizing::new(desktop.client_secret.to_string()),
        refresh_token: Zeroizing::new(String::new()),
        access_token: Zeroizing::new(String::new()),
        expiry: None,
    };
    apply_token_payload(&mut creds, &payload, true)?;
    Ok(creds)
}

async fn wait_for_code(
    listener: &TcpListener,
    expected_state: &str,
    timeout: Duration,
) -> Result<String, AliasterError> {
    let accepted = tokio::time::timeout(timeout, listener.accept())
        .await
        .map_err(|_| {
            config_error(
                "Gmail OAuth authorization did not complete with the required scopes and offline access",
            )
        })?
        .map_err(|_| config_error("Gmail OAuth loopback listener failed"))?;
    let (mut socket, peer) = accepted;
    if !peer.ip().is_loopback() {
        return Err(config_error("Gmail OAuth loopback listener failed"));
    }
    let mut buf = vec![0u8; 8192];
    let read = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf))
        .await
        .map_err(|_| config_error("Gmail OAuth loopback listener failed"))?
        .map_err(|_| config_error("Gmail OAuth loopback listener failed"))?;
    let text = String::from_utf8_lossy(&buf[..read]);
    let (code, ok) = match callback_query(&text, expected_state) {
        Ok(code) => (code, true),
        Err(()) => (String::new(), false),
    };
    let body = if ok {
        "Authorization response received. Return to the terminal.\n"
    } else {
        "Authorization did not complete.\n"
    };
    let status = if ok { "200 OK" } else { "400 Bad Request" };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = socket.write_all(response.as_bytes()).await;
    let _ = socket.shutdown().await;
    if ok {
        Ok(code)
    } else {
        Err(config_error(
            "Gmail OAuth authorization did not complete with the required scopes and offline access",
        ))
    }
}

fn callback_query(request: &str, expected_state: &str) -> Result<String, ()> {
    let first = request.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    if parts.next() != Some("GET") {
        return Err(());
    }
    let target = parts.next().ok_or(())?;
    let (path, query) = target.split_once('?').ok_or(())?;
    if path != "/oauth/callback" {
        return Err(());
    }
    let mut code = None;
    let mut state = None;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let value = percent_decode(value);
        match key {
            "code" => code = Some(value),
            "state" => state = Some(value),
            "error" => return Err(()),
            _ => {}
        }
    }
    if state.as_deref() != Some(expected_state) {
        return Err(());
    }
    let code = code.filter(|value| !value.is_empty()).ok_or(())?;
    Ok(code)
}

fn auth_url(
    auth_uri: &str,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    challenge: &str,
) -> String {
    let scope = format!("{GMAIL_SEND_SCOPE} {GMAIL_READONLY_SCOPE}");
    format!(
        "{auth_uri}?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}&code_challenge={}&code_challenge_method=S256&access_type=offline&prompt=consent",
        urlencoding_minimal(client_id),
        urlencoding_minimal(redirect_uri),
        urlencoding_minimal(&scope),
        urlencoding_minimal(state),
        urlencoding_minimal(challenge),
    )
}

fn load_desktop_client(path: &Path) -> Result<DesktopClient, AliasterError> {
    let bytes = read_credential_file(path, "GMAIL_OAUTH_CLIENT_SECRETS")?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| config_error("Gmail OAuth requires a valid Google Desktop app client JSON"))?;
    if value.get("web").is_some() {
        return Err(config_error(
            "Gmail OAuth requires a valid Google Desktop app client JSON",
        ));
    }
    let installed = value.get("installed").ok_or_else(|| {
        config_error("Gmail OAuth requires a valid Google Desktop app client JSON")
    })?;
    let client_id = required_string(installed, "client_id")
        .map_err(|_| config_error("Gmail OAuth requires a valid Google Desktop app client JSON"))?;
    let client_secret = required_string(installed, "client_secret")
        .map_err(|_| config_error("Gmail OAuth requires a valid Google Desktop app client JSON"))?;
    let auth_uri = required_string(installed, "auth_uri")
        .map_err(|_| config_error("Gmail OAuth requires a valid Google Desktop app client JSON"))?;
    let token_uri = required_string(installed, "token_uri")
        .map_err(|_| config_error("Gmail OAuth requires a valid Google Desktop app client JSON"))?;
    if auth_uri != AUTH_URI_V1 && auth_uri != AUTH_URI_V2 || token_uri != TOKEN_URI {
        return Err(config_error(
            "Gmail OAuth requires a valid Google Desktop app client JSON",
        ));
    }
    Ok(DesktopClient {
        client_id,
        client_secret: Zeroizing::new(client_secret),
        auth_uri,
        token_uri,
    })
}

fn credential_json(creds: &UserCredentials) -> Result<Vec<u8>, AliasterError> {
    let mut value = json!({
        "type": "authorized_user",
        "client_id": creds.client_id,
        "client_secret": creds.client_secret.as_str(),
        "refresh_token": creds.refresh_token.as_str(),
        "token": creds.access_token.as_str(),
    });
    if let Some(expiry) = creds.expiry {
        value["expiry"] = Value::String(expiry.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    }
    let mut bytes = serde_json::to_vec(&value)
        .map_err(|_| config_error("Gmail OAuth token file is invalid"))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn required_string(value: &Value, key: &str) -> Result<String, AliasterError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .ok_or_else(|| config_error("Gmail OAuth token file is invalid"))
}

fn random_verifier() -> Result<String, AliasterError> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| config_error("Gmail OAuth loopback listener failed"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn random_state() -> Result<String, AliasterError> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| config_error("Gmail OAuth loopback listener failed"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn same_file(left: &Path, right: &Path) -> bool {
    let left = std::fs::canonicalize(left).unwrap_or_else(|_| left.to_path_buf());
    let right = std::fs::canonicalize(right).unwrap_or_else(|_| right.to_path_buf());
    left == right
}

pub(crate) fn validate_http_target(url: &str) -> Result<(), AliasterError> {
    let url = url.trim();
    if url.contains('@') || url.chars().any(|ch| ch.is_whitespace()) {
        return Err(gmail_refresh_error());
    }
    let rest = if let Some(rest) = url.strip_prefix("https://") {
        rest
    } else if let Some(rest) = url.strip_prefix("http://") {
        let host = rest.split(['/', ':', '?']).next().unwrap_or("");
        if host != "127.0.0.1" && host != "localhost" {
            return Err(gmail_refresh_error());
        }
        rest
    } else {
        return Err(gmail_refresh_error());
    };
    if rest.is_empty() {
        return Err(gmail_refresh_error());
    }
    Ok(())
}

fn urlencoding_minimal(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(
                std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or(""),
                16,
            ) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        if bytes[index] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[index]);
        }
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn config_error(message: &str) -> AliasterError {
    AliasterError::new(ErrorCode::IdentityConfigError, message)
}

fn gmail_refresh_error() -> AliasterError {
    AliasterError::new(ErrorCode::IdentityConfigError, "Gmail OAuth refresh failed")
}
