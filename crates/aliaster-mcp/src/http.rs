//! Stateless MCP Streamable HTTP.
//!
//! `POST /mcp` answers one JSON-RPC message. `GET /mcp` and `DELETE /mcp`
//! return 405 after Origin and Bearer checks. There is no session id.
//! `GET /healthz` reports the gate and nothing else.

use crate::contract::PROTOCOL_VERSIONS;
use crate::runtime::McpRuntime;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

const MAX_BODY: usize = 1_000_000;
const MAX_AUTHORIZATION: usize = 512;

#[derive(Clone)]
pub struct HttpConfig {
    pub token: Arc<Vec<u8>>,
    pub allowed_origins: Arc<Vec<String>>,
    pub allowed_hosts: Arc<Vec<String>>,
}

impl HttpConfig {
    pub fn new(
        token: Vec<u8>,
        allowed_origins: Vec<String>,
        allowed_hosts: Vec<String>,
    ) -> Result<Self, aliaster_core::AliasterError> {
        if token.len() < 32 {
            return Err(aliaster_core::AliasterError::config(
                "MCP HTTP bearer token is missing or shorter than 32 bytes",
            ));
        }
        Ok(Self {
            token: Arc::new(token),
            allowed_origins: Arc::new(allowed_origins),
            allowed_hosts: Arc::new(allowed_hosts),
        })
    }
}

#[derive(Clone)]
struct AppState {
    runtime: Arc<Mutex<McpRuntime>>,
    config: HttpConfig,
}

pub fn router(runtime: McpRuntime, config: HttpConfig) -> Router {
    let state = AppState {
        runtime: Arc::new(Mutex::new(runtime)),
        config,
    };
    Router::new()
        .route("/mcp", any(mcp))
        .route("/healthz", get(healthz))
        .with_state(state)
}

pub async fn serve(
    addr: SocketAddr,
    runtime: McpRuntime,
    config: HttpConfig,
) -> Result<(), aliaster_core::AliasterError> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|_| aliaster_core::AliasterError::config("MCP HTTP listener failed to bind"))?;
    axum::serve(listener, router(runtime, config))
        .await
        .map_err(|_| aliaster_core::AliasterError::config("MCP HTTP server stopped"))
}

async fn healthz(State(state): State<AppState>) -> Response {
    let gate = {
        let runtime = state.runtime.lock().await;
        runtime
            .gate()
            .map(|gate| gate.as_str().to_string())
            .unwrap_or_else(|_| "UNVERIFIED".to_string())
    };
    json_response(StatusCode::OK, json!({"gate": gate}))
}

async fn mcp(State(state): State<AppState>, request: Request<Body>) -> Response {
    let headers = request.headers().clone();
    if let Some(response) = reject_origin(&headers, &state.config) {
        return response;
    }
    if let Some(response) = reject_host(&headers, &state.config) {
        return response;
    }
    if let Some(response) = reject_bearer(&headers, &state.config) {
        return response;
    }
    if let Some(response) = reject_protocol_version(&headers) {
        return response;
    }
    if request.method() != Method::POST {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, "POST")
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::METHOD_NOT_ALLOWED.into_response());
    }
    if !content_type_json(&headers) || !accept_ok(&headers) {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Content-Type and Accept must allow application/json",
        );
    }
    let body = request.into_body();
    let bytes = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(bytes) => bytes,
        Err(_) => return text_response(StatusCode::BAD_REQUEST, "request body is too large"),
    };
    let text = match std::str::from_utf8(&bytes) {
        Ok(text) => text.trim(),
        Err(_) => {
            return json_response(StatusCode::OK, parse_error());
        }
    };
    if text.is_empty() {
        return json_response(StatusCode::OK, parse_error());
    }
    let mut runtime = state.runtime.lock().await;
    let response = match serde_json::from_str::<serde_json::Value>(text) {
        Ok(message) => runtime.handle_rpc(message).await,
        Err(_) => Some(parse_error()),
    };
    match response {
        None => Response::builder()
            .status(StatusCode::ACCEPTED)
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::ACCEPTED.into_response()),
        Some(value) => json_response(StatusCode::OK, value),
    }
}

fn parse_error() -> serde_json::Value {
    json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {"code": -32700, "message": "parse error"},
    })
}

fn reject_origin(headers: &HeaderMap, config: &HttpConfig) -> Option<Response> {
    let origin = headers.get(header::ORIGIN)?.to_str().ok()?;
    let origin = origin.trim();
    if origin.is_empty() {
        return None;
    }
    if config
        .allowed_origins
        .iter()
        .any(|allowed| allowed == origin)
    {
        return None;
    }
    Some(text_response(
        StatusCode::FORBIDDEN,
        "origin is not allowed",
    ))
}

fn reject_host(headers: &HeaderMap, config: &HttpConfig) -> Option<Response> {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())?;
    let host = host.trim();
    if config.allowed_hosts.is_empty()
        || config
            .allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    {
        return None;
    }
    Some(text_response(StatusCode::FORBIDDEN, "host is not allowed"))
}

fn reject_bearer(headers: &HeaderMap, config: &HttpConfig) -> Option<Response> {
    let unauthorized = Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::WWW_AUTHENTICATE, "Bearer")
        .body(Body::from("unauthorized"))
        .unwrap_or_else(|_| StatusCode::UNAUTHORIZED.into_response());
    let Some(header_value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return Some(unauthorized);
    };
    if header_value.len() > MAX_AUTHORIZATION {
        return Some(unauthorized);
    }
    let Some(token) = header_value.strip_prefix("Bearer ") else {
        return Some(unauthorized);
    };
    if !bearer_matches(config.token.as_slice(), token.as_bytes()) {
        return Some(unauthorized);
    }
    None
}

fn reject_protocol_version(headers: &HeaderMap) -> Option<Response> {
    let value = headers
        .get("mcp-protocol-version")
        .and_then(|value| value.to_str().ok())?;
    if PROTOCOL_VERSIONS.contains(&value.trim()) {
        None
    } else {
        Some(text_response(
            StatusCode::BAD_REQUEST,
            "unsupported MCP-Protocol-Version",
        ))
    }
}

fn bearer_matches(expected: &[u8], presented: &[u8]) -> bool {
    let left = Sha256::digest(expected);
    let right = Sha256::digest(presented);
    bool::from(left.as_slice().ct_eq(right.as_slice()))
}

fn content_type_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false)
}

fn accept_ok(headers: &HeaderMap) -> bool {
    let Some(value) = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    value.split(',').any(|part| {
        let media = part.split(';').next().unwrap_or("").trim();
        media.eq_ignore_ascii_case("application/json")
            || media == "*/*"
            || media.eq_ignore_ascii_case("text/event-stream")
    })
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response {
    let bytes = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    json_bytes(status, &bytes)
}

fn json_bytes(status: StatusCode, bytes: &[u8]) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(bytes.to_vec()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn text_response(status: StatusCode, message: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(message.to_string()))
        .unwrap_or_else(|_| status.into_response())
}
