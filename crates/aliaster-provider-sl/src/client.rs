//! Crate-private SimpleLogin HTTP transport.
//!
//! This type does not enforce readonly mode, the domain allowlist, or audit
//! logging. [`crate::SlctlSession`] is the only write facade. Higher layers
//! cannot name this type.

use crate::PAGE_SIZE;
use aliaster_core::{AliasterError, ErrorCode};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use serde_json::Value;
use std::time::Duration;
use zeroize::Zeroizing;

pub(crate) struct SimpleLoginHttp {
    http: Client,
    base: String,
    api_key: Zeroizing<String>,
}

pub(crate) struct HttpError {
    pub status: Option<u16>,
    pub error: AliasterError,
}

impl SimpleLoginHttp {
    pub(crate) fn new(base: String, api_key: Zeroizing<String>) -> Result<Self, AliasterError> {
        if api_key.is_empty() {
            return Err(AliasterError::new(
                ErrorCode::IdentityConfigError,
                "SIMPLELOGIN_API_KEY is required",
            ));
        }
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .user_agent("aliaster")
            .no_proxy()
            .build()
            .map_err(|_| {
                AliasterError::new(
                    ErrorCode::InternalError,
                    "http client could not be constructed",
                )
            })?;
        Ok(Self {
            http,
            base,
            api_key,
        })
    }

    pub(crate) async fn get(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Value, HttpError> {
        self.send(self.http.get(self.url(path)).query(query)).await
    }

    pub(crate) async fn post(&self, path: &str, body: &Value) -> Result<Value, HttpError> {
        self.send(self.http.post(self.url(path)).json(body)).await
    }

    pub(crate) async fn aliases_page(&self, page_id: i64) -> Result<Vec<Value>, HttpError> {
        let payload = self
            .get("/api/v2/aliases", &[("page_id", page_id.to_string())])
            .await?;
        Ok(object_list(&payload, "aliases"))
    }

    pub(crate) async fn contacts_page(
        &self,
        alias_id: i64,
        page_id: i64,
    ) -> Result<Vec<Value>, HttpError> {
        let payload = self
            .get(
                &format!("/api/aliases/{alias_id}/contacts"),
                &[("page_id", page_id.to_string())],
            )
            .await?;
        Ok(object_list(&payload, "contacts"))
    }

    pub(crate) async fn get_alias(&self, alias_id: i64) -> Result<Value, HttpError> {
        let payload = self.get(&format!("/api/aliases/{alias_id}"), &[]).await?;
        require_object(payload, "unexpected alias payload")
    }

    pub(crate) async fn toggle_alias(&self, alias_id: i64) -> Result<Value, HttpError> {
        let payload = self
            .post(
                &format!("/api/aliases/{alias_id}/toggle"),
                &Value::Object(Default::default()),
            )
            .await?;
        require_object(payload, "unexpected toggle payload")
    }

    pub(crate) async fn create_contact(
        &self,
        alias_id: i64,
        contact: &str,
    ) -> Result<Value, HttpError> {
        let payload = self
            .post(
                &format!("/api/aliases/{alias_id}/contacts"),
                &serde_json::json!({ "contact": contact }),
            )
            .await?;
        require_object(payload, "unexpected contact payload")
    }

    pub(crate) async fn alias_options(&self) -> Result<Value, HttpError> {
        let payload = self.get("/api/v5/alias/options", &[]).await?;
        require_object(payload, "unexpected alias options payload")
    }

    pub(crate) async fn mailboxes(&self) -> Result<(Vec<Value>, bool), HttpError> {
        let payload = self.get("/api/mailboxes", &[]).await?;
        Ok(mailbox_list(&payload))
    }

    pub(crate) async fn create_custom_alias(&self, body: &Value) -> Result<Value, HttpError> {
        let payload = self.post("/api/v3/alias/custom/new", body).await?;
        require_object(payload, "unexpected custom alias payload")
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> Result<Value, HttpError> {
        let mut headers = HeaderMap::new();
        let name = HeaderName::from_static("authentication");
        let value = HeaderValue::from_str(&self.api_key).map_err(|_| HttpError {
            status: None,
            error: AliasterError::new(
                ErrorCode::IdentityConfigError,
                "SIMPLELOGIN_API_KEY is invalid",
            ),
        })?;
        headers.insert(name, value);
        headers.insert(
            HeaderName::from_static("accept"),
            HeaderValue::from_static("application/json"),
        );
        let response = request
            .headers(headers)
            .send()
            .await
            .map_err(|_| network_error())?;
        let status = response.status();
        if status.as_u16() >= 400 {
            let text = response.text().await.unwrap_or_default();
            return Err(error_from_status(status.as_u16(), &text, &self.api_key));
        }
        if status.as_u16() == 204 {
            return Ok(Value::Object(Default::default()));
        }
        let bytes = response.bytes().await.map_err(|_| network_error())?;
        if bytes.is_empty() {
            return Ok(Value::Object(Default::default()));
        }
        serde_json::from_slice(&bytes).map_err(|_| HttpError {
            status: Some(status.as_u16()),
            error: AliasterError::new(ErrorCode::AliasProviderError, "response was not JSON"),
        })
    }
}

fn object_list(payload: &Value, key: &str) -> Vec<Value> {
    payload
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter(|item| item.is_object())
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

fn mailbox_list(payload: &Value) -> (Vec<Value>, bool) {
    if let Some(object) = payload.as_object() {
        let Some(raw) = object.get("mailboxes").and_then(Value::as_array) else {
            return (Vec::new(), true);
        };
        let items: Vec<Value> = raw
            .iter()
            .filter(|item| item.is_object())
            .cloned()
            .collect();
        let malformed = items.len() != raw.len();
        return (items, malformed);
    }
    if let Some(raw) = payload.as_array() {
        let objects = raw.iter().filter(|item| item.is_object()).count();
        let items: Vec<Value> = raw
            .iter()
            .filter(|item| item.is_object())
            .cloned()
            .collect();
        return (items, objects != raw.len());
    }
    (Vec::new(), true)
}

fn require_object(payload: Value, message: &str) -> Result<Value, HttpError> {
    if payload.is_object() {
        Ok(payload)
    } else {
        Err(HttpError {
            status: Some(200),
            error: AliasterError::new(ErrorCode::AliasProviderError, message),
        })
    }
}

fn network_error() -> HttpError {
    HttpError {
        status: None,
        error: AliasterError::new(ErrorCode::AliasProviderError, "network error"),
    }
}

fn error_from_status(status: u16, body: &str, api_key: &str) -> HttpError {
    let vendor = vendor_message(body, api_key);
    let message = match status {
        401 => vendor.unwrap_or_else(|| "invalid or missing API key".to_string()),
        404 => vendor.unwrap_or_else(|| "resource not found".to_string()),
        _ => vendor.unwrap_or_else(|| format!("HTTP {status}")),
    };
    HttpError {
        status: Some(status),
        error: AliasterError::new(ErrorCode::AliasProviderError, scrub_key(&message, api_key)),
    }
}

fn vendor_message(body: &str, api_key: &str) -> Option<String> {
    if let Ok(payload) = serde_json::from_str::<Value>(body) {
        if let Some(message) = payload.get("error").and_then(Value::as_str) {
            let text = scrub_key(message, api_key);
            if text.trim().is_empty() {
                return None;
            }
            return Some(trim_chars(&text, 300));
        }
        return None;
    }
    let text = scrub_key(body.trim(), api_key);
    if text.is_empty() {
        None
    } else {
        Some(trim_chars(&text, 300))
    }
}

fn scrub_key(text: &str, api_key: &str) -> String {
    if api_key.is_empty() {
        text.to_string()
    } else {
        text.replace(api_key, "***")
    }
}

fn trim_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// A full page means the caller should ask for the next page.
pub(crate) fn page_is_short(len: usize) -> bool {
    len < PAGE_SIZE
}
