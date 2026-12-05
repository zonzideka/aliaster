//! Crate-private Gmail REST v1 client.
//!
//! Redirects are disabled and the client does not use an HTTP proxy, so a
//! test double on loopback cannot be bounced to the public network. Error
//! text is static and never includes a response body or a token.

use crate::SEARCH_MAX_RESULTS;
use aliaster_core::{AliasterError, ErrorCode, ProviderReceipt};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use serde_json::Value;
use std::time::Duration;

pub(crate) struct GmailRest {
    http: Client,
    base: String,
}

pub(crate) struct GmailMessage {
    pub id: String,
    pub thread_id: String,
    pub headers: Vec<(String, String)>,
    pub snippet: Option<String>,
    pub labels: Vec<String>,
}

impl GmailRest {
    pub(crate) fn new(base: String) -> Result<Self, AliasterError> {
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .user_agent("aliaster")
            .no_proxy()
            .build()
            .map_err(|_| gmail_error("gmail request failed"))?;
        Ok(Self { http, base })
    }

    pub(crate) async fn send_raw(
        &self,
        token: &str,
        raw: &str,
        thread_id: Option<&str>,
    ) -> Result<ProviderReceipt, AliasterError> {
        let mut body = serde_json::json!({ "raw": raw });
        if let Some(thread_id) = thread_id {
            body["threadId"] = Value::String(thread_id.to_string());
        }
        let payload = self
            .post(token, "/gmail/v1/users/me/messages/send", &body)
            .await?;
        receipt(&payload, thread_id)
    }

    pub(crate) async fn list_messages(
        &self,
        token: &str,
        query: &str,
    ) -> Result<Vec<(String, String)>, AliasterError> {
        let payload = self
            .get(
                token,
                "/gmail/v1/users/me/messages",
                &[
                    ("q", query.to_string()),
                    ("maxResults", SEARCH_MAX_RESULTS.to_string()),
                ],
            )
            .await?;
        let Some(items) = payload.get("messages").and_then(Value::as_array) else {
            if payload.get("messages").is_none()
                || payload.get("messages").is_some_and(Value::is_null)
            {
                return Ok(Vec::new());
            }
            return Err(gmail_error("gmail search returned an invalid payload"));
        };
        let mut refs = Vec::new();
        for item in items {
            let Some(id) = item.get("id").and_then(Value::as_str).map(str::trim) else {
                continue;
            };
            if id.is_empty() {
                continue;
            }
            let thread = item
                .get("threadId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            refs.push((id.to_string(), thread));
        }
        Ok(refs)
    }

    pub(crate) async fn get_message(
        &self,
        token: &str,
        id: &str,
    ) -> Result<GmailMessage, AliasterError> {
        let payload = self
            .get(
                token,
                &format!("/gmail/v1/users/me/messages/{id}"),
                &[
                    ("format", "metadata".to_string()),
                    ("metadataHeaders", "From".to_string()),
                    ("metadataHeaders", "To".to_string()),
                    ("metadataHeaders", "Cc".to_string()),
                    ("metadataHeaders", "Sender".to_string()),
                    ("metadataHeaders", "Subject".to_string()),
                    ("metadataHeaders", "Message-ID".to_string()),
                    ("metadataHeaders", "References".to_string()),
                ],
            )
            .await?;
        parse_message(&payload)
    }

    pub(crate) async fn get_thread(
        &self,
        token: &str,
        id: &str,
    ) -> Result<Vec<GmailMessage>, AliasterError> {
        let payload = self
            .get(
                token,
                &format!("/gmail/v1/users/me/threads/{id}"),
                &[
                    ("format", "metadata".to_string()),
                    ("metadataHeaders", "From".to_string()),
                    ("metadataHeaders", "To".to_string()),
                    ("metadataHeaders", "Cc".to_string()),
                    ("metadataHeaders", "Sender".to_string()),
                    ("metadataHeaders", "Subject".to_string()),
                    ("metadataHeaders", "Message-ID".to_string()),
                    ("metadataHeaders", "References".to_string()),
                ],
            )
            .await?;
        let Some(items) = payload.get("messages").and_then(Value::as_array) else {
            return Err(gmail_error("gmail thread not found"));
        };
        if items.is_empty() {
            return Err(gmail_error("gmail thread not found"));
        }
        let mut messages = Vec::new();
        for item in items {
            messages.push(parse_message(item)?);
        }
        Ok(messages)
    }

    async fn get(
        &self,
        token: &str,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Value, AliasterError> {
        self.send(self.http.get(self.url(path)).query(query), token)
            .await
    }

    async fn post(&self, token: &str, path: &str, body: &Value) -> Result<Value, AliasterError> {
        self.send(self.http.post(self.url(path)).json(body), token)
            .await
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base.trim_end_matches('/'))
    }

    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        token: &str,
    ) -> Result<Value, AliasterError> {
        let mut headers = HeaderMap::new();
        let value = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| gmail_error("gmail request failed"))?;
        headers.insert(HeaderName::from_static("authorization"), value);
        headers.insert(
            HeaderName::from_static("accept"),
            HeaderValue::from_static("application/json"),
        );
        let response = request
            .headers(headers)
            .send()
            .await
            .map_err(|_| gmail_error("gmail request failed"))?;
        let status = response.status().as_u16();
        if status == 404 {
            return Err(gmail_error("gmail thread not found"));
        }
        if status >= 400 {
            return Err(gmail_error("gmail request failed"));
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|_| gmail_error("gmail request failed"))?;
        if bytes.is_empty() {
            return Ok(Value::Object(Default::default()));
        }
        serde_json::from_slice(&bytes).map_err(|_| gmail_error("gmail request failed"))
    }
}

pub(crate) fn gmail_error(message: &str) -> AliasterError {
    AliasterError::new(ErrorCode::GmailAdapterError, message)
}

fn receipt(
    payload: &Value,
    fallback_thread: Option<&str>,
) -> Result<ProviderReceipt, AliasterError> {
    let id = payload
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| gmail_error("gmail send returned an invalid payload"))?;
    let thread = payload
        .get("threadId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .or_else(|| fallback_thread.map(str::to_string))
        .ok_or_else(|| gmail_error("gmail send returned an invalid payload"))?;
    Ok(ProviderReceipt {
        provider_message_id: id.to_string(),
        provider_thread_id: thread,
    })
}

fn parse_message(payload: &Value) -> Result<GmailMessage, AliasterError> {
    if !payload.is_object() {
        return Err(gmail_error("gmail returned an invalid message"));
    }
    let id = payload
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let thread_id = payload
        .get("threadId")
        .or_else(|| payload.get("thread_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let snippet = payload
        .get("snippet")
        .and_then(Value::as_str)
        .map(str::to_string);
    let labels = payload
        .get("labelIds")
        .or_else(|| payload.get("labels"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    Ok(GmailMessage {
        id,
        thread_id,
        headers: header_pairs(payload),
        snippet,
        labels,
    })
}

fn header_pairs(payload: &Value) -> Vec<(String, String)> {
    let Some(raw) = payload
        .get("payload")
        .and_then(|item| item.get("headers"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    raw.iter()
        .filter_map(|item| {
            let name = item.get("name").and_then(Value::as_str)?.trim().to_string();
            let value = item
                .get("value")
                .and_then(Value::as_str)?
                .trim()
                .to_string();
            if name.is_empty() {
                None
            } else {
                Some((name, value))
            }
        })
        .collect()
}

pub(crate) fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}
