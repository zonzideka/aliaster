//! Agent-safe tool results. Operator detail stays off the wire.

use aliaster_core::{assert_agent_payload, AliasterError, ErrorCode, TransportAddressFilter};
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallResult {
    pub payload: Value,
    pub is_error: bool,
}

impl ToolCallResult {
    pub fn success(payload: Value) -> Self {
        Self {
            payload,
            is_error: false,
        }
    }

    pub fn failure(payload: Value) -> Self {
        Self {
            payload,
            is_error: true,
        }
    }

    /// MCP `tools/call` result. `content[0].text` is canonical JSON.
    pub fn to_mcp(&self) -> Value {
        let text =
            serde_json::to_string(&sort_value(&self.payload)).unwrap_or_else(|_| "{}".to_string());
        json!({
            "content": [{"type": "text", "text": text}],
            "structuredContent": self.payload,
            "isError": self.is_error,
        })
    }
}

pub fn agent_error(err: &AliasterError, filter: &TransportAddressFilter) -> Value {
    let payload = match err.code {
        ErrorCode::PolicyDenied => {
            let (code, reason) = split_policy(&err.message);
            json!({
                "error": "policy_denied",
                "message": reason,
                "policy_code": code,
            })
        }
        ErrorCode::InFlight => {
            let mut payload = json!({
                "error": "in_flight",
                "message": err.message,
            });
            if let Some(state) = in_flight_state(&err.message) {
                payload["state"] = json!(state);
            }
            payload
        }
        ErrorCode::IdentityError => json!({
            "error": "identity_error",
            "message": err.message,
        }),
        other => json!({
            "error": other.as_str(),
            "message": other.agent_message(),
        }),
    };
    seal(payload, filter)
}

pub fn validation_error(message: impl Into<String>, filter: &TransportAddressFilter) -> Value {
    seal(
        json!({
            "error": "identity_error",
            "message": message.into(),
        }),
        filter,
    )
}

pub fn policy_grant_denied(filter: &TransportAddressFilter) -> Value {
    seal(
        json!({
            "error": "policy_denied",
            "message": "agent is not granted READ",
            "policy_code": "deny_grant",
        }),
        filter,
    )
}

pub fn gate_closed(filter: &TransportAddressFilter) -> Value {
    seal(
        json!({
            "error": "template_gate_closed",
            "message": ErrorCode::TemplateGateClosed.agent_message(),
        }),
        filter,
    )
}

fn seal(payload: Value, filter: &TransportAddressFilter) -> Value {
    if assert_agent_payload(&payload, filter).is_ok() {
        payload
    } else {
        json!({
            "error": "internal_error",
            "message": "operation failed",
        })
    }
}

fn split_policy(message: &str) -> (String, String) {
    if let Some((code, reason)) = message.split_once(": ") {
        if code.starts_with("deny") || code == "allow" {
            return (code.to_string(), reason.to_string());
        }
    }
    ("deny".to_string(), message.to_string())
}

fn in_flight_state(message: &str) -> Option<&str> {
    message
        .strip_prefix("operation is in flight (")
        .and_then(|rest| rest.strip_suffix(')'))
}

fn sort_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().cloned().collect();
            keys.sort();
            let mut sorted = serde_json::Map::new();
            for key in keys {
                sorted.insert(key.clone(), sort_value(&map[&key]));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_value).collect()),
        other => other.clone(),
    }
}

pub fn guard_success(
    payload: Value,
    filter: &TransportAddressFilter,
) -> Result<Value, AliasterError> {
    assert_agent_payload(&payload, filter)?;
    Ok(payload)
}
