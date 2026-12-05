//! Agent payload guard. Forbidden keys, provider ids, and transport leaks.

use crate::error::{AliasterError, ErrorCode};
use crate::refs::{is_message_ref, is_thread_ref, looks_like_provider_mail_id};
use crate::scrub::TransportAddressFilter;
use serde_json::Value;

/// Frozen MCP catalog. Order is part of the contract. No fifth tool.
pub const MAIL_MCP_TOOLS: [&str; 4] = [
    "mail.send_mail",
    "mail.reply_thread",
    "mail.search_mail",
    "mail.get_thread",
];

/// Keys that must never appear on an Agent success or error payload.
pub const AGENT_FORBIDDEN_FIELDS: &[&str] = &[
    "reverse_alias",
    "reverse_alias_address",
    "alias_id",
    "contact_id",
    "simplelogin_contact_id",
    "mailbox_credential",
    "oauth_token",
    "refresh_token",
    "api_key",
    "transport_to",
    "mailbox_id",
    "identity_id",
    "alias_provider",
    "provider_ref",
    "provider_account",
    "bindings",
    "linked_identity_id",
    "vendor_id",
    "correspondent_route",
    "internal_route",
    "transport_address",
    "provider_message_id",
    "provider_thread_id",
    "internal_receipt",
    "gmail_message_id",
    "gmail_thread_id",
];

const AGENT_REF_KEYS: &[&str] = &["message_id", "thread_id"];

/// Fail closed if `payload` would show a reverse alias, relay domain, secret
/// needle, forbidden field, or raw provider id to an Agent.
///
/// Whitelisted public aliases are masked before the bare relay-domain scan, so
/// `mybot@simplelogin.co` and `paper@example.edu` are preserved.
pub fn assert_agent_payload(
    payload: &Value,
    filter: &TransportAddressFilter,
) -> Result<(), AliasterError> {
    walk(payload, filter)
}

fn walk(value: &Value, filter: &TransportAddressFilter) -> Result<(), AliasterError> {
    match value {
        Value::Object(map) => {
            let mut leaked: Vec<&str> = map
                .keys()
                .filter(|key| AGENT_FORBIDDEN_FIELDS.contains(&key.as_str()))
                .map(String::as_str)
                .collect();
            if !leaked.is_empty() {
                leaked.sort_unstable();
                return Err(AliasterError::new(
                    ErrorCode::InternalError,
                    format!("agent payload leaked transport fields: {leaked:?}"),
                ));
            }
            for (key, item) in map {
                if filter.leaks_in_text(key) {
                    return Err(leak_error());
                }
                if let Value::String(text) = item {
                    if AGENT_REF_KEYS.contains(&key.as_str()) {
                        check_ref(key, text)?;
                    }
                }
                walk(item, filter)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                walk(item, filter)?;
            }
            Ok(())
        }
        Value::String(text) => {
            if filter.leaks_in_text(text) {
                Err(leak_error())
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

fn check_ref(key: &str, value: &str) -> Result<(), AliasterError> {
    if value.is_empty() {
        return Ok(());
    }
    if key == "message_id" && !is_message_ref(value) {
        return Err(AliasterError::new(
            ErrorCode::InternalError,
            "agent payload leaked a provider message id",
        ));
    }
    if key == "thread_id" && !is_thread_ref(value) {
        return Err(AliasterError::new(
            ErrorCode::InternalError,
            "agent payload leaked a provider thread id",
        ));
    }
    if looks_like_provider_mail_id(value) {
        return Err(AliasterError::new(
            ErrorCode::InternalError,
            "agent payload leaked a provider mail id",
        ));
    }
    Ok(())
}

fn leak_error() -> AliasterError {
    AliasterError::new(
        ErrorCode::InternalError,
        "agent payload leaked transport secrets",
    )
}

#[cfg(test)]
mod tests {
    use super::MAIL_MCP_TOOLS;

    #[test]
    fn mail_mcp_tools_are_exactly_four_product_tools() {
        assert_eq!(
            MAIL_MCP_TOOLS,
            [
                "mail.send_mail",
                "mail.reply_thread",
                "mail.search_mail",
                "mail.get_thread",
            ]
        );
        assert!(!MAIL_MCP_TOOLS
            .iter()
            .any(|name| name.contains("prepare_send") || name.contains("contact")));
    }
}
