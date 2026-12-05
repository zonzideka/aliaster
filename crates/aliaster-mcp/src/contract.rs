//! Frozen four-tool catalog. Schemas match `mail_contract.py`.

use aliaster_core::MAIL_MCP_TOOLS;
use serde_json::{json, Map, Value};

pub const SERVER_NAME: &str = "aliaster";
pub const PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];
pub const DEFAULT_PROTOCOL: &str = "2024-11-05";

/// Re-export of [`aliaster_core::MAIL_MCP_TOOLS`]. Gate writers must use the same array.
pub const CATALOG: [&str; 4] = MAIL_MCP_TOOLS;

const INSTRUCTIONS: &str = "\
Mail Identity Agent tools. Catalog is exactly mail.send_mail, \
mail.reply_thread, mail.search_mail, mail.get_thread. \
Do not request prepare_send, contact, or sl_* tools.";

pub fn instructions() -> &'static str {
    INSTRUCTIONS
}

/// Fields an Agent must never send. The set is the Python `FORBIDDEN_AGENT_ARGS` union.
pub fn forbidden_agent_args() -> &'static [&'static str] {
    &[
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
        "policy",
        "allow_unusable_case",
        "mailbox",
        "mailbox_account",
        "mailbox_override",
        "include_transport",
        "session",
        "client",
        "mapping",
        "store",
        "adapter",
        "transport",
        "gmail_client",
        "agent",
        "principal",
        "prepare_send",
        "prepare_send_transport",
        "slctl",
        "simplelogin_client",
        "credentials",
        "confirm",
        "confirmed",
        "confirmation",
        "confirmation_id",
        "approve",
        "approval",
        "approval_code",
        "approved_by",
        "human_confirmed",
        "user_confirmed",
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolNameStyle {
    Dotted,
    Underscore,
}

impl ToolNameStyle {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "dotted" | "dot" => Some(Self::Dotted),
            "underscore" => Some(Self::Underscore),
            _ => None,
        }
    }

    pub fn advertise(self, canonical: &str) -> String {
        match self {
            Self::Dotted => canonical.to_string(),
            Self::Underscore => canonical.replace('.', "_"),
        }
    }
}

/// Accept both dotted and underscore names. Anything else is not a tool.
pub fn canonical_tool_name(name: &str) -> Option<&'static str> {
    match name.trim() {
        "mail.send_mail" | "mail_send_mail" => Some("mail.send_mail"),
        "mail.reply_thread" | "mail_reply_thread" => Some("mail.reply_thread"),
        "mail.search_mail" | "mail_search_mail" => Some("mail.search_mail"),
        "mail.get_thread" | "mail_get_thread" => Some("mail.get_thread"),
        _ => None,
    }
}

pub fn list_mail_tools() -> Vec<Value> {
    tool_schemas(ToolNameStyle::Dotted)
}

pub fn tool_schemas(style: ToolNameStyle) -> Vec<Value> {
    CATALOG.iter().map(|name| schema(style, name)).collect()
}

fn schema(style: ToolNameStyle, canonical: &str) -> Value {
    let (description, required, properties) = match canonical {
        "mail.send_mail" => (
            "Send new mail from a logical identity to an external recipient. \
Success returns only message_id, thread_id, and case_id \
(service-owned opaque refs, not provider ids).",
            json!(["identity", "recipient", "request_id"]),
            send_properties(),
        ),
        "mail.reply_thread" => (
            "Reply on an existing thread using native transport reply. \
thread_id is a service-owned opaque ref. \
Success returns only message_id, thread_id, and case_id.",
            json!(["thread_id", "request_id"]),
            reply_properties(),
        ),
        "mail.search_mail" => (
            "Search one identity's mail. Returns sanitized summaries with opaque \
message_id and thread_id refs. Results are filtered to that identity \
before max_results is applied, so fewer than max_results may be returned.",
            json!(["query"]),
            search_properties(),
        ),
        "mail.get_thread" => (
            "Read a thread by opaque service-owned thread ref. Returns a sanitized \
thread summary. A thread this identity cannot see is reported as not found.",
            json!(["thread_id"]),
            get_properties(),
        ),
        _ => unreachable!("catalog name"),
    };
    json!({
        "name": style.advertise(canonical),
        "description": description,
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": required,
            "properties": properties,
        }
    })
}

fn string_prop(description: &str) -> Value {
    json!({"type": "string", "description": description})
}

fn request_id_prop(kind: &str) -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "description": format!(
            "Required idempotency key. Reuse the same value when retrying this {kind}. 1 to 128 characters."
        ),
    })
}

fn send_properties() -> Value {
    json!({
        "identity": string_prop("Logical identity name or public alias address."),
        "recipient": string_prop("External recipient email."),
        "subject": string_prop("Subject line."),
        "body": string_prop("Message body."),
        "case_id": string_prop("Optional existing usable case id. Omitted: create a case."),
        "request_id": request_id_prop("send"),
    })
}

fn reply_properties() -> Value {
    json!({
        "thread_id": string_prop("Opaque service-owned thread ref from get_thread, search_mail, or send/reply."),
        "body": string_prop("Reply body."),
        "case_id": string_prop("Optional existing usable case id. Omitted: create a case."),
        "identity": string_prop("Optional logical identity name or public alias address. Omitted: infer from thread or case."),
        "request_id": request_id_prop("reply"),
    })
}

fn search_properties() -> Value {
    json!({
        "query": string_prop("Mailbox search query."),
        "identity": string_prop("Optional logical identity name or public alias address. Omitted only when a single identity is bound to the account. Required when several identities share an account."),
        "max_results": {
            "type": "integer",
            "minimum": 0,
            "description": "Optional cap applied after identity filtering. The response can contain fewer items than this cap.",
        },
    })
}

fn get_properties() -> Value {
    json!({
        "thread_id": string_prop("Opaque service-owned thread ref from search_mail or a prior get_thread."),
        "identity": string_prop("Optional logical identity name or public alias address. Omitted: infer from the thread when unique."),
    })
}

fn empty_string_ok(name: &str) -> bool {
    matches!(name, "query" | "subject" | "body")
}

/// Reject unknown, transport, and policy fields. `additionalProperties` is false.
pub fn validate_tool_arguments(
    schema: &Value,
    arguments: &Value,
) -> Result<Map<String, Value>, String> {
    let arguments = match arguments {
        Value::Null => Map::new(),
        Value::Object(map) => map.clone(),
        _ => return Err("tool arguments must be an object".to_string()),
    };
    let forbidden = forbidden_agent_args();
    let mut leaked: Vec<&str> = arguments
        .keys()
        .filter(|key| forbidden.contains(&key.as_str()))
        .map(String::as_str)
        .collect();
    if !leaked.is_empty() {
        leaked.sort_unstable();
        return Err(format!("forbidden fields: {leaked:?}"));
    }
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut extra: Vec<&str> = arguments
        .keys()
        .filter(|key| !properties.contains_key(key.as_str()))
        .map(String::as_str)
        .collect();
    if !extra.is_empty() {
        extra.sort_unstable();
        return Err(format!("unsupported fields: {extra:?}"));
    }
    let required = schema
        .get("required")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for key in &required {
        let Some(name) = key.as_str() else {
            continue;
        };
        match arguments.get(name) {
            None => return Err(format!("{name} is required")),
            Some(Value::Null) => return Err(format!("{name} is required")),
            Some(Value::String(text)) if text.trim().is_empty() && !empty_string_ok(name) => {
                return Err(format!("{name} is required"));
            }
            Some(_) => {}
        }
    }
    let mut parsed = Map::new();
    for (key, value) in &arguments {
        let spec = properties.get(key).expect("property checked");
        let expected = spec.get("type").and_then(Value::as_str).unwrap_or("");
        match expected {
            "string" => {
                let Value::String(text) = value else {
                    return Err(format!("{key} must be a string"));
                };
                if let Some(min) = spec.get("minLength").and_then(Value::as_u64) {
                    if text.chars().count() < min as usize {
                        return Err(format!("{key} must be at least {min} characters"));
                    }
                }
                if let Some(max) = spec.get("maxLength").and_then(Value::as_u64) {
                    if text.chars().count() > max as usize {
                        return Err(format!("{key} must be at most {max} characters"));
                    }
                }
                let stripped = text.trim();
                if stripped.is_empty() && !empty_string_ok(key) {
                    continue;
                }
                let stored = if empty_string_ok(key) {
                    text.clone()
                } else {
                    stripped.to_string()
                };
                parsed.insert(key.clone(), Value::String(stored));
            }
            "integer" => {
                let Some(number) = value.as_i64() else {
                    return Err(format!("{key} must be an integer"));
                };
                if let Some(minimum) = spec.get("minimum").and_then(Value::as_i64) {
                    if number < minimum {
                        return Err(format!("{key} must be >= {minimum}"));
                    }
                }
                parsed.insert(key.clone(), Value::from(number));
            }
            _ => return Err(format!("{key} has an unsupported schema type")),
        }
    }
    Ok(parsed)
}

pub fn input_schema<'a>(tools: &'a [Value], canonical: &str) -> Option<&'a Value> {
    tools.iter().find(|tool| {
        tool.get("name")
            .and_then(Value::as_str)
            .and_then(canonical_tool_name)
            == Some(canonical)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_exactly_four_names() {
        let tools = list_mail_tools();
        let names: Vec<_> = tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, CATALOG);
        let blob = serde_json::to_string(&tools).unwrap();
        for banned in [
            "prepare_send",
            "prepare-send",
            "sl_create_contact",
            "sl_list_contacts",
            "sl_get_alias",
            "allow_unusable_case",
        ] {
            assert!(!blob.contains(banned), "{banned}");
        }
        assert!(!blob.contains("\"contact\""));
        assert!(!blob.contains("\"policy\""));
    }

    #[test]
    fn schemas_reject_forbidden_and_unknown_fields() {
        let tools = list_mail_tools();
        for tool in &tools {
            let schema = &tool["inputSchema"];
            assert_eq!(schema["additionalProperties"], false);
            let properties = schema["properties"].as_object().unwrap();
            for key in properties.keys() {
                assert!(!forbidden_agent_args().contains(&key.as_str()), "{key}");
            }
            let mut required_args = Map::new();
            for key in schema["required"].as_array().unwrap() {
                required_args.insert(key.as_str().unwrap().to_string(), json!("x"));
            }
            validate_tool_arguments(schema, &Value::Object(required_args.clone())).unwrap();
            let mut forbidden = required_args.clone();
            forbidden.insert("policy".to_string(), json!("AllowAllPolicy"));
            let err = validate_tool_arguments(schema, &Value::Object(forbidden)).unwrap_err();
            assert!(err.contains("forbidden fields"), "{err}");
            let mut leaked = required_args.clone();
            leaked.insert("reverse_alias".to_string(), json!("ra+x@simplelogin.co"));
            let err = validate_tool_arguments(schema, &Value::Object(leaked)).unwrap_err();
            assert!(
                err.contains("forbidden") || err.contains("unsupported"),
                "{err}"
            );
            let mut mailbox = required_args;
            mailbox.insert("mailbox".to_string(), json!("personal-gmail"));
            let err = validate_tool_arguments(schema, &Value::Object(mailbox)).unwrap_err();
            assert!(
                err.contains("forbidden") || err.contains("unsupported"),
                "{err}"
            );
        }
    }

    #[test]
    fn request_id_length_uses_the_raw_string() {
        let tools = list_mail_tools();
        let schema = &tools[0]["inputSchema"];
        let mut args = Map::new();
        args.insert("identity".to_string(), json!("paper"));
        args.insert("recipient".to_string(), json!("a@b.example"));
        args.insert("request_id".to_string(), json!(" "));
        let err = validate_tool_arguments(schema, &Value::Object(args.clone())).unwrap_err();
        assert!(err.contains("request_id is required"), "{err}");
        args.insert("request_id".to_string(), json!("x".repeat(129)));
        let err = validate_tool_arguments(schema, &Value::Object(args)).unwrap_err();
        assert!(err.contains("at most 128"), "{err}");
    }

    #[test]
    fn both_tool_name_styles_resolve() {
        assert_eq!(
            canonical_tool_name("mail_send_mail"),
            Some("mail.send_mail")
        );
        assert!(canonical_tool_name("contact").is_none());
        assert!(canonical_tool_name("mail.prepare_send").is_none());
        let names: Vec<_> = tool_schemas(ToolNameStyle::Underscore)
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            vec![
                "mail_send_mail",
                "mail_reply_thread",
                "mail_search_mail",
                "mail_get_thread",
            ]
        );
    }
}
