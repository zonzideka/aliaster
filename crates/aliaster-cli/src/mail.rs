//! `aliaster mail`. Validation finishes before the runtime is opened.
//! Failures use fixed sentences and an empty stderr.

use crate::boot;
use crate::WorkspaceArgs;
use aliaster_core::{assert_agent_payload, ErrorCode, TransportAddressFilter};
use aliaster_mcp::{
    canonical_tool_name, tool_schemas, validate_tool_arguments, McpRuntime, RuntimeParts,
    ToolNameStyle,
};
use aliaster_store::StartupPurpose;
use clap::Subcommand;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::Read;

const MAX_INPUT: usize = 1_000_000;
const INVALID: &str =
    "Input must be a JSON object that matches the parameter schema from mail tools.";
const REQUEST_ID: &str =
    "Send and reply require a request_id. Reuse the original value when retrying the same operation.";
const RUNTIME: &str =
    "The mail runtime is not ready. Check the identity configuration, authorized principal, and credentials.";
const GATE: &str = "The template workspace gate is closed.";
const UNCONFIRMED: &str =
    "The operation result is unconfirmed. Keep the original request_id and do not resend under a new id.";

#[derive(Subcommand)]
pub enum MailCommand {
    /// List the four mail tools. Does not open the workspace.
    Tools {
        /// `dotted` (default) or `underscore`.
        #[arg(long, default_value = "dotted")]
        tool_name_style: String,
    },
    /// Run one tool. JSON arguments are read from stdin.
    Call {
        name: String,
        #[arg(long, default_value = "dotted")]
        tool_name_style: String,
    },
    /// Local configuration summary. Does not probe a mailbox or print secrets.
    Status,
}

pub async fn dispatch(command: MailCommand) -> i32 {
    match command {
        MailCommand::Tools { tool_name_style } => tools(&tool_name_style),
        MailCommand::Call {
            name,
            tool_name_style,
        } => call(&name, &tool_name_style).await,
        MailCommand::Status => status(),
    }
}

fn tools(style: &str) -> i32 {
    let Some(style) = ToolNameStyle::parse(style) else {
        return json_error(
            "invalid_arguments",
            "tool-name-style must be dotted or underscore",
            2,
        );
    };
    println!(
        "{}",
        serde_json::to_string(&tool_schemas(style)).unwrap_or_else(|_| "[]".into())
    );
    0
}

async fn call(name: &str, style: &str) -> i32 {
    let _ = style;
    let Some(canonical) = canonical_tool_name(name) else {
        return json_error(
            "invalid_arguments",
            "Unknown mail operation. Run mail tools to see the parameters.",
            2,
        );
    };
    let raw = match read_stdin() {
        Ok(raw) => raw,
        Err(()) => return json_error("invalid_arguments", INVALID, 2),
    };
    let arguments = match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(map)) => Value::Object(map),
        _ => return json_error("invalid_arguments", INVALID, 2),
    };
    if matches!(canonical, "mail.send_mail" | "mail.reply_thread") {
        let request_id = arguments.get("request_id").and_then(Value::as_str);
        if request_id.is_none_or(|value| value.trim().is_empty()) {
            return json_error("request_id_required", REQUEST_ID, 2);
        }
    }
    let schema = tool_schemas(ToolNameStyle::Dotted)
        .into_iter()
        .find(|tool| tool["name"] == canonical)
        .and_then(|tool| tool.get("inputSchema").cloned());
    let Some(schema) = schema else {
        return json_error("invalid_arguments", INVALID, 2);
    };
    if validate_tool_arguments(&schema, &arguments).is_err() {
        return json_error("invalid_arguments", INVALID, 2);
    }
    let loaded = match open_mail_runtime().await {
        Ok(loaded) => loaded,
        Err(()) => return json_error("runtime_unavailable", RUNTIME, 2),
    };
    let mut runtime = loaded;
    let result = runtime.call_tool(canonical, arguments).await;
    let mut payload = result.payload;
    if result.is_error && payload["error"] == "template_gate_closed" {
        return json_error("template_gate_closed", GATE, 2);
    }
    if result.is_error && payload["error"] == "identity_config_error" {
        payload = json!({
            "error": "identity_config_error",
            "message": ErrorCode::IdentityConfigError.agent_message(),
        });
    }
    let filter = TransportAddressFilter::new(
        std::iter::empty::<String>(),
        std::iter::empty::<[u8; 32]>(),
        std::iter::empty::<String>(),
    );
    if assert_agent_payload(&payload, &filter).is_err() {
        return json_error("operation_failed", UNCONFIRMED, 1);
    }
    println!(
        "{}",
        serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into())
    );
    if result.is_error {
        1
    } else {
        0
    }
}

async fn open_mail_runtime() -> Result<McpRuntime, ()> {
    let agent = boot::require_agent(None).map_err(|_| ())?;
    let args = WorkspaceArgs {
        workspace: None,
        actor: "operator".to_string(),
    };
    let loaded = boot::open_loaded(&args, StartupPurpose::Business, &agent).map_err(|_| ())?;
    let facades = boot::build_facades(&loaded).map_err(|_| ())?;
    McpRuntime::new(RuntimeParts {
        store: loaded.store,
        workspace: loaded.workspace,
        agent: loaded.agent,
        transport: facades.transport,
        provider: facades.provider,
        tool_style: ToolNameStyle::Dotted,
    })
    .map_err(|_| ())
}

fn status() -> i32 {
    let value = local_status();
    println!(
        "{}",
        serde_json::to_string(&value).unwrap_or_else(|_| "{}".into())
    );
    if value["local_configuration_ready"].as_bool() == Some(true) {
        0
    } else {
        2
    }
}

fn local_status() -> Value {
    let mut issues = Vec::new();
    for name in ["ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"] {
        if std::env::var(name)
            .ok()
            .map(|value| value.trim().to_string())
            .unwrap_or_default()
            .is_empty()
        {
            issues.push(json!({"code": "missing_setting", "setting": name}));
        }
    }
    let mut result = json!({
        "local_configuration_ready": false,
        "credentials_verified": false,
        "mailbox_verified": false,
        "issues": issues,
        "identities": [],
        "grants": [],
        "capabilities": [],
        "workspace_in_use": false,
    });
    if !issues_of(&result).is_empty() {
        return result;
    }
    let config = std::env::var("ALIASTER_CONFIG").unwrap_or_default();
    let cases = std::env::var("ALIASTER_CASES").unwrap_or_default();
    let agent = std::env::var("ALIASTER_AGENT").unwrap_or_default();
    let config_path = std::path::PathBuf::from(config.trim());
    let cases_path = std::path::PathBuf::from(cases.trim());
    if !config_path.is_absolute() || !cases_path.is_absolute() {
        push_issue(&mut result, json!({"code": "invalid_configuration"}));
        return result;
    }
    let text = match std::fs::read_to_string(&config_path) {
        Ok(text) => text,
        Err(_) => {
            push_issue(&mut result, json!({"code": "invalid_configuration"}));
            return result;
        }
    };
    let document = match aliaster_core::parse_identities_yaml(&text) {
        Ok(document) => document,
        Err(_) => {
            push_issue(&mut result, json!({"code": "invalid_configuration"}));
            return result;
        }
    };
    if !document.policy.configured {
        push_issue(&mut result, json!({"code": "policy_missing"}));
    }
    let grants = document.policy.grants_for(agent.trim());
    if grants.is_empty() {
        push_issue(&mut result, json!({"code": "principal_not_granted"}));
    }
    result["grants"] = json!(grants.iter().cloned().collect::<Vec<_>>());
    let workspace = config_path.parent().unwrap_or(std::path::Path::new("."));
    if !cases_path.is_file() {
        result["identities"] = json!([]);
        result["capabilities"] = json!([]);
        push_issue(&mut result, json!({"code": "local_state_unavailable"}));
        result["local_configuration_ready"] = json!(false);
        return result;
    }
    let opened = aliaster_store::CaseStore::open_readonly(
        aliaster_store::OpenOptions::new(workspace, crate::binary_build())
            .purpose(StartupPurpose::Doctor)
            .cases_path(&cases_path),
    );
    match opened {
        Ok(store) => {
            let in_use = aliaster_store::WorkspaceLock::probe(workspace)
                .ok()
                .is_some_and(|state| state == aliaster_store::LockState::Held);
            result["workspace_in_use"] = json!(in_use);
            let states = store.list_identity_states().unwrap_or_default();
            let mut identities = Vec::new();
            let mut usable = false;
            for identity in &document.identities {
                let state = states
                    .iter()
                    .find(|row| row.identity_id == identity.id.as_str())
                    .map(|row| row.state.clone())
                    .unwrap_or_else(|| identity.state.to_string());
                if state == "ACTIVE" {
                    usable = true;
                }
                identities.push(json!({
                    "identity": identity.name,
                    "state": state,
                    "send_mode": identity.send_mode.as_str(),
                }));
            }
            result["identities"] = json!(identities);
            result["capabilities"] = json!(capabilities_from(&grants));
            if !usable {
                push_issue(&mut result, json!({"code": "active_identity_required"}));
            }
        }
        Err(_) => {
            result["identities"] = json!([]);
            result["capabilities"] = json!([]);
            push_issue(&mut result, json!({"code": "local_state_unavailable"}));
        }
    }
    let filter = TransportAddressFilter::new(
        std::iter::empty::<String>(),
        std::iter::empty::<[u8; 32]>(),
        std::iter::empty::<String>(),
    );
    if assert_agent_payload(&result, &filter).is_err() {
        result["identities"] = json!([]);
        result["capabilities"] = json!([]);
        push_issue(&mut result, json!({"code": "local_state_unavailable"}));
    }
    result["local_configuration_ready"] = json!(issues_of(&result).is_empty());
    result
}

fn capabilities_from(grants: &BTreeSet<String>) -> Vec<String> {
    let mut names = Vec::new();
    if grants.contains("READ") {
        names.push("search_mail".to_string());
    }
    if grants.contains("REPLY") {
        names.push("reply_thread".to_string());
    }
    if grants.contains("SEND") {
        names.push("send_mail".to_string());
    }
    names
}

fn issues_of(value: &Value) -> &[Value] {
    value["issues"].as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn push_issue(value: &mut Value, issue: Value) {
    if let Some(list) = value["issues"].as_array_mut() {
        list.push(issue);
    }
}

fn read_stdin() -> Result<String, ()> {
    let mut raw = String::new();
    let mut stdin = std::io::stdin();
    let mut limited = stdin.by_ref().take((MAX_INPUT + 1) as u64);
    limited.read_to_string(&mut raw).map_err(|_| ())?;
    if raw.len() > MAX_INPUT {
        return Err(());
    }
    Ok(raw)
}

fn json_error(code: &str, message: &str, exit: i32) -> i32 {
    println!("{}", json!({"error": code, "message": message}));
    exit
}
