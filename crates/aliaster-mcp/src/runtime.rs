//! JSON-RPC dispatcher. Every tool call goes through `MailService`.

use crate::contract::{
    canonical_tool_name, input_schema, instructions, tool_schemas, validate_tool_arguments,
    ToolNameStyle, DEFAULT_PROTOCOL, PROTOCOL_VERSIONS, SERVER_NAME,
};
use crate::payload::{self, ToolCallResult};
use aliaster_core::{
    parse_identities_yaml, AliasProvider, AliasterError, ErrorCode, MailTransport,
    TransportAddressFilter,
};
use aliaster_engine::{
    effective_gate, AgentSendResult, EngineWorkspace, GateState, GetThreadRequest, MailService,
    ReplyRequest, SearchRequest, SendRequest,
};
use aliaster_store::CaseStore;
use serde_json::{json, Map, Value};

pub struct RuntimeParts {
    pub store: CaseStore,
    pub workspace: EngineWorkspace,
    pub agent: String,
    pub transport: Box<dyn MailTransport>,
    pub provider: Option<Box<dyn AliasProvider>>,
    pub tool_style: ToolNameStyle,
}

pub type FacadeReloader =
    Box<dyn FnMut(&mut EngineWorkspace) -> Result<ReloadOutcome, AliasterError> + Send>;

pub struct McpRuntime {
    store: CaseStore,
    workspace: EngineWorkspace,
    agent: String,
    transport: Box<dyn MailTransport>,
    provider: Option<Box<dyn AliasProvider>>,
    tool_style: ToolNameStyle,
    reloader: Option<FacadeReloader>,
    digest: String,
}

pub struct ReloadOutcome {
    pub transport: Box<dyn MailTransport>,
    pub provider: Option<Box<dyn AliasProvider>>,
    pub seeds: Vec<String>,
    pub digest: String,
}

impl McpRuntime {
    pub fn new(parts: RuntimeParts) -> Result<Self, AliasterError> {
        let agent = parts.agent.trim();
        if agent.is_empty() {
            return Err(AliasterError::new(
                ErrorCode::IdentityConfigError,
                "ALIASTER_AGENT is required so MCP calls are attributable to one principal",
            ));
        }
        let document = read_document(&parts.workspace)?;
        if !document.policy.configured {
            return Err(AliasterError::config(
                "identities.yaml is missing a policy: section. MCP fails closed until SEND/REPLY/READ policy is configured. identities.example.yaml is a template only and is never loaded automatically.",
            ));
        }
        Ok(Self {
            store: parts.store,
            workspace: parts.workspace,
            agent: agent.to_string(),
            transport: parts.transport,
            provider: parts.provider,
            tool_style: parts.tool_style,
            reloader: None,
            digest: String::new(),
        })
    }

    pub fn set_reloader(&mut self, reloader: FacadeReloader, digest: String) {
        self.digest = digest;
        self.reloader = Some(reloader);
    }

    pub fn gate(&self) -> Result<GateState, AliasterError> {
        effective_gate(&self.store, &self.workspace)
    }

    pub async fn list_tools(&mut self) -> Vec<Value> {
        if self.reload().is_err() {
            return Vec::new();
        }
        match self.gate() {
            Ok(GateState::VerifiedOpen) => tool_schemas(self.tool_style),
            _ => Vec::new(),
        }
    }

    pub async fn call_tool(&mut self, name: &str, arguments: Value) -> ToolCallResult {
        let filter = self.filter();
        if let Err(err) = self.reload() {
            return ToolCallResult::failure(payload::agent_error(&err, &filter));
        }
        let filter = self.filter();
        if self.gate().ok() != Some(GateState::VerifiedOpen) {
            return ToolCallResult::failure(payload::gate_closed(&filter));
        }
        let Some(canonical) = canonical_tool_name(name) else {
            return ToolCallResult::failure(payload::validation_error(
                format!(
                    "unknown tool: {}",
                    if name.is_empty() { "(empty)" } else { name }
                ),
                &filter,
            ));
        };
        if is_read_tool(canonical) && !self.agent_can_read() {
            return ToolCallResult::failure(payload::policy_grant_denied(&filter));
        }
        let tools = tool_schemas(ToolNameStyle::Dotted);
        let Some(schema) = input_schema(&tools, canonical).and_then(|tool| tool.get("inputSchema"))
        else {
            return ToolCallResult::failure(payload::validation_error(
                format!("unknown tool: {canonical}"),
                &filter,
            ));
        };
        let arguments = match validate_tool_arguments(schema, &arguments) {
            Ok(parsed) => parsed,
            Err(message) => {
                return ToolCallResult::failure(payload::validation_error(message, &filter));
            }
        };
        match self.dispatch(canonical, &arguments).await {
            Ok(payload) => match payload::guard_success(payload, &self.filter()) {
                Ok(payload) => ToolCallResult::success(payload),
                Err(_) => ToolCallResult::failure(json!({
                    "error": "internal_error",
                    "message": "operation failed",
                })),
            },
            Err(err) => ToolCallResult::failure(payload::agent_error(&err, &self.filter())),
        }
    }

    pub async fn handle_rpc(&mut self, message: Value) -> Option<Value> {
        let Value::Object(_) = &message else {
            return Some(rpc_error(Value::Null, -32600, "invalid request"));
        };
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        if id.is_null() && !method.is_empty() {
            return None;
        }
        let params = if let Value::Object(map) = params {
            map
        } else {
            Map::new()
        };
        if method == "initialize" {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL);
            let version = if PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL
            };
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {"name": SERVER_NAME, "version": env!("CARGO_PKG_VERSION")},
                    "instructions": instructions(),
                }
            }));
        }
        if method == "ping" {
            return Some(json!({"jsonrpc": "2.0", "id": id, "result": {}}));
        }
        if method == "tools/list" {
            let tools = self.list_tools().await;
            return Some(json!({"jsonrpc": "2.0", "id": id, "result": {"tools": tools}}));
        }
        if method == "tools/call" {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
            let result = self.call_tool(name, arguments).await;
            return Some(json!({"jsonrpc": "2.0", "id": id, "result": result.to_mcp()}));
        }
        Some(rpc_error(
            id,
            -32601,
            &format!("method not found: {method}"),
        ))
    }

    fn reload(&mut self) -> Result<(), AliasterError> {
        let Some(mut reloader) = self.reloader.take() else {
            return Ok(());
        };
        let result = reloader(&mut self.workspace);
        self.reloader = Some(reloader);
        let outcome = result?;
        if outcome.digest != self.digest {
            self.transport = outcome.transport;
            self.provider = outcome.provider;
            self.workspace.credential_seed_digests = outcome.seeds;
            self.digest = outcome.digest;
        }
        Ok(())
    }

    async fn dispatch(
        &mut self,
        canonical: &str,
        arguments: &Map<String, Value>,
    ) -> Result<Value, AliasterError> {
        let mut service = MailService::new(
            &mut self.store,
            &self.workspace,
            &self.agent,
            self.transport.as_ref(),
            self.provider.as_deref(),
        )?;
        match canonical {
            "mail.send_mail" => {
                let result = service
                    .send_mail(SendRequest {
                        request_id: required_string(arguments, "request_id")?,
                        identity: required_string(arguments, "identity")?,
                        recipient: required_string(arguments, "recipient")?,
                        subject: optional_string(arguments, "subject"),
                        body: optional_string(arguments, "body"),
                        case_id: optional_string(arguments, "case_id"),
                    })
                    .await?;
                Ok(send_value(result))
            }
            "mail.reply_thread" => {
                let result = service
                    .reply_thread(ReplyRequest {
                        request_id: required_string(arguments, "request_id")?,
                        thread_id: required_string(arguments, "thread_id")?,
                        identity: optional_string(arguments, "identity"),
                        body: optional_string(arguments, "body"),
                        case_id: optional_string(arguments, "case_id"),
                    })
                    .await?;
                Ok(send_value(result))
            }
            "mail.search_mail" => {
                service
                    .search_mail(SearchRequest {
                        query: optional_string(arguments, "query").unwrap_or_default(),
                        identity: optional_string(arguments, "identity"),
                        max_results: arguments
                            .get("max_results")
                            .and_then(Value::as_u64)
                            .map(|value| value as u32),
                    })
                    .await
            }
            "mail.get_thread" => {
                service
                    .get_thread(GetThreadRequest {
                        thread_id: required_string(arguments, "thread_id")?,
                        identity: optional_string(arguments, "identity"),
                    })
                    .await
            }
            _ => Err(AliasterError::new(
                ErrorCode::IdentityError,
                format!("unknown tool: {canonical}"),
            )),
        }
    }

    fn agent_can_read(&self) -> bool {
        let Ok(document) = read_document(&self.workspace) else {
            return false;
        };
        document.policy.grants_for(&self.agent).contains("READ")
    }

    fn filter(&self) -> TransportAddressFilter {
        let aliases = read_document(&self.workspace)
            .map(|document| {
                document
                    .identities
                    .iter()
                    .map(|identity| identity.public_alias.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let domains = self.store.transport_domains().unwrap_or_default();
        let digests = self.store.transport_digests().unwrap_or_default();
        let mut filter = TransportAddressFilter::new(domains, digests, aliases);
        if let Ok(extra) = std::env::var("ALIASTER_TRANSPORT_DOMAINS") {
            filter = filter.with_transport_domains(Some(&extra));
        }
        filter
    }
}

fn read_document(
    workspace: &EngineWorkspace,
) -> Result<aliaster_core::IdentitiesDocument, AliasterError> {
    let text = std::fs::read_to_string(workspace.identities_path()).map_err(|_| {
        AliasterError::config(
            "identities.yaml is missing. identities.example.yaml is a template only and is never loaded automatically.",
        )
    })?;
    parse_identities_yaml(&text)
}

fn is_read_tool(name: &str) -> bool {
    matches!(name, "mail.search_mail" | "mail.get_thread")
}

fn required_string(arguments: &Map<String, Value>, key: &str) -> Result<String, AliasterError> {
    arguments
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            AliasterError::new(ErrorCode::InvalidArguments, format!("{key} is required"))
        })
}

fn optional_string(arguments: &Map<String, Value>, key: &str) -> Option<String> {
    arguments
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn send_value(result: AgentSendResult) -> Value {
    result.to_value()
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message},
    })
}
