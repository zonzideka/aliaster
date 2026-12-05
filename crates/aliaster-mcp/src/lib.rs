//! MCP JSON-RPC 2.0 server for the frozen four mail tools.
//!
//! `stdio` is newline-delimited. Streamable HTTP is a stateless `POST /mcp`
//! profile. `prepare-send` and `contact` are not tools. Tool results pass
//! `assert_agent_payload` before they are serialized.

#![forbid(unsafe_code)]

mod contract;
mod fake;
mod http;
mod payload;
mod runtime;
mod stdio;

pub use contract::{
    canonical_tool_name, forbidden_agent_args, list_mail_tools, tool_schemas,
    validate_tool_arguments, ToolNameStyle, DEFAULT_PROTOCOL, PROTOCOL_VERSIONS, SERVER_NAME,
};
pub use fake::{
    FileAliasProvider, FileMailbox, MailboxHandle, MemoryAliasProvider, RecordingTransport,
};
pub use http::{router, serve, HttpConfig};
pub use payload::ToolCallResult;
pub use runtime::{FacadeReloader, McpRuntime, ReloadOutcome, RuntimeParts};
pub use stdio::{collect_stdio, run_stdio};
