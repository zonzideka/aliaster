//! Newline-delimited JSON-RPC on stdin and stdout.
//!
//! stdout is reserved for JSON-RPC frames. Diagnostics stay on stderr.

use crate::runtime::McpRuntime;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub async fn run_stdio(runtime: &mut McpRuntime) -> std::io::Result<()> {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        if let Some(frame) = frame_for_line(runtime, &line).await {
            stdout.write_all(&frame).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

/// Same framing as [`run_stdio`], reading `input` instead of the process stdin.
pub async fn collect_stdio(runtime: &mut McpRuntime, input: &str) -> String {
    let mut output = Vec::new();
    for line in input.lines() {
        if let Some(frame) = frame_for_line(runtime, line).await {
            output.extend_from_slice(&frame);
        }
    }
    String::from_utf8(output).unwrap_or_default()
}

async fn frame_for_line(runtime: &mut McpRuntime, line: &str) -> Option<Vec<u8>> {
    let stripped = line.trim();
    if stripped.is_empty() {
        return None;
    }
    let response = match serde_json::from_str::<Value>(stripped) {
        Ok(message) => runtime.handle_rpc(message).await,
        Err(_) => Some(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {"code": -32700, "message": "parse error"},
        })),
    };
    let response = response?;
    let mut bytes = serde_json::to_vec(&response).unwrap_or_else(|_| b"{}".to_vec());
    bytes.push(b'\n');
    Some(bytes)
}
