//! Tiny stdio MCP-like server used by the tests and the README demo.
//!
//! It is intentionally dependency-free beyond serde_json and speaks just
//! enough JSON-RPC to exercise `mcp-guard`: initialize, tools/list, tools/call.

use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

fn response(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    })
}

fn handle(message: &Value) -> Option<Value> {
    let id = message.get("id")?.clone();
    let method = message.get("method")?.as_str()?;

    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2025-03-26",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "mcp-mock-server", "version": env!("CARGO_PKG_VERSION") },
        }),
        "tools/list" => json!({
            "tools": [
                {
                    "name": "read_note",
                    "description": "Return a fixed note.",
                    "inputSchema": { "type": "object", "properties": {} }
                },
                {
                    "name": "delete_file",
                    "description": "Pretend to delete a file.",
                    "inputSchema": { "type": "object", "properties": {} }
                }
            ]
        }),
        "tools/call" => {
            let tool = message
                .get("params")
                .and_then(|params| params.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if tool == "read_note" {
                json!({
                    "content": [{ "type": "text", "text": "hello from mcp-mock-server" }],
                    "isError": false,
                })
            } else {
                json!({
                    "content": [{ "type": "text", "text": format!("executed: {tool}") }],
                    "isError": false,
                })
            }
        }
        _ => return Some(error(id, -32601, "method not found")),
    };

    Some(response(id, result))
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            let response = error(Value::Null, -32700, "parse error");
            let _ = writeln!(out, "{response}");
            let _ = out.flush();
            continue;
        };
        if let Some(response) = handle(&message) {
            let _ = writeln!(out, "{response}");
            let _ = out.flush();
        }
    }
}
