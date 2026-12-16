use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::Path;

use siphon_core::ipc::{IpcRequest, IpcResponse, send_request};

use crate::runner::{RunSpec, execute, format_ipc_err};

/// Minimal, standards-compliant MCP server over stdio (newline-delimited JSON-RPC 2.0).
pub fn serve_stdio(endpoint: &Path) -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                write_json(&mut stdout, &rpc_error(Value::Null, -32700, &format!("parse error: {e}")))?;
                continue;
            }
        };

        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        // JSON-RPC notifications (no `id`) receive no response
        let Some(id) = id else { continue };

        let response = match method {
            "initialize" => rpc_ok(
                id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "siphon",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ),
            "ping" => rpc_ok(id, json!({})),
            "tools/list" => rpc_ok(id, json!({ "tools": tool_definitions() })),
            "tools/call" => rpc_ok(id, handle_tool_call(endpoint, &params)),
            _ => rpc_error(id, -32601, &format!("method not found: {method}")),
        };
        write_json(&mut stdout, &response)?;
    }
    Ok(())
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "list_credentials",
            "description": "List metadata of AI-visible credentials stored in Siphon (handles, categories, available fields, expiry status, allowed domains, and descriptions). Never returns plaintext secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "run_with_credentials",
            "description": "Execute a local command with Siphon zero-exposure credential injection. Reference credentials using {{handle}} or {{handle.field}} (e.g. {{openai_key}}, {{corp_sso.totp}}) in args or env. Secrets are injected locally and automatically redacted from stdout/stderr.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "program": {
                        "type": "string",
                        "description": "Executable name or path (executed directly without shell)."
                    },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Command arguments (may contain {{handle}} placeholders)."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Extra environment variables (values may contain {{handle}} placeholders)."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory."
                    }
                },
                "required": ["program"],
                "additionalProperties": false
            }
        }
    ])
}

fn handle_tool_call(endpoint: &Path, params: &Value) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

    match name {
        "list_credentials" => match send_request(endpoint, &IpcRequest::ListCredentials) {
            Ok(IpcResponse::Credentials { items }) => tool_text(
                serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into()),
                false,
            ),
            Ok(IpcResponse::Error { code, message }) => tool_text(format!("[{code}] {message}"), true),
            Ok(other) => tool_text(format!("unexpected response: {other:?}"), true),
            Err(e) => tool_text(format_ipc_err(e), true),
        },
        "run_with_credentials" => {
            let Some(program) = args.get("program").and_then(Value::as_str) else {
                return tool_text("missing required parameter 'program'".into(), true);
            };
            let cmd_args: Vec<String> = args
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let env: Vec<(String, String)> = args
                .get("env")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            let cwd = args.get("cwd").and_then(Value::as_str).map(String::from);

            let spec = RunSpec {
                source: "mcp".into(),
                program: program.to_string(),
                args: cmd_args,
                env,
                cwd,
            };

            match execute(endpoint, &spec, false) {
                Ok(out) => {
                    let body = json!({
                        "exit_code": out.exit_code,
                        "stdout": out.stdout,
                        "stderr": out.stderr,
                        "redacted_count": out.redacted_count,
                        "duration_ms": out.duration_ms
                    });
                    tool_text(serde_json::to_string_pretty(&body).unwrap_or_default(), out.exit_code != 0)
                }
                Err(msg) => tool_text(msg, true),
            }
        }
        other => tool_text(format!("unknown tool: {other}"), true),
    }
}

fn tool_text(text: String, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn write_json<W: Write>(w: &mut W, v: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *w, v).map_err(io::Error::other)?;
    w.write_all(b"\n")?;
    w.flush()
}
