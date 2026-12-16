mod mcp;
mod runner;

use std::process::ExitCode;

use siphon_core::ipc::{IpcRequest, IpcResponse, default_endpoint, send_request};

use crate::runner::{RunSpec, execute, format_ipc_err};

const USAGE: &str = "\
Siphon — Zero-exposure local credential pipe for humans and AI agents

USAGE:
  siphon list [--json]
  siphon run [-e KEY=VAL]... [--cwd DIR] -- <command> [args...]
  siphon mcp
  siphon status
  siphon lock
  siphon --version

Run `siphon <subcommand> --help` for subcommand options and examples.
";

const RUN_USAGE: &str = "\
Execute a local command inside Siphon's zero-exposure credential pipe.
Secrets are resolved, injected, and redacted strictly inside the Siphon daemon.

USAGE:
  siphon run [OPTIONS] -- <command> [args...]

OPTIONS:
  -e, --env KEY=VAL   Inject environment variable (repeatable; prefer over CLI args to avoid `ps` exposure)
      --cwd DIR       Run command in the specified working directory
  -h, --help          Show this help message (must appear before `--`)

PLACEHOLDERS:
  {{handle}}          Default credential value (API key, password, token, or live TOTP)
  {{handle.field}}    Specific field: username, password, totp, url, host, port, or custom key

EXAMPLES:
  siphon run -e OPENAI_API_KEY={{openai_key}} -- curl -H \"Authorization: Bearer $OPENAI_API_KEY\" https://api.openai.com/v1/models
  siphon run -e DB_USER={{prod_db.username}} -e DB_PASS={{prod_db.password}} --cwd ./scripts -- psql -h db.internal
";

const LIST_USAGE: &str = "\
List metadata of AI-visible credentials (handles, categories, fields, policy, allowed domains).
Never outputs plaintext secrets.

USAGE:
  siphon list [--json]
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    };

    let endpoint = default_endpoint();
    match cmd {
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        "-V" | "--version" => {
            println!("siphon {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "list" => cmd_list(&endpoint, &args[1..]),
        "run" => cmd_run(&endpoint, &args[1..]),
        "mcp" => {
            if args.iter().skip(1).any(|a| a == "-h" || a == "--help") {
                println!("Start Siphon MCP server over stdio (JSON-RPC 2.0).\n\nUSAGE:\n  siphon mcp");
                return ExitCode::SUCCESS;
            }
            match mcp::serve_stdio(&endpoint) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("siphon mcp error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "status" => {
            if args.iter().skip(1).any(|a| a == "-h" || a == "--help") {
                println!("Show Siphon daemon, vault lock state, and AI-visible credential count.\n\nUSAGE:\n  siphon status");
                return ExitCode::SUCCESS;
            }
            cmd_status(&endpoint)
        }
        "lock" => {
            if args.iter().skip(1).any(|a| a == "-h" || a == "--help") {
                println!("Immediately lock the Siphon vault and zeroize in-memory keys.\n\nUSAGE:\n  siphon lock");
                return ExitCode::SUCCESS;
            }
            cmd_lock(&endpoint)
        }
        other => {
            eprintln!("unknown subcommand: {other}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn cmd_list(endpoint: &std::path::Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{LIST_USAGE}");
        return ExitCode::SUCCESS;
    }
    let as_json = args.iter().any(|a| a == "--json");
    match send_request(endpoint, &IpcRequest::ListCredentials) {
        Ok(IpcResponse::Credentials { items }) => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into()));
            } else if items.is_empty() {
                println!("No AI-visible credentials configured. Run `siphon status` to inspect vault state.");
            } else {
                println!("{:<22} {:<10} {:<9} {:<9} {}", "HANDLE", "CATEGORY", "POLICY", "STATUS", "DESCRIPTION");
                for it in items {
                    let status = if it.expired { "expired" } else { "active" };
                    let desc = it.ai_description.as_deref().unwrap_or(&it.title);
                    println!(
                        "{:<22} {:<10} {:<9} {:<9} {}",
                        it.placeholder,
                        it.category.as_str(),
                        it.ai_policy.as_str(),
                        status,
                        desc
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Ok(IpcResponse::Error { code, message }) => {
            eprintln!("error [{code}]: {message}");
            ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("unexpected daemon response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("error: {}", format_ipc_err(e));
            ExitCode::FAILURE
        }
    }
}

fn cmd_run(endpoint: &std::path::Path, args: &[String]) -> ExitCode {
    let mut env = Vec::new();
    let mut cwd = None;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                i += 1;
                break;
            }
            "-h" | "--help" => {
                print!("{RUN_USAGE}");
                return ExitCode::SUCCESS;
            }
            "-e" | "--env" => {
                let Some(pair) = args.get(i + 1) else {
                    eprintln!("missing argument for -e/--env (expected KEY=VALUE)");
                    return ExitCode::from(2);
                };
                let Some((k, v)) = pair.split_once('=') else {
                    eprintln!("invalid -e/--env format '{pair}' (expected KEY=VALUE)");
                    return ExitCode::from(2);
                };
                env.push((k.to_string(), v.to_string()));
                i += 2;
            }
            "--cwd" => {
                let Some(dir) = args.get(i + 1) else {
                    eprintln!("missing argument for --cwd");
                    return ExitCode::from(2);
                };
                cwd = Some(dir.clone());
                i += 2;
            }
            flag if flag.starts_with('-') => {
                eprintln!("unknown option: {flag} (place command flags after `--`, or run `siphon run --help`)");
                return ExitCode::from(2);
            }
            _ => break,
        }
    }

    let Some(program) = args.get(i) else {
        eprint!("missing command to run.\n\n{RUN_USAGE}");
        return ExitCode::from(2);
    };

    let spec = RunSpec {
        source: "cli".into(),
        program: program.clone(),
        args: args[i + 1..].to_vec(),
        env,
        cwd,
    };

    match execute(endpoint, &spec, true) {
        Ok(out) => ExitCode::from((out.exit_code & 0xff) as u8),
        Err(msg) => {
            eprintln!("siphon run error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_status(endpoint: &std::path::Path) -> ExitCode {
    match send_request(endpoint, &IpcRequest::Status) {
        Ok(IpcResponse::Status {
            locked,
            item_count,
            ai_visible_count,
            idle_lock_seconds,
        }) => {
            println!(
                "daemon: running | vault: {} | items: {} (ai_visible: {}) | idle_lock: {}",
                if locked { "locked" } else { "unlocked" },
                item_count,
                ai_visible_count,
                if idle_lock_seconds == 0 {
                    "disabled".into()
                } else {
                    format!("{idle_lock_seconds}s")
                }
            );
            ExitCode::SUCCESS
        }
        Ok(IpcResponse::Error { code, message }) => {
            eprintln!("error [{code}]: {message}");
            ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("daemon: not running ({e})");
            ExitCode::FAILURE
        }
    }
}

fn cmd_lock(endpoint: &std::path::Path) -> ExitCode {
    match send_request(endpoint, &IpcRequest::Lock) {
        Ok(IpcResponse::Ok) => {
            println!("Vault locked.");
            ExitCode::SUCCESS
        }
        Ok(IpcResponse::Error { code, message }) => {
            eprintln!("error [{code}]: {message}");
            ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("error: {}", format_ipc_err(e));
            ExitCode::FAILURE
        }
    }
}
