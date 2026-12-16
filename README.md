<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/brand/siphon-lockup-dark.svg">
  <img alt="Siphon" src="design/brand/siphon-lockup-light.svg" height="40">
</picture>

<h3>Your AI agent gets a handle. Never the key.</h3>

Siphon is a local, encrypted vault for API keys, passwords, tokens and 2FA codes.<br>
Claude Code, Cursor, Codex and Antigravity can use them through it without ever seeing the plaintext.

**English** · [简体中文](README.zh-CN.md)

[![macOS · Windows](https://img.shields.io/badge/macOS%20·%20Windows-1c1c1e?style=flat-square)](#quick-start)
[![Rust + Tauri v2](https://img.shields.io/badge/Rust%20+%20Tauri%20v2-1c1c1e?style=flat-square)](#build-from-source)
[![MCP server](https://img.shields.io/badge/MCP%20server-1c1c1e?style=flat-square)](#3-connect-your-agent)
[![MIT license](https://img.shields.io/badge/MIT%20license-1c1c1e?style=flat-square)](LICENSE)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/terminal-en-dark.svg">
  <img alt="Without Siphon, curl -v prints the API key back into the agent's context. With Siphon, the agent passes {{openai_7k4p2m}} and the echoed header shows [REDACTED:openai_7k4p2m]." src="docs/readme/terminal-en-light.svg" width="880">
</picture>

</div>

## How it works

1. **Store** a credential in the desktop app. It gets a handle such as `{{openai_7k4p2m}}`.
2. **Reference** the handle wherever the agent would have pasted the key: in a command, a script argument, or an env var.
3. **Run** the command through `siphon run` or the MCP tool. The Siphon daemon checks the item's policy, decrypts it in memory, starts the process directly (no shell), and scans its `stdout` and `stderr` as they stream. Any copy of the secret is replaced with `[REDACTED:<handle>]` before it reaches the agent. This covers raw text, Base64, hex, URL-encoded, JSON-escaped and HTTP Basic forms, even when a match is split across chunks.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/flow-en-dark.svg">
    <img alt="The AI agent sends handles over local IPC to the Siphon daemon, which checks policy, decrypts in memory, spawns the command without a shell and redacts its output before returning it." src="docs/readme/flow-en-light.svg" width="880">
  </picture>
</p>

## Quick start

### 1. Install the desktop app

Download the latest build from [Releases](https://github.com/SheldonParsons/Siphon/releases/latest):

| Platform | File |
|---|---|
| macOS, Apple silicon | `Siphon_<version>_aarch64.dmg` |
| macOS, Intel | `Siphon_<version>_x64.dmg` |
| Windows 10/11 | `Siphon_<version>_x64-setup.exe` |

Or [build from source](#build-from-source).

Create a master password, then add your first item. Paste a key, an `otpauth://` link or a QR screenshot, and Siphon detects the type for you. The app lives in the menu bar (macOS) or system tray (Windows). Press `⌘⇧K` / `Ctrl+Shift+K` to toggle the window.

### 2. Put the CLI on your `PATH`

The desktop app bundles `siphon` and includes a one-click **Install CLI to PATH** button on the **Connect AI Assistant** page (links to `/usr/local/bin/siphon` or `~/.local/bin/siphon` on macOS, or installs to `%LOCALAPPDATA%\Siphon\bin\siphon.exe` on Windows). Or download the standalone CLI from the same release page (`siphon-aarch64-apple-darwin.tar.gz`, `siphon-x86_64-apple-darwin.tar.gz`, `siphon-x86_64-pc-windows-msvc.zip`):

```bash
tar -xzf siphon-aarch64-apple-darwin.tar.gz
sudo mv siphon /usr/local/bin/        # any directory on PATH works
siphon status
# daemon: running | vault: unlocked | items: 6 (ai_visible: 4) | idle_lock: disabled
```

The CLI never decrypts anything by itself. It forwards requests to the running desktop app over a local socket (macOS) or named pipe (Windows), so the app must be running and unlocked.

### 3. Connect your agent

The **Connect AI Assistant** page in the app copies a ready-made prompt for your agent. It contains the MCP config, CLI usage and your list of available handles, and never any plaintext. To configure it by hand:

<table>
<tr><td><b>Claude Code</b> · <b>Cursor</b> · <b>Antigravity</b></td><td><b>Codex CLI</b></td></tr>
<tr><td>

```json
{
  "mcpServers": {
    "siphon": {
      "command": "siphon",
      "args": ["mcp"]
    }
  }
}
```

</td><td>

```toml
# ~/.codex/config.toml
[mcp_servers.siphon]
command = "siphon"
args = ["mcp"]
```

</td></tr>
</table>

Where the JSON goes: `~/.claude.json` for Claude Code, `.cursor/mcp.json` for Cursor, and the MCP settings for Antigravity. If `siphon` is not on the agent's `PATH`, use the absolute path to the binary.

The MCP server exposes two tools:

| Tool | What the agent gets |
|---|---|
| `list_credentials` | Handles, categories, available fields, expiry, allowed domains and your notes for AI. No secrets. |
| `run_with_credentials` | Runs `command` + `args` (+ optional `env`, `cwd`) with `{{handle}}` placeholders resolved, and returns redacted output. |

### 4. Try it

```bash
siphon list
# HANDLE                 CATEGORY   POLICY    STATUS    DESCRIPTION
# {{openai_7k4p2m}}      api_key    silent    active    OpenAI · Production

siphon run -- curl -s https://api.openai.com/v1/models \
  -H "Authorization: Bearer {{openai_7k4p2m}}"
```

## The app

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/main-dark.svg">
    <img alt="Siphon main window: item list, credential fields and the AI access panel" src="docs/readme/main-light.svg" width="880">
  </picture>
</p>

<table>
<tr>
<td width="56%" valign="top"><img alt="New item dialog with smart paste and six item types" src="docs/readme/create-item.svg"></td>
<td width="44%" valign="top"><img alt="Approval popup for a first visit to a new domain" src="docs/readme/approval-popup.svg"></td>
</tr>
<tr>
<td><sub><b>Smart paste.</b> Detects <code>sk-</code>, <code>github_pat_</code>, <code>otpauth://</code>, QR screenshots and <code>.env</code> files, then shows only the fields that type needs.</sub></td>
<td><sub><b>First-visit approval.</b> The popup never takes focus, and <code>Esc</code> denies. Approving always takes a click.</sub></td>
</tr>
</table>

<sub>The interface is currently in Simplified Chinese.</sub>

**Everyday vault features**

- **Six item types:** API keys, logins, short-lived tokens, 2FA codes, servers and devices, and free-form key/value sets.
- **Offline TOTP (RFC 6238):** SHA-1/256/512, 6 or 8 digits, 30 s or 60 s periods. Import from a QR screenshot, an `otpauth://` link or a Base32 key. Agents can inject the current code with `{{handle.totp}}`.
- **Token lifetimes:** countdown, a warning when expiry is close, and paste-to-renew. Expired tokens are refused for AI use.
- **`.env` round-trip:** import a `.env` file, or copy a key/value item back out as `.env`.
- **Unlock, backup, updates:** Touch ID (macOS) or Windows Hello unlock, password-sealed encrypted backup export/import, and signed in-app updates.
- **Notes for AI:** an optional per-item note, such as "staging only" or "read-only scope", that agents can see. Your private notes are never exposed.

## Access control

Every item has one of three AI access modes:

| Mode | What happens when an agent references the item |
|---|---|
| **Off** | The handle behaves as if it does not exist. Agents cannot list it or use it. |
| **Ask every time** | A small popup asks you first. You can allow once, allow for 10 minutes, or always allow. If you do nothing for 60 seconds, the request is denied. |
| **Auto-allow** | Runs without asking. The first time the command targets a domain the item hasn't used before, Siphon asks once (trust on first use). Trusted domains are saved to the item, and requests to any other host are blocked from then on. |

Some requests always need a confirmation, with no 10-minute grace: a proxy set through the command or a remote `HTTP(S)_PROXY`, or an item that has allowed domains when no domain can be found in the command. URLs that hide the real host behind a backslash (`https://evil.com\@api.openai.com`) are rejected outright.

## Security model

| Layer | Implementation |
|---|---|
| **At rest** | SQLite vault with Argon2id key derivation (32 MiB, t=3, p=1) and AES-256-GCM envelope encryption. `vault.db`, `-wal` and `-shm` are `0600` inside a `0700` directory. |
| **Tamper evidence** | Each item's policy (`category`, `lifecycle`, `expires_at`, `ai_visible`, `ai_policy`) is bound into the AES-GCM associated data of its encrypted blobs. Editing those columns directly in SQLite makes the item fail to decrypt. |
| **IPC** | Unix socket at `0600` with peer UID verification (macOS / Linux), or a named pipe with an owner-only DACL (Windows). No IPC call ever returns plaintext. |
| **Execution** | No shell. The resolved binary path is canonicalized before it runs. Loader and runtime hijack variables (`DYLD_*`, `LD_*`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `CURL_HOME`, …) are stripped, and `-e PATH=…` cannot redirect binary lookup. `curl` always gets `-q`, so `~/.curlrc` is ignored. |
| **Desktop UI** | Strict CSP (`default-src 'none'; connect-src 'none'`). Secrets are masked by default, copies happen in Rust without passing through the WebView, and every reveal, copy or edit is written to the audit log. |
| **Clipboard** | Secret copies are marked concealed and transient on macOS and excluded from clipboard history and Cloud Clipboard on Windows. Auto-clear is optional and only clears if the clipboard still holds the same value. |

<details>
<summary><b>Limits worth knowing</b></summary>

<br>

- Redaction covers the process's `stdout` and `stderr`. A program that writes the secret to a file, or sends it over the network to an allowed host, is outside what output scanning can see.
- Interpreters and shells (`python`, `node`, `sh`, `env`, `base64`, …) can transform a secret in ways no scanner can predict. Turn on the high-risk command guard in Settings (off by default) to always require confirmation for them, for `curl` / `wget` flags like `-o`, `--proxy` or `--resolve`, and for binaries outside system directories.
- Placeholders in arguments are visible in the process list (`ps`) while the command runs. Prefer `-e VAR={{handle}}` for tools that read credentials from the environment, such as `PGPASSWORD` or SDK keys. Because there is no shell, `$VAR` inside arguments is not expanded.
- Siphon keeps secrets out of the agent's context. It does not defend against malware already running as your user.

</details>

## CLI reference

```text
siphon list [--json]                                  AI-visible items (metadata only)
siphon run [-e KEY=VAL]... [--cwd DIR] -- <cmd> ...   run with placeholders resolved, output redacted
siphon mcp                                            MCP server over stdio
siphon status                                         daemon / vault state
siphon lock                                           lock the vault and wipe keys from memory
```

Placeholders are `{{handle}}` for the item's main value, or `{{handle.field}}` where `field` is `username`, `password`, `totp`, `url`, `host`, `port` or a custom key.

```bash
# Credentials read from the environment stay out of `ps`
siphon run -e PGUSER={{prod_db.username}} -e PGPASSWORD={{prod_db.password}} -- \
  psql -h db.internal -c "select 1"
```

## Build from source

You need Rust 1.88+, [Bun](https://bun.sh) (or Node.js 20+), and macOS or Windows 10/11.

```bash
git clone https://github.com/SheldonParsons/Siphon.git && cd Siphon
bun install
cargo test --workspace                 # unit, security regression and CLI/MCP end-to-end tests
bun run tauri dev                      # desktop app in development mode
cargo build --release -p siphon-cli    # target/release/siphon
bun run tauri build                    # .dmg (macOS) or NSIS installer (Windows)
```

Release builds use `opt-level = "z"`, fat LTO and stripped symbols. The `siphon` CLI binary is about 410 KB (arm64 release build).

<details>
<summary><b>Project layout</b></summary>

```text
crates/siphon-core   vault (SQLite + AES-GCM), Argon2id, TOTP, policy & domain checks, streaming redactor, IPC
crates/siphon-cli    the `siphon` binary: CLI and stdio MCP server
src-tauri            tray daemon, windows, approval popup, Touch ID / Windows Hello, clipboard guard, updater
src                  React + Tailwind v4 interface
docs                 architecture notes, screenshots and README illustrations
```

</details>

## License

[MIT](LICENSE)
