<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/brand/siphon-lockup-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="design/brand/siphon-lockup-light.svg" />
  <img alt="Siphon" src="design/brand/siphon-lockup-light.svg" height="44" />
</picture>

### Local Encrypted Credential Vault & Zero-Exposure Pipe for AI Agents

Keep API keys, passwords, short-lived tokens, and 2FA codes encrypted on your machine—and let **Claude Code**, **Cursor**, **Antigravity**, and **Codex** use them **without ever seeing plaintext**.

**English** · [简体中文](README.zh-CN.md)

[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows-1c1c1e?style=flat-square)](#installation)
[![Rust](https://img.shields.io/badge/built%20with-Rust%20%2B%20Tauri%20v2-1c1c1e?style=flat-square)](#architecture)
[![CLI Size](https://img.shields.io/badge/CLI%20binary-~410%20KB-1c1c1e?style=flat-square)](#footprint)
[![License](https://img.shields.io/badge/license-MIT-1c1c1e?style=flat-square)](#license)

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/main-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/main-light.png" />
  <img alt="Siphon Desktop Vault" src="docs/screenshots/main-light.png" width="880" />
</picture>

</div>

---

## Why Siphon?

Working with AI coding agents creates an awkward daily trade-off:
- You want your agent to call APIs, run test scripts, query databases, or fetch CI artifacts—which requires real credentials.
- Pasting raw API keys, cookies, or passwords into chat exposes them to prompts, tool logs, and model context—and even if you pass them via env vars, a single `curl -v` or error stack trace can echo the secret right back into the agent's context.

**Siphon solves both directions in one local tool:**
1. **Personal daily vault**: A quiet macOS menu bar / Windows system tray app (`Cmd+Shift+K` / `Ctrl+Shift+K` to summon in `<16ms`) for managing API keys, logins, temporary tokens with TTL countdowns, offline RFC 6238 TOTP codes, server credentials, and `.env` key-value sets.
2. **Zero-exposure credential pipe**: AI agents only see non-sensitive metadata and reference handles (such as `{{openai_7k4p2m}}` or `{{aws_r4t9y2.totp}}`). When a command executes, Siphon resolves and injects secrets strictly inside the local daemon, runs the subprocess directly (no shell interpolation), and **stream-scans `stdout`/`stderr` in real time** to replace any echoed plaintext or encoded variant with `[REDACTED:<handle>]`.

---

## How It Works

```mermaid
flowchart LR
    Agent["AI Agent<br/>(Claude Code / Cursor / Codex)"]
    CLI["siphon CLI / MCP<br/>(zero plaintext)"]
    Daemon["Siphon Local Daemon<br/>(Rust · AES-256-GCM Vault)"]
    Sub["Target Subprocess<br/>(env / argv injected)"]

    Agent -- "1. list_credentials / {{handle}}" --> CLI
    CLI -- "2. Local IPC (0600 Socket / Owner Pipe)<br/>handles only, no secrets" --> Daemon
    Daemon -- "3. Policy + TOFU Domain Check<br/>Decrypt in RAM & spawn" --> Sub
    Sub -- "4. stdout / stderr stream" --> Daemon
    Daemon -- "5. Sliding-Window Multi-Variant Redaction<br/>[REDACTED:handle]" --> CLI
    CLI -- "6. Safe redacted output" --> Agent
```

---

## Key Features

### 1. Zero-Exposure AI Pipe (MCP + CLI)
- **Dual entry points sharing one core**: Works natively as a stdio **MCP Server** (`siphon mcp`) and as a standalone **CLI wrapper** (`siphon list`, `siphon run`, `siphon status`).
- **One-click onboarding prompt**: Built-in **Connect AI Assistant** view copies a complete prompt (including MCP config, CLI commands, and your allowed reference list—never plaintext) ready to paste into Claude Code, Cursor, Antigravity, or Codex.
- **Bidirectional streaming redaction**: Powered by an `Aho-Corasick` sliding-window redactor that catches secrets even when split across arbitrary chunk boundaries, covering:
  - Raw plaintext
  - Base64 (standard, unpadded, URL-safe, and trailing-newline `echo "$KEY" | base64`)
  - Hex (lowercase & uppercase), URL-encoded, JSON-escaped, and HTTP Basic Auth (`base64(user:pass)`)
- **AI discovery with human guidance**: Attach an optional **Description for AI** (`ai_description`) to any credential to specify environment boundaries or usage rules (strictly separated from private notes, which are never exposed to AI).

### 2. TOFU Domain Learning & Granular Policies
- **Three clear access modes per item**: `Off` (invisible to AI), `Ask every time`, or `Auto-allow`.
- **Trust On First Use (TOFU)**: You don't have to pre-configure domain whitelists. The first time an `Auto-allow` credential contacts a new domain, Siphon asks once with a lightweight floating popup; click **Trust domain** and Siphon persists it into the authenticated whitelist so the same domain runs silently from then on—while requests to any unexpected host are blocked.
- **Non-focus-stealing confirmation**: The approval popup opens with `focused(false)` and never binds `Enter` to approve (`Esc` denies immediately; approval requires an explicit click).

<div align="center">
  <table>
    <tr>
      <td align="center" width="54%">
        <img src="docs/screenshots/create-item.png" alt="Smart Paste & Two-Step Create Dialog" />
        <br />
        <sub><b>Smart Paste &amp; Tailored Creation</b> — auto-detects <code>sk-</code>, <code>github_pat_</code>, <code>otpauth://</code>, QR screenshots, and <code>.env</code></sub>
      </td>
      <td align="center" width="46%">
        <img src="docs/screenshots/approval-popup.png" alt="TOFU Domain Confirmation Popup" />
        <br />
        <sub><b>TOFU First-Time Domain Confirmation</b> — trust once, silent forever; blocks unexpected domains</sub>
      </td>
    </tr>
  </table>
</div>

### 3. Daily Personal Credential Manager
- **Quiet menu bar / tray app**: Runs in macOS Accessory mode (no Dock icon) and Windows System Tray (`skip_taskbar`). Warm-hides for `<16ms` instant summon via `Cmd+Shift+K` / `Ctrl+Shift+K`, and automatically destroys the idle WebView after 5 minutes to drop background memory back to pure Rust.
- **Built-in RFC 6238 TOTP (2FA)**: Supports drag-and-drop or `⌘V` pasted QR screenshots (offline decoding), `otpauth://` URIs, manual Base32 keys, live 30s/60s countdown ring, SHA-1/256/512, 6/8 digits, and dynamic `{{handle.totp}}` injection for AI.
- **Short-lived Token TTL**: Expiry countdown, near-expiry banner, and one-click paste-to-renew.
- **`.env` friendly**: Batch import `.env` files (smartly marking secret keys), one-click copy as `.env`, and one-click copy of `title + username + password` for login accounts.
- **Native biometrics & seamless updates**: macOS Touch ID (`LocalAuthentication`) and Windows Hello (`UserConsentVerifier`), plus signed in-app updates (with silent zero-wizard NSIS updates on Windows).

---

## Security Architecture

| Layer | Design |
|---|---|
| **At-rest encryption** | SQLite (`0600` on `vault.db`, `-wal`, `-shm` inside `0700` dir) with **Argon2id** (32 MiB, t=3, p=1) + **AES-256-GCM** envelope encryption. |
| **Policy tamper protection** | `category`, `lifecycle`, `expires_at`, `ai_visible`, and `ai_policy` are stored inside encrypted metadata and bound into the AES-GCM AAD of both metadata and secret blobs—direct SQLite `UPDATE` tampering immediately fails decryption. |
| **Zero-plaintext IPC** | Local Unix Socket (`0600` + `getpeereid` / `LOCAL_PEERPID` peer process auditing) on macOS/Linux; Owner-only DACL (`D:P(A;;GA;;;OW)`) Named Pipe on Windows. No RPC ever returns plaintext secrets. |
| **Execution hardening** | Direct `Command::new` spawn (no shell), `curl` auto-prepends `-q` (ignores `~/.curlrc`), strips `DYLD_*`/`LD_*`/`PYTHONSTARTUP`/`NODE_OPTIONS`/`CURL_HOME` and blocks explicit `-e PATH` overrides, executes canonical resolved binary paths, and protects against backslash URL authority spoofing. |
| **UI privilege boundary** | Strict production CSP (`default-src 'none'; connect-src 'none'`), isolated capabilities between `main` and `approval` windows, masked-by-default detail view (copies execute inside Rust without touching JS), and full UI reveal/copy/edit audit logging. |
| **Clipboard hygiene** | Secret copies set macOS `org.nspasteboard.ConcealedType` / `TransientType` and Windows `ExcludeClipboardContentFromMonitorProcessing` (`Win+V` & Cloud Clipboard exclusion), with optional hash-verified auto-clear. |

---

## Quick Start with AI Agents

### 1. Connect via MCP (Recommended)

Add Siphon to **Claude Code** (`~/.claude.json`), **Cursor** (`.cursor/mcp.json`), or **Antigravity**:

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

Or **Codex CLI** (`~/.codex/config.toml`):

```toml
[mcp_servers.siphon]
command = "siphon"
args = ["mcp"]
```

### 2. Use via CLI

```bash
# Check daemon & vault status
siphon status

# List AI-visible credential metadata (zero plaintext)
siphon list --json

# Inject via environment variables (recommended over CLI args) and stream-redact output
siphon run -e OPENAI_API_KEY={{openai_7k4p2m}} -- \
  curl -s https://api.openai.com/v1/models \
  -H "Authorization: Bearer $OPENAI_API_KEY"

# Inject multiple fields (e.g. username, password, or live TOTP code)
siphon run -e DB_USER={{prod_db.username}} -e DB_PASS={{prod_db.password}} -- \
  psql -h db.internal -c "SELECT 1"
```

---

## Footprint

Designed for minimal disk and background memory usage (`opt-level = "z"`, `lto = "fat"`, `strip = "symbols"`):

- **Standalone `siphon` CLI + MCP binary**: `~410 KB` (release)
- **Desktop app installer**: `~5–10 MB`
- **Idle background memory** (after WebView auto-reclaim): `~10–25 MB`

---

## Installation & Build from Source

### Prerequisites
- Rust `1.88+` (`cargo`)
- [Bun](https://bun.sh/) `1.2+` (or Node.js `20+`)
- macOS 13+ or Windows 10/11

### Development

```bash
git clone https://github.com/SheldonParsons/Siphon.git
cd Siphon
bun install

# Run full workspace unit, security regression & E2E tests
cargo test --workspace

# Launch desktop app in dev mode
bun run tauri dev
```

### Production Build

```bash
# Build standalone CLI (target/release/siphon)
cargo build --release -p siphon-cli

# Build desktop installer (.dmg on macOS, NSIS .exe on Windows)
bun run tauri build
```

---

## Project Structure

```text
Siphon/
├── crates/
│   ├── siphon-core/        # AEAD SQLite vault, Argon2id, RFC 6238 TOTP, TOFU policy, streaming redactor, local IPC
│   └── siphon-cli/         # Single-binary `siphon` CLI & stdio MCP Server
├── src-tauri/              # Tauri v2 tray daemon, window manager, Touch ID / Windows Hello, clipboard guard, updater
├── src/                    # React + TypeScript + Tailwind v4 ("Calm Glass" UI)
└── docs/                   # Architecture explainer & screenshots
```

---

## License

[MIT](LICENSE)
