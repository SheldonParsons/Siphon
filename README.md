<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/brand/siphon-lockup-dark.svg">
  <img alt="Siphon" src="design/brand/siphon-lockup-light.svg" height="40">
</picture>

<h3>Your AI agent gets a handle. Never the key.</h3>

Siphon is a local, encrypted vault for API keys, passwords, tokens, offline 2FA codes, and private keys.<br>
Claude Code, Cursor, Codex, and Antigravity can use them through a controlled local pipe without ever seeing the plaintext.

**English** · [简体中文](README.zh-CN.md)

[![macOS · Windows](https://img.shields.io/badge/macOS%20·%20Windows-1c1c1e?style=flat-square)](#quick-start)
[![Rust + Tauri v2](https://img.shields.io/badge/Rust%20+%20Tauri%20v2-1c1c1e?style=flat-square)](#build-from-source)
[![MCP + CLI](https://img.shields.io/badge/MCP%20+%20CLI-1c1c1e?style=flat-square)](#3-connect-your-agent)
[![Offline TOTP](https://img.shields.io/badge/RFC%206238%20TOTP-1c1c1e?style=flat-square)](#offline-totp-rfc-6238)
[![MIT license](https://img.shields.io/badge/MIT%20license-1c1c1e?style=flat-square)](LICENSE)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/terminal-en-dark.svg">
  <img alt="Without Siphon, curl -v prints the API key back into the agent's context. With Siphon, the agent passes {{openai_7k4p2m}} and the echoed header shows [REDACTED:openai_7k4p2m]." src="docs/readme/terminal-en-light.svg" width="880">
</picture>

</div>

---

## Why Siphon

Working with terminal and IDE coding agents creates a recurring dilemma:

- **Pasting secrets into chat or `.env` leaks plaintext** into model context, cloud telemetry, and terminal logs—and verbose flags or stack traces (`curl -v`, SDK debug output) routinely echo keys straight back to the agent.
- **Keeping everything manual breaks flow** whenever an agent needs to call an API, query a staging database, run a deployment script, or authenticate with SSH or 2FA.
- **Unrestricted access invites prompt-injection exfiltration** if an agent mis-types a hostname or follows untrusted instructions inside a repository or web page.

Siphon solves both daily credential management and agent collaboration in one local-only tool: humans manage secrets in a quiet menu-bar / system-tray app, while agents reference opaque handles (`{{openai_7k4p2m}}`, `{{corp_sso.totp}}`, `{{prod_ssh.file}}`) through a bidirectional zero-exposure pipe.

---

## How it works

1. **Store** a credential in the desktop app. Siphon encrypts it locally with AES-256-GCM and assigns an immutable, strictly alphanumeric handle such as `{{openai_7k4p2m}}`.
2. **Reference** the handle anywhere an agent would normally paste a secret: in command arguments, environment variables, or ephemeral key file paths (`{{handle.file}}`).
3. **Run** through `siphon run` or the stdio MCP server (`siphon mcp`). The local daemon verifies access policy and allowed domains, decrypts strictly in RAM (or computes the live RFC 6238 TOTP code, or materializes a `0600` ephemeral key file), spawns the target binary directly **without a shell**, and scans `stdout` and `stderr` in real time. Any copy of the secret—raw, Base64, hex, URL-encoded, JSON-escaped, HTTP Basic, or partial PEM body lines—is replaced with `[REDACTED:<handle>]` before the output returns to the agent.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/flow-en-dark.svg">
    <img alt="The AI agent sends handles over local IPC to the Siphon daemon, which checks policy, decrypts in memory, spawns the command without a shell and redacts its output before returning it." src="docs/readme/flow-en-light.svg" width="880">
  </picture>
</p>

---

## Quick start

### 1. Install the desktop app

Download the latest signed release from [Releases](https://github.com/SheldonParsons/Siphon/releases/latest):

| Platform | File | Notes |
|---|---|---|
| macOS, Apple silicon | `Siphon_<version>_aarch64.dmg` | Signed with Apple Developer ID and notarized |
| macOS, Intel | `Siphon_<version>_x64.dmg` | Signed with Apple Developer ID and notarized |
| Windows 10/11 (x64) | `Siphon_<version>_x64-setup.exe` | Current-user NSIS installer, quiet in-app updates |

Or [build from source](#build-from-source).

Create a master password (8+ characters) and add your first item. Paste a key, `otpauth://` link, PEM private key, `.env` block, or drop a QR screenshot or `.pem`/`.p12` file—Siphon detects the type automatically. The app lives in the macOS menu bar (Accessory mode, hidden from Dock) or Windows system tray. Press `⌘⇧K` / `Ctrl+Shift+K` to toggle the window.

### 2. Put the CLI on your `PATH`

The desktop app bundles `siphon` as a sidecar binary and includes a one-click **Install CLI to PATH** button on the **Connect AI Assistant** page (symlinks to `/usr/local/bin/siphon` or `~/.local/bin/siphon` on macOS, or installs to `%LOCALAPPDATA%\Siphon\bin\siphon.exe` on Windows).

You can also install the standalone CLI archive from the same release page (`siphon-aarch64-apple-darwin.tar.gz`, `siphon-x86_64-apple-darwin.tar.gz`, `siphon-x86_64-pc-windows-msvc.zip`):

```bash
tar -xzf siphon-aarch64-apple-darwin.tar.gz
sudo mv siphon /usr/local/bin/        # any directory on PATH works
siphon status
# daemon: running | vault: unlocked | items: 7 (ai_visible: 6) | idle_lock: disabled
```

The CLI never opens the database or holds decryption keys. It forwards requests to the running desktop daemon over a local `0600` Unix socket (macOS) or owner-only Named Pipe (Windows), so the desktop app must be running and unlocked.

### 3. Connect your agent

Open the **Connect AI Assistant** page in Siphon to copy a ready-made onboarding prompt for your agent. It bundles your MCP config, CLI troubleshooting steps, security rules, and current non-secret handle metadata (never plaintext). To configure MCP manually:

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

Config locations: `~/.claude.json` for Claude Code, `.cursor/mcp.json` for Cursor, and the MCP settings for Antigravity. If `siphon` is not on the agent's `PATH`, use the absolute path shown on the **Connect AI Assistant** page (which automatically resolves the installed binary or bundled sidecar).

The MCP server exposes two tools over stdio:

| Tool | What the agent gets |
|---|---|
| `list_credentials` | Handles, categories, available fields (`totp`, `file`, `base64`, etc.), expiry state, allowed domains, and your notes for AI. Zero plaintext. |
| `run_with_credentials` | Runs `command` + `args` (+ optional `env`, `cwd`) with `{{handle}}` placeholders resolved locally, returning redacted `stdout`, `stderr`, `exit_code`, and `redacted_count`. |

### 4. Try it

```bash
# Discover available handles (metadata only, zero plaintext)
siphon list
# HANDLE                 CATEGORY   POLICY    STATUS    DESCRIPTION
# {{openai_7k4p2m}}      api_key    silent    active    OpenAI · Production
# {{prod_ssh_9k3m2p}}    key_cert   silent    active    Prod Deploy SSH

# Call an API with inline placeholder (echoed headers are automatically redacted)
siphon run -- curl -s https://api.openai.com/v1/models \
  -H "Authorization: Bearer {{openai_7k4p2m}}"

# Pass database credentials via environment variables so they never appear in `ps`
siphon run -e PGUSER={{prod_db.username}} -e PGPASSWORD={{prod_db.password}} -- \
  psql -h db.internal -c "select 1"

# Use a stored SSH private key via an ephemeral 0600 file (wiped & deleted when ssh exits)
siphon run -- ssh -i {{prod_ssh_9k3m2p.file}} deploy@prod.internal "uptime"
```

---

## The app & features

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/main-dark.svg">
    <img alt="Siphon main window: item list, credential fields and the AI access panel" src="docs/readme/main-light.svg" width="880">
  </picture>
</p>

<table>
<tr>
<td width="56%" valign="top"><img alt="New item dialog with smart paste and seven item types" src="docs/readme/create-item.svg"></td>
<td width="44%" valign="top"><img alt="Approval popup for a first visit to a new domain" src="docs/readme/approval-popup.svg"></td>
</tr>
<tr>
<td><sub><b>Smart paste & file drop.</b> Recognizes <code>sk-</code>, <code>github_pat_</code>, <code>otpauth://</code>, PEM private keys, QR screenshots, <code>.env</code> blocks, and binary key files, then opens a tailored form.</sub></td>
<td><sub><b>First-visit approval.</b> The popup never steals focus, <code>Esc</code> denies immediately, and approving always requires an explicit mouse click.</sub></td>
</tr>
</table>

<sub>The desktop interface is currently in Simplified Chinese.</sub>

### Seven structured credential types

| Category | Built for | Smart import & detection | AI placeholders | Everyday conveniences |
|---|---|---|---|---|
| **API Key** | OpenAI, Anthropic, Stripe, Volcengine, AWS | Auto-detects `sk-`, `ak-`, `rk_`, `AKIA` prefixes | `{{h}}`, `{{h.url}}` | Console URL quick-open, masked preview |
| **Login** | Web consoles, admin panels, email accounts | Optional attached 2FA (QR / `otpauth://`) | `{{h.username}}`, `{{h.password}}`, `{{h.totp}}` | One-click copy `Title + Username + Password`, built-in strong password generator |
| **Short-lived Token** | Temporary Bearer tokens, cookies, PATs | Auto-detects `github_pat_`, `ghp_`, `gho_`, `ghu_` | `{{h}}` (auto-refused when expired) | Live countdown bar, near-expiry warning, one-click paste-to-renew |
| **2FA Code (TOTP)** | Standalone authenticator entries | Drag/drop or paste QR screenshot, `otpauth://`, Base32 | `{{h}}`, `{{h.totp}}` | Live 6/8-digit code with countdown ring, offline RFC 6238 |
| **Private Keys & Certs** | SSH (`id_ed25519`), `.pem`, Tauri `.key`, TLS `.crt`, GCP JSON, `.p12`/`.pfx` | Auto-detects `-----BEGIN`, `untrusted comment:`, JSON keys; drop text or binary files (up to 256 KB) | `{{h}}`, `{{h.file}}`, `{{h.base64}}`, `{{h.public_key}}`, `{{h.passphrase}}` | Verbatim newline preservation, SHA-256 fingerprint, plain public key copy, Base64 copy, `0600` file export |
| **Servers & Devices** | SSH hosts, databases, routers, LAN assets | Host, port, username, password/key, MAC address, asset ID | `{{h.host}}`, `{{h.port}}`, `{{h.username}}`, `{{h.password}}`, `{{h.mac_address}}` | Structured infra lookup in global search |
| **Other Secrets (KV)** | Multi-field configs & environment bundles | Paste multi-line `.env` text or import `.env` file | `{{h.<FIELD_KEY>}}` | Per-field secret/plain toggle, one-click copy back as `.env` |

### Offline TOTP (RFC 6238)

- **Pure-Rust offline engine**: supports `SHA-1`, `SHA-256`, and `SHA-512`, `6` or `8` digits, and `30 s` or `60 s` periods—zero network calls.
- **Three effortless import paths**: drag or paste a QR code screenshot (decoded offline via `rqrr`), paste an `otpauth://totp/...` URI, or type a Base32 secret manually.
- **Standalone or attached**: store 2FA codes as their own items or attach them directly inside a Login item.
- **Zero-seed AI injection**: when an agent runs a command with `{{handle.totp}}`, Siphon computes the current code in RAM at execution time and redacts any echo—the underlying TOTP seed never leaves the vault.

### Private keys, certificates & ephemeral `0600` files

- **Text & binary fidelity**: stores multi-line PEM / OpenSSH / Minisign / JSON / Kubeconfig text byte-for-byte (never stripping trailing newlines) alongside binary keystores (`.p12`, `.pfx`, `.jks`, `.keystore`, `.der`) encoded losslessly as Base64 inside the encrypted payload (up to 256 KB per item).
- **Rich non-secret metadata**: automatically detects key format, records byte size, line count, sanitized original filename, and computes a short `SHA256:...` fingerprint so you can identify keys without revealing plaintext.
- **Paired fields**: keeps optional **Public Key / Certificate** visible for one-click copying, optional **Passphrase** encrypted and masked, and optional **Certificate Expiry Date** for renewal tracking.
- **Safe local export (`0600`)**: clicking **Export File** writes directly from Rust to your Downloads folder (zero plaintext passed through WebView JS) with deduplicated filenames and `0600` permissions on macOS/Linux so `ssh -i` works immediately.
- **Ephemeral file injection (`{{handle.file}}`)**: for tools that only accept file paths (`ssh -i`, `curl --key`, `GOOGLE_APPLICATION_CREDENTIALS`), Siphon atomically creates a random `0600` file inside its private `0700` ephemeral directory right before spawning the child process, injects the path, and **overwrites with zeroes and unlinks the file as soon as the process exits** (and cleans up any stale leftovers on daemon startup).

### Daily ergonomics, backup & updates

- **Menu bar / system tray native**: stays out of the macOS Dock and Windows taskbar. Closing the window warm-hides for fast re-open and automatically destroys the WebView after 5 minutes of inactivity to keep background memory low.
- **Biometric unlock**: native macOS Touch ID (`LocalAuthentication`) and Windows Hello (`UserConsentVerifier` anchored to the main window `HWND`), backed by OS Keychain / Credential Manager—with a toggle to disable keychain caching for master-password-only unlocking.
- **Global fuzzy search & keyboard flow**: `⌘⇧K` / `Ctrl+Shift+K` summons and brings the window to front; `⌘K` focuses search across titles, accounts, domains, handles, filenames, hosts, and tags.
- **Encrypted backup & restore**: export the entire vault into a standalone `.siphon-vault` file sealed with a separate Argon2id + AES-256-GCM backup password; import supports merge or overwrite.
- **Signed in-app updates**: checks signed Minisign update manifests over HTTPS and shows a quiet red dot next to Settings when a new version is ready (no modal interruption). Windows updates run in quiet NSIS mode without re-running an installer wizard.
- **Notes for AI vs. private notes**: attach an optional `ai_description` per item (e.g., *"staging only, read-only queries"*) so agents pick the right handle and follow your rules; your private notes are never exposed to AI.

---

## Access control & TOFU

Every item has one of three AI access policies:

| Mode | Behavior when an agent references the item |
|---|---|
| **Off** | Hidden completely. Returns the exact same `NOT_FOUND` error code and message as a nonexistent handle to prevent handle enumeration. |
| **Ask every time** | Pops up a non-focus-stealing confirmation card showing source, handles, target domains, and full scrollable command. You can **Deny**, **Allow once**, **Allow 10 min**, or **Always allow**. Unanswered requests auto-deny after 60 seconds. |
| **Auto-allow** | Executes silently for already-trusted domains. On the **first request to a new domain** (TOFU — Trust on First Use), Siphon prompts once with **Trust this domain & auto-allow**; confirming persists the domain into `allowed_domains` across restarts. Any later request to a different untrusted host is hard-blocked (`DOMAIN_BLOCKED`). |

### Mandatory escalation rules (`allow_grace = false`)

Certain conditions always force interactive confirmation and disable the 10-minute grace and permanent-allow options:

- An explicit proxy flag or remote `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` environment variable (passively inherited loopback proxies like `127.0.0.1` / `localhost` / `::1` are allowed for already-trusted `Auto-allow` domains by default, configurable in Settings).
- An item with a non-empty `allowed_domains` list when no target domain can be extracted from the command.
- When **High-risk command guard** is enabled in Settings (off by default): shells and scripting interpreters (`sh`, `bash`, `zsh`, `python`, `node`, `ruby`, `perl`, `osascript`, `pwsh`, …), byte/env/file dumpers (`env`, `printenv`, `base64`, `xxd`, `cat`, `jq`, `xargs`, …), risky `curl`/`wget` flags (`-o`, `--proxy`, `--config`, `--trace*`, `--resolve`, `--connect-to`, `wget -e`), and executables outside OS-managed non-writable system directories.

### Anti-hijack approval UX

- The approval window is created without stealing OS focus, and `Enter` **never** approves (preventing accidental approval while you are typing in another app). `Esc` immediately denies; approving always requires an explicit click.
- Waiting for approval is **completely lock-free**: the daemon drops the vault mutex before prompting, so opening the main UI, running `siphon status`, or calling `siphon lock` never blocks or deadlocks.

---

## Security model

### Defense-in-depth layers

| Layer | Implementation |
|---|---|
| **Encryption at rest** | SQLite vault (`vault.db`) with Argon2id key derivation (`32 MiB`, `t=3`, `p=1`) and AES-256-GCM envelope encryption (unique random DEK wrapped by master KEK). `vault.db`, `vault.db-wal`, and `vault.db-shm` are enforced `0600` after every write inside a `0700` directory. |
| **Tamper-evident policy columns** | Each item's `category`, `lifecycle`, `expires_at`, `ai_visible`, and `ai_policy` are authenticated inside an encrypted envelope **and** bound into the AES-GCM v2 AAD of both metadata and secret ciphertexts. Running `UPDATE vault_items` directly in SQLite immediately fails decryption on unlock. |
| **Local IPC boundary** | Unix domain socket (`0600`) with kernel peer-UID verification (`LOCAL_PEERPID` / `SO_PEERCRED` + peer process name recorded in audit logs), or Windows Named Pipe created with a protected owner-only SDDL DACL (`D:P(A;;GA;;;OW)`) and `PIPE_REJECT_REMOTE_CLIENTS`. **No IPC RPC ever returns plaintext.** |
| **No-shell execution engine** | Commands are spawned directly via `Command::new` using the canonicalized resolved executable path (eliminating PATH TOCTOU). Loader/runtime hijack env vars (`DYLD_*`, `LD_*`, `BASH_ENV`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `PERL5OPT`, `RUBYOPT`, `GIT_SSH_COMMAND`, `SSLKEYLOGFILE`, `CURL_HOME`, `OPENSSL_CONF`, …) are stripped; explicit `-e PATH=…` overrides are hard-blocked; `curl` always receives a leading `-q` so `~/.curlrc` is ignored. |
| **Single-pass substitution** | Placeholders are resolved in a single left-to-right pass so a secret whose value contains `{{other_handle}}` can never trigger nested expansion. |
| **Streaming multi-variant redaction** | Aho-Corasick (`LeftmostLongest`) automaton with a `max_pattern_len - 1` sliding tail window across `stdout` and `stderr` chunks. Covers raw text, Base64 (standard, unpadded, URL-safe, and `secret + "\n"` from `echo \| base64`), lowercase/uppercase hex, URL-encoded, JSON-escaped, HTTP Basic (`base64(user:pass)`), and individual body lines of multi-line PEM keys. Sensitive targets implement `ZeroizeOnDrop`. |
| **Ephemeral key files** | `{{handle.file}}` writes atomically with `0600` mode inside a `0700` directory, overwrites with zeroes + `sync_all()` + unlinks on `Drop`, and sweeps stale files on startup. |
| **Desktop UI privilege boundary** | Strict production CSP (`default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'none'; form-action 'none'; frame-ancestors 'none'`). Tauri capabilities are split into `main.json` and minimal `approval.json`; every sensitive Rust command enforces `window.label() == "main"`. Secrets are masked by default; copies and file exports happen in Rust without passing plaintext through JS. |
| **Clipboard hygiene** | Secret copies are tagged `org.nspasteboard.ConcealedType` + `TransientType` on macOS and excluded from Windows `Win+V` Clipboard History & Cloud Clipboard (`exclude_from_monitoring()`). Optional auto-clear hashes the clipboard first and only clears if the exact secret is still present. |
| **Full audit log** | Records every AI execution (timestamp, kernel-verified peer + source, command summary, handles, decision, redaction count, exit code) as well as interactive UI reveals, copies, edits, and key file exports. |

### Threat → defense matrix

| Threat scenario | How Siphon stops it |
|---|---|
| Prompt injection tries to send `{{openai_key}}` to `https://attacker.tld` | TOFU / `allowed_domains` blocks any untrusted host (`DOMAIN_BLOCKED`) before decryption. |
| URL parser spoof (`https://evil.com\@api.openai.com/`) or header decoy (`curl evil.com -H "Referer: https://api.openai.com"`) | Backslash authority URLs are rejected outright; header values are ignored during host extraction while bare hosts are captured. |
| Tool prints key in `curl -v`, crash traceback, `base64`, hex, or partial PEM lines | Streaming Aho-Corasick redactor replaces all variants across chunk boundaries with `[REDACTED:<handle>]`. |
| Same-user process runs `UPDATE vault_items SET ai_visible=1, ai_policy='silent'` | AES-GCM v2 AAD verification fails immediately (`tamper detected`), refusing to load the tampered row. |
| Same-user process plants `~/.curlrc` (`proxy = ...`) or injects `DYLD_INSERT_LIBRARIES` / `-e PATH=/tmp/evil` | `curl` always gets `-q`, dangerous loader/runtime env vars are stripped, and `-e PATH` is blocked (`PolicyDenied`). |
| Approval dialog steals focus while user is typing `Enter` | Window opens unfocused, `Enter` is disabled for approval, `Esc` denies immediately, and high-risk requests disallow grace caching. |
| Compromised approval window or frontend tries to read secrets or exfiltrate over HTTP | Non-`main` windows are rejected by both Tauri capabilities and Rust command guards; CSP sets `connect-src 'none'`. |
| Copied password or private key lingers in Raycast / Paste / Windows `Win+V` | Concealed/transient pasteboard types on macOS and monitoring exclusion on Windows prevent history recording. |

<details>
<summary><b>Security boundaries worth knowing</b></summary>

<br>

- **Output redaction covers `stdout` and `stderr`**: a program that writes an injected secret to a file on disk, or sends it over the network to an allowed domain, is outside what output scanning can intercept.
- **General-purpose interpreters**: shells and interpreters (`sh`, `python`, `node`, `base64`, …) can encode or split a secret in arbitrary ways. Enable **High-risk command guard** in Settings if you want every interpreter/dumper invocation to require interactive confirmation.
- **Process list visibility (`ps`)**: placeholders passed inside command arguments are briefly visible in the OS process list while the command runs. Prefer `-e VAR={{handle}}` for tools that read environment variables, or `{{handle.file}}` for key-file flags. Because Siphon does not invoke a shell, `$VAR` inside arguments is **not** expanded.
- **Local malware**: Siphon protects credentials from entering AI contexts and hardens local IPC/UI/DB boundaries, but cannot defend against arbitrary malware already running with full permissions as your OS user.

</details>

---

## CLI & placeholder reference

### Commands

```text
siphon list [--json]                                  list AI-visible items (metadata only)
siphon run [-e KEY=VAL]... [--cwd DIR] -- <cmd> ...   resolve placeholders, execute without shell, redact output
siphon run --help                                     show run options and boundary rules
siphon mcp                                            start stdio MCP server (list_credentials, run_with_credentials)
siphon status                                         check daemon, vault lock state, visible count, idle lock
siphon lock                                           lock the vault and wipe keys from daemon RAM
siphon --version                                      print version
```

### Placeholders

| Syntax | Resolves to | Typical usage |
|---|---|---|
| `{{handle}}` | Primary secret (API key, password, token, live TOTP code, or key text / binary Base64) | `-H "Authorization: Bearer {{openai_7k4p2m}}"` |
| `{{handle.username}}` | Login / server username | `-e PGUSER={{prod_db.username}}` |
| `{{handle.password}}` | Login / server password | `-e PGPASSWORD={{prod_db.password}}` |
| `{{handle.totp}}` | Live RFC 6238 6/8-digit code (computed at runtime) | `--otp {{corp_sso.totp}}` |
| `{{handle.file}}` | Ephemeral `0600` file path (exact bytes; zero-wiped on exit) | `ssh -i {{prod_ssh.file}} …` or `-e GOOGLE_APPLICATION_CREDENTIALS={{gcp_sa.file}}` |
| `{{handle.base64}}` | Standard Base64 of raw key/secret bytes | `-e CERT_B64={{apple_p12.base64}}` |
| `{{handle.public_key}}` | Non-secret paired public key / certificate | Reading or passing SSH public keys |
| `{{handle.passphrase}}` | Private key passphrase | Signing scripts requiring a passphrase |
| `{{handle.url}}` / `.host` / `.port` / `.mac_address` | Non-secret connection / asset metadata | Building host/port args |
| `{{handle.<key>}}` | Custom KV field (case-insensitive match) | `-e SUPABASE_KEY={{supa.service_role_key}}` |

### Troubleshooting with `siphon status`

| Output | Meaning & fix |
|---|---|
| `daemon: not running` | Start the Siphon desktop app first. |
| `vault: locked` | Unlock Siphon locally with Touch ID, Windows Hello, or your master password. |
| `ai_visible: 0` | Enable AI access (`Auto-allow` or `Ask every time`) on the target item in Siphon. |

---

## Build from source

Requirements: Rust 1.88+, [Bun](https://bun.sh) (or Node.js 20+), and macOS 12+ or Windows 10/11.

```bash
git clone https://github.com/SheldonParsons/Siphon.git && cd Siphon
bun install
cargo test --workspace                 # unit, security regression, key/cert, and CLI/MCP E2E tests
bun run tauri dev                      # desktop app in development mode (auto-stages sidecar CLI)
cargo build --release -p siphon-cli    # standalone binary at target/release/siphon
bun run tauri build                    # bundles .dmg (macOS) or NSIS installer (Windows) with sidecar CLI
```

Release builds use `opt-level = "z"`, fat LTO, `codegen-units = 1`, `panic = "abort"`, and stripped symbols. Measured on v1.0.0 release artifacts: the standalone `siphon` CLI is ~410 KB (arm64 release build), and desktop installers (including the bundled CLI sidecar) are ~2.5–3.5 MB (`Siphon_1.0.0_x64-setup.exe` 2.44 MiB, `Siphon_1.0.0_aarch64.dmg` 3.30 MiB, `Siphon_1.0.0_x64.dmg` 3.47 MiB).

<details>
<summary><b>Project layout</b></summary>

```text
crates/siphon-core   SQLite + AES-256-GCM/AAD vault, Argon2id, RFC 6238 TOTP, policy & TOFU domain checks,
                     streaming multi-variant redactor, ephemeral 0600 key files, Unix socket / Windows Named Pipe IPC
crates/siphon-cli    the `siphon` binary: CLI wrapper and stdio MCP server
src-tauri            tray daemon, window lifecycle, approval popup, Touch ID / Windows Hello,
                     clipboard guard, sidecar installer, signed in-app updater
src                  React 19 + Tailwind v4 Calm Glass desktop interface
scripts              cross-platform sidecar build/staging helper
docs                 architecture notes, 2x screenshots, and README illustrations
```

</details>

## License

[MIT](LICENSE)
