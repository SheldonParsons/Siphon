use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MAX_KEY_CERT_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_ITEM_ATTACHMENTS_BYTES: usize = 30 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Login,
    ApiKey,
    Token,
    Totp,
    KeyCert,
    Infra,
    Kv,
}

impl Category {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::ApiKey => "api_key",
            Self::Token => "token",
            Self::Totp => "totp",
            Self::KeyCert => "key_cert",
            Self::Infra => "infra",
            Self::Kv => "kv",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "login" => Self::Login,
            "api_key" => Self::ApiKey,
            "token" => Self::Token,
            "totp" => Self::Totp,
            "key_cert" => Self::KeyCert,
            "infra" => Self::Infra,
            _ => Self::Kv,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    LongTerm,
    MidTerm,
    ShortTerm,
}

impl Lifecycle {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LongTerm => "long_term",
            Self::MidTerm => "mid_term",
            Self::ShortTerm => "short_term",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "long_term" => Self::LongTerm,
            "short_term" => Self::ShortTerm,
            _ => Self::MidTerm,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AiPolicy {
    #[default]
    Deny,
    Confirm,
    Silent,
}

impl AiPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Confirm => "confirm",
            Self::Silent => "silent",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "confirm" => Self::Confirm,
            "silent" => Self::Silent,
            _ => Self::Deny,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpConfig {
    pub secret: String,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default = "default_totp_digits")]
    pub digits: u32,
    #[serde(default = "default_totp_period")]
    pub period: u64,
    #[zeroize(skip)]
    #[serde(default)]
    pub algorithm: TotpAlgorithm,
}

fn default_totp_digits() -> u32 { 6 }
fn default_totp_period() -> u64 { 30 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldKind {
    #[default]
    Text,
    Multiline,
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CustomField {
    pub key: String,
    #[serde(default)]
    pub value: String,
    #[serde(default = "default_true")]
    pub is_secret: bool,
    #[zeroize(skip)]
    #[serde(default)]
    pub kind: CustomFieldKind,
    /// References an encrypted entry in `vault_blobs` when `kind == CustomFieldKind::File`.
    #[serde(default)]
    pub blob_id: Option<String>,
}

/// Non-secret descriptor for an encrypted file stored lazily in `vault_blobs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub blob_id: String,
    pub filename: String,
    pub size: usize,
    pub sha256: String,
    #[serde(default)]
    pub is_binary: bool,
    /// Linked `kv` custom field key (e.g. `AUTH_KEY_P8`), or `None` for general item attachments.
    #[serde(default)]
    pub field_key: Option<String>,
    /// Safe ASCII alias for AI placeholder references (`{{handle.<alias>.file}}`).
    #[serde(default)]
    pub alias: Option<String>,
    /// Whether AI agents may inject this attachment when the item itself is AI-visible.
    #[serde(default = "default_true")]
    pub ai_accessible: bool,
}

/// Transient upload payload passed to `upsert_item` for new or replaced encrypted files.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BlobUpload {
    pub blob_id: String,
    pub filename: String,
    pub data_base64: String,
    #[serde(default)]
    pub is_binary: bool,
}

fn default_true() -> bool { true }

/// Non-secret metadata (still encrypted at rest in SQLite, decrypted into RAM on unlock for search).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ItemMeta {
    pub title: String,
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub ai_description: Option<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub has_totp: bool,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
    #[serde(default)]
    pub custom_keys: Vec<String>,
    #[serde(default)]
    pub key_filename: Option<String>,
    #[serde(default)]
    pub key_format: Option<String>,
    #[serde(default)]
    pub is_binary: bool,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub key_fingerprint: Option<String>,
    #[serde(default)]
    pub key_bytes: Option<usize>,
    #[serde(default)]
    pub key_lines: Option<usize>,
    /// Server/device protocol hint (e.g. `ssh`, `mysql`, `postgres`, `redis`, `rdp`, `other`).
    #[serde(default)]
    pub protocol: Option<String>,
    /// Optional Bastion / ProxyJump address for `infra` items (e.g. `jump@bastion.corp.com:2222`).
    #[serde(default)]
    pub jump_host: Option<String>,
    #[serde(default)]
    pub has_ssh_key: bool,
    #[serde(default)]
    pub ssh_key_filename: Option<String>,
    #[serde(default)]
    pub has_auth_token: bool,
    /// Metadata for encrypted files stored lazily in `vault_blobs` (both KV file fields & general attachments).
    #[serde(default)]
    pub attachments: Vec<AttachmentMeta>,
}

/// Secret payload (encrypted separately, decrypted strictly on-demand & zeroized after use).
#[derive(Debug, Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ItemSecret {
    #[serde(default)]
    pub primary: Option<String>,
    #[serde(default)]
    pub totp: Option<TotpConfig>,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    /// Dedicated SSH private key for `infra` items (coexists with password in `primary`).
    #[serde(default)]
    pub ssh_key: Option<String>,
    /// Optional passphrase for `ssh_key`.
    #[serde(default)]
    pub ssh_passphrase: Option<String>,
    /// Dedicated connection URI / access token for `infra` items (coexists with password & `ssh_key`).
    #[serde(default)]
    pub auth_token: Option<String>,
}

/// Summary record safe to hold in RAM while unlocked (never contains secret values).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemRecord {
    pub id: String,
    pub category: Category,
    pub lifecycle: Lifecycle,
    pub expires_at: Option<i64>,
    pub ai_visible: bool,
    pub ai_policy: AiPolicy,
    pub created_at: i64,
    pub updated_at: i64,
    pub meta: ItemMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemDetail {
    pub record: ItemRecord,
    pub secret: ItemSecret,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemInput {
    #[serde(default)]
    pub id: Option<String>,
    pub category: Category,
    pub lifecycle: Lifecycle,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub ai_visible: bool,
    #[serde(default)]
    pub ai_policy: AiPolicy,
    pub meta: ItemMeta,
    #[serde(default)]
    pub secret: ItemSecret,
    /// New or replaced encrypted file payloads to write into `vault_blobs`.
    #[serde(default)]
    pub blob_uploads: Vec<BlobUpload>,
}

/// Safe metadata-only projection exposed to AI agents (`siphon list` & MCP `list_credentials`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiCredentialView {
    pub handle: String,
    pub placeholder: String,
    pub title: String,
    pub category: Category,
    pub lifecycle: Lifecycle,
    pub ai_policy: AiPolicy,
    pub allowed_domains: Vec<String>,
    pub available_fields: Vec<String>,
    pub has_totp: bool,
    pub expired: bool,
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_host: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachment_names: Vec<String>,
    pub ai_description: Option<String>,
}

impl ItemRecord {
    pub fn to_ai_view(&self, now: i64) -> Option<AiCredentialView> {
        if !self.ai_visible {
            return None;
        }
        let handle = self.meta.handle.as_ref()?.trim();
        if handle.is_empty() {
            return None;
        }
        let mut fields = vec!["default".to_string()];
        if self.meta.username.is_some() { fields.push("username".into()); }
        if matches!(self.category, Category::Login | Category::Infra) { fields.push("password".into()); }
        if self.meta.url.is_some() { fields.push("url".into()); }
        if self.meta.host.is_some() { fields.push("host".into()); }
        if self.meta.port.is_some() { fields.push("port".into()); }
        if self.meta.jump_host.as_deref().is_some_and(|s| !s.is_empty()) {
            fields.push("jump_host".into());
        }
        if self.meta.mac_address.is_some() { fields.push("mac_address".into()); }
        if self.meta.has_totp || self.category == Category::Totp { fields.push("totp".into()); }
        if self.category == Category::Infra {
            if self.meta.has_ssh_key {
                fields.push("ssh_key".into());
                fields.push("file".into());
                if self.meta.public_key.as_deref().is_some_and(|s| !s.is_empty()) {
                    fields.push("public_key".into());
                }
            }
            if self.meta.has_auth_token {
                fields.push("token".into());
            }
        }
        if self.category == Category::KeyCert {
            fields.push("file".into());
            fields.push("base64".into());
            if self.meta.public_key.as_deref().is_some_and(|s| !s.is_empty()) {
                fields.push("public_key".into());
            }
        }
        for k in &self.meta.custom_keys {
            let linked_att = self
                .meta
                .attachments
                .iter()
                .find(|a| a.field_key.as_deref().is_some_and(|fk| fk.eq_ignore_ascii_case(k)));
            if let Some(att) = linked_att {
                if att.ai_accessible {
                    let f_ref = format!("{k}.file");
                    let b_ref = format!("{k}.base64");
                    if !fields.contains(&f_ref) { fields.push(f_ref); }
                    if !fields.contains(&b_ref) { fields.push(b_ref); }
                }
            } else if !fields.contains(k) {
                fields.push(k.clone());
            }
        }
        for att in &self.meta.attachments {
            if att.field_key.is_none() && att.ai_accessible {
                if let Some(ref alias) = att.alias {
                    let f_ref = format!("{alias}.file");
                    let b_ref = format!("{alias}.base64");
                    if !fields.contains(&f_ref) { fields.push(f_ref); }
                    if !fields.contains(&b_ref) { fields.push(b_ref); }
                }
            }
        }
        let expired = self.expires_at.is_some_and(|exp| exp <= now);
        let url_host = self.meta.url.as_deref().and_then(|u| {
            crate::policy::extract_domains(&[u.to_string()], &[]).into_iter().next()
        });
        let attachment_names: Vec<String> = self
            .meta
            .attachments
            .iter()
            .filter(|a| a.ai_accessible)
            .map(|a| a.filename.clone())
            .collect();
        Some(AiCredentialView {
            handle: handle.to_string(),
            placeholder: format!("{{{{{handle}}}}}"),
            title: self.meta.title.clone(),
            category: self.category,
            lifecycle: self.lifecycle,
            ai_policy: self.ai_policy,
            allowed_domains: self.meta.allowed_domains.clone(),
            available_fields: fields,
            has_totp: self.meta.has_totp || self.category == Category::Totp,
            expired,
            expires_at: self.expires_at,
            provider: self.meta.provider.clone(),
            url_host,
            tags: self.meta.tags.clone(),
            attachment_names,
            ai_description: self.meta.ai_description.clone(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    /// Idle auto-lock timeout in seconds. `0` disables auto-lock completely.
    pub idle_lock_seconds: u64,
    /// Seconds before auto-clearing copied secrets from clipboard. `0` disables.
    pub clipboard_clear_seconds: u64,
    /// Global hotkey to toggle main window.
    pub shortcut: String,
    /// Cache DEK in OS Keychain / Credential Manager.
    pub keychain_enabled: bool,
    /// Escalate high-risk shells/interpreters/env-dumpers (`sh`, `python`, `env`, etc.)
    /// to interactive confirmation even when item policy is `Silent` (default: off).
    #[serde(default)]
    pub guard_high_risk_commands: bool,
    /// Trust local loopback proxy env vars (`127.0.0.1` / `localhost` / `[::1]`) in `HTTP_PROXY` /
    /// `HTTPS_PROXY` / `ALL_PROXY` (both passively inherited and explicit `-e`) so `Silent`
    /// credentials execute without escalating to a high-risk confirmation popup. External proxies
    /// and other exfiltration signals are still blocked or escalated.
    #[serde(default = "default_true")]
    pub trust_loopback_proxy: bool,
    /// Optional whitelist of trusted local loopback proxy endpoints (e.g. `127.0.0.1:7890`,
    /// `localhost:7897`, `[::1]:7890`, or bare `127.0.0.1` for any port).
    /// When `trust_loopback_proxy` is true and this list is empty, any loopback host/port is
    /// trusted; when non-empty, only loopback proxies matching this list are trusted.
    #[serde(default)]
    pub trusted_local_proxies: Vec<String>,
    /// Allow AI agents (MCP/CLI) to request creating or updating credentials (default: true).
    /// Requests always require explicit risk-warning approval (single-shot or 15-min batch grace);
    /// turning this off switches AI access to strict read-only without popups.
    #[serde(default = "default_true")]
    pub allow_ai_write: bool,
    /// Launch Siphon silently into the system tray at OS login (default: true).
    #[serde(default = "default_true")]
    pub auto_start: bool,
    /// Tracks whether first-launch OS autostart registration has already run so disabling
    /// Siphon in OS Login Items / Task Manager is respected rather than overwritten.
    #[serde(default)]
    pub auto_start_initialized: bool,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            idle_lock_seconds: 0, // Never auto-lock by default
            clipboard_clear_seconds: 0, // Never auto-clear by default
            shortcut: if cfg!(debug_assertions) {
                "CmdOrCtrl+Shift+Alt+K".into()
            } else {
                "CmdOrCtrl+Shift+K".into()
            },
            keychain_enabled: true,
            guard_high_risk_commands: false,
            trust_loopback_proxy: true,
            trusted_local_proxies: Vec::new(),
            allow_ai_write: true,
            auto_start: true,
            auto_start_initialized: false,
        }
    }
}

/// Custom field payload for AI-initiated create/update requests.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AiWriteFieldInput {
    pub key: String,
    #[serde(default)]
    pub value: Option<String>,
    /// Optional local file path read directly by Siphon daemon into `vault_blobs` (zero plaintext to AI).
    #[serde(default)]
    pub source_path: Option<String>,
    #[serde(default = "default_true")]
    pub is_secret: bool,
    #[zeroize(skip)]
    #[serde(default)]
    pub kind: Option<CustomFieldKind>,
    #[serde(default = "default_true")]
    pub ai_accessible: bool,
}

/// Request payload for `create_credential` via MCP/CLI.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AiCreateCredentialReq {
    pub title: String,
    #[zeroize(skip)]
    pub category: Category,
    #[serde(default)]
    pub primary: Option<String>,
    /// Local file path for `key_cert` primary file (read directly by daemon).
    #[serde(default)]
    pub primary_source_path: Option<String>,
    /// Generate a random secret locally in Rust (`password`, `hex32`, `base64_32`).
    #[serde(default)]
    pub generate_secret: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub jump_host: Option<String>,
    #[serde(default)]
    pub ssh_key: Option<String>,
    #[serde(default)]
    pub ssh_key_source_path: Option<String>,
    #[serde(default)]
    pub ssh_passphrase: Option<String>,
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    /// Base32 TOTP secret or `otpauth://totp/...` URI.
    #[serde(default)]
    pub totp_secret: Option<String>,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub ai_description: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub fields: Vec<AiWriteFieldInput>,
    /// Optional local `.env` file path read directly by daemon into KV fields.
    #[serde(default)]
    pub env_file_path: Option<String>,
    /// Optional local TLS/config certificate paths for `infra` items.
    #[serde(default)]
    pub attachment_paths: Vec<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub ai_policy: Option<AiPolicy>,
}

/// Request payload for `update_credential` via MCP/CLI (existing AI-visible items only).
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AiUpdateCredentialReq {
    pub handle: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub primary: Option<String>,
    #[serde(default)]
    pub primary_source_path: Option<String>,
    #[serde(default)]
    pub generate_secret: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub jump_host: Option<String>,
    #[serde(default)]
    pub ssh_key: Option<String>,
    #[serde(default)]
    pub ssh_key_source_path: Option<String>,
    #[serde(default)]
    pub ssh_passphrase: Option<String>,
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub totp_secret: Option<String>,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
    #[serde(default)]
    pub ai_description: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    /// Append domain(s) to existing `allowed_domains` (always forces individual confirmation).
    #[serde(default)]
    pub add_domains: Vec<String>,
    /// Replace `allowed_domains` (forces individual confirmation if any new domain is added).
    #[serde(default)]
    pub set_domains: Option<Vec<String>>,
    #[serde(default)]
    pub upsert_fields: Vec<AiWriteFieldInput>,
    #[serde(default)]
    pub remove_fields: Vec<String>,
    #[serde(default)]
    pub env_file_path: Option<String>,
    #[serde(default)]
    pub add_attachment_paths: Vec<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub ai_policy: Option<AiPolicy>,
}

/// Non-secret metadata returned after an approved AI create/update operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiWriteResult {
    pub action: String,
    pub handle: String,
    pub placeholder: String,
    pub title: String,
    pub category: Category,
    pub ai_policy: AiPolicy,
    pub available_fields: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub ai_description: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allowed,
    Denied,
    DomainBlocked,
}

impl AuditDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::DomainBlocked => "domain_blocked",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "allowed" => Self::Allowed,
            "domain_blocked" => Self::DomainBlocked,
            _ => Self::Denied,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    pub timestamp: i64,
    pub source: String,
    pub command_summary: String,
    pub handles: Vec<String>,
    pub decision: AuditDecision,
    pub redacted_count: usize,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpCode {
    pub code: String,
    pub remaining: u64,
    pub period: u64,
}
