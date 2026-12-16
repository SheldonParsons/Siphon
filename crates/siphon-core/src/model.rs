use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MAX_KEY_CERT_BYTES: usize = 256 * 1024;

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

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CustomField {
    pub key: String,
    pub value: String,
    #[serde(default = "default_true")]
    pub is_secret: bool,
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
        if self.meta.mac_address.is_some() { fields.push("mac_address".into()); }
        if self.meta.has_totp || self.category == Category::Totp { fields.push("totp".into()); }
        if self.category == Category::KeyCert {
            fields.push("file".into());
            fields.push("base64".into());
            if self.meta.public_key.as_deref().is_some_and(|s| !s.is_empty()) {
                fields.push("public_key".into());
            }
        }
        for k in &self.meta.custom_keys {
            if !fields.contains(k) {
                fields.push(k.clone());
            }
        }
        let expired = self.expires_at.is_some_and(|exp| exp <= now);
        let url_host = self.meta.url.as_deref().and_then(|u| {
            crate::policy::extract_domains(&[u.to_string()], &[]).into_iter().next()
        });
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
    /// Trust passively inherited loopback proxy env vars (`127.0.0.1` / `localhost` / `::1`)
    /// for `Silent` credentials whose target domain is already trusted. Remote & explicit `-e`
    /// proxies are still blocked or escalated.
    #[serde(default = "default_true")]
    pub trust_loopback_proxy: bool,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            idle_lock_seconds: 0, // Never auto-lock by default
            clipboard_clear_seconds: 0, // Never auto-clear by default
            shortcut: "CmdOrCtrl+Shift+K".into(),
            keychain_enabled: true,
            guard_high_risk_commands: false,
            trust_loopback_proxy: true,
        }
    }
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
