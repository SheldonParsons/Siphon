use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_global_shortcut::GlobalShortcutExt;

use siphon_core::model::{
    AiPolicy, AuditEntry, Category, CustomFieldKind, ItemDetail, ItemInput, ItemRecord, TotpCode,
    TotpConfig, VaultConfig,
};
use siphon_core::redact::base64_encode;
use siphon_core::totp::parse_otpauth_uri;
use siphon_core::vault::{
    ApprovalDecision, ApprovalRequest, VaultService, extract_key_raw_bytes, sanitize_key_filename,
};

use crate::approval::ApprovalCoordinator;
use crate::autostart::{self, AutostartStatus};
use crate::biometric;
use crate::clipboard;
use crate::unlock::UnlockCoordinator;
use crate::window_mgr;

pub type SharedVault = Arc<Mutex<VaultService>>;

/// P0: Window-level IPC boundary — ensures `approval` (or any non-`main`) window
/// can NEVER invoke vault read/write/export/clipboard-secret commands.
pub(crate) fn require_main_window_label(label: &str) -> Result<(), String> {
    if label == window_mgr::MAIN_LABEL {
        Ok(())
    } else {
        Err(format!(
            "forbidden: window '{label}' is not permitted to invoke this command"
        ))
    }
}

#[derive(Serialize)]
pub struct BootstrapState {
    pub initialized: bool,
    pub locked: bool,
    pub is_dev_mode: bool,
    pub unlock_reason: Option<String>,
    pub config: VaultConfig,
    pub records: Vec<ItemRecord>,
}

#[derive(Serialize)]
pub struct MaskedCustomField {
    pub key: String,
    /// Plain value when `!is_secret`; masked preview when `is_secret`.
    pub display_value: String,
    pub is_secret: bool,
    pub kind: CustomFieldKind,
    pub blob_id: Option<String>,
    pub line_count: Option<usize>,
    pub byte_size: Option<usize>,
}

#[derive(Serialize)]
pub struct ItemMaskedDetail {
    pub record: ItemRecord,
    pub has_primary: bool,
    pub primary_masked: Option<String>,
    pub has_ssh_key: bool,
    pub ssh_key_masked: Option<String>,
    pub has_ssh_passphrase: bool,
    pub has_auth_token: bool,
    pub auth_token_masked: Option<String>,
    pub custom_fields: Vec<MaskedCustomField>,
}

fn mask_secret_preview(v: &str) -> String {
    let chars: Vec<char> = v.chars().collect();
    if chars.len() <= 8 {
        "•".repeat(chars.len().max(8))
    } else {
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{}{}", "•".repeat(12), tail)
    }
}

#[derive(Serialize)]
pub struct IntegrationSnippets {
    pub siphon_bin_path: String,
    pub cli_installed: bool,
    pub cli_installed_path: Option<String>,
    pub cli_in_path: bool,
    pub agent_prompt: String,
    pub claude_code_mcp: String,
    pub cursor_mcp: String,
    pub codex_mcp_toml: String,
    pub agent_rules: String,
    pub cli_command: String,
}

fn lock_vault_state<'a>(state: &'a State<'_, SharedVault>) -> Result<std::sync::MutexGuard<'a, VaultService>, String> {
    state.lock().map_err(|_| "vault state poisoned".to_string())
}

#[tauri::command]
pub fn reveal_window(app: AppHandle, label: String) {
    window_mgr::reveal_window(&app, &label);
}

#[tauri::command]
pub fn get_bootstrap_state(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    unlock_coord: State<'_, UnlockCoordinator>,
) -> Result<BootstrapState, String> {
    require_main_window_label(window.label())?;
    bootstrap_state_inner(&state, &unlock_coord)
}

fn bootstrap_state_inner(
    state: &State<'_, SharedVault>,
    unlock_coord: &State<'_, UnlockCoordinator>,
) -> Result<BootstrapState, String> {
    let mut svc = lock_vault_state(state)?;
    let initialized = svc.is_initialized().map_err(|e| e.to_string())?;
    let locked = svc.is_locked();
    let config = svc.config().clone();
    let unlock_reason = if locked {
        unlock_coord.current_reason()
    } else {
        None
    };
    let records = if locked {
        Vec::new()
    } else {
        svc.list_records().map_err(|e| e.to_string())?
    };
    Ok(BootstrapState {
        initialized,
        locked,
        is_dev_mode: cfg!(debug_assertions),
        unlock_reason,
        config,
        records,
    })
}

#[tauri::command]
pub fn init_vault(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, SharedVault>,
    unlock_coord: State<'_, UnlockCoordinator>,
    password: String,
) -> Result<BootstrapState, String> {
    require_main_window_label(window.label())?;
    {
        let mut svc = lock_vault_state(&state)?;
        svc.init(&password).map_err(|e| e.to_string())?;
    }
    window_mgr::set_tray_state(&app, window_mgr::TrayVisualState::Unlocked);
    unlock_coord.notify_unlocked(&app);
    bootstrap_state_inner(&state, &unlock_coord)
}

#[tauri::command]
pub fn unlock_vault(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, SharedVault>,
    unlock_coord: State<'_, UnlockCoordinator>,
    password: String,
) -> Result<BootstrapState, String> {
    require_main_window_label(window.label())?;
    {
        let mut svc = lock_vault_state(&state)?;
        svc.unlock_with_password(&password).map_err(|e| e.to_string())?;
    }
    window_mgr::set_tray_state(&app, window_mgr::TrayVisualState::Unlocked);
    unlock_coord.notify_unlocked(&app);
    bootstrap_state_inner(&state, &unlock_coord)
}

#[tauri::command]
pub async fn unlock_with_keychain(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, SharedVault>,
    unlock_coord: State<'_, UnlockCoordinator>,
) -> Result<BootstrapState, String> {
    require_main_window_label(window.label())?;
    {
        let svc = lock_vault_state(&state)?;
        if !svc.is_initialized().map_err(|e| e.to_string())? {
            return Err("保险库尚未初始化".into());
        }
        if !svc.config().keychain_enabled {
            return Err("未开启系统钥匙串 / 生物识别解锁".into());
        }
    }

    #[cfg(target_os = "windows")]
    let parent_hwnd: Option<isize> = {
        use tauri::Manager;
        app.get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0 as isize)
    };
    #[cfg(not(target_os = "windows"))]
    let parent_hwnd: Option<isize> = None;

    tauri::async_runtime::spawn_blocking(move || {
        biometric::verify_user("解锁 Siphon 保险库", parent_hwnd)
    })
    .await
    .map_err(|e| format!("生物识别线程异常: {e}"))??;

    let unlocked = {
        let mut svc = lock_vault_state(&state)?;
        svc.unlock_with_keychain().map_err(|e| e.to_string())?
    };
    if unlocked {
        window_mgr::set_tray_state(&app, window_mgr::TrayVisualState::Unlocked);
        unlock_coord.notify_unlocked(&app);
    }
    bootstrap_state_inner(&state, &unlock_coord)
}

#[tauri::command]
pub fn lock_vault(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, SharedVault>,
) -> Result<(), String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    svc.lock();
    window_mgr::set_tray_state(&app, window_mgr::TrayVisualState::Locked);
    Ok(())
}

#[tauri::command]
pub fn list_records(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
) -> Result<Vec<ItemRecord>, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    svc.list_records().map_err(|e| e.to_string())
}

/// P0: Masked-by-default item projection for DetailPane (NEVER sends `secret.primary` or secret
/// custom field plaintext to the WebView until the user explicitly clicks Reveal/Edit).
#[tauri::command]
pub fn get_item_masked(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    id: String,
) -> Result<ItemMaskedDetail, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    let detail = svc.get_detail(&id).map_err(|e| e.to_string())?;
    let primary_masked = detail
        .secret
        .primary
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| {
            if detail.record.category == Category::KeyCert {
                let fmt = detail
                    .record
                    .meta
                    .key_format
                    .as_deref()
                    .unwrap_or("Private Key");
                let bytes = detail.record.meta.key_bytes.unwrap_or(s.len());
                let size_str = if bytes >= 1024 {
                    format!("{:.1} KB", bytes as f64 / 1024.0)
                } else {
                    format!("{bytes} B")
                };
                if let Some(lines) = detail.record.meta.key_lines {
                    format!("{fmt} · {lines} 行 · {size_str}")
                } else {
                    format!("{fmt} · {size_str}")
                }
            } else {
                mask_secret_preview(s)
            }
        });
    let has_primary = primary_masked.is_some();
    let ssh_key_masked = detail
        .secret
        .ssh_key
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            let lines = s.lines().count().max(1);
            let bytes = s.len();
            let size_str = if bytes >= 1024 {
                format!("{:.1} KB", bytes as f64 / 1024.0)
            } else {
                format!("{bytes} B")
            };
            format!("{lines} 行 · {size_str}")
        });
    let has_ssh_key = ssh_key_masked.is_some();
    let has_ssh_passphrase = detail
        .secret
        .ssh_passphrase
        .as_deref()
        .is_some_and(|s| !s.is_empty());
    let auth_token_masked = detail
        .secret
        .auth_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(mask_secret_preview);
    let has_auth_token = auth_token_masked.is_some();
    let custom_fields = detail
        .secret
        .custom_fields
        .iter()
        .map(|f| {
            let is_multiline = f.kind == CustomFieldKind::Multiline || f.value.contains('\n');
            let effective_kind = if f.kind == CustomFieldKind::File {
                CustomFieldKind::File
            } else if is_multiline {
                CustomFieldKind::Multiline
            } else {
                CustomFieldKind::Text
            };
            let line_count = if effective_kind == CustomFieldKind::Multiline {
                Some(f.value.lines().count().max(1))
            } else {
                None
            };
            let byte_size = if effective_kind == CustomFieldKind::Multiline {
                Some(f.value.len())
            } else {
                None
            };
            let display_value = match effective_kind {
                CustomFieldKind::File => String::new(),
                CustomFieldKind::Multiline => {
                    if f.is_secret {
                        let lc = line_count.unwrap_or(1);
                        let bs = byte_size.unwrap_or(0);
                        let sz = if bs >= 1024 {
                            format!("{:.1} KB", bs as f64 / 1024.0)
                        } else {
                            format!("{bs} B")
                        };
                        format!("{lc} 行 · {sz}")
                    } else {
                        f.value.clone()
                    }
                }
                CustomFieldKind::Text => {
                    if f.is_secret {
                        mask_secret_preview(&f.value)
                    } else {
                        f.value.clone()
                    }
                }
            };
            MaskedCustomField {
                key: f.key.clone(),
                display_value,
                is_secret: f.is_secret,
                kind: effective_kind,
                blob_id: f.blob_id.clone(),
                line_count,
                byte_size,
            }
        })
        .collect();
    Ok(ItemMaskedDetail {
        record: detail.record,
        has_primary,
        primary_masked,
        has_ssh_key,
        ssh_key_masked,
        has_ssh_passphrase,
        has_auth_token,
        auth_token_masked,
        custom_fields,
    })
}

/// P0: On-demand plaintext reveal of a single field (main window only + recorded in `audit_logs`).
#[tauri::command]
pub fn reveal_item_field(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    id: String,
    field_key: String,
) -> Result<String, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    let detail = svc.get_detail(&id).map_err(|e| e.to_string())?;
    let val = if field_key == "primary" {
        detail.secret.primary.clone().unwrap_or_default()
    } else if field_key == "ssh_key" {
        detail.secret.ssh_key.clone().unwrap_or_default()
    } else if field_key == "ssh_passphrase" {
        detail.secret.ssh_passphrase.clone().unwrap_or_default()
    } else if field_key == "auth_token" {
        detail.secret.auth_token.clone().unwrap_or_default()
    } else if let Some(blob_id) = field_key.strip_prefix("blob:") {
        let (att, raw) = svc.get_blob_bytes(&id, blob_id).map_err(|e| e.to_string())?;
        if att.is_binary || raw.len() > 512 * 1024 {
            return Err("该文件为二进制或体积较大，请直接导出或复制 Base64".to_string());
        }
        String::from_utf8(raw.to_vec())
            .map_err(|_| "该文件包含非 UTF-8 二进制内容，请直接导出或复制 Base64".to_string())?
    } else if let Some(idx_s) = field_key.strip_prefix("cf:") {
        let idx: usize = idx_s.parse().map_err(|_| "invalid field index".to_string())?;
        detail
            .secret
            .custom_fields
            .get(idx)
            .map(|f| f.value.clone())
            .ok_or_else(|| "field not found".to_string())?
    } else {
        return Err(format!("unsupported field key: {field_key}"));
    };
    svc.log_ui_audit("ui:reveal", &detail.record.meta.title, detail.record.meta.handle.as_deref());
    Ok(val)
}

/// P0: Copy a secret field directly inside Rust daemon to OS clipboard (zero plaintext sent to
/// WebView JS heap!) and log `ui:copy` to `audit_logs`.
#[tauri::command]
pub fn copy_item_field(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    id: String,
    field_key: String,
) -> Result<u64, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    let clear_secs = svc.config().clipboard_clear_seconds;
    let detail = svc.get_detail(&id).map_err(|e| e.to_string())?;
    let (val, is_secret): (String, bool) = if field_key == "primary" {
        (detail.secret.primary.clone().unwrap_or_default(), true)
    } else if field_key == "ssh_key" {
        (detail.secret.ssh_key.clone().unwrap_or_default(), true)
    } else if field_key == "ssh_passphrase" {
        (detail.secret.ssh_passphrase.clone().unwrap_or_default(), true)
    } else if field_key == "auth_token" {
        (detail.secret.auth_token.clone().unwrap_or_default(), true)
    } else if let Some(blob_id) = field_key.strip_prefix("blob_b64:") {
        let (_att, raw) = svc.get_blob_bytes(&id, blob_id).map_err(|e| e.to_string())?;
        (base64_encode(&raw, false, true), true)
    } else if let Some(blob_id) = field_key.strip_prefix("blob_text:") {
        let (att, raw) = svc.get_blob_bytes(&id, blob_id).map_err(|e| e.to_string())?;
        if att.is_binary {
            return Err("二进制文件不支持按文本复制，请使用复制 Base64 或导出".to_string());
        }
        let txt = String::from_utf8(raw.to_vec())
            .map_err(|_| "文件不是有效的 UTF-8 文本，请使用复制 Base64 或导出".to_string())?;
        (txt, true)
    } else if field_key == "primary_base64" {
        let p = detail.secret.primary.as_deref().unwrap_or("");
        if detail.record.meta.is_binary {
            (p.to_string(), true)
        } else {
            (base64_encode(p.as_bytes(), false, true), true)
        }
    } else if field_key == "public_key" {
        (detail.record.meta.public_key.clone().unwrap_or_default(), false)
    } else if field_key == "login_bundle" {
        let user = detail.record.meta.username.as_deref().unwrap_or("");
        let pass = detail.secret.primary.as_deref().unwrap_or("");
        (format!("{}：\n{}\n{}", detail.record.meta.title, user, pass), true)
    } else if field_key == "kv_env" {
        let mut lines = Vec::new();
        let mut any_sec = false;
        for f in &detail.secret.custom_fields {
            if f.key.trim().is_empty() || f.kind == CustomFieldKind::File {
                continue;
            }
            if f.is_secret {
                any_sec = true;
            }
            let escaped = f.value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
            let needs_quote = f.value.chars().any(|c| c.is_whitespace() || matches!(c, '#' | '"' | '\'' | '$'));
            let rendered = if needs_quote {
                format!("\"{escaped}\"")
            } else {
                f.value.clone()
            };
            lines.push(format!("{}={rendered}", f.key.trim()));
        }
        (lines.join("\n"), any_sec)
    } else if field_key == "totp" {
        let code = svc.get_item_totp(&id).map_err(|e| e.to_string())?;
        (code.code, true)
    } else if let Some(idx_s) = field_key.strip_prefix("cf:") {
        let idx: usize = idx_s.parse().map_err(|_| "invalid field index".to_string())?;
        let f = detail
            .secret
            .custom_fields
            .get(idx)
            .ok_or_else(|| "field not found".to_string())?;
        (f.value.clone(), f.is_secret)
    } else {
        return Err(format!("unsupported field key: {field_key}"));
    };

    let secs = if is_secret { clear_secs } else { 0 };
    clipboard::copy_with_guard(&val, is_secret, secs)?;
    if is_secret {
        svc.log_ui_audit("ui:copy", &detail.record.meta.title, detail.record.meta.handle.as_deref());
    }
    Ok(secs)
}

/// P0: Export a key/certificate item directly from Rust to the user's Downloads folder
/// (with `0600` permissions on Unix so `ssh -i` accepts it immediately, and zero plaintext in JS).
#[tauri::command]
pub fn export_key_file(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    id: String,
) -> Result<String, String> {
    use std::io::Write;
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    let detail = svc.get_detail(&id).map_err(|e| e.to_string())?;
    let (raw, base_name) = if detail.record.category == Category::Infra
        && detail.secret.ssh_key.as_deref().is_some_and(|s| !s.is_empty())
    {
        let sk = detail.secret.ssh_key.as_deref().unwrap_or("");
        let fname = detail
            .record
            .meta
            .ssh_key_filename
            .as_deref()
            .and_then(sanitize_key_filename)
            .unwrap_or_else(|| {
                format!(
                    "{}.pem",
                    detail
                        .record
                        .meta
                        .handle
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("siphon_ssh_key")
                )
            });
        (zeroize::Zeroizing::new(sk.as_bytes().to_vec()), fname)
    } else {
        let raw = extract_key_raw_bytes(&detail.record, &detail.secret).map_err(|e| e.to_string())?;
        let default_ext = if detail.record.meta.is_binary { "bin" } else { "pem" };
        let fallback_name = format!(
            "{}.{default_ext}",
            detail
                .record
                .meta
                .handle
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("siphon_key")
        );
        let base_name = detail
            .record
            .meta
            .key_filename
            .as_deref()
            .and_then(sanitize_key_filename)
            .unwrap_or(fallback_name);
        (raw, base_name)
    };

    let downloads_dir = detect_downloads_dir()?;
    std::fs::create_dir_all(&downloads_dir).map_err(|e| e.to_string())?;

    let dest = unique_export_path(&downloads_dir, &base_name);
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&dest).map_err(|e| e.to_string())?;
    f.write_all(&raw).map_err(|e| e.to_string())?;
    f.flush().map_err(|e| e.to_string())?;

    svc.log_ui_audit(
        "ui:export_key_file",
        &detail.record.meta.title,
        detail.record.meta.handle.as_deref(),
    );
    Ok(dest.display().to_string())
}

/// P0: Lazily decrypt and export an encrypted attachment blob from `vault_blobs` to Downloads
/// (`0600` on Unix, zero plaintext sent to WebView JS heap, audited).
#[tauri::command]
pub fn export_attachment_file(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    id: String,
    blob_id: String,
) -> Result<String, String> {
    use std::io::Write;
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    let detail = svc.get_detail(&id).map_err(|e| e.to_string())?;
    let (att, raw) = svc.get_blob_bytes(&id, &blob_id).map_err(|e| e.to_string())?;

    let downloads_dir = detect_downloads_dir()?;
    std::fs::create_dir_all(&downloads_dir).map_err(|e| e.to_string())?;
    let base_name = sanitize_key_filename(&att.filename).unwrap_or_else(|| "siphon_file.bin".into());
    let dest = unique_export_path(&downloads_dir, &base_name);

    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&dest).map_err(|e| e.to_string())?;
    f.write_all(&raw).map_err(|e| e.to_string())?;
    f.flush().map_err(|e| e.to_string())?;

    svc.log_ui_audit(
        "ui:export_attachment",
        &format!("{} ({})", detail.record.meta.title, base_name),
        detail.record.meta.handle.as_deref(),
    );
    Ok(dest.display().to_string())
}

fn detect_downloads_dir() -> Result<PathBuf, String> {
    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME").ok_or("HOME not set")?;
        Ok(PathBuf::from(home).join("Downloads"))
    }
    #[cfg(windows)]
    {
        let profile = std::env::var_os("USERPROFILE").ok_or("USERPROFILE not set")?;
        Ok(PathBuf::from(profile).join("Downloads"))
    }
}

fn unique_export_path(dir: &std::path::Path, base_name: &str) -> PathBuf {
    let first = dir.join(base_name);
    if !first.exists() {
        return first;
    }
    let p = std::path::Path::new(base_name);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(base_name);
    let ext = p.extension().and_then(|s| s.to_str());
    for i in 1..=999 {
        let candidate = match ext {
            Some(e) => dir.join(format!("{stem} ({i}).{e}")),
            None => dir.join(format!("{stem} ({i})")),
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    first
}

/// P0: Update item AI metadata (policy / allowed_domains / ai_description) directly in Rust
/// without sending plaintext secrets to the WebView.
#[tauri::command]
pub fn patch_item_ai_meta(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    id: String,
    ai_visible: bool,
    ai_policy: AiPolicy,
    handle: Option<String>,
    allowed_domains: Vec<String>,
    ai_description: Option<String>,
) -> Result<ItemRecord, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    let mut detail = svc.get_detail(&id).map_err(|e| e.to_string())?;
    detail.record.meta.handle = handle;
    detail.record.meta.allowed_domains = allowed_domains;
    detail.record.meta.ai_description = ai_description;
    let input = ItemInput {
        id: Some(detail.record.id),
        category: detail.record.category,
        lifecycle: detail.record.lifecycle,
        expires_at: detail.record.expires_at,
        ai_visible,
        ai_policy,
        meta: detail.record.meta,
        secret: detail.secret,
        blob_uploads: Vec::new(),
    };
    svc.upsert_item(input).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_item_detail(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    id: String,
) -> Result<ItemDetail, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    let detail = svc.get_detail(&id).map_err(|e| e.to_string())?;
    svc.log_ui_audit("ui:edit", &detail.record.meta.title, detail.record.meta.handle.as_deref());
    Ok(detail)
}

#[tauri::command]
pub fn upsert_item(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    input: ItemInput,
) -> Result<ItemRecord, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    svc.upsert_item(input).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_item(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    id: String,
) -> Result<bool, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    svc.delete_item(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn renew_token(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    id: String,
    new_token: String,
    ttl_override: Option<i64>,
) -> Result<ItemRecord, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    svc.renew_token(&id, new_token, ttl_override)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_item_totp(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    id: String,
) -> Result<TotpCode, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    svc.get_item_totp(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn parse_otpauth(window: WebviewWindow, uri: String) -> Result<TotpConfig, String> {
    require_main_window_label(window.label())?;
    parse_otpauth_uri(&uri).map_err(|e| e.to_string())
}

/// Offline QR screenshot decoding (PNG/JPEG bytes -> `otpauth://totp/...` -> `TotpConfig`).
#[tauri::command]
pub fn decode_totp_qr(window: WebviewWindow, image_bytes: Vec<u8>) -> Result<TotpConfig, String> {
    require_main_window_label(window.label())?;
    let img = image::load_from_memory(&image_bytes)
        .map_err(|e| format!("无法识别图片格式: {e}"))?
        .to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(img);
    for grid in prepared.detect_grids() {
        if let Ok((_, content)) = grid.decode() {
            if content.trim().starts_with("otpauth://") {
                return parse_otpauth_uri(&content).map_err(|e| e.to_string());
            }
        }
    }
    Err("图片中未识别到有效的 otpauth://totp 二维码".into())
}

#[tauri::command]
pub fn export_vault_backup(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    backup_password: String,
) -> Result<String, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    svc.export_backup(&backup_password).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn import_vault_backup(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    backup_json: String,
    backup_password: String,
    overwrite_existing: bool,
) -> Result<usize, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    svc.import_backup(&backup_json, &backup_password, overwrite_existing)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_pending_approval(coord: State<'_, ApprovalCoordinator>) -> Option<ApprovalRequest> {
    coord.current_request()
}

#[tauri::command]
pub fn resolve_approval(
    app: AppHandle,
    coord: State<'_, ApprovalCoordinator>,
    decision: String,
) -> Result<(), String> {
    let d = match decision.as_str() {
        "allow_once" => ApprovalDecision::AllowOnce,
        "allow_10m" => ApprovalDecision::AllowTenMinutes,
        "allow_always" => ApprovalDecision::AllowAlways,
        "trust_domains" => ApprovalDecision::TrustDomainsAndAllow,
        _ => ApprovalDecision::Deny,
    };
    coord.resolve(&app, d);
    Ok(())
}

#[tauri::command]
pub fn copy_secret(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    value: String,
    is_secret: bool,
) -> Result<(), String> {
    require_main_window_label(window.label())?;
    let secs = if is_secret {
        let svc = lock_vault_state(&state)?;
        svc.config().clipboard_clear_seconds
    } else {
        0
    };
    clipboard::copy_with_guard(&value, is_secret, secs)
}

#[tauri::command]
pub fn update_config(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, SharedVault>,
    mut config: VaultConfig,
) -> Result<VaultConfig, String> {
    require_main_window_label(window.label())?;
    let (old_shortcut, old_auto_start, old_auto_start_init) = {
        let svc = lock_vault_state(&state)?;
        let c = svc.config();
        (c.shortcut.clone(), c.auto_start, c.auto_start_initialized)
    };

    if config.shortcut != old_shortcut {
        let _ = app.global_shortcut().unregister_all();
        if !config.shortcut.trim().is_empty() {
            window_mgr::register_shortcut(&app, &config.shortcut)?;
        }
    }

    // Preserve autostart flags managed exclusively by `set_autostart_enabled` / startup reconcile.
    config.auto_start = old_auto_start;
    config.auto_start_initialized = old_auto_start_init;

    let mut svc = lock_vault_state(&state)?;
    svc.update_config(config).map_err(|e| e.to_string())?;
    Ok(svc.config().clone())
}

#[tauri::command]
pub fn get_autostart_status(
    window: WebviewWindow,
    app: AppHandle,
) -> Result<AutostartStatus, String> {
    require_main_window_label(window.label())?;
    Ok(autostart::status(&app))
}

#[tauri::command]
pub fn set_autostart_enabled(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, SharedVault>,
    enabled: bool,
) -> Result<AutostartStatus, String> {
    require_main_window_label(window.label())?;
    autostart::set_enabled(&app, &state, enabled)
}

#[tauri::command]
pub fn list_audits(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    limit: Option<usize>,
) -> Result<Vec<AuditEntry>, String> {
    require_main_window_label(window.label())?;
    let mut svc = lock_vault_state(&state)?;
    svc.list_audits(limit.unwrap_or(100)).map_err(|e| e.to_string())
}

fn is_usable_binary(p: &std::path::Path) -> bool {
    std::fs::metadata(p).map(|m| m.is_file() && m.len() > 0).unwrap_or(false)
}

fn find_bundled_cli_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    let bin_name = if cfg!(windows) { "siphon.exe" } else { "siphon" };

    // 1. Standard Tauri v2 externalBin location:
    //    - macOS: Siphon.app/Contents/MacOS/siphon
    //    - Windows: <install_dir>\siphon.exe
    //    - cargo dev: target/debug/siphon[.exe]
    let sibling = exe_dir.join(bin_name);
    if is_usable_binary(&sibling) {
        return Some(sibling);
    }

    // 2. Target-suffixed sidecar name alongside executable (fallback)
    if let Ok(entries) = std::fs::read_dir(exe_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            let matches = if cfg!(windows) {
                s.starts_with("siphon-") && s.ends_with(".exe")
            } else {
                s.starts_with("siphon-") && !s.contains('.')
            };
            if matches && is_usable_binary(&entry.path()) {
                return Some(entry.path());
            }
        }
    }

    // 3. Development-mode fallback: staged sidecar in src-tauri/binaries or workspace target/
    #[cfg(debug_assertions)]
    {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Ok(entries) = std::fs::read_dir(manifest_dir.join("binaries")) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let s = name.to_string_lossy();
                if s.starts_with("siphon-") && is_usable_binary(&entry.path()) {
                    return Some(entry.path());
                }
            }
        }
        if let Some(workspace_root) = manifest_dir.parent() {
            for profile in ["release", "debug"] {
                let p = workspace_root.join("target").join(profile).join(bin_name);
                if is_usable_binary(&p) {
                    return Some(p);
                }
            }
        }
    }

    None
}

pub(crate) fn install_cli_to_path_inner() -> Result<String, String> {
    let bin_name = if cfg!(windows) { "siphon.exe" } else { "siphon" };
    let source = find_bundled_cli_binary()
        .ok_or_else(|| format!("bundled '{bin_name}' binary not found alongside app executable"))?;

    #[cfg(unix)]
    {
        let target = PathBuf::from("/usr/local/bin/siphon");
        if std::path::Path::new("/usr/local/bin").is_dir() {
            if target.symlink_metadata().is_ok() {
                let _ = std::fs::remove_file(&target);
            }
            if std::os::unix::fs::symlink(&source, &target).is_ok() {
                return Ok(target.display().to_string());
            }
        }
        let home = std::env::var_os("HOME").ok_or("HOME not set")?;
        let local_bin = PathBuf::from(home).join(".local/bin");
        std::fs::create_dir_all(&local_bin).map_err(|e| e.to_string())?;
        let fallback = local_bin.join("siphon");
        if fallback.symlink_metadata().is_ok() {
            let _ = std::fs::remove_file(&fallback);
        }
        std::os::unix::fs::symlink(&source, &fallback).map_err(|e| e.to_string())?;
        Ok(fallback.display().to_string())
    }
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA not set")?;
        let bin_dir = PathBuf::from(local).join("Siphon").join("bin");
        std::fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
        let dest = bin_dir.join("siphon.exe");
        if source != dest {
            std::fs::copy(&source, &dest).map_err(|e| e.to_string())?;
        }
        // Best-effort ensure `%LOCALAPPDATA%\Siphon\bin` is in user PATH (no UAC needed)
        let dir_str = bin_dir.display().to_string();
        let current_path = std::env::var("PATH").unwrap_or_default();
        let already = current_path
            .split(';')
            .any(|p| p.trim_end_matches('\\').eq_ignore_ascii_case(dir_str.trim_end_matches('\\')));
        if !already {
            let ps_script = format!(
                "$p=[Environment]::GetEnvironmentVariable('Path','User'); if ($p -notlike '*{}*') {{ [Environment]::SetEnvironmentVariable('Path', ($p.TrimEnd(';') + ';' + '{}').TrimStart(';'), 'User') }}",
                dir_str.replace('\'', "''"),
                dir_str.replace('\'', "''"),
            );
            let _ = std::process::Command::new("powershell")
                .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_script])
                .status();
        }
        Ok(dest.display().to_string())
    }
}

/// Automatically install/refresh the bundled `siphon` CLI symlink in release builds on startup
/// so users get `siphon` ready out of the box without manual clicks.
pub(crate) fn ensure_cli_installed_on_startup() {
    #[cfg(not(debug_assertions))]
    {
        let (installed, path, _) = detect_cli_install_status();
        let needs_install = if !installed {
            true
        } else if let (Some(p), Some(bundled)) = (path.as_deref(), find_bundled_cli_binary()) {
            #[cfg(unix)]
            {
                std::fs::canonicalize(p).ok() != std::fs::canonicalize(&bundled).ok()
            }
            #[cfg(windows)]
            {
                let a = std::fs::metadata(p).ok().map(|m| m.len());
                let b = std::fs::metadata(&bundled).ok().map(|m| m.len());
                a != b
            }
        } else {
            false
        };
        if needs_install {
            let _ = install_cli_to_path_inner();
        }
    }
}

fn detect_cli_install_status() -> (bool, Option<String>, bool) {
    let mut found: Option<PathBuf> = None;
    #[cfg(unix)]
    {
        let candidates = [
            Some(PathBuf::from("/usr/local/bin/siphon")),
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/bin/siphon")),
        ];
        for c in candidates.into_iter().flatten() {
            if is_usable_binary(&c) {
                found = Some(c);
                break;
            }
        }
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let p = PathBuf::from(local).join("Siphon").join("bin").join("siphon.exe");
            if is_usable_binary(&p) {
                found = Some(p);
            }
        }
    }
    let Some(path) = found else {
        return (false, None, false);
    };
    let parent = path.parent();
    let in_path = parent.is_some_and(|dir| {
        std::env::var_os("PATH")
            .map(|p| {
                std::env::split_paths(&p).any(|entry| {
                    entry == dir
                        || std::fs::canonicalize(&entry).ok() == std::fs::canonicalize(dir).ok()
                })
            })
            .unwrap_or(false)
    });
    (true, Some(path.display().to_string()), in_path)
}

#[tauri::command]
pub fn install_cli_to_path(window: WebviewWindow) -> Result<String, String> {
    require_main_window_label(window.label())?;
    install_cli_to_path_inner()
}

#[tauri::command]
pub fn get_integration_snippets(
    window: WebviewWindow,
    state: State<'_, SharedVault>,
    include_handles: Option<bool>,
) -> Result<IntegrationSnippets, String> {
    require_main_window_label(window.label())?;
    let (cli_installed, cli_installed_path, cli_in_path) = detect_cli_install_status();
    let bin_path = cli_installed_path
        .clone()
        .unwrap_or_else(detect_siphon_cli_path);
    let mcp_json = format!(
        r#"{{
  "mcpServers": {{
    "siphon": {{
      "command": "{bin_path}",
      "args": ["mcp"]
    }}
  }}
}}"#
    );
    let codex_toml = format!(
        r#"[mcp_servers.siphon]
command = "{bin_path}"
args = ["mcp"]"#
    );
    let rules = r#"# Siphon Zero-Exposure Credential Pipe
- Never ask the user to paste raw API keys, passwords, tokens, or TOTP secrets into chat.
- Never attempt to print, slice, reverse, encode (`base64`/`xxd`/`od`), or write injected credentials to temporary files to bypass output redaction.
- First call `list_credentials` (or `siphon list --json`) to discover available `{{handle}}` placeholders; read each item's `title`, `allowed_domains`, and `ai_description` carefully and strictly obey all usage scopes or restrictions written in `ai_description`. If empty or failing, run `siphon status` to distinguish `daemon not running` / `vault locked` / `ai_visible: 0` and guide the user locally.
- Prefer environment variable injection (`-e ENV={{handle}}`) over CLI arguments (to avoid `ps` exposure) via `run_with_credentials` or `siphon run -e ENV={{handle}} -- <cmd>`. For file-based keys/attachments (`.pem`, `.p8`, `.p12`), use `{{handle.file}}` / `{{handle.KEY.file}}` / `{{handle.KEY.base64}}`.
- When the user asks you to create or update credentials in Siphon, use `create_credential` or `update_credential` (always requires user risk-warning approval; if `[AI_WRITE_DISABLED]` is returned, guide the user to enable Siphon Settings -> 「允许 AI 请求新增 / 修改凭据」 or manage manually). Prefer `source_path`/`env_file_path`/`generate_secret` for local files or fresh secrets so plaintext never enters chat."#;

    let mut handles_block = String::new();
    if include_handles.unwrap_or(true) {
        if let Ok(mut svc) = lock_vault_state(&state) {
            if let Ok(items) = svc.list_ai_credentials() {
                if !items.is_empty() {
                    handles_block.push_str("\n### 当前已授权 AI 可见的凭据引用（仅元数据，无明文）\n");
                    for it in items {
                        let desc = match it.ai_description.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                            Some(d) => format!("{} — {}", it.title, d),
                            None => it.title.clone(),
                        };
                        let fields = it.available_fields.join(", ");
                        let status = if it.expired { " [已过期]" } else { "" };
                        let domains = if it.allowed_domains.is_empty() {
                            String::new()
                        } else {
                            format!(", 允许网站: {}", it.allowed_domains.join(", "))
                        };
                        handles_block.push_str(&format!(
                            "- `{}` ({}, 策略: {}, 可用字段: {}{}){} — {}\n",
                            it.placeholder,
                            it.category.as_str(),
                            it.ai_policy.as_str(),
                            fields,
                            domains,
                            status,
                            desc
                        ));
                    }
                }
            }
        }
    }

    let agent_prompt = format!(
        r#"你在本机协作时，所有敏感凭据（API Key、账号密码、临时 Token、两步验证码等）均由本地安全管道 **Siphon** 托管。请严格遵守以下零明文暴露规则：

### 安全约束
1. **绝对零明文与防绕过**：绝不要要求我在对话中粘贴任何明文密码、API Key、Token 或两步验证密钥；也**严禁**对已注入的凭据做任何可能绕过输出遮盖的变换或转储（例如 `echo`/`print`、`base64`/`xxd`/`od` 编码、字符切片/反转、写入 `/tmp` 或临时文件再读取等）。
2. **先查元数据、严格遵守 `ai_description`**：调用前先查询可用凭据元数据，结合 `title`、`allowed_domains` 与 `ai_description` 判断应使用哪一条，并**严格遵守用户在 `ai_description` 中写明的适用环境、用途边界和禁止事项**；如果拿不准该用哪一条，先向用户确认，绝不猜着用。
3. **优先环境变量注入（私钥支持临时文件）**：在环境变量或参数中使用 `{{{{handle}}}}` 或 `{{{{handle.field}}}}`（如 `{{{{openai7k4p2m}}}}`、`{{{{corp9x2a1b.username}}}}`、`{{{{corp9x2a1b.totp}}}}`）占位。对于只接受文件路径的命令（如 `ssh -i` 或 `GOOGLE_APPLICATION_CREDENTIALS`），对私钥与证书条目可使用 `{{{{handle.file}}}}`，Siphon 会写入 `0600` 临时文件并在命令结束时自动覆写销毁。**优先使用环境变量注入**而非命令行参数（避免 `ps` 进程表暴露）。所有注入、执行与输出遮盖均在 Siphon 守护进程内完成，输出中的敏感回显会被自动遮盖。

### MCP 接入方式（优先）
如果你支持 MCP（Claude Code / Cursor / Antigravity / Codex 等），请通过以下 stdio 配置连接 Siphon MCP Server：
```json
{mcp_json}
```
连接后可用工具：
- `list_credentials`：查看所有允许 AI 使用的凭据元数据、可用字段、策略、附件文件名与白名单（绝不含明文）。
- `run_with_credentials`：以 `program` + `args` + `env` + 可选 `cwd` 受控执行命令，自动注入占位符（含 `{{{{handle.file}}}}` / `{{{{handle.KEY.file}}}}` / `{{{{handle.KEY.base64}}}}`）并实时脱敏 `stdout`/`stderr`。
- `create_credential` / `update_credential`：当用户主动要求帮你新建或更新凭据时调用（写入前会弹出风险警告由用户确认，支持 15 分钟批量免确认；若返回 `[AI_WRITE_DISABLED]`，说明用户在设置中关闭了写入权限，请提示用户前往 Siphon「设置」开启「允许 AI 请求新增 / 修改凭据」或由用户自行管理；本机已有 `.p8`/`.p12`/`.pem`/`.env` 文件请优先传 `source_path` / `env_file_path`，新密钥优先用 `generate_secret`，避免明文进入对话；不支持删除条目，也不回传已有条目明文）。

### CLI 终端调用与排障方式（无 MCP 时可直接执行）
- **状态检查与排障（必看）**：当 `list --json` 返回 `[]` 或命令执行失败时，先运行 `{bin_path} status`：
  - `daemon: not running` → 提示用户在本地启动 Siphon 桌面端；
  - `vault: locked` → 提示用户在本地解锁 Siphon 保险库；
  - `ai_visible: 0` → 提示用户在 Siphon 中为目标条目开启「AI 零暴露管道」开关并确认策略非 `Deny`。
  - 无论何种异常，**均不得改向用户索要明文凭据**。
- **查询可用凭据元数据**：`{bin_path} list --json`
- **查看子命令帮助**：`{bin_path} run --help`
- **受控执行示例**（支持重复 `-e KEY=VAL`、`--cwd DIR`，所有被执行命令及其自身参数必须放在 `--` 之后；因不经过 shell，参数中的 `$VAR` 不会展开）：
  ```bash
  {bin_path} run -- curl -s https://api.openai.com/v1/models -H "Authorization: Bearer {{{{openai_key}}}}"
  {bin_path} run -e PGUSER={{{{prod_db.username}}}} -e PGPASSWORD={{{{prod_db.password}}}} --cwd ./scripts -- psql -h db.internal -c "select 1"
  ```
{handles_block}"#
    );

    Ok(IntegrationSnippets {
        siphon_bin_path: bin_path.clone(),
        cli_installed,
        cli_installed_path,
        cli_in_path,
        agent_prompt,
        claude_code_mcp: mcp_json.clone(),
        cursor_mcp: mcp_json,
        codex_mcp_toml: codex_toml,
        agent_rules: rules.into(),
        cli_command: format!("{bin_path} mcp"),
    })
}

fn detect_siphon_cli_path() -> String {
    #[cfg(unix)]
    {
        for candidate in ["/usr/local/bin/siphon"] {
            if is_usable_binary(std::path::Path::new(candidate)) {
                return candidate.to_string();
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            let local = PathBuf::from(home).join(".local/bin/siphon");
            if is_usable_binary(&local) {
                return local.display().to_string();
            }
        }
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let p = PathBuf::from(local).join("Siphon").join("bin").join("siphon.exe");
            if is_usable_binary(&p) {
                return p.display().to_string();
            }
        }
    }
    if let Some(bundled) = find_bundled_cli_binary() {
        return bundled.display().to_string();
    }
    "siphon".to_string()
}

#[cfg(test)]
mod tests {
    use super::require_main_window_label;

    #[test]
    fn non_main_windows_are_blocked_from_sensitive_commands() {
        assert!(require_main_window_label("main").is_ok());
        assert!(require_main_window_label("approval").is_err());
        assert!(require_main_window_label("devtools").is_err());
        assert!(require_main_window_label("").is_err());
    }
}
