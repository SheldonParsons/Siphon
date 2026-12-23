use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::ai_write::{build_create_input, build_update_input};
use crate::backup::{self, BackupBlob};
use crate::crypto::{KeyBytes, now_unix, random_id, sha256_hex};
use crate::db::VaultStore;
use crate::error::{Error, Result};
use crate::ipc::{FrameSender, IpcRequest, IpcResponse};
use crate::keychain;
use crate::model::{
    AiCreateCredentialReq, AiCredentialView, AiPolicy, AiUpdateCredentialReq, AiWriteResult,
    AttachmentMeta, AuditDecision, AuditEntry, Category, CustomFieldKind, ItemDetail, ItemInput,
    ItemRecord, ItemSecret, MAX_ATTACHMENT_BYTES, MAX_KEY_CERT_BYTES, TotpCode, VaultConfig,
};
use crate::policy::{
    DomainCheck, Placeholder, check_domain_whitelist, dangerous_client_flags, extract_domains,
    extract_placeholders, has_backslash_url_authority, high_risk_command_reason,
    is_dangerous_env_key, is_loopback_host, is_proxy_env_key, is_trusted_local_proxy,
    parse_proxy_endpoint, resolve_and_check_executable, resolve_field, sanitize_caller_env,
    validate_and_normalize_trusted_local_proxies,
};
use crate::redact::{RedactTarget, Redactor, base64_decode, base64_encode};
use crate::totp::generate_totp;

const GRACE_WINDOW: Duration = Duration::from_secs(600); // 10 minutes (exec)
const WRITE_GRACE_WINDOW: Duration = Duration::from_secs(900); // 15 minutes (AI write batch)
const MAX_SUMMARY_CHARS: usize = 2000;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ApprovalRequest {
    /// `"exec"` for command execution or `"ai_write"` for AI create/update requests.
    pub kind: String,
    pub source: String,
    pub command_summary: String,
    pub handles: Vec<String>,
    pub target_domains: Vec<String>,
    pub reason: String,
    /// F-11: False for high-risk commands, untrusted paths, proxy overrides, dangerous flags,
    /// unknown target hosts, or AI write domain/policy privilege escalations.
    pub allow_grace: bool,
    /// Non-empty when a `Silent` credential with empty `allowed_domains` makes its first request
    /// to these domain(s) (TOFU). Confirming "Trust domain" persists them into `allowed_domains`.
    pub tofu_domains: Vec<String>,
    /// True when `kind == "ai_write"` and AI passed plaintext secret values (shows explicit risk warning).
    pub has_ai_plaintext: bool,
    /// Structured summary lines for `kind == "ai_write"`.
    pub write_details: Vec<String>,
    /// Grace window duration in minutes shown on the approval button (10 for exec, 15 for ai_write).
    pub grace_minutes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    Deny,
    AllowOnce,
    AllowTenMinutes,
    AllowAlways,
    TrustDomainsAndAllow,
}

pub type ApprovalHandler = Arc<dyn Fn(&ApprovalRequest) -> ApprovalDecision + Send + Sync>;
pub type UnlockHandler = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Resolved execution plan kept strictly inside Daemon RAM (zeroized on drop).
/// Any ephemeral key files materialized for `{{handle.file}}` are overwritten with zeroes
/// and unlinked automatically when `PreparedExec` drops.
pub struct PreparedExec {
    pub audit_id: Option<String>,
    pub program: Zeroizing<String>,
    pub args: Vec<Zeroizing<String>>,
    pub env: Vec<(String, Zeroizing<String>)>,
    pub caller_env: Vec<(String, String)>,
    pub cwd: Option<String>,
    pub redactor: Arc<Redactor>,
    pub ephemeral_files: Vec<PathBuf>,
}

impl PreparedExec {
    /// Overwrite with zeroes and unlink all materialized ephemeral key files immediately.
    /// Idempotent (safe to call before sending `ExecDone` and again in `Drop`).
    pub fn wipe_ephemeral_files(&mut self) {
        for path in self.ephemeral_files.drain(..) {
            secure_wipe_file(&path);
        }
    }
}

impl Drop for PreparedExec {
    fn drop(&mut self) {
        self.wipe_ephemeral_files();
    }
}

/// F-05: Two-phase execution plan so `vault.lock()` is released BEFORE blocking on user approval!
pub enum ExecPlan {
    Ready(PreparedExec),
    NeedsApproval {
        request: ApprovalRequest,
        handler: ApprovalHandler,
        pending: PendingExec,
    },
}

pub struct PendingExec {
    audit_id: String,
    source: String,
    command_summary: String,
    program: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    clean_caller_env: Vec<(String, String)>,
    cwd: Option<String>,
    placeholders: Vec<Placeholder>,
    involved_handles: Vec<String>,
    confirm_handles: Vec<String>,
    tofu_handles: Vec<String>,
    tofu_domains: Vec<String>,
    allow_grace: bool,
}

/// Lock-free two-phase plan for AI create/update requests.
pub enum AiWritePlan {
    Done(AiWriteResult),
    NeedsApproval {
        request: ApprovalRequest,
        handler: ApprovalHandler,
        pending: PendingAiWrite,
    },
}

pub struct PendingAiWrite {
    audit_id: String,
    source: String,
    action: String,
    summary: String,
    input: ItemInput,
    allow_grace: bool,
}

struct UnlockedState {
    dek: KeyBytes,
    records: Vec<ItemRecord>,
    last_activity: Instant,
    grace_until: HashMap<String, Instant>,
    write_grace_until: Option<Instant>,
}

/// Stateful in-memory vault coordinator owned by the desktop daemon (or tests).
pub struct VaultService {
    store: VaultStore,
    data_dir: PathBuf,
    config: VaultConfig,
    state: Option<UnlockedState>,
    approval_handler: Option<ApprovalHandler>,
    unlock_handler: Option<UnlockHandler>,
    on_vault_changed: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl VaultService {
    pub fn open(db_path: &Path) -> Result<Self> {
        let store = VaultStore::open(db_path)?;
        let config = store.get_config()?;
        let data_dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        cleanup_stale_ephemeral_dir(&data_dir.join("ephemeral"));
        Ok(Self {
            store,
            data_dir,
            config,
            state: None,
            approval_handler: None,
            unlock_handler: None,
            on_vault_changed: None,
        })
    }

    pub fn set_approval_handler(&mut self, handler: Box<dyn Fn(&ApprovalRequest) -> ApprovalDecision + Send + Sync>) {
        self.approval_handler = Some(Arc::from(handler));
    }

    pub fn set_unlock_handler(&mut self, handler: Box<dyn Fn(&str) -> bool + Send + Sync>) {
        self.unlock_handler = Some(Arc::from(handler));
    }

    pub fn unlock_handler(&self) -> Option<UnlockHandler> {
        self.unlock_handler.clone()
    }

    pub fn set_vault_changed_handler(&mut self, handler: Box<dyn Fn() + Send + Sync>) {
        self.on_vault_changed = Some(Arc::from(handler));
    }

    fn notify_vault_changed(&self) {
        if let Some(ref cb) = self.on_vault_changed {
            cb();
        }
    }

    pub fn is_initialized(&self) -> Result<bool> {
        self.store.is_initialized()
    }

    pub fn config(&self) -> &VaultConfig {
        &self.config
    }

    pub fn update_config(&mut self, mut cfg: VaultConfig) -> Result<()> {
        cfg.trusted_local_proxies =
            validate_and_normalize_trusted_local_proxies(&cfg.trusted_local_proxies)?;
        self.store.set_config(&cfg)?;
        if !cfg.allow_ai_write {
            if let Some(ref mut st) = self.state {
                st.write_grace_until = None;
            }
        }
        if !cfg.keychain_enabled {
            let _ = keychain::delete_dek();
        } else if let Some(ref st) = self.state {
            let _ = keychain::save_dek(&st.dek);
        }
        self.config = cfg;
        Ok(())
    }

    pub fn init(&mut self, password: &str) -> Result<()> {
        let dek = self.store.init_vault(password)?;
        if self.config.keychain_enabled {
            let _ = keychain::save_dek(&dek);
        }
        self.enter_unlocked(dek)
    }

    pub fn unlock_with_password(&mut self, password: &str) -> Result<()> {
        let dek = self.store.unlock_with_password(password)?;
        if self.config.keychain_enabled {
            let _ = keychain::save_dek(&dek);
        }
        self.enter_unlocked(dek)
    }

    pub fn unlock_with_keychain(&mut self) -> Result<bool> {
        if !self.is_initialized()? || !self.config.keychain_enabled {
            return Ok(false);
        }
        let Some(dek) = keychain::load_dek()? else {
            return Ok(false);
        };
        self.enter_unlocked(dek)?;
        Ok(true)
    }

    pub fn lock(&mut self) {
        self.state = None;
    }

    /// Check idle timeout (`0` disables auto-lock completely). Returns true if locked now.
    pub fn check_idle_lock(&mut self) -> bool {
        if self.config.idle_lock_seconds == 0 {
            return false;
        }
        if let Some(ref st) = self.state {
            if st.last_activity.elapsed() >= Duration::from_secs(self.config.idle_lock_seconds) {
                self.lock();
                return true;
            }
        }
        false
    }

    pub fn is_locked(&mut self) -> bool {
        self.check_idle_lock();
        self.state.is_none()
    }

    pub fn list_records(&mut self) -> Result<Vec<ItemRecord>> {
        let st = self.require_unlocked()?;
        Ok(st.records.clone())
    }

    pub fn get_detail(&mut self, id: &str) -> Result<ItemDetail> {
        let dek = self.require_unlocked()?.dek.clone();
        self.store.get_detail(&dek, id)
    }

    /// Lazily decrypt a single attachment blob for an unlocked item after verifying against authenticated metadata.
    pub fn get_blob_bytes(&mut self, item_id: &str, blob_id: &str) -> Result<(AttachmentMeta, Zeroizing<Vec<u8>>)> {
        let st = self.require_unlocked()?;
        let dek = st.dek.clone();
        let att = st
            .records
            .iter()
            .find(|r| r.id == item_id)
            .and_then(|r| r.meta.attachments.iter().find(|a| a.blob_id == blob_id))
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("attachment '{blob_id}' not found")))?;
        let raw = self.store.get_blob(&dek, item_id, &att)?;
        Ok((att, raw))
    }

    pub fn get_item_totp(&mut self, id: &str) -> Result<TotpCode> {
        let detail = self.get_detail(id)?;
        let cfg = detail
            .secret
            .totp
            .as_ref()
            .ok_or_else(|| Error::NotFound("item has no TOTP configured".into()))?;
        generate_totp(cfg, now_unix())
    }

    pub fn upsert_item(&mut self, mut input: ItemInput) -> Result<ItemRecord> {
        enrich_key_cert_meta(&mut input)?;
        self.check_idle_lock();
        let st = self.state.as_mut().ok_or(Error::Locked)?;
        st.last_activity = Instant::now();
        let record = self.store.upsert_item(&st.dek, input, &st.records)?;
        if let Some(slot) = st.records.iter_mut().find(|r| r.id == record.id) {
            *slot = record.clone();
        } else {
            st.records.insert(0, record.clone());
        }
        Ok(record)
    }

    pub fn delete_item(&mut self, id: &str) -> Result<bool> {
        self.check_idle_lock();
        let st = self.state.as_mut().ok_or(Error::Locked)?;
        st.last_activity = Instant::now();
        let deleted = self.store.delete_item(id)?;
        if deleted {
            st.records.retain(|r| r.id != id);
        }
        Ok(deleted)
    }

    pub fn renew_token(&mut self, id: &str, new_token: String, ttl_override: Option<i64>) -> Result<ItemRecord> {
        self.check_idle_lock();
        let st = self.state.as_mut().ok_or(Error::Locked)?;
        st.last_activity = Instant::now();
        let record = self.store.renew_token(&st.dek, id, new_token, ttl_override, &st.records)?;
        if let Some(slot) = st.records.iter_mut().find(|r| r.id == record.id) {
            *slot = record.clone();
        }
        Ok(record)
    }

    pub fn list_ai_credentials(&mut self) -> Result<Vec<AiCredentialView>> {
        let now = now_unix();
        let st = self.require_unlocked()?;
        Ok(st.records.iter().filter_map(|r| r.to_ai_view(now)).collect())
    }

    pub fn list_audits(&mut self, limit: usize) -> Result<Vec<AuditEntry>> {
        let _ = self.require_unlocked()?;
        self.store.list_audits(limit)
    }

    pub fn finalize_audit(&self, id: &str, exit_code: i32, redacted_count: usize) -> Result<()> {
        self.store.finalize_audit(id, exit_code, redacted_count)
    }

    pub fn export_backup(&mut self, backup_password: &str) -> Result<String> {
        let st = self.require_unlocked()?;
        let dek = st.dek.clone();
        let ids: Vec<String> = st.records.iter().map(|r| r.id.clone()).collect();
        let mut details = Vec::with_capacity(ids.len());
        let mut blobs = Vec::new();
        for id in ids {
            let detail = self.store.get_detail(&dek, &id)?;
            for att in &detail.record.meta.attachments {
                let raw = self.store.get_blob(&dek, &detail.record.id, att)?;
                blobs.push(BackupBlob {
                    item_id: detail.record.id.clone(),
                    blob_id: att.blob_id.clone(),
                    filename: att.filename.clone(),
                    is_binary: att.is_binary,
                    data_base64: base64_encode(&raw, false, true),
                });
            }
            details.push(detail);
        }
        backup::seal_backup(details, blobs, backup_password)
    }

    pub fn import_backup(&mut self, backup_json: &str, backup_password: &str, overwrite_existing: bool) -> Result<usize> {
        self.check_idle_lock();
        if self.state.is_none() {
            return Err(Error::Locked);
        }
        let items = backup::open_backup(backup_json, backup_password)?;
        let mut imported = 0usize;
        for mut item in items {
            let existing_by_id = item.id.as_deref().and_then(|id| {
                self.state.as_ref().and_then(|s| s.records.iter().find(|r| r.id == id).map(|r| r.id.clone()))
            });
            let existing_by_handle = item.meta.handle.as_deref().and_then(|h| {
                self.state.as_ref().and_then(|s| s.records.iter().find(|r| r.meta.handle.as_deref() == Some(h)).map(|r| r.id.clone()))
            });
            if let Some(target_id) = existing_by_id.or(existing_by_handle) {
                if !overwrite_existing {
                    continue;
                }
                if item.id.as_deref() != Some(target_id.as_str()) {
                    remap_item_blob_ids(&mut item);
                }
                item.id = Some(target_id);
            }
            self.upsert_item(item)?;
            imported += 1;
        }
        Ok(imported)
    }

    /// Phase 1 (called under brief vault lock): Validate policies, sanitize env, check domains &
    /// high-risk commands. Returns either `Ready(PreparedExec)` or `NeedsApproval` so the caller
    /// releases the lock BEFORE blocking on user confirmation (F-05).
    pub fn evaluate_exec(
        &mut self,
        source: &str,
        program: &str,
        args: &[String],
        env: &[(String, String)],
        caller_env: Vec<(String, String)>,
        cwd: Option<String>,
    ) -> Result<ExecPlan> {
        // F-01: Reject explicitly injected dangerous loader/runtime env vars AND explicit PATH override
        for (k, _) in env {
            if is_dangerous_env_key(k) || k.eq_ignore_ascii_case("PATH") {
                return Err(Error::PolicyDenied(format!(
                    "environment variable '{k}' is blocked for security"
                )));
            }
        }
        let sanitized = sanitize_caller_env(caller_env, env);

        let mut scan_refs: Vec<&str> = Vec::with_capacity(1 + args.len() + env.len());
        scan_refs.push(program);
        for a in args {
            scan_refs.push(a);
        }
        for (_, v) in env {
            scan_refs.push(v);
        }
        let placeholders = extract_placeholders(&scan_refs);

        if placeholders.is_empty() {
            return Ok(ExecPlan::Ready(PreparedExec {
                audit_id: None,
                program: Zeroizing::new(program.to_string()),
                args: args.iter().map(|s| Zeroizing::new(s.clone())).collect(),
                env: env.iter().map(|(k, v)| (k.clone(), Zeroizing::new(v.clone()))).collect(),
                caller_env: sanitized.clean,
                cwd,
                redactor: Arc::new(Redactor::new(&[])),
                ephemeral_files: Vec::new(),
            }));
        }

        self.check_idle_lock();
        let guard_high_risk = self.config.guard_high_risk_commands;
        let trust_loopback_proxy = self.config.trust_loopback_proxy;
        let trusted_local_proxies = self.config.trusted_local_proxies.clone();
        let st = self.state.as_mut().ok_or(Error::Locked)?;
        st.last_activity = Instant::now();
        let now = now_unix();
        let audit_id = random_id();

        let mut domain_args = Vec::with_capacity(1 + args.len());
        domain_args.push(program.to_string());
        domain_args.extend(args.iter().cloned());

        // F-01: Distinguish trusted local loopback proxies (e.g. Clash/Surge on 127.0.0.1:7890,
        // localhost, or [::1]) from untrusted local ports and external third-party proxies.
        // NO_PROXY is excluded by `is_proxy_env_key` because it only configures direct-connect
        // bypass lists and never diverts traffic to a proxy.
        let mut combined_env_for_domains: Vec<(String, String)> = env
            .iter()
            .filter(|(k, v)| {
                !(is_proxy_env_key(k)
                    && !v.trim().is_empty()
                    && parse_proxy_endpoint(v, false).is_some_and(|(h, _)| is_loopback_host(&h)))
            })
            .cloned()
            .collect();
        let mut untrusted_remote_proxy_keys: Vec<String> = Vec::new();
        let mut untrusted_loopback_proxy_keys: Vec<String> = Vec::new();
        for (pk, pv) in &sanitized.proxy_vars {
            if is_trusted_local_proxy(pv, trust_loopback_proxy, &trusted_local_proxies) {
                continue;
            }
            let is_loopback =
                parse_proxy_endpoint(pv, false).is_some_and(|(h, _)| is_loopback_host(&h));
            if is_loopback {
                if !untrusted_loopback_proxy_keys
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(pk))
                {
                    untrusted_loopback_proxy_keys.push(pk.clone());
                }
            } else {
                combined_env_for_domains.push((pk.clone(), pv.clone()));
                if !untrusted_remote_proxy_keys
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(pk))
                {
                    untrusted_remote_proxy_keys.push(pk.clone());
                }
            }
        }

        let target_domains = extract_domains(&domain_args, &combined_env_for_domains);
        let command_summary = format_summary(program, args, env);

        // F-02: Hard-block backslash authority spoofing (`https://evil.com\@allowed.com/`)
        if has_backslash_url_authority(&domain_args, &combined_env_for_domains) {
            let handles: Vec<String> = placeholders.iter().map(|p| p.handle.clone()).collect();
            self.log_audit(&audit_id, source, &command_summary, &handles, AuditDecision::DomainBlocked);
            return Err(Error::DomainBlocked(
                "suspicious backslash in URL authority rejected".into(),
            ));
        }

        // F-01: Merge explicit `-e PATH=...` overrides into effective PATH before resolving executable
        // so `-e PATH=/tmp/evil` cannot hijack binary resolution, and execute canonical path (no TOCTOU).
        let mut effective_env_for_exec = sanitized.clean.clone();
        for (k, v) in env {
            if k.eq_ignore_ascii_case("PATH") {
                effective_env_for_exec.retain(|(ek, _)| !ek.eq_ignore_ascii_case("PATH"));
                effective_env_for_exec.push((k.clone(), v.clone()));
            }
        }
        let (resolved_path, trusted_dir) = resolve_and_check_executable(program, &effective_env_for_exec);
        let exec_program = if extract_placeholders(&[program]).is_empty() {
            resolved_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| program.to_string())
        } else {
            program.to_string()
        };

        // F-01 / F-02 / F-03: Collect forced-confirmation risk reasons (all disallow 10-min grace!)
        let mut forced_reasons: Vec<String> = Vec::new();
        if guard_high_risk {
            if let Some(reason) = high_risk_command_reason(&exec_program)
                .or_else(|| high_risk_command_reason(program))
            {
                forced_reasons.push(format!("高危命令 '{program}'：{reason}"));
            }
            if let Some(flag_reason) = dangerous_client_flags(&exec_program, args)
                .or_else(|| dangerous_client_flags(program, args))
            {
                forced_reasons.push(flag_reason);
            }
            if !trusted_dir {
                let p_disp = resolved_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| program.to_string());
                forced_reasons.push(format!("非受信系统目录可执行文件 ({p_disp})，禁止静默放行"));
            }
        }
        if !untrusted_remote_proxy_keys.is_empty() {
            forced_reasons.push(format!(
                "检测到外部代理环境变量 ({})，可能将流量转发至第三方代理",
                untrusted_remote_proxy_keys.join(", ")
            ));
        }
        if !untrusted_loopback_proxy_keys.is_empty() {
            if !trust_loopback_proxy {
                forced_reasons.push(format!(
                    "检测到本机回环代理 ({})，当前未开启「信任本机回环代理」，需确认后放行",
                    untrusted_loopback_proxy_keys.join(", ")
                ));
            } else {
                forced_reasons.push(format!(
                    "检测到未在白名单中的本机代理 ({})，需确认后放行",
                    untrusted_loopback_proxy_keys.join(", ")
                ));
            }
        }

        let mut involved_handles = Vec::new();
        let mut confirm_handles = Vec::new();
        let mut tofu_handles = Vec::new();
        let mut unknown_host_any = false;

        for ph in &placeholders {
            let record_opt = st
                .records
                .iter()
                .find(|r| r.meta.handle.as_deref() == Some(ph.handle.as_str()));

            // F-07: Anti-enumeration — return identical NotFound error for nonexistent AND private (`!ai_visible`) handles!
            let Some(record) = record_opt else {
                return Err(Error::NotFound(format!("credential '{}' is unavailable", ph.handle)));
            };
            if !record.ai_visible {
                self.log_audit(&audit_id, source, &command_summary, &[ph.handle.clone()], AuditDecision::Denied);
                return Err(Error::NotFound(format!("credential '{}' is unavailable", ph.handle)));
            }
            if record.ai_policy == AiPolicy::Deny {
                self.log_audit(&audit_id, source, &command_summary, &[ph.handle.clone()], AuditDecision::Denied);
                return Err(Error::PolicyDenied(format!(
                    "credential '{}' is denied for AI execution",
                    ph.handle
                )));
            }
            if let Some(exp) = record.expires_at {
                if exp <= now {
                    self.log_audit(&audit_id, source, &command_summary, &[ph.handle.clone()], AuditDecision::Denied);
                    return Err(Error::PolicyDenied(format!(
                        "credential '{}' has expired",
                        ph.handle
                    )));
                }
            }

            let domain_check = match check_domain_whitelist(&record.meta.allowed_domains, &target_domains, &ph.handle) {
                Ok(c) => c,
                Err(e) => {
                    self.log_audit(&audit_id, source, &command_summary, &[ph.handle.clone()], AuditDecision::DomainBlocked);
                    return Err(e);
                }
            };

            let unknown_host = domain_check == DomainCheck::UnknownHostNeedsApproval;
            if unknown_host {
                unknown_host_any = true;
                forced_reasons.push(format!(
                    "'{}' 配置了域名白名单 ({})，但命令中未检测到显式目标域名",
                    ph.handle,
                    record.meta.allowed_domains.join(", ")
                ));
            }

            // P1 TOFU: First time a `Silent` credential with empty `allowed_domains` accesses an
            // explicit target domain, ask once so user can trust & persist that domain forever.
            let needs_tofu = record.ai_policy == AiPolicy::Silent
                && record.meta.allowed_domains.is_empty()
                && !target_domains.is_empty();
            if needs_tofu && !tofu_handles.contains(&ph.handle) {
                tofu_handles.push(ph.handle.clone());
            }

            let forced = unknown_host || !forced_reasons.is_empty();
            if record.ai_policy == AiPolicy::Confirm || needs_tofu || forced {
                let in_grace = !forced
                    && !needs_tofu
                    && st
                        .grace_until
                        .get(&ph.handle)
                        .is_some_and(|until| Instant::now() < *until);
                if !in_grace && !confirm_handles.contains(&ph.handle) {
                    confirm_handles.push(ph.handle.clone());
                }
            }
            if !involved_handles.contains(&ph.handle) {
                involved_handles.push(ph.handle.clone());
            }
        }

        let allow_grace = forced_reasons.is_empty() && !unknown_host_any;
        let tofu_domains = if allow_grace && !tofu_handles.is_empty() {
            target_domains.clone()
        } else {
            Vec::new()
        };

        if !confirm_handles.is_empty() {
            let Some(handler) = self.approval_handler.clone() else {
                self.log_audit(&audit_id, source, &command_summary, &involved_handles, AuditDecision::Denied);
                return Err(Error::ApprovalRequired(format!(
                    "credential(s) [{}] require interactive confirmation in Siphon desktop app",
                    confirm_handles.join(", ")
                )));
            };
            let reason = if !forced_reasons.is_empty() {
                forced_reasons.join("；")
            } else if !tofu_domains.is_empty() {
                format!(
                    "首次访问 {}，点击信任后将自动记住，后续相同域名只会提醒这一次、不再询问",
                    tofu_domains.join(", ")
                )
            } else {
                "条目策略要求人工确认".into()
            };
            let request = ApprovalRequest {
                kind: "exec".into(),
                source: source.to_string(),
                command_summary: command_summary.clone(),
                handles: confirm_handles.clone(),
                target_domains,
                reason,
                allow_grace,
                tofu_domains: tofu_domains.clone(),
                has_ai_plaintext: false,
                write_details: Vec::new(),
                grace_minutes: 10,
            };
            let pending = PendingExec {
                audit_id,
                source: source.to_string(),
                command_summary,
                program: exec_program,
                args: args.to_vec(),
                env: env.to_vec(),
                clean_caller_env: sanitized.clean,
                cwd,
                placeholders,
                involved_handles,
                confirm_handles,
                tofu_handles,
                tofu_domains,
                allow_grace,
            };
            return Ok(ExecPlan::NeedsApproval {
                request,
                handler,
                pending,
            });
        }

        // All Silent & safe -> decrypt immediately (using canonical verified exec_program)
        let prepared = self.materialize_exec(
            audit_id,
            source,
            &command_summary,
            &exec_program,
            args,
            env,
            sanitized.clean,
            cwd,
            &placeholders,
            &involved_handles,
        )?;
        Ok(ExecPlan::Ready(prepared))
    }

    /// Phase 2 (called after lock-free approval returns): Re-acquire lock, verify vault is still
    /// unlocked & policies still permit execution, honor `allow_grace`, and decrypt on-demand.
    pub fn complete_approved_exec(
        &mut self,
        pending: PendingExec,
        decision: ApprovalDecision,
    ) -> Result<PreparedExec> {
        match decision {
            ApprovalDecision::Deny => {
                self.log_audit(
                    &pending.audit_id,
                    &pending.source,
                    &pending.command_summary,
                    &pending.involved_handles,
                    AuditDecision::Denied,
                );
                return Err(Error::PolicyDenied("request rejected by user".into()));
            }
            ApprovalDecision::AllowOnce => {}
            ApprovalDecision::AllowTenMinutes => {
                // F-11: Strictly refuse to cache 10-min grace if `allow_grace == false`
                if pending.allow_grace {
                    self.check_idle_lock();
                    if let Some(st) = self.state.as_mut() {
                        let until = Instant::now() + GRACE_WINDOW;
                        for h in &pending.confirm_handles {
                            st.grace_until.insert(h.clone(), until);
                        }
                    }
                }
            }
            ApprovalDecision::AllowAlways => {
                // Permanently switch confirmed item(s) to Silent ONLY when `allow_grace == true` (F-11).
                if pending.allow_grace {
                    self.check_idle_lock();
                    if let Some(st) = self.state.as_mut() {
                        let dek = st.dek.clone();
                        let snapshot = st.records.clone();
                        let targets: Vec<String> = snapshot
                            .iter()
                            .filter(|r| {
                                r.ai_policy == AiPolicy::Confirm
                                    && r.meta
                                        .handle
                                        .as_deref()
                                        .is_some_and(|h| pending.confirm_handles.iter().any(|c| c == h))
                            })
                            .map(|r| r.id.clone())
                            .collect();
                        for id in targets {
                            if let Ok(detail) = self.store.get_detail(&dek, &id) {
                                let input = ItemInput {
                                    id: Some(detail.record.id),
                                    category: detail.record.category,
                                    lifecycle: detail.record.lifecycle,
                                    expires_at: detail.record.expires_at,
                                    ai_visible: true,
                                    ai_policy: AiPolicy::Silent,
                                    meta: detail.record.meta,
                                    secret: detail.secret,
                                    blob_uploads: Vec::new(),
                                };
                                if let Ok(updated) = self.store.upsert_item(&dek, input, &st.records) {
                                    if let Some(slot) = st.records.iter_mut().find(|r| r.id == updated.id) {
                                        *slot = updated;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ApprovalDecision::TrustDomainsAndAllow => {
                // P1 TOFU: Persist trusted domain(s) into `allowed_domains` ONLY when `allow_grace == true`.
                if pending.allow_grace && !pending.tofu_domains.is_empty() {
                    self.check_idle_lock();
                    if let Some(st) = self.state.as_mut() {
                        let dek = st.dek.clone();
                        let snapshot = st.records.clone();
                        let targets: Vec<String> = snapshot
                            .iter()
                            .filter(|r| {
                                r.meta
                                    .handle
                                    .as_deref()
                                    .is_some_and(|h| pending.tofu_handles.iter().any(|c| c == h))
                            })
                            .map(|r| r.id.clone())
                            .collect();
                        for id in targets {
                            if let Ok(mut detail) = self.store.get_detail(&dek, &id) {
                                for d in &pending.tofu_domains {
                                    if !detail.record.meta.allowed_domains.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                                        detail.record.meta.allowed_domains.push(d.clone());
                                    }
                                }
                                let input = ItemInput {
                                    id: Some(detail.record.id),
                                    category: detail.record.category,
                                    lifecycle: detail.record.lifecycle,
                                    expires_at: detail.record.expires_at,
                                    ai_visible: detail.record.ai_visible,
                                    ai_policy: detail.record.ai_policy,
                                    meta: detail.record.meta,
                                    secret: detail.secret,
                                    blob_uploads: Vec::new(),
                                };
                                if let Ok(updated) = self.store.upsert_item(&dek, input, &st.records) {
                                    if let Some(slot) = st.records.iter_mut().find(|r| r.id == updated.id) {
                                        *slot = updated;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        self.materialize_exec(
            pending.audit_id,
            &pending.source,
            &pending.command_summary,
            &pending.program,
            &pending.args,
            &pending.env,
            pending.clean_caller_env,
            pending.cwd,
            &pending.placeholders,
            &pending.involved_handles,
        )
    }

    /// Convenience synchronous helper for direct unit tests (runs Phase 1 + Phase 2 in one call).
    pub fn prepare_exec(
        &mut self,
        source: &str,
        program: &str,
        args: &[String],
        env: &[(String, String)],
        caller_env: Vec<(String, String)>,
        cwd: Option<String>,
    ) -> Result<PreparedExec> {
        match self.evaluate_exec(source, program, args, env, caller_env, cwd)? {
            ExecPlan::Ready(p) => Ok(p),
            ExecPlan::NeedsApproval {
                request,
                handler,
                pending,
            } => {
                let decision = handler(&request);
                self.complete_approved_exec(pending, decision)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn materialize_exec(
        &mut self,
        audit_id: String,
        source: &str,
        command_summary: &str,
        program: &str,
        args: &[String],
        env: &[(String, String)],
        clean_caller_env: Vec<(String, String)>,
        cwd: Option<String>,
        placeholders: &[Placeholder],
        involved_handles: &[String],
    ) -> Result<PreparedExec> {
        self.check_idle_lock();
        let st = self.state.as_mut().ok_or(Error::Locked)?;
        st.last_activity = Instant::now();
        let now = now_unix();
        let dek = st.dek.clone();

        let mut replacement_map: HashMap<String, Zeroizing<String>> = HashMap::with_capacity(placeholders.len());
        let mut redact_targets: Vec<RedactTarget> = Vec::with_capacity(placeholders.len());
        let mut ephemeral_files: Vec<PathBuf> = Vec::new();
        let mut ephemeral_by_handle: HashMap<String, PathBuf> = HashMap::new();

        for ph in placeholders {
            let record = st
                .records
                .iter()
                .find(|r| r.meta.handle.as_deref() == Some(ph.handle.as_str()) && r.ai_visible)
                .ok_or_else(|| Error::NotFound(format!("credential '{}' is unavailable", ph.handle)))?;
            if record.ai_policy == AiPolicy::Deny {
                return Err(Error::PolicyDenied(format!("credential '{}' is denied for AI execution", ph.handle)));
            }
            if let Some(exp) = record.expires_at {
                if exp <= now {
                    return Err(Error::PolicyDenied(format!("credential '{}' has expired", ph.handle)));
                }
            }

            let detail = self.store.get_detail(&dek, &record.id)?;

            // Case 1: Top-level `{{handle.file}}` (KeyCert primary OR Infra ssh_key)
            if ph.field.as_deref() == Some("file") {
                let (raw_bytes, filename_hint, redact_text) = if detail.record.category == Category::Infra
                    && detail.secret.ssh_key.as_deref().is_some_and(|s| !s.is_empty())
                {
                    let sk = detail.secret.ssh_key.as_deref().unwrap_or("");
                    (
                        Zeroizing::new(sk.as_bytes().to_vec()),
                        detail
                            .record
                            .meta
                            .ssh_key_filename
                            .as_deref()
                            .or(Some("id_key.pem")),
                        Some(sk.to_string()),
                    )
                } else {
                    (
                        extract_key_raw_bytes(&detail.record, &detail.secret)?,
                        detail.record.meta.key_filename.as_deref(),
                        detail.secret.primary.clone(),
                    )
                };
                let cache_key = format!("{}::file", ph.handle);
                let path = if let Some(existing) = ephemeral_by_handle.get(&cache_key) {
                    existing.clone()
                } else {
                    let created = write_ephemeral_secret_file(
                        &self.data_dir,
                        filename_hint,
                        &raw_bytes,
                    )?;
                    ephemeral_files.push(created.clone());
                    ephemeral_by_handle.insert(cache_key, created.clone());
                    created
                };
                // Redact the underlying key content if the child process echoes it, not the file path.
                if let Some(txt) = redact_text {
                    if !txt.is_empty() {
                        redact_targets.push(RedactTarget {
                            label: ph.handle.clone(),
                            value: txt,
                            pair_username: None,
                        });
                    }
                }
                replacement_map.insert(ph.raw.clone(), Zeroizing::new(path.display().to_string()));
                continue;
            }

            // Case 2: Dotted modifier `{{handle.<FIELD>.file}}` or `{{handle.<FIELD>.base64}}`
            if let Some((target_key, modifier)) = ph.field.as_deref().and_then(|f| f.split_once('.')) {
                let matched_att = detail.record.meta.attachments.iter().find(|a| {
                    a.field_key
                        .as_deref()
                        .is_some_and(|fk| fk.eq_ignore_ascii_case(target_key))
                        || a.alias
                            .as_deref()
                            .is_some_and(|al| al.eq_ignore_ascii_case(target_key))
                });

                let (raw_bytes, filename_hint, is_secret_target): (Zeroizing<Vec<u8>>, Option<&str>, bool) =
                    if let Some(att) = matched_att {
                        if !att.ai_accessible {
                            return Err(Error::PolicyDenied(format!(
                                "attachment '{}' on '{}' is disabled for AI access",
                                att.filename, ph.handle
                            )));
                        }
                        let raw = self.store.get_blob(&dek, &detail.record.id, att)?;
                        let is_sec = detail
                            .secret
                            .custom_fields
                            .iter()
                            .find(|cf| cf.blob_id.as_deref() == Some(att.blob_id.as_str()))
                            .map(|cf| cf.is_secret)
                            .unwrap_or(true);
                        (raw, Some(att.filename.as_str()), is_sec)
                    } else if let Some(cf) = detail
                        .secret
                        .custom_fields
                        .iter()
                        .find(|cf| cf.key.eq_ignore_ascii_case(target_key) && cf.kind != CustomFieldKind::File)
                    {
                        (Zeroizing::new(cf.value.as_bytes().to_vec()), Some(cf.key.as_str()), cf.is_secret)
                    } else {
                        return Err(Error::NotFound(format!(
                            "field or attachment '{target_key}' not found on '{}'",
                            ph.handle
                        )));
                    };

                let label = format!("{}.{target_key}", ph.handle);
                if modifier == "file" {
                    let cache_key = format!("{}::{}::file", ph.handle, target_key.to_ascii_lowercase());
                    let path = if let Some(existing) = ephemeral_by_handle.get(&cache_key) {
                        existing.clone()
                    } else {
                        let created = write_ephemeral_secret_file(
                            &self.data_dir,
                            filename_hint,
                            &raw_bytes,
                        )?;
                        ephemeral_files.push(created.clone());
                        ephemeral_by_handle.insert(cache_key, created.clone());
                        created
                    };
                    if is_secret_target {
                        if let Ok(utf8) = std::str::from_utf8(&raw_bytes) {
                            if !utf8.is_empty() && utf8.len() <= 256 * 1024 {
                                redact_targets.push(RedactTarget {
                                    label: label.clone(),
                                    value: utf8.to_string(),
                                    pair_username: None,
                                });
                            }
                        } else if raw_bytes.len() <= 64 * 1024 {
                            redact_targets.push(RedactTarget {
                                label: label.clone(),
                                value: base64_encode(&raw_bytes, false, true),
                                pair_username: None,
                            });
                        }
                    }
                    replacement_map.insert(ph.raw.clone(), Zeroizing::new(path.display().to_string()));
                    continue;
                } else if modifier == "base64" {
                    let encoded = Zeroizing::new(base64_encode(&raw_bytes, false, true));
                    if is_secret_target {
                        if encoded.len() <= 256 * 1024 {
                            redact_targets.push(RedactTarget {
                                label: label.clone(),
                                value: encoded.to_string(),
                                pair_username: None,
                            });
                        }
                        if let Ok(utf8) = std::str::from_utf8(&raw_bytes) {
                            if !utf8.is_empty() && utf8.len() <= 256 * 1024 {
                                redact_targets.push(RedactTarget {
                                    label,
                                    value: utf8.to_string(),
                                    pair_username: None,
                                });
                            }
                        }
                    }
                    replacement_map.insert(ph.raw.clone(), encoded);
                    continue;
                }
            }

            // Case 3: Guard against bare `{{handle.<FILE_FIELD>}}` without `.file` / `.base64`
            if let Some(ref fkey) = ph.field {
                if detail
                    .secret
                    .custom_fields
                    .iter()
                    .any(|cf| cf.key.eq_ignore_ascii_case(fkey) && cf.kind == CustomFieldKind::File)
                {
                    return Err(Error::InvalidInput(format!(
                        "field '{fkey}' is a file attachment; use '{{{{{}.{fkey}.file}}}}' or '{{{{{}.{fkey}.base64}}}}'",
                        ph.handle, ph.handle
                    )));
                }
            }

            let val = resolve_field(&detail.record, &detail.secret, ph.field.as_deref(), now)?;
            let label = match &ph.field {
                Some(f) => format!("{}.{f}", ph.handle),
                None => ph.handle.clone(),
            };
            let pair_username = match ph.field.as_deref() {
                None | Some("default") | Some("password") => detail.record.meta.username.clone(),
                _ => None,
            };
            // Non-secret public keys and non-secret custom fields do not need output redaction.
            let is_non_secret_custom = ph.field.as_deref().is_some_and(|fk| {
                detail
                    .secret
                    .custom_fields
                    .iter()
                    .find(|cf| cf.key.eq_ignore_ascii_case(fk))
                    .is_some_and(|cf| !cf.is_secret)
            });
            if !matches!(
                ph.field.as_deref(),
                Some("public_key") | Some("username") | Some("host") | Some("port") | Some("url") | Some("jump_host") | Some("protocol")
            ) && !is_non_secret_custom
            {
                redact_targets.push(RedactTarget {
                    label,
                    value: val.to_string(),
                    pair_username,
                });
            }
            replacement_map.insert(ph.raw.clone(), val);
        }

        let redactor = Arc::new(Redactor::new(&redact_targets));
        let resolved_program = substitute_single_pass(program, &replacement_map);
        let mut resolved_args: Vec<Zeroizing<String>> = args
            .iter()
            .map(|a| substitute_single_pass(a, &replacement_map))
            .collect();
        // P1: Prepend `-q` as the VERY FIRST argument to `curl` so `~/.curlrc` is always ignored
        // (prevents same-user `~/.curlrc` proxy/dump-header injection attacks).
        let base_prog = Path::new(resolved_program.as_str())
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(base_prog.as_str(), "curl" | "curl.exe")
            && resolved_args.first().map(|a| a.as_str()) != Some("-q")
        {
            resolved_args.insert(0, Zeroizing::new("-q".into()));
        }
        let resolved_env = env
            .iter()
            .map(|(k, v)| (k.clone(), substitute_single_pass(v, &replacement_map)))
            .collect();

        self.log_audit(&audit_id, source, command_summary, involved_handles, AuditDecision::Allowed);
        Ok(PreparedExec {
            audit_id: Some(audit_id),
            program: resolved_program,
            args: resolved_args,
            env: resolved_env,
            caller_env: clean_caller_env,
            cwd,
            redactor,
            ephemeral_files,
        })
    }

    /// Phase 1 for AI-initiated credential creation (lock-free approval handshake).
    pub fn evaluate_ai_create(&mut self, source: &str, req: AiCreateCredentialReq) -> Result<AiWritePlan> {
        if !self.config.allow_ai_write {
            return Err(Error::AiWriteDisabled(
                "AI credential creation/editing is disabled in Siphon settings. Ask the user to open Siphon -> 设置 -> 开启「允许 AI 请求新增 / 修改凭据」, or manage the credential manually in Siphon.".into(),
            ));
        }
        self.check_idle_lock();
        let write_grace_active = self
            .state
            .as_ref()
            .ok_or(Error::Locked)?
            .write_grace_until
            .is_some_and(|u| u > Instant::now());

        let prep = build_create_input(&req)?;
        let audit_id = random_id();
        let summary = format!("ai_create: {} ({})", prep.input.meta.title, prep.input.category.as_str());

        if write_grace_active {
            let result = self.commit_ai_write(&audit_id, source, "created", &summary, prep.input)?;
            return Ok(AiWritePlan::Done(result));
        }

        let Some(handler) = self.approval_handler.clone() else {
            self.log_audit(&audit_id, source, &summary, &[], AuditDecision::Denied);
            return Err(Error::ApprovalRequired(
                "AI credential creation requires interactive approval in Siphon desktop".into(),
            ));
        };

        let request = ApprovalRequest {
            kind: "ai_write".into(),
            source: source.to_string(),
            command_summary: format!("新建条目：{}", prep.input.meta.title),
            handles: Vec::new(),
            target_domains: prep.input.meta.allowed_domains.clone(),
            reason: if prep.has_ai_plaintext {
                "允许 AI 助手新建此条目意味着本次传入的明文内容已被 AI 知晓（可能留在对话记录中）。高敏凭据建议拒绝并在 Siphon 内自行录入。".into()
            } else {
                "AI 请求新建条目（仅包含元信息、本机文件直接加密导入或本地随机生成密钥，未传入明文）。".into()
            },
            allow_grace: true,
            tofu_domains: Vec::new(),
            has_ai_plaintext: prep.has_ai_plaintext,
            write_details: prep.summary_lines,
            grace_minutes: 15,
        };
        let pending = PendingAiWrite {
            audit_id,
            source: source.to_string(),
            action: "created".into(),
            summary,
            input: prep.input,
            allow_grace: true,
        };
        Ok(AiWritePlan::NeedsApproval {
            request,
            handler,
            pending,
        })
    }

    /// Phase 1 for AI-initiated credential update (existing AI-visible items only).
    /// Expanding `allowed_domains` or escalating `ai_policy` ALWAYS forces individual confirmation
    /// and ignores the 15-minute batch write grace window.
    pub fn evaluate_ai_update(&mut self, source: &str, req: AiUpdateCredentialReq) -> Result<AiWritePlan> {
        if !self.config.allow_ai_write {
            return Err(Error::AiWriteDisabled(
                "AI credential creation/editing is disabled in Siphon settings. Ask the user to open Siphon -> 设置 -> 开启「允许 AI 请求新增 / 修改凭据」, or manage the credential manually in Siphon.".into(),
            ));
        }
        self.check_idle_lock();
        let (dek, target_id, write_grace_active) = {
            let st = self.state.as_mut().ok_or(Error::Locked)?;
            st.last_activity = Instant::now();
            let handle_lower = req.handle.trim().to_ascii_lowercase();
            // F-07: Never allow modifying private (!ai_visible) items; uniform error prevents enumeration.
            let rec = st
                .records
                .iter()
                .find(|r| r.ai_visible && r.meta.handle.as_deref() == Some(handle_lower.as_str()))
                .ok_or_else(|| Error::NotFound(format!("credential '{}' is unavailable", req.handle)))?;
            (
                st.dek.clone(),
                rec.id.clone(),
                st.write_grace_until.is_some_and(|u| u > Instant::now()),
            )
        };

        let existing = self.store.get_detail(&dek, &target_id)?;
        let handle_disp = existing
            .record
            .meta
            .handle
            .clone()
            .unwrap_or_else(|| req.handle.clone());
        let prep = build_update_input(existing, &req)?;
        let audit_id = random_id();
        let summary = format!("ai_update: {} ({{{{{handle_disp}}}}})", prep.input.meta.title);
        let allow_grace = !prep.escalates_privilege;

        if write_grace_active && allow_grace {
            let result = self.commit_ai_write(&audit_id, source, "updated", &summary, prep.input)?;
            return Ok(AiWritePlan::Done(result));
        }

        let Some(handler) = self.approval_handler.clone() else {
            self.log_audit(&audit_id, source, &summary, &[handle_disp], AuditDecision::Denied);
            return Err(Error::ApprovalRequired(
                "AI credential update requires interactive approval in Siphon desktop".into(),
            ));
        };

        let reason = if prep.escalates_privilege {
            "安全提示：此操作涉及放宽已有条目的允许域名白名单或提权为「自动允许」，必须由你单独确认（不可使用 15 分钟免确认）。".into()
        } else if prep.has_ai_plaintext {
            "允许 AI 助手修改此条目意味着本次传入的明文内容已被 AI 知晓（可能留在对话记录中）。高敏凭据建议拒绝并在 Siphon 内自行修改。".into()
        } else {
            "AI 请求修改已有条目的非敏感信息、本机文件或本地生成密钥（旧密码明文不会暴露给 AI）。".into()
        };

        let request = ApprovalRequest {
            kind: "ai_write".into(),
            source: source.to_string(),
            command_summary: format!("修改条目：{}", prep.input.meta.title),
            handles: vec![handle_disp],
            target_domains: prep.input.meta.allowed_domains.clone(),
            reason,
            allow_grace,
            tofu_domains: Vec::new(),
            has_ai_plaintext: prep.has_ai_plaintext,
            write_details: prep.summary_lines,
            grace_minutes: 15,
        };
        let pending = PendingAiWrite {
            audit_id,
            source: source.to_string(),
            action: "updated".into(),
            summary,
            input: prep.input,
            allow_grace,
        };
        Ok(AiWritePlan::NeedsApproval {
            request,
            handler,
            pending,
        })
    }

    /// Phase 2 for AI-initiated create/update after interactive approval returns.
    pub fn complete_ai_write(
        &mut self,
        pending: PendingAiWrite,
        decision: ApprovalDecision,
    ) -> Result<AiWriteResult> {
        if !self.config.allow_ai_write {
            return Err(Error::AiWriteDisabled(
                "AI credential creation/editing was disabled in Siphon settings".into(),
            ));
        }
        match decision {
            ApprovalDecision::Deny => {
                let handles = pending
                    .input
                    .meta
                    .handle
                    .clone()
                    .map(|h| vec![h])
                    .unwrap_or_default();
                self.log_audit(
                    &pending.audit_id,
                    &pending.source,
                    &pending.summary,
                    &handles,
                    AuditDecision::Denied,
                );
                Err(Error::PolicyDenied(
                    "user denied AI credential write permission; ask the user to manage this credential manually in Siphon".into(),
                ))
            }
            ApprovalDecision::AllowTenMinutes => {
                if pending.allow_grace {
                    if let Some(st) = self.state.as_mut() {
                        st.write_grace_until = Some(Instant::now() + WRITE_GRACE_WINDOW);
                    }
                }
                self.commit_ai_write(
                    &pending.audit_id,
                    &pending.source,
                    &pending.action,
                    &pending.summary,
                    pending.input,
                )
            }
            ApprovalDecision::AllowOnce
            | ApprovalDecision::AllowAlways
            | ApprovalDecision::TrustDomainsAndAllow => self.commit_ai_write(
                &pending.audit_id,
                &pending.source,
                &pending.action,
                &pending.summary,
                pending.input,
            ),
        }
    }

    fn commit_ai_write(
        &mut self,
        audit_id: &str,
        source: &str,
        action: &str,
        summary: &str,
        input: ItemInput,
    ) -> Result<AiWriteResult> {
        let record = self.upsert_item(input)?;
        let handle = record.meta.handle.clone().unwrap_or_default();
        let handles = if handle.is_empty() {
            Vec::new()
        } else {
            vec![handle.clone()]
        };
        self.log_audit(audit_id, source, summary, &handles, AuditDecision::Allowed);
        self.notify_vault_changed();
        let view = record.to_ai_view(now_unix());
        Ok(AiWriteResult {
            action: action.to_string(),
            handle: handle.clone(),
            placeholder: if handle.is_empty() {
                String::new()
            } else {
                format!("{{{{{handle}}}}}")
            },
            title: record.meta.title.clone(),
            category: record.category,
            ai_policy: record.ai_policy,
            available_fields: view.map(|v| v.available_fields).unwrap_or_default(),
            allowed_domains: record.meta.allowed_domains.clone(),
            ai_description: record.meta.ai_description.clone(),
        })
    }

    pub fn handle_simple_ipc(&mut self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::Pong,
            IpcRequest::Status => {
                let locked = self.is_locked();
                let (item_count, ai_visible_count) = match &self.state {
                    Some(st) => (
                        st.records.len(),
                        st.records.iter().filter(|r| r.ai_visible && r.meta.handle.is_some()).count(),
                    ),
                    None => (0, 0),
                };
                IpcResponse::Status {
                    locked,
                    item_count,
                    ai_visible_count,
                    idle_lock_seconds: self.config.idle_lock_seconds,
                }
            }
            IpcRequest::Lock => {
                self.lock();
                IpcResponse::Ok
            }
            IpcRequest::ListCredentials => match self.list_ai_credentials() {
                Ok(items) => IpcResponse::Credentials { items },
                Err(e) => IpcResponse::from_err(&e),
            },
            IpcRequest::ExecCommand { .. }
            | IpcRequest::CreateCredential { .. }
            | IpcRequest::UpdateCredential { .. } => IpcResponse::Error {
                code: "INTERNAL".into(),
                message: "streaming/approval IPC requests must be dispatched via dispatch_ipc_stream".into(),
            },
        }
    }

    fn log_audit(
        &self,
        id: &str,
        source: &str,
        command_summary: &str,
        handles: &[String],
        decision: AuditDecision,
    ) {
        let _ = self.store.insert_audit(&AuditEntry {
            id: id.to_string(),
            timestamp: now_unix(),
            source: source.to_string(),
            command_summary: command_summary.to_string(),
            handles: handles.to_vec(),
            decision,
            redacted_count: 0,
            exit_code: None,
        });
    }

    /// Record an interactive UI secret access (reveal / copy / edit) in `audit_logs`.
    pub fn log_ui_audit(&self, action: &str, item_title: &str, handle: Option<&str>) {
        let handles = handle.map(|h| vec![h.to_string()]).unwrap_or_default();
        self.log_audit(
            &random_id(),
            action,
            &format!("{action}: {item_title}"),
            &handles,
            AuditDecision::Allowed,
        );
    }

    fn enter_unlocked(&mut self, dek: KeyBytes) -> Result<()> {
        // P0: Load strictly authenticated rows; NEVER auto-heal or synthesize handles for
        // anomalous `ai_visible=true` rows with empty handles (reject/ignore exposure instead).
        let records = self.store.list_records(&dek)?;

        self.state = Some(UnlockedState {
            dek,
            records,
            last_activity: Instant::now(),
            grace_until: HashMap::new(),
            write_grace_until: None,
        });
        Ok(())
    }

    fn require_unlocked(&mut self) -> Result<&UnlockedState> {
        self.check_idle_lock();
        let st = self.state.as_mut().ok_or(Error::Locked)?;
        st.last_activity = Instant::now();
        Ok(st)
    }
}

/// Top-level IPC handler used by both the Tauri daemon and E2E tests.
/// F-05: Releases `vault.lock()` BEFORE blocking on user unlock/approval AND before spawning
/// child processes, so GUI / `Status` / `Lock` NEVER deadlock or stall during prompts.
pub fn dispatch_ipc_stream(vault: &Arc<Mutex<VaultService>>, req: IpcRequest, sender: &FrameSender) {
    // On-demand unlock wakeup: if the vault is initialized & locked (e.g. after silent autostart),
    // wake the interactive unlock UI lock-free for credential/exec/write requests, while keeping
    // Ping / Status / Lock strictly non-interactive.
    let unlock_reason: Option<(&str, bool)> = match &req {
        IpcRequest::ListCredentials => Some(("AI 助手正在查询可用凭据列表，解锁后将自动继续", false)),
        IpcRequest::ExecCommand { .. } => Some(("AI 助手 / CLI 正在请求注入凭据，解锁后将自动继续", false)),
        IpcRequest::CreateCredential { .. } => Some(("AI 助手正在请求新建凭据，解锁后将进入风险确认", true)),
        IpcRequest::UpdateCredential { .. } => Some(("AI 助手正在请求更新凭据，解锁后将进入风险确认", true)),
        IpcRequest::Ping | IpcRequest::Status | IpcRequest::Lock => None,
    };
    if let Some((reason, requires_ai_write)) = unlock_reason {
        let maybe_handler = {
            if let Ok(mut guard) = vault.lock() {
                if guard.is_locked()
                    && guard.is_initialized().unwrap_or(false)
                    && (!requires_ai_write || guard.config().allow_ai_write)
                {
                    guard.unlock_handler()
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(handler) = maybe_handler {
            // Completely lock-free wait while user unlocks via Touch ID / Windows Hello / password
            let _ = handler(reason);
        }
    }

    match req {
        IpcRequest::CreateCredential { source, req } => {
            dispatch_ai_write(vault, sender, |guard| guard.evaluate_ai_create(&source, req));
        }
        IpcRequest::UpdateCredential { source, req } => {
            dispatch_ai_write(vault, sender, |guard| guard.evaluate_ai_update(&source, req));
        }
        IpcRequest::ExecCommand {
            source,
            program,
            args,
            env,
            caller_env,
            cwd,
        } => {
            // Phase 1: Evaluate under short lock
            let plan = {
                let Ok(mut guard) = vault.lock() else {
                    let _ = sender.send(&IpcResponse::Error {
                        code: "INTERNAL".into(),
                        message: "vault lock poisoned".into(),
                    });
                    return;
                };
                guard.evaluate_exec(&source, &program, &args, &env, caller_env, cwd)
            };

            // Lock is DROPPED here!
            let mut prepared = match plan {
                Ok(ExecPlan::Ready(p)) => p,
                Ok(ExecPlan::NeedsApproval {
                    request,
                    handler,
                    pending,
                }) => {
                    // Wait for interactive approval COMPLETELY LOCK-FREE
                    let decision = handler(&request);
                    // Phase 2: Re-acquire lock briefly to re-verify vault state & decrypt
                    let completed = {
                        let Ok(mut guard) = vault.lock() else {
                            let _ = sender.send(&IpcResponse::Error {
                                code: "INTERNAL".into(),
                                message: "vault lock poisoned".into(),
                            });
                            return;
                        };
                        guard.complete_approved_exec(pending, decision)
                    };
                    match completed {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = sender.send(&IpcResponse::from_err(&e));
                            return;
                        }
                    }
                }
                Err(e) => {
                    let _ = sender.send(&IpcResponse::from_err(&e));
                    return;
                }
            };

            let start = Instant::now();
            let mut cmd = Command::new(prepared.program.as_str());
            for a in &prepared.args {
                cmd.arg(a.as_str());
            }
            if !prepared.caller_env.is_empty() {
                cmd.env_clear();
                for (k, v) in &prepared.caller_env {
                    cmd.env(k, v);
                }
            }
            for (k, v) in &prepared.env {
                cmd.env(k, v.as_str());
            }
            if let Some(ref dir) = prepared.cwd {
                cmd.current_dir(dir);
            }
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    prepared.wipe_ephemeral_files();
                    let (safe_msg, _) = prepared.redactor.redact_str(&e.to_string());
                    let _ = sender.send(&IpcResponse::Error {
                        code: "SPAWN_ERROR".into(),
                        message: format!("failed to spawn command: {safe_msg}"),
                    });
                    return;
                }
            };

            let child_out = child.stdout.take().unwrap();
            let child_err = child.stderr.take().unwrap();
            let r1 = prepared.redactor.clone();
            let s1 = sender.clone();
            let t_out = std::thread::spawn(move || pump_to_ipc(child_out, &r1, s1, false));

            let r2 = prepared.redactor.clone();
            let s2 = sender.clone();
            let t_err = std::thread::spawn(move || pump_to_ipc(child_err, &r2, s2, true));

            let exit_code = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
            let redacted_count = t_out.join().unwrap_or(0) + t_err.join().unwrap_or(0);

            // Security: Wipe & unlink all ephemeral key files BEFORE sending ExecDone to CLI
            // so the file is already 100% gone the instant the CLI command exits.
            prepared.wipe_ephemeral_files();

            if let Some(ref audit_id) = prepared.audit_id {
                if let Ok(guard) = vault.lock() {
                    let _ = guard.finalize_audit(audit_id, exit_code, redacted_count);
                }
            }

            let _ = sender.send(&IpcResponse::ExecDone {
                exit_code,
                redacted_count,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }
        other => {
            let resp = match vault.lock() {
                Ok(mut guard) => guard.handle_simple_ipc(other),
                Err(_) => IpcResponse::Error {
                    code: "INTERNAL".into(),
                    message: "vault lock poisoned".into(),
                },
            };
            let _ = sender.send(&resp);
        }
    }
}

fn dispatch_ai_write<F>(vault: &Arc<Mutex<VaultService>>, sender: &FrameSender, evaluate: F)
where
    F: FnOnce(&mut VaultService) -> Result<AiWritePlan>,
{
    let plan = {
        let Ok(mut guard) = vault.lock() else {
            let _ = sender.send(&IpcResponse::Error {
                code: "INTERNAL".into(),
                message: "vault lock poisoned".into(),
            });
            return;
        };
        evaluate(&mut guard)
    };

    // Lock is DROPPED before blocking on interactive user approval (F-05)
    let result = match plan {
        Ok(AiWritePlan::Done(res)) => Ok(res),
        Ok(AiWritePlan::NeedsApproval {
            request,
            handler,
            pending,
        }) => {
            let decision = handler(&request);
            let Ok(mut guard) = vault.lock() else {
                let _ = sender.send(&IpcResponse::Error {
                    code: "INTERNAL".into(),
                    message: "vault lock poisoned".into(),
                });
                return;
            };
            guard.complete_ai_write(pending, decision)
        }
        Err(e) => Err(e),
    };

    match result {
        Ok(res) => {
            let _ = sender.send(&IpcResponse::CredentialWritten { result: res });
        }
        Err(e) => {
            let _ = sender.send(&IpcResponse::from_err(&e));
        }
    }
}

struct IpcChunkWriter {
    sender: FrameSender,
    is_stderr: bool,
}

impl Write for IpcChunkWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !buf.is_empty() {
            let msg = if self.is_stderr {
                IpcResponse::StderrChunk { data: buf.to_vec() }
            } else {
                IpcResponse::StdoutChunk { data: buf.to_vec() }
            };
            self.sender.send(&msg).map_err(io::Error::other)?;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

fn pump_to_ipc<R: Read>(mut reader: R, redactor: &Redactor, sender: FrameSender, is_stderr: bool) -> usize {
    let mut buf = [0u8; 4096];
    let mut stream = redactor.stream(IpcChunkWriter { sender, is_stderr });
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        if stream.write_chunk(&buf[..n]).is_err() {
            break;
        }
    }
    stream.finish().unwrap_or(0)
}

/// F-08: Single-pass placeholder substitution into a `Zeroizing<String>`.
/// Guarantees that if credential A's value contains `{{B}}`, it is NEVER expanded a second time.
pub fn substitute_single_pass(
    input: &str,
    replacements: &HashMap<String, Zeroizing<String>>,
) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(input.len()));
    let mut rest = input;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("}}") {
            let token = &rest[start..start + 2 + end + 2];
            if let Some(val) = replacements.get(token) {
                out.push_str(val.as_str());
            } else {
                out.push_str(token);
            }
            rest = &after_open[end + 2..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

/// F-04: UTF-8 char-boundary-safe summary builder (never panics on multi-byte CJK/emoji).
pub fn format_summary(program: &str, args: &[String], env: &[(String, String)]) -> String {
    let mut s = String::new();
    for (k, v) in env {
        s.push_str(k);
        s.push('=');
        s.push_str(v);
        s.push(' ');
    }
    s.push_str(program);
    for a in args {
        s.push(' ');
        s.push_str(a);
    }
    truncate_utf8(&s, MAX_SUMMARY_CHARS)
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    let mut iter = s.char_indices();
    match iter.nth(max_chars) {
        Some((byte_idx, _)) => format!("{}...", &s[..byte_idx]),
        None => s.to_string(),
    }
}

/// Extract exact raw bytes for a key/certificate item (UTF-8 verbatim for text keys,
/// decoded binary bytes for `is_binary == true` such as `.p12`/`.pfx`/`.keystore`).
pub fn extract_key_raw_bytes(record: &ItemRecord, secret: &ItemSecret) -> Result<Zeroizing<Vec<u8>>> {
    let primary = secret
        .primary
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::NotFound("primary key content missing".into()))?;
    if record.meta.is_binary {
        let decoded = base64_decode(primary)
            .map_err(|e| Error::InvalidInput(format!("invalid base64 key payload: {e}")))?;
        Ok(Zeroizing::new(decoded))
    } else {
        Ok(Zeroizing::new(primary.as_bytes().to_vec()))
    }
}

/// Sanitize a filename to its bare basename without path separators or control chars.
pub fn sanitize_key_filename(name: &str) -> Option<String> {
    let base = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)?;
    let clean: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .take(120)
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        None
    } else {
        Some(clean)
    }
}

fn detect_key_format(text: &str, filename: Option<&str>, is_binary: bool) -> String {
    if is_binary {
        if let Some(ext) = filename.and_then(|f| Path::new(f).extension()).and_then(|e| e.to_str()) {
            return match ext.to_ascii_lowercase().as_str() {
                "p12" | "pfx" => format!("PKCS#12 (.{})", ext.to_ascii_lowercase()),
                "jks" | "keystore" => format!("Keystore (.{})", ext.to_ascii_lowercase()),
                "der" => "DER Certificate (.der)".into(),
                other => format!("Binary (.{other})"),
            };
        }
        return "Binary Key".into();
    }
    let head = text.trim_start();
    if head.contains("BEGIN OPENSSH PRIVATE KEY") {
        "OpenSSH Private Key".into()
    } else if head.contains("BEGIN RSA PRIVATE KEY") {
        "RSA Private Key".into()
    } else if head.contains("BEGIN EC PRIVATE KEY") {
        "EC Private Key".into()
    } else if head.contains("BEGIN ENCRYPTED PRIVATE KEY") {
        "Encrypted PKCS#8 Key".into()
    } else if head.contains("BEGIN PRIVATE KEY") {
        "PKCS#8 Private Key".into()
    } else if head.contains("BEGIN PGP PRIVATE KEY BLOCK") {
        "PGP Private Key".into()
    } else if head.contains("BEGIN CERTIFICATE") {
        "X.509 Certificate".into()
    } else if head.starts_with("untrusted comment:") {
        "Minisign / Tauri Key".into()
    } else if head.starts_with('{') && head.contains("\"private_key\"") {
        "Service Account JSON".into()
    } else if head.starts_with("apiVersion:") && head.contains("clusters:") {
        "Kubeconfig".into()
    } else {
        "Private Key".into()
    }
}

fn enrich_key_cert_meta(input: &mut ItemInput) -> Result<()> {
    if let Some(ref fname) = input.meta.key_filename {
        input.meta.key_filename = sanitize_key_filename(fname);
    }
    if input.category != Category::KeyCert {
        return Ok(());
    }
    let Some(ref primary) = input.secret.primary else {
        return Ok(());
    };
    if primary.is_empty() {
        return Ok(());
    }

    let raw: Zeroizing<Vec<u8>> = if input.meta.is_binary {
        let decoded = base64_decode(primary)
            .map_err(|e| Error::InvalidInput(format!("invalid base64 binary key: {e}")))?;
        Zeroizing::new(decoded)
    } else {
        Zeroizing::new(primary.as_bytes().to_vec())
    };

    if raw.len() > MAX_KEY_CERT_BYTES {
        return Err(Error::InvalidInput(format!(
            "key/certificate exceeds max size of {} KB",
            MAX_KEY_CERT_BYTES / 1024
        )));
    }

    input.meta.key_bytes = Some(raw.len());
    input.meta.key_lines = if input.meta.is_binary {
        None
    } else {
        Some(primary.lines().count().max(1))
    };
    let digest = sha256_hex(&raw);
    input.meta.key_fingerprint = Some(format!("SHA256:{}", &digest[..16]));
    if input.meta.key_format.as_deref().map(str::trim).unwrap_or("").is_empty() {
        input.meta.key_format = Some(detect_key_format(
            primary,
            input.meta.key_filename.as_deref(),
            input.meta.is_binary,
        ));
    }
    Ok(())
}

fn write_ephemeral_secret_file(
    data_dir: &Path,
    filename_hint: Option<&str>,
    raw_bytes: &[u8],
) -> Result<PathBuf> {
    let eph_dir = data_dir.join("ephemeral");
    std::fs::create_dir_all(&eph_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&eph_dir, std::fs::Permissions::from_mode(0o700));
    }

    let ext = filename_hint
        .and_then(|f| Path::new(f).extension())
        .and_then(|e| e.to_str())
        .filter(|e| !e.is_empty() && e.len() <= 8 && e.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();

    let name = format!("siphon-{}{ext}", &random_id()[..16]);
    let path = eph_dir.join(name);

    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    file.write_all(raw_bytes)?;
    file.flush()?;
    Ok(path)
}

fn secure_wipe_file(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        let mut remaining = meta.len() as usize;
        if remaining > 0 && remaining <= MAX_ATTACHMENT_BYTES + 4096 {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
                let zeros = [0u8; 64 * 1024];
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len());
                    if f.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk;
                }
                let _ = f.sync_all();
            }
        }
    }
    let _ = std::fs::remove_file(path);
}

fn remap_item_blob_ids(item: &mut ItemInput) {
    let mut map: HashMap<String, String> = HashMap::new();
    for att in &mut item.meta.attachments {
        let new_id = random_id();
        map.insert(att.blob_id.clone(), new_id.clone());
        att.blob_id = new_id;
    }
    for cf in &mut item.secret.custom_fields {
        if let Some(ref bid) = cf.blob_id {
            if let Some(new_id) = map.get(bid) {
                cf.blob_id = Some(new_id.clone());
            }
        }
    }
    for up in &mut item.blob_uploads {
        if let Some(new_id) = map.get(&up.blob_id) {
            up.blob_id = new_id.clone();
        }
    }
}

fn cleanup_stale_ephemeral_dir(eph_dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(eph_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                secure_wipe_file(&p);
            }
        }
    }
}
