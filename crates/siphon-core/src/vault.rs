use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::backup;
use crate::crypto::{KeyBytes, now_unix, random_id, sha256_hex};
use crate::db::VaultStore;
use crate::error::{Error, Result};
use crate::ipc::{FrameSender, IpcRequest, IpcResponse};
use crate::keychain;
use crate::model::{
    AiCredentialView, AiPolicy, AuditDecision, AuditEntry, Category, ItemDetail, ItemInput,
    ItemRecord, ItemSecret, MAX_KEY_CERT_BYTES, TotpCode, VaultConfig,
};
use crate::policy::{
    DomainCheck, Placeholder, check_domain_whitelist, dangerous_client_flags, extract_domains,
    extract_placeholders, has_backslash_url_authority, high_risk_command_reason,
    is_dangerous_env_key, resolve_and_check_executable, resolve_field, sanitize_caller_env,
};
use crate::redact::{RedactTarget, Redactor, base64_decode};
use crate::totp::generate_totp;

const GRACE_WINDOW: Duration = Duration::from_secs(600); // 10 minutes
const MAX_SUMMARY_CHARS: usize = 2000;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ApprovalRequest {
    pub source: String,
    pub command_summary: String,
    pub handles: Vec<String>,
    pub target_domains: Vec<String>,
    pub reason: String,
    /// F-11: False for high-risk commands, untrusted paths, proxy overrides, dangerous flags,
    /// or unknown target hosts — UI hides the 10-minute grace button and backend refuses grace caching.
    pub allow_grace: bool,
    /// Non-empty when a `Silent` credential with empty `allowed_domains` makes its first request
    /// to these domain(s) (TOFU). Confirming "Trust domain" persists them into `allowed_domains`.
    pub tofu_domains: Vec<String>,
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

struct UnlockedState {
    dek: KeyBytes,
    records: Vec<ItemRecord>,
    last_activity: Instant,
    grace_until: HashMap<String, Instant>,
}

/// Stateful in-memory vault coordinator owned by the desktop daemon (or tests).
pub struct VaultService {
    store: VaultStore,
    data_dir: PathBuf,
    config: VaultConfig,
    state: Option<UnlockedState>,
    approval_handler: Option<ApprovalHandler>,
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
        })
    }

    pub fn set_approval_handler(&mut self, handler: Box<dyn Fn(&ApprovalRequest) -> ApprovalDecision + Send + Sync>) {
        self.approval_handler = Some(Arc::from(handler));
    }

    pub fn is_initialized(&self) -> Result<bool> {
        self.store.is_initialized()
    }

    pub fn config(&self) -> &VaultConfig {
        &self.config
    }

    pub fn update_config(&mut self, cfg: VaultConfig) -> Result<()> {
        self.store.set_config(&cfg)?;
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
        for id in ids {
            details.push(self.store.get_detail(&dek, &id)?);
        }
        backup::seal_backup(details, backup_password)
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
        let st = self.state.as_mut().ok_or(Error::Locked)?;
        st.last_activity = Instant::now();
        let now = now_unix();
        let audit_id = random_id();

        let mut domain_args = Vec::with_capacity(1 + args.len());
        domain_args.push(program.to_string());
        domain_args.extend(args.iter().cloned());

        // F-01: Distinguish explicit `-e` proxies & remote proxies from passively inherited
        // loopback proxies (e.g. local Clash/Surge on 127.0.0.1). NO_PROXY is excluded because
        // it only configures direct-connect bypass lists and never diverts traffic to a proxy.
        let explicit_proxy_keys: Vec<&str> = env
            .iter()
            .filter(|(k, v)| !v.trim().is_empty() && crate::policy::is_proxy_env_key(k))
            .map(|(k, _)| k.as_str())
            .collect();

        let mut combined_env_for_domains: Vec<(String, String)> = env.to_vec();
        let mut remote_proxy_keys: Vec<String> = Vec::new();
        let mut inherited_loopback_proxy_keys: Vec<String> = Vec::new();
        for (pk, pv) in &sanitized.proxy_vars {
            let hosts = extract_domains(&[], &[(pk.clone(), pv.clone())]);
            let all_loopback = !hosts.is_empty()
                && hosts
                    .iter()
                    .all(|h| matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1"));
            if !all_loopback {
                combined_env_for_domains.push((pk.clone(), pv.clone()));
                remote_proxy_keys.push(pk.clone());
            } else if !explicit_proxy_keys.iter().any(|ek| ek.eq_ignore_ascii_case(pk)) {
                inherited_loopback_proxy_keys.push(pk.clone());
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
        if !explicit_proxy_keys.is_empty() || !remote_proxy_keys.is_empty() {
            let mut keys: Vec<&str> = explicit_proxy_keys.clone();
            for k in &remote_proxy_keys {
                if !keys.iter().any(|x| x.eq_ignore_ascii_case(k)) {
                    keys.push(k.as_str());
                }
            }
            forced_reasons.push(format!(
                "检测到代理环境变量 ({})，可能将流量转发至第三方代理",
                keys.join(", ")
            ));
        }

        let mut involved_handles = Vec::new();
        let mut confirm_handles = Vec::new();
        let mut tofu_handles = Vec::new();
        let mut unknown_host_any = false;
        let mut any_has_domain_whitelist = false;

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

            if !record.meta.allowed_domains.is_empty() {
                any_has_domain_whitelist = true;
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

            // Passively inherited loopback proxies (127.0.0.1 / localhost / ::1) do NOT interrupt
            // trusted domains when `trust_loopback_proxy` is enabled (default).
            let loopback_on_restricted = !trust_loopback_proxy
                && any_has_domain_whitelist
                && !inherited_loopback_proxy_keys.is_empty();
            if loopback_on_restricted
                && !forced_reasons.iter().any(|r| r.contains("本机回环代理"))
            {
                forced_reasons.push(format!(
                    "检测到本机回环代理 ({})，当前条目配置了网站限制，需确认后放行",
                    inherited_loopback_proxy_keys.join(", ")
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
                source: source.to_string(),
                command_summary: command_summary.clone(),
                handles: confirm_handles.clone(),
                target_domains,
                reason,
                allow_grace,
                tofu_domains: tofu_domains.clone(),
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
            if ph.field.as_deref() == Some("file") {
                let raw_bytes = extract_key_raw_bytes(&detail.record, &detail.secret)?;
                let path = if let Some(existing) = ephemeral_by_handle.get(&ph.handle) {
                    existing.clone()
                } else {
                    let created = write_ephemeral_secret_file(
                        &self.data_dir,
                        detail.record.meta.key_filename.as_deref(),
                        &raw_bytes,
                    )?;
                    ephemeral_files.push(created.clone());
                    ephemeral_by_handle.insert(ph.handle.clone(), created.clone());
                    created
                };
                // Redact the underlying key content if the child process echoes it, not the file path.
                if let Some(ref primary) = detail.secret.primary {
                    if !primary.is_empty() {
                        redact_targets.push(RedactTarget {
                            label: ph.handle.clone(),
                            value: primary.clone(),
                            pair_username: None,
                        });
                    }
                }
                replacement_map.insert(ph.raw.clone(), Zeroizing::new(path.display().to_string()));
                continue;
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
            // Non-secret public keys do not need output redaction.
            if ph.field.as_deref() != Some("public_key") {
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
            IpcRequest::ExecCommand { .. } => IpcResponse::Error {
                code: "INTERNAL".into(),
                message: "ExecCommand must be dispatched via dispatch_ipc_stream".into(),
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
/// F-05: Releases `vault.lock()` BEFORE blocking on user approval AND before spawning child process,
/// so GUI / `Status` / `Lock` NEVER deadlock or stall during approval or command execution.
pub fn dispatch_ipc_stream(vault: &Arc<Mutex<VaultService>>, req: IpcRequest, sender: &FrameSender) {
    match req {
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
        let len = meta.len() as usize;
        if len > 0 && len <= MAX_KEY_CERT_BYTES * 2 {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
                let zeros = vec![0u8; len];
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
        }
    }
    let _ = std::fs::remove_file(path);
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
