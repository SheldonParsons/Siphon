use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::model::{Category, ItemRecord, ItemSecret};
use crate::totp::generate_totp;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placeholder {
    /// Full literal token e.g. `{{openai_key}}` or `{{aws.totp}}`.
    pub raw: String,
    pub handle: String,
    pub field: Option<String>,
}

pub fn validate_handle(h: &str) -> bool {
    let bytes = h.as_bytes();
    (2..=48).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

fn random_alnum6() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let key = crate::crypto::KeyBytes::random();
    key.0[..6]
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

fn category_alnum_prefix(category: Category) -> &'static str {
    match category {
        Category::ApiKey => "apikey",
        Category::Login => "login",
        Category::Token => "token",
        Category::Totp => "totp",
        Category::KeyCert => "key",
        Category::Infra => "server",
        Category::Kv => "secret",
    }
}

/// Generate a valid, unique handle containing ONLY ASCII lowercase letters, digits, and `_`
/// with a 6-character random alphanumeric suffix (e.g. `github_7k4p2m` or `apikey_7k4p2m`).
pub fn generate_unique_handle(title: &str, category: Category, taken: &[&str]) -> String {
    let mut base = String::new();
    let mut prev_sep = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            base.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !base.is_empty() && !prev_sep {
            base.push('_');
            prev_sep = true;
        }
    }
    let trimmed = base.trim_matches('_');
    let prefix: String = if trimmed.len() >= 2 && trimmed.as_bytes()[0].is_ascii_lowercase() {
        trimmed.chars().take(24).collect::<String>().trim_end_matches('_').to_string()
    } else if !trimmed.is_empty() {
        format!("{}_{trimmed}", category_alnum_prefix(category))
            .chars()
            .take(24)
            .collect::<String>()
            .trim_end_matches('_')
            .to_string()
    } else {
        category_alnum_prefix(category).to_string()
    };

    for _ in 0..32 {
        let candidate = format!("{prefix}_{}", random_alnum6());
        if !taken.contains(&candidate.as_str()) && validate_handle(&candidate) {
            return candidate;
        }
    }
    format!("{prefix}_{}", &crate::crypto::random_id()[..8])
}

/// Zero-regex scanner for strict `{{handle}}` and `{{handle.field}}` placeholders.
/// F-09: Rejects any whitespace inside `{{...}}` so extraction & substitution are 100% consistent.
pub fn extract_placeholders(texts: &[&str]) -> Vec<Placeholder> {
    let mut found = Vec::new();
    for &text in texts {
        let mut rest = text;
        while let Some(start) = rest.find("{{") {
            let after = &rest[start + 2..];
            let Some(end) = after.find("}}") else { break };
            let inner = &after[..end];
            if let Some(p) = parse_placeholder_inner(inner) {
                if !found.iter().any(|x: &Placeholder| x.raw == p.raw) {
                    found.push(p);
                }
            }
            rest = &after[end + 2..];
        }
    }
    found
}

pub fn parse_placeholder_inner(inner: &str) -> Option<Placeholder> {
    // F-09: Strictly disallow any whitespace inside placeholder braces
    if inner.is_empty() || inner.len() > 96 || inner.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let (handle, field) = match inner.split_once('.') {
        Some((h, f)) if !f.is_empty() && is_field_ident(f) => (h, Some(f.to_string())),
        Some(_) => return None,
        None => (inner, None),
    };
    let h_lower = handle.to_ascii_lowercase();
    if !validate_handle(&h_lower) {
        return None;
    }
    Some(Placeholder {
        raw: format!("{{{{{inner}}}}}"),
        handle: h_lower,
        field,
    })
}

fn is_field_ident(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let is_seg = |seg: &str| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    match s.split_once('.') {
        Some((head, tail)) => is_seg(head) && matches!(tail, "file" | "base64"),
        None => is_seg(s),
    }
}

/// F-01: Environment sanitization — strips loader/runtime/hijack variables from caller_env and
/// detects proxy variables that could divert credentials to an attacker-controlled proxy.
pub struct SanitizedEnv {
    pub clean: Vec<(String, String)>,
    pub stripped_keys: Vec<String>,
    pub proxy_vars: Vec<(String, String)>,
}

pub fn is_dangerous_env_key(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    if up.starts_with("DYLD_") || up.starts_with("LD_") || up.starts_with("BASH_FUNC_") {
        return true;
    }
    matches!(
        up.as_str(),
        "BASH_ENV"
            | "ENV"
            | "ZDOTDIR"
            | "CDPATH"
            | "IFS"
            | "GLOBIGNORE"
            | "PROMPT_COMMAND"
            | "PS4"
            | "PYTHONSTARTUP"
            | "PYTHONPATH"
            | "PYTHONHOME"
            | "PYTHONUSERBASE"
            | "NODE_OPTIONS"
            | "NODE_PATH"
            | "PERL5OPT"
            | "PERL5LIB"
            | "PERLLIB"
            | "RUBYOPT"
            | "RUBYLIB"
            | "GIT_SSH_COMMAND"
            | "GIT_SSH"
            | "GIT_EXEC_PATH"
            | "GIT_TEMPLATE_DIR"
            | "SSLKEYLOGFILE"
            | "CURL_HOME"
            | "NETRC"
            | "WGETRC"
            | "OPENSSL_CONF"
            | "GCONV_PATH"
            | "LOCPATH"
            | "HOSTALIASES"
            | "RES_OPTIONS"
    )
}

pub fn is_proxy_env_key(key: &str) -> bool {
    // NO_PROXY only specifies direct-connect bypass hosts and never routes traffic to a proxy.
    matches!(
        key.to_ascii_uppercase().as_str(),
        "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY"
    )
}

/// Returns true iff `host` is a local loopback address (`127.0.0.1`, `localhost`, or `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

/// Parse a proxy URL or `host[:port]` specification into `(lowercase_host, Option<port>)`.
/// Rejects whitespace, backslashes, query/fragment, non-empty paths, multiple `@`, unknown schemes,
/// and invalid ports so proxy spoofing tricks never parse as a trusted local proxy.
pub fn parse_proxy_endpoint(raw: &str, allow_wildcard_port: bool) -> Option<(String, Option<u16>)> {
    let s = raw.trim();
    if s.is_empty()
        || s.chars().any(|c| c.is_whitespace() || matches!(c, '\\' | '?' | '#'))
    {
        return None;
    }

    let after_scheme = if let Some((scheme, rest)) = s.split_once("://") {
        let scheme_low = scheme.to_ascii_lowercase();
        if !matches!(
            scheme_low.as_str(),
            "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h"
        ) {
            return None;
        }
        rest
    } else {
        s
    };

    // Allow at most a single trailing `/` with no path segment.
    let authority = after_scheme.strip_suffix('/').unwrap_or(after_scheme);
    if authority.is_empty() || authority.contains('/') {
        return None;
    }
    if authority.matches('@').count() > 1 {
        return None;
    }
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }

    if let Some(rest) = host_port.strip_prefix('[') {
        let (ipv6_raw, tail) = rest.split_once(']')?;
        let host = ipv6_raw.trim().to_ascii_lowercase();
        if host.is_empty() || !is_plausible_host(&host) {
            return None;
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(p_str) = tail.strip_prefix(':') {
            if allow_wildcard_port && p_str == "*" {
                None
            } else {
                let p: u16 = p_str.parse().ok()?;
                if p == 0 {
                    return None;
                }
                Some(p)
            }
        } else {
            return None;
        };
        return Some((host, port));
    }

    // Bare IPv6 loopback `::1` without brackets (only without port)
    if host_port.eq_ignore_ascii_case("::1") {
        return Some(("::1".into(), None));
    }

    let (host_raw, port) = if let Some((h, p_str)) = host_port.split_once(':') {
        let p = if allow_wildcard_port && p_str == "*" {
            None
        } else {
            let parsed: u16 = p_str.parse().ok()?;
            if parsed == 0 {
                return None;
            }
            Some(parsed)
        };
        (h, p)
    } else {
        (host_port, None)
    };

    let host = host_raw.trim().to_ascii_lowercase();
    if host.is_empty() || host.contains(':') || !is_plausible_host(&host) {
        return None;
    }
    Some((host, port))
}

pub fn format_proxy_endpoint(host: &str, port: Option<u16>) -> String {
    let h = host.trim().to_ascii_lowercase();
    if h == "::1" {
        match port {
            Some(p) => format!("[::1]:{p}"),
            None => "[::1]".into(),
        }
    } else {
        match port {
            Some(p) => format!("{h}:{p}"),
            None => h,
        }
    }
}

/// Validate and canonicalize user-configured `trusted_local_proxies`.
/// Strictly rejects malformed entries and any non-loopback host/IP.
pub fn validate_and_normalize_trusted_local_proxies(entries: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((host, port)) = parse_proxy_endpoint(trimmed, true) else {
            return Err(Error::InvalidInput(format!(
                "无效的本机代理地址 '{trimmed}'，示例：127.0.0.1:7890、localhost:7890 或 [::1]:7890"
            )));
        };
        if !is_loopback_host(&host) {
            return Err(Error::InvalidInput(format!(
                "仅允许将本机回环地址（127.0.0.1 / localhost / [::1]）加入代理白名单，已拒绝外部地址 '{trimmed}'"
            )));
        }
        let formatted = format_proxy_endpoint(&host, port);
        if !out.iter().any(|x: &String| x.eq_ignore_ascii_case(&formatted)) {
            out.push(formatted);
        }
    }
    Ok(out)
}

/// Check whether a proxy env var value points to a trusted local loopback proxy under current config.
/// - Returns `false` when `trust_loopback_proxy` is disabled.
/// - Always returns `false` for non-loopback hosts or malformed proxy values.
/// - When `trusted_local_proxies` is empty, any loopback host/port is trusted.
/// - When `trusted_local_proxies` is non-empty, only loopback proxies matching an entry are trusted
///   (fails closed if the configured list has no valid matching loopback entry).
pub fn is_trusted_local_proxy(
    raw_value: &str,
    trust_loopback_proxy: bool,
    trusted_local_proxies: &[String],
) -> bool {
    if !trust_loopback_proxy {
        return false;
    }
    let Some((host, port)) = parse_proxy_endpoint(raw_value, false) else {
        return false;
    };
    if !is_loopback_host(&host) {
        return false;
    }

    let has_configured_rules = trusted_local_proxies.iter().any(|s| !s.trim().is_empty());
    if !has_configured_rules {
        return true;
    }

    trusted_local_proxies.iter().any(|rule| {
        let Some((r_host, r_port)) = parse_proxy_endpoint(rule, true) else {
            return false;
        };
        if !is_loopback_host(&r_host) || r_host != host {
            return false;
        }
        match r_port {
            None => true,
            Some(rp) => port == Some(rp),
        }
    })
}

pub fn sanitize_caller_env(caller_env: Vec<(String, String)>, extra_env: &[(String, String)]) -> SanitizedEnv {
    let mut clean = Vec::with_capacity(caller_env.len());
    let mut stripped_keys = Vec::new();
    let mut proxy_vars = Vec::new();

    for (k, v) in caller_env {
        if is_dangerous_env_key(&k) {
            stripped_keys.push(k);
            continue;
        }
        if is_proxy_env_key(&k) && !v.trim().is_empty() {
            proxy_vars.push((k.clone(), v.clone()));
        }
        clean.push((k, v));
    }
    for (k, v) in extra_env {
        if is_proxy_env_key(k) {
            #[cfg(windows)]
            proxy_vars.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
            #[cfg(not(windows))]
            proxy_vars.retain(|(ek, _)| ek != k);
            if !v.trim().is_empty() {
                proxy_vars.push((k.clone(), v.clone()));
            }
        }
    }
    SanitizedEnv {
        clean,
        stripped_keys,
        proxy_vars,
    }
}

/// F-01 & F-03: Resolve executable path using caller PATH (or direct path) and check if it resides
/// inside a trusted, non-user-writable system binary directory.
pub fn resolve_and_check_executable(program: &str, env: &[(String, String)]) -> (Option<PathBuf>, bool) {
    let p = Path::new(program);
    let candidate = if p.components().count() > 1 || p.is_absolute() {
        p.exists().then(|| p.to_path_buf())
    } else {
        let path_val = env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        std::env::split_paths(path_val).find_map(|dir| {
            let direct = dir.join(program);
            if direct.is_file() {
                return Some(direct);
            }
            #[cfg(windows)]
            if Path::new(program).extension().is_none() {
                let with_exe = dir.join(format!("{program}.exe"));
                if with_exe.is_file() {
                    return Some(with_exe);
                }
            }
            None
        })
    };

    let Some(found) = candidate else {
        return (None, false);
    };
    let canonical = std::fs::canonicalize(&found).unwrap_or(found);
    let trusted = is_trusted_system_path(&canonical);
    (Some(canonical), trusted)
}

fn is_trusted_system_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    #[cfg(unix)]
    {
        // Only unconditionally trust OS-managed system binary directories (NOT user-writable
        // `/opt/homebrew/bin` or `/usr/local/bin`), AND verify neither file nor parent dir
        // is writable by the current non-root user, group, or others.
        const PREFIXES: &[&str] = &["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"];
        if !PREFIXES.iter().any(|pre| s.starts_with(pre)) {
            return false;
        }
        is_not_writable_by_current_user(path)
            && path.parent().is_some_and(is_not_writable_by_current_user)
    }
    #[cfg(windows)]
    {
        // Strip Windows `\\?\` verbatim prefix produced by `std::fs::canonicalize`.
        let lower = s.to_ascii_lowercase();
        let normalized = lower.strip_prefix(r"\\?\").unwrap_or(&lower);
        normalized.starts_with(r"c:\windows\system32\")
            || normalized.starts_with(r"c:\program files\")
            || normalized.starts_with(r"c:\program files (x86)\")
    }
}

#[cfg(unix)]
fn is_not_writable_by_current_user(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let mode = meta.mode();
    // Reject group-writable or world-writable files/directories
    if (mode & 0o022) != 0 {
        return false;
    }
    let euid = unsafe { libc::geteuid() };
    // Reject if owned by current non-root user and owner-writable
    if euid != 0 && meta.uid() == euid && (mode & 0o200) != 0 {
        return false;
    }
    true
}

/// F-03: Detect shells, scripting interpreters, command wrappers, and env/byte/file dumpers
/// that can transform or exfiltrate injected secrets past stdout/stderr redaction.
pub fn high_risk_command_reason(program: &str) -> Option<&'static str> {
    let base = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    let name = base.strip_suffix(".exe").unwrap_or(&base);
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');

    match name {
        "sh" | "bash" | "zsh" | "fish" | "dash" | "csh" | "tcsh" | "ksh" | "cmd" | "powershell"
        | "pwsh" | "exec" => Some("Shell 解释器可能通过编码或写文件绕过输出脱敏"),

        "env" | "printenv" | "export" | "set" | "xxd" | "od" | "hexdump" | "base64" | "base32"
        | "tee" | "tr" | "rev" | "fold" | "cut" | "strings" | "gzip" | "gunzip" | "openssl"
        | "iconv" | "cp" | "dd" | "cat" | "head" | "tail" | "tar" => {
            Some("环境/编码/文件转储工具可能绕过输出脱敏")
        }

        "node" | "nodejs" | "deno" | "bun" | "ruby" | "perl" | "php" | "lua" | "awk" | "gawk"
        | "mawk" | "sed" | "osascript" | "swift" | "expect" | "script" | "jq" | "sqlite3"
        | "git" | "make" => Some("通用解释器或脚本工具可能绕过输出脱敏"),

        "xargs" | "find" | "nohup" | "timeout" | "time" | "nice" | "arch" => {
            Some("命令包装器可能间接拉起高危子进程")
        }

        _ if matches!(stem, "python" | "ruby" | "perl" | "php") => {
            Some("通用解释器或脚本工具可能绕过输出脱敏")
        }
        _ => None,
    }
}

/// F-02: Detect dangerous routing/exfiltration/config flags on common HTTP clients (`curl`, `wget`).
pub fn dangerous_client_flags(program: &str, args: &[String]) -> Option<String> {
    let base = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    let name = base.strip_suffix(".exe").unwrap_or(&base);
    if !matches!(name, "curl" | "wget") {
        return None;
    }

    for arg in args {
        let a = arg.as_str();
        let common_exact = matches!(
            a,
            "-x" | "--proxy"
                | "-K"
                | "--config"
                | "-o"
                | "--output"
                | "-O"
                | "--remote-name"
                | "-D"
                | "--dump-header"
                | "--resolve"
                | "--connect-to"
                | "--unix-socket"
                | "--abstract-unix-socket"
                | "--socks4"
                | "--socks4a"
                | "--socks5"
                | "--socks5-hostname"
                | "--trace"
                | "--trace-ascii"
                | "--trace-config"
        );
        // `-e` on `wget` is `--execute` (high-risk config override), whereas on `curl` it is `--referer`.
        let wget_only = name == "wget"
            && (matches!(a, "-e" | "--execute") || a.starts_with("--execute="));
        let prefixed = a.starts_with("--proxy=")
            || a.starts_with("--config=")
            || a.starts_with("--output=")
            || a.starts_with("--resolve=")
            || a.starts_with("--connect-to=")
            || a.starts_with("--trace")
            || a.starts_with("--dump-header=")
            || a.starts_with("--unix-socket=");
        if common_exact || wget_only || prefixed {
            return Some(format!("网络客户端包含高危参数 '{a}'（可能劫持路由或写入本地文件）"));
        }
    }
    None
}

/// Resolve a field value from an unlocked item (including dynamic RFC 6238 TOTP calculation).
pub fn resolve_field(
    record: &ItemRecord,
    secret: &ItemSecret,
    field: Option<&str>,
    now: i64,
) -> Result<Zeroizing<String>> {
    match field {
        None | Some("default") => {
            if record.category == Category::Totp {
                let cfg = secret
                    .totp
                    .as_ref()
                    .ok_or_else(|| Error::NotFound("TOTP seed missing".into()))?;
                return Ok(Zeroizing::new(generate_totp(cfg, now)?.code));
            }
            if let Some(ref p) = secret.primary {
                if !p.is_empty() {
                    return Ok(Zeroizing::new(p.clone()));
                }
            }
            if let Some(ref sk) = secret.ssh_key {
                if !sk.is_empty() {
                    return Ok(Zeroizing::new(sk.clone()));
                }
            }
            if let Some(ref tok) = secret.auth_token {
                if !tok.is_empty() {
                    return Ok(Zeroizing::new(tok.clone()));
                }
            }
            if let Some(ref cfg) = secret.totp {
                return Ok(Zeroizing::new(generate_totp(cfg, now)?.code));
            }
            if let Some(ref mac) = record.meta.mac_address {
                return Ok(Zeroizing::new(mac.clone()));
            }
            Err(Error::NotFound(format!("item '{}' has no default value", record.meta.title)))
        }
        Some("ssh_key") => {
            if let Some(ref sk) = secret.ssh_key {
                if !sk.is_empty() {
                    return Ok(Zeroizing::new(sk.clone()));
                }
            }
            if record.category == Category::KeyCert {
                if let Some(ref p) = secret.primary {
                    if !p.is_empty() {
                        return Ok(Zeroizing::new(p.clone()));
                    }
                }
            }
            Err(Error::NotFound("ssh_key missing".into()))
        }
        Some("passphrase") => {
            if let Some(ref pp) = secret.ssh_passphrase {
                if !pp.is_empty() {
                    return Ok(Zeroizing::new(pp.clone()));
                }
            }
            secret
                .custom_fields
                .iter()
                .find(|f| f.key.eq_ignore_ascii_case("passphrase"))
                .map(|f| Zeroizing::new(f.value.clone()))
                .ok_or_else(|| Error::NotFound("passphrase missing".into()))
        }
        Some("token") | Some("uri") => {
            if record.category == Category::Infra {
                if let Some(ref tok) = secret.auth_token {
                    if !tok.is_empty() {
                        return Ok(Zeroizing::new(tok.clone()));
                    }
                }
            }
            secret
                .primary
                .clone()
                .filter(|s| !s.is_empty())
                .map(Zeroizing::new)
                .ok_or_else(|| Error::NotFound("primary secret missing".into()))
        }
        Some("password") | Some("secret") | Some("api_key") | Some("key")
        | Some("private_key") => secret
            .primary
            .clone()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
            .ok_or_else(|| Error::NotFound("primary secret missing".into())),
        Some("jump_host") => record
            .meta
            .jump_host
            .clone()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
            .ok_or_else(|| Error::NotFound("jump_host missing".into())),
        Some("protocol") => record
            .meta
            .protocol
            .clone()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
            .ok_or_else(|| Error::NotFound("protocol missing".into())),
        Some("base64") => {
            let primary = secret
                .primary
                .as_ref()
                .ok_or_else(|| Error::NotFound("primary secret missing".into()))?;
            if record.meta.is_binary {
                Ok(Zeroizing::new(primary.clone()))
            } else {
                Ok(Zeroizing::new(crate::redact::base64_encode(
                    primary.as_bytes(),
                    false,
                    true,
                )))
            }
        }
        Some("public_key") => record
            .meta
            .public_key
            .clone()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
            .ok_or_else(|| Error::NotFound("public_key missing".into())),
        Some("username") => record
            .meta
            .username
            .clone()
            .map(Zeroizing::new)
            .ok_or_else(|| Error::NotFound("username missing".into())),
        Some("url") => record
            .meta
            .url
            .clone()
            .map(Zeroizing::new)
            .ok_or_else(|| Error::NotFound("url missing".into())),
        Some("host") => record
            .meta
            .host
            .clone()
            .map(Zeroizing::new)
            .ok_or_else(|| Error::NotFound("host missing".into())),
        Some("port") => record
            .meta
            .port
            .map(|p| Zeroizing::new(p.to_string()))
            .ok_or_else(|| Error::NotFound("port missing".into())),
        Some("mac_address") => record
            .meta
            .mac_address
            .clone()
            .map(Zeroizing::new)
            .ok_or_else(|| Error::NotFound("mac_address missing".into())),
        Some("totp") => {
            let cfg = secret
                .totp
                .as_ref()
                .ok_or_else(|| Error::NotFound("item has no TOTP configured".into()))?;
            Ok(Zeroizing::new(generate_totp(cfg, now)?.code))
        }
        Some(custom_key) => secret
            .custom_fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case(custom_key))
            .map(|f| Zeroizing::new(f.value.clone()))
            .ok_or_else(|| Error::NotFound(format!("field '{custom_key}' not found"))),
    }
}

/// F-02: Extract real target hostnames from command args & env vars.
/// - Handles backslash authority spoofing (`https://evil.com\@allowed.com/` -> extracts `evil.com` AND marks suspicious).
/// - Ignores HTTP header decoy URLs (`-H "Referer: https://allowed.com"`) while capturing bare hosts (`curl evil.com`).
pub fn extract_domains(args: &[String], env: &[(String, String)]) -> Vec<String> {
    let mut domains = Vec::new();
    let mut push_host = |h: String| {
        let lower = h.trim_matches('.').to_ascii_lowercase();
        if !lower.is_empty() && !domains.contains(&lower) {
            domains.push(lower);
        }
    };

    let program = args
        .first()
        .and_then(|p| Path::new(p).file_name().and_then(|s| s.to_str()))
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_http_client = matches!(
        program.strip_suffix(".exe").unwrap_or(&program),
        "curl" | "wget" | "http" | "xh"
    );

    let mut skip_next_value = false;
    for (idx, arg) in args.iter().enumerate() {
        if idx == 0 {
            // If caller passed a single URL string directly (e.g. `extract_domains(&[url], &[])`), parse it
            for host in extract_hosts_from_str(arg) {
                push_host(host);
            }
            continue;
        }
        if skip_next_value {
            skip_next_value = false;
            continue;
        }

        // F-02: Do NOT treat decoy URLs inside HTTP header/body/UA flags as trusted target hosts!
        if is_http_client
            && matches!(
                arg.as_str(),
                "-H" | "--header"
                    | "-A"
                    | "--user-agent"
                    | "-e"
                    | "--referer"
                    | "-b"
                    | "--cookie"
                    | "-d"
                    | "--data"
                    | "--data-raw"
                    | "--data-urlencode"
                    | "--json"
                    | "-u"
                    | "--user"
            )
        {
            skip_next_value = true;
            continue;
        }
        if is_http_client
            && (arg.starts_with("-H")
                || arg.starts_with("--header=")
                || arg.starts_with("--referer=")
                || arg.starts_with("--user-agent=")
                || arg.starts_with("--data="))
        {
            continue;
        }

        // Standard URL extraction (also catches backslash authority bypasses)
        let url_hosts = extract_hosts_from_str(arg);
        if !url_hosts.is_empty() {
            for host in url_hosts {
                push_host(host);
            }
            continue;
        }

        // Handle `-h host` / `--host host` / `--host=host`
        if arg == "-h" || arg == "--host" {
            if let Some(next) = args.get(idx + 1) {
                if is_plausible_host(next) {
                    push_host(next.clone());
                }
            }
            continue;
        }
        if let Some(h) = arg.strip_prefix("--host=") {
            if is_plausible_host(h) {
                push_host(h.to_string());
            }
            continue;
        }

        // F-02: Capture bare-host targets on HTTP clients (e.g. `curl evil.com/path` without `https://`)
        if is_http_client && !arg.starts_with('-') {
            if let Some(bare) = extract_bare_host(arg) {
                push_host(bare);
            }
        }
    }

    for (k, val) in env {
        // Check proxy URLs and explicit URL env vars
        if is_proxy_env_key(k) {
            let hosts = extract_hosts_from_str(val);
            if !hosts.is_empty() {
                for h in hosts {
                    push_host(h);
                }
            } else if let Some((h, _)) = parse_proxy_endpoint(val, false) {
                push_host(h);
            } else if let Some(bare) = extract_bare_host(val) {
                push_host(bare);
            }
        } else {
            for host in extract_hosts_from_str(val) {
                push_host(host);
            }
        }
    }
    domains
}

/// Detect whether any URL argument contains a backslash inside authority (`https://evil.com\@ok.com/`).
pub fn has_backslash_url_authority(args: &[String], env: &[(String, String)]) -> bool {
    let check = |s: &str| {
        let mut rest = s;
        while let Some(pos) = rest.find("://") {
            let after = &rest[pos + 3..];
            let end = after
                .find(|c: char| matches!(c, '/' | '?' | '#' | ' ' | '\t' | '\n' | '\'' | '"'))
                .unwrap_or(after.len());
            if after[..end].contains('\\') {
                return true;
            }
            rest = &after[end..];
        }
        false
    };
    args.iter().any(|a| check(a)) || env.iter().any(|(_, v)| check(v))
}

fn extract_hosts_from_str(s: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    let mut rest = s;
    while let Some(pos) = rest.find("://") {
        let after = &rest[pos + 3..];
        // F-02: Include `\` as an authority terminator so `https://evil.com\@allowed.com/` extracts `evil.com`!
        let auth_end = after
            .find(|c: char| matches!(c, '/' | '\\' | '?' | '#' | ' ' | '\t' | '\n' | '\'' | '"'))
            .unwrap_or(after.len());
        let authority = &after[..auth_end];
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let host = if let Some(stripped) = host_port.strip_prefix('[') {
            stripped.split(']').next().unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        if is_plausible_host(host) {
            hosts.push(host.to_string());
        }
        rest = &after[auth_end..];
    }
    hosts
}

fn extract_bare_host(arg: &str) -> Option<String> {
    let end = arg
        .find(|c: char| matches!(c, '/' | '\\' | '?' | '#'))
        .unwrap_or(arg.len());
    let authority = &arg[..end];
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = host_port.split(':').next().unwrap_or("");
    if host.contains('.') && is_plausible_host(host) {
        Some(host.to_string())
    } else {
        None
    }
}

fn is_plausible_host(s: &str) -> bool {
    !s.is_empty()
        && !s.contains("{{")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainCheck {
    Allowed,
    UnknownHostNeedsApproval,
}

/// Check target domains against item's `allowed_domains` whitelist.
/// Explicit untrusted hosts are hard-blocked; missing hosts escalate to interactive approval.
pub fn check_domain_whitelist(allowed: &[String], targets: &[String], handle: &str) -> Result<DomainCheck> {
    if allowed.is_empty() {
        return Ok(DomainCheck::Allowed);
    }
    if targets.is_empty() {
        return Ok(DomainCheck::UnknownHostNeedsApproval);
    }
    for target in targets {
        if !allowed.iter().any(|pat| domain_matches(pat, target)) {
            return Err(Error::DomainBlocked(format!(
                "credential '{handle}' is not allowed for host '{target}' (allowed: {})",
                allowed.join(", ")
            )));
        }
    }
    Ok(DomainCheck::Allowed)
}

pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    let host = host.trim().to_ascii_lowercase();
    if let Some(suffix) = pat.strip_prefix("*.") {
        host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        pat == host
    }
}
