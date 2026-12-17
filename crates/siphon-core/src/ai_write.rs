use std::path::{Path, PathBuf};

use crate::crypto::{KeyBytes, hex_encode, now_unix, random_id};
use crate::error::{Error, Result};
use crate::model::{
    AiCreateCredentialReq, AiPolicy, AiUpdateCredentialReq, AiWriteFieldInput, AttachmentMeta,
    BlobUpload, Category, CustomField, CustomFieldKind, ItemDetail, ItemInput, ItemMeta,
    ItemSecret, Lifecycle, MAX_ATTACHMENT_BYTES, TotpAlgorithm, TotpConfig,
};
use crate::redact::base64_encode;
use crate::totp::parse_otpauth_uri;
use crate::vault::sanitize_key_filename;

const BINARY_EXTS: &[&str] = &[
    "p12",
    "pfx",
    "jks",
    "keystore",
    "der",
    "bin",
    "kdbx",
    "pdf",
    "png",
    "jpg",
    "jpeg",
    "webp",
    "gif",
    "zip",
    "gz",
    "tar",
    "7z",
    "mobileprovision",
    "cer",
];

pub struct PreparedAiCreate {
    pub input: ItemInput,
    pub has_ai_plaintext: bool,
    pub summary_lines: Vec<String>,
}

pub struct PreparedAiUpdate {
    pub input: ItemInput,
    pub has_ai_plaintext: bool,
    pub escalates_privilege: bool,
    pub summary_lines: Vec<String>,
}

pub fn build_create_input(req: &AiCreateCredentialReq) -> Result<PreparedAiCreate> {
    let title = req.title.trim();
    if title.is_empty() {
        return Err(Error::InvalidInput("title cannot be empty".into()));
    }

    let mut has_ai_plaintext = false;
    let mut details: Vec<String> = Vec::new();
    details.push(format!("操作：新建「{title}」（{}）", category_label(req.category)));

    let mut primary: Option<String> = None;
    let mut key_filename: Option<String> = None;
    let mut is_binary = false;

    if let Some(ref gen_kind) = req.generate_secret {
        let g = generate_local_secret(gen_kind)?;
        primary = Some(g);
        details.push(format!("主密钥：由 Siphon 本地随机生成（{gen_kind}）"));
    } else if let Some(ref src_path) = req.primary_source_path {
        let (fname, bytes, bin, resolved) = read_local_source_file(src_path)?;
        key_filename = Some(fname.clone());
        is_binary = bin;
        primary = Some(if bin {
            base64_encode(&bytes, false, true)
        } else {
            String::from_utf8(bytes)
                .map_err(|_| Error::InvalidInput("file is not valid UTF-8".into()))?
        });
        details.push(format!("本机导入文件：{}（{fname}）", resolved.display()));
    } else if let Some(ref p) = req.primary {
        if !p.is_empty() {
            has_ai_plaintext = true;
            primary = Some(p.clone());
            details.push("主密钥：由 AI 传入明文".into());
        }
    }

    let mut ssh_key: Option<String> = None;
    let mut ssh_key_filename: Option<String> = None;
    if let Some(ref src_path) = req.ssh_key_source_path {
        let (fname, bytes, bin, resolved) = read_local_source_file(src_path)?;
        if bin {
            return Err(Error::InvalidInput("SSH private key file must be UTF-8 text".into()));
        }
        ssh_key = Some(
            String::from_utf8(bytes)
                .map_err(|_| Error::InvalidInput("SSH private key file must be UTF-8 text".into()))?,
        );
        ssh_key_filename = Some(fname.clone());
        details.push(format!("SSH 私钥（本机导入）：{}", resolved.display()));
    } else if let Some(ref sk) = req.ssh_key {
        if !sk.trim().is_empty() {
            has_ai_plaintext = true;
            ssh_key = Some(sk.clone());
            details.push("SSH 私钥：由 AI 传入明文".into());
        }
    }

    let ssh_passphrase = req.ssh_passphrase.clone().filter(|s| !s.is_empty());
    if ssh_passphrase.is_some() {
        has_ai_plaintext = true;
    }

    let auth_token = req.auth_token.clone().filter(|s| !s.is_empty());
    if auth_token.is_some() {
        has_ai_plaintext = true;
        details.push("连接串 / 令牌：由 AI 传入明文".into());
    }

    let totp = match req.totp_secret.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            has_ai_plaintext = true;
            details.push("两步验证（TOTP）：已配置".into());
            Some(parse_totp_input(raw, req.username.as_deref())?)
        }
        None => None,
    };

    let mut custom_fields: Vec<CustomField> = Vec::new();
    let mut attachments: Vec<AttachmentMeta> = Vec::new();
    let mut blob_uploads: Vec<BlobUpload> = Vec::new();

    if let Some(ref env_path) = req.env_file_path {
        let (parsed, resolved) = read_env_file_for_kv(env_path)?;
        details.push(format!(
            "本机导入 .env：{}（{} 个字段）",
            resolved.display(),
            parsed.len()
        ));
        custom_fields.extend(parsed);
    }

    for f in &req.fields {
        let (cf, att, up, f_plain, f_desc) = convert_write_field(f)?;
        if f_plain {
            has_ai_plaintext = true;
        }
        if let Some(d) = f_desc {
            details.push(d);
        }
        custom_fields.push(cf);
        if let Some(a) = att {
            attachments.push(a);
        }
        if let Some(u) = up {
            blob_uploads.push(u);
        }
    }

    for ap in &req.attachment_paths {
        let (fname, bytes, bin, resolved) = read_local_source_file(ap)?;
        let bid = random_id();
        let size = bytes.len();
        attachments.push(AttachmentMeta {
            blob_id: bid.clone(),
            filename: fname.clone(),
            size,
            sha256: String::new(),
            is_binary: bin,
            field_key: None,
            alias: None,
            ai_accessible: true,
        });
        blob_uploads.push(BlobUpload {
            blob_id: bid,
            filename: fname.clone(),
            data_base64: base64_encode(&bytes, false, true),
            is_binary: bin,
        });
        details.push(format!("证书/配置文件（本机导入）：{}", resolved.display()));
    }

    let allowed_domains = normalize_domains(&req.allowed_domains);
    if !allowed_domains.is_empty() {
        details.push(format!("允许发送域名：{}", allowed_domains.join(", ")));
    }
    if let Some(ref desc) = req.ai_description {
        if !desc.trim().is_empty() {
            details.push(format!("AI 说明：{}", desc.trim()));
        }
    }

    let ai_policy = req.ai_policy.unwrap_or(AiPolicy::Silent);
    let ai_visible = ai_policy != AiPolicy::Deny;
    let ttl_seconds = if req.category == Category::Token {
        req.ttl_seconds.filter(|&t| t > 0).or(Some(86400))
    } else {
        None
    };
    let expires_at = ttl_seconds.map(|t| now_unix() + t);

    let input = ItemInput {
        id: None,
        category: req.category,
        lifecycle: if req.category == Category::Token {
            Lifecycle::ShortTerm
        } else {
            Lifecycle::LongTerm
        },
        expires_at,
        ai_visible,
        ai_policy,
        meta: ItemMeta {
            title: title.to_string(),
            handle: None,
            username: req.username.clone().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            url: req.url.clone().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            provider: req.provider.clone().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            host: req.host.clone().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            port: req.port,
            protocol: req.protocol.clone().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()),
            jump_host: req.jump_host.clone().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            notes: req.notes.clone().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            ai_description: req.ai_description.clone().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            allowed_domains,
            has_totp: totp.is_some(),
            ttl_seconds,
            custom_keys: custom_fields.iter().map(|f| f.key.clone()).collect(),
            key_filename,
            is_binary,
            public_key: req.public_key.clone().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            has_ssh_key: ssh_key.is_some(),
            ssh_key_filename,
            has_auth_token: auth_token.is_some(),
            attachments,
            ..Default::default()
        },
        secret: ItemSecret {
            primary,
            totp,
            custom_fields,
            ssh_key,
            ssh_passphrase,
            auth_token,
        },
        blob_uploads,
    };

    Ok(PreparedAiCreate {
        input,
        has_ai_plaintext,
        summary_lines: details,
    })
}

pub fn build_update_input(
    mut existing: ItemDetail,
    req: &AiUpdateCredentialReq,
) -> Result<PreparedAiUpdate> {
    let mut has_ai_plaintext = false;
    let mut escalates_privilege = false;
    let mut details: Vec<String> = Vec::new();
    let mut blob_uploads: Vec<BlobUpload> = Vec::new();

    let handle_disp = existing.record.meta.handle.as_deref().unwrap_or(&req.handle);
    details.push(format!(
        "操作：修改「{}」（{{{{{handle_disp}}}}}）",
        existing.record.meta.title
    ));

    if let Some(ref t) = req.title {
        let trimmed = t.trim();
        if !trimmed.is_empty() && trimmed != existing.record.meta.title {
            details.push(format!("重命名：{} → {trimmed}", existing.record.meta.title));
            existing.record.meta.title = trimmed.to_string();
        }
    }
    if let Some(ref u) = req.username {
        existing.record.meta.username = Some(u.trim().to_string()).filter(|s| !s.is_empty());
        details.push("更新用户名".into());
    }
    if let Some(ref u) = req.url {
        existing.record.meta.url = Some(u.trim().to_string()).filter(|s| !s.is_empty());
        details.push("更新网址".into());
    }
    if let Some(ref p) = req.provider {
        existing.record.meta.provider = Some(p.trim().to_string()).filter(|s| !s.is_empty());
    }
    if let Some(ref h) = req.host {
        existing.record.meta.host = Some(h.trim().to_string()).filter(|s| !s.is_empty());
        details.push("更新主机地址".into());
    }
    if let Some(port) = req.port {
        existing.record.meta.port = Some(port);
    }
    if let Some(ref proto) = req.protocol {
        existing.record.meta.protocol =
            Some(proto.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    }
    if let Some(ref jh) = req.jump_host {
        existing.record.meta.jump_host = Some(jh.trim().to_string()).filter(|s| !s.is_empty());
        details.push("更新跳板机".into());
    }
    if let Some(ref desc) = req.ai_description {
        let d = desc.trim().to_string();
        existing.record.meta.ai_description = if d.is_empty() { None } else { Some(d.clone()) };
        details.push(format!("更新 AI 说明：{d}"));
    }
    if let Some(ref n) = req.notes {
        existing.record.meta.notes = Some(n.trim().to_string()).filter(|s| !s.is_empty());
        details.push("更新备注".into());
    }
    if let Some(ref pk) = req.public_key {
        existing.record.meta.public_key = Some(pk.trim().to_string()).filter(|s| !s.is_empty());
        details.push("更新公钥".into());
    }

    // Secret updates
    if let Some(ref gen_kind) = req.generate_secret {
        existing.secret.primary = Some(generate_local_secret(gen_kind)?);
        details.push(format!("主密钥：由 Siphon 本地重新生成（{gen_kind}）"));
    } else if let Some(ref src_path) = req.primary_source_path {
        let (fname, bytes, bin, resolved) = read_local_source_file(src_path)?;
        existing.record.meta.key_filename = Some(fname);
        existing.record.meta.is_binary = bin;
        existing.secret.primary = Some(if bin {
            base64_encode(&bytes, false, true)
        } else {
            String::from_utf8(bytes)
                .map_err(|_| Error::InvalidInput("file is not valid UTF-8".into()))?
        });
        details.push(format!("替换主文件（本机导入）：{}", resolved.display()));
    } else if let Some(ref p) = req.primary {
        has_ai_plaintext = true;
        existing.secret.primary = Some(p.clone());
        details.push("更新主密钥（由 AI 传入明文）".into());
    }

    if let Some(ref src_path) = req.ssh_key_source_path {
        let (fname, bytes, bin, resolved) = read_local_source_file(src_path)?;
        if bin {
            return Err(Error::InvalidInput("SSH private key file must be UTF-8 text".into()));
        }
        existing.secret.ssh_key = Some(
            String::from_utf8(bytes)
                .map_err(|_| Error::InvalidInput("SSH private key file must be UTF-8 text".into()))?,
        );
        existing.record.meta.ssh_key_filename = Some(fname);
        details.push(format!("替换 SSH 私钥（本机导入）：{}", resolved.display()));
    } else if let Some(ref sk) = req.ssh_key {
        has_ai_plaintext = true;
        existing.secret.ssh_key = Some(sk.clone());
        details.push("更新 SSH 私钥（由 AI 传入明文）".into());
    }
    if let Some(ref pp) = req.ssh_passphrase {
        has_ai_plaintext = true;
        existing.secret.ssh_passphrase = Some(pp.clone()).filter(|s| !s.is_empty());
        details.push("更新 SSH 密码短语".into());
    }
    if let Some(ref tok) = req.auth_token {
        has_ai_plaintext = true;
        existing.secret.auth_token = Some(tok.clone()).filter(|s| !s.is_empty());
        details.push("更新连接串 / 访问令牌".into());
    }
    if let Some(ref ts) = req.totp_secret {
        if !ts.trim().is_empty() {
            has_ai_plaintext = true;
            existing.secret.totp = Some(parse_totp_input(ts.trim(), existing.record.meta.username.as_deref())?);
            details.push("更新两步验证（TOTP）".into());
        }
    }

    if let Some(ttl) = req.ttl_seconds {
        if ttl > 0 {
            existing.record.meta.ttl_seconds = Some(ttl);
            existing.record.expires_at = Some(now_unix() + ttl);
            details.push(format!("重置有效期：{ttl} 秒"));
        }
    }

    // Security red line: expanding `allowed_domains` ALWAYS sets `escalates_privilege = true`
    let old_domains = existing.record.meta.allowed_domains.clone();
    if let Some(ref new_list) = req.set_domains {
        let norm = normalize_domains(new_list);
        let added: Vec<String> = norm
            .iter()
            .filter(|d| !old_domains.iter().any(|o| o.eq_ignore_ascii_case(d)))
            .cloned()
            .collect();
        if !added.is_empty() {
            escalates_privilege = true;
            details.push(format!("⚠️ 新增允许域名（需单独确认）：{}", added.join(", ")));
        } else {
            details.push(format!("收紧/设置允许域名：{}", norm.join(", ")));
        }
        existing.record.meta.allowed_domains = norm;
    } else if !req.add_domains.is_empty() {
        let norm = normalize_domains(&req.add_domains);
        let mut added = Vec::new();
        for d in norm {
            if !existing
                .record
                .meta
                .allowed_domains
                .iter()
                .any(|o| o.eq_ignore_ascii_case(&d))
            {
                existing.record.meta.allowed_domains.push(d.clone());
                added.push(d);
            }
        }
        if !added.is_empty() {
            escalates_privilege = true;
            details.push(format!("⚠️ 追加允许域名（需单独确认）：{}", added.join(", ")));
        }
    }

    // Security red line: escalating policy (e.g. Confirm -> Silent) ALWAYS sets `escalates_privilege = true`
    if let Some(next_pol) = req.ai_policy {
        if next_pol != existing.record.ai_policy {
            if next_pol == AiPolicy::Silent && existing.record.ai_policy != AiPolicy::Silent {
                escalates_privilege = true;
                details.push("⚠️ 提权为「自动允许」（需单独确认）".into());
            } else {
                details.push(format!("调整 AI 策略：{:?} → {:?}", existing.record.ai_policy, next_pol));
            }
            existing.record.ai_policy = next_pol;
            if next_pol == AiPolicy::Deny {
                existing.record.ai_visible = false;
            }
        }
    }

    // KV field updates & removals
    if !req.remove_fields.is_empty() {
        for rk in &req.remove_fields {
            if let Some(pos) = existing
                .secret
                .custom_fields
                .iter()
                .position(|cf| cf.key.eq_ignore_ascii_case(rk))
            {
                let removed = existing.secret.custom_fields.remove(pos);
                if let Some(ref bid) = removed.blob_id {
                    existing.record.meta.attachments.retain(|a| &a.blob_id != bid);
                }
                details.push(format!("移除字段：{}", removed.key));
            }
        }
    }

    if let Some(ref env_path) = req.env_file_path {
        let (parsed, resolved) = read_env_file_for_kv(env_path)?;
        details.push(format!(
            "合并本机 .env：{}（{} 个字段）",
            resolved.display(),
            parsed.len()
        ));
        for cf in parsed {
            upsert_custom_field_slot(&mut existing, cf, None);
        }
    }

    for f in &req.upsert_fields {
        let (cf, att, up, f_plain, f_desc) = convert_write_field(f)?;
        if f_plain {
            has_ai_plaintext = true;
        }
        if let Some(d) = f_desc {
            details.push(d);
        }
        upsert_custom_field_slot(&mut existing, cf, att);
        if let Some(u) = up {
            blob_uploads.push(u);
        }
    }

    for ap in &req.add_attachment_paths {
        let (fname, bytes, bin, resolved) = read_local_source_file(ap)?;
        let bid = random_id();
        let size = bytes.len();
        existing.record.meta.attachments.push(AttachmentMeta {
            blob_id: bid.clone(),
            filename: fname.clone(),
            size,
            sha256: String::new(),
            is_binary: bin,
            field_key: None,
            alias: None,
            ai_accessible: true,
        });
        blob_uploads.push(BlobUpload {
            blob_id: bid,
            filename: fname,
            data_base64: base64_encode(&bytes, false, true),
            is_binary: bin,
        });
        details.push(format!("新增证书/配置文件（本机导入）：{}", resolved.display()));
    }

    let input = ItemInput {
        id: Some(existing.record.id),
        category: existing.record.category,
        lifecycle: existing.record.lifecycle,
        expires_at: existing.record.expires_at,
        ai_visible: existing.record.ai_visible,
        ai_policy: existing.record.ai_policy,
        meta: existing.record.meta,
        secret: existing.secret,
        blob_uploads,
    };

    Ok(PreparedAiUpdate {
        input,
        has_ai_plaintext,
        escalates_privilege,
        summary_lines: details,
    })
}

fn upsert_custom_field_slot(
    existing: &mut ItemDetail,
    cf: CustomField,
    att: Option<AttachmentMeta>,
) {
    if let Some(pos) = existing
        .secret
        .custom_fields
        .iter()
        .position(|x| x.key.eq_ignore_ascii_case(&cf.key))
    {
        if let Some(old_bid) = existing.secret.custom_fields[pos].blob_id.clone() {
            existing.record.meta.attachments.retain(|a| a.blob_id != old_bid);
        }
        existing.secret.custom_fields[pos] = cf;
    } else {
        existing.secret.custom_fields.push(cf);
    }
    if let Some(a) = att {
        existing.record.meta.attachments.push(a);
    }
}

fn convert_write_field(
    f: &AiWriteFieldInput,
) -> Result<(
    CustomField,
    Option<AttachmentMeta>,
    Option<BlobUpload>,
    bool,
    Option<String>,
)> {
    let key = f.key.trim().to_string();
    if key.is_empty() {
        return Err(Error::InvalidInput("field key cannot be empty".into()));
    }
    if let Some(ref src_path) = f.source_path {
        let (fname, bytes, bin, resolved) = read_local_source_file(src_path)?;
        let bid = random_id();
        let size = bytes.len();
        let cf = CustomField {
            key: key.clone(),
            value: String::new(),
            is_secret: f.is_secret,
            kind: CustomFieldKind::File,
            blob_id: Some(bid.clone()),
        };
        let att = AttachmentMeta {
            blob_id: bid.clone(),
            filename: fname.clone(),
            size,
            sha256: String::new(),
            is_binary: bin,
            field_key: Some(key.clone()),
            alias: None,
            ai_accessible: f.ai_accessible,
        };
        let up = BlobUpload {
            blob_id: bid,
            filename: fname,
            data_base64: base64_encode(&bytes, false, true),
            is_binary: bin,
        };
        return Ok((
            cf,
            Some(att),
            Some(up),
            false,
            Some(format!("文件字段 {key}（本机导入）：{}", resolved.display())),
        ));
    }

    let val = f.value.clone().unwrap_or_default();
    let kind = f.kind.unwrap_or_else(|| {
        if val.contains('\n') {
            CustomFieldKind::Multiline
        } else {
            CustomFieldKind::Text
        }
    });
    let is_plain_secret = f.is_secret && !val.is_empty();
    let desc = if f.is_secret {
        Some(format!("字段 {key}（保密）"))
    } else {
        Some(format!("字段 {key} = {}", truncate_preview(&val, 40)))
    };
    Ok((
        CustomField {
            key,
            value: val,
            is_secret: f.is_secret,
            kind,
            blob_id: None,
        },
        None,
        None,
        is_plain_secret,
        desc,
    ))
}

fn read_local_source_file(raw_path: &str) -> Result<(String, Vec<u8>, bool, PathBuf)> {
    let expanded = expand_tilde(raw_path.trim())?;
    let meta = std::fs::metadata(&expanded).map_err(|e| {
        Error::InvalidInput(format!("cannot read local file '{}': {e}", expanded.display()))
    })?;
    if !meta.is_file() {
        return Err(Error::InvalidInput(format!(
            "'{}' is not a regular file",
            expanded.display()
        )));
    }
    let len = meta.len() as usize;
    if len == 0 {
        return Err(Error::InvalidInput(format!(
            "file '{}' is empty",
            expanded.display()
        )));
    }
    if len > MAX_ATTACHMENT_BYTES {
        return Err(Error::InvalidInput(format!(
            "file '{}' exceeds max size of {} MB",
            expanded.display(),
            MAX_ATTACHMENT_BYTES / (1024 * 1024)
        )));
    }
    let bytes = std::fs::read(&expanded)?;
    let fname = expanded
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(sanitize_key_filename)
        .ok_or_else(|| Error::InvalidInput("invalid source filename".into()))?;
    let ext = Path::new(&fname)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_binary = BINARY_EXTS.contains(&ext.as_str())
        || bytes.contains(&0)
        || std::str::from_utf8(&bytes).is_err();
    let canonical = std::fs::canonicalize(&expanded).unwrap_or(expanded);
    Ok((fname, bytes, is_binary, canonical))
}

fn read_env_file_for_kv(raw_path: &str) -> Result<(Vec<CustomField>, PathBuf)> {
    let (_fname, bytes, is_bin, resolved) = read_local_source_file(raw_path)?;
    if is_bin {
        return Err(Error::InvalidInput(".env file must be UTF-8 text".into()));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| Error::InvalidInput(".env file must be UTF-8 text".into()))?;
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim().trim_start_matches("export ").trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let mut val = v.trim();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = &val[1..val.len() - 1];
        }
        let lower = key.to_ascii_lowercase();
        let is_secret = ["key", "secret", "token", "pass", "pwd", "auth", "cred", "private", "sign", "cookie", "session"]
            .iter()
            .any(|kw| lower.contains(kw));
        out.push(CustomField {
            key: key.to_string(),
            value: val.to_string(),
            is_secret,
            kind: CustomFieldKind::Text,
            blob_id: None,
        });
    }
    if out.is_empty() {
        return Err(Error::InvalidInput("no valid KEY=VALUE entries found in .env file".into()));
    }
    Ok((out, resolved))
}

fn expand_tilde(p: &str) -> Result<PathBuf> {
    if p.is_empty() {
        return Err(Error::InvalidInput("file path cannot be empty".into()));
    }
    if let Some(rest) = p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\")) {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .ok_or_else(|| Error::InvalidInput("cannot expand '~': HOME not set".into()))?;
        return Ok(PathBuf::from(home).join(rest));
    }
    Ok(PathBuf::from(p))
}

fn parse_totp_input(raw: &str, fallback_account: Option<&str>) -> Result<TotpConfig> {
    if raw.starts_with("otpauth://") {
        parse_otpauth_uri(raw)
    } else {
        Ok(TotpConfig {
            secret: raw.to_string(),
            issuer: None,
            account: fallback_account.map(String::from),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        })
    }
}

fn generate_local_secret(kind: &str) -> Result<String> {
    let k = KeyBytes::random();
    match kind.trim().to_ascii_lowercase().as_str() {
        "password" => {
            const ALPHABET: &[u8] =
                b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*-_";
            Ok(k.0[..24]
                .iter()
                .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
                .collect())
        }
        "hex32" => Ok(hex_encode(&k.0)),
        "base64_32" => Ok(base64_encode(&k.0, false, true)),
        other => Err(Error::InvalidInput(format!(
            "unsupported generate_secret kind '{other}': expected password, hex32, or base64_32"
        ))),
    }
}

fn normalize_domains(domains: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in domains {
        let clean = raw
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !clean.is_empty() && !out.contains(&clean) {
            out.push(clean);
        }
    }
    out
}

fn category_label(c: Category) -> &'static str {
    match c {
        Category::ApiKey => "API Key",
        Category::Login => "账号密码",
        Category::Token => "临时 Token",
        Category::Totp => "两步验证码",
        Category::KeyCert => "私钥与证书",
        Category::Infra => "服务器与设备",
        Category::Kv => "其他密钥",
    }
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let mut iter = s.char_indices();
    match iter.nth(max_chars) {
        Some((idx, _)) => format!("{}…", &s[..idx]),
        None => s.to_string(),
    }
}
