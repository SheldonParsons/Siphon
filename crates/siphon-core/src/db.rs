use std::path::Path;
use rusqlite::{Connection, OptionalExtension, params};

use crate::crypto::{KeyBytes, SALT_LEN, decrypt, derive_kek, encrypt, now_unix, random_id, random_salt, sha256_hex};
use crate::error::{Error, Result};
use crate::model::{
    AiPolicy, AttachmentMeta, AuditDecision, AuditEntry, Category, CustomFieldKind, ItemDetail,
    ItemInput, ItemMeta, ItemRecord, ItemSecret, Lifecycle, MAX_ATTACHMENT_BYTES,
    MAX_ITEM_ATTACHMENTS_BYTES, VaultConfig,
};
use crate::policy::{generate_unique_handle, validate_handle};
use crate::redact::base64_decode;
use crate::vault::sanitize_key_filename;

const AAD_DEK: &[u8] = b"siphon:dek:v1";

/// Authenticated metadata envelope stored inside `meta_ciphertext`.
/// Policy & lifecycle fields inside this ciphertext are authoritative and also bound into
/// the AES-GCM AAD of both `meta_ciphertext` and `secret_ciphertext` so any direct SQLite
/// `UPDATE vault_items` tampering immediately fails authentication.
#[derive(serde::Serialize, serde::Deserialize)]
struct AuthenticatedMetaEnvelope {
    category: Category,
    lifecycle: Lifecycle,
    expires_at: Option<i64>,
    ai_visible: bool,
    ai_policy: AiPolicy,
    meta: ItemMeta,
}

pub struct VaultStore {
    conn: Connection,
    path: std::path::PathBuf,
}

impl VaultStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS vault_meta (
                 key TEXT PRIMARY KEY,
                 value BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vault_items (
                 id TEXT PRIMARY KEY,
                 category TEXT NOT NULL,
                 lifecycle TEXT NOT NULL,
                 expires_at INTEGER,
                 ai_visible INTEGER NOT NULL DEFAULT 0,
                 ai_policy TEXT NOT NULL DEFAULT 'deny',
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 meta_ciphertext BLOB NOT NULL,
                 secret_ciphertext BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_logs (
                 id TEXT PRIMARY KEY,
                 timestamp INTEGER NOT NULL,
                 source TEXT NOT NULL,
                 command_summary TEXT NOT NULL,
                 handles_json TEXT NOT NULL,
                 decision TEXT NOT NULL,
                 redacted_count INTEGER NOT NULL DEFAULT 0,
                 exit_code INTEGER
             );
             CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp DESC);
             CREATE TABLE IF NOT EXISTS vault_blobs (
                 blob_id TEXT PRIMARY KEY,
                 item_id TEXT NOT NULL,
                 filename TEXT NOT NULL,
                 size INTEGER NOT NULL,
                 sha256 TEXT NOT NULL,
                 ciphertext BLOB NOT NULL,
                 FOREIGN KEY (item_id) REFERENCES vault_items(id) ON DELETE CASCADE
             );
             CREATE INDEX IF NOT EXISTS idx_blobs_item ON vault_blobs(item_id);",
        )?;
        // F-12: Enforce 0600 permissions on vault.db as well as SQLite WAL/SHM sidecar files
        restrict_db_permissions(path);
        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    pub fn is_initialized(&self) -> Result<bool> {
        Ok(self.get_meta("wrapped_dek")?.is_some())
    }

    pub fn init_vault(&self, password: &str) -> Result<KeyBytes> {
        if self.is_initialized()? {
            return Err(Error::InvalidInput("vault is already initialized".into()));
        }
        if password.len() < 8 {
            return Err(Error::InvalidInput("master password must be at least 8 characters".into()));
        }
        let salt = random_salt();
        let kek = derive_kek(password.as_bytes(), &salt)?;
        let dek = KeyBytes::random();
        let wrapped = encrypt(&kek, AAD_DEK, &dek.0)?;

        self.set_meta("salt", &salt)?;
        self.set_meta("wrapped_dek", &wrapped)?;
        self.set_config(&VaultConfig::default())?;
        Ok(dek)
    }

    pub fn unlock_with_password(&self, password: &str) -> Result<KeyBytes> {
        let salt_blob = self.get_meta("salt")?.ok_or(Error::NotInitialized)?;
        let wrapped = self.get_meta("wrapped_dek")?.ok_or(Error::NotInitialized)?;
        let salt: [u8; SALT_LEN] = salt_blob
            .try_into()
            .map_err(|_| Error::Crypto("corrupted salt".into()))?;
        let kek = derive_kek(password.as_bytes(), &salt)?;
        let raw = decrypt(&kek, AAD_DEK, &wrapped).map_err(|_| Error::InvalidPassword)?;
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| Error::Crypto("corrupted DEK".into()))?;
        Ok(KeyBytes(arr))
    }

    pub fn change_password(&self, old_password: &str, new_password: &str) -> Result<()> {
        if new_password.len() < 8 {
            return Err(Error::InvalidInput("new password must be at least 8 characters".into()));
        }
        let dek = self.unlock_with_password(old_password)?;
        let salt = random_salt();
        let kek = derive_kek(new_password.as_bytes(), &salt)?;
        let wrapped = encrypt(&kek, AAD_DEK, &dek.0)?;
        self.set_meta("salt", &salt)?;
        self.set_meta("wrapped_dek", &wrapped)?;
        Ok(())
    }

    pub fn get_config(&self) -> Result<VaultConfig> {
        match self.get_meta("config_json")? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(VaultConfig::default()),
        }
    }

    pub fn set_config(&self, cfg: &VaultConfig) -> Result<()> {
        let bytes = serde_json::to_vec(cfg)?;
        self.set_meta("config_json", &bytes)
    }

    pub fn list_records(&self, dek: &KeyBytes) -> Result<Vec<ItemRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, category, lifecycle, expires_at, ai_visible, ai_policy,
                    created_at, updated_at, meta_ciphertext
             FROM vault_items ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, i64>(4)? != 0,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, Vec<u8>>(8)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (id, cat, life, exp, ai_vis, pol, created, updated, meta_ct) = row?;
            let meta_aad = aad_for_row(&id, "meta", &cat, &life, exp, ai_vis, &pol);
            let meta_bytes = decrypt(dek, &meta_aad, &meta_ct).map_err(|_| {
                Error::Crypto(format!(
                    "tamper detected: item '{id}' metadata authentication failed (outer SQLite policy columns modified)"
                ))
            })?;
            let env: AuthenticatedMetaEnvelope = serde_json::from_slice(&meta_bytes).map_err(|_| {
                Error::Crypto(format!(
                    "tamper detected: item '{id}' metadata envelope invalid or legacy unauthenticated format"
                ))
            })?;
            verify_envelope_matches_columns(&id, &env, &cat, &life, exp, ai_vis, &pol)?;
            out.push(ItemRecord {
                id,
                category: env.category,
                lifecycle: env.lifecycle,
                expires_at: env.expires_at,
                ai_visible: env.ai_visible,
                ai_policy: env.ai_policy,
                created_at: created,
                updated_at: updated,
                meta: env.meta,
            });
        }
        Ok(out)
    }

    pub fn get_detail(&self, dek: &KeyBytes, id: &str) -> Result<ItemDetail> {
        let row = self
            .conn
            .query_row(
                "SELECT category, lifecycle, expires_at, ai_visible, ai_policy,
                        created_at, updated_at, meta_ciphertext, secret_ciphertext
                 FROM vault_items WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, i64>(3)? != 0,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, Vec<u8>>(8)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| Error::NotFound(format!("item {id} not found")))?;

        let (cat, life, exp, ai_vis, pol, created, updated, meta_ct, secret_ct) = row;
        let meta_aad = aad_for_row(id, "meta", &cat, &life, exp, ai_vis, &pol);
        let secret_aad = aad_for_row(id, "secret", &cat, &life, exp, ai_vis, &pol);
        let meta_bytes = decrypt(dek, &meta_aad, &meta_ct).map_err(|_| {
            Error::Crypto(format!(
                "tamper detected: item '{id}' metadata authentication failed"
            ))
        })?;
        let secret_bytes = decrypt(dek, &secret_aad, &secret_ct).map_err(|_| {
            Error::Crypto(format!(
                "tamper detected: item '{id}' secret authentication failed"
            ))
        })?;
        let env: AuthenticatedMetaEnvelope = serde_json::from_slice(&meta_bytes).map_err(|_| {
            Error::Crypto(format!("tamper detected: item '{id}' metadata envelope invalid"))
        })?;
        verify_envelope_matches_columns(id, &env, &cat, &life, exp, ai_vis, &pol)?;
        let secret: ItemSecret = serde_json::from_slice(&secret_bytes)?;

        Ok(ItemDetail {
            record: ItemRecord {
                id: id.to_string(),
                category: env.category,
                lifecycle: env.lifecycle,
                expires_at: env.expires_at,
                ai_visible: env.ai_visible,
                ai_policy: env.ai_policy,
                created_at: created,
                updated_at: updated,
                meta: env.meta,
            },
            secret,
        })
    }

    pub fn upsert_item(&self, dek: &KeyBytes, mut input: ItemInput, existing_records: &[ItemRecord]) -> Result<ItemRecord> {
        if input.meta.title.trim().is_empty() {
            return Err(Error::InvalidInput("title cannot be empty".into()));
        }

        let id = input.id.take().filter(|s| !s.is_empty()).unwrap_or_else(random_id);

        // Normalize & enforce unique handle.
        // P0 Invariant: an `ai_visible` item MUST always have a valid non-empty handle so GUI and CLI/Daemon stay 100% consistent.
        let taken_handles: Vec<&str> = existing_records
            .iter()
            .filter(|r| r.id != id)
            .filter_map(|r| r.meta.handle.as_deref())
            .collect();

        let normalized_handle = input
            .meta
            .handle
            .as_deref()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty());

        input.meta.handle = match normalized_handle {
            Some(h) => {
                if !validate_handle(&h) {
                    return Err(Error::InvalidInput(format!(
                        "invalid handle '{h}': use lowercase letters, digits, '_' or '-' (2..48 chars)"
                    )));
                }
                if taken_handles.contains(&h.as_str()) {
                    return Err(Error::DuplicateHandle(format!("handle '{h}' already exists")));
                }
                Some(h)
            }
            None if input.ai_visible => Some(generate_unique_handle(&input.meta.title, input.category, &taken_handles)),
            None => None,
        };

        // Sync derived metadata hints from secret payload (never stores secret values in meta!)
        input.meta.has_totp = input.secret.totp.as_ref().is_some_and(|t| !t.secret.trim().is_empty());
        input.meta.has_ssh_key = input.secret.ssh_key.as_deref().is_some_and(|s| !s.trim().is_empty());
        input.meta.has_auth_token = input.secret.auth_token.as_deref().is_some_and(|s| !s.trim().is_empty());
        if let Some(ref fname) = input.meta.ssh_key_filename {
            input.meta.ssh_key_filename = sanitize_key_filename(fname);
        }
        input.meta.custom_keys = input.secret.custom_fields.iter().map(|f| f.key.clone()).collect();

        // Prepare uploaded encrypted blobs (validate sizes & compute authoritative SHA-256)
        struct PreparedBlob {
            blob_id: String,
            filename: String,
            size: usize,
            sha256: String,
            is_binary: bool,
            ciphertext: Vec<u8>,
        }
        let mut prepared_blobs: Vec<PreparedBlob> = Vec::with_capacity(input.blob_uploads.len());
        for upload in &input.blob_uploads {
            let blob_id = upload.blob_id.trim().to_string();
            if blob_id.is_empty() || blob_id.len() > 96 {
                return Err(Error::InvalidInput("invalid blob_id".into()));
            }
            let filename = sanitize_key_filename(&upload.filename)
                .ok_or_else(|| Error::InvalidInput("invalid attachment filename".into()))?;
            let raw = zeroize::Zeroizing::new(
                base64_decode(&upload.data_base64)
                    .map_err(|e| Error::InvalidInput(format!("invalid base64 attachment '{filename}': {e}")))?,
            );
            if raw.is_empty() {
                return Err(Error::InvalidInput(format!("attachment '{filename}' is empty")));
            }
            if raw.len() > MAX_ATTACHMENT_BYTES {
                return Err(Error::InvalidInput(format!(
                    "attachment '{filename}' exceeds max size of {} MB",
                    MAX_ATTACHMENT_BYTES / (1024 * 1024)
                )));
            }
            let digest = sha256_hex(&raw);
            let sha256_short = format!("SHA256:{}", &digest[..16]);
            let aad = aad_for_blob(&id, &blob_id, &filename, raw.len(), &sha256_short);
            let ciphertext = encrypt(dek, &aad, &raw)?;
            prepared_blobs.push(PreparedBlob {
                blob_id,
                filename,
                size: raw.len(),
                sha256: sha256_short,
                is_binary: upload.is_binary,
                ciphertext,
            });
        }

        // Load existing blob headers for this item so unchanged attachments keep verified metadata
        let existing_blobs = self.list_blob_headers(&id)?;

        // Normalize & verify all declared AttachmentMeta entries
        let mut total_att_bytes: usize = 0;
        let mut used_aliases: Vec<String> = Vec::new();
        for att in &mut input.meta.attachments {
            if let Some(pb) = prepared_blobs.iter().find(|b| b.blob_id == att.blob_id) {
                att.filename = pb.filename.clone();
                att.size = pb.size;
                att.sha256 = pb.sha256.clone();
                att.is_binary = pb.is_binary;
            } else if let Some((efname, esize, esha)) = existing_blobs.get(&att.blob_id) {
                att.filename = efname.clone();
                att.size = *esize;
                att.sha256 = esha.clone();
            } else {
                return Err(Error::InvalidInput(format!(
                    "attachment '{}' references missing blob '{}'",
                    att.filename, att.blob_id
                )));
            }
            total_att_bytes = total_att_bytes.saturating_add(att.size);
            if total_att_bytes > MAX_ITEM_ATTACHMENTS_BYTES {
                return Err(Error::InvalidInput(format!(
                    "total attachments exceed max size of {} MB per item",
                    MAX_ITEM_ATTACHMENTS_BYTES / (1024 * 1024)
                )));
            }
            if att.field_key.is_none() {
                let alias = att
                    .alias
                    .as_deref()
                    .and_then(sanitize_attachment_alias)
                    .unwrap_or_else(|| generate_attachment_alias(&att.filename, &used_aliases));
                let final_alias = deduplicate_alias(alias, &used_aliases);
                used_aliases.push(final_alias.clone());
                att.alias = Some(final_alias);
            }
        }

        // Ensure KV file fields only reference blobs present in `meta.attachments`
        for cf in &mut input.secret.custom_fields {
            if cf.kind == CustomFieldKind::File {
                cf.value.clear();
                let Some(ref bid) = cf.blob_id else {
                    return Err(Error::InvalidInput(format!(
                        "file field '{}' is missing blob_id",
                        cf.key
                    )));
                };
                if !input.meta.attachments.iter().any(|a| &a.blob_id == bid) {
                    return Err(Error::InvalidInput(format!(
                        "file field '{}' references unknown attachment '{}'",
                        cf.key, bid
                    )));
                }
            }
        }

        let now = now_unix();
        let created_at = existing_records
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.created_at)
            .unwrap_or(now);

        let expires_at = input.expires_at.or_else(|| {
            input.meta.ttl_seconds.filter(|&t| t > 0).map(|t| now + t)
        });

        let cat_s = input.category.as_str();
        let life_s = input.lifecycle.as_str();
        let pol_s = input.ai_policy.as_str();
        let envelope = AuthenticatedMetaEnvelope {
            category: input.category,
            lifecycle: input.lifecycle,
            expires_at,
            ai_visible: input.ai_visible,
            ai_policy: input.ai_policy,
            meta: input.meta,
        };
        let meta_json = zeroize::Zeroizing::new(serde_json::to_vec(&envelope)?);
        let secret_json = zeroize::Zeroizing::new(serde_json::to_vec(&input.secret)?);
        let meta_aad = aad_for_row(&id, "meta", cat_s, life_s, expires_at, input.ai_visible, pol_s);
        let secret_aad = aad_for_row(&id, "secret", cat_s, life_s, expires_at, input.ai_visible, pol_s);
        let meta_ct = encrypt(dek, &meta_aad, &meta_json)?;
        let secret_ct = encrypt(dek, &secret_aad, &secret_json)?;

        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO vault_items
                (id, category, lifecycle, expires_at, ai_visible, ai_policy,
                 created_at, updated_at, meta_ciphertext, secret_ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
                category = excluded.category,
                lifecycle = excluded.lifecycle,
                expires_at = excluded.expires_at,
                ai_visible = excluded.ai_visible,
                ai_policy = excluded.ai_policy,
                updated_at = excluded.updated_at,
                meta_ciphertext = excluded.meta_ciphertext,
                secret_ciphertext = excluded.secret_ciphertext",
            params![
                id,
                cat_s,
                life_s,
                expires_at,
                i64::from(input.ai_visible),
                pol_s,
                created_at,
                now,
                meta_ct,
                secret_ct,
            ],
        )?;

        for pb in &prepared_blobs {
            if !envelope.meta.attachments.iter().any(|a| a.blob_id == pb.blob_id) {
                continue;
            }
            tx.execute(
                "INSERT INTO vault_blobs (blob_id, item_id, filename, size, sha256, ciphertext)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(blob_id) DO UPDATE SET
                    filename = excluded.filename,
                    size = excluded.size,
                    sha256 = excluded.sha256,
                    ciphertext = excluded.ciphertext
                 WHERE vault_blobs.item_id = excluded.item_id",
                params![
                    pb.blob_id,
                    id,
                    pb.filename,
                    pb.size as i64,
                    pb.sha256,
                    pb.ciphertext,
                ],
            )?;
        }

        // Remove any orphaned blobs belonging to this item that were detached/deleted
        for existing_bid in existing_blobs.keys() {
            if !envelope.meta.attachments.iter().any(|a| &a.blob_id == existing_bid) {
                tx.execute(
                    "DELETE FROM vault_blobs WHERE blob_id = ?1 AND item_id = ?2",
                    params![existing_bid, id],
                )?;
            }
        }
        tx.commit()?;
        restrict_db_permissions(&self.path);

        Ok(ItemRecord {
            id,
            category: envelope.category,
            lifecycle: envelope.lifecycle,
            expires_at: envelope.expires_at,
            ai_visible: envelope.ai_visible,
            ai_policy: envelope.ai_policy,
            created_at,
            updated_at: now,
            meta: envelope.meta,
        })
    }

    /// Lazily decrypt a single attachment blob and verify its AAD & SHA-256 against authenticated item metadata.
    pub fn get_blob(
        &self,
        dek: &KeyBytes,
        item_id: &str,
        expected: &AttachmentMeta,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let row = self
            .conn
            .query_row(
                "SELECT filename, size, sha256, ciphertext
                 FROM vault_blobs WHERE blob_id = ?1 AND item_id = ?2",
                params![expected.blob_id, item_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| Error::NotFound(format!("attachment '{}' not found", expected.filename)))?;

        let (filename, size_i64, sha256, ct) = row;
        let size = size_i64.max(0) as usize;
        if filename != expected.filename || size != expected.size || sha256 != expected.sha256 {
            return Err(Error::Crypto(format!(
                "tamper detected: attachment '{}' metadata mismatch",
                expected.blob_id
            )));
        }
        let aad = aad_for_blob(item_id, &expected.blob_id, &filename, size, &sha256);
        let raw = decrypt(dek, &aad, &ct).map_err(|_| {
            Error::Crypto(format!(
                "tamper detected: attachment '{}' authentication failed",
                expected.blob_id
            ))
        })?;
        let actual_sha = format!("SHA256:{}", &sha256_hex(&raw)[..16]);
        if actual_sha != expected.sha256 {
            return Err(Error::Crypto(format!(
                "tamper detected: attachment '{}' digest mismatch",
                expected.blob_id
            )));
        }
        Ok(raw)
    }

    fn list_blob_headers(
        &self,
        item_id: &str,
    ) -> Result<std::collections::HashMap<String, (String, usize, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT blob_id, filename, size, sha256 FROM vault_blobs WHERE item_id = ?1",
        )?;
        let rows = stmt.query_map(params![item_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?.max(0) as usize,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut map = std::collections::HashMap::new();
        for row in rows {
            let (bid, fname, size, sha) = row?;
            map.insert(bid, (fname, size, sha));
        }
        Ok(map)
    }

    pub fn delete_item(&self, id: &str) -> Result<bool> {
        let changed = self.conn.execute("DELETE FROM vault_items WHERE id = ?1", params![id])?;
        restrict_db_permissions(&self.path);
        Ok(changed > 0)
    }

    /// One-click paste-overwrite renew for short-term tokens/cookies.
    pub fn renew_token(
        &self,
        dek: &KeyBytes,
        id: &str,
        new_token: String,
        ttl_override: Option<i64>,
        existing_records: &[ItemRecord],
    ) -> Result<ItemRecord> {
        let mut detail = self.get_detail(dek, id)?;
        detail.secret.primary = Some(new_token);
        let ttl = ttl_override.or(detail.record.meta.ttl_seconds).unwrap_or(3600);
        detail.record.meta.ttl_seconds = Some(ttl);
        let expires_at = Some(now_unix() + ttl);

        self.upsert_item(
            dek,
            ItemInput {
                id: Some(detail.record.id),
                category: detail.record.category,
                lifecycle: detail.record.lifecycle,
                expires_at,
                ai_visible: detail.record.ai_visible,
                ai_policy: detail.record.ai_policy,
                meta: detail.record.meta,
                secret: detail.secret,
                blob_uploads: Vec::new(),
            },
            existing_records,
        )
    }

    pub fn insert_audit(&self, entry: &AuditEntry) -> Result<()> {
        let handles_json = serde_json::to_string(&entry.handles)?;
        self.conn.execute(
            "INSERT INTO audit_logs
                (id, timestamp, source, command_summary, handles_json, decision, redacted_count, exit_code)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                entry.id,
                entry.timestamp,
                entry.source,
                entry.command_summary,
                handles_json,
                entry.decision.as_str(),
                entry.redacted_count as i64,
                entry.exit_code,
            ],
        )?;
        restrict_db_permissions(&self.path);
        Ok(())
    }

    pub fn finalize_audit(&self, id: &str, exit_code: i32, redacted_count: usize) -> Result<()> {
        self.conn.execute(
            "UPDATE audit_logs SET exit_code = ?2, redacted_count = ?3 WHERE id = ?1",
            params![id, exit_code, redacted_count as i64],
        )?;
        Ok(())
    }

    pub fn list_audits(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, source, command_summary, handles_json, decision, redacted_count, exit_code
             FROM audit_logs ORDER BY timestamp DESC, rowid DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, Option<i32>>(7)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (id, timestamp, source, command_summary, handles_json, decision, redacted_count, exit_code) = row?;
            let handles: Vec<String> = serde_json::from_str(&handles_json).unwrap_or_default();
            out.push(AuditEntry {
                id,
                timestamp,
                source,
                command_summary,
                handles,
                decision: AuditDecision::parse(&decision),
                redacted_count: redacted_count.max(0) as usize,
                exit_code,
            });
        }
        Ok(out)
    }

    fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM vault_meta WHERE key = ?1", params![key], |r| r.get(0))
            .optional()?)
    }

    fn set_meta(&self, key: &str, value: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        restrict_db_permissions(&self.path);
        Ok(())
    }
}

fn aad_for_row(
    id: &str,
    kind: &str,
    category: &str,
    lifecycle: &str,
    expires_at: Option<i64>,
    ai_visible: bool,
    ai_policy: &str,
) -> Vec<u8> {
    let exp = expires_at
        .map(|e| e.to_string())
        .unwrap_or_else(|| "none".to_string());
    format!(
        "siphon:item:v2:{id}:{kind}:{category}:{lifecycle}:{exp}:{}:{ai_policy}",
        i64::from(ai_visible)
    )
    .into_bytes()
}

fn aad_for_blob(item_id: &str, blob_id: &str, filename: &str, size: usize, sha256: &str) -> Vec<u8> {
    format!("siphon:blob:v1:{item_id}:{blob_id}:{filename}:{size}:{sha256}").into_bytes()
}

fn sanitize_attachment_alias(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !out.is_empty() && !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    let clean = out.trim_matches('_').chars().take(36).collect::<String>();
    let clean = clean.trim_end_matches('_').to_string();
    if clean.len() >= 2 && clean.as_bytes()[0].is_ascii_alphanumeric() {
        Some(clean)
    } else {
        None
    }
}

fn generate_attachment_alias(filename: &str, taken: &[String]) -> String {
    let base = sanitize_attachment_alias(filename).unwrap_or_else(|| "file".to_string());
    deduplicate_alias(base, taken)
}

fn deduplicate_alias(base: String, taken: &[String]) -> String {
    if !taken.iter().any(|t| t.eq_ignore_ascii_case(&base)) {
        return base;
    }
    for n in 2..=99 {
        let cand = format!("{base}_{n}");
        if !taken.iter().any(|t| t.eq_ignore_ascii_case(&cand)) {
            return cand;
        }
    }
    format!("{base}_{}", &random_id()[..6])
}

fn verify_envelope_matches_columns(
    id: &str,
    env: &AuthenticatedMetaEnvelope,
    cat: &str,
    life: &str,
    exp: Option<i64>,
    ai_vis: bool,
    pol: &str,
) -> Result<()> {
    if env.category.as_str() != cat
        || env.lifecycle.as_str() != life
        || env.expires_at != exp
        || env.ai_visible != ai_vis
        || env.ai_policy.as_str() != pol
    {
        return Err(Error::Crypto(format!(
            "tamper detected: item '{id}' outer SQLite columns diverge from authenticated envelope"
        )));
    }
    Ok(())
}

fn restrict_db_permissions(db_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        let _ = std::fs::set_permissions(db_path, perms.clone());
        let base = db_path.as_os_str();
        let mut wal = base.to_os_string();
        wal.push("-wal");
        let _ = std::fs::set_permissions(wal, perms.clone());
        let mut shm = base.to_os_string();
        shm.push("-shm");
        let _ = std::fs::set_permissions(shm, perms);
    }
    #[cfg(not(unix))]
    let _ = db_path;
}
