use std::path::Path;
use rusqlite::{Connection, OptionalExtension, params};

use crate::crypto::{KeyBytes, SALT_LEN, decrypt, derive_kek, encrypt, now_unix, random_id, random_salt};
use crate::error::{Error, Result};
use crate::model::{
    AiPolicy, AuditDecision, AuditEntry, Category, ItemDetail, ItemInput, ItemMeta, ItemRecord,
    ItemSecret, Lifecycle, VaultConfig,
};
use crate::policy::{generate_unique_handle, validate_handle};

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
             CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp DESC);",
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
        input.meta.custom_keys = input.secret.custom_fields.iter().map(|f| f.key.clone()).collect();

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

        self.conn.execute(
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
