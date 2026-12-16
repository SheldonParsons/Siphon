use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{SALT_LEN, decrypt, derive_kek, encrypt, hex_decode, hex_encode, now_unix, random_salt};
use crate::error::{Error, Result};
use crate::model::{ItemDetail, ItemInput};

const BACKUP_VERSION: u32 = 1;
const AAD_BACKUP: &[u8] = b"siphon:backup:v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupFile {
    pub version: u32,
    pub created_at: i64,
    pub item_count: usize,
    pub salt_hex: String,
    pub ciphertext_hex: String,
}

#[derive(Serialize, Deserialize)]
struct BackupPayload {
    items: Vec<ItemInput>,
}

/// Encrypt all vault items into a portable `.siphon-vault` JSON archive using an independent backup password.
pub fn seal_backup(details: Vec<ItemDetail>, backup_password: &str) -> Result<String> {
    if backup_password.len() < 8 {
        return Err(Error::InvalidInput("backup password must be at least 8 characters".into()));
    }
    let item_count = details.len();
    let items: Vec<ItemInput> = details
        .into_iter()
        .map(|d| ItemInput {
            id: Some(d.record.id),
            category: d.record.category,
            lifecycle: d.record.lifecycle,
            expires_at: d.record.expires_at,
            ai_visible: d.record.ai_visible,
            ai_policy: d.record.ai_policy,
            meta: d.record.meta,
            secret: d.secret,
        })
        .collect();

    let payload_bytes = Zeroizing::new(serde_json::to_vec(&BackupPayload { items })?);
    let salt = random_salt();
    let key = derive_kek(backup_password.as_bytes(), &salt)?;
    let ct = encrypt(&key, AAD_BACKUP, &payload_bytes)?;

    let file = BackupFile {
        version: BACKUP_VERSION,
        created_at: now_unix(),
        item_count,
        salt_hex: hex_encode(&salt),
        ciphertext_hex: hex_encode(&ct),
    };
    Ok(serde_json::to_string_pretty(&file)?)
}

/// Decrypt a `.siphon-vault` JSON archive into `ItemInput` items ready for merge/restore.
pub fn open_backup(backup_json: &str, backup_password: &str) -> Result<Vec<ItemInput>> {
    let file: BackupFile = serde_json::from_str(backup_json)?;
    if file.version != BACKUP_VERSION {
        return Err(Error::InvalidInput(format!("unsupported backup version: {}", file.version)));
    }
    let salt_vec = hex_decode(&file.salt_hex)?;
    let salt: [u8; SALT_LEN] = salt_vec
        .try_into()
        .map_err(|_| Error::Crypto("invalid backup salt".into()))?;
    let ct = hex_decode(&file.ciphertext_hex)?;
    let key = derive_kek(backup_password.as_bytes(), &salt)?;
    let pt = decrypt(&key, AAD_BACKUP, &ct).map_err(|_| Error::InvalidPassword)?;
    let payload: BackupPayload = serde_json::from_slice(&pt)?;
    Ok(payload.items)
}
