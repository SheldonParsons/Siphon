use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{SALT_LEN, decrypt, derive_kek, encrypt, hex_decode, hex_encode, now_unix, random_salt};
use crate::error::{Error, Result};
use crate::model::{BlobUpload, ItemDetail, ItemInput};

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

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BackupBlob {
    pub item_id: String,
    pub blob_id: String,
    pub filename: String,
    #[serde(default)]
    pub is_binary: bool,
    pub data_base64: String,
}

#[derive(Serialize, Deserialize)]
struct BackupPayload {
    items: Vec<ItemInput>,
    #[serde(default)]
    blobs: Vec<BackupBlob>,
}

/// Encrypt all vault items and their encrypted file blobs into a portable `.siphon-vault` JSON archive
/// using an independent backup password.
pub fn seal_backup(
    details: Vec<ItemDetail>,
    blobs: Vec<BackupBlob>,
    backup_password: &str,
) -> Result<String> {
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
            blob_uploads: Vec::new(),
        })
        .collect();

    let payload_bytes = Zeroizing::new(serde_json::to_vec(&BackupPayload { items, blobs })?);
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

/// Decrypt a `.siphon-vault` JSON archive into `ItemInput` items (with embedded `blob_uploads`)
/// ready for merge/restore.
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
    let mut payload: BackupPayload = serde_json::from_slice(&pt)?;

    for b in payload.blobs.drain(..) {
        if let Some(item) = payload.items.iter_mut().find(|it| it.id.as_deref() == Some(b.item_id.as_str())) {
            item.blob_uploads.push(BlobUpload {
                blob_id: b.blob_id.clone(),
                filename: b.filename.clone(),
                data_base64: b.data_base64.clone(),
                is_binary: b.is_binary,
            });
        }
    }
    Ok(payload.items)
}
