use crate::crypto::KeyBytes;
use crate::error::{Error, Result};

const SERVICE: &str = if cfg!(debug_assertions) {
    "com.siphon.vault.dev"
} else {
    "com.siphon.vault"
};
const ACCOUNT: &str = "master-dek";

fn disabled() -> bool {
    cfg!(test) || std::env::var_os("SIPHON_NO_KEYCHAIN").is_some()
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub fn save_dek(dek: &KeyBytes) -> Result<()> {
    if disabled() {
        return Ok(());
    }
    let entry = keyring::Entry::new(SERVICE, ACCOUNT)
        .map_err(|e| Error::Keychain(e.to_string()))?;
    let hex = dek.to_hex();
    entry
        .set_password(&hex)
        .map_err(|e| Error::Keychain(e.to_string()))
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub fn load_dek() -> Result<Option<KeyBytes>> {
    if disabled() {
        return Ok(None);
    }
    let entry = keyring::Entry::new(SERVICE, ACCOUNT)
        .map_err(|e| Error::Keychain(e.to_string()))?;
    match entry.get_password() {
        Ok(hex) => {
            let mut hex = zeroize::Zeroizing::new(hex);
            let key = KeyBytes::from_hex(&hex)?;
            hex.clear();
            Ok(Some(key))
        }
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(Error::Keychain(e.to_string())),
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub fn delete_dek() -> Result<()> {
    if disabled() {
        return Ok(());
    }
    let entry = keyring::Entry::new(SERVICE, ACCOUNT)
        .map_err(|e| Error::Keychain(e.to_string()))?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(Error::Keychain(e.to_string())),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn save_dek(_dek: &KeyBytes) -> Result<()> { Ok(()) }

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn load_dek() -> Result<Option<KeyBytes>> { Ok(None) }

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn delete_dek() -> Result<()> { Ok(()) }
