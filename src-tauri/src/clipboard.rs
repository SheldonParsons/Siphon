use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use siphon_core::crypto::sha256_hex;

static COPY_GEN: AtomicU64 = AtomicU64::new(0);

/// Copy text to system clipboard. If `is_secret`, marks the clipboard as concealed on macOS
/// (`ConcealedType` / `TransientType`) and excludes from Windows 11 `Win+V` Clipboard History
/// & Cloud Clipboard. If `clear_after_secs > 0`, auto-clears after the delay ONLY if the
/// clipboard still holds this exact value.
pub fn copy_with_guard(text: &str, is_secret: bool, clear_after_secs: u64) -> Result<(), String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| format!("clipboard unavailable: {e}"))?;

    #[cfg(target_os = "windows")]
    {
        use arboard::SetExtWindows;
        if is_secret {
            cb.set()
                .exclude_from_monitoring()
                .text(text.to_string())
                .map_err(|e| format!("failed to set clipboard: {e}"))?;
        } else {
            cb.set_text(text.to_string())
                .map_err(|e| format!("failed to set clipboard: {e}"))?;
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        cb.set_text(text.to_string())
            .map_err(|e| format!("failed to set clipboard: {e}"))?;
    }

    if is_secret {
        #[cfg(target_os = "macos")]
        mark_macos_concealed();
    }

    if clear_after_secs > 0 {

        let expected_hash = sha256_hex(text.as_bytes());
        let seq = COPY_GEN.fetch_add(1, Ordering::SeqCst) + 1;
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(clear_after_secs));
            if COPY_GEN.load(Ordering::SeqCst) != seq {
                return;
            }
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if let Ok(current) = cb.get_text() {
                    if sha256_hex(current.as_bytes()) == expected_hash {
                        let _ = cb.clear();
                    }
                }
            }
        });
    }
    Ok(())
}

/// Tag current NSPasteboard entry as concealed & transient (nspasteboard.org standard)
/// so clipboard managers (Raycast / Paste / Alfred) skip recording passwords.
#[cfg(target_os = "macos")]
fn mark_macos_concealed() {
    use objc2_app_kit::NSPasteboard;
    use objc2_foundation::{NSData, NSString};

    let pb = NSPasteboard::generalPasteboard();
    let empty = NSData::new();
    let concealed = NSString::from_str("org.nspasteboard.ConcealedType");
    let transient = NSString::from_str("org.nspasteboard.TransientType");
    pb.setData_forType(Some(&empty), &concealed);
    pb.setData_forType(Some(&empty), &transient);
}
