use serde::Serialize;
use tauri::AppHandle;
use tauri_plugin_autostart::ManagerExt;

use crate::commands::SharedVault;

pub const AUTOSTART_ARG: &str = "--autostart";

#[derive(Debug, Clone, Serialize)]
pub struct AutostartStatus {
    pub supported: bool,
    pub enabled: bool,
    pub is_dev_mode: bool,
}

pub fn is_launched_by_autostart() -> bool {
    std::env::args().any(|a| a == AUTOSTART_ARG)
}

#[cfg(not(debug_assertions))]
pub fn args_contain_autostart(args: &[String]) -> bool {
    args.iter().any(|a| a == AUTOSTART_ARG)
}

/// Query live OS login-item status (never touches OS login items in dev builds).
pub fn status(app: &AppHandle) -> AutostartStatus {
    if cfg!(debug_assertions) {
        return AutostartStatus {
            supported: false,
            enabled: false,
            is_dev_mode: true,
        };
    }
    let enabled = app.autolaunch().is_enabled().unwrap_or(false);
    AutostartStatus {
        supported: true,
        enabled,
        is_dev_mode: false,
    }
}

/// Toggle OS launch-at-login and persist the user's explicit preference.
pub fn set_enabled(
    app: &AppHandle,
    vault: &SharedVault,
    enabled: bool,
) -> Result<AutostartStatus, String> {
    if cfg!(debug_assertions) {
        return Err("开发模式不支持修改开机自启，请在正式版中设置".into());
    }

    if enabled {
        app.autolaunch()
            .enable()
            .map_err(|e| format!("failed to enable launch at login: {e}"))?;
    } else {
        app.autolaunch()
            .disable()
            .map_err(|e| format!("failed to disable launch at login: {e}"))?;
    }

    if let Ok(mut svc) = vault.lock() {
        let mut cfg = svc.config().clone();
        cfg.auto_start = enabled;
        cfg.auto_start_initialized = true;
        let _ = svc.update_config(cfg);
    }

    Ok(status(app))
}

/// Reconcile OS login-item registration on release startup:
/// 1. First launch (new install or upgrade): enable launch-at-login once by default
///    and mark `auto_start_initialized = true`.
/// 2. Subsequent launches: if OS reports autostart is still enabled, silently refresh
///    the registered executable path in case the app was moved (e.g. Downloads -> Applications);
///    if the user disabled Siphon in macOS Login Items or Windows Task Manager, respect that choice.
pub fn reconcile_on_startup(app: &AppHandle, vault: &SharedVault) {
    if cfg!(debug_assertions) {
        return;
    }

    let (want_default, initialized) = match vault.lock() {
        Ok(svc) => {
            let cfg = svc.config();
            (cfg.auto_start, cfg.auto_start_initialized)
        }
        Err(_) => return,
    };

    if !initialized {
        if want_default {
            let _ = app.autolaunch().enable();
        }
        if let Ok(mut svc) = vault.lock() {
            let mut cfg = svc.config().clone();
            cfg.auto_start_initialized = true;
            let _ = svc.update_config(cfg);
        }
    } else if app.autolaunch().is_enabled().unwrap_or(false) {
        // Refresh path silently in case the app bundle or installer moved
        let _ = app.autolaunch().enable();
    }
}
