use serde::Serialize;
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, State, WebviewWindow};
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::commands::require_main_window_label;

pub struct PendingUpdate(pub Mutex<Option<Update>>);

#[derive(Clone, Serialize)]
pub struct UpdateInfo {
    pub available: bool,
    pub configured: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub notes: Option<String>,
    pub pub_date: Option<String>,
}

#[derive(Clone, Serialize)]
struct UpdateProgressPayload {
    downloaded: u64,
    total: Option<u64>,
    stage: &'static str,
}

#[tauri::command]
pub async fn check_for_update(
    window: WebviewWindow,
    app: AppHandle,
    pending: State<'_, PendingUpdate>,
) -> Result<UpdateInfo, String> {
    require_main_window_label(window.label())?;
    let current_version = app.package_info().version.to_string();

    let updater = match app.updater() {
        Ok(u) => u,
        Err(e) => {
            let msg = e.to_string();
            // Graceful unconfigured state when signing pubkey has not been set yet
            if msg.to_ascii_lowercase().contains("pubkey") || msg.to_ascii_lowercase().contains("empty") {
                return Ok(UpdateInfo {
                    available: false,
                    configured: false,
                    current_version,
                    latest_version: None,
                    notes: None,
                    pub_date: None,
                });
            }
            return Err(msg);
        }
    };

    match updater.check().await {
        Ok(Some(update)) => {
            let info = UpdateInfo {
                available: true,
                configured: true,
                current_version,
                latest_version: Some(update.version.clone()),
                notes: update.body.clone(),
                pub_date: update.date.map(|d| d.to_string()),
            };
            if let Ok(mut guard) = pending.0.lock() {
                *guard = Some(update);
            }
            Ok(info)
        }
        Ok(None) => {
            if let Ok(mut guard) = pending.0.lock() {
                *guard = None;
            }
            Ok(UpdateInfo {
                available: false,
                configured: true,
                current_version,
                latest_version: None,
                notes: None,
                pub_date: None,
            })
        }
        Err(e) => {
            let msg = e.to_string();
            if msg.to_ascii_lowercase().contains("pubkey") {
                return Ok(UpdateInfo {
                    available: false,
                    configured: false,
                    current_version,
                    latest_version: None,
                    notes: None,
                    pub_date: None,
                });
            }
            Err(format!("检查更新失败: {msg}"))
        }
    }
}

#[tauri::command]
pub async fn install_update(
    window: WebviewWindow,
    app: AppHandle,
    pending: State<'_, PendingUpdate>,
) -> Result<(), String> {
    require_main_window_label(window.label())?;

    let cached = pending.0.lock().ok().and_then(|mut g| g.take());
    let update = match cached {
        Some(u) => u,
        None => {
            let updater = app.updater().map_err(|e| format!("更新器未配置: {e}"))?;
            updater
                .check()
                .await
                .map_err(|e| format!("检查更新失败: {e}"))?
                .ok_or_else(|| "当前已是最新版本".to_string())?
        }
    };

    let mut downloaded: u64 = 0;
    let app_prog = app.clone();
    let app_done = app.clone();

    update
        .download_and_install(
            move |chunk_len, content_len| {
                downloaded = downloaded.saturating_add(chunk_len as u64);
                let _ = app_prog.emit(
                    "siphon://update-progress",
                    UpdateProgressPayload {
                        downloaded,
                        total: content_len,
                        stage: "downloading",
                    },
                );
            },
            move || {
                let _ = app_done.emit(
                    "siphon://update-progress",
                    UpdateProgressPayload {
                        downloaded: 100,
                        total: Some(100),
                        stage: "installing",
                    },
                );
            },
        )
        .await
        .map_err(|e| format!("下载或安装更新失败: {e}"))?;

    // On macOS/Linux, relaunch seamlessly into the newly installed bundle.
    // On Windows, NSIS quiet mode handles closing & relaunching automatically;
    // calling restart() here ensures relaunch if installer already returned.
    app.restart();
}
