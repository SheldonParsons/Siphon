#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod approval;
mod biometric;
mod clipboard;
mod commands;
mod updater;
mod window_mgr;

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{
    Manager, RunEvent,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

use siphon_core::ipc::{default_endpoint, default_vault_path, serve_ipc};
use siphon_core::vault::{VaultService, dispatch_ipc_stream};

use crate::approval::ApprovalCoordinator;
use crate::commands::SharedVault;

fn main() {
    let vault_path = default_vault_path();
    let svc = VaultService::open(&vault_path).expect("failed to open Siphon vault database");
    let initial_shortcut = svc.config().shortcut.clone();

    let shared_vault: SharedVault = Arc::new(Mutex::new(svc));
    let approval_coord = ApprovalCoordinator::default();

    // Background local IPC server thread (serves `siphon` CLI & `siphon mcp` with zero plaintext over IPC)
    let ipc_vault = shared_vault.clone();
    std::thread::spawn(move || {
        let endpoint = default_endpoint();
        let _ = serve_ipc(&endpoint, move |req, sender| {
            dispatch_ipc_stream(&ipc_vault, req, sender);
        });
    });

    // Lightweight idle auto-lock watchdog (respects idle_lock_seconds == 0 as disabled)
    let watchdog_vault = shared_vault.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(15));
        if let Ok(mut v) = watchdog_vault.lock() {
            v.check_idle_lock();
        }
    });

    let setup_vault = shared_vault.clone();
    let setup_coord = approval_coord.clone();

    let app = tauri::Builder::default()
        .manage(shared_vault.clone())
        .manage(approval_coord)
        .manage(updater::PendingUpdate(Mutex::new(None)))
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            window_mgr::open_main_window(app);
        }))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            commands::reveal_window,
            commands::get_bootstrap_state,
            commands::init_vault,
            commands::unlock_vault,
            commands::unlock_with_keychain,
            commands::lock_vault,
            commands::list_records,
            commands::get_item_masked,
            commands::reveal_item_field,
            commands::copy_item_field,
            commands::export_key_file,
            commands::patch_item_ai_meta,
            commands::get_item_detail,
            commands::upsert_item,
            commands::delete_item,
            commands::renew_token,
            commands::get_item_totp,
            commands::parse_otpauth,
            commands::decode_totp_qr,
            commands::export_vault_backup,
            commands::import_vault_backup,
            commands::get_pending_approval,
            commands::resolve_approval,
            commands::copy_secret,
            commands::update_config,
            commands::list_audits,
            commands::install_cli_to_path,
            commands::get_integration_snippets,
            updater::check_for_update,
            updater::install_update,
        ])
        .setup(move |app| {
            // Wire interactive approval popup handler into VaultService
            let app_for_approval = app.handle().clone();
            let coord_for_approval = setup_coord.clone();
            if let Ok(mut v) = setup_vault.lock() {
                v.set_approval_handler(Box::new(move |req| {
                    coord_for_approval.prompt(&app_for_approval, req)
                }));
            }
            // macOS Accessory mode: hide from Dock & Cmd+Tab completely
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            // Tray menu & icon
            let open_item = MenuItem::with_id(app, "open", "打开 Siphon", true, None::<&str>)?;
            let lock_item = MenuItem::with_id(app, "lock", "立即锁定保险库", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出 Siphon", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &lock_item, &quit_item])?;

            let mut tray = TrayIconBuilder::with_id(window_mgr::TRAY_ID)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("Siphon — Zero-Exposure Credential Pipe")
                .on_menu_event(|app, ev| match ev.id.as_ref() {
                    "open" => window_mgr::open_main_window(app),
                    "lock" => {
                        if let Some(v) = app.try_state::<SharedVault>() {
                            if let Ok(mut guard) = v.lock() {
                                guard.lock();
                            }
                        }
                        window_mgr::set_tray_state(app, window_mgr::TrayVisualState::Locked);
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = ev
                    {
                        window_mgr::toggle_main_window(tray.app_handle());
                    }
                });

            let initial_locked = setup_vault
                .lock()
                .map(|mut v| v.is_locked())
                .unwrap_or(true);
            let tray_state = if initial_locked {
                window_mgr::TrayVisualState::Locked
            } else {
                window_mgr::TrayVisualState::Unlocked
            };
            if let Some(icon) = window_mgr::tray_image(tray_state).or_else(|| app.default_window_icon().cloned()) {
                tray = tray.icon(icon);
                #[cfg(target_os = "macos")]
                {
                    tray = tray.icon_as_template(true);
                }
            }
            tray.build(app)?;

            // Register global shortcut (default CmdOrCtrl+Shift+K)
            if !initial_shortcut.trim().is_empty() {
                let _ = window_mgr::register_shortcut(app.handle(), &initial_shortcut);
            }

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error building Siphon Tauri application");

    // Keep background tray daemon alive when main WebView window is destroyed
    app.run(|_app_handle, event| {
        if let RunEvent::ExitRequested { api, code, .. } = event {
            if code.is_none() {
                api.prevent_exit();
            }
        }
    });
}
