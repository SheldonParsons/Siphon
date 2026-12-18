#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod approval;
mod autostart;
mod biometric;
mod clipboard;
mod commands;
mod unlock;
mod updater;
mod window_mgr;

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{
    Emitter, Manager, RunEvent,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

use siphon_core::ipc::{default_endpoint, default_vault_path, serve_ipc};
use siphon_core::vault::{VaultService, dispatch_ipc_stream};

use crate::approval::ApprovalCoordinator;
use crate::commands::SharedVault;
use crate::unlock::UnlockCoordinator;

fn main() {
    let vault_path = default_vault_path();
    let svc = VaultService::open(&vault_path).expect("failed to open Siphon vault database");
    let initial_shortcut = svc.config().shortcut.clone();

    let shared_vault: SharedVault = Arc::new(Mutex::new(svc));
    let approval_coord = ApprovalCoordinator::default();
    let unlock_coord = UnlockCoordinator::default();
    let launched_by_autostart = autostart::is_launched_by_autostart();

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
    let setup_unlock = unlock_coord.clone();

    #[allow(unused_mut)]
    let mut builder = tauri::Builder::default()
        .manage(shared_vault.clone())
        .manage(approval_coord)
        .manage(unlock_coord)
        .manage(updater::PendingUpdate(Mutex::new(None)));

    #[cfg(not(debug_assertions))]
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if !autostart::args_contain_autostart(&args) {
                window_mgr::open_main_window(app);
            }
        }));
    }

    let app = builder
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec![autostart::AUTOSTART_ARG]),
        ))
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
            commands::export_attachment_file,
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
            commands::get_autostart_status,
            commands::set_autostart_enabled,
            commands::list_audits,
            commands::install_cli_to_path,
            commands::get_integration_snippets,
            updater::check_for_update,
            updater::install_update,
        ])
        .setup(move |app| {
            // Wire interactive approval popup, on-demand unlock wakeup & live vault-change notifications
            let app_for_approval = app.handle().clone();
            let app_for_unlock = app.handle().clone();
            let app_for_notify = app.handle().clone();
            let coord_for_approval = setup_coord.clone();
            let coord_for_unlock = setup_unlock.clone();
            if let Ok(mut v) = setup_vault.lock() {
                v.set_approval_handler(Box::new(move |req| {
                    coord_for_approval.prompt(&app_for_approval, req)
                }));
                v.set_unlock_handler(Box::new(move |reason| {
                    coord_for_unlock.request_unlock(&app_for_unlock, reason)
                }));
                v.set_vault_changed_handler(Box::new(move || {
                    let _ = app_for_notify.emit("siphon://vault-changed", ());
                }));
            }
            // macOS Accessory mode: hide from Dock & Cmd+Tab completely
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            // Tray menu & icon
            let open_label = if cfg!(debug_assertions) {
                "打开 Siphon [DEV]"
            } else {
                "打开 Siphon"
            };
            let quit_label = if cfg!(debug_assertions) {
                "退出 Siphon [DEV]"
            } else {
                "退出 Siphon"
            };
            let tooltip = if cfg!(debug_assertions) {
                "Siphon [DEV] — Isolated Dev Vault"
            } else {
                "Siphon — Zero-Exposure Credential Pipe"
            };
            let open_item = MenuItem::with_id(app, "open", open_label, true, None::<&str>)?;
            let lock_item = MenuItem::with_id(app, "lock", "立即锁定保险库", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", quit_label, true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &lock_item, &quit_item])?;

            let mut tray = TrayIconBuilder::with_id(window_mgr::TRAY_ID)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip(tooltip)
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

            // Auto-install bundled `siphon` CLI in release builds so AI agents & terminals work out of the box
            std::thread::spawn(|| {
                commands::ensure_cli_installed_on_startup();
            });

            // Reconcile OS launch-at-login (defaults to enabled on first release launch; respects user changes)
            autostart::reconcile_on_startup(app.handle(), &setup_vault);

            // Launch silently into tray on OS login (`--autostart`), but open main window
            // immediately when the user launches Siphon manually from Launchpad / Desktop / Start Menu.
            if !launched_by_autostart {
                window_mgr::open_main_window(app.handle());
            }

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error building Siphon Tauri application");

    // Keep background tray daemon alive when main WebView window is destroyed
    app.run(|app_handle, event| match event {
        RunEvent::ExitRequested { api, code, .. } => {
            if code.is_none() {
                api.prevent_exit();
            }
        }
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => {
            window_mgr::open_main_window(app_handle);
        }
        _ => {}
    });
}
