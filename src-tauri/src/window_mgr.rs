use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent, image::Image, window::Color};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

pub const MAIN_LABEL: &str = "main";
pub const TRAY_ID: &str = "siphon-tray";
const IDLE_WEBVIEW_DESTROY_SECS: u64 = 300; // Destroy hidden WebView after 5 min idle to reclaim RAM

static HIDE_GEN: AtomicU64 = AtomicU64::new(0);

const ICON_UNLOCKED: &[u8] = include_bytes!("../icons/menubar-unlocked.png");
const ICON_LOCKED: &[u8] = include_bytes!("../icons/menubar-locked.png");
const ICON_PENDING: &[u8] = include_bytes!("../icons/menubar-pending.png");

#[derive(Clone, Copy)]
pub enum TrayVisualState {
    Unlocked,
    Locked,
    Pending,
}

pub fn tray_image(state: TrayVisualState) -> Option<Image<'static>> {
    let bytes = match state {
        TrayVisualState::Unlocked => ICON_UNLOCKED,
        TrayVisualState::Locked => ICON_LOCKED,
        TrayVisualState::Pending => ICON_PENDING,
    };
    Image::from_bytes(bytes).ok()
}

pub fn set_tray_state(app: &AppHandle, state: TrayVisualState) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Some(img) = tray_image(state) {
            let _ = tray.set_icon(Some(img));
            #[cfg(target_os = "macos")]
            let _ = tray.set_icon_as_template(true);
        }
    }
}

#[cfg(target_os = "macos")]
fn activate_macos_app(app: &AppHandle) {
    let _ = app.run_on_main_thread(|| {
        use objc2_app_kit::NSApplication;
        use objc2_foundation::MainThreadMarker;
        if let Some(mtm) = MainThreadMarker::new() {
            let ns_app = NSApplication::sharedApplication(mtm);
            #[allow(deprecated)]
            ns_app.activateIgnoringOtherApps(true);
        }
    });
}

#[cfg(not(target_os = "macos"))]
fn activate_macos_app(_app: &AppHandle) {}

pub fn bring_to_front(app: &AppHandle, win: &WebviewWindow) {
    // Cancel any pending idle-destroy timer
    HIDE_GEN.fetch_add(1, Ordering::SeqCst);
    let _ = win.unminimize();
    let _ = win.show();
    activate_macos_app(app);
    let _ = win.set_focus();
}

/// Warm-hide the main window for instant (<16ms) re-open, and destroy the WebView
/// automatically if it remains hidden for 5 minutes to keep background RAM minimal.
pub fn hide_main_window(app: &AppHandle) {
    if let Some(unlock) = app.try_state::<crate::unlock::UnlockCoordinator>() {
        unlock.notify_window_dismissed();
    }
    let Some(win) = app.get_webview_window(MAIN_LABEL) else {
        return;
    };
    let _ = win.hide();
    let seq = HIDE_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    let app_idle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(IDLE_WEBVIEW_DESTROY_SECS));
        if HIDE_GEN.load(Ordering::SeqCst) != seq {
            return;
        }
        let app_inner = app_idle.clone();
        let _ = app_idle.run_on_main_thread(move || {
            if HIDE_GEN.load(Ordering::SeqCst) != seq {
                return;
            }
            if let Some(w) = app_inner.get_webview_window(MAIN_LABEL) {
                if !w.is_visible().unwrap_or(true) {
                    let _ = w.destroy();
                }
            }
        });
    });
}

pub fn reveal_window(app: &AppHandle, label: &str) {
    if let Some(win) = app.get_webview_window(label) {
        if label == "approval" {
            // F-06: Show approval popup without stealing keyboard focus from user's active window
            let _ = win.show();
        } else {
            bring_to_front(app, &win);
        }
    }
}

/// Smart toggle for tray click & global hotkey (`CmdOrCtrl+Shift+K`):
/// - Not created -> create & bring to front
/// - Hidden or buried behind other apps -> show instantly & bring to front (<16ms)
/// - Visible and already focused -> warm-hide (auto-destroys WebView after 5 min idle)
pub fn toggle_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window(MAIN_LABEL) {
        let is_front = win.is_visible().unwrap_or(false) && win.is_focused().unwrap_or(false);
        if is_front {
            hide_main_window(app);
        } else {
            bring_to_front(app, &win);
        }
    } else {
        open_main_window(app);
    }
}

pub fn open_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window(MAIN_LABEL) {
        bring_to_front(app, &win);
        return;
    }

    // Start hidden until React commits its first frame (prevents WKWebView white flash)
    let title = if cfg!(debug_assertions) {
        "Siphon [DEV]"
    } else {
        "Siphon"
    };
    let mut builder = WebviewWindowBuilder::new(app, MAIN_LABEL, WebviewUrl::App("index.html".into()))
        .title(title)
        .inner_size(1120.0, 720.0)
        .min_inner_size(900.0, 600.0)
        .center()
        .visible(false)
        .skip_taskbar(true)
        .resizable(true)
        .focused(true)
        .background_color(Color(28, 28, 30, 255));

    #[cfg(target_os = "macos")]
    {
        builder = builder
            .title_bar_style(tauri::TitleBarStyle::Overlay)
            .hidden_title(true);
    }
    #[cfg(not(target_os = "macos"))]
    {
        builder = builder.decorations(false);
    }

    if let Ok(win) = builder.build() {
        let app_close = app.clone();
        win.on_window_event(move |event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                hide_main_window(&app_close);
            }
        });
        // Safety fallback in case frontend reveal signal is delayed
        let app_fb = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let app_inner = app_fb.clone();
            let _ = app_fb.run_on_main_thread(move || {
                if let Some(w) = app_inner.get_webview_window(MAIN_LABEL) {
                    if !w.is_visible().unwrap_or(true) {
                        bring_to_front(&app_inner, &w);
                    }
                }
            });
        });
    }
}

pub fn register_shortcut(app: &AppHandle, shortcut_str: &str) -> Result<(), String> {
    app.global_shortcut()
        .on_shortcut(shortcut_str, |app, _shortcut, event| {
            if event.state == ShortcutState::Pressed {
                toggle_main_window(app);
            }
        })
        .map_err(|e| format!("failed to register shortcut '{shortcut_str}': {e}"))
}
