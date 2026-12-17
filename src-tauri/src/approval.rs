use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent, window::Color};

use siphon_core::vault::{ApprovalDecision, ApprovalRequest};

use crate::window_mgr::{MAIN_LABEL, TrayVisualState, set_tray_state};

pub const APPROVAL_LABEL: &str = "approval";
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
const APPROVAL_WIDTH: f64 = 500.0;
const APPROVAL_HEIGHT: f64 = 336.0;
const AI_WRITE_WIDTH: f64 = 520.0;
const AI_WRITE_HEIGHT: f64 = 412.0;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn siphon_macos_frontmost_pid() -> i32;
    fn siphon_macos_style_approval_window(ns_window_ptr: *mut std::ffi::c_void);
    fn siphon_macos_restore_focus(prev_pid: i32, hide_app: i32);
}

struct PendingApproval {
    request: ApprovalRequest,
    responder: mpsc::SyncSender<ApprovalDecision>,
}

#[derive(Clone, Default)]
pub struct ApprovalCoordinator {
    pending: Arc<Mutex<Option<PendingApproval>>>,
    prev_front_pid: Arc<AtomicI32>,
    main_was_focused: Arc<AtomicBool>,
}

impl ApprovalCoordinator {
    pub fn current_request(&self) -> Option<ApprovalRequest> {
        self.pending
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|p| p.request.clone()))
    }

    pub fn resolve(&self, app: &AppHandle, decision: ApprovalDecision) {
        if let Ok(mut guard) = self.pending.lock() {
            if let Some(p) = guard.take() {
                let _ = p.responder.send(decision);
            }
        }
        set_tray_state(app, TrayVisualState::Unlocked);
        self.dismiss_window_immediately(app);
    }

    fn dismiss_window_immediately(&self, app: &AppHandle) {
        let app_c = app.clone();
        let prev_pid = self.prev_front_pid.swap(0, Ordering::SeqCst);
        let main_was_focused = self.main_was_focused.swap(false, Ordering::SeqCst);
        let _ = app.run_on_main_thread(move || {
            if let Some(win) = app_c.get_webview_window(APPROVAL_LABEL) {
                let _ = win.destroy();
            }
            // Never pull a hidden or background main window to foreground after closing approval.
            #[cfg(target_os = "macos")]
            if !main_was_focused {
                let main_visible = app_c
                    .get_webview_window(MAIN_LABEL)
                    .and_then(|w| w.is_visible().ok())
                    .unwrap_or(false);
                unsafe {
                    siphon_macos_restore_focus(prev_pid, if main_visible { 0 } else { 1 });
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (prev_pid, main_was_focused);
            }
        });
    }

    /// Block the calling IPC thread until user approves/denies in the popup or 60s timeout expires.
    pub fn prompt(&self, app: &AppHandle, req: &ApprovalRequest) -> ApprovalDecision {
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let Ok(mut guard) = self.pending.lock() else {
                return ApprovalDecision::Deny;
            };
            if guard.is_some() {
                return ApprovalDecision::Deny;
            }
            *guard = Some(PendingApproval {
                request: req.clone(),
                responder: tx,
            });
        }

        let app_for_ui = app.clone();
        let coord = self.clone();
        let is_ai_write = req.kind == "ai_write";
        let _ = app.run_on_main_thread(move || {
            set_tray_state(&app_for_ui, TrayVisualState::Pending);
            open_approval_window(&app_for_ui, coord, is_ai_write);
        });

        let decision = rx.recv_timeout(APPROVAL_TIMEOUT).unwrap_or(ApprovalDecision::Deny);

        if let Ok(mut guard) = self.pending.lock() {
            *guard = None;
        }
        set_tray_state(app, TrayVisualState::Unlocked);
        self.dismiss_window_immediately(app);
        decision
    }
}

fn open_approval_window(app: &AppHandle, coord: ApprovalCoordinator, is_ai_write: bool) {
    if let Some(win) = app.get_webview_window(APPROVAL_LABEL) {
        let _ = win.destroy();
    }

    let (win_w, win_h) = if is_ai_write {
        (AI_WRITE_WIDTH, AI_WRITE_HEIGHT)
    } else {
        (APPROVAL_WIDTH, APPROVAL_HEIGHT)
    };

    let main_focused = app
        .get_webview_window(MAIN_LABEL)
        .map(|w| w.is_visible().unwrap_or(false) && w.is_focused().unwrap_or(false))
        .unwrap_or(false);
    coord.main_was_focused.store(main_focused, Ordering::SeqCst);

    #[cfg(target_os = "macos")]
    {
        let pid = unsafe { siphon_macos_frontmost_pid() };
        coord.prev_front_pid.store(pid, Ordering::SeqCst);
    }

    // F-06: `focused(false)` prevents stealing keyboard focus from active apps (no accidental Enter approval)
    let mut builder = WebviewWindowBuilder::new(
        app,
        APPROVAL_LABEL,
        WebviewUrl::App("index.html?mode=approval".into()),
    )
    .title("Siphon 权限确认")
    .inner_size(win_w, win_h)
    .resizable(false)
    .visible(false)
    .always_on_top(true)
    .skip_taskbar(true)
    .focused(false)
    .shadow(true)
    .background_color(Color(28, 28, 30, 255));

    // macOS: Native rounded window sheet with overlay titlebar (traffic-light buttons hidden below)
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

    // Position top-center, slightly below menu bar (macOS Spotlight / native auth dialog placement)
    if let Ok(Some(mon)) = app.primary_monitor() {
        let scale = mon.scale_factor();
        let origin_x = mon.position().x as f64 / scale;
        let origin_y = mon.position().y as f64 / scale;
        let logical_w = mon.size().width as f64 / scale;
        let logical_h = mon.size().height as f64 / scale;
        let x = origin_x + ((logical_w - win_w) / 2.0).max(16.0);
        let y = origin_y + (logical_h * 0.14).clamp(64.0, 140.0);
        builder = builder.position(x, y);
    } else {
        builder = builder.center();
    }

    if let Ok(win) = builder.build() {
        #[cfg(target_os = "macos")]
        if let Ok(ns_win) = win.ns_window() {
            unsafe {
                siphon_macos_style_approval_window(ns_win);
            }
        }
        let app_h = app.clone();
        win.on_window_event(move |ev| {
            if let WindowEvent::CloseRequested { api, .. } = ev {
                api.prevent_close();
                coord.resolve(&app_h, ApprovalDecision::Deny);
            }
        });
    }
}
