use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent, window::Color};

use siphon_core::vault::{ApprovalDecision, ApprovalRequest};

use crate::window_mgr::{TrayVisualState, set_tray_state};

pub const APPROVAL_LABEL: &str = "approval";
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

struct PendingApproval {
    request: ApprovalRequest,
    responder: mpsc::SyncSender<ApprovalDecision>,
}

#[derive(Clone, Default)]
pub struct ApprovalCoordinator {
    pending: Arc<Mutex<Option<PendingApproval>>>,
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
        let app_c = app.clone();
        // Brief pause allows approval window to show result confirmation state before closing
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1200));
            let app_inner = app_c.clone();
            let _ = app_c.run_on_main_thread(move || {
                if let Some(win) = app_inner.get_webview_window(APPROVAL_LABEL) {
                    let _ = win.destroy();
                }
            });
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
        let _ = app.run_on_main_thread(move || {
            set_tray_state(&app_for_ui, TrayVisualState::Pending);
            open_approval_window(&app_for_ui, coord);
        });

        let decision = rx.recv_timeout(APPROVAL_TIMEOUT).unwrap_or(ApprovalDecision::Deny);

        if let Ok(mut guard) = self.pending.lock() {
            *guard = None;
        }
        let app_close = app.clone();
        let _ = app.run_on_main_thread(move || {
            set_tray_state(&app_close, TrayVisualState::Unlocked);
        });
        decision
    }
}

fn open_approval_window(app: &AppHandle, coord: ApprovalCoordinator) {
    if let Some(win) = app.get_webview_window(APPROVAL_LABEL) {
        let _ = win.destroy();
    }

    // F-06: `focused(false)` prevents stealing keyboard focus from active apps (no accidental Enter approval)
    let mut builder = WebviewWindowBuilder::new(
        app,
        APPROVAL_LABEL,
        WebviewUrl::App("index.html?mode=approval".into()),
    )
    .title("Siphon 权限确认")
    .inner_size(480.0, 320.0)
    .resizable(false)
    .decorations(false)
    .visible(false)
    .always_on_top(true)
    .skip_taskbar(true)
    .focused(false)
    .background_color(Color(28, 28, 30, 255));

    // Position top-right of primary monitor with 12px margin (below macOS menu bar)
    if let Ok(Some(mon)) = app.primary_monitor() {
        let scale = mon.scale_factor();
        let logical_w = mon.size().width as f64 / scale;
        let x = (logical_w - 480.0 - 12.0).max(12.0);
        let y = if cfg!(target_os = "macos") { 38.0 } else { 12.0 };
        builder = builder.position(x, y);
    } else {
        builder = builder.center();
    }

    if let Ok(win) = builder.build() {
        let app_h = app.clone();
        win.on_window_event(move |ev| {
            if let WindowEvent::CloseRequested { api, .. } = ev {
                api.prevent_close();
                coord.resolve(&app_h, ApprovalDecision::Deny);
            }
        });
    }
}
