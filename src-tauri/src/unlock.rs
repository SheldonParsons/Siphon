use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

use crate::window_mgr;

const UNLOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(45);
const DISMISS_COOLDOWN: Duration = Duration::from_secs(3);

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn siphon_macos_frontmost_pid() -> i32;
    fn siphon_macos_restore_focus(prev_pid: i32, hide_app: i32);
}

#[derive(Default)]
struct UnlockState {
    waiters: usize,
    reason: Option<String>,
    outcome: Option<bool>,
    prev_front_pid: i32,
    last_dismissed_at: Option<Instant>,
}

/// Coordinates lock-free on-demand unlock prompts when an AI assistant / CLI requests
/// vault access while Siphon is still locked (e.g. after silent launch at login).
#[derive(Clone, Default)]
pub struct UnlockCoordinator {
    inner: Arc<(Mutex<UnlockState>, Condvar)>,
}

impl UnlockCoordinator {
    pub fn current_reason(&self) -> Option<String> {
        let Ok(st) = self.inner.0.lock() else {
            return None;
        };
        if st.waiters > 0 && st.outcome.is_none() {
            st.reason.clone()
        } else {
            None
        }
    }

    /// Block the calling IPC thread (without holding `vault.lock()`) while waking the
    /// Siphon unlock window so the user can unlock with Touch ID / Windows Hello / password.
    pub fn request_unlock(&self, app: &AppHandle, reason: &str) -> bool {
        let (lock, cvar) = &*self.inner;
        let mut st = match lock.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };

        if st.waiters == 0
            && st
                .last_dismissed_at
                .is_some_and(|t| t.elapsed() < DISMISS_COOLDOWN)
        {
            return false;
        }

        let is_first = st.waiters == 0;
        if is_first {
            st.outcome = None;
            st.reason = Some(reason.to_string());
            #[cfg(target_os = "macos")]
            {
                st.prev_front_pid = unsafe { siphon_macos_frontmost_pid() };
            }
        }
        st.waiters += 1;
        drop(st);

        if is_first {
            let app_ui = app.clone();
            let reason_owned = reason.to_string();
            let _ = app.run_on_main_thread(move || {
                let _ = app_ui.emit("siphon://unlock-requested", reason_owned);
                window_mgr::open_main_window(&app_ui);
            });
        }

        let deadline = Instant::now() + UNLOCK_WAIT_TIMEOUT;
        let mut st = match lock.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        while st.outcome.is_none() {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next_st, timeout_res) = match cvar.wait_timeout(st, remaining) {
                Ok(r) => r,
                Err(_) => return false,
            };
            st = next_st;
            if timeout_res.timed_out() {
                break;
            }
        }

        let unlocked = st.outcome.unwrap_or(false);
        st.waiters = st.waiters.saturating_sub(1);
        if st.waiters == 0 {
            if !unlocked && st.outcome.is_none() {
                st.last_dismissed_at = Some(Instant::now());
            }
            st.reason = None;
            st.outcome = None;
            st.prev_front_pid = 0;
        }
        unlocked
    }

    /// Wake all waiting IPC callers after the user unlocks Siphon.
    /// If unlock was triggered by an AI/CLI wakeup, smoothly hide the main window
    /// and return focus to the user's previous application.
    pub fn notify_unlocked(&self, app: &AppHandle) {
        let (lock, cvar) = &*self.inner;
        let (had_waiters, prev_pid) = {
            let Ok(mut st) = lock.lock() else {
                return;
            };
            let had = st.waiters > 0 && st.outcome.is_none();
            let pid = st.prev_front_pid;
            if had {
                st.outcome = Some(true);
                st.reason = None;
                st.prev_front_pid = 0;
                cvar.notify_all();
            }
            (had, pid)
        };

        if had_waiters {
            let app_c = app.clone();
            let _ = app.run_on_main_thread(move || {
                window_mgr::hide_main_window(&app_c);
                #[cfg(target_os = "macos")]
                if prev_pid > 0 {
                    unsafe {
                        siphon_macos_restore_focus(prev_pid, 1);
                    }
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = prev_pid;
                }
            });
        }
    }

    /// Cancel any pending unlock wait immediately when the user closes/hides the unlock window.
    pub fn notify_window_dismissed(&self) {
        let (lock, cvar) = &*self.inner;
        let Ok(mut st) = lock.lock() else {
            return;
        };
        if st.waiters > 0 && st.outcome.is_none() {
            st.outcome = Some(false);
            st.reason = None;
            st.last_dismissed_at = Some(Instant::now());
            cvar.notify_all();
        }
    }
}
