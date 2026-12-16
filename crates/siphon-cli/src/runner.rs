use std::io::{self, Write};
use std::path::Path;

use siphon_core::ipc::{IpcRequest, send_exec_stream};

const MAX_CAPTURE_BYTES: usize = 256 * 1024;

pub struct RunSpec {
    pub source: String,
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<String>,
}

pub struct RunOutcome {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub redacted_count: usize,
    pub duration_ms: u64,
}

/// Delegate command execution strictly to the Siphon daemon over local IPC.
/// Plaintext secrets NEVER cross the IPC boundary; only redacted stdout/stderr chunks return.
pub fn execute(endpoint: &Path, spec: &RunSpec, stream_to_stdio: bool) -> Result<RunOutcome, String> {
    let cwd = spec
        .cwd
        .clone()
        .or_else(|| std::env::current_dir().ok().map(|p| p.display().to_string()));
    let caller_env: Vec<(String, String)> = std::env::vars().collect();

    let req = IpcRequest::ExecCommand {
        source: spec.source.clone(),
        program: spec.program.clone(),
        args: spec.args.clone(),
        env: spec.env.clone(),
        caller_env,
        cwd,
    };

    if stream_to_stdio {
        let mut out = io::stdout();
        let mut err = io::stderr();
        let summary = send_exec_stream(
            endpoint,
            &req,
            |chunk| {
                let _ = out.write_all(chunk);
                let _ = out.flush();
            },
            |chunk| {
                let _ = err.write_all(chunk);
                let _ = err.flush();
            },
        )?;
        Ok(RunOutcome {
            exit_code: summary.exit_code,
            stdout: String::new(),
            stderr: String::new(),
            redacted_count: summary.redacted_count,
            duration_ms: summary.duration_ms,
        })
    } else {
        let mut out_sink = CappedVec::new(MAX_CAPTURE_BYTES);
        let mut err_sink = CappedVec::new(MAX_CAPTURE_BYTES);
        let summary = send_exec_stream(
            endpoint,
            &req,
            |chunk| out_sink.push(chunk),
            |chunk| err_sink.push(chunk),
        )?;
        Ok(RunOutcome {
            exit_code: summary.exit_code,
            stdout: out_sink.into_string(),
            stderr: err_sink.into_string(),
            redacted_count: summary.redacted_count,
            duration_ms: summary.duration_ms,
        })
    }
}

struct CappedVec {
    buf: Vec<u8>,
    max: usize,
    truncated: bool,
}

impl CappedVec {
    fn new(max: usize) -> Self {
        Self { buf: Vec::new(), max, truncated: false }
    }

    fn push(&mut self, data: &[u8]) {
        let remain = self.max.saturating_sub(self.buf.len());
        if remain == 0 {
            self.truncated = true;
            return;
        }
        let take = data.len().min(remain);
        self.buf.extend_from_slice(&data[..take]);
        if take < data.len() {
            self.truncated = true;
        }
    }

    fn into_string(self) -> String {
        let mut text = String::from_utf8_lossy(&self.buf).into_owned();
        if self.truncated {
            text.push_str("\n...[output truncated at 256 KiB]");
        }
        text
    }
}

pub fn format_ipc_err(e: siphon_core::Error) -> String {
    format!("cannot reach Siphon desktop daemon ({e}). Run `siphon status` and make sure Siphon is running and unlocked.")
}
