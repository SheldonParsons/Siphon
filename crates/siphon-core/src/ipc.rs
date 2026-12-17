use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::model::{
    AiCreateCredentialReq, AiCredentialView, AiUpdateCredentialReq, AiWriteResult,
};

const MAX_FRAME_LEN: usize = 2 * 1024 * 1024; // 2 MiB

/// Local IPC protocol between `siphon` CLI/MCP and the Siphon Desktop Daemon.
/// SECURITY INVARIANT: No request or response in this protocol EVER transmits plaintext secrets.
/// Secret resolution, subprocess injection, and streaming output redaction happen strictly inside the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    Lock,
    ListCredentials,
    ExecCommand {
        source: String,
        program: String,
        args: Vec<String>,
        env: Vec<(String, String)>,
        #[serde(default)]
        caller_env: Vec<(String, String)>,
        #[serde(default)]
        cwd: Option<String>,
    },
    CreateCredential {
        source: String,
        req: AiCreateCredentialReq,
    },
    UpdateCredential {
        source: String,
        req: AiUpdateCredentialReq,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong,
    Status {
        locked: bool,
        item_count: usize,
        ai_visible_count: usize,
        idle_lock_seconds: u64,
    },
    Ok,
    Credentials {
        items: Vec<AiCredentialView>,
    },
    CredentialWritten {
        result: AiWriteResult,
    },
    StdoutChunk {
        data: Vec<u8>,
    },
    StderrChunk {
        data: Vec<u8>,
    },
    ExecDone {
        exit_code: i32,
        redacted_count: usize,
        duration_ms: u64,
    },
    Error {
        code: String,
        message: String,
    },
}

impl IpcResponse {
    pub fn from_err(e: &Error) -> Self {
        Self::Error {
            code: e.code().to_string(),
            message: e.to_string(),
        }
    }
}

pub struct ExecSummary {
    pub exit_code: i32,
    pub redacted_count: usize,
    pub duration_ms: u64,
}

pub fn default_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("SIPHON_DATA_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    let dir_name = if cfg!(debug_assertions) {
        "Siphon-Dev"
    } else {
        "Siphon"
    };
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join("Library/Application Support").join(dir_name);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join(dir_name);
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let linux_dir = if cfg!(debug_assertions) { "siphon-dev" } else { "siphon" };
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(xdg).join(linux_dir);
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".local/share").join(linux_dir);
        }
    }
    PathBuf::from(if cfg!(debug_assertions) { ".siphon-dev" } else { ".siphon" })
}

pub fn default_vault_path() -> PathBuf {
    default_data_dir().join("vault.db")
}

pub fn default_endpoint() -> PathBuf {
    #[cfg(unix)]
    {
        default_data_dir().join("siphon.sock")
    }
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".into());
        if cfg!(debug_assertions) {
            PathBuf::from(format!(r"\\.\pipe\siphon-dev-{user}"))
        } else {
            PathBuf::from(format!(r"\\.\pipe\siphon-{user}"))
        }
    }
}

pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> Result<()> {
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_FRAME_LEN {
        return Err(Error::InvalidInput("IPC frame exceeds max size".into()));
    }
    let len = (payload.len() as u32).to_be_bytes();
    w.write_all(&len)?;
    w.write_all(&payload)?;
    w.flush()?;
    Ok(())
}

pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(r: &mut R) -> Result<T> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_LEN {
        return Err(Error::InvalidInput("invalid IPC frame length".into()));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

/// Single-response client call (Ping / Status / Lock / ListCredentials).
pub fn send_request(endpoint: &Path, req: &IpcRequest) -> Result<IpcResponse> {
    let mut stream = connect_endpoint(endpoint)?;
    write_frame(&mut stream, req)?;
    read_frame(&mut stream)
}

/// Streaming client call for `IpcRequest::ExecCommand`.
/// Receives already-redacted stdout/stderr chunks in real time until `ExecDone` or `Error`.
pub fn send_exec_stream<FOut, FErr>(
    endpoint: &Path,
    req: &IpcRequest,
    mut on_stdout: FOut,
    mut on_stderr: FErr,
) -> std::result::Result<ExecSummary, String>
where
    FOut: FnMut(&[u8]),
    FErr: FnMut(&[u8]),
{
    let mut stream = connect_endpoint(endpoint).map_err(|e| {
        format!("cannot reach Siphon desktop daemon ({e}). Run `siphon status` and make sure Siphon is running and unlocked.")
    })?;
    write_frame(&mut stream, req).map_err(|e| format!("IPC write error: {e}"))?;

    loop {
        let frame: IpcResponse = read_frame(&mut stream).map_err(|e| format!("IPC read error: {e}"))?;
        match frame {
            IpcResponse::StdoutChunk { data } => on_stdout(&data),
            IpcResponse::StderrChunk { data } => on_stderr(&data),
            IpcResponse::ExecDone {
                exit_code,
                redacted_count,
                duration_ms,
            } => {
                return Ok(ExecSummary {
                    exit_code,
                    redacted_count,
                    duration_ms,
                });
            }
            IpcResponse::Error { code, message } => return Err(format!("[{code}] {message}")),
            other => return Err(format!("unexpected daemon frame: {other:?}")),
        }
    }
}

#[cfg(unix)]
fn connect_endpoint(endpoint: &Path) -> Result<std::os::unix::net::UnixStream> {
    Ok(std::os::unix::net::UnixStream::connect(endpoint)?)
}

#[cfg(windows)]
fn connect_endpoint(endpoint: &Path) -> Result<std::fs::File> {
    Ok(std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(endpoint)?)
}

/// Thread-safe frame sender passed into streaming IPC handlers.
#[derive(Clone)]
pub struct FrameSender {
    inner: std::sync::Arc<std::sync::Mutex<Box<dyn Write + Send>>>,
}

impl FrameSender {
    fn new<W: Write + Send + 'static>(w: W) -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(Box::new(w))),
        }
    }

    pub fn send(&self, resp: &IpcResponse) -> Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| Error::Io(std::io::Error::other("ipc writer poisoned")))?;
        write_frame(&mut *guard, resp)
    }
}

/// Blocking streaming IPC server loop (runs on a dedicated background thread inside the daemon).
#[cfg(unix)]
pub fn serve_ipc<F>(endpoint: &Path, handler: F) -> Result<()>
where
    F: Fn(IpcRequest, &FrameSender) + Send + Sync + 'static,
{
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    if let Some(parent) = endpoint.parent() {
        std::fs::create_dir_all(parent)?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    if endpoint.exists() {
        let _ = std::fs::remove_file(endpoint);
    }
    let listener = UnixListener::bind(endpoint)?;
    std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o600))?;

    let handler = std::sync::Arc::new(handler);
    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else { continue };
        if !verify_peer_uid(&stream) {
            let _ = write_frame(
                &mut stream,
                &IpcResponse::Error {
                    code: "UNAUTHORIZED".into(),
                    message: "peer UID mismatch".into(),
                },
            );
            continue;
        }
        let peer_tag = inspect_peer_identity(&stream);
        let h = handler.clone();
        std::thread::spawn(move || {
            let Ok(writer_clone) = stream.try_clone() else { return };
            let sender = FrameSender::new(writer_clone);
            match read_frame::<_, IpcRequest>(&mut stream) {
                Ok(mut req) => {
                    // P1: Attach kernel-verified peer PID & process name to ExecCommand audit source
                    if let IpcRequest::ExecCommand { ref mut source, .. } = req {
                        if let Some(ref tag) = peer_tag {
                            *source = format!("{source} ({tag})");
                        }
                    }
                    h(req, &sender);
                }
                Err(e) => {
                    let _ = sender.send(&IpcResponse::from_err(&e));
                }
            }
        });
    }
    Ok(())
}

#[cfg(unix)]
fn inspect_peer_identity(stream: &std::os::unix::net::UnixStream) -> Option<String> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();

    #[cfg(target_os = "macos")]
    {
        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 0x002;
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let ok = unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut len,
            ) == 0
        };
        if !ok || pid <= 0 {
            return None;
        }
        unsafe extern "C" {
            fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
        }
        let mut buf = [0u8; 4096];
        let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n > 0 {
            let path = String::from_utf8_lossy(&buf[..n as usize]);
            let name = Path::new(path.as_ref())
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown");
            return Some(format!("pid={pid}, {name}"));
        }
        Some(format!("pid={pid}"))
    }

    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let ok = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            ) == 0
        };
        if !ok || cred.pid <= 0 {
            return None;
        }
        let comm = std::fs::read_to_string(format!("/proc/{}/comm", cred.pid))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        match comm {
            Some(name) => Some(format!("pid={}, {name}", cred.pid)),
            None => Some(format!("pid={}", cred.pid)),
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = fd;
        None
    }
}

#[cfg(unix)]
fn verify_peer_uid(stream: &std::os::unix::net::UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let my_uid = unsafe { libc::geteuid() };

    #[cfg(target_os = "macos")]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        unsafe { libc::getpeereid(fd, &mut euid, &mut egid) == 0 && euid == my_uid }
    }
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            ) == 0
                && cred.uid == my_uid
        }
    }
}

#[cfg(windows)]
pub fn serve_ipc<F>(endpoint: &Path, handler: F) -> Result<()>
where
    F: Fn(IpcRequest, &FrameSender) + Send + Sync + 'static,
{
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    let wide: Vec<u16> = OsStr::new(endpoint)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // F-13: Protected Owner-only DACL (OW = current user SID, GA = Generic All)
    let sddl: Vec<u16> = OsStr::new("D:P(A;;GA;;;OW)")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) != 0
    };
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: if sd_ok { sd } else { std::ptr::null_mut() },
        bInheritHandle: 0,
    };

    let handler = std::sync::Arc::new(handler);

    let res = loop {
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                if sd_ok { &sa } else { std::ptr::null() },
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            break Err(Error::Io(std::io::Error::last_os_error()));
        }
        let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) != 0 };
        if !connected {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(535) {
                unsafe { CloseHandle(handle) };
                continue;
            }
        }
        let h = handler.clone();
        let raw_handle = handle as usize;
        std::thread::spawn(move || {
            let h_ptr = raw_handle as RawHandle;
            let mut file = unsafe { std::fs::File::from_raw_handle(h_ptr) };
            let req = read_frame::<_, IpcRequest>(&mut file);
            let sender = FrameSender::new(file);
            match req {
                Ok(r) => h(r, &sender),
                Err(e) => {
                    let _ = sender.send(&IpcResponse::from_err(&e));
                }
            }
            unsafe { DisconnectNamedPipe(h_ptr) };
        });
    };
    if sd_ok && !sd.is_null() {
        unsafe { LocalFree(sd) };
    }
    res
}
