use std::ffi::OsStr;
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

use crate::http::HttpClient;

const DEFAULT_CLI_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_SERVER_READY_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_HTTP_CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use std::ptr;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[allow(dead_code)]
    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[allow(dead_code)]
    #[repr(C)]
    pub(crate) struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            h_job: *mut c_void,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    /// RAII Win32 Job Object handle configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    /// When dropped (or on abrupt `ExitProcess`), the Windows kernel closes the Job handle and
    /// terminates all assigned child processes and descendants.
    #[derive(Debug)]
    pub struct ChildJobGuard {
        handle: *mut c_void,
    }

    // SAFETY: `ChildJobGuard` exclusively owns a unique Win32 Job Object kernel HANDLE that is
    // never aliased, copied, or mutated except in `Drop::drop(&mut self)`. Sending across threads is safe.
    unsafe impl Send for ChildJobGuard {}
    // SAFETY: No shared mutation is possible via `&ChildJobGuard`; only `&mut self` in `Drop` closes
    // the owned handle, so sharing references across threads (e.g. `Arc<SandboxedTracebox>`) is safe.
    unsafe impl Sync for ChildJobGuard {}

    impl ChildJobGuard {
        /// Creates a new anonymous Win32 Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
        /// and assigns `child` to it.
        pub fn assign_new(child: &mut Child) -> Result<Self, String> {
            // SAFETY: Passing null security attributes and null name creates an unnamed private job object.
            let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            if handle.is_null() {
                // SAFETY: `GetLastError` reads thread-local Win32 error state.
                let err = unsafe { GetLastError() };
                return Err(format!("CreateJobObjectW failed (GetLastError={err})"));
            }

            let guard = Self { handle };

            // SAFETY: `JobObjectExtendedLimitInformation` is a plain-old-data `#[repr(C)]` struct.
            let mut info: JobObjectExtendedLimitInformation = unsafe { zeroed() };
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            // SAFETY: `guard.handle` is a valid Job Object handle and `info` matches class 9 ABI.
            let ok_info = unsafe {
                SetInformationJobObject(
                    guard.handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    ptr::from_ref(&info).cast::<c_void>(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok_info == 0 {
                // SAFETY: `GetLastError` reads thread-local Win32 error state.
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed (GetLastError={err})"
                ));
            }

            // SAFETY: `guard.handle` is valid and `child.as_raw_handle()` is the live process HANDLE.
            let ok_assign = unsafe { AssignProcessToJobObject(guard.handle, child.as_raw_handle()) };
            if ok_assign == 0 {
                // SAFETY: `GetLastError` reads thread-local Win32 error state.
                let err = unsafe { GetLastError() };
                // If the child already exited before assignment, preserve early-exit diagnostics
                // instead of masking stdout/stderr inside `wait_until_ready` / `try_wait`.
                if let Ok(Some(_)) = child.try_wait() {
                    return Ok(guard);
                }
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("AssignProcessToJobObject failed (GetLastError={err})"));
            }

            Ok(guard)
        }
    }

    impl Drop for ChildJobGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` is a valid owned Job Object handle from `CreateJobObjectW`.
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
                self.handle = ptr::null_mut();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn extended_limit_info_size() -> usize {
        size_of::<JobObjectExtendedLimitInformation>()
    }
}

#[cfg(not(windows))]
mod win_job {
    use std::process::Child;

    #[derive(Debug)]
    pub struct ChildJobGuard;

    impl ChildJobGuard {
        pub fn assign_new(_child: &mut Child) -> Result<Self, String> {
            Ok(Self)
        }
    }
}

pub use win_job::ChildJobGuard;

#[cfg(all(test, windows))]
pub(crate) fn extended_limit_info_size() -> usize {
    win_job::extended_limit_info_size()
}

/// Captured output from executing `tracebox.exe` CLI commands.
#[derive(Debug, Clone)]
pub struct CliOutput {
    pub status_code: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
struct SandboxDirs {
    root: PathBuf,
    userprofile: PathBuf,
    localappdata: PathBuf,
    appdata: PathBuf,
    netpulse: PathBuf,
}

fn prepare_sandbox_dirs(base: &Path) -> Result<SandboxDirs, String> {
    let root = base.join("root");
    let userprofile = base.join("userprofile");
    let localappdata = base.join("localappdata");
    let appdata = base.join("appdata");
    let netpulse = base.join("netpulse");

    for dir in [
        &root,
        &root.join("data"),
        &root.join("logs"),
        &root.join("rules"),
        &userprofile,
        &userprofile.join("Documents"),
        &localappdata,
        &appdata,
        &netpulse,
    ] {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create sandbox dir '{}': {e}", dir.display()))?;
    }

    Ok(SandboxDirs {
        root,
        userprofile,
        localappdata,
        appdata,
        netpulse,
    })
}

fn apply_sandbox_env(cmd: &mut Command, dirs: &SandboxDirs) {
    cmd.env("TRACEBOX_ROOT", &dirs.root)
        .env("USERPROFILE", &dirs.userprofile)
        .env("HOME", &dirs.userprofile)
        .env("LOCALAPPDATA", &dirs.localappdata)
        .env("APPDATA", &dirs.appdata)
        .env("TRACEBOX_NETPULSE_DIR", &dirs.netpulse)
        .env("TRACEBOX_AI_MODE", "offline")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .env_remove("OPENAI_API_KEY");
}

pub(crate) fn resolve_tracebox_bin_with(
    explicit_env: Option<&OsStr>,
    manifest_dir: &Path,
) -> Result<PathBuf, String> {
    if let Some(raw) = explicit_env {
        if !raw.is_empty() {
            let explicit = PathBuf::from(raw);
            if explicit.is_file() {
                return Ok(explicit);
            }
            return Err(format!(
                "TRACEBOX_BIN is set to '{}' which does not exist or is not a file",
                explicit.display()
            ));
        }
    }

    let candidates = [
        manifest_dir.join("..").join("rust-app").join("target").join("release").join("tracebox.exe"),
        manifest_dir.join("..").join("rust-app").join("target").join("debug").join("tracebox.exe"),
        PathBuf::from("rust-app/target/release/tracebox.exe"),
        PathBuf::from("rust-app/target/debug/tracebox.exe"),
    ];

    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(candidate.clone());
        }
    }

    let searched: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
    Err(format!(
        "could not locate tracebox.exe (set TRACEBOX_BIN or build rust-app); searched: {}",
        searched.join(", ")
    ))
}

/// Resolves the `tracebox.exe` binary path from `TRACEBOX_BIN` or `../rust-app/target/{release,debug}/tracebox.exe`.
/// Returns an explicit error if missing rather than silently skipping.
pub fn resolve_tracebox_bin() -> Result<PathBuf, String> {
    let explicit = std::env::var_os("TRACEBOX_BIN");
    resolve_tracebox_bin_with(explicit.as_deref(), Path::new(env!("CARGO_MANIFEST_DIR")))
}

/// Runs `tracebox.exe` CLI arguments inside a fresh isolated `TempDir` sandbox.
pub fn run_cli(args: &[&str]) -> Result<CliOutput, String> {
    let sandbox = TempDir::new().map_err(|e| format!("failed to create temp sandbox: {e}"))?;
    run_cli_in_sandbox(&sandbox, args)
}

/// Runs `tracebox.exe` CLI arguments inside the caller-supplied `TempDir` sandbox.
pub fn run_cli_in_sandbox(sandbox: &TempDir, args: &[&str]) -> Result<CliOutput, String> {
    let bin = resolve_tracebox_bin()?;
    let dirs = prepare_sandbox_dirs(sandbox.path())?;

    let mut cmd = Command::new(&bin);
    cmd.args(args)
        .current_dir(&dirs.root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_sandbox_env(&mut cmd, &dirs);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn '{}': {e}", bin.display()))?;
    let _job = ChildJobGuard::assign_new(&mut child)?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = spawn_pipe_reader(stdout_pipe);
    let stderr_handle = spawn_pipe_reader(stderr_pipe);

    let deadline = Instant::now() + DEFAULT_CLI_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let out = join_pipe_reader(stdout_handle);
                    let err = join_pipe_reader(stderr_handle);
                    return Err(format!(
                        "tracebox CLI timed out after {}s (args={args:?}); stdout={}, stderr={}",
                        DEFAULT_CLI_TIMEOUT.as_secs(),
                        String::from_utf8_lossy(&out),
                        String::from_utf8_lossy(&err)
                    ));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("error waiting for tracebox CLI: {e}"));
            }
        }
    };

    let stdout_bytes = join_pipe_reader(stdout_handle);
    let stderr_bytes = join_pipe_reader(stderr_handle);

    Ok(CliOutput {
        status_code: status.code(),
        success: status.success(),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

/// Manages an isolated headless `tracebox.exe` daemon inside an ephemeral `TempDir`.
pub struct SandboxedTracebox {
    sandbox: TempDir,
    root_dir: PathBuf,
    child: Option<Child>,
    job: Option<ChildJobGuard>,
    stdout_handle: Option<JoinHandle<Vec<u8>>>,
    stderr_handle: Option<JoinHandle<Vec<u8>>>,
    base_url: String,
    ws_url: String,
    client: HttpClient,
}

impl SandboxedTracebox {
    /// Launches a headless sandboxed `tracebox.exe` (or connects to `TRACEBOX_URL` if set) and waits until ready.
    pub fn start() -> Result<Self, String> {
        Self::start_with_timeout(DEFAULT_SERVER_READY_TIMEOUT)
    }

    /// Launches a headless sandboxed `tracebox.exe` with a custom readiness timeout.
    pub fn start_with_timeout(timeout: Duration) -> Result<Self, String> {
        if let Ok(external_url) = std::env::var("TRACEBOX_URL") {
            let trimmed = external_url.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return Self::start_with_external_url(trimmed, timeout);
            }
        }

        let sandbox =
            TempDir::new().map_err(|e| format!("failed to create server sandbox: {e}"))?;
        let dirs = prepare_sandbox_dirs(sandbox.path())?;
        let root_dir = dirs.root.clone();

        let bin = resolve_tracebox_bin()?;
        let port = pick_ephemeral_port()?;
        let bind_addr = format!("127.0.0.1:{port}");
        let base_url = format!("http://{bind_addr}");
        let ws_url = format!("ws://{bind_addr}/ws/live");

        let mut cmd = Command::new(&bin);
        cmd.current_dir(&dirs.root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("TRACEBOX_HEADLESS", "1")
            .env("TRACEBOX_SKIP_MUTEX", "1")
            .env("TRACEBOX_BIND_ADDR", &bind_addr);
        apply_sandbox_env(&mut cmd, &dirs);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn headless '{}': {e}", bin.display()))?;
        let job = Some(ChildJobGuard::assign_new(&mut child)?);
        let stdout_handle = Some(spawn_pipe_reader(child.stdout.take()));
        let stderr_handle = Some(spawn_pipe_reader(child.stderr.take()));

        let client = HttpClient::with_timeout(&base_url, DEFAULT_HTTP_CLIENT_TIMEOUT);
        let mut instance = Self {
            sandbox,
            root_dir,
            child: Some(child),
            job,
            stdout_handle,
            stderr_handle,
            base_url,
            ws_url,
            client,
        };
        instance.wait_until_ready(timeout)?;
        Ok(instance)
    }

    pub(crate) fn start_with_external_url(
        external_url: &str,
        timeout: Duration,
    ) -> Result<Self, String> {
        let sandbox =
            TempDir::new().map_err(|e| format!("failed to create server sandbox: {e}"))?;
        let dirs = prepare_sandbox_dirs(sandbox.path())?;
        let root_dir = dirs.root.clone();

        let trimmed = external_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err("TRACEBOX_URL must not be empty".to_string());
        }
        let base_url = trimmed.to_string();
        let ws_url = derive_ws_url(&base_url)?;
        let client = HttpClient::with_timeout(&base_url, DEFAULT_HTTP_CLIENT_TIMEOUT);
        let mut instance = Self {
            sandbox,
            root_dir,
            child: None,
            job: None,
            stdout_handle: None,
            stderr_handle: None,
            base_url,
            ws_url,
            client,
        };
        instance.wait_until_ready(timeout)?;
        Ok(instance)
    }

    fn build_timeout_error(&mut self, timeout: Duration, last_err: &str) -> String {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let err = self
            .stderr_handle
            .take()
            .map(join_pipe_reader)
            .unwrap_or_default();
        format!(
            "timed out after {:?} waiting for {} (/api/desktop/status); last_err={last_err}; stderr='{}'",
            timeout,
            self.base_url,
            String::from_utf8_lossy(&err).trim()
        )
    }

    fn wait_until_ready(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;

        if self.child.is_some() {
            let initial_wait = timeout.min(Duration::from_millis(25));
            if !initial_wait.is_zero() {
                thread::sleep(initial_wait);
            }
        }

        loop {
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let out = self
                            .stdout_handle
                            .take()
                            .map(join_pipe_reader)
                            .unwrap_or_default();
                        let err = self
                            .stderr_handle
                            .take()
                            .map(join_pipe_reader)
                            .unwrap_or_default();
                        self.child = None;
                        return Err(format!(
                            "tracebox exited prematurely with {status}; stdout='{}', stderr='{}'",
                            String::from_utf8_lossy(&out).trim(),
                            String::from_utf8_lossy(&err).trim()
                        ));
                    }
                    Ok(None) => {}
                    Err(e) => return Err(format!("failed polling tracebox child status: {e}")),
                }
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(self.build_timeout_error(timeout, "readiness deadline elapsed"));
            }

            let probe_client =
                HttpClient::with_timeout(&self.base_url, remaining.min(Duration::from_secs(2)));
            let last_err = match probe_client.get("/api/desktop/status") {
                Ok(resp) if resp.status == 200 => match resp.json::<Value>() {
                    Ok(json) => {
                        let runtime_ok =
                            json.get("runtime").and_then(Value::as_str) == Some("pure-rust");
                        let health_ok = json
                            .get("engine_supervisor")
                            .and_then(|s| s.get("last_health_ok"))
                            .and_then(Value::as_bool)
                            == Some(true);
                        if runtime_ok && health_ok {
                            return Ok(());
                        }
                        format!("status payload not ready yet: {json}")
                    }
                    Err(e) => format!("invalid /api/desktop/status JSON: {e}"),
                },
                Ok(resp) => format!("HTTP {} from /api/desktop/status", resp.status),
                Err(e) => e,
            };

            let remaining_after = deadline.saturating_duration_since(Instant::now());
            if remaining_after.is_zero() {
                return Err(self.build_timeout_error(timeout, &last_err));
            }

            thread::sleep(remaining_after.min(Duration::from_millis(100)));
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn sandbox_dir(&self) -> &Path {
        self.sandbox.path()
    }

    pub fn client(&self) -> &HttpClient {
        &self.client
    }
}

impl Drop for SandboxedTracebox {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.stdout_handle.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_handle.take() {
            let _ = handle.join();
        }
        drop(self.job.take());
    }
}

fn pick_ephemeral_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("failed to bind ephemeral port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("failed to read ephemeral local_addr: {e}"))?
        .port();
    Ok(port)
}

fn derive_ws_url(base_url: &str) -> Result<String, String> {
    if let Some(rest) = base_url.strip_prefix("http://") {
        Ok(format!("ws://{rest}/ws/live"))
    } else if let Some(rest) = base_url.strip_prefix("ws://") {
        Ok(format!("ws://{rest}/ws/live"))
    } else {
        Err(format!("unsupported TRACEBOX_URL scheme: {base_url}"))
    }
}

fn spawn_pipe_reader<R: Read + Send + 'static>(pipe: Option<R>) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut reader) = pipe {
            let _ = reader.read_to_end(&mut buf);
        }
        buf
    })
}

fn join_pipe_reader(handle: JoinHandle<Vec<u8>>) -> Vec<u8> {
    handle.join().unwrap_or_default()
}
