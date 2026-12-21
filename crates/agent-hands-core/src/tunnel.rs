//! cloudflared supervisor: spawn `cloudflared tunnel run` (token via
//! TUNNEL_TOKEN env, never argv/log), capture logs, restart with backoff.
//!
//! Orphan control (v0.5.3): an End-task/crash of the app used to leave
//! cloudflared running, and the next start spawned another replica
//! (3 live replicas were seen on GPU-VM-1, load-balancing requests
//! between live and dead origins). Three layers now prevent that:
//! 1. Before spawning, same-path orphans of the *app-managed* binary
//!    (inside the app bin dir) are killed and waited out. A
//!    user-managed cloudflared at any other path is never touched.
//! 2. On Windows the child is assigned to a Job Object with
//!    KILL_ON_JOB_CLOSE, so the tunnel dies with the app process
//!    however the app dies.
//! 3. Generation guards: a superseded supervisor loop can no longer
//!    overwrite the new generation's state/child_pid, and stop()
//!    waits (bounded) for the child to actually exit.

use crate::config::TunnelProtocol;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

/// How long stop()/orphan cleanup wait for a killed cloudflared to
/// actually exit before giving up (and logging it).
const EXIT_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, serde::Serialize)]
pub struct TunnelStatus {
    /// stopped | starting | running | downloading | error | not-installed | no-token | disabled
    pub state: String,
    pub detail: String,
    /// Transport protocol in use: http2 | quic | auto.
    pub protocol: String,
    pub restarts: u32,
    pub log_tail: Vec<String>,
    /// PID of the cloudflared this supervisor spawned, if running.
    pub pid: Option<u32>,
    /// Other live processes running the exact same binary path
    /// (orphan replicas). 0 is healthy; >0 means duplicates exist.
    pub duplicate_processes: u32,
}

/// argv for `cloudflared tunnel run`. Auto passes no --protocol so
/// cloudflared keeps its own default; http2/quic pin the transport.
pub fn cloudflared_args(protocol: TunnelProtocol) -> Vec<&'static str> {
    match protocol {
        TunnelProtocol::Auto => vec!["tunnel", "run"],
        TunnelProtocol::Http2 => vec!["tunnel", "run", "--protocol", "http2"],
        TunnelProtocol::Quic => vec!["tunnel", "run", "--protocol", "quic"],
    }
}

/// Normalize a path for identity comparison: canonicalize when the
/// file exists, strip the Windows `\\?\` verbatim prefix, unify
/// separators, and case-fold on Windows (paths there are
/// case-insensitive, and process image paths come back in the case
/// the filesystem reports, not the case we spawned with).
fn normalize_path(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut text = resolved.to_string_lossy().replace('/', "\\");
    if let Some(rest) = text.strip_prefix("\\\\?\\") {
        text = rest.to_string();
    }
    #[cfg(windows)]
    {
        text = text.to_lowercase();
    }
    text.trim_end_matches('\\').to_string()
}

pub fn paths_equal(a: &Path, b: &Path) -> bool {
    normalize_path(a) == normalize_path(b)
}

/// Is `binary` the app-managed copy (directly inside the app bin
/// dir)? Only that copy's orphans are ours to clean up; a
/// user-managed cloudflared elsewhere may serve other tunnels.
pub fn is_app_managed_binary(binary: &Path, app_bin_dir: &Path) -> bool {
    match binary.parent() {
        Some(parent) => paths_equal(parent, app_bin_dir),
        None => false,
    }
}

/// Pure orphan filter: PIDs (never our own process, never the
/// excluded live child) whose executable is exactly `binary`.
pub fn orphan_pids(
    processes: &[(u32, PathBuf)],
    binary: &Path,
    own_pid: u32,
    exclude_pid: Option<u32>,
) -> Vec<u32> {
    processes
        .iter()
        .filter(|(pid, exe)| {
            *pid != own_pid && Some(*pid) != exclude_pid && paths_equal(exe, binary)
        })
        .map(|(pid, _)| *pid)
        .collect()
}

/// Live processes with their executable paths. Windows: Toolhelp
/// snapshot + QueryFullProcessImageName. Linux: /proc/*/exe. Other
/// platforms: empty (orphan cleanup is a no-op there; the Job
/// Object layer is Windows-only too, matching where replicas were
/// observed).
#[cfg(windows)]
fn list_processes_with_exe() -> Vec<(u32, PathBuf)> {
    use std::os::windows::ffi::OsStringExt;
    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }
    type Handle = *mut std::ffi::c_void;
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> Handle;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            buffer: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }
    const TH32CS_SNAPPROCESS: u32 = 0x2;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let mut out = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot.is_null() || snapshot as isize == -1 {
            return out;
        }
        let mut entry = ProcessEntry32W {
            dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0; 260],
        };
        let mut ok = Process32FirstW(snapshot, &mut entry);
        while ok != 0 {
            let pid = entry.th32_process_id;
            if pid != 0 {
                let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if !process.is_null() {
                    let mut buffer = [0u16; 1024];
                    let mut size = buffer.len() as u32;
                    if QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size) != 0
                        && size > 0
                    {
                        let path =
                            PathBuf::from(std::ffi::OsString::from_wide(&buffer[..size as usize]));
                        out.push((pid, path));
                    }
                    CloseHandle(process);
                }
            }
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            ok = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    out
}

#[cfg(target_os = "linux")]
fn list_processes_with_exe() -> Vec<(u32, PathBuf)> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if let Ok(exe) = std::fs::read_link(entry.path().join("exe")) {
                out.push((pid, exe));
            }
        }
    }
    out
}

#[cfg(not(any(windows, target_os = "linux")))]
fn list_processes_with_exe() -> Vec<(u32, PathBuf)> {
    Vec::new()
}

/// Kill same-path orphans of the app-managed binary and wait until
/// they are gone (bounded). Returns how many were killed. A
/// user-managed binary (outside the app bin dir) is never cleaned:
/// its other processes may be the user's own tunnels.
fn cleanup_orphans(binary: &Path, app_bin_dir: &Path, exclude_pid: Option<u32>) -> usize {
    if !is_app_managed_binary(binary, app_bin_dir) {
        return 0;
    }
    let own_pid = std::process::id();
    let orphans = orphan_pids(&list_processes_with_exe(), binary, own_pid, exclude_pid);
    if orphans.is_empty() {
        return 0;
    }
    for pid in &orphans {
        crate::jobs::kill_process_tree(*pid);
    }
    let deadline = Instant::now() + EXIT_WAIT;
    while Instant::now() < deadline {
        let remaining = orphan_pids(&list_processes_with_exe(), binary, own_pid, exclude_pid);
        if remaining.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    orphans.len()
}

/// Windows Job Object with KILL_ON_JOB_CLOSE: when the last handle
/// closes — including the OS closing it because the app was
/// End-tasked or crashed — every process in the job is terminated.
/// Raw kernel32 FFI keeps this free of a new dependency; failure at
/// any step returns None and the supervisor logs and continues
/// (orphan cleanup on next start is the fallback).
#[cfg(windows)]
struct KillOnCloseJob(*mut std::ffi::c_void);

// The job handle is only ever closed on drop; Win32 handles are
// thread-safe to close from any thread, and the supervisor future
// holds the job across `child.wait().await`.
#[cfg(windows)]
unsafe impl Send for KillOnCloseJob {}

#[cfg(windows)]
impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        extern "system" {
            fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        }
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
fn assign_kill_on_close_job(child: &tokio::process::Child) -> Result<KillOnCloseJob, String> {
    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }
    #[repr(C)]
    #[derive(Default)]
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
    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }
    type Handle = *mut std::ffi::c_void;
    extern "system" {
        fn CreateJobObjectW(attributes: *const std::ffi::c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            class: u32,
            info: *const std::ffi::c_void,
            length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
    }
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;

    let process = child
        .raw_handle()
        .ok_or_else(|| "child has no process handle".to_string())?;
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return Err(format!("CreateJobObjectW failed ({})", GetLastError()));
        }
        let mut info = JobObjectExtendedLimitInformation::default();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
        ) == 0
        {
            let error = GetLastError();
            CloseHandle(job);
            return Err(format!("SetInformationJobObject failed ({error})"));
        }
        if AssignProcessToJobObject(job, process) == 0 {
            let error = GetLastError();
            CloseHandle(job);
            return Err(format!("AssignProcessToJobObject failed ({error})"));
        }
        Ok(KillOnCloseJob(job))
    }
}

struct Inner {
    state: String,
    detail: String,
    protocol: TunnelProtocol,
    restarts: u32,
    log: VecDeque<String>,
    stop_requested: bool,
    generation: u64,
    child_pid: Option<u32>,
    /// Binary of the current/last generation, for duplicate counts.
    binary: Option<PathBuf>,
}

impl Inner {
    fn is_current(&self, generation: u64) -> bool {
        !self.stop_requested && self.generation == generation
    }

    /// Claim the running state for `generation`. A superseded loop
    /// (stop/start raced its spawn) gets false and must kill the
    /// child it just spawned instead of overwriting the new
    /// generation's child_pid/state.
    fn claim_running(
        &mut self,
        generation: u64,
        pid: Option<u32>,
        protocol: TunnelProtocol,
    ) -> bool {
        if !self.is_current(generation) {
            return false;
        }
        self.state = "running".into();
        self.detail = format!("cloudflared running (protocol {})", protocol.as_str());
        self.child_pid = pid;
        true
    }

    /// Record a child exit. Only the generation that owns the pid
    /// clears child_pid; returns true when this generation is still
    /// current and should schedule a restart.
    fn finish_child(&mut self, generation: u64, pid: Option<u32>) -> bool {
        if self.child_pid.is_some() && self.child_pid == pid {
            self.child_pid = None;
        }
        self.is_current(generation)
    }
}

pub struct TunnelSupervisor {
    inner: Arc<Mutex<Inner>>,
    /// Notified whenever child_pid clears, so stop() can wait for
    /// the killed child to actually exit.
    child_exited: Arc<Condvar>,
}

impl TunnelSupervisor {
    pub fn new() -> Arc<Self> {
        Arc::new(TunnelSupervisor {
            inner: Arc::new(Mutex::new(Inner {
                state: "stopped".into(),
                detail: String::new(),
                protocol: TunnelProtocol::default(),
                restarts: 0,
                log: VecDeque::new(),
                stop_requested: true,
                generation: 0,
                child_pid: None,
                binary: None,
            })),
            child_exited: Arc::new(Condvar::new()),
        })
    }

    fn push_log(inner: &Arc<Mutex<Inner>>, line: String) {
        let mut guard = inner.lock().unwrap();
        guard.log.push_back(crate::util::redact_string(&line));
        while guard.log.len() > 200 {
            guard.log.pop_front();
        }
    }

    pub fn status(&self) -> TunnelStatus {
        let (state, detail, protocol, restarts, log_tail, pid, binary) = {
            let guard = self.inner.lock().unwrap();
            (
                guard.state.clone(),
                guard.detail.clone(),
                guard.protocol.as_str().into(),
                guard.restarts,
                guard.log.iter().cloned().collect(),
                guard.child_pid,
                guard.binary.clone(),
            )
        };
        let duplicate_processes = match &binary {
            Some(binary) => {
                orphan_pids(&list_processes_with_exe(), binary, std::process::id(), pid).len()
                    as u32
            }
            None => 0,
        };
        TunnelStatus {
            state,
            detail,
            protocol,
            restarts,
            log_tail,
            pid,
            duplicate_processes,
        }
    }

    /// Surface a non-running state (downloading cloudflared,
    /// download failed, unsupported platform) in the UI.
    pub fn set_state(&self, state: &str, detail: String) {
        let mut guard = self.inner.lock().unwrap();
        guard.state = state.into();
        guard.detail = detail;
    }

    /// Stop supervision and wait (bounded by EXIT_WAIT) for the
    /// child to actually exit, so a following start() never spawns
    /// a second cloudflared next to a still-dying first one.
    pub fn stop(&self) {
        let pid = {
            let mut guard = self.inner.lock().unwrap();
            guard.stop_requested = true;
            guard.generation += 1;
            guard.state = "stopped".into();
            guard.detail = "Stopped by user/settings".into();
            guard.child_pid
        };
        let Some(pid) = pid else {
            return;
        };
        crate::jobs::kill_process_tree(pid);
        let deadline = Instant::now() + EXIT_WAIT;
        let mut guard = self.inner.lock().unwrap();
        while guard.child_pid == Some(pid) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                guard.log.push_back(format!(
                    "cloudflared pid {pid} did not exit within {}s of stop",
                    EXIT_WAIT.as_secs()
                ));
                break;
            }
            let (next, _) = self.child_exited.wait_timeout(guard, remaining).unwrap();
            guard = next;
        }
    }

    /// Start (or restart) supervision with an already-resolved,
    /// verified cloudflared binary (see cloudflared.rs). The Agent
    /// owns resolution/auto-download and only calls this in Gateway
    /// mode with a token. `app_bin_dir` is the app-managed bin dir:
    /// same-path orphans are cleaned only when `binary` lives
    /// directly inside it. No-op states are reported, not hidden.
    pub fn start(
        self: &Arc<Self>,
        token: String,
        binary: PathBuf,
        protocol: TunnelProtocol,
        app_bin_dir: PathBuf,
    ) {
        self.stop();
        if token.trim().is_empty() {
            let mut guard = self.inner.lock().unwrap();
            guard.state = "no-token".into();
            guard.detail = "No Cloudflare token saved yet".into();
            return;
        }

        // Reap replicas left by a previous app life before spawning
        // ours, and wait for them to be gone.
        let cleaned = cleanup_orphans(&binary, &app_bin_dir, None);
        if cleaned > 0 {
            Self::push_log(
                &self.inner,
                format!("cleaned up {cleaned} orphan cloudflared process(es) before start"),
            );
        }

        let generation = {
            let mut guard = self.inner.lock().unwrap();
            guard.stop_requested = false;
            guard.generation += 1;
            guard.state = "starting".into();
            guard.protocol = protocol;
            guard.binary = Some(binary.clone());
            guard.detail = format!(
                "Starting {} (protocol {})",
                binary.display(),
                protocol.as_str()
            );
            guard.generation
        };

        let inner = self.inner.clone();
        let child_exited = self.child_exited.clone();
        // Reachable from sync Tauri commands: no bare tokio::spawn.
        crate::util::spawn_detached(async move {
            let mut backoff_secs = 2u64;
            loop {
                {
                    let guard = inner.lock().unwrap();
                    if !guard.is_current(generation) {
                        return;
                    }
                }
                let mut cmd = Command::new(&binary);
                // Token via TUNNEL_TOKEN env, never argv where any
                // process listing would show it.
                cmd.args(cloudflared_args(protocol))
                    .env("TUNNEL_TOKEN", &token)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                #[cfg(unix)]
                cmd.process_group(0);
                crate::util::no_window_tokio(&mut cmd);

                match cmd.spawn() {
                    Ok(mut child) => {
                        let pid = child.id();
                        // Bind the child to this process's lifetime
                        // before anything else can race it.
                        #[cfg(windows)]
                        let _job = match assign_kill_on_close_job(&child) {
                            Ok(job) => Some(job),
                            Err(e) => {
                                Self::push_log(
                                    &inner,
                                    format!(
                                        "warning: could not assign cloudflared to a kill-on-close job ({e}); orphan cleanup on next start is the fallback"
                                    ),
                                );
                                None
                            }
                        };
                        let claimed = {
                            let mut guard = inner.lock().unwrap();
                            guard.claim_running(generation, pid, protocol)
                        };
                        if !claimed {
                            // Superseded while spawning: this child
                            // is not the tunnel anymore. Kill it
                            // rather than leak a replica.
                            if let Some(pid) = pid {
                                crate::jobs::kill_process_tree(pid);
                            }
                            let _ = child.wait().await;
                            return;
                        }
                        Self::push_log(
                            &inner,
                            format!(
                                "cloudflared started (protocol {}, pid {})",
                                protocol.as_str(),
                                pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into())
                            ),
                        );
                        if let Some(stdout) = child.stdout.take() {
                            let inner2 = inner.clone();
                            crate::util::spawn_detached(async move {
                                let mut lines = BufReader::new(stdout).lines();
                                while let Ok(Some(line)) = lines.next_line().await {
                                    Self::push_log(&inner2, line);
                                }
                            });
                        }
                        if let Some(stderr) = child.stderr.take() {
                            let inner2 = inner.clone();
                            crate::util::spawn_detached(async move {
                                let mut lines = BufReader::new(stderr).lines();
                                while let Ok(Some(line)) = lines.next_line().await {
                                    Self::push_log(&inner2, line);
                                }
                            });
                        }
                        let status = child.wait().await;
                        let restart = {
                            let mut guard = inner.lock().unwrap();
                            let restart = guard.finish_child(generation, pid);
                            if restart {
                                guard.restarts += 1;
                                guard.state = "error".into();
                                guard.detail = format!(
                                    "cloudflared exited ({status:?}); restarting in {backoff_secs}s"
                                );
                            }
                            restart
                        };
                        child_exited.notify_all();
                        if !restart {
                            return;
                        }
                        Self::push_log(
                            &inner,
                            format!("cloudflared exited; restart in {backoff_secs}s"),
                        );
                    }
                    Err(e) => {
                        let mut guard = inner.lock().unwrap();
                        if !guard.is_current(generation) {
                            return;
                        }
                        guard.restarts += 1;
                        guard.state = "error".into();
                        guard.detail = format!("Failed to start cloudflared: {e}");
                    }
                }
                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                backoff_secs = (backoff_secs * 2).min(30);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression (v0.1.1): TunnelSupervisor::start is reachable from
    /// sync Tauri commands (set_token) with no Tokio runtime on the
    /// calling thread; it must not panic and must leave "stopped".
    #[cfg(not(windows))]
    #[test]
    fn start_from_plain_thread_does_not_panic() {
        let sup = TunnelSupervisor::new();
        let sup2 = sup.clone();
        let caller = std::thread::spawn(move || {
            assert!(tokio::runtime::Handle::try_current().is_err());
            sup2.start(
                "test-token".into(),
                PathBuf::from("/bin/true"),
                TunnelProtocol::Http2,
                PathBuf::from("/nonexistent-app-bin"),
            );
        });
        caller.join().unwrap();
        // /bin/true exits immediately: state moves starting -> error
        // (restart backoff). Either proves the supervisor task ran.
        let mut state = String::new();
        for _ in 0..50 {
            state = sup.status().state;
            if state == "error" || state == "running" {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        sup.stop();
        assert!(
            state == "error" || state == "running" || state == "starting",
            "unexpected tunnel state: {state}"
        );
        assert_eq!(sup.status().protocol, "http2");
    }

    #[test]
    fn cloudflared_args_pin_protocol_except_auto() {
        assert_eq!(
            cloudflared_args(TunnelProtocol::Http2),
            vec!["tunnel", "run", "--protocol", "http2"]
        );
        assert_eq!(
            cloudflared_args(TunnelProtocol::Quic),
            vec!["tunnel", "run", "--protocol", "quic"]
        );
        assert_eq!(
            cloudflared_args(TunnelProtocol::Auto),
            vec!["tunnel", "run"]
        );
    }

    #[test]
    fn orphan_filter_matches_exact_binary_only() {
        let binary = PathBuf::from("/data/agent-hands/bin/cloudflared");
        let processes = vec![
            (100, PathBuf::from("/data/agent-hands/bin/cloudflared")),
            (101, PathBuf::from("/data/agent-hands/bin/cloudflared")),
            // User-managed copy elsewhere: never an orphan of ours.
            (102, PathBuf::from("/usr/local/bin/cloudflared")),
            (103, PathBuf::from("/data/agent-hands/bin/other")),
            // Our own process and the live child are excluded.
            (999, PathBuf::from("/data/agent-hands/bin/cloudflared")),
            (104, PathBuf::from("/data/agent-hands/bin/cloudflared")),
        ];
        assert_eq!(
            orphan_pids(&processes, &binary, 999, Some(104)),
            vec![100, 101]
        );
        assert_eq!(
            orphan_pids(&processes, &binary, 999, None),
            vec![100, 101, 104]
        );
    }

    #[test]
    fn app_managed_binary_must_live_in_bin_dir() {
        let bin_dir = PathBuf::from("/data/agent-hands/bin");
        assert!(is_app_managed_binary(
            &PathBuf::from("/data/agent-hands/bin/cloudflared"),
            &bin_dir
        ));
        assert!(!is_app_managed_binary(
            &PathBuf::from("/usr/local/bin/cloudflared"),
            &bin_dir
        ));
        assert!(!is_app_managed_binary(
            &PathBuf::from("/data/agent-hands/bin/sub/cloudflared"),
            &bin_dir
        ));
        // Cleanup refuses user-managed binaries outright.
        assert_eq!(
            cleanup_orphans(&PathBuf::from("/usr/local/bin/cloudflared"), &bin_dir, None),
            0
        );
    }

    #[test]
    fn generation_guard_blocks_superseded_loop() {
        let mut inner = Inner {
            state: "starting".into(),
            detail: String::new(),
            protocol: TunnelProtocol::Http2,
            restarts: 0,
            log: VecDeque::new(),
            stop_requested: false,
            generation: 2,
            child_pid: Some(222),
            binary: None,
        };
        // Old generation finishing its spawn must not overwrite the
        // new generation's pid/state.
        assert!(!inner.claim_running(1, Some(111), TunnelProtocol::Http2));
        assert_eq!(inner.child_pid, Some(222));
        // Old generation's child exit must not clear the new pid,
        // and must not schedule a restart.
        assert!(!inner.finish_child(1, Some(111)));
        assert_eq!(inner.child_pid, Some(222));
        // Current generation claims and finishes normally.
        assert!(inner.claim_running(2, Some(333), TunnelProtocol::Http2));
        assert_eq!(inner.child_pid, Some(333));
        assert!(inner.finish_child(2, Some(333)));
        assert_eq!(inner.child_pid, None);
        // After stop, even the last generation is stale.
        inner.stop_requested = true;
        inner.generation += 1;
        assert!(!inner.claim_running(2, Some(444), TunnelProtocol::Http2));
        assert!(!inner.finish_child(2, Some(444)));
    }
}
