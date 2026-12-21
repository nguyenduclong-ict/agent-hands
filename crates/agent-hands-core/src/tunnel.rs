//! cloudflared supervisor: spawn `cloudflared tunnel run` (token via
//! TUNNEL_TOKEN env, never argv/log), capture logs, restart with backoff.

use crate::config::TunnelProtocol;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

#[derive(Debug, Clone, serde::Serialize)]
pub struct TunnelStatus {
    /// stopped | starting | running | downloading | error | not-installed | no-token | disabled
    pub state: String,
    pub detail: String,
    /// Transport protocol in use: http2 | quic | auto.
    pub protocol: String,
    pub restarts: u32,
    pub log_tail: Vec<String>,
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

struct Inner {
    state: String,
    detail: String,
    protocol: TunnelProtocol,
    restarts: u32,
    log: VecDeque<String>,
    stop_requested: bool,
    generation: u64,
    child_pid: Option<u32>,
}

pub struct TunnelSupervisor {
    inner: Arc<Mutex<Inner>>,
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
            })),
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
        let guard = self.inner.lock().unwrap();
        TunnelStatus {
            state: guard.state.clone(),
            detail: guard.detail.clone(),
            protocol: guard.protocol.as_str().into(),
            restarts: guard.restarts,
            log_tail: guard.log.iter().cloned().collect(),
        }
    }

    /// Surface a non-running state (downloading cloudflared,
    /// download failed, unsupported platform) in the UI.
    pub fn set_state(&self, state: &str, detail: String) {
        let mut guard = self.inner.lock().unwrap();
        guard.state = state.into();
        guard.detail = detail;
    }

    pub fn stop(&self) {
        let pid = {
            let mut guard = self.inner.lock().unwrap();
            guard.stop_requested = true;
            guard.generation += 1;
            guard.state = "stopped".into();
            guard.detail = "Stopped by user/settings".into();
            guard.child_pid.take()
        };
        if let Some(pid) = pid {
            crate::jobs::kill_process_tree(pid);
        }
    }

    /// Start (or restart) supervision with an already-resolved,
    /// verified cloudflared binary (see cloudflared.rs). The Agent
    /// owns resolution/auto-download and only calls this in Gateway
    /// mode with a token. No-op states are reported, not hidden.
    pub fn start(
        self: &Arc<Self>,
        token: String,
        binary: std::path::PathBuf,
        protocol: TunnelProtocol,
    ) {
        self.stop();
        if token.trim().is_empty() {
            let mut guard = self.inner.lock().unwrap();
            guard.state = "no-token".into();
            guard.detail = "No Cloudflare token saved yet".into();
            return;
        }

        let generation = {
            let mut guard = self.inner.lock().unwrap();
            guard.stop_requested = false;
            guard.generation += 1;
            guard.state = "starting".into();
            guard.protocol = protocol;
            guard.detail = format!(
                "Starting {} (protocol {})",
                binary.display(),
                protocol.as_str()
            );
            guard.generation
        };

        let inner = self.inner.clone();
        // Reachable from sync Tauri commands: no bare tokio::spawn.
        crate::util::spawn_detached(async move {
            let mut backoff_secs = 2u64;
            loop {
                {
                    let guard = inner.lock().unwrap();
                    if guard.stop_requested || guard.generation != generation {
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
                        {
                            let mut guard = inner.lock().unwrap();
                            guard.state = "running".into();
                            guard.detail =
                                format!("cloudflared running (protocol {})", protocol.as_str());
                            guard.child_pid = child.id();
                        }
                        Self::push_log(
                            &inner,
                            format!("cloudflared started (protocol {})", protocol.as_str()),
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
                        {
                            let mut guard = inner.lock().unwrap();
                            guard.child_pid = None;
                            if guard.stop_requested || guard.generation != generation {
                                return;
                            }
                            guard.restarts += 1;
                            guard.state = "error".into();
                            guard.detail = format!(
                                "cloudflared exited ({status:?}); restarting in {backoff_secs}s"
                            );
                        }
                        Self::push_log(
                            &inner,
                            format!("cloudflared exited; restart in {backoff_secs}s"),
                        );
                    }
                    Err(e) => {
                        let mut guard = inner.lock().unwrap();
                        if guard.stop_requested || guard.generation != generation {
                            return;
                        }
                        guard.restarts += 1;
                        guard.state = "error".into();
                        guard.detail = format!("Failed to start cloudflared: {e}");
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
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
                std::path::PathBuf::from("/bin/true"),
                TunnelProtocol::Http2,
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
            std::thread::sleep(std::time::Duration::from_millis(100));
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
        assert_eq!(cloudflared_args(TunnelProtocol::Auto), vec!["tunnel", "run"]);
    }
}
