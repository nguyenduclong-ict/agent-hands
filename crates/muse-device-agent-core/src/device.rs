use crate::classifier::{classify_command, classify_path_write, Verdict};
use crate::cloudflared::CloudflaredManager;
use crate::config::{Config, PermissionMode, TunnelMode};
use crate::history::{History, HistoryEntry};
use crate::jobs::JobManager;
use crate::secrets::{SecretStore, Secrets};
use crate::tunnel::TunnelSupervisor;
use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;
use tokio::sync::oneshot;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const OUTPUT_CAP: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct PendingApproval {
    pub id: String,
    pub tool: String,
    pub summary: String,
    pub reason: String,
    pub requested_time: String,
    pub timeout_secs: u64,
}

struct ApprovalSlot {
    info: PendingApproval,
    tx: oneshot::Sender<bool>,
}

pub struct DeviceAgent {
    pub data_dir: PathBuf,
    config: RwLock<Config>,
    secrets: Mutex<Secrets>,
    secret_store: SecretStore,
    pub paused: AtomicBool,
    started: Instant,
    pub history: History,
    pub jobs: Arc<JobManager>,
    pub uploads: crate::uploads::UploadManager,
    pub tunnel: Arc<TunnelSupervisor>,
    pub cloudflared: Arc<CloudflaredManager>,
    approvals: Mutex<HashMap<String, ApprovalSlot>>,
    auth_failures: Mutex<Vec<Instant>>,
    auth_locked_until: Mutex<Option<Instant>>,
    server_status: Mutex<String>,
    server_shutdown: Mutex<Option<oneshot::Sender<()>>>,
    diag_cache: Mutex<Option<(Instant, crate::diagnostics::Diagnostics)>>,
}

impl DeviceAgent {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        crate::config::migrate_legacy_data_dir(&data_dir);
        // Match boss's interactive PowerShell env for commands/jobs.
        crate::shell_env::harvest_in_background();
        let _ = std::fs::create_dir_all(&data_dir);
        let config = Config::load(&data_dir.join("config.json"));
        for root in &config.allowed_roots {
            let _ = std::fs::create_dir_all(root);
        }
        let secret_store = SecretStore::new(&data_dir);
        let mut secrets = secret_store.load();
        let mut secrets_changed = false;
        if secrets.api_key.is_empty() {
            secrets.api_key = crate::util::generate_api_key();
            secrets_changed = true;
        }
        // First run of a build with GET /file: mint the separate
        // read-only file key automatically, no user setup.
        if secrets.file_key.is_empty() {
            secrets.file_key = crate::util::generate_file_key();
            secrets_changed = true;
        }
        if secrets_changed {
            let _ = secret_store.save(&secrets);
        }
        Arc::new(DeviceAgent {
            history: History::load(&data_dir),
            jobs: JobManager::load(&data_dir),
            uploads: crate::uploads::UploadManager::new(&data_dir),
            tunnel: TunnelSupervisor::new(),
            cloudflared: CloudflaredManager::new(&data_dir),
            data_dir,
            config: RwLock::new(config),
            secrets: Mutex::new(secrets),
            secret_store,
            paused: AtomicBool::new(false),
            started: Instant::now(),
            approvals: Mutex::new(HashMap::new()),
            auth_failures: Mutex::new(Vec::new()),
            auth_locked_until: Mutex::new(None),
            server_status: Mutex::new("stopped".into()),
            server_shutdown: Mutex::new(None),
            diag_cache: Mutex::new(None),
        })
    }

    pub fn config(&self) -> Config {
        self.config.read().unwrap().clone()
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    pub fn api_key_masked(&self) -> String {
        crate::util::mask_secret(&self.secrets.lock().unwrap().api_key)
    }

    pub fn reveal_api_key(&self) -> String {
        self.secrets.lock().unwrap().api_key.clone()
    }

    pub fn has_token(&self) -> bool {
        !self.secrets.lock().unwrap().cloudflare_token.is_empty()
    }

    pub fn regenerate_api_key(&self) -> Result<String, String> {
        let mut secrets = self.secrets.lock().unwrap();
        secrets.api_key = crate::util::generate_api_key();
        self.secret_store
            .save(&secrets)
            .map_err(|e| e.to_string())?;
        Ok(crate::util::mask_secret(&secrets.api_key))
    }

    pub fn file_key_masked(&self) -> String {
        crate::util::mask_secret(&self.secrets.lock().unwrap().file_key)
    }

    pub fn reveal_file_key(&self) -> String {
        self.secrets.lock().unwrap().file_key.clone()
    }

    /// Rotate the read-only file key: every previously issued
    /// /file link dies immediately; the MCP api_key is untouched.
    pub fn regenerate_file_key(&self) -> Result<String, String> {
        let mut secrets = self.secrets.lock().unwrap();
        secrets.file_key = crate::util::generate_file_key();
        self.secret_store
            .save(&secrets)
            .map_err(|e| e.to_string())?;
        Ok(crate::util::mask_secret(&secrets.file_key))
    }

    /// Constant-time check of a presented GET /file key.
    pub fn check_file_key(&self, presented: Option<&str>) -> bool {
        let expected = self.secrets.lock().unwrap().file_key.clone();
        if expected.is_empty() {
            return false;
        }
        presented
            .map(|p| crate::util::constant_time_eq(p.as_bytes(), expected.as_bytes()))
            .unwrap_or(false)
    }

    pub fn set_token(&self, token: &str) -> Result<(), String> {
        let mut secrets = self.secrets.lock().unwrap();
        secrets.cloudflare_token = token.trim().to_string();
        self.secret_store.save(&secrets).map_err(|e| e.to_string())
    }

    pub fn delete_token(&self) -> Result<(), String> {
        self.set_token("")?;
        self.tunnel.stop();
        Ok(())
    }

    /// Save connection settings; restarts MCP server if the port changed and
    /// re-applies tunnel supervision.
    pub async fn save_connection(
        self: &Arc<Self>,
        device_name: String,
        port: u16,
        hostname: String,
        tunnel_mode: TunnelMode,
        bind_address: String,
    ) -> Result<(), String> {
        let old = self.config();
        {
            let mut cfg = self.config.write().unwrap();
            cfg.device_name = device_name;
            cfg.port = port;
            cfg.hostname = hostname.trim().to_string();
            cfg.tunnel_mode = tunnel_mode;
            cfg.bind_address = bind_address.trim().to_string();
            cfg.validate()?;
            cfg.save(&self.data_dir.join("config.json"))
                .map_err(|e| e.to_string())?;
        }
        if port != old.port || bind_address.trim() != old.bind_address {
            self.restart_server().await;
        }
        self.apply_tunnel();
        Ok(())
    }

    pub fn save_permissions(
        &self,
        mode: PermissionMode,
        allowed_roots: Vec<String>,
    ) -> Result<(), String> {
        let mut cfg = self.config.write().unwrap();
        cfg.permission_mode = mode;
        cfg.allowed_roots = allowed_roots
            .into_iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        cfg.validate()?;
        for root in &cfg.allowed_roots {
            let _ = std::fs::create_dir_all(root);
        }
        cfg.save(&self.data_dir.join("config.json"))
            .map_err(|e| e.to_string())
    }

    pub fn apply_tunnel(self: &Arc<Self>) {
        // Only the gateway machine runs cloudflared. Behind-shared-tunnel
        // devices never download or run it (same token on multiple
        // machines = replicas load-balanced to the wrong machine).
        if self.config().tunnel_mode != TunnelMode::Gateway {
            self.tunnel.stop();
            return;
        }
        if !self.config().tunnel_enabled {
            self.tunnel.stop();
            self.tunnel.set_state(
                "stopped",
                "Tunnel đang tắt — bấm Start tunnel để bật lại.".into(),
            );
            return;
        }
        let token = self.secrets.lock().unwrap().cloudflare_token.clone();
        if token.trim().is_empty() {
            self.tunnel.stop();
            self.tunnel.set_state(
                "no-token",
                "Chưa có Cloudflare token — dán token ở tab Kết nối (máy gateway).".into(),
            );
            return;
        }
        if let Some(binary) = self.cloudflared.locate_trusted() {
            self.tunnel.start(token, binary);
            return;
        }
        // No runnable cloudflared: auto-download the pinned,
        // SHA-256-verified official binary, then start the tunnel.
        if crate::cloudflared::current_asset().is_none() {
            self.tunnel.stop();
            self.tunnel.set_state(
                "not-installed",
                format!(
                    "Không có binary cloudflared chính thức cho {}/{} — cài thủ công và đưa vào PATH.",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                ),
            );
            return;
        }
        if self.cloudflared.is_downloading() {
            self.tunnel
                .set_state("downloading", "Đang tải cloudflared chính thức…".into());
            return;
        }
        self.spawn_cloudflared_download(false);
    }

    /// Manual download / re-download / retry from the UI.
    /// Gateway-only; behind-shared-tunnel is refused plainly and
    /// never downloads. Returns immediately; UI polls state.
    pub fn download_cloudflared(self: &Arc<Self>, force: bool) -> Result<(), String> {
        if self.config().tunnel_mode != TunnelMode::Gateway {
            return Err(
                "Máy Behind shared tunnel không tải và không chạy cloudflared — chỉ máy gateway mới cần."
                    .into(),
            );
        }
        if crate::cloudflared::current_asset().is_none() {
            return Err(format!(
                "Không có binary cloudflared chính thức cho {}/{} — cài thủ công và đưa vào PATH.",
                std::env::consts::OS,
                std::env::consts::ARCH
            ));
        }
        if self.cloudflared.is_downloading() {
            return Err("Đang tải cloudflared rồi — chờ tải xong.".into());
        }
        self.spawn_cloudflared_download(force);
        Ok(())
    }

    fn spawn_cloudflared_download(self: &Arc<Self>, force: bool) {
        if let Err(e) = self.cloudflared.try_begin_download() {
            self.tunnel.set_state("downloading", e);
            return;
        }
        // A forced re-download replaces the binary file; stop the
        // tunnel first so Windows does not lock the running exe.
        if force {
            self.tunnel.stop();
        }
        self.tunnel.set_state(
            "downloading",
            format!(
                "Đang tải cloudflared {} chính thức (~40 MB, kiểm tra SHA-256)…",
                crate::cloudflared::CLOUDFLARED_VERSION
            ),
        );
        let device = self.clone();
        // Sync Tauri commands have no Tokio runtime: never bare
        // tokio::spawn here (v0.1.1 download-button bug).
        crate::util::spawn_detached(async move {
            let manager = device.cloudflared.clone();
            let result = tokio::task::spawn_blocking(move || manager.download_blocking()).await;
            match result {
                Ok(Ok(_path)) => {
                    // Binary verified + installed: (re)start tunnel
                    // if still gateway with a token.
                    device.apply_tunnel();
                }
                Ok(Err(e)) => {
                    device.tunnel.set_state(
                        "error",
                        format!(
                            "Tải cloudflared thất bại: {e} — bấm Thử tải lại ở Dashboard/Chẩn đoán."
                        ),
                    );
                }
                Err(e) => {
                    device
                        .tunnel
                        .set_state("error", format!("Tải cloudflared bị lỗi nội bộ: {e}"));
                }
            }
        });
    }

    pub fn ingress_line(&self) -> String {
        let cfg = self.config();
        let host = if cfg.hostname.is_empty() {
            "<public-hostname>".to_string()
        } else {
            cfg.hostname.clone()
        };
        // Gateway: cloudflared runs on this machine and the agent binds
        // 127.0.0.1, so ingress must point at localhost, NOT the LAN IP
        // (nothing listens on the LAN IP in gateway mode).
        // Behind-shared-tunnel: gateway is another machine, use LAN IP.
        if cfg.tunnel_mode == TunnelMode::Gateway {
            return format!("{host} -> http://localhost:{}", cfg.port);
        }
        let ip = if cfg.bind_address != "127.0.0.1" && cfg.bind_address != "0.0.0.0" {
            cfg.bind_address.clone()
        } else {
            crate::diagnostics::lan_ips()
                .into_iter()
                .next()
                .unwrap_or_else(|| "<lan-ip>".into())
        };
        format!("{host} -> http://{ip}:{}", cfg.port)
    }

    /// Stop the tunnel WITHOUT changing tunnel_mode: persist
    /// tunnel_enabled=false so Start (or an app restart) behaves
    /// predictably. (v0.1.3 rewrote mode to behind-shared-tunnel here,
    /// leaving no way to start again from the UI.)
    pub fn stop_tunnel(&self) -> Result<(), String> {
        {
            let mut cfg = self.config.write().unwrap();
            cfg.tunnel_enabled = false;
            cfg.save(&self.data_dir.join("config.json"))
                .map_err(|e| e.to_string())?;
        }
        self.tunnel.stop();
        self.tunnel.set_state(
            "stopped",
            "Tunnel đang tắt — bấm Start tunnel để bật lại.".into(),
        );
        Ok(())
    }

    /// Start the tunnel again: persist tunnel_enabled=true and
    /// re-apply supervision (download cloudflared first if needed).
    pub fn start_tunnel(self: &Arc<Self>) -> Result<(), String> {
        {
            let mut cfg = self.config.write().unwrap();
            cfg.tunnel_enabled = true;
            cfg.save(&self.data_dir.join("config.json"))
                .map_err(|e| e.to_string())?;
        }
        self.apply_tunnel();
        Ok(())
    }

    pub fn set_server_status(&self, status: String) {
        *self.server_status.lock().unwrap() = status;
    }
    pub fn server_status(&self) -> String {
        self.server_status.lock().unwrap().clone()
    }
    pub fn set_server_shutdown(&self, tx: oneshot::Sender<()>) {
        *self.server_shutdown.lock().unwrap() = Some(tx);
    }
    pub async fn restart_server(self: &Arc<Self>) {
        let tx = self.server_shutdown.lock().unwrap().take();
        if let Some(tx) = tx {
            let _ = tx.send(());
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
        crate::server::start(self.clone());
    }

    // ---- auth -----------------------------------------------------------
    /// Returns Ok(()) on success; Err(status_code) on failure/lockout.
    pub fn check_auth(&self, presented: Option<&str>) -> Result<(), u16> {
        if let Some(until) = *self.auth_locked_until.lock().unwrap() {
            if Instant::now() < until {
                return Err(429);
            }
            *self.auth_locked_until.lock().unwrap() = None;
        }
        let expected = self.secrets.lock().unwrap().api_key.clone();
        let ok = presented
            .map(|p| crate::util::constant_time_eq(p.as_bytes(), expected.as_bytes()))
            .unwrap_or(false);
        if ok {
            self.auth_failures.lock().unwrap().clear();
            Ok(())
        } else {
            let mut failures = self.auth_failures.lock().unwrap();
            let now = Instant::now();
            failures.retain(|t| now.duration_since(*t).as_secs() < 60);
            failures.push(now);
            if failures.len() >= 10 {
                *self.auth_locked_until.lock().unwrap() =
                    Some(now + std::time::Duration::from_secs(60));
                failures.clear();
            }
            self.record_history(
                "auth",
                serde_json::json!({}),
                0,
                "auth_failure",
                "Invalid or missing API key",
            );
            Err(401)
        }
    }

    pub fn record_history(
        &self,
        tool: &str,
        args: serde_json::Value,
        duration_ms: u64,
        status: &str,
        detail: &str,
    ) {
        self.record_history_output(tool, args, duration_ms, status, detail, "");
    }

    /// Record with stored output. Known secret values (MCP key,
    /// file key, tunnel token) are scrubbed wherever they appear —
    /// e.g. a file_link result URL or a command echoing its env —
    /// before History applies marker redaction + head/tail cap.
    pub fn record_history_output(
        &self,
        tool: &str,
        args: serde_json::Value,
        duration_ms: u64,
        status: &str,
        detail: &str,
        output: &str,
    ) {
        let scrub = |s: &str| -> String {
            let secrets = self.secrets.lock().unwrap();
            let mut out = s.to_string();
            for secret in [
                &secrets.api_key,
                &secrets.file_key,
                &secrets.cloudflare_token,
            ] {
                if secret.len() >= 8 {
                    out = out.replace(secret.as_str(), "•••");
                }
            }
            out
        };
        self.history.record(HistoryEntry {
            id: uuid::Uuid::new_v4().to_string(),
            ts: crate::util::now_unix(),
            time: crate::util::fmt_ts(crate::util::now_unix()),
            tool: tool.to_string(),
            args,
            duration_ms,
            status: status.to_string(),
            detail: scrub(detail),
            output: scrub(output),
        });
    }

    // ---- approvals --------------------------------------------------------
    pub fn pending_approvals(&self) -> Vec<PendingApproval> {
        self.approvals
            .lock()
            .unwrap()
            .values()
            .map(|s| s.info.clone())
            .collect()
    }

    pub fn resolve_approval(&self, id: &str, approve: bool) -> Result<(), String> {
        let slot = self
            .approvals
            .lock()
            .unwrap()
            .remove(id)
            .ok_or_else(|| "Approval not found (may have timed out)".to_string())?;
        let _ = slot.tx.send(approve);
        Ok(())
    }

    async fn request_approval(
        &self,
        tool: &str,
        summary: &str,
        reason: &str,
    ) -> Result<(), String> {
        let timeout = self.config().approval_timeout_secs;
        let id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel::<bool>();
        self.approvals.lock().unwrap().insert(
            id.clone(),
            ApprovalSlot {
                info: PendingApproval {
                    id: id.clone(),
                    tool: tool.to_string(),
                    summary: crate::util::redact_string(summary),
                    reason: reason.to_string(),
                    requested_time: crate::util::fmt_ts(crate::util::now_unix()),
                    timeout_secs: timeout,
                },
                tx,
            },
        );
        match tokio::time::timeout(std::time::Duration::from_secs(timeout), rx).await {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => Err(format!("Denied by user in muse-device-agent UI ({reason})")),
            _ => {
                self.approvals.lock().unwrap().remove(&id);
                Err(format!(
                    "Approval timed out after {timeout}s and was denied ({reason})"
                ))
            }
        }
    }

    // ---- permission gate --------------------------------------------------
    /// `preapproved` = a batch_call already got one approval covering
    /// every sensitive item, so NeedsApproval items pass without
    /// asking again. Read-only blocking still applies.
    async fn gate_pre(
        &self,
        tool: &str,
        summary: &str,
        verdict: Verdict,
        is_write_or_command: bool,
        preapproved: bool,
    ) -> Result<(), String> {
        match self.config().permission_mode {
            PermissionMode::ReadOnly => {
                if is_write_or_command {
                    Err("Permission mode is Read-only: writes and commands are blocked".into())
                } else {
                    Ok(())
                }
            }
            PermissionMode::Full => Ok(()),
            PermissionMode::Normal => match verdict {
                Verdict::Allow => Ok(()),
                Verdict::NeedsApproval(_) if preapproved => Ok(()),
                Verdict::NeedsApproval(reason) => {
                    self.request_approval(tool, summary, &reason).await
                }
            },
        }
    }

    // ---- tools ------------------------------------------------------------
    pub async fn call_tool(
        self: &Arc<Self>,
        name: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.call_tool_inner(name, args, false).await
    }

    /// Boxed so batch_call can spawn items (recursive async fn).
    fn call_tool_inner<'a>(
        self: &'a Arc<Self>,
        name: &'a str,
        args: &'a serde_json::Value,
        preapproved: bool,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<serde_json::Value, String>> + Send + 'a>,
    > {
        Box::pin(self.call_tool_inner_impl(name, args, preapproved))
    }

    async fn call_tool_inner_impl(
        self: &Arc<Self>,
        name: &str,
        args: &serde_json::Value,
        preapproved: bool,
    ) -> Result<serde_json::Value, String> {
        if self.paused.load(Ordering::SeqCst) {
            return Err(
                "muse-device-agent is PAUSED (kill switch). Resume it in the UI/tray.".into(),
            );
        }
        let cfg = self.config();
        let roots = &cfg.allowed_roots;
        let get_str = |key: &str| -> Result<String, String> {
            args.get(key)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("Missing string argument: {key}"))
        };

        match name {
            "system_status" => {
                let diag = self.diagnostics_fresh();
                Ok(serde_json::json!({
                    "device_name": cfg.device_name,
                    // Pre-rename key, kept for older clients.
                    "agent_name": cfg.device_name,
                    "version": VERSION,
                    "os": diag.os, "arch": diag.arch, "cpu_cores": diag.cpu_cores,
                    "ram_total_mb": diag.ram_total_mb, "ram_available_mb": diag.ram_available_mb,
                    "disk_free_mb": diag.disk_free_mb, "gpu": diag.gpu,
                    "uptime_secs": self.uptime_secs(),
                    "paused": self.paused.load(Ordering::SeqCst),
                    "permission_mode": cfg.permission_mode.as_str(),
                    "running_jobs": self.jobs.running_count(),
                    "allowed_roots": cfg.allowed_roots,
                }))
            }
            "read_file" => {
                // Backward compatible: no offset/limit = whole file
                // (256 KB cap) as before. offset is 1-based lines.
                let path = crate::guard::resolve_in_roots(roots, &get_str("path")?)?;
                let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let total_lines = text.lines().count();
                let offset = args
                    .get("offset")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1)
                    .max(1) as usize;
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize);
                let sliced: String = match limit {
                    Some(limit) => text
                        .lines()
                        .skip(offset - 1)
                        .take(limit)
                        .collect::<Vec<_>>()
                        .join("\n"),
                    None if offset > 1 => {
                        text.lines().skip(offset - 1).collect::<Vec<_>>().join("\n")
                    }
                    None => text.clone(),
                };
                let returned_lines = if sliced.is_empty() {
                    0
                } else {
                    sliced.lines().count()
                };
                let (content, cap_truncated) = crate::util::truncate_output(sliced, 256 * 1024);
                let truncated = cap_truncated || offset + returned_lines - 1 < total_lines;
                Ok(serde_json::json!({
                    "path": path.to_string_lossy(),
                    "content": content,
                    "truncated": truncated,
                    "bytes": bytes.len(),
                    "sha256": crate::editfile::sha256_hex(&bytes),
                    "total_lines": total_lines,
                    "offset": offset,
                    "returned_lines": returned_lines,
                    "line_ending": crate::editfile::detect_line_ending(&text).as_str(),
                    "encoding": "utf-8",
                }))
            }
            "edit_file" => {
                // Claude Code mechanism only: exact old_string ->
                // new_string, unique unless replace_all. One file
                // per call; many files via repeated calls/batch_call.
                let input = get_str("path")?;
                let path = crate::guard::resolve_in_roots(roots, &input)?;
                let current =
                    std::fs::read(&path).map_err(|_| format!("File not found: {input}"))?;
                let outcome = crate::editfile::compute_edit(
                    &current,
                    &get_str("old_string")?,
                    &get_str("new_string")?,
                    args.get("replace_all")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    args.get("expected_sha256").and_then(|v| v.as_str()),
                )?;
                let dry_run = args
                    .get("dry_run")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if dry_run {
                    return Ok(serde_json::json!({
                        "path": path.to_string_lossy(),
                        "dry_run": true,
                        "replacements": outcome.replacements,
                        "sha256_before": outcome.sha_before,
                        "sha256_after": outcome.sha_after,
                        "diff": outcome.diff,
                    }));
                }
                self.gate_pre(
                    name,
                    &format!("edit_file {}\n{}", path.display(), outcome.diff),
                    classify_path_write(&path),
                    true,
                    preapproved,
                )
                .await?;
                let edit_id = crate::editfile::save_snapshot(
                    &self.data_dir,
                    &path,
                    &current,
                    &outcome.sha_before,
                    &outcome.sha_after,
                )?;
                crate::editfile::atomic_write(&path, &outcome.new_bytes)?;
                Ok(serde_json::json!({
                    "path": path.to_string_lossy(),
                    "replacements": outcome.replacements,
                    "sha256_before": outcome.sha_before,
                    "sha256_after": outcome.sha_after,
                    "diff": outcome.diff,
                    "edit_id": edit_id,
                }))
            }
            "undo_edit" => {
                let edit_id = get_str("edit_id")?;
                let (meta, before) = crate::editfile::load_snapshot(&self.data_dir, &edit_id)?;
                let path = crate::guard::resolve_in_roots(roots, &meta.path)?;
                let current =
                    std::fs::read(&path).map_err(|_| format!("File not found: {}", meta.path))?;
                if crate::editfile::sha256_hex(&current) != meta.sha_after {
                    return Err(
                        "stale_file: file changed after that edit; refusing to undo over newer changes"
                            .into(),
                    );
                }
                self.gate_pre(
                    name,
                    &format!("undo_edit {} ({})", path.display(), edit_id),
                    classify_path_write(&path),
                    true,
                    preapproved,
                )
                .await?;
                crate::editfile::atomic_write(&path, &before)?;
                Ok(serde_json::json!({
                    "path": path.to_string_lossy(),
                    "edit_id": edit_id,
                    "sha256": meta.sha_before,
                }))
            }
            "list_dir" => {
                let path = crate::guard::resolve_in_roots(
                    roots,
                    args.get("path").and_then(|v| v.as_str()).unwrap_or("."),
                )?;
                let mut entries = Vec::new();
                for entry in std::fs::read_dir(&path).map_err(|e| e.to_string())? {
                    let entry = entry.map_err(|e| e.to_string())?;
                    let meta = entry.metadata().ok();
                    entries.push(serde_json::json!({
                        "name": entry.file_name().to_string_lossy(),
                        "is_dir": meta.as_ref().map(|m| m.is_dir()).unwrap_or(false),
                        "bytes": meta.map(|m| m.len()).unwrap_or(0),
                    }));
                    if entries.len() >= 1000 {
                        break;
                    }
                }
                entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
                Ok(serde_json::json!({"path": path.to_string_lossy(), "entries": entries}))
            }
            "glob" => {
                let pattern = get_str("pattern")?;
                let pat = glob::Pattern::new(&pattern)
                    .map_err(|e| format!("Invalid glob pattern: {e}"))?;
                let mut matches = Vec::new();
                for root in roots {
                    let root_path = crate::guard::resolve_in_roots(roots, root)?;
                    for entry in walkdir::WalkDir::new(&root_path)
                        .max_depth(12)
                        .into_iter()
                        .filter_map(|e| e.ok())
                    {
                        if let Ok(rel) = entry.path().strip_prefix(&root_path) {
                            if pat.matches(&rel.to_string_lossy().replace('\\', "/")) {
                                matches.push(entry.path().to_string_lossy().into_owned());
                                if matches.len() >= 500 {
                                    break;
                                }
                            }
                        }
                    }
                }
                Ok(serde_json::json!({"pattern": pattern, "matches": matches}))
            }
            "grep" => {
                let query = get_str("query")?;
                let use_regex = args.get("regex").and_then(|v| v.as_bool()).unwrap_or(false);
                let re = if use_regex {
                    Some(regex::Regex::new(&query).map_err(|e| format!("Invalid regex: {e}"))?)
                } else {
                    None
                };
                let sub = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or(".")
                    .to_string();
                let base = crate::guard::resolve_in_roots(roots, &sub)?;
                let mut matches = Vec::new();
                'outer: for entry in walkdir::WalkDir::new(&base)
                    .max_depth(12)
                    .into_iter()
                    .filter_map(|e| e.ok())
                {
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    if entry.metadata().map(|m| m.len()).unwrap_or(0) > 1024 * 1024 {
                        continue;
                    }
                    if crate::guard::is_blocked_path(entry.path()) {
                        continue;
                    }
                    if let Ok(content) = std::fs::read_to_string(entry.path()) {
                        for (i, line) in content.lines().enumerate() {
                            let hit = match &re {
                                Some(re) => re.is_match(line),
                                None => line.contains(&query),
                            };
                            if hit {
                                matches.push(serde_json::json!({
                                    "path": entry.path().to_string_lossy(),
                                    "line": i + 1,
                                    "text": crate::util::redact_string(line.trim()),
                                }));
                                if matches.len() >= 200 {
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
                Ok(serde_json::json!({"query": query, "matches": matches}))
            }
            "write_file" => {
                let path = crate::guard::resolve_in_roots(roots, &get_str("path")?)?;
                let content = get_str("content")?;
                if content.len() > 5 * 1024 * 1024 {
                    return Err("write_file content exceeds 5 MB cap".into());
                }
                self.gate_pre(
                    name,
                    &format!("write_file {}", path.display()),
                    classify_path_write(&path),
                    true,
                    preapproved,
                )
                .await?;
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                std::fs::write(&path, &content).map_err(|e| e.to_string())?;
                Ok(serde_json::json!({"path": path.to_string_lossy(), "bytes": content.len()}))
            }
            "file_link" => {
                // Issue a chat-playable GET /file link. Only reachable
                // through authenticated MCP; the returned URL carries
                // the read-only file key, never the MCP api_key.
                // History records the tool + path argument only (the
                // server never records results), so the key stays out
                // of operations history.
                let input = get_str("path")?;
                let path = crate::guard::resolve_in_roots(roots, &input)?;
                let meta =
                    std::fs::metadata(&path).map_err(|_| format!("File not found: {input}"))?;
                if !meta.is_file() {
                    return Err(format!("Not a file: {input}"));
                }
                // Path relative to the containing allowed root, with
                // forward slashes so the link is OS-neutral.
                let rel = roots
                    .iter()
                    .filter_map(|r| std::path::Path::new(r).canonicalize().ok())
                    .find_map(|root| {
                        path.strip_prefix(&root)
                            .ok()
                            .map(|p| p.to_string_lossy().replace('\\', "/"))
                    })
                    .ok_or_else(|| format!("Path is outside allowed roots: {input}"))?;
                let base = if cfg.hostname.trim().is_empty() {
                    format!("http://127.0.0.1:{}", cfg.port)
                } else {
                    format!("https://{}", cfg.hostname.trim())
                };
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| rel.clone());
                Ok(serde_json::json!({
                    "url": crate::filestream::build_file_url(&base, &rel, &self.reveal_file_key()),
                    "name": name,
                    "bytes": meta.len(),
                    "mime": crate::filestream::mime_for(&path),
                }))
            }
            "upload_begin" => {
                let path = crate::guard::resolve_in_roots(roots, &get_str("path")?)?;
                let total_bytes = args
                    .get("total_bytes")
                    .and_then(|v| v.as_u64())
                    .ok_or("Missing integer argument: total_bytes")?;
                let overwrite = args
                    .get("overwrite")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                // Overwriting an existing file needs approval in
                // Normal mode; a fresh destination follows the usual
                // path-write classification.
                let verdict = if overwrite && path.exists() {
                    Verdict::NeedsApproval(format!(
                        "upload overwrites existing file {}",
                        path.display()
                    ))
                } else {
                    classify_path_write(&path)
                };
                self.gate_pre(
                    name,
                    &format!("upload_begin {} ({total_bytes} bytes)", path.display()),
                    verdict,
                    true,
                    preapproved,
                )
                .await?;
                self.uploads.begin(crate::uploads::BeginRequest {
                    upload_id: args
                        .get("upload_id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    destination: path,
                    total_bytes,
                    chunk_bytes: args.get("chunk_bytes").and_then(|v| v.as_u64()),
                    sha256: get_str("sha256")?,
                    overwrite,
                })
            }
            "upload_chunk" => {
                self.gate_pre(name, "upload_chunk", Verdict::Allow, true, preapproved)
                    .await?;
                self.uploads.chunk(
                    &get_str("upload_id")?,
                    args.get("index")
                        .and_then(|v| v.as_u64())
                        .ok_or("Missing integer argument: index")?,
                    args.get("offset").and_then(|v| v.as_u64()),
                    &get_str("data_base64")?,
                    args.get("chunk_sha256").and_then(|v| v.as_str()),
                )
            }
            "upload_status" => self.uploads.status(&get_str("upload_id")?),
            "upload_complete" => {
                self.gate_pre(name, "upload_complete", Verdict::Allow, true, preapproved)
                    .await?;
                let upload_id = get_str("upload_id")?;
                // Re-check the destination is still inside the
                // current allowed roots before it materializes.
                let status = self.uploads.status(&upload_id)?;
                if let Some(dest) = status.get("path").and_then(|v| v.as_str()) {
                    crate::guard::resolve_in_roots(roots, dest)?;
                }
                self.uploads.complete(&upload_id)
            }
            "upload_abort" => {
                self.gate_pre(name, "upload_abort", Verdict::Allow, true, preapproved)
                    .await?;
                self.uploads.abort(&get_str("upload_id")?)
            }
            "run_command" => {
                let command = get_str("command")?;
                let cwd = self.resolve_cwd(roots, args)?;
                self.gate_pre(
                    name,
                    &command,
                    classify_command(&command),
                    true,
                    preapproved,
                )
                .await?;
                let timeout_secs = args
                    .get("timeout_secs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(60)
                    .clamp(1, 600);
                self.run_command(&command, &cwd, timeout_secs).await
            }
            "run_background" => {
                let command = get_str("command")?;
                let cwd = self.resolve_cwd(roots, args)?;
                self.gate_pre(
                    name,
                    &command,
                    classify_command(&command),
                    true,
                    preapproved,
                )
                .await?;
                let idem = args
                    .get("idempotency_key")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let rec = self.jobs.spawn(&command, &cwd, &idem).await?;
                Ok(serde_json::json!({"job_id": rec.id, "status": rec.status, "pid": rec.pid}))
            }
            "get_job_output" => {
                let id = get_str("job_id")?;
                let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
                self.jobs.output(&id, offset)
            }
            "list_jobs" => {
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(50)
                    .clamp(1, 200) as usize;
                let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let status = args.get("status").and_then(|v| v.as_str());
                let (jobs, total) = self.jobs.list_page(limit, offset, status);
                Ok(serde_json::json!({
                    "jobs": jobs,
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                    "has_more": offset + jobs.len() < total,
                }))
            }
            "kill_job" => {
                let id = get_str("job_id")?;
                self.gate_pre(
                    name,
                    &format!("kill_job {id}"),
                    Verdict::Allow,
                    true,
                    preapproved,
                )
                .await?;
                let rec = self.jobs.kill(&id)?;
                Ok(serde_json::json!({"job_id": rec.id, "status": rec.status}))
            }
            "batch_call" => self.batch_call(args).await,
            other => Err(format!("Unknown tool: {other}")),
        }
    }

    /// batch_call {calls:[{tool,arguments}], mode, stop_on_error}
    /// Every item goes through the same guard/classifier as a solo
    /// call; sensitive items share ONE approval for the whole batch.
    /// Results are per item; one failure does not lose the others
    /// unless stop_on_error (sequential mode). No nested batches.
    async fn batch_call(
        self: &Arc<Self>,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        const MAX_ITEMS: usize = 20;
        const MAX_PAYLOAD: usize = 1024 * 1024;
        if args.to_string().len() > MAX_PAYLOAD {
            return Err("batch_call payload exceeds 1 MB cap".into());
        }
        let calls = args
            .get("calls")
            .and_then(|v| v.as_array())
            .ok_or("Missing array argument: calls")?;
        if calls.is_empty() || calls.len() > MAX_ITEMS {
            return Err(format!("batch_call needs 1..={MAX_ITEMS} calls"));
        }
        let parallel = args.get("mode").and_then(|v| v.as_str()) == Some("parallel");
        let stop_on_error = args
            .get("stop_on_error")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let items: Vec<(String, serde_json::Value)> = calls
            .iter()
            .map(|c| {
                (
                    c.get("tool")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    c.get("arguments")
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!({})),
                )
            })
            .collect();

        // One approval for all sensitive items (Normal mode only;
        // Read-only still blocks writes per item, Full allows all).
        let mut preapproved = false;
        if self.config().permission_mode == PermissionMode::Normal {
            let roots = self.config().allowed_roots;
            let mut sensitive: Vec<String> = Vec::new();
            for (tool, a) in &items {
                let verdict = match tool.as_str() {
                    "run_command" | "run_background" => a
                        .get("command")
                        .and_then(|v| v.as_str())
                        .map(classify_command),
                    "write_file" | "upload_begin" | "edit_file" | "undo_edit" => a
                        .get("path")
                        .and_then(|v| v.as_str())
                        .and_then(|p| crate::guard::resolve_in_roots(&roots, p).ok())
                        .map(|p| classify_path_write(&p)),
                    _ => None,
                };
                if let Some(Verdict::NeedsApproval(reason)) = verdict {
                    sensitive.push(format!("{tool}: {reason}"));
                }
            }
            if !sensitive.is_empty() {
                self.request_approval(
                    "batch_call",
                    &format!(
                        "batch {} mục, {} mục nhạy cảm:\n{}",
                        items.len(),
                        sensitive.len(),
                        sensitive.join("\n")
                    ),
                    "batch contains sensitive items",
                )
                .await?;
                preapproved = true;
            }
        }

        let run_one = |device: Arc<DeviceAgent>, idx: usize, tool: String, a: serde_json::Value| async move {
            if tool == "batch_call" {
                return (
                    idx,
                    serde_json::json!({"tool": tool, "ok": false,
                        "error": "Nested batch_call is not allowed"}),
                );
            }
            if tool.is_empty() {
                return (
                    idx,
                    serde_json::json!({"tool": tool, "ok": false,
                        "error": "Missing tool name"}),
                );
            }
            match device.call_tool_inner(&tool, &a, preapproved).await {
                Ok(value) => {
                    // Per-item output stays compact in the batch result.
                    let text = value.to_string();
                    let value = if text.len() > 8192 {
                        serde_json::json!({
                            "truncated": crate::util::truncate_head_tail(&text, 8192)
                        })
                    } else {
                        value
                    };
                    (
                        idx,
                        serde_json::json!({"tool": tool, "ok": true, "result": value}),
                    )
                }
                Err(e) => (
                    idx,
                    serde_json::json!({"tool": tool, "ok": false, "error": e}),
                ),
            }
        };

        let mut results: Vec<serde_json::Value> = Vec::with_capacity(items.len());
        if parallel {
            let mut handles = Vec::new();
            for (idx, (tool, a)) in items.into_iter().enumerate() {
                let device = self.clone();
                handles.push(tokio::spawn(run_one(device, idx, tool, a)));
            }
            let mut done: Vec<(usize, serde_json::Value)> = Vec::new();
            for h in handles {
                match h.await {
                    Ok(pair) => done.push(pair),
                    Err(e) => done.push((
                        usize::MAX,
                        serde_json::json!({"tool": "?", "ok": false,
                            "error": format!("batch item task failed: {e}")}),
                    )),
                }
            }
            done.sort_by_key(|(idx, _)| *idx);
            results = done.into_iter().map(|(_, v)| v).collect();
        } else {
            for (idx, (tool, a)) in items.into_iter().enumerate() {
                let (_, v) = run_one(self.clone(), idx, tool, a).await;
                let failed = v.get("ok").and_then(|x| x.as_bool()) == Some(false);
                results.push(v);
                if failed && stop_on_error {
                    break;
                }
            }
        }
        let ok_count = results
            .iter()
            .filter(|r| r.get("ok").and_then(|x| x.as_bool()) == Some(true))
            .count();
        Ok(serde_json::json!({
            "mode": if parallel { "parallel" } else { "sequential" },
            "total": results.len(),
            "ok": ok_count,
            "failed": results.len() - ok_count,
            "results": results,
        }))
    }

    fn resolve_cwd(&self, roots: &[String], args: &serde_json::Value) -> Result<PathBuf, String> {
        match args.get("cwd").and_then(|v| v.as_str()) {
            Some(cwd) if !cwd.trim().is_empty() => crate::guard::resolve_in_roots(roots, cwd),
            _ => crate::guard::resolve_in_roots(roots, &roots[0]),
        }
    }

    async fn run_command(
        &self,
        command: &str,
        cwd: &std::path::Path,
        timeout_secs: u64,
    ) -> Result<serde_json::Value, String> {
        let mut cmd = crate::jobs::shell_command(command);
        cmd.current_dir(cwd)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        #[cfg(unix)]
        cmd.process_group(0);
        let child = cmd.spawn().map_err(|e| format!("Failed to start: {e}"))?;
        let pid = child.id();
        match tokio::time::timeout(
            std::time::Duration::from_secs(timeout_secs),
            child.wait_with_output(),
        )
        .await
        {
            Ok(Ok(out)) => {
                let (stdout, t1) = crate::util::truncate_output(
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                    OUTPUT_CAP,
                );
                let (stderr, t2) = crate::util::truncate_output(
                    String::from_utf8_lossy(&out.stderr).into_owned(),
                    OUTPUT_CAP,
                );
                Ok(serde_json::json!({
                    "exit_code": out.status.code(),
                    "success": out.status.success(),
                    "stdout": stdout,
                    "stderr": stderr,
                    "truncated": t1 || t2,
                }))
            }
            Ok(Err(e)) => Err(format!("Command failed: {e}")),
            Err(_) => {
                if let Some(pid) = pid {
                    crate::jobs::kill_process_tree(pid);
                }
                Err(format!(
                    "Command timed out after {timeout_secs}s and was killed. Use run_background for long work."
                ))
            }
        }
    }

    /// Fresh diagnostics (spawns nvidia-smi / cloudflared --version);
    /// refreshes the cache. Used by the system_status tool.
    fn diagnostics_fresh(&self) -> crate::diagnostics::Diagnostics {
        let diag = crate::diagnostics::collect(&self.data_dir, &self.cloudflared);
        *self.diag_cache.lock().unwrap() = Some((Instant::now(), diag.clone()));
        diag
    }

    /// Cached diagnostics for the 3s UI refresh: probes run at most
    /// once per 60s instead of on every get_state (v0.1.1 flashing
    /// terminal bug; CREATE_NO_WINDOW is the other half of the fix).
    fn diagnostics_cached(&self) -> crate::diagnostics::Diagnostics {
        if let Some((at, diag)) = &*self.diag_cache.lock().unwrap() {
            if at.elapsed() < std::time::Duration::from_secs(60) {
                return diag.clone();
            }
        }
        self.diagnostics_fresh()
    }

    // ---- UI state / test connection ---------------------------------------
    pub fn state_snapshot(&self) -> serde_json::Value {
        let cfg = self.config();
        let diag = self.diagnostics_cached();
        serde_json::json!({
            "version": VERSION,
            "device_name": cfg.device_name,
            "agent_name": cfg.device_name,
            "port": cfg.port,
            "hostname": cfg.hostname,
            "tunnel_mode": cfg.tunnel_mode.as_str(),
            "tunnel_enabled": cfg.tunnel_enabled,
            "bind_address": cfg.bind_address,
            "bind_beyond_localhost": cfg.bind_address != "127.0.0.1",
            "lan_ips": crate::diagnostics::lan_ips(),
            "ingress_line": self.ingress_line(),
            "permission_mode": cfg.permission_mode.as_str(),
            "allowed_roots": cfg.allowed_roots,
            "approval_timeout_secs": cfg.approval_timeout_secs,
            "has_token": self.has_token(),
            "api_key_masked": self.api_key_masked(),
            "file_key_masked": self.file_key_masked(),
            "paused": self.paused.load(Ordering::SeqCst),
            "server_status": self.server_status(),
            "tunnel": self.tunnel.status(),
            "cloudflared": self.cloudflared.status(cfg.tunnel_mode == TunnelMode::Gateway),
            "uptime_secs": self.uptime_secs(),
            "last_call_time": self.history.last_call_time(),
            "running_jobs": self.jobs.running_count(),
            "tools": crate::server::tool_names(),
            "history_total": self.history.total(),
            "jobs": self.jobs.list(),
            "jobs_total": self.jobs.total(),
            "approvals": self.pending_approvals(),
            "diagnostics": diag,
            "secret_backend": crate::secrets::backend_name(),
            "data_dir": self.data_dir.to_string_lossy(),
        })
    }

    /// One-touch test: local /health + tools/list, then (if hostname set)
    /// the same through the public HTTPS hostname, classifying the layer.
    pub async fn test_connection(self: &Arc<Self>) -> serde_json::Value {
        let cfg = self.config();
        let api_key = self.reveal_api_key();
        let port = cfg.port;
        let hostname = cfg.hostname.clone();
        let tunnel_mode = cfg.tunnel_mode;
        let bind_address = cfg.bind_address.clone();
        let ingress = self.ingress_line();
        tokio::task::spawn_blocking(move || {
            let mut steps: Vec<serde_json::Value> = Vec::new();
            match tunnel_mode {
                TunnelMode::Gateway => steps.push(serde_json::json!({"step":"Tunnel mode","ok":true,"detail":format!("Gateway — this machine runs cloudflared; server binds {bind_address}:{port}")})),
                TunnelMode::BehindSharedTunnel => steps.push(serde_json::json!({"step":"Tunnel mode","ok":true,"detail":format!("Behind shared tunnel — no cloudflared on this machine; server binds {bind_address}:{port}; expected Cloudflare ingress on the gateway tunnel: {ingress}")})),
            }
            // Local health
            match http_get_local(port, "/health") {
                Ok(body) => steps.push(serde_json::json!({"step":"Local server /health","ok":true,"detail":body})),
                Err(e) => steps.push(serde_json::json!({"step":"Local server /health","ok":false,"detail":e})),
            }
            // Local tools/list with auth
            match http_post_local(port, "/mcp", &api_key, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#) {
                Ok(body) => {
                    let ok = body.contains("\"tools\"");
                    steps.push(serde_json::json!({"step":"Local MCP tools/list (auth)","ok":ok,"detail": if ok {"tools/list OK".to_string()} else {body}}));
                }
                Err(e) => steps.push(serde_json::json!({"step":"Local MCP tools/list (auth)","ok":false,"detail":e})),
            }
            // Public hostname via HTTPS
            if hostname.trim().is_empty() {
                steps.push(serde_json::json!({"step":"Public hostname","ok":false,"detail":"Hostname not set yet — set it in Connection settings"}));
            } else {
                let url = format!("https://{hostname}/mcp");
                let resp = ureq::post(&url)
                    .set("Authorization", &format!("Bearer {api_key}"))
                    .set("Content-Type", "application/json")
                    .timeout(std::time::Duration::from_secs(10))
                    .send_string(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
                match resp {
                    Ok(r) => {
                        let body = r.into_string().unwrap_or_default();
                        let ok = body.contains("\"tools\"");
                        steps.push(serde_json::json!({"step":format!("Public {url} tools/list"),"ok":ok,"detail": if ok {"Reachable through tunnel, auth OK".to_string()} else {body}}));
                    }
                    Err(ureq::Error::Status(code, _)) => {
                        let layer = match code {
                            401 | 403 => "auth layer (API key rejected)",
                            502 | 503 | 504 => "tunnel layer (cloudflared not connected / origin down)",
                            404 => "routing layer (hostname not mapped to this port)",
                            _ => "HTTP layer",
                        };
                        steps.push(serde_json::json!({"step":format!("Public {url} tools/list"),"ok":false,"detail":format!("HTTP {code} — {layer}")}));
                    }
                    Err(e) => {
                        steps.push(serde_json::json!({"step":format!("Public {url} tools/list"),"ok":false,"detail":format!("Network/DNS/TLS layer: {e}")}));
                    }
                }
            }
            let all_ok = steps.iter().all(|s| s["ok"].as_bool().unwrap_or(false));
            serde_json::json!({"ok": all_ok, "steps": steps})
        })
        .await
        .unwrap_or_else(|e| serde_json::json!({"ok": false, "steps": [{"step":"test","ok":false,"detail":e.to_string()}]}))
    }
}

fn http_get_local(port: u16, path: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("connect 127.0.0.1:{port} failed: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let mut body = String::new();
    stream
        .read_to_string(&mut body)
        .map_err(|e| e.to_string())?;
    Ok(body
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or("")
        .trim()
        .to_string())
}

fn http_post_local(port: u16, path: &str, api_key: &str, payload: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("connect 127.0.0.1:{port} failed: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {api_key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    )
    .map_err(|e| e.to_string())?;
    let mut body = String::new();
    stream
        .read_to_string(&mut body)
        .map_err(|e| e.to_string())?;
    Ok(body
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or("")
        .trim()
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_device(name: &str, cfg_json: serde_json::Value) -> (Arc<DeviceAgent>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "muse-device-agent-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = cfg_json;
        cfg["allowed_roots"] = serde_json::json!([dir.to_string_lossy()]);
        std::fs::write(
            dir.join("config.json"),
            serde_json::to_string_pretty(&cfg).unwrap(),
        )
        .unwrap();
        (DeviceAgent::new(dir.clone()), dir)
    }

    #[test]
    fn stop_start_round_trip_preserves_mode_and_persists_enabled() {
        let (device, dir) = temp_device(
            "stop-start",
            serde_json::json!({"hostname":"device1.example.com","port":8765,"tunnel_mode":"gateway"}),
        );
        // Old config.json without tunnel_enabled defaults to enabled.
        assert!(device.config().tunnel_enabled);

        device.stop_tunnel().unwrap();
        let cfg = device.config();
        assert_eq!(
            cfg.tunnel_mode,
            TunnelMode::Gateway,
            "stop must not change mode"
        );
        assert!(!cfg.tunnel_enabled);
        let reloaded = Config::load(&dir.join("config.json"));
        assert_eq!(reloaded.tunnel_mode, TunnelMode::Gateway);
        assert!(!reloaded.tunnel_enabled, "tunnel_enabled=false persisted");

        // apply_tunnel while disabled must not start anything.
        device.apply_tunnel();
        let st = device.tunnel.status();
        assert_eq!(st.state, "stopped");
        assert!(st.detail.contains("Start tunnel"), "detail: {}", st.detail);

        device.start_tunnel().unwrap();
        let cfg = device.config();
        assert_eq!(cfg.tunnel_mode, TunnelMode::Gateway);
        assert!(cfg.tunnel_enabled);
        assert!(Config::load(&dir.join("config.json")).tunnel_enabled);
        // No token in test env: start attempts supervision and reports
        // no-token rather than staying stopped.
        assert_eq!(device.tunnel.status().state, "no-token");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ingress_line_gateway_localhost_behind_lan_ip() {
        let (gw, dir1) = temp_device(
            "ingress-gw",
            serde_json::json!({"hostname":"device1.example.com","port":8765,"tunnel_mode":"gateway","bind_address":"127.0.0.1"}),
        );
        assert_eq!(
            gw.ingress_line(),
            "device1.example.com -> http://localhost:8765"
        );
        let (behind, dir2) = temp_device(
            "ingress-behind",
            serde_json::json!({"hostname":"gpu2.example.com","port":8766,"tunnel_mode":"behind-shared-tunnel","bind_address":"192.168.100.137"}),
        );
        assert_eq!(
            behind.ingress_line(),
            "gpu2.example.com -> http://192.168.100.137:8766"
        );
        let _ = std::fs::remove_dir_all(&dir1);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[tokio::test]
    async fn edit_file_flow_undo_roots_read_only_and_batch() {
        let (device, dir) = temp_device("edit-file", serde_json::json!({"permission_mode":"full"}));
        std::fs::write(dir.join("code.txt"), "line1\nline2\nline2\nline4\n").unwrap();

        // read_file slice + fingerprint.
        let r = device
            .call_tool(
                "read_file",
                &serde_json::json!({"path":"code.txt","offset":2,"limit":2}),
            )
            .await
            .unwrap();
        assert_eq!(r["content"], "line2\nline2");
        assert_eq!(r["total_lines"], 4);
        assert_eq!(r["line_ending"], "lf");
        let sha = r["sha256"].as_str().unwrap().to_string();

        // not_unique: no silent first-match.
        let err = device
            .call_tool(
                "edit_file",
                &serde_json::json!({"path":"code.txt","old_string":"line2","new_string":"X"}),
            )
            .await
            .unwrap_err();
        assert!(err.starts_with("not_unique"), "{err}");
        // not_found + stale hash.
        assert!(device
            .call_tool(
                "edit_file",
                &serde_json::json!({"path":"code.txt","old_string":"nope","new_string":"X"}),
            )
            .await
            .unwrap_err()
            .starts_with("not_found"));
        assert!(device
            .call_tool(
                "edit_file",
                &serde_json::json!({"path":"code.txt","old_string":"line1","new_string":"ONE","expected_sha256":"deadbeef"}),
            )
            .await
            .unwrap_err()
            .starts_with("stale_file"));
        // dry_run does not write.
        let dry = device
            .call_tool(
                "edit_file",
                &serde_json::json!({"path":"code.txt","old_string":"line1","new_string":"ONE","dry_run":true,"expected_sha256":sha}),
            )
            .await
            .unwrap();
        assert_eq!(dry["dry_run"], true);
        assert!(dry["diff"].as_str().unwrap().contains("- line1"));
        assert!(std::fs::read_to_string(dir.join("code.txt"))
            .unwrap()
            .starts_with("line1"));

        // Real unique edit + undo restores.
        let done = device
            .call_tool(
                "edit_file",
                &serde_json::json!({"path":"code.txt","old_string":"line1\nline2","new_string":"ONE\nline2"}),
            )
            .await
            .unwrap();
        let edit_id = done["edit_id"].as_str().unwrap().to_string();
        assert!(std::fs::read_to_string(dir.join("code.txt"))
            .unwrap()
            .starts_with("ONE"));
        device
            .call_tool("undo_edit", &serde_json::json!({"edit_id": edit_id}))
            .await
            .unwrap();
        assert!(std::fs::read_to_string(dir.join("code.txt"))
            .unwrap()
            .starts_with("line1"));

        // replace_all.
        let all = device
            .call_tool(
                "edit_file",
                &serde_json::json!({"path":"code.txt","old_string":"line2","new_string":"two","replace_all":true}),
            )
            .await
            .unwrap();
        assert_eq!(all["replacements"], 2);

        // Outside roots refused.
        assert!(device
            .call_tool(
                "edit_file",
                &serde_json::json!({"path":"../escape.txt","old_string":"a","new_string":"b"}),
            )
            .await
            .is_err());

        // Batch of edit_file across many files.
        std::fs::write(dir.join("f1.txt"), "aaa").unwrap();
        std::fs::write(dir.join("f2.txt"), "bbb").unwrap();
        std::fs::write(dir.join("f3.txt"), "ccc").unwrap();
        let r = device
            .call_tool(
                "batch_call",
                &serde_json::json!({"mode":"parallel","calls":[
                    {"tool":"edit_file","arguments":{"path":"f1.txt","old_string":"aaa","new_string":"AAA"}},
                    {"tool":"edit_file","arguments":{"path":"f2.txt","old_string":"bbb","new_string":"BBB"}},
                    {"tool":"edit_file","arguments":{"path":"f3.txt","old_string":"ccc","new_string":"CCC"}}
                ]}),
            )
            .await
            .unwrap();
        assert_eq!(r["ok"], 3, "{r}");
        assert_eq!(std::fs::read_to_string(dir.join("f2.txt")).unwrap(), "BBB");

        // Read-only blocks edit/undo but allows dry_run.
        device
            .save_permissions(
                PermissionMode::ReadOnly,
                vec![dir.to_string_lossy().into_owned()],
            )
            .unwrap();
        let err = device
            .call_tool(
                "edit_file",
                &serde_json::json!({"path":"f1.txt","old_string":"AAA","new_string":"zzz"}),
            )
            .await
            .unwrap_err();
        assert!(err.contains("Read-only"), "{err}");
        assert!(device
            .call_tool(
                "edit_file",
                &serde_json::json!({"path":"f1.txt","old_string":"AAA","new_string":"zzz","dry_run":true}),
            )
            .await
            .is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn batch_call_edits_errors_roots_and_read_only() {
        let (device, dir) = temp_device("batch", serde_json::json!({"permission_mode":"full"}));
        // Batch edits 3 files at once (parallel).
        let r = device
            .call_tool(
                "batch_call",
                &serde_json::json!({"mode":"parallel","calls":[
                    {"tool":"write_file","arguments":{"path":"a.txt","content":"A"}},
                    {"tool":"write_file","arguments":{"path":"b.txt","content":"B"}},
                    {"tool":"write_file","arguments":{"path":"sub/c.txt","content":"C"}}
                ]}),
            )
            .await
            .unwrap();
        assert_eq!(r["ok"], 3, "{r}");
        assert_eq!(std::fs::read_to_string(dir.join("a.txt")).unwrap(), "A");
        assert_eq!(std::fs::read_to_string(dir.join("sub/c.txt")).unwrap(), "C");

        // One failing item does not lose the others; nested batch
        // and outside-roots items fail per item.
        let r = device
            .call_tool(
                "batch_call",
                &serde_json::json!({"calls":[
                    {"tool":"read_file","arguments":{"path":"a.txt"}},
                    {"tool":"read_file","arguments":{"path":"missing.txt"}},
                    {"tool":"write_file","arguments":{"path":"../escape.txt","content":"X"}},
                    {"tool":"batch_call","arguments":{"calls":[]}},
                    {"tool":"read_file","arguments":{"path":"b.txt"}}
                ]}),
            )
            .await
            .unwrap();
        assert_eq!(r["ok"], 2, "{r}");
        assert_eq!(r["failed"], 3, "{r}");
        assert!(!dir.parent().unwrap().join("escape.txt").exists());

        // stop_on_error halts a sequential batch.
        let r = device
            .call_tool(
                "batch_call",
                &serde_json::json!({"stop_on_error":true,"calls":[
                    {"tool":"read_file","arguments":{"path":"missing.txt"}},
                    {"tool":"write_file","arguments":{"path":"never.txt","content":"N"}}
                ]}),
            )
            .await
            .unwrap();
        assert_eq!(r["total"], 1, "{r}");
        assert!(!dir.join("never.txt").exists());

        // Read-only: writes fail per item, reads still work.
        device
            .save_permissions(
                PermissionMode::ReadOnly,
                vec![dir.to_string_lossy().into_owned()],
            )
            .unwrap();
        let r = device
            .call_tool(
                "batch_call",
                &serde_json::json!({"calls":[
                    {"tool":"write_file","arguments":{"path":"ro.txt","content":"R"}},
                    {"tool":"read_file","arguments":{"path":"a.txt"}}
                ]}),
            )
            .await
            .unwrap();
        assert_eq!(r["ok"], 1, "{r}");
        assert_eq!(r["failed"], 1, "{r}");
        assert!(!dir.join("ro.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn upload_tools_respect_roots_and_read_only() {
        let (device, dir) = temp_device(
            "upload-tools",
            serde_json::json!({"permission_mode":"full"}),
        );
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let begin = serde_json::json!({
            "path": "pushed.bin",
            "total_bytes": data.len(),
            "chunk_bytes": crate::uploads::MIN_CHUNK_BYTES,
            "sha256": crate::uploads::sha256_hex(&data),
            "upload_id": "tool-upload-1",
        });
        let st = device.call_tool("upload_begin", &begin).await.unwrap();
        assert_eq!(st["state"], "receiving");
        device
            .call_tool(
                "upload_chunk",
                &serde_json::json!({
                    "upload_id": "tool-upload-1",
                    "index": 0,
                    "offset": 0,
                    "data_base64": crate::uploads::encode_base64(&data),
                }),
            )
            .await
            .unwrap();
        let done = device
            .call_tool(
                "upload_complete",
                &serde_json::json!({"upload_id": "tool-upload-1"}),
            )
            .await
            .unwrap();
        assert_eq!(done["state"], "completed");
        assert_eq!(std::fs::read(dir.join("pushed.bin")).unwrap(), data);

        // Path traversal / outside allowed roots is refused.
        let escape = serde_json::json!({
            "path": "../escape.bin",
            "total_bytes": 1,
            "sha256": crate::uploads::sha256_hex(b"x"),
            "upload_id": "tool-upload-2",
        });
        assert!(device.call_tool("upload_begin", &escape).await.is_err());
        assert!(!dir.parent().unwrap().join("escape.bin").exists());

        // Read-only mode blocks upload mutations but allows status.
        device
            .save_permissions(
                PermissionMode::ReadOnly,
                vec![dir.to_string_lossy().into_owned()],
            )
            .unwrap();
        let begin2 = serde_json::json!({
            "path": "second.bin",
            "total_bytes": 1,
            "sha256": crate::uploads::sha256_hex(b"x"),
            "upload_id": "tool-upload-3",
        });
        let err = device.call_tool("upload_begin", &begin2).await.unwrap_err();
        assert!(err.contains("Read-only"), "{err}");
        assert!(device
            .call_tool(
                "upload_status",
                &serde_json::json!({"upload_id": "tool-upload-1"}),
            )
            .await
            .is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
