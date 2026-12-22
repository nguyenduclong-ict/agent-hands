use crate::classifier::{classify_command, classify_path_write, Verdict};
use crate::cloudflared::CloudflaredManager;
use crate::config::{Config, PermissionMode, SandboxMode, TunnelMode};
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

/// What the client presented in its Authorization header, split so
/// history can tell a discovery probe (no header) from a wrong
/// token. The token value itself is never recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresentedToken<'a> {
    /// No Authorization header at all.
    Missing,
    /// Header present but not `Bearer <token>`.
    Malformed,
    /// A Bearer token was presented.
    Token(&'a str),
}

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
    pub mcp: Arc<crate::mcp_client::McpManager>,
    pub oauth: Arc<crate::oauth::OAuthStore>,
    pub sessions: Arc<crate::session::SessionStore>,
    pub executions: Arc<crate::execute::ExecutionManager>,
    pub tunnel: Arc<TunnelSupervisor>,
    pub cloudflared: Arc<CloudflaredManager>,
    approvals: Mutex<HashMap<String, ApprovalSlot>>,
    auth_failures: Mutex<Vec<Instant>>,
    auth_locked_until: Mutex<Option<Instant>>,
    server_status: Mutex<String>,
    server_shutdown: Mutex<Option<oneshot::Sender<()>>>,
    diag_cache: Mutex<Option<(Instant, crate::diagnostics::Diagnostics)>>,
}

/// Deprecated pre-0.5 tool names, callable for one release but
/// absent from tools/list. Returns (canonical, is_alias).
pub fn canonical_tool_name(name: &str) -> (&str, bool) {
    match name {
        "run_background" => ("run_task", true),
        "file_link" => ("get_file_link", true),
        "list_jobs" | "get_job_output" | "kill_job" => ("manage_task", true),
        other => (other, false),
    }
}

fn should_track_activity(name: &str) -> bool {
    let (canonical, _) = canonical_tool_name(name);
    !matches!(
        canonical,
        "activity_phase"
            | "render_activity_phase"
            | "create_todos"
            | "update_todos"
            | "read_todos"
            | "delete_todos"
            | "render_todos"
            | "session_memory"
    )
}

fn activity_label(name: &str, args: &serde_json::Value) -> (String, String) {
    let (canonical, _) = canonical_tool_name(name);
    let short = |value: Option<&str>, max: usize| {
        value
            .unwrap_or("")
            .trim()
            .chars()
            .take(max)
            .collect::<String>()
    };
    match canonical {
        "read_file" => {
            let path = short(args.get("path").and_then(|v| v.as_str()), 120);
            ("Đang đọc file".into(), path)
        }
        "grep" => {
            let query = short(args.get("query").and_then(|v| v.as_str()), 120);
            ("Đang tìm kiếm".into(), format!("“{query}”"))
        }
        "glob" => {
            let pattern = short(args.get("pattern").and_then(|v| v.as_str()), 120);
            ("Đang tìm file".into(), pattern)
        }
        "list_dir" => {
            let path = short(args.get("path").and_then(|v| v.as_str()), 120);
            ("Đang liệt kê thư mục".into(), path)
        }
        "run_command" => {
            let command = short(args.get("command").and_then(|v| v.as_str()), 160);
            ("Đang chạy lệnh".into(), command)
        }
        "run_task" => {
            let command = short(args.get("command").and_then(|v| v.as_str()), 160);
            ("Đang chạy tác vụ nền".into(), command)
        }
        "manage_task" | "poll_execution" => {
            let action = short(args.get("action").and_then(|v| v.as_str()), 80);
            ("Đang theo dõi tác vụ".into(), action)
        }
        "edit_file" | "undo_edit" | "write_file" => {
            let path = short(args.get("path").and_then(|v| v.as_str()), 120);
            let label = if canonical == "undo_edit" {
                "Đang hoàn tác file"
            } else if canonical == "write_file" {
                "Đang ghi file"
            } else {
                "Đang sửa file"
            };
            (label.into(), path)
        }
        "upload_begin" | "upload_chunk" | "upload_complete" | "upload_abort" => {
            ("Đang xử lý upload".into(), canonical.into())
        }
        "get_project_context" | "workspace_context" | "list_skills" | "code_outline" => {
            ("Đang kiểm tra workspace".into(), canonical.into())
        }
        "execute" => ("Đang thực thi script".into(), String::new()),
        name if name.starts_with("mcp__") => ("Đang gọi MCP tool".into(), name.into()),
        other => ("Đang thực hiện".into(), other.into()),
    }
}

fn activity_result_detail(name: &str, value: &serde_json::Value, failed: bool) -> String {
    if failed {
        return value
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Tool call failed")
            .chars()
            .take(500)
            .collect();
    }

    let (canonical, _) = canonical_tool_name(name);
    match canonical {
        "read_file" => "Đã đọc file".into(),
        "grep" => {
            let count = value
                .get("matches")
                .and_then(|v| v.as_array())
                .map(|items| items.len())
                .unwrap_or(0);
            format!("Đã tìm thấy {count} kết quả")
        }
        "glob" => {
            let count = value
                .get("matches")
                .and_then(|v| v.as_array())
                .map(|items| items.len())
                .unwrap_or(0);
            format!("Đã tìm thấy {count} file")
        }
        "edit_file" | "undo_edit" | "write_file" => "Đã cập nhật file".into(),
        "run_command" | "run_task" => "Đã hoàn tất lệnh".into(),
        "manage_task" | "poll_execution" => "Đã cập nhật trạng thái tác vụ".into(),
        "list_dir" => "Đã liệt kê thư mục".into(),
        "get_project_context" | "workspace_context" | "list_skills" | "code_outline" => {
            "Đã kiểm tra workspace".into()
        }
        name if name.starts_with("mcp__") => "MCP tool đã hoàn tất".into(),
        _ => "Đã hoàn tất".into(),
    }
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
            mcp: Arc::new(crate::mcp_client::McpManager::new()),
            oauth: Arc::new(crate::oauth::OAuthStore::load(&data_dir)),
            sessions: Arc::new(crate::session::SessionStore::new()),
            executions: Arc::new(crate::execute::ExecutionManager::new()),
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
        tunnel_protocol: crate::config::TunnelProtocol,
        bind_address: String,
    ) -> Result<(), String> {
        let old = self.config();
        {
            let mut cfg = self.config.write().unwrap();
            cfg.device_name = device_name;
            cfg.port = port;
            cfg.hostname = hostname.trim().to_string();
            cfg.tunnel_mode = tunnel_mode;
            cfg.tunnel_protocol = tunnel_protocol;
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

    pub fn set_approval_timeout(&self, timeout_secs: u64) -> Result<(), String> {
        if !(crate::config::MIN_APPROVAL_TIMEOUT_SECS..=crate::config::MAX_APPROVAL_TIMEOUT_SECS)
            .contains(&timeout_secs)
        {
            return Err(format!(
                "Approval timeout must be between {} and {} seconds",
                crate::config::MIN_APPROVAL_TIMEOUT_SECS,
                crate::config::MAX_APPROVAL_TIMEOUT_SECS
            ));
        }
        let mut cfg = self.config.write().unwrap();
        cfg.approval_timeout_secs = timeout_secs;
        self.persist_config(&cfg)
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
        cfg.ensure_agents_root();
        cfg.validate()?;
        for root in &cfg.allowed_roots {
            let _ = std::fs::create_dir_all(root);
        }
        cfg.save(&self.data_dir.join("config.json"))
            .map_err(|e| e.to_string())
    }

    // ---- Projects ---------------------------------------------------------
    pub fn list_projects(&self) -> serde_json::Value {
        crate::projects::list_projects(&self.config())
    }

    fn persist_config(&self, cfg: &Config) -> Result<(), String> {
        cfg.validate()?;
        cfg.save(&self.data_dir.join("config.json"))
            .map_err(|e| e.to_string())
    }

    /// Register a project folder. The folder becomes an allowed root
    /// if it is not already inside one, so project management replaces
    /// hand-editing the allowed-roots list.
    pub fn add_project(&self, path: &str, name: Option<&str>) -> Result<serde_json::Value, String> {
        let raw = std::path::Path::new(path.trim());
        if !raw.is_absolute() {
            return Err(format!("Project path must be absolute: {path}"));
        }
        let canon = raw
            .canonicalize()
            .map_err(|_| format!("Project folder does not exist: {path}"))?;
        if !canon.is_dir() {
            return Err(format!("Project path is not a folder: {path}"));
        }
        if crate::guard::is_blocked_path(&canon) {
            return Err(format!(
                "Refusing system/credential folder as project: {path}"
            ));
        }
        let mut cfg = self.config.write().unwrap();
        if cfg
            .projects
            .iter()
            .any(|p| std::path::Path::new(&p.path).canonicalize().ok().as_ref() == Some(&canon))
        {
            return Err(format!("Project already registered: {}", canon.display()));
        }
        let name = name
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| {
                canon
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "project".into())
            });
        let project = crate::config::Project {
            id: crate::projects::unique_id(&crate::projects::slugify(&name), &cfg.projects),
            name,
            path: crate::projects::display_path(&canon.to_string_lossy()),
            trusted: false,
            trusted_config_hash: None,
            added_at: crate::util::fmt_ts(crate::util::now_unix()),
            last_opened_at: None,
            permission_override: None,
            sandbox_override: None,
        };
        let inside_root = cfg.allowed_roots.iter().any(|root| {
            std::path::Path::new(root)
                .canonicalize()
                .map(|r| canon.starts_with(&r))
                .unwrap_or(false)
        });
        if !inside_root {
            cfg.allowed_roots.push(project.path.clone());
        }
        cfg.projects.push(project.clone());
        self.persist_config(&cfg)?;
        Ok(crate::projects::project_value(
            &project,
            true,
            cfg.permission_mode,
            cfg.sandbox_mode,
        ))
    }

    pub fn remove_project(&self, id: &str) -> Result<(), String> {
        let mut cfg = self.config.write().unwrap();
        let Some(pos) = cfg.projects.iter().position(|p| p.id == id) else {
            return Err(format!("Unknown project: {id}"));
        };
        let removed = cfg.projects.remove(pos);
        if cfg.default_project_id.as_deref() == Some(id) {
            cfg.default_project_id = None;
        }
        // Drop the allowed root that only existed for this project,
        // keeping the default workspace and roots other projects use.
        let removed_canon = std::path::Path::new(&removed.path).canonicalize().ok();
        let still_used = cfg.projects.iter().any(|p| {
            std::path::Path::new(&p.path)
                .canonicalize()
                .map(|c| {
                    removed_canon
                        .as_ref()
                        .map(|r| c.starts_with(r))
                        .unwrap_or(false)
                })
                .unwrap_or(false)
        });
        if !still_used {
            let default_ws = crate::config::default_workspace();
            cfg.allowed_roots.retain(|root| {
                let root_canon = std::path::Path::new(root).canonicalize().ok();
                root_canon != removed_canon || root_canon.as_ref() == Some(&default_ws)
            });
            if cfg.allowed_roots.is_empty() {
                cfg.allowed_roots
                    .push(default_ws.to_string_lossy().into_owned());
            }
        }
        cfg.ensure_agents_root();
        self.persist_config(&cfg)
    }

    pub fn set_project_permission(
        &self,
        id: &str,
        permission_override: Option<PermissionMode>,
    ) -> Result<(), String> {
        let mut cfg = self.config.write().unwrap();
        let Some(project) = cfg.projects.iter_mut().find(|p| p.id == id) else {
            return Err(format!("Unknown project: {id}"));
        };
        project.permission_override = permission_override;
        self.persist_config(&cfg)
    }

    pub fn set_sandbox_mode(&self, mode: SandboxMode) -> Result<(), String> {
        let mut cfg = self.config.write().unwrap();
        cfg.sandbox_mode = mode;
        self.persist_config(&cfg)
    }

    pub fn set_project_sandbox(
        &self,
        id: &str,
        sandbox_override: Option<SandboxMode>,
    ) -> Result<(), String> {
        let mut cfg = self.config.write().unwrap();
        let Some(project) = cfg.projects.iter_mut().find(|p| p.id == id) else {
            return Err(format!("Unknown project: {id}"));
        };
        project.sandbox_override = sandbox_override;
        self.persist_config(&cfg)
    }

    pub fn set_project_trust(&self, id: &str, trusted: bool) -> Result<(), String> {
        let mut cfg = self.config.write().unwrap();
        let Some(project) = cfg.projects.iter_mut().find(|p| p.id == id) else {
            return Err(format!("Unknown project: {id}"));
        };
        project.trusted = trusted;
        project.trusted_config_hash = if trusted {
            crate::mcp_client::config_file_hash(
                &std::path::Path::new(&project.path)
                    .join(".agents")
                    .join("mcp.json"),
            )
        } else {
            None
        };
        self.persist_config(&cfg)
    }

    /// Set (or clear with None) the project cwd-less clients land
    /// in — Gemini web sends no params.cwd.
    pub fn set_default_project(&self, id: Option<&str>) -> Result<(), String> {
        let mut cfg = self.config.write().unwrap();
        if let Some(id) = id {
            if !cfg.projects.iter().any(|p| p.id == id) {
                return Err(format!("Unknown project: {id}"));
            }
        }
        cfg.default_project_id = id.map(|s| s.to_string());
        self.persist_config(&cfg)
    }

    pub fn cancel_pairing(&self, id: &str) {
        self.oauth.cancel_pairing(id);
    }
    pub fn revoke_oauth_client(&self, client_id: &str) -> Result<(), String> {
        self.oauth.revoke_client(client_id)
    }

    /// Static OAuth client fallback (owner-created in the UI when
    /// DCR fails). Returns client_id + secret exactly once.
    pub fn create_manual_oauth_client(
        &self,
        redirect_uri: &str,
    ) -> Result<serde_json::Value, String> {
        self.oauth
            .create_manual_client_with_origins(
                redirect_uri,
                &self.config().oauth_extra_redirect_origins,
            )
            .map_err(|e| e.description)
    }

    /// Owner-approved OAuth redirect origins (beyond the built-in
    /// Gemini / ChatGPT / Grok allowlist). Adding one only widens where an
    /// authorization code may be delivered; every new client still needs
    /// the 6-digit pairing approval.
    pub fn allow_oauth_redirect_origin(&self, origin: &str) -> Result<(), String> {
        crate::config::validate_redirect_origin(origin)?;
        let normalized = origin.trim().trim_end_matches('/').to_string();
        let mut cfg = self.config.write().unwrap();
        if !cfg
            .oauth_extra_redirect_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(&normalized))
        {
            cfg.oauth_extra_redirect_origins.push(normalized);
        }
        self.persist_config(&cfg)
    }

    pub fn remove_oauth_redirect_origin(&self, origin: &str) -> Result<(), String> {
        let target = origin.trim().trim_end_matches('/');
        let mut cfg = self.config.write().unwrap();
        cfg.oauth_extra_redirect_origins
            .retain(|o| !o.eq_ignore_ascii_case(target));
        self.persist_config(&cfg)
    }

    pub fn clear_oauth_rejected_redirects(&self) {
        self.oauth.clear_rejected_redirects();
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
            self.tunnel.start(
                token,
                binary,
                self.config().tunnel_protocol,
                self.cloudflared.bin_dir().to_path_buf(),
            );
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
    /// Authenticate a Bearer token: MCP API key first, then an OAuth
    /// access token bound to `host`. Returns the principal
    /// ("api-key" | "oauth:<client_id>") recorded in history.
    ///
    /// Validation runs BEFORE the brute-force lock check: a correct
    /// API key / OAuth token always passes (and clears the bucket),
    /// even while locked — otherwise discovery probes from
    /// Gemini/ChatGPT plus a couple of wrong tokens would
    /// lock out the legitimate client too. Only a presented token
    /// that matches neither credential counts as a failure;
    /// missing/malformed Authorization (discovery probes) never
    /// counts. 10 wrong tokens in 60 s still lock wrong tokens
    /// out for 60 s (429).
    ///
    /// Every failure is recorded in history as
    /// `auth_failure: <reason>` (missing_token | malformed_bearer |
    /// unknown_token | expired_token | host_mismatch) so a history
    /// screenshot is diagnosable. The reason never leaves the
    /// machine: the client always gets a generic 401/429.
    pub fn authenticate(
        &self,
        presented: PresentedToken<'_>,
        host: Option<&str>,
    ) -> Result<String, u16> {
        let token = match presented {
            PresentedToken::Token(t) => Some(t),
            _ => None,
        };
        if let Some(token) = token {
            let expected = self.secrets.lock().unwrap().api_key.clone();
            if crate::util::constant_time_eq(token.as_bytes(), expected.as_bytes()) {
                self.clear_auth_lockout();
                return Ok("api-key".to_string());
            }
            if let Some(host) = host {
                match self.oauth.validate_access(token, host) {
                    Ok(client_id) => {
                        self.clear_auth_lockout();
                        return Ok(format!("oauth:{client_id}"));
                    }
                    Err(failure) => {
                        return Err(self.record_auth_failure(failure.as_str(), true));
                    }
                }
            }
            // Token presented but no host to bind OAuth against
            // (check_auth path): it matched neither credential.
            return Err(self.record_auth_failure("unknown_token", true));
        }
        let reason = match presented {
            PresentedToken::Missing => "missing_token",
            _ => "malformed_bearer",
        };
        Err(self.record_auth_failure(reason, false))
    }

    fn clear_auth_lockout(&self) {
        self.auth_failures.lock().unwrap().clear();
        *self.auth_locked_until.lock().unwrap() = None;
    }

    /// Record one auth failure in history and return the HTTP code.
    /// `counts` failures (a wrong token was presented) feed the
    /// 10-in-60 s bucket; while locked they return 429 instead of
    /// 401. Non-counting failures (missing/malformed) always 401.
    fn record_auth_failure(&self, reason: &str, counts: bool) -> u16 {
        let mut code = 401;
        let mut locked = false;
        if counts {
            let now = Instant::now();
            if let Some(until) = *self.auth_locked_until.lock().unwrap() {
                if now < until {
                    code = 429;
                    locked = true;
                } else {
                    *self.auth_locked_until.lock().unwrap() = None;
                }
            }
            if !locked {
                let mut failures = self.auth_failures.lock().unwrap();
                failures.retain(|t| now.duration_since(*t).as_secs() < 60);
                failures.push(now);
                if failures.len() >= 10 {
                    *self.auth_locked_until.lock().unwrap() =
                        Some(now + std::time::Duration::from_secs(60));
                    failures.clear();
                }
            }
        }
        let detail = if locked {
            format!("auth_failure: {reason} (locked, 429)")
        } else {
            format!("auth_failure: {reason}")
        };
        self.record_history_output_principal(
            "auth",
            serde_json::json!({}),
            0,
            "auth_failure",
            &detail,
            "",
            "unknown",
        );
        code
    }

    /// Back-compat wrapper (API key only).
    pub fn check_auth(&self, presented: Option<&str>) -> Result<(), u16> {
        let presented = match presented {
            Some(t) => PresentedToken::Token(t),
            None => PresentedToken::Missing,
        };
        self.authenticate(presented, None).map(|_| ())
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
    /// e.g. a get_file_link result URL or a command echoing its env —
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
        self.record_history_output_principal(
            tool,
            args,
            duration_ms,
            status,
            detail,
            output,
            "api-key",
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_history_output_principal(
        &self,
        tool: &str,
        args: serde_json::Value,
        duration_ms: u64,
        status: &str,
        detail: &str,
        output: &str,
        principal: &str,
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
            principal: principal.to_string(),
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
            Ok(Ok(false)) => Err(format!("Denied by user in agent-hands UI ({reason})")),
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
        permission_mode: PermissionMode,
    ) -> Result<(), String> {
        match permission_mode {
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

    /// MCP servers visible at `ctx_cwd`: global always, project only
    /// when the cwd is inside a registered, trusted project whose
    /// mcp.json still matches the hash recorded at trust time.
    fn collect_mcp_servers(
        &self,
        ctx_cwd: Option<&std::path::Path>,
    ) -> (Vec<crate::mcp_client::ServerConfig>, Vec<String>) {
        let cfg = self.config();
        let mut errors = Vec::new();
        let (global, err) =
            crate::mcp_client::parse_config_file(&crate::mcp_client::global_mcp_path(), "global");
        if let Some(err) = err {
            errors.push(err);
        }
        let mut project_servers = Vec::new();
        if let Some(cwd) = ctx_cwd {
            if let Some(project) = crate::projects::project_for_cwd(&cfg, cwd) {
                let config_path = std::path::Path::new(&project.path)
                    .join(".agents")
                    .join("mcp.json");
                if config_path.is_file() {
                    let hash = crate::mcp_client::config_file_hash(&config_path);
                    if !project.trusted {
                        errors.push(format!(
                            "Project '{}' is not trusted; its MCP servers are not running. Trust it in tab Cài đặt.",
                            project.name
                        ));
                    } else if hash != project.trusted_config_hash {
                        errors.push(format!(
                            "Project '{}' mcp.json changed since it was trusted; trust it again in tab Cài đặt before its MCP servers run.",
                            project.name
                        ));
                    } else {
                        let (servers, err) =
                            crate::mcp_client::parse_config_file(&config_path, "project");
                        if let Some(err) = err {
                            errors.push(err);
                        }
                        project_servers = servers;
                    }
                }
            }
        }
        (
            crate::mcp_client::merge_servers(global, project_servers),
            errors,
        )
    }

    /// tools/list result for a cwd: built-ins plus namespaced
    /// `mcp__<server>__<tool>` tools from global/project MCP configs.
    /// A broken or slow server is reported in `mcp_errors` and never
    /// breaks the rest of the list.
    pub async fn tools_list(
        self: &Arc<Self>,
        cwd: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let cfg = self.config();
        let ctx = crate::projects::resolve_cwd_or_default(&cfg, cwd)?;
        let base = ctx
            .clone()
            .unwrap_or_else(|| PathBuf::from(&cfg.allowed_roots[0]));
        let (servers, mut errors) = self.collect_mcp_servers(ctx.as_deref());
        let active: std::collections::HashSet<String> = servers
            .iter()
            .map(|s| crate::mcp_client::McpManager::active_key(s, &base))
            .collect();
        self.mcp.prune(&active).await;

        let mut tools = crate::server::tool_definitions()
            .as_array()
            .cloned()
            .unwrap_or_default();
        let mut handles = Vec::new();
        for server in servers {
            let device = self.clone();
            let base = base.clone();
            handles.push(tokio::spawn(async move {
                let listed = tokio::time::timeout(
                    std::time::Duration::from_secs(6),
                    device.mcp.list_tools(&server, &base),
                )
                .await;
                (server, listed)
            }));
        }
        for handle in handles {
            let Ok((server, listed)) = handle.await else {
                continue;
            };
            match listed {
                Ok(Ok(server_tools)) => {
                    for tool in server_tools {
                        let Some(tool_name) = tool.get("name").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        let mut mapped = tool.clone();
                        if let Some(obj) = mapped.as_object_mut() {
                            obj.insert(
                                "name".into(),
                                serde_json::Value::String(format!(
                                    "mcp__{}__{}",
                                    server.name, tool_name
                                )),
                            );
                            obj.insert(
                                "_meta".into(),
                                serde_json::json!({
                                    "source": "mcp",
                                    "server": server.name,
                                    "scope": server.scope,
                                    "tool": tool_name,
                                }),
                            );
                        }
                        tools.push(mapped);
                    }
                }
                Ok(Err(e)) => errors.push(format!("MCP server '{}': {e}", server.name)),
                Err(_) => errors.push(format!(
                    "MCP server '{}': tools/list timed out",
                    server.name
                )),
            }
        }
        let mut result = serde_json::json!({"tools": tools});
        if let Some(cwd) = &ctx {
            result["cwd"] = serde_json::Value::String(cwd.to_string_lossy().into_owned());
        }
        if !errors.is_empty() {
            result["mcp_errors"] = serde_json::json!(errors);
        }
        Ok(result)
    }

    /// Proxy `mcp__<server>__<tool>` to the downstream MCP server.
    async fn call_mcp_tool(
        self: &Arc<Self>,
        name: &str,
        args: &serde_json::Value,
        ctx_cwd: Option<PathBuf>,
        permission_mode: PermissionMode,
    ) -> Result<serde_json::Value, String> {
        let rest = name.strip_prefix("mcp__").unwrap_or(name);
        let (server_name, tool_name) = rest
            .split_once("__")
            .ok_or_else(|| format!("Unknown tool: {name}"))?;
        let cfg = self.config();
        let base = ctx_cwd
            .clone()
            .unwrap_or_else(|| PathBuf::from(&cfg.allowed_roots[0]));
        let (servers, errors) = self.collect_mcp_servers(ctx_cwd.as_deref());
        let server = servers
            .iter()
            .find(|s| s.name == server_name)
            .ok_or_else(|| {
                let hint = if errors.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", errors.join("; "))
                };
                format!("MCP server '{server_name}' is not available at this cwd{hint}")
            })?
            .clone();
        // Downstream annotations are untrusted: proxied tools are
        // treated as write/command for permission purposes. Normal
        // mode approves the first call per server per session.
        match permission_mode {
            PermissionMode::ReadOnly => {
                return Err("Permission mode is Read-only: MCP proxy tools are blocked".into())
            }
            // MCP approval is scoped to the server/session. Never
            // inherit a batch-wide approval intended for another tool.
            PermissionMode::Normal if !self.mcp.is_approved(&server, &base) => {
                self.request_approval(
                    name,
                    &format!(
                        "MCP server '{}' ({}) tool '{}' in {}",
                        server.name,
                        server.scope,
                        tool_name,
                        base.display()
                    ),
                    "first call to this MCP server in this session",
                )
                .await?;
                self.mcp.mark_approved(&server, &base);
            }
            _ => {}
        }
        self.mcp.call_tool(&server, &base, tool_name, args).await
    }

    // ---- tools ------------------------------------------------------------
    pub async fn call_tool(
        self: &Arc<Self>,
        name: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.call_tool_with_cwd(name, args, None).await
    }

    /// `cwd` = project id/name/path from tools/call params.cwd; file
    /// tools resolve relative paths against it and commands run in it
    /// unless arguments.cwd overrides.
    pub async fn call_tool_with_cwd(
        self: &Arc<Self>,
        name: &str,
        args: &serde_json::Value,
        cwd: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        self.call_tool_with_cwd_principal(name, args, cwd, "api-key")
            .await
    }

    pub async fn call_tool_with_cwd_principal(
        self: &Arc<Self>,
        name: &str,
        args: &serde_json::Value,
        cwd: Option<&str>,
        principal: &str,
    ) -> Result<serde_json::Value, String> {
        // arguments.cwd beats params.cwd beats default project.
        let arg_cwd = args.get("cwd").and_then(|v| v.as_str());
        let ctx = match arg_cwd.filter(|c| !c.trim().is_empty()) {
            Some(cwd) => crate::projects::resolve_cwd(&self.config(), Some(cwd))?,
            None => crate::projects::resolve_cwd_or_default(&self.config(), cwd)?,
        };
        self.call_tool_inner(name, args, false, ctx, principal)
            .await
    }

    /// Boxed so batch_call can spawn items (recursive async fn).
    fn call_tool_inner<'a>(
        self: &'a Arc<Self>,
        name: &'a str,
        args: &'a serde_json::Value,
        preapproved: bool,
        ctx_cwd: Option<PathBuf>,
        principal: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<serde_json::Value, String>> + Send + 'a>,
    > {
        Box::pin(async move {
            let track = should_track_activity(name);
            let activity_id = if track {
                let (label, detail) = activity_label(name, args);
                Some(self.sessions.activity_tool_start(
                    principal,
                    canonical_tool_name(name).0,
                    &label,
                    &detail,
                ))
            } else {
                None
            };

            let result = self
                .call_tool_inner_impl(name, args, preapproved, ctx_cwd, principal)
                .await;

            if let Some(activity_id) = activity_id {
                let detail = match &result {
                    Ok(value) => activity_result_detail(name, value, false),
                    Err(error) => {
                        activity_result_detail(name, &serde_json::json!({"error": error}), true)
                    }
                };
                self.sessions.activity_tool_finish(
                    principal,
                    &activity_id,
                    result.is_ok(),
                    &detail,
                );
            }

            result
        })
    }

    async fn call_tool_inner_impl(
        self: &Arc<Self>,
        name: &str,
        args: &serde_json::Value,
        preapproved: bool,
        ctx_cwd: Option<PathBuf>,
        principal: &str,
    ) -> Result<serde_json::Value, String> {
        // Deprecated aliases dispatch to the canonical tool; the
        // three job aliases become manage_task actions.
        let (canonical, _is_alias) = canonical_tool_name(name);
        let alias_args;
        let (name, args) = if canonical == "manage_task" && name != "manage_task" {
            let mut merged = args.clone();
            let action = match name {
                "list_jobs" => "list",
                "get_job_output" => "output",
                _ => "kill",
            };
            if let Some(obj) = merged.as_object_mut() {
                obj.insert("action".into(), serde_json::json!(action));
            }
            alias_args = merged;
            (canonical, &alias_args)
        } else {
            (canonical, args)
        };
        if self.paused.load(Ordering::SeqCst) {
            return Err("agent-hands is PAUSED (kill switch). Resume it in the UI/tray.".into());
        }
        let cfg = self.config();
        // arguments.cwd outranks the request-level cwd, including calls
        // made by execute and each individual batch item. Use the resolved
        // context consistently for both policy and path/tool dispatch.
        let ctx_cwd = match args
            .get("cwd")
            .and_then(|value| value.as_str())
            .filter(|cwd| !cwd.trim().is_empty())
        {
            Some(cwd) => crate::projects::resolve_cwd(&cfg, Some(cwd))?,
            None => ctx_cwd.or_else(|| {
                self.sessions
                    .active_project(principal)
                    .and_then(|project_id| {
                        crate::projects::resolve_cwd(&cfg, Some(&project_id))
                            .ok()
                            .flatten()
                    })
            }),
        };
        let permission_mode = crate::projects::effective_permission_mode(&cfg, ctx_cwd.as_deref());
        let roots = &cfg.allowed_roots;
        let get_str = |key: &str| -> Result<String, String> {
            args.get(key)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("Missing string argument: {key}"))
        };

        if name.starts_with("mcp__") {
            return self
                .call_mcp_tool(name, args, ctx_cwd, permission_mode)
                .await;
        }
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
                    "running_tasks": self.jobs.running_count(),
                    "default_project_id": cfg.default_project_id,
                    "allowed_roots": cfg.allowed_roots,
                }))
            }
            "list_projects" => Ok(self.list_projects()),
            "get_project_context" => {
                let arg_cwd = args.get("cwd").and_then(|v| v.as_str());
                let ctx = match arg_cwd {
                    Some(cwd) => crate::projects::resolve_cwd(&cfg, Some(cwd))?,
                    None => ctx_cwd.clone(),
                };
                let cwd = ctx
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(&cfg.allowed_roots[0]));
                let project = crate::projects::project_for_cwd(&cfg, &cwd);
                let (servers, errors) = self.collect_mcp_servers(ctx.as_deref());
                let server_values: Vec<serde_json::Value> = servers
                    .iter()
                    .map(|srv| {
                        serde_json::json!({
                            "name": srv.name,
                            "scope": srv.scope,
                            "transport": if srv.url.is_some() { "http" } else { "stdio" },
                        })
                    })
                    .collect();
                let context_permission_mode =
                    crate::projects::effective_permission_mode(&cfg, ctx.as_deref());
                let mut value = crate::context::project_context(
                    &cwd,
                    project.map(|p| std::path::Path::new(&p.path)),
                    project.map(|p| {
                        crate::projects::project_value(
                            p,
                            true,
                            cfg.permission_mode,
                            cfg.sandbox_mode,
                        )
                    }),
                    server_values,
                    errors,
                    context_permission_mode.as_str(),
                    &cfg.device_name,
                );
                value["global_permission_ceiling"] =
                    serde_json::json!(cfg.permission_mode.as_str());
                Ok(value)
            }
            "read_file" => {
                // Backward compatible: no offset/limit = whole file
                // (256 KB cap) as before. offset is 1-based lines.
                let path =
                    crate::guard::resolve_with_base(roots, ctx_cwd.as_deref(), &get_str("path")?)?;
                let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
                // Images return an MCP image content block (handled in
                // server.rs) so the agent can actually see the picture
                // for review instead of lossy text.
                let image_mime = match path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_ascii_lowercase())
                    .as_deref()
                {
                    Some("png") => Some("image/png"),
                    Some("jpg") | Some("jpeg") => Some("image/jpeg"),
                    Some("webp") => Some("image/webp"),
                    Some("gif") => Some("image/gif"),
                    _ => None,
                };
                if let Some(mime) = image_mime {
                    if bytes.len() > 8 * 1024 * 1024 {
                        return Err(format!(
                            "Image too large to return inline ({} bytes, cap 8 MiB); use get_file_link",
                            bytes.len()
                        ));
                    }
                    return Ok(serde_json::json!({
                        "path": crate::projects::display_path(&path.to_string_lossy()),
                        "bytes": bytes.len(),
                        "sha256": crate::editfile::sha256_hex(&bytes),
                        "_image": {
                            "data": crate::uploads::encode_base64(&bytes),
                            "mimeType": mime,
                        },
                    }));
                }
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
                let path = crate::guard::resolve_with_base(roots, ctx_cwd.as_deref(), &input)?;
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
                    permission_mode,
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
                let path = crate::guard::resolve_with_base(roots, ctx_cwd.as_deref(), &meta.path)?;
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
                    permission_mode,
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
                let path = crate::guard::resolve_with_base(
                    roots,
                    ctx_cwd.as_deref(),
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
                let glob_roots: Vec<String> = match &ctx_cwd {
                    Some(ctx) => vec![ctx.to_string_lossy().into_owned()],
                    None => roots.clone(),
                };
                for root in &glob_roots {
                    let root_path =
                        crate::guard::resolve_with_base(roots, ctx_cwd.as_deref(), root)?;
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
                let base = crate::guard::resolve_with_base(roots, ctx_cwd.as_deref(), &sub)?;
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
                let path =
                    crate::guard::resolve_with_base(roots, ctx_cwd.as_deref(), &get_str("path")?)?;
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
                    permission_mode,
                )
                .await?;
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                std::fs::write(&path, &content).map_err(|e| e.to_string())?;
                Ok(serde_json::json!({"path": path.to_string_lossy(), "bytes": content.len()}))
            }
            "get_file_link" => {
                // Issue a chat-playable GET /file link. Only reachable
                // through authenticated MCP; the returned URL carries
                // the read-only file key, never the MCP api_key.
                // History records the tool + path argument only (the
                // server never records results), so the key stays out
                // of operations history.
                let input = get_str("path")?;
                let path = crate::guard::resolve_with_base(roots, ctx_cwd.as_deref(), &input)?;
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
                let path =
                    crate::guard::resolve_with_base(roots, ctx_cwd.as_deref(), &get_str("path")?)?;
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
                    permission_mode,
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
                self.gate_pre(
                    name,
                    "upload_chunk",
                    Verdict::Allow,
                    true,
                    preapproved,
                    permission_mode,
                )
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
                self.gate_pre(
                    name,
                    "upload_complete",
                    Verdict::Allow,
                    true,
                    preapproved,
                    permission_mode,
                )
                .await?;
                let upload_id = get_str("upload_id")?;
                // Re-check the destination is still inside the
                // current allowed roots before it materializes.
                let status = self.uploads.status(&upload_id)?;
                if let Some(dest) = status.get("path").and_then(|v| v.as_str()) {
                    crate::guard::resolve_with_base(roots, ctx_cwd.as_deref(), dest)?;
                }
                self.uploads.complete(&upload_id)
            }
            "upload_abort" => {
                self.gate_pre(
                    name,
                    "upload_abort",
                    Verdict::Allow,
                    true,
                    preapproved,
                    permission_mode,
                )
                .await?;
                self.uploads.abort(&get_str("upload_id")?)
            }
            "run_command" => {
                let command = get_str("command")?;
                let (cwd, cwd_approval) =
                    self.resolve_cwd_with_approval(roots, args, ctx_cwd.as_deref())?;
                let command_verdict = match cwd_approval {
                    Some(reason) => Verdict::NeedsApproval(format!("{reason}; command: {command}")),
                    None => classify_command(&command),
                };
                self.gate_pre(
                    name,
                    &command,
                    command_verdict,
                    true,
                    preapproved,
                    permission_mode,
                )
                .await?;
                let policy = crate::sandbox::EffectivePolicy::for_cwd(&self.config(), Some(&cwd))?;
                let timeout_secs = args
                    .get("timeout_secs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(60)
                    .clamp(1, 600);
                let is_daemon = args
                    .get("is_daemon")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let wait_ms = args.get("wait_ms_before_async").and_then(|v| v.as_u64());
                if wait_ms.is_none() && !is_daemon {
                    // Historical path, unchanged.
                    return self
                        .run_command(&command, &cwd, timeout_secs, &policy)
                        .await;
                }
                // Promote path: spawn as a task from the start with
                // timeout_secs as the hard deadline, poll for the
                // wait window, then hand back either the finished
                // output or a running task handle.
                let wait_ms = if is_daemon {
                    0
                } else {
                    wait_ms.unwrap_or(0).min(600_000)
                };
                let idem = args
                    .get("idempotency_key")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let rec = self
                    .jobs
                    .spawn_with_deadline(&command, &cwd, &idem, Some(timeout_secs), &policy)
                    .await?;
                let deadline =
                    std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
                loop {
                    let current = self.jobs.get(&rec.id).unwrap_or_else(|| rec.clone());
                    if current.status != "running" {
                        let out = self.jobs.output(&rec.id, 0)?;
                        return Ok(serde_json::json!({
                            "exit_code": current.exit_code,
                            "success": current.status == "done",
                            "stdout": out["output"].clone(),
                            "stderr": "",
                            "truncated": out["truncated"].clone(),
                            "promoted": false,
                            "task_id": rec.id,
                            "job_id": rec.id,
                            "status": current.status,
                            "detail": current.detail,
                        }));
                    }
                    if std::time::Instant::now() >= deadline {
                        let out = self.jobs.output(&rec.id, 0)?;
                        return Ok(serde_json::json!({
                            "task_id": rec.id,
                            "job_id": rec.id,
                            "status": "running",
                            "promoted": true,
                            "pid": current.pid,
                            "output_so_far": out["output"].clone(),
                            "truncated": out["truncated"].clone(),
                            "next_offset": out["next_offset"].clone(),
                        }));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
            "run_task" => {
                let command = get_str("command")?;
                let (cwd, cwd_approval) =
                    self.resolve_cwd_with_approval(roots, args, ctx_cwd.as_deref())?;
                let command_verdict = match cwd_approval {
                    Some(reason) => Verdict::NeedsApproval(format!("{reason}; command: {command}")),
                    None => classify_command(&command),
                };
                self.gate_pre(
                    name,
                    &command,
                    command_verdict,
                    true,
                    preapproved,
                    permission_mode,
                )
                .await?;
                let policy = crate::sandbox::EffectivePolicy::for_cwd(&self.config(), Some(&cwd))?;
                let idem = args
                    .get("idempotency_key")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let deadline = args
                    .get("timeout_secs")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.clamp(1, 86_400));
                let rec = self
                    .jobs
                    .spawn_with_deadline(&command, &cwd, &idem, deadline, &policy)
                    .await?;
                Ok(serde_json::json!({
                    "task_id": rec.id,
                    "job_id": rec.id,
                    "status": rec.status,
                    "pid": rec.pid,
                }))
            }
            "manage_task" => {
                let action = get_str("action")?;
                let task_id = args
                    .get("task_id")
                    .or_else(|| args.get("job_id"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if !matches!(action.as_str(), "list" | "wait" | "send_input" | "kill") {
                    return Err(format!(
                        "Unsupported manage_task action: {action}. Use action=list|wait|send_input|kill."
                    ));
                }
                match action.as_str() {
                    "list" => {
                        let page = args
                            .get("page")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(1)
                            .max(1) as usize;
                        let page_size = args
                            .get("page_size")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(10)
                            .clamp(1, 50) as usize;
                        let status = args.get("status").and_then(|v| v.as_str());
                        let offset = (page - 1).saturating_mul(page_size);
                        let (tasks, total) = self.jobs.list_page(page_size, offset, status);
                        let total_pages = if total == 0 {
                            0
                        } else {
                            (total + page_size - 1) / page_size
                        };
                        Ok(serde_json::json!({
                            "page": page,
                            "page_size": page_size,
                            "total": total,
                            "total_pages": total_pages,
                            "tasks": tasks,
                        }))
                    }
                    "wait" => {
                        let id = task_id.ok_or("Missing string argument: task_id")?;
                        let timeout_secs = args
                            .get("wait_timeout_secs")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(30)
                            .clamp(1, 3_600);
                        let poll_ms = args
                            .get("poll_interval_ms")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(1_000)
                            .clamp(100, 10_000);
                        let deadline = tokio::time::Instant::now()
                            + std::time::Duration::from_secs(timeout_secs);
                        loop {
                            let rec = self
                                .jobs
                                .get(&id)
                                .ok_or_else(|| format!("Unknown task_id: {id}"))?;
                            if matches!(
                                rec.status.as_str(),
                                "done" | "failed" | "killed" | "interrupted"
                            ) {
                                let snapshot = self.jobs.output(&id, 0)?;
                                return Ok(serde_json::json!({
                                    "task_id": rec.id,
                                    "job_id": rec.id,
                                    "status": rec.status,
                                    "exit_code": rec.exit_code,
                                    "finished_at": rec.finished_at,
                                    "detail": rec.detail,
                                    "output": snapshot["output"],
                                    "next_offset": snapshot["next_offset"],
                                    "total_bytes": snapshot["total_bytes"],
                                    "truncated": snapshot["truncated"],
                                }));
                            }
                            if tokio::time::Instant::now() >= deadline {
                                let snapshot = self.jobs.output(&id, 0)?;
                                return Ok(serde_json::json!({
                                    "task_id": rec.id,
                                    "job_id": rec.id,
                                    "status": rec.status,
                                    "wait_status": "timeout",
                                    "wait_timeout_secs": timeout_secs,
                                    "detail": rec.detail,
                                    "output": snapshot["output"],
                                    "next_offset": snapshot["next_offset"],
                                    "total_bytes": snapshot["total_bytes"],
                                    "truncated": snapshot["truncated"],
                                }));
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(poll_ms)).await;
                        }
                    }
                    "send_input" => {
                        let id = task_id.ok_or("Missing string argument: task_id")?;
                        let input = get_str("input")?;
                        // Input content is never written to history
                        // (server sanitizes to input_len); gate is
                        // Allow in Normal, blocked in Read-only.
                        self.gate_pre(
                            name,
                            &format!("manage_task send_input {id} ({} bytes)", input.len()),
                            Verdict::Allow,
                            true,
                            preapproved,
                            permission_mode,
                        )
                        .await?;
                        let close = args
                            .get("close_stdin")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        self.jobs.send_input(&id, &input, close).await
                    }
                    "kill" => {
                        let id = task_id.ok_or("Missing string argument: task_id")?;
                        self.gate_pre(
                            name,
                            &format!("manage_task kill {id}"),
                            Verdict::Allow,
                            true,
                            preapproved,
                            permission_mode,
                        )
                        .await?;
                        let rec = self.jobs.kill(&id)?;
                        Ok(serde_json::json!({
                            "task_id": rec.id,
                            "job_id": rec.id,
                            "status": rec.status,
                        }))
                    }
                    other => Err(format!(
                        "Unknown manage_task action: {other} (wait|send_input|kill)"
                    )),
                }
            }
            "workspace_context" | "list_skills" => {
                let arg_cwd = args.get("cwd").and_then(|v| v.as_str());
                let ctx = match arg_cwd.filter(|c| !c.trim().is_empty()) {
                    Some(cwd) => crate::projects::resolve_cwd(&cfg, Some(cwd))?,
                    None => ctx_cwd.clone(),
                };
                let cwd = ctx
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(&cfg.allowed_roots[0]));
                let project = crate::projects::project_for_cwd(&cfg, &cwd);
                let project_root = project.map(|p| std::path::Path::new(&p.path));
                if name == "workspace_context" {
                    let mut value = crate::context::workspace_context(&cwd, project_root);
                    value["default_project_id"] = serde_json::json!(cfg.default_project_id);
                    let context_permission_mode =
                        crate::projects::effective_permission_mode(&cfg, ctx.as_deref());
                    value["permission_mode"] = serde_json::json!(context_permission_mode.as_str());
                    value["global_permission_ceiling"] =
                        serde_json::json!(cfg.permission_mode.as_str());
                    Ok(value)
                } else {
                    Ok(crate::context::list_skills(&cwd, project_root))
                }
            }
            "code_outline" => {
                let input = get_str("path")?;
                let path = crate::guard::resolve_with_base(roots, ctx_cwd.as_deref(), &input)?;
                let max_depth = args
                    .get("max_depth")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(4)
                    .clamp(1, 10) as usize;
                let max_files = args
                    .get("max_files")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(80)
                    .clamp(1, 300) as usize;
                let include_private = args
                    .get("include_private")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(path.is_file());
                crate::outline::code_outline(&path, max_depth, max_files, include_private)
            }
            "session_memory" => self.sessions.memory_tool(principal, args),
            "create_todos" => self.sessions.create_todos(principal, args),
            "update_todos" => self.sessions.update_todos(principal, args),
            "read_todos" => self.sessions.read_todos(principal, args),
            "delete_todos" => self.sessions.delete_todos(principal, args),
            "render_todos" => self.sessions.render_todos(principal, args),
            "render_activity_phase" => Ok(self.sessions.activity_snapshot(principal)),
            "activity_phase" => self.sessions.activity_phase(principal, args),
            "execute" => {
                let code = get_str("code")?;
                let device = self.clone();
                let ctx = ctx_cwd.clone();
                let principal_owned = principal.to_string();
                let handle = tokio::runtime::Handle::current();
                let runner: crate::execute::ToolRunner =
                    std::sync::Arc::new(move |tool, tool_args| {
                        let device = device.clone();
                        let ctx = ctx.clone();
                        let principal = principal_owned.clone();
                        let tool = tool.to_string();
                        let tool_args = tool_args.clone();
                        handle.block_on(async move {
                            device
                                .call_tool_inner(&tool, &tool_args, false, ctx, &principal)
                                .await
                        })
                    });
                let execution_id =
                    self.executions
                        .start(code, principal, runner, self.sessions.clone())?;
                let wait_ms = args
                    .get("wait_ms_before_async")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(30_000)
                    .min(110_000);
                let deadline =
                    std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
                loop {
                    let snap = self.executions.poll(principal, &execution_id)?;
                    if snap["status"] != "running" || std::time::Instant::now() >= deadline {
                        return Ok(snap);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
            "poll_execution" => {
                let id = get_str("execution_id")?;
                self.executions.poll(principal, &id)
            }
            "cancel_execution" => {
                let id = get_str("execution_id")?;
                self.gate_pre(
                    name,
                    &format!("cancel_execution {id}"),
                    Verdict::Allow,
                    true,
                    preapproved,
                    permission_mode,
                )
                .await?;
                self.executions.cancel(principal, &id)
            }
            "batch_call" => self.batch_call(args, ctx_cwd.clone(), principal).await,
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
        ctx_cwd: Option<PathBuf>,
        principal: &str,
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
        let cfg_for_cwd = self.config();
        let mut items: Vec<(String, serde_json::Value, Option<PathBuf>)> = Vec::new();
        for c in calls {
            let item_args = c
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            // A tool's own arguments.cwd has the same precedence as it
            // does for a direct call; the batch item's cwd comes next.
            let explicit_cwd = item_args
                .get("cwd")
                .and_then(|value| value.as_str())
                .filter(|cwd| !cwd.trim().is_empty())
                .or_else(|| {
                    c.get("cwd")
                        .and_then(|value| value.as_str())
                        .filter(|cwd| !cwd.trim().is_empty())
                });
            let item_cwd = match explicit_cwd {
                Some(cwd) => crate::projects::resolve_cwd(&cfg_for_cwd, Some(cwd))?,
                None => ctx_cwd.clone(),
            };
            items.push((
                c.get("tool")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                item_args,
                item_cwd,
            ));
        }

        // One approval may cover all sensitive items whose own effective
        // mode is Normal. Each item still enforces its own project policy.
        let mut preapproved = false;
        let mut sensitive: Vec<String> = Vec::new();
        for (tool, a, item_cwd) in &items {
            let item_mode =
                crate::projects::effective_permission_mode(&cfg_for_cwd, item_cwd.as_deref());
            if item_mode != PermissionMode::Normal {
                continue;
            }
            let verdict = match canonical_tool_name(tool).0 {
                "run_command" | "run_task" => a
                    .get("command")
                    .and_then(|v| v.as_str())
                    .map(classify_command),
                "write_file" | "upload_begin" | "edit_file" | "undo_edit" => a
                    .get("path")
                    .and_then(|v| v.as_str())
                    .and_then(|p| {
                        crate::guard::resolve_with_base(
                            &cfg_for_cwd.allowed_roots,
                            item_cwd.as_deref(),
                            p,
                        )
                        .ok()
                    })
                    .map(|p| classify_path_write(&p)),
                "execute" => Some(Verdict::NeedsApproval(
                    "execute runs a script that can call tools".into(),
                )),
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

        let principal_owned = principal.to_string();
        let run_one = |device: Arc<DeviceAgent>,
                       idx: usize,
                       tool: String,
                       a: serde_json::Value,
                       item_cwd: Option<PathBuf>,
                       principal: String| async move {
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
            match device
                .call_tool_inner(&tool, &a, preapproved, item_cwd, &principal)
                .await
            {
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
            for (idx, (tool, a, item_cwd)) in items.into_iter().enumerate() {
                let device = self.clone();
                handles.push(tokio::spawn(run_one(
                    device,
                    idx,
                    tool,
                    a,
                    item_cwd,
                    principal_owned.clone(),
                )));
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
            for (idx, (tool, a, item_cwd)) in items.into_iter().enumerate() {
                let (_, v) = run_one(
                    self.clone(),
                    idx,
                    tool,
                    a,
                    item_cwd,
                    principal_owned.clone(),
                )
                .await;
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

    fn resolve_cwd(
        &self,
        roots: &[String],
        args: &serde_json::Value,
        ctx_cwd: Option<&std::path::Path>,
    ) -> Result<PathBuf, String> {
        if let Some(cwd) = args.get("cwd").and_then(|v| v.as_str()) {
            if !cwd.trim().is_empty() {
                let cfg = self.config();
                return crate::projects::resolve_cwd(&cfg, Some(cwd))?
                    .ok_or_else(|| "Invalid cwd".to_string());
            }
        }
        match ctx_cwd {
            Some(ctx) => Ok(ctx.to_path_buf()),
            None => crate::guard::resolve_in_roots(roots, &roots[0]),
        }
    }

    /// Resolve command/task cwd and surface an approval reason for paths
    /// outside the configured roots. Hard-blocked system/credential paths remain denied.
    fn resolve_cwd_with_approval(
        &self,
        roots: &[String],
        args: &serde_json::Value,
        ctx_cwd: Option<&std::path::Path>,
    ) -> Result<(PathBuf, Option<String>), String> {
        match self.resolve_cwd(roots, args, ctx_cwd) {
            Ok(path) => Ok((path, None)),
            Err(reason) if reason.starts_with("Path is outside allowed roots") => {
                let requested = args
                    .get("cwd")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .ok_or(reason.clone())?;
                let raw = std::path::Path::new(requested);
                let candidate = if raw.is_absolute() {
                    raw.to_path_buf()
                } else if let Some(base) = ctx_cwd {
                    base.join(raw)
                } else {
                    PathBuf::from(requested)
                };
                let path = candidate
                    .canonicalize()
                    .unwrap_or_else(|_| candidate.clone());
                if crate::guard::is_blocked_path(&path) {
                    return Err(format!(
                        "Path is in a blocked system/credential folder: {requested}"
                    ));
                }
                Ok((
                    path.clone(),
                    Some(format!(
                        "command cwd is outside allowed roots: {}. Approval grants this one tool call; shell commands are not OS-sandboxed by allowed_roots.",
                        path.display()
                    )),
                ))
            }
            Err(reason) => Err(reason),
        }
    }

    async fn run_command(
        &self,
        command: &str,
        cwd: &std::path::Path,
        timeout_secs: u64,
        policy: &crate::sandbox::EffectivePolicy,
    ) -> Result<serde_json::Value, String> {
        match crate::jobs::shell_command_with_policy(command, cwd, policy)? {
            crate::sandbox::SandboxLaunch::Direct(mut cmd) => {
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
                            "Command timed out after {timeout_secs}s and was killed. Use run_task for long work."
                        ))
                    }
                }
            }
            crate::sandbox::SandboxLaunch::Mxc(mut request) => {
                crate::sandbox::set_timeout(&mut request, Some(timeout_secs));
                let output = tokio::task::spawn_blocking(move || {
                    mxc_sdk::v1::run(request, Default::default())
                })
                .await
                .map_err(|e| format!("MXC run task failed: {e}"))?
                .map_err(|e| format!("Sandboxed command failed: {e}"))?;
                let (stdout, t1) = crate::util::truncate_output(
                    String::from_utf8_lossy(&output.stdout).into_owned(),
                    OUTPUT_CAP,
                );
                let (stderr, t2) = crate::util::truncate_output(
                    String::from_utf8_lossy(&output.stderr).into_owned(),
                    OUTPUT_CAP,
                );
                match output.outcome {
                    mxc_sdk::v1::WaitResult::Exited(code) => Ok(serde_json::json!({
                        "exit_code": code,
                        "success": code == 0,
                        "stdout": stdout,
                        "stderr": stderr,
                        "truncated": t1 || t2,
                    })),
                    mxc_sdk::v1::WaitResult::TimedOut => {
                        Err(format!("Command timed out after {timeout_secs}s"))
                    }
                }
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
    fn mcp_diagnostics_safe(&self, cfg: &Config) -> serde_json::Value {
        let mut servers = Vec::new();
        let mut config_warnings = Vec::new();

        let (global, global_error) =
            crate::mcp_client::parse_config_file(&crate::mcp_client::global_mcp_path(), "global");
        if global_error.is_some() {
            config_warnings.push(serde_json::json!({
                "scope": "global",
                "code": "config_invalid",
                "message": "Global MCP configuration could not be parsed."
            }));
        }
        for server in global {
            servers.push(serde_json::json!({
                "name": server.name,
                "scope": "global",
                "transport": if server.url.is_some() { "http" } else { "stdio" },
                "health": "not-probed"
            }));
        }

        for project in cfg.projects.iter().filter(|project| project.trusted) {
            let root = std::path::Path::new(&project.path);
            let config_path = root.join(".agents").join("mcp.json");
            let current_hash = crate::mcp_client::config_file_hash(&config_path);
            if current_hash != project.trusted_config_hash {
                config_warnings.push(serde_json::json!({
                    "scope": "project",
                    "code": "trust_required",
                    "project": project.name,
                    "message": "Project MCP configuration changed and requires trust again."
                }));
                continue;
            }
            let (project_servers, project_error) =
                crate::mcp_client::parse_config_file(&config_path, "project");
            if project_error.is_some() {
                config_warnings.push(serde_json::json!({
                    "scope": "project",
                    "code": "config_invalid",
                    "project": project.name,
                    "message": "Project MCP configuration could not be parsed."
                }));
            }
            for server in project_servers {
                servers.push(serde_json::json!({
                    "name": server.name,
                    "scope": "project",
                    "project": project.name,
                    "transport": if server.url.is_some() { "http" } else { "stdio" },
                    "health": "not-probed"
                }));
            }
        }

        serde_json::json!({
            "servers": servers,
            "warnings": config_warnings,
            "health_probe": "not-probed"
        })
    }

    /// Explicitly probe configured MCP servers by requesting tools/list.
    /// No child process starts merely because the app opened its diagnostics
    /// page. The probe has a per-server timeout and bounded concurrency.
    pub async fn probe_mcp_diagnostics(self: &Arc<Self>) -> Result<serde_json::Value, String> {
        const MAX_CONCURRENT_PROBES: usize = 4;
        const PROBE_TIMEOUT_SECS: u64 = 6;

        let cfg = self.config();
        let cwd = crate::projects::resolve_cwd_or_default(&cfg, None)?;
        let base = cwd
            .clone()
            .unwrap_or_else(|| PathBuf::from(&cfg.allowed_roots[0]));
        let (global_servers, _) = self.collect_mcp_servers(None);
        // Probe every trusted project configuration, not just the current
        // default project. Keep the project label to disambiguate same-name
        // servers configured by different trusted workspaces.
        let mut servers: Vec<(crate::mcp_client::ServerConfig, Option<String>, PathBuf)> =
            global_servers
                .into_iter()
                .map(|server| (server, None, base.clone()))
                .collect();
        for project in cfg.projects.iter().filter(|project| project.trusted) {
            let project_cwd = PathBuf::from(&project.path);
            let (project_servers, _) = self.collect_mcp_servers(Some(project_cwd.as_path()));
            servers.extend(
                project_servers
                    .into_iter()
                    .filter(|server| server.scope == "project")
                    .map(|server| (server, Some(project.name.clone()), project_cwd.clone())),
            );
        }
        servers.sort_by(|left, right| {
            left.0
                .scope
                .cmp(&right.0.scope)
                .then_with(|| left.1.cmp(&right.1))
                .then_with(|| left.0.name.cmp(&right.0.name))
        });

        let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PROBES));
        let mut probes = tokio::task::JoinSet::new();
        for (server, project_name, server_base) in servers {
            let permit = semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|error| format!("Could not schedule MCP probe: {error}"))?;
            let device = self.clone();
            probes.spawn(async move {
                let _permit = permit;
                let result = tokio::time::timeout(
                    std::time::Duration::from_secs(PROBE_TIMEOUT_SECS),
                    device.mcp.list_tools(&server, &server_base),
                )
                .await;
                let (health, tool_count, message) = match result {
                    Ok(Ok(tools)) => ("healthy", Some(tools.len()), None),
                    Ok(Err(_)) => (
                        "error",
                        None,
                        Some("The server did not complete a valid tools/list response."),
                    ),
                    Err(_) => (
                        "timeout",
                        None,
                        Some("The tools/list probe exceeded its 6-second timeout."),
                    ),
                };
                serde_json::json!({
                    "name": server.name,
                    "scope": server.scope,
                    "project": project_name,
                    "transport": if server.url.is_some() { "http" } else { "stdio" },
                    "health": health,
                    "tool_count": tool_count,
                    "message": message
                })
            });
        }

        let mut results = Vec::new();
        while let Some(result) = probes.join_next().await {
            if let Ok(server) = result {
                results.push(server);
            }
        }
        results.sort_by(|left, right| {
            left["name"]
                .as_str()
                .unwrap_or("")
                .cmp(right["name"].as_str().unwrap_or(""))
        });

        let safe_diagnostics = self.mcp_diagnostics_safe(&cfg);
        Ok(serde_json::json!({
            "generated_at": crate::util::now_unix(),
            "servers": results,
            "warnings": safe_diagnostics["warnings"],
            "health_probe": "completed"
        }))
    }

    pub fn dashboard_analytics(&self, days: usize) -> serde_json::Value {
        let now = crate::util::now_unix();
        serde_json::json!({
            "generated_at": now,
            "history": self.history.analytics(days, now),
            "tasks": self.jobs.analytics(days, now)
        })
    }

    pub fn state_snapshot(&self) -> serde_json::Value {
        let cfg = self.config();
        let diag = self.diagnostics_cached();
        let diagnostics_safe = serde_json::json!({
            "os": diag.os,
            "arch": diag.arch,
            "cpu_cores": diag.cpu_cores,
            "ram_total_mb": diag.ram_total_mb,
            "ram_available_mb": diag.ram_available_mb,
            "disk_free_mb": diag.disk_free_mb,
            "gpu": diag.gpu,
            "cloudflared_available": diag.cloudflared_path.is_some(),
            "cloudflared_version": diag.cloudflared_version,
            "ffmpeg_present": diag.ffmpeg_present,
            "node_present": diag.node_present,
            "env_source": diag.env_source,
            "env_harvested_at": diag.env_harvested_at
        });
        let mcp_diagnostics = self.mcp_diagnostics_safe(&cfg);
        serde_json::json!({
            "version": VERSION,
            "device_name": cfg.device_name,
            "agent_name": cfg.device_name,
            "port": cfg.port,
            "hostname": cfg.hostname,
            "tunnel_mode": cfg.tunnel_mode.as_str(),
            "tunnel_enabled": cfg.tunnel_enabled,
            "tunnel_protocol": cfg.tunnel_protocol.as_str(),
            "bind_address": cfg.bind_address,
            "bind_beyond_localhost": cfg.bind_address != "127.0.0.1",
            "lan_ips": crate::diagnostics::lan_ips(),
            "ingress_line": self.ingress_line(),
            "permission_mode": cfg.permission_mode.as_str(),
            "sandbox_mode": cfg.sandbox_mode.as_str(),
            "allowed_roots": cfg.allowed_roots,
            "projects": crate::projects::list_projects(&cfg)["projects"].clone(),
            "default_project_id": cfg.default_project_id,
            "oauth": {
                "mcp_url": if cfg.hostname.trim().is_empty() {
                    format!("http://127.0.0.1:{}/mcp", cfg.port)
                } else {
                    format!("https://{}/mcp", cfg.hostname.trim())
                },
                "pending_pairings": self.oauth.pairings_snapshot(),
                "clients": self.oauth.clients_snapshot(),
                "rejected_redirects": self.oauth.rejected_redirects_snapshot(),
                "allowed_redirect_origins": cfg.oauth_extra_redirect_origins,
            },
            "todos": self.sessions.todos_snapshot(),
            "global_mcp_servers": crate::mcp_client::parse_config_file(
                &crate::mcp_client::global_mcp_path(),
                "global",
            )
            .0
            .iter()
            .map(|srv| {
                serde_json::json!({
                    "name": srv.name,
                    "transport": if srv.url.is_some() { "http" } else { "stdio" },
                })
            })
            .collect::<Vec<_>>(),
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
            "diagnostics": diagnostics_safe,
            "mcp_diagnostics": mcp_diagnostics,
            "secret_backend": crate::secrets::backend_name(),
            "data_storage": "local",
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

    /// Tests that point AGENTS_HOME at a fixture dir must not race
    /// each other through the process-wide env var.
    static AGENTS_HOME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn temp_device(name: &str, cfg_json: serde_json::Value) -> (Arc<DeviceAgent>, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("agent-hands-test-{name}-{}", std::process::id()));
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

    #[tokio::test]
    async fn oauth_redirect_origin_approval_and_snapshot() {
        let (device, _dir) = temp_device("oauth-origins", serde_json::json!({}));

        // An unknown callback is blocked and surfaced for the UI.
        let body = serde_json::json!({
            "redirect_uris": ["https://connectors.example.com/cb"],
            "client_name": "Future Client",
        });
        let err = device
            .oauth
            .register_with_origins(&body, &device.config().oauth_extra_redirect_origins)
            .unwrap_err();
        assert_eq!(err.error, "invalid_redirect_uri");
        let rejected = device.state_snapshot()["oauth"]["rejected_redirects"]
            .as_array()
            .unwrap()
            .clone();
        assert!(
            rejected
                .iter()
                .any(|r| r["host"] == "connectors.example.com" && r["path"] == "/cb"),
            "{rejected:?}"
        );

        // The owner approves it; the snapshot lists it and registration passes.
        device
            .allow_oauth_redirect_origin("connectors.example.com")
            .unwrap();
        assert_eq!(
            device.state_snapshot()["oauth"]["allowed_redirect_origins"],
            serde_json::json!(["connectors.example.com"])
        );
        device
            .oauth
            .register_with_origins(&body, &device.config().oauth_extra_redirect_origins)
            .unwrap();

        // Invalid origins are refused, removal persists, clear empties the list.
        assert!(device.allow_oauth_redirect_origin("*").is_err());
        assert!(device
            .allow_oauth_redirect_origin("http://x.example.com")
            .is_err());
        device
            .remove_oauth_redirect_origin("connectors.example.com")
            .unwrap();
        assert!(device.config().oauth_extra_redirect_origins.is_empty());
        device.clear_oauth_rejected_redirects();
        assert!(device.state_snapshot()["oauth"]["rejected_redirects"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn project_permission_overrides_persist_and_enforce_per_request_and_batch_item() {
        let (device, dir) = temp_device(
            "project-permissions",
            serde_json::json!({"permission_mode":"full"}),
        );
        let restricted = dir.join("project-ro");
        let unrestricted = dir.join("project-full");
        std::fs::create_dir_all(&restricted).unwrap();
        std::fs::create_dir_all(&unrestricted).unwrap();
        device
            .add_project(&restricted.to_string_lossy(), None)
            .unwrap();
        device
            .add_project(&unrestricted.to_string_lossy(), None)
            .unwrap();
        device
            .set_project_permission("project-ro", Some(PermissionMode::ReadOnly))
            .unwrap();
        device
            .set_project_permission("project-full", Some(PermissionMode::Full))
            .unwrap();

        let cfg = device.config();
        assert_eq!(
            cfg.projects
                .iter()
                .find(|project| project.id == "project-ro")
                .unwrap()
                .permission_override,
            Some(PermissionMode::ReadOnly)
        );
        let saved = Config::load(&dir.join("config.json"));
        assert_eq!(
            saved
                .projects
                .iter()
                .find(|project| project.id == "project-full")
                .unwrap()
                .permission_override,
            Some(PermissionMode::Full)
        );

        // Project Read-only narrows a Full global ceiling.
        let restricted_error = device
            .call_tool_with_cwd(
                "write_file",
                &serde_json::json!({"path":"blocked.txt","content":"no"}),
                Some("project-ro"),
            )
            .await
            .unwrap_err();
        assert!(restricted_error.contains("Read-only"), "{restricted_error}");
        assert!(!restricted.join("blocked.txt").exists());

        // Full override is effective while the global ceiling is Full.
        device
            .call_tool_with_cwd(
                "write_file",
                &serde_json::json!({"path":"allowed.txt","content":"yes"}),
                Some("project-full"),
            )
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(unrestricted.join("allowed.txt")).unwrap(),
            "yes"
        );

        // A single batch can contain projects with different effective modes.
        let batch = device
            .call_tool(
                "batch_call",
                &serde_json::json!({"calls":[
                    {"cwd":"project-ro","tool":"write_file","arguments":{"path":"batch-blocked.txt","content":"no"}},
                    {"cwd":"project-full","tool":"write_file","arguments":{"path":"batch-allowed.txt","content":"yes"}},
                    {"cwd":"project-full","tool":"write_file","arguments":{"cwd":"project-ro","path":"args-cwd-blocked.txt","content":"no"}}
                ]}),
            )
            .await
            .unwrap();
        assert_eq!(batch["ok"], 1, "{batch}");
        assert_eq!(batch["failed"], 2, "{batch}");
        assert!(!restricted.join("batch-blocked.txt").exists());
        assert!(!restricted.join("args-cwd-blocked.txt").exists());
        assert!(unrestricted.join("batch-allowed.txt").exists());

        // Parallel batches use the same per-item resolver.
        let parallel = device
            .call_tool(
                "batch_call",
                &serde_json::json!({"mode":"parallel","calls":[
                    {"cwd":"project-ro","tool":"write_file","arguments":{"path":"parallel-blocked.txt","content":"no"}},
                    {"cwd":"project-full","tool":"write_file","arguments":{"path":"parallel-allowed.txt","content":"yes"}}
                ]}),
            )
            .await
            .unwrap();
        assert_eq!(parallel["ok"], 1, "{parallel}");
        assert_eq!(parallel["failed"], 1, "{parallel}");
        assert!(!restricted.join("parallel-blocked.txt").exists());
        assert!(unrestricted.join("parallel-allowed.txt").exists());

        // The project Full preference cannot elevate above global Read-only.
        device
            .save_permissions(
                PermissionMode::ReadOnly,
                vec![dir.to_string_lossy().into_owned()],
            )
            .unwrap();
        let capped_error = device
            .call_tool_with_cwd(
                "write_file",
                &serde_json::json!({"path":"capped.txt","content":"no"}),
                Some("project-full"),
            )
            .await
            .unwrap_err();
        assert!(capped_error.contains("Read-only"), "{capped_error}");
        assert!(!unrestricted.join("capped.txt").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_diagnostics_only_exposes_redacted_configuration_metadata() {
        let (device, dir) = temp_device("mcp-safe-diagnostics", serde_json::json!({}));
        let project_root = dir.join("safe-project");
        let mcp_dir = project_root.join(".agents");
        std::fs::create_dir_all(&mcp_dir).unwrap();
        std::fs::write(
            mcp_dir.join("mcp.json"),
            r#"{"mcpServers":{"private-db":{"command":"private-command","args":["--token","SECRET_ARGUMENT"],"env":{"PRIVATE_TOKEN":"SECRET_VALUE"}}}}"#,
        )
        .unwrap();
        device
            .add_project(&project_root.to_string_lossy(), None)
            .unwrap();
        device.set_project_trust("safe-project", true).unwrap();

        let cfg = device.config();
        let diagnostics = device.mcp_diagnostics_safe(&cfg);
        let serialized = diagnostics.to_string();
        assert!(serialized.contains("private-db"));
        assert!(serialized.contains("stdio"));
        assert!(serialized.contains("not-probed"));
        assert!(!serialized.contains("private-command"));
        assert!(!serialized.contains("SECRET_ARGUMENT"));
        assert!(!serialized.contains("PRIVATE_TOKEN"));
        assert!(!serialized.contains("SECRET_VALUE"));
        assert!(!serialized.contains(&project_root.to_string_lossy().to_string()));
        assert_eq!(diagnostics["health_probe"], "not-probed");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mcp_probe_reports_empty_config_without_starting_servers() {
        let _env_guard = AGENTS_HOME_LOCK.lock().unwrap();
        let (device, dir) = temp_device("mcp-probe-empty", serde_json::json!({}));
        let agents_home = dir.join("agents-home");
        std::fs::create_dir_all(&agents_home).unwrap();
        std::fs::write(agents_home.join("mcp.json"), r#"{"mcpServers":{}}"#).unwrap();
        std::env::set_var("AGENT_HANDS_AGENTS_HOME", &agents_home);

        let probe = device.probe_mcp_diagnostics().await.unwrap();
        assert_eq!(probe["health_probe"], "completed");
        assert_eq!(probe["servers"], serde_json::json!([]));
        assert_eq!(probe["warnings"], serde_json::json!([]));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn approval_timeout_is_validated_and_persisted() {
        let (device, dir) = temp_device("approval-timeout", serde_json::json!({}));
        assert_eq!(device.config().approval_timeout_secs, 120);

        device.set_approval_timeout(45).unwrap();
        assert_eq!(device.config().approval_timeout_secs, 45);
        assert_eq!(
            Config::load(&dir.join("config.json")).approval_timeout_secs,
            45
        );

        assert!(device.set_approval_timeout(9).is_err());
        assert!(device.set_approval_timeout(901).is_err());
        assert_eq!(device.config().approval_timeout_secs, 45);
        let _ = std::fs::remove_dir_all(&dir);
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

    #[tokio::test]
    async fn cwd_projects_and_mcp_proxy() {
        let (device, dir) = temp_device("cwd-mcp", serde_json::json!({"permission_mode":"full"}));
        // Isolate global MCP config from the developer machine.
        let agents_home = dir.join("agents-home");
        std::fs::create_dir_all(&agents_home).unwrap();
        let _env_guard = AGENTS_HOME_LOCK.lock().unwrap();
        std::env::set_var("AGENT_HANDS_AGENTS_HOME", &agents_home);

        let proj = dir.join("myproj");
        std::fs::create_dir_all(proj.join(".agents")).unwrap();
        std::fs::write(proj.join("note.txt"), "from project").unwrap();
        std::fs::write(
            proj.join("fake_mcp.py"),
            "import sys, json\n\
             for line in sys.stdin:\n\
             \x20   req = json.loads(line)\n\
             \x20   if 'id' not in req: continue\n\
             \x20   m = req.get('method')\n\
             \x20   if m == 'initialize': result = {'protocolVersion':'2025-03-26','capabilities':{},'serverInfo':{'name':'fake','version':'1'}}\n\
             \x20   elif m == 'tools/list': result = {'tools':[{'name':'echo','description':'echo back','inputSchema':{'type':'object','properties':{'text':{'type':'string'}}}}]}\n\
             \x20   elif m == 'tools/call': result = {'content':[{'type':'text','text':'echo:'+req['params']['arguments'].get('text','')}],'isError':False}\n\
             \x20   else: result = {}\n\
             \x20   print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':result}), flush=True)\n",
        )
        .unwrap();
        std::fs::write(
            proj.join(".agents").join("mcp.json"),
            serde_json::json!({"mcpServers":{
                "fake":{"command":"python3","args":[proj.join("fake_mcp.py").to_string_lossy()]},
                "broken":{"command":"/nonexistent/mcp-server-xyz"}
            }})
            .to_string(),
        )
        .unwrap();

        device.add_project(&proj.to_string_lossy(), None).unwrap();

        // Untrusted: project MCP tools absent, error explains, and
        // relative file paths already resolve against cwd project.
        let listed = device.tools_list(Some("myproj")).await.unwrap();
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"list_projects"));
        assert!(!names.iter().any(|n| n.starts_with("mcp__")));
        assert!(listed["mcp_errors"][0]
            .as_str()
            .unwrap()
            .contains("not trusted"));
        let read = device
            .call_tool_with_cwd(
                "read_file",
                &serde_json::json!({"path":"note.txt"}),
                Some("myproj"),
            )
            .await
            .unwrap();
        assert_eq!(read["content"], "from project");

        // Trusted: fake server tools mapped, broken server isolated.
        device.set_project_trust("myproj", true).unwrap();
        let listed = device.tools_list(Some("myproj")).await.unwrap();
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"mcp__fake__echo"), "{names:?}");
        assert!(listed["mcp_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap().contains("broken")));
        let echoed = device
            .call_tool_with_cwd(
                "mcp__fake__echo",
                &serde_json::json!({"text":"hello"}),
                Some("myproj"),
            )
            .await
            .unwrap();
        assert_eq!(echoed["content"][0]["text"], "echo:hello");

        // Config changed after trust: servers stop until re-trusted.
        std::fs::write(
            proj.join(".agents").join("mcp.json"),
            serde_json::json!({"mcpServers":{
                "fake":{"command":"python3","args":[proj.join("fake_mcp.py").to_string_lossy()]}
            }})
            .to_string(),
        )
        .unwrap();
        let listed = device.tools_list(Some("myproj")).await.unwrap();
        assert!(listed["mcp_errors"][0]
            .as_str()
            .unwrap()
            .contains("changed since it was trusted"));

        // Invalid cwd is an error, not a silent fallback.
        assert!(device.tools_list(Some("/etc")).await.is_err());
        assert!(device
            .call_tool_with_cwd(
                "read_file",
                &serde_json::json!({"path":"../escape"}),
                Some("myproj")
            )
            .await
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mcp_http_proxy_with_session_and_sse() {
        use std::io::{Read, Write};
        let (device, dir) = temp_device("mcp-http", serde_json::json!({"permission_mode":"full"}));
        let agents_home = dir.join("agents-home");
        std::fs::create_dir_all(&agents_home).unwrap();
        let _env_guard = AGENTS_HOME_LOCK.lock().unwrap();
        std::env::set_var("AGENT_HANDS_AGENTS_HOME", &agents_home);
        std::env::set_var("MDA_HTTP_TOKEN", "http-secret");

        // Fake streamable-HTTP MCP server: JSON for initialize (with
        // session id), SSE for tools/list, JSON for tools/call.
        // Asserts the Authorization header and session replay.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_thread = std::thread::spawn(move || {
            let mut seen_session = false;
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read headers, then Content-Length body.
                let mut header_end = None;
                while header_end.is_none() {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    header_end = buf.windows(4).position(|w| w == b"\r\n\r\n");
                }
                let Some(header_end) = header_end else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&buf[..header_end]).to_lowercase();
                assert!(
                    headers.contains("authorization: bearer http-secret"),
                    "{headers}"
                );
                if headers.contains("mcp-session-id: sess-1") {
                    seen_session = true;
                }
                let content_length: usize = headers
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                while buf.len() < header_end + 4 + content_length {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body: serde_json::Value =
                    serde_json::from_slice(&buf[header_end + 4..]).unwrap_or_default();
                let method = body["method"].as_str().unwrap_or("");
                let id = body["id"].clone();
                let (status, ctype, extra, payload) = match method {
                    "initialize" => (
                        "200 OK",
                        "application/json",
                        "Mcp-Session-Id: sess-1\r\n",
                        serde_json::json!({"jsonrpc":"2.0","id":id,"result":{
                            "protocolVersion":"2025-03-26","capabilities":{},
                            "serverInfo":{"name":"fake-http","version":"1"}}})
                        .to_string(),
                    ),
                    "tools/list" => (
                        "200 OK",
                        "text/event-stream",
                        "",
                        format!(
                            "event: message\ndata: {}\n\n",
                            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"tools":[
                                {"name":"ping","description":"ping","inputSchema":{"type":"object"}}
                            ]}})
                        ),
                    ),
                    "tools/call" => (
                        "200 OK",
                        "application/json",
                        "",
                        serde_json::json!({"jsonrpc":"2.0","id":id,"result":{
                            "content":[{"type":"text","text":"pong"}],"isError":false}})
                        .to_string(),
                    ),
                    _ => ("202 Accepted", "application/json", "", String::new()),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes());
                if method == "tools/call" {
                    break;
                }
            }
            seen_session
        });

        let proj = dir.join("httpproj");
        std::fs::create_dir_all(proj.join(".agents")).unwrap();
        std::fs::write(
            proj.join(".agents").join("mcp.json"),
            serde_json::json!({"mcpServers":{"web":{
                "url": format!("http://127.0.0.1:{port}/mcp"),
                "headers": {"Authorization": "Bearer ${MDA_HTTP_TOKEN}"}
            }}})
            .to_string(),
        )
        .unwrap();
        device.add_project(&proj.to_string_lossy(), None).unwrap();
        device.set_project_trust("httpproj", true).unwrap();

        let listed = device.tools_list(Some("httpproj")).await.unwrap();
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"mcp__web__ping"), "{names:?} {listed}");
        assert!(!listed.to_string().contains("http-secret"));
        let pong = device
            .call_tool_with_cwd("mcp__web__ping", &serde_json::json!({}), Some("httpproj"))
            .await
            .unwrap();
        assert_eq!(pong["content"][0]["text"], "pong");
        assert!(server_thread.join().unwrap(), "session id was not replayed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn get_project_context_merges_instructions_and_metadata() {
        let (device, dir) = temp_device("context", serde_json::json!({}));
        let agents_home = dir.join("agents-home");
        std::fs::create_dir_all(agents_home.join("skills").join("shared")).unwrap();
        std::fs::write(agents_home.join("AGENTS.md"), "global rules").unwrap();
        std::fs::write(
            agents_home.join("skills").join("shared").join("SKILL.md"),
            "---\nname: shared\ndescription: global version\n---\nbody",
        )
        .unwrap();
        let _env_guard = AGENTS_HOME_LOCK.lock().unwrap();
        std::env::set_var("AGENT_HANDS_AGENTS_HOME", &agents_home);

        let proj = dir.join("ctxproj");
        std::fs::create_dir_all(proj.join(".agents").join("skills").join("shared")).unwrap();
        std::fs::create_dir_all(proj.join(".agents").join("commands")).unwrap();
        std::fs::create_dir_all(proj.join("src").join("deep")).unwrap();
        std::fs::write(proj.join("AGENTS.md"), "project rules").unwrap();
        std::fs::write(proj.join("src").join("AGENTS.md"), "nested rules").unwrap();
        std::fs::write(
            proj.join(".agents")
                .join("skills")
                .join("shared")
                .join("SKILL.md"),
            "---\nname: shared\ndescription: project version\n---\nbody",
        )
        .unwrap();
        std::fs::write(
            proj.join(".agents").join("commands").join("ship.md"),
            "# Ship it\nsteps",
        )
        .unwrap();
        device.add_project(&proj.to_string_lossy(), None).unwrap();

        let ctx = device
            .call_tool_with_cwd(
                "get_project_context",
                &serde_json::json!({}),
                Some(&proj.join("src").join("deep").to_string_lossy()),
            )
            .await
            .unwrap();
        let sources: Vec<&str> = ctx["instructions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["source"].as_str())
            .collect();
        assert_eq!(sources, ["global", "project", "nested"]);
        assert_eq!(ctx["project"]["id"], "ctxproj");
        assert_eq!(ctx["skills"].as_array().unwrap().len(), 1);
        assert_eq!(ctx["skills"][0]["description"], "project version");
        assert_eq!(ctx["skills"][0]["scope"], "project");
        assert_eq!(ctx["commands"][0]["name"], "ship");
        assert_eq!(ctx["commands"][0]["description"], "Ship it");
        assert_eq!(ctx["environment"]["permission_mode"], "normal");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
