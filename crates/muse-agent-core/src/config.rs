use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionMode {
    ReadOnly,
    Normal,
    Full,
}

impl Default for PermissionMode {
    fn default() -> Self {
        PermissionMode::Normal
    }
}

impl PermissionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            PermissionMode::ReadOnly => "read-only",
            PermissionMode::Normal => "normal",
            PermissionMode::Full => "full",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelMode {
    /// This machine runs cloudflared with the tunnel token.
    Gateway,
    /// Does NOT run cloudflared; the gateway machine's tunnel ingress routes
    /// this agent's public hostname to this machine's LAN IP:port.
    /// One agent per machine; multiple machines share ONE tunnel this way.
    /// Running the same token on multiple machines is WRONG: Cloudflare
    /// treats them as replicas and load-balances to the wrong machine.
    BehindSharedTunnel,
}
impl Default for TunnelMode {
    fn default() -> Self {
        TunnelMode::Gateway
    }
}
impl TunnelMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            TunnelMode::Gateway => "gateway",
            TunnelMode::BehindSharedTunnel => "behind-shared-tunnel",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_agent_name")]
    pub agent_name: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Public hostname mapped by the Cloudflare Tunnel ingress to localhost:port.
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub tunnel_mode: TunnelMode,
    /// Whether the tunnel should run. Separate from tunnel_mode:
    /// Stop tunnel flips this off, it must NOT change deployment mode
    /// (v0.1.3 bug: stop rewrote mode to behind-shared-tunnel).
    #[serde(default = "default_true")]
    pub tunnel_enabled: bool,
    /// Bind address, default 127.0.0.1. Behind-shared-tunnel agents bind
    /// their LAN IP so the gateway machine can reach them.
    #[serde(default = "default_bind")]
    pub bind_address: String,
    #[serde(default)]
    pub permission_mode: PermissionMode,
    #[serde(default = "default_roots")]
    pub allowed_roots: Vec<String>,
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout_secs: u64,
}

fn default_true() -> bool {
    true
}
fn default_agent_name() -> String {
    "muse-agent-1".into()
}
fn default_bind() -> String {
    "127.0.0.1".into()
}
fn default_port() -> u16 {
    8765
}
fn default_approval_timeout() -> u64 {
    120
}
pub fn default_workspace() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("muse-agent-workspace")
}
fn default_roots() -> Vec<String> {
    vec![default_workspace().to_string_lossy().into_owned()]
}

impl Default for Config {
    fn default() -> Self {
        Config {
            agent_name: default_agent_name(),
            port: default_port(),
            hostname: String::new(),
            tunnel_mode: TunnelMode::Gateway,
            tunnel_enabled: true,
            bind_address: default_bind(),
            permission_mode: PermissionMode::Normal,
            allowed_roots: default_roots(),
            approval_timeout_secs: default_approval_timeout(),
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if self.agent_name.trim().is_empty() {
            return Err("Agent name must not be empty".into());
        }
        if self
            .bind_address
            .trim()
            .parse::<std::net::IpAddr>()
            .is_err()
        {
            return Err(format!(
                "Bind address is not a valid IP: {}",
                self.bind_address
            ));
        }
        if self.port < 1024 {
            return Err("Port must be >= 1024".into());
        }
        let host = self.hostname.trim();
        if !host.is_empty() {
            if host.contains("://") || host.contains('/') || host.contains(char::is_whitespace) {
                return Err(
                    "Hostname must be a bare host like agent1.example.com (no scheme/path)".into(),
                );
            }
            if !host.contains('.') {
                return Err("Hostname should be a fully-qualified domain".into());
            }
        }
        if self.allowed_roots.is_empty() {
            return Err("At least one allowed root folder is required".into());
        }
        for root in &self.allowed_roots {
            crate::guard::validate_root(root)?;
        }
        Ok(())
    }

    pub fn load(path: &std::path::Path) -> Config {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &std::path::Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

pub fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("MUSE_AGENT_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    // %LOCALAPPDATA%\muse-agent-data on Windows. NOT "muse-agent":
    // the NSIS currentUser installer installs the app itself into
    // %LOCALAPPDATA%\muse-agent, so a data dir with the same name was
    // wiped by uninstall/upgrade (boss lost settings, v0.1.3).
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("muse-agent-data")
}

/// One-time migration from the pre-v0.1.5 data dir
/// (%LOCALAPPDATA%\muse-agent, which collides with the install dir).
/// Copies settings/history/jobs/cloudflared if the new dir has no
/// config yet. Best-effort; never deletes the legacy copy.
pub fn migrate_legacy_data_dir(new_dir: &std::path::Path) {
    if std::env::var_os("MUSE_AGENT_DATA_DIR").is_some() {
        return;
    }
    if new_dir.join("config.json").exists() {
        return;
    }
    let Some(base) = dirs::data_local_dir() else { return };
    let legacy = base.join("muse-agent");
    if !legacy.join("config.json").exists() {
        return;
    }
    let _ = std::fs::create_dir_all(new_dir);
    for file in ["config.json", "history.jsonl", "jobs.jsonl"] {
        let src = legacy.join(file);
        if src.exists() {
            let _ = std::fs::copy(&src, new_dir.join(file));
        }
    }
    for sub in ["bin", "logs"] {
        let src = legacy.join(sub);
        if src.is_dir() {
            let dst = new_dir.join(sub);
            let _ = std::fs::create_dir_all(&dst);
            if let Ok(entries) = std::fs::read_dir(&src) {
                for entry in entries.flatten() {
                    if entry.path().is_file() {
                        let _ = std::fs::copy(entry.path(), dst.join(entry.file_name()));
                    }
                }
            }
        }
    }
}
