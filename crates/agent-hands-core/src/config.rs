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

    /// Return the more restrictive of this mode and the global ceiling.
    /// ReadOnly < Normal < Full.
    pub fn capped_by(self, ceiling: Self) -> Self {
        match (self, ceiling) {
            (PermissionMode::Full, PermissionMode::ReadOnly | PermissionMode::Normal) => ceiling,
            (PermissionMode::Normal, PermissionMode::ReadOnly) => PermissionMode::ReadOnly,
            _ => self,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxMode {
    Managed,
    External,
    Disabled,
}

impl Default for SandboxMode {
    fn default() -> Self {
        SandboxMode::Managed
    }
}

impl SandboxMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            SandboxMode::Managed => "managed",
            SandboxMode::External => "external",
            SandboxMode::Disabled => "disabled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelMode {
    /// This machine runs cloudflared with the tunnel token.
    Gateway,
    /// Does NOT run cloudflared; the gateway machine's tunnel ingress routes
    /// this device's public hostname to this machine's LAN IP:port.
    /// One device agent per machine; multiple machines share ONE tunnel.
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

/// Transport protocol cloudflared uses to reach the Cloudflare edge.
/// Http2 is the default: QUIC rides UDP, which some VM/hypervisor
/// networks drop intermittently (observed on GPU-VM-1: most tunnel
/// requests hung 15s while the rest answered in ~0.9s). Auto leaves
/// cloudflared's own default (QUIC with fallback) untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelProtocol {
    Http2,
    Quic,
    Auto,
}
impl Default for TunnelProtocol {
    fn default() -> Self {
        TunnelProtocol::Http2
    }
}
impl TunnelProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            TunnelProtocol::Http2 => "http2",
            TunnelProtocol::Quic => "quic",
            TunnelProtocol::Auto => "auto",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http2" => Some(TunnelProtocol::Http2),
            "quic" => Some(TunnelProtocol::Quic),
            "auto" => Some(TunnelProtocol::Auto),
            _ => None,
        }
    }
}

/// A registered project folder on this device. Projects are the
/// coding-agent unit of work (cwd); allowed_roots stay the security
/// boundary underneath them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub path: String,
    /// May run MCP servers declared in <path>/.agents/mcp.json.
    #[serde(default)]
    pub trusted: bool,
    /// Hash of .agents/mcp.json at trust time; a changed config
    /// must be trusted again before its servers run.
    #[serde(default)]
    pub trusted_config_hash: Option<String>,
    #[serde(default)]
    pub added_at: String,
    #[serde(default)]
    pub last_opened_at: Option<String>,
    /// Optional project-specific permission override. None inherits the global mode.
    #[serde(default)]
    pub permission_override: Option<PermissionMode>,
    /// Optional project-specific sandbox override. None inherits the global mode.
    #[serde(default)]
    pub sandbox_override: Option<SandboxMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Display name of this device. Serialized as `device_name`;
    /// the pre-rename `agent_name` key is still accepted on load.
    #[serde(default = "default_device_name", alias = "agent_name")]
    pub device_name: String,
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
    /// cloudflared transport protocol. Old configs without the
    /// field get http2 (see TunnelProtocol).
    #[serde(default)]
    pub tunnel_protocol: TunnelProtocol,
    /// Bind address, default 127.0.0.1. Behind-shared-tunnel devices bind
    /// their LAN IP so the gateway machine can reach them.
    #[serde(default = "default_bind")]
    pub bind_address: String,
    #[serde(default)]
    pub permission_mode: PermissionMode,
    #[serde(default)]
    pub sandbox_mode: SandboxMode,
    #[serde(default = "default_roots")]
    pub allowed_roots: Vec<String>,
    /// Owner-approved OAuth redirect origins, beyond the built-in
    /// Gemini / ChatGPT / Grok allowlist. Each entry is `host`,
    /// `host/path-prefix`, or a loopback `localhost:PORT` /
    /// `127.0.0.1:PORT` / `[::1]:PORT` (with optional path). Adding one
    /// only widens where an authorization code may be delivered; the
    /// 6-digit pairing approval is still required for every client.
    #[serde(default)]
    pub oauth_extra_redirect_origins: Vec<String>,
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout_secs: u64,
    #[serde(default)]
    pub projects: Vec<Project>,
    /// Project a client lands in when it passes no cwd (Gemini web
    /// has no params.cwd). None = first registered project, then
    /// the historical first allowed root.
    #[serde(default)]
    pub default_project_id: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_device_name() -> String {
    "agent-hands-1".into()
}
fn default_bind() -> String {
    "127.0.0.1".into()
}
fn default_port() -> u16 {
    8765
}
pub const MIN_APPROVAL_TIMEOUT_SECS: u64 = 10;
pub const MAX_APPROVAL_TIMEOUT_SECS: u64 = 900;

fn default_approval_timeout() -> u64 {
    120
}
pub fn default_workspace() -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    // Compatibility: an existing pre-rename workspace stays the
    // default root so files/projects there remain reachable; only
    // fresh installs get the new agent-hands-workspace.
    for legacy in ["muse-device-agent-workspace", "muse-agent-workspace"] {
        let dir = home.join(legacy);
        if dir.is_dir() {
            return dir;
        }
    }
    home.join("agent-hands-workspace")
}

/// Shared agent definitions (`~/.agents`: global skills, commands and MCP
/// config) live outside the workspace but are always readable and writable.
pub fn agents_home_dir() -> Option<PathBuf> {
    dirs::home_dir().map(|home| home.join(".agents"))
}

/// OS temporary directory is a safe built-in workspace for generated files,
/// build artifacts and short-lived command output.
pub fn agent_temp_dir() -> PathBuf {
    std::env::temp_dir()
}

/// Compare roots the way the filesystem does: Windows paths are
/// case-insensitive and may mix `/` and `\`.
fn same_root(a: &str, b: &str) -> bool {
    let norm = |raw: &str| {
        let trimmed = raw.trim().trim_end_matches(['\\', '/']);
        if cfg!(windows) {
            trimmed.replace('/', "\\").to_lowercase()
        } else {
            trimmed.to_string()
        }
    };
    norm(a) == norm(b)
}

/// A parsed owner-approved OAuth redirect origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectOrigin {
    /// `host` or `host/path-prefix`, matched over https.
    Https { host: String, path: Option<String> },
    /// `localhost:PORT`, `127.0.0.1:PORT` or `[::1]:PORT` (optional path),
    /// matched over http. Loopback codes cannot leave the machine.
    Loopback {
        authority: String,
        path: Option<String>,
    },
}

const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// Parse and normalize one owner-approved redirect origin. Single source
/// of truth shared by config validation and OAuth matching.
pub fn parse_redirect_origin(origin: &str) -> Result<RedirectOrigin, String> {
    let origin = origin.trim();
    if origin.is_empty() {
        return Err("Redirect origin must not be empty".into());
    }
    if origin.contains(['*', '@', '?', '#']) || origin.contains("://") {
        return Err(format!(
            "Redirect origin must be a bare host with no scheme, wildcard, userinfo, query or fragment: {origin}"
        ));
    }
    let (authority, raw_path) = match origin.split_once('/') {
        Some((a, p)) => (a, Some(format!("/{p}"))),
        None => (origin, None),
    };
    if authority.is_empty() {
        return Err(format!("Redirect origin has no host: {origin}"));
    }
    // Normalize: drop trailing separators; "/" alone means "any path".
    let path = raw_path
        .map(|p| p.trim_end_matches('/').to_string())
        .filter(|p| !p.is_empty());
    if let Some(path) = &path {
        if !path.starts_with('/') {
            return Err(format!(
                "Redirect origin path must start with '/': {origin}"
            ));
        }
        if !path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '/'))
        {
            return Err(format!(
                "Redirect origin path has unsupported characters: {origin}"
            ));
        }
    }
    // Loopback entries must carry an explicit port.
    if let Some(host) = LOOPBACK_HOSTS.iter().find(|h| authority.starts_with(**h)) {
        let rest = &authority[host.len()..];
        let Some(port) = rest.strip_prefix(':') else {
            return Err(format!(
                "Loopback redirect origin needs an explicit host:port: {origin}"
            ));
        };
        if port.parse::<u16>().is_err() {
            return Err(format!(
                "Loopback redirect origin port is invalid: {origin}"
            ));
        }
        return Ok(RedirectOrigin::Loopback {
            authority: authority.to_ascii_lowercase(),
            path,
        });
    }
    if authority.contains(':') {
        return Err(format!("Redirect origin must not carry a port: {origin}"));
    }
    if !authority.contains('.') {
        return Err(format!(
            "Redirect origin must be a fully-qualified host: {origin}"
        ));
    }
    if !authority
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
    {
        return Err(format!("Redirect origin host is invalid: {origin}"));
    }
    Ok(RedirectOrigin::Https {
        host: authority.to_ascii_lowercase(),
        path,
    })
}

pub fn validate_redirect_origin(origin: &str) -> Result<(), String> {
    parse_redirect_origin(origin).map(|_| ())
}

fn default_roots() -> Vec<String> {
    let mut roots = vec![default_workspace().to_string_lossy().into_owned()];
    if let Some(dir) = agents_home_dir() {
        roots.push(dir.to_string_lossy().into_owned());
    }
    let temp = agent_temp_dir();
    if !roots.iter().any(|r| same_root(r, &temp.to_string_lossy())) {
        roots.push(temp.to_string_lossy().into_owned());
    }
    roots
}

impl Default for Config {
    fn default() -> Self {
        Config {
            device_name: default_device_name(),
            port: default_port(),
            hostname: String::new(),
            tunnel_mode: TunnelMode::Gateway,
            tunnel_enabled: true,
            tunnel_protocol: TunnelProtocol::Http2,
            bind_address: default_bind(),
            permission_mode: PermissionMode::Normal,
            sandbox_mode: SandboxMode::Managed,
            allowed_roots: default_roots(),
            oauth_extra_redirect_origins: Vec::new(),
            approval_timeout_secs: default_approval_timeout(),
            projects: Vec::new(),
            default_project_id: None,
        }
    }
}

impl Config {
    /// Ensure built-in agent roots are present on every load/write:
    /// `~/.agents` and the OS temp directory.
    pub fn ensure_builtin_roots(&mut self) {
        for dir in [agents_home_dir(), Some(agent_temp_dir())]
            .into_iter()
            .flatten()
        {
            let display = dir.to_string_lossy().into_owned();
            if !self.allowed_roots.iter().any(|r| same_root(r, &display)) {
                self.allowed_roots.push(display);
            }
        }
    }

    /// Backwards-compatible name used by older call sites.
    pub fn ensure_agents_root(&mut self) {
        self.ensure_builtin_roots();
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.device_name.trim().is_empty() {
            return Err("Device name must not be empty".into());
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
                    "Hostname must be a bare host like device1.example.com (no scheme/path)".into(),
                );
            }
            if !host.contains('.') {
                return Err("Hostname should be a fully-qualified domain".into());
            }
        }
        if !(MIN_APPROVAL_TIMEOUT_SECS..=MAX_APPROVAL_TIMEOUT_SECS)
            .contains(&self.approval_timeout_secs)
        {
            return Err(format!(
                "Approval timeout must be between {MIN_APPROVAL_TIMEOUT_SECS} and {MAX_APPROVAL_TIMEOUT_SECS} seconds"
            ));
        }
        if self.allowed_roots.is_empty() {
            return Err("At least one allowed root folder is required".into());
        }
        for root in &self.allowed_roots {
            crate::guard::validate_root(root)?;
        }
        let mut ids = std::collections::HashSet::new();
        for project in &self.projects {
            if project.id.trim().is_empty() || !ids.insert(project.id.clone()) {
                return Err(format!("Duplicate or empty project id: {}", project.id));
            }
            crate::guard::validate_root(&project.path)?;
        }
        for origin in &self.oauth_extra_redirect_origins {
            validate_redirect_origin(origin)?;
        }
        Ok(())
    }

    pub fn load(path: &std::path::Path) -> Config {
        let mut cfg: Config = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        cfg.ensure_agents_root();
        cfg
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
    // New env var wins; the pre-rename ones are still honored.
    for var in [
        "AGENT_HANDS_DATA_DIR",
        "MUSE_DEVICE_AGENT_DATA_DIR",
        "MUSE_AGENT_DATA_DIR",
    ] {
        if let Ok(dir) = std::env::var(var) {
            if !dir.trim().is_empty() {
                return PathBuf::from(dir);
            }
        }
    }
    // %LOCALAPPDATA%\agent-hands-data on Windows. The -data
    // suffix keeps it clear of the NSIS install dir
    // (%LOCALAPPDATA%\agent-hands), whose uninstall/upgrade
    // must never wipe settings (boss lost settings that way, v0.1.3).
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("agent-hands-data")
}

/// One-time migration into the agent-hands data dir from the
/// pre-rename dirs, newest first:
///   %LOCALAPPDATA%\muse-device-agent-data  (v0.2-v0.4)
///   %LOCALAPPDATA%\muse-agent-data         (v0.1.5)
///   %LOCALAPPDATA%\muse-agent              (pre-v0.1.5, collided with install dir)
/// Copies config/history/jobs/uploads/cloudflared if the new dir has
/// no config yet, so settings, tunnel config and operation history
/// survive the rename. Best-effort; never deletes the legacy copy.
/// Secrets live in Windows Credential Manager and are migrated by
/// the secrets module (legacy service name fallback).
pub fn migrate_legacy_data_dir(new_dir: &std::path::Path) {
    if std::env::var_os("AGENT_HANDS_DATA_DIR").is_some()
        || std::env::var_os("MUSE_DEVICE_AGENT_DATA_DIR").is_some()
        || std::env::var_os("MUSE_AGENT_DATA_DIR").is_some()
    {
        return;
    }
    if new_dir.join("config.json").exists() {
        return;
    }
    let Some(base) = dirs::data_local_dir() else {
        return;
    };
    migrate_from_candidates(
        new_dir,
        &[
            base.join("muse-device-agent-data"),
            base.join("muse-agent-data"),
            base.join("muse-agent"),
        ],
    );
}

fn migrate_from_candidates(new_dir: &std::path::Path, candidates: &[PathBuf]) {
    if new_dir.join("config.json").exists() {
        return;
    }
    let Some(legacy) = candidates
        .iter()
        .find(|dir| dir.join("config.json").exists())
    else {
        return;
    };
    let _ = std::fs::create_dir_all(new_dir);
    for file in [
        "config.json",
        "history.jsonl",
        "jobs.jsonl",
        "secrets.dev.json",
        "oauth.json",
    ] {
        let src = legacy.join(file);
        if src.exists() {
            let _ = std::fs::copy(&src, new_dir.join(file));
        }
    }
    for sub in ["bin", "logs", "uploads", "edits"] {
        copy_dir_files(&legacy.join(sub), &new_dir.join(sub));
    }
}

fn copy_dir_files(src: &std::path::Path, dst: &std::path::Path) {
    if !src.is_dir() {
        return;
    }
    let _ = std::fs::create_dir_all(dst);
    if let Ok(entries) = std::fs::read_dir(src) {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                let _ = std::fs::copy(entry.path(), dst.join(entry.file_name()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_config_agent_name_still_loads() {
        let cfg: Config = serde_json::from_str(r#"{"agent_name":"gpu-vm-1","port":8765}"#).unwrap();
        assert_eq!(cfg.device_name, "gpu-vm-1");
        let saved = serde_json::to_string(&cfg).unwrap();
        assert!(saved.contains(r#""device_name":"gpu-vm-1""#), "{saved}");
        assert!(!saved.contains("agent_name"), "{saved}");
    }

    #[test]
    fn redirect_origins_validate_and_round_trip() {
        // Default is empty and old configs load unchanged.
        assert!(Config::default().oauth_extra_redirect_origins.is_empty());
        let cfg: Config = serde_json::from_str(r#"{"device_name":"d1"}"#).unwrap();
        assert!(cfg.oauth_extra_redirect_origins.is_empty());

        // Accepted forms, normalized to lowercase host / no trailing slash.
        assert_eq!(
            parse_redirect_origin("Connectors.Example.COM/OAuth/").unwrap(),
            RedirectOrigin::Https {
                host: "connectors.example.com".into(),
                path: Some("/OAuth".into()),
            }
        );
        assert_eq!(
            parse_redirect_origin("connectors.example.com").unwrap(),
            RedirectOrigin::Https {
                host: "connectors.example.com".into(),
                path: None,
            }
        );
        assert_eq!(
            parse_redirect_origin("localhost:3000/cb").unwrap(),
            RedirectOrigin::Loopback {
                authority: "localhost:3000".into(),
                path: Some("/cb".into()),
            }
        );
        assert!(validate_redirect_origin("127.0.0.1:8080").is_ok());
        assert!(validate_redirect_origin("[::1]:8080").is_ok());

        // Rejected: scheme, wildcard, userinfo, query, fragment, bare host,
        // port on a public host, missing loopback port, odd path characters.
        for bad in [
            "",
            "https://connectors.example.com",
            "*.example.com",
            "user@connectors.example.com",
            "connectors.example.com?x=1",
            "connectors.example.com#frag",
            "localhost",
            "localhost:notaport",
            "connectors.example.com:8443",
            "connectors.example.com/pa th",
        ] {
            assert!(
                validate_redirect_origin(bad).is_err(),
                "should reject {bad:?}"
            );
        }

        // Config validation enforces the same rules.
        let mut cfg = Config::default();
        cfg.oauth_extra_redirect_origins = vec!["connectors.example.com/oauth".into()];
        assert!(cfg.validate().is_ok());
        cfg.oauth_extra_redirect_origins = vec!["*".into()];
        assert!(cfg.validate().is_err());

        // Round-trip through save/load.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut cfg = Config::default();
        cfg.oauth_extra_redirect_origins = vec!["connectors.example.com".into()];
        cfg.save(&path).unwrap();
        assert_eq!(
            Config::load(&path).oauth_extra_redirect_origins,
            vec!["connectors.example.com".to_string()]
        );
    }

    #[test]
    fn agents_home_is_always_an_allowed_root() {
        let Some(agents) = agents_home_dir() else {
            return;
        };
        let agents_str = agents.to_string_lossy().into_owned();
        let temp_str = agent_temp_dir().to_string_lossy().into_owned();

        // Fresh configs include both built-in roots next to the workspace.
        let fresh = Config::default();
        assert!(fresh
            .allowed_roots
            .iter()
            .any(|r| same_root(r, &agents_str)));
        assert!(fresh.allowed_roots.iter().any(|r| same_root(r, &temp_str)));

        // A config saved before this change gains it on load, keeping the
        // owner's roots in their original order.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, r#"{"allowed_roots":["C:\\work"]}"#).unwrap();
        let mut cfg = Config::load(&path);
        assert_eq!(cfg.allowed_roots[0], "C:\\work");
        assert_eq!(
            cfg.allowed_roots
                .iter()
                .filter(|r| same_root(r, &agents_str))
                .count(),
            1
        );

        // Idempotent, and tolerant of a trailing separator / case variant
        // (Windows) so it never grows a duplicate entry.
        let before = cfg.allowed_roots.len();
        cfg.ensure_agents_root();
        assert_eq!(cfg.allowed_roots.len(), before);
        assert!(same_root(&agents_str, &format!("{agents_str}/")));
        if cfg!(windows) {
            assert!(same_root(
                &agents_str,
                &agents_str.replace('\\', "/").to_uppercase()
            ));
        }
        assert_eq!(cfg.allowed_roots[0], "C:\\work");
    }

    #[test]
    fn tunnel_protocol_defaults_to_http2_and_parses() {
        // Old config.json without the field -> http2.
        let cfg: Config = serde_json::from_str(r#"{"hostname":"gpuvm1.example.com"}"#).unwrap();
        assert_eq!(cfg.tunnel_protocol, TunnelProtocol::Http2);
        assert_eq!(Config::default().tunnel_protocol, TunnelProtocol::Http2);
        for (raw, want) in [
            ("http2", TunnelProtocol::Http2),
            ("quic", TunnelProtocol::Quic),
            ("auto", TunnelProtocol::Auto),
        ] {
            let cfg: Config =
                serde_json::from_str(&format!(r#"{{"tunnel_protocol":"{raw}"}}"#)).unwrap();
            assert_eq!(cfg.tunnel_protocol, want);
            assert_eq!(cfg.tunnel_protocol.as_str(), raw);
            assert_eq!(TunnelProtocol::parse(raw), Some(want));
            let saved = serde_json::to_string(&cfg).unwrap();
            assert!(
                saved.contains(&format!(r#""tunnel_protocol":"{raw}""#)),
                "{saved}"
            );
        }
        assert_eq!(TunnelProtocol::parse("udp"), None);
    }

    #[test]
    fn migration_copies_settings_history_and_uploads() {
        let base = tempfile::tempdir().unwrap();
        let legacy = base.path().join("muse-agent-data");
        std::fs::create_dir_all(legacy.join("uploads")).unwrap();
        std::fs::write(
            legacy.join("config.json"),
            r#"{"agent_name":"gpu-vm-1","hostname":"gpuvm1.example.com"}"#,
        )
        .unwrap();
        std::fs::write(
            legacy.join("history.jsonl"),
            "{}
",
        )
        .unwrap();
        std::fs::write(legacy.join("uploads").join("up1.json"), "{}").unwrap();
        std::fs::write(legacy.join("oauth.json"), "{\"clients\":[]}").unwrap();
        std::fs::create_dir_all(legacy.join("edits")).unwrap();
        std::fs::write(legacy.join("edits").join("e1.json"), "{}").unwrap();
        let new_dir = base.path().join("agent-hands-data");
        migrate_from_candidates(&new_dir, &[legacy.clone()]);
        let cfg = Config::load(&new_dir.join("config.json"));
        assert_eq!(cfg.device_name, "gpu-vm-1");
        assert_eq!(cfg.hostname, "gpuvm1.example.com");
        assert!(new_dir.join("history.jsonl").exists());
        assert!(new_dir.join("uploads").join("up1.json").exists());
        assert!(new_dir.join("oauth.json").exists());
        assert!(new_dir.join("edits").join("e1.json").exists());
        // Legacy copy is left in place, and a second run is a no-op.
        assert!(legacy.join("config.json").exists());
        migrate_from_candidates(&new_dir, &[legacy]);
        assert_eq!(
            Config::load(&new_dir.join("config.json")).device_name,
            "gpu-vm-1"
        );
    }
}
