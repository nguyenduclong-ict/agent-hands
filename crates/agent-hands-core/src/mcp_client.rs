//! Downstream MCP client manager: maps tools from MCP server configs
//! (global `~/.agents/mcp.json`, project `<project>/.agents/mcp.json`)
//! into this device's tools/list and proxies tools/call to them.
//! Stdio transport only for now; servers spawn lazily, are cached per
//! (scope, name, cwd, config hash) and killed when config changes.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub name: String,
    pub scope: &'static str, // "global" | "project"
    pub command: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    /// Streamable HTTP transport when set (command/args unused).
    pub url: Option<String>,
    pub headers: Vec<(String, String)>,
    pub cwd: Option<String>,
    pub config_hash: String,
}

pub fn global_mcp_path() -> PathBuf {
    if let Ok(dir) = std::env::var("AGENT_HANDS_AGENTS_HOME")
        .or_else(|_| std::env::var("MUSE_DEVICE_AGENT_AGENTS_HOME"))
    {
        return PathBuf::from(dir).join("mcp.json");
    }
    dirs::home_dir()
        .unwrap_or_default()
        .join(".agents")
        .join("mcp.json")
}

pub fn config_file_hash(path: &Path) -> Option<String> {
    std::fs::read(path)
        .ok()
        .map(|bytes| crate::editfile::sha256_hex(&bytes))
}

fn expand_env(value: &str) -> String {
    // ${VAR} from the device environment, so secrets need not be
    // written into a project config file.
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find('}') {
            Some(end) => {
                let var = &after[..end];
                out.push_str(&std::env::var(var).unwrap_or_default());
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Parse one mcp.json. Returns (servers, error). A missing file is
/// not an error; a broken file reports and yields no servers, so one
/// bad config never breaks the whole tools/list.
pub fn parse_config_file(path: &Path, scope: &'static str) -> (Vec<ServerConfig>, Option<String>) {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return (Vec::new(), None),
    };
    let hash = crate::editfile::sha256_hex(text.as_bytes());
    let value: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            return (
                Vec::new(),
                Some(format!("{}: invalid JSON ({e})", path.display())),
            )
        }
    };
    let Some(servers) = value
        .get("mcpServers")
        .or_else(|| value.get("servers"))
        .and_then(|v| v.as_object())
    else {
        return (
            Vec::new(),
            Some(format!("{}: no mcpServers object", path.display())),
        );
    };
    let mut out = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();
    for (name, def) in servers {
        if def.get("disabled").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        let transport = def
            .get("type")
            .or_else(|| def.get("transport"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if transport == "sse" {
            unsupported.push(format!(
                "{name} (legacy SSE transport is not supported; use streamable HTTP)"
            ));
            continue;
        }
        let url = def.get("url").and_then(|v| v.as_str()).map(expand_env);
        let command = def.get("command").and_then(|v| v.as_str());
        if url.is_none() && command.is_none() {
            unsupported.push(format!("{name} (no command or url)"));
            continue;
        }
        let command = command.unwrap_or("");
        let args = def
            .get("args")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(expand_env))
                    .collect()
            })
            .unwrap_or_default();
        let env = def
            .get("env")
            .and_then(|v| v.as_object())
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), expand_env(v))))
                    .collect()
            })
            .unwrap_or_default();
        let headers = def
            .get("headers")
            .and_then(|v| v.as_object())
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), expand_env(v))))
                    .collect()
            })
            .unwrap_or_default();
        out.push(ServerConfig {
            name: name.clone(),
            scope,
            command: expand_env(command),
            args,
            env,
            url,
            headers,
            cwd: def.get("cwd").and_then(|v| v.as_str()).map(expand_env),
            config_hash: hash.clone(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    let error = if unsupported.is_empty() {
        None
    } else {
        Some(format!(
            "{}: unsupported MCP server(s): {}",
            path.display(),
            unsupported.join(", ")
        ))
    };
    (out, error)
}

/// Global first, project overrides by server name (whole definition).
pub fn merge_servers(global: Vec<ServerConfig>, project: Vec<ServerConfig>) -> Vec<ServerConfig> {
    let mut by_name: HashMap<String, ServerConfig> = HashMap::new();
    for server in global.into_iter().chain(project) {
        by_name.insert(server.name.clone(), server);
    }
    let mut out: Vec<ServerConfig> = by_name.into_values().collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

struct Client {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Client {
    async fn request(
        &mut self,
        method: &str,
        params: serde_json::Value,
        timeout_secs: u64,
    ) -> Result<serde_json::Value, String> {
        self.next_id += 1;
        let id = self.next_id;
        let msg = serde_json::json!({
            "jsonrpc": "2.0", "id": id, "method": method, "params": params
        });
        let mut line = msg.to_string();
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("MCP server write failed: {e}"))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| format!("MCP server write failed: {e}"))?;
        let deadline = std::time::Duration::from_secs(timeout_secs);
        let read = async {
            loop {
                let mut buf = String::new();
                let n = self
                    .stdout
                    .read_line(&mut buf)
                    .await
                    .map_err(|e| format!("MCP server read failed: {e}"))?;
                if n == 0 {
                    return Err("MCP server exited unexpectedly".to_string());
                }
                let Ok(value) = serde_json::from_str::<serde_json::Value>(buf.trim()) else {
                    continue; // server log noise on stdout; skip
                };
                if value.get("id").and_then(|v| v.as_u64()) != Some(id) {
                    continue; // notification or other response
                }
                if let Some(error) = value.get("error") {
                    return Err(format!(
                        "MCP server error: {}",
                        error
                            .get("message")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                    ));
                }
                return Ok(value.get("result").cloned().unwrap_or_default());
            }
        };
        tokio::time::timeout(deadline, read)
            .await
            .map_err(|_| format!("MCP server timed out after {timeout_secs}s"))?
    }

    async fn notify(&mut self, method: &str) {
        let msg = serde_json::json!({"jsonrpc": "2.0", "method": method});
        let mut line = msg.to_string();
        line.push('\n');
        let _ = self.stdin.write_all(line.as_bytes()).await;
        let _ = self.stdin.flush().await;
    }
}

/// Streamable HTTP MCP connection: POST JSON-RPC, answer may be a
/// plain JSON body or an SSE stream; Mcp-Session-Id is captured from
/// initialize and replayed. ureq is blocking, so requests run on a
/// blocking thread.
struct HttpConn {
    url: String,
    headers: Vec<(String, String)>,
    session_id: Option<String>,
    next_id: u64,
}

fn http_post(
    url: &str,
    headers: &[(String, String)],
    session_id: Option<&str>,
    body: &serde_json::Value,
    timeout_secs: u64,
) -> Result<(Option<String>, Option<serde_json::Value>), String> {
    // Direct connection: MCP servers are often local/LAN and a
    // proxy from the environment would break (or leak headers to) it.
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .try_proxy_from_env(false)
        .build();
    let mut req = agent
        .post(url)
        .set("Content-Type", "application/json")
        .set("Accept", "application/json, text/event-stream")
        .set("MCP-Protocol-Version", "2025-03-26");
    for (k, v) in headers {
        req = req.set(k, v);
    }
    if let Some(session) = session_id {
        req = req.set("Mcp-Session-Id", session);
    }
    let response = match req.send_string(&body.to_string()) {
        Ok(r) => r,
        Err(ureq::Error::Status(code, r)) => {
            let text = r.into_string().unwrap_or_default();
            let short: String = text.chars().take(300).collect();
            return Err(format!("HTTP {code}: {short}"));
        }
        Err(e) => return Err(format!("HTTP request failed: {e}")),
    };
    let new_session = response.header("mcp-session-id").map(|v| v.to_string());
    let content_type = response.header("content-type").unwrap_or("").to_string();
    let text = response
        .into_string()
        .map_err(|e| format!("HTTP read failed: {e}"))?;
    if text.trim().is_empty() {
        return Ok((new_session, None)); // 202 for notifications
    }
    if content_type.contains("text/event-stream") {
        // SSE: collect data: payloads, return the JSON-RPC response
        // matching our id (or the last parseable payload).
        let want_id = body.get("id").and_then(|v| v.as_u64());
        let mut last: Option<serde_json::Value> = None;
        for line in text.lines() {
            let Some(data) = line.trim().strip_prefix("data:") else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(data.trim()) else {
                continue;
            };
            if want_id.is_some() && value.get("id").and_then(|v| v.as_u64()) == want_id {
                return Ok((new_session, Some(value)));
            }
            last = Some(value);
        }
        return Ok((new_session, last));
    }
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("HTTP MCP response is not JSON: {e}"))?;
    Ok((new_session, Some(value)))
}

impl HttpConn {
    async fn request(
        &mut self,
        method: &str,
        params: serde_json::Value,
        timeout_secs: u64,
    ) -> Result<serde_json::Value, String> {
        self.next_id += 1;
        let id = self.next_id;
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": id, "method": method, "params": params
        });
        let url = self.url.clone();
        let headers = self.headers.clone();
        let session = self.session_id.clone();
        let (new_session, value) = tokio::task::spawn_blocking(move || {
            http_post(&url, &headers, session.as_deref(), &body, timeout_secs)
        })
        .await
        .map_err(|e| format!("HTTP MCP task failed: {e}"))??;
        if new_session.is_some() {
            self.session_id = new_session;
        }
        let value = value.ok_or("HTTP MCP server returned an empty response")?;
        if let Some(error) = value.get("error") {
            return Err(format!(
                "MCP server error: {}",
                error
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
            ));
        }
        Ok(value.get("result").cloned().unwrap_or_default())
    }

    async fn notify(&mut self, method: &str) {
        let body = serde_json::json!({"jsonrpc": "2.0", "method": method});
        let url = self.url.clone();
        let headers = self.headers.clone();
        let session = self.session_id.clone();
        let _ = tokio::task::spawn_blocking(move || {
            http_post(&url, &headers, session.as_deref(), &body, 10)
        })
        .await;
    }
}

enum ConnKind {
    Stdio(Client),
    Http(HttpConn),
}

struct Conn {
    kind: ConnKind,
    tools: Option<Vec<serde_json::Value>>,
    last_used: std::time::Instant,
}

impl Conn {
    async fn request(
        &mut self,
        method: &str,
        params: serde_json::Value,
        timeout_secs: u64,
    ) -> Result<serde_json::Value, String> {
        match &mut self.kind {
            ConnKind::Stdio(client) => client.request(method, params, timeout_secs).await,
            ConnKind::Http(http) => http.request(method, params, timeout_secs).await,
        }
    }

    async fn notify(&mut self, method: &str) {
        match &mut self.kind {
            ConnKind::Stdio(client) => client.notify(method).await,
            ConnKind::Http(http) => http.notify(method).await,
        }
    }

    async fn shutdown(&mut self) {
        if let ConnKind::Stdio(client) = &mut self.kind {
            if let Some(pid) = client.child.id() {
                crate::jobs::kill_process_tree(pid);
            }
            let _ = client.child.kill().await;
        }
    }
}

#[derive(Default)]
pub struct McpManager {
    clients: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Conn>>>>,
    /// Servers the user approved this session (Normal mode, first call).
    approved: Mutex<HashSet<String>>,
}

impl McpManager {
    pub fn new() -> Self {
        Self::default()
    }

    fn key(server: &ServerConfig, cwd: &Path) -> String {
        format!(
            "{}|{}|{}|{}",
            server.scope,
            server.name,
            cwd.to_string_lossy(),
            server.config_hash
        )
    }

    pub fn is_approved(&self, server: &ServerConfig, cwd: &Path) -> bool {
        self.approved
            .lock()
            .unwrap()
            .contains(&Self::key(server, cwd))
    }

    pub fn mark_approved(&self, server: &ServerConfig, cwd: &Path) {
        self.approved.lock().unwrap().insert(Self::key(server, cwd));
    }

    /// Kill cached clients whose key is not in `active` (config
    /// changed, project untrusted/removed).
    pub async fn prune(&self, active: &HashSet<String>) {
        let stale: Vec<Arc<tokio::sync::Mutex<Conn>>> = {
            let mut clients = self.clients.lock().unwrap();
            let keys: Vec<String> = clients
                .keys()
                .filter(|k| !active.contains(*k))
                .cloned()
                .collect();
            keys.into_iter()
                .filter_map(|k| clients.remove(&k))
                .collect()
        };
        // Idle servers (>30 min unused) are shut down too; they
        // respawn lazily on the next list/call.
        let idle: Vec<Arc<tokio::sync::Mutex<Conn>>> = {
            let mut clients = self.clients.lock().unwrap();
            let mut keys = Vec::new();
            for (key, conn) in clients.iter() {
                if let Ok(conn) = conn.try_lock() {
                    if conn.last_used.elapsed() > std::time::Duration::from_secs(30 * 60) {
                        keys.push(key.clone());
                    }
                }
            }
            keys.into_iter()
                .filter_map(|k| clients.remove(&k))
                .collect()
        };
        for client in idle {
            client.lock().await.shutdown().await;
        }
        for client in stale {
            client.lock().await.shutdown().await;
        }
    }

    pub fn active_key(server: &ServerConfig, cwd: &Path) -> String {
        Self::key(server, cwd)
    }

    async fn client(
        &self,
        server: &ServerConfig,
        cwd: &Path,
    ) -> Result<Arc<tokio::sync::Mutex<Conn>>, String> {
        let key = Self::key(server, cwd);
        if let Some(existing) = self.clients.lock().unwrap().get(&key) {
            return Ok(existing.clone());
        }
        if let Some(url) = &server.url {
            let mut conn = Conn {
                kind: ConnKind::Http(HttpConn {
                    url: url.clone(),
                    headers: server.headers.clone(),
                    session_id: None,
                    next_id: 0,
                }),
                tools: None,
                last_used: std::time::Instant::now(),
            };
            conn.request(
                "initialize",
                serde_json::json!({
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "agent-hands", "version": env!("CARGO_PKG_VERSION")}
                }),
                10,
            )
            .await
            .map_err(|e| format!("MCP server '{}' initialize failed: {e}", server.name))?;
            conn.notify("notifications/initialized").await;
            let arc = Arc::new(tokio::sync::Mutex::new(conn));
            self.clients.lock().unwrap().insert(key, arc.clone());
            return Ok(arc);
        }
        let workdir = server
            .cwd
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(|| cwd.to_path_buf());
        let mut cmd = tokio::process::Command::new(&server.command);
        cmd.args(&server.args)
            .current_dir(&workdir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        for (k, v) in &server.env {
            cmd.env(k, v);
        }
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Cannot start MCP server '{}': {e}", server.name))?;
        let stdin = child.stdin.take().ok_or("MCP server stdin unavailable")?;
        let stdout = child.stdout.take().ok_or("MCP server stdout unavailable")?;
        let mut client = Conn {
            kind: ConnKind::Stdio(Client {
                child,
                stdin,
                stdout: BufReader::new(stdout),
                next_id: 0,
            }),
            tools: None,
            last_used: std::time::Instant::now(),
        };
        client
            .request(
                "initialize",
                serde_json::json!({
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "agent-hands", "version": env!("CARGO_PKG_VERSION")}
                }),
                10,
            )
            .await
            .map_err(|e| format!("MCP server '{}' initialize failed: {e}", server.name))?;
        client.notify("notifications/initialized").await;
        let arc = Arc::new(tokio::sync::Mutex::new(client));
        self.clients.lock().unwrap().insert(key, arc.clone());
        Ok(arc)
    }

    pub async fn list_tools(
        &self,
        server: &ServerConfig,
        cwd: &Path,
    ) -> Result<Vec<serde_json::Value>, String> {
        let arc = self.client(server, cwd).await?;
        let mut client = arc.lock().await;
        client.last_used = std::time::Instant::now();
        if let Some(tools) = &client.tools {
            return Ok(tools.clone());
        }
        let result = client
            .request("tools/list", serde_json::json!({}), 10)
            .await?;
        let tools = result
            .get("tools")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        client.tools = Some(tools.clone());
        Ok(tools)
    }

    pub async fn call_tool(
        &self,
        server: &ServerConfig,
        cwd: &Path,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let arc = self.client(server, cwd).await?;
        let mut client = arc.lock().await;
        client.last_used = std::time::Instant::now();
        client
            .request(
                "tools/call",
                serde_json::json!({"name": tool, "arguments": args}),
                120,
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_merge_and_env_expansion() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.json");
        let project = dir.path().join("project.json");
        std::env::set_var("MDA_TEST_TOKEN", "secret-value");
        std::fs::write(
            &global,
            r#"{"mcpServers":{"db":{"command":"global-db"},"off":{"command":"x","disabled":true},"web":{"url":"https://example.com/mcp"}}}"#,
        )
        .unwrap();
        std::fs::write(
            &project,
            r#"{"mcpServers":{"db":{"command":"project-db","env":{"TOKEN":"${MDA_TEST_TOKEN}"}}}}"#,
        )
        .unwrap();
        let (g, err) = parse_config_file(&global, "global");
        assert!(err.is_none());
        assert_eq!(g.len(), 2); // disabled skipped, url server kept
        let (p, _) = parse_config_file(&project, "project");
        let merged = merge_servers(g, p);
        assert_eq!(merged.len(), 2);
        assert!(merged
            .iter()
            .any(|s| s.url.as_deref() == Some("https://example.com/mcp")));
        assert_eq!(merged[0].command, "project-db");
        assert_eq!(merged[0].scope, "project");
        assert_eq!(merged[0].env[0].1, "secret-value");
        // Broken file: error reported, no servers, no panic.
        let broken = dir.path().join("broken.json");
        std::fs::write(&broken, "{nope").unwrap();
        let (servers, err) = parse_config_file(&broken, "project");
        assert!(servers.is_empty() && err.is_some());
    }
}
