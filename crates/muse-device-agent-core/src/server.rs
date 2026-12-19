//! MCP Streamable-HTTP server bound to 127.0.0.1 only.
//! POST /mcp JSON-RPC (initialize, ping, tools/list, tools/call),
//! GET /health. Bearer auth, Host validation, no CORS.

use crate::device::{DeviceAgent, VERSION};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use std::sync::Arc;
use std::time::Instant;

pub fn tool_definitions() -> serde_json::Value {
    let obj = |props: serde_json::Value, required: serde_json::Value| serde_json::json!({"type":"object","properties":props,"required":required});
    serde_json::json!([
        {"name":"system_status","description":"Machine status: OS, CPU, RAM, disk, GPU, uptime, running jobs, permission mode","inputSchema":obj(serde_json::json!({}), serde_json::json!([]))},
        {"name":"list_projects","description":"List project folders on this device: registered projects plus folders discovered inside allowed roots, with git branch, AGENTS.md/MCP-config markers and MCP server names. Pick a project, then pass its id or path as cwd to other tools.","inputSchema":obj(serde_json::json!({}), serde_json::json!([]))},
        {"name":"get_project_context","description":"One read-only call to start work in a project: instruction files (global ~/.agents/AGENTS.md + project AGENTS.md/CLAUDE.md + nested), skill/agent/command metadata (name/description/path — read the file for the body), MCP servers visible at the cwd, and environment. Pass cwd as project id/name/path (argument or params.cwd).","inputSchema":obj(serde_json::json!({"cwd":{"type":"string"}}), serde_json::json!([]))},
        {"name":"run_command","description":"Run a short shell command inside allowed roots. Timeout + output cap. Use run_background for long work.","inputSchema":obj(serde_json::json!({"command":{"type":"string"},"cwd":{"type":"string"},"timeout_secs":{"type":"integer"}}), serde_json::json!(["command"]))},
        {"name":"run_background","description":"Start a long command as a background job; returns job_id immediately","inputSchema":obj(serde_json::json!({"command":{"type":"string"},"cwd":{"type":"string"},"idempotency_key":{"type":"string"}}), serde_json::json!(["command"]))},
        {"name":"get_job_output","description":"Get job status and log output from a byte offset","inputSchema":obj(serde_json::json!({"job_id":{"type":"string"},"offset":{"type":"integer"}}), serde_json::json!(["job_id"]))},
        {"name":"list_jobs","description":"List background jobs (newest first, paginated: limit default 50 max 200, offset, optional status filter; returns jobs,total,limit,offset,has_more)","inputSchema":obj(serde_json::json!({"limit":{"type":"integer","minimum":1,"maximum":200},"offset":{"type":"integer","minimum":0},"status":{"type":"string","enum":["running","done","failed","killed","interrupted"]}}), serde_json::json!([]))},
        {"name":"kill_job","description":"Kill a running background job (whole process tree)","inputSchema":obj(serde_json::json!({"job_id":{"type":"string"}}), serde_json::json!(["job_id"]))},
        {"name":"read_file","description":"Read a text file inside allowed roots (256KB cap). Optional offset (1-based line) + limit (lines) to read a slice; returns sha256, total_lines, line_ending.","inputSchema":obj(serde_json::json!({"path":{"type":"string"},"offset":{"type":"integer","minimum":1},"limit":{"type":"integer","minimum":1}}), serde_json::json!(["path"]))},
        {"name":"edit_file","description":"Edit ONE file by exact string replacement (Claude Code mechanism): old_string must occur exactly once unless replace_all=true. Optional expected_sha256 (from read_file) refuses stale edits; dry_run returns the diff without writing. Returns diff + edit_id for undo_edit. Edit many files via repeated calls or batch_call.","inputSchema":obj(serde_json::json!({"path":{"type":"string"},"old_string":{"type":"string"},"new_string":{"type":"string"},"replace_all":{"type":"boolean"},"expected_sha256":{"type":"string"},"dry_run":{"type":"boolean"}}), serde_json::json!(["path","old_string","new_string"]))},
        {"name":"undo_edit","description":"Restore the snapshot taken before an edit_file call (by edit_id). Refuses if the file changed again after that edit.","inputSchema":obj(serde_json::json!({"edit_id":{"type":"string"}}), serde_json::json!(["edit_id"]))},
        {"name":"write_file","description":"Write a text file inside allowed roots (5MB cap)","inputSchema":obj(serde_json::json!({"path":{"type":"string"},"content":{"type":"string"}}), serde_json::json!(["path","content"]))},
        {"name":"list_dir","description":"List a directory inside allowed roots","inputSchema":obj(serde_json::json!({"path":{"type":"string"}}), serde_json::json!([]))},
        {"name":"glob","description":"Find files matching a glob pattern (relative to allowed roots)","inputSchema":obj(serde_json::json!({"pattern":{"type":"string"}}), serde_json::json!(["pattern"]))},
        {"name":"grep","description":"Search text (substring or regex) in files inside allowed roots","inputSchema":obj(serde_json::json!({"query":{"type":"string"},"path":{"type":"string"},"regex":{"type":"boolean"}}), serde_json::json!(["query"]))},
        {"name":"upload_begin","description":"Begin or resume a chunked binary upload into allowed roots. Declare total_bytes and whole-file sha256; overwrite=false (default) refuses existing destinations, overwrite=true needs approval in Normal mode. Returns upload_id and missing chunk indexes.","inputSchema":obj(serde_json::json!({"path":{"type":"string"},"total_bytes":{"type":"integer","minimum":0,"maximum":4294967296u64},"sha256":{"type":"string"},"chunk_bytes":{"type":"integer","minimum":65536,"maximum":2097152},"overwrite":{"type":"boolean"},"upload_id":{"type":"string"}}), serde_json::json!(["path","total_bytes","sha256"]))},
        {"name":"upload_chunk","description":"Send one upload chunk as standard base64. Duplicate chunks with identical bytes are idempotent; conflicting bytes are rejected.","inputSchema":obj(serde_json::json!({"upload_id":{"type":"string"},"index":{"type":"integer","minimum":0},"offset":{"type":"integer","minimum":0},"data_base64":{"type":"string"},"chunk_sha256":{"type":"string"}}), serde_json::json!(["upload_id","index","data_base64"]))},
        {"name":"upload_status","description":"Upload progress: state, received/missing chunks and bytes.","inputSchema":obj(serde_json::json!({"upload_id":{"type":"string"}}), serde_json::json!(["upload_id"]))},
        {"name":"upload_complete","description":"Verify whole-file SHA-256 and atomically move the upload into place. Idempotent once completed.","inputSchema":obj(serde_json::json!({"upload_id":{"type":"string"}}), serde_json::json!(["upload_id"]))},
        {"name":"upload_abort","description":"Abort an upload and delete its temp file.","inputSchema":obj(serde_json::json!({"upload_id":{"type":"string"}}), serde_json::json!(["upload_id"]))},
        {"name":"batch_call","description":"Call several tools in one request (max 20, no nested batch). mode: sequential (default) or parallel; stop_on_error stops a sequential batch at the first failure. Each item passes the same allowed-roots guard and permission classifier as a solo call; sensitive items share one approval for the whole batch. Returns per-item ok/result or error.","inputSchema":obj(serde_json::json!({"calls":{"type":"array","items":{"type":"object","properties":{"tool":{"type":"string"},"arguments":{"type":"object"}},"required":["tool"]}},"mode":{"type":"string","enum":["sequential","parallel"]},"stop_on_error":{"type":"boolean"}}), serde_json::json!(["calls"]))},
        {"name":"file_link","description":"Get a chat-playable streaming link (GET /file, HTTP Range) for a file inside allowed roots. The URL carries the separate read-only file key, never the MCP API key; links do not expire and die when the file key is rotated in the UI.","inputSchema":obj(serde_json::json!({"path":{"type":"string"}}), serde_json::json!(["path"]))},
    ])
}

/// Tool names for the UI, derived from tool_definitions() so the MCP
/// screen and history filter never drift from the real tools/list.
pub fn tool_names() -> Vec<String> {
    tool_definitions()
        .as_array()
        .map(|tools| {
            tools
                .iter()
                .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// MCP protocol versions this server can speak, newest first.
/// Muse's custom-connector MCP client only accepts the 2025-* versions,
/// so echoing a fixed 2024-11-05 made initialize fail before any tool call.
const SUPPORTED_PROTOCOLS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

fn negotiate_protocol(requested: Option<&str>) -> &'static str {
    match requested {
        Some(v) => SUPPORTED_PROTOCOLS
            .iter()
            .copied()
            .find(|supported| *supported == v)
            .unwrap_or(SUPPORTED_PROTOCOLS[0]),
        None => SUPPORTED_PROTOCOLS[0],
    }
}

fn host_allowed(device: &DeviceAgent, headers: &HeaderMap) -> bool {
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    let host_only = host.split(':').next().unwrap_or("");
    if host_only == "127.0.0.1" || host_only == "localhost" {
        return true;
    }
    let configured = device.config().hostname.to_lowercase();
    !configured.is_empty() && host_only == configured
}

async fn health(State(device): State<Arc<DeviceAgent>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "muse-device-agent",
        "version": VERSION,
        "paused": device.paused.load(std::sync::atomic::Ordering::SeqCst),
    }))
}

async fn projects_get(
    State(device): State<Arc<DeviceAgent>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !host_allowed(&device, &headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error":"Host header not allowed"})),
        )
            .into_response();
    }
    let presented = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        });
    if let Err(code) = device.check_auth(presented) {
        let status = StatusCode::from_u16(code).unwrap_or(StatusCode::UNAUTHORIZED);
        return (
            status,
            Json(serde_json::json!({"error":"Invalid or missing API key"})),
        )
            .into_response();
    }
    Json(device.list_projects()).into_response()
}

async fn mcp_get() -> impl IntoResponse {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(
            serde_json::json!({"error":"SSE stream not offered; use POST /mcp (Streamable HTTP)"}),
        ),
    )
}

async fn mcp_post(
    State(device): State<Arc<DeviceAgent>>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    if !host_allowed(&device, &headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error":"Host header not allowed"})),
        )
            .into_response();
    }
    let presented = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        });
    if let Err(code) = device.check_auth(presented) {
        let status = StatusCode::from_u16(code).unwrap_or(StatusCode::UNAUTHORIZED);
        return (
            status,
            Json(serde_json::json!({"error": if code == 429 {"Too many auth failures; locked for 60s"} else {"Invalid or missing API key"}})),
        )
            .into_response();
    }

    let req: serde_json::Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return Json(serde_json::json!({
                "jsonrpc":"2.0","id":null,
                "error":{"code":-32700,"message":format!("Parse error: {e}")}
            }))
            .into_response()
        }
    };
    let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

    match method {
        "initialize" => {
            let requested = req
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(|v| v.as_str());
            Json(serde_json::json!({
                "jsonrpc":"2.0","id":id,
                "result":{
                    "protocolVersion":negotiate_protocol(requested),
                    "capabilities":{"tools":{}},
                    "serverInfo":{"name":"muse-device-agent","version":VERSION}
                }
            }))
            .into_response()
        }
        "notifications/initialized" | "notifications/cancelled" => {
            StatusCode::ACCEPTED.into_response()
        }
        "ping" => Json(serde_json::json!({"jsonrpc":"2.0","id":id,"result":{}})).into_response(),
        "tools/list" => {
            // params.cwd is a muse-device-agent extension: project
            // id/name/path selecting which project's MCP tools join
            // the built-ins. Absent = built-ins + global servers.
            let cwd = req
                .get("params")
                .and_then(|p| p.get("cwd"))
                .and_then(|v| v.as_str())
                .map(|c| c.to_string());
            match device.tools_list(cwd.as_deref()).await {
                Ok(result) => Json(serde_json::json!({
                    "jsonrpc":"2.0","id":id,"result":result
                }))
                .into_response(),
                Err(e) => Json(serde_json::json!({
                    "jsonrpc":"2.0","id":id,
                    "error":{"code":-32602,"message":e}
                }))
                .into_response(),
            }
        }
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_default();
            let name = params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let cwd = params
                .get("cwd")
                .and_then(|v| v.as_str())
                .map(|c| c.to_string());
            let started = Instant::now();
            let result = device
                .call_tool_with_cwd(&name, &args, cwd.as_deref())
                .await;
            let mut history_args = sanitize_history_args(&name, &args);
            if let (Some(cwd), Some(obj)) = (&cwd, history_args.as_object_mut()) {
                obj.insert("_cwd".into(), serde_json::Value::String(cwd.clone()));
            }
            let duration_ms = started.elapsed().as_millis() as u64;
            match result {
                Ok(mut value) => {
                    // Image results become a real MCP image content
                    // block; the base64 payload never enters history
                    // or structuredContent.
                    let image = value
                        .as_object_mut()
                        .and_then(|obj| obj.remove("_image"));
                    let output =
                        serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
                    device.record_history_output(
                        &name,
                        history_args.clone(),
                        duration_ms,
                        "ok",
                        "",
                        &output,
                    );
                    let mut content = vec![serde_json::json!({"type":"text","text":value.to_string()})];
                    if let Some(image) = image {
                        content.insert(0, serde_json::json!({
                            "type":"image",
                            "data":image["data"],
                            "mimeType":image["mimeType"],
                        }));
                    }
                    Json(serde_json::json!({
                        "jsonrpc":"2.0","id":id,
                        "result":{
                            "content":content,
                            "structuredContent":value,
                            "isError":false
                        }
                    }))
                    .into_response()
                }
                Err(e) => {
                    let status = if e.contains("PAUSED") {
                        "paused"
                    } else if e.contains("timed out") && e.contains("Approval") {
                        "approval_timeout"
                    } else if e.contains("Denied") || e.contains("Read-only") {
                        "denied"
                    } else {
                        "error"
                    };
                    device.record_history_output(&name, history_args, duration_ms, status, &e, &e);
                    Json(serde_json::json!({
                        "jsonrpc":"2.0","id":id,
                        "result":{
                            "content":[{"type":"text","text":e}],
                            "isError":true
                        }
                    }))
                    .into_response()
                }
            }
        }
        other => Json(serde_json::json!({
            "jsonrpc":"2.0","id":id,
            "error":{"code":-32601,"message":format!("Method not found: {other}")}
        }))
        .into_response(),
    }
}

/// History must never store upload payloads: replace base64 chunk
/// data with its length before recording.
fn sanitize_history_args(name: &str, args: &serde_json::Value) -> serde_json::Value {
    if name == "edit_file" {
        // Keep a short diff-sized trace, not whole old/new payloads.
        let mut clean = args.clone();
        if let Some(obj) = clean.as_object_mut() {
            for key in ["old_string", "new_string"] {
                if let Some(v) = obj.get(key).and_then(|v| v.as_str()) {
                    let short: String = v.chars().take(500).collect();
                    obj.insert(key.into(), serde_json::Value::String(short));
                }
            }
        }
        return clean;
    }
    if name != "upload_chunk" {
        return args.clone();
    }
    let mut clean = args.clone();
    if let Some(obj) = clean.as_object_mut() {
        if let Some(data) = obj.remove("data_base64") {
            let len = data.as_str().map(|s| s.len()).unwrap_or(0);
            obj.insert(
                "data_base64_len".into(),
                serde_json::Value::from(len as u64),
            );
        }
    }
    clean
}

#[derive(serde::Deserialize)]
struct FileQuery {
    path: Option<String>,
    key: Option<String>,
}

/// GET /file?path=<relative to allowed root>&key=<file key>
/// Read-only streaming for chat playback, same server/port/hostname
/// as MCP. Supports HTTP Range so video can seek. Wrong key is a
/// plain 401 with no detail; directories are never listed.
async fn file_get(
    State(device): State<Arc<DeviceAgent>>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<FileQuery>,
) -> impl IntoResponse {
    use axum::http::header;
    let started = Instant::now();
    let fail = |status: StatusCode, msg: &'static str| (status, msg).into_response();
    if !host_allowed(&device, &headers) {
        return fail(StatusCode::FORBIDDEN, "Host header not allowed");
    }
    if device.paused.load(std::sync::atomic::Ordering::SeqCst) {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "Paused");
    }
    if !device.check_file_key(q.key.as_deref()) {
        device.record_history(
            "file_get",
            serde_json::json!({"path": q.path.clone().unwrap_or_default()}),
            started.elapsed().as_millis() as u64,
            "auth_failure",
            "Invalid or missing file key",
        );
        return fail(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    let Some(rel) = q.path.filter(|p| !p.trim().is_empty()) else {
        return fail(StatusCode::BAD_REQUEST, "Missing path");
    };
    let cfg = device.config();
    let resolved = match crate::guard::resolve_in_roots(&cfg.allowed_roots, &rel) {
        Ok(p) => p,
        Err(_) => return fail(StatusCode::NOT_FOUND, "Not found"),
    };
    let meta = match std::fs::metadata(&resolved) {
        Ok(m) if m.is_file() => m,
        _ => return fail(StatusCode::NOT_FOUND, "Not found"),
    };
    let len = meta.len();
    let range_header = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let range = match crate::filestream::parse_range(range_header, len) {
        Ok(r) => r,
        Err(()) => {
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(header::CONTENT_RANGE, format!("bytes */{len}"))],
                "Range not satisfiable",
            )
                .into_response()
        }
    };
    let (start, end) = range.unwrap_or((0, len.saturating_sub(1)));
    let count = if len == 0 { 0 } else { end - start + 1 };
    let mut file = match tokio::fs::File::open(&resolved).await {
        Ok(f) => f,
        Err(_) => return fail(StatusCode::NOT_FOUND, "Not found"),
    };
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "Seek failed");
    }
    let stream = tokio_util::io::ReaderStream::new(file.take(count));
    let name = resolved
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let mime = crate::filestream::mime_for(&resolved);
    let status = if range.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    device.record_history_output(
        "file_get",
        serde_json::json!({"path": rel}),
        started.elapsed().as_millis() as u64,
        "ok",
        "",
        &format!(
            "{} {} {} bytes{}",
            status.as_u16(),
            mime,
            count,
            if range.is_some() {
                format!(" (range {start}-{end}/{len})")
            } else {
                String::new()
            }
        ),
    );
    let mut resp = axum::response::Response::new(axum::body::Body::from_stream(stream));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, mime.parse().unwrap());
    h.insert(header::CONTENT_LENGTH, count.into());
    h.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    if let Ok(v) = crate::filestream::content_disposition(&name).parse() {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    if range.is_some() {
        if let Ok(v) = format!("bytes {start}-{end}/{len}").parse() {
            h.insert(header::CONTENT_RANGE, v);
        }
    }
    resp
}

pub fn router(device: Arc<DeviceAgent>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/file", get(file_get))
        .route("/projects", get(projects_get))
        .route("/mcp", post(mcp_post).get(mcp_get))
        // A max-size 2 MiB chunk is ~2.8 MB of base64 plus JSON
        // overhead; axum's 2 MB default would reject it.
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(device)
}

/// Bind 127.0.0.1:<port> and serve in a background task.
/// Returns once bound (or records the bind error in server_status).
pub fn start(device: Arc<DeviceAgent>) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        crate::util::register_runtime_handle(handle);
    }
    let cfg = device.config();
    let port = cfg.port;
    let bind = cfg.bind_address.clone();
    crate::util::spawn_detached(async move {
        let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| [127, 0, 0, 1].into());
        let addr = std::net::SocketAddr::new(ip, port);
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                device.set_server_status(format!("listening on {bind}:{port}"));
                let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                device.set_server_shutdown(tx);
                let app = router(device.clone());
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;
                device.set_server_status("stopped".into());
            }
            Err(e) => {
                device.set_server_status(format!("bind {bind}:{port} failed: {e}"));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_names_match_definitions_for_ui() {
        let names = tool_names();
        assert_eq!(names.len(), 22);
        for expected in [
            "edit_file",
            "undo_edit",
            "file_link",
            "batch_call",
            "list_projects",
        ] {
            assert!(names.iter().any(|n| n == expected), "missing {expected}");
        }
    }

    #[test]
    fn protocol_negotiation_matches_muse_client() {
        // Muse's custom-connector MCP client accepts only these three.
        for v in ["2025-11-25", "2025-06-18", "2025-03-26"] {
            assert_eq!(negotiate_protocol(Some(v)), v);
        }
        // Older clients still get the version they asked for.
        assert_eq!(negotiate_protocol(Some("2024-11-05")), "2024-11-05");
        // Unknown or missing: offer our newest; client decides.
        assert_eq!(negotiate_protocol(Some("1999-01-01")), "2025-11-25");
        assert_eq!(negotiate_protocol(None), "2025-11-25");
    }

    #[tokio::test]
    async fn auth_and_pause() {
        let dir = tempfile::tempdir().unwrap();
        let device = DeviceAgent::new(dir.path().to_path_buf());
        let key = device.reveal_api_key();
        assert!(device.check_auth(Some(&key)).is_ok());
        assert_eq!(device.check_auth(Some("wrong")), Err(401));
        assert_eq!(device.check_auth(None), Err(401));
        for _ in 0..12 {
            let _ = device.check_auth(Some("wrong"));
        }
        assert_eq!(device.check_auth(Some(&key)), Err(429));
    }
}
