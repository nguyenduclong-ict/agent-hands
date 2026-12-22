//! MCP Streamable-HTTP server (agent-hands).
//! POST /mcp JSON-RPC (initialize, ping, tools/list, tools/call),
//! GET /health, GET /file, GET /projects, plus OAuth 2.1 for
//! Gemini web + ChatGPT plugins: discovery, DCR, /authorize, /token.
//! Bearer auth (API key or OAuth access token), Host validation.

use crate::cancellation::{ToolCallRegistration, CANCELLED_ERROR};
use crate::device::{DeviceAgent, PresentedToken, VERSION};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use std::sync::Arc;
use std::time::Instant;

const TODOS_UI_URI: &str = "ui://agent-hands/todos.html";
const TODOS_UI_HTML: &str = include_str!("../assets/todos.html");

struct ToolCallGuard {
    registration: Option<ToolCallRegistration>,
    device: Arc<DeviceAgent>,
    running_entry: crate::history::HistoryEntry,
    started: Instant,
    finished: bool,
}

impl ToolCallGuard {
    fn new(
        registration: Option<ToolCallRegistration>,
        device: Arc<DeviceAgent>,
        running_entry: crate::history::HistoryEntry,
    ) -> Self {
        Self {
            registration,
            device,
            running_entry,
            started: Instant::now(),
            finished: false,
        }
    }

    fn token(&self) -> Option<tokio_util::sync::CancellationToken> {
        self.registration.as_ref().map(ToolCallRegistration::token)
    }

    fn finish(&mut self, entry: crate::history::HistoryEntry) {
        if self.finished {
            return;
        }
        self.finished = true;
        if let Some(registration) = self.registration.as_mut() {
            registration.finish();
        }
        self.device.history.finish(entry);
    }
}

impl Drop for ToolCallGuard {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.registration.take();
        let mut entry = self.running_entry.clone();
        let finish_ts = crate::util::now_unix();
        entry.ts = finish_ts;
        entry.time = crate::util::fmt_ts(finish_ts);
        entry.duration_ms = self.started.elapsed().as_millis() as u64;
        entry.status = "cancelled".into();
        entry.detail = CANCELLED_ERROR.into();
        entry.output.clear();
        self.device.history.finish(entry);
    }
}

pub fn tool_definitions() -> serde_json::Value {
    let tool = |name: &str,
                description: &str,
                props: serde_json::Value,
                required: serde_json::Value,
                read_only: bool,
                destructive: bool,
                idempotent: bool| {
        serde_json::json!({
            "name": name,
            "description": description,
            "inputSchema": {"type":"object","properties":props,"required":required},
            "annotations": {
                "readOnlyHint": read_only,
                "destructiveHint": destructive,
                "idempotentHint": idempotent,
                "openWorldHint": false,
            },
        })
    };
    let mut tools = serde_json::json!([
        tool("system_status", "Machine status: OS, CPU, RAM, disk, GPU, uptime, running tasks, permission mode, default project", serde_json::json!({}), serde_json::json!([]), true, false, true),
        tool("list_projects", "List the registered project folders and default_project_id. Only folders the owner explicitly registered appear here; subfolders are not listed unless registered separately. Pass a project id/path as cwd to other tools; cwd-less calls land in the default project.", serde_json::json!({}), serde_json::json!([]), true, false, true),
        tool("get_project_context", "Start work in a project in one read-only call: instruction files, skill/agent/command metadata, MCP servers at the cwd, environment. cwd = project id/name/path (argument or params.cwd); absent = default project.", serde_json::json!({"cwd": {"type": "string"}}), serde_json::json!([]), true, false, true),
        tool("workspace_context", "Live workspace context for clients that cache initialize instructions: root, AGENTS.md/CLAUDE.md inlined (16 KB each), skill index. JSON ≤56 KB.", serde_json::json!({"cwd": {"type": "string"}}), serde_json::json!([]), true, false, true),
        tool("list_skills", "Skill index (name/description/path) for the cwd/default project, JSON ≤56 KB, overflow counted in omitted. Read a skill file for its body.", serde_json::json!({"cwd": {"type": "string"}}), serde_json::json!([]), true, false, true),
        tool("code_outline", "Deterministic symbol outline of a file or directory (Rust/TS/JS/Python/Go/C/C++/Java/Kotlin/C#/Swift/Ruby/PHP/Shell/Markdown): kind, name, signature, line range. Output ≤48 KB.", serde_json::json!({"path": {"type": "string"}, "max_depth": {"type": "integer", "minimum": 1, "maximum": 10}, "max_files": {"type": "integer", "minimum": 1, "maximum": 300}, "include_private": {"type": "boolean"}}), serde_json::json!(["path"]), true, false, true),
        tool("run_command", "Run a shell command inside allowed roots. Default: wait up to timeout_secs (default 60, max 600) and return output. With wait_ms_before_async: spawn as a task, wait that long, return finished output (promoted:false) or {task_id,status:running,promoted:true,output_so_far}; timeout_secs stays the hard deadline. is_daemon=true returns immediately. For required work, if promoted/running, immediately use manage_task action=wait before replying.", serde_json::json!({"command": {"type": "string"}, "cwd": {"type": "string"}, "timeout_secs": {"type": "integer"}, "wait_ms_before_async": {"type": "integer", "minimum": 0}, "is_daemon": {"type": "boolean"}, "idempotency_key": {"type": "string"}}), serde_json::json!(["command"]), false, true, false),
        tool("run_task", "Start a long command as a background task; returns task_id immediately. REQUIRED: for work that must be verified before replying, immediately call manage_task action=wait using that task_id. wait defaults to 30s, returns the current output snapshot, and may return wait_status=timeout while the task is still running. Do not report completion while status is running.", serde_json::json!({"command": {"type": "string"}, "cwd": {"type": "string"}, "timeout_secs": {"type": "integer"}, "idempotency_key": {"type": "string"}}), serde_json::json!(["command"]), false, true, false),
        tool("manage_task", "Manage background tasks. action=list discovers tasks (page_size defaults to 10, paged with page; optional status filter); action=wait is the only running-task observation mechanism and blocks server-side until terminal status or timeout; action=send_input writes stdin; action=kill terminates a task. After run_task, use wait for that returned task_id rather than repeatedly polling it.", serde_json::json!({"action": {"type": "string", "enum": ["list", "wait", "send_input", "kill"]}, "task_id": {"type": "string"}, "job_id": {"type": "string"}, "page": {"type": "integer", "minimum": 1, "default": 1}, "page_size": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10}, "status": {"type": "string", "enum": ["running", "done", "failed", "killed", "interrupted"]}, "input": {"type": "string"}, "close_stdin": {"type": "boolean"}, "wait_timeout_secs": {"type": "integer", "minimum": 1, "maximum": 3600, "default": 30}, "poll_interval_ms": {"type": "integer", "minimum": 100, "maximum": 10000}}), serde_json::json!(["action"]), false, true, false),
        tool("read_file", "Read a text file inside allowed roots (256 KB cap). Optional offset (1-based line) + limit; returns sha256, total_lines, line_ending. Images return an image content block.", serde_json::json!({"path": {"type": "string"}, "offset": {"type": "integer", "minimum": 1}, "limit": {"type": "integer", "minimum": 1}}), serde_json::json!(["path"]), true, false, true),
        tool("edit_file", "Edit ONE file by exact string replacement: old_string must occur once unless replace_all=true. expected_sha256 refuses stale edits; dry_run returns diff only. Returns diff + edit_id for undo_edit.", serde_json::json!({"path": {"type": "string"}, "old_string": {"type": "string"}, "new_string": {"type": "string"}, "replace_all": {"type": "boolean"}, "expected_sha256": {"type": "string"}, "dry_run": {"type": "boolean"}}), serde_json::json!(["path", "old_string", "new_string"]), false, true, false),
        tool("undo_edit", "Restore the snapshot taken before an edit_file call (by edit_id). Refuses if the file changed again after that edit.", serde_json::json!({"edit_id": {"type": "string"}}), serde_json::json!(["edit_id"]), false, true, false),
        tool("write_file", "Write a text file inside allowed roots (5 MB cap)", serde_json::json!({"path": {"type": "string"}, "content": {"type": "string"}}), serde_json::json!(["path", "content"]), false, true, true),
        tool("list_dir", "List a directory inside allowed roots (path defaults to cwd/default project)", serde_json::json!({"path": {"type": "string"}}), serde_json::json!([]), true, false, true),
        tool("glob", "Find files matching a glob pattern (relative to cwd/default project, else allowed roots)", serde_json::json!({"pattern": {"type": "string"}}), serde_json::json!(["pattern"]), true, false, true),
        tool("grep", "Search text (substring or regex) in files inside allowed roots", serde_json::json!({"query": {"type": "string"}, "path": {"type": "string"}, "regex": {"type": "boolean"}}), serde_json::json!(["query"]), true, false, true),
        tool("upload_begin", "Begin or resume a chunked binary upload into allowed roots. Declare total_bytes and whole-file sha256; overwrite=true needs approval in Normal mode.", serde_json::json!({"path": {"type": "string"}, "total_bytes": {"type": "integer", "minimum": 0, "maximum": 4294967296u64}, "sha256": {"type": "string"}, "chunk_bytes": {"type": "integer", "minimum": 65536, "maximum": 2097152}, "overwrite": {"type": "boolean"}, "upload_id": {"type": "string"}}), serde_json::json!(["path", "total_bytes", "sha256"]), false, false, true),
        tool("upload_chunk", "Send one upload chunk as standard base64. Identical duplicate chunks are idempotent.", serde_json::json!({"upload_id": {"type": "string"}, "index": {"type": "integer", "minimum": 0}, "offset": {"type": "integer", "minimum": 0}, "data_base64": {"type": "string"}, "chunk_sha256": {"type": "string"}}), serde_json::json!(["upload_id", "index", "data_base64"]), false, false, true),
        tool("upload_status", "Upload progress: state, received/missing chunks and bytes.", serde_json::json!({"upload_id": {"type": "string"}}), serde_json::json!(["upload_id"]), true, false, true),
        tool("upload_complete", "Verify whole-file SHA-256 and atomically move the upload into place. Idempotent once completed.", serde_json::json!({"upload_id": {"type": "string"}}), serde_json::json!(["upload_id"]), false, true, true),
        tool("upload_abort", "Abort an upload and delete its temp file.", serde_json::json!({"upload_id": {"type": "string"}}), serde_json::json!(["upload_id"]), false, true, true),
        tool("batch_call", "Call several tools in one request (max 20, no nested batch). mode sequential|parallel; stop_on_error for sequential. Same guard/classifier per item; sensitive items share one approval.", serde_json::json!({"calls": {"type": "array", "items": {"type": "object", "properties": {"tool": {"type": "string"}, "arguments": {"type": "object"}}, "required": ["tool"]}}, "mode": {"type": "string", "enum": ["sequential", "parallel"]}, "stop_on_error": {"type": "boolean"}}), serde_json::json!(["calls"]), false, true, false),
        tool("get_file_link", "Get a chat-playable streaming link (GET /file, HTTP Range) for a file inside allowed roots. URL carries the separate read-only file key, never the MCP API key.", serde_json::json!({"path": {"type": "string"}}), serde_json::json!(["path"]), true, false, true),
        tool("session_memory", "Per-client scratch memory (scope = your OAuth client / API key, 2 h idle TTL, 64 keys / 256 KB entry / 2 MB total): action get|set|delete|list|clear with key/value. ", serde_json::json!({"action": {"type": "string", "enum": ["get", "set", "delete", "list", "clear"]}, "key": {"type": "string"}, "value": {}}), serde_json::json!(["action"]), false, true, false),
        tool("create_todos", "Create a todo list. session_id is optional; if omitted, the server generates one and returns it. Preserve the returned session_id for subsequent update_todos/read_todos/delete_todos/render_todos calls. Each todo must be {done:boolean, value:string}. A supplied session_id must not already exist.", serde_json::json!({"session_id": {"type": "string", "maxLength": 128}, "todos": {"type": "array", "maxItems": 50, "items": {"type": "object", "properties": {"done": {"type": "boolean"}, "value": {"type": "string", "maxLength": 500}}, "required": ["done", "value"], "additionalProperties": false}}}), serde_json::json!(["todos"]), false, true, false),
        tool("update_todos", "Replace a todo list by session_id. session_id is required and must match an existing todo session. Each todo must be {done:boolean, value:string}.", serde_json::json!({"session_id": {"type": "string", "maxLength": 128}, "todos": {"type": "array", "maxItems": 50, "items": {"type": "object", "properties": {"done": {"type": "boolean"}, "value": {"type": "string", "maxLength": 500}}, "required": ["done", "value"], "additionalProperties": false}}}), serde_json::json!(["session_id", "todos"]), false, true, false),
        tool("read_todos", "Read a todo list by session_id. session_id is required and must match an existing todo session.", serde_json::json!({"session_id": {"type": "string", "maxLength": 128}}), serde_json::json!(["session_id"]), true, false, true),
        tool("delete_todos", "Delete a todo list by session_id. session_id is required and must match an existing todo session.", serde_json::json!({"session_id": {"type": "string", "maxLength": 128}}), serde_json::json!(["session_id"]), false, true, false),

    ]);
    if let Some(items) = tools.as_array_mut() {
        items.push(serde_json::json!({
            "name": "render_todos",
            "description": "Render a todo list for the user in ChatGPT. Call this proactively when a todo list is useful for showing current task progress. Use the same session_id returned by create_todos.",
            "inputSchema": {
                "type": "object",
                "properties": {"session_id": {"type": "string", "maxLength": 128}},
                "required": ["session_id"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "_meta": {
                "ui": {"resourceUri": "ui://agent-hands/todos.html"},
                "openai/outputTemplate": "ui://agent-hands/todos.html"
            }
        }));
    }
    tools
}

// ChatGPT MCP Apps resource for render_todos; clients without MCP Apps support ignore the UI metadata.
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

fn request_host(headers: &HeaderMap) -> String {
    headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase()
}

/// Public origin of this server: configured hostname wins, else the
/// (already host-guarded) Host header; localhost stays http.
fn origin(device: &DeviceAgent, headers: &HeaderMap) -> String {
    let configured = device.config().hostname.trim().to_lowercase();
    if !configured.is_empty() {
        return format!("https://{configured}");
    }
    let host = request_host(headers);
    let host_only = host.split(':').next().unwrap_or("");
    if host_only == "127.0.0.1" || host_only == "localhost" {
        format!("http://{host}")
    } else {
        format!("https://{host}")
    }
}

/// Split the Authorization header for the history diagnosis:
/// absent (discovery probe) vs present-but-not-Bearer vs a token.
/// The auth scheme is case-insensitive (RFC 7235).
fn bearer(headers: &HeaderMap) -> PresentedToken<'_> {
    let Some(value) = headers.get("authorization") else {
        return PresentedToken::Missing;
    };
    let Ok(value) = value.to_str() else {
        return PresentedToken::Malformed;
    };
    let (scheme, token) = match value.split_once(' ') {
        Some((scheme, token)) => (scheme, token.trim()),
        None => return PresentedToken::Malformed,
    };
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || token.contains(' ') {
        return PresentedToken::Malformed;
    }
    PresentedToken::Token(token)
}

/// 401/429 with the RFC 9728 pointer OAuth clients (Gemini/ChatGPT/Grok) need to
/// discover the authorization server.
fn auth_error(device: &DeviceAgent, headers: &HeaderMap, code: u16) -> axum::response::Response {
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::UNAUTHORIZED);
    let metadata = format!(
        "{}/.well-known/oauth-protected-resource",
        origin(device, headers)
    );
    (
        status,
        [(
            axum::http::header::WWW_AUTHENTICATE,
            format!("Bearer resource_metadata=\"{metadata}\""),
        )],
        Json(serde_json::json!({"error": if code == 429 {
            "Too many auth failures; locked for 60s"
        } else {
            "Invalid or missing API key / OAuth token"
        }})),
    )
        .into_response()
}

async fn health(State(device): State<Arc<DeviceAgent>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "agent-hands",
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
    let host = request_host(&headers);
    if let Err(code) = device.authenticate(bearer(&headers), Some(&host)) {
        return auth_error(&device, &headers, code);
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
    let host = request_host(&headers);
    let principal = match device.authenticate(bearer(&headers), Some(&host)) {
        Ok(principal) => principal,
        Err(code) => return auth_error(&device, &headers, code),
    };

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
            let origin = origin(&device, &headers);
            Json(serde_json::json!({
                "jsonrpc":"2.0","id":id,
                "result":{
                    "protocolVersion":negotiate_protocol(requested),
                    "capabilities":{"tools":{},"resources":{}},
                    "serverInfo":{
                        "name":"agent-hands",
                        "title":"agent-hands",
                        "version":VERSION,
                        "icons":[
                            {"src":format!("{origin}/icon.png"),"mimeType":"image/png","sizes":["32x32"]},
                            {"src":format!("{origin}/icon-128.png"),"mimeType":"image/png","sizes":["128x128"]},
                            {"src":format!("{origin}/icon-256.png"),"mimeType":"image/png","sizes":["256x256"]}
                        ]
                    },
                    "instructions": build_instructions(&device),
                }
            }))
            .into_response()
        }
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "notifications/cancelled" => {
            let request_id = req
                .get("params")
                .and_then(|params| params.get("requestId"))
                .cloned();
            if let Some(request_id) = request_id {
                device.cancellations.cancel(&principal, &request_id);
            }
            StatusCode::ACCEPTED.into_response()
        }
        "ping" => Json(serde_json::json!({"jsonrpc":"2.0","id":id,"result":{}})).into_response(),
        "tools/list" => {
            // params.cwd is a agent-hands extension: project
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
        "resources/list" => Json(serde_json::json!({
            "jsonrpc":"2.0","id":id,
            "result":{"resources":[{
                "uri":TODOS_UI_URI,
                "name":"todos",
                "title":"Todos",
                "description":"Simple todo list renderer for ChatGPT.",
                "mimeType":"text/html;profile=mcp-app"
            }]}
        }))
        .into_response(),
        "resources/templates/list" => Json(serde_json::json!({
            "jsonrpc":"2.0","id":id,"result":{"resourceTemplates":[]}
        }))
        .into_response(),
        "resources/read" => {
            let uri = req
                .get("params")
                .and_then(|p| p.get("uri"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if uri == TODOS_UI_URI {
                Json(serde_json::json!({
                    "jsonrpc":"2.0","id":id,
                    "result":{"contents":[{
                        "uri":TODOS_UI_URI,
                        "mimeType":"text/html;profile=mcp-app",
                        "text":TODOS_UI_HTML
                    }]}
                }))
                .into_response()
            } else {
                Json(serde_json::json!({
                    "jsonrpc":"2.0","id":id,
                    "error":{"code":-32002,"message":format!("Resource not found: {uri}")}
                }))
                .into_response()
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
            let start_ts = crate::util::now_unix();
            let (canonical, is_alias) = crate::device::canonical_tool_name(&name);
            let canonical = canonical.to_string();
            let mut history_args = sanitize_history_args(&canonical, &args);
            let deprecated_detail = if is_alias {
                format!("deprecated alias: {name}")
            } else {
                String::new()
            };
            if let (Some(cwd), Some(obj)) = (&cwd, history_args.as_object_mut()) {
                obj.insert("_cwd".into(), serde_json::Value::String(cwd.clone()));
            }
            let history_id = uuid::Uuid::new_v4().to_string();
            let running_entry = crate::history::HistoryEntry {
                id: history_id.clone(),
                ts: start_ts,
                time: crate::util::fmt_ts(start_ts),
                tool: canonical.clone(),
                args: history_args.clone(),
                duration_ms: 0,
                status: "running".into(),
                detail: deprecated_detail.clone(),
                output: String::new(),
                principal: principal.clone(),
            };
            device.history.start(running_entry.clone());
            let registration = if id.is_null() {
                None
            } else {
                Some(device.cancellations.register(&principal, &id))
            };
            let mut call_guard = ToolCallGuard::new(registration, device.clone(), running_entry);

            let result = if let Some(token) = call_guard.token() {
                device
                    .call_tool_with_cwd_principal_cancelable(
                        &name,
                        &args,
                        cwd.as_deref(),
                        &principal,
                        token,
                    )
                    .await
            } else {
                device
                    .call_tool_with_cwd_principal(&name, &args, cwd.as_deref(), &principal)
                    .await
            };
            let duration_ms = started.elapsed().as_millis() as u64;
            match result {
                Ok(mut value) => {
                    // Image results become a real MCP image content
                    // block; the base64 payload never enters history
                    // or structuredContent.
                    let image = value.as_object_mut().and_then(|obj| obj.remove("_image"));
                    let output =
                        serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
                    let finish_ts = crate::util::now_unix();
                    call_guard.finish(crate::history::HistoryEntry {
                        id: history_id.clone(),
                        ts: finish_ts,
                        time: crate::util::fmt_ts(finish_ts),
                        tool: canonical.clone(),
                        args: history_args.clone(),
                        duration_ms,
                        status: "ok".into(),
                        detail: deprecated_detail.clone(),
                        output: output.clone(),
                        principal: principal.clone(),
                    });
                    let mut content =
                        vec![serde_json::json!({"type":"text","text":value.to_string()})];
                    if let Some(image) = image {
                        content.insert(
                            0,
                            serde_json::json!({
                                "type":"image",
                                "data":image["data"],
                                "mimeType":image["mimeType"],
                            }),
                        );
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
                    let status = if e == CANCELLED_ERROR {
                        "cancelled"
                    } else if e.contains("PAUSED") {
                        "paused"
                    } else if e.contains("timed out") && e.contains("Approval") {
                        "approval_timeout"
                    } else if e.contains("Denied") || e.contains("Read-only") {
                        "denied"
                    } else {
                        "error"
                    };
                    let detail = if deprecated_detail.is_empty() {
                        e.clone()
                    } else {
                        format!("{deprecated_detail}; {e}")
                    };
                    let finish_ts = crate::util::now_unix();
                    call_guard.finish(crate::history::HistoryEntry {
                        id: history_id.clone(),
                        ts: finish_ts,
                        time: crate::util::fmt_ts(finish_ts),
                        tool: canonical.clone(),
                        args: history_args,
                        duration_ms,
                        status: status.into(),
                        detail,
                        output: e.clone(),
                        principal: principal.clone(),
                    });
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
    let mut clean = args.clone();
    let Some(obj) = clean.as_object_mut() else {
        return clean;
    };
    match name {
        "edit_file" => {
            for key in ["old_string", "new_string"] {
                if let Some(v) = obj.get(key).and_then(|v| v.as_str()) {
                    let short: String = v.chars().take(500).collect();
                    obj.insert(key.into(), serde_json::Value::String(short));
                }
            }
        }
        "upload_chunk" => {
            if let Some(data) = obj.remove("data_base64") {
                let len = data.as_str().map(|s| s.len()).unwrap_or(0);
                obj.insert("data_base64_len".into(), serde_json::json!(len));
            }
        }
        "manage_task" => {
            // send_input content can be a password prompt answer:
            // history keeps only its length.
            if let Some(input) = obj.remove("input") {
                let len = input.as_str().map(|s| s.len()).unwrap_or(0);
                obj.insert("input_len".into(), serde_json::json!(len));
            }
        }
        "session_memory" => {
            if let Some(value) = obj.remove("value") {
                obj.insert(
                    "value_len".into(),
                    serde_json::json!(value.to_string().len()),
                );
            }
        }
        "batch_call" => {
            if let Some(calls) = obj.get_mut("calls").and_then(|v| v.as_array_mut()) {
                for call in calls.iter_mut() {
                    let tool = call
                        .get("tool")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let (canonical, _) = crate::device::canonical_tool_name(&tool);
                    if let Some(arguments) = call.get_mut("arguments") {
                        *arguments = sanitize_history_args(canonical, arguments);
                    }
                }
            }
        }
        _ => {}
    }
    clean
}

/// initialize instructions (≤8 KB): tool guide + default project +
/// its AGENTS.md/CLAUDE.md + skill index. Clients that cache this
/// (Gemini web) can refresh live state via workspace_context.
fn build_instructions(device: &DeviceAgent) -> String {
    let cfg = device.config();
    let mut text = String::from(
        "agent-hands gives you hands on the owner's machine: files and commands inside allowed roots, gated by the permission mode set in the app (sensitive actions may ask the owner to approve). Start with workspace_context or get_project_context; cwd-less calls land in the default project. For user-facing task tracking, use create_todos/update_todos/read_todos/delete_todos with the returned session_id. In ChatGPT, call render_todos proactively when showing the current todo status would help the user. For required background work, immediately call manage_task action=wait after run_task; wait defaults to 30s and returns the current output snapshot even on timeout, so do not poll status/output repeatedly. If wait returns wait_status=timeout, the task is still running; call wait again only when you need to continue waiting. Never report completion while it is running.\n",
    );
    if let Ok(Some(cwd)) = crate::projects::resolve_cwd_or_default(&cfg, None) {
        text.push_str(&format!("Default project folder: {}\n", cwd.display()));
        let project = crate::projects::project_for_cwd(&cfg, &cwd);
        let ctx =
            crate::context::workspace_context(&cwd, project.map(|p| std::path::Path::new(&p.path)));
        if let Some(files) = ctx["convention_files"].as_array() {
            for file in files {
                if let (Some(name), Some(content)) =
                    (file["name"].as_str(), file["content"].as_str())
                {
                    text.push_str(&format!("\n--- {name} ---\n{content}\n"));
                }
            }
        }
        if let Some(skills) = ctx["skills"].as_array() {
            if !skills.is_empty() {
                text.push_str("\nSkills (read the file for the body):\n");
                for skill in skills {
                    text.push_str(&format!(
                        "- {}: {} ({})\n",
                        skill["name"].as_str().unwrap_or(""),
                        skill["description"].as_str().unwrap_or(""),
                        skill["path"].as_str().unwrap_or("")
                    ));
                }
            }
        }
    }
    if text.len() > 8 * 1024 {
        let mut cut = 8 * 1024;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    text
}

// ---- OAuth 2.1 (Gemini / ChatGPT / Grok connectors) ------------------

async fn oauth_protected_resource(
    State(device): State<Arc<DeviceAgent>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !host_allowed(&device, &headers) {
        return (StatusCode::FORBIDDEN, "Host header not allowed").into_response();
    }
    let origin = origin(&device, &headers);
    Json(serde_json::json!({
        "resource": format!("{origin}/mcp"),
        "resource_name": "agent-hands",
        "authorization_servers": [origin],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp"],
    }))
    .into_response()
}

async fn oauth_authorization_server(
    State(device): State<Arc<DeviceAgent>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !host_allowed(&device, &headers) {
        return (StatusCode::FORBIDDEN, "Host header not allowed").into_response();
    }
    let origin = origin(&device, &headers);
    Json(serde_json::json!({
        "issuer": origin,
        "logo_uri": format!("{origin}/icon-256.png"),
        "authorization_response_iss_parameter_supported": true,
        "authorization_endpoint": format!("{origin}/authorize"),
        "token_endpoint": format!("{origin}/token"),
        "registration_endpoint": format!("{origin}/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        "scopes_supported": ["mcp"],
    }))
    .into_response()
}

/// Record an OAuth failure in local history with its sanitized
/// diagnosis (`oauth_register_failure: invalid_redirect_uri
/// host=… path=…`) so a screenshot of the history tab is enough
/// to tell tunnel timeouts from metadata rejections. The detail
/// is built in oauth.rs and never contains secret/code/token/
/// password values.
fn record_oauth_failure(device: &DeviceAgent, kind: &str, detail: &str) {
    device.record_history_output_principal(
        "auth",
        serde_json::json!({}),
        0,
        "auth_failure",
        &format!("{kind}: {detail}"),
        "",
        "unknown",
    );
}

async fn oauth_register(
    State(device): State<Arc<DeviceAgent>>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    if !host_allowed(&device, &headers) {
        return (StatusCode::FORBIDDEN, "Host header not allowed").into_response();
    }
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
    let origins = device.config().oauth_extra_redirect_origins;
    match device.oauth.register_with_origins(&parsed, &origins) {
        Ok(value) => (StatusCode::CREATED, Json(value)).into_response(),
        Err(e) => {
            record_oauth_failure(
                &device,
                "oauth_register_failure",
                e.history.as_deref().unwrap_or(e.error),
            );
            let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST);
            (status, Json(e.to_json())).into_response()
        }
    }
}

fn authorize_params(
    query: &std::collections::HashMap<String, String>,
) -> std::collections::HashMap<String, String> {
    query.clone()
}

async fn oauth_authorize_get(
    State(device): State<Arc<DeviceAgent>>,
    headers: HeaderMap,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    if !host_allowed(&device, &headers) {
        return (StatusCode::FORBIDDEN, "Host header not allowed").into_response();
    }
    let issuer = origin(&device, &headers);
    let resource = format!("{issuer}/mcp");
    match device
        .oauth
        .validate_authorize(&authorize_params(&params), &resource, &issuer)
    {
        Ok(req) => {
            let pairing_id = device.oauth.create_pairing(req.clone());
            (
                StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                crate::oauth::authorize_page(&req, &pairing_id, None),
            )
                .into_response()
        }
        Err(failure) => {
            record_oauth_failure(&device, "oauth_authorize_failure", &failure.history);
            if failure.status == 302 {
                (
                    StatusCode::FOUND,
                    [(axum::http::header::LOCATION, failure.body)],
                    "",
                )
                    .into_response()
            } else {
                (
                    StatusCode::from_u16(failure.status).unwrap_or(StatusCode::BAD_REQUEST),
                    [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    failure.body,
                )
                    .into_response()
            }
        }
    }
}

async fn oauth_authorize_post(
    State(device): State<Arc<DeviceAgent>>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    if !host_allowed(&device, &headers) {
        return (StatusCode::FORBIDDEN, "Host header not allowed").into_response();
    }
    let form = crate::oauth::parse_form(&body);
    // The approve form carries the validated fields; re-validate
    // exactly like the GET so a tampered POST cannot skip checks.
    let mut params = form.clone();
    params.insert("response_type".into(), "code".into());
    params.insert("code_challenge_method".into(), "S256".into());
    if let Some(challenge) = form.get("code_challenge") {
        params.insert("code_challenge".into(), challenge.clone());
    }
    let issuer = origin(&device, &headers);
    let resource = format!("{issuer}/mcp");
    let req = match device.oauth.validate_authorize(&params, &resource, &issuer) {
        Ok(req) => req,
        Err(failure) => {
            record_oauth_failure(&device, "oauth_authorize_failure", &failure.history);
            if failure.status == 302 {
                return (
                    StatusCode::FOUND,
                    [(axum::http::header::LOCATION, failure.body)],
                    "",
                )
                    .into_response();
            }
            return (
                StatusCode::from_u16(failure.status).unwrap_or(StatusCode::BAD_REQUEST),
                [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                failure.body,
            )
                .into_response();
        }
    };
    let pairing_id = form.get("pairing_id").cloned().unwrap_or_default();
    let pairing_code = form.get("pairing_code").cloned().unwrap_or_default();
    match device.oauth.approve(&req, &pairing_id, &pairing_code) {
        Ok(url) => (StatusCode::FOUND, [(axum::http::header::LOCATION, url)], "").into_response(),
        Err(e) => {
            record_oauth_failure(
                &device,
                "oauth_authorize_failure",
                e.history.as_deref().unwrap_or(e.error),
            );
            let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::UNAUTHORIZED);
            (
                status,
                [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                crate::oauth::authorize_page(
                    &req,
                    &pairing_id,
                    Some("Mã ghép nối chưa đúng hoặc đã hết hạn. Xem mã trong app agent-hands, tab Kết nối; nếu mã đã bị hủy, hãy kết nối lại trong Gemini/ChatGPT/Grok."),
                ),
            )
                .into_response()
        }
    }
}

async fn oauth_token(
    State(device): State<Arc<DeviceAgent>>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    if !host_allowed(&device, &headers) {
        return (StatusCode::FORBIDDEN, "Host header not allowed").into_response();
    }
    let form = crate::oauth::parse_form(&body);
    let basic = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Basic ")
                .or_else(|| v.strip_prefix("basic "))
        })
        .and_then(crate::oauth::base64_decode)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| {
            text.split_once(':')
                .map(|(id, secret)| (id.to_string(), secret.to_string()))
        });
    match device.oauth.token(&form, basic) {
        Ok(value) => Json(value).into_response(),
        Err(e) => {
            record_oauth_failure(
                &device,
                "oauth_token_failure",
                e.history.as_deref().unwrap_or(e.error),
            );
            let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST);
            (status, Json(e.to_json())).into_response()
        }
    }
}

async fn icon_png() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "image/png")],
        axum::body::Bytes::from_static(include_bytes!("../../../src-tauri/icons/32x32.png")),
    )
}

/// Larger variants for connector cards / OAuth logo (HiDPI).
async fn icon_128_png() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "image/png")],
        axum::body::Bytes::from_static(include_bytes!("../../../src-tauri/icons/128x128.png")),
    )
}

async fn icon_256_png() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "image/png")],
        axum::body::Bytes::from_static(include_bytes!("../../../src-tauri/icons/128x128@2x.png")),
    )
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
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth_protected_resource),
        )
        // RFC 9728 path-suffixed variant clients derive from the
        // resource URL https://host/mcp.
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth_protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth_authorization_server),
        )
        .route(
            "/.well-known/oauth-authorization-server/mcp",
            get(oauth_authorization_server),
        )
        // Some clients fall back to OIDC discovery; serve the same
        // authorization-server metadata.
        .route(
            "/.well-known/openid-configuration",
            get(oauth_authorization_server),
        )
        .route("/register", post(oauth_register))
        .route(
            "/authorize",
            get(oauth_authorize_get).post(oauth_authorize_post),
        )
        .route("/token", post(oauth_token))
        .route("/icon.png", get(icon_png))
        .route("/icon-128.png", get(icon_128_png))
        .route("/icon-256.png", get(icon_256_png))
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
        assert_eq!(names.len(), 32);
        for expected in [
            "system_status",
            "list_projects",
            "get_project_context",
            "workspace_context",
            "list_skills",
            "code_outline",
            "run_command",
            "run_task",
            "manage_task",
            "read_file",
            "edit_file",
            "undo_edit",
            "write_file",
            "list_dir",
            "glob",
            "grep",
            "upload_begin",
            "upload_chunk",
            "upload_status",
            "upload_complete",
            "upload_abort",
            "batch_call",
            "get_file_link",
            "session_memory",
            "create_todos",
            "update_todos",
            "read_todos",
            "delete_todos",
            "render_todos",
        ] {
            assert!(names.iter().any(|n| n == expected), "missing {expected}");
        }
        for alias in [
            "run_background",
            "file_link",
            "list_jobs",
            "get_job_output",
            "kill_job",
        ] {
            assert!(!names.iter().any(|n| n == alias), "alias leaked: {alias}");
        }
        // Every tool carries annotations.
        for tool in tool_definitions().as_array().unwrap() {
            assert!(tool["annotations"]["readOnlyHint"].is_boolean(), "{tool}");
            assert!(
                tool["annotations"]["destructiveHint"].is_boolean(),
                "{tool}"
            );
        }
    }

    #[test]
    fn chatgpt_todo_ui_tool_is_registered() {
        let tools = tool_definitions();
        let arr = tools.as_array().unwrap();
        let render = arr
            .iter()
            .find(|tool| tool["name"] == "render_todos")
            .expect("render_todos must be registered");
        assert_eq!(render["_meta"]["ui"]["resourceUri"], TODOS_UI_URI);
        assert_eq!(render["_meta"]["openai/outputTemplate"], TODOS_UI_URI);
        assert_eq!(render["inputSchema"]["required"][0], "session_id");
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

        // Discovery probes (missing/malformed Authorization) never
        // feed the brute-force bucket: 15 of each, no lockout.
        for _ in 0..15 {
            assert_eq!(
                device.authenticate(PresentedToken::Missing, Some("host.example.com")),
                Err(401)
            );
            assert_eq!(
                device.authenticate(PresentedToken::Malformed, Some("host.example.com")),
                Err(401)
            );
        }
        assert!(device.check_auth(Some(&key)).is_ok());

        // 10 wrong tokens in 60 s lock wrong tokens out (429)…
        for _ in 0..10 {
            assert_eq!(device.check_auth(Some("wrong")), Err(401));
        }
        assert_eq!(device.check_auth(Some("wrong")), Err(429));
        // …but a correct credential always passes while locked and
        // clears the bucket, so the next wrong token is a plain 401.
        assert!(device.check_auth(Some(&key)).is_ok());
        assert_eq!(device.check_auth(Some("wrong")), Err(401));

        // History carries the classified reason, never the token.
        let details: Vec<String> = device
            .history
            .list(100)
            .into_iter()
            .filter(|e| e.status == "auth_failure")
            .map(|e| e.detail)
            .collect();
        for reason in [
            "auth_failure: missing_token",
            "auth_failure: malformed_bearer",
            "auth_failure: unknown_token",
            "auth_failure: unknown_token (locked, 429)",
        ] {
            assert!(
                details.iter().any(|d| d == reason),
                "missing history reason {reason}: {details:?}"
            );
        }
        assert!(
            details.iter().all(|d| !d.contains("wrong")),
            "token value must never reach history: {details:?}"
        );
    }

    #[test]
    fn bearer_header_classification() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer(&headers), PresentedToken::Missing);
        headers.insert("authorization", "Basic abc".parse().unwrap());
        assert_eq!(bearer(&headers), PresentedToken::Malformed);
        headers.insert("authorization", "Bearer".parse().unwrap());
        assert_eq!(bearer(&headers), PresentedToken::Malformed);
        headers.insert("authorization", "Bearer ".parse().unwrap());
        assert_eq!(bearer(&headers), PresentedToken::Malformed);
        headers.insert("authorization", "Bearer tok en".parse().unwrap());
        assert_eq!(bearer(&headers), PresentedToken::Malformed);
        headers.insert("authorization", "bearer tok123".parse().unwrap());
        assert_eq!(bearer(&headers), PresentedToken::Token("tok123"));
        headers.insert("authorization", "BEARER tok123".parse().unwrap());
        assert_eq!(bearer(&headers), PresentedToken::Token("tok123"));
    }
}
