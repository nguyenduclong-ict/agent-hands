//! Code Mode (`execute` / `poll_execution` / `cancel_execution`).
//!
//! Engine choice (Phase 0 spike, 2026-12-21): **Rhai** — pure Rust,
//! small binary cost, `Engine::new_raw()` registers no filesystem
//! module resolver, and with the `no_module` + `no_time` features a
//! script has no import, no fs, no network, no clock/sleep. Boa would
//! need deep async host integration for `gather`; deno_core drags in
//! V8 (tens of MB, heavy Windows build). Scripts therefore use Rhai
//! syntax, documented in the tool description:
//!
//! ```rhai
//! let r = tools.read_file(#{path: "src/lib.rs"});
//! let both = tools.gather([
//!     #{tool: "grep", arguments: #{query: "TODO"}},
//!     #{tool: "list_dir", arguments: #{path: "src"}},
//! ]);
//! mem.set("seen", r.content.len);
//! log("done");
//! #{files: both.len}
//! ```
//!
//! Every `tools.*` call goes through the exact same dispatch as a
//! normal MCP tool call (allowed-roots guard, permission classifier,
//! UI approval) — Code Mode cannot bypass approvals.

use rhai::packages::{Package, StandardPackage};
use rhai::{Array, Dynamic, Engine, EvalAltResult, Map, Scope};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_TOOL_CALLS: usize = 64;
pub const MAX_GATHER: usize = 8;
pub const MAX_CONCURRENT: usize = 6;
pub const TIMEOUT_SECS: u64 = 120;
pub const MAX_MEM_OPS: usize = 256;
const LOG_CAP: usize = 8 * 1024;
const RESULT_CAP: usize = 24 * 1024;
const ERROR_CAP: usize = 4 * 1024;
const MAX_RETAINED_PER_PRINCIPAL: usize = 32;

/// Tools a script may call. execute/poll/cancel/batch_call are
/// excluded (no recursion, caps stay countable).
pub const SCRIPT_TOOLS: [&str; 29] = [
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
    "get_file_link",
    "session_memory",
    "create_todos",
    "update_todos",
    "read_todos",
    "delete_todos",
    "render_todos",
    "activity_phase",
];

/// Synchronous tool runner supplied by DeviceAgent: runs one tool
/// through the normal dispatch and blocks the calling thread.
pub type ToolRunner =
    Arc<dyn Fn(&str, &serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync>;

struct ExecContext {
    runner: ToolRunner,
    sessions: Arc<crate::session::SessionStore>,
    principal: String,
    tool_calls: Arc<AtomicUsize>,
    mem_ops: AtomicUsize,
    cancelled: Arc<AtomicBool>,
    logs: Arc<Mutex<String>>,
    write_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl ExecContext {
    fn check_live(&self) -> Result<(), String> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err("execution cancelled".into());
        }
        Ok(())
    }

    fn call_tool(&self, name: &str, args: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.check_live()?;
        if !SCRIPT_TOOLS.contains(&name) {
            return Err(format!(
                "Tool {name} is not available inside execute (no execute/batch recursion)"
            ));
        }
        let count = self.tool_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if count > MAX_TOOL_CALLS {
            return Err(format!("execute tool-call cap exceeded ({MAX_TOOL_CALLS})"));
        }
        // Serialize writes to the same path so gather() cannot race
        // two writers onto one file.
        if let Some(target) = write_target(name, args) {
            let lock = {
                let mut locks = self.write_locks.lock().unwrap();
                locks
                    .entry(target)
                    .or_insert_with(|| Arc::new(Mutex::new(())))
                    .clone()
            };
            let _guard = lock.lock().unwrap();
            return (self.runner)(name, args);
        }
        let result = (self.runner)(name, args);
        result
    }

    fn gather(&self, calls: Vec<(String, serde_json::Value)>) -> Result<serde_json::Value, String> {
        if calls.len() > MAX_GATHER {
            return Err(format!("gather allows at most {MAX_GATHER} parallel calls"));
        }
        self.check_live()?;
        let handles = calls;
        // Pre-count + duplicate-write serialization is handled by
        // running same-target writes sequentially: partition into
        // waves where no wave contains two writes to one path.
        let mut results: Vec<Option<serde_json::Value>> = vec![None; handles.len()];
        let mut remaining: Vec<usize> = (0..handles.len()).collect();
        while !remaining.is_empty() {
            let mut wave: Vec<usize> = Vec::new();
            let mut wave_targets: Vec<String> = Vec::new();
            let mut deferred: Vec<usize> = Vec::new();
            for idx in remaining {
                let (name, args) = &handles[idx];
                match write_target(name, args) {
                    Some(target) if wave_targets.contains(&target) => deferred.push(idx),
                    Some(target) => {
                        wave_targets.push(target);
                        wave.push(idx);
                    }
                    None => wave.push(idx),
                }
            }
            remaining = deferred;
            let mut threads = Vec::new();
            for idx in wave {
                let (name, args) = handles[idx].clone();
                let runner = self.runner.clone();
                let cancelled = self.cancelled.clone();
                // Count against the shared cap before spawning.
                let count = self.tool_calls.fetch_add(1, Ordering::SeqCst) + 1;
                threads.push(std::thread::spawn(move || {
                    let outcome = if cancelled.load(Ordering::SeqCst) {
                        Err("execution cancelled".to_string())
                    } else if !SCRIPT_TOOLS.contains(&name.as_str()) {
                        Err(format!("Tool {name} is not available inside execute"))
                    } else if count > MAX_TOOL_CALLS {
                        Err(format!("execute tool-call cap exceeded ({MAX_TOOL_CALLS})"))
                    } else {
                        runner(&name, &args)
                    };
                    (idx, outcome)
                }));
            }
            for thread in threads {
                match thread.join() {
                    Ok((idx, Ok(value))) => {
                        results[idx] = Some(serde_json::json!({"ok": true, "result": value}));
                    }
                    Ok((idx, Err(e))) => {
                        results[idx] = Some(serde_json::json!({"ok": false, "error": e}));
                    }
                    Err(_) => {
                        return Err("gather worker thread panicked".into());
                    }
                }
            }
        }
        Ok(serde_json::Value::Array(
            results.into_iter().map(|r| r.unwrap_or_default()).collect(),
        ))
    }

    fn mem_op(&self) -> Result<(), String> {
        let count = self.mem_ops.fetch_add(1, Ordering::SeqCst) + 1;
        if count > MAX_MEM_OPS {
            return Err(format!("execute mem.* cap exceeded ({MAX_MEM_OPS})"));
        }
        Ok(())
    }

    fn log(&self, text: &str) {
        let mut logs = self.logs.lock().unwrap();
        if logs.len() < LOG_CAP {
            logs.push_str(text);
            logs.push('\n');
            if logs.len() > LOG_CAP {
                let mut cut = LOG_CAP;
                while !logs.is_char_boundary(cut) {
                    cut -= 1;
                }
                logs.truncate(cut);
                logs.push_str("\n…[logs truncated]");
            }
        }
    }
}

fn write_target(name: &str, args: &serde_json::Value) -> Option<String> {
    if matches!(
        name,
        "write_file" | "edit_file" | "undo_edit" | "upload_begin" | "upload_complete"
    ) {
        args.get("path")
            .and_then(|v| v.as_str())
            .map(|p| p.to_lowercase())
    } else {
        None
    }
}

#[derive(Clone)]
struct Tools {
    ctx: Arc<ExecContext>,
}

#[derive(Clone)]
struct Mem {
    ctx: Arc<ExecContext>,
}

fn json_to_dynamic(value: &serde_json::Value) -> Dynamic {
    match value {
        serde_json::Value::Null => Dynamic::UNIT,
        serde_json::Value::Bool(b) => Dynamic::from_bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Dynamic::from_int(i)
            } else if let Some(f) = n.as_f64() {
                Dynamic::from_float(f)
            } else {
                Dynamic::from_int(0)
            }
        }
        serde_json::Value::String(s) => Dynamic::from(s.clone()),
        serde_json::Value::Array(items) => {
            Dynamic::from_array(items.iter().map(json_to_dynamic).collect())
        }
        serde_json::Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(k.clone().into(), json_to_dynamic(v));
            }
            Dynamic::from_map(out)
        }
    }
}

fn dynamic_to_json(value: &Dynamic) -> serde_json::Value {
    if value.is_unit() {
        return serde_json::Value::Null;
    }
    if let Ok(b) = value.as_bool() {
        return serde_json::json!(b);
    }
    if let Ok(i) = value.as_int() {
        return serde_json::json!(i);
    }
    if let Ok(f) = value.as_float() {
        return serde_json::json!(f);
    }
    if let Some(s) = value.read_lock::<String>() {
        return serde_json::json!(s.clone());
    }
    if let Some(arr) = value.read_lock::<Array>() {
        return serde_json::Value::Array(arr.iter().map(dynamic_to_json).collect());
    }
    if let Some(map) = value.read_lock::<Map>() {
        let mut out = serde_json::Map::new();
        for (k, v) in map.iter() {
            out.insert(k.to_string(), dynamic_to_json(v));
        }
        return serde_json::Value::Object(out);
    }
    serde_json::json!(value.to_string())
}

fn map_to_json(map: &Map) -> serde_json::Value {
    dynamic_to_json(&Dynamic::from_map(map.clone()))
}

fn build_engine(ctx: Arc<ExecContext>) -> Engine {
    let mut engine = Engine::new_raw();
    engine
        .disable_symbol("eval")
        .disable_symbol("import")
        .disable_symbol("export")
        .disable_symbol("sleep")
        .disable_symbol("timestamp")
        .set_max_operations(2_000_000)
        .set_max_call_levels(32)
        .set_max_expr_depths(64, 64)
        .set_max_string_size(1024 * 1024)
        .set_max_array_size(10_000)
        .set_max_map_size(10_000)
        .set_max_variables(1_000)
        .set_max_functions(200);
    engine.register_global_module(StandardPackage::new().as_shared_module());
    // LanguageCorePackage ships sleep(); shadow it with an error so
    // scripts cannot block a thread outside the timeout accounting.
    engine.register_fn("sleep", |_seconds: i64| -> Result<(), Box<EvalAltResult>> {
        Err("sleep is not available inside execute".into())
    });
    engine.register_fn("sleep", |_seconds: f64| -> Result<(), Box<EvalAltResult>> {
        Err("sleep is not available inside execute".into())
    });
    let cancelled = ctx.cancelled.clone();
    let deadline = Instant::now() + Duration::from_secs(TIMEOUT_SECS);
    engine.on_progress(move |_ops| {
        if cancelled.load(Ordering::SeqCst) {
            Some(Dynamic::from("execution cancelled"))
        } else if Instant::now() > deadline {
            Some(Dynamic::from("execution timed out after 120s"))
        } else {
            None
        }
    });
    let log_ctx = ctx.clone();
    engine.on_print(move |s| log_ctx.log(s));
    let log_ctx = ctx.clone();
    engine.on_debug(move |s, _src, _pos| log_ctx.log(s));

    engine.register_type_with_name::<Tools>("Tools");
    engine.register_type_with_name::<Mem>("Mem");
    for name in SCRIPT_TOOLS {
        engine.register_fn(
            name,
            move |tools: &mut Tools, args: Map| -> Result<Dynamic, Box<EvalAltResult>> {
                let json_args = map_to_json(&args);
                match tools.ctx.call_tool(name, &json_args) {
                    Ok(value) => Ok(json_to_dynamic(&value)),
                    Err(e) => Err(e.into()),
                }
            },
        );
        engine.register_fn(
            name,
            move |tools: &mut Tools| -> Result<Dynamic, Box<EvalAltResult>> {
                match tools.ctx.call_tool(name, &serde_json::json!({})) {
                    Ok(value) => Ok(json_to_dynamic(&value)),
                    Err(e) => Err(e.into()),
                }
            },
        );
    }
    engine.register_fn(
        "call",
        |tools: &mut Tools, name: &str, args: Map| -> Result<Dynamic, Box<EvalAltResult>> {
            let json_args = map_to_json(&args);
            match tools.ctx.call_tool(name, &json_args) {
                Ok(value) => Ok(json_to_dynamic(&value)),
                Err(e) => Err(e.into()),
            }
        },
    );
    engine.register_fn(
        "gather",
        |tools: &mut Tools, calls: Array| -> Result<Dynamic, Box<EvalAltResult>> {
            let mut parsed = Vec::new();
            for call in &calls {
                let json = dynamic_to_json(call);
                let name = json
                    .get("tool")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| -> Box<EvalAltResult> {
                        "gather items need #{tool: \"name\", arguments: #{...}}".into()
                    })?
                    .to_string();
                let args = json
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));
                parsed.push((name, args));
            }
            match tools.ctx.gather(parsed) {
                Ok(value) => Ok(json_to_dynamic(&value)),
                Err(e) => Err(e.into()),
            }
        },
    );
    engine.register_fn(
        "get",
        |mem: &mut Mem, key: &str| -> Result<Dynamic, Box<EvalAltResult>> {
            mem.ctx
                .mem_op()
                .map_err(|e| -> Box<EvalAltResult> { e.into() })?;
            Ok(mem
                .ctx
                .sessions
                .mem_get(&mem.ctx.principal, key)
                .map(|v| json_to_dynamic(&v))
                .unwrap_or(Dynamic::UNIT))
        },
    );
    engine.register_fn(
        "get",
        |mem: &mut Mem, key: &str, default: Dynamic| -> Result<Dynamic, Box<EvalAltResult>> {
            mem.ctx
                .mem_op()
                .map_err(|e| -> Box<EvalAltResult> { e.into() })?;
            Ok(mem
                .ctx
                .sessions
                .mem_get(&mem.ctx.principal, key)
                .map(|v| json_to_dynamic(&v))
                .unwrap_or(default))
        },
    );
    engine.register_fn(
        "set",
        |mem: &mut Mem, key: &str, value: Dynamic| -> Result<(), Box<EvalAltResult>> {
            mem.ctx
                .mem_op()
                .map_err(|e| -> Box<EvalAltResult> { e.into() })?;
            mem.ctx
                .sessions
                .mem_set(&mem.ctx.principal, key, dynamic_to_json(&value))
                .map_err(|e| -> Box<EvalAltResult> { e.into() })
        },
    );
    engine.register_fn(
        "has",
        |mem: &mut Mem, key: &str| -> Result<bool, Box<EvalAltResult>> {
            mem.ctx
                .mem_op()
                .map_err(|e| -> Box<EvalAltResult> { e.into() })?;
            Ok(mem.ctx.sessions.mem_get(&mem.ctx.principal, key).is_some())
        },
    );
    engine.register_fn(
        "delete",
        |mem: &mut Mem, key: &str| -> Result<bool, Box<EvalAltResult>> {
            mem.ctx
                .mem_op()
                .map_err(|e| -> Box<EvalAltResult> { e.into() })?;
            Ok(mem.ctx.sessions.mem_delete(&mem.ctx.principal, key))
        },
    );
    engine.register_fn(
        "keys",
        |mem: &mut Mem| -> Result<Array, Box<EvalAltResult>> {
            mem.ctx
                .mem_op()
                .map_err(|e| -> Box<EvalAltResult> { e.into() })?;
            Ok(mem
                .ctx
                .sessions
                .mem_keys(&mem.ctx.principal)
                .into_iter()
                .map(Dynamic::from)
                .collect())
        },
    );
    engine.register_fn("clear", |mem: &mut Mem| -> Result<(), Box<EvalAltResult>> {
        mem.ctx
            .mem_op()
            .map_err(|e| -> Box<EvalAltResult> { e.into() })?;
        mem.ctx.sessions.mem_clear(&mem.ctx.principal);
        Ok(())
    });
    let log_ctx = ctx.clone();
    engine.register_fn("log", move |value: Dynamic| {
        log_ctx.log(&dynamic_to_json(&value).to_string());
    });
    engine
}

#[derive(Clone)]
struct Execution {
    id: String,
    principal: String,
    status: Arc<Mutex<String>>, // running|done|failed|cancelled|timeout
    result: Arc<Mutex<Option<serde_json::Value>>>,
    error: Arc<Mutex<Option<String>>>,
    logs: Arc<Mutex<String>>,
    tool_calls: Arc<AtomicUsize>,
    cancelled: Arc<AtomicBool>,
    started: Instant,
}

impl Execution {
    fn snapshot(&self) -> serde_json::Value {
        let logs = self.logs.lock().unwrap().clone();
        serde_json::json!({
            "execution_id": self.id,
            "status": self.status.lock().unwrap().clone(),
            "result": self.result.lock().unwrap().clone(),
            "error": self.error.lock().unwrap().clone(),
            "logs": logs,
            "logs_truncated": logs.len() >= LOG_CAP,
            "tool_calls": self.tool_calls.load(Ordering::SeqCst),
            "elapsed_ms": self.started.elapsed().as_millis() as u64,
        })
    }
}

pub struct ExecutionManager {
    executions: Mutex<HashMap<String, Execution>>,
}

impl Default for ExecutionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecutionManager {
    pub fn new() -> Self {
        ExecutionManager {
            executions: Mutex::new(HashMap::new()),
        }
    }

    fn running_count(&self) -> usize {
        self.executions
            .lock()
            .unwrap()
            .values()
            .filter(|e| *e.status.lock().unwrap() == "running")
            .count()
    }

    /// Start a script on a blocking thread; returns immediately.
    pub fn start(
        &self,
        code: String,
        principal: &str,
        runner: ToolRunner,
        sessions: Arc<crate::session::SessionStore>,
    ) -> Result<String, String> {
        if code.len() > 256 * 1024 {
            return Err("execute code exceeds 256 KB cap".into());
        }
        if self.running_count() >= MAX_CONCURRENT {
            return Err(format!(
                "Too many concurrent executions ({MAX_CONCURRENT}); poll or cancel one first"
            ));
        }
        let id = uuid::Uuid::new_v4().to_string();
        let execution = Execution {
            id: id.clone(),
            principal: principal.to_string(),
            status: Arc::new(Mutex::new("running".into())),
            result: Arc::new(Mutex::new(None)),
            error: Arc::new(Mutex::new(None)),
            logs: Arc::new(Mutex::new(String::new())),
            tool_calls: Arc::new(AtomicUsize::new(0)),
            cancelled: Arc::new(AtomicBool::new(false)),
            started: Instant::now(),
        };
        {
            let mut executions = self.executions.lock().unwrap();
            // Retain only the newest finished executions per principal.
            let mut finished: Vec<(Instant, String)> = executions
                .values()
                .filter(|e| e.principal == principal && *e.status.lock().unwrap() != "running")
                .map(|e| (e.started, e.id.clone()))
                .collect();
            finished.sort();
            while finished.len() >= MAX_RETAINED_PER_PRINCIPAL {
                let (_, old) = finished.remove(0);
                executions.remove(&old);
            }
            executions.insert(id.clone(), execution.clone());
        }
        let ctx = Arc::new(ExecContext {
            runner,
            sessions,
            principal: principal.to_string(),
            tool_calls: execution.tool_calls.clone(),
            mem_ops: AtomicUsize::new(0),
            cancelled: execution.cancelled.clone(),
            logs: execution.logs.clone(),
            write_locks: Mutex::new(HashMap::new()),
        });
        std::thread::spawn(move || {
            let engine = build_engine(ctx.clone());
            let mut scope = Scope::new();
            scope.push_dynamic("tools", Dynamic::from(Tools { ctx: ctx.clone() }));
            scope.push_dynamic("mem", Dynamic::from(Mem { ctx: ctx.clone() }));
            let outcome = engine.eval_with_scope::<Dynamic>(&mut scope, &code);
            match outcome {
                Ok(value) => {
                    let json = dynamic_to_json(&value);
                    let text = json.to_string();
                    let stored = if text.len() > RESULT_CAP {
                        serde_json::json!({
                            "truncated": crate::util::truncate_head_tail(&text, RESULT_CAP),
                            "result_truncated": true,
                        })
                    } else {
                        json
                    };
                    *execution.result.lock().unwrap() = Some(stored);
                    *execution.status.lock().unwrap() = "done".into();
                }
                Err(e) => {
                    let message = e.to_string();
                    let status = if execution.cancelled.load(Ordering::SeqCst)
                        || message.contains("execution cancelled")
                    {
                        "cancelled"
                    } else if message.contains("timed out") {
                        "timeout"
                    } else {
                        "failed"
                    };
                    *execution.error.lock().unwrap() =
                        Some(crate::util::truncate_head_tail(&message, ERROR_CAP));
                    *execution.status.lock().unwrap() = status.into();
                }
            }
        });
        Ok(id)
    }

    pub fn poll(&self, principal: &str, id: &str) -> Result<serde_json::Value, String> {
        let execution = self
            .executions
            .lock()
            .unwrap()
            .get(id)
            .filter(|e| e.principal == principal)
            .cloned()
            .ok_or_else(|| format!("Unknown execution_id: {id}"))?;
        Ok(execution.snapshot())
    }

    pub fn cancel(&self, principal: &str, id: &str) -> Result<serde_json::Value, String> {
        let execution = self
            .executions
            .lock()
            .unwrap()
            .get(id)
            .filter(|e| e.principal == principal)
            .cloned()
            .ok_or_else(|| format!("Unknown execution_id: {id}"))?;
        execution.cancelled.store(true, Ordering::SeqCst);
        // Give the progress hook a brief chance to land so the
        // snapshot usually already reads "cancelled". A tool call
        // already in flight is not interrupted.
        for _ in 0..50 {
            if *execution.status.lock().unwrap() != "running" {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(execution.snapshot())
    }

    pub fn is_running(&self, id: &str) -> bool {
        self.executions
            .lock()
            .unwrap()
            .get(id)
            .map(|e| *e.status.lock().unwrap() == "running")
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runner() -> ToolRunner {
        Arc::new(|name, args| match name {
            "read_file" => {
                let path = args["path"].as_str().unwrap_or("");
                if path.contains("..") {
                    Err("outside allowed roots".into())
                } else {
                    Ok(serde_json::json!({"path": path, "content": "hello"}))
                }
            }
            "write_file" => Ok(serde_json::json!({"path": args["path"], "bytes": 1})),
            other => Err(format!("unknown {other}")),
        })
    }

    fn run(code: &str) -> serde_json::Value {
        let manager = ExecutionManager::new();
        let sessions = Arc::new(crate::session::SessionStore::new());
        let id = manager
            .start(code.into(), "api-key", runner(), sessions)
            .unwrap();
        for _ in 0..200 {
            let snap = manager.poll("api-key", &id).unwrap();
            if snap["status"] != "running" {
                return snap;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("execution did not finish");
    }

    #[test]
    fn script_tools_mem_gather_and_sandbox() {
        let snap = run(r#"
            let r = tools.read_file(#{path: "a.txt"});
            mem.set("content", r.content);
            let both = tools.gather([
                #{tool: "read_file", arguments: #{path: "b.txt"}},
                #{tool: "write_file", arguments: #{path: "c.txt", content: "x"}},
            ]);
            log("gathered");
            #{content: mem.get("content"), ok: both[0].ok, second: both[1].result.path}
            "#);
        assert_eq!(snap["status"], "done", "{snap}");
        assert_eq!(snap["result"]["content"], "hello");
        assert_eq!(snap["result"]["ok"], true);
        assert!(snap["logs"].as_str().unwrap().contains("gathered"));

        // No import / eval / fs reach.
        for code in [
            r#"import "std" as x; 1"#,
            r#"eval("1+1")"#,
            r#"tools.execute(#{code: "1"})"#,
            r#"sleep(1)"#,
        ] {
            let snap = run(code);
            assert_eq!(snap["status"], "failed", "{code} -> {snap}");
        }
        // Guard errors propagate from tools.
        let snap = run(r#"tools.read_file(#{path: "../secret"})"#);
        assert_eq!(snap["status"], "failed");
        assert!(snap["error"].as_str().unwrap().contains("outside"));
    }

    #[test]
    fn infinite_loop_is_bounded_and_cancel_works() {
        let snap = run("let x = 0; loop { x += 1; } x");
        assert_eq!(snap["status"], "failed", "{snap}");

        let manager = ExecutionManager::new();
        let sessions = Arc::new(crate::session::SessionStore::new());
        let id = manager
            .start(
                "let x = 0; for i in 0..100000000 { x += i; } x".into(),
                "api-key",
                runner(),
                sessions,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let snap = manager.cancel("api-key", &id).unwrap();
        assert_eq!(snap["status"], "cancelled", "{snap}");
        // Other principals cannot see it.
        assert!(manager.poll("oauth:other", &id).is_err());
    }
}
