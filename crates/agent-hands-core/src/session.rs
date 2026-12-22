//! Per-principal session scratchpad (`session_memory`) and explicit plan sessions.
//! Scratchpad state is scoped to the authenticated principal
//! (`oauth:<client_id>` or `api-key`); plan state is further keyed by an
//! opaque `session_id` returned by `create_todos`. In-memory only, 2 h idle TTL.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;
use uuid::Uuid;

pub const TTL_SECS: u64 = 2 * 3600;
pub const MAX_KEYS: usize = 64;
pub const MAX_ENTRY_BYTES: usize = 256 * 1024;
pub const MAX_TOTAL_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TODOS: usize = 50;
pub const MAX_ACTIVITY_EVENTS: usize = 24;

#[derive(Default)]
struct Scope {
    memory: HashMap<String, serde_json::Value>,
    todos: HashMap<String, serde_json::Value>,
    activity: Option<serde_json::Value>,
    activity_events: Vec<serde_json::Value>,
    last_touch: Option<Instant>,
}

pub struct SessionStore {
    scopes: Mutex<HashMap<String, Scope>>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    pub fn new() -> Self {
        SessionStore {
            scopes: Mutex::new(HashMap::new()),
        }
    }

    fn with_scope<R>(&self, principal: &str, f: impl FnOnce(&mut Scope) -> R) -> R {
        let mut scopes = self.scopes.lock().unwrap();
        // Idle expiry: drop scopes untouched for TTL (except the
        // one being touched right now, which refreshes below).
        scopes.retain(|name, scope| {
            name == principal
                || scope
                    .last_touch
                    .map(|t| t.elapsed().as_secs() < TTL_SECS)
                    .unwrap_or(false)
        });
        let scope = scopes.entry(principal.to_string()).or_default();
        if scope
            .last_touch
            .map(|t| t.elapsed().as_secs() >= TTL_SECS)
            .unwrap_or(false)
        {
            scope.memory.clear();
            scope.todos.clear();
            scope.activity = None;
            scope.activity_events.clear();
        }
        scope.last_touch = Some(Instant::now());
        f(scope)
    }

    /// session_memory {action: get|set|delete|list|clear, key?, value?}
    pub fn memory_tool(
        &self,
        principal: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or("Missing string argument: action")?;
        match action {
            "get" => {
                let key = key_arg(args)?;
                Ok(self.with_scope(principal, |scope| {
                    serde_json::json!({
                        "key": key,
                        "found": scope.memory.contains_key(&key),
                        "value": scope.memory.get(&key).cloned().unwrap_or(serde_json::Value::Null),
                    })
                }))
            }
            "set" => {
                let key = key_arg(args)?;
                let value = args
                    .get("value")
                    .cloned()
                    .ok_or("Missing argument: value")?;
                let size = value.to_string().len();
                if size > MAX_ENTRY_BYTES {
                    return Err(format!(
                        "session_memory value exceeds {MAX_ENTRY_BYTES} byte cap ({size} bytes)"
                    ));
                }
                self.with_scope(principal, |scope| {
                    if !scope.memory.contains_key(&key) && scope.memory.len() >= MAX_KEYS {
                        return Err(format!(
                            "session_memory is full ({MAX_KEYS} keys); delete a key first"
                        ));
                    }
                    let total: usize = scope
                        .memory
                        .iter()
                        .filter(|(k, _)| *k != &key)
                        .map(|(_, v)| v.to_string().len())
                        .sum::<usize>()
                        + size;
                    if total > MAX_TOTAL_BYTES {
                        return Err(format!(
                            "session_memory exceeds {MAX_TOTAL_BYTES} byte total cap"
                        ));
                    }
                    scope.memory.insert(key.clone(), value);
                    Ok(serde_json::json!({"key": key, "stored": true, "bytes": size}))
                })
            }
            "delete" => {
                let key = key_arg(args)?;
                Ok(self.with_scope(principal, |scope| {
                    serde_json::json!({"key": key, "deleted": scope.memory.remove(&key).is_some()})
                }))
            }
            "list" => Ok(self.with_scope(principal, |scope| {
                let mut keys: Vec<&String> = scope.memory.keys().collect();
                keys.sort();
                serde_json::json!({"keys": keys, "count": keys.len()})
            })),
            "clear" => Ok(self.with_scope(principal, |scope| {
                let count = scope.memory.len();
                scope.memory.clear();
                serde_json::json!({"cleared": count})
            })),
            other => Err(format!(
                "Unknown session_memory action: {other} (get|set|delete|list|clear)"
            )),
        }
    }

    // Direct accessors for per-client session memory.
    pub fn mem_get(&self, principal: &str, key: &str) -> Option<serde_json::Value> {
        self.with_scope(principal, |scope| scope.memory.get(key).cloned())
    }

    pub fn mem_set(
        &self,
        principal: &str,
        key: &str,
        value: serde_json::Value,
    ) -> Result<(), String> {
        self.memory_tool(
            principal,
            &serde_json::json!({"action": "set", "key": key, "value": value}),
        )?;
        Ok(())
    }

    pub fn mem_delete(&self, principal: &str, key: &str) -> bool {
        self.with_scope(principal, |scope| scope.memory.remove(key).is_some())
    }

    pub fn mem_keys(&self, principal: &str) -> Vec<String> {
        self.with_scope(principal, |scope| {
            let mut keys: Vec<String> = scope.memory.keys().cloned().collect();
            keys.sort();
            keys
        })
    }

    pub fn mem_clear(&self, principal: &str) {
        self.with_scope(principal, |scope| scope.memory.clear())
    }

    /// Build and validate a todo list.
    fn build_todos(args: &serde_json::Value) -> Result<serde_json::Value, String> {
        let raw_todos = args
            .get("todos")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        if raw_todos.len() > MAX_TODOS {
            return Err(format!("todos allows at most {MAX_TODOS} items"));
        }

        let mut todos = Vec::with_capacity(raw_todos.len());
        for todo in &raw_todos {
            let object = todo
                .as_object()
                .ok_or("Each todo must be an object with {done:boolean,value:string}")?;
            let done = object
                .get("done")
                .and_then(|v| v.as_bool())
                .ok_or("Todo.done must be boolean")?;
            let value = object
                .get("value")
                .and_then(|v| v.as_str())
                .ok_or("Todo.value must be string")?
                .chars()
                .take(500)
                .collect::<String>();

            todos.push(serde_json::json!({
                "done": done,
                "value": value,
            }));
        }

        Ok(serde_json::json!({
            "todos": todos,
            "updated_at": crate::util::fmt_ts(crate::util::now_unix()),
        }))
    }

    fn todo_session_id(args: &serde_json::Value, required: bool) -> Result<Option<String>, String> {
        match args.get("session_id").and_then(|v| v.as_str()) {
            Some(id) => {
                if id.is_empty() || id.len() > 128 {
                    return Err("session_id must be 1..=128 characters".into());
                }
                Ok(Some(id.to_string()))
            }
            None if required => Err("Missing string argument: session_id".into()),
            None => Ok(None),
        }
    }

    pub fn create_todos(
        &self,
        principal: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let requested_id = Self::todo_session_id(args, false)?;
        let todos = Self::build_todos(args)?;
        let session_id = requested_id.unwrap_or_else(|| format!("todos_{}", Uuid::new_v4()));

        self.with_scope(principal, |scope| {
            if scope.todos.contains_key(&session_id) {
                return Err(format!("TODO_SESSION_ALREADY_EXISTS: {session_id}"));
            }
            scope.todos.insert(session_id.clone(), todos.clone());
            Ok(serde_json::json!({
                "session_id": session_id,
                "todos": todos["todos"]
            }))
        })
    }

    pub fn update_todos(
        &self,
        principal: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let session_id = Self::todo_session_id(args, true)?.unwrap();
        let todos = Self::build_todos(args)?;

        self.with_scope(principal, |scope| {
            if !scope.todos.contains_key(&session_id) {
                return Err(format!("TODO_SESSION_NOT_FOUND: {session_id}"));
            }
            scope.todos.insert(session_id.clone(), todos.clone());
            Ok(serde_json::json!({
                "session_id": session_id,
                "todos": todos["todos"]
            }))
        })
    }

    pub fn read_todos(
        &self,
        principal: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let session_id = Self::todo_session_id(args, true)?.unwrap();
        self.with_scope(principal, |scope| {
            match scope.todos.get(&session_id).cloned() {
                Some(todos) => Ok(serde_json::json!({
                    "session_id": session_id,
                    "todos": todos["todos"]
                })),
                None => Err(format!("TODO_SESSION_NOT_FOUND: {session_id}")),
            }
        })
    }

    pub fn delete_todos(
        &self,
        principal: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let session_id = Self::todo_session_id(args, true)?.unwrap();
        self.with_scope(principal, |scope| {
            if scope.todos.remove(&session_id).is_none() {
                return Err(format!("TODO_SESSION_NOT_FOUND: {session_id}"));
            }
            Ok(serde_json::json!({
                "session_id": session_id,
                "deleted": true
            }))
        })
    }

    pub fn render_todos(
        &self,
        principal: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.read_todos(principal, args)
    }

    pub fn active_project(&self, principal: &str) -> Option<String> {
        self.with_scope(principal, |scope| {
            scope
                .memory
                .get("active_project")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
    }

    pub fn set_active_project(&self, principal: &str, project_id: &str) -> serde_json::Value {
        self.with_scope(principal, |scope| {
            scope.memory.insert(
                "active_project".into(),
                serde_json::Value::String(project_id.to_string()),
            );
            serde_json::json!({"active_project": project_id, "stored": true})
        })
    }

    pub fn clear_plans(&self, principal: &str) -> serde_json::Value {
        self.with_scope(principal, |scope| {
            let count = scope.todos.len();
            scope.todos.clear();
            serde_json::json!({"cleared": count})
        })
    }

    fn current_running_activity(scope: &Scope) -> Option<serde_json::Value> {
        scope
            .activity_events
            .iter()
            .rev()
            .find(|event| event["status"] == "running")
            .cloned()
    }

    fn trim_activity_events(scope: &mut Scope) {
        if scope.activity_events.len() > MAX_ACTIVITY_EVENTS {
            let keep_from = scope.activity_events.len() - MAX_ACTIVITY_EVENTS;
            scope.activity_events.drain(0..keep_from);
        }
    }

    /// Automatically record a runtime tool call for Activity Phase UI.
    /// This is internal agent state; the model does not need to call a tool.
    pub fn activity_tool_start(
        &self,
        principal: &str,
        tool: &str,
        label: &str,
        detail: &str,
    ) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        self.with_scope(principal, |scope| {
            let event = serde_json::json!({
                "id": id,
                "tool": tool,
                "status": "running",
                "label": label.chars().take(200).collect::<String>(),
                "detail": detail.chars().take(500).collect::<String>(),
                "started_at": crate::util::fmt_ts(crate::util::now_unix()),
            });
            scope.activity_events.push(event);
            Self::trim_activity_events(scope);
            scope.activity = Self::current_running_activity(scope);
        });
        id
    }

    /// Complete an automatically tracked runtime tool call.
    pub fn activity_tool_finish(&self, principal: &str, id: &str, success: bool, detail: &str) {
        self.with_scope(principal, |scope| {
            if let Some(event) = scope
                .activity_events
                .iter_mut()
                .find(|event| event["id"].as_str() == Some(id))
            {
                event["status"] =
                    serde_json::Value::String(if success { "done" } else { "failed" }.into());
                if !detail.trim().is_empty() {
                    event["detail"] = serde_json::Value::String(detail.chars().take(500).collect());
                }
                event["completed_at"] =
                    serde_json::Value::String(crate::util::fmt_ts(crate::util::now_unix()));
            }
            scope.activity = Self::current_running_activity(scope);
        });
    }

    /// Snapshot used by the Activity Phase widget.
    pub fn activity_snapshot(&self, principal: &str) -> serde_json::Value {
        self.with_scope(principal, |scope| {
            serde_json::json!({
                "activity": scope.activity,
                "events": scope.activity_events,
            })
        })
    }

    /// Activity phase lifecycle. Tool calls remain runtime operations;
    /// this state only describes the current high-level phase.
    pub fn activity_phase(
        &self,
        principal: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("start");
        match action {
            "start" => {
                let label = args
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if label.is_empty() || label.chars().count() > 200 {
                    return Err("activity_phase label must be 1..=200 chars".into());
                }
                Ok(self.with_scope(principal, |scope| {
                    let activity = serde_json::json!({
                        "status": "running",
                        "label": label,
                        "detail": args.get("detail").and_then(|v| v.as_str()).unwrap_or(""),
                        "started_at": crate::util::fmt_ts(crate::util::now_unix()),
                    });
                    scope.activity = Some(activity.clone());
                    serde_json::json!({"activity": activity})
                }))
            }
            "update" => Ok(self.with_scope(principal, |scope| {
                let Some(current) = scope.activity.as_mut() else {
                    return serde_json::json!({"activity": null});
                };
                if let Some(detail) = args.get("detail").and_then(|v| v.as_str()) {
                    current["detail"] =
                        serde_json::Value::String(detail.chars().take(500).collect());
                }
                serde_json::json!({"activity": current})
            })),
            "complete" | "fail" => Ok(self.with_scope(principal, |scope| {
                let mut activity = scope.activity.clone().unwrap_or_else(|| {
                    serde_json::json!({
                        "label": ""
                    })
                });
                activity["status"] = serde_json::Value::String(
                    if action == "complete" {
                        "done"
                    } else {
                        "failed"
                    }
                    .into(),
                );
                activity["detail"] = serde_json::Value::String(
                    args.get("detail")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .chars()
                        .take(500)
                        .collect(),
                );
                activity["completed_at"] =
                    serde_json::Value::String(crate::util::fmt_ts(crate::util::now_unix()));
                scope.activity = None;
                serde_json::json!({"activity": activity})
            })),
            "get" => Ok(self.activity_snapshot(principal)),
            other => Err(format!(
                "Unknown activity_phase action: {other} (start|update|complete|fail|get)"
            )),
        }
    }

    /// Live todos for the app UI: [{principal, session_id, todos}].
    pub fn todos_snapshot(&self) -> Vec<serde_json::Value> {
        let scopes = self.scopes.lock().unwrap();
        let mut out = Vec::new();
        for (principal, scope) in scopes.iter() {
            if scope
                .last_touch
                .map(|t| t.elapsed().as_secs() < TTL_SECS)
                .unwrap_or(false)
            {
                for (session_id, todos) in &scope.todos {
                    out.push(serde_json::json!({
                        "principal": principal,
                        "session_id": session_id,
                        "todos": todos["todos"],
                    }));
                }
            }
        }
        out.sort_by(|a, b| a["session_id"].as_str().cmp(&b["session_id"].as_str()));
        out
    }
}

fn key_arg(args: &serde_json::Value) -> Result<String, String> {
    let key = args
        .get("key")
        .and_then(|v| v.as_str())
        .ok_or("Missing string argument: key")?;
    if key.is_empty() || key.len() > 200 {
        return Err("session_memory key must be 1..=200 chars".into());
    }
    Ok(key.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_caps_and_principal_isolation() {
        let store = SessionStore::new();
        store
            .memory_tool(
                "oauth:a",
                &serde_json::json!({"action":"set","key":"k","value":{"n":1}}),
            )
            .unwrap();
        let got = store
            .memory_tool("oauth:a", &serde_json::json!({"action":"get","key":"k"}))
            .unwrap();
        assert_eq!(got["value"]["n"], 1);
        // Another principal sees nothing.
        let other = store
            .memory_tool("oauth:b", &serde_json::json!({"action":"get","key":"k"}))
            .unwrap();
        assert_eq!(other["found"], false);
        // Entry cap.
        let big = "x".repeat(MAX_ENTRY_BYTES + 1);
        assert!(store
            .memory_tool(
                "oauth:a",
                &serde_json::json!({"action":"set","key":"big","value":big})
            )
            .is_err());
        // Key count cap.
        for i in 0..MAX_KEYS {
            store
                .memory_tool(
                    "api-key",
                    &serde_json::json!({"action":"set","key":format!("k{i}"),"value":i}),
                )
                .unwrap();
        }
        assert!(store
            .memory_tool(
                "api-key",
                &serde_json::json!({"action":"set","key":"one-more","value":1})
            )
            .is_err());
        let listed = store
            .memory_tool("api-key", &serde_json::json!({"action":"list"}))
            .unwrap();
        assert_eq!(listed["count"], MAX_KEYS);
    }

    #[test]
    fn automatic_activity_tracking_keeps_completed_events_and_current_running() {
        let store = SessionStore::new();
        let first = store.activity_tool_start("oauth:a", "read_file", "Đang đọc file", "server.rs");
        let second =
            store.activity_tool_start("oauth:a", "grep", "Đang tìm kiếm", "activity_phase");
        let snapshot = store.activity_snapshot("oauth:a");
        assert_eq!(snapshot["events"].as_array().unwrap().len(), 2);
        assert_eq!(snapshot["activity"]["id"], second);
        assert_eq!(snapshot["activity"]["status"], "running");

        store.activity_tool_finish("oauth:a", &first, true, "Đã đọc file");
        let snapshot = store.activity_snapshot("oauth:a");
        assert_eq!(snapshot["events"].as_array().unwrap().len(), 2);
        assert_eq!(snapshot["activity"]["id"], second);

        store.activity_tool_finish("oauth:a", &second, true, "Đã tìm thấy 3 kết quả");
        let snapshot = store.activity_snapshot("oauth:a");
        assert!(snapshot["activity"].is_null());
        assert_eq!(snapshot["events"][0]["status"], "done");
        assert_eq!(snapshot["events"][1]["detail"], "Đã tìm thấy 3 kết quả");
    }

    #[test]
    fn todo_sessions_validate_and_isolate() {
        let store = SessionStore::new();
        let created = store
            .create_todos(
                "oauth:a",
                &serde_json::json!({
                    "todos":[
                        {"done": false, "value":"one"},
                        {"done": true, "value":"two"}
                    ]
                }),
            )
            .unwrap();
        let session_id = created["session_id"].as_str().unwrap().to_string();
        assert!(session_id.starts_with("todos_"));
        assert_eq!(created["todos"][1]["done"], true);
        assert_eq!(created["todos"][0]["value"], "one");

        let read = store
            .read_todos("oauth:a", &serde_json::json!({"session_id": session_id}))
            .unwrap();
        assert_eq!(read["todos"].as_array().unwrap().len(), 2);

        let wrong_principal =
            store.read_todos("oauth:b", &serde_json::json!({"session_id": session_id}));
        assert!(wrong_principal
            .unwrap_err()
            .contains("TODO_SESSION_NOT_FOUND"));

        assert!(store
            .update_todos(
                "oauth:a",
                &serde_json::json!({
                    "session_id": session_id,
                    "todos":[{"done":"yes","value":"bad"}]
                })
            )
            .is_err());

        let too_many: Vec<_> = (0..MAX_TODOS + 1)
            .map(|i| serde_json::json!({"done": false, "value": format!("todo-{i}")}))
            .collect();
        assert!(store
            .update_todos(
                "oauth:a",
                &serde_json::json!({"session_id": session_id, "todos": too_many})
            )
            .is_err());

        let second = store
            .create_todos(
                "oauth:a",
                &serde_json::json!({
                    "session_id":"custom-session",
                    "todos":[{"done": false, "value":"second"}]
                }),
            )
            .unwrap();
        assert_eq!(second["session_id"], "custom-session");
        assert!(store
            .create_todos(
                "oauth:a",
                &serde_json::json!({
                    "session_id":"custom-session",
                    "todos":[{"done": false, "value":"duplicate"}]
                }),
            )
            .unwrap_err()
            .contains("TODO_SESSION_ALREADY_EXISTS"));

        let snapshot = store.todos_snapshot();
        assert_eq!(snapshot.len(), 2);
        assert!(snapshot.iter().any(|item| item["session_id"] == session_id));

        let rendered = store
            .render_todos("oauth:a", &serde_json::json!({"session_id": session_id}))
            .unwrap();
        assert_eq!(rendered["todos"][0]["value"], "one");

        store
            .delete_todos("oauth:a", &serde_json::json!({"session_id": session_id}))
            .unwrap();
        assert!(store
            .read_todos("oauth:a", &serde_json::json!({"session_id": session_id}))
            .unwrap_err()
            .contains("TODO_SESSION_NOT_FOUND"));
        assert_eq!(store.todos_snapshot().len(), 1);
    }
}
