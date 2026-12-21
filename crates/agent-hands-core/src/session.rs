//! Per-principal session scratchpad (`session_memory`) and checklist
//! (`plan`). Scope is the authenticated principal
//! (`oauth:<client_id>` or `api-key`), not the MCP session: Gemini
//! opens a new MCP session per tool-call batch, so per-session state
//! would vanish between batches. In-memory only, 2 h idle TTL.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

pub const TTL_SECS: u64 = 2 * 3600;
pub const MAX_KEYS: usize = 64;
pub const MAX_ENTRY_BYTES: usize = 256 * 1024;
pub const MAX_TOTAL_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PLAN_STEPS: usize = 25;
pub const MAX_PLAN_FINDINGS: usize = 25;
pub const MAX_ACTIVITY_EVENTS: usize = 24;

#[derive(Default)]
struct Scope {
    memory: HashMap<String, serde_json::Value>,
    plan: Option<serde_json::Value>,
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
            scope.plan = None;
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

    // Direct accessors shared with execute's mem.*.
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

    /// plan {action: set|get|clear, goal?, steps?, findings?}
    /// steps: [{title|text, status: pending|in_progress|done|skipped|failed, note?}]
    pub fn set_plan(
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
                Ok(self.with_scope(principal, |scope| serde_json::json!({"plan": scope.plan})))
            }
            "clear" => Ok(self.with_scope(principal, |scope| {
                let had = scope.plan.take().is_some();
                serde_json::json!({"cleared": had})
            })),
            "set" => {
                let goal = args
                    .get("goal")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .chars()
                    .take(500)
                    .collect::<String>();
                let raw_steps = args
                    .get("steps")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                if raw_steps.len() > MAX_PLAN_STEPS {
                    return Err(format!("plan allows at most {MAX_PLAN_STEPS} steps"));
                }
                let mut steps = Vec::new();
                for step in &raw_steps {
                    // Accept "title" or "text", or a bare string.
                    let (title, status, note) = match step {
                        serde_json::Value::String(s) => (s.clone(), "pending", String::new()),
                        _ => (
                            step.get("title")
                                .or_else(|| step.get("text"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            step.get("status")
                                .and_then(|v| v.as_str())
                                .unwrap_or("pending"),
                            step.get("note")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .chars()
                                .take(500)
                                .collect::<String>(),
                        ),
                    };
                    if !matches!(
                        status,
                        "pending" | "in_progress" | "done" | "skipped" | "failed"
                    ) {
                        return Err(format!(
                            "Invalid plan step status: {status} (pending|in_progress|done|skipped|failed)"
                        ));
                    }
                    steps.push(serde_json::json!({
                        "title": title.chars().take(300).collect::<String>(),
                        "status": status,
                        "note": note,
                    }));
                }
                let findings: Vec<String> = args
                    .get("findings")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .map(|s| s.chars().take(500).collect())
                            .collect()
                    })
                    .unwrap_or_default();
                if findings.len() > MAX_PLAN_FINDINGS {
                    return Err(format!("plan allows at most {MAX_PLAN_FINDINGS} findings"));
                }
                let plan = serde_json::json!({
                    "goal": goal,
                    "steps": steps,
                    "findings": findings,
                    "updated_at": crate::util::fmt_ts(crate::util::now_unix()),
                });
                Ok(self.with_scope(principal, |scope| {
                    scope.plan = Some(plan.clone());
                    serde_json::json!({"plan": plan})
                }))
            }
            other => Err(format!("Unknown plan action: {other} (set|get|clear)")),
        }
    }

    /// Create a new plan. Plan rendering is intentionally separate.
    pub fn create_plan(
        &self,
        principal: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.set_plan(principal, &serde_json::json!({
            "action": "set",
            "goal": args.get("goal").cloned().unwrap_or(serde_json::Value::String(String::new())),
            "steps": args.get("steps").cloned().unwrap_or_else(|| serde_json::json!([])),
            "findings": args.get("findings").cloned().unwrap_or_else(|| serde_json::json!([])),
        }))
    }

    /// Update the existing plan. The complete plan is authoritative.
    pub fn update_plan(
        &self,
        principal: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let exists = self.with_scope(principal, |scope| scope.plan.is_some());
        if !exists {
            return Err("No active plan to update; call create_plan first".into());
        }
        self.set_plan(
            principal,
            &serde_json::json!({
                "action": "set",
                "goal": args.get("goal").cloned().unwrap_or(serde_json::Value::Null),
                "steps": args.get("steps").cloned().unwrap_or_else(|| serde_json::json!([])),
                "findings": args.get("findings").cloned().unwrap_or_else(|| serde_json::json!([])),
            }),
        )
    }

    pub fn get_plan(&self, principal: &str) -> serde_json::Value {
        self.with_scope(principal, |scope| serde_json::json!({"plan": scope.plan}))
    }

    pub fn clear_plan(&self, principal: &str) -> serde_json::Value {
        self.with_scope(principal, |scope| {
            let cleared = scope.plan.take().is_some();
            serde_json::json!({"cleared": cleared})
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
    pub fn activity_tool_finish(
        &self,
        principal: &str,
        id: &str,
        success: bool,
        detail: &str,
    ) {
        self.with_scope(principal, |scope| {
            if let Some(event) = scope
                .activity_events
                .iter_mut()
                .find(|event| event["id"].as_str() == Some(id))
            {
                event["status"] = serde_json::Value::String(
                    if success { "done" } else { "failed" }.into(),
                );
                if !detail.trim().is_empty() {
                    event["detail"] = serde_json::Value::String(
                        detail.chars().take(500).collect(),
                    );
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

    /// Live plans for the app UI: [{principal, plan}].
    pub fn plans_snapshot(&self) -> Vec<serde_json::Value> {
        let scopes = self.scopes.lock().unwrap();
        let mut out: Vec<serde_json::Value> = scopes
            .iter()
            .filter(|(_, scope)| {
                scope.plan.is_some()
                    && scope
                        .last_touch
                        .map(|t| t.elapsed().as_secs() < TTL_SECS)
                        .unwrap_or(false)
            })
            .map(|(principal, scope)| {
                serde_json::json!({"principal": principal, "plan": scope.plan})
            })
            .collect();
        out.sort_by(|a, b| a["principal"].as_str().cmp(&b["principal"].as_str()));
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
        let first = store.activity_tool_start(
            "oauth:a",
            "read_file",
            "Đang đọc file",
            "server.rs",
        );
        let second = store.activity_tool_start(
            "oauth:a",
            "grep",
            "Đang tìm kiếm",
            "activity_phase",
        );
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
    fn plan_validation_and_snapshot() {
        let store = SessionStore::new();
        let plan = store
            .set_plan(
                "oauth:a",
                &serde_json::json!({
                    "action":"set","goal":"Ship it",
                    "steps":[{"title":"one","status":"done"},{"title":"two","status":"in_progress"}],
                    "findings":["found x"]
                }),
            )
            .unwrap();
        assert_eq!(plan["plan"]["steps"][1]["status"], "in_progress");
        assert!(store
            .set_plan(
                "oauth:a",
                &serde_json::json!({"action":"set","steps":[{"title":"x","status":"bogus"}]})
            )
            .is_err());
        let too_many: Vec<_> = (0..MAX_PLAN_STEPS + 1)
            .map(|i| serde_json::json!({"title": format!("s{i}")}))
            .collect();
        assert!(store
            .set_plan(
                "oauth:a",
                &serde_json::json!({"action":"set","steps":too_many})
            )
            .is_err());
        let snapshot = store.plans_snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0]["principal"], "oauth:a");
        store
            .set_plan("oauth:a", &serde_json::json!({"action":"clear"}))
            .unwrap();
        assert!(store.plans_snapshot().is_empty());
    }
}
