use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    pub ts: i64,
    pub time: String,
    pub tool: String,
    /// Redacted args summary (never contains secrets).
    pub args: serde_json::Value,
    pub duration_ms: u64,
    /// ok | error | denied | paused | auth_failure | approval_timeout
    pub status: String,
    #[serde(default)]
    pub detail: String,
    /// Stored operation output (stdout/stderr/exit code for
    /// commands, returned result for tools, error text on
    /// failure). Secrets redacted, capped head+tail at record
    /// time. Empty for entries recorded before this field existed.
    #[serde(default)]
    pub output: String,
    /// Who called: "api-key" or "oauth:<client_id>".
    #[serde(default = "default_principal")]
    pub principal: String,
}

fn default_principal() -> String {
    "api-key".into()
}

/// Per-entry stored-output cap (bytes, head+tail kept).
pub const OUTPUT_CAP: usize = 16 * 1024;

const MAX_IN_MEMORY: usize = 500;

/// Light list row for paginated history: no output, no full args.
#[derive(Debug, Clone, Serialize)]
pub struct HistorySummary {
    pub id: String,
    /// Epoch seconds at record completion. Clients format this in the viewer's local timezone;
    /// `time` is only the pre-rendered UTC string kept for exports/logs.
    pub ts: i64,
    /// Derived epoch seconds when the tool call started, using the recorded duration.
    pub started_at: i64,
    pub time: String,
    pub tool: String,
    pub status: String,
    pub duration_ms: u64,
    /// Calling identity, kept lightweight in list responses.
    pub principal: String,
    /// Short one-line summary (command / path / detail), capped.
    pub summary: String,
}

impl HistorySummary {
    fn from_entry(e: &HistoryEntry) -> Self {
        let raw = e
            .args
            .get("command")
            .or_else(|| e.args.get("path"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                if e.detail.is_empty() {
                    e.args.to_string()
                } else {
                    e.detail.clone()
                }
            });
        let summary: String = raw.chars().take(120).collect();
        let elapsed_secs = e.duration_ms.saturating_add(999) / 1_000;
        let started_at = e.ts.saturating_sub(elapsed_secs as i64);
        HistorySummary {
            id: e.id.clone(),
            ts: e.ts,
            started_at,
            time: e.time.clone(),
            tool: e.tool.clone(),
            status: e.status.clone(),
            duration_ms: e.duration_ms,
            principal: e.principal.clone(),
            summary,
        }
    }
}

pub struct History {
    file: PathBuf,
    entries: Mutex<Vec<HistoryEntry>>,
    total_count: AtomicUsize,
    persist_lock: Mutex<()>,
}

impl History {
    pub fn load(data_dir: &std::path::Path) -> Self {
        let file = data_dir.join("history.jsonl");
        let mut entries = std::collections::VecDeque::with_capacity(MAX_IN_MEMORY);
        let mut total_count = 0usize;
        if let Ok(input) = std::fs::File::open(&file) {
            for line in BufReader::new(input).lines().flatten() {
                if let Ok(entry) = serde_json::from_str::<HistoryEntry>(&line) {
                    total_count = total_count.saturating_add(1);
                    if entries.len() == MAX_IN_MEMORY {
                        entries.pop_front();
                    }
                    entries.push_back(entry);
                }
            }
        }
        History {
            file,
            entries: Mutex::new(entries.into_iter().collect()),
            total_count: AtomicUsize::new(total_count),
            persist_lock: Mutex::new(()),
        }
    }

    fn prepare_entry(mut entry: HistoryEntry) -> HistoryEntry {
        entry.args = crate::util::redact_value(&entry.args);
        entry.detail = crate::util::redact_string(&entry.detail);
        entry.output = crate::util::truncate_head_tail(
            &crate::util::redact_secrets(&entry.output),
            OUTPUT_CAP,
        );
        entry
    }

    fn append_entry_locked(&self, entry: &HistoryEntry) -> bool {
        let Ok(line) = serde_json::to_string(entry) else {
            return false;
        };
        let parent_ready = self
            .file
            .parent()
            .map(|parent| std::fs::create_dir_all(parent).is_ok())
            .unwrap_or(true);
        if !parent_ready {
            return false;
        }
        let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file)
        else {
            return false;
        };
        writeln!(file, "{line}").is_ok()
    }

    pub fn record(&self, entry: HistoryEntry) {
        let _persist_guard = self.persist_lock.lock().unwrap();
        let entry = Self::prepare_entry(entry);
        let persisted = self.append_entry_locked(&entry);
        if persisted {
            self.total_count.fetch_add(1, Ordering::Relaxed);
        }
        let mut guard = self.entries.lock().unwrap();
        guard.push(entry);
        if guard.len() > MAX_IN_MEMORY {
            let excess = guard.len() - MAX_IN_MEMORY;
            guard.drain(0..excess);
        }
    }

    /// Add a tool-call row immediately when execution starts. Running rows are
    /// memory-only so a crash cannot leave phantom running entries on disk.
    pub fn start(&self, entry: HistoryEntry) {
        let _persist_guard = self.persist_lock.lock().unwrap();
        let entry = Self::prepare_entry(entry);
        let mut guard = self.entries.lock().unwrap();
        guard.push(entry);
        if guard.len() > MAX_IN_MEMORY {
            let excess = guard.len() - MAX_IN_MEMORY;
            guard.drain(0..excess);
        }
    }

    /// Replace a running row with its final result and persist the completed row.
    pub fn finish(&self, entry: HistoryEntry) {
        let _persist_guard = self.persist_lock.lock().unwrap();
        let entry = Self::prepare_entry(entry);
        {
            let mut guard = self.entries.lock().unwrap();
            if let Some(existing) = guard
                .iter_mut()
                .rev()
                .find(|existing| existing.id == entry.id)
            {
                *existing = entry.clone();
            } else {
                guard.push(entry.clone());
                if guard.len() > MAX_IN_MEMORY {
                    let excess = guard.len() - MAX_IN_MEMORY;
                    guard.drain(0..excess);
                }
            }
        }
        if self.append_entry_locked(&entry) {
            self.total_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Newest first.
    pub fn list(&self, limit: usize) -> Vec<HistoryEntry> {
        let guard = self.entries.lock().unwrap();
        guard.iter().rev().take(limit).cloned().collect()
    }

    /// Total valid records persisted since the history file was created.
    /// Unlike the detail cache, this includes records older than MAX_IN_MEMORY.
    pub fn total(&self) -> usize {
        self.total_count.load(Ordering::Relaxed)
    }

    /// Full detail for one entry (lazy-loaded by the UI on click).
    /// The 500-row in-memory cache is only an optimization; older rows
    /// are resolved from the append-only history file on demand.
    pub fn get(&self, id: &str) -> Option<HistoryEntry> {
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|entry| entry.id == id)
            .cloned()
        {
            return Some(entry);
        }

        let file = std::fs::File::open(&self.file).ok()?;
        for line in BufReader::new(file).lines().flatten() {
            let Ok(entry) = serde_json::from_str::<HistoryEntry>(&line) else {
                continue;
            };
            if entry.id == id {
                return Some(entry);
            }
        }
        None
    }

    fn matches_filter(
        entry: &HistoryEntry,
        query: &str,
        status: &str,
        tool: &str,
        principal: &str,
    ) -> bool {
        (status.is_empty() || entry.status == status)
            && (tool.is_empty() || entry.tool == tool)
            && (principal.is_empty() || entry.principal.to_lowercase().contains(principal))
            && (query.is_empty()
                || entry.tool.to_lowercase().contains(query)
                || entry.status.to_lowercase().contains(query)
                || entry.detail.to_lowercase().contains(query)
                || entry.args.to_string().to_lowercase().contains(query)
                || entry.output.to_lowercase().contains(query))
    }

    /// Two-pass streaming pagination over the full JSONL history. The first
    /// pass counts matches; the second retains only the requested page.
    /// This keeps memory bounded to one page even for long histories.
    pub fn page(
        &self,
        page: usize,
        page_size: usize,
        query: &str,
        status: &str,
        tool: &str,
        principal: &str,
    ) -> (usize, Vec<HistorySummary>) {
        let page_size = page_size.clamp(1, 200);
        let query = query.trim().to_lowercase();
        let principal = principal.trim().to_lowercase();
        let Ok(file) = std::fs::File::open(&self.file) else {
            let entries = self.entries.lock().unwrap();
            let filtered: Vec<&HistoryEntry> = entries
                .iter()
                .filter(|entry| Self::matches_filter(entry, &query, status, tool, &principal))
                .collect();
            let total = filtered.len();
            let items = filtered
                .into_iter()
                .rev()
                .skip(page.saturating_mul(page_size))
                .take(page_size)
                .map(HistorySummary::from_entry)
                .collect();
            return (total, items);
        };

        let persisted_total = BufReader::new(file)
            .lines()
            .flatten()
            .filter_map(|line| serde_json::from_str::<HistoryEntry>(&line).ok())
            .filter(|entry| Self::matches_filter(entry, &query, status, tool, &principal))
            .count();

        let running = {
            let entries = self.entries.lock().unwrap();
            entries
                .iter()
                .filter(|entry| {
                    entry.status == "running"
                        && Self::matches_filter(entry, &query, status, tool, &principal)
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        let running_newest = running.into_iter().rev().collect::<Vec<_>>();
        let running_total = running_newest.len();
        let total = persisted_total.saturating_add(running_total);

        let newest_start = page.saturating_mul(page_size);
        if newest_start >= total {
            return (total, Vec::new());
        }
        let newest_end = newest_start.saturating_add(page_size);
        let mut items = Vec::with_capacity(page_size);

        let running_start = newest_start.min(running_total);
        let running_end = newest_end.min(running_total);
        if running_start < running_end {
            items.extend(
                running_newest[running_start..running_end]
                    .iter()
                    .map(HistorySummary::from_entry),
            );
        }

        let persisted_newest_start = newest_start.saturating_sub(running_total);
        let persisted_newest_end = newest_end
            .saturating_sub(running_total)
            .min(persisted_total);
        if persisted_newest_start < persisted_newest_end {
            let oldest_start = persisted_total.saturating_sub(persisted_newest_end);
            let oldest_end = persisted_total.saturating_sub(persisted_newest_start);

            let Ok(file) = std::fs::File::open(&self.file) else {
                return (total, items);
            };
            let mut matching_index = 0usize;
            let mut persisted_items =
                Vec::with_capacity(persisted_newest_end.saturating_sub(persisted_newest_start));
            for line in BufReader::new(file).lines().flatten() {
                let Ok(entry) = serde_json::from_str::<HistoryEntry>(&line) else {
                    continue;
                };
                if !Self::matches_filter(&entry, &query, status, tool, &principal) {
                    continue;
                }
                if matching_index >= oldest_start && matching_index < oldest_end {
                    persisted_items.push(HistorySummary::from_entry(&entry));
                }
                matching_index += 1;
            }
            persisted_items.reverse();
            items.extend(persisted_items);
        }
        (total, items)
    }

    /// Stream the append-only JSONL file instead of relying on the 500-row
    /// detail cache. The result is a bounded daily aggregate for the dashboard.
    pub fn analytics(&self, requested_days: usize, now: i64) -> serde_json::Value {
        const SECONDS_PER_DAY: i64 = 86_400;
        let days = if requested_days >= 30 {
            30usize
        } else {
            7usize
        };
        let today = now.div_euclid(SECONDS_PER_DAY) * SECONDS_PER_DAY;
        let first_day = today - (days as i64 - 1) * SECONDS_PER_DAY;

        let mut buckets: Vec<serde_json::Value> = (0..days)
            .map(|index| {
                serde_json::json!({
                    "ts": first_day + index as i64 * SECONDS_PER_DAY,
                    "calls": 0u64,
                    "errors": 0u64,
                    "failed": 0u64
                })
            })
            .collect();
        let mut by_tool: HashMap<String, u64> = HashMap::new();
        let mut by_status: HashMap<String, u64> = HashMap::new();
        let mut total_calls = 0u64;
        let mut error_calls = 0u64;
        let mut failed_calls = 0u64;

        if let Ok(file) = std::fs::File::open(&self.file) {
            for line in BufReader::new(file).lines().flatten() {
                let Ok(entry) = serde_json::from_str::<HistoryEntry>(&line) else {
                    continue;
                };
                if entry.ts < first_day || entry.ts > now {
                    continue;
                }
                let day_index = ((entry.ts - first_day) / SECONDS_PER_DAY) as usize;
                if day_index >= buckets.len() {
                    continue;
                }

                total_calls = total_calls.saturating_add(1);
                *by_tool.entry(entry.tool.clone()).or_default() += 1;
                *by_status.entry(entry.status.clone()).or_default() += 1;
                let is_error = entry.status == "error";
                let is_failed = entry.status != "ok";
                if is_error {
                    error_calls = error_calls.saturating_add(1);
                }
                if is_failed {
                    failed_calls = failed_calls.saturating_add(1);
                }
                let bucket = &mut buckets[day_index];
                bucket["calls"] =
                    serde_json::json!(bucket["calls"].as_u64().unwrap_or(0).saturating_add(1));
                if is_error {
                    bucket["errors"] =
                        serde_json::json!(bucket["errors"].as_u64().unwrap_or(0).saturating_add(1));
                }
                if is_failed {
                    bucket["failed"] =
                        serde_json::json!(bucket["failed"].as_u64().unwrap_or(0).saturating_add(1));
                }
            }
        }

        let mut tool_frequency: Vec<(String, u64)> = by_tool.into_iter().collect();
        tool_frequency.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let tool_frequency: Vec<serde_json::Value> = tool_frequency
            .into_iter()
            .take(10)
            .map(|(tool, calls)| serde_json::json!({"tool": tool, "calls": calls}))
            .collect();
        let error_rate = if total_calls == 0 {
            0.0
        } else {
            (error_calls as f64 / total_calls as f64) * 100.0
        };
        let failure_rate = if total_calls == 0 {
            0.0
        } else {
            (failed_calls as f64 / total_calls as f64) * 100.0
        };

        serde_json::json!({
            "days": days,
            "from": first_day,
            "to": now,
            "total_calls": total_calls,
            "error_calls": error_calls,
            "failed_calls": failed_calls,
            "error_rate_percent": error_rate,
            "failure_rate_percent": failure_rate,
            "by_status": by_status,
            "tool_frequency": tool_frequency,
            "daily": buckets
        })
    }

    /// Destructively remove all durable tool history and reset the in-memory cache.
    /// Running tasks are unrelated to tool history and are not touched here.
    pub fn clear_history(&self) -> Result<serde_json::Value, String> {
        let _persist_guard = self.persist_lock.lock().unwrap();
        let bytes_before = std::fs::metadata(&self.file)
            .map(|meta| meta.len())
            .unwrap_or(0);
        let deleted = self.total_count.load(Ordering::Relaxed);

        if let Some(parent) = self.file.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Create history directory failed: {e}"))?;
        }
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.file)
            .map_err(|e| format!("Clear tool history failed: {e}"))?;

        self.entries.lock().unwrap().clear();
        self.total_count.store(0, Ordering::Relaxed);

        Ok(serde_json::json!({
            "deleted": deleted,
            "bytes_freed": bytes_before,
        }))
    }

    pub fn last_call_time(&self) -> Option<String> {
        self.entries.lock().unwrap().last().map(|e| e.time.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_stored_capped_and_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let h = History::load(dir.path());
        let big = format!("START{}END key=mf_topsecret", "y".repeat(100_000));
        h.record(HistoryEntry {
            id: "1".into(),
            ts: 0,
            time: "t".into(),
            tool: "run_command".into(),
            args: serde_json::json!({"command": "echo hi", "file_key": "mf_topsecret"}),
            duration_ms: 5,
            status: "ok".into(),
            detail: String::new(),
            output: big,
            principal: "api-key".into(),
        });
        let listed = h.list(10);
        assert_eq!(listed.len(), 1);
        let out = &listed[0].output;
        assert!(out.starts_with("START"));
        assert!(out.contains("đã cắt"), "truncation must be marked");
        assert!(out.len() <= OUTPUT_CAP + 200, "{}", out.len());
        assert!(!out.contains("mf_topsecret"), "output leaked secret");
        assert!(!listed[0].args.to_string().contains("mf_topsecret"));
        // Persisted + reloadable, newest first.
        let h2 = History::load(dir.path());
        assert_eq!(h2.list(10)[0].output, *out);
    }

    #[test]
    fn pagination_search_filter_and_lazy_detail() {
        let dir = tempfile::tempdir().unwrap();
        let h = History::load(dir.path());
        for i in 0..120 {
            h.record(HistoryEntry {
                id: format!("id-{i}"),
                ts: i,
                time: format!("t{i}"),
                tool: if i % 3 == 0 {
                    "run_command"
                } else {
                    "read_file"
                }
                .into(),
                args: serde_json::json!({"command": format!("render {i}")}),
                duration_ms: 1,
                status: if i % 10 == 0 { "error" } else { "ok" }.into(),
                detail: String::new(),
                output: format!("output-{i}"),
                principal: if i % 2 == 0 {
                    "oauth:test-client"
                } else {
                    "api-key"
                }
                .into(),
            });
        }
        // Page 0: 50 light rows, newest first, no output field.
        let (total, page0) = h.page(0, 50, "", "", "", "");
        assert_eq!(total, 120);
        assert_eq!(page0.len(), 50);
        assert_eq!(page0[0].id, "id-119");
        assert!(!serde_json::to_string(&page0).unwrap().contains("output-"));
        let (_, page2) = h.page(2, 50, "", "", "", "");
        assert_eq!(page2.len(), 20);
        assert_eq!(page2[19].id, "id-0");
        // Search + filters run over the whole history, not the page.
        let (t, hits) = h.page(0, 50, "render 7", "", "", "");
        assert!(t >= 11, "{t}"); // 7, 70..79
        assert!(hits.iter().all(|x| x.summary.contains("render 7")));
        let (t, _) = h.page(0, 50, "", "error", "", "");
        assert_eq!(t, 12);
        let (t, _) = h.page(0, 50, "", "", "run_command", "");
        assert_eq!(t, 40);
        let (principal_total, principal_rows) = h.page(0, 100, "", "", "", "oauth:test-client");
        assert_eq!(principal_total, 60);
        assert!(principal_rows
            .iter()
            .all(|row| row.principal == "oauth:test-client"));
        // Lazy detail by id carries the output.
        assert_eq!(h.get("id-42").unwrap().output, "output-42");
        assert!(h.get("missing").is_none());
    }

    #[test]
    fn running_history_row_is_visible_before_completion_and_finishes_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let h = History::load(dir.path());
        let id = "running-1".to_string();
        h.start(HistoryEntry {
            id: id.clone(),
            ts: 10,
            time: "start".into(),
            tool: "run_command".into(),
            args: serde_json::json!({"command": "sleep 1"}),
            duration_ms: 0,
            status: "running".into(),
            detail: String::new(),
            output: String::new(),
            principal: "api-key".into(),
        });

        let (total, page) = h.page(0, 50, "", "", "", "");
        assert_eq!(total, 1);
        assert_eq!(page[0].id, id);
        assert_eq!(page[0].status, "running");
        assert_eq!(h.total(), 0);

        h.finish(HistoryEntry {
            id: id.clone(),
            ts: 11,
            time: "done".into(),
            tool: "run_command".into(),
            args: serde_json::json!({"command": "sleep 1"}),
            duration_ms: 1000,
            status: "ok".into(),
            detail: "completed".into(),
            output: "ok".into(),
            principal: "api-key".into(),
        });

        let (total, page) = h.page(0, 50, "", "", "", "");
        assert_eq!(total, 1);
        assert_eq!(page[0].id, id);
        assert_eq!(page[0].status, "ok");
        assert_eq!(h.total(), 1);
        assert_eq!(h.get(&id).unwrap().status, "ok");

        let reloaded = History::load(dir.path());
        assert_eq!(reloaded.total(), 1);
        assert_eq!(reloaded.get(&id).unwrap().status, "ok");
    }

    #[test]
    fn clear_history_resets_memory_and_disk() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::load(dir.path());
        for i in 0..3 {
            history.record(HistoryEntry {
                id: format!("cleanup-{i}"),
                ts: i,
                time: format!("t{i}"),
                tool: "read_file".into(),
                args: serde_json::json!({"path": format!("file-{i}")}),
                duration_ms: 1,
                status: "ok".into(),
                detail: String::new(),
                output: format!("output-{i}"),
                principal: "api-key".into(),
            });
        }

        let before = std::fs::metadata(dir.path().join("history.jsonl"))
            .unwrap()
            .len();
        let result = history.clear_history().unwrap();
        assert_eq!(result["deleted"], 3);
        assert_eq!(result["bytes_freed"], before);
        assert_eq!(history.total(), 0);
        assert!(history.list(10).is_empty());
        assert!(std::fs::read_to_string(dir.path().join("history.jsonl"))
            .unwrap()
            .is_empty());

        let reloaded = History::load(dir.path());
        assert_eq!(reloaded.total(), 0);
        assert!(reloaded.list(10).is_empty());
    }

    #[test]
    fn analytics_streams_past_the_detail_cache_and_returns_daily_buckets() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::load(dir.path());
        let now = 1_700_000_000i64;
        for index in 0..750i64 {
            let age_days = index % 40;
            let status = if index % 5 == 0 {
                "error"
            } else if index % 7 == 0 {
                "denied"
            } else {
                "ok"
            };
            history.record(HistoryEntry {
                id: format!("analytics-{index}"),
                ts: now - age_days * 86_400,
                time: format!("t{index}"),
                tool: if index % 2 == 0 {
                    "read_file"
                } else {
                    "write_file"
                }
                .into(),
                args: serde_json::json!({"path": format!("file-{index}")}),
                duration_ms: 1,
                status: status.into(),
                detail: String::new(),
                output: String::new(),
                principal: "api-key".into(),
            });
        }

        assert_eq!(history.total(), 750);
        assert_eq!(history.list(1000).len(), MAX_IN_MEMORY);
        let (total, first_page) = history.page(0, 50, "", "", "", "");
        assert_eq!(total, 750);
        assert_eq!(first_page.len(), 50);
        assert_eq!(first_page[0].id, "analytics-749");
        assert_eq!(history.get("analytics-0").unwrap().id, "analytics-0");
        let analytics = history.analytics(30, now);
        assert_eq!(analytics["days"], 30);
        assert_eq!(analytics["daily"].as_array().unwrap().len(), 30);
        let calls: u64 = analytics["daily"]
            .as_array()
            .unwrap()
            .iter()
            .map(|bucket| bucket["calls"].as_u64().unwrap())
            .sum();
        assert_eq!(calls, analytics["total_calls"].as_u64().unwrap());
        assert!(calls > MAX_IN_MEMORY as u64 / 2);
        assert!(analytics["error_rate_percent"].as_f64().unwrap() > 0.0);
        assert_eq!(analytics["tool_frequency"].as_array().unwrap().len(), 2);

        // Reload preserves a durable total while retaining only the newest details.
        let reloaded = History::load(dir.path());
        assert_eq!(reloaded.total(), 750);
        assert_eq!(reloaded.list(1000).len(), MAX_IN_MEMORY);
    }
}
