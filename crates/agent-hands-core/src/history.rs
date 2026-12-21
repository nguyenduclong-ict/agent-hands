use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;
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
    pub time: String,
    pub tool: String,
    pub status: String,
    pub duration_ms: u64,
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
        HistorySummary {
            id: e.id.clone(),
            time: e.time.clone(),
            tool: e.tool.clone(),
            status: e.status.clone(),
            duration_ms: e.duration_ms,
            summary,
        }
    }
}

pub struct History {
    file: PathBuf,
    entries: Mutex<Vec<HistoryEntry>>,
}

impl History {
    pub fn load(data_dir: &std::path::Path) -> Self {
        let file = data_dir.join("history.jsonl");
        let mut entries: Vec<HistoryEntry> = std::fs::read_to_string(&file)
            .map(|s| {
                s.lines()
                    .filter_map(|l| serde_json::from_str(l).ok())
                    .collect()
            })
            .unwrap_or_default();
        if entries.len() > MAX_IN_MEMORY {
            entries = entries.split_off(entries.len() - MAX_IN_MEMORY);
        }
        History {
            file,
            entries: Mutex::new(entries),
        }
    }

    pub fn record(&self, mut entry: HistoryEntry) {
        entry.args = crate::util::redact_value(&entry.args);
        entry.detail = crate::util::redact_string(&entry.detail);
        entry.output = crate::util::truncate_head_tail(
            &crate::util::redact_secrets(&entry.output),
            OUTPUT_CAP,
        );
        if let Ok(line) = serde_json::to_string(&entry) {
            if let Some(parent) = self.file.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.file)
            {
                let _ = writeln!(f, "{line}");
            }
        }
        let mut guard = self.entries.lock().unwrap();
        guard.push(entry);
        if guard.len() > MAX_IN_MEMORY {
            let excess = guard.len() - MAX_IN_MEMORY;
            guard.drain(0..excess);
        }
    }

    /// Newest first.
    pub fn list(&self, limit: usize) -> Vec<HistoryEntry> {
        let guard = self.entries.lock().unwrap();
        guard.iter().rev().take(limit).cloned().collect()
    }

    pub fn total(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    /// Full detail for one entry (lazy-loaded by the UI on click).
    pub fn get(&self, id: &str) -> Option<HistoryEntry> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|e| e.id == id)
            .cloned()
    }

    /// Backend pagination + search/filter over the whole history.
    /// Returns (total_matching, page_of_light_summaries) newest
    /// first. Summaries never carry output or full args, so a long
    /// history stays cheap to list; detail loads via `get`.
    pub fn page(
        &self,
        page: usize,
        page_size: usize,
        query: &str,
        status: &str,
        tool: &str,
    ) -> (usize, Vec<HistorySummary>) {
        let page_size = page_size.clamp(1, 200);
        let q = query.trim().to_lowercase();
        let guard = self.entries.lock().unwrap();
        let filtered: Vec<&HistoryEntry> = guard
            .iter()
            .rev()
            .filter(|e| status.is_empty() || e.status == status)
            .filter(|e| tool.is_empty() || e.tool == tool)
            .filter(|e| {
                q.is_empty()
                    || e.tool.to_lowercase().contains(&q)
                    || e.status.to_lowercase().contains(&q)
                    || e.detail.to_lowercase().contains(&q)
                    || e.args.to_string().to_lowercase().contains(&q)
                    || e.output.to_lowercase().contains(&q)
            })
            .collect();
        let total = filtered.len();
        let items = filtered
            .into_iter()
            .skip(page.saturating_mul(page_size))
            .take(page_size)
            .map(HistorySummary::from_entry)
            .collect();
        (total, items)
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
                principal: "oauth:test-client".into(),
            });
        }
        // Page 0: 50 light rows, newest first, no output field.
        let (total, page0) = h.page(0, 50, "", "", "");
        assert_eq!(total, 120);
        assert_eq!(page0.len(), 50);
        assert_eq!(page0[0].id, "id-119");
        assert!(!serde_json::to_string(&page0).unwrap().contains("output-"));
        let (_, page2) = h.page(2, 50, "", "", "");
        assert_eq!(page2.len(), 20);
        assert_eq!(page2[19].id, "id-0");
        // Search + filters run over the whole history, not the page.
        let (t, hits) = h.page(0, 50, "render 7", "", "");
        assert!(t >= 11, "{t}"); // 7, 70..79
        assert!(hits.iter().all(|x| x.summary.contains("render 7")));
        let (t, _) = h.page(0, 50, "", "error", "");
        assert_eq!(t, 12);
        let (t, _) = h.page(0, 50, "", "", "run_command");
        assert_eq!(t, 40);
        // Lazy detail by id carries the output.
        assert_eq!(h.get("id-42").unwrap().output, "output-42");
        assert!(h.get("missing").is_none());
    }
}
