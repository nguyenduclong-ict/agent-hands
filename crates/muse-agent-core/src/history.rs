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
}

const MAX_IN_MEMORY: usize = 500;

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

    pub fn last_call_time(&self) -> Option<String> {
        self.entries.lock().unwrap().last().map(|e| e.time.clone())
    }
}
