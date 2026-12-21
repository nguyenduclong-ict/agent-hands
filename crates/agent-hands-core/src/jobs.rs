//! Background jobs. Persistence: append-only `jobs.jsonl` (last record per
//! id wins) + one log file per job under `logs/`. Chosen over rusqlite to
//! keep the build lean; see README.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: String,
    pub command: String,
    pub cwd: String,
    /// running | done | failed | killed | interrupted
    pub status: String,
    pub exit_code: Option<i32>,
    pub started_at: i64,
    pub started_time: String,
    pub finished_at: Option<i64>,
    #[serde(default)]
    pub idempotency_key: String,
    #[serde(default)]
    pub pid: Option<u32>,
    /// Extra status detail (e.g. hard-deadline timeout).
    #[serde(default)]
    pub detail: String,
}

pub struct JobManager {
    data_dir: PathBuf,
    records: Mutex<HashMap<String, JobRecord>>,
    order: Mutex<Vec<String>>,
    children: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Child>>>>,
    /// Child stdin handles, kept apart from `children`: the waiter
    /// holds the Child lock while wait()ing, so send_input through
    /// the Child would deadlock.
    stdins: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<tokio::process::ChildStdin>>>>>,
}

pub fn shell_command(command: &str) -> Command {
    #[cfg(windows)]
    {
        let mut c = Command::new("cmd");
        c.args(["/C", command]);
        // Refreshed PATH (registry + version managers): the agent's
        // process PATH is a stale logon snapshot, node installed via
        // fnm/nvm/volta or added later would not be found otherwise.
        // Full harvested PowerShell env (profile + version managers),
        // falling back to refreshed registry PATH. See shell_env.rs.
        c.envs(crate::shell_env::applied_env());
        crate::util::no_window_tokio(&mut c);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        c
    }
}

pub fn kill_process_tree(pid: u32) {
    #[cfg(unix)]
    unsafe {
        // Jobs are spawned in their own process group; negative pid = group.
        libc::kill(-(pid as i32), libc::SIGKILL);
        libc::kill(pid as i32, libc::SIGKILL);
    }
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("taskkill");
        cmd.args(["/PID", &pid.to_string(), "/T", "/F"]);
        crate::util::no_window_std(&mut cmd);
        let _ = cmd.output();
    }
}

impl JobManager {
    pub fn load(data_dir: &std::path::Path) -> Arc<Self> {
        let file = data_dir.join("jobs.jsonl");
        let mut records: HashMap<String, JobRecord> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        if let Ok(content) = std::fs::read_to_string(&file) {
            for line in content.lines() {
                if let Ok(mut rec) = serde_json::from_str::<JobRecord>(line) {
                    if !records.contains_key(&rec.id) {
                        order.push(rec.id.clone());
                    }
                    // A job still "running" at load time died with the app.
                    if rec.status == "running" {
                        rec.status = "interrupted".into();
                        rec.finished_at = Some(crate::util::now_unix());
                    }
                    records.insert(rec.id.clone(), rec);
                }
            }
        }
        let mgr = Arc::new(JobManager {
            data_dir: data_dir.to_path_buf(),
            records: Mutex::new(records),
            order: Mutex::new(order),
            children: Mutex::new(HashMap::new()),
            stdins: Mutex::new(HashMap::new()),
        });
        // Persist interrupted markings.
        let interrupted: Vec<JobRecord> = mgr
            .records
            .lock()
            .unwrap()
            .values()
            .filter(|r| r.status == "interrupted")
            .cloned()
            .collect();
        for rec in interrupted {
            mgr.append_record(&rec);
        }
        mgr
    }

    fn append_record(&self, rec: &JobRecord) {
        let _ = std::fs::create_dir_all(&self.data_dir);
        if let Ok(line) = serde_json::to_string(rec) {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.data_dir.join("jobs.jsonl"))
            {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    fn log_path(&self, id: &str) -> PathBuf {
        self.data_dir.join("logs").join(format!("{id}.log"))
    }

    /// Newest first, paginated. `limit` is clamped to 1..=200 so a long
    /// job history never returns (or renders) thousands of rows at once.
    /// Returns (page, total matching `status`).
    pub fn list_page(
        &self,
        limit: usize,
        offset: usize,
        status: Option<&str>,
    ) -> (Vec<JobRecord>, usize) {
        let records = self.records.lock().unwrap();
        let order = self.order.lock().unwrap();
        let matching: Vec<&JobRecord> = order
            .iter()
            .rev()
            .filter_map(|id| records.get(id))
            .filter(|r| status.map_or(true, |st| r.status == st))
            .collect();
        let total = matching.len();
        let page = matching
            .into_iter()
            .skip(offset)
            .take(limit.clamp(1, 200))
            .cloned()
            .collect();
        (page, total)
    }

    /// First page (50 newest) — UI snapshot / default list_jobs.
    pub fn list(&self) -> Vec<JobRecord> {
        self.list_page(50, 0, None).0
    }

    pub fn total(&self) -> usize {
        self.records.lock().unwrap().len()
    }

    pub fn get(&self, id: &str) -> Option<JobRecord> {
        self.records.lock().unwrap().get(id).cloned()
    }

    pub fn running_count(&self) -> usize {
        self.records
            .lock()
            .unwrap()
            .values()
            .filter(|r| r.status == "running")
            .count()
    }

    /// Aggregate durable job records into daily outcomes. The map stores the
    /// latest persisted state per job id, including after application restart.
    pub fn analytics(&self, requested_days: usize, now: i64) -> serde_json::Value {
        const SECONDS_PER_DAY: i64 = 86_400;
        let days = if requested_days >= 30 {
            30usize
        } else {
            7usize
        };
        let today = now.div_euclid(SECONDS_PER_DAY) * SECONDS_PER_DAY;
        let first_day = today - (days as i64 - 1) * SECONDS_PER_DAY;
        let status_names = ["done", "failed", "killed", "interrupted", "running"];

        let mut buckets: Vec<serde_json::Value> = (0..days)
            .map(|index| {
                let mut bucket = serde_json::json!({
                    "ts": first_day + index as i64 * SECONDS_PER_DAY,
                    "jobs": 0u64
                });
                for status in status_names {
                    bucket[status] = serde_json::json!(0u64);
                }
                bucket
            })
            .collect();
        let mut by_status: HashMap<String, u64> = HashMap::new();
        let mut in_range = 0u64;
        let records = self.records.lock().unwrap();
        let running = records
            .values()
            .filter(|record| record.status == "running")
            .count();

        for record in records.values() {
            let event_time = record.finished_at.unwrap_or(record.started_at);
            if event_time < first_day || event_time > now {
                continue;
            }
            let day_index = ((event_time - first_day) / SECONDS_PER_DAY) as usize;
            if day_index >= buckets.len() {
                continue;
            }
            in_range = in_range.saturating_add(1);
            *by_status.entry(record.status.clone()).or_default() += 1;
            let bucket = &mut buckets[day_index];
            bucket["jobs"] =
                serde_json::json!(bucket["jobs"].as_u64().unwrap_or(0).saturating_add(1));
            if status_names.contains(&record.status.as_str()) {
                bucket[&record.status] = serde_json::json!(bucket[&record.status]
                    .as_u64()
                    .unwrap_or(0)
                    .saturating_add(1));
            }
        }

        serde_json::json!({
            "days": days,
            "from": first_day,
            "to": now,
            "total_jobs": records.len(),
            "jobs_in_range": in_range,
            "running": running,
            "by_status": by_status,
            "daily": buckets
        })
    }

    pub fn output(&self, id: &str, offset: u64) -> Result<serde_json::Value, String> {
        let rec = self
            .get(id)
            .ok_or_else(|| format!("Unknown task_id: {id}"))?;
        let content = std::fs::read(self.log_path(id)).unwrap_or_default();
        let total = content.len() as u64;
        let start = (offset.min(total)) as usize;
        let slice = &content[start..];
        let (text, truncated) =
            crate::util::truncate_output(String::from_utf8_lossy(slice).into_owned(), 64 * 1024);
        Ok(serde_json::json!({
            "task_id": rec.id,
            "job_id": rec.id,
            "status": rec.status,
            "exit_code": rec.exit_code,
            "output": text,
            "offset": offset,
            "next_offset": total,
            "total_bytes": total,
            "truncated": truncated,
        }))
    }

    pub async fn spawn(
        self: &Arc<Self>,
        command: &str,
        cwd: &std::path::Path,
        idempotency_key: &str,
    ) -> Result<JobRecord, String> {
        self.spawn_with_deadline(command, cwd, idempotency_key, None)
            .await
    }

    /// Spawn with an optional hard deadline: past it the process
    /// tree is killed and the task ends failed/timeout, even if the
    /// caller already promoted it to a background task.
    pub async fn spawn_with_deadline(
        self: &Arc<Self>,
        command: &str,
        cwd: &std::path::Path,
        idempotency_key: &str,
        deadline_secs: Option<u64>,
    ) -> Result<JobRecord, String> {
        if !idempotency_key.is_empty() {
            let existing = self
                .records
                .lock()
                .unwrap()
                .values()
                .find(|r| r.idempotency_key == idempotency_key)
                .cloned();
            if let Some(rec) = existing {
                return Ok(rec);
            }
        }

        let id = uuid::Uuid::new_v4().to_string();
        let mut cmd = shell_command(command);
        cmd.current_dir(cwd)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        #[cfg(unix)]
        cmd.process_group(0);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start command: {e}"))?;
        let pid = child.id();

        let rec = JobRecord {
            id: id.clone(),
            command: crate::util::redact_string(command),
            cwd: cwd.to_string_lossy().into_owned(),
            status: "running".into(),
            exit_code: None,
            started_at: crate::util::now_unix(),
            started_time: crate::util::fmt_ts(crate::util::now_unix()),
            finished_at: None,
            idempotency_key: idempotency_key.to_string(),
            pid,
            detail: String::new(),
        };
        self.append_record(&rec);
        self.records.lock().unwrap().insert(id.clone(), rec.clone());
        self.order.lock().unwrap().push(id.clone());

        let log_path = self.log_path(&id);
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&log_path, "");

        if let Some(stdin) = child.stdin.take() {
            self.stdins
                .lock()
                .unwrap()
                .insert(id.clone(), Arc::new(tokio::sync::Mutex::new(Some(stdin))));
        }
        if let Some(stdout) = child.stdout.take() {
            spawn_log_pump(stdout, log_path.clone());
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_pump(stderr, log_path.clone());
        }

        let child = Arc::new(tokio::sync::Mutex::new(child));
        self.children
            .lock()
            .unwrap()
            .insert(id.clone(), child.clone());

        let mgr = self.clone();
        crate::util::spawn_detached(async move {
            let status = {
                let mut guard = child.lock().await;
                guard.wait().await
            };
            mgr.children.lock().unwrap().remove(&id);
            mgr.stdins.lock().unwrap().remove(&id);
            let mut records = mgr.records.lock().unwrap();
            if let Some(rec) = records.get_mut(&id) {
                if rec.status == "running" {
                    match status {
                        Ok(s) if s.success() => {
                            rec.status = "done".into();
                            rec.exit_code = s.code();
                        }
                        Ok(s) => {
                            rec.status = "failed".into();
                            rec.exit_code = s.code();
                        }
                        Err(_) => {
                            rec.status = "failed".into();
                        }
                    }
                    rec.finished_at = Some(crate::util::now_unix());
                    let snapshot = rec.clone();
                    drop(records);
                    mgr.append_record(&snapshot);
                }
            }
        });

        if let Some(deadline) = deadline_secs {
            self.arm_deadline(rec.id.clone(), deadline);
        }
        Ok(rec)
    }

    /// Write to a running task's stdin (interactive commands).
    /// `close_stdin` drops the handle after writing (EOF).
    pub async fn send_input(
        &self,
        id: &str,
        input: &str,
        close_stdin: bool,
    ) -> Result<serde_json::Value, String> {
        if input.len() > 64 * 1024 {
            return Err("send_input exceeds 64 KB cap".into());
        }
        let rec = self
            .get(id)
            .ok_or_else(|| format!("Unknown task_id: {id}"))?;
        if rec.status != "running" {
            return Err(format!("Task {id} is not running (status: {})", rec.status));
        }
        let stdin = self
            .stdins
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or_else(|| format!("Task {id} has no stdin (already closed?)"))?;
        use tokio::io::AsyncWriteExt;
        let mut guard = stdin.lock().await;
        let Some(handle) = guard.as_mut() else {
            return Err(format!("Task {id} stdin is already closed"));
        };
        handle
            .write_all(input.as_bytes())
            .await
            .map_err(|e| format!("send_input failed: {e}"))?;
        handle
            .flush()
            .await
            .map_err(|e| format!("send_input flush failed: {e}"))?;
        if close_stdin {
            *guard = None;
        }
        Ok(serde_json::json!({
            "task_id": id,
            "job_id": id,
            "status": "running",
            "bytes_written": input.len(),
            "stdin_closed": close_stdin,
        }))
    }

    pub fn kill(&self, id: &str) -> Result<JobRecord, String> {
        let mut records = self.records.lock().unwrap();
        let rec = records
            .get_mut(id)
            .ok_or_else(|| format!("Unknown task_id: {id}"))?;
        if rec.status != "running" {
            return Ok(rec.clone());
        }
        if let Some(pid) = rec.pid {
            kill_process_tree(pid);
        }
        rec.status = "killed".into();
        rec.finished_at = Some(crate::util::now_unix());
        let snapshot = rec.clone();
        drop(records);
        self.stdins.lock().unwrap().remove(id);
        self.append_record(&snapshot);
        Ok(snapshot)
    }

    /// Hard-deadline enforcement for promoted run_command tasks.
    fn arm_deadline(self: &Arc<Self>, id: String, deadline_secs: u64) {
        let mgr = self.clone();
        crate::util::spawn_detached(async move {
            tokio::time::sleep(std::time::Duration::from_secs(deadline_secs)).await;
            let snapshot = {
                let mut records = mgr.records.lock().unwrap();
                match records.get_mut(&id) {
                    Some(rec) if rec.status == "running" => {
                        if let Some(pid) = rec.pid {
                            kill_process_tree(pid);
                        }
                        rec.status = "failed".into();
                        rec.detail = format!(
                            "timeout: hard deadline {deadline_secs}s exceeded, process tree killed"
                        );
                        rec.finished_at = Some(crate::util::now_unix());
                        Some(rec.clone())
                    }
                    _ => None,
                }
            };
            if let Some(snapshot) = snapshot {
                mgr.stdins.lock().unwrap().remove(&id);
                mgr.append_record(&snapshot);
            }
        });
    }
}

fn spawn_log_pump<R>(reader: R, log_path: PathBuf)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    crate::util::spawn_detached(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
            {
                let _ = writeln!(f, "{line}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn job_lifecycle_and_idempotency() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = JobManager::load(dir.path());
        let rec = mgr
            .spawn("echo hello-job", dir.path(), "key-1")
            .await
            .unwrap();
        let dup = mgr
            .spawn("echo hello-job", dir.path(), "key-1")
            .await
            .unwrap();
        assert_eq!(rec.id, dup.id);
        for _ in 0..50 {
            if mgr.get(&rec.id).unwrap().status == "done" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let done = mgr.get(&rec.id).unwrap();
        assert_eq!(done.status, "done");
        assert_eq!(done.exit_code, Some(0));
        let out = mgr.output(&rec.id, 0).unwrap();
        assert!(out["output"].as_str().unwrap().contains("hello-job"));
    }

    #[tokio::test]
    async fn running_job_visible_in_list_until_done() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = JobManager::load(dir.path());
        let cmd = if cfg!(windows) {
            "ping -n 3 127.0.0.1 > nul"
        } else {
            "sleep 1"
        };
        let rec = mgr.spawn(cmd, dir.path(), "").await.unwrap();
        // Immediately after spawn the job must appear in list() as running
        // (the UI Jobs tab renders exactly this list).
        let listed = mgr.list();
        let found = listed.iter().find(|j| j.id == rec.id).unwrap();
        assert_eq!(found.status, "running");
        assert_eq!(mgr.running_count(), 1);
        for _ in 0..100 {
            if mgr.get(&rec.id).unwrap().status == "done" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(mgr.list()[0].status, "done");
        assert_eq!(mgr.running_count(), 0);
    }

    #[test]
    fn list_page_paginates_and_filters() {
        let dir = tempfile::tempdir().unwrap();
        let mut lines = String::new();
        for i in 0..120 {
            let rec = JobRecord {
                id: format!("job-{i}"),
                command: format!("echo {i}"),
                cwd: dir.path().to_string_lossy().into_owned(),
                status: if i % 3 == 0 { "failed" } else { "done" }.into(),
                exit_code: Some(0),
                started_at: i,
                started_time: String::new(),
                finished_at: Some(i),
                idempotency_key: String::new(),
                pid: None,
                detail: String::new(),
            };
            lines += &(serde_json::to_string(&rec).unwrap() + "\n");
        }
        std::fs::write(dir.path().join("jobs.jsonl"), lines).unwrap();
        let mgr = JobManager::load(dir.path());
        let (page, total) = mgr.list_page(50, 0, None);
        assert_eq!((page.len(), total), (50, 120));
        assert_eq!(page[0].id, "job-119");
        let (page3, _) = mgr.list_page(50, 100, None);
        assert_eq!(page3.len(), 20);
        assert_eq!(mgr.list().len(), 50);
        let (failed, ftotal) = mgr.list_page(50, 0, Some("failed"));
        assert_eq!(ftotal, 40);
        assert!(failed.iter().all(|j| j.status == "failed"));
        // Oversized limit is clamped, never unbounded.
        assert_eq!(mgr.list_page(100_000, 0, None).0.len(), 120.min(200));
    }

    #[tokio::test]
    async fn interrupted_marking_on_reload() {
        let dir = tempfile::tempdir().unwrap();
        let rec = JobRecord {
            id: "job-x".into(),
            command: "sleep 100".into(),
            cwd: dir.path().to_string_lossy().into_owned(),
            status: "running".into(),
            exit_code: None,
            started_at: 0,
            started_time: String::new(),
            finished_at: None,
            idempotency_key: String::new(),
            pid: None,
            detail: String::new(),
        };
        std::fs::write(
            dir.path().join("jobs.jsonl"),
            serde_json::to_string(&rec).unwrap() + "\n",
        )
        .unwrap();
        let mgr = JobManager::load(dir.path());
        assert_eq!(mgr.get("job-x").unwrap().status, "interrupted");
    }

    #[test]
    fn analytics_aggregates_latest_durable_job_outcomes() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = JobManager::load(dir.path());
        let now = crate::util::now_unix();
        let statuses = ["done", "failed", "killed", "interrupted", "running"];
        for (index, status) in statuses.into_iter().enumerate() {
            let started_at = now - index as i64 * 86_400;
            let record = JobRecord {
                id: format!("analytics-job-{index}"),
                command: "echo test".into(),
                cwd: dir.path().to_string_lossy().into_owned(),
                status: status.into(),
                exit_code: None,
                started_at,
                started_time: String::new(),
                finished_at: if status == "running" {
                    None
                } else {
                    Some(started_at)
                },
                idempotency_key: String::new(),
                pid: None,
                detail: String::new(),
            };
            mgr.append_record(&record);
            mgr.records
                .lock()
                .unwrap()
                .insert(record.id.clone(), record.clone());
            mgr.order.lock().unwrap().push(record.id);
        }

        let analytics = mgr.analytics(7, now);
        assert_eq!(analytics["total_jobs"], 5);
        assert_eq!(analytics["running"], 1);
        assert_eq!(analytics["jobs_in_range"], 5);
        assert_eq!(
            analytics["daily"]
                .as_array()
                .unwrap()
                .iter()
                .map(|bucket| bucket["jobs"].as_u64().unwrap())
                .sum::<u64>(),
            5
        );
        for status in statuses {
            assert_eq!(analytics["by_status"][status], 1);
            assert_eq!(
                analytics["daily"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|bucket| bucket[status].as_u64().unwrap())
                    .sum::<u64>(),
                1
            );
        }

        // The JSONL file is the source of truth after reload.
        let reloaded = JobManager::load(dir.path());
        let after_reload = reloaded.analytics(7, now);
        assert_eq!(after_reload["total_jobs"], 5);
        assert_eq!(
            after_reload["by_status"]["running"],
            serde_json::Value::Null
        );
        assert_eq!(after_reload["by_status"]["interrupted"], 2);
    }
}
