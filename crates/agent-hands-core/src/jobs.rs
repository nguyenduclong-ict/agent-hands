//! Background jobs. Persistence: append-only `jobs.jsonl` (last record per
//! id wins) + one log file per job under `logs/`. Chosen over rusqlite to
//! keep the build lean; see README.

use mxc_sdk::v1::{MxcProcess, WaitResult};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};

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

enum ManagedChild {
    Direct(Child),
    Mxc(MxcProcess),
}

enum ManagedStdin {
    Direct(ChildStdin),
    Mxc(Box<dyn Write + Send>),
}

pub struct JobManager {
    data_dir: PathBuf,
    records: Mutex<HashMap<String, JobRecord>>,
    order: Mutex<Vec<String>>,
    persist_lock: Mutex<()>,
    children: Mutex<HashMap<String, Arc<tokio::sync::Mutex<ManagedChild>>>>,
    /// Child stdin handles, kept apart from `children`: the waiter
    /// holds the Child lock while wait()ing, so send_input through
    /// the Child would deadlock.
    stdins: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<ManagedStdin>>>>>,
}

pub fn shell_command(command: &str) -> Command {
    let mut c = crate::platform::shell_command(command);
    configure_shell_command(&mut c);
    c
}

pub fn shell_command_with_policy(
    command: &str,
    cwd: &std::path::Path,
    policy: &crate::sandbox::EffectivePolicy,
) -> Result<crate::sandbox::SandboxLaunch, String> {
    crate::sandbox::launch(command, cwd, policy)
}

pub fn configure_shell_command(c: &mut Command) {
    // Apply the same refreshed environment to synchronous commands and
    // background tasks so both execution paths see the user's real shell.
    c.envs(crate::shell_env::applied_env());
    #[cfg(windows)]
    crate::util::no_window_tokio(c);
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
            persist_lock: Mutex::new(()),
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
        let _persist_guard = self.persist_lock.lock().unwrap();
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

    /// Remove terminal task history while preserving every currently running task.
    /// Terminal task log files are removed together with the compacted JSONL index.
    pub fn clear_history(&self) -> Result<serde_json::Value, String> {
        let _persist_guard = self.persist_lock.lock().unwrap();
        let file = self.data_dir.join("jobs.jsonl");
        let bytes_before = std::fs::metadata(&file).map(|meta| meta.len()).unwrap_or(0);

        let records_snapshot = self.records.lock().unwrap().clone();
        let order_snapshot = self.order.lock().unwrap().clone();
        let running_ids: std::collections::HashSet<String> = records_snapshot
            .values()
            .filter(|record| record.status == "running")
            .map(|record| record.id.clone())
            .collect();
        let deleted_ids: Vec<String> = records_snapshot
            .values()
            .filter(|record| record.status != "running")
            .map(|record| record.id.clone())
            .collect();

        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Create task history directory failed: {e}"))?;
        }

        let mut compacted = String::new();
        for id in &order_snapshot {
            if running_ids.contains(id) {
                if let Some(record) = records_snapshot.get(id) {
                    let line = serde_json::to_string(record)
                        .map_err(|e| format!("Serialize running task failed: {e}"))?;
                    compacted.push_str(&line);
                    compacted.push('\n');
                }
            }
        }
        std::fs::write(&file, compacted.as_bytes())
            .map_err(|e| format!("Clear task history failed: {e}"))?;

        let mut bytes_freed = bytes_before.saturating_sub(compacted.len() as u64);
        for id in &deleted_ids {
            let log = self.log_path(id);
            if let Ok(meta) = std::fs::metadata(&log) {
                bytes_freed = bytes_freed.saturating_add(meta.len());
            }
            let _ = std::fs::remove_file(log);
        }

        {
            let mut records = self.records.lock().unwrap();
            records.retain(|id, record| record.status == "running" && running_ids.contains(id));
        }
        {
            let mut order = self.order.lock().unwrap();
            order.retain(|id| running_ids.contains(id));
        }

        Ok(serde_json::json!({
            "deleted": deleted_ids.len(),
            "bytes_freed": bytes_freed,
            "running_preserved": running_ids.len(),
        }))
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
        policy: &crate::sandbox::EffectivePolicy,
    ) -> Result<JobRecord, String> {
        self.spawn_with_deadline(command, cwd, idempotency_key, None, policy)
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
        policy: &crate::sandbox::EffectivePolicy,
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
        let launch = shell_command_with_policy(command, cwd, policy)?;

        let log_path = self.log_path(&id);
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&log_path, "");

        let (child, pid, stdin) = match launch {
            crate::sandbox::SandboxLaunch::Direct(mut cmd) => {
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
                let stdin = child.stdin.take().map(ManagedStdin::Direct);
                if let Some(stdout) = child.stdout.take() {
                    spawn_log_pump(stdout, log_path.clone());
                }
                if let Some(stderr) = child.stderr.take() {
                    spawn_log_pump(stderr, log_path.clone());
                }
                (ManagedChild::Direct(child), pid, stdin)
            }
            crate::sandbox::SandboxLaunch::Mxc(mut request) => {
                crate::sandbox::set_timeout(&mut request, deadline_secs);
                let mut process = tokio::task::spawn_blocking(move || {
                    mxc_sdk::v1::spawn(request, Default::default())
                })
                .await
                .map_err(|e| format!("MXC spawn task failed: {e}"))?
                .map_err(|e| format!("Failed to start sandboxed command: {e}"))?;
                let pid = process.id();
                let stdin = process.take_stdin().map(ManagedStdin::Mxc);
                if let Some(stdout) = process.take_stdout() {
                    spawn_blocking_log_pump(stdout, log_path.clone());
                }
                if let Some(stderr) = process.take_stderr() {
                    spawn_blocking_log_pump(stderr, log_path.clone());
                }
                (ManagedChild::Mxc(process), (pid != 0).then_some(pid), stdin)
            }
        };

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

        if let Some(stdin) = stdin {
            self.stdins
                .lock()
                .unwrap()
                .insert(id.clone(), Arc::new(tokio::sync::Mutex::new(Some(stdin))));
        }

        let child = Arc::new(tokio::sync::Mutex::new(child));
        self.children
            .lock()
            .unwrap()
            .insert(id.clone(), child.clone());

        let mgr = self.clone();
        crate::util::spawn_detached(async move {
            let status = wait_managed_child(child.clone()).await;
            mgr.children.lock().unwrap().remove(&id);
            mgr.stdins.lock().unwrap().remove(&id);
            let mut records = mgr.records.lock().unwrap();
            if let Some(rec) = records.get_mut(&id) {
                if rec.status == "running" {
                    match status {
                        Ok(Some(code)) if code == 0 => {
                            rec.status = "done".into();
                            rec.exit_code = Some(code);
                        }
                        Ok(code) => {
                            rec.status = "failed".into();
                            rec.exit_code = code;
                        }
                        Err(err) => {
                            rec.status = "failed".into();
                            rec.detail = err;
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
        let mut guard = stdin.lock().await;
        let Some(handle) = guard.as_mut() else {
            return Err(format!("Task {id} stdin is already closed"));
        };
        match handle {
            ManagedStdin::Direct(handle) => {
                use tokio::io::AsyncWriteExt;
                handle
                    .write_all(input.as_bytes())
                    .await
                    .map_err(|e| format!("send_input failed: {e}"))?;
                handle
                    .flush()
                    .await
                    .map_err(|e| format!("send_input flush failed: {e}"))?;
            }
            ManagedStdin::Mxc(handle) => {
                handle
                    .write_all(input.as_bytes())
                    .map_err(|e| format!("send_input failed: {e}"))?;
                handle
                    .flush()
                    .map_err(|e| format!("send_input flush failed: {e}"))?;
            }
        }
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

async fn wait_managed_child(
    child: Arc<tokio::sync::Mutex<ManagedChild>>,
) -> Result<Option<i32>, String> {
    let is_mxc = matches!(&*child.lock().await, ManagedChild::Mxc(_));
    if is_mxc {
        tokio::task::spawn_blocking(move || {
            let mut guard = child.blocking_lock();
            match &mut *guard {
                ManagedChild::Mxc(process) => match process.wait() {
                    Ok(WaitResult::Exited(code)) => Ok(Some(code)),
                    Ok(WaitResult::TimedOut) => Err("sandbox process timed out".into()),
                    Err(error) => Err(format!("sandbox wait failed: {error}")),
                },
                ManagedChild::Direct(_) => unreachable!("managed child changed type"),
            }
        })
        .await
        .map_err(|error| format!("sandbox wait task failed: {error}"))?
    } else {
        let mut guard = child.lock().await;
        match &mut *guard {
            ManagedChild::Direct(child) => child
                .wait()
                .await
                .map(|status| status.code())
                .map_err(|error| format!("process wait failed: {error}")),
            ManagedChild::Mxc(_) => unreachable!("managed child changed type"),
        }
    }
}

fn spawn_blocking_log_pump<R>(reader: R, log_path: PathBuf)
where
    R: Read + Send + 'static,
{
    crate::util::spawn_detached(async move {
        let _ = tokio::task::spawn_blocking(move || {
            let mut reader = reader;
            let mut file = match std::fs::OpenOptions::new().append(true).open(&log_path) {
                Ok(file) => file,
                Err(_) => return,
            };
            let mut buffer = [0u8; 8192];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        let _ = file.write_all(&buffer[..n]);
                        let _ = file.flush();
                    }
                    Err(_) => break,
                }
            }
        })
        .await;
    });
}

fn spawn_log_pump<R>(reader: R, log_path: PathBuf)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    crate::util::spawn_detached(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(&log_path) {
                let _ = writeln!(f, "{line}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy(dir: &std::path::Path) -> crate::sandbox::EffectivePolicy {
        crate::sandbox::EffectivePolicy {
            permission_mode: crate::config::PermissionMode::Full,
            sandbox_mode: crate::config::SandboxMode::Disabled,
            allowed_roots: vec![dir.to_path_buf()],
        }
    }

    #[tokio::test]
    async fn job_lifecycle_and_idempotency() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = JobManager::load(dir.path());
        let policy = test_policy(dir.path());
        let rec = mgr
            .spawn("echo hello-job", dir.path(), "key-1", &policy)
            .await
            .unwrap();
        let dup = mgr
            .spawn("echo hello-job", dir.path(), "key-1", &policy)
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
        let policy = test_policy(dir.path());
        let rec = mgr.spawn(cmd, dir.path(), "", &policy).await.unwrap();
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
    fn clear_history_removes_terminal_tasks_but_preserves_running_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = JobManager::load(dir.path());

        let done = JobRecord {
            id: "done-task".into(),
            command: "echo done".into(),
            cwd: dir.path().to_string_lossy().into_owned(),
            status: "done".into(),
            exit_code: Some(0),
            started_at: 1,
            started_time: String::new(),
            finished_at: Some(2),
            idempotency_key: String::new(),
            pid: None,
            detail: String::new(),
        };
        let running = JobRecord {
            id: "running-task".into(),
            command: "long-running".into(),
            cwd: dir.path().to_string_lossy().into_owned(),
            status: "running".into(),
            exit_code: None,
            started_at: 3,
            started_time: String::new(),
            finished_at: None,
            idempotency_key: String::new(),
            pid: Some(1234),
            detail: String::new(),
        };

        mgr.append_record(&done);
        mgr.append_record(&running);
        mgr.records
            .lock()
            .unwrap()
            .insert(done.id.clone(), done.clone());
        mgr.records
            .lock()
            .unwrap()
            .insert(running.id.clone(), running.clone());
        mgr.order
            .lock()
            .unwrap()
            .extend([done.id.clone(), running.id.clone()]);

        std::fs::create_dir_all(dir.path().join("logs")).unwrap();
        std::fs::write(mgr.log_path(&done.id), "done output").unwrap();
        std::fs::write(mgr.log_path(&running.id), "live output").unwrap();

        let result = mgr.clear_history().unwrap();
        assert_eq!(result["deleted"], 1);
        assert_eq!(result["running_preserved"], 1);
        assert!(mgr.get(&done.id).is_none());
        assert_eq!(mgr.get(&running.id).unwrap().status, "running");
        assert!(!mgr.log_path(&done.id).exists());
        assert!(mgr.log_path(&running.id).exists());

        let persisted = std::fs::read_to_string(dir.path().join("jobs.jsonl")).unwrap();
        let records: Vec<JobRecord> = persisted
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id, running.id);
        assert_eq!(records[0].status, "running");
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
