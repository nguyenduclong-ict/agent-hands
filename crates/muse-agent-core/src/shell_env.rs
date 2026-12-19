//! Shell-environment harvesting (VS Code style).
//!
//! Boss: "làm sao để agent nhận đủ như khi anh chạy powershell" — the
//! agent environment must match his interactive PowerShell, not just
//! the registry PATH. Tools added by his PowerShell profile or a
//! version manager (fnm/nvm/volta) only exist inside that shell.
//!
//! On startup (background thread) and on demand we run PowerShell
//! WITH profile, dump its environment between marker lines, cache it,
//! and apply it to run_command / background jobs / diagnostics.
//! Harvested vars win for PATH and tool vars; agent process vars not
//! present in the shell are kept. If harvesting fails we fall back to
//! the refreshed registry PATH (diagnostics::refreshed_path_env).
//!
//! Note: this runs the user's own PowerShell profile scripts, exactly
//! like opening PowerShell. That is the point, and it is documented
//! in the UI/README.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone)]
pub struct HarvestedEnv {
    pub vars: Vec<(String, String)>,
    /// e.g. "PowerShell profile (pwsh)" / "PowerShell profile (Windows PowerShell)"
    pub source: String,
    pub harvested_at: String,
}

fn cache() -> &'static Mutex<Option<HarvestedEnv>> {
    static CACHE: OnceLock<Mutex<Option<HarvestedEnv>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

pub fn cached() -> Option<HarvestedEnv> {
    cache().lock().unwrap().clone()
}

/// Extract the payload between marker lines, ignoring profile noise
/// (banners, prompts, module messages) printed before/after.
pub fn extract_marked(stdout: &str) -> Option<String> {
    let begin = stdout.find("__MUSE_ENV_BEGIN__")?;
    let rest = &stdout[begin + "__MUSE_ENV_BEGIN__".len()..];
    let end = rest.find("__MUSE_ENV_END__")?;
    Some(rest[..end].trim().to_string())
}

/// Parse `Get-ChildItem Env: | Select Name,Value | ConvertTo-Json`.
/// PowerShell emits a bare object (not array) for a single entry.
pub fn parse_env_json(text: &str) -> Option<Vec<(String, String)>> {
    let value: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
    let items: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(a) => a.iter().collect(),
        serde_json::Value::Object(_) => vec![&value],
        _ => return None,
    };
    let mut vars = Vec::new();
    for item in items {
        let name = item.get("Name").and_then(|v| v.as_str())?;
        let val = item
            .get("Value")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !name.is_empty() {
            vars.push((name.to_string(), val));
        }
    }
    if vars.is_empty() {
        None
    } else {
        Some(vars)
    }
}

/// Merge process env with harvested shell env. Harvested wins
/// (case-insensitive key match, Windows semantics); process vars the
/// shell does not have are kept, except that a harvested PATH fully
/// replaces the stale process PATH.
pub fn merge_env(
    process: Vec<(String, String)>,
    harvested: &[(String, String)],
) -> Vec<(String, String)> {
    let mut map: HashMap<String, (String, String)> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for (k, v) in process {
        let key = k.to_lowercase();
        if !map.contains_key(&key) {
            order.push(key.clone());
        }
        map.insert(key, (k, v));
    }
    for (k, v) in harvested {
        let key = k.to_lowercase();
        if !map.contains_key(&key) {
            order.push(key.clone());
        }
        map.insert(key, (k.clone(), v.clone()));
    }
    order
        .into_iter()
        .filter_map(|key| map.remove(&key))
        .collect()
}

/// Environment applied to spawned commands/jobs.
pub fn applied_env() -> Vec<(String, String)> {
    let process: Vec<(String, String)> = std::env::vars().collect();
    match cached() {
        Some(h) => merge_env(process, &h.vars),
        None => {
            // Harvest not done/failed: at least give commands the
            // refreshed registry PATH instead of the stale snapshot.
            let path = crate::diagnostics::refreshed_path_env()
                .to_string_lossy()
                .into_owned();
            merge_env(process, &[("PATH".to_string(), path)])
        }
    }
}

/// Effective PATH dirs for diagnostics resolution: harvested PATH if
/// available, else refreshed registry PATH.
pub fn effective_path_dirs() -> Vec<std::path::PathBuf> {
    if let Some(h) = cached() {
        if let Some((_, path)) = h
            .vars
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
        {
            let mut dirs: Vec<std::path::PathBuf> =
                std::env::split_paths(path).collect();
            // Keep version-manager/registry dirs as a safety net.
            for d in crate::diagnostics::refreshed_path_dirs() {
                if !dirs.contains(&d) {
                    dirs.push(d);
                }
            }
            return dirs;
        }
    }
    crate::diagnostics::refreshed_path_dirs()
}

pub fn env_source_label() -> (String, Option<String>) {
    match cached() {
        Some(h) => (h.source, Some(h.harvested_at)),
        None => (
            "Registry PATH (Machine+User) — chưa harvest được PowerShell".into(),
            None,
        ),
    }
}

#[cfg(windows)]
fn find_powershell() -> Option<(std::path::PathBuf, &'static str)> {
    // Prefer pwsh (PowerShell 7) if present, else Windows PowerShell.
    for dir in crate::diagnostics::refreshed_path_dirs() {
        let p = dir.join("pwsh.exe");
        if p.is_file() {
            return Some((p, "PowerShell profile (pwsh)"));
        }
    }
    let system_root = std::env::var_os("SystemRoot")?;
    let p = std::path::PathBuf::from(system_root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if p.is_file() {
        Some((p, "PowerShell profile (Windows PowerShell)"))
    } else {
        None
    }
}

/// Run the harvest now (blocking, 15s timeout). Returns the source
/// label on success. Safe to call from a plain thread.
pub fn harvest() -> Result<String, String> {
    #[cfg(windows)]
    {
        let (exe, source) =
            find_powershell().ok_or("không tìm thấy pwsh/powershell.exe")?;
        let script = "[Console]::Out.WriteLine('__MUSE_ENV_BEGIN__'); \
                      Get-ChildItem Env: | Select-Object Name,Value | ConvertTo-Json -Compress; \
                      [Console]::Out.WriteLine('__MUSE_ENV_END__')";
        let mut cmd = std::process::Command::new(&exe);
        // No -NoProfile: the profile is exactly what we want to match.
        cmd.args(["-NoLogo", "-Command", script])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        crate::util::no_window_std(&mut cmd);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("không chạy được PowerShell để harvest env: {e}"))?;
        // Drain stdout on a thread so a chatty profile cannot deadlock.
        let mut stdout_pipe = child.stdout.take();
        let reader = std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = String::new();
            if let Some(p) = stdout_pipe.as_mut() {
                let _ = p.read_to_string(&mut buf);
            }
            buf
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if std::time::Instant::now() > deadline {
                        let _ = child.kill();
                        return Err(
                            "harvest môi trường PowerShell quá 15s — profile có thể đang chờ nhập liệu"
                                .into(),
                        );
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(e) => return Err(format!("harvest env lỗi: {e}")),
            }
        }
        let stdout = reader.join().unwrap_or_default();
        let payload = extract_marked(&stdout)
            .ok_or("không thấy marker env trong output PowerShell (profile lỗi?)")?;
        let vars = parse_env_json(&payload)
            .ok_or("không parse được env JSON từ PowerShell")?;
        let harvested = HarvestedEnv {
            vars,
            source: source.to_string(),
            harvested_at: crate::util::fmt_ts(crate::util::now_unix()),
        };
        *cache().lock().unwrap() = Some(harvested);
        Ok(source.to_string())
    }
    #[cfg(not(windows))]
    {
        Err("shell env harvesting chỉ hỗ trợ Windows".into())
    }
}

/// Fire-and-forget harvest at startup; failures keep the registry
/// PATH fallback and are visible via env_source_label().
pub fn harvest_in_background() {
    std::thread::spawn(|| {
        let _ = harvest();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_marked_ignores_profile_noise() {
        let out = "Welcome banner\nfnm env loaded\n__MUSE_ENV_BEGIN__\n[{\"Name\":\"PATH\",\"Value\":\"C:\\\\x\"}]\n__MUSE_ENV_END__\ntrailing";
        assert_eq!(
            extract_marked(out).unwrap(),
            "[{\"Name\":\"PATH\",\"Value\":\"C:\\\\x\"}]"
        );
        assert!(extract_marked("no markers").is_none());
    }

    #[test]
    fn parse_env_json_array_and_single_object() {
        let vars = parse_env_json(
            r#"[{"Name":"PATH","Value":"C:\\a;C:\\b"},{"Name":"FNM_DIR","Value":"C:\\fnm"}]"#,
        )
        .unwrap();
        assert_eq!(vars.len(), 2);
        assert_eq!(vars[0].0, "PATH");
        let single = parse_env_json(r#"{"Name":"PATH","Value":"C:\\a"}"#).unwrap();
        assert_eq!(single.len(), 1);
        assert!(parse_env_json("not json").is_none());
        assert!(parse_env_json("[]").is_none());
    }

    #[test]
    fn merge_harvested_wins_case_insensitive() {
        let process = vec![
            ("Path".to_string(), "C:\\stale".to_string()),
            ("AGENT_ONLY".to_string(), "1".to_string()),
        ];
        let harvested = vec![
            ("PATH".to_string(), "C:\\fresh;C:\\node".to_string()),
            ("FNM_DIR".to_string(), "C:\\fnm".to_string()),
        ];
        let merged = merge_env(process, &harvested);
        let get = |k: &str| {
            merged
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(k))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get("PATH").unwrap(), "C:\\fresh;C:\\node");
        assert_eq!(get("AGENT_ONLY").unwrap(), "1");
        assert_eq!(get("FNM_DIR").unwrap(), "C:\\fnm");
        // No duplicate PATH keys.
        assert_eq!(
            merged
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("path"))
                .count(),
            1
        );
    }
}
