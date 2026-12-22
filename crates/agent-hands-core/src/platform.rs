//! Platform boundary for shell execution and environment discovery.
//!
//! Core policy is OS-neutral. This module contains the shell and operating
//! system environment mechanics used by run_command/run_task.

use std::path::PathBuf;

pub fn shell_command(command: &str) -> tokio::process::Command {
    #[cfg(windows)]
    {
        if let Some(spec) = windows_delete_compat(command) {
            let mut c = tokio::process::Command::new("powershell.exe");
            c.args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                WINDOWS_DELETE_SCRIPT,
            ]);
            c.env("AGENT_HANDS_DELETE_SPEC", spec);
            return c;
        }

        let mut c = tokio::process::Command::new("cmd");
        c.args(["/C", command]);
        c
    }

    #[cfg(unix)]
    {
        let shell = std::env::var_os("SHELL")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .unwrap_or_else(|| {
                if cfg!(target_os = "macos") {
                    PathBuf::from("/bin/zsh")
                } else {
                    PathBuf::from("/bin/sh")
                }
            });
        let mut c = tokio::process::Command::new(shell);
        c.args(["-lc", command]);
        c
    }
}

#[cfg(windows)]
const WINDOWS_DELETE_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$items = ConvertFrom-Json $env:AGENT_HANDS_DELETE_SPEC
foreach ($item in $items) {
    $path = [string]$item.path
    $targets = if ([bool]$item.wildcard) {
        @(Get-ChildItem -Path $path -Force -ErrorAction Stop)
    } else {
        @(Get-Item -LiteralPath $path -Force -ErrorAction Stop)
    }

    foreach ($target in $targets) {
        if ($target.PSIsContainer) {
            throw "del/erase compatibility only removes files: $($target.FullName)"
        }
        if ([bool]$item.force -and $target.IsReadOnly) {
            $target.IsReadOnly = $false
        }
        [System.IO.File]::Delete($target.FullName)
    }
}
"#;

#[cfg(windows)]
fn windows_delete_compat(command: &str) -> Option<String> {
    let trimmed = command.trim();
    let lower = trimmed.to_ascii_lowercase();
    let (verb, rest) = if lower == "del" {
        ("del", "")
    } else if lower.starts_with("del ") {
        ("del", &trimmed[4..])
    } else if lower == "erase" {
        ("erase", "")
    } else if lower.starts_with("erase ") {
        ("erase", &trimmed[6..])
    } else {
        return None;
    };

    let _ = verb;
    if rest.is_empty() || rest.contains(['&', '|', '>', '<', '\n', '\r']) {
        return None;
    }

    let mut force = false;
    let mut paths = Vec::new();
    let mut unsupported = false;

    for token in windows_shell_tokens(rest) {
        if token.starts_with('/') && token.len() >= 2 {
            match token[1..].to_ascii_lowercase().as_str() {
                "f" | "q" | "a" => {
                    if token[1..].eq_ignore_ascii_case("f") {
                        force = true;
                    }
                }
                _ => unsupported = true,
            }
        } else if !token.is_empty() {
            paths.push(token);
        }
    }

    if unsupported || paths.is_empty() {
        return None;
    }

    let items: Vec<serde_json::Value> = paths
        .into_iter()
        .map(|path| {
            serde_json::json!({
                "path": path,
                "wildcard": path.contains(['*', '?']),
                "force": force,
            })
        })
        .collect();

    serde_json::to_string(&items).ok()
}

#[cfg(windows)]
fn windows_shell_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => quoted = !quoted,
            '\\' if quoted && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            c if c.is_whitespace() && !quoted => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }

    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

pub fn refreshed_environment() -> Vec<(String, String)> {
    #[cfg(windows)]
    {
        windows_registry_environment().unwrap_or_else(|_| std::env::vars().collect())
    }

    #[cfg(not(windows))]
    {
        std::env::vars().collect()
    }
}

#[cfg(windows)]
fn windows_registry_environment() -> Result<Vec<(String, String)>, String> {
    use std::collections::HashMap;
    use std::process::Command;

    let exe = std::env::var_os("SystemRoot")
        .map(|r| {
            PathBuf::from(r)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
        })
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("powershell.exe"));

    let machine = read_registry_scope(&exe, "Machine")?;
    let user = read_registry_scope(&exe, "User")?;

    let mut map: HashMap<String, (String, String)> = HashMap::new();
    let mut order = Vec::<String>::new();

    for (k, v) in std::env::vars() {
        insert_case_insensitive(&mut map, &mut order, k, v);
    }
    for (k, v) in machine.iter().chain(user.iter()) {
        insert_case_insensitive(&mut map, &mut order, k.clone(), v.clone());
    }

    if let (Some(machine_path), Some(user_path)) = (
        find_case_insensitive(&machine, "PATH"),
        find_case_insensitive(&user, "PATH"),
    ) {
        let merged = if machine_path.is_empty() {
            user_path.to_string()
        } else if user_path.is_empty() {
            machine_path.to_string()
        } else {
            format!("{machine_path};{user_path}")
        };
        insert_case_insensitive(&mut map, &mut order, "PATH".into(), merged);
    }

    let _ = Command::new("cmd");
    Ok(order
        .into_iter()
        .filter_map(|key| map.remove(&key))
        .collect())
}

#[cfg(windows)]
fn read_registry_scope(exe: &PathBuf, scope: &str) -> Result<Vec<(String, String)>, String> {
    let script = format!(
        "[Environment]::GetEnvironmentVariables('{scope}') | ConvertTo-Json -Compress -Depth 4"
    );
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["-NoLogo", "-NoProfile", "-Command", &script]);
    crate::util::no_window_std(&mut cmd);
    let out = cmd
        .output()
        .map_err(|e| format!("cannot read Windows {scope} environment: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Windows {scope} environment query failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let value: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("invalid Windows {scope} environment JSON: {e}"))?;
    match value {
        serde_json::Value::Object(map) => Ok(map
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect()),
        _ => Err(format!("Windows {scope} environment was not an object")),
    }
}

#[cfg(windows)]
fn find_case_insensitive<'a>(vars: &'a [(String, String)], key: &str) -> Option<&'a str> {
    vars.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

#[cfg(windows)]
fn insert_case_insensitive(
    map: &mut std::collections::HashMap<String, (String, String)>,
    order: &mut Vec<String>,
    key: String,
    value: String,
) {
    let norm = key.to_ascii_lowercase();
    if !map.contains_key(&norm) {
        order.push(norm.clone());
    }
    map.insert(norm, (key, value));
}

pub fn harvest_login_environment() -> Result<(Vec<(String, String)>, String), String> {
    #[cfg(windows)]
    {
        harvest_windows()
    }

    #[cfg(unix)]
    {
        harvest_unix()
    }
}

#[cfg(windows)]
fn harvest_windows() -> Result<(Vec<(String, String)>, String), String> {
    use std::io::Read;

    let base = refreshed_environment();
    let exe = find_powershell().ok_or("không tìm thấy pwsh/powershell.exe")?;
    let source = if exe
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .eq_ignore_ascii_case("pwsh")
    {
        "PowerShell profile (pwsh)"
    } else {
        "PowerShell profile (Windows PowerShell)"
    };

    let script = "[Console]::Out.WriteLine('__AGENT_HANDS_ENV_BEGIN__'); Get-ChildItem Env: | Select-Object Name,Value | ConvertTo-Json -Compress; [Console]::Out.WriteLine('__AGENT_HANDS_ENV_END__')";
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(["-NoLogo", "-Command", script])
        .envs(base)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    crate::util::no_window_std(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("không chạy được PowerShell để harvest env: {e}"))?;
    let mut stdout_pipe = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(pipe) = stdout_pipe.as_mut() {
            let _ = pipe.read_to_string(&mut buf);
        }
        buf
    });

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() <= deadline => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Ok(None) => {
                let _ = child.kill();
                return Err(
                    "harvest môi trường PowerShell quá 15s — profile có thể đang chờ nhập liệu"
                        .into(),
                );
            }
            Err(e) => return Err(format!("harvest env lỗi: {e}")),
        }
    }

    let stdout = reader.join().unwrap_or_default();
    let payload = extract_marked(&stdout)
        .ok_or("không thấy marker env trong output PowerShell (profile lỗi?)")?;
    let vars = parse_json_env(payload)?;
    Ok((vars, source.into()))
}

#[cfg(windows)]
fn find_powershell() -> Option<PathBuf> {
    for dir in crate::diagnostics::refreshed_path_dirs() {
        let p = dir.join("pwsh.exe");
        if p.is_file() {
            return Some(p);
        }
    }
    let system_root = std::env::var_os("SystemRoot")?;
    let p = PathBuf::from(system_root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    p.is_file().then_some(p)
}

#[cfg(unix)]
fn harvest_unix() -> Result<(Vec<(String, String)>, String), String> {
    use std::io::Read;

    let shell = std::env::var_os("SHELL")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                PathBuf::from("/bin/zsh")
            } else {
                PathBuf::from("/bin/bash")
            }
        });

    let mut child = std::process::Command::new(&shell)
        .args(["-lic", "env -0"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start login shell {}: {e}", shell.display()))?;

    let mut stdout_pipe = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe.as_mut() {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(format!("login shell exited unsuccessfully: {status}"));
                }
                break;
            }
            Ok(None) if std::time::Instant::now() <= deadline => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Ok(None) => {
                let _ = child.kill();
                return Err("login shell environment harvest exceeded 15s".into());
            }
            Err(e) => return Err(format!("login shell wait failed: {e}")),
        }
    }

    let bytes = reader.join().unwrap_or_default();
    let mut vars = Vec::new();
    for item in bytes.split(|b| *b == 0) {
        if item.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(item);
        if let Some((k, v)) = text.split_once('=') {
            if !k.is_empty() {
                vars.push((k.to_string(), v.to_string()));
            }
        }
    }
    if vars.is_empty() {
        return Err("login shell returned an empty environment".into());
    }
    Ok((vars, format!("login shell ({})", shell.display())))
}

fn extract_marked(stdout: &str) -> Option<&str> {
    let begin = stdout.find("__AGENT_HANDS_ENV_BEGIN__")?;
    let rest = &stdout[begin + "__AGENT_HANDS_ENV_BEGIN__".len()..];
    let end = rest.find("__AGENT_HANDS_ENV_END__")?;
    Some(rest[..end].trim())
}

fn parse_json_env(text: &str) -> Result<Vec<(String, String)>, String> {
    let value: serde_json::Value =
        serde_json::from_str(text.trim()).map_err(|e| format!("không parse được env JSON: {e}"))?;
    let items = match value {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Object(o) => vec![serde_json::Value::Object(o)],
        _ => return Err("env JSON không phải object/array".into()),
    };
    let mut vars = Vec::new();
    for item in items {
        let name = item
            .get("Name")
            .and_then(|v| v.as_str())
            .ok_or("env JSON thiếu Name")?;
        let value = item
            .get("Value")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        vars.push((name.to_string(), value));
    }
    Ok(vars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_command_uses_platform_shell() {
        let _ = shell_command("echo hi");
    }

    #[test]
    fn refreshed_environment_contains_path() {
        assert!(refreshed_environment()
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("PATH")));
    }

    #[cfg(windows)]
    #[test]
    fn windows_delete_compat_handles_simple_del() {
        let spec = windows_delete_compat(r#"del /f /q "C:\workspace\hello world.txt""#)
            .expect("simple del should use the compatibility path");
        let items: Vec<serde_json::Value> = serde_json::from_str(&spec).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["path"], r#"C:\workspace\hello world.txt"#);
        assert_eq!(items[0]["force"], true);
        assert_eq!(items[0]["wildcard"], false);
    }

    #[cfg(windows)]
    #[test]
    fn windows_delete_compat_handles_quoted_wildcard() {
        let spec = windows_delete_compat(r#"erase /q "C:\workspace\*.tmp""#)
            .expect("quoted wildcard erase should use the compatibility path");
        let items: Vec<serde_json::Value> = serde_json::from_str(&spec).unwrap();
        assert_eq!(items[0]["wildcard"], true);
        assert_eq!(items[0]["force"], false);
    }

    #[cfg(windows)]
    #[test]
    fn windows_delete_compat_keeps_compound_commands_on_cmd() {
        assert!(windows_delete_compat(r#"del "C:\workspace\a.txt" && echo done"#).is_none());
    }
}
