use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
pub struct Diagnostics {
    pub os: String,
    pub arch: String,
    pub cpu_cores: usize,
    pub ram_total_mb: Option<u64>,
    pub ram_available_mb: Option<u64>,
    pub disk_free_mb: Option<u64>,
    pub gpu: Option<String>,
    pub cloudflared_path: Option<String>,
    pub cloudflared_version: Option<String>,
    pub ffmpeg_present: bool,
    pub node_present: bool,
    pub node_path: Option<String>,
    pub ffmpeg_path: Option<String>,
    pub env_source: String,
    pub env_harvested_at: Option<String>,
}

// ---- PATH refresh -------------------------------------------------------
// The agent is usually autostarted at logon, so its process PATH is a
// stale snapshot. Tools installed later, or added by a PowerShell
// profile / version manager (fnm, nvm, volta), never appear in it —
// boss saw "node: không" while node worked in his PowerShell.
// Diagnostics and spawned commands therefore use a refreshed PATH:
// process PATH + registry Machine/User PATH (Windows) + common
// version-manager locations.

/// Expand %VAR% references using the process environment
/// (case-insensitive, like Windows). Unknown vars are left as-is.
pub fn expand_env_vars(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                let value = std::env::vars_os()
                    .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.to_string_lossy().into_owned());
                match value {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn dedupe_dirs(dirs: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for d in dirs {
        if d.as_os_str().is_empty() {
            continue;
        }
        let key = d
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_lowercase();
        if !seen.contains(&key) {
            seen.push(key);
            out.push(d);
        }
    }
    out
}

#[cfg(windows)]
fn version_manager_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = dirs::home_dir();
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let localappdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    if let Some(h) = &home {
        dirs.push(h.join(".volta").join("bin"));
        dirs.push(h.join("scoop").join("shims"));
    }
    if let Some(a) = &appdata {
        // fnm default alias, nvm-windows symlink dir
        dirs.push(a.join("fnm").join("aliases").join("default"));
        dirs.push(a.join("nvm"));
    }
    if let Some(l) = &localappdata {
        dirs.push(l.join("fnm").join("aliases").join("default"));
        dirs.push(l.join("Programs").join("nodejs"));
    }
    for var in ["FNM_DIR", "NVM_HOME", "NVM_SYMLINK", "VOLTA_HOME"] {
        if let Some(v) = std::env::var_os(var) {
            let p = PathBuf::from(v);
            dirs.push(p.join("aliases").join("default"));
            dirs.push(p.join("bin"));
            dirs.push(p);
        }
    }
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        dirs.push(PathBuf::from(pf).join("nodejs"));
    }
    dirs
}

pub fn refreshed_path_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    {
        // Registry first: it is the current truth, process PATH may be
        // a stale logon snapshot. Machine then User, like Windows.
        for (root, subkey) in [
            (
                winreg::HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
            ),
            (winreg::HKEY_CURRENT_USER, "Environment"),
        ] {
            if let Some(path) = winreg::read_string(root, subkey, "Path") {
                dirs.extend(std::env::split_paths(&expand_env_vars(&path)));
            }
        }
        dirs.extend(version_manager_dirs());
    }
    if let Ok(path) = std::env::var("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    dedupe_dirs(dirs)
}

/// Refreshed PATH as an env value for spawned commands/jobs.
pub fn refreshed_path_env() -> std::ffi::OsString {
    std::env::join_paths(refreshed_path_dirs())
        .unwrap_or_else(|_| std::env::var_os("PATH").unwrap_or_default())
}

pub fn which_path(name: &str) -> Option<String> {
    let candidates: Vec<String> = if cfg!(windows) {
        vec![
            format!("{name}.exe"),
            format!("{name}.cmd"),
            format!("{name}.bat"),
        ]
    } else {
        vec![name.to_string()]
    };
    for dir in crate::shell_env::effective_path_dirs() {
        for exe in &candidates {
            let p = dir.join(exe);
            if p.is_file() {
                return Some(p.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn which(name: &str) -> bool {
    let candidates: Vec<String> = if cfg!(windows) {
        vec![
            format!("{name}.exe"),
            format!("{name}.cmd"),
            format!("{name}.bat"),
        ]
    } else {
        vec![name.to_string()]
    };
    crate::shell_env::effective_path_dirs()
        .iter()
        .any(|dir| candidates.iter().any(|exe| dir.join(exe).is_file()))
}

// ---- RAM / disk ----------------------------------------------------------

fn ram_mb() -> (Option<u64>, Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
            let mut total = None;
            let mut avail = None;
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    total = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                        .map(|kb| kb / 1024);
                }
                if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    avail = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                        .map(|kb| kb / 1024);
                }
            }
            return (total, avail);
        }
    }
    #[cfg(windows)]
    {
        return winapi::ram_mb();
    }
    #[allow(unreachable_code)]
    (None, None)
}

fn disk_free_mb(path: &std::path::Path) -> Option<u64> {
    #[cfg(unix)]
    unsafe {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut stat) == 0 {
            return Some((stat.f_bavail as u64 * stat.f_frsize as u64) / (1024 * 1024));
        }
        None
    }
    #[cfg(windows)]
    {
        winapi::disk_free_mb(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

// ---- GPU -----------------------------------------------------------------
// In a GPU-passthrough VM, C:\Windows\System32\nvidia-smi.exe exists but
// refuses non-admin callers ("you do not have sufficient permissions").
// That is NOT "no GPU". Distinguish not-found / permission-denied /
// no-device, and fall back to the display-adapter name from the
// registry (no admin needed) so diagnostics shows the passthrough GPU.
// The agent must never need elevation for this.

#[derive(Debug, PartialEq, Eq)]
enum SmiOutcome {
    Ok(String),
    NotFound,
    PermissionDenied,
    Failed(String),
}

fn classify_smi(success: bool, stdout: &str, stderr: &str) -> SmiOutcome {
    let combined = format!("{stdout}\n{stderr}");
    if success && !stdout.trim().is_empty() {
        return SmiOutcome::Ok(stdout.trim().to_string());
    }
    let lower = combined.to_lowercase();
    if lower.contains("sufficient permissions") || lower.contains("access is denied") {
        return SmiOutcome::PermissionDenied;
    }
    let first = combined
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
        .unwrap_or("nvidia-smi failed")
        .to_string();
    SmiOutcome::Failed(first)
}

/// Display adapter names from the registry display class
/// (DriverDesc under ...\Class\{4d36e968-...}\000N). No admin needed.
/// Cached: adapter set does not change while the agent runs.
#[cfg(windows)]
fn adapter_names() -> Option<String> {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Option<String>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let class =
                "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
            let mut names: Vec<String> = Vec::new();
            for i in 0..16 {
                let subkey = format!("{class}\\{i:04}");
                if let Some(desc) =
                    winreg::read_string(winreg::HKEY_LOCAL_MACHINE, &subkey, "DriverDesc")
                {
                    let desc = desc.trim().to_string();
                    if !desc.is_empty() && !names.contains(&desc) {
                        names.push(desc);
                    }
                }
            }
            if names.is_empty() {
                None
            } else {
                Some(names.join("; "))
            }
        })
        .clone()
}

fn gpu_info() -> Option<String> {
    #[cfg(windows)]
    let smi_path = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("System32").join("nvidia-smi.exe"))
        .filter(|p| p.is_file())
        .map(|p| p.into_os_string())
        .unwrap_or_else(|| "nvidia-smi".into());
    #[cfg(not(windows))]
    let smi_path = std::ffi::OsString::from("nvidia-smi");

    let mut cmd = std::process::Command::new(&smi_path);
    cmd.args([
        "--query-gpu=name,memory.total,memory.used",
        "--format=csv,noheader",
    ]);
    crate::util::no_window_std(&mut cmd);
    let outcome = match cmd.output() {
        Ok(out) => classify_smi(
            out.status.success(),
            &String::from_utf8_lossy(&out.stdout),
            &String::from_utf8_lossy(&out.stderr),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SmiOutcome::NotFound,
        Err(e) => SmiOutcome::Failed(e.to_string()),
    };

    match outcome {
        SmiOutcome::Ok(s) => Some(s),
        SmiOutcome::PermissionDenied => {
            #[cfg(windows)]
            let adapter = adapter_names();
            #[cfg(not(windows))]
            let adapter: Option<String> = None;
            Some(match adapter {
                Some(name) => format!(
                    "{name} (nvidia-smi bị chặn quyền admin trong VM passthrough — VRAM không đọc được; không cần chạy agent elevated)"
                ),
                None => "NVIDIA GPU có mặt nhưng nvidia-smi bị chặn quyền admin — VRAM không đọc được; không cần chạy agent elevated".into(),
            })
        }
        SmiOutcome::NotFound => {
            #[cfg(windows)]
            {
                adapter_names().map(|name| format!("{name} (không có nvidia-smi)"))
            }
            #[cfg(not(windows))]
            {
                None
            }
        }
        SmiOutcome::Failed(msg) => {
            #[cfg(windows)]
            {
                Some(match adapter_names() {
                    Some(name) => format!("{name} (nvidia-smi lỗi: {msg})"),
                    None => format!("nvidia-smi lỗi: {msg}"),
                })
            }
            #[cfg(not(windows))]
            {
                let _ = msg;
                None
            }
        }
    }
}

/// Detected local LAN IPs (primary route address via UDP socket trick;
/// no traffic is sent). Helps boss pick the bind/ingress IP.
pub fn lan_ips() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip().to_string();
                if ip != "0.0.0.0" && ip != "127.0.0.1" {
                    out.push(ip);
                }
            }
        }
    }
    out
}

pub fn collect(
    data_dir: &std::path::Path,
    cloudflared: &crate::cloudflared::CloudflaredManager,
) -> Diagnostics {
    let cloudflared_path = cloudflared.locate_trusted();
    let cloudflared_version = cloudflared_path.as_ref().and_then(|p| {
        let mut cmd = std::process::Command::new(p);
        cmd.arg("--version");
        crate::util::no_window_std(&mut cmd);
        cmd.output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    });
    let (ram_total_mb, ram_available_mb) = ram_mb();
    Diagnostics {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cpu_cores: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0),
        ram_total_mb,
        ram_available_mb,
        disk_free_mb: disk_free_mb(data_dir),
        gpu: gpu_info(),
        cloudflared_path: cloudflared_path.map(|p| p.to_string_lossy().into_owned()),
        cloudflared_version,
        ffmpeg_present: which("ffmpeg"),
        node_present: which("node"),
        node_path: which_path("node"),
        ffmpeg_path: which_path("ffmpeg"),
        env_source: crate::shell_env::env_source_label().0,
        env_harvested_at: crate::shell_env::env_source_label().1,
    }
}

// ---- Windows FFI (no extra crate) ---------------------------------------

#[cfg(windows)]
mod winreg {
    pub const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    pub const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x0002_0019;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: isize,
            name: *const u16,
            reserved: *mut u32,
            ty: *mut u32,
            data: *mut u8,
            len: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Read a REG_SZ / REG_EXPAND_SZ value; None if missing/not a string.
    pub fn read_string(root: isize, subkey: &str, name: &str) -> Option<String> {
        unsafe {
            let mut key: isize = 0;
            if RegOpenKeyExW(root, wide(subkey).as_ptr(), 0, KEY_READ, &mut key) != 0 {
                return None;
            }
            let name_w = wide(name);
            let mut ty: u32 = 0;
            let mut len: u32 = 0;
            let rc = RegQueryValueExW(
                key,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                std::ptr::null_mut(),
                &mut len,
            );
            if rc != 0 || len == 0 || (ty != 1 && ty != 2) {
                RegCloseKey(key);
                return None;
            }
            let mut buf = vec![0u8; len as usize];
            let rc = RegQueryValueExW(
                key,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut len,
            );
            RegCloseKey(key);
            if rc != 0 {
                return None;
            }
            let units: Vec<u16> = buf[..len as usize]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
    }
}

#[cfg(windows)]
mod winapi {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
        fn GetDiskFreeSpaceExW(
            dir: *const u16,
            free_to_caller: *mut u64,
            total: *mut u64,
            free: *mut u64,
        ) -> i32;
    }

    pub fn ram_mb() -> (Option<u64>, Option<u64>) {
        unsafe {
            let mut st: MemoryStatusEx = std::mem::zeroed();
            st.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
            if GlobalMemoryStatusEx(&mut st) != 0 {
                (
                    Some(st.ull_total_phys / (1024 * 1024)),
                    Some(st.ull_avail_phys / (1024 * 1024)),
                )
            } else {
                (None, None)
            }
        }
    }

    pub fn disk_free_mb(path: &std::path::Path) -> Option<u64> {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let mut free_to_caller: u64 = 0;
            let mut total: u64 = 0;
            let mut free: u64 = 0;
            if GetDiskFreeSpaceExW(wide.as_ptr(), &mut free_to_caller, &mut total, &mut free) != 0 {
                Some(free_to_caller / (1024 * 1024))
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_vars_case_insensitive_and_unknown_kept() {
        std::env::set_var("MUSE_AGENT_TEST_VAR", "C:\\tools");
        assert_eq!(
            expand_env_vars("%muse_agent_test_var%\\bin;%NOPE_XYZ%\\bin"),
            "C:\\tools\\bin;%NOPE_XYZ%\\bin"
        );
        std::env::remove_var("MUSE_AGENT_TEST_VAR");
    }

    #[test]
    fn classify_smi_permission_denied_vs_ok_vs_failed() {
        assert_eq!(
            classify_smi(
                false,
                "NVIDIA-SMI has failed because you do not have sufficient permissions. Please try running as an administrator.",
                ""
            ),
            SmiOutcome::PermissionDenied
        );
        assert_eq!(
            classify_smi(true, "NVIDIA GeForce RTX 4060, 8188 MiB, 100 MiB", ""),
            SmiOutcome::Ok("NVIDIA GeForce RTX 4060, 8188 MiB, 100 MiB".into())
        );
        assert!(matches!(
            classify_smi(false, "", "No devices were found"),
            SmiOutcome::Failed(_)
        ));
    }

    #[test]
    fn dedupe_dirs_ignores_case_and_trailing_slash() {
        let out = dedupe_dirs(vec![
            PathBuf::from("C:\\Tools\\"),
            PathBuf::from("c:\\tools"),
            PathBuf::from(""),
            PathBuf::from("D:\\bin"),
        ]);
        assert_eq!(out.len(), 2);
    }
}
