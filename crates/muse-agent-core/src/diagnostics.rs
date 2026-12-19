use serde::Serialize;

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
}

fn which(name: &str) -> bool {
    let exe = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    std::env::var("PATH")
        .map(|path| std::env::split_paths(&path).any(|dir| dir.join(&exe).is_file()))
        .unwrap_or(false)
}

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
    #[cfg(not(unix))]
    {
        let _ = path;
        None // Windows: not implemented in v0.1 (see README honest list).
    }
}

fn gpu_info() -> Option<String> {
    let mut cmd = std::process::Command::new("nvidia-smi");
    cmd.args([
        "--query-gpu=name,memory.total,memory.used",
        "--format=csv,noheader",
    ]);
    crate::util::no_window_std(&mut cmd);
    let out = cmd.output().ok()?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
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
    }
}
