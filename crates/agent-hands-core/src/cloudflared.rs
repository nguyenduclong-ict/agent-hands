//! cloudflared auto-download (gateway mode only).
//!
//! Pattern follows muse-coding-agent's tunnel.rs (M9): the version is
//! pinned, every asset's SHA-256 is verified before the binary is
//! installed or run, and the app-managed copy in `<data dir>/bin` is
//! only run if it still matches the verified-install sidecar
//! (`cloudflared[.exe].sha256`) written after a verified download.
//! A cloudflared next to the exe or on PATH is user-managed and
//! trusted as-is, like any other PATH tool.
//!
//! Hash source: the `digest` field of each asset in the official
//! GitHub release `cloudflare/cloudflared` tag `2026.12.2`, read via
//! `gh api repos/cloudflare/cloudflared/releases/tags/2026.12.2` on
//! 2026-12-19 and cross-checked by downloading the windows-amd64,
//! linux-amd64 and linux-arm64 assets and hashing them locally
//! (exact match). To bump: update CLOUDFLARED_VERSION + all hashes
//! and sizes from the new release's asset digests in the same change.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Pinned cloudflared release the app auto-downloads.
pub const CLOUDFLARED_VERSION: &str = "2026.12.2";

/// One pinned official cloudflared release asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflaredAsset {
    pub url: String,
    pub asset: &'static str,
    /// macOS ships a `.tgz` containing the binary; the hash/size
    /// below are of the archive itself (what is downloaded).
    pub is_tgz: bool,
    /// Expected SHA-256 (lowercase hex) of the downloaded bytes.
    pub sha256: &'static str,
    /// Expected size in bytes (progress total before headers arrive).
    pub size: u64,
}

/// Pinned official cloudflared asset for an OS/arch pair. Pure so it
/// is unit-testable. There is no official windows-arm64 asset in the
/// pinned release, so that pair returns `None` — the caller reports
/// "unsupported platform, install manually" instead of downloading
/// a URL that 404s.
pub fn cloudflared_asset(os: &str, arch: &str) -> Option<CloudflaredAsset> {
    let (asset, is_tgz, sha256, size) = match (os, arch) {
        ("windows", "x86_64") => (
            "cloudflared-windows-amd64.exe",
            false,
            "6957105acaf646bd45a85f651057bde93738a7124dc41d6324f8abfe530a7264",
            56_006_800,
        ),
        ("linux", "x86_64") => (
            "cloudflared-linux-amd64",
            false,
            "758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2",
            40_733_367,
        ),
        ("linux", "aarch64") => (
            "cloudflared-linux-arm64",
            false,
            "4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947",
            38_129_246,
        ),
        ("macos", "x86_64") => (
            "cloudflared-darwin-amd64.tgz",
            true,
            "f64432dc7b116f78f70853900cc2bb2fd8bc2d9b38acd704b23dcdce2cacfa97",
            22_082_726,
        ),
        ("macos", "aarch64") => (
            "cloudflared-darwin-arm64.tgz",
            true,
            "9a01239dc2fbdb1af4b7ea7230db612069ae2e6a2ca4466ee70e18b04b7156e3",
            20_120_113,
        ),
        _ => return None,
    };
    Some(CloudflaredAsset {
        url: format!(
            "https://github.com/cloudflare/cloudflared/releases/download/{CLOUDFLARED_VERSION}/{asset}"
        ),
        asset,
        is_tgz,
        sha256,
        size,
    })
}

pub fn current_asset() -> Option<CloudflaredAsset> {
    cloudflared_asset(std::env::consts::OS, std::env::consts::ARCH)
}

/// File name of the installed cloudflared binary on this OS.
pub fn cloudflared_file_name() -> &'static str {
    if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Verify downloaded bytes against the pinned hash. Any mismatch —
/// corrupted download, MITM, wrong asset — is an error and the
/// bytes must not be installed or run.
pub fn verify_sha256(actual_hex: &str, expected_sha256: &str) -> Result<(), String> {
    if actual_hex.eq_ignore_ascii_case(expected_sha256.trim()) {
        Ok(())
    } else {
        Err(format!(
            "cloudflared checksum mismatch: expected SHA-256 {expected_sha256}, got {actual_hex} — refusing to install or run the downloaded binary"
        ))
    }
}

fn sidecar_path(bin_dir: &Path) -> PathBuf {
    bin_dir.join(format!("{}.sha256", cloudflared_file_name()))
}

/// Is the app-managed copy trustworthy to run? Its hash must match
/// the sidecar written at verified-install time, and for
/// bare-binary platforms it must also equal the pinned asset hash.
/// A missing sidecar (copy placed/downloaded before verification
/// existed) is NOT trusted — it gets re-downloaded and verified.
pub fn local_copy_trusted(
    file_sha256_hex: &str,
    sidecar: Option<&str>,
    asset: &CloudflaredAsset,
) -> bool {
    let sidecar_ok = sidecar
        .map(|s| s.trim().eq_ignore_ascii_case(file_sha256_hex))
        .unwrap_or(false);
    if !sidecar_ok {
        return false;
    }
    asset.is_tgz || file_sha256_hex.eq_ignore_ascii_case(asset.sha256)
}

/// Run `<binary> --version`; Ok(trimmed stdout) on success.
pub fn binary_version(path: &Path) -> Result<String, String> {
    let mut cmd = std::process::Command::new(path);
    cmd.arg("--version");
    crate::util::no_window_std(&mut cmd);
    let out = cmd
        .output()
        .map_err(|e| format!("cannot run {} --version: {e}", path.display()))?;
    if !out.status.success() {
        return Err(format!(
            "{} --version exited with {}",
            path.display(),
            out.status
        ));
    }
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if version.is_empty() {
        return Err(format!("{} --version printed nothing", path.display()));
    }
    Ok(version)
}

/// UI-facing download/install state.
#[derive(Debug, Clone, Serialize)]
pub struct CloudflaredStatus {
    /// ready | not-installed | downloading | error | unsupported | disabled
    pub state: String,
    pub detail: String,
    pub pinned_version: String,
    /// Actual `--version` output when a binary is present.
    pub version: Option<String>,
    pub path: Option<String>,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: u8,
}

impl CloudflaredStatus {
    fn new(state: &str, detail: String) -> Self {
        CloudflaredStatus {
            state: state.into(),
            detail,
            pinned_version: CLOUDFLARED_VERSION.into(),
            version: None,
            path: None,
            downloaded_bytes: 0,
            total_bytes: current_asset().map(|a| a.size).unwrap_or(0),
            percent: 0,
        }
    }
}

struct Inner {
    /// Last download outcome (downloading/error); cleared on success.
    download_state: Option<CloudflaredStatus>,
    /// Cache: (path, len, mtime_secs, trusted, version) so the 3 s
    /// UI poll does not re-hash 40 MB every time.
    cache: Option<(PathBuf, u64, i64, bool, Option<String>)>,
}

pub struct CloudflaredManager {
    bin_dir: PathBuf,
    inner: Mutex<Inner>,
    downloading: AtomicBool,
}

impl CloudflaredManager {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        Arc::new(CloudflaredManager {
            bin_dir: data_dir.join("bin"),
            inner: Mutex::new(Inner {
                download_state: None,
                cache: None,
            }),
            downloading: AtomicBool::new(false),
        })
    }

    pub fn bin_dir(&self) -> &Path {
        &self.bin_dir
    }

    pub fn installed_path(&self) -> PathBuf {
        self.bin_dir.join(cloudflared_file_name())
    }

    pub fn is_downloading(&self) -> bool {
        self.downloading.load(Ordering::SeqCst)
    }

    /// Locate a runnable cloudflared: user-managed copy next to the
    /// exe, then the app-managed copy (only if it still verifies),
    /// then PATH. `None` means auto-download is needed (or the
    /// app-managed copy is untrusted and must be replaced).
    pub fn locate_trusted(&self) -> Option<PathBuf> {
        let exe_name = cloudflared_file_name();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                for candidate in [
                    dir.join(exe_name),
                    dir.join("bin").join(exe_name),
                    dir.join(format!(
                        "cloudflared-{}{}",
                        if cfg!(windows) {
                            "x86_64-pc-windows-msvc"
                        } else {
                            "x86_64-unknown-linux-gnu"
                        },
                        if cfg!(windows) { ".exe" } else { "" }
                    )),
                ] {
                    // The app-managed bin dir is checked with trust
                    // verification below, not as a user-managed copy.
                    if candidate.starts_with(&self.bin_dir) {
                        continue;
                    }
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
        }
        let local = self.installed_path();
        if local.is_file() {
            match current_asset() {
                Some(asset) => {
                    if self.local_trusted_cached(&local, &asset) {
                        return Some(local);
                    }
                    // Untrusted app-managed copy: never run it; the
                    // caller re-downloads a verified copy.
                    return None;
                }
                // No pinned asset for this platform: a copy the user
                // placed here is user-managed, like PATH.
                None => return Some(local),
            }
        }
        if let Ok(path) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path) {
                let candidate = dir.join(exe_name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    fn local_trusted_cached(&self, local: &Path, asset: &CloudflaredAsset) -> bool {
        let meta = match std::fs::metadata(local) {
            Ok(m) => m,
            Err(_) => return false,
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        {
            let inner = self.inner.lock().unwrap();
            if let Some((path, len, mt, trusted, _)) = &inner.cache {
                if path == local && *len == meta.len() && *mt == mtime {
                    return *trusted;
                }
            }
        }
        let trusted = match sha256_file(local) {
            Ok(hash) => {
                let sidecar = std::fs::read_to_string(sidecar_path(&self.bin_dir)).ok();
                local_copy_trusted(&hash, sidecar.as_deref(), asset)
            }
            Err(_) => false,
        };
        let version = if trusted {
            binary_version(local).ok()
        } else {
            None
        };
        self.inner.lock().unwrap().cache =
            Some((local.to_path_buf(), meta.len(), mtime, trusted, version));
        trusted
    }

    fn cached_version(&self, path: &Path) -> Option<String> {
        {
            let inner = self.inner.lock().unwrap();
            if let Some((p, _, _, _, version)) = &inner.cache {
                if p == path {
                    return version.clone();
                }
            }
        }
        binary_version(path).ok()
    }

    /// Current status for the UI. `gateway=false` (behind shared
    /// tunnel) reports `disabled`: this machine never downloads or
    /// runs cloudflared.
    pub fn status(&self, gateway: bool) -> CloudflaredStatus {
        if !gateway {
            return CloudflaredStatus::new(
                "disabled",
                "Behind shared tunnel — máy này không tải và không chạy cloudflared; tunnel chạy trên máy gateway.".into(),
            );
        }
        if let Some(state) = self.inner.lock().unwrap().download_state.clone() {
            if state.state == "downloading" || state.state == "error" {
                return state;
            }
        }
        if let Some(path) = self.locate_trusted() {
            let mut status = CloudflaredStatus::new(
                "ready",
                format!("cloudflared sẵn sàng tại {}", path.display()),
            );
            status.version = self.cached_version(&path);
            status.path = Some(path.to_string_lossy().into_owned());
            status.percent = 100;
            return status;
        }
        match current_asset() {
            Some(asset) => CloudflaredStatus::new(
                "not-installed",
                format!(
                    "Chưa có cloudflared. Bật tunnel (Gateway + token) hoặc bấm Tải cloudflared để tải bản chính thức {} (~{} MB, kiểm tra SHA-256).",
                    CLOUDFLARED_VERSION,
                    asset.size / 1_000_000
                ),
            ),
            None => CloudflaredStatus::new(
                "unsupported",
                format!(
                    "Không có binary cloudflared chính thức cho {}/{} — hãy cài cloudflared thủ công và đưa vào PATH.",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                ),
            ),
        }
    }

    /// Claim the single download slot. Err if one is already running.
    pub fn try_begin_download(&self) -> Result<(), String> {
        if self
            .downloading
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("Đang tải cloudflared rồi — chờ tải xong.".into());
        }
        let asset = current_asset();
        let mut status = CloudflaredStatus::new(
            "downloading",
            format!("Đang tải cloudflared {CLOUDFLARED_VERSION} chính thức từ GitHub…"),
        );
        if let Some(asset) = &asset {
            status.total_bytes = asset.size;
        }
        self.inner.lock().unwrap().download_state = Some(status);
        Ok(())
    }

    fn set_progress(&self, downloaded: u64, total: u64) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(state) = &mut inner.download_state {
            state.downloaded_bytes = downloaded;
            if total > 0 {
                state.total_bytes = total;
            }
            state.percent = if state.total_bytes > 0 {
                ((downloaded.saturating_mul(100)) / state.total_bytes).min(100) as u8
            } else {
                0
            };
            state.detail = format!(
                "Đang tải cloudflared {CLOUDFLARED_VERSION}: {} / {} MB ({}%)",
                downloaded / 1_000_000,
                state.total_bytes / 1_000_000,
                state.percent
            );
        }
    }

    fn finish_download(&self, result: &Result<PathBuf, String>) {
        self.downloading.store(false, Ordering::SeqCst);
        let mut inner = self.inner.lock().unwrap();
        inner.cache = None;
        match result {
            Ok(_) => inner.download_state = None,
            Err(e) => {
                let mut status =
                    CloudflaredStatus::new("error", format!("Tải cloudflared thất bại: {e}"));
                if let Some(prev) = &inner.download_state {
                    status.downloaded_bytes = prev.downloaded_bytes;
                    status.total_bytes = prev.total_bytes;
                    status.percent = prev.percent;
                }
                inner.download_state = Some(status);
            }
        }
    }

    /// Blocking download+verify+install of the pinned asset into
    /// `<data dir>/bin`. Caller must hold the download slot
    /// (`try_begin_download`) and run this on a blocking thread.
    /// On any failure nothing runnable is left installed from this
    /// download and the error is recorded in the status.
    pub fn download_blocking(&self) -> Result<PathBuf, String> {
        let result = (|| {
            let asset = current_asset().ok_or_else(|| {
                format!(
                    "không có binary cloudflared chính thức cho {}/{} — cài thủ công và đưa vào PATH",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                )
            })?;
            self.install_asset(&asset, |url, part, progress| {
                fetch_reqwest(url, part, progress)
            })
        })();
        self.finish_download(&result);
        result
    }

    /// Install `asset` using an injected fetcher (unit tests pass a
    /// local fixture; production passes `fetch_reqwest`). The fetcher
    /// streams the asset bytes to `part_path`, reporting progress.
    pub fn install_asset<F>(&self, asset: &CloudflaredAsset, fetch: F) -> Result<PathBuf, String>
    where
        F: FnOnce(&str, &Path, &mut dyn FnMut(u64, u64)) -> Result<(), String>,
    {
        self.install_asset_with_version_checker(asset, fetch, binary_version)
    }

    fn install_asset_with_version_checker<F, V>(
        &self,
        asset: &CloudflaredAsset,
        fetch: F,
        version_checker: V,
    ) -> Result<PathBuf, String>
    where
        F: FnOnce(&str, &Path, &mut dyn FnMut(u64, u64)) -> Result<(), String>,
        V: Fn(&Path) -> Result<String, String>,
    {
        std::fs::create_dir_all(&self.bin_dir)
            .map_err(|e| format!("không tạo được thư mục {}: {e}", self.bin_dir.display()))?;
        // `.part` file first: a killed/failed download never leaves
        // a truncated binary that looks installed. Keep the .exe
        // suffix on Windows so `--version` can run on the temp file.
        let part = self.bin_dir.join(format!(
            "{}.part{}",
            cloudflared_file_name(),
            if cfg!(windows) { ".exe" } else { "" }
        ));
        let _ = std::fs::remove_file(&part);

        let mut progress = |downloaded: u64, total: u64| {
            self.set_progress(downloaded, total);
        };
        if let Err(e) = fetch(&asset.url, &part, &mut progress) {
            let _ = std::fs::remove_file(&part);
            return Err(e);
        }

        // Verify BEFORE installing/running anything. On mismatch
        // the downloaded file is deleted and never executed.
        let actual = sha256_file(&part)
            .map_err(|e| format!("không đọc được file vừa tải để kiểm tra SHA-256: {e}"))?;
        if let Err(e) = verify_sha256(&actual, asset.sha256) {
            let _ = std::fs::remove_file(&part);
            return Err(format!(
                "{e} (asset {} của cloudflared {CLOUDFLARED_VERSION}; file đã bị xóa, không chạy)",
                asset.asset
            ));
        }

        let dest = self.installed_path();
        if asset.is_tgz {
            // macOS asset is a tarball containing the binary; the
            // pinned hash above covers the archive. Extract with
            // the system tar into a temp dir, then move into place.
            let extract_dir = self.bin_dir.join(".extract-tmp");
            let _ = std::fs::remove_dir_all(&extract_dir);
            std::fs::create_dir_all(&extract_dir)
                .map_err(|e| format!("không tạo được thư mục giải nén: {e}"))?;
            let mut tar_cmd = std::process::Command::new("tar");
            tar_cmd.arg("-xzf").arg(&part).arg("-C").arg(&extract_dir);
            crate::util::no_window_std(&mut tar_cmd);
            let status = tar_cmd
                .status()
                .map_err(|e| format!("không chạy được tar để giải nén cloudflared: {e}"))?;
            let extracted = extract_dir.join(cloudflared_file_name());
            if !status.success() || !extracted.is_file() {
                let _ = std::fs::remove_file(&part);
                let _ = std::fs::remove_dir_all(&extract_dir);
                return Err(format!(
                    "giải nén cloudflared từ tarball thất bại (tar status: {status})"
                ));
            }
            let _ = std::fs::remove_file(&part);
            move_into_place(&extracted, &dest)?;
            let _ = std::fs::remove_dir_all(&extract_dir);
        } else {
            move_into_place(&part, &dest)?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755));
        }

        // Prove the installed binary actually runs before declaring
        // success; a binary that cannot even print its version is
        // removed again rather than left to fail at tunnel start.
        if let Err(e) = version_checker(&dest) {
            let _ = std::fs::remove_file(&dest);
            return Err(format!(
                "cloudflared tải về kiểm tra SHA-256 đạt nhưng không chạy được ({e}) — đã xóa bản vừa tải"
            ));
        }

        // Record the installed binary's hash so later launches can
        // tell this verified copy from a stale/tampered one.
        let installed_hash =
            sha256_file(&dest).map_err(|e| format!("không hash được cloudflared vừa cài: {e}"))?;
        std::fs::write(sidecar_path(&self.bin_dir), format!("{installed_hash}\n"))
            .map_err(|e| format!("không ghi được sidecar xác thực cloudflared: {e}"))?;
        Ok(dest)
    }
}

fn move_into_place(from: &Path, dest: &Path) -> Result<(), String> {
    // Atomic rename within the same directory; on Windows rename
    // cannot overwrite, so remove the old copy first (the tunnel
    // is stopped before a forced re-download — see Agent).
    match std::fs::rename(from, dest) {
        Ok(()) => Ok(()),
        Err(_) if dest.exists() => {
            std::fs::remove_file(dest).map_err(|e| {
                format!(
                    "không thay được {} (cloudflared có thể đang chạy): {e}",
                    dest.display()
                )
            })?;
            std::fs::rename(from, dest)
                .map_err(|e| format!("không đưa được cloudflared vào vị trí: {e}"))
        }
        Err(e) => Err(format!("không đưa được cloudflared vào vị trí: {e}")),
    }
}

/// Production fetcher: stream the official release asset with
/// reqwest (same client as muse-coding-agent; proxy-from-env and
/// OS trust store), reporting progress. HTTP/network errors are
/// plain and specific.
fn fetch_reqwest(url: &str, part: &Path, progress: &mut dyn FnMut(u64, u64)) -> Result<(), String> {
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(30))
        .timeout(std::time::Duration::from_secs(900))
        .build()
        .map_err(|e| format!("không tạo được HTTP client để tải cloudflared: {e}"))?;
    let mut resp = client
        .get(url)
        .send()
        .map_err(|e| format!("lỗi mạng khi tải cloudflared từ {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "máy chủ trả HTTP {} khi tải {url}",
            resp.status().as_u16()
        ));
    }
    let total = resp.content_length().unwrap_or(0);
    let mut file = std::fs::File::create(part)
        .map_err(|e| format!("không ghi được {}: {e}", part.display()))?;
    let mut buf = [0u8; 64 * 1024];
    let mut downloaded: u64 = 0;
    loop {
        let n = resp
            .read(&mut buf)
            .map_err(|e| format!("tải cloudflared bị gián đoạn sau {downloaded} byte: {e}"))?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n])
            .map_err(|e| format!("không ghi được {}: {e}", part.display()))?;
        downloaded += n as u64;
        progress(downloaded, total);
    }
    file.flush()
        .map_err(|e| format!("không ghi được {}: {e}", part.display()))?;
    if total > 0 && downloaded != total {
        return Err(format!(
            "tải cloudflared chưa đủ: nhận {downloaded}/{total} byte"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_asset(bytes: &[u8]) -> CloudflaredAsset {
        CloudflaredAsset {
            url: "https://example.invalid/cloudflared-fake".into(),
            asset: "cloudflared-fake",
            is_tgz: false,
            sha256: Box::leak(sha256_hex(bytes).into_boxed_str()),
            size: bytes.len() as u64,
        }
    }

    /// A tiny runnable "binary": a shell script on Unix. On Windows
    /// unit tests this path is not exercised for execution.
    fn fake_binary_bytes() -> Vec<u8> {
        b"#!/bin/sh\necho 'cloudflared version 9999.0.0 (fake test binary)'\n".to_vec()
    }

    #[test]
    fn asset_selection_pinned_platforms() {
        let win = cloudflared_asset("windows", "x86_64").unwrap();
        assert_eq!(win.asset, "cloudflared-windows-amd64.exe");
        assert!(win.url.contains(CLOUDFLARED_VERSION));
        assert!(win
            .url
            .starts_with("https://github.com/cloudflare/cloudflared/releases/download/"));
        assert_eq!(win.sha256.len(), 64);
        assert_eq!(
            cloudflared_asset("linux", "x86_64").unwrap().asset,
            "cloudflared-linux-amd64"
        );
        assert_eq!(
            cloudflared_asset("linux", "aarch64").unwrap().asset,
            "cloudflared-linux-arm64"
        );
        assert!(cloudflared_asset("macos", "aarch64").unwrap().is_tgz);
        // No official windows-arm64 asset in the pinned release.
        assert!(cloudflared_asset("windows", "aarch64").is_none());
        assert!(cloudflared_asset("freebsd", "x86_64").is_none());
    }

    #[test]
    fn checksum_verify_good_and_bad() {
        let bytes = b"hello cloudflared";
        let good = sha256_hex(bytes);
        assert!(verify_sha256(&good, &good).is_ok());
        assert!(verify_sha256(&good, &"0".repeat(64)).is_err());
    }

    #[test]
    fn sidecar_trust_rules() {
        let bytes = fake_binary_bytes();
        let asset = fake_asset(&bytes);
        let hash = sha256_hex(&bytes);
        assert!(local_copy_trusted(&hash, Some(&hash), &asset));
        // Missing sidecar = not trusted (pre-verification copy).
        assert!(!local_copy_trusted(&hash, None, &asset));
        // Sidecar matches file but file is not the pinned asset.
        let other = sha256_hex(b"tampered");
        assert!(!local_copy_trusted(&other, Some(&other), &asset));
    }

    #[test]
    fn install_with_injected_fetcher_and_progress() {
        let dir = tempfile::tempdir().unwrap();
        let manager = CloudflaredManager::new(dir.path());
        let bytes = fake_binary_bytes();
        let asset = fake_asset(&bytes);
        let mut progress_calls = Vec::new();
        let dest = manager
            .install_asset_with_version_checker(
                &asset,
                |_url, part, progress| {
                    std::fs::write(part, &bytes).unwrap();
                    progress(bytes.len() as u64, bytes.len() as u64);
                    progress_calls.push(bytes.len() as u64);
                    Ok(())
                },
                |_path| Ok("cloudflared version 9999.0.0 (fake test binary)".into()),
            )
            .unwrap();
        assert_eq!(dest, manager.installed_path());
        assert!(dest.is_file());
        assert_eq!(progress_calls.len(), 1);
        // Sidecar written with the installed binary's hash; the
        // copy is trusted under its (fake) asset. It is correctly
        // NOT locatable as the real pinned binary, because its
        // hash differs from the pinned official asset.
        let sidecar = std::fs::read_to_string(sidecar_path(manager.bin_dir())).unwrap();
        assert_eq!(sidecar.trim(), sha256_hex(&bytes));
        assert!(local_copy_trusted(
            &sha256_hex(&bytes),
            Some(&sidecar),
            &asset
        ));
        #[cfg(unix)]
        assert!(binary_version(&dest).unwrap().contains("9999.0.0"));
    }

    #[test]
    fn checksum_mismatch_deletes_and_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let manager = CloudflaredManager::new(dir.path());
        let mut asset = fake_asset(&fake_binary_bytes());
        asset.sha256 = Box::leak("0".repeat(64).into_boxed_str());
        let err = manager
            .install_asset(&asset, |_url, part, _progress| {
                std::fs::write(part, fake_binary_bytes()).unwrap();
                Ok(())
            })
            .unwrap_err();
        assert!(err.contains("checksum mismatch"), "{err}");
        // Nothing installed, no .part left behind.
        assert!(!manager.installed_path().exists());
        let leftovers: Vec<_> = std::fs::read_dir(manager.bin_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
    }

    #[test]
    fn fetch_error_surfaces_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let manager = CloudflaredManager::new(dir.path());
        let asset = fake_asset(&fake_binary_bytes());
        let err = manager
            .install_asset(&asset, |_url, part, _progress| {
                std::fs::write(part, b"partial").unwrap();
                Err("máy chủ trả HTTP 503 khi tải".to_string())
            })
            .unwrap_err();
        assert!(err.contains("HTTP 503"), "{err}");
        assert!(!manager.installed_path().exists());
    }

    #[test]
    fn concurrent_download_rejected_and_state_machine() {
        let dir = tempfile::tempdir().unwrap();
        let manager = CloudflaredManager::new(dir.path());
        manager.try_begin_download().unwrap();
        assert!(manager.try_begin_download().is_err());
        assert_eq!(manager.status(true).state, "downloading");
        manager.set_progress(20_000_000, 40_000_000);
        let status = manager.status(true);
        assert_eq!(status.percent, 50);
        manager.finish_download(&Err("lỗi mạng giả lập".into()));
        let status = manager.status(true);
        assert_eq!(status.state, "error");
        assert!(status.detail.contains("lỗi mạng giả lập"));
        // Slot freed after failure: retry can begin.
        manager.try_begin_download().unwrap();
        manager.finish_download(&Ok(manager.installed_path()));
        assert!(!manager.is_downloading());
    }

    #[test]
    fn behind_mode_status_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let manager = CloudflaredManager::new(dir.path());
        let status = manager.status(false);
        assert_eq!(status.state, "disabled");
    }

    #[test]
    fn agent_behind_mode_never_downloads() {
        // Gateway-only gating at the Agent level: a
        // behind-shared-tunnel agent refuses manual download and
        // never enters the downloading state.
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::config::Config::default();
        cfg.tunnel_mode = crate::config::TunnelMode::BehindSharedTunnel;
        cfg.allowed_roots = vec![dir.path().to_string_lossy().into_owned()];
        cfg.save(&dir.path().join("config.json")).unwrap();
        let agent = crate::device::DeviceAgent::new(dir.path().to_path_buf());
        let err = agent.download_cloudflared(false).unwrap_err();
        assert!(err.contains("Behind shared tunnel"), "{err}");
        assert!(!agent.cloudflared.is_downloading());
        assert_eq!(agent.cloudflared.status(false).state, "disabled");
        assert!(!agent.cloudflared.installed_path().exists());
    }

    /// Real end-to-end download from the official GitHub release.
    /// Ignored by default (network + ~40 MB); run explicitly:
    /// `cargo test -p agent-hands-core real_download -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn real_download_official_release() {
        let dir = tempfile::tempdir().unwrap();
        let manager = CloudflaredManager::new(dir.path());
        manager.try_begin_download().unwrap();
        let dest = manager.download_blocking().unwrap();
        let meta = std::fs::metadata(&dest).unwrap();
        let asset = current_asset().unwrap();
        assert_eq!(meta.len(), asset.size);
        assert_eq!(sha256_file(&dest).unwrap(), asset.sha256);
        let version = binary_version(&dest).unwrap();
        println!(
            "real download OK: {} bytes, sha256 verified, version: {version}",
            meta.len()
        );
        assert!(version.contains(CLOUDFLARED_VERSION));
        assert_eq!(manager.status(true).state, "ready");
        // tempdir (and the ~40 MB binary) is deleted on drop.
    }
}
