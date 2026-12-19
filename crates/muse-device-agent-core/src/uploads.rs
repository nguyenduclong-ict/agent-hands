//! Resumable binary uploads over MCP.
//!
//! A client declares the destination, total size and SHA-256 up front,
//! then sends fixed-size chunks as base64. State is persisted under the
//! data dir and chunk bytes are written to a `.part` file beside the
//! destination, so an interrupted upload can resume after a client or
//! app restart. The destination only appears (or is replaced) after
//! every chunk is present and the whole-file SHA-256 matches.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MIN_CHUNK_BYTES: u64 = 64 * 1024;
pub const MAX_CHUNK_BYTES: u64 = 2 * 1024 * 1024;
pub const DEFAULT_CHUNK_BYTES: u64 = 1024 * 1024;
const MAX_CHUNKS: u64 = 65_536;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UploadState {
    Receiving,
    Completed,
    Aborted,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UploadMeta {
    upload_id: String,
    destination: String,
    part_path: String,
    total_bytes: u64,
    chunk_bytes: u64,
    sha256: String,
    overwrite: bool,
    state: UploadState,
    /// Per-chunk SHA-256 once received; None = still missing. Storing
    /// the hash makes duplicate chunks idempotent and conflicting
    /// re-sends detectable.
    chunk_hashes: Vec<Option<String>>,
    created_unix: i64,
    updated_unix: i64,
    #[serde(default)]
    error: String,
}

pub struct UploadManager {
    data_dir: PathBuf,
    lock: Mutex<()>,
}

pub struct BeginRequest {
    pub upload_id: Option<String>,
    pub destination: PathBuf,
    pub total_bytes: u64,
    pub chunk_bytes: Option<u64>,
    pub sha256: String,
    pub overwrite: bool,
}

impl UploadManager {
    pub fn new(data_dir: &Path) -> Self {
        UploadManager {
            data_dir: data_dir.to_path_buf(),
            lock: Mutex::new(()),
        }
    }

    fn meta_path(&self, upload_id: &str) -> PathBuf {
        self.data_dir
            .join("uploads")
            .join(format!("{upload_id}.json"))
    }

    fn load(&self, upload_id: &str) -> Result<UploadMeta, String> {
        validate_upload_id(upload_id)?;
        let path = self.meta_path(upload_id);
        let text = std::fs::read_to_string(&path)
            .map_err(|_| format!("Unknown upload_id: {upload_id}"))?;
        serde_json::from_str(&text).map_err(|e| format!("Corrupt upload state: {e}"))
    }

    fn save(&self, meta: &UploadMeta) -> Result<(), String> {
        let path = self.meta_path(&meta.upload_id);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(
            &tmp,
            serde_json::to_string(meta).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        replace_file(&tmp, &path)
    }

    pub fn begin(&self, req: BeginRequest) -> Result<serde_json::Value, String> {
        let _guard = self.lock.lock().unwrap();
        let sha256 = normalize_sha256(&req.sha256)?;
        if req.total_bytes > MAX_TOTAL_BYTES {
            return Err(format!(
                "total_bytes exceeds the {MAX_TOTAL_BYTES}-byte upload cap"
            ));
        }
        let chunk_bytes = req.chunk_bytes.unwrap_or(DEFAULT_CHUNK_BYTES);
        if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&chunk_bytes) {
            return Err(format!(
                "chunk_bytes must be between {MIN_CHUNK_BYTES} and {MAX_CHUNK_BYTES}"
            ));
        }
        let chunk_count = chunk_count(req.total_bytes, chunk_bytes);
        if chunk_count > MAX_CHUNKS {
            return Err("Too many chunks; use a larger chunk_bytes".into());
        }
        let upload_id = match &req.upload_id {
            Some(id) => {
                validate_upload_id(id)?;
                id.clone()
            }
            None => uuid::Uuid::new_v4().to_string(),
        };
        let destination = req.destination.to_string_lossy().into_owned();

        // Idempotent begin: same id + same declaration resumes the
        // existing upload; same id + different declaration conflicts.
        if self.meta_path(&upload_id).exists() {
            let meta = self.load(&upload_id)?;
            if meta.destination != destination
                || meta.total_bytes != req.total_bytes
                || meta.chunk_bytes != chunk_bytes
                || meta.sha256 != sha256
                || meta.overwrite != req.overwrite
            {
                return Err(format!(
                    "upload_id {upload_id} already exists with different parameters"
                ));
            }
            if meta.state == UploadState::Aborted || meta.state == UploadState::Failed {
                return Err(format!(
                    "upload_id {upload_id} is {}; start a new upload_id",
                    state_name(&meta.state)
                ));
            }
            return Ok(status_json(&meta));
        }

        let dest = Path::new(&destination);
        if dest.is_dir() {
            return Err(format!("Destination is a directory: {destination}"));
        }
        if dest.exists() && !req.overwrite {
            return Err(format!(
                "Destination already exists and overwrite=false: {destination}"
            ));
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let part_path = part_path_for(dest, &upload_id);
        {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&part_path)
                .map_err(|e| format!("Cannot create upload temp file: {e}"))?;
            file.set_len(req.total_bytes).map_err(|e| e.to_string())?;
        }
        let now = crate::util::now_unix();
        let meta = UploadMeta {
            upload_id,
            destination,
            part_path: part_path.to_string_lossy().into_owned(),
            total_bytes: req.total_bytes,
            chunk_bytes,
            sha256,
            overwrite: req.overwrite,
            state: UploadState::Receiving,
            chunk_hashes: vec![None; chunk_count as usize],
            created_unix: now,
            updated_unix: now,
            error: String::new(),
        };
        self.save(&meta)?;
        Ok(status_json(&meta))
    }

    pub fn chunk(
        &self,
        upload_id: &str,
        index: u64,
        offset: Option<u64>,
        data_base64: &str,
        chunk_sha256: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let _guard = self.lock.lock().unwrap();
        let mut meta = self.load(upload_id)?;
        if meta.state != UploadState::Receiving {
            return Err(format!(
                "Upload {upload_id} is {}; chunks are no longer accepted",
                state_name(&meta.state)
            ));
        }
        let expected_offset = index
            .checked_mul(meta.chunk_bytes)
            .ok_or("Chunk index overflow")?;
        if let Some(offset) = offset {
            if offset != expected_offset {
                return Err(format!(
                    "Chunk {index} offset must be {expected_offset}, got {offset}"
                ));
            }
        }
        if index as usize >= meta.chunk_hashes.len() {
            return Err(format!("Chunk index {index} is out of range"));
        }
        let expected_len = expected_chunk_len(&meta, index);
        let bytes = decode_base64(data_base64)?;
        if bytes.len() as u64 != expected_len {
            return Err(format!(
                "Chunk {index} must decode to {expected_len} bytes, got {}",
                bytes.len()
            ));
        }
        let hash = sha256_hex(&bytes);
        if let Some(declared) = chunk_sha256 {
            if normalize_sha256(declared)? != hash {
                return Err(format!("Chunk {index} SHA-256 mismatch"));
            }
        }
        match &meta.chunk_hashes[index as usize] {
            Some(existing) if *existing == hash => {
                // Duplicate delivery of the same chunk: idempotent.
                return Ok(status_json(&meta));
            }
            Some(_) => {
                return Err(format!(
                    "Chunk {index} was already received with different bytes"
                ));
            }
            None => {}
        }
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&meta.part_path)
                .map_err(|e| format!("Upload temp file is missing: {e}"))?;
            file.seek(SeekFrom::Start(expected_offset))
                .map_err(|e| e.to_string())?;
            file.write_all(&bytes).map_err(|e| e.to_string())?;
            file.sync_data().map_err(|e| e.to_string())?;
        }
        meta.chunk_hashes[index as usize] = Some(hash);
        meta.updated_unix = crate::util::now_unix();
        self.save(&meta)?;
        Ok(status_json(&meta))
    }

    pub fn status(&self, upload_id: &str) -> Result<serde_json::Value, String> {
        let _guard = self.lock.lock().unwrap();
        Ok(status_json(&self.load(upload_id)?))
    }

    pub fn complete(&self, upload_id: &str) -> Result<serde_json::Value, String> {
        let _guard = self.lock.lock().unwrap();
        let mut meta = self.load(upload_id)?;
        if meta.state == UploadState::Completed {
            return Ok(status_json(&meta));
        }
        if meta.state != UploadState::Receiving {
            return Err(format!(
                "Upload {upload_id} is {}; it cannot be completed",
                state_name(&meta.state)
            ));
        }
        let missing = meta.chunk_hashes.iter().filter(|h| h.is_none()).count();
        if missing > 0 {
            return Err(format!(
                "Upload {upload_id} is missing {missing} chunk(s); send them and retry upload_complete"
            ));
        }
        let part = Path::new(&meta.part_path);
        let len = std::fs::metadata(part)
            .map_err(|e| format!("Upload temp file is missing: {e}"))?
            .len();
        if len != meta.total_bytes {
            return Err(format!(
                "Upload temp file is {len} bytes, expected {}",
                meta.total_bytes
            ));
        }
        let actual = sha256_file(part)?;
        if actual != meta.sha256 {
            meta.state = UploadState::Failed;
            meta.error = format!(
                "SHA-256 mismatch: declared {}, actual {actual}",
                meta.sha256
            );
            meta.updated_unix = crate::util::now_unix();
            let _ = self.save(&meta);
            return Err(format!(
                "SHA-256 mismatch for upload {upload_id}: declared {}, actual {actual}. Destination was not touched."
            , meta.sha256));
        }
        let dest = Path::new(&meta.destination);
        if dest.is_dir() {
            return Err(format!("Destination is a directory: {}", meta.destination));
        }
        if dest.exists() && !meta.overwrite {
            return Err(format!(
                "Destination appeared during upload and overwrite=false: {}",
                meta.destination
            ));
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        replace_file(part, dest)?;
        meta.state = UploadState::Completed;
        meta.updated_unix = crate::util::now_unix();
        self.save(&meta)?;
        Ok(status_json(&meta))
    }

    pub fn abort(&self, upload_id: &str) -> Result<serde_json::Value, String> {
        let _guard = self.lock.lock().unwrap();
        let mut meta = self.load(upload_id)?;
        if meta.state == UploadState::Completed {
            return Err(format!("Upload {upload_id} already completed"));
        }
        let _ = std::fs::remove_file(&meta.part_path);
        meta.state = UploadState::Aborted;
        meta.updated_unix = crate::util::now_unix();
        self.save(&meta)?;
        Ok(status_json(&meta))
    }
}

fn state_name(state: &UploadState) -> &'static str {
    match state {
        UploadState::Receiving => "receiving",
        UploadState::Completed => "completed",
        UploadState::Aborted => "aborted",
        UploadState::Failed => "failed",
    }
}

fn chunk_count(total_bytes: u64, chunk_bytes: u64) -> u64 {
    if total_bytes == 0 {
        0
    } else {
        total_bytes.div_ceil(chunk_bytes)
    }
}

fn expected_chunk_len(meta: &UploadMeta, index: u64) -> u64 {
    let start = index * meta.chunk_bytes;
    meta.chunk_bytes.min(meta.total_bytes - start)
}

fn part_path_for(dest: &Path, upload_id: &str) -> PathBuf {
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "upload".into());
    dest.with_file_name(format!(".{name}.muse-device-upload-{upload_id}.part"))
}

/// Replace `dest` with `src` (same directory in our uses). Plain
/// rename overwrites on Unix but not on Windows, so on Windows the
/// old file is first moved aside and restored if the swap fails.
fn replace_file(src: &Path, dest: &Path) -> Result<(), String> {
    if !dest.exists() {
        return std::fs::rename(src, dest).map_err(|e| e.to_string());
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(src, dest).map_err(|e| e.to_string())
    }
    #[cfg(windows)]
    {
        let backup = dest.with_extension(format!(
            "muse-device-backup-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::rename(dest, &backup).map_err(|e| e.to_string())?;
        match std::fs::rename(src, dest) {
            Ok(()) => {
                let _ = std::fs::remove_file(&backup);
                Ok(())
            }
            Err(e) => {
                let _ = std::fs::rename(&backup, dest);
                Err(e.to_string())
            }
        }
    }
}

fn status_json(meta: &UploadMeta) -> serde_json::Value {
    let mut received_bytes: u64 = 0;
    let mut missing_indexes: Vec<u64> = Vec::new();
    for (i, hash) in meta.chunk_hashes.iter().enumerate() {
        if hash.is_some() {
            received_bytes += expected_chunk_len(meta, i as u64);
        } else if missing_indexes.len() < 1000 {
            missing_indexes.push(i as u64);
        }
    }
    let received_chunks = meta.chunk_hashes.iter().filter(|h| h.is_some()).count();
    serde_json::json!({
        "upload_id": meta.upload_id,
        "state": state_name(&meta.state),
        "path": meta.destination,
        "total_bytes": meta.total_bytes,
        "chunk_bytes": meta.chunk_bytes,
        "chunk_count": meta.chunk_hashes.len(),
        "received_chunks": received_chunks,
        "received_bytes": received_bytes,
        "missing_count": meta.chunk_hashes.len() - received_chunks,
        "missing_indexes": missing_indexes,
        "sha256": meta.sha256,
        "overwrite": meta.overwrite,
        "error": meta.error,
    })
}

pub fn validate_upload_id(id: &str) -> Result<(), String> {
    if id.len() < 8
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("upload_id must be 8-128 characters of [A-Za-z0-9_-]".into());
    }
    Ok(())
}

fn normalize_sha256(value: &str) -> Result<String, String> {
    let v = value.trim().to_lowercase();
    if v.len() != 64 || !v.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("sha256 must be 64 hex characters".into());
    }
    Ok(v)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    fn value(c: u8) -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("data_base64 is not valid standard base64".into()),
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err("data_base64 length must be a multiple of 4".into());
    }
    let padding = clean.iter().rev().take_while(|b| **b == b'=').count();
    if padding > 2 {
        return Err("data_base64 has invalid padding".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for group in clean.chunks(4) {
        let mut vals = [0u32; 4];
        for (i, c) in group.iter().enumerate() {
            vals[i] = if *c == b'=' { 0 } else { value(*c)? };
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    for _ in 0..padding {
        out.pop();
    }
    Ok(out)
}

#[cfg(test)]
pub fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for group in bytes.chunks(3) {
        let b = [
            group[0] as u32,
            *group.get(1).unwrap_or(&0) as u32,
            *group.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if group.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if group.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn begin(mgr: &UploadManager, dest: &Path, data: &[u8], overwrite: bool) -> serde_json::Value {
        mgr.begin(BeginRequest {
            upload_id: Some("test-upload-1".into()),
            destination: dest.to_path_buf(),
            total_bytes: data.len() as u64,
            chunk_bytes: Some(MIN_CHUNK_BYTES),
            sha256: sha256_hex(data),
            overwrite,
        })
        .unwrap()
    }

    fn send(mgr: &UploadManager, data: &[u8], index: u64) -> Result<serde_json::Value, String> {
        let start = (index * MIN_CHUNK_BYTES) as usize;
        let end = (start + MIN_CHUNK_BYTES as usize).min(data.len());
        mgr.chunk(
            "test-upload-1",
            index,
            Some(start as u64),
            &encode_base64(&data[start..end]),
            Some(&sha256_hex(&data[start..end])),
        )
    }

    #[test]
    fn multi_chunk_out_of_order_duplicate_and_resume() {
        let dir = tempfile::tempdir().unwrap();
        let data = payload(MIN_CHUNK_BYTES as usize * 2 + 12345);
        let dest = dir.path().join("video.mp4");
        let mgr = UploadManager::new(dir.path());
        let st = begin(&mgr, &dest, &data, false);
        assert_eq!(st["chunk_count"], 3);
        // Out of order + duplicate delivery is idempotent.
        send(&mgr, &data, 2).unwrap();
        send(&mgr, &data, 0).unwrap();
        let dup = send(&mgr, &data, 0).unwrap();
        assert_eq!(dup["received_chunks"], 2);
        assert_eq!(dup["missing_indexes"], serde_json::json!([1]));
        assert!(!dest.exists(), "destination must not appear early");
        // Conflicting re-send of a received chunk is rejected.
        let mut wrong = data[..MIN_CHUNK_BYTES as usize].to_vec();
        wrong[0] ^= 0xff;
        assert!(mgr
            .chunk("test-upload-1", 0, None, &encode_base64(&wrong), None)
            .is_err());
        // Simulate app restart: a fresh manager resumes from disk.
        let mgr2 = UploadManager::new(dir.path());
        let resumed = begin(&mgr2, &dest, &data, false);
        assert_eq!(resumed["received_chunks"], 2);
        send(&mgr2, &data, 1).unwrap();
        let done = mgr2.complete("test-upload-1").unwrap();
        assert_eq!(done["state"], "completed");
        assert_eq!(std::fs::read(&dest).unwrap(), data);
        // Completing again is idempotent.
        assert_eq!(
            mgr2.complete("test-upload-1").unwrap()["state"],
            "completed"
        );
    }

    #[test]
    fn checksum_mismatch_rejected_destination_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let data = payload(1000);
        let dest = dir.path().join("out.bin");
        let mgr = UploadManager::new(dir.path());
        mgr.begin(BeginRequest {
            upload_id: Some("test-upload-1".into()),
            destination: dest.clone(),
            total_bytes: data.len() as u64,
            chunk_bytes: Some(MIN_CHUNK_BYTES),
            sha256: sha256_hex(b"different content"),
            overwrite: false,
        })
        .unwrap();
        send(&mgr, &data, 0).unwrap();
        let err = mgr.complete("test-upload-1").unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert!(!dest.exists());
        assert_eq!(mgr.status("test-upload-1").unwrap()["state"], "failed");
    }

    #[test]
    fn overwrite_policy() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("exists.bin");
        std::fs::write(&dest, b"old").unwrap();
        let data = payload(500);
        let mgr = UploadManager::new(dir.path());
        // overwrite=false refuses at begin.
        assert!(mgr
            .begin(BeginRequest {
                upload_id: Some("test-upload-1".into()),
                destination: dest.clone(),
                total_bytes: data.len() as u64,
                chunk_bytes: Some(MIN_CHUNK_BYTES),
                sha256: sha256_hex(&data),
                overwrite: false,
            })
            .is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), b"old");
        // overwrite=true replaces only after checksum-verified complete.
        begin(&mgr, &dest, &data, true);
        assert_eq!(std::fs::read(&dest).unwrap(), b"old");
        send(&mgr, &data, 0).unwrap();
        mgr.complete("test-upload-1").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), data);
    }

    #[test]
    fn limits_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = UploadManager::new(dir.path());
        let dest = dir.path().join("x.bin");
        for (total, chunk, sha) in [
            (MAX_TOTAL_BYTES + 1, MIN_CHUNK_BYTES, sha256_hex(b"x")),
            (10, MIN_CHUNK_BYTES - 1, sha256_hex(b"x")),
            (10, MAX_CHUNK_BYTES + 1, sha256_hex(b"x")),
            (10, MIN_CHUNK_BYTES, "not-a-hash".to_string()),
        ] {
            assert!(mgr
                .begin(BeginRequest {
                    upload_id: Some("test-upload-9".into()),
                    destination: dest.clone(),
                    total_bytes: total,
                    chunk_bytes: Some(chunk),
                    sha256: sha,
                    overwrite: false,
                })
                .is_err());
        }
        assert!(validate_upload_id("../escape").is_err());
        assert!(validate_upload_id("short").is_err());
        assert!(decode_base64("%%%=").is_err());
        assert_eq!(
            decode_base64(&encode_base64(b"hello\x00\xff")).unwrap(),
            b"hello\x00\xff"
        );
    }
}
