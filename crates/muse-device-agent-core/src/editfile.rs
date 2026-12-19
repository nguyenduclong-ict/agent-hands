//! Claude Code-style exact string replacement editing.
//!
//! One file per edit_file call; many files = many calls or one
//! batch_call. No fuzzy matching, no multi_edit, no apply_patch
//! (boss decision 2026-12-20): old_string must match exactly and
//! uniquely unless replace_all is set.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_STRING_BYTES: usize = 256 * 1024;
const SNAPSHOT_CAP_BYTES: u64 = 200 * 1024 * 1024;
const SNAPSHOT_MAX_AGE_SECS: i64 = 30 * 24 * 3600;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LineEnding {
    Lf,
    Crlf,
    Mixed,
    None,
}

impl LineEnding {
    pub fn as_str(&self) -> &'static str {
        match self {
            LineEnding::Lf => "lf",
            LineEnding::Crlf => "crlf",
            LineEnding::Mixed => "mixed",
            LineEnding::None => "none",
        }
    }
}

pub fn detect_line_ending(text: &str) -> LineEnding {
    let crlf = text.matches("\r\n").count();
    let bare_lf = text.matches('\n').count() - crlf;
    match (crlf, bare_lf) {
        (0, 0) => LineEnding::None,
        (_, 0) => LineEnding::Crlf,
        (0, _) => LineEnding::Lf,
        _ => LineEnding::Mixed,
    }
}

fn to_lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

fn from_lf(s: &str, ending: LineEnding) -> String {
    match ending {
        LineEnding::Crlf => s.replace('\n', "\r\n"),
        _ => s.to_string(),
    }
}

/// 1-based line numbers of each (non-overlapping) occurrence.
fn occurrence_lines(haystack: &str, needle: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    let mut from = 0;
    while let Some(rel) = haystack[from..].find(needle) {
        let at = from + rel;
        lines.push(haystack[..at].matches('\n').count() + 1);
        from = at + needle.len().max(1);
    }
    lines
}

/// Short unified-style diff: removed lines prefixed `-`, added `+`,
/// capped so history/approval never carry a huge payload.
pub fn short_diff(old: &str, new: &str) -> String {
    let mut out = String::new();
    for line in old.lines() {
        out.push_str("- ");
        out.push_str(line);
        out.push('\n');
    }
    for line in new.lines() {
        out.push_str("+ ");
        out.push_str(line);
        out.push('\n');
    }
    crate::util::truncate_head_tail(out.trim_end(), 4096)
}

#[derive(Debug)]
pub struct EditOutcome {
    pub replacements: usize,
    pub sha_before: String,
    pub sha_after: String,
    pub diff: String,
    pub new_bytes: Vec<u8>,
}

/// Pure edit computation on current file bytes. Errors are stable
/// machine-readable prefixes: not_found / not_unique / stale_file /
/// binary_file / too_large / invalid.
pub fn compute_edit(
    current: &[u8],
    old_string: &str,
    new_string: &str,
    replace_all: bool,
    expected_sha256: Option<&str>,
) -> Result<EditOutcome, String> {
    if old_string.is_empty() {
        return Err(
            "invalid: old_string must not be empty (use write_file to create files)".into(),
        );
    }
    if old_string == new_string {
        return Err("invalid: old_string and new_string are identical".into());
    }
    if old_string.len() > MAX_STRING_BYTES || new_string.len() > MAX_STRING_BYTES {
        return Err("too_large: old_string/new_string exceeds 256 KB cap".into());
    }
    if current.len() as u64 > MAX_FILE_BYTES {
        return Err("too_large: file exceeds 10 MB edit cap".into());
    }
    let sha_before = sha256_hex(current);
    if let Some(expected) = expected_sha256 {
        if !expected.eq_ignore_ascii_case(&sha_before) {
            return Err(format!(
                "stale_file: expected sha256 {expected} but file is {sha_before}; read the file again"
            ));
        }
    }
    if current.contains(&0) {
        return Err("binary_file: file contains NUL bytes; use upload/download instead".into());
    }
    let (bom, body) = if current.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (true, &current[3..])
    } else {
        (false, current)
    };
    let text = std::str::from_utf8(body)
        .map_err(|_| "binary_file: file is not valid UTF-8 text".to_string())?;
    let ending = detect_line_ending(text);
    // Match in LF-normalized space so an LF old_string edits a CRLF
    // file; write back with the file's own line ending + BOM.
    let haystack = to_lf(text);
    let needle = to_lf(old_string);
    let replacement = to_lf(new_string);
    let lines = occurrence_lines(&haystack, &needle);
    match lines.len() {
        0 => Err(
            "not_found: old_string does not occur in the file; read the file again and copy the exact text"
                .into(),
        ),
        1 => Ok(finish(
            &haystack,
            haystack.replacen(&needle, &replacement, 1),
            1,
            bom,
            ending,
            sha_before,
            old_string,
            new_string,
        )),
        n if replace_all => Ok(finish(
            &haystack,
            haystack.replace(&needle, &replacement),
            n,
            bom,
            ending,
            sha_before,
            old_string,
            new_string,
        )),
        n => Err(format!(
            "not_unique: old_string occurs {n} times (lines {}); add surrounding context to make it unique, or set replace_all=true",
            lines
                .iter()
                .take(10)
                .map(|l| l.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn finish(
    _before_lf: &str,
    after_lf: String,
    replacements: usize,
    bom: bool,
    ending: LineEnding,
    sha_before: String,
    old_string: &str,
    new_string: &str,
) -> EditOutcome {
    let restored = from_lf(&after_lf, ending);
    let mut new_bytes = Vec::with_capacity(restored.len() + 3);
    if bom {
        new_bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    new_bytes.extend_from_slice(restored.as_bytes());
    EditOutcome {
        replacements,
        sha_after: sha256_hex(&new_bytes),
        sha_before,
        diff: short_diff(old_string, new_string),
        new_bytes,
    }
}

/// Atomic write: temp file in the same directory, fsync, rename
/// over the target, preserving existing permissions.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("No parent directory for {}", path.display()))?;
    let tmp = parent.join(format!(
        ".muse-edit-{}-{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        if let Ok(meta) = std::fs::metadata(path) {
            let _ = std::fs::set_permissions(&tmp, meta.permissions());
        }
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = write {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Atomic write failed: {e}"));
    }
    Ok(())
}

// ---- snapshots / undo ----------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize)]
pub struct SnapshotMeta {
    pub edit_id: String,
    pub path: String,
    pub sha_before: String,
    pub sha_after: String,
    pub ts: i64,
}

fn edits_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("edits")
}

pub fn save_snapshot(
    data_dir: &Path,
    path: &Path,
    before: &[u8],
    sha_before: &str,
    sha_after: &str,
) -> Result<String, String> {
    let dir = edits_dir(data_dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    prune_snapshots(&dir);
    let edit_id = uuid::Uuid::new_v4().to_string();
    std::fs::write(dir.join(format!("{edit_id}.bak")), before).map_err(|e| e.to_string())?;
    let meta = SnapshotMeta {
        edit_id: edit_id.clone(),
        path: path.to_string_lossy().into_owned(),
        sha_before: sha_before.to_string(),
        sha_after: sha_after.to_string(),
        ts: crate::util::now_unix(),
    };
    std::fs::write(
        dir.join(format!("{edit_id}.json")),
        serde_json::to_string(&meta).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    Ok(edit_id)
}

pub fn load_snapshot(data_dir: &Path, edit_id: &str) -> Result<(SnapshotMeta, Vec<u8>), String> {
    // edit_id is a uuid we minted; reject anything path-like.
    if edit_id.is_empty()
        || !edit_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err("invalid edit_id".into());
    }
    let dir = edits_dir(data_dir);
    let meta_raw = std::fs::read_to_string(dir.join(format!("{edit_id}.json")))
        .map_err(|_| format!("Snapshot not found: {edit_id}"))?;
    let meta: SnapshotMeta =
        serde_json::from_str(&meta_raw).map_err(|e| format!("Snapshot corrupt: {e}"))?;
    let before = std::fs::read(dir.join(format!("{edit_id}.bak")))
        .map_err(|_| format!("Snapshot data missing: {edit_id}"))?;
    Ok((meta, before))
}

fn prune_snapshots(dir: &Path) {
    let now = crate::util::now_unix();
    let mut files: Vec<(PathBuf, u64, i64)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            if let Ok(meta) = e.metadata() {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(now);
                files.push((e.path(), meta.len(), mtime));
            }
        }
    }
    // Age prune.
    files.retain(|(path, _, mtime)| {
        if now - mtime > SNAPSHOT_MAX_AGE_SECS {
            let _ = std::fs::remove_file(path);
            false
        } else {
            true
        }
    });
    // Size prune, oldest first.
    files.sort_by_key(|(_, _, mtime)| *mtime);
    let mut total: u64 = files.iter().map(|(_, len, _)| *len).sum();
    for (path, len, _) in files {
        if total <= SNAPSHOT_CAP_BYTES {
            break;
        }
        if std::fs::remove_file(&path).is_ok() {
            total -= len;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_replace_and_errors() {
        let cur = b"alpha\nbeta\ngamma\n";
        let out = compute_edit(cur, "beta", "BETA", false, None).unwrap();
        assert_eq!(out.replacements, 1);
        assert_eq!(out.new_bytes, b"alpha\nBETA\ngamma\n");
        assert!(compute_edit(cur, "delta", "x", false, None)
            .unwrap_err()
            .starts_with("not_found"));
        let dup = b"same\nsame\n";
        let err = compute_edit(dup, "same", "x", false, None).unwrap_err();
        assert!(err.starts_with("not_unique"), "{err}");
        assert!(err.contains("lines 1, 2"), "{err}");
        let all = compute_edit(dup, "same", "x", true, None).unwrap();
        assert_eq!(all.replacements, 2);
        assert_eq!(all.new_bytes, b"x\nx\n");
        // Delete = empty new_string.
        let del = compute_edit(cur, "beta\n", "", false, None).unwrap();
        assert_eq!(del.new_bytes, b"alpha\ngamma\n");
    }

    #[test]
    fn crlf_bom_and_stale_and_binary() {
        let mut cur = vec![0xEF, 0xBB, 0xBF];
        cur.extend_from_slice(b"one\r\ntwo\r\n");
        let out = compute_edit(&cur, "one\ntwo", "ONE\nTWO", false, None).unwrap();
        assert!(out.new_bytes.starts_with(&[0xEF, 0xBB, 0xBF]), "BOM kept");
        assert_eq!(&out.new_bytes[3..], b"ONE\r\nTWO\r\n", "CRLF kept");
        let sha = sha256_hex(&cur);
        assert!(compute_edit(&cur, "one", "1", false, Some(&sha)).is_ok());
        assert!(compute_edit(&cur, "one", "1", false, Some("deadbeef"))
            .unwrap_err()
            .starts_with("stale_file"));
        assert!(compute_edit(b"a\0b", "a", "x", false, None)
            .unwrap_err()
            .starts_with("binary_file"));
        assert!(compute_edit(b"\xff\xfe", "a", "x", false, None)
            .unwrap_err()
            .starts_with("binary_file"));
    }
}
