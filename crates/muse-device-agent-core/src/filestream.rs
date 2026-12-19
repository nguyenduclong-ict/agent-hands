//! Read-only file streaming for chat playback.
//!
//! `GET /file?path=<relative to an allowed root>&key=<file key>`
//! on the same server/port/hostname as MCP — no extra setup, the
//! Cloudflare ingress line is unchanged. The file key is separate
//! from the full-control MCP API key and only ever reads files
//! inside allowed roots. Links do not expire; rotating the file
//! key in the UI revokes every old link at once.

use std::path::Path;

/// MIME by extension; unknown types download as octet-stream but
/// still display inline where the browser can.
pub fn mime_for(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "wav" => "audio/wav",
        "ogg" | "oga" => "audio/ogg",
        "flac" => "audio/flac",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "pdf" => "application/pdf",
        "txt" | "log" | "md" => "text/plain; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

/// Parse a single-range `Range: bytes=...` header against `len`.
/// Ok(None) = no/ignored range (serve whole file),
/// Ok(Some((start, end_inclusive))) = 206,
/// Err(()) = unsatisfiable/invalid -> 416.
pub fn parse_range(header: Option<&str>, len: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(raw) = header else { return Ok(None) };
    let raw = raw.trim();
    let Some(spec) = raw.strip_prefix("bytes=") else {
        return Ok(None); // unknown unit: ignore per RFC 9110
    };
    if spec.contains(',') {
        // Multi-range not supported; serving the whole file is a
        // valid response to any Range request.
        return Ok(None);
    }
    if len == 0 {
        return Err(());
    }
    let (start_s, end_s) = spec.split_once('-').ok_or(())?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        // Suffix range: last N bytes.
        let n: u64 = end_s.parse().map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        let start = len.saturating_sub(n);
        return Ok(Some((start, len - 1)));
    }
    let start: u64 = start_s.parse().map_err(|_| ())?;
    if start >= len {
        return Err(());
    }
    let end = if end_s.is_empty() {
        len - 1
    } else {
        let e: u64 = end_s.parse().map_err(|_| ())?;
        if e < start {
            return Err(());
        }
        e.min(len - 1)
    };
    Ok(Some((start, end)))
}

/// Percent-encode one query value (path keeps its `/` separators).
pub fn encode_query_value(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (keep_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Build the chat link for a file already resolved inside a root.
/// `rel_path` uses `/` separators on every OS.
pub fn build_file_url(base: &str, rel_path: &str, file_key: &str) -> String {
    format!(
        "{}/file?path={}&key={}",
        base.trim_end_matches('/'),
        encode_query_value(rel_path, true),
        encode_query_value(file_key, false)
    )
}

/// Content-Disposition inline with UTF-8 filename (RFC 5987) plus
/// an ASCII fallback for older clients.
pub fn content_disposition(file_name: &str) -> String {
    let ascii: String = file_name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(
        "inline; filename=\"{}\"; filename*=UTF-8''{}",
        if ascii.is_empty() {
            "file".into()
        } else {
            ascii
        },
        encode_query_value(file_name, false)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_head_middle_tail_and_invalid() {
        assert_eq!(parse_range(None, 100), Ok(None));
        assert_eq!(parse_range(Some("bytes=0-9"), 100), Ok(Some((0, 9))));
        assert_eq!(parse_range(Some("bytes=40-59"), 100), Ok(Some((40, 59))));
        assert_eq!(parse_range(Some("bytes=90-"), 100), Ok(Some((90, 99))));
        assert_eq!(parse_range(Some("bytes=-10"), 100), Ok(Some((90, 99))));
        assert_eq!(parse_range(Some("bytes=0-9999"), 100), Ok(Some((0, 99))));
        assert_eq!(parse_range(Some("bytes=100-"), 100), Err(()));
        assert_eq!(parse_range(Some("bytes=50-40"), 100), Err(()));
        assert_eq!(parse_range(Some("bytes=-0"), 100), Err(()));
        assert_eq!(parse_range(Some("bytes=abc-def"), 100), Err(()));
        assert_eq!(parse_range(Some("bytes=0-"), 0), Err(()));
        // Multi-range / unknown unit: whole file, still valid HTTP.
        assert_eq!(parse_range(Some("bytes=0-9,20-29"), 100), Ok(None));
        assert_eq!(parse_range(Some("items=0-9"), 100), Ok(None));
    }

    #[test]
    fn mime_and_url_encoding() {
        assert_eq!(mime_for(Path::new("a/b.mp4")), "video/mp4");
        assert_eq!(mime_for(Path::new("x.PNG")), "image/png");
        assert_eq!(
            mime_for(Path::new("x.unknownext")),
            "application/octet-stream"
        );
        let url = build_file_url(
            "https://device1.example.com/",
            "render/tập 1 #final.mp4",
            "mf_abc+def",
        );
        assert!(
            url.starts_with("https://device1.example.com/file?path=render/"),
            "{url}"
        );
        assert!(url.contains("%20"), "{url}");
        assert!(url.contains("%23"), "{url}");
        assert!(url.ends_with("&key=mf_abc%2Bdef"), "{url}");
        assert!(content_disposition("tập 1.mp4").contains("filename*=UTF-8''"));
    }
}
