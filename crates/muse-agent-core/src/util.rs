use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Minimal UTC timestamp "YYYY-MM-DD HH:MM:SS" without a chrono dependency.
pub fn fmt_ts(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    // Civil-from-days algorithm (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02} UTC")
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // Length is not secret-dependent in a useful way here; still compare all
    // bytes of the longer input to avoid an early-exit timing signal.
    let mut diff: u8 = (a.len() != b.len()) as u8;
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_api_key() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut out = String::from("ma_");
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn mask_secret(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let tail: String = s
        .chars()
        .rev()
        .take(4)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    format!("••••••••{tail}")
}

/// Redact secrets from a JSON value for history/UI display.
pub fn redact_value(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                let lk = k.to_lowercase();
                if lk.contains("token")
                    || lk.contains("api_key")
                    || lk.contains("apikey")
                    || lk.contains("secret")
                    || lk.contains("password")
                    || lk.contains("authorization")
                    || lk.contains("cookie")
                {
                    out.insert(
                        k.clone(),
                        serde_json::Value::String("•••redacted•••".into()),
                    );
                } else {
                    out.insert(k.clone(), redact_value(val));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(redact_value).collect())
        }
        serde_json::Value::String(s) => serde_json::Value::String(redact_string(s)),
        other => other.clone(),
    }
}

pub fn redact_string(s: &str) -> String {
    let mut out = s.to_string();
    for marker in ["Bearer ", "bearer ", "--token ", "--token=", "token="] {
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].find(marker) {
            let start = search_from + rel + marker.len();
            let end = out[start..]
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                .map(|i| start + i)
                .unwrap_or(out.len());
            if end == start || &out[start..end] == "•••" {
                search_from = end.max(start + 1);
                continue;
            }
            out.replace_range(start..end, "•••");
            search_from = start + "•••".len();
        }
    }
    if out.chars().count() > 300 {
        out = out.chars().take(300).collect::<String>() + "…";
    }
    out
}

pub fn truncate_output(s: String, cap: usize) -> (String, bool) {
    if s.len() <= cap {
        return (s, false);
    }
    let mut end = cap;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let dropped = s.len() - end;
    (
        format!(
            "{}\n…[truncated {dropped} bytes by muse-agent output cap]",
            &s[..end]
        ),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ts_format() {
        assert_eq!(fmt_ts(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(fmt_ts(1_767_225_600), "2026-01-01 00:00:00 UTC");
    }

    #[test]
    fn ct_eq() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"", b"x"));
    }

    #[test]
    fn redaction() {
        let v = serde_json::json!({"command": "cloudflared tunnel run --token SECRET123", "api_key": "ma_x"});
        let r = redact_value(&v).to_string();
        assert!(!r.contains("SECRET123"), "{r}");
        assert!(!r.contains("ma_x"), "{r}");
    }
}
