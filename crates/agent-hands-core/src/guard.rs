//! Allowed-roots path guard. Every file tool and command cwd must resolve
//! inside a configured allowed root; system and credential directories are
//! always blocked even if a root is misconfigured to contain them.

use std::path::{Component, Path, PathBuf};

const BLOCKED_COMPONENTS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".azure",
    ".kube",
    "credentials",
    "credential manager",
];

fn normalized_components(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect()
}

pub fn is_blocked_path(path: &Path) -> bool {
    let comps = normalized_components(path);
    if comps
        .iter()
        .any(|c| BLOCKED_COMPONENTS.contains(&c.as_str()))
    {
        return true;
    }
    #[cfg(windows)]
    {
        for w in comps.windows(2) {
            if (w[0] == "windows" && (w[1] == "system32" || w[1] == "syswow64"))
                || (w[0] == "microsoft" && w[1] == "credentials")
            {
                return true;
            }
        }
    }

    let joined = comps.join("/");
    if joined.starts_with("etc/")
        || joined == "etc"
        || joined.starts_with("proc/")
        || joined.starts_with("sys/")
    {
        return true;
    }

    #[cfg(target_os = "macos")]
    if joined.contains("library/keychains") {
        return true;
    }

    #[cfg(target_os = "linux")]
    if joined.contains(".local/share/keyrings") || comps.iter().any(|c| c == ".password-store") {
        return true;
    }

    false
}

pub fn validate_root(root: &str) -> Result<(), String> {
    let p = Path::new(root.trim());
    if root.trim().is_empty() {
        return Err("Allowed root must not be empty".into());
    }
    if !p.is_absolute() {
        return Err(format!("Allowed root must be an absolute path: {root}"));
    }
    let comps = normalized_components(p);
    if comps.is_empty() {
        return Err(format!("Refusing filesystem root as allowed root: {root}"));
    }
    if is_blocked_path(p) {
        return Err(format!(
            "Refusing system/credential folder as allowed root: {root}"
        ));
    }
    Ok(())
}

fn canonical_roots(roots: &[String]) -> Vec<PathBuf> {
    roots
        .iter()
        .filter_map(|r| {
            let p = PathBuf::from(r);
            std::fs::create_dir_all(&p).ok();
            p.canonicalize().ok()
        })
        .collect()
}

/// Resolve `input` (absolute, or relative to the first allowed root) and
/// verify the result stays inside an allowed root. For paths that do not
/// exist yet (write_file), the nearest existing ancestor is canonicalized
/// so symlinks/`..` cannot escape.
pub fn resolve_in_roots(roots: &[String], input: &str) -> Result<PathBuf, String> {
    if input.trim().is_empty() {
        return Err("Path must not be empty".into());
    }
    let canon = canonical_roots(roots);
    if canon.is_empty() {
        return Err("No usable allowed roots configured".into());
    }
    let raw = PathBuf::from(input);
    let joined = if raw.is_absolute() {
        raw
    } else {
        // Relative paths (e.g. /file links, which are relative to the
        // containing root) must be tried against every root, not just
        // the first — a file in the second root otherwise 404s.
        canon
            .iter()
            .map(|root| root.join(&raw))
            .find(|candidate| candidate.exists())
            .unwrap_or_else(|| canon[0].join(&raw))
    };

    // Canonicalize nearest existing ancestor, then re-append the remainder
    // after rejecting any `..` in the remainder.
    let mut ancestor = joined.as_path();
    let mut remainder: Vec<std::ffi::OsString> = Vec::new();
    let canon_ancestor = loop {
        match ancestor.canonicalize() {
            Ok(c) => break c,
            Err(_) => match ancestor.parent() {
                Some(parent) => {
                    if let Some(name) = ancestor.file_name() {
                        if name == ".." {
                            return Err(format!("Path escapes allowed roots: {input}"));
                        }
                        remainder.push(name.to_os_string());
                    }
                    ancestor = parent;
                }
                None => return Err(format!("Cannot resolve path: {input}")),
            },
        }
    };
    let mut resolved = canon_ancestor;
    for part in remainder.iter().rev() {
        resolved.push(part);
    }

    if is_blocked_path(&resolved) {
        return Err(format!(
            "Path is in a blocked system/credential folder: {input}"
        ));
    }
    if canon.iter().any(|root| resolved.starts_with(root)) {
        Ok(resolved)
    } else {
        Err(format!(
            "Path is outside allowed roots ({}): {input}",
            roots.join(", ")
        ))
    }
}

/// Like resolve_in_roots, but relative paths resolve against `base`
/// (the call's cwd/project) instead of the first allowed root.
pub fn resolve_with_base(
    roots: &[String],
    base: Option<&Path>,
    input: &str,
) -> Result<PathBuf, String> {
    let raw = Path::new(input);
    match base {
        Some(base) if !raw.is_absolute() => {
            resolve_in_roots(roots, &base.join(raw).to_string_lossy())
        }
        _ => resolve_in_roots(roots, input),
    }
}

/// Channel-profile paths (Chrome user data etc.) need approval in Normal mode
/// even inside an allowed root.
pub fn looks_like_channel_profile(path: &Path) -> bool {
    let joined = normalized_components(path).join("/");
    joined.contains("user data")
        || joined.contains("chrome/profile")
        || joined.contains("google/chrome")
        || joined.contains("chromium")
        || joined.contains("youtube-profile")
        || joined.contains("channel-profile")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_blocked() {
        let _dir = tempfile::tempdir().unwrap();
        let roots = vec![dir.path().to_string_lossy().into_owned()];
        assert!(resolve_in_roots(&roots, "a/b.txt").is_ok());
        assert!(resolve_in_roots(&roots, "../escape.txt").is_err());
        assert!(resolve_in_roots(&roots, "/etc/passwd").is_err());
        let deep = format!("{}/../../etc/passwd", dir.path().display());
        assert!(resolve_in_roots(&roots, &deep).is_err());
    }

    #[test]
    fn credential_dirs_blocked() {
        let _dir = tempfile::tempdir().unwrap();
        let roots = vec![_dir.path().to_string_lossy().into_owned()];
        assert!(resolve_in_roots(&roots, ".ssh/id_rsa").is_err());
        assert!(validate_root("/").is_err());
        assert!(validate_root("relative/path").is_err());
        assert!(validate_root("/home/user/.ssh").is_err());
    }

    #[test]
    fn symlink_escape_blocked() {
        let _dir = tempfile::tempdir().unwrap();
        let _outside = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(_outside.path(), _dir.path().join("link")).unwrap();
            let roots = vec![_dir.path().to_string_lossy().into_owned()];
            assert!(resolve_in_roots(&roots, "link/secret.txt").is_err());
        }
    }
}
