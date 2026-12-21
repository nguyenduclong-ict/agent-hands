//! Project registry: registered project folders on this device, plus
//! one-level discovery inside allowed roots. A project is the unit a
//! coding-agent client works in (cwd); allowed_roots remain the
//! security boundary underneath.

use crate::config::{Config, Project};
use std::path::{Path, PathBuf};

pub fn slugify(name: &str) -> String {
    let mut slug = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "project".into()
    } else {
        slug
    }
}

pub fn unique_id(base: &str, existing: &[Project]) -> String {
    if !existing.iter().any(|p| p.id == base) {
        return base.to_string();
    }
    for n in 2.. {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|p| p.id == candidate) {
            return candidate;
        }
    }
    unreachable!()
}

/// Names of MCP servers declared in `<project>/.agents/mcp.json`.
/// Only names are read out — env values never leave the device.
pub fn mcp_server_names(project_path: &Path) -> Vec<String> {
    let file = project_path.join(".agents").join("mcp.json");
    let Ok(text) = std::fs::read_to_string(&file) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    let servers = value
        .get("mcpServers")
        .or_else(|| value.get("servers"))
        .and_then(|v| v.as_object());
    match servers {
        Some(map) => {
            let mut names: Vec<String> = map.keys().cloned().collect();
            names.sort();
            names
        }
        None => Vec::new(),
    }
}

fn git_branch(project_path: &Path) -> Option<String> {
    let git = project_path.join(".git");
    let head = if git.is_dir() {
        std::fs::read_to_string(git.join("HEAD")).ok()?
    } else {
        // Worktree/submodule: .git is a file pointing at the real dir.
        let pointer = std::fs::read_to_string(&git).ok()?;
        let dir = pointer.trim().strip_prefix("gitdir:")?.trim();
        let dir = if Path::new(dir).is_absolute() {
            PathBuf::from(dir)
        } else {
            project_path.join(dir)
        };
        std::fs::read_to_string(dir.join("HEAD")).ok()?
    };
    let head = head.trim();
    Some(
        head.strip_prefix("ref: refs/heads/")
            .unwrap_or(head)
            .to_string(),
    )
}

fn has_marker(dir: &Path) -> bool {
    dir.join(".git").exists()
        || dir.join("AGENTS.md").is_file()
        || dir.join("CLAUDE.md").is_file()
        || dir.join("package.json").is_file()
        || dir.join("Cargo.toml").is_file()
        || dir.join(".agents").is_dir()
}

/// Windows canonicalize() returns verbatim paths (\\?\C:\...). Strip
/// the prefix for storage/display; the plain path is equivalent.
pub fn display_path(path: &str) -> String {
    path.strip_prefix(r"\\?\").unwrap_or(path).to_string()
}

pub fn project_value(project: &Project, registered: bool) -> serde_json::Value {
    let path = Path::new(&project.path);
    serde_json::json!({
        "id": project.id,
        "name": project.name,
        "path": display_path(&project.path),
        "registered": registered,
        "trusted": registered && project.trusted,
        "exists": path.is_dir(),
        "git_branch": git_branch(path),
        "has_agents_md": path.join("AGENTS.md").is_file(),
        "has_mcp_config": path.join(".agents").join("mcp.json").is_file(),
        "mcp_servers": mcp_server_names(path),
        "mcp_config_changed": project.trusted && crate::mcp_client::config_file_hash(
            &path.join(".agents").join("mcp.json"),
        ) != project.trusted_config_hash,
        "added_at": project.added_at,
        "last_opened_at": project.last_opened_at,
    })
}

/// Registered projects first, then unregistered folders discovered one
/// level inside the allowed roots (listed for visibility only; they
/// are not trusted and their MCP servers never run).
pub fn list_projects(cfg: &Config) -> serde_json::Value {
    let mut out: Vec<serde_json::Value> = cfg
        .projects
        .iter()
        .map(|p| project_value(p, true))
        .collect();
    let registered_paths: Vec<PathBuf> = cfg
        .projects
        .iter()
        .filter_map(|p| Path::new(&p.path).canonicalize().ok())
        .collect();
    for root in &cfg.allowed_roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        let mut found: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .filter(|p| {
                !p.file_name()
                    .map(|n| n.to_string_lossy().starts_with('.'))
                    .unwrap_or(true)
            })
            .filter(|p| has_marker(p))
            .filter(|p| {
                let canon = p.canonicalize().unwrap_or_else(|_| p.clone());
                !registered_paths.contains(&canon) && !crate::guard::is_blocked_path(&canon)
            })
            .collect();
        found.sort();
        for dir in found {
            let name = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let discovered = Project {
                id: slugify(&name),
                name,
                path: dir.to_string_lossy().into_owned(),
                trusted: false,
                trusted_config_hash: None,
                added_at: String::new(),
                last_opened_at: None,
            };
            out.push(project_value(&discovered, false));
        }
    }
    serde_json::json!({
        "projects": out,
        "allowed_roots": cfg.allowed_roots,
        "default_project_id": cfg.default_project_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_and_unique_id() {
        assert_eq!(slugify("Video Tools!"), "video-tools");
        assert_eq!(slugify("---"), "project");
        let existing = vec![Project {
            id: "app".into(),
            name: "app".into(),
            path: "/tmp/app".into(),
            trusted: false,
            trusted_config_hash: None,
            added_at: String::new(),
            last_opened_at: None,
        }];
        assert_eq!(unique_id("app", &existing), "app-2");
        assert_eq!(unique_id("other", &existing), "other");
    }

    #[test]
    fn discovery_and_mcp_names_without_env() {
        let root = tempfile::tempdir().unwrap();
        let proj = root.path().join("my-app");
        std::fs::create_dir_all(proj.join(".agents")).unwrap();
        std::fs::write(proj.join("AGENTS.md"), "# rules").unwrap();
        std::fs::write(
            proj.join(".agents").join("mcp.json"),
            r#"{"mcpServers":{"db":{"command":"x","env":{"SECRET":"nope"}}}}"#,
        )
        .unwrap();
        let plain = root.path().join("plain-folder");
        std::fs::create_dir_all(&plain).unwrap();

        let mut cfg = Config::default();
        cfg.allowed_roots = vec![root.path().to_string_lossy().into_owned()];
        let listed = list_projects(&cfg);
        let projects = listed["projects"].as_array().unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0]["id"], "my-app");
        assert_eq!(projects[0]["registered"], false);
        assert_eq!(projects[0]["trusted"], false);
        assert_eq!(projects[0]["mcp_servers"], serde_json::json!(["db"]));
        assert!(!listed.to_string().contains("nope"));
    }
}

/// Resolve a client-supplied cwd: a registered project id, a project
/// name, or a path. The result must exist and stay inside allowed
/// roots — an invalid cwd is an error, never a silent fallback.
pub fn resolve_cwd(cfg: &Config, cwd: Option<&str>) -> Result<Option<PathBuf>, String> {
    let Some(cwd) = cwd.map(str::trim).filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    if let Some(project) = cfg.projects.iter().find(|p| p.id == cwd || p.name == cwd) {
        let resolved = crate::guard::resolve_in_roots(&cfg.allowed_roots, &project.path)?;
        if !resolved.is_dir() {
            return Err(format!("Project folder does not exist: {}", project.path));
        }
        return Ok(Some(resolved));
    }
    let resolved = crate::guard::resolve_in_roots(&cfg.allowed_roots, cwd)
        .map_err(|e| format!("Invalid cwd {cwd:?}: {e}"))?;
    if !resolved.is_dir() {
        return Err(format!("cwd is not an existing folder: {cwd}"));
    }
    Ok(Some(resolved))
}

/// The registered project whose folder contains `cwd`, if any.
pub fn project_for_cwd<'a>(cfg: &'a Config, cwd: &Path) -> Option<&'a Project> {
    cfg.projects.iter().find(|p| {
        Path::new(&p.path)
            .canonicalize()
            .map(|root| cwd.starts_with(&root))
            .unwrap_or(false)
    })
}

/// Resolve cwd with the configured default project as fallback:
/// explicit cwd wins; absent cwd lands in `default_project_id`
/// project; a stale default id falls
/// back to None (historical first allowed root) instead of erroring.
pub fn resolve_cwd_or_default(cfg: &Config, cwd: Option<&str>) -> Result<Option<PathBuf>, String> {
    if cwd.map(str::trim).filter(|c| !c.is_empty()).is_some() {
        return resolve_cwd(cfg, cwd);
    }
    // Only a configured default redirects cwd-less calls; without
    // one the historical first-allowed-root behavior stands.
    let default_id = cfg.default_project_id.clone();
    if let Some(id) = default_id {
        if cfg.projects.iter().any(|p| p.id == id) {
            return resolve_cwd(cfg, Some(&id));
        }
    }
    Ok(None)
}
